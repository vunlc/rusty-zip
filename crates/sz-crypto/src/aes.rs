//! Port of 7z2606-src/C/Aes.c, 7z2606-src/C/AesOpt.c (ARMv8 AES path) and
//! CPP/7zip/Crypto/MyAes.cpp, MyAes.h.
//!
//! Layout mirrors 7-Zip's `ivAes` array: IV (4 words), key-mode block (`numRounds2` = rounds/2),
//! then the round keys as little-endian 32-bit words (which, on little-endian CPUs, is exactly
//! the byte layout the ARMv8 `AESE`/`AESD` instructions use). Decryption uses the
//! "equivalent inverse cipher" key schedule (`Aes_SetKey_Dec`) for both the table code and HW.

use sz_core::codec::{CoderPropId, CoderProps, Filter};
use sz_core::{PropValue, Result, SzError};

pub const AES_BLOCK_SIZE: usize = 16;

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59,
    0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1,
    0x71, 0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83,
    0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b,
    0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c,
    0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec,
    0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee,
    0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08, 0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6,
    0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9,
    0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf, 0x8c, 0xa1,
    0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const fn xtime(x: u32) -> u32 {
    ((x << 1) ^ (if x & 0x80 != 0 { 0x1B } else { 0 })) & 0xFF
}

const fn ui32(a0: u32, a1: u32, a2: u32, a3: u32) -> u32 {
    a0 | (a1 << 8) | (a2 << 16) | (a3 << 24)
}

struct Tables {
    t: [[u32; 256]; 4],
    d: [[u32; 256]; 4],
    inv_s: [u8; 256],
}

/// `AesGenTables`.
const fn gen_tables() -> Tables {
    let mut inv_s = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        inv_s[SBOX[i] as usize] = i as u8;
        i += 1;
    }
    let mut t = [[0u32; 256]; 4];
    let mut d = [[0u32; 256]; 4];
    i = 0;
    while i < 256 {
        let a1 = SBOX[i] as u32;
        let a2 = xtime(a1);
        let a3 = a2 ^ a1;
        t[0][i] = ui32(a2, a1, a1, a3);
        t[1][i] = ui32(a3, a2, a1, a1);
        t[2][i] = ui32(a1, a3, a2, a1);
        t[3][i] = ui32(a1, a1, a3, a2);
        let a1 = inv_s[i] as u32;
        let a2 = xtime(a1);
        let a4 = xtime(a2);
        let a8 = xtime(a4);
        let a9 = a8 ^ a1;
        let ab = a8 ^ a2 ^ a1;
        let ad = a8 ^ a4 ^ a1;
        let ae = a8 ^ a4 ^ a2;
        d[0][i] = ui32(ae, a9, ad, ab);
        d[1][i] = ui32(ab, ae, a9, ad);
        d[2][i] = ui32(ad, ab, ae, a9);
        d[3][i] = ui32(a9, ad, ab, ae);
        i += 1;
    }
    Tables { t, d, inv_s }
}

static TABLES: Tables = gen_tables();

#[inline(always)]
fn gb(n: u32, x: u32) -> usize {
    ((x >> (8 * n)) & 0xFF) as usize
}

/// The `ivAes` block: IV / counter, rounds/2, round keys.
#[derive(Clone)]
#[repr(C, align(16))]
pub struct AesState {
    /// `ivAes[0..4]`: CBC chaining value or CTR counter (little-endian words).
    pub iv: [u32; 4],
    /// `ivAes[4]`: number of rounds / 2 (5, 6 or 7).
    num_rounds2: u32,
    _pad: [u32; 3],
    /// Round keys (up to 15 * 4 words).
    keys: [u32; 60],
}

impl Default for AesState {
    fn default() -> Self {
        AesState { iv: [0; 4], num_rounds2: 0, _pad: [0; 3], keys: [0; 60] }
    }
}

impl Drop for AesState {
    fn drop(&mut self) {
        self.keys = [0; 60];
        self.iv = [0; 4];
    }
}

impl AesState {
    /// `Aes_SetKey_Enc`; `key.len()` is 16, 24 or 32.
    pub fn set_key_enc(&mut self, key: &[u8]) {
        let key_size = key.len() / 4;
        debug_assert!(matches!(key_size, 4 | 6 | 8));
        self.num_rounds2 = (key_size / 2 + 3) as u32;
        let w = &mut self.keys;
        for i in 0..key_size {
            w[i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let mut t = w[key_size - 1];
        let lim = key_size * 3 + 28;
        let mut rcon: u32 = 1;
        let mut m = 0usize;
        let s = |x: usize| SBOX[x] as u32;
        for i in 0..lim {
            if m == 0 {
                t = ui32(s(gb(1, t)) ^ rcon, s(gb(2, t)), s(gb(3, t)), s(gb(0, t)));
                rcon <<= 1;
                if rcon & 0x100 != 0 {
                    rcon = 0x1b;
                }
                m = key_size;
            } else if m == 4 && key_size > 6 {
                t = ui32(s(gb(0, t)), s(gb(1, t)), s(gb(2, t)), s(gb(3, t)));
            }
            m -= 1;
            t ^= w[i];
            w[i + key_size] = t;
        }
    }

    /// `Aes_SetKey_Dec`.
    pub fn set_key_dec(&mut self, key: &[u8]) {
        self.set_key_enc(key);
        let num = key.len() + 20;
        let d = &TABLES.d;
        for i in 0..num {
            let r = self.keys[4 + i];
            self.keys[4 + i] = d[0][SBOX[gb(0, r)] as usize]
                ^ d[1][SBOX[gb(1, r)] as usize]
                ^ d[2][SBOX[gb(2, r)] as usize]
                ^ d[3][SBOX[gb(3, r)] as usize];
        }
    }

    /// `AesCbc_Init`.
    pub fn set_iv_bytes(&mut self, iv: &[u8; 16]) {
        for i in 0..4 {
            self.iv[i] = u32::from_le_bytes(iv[i * 4..i * 4 + 4].try_into().unwrap());
        }
    }

    pub fn iv_bytes(&self) -> [u8; 16] {
        let mut b = [0u8; 16];
        for i in 0..4 {
            b[i * 4..i * 4 + 4].copy_from_slice(&self.iv[i].to_le_bytes());
        }
        b
    }

    pub fn num_rounds(&self) -> u32 {
        self.num_rounds2 * 2
    }

    /// `Aes_Encode` (encryption key schedule required).
    #[inline(always)]
    fn encode(&self, src: &[u32; 4]) -> [u32; 4] {
        let t = &TABLES.t;
        let w = &self.keys;
        let mut nr2 = self.num_rounds2;
        let mut s = [src[0] ^ w[0], src[1] ^ w[1], src[2] ^ w[2], src[3] ^ w[3]];
        let mut m = [0u32; 4];
        let mut k = 4;
        macro_rules! ht16 {
            ($m:ident, $s:ident, $p:expr) => {
                for i in 0..4 {
                    $m[i] = t[0][gb(0, $s[i & 3])]
                        ^ t[1][gb(1, $s[(i + 1) & 3])]
                        ^ t[2][gb(2, $s[(i + 2) & 3])]
                        ^ t[3][gb(3, $s[(i + 3) & 3])]
                        ^ w[k + $p + i];
                }
            };
        }
        loop {
            ht16!(m, s, 0);
            nr2 -= 1;
            if nr2 == 0 {
                break;
            }
            ht16!(s, m, 4);
            k += 8;
        }
        k += 4;
        let sb = |x: usize| SBOX[x] as u32;
        let mut dest = [0u32; 4];
        for i in 0..4 {
            dest[i] = ui32(sb(gb(0, m[i & 3])), sb(gb(1, m[(i + 1) & 3])), sb(gb(2, m[(i + 2) & 3])), sb(gb(3, m[(i + 3) & 3]))) ^ w[k + i];
        }
        dest
    }

    /// `Aes_Decode` (decryption key schedule required).
    #[inline(always)]
    fn decode(&self, src: &[u32; 4]) -> [u32; 4] {
        let d = &TABLES.d;
        let inv = &TABLES.inv_s;
        let w = &self.keys;
        let mut nr2 = self.num_rounds2;
        let mut k = (nr2 * 8) as usize;
        let mut s = [src[0] ^ w[k], src[1] ^ w[k + 1], src[2] ^ w[k + 2], src[3] ^ w[k + 3]];
        let mut m = [0u32; 4];
        macro_rules! hd16 {
            ($m:ident, $s:ident, $p:expr) => {
                for i in 0..4usize {
                    $m[i] = d[0][gb(0, $s[i & 3])]
                        ^ d[1][gb(1, $s[i.wrapping_sub(1) & 3])]
                        ^ d[2][gb(2, $s[i.wrapping_sub(2) & 3])]
                        ^ d[3][gb(3, $s[i.wrapping_sub(3) & 3])]
                        ^ w[k + $p + i];
                }
            };
        }
        loop {
            k -= 8;
            hd16!(m, s, 4);
            nr2 -= 1;
            if nr2 == 0 {
                break;
            }
            hd16!(s, m, 0);
        }
        let ib = |x: usize| inv[x] as u32;
        let mut dest = [0u32; 4];
        for i in 0..4usize {
            dest[i] = ui32(
                ib(gb(0, m[i & 3])),
                ib(gb(1, m[i.wrapping_sub(1) & 3])),
                ib(gb(2, m[i.wrapping_sub(2) & 3])),
                ib(gb(3, m[i.wrapping_sub(3) & 3])),
            ) ^ w[k + i];
        }
        dest
    }

    /// Encrypts one block in ECB mode (encryption key schedule required).
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        let src = load4(block);
        store4(block, &self.encode(&src));
    }

    /// Decrypts one block in ECB mode (decryption key schedule required).
    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        let src = load4(block);
        store4(block, &self.decode(&src));
    }
}

#[inline(always)]
fn load4(b: &[u8]) -> [u32; 4] {
    [
        u32::from_le_bytes(b[0..4].try_into().unwrap()),
        u32::from_le_bytes(b[4..8].try_into().unwrap()),
        u32::from_le_bytes(b[8..12].try_into().unwrap()),
        u32::from_le_bytes(b[12..16].try_into().unwrap()),
    ]
}

#[inline(always)]
fn store4(b: &mut [u8], v: &[u32; 4]) {
    for i in 0..4 {
        b[i * 4..i * 4 + 4].copy_from_slice(&v[i].to_le_bytes());
    }
}

/// `AES_CODE_FUNC`: processes `data.len() / 16` blocks.
pub type AesCodeFn = fn(&mut AesState, &mut [u8]);

/// `AesCbc_Encode` (table code).
pub fn aes_cbc_encode_sw(p: &mut AesState, data: &mut [u8]) {
    for blk in data.as_chunks_mut::<AES_BLOCK_SIZE>().0 {
        let d = load4(blk);
        let x = [p.iv[0] ^ d[0], p.iv[1] ^ d[1], p.iv[2] ^ d[2], p.iv[3] ^ d[3]];
        p.iv = p.encode(&x);
        store4(blk, &p.iv);
    }
}

/// `AesCbc_Decode` (table code).
pub fn aes_cbc_decode_sw(p: &mut AesState, data: &mut [u8]) {
    for blk in data.as_chunks_mut::<AES_BLOCK_SIZE>().0 {
        let inp = load4(blk);
        let out = p.decode(&inp);
        store4(blk, &[p.iv[0] ^ out[0], p.iv[1] ^ out[1], p.iv[2] ^ out[2], p.iv[3] ^ out[3]]);
        p.iv = inp;
    }
}

/// `AesCtr_Code` (table code): the counter (64-bit little-endian in iv[0..2]) is incremented
/// before each block is encrypted.
pub fn aes_ctr_code_sw(p: &mut AesState, data: &mut [u8]) {
    for blk in data.as_chunks_mut::<AES_BLOCK_SIZE>().0 {
        p.iv[0] = p.iv[0].wrapping_add(1);
        if p.iv[0] == 0 {
            p.iv[1] = p.iv[1].wrapping_add(1);
        }
        let temp = p.encode(&p.iv);
        let d = load4(blk);
        store4(blk, &[d[0] ^ temp[0], d[1] ^ temp[1], d[2] ^ temp[2], d[3] ^ temp[3]]);
    }
}

#[cfg(target_arch = "aarch64")]
mod hw {
    use super::{AES_BLOCK_SIZE, AesState};
    use core::arch::aarch64::*;

    #[inline(always)]
    unsafe fn rk(p: &AesState, i: usize) -> uint8x16_t {
        debug_assert!(i < 15);
        // SAFETY: keys holds 60 words = 15 round keys; i < 15. Words are LE so bytes are the
        // standard AES round-key byte order.
        unsafe { vld1q_u8((p.keys.as_ptr() as *const u8).add(i * 16)) }
    }

    #[inline(always)]
    unsafe fn load_iv(p: &AesState) -> uint8x16_t {
        debug_assert_eq!(core::mem::size_of_val(&p.iv), 16);
        // SAFETY: iv is 16 bytes.
        unsafe { vld1q_u8(p.iv.as_ptr() as *const u8) }
    }

    #[inline(always)]
    unsafe fn store_iv(p: &mut AesState, v: uint8x16_t) {
        debug_assert_eq!(core::mem::size_of_val(&p.iv), 16);
        // SAFETY: iv is 16 bytes.
        unsafe { vst1q_u8(p.iv.as_mut_ptr() as *mut u8, v) }
    }

    /// `AesCbc_Encode_HW`.
    #[target_feature(enable = "aes")]
    pub unsafe fn aes_cbc_encode_hw(p: &mut AesState, data: &mut [u8]) {
        let n = data.len() / AES_BLOCK_SIZE;
        if n == 0 {
            return;
        }
        let nr2 = p.num_rounds2 as usize;
        debug_assert!(2 * nr2 < 15 && n * AES_BLOCK_SIZE <= data.len());
        // SAFETY: round key indices are < 2 * nr2 + 1 <= 15; data accesses are within n blocks.
        unsafe {
            let mut m = load_iv(p);
            let (k0, k1, k2, k3, k4, k5) = (rk(p, 0), rk(p, 1), rk(p, 2), rk(p, 3), rk(p, 4), rk(p, 5));
            let (k6, k7) = if nr2 >= 6 { (rk(p, 6), rk(p, 7)) } else { (k0, k0) };
            let (k8, k9) = if nr2 >= 7 { (rk(p, 8), rk(p, 9)) } else { (k0, k0) };
            let w = nr2 * 2;
            let (kz4, kz3, kz2, kz1, kz0) = (rk(p, w - 4), rk(p, w - 3), rk(p, w - 2), rk(p, w - 1), rk(p, w));
            let mut d = data.as_mut_ptr();
            for _ in 0..n {
                m = veorq_u8(m, vld1q_u8(d));
                m = vaesmcq_u8(vaeseq_u8(m, k0));
                m = vaesmcq_u8(vaeseq_u8(m, k1));
                m = vaesmcq_u8(vaeseq_u8(m, k2));
                m = vaesmcq_u8(vaeseq_u8(m, k3));
                m = vaesmcq_u8(vaeseq_u8(m, k4));
                m = vaesmcq_u8(vaeseq_u8(m, k5));
                if nr2 >= 6 {
                    m = vaesmcq_u8(vaeseq_u8(m, k6));
                    m = vaesmcq_u8(vaeseq_u8(m, k7));
                    if nr2 != 6 {
                        m = vaesmcq_u8(vaeseq_u8(m, k8));
                        m = vaesmcq_u8(vaeseq_u8(m, k9));
                    }
                }
                m = vaesmcq_u8(vaeseq_u8(m, kz4));
                m = vaesmcq_u8(vaeseq_u8(m, kz3));
                m = vaesmcq_u8(vaeseq_u8(m, kz2));
                m = vaeseq_u8(m, kz1);
                m = veorq_u8(m, kz0);
                vst1q_u8(d, m);
                d = d.add(AES_BLOCK_SIZE);
            }
            store_iv(p, m);
        }
    }

    const NUM_WAYS: usize = 8;

    /// `AesCbc_Decode_HW` (8-way interleaved).
    #[target_feature(enable = "aes")]
    pub unsafe fn aes_cbc_decode_hw(p: &mut AesState, data: &mut [u8]) {
        let n = data.len() / AES_BLOCK_SIZE;
        let nr = p.num_rounds2 as usize * 2;
        debug_assert!(nr <= 14 && n * AES_BLOCK_SIZE <= data.len());
        // SAFETY: key indices <= nr <= 14; block pointers stay within the n blocks of data.
        unsafe {
            let mut keys = [vdupq_n_u8(0); 15];
            for (i, k) in keys.iter_mut().enumerate().take(nr + 1) {
                *k = rk(p, i);
            }
            let mut iv = load_iv(p);
            let mut d = data.as_mut_ptr();
            let mut rem = n;
            while rem >= NUM_WAYS {
                let mut m = [vdupq_n_u8(0); NUM_WAYS];
                for (j, mj) in m.iter_mut().enumerate() {
                    *mj = vld1q_u8(d.add(j * 16));
                }
                let mut r = nr;
                while r > 1 {
                    let k = keys[r];
                    for mj in m.iter_mut() {
                        *mj = vaesimcq_u8(vaesdq_u8(*mj, k));
                    }
                    r -= 1;
                }
                let k1 = keys[1];
                let k0 = keys[0];
                for mj in m.iter_mut() {
                    *mj = veorq_u8(vaesdq_u8(*mj, k1), k0);
                }
                m[0] = veorq_u8(m[0], iv);
                for (j, mj) in m.iter_mut().enumerate().skip(1) {
                    *mj = veorq_u8(*mj, vld1q_u8(d.add((j - 1) * 16)));
                }
                iv = vld1q_u8(d.add((NUM_WAYS - 1) * 16));
                for (j, mj) in m.iter().enumerate() {
                    vst1q_u8(d.add(j * 16), *mj);
                }
                d = d.add(NUM_WAYS * 16);
                rem -= NUM_WAYS;
            }
            while rem != 0 {
                let c = vld1q_u8(d);
                let mut m = c;
                let mut r = nr;
                while r > 1 {
                    m = vaesimcq_u8(vaesdq_u8(m, keys[r]));
                    r -= 1;
                }
                m = veorq_u8(vaesdq_u8(m, keys[1]), keys[0]);
                m = veorq_u8(m, iv);
                iv = c;
                vst1q_u8(d, m);
                d = d.add(16);
                rem -= 1;
            }
            store_iv(p, iv);
        }
    }

    /// `AesCtr_Code_HW` (8-way interleaved; 64-bit counter in the low half, as `vaddq_u64`).
    #[target_feature(enable = "aes")]
    pub unsafe fn aes_ctr_code_hw(p: &mut AesState, data: &mut [u8]) {
        let n = data.len() / AES_BLOCK_SIZE;
        let nr = p.num_rounds2 as usize * 2;
        debug_assert!(nr <= 14 && n * AES_BLOCK_SIZE <= data.len());
        // SAFETY: key indices <= nr <= 14; block pointers stay within the n blocks of data.
        unsafe {
            let mut keys = [vdupq_n_u8(0); 15];
            for (i, k) in keys.iter_mut().enumerate().take(nr + 1) {
                *k = rk(p, i);
            }
            let mut ctr = vreinterpretq_u64_u8(load_iv(p));
            let one = vsetq_lane_u64::<0>(1, vdupq_n_u64(0));
            let mut d = data.as_mut_ptr();
            let mut rem = n;
            while rem >= NUM_WAYS {
                let mut m = [vdupq_n_u8(0); NUM_WAYS];
                for mj in m.iter_mut() {
                    ctr = vaddq_u64(ctr, one);
                    *mj = vreinterpretq_u8_u64(ctr);
                }
                for &k in keys.iter().take(nr - 1) {
                    for mj in m.iter_mut() {
                        *mj = vaesmcq_u8(vaeseq_u8(*mj, k));
                    }
                }
                let ka = keys[nr - 1];
                let kb = keys[nr];
                for (j, mj) in m.iter().enumerate() {
                    let ks = veorq_u8(vaeseq_u8(*mj, ka), kb);
                    let pd = d.add(j * 16);
                    vst1q_u8(pd, veorq_u8(vld1q_u8(pd), ks));
                }
                d = d.add(NUM_WAYS * 16);
                rem -= NUM_WAYS;
            }
            while rem != 0 {
                ctr = vaddq_u64(ctr, one);
                let mut m = vreinterpretq_u8_u64(ctr);
                for &k in keys.iter().take(nr - 1) {
                    m = vaesmcq_u8(vaeseq_u8(m, k));
                }
                m = veorq_u8(vaeseq_u8(m, keys[nr - 1]), keys[nr]);
                vst1q_u8(d, veorq_u8(vld1q_u8(d), m));
                d = d.add(16);
                rem -= 1;
            }
            store_iv(p, vreinterpretq_u8_u64(ctr));
        }
    }
}

#[cfg(target_arch = "aarch64")]
fn cbc_enc_hw(p: &mut AesState, d: &mut [u8]) {
    debug_assert!(std::arch::is_aarch64_feature_detected!("aes"));
    // SAFETY: selected only after runtime detection of the `aes` feature.
    unsafe { hw::aes_cbc_encode_hw(p, d) }
}
#[cfg(target_arch = "aarch64")]
fn cbc_dec_hw(p: &mut AesState, d: &mut [u8]) {
    debug_assert!(std::arch::is_aarch64_feature_detected!("aes"));
    // SAFETY: selected only after runtime detection of the `aes` feature.
    unsafe { hw::aes_cbc_decode_hw(p, d) }
}
#[cfg(target_arch = "aarch64")]
fn ctr_hw(p: &mut AesState, d: &mut [u8]) {
    debug_assert!(std::arch::is_aarch64_feature_detected!("aes"));
    // SAFETY: selected only after runtime detection of the `aes` feature.
    unsafe { hw::aes_ctr_code_hw(p, d) }
}

/// `CPU_IsSupported_AES()`.
pub fn aes_hw_supported() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        false
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    CbcEnc,
    CbcDec,
    Ctr,
}

/// `SetFunctions(algo)`: 0 = default (fastest), 1 = table code, 2 = hardware.
fn code_func(mode: Mode, algo: u32) -> Option<AesCodeFn> {
    let sw: AesCodeFn = match mode {
        Mode::CbcEnc => aes_cbc_encode_sw,
        Mode::CbcDec => aes_cbc_decode_sw,
        Mode::Ctr => aes_ctr_code_sw,
    };
    #[allow(unused_mut, unused_assignments)]
    let mut hw: Option<AesCodeFn> = None;
    #[cfg(target_arch = "aarch64")]
    if aes_hw_supported() {
        hw = Some(match mode {
            Mode::CbcEnc => cbc_enc_hw,
            Mode::CbcDec => cbc_dec_hw,
            Mode::Ctr => ctr_hw,
        });
    }
    match algo {
        0 => Some(hw.unwrap_or(sw)),
        1 => Some(sw),
        2 => hw,
        _ => None,
    }
}

/// `CAesCoder` with its CBC / CTR specialisations.
#[derive(Clone)]
struct AesCoder {
    key_is_set: bool,
    /// Required key size in bytes (0 = any of 16/24/32).
    key_size: usize,
    mode: Mode,
    ctr_pos: usize,
    code_func: AesCodeFn,
    aes: Box<AesState>,
    iv: [u8; 16],
    /// Keystream buffer for partial CTR blocks (`Aes() + AES_NUM_IVMRK_WORDS` in 7-Zip).
    ctr_buf: [u8; 16],
}

impl AesCoder {
    fn new(mode: Mode, key_size: usize) -> Self {
        AesCoder {
            key_is_set: false,
            key_size,
            mode,
            ctr_pos: 0,
            code_func: code_func(mode, 0).unwrap(),
            aes: Box::default(),
            iv: [0; 16],
            ctr_buf: [0; 16],
        }
    }

    fn set_key(&mut self, key: &[u8]) -> Result<()> {
        let size = key.len();
        if size & 7 != 0 || !(16..=32).contains(&size) {
            return Err(SzError::InvalidArg(format!("bad AES key size {size}")));
        }
        if self.key_size != 0 && size != self.key_size {
            return Err(SzError::InvalidArg(format!("AES key size must be {}", self.key_size)));
        }
        match self.mode {
            Mode::CbcDec => self.aes.set_key_dec(key),
            _ => self.aes.set_key_enc(key),
        }
        self.key_is_set = true;
        Ok(())
    }

    fn init(&mut self) -> Result<()> {
        self.ctr_pos = 0;
        let iv = self.iv;
        self.aes.set_iv_bytes(&iv);
        if self.key_is_set { Ok(()) } else { Err(SzError::InvalidArg("AES key is not set".into())) }
    }

    fn set_iv(&mut self, iv: &[u8; 16]) {
        self.iv = *iv;
        let _ = self.init();
    }

    fn set_algo(&mut self, algo: u32) -> Result<()> {
        if algo > 3 {
            return Err(SzError::Unsupported(format!("AES algo {algo}")));
        }
        match code_func(self.mode, algo) {
            Some(f) => {
                self.code_func = f;
                Ok(())
            }
            None => Err(SzError::Unsupported(format!("AES algo {algo}"))),
        }
    }

    fn set_props(&mut self, props: &CoderProps) -> Result<()> {
        let mut algo = 0u32;
        for (id, v) in props {
            if *id == CoderPropId::DefaultProp {
                match v {
                    PropValue::U32(x) => algo = *x,
                    PropValue::U64(x) if *x <= u32::MAX as u64 => algo = *x as u32,
                    _ => return Err(SzError::InvalidArg("AES algo prop".into())),
                }
            }
        }
        self.set_algo(algo)
    }

    /// `CAesCoder::Filter` (CBC).
    fn filter_cbc(&mut self, data: &mut [u8]) -> usize {
        if !self.key_is_set || data.is_empty() {
            return 0;
        }
        if data.len() < AES_BLOCK_SIZE {
            // CAesCoder::Filter: ask the caller for a whole (zero-padded) block.
            return AES_BLOCK_SIZE;
        }
        let n = data.len() & !(AES_BLOCK_SIZE - 1);
        (self.code_func)(&mut self.aes, &mut data[..n]);
        n
    }

    /// `CAesCtrCoder::Filter`.
    fn filter_ctr(&mut self, data: &mut [u8]) -> usize {
        if !self.key_is_set || data.is_empty() {
            return 0;
        }
        if self.ctr_pos != 0 {
            let mut num = 0;
            for i in self.ctr_pos..AES_BLOCK_SIZE {
                if num == data.len() {
                    self.ctr_pos = i;
                    return num;
                }
                data[num] ^= self.ctr_buf[i];
                num += 1;
            }
            self.ctr_pos = 0;
            return num;
        }
        if data.len() < AES_BLOCK_SIZE {
            let size = data.len();
            self.ctr_buf = [0; 16];
            self.ctr_buf[..size].copy_from_slice(data);
            let mut b = self.ctr_buf;
            (self.code_func)(&mut self.aes, &mut b);
            self.ctr_buf = b;
            data.copy_from_slice(&self.ctr_buf[..size]);
            // ctr_buf now holds plaintext ^ keystream for [..size]; keep the raw keystream for the
            // following bytes of this block (bytes [size..] were zero, so they are keystream).
            self.ctr_pos = size;
            return size;
        }
        let n = data.len() & !(AES_BLOCK_SIZE - 1);
        (self.code_func)(&mut self.aes, &mut data[..n]);
        n
    }
}

macro_rules! aes_filter_type {
    ($name:ident, $mode:expr, $filter:ident, $doc:expr) => {
        #[doc = $doc]
        #[derive(Clone)]
        pub struct $name {
            c: AesCoder,
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl $name {
            /// Any key size (16, 24 or 32 bytes) accepted.
            pub fn new() -> Self {
                $name { c: AesCoder::new($mode, 0) }
            }
            /// Only `key_size` bytes accepted (`CAesCoder(keySize)`).
            pub fn with_key_size(key_size: usize) -> Self {
                $name { c: AesCoder::new($mode, key_size) }
            }
            /// `SetKeySize`.
            pub fn set_key_size(&mut self, key_size: usize) {
                self.c.key_size = key_size;
            }
            /// `ICryptoProperties::SetKey`: 16, 24 or 32 bytes.
            pub fn set_key(&mut self, key: &[u8]) -> Result<()> {
                self.c.set_key(key)
            }
            /// `ICryptoProperties::SetInitVector` (also re-initializes the chaining state).
            pub fn set_iv(&mut self, iv: &[u8; 16]) {
                self.c.set_iv(iv)
            }
            /// Selects the implementation: 0 = default, 1 = table code, 2 = ARMv8 hardware.
            pub fn set_algo(&mut self, algo: u32) -> Result<()> {
                self.c.set_algo(algo)
            }
            /// Current chaining value / counter.
            pub fn current_iv(&self) -> [u8; 16] {
                self.c.aes.iv_bytes()
            }
        }

        impl Filter for $name {
            fn init(&mut self) -> Result<()> {
                self.c.init()
            }
            fn filter(&mut self, data: &mut [u8]) -> usize {
                self.c.$filter(data)
            }
            fn set_props(&mut self, props: &CoderProps) -> Result<()> {
                self.c.set_props(props)
            }
        }
    };
}

aes_filter_type!(
    AesCbcEncoder,
    Mode::CbcEnc,
    filter_cbc,
    "AES-CBC encoder (`CAesCbcEncoder`). `filter` processes whole 16-byte blocks; given 1..15 bytes it \
     returns 16 (\"need a whole block\") like 7-Zip, so drivers zero-pad the last block."
);
aes_filter_type!(AesCbcDecoder, Mode::CbcDec, filter_cbc, "AES-CBC decoder (`CAesCbcDecoder`). Same block rules as [`AesCbcEncoder`].");
aes_filter_type!(
    AesCtr,
    Mode::Ctr,
    filter_ctr,
    "AES-CTR coder (`CAesCtrCoder`), encryption == decryption. The 16-byte IV is the initial \
     counter block: its first 8 bytes are a little-endian 64-bit counter that is incremented \
     *before* each block is encrypted (WinZip AES: IV = 0 -> first counter block is 1). A final \
     partial block is supported (and continued by later calls, as in 7-Zip)."
);

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn fips197_ecb() {
        let pt: [u8; 16] = unhex("00112233445566778899aabbccddeeff").try_into().unwrap();
        for (key, ct) in [
            ("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"),
            ("000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191"),
            ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "8ea2b7ca516745bfeafc49904b496089"),
        ] {
            let key = unhex(key);
            let mut st = AesState::default();
            st.set_key_enc(&key);
            let mut b = pt;
            st.encrypt_block(&mut b);
            assert_eq!(b.to_vec(), unhex(ct));
            let mut sd = AesState::default();
            sd.set_key_dec(&key);
            sd.decrypt_block(&mut b);
            assert_eq!(b, pt);
            // CBC with zero IV over one block == ECB; check every implementation
            for algo in [1u32, 2] {
                let mut e = AesCbcEncoder::new();
                if e.set_algo(algo).is_err() {
                    continue;
                }
                e.set_key(&key).unwrap();
                e.set_iv(&[0; 16]);
                let mut x = pt;
                assert_eq!(e.filter(&mut x), 16);
                assert_eq!(x.to_vec(), unhex(ct));
                let mut d = AesCbcDecoder::new();
                d.set_algo(algo).unwrap();
                d.set_key(&key).unwrap();
                d.set_iv(&[0; 16]);
                assert_eq!(d.filter(&mut x), 16);
                assert_eq!(x, pt);
            }
        }
    }

    #[test]
    fn sp800_38a_cbc() {
        // NIST SP 800-38A F.2.5 (CBC-AES256.Encrypt)
        let key = unhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        let iv: [u8; 16] = unhex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let pt = unhex(concat!(
            "6bc1bee22e409f96e93d7e117393172a",
            "ae2d8a571e03ac9c9eb76fac45af8e51",
            "30c81c46a35ce411e5fbc1191a0a52ef",
            "f69f2445df4f9b17ad2b417be66c3710"
        ));
        let ct = unhex(concat!(
            "f58c4c04d6e5f1ba779eabfb5f7bfbd6",
            "9cfc4e967edb808d679f777bc6702c7d",
            "39f23369a9d9bacfa530e26304231461",
            "b2eb05e2c39be9fcda6c19078c6a9d1b"
        ));
        for algo in [1u32, 2] {
            let mut e = AesCbcEncoder::new();
            if e.set_algo(algo).is_err() {
                continue;
            }
            e.set_key(&key).unwrap();
            e.set_iv(&iv);
            let mut x = pt.clone();
            assert_eq!(e.filter(&mut x), 64);
            assert_eq!(x, ct);
            let mut d = AesCbcDecoder::new();
            d.set_algo(algo).unwrap();
            d.set_key(&key).unwrap();
            d.set_iv(&iv);
            assert_eq!(d.filter(&mut x[..32]), 32);
            assert_eq!(d.filter(&mut x[32..]), 32);
            assert_eq!(x, pt);
        }
    }

    #[test]
    fn ctr_sw_hw_agree_and_partial_blocks() {
        let key = [0x42u8; 32];
        let mut iv = [0u8; 16];
        iv[0] = 0xFE;
        iv[1..8].fill(0xFF); // exercise 64-bit carry
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
        let mut out_sw = data.clone();
        let mut sw = AesCtr::new();
        sw.set_algo(1).unwrap();
        sw.set_key(&key).unwrap();
        sw.set_iv(&iv);
        assert_eq!(sw.filter(&mut out_sw), 992);
        assert_eq!(sw.filter(&mut out_sw[992..]), 8);
        let mut out = data.clone();
        let mut c = AesCtr::new();
        c.set_key(&key).unwrap();
        c.set_iv(&iv);
        // odd chunking: 5 bytes partial, then the rest of that block, then bulk
        let mut pos = 0;
        let mut step = 5;
        while pos < out.len() {
            let n = step.min(out.len() - pos);
            let done = c.filter(&mut out[pos..pos + n]);
            assert!(done > 0);
            pos += done;
            step = if step == 5 { 160 } else { 5 };
        }
        assert_eq!(out, out_sw);
        // decrypting == encrypting
        let mut back = out.clone();
        let mut c2 = AesCtr::new();
        c2.set_key(&key).unwrap();
        c2.set_iv(&iv);
        let n = c2.filter(&mut back);
        c2.filter(&mut back[n..]);
        assert_eq!(back, data);
    }

    #[test]
    fn cbc_bulk_sw_hw_agree() {
        let key: Vec<u8> = (0..24u8).collect();
        let iv = [9u8; 16];
        let data: Vec<u8> = (0..16 * 37u32).map(|i| (i * 31 + 5) as u8).collect();
        let mut a = data.clone();
        let mut e = AesCbcEncoder::new();
        e.set_algo(1).unwrap();
        e.set_key(&key).unwrap();
        e.set_iv(&iv);
        e.filter(&mut a);
        let mut b = data.clone();
        let mut e2 = AesCbcEncoder::new();
        e2.set_key(&key).unwrap();
        e2.set_iv(&iv);
        e2.filter(&mut b);
        assert_eq!(a, b);
        let mut d = AesCbcDecoder::new();
        d.set_key(&key).unwrap();
        d.set_iv(&iv);
        d.filter(&mut b);
        assert_eq!(b, data);
        let mut d2 = AesCbcDecoder::new();
        d2.set_algo(1).unwrap();
        d2.set_key(&key).unwrap();
        d2.set_iv(&iv);
        d2.filter(&mut a);
        assert_eq!(a, data);
    }
}
