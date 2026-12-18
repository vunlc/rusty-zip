//! Port of 7z2606-src/C/Sha512.c, 7z2606-src/C/Sha512Opt.c (ARMv8.2 SHA512 path).
//! Covers SHA-512, SHA-384, SHA-512/256 and SHA-512/224 (selected by digest size).

pub const SHA512_NUM_BLOCK_WORDS: usize = 16;
pub const SHA512_NUM_DIGEST_WORDS: usize = 8;
pub const SHA512_BLOCK_SIZE: usize = 128;
pub const SHA512_DIGEST_SIZE: usize = 64;
pub const SHA512_384_DIGEST_SIZE: usize = 48;
pub const SHA512_256_DIGEST_SIZE: usize = 32;
pub const SHA512_224_DIGEST_SIZE: usize = 28;

pub const SHA512_ALGO_DEFAULT: u32 = 0;
pub const SHA512_ALGO_SW: u32 = 1;
pub const SHA512_ALGO_HW: u32 = 2;

/// `SHA512_FUNC_UPDATE_BLOCKS`: `data.len()` is a multiple of 128.
pub type Sha512UpdateBlocksFn = fn(&mut [u64; 8], &[u8]);

static SHA512_INIT_ARRAYS: [[u64; 8]; 4] = [
    [
        0x8c3d37c819544da2,
        0x73e1996689dcd4d6,
        0x1dfab7ae32ff9c82,
        0x679dd514582f9fcf,
        0x0f6d2b697bd44da8,
        0x77e36f7304c48942,
        0x3f9d85a86a1d36c8,
        0x1112e6ad91d692a1,
    ],
    [
        0x22312194fc2bf72c,
        0x9f555fa3c84c64c2,
        0x2393b86b6f53b151,
        0x963877195940eabd,
        0x96283ee2a88effe3,
        0xbe5e1e2553863992,
        0x2b0199fc2c85b8aa,
        0x0eb72ddc81c52ca2,
    ],
    [
        0xcbbb9d5dc1059ed8,
        0x629a292a367cd507,
        0x9159015a3070dd17,
        0x152fecd8f70e5939,
        0x67332667ffc00b31,
        0x8eb44a8768581511,
        0xdb0c2e0d64f98fa7,
        0x47b5481dbefa4fa4,
    ],
    [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ],
];

/// `SHA512_K_ARRAY`.
#[repr(align(64))]
struct KArr([u64; 80]);
static K: KArr = KArr([
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
]);

#[inline(always)]
fn big_s0(x: u64) -> u64 {
    x.rotate_right(28) ^ x.rotate_right(34) ^ x.rotate_right(39)
}
#[inline(always)]
fn big_s1(x: u64) -> u64 {
    x.rotate_right(14) ^ x.rotate_right(18) ^ x.rotate_right(41)
}
#[inline(always)]
fn s0(x: u64) -> u64 {
    x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7)
}
#[inline(always)]
fn s1(x: u64) -> u64 {
    x.rotate_right(19) ^ x.rotate_right(61) ^ (x >> 6)
}
#[inline(always)]
fn ch(x: u64, y: u64, z: u64) -> u64 {
    z ^ (x & (y ^ z))
}
#[inline(always)]
fn maj(x: u64, y: u64, z: u64) -> u64 {
    (x & y) | (z & (x | y))
}

macro_rules! t8 {
    ($a:ident,$b:ident,$c:ident,$d:ident,$e:ident,$f:ident,$g:ident,$h:ident, $w:ident, $i:expr) => {
        $h = $h.wrapping_add(big_s1($e)).wrapping_add(ch($e, $f, $g)).wrapping_add(K.0[$i]).wrapping_add($w[$i]);
        $d = $d.wrapping_add($h);
        $h = $h.wrapping_add(big_s0($a)).wrapping_add(maj($a, $b, $c));
    };
}

macro_rules! r8 {
    ($a:ident,$b:ident,$c:ident,$d:ident,$e:ident,$f:ident,$g:ident,$h:ident, $w:ident, $i:expr) => {
        t8!($a, $b, $c, $d, $e, $f, $g, $h, $w, $i);
        t8!($h, $a, $b, $c, $d, $e, $f, $g, $w, $i + 1);
        t8!($g, $h, $a, $b, $c, $d, $e, $f, $w, $i + 2);
        t8!($f, $g, $h, $a, $b, $c, $d, $e, $w, $i + 3);
        t8!($e, $f, $g, $h, $a, $b, $c, $d, $w, $i + 4);
        t8!($d, $e, $f, $g, $h, $a, $b, $c, $w, $i + 5);
        t8!($c, $d, $e, $f, $g, $h, $a, $b, $w, $i + 6);
        t8!($b, $c, $d, $e, $f, $g, $h, $a, $w, $i + 7);
    };
}

/// `Sha512_UpdateBlocks` (software).
pub fn sha512_update_blocks_sw(state: &mut [u64; 8], data: &[u8]) {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for block in data.as_chunks::<SHA512_BLOCK_SIZE>().0 {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes(block[i * 8..i * 8 + 8].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = w[i - 16].wrapping_add(s1(w[i - 2])).wrapping_add(w[i - 7]).wrapping_add(s0(w[i - 15]));
        }
        let mut j = 0;
        while j < 80 {
            r8!(a, b, c, d, e, f, g, h, w, j);
            j += 8;
        }
        a = a.wrapping_add(state[0]);
        b = b.wrapping_add(state[1]);
        c = c.wrapping_add(state[2]);
        d = d.wrapping_add(state[3]);
        e = e.wrapping_add(state[4]);
        f = f.wrapping_add(state[5]);
        g = g.wrapping_add(state[6]);
        h = h.wrapping_add(state[7]);
        *state = [a, b, c, d, e, f, g, h];
    }
}

#[cfg(target_arch = "aarch64")]
mod hw {
    use super::K;
    use core::arch::aarch64::*;

    /// `Sha512_UpdateBlocks_HW` (ARMv8.2-SHA512) from Sha512Opt.c.
    ///
    /// # Safety
    /// CPU must support the `sha3` feature (FEAT_SHA512 + FEAT_SHA3).
    #[target_feature(enable = "sha3")]
    pub unsafe fn sha512_update_blocks_hw(state: &mut [u64; 8], data: &[u8]) {
        debug_assert!(data.len().is_multiple_of(128));
        // SAFETY: loads/stores stay within `state` (8 words), `K` (80 words) and 128-byte blocks.
        unsafe {
            let sp = state.as_mut_ptr();
            let mut a0 = vld1q_u64(sp);
            let mut a1 = vld1q_u64(sp.add(2));
            let mut a2 = vld1q_u64(sp.add(4));
            let mut a3 = vld1q_u64(sp.add(6));
            let mut t: uint64x2_t;
            let (mut m0, mut m1, mut m2, mut m3, mut m4, mut m5, mut m6, mut m7): (
                uint64x2_t,
                uint64x2_t,
                uint64x2_t,
                uint64x2_t,
                uint64x2_t,
                uint64x2_t,
                uint64x2_t,
                uint64x2_t,
            );

            macro_rules! nn {
                ($m0:ident,$m1:ident,$m4:ident,$m5:ident,$m7:ident) => {};
            }
            macro_rules! sm {
                ($m0:ident,$m1:ident,$m4:ident,$m5:ident,$m7:ident) => {
                    $m0 = vsha512su1q_u64(vsha512su0q_u64($m0, $m1), $m7, vextq_u64::<1>($m4, $m5));
                };
            }
            macro_rules! r2 {
                ($k:expr, $m0:ident,$m1:ident,$m2:ident,$m3:ident,$m4:ident,$m5:ident,$m6:ident,$m7:ident,
                 $a0:ident,$a1:ident,$a2:ident,$a3:ident, $op:ident) => {
                    $op!($m0, $m1, $m4, $m5, $m7);
                    t = vaddq_u64($m0, vld1q_u64($k));
                    t = vaddq_u64(vextq_u64::<1>(t, t), $a3);
                    t = vsha512hq_u64(t, vextq_u64::<1>($a2, $a3), vextq_u64::<1>($a1, $a2));
                    $a3 = vsha512h2q_u64(t, $a1, $a0);
                    $a1 = vaddq_u64($a1, t);
                };
            }
            macro_rules! r8 {
                ($k:expr, $m0:ident,$m1:ident,$m2:ident,$m3:ident,$m4:ident,$m5:ident,$m6:ident,$m7:ident, $op:ident) => {
                    r2!(($k).add(0), $m0, $m1, $m2, $m3, $m4, $m5, $m6, $m7, a0, a1, a2, a3, $op);
                    r2!(($k).add(2), $m1, $m2, $m3, $m4, $m5, $m6, $m7, $m0, a3, a0, a1, a2, $op);
                    r2!(($k).add(4), $m2, $m3, $m4, $m5, $m6, $m7, $m0, $m1, a2, a3, a0, a1, $op);
                    r2!(($k).add(6), $m3, $m4, $m5, $m6, $m7, $m0, $m1, $m2, a1, a2, a3, a0, $op);
                };
            }
            macro_rules! r16 {
                ($k:expr, $op:ident) => {
                    r8!(($k).add(0), m0, m1, m2, m3, m4, m5, m6, m7, $op);
                    r8!(($k).add(8), m4, m5, m6, m7, m0, m1, m2, m3, $op);
                };
            }

            let kp = K.0.as_ptr();
            for block in data.as_chunks::<128>().0 {
                let p = block.as_ptr();
                m0 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(p)));
                m1 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(p.add(16))));
                m2 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(p.add(32))));
                m3 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(p.add(48))));
                m4 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(p.add(64))));
                m5 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(p.add(80))));
                m6 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(p.add(96))));
                m7 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(p.add(112))));
                let (a0_save, a1_save, a2_save, a3_save) = (a0, a1, a2, a3);

                r16!(kp, nn);
                let mut k_ptr = kp.add(16);
                for _ in 0..4 {
                    r16!(k_ptr, sm);
                    k_ptr = k_ptr.add(16);
                }

                a0 = vaddq_u64(a0, a0_save);
                a1 = vaddq_u64(a1, a1_save);
                a2 = vaddq_u64(a2, a2_save);
                a3 = vaddq_u64(a3, a3_save);
            }
            vst1q_u64(sp, a0);
            vst1q_u64(sp.add(2), a1);
            vst1q_u64(sp.add(4), a2);
            vst1q_u64(sp.add(6), a3);
        }
    }
}

#[cfg(target_arch = "aarch64")]
fn sha512_hw_safe(state: &mut [u64; 8], data: &[u8]) {
    debug_assert!(std::arch::is_aarch64_feature_detected!("sha3"));
    // SAFETY: selected only after runtime detection of the `sha3` feature.
    unsafe { hw::sha512_update_blocks_hw(state, data) }
}

fn funcs() -> (Sha512UpdateBlocksFn, Option<Sha512UpdateBlocksFn>) {
    static F: std::sync::OnceLock<(Sha512UpdateBlocksFn, Option<Sha512UpdateBlocksFn>)> = std::sync::OnceLock::new();
    *F.get_or_init(|| {
        #[allow(unused_mut)]
        let mut hw: Option<Sha512UpdateBlocksFn> = None;
        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("sha3") {
            hw = Some(sha512_hw_safe);
        }
        (hw.unwrap_or(sha512_update_blocks_sw), hw)
    })
}

/// `CSha512` with its digest size (64 = SHA-512, 48 = SHA-384, 32 = SHA-512/256, 28 = SHA-512/224).
#[derive(Clone)]
pub struct Sha512 {
    func: Sha512UpdateBlocksFn,
    count: u64,
    digest_size: usize,
    state: [u64; 8],
    buffer: [u8; SHA512_BLOCK_SIZE],
}

impl Default for Sha512 {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for Sha512 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sha512").field("digest_size", &self.digest_size).field("count", &self.count).finish()
    }
}

impl Sha512 {
    /// SHA-512.
    pub fn new() -> Self {
        Self::with_digest_size(SHA512_DIGEST_SIZE)
    }

    /// `Sha512_Init(p, digestSize)`; `digest_size` is 28, 32, 48 or 64.
    pub fn with_digest_size(digest_size: usize) -> Self {
        assert!(matches!(digest_size, 28 | 32 | 48 | 64), "bad SHA-512 digest size");
        Sha512 { func: funcs().0, count: 0, digest_size, state: SHA512_INIT_ARRAYS[(digest_size >> 4) - 1], buffer: [0; SHA512_BLOCK_SIZE] }
    }

    pub fn digest_size(&self) -> usize {
        self.digest_size
    }

    /// `Sha512_SetFunction`.
    pub fn set_function(&mut self, algo: u32) -> bool {
        let (def, hw) = funcs();
        self.func = match algo {
            SHA512_ALGO_DEFAULT => def,
            SHA512_ALGO_SW => sha512_update_blocks_sw,
            SHA512_ALGO_HW => match hw {
                Some(f) => f,
                None => return false,
            },
            _ => return false,
        };
        true
    }

    /// `Sha512_InitState`.
    pub fn reset(&mut self) {
        self.count = 0;
        self.state = SHA512_INIT_ARRAYS[(self.digest_size >> 4) - 1];
    }

    /// `Sha512_Update`.
    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let pos = (self.count as usize) & (SHA512_BLOCK_SIZE - 1);
        let num = SHA512_BLOCK_SIZE - pos;
        self.count += data.len() as u64;
        if num > data.len() {
            self.buffer[pos..pos + data.len()].copy_from_slice(data);
            return;
        }
        if pos != 0 {
            self.buffer[pos..].copy_from_slice(&data[..num]);
            data = &data[num..];
            let b = self.buffer;
            (self.func)(&mut self.state, &b);
        }
        let full = data.len() & !(SHA512_BLOCK_SIZE - 1);
        if full != 0 {
            (self.func)(&mut self.state, &data[..full]);
        }
        let rest = &data[full..];
        self.buffer[..rest.len()].copy_from_slice(rest);
    }

    /// `Sha512_Final`: writes `digest_size()` bytes into `digest` and re-initializes.
    pub fn final_into(&mut self, digest: &mut [u8]) {
        let mut pos = (self.count as usize) & (SHA512_BLOCK_SIZE - 1);
        self.buffer[pos] = 0x80;
        pos += 1;
        if pos > SHA512_BLOCK_SIZE - 16 {
            self.buffer[pos..].fill(0);
            let b = self.buffer;
            (self.func)(&mut self.state, &b);
            pos = 0;
        }
        self.buffer[pos..SHA512_BLOCK_SIZE - 16].fill(0);
        let num_bits = self.count << 3;
        self.buffer[SHA512_BLOCK_SIZE - 16..SHA512_BLOCK_SIZE - 8].fill(0);
        self.buffer[SHA512_BLOCK_SIZE - 8..].copy_from_slice(&num_bits.to_be_bytes());
        let b = self.buffer;
        (self.func)(&mut self.state, &b);
        let ds = self.digest_size;
        let num_words = ds >> 3;
        for i in 0..num_words {
            digest[i * 8..i * 8 + 8].copy_from_slice(&self.state[i].to_be_bytes());
        }
        if ds & 4 != 0 {
            let v = (self.state[num_words] >> 32) as u32;
            digest[num_words * 8..num_words * 8 + 4].copy_from_slice(&v.to_be_bytes());
        }
        self.reset();
    }

    /// SHA-512 digest (only valid for a 64-byte digest size context).
    pub fn finalize(mut self) -> [u8; SHA512_DIGEST_SIZE] {
        let mut d = [0u8; SHA512_DIGEST_SIZE];
        let ds = self.digest_size;
        self.final_into(&mut d[..ds]);
        d
    }

    /// Digest of `digest_size()` bytes.
    pub fn finalize_vec(&mut self) -> Vec<u8> {
        let mut d = vec![0u8; self.digest_size];
        self.final_into(&mut d);
        d
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(d: &[u8]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }
    #[test]
    fn fips180() {
        for algo in [SHA512_ALGO_DEFAULT, SHA512_ALGO_SW, SHA512_ALGO_HW] {
            let h = |ds: usize, d: &[u8]| {
                let mut s = Sha512::with_digest_size(ds);
                if !s.set_function(algo) {
                    assert_eq!(algo, SHA512_ALGO_HW);
                }
                s.update(d);
                hex(&s.finalize_vec())
            };
            assert_eq!(
                h(64, b"abc"),
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
            );
            assert_eq!(h(48, b"abc"), "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
            assert_eq!(h(32, b"abc"), "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23");
            assert_eq!(h(28, b"abc"), "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa");
            let m = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
            assert_eq!(
                h(64, m),
                "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
            );
            assert_eq!(
                h(64, &vec![b'a'; 1_000_000]),
                "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b"
            );
        }
    }
}
