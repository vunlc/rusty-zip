//! Port of 7z2606-src/C/Sha1.c, 7z2606-src/C/Sha1Opt.c (ARMv8 SHA1 path),
//! CPP/7zip/Crypto/Sha1Cls.h.

pub const SHA1_NUM_BLOCK_WORDS: usize = 16;
pub const SHA1_NUM_DIGEST_WORDS: usize = 5;
pub const SHA1_BLOCK_SIZE: usize = 64;
pub const SHA1_DIGEST_SIZE: usize = 20;

/// `SHA1_ALGO_DEFAULT` / `SHA1_ALGO_SW` / `SHA1_ALGO_HW`.
pub const SHA1_ALGO_DEFAULT: u32 = 0;
pub const SHA1_ALGO_SW: u32 = 1;
pub const SHA1_ALGO_HW: u32 = 2;

/// `SHA1_FUNC_UPDATE_BLOCKS`: `data.len()` is a multiple of 64.
pub type Sha1UpdateBlocksFn = fn(&mut [u32; 5], &[u8]);

macro_rules! f0 {
    ($x:expr,$y:expr,$z:expr) => {
        0x5a827999u32.wrapping_add($z ^ ($x & ($y ^ $z)))
    };
}
macro_rules! f1 {
    ($x:expr,$y:expr,$z:expr) => {
        0x6ed9eba1u32.wrapping_add($x ^ $y ^ $z)
    };
}
macro_rules! f2 {
    ($x:expr,$y:expr,$z:expr) => {
        0x8f1bbcdcu32.wrapping_add(($x & $y) | ($z & ($x | $y)))
    };
}
macro_rules! f3 {
    ($x:expr,$y:expr,$z:expr) => {
        0xca62c1d6u32.wrapping_add($x ^ $y ^ $z)
    };
}

/// `T5`: e += fx(b,c,d) + ww + rotl(a,5); b = rotl(b,30)
macro_rules! t5 {
    ($a:ident,$b:ident,$c:ident,$d:ident,$e:ident, $f:ident, $ww:expr) => {
        $e = $e.wrapping_add($f!($b, $c, $d)).wrapping_add($ww).wrapping_add($a.rotate_left(5));
        $b = $b.rotate_left(30);
    };
}

/// `M5` / `R5` with a 5-round register rotation.
macro_rules! r5 {
    ($a:ident,$b:ident,$c:ident,$d:ident,$e:ident, $f:ident, $w:ident, $i:expr) => {
        t5!($a, $b, $c, $d, $e, $f, $w[$i]);
        t5!($e, $a, $b, $c, $d, $f, $w[$i + 1]);
        t5!($d, $e, $a, $b, $c, $f, $w[$i + 2]);
        t5!($c, $d, $e, $a, $b, $f, $w[$i + 3]);
        t5!($b, $c, $d, $e, $a, $f, $w[$i + 4]);
    };
}

/// `Sha1_UpdateBlocks` (software; `Z7_SHA1_BIG_W` variant with an 80-word schedule).
pub fn sha1_update_blocks_sw(state: &mut [u32; 5], data: &[u8]) {
    let [mut a, mut b, mut c, mut d, mut e] = *state;
    for block in data.as_chunks::<SHA1_BLOCK_SIZE>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let mut i = 0;
        while i < 20 {
            r5!(a, b, c, d, e, f0, w, i);
            i += 5;
        }
        while i < 40 {
            r5!(a, b, c, d, e, f1, w, i);
            i += 5;
        }
        while i < 60 {
            r5!(a, b, c, d, e, f2, w, i);
            i += 5;
        }
        while i < 80 {
            r5!(a, b, c, d, e, f3, w, i);
            i += 5;
        }
        a = a.wrapping_add(state[0]);
        b = b.wrapping_add(state[1]);
        c = c.wrapping_add(state[2]);
        d = d.wrapping_add(state[3]);
        e = e.wrapping_add(state[4]);
        *state = [a, b, c, d, e];
    }
}

#[cfg(target_arch = "aarch64")]
mod hw {
    use core::arch::aarch64::*;

    /// `Sha1_UpdateBlocks_HW` (ARMv8 crypto extension) from Sha1Opt.c.
    ///
    /// # Safety
    /// CPU must support the `sha2` feature (FEAT_SHA1 + FEAT_SHA256).
    #[target_feature(enable = "sha2")]
    pub unsafe fn sha1_update_blocks_hw(state: &mut [u32; 5], data: &[u8]) {
        // SAFETY: loads are within `data` (each block is 64 bytes) and `state` (5 words).
        unsafe {
            let c0 = vdupq_n_u32(0x5a827999);
            let c1 = vdupq_n_u32(0x6ed9eba1);
            let c2 = vdupq_n_u32(0x8f1bbcdc);
            let c3 = vdupq_n_u32(0xca62c1d6);
            let mut abcd = vld1q_u32(state.as_ptr());
            let mut e0: u32 = state[4];
            let mut e1: u32;
            let mut t: uint32x4_t;
            let (mut m0, mut m1, mut m2, mut m3): (uint32x4_t, uint32x4_t, uint32x4_t, uint32x4_t);

            macro_rules! n0 {
                ($d:ident, $s2:ident, $s3:ident) => {};
            }
            macro_rules! n1 {
                ($d:ident, $s:ident) => {};
            }
            macro_rules! u0 {
                ($d:ident, $s2:ident, $s3:ident) => {
                    $d = vsha1su0q_u32($d, $s2, $s3);
                };
            }
            macro_rules! u1 {
                ($d:ident, $s:ident) => {
                    $d = vsha1su1q_u32($d, $s);
                };
            }
            macro_rules! h {
                ($e:ident) => {
                    $e = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                };
            }
            macro_rules! tt {
                ($m:ident, $c:ident) => {
                    t = vaddq_u32($m, $c);
                };
            }
            macro_rules! w {
                ($f:ident, $e:ident) => {
                    abcd = $f(abcd, $e, t);
                };
            }
            macro_rules! r16 {
                ($d0:ident,$d1:ident,$d2:ident,$d3:ident, $f0:ident,$z0:ident, $f1:ident,$z1:ident,
                 $f2:ident,$z2:ident, $f3:ident,$z3:ident, $w0:ident,$w1:ident,$w2:ident,$w3:ident) => {
                    tt!(m0, $d0);
                    $f0!(m3, m0, m1);
                    $z0!(m2, m1);
                    h!(e1);
                    w!($w0, e0);
                    tt!(m1, $d1);
                    $f1!(m0, m1, m2);
                    $z1!(m3, m2);
                    h!(e0);
                    w!($w1, e1);
                    tt!(m2, $d2);
                    $f2!(m1, m2, m3);
                    $z2!(m0, m3);
                    h!(e1);
                    w!($w2, e0);
                    tt!(m3, $d3);
                    $f3!(m2, m3, m0);
                    $z3!(m1, m0);
                    h!(e0);
                    w!($w3, e1);
                };
            }

            for block in data.as_chunks::<64>().0 {
                let abcd_save = abcd;
                let e0_save = e0;
                let p = block.as_ptr();
                m0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p)));
                m1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p.add(16))));
                m2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p.add(32))));
                m3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p.add(48))));

                r16!(c0, c0, c0, c0, n0, n1, u0, n1, u0, u1, u0, u1, vsha1cq_u32, vsha1cq_u32, vsha1cq_u32, vsha1cq_u32);
                r16!(c0, c1, c1, c1, u0, u1, u0, u1, u0, u1, u0, u1, vsha1cq_u32, vsha1pq_u32, vsha1pq_u32, vsha1pq_u32);
                r16!(c1, c1, c2, c2, u0, u1, u0, u1, u0, u1, u0, u1, vsha1pq_u32, vsha1pq_u32, vsha1mq_u32, vsha1mq_u32);
                r16!(c2, c2, c2, c3, u0, u1, u0, u1, u0, u1, u0, u1, vsha1mq_u32, vsha1mq_u32, vsha1mq_u32, vsha1pq_u32);
                r16!(c3, c3, c3, c3, u0, u1, n0, u1, n0, n1, n0, n1, vsha1pq_u32, vsha1pq_u32, vsha1pq_u32, vsha1pq_u32);

                abcd = vaddq_u32(abcd, abcd_save);
                e0 = e0.wrapping_add(e0_save);
            }
            vst1q_u32(state.as_mut_ptr(), abcd);
            state[4] = e0;
        }
    }
}

#[cfg(target_arch = "aarch64")]
fn sha1_hw_safe(state: &mut [u32; 5], data: &[u8]) {
    debug_assert!(std::arch::is_aarch64_feature_detected!("sha2"));
    // SAFETY: selected only after runtime detection of the `sha2` feature.
    unsafe { hw::sha1_update_blocks_hw(state, data) }
}

fn hw_func() -> Option<Sha1UpdateBlocksFn> {
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("sha2") {
            return Some(sha1_hw_safe);
        }
    }
    None
}

/// `Sha1Prepare` result: (default, hw).
fn funcs() -> (Sha1UpdateBlocksFn, Option<Sha1UpdateBlocksFn>) {
    static F: std::sync::OnceLock<(Sha1UpdateBlocksFn, Option<Sha1UpdateBlocksFn>)> = std::sync::OnceLock::new();
    *F.get_or_init(|| {
        let hw = hw_func();
        (hw.unwrap_or(sha1_update_blocks_sw), hw)
    })
}

/// `CSha1` (also `NCrypto::NSha1::CContext`).
#[derive(Clone)]
pub struct Sha1 {
    func: Sha1UpdateBlocksFn,
    count: u64,
    state: [u32; 5],
    buffer: [u8; SHA1_BLOCK_SIZE],
}

impl Default for Sha1 {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for Sha1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sha1").field("count", &self.count).finish()
    }
}

const SHA1_INIT: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];

impl Sha1 {
    /// `Sha1_Init`: uses the fastest implementation.
    pub fn new() -> Self {
        Sha1 { func: funcs().0, count: 0, state: SHA1_INIT, buffer: [0; SHA1_BLOCK_SIZE] }
    }

    /// `Sha1_SetFunction`. Returns `false` if `algo` is unsupported.
    pub fn set_function(&mut self, algo: u32) -> bool {
        let (def, hw) = funcs();
        self.func = match algo {
            SHA1_ALGO_DEFAULT => def,
            SHA1_ALGO_SW => sha1_update_blocks_sw,
            SHA1_ALGO_HW => match hw {
                Some(f) => f,
                None => return false,
            },
            _ => return false,
        };
        true
    }

    /// `Sha1_InitState`.
    pub fn reset(&mut self) {
        self.count = 0;
        self.state = SHA1_INIT;
    }

    /// `Sha1_Update`.
    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let pos = (self.count as usize) & (SHA1_BLOCK_SIZE - 1);
        let num = SHA1_BLOCK_SIZE - pos;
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
        let full = data.len() & !(SHA1_BLOCK_SIZE - 1);
        if full != 0 {
            (self.func)(&mut self.state, &data[..full]);
        }
        let rest = &data[full..];
        self.buffer[..rest.len()].copy_from_slice(rest);
    }

    /// `Sha1_Final` (re-initializes the state, as 7-Zip does).
    pub fn finalize_reset(&mut self) -> [u8; SHA1_DIGEST_SIZE] {
        let mut pos = (self.count as usize) & (SHA1_BLOCK_SIZE - 1);
        self.buffer[pos] = 0x80;
        pos += 1;
        if pos > SHA1_BLOCK_SIZE - 8 {
            self.buffer[pos..].fill(0);
            let b = self.buffer;
            (self.func)(&mut self.state, &b);
            pos = 0;
        }
        self.buffer[pos..SHA1_BLOCK_SIZE - 8].fill(0);
        let num_bits = self.count << 3;
        self.buffer[SHA1_BLOCK_SIZE - 8..].copy_from_slice(&num_bits.to_be_bytes());
        let b = self.buffer;
        (self.func)(&mut self.state, &b);
        let mut digest = [0u8; SHA1_DIGEST_SIZE];
        for i in 0..5 {
            digest[i * 4..i * 4 + 4].copy_from_slice(&self.state[i].to_be_bytes());
        }
        self.reset();
        digest
    }

    pub fn finalize(mut self) -> [u8; SHA1_DIGEST_SIZE] {
        self.finalize_reset()
    }

    /// `Sha1_PrepareBlock`: fills the padding and bit length of a single final block that
    /// holds `size` (< 56, multiple of 4) message bytes at its start, assuming the context
    /// has already absorbed `count` bytes.
    pub fn prepare_block(&self, block: &mut [u8; SHA1_BLOCK_SIZE], size: usize) {
        debug_assert!(size.is_multiple_of(4) && size < SHA1_BLOCK_SIZE - 8);
        let num_bits = (self.count + size as u64) << 3;
        block[SHA1_BLOCK_SIZE - 8..].copy_from_slice(&num_bits.to_be_bytes());
        block[size..size + 4].copy_from_slice(&0x80u32.to_le_bytes());
        block[size + 4..SHA1_BLOCK_SIZE - 8].fill(0);
    }

    /// `Sha1_GetBlockDigest`: digest of the current state after compressing one prepared block
    /// (the context itself is not modified).
    #[inline]
    pub fn get_block_digest(&self, data: &[u8; SHA1_BLOCK_SIZE]) -> [u8; SHA1_DIGEST_SIZE] {
        let mut st = self.state;
        (self.func)(&mut st, data);
        let mut out = [0u8; SHA1_DIGEST_SIZE];
        for i in 0..5 {
            out[i * 4..i * 4 + 4].copy_from_slice(&st[i].to_be_bytes());
        }
        out
    }

    /// Current chaining state (for callers doing their own block loops).
    pub fn state(&self) -> &[u32; 5] {
        &self.state
    }

    /// The block function selected for this context.
    pub fn update_blocks_fn(&self) -> Sha1UpdateBlocksFn {
        self.func
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(d: &[u8]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }
    fn sha1(d: &[u8], algo: u32) -> String {
        let mut s = Sha1::new();
        assert!(s.set_function(algo) || algo == SHA1_ALGO_HW);
        s.update(d);
        hex(&s.finalize())
    }
    #[test]
    fn fips180() {
        for algo in [SHA1_ALGO_DEFAULT, SHA1_ALGO_SW, SHA1_ALGO_HW] {
            assert_eq!(sha1(b"abc", algo), "a9993e364706816aba3e25717850c26c9cd0d89d");
            assert_eq!(sha1(b"", algo), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
            assert_eq!(sha1(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", algo), "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
            let m = vec![b'a'; 1_000_000];
            assert_eq!(sha1(&m, algo), "34aa973cd4c4daa4f61eeb2bdbad27316534016f");
        }
    }
    #[test]
    fn block_digest_matches_final() {
        let mut s = Sha1::new();
        s.update(&[7u8; 64]);
        let msg = [0x11u8; 20];
        let mut block = [0u8; 64];
        block[..20].copy_from_slice(&msg);
        s.prepare_block(&mut block, 20);
        let d1 = s.get_block_digest(&block);
        let mut s2 = s.clone();
        s2.update(&msg);
        assert_eq!(d1, s2.finalize());
    }
}
