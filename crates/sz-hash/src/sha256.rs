//! Port of 7z2606-src/C/Sha256.c, 7z2606-src/C/Sha256Opt.c (ARMv8 SHA256 path).

pub const SHA256_NUM_BLOCK_WORDS: usize = 16;
pub const SHA256_NUM_DIGEST_WORDS: usize = 8;
pub const SHA256_BLOCK_SIZE: usize = 64;
pub const SHA256_DIGEST_SIZE: usize = 32;

pub const SHA256_ALGO_DEFAULT: u32 = 0;
pub const SHA256_ALGO_SW: u32 = 1;
pub const SHA256_ALGO_HW: u32 = 2;

/// `SHA256_FUNC_UPDATE_BLOCKS`: `data.len()` is a multiple of 64.
pub type Sha256UpdateBlocksFn = fn(&mut [u32; 8], &[u8]);

/// `SHA256_K_ARRAY`.
#[repr(align(64))]
struct KArr([u32; 64]);
static K: KArr = KArr([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be,
    0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa,
    0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85,
    0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
    0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

#[inline(always)]
fn big_s0(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}
#[inline(always)]
fn big_s1(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}
#[inline(always)]
fn s0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}
#[inline(always)]
fn s1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}
#[inline(always)]
fn ch(x: u32, y: u32, z: u32) -> u32 {
    z ^ (x & (y ^ z))
}
#[inline(always)]
fn maj(x: u32, y: u32, z: u32) -> u32 {
    (x & y) | (z & (x | y))
}

/// `T8` round with register renaming instead of moves.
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

/// `Sha256_UpdateBlocks` (software; `Z7_SHA256_BIG_W` + `Z7_SHA256_UNROLL` variant).
pub fn sha256_update_blocks_sw(state: &mut [u32; 8], data: &[u8]) {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for block in data.as_chunks::<SHA256_BLOCK_SIZE>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            w[i] = w[i - 16].wrapping_add(s1(w[i - 2])).wrapping_add(w[i - 7]).wrapping_add(s0(w[i - 15]));
        }
        let mut j = 0;
        while j < 64 {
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

    /// `Sha256_UpdateBlocks_HW` (ARMv8) from Sha256Opt.c.
    ///
    /// # Safety
    /// CPU must support the `sha2` feature.
    #[target_feature(enable = "sha2")]
    pub unsafe fn sha256_update_blocks_hw(state: &mut [u32; 8], data: &[u8]) {
        debug_assert!(data.len().is_multiple_of(64));
        // SAFETY: loads/stores stay within `state` (8 words), `K` (64 words) and the 64-byte blocks.
        unsafe {
            let mut state0 = vld1q_u32(state.as_ptr());
            let mut state1 = vld1q_u32(state.as_ptr().add(4));
            let kp = K.0.as_ptr();
            let mut msg: uint32x4_t;
            let mut tmp: uint32x4_t;
            let (mut m0, mut m1, mut m2, mut m3): (uint32x4_t, uint32x4_t, uint32x4_t, uint32x4_t);

            macro_rules! nnn {
                ($m0:ident,$m1:ident,$m2:ident,$m3:ident) => {};
            }
            macro_rules! sm1 {
                ($m0:ident,$m1:ident,$m2:ident,$m3:ident) => {
                    $m3 = vsha256su0q_u32($m3, $m0);
                };
            }
            macro_rules! sm2 {
                ($m0:ident,$m1:ident,$m2:ident,$m3:ident) => {
                    $m2 = vsha256su1q_u32($m2, $m0, $m1);
                };
            }
            macro_rules! r4 {
                ($k:expr, $m0:ident,$m1:ident,$m2:ident,$m3:ident, $op0:ident, $op1:ident) => {
                    msg = vaddq_u32($m0, vld1q_u32(kp.add(($k) * 4)));
                    tmp = state0;
                    state0 = vsha256hq_u32(state0, state1, msg);
                    state1 = vsha256h2q_u32(state1, tmp, msg);
                    $op0!($m0, $m1, $m2, $m3);
                    $op1!($m0, $m1, $m2, $m3);
                };
            }
            macro_rules! r16 {
                ($k:expr, $o0:ident,$o1:ident,$o2:ident,$o3:ident,$o4:ident,$o5:ident,$o6:ident,$o7:ident) => {
                    r4!(($k) * 4, m0, m1, m2, m3, $o0, $o1);
                    r4!(($k) * 4 + 1, m1, m2, m3, m0, $o2, $o3);
                    r4!(($k) * 4 + 2, m2, m3, m0, m1, $o4, $o5);
                    r4!(($k) * 4 + 3, m3, m0, m1, m2, $o6, $o7);
                };
            }

            for block in data.as_chunks::<64>().0 {
                let state0_save = state0;
                let state1_save = state1;
                let p = block.as_ptr();
                m0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p)));
                m1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p.add(16))));
                m2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p.add(32))));
                m3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p.add(48))));

                r16!(0, nnn, nnn, sm1, nnn, sm1, sm2, sm1, sm2);
                r16!(1, sm1, sm2, sm1, sm2, sm1, sm2, sm1, sm2);
                r16!(2, sm1, sm2, sm1, sm2, sm1, sm2, sm1, sm2);
                r16!(3, sm1, sm2, nnn, sm2, nnn, nnn, nnn, nnn);

                state0 = vaddq_u32(state0, state0_save);
                state1 = vaddq_u32(state1, state1_save);
            }
            vst1q_u32(state.as_mut_ptr(), state0);
            vst1q_u32(state.as_mut_ptr().add(4), state1);
        }
    }
}

#[cfg(target_arch = "aarch64")]
fn sha256_hw_safe(state: &mut [u32; 8], data: &[u8]) {
    debug_assert!(std::arch::is_aarch64_feature_detected!("sha2"));
    // SAFETY: selected only after runtime detection of the `sha2` feature.
    unsafe { hw::sha256_update_blocks_hw(state, data) }
}

fn funcs() -> (Sha256UpdateBlocksFn, Option<Sha256UpdateBlocksFn>) {
    static F: std::sync::OnceLock<(Sha256UpdateBlocksFn, Option<Sha256UpdateBlocksFn>)> = std::sync::OnceLock::new();
    *F.get_or_init(|| {
        #[allow(unused_mut)]
        let mut hw: Option<Sha256UpdateBlocksFn> = None;
        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("sha2") {
            hw = Some(sha256_hw_safe);
        }
        (hw.unwrap_or(sha256_update_blocks_sw), hw)
    })
}

const SHA256_INIT: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

/// `CSha256`.
#[derive(Clone)]
pub struct Sha256 {
    func: Sha256UpdateBlocksFn,
    count: u64,
    state: [u32; 8],
    buffer: [u8; SHA256_BLOCK_SIZE],
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for Sha256 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sha256").field("count", &self.count).finish()
    }
}

impl Sha256 {
    /// `Sha256_Init`.
    pub fn new() -> Self {
        Sha256 { func: funcs().0, count: 0, state: SHA256_INIT, buffer: [0; SHA256_BLOCK_SIZE] }
    }

    /// `Sha256_SetFunction`.
    pub fn set_function(&mut self, algo: u32) -> bool {
        let (def, hw) = funcs();
        self.func = match algo {
            SHA256_ALGO_DEFAULT => def,
            SHA256_ALGO_SW => sha256_update_blocks_sw,
            SHA256_ALGO_HW => match hw {
                Some(f) => f,
                None => return false,
            },
            _ => return false,
        };
        true
    }

    /// `Sha256_InitState`.
    pub fn reset(&mut self) {
        self.count = 0;
        self.state = SHA256_INIT;
    }

    /// `Sha256_Update`.
    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let pos = (self.count as usize) & (SHA256_BLOCK_SIZE - 1);
        let num = SHA256_BLOCK_SIZE - pos;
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
        let full = data.len() & !(SHA256_BLOCK_SIZE - 1);
        if full != 0 {
            (self.func)(&mut self.state, &data[..full]);
        }
        let rest = &data[full..];
        self.buffer[..rest.len()].copy_from_slice(rest);
    }

    /// `Sha256_Final` (re-initializes the state).
    pub fn finalize_reset(&mut self) -> [u8; SHA256_DIGEST_SIZE] {
        let mut pos = (self.count as usize) & (SHA256_BLOCK_SIZE - 1);
        self.buffer[pos] = 0x80;
        pos += 1;
        if pos > SHA256_BLOCK_SIZE - 8 {
            self.buffer[pos..].fill(0);
            let b = self.buffer;
            (self.func)(&mut self.state, &b);
            pos = 0;
        }
        self.buffer[pos..SHA256_BLOCK_SIZE - 8].fill(0);
        let num_bits = self.count << 3;
        self.buffer[SHA256_BLOCK_SIZE - 8..].copy_from_slice(&num_bits.to_be_bytes());
        let b = self.buffer;
        (self.func)(&mut self.state, &b);
        let mut digest = [0u8; SHA256_DIGEST_SIZE];
        for i in 0..8 {
            digest[i * 4..i * 4 + 4].copy_from_slice(&self.state[i].to_be_bytes());
        }
        self.reset();
        digest
    }

    pub fn finalize(mut self) -> [u8; SHA256_DIGEST_SIZE] {
        self.finalize_reset()
    }

    /// The block function selected for this context.
    pub fn update_blocks_fn(&self) -> Sha256UpdateBlocksFn {
        self.func
    }
}

/// One-shot SHA-256.
pub fn sha256(data: &[u8]) -> [u8; SHA256_DIGEST_SIZE] {
    let mut s = Sha256::new();
    s.update(data);
    s.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(d: &[u8]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }
    #[test]
    fn fips180() {
        for algo in [SHA256_ALGO_DEFAULT, SHA256_ALGO_SW, SHA256_ALGO_HW] {
            let h = |d: &[u8]| {
                let mut s = Sha256::new();
                if !s.set_function(algo) {
                    assert_eq!(algo, SHA256_ALGO_HW);
                }
                s.update(d);
                hex(&s.finalize())
            };
            assert_eq!(h(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
            assert_eq!(h(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
            assert_eq!(
                h(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
            );
            assert_eq!(h(&vec![b'a'; 1_000_000]), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
        }
    }
}
