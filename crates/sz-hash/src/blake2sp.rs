//! Port of 7z2606-src/C/Blake2s.c, Blake2.h (BLAKE2sp: 8 parallel BLAKE2s leaves + root).
//!
//! The scalar code path (`Blake2s_Compress` / `Blake2sp_Compress2`) is ported; the x86
//! SSE/AVX2 "fast" variants are not (they only change the memory layout of the same states).

pub const BLAKE2S_BLOCK_SIZE: usize = 64;
pub const BLAKE2S_DIGEST_SIZE: usize = 32;
pub const BLAKE2SP_PARALLEL_DEGREE: usize = 8;
/// `Z7_BLAKE2SP_NUM_STRUCT_WORDS`: h[8], t[2], f[2], pad[4].
const NSW: usize = 16;
const SUPER_BLOCK_SIZE: usize = BLAKE2S_BLOCK_SIZE * BLAKE2SP_PARALLEL_DEGREE;
const SUPER_BLOCK_MASK: usize = SUPER_BLOCK_SIZE - 1;
const BLAKE2S_FINAL_FLAG: u32 = !0;

const IV: [u32; 8] = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19];

static SIGMA: [[u8; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// G on (a,b,c,d) with message words x, y.
macro_rules! g {
    ($v:ident, $a:expr, $b:expr, $c:expr, $d:expr, $x:expr, $y:expr) => {
        $v[$a] = $v[$a].wrapping_add($x).wrapping_add($v[$b]);
        $v[$d] = ($v[$d] ^ $v[$a]).rotate_right(16);
        $v[$c] = $v[$c].wrapping_add($v[$d]);
        $v[$b] = ($v[$b] ^ $v[$c]).rotate_right(12);
        $v[$a] = $v[$a].wrapping_add($y).wrapping_add($v[$b]);
        $v[$d] = ($v[$d] ^ $v[$a]).rotate_right(8);
        $v[$c] = $v[$c].wrapping_add($v[$d]);
        $v[$b] = ($v[$b] ^ $v[$c]).rotate_right(7);
    };
}

/// `Blake2s_Compress`: `s` is one 16-word leaf state (h[0..8], t[8..10], f[10..12]).
#[inline(always)]
fn blake2s_compress(s: &mut [u32], input: &[u8]) {
    debug_assert!(s.len() >= 12 && input.len() >= 64);
    let mut m = [0u32; 16];
    for (i, w) in m.iter_mut().enumerate() {
        *w = u32::from_le_bytes(input[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let mut v = [0u32; 16];
    v[..8].copy_from_slice(&s[..8]);
    let t0 = s[8].wrapping_add(BLAKE2S_BLOCK_SIZE as u32);
    let t1 = s[9].wrapping_add((t0 < BLAKE2S_BLOCK_SIZE as u32) as u32);
    s[8] = t0;
    s[9] = t1;
    v[12] = t0 ^ IV[4];
    v[13] = t1 ^ IV[5];
    v[14] = s[10] ^ IV[6];
    v[15] = s[11] ^ IV[7];
    v[8] = IV[0];
    v[9] = IV[1];
    v[10] = IV[2];
    v[11] = IV[3];
    for sigma in SIGMA.iter() {
        let mm = |i: usize| m[sigma[i] as usize];
        g!(v, 0, 4, 8, 12, mm(0), mm(1));
        g!(v, 1, 5, 9, 13, mm(2), mm(3));
        g!(v, 2, 6, 10, 14, mm(4), mm(5));
        g!(v, 3, 7, 11, 15, mm(6), mm(7));
        g!(v, 0, 5, 10, 15, mm(8), mm(9));
        g!(v, 1, 6, 11, 12, mm(10), mm(11));
        g!(v, 2, 7, 8, 13, mm(12), mm(13));
        g!(v, 3, 4, 9, 14, mm(14), mm(15));
    }
    for i in 0..8 {
        s[i] ^= v[i] ^ v[i + 8];
    }
}

/// `Blake2sp_Compress2`: block k of `data` goes to leaf `k % 8` (always starting at leaf 0).
fn blake2sp_compress2(states: &mut [u32; NSW * BLAKE2SP_PARALLEL_DEGREE], data: &[u8]) {
    debug_assert!(data.len().is_multiple_of(BLAKE2S_BLOCK_SIZE) && !data.is_empty());
    for (k, block) in data.as_chunks::<BLAKE2S_BLOCK_SIZE>().0.iter().enumerate() {
        let i = k & (BLAKE2SP_PARALLEL_DEGREE - 1);
        blake2s_compress(&mut states[i * NSW..i * NSW + NSW], block);
    }
}

#[inline]
fn init_spec(s: &mut [u32], node_offset: u32, node_depth: u32) {
    s[0] = IV[0] ^ (BLAKE2S_DIGEST_SIZE as u32 | ((BLAKE2SP_PARALLEL_DEGREE as u32) << 16) | (2u32 << 24));
    s[1] = IV[1];
    s[2] = IV[2] ^ node_offset;
    s[3] = IV[3] ^ (node_depth << 16) ^ ((BLAKE2S_DIGEST_SIZE as u32) << 24);
    s[4] = IV[4];
    s[5] = IV[5];
    s[6] = IV[6];
    s[7] = IV[7];
    s[8] = 0;
    s[9] = 0;
    s[10] = 0;
    s[11] = 0;
}

/// `CBlake2sp`.
#[derive(Clone)]
pub struct Blake2sp {
    cyc_pos: usize,
    states: [u32; NSW * BLAKE2SP_PARALLEL_DEGREE],
    buf: [u8; SUPER_BLOCK_SIZE * 2],
}

impl Default for Blake2sp {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for Blake2sp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Blake2sp").field("cyc_pos", &self.cyc_pos).finish()
    }
}

impl Blake2sp {
    /// `Blake2sp_Init`.
    pub fn new() -> Self {
        let mut p = Blake2sp { cyc_pos: 0, states: [0; NSW * BLAKE2SP_PARALLEL_DEGREE], buf: [0; SUPER_BLOCK_SIZE * 2] };
        p.reset();
        p
    }

    /// `Blake2sp_InitState`.
    pub fn reset(&mut self) {
        self.cyc_pos = 0;
        for i in 0..BLAKE2SP_PARALLEL_DEGREE {
            init_spec(&mut self.states[i * NSW..i * NSW + NSW], i as u32, 0);
        }
    }

    /// `Blake2sp_Update`.
    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let mut pos = self.cyc_pos;
        let pos2 = pos & SUPER_BLOCK_MASK;
        if pos2 != 0 {
            let rem = SUPER_BLOCK_SIZE - pos2;
            if rem > data.len() {
                self.buf[pos..pos + data.len()].copy_from_slice(data);
                self.cyc_pos = pos + data.len();
                return;
            }
            self.buf[pos..pos + rem].copy_from_slice(&data[..rem]);
            pos += rem;
            data = &data[rem..];
        }
        // pos <= SUPER_BLOCK_SIZE * 2, pos % SUPER_BLOCK_SIZE == 0
        if pos != 0 {
            let mut end = pos;
            let cond = if data.len() > SUPER_BLOCK_SIZE - BLAKE2S_BLOCK_SIZE {
                true
            } else {
                end -= SUPER_BLOCK_SIZE;
                end != 0
            };
            if cond {
                let buf = &self.buf;
                blake2sp_compress2(&mut self.states, &buf[..end]);
                pos -= end;
                if pos != 0 {
                    self.buf.copy_within(SUPER_BLOCK_SIZE..SUPER_BLOCK_SIZE * 2, 0);
                }
            }
        }
        if data.len() > SUPER_BLOCK_SIZE * 2 - BLAKE2S_BLOCK_SIZE {
            // pos == 0
            let size2 = (data.len() - (SUPER_BLOCK_SIZE - BLAKE2S_BLOCK_SIZE + 1)) & !SUPER_BLOCK_MASK;
            blake2sp_compress2(&mut self.states, &data[..size2]);
            data = &data[size2..];
        }
        if !data.is_empty() {
            self.buf[pos..pos + data.len()].copy_from_slice(data);
            pos += data.len();
        }
        self.cyc_pos = pos;
    }

    /// `Blake2sp_Final` (the context must be re-initialized with [`Blake2sp::reset`] afterwards).
    pub fn finalize_into(&mut self, digest: &mut [u8; BLAKE2S_DIGEST_SIZE]) {
        let cyc = self.cyc_pos;
        let last_leaf = (BLAKE2SP_PARALLEL_DEGREE - 1) * NSW;
        if cyc <= SUPER_BLOCK_SIZE {
            self.buf[cyc..SUPER_BLOCK_SIZE].fill(0);
            self.states[last_leaf + 11] = BLAKE2S_FINAL_FLAG;
            let mut pos = 0;
            while pos < SUPER_BLOCK_SIZE {
                let s = &mut self.states[pos / BLAKE2S_BLOCK_SIZE * NSW..][..NSW];
                s[10] = BLAKE2S_FINAL_FLAG;
                if pos + BLAKE2S_BLOCK_SIZE > cyc {
                    let mut delta = BLAKE2S_BLOCK_SIZE as u32;
                    if pos < cyc {
                        delta -= (cyc & (BLAKE2S_BLOCK_SIZE - 1)) as u32;
                    }
                    let v = s[8];
                    s[9] = s[9].wrapping_sub((v < delta) as u32);
                    s[8] = v.wrapping_sub(delta);
                }
                pos += BLAKE2S_BLOCK_SIZE;
            }
            let buf = self.buf;
            blake2sp_compress2(&mut self.states, &buf[..SUPER_BLOCK_SIZE]);
        } else {
            let mut pos = 0;
            while pos < SUPER_BLOCK_SIZE {
                if pos + SUPER_BLOCK_SIZE >= cyc {
                    self.states[pos / BLAKE2S_BLOCK_SIZE * NSW + 10] = BLAKE2S_FINAL_FLAG;
                }
                pos += BLAKE2S_BLOCK_SIZE;
            }
            if cyc <= SUPER_BLOCK_SIZE * 2 - BLAKE2S_BLOCK_SIZE {
                self.states[last_leaf + 11] = BLAKE2S_FINAL_FLAG;
            }
            let buf = self.buf;
            blake2sp_compress2(&mut self.states, &buf[..SUPER_BLOCK_SIZE]);
            self.states[last_leaf + 11] = BLAKE2S_FINAL_FLAG;
            let mut pos = SUPER_BLOCK_SIZE;
            loop {
                let si = (pos & SUPER_BLOCK_MASK) / BLAKE2S_BLOCK_SIZE * NSW;
                self.states[si + 10] = BLAKE2S_FINAL_FLAG;
                pos += BLAKE2S_BLOCK_SIZE;
                if pos >= cyc {
                    if pos != cyc {
                        let delta = (pos - cyc) as u32;
                        let v = self.states[si + 8];
                        self.states[si + 9] = self.states[si + 9].wrapping_sub((v < delta) as u32);
                        self.states[si + 8] = v.wrapping_sub(delta);
                        self.buf[cyc..pos].fill(0);
                    }
                    break;
                }
            }
            let buf = self.buf;
            blake2sp_compress2(&mut self.states, &buf[SUPER_BLOCK_SIZE..pos]);
        }

        // leaf digests -> buf[0..256]
        let mut pos = 0;
        while pos < SUPER_BLOCK_SIZE / 2 {
            let si = (pos * 2) / BLAKE2S_BLOCK_SIZE * NSW;
            for i in 0..8 {
                let w = self.states[si + i].to_le_bytes();
                self.buf[pos + i * 4..pos + i * 4 + 4].copy_from_slice(&w);
            }
            pos += BLAKE2S_BLOCK_SIZE / 2;
        }
        init_spec(&mut self.states[..NSW], 0, 1);
        let buf = self.buf;
        let mut pos = 0;
        while pos < BLAKE2SP_PARALLEL_DEGREE * BLAKE2S_DIGEST_SIZE - BLAKE2S_BLOCK_SIZE {
            blake2sp_compress2(&mut self.states, &buf[pos..pos + BLAKE2S_BLOCK_SIZE]);
            pos += BLAKE2S_BLOCK_SIZE;
        }
        self.states[10] = BLAKE2S_FINAL_FLAG;
        self.states[11] = BLAKE2S_FINAL_FLAG;
        let last = BLAKE2SP_PARALLEL_DEGREE / 2 * BLAKE2S_BLOCK_SIZE;
        blake2sp_compress2(&mut self.states, &buf[last - BLAKE2S_BLOCK_SIZE..last]);
        for i in 0..8 {
            digest[i * 4..i * 4 + 4].copy_from_slice(&self.states[i].to_le_bytes());
        }
    }

    /// Final digest; the context is reset afterwards.
    pub fn finalize_reset(&mut self) -> [u8; BLAKE2S_DIGEST_SIZE] {
        let mut d = [0u8; BLAKE2S_DIGEST_SIZE];
        self.finalize_into(&mut d);
        self.reset();
        d
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(d: &[u8]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }
    fn b2(d: &[u8]) -> String {
        let mut b = Blake2sp::new();
        b.update(d);
        hex(&b.finalize_reset())
    }
    #[test]
    fn vectors() {
        // value printed by `7zz h -scrcBLAKE2sp` for "123456789"
        assert_eq!(b2(b"123456789"), "d6d3157bd4e809982e0eea22c5af5cddf05473f6ecbe353119591e6cdcb7127e");
        // BLAKE2sp of the empty string (reference implementation)
        assert_eq!(b2(b""), "dd0e891776933f43c7d032b08a917e25741f8aa9a12c12e1cac8801500f2ca4f");
    }
    #[test]
    fn chunking_invariant() {
        let d: Vec<u8> = (0..5000u32).map(|i| (i * 13 + (i >> 5)) as u8).collect();
        for len in [0usize, 1, 63, 64, 65, 511, 512, 513, 960, 961, 1023, 1024, 1025, 1536, 2000, 5000] {
            let whole = b2(&d[..len]);
            for chunk in [1usize, 7, 64, 100, 512, 999] {
                let mut b = Blake2sp::new();
                for c in d[..len].chunks(chunk) {
                    b.update(c);
                }
                assert_eq!(hex(&b.finalize_reset()), whole, "len {len} chunk {chunk}");
            }
        }
    }
}
