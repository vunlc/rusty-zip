//! Port of 7z2606-src/C/Xxh64.c, Xxh64.h (XXH64 with seed 0).

const P1: u64 = 0x9E37_79B1_85EB_CA87;
const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const P3: u64 = 0x1656_67B1_9E37_79F9;
const P4: u64 = 0x85EB_CA77_C2B2_AE63;
const P5: u64 = 0x27D4_EB2F_1656_67C5;

/// `Z7_XXH64_BLOCK_SIZE`.
pub const XXH64_BLOCK_SIZE: usize = 32;

#[inline(always)]
fn round(acc: u64, input: u64) -> u64 {
    let acc = acc.wrapping_add(input.wrapping_mul(P2));
    acc.rotate_left(31).wrapping_mul(P1)
}

#[inline(always)]
fn merge(acc: u64, val: u64) -> u64 {
    (acc ^ round(0, val)).wrapping_mul(P1).wrapping_add(P4)
}

#[inline(always)]
fn rd64(p: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(p[i..i + 8].try_into().unwrap())
}

/// `CXxh64State` (the 4 accumulators). Used directly by the zstd decoder.
#[derive(Clone, Copy, Debug)]
pub struct Xxh64State {
    pub v: [u64; 4],
}

impl Default for Xxh64State {
    fn default() -> Self {
        Self::new()
    }
}

impl Xxh64State {
    /// `Xxh64State_Init` (seed 0).
    pub fn new() -> Self {
        let seed = 0u64;
        Xxh64State {
            v: [seed.wrapping_add(P1).wrapping_add(P2), seed.wrapping_add(P2), seed, seed.wrapping_sub(P1)],
        }
    }

    /// `Xxh64State_UpdateBlocks`: `data.len()` must be a non-zero multiple of 32.
    pub fn update_blocks(&mut self, data: &[u8]) {
        debug_assert!(data.len() % XXH64_BLOCK_SIZE == 0);
        let [mut v0, mut v1, mut v2, mut v3] = self.v;
        for b in data.chunks_exact(XXH64_BLOCK_SIZE) {
            v0 = round(v0, rd64(b, 0));
            v1 = round(v1, rd64(b, 8));
            v2 = round(v2, rd64(b, 16));
            v3 = round(v3, rd64(b, 24));
        }
        self.v = [v0, v1, v2, v3];
    }

    /// `Xxh64State_Digest`: `data` holds the last `total_count % 32` bytes.
    pub fn digest(&self, data: &[u8], total_count: u64) -> u64 {
        let mut h = self.v[2];
        if total_count >= 32 {
            h = self.v[0]
                .rotate_left(1)
                .wrapping_add(self.v[1].rotate_left(7))
                .wrapping_add(h.rotate_left(12))
                .wrapping_add(self.v[3].rotate_left(18));
            h = merge(h, self.v[0]);
            h = merge(h, self.v[1]);
            h = merge(h, self.v[2]);
            h = merge(h, self.v[3]);
        } else {
            h = h.wrapping_add(P5);
        }
        h = h.wrapping_add(total_count);
        let mut cnt = (total_count & 31) as usize;
        let mut p = 0usize;
        while cnt >= 8 {
            h ^= round(0, rd64(data, p));
            p += 8;
            h = h.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
            cnt -= 8;
        }
        if cnt >= 4 {
            let v = u32::from_le_bytes(data[p..p + 4].try_into().unwrap()) as u64;
            p += 4;
            h ^= v.wrapping_mul(P1);
            h = h.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
            cnt -= 4;
        }
        while cnt != 0 {
            let v = data[p] as u64;
            p += 1;
            h ^= v.wrapping_mul(P5);
            h = h.rotate_left(11).wrapping_mul(P1);
            cnt -= 1;
        }
        h ^= h >> 33;
        h = h.wrapping_mul(P2);
        h ^= h >> 29;
        h = h.wrapping_mul(P3);
        h ^= h >> 32;
        h
    }
}

/// `CXxh64`: streaming XXH64.
#[derive(Clone, Copy, Debug)]
pub struct Xxh64 {
    state: Xxh64State,
    count: u64,
    buf: [u8; 32],
}

impl Default for Xxh64 {
    fn default() -> Self {
        Self::new()
    }
}

impl Xxh64 {
    /// `Xxh64_Init`.
    pub fn new() -> Self {
        Xxh64 { state: Xxh64State::new(), count: 0, buf: [0; 32] }
    }

    /// `Xxh64_Update`.
    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let mut cnt = (self.count & 31) as usize;
        self.count += data.len() as u64;
        if cnt != 0 {
            let rem = (32 - cnt).min(data.len());
            self.buf[cnt..cnt + rem].copy_from_slice(&data[..rem]);
            data = &data[rem..];
            cnt += rem;
            if cnt != 32 {
                return;
            }
            let b = self.buf;
            self.state.update_blocks(&b);
        }
        let full = data.len() & !31;
        if full != 0 {
            self.state.update_blocks(&data[..full]);
            data = &data[full..];
        }
        let cnt = (self.count & 31) as usize;
        if cnt != 0 {
            self.buf[..cnt].copy_from_slice(&data[..cnt]);
        }
    }

    /// `Xxh64_Digest`.
    pub fn digest(&self) -> u64 {
        self.state.digest(&self.buf, self.count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn h(d: &[u8]) -> u64 {
        let mut x = Xxh64::new();
        x.update(d);
        x.digest()
    }
    #[test]
    fn vectors() {
        assert_eq!(h(b""), 0xEF46_DB37_51D8_E999);
        assert_eq!(h(b"a"), 0xD24E_C4F1_A98C_6E5B);
        assert_eq!(h(b"123456789"), 0x8CB8_41DB_40E6_AE83);
        let d: Vec<u8> = (0..1000u32).map(|i| (i * 31) as u8).collect();
        let mut x = Xxh64::new();
        for c in d.chunks(7) {
            x.update(c);
        }
        assert_eq!(x.digest(), h(&d));
    }
}
