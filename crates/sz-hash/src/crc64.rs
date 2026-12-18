//! Port of 7z2606-src/C/XzCrc64.c, 7z2606-src/C/XzCrc64Opt.c (CRC-64/XZ, ECMA-182 reflected
//! polynomial 0xC96C5795D7870F42), 12-table slicing variant (`XzCrc64UpdateT12`).
//!
//! 7-Zip has no SIMD CRC-64 code for arm64 (it uses `XzCrc64UpdateT12` there too). On aarch64
//! this port adds a PMULL carry-less-multiply folding path (8 x 128-bit lanes, the method of
//! Intel's "Fast CRC Computation for Generic Polynomials Using PCLMULQDQ"), selected at run time
//! when the CPU has PMULL; the table code stays as the portable fallback and for short inputs.

/// `CRC64_INIT_VAL`.
pub const CRC64_INIT_VAL: u64 = 0xFFFF_FFFF_FFFF_FFFF;
const K_CRC64_POLY: u64 = 0xC96C_5795_D787_0F42;
const NUM_TABLES: usize = 12;

const fn gen_table() -> [u64; 256 * NUM_TABLES] {
    let mut t = [0u64; 256 * NUM_TABLES];
    let mut i = 0;
    while i < 256 {
        let mut r = i as u64;
        let mut j = 0;
        while j < 8 {
            r = (r >> 1) ^ (K_CRC64_POLY & 0u64.wrapping_sub(r & 1));
            j += 1;
        }
        t[i] = r;
        i += 1;
    }
    i = 0;
    while i < 256 * (NUM_TABLES - 1) {
        let r0 = t[i];
        t[i + 256] = t[(r0 & 0xFF) as usize] ^ (r0 >> 8);
        i += 1;
    }
    t
}

/// `g_Crc64Table`.
pub static CRC64_TABLE: [u64; 256 * NUM_TABLES] = gen_table();

#[inline(always)]
fn update_byte(crc: u64, b: u8) -> u64 {
    CRC64_TABLE[((crc ^ b as u64) & 0xFF) as usize] ^ (crc >> 8)
}

#[inline(always)]
fn q32(n: usize, d: u32) -> u64 {
    let t: &[u64; 256 * NUM_TABLES] = &CRC64_TABLE;
    // balanced XOR tree (shorter dependency chain than a linear one)
    (t[(n * 4 + 3) * 0x100 + (d & 0xFF) as usize] ^ t[(n * 4 + 2) * 0x100 + ((d >> 8) & 0xFF) as usize])
        ^ (t[(n * 4 + 1) * 0x100 + ((d >> 16) & 0xFF) as usize] ^ t[(n * 4) * 0x100 + (d >> 24) as usize])
}

#[inline(always)]
fn rd32(p: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([p[i], p[i + 1], p[i + 2], p[i + 3]])
}

/// `x^e mod P` in the reflected bit order of the table code (bit 63 = x^0).
const fn xpow_mod(e: u32) -> u64 {
    let mut r: u64 = 1 << 63;
    let mut i = 0;
    while i < e {
        r = (r >> 1) ^ (K_CRC64_POLY & 0u64.wrapping_sub(r & 1));
        i += 1;
    }
    r
}

#[cfg(target_arch = "aarch64")]
mod pmull {
    use super::{crc64_update_t12, xpow_mod};
    use core::arch::aarch64::*;

    /// Fold constants for a distance of `d` bits: (`x^(d+63)`, `x^(d-1)`) for the low (earlier
    /// bytes) and high halves of a 128-bit lane. The `-1` compensates for the carry-less product
    /// of two reflected 64-bit values being one bit short of the 128-bit reflected layout.
    const fn k(d: u32) -> [u64; 2] {
        [xpow_mod(d + 63), xpow_mod(d - 1)]
    }
    const K_1024: [u64; 2] = k(1024);
    const K_128: [u64; 2] = k(128);
    /// Constants to fold lane `i` of 8 onto lane 7 (distance `(7 - i) * 128` bits).
    const K_LANES: [[u64; 2]; 7] = [k(896), k(768), k(640), k(512), k(384), k(256), k(128)];

    /// Returns `x * x^d mod P` (as a 128-bit value, still to be reduced) for the constants of `d`.
    #[inline(always)]
    unsafe fn fold(x: uint64x2_t, kv: uint64x2_t) -> uint64x2_t {
        // SAFETY: the caller's `#[target_feature(enable = "aes")]` provides PMULL.
        unsafe {
            let lo = vmull_p64(vgetq_lane_u64::<0>(x), vgetq_lane_u64::<0>(kv));
            let hi = vmull_high_p64(vreinterpretq_p64_u64(x), vreinterpretq_p64_u64(kv));
            veorq_u64(vreinterpretq_u64_p128(lo), vreinterpretq_u64_p128(hi))
        }
    }

    #[inline(always)]
    unsafe fn ld(p: *const u8) -> uint64x2_t {
        // SAFETY: caller guarantees 16 readable bytes at p (vld1q_u8 has no alignment needs).
        unsafe { vreinterpretq_u64_u8(vld1q_u8(p)) }
    }

    #[inline(always)]
    unsafe fn kv(k: [u64; 2]) -> uint64x2_t {
        // SAFETY: reads the 2-element local array.
        unsafe { vld1q_u64(k.as_ptr()) }
    }

    /// CRC-64 raw register update with PMULL folding. Needs `data.len() >= 128`.
    ///
    /// Invariant: CRC(v, data) == CRC(0, data with v xored into its first 8 bytes), and CRC(0, M)
    /// is unchanged when a leading 128-bit block X followed by `d` bits is replaced by
    /// `X * x^d mod P` xored into the block `d` bits later. After folding, the remaining state is
    /// a 16-byte block that is reduced with the table code (together with the tail bytes).
    ///
    /// # Safety
    /// CPU must support `aes` (PMULL).
    #[target_feature(enable = "neon,aes")]
    pub unsafe fn crc64_update_pmull(v: u64, data: &[u8]) -> u64 {
        debug_assert!(data.len() >= 128 && std::arch::is_aarch64_feature_detected!("aes"));
        let n = data.len();
        let p = data.as_ptr();
        // SAFETY: every load below reads 16 bytes at offset `off` with `off + 16 <= n`:
        // the 8-lane loop runs while `off + 128 <= n`, the 1-lane loop while `off + 16 <= n`.
        unsafe {
            let mut x = [vdupq_n_u64(0); 8];
            for (i, xi) in x.iter_mut().enumerate() {
                *xi = ld(p.add(i * 16));
            }
            x[0] = veorq_u64(x[0], vsetq_lane_u64::<0>(v, vdupq_n_u64(0)));
            let mut off = 128;
            let k1024 = kv(K_1024);
            while off + 128 <= n {
                debug_assert!(off + 128 <= n);
                let q = p.add(off);
                for (i, xi) in x.iter_mut().enumerate() {
                    *xi = veorq_u64(fold(*xi, k1024), ld(q.add(i * 16)));
                }
                off += 128;
            }
            let mut acc = x[7];
            for i in 0..7 {
                acc = veorq_u64(acc, fold(x[i], kv(K_LANES[i])));
            }
            let k128 = kv(K_128);
            while off + 16 <= n {
                debug_assert!(off + 16 <= n);
                acc = veorq_u64(fold(acc, k128), ld(p.add(off)));
                off += 16;
            }
            let mut last = [0u8; 16];
            vst1q_u8(last.as_mut_ptr(), vreinterpretq_u8_u64(acc));
            let r = crc64_update_t12(0, &last);
            crc64_update_t12(r, &data[off..])
        }
    }
}

type Crc64Fn = fn(u64, &[u8]) -> u64;

#[cfg(target_arch = "aarch64")]
fn crc64_pmull_safe(v: u64, data: &[u8]) -> u64 {
    if data.len() < 128 {
        return crc64_update_t12(v, data);
    }
    debug_assert!(std::arch::is_aarch64_feature_detected!("aes"));
    // SAFETY: only selected by `select_func` after runtime detection of PMULL (`aes`).
    unsafe { pmull::crc64_update_pmull(v, data) }
}

fn select_func() -> Crc64Fn {
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("aes") {
            return crc64_pmull_safe;
        }
    }
    crc64_update_t12
}

static CRC64_FUNC: std::sync::OnceLock<Crc64Fn> = std::sync::OnceLock::new();

/// 7-Zip's `Crc64Update` (raw register; start with [`CRC64_INIT_VAL`], finish with `^ CRC64_INIT_VAL`).
/// Uses the fastest available implementation.
#[inline]
pub fn crc64_update_raw(v: u64, data: &[u8]) -> u64 {
    if data.len() < 128 {
        return crc64_update_t12(v, data);
    }
    (CRC64_FUNC.get_or_init(select_func))(v, data)
}

/// `XzCrc64UpdateT12`: portable 12-table slicing code (raw register).
pub fn crc64_update_t12(mut v: u64, data: &[u8]) -> u64 {
    let (chunks, rem) = data.as_chunks::<NUM_TABLES>();
    for p in chunks {
        let v0 = (v as u32) ^ rd32(p, 0);
        let v1 = ((v >> 32) as u32) ^ rd32(p, 4);
        let w = rd32(p, 8);
        v = q32(0, w) ^ (q32(2, v0) ^ q32(1, v1));
    }
    for &b in rem {
        v = update_byte(v, b);
    }
    v
}

/// CRC-64/XZ update with zlib-like semantics: `crc` is a finished CRC (0 for empty input).
#[inline]
pub fn crc64_update(crc: u64, data: &[u8]) -> u64 {
    crc64_update_raw(crc ^ CRC64_INIT_VAL, data) ^ CRC64_INIT_VAL
}

/// `Crc64Calc`.
#[inline]
pub fn crc64_calc(data: &[u8]) -> u64 {
    crc64_update(0, data)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn check_value() {
        assert_eq!(crc64_update(0, b"123456789"), 0x995D_C9BB_DF19_39FA);
        let d: Vec<u8> = (0..5000u32).map(|i| (i * 7 + (i >> 3)) as u8).collect();
        let mut slow = CRC64_INIT_VAL;
        for &b in &d {
            slow = update_byte(slow, b);
        }
        assert_eq!(crc64_update(0, &d), slow ^ CRC64_INIT_VAL);
        assert_eq!(crc64_update(crc64_update(0, &d[..1234]), &d[1234..]), crc64_update(0, &d));
    }

    #[test]
    fn fast_path_matches_table() {
        let d: Vec<u8> = (0..20000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        for start in [0usize, 1, 3, 7, 8, 15] {
            for len in [0usize, 1, 15, 16, 127, 128, 129, 143, 144, 255, 256, 257, 1000, 4095, 4096, 19000] {
                let s = &d[start..start + len];
                for v in [CRC64_INIT_VAL, 0, 0x0123_4567_89AB_CDEF] {
                    assert_eq!(crc64_update_raw(v, s), crc64_update_t12(v, s), "start {start} len {len}");
                }
            }
        }
    }
}
