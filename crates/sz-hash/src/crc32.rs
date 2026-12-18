//! Port of 7z2606-src/C/7zCrc.c, 7z2606-src/C/7zCrcOpt.c (CRC-32, polynomial 0xEDB88320).
//!
//! * Portable path: 7-Zip's slicing-by-12 little-endian table code (`CrcUpdateT12`).
//!   Words are read with `from_le_bytes`, so the same code is correct on big-endian hosts
//!   (7-Zip uses a byte-swapped table there; the result is identical).
//! * aarch64 path: ARMv8 CRC32 instructions (`__crc32d`), as `CrcUpdate_HW` in 7zCrc.c, plus a
//!   3-way interleaved variant for large buffers whose partial CRCs are merged with one PMULL
//!   carry-less multiply each (this is an addition over 7-Zip: the single dependency chain of
//!   `__crc32d` is latency-bound, three independent chains run ~3x faster).
//! * [`crc32_combine`] follows zlib's `crc32_combine` (GF(2) multiplication modulo P); 7-Zip has
//!   no equivalent, it is needed by the parallel deflate encoder.

/// Initial register value used by 7-Zip (`CRC_INIT_VAL`).
pub const CRC_INIT_VAL: u32 = 0xFFFF_FFFF;
const K_CRC_POLY: u32 = 0xEDB8_8320;
/// `Z7_CRC_NUM_TABLES_USE` in 7zCrc.c / 7zCrcOpt.c.
const NUM_TABLES: usize = 12;

const fn gen_table() -> [u32; 256 * NUM_TABLES] {
    let mut t = [0u32; 256 * NUM_TABLES];
    let mut i = 0;
    while i < 256 {
        let mut r = i as u32;
        let mut j = 0;
        while j < 8 {
            r = (r >> 1) ^ (K_CRC_POLY & 0u32.wrapping_sub(r & 1));
            j += 1;
        }
        t[i] = r;
        i += 1;
    }
    while i < 256 * NUM_TABLES {
        let r = t[i - 256];
        t[i] = t[(r & 0xFF) as usize] ^ (r >> 8);
        i += 1;
    }
    t
}

/// `g_CrcTable` (12 slicing tables). The first 256 entries are the classic byte table.
pub static CRC_TABLE: [u32; 256 * NUM_TABLES] = gen_table();

/// `CRC_UPDATE_BYTE(crc, b)` from 7zCrc.h (raw register, no pre/post inversion).
#[inline(always)]
pub fn crc_update_byte(crc: u32, b: u8) -> u32 {
    CRC_TABLE[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8)
}

#[inline(always)]
fn q(n: usize, d: u32) -> u32 {
    let t = &CRC_TABLE;
    t[(n * 4 + 3) * 0x100 + (d & 0xFF) as usize]
        ^ t[(n * 4 + 2) * 0x100 + ((d >> 8) & 0xFF) as usize]
        ^ t[(n * 4 + 1) * 0x100 + ((d >> 16) & 0xFF) as usize]
        ^ t[(n * 4) * 0x100 + (d >> 24) as usize]
}

#[inline(always)]
fn rd32(p: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([p[i], p[i + 1], p[i + 2], p[i + 3]])
}

/// `CrcUpdateT12` from 7zCrcOpt.c (raw register).
pub fn crc_update_sw(mut v: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(NUM_TABLES);
    for p in &mut chunks {
        // v ^= R(0); x = Q(1, R(1)); x ^= Q(0, R(2)); v = x ^ Q(2, v)
        let d0 = v ^ rd32(p, 0);
        let x = q(1, rd32(p, 4)) ^ q(0, rd32(p, 8));
        v = x ^ q(2, d0);
    }
    for &b in chunks.remainder() {
        v = crc_update_byte(v, b);
    }
    v
}

#[cfg(target_arch = "aarch64")]
mod hw {
    use core::arch::aarch64::*;

    const UNROLL: usize = 32; // CRC_HW_UNROLL_BYTES

    #[inline(always)]
    unsafe fn rd64(p: *const u8) -> u64 {
        debug_assert!(!p.is_null());
        // SAFETY: caller guarantees 8 readable bytes at p.
        unsafe { u64::from_le(core::ptr::read_unaligned(p as *const u64)) }
    }

    /// `CrcUpdate_HW` from 7zCrc.c.
    ///
    /// # Safety
    /// CPU must support the `crc` feature.
    #[target_feature(enable = "crc")]
    pub unsafe fn crc_update_hw(mut v: u32, data: &[u8]) -> u32 {
        let mut p = data.as_ptr();
        let mut size = data.len();
        debug_assert!(std::arch::is_aarch64_feature_detected!("crc"));
        // SAFETY: all reads below stay within data[..len] (size tracks the remaining bytes).
        unsafe {
            while size != 0 && (p as usize) & (UNROLL - 1) != 0 {
                v = __crc32b(v, *p);
                p = p.add(1);
                size -= 1;
            }
            if size >= UNROLL {
                let lim = p.add(size & !(UNROLL - 1));
                size &= UNROLL - 1;
                loop {
                    debug_assert!(p < lim);
                    v = __crc32d(v, rd64(p));
                    v = __crc32d(v, rd64(p.add(8)));
                    v = __crc32d(v, rd64(p.add(16)));
                    v = __crc32d(v, rd64(p.add(24)));
                    p = p.add(UNROLL);
                    if p == lim {
                        break;
                    }
                }
            }
            while size != 0 {
                v = __crc32b(v, *p);
                p = p.add(1);
                size -= 1;
            }
        }
        v
    }

    /// Shifts raw CRC register `c` forward over `n` zero bytes, where `k = x^(8n-33) mod P`.
    #[inline(always)]
    unsafe fn shift(c: u32, k: u32) -> u32 {
        debug_assert!(std::arch::is_aarch64_feature_detected!("crc") && std::arch::is_aarch64_feature_detected!("aes"));
        // SAFETY: caller has verified crc+aes(pmull) support.
        unsafe {
            let prod = vmull_p64(c as u64, k as u64);
            __crc32d(0, prod as u64)
        }
    }

    /// Three independent `__crc32d` chains over consecutive lanes of `L` bytes, merged with
    /// PMULL. `k1 = x^(8L-33)`, `k2 = x^(16L-33)`.
    #[target_feature(enable = "crc,aes")]
    unsafe fn crc_3way<const L: usize>(mut v: u32, data: &[u8], k1: u32, k2: u32) -> (u32, usize) {
        let stripe = 3 * L;
        let n = data.len() / stripe;
        let mut p = data.as_ptr();
        for _ in 0..n {
            let (mut a, mut b, mut c) = (v, 0u32, 0u32);
            debug_assert!(n * stripe <= data.len());
            // SAFETY: n * stripe <= data.len(); each lane reads L bytes inside the stripe.
            unsafe {
                let pb = p.add(L);
                let pc = p.add(2 * L);
                let mut i = 0;
                while i < L {
                    a = __crc32d(a, rd64(p.add(i)));
                    b = __crc32d(b, rd64(pb.add(i)));
                    c = __crc32d(c, rd64(pc.add(i)));
                    a = __crc32d(a, rd64(p.add(i + 8)));
                    b = __crc32d(b, rd64(pb.add(i + 8)));
                    c = __crc32d(c, rd64(pc.add(i + 8)));
                    i += 16;
                }
                v = shift(a, k2) ^ shift(b, k1) ^ c;
                p = p.add(stripe);
            }
        }
        (v, n * stripe)
    }

    const BIG: usize = 4096;
    const SMALL: usize = 256;
    const K_BIG1: u32 = super::xpow_mod(8 * BIG as u64 - 33);
    const K_BIG2: u32 = super::xpow_mod(16 * BIG as u64 - 33);
    const K_SMALL1: u32 = super::xpow_mod(8 * SMALL as u64 - 33);
    const K_SMALL2: u32 = super::xpow_mod(16 * SMALL as u64 - 33);

    /// # Safety
    /// CPU must support `crc` and `aes` (PMULL).
    #[target_feature(enable = "crc,aes")]
    pub unsafe fn crc_update_hw_3way(v: u32, data: &[u8]) -> u32 {
        debug_assert!(std::arch::is_aarch64_feature_detected!("crc") && std::arch::is_aarch64_feature_detected!("aes"));
        // SAFETY: features are guaranteed by the caller.
        unsafe {
            let (v, done) = crc_3way::<BIG>(v, data, K_BIG1, K_BIG2);
            let data = &data[done..];
            let (v, done) = crc_3way::<SMALL>(v, data, K_SMALL1, K_SMALL2);
            crc_update_hw(v, &data[done..])
        }
    }
}

/// Computes `x^e mod P` in the reflected bit order used by CRC-32 (zlib's `x2nmodp` idea,
/// evaluated by square-and-multiply in const context).
pub(crate) const fn xpow_mod(mut e: u64) -> u32 {
    let mut p: u32 = 1 << 31; // x^0
    let mut sq: u32 = 1 << 30; // x^1, then x^2, x^4, ...
    while e != 0 {
        if e & 1 != 0 {
            p = multmodp(sq, p);
        }
        sq = multmodp(sq, sq);
        e >>= 1;
    }
    p
}

/// zlib `multmodp`: a(x) * b(x) mod P, reflected representation.
const fn multmodp(a: u32, mut b: u32) -> u32 {
    let mut m: u32 = 1 << 31;
    let mut p: u32 = 0;
    loop {
        if a & m != 0 {
            p ^= b;
            if a & (m - 1) == 0 {
                break;
            }
        }
        m >>= 1;
        if m == 0 {
            break;
        }
        b = if b & 1 != 0 { (b >> 1) ^ K_CRC_POLY } else { b >> 1 };
    }
    p
}

type CrcFn = fn(u32, &[u8]) -> u32;

#[cfg(target_arch = "aarch64")]
fn crc_hw_safe(v: u32, data: &[u8]) -> u32 {
    debug_assert!(std::arch::is_aarch64_feature_detected!("crc"));
    // SAFETY: only selected by `select_func` after runtime detection of `crc`.
    unsafe { hw::crc_update_hw(v, data) }
}

#[cfg(target_arch = "aarch64")]
fn crc_hw3_safe(v: u32, data: &[u8]) -> u32 {
    debug_assert!(std::arch::is_aarch64_feature_detected!("crc") && std::arch::is_aarch64_feature_detected!("aes"));
    // SAFETY: only selected by `select_func` after runtime detection of `crc` and `pmull`.
    unsafe { hw::crc_update_hw_3way(v, data) }
}

fn select_func() -> CrcFn {
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("crc") {
            if std::arch::is_aarch64_feature_detected!("pmull") {
                return crc_hw3_safe;
            }
            return crc_hw_safe;
        }
    }
    crc_update_sw
}

static CRC_FUNC: std::sync::OnceLock<CrcFn> = std::sync::OnceLock::new();

/// `z7_GetFunc_CrcUpdate(algo)`: 0 = default (fastest), 12 = table code (`CrcUpdateT12`),
/// 64 = ARMv8 hardware single chain. Returns `None` if `algo` is not available.
pub fn get_func_crc_update(algo: u32) -> Option<fn(u32, &[u8]) -> u32> {
    match algo {
        0 => Some(crc_update),
        12 => Some(crc_update_sw),
        #[cfg(target_arch = "aarch64")]
        64 if std::arch::is_aarch64_feature_detected!("crc") => Some(crc_hw_safe),
        _ => None,
    }
}

/// 7-Zip's `CrcUpdate(v, data, size)`: updates the raw register (start with [`CRC_INIT_VAL`],
/// finish with `^ CRC_INIT_VAL`).
#[inline]
pub fn crc_update(v: u32, data: &[u8]) -> u32 {
    if data.len() < 16 {
        let mut v = v;
        for &b in data {
            v = crc_update_byte(v, b);
        }
        return v;
    }
    (CRC_FUNC.get_or_init(select_func))(v, data)
}

/// 7-Zip's `CrcCalc`: CRC-32 of `data`.
#[inline]
pub fn crc_calc(data: &[u8]) -> u32 {
    crc_update(CRC_INIT_VAL, data) ^ CRC_INIT_VAL
}

/// zlib-style CRC-32 update: `crc` is a finished CRC value (0 for empty input).
/// `crc32_update(crc32_update(0, a), b) == crc32 of a || b`.
#[inline]
pub fn crc32_update(crc: u32, data: &[u8]) -> u32 {
    crc_update(crc ^ CRC_INIT_VAL, data) ^ CRC_INIT_VAL
}

/// zlib `crc32_combine`: CRC of `A || B` from `crc1 = CRC(A)`, `crc2 = CRC(B)`, `len2 = |B|`.
pub fn crc32_combine(crc1: u32, crc2: u32, len2: u64) -> u32 {
    if len2 == 0 {
        return crc1;
    }
    multmodp(x8nmodp(len2), crc1) ^ crc2
}

/// `x^(8n) mod P` using a table of `x^(2^k)` (zlib `x2nmodp(n, 3)`).
fn x8nmodp(mut n: u64) -> u32 {
    static X2N: [u32; 32] = {
        let mut t = [0u32; 32];
        let mut p: u32 = 1 << 30;
        t[0] = p;
        let mut i = 1;
        while i < 32 {
            p = multmodp(p, p);
            t[i] = p;
            i += 1;
        }
        t
    };
    let mut p: u32 = 1 << 31;
    let mut k = 3usize;
    while n != 0 {
        if n & 1 != 0 {
            p = multmodp(X2N[k & 31], p);
        }
        n >>= 1;
        k += 1;
    }
    p
}

/// Streaming CRC-32 (7-Zip register semantics hidden).
#[derive(Clone, Copy, Debug)]
pub struct Crc32 {
    v: u32,
}

impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32 {
    pub fn new() -> Self {
        Crc32 { v: CRC_INIT_VAL }
    }
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.v = crc_update(self.v, data);
    }
    /// The CRC of all data so far (does not reset).
    #[inline]
    pub fn digest(&self) -> u32 {
        self.v ^ CRC_INIT_VAL
    }
    pub fn reset(&mut self) {
        self.v = CRC_INIT_VAL;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slow(data: &[u8]) -> u32 {
        let mut v = CRC_INIT_VAL;
        for &b in data {
            v = crc_update_byte(v, b);
        }
        v ^ CRC_INIT_VAL
    }

    #[test]
    fn check_value() {
        assert_eq!(crc32_update(0, b"123456789"), 0xCBF4_3926);
        assert_eq!(crc_calc(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_update(0, b""), 0);
        assert_eq!(crc_update_sw(CRC_INIT_VAL, b"123456789") ^ CRC_INIT_VAL, 0xCBF4_3926);
    }

    #[test]
    fn all_paths_agree() {
        let data: Vec<u8> = (0..40_000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        for &(start, len) in &[(0usize, 0usize), (1, 1), (3, 17), (5, 100), (7, 1000), (0, 12_288), (1, 13_000), (3, 39_990), (0, 40_000)] {
            let d = &data[start..start + len];
            let s = slow(d);
            assert_eq!(crc_update_sw(CRC_INIT_VAL, d) ^ CRC_INIT_VAL, s, "sw {start} {len}");
            assert_eq!(crc32_update(0, d), s, "default {start} {len}");
            #[cfg(target_arch = "aarch64")]
            if std::arch::is_aarch64_feature_detected!("crc") {
                assert_eq!(crc_hw_safe(CRC_INIT_VAL, d) ^ CRC_INIT_VAL, s);
                if std::arch::is_aarch64_feature_detected!("pmull") {
                    assert_eq!(crc_hw3_safe(CRC_INIT_VAL, d) ^ CRC_INIT_VAL, s);
                }
            }
        }
    }

    #[test]
    fn chaining_and_combine() {
        let a = b"The quick brown fox ";
        let b = b"jumps over the lazy dog";
        let whole = crc32_update(0, &[&a[..], &b[..]].concat());
        assert_eq!(crc32_update(crc32_update(0, a), b), whole);
        assert_eq!(crc32_combine(crc32_update(0, a), crc32_update(0, b), b.len() as u64), whole);
        assert_eq!(crc32_combine(whole, 0, 0), whole);
        let big = vec![0x5Au8; 100_000];
        let c1 = crc32_update(0, &big[..33_333]);
        let c2 = crc32_update(0, &big[33_333..]);
        assert_eq!(crc32_combine(c1, c2, (big.len() - 33_333) as u64), crc32_update(0, &big));
    }
}
