//! Marker search shared by the BCJ2 decoder and encoder: the `ONE_ITER` loops of
//! 7z2606-src/C/Bcj2.c and C/Bcj2Enc.c look byte by byte for a byte that completes a branch
//! marker: `e8`/`e9` (CALL/JMP), or `8x` preceded by `0f` (Jcc). This module finds the first
//! such byte with NEON (aarch64) or 64-bit SWAR (portable), which is equivalent to the byte loop
//! and lets the caller copy the marker-free run with one `memcpy`.

/// Index of the first byte in `s` that completes a marker, where `prev` is the byte before
/// `s[0]`. Returns `None` if there is none.
#[cfg_attr(
    all(target_arch = "aarch64", target_feature = "neon"),
    allow(dead_code)
)] // used by tests
#[inline]
pub(crate) fn find_marker(prev: u8, s: &[u8]) -> Option<usize> {
    if s.is_empty() {
        return None;
    }
    if is_marker(prev, s[0]) {
        return Some(0);
    }
    // From here every candidate i >= 1 has its previous byte inside `s`.
    find_marker_from1(s)
}

/// Copies `src` to `dst[..src.len()]` up to and including the first byte that completes a
/// marker (`prev` is the byte before `src[0]`) and returns its index; copies all of `src` and
/// returns `None` if there is no marker. Bytes of `dst` after the marker (within
/// `src.len()`) may also have been overwritten with source bytes.
#[inline]
pub(crate) fn copy_until_marker(prev: u8, src: &[u8], dst: &mut [u8]) -> Option<usize> {
    let n = src.len();
    assert!(dst.len() >= n);
    if n == 0 {
        return None;
    }
    dst[0] = src[0];
    if is_marker(prev, src[0]) {
        return Some(0);
    }
    copy_from1(src, &mut dst[..n])
}

#[inline(always)]
fn copy_scalar_from(src: &[u8], dst: &mut [u8], mut i: usize) -> Option<usize> {
    while i < src.len() {
        let b = src[i];
        dst[i] = b;
        if is_marker(src[i - 1], b) {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline]
fn copy_from1(src: &[u8], dst: &mut [u8]) -> Option<usize> {
    use std::arch::aarch64::*;
    let n = src.len();
    debug_assert_eq!(dst.len(), n);
    let mut i = 1usize;
    if n >= 17 {
        // SAFETY: NEON is baseline on aarch64; loads read src[i-1 .. i+16) and stores write
        // dst[i .. i+16) with i >= 1 and i + 16 <= n == src.len() == dst.len().
        unsafe {
            let fe = vdupq_n_u8(0xfe);
            let e8 = vdupq_n_u8(0xe8);
            let f0 = vdupq_n_u8(0xf0);
            let x80 = vdupq_n_u8(0x80);
            let x0f = vdupq_n_u8(0x0f);
            let p = src.as_ptr();
            let q = dst.as_mut_ptr();
            while i + 16 <= n {
                debug_assert!(i >= 1 && i + 16 <= n);
                let cur = vld1q_u8(p.add(i));
                let prv = vld1q_u8(p.add(i - 1));
                vst1q_u8(q.add(i), cur);
                let m1 = vceqq_u8(vandq_u8(cur, fe), e8);
                let m2 = vandq_u8(vceqq_u8(prv, x0f), vceqq_u8(vandq_u8(cur, f0), x80));
                let m = vorrq_u8(m1, m2);
                if vmaxvq_u8(m) != 0 {
                    let nib = vshrn_n_u16::<4>(vreinterpretq_u16_u8(m));
                    let bits = vget_lane_u64::<0>(vreinterpret_u64_u8(nib));
                    return Some(i + (bits.trailing_zeros() >> 2) as usize);
                }
                i += 16;
            }
        }
    }
    copy_scalar_from(src, dst, i)
}

#[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
#[inline]
fn copy_from1(src: &[u8], dst: &mut [u8]) -> Option<usize> {
    match find_marker_from1(src) {
        Some(i) => {
            dst[1..i + 1].copy_from_slice(&src[1..i + 1]);
            Some(i)
        }
        None => {
            dst[1..].copy_from_slice(&src[1..]);
            None
        }
    }
}

#[inline(always)]
fn is_marker(prev: u8, b: u8) -> bool {
    (b & 0xfe) == 0xe8 || (prev == 0x0f && (b & 0xf0) == 0x80)
}

#[cfg_attr(
    all(target_arch = "aarch64", target_feature = "neon"),
    allow(dead_code)
)]
#[inline(always)]
fn scalar_from(s: &[u8], mut i: usize) -> Option<usize> {
    while i < s.len() {
        if is_marker(s[i - 1], s[i]) {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[allow(dead_code)]
#[inline]
fn find_marker_from1(s: &[u8]) -> Option<usize> {
    use std::arch::aarch64::*;
    let n = s.len();
    let mut i = 1usize;
    // Vector loop: bytes s[i..i+16] with their predecessors s[i-1..i+15].
    if n >= 17 {
        // SAFETY: NEON is part of the aarch64 baseline (cfg target_feature = "neon"); loads
        // read s[i-1 .. i+16) and the loop condition guarantees i + 16 <= n.
        unsafe {
            let fe = vdupq_n_u8(0xfe);
            let e8 = vdupq_n_u8(0xe8);
            let f0 = vdupq_n_u8(0xf0);
            let x80 = vdupq_n_u8(0x80);
            let x0f = vdupq_n_u8(0x0f);
            let p = s.as_ptr();
            while i + 16 <= n {
                debug_assert!(i >= 1 && i + 16 <= n);
                let cur = vld1q_u8(p.add(i));
                let prv = vld1q_u8(p.add(i - 1));
                let m1 = vceqq_u8(vandq_u8(cur, fe), e8);
                let m2 = vandq_u8(vceqq_u8(prv, x0f), vceqq_u8(vandq_u8(cur, f0), x80));
                let m = vorrq_u8(m1, m2);
                if vmaxvq_u8(m) != 0 {
                    // narrow to a 64-bit mask with 4 bits per byte
                    let nib = vshrn_n_u16::<4>(vreinterpretq_u16_u8(m));
                    let bits = vget_lane_u64::<0>(vreinterpret_u64_u8(nib));
                    return Some(i + (bits.trailing_zeros() >> 2) as usize);
                }
                i += 16;
            }
        }
    }
    scalar_from(s, i)
}

#[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
#[inline]
fn find_marker_from1(s: &[u8]) -> Option<usize> {
    const L: u64 = 0x0101_0101_0101_0101;
    const H: u64 = 0x8080_8080_8080_8080;
    const LOW7: u64 = 0x7f7f_7f7f_7f7f_7f7f;
    /// High bit set in each byte of `y` that is exactly zero.
    #[inline(always)]
    fn zero_bytes(y: u64) -> u64 {
        !(((y & LOW7).wrapping_add(LOW7)) | y | LOW7)
    }
    let n = s.len();
    let mut i = 1usize;
    while i + 8 <= n {
        let cur = u64::from_le_bytes(s[i..i + 8].try_into().unwrap());
        let prv = u64::from_le_bytes(s[i - 1..i + 7].try_into().unwrap());
        let m1 = zero_bytes((cur & (0xfe * L)) ^ (0xe8 * L));
        let m2 = zero_bytes(prv ^ (0x0f * L)) & zero_bytes((cur & (0xf0 * L)) ^ (0x80 * L));
        let m = (m1 | m2) & H;
        if m != 0 {
            return Some(i + (m.trailing_zeros() >> 3) as usize);
        }
        i += 8;
    }
    scalar_from(s, i)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn naive(prev: u8, s: &[u8]) -> Option<usize> {
        let mut p = prev;
        for (i, &b) in s.iter().enumerate() {
            if is_marker(p, b) {
                return Some(i);
            }
            p = b;
        }
        None
    }

    #[test]
    fn matches_naive() {
        let mut x = 0x1234_5678_9abc_def0u64;
        for len in 0..200usize {
            for _ in 0..50 {
                let s: Vec<u8> = (0..len)
                    .map(|_| {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        // bias towards interesting bytes
                        match x % 16 {
                            0 => 0x0f,
                            1 => 0x80 | (x >> 8) as u8 & 0xf,
                            2 => 0xe8 | (x >> 8) as u8 & 1,
                            _ => {
                                let b = (x >> 16) as u8;
                                if (b & 0xfe) == 0xe8 || (b & 0xf0) == 0x80 {
                                    0
                                } else {
                                    b
                                }
                            }
                        }
                    })
                    .collect();
                for prev in [0u8, 0x0f] {
                    assert_eq!(
                        find_marker(prev, &s),
                        naive(prev, &s),
                        "len {len} prev {prev}"
                    );
                    let mut d = vec![0xaau8; len + 3];
                    let r = copy_until_marker(prev, &s, &mut d);
                    assert_eq!(r, naive(prev, &s));
                    let k = r.map_or(len, |i| i + 1);
                    assert_eq!(&d[..k], &s[..k]);
                    assert!(d[len..].iter().all(|&b| b == 0xaa));
                    // also the fast path without markers in the first part
                    if len > 20 {
                        let mut t = s.clone();
                        for b in t[..len - 3].iter_mut() {
                            if (*b & 0xfe) == 0xe8 || *b == 0x0f {
                                *b = 1;
                            }
                        }
                        assert_eq!(find_marker(prev, &t), naive(prev, &t));
                    }
                }
            }
        }
    }
}
