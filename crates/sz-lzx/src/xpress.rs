//! Port of 7z2606-src/CPP/7zip/Compress/XpressDecoder.{h,cpp}: XPRESS Huffman (LZ77 +
//! Huffman, used by WIM chunks).
//!
//! The canonical Huffman code of each chunk is decoded as in XpressDecoder.cpp
//! (`NHuffman::CDecoder<15, 512, 10>`, `k_BuildMode_Full`), but with this port's own tables:
//! one lookup table for short codes, which for literal-heavy chunks is 12 bits wide and also
//! decodes two literals at once, and a canonical search for longer codes. Results (output and
//! S_OK / S_FALSE) are the same as the original's.

use sz_core::{Result, SzError};

/// (out) buffer must be larger than (outSize) by this value.
pub const ADDITIONAL_OUTPUT_BUF_SIZE: usize = 32;

const NUM_HUFF_BITS: u32 = 15;
const NUM_LEN_BITS: u32 = 4;
const LEN_MASK: u32 = (1 << NUM_LEN_BITS) - 1;
const NUM_POS_SLOTS: usize = 16;
const NUM_SYMS: usize = 256 + (NUM_POS_SLOTS << NUM_LEN_BITS);

/// Decode_WithExceedWrite. `out.len()` must be at least `out_size + ADDITIONAL_OUTPUT_BUF_SIZE`
/// (match copies may write up to 32 bytes after `out_size`).
pub fn decode_with_exceed_write(input: &[u8], out: &mut [u8], out_size: usize) -> Result<()> {
    let mut dec = XpressDecoder::new();
    dec.decode(input, out, out_size)
}

/// Bits of the primary lookup table (codes up to this length, and pairs of literals whose
/// codes fit together, are decoded with one lookup) for literal-heavy chunks.
const FAST_BITS: u32 = 12;
/// Table bits for the other chunks (no pairs: the smaller table is cheaper to build;
/// XpressDecoder.cpp uses 10 bits).
const FAST_BITS_SMALL: u32 = 11;
/// Literal-heavy: the literal codes cover at least this share (of 2^15) of the code space.
const PAIR_MIN_LIT_MASS: u32 = 70 * (1 << NUM_HUFF_BITS) / 100;
/// Fast table entry: bits 0..9 first symbol, 9..17 second literal (pairs), 17..21 length of the
/// first code, 21..25 total length, bit 31 = pair of literals. 0 = longer code.
const PAIR_FLAG: u32 = 1 << 31;
/// Pairs are only built when the first code leaves at least this many bits.
const PAIR_MIN_REM: u32 = 4;

/// Per-chunk decoding tables.
struct Tables {
    /// Lookup table of `1 << fb` entries (allocated for FAST_BITS).
    fast: Box<[u32]>,
    fb: u32,
    /// `fast` has pairs (and `fb == FAST_BITS`).
    pairs: bool,
    /// Canonical search for codes longer than `fb`: per length, the first code, the number of
    /// codes and the index of the first symbol in `long_syms`.
    first: [u32; 16],
    count: [u32; 16],
    offs: [u32; 16],
    long_syms: [u16; NUM_SYMS],
}

impl Tables {
    fn new() -> Self {
        Tables {
            fast: vec![0u32; 1 << FAST_BITS].into_boxed_slice(),
            fb: FAST_BITS_SMALL,
            pairs: false,
            first: [0; 16],
            count: [0; 16],
            offs: [0; 16],
            long_syms: [0; NUM_SYMS],
        }
    }

    /// `Build(levels, k_BuildMode_Full)`: false unless the lengths form a complete code.
    fn build(&mut self, lens: &[u8; NUM_SYMS]) -> bool {
        const MASS: [u32; 16] = {
            let mut m = [0u32; 16];
            let mut i = 1;
            while i < 16 {
                m[i] = 1 << (NUM_HUFF_BITS as usize - i);
                i += 1;
            }
            m
        };
        let mut counts = [0u32; 16];
        let mut lit_mass = 0u32;
        for (i, &l) in lens.iter().enumerate() {
            counts[l as usize] += 1;
            if i < 256 {
                lit_mass += MASS[l as usize];
            }
        }
        counts[0] = 0;
        let kraft: u32 = (1..16).map(|l| counts[l] * MASS[l]).sum();
        if kraft != 1 << NUM_HUFF_BITS {
            return false;
        }
        let pairs = lit_mass >= PAIR_MIN_LIT_MASS;
        let fb = if pairs { FAST_BITS } else { FAST_BITS_SMALL };
        self.fb = fb;
        self.pairs = pairs;
        // canonical codes: first code of each length; long-code symbol slots
        let mut next = [0u32; 16];
        let mut code = 0u32;
        let mut off = 0u32;
        for len in 1..16 {
            code = (code + counts[len - 1]) << 1;
            next[len] = code;
            self.first[len] = code;
            self.count[len] = counts[len];
            if len as u32 > fb {
                self.offs[len] = off;
                off += counts[len];
            }
        }
        let fast = &mut self.fast[..1 << fb];
        let covered: u32 = (1..=fb as usize).map(|l| counts[l] << (fb as usize - l)).sum();
        // codes of at most fb bits are a prefix of the table; longer codes come after `covered`
        let mut starts = [0u16; 256];
        let mut pos = self.offs;
        for (sym, &l) in lens.iter().enumerate() {
            let l = l as u32;
            if l == 0 {
                continue;
            }
            let c = next[l as usize];
            next[l as usize] += 1;
            if l > fb {
                self.long_syms[pos[l as usize] as usize] = sym as u16;
                pos[l as usize] += 1;
                continue;
            }
            let start = c << (fb - l);
            if sym < 256 {
                starts[sym] = start as u16;
            }
            fill_pow2(&mut fast[start as usize..(start + (1 << (fb - l))) as usize], sym as u32 | (l << 17) | (l << 21));
        }
        fast[covered as usize..].fill(0);
        if pairs {
            build_pairs(lens, fast, fb, &starts);
        }
        true
    }

    /// Code longer than `fb` bits at the top of `v`: `(sym, len)`.
    #[inline(never)]
    fn decode_long(&self, v: u32) -> (u32, u32) {
        for len in self.fb + 1..=NUM_HUFF_BITS {
            let d = (v >> (32 - len)).wrapping_sub(self.first[len as usize]);
            if d < self.count[len as usize] {
                return (self.long_syms[(self.offs[len as usize] + d) as usize] as u32, len);
            }
        }
        // not reachable for a complete code
        (0, NUM_HUFF_BITS + 1)
    }
}

/// Adds the pairs to a table filled with single codes: a literal followed by a literal code
/// that fits in the remaining bits (taken from the single-code part of the entry for those
/// bits, which this pass doesn't change).
fn build_pairs(lens: &[u8; NUM_SYMS], fast: &mut [u32], fb: u32, starts: &[u16; 256]) {
    for (sym, &l) in lens.iter().enumerate().take(256) {
        let l = l as u32;
        if l == 0 || l + PAIR_MIN_REM > fb {
            continue;
        }
        let rem = fb - l;
        let start = starts[sym] as u32;
        let mut t = 0u32;
        while t < 1 << rem {
            let e2 = fast[(t << l) as usize];
            let (s2, l2) = (e2 & 0x1FF, (e2 >> 17) & 0xF);
            if e2 != 0 && l2 <= rem && s2 < 256 {
                let n = 1u32 << (rem - l2);
                let i = (start + t) as usize;
                fill_pow2(&mut fast[i..i + n as usize], sym as u32 | (s2 << 9) | (l << 17) | ((l + l2) << 21) | PAIR_FLAG);
                t += n;
            } else {
                t += 1;
            }
        }
    }
}

/// Reusable XPRESS decoder (keeps the table allocation).
pub struct XpressDecoder {
    tables: Box<Tables>,
}

impl Default for XpressDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl XpressDecoder {
    pub fn new() -> Self {
        XpressDecoder { tables: Box::new(Tables::new()) }
    }

    pub fn decode(&mut self, input: &[u8], out: &mut [u8], out_size: usize) -> Result<()> {
        assert!(out.len() >= out_size + ADDITIONAL_OUTPUT_BUF_SIZE);
        if decode_impl(&mut self.tables, input, out, out_size) { Ok(()) } else { Err(SzError::Data(String::new())) }
    }
}

/// `dst.fill(v)` for the short power-of-two runs of the table builders (cheaper than the
/// generic fill for 1..4 entries).
#[inline(always)]
fn fill_pow2(dst: &mut [u32], v: u32) {
    match dst.len() {
        1 => dst[0] = v,
        2 => {
            dst[0] = v;
            dst[1] = v;
        }
        _ => {
            for c in dst.as_chunks_mut::<4>().0 {
                c.copy_from_slice(&[v; 4]);
            }
        }
    }
}

fn decode_impl(tables: &mut Tables, input: &[u8], out: &mut [u8], out_size: usize) -> bool {
    let in_size = input.len();
    if in_size < NUM_SYMS / 2 + 4 {
        return false;
    }
    {
        let mut levels = [0u8; NUM_SYMS];
        for i in 0..NUM_SYMS / 2 {
            let b = input[i];
            levels[i * 2] = b & 0xF;
            levels[i * 2 + 1] = b >> 4;
        }
        if !tables.build(&levels) {
            return false;
        }
    }
    if tables.pairs {
        decode_loop::<true, FAST_BITS>(tables, input, out, out_size)
    } else {
        decode_loop::<false, FAST_BITS_SMALL>(tables, input, out, out_size)
    }
}

/// The decoding loop of `Decode_WithExceedWrite`, for a `fast` table of `FB` bits (with pairs of
/// literals if `PAIRS`).
#[inline(always)]
fn decode_loop<const PAIRS: bool, const FB: u32>(tables: &Tables, input: &[u8], out: &mut [u8], out_size: usize) -> bool {
    let in_size = input.len();
    debug_assert!(in_size >= NUM_SYMS / 2 + 4 && tables.fb == FB);
    let fast = &tables.fast[..];
    let lim = in_size - 1; // index of last byte
    let mut inp = NUM_SYMS / 2;
    let get16 = |i: usize| u16::from_le_bytes([input[i], input[i + 1]]) as u32;
    let mut value: u32 = (get16(inp) << 16) | get16(inp + 2);
    inp += 4;
    let mut bit_pos: u32 = 0; // how many bits in value were processed
    debug_assert!(out.len() >= out_size + ADDITIONAL_OUTPUT_BUF_SIZE);
    let out_ptr = out.as_mut_ptr();
    let mut dest = 0usize;
    let out_lim = out_size;
    let in_ptr = input.as_ptr();

    macro_rules! normalize {
        () => {
            if bit_pos > 16 {
                if inp >= lim {
                    return false;
                }
                bit_pos -= 16;
                debug_assert!(inp + 1 < in_size);
                // SAFETY: inp < lim == in_size - 1, so inp + 1 < in_size == input.len().
                let w = unsafe { u16::from_le_bytes([*in_ptr.add(inp), *in_ptr.add(inp + 1)]) };
                value |= (w as u32) << bit_pos;
                inp += 2;
            }
        };
    }

    loop {
        debug_assert!(FB <= FAST_BITS && fast.len() == 1 << FAST_BITS);
        // SAFETY: index < 1 << FB <= fast.len().
        let e = unsafe { *fast.get_unchecked((value >> (32 - FB)) as usize) };
        // Two literals with one lookup. Equivalent to two iterations of the generic path: the
        // top FAST_BITS bits of `value` are stream bits (BitPos <= 16), at most one refill is
        // needed for both codes either way, and the second `dest >= out_lim` check can't stop.
        if PAIRS && e & PAIR_FLAG != 0 && out_lim - dest >= 2 {
            debug_assert!(dest + 2 <= out_lim);
            let w = (e & 0xFF) | ((e >> 1) & 0xFF00);
            // SAFETY: dest + 2 <= out_lim == out_size <= out.len().
            unsafe { (out_ptr.add(dest) as *mut u16).write_unaligned((w as u16).to_le()) };
            dest += 2;
            let nb = (e >> 21) & 0xF;
            bit_pos += nb;
            value <<= nb;
            normalize!();
            continue;
        }
        let (sym, nb) = if e != 0 {
            (e & 0x1FF, (e >> 17) & 0xF)
        } else {
            let (sym, nb) = tables.decode_long(value);
            if nb > NUM_HUFF_BITS {
                return false;
            }
            (sym, nb)
        };
        bit_pos += nb;
        value <<= nb;
        normalize!();

        if dest >= out_lim {
            return sym == 256 && value == 0 && inp == lim + 1;
        }

        if sym < 256 {
            debug_assert!(dest < out_lim);
            // SAFETY: dest < out_lim == out_size <= out.len().
            unsafe { *out_ptr.add(dest) = sym as u8 };
            dest += 1;
        } else {
            let dist_bits = (sym as u8 as u32) >> NUM_LEN_BITS;
            let mut len = sym & LEN_MASK;
            if len == LEN_MASK {
                if inp > lim {
                    return false;
                }
                len = input[inp] as u32;
                inp += 1;
                if len == 0xFF {
                    if inp >= lim {
                        return false;
                    }
                    len = get16(inp);
                    inp += 2;
                } else {
                    len += LEN_MASK;
                }
            }
            len += 3;
            let len = len as usize;
            if len > out_lim - dest {
                return false;
            }
            if dist_bits == 0 {
                // d == 1
                if dest == 0 {
                    return false;
                }
                // SAFETY: 1 <= dest, dest + len <= out_size, and out.len() >= out_size + 32
                // covers the chunk overshoot (< 16 bytes).
                unsafe { copy_match_1(out_ptr.add(dest), out_ptr.add(dest + len)) };
                dest += len;
            } else {
                let mut d = value >> (32 - dist_bits);
                bit_pos += dist_bits;
                value <<= dist_bits;
                d += 1 << dist_bits;
                normalize!();
                let d = d as usize;
                if d > dest {
                    return false;
                }
                // SAFETY: 2 <= d <= dest, dest + len <= out_size, and out.len() >= out_size + 32
                // covers the chunk overshoot (< 16 bytes).
                unsafe { copy_match_non1(out_ptr.add(dest), d, out_ptr.add(dest + len)) };
                dest += len;
            }
        }
    }
}

/// `CopyMatch_1`: fills `[dest, lim)` with `dest[-1]`, writing whole 16-byte chunks.
///
/// # Safety
/// `dest - 1` must be readable, and `[dest, lim + 15)` writable (`lim > dest`).
#[inline(always)]
unsafe fn copy_match_1(mut dest: *mut u8, lim: *mut u8) {
    debug_assert!(lim > dest);
    // SAFETY: guaranteed by the caller.
    unsafe {
        let v = (*dest.sub(1) as u64).wrapping_mul(0x0101_0101_0101_0101);
        (dest as *mut u64).write_unaligned(v);
        (dest.add(8) as *mut u64).write_unaligned(v);
        dest = dest.add(16);
        if dest >= lim {
            return;
        }
        loop {
            (dest as *mut u64).write_unaligned(v);
            (dest.add(8) as *mut u64).write_unaligned(v);
            dest = dest.add(16);
            if dest >= lim {
                break;
            }
        }
    }
}

/// `CopyMatch_Non1`: LZ copy of `[dest, lim)` from `dest - offset` (`offset >= 2`), in whole
/// chunks (up to 15 bytes are written after `lim`).
///
/// # Safety
/// `offset >= 2`, `dest - offset` must be inside the same buffer, and `[dest, lim + 15)`
/// writable (`lim > dest`).
#[inline(always)]
unsafe fn copy_match_non1(mut dest: *mut u8, offset: usize, lim: *mut u8) {
    debug_assert!(offset >= 2 && lim > dest);
    // SAFETY: guaranteed by the caller; every chunk reads `src[..n]` with `src + n <= dest`
    // (n <= offset) before writing `dest[..n]`, so reads see the bytes already produced.
    unsafe {
        let mut src = dest.sub(offset) as *const u8;
        if offset >= 16 {
            // short matches first: one chunk, no loop setup
            copy16(src, dest);
            src = src.add(16);
            dest = dest.add(16);
            if dest >= lim {
                return;
            }
            loop {
                copy16(src, dest);
                src = src.add(16);
                dest = dest.add(16);
                if dest >= lim {
                    break;
                }
                copy16(src, dest);
                src = src.add(16);
                dest = dest.add(16);
                if dest >= lim {
                    break;
                }
            }
        } else if offset >= 8 {
            (dest as *mut u64).write_unaligned((src as *const u64).read_unaligned());
            (dest.add(8) as *mut u64).write_unaligned((src.add(8) as *const u64).read_unaligned());
            src = src.add(16);
            dest = dest.add(16);
            if dest >= lim {
                return;
            }
            loop {
                (dest as *mut u64).write_unaligned((src as *const u64).read_unaligned());
                src = src.add(8);
                dest = dest.add(8);
                if dest >= lim {
                    break;
                }
            }
        } else if offset >= 4 {
            (dest as *mut u32).write_unaligned((src as *const u32).read_unaligned());
            (dest.add(4) as *mut u32).write_unaligned((src.add(4) as *const u32).read_unaligned());
            src = src.add(8);
            dest = dest.add(8);
            if dest >= lim {
                return;
            }
            loop {
                (dest as *mut u32).write_unaligned((src as *const u32).read_unaligned());
                (dest.add(4) as *mut u32).write_unaligned((src.add(4) as *const u32).read_unaligned());
                src = src.add(8);
                dest = dest.add(8);
                if dest >= lim {
                    break;
                }
            }
        } else if offset == 2 {
            let w = (src as *const u16).read_unaligned() as u32;
            let w = w | (w << 16);
            loop {
                (dest as *mut u32).write_unaligned(w);
                dest = dest.add(4);
                if dest >= lim {
                    break;
                }
            }
        } else {
            // offset == 3
            let b0 = *src;
            let w1 = (src.add(1) as *const u16).read_unaligned();
            loop {
                *dest = b0;
                (dest.add(1) as *mut u16).write_unaligned(w1);
                dest = dest.add(3);
                if dest >= lim {
                    break;
                }
            }
        }
    }
}

/// 16-byte copy between non-overlapping locations.
///
/// # Safety
/// 16 bytes readable at `src`, writable at `dst`, `src + 16 <= dst` or `dst + 16 <= src`.
#[inline(always)]
unsafe fn copy16(src: *const u8, dst: *mut u8) {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: NEON is part of the aarch64 baseline; pointers as guaranteed by the caller.
    unsafe {
        use core::arch::aarch64::{vld1q_u8, vst1q_u8};
        vst1q_u8(dst, vld1q_u8(src));
    }
    #[cfg(not(target_arch = "aarch64"))]
    // SAFETY: as guaranteed by the caller.
    unsafe {
        (dst as *mut u64).write_unaligned((src as *const u64).read_unaligned());
        (dst.add(8) as *mut u64).write_unaligned((src.add(8) as *const u64).read_unaligned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reference LZ copy.
    fn copy_ref(buf: &mut [u8], dest: usize, offset: usize, len: usize) {
        for i in dest..dest + len {
            buf[i] = buf[i - offset];
        }
    }

    #[test]
    fn match_copies() {
        for offset in 1..40usize {
            for len in 3..80usize {
                let mut a: Vec<u8> = (0..300u32).map(|i| (i * 37 + 11) as u8).collect();
                let mut b = a.clone();
                let dest = 100;
                copy_ref(&mut a, dest, offset, len);
                // SAFETY: dest >= offset, dest + len + 15 < buffer length.
                unsafe {
                    let p = b.as_mut_ptr();
                    if offset == 1 {
                        copy_match_1(p.add(dest), p.add(dest + len));
                    } else {
                        copy_match_non1(p.add(dest), offset, p.add(dest + len));
                    }
                }
                assert_eq!(a[..dest + len], b[..dest + len], "offset {offset} len {len}");
                assert_eq!(a[dest + len + 16..], b[dest + len + 16..], "offset {offset} len {len}: overshoot");
            }
        }
    }
}
