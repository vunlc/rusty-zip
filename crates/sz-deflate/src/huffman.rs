//! Port of 7z2606-src/CPP/7zip/Compress/HuffmanDecoder.h
//!
//! The acceptance rules are those of 7-Zip's `CDecoderBase::Build(k_BuildMode_Partial)` (main and
//! distance tables: Kraft sum must be <= 1, incomplete codes are allowed and decoding an unused
//! code is a data error) and `CDecoder7b::Build(lens, false)` (code-length table: unused codes
//! decode to symbol 31, which the caller rejects).
//!
//! The table layout differs from 7-Zip's (limits + direct table): we use a two-level table whose
//! entries carry pre-decoded literal / length-base / distance-base values, so the hot loop
//! needs a single lookup per symbol.

/// Entry layout (u32):
/// bits 0..=4   : number of bits to consume (code length, or table bits for a subtable link,
///                or code length minus table bits inside a subtable)
/// bits 5..=9   : number of extra bits (length / distance), or subtable index bits for links
/// bit 10       : literal
/// bit 11       : end of block
/// bit 12       : subtable link
/// bit 13       : invalid code
/// bits 16..=31 : value (literal byte, length base incl. +3, distance base (1-based), or
///                subtable start index)
pub const E_LEN_MASK: u32 = 0x1F;
pub const E_EXTRA_SHIFT: u32 = 5;
pub const E_LIT: u32 = 1 << 10;
pub const E_EOB: u32 = 1 << 11;
pub const E_SUB: u32 = 1 << 12;
pub const E_BAD: u32 = 1 << 13;
pub const E_VAL_SHIFT: u32 = 16;

pub const LIT_TABLE_BITS: u32 = 11;
pub const DIST_TABLE_BITS: u32 = 8;
const MAX_BITS: u32 = 15;

/// Upper bound: root table + one subtable (at most 2^(15 - tablebits) entries) per long code.
pub const LIT_TABLE_SIZE: usize = (1 << LIT_TABLE_BITS) + 288 * (1 << (MAX_BITS - LIT_TABLE_BITS));
pub const DIST_TABLE_SIZE: usize = (1 << DIST_TABLE_BITS) + 32 * (1 << (MAX_BITS - DIST_TABLE_BITS));

#[inline(always)]
fn reverse(code: u32, len: u32) -> u32 {
    code.reverse_bits() >> (32 - len)
}

/// Builds a decode table for `lens` (values 0..=15). `entry_of(sym)` returns the entry without
/// its length field. Returns `false` if the code is over-subscribed (Kraft sum > 1).
pub fn build_table(table: &mut [u32], lens: &[u8], table_bits: u32, entry_of: impl Fn(usize) -> u32) -> bool {
    let mut counts = [0u32; 16];
    for &l in lens {
        counts[l as usize] += 1;
    }
    counts[0] = 0;
    // Kraft check as in CDecoderBase::Build (startPos <= 1 << kNumBitsMax).
    let mut start_pos: u32 = 0;
    for &c in &counts[1..=MAX_BITS as usize] {
        start_pos = (start_pos << 1) + c;
    }
    if start_pos > (1 << MAX_BITS) {
        return false;
    }
    let complete = start_pos == (1 << MAX_BITS);

    // canonical order (by length, then symbol)
    let mut offs = [0u16; 17];
    for len in 1..=MAX_BITS as usize {
        offs[len + 1] = offs[len] + counts[len] as u16;
    }
    let mut sorted = [0u16; 288];
    for (sym, &l) in lens.iter().enumerate() {
        if l != 0 {
            let o = &mut offs[l as usize];
            sorted[*o as usize] = sym as u16;
            *o += 1;
        }
    }

    let root_size = 1usize << table_bits;
    let bad_root = E_BAD | MAX_BITS;
    if !complete {
        table[..root_size].fill(bad_root);
    }

    let mut code: u32 = 0;
    let mut idx = 0usize;
    // long codes: (sym, len, code)
    let mut long: [(u16, u8, u16); 288] = [(0, 0, 0); 288];
    let mut num_long = 0usize;
    for len in 1..=MAX_BITS {
        for _ in 0..counts[len as usize] {
            let sym = sorted[idx] as usize;
            idx += 1;
            if len <= table_bits {
                let e = entry_of(sym) | len;
                let mut j = reverse(code, len) as usize;
                let step = 1usize << len;
                while j < root_size {
                    table[j] = e;
                    j += step;
                }
            } else {
                long[num_long] = (sym as u16, len as u8, code as u16);
                num_long += 1;
            }
            code += 1;
        }
        code <<= 1;
    }

    // subtables: codes sharing the first `table_bits` bits are contiguous in canonical order,
    // with non-decreasing lengths, so the last one of a group has the maximum length.
    let mut next = root_size;
    let mut i = 0usize;
    while i < num_long {
        let (_, len0, code0) = long[i];
        let top = (code0 as u32) >> (len0 as u32 - table_bits);
        let mut j = i;
        while j + 1 < num_long {
            let (_, l, c) = long[j + 1];
            if (c as u32) >> (l as u32 - table_bits) != top {
                break;
            }
            j += 1;
        }
        let max_len = long[j].1 as u32;
        let sub_bits = max_len - table_bits;
        let sub_size = 1usize << sub_bits;
        let sub = &mut table[next..next + sub_size];
        sub.fill(E_BAD | (MAX_BITS - table_bits));
        for &(sym, l, c) in &long[i..=j] {
            let l = l as u32;
            let e = entry_of(sym as usize) | (l - table_bits);
            let mut k = (reverse(c as u32, l) >> table_bits) as usize;
            let step = 1usize << (l - table_bits);
            while k < sub_size {
                sub[k] = e;
                k += step;
            }
        }
        table[reverse(top, table_bits) as usize] =
            E_SUB | table_bits | (sub_bits << E_EXTRA_SHIFT) | ((next as u32) << E_VAL_SHIFT);
        next += sub_size;
        i = j + 1;
    }
    true
}

/// Port of `CDecoder7b<kLevelTableSize>`: 7-bit direct table of `(sym << 3) | len`.
pub struct LevelDecoder {
    pub lens: [u8; 1 << 7],
}

impl Default for LevelDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl LevelDecoder {
    pub fn new() -> Self {
        LevelDecoder { lens: [0; 128] }
    }

    pub fn build(&mut self, lens: &[u8], full: bool) -> bool {
        const K_NUM_BITS_MAX: usize = 7;
        let mut counts = [0u32; K_NUM_BITS_MAX + 1];
        let mut poses = [0u32; K_NUM_BITS_MAX + 1];
        let mut limits = [0u32; K_NUM_BITS_MAX + 1];
        for &l in lens {
            counts[l as usize] += 1;
        }
        limits[0] = 0;
        let k_max_value = 1u32 << K_NUM_BITS_MAX;
        let mut start_pos = 0u32;
        let mut sum = 0u32;
        for i in 1..=K_NUM_BITS_MAX {
            let cnt = counts[i];
            start_pos += cnt << (K_NUM_BITS_MAX - i);
            limits[i] = start_pos;
            counts[i] = sum;
            poses[i] = sum;
            sum += cnt;
        }
        counts[0] = sum;
        poses[0] = sum;
        if full {
            if start_pos != k_max_value {
                return false;
            }
        } else if start_pos > k_max_value {
            return false;
        }
        for (i, &l) in lens.iter().enumerate() {
            let len = l as usize;
            if len == 0 {
                continue;
            }
            let offset = counts[len];
            counts[len] += 1;
            let temp = (offset - poses[len]) << (K_NUM_BITS_MAX - len);
            let dest = (limits[len - 1] + temp) as usize;
            let num = 1usize << (K_NUM_BITS_MAX - len);
            let val = ((i << 3) + len) as u8;
            self.lens[dest..dest + num].fill(val);
        }
        if !full {
            let limit = limits[K_NUM_BITS_MAX] as usize;
            self.lens[limit..].fill((0x1f << 3) + 7);
        }
        true
    }
}

/// Precomputed bit-reversal for the 7-bit level table: `LEVEL_REV[x]` maps 7 bits as read
/// from the stream (LSB first) to the MSB-first index used by `LevelDecoder::lens`.
pub static LEVEL_REV: [u8; 128] = {
    let mut t = [0u8; 128];
    let mut i = 0;
    while i < 128 {
        t[i] = ((i as u32).reverse_bits() >> 25) as u8;
        i += 1;
    }
    t
};
