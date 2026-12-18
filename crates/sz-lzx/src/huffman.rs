//! Port of 7z2606-src/CPP/7zip/Compress/HuffmanDecoder.h (NHuffman::CDecoder / CDecoder256 /
//! CDecoder7b) as used by the LZX, XPRESS and LZMS decoders.
//!
//! The decoders work on a 32-bit "value" whose most significant bits are the next bits of the
//! stream (`Z7_HUFF_DECODE_VAL_IN_HIGH32`). Short codes (`<= TABLE_BITS`) are resolved with one
//! table lookup; longer codes use the `_limits` / `_poses` canonical scheme of the original.
//! The table layout differs from the C++ one (which interleaves table entries and long-code
//! symbols in one array), but the decoded symbols, bit counts and the build checks are identical.

/// enum_BuildMode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildMode {
    Partial,
    Full,
    FullOrEmpty,
}

/// CDecoderBase<..., kNumBitsMax = MAX_BITS, m_NumSymbols, kNumTableBits = TABLE_BITS>.
#[derive(Clone)]
pub struct HuffmanDecoder<const MAX_BITS: u32, const TABLE_BITS: u32> {
    /// `limits[0]`: number of used table entries (TABLE_BITS units).
    /// `limits[k]` (k >= 1): end of codes of length `TABLE_BITS + k`, normalized to MAX_BITS bits.
    /// `limits[MAX_BITS + 1 - TABLE_BITS] = 1 << MAX_BITS`.
    limits: [u32; 18],
    /// `poses[n - TABLE_BITS - 1]`: subtract from a code of length n to get an index in `syms`.
    poses: [u32; 17],
    /// Table entries: `(sym << 8) | len` for codes of length <= TABLE_BITS.
    table: Box<[u32]>,
    /// Symbols of codes longer than TABLE_BITS.
    syms: Box<[u16]>,
    num_symbols: usize,
}

impl<const MAX_BITS: u32, const TABLE_BITS: u32> HuffmanDecoder<MAX_BITS, TABLE_BITS> {
    pub fn new(num_symbols: usize) -> Self {
        debug_assert!(MAX_BITS <= 16 && TABLE_BITS < MAX_BITS);
        HuffmanDecoder {
            limits: [0; 18],
            poses: [0; 17],
            table: vec![0u32; 1 << TABLE_BITS].into_boxed_slice(),
            syms: vec![0u16; num_symbols + (1 << TABLE_BITS)].into_boxed_slice(),
            num_symbols,
        }
    }

    pub fn num_symbols(&self) -> usize {
        self.num_symbols
    }

    /// Build(lens, buildMode). `lens.len()` must be `num_symbols`.
    pub fn build(&mut self, lens: &[u8], mode: BuildMode) -> bool {
        let n_syms = self.num_symbols;
        let lens = &lens[..n_syms];
        let max = MAX_BITS as usize;
        let tb = TABLE_BITS as usize;
        let mut counts = [0u32; 17];
        for &l in lens {
            counts[l as usize] += 1;
        }
        let mut sum: u32 = 0;
        for &c in &counts[1..=tb] {
            sum <<= 1;
            sum += c;
        }
        let mut start_pos: u32 = sum;
        self.limits[0] = start_pos;
        // `sum` continues as index base for long-code symbols (after the used table entries in the
        // C++ layout; we keep a separate array, so we rebase at the table size below).
        let table_used = sum;
        for i in (tb + 1)..=max {
            start_pos <<= 1;
            self.poses[i - (tb + 1)] = start_pos.wrapping_sub(sum);
            let cnt = counts[i];
            counts[i] = sum;
            sum += cnt;
            start_pos += cnt;
            self.limits[i - tb] = start_pos << (max - i);
        }
        self.limits[max + 1 - tb] = 1 << max;

        match mode {
            BuildMode::Partial => {
                if start_pos > (1 << max) {
                    return false;
                }
            }
            _ => {
                if mode != BuildMode::Full && start_pos == 0 {
                    return true;
                }
                if start_pos != (1 << max) {
                    return false;
                }
            }
        }

        // Table part: codes of length <= TABLE_BITS.
        let mut sum2: usize = 0;
        for (i, c) in counts.iter_mut().enumerate().take(tb + 1).skip(1) {
            let cnt = (*c as usize) << (tb - i);
            *c = (sum2 >> (tb - i)) as u32;
            sum2 += cnt;
        }
        for (sym, &l) in lens.iter().enumerate() {
            let len = l as usize;
            if len == 0 {
                continue;
            }
            let offset = counts[len] as usize;
            counts[len] += 1;
            if len > tb {
                // long code: C++ stores at _symbols[offset] where offset >= table_used.
                self.syms[offset - table_used as usize] = sym as u16;
            } else {
                let num = 1usize << (tb - len);
                let start = offset << (tb - len);
                let e = ((sym as u32) << 8) | len as u32;
                self.table[start..start + num].fill(e);
            }
        }
        // poses are relative to the C++ combined array; rebase them to `syms`.
        for p in self.poses.iter_mut().take(max - tb) {
            *p = p.wrapping_add(table_used);
        }
        true
    }

    /// Decodes one symbol from `v` (next stream bits in the high bits).
    /// Returns `(sym, num_bits)`; `num_bits == MAX_BITS + 1` means an invalid code (only possible
    /// for non-full trees).
    #[inline(always)]
    pub fn decode(&self, v: u32) -> (u32, u32) {
        let v1 = v >> (32 - TABLE_BITS);
        if v1 < self.limits[0] {
            // SAFETY: v1 < (1 << TABLE_BITS) == table.len().
            let e = unsafe { *self.table.get_unchecked(v1 as usize) };
            (e >> 8, e & 0xFF)
        } else {
            self.decode_long(v)
        }
    }

    #[inline(never)]
    fn decode_long(&self, v: u32) -> (u32, u32) {
        let val = v >> (32 - MAX_BITS);
        let mut n = TABLE_BITS + 1;
        while val >= self.limits[(n - TABLE_BITS) as usize] {
            n += 1;
        }
        if n > MAX_BITS {
            return (0, MAX_BITS + 1);
        }
        let idx = (val >> (MAX_BITS - n)).wrapping_sub(self.poses[(n - TABLE_BITS - 1) as usize]) as usize;
        match self.syms.get(idx) {
            Some(&s) => (s as u32, n),
            None => (0, MAX_BITS + 1),
        }
    }
}

/// CDecoder7b<numSymbols>: 7-bit table decoder for small alphabets (LZX aligned-offset tree).
#[derive(Clone)]
pub struct Decoder7b {
    /// `(sym << 3) | len`.
    pub lens: [u8; 128],
}

impl Default for Decoder7b {
    fn default() -> Self {
        Decoder7b { lens: [0; 128] }
    }
}

impl Decoder7b {
    pub fn build(&mut self, lens: &[u8], full: bool) -> bool {
        const MAX: usize = 7;
        let num_symbols = lens.len();
        let mut counts = [0u32; MAX + 1];
        let mut poses = [0u32; MAX + 1];
        let mut limits = [0u32; MAX + 1];
        for &l in lens {
            if l as usize > MAX {
                return false;
            }
            counts[l as usize] += 1;
        }
        limits[0] = 0;
        let max_value = 1u32 << MAX;
        let mut start_pos = 0u32;
        let mut sum = 0u32;
        for i in 1..=MAX {
            let cnt = counts[i];
            start_pos += cnt << (MAX - i);
            limits[i] = start_pos;
            counts[i] = sum;
            poses[i] = sum;
            sum += cnt;
        }
        counts[0] = sum;
        poses[0] = sum;
        if full {
            if start_pos != max_value {
                return false;
            }
        } else if start_pos > max_value {
            return false;
        }
        for (i, &l) in lens.iter().enumerate().take(num_symbols) {
            let len = l as usize;
            if len == 0 {
                continue;
            }
            let offset = counts[len];
            counts[len] += 1;
            let temp = (offset - poses[len]) << (MAX - len);
            let dest = (limits[len - 1] + temp) as usize;
            let num = 1usize << (MAX - len);
            let val = ((i << 3) + len) as u8;
            self.lens[dest..dest + num].fill(val);
        }
        if !full {
            let limit = limits[MAX] as usize;
            self.lens[limit..].fill((0x1F << 3) + 7);
        }
        true
    }

    /// Returns `(sym, num_bits)` for `v` with the next stream bits in the high bits.
    #[inline(always)]
    pub fn decode(&self, v: u32) -> (u32, u32) {
        let pair = self.lens[(v >> 25) as usize] as u32;
        (pair >> 3, pair & 7)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canonical_codes(lens: &[u8]) -> Vec<(u32, u32)> {
        // (code, len) per symbol, canonical as deflate / LZX.
        let mut bl_count = [0u32; 17];
        for &l in lens {
            bl_count[l as usize] += 1;
        }
        bl_count[0] = 0;
        let mut next = [0u32; 17];
        let mut code = 0u32;
        for bits in 1..=16 {
            code = (code + bl_count[bits - 1]) << 1;
            next[bits] = code;
        }
        lens.iter()
            .map(|&l| {
                if l == 0 {
                    (0, 0)
                } else {
                    let c = next[l as usize];
                    next[l as usize] += 1;
                    (c, l as u32)
                }
            })
            .collect()
    }

    #[test]
    fn decode_all_symbols() {
        // lengths forming a complete code with long codes beyond the table
        let mut lens = vec![0u8; 20];
        let l = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 16];
        lens[..l.len()].copy_from_slice(&l);
        let mut d = HuffmanDecoder::<16, 7>::new(20);
        assert!(d.build(&lens, BuildMode::Full));
        for (sym, (code, len)) in canonical_codes(&lens).into_iter().enumerate() {
            if len == 0 {
                continue;
            }
            let v = (code << (32 - len)) | ((1u32 << (32 - len)) - 1) >> 1;
            assert_eq!(d.decode(v), (sym as u32, len), "sym {sym}");
        }
        // incomplete code fails Full
        lens[16] = 0;
        assert!(!d.build(&lens, BuildMode::Full));
        assert!(d.build(&lens, BuildMode::Partial));
        let empty = vec![0u8; 20];
        assert!(d.build(&empty, BuildMode::FullOrEmpty));
        assert_eq!(d.decode(0x1234_5678).1, 17);
    }

    #[test]
    fn decoder7b() {
        let lens = [3u8; 8];
        let mut d = Decoder7b::default();
        assert!(d.build(&lens, true));
        for s in 0..8u32 {
            assert_eq!(d.decode(s << 29), (s, 3));
        }
    }
}
