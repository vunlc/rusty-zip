//! Port of 7z2606-src/CPP/7zip/Compress/HuffmanDecoder.h (the `CDecoder` / `CDecoder256`
//! table-driven canonical Huffman decoder, specialised for kNumBitsMax = 15 as used by all RAR
//! decoders).

/// kNumBitsMax for every RAR Huffman table.
pub const NUM_BITS_MAX: u32 = 15;

/// enum_BuildMode
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BuildMode {
    Partial,
    Full,
    FullOrEmpty,
}

/// Bit source used by the Huffman decoder (GetValue / MovePos of the various RAR bit decoders).
pub trait BitSource {
    /// Returns the next `num_bits` bits (MSB first) without consuming them.
    fn get_value(&mut self, num_bits: u32) -> u32;
    /// Consumes `num_bits` bits.
    fn move_pos(&mut self, num_bits: u32);
}

const MAX_TABLE: usize = 1 << 10;
const MAX_SYMS: usize = 320;

/// `NHuffman::CDecoder<15, N, T>` (T = kNumTableBits, at most 10).
#[derive(Clone)]
pub struct Huffman<const N: usize, const T: u32> {
    limits: [u32; 18],
    poses: [u32; 16],
    lens: [u8; MAX_TABLE],
    symbols: [u16; MAX_TABLE + MAX_SYMS],
}

impl<const N: usize, const T: u32> Default for Huffman<N, T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize, const T: u32> Huffman<N, T> {
    const TABLE_SIZE: usize = 1 << T;

    pub fn new() -> Self {
        debug_assert!(T <= 10 && N <= MAX_SYMS);
        Huffman { limits: [0; 18], poses: [0; 16], lens: [0; MAX_TABLE], symbols: [0; MAX_TABLE + MAX_SYMS] }
    }

    /// `Build`: `lens` must hold at least `N` code lengths (each <= 15).
    pub fn build(&mut self, lens: &[u8], mode: BuildMode) -> bool {
        const B: usize = NUM_BITS_MAX as usize;
        let t = T as usize;
        let mut counts = [0u32; B + 1];
        for &l in &lens[..N] {
            counts[(l as usize) & 15] += 1;
        }
        let mut sum: u32 = 0;
        for c in counts.iter().take(t + 1).skip(1) {
            sum <<= 1;
            sum += *c;
        }
        let mut start_pos: u32 = sum;
        self.limits[0] = start_pos;
        for i in t + 1..=B {
            start_pos <<= 1;
            self.poses[i - (t + 1)] = start_pos.wrapping_sub(sum);
            let cnt = counts[i];
            counts[i] = sum;
            sum += cnt;
            start_pos += cnt;
            self.limits[i - t] = start_pos << (B - i);
        }
        self.limits[B + 1 - t] = 1 << B;

        if mode == BuildMode::Partial {
            if start_pos > (1 << B) {
                return false;
            }
        } else {
            if mode != BuildMode::Full && start_pos == 0 {
                return true;
            }
            if start_pos != (1 << B) {
                return false;
            }
        }

        let mut sum2: usize = 0;
        for (i, c) in counts.iter_mut().enumerate().take(t + 1).skip(1) {
            let cnt = (*c as usize) << (t - i);
            *c = (sum2 >> (t - i)) as u32;
            self.lens[sum2..sum2 + cnt].fill(i as u8);
            sum2 += cnt;
        }

        for (sym, &l) in lens[..N].iter().enumerate() {
            let len = l as usize;
            if len == 0 {
                continue;
            }
            let offset = counts[len] as usize;
            counts[len] += 1;
            if len >= t {
                self.symbols[offset] = sym as u16;
            } else {
                let start = offset << (t - len);
                let num = 1usize << (t - len);
                self.symbols[start..start + num].fill(sym as u16);
            }
        }
        true
    }

    #[inline(always)]
    fn decode_long(&self, v0: u32) -> (u32, u32) {
        let mut num_bits = T + 1;
        if v0 >= self.limits[1] {
            loop {
                num_bits += 1;
                if v0 < self.limits[(num_bits - T) as usize] {
                    break;
                }
            }
        }
        if num_bits > NUM_BITS_MAX {
            return (u32::MAX, num_bits);
        }
        let idx = (v0 >> (NUM_BITS_MAX - num_bits)).wrapping_sub(self.poses[(num_bits - (T + 1)) as usize]);
        let sym = match self.symbols.get(idx as usize) {
            Some(&s) => s as u32,
            None => u32::MAX,
        };
        (sym, num_bits)
    }

    /// `Decode`: returns `0xFFFFFFFF` for an invalid code (more than 15 bits).
    #[inline(always)]
    pub fn decode<B: BitSource + ?Sized>(&self, bs: &mut B) -> u32 {
        let v0 = bs.get_value(NUM_BITS_MAX);
        let v1 = v0 >> (NUM_BITS_MAX - T);
        if v1 >= self.limits[0] {
            let (sym, n) = self.decode_long(v0);
            if sym != u32::MAX {
                bs.move_pos(n);
            }
            sym
        } else {
            let i = (v1 as usize) & (Self::TABLE_SIZE - 1);
            bs.move_pos(self.lens[i] as u32);
            self.symbols[i] as u32
        }
    }

    /// `DecodeFull`: no check for invalid codes (the table was built in Full mode).
    #[inline(always)]
    pub fn decode_full<B: BitSource + ?Sized>(&self, bs: &mut B) -> u32 {
        let v0 = bs.get_value(NUM_BITS_MAX);
        let v1 = v0 >> (NUM_BITS_MAX - T);
        if v1 >= self.limits[0] {
            let (sym, n) = self.decode_long(v0);
            bs.move_pos(n.min(NUM_BITS_MAX));
            if sym == u32::MAX { N as u32 } else { sym }
        } else {
            let i = (v1 as usize) & (Self::TABLE_SIZE - 1);
            bs.move_pos(self.lens[i] as u32);
            self.symbols[i] as u32
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Bits {
        data: Vec<u8>,
        pos: usize,
    }
    impl BitSource for Bits {
        fn get_value(&mut self, n: u32) -> u32 {
            let mut v = 0u32;
            for k in 0..n as usize {
                let p = self.pos + k;
                let b = self.data.get(p / 8).copied().unwrap_or(0);
                v = (v << 1) | ((b >> (7 - p % 8)) & 1) as u32;
            }
            v
        }
        fn move_pos(&mut self, n: u32) {
            self.pos += n as usize;
        }
    }

    #[test]
    fn simple_codes() {
        // lens: a=1, b=2, c=3, d=3 -> codes 0, 10, 110, 111
        let lens = [1u8, 2, 3, 3];
        let mut h: Huffman<4, 2> = Huffman::new();
        assert!(h.build(&lens, BuildMode::Full));
        // bits: 0 10 110 111 0 -> 0101 1011 10..
        let mut b = Bits { data: vec![0b0101_1011, 0b1000_0000], pos: 0 };
        let out: Vec<u32> = (0..5).map(|_| h.decode(&mut b)).collect();
        assert_eq!(out, vec![0, 1, 2, 3, 0]);
    }

    #[test]
    fn long_codes() {
        // 20 symbols, lengths making a full tree with long codes
        let mut lens = [0u8; 20];
        lens[0] = 1;
        for (i, l) in lens.iter_mut().enumerate().skip(1).take(14) {
            *l = (i + 1) as u8;
        }
        lens[15] = 15;
        let mut h: Huffman<20, 6> = Huffman::new();
        assert!(h.build(&lens, BuildMode::Full));
        // symbol 15 = fifteen 1-bits; symbol 14 = 14 ones then 0
        let mut b = Bits { data: vec![0xFF, 0xFF, 0xFF, 0xF8], pos: 0 };
        assert_eq!(h.decode(&mut b), 15);
        assert_eq!(h.decode(&mut b), 14);
    }
}
