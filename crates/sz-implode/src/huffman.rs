//! Port of 7z2606-src/CPP/7zip/Compress/HuffmanDecoder.h (`NHuffman::CDecoderBase`):
//! canonical MSB-first Huffman decoder with a direct lookup table for short codes.

use crate::bits::BitmDecoder;

#[derive(Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum BuildMode {
    Partial,
    Full,
    FullOrEmpty,
}

/// `num_bits_max` = kNumBitsMax, `num_table_bits` = kNumTableBits.
pub(crate) struct HuffmanDecoder {
    num_bits_max: u32,
    num_table_bits: u32,
    num_symbols: usize,
    limits: Vec<u32>,
    poses: Vec<u32>,
    lens: Vec<u8>,
    symbols: Vec<u16>,
}

impl HuffmanDecoder {
    pub fn new(num_bits_max: u32, num_symbols: usize, num_table_bits: u32) -> Self {
        let nb = num_bits_max as usize;
        let tb = num_table_bits as usize;
        HuffmanDecoder {
            num_bits_max,
            num_table_bits,
            num_symbols,
            limits: vec![0; nb + 2 - tb],
            poses: vec![0; nb - tb],
            lens: vec![0; 1 << tb],
            symbols: vec![0; (1 << tb) + num_symbols - (tb + 1)],
        }
    }

    /// `lens.len() >= num_symbols`.
    pub fn build(&mut self, lens: &[u8], mode: BuildMode) -> bool {
        let nb = self.num_bits_max as usize;
        let tb = self.num_table_bits as usize;
        let mut counts = [0u32; 33];
        for &l in &lens[..self.num_symbols] {
            counts[l as usize] += 1;
        }
        let mut sum: u32 = 0;
        for c in counts.iter().take(tb + 1).skip(1) {
            sum <<= 1;
            sum += c;
        }
        let mut start_pos: u32 = sum;
        self.limits[0] = start_pos;
        for i in tb + 1..=nb {
            start_pos <<= 1;
            self.poses[i - (tb + 1)] = start_pos - sum;
            let cnt = counts[i];
            counts[i] = sum;
            sum += cnt;
            start_pos += cnt;
            self.limits[i - tb] = start_pos << (nb - i);
        }
        self.limits[nb + 1 - tb] = 1u32 << nb;

        if mode == BuildMode::Partial {
            if start_pos > (1u32 << nb) {
                return false;
            }
        } else {
            if mode != BuildMode::Full && start_pos == 0 {
                return true;
            }
            if start_pos != (1u32 << nb) {
                return false;
            }
        }
        let mut sum2: usize = 0;
        for (i, c) in counts.iter_mut().enumerate().take(tb + 1).skip(1) {
            let cnt = (*c as usize) << (tb - i);
            *c = (sum2 >> (tb - i)) as u32;
            self.lens[sum2..sum2 + cnt].fill(i as u8);
            sum2 += cnt;
        }
        for (sym, &l) in lens[..self.num_symbols].iter().enumerate() {
            let len = l as usize;
            if len == 0 {
                continue;
            }
            let offset = counts[len] as usize;
            counts[len] += 1;
            if len >= tb {
                self.symbols[offset] = sym as u16;
            } else {
                let n = 1usize << (tb - len);
                let s = offset << (tb - len);
                self.symbols[s..s + n].fill(sym as u16);
            }
        }
        true
    }

    /// Decodes from an MSB-first bit stream without symbol check (`DecodeFull`).
    #[inline(always)]
    pub fn decode_full(&self, bs: &mut BitmDecoder) -> u32 {
        let nb = self.num_bits_max;
        let tb = self.num_table_bits;
        let v0 = bs.get_value(nb);
        let v1 = v0 >> (nb - tb);
        if v1 >= self.limits[0] {
            let mut num_bits = tb + 1;
            if v0 >= self.limits[1] {
                loop {
                    num_bits += 1;
                    if v0 < self.limits[(num_bits - tb) as usize] {
                        break;
                    }
                }
            }
            let idx = (v0 >> (nb - num_bits)).wrapping_sub(self.poses[(num_bits - (tb + 1)) as usize]);
            let sym = self.symbols[idx as usize];
            bs.move_pos(num_bits);
            sym as u32
        } else {
            let n = self.lens[v1 as usize] as u32;
            let sym = self.symbols[v1 as usize];
            bs.move_pos(n);
            sym as u32
        }
    }
}
