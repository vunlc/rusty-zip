//! Port of 7z2606-src/C/Ppmd8Enc.c -- Ppmd8 (PPMdI) Encoder.
//! Carryless rangecoder (1999): Dmitry Subbotin : Public domain.

use crate::common::*;
use crate::ppmd8::*;
use crate::ppmd8dec::{correct_sum_range, K_BOT, K_TOP};

/// Range encoder state of CPpmd8 (Range, Low).
#[derive(Clone, Copy, Debug)]
pub struct RangeEnc8 {
    pub range: u32,
    pub low: u32,
}

impl Default for RangeEnc8 {
    fn default() -> Self {
        Self::new()
    }
}

impl RangeEnc8 {
    /// Ppmd8_Init_RangeEnc
    pub fn new() -> Self {
        RangeEnc8 { range: 0xFFFF_FFFF, low: 0 }
    }

    /// Ppmd8_Init_RangeEnc
    pub fn init(&mut self) {
        *self = Self::new();
    }

    /// Ppmd8_Flush_RangeEnc
    pub fn flush<O: ByteOut>(&mut self, out: &mut O) {
        for _ in 0..4 {
            out.write_byte((self.low >> 24) as u8);
            self.low <<= 8;
        }
    }

    /// RC_NORM
    #[inline(always)]
    fn normalize<O: ByteOut>(&mut self, out: &mut O) {
        loop {
            if (self.low ^ self.low.wrapping_add(self.range)) >= K_TOP {
                if self.range >= K_BOT {
                    break;
                }
                self.range = self.low.wrapping_neg() & (K_BOT - 1);
            }
            out.write_byte((self.low >> 24) as u8);
            self.range <<= 8;
            self.low <<= 8;
        }
    }

    /// Ppmd8_RangeEnc_Encode
    #[inline(always)]
    fn encode(&mut self, start: u32, size: u32, total: u32) {
        self.range /= total;
        self.low = self.low.wrapping_add(start.wrapping_mul(self.range));
        self.range = self.range.wrapping_mul(size);
    }

    #[inline(always)]
    fn encode_final<O: ByteOut>(&mut self, out: &mut O, start: u32, size: u32, total: u32) {
        self.encode(start, size, total);
        self.normalize(out);
    }
}

impl Ppmd8 {
    /// Ppmd8_EncodeSymbol. `symbol = -1` encodes the end marker.
    #[inline]
    pub fn encode_symbol<O: ByteOut>(&mut self, rc: &mut RangeEnc8, out: &mut O, symbol: i32) {
        // charMask is only initialized on the escape paths (as in C, where it is uninitialized).
        let mut char_mask: [u8; 256];

        let mc = self.min_context;
        if self.num_stats(mc) != 0 {
            let mut s = self.stats(mc);
            let summ_freq = correct_sum_range(rc.range, self.summ_freq(mc));

            if self.mem.sym(s) as i32 == symbol {
                rc.encode_final(out, 0, self.mem.freq(s) as u32, summ_freq);
                self.found_state = s;
                self.update1_0();
                return;
            }
            self.prev_success = 0;
            let mut sum = self.mem.freq(s) as u32;
            let mut i = self.num_stats(mc);
            loop {
                s += 6;
                if self.mem.sym(s) as i32 == symbol {
                    rc.encode_final(out, sum, self.mem.freq(s) as u32, summ_freq);
                    self.found_state = s;
                    self.update1();
                    return;
                }
                sum += self.mem.freq(s) as u32;
                i -= 1;
                if i == 0 {
                    break;
                }
            }

            rc.encode(sum, summ_freq.wrapping_sub(sum), summ_freq);

            char_mask = [0xFF; 256]; // PPMD_SetAllBitsIn256Bytes
            {
                let mut s2 = self.stats(mc);
                char_mask[self.mem.sym(s) as usize] = 0;
                loop {
                    let sym0 = self.mem.sym(s2);
                    let sym1 = self.mem.sym(s2 + 6);
                    s2 += 12;
                    char_mask[sym0 as usize] = 0;
                    char_mask[sym1 as usize] = 0;
                    if s2 >= s {
                        break;
                    }
                }
            }
        } else {
            let (row, col) = self.bin_summ_index();
            let s = Ppmd8::one_state(mc);
            let mut pr = self.bin_summ[row][col] as u32;
            let bound = (rc.range >> 14).wrapping_mul(pr);
            pr -= get_mean(pr);
            if self.mem.sym(s) as i32 == symbol {
                self.bin_summ[row][col] = (pr + (1 << PPMD_INT_BITS)) as u16;
                // RangeEnc_EncodeBit_0(p, bound);
                rc.range = bound;
                rc.normalize(out);
                self.update_bin(s);
                return;
            }

            self.bin_summ[row][col] = pr as u16;
            self.init_esc = self.exp_escape[(pr >> 10) as usize] as u32;
            // RangeEnc_EncodeBit_1(p, bound);
            rc.low = rc.low.wrapping_add(bound);
            rc.range = (rc.range & !(PPMD_BIN_SCALE - 1)).wrapping_sub(bound);

            char_mask = [0xFF; 256]; // PPMD_SetAllBitsIn256Bytes
            char_mask[self.mem.sym(s) as usize] = 0;
            self.prev_success = 0;
        }

        loop {
            rc.normalize(out);

            let mut mc = self.min_context;
            let num_masked = self.num_stats(mc);
            loop {
                self.order_fall += 1;
                let suffix = self.suffix(mc);
                if suffix == 0 {
                    return; // EndMarker (symbol = -1)
                }
                mc = suffix;
                if self.num_stats(mc) != num_masked {
                    break;
                }
            }

            self.min_context = mc;

            let (see, esc_freq) = self.make_esc_freq(num_masked);

            let mut s = self.stats(mc);
            let mut sum = 0u32;
            let mut i = self.num_stats(mc) + 1;

            loop {
                let cur = self.mem.sym(s);
                if cur as i32 == symbol {
                    let low = sum;
                    let freq = self.mem.freq(s) as u32;

                    self.see[see].update();
                    self.found_state = s;
                    sum += esc_freq;

                    let mut num2 = i / 2;
                    i &= 1;
                    sum += freq & 0u32.wrapping_sub(i);
                    if num2 != 0 {
                        s += i * 6;
                        loop {
                            let sym0 = self.mem.sym(s) as usize;
                            let sym1 = self.mem.sym(s + 6) as usize;
                            sum += self.mem.freq(s) as u32 & char_mask[sym0] as u32;
                            sum += self.mem.freq(s + 6) as u32 & char_mask[sym1] as u32;
                            s += 12;
                            num2 -= 1;
                            if num2 == 0 {
                                break;
                            }
                        }
                    }

                    let sum = correct_sum_range(rc.range, sum);
                    rc.encode_final(out, low, freq, sum);
                    self.update2();
                    return;
                }
                sum += self.mem.freq(s) as u32 & char_mask[cur as usize] as u32;
                s += 6;
                i -= 1;
                if i == 0 {
                    break;
                }
            }

            {
                let total = sum + esc_freq;
                self.see[see].summ = self.see[see].summ.wrapping_add(total as u16);
                let total = correct_sum_range(rc.range, total);
                rc.encode(sum, total.wrapping_sub(sum), total);
            }

            {
                let mut s2 = self.stats(self.min_context);
                s -= 6;
                char_mask[self.mem.sym(s) as usize] = 0;
                loop {
                    let sym0 = self.mem.sym(s2);
                    let sym1 = self.mem.sym(s2 + 6);
                    s2 += 12;
                    char_mask[sym0 as usize] = 0;
                    char_mask[sym1 as usize] = 0;
                    if s2 >= s {
                        break;
                    }
                }
            }
        }
    }
}
