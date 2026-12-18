//! Port of 7z2606-src/C/Ppmd8Dec.c -- Ppmd8 (PPMdI) Decoder.
//! Carryless rangecoder (1999): Dmitry Subbotin : Public domain.

use crate::common::*;
use crate::ppmd8::*;

pub(crate) const K_TOP: u32 = 1 << 24;
pub(crate) const K_BOT: u32 = 1 << 15;

/// Range decoder state of CPpmd8 (Range, Code, Low).
#[derive(Clone, Copy, Debug, Default)]
pub struct RangeDec8 {
    pub range: u32,
    pub code: u32,
    pub low: u32,
}

/// PPMD8_CORRECT_SUM_RANGE
#[inline(always)]
pub(crate) fn correct_sum_range(range: u32, sum: u32) -> u32 {
    if sum > range { range } else { sum }
}

impl RangeDec8 {
    pub fn new() -> Self {
        Self::default()
    }

    /// Ppmd8_Init_RangeDec
    pub fn init<I: ByteIn>(&mut self, inp: &mut I) -> bool {
        self.code = 0;
        self.range = 0xFFFF_FFFF;
        self.low = 0;
        for _ in 0..4 {
            self.code = (self.code << 8) | inp.read_byte() as u32;
        }
        self.code < 0xFFFF_FFFF
    }

    /// Ppmd8_RangeDec_IsFinishedOK
    pub fn is_finished_ok(&self) -> bool {
        self.code == 0
    }

    /// RC_NORM
    #[inline(always)]
    fn normalize<I: ByteIn>(&mut self, inp: &mut I) {
        loop {
            if (self.low ^ self.low.wrapping_add(self.range)) >= K_TOP {
                if self.range >= K_BOT {
                    break;
                }
                self.range = self.low.wrapping_neg() & (K_BOT - 1);
            }
            self.code = (self.code << 8) | inp.read_byte() as u32;
            self.range <<= 8;
            self.low <<= 8;
        }
    }

    /// Ppmd8_RD_Decode
    #[inline(always)]
    fn decode(&mut self, start: u32, size: u32) {
        let start = start.wrapping_mul(self.range);
        self.low = self.low.wrapping_add(start);
        self.code = self.code.wrapping_sub(start);
        self.range = self.range.wrapping_mul(size);
    }

    #[inline(always)]
    fn decode_final<I: ByteIn>(&mut self, inp: &mut I, start: u32, size: u32) {
        self.decode(start, size);
        self.normalize(inp);
    }

    /// RC_GetThreshold
    #[inline(always)]
    fn get_threshold(&mut self, total: u32) -> u32 {
        self.range /= total;
        self.code / self.range
    }
}

impl Ppmd8 {
    /// Ppmd8_DecodeSymbol. Returns the byte, [`PPMD8_SYM_END`] or [`PPMD8_SYM_ERROR`].
    #[inline]
    pub fn decode_symbol<I: ByteIn>(&mut self, rc: &mut RangeDec8, inp: &mut I) -> i32 {
        // charMask is only initialized on the escape paths (as in C, where it is uninitialized).
        let mut char_mask: [u8; 256];

        let mc = self.min_context;
        if self.num_stats(mc) != 0 {
            let mut s = self.stats(mc);
            let summ_freq = correct_sum_range(rc.range, self.summ_freq(mc));

            let mut count = rc.get_threshold(summ_freq);
            let mut hi_cnt = count;

            count = count.wrapping_sub(self.mem.freq(s) as u32);
            if (count as i32) < 0 {
                rc.decode_final(inp, 0, self.mem.freq(s) as u32);
                self.found_state = s;
                let sym = self.mem.sym(s);
                self.update1_0();
                return sym as i32;
            }

            self.prev_success = 0;
            let mut i = self.num_stats(mc);
            loop {
                s += 6;
                count = count.wrapping_sub(self.mem.freq(s) as u32);
                if (count as i32) < 0 {
                    let f = self.mem.freq(s) as u32;
                    rc.decode_final(inp, hi_cnt.wrapping_sub(count).wrapping_sub(f), f);
                    self.found_state = s;
                    let sym = self.mem.sym(s);
                    self.update1();
                    return sym as i32;
                }
                i -= 1;
                if i == 0 {
                    break;
                }
            }

            if hi_cnt >= summ_freq {
                return PPMD8_SYM_ERROR;
            }

            hi_cnt = hi_cnt.wrapping_sub(count);
            rc.decode(hi_cnt, summ_freq - hi_cnt);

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
            let s = Ppmd8::one_state(mc);
            let (row, col) = self.bin_summ_index();
            let mut pr = self.bin_summ[row][col] as u32;
            let size0 = (rc.range >> 14).wrapping_mul(pr);
            pr -= get_mean(pr);

            if rc.code < size0 {
                self.bin_summ[row][col] = (pr + (1 << PPMD_INT_BITS)) as u16;
                // RangeDec_DecodeBit0(size0);
                rc.range = size0;
                rc.normalize(inp);
                let sym = self.mem.sym(s);
                self.update_bin(s);
                return sym as i32;
            }

            self.bin_summ[row][col] = pr as u16;
            self.init_esc = self.exp_escape[(pr >> 10) as usize] as u32;

            // RangeDec_DecodeBit1(rc2, size0);
            rc.low = rc.low.wrapping_add(size0);
            rc.code = rc.code.wrapping_sub(size0);
            rc.range = (rc.range & !(PPMD_BIN_SCALE - 1)).wrapping_sub(size0);

            char_mask = [0xFF; 256]; // PPMD_SetAllBitsIn256Bytes
            char_mask[self.mem.sym(s) as usize] = 0;
            self.prev_success = 0;
        }

        loop {
            rc.normalize(inp);
            let mut mc = self.min_context;
            let num_masked = self.num_stats(mc);

            loop {
                self.order_fall += 1;
                let suffix = self.suffix(mc);
                if suffix == 0 {
                    return PPMD8_SYM_END;
                }
                mc = suffix;
                if self.num_stats(mc) != num_masked {
                    break;
                }
            }

            let mut s = self.stats(mc);
            let mut hi_cnt: u32;
            {
                let mut num = self.num_stats(mc) + 1;
                let mut num2 = num / 2;
                num &= 1;
                hi_cnt = (self.mem.freq(s) as u32 & char_mask[self.mem.sym(s) as usize] as u32) & 0u32.wrapping_sub(num);
                s += num * 6;
                self.min_context = mc;
                loop {
                    let sym0 = self.mem.sym(s) as usize;
                    let sym1 = self.mem.sym(s + 6) as usize;
                    hi_cnt += self.mem.freq(s) as u32 & char_mask[sym0] as u32;
                    hi_cnt += self.mem.freq(s + 6) as u32 & char_mask[sym1] as u32;
                    s += 12;
                    num2 -= 1;
                    if num2 == 0 {
                        break;
                    }
                }
            }

            let (see, esc) = self.make_esc_freq(num_masked);
            let freq_sum = esc + hi_cnt;
            let freq_sum2 = correct_sum_range(rc.range, freq_sum);

            let mut count = rc.get_threshold(freq_sum2);

            if count < hi_cnt {
                let mut s = self.stats(self.min_context);
                hi_cnt = count;
                loop {
                    count = count.wrapping_sub(self.mem.freq(s) as u32 & char_mask[self.mem.sym(s) as usize] as u32);
                    s += 6;
                    if (count as i32) < 0 {
                        break;
                    }
                }
                s -= 6;
                let f = self.mem.freq(s) as u32;
                rc.decode_final(inp, hi_cnt.wrapping_sub(count).wrapping_sub(f), f);

                self.see[see].update();
                self.found_state = s;
                let sym = self.mem.sym(s);
                self.update2();
                return sym as i32;
            }

            if count >= freq_sum2 {
                return PPMD8_SYM_ERROR;
            }

            rc.decode(hi_cnt, freq_sum2 - hi_cnt);

            self.see[see].summ = self.see[see].summ.wrapping_add(freq_sum as u16);

            let mut s = self.stats(self.min_context);
            let s2 = s + (self.num_stats(self.min_context) + 1) * 6;
            loop {
                char_mask[self.mem.sym(s) as usize] = 0;
                s += 6;
                if s == s2 {
                    break;
                }
            }
        }
    }
}
