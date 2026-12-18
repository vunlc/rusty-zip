//! Port of 7z2606-src/C/Ppmd7Dec.c (Ppmd7z: PPMdH with 7z range coder) and
//! 7z2606-src/C/Ppmd7aDec.c (Ppmd7a: original PPMdH with Subbotin's carryless range coder, used by
//! RAR3 and .pmd files). Both share one generic symbol decoder; `RAR = true` selects the 7a coder.

use crate::common::*;
use crate::ppmd7::*;

const K_TOP: u32 = 1 << 24;
const K_BOT: u32 = 1 << 15;

/// Range decoder state (CPpmd7_RangeDec). `low` is only used by the 7a flavour.
#[derive(Clone, Copy, Debug, Default)]
pub struct RangeDec7 {
    pub range: u32,
    pub code: u32,
    pub low: u32,
}

impl RangeDec7 {
    pub fn new() -> Self {
        Self::default()
    }

    /// Ppmd7z_RangeDec_Init: the 7z stream starts with a 0 byte followed by 4 code bytes.
    pub fn init_7z<I: ByteIn>(&mut self, inp: &mut I) -> bool {
        self.code = 0;
        self.range = 0xFFFF_FFFF;
        if inp.read_byte() != 0 {
            return false;
        }
        for _ in 0..4 {
            self.code = (self.code << 8) | inp.read_byte() as u32;
        }
        self.code < 0xFFFF_FFFF
    }

    /// Ppmd7a_RangeDec_Init (RAR / original PPMdH).
    pub fn init_7a<I: ByteIn>(&mut self, inp: &mut I) -> bool {
        self.code = 0;
        self.range = 0xFFFF_FFFF;
        self.low = 0;
        for _ in 0..4 {
            self.code = (self.code << 8) | inp.read_byte() as u32;
        }
        self.code < 0xFFFF_FFFF
    }

    /// Ppmd7z_RangeDec_IsFinishedOK / Ppmd7a_RangeDec_IsFinishedOK
    pub fn is_finished_ok(&self) -> bool {
        self.code == 0
    }

    /// RC_GetThreshold
    #[inline(always)]
    fn get_threshold(&mut self, total: u32) -> u32 {
        self.range /= total;
        self.code / self.range
    }

    /// Ppmd7z_RD_Decode / Ppmd7a_RD_Decode (no normalization: RC_NORM_LOCAL is empty)
    #[inline(always)]
    fn decode<const RAR: bool>(&mut self, start: u32, size: u32) {
        if RAR {
            let start = start.wrapping_mul(self.range);
            self.low = self.low.wrapping_add(start);
            self.code = self.code.wrapping_sub(start);
        } else {
            self.code = self.code.wrapping_sub(start.wrapping_mul(self.range));
        }
        self.range = self.range.wrapping_mul(size);
    }

    /// RC_NORM (RC_NORM_REMOTE)
    #[inline(always)]
    fn normalize<const RAR: bool, I: ByteIn>(&mut self, inp: &mut I) {
        if RAR {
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
        } else if self.range < K_TOP {
            self.code = (self.code << 8) | inp.read_byte() as u32;
            self.range <<= 8;
            if self.range < K_TOP {
                self.code = (self.code << 8) | inp.read_byte() as u32;
                self.range <<= 8;
            }
        }
    }

    /// RC_DecodeFinal
    #[inline(always)]
    fn decode_final<const RAR: bool, I: ByteIn>(&mut self, inp: &mut I, start: u32, size: u32) {
        self.decode::<RAR>(start, size);
        self.normalize::<RAR, I>(inp);
    }
}

impl Ppmd7 {
    /// Ppmd7z_DecodeSymbol. Returns the byte, [`PPMD7_SYM_END`] or [`PPMD7_SYM_ERROR`].
    #[inline]
    pub fn decode_symbol_7z<I: ByteIn>(&mut self, rc: &mut RangeDec7, inp: &mut I) -> i32 {
        self.decode_symbol::<false, I>(rc, inp)
    }

    /// Ppmd7a_DecodeSymbol (original PPMdH range coder, used by RAR3).
    #[inline]
    pub fn decode_symbol_7a<I: ByteIn>(&mut self, rc: &mut RangeDec7, inp: &mut I) -> i32 {
        self.decode_symbol::<true, I>(rc, inp)
    }

    #[inline(always)]
    fn decode_symbol<const RAR: bool, I: ByteIn>(&mut self, rc: &mut RangeDec7, inp: &mut I) -> i32 {
        // charMask is only initialized on the escape paths (as in C, where it is uninitialized).
        let mut char_mask: [u8; 256];

        let mc = self.min_context;
        if self.num_stats(mc) != 1 {
            let mut s = self.stats(mc);
            let summ_freq = self.summ_freq(mc);

            if RAR && summ_freq > rc.range {
                return PPMD7_SYM_ERROR;
            }

            let mut count = rc.get_threshold(summ_freq);
            let mut hi_cnt = count;

            count = count.wrapping_sub(self.mem.freq(s) as u32);
            if (count as i32) < 0 {
                rc.decode_final::<RAR, I>(inp, 0, self.mem.freq(s) as u32);
                self.found_state = s;
                let sym = self.mem.sym(s);
                self.update1_0();
                return sym as i32;
            }

            self.prev_success = 0;
            let mut i = self.num_stats(mc) - 1;
            loop {
                s += 6;
                count = count.wrapping_sub(self.mem.freq(s) as u32);
                if (count as i32) < 0 {
                    let f = self.mem.freq(s) as u32;
                    rc.decode_final::<RAR, I>(inp, hi_cnt.wrapping_sub(count).wrapping_sub(f), f);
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
                return PPMD7_SYM_ERROR;
            }

            hi_cnt = hi_cnt.wrapping_sub(count);
            rc.decode::<RAR>(hi_cnt, summ_freq - hi_cnt);

            self.hi_bits_flag = hi_bits_flag3(self.mem.sym(self.found_state) as u32);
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
            let s = Ppmd7::one_state(mc);
            let (row, col) = self.bin_summ_index();
            let mut pr = self.bin_summ[row][col] as u32;
            let size0 = (rc.range >> 14).wrapping_mul(pr);
            pr -= get_mean(pr);

            if rc.code < size0 {
                self.bin_summ[row][col] = (pr + (1 << PPMD_INT_BITS)) as u16;
                // RangeDec_DecodeBit0(size0);
                rc.range = size0;
                if RAR {
                    rc.normalize::<true, I>(inp);
                } else if rc.range < K_TOP {
                    // RC_NORM_1: single byte normalization is enough here because
                    // (min(BinSumm[][]) = 95) > (1 << (14 - 8))
                    rc.code = (rc.code << 8) | inp.read_byte() as u32;
                    rc.range <<= 8;
                }
                let sym = self.mem.sym(s);
                self.update_bin(s);
                return sym as i32;
            }

            self.bin_summ[row][col] = pr as u16;
            self.init_esc = self.exp_escape[(pr >> 10) as usize] as u32;

            // RangeDec_DecodeBit1(size0);
            if RAR {
                rc.low = rc.low.wrapping_add(size0);
                rc.code = rc.code.wrapping_sub(size0);
                rc.range = (rc.range & !(PPMD_BIN_SCALE - 1)).wrapping_sub(size0);
            } else {
                rc.code = rc.code.wrapping_sub(size0);
                rc.range = rc.range.wrapping_sub(size0);
            }

            char_mask = [0xFF; 256]; // PPMD_SetAllBitsIn256Bytes
            char_mask[self.mem.sym(s) as usize] = 0;
            self.prev_success = 0;
        }

        loop {
            rc.normalize::<RAR, I>(inp);
            let mut mc = self.min_context;
            let num_masked = self.num_stats(mc);

            loop {
                self.order_fall += 1;
                let suffix = self.suffix(mc);
                if suffix == 0 {
                    return PPMD7_SYM_END;
                }
                mc = suffix;
                if self.num_stats(mc) != num_masked {
                    break;
                }
            }

            let mut s = self.stats(mc);
            let mut hi_cnt: u32;
            {
                let mut num = self.num_stats(mc);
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

            if RAR && freq_sum > rc.range {
                return PPMD7_SYM_ERROR;
            }

            let mut count = rc.get_threshold(freq_sum);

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
                rc.decode_final::<RAR, I>(inp, hi_cnt.wrapping_sub(count).wrapping_sub(f), f);

                // new (see->Summ) value can overflow over 16-bits in some rare cases
                self.see[see].update();
                self.found_state = s;
                let sym = self.mem.sym(s);
                self.update2();
                return sym as i32;
            }

            if count >= freq_sum {
                return PPMD7_SYM_ERROR;
            }

            rc.decode::<RAR>(hi_cnt, freq_sum - hi_cnt);

            // We increase (see->Summ) for sum of Freqs of all non_Masked symbols.
            self.see[see].summ = self.see[see].summ.wrapping_add(freq_sum as u16);

            let mut s = self.stats(self.min_context);
            let s2 = s + self.num_stats(self.min_context) * 6;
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
