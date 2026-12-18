//! Port of 7z2606-src/C/Ppmd7Enc.c -- Ppmd7z (PPMdH with 7z Range Coder) Encoder.

use crate::common::*;
use crate::ppmd7::*;

const K_TOP: u32 = 1 << 24;

/// 7z range encoder state (CPpmd7z_RangeEnc).
#[derive(Clone, Copy, Debug)]
pub struct RangeEnc7z {
    pub range: u32,
    pub cache: u8,
    pub low: u64,
    pub cache_size: u64,
}

impl Default for RangeEnc7z {
    fn default() -> Self {
        Self::new()
    }
}

impl RangeEnc7z {
    /// Ppmd7z_Init_RangeEnc
    pub fn new() -> Self {
        RangeEnc7z { range: 0xFFFF_FFFF, cache: 0, low: 0, cache_size: 1 }
    }

    /// Ppmd7z_Init_RangeEnc
    pub fn init(&mut self) {
        *self = Self::new();
    }

    #[inline(never)]
    fn shift_low<O: ByteOut>(&mut self, out: &mut O) {
        if (self.low as u32) < 0xFF00_0000 || (self.low >> 32) as u32 != 0 {
            let mut temp = self.cache;
            loop {
                out.write_byte(temp.wrapping_add((self.low >> 32) as u8));
                temp = 0xFF;
                self.cache_size -= 1;
                if self.cache_size == 0 {
                    break;
                }
            }
            self.cache = ((self.low as u32) >> 24) as u8;
        }
        self.cache_size += 1;
        self.low = ((self.low as u32) << 8) as u64;
    }

    /// RC_NORM (RC_NORM_REMOTE)
    #[inline(always)]
    fn normalize<O: ByteOut>(&mut self, out: &mut O) {
        if self.range < K_TOP {
            self.range <<= 8;
            self.shift_low(out);
            if self.range < K_TOP {
                self.range <<= 8;
                self.shift_low(out);
            }
        }
    }

    /// Ppmd7z_RangeEnc_Encode (caller already divided Range by the total)
    #[inline(always)]
    fn encode(&mut self, start: u32, size: u32) {
        self.low = self.low.wrapping_add(start.wrapping_mul(self.range) as u64);
        self.range = self.range.wrapping_mul(size);
    }

    #[inline(always)]
    fn encode_final<O: ByteOut>(&mut self, out: &mut O, start: u32, size: u32) {
        self.encode(start, size);
        self.normalize(out);
    }

    /// Ppmd7z_Flush_RangeEnc
    pub fn flush<O: ByteOut>(&mut self, out: &mut O) {
        for _ in 0..5 {
            self.shift_low(out);
        }
    }
}

impl Ppmd7 {
    /// Ppmd7z_EncodeSymbol. `symbol = -1` encodes the end marker (escape down to the root).
    #[inline(always)]
    pub fn encode_symbol_7z<O: ByteOut>(&mut self, rc: &mut RangeEnc7z, out: &mut O, symbol: i32) {
        // charMask is only initialized on the escape paths (as in C, where it is uninitialized).
        let mut char_mask: [u8; 256];

        let mc = self.min_context;
        if self.num_stats(mc) != 1 {
            let mut s = self.stats(mc);
            rc.range /= self.summ_freq(mc);

            if self.mem.sym(s) as i32 == symbol {
                rc.encode_final(out, 0, self.mem.freq(s) as u32);
                self.found_state = s;
                self.update1_0();
                return;
            }
            self.prev_success = 0;
            let mut sum = self.mem.freq(s) as u32;
            let mut i = self.num_stats(mc) - 1;
            loop {
                s += 6;
                if self.mem.sym(s) as i32 == symbol {
                    rc.encode_final(out, sum, self.mem.freq(s) as u32);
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

            rc.encode(sum, self.summ_freq(mc) - sum);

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
            let (row, col) = self.bin_summ_index();
            let s = Ppmd7::one_state(mc);
            let mut pr = self.bin_summ[row][col] as u32;
            let bound = (rc.range >> 14).wrapping_mul(pr);
            pr -= get_mean(pr);
            if self.mem.sym(s) as i32 == symbol {
                self.bin_summ[row][col] = (pr + (1 << PPMD_INT_BITS)) as u16;
                // RangeEnc_EncodeBit_0(p, bound); RC_NORM_1
                rc.range = bound;
                if rc.range < K_TOP {
                    rc.range <<= 8;
                    rc.shift_low(out);
                }
                self.update_bin(s);
                return;
            }

            self.bin_summ[row][col] = pr as u16;
            self.init_esc = self.exp_escape[(pr >> 10) as usize] as u32;
            // RangeEnc_EncodeBit_1(p, bound);
            rc.low = rc.low.wrapping_add(bound as u64);
            rc.range = rc.range.wrapping_sub(bound);

            char_mask = [0xFF; 256]; // PPMD_SetAllBitsIn256Bytes
            char_mask[self.mem.sym(s) as usize] = 0;
            self.prev_success = 0;
        }

        loop {
            rc.normalize(out);

            let mut mc = self.min_context;
            let num_masked = self.num_stats(mc);
            let mut i;
            loop {
                self.order_fall += 1;
                let suffix = self.suffix(mc);
                if suffix == 0 {
                    return; // EndMarker (symbol = -1)
                }
                mc = suffix;
                i = self.num_stats(mc);
                if i != num_masked {
                    break;
                }
            }

            self.min_context = mc;

            // see = Ppmd7_MakeEscFreq(p, numMasked, &escFreq);
            let (see, esc_freq) = self.make_esc_freq(num_masked);

            let mut s = self.stats(mc);
            let mut sum = 0u32;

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

                    rc.range /= sum;
                    rc.encode_final(out, low, freq);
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
                rc.range /= total;
                rc.encode(sum, esc_freq);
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

    /// Ppmd7z_EncodeSymbols
    pub fn encode_symbols_7z<O: ByteOut>(&mut self, rc: &mut RangeEnc7z, out: &mut O, buf: &[u8]) {
        for &b in buf {
            self.encode_symbol_7z(rc, out, b as i32);
        }
    }
}
