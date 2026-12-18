//! Port of 7z2606-src/CPP/7zip/Compress/Rar1Decoder.h/.cpp (RAR 1.5 decompression).
//!
//! According to the unRAR license, this code may not be used to develop a program that creates
//! RAR archives.

use crate::in_buffer::{BitmDecoder, InBuffer};
use crate::lz_out_window::{LzWindow, OutWindow};
use crate::{data_err, io_to_sz};
use std::io::{BufRead, Write};
use sz_core::{CoderProgress, Decoder, Result, SzError};

const K_NUM_REP_DISTS: usize = 4;
const K_NUM_BITS: u32 = 12;

static K_SHORT_LEN1: [u8; 48] = [
    0, 0xa0, 0xd0, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe, 0xff, 0xc0, 0x80, 0x90, 0x98, 0x9c, 0xb0, 0, //
    1, 3, 4, 4, 5, 6, 7, 8, 8, 4, 4, 5, 6, 6, 0, 0, //
    1, 4, 4, 4, 5, 6, 7, 8, 8, 4, 4, 5, 6, 6, 4, 0,
];
static K_SHORT_LEN2: [u8; 48] = [
    0, 0x40, 0x60, 0xa0, 0xd0, 0xe0, 0xf0, 0xf8, 0xfc, 0xc0, 0x80, 0x90, 0x98, 0x9c, 0xb0, 0, //
    2, 3, 3, 3, 4, 4, 5, 6, 6, 4, 4, 5, 6, 6, 0, 0, //
    2, 3, 3, 4, 4, 4, 5, 6, 6, 4, 4, 5, 6, 6, 4, 0,
];

static POS_L1: [u8; 13] = [0, 0, 2, 1, 2, 2, 4, 5, 4, 4, 8, 0, 224];
static POS_L2: [u8; 13] = [0, 0, 0, 5, 2, 2, 4, 5, 4, 4, 8, 2, 220];
static POS_HF0: [u8; 13] = [0, 0, 0, 0, 8, 8, 8, 9, 0, 0, 0, 0, 224];
static POS_HF1: [u8; 13] = [0, 0, 0, 0, 0, 4, 40, 16, 16, 4, 0, 47, 130];
static POS_HF2: [u8; 13] = [0, 0, 0, 0, 0, 2, 5, 46, 64, 116, 24, 0, 0];
static POS_HF3: [u8; 13] = [0, 0, 0, 0, 0, 0, 2, 14, 202, 33, 6, 0, 0];
static POS_HF4: [u8; 13] = [0, 0, 0, 0, 0, 0, 0, 0, 255, 2, 0, 0, 0];

const K_HISTORY_SIZE: u32 = 1 << 16;

struct State {
    st_mode: bool,
    unpack_size: u64,
    last_dist: u32,
    last_length: u32,
    rep_dist_ptr: u32,
    rep_dists: [u32; K_NUM_REP_DISTS],
    flags_cnt: i32,
    flag_buf: u32,
    avr_plc: u32,
    avr_plc_b: u32,
    avr_ln1: u32,
    avr_ln2: u32,
    avr_ln3: u32,
    buf60: u32,
    num_huf: u32,
    l_count: u32,
    nhfb: u32,
    nlzb: u32,
    max_dist3: u32,
    ch_set: [u32; 256],
    ch_set_a: [u32; 256],
    ch_set_b: [u32; 256],
    ch_set_c: [u32; 256],
    place: [u32; 256],
    place_a: [u32; 256],
    place_b: [u32; 256],
    place_c: [u32; 256],
    n_to_pl: [u32; 256],
    n_to_pl_b: [u32; 256],
    n_to_pl_c: [u32; 256],
}

/// RAR 1.5 decoder (method id 0x040301).
pub struct Rar1Decoder {
    is_solid: bool,
    solid_allowed: bool,
    window: LzWindow,
    st: Box<State>,
    in_buf: Vec<u8>,
    in_processed: u64,
}

impl Default for Rar1Decoder {
    fn default() -> Self {
        Self::new()
    }
}

struct Run<'a, 'b> {
    st: &'b mut State,
    win: OutWindow<'a>,
    bits: BitmDecoder<'a>,
}

/// `CorrHuff`
fn corr_huff(char_set: &mut [u32; 256], num_to_place: &mut [u32; 256]) {
    let mut k = 0;
    for i in (0..=7u32).rev() {
        for _ in 0..32 {
            char_set[k] = (char_set[k] & !0xff) | i;
            k += 1;
        }
    }
    num_to_place.fill(0);
    for i in (0..=6usize).rev() {
        num_to_place[i] = (7 - i as u32) * 32;
    }
}

impl Run<'_, '_> {
    #[inline]
    fn read_bits(&mut self, n: u32) -> u32 {
        self.bits.read_bits(n)
    }

    fn copy_block(&mut self, distance: u32, len: u32) -> Result<()> {
        if len == 0 {
            return Err(data_err());
        }
        if self.st.unpack_size < len as u64 {
            return Err(data_err());
        }
        self.st.unpack_size -= len as u64;
        if self.win.copy_block(distance, len) { Ok(()) } else { Err(data_err()) }
    }

    /// `DecodeNum`
    fn decode_num(&mut self, num_tab: &[u8; 13]) -> u32 {
        let mut val = self.bits.get_value(K_NUM_BITS);
        let mut sum = 0u32;
        let mut i = 2usize;
        loop {
            let num = num_tab[i] as u32;
            let cur = num << (K_NUM_BITS - i as u32);
            if val < cur {
                break;
            }
            i += 1;
            val -= cur;
            sum += num;
            if i > K_NUM_BITS as usize {
                // tables always sum to 1 << 12, so this is unreachable
                i = K_NUM_BITS as usize;
                break;
            }
        }
        self.bits.move_pos(i as u32);
        (val >> (K_NUM_BITS - i as u32)) + sum
    }

    fn short_lz(&mut self) -> Result<()> {
        self.st.num_huf = 0;
        if self.st.l_count == 2 {
            if self.read_bits(1) != 0 {
                return self.copy_block(self.st.last_dist, self.st.last_length);
            }
            self.st.l_count = 0;
        }
        let bit_field = self.bits.get_value(8);
        let mut len: u32;
        let mut dist: u32;
        {
            let xors: &[u8; 48] = if self.st.avr_ln1 < 37 { &K_SHORT_LEN1 } else { &K_SHORT_LEN2 };
            let lens = &xors[16 + self.st.buf60 as usize..];
            len = 0;
            while ((bit_field ^ xors[len as usize] as u32) >> (8 - lens[len as usize] as u32)) != 0 {
                len += 1;
            }
            self.bits.move_pos(lens[len as usize] as u32);
        }
        if len >= 9 {
            if len == 9 {
                self.st.l_count += 1;
                return self.copy_block(self.st.last_dist, self.st.last_length);
            }
            self.st.l_count = 0;
            if len == 14 {
                len = self.decode_num(&POS_L2) + 5;
                dist = 0x8000 + self.read_bits(15) - 1;
                self.st.last_length = len;
                self.st.last_dist = dist;
                return self.copy_block(dist, len);
            }
            let save_len = len;
            dist = self.st.rep_dists[(self.st.rep_dist_ptr.wrapping_sub(len - 9) & 3) as usize];
            len = self.decode_num(&POS_L1);
            if len == 0xff && save_len == 10 {
                self.st.buf60 ^= 16;
                return Ok(());
            }
            if dist >= 256 {
                len += 1;
                if dist >= self.st.max_dist3.wrapping_sub(1) {
                    len += 1;
                }
            }
        } else {
            self.st.l_count = 0;
            self.st.avr_ln1 += len;
            self.st.avr_ln1 -= self.st.avr_ln1 >> 4;
            let distance_place = (self.decode_num(&POS_HF2) & 0xff) as usize;
            dist = self.st.ch_set_a[distance_place];
            if distance_place != 0 {
                let st = &mut *self.st;
                st.place_a[(dist & 0xff) as usize] = st.place_a[(dist & 0xff) as usize].wrapping_sub(1);
                let last_distance = st.ch_set_a[distance_place - 1];
                st.place_a[(last_distance & 0xff) as usize] =
                    st.place_a[(last_distance & 0xff) as usize].wrapping_add(1);
                st.ch_set_a[distance_place] = last_distance;
                st.ch_set_a[distance_place - 1] = dist;
            }
        }
        self.st.rep_dists[self.st.rep_dist_ptr as usize] = dist;
        self.st.rep_dist_ptr = (self.st.rep_dist_ptr + 1) & 3;
        len += 2;
        self.st.last_length = len;
        self.st.last_dist = dist;
        self.copy_block(dist, len)
    }

    fn long_lz(&mut self) -> Result<()> {
        let mut len: u32;
        let mut dist: u32;
        self.st.num_huf = 0;
        self.st.nlzb += 16;
        if self.st.nlzb > 0xff {
            self.st.nlzb = 0x90;
            self.st.nhfb >>= 1;
        }
        let old_avr2 = self.st.avr_ln2;
        if self.st.avr_ln2 >= 64 {
            len = self.decode_num(if self.st.avr_ln2 < 122 { &POS_L1 } else { &POS_L2 });
        } else {
            let bit_field = self.bits.get_value(16);
            if bit_field < 0x100 {
                len = bit_field;
                self.bits.move_pos(16);
            } else {
                len = 0;
                while ((bit_field << len) & 0x8000) == 0 {
                    len += 1;
                }
                self.bits.move_pos(len + 1);
            }
        }
        self.st.avr_ln2 += len;
        self.st.avr_ln2 -= self.st.avr_ln2 >> 5;
        let mut distance_place = {
            let tab = if self.st.avr_plc_b >= 0x2900 {
                &POS_HF2
            } else if self.st.avr_plc_b >= 0x0700 {
                &POS_HF1
            } else {
                &POS_HF0
            };
            self.decode_num(tab)
        };
        self.st.avr_plc_b += distance_place;
        self.st.avr_plc_b -= self.st.avr_plc_b >> 8;
        distance_place &= 0xff;
        let new_distance_place;
        {
            let st = &mut *self.st;
            loop {
                dist = st.ch_set_b[distance_place as usize];
                let idx = (dist & 0xff) as usize;
                dist = dist.wrapping_add(1);
                let ndp = st.n_to_pl_b[idx];
                st.n_to_pl_b[idx] = ndp.wrapping_add(1);
                if dist & 0xff != 0 {
                    new_distance_place = (ndp & 0xff) as usize;
                    break;
                }
                corr_huff(&mut st.ch_set_b, &mut st.n_to_pl_b);
            }
            st.ch_set_b[distance_place as usize] = st.ch_set_b[new_distance_place];
            st.ch_set_b[new_distance_place] = dist;
        }
        dist = ((dist & 0xff00) >> 1) | self.read_bits(7);
        let old_avr3 = self.st.avr_ln3;
        if len != 1 && len != 4 {
            if len == 0 && dist <= self.st.max_dist3 {
                self.st.avr_ln3 += 1;
                self.st.avr_ln3 -= self.st.avr_ln3 >> 8;
            } else if self.st.avr_ln3 > 0 {
                self.st.avr_ln3 -= 1;
            }
        }
        len += 3;
        if dist >= self.st.max_dist3 {
            len += 1;
        }
        if dist <= 256 {
            len += 8;
        }
        if old_avr3 > 0xb0 || (self.st.avr_plc >= 0x2a00 && old_avr2 < 0x40) {
            self.st.max_dist3 = 0x7f00;
        } else {
            self.st.max_dist3 = 0x2001;
        }
        dist = dist.wrapping_sub(1);
        self.st.rep_dists[self.st.rep_dist_ptr as usize] = dist;
        self.st.rep_dist_ptr = (self.st.rep_dist_ptr + 1) & 3;
        self.st.last_length = len;
        self.st.last_dist = dist;
        self.copy_block(dist, len)
    }

    fn huff_decode(&mut self) -> Result<()> {
        let mut byte_place = {
            let p = self.st.avr_plc;
            let tab = if p >= 0x7600 {
                &POS_HF4
            } else if p >= 0x5e00 {
                &POS_HF3
            } else if p >= 0x3600 {
                &POS_HF2
            } else if p >= 0x0e00 {
                &POS_HF1
            } else {
                &POS_HF0
            };
            self.decode_num(tab)
        };
        if self.st.st_mode {
            if byte_place == 0 {
                if self.read_bits(1) != 0 {
                    self.st.num_huf = 0;
                    self.st.st_mode = false;
                    return Ok(());
                }
                let len = self.read_bits(1) + 3;
                let mut dist = self.decode_num(&POS_HF2);
                dist = (dist << 5) | self.read_bits(5);
                if dist == 0 {
                    return Err(data_err());
                }
                return self.copy_block(dist - 1, len);
            }
            byte_place -= 1;
        } else {
            let nh = self.st.num_huf;
            self.st.num_huf += 1;
            if nh >= 16 && self.st.flags_cnt == 0 {
                self.st.st_mode = true;
            }
        }
        let byte_place = (byte_place & 0xff) as usize;
        let st = &mut *self.st;
        st.avr_plc += byte_place as u32;
        st.avr_plc -= st.avr_plc >> 8;
        st.nhfb += 16;
        if st.nhfb > 0xff {
            st.nhfb = 0x90;
            st.nlzb >>= 1;
        }
        st.unpack_size -= 1;
        self.win.put_byte((st.ch_set[byte_place] >> 8) as u8);
        let mut cur_byte;
        let new_byte_place;
        loop {
            cur_byte = st.ch_set[byte_place];
            let idx = (cur_byte & 0xff) as usize;
            cur_byte = cur_byte.wrapping_add(1);
            let nbp = st.n_to_pl[idx];
            st.n_to_pl[idx] = nbp.wrapping_add(1);
            if (cur_byte & 0xff) <= 0xa1 {
                new_byte_place = (nbp & 0xff) as usize;
                break;
            }
            corr_huff(&mut st.ch_set, &mut st.n_to_pl);
        }
        st.ch_set[byte_place] = st.ch_set[new_byte_place];
        st.ch_set[new_byte_place] = cur_byte;
        Ok(())
    }

    fn get_flags_buf(&mut self) {
        let flags_place = self.decode_num(&POS_HF2) as usize;
        if flags_place >= 256 {
            return;
        }
        let st = &mut *self.st;
        let mut flags;
        let new_flags_place;
        loop {
            flags = st.ch_set_c[flags_place];
            st.flag_buf = flags >> 8;
            let idx = (flags & 0xff) as usize;
            flags = flags.wrapping_add(1);
            let nfp = st.n_to_pl_c[idx];
            st.n_to_pl_c[idx] = nfp.wrapping_add(1);
            if (flags & 0xff) != 0 {
                new_flags_place = (nfp & 0xff) as usize;
                break;
            }
            corr_huff(&mut st.ch_set_c, &mut st.n_to_pl_c);
        }
        st.ch_set_c[flags_place] = st.ch_set_c[new_flags_place];
        st.ch_set_c[new_flags_place] = flags;
    }

    fn main_loop(&mut self, progress: Option<&dyn CoderProgress>) -> Result<()> {
        let mut next_progress = 1u64 << 20;
        let total = self.st.unpack_size;
        if self.st.unpack_size > 0 {
            self.get_flags_buf();
            self.st.flags_cnt = 8;
        }
        while self.st.unpack_size != 0 {
            if let Some(e) = self.win.err.take() {
                return Err(e.into());
            }
            if let Some(p) = progress {
                let done = total - self.st.unpack_size;
                if done >= next_progress {
                    next_progress = done + (1 << 20);
                    p.progress(self.bits.processed_size(), done)?;
                }
            }
            if !self.st.st_mode {
                self.st.flags_cnt -= 1;
                if self.st.flags_cnt < 0 {
                    self.get_flags_buf();
                    self.st.flags_cnt = 7;
                }
                if self.st.flag_buf & 0x80 != 0 {
                    self.st.flag_buf <<= 1;
                    if self.st.nlzb > self.st.nhfb {
                        self.long_lz()?;
                        continue;
                    }
                } else {
                    self.st.flag_buf <<= 1;
                    self.st.flags_cnt -= 1;
                    if self.st.flags_cnt < 0 {
                        self.get_flags_buf();
                        self.st.flags_cnt = 7;
                    }
                    if (self.st.flag_buf & 0x80) == 0 {
                        self.st.flag_buf <<= 1;
                        self.short_lz()?;
                        continue;
                    }
                    self.st.flag_buf <<= 1;
                    if self.st.nlzb <= self.st.nhfb {
                        self.long_lz()?;
                        continue;
                    }
                }
            }
            self.huff_decode()?;
        }
        Ok(())
    }
}

impl Rar1Decoder {
    pub fn new() -> Self {
        Rar1Decoder {
            is_solid: false,
            solid_allowed: false,
            window: LzWindow::new(),
            st: Box::new(State {
                st_mode: false,
                unpack_size: 0,
                last_dist: 0,
                last_length: 0,
                rep_dist_ptr: 0,
                rep_dists: [0; 4],
                flags_cnt: 0,
                flag_buf: 0,
                avr_plc: 0,
                avr_plc_b: 0,
                avr_ln1: 0,
                avr_ln2: 0,
                avr_ln3: 0,
                buf60: 0,
                num_huf: 0,
                l_count: 0,
                nhfb: 0,
                nlzb: 0,
                max_dist3: 0,
                ch_set: [0; 256],
                ch_set_a: [0; 256],
                ch_set_b: [0; 256],
                ch_set_c: [0; 256],
                place: [0; 256],
                place_a: [0; 256],
                place_b: [0; 256],
                place_c: [0; 256],
                n_to_pl: [0; 256],
                n_to_pl_b: [0; 256],
                n_to_pl_c: [0; 256],
            }),
            in_buf: Vec::new(),
            in_processed: 0,
        }
    }

    /// Sets the solid flag directly (bit 0 of the props byte).
    pub fn set_solid(&mut self, solid: bool) {
        self.is_solid = solid;
    }

    fn init_data(&mut self) {
        let st = &mut *self.st;
        st.flags_cnt = 0;
        st.flag_buf = 0;
        st.st_mode = false;
        st.l_count = 0;
        if !self.is_solid {
            st.avr_plc_b = 0;
            st.avr_ln1 = 0;
            st.avr_ln2 = 0;
            st.avr_ln3 = 0;
            st.num_huf = 0;
            st.buf60 = 0;
            st.avr_plc = 0x3500;
            st.max_dist3 = 0x2001;
            st.nhfb = 0x80;
            st.nlzb = 0x80;
            st.rep_dists = [0; 4];
            st.rep_dist_ptr = 0;
            st.last_length = 0;
            st.last_dist = 0;
            for i in 0..256u32 {
                let iu = i as usize;
                st.place[iu] = i;
                st.place_a[iu] = i;
                st.place_b[iu] = i;
                let c = (!i).wrapping_add(1) & 0xff;
                st.place_c[iu] = c;
                st.ch_set[iu] = i << 8;
                st.ch_set_b[iu] = i << 8;
                st.ch_set_a[iu] = i;
                st.ch_set_c[iu] = c << 8;
            }
            st.n_to_pl.fill(0);
            st.n_to_pl_b.fill(0);
            st.n_to_pl_c.fill(0);
            corr_huff(&mut st.ch_set_b, &mut st.n_to_pl_b);
        }
    }
}

impl Decoder for Rar1Decoder {
    fn set_decoder_props(&mut self, props: &[u8]) -> Result<()> {
        if props.is_empty() {
            return Err(SzError::InvalidArg("Rar1 props".into()));
        }
        self.is_solid = props[0] & 1 != 0;
        Ok(())
    }

    fn decode(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        let out_size = out_size.ok_or_else(|| SzError::InvalidArg("Rar1 needs the unpack size".into()))?;
        if self.is_solid && !self.solid_allowed {
            return Err(data_err());
        }
        self.solid_allowed = false;
        self.window.create(K_HISTORY_SIZE);
        self.window.init(self.is_solid);
        self.init_data();
        self.st.unpack_size = out_size;
        let mut input: &mut dyn std::io::Read = input;
        let buf = std::mem::take(&mut self.in_buf);
        let mut run =
            Run { st: &mut self.st, win: self.window.bind(output), bits: BitmDecoder::new(InBuffer::new(&mut input, buf)) };
        let res = run.main_loop(progress);
        // like CodeReal: the window is flushed only after successful decoding
        let flush = if res.is_ok() { run.win.flush() } else { Ok(()) };
        let in_err = run.bits.stream.take_err();
        self.in_processed = run.bits.stream.stream_size();
        self.in_buf = run.bits.stream.into_buf();
        if let Some(e) = in_err {
            return Err(io_to_sz(e));
        }
        res?;
        flush.map_err(io_to_sz)?;
        self.solid_allowed = true;
        Ok(())
    }

    fn in_processed(&self) -> Option<u64> {
        Some(self.in_processed)
    }
}
