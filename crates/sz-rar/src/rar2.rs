//! Port of 7z2606-src/CPP/7zip/Compress/Rar2Decoder.h/.cpp (RAR 2.x decompression, including
//! the multimedia (audio) mode).
//!
//! According to the unRAR license, this code may not be used to develop a program that creates
//! RAR archives.

use crate::huffman::{BuildMode, Huffman};
use crate::in_buffer::{BitmDecoder, InBuffer};
use crate::lz_out_window::{LzWindow, OutWindow};
use crate::{data_err, io_to_sz};
use std::io::{BufRead, Write};
use sz_core::{CoderProgress, Decoder, Result, SzError};

const K_NUM_REPS: usize = 4;
const K_DIST_TABLE_SIZE: usize = 48;
const K_NUM_LEN2_SYMBOLS: usize = 8;
const K_LEN_TABLE_SIZE: usize = 28;
const K_MAIN_TABLE_SIZE: usize = 256 + 2 + K_NUM_REPS + K_NUM_LEN2_SYMBOLS + K_LEN_TABLE_SIZE;
const K_HEAP_TABLES_SIZES_SUM: usize = K_MAIN_TABLE_SIZE + K_DIST_TABLE_SIZE + K_LEN_TABLE_SIZE;
const K_MM_TABLE_SIZE: usize = 256 + 1;
const K_MM_NUM_CHANNELS_MAX: usize = 4;
const K_MM_TABLES_SIZES_SUM: usize = K_MM_TABLE_SIZE * K_MM_NUM_CHANNELS_MAX;
const K_MAX_TABLE_SIZE: usize = K_MM_TABLES_SIZES_SUM;

const K_HISTORY_SIZE: u32 = 1 << 20;

const K_REP_BOTH_NUMBER: u32 = 256;
const K_REP_NUMBER: u32 = K_REP_BOTH_NUMBER + 1;
const K_LEN2_NUMBER: u32 = K_REP_NUMBER + K_NUM_REPS as u32;
const K_READ_TABLE_NUMBER: u32 = K_LEN2_NUMBER + K_NUM_LEN2_SYMBOLS as u32;
const K_MATCH_NUMBER: u32 = K_READ_TABLE_NUMBER + 1;

static K_DIST_START: [u32; K_DIST_TABLE_SIZE] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096,
    6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608, 262144, 327680, 393216, 458752,
    524288, 589824, 655360, 720896, 786432, 851968, 917504, 983040,
];
static K_DIST_DIRECT_BITS: [u8; K_DIST_TABLE_SIZE] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14, 15, 15,
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
];
static K_LEN2_DIST_STARTS: [u8; K_NUM_LEN2_SYMBOLS] = [0, 4, 8, 16, 32, 64, 128, 192];
static K_LEN2_DIST_DIRECT_BITS: [u8; K_NUM_LEN2_SYMBOLS] = [2, 2, 3, 4, 5, 6, 6, 6];

const K_DIST_LIMIT2: u32 = 0x101 - 1;
const K_DIST_LIMIT3: u32 = 0x2000 - 1;
const K_DIST_LIMIT4: u32 = 0x40000 - 1;

/// NMultimedia::CFilter
#[derive(Clone, Copy, Default)]
struct MmFilter {
    k1: i32,
    k2: i32,
    k3: i32,
    k4: i32,
    k5: i32,
    d1: i32,
    d2: i32,
    d3: i32,
    d4: i32,
    last_delta: i32,
    dif: [u32; 11],
    byte_count: u32,
    last_char: i32,
}

impl MmFilter {
    fn decode(&mut self, channel_delta: &mut i32, delta_byte: u8) -> u8 {
        self.d4 = self.d3;
        self.d3 = self.d2;
        self.d2 = self.last_delta.wrapping_sub(self.d1);
        self.d1 = self.last_delta;
        let predicted = (8i32
            .wrapping_mul(self.last_char)
            .wrapping_add(self.k1.wrapping_mul(self.d1))
            .wrapping_add(self.k2.wrapping_mul(self.d2))
            .wrapping_add(self.k3.wrapping_mul(self.d3))
            .wrapping_add(self.k4.wrapping_mul(self.d4))
            .wrapping_add(self.k5.wrapping_mul(*channel_delta)))
            >> 3;
        let real_value = (predicted as u8).wrapping_sub(delta_byte);
        {
            let i = ((delta_byte as i8) as i32) << 3;
            let a = |x: i32| x.unsigned_abs();
            self.dif[0] = self.dif[0].wrapping_add(a(i));
            self.dif[1] = self.dif[1].wrapping_add(a(i - self.d1));
            self.dif[2] = self.dif[2].wrapping_add(a(i + self.d1));
            self.dif[3] = self.dif[3].wrapping_add(a(i - self.d2));
            self.dif[4] = self.dif[4].wrapping_add(a(i + self.d2));
            self.dif[5] = self.dif[5].wrapping_add(a(i - self.d3));
            self.dif[6] = self.dif[6].wrapping_add(a(i + self.d3));
            self.dif[7] = self.dif[7].wrapping_add(a(i - self.d4));
            self.dif[8] = self.dif[8].wrapping_add(a(i + self.d4));
            self.dif[9] = self.dif[9].wrapping_add(a(i - *channel_delta));
            self.dif[10] = self.dif[10].wrapping_add(a(i + *channel_delta));
        }
        let d = (real_value.wrapping_sub(self.last_char as u8) as i8) as i32;
        *channel_delta = d;
        self.last_delta = d;
        self.last_char = real_value as i32;
        self.byte_count = self.byte_count.wrapping_add(1);
        if self.byte_count & 0x1F == 0 {
            let mut min_dif = self.dif[0];
            let mut num_min_dif = 0;
            self.dif[0] = 0;
            for i in 1..11 {
                if self.dif[i] < min_dif {
                    min_dif = self.dif[i];
                    num_min_dif = i;
                }
                self.dif[i] = 0;
            }
            match num_min_dif {
                1 if self.k1 >= -16 => self.k1 -= 1,
                2 if self.k1 < 16 => self.k1 += 1,
                3 if self.k2 >= -16 => self.k2 -= 1,
                4 if self.k2 < 16 => self.k2 += 1,
                5 if self.k3 >= -16 => self.k3 -= 1,
                6 if self.k3 < 16 => self.k3 += 1,
                7 if self.k4 >= -16 => self.k4 -= 1,
                8 if self.k4 < 16 => self.k4 += 1,
                9 if self.k5 >= -16 => self.k5 -= 1,
                10 if self.k5 < 16 => self.k5 += 1,
                _ => {}
            }
        }
        real_value
    }
}

/// NMultimedia::CFilter2
#[derive(Clone, Copy, Default)]
struct MmFilter2 {
    filters: [MmFilter; K_MM_NUM_CHANNELS_MAX],
    channel_delta: i32,
    current_channel: usize,
}

struct State {
    tables_ok: bool,
    audio_mode: bool,
    rep_dist_ptr: u32,
    rep_dists: [u32; K_NUM_REPS],
    last_length: u32,
    num_channels: usize,
    main: Huffman<K_MAIN_TABLE_SIZE, 9>,
    dist: Huffman<K_DIST_TABLE_SIZE, 7>,
    len: Huffman<K_LEN_TABLE_SIZE, 7>,
    mm: [Huffman<K_MM_TABLE_SIZE, 9>; K_MM_NUM_CHANNELS_MAX],
    pack_size: u64,
    mm_filter: MmFilter2,
    last_levels: [u8; K_MAX_TABLE_SIZE],
}

/// RAR 2.x decoder (method id 0x040302).
pub struct Rar2Decoder {
    is_solid: bool,
    solid_allowed: bool,
    window: LzWindow,
    st: Box<State>,
    in_buf: Vec<u8>,
    pack_size: Option<u64>,
    in_processed: u64,
}

impl Default for Rar2Decoder {
    fn default() -> Self {
        Self::new()
    }
}

struct Run<'a, 'b> {
    st: &'b mut State,
    win: OutWindow<'a>,
    bits: BitmDecoder<'a>,
}

impl Run<'_, '_> {
    #[inline(always)]
    fn read_bits(&mut self, n: u32) -> u32 {
        self.bits.read_bits(n)
    }

    fn init_structures(&mut self) {
        self.st.mm_filter = MmFilter2::default();
        self.st.rep_dists = [0; K_NUM_REPS];
        self.st.rep_dist_ptr = 0;
        self.st.last_length = 0;
        self.st.last_levels.fill(0);
    }

    fn read_tables(&mut self) -> bool {
        self.st.tables_ok = false;
        const K_LEVEL_TABLE_SIZE: usize = 19;
        let mut level_levels = [0u8; K_LEVEL_TABLE_SIZE];
        let mut lens = [0u8; K_MAX_TABLE_SIZE];
        self.st.audio_mode = self.read_bits(1) == 1;
        if self.read_bits(1) == 0 {
            self.st.last_levels.fill(0);
        }
        let num_levels;
        if self.st.audio_mode {
            self.st.num_channels = self.read_bits(2) as usize + 1;
            if self.st.mm_filter.current_channel >= self.st.num_channels {
                self.st.mm_filter.current_channel = 0;
            }
            num_levels = self.st.num_channels * K_MM_TABLE_SIZE;
        } else {
            num_levels = K_HEAP_TABLES_SIZES_SUM;
        }
        for l in level_levels.iter_mut() {
            *l = self.read_bits(4) as u8;
        }
        let mut level: Huffman<K_LEVEL_TABLE_SIZE, 6> = Huffman::new();
        if !level.build(&level_levels, BuildMode::Full) {
            return false;
        }
        let mut i = 0usize;
        loop {
            let sym = level.decode_full(&mut self.bits);
            if sym < 16 {
                lens[i] = ((sym as u8).wrapping_add(self.st.last_levels[i])) & 15;
                i += 1;
            } else {
                let mut num: usize;
                let v: u8;
                if sym == 16 {
                    if i == 0 {
                        return false;
                    }
                    num = self.read_bits(2) as usize + 3;
                    v = lens[i - 1];
                } else {
                    num = (sym as usize - 17) * 4;
                    num += num + 3 + self.read_bits(3 + num as u32) as usize;
                    v = 0;
                }
                num += i;
                if num > num_levels {
                    num = num_levels;
                }
                loop {
                    lens[i] = v;
                    i += 1;
                    if i >= num {
                        break;
                    }
                }
            }
            if i >= num_levels {
                break;
            }
        }
        if self.bits.extra_bits_were_read() {
            return false;
        }
        if self.st.audio_mode {
            for c in 0..self.st.num_channels {
                if !self.st.mm[c].build(&lens[c * K_MM_TABLE_SIZE..], BuildMode::Partial) {
                    return false;
                }
            }
        } else {
            if !self.st.main.build(&lens[0..], BuildMode::Partial) {
                return false;
            }
            if !self.st.dist.build(&lens[K_MAIN_TABLE_SIZE..], BuildMode::Partial) {
                return false;
            }
            if !self.st.len.build(&lens[K_MAIN_TABLE_SIZE + K_DIST_TABLE_SIZE..], BuildMode::Partial) {
                return false;
            }
        }
        self.st.last_levels = lens;
        self.st.tables_ok = true;
        true
    }

    fn read_last_tables(&mut self) -> bool {
        if self.bits.processed_size() + 7 <= self.st.pack_size {
            if self.st.audio_mode {
                let ch = self.st.mm_filter.current_channel;
                let symbol = self.st.mm[ch].decode(&mut self.bits);
                if symbol == 256 {
                    return self.read_tables();
                }
                if symbol >= K_MM_TABLE_SIZE as u32 {
                    return false;
                }
            } else {
                let sym = self.st.main.decode(&mut self.bits);
                if sym == K_READ_TABLE_NUMBER {
                    return self.read_tables();
                }
                if sym >= K_MAIN_TABLE_SIZE as u32 {
                    return false;
                }
            }
        }
        true
    }

    fn decode_mm(&mut self, mut pos: u32) -> bool {
        while pos != 0 {
            pos -= 1;
            let ch = self.st.mm_filter.current_channel;
            let symbol = self.st.mm[ch].decode(&mut self.bits);
            if self.bits.extra_bits_were_read() {
                return false;
            }
            if symbol >= 256 {
                return symbol == 256;
            }
            let f = &mut self.st.mm_filter;
            let by_real = f.filters[ch].decode(&mut f.channel_delta, symbol as u8);
            self.win.put_byte(by_real);
            f.current_channel += 1;
            if f.current_channel == self.st.num_channels {
                f.current_channel = 0;
            }
        }
        true
    }

    #[inline(always)]
    fn slot_to_len(&mut self, slot: u32) -> u32 {
        let num_bits = (slot >> 2) - 1;
        ((4 | (slot & 3)) << num_bits) + self.bits.read_bits(num_bits)
    }

    fn decode_lz(&mut self, mut pos: i32) -> bool {
        while pos > 0 {
            let mut sym = self.st.main.decode(&mut self.bits);
            if self.bits.extra_bits_were_read() {
                return false;
            }
            let mut len: u32;
            let distance: u32;
            if sym < 256 {
                self.win.put_byte(sym as u8);
                pos -= 1;
                continue;
            } else if sym >= K_MATCH_NUMBER {
                if sym >= K_MAIN_TABLE_SIZE as u32 {
                    return false;
                }
                len = sym - K_MATCH_NUMBER;
                if len >= 8 {
                    len = self.slot_to_len(len);
                }
                len += 3;
                sym = self.st.dist.decode(&mut self.bits);
                if sym >= K_DIST_TABLE_SIZE as u32 {
                    return false;
                }
                distance = K_DIST_START[sym as usize] + self.bits.read_bits(K_DIST_DIRECT_BITS[sym as usize] as u32);
                if distance >= K_DIST_LIMIT3 {
                    len += 2 - (distance.wrapping_sub(K_DIST_LIMIT4) >> 31);
                }
            } else if sym == K_REP_BOTH_NUMBER {
                len = self.st.last_length;
                if len == 0 {
                    return false;
                }
                distance = self.st.rep_dists[((self.st.rep_dist_ptr + 4 - 1) & 3) as usize];
            } else if sym < K_LEN2_NUMBER {
                distance =
                    self.st.rep_dists[(self.st.rep_dist_ptr.wrapping_sub(sym - K_REP_NUMBER + 1) & 3) as usize];
                len = self.st.len.decode(&mut self.bits);
                if len >= K_LEN_TABLE_SIZE as u32 {
                    return false;
                }
                if len >= 8 {
                    len = self.slot_to_len(len);
                }
                len += 2;
                if distance >= K_DIST_LIMIT2 {
                    len += 1;
                    if distance >= K_DIST_LIMIT3 {
                        len += 2 - (distance.wrapping_sub(K_DIST_LIMIT4) >> 31);
                    }
                }
            } else if sym < K_READ_TABLE_NUMBER {
                let s = (sym - K_LEN2_NUMBER) as usize;
                distance = K_LEN2_DIST_STARTS[s] as u32 + self.bits.read_bits(K_LEN2_DIST_DIRECT_BITS[s] as u32);
                len = 2;
            } else {
                return true;
            }
            self.st.rep_dists[(self.st.rep_dist_ptr & 3) as usize] = distance;
            self.st.rep_dist_ptr = self.st.rep_dist_ptr.wrapping_add(1);
            self.st.last_length = len;
            if !self.win.copy_block(distance, len) {
                return false;
            }
            pos -= len as i32;
        }
        true
    }

    fn code(&mut self, is_solid: bool, un_pack_size: u64, progress: Option<&dyn CoderProgress>) -> Result<bool> {
        if !is_solid {
            self.init_structures();
            if un_pack_size == 0 {
                if self.bits.processed_size() + 2 <= self.st.pack_size && !self.read_tables() {
                    return Err(data_err());
                }
                return Ok(true);
            }
            self.read_tables();
        }
        if !self.st.tables_ok {
            return Err(data_err());
        }
        let start_pos = self.win.processed_size();
        let mut pos = 0u64;
        while pos < un_pack_size {
            if let Some(e) = self.win.err.take() {
                return Err(e.into());
            }
            let mut block_size: u32 = 1 << 20;
            if block_size as u64 > un_pack_size - pos {
                block_size = (un_pack_size - pos) as u32;
            }
            let block_start_pos = self.win.processed_size();
            if self.st.audio_mode {
                if !self.decode_mm(block_size) {
                    return Err(data_err());
                }
            } else if !self.decode_lz(block_size as i32) {
                return Err(data_err());
            }
            if self.bits.extra_bits_were_read() {
                return Err(data_err());
            }
            let global_pos = self.win.processed_size();
            pos = global_pos - block_start_pos;
            if pos < block_size as u64 && !self.read_tables() {
                return Err(data_err());
            }
            pos = global_pos - start_pos;
            if let Some(p) = progress {
                p.progress(self.bits.processed_size(), pos)?;
            }
        }
        if pos > un_pack_size {
            return Err(data_err());
        }
        if !self.read_last_tables() {
            return Err(data_err());
        }
        Ok(false)
    }
}

impl Rar2Decoder {
    pub fn new() -> Self {
        Rar2Decoder {
            is_solid: false,
            solid_allowed: false,
            window: LzWindow::new(),
            st: Box::new(State {
                tables_ok: false,
                audio_mode: false,
                rep_dist_ptr: 0,
                rep_dists: [0; K_NUM_REPS],
                last_length: 0,
                num_channels: 1,
                main: Huffman::new(),
                dist: Huffman::new(),
                len: Huffman::new(),
                mm: [Huffman::new(), Huffman::new(), Huffman::new(), Huffman::new()],
                pack_size: 0,
                mm_filter: MmFilter2::default(),
                last_levels: [0; K_MAX_TABLE_SIZE],
            }),
            in_buf: Vec::new(),
            pack_size: None,
            in_processed: 0,
        }
    }

    /// Packed size of the next stream (the `inSize` argument of ICompressCoder::Code).
    /// Required: RAR 2.x uses it to decide whether trailing tables follow.
    pub fn set_pack_size(&mut self, size: Option<u64>) {
        self.pack_size = size;
    }

    pub fn set_solid(&mut self, solid: bool) {
        self.is_solid = solid;
    }
}

impl Decoder for Rar2Decoder {
    fn set_decoder_props(&mut self, props: &[u8]) -> Result<()> {
        if props.is_empty() {
            return Err(SzError::InvalidArg("Rar2 props".into()));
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
        let out_size = out_size.ok_or_else(|| SzError::InvalidArg("Rar2 needs the unpack size".into()))?;
        let pack_size = self.pack_size.unwrap_or(u64::MAX);
        if self.is_solid && !self.solid_allowed {
            return Err(data_err());
        }
        self.solid_allowed = false;
        self.window.create(K_HISTORY_SIZE);
        self.window.init(self.is_solid);
        self.st.pack_size = pack_size;
        let mut input: &mut dyn std::io::Read = input;
        let buf = std::mem::take(&mut self.in_buf);
        let mut run =
            Run { st: &mut self.st, win: self.window.bind(output), bits: BitmDecoder::new(InBuffer::new(&mut input, buf)) };
        let res = run.code(self.is_solid, out_size, progress);
        let flush = match &res {
            Ok(false) => run.win.flush(),
            _ => Ok(()),
        };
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
