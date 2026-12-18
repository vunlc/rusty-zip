//! Port of 7z2606-src/CPP/7zip/Compress/Rar5Decoder.h/.cpp (RAR 5.0 / 7.0 decompression with
//! the DELTA, E8, E8E9 and ARM filters).

use crate::huffman::{BitSource, BuildMode, Huffman};
use crate::{data_err, io_to_sz};
use std::io::{self, BufRead, Read, Write};
use sz_core::{CoderProgress, Decoder, Result, SzError};

const K_NUM_REPS: usize = 4;
const K_LEN_TABLE_SIZE: usize = 11 * 4;
const K_MAIN_TABLE_SIZE: usize = 256 + 1 + 1 + K_NUM_REPS + K_LEN_TABLE_SIZE;
const K_EXTRA_DIST_SYMBOLS_V7: usize = 16;
const K_DIST_TABLE_SIZE_V6: usize = 64;
const K_DIST_TABLE_SIZE_MAX: usize = 64 + K_EXTRA_DIST_SYMBOLS_V7;
const K_NUM_ALIGN_BITS: u32 = 4;
const K_ALIGN_TABLE_SIZE: usize = 1 << K_NUM_ALIGN_BITS;
const DICT_SIZE_BITS_MAX: usize = 40;
const DICT_SIZE_MAX: u64 = 1 << DICT_SIZE_BITS_MAX;
/// MAX_DICT_LOG for 64-bit builds.
const MAX_DICT_LOG: u32 = 36;

const K_INPUT_BUF_SIZE: usize = 1 << 20;
/// 7-Zip pads with kLookaheadSize (16) bytes; we keep a larger 0xFF-filled zone so that bounded
/// over-reads on corrupt input stay inside the allocation.
const K_LOOKAHEAD_SIZE: usize = 16;
const K_INPUT_PAD: usize = 4096;
const K_FILTER_BLOCK_SIZE_MAX: u32 = 1 << 22;
const K_FILTER_AFTER_PAD_SIZE: usize = 64;
const K_WRITE_STEP: usize = 1 << 18;
const K_WIN_SIZE_MIN: usize = 1 << 18;
const K_SYMBOL_REP: u32 = 258;
const K_MAX_MATCH_LEN: usize = 0x1001 + 3;
const MAX_UNPACK_FILTERS: usize = 8192;
const RECOVER_SOLID_LIMIT: u64 = 1 << 20;

const LZ_ERROR_TYPE_NO: u8 = 0;
const LZ_ERROR_TYPE_HEADER: u8 = 1;
const LZ_ERROR_TYPE_DIST: u8 = 2;

static K_LEN_PLUS_TABLE: [u8; DICT_SIZE_BITS_MAX] =
    [0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3];

const FILTER_DELTA: u8 = 0;
const FILTER_E8: u8 = 1;
#[allow(dead_code)]
const FILTER_E8E9: u8 = 2;
const FILTER_ARM: u8 = 3;

#[derive(Clone, Copy, Default, Debug)]
struct Filter {
    kind: u8,
    channels: u8,
    size: u32,
    start: u64,
}

/// CBitDecoder of Rar5Decoder.cpp. Positions are indices into `buf`.
struct BitDecoder<'a> {
    src: &'a mut dyn Read,
    buf: Vec<u8>,
    pos: usize,
    check_block: usize,
    bit_pos: u32,
    was_finished: bool,
    minor_error: bool,
    block_end_bits7: u32,
    err: Option<io::Error>,
    check: usize,
    lim: usize,
    processed_size: u64,
    block_end: u64,
}

#[inline(always)]
fn be32(b: &[u8], p: usize) -> u32 {
    u32::from_be_bytes(b[p..p + 4].try_into().unwrap())
}
#[inline(always)]
fn be64(b: &[u8], p: usize) -> u64 {
    u64::from_be_bytes(b[p..p + 8].try_into().unwrap())
}

impl<'a> BitDecoder<'a> {
    /// `Init`
    fn new(src: &'a mut dyn Read, mut buf: Vec<u8>) -> Self {
        if buf.len() != K_INPUT_BUF_SIZE + K_INPUT_PAD {
            buf = vec![0; K_INPUT_BUF_SIZE + K_INPUT_PAD];
        }
        BitDecoder {
            src,
            buf,
            pos: 0,
            check_block: 0,
            bit_pos: 0,
            was_finished: false,
            minor_error: false,
            block_end_bits7: 0,
            err: None,
            check: 0,
            lim: 0,
            processed_size: 0,
            block_end: 0,
        }
    }

    fn set_check_for_block(&mut self) {
        self.check_block = self.check;
        if self.check > self.pos {
            let processed = self.processed_size_round();
            if self.block_end < processed {
                self.check_block = self.pos;
            } else {
                let delta = self.block_end - processed;
                if ((self.check - self.pos) as u64) > delta {
                    self.check_block = self.pos + delta as usize;
                }
            }
        }
    }

    fn is_block_over_read(&self) -> bool {
        let v = self.processed_size_round();
        if v < self.block_end {
            return false;
        }
        if v > self.block_end {
            return true;
        }
        self.bit_pos > self.block_end_bits7
    }

    /// `Prepare2`
    #[cold]
    #[inline(never)]
    fn prepare2(&mut self) {
        if self.pos > self.lim {
            return;
        }
        let mut rem = self.lim - self.pos;
        if rem != 0 {
            self.buf.copy_within(self.pos..self.lim, 0);
        }
        self.lim = rem;
        self.processed_size += self.pos as u64;
        self.pos = 0;
        if !self.was_finished {
            while rem <= K_LOOKAHEAD_SIZE {
                let res = loop {
                    match self.src.read(&mut self.buf[self.lim..K_INPUT_BUF_SIZE]) {
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        r => break r,
                    }
                };
                let n = match res {
                    Ok(n) => n,
                    Err(e) => {
                        self.err = Some(e);
                        0
                    }
                };
                self.lim += n;
                rem += n;
                if n == 0 {
                    self.was_finished = true;
                    break;
                }
            }
        }
        let lim = self.lim;
        self.buf[lim..lim + K_INPUT_PAD].fill(0xFF);
        if rem < K_LOOKAHEAD_SIZE {
            self.check = self.pos;
        } else {
            self.check = self.lim - K_LOOKAHEAD_SIZE;
        }
        self.set_check_for_block();
    }

    #[inline(always)]
    fn prepare(&mut self) {
        if self.pos >= self.check {
            self.prepare2();
        }
    }

    #[inline(always)]
    fn extra_bits_were_read(&self) -> bool {
        self.pos >= self.lim && (self.pos > self.lim || self.bit_pos != 0)
    }

    #[inline(always)]
    fn processed_size_round(&self) -> u64 {
        self.processed_size + self.pos as u64
    }

    fn processed_size(&self) -> u64 {
        self.processed_size + self.pos as u64 + ((self.bit_pos + 7) >> 3) as u64
    }

    fn align_to_byte(&mut self) {
        if self.bit_pos != 0 {
            let b = (self.buf[self.pos] as u32) << self.bit_pos;
            if b & 0xff != 0 {
                self.minor_error = true;
            }
            self.pos += 1;
            self.bit_pos = 0;
        }
    }

    #[inline(always)]
    fn read_byte_in_aligned(&mut self) -> u32 {
        let b = self.buf[self.pos];
        self.pos += 1;
        b as u32
    }

    #[inline(always)]
    fn read_bits9(&mut self, num_bits: u32) -> u32 {
        let mut v = ((self.buf[self.pos] as u32) << 8) | self.buf[self.pos + 1] as u32;
        v &= 0xFFFF >> self.bit_pos;
        let n = num_bits + self.bit_pos;
        v >>= 16 - n;
        self.pos += (n >> 3) as usize;
        self.bit_pos = n & 7;
        v
    }

    #[inline(always)]
    fn read_bits_9fix(&mut self, num_bits: u32) -> u32 {
        let v = ((self.buf[self.pos] as u32) << 8) | self.buf[self.pos + 1] as u32;
        let mask = (1u32 << num_bits) - 1;
        let n = num_bits + self.bit_pos;
        let v = v >> (16 - n);
        self.pos += (n >> 3) as usize;
        self.bit_pos = n & 7;
        v & mask
    }
}

impl BitSource for BitDecoder<'_> {
    #[inline(always)]
    fn get_value(&mut self, num_bits: u32) -> u32 {
        let v = be32(&self.buf, self.pos);
        (v >> (32 - num_bits - self.bit_pos)) & ((1u32 << num_bits) - 1)
    }
    #[inline(always)]
    fn move_pos(&mut self, num_bits: u32) {
        let n = num_bits + self.bit_pos;
        self.pos += (n >> 3) as usize;
        self.bit_pos = n & 7;
    }
}

/// Bit reader over the input buffer with the position kept in locals (DecodeLZ2's copy of
/// CBitDecoder).
struct FastBits<'s> {
    buf: &'s [u8],
    pos: usize,
    bit_pos: u32,
}

impl FastBits<'_> {
    #[inline(always)]
    fn read_bits9(&mut self, num_bits: u32) -> u32 {
        let mut v = ((self.buf[self.pos] as u32) << 8) | self.buf[self.pos + 1] as u32;
        v &= 0xFFFF >> self.bit_pos;
        let n = num_bits + self.bit_pos;
        v >>= 16 - n;
        self.pos += (n >> 3) as usize;
        self.bit_pos = n & 7;
        v
    }

    /// `ReadBits_Big` / `ReadBits_Big25` (64-bit variant): `v` = BE64 at the current position.
    #[inline(always)]
    fn read_bits_big(&mut self, num_bits: u32, v: u64) -> usize {
        let mask = (1u64 << num_bits) - 1;
        let n = num_bits + self.bit_pos;
        // `n == 0` happens for `num_bits == 0` (mask 0): the C code's 64-bit shift is
        // undefined there; any value works because of the mask.
        let v = v.wrapping_shr(64 - n);
        self.pos += (n >> 3) as usize;
        self.bit_pos = n & 7;
        (v & mask) as usize
    }
}

impl BitSource for FastBits<'_> {
    #[inline(always)]
    fn get_value(&mut self, num_bits: u32) -> u32 {
        let v = be32(self.buf, self.pos);
        (v >> (32 - num_bits - self.bit_pos)) & ((1u32 << num_bits) - 1)
    }
    #[inline(always)]
    fn move_pos(&mut self, num_bits: u32) {
        let n = num_bits + self.bit_pos;
        self.pos += (n >> 3) as usize;
        self.bit_pos = n & 7;
    }
}

/// `CopyMatch` (exact length, no junk bytes): copies `len` bytes from `src` to `dest`.
#[inline(always)]
fn copy_match(win: &mut [u8], dest: usize, src: usize, len: usize) {
    if src > dest || dest - src >= len {
        win.copy_within(src..src + len, dest);
        return;
    }
    let off = dest - src;
    if off == 1 {
        let b = win[src];
        win[dest..dest + len].fill(b);
    } else if off >= 8 {
        let mut d = dest;
        let end = dest + len;
        while d + 8 <= end {
            win.copy_within(d - off..d - off + 8, d);
            d += 8;
        }
        while d < end {
            win[d] = win[d - off];
            d += 1;
        }
    } else {
        for d in dest..dest + len {
            win[d] = win[d - off];
        }
    }
}

/// RAR5 decoder (method id 0x040305).
pub struct Rar5Decoder {
    use_align_bits: bool,
    is_last_block: bool,
    unpack_size_defined: bool,
    unsupported_filter: bool,
    lz_error: u8,
    write_error: bool,
    is_solid: bool,
    is_v7: bool,
    table_was_filled: bool,
    was_init: bool,
    exit_add_filter: bool,
    dict_size: usize,
    window: Vec<u8>,
    win_pos: usize,
    win_size: usize,
    dict_size_for_check: usize,
    limit: usize,
    lz_size: u64,
    reps: [usize; K_NUM_REPS],
    last_len: u32,
    num_unused_filters: usize,
    filters: Vec<Filter>,
    lz_written: u64,
    lz_file_start: u64,
    unpack_size: u64,
    lz_end: u64,
    written_file_size: u64,
    filter_end: u64,
    progress_pack: u64,
    progress_unpack: u64,
    filter_src: Vec<u8>,
    filter_dst: Vec<u8>,
    win_size_allocated: usize,
    input_buf: Vec<u8>,
    main: Box<Huffman<K_MAIN_TABLE_SIZE, 10>>,
    dist: Box<Huffman<K_DIST_TABLE_SIZE_MAX, 7>>,
    align: Box<Huffman<K_ALIGN_TABLE_SIZE, 6>>,
    len: Box<Huffman<K_LEN_TABLE_SIZE, 7>>,
    in_processed: u64,
}

impl Default for Rar5Decoder {
    fn default() -> Self {
        Self::new()
    }
}

struct Io<'o, 'p> {
    out: &'o mut dyn Write,
    progress: Option<&'p dyn CoderProgress>,
}

impl Rar5Decoder {
    pub fn new() -> Self {
        Rar5Decoder {
            use_align_bits: false,
            is_last_block: false,
            unpack_size_defined: false,
            unsupported_filter: false,
            lz_error: 0,
            write_error: false,
            is_solid: false,
            is_v7: false,
            table_was_filled: false,
            was_init: false,
            exit_add_filter: false,
            dict_size: K_WIN_SIZE_MIN,
            window: Vec::new(),
            win_pos: 0,
            win_size: 0,
            dict_size_for_check: 0,
            limit: 0,
            lz_size: 0,
            reps: [0; K_NUM_REPS],
            last_len: 0,
            num_unused_filters: 0,
            filters: Vec::new(),
            lz_written: 0,
            lz_file_start: 0,
            unpack_size: 0,
            lz_end: 0,
            written_file_size: 0,
            filter_end: 0,
            progress_pack: 0,
            progress_unpack: 0,
            filter_src: Vec::new(),
            filter_dst: Vec::new(),
            win_size_allocated: 0,
            input_buf: Vec::new(),
            main: Box::new(Huffman::new()),
            dist: Box::new(Huffman::new()),
            align: Box::new(Huffman::new()),
            len: Box::new(Huffman::new()),
            in_processed: 0,
        }
    }

    /// Dictionary size from the last `set_decoder_props`.
    pub fn dict_size(&self) -> usize {
        self.dict_size
    }

    fn init_filters(&mut self) {
        self.num_unused_filters = 0;
        self.filters.clear();
    }

    fn delete_unused_filters(&mut self) {
        if self.num_unused_filters != 0 {
            self.filters.drain(..self.num_unused_filters);
            self.num_unused_filters = 0;
        }
    }

    /// `WriteData`: `data` is `buf[start..start + size]` of the window, filter src or dst.
    fn write_data(&mut self, io: &mut Io, which: u8, start: usize, size: usize) -> Result<()> {
        let mut res = Ok(());
        if !self.unpack_size_defined || self.written_file_size < self.unpack_size {
            let mut cur = size;
            if self.unpack_size_defined {
                let rem = self.unpack_size - self.written_file_size;
                if cur as u64 > rem {
                    cur = rem as usize;
                }
            }
            let data = match which {
                0 => &self.window[start..start + cur],
                1 => &self.filter_src[start..start + cur],
                _ => &self.filter_dst[start..start + cur],
            };
            if let Err(e) = io.out.write_all(data) {
                self.write_error = true;
                res = Err(io_to_sz(e));
            }
        }
        self.written_file_size += size as u64;
        res
    }

    fn execute_filter(&mut self, io: &mut Io, f: Filter) -> Result<()> {
        let data_size = f.size as usize;
        let mut which = 1u8;
        if f.kind == FILTER_DELTA {
            if self.filter_dst.len() < data_size {
                self.filter_dst.resize(data_size.max(1 << 16), 0);
            }
            let num_channels = f.channels as usize;
            let src = &self.filter_src;
            let dest = &mut self.filter_dst[..data_size];
            let mut s = 0usize;
            for cur in 0..num_channels {
                let mut prev = 0u8;
                let mut d = cur;
                while d < data_size {
                    prev = prev.wrapping_sub(src[s]);
                    s += 1;
                    dest[d] = prev;
                    d += num_channels;
                }
            }
            which = 2;
        } else if f.kind < FILTER_ARM {
            if data_size > 4 {
                let pc = f.start.wrapping_sub(self.lz_file_start) as u32;
                const K_FILE_SIZE: u32 = 1 << 24;
                let data = &mut self.filter_src[..data_size];
                let mask: u8 = if f.kind == FILTER_E8 { 0xff } else { 0xfe };
                let lim = data_size - 4;
                let mut i = 0usize;
                while i < lim {
                    let b = data[i];
                    i += 1;
                    if (b & mask) == 0xe8 {
                        let offset = pc.wrapping_add(i as u32) & (K_FILE_SIZE - 1);
                        let addr = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
                        if addr < K_FILE_SIZE {
                            data[i..i + 4].copy_from_slice(&addr.wrapping_sub(offset).to_le_bytes());
                        } else if addr > !offset {
                            data[i..i + 4].copy_from_slice(&addr.wrapping_add(K_FILE_SIZE).to_le_bytes());
                        }
                        i += 4;
                    }
                }
            }
        } else if f.kind == FILTER_ARM {
            let pc = f.start.wrapping_sub(self.lz_file_start) as u32;
            let size = data_size & !3;
            let data = &mut self.filter_src[..size];
            let mut k = 0usize;
            while k < size {
                if data[k + 3] == 0xeb {
                    let mut v = u32::from_le_bytes(data[k..k + 4].try_into().unwrap());
                    v = v.wrapping_sub(pc.wrapping_add(k as u32) >> 2);
                    v &= 0x00ff_ffff;
                    v |= 0xeb00_0000;
                    data[k..k + 4].copy_from_slice(&v.to_le_bytes());
                }
                k += 4;
            }
        } else {
            self.unsupported_filter = true;
            self.filter_src[..data_size].fill(0);
        }
        self.write_data(io, which, 0, data_size)
    }

    /// `WriteBuf`
    fn write_buf(&mut self, io: &mut Io) -> Result<()> {
        self.delete_unused_filters();
        let lz_size = self.lz_size + self.win_pos as u64;
        let mut i = 0usize;
        while i < self.filters.len() {
            let lz_avail = (lz_size - self.lz_written) as usize;
            if lz_avail == 0 {
                break;
            }
            let f = self.filters[i];
            let block_start = f.start;
            if block_start > self.lz_written {
                let rem = block_start - self.lz_written;
                let mut size = lz_avail;
                if size as u64 > rem {
                    size = rem as usize;
                }
                self.write_data(io, 0, self.win_pos - lz_avail, size)?;
                self.lz_written += size as u64;
                continue;
            }
            let block_size = f.size as usize;
            let mut offset = (self.lz_written - block_start) as usize;
            if offset == 0 {
                let need = block_size + K_FILTER_AFTER_PAD_SIZE;
                if self.filter_src.len() < need {
                    self.filter_src.resize(need, 0);
                }
            }
            let block_rem = block_size - offset;
            let mut size = lz_avail;
            if size > block_rem {
                size = block_rem;
            }
            let ws = self.win_pos - lz_avail;
            self.filter_src[offset..offset + size].copy_from_slice(&self.window[ws..ws + size]);
            self.lz_written += size as u64;
            offset += size;
            if offset != block_size {
                return Ok(());
            }
            i += 1;
            self.num_unused_filters = i;
            self.execute_filter(io, f)?;
        }
        self.delete_unused_filters();
        if !self.filters.is_empty() {
            return Ok(());
        }
        let lz_avail = (lz_size - self.lz_written) as usize;
        self.write_data(io, 0, self.win_pos - lz_avail, lz_avail)?;
        self.lz_written += lz_avail as u64;
        Ok(())
    }

    fn read_u32(bi: &mut BitDecoder) -> u32 {
        let num_bits = bi.read_bits_9fix(2) * 8 + 8;
        let mut v = 0u32;
        let mut i = 0;
        loop {
            v = v.wrapping_add(bi.read_bits_9fix(8) << i);
            i += 8;
            if i == num_bits {
                break;
            }
        }
        v
    }

    fn add_filter(&mut self, io: &mut Io, bs: &mut BitDecoder) -> Result<()> {
        self.delete_unused_filters();
        if self.filters.len() >= MAX_UNPACK_FILTERS {
            self.write_buf(io)?;
            self.delete_unused_filters();
            if self.filters.len() >= MAX_UNPACK_FILTERS {
                self.unsupported_filter = true;
                self.init_filters();
            }
        }
        bs.prepare();
        let block_start = Self::read_u32(bs);
        let mut f = Filter { size: Self::read_u32(bs), ..Default::default() };
        if f.size > K_FILTER_BLOCK_SIZE_MAX {
            self.unsupported_filter = true;
            f.size = 0;
        }
        f.kind = bs.read_bits_9fix(3) as u8;
        f.channels = 0;
        if f.kind == FILTER_DELTA {
            f.channels = (bs.read_bits_9fix(5) + 1) as u8;
        }
        f.start = self.lz_size + self.win_pos as u64 + block_start as u64;
        if f.start < self.filter_end {
            self.unsupported_filter = true;
        } else {
            self.filter_end = f.start + f.size as u64;
            if f.size != 0 {
                self.filters.push(f);
            }
        }
        Ok(())
    }

    fn read_tables(&mut self, io: &mut Io, bs: &mut BitDecoder) -> Result<()> {
        if let Some(p) = io.progress {
            let pack_size = bs.processed_size();
            if pack_size - self.progress_pack >= (1 << 24) || self.written_file_size - self.progress_unpack >= (1 << 26) {
                self.progress_pack = pack_size;
                self.progress_unpack = self.written_file_size;
                p.progress(self.progress_pack, self.written_file_size)?;
            }
        }
        bs.prepare();
        {
            let flags = bs.read_byte_in_aligned();
            let mut check_sum = bs.read_byte_in_aligned();
            check_sum ^= flags;
            let num = (flags >> 3) & 3;
            if num >= 3 {
                return Err(data_err());
            }
            let mut block_size = bs.read_byte_in_aligned();
            check_sum ^= block_size;
            if num != 0 {
                let b = bs.read_byte_in_aligned();
                check_sum ^= b;
                block_size += b << 8;
                if num > 1 {
                    let b = bs.read_byte_in_aligned();
                    check_sum ^= b;
                    block_size += b << 16;
                }
            }
            if check_sum != 0x5A {
                return Err(data_err());
            }
            let mut block_size_bits7 = (flags & 7) + 1;
            block_size += block_size_bits7 >> 3;
            if block_size == 0 {
                bs.minor_error = true;
                block_size_bits7 = 0;
                block_size = 1;
            }
            block_size -= 1;
            block_size_bits7 &= 7;
            bs.block_end_bits7 = block_size_bits7;
            bs.block_end = bs.processed_size_round() + block_size as u64;
            bs.set_check_for_block();
            self.is_last_block = (flags & 0x40) != 0;
            if (flags & 0x80) == 0 {
                if !self.table_was_filled && block_size + block_size_bits7 != 0 {
                    return Err(data_err());
                }
                return Ok(());
            }
            self.table_was_filled = false;
        }

        const K_LEVEL_TABLE_SIZE: usize = 20;
        const K_TABLES_SIZES_SUM_MAX: usize = K_MAIN_TABLE_SIZE + K_DIST_TABLE_SIZE_MAX + K_ALIGN_TABLE_SIZE + K_LEN_TABLE_SIZE;
        let mut level: Huffman<K_LEVEL_TABLE_SIZE, 6> = Huffman::new();
        let mut lens = [0u8; K_TABLES_SIZES_SUM_MAX];
        {
            let mut i = 0usize;
            loop {
                if bs.pos >= bs.check_block {
                    bs.prepare();
                    if bs.is_block_over_read() {
                        return Err(data_err());
                    }
                }
                let len = bs.read_bits_9fix(4);
                if len == 15 {
                    let mut num = bs.read_bits_9fix(4) as usize;
                    if num != 0 {
                        num += 2;
                        num += i;
                        loop {
                            lens[i] = 0;
                            i += 1;
                            if i >= num {
                                break;
                            }
                        }
                        if i < K_LEVEL_TABLE_SIZE {
                            continue;
                        }
                        break;
                    }
                }
                lens[i] = len as u8;
                i += 1;
                if i >= K_LEVEL_TABLE_SIZE {
                    break;
                }
            }
            if bs.is_block_over_read() {
                return Err(data_err());
            }
            if !level.build(&lens[..K_LEVEL_TABLE_SIZE], BuildMode::Full) {
                return Err(data_err());
            }
        }
        let mut i = 0usize;
        let table_size = if self.is_v7 { K_TABLES_SIZES_SUM_MAX } else { K_TABLES_SIZES_SUM_MAX - K_EXTRA_DIST_SYMBOLS_V7 };
        loop {
            if bs.pos >= bs.check_block {
                bs.prepare();
                if bs.is_block_over_read() {
                    return Err(data_err());
                }
            }
            let sym = level.decode_full(bs);
            if sym < 16 {
                lens[i] = sym as u8;
                i += 1;
            } else {
                let mut num = ((sym & 1) * 4) as usize;
                num += num + 3 + bs.read_bits9(num as u32 + 3) as usize;
                num += i;
                if num > table_size {
                    num = table_size;
                }
                let mut v = 0u8;
                if sym < 16 + 2 {
                    if i == 0 {
                        return Err(data_err());
                    }
                    v = lens[i - 1];
                }
                loop {
                    lens[i] = v;
                    i += 1;
                    if i >= num {
                        break;
                    }
                }
            }
            if i >= table_size {
                break;
            }
        }
        if bs.is_block_over_read() {
            return Err(data_err());
        }
        if bs.extra_bits_were_read() {
            return Err(data_err());
        }
        let mode = BuildMode::FullOrEmpty;
        if !self.main.build(&lens[0..], mode) {
            return Err(data_err());
        }
        if !self.is_v7 {
            let base = K_MAIN_TABLE_SIZE + K_DIST_TABLE_SIZE_V6;
            let n = K_ALIGN_TABLE_SIZE + K_LEN_TABLE_SIZE;
            lens.copy_within(base..base + n, base + K_EXTRA_DIST_SYMBOLS_V7);
            lens[base..base + K_EXTRA_DIST_SYMBOLS_V7].fill(0);
        }
        if !self.dist.build(&lens[K_MAIN_TABLE_SIZE..], mode) {
            return Err(data_err());
        }
        if !self.len.build(&lens[K_MAIN_TABLE_SIZE + K_DIST_TABLE_SIZE_MAX + K_ALIGN_TABLE_SIZE..], mode) {
            return Err(data_err());
        }
        self.use_align_bits = false;
        let ab = K_MAIN_TABLE_SIZE + K_DIST_TABLE_SIZE_MAX;
        if lens[ab..ab + K_ALIGN_TABLE_SIZE].iter().any(|&l| l != K_NUM_ALIGN_BITS as u8) {
            if !self.align.build(&lens[ab..], mode) {
                return Err(data_err());
            }
            self.use_align_bits = true;
        }
        self.table_was_filled = true;
        Ok(())
    }

    /// `DecodeLZ2`: returns `false` on a decoding error (S_FALSE).
    fn decode_lz2(&mut self, bs: &mut BitDecoder) -> bool {
        let mut b = FastBits { buf: &bs.buf, pos: bs.pos, bit_pos: bs.bit_pos };
        let mut rep0 = self.reps[0];
        let mut win_pos = self.win_pos;
        let limit = self.limit;
        let check_block = bs.check_block;
        let check = bs.check;
        let lim = bs.lim;
        let was_finished = bs.was_finished;
        let block_end = bs.block_end;
        let block_end_bits7 = bs.block_end_bits7;
        let processed_base = bs.processed_size;
        let win_size = self.win_size;
        let dict_check = self.dict_size_for_check;
        let main = &*self.main;
        let dist_dec = &*self.dist;
        let align_dec = &*self.align;
        let len_dec = &*self.len;
        let use_align = self.use_align_bits;
        let window = &mut self.window[..];
        self.exit_add_filter = false;
        let mut ok = true;
        loop {
            if win_pos >= limit {
                break;
            }
            if b.pos >= check_block {
                // InputEofError
                if b.pos >= lim && (b.pos > lim || b.bit_pos != 0) {
                    break;
                }
                if b.pos >= check && !was_finished {
                    break;
                }
                let processed = processed_base + b.pos as u64;
                if processed >= block_end && (processed > block_end || b.bit_pos >= block_end_bits7) {
                    break;
                }
                if !self.table_was_filled {
                    ok = false;
                    break;
                }
            }
            let sym = main.decode(&mut b);
            if sym == u32::MAX {
                ok = false;
                break;
            }
            if sym < 256 {
                window[win_pos] = sym as u8;
                win_pos += 1;
                continue;
            }
            let mut len: u32;
            if sym < K_SYMBOL_REP + K_NUM_REPS as u32 {
                if sym >= K_SYMBOL_REP {
                    if sym != K_SYMBOL_REP {
                        std::mem::swap(&mut self.reps[1], &mut rep0);
                        let dist = rep0;
                        if sym >= K_SYMBOL_REP + 2 {
                            let k = (sym - K_SYMBOL_REP) as usize;
                            rep0 = self.reps[k];
                            self.reps[k] = self.reps[2];
                            self.reps[2] = dist;
                        }
                    }
                    len = len_dec.decode(&mut b);
                    if len == u32::MAX {
                        ok = false;
                        break;
                    }
                    if len >= 8 {
                        let nb = (len >> 2) - 1;
                        len = ((4 | (len & 3)) << nb) + b.read_bits9(nb);
                    }
                    len += 2;
                } else if sym != 256 {
                    len = self.last_len;
                    if len == 0 {
                        continue;
                    }
                } else {
                    self.exit_add_filter = true;
                    break;
                }
            } else {
                self.reps[3] = self.reps[2];
                self.reps[2] = self.reps[1];
                self.reps[1] = rep0;
                len = sym - (K_SYMBOL_REP + K_NUM_REPS as u32);
                if len >= 8 {
                    let nb = (len >> 2) - 1;
                    len = ((4 | (len & 3)) << nb) + b.read_bits9(nb);
                }
                len += 2;
                let d = dist_dec.decode(&mut b);
                if d == u32::MAX {
                    ok = false;
                    break;
                }
                rep0 = d as usize;
                if rep0 >= 4 {
                    let num_bits = ((rep0 as u32) - 2) >> 1;
                    rep0 = (2 | (rep0 & 1)) << num_bits;
                    let v = be64(b.buf, b.pos);
                    if num_bits < K_NUM_ALIGN_BITS {
                        rep0 += b.read_bits_big(num_bits, v);
                    } else {
                        len += K_LEN_PLUS_TABLE[num_bits as usize] as u32;
                        if use_align {
                            rep0 += b.read_bits_big(num_bits - K_NUM_ALIGN_BITS, v) << K_NUM_ALIGN_BITS;
                            let a = align_dec.decode(&mut b);
                            if a == u32::MAX {
                                ok = false;
                                break;
                            }
                            rep0 += a as usize;
                        } else {
                            rep0 += b.read_bits_big(num_bits, v);
                        }
                    }
                }
                rep0 += 1;
            }
            self.last_len = len;
            let len = len as usize;
            let dest = win_pos;
            win_pos += len;
            if rep0 <= dict_check {
                if rep0 > dest {
                    if self.lz_size == 0 {
                        self.lz_error = LZ_ERROR_TYPE_DIST;
                        window[dest..win_pos].fill(0);
                        continue;
                    }
                    let back = rep0 - dest;
                    let src = dest + win_size - rep0;
                    if back < len {
                        window.copy_within(src..src + back, dest);
                        let d2 = dest + back;
                        copy_match(window, d2, d2 - rep0, len - back);
                    } else {
                        copy_match(window, dest, src, len);
                    }
                } else {
                    copy_match(window, dest, dest - rep0, len);
                }
                continue;
            }
            self.lz_error = LZ_ERROR_TYPE_DIST;
            window[dest..win_pos].fill(0);
        }
        // LZ_RESTORE
        self.reps[0] = rep0;
        self.win_pos = win_pos;
        bs.pos = b.pos;
        bs.bit_pos = b.bit_pos;
        ok
    }

    /// `DecodeLZ`
    fn decode_lz(&mut self, io: &mut Io, bs: &mut BitDecoder) -> Result<()> {
        let mut win_pos = self.win_pos;
        let mut limit;
        {
            let mut rem = self.win_size - win_pos;
            if rem > K_WRITE_STEP {
                rem = K_WRITE_STEP;
            }
            limit = win_pos + rem;
        }
        loop {
            if win_pos >= limit {
                self.win_pos = if win_pos < self.win_size { win_pos } else { self.win_size };
                self.write_buf(io)?;
                if self.unpack_size_defined && self.written_file_size > self.unpack_size {
                    break;
                }
                let wp = self.win_pos;
                let mut rem = self.win_size - wp;
                if rem == 0 {
                    self.lz_size += wp as u64;
                    win_pos -= wp;
                    if win_pos != 0 {
                        let ws = self.win_size;
                        self.window.copy_within(ws..ws + win_pos, 0);
                    }
                    limit = self.win_size;
                    if limit >= K_WRITE_STEP {
                        limit = K_WRITE_STEP;
                        continue;
                    }
                    rem = self.win_size - win_pos;
                }
                if rem > K_WRITE_STEP {
                    rem = K_WRITE_STEP;
                }
                limit = win_pos + rem;
                continue;
            }
            if bs.pos >= bs.check_block {
                self.win_pos = win_pos;
                if bs.extra_bits_were_read() {
                    break;
                }
                bs.prepare();
                let processed = bs.processed_size_round();
                if processed >= bs.block_end {
                    if processed > bs.block_end {
                        break;
                    }
                    let bits7 = bs.bit_pos;
                    if bits7 >= bs.block_end_bits7 {
                        if bits7 > bs.block_end_bits7 {
                            bs.minor_error = true;
                        }
                        bs.align_to_byte();
                        if self.is_last_block {
                            if bs.extra_bits_were_read() {
                                break;
                            }
                            if bs.minor_error {
                                return Err(data_err());
                            }
                            return match bs.err.take() {
                                Some(e) => Err(io_to_sz(e)),
                                None => Ok(()),
                            };
                        }
                        self.read_tables(io, bs)?;
                        continue;
                    }
                }
                if !self.table_was_filled {
                    break;
                }
            }
            self.limit = limit;
            self.win_pos = win_pos;
            if !self.decode_lz2(bs) {
                return Err(data_err());
            }
            win_pos = self.win_pos;
            if self.exit_add_filter {
                self.add_filter(io, bs)?;
                continue;
            }
        }
        self.win_pos = win_pos;
        if let Some(e) = bs.err.take() {
            return Err(io_to_sz(e));
        }
        Err(data_err())
    }

    fn code_real(&mut self, io: &mut Io, input: &mut dyn Read) -> Result<()> {
        self.unsupported_filter = false;
        self.write_error = false;
        self.is_last_block = false;
        self.init_filters();
        self.filter_end = 0;
        self.written_file_size = 0;
        let lz_size = self.lz_size + self.win_pos as u64;
        self.lz_file_start = lz_size;
        self.lz_written = lz_size;
        let buf = std::mem::take(&mut self.input_buf);
        let mut bs = BitDecoder::new(input, buf);
        let res = self.decode_lz(io, &mut bs);
        self.in_processed = bs.processed_size_round().min(bs.processed_size + bs.lim as u64);
        self.input_buf = std::mem::take(&mut bs.buf);
        drop(bs);
        let mut res2 = Ok(());
        if !self.write_error && !matches!(res, Err(SzError::OutOfMemory)) {
            res2 = self.write_buf(io);
        }
        let res = res.and(res2);
        if res.is_ok() && self.unpack_size_defined && self.written_file_size != self.unpack_size {
            return Err(data_err());
        }
        res
    }
}

impl Decoder for Rar5Decoder {
    fn set_decoder_props(&mut self, data: &[u8]) -> Result<()> {
        if data.len() != 2 {
            return Err(SzError::InvalidArg("Rar5 props".into()));
        }
        let pow = data[0] as u32;
        let b1 = data[1] as u32;
        let frac = b1 >> 3;
        if pow + ((frac + 31) >> 5) > MAX_DICT_LOG - 17 {
            return Err(SzError::Unsupported("RAR5 dictionary size".into()));
        }
        self.dict_size = ((frac + 32) as usize) << (pow + 12);
        self.is_solid = (b1 & 1) != 0;
        self.is_v7 = (b1 & 2) != 0;
        Ok(())
    }

    fn decode(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        self.lz_error = LZ_ERROR_TYPE_NO;
        {
            let lz_size = self.lz_size + self.win_pos as u64;
            if self.window.is_empty()
                || !self.is_solid
                || !self.was_init
                || (lz_size < self.lz_end && lz_size + RECOVER_SOLID_LIMIT < self.lz_end)
            {
                if self.is_solid {
                    self.lz_error = LZ_ERROR_TYPE_HEADER;
                }
                self.lz_size = 0;
                self.win_pos = 0;
                self.reps = [usize::MAX; K_NUM_REPS];
                self.last_len = 0;
                self.table_was_filled = false;
                self.was_init = true;
            } else {
                let ws = self.win_size;
                if self.win_pos >= ws {
                    self.win_pos -= ws;
                    self.lz_size += ws as u64;
                    let wp = self.win_pos;
                    self.window.copy_within(ws..ws + wp, 0);
                }
                if lz_size < self.lz_end {
                    let mut rem = self.lz_end - lz_size;
                    if rem >= ws as u64 {
                        self.window[..ws].fill(0);
                        self.lz_size = ws as u64;
                        self.win_pos = 0;
                    } else {
                        let cur = ws - self.win_pos;
                        if cur as u64 <= rem {
                            rem -= cur as u64;
                            let wp = self.win_pos;
                            self.window[wp..wp + cur].fill(0);
                            self.lz_size = ws as u64;
                            self.win_pos = 0;
                        }
                        let wp = self.win_pos;
                        self.window[wp..wp + rem as usize].fill(0);
                        self.win_pos += rem as usize;
                    }
                }
            }
        }
        if self.lz_size >= DICT_SIZE_MAX {
            self.lz_size = DICT_SIZE_MAX;
        }
        self.lz_end = self.lz_size + self.win_pos as u64;
        let mut new_size = self.dict_size;
        if new_size < K_WIN_SIZE_MIN {
            new_size = K_WIN_SIZE_MIN;
        }
        self.unpack_size = 0;
        self.unpack_size_defined = out_size.is_some();
        if let Some(s) = out_size {
            self.unpack_size = s;
        }
        if (self.unpack_size as i64) >= 0 {
            self.lz_end += self.unpack_size;
        } else {
            self.lz_end = 0;
        }
        if self.is_solid && !self.window.is_empty() {
            if new_size > self.dict_size_for_check {
                return Err(data_err());
            }
        } else {
            self.dict_size_for_check = new_size;
            {
                let new_size_small = new_size;
                const K_WIN_ALIGN_SIZE: usize = 1 << 18;
                new_size += (1 << 7) + K_WIN_ALIGN_SIZE;
                new_size &= !(K_WIN_ALIGN_SIZE - 1);
                if new_size < new_size_small {
                    return Err(SzError::OutOfMemory);
                }
            }
            let alloc_size = new_size + K_MAX_MATCH_LEN + 64;
            if self.window.is_empty() || alloc_size > self.win_size_allocated {
                self.window = Vec::new();
                self.win_size_allocated = 0;
                let mut w = Vec::new();
                if w.try_reserve_exact(alloc_size).is_err() {
                    return Err(SzError::OutOfMemory);
                }
                w.resize(alloc_size, 0);
                self.window = w;
                self.win_size_allocated = alloc_size;
            }
            self.win_size = new_size;
        }
        self.progress_pack = 0;
        self.progress_unpack = 0;
        let mut io = Io { out: output, progress };
        let mut input: &mut dyn Read = input;
        self.code_real(&mut io, &mut input)?;
        if self.lz_error != LZ_ERROR_TYPE_NO {
            return Err(data_err());
        }
        if self.unsupported_filter {
            return Err(SzError::Unsupported("RAR5 filter".into()));
        }
        Ok(())
    }

    fn in_processed(&self) -> Option<u64> {
        Some(self.in_processed)
    }
}
