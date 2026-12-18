//! Port of 7z2606-src/CPP/7zip/Compress/LzxDecoder.{h,cpp} and Lzx.h.
//!
//! Block-oriented LZX decoder used by the CAB (folders of 32 KiB chunks, history kept across
//! chunks), CHM (reset intervals) and WIM (one independent chunk per call, "WIM mode") handlers.
//!
//! The decoder copies each input chunk into an internal buffer padded with `0xFF` bytes (the
//! original requires the caller to provide a 32-byte over-read zone), so callers can pass plain
//! slices.

use crate::huffman::{BuildMode, Decoder7b, HuffmanDecoder};
use sz_core::{Result, SzError};

// ---- Lzx.h ----
pub const BLOCK_TYPE_NUM_BITS: u32 = 3;
pub const BLOCK_TYPE_VERBATIM: u32 = 1;
pub const BLOCK_TYPE_ALIGNED: u32 = 2;
pub const BLOCK_TYPE_UNCOMPRESSED: u32 = 3;
pub const NUM_HUFFMAN_BITS: u32 = 16;
pub const NUM_REPS: usize = 3;
pub const NUM_LEN_SLOTS: u32 = 8;
pub const MATCH_MIN_LEN: u32 = 2;
pub const NUM_LEN_SYMBOLS: usize = 249;
pub const MATCH_MAX_LEN: u32 = MATCH_MIN_LEN + (NUM_LEN_SLOTS - 1) + NUM_LEN_SYMBOLS as u32 - 1;
pub const NUM_ALIGN_LEVEL_BITS: u32 = 3;
pub const NUM_ALIGN_BITS: u32 = 3;
pub const ALIGN_TABLE_SIZE: usize = 1 << NUM_ALIGN_BITS;
pub const NUM_POS_SLOTS: usize = 50;
pub const NUM_POS_LEN_SLOTS: usize = NUM_POS_SLOTS * NUM_LEN_SLOTS as usize;
pub const MAIN_TABLE_SIZE: usize = 256 + NUM_POS_LEN_SLOTS;
pub const LEVEL_TABLE_SIZE: usize = 20;
pub const NUM_LEVEL_BITS: u32 = 4;
pub const LEVEL_SYM_ZERO1: u32 = 17;
pub const LEVEL_SYM_ZERO2: u32 = 18;
pub const LEVEL_SYM_SAME: u32 = 19;
pub const LEVEL_SYM_ZERO1_START: u32 = 4;
pub const LEVEL_SYM_ZERO1_NUM_BITS: u32 = 4;
pub const LEVEL_SYM_ZERO2_START: u32 = LEVEL_SYM_ZERO1_START + (1 << LEVEL_SYM_ZERO1_NUM_BITS);
pub const LEVEL_SYM_ZERO2_NUM_BITS: u32 = 5;
pub const LEVEL_SYM_SAME_NUM_BITS: u32 = 1;
pub const LEVEL_SYM_SAME_START: u32 = 4;
pub const NUM_DICT_BITS_MIN: u32 = 15;
pub const NUM_DICT_BITS_MAX: u32 = 21;
pub const DICT_SIZE_MAX: u32 = 1 << NUM_DICT_BITS_MAX;
pub const NUM_LINEAR_POS_SLOT_BITS: u32 = 17;
pub const NUM_POWER_POS_SLOTS: u32 = (NUM_LINEAR_POS_SLOT_BITS + 2) * 2;

// ---- LzxDecoder.h ----
pub const ADDITIONAL_OUTPUT_BUF_SIZE: usize = 32 * 2;
const NUM_TABLE_BITS_MAIN: u32 = 11;
const NUM_TABLE_BITS_LEN: u32 = 8;
const NUM_TABLE_BITS_LEVEL: u32 = 7;

/// k_Lz_OverwriteSize + 1: window slack for CopyLzMatch over-writes.
const LZ_OUT_BUF_SIZE_ADD: usize = 4;
/// Input over-read zone (CAB / CHM / WIM all provide 32 bytes of 0xFF).
const IN_PAD: usize = 64;

/// NUM_DELTA_BYTES == 2 variant of the original.
const NUM_DELTA_BYTES: isize = 2;
const NUM_DELTA_BIT_OFFSET_BITS: isize = NUM_DELTA_BYTES * 8;
/// kPosSlotDelta = 256 / kNumLenSlots - kPosSlotOffset (kPosSlotOffset == 0).
const POS_SLOT_DELTA: u32 = 256 / NUM_LEN_SLOTS;

const FILTER_PROCESSED_SIZE_DELTA: u32 = 4;

type MainDecoder = HuffmanDecoder<16, NUM_TABLE_BITS_MAIN>;
type LenDecoder = HuffmanDecoder<16, NUM_TABLE_BITS_LEN>;
type LevelDecoder = HuffmanDecoder<16, NUM_TABLE_BITS_LEVEL>;

#[inline(always)]
fn get_ui32(b: &[u8], i: usize) -> u32 {
    debug_assert!(i + 4 <= b.len());
    // SAFETY: callers keep reads inside the padded input buffer (see BitStream invariants);
    // checked by the debug_assert above.
    unsafe { (b.as_ptr().add(i) as *const u32).read_unaligned().to_le() }
}

/// CBitByteDecoder: LZX bit stream (16-bit little-endian words, MSB first) that can switch to
/// byte mode for uncompressed blocks. Positions are indices into the padded input buffer.
struct BitStream {
    /// Bit mode: `end` is `_buf` (data_end + NUM_DELTA_BYTES); byte mode: current byte index.
    buf: usize,
    /// Bit mode: negative offset from `buf` (C++ `_bitOffset`).
    bit_offset: isize,
    /// Byte mode remaining bytes; bit mode: the odd byte left after the even part (`_size`).
    size: usize,
}

impl BitStream {
    #[inline(always)]
    fn word_index(&self) -> usize {
        (self.buf as isize + (self.bit_offset >> 4) * 2) as usize
    }

    #[inline(always)]
    fn get_val(&self, data: &[u8]) -> u32 {
        let v = get_ui32(data, self.word_index());
        v.rotate_left(((self.bit_offset & 15) + 16) as u32)
    }

    #[inline(always)]
    fn is_over_read(&self) -> bool {
        self.bit_offset > -NUM_DELTA_BIT_OFFSET_BITS
    }

    fn was_bit_stream_finished_ok(&self, data: &[u8]) -> bool {
        if self.bit_offset == -NUM_DELTA_BIT_OFFSET_BITS {
            return true;
        }
        if (self.bit_offset + NUM_DELTA_BIT_OFFSET_BITS + 15) & !15 != 0 {
            return false;
        }
        let p = self.buf as isize - NUM_DELTA_BYTES - 2;
        if p < 0 {
            return false;
        }
        let p = p as usize;
        let w = u16::from_le_bytes([data[p], data[p + 1]]);
        (w << (self.bit_offset & 15) as u32) == 0
    }

    #[inline(always)]
    fn read_bits_nonzero(&mut self, data: &[u8], num_bits: u32) -> u32 {
        let val = self.get_val(data) >> (32 - num_bits);
        self.bit_offset += num_bits as isize;
        val
    }

    fn init_byte_mode(&mut self, start: usize, size: usize) {
        self.buf = start;
        self.size = size;
    }

    fn init_bit_mode(&mut self, start: usize, size: usize) {
        self.size = size & 1;
        let size = size & !1;
        self.buf = start + size + NUM_DELTA_BYTES as usize;
        self.bit_offset = -((size * 8) as isize) - NUM_DELTA_BIT_OFFSET_BITS;
    }

    fn switch_to_bit_mode(&mut self) {
        self.init_bit_mode(self.buf, self.size);
    }

    fn switch_to_byte_mode(&mut self, data: &[u8]) -> bool {
        if (self.get_val(data) >> (16 + (self.bit_offset & 15) as u32)) != 0 {
            return false;
        }
        self.bit_offset += 16;
        self.bit_offset &= !15;
        if self.bit_offset > -NUM_DELTA_BIT_OFFSET_BITS {
            return false;
        }
        let delta = self.bit_offset >> 3;
        self.size = (self.size as isize - delta - NUM_DELTA_BYTES) as usize;
        self.buf = (self.buf as isize + delta) as usize;
        true
    }

    fn rem(&self) -> usize {
        self.size
    }

    fn read_u32(&mut self, data: &[u8]) -> u32 {
        let v = get_ui32(data, self.buf);
        self.buf += 4;
        self.size -= 4;
        v
    }

    fn direct_read_byte(&mut self, data: &[u8]) -> u8 {
        self.size -= 1;
        let b = data[self.buf];
        self.buf += 1;
        b
    }
}

/// CDecoder (NCompress::NLzx).
pub struct LzxDecoder {
    pos: u32,
    win_size: u32,
    win: Vec<u8>,

    over_dict: bool,
    is_uncompressed_block: bool,
    skip_byte: bool,
    keep_history: bool,
    keep_history_for_next: bool,
    wim_mode: bool,
    num_dict_bits: u32,
    num_align_bits_dist: u32,

    num_pos_len_slots: u32,
    unpack_block_size: u32,
    write_pos: u32,

    x86_translation_size: u32,
    x86_processed_size: u32,
    x86_buf: Vec<u8>,
    unpacked_in_x86_buf: bool,

    extra: [u8; NUM_POS_SLOTS],
    reps: [u32; NUM_POS_SLOTS],

    main_decoder: MainDecoder,
    len_decoder: LenDecoder,
    align_decoder: Decoder7b,
    main_levels: [u8; MAIN_TABLE_SIZE],
    len_levels: [u8; NUM_LEN_SYMBOLS],

    /// Padded copy of the current input chunk.
    in_buf: Vec<u8>,
}

impl Default for LzxDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl LzxDecoder {
    pub fn new() -> Self {
        let mut extra = [0u8; NUM_POS_SLOTS];
        let mut reps = [0u32; NUM_POS_SLOTS];
        extra[0] = 0;
        extra[1] = 0;
        let mut a: u32 = 2 - (NUM_REPS as u32 - 1);
        let mut delta: u32 = 1;
        for i in 0..NUM_LINEAR_POS_SLOT_BITS as usize {
            extra[i * 2 + 2] = i as u8;
            extra[i * 2 + 3] = i as u8;
            reps[i * 2 + 2] = a;
            a = a.wrapping_add(delta);
            reps[i * 2 + 3] = a;
            a = a.wrapping_add(delta);
            delta += delta;
        }
        for i in (NUM_LINEAR_POS_SLOT_BITS as usize * 2 + 2)..NUM_POS_SLOTS {
            extra[i] = NUM_LINEAR_POS_SLOT_BITS as u8;
            reps[i] = a;
            a = a.wrapping_add(1 << NUM_LINEAR_POS_SLOT_BITS);
        }
        LzxDecoder {
            pos: 0,
            win_size: 0,
            win: Vec::new(),
            over_dict: false,
            is_uncompressed_block: false,
            skip_byte: false,
            keep_history: false,
            keep_history_for_next: true,
            wim_mode: false,
            num_dict_bits: 15,
            num_align_bits_dist: u32::MAX,
            num_pos_len_slots: 0,
            unpack_block_size: 0,
            write_pos: 0,
            x86_translation_size: 0,
            x86_processed_size: 0,
            x86_buf: Vec::new(),
            unpacked_in_x86_buf: false,
            extra,
            reps,
            main_decoder: MainDecoder::new(MAIN_TABLE_SIZE),
            len_decoder: LenDecoder::new(NUM_LEN_SYMBOLS),
            align_decoder: Decoder7b::default(),
            main_levels: [0; MAIN_TABLE_SIZE],
            len_levels: [0; NUM_LEN_SYMBOLS],
            in_buf: Vec::new(),
        }
    }

    /// Set_WimMode.
    pub fn set_wim_mode(&mut self, wim_mode: bool) {
        self.wim_mode = wim_mode;
    }
    /// Set_KeepHistory.
    pub fn set_keep_history(&mut self, keep_history: bool) {
        self.keep_history = keep_history;
    }
    /// Set_KeepHistoryForNext.
    pub fn set_keep_history_for_next(&mut self, v: bool) {
        self.keep_history_for_next = v;
    }
    /// WasBlockFinished.
    pub fn was_block_finished(&self) -> bool {
        self.unpack_block_size == 0
    }
    /// GetUnpackSize.
    pub fn unpack_size(&self) -> u32 {
        self.pos - self.write_pos
    }
    /// GetUnpackData: the data produced by the last `code` call.
    pub fn unpack_data(&self) -> &[u8] {
        let n = self.unpack_size() as usize;
        if self.unpacked_in_x86_buf {
            &self.x86_buf[..n]
        } else {
            &self.win[self.write_pos as usize..self.write_pos as usize + n]
        }
    }

    /// SetParams2.
    fn set_params2(&mut self, num_dict_bits: u32) -> Result<()> {
        if !(NUM_DICT_BITS_MIN..=NUM_DICT_BITS_MAX).contains(&num_dict_bits) {
            return Err(SzError::InvalidArg(format!("LZX dictionary bits {num_dict_bits}")));
        }
        self.num_dict_bits = num_dict_bits;
        let num_pos_slots2 = if num_dict_bits < 20 { num_dict_bits } else { 17 + (1 << (num_dict_bits - 18)) };
        self.num_pos_len_slots = num_pos_slots2 * (NUM_LEN_SLOTS * 2);
        Ok(())
    }

    /// Set_DictBits_and_Alloc.
    pub fn set_dict_bits_and_alloc(&mut self, num_dict_bits: u32) -> Result<()> {
        self.set_params2(num_dict_bits)?;
        let new_win_size = 1u32 << num_dict_bits;
        if self.win.is_empty() || new_win_size != self.win_size {
            self.win_size = 0;
            self.pos = 0;
            self.over_dict = false;
            let alloc_size = new_win_size as usize + LZ_OUT_BUF_SIZE_ADD;
            self.win = vec![0u8; alloc_size];
        }
        self.win_size = new_win_size;
        Ok(())
    }

    /// Flush: x86 call translation of the produced chunk.
    fn flush(&mut self) -> Result<()> {
        self.unpacked_in_x86_buf = false;
        if self.x86_translation_size != 0 {
            let cur_size = (self.pos - self.write_pos) as usize;
            let start = self.write_pos as usize;
            if self.keep_history_for_next {
                const CHUNK_SIZE: usize = 1 << 15;
                if cur_size > CHUNK_SIZE {
                    return Err(SzError::Unsupported("LZX x86 chunk larger than 32 KiB".into()));
                }
                if self.x86_buf.is_empty() {
                    self.x86_buf = vec![0u8; CHUNK_SIZE];
                }
                self.x86_buf[..cur_size].copy_from_slice(&self.win[start..start + cur_size]);
                self.unpacked_in_x86_buf = true;
                x86_filter4(
                    &mut self.x86_buf[..cur_size],
                    self.x86_processed_size.wrapping_sub(FILTER_PROCESSED_SIZE_DELTA),
                    self.x86_translation_size,
                );
            } else {
                x86_filter4(
                    &mut self.win[start..start + cur_size],
                    self.x86_processed_size.wrapping_sub(FILTER_PROCESSED_SIZE_DELTA),
                    self.x86_translation_size,
                );
            }
            self.x86_processed_size = self.x86_processed_size.wrapping_add(cur_size as u32);
            if self.x86_processed_size >= (1 << 30) {
                self.x86_translation_size = 0;
            }
        }
        Ok(())
    }

    /// Code_WithExceedReadWrite: decodes `out_size` bytes from one input chunk.
    pub fn code(&mut self, input: &[u8], out_size: u32) -> Result<()> {
        if !self.keep_history {
            self.pos = 0;
            self.over_dict = false;
        } else if self.pos == self.win_size {
            self.pos = 0;
            self.over_dict = true;
        }
        self.write_pos = self.pos;
        self.unpacked_in_x86_buf = false;
        if out_size > self.win_size - self.pos {
            return Err(SzError::Data("LZX: output exceeds window".into()));
        }
        if input.is_empty() {
            return Err(SzError::Data("LZX: empty input".into()));
        }
        let mut in_buf = std::mem::take(&mut self.in_buf);
        in_buf.clear();
        in_buf.reserve(input.len() + IN_PAD);
        in_buf.extend_from_slice(input);
        in_buf.resize(input.len() + IN_PAD, 0xFF);
        let res = self.code_spec(&in_buf, input.len(), out_size);
        self.in_buf = in_buf;
        let res2 = self.flush();
        match res {
            Ok(()) => res2,
            Err(e) => Err(e),
        }
    }

    fn data_err() -> SzError {
        SzError::Data(String::new())
    }

    /// CodeSpec.
    fn code_spec(&mut self, data: &[u8], in_size: usize, mut out_size: u32) -> Result<()> {
        let mut bs = BitStream { buf: 0, bit_offset: 0, size: 0 };
        if self.keep_history && self.is_uncompressed_block {
            bs.init_byte_mode(0, in_size);
        } else {
            bs.init_bit_mode(0, in_size);
        }

        if !self.keep_history {
            self.is_uncompressed_block = false;
            self.skip_byte = false;
            self.unpack_block_size = 0;
            self.main_levels.fill(0);
            self.len_levels.fill(0);
            self.x86_translation_size = 12_000_000;
            if !self.wim_mode {
                self.x86_translation_size = 0;
                if bs.read_bits_nonzero(data, 1) != 0 {
                    let mut v = bs.read_bits_nonzero(data, 16) << 16;
                    v |= bs.read_bits_nonzero(data, 16);
                    self.x86_translation_size = v;
                }
            }
            self.x86_processed_size = 0;
            self.reps[0] = 1;
            self.reps[1] = 1;
            self.reps[2] = 1;
        }

        while out_size != 0 {
            if self.unpack_block_size == 0 {
                if self.skip_byte {
                    if bs.rem() < 1 {
                        return Err(Self::data_err());
                    }
                    if bs.direct_read_byte(data) != 0 {
                        return Err(Self::data_err());
                    }
                }
                if self.is_uncompressed_block {
                    bs.switch_to_bit_mode();
                }
                if !self.read_tables(&mut bs, data) {
                    return Err(Self::data_err());
                }
                continue;
            }
            let next = self.unpack_block_size.min(out_size);
            if self.is_uncompressed_block {
                if bs.rem() < next as usize {
                    return Err(Self::data_err());
                }
                let p = self.pos as usize;
                self.win[p..p + next as usize].copy_from_slice(&data[bs.buf..bs.buf + next as usize]);
                bs.buf += next as usize;
                bs.size -= next as usize;
                self.pos += next;
                self.unpack_block_size -= next;
            } else {
                self.unpack_block_size -= next;
                match self.code_lz(next as usize, bs.bit_offset, bs.buf, data) {
                    Some(bo) => bs.bit_offset = bo,
                    None => return Err(Self::data_err()),
                }
                if bs.is_over_read() {
                    return Err(Self::data_err());
                }
                self.pos += next;
            }
            out_size -= next;
        }

        if self.is_uncompressed_block
            && self.unpack_block_size == 0
            && self.skip_byte
            && bs.rem() == 1
        {
            self.skip_byte = false;
            if bs.direct_read_byte(data) != 0 {
                return Err(Self::data_err());
            }
        }
        if bs.rem() != 0 {
            return Err(Self::data_err());
        }
        if !self.is_uncompressed_block && !bs.was_bit_stream_finished_ok(data) {
            return Err(Self::data_err());
        }
        Ok(())
    }

    /// ReadTables.
    fn read_tables(&mut self, bs: &mut BitStream, data: &[u8]) -> bool {
        {
            let block_type = bs.read_bits_nonzero(data, BLOCK_TYPE_NUM_BITS);
            if block_type.wrapping_sub(1) > BLOCK_TYPE_UNCOMPRESSED - 1 {
                return false;
            }
            self.unpack_block_size = 1 << 15;
            if !self.wim_mode || bs.read_bits_nonzero(data, 1) == 0 {
                self.unpack_block_size = bs.read_bits_nonzero(data, 16);
                // wimlib supports chunks larger than 32KB (unsupported my MS wim).
                if !self.wim_mode || self.num_dict_bits >= 16 {
                    self.unpack_block_size <<= 8;
                    self.unpack_block_size |= bs.read_bits_nonzero(data, 8);
                }
            }

            self.is_uncompressed_block = block_type == BLOCK_TYPE_UNCOMPRESSED;
            self.skip_byte = false;

            if self.is_uncompressed_block {
                self.skip_byte = (self.unpack_block_size & 1) != 0;
                if !bs.switch_to_byte_mode(data) {
                    return false;
                }
                if bs.rem() < NUM_REPS * 4 {
                    return false;
                }
                for i in 0..NUM_REPS {
                    let rep = bs.read_u32(data);
                    if rep == 0 || rep > self.win_size - NUM_REPS as u32 {
                        return false;
                    }
                    self.reps[i] = rep;
                }
                return true;
            }

            self.num_align_bits_dist = u32::MAX;
            if block_type == BLOCK_TYPE_ALIGNED {
                let mut levels = [0u8; ALIGN_TABLE_SIZE];
                let mut not3 = 0u32;
                for l in levels.iter_mut() {
                    let val = bs.read_bits_nonzero(data, NUM_ALIGN_LEVEL_BITS);
                    *l = val as u8;
                    not3 |= val ^ 3;
                }
                if not3 != 0 {
                    self.num_align_bits_dist = (1 << (NUM_ALIGN_BITS + 1)) - (NUM_REPS as u32 - 1);
                    if !self.align_decoder.build(&levels, true) {
                        return false;
                    }
                }
            }
            let sub = if self.num_align_bits_dist == u32::MAX { 0 } else { 3 };
            for i in 3..NUM_LINEAR_POS_SLOT_BITS as usize {
                self.extra[i * 2 + 2] = (i - sub) as u8;
                self.extra[i * 2 + 3] = (i - sub) as u8;
            }
            for i in (NUM_LINEAR_POS_SLOT_BITS as usize * 2 + 2)..NUM_POS_SLOTS {
                self.extra[i] = (NUM_LINEAR_POS_SLOT_BITS as usize - sub) as u8;
            }
        }

        let npls = self.num_pos_len_slots as usize;
        if !read_table_checked(bs, data, &mut self.main_levels[..256]) {
            return false;
        }
        if !read_table_checked(bs, data, &mut self.main_levels[256..256 + npls]) {
            return false;
        }
        self.main_levels[256 + npls..].fill(0);
        if !self.main_decoder.build(&self.main_levels, BuildMode::Full) {
            return false;
        }
        if !read_table_checked(bs, data, &mut self.len_levels) {
            return false;
        }
        self.len_decoder.build(&self.len_levels, BuildMode::FullOrEmpty)
    }

    /// CodeLz: decodes `next` bytes of an LZ (verbatim / aligned) block into the window.
    /// Returns the new bit offset, or `None` on a decode error.
    fn code_lz(&mut self, next: usize, bit_offset: isize, buf_end: usize, data: &[u8]) -> Option<isize> {
        let win_size = self.win_size;
        let win = self.win.as_mut_ptr();
        let win_len = self.win.len();
        let mut pos = self.pos as usize;
        let pos_end = pos + next;
        debug_assert!(pos_end <= win_size as usize && win_size as usize + LZ_OUT_BUF_SIZE_ADD <= win_len);
        let over_dict = self.over_dict;
        let num_align_bits_dist = self.num_align_bits_dist;
        let main = &self.main_decoder;
        let lend = &self.len_decoder;
        let align = &self.align_decoder;
        let extra = &self.extra;
        let reps = &mut self.reps;
        let mut bo = bit_offset;

        macro_rules! normalize {
            () => {
                get_ui32(data, (buf_end as isize + (bo >> 4) * 2) as usize).rotate_left(((bo & 15) + 16) as u32)
            };
        }

        let mut value = normalize!();
        loop {
            let (sym, nb) = main.decode(value);
            bo += nb as isize;
            if bo >= 0 {
                return None;
            }
            value = normalize!();
            if sym < 256 {
                // SAFETY: pos < pos_end <= win_size < win.len().
                unsafe { *win.add(pos) = sym as u8 };
                pos += 1;
            } else {
                let pos_slot = sym / NUM_LEN_SLOTS;
                let mut len = sym % NUM_LEN_SLOTS + MATCH_MIN_LEN;
                if len == NUM_LEN_SLOTS - 1 + MATCH_MIN_LEN {
                    let (l, nb) = lend.decode(value);
                    if nb > NUM_HUFFMAN_BITS {
                        return None;
                    }
                    bo += nb as isize;
                    value = normalize!();
                    len = l + NUM_LEN_SLOTS - 1 + MATCH_MIN_LEN;
                }
                let slot = (pos_slot - POS_SLOT_DELTA) as usize;
                let mut dist = reps[slot];
                if slot < NUM_REPS {
                    reps[slot] = reps[0];
                } else {
                    let num_direct_bits = extra[slot] as u32;
                    reps[2] = reps[1];
                    reps[1] = reps[0];
                    // MACRO_ReadBitsBig_pre (numBits == 0 is supported)
                    bo += num_direct_bits as isize;
                    let v = (value >> 1) >> (31 ^ num_direct_bits);
                    if dist >= num_align_bits_dist {
                        dist = dist.wrapping_add(v << 3);
                        value = normalize!();
                        let (a, nb) = align.decode(value);
                        bo += nb as isize;
                        dist = dist.wrapping_add(a);
                    } else {
                        dist = dist.wrapping_add(v);
                    }
                    value = normalize!();
                }
                reps[0] = dist;

                let len = len as usize;
                if len > pos_end - pos {
                    return None;
                }
                let dest = pos;
                let mut src_pos = pos as isize - dist as isize;
                pos += len;
                let mut len = len;
                let mut dest = dest;
                if src_pos < 0 {
                    if !over_dict {
                        return None;
                    }
                    src_pos &= (win_size - 1) as isize;
                    let mut rem = win_size as usize - src_pos as usize;
                    if len > rem {
                        len -= rem;
                        let mut s = src_pos as usize;
                        // SAFETY: s < win_size and dest + rem <= pos_end <= win_size.
                        unsafe {
                            while rem != 0 {
                                *win.add(dest) = *win.add(s);
                                dest += 1;
                                s += 1;
                                rem -= 1;
                            }
                        }
                        src_pos = 0;
                    }
                }
                // SAFETY: dest + len <= pos_end <= win_size, src < dest within window; at most 3
                // bytes past dest + len are written (window has LZ_OUT_BUF_SIZE_ADD slack).
                unsafe { copy_lz_match(win.add(dest), win.add(src_pos as usize), len, dist as usize) };
            }
            if pos == pos_end {
                break;
            }
        }
        Some(bo)
    }
}

/// ReadTable + the IsOverRead check of READ_TABLE.
fn read_table_checked(bs: &mut BitStream, data: &[u8], levels: &mut [u8]) -> bool {
    match read_table(bs.bit_offset, bs.buf, data, levels) {
        Some(bo) => {
            bs.bit_offset = bo;
            !bs.is_over_read()
        }
        None => false,
    }
}

/// ReadTable: pre-tree + run-length coded code lengths (delta to previous levels).
fn read_table(mut bo: isize, buf_end: usize, data: &[u8], levels: &mut [u8]) -> Option<isize> {
    if levels.is_empty() {
        return Some(bo);
    }
    if bo > -NUM_DELTA_BIT_OFFSET_BITS - (LEVEL_TABLE_SIZE as isize * NUM_LEVEL_BITS as isize) {
        return None;
    }
    macro_rules! normalize {
        () => {
            get_ui32(data, (buf_end as isize + (bo >> 4) * 2) as usize).rotate_left(((bo & 15) + 16) as u32)
        };
    }
    let mut value = normalize!();
    let mut level_decoder = LevelDecoder::new(LEVEL_TABLE_SIZE);
    {
        let mut levels2 = [0u8; LEVEL_TABLE_SIZE];
        for i in (0..LEVEL_TABLE_SIZE / 4 * 4).step_by(4) {
            let val = value >> (32 - NUM_LEVEL_BITS * 4);
            bo += (NUM_LEVEL_BITS * 4) as isize;
            value = normalize!();
            levels2[i] = (val >> (3 * NUM_LEVEL_BITS)) as u8;
            levels2[i + 1] = ((val >> (2 * NUM_LEVEL_BITS)) & 0xF) as u8;
            levels2[i + 2] = ((val as u8) >> NUM_LEVEL_BITS) as u8;
            levels2[i + 3] = (val & 0xF) as u8;
        }
        if !level_decoder.build(&levels2, BuildMode::Full) {
            return None;
        }
    }
    let n = levels.len();
    let mut i = 0usize;
    loop {
        let (sym, nb) = level_decoder.decode(value);
        bo += nb as isize;
        if bo >= 0 {
            return None;
        }
        value = normalize!();
        if sym <= NUM_HUFFMAN_BITS {
            let mut delta = levels[i] as i32 - sym as i32;
            if delta < 0 {
                delta += NUM_HUFFMAN_BITS as i32 + 1;
            }
            levels[i] = delta as u8;
            i += 1;
            if i == n {
                break;
            }
            continue;
        }
        let num: u32;
        let symbol: u8;
        if sym < LEVEL_SYM_SAME {
            let nbits = LEVEL_SYM_ZERO1_NUM_BITS + (sym - LEVEL_SYM_ZERO1);
            let v = value >> (32 - nbits);
            bo += nbits as isize;
            value = normalize!();
            num = v + (sym << LEVEL_SYM_ZERO1_NUM_BITS) - (LEVEL_SYM_ZERO1 << LEVEL_SYM_ZERO1_NUM_BITS)
                + LEVEL_SYM_ZERO1_START;
            symbol = 0;
        } else {
            let v = value >> (32 - LEVEL_SYM_SAME_NUM_BITS);
            bo += LEVEL_SYM_SAME_NUM_BITS as isize;
            value = normalize!();
            num = v + LEVEL_SYM_SAME_START;
            let (sym2, nb2) = level_decoder.decode(value);
            bo += nb2 as isize;
            value = normalize!();
            if sym2 > NUM_HUFFMAN_BITS {
                return None;
            }
            let mut s = levels[i] as i32 - sym2 as i32;
            if s < 0 {
                s += NUM_HUFFMAN_BITS as i32 + 1;
            }
            symbol = s as u8;
        }
        let num = num as usize;
        if num > n - i {
            return None;
        }
        levels[i..i + num].fill(symbol);
        i += num;
        if i == n {
            break;
        }
    }
    Some(bo)
}

/// CopyLzMatch: `len != 0`, `0 < delta <= winSize - 3`; may write up to 3 bytes after `len`.
///
/// # Safety
/// `dest` must be valid for writes of `len + 3` bytes, `src == dest - delta` (or the wrapped
/// equivalent at the window start) valid for reads of `len + 3` bytes.
#[inline(always)]
unsafe fn copy_lz_match(mut dest: *mut u8, mut src: *const u8, mut len: usize, delta: usize) {
    unsafe {
        if delta >= 4 {
            (dest as *mut u32).write_unaligned((src as *const u32).read_unaligned());
            len -= 1;
            src = src.add(1);
            dest = dest.add(1);
            {
                let m = len & 3;
                src = src.add(m);
                dest = dest.add(m);
            }
            len &= !3;
            if len != 0 {
                (dest as *mut u32).write_unaligned((src as *const u32).read_unaligned());
                {
                    let m = len & 7;
                    dest = dest.add(m);
                    src = src.add(m);
                }
                len &= !7;
                while len != 0 {
                    (dest as *mut u32).write_unaligned((src as *const u32).read_unaligned());
                    (dest.add(4) as *mut u32).write_unaligned((src.add(4) as *const u32).read_unaligned());
                    src = src.add(8);
                    dest = dest.add(8);
                    len -= 8;
                }
            }
        } else {
            let b0 = *src;
            *dest = b0;
            if len >= 2 {
                if delta < 2 {
                    dest = dest.add(len & 1);
                    *dest = b0;
                    *dest.add(1) = b0;
                    dest = dest.add(len & 2);
                    len &= !3;
                    if len != 0 {
                        let a = (b0 as u64).wrapping_mul(0x0101_0101_0101_0101);
                        (dest as *mut u32).write_unaligned(a as u32);
                        dest = dest.add(len & 7);
                        len &= !7;
                        while len != 0 {
                            (dest as *mut u64).write_unaligned(a);
                            dest = dest.add(8);
                            len -= 8;
                        }
                    }
                } else if delta == 2 {
                    let m = len & 1;
                    len &= !1;
                    src = src.add(m);
                    dest = dest.add(m);
                    let a0 = *src;
                    let a1 = *src.add(1);
                    while len != 0 {
                        *dest = a0;
                        *dest.add(1) = a1;
                        dest = dest.add(2);
                        len -= 2;
                    }
                } else {
                    // delta == 3
                    let b1 = *src.add(1);
                    *dest.add(1) = b1;
                    len -= 2;
                    if len != 0 {
                        let b2 = *src.add(2);
                        dest = dest.add(2);
                        loop {
                            *dest = b2;
                            len -= 1;
                            if len == 0 {
                                break;
                            }
                            *dest.add(1) = b0;
                            len -= 1;
                            if len == 0 {
                                break;
                            }
                            *dest.add(2) = b1;
                            dest = dest.add(3);
                            len -= 1;
                            if len == 0 {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Finds the next 0xE8 byte at or after `i` (the sentinel guarantees one exists before `lim`+1).
#[inline(always)]
fn find_e8(data: &[u8], mut i: usize) -> usize {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    const PAT: u64 = 0xE8E8_E8E8_E8E8_E8E8;
    while i + 8 <= data.len() {
        let w = u64::from_le_bytes(data[i..i + 8].try_into().unwrap()) ^ PAT;
        let t = w.wrapping_sub(LO) & !w & HI;
        if t != 0 {
            return i + (t.trailing_zeros() / 8) as usize;
        }
        i += 8;
    }
    while i < data.len() {
        if data[i] == 0xE8 {
            return i;
        }
        i += 1;
    }
    data.len()
}

/// x86_Filter4: E8 call translation. `processed_size4 == x86_processed_size - 4`.
fn x86_filter4(data: &mut [u8], processed_size4: u32, translation_size: u32) {
    const RESIDUE: usize = 10;
    let size = data.len();
    if size <= RESIDUE {
        return;
    }
    let lim = size - RESIDUE + 4; // index of the sentinel byte; p (= e8 index + 5) must be <= lim
    let save = data[lim];
    data[lim] = 0xE8;
    // pos == -1 - real_pos, real_pos = processed + index of 0xE8
    let base = processed_size4.wrapping_add(FILTER_PROCESSED_SIZE_DELTA);
    let mut i = 0usize;
    loop {
        let e = find_e8(&data[..=lim], i);
        let p = e + 5;
        if p > lim {
            break;
        }
        let real_pos = base.wrapping_add(e as u32);
        let pos = 0u32.wrapping_sub(1).wrapping_sub(real_pos);
        let mut v = u32::from_le_bytes(data[e + 1..e + 5].try_into().unwrap());
        if v < translation_size {
            v = v.wrapping_add(pos).wrapping_add(1);
            data[e + 1..e + 5].copy_from_slice(&v.to_le_bytes());
        } else if v > pos {
            v = v.wrapping_add(translation_size);
            data[e + 1..e + 5].copy_from_slice(&v.to_le_bytes());
        }
        i = p;
    }
    data[lim] = save;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reps_table() {
        let d = LzxDecoder::new();
        // position slot bases (minus 2) of the LZX spec
        assert_eq!(&d.reps[3..10], &[1, 2, 4, 6, 10, 14, 22]);
        assert_eq!(d.extra[36], 17);
        assert_eq!(d.reps[37], d.reps[36] + (1 << 17));
    }

    #[test]
    fn x86_filter() {
        let mut d = vec![0u8; 32];
        d[0] = 0xE8;
        d[1..5].copy_from_slice(&10u32.to_le_bytes());
        d[10] = 0xE8;
        d[11..15].copy_from_slice(&(-5i32 as u32).to_le_bytes());
        x86_filter4(&mut d, 0u32.wrapping_sub(4), 1000);
        assert_eq!(u32::from_le_bytes(d[1..5].try_into().unwrap()), 10);
        // second e8 at real_pos 10: v = -5 (>= -10) -> v + 1000
        assert_eq!(u32::from_le_bytes(d[11..15].try_into().unwrap()), 995);
    }
}
