//! Port of 7z2606-src/C/ZstdDec.c, C/ZstdDec.h (Zstandard decoder by Igor Pavlov).
//!
//! The decoder keeps the structure of the original: a frame-level state machine
//! (`ZstdDec`, `CZstdDec`) feeding single blocks into the block decoder (`Dec1`, `CZstdDec1`),
//! which writes into a window buffer (cyclic with memmove-wrap, or linear when the content size
//! is known and fits the window). The caller flushes `win[wr_pos..win_pos]`.
//!
//! Hot paths (4-stream Huffman decoding, FSE sequence decoding with 64-bit preloads, literal and
//! match copying with 16-byte wild copies) use raw pointers exactly like the C code; every such
//! block documents the buffer-padding invariant that makes it in-bounds.

#![allow(clippy::needless_range_loop)]
// Macros used both inside and outside unsafe blocks carry their own `unsafe` + SAFETY note.
#![allow(unused_unsafe)]

use sz_hash::Xxh64State;

/// original-zstd still doesn't support window larger than 2 GiB.
pub const MAX_WINDOW_SIZE_LOG: u32 = 31;

const MATCH_LEN_MIN: usize = 3;
pub(crate) const BLOCK_SIZE_MAX: usize = 1 << 17;

const NUM_OFFSET_SYMBOLS_MAX: usize = MAX_WINDOW_SIZE_LOG as usize + 1; // 32
const NUM_LL_SYMBOLS: usize = 36;
const NUM_ML_SYMBOLS: usize = 53;
const FSE_NUM_SYMBOLS_MAX: usize = 53;

/// Error codes of the C decoder (SZ_ERROR_*), including the two extra codes of
/// `CZstdDecResInfo::decode_SRes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZstdError {
    /// SZ_ERROR_DATA
    Data,
    /// SZ_ERROR_MEM
    Mem,
    /// SZ_ERROR_UNSUPPORTED (dictionary, window > 2 GiB)
    Unsupported,
    /// SZ_ERROR_CRC (XXH64 mismatch)
    Crc,
    /// SZ_ERROR_FAIL (internal)
    Fail,
    /// SZ_ERROR_NO_ARCHIVE: is not zstd stream (no frames)
    NoArchive,
    /// SZ_ERROR_INPUT_EOF: need more data in input stream
    InputEof,
}

type SRes = Result<(), ZstdError>;

/// `ZSTD_STATUS_*`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ZstdStatus {
    /// use main error code instead
    NotSpecified = 0,
    /// data frame or skip frame was finished
    FinishedFrame = 1,
    /// just finished non-empty block or unfinished RAW/RLE block
    NotFinished = 2,
    /// the callee needs more input bytes
    NeedsMoreInput = 3,
    /// is not finished frame and (outProcessed > outSize) ...
    OutReached = 4,
}

impl ZstdStatus {
    /// `ZstdDecState_DOES_NEED_MORE_INPUT_OR_FINISHED_FRAME`
    #[inline]
    pub fn needs_more_input_or_finished_frame(self) -> bool {
        (self as u8) & (ZstdStatus::FinishedFrame as u8) != 0
    }
}

/// `CZstdDecInfo`: statistics collected while decoding (used by the zstd archive handler).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ZstdDecInfo {
    pub num_blocks: u64,
    pub descriptor_or: u8,
    pub descriptor_not_or: u8,
    pub are_content_size_unknown: bool,
    pub window_descriptor_max: u8,
    pub checksum_defined: bool,
    pub are_dictionary_id_different: bool,
    /// checksum of last data frame
    pub checksum: u32,
    /// if there are non-zero dictionary IDs, then it's first dictionaryId
    pub dictionary_id: u32,
    pub num_data_frames: u64,
    pub num_skip_frames: u64,
    pub skip_frames_size: u64,
    pub content_size_total: u64,
    pub content_size_max: u64,
    pub window_size_max: u64,
    pub window_size_allocate_max: u64,
}

impl ZstdDecInfo {
    /// `ZstdDecInfo_GET_NUM_FRAMES`
    pub fn num_frames(&self) -> u64 {
        self.num_data_frames + self.num_skip_frames
    }
}

/// `CZstdDecResInfo`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZstdResInfo {
    /// error code of data decoding
    pub decode_res: Result<(), ZstdError>,
    /// there is unfinished decoding for data frame or skip frame
    pub is_non_finished_frame: bool,
    /// number of bytes after the last frame that were read but are not a frame signature
    pub extra_size: u8,
}

impl Default for ZstdResInfo {
    fn default() -> Self {
        ZstdResInfo { decode_res: Ok(()), is_non_finished_frame: false, extra_size: 0 }
    }
}

/// Descriptor flags.
pub const DESCRIPTOR_FLAG_CHECKSUM: u8 = 1 << 2;
const DESCRIPTOR_FLAG_RESERVED: u8 = 1 << 3;
const DESCRIPTOR_FLAG_SINGLE: u8 = 1 << 5;

#[inline(always)]
fn descriptor_dictionary_id_flag(d: u8) -> u32 {
    (d & 3) as u32
}
#[inline(always)]
fn descriptor_content_size_flag3(d: u8) -> u32 {
    (d >> 5) as u32
}
#[inline(always)]
fn descriptor_is_content_size_defined(d: u8) -> bool {
    (d & 0xe0) != 0
}

// ---------------------------------------------------------------------------------------------
// small helpers

#[inline(always)]
fn highest_set_bit_32(num: u32) -> u32 {
    debug_assert!(num != 0);
    31 - num.leading_zeros()
}

#[inline(always)]
fn get_ui16(b: &[u8], i: usize) -> u32 {
    u16::from_le_bytes([b[i], b[i + 1]]) as u32
}
#[inline(always)]
fn get_ui32(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}

/// Unaligned little-endian 32-bit load.
///
/// # Safety
/// `p..p+4` must be readable.
#[inline(always)]
unsafe fn rd32(p: *const u8) -> u32 {
    // SAFETY: caller guarantees 4 readable bytes.
    unsafe { u32::from_le((p as *const u32).read_unaligned()) }
}

/// Unaligned little-endian 64-bit load.
///
/// # Safety
/// `p..p+8` must be readable.
#[inline(always)]
unsafe fn rd64(p: *const u8) -> u64 {
    // SAFETY: caller guarantees 8 readable bytes.
    unsafe { u64::from_le((p as *const u64).read_unaligned()) }
}

// ---------------------------------------------------------------------------------------------
// sequence tables

static SEQ_LL_EXTRA: [u8; NUM_LL_SYMBOLS] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, //
    1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, //
    13, 14, 15, 16,
];

static SEQ_ML_EXTRA: [u8; NUM_ML_SYMBOLS] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, //
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, //
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, //
    12, 13, 14, 15, 16,
];

/// `FILL_LOC_BASES` (Z7_ZSTD_DEC_USE_BASES_CALC)
const fn make_bases<const N: usize>(extra: &[u8; N], start: u32) -> [u32; N] {
    let mut r = [0u32; N];
    let mut sum = start;
    let mut i = 0;
    while i < N {
        r[i] = sum;
        sum += 1u32 << extra[i];
        i += 1;
    }
    r
}

static SEQ_LL_BASES: [u32; NUM_LL_SYMBOLS] = make_bases(&SEQ_LL_EXTRA_C, 0);
static SEQ_ML_BASES: [u32; NUM_ML_SYMBOLS] = make_bases(&SEQ_ML_EXTRA_C, MATCH_LEN_MIN as u32);
const SEQ_LL_EXTRA_C: [u8; NUM_LL_SYMBOLS] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    16,
];
const SEQ_ML_EXTRA_C: [u8; NUM_ML_SYMBOLS] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2,
    2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];

// FSE record: sym (8 bits) | len (8 bits) << 8 | state (base) << 16
type FseRecord = u32;
const FSE_REC_LEN_OFFSET: u32 = 8;
const FSE_REC_STATE_OFFSET: u32 = 16;

#[inline(always)]
fn rec_sym(st: u32) -> u32 {
    st & 0xff
}
#[inline(always)]
fn rec_len(st: u32) -> u32 {
    (st >> FSE_REC_LEN_OFFSET) & 0xff
}
#[inline(always)]
fn rec_state(st: u32) -> u32 {
    st >> FSE_REC_STATE_OFFSET
}

const fn w(state: u32, len: u32, sym: u32) -> u32 {
    (state << (4 + FSE_REC_STATE_OFFSET)) + (len << FSE_REC_LEN_OFFSET) + sym
}
const fn wm(state: u32, len: u32, sym: u32) -> u32 {
    w(state, len, sym + MATCH_LEN_MIN as u32)
}

#[rustfmt::skip]
static PREDEF_RECORDS_LL: [FseRecord; 1 << 6] = [
w(0,4, 0),w(1,4, 0),w(2,5, 1),w(0,5, 3),w(0,5, 4),w(0,5, 6),w(0,5, 7),w(0,5, 9),
w(0,5,10),w(0,5,12),w(0,6,14),w(0,5,16),w(0,5,18),w(0,5,19),w(0,5,21),w(0,5,22),
w(0,5,24),w(2,5,25),w(0,5,26),w(0,6,27),w(0,6,29),w(0,6,31),w(2,4, 0),w(0,4, 1),
w(0,5, 2),w(2,5, 4),w(0,5, 5),w(2,5, 7),w(0,5, 8),w(2,5,10),w(0,5,11),w(0,6,13),
w(2,5,16),w(0,5,17),w(2,5,19),w(0,5,20),w(2,5,22),w(0,5,23),w(0,4,25),w(1,4,25),
w(2,5,26),w(0,6,28),w(0,6,30),w(3,4, 0),w(1,4, 1),w(2,5, 2),w(2,5, 3),w(2,5, 5),
w(2,5, 6),w(2,5, 8),w(2,5, 9),w(2,5,11),w(2,5,12),w(0,6,15),w(2,5,17),w(2,5,18),
w(2,5,20),w(2,5,21),w(2,5,23),w(2,5,24),w(0,6,35),w(0,6,34),w(0,6,33),w(0,6,32),
];

#[rustfmt::skip]
static PREDEF_RECORDS_OF: [FseRecord; 1 << 5] = [
w(0,5, 0),w(0,4, 6),w(0,5, 9),w(0,5,15),w(0,5,21),w(0,5, 3),w(0,4, 7),w(0,5,12),
w(0,5,18),w(0,5,23),w(0,5, 5),w(0,4, 8),w(0,5,14),w(0,5,20),w(0,5, 2),w(1,4, 7),
w(0,5,11),w(0,5,17),w(0,5,22),w(0,5, 4),w(1,4, 8),w(0,5,13),w(0,5,19),w(0,5, 1),
w(1,4, 6),w(0,5,10),w(0,5,16),w(0,5,28),w(0,5,27),w(0,5,26),w(0,5,25),w(0,5,24),
];

#[rustfmt::skip]
static PREDEF_RECORDS_ML: [FseRecord; 1 << 6] = [
wm(0,6, 0),wm(0,4, 1),wm(2,5, 2),wm(0,5, 3),wm(0,5, 5),wm(0,5, 6),wm(0,5, 8),wm(0,6,10),
wm(0,6,13),wm(0,6,16),wm(0,6,19),wm(0,6,22),wm(0,6,25),wm(0,6,28),wm(0,6,31),wm(0,6,33),
wm(0,6,35),wm(0,6,37),wm(0,6,39),wm(0,6,41),wm(0,6,43),wm(0,6,45),wm(1,4, 1),wm(0,4, 2),
wm(2,5, 3),wm(0,5, 4),wm(2,5, 6),wm(0,5, 7),wm(0,6, 9),wm(0,6,12),wm(0,6,15),wm(0,6,18),
wm(0,6,21),wm(0,6,24),wm(0,6,27),wm(0,6,30),wm(0,6,32),wm(0,6,34),wm(0,6,36),wm(0,6,38),
wm(0,6,40),wm(0,6,42),wm(0,6,44),wm(2,4, 1),wm(3,4, 1),wm(1,4, 2),wm(2,5, 4),wm(2,5, 5),
wm(2,5, 7),wm(2,5, 8),wm(0,6,11),wm(0,6,14),wm(0,6,17),wm(0,6,20),wm(0,6,23),wm(0,6,26),
wm(0,6,29),wm(0,6,52),wm(0,6,51),wm(0,6,50),wm(0,6,49),wm(0,6,48),wm(0,6,47),wm(0,6,46),
];

/// `FSE_Generate`: sum of `freqs` must be correct (`1 << accuracy`), `num_syms != 0`.
fn fse_generate(table: &mut [FseRecord], freqs: &[i16], num_syms: usize, accuracy: u32, delta: u32) {
    let size = 1usize << accuracy;
    let mut states = [0u16; FSE_NUM_SYMBOLS_MAX];
    let table = &mut table[..size];
    // Symbols with "less than 1" probability get a single cell, starting from the end of the table.
    let mut threshold = size;
    for s in 0..num_syms {
        if freqs[s] == -1 {
            threshold -= 1;
            table[threshold] = s as u32;
            states[s] = 1;
        }
    }
    {
        // Each (symbol) gets freqs[symbol] cells. Cell allocation is spread, not linear.
        let step = (size >> 1) + (size >> 3) + 3;
        let mask = size - 1;
        let mut pos = 0usize;
        for s in 0..num_syms {
            let mut freq = freqs[s] as i32;
            if freq <= 0 {
                continue;
            }
            states[s] = freq as u16;
            loop {
                table[pos] = s as u32;
                // we skip position, if it's already occupied by a "less than 1" probability symbol.
                loop {
                    pos = (pos + step) & mask;
                    if pos < threshold {
                        break;
                    }
                }
                freq -= 1;
                if freq == 0 {
                    break;
                }
            }
        }
    }
    let delta = ((size as u32) << FSE_REC_STATE_OFFSET).wrapping_sub(delta);
    for cell in table.iter_mut() {
        let sym = *cell as usize;
        let next_state = states[sym] as u32;
        states[sym] = (next_state + 1) as u16;
        let nb = accuracy - highest_set_bit_32(next_state);
        *cell = (sym as u32)
            .wrapping_sub(delta)
            .wrapping_add(nb << FSE_REC_LEN_OFFSET)
            .wrapping_add((next_state << FSE_REC_STATE_OFFSET) << nb);
    }
}

/// `CInBufPair` as (position, length) inside a byte buffer.
#[derive(Clone, Copy)]
struct InPair {
    pos: usize,
    len: usize,
}

/// `FSE_DecodeHeader`. `accuracy_max <= 9`; at least 2 bytes will be processed from `inp`.
/// At return: `inp.len > 0`.
fn fse_decode_header(
    table: &mut [FseRecord],
    buf: &[u8],
    inp: &mut InPair,
    accuracy_max: u32,
    num_symbols_max: usize,
) -> Result<u8, ZstdError> {
    let len = inp.len;
    if len < 2 {
        return Err(ZstdError::Data);
    }
    let src = &buf[inp.pos..inp.pos + len];
    let accuracy = (src[0] & 0xf) as u32 + 5;
    if accuracy > accuracy_max {
        return Err(ZstdError::Data);
    }
    let mut remain1: u32 = (1u32 << accuracy) + 1; // (it's remain_freqs_sum + 1)
    let mut syms = 0usize;
    let mut freqs = [0i16; FSE_NUM_SYMBOLS_MAX + 3]; // +3 for overwrite (repeat)
    // forward bit position; the C code counts a negative offset from the last byte.
    let last = len - 1;
    let mut bit_pos: usize = 4;

    macro_rules! forward_read_bits {
        ($nb:expr) => {{
            let idx = bit_pos >> 3;
            if idx >= last {
                return Err(ZstdError::Data);
            }
            let v = get_ui16(src, idx) >> (bit_pos & 7);
            bit_pos += $nb as usize;
            let mask = (1u32 << $nb) - 1;
            (v & mask, mask)
        }};
    }

    loop {
        // (2 <= remain1)
        let bits = highest_set_bit_32(remain1);
        let (mut val, mask) = forward_read_bits!(bits);
        {
            let val2 = remain1 + val - mask;
            if val2 > mask {
                let idx = bit_pos >> 3;
                if idx >= last {
                    return Err(ZstdError::Data);
                }
                let bit = (src[idx] >> (bit_pos & 7)) & 1;
                bit_pos += 1;
                if bit != 0 {
                    val = val2;
                }
            }
        }
        // val now is "probability" of symbol; (probability == -1) means "less than 1" frequency.
        let val = val as i32 - 1;
        freqs[syms] = val as i16;
        syms += 1;
        if val != 0 {
            remain1 -= if val < 0 { 1 } else { val as u32 };
            if remain1 == 1 {
                break;
            }
            if syms >= FSE_NUM_SYMBOLS_MAX {
                return Err(ZstdError::Data);
            }
        } else {
            loop {
                let (repeat, _) = forward_read_bits!(2u32);
                freqs[syms] = 0;
                freqs[syms + 1] = 0;
                freqs[syms + 2] = 0;
                syms += repeat as usize;
                if syms >= FSE_NUM_SYMBOLS_MAX {
                    return Err(ZstdError::Data);
                }
                if repeat != 3 {
                    break;
                }
            }
        }
    }

    if syms > num_symbols_max {
        return Err(ZstdError::Data);
    }
    let consumed = (bit_pos + 7) >> 3;
    if consumed > last {
        return Err(ZstdError::Data);
    }
    inp.pos += consumed;
    inp.len -= consumed;
    fse_generate(
        table,
        &freqs,
        syms,
        accuracy,
        if num_symbols_max == NUM_ML_SYMBOLS { MATCH_LEN_MIN as u32 } else { 0 },
    );
    Ok(accuracy as u8)
}

// ---------- HUFFMAN ----------

const HUF_MAX_BITS: u32 = 12;
const HUF_MAX_SYMBS: usize = 256;
const HUF_TABLE_LEN: usize = 1 << HUF_MAX_BITS;

/// `CZstdDecHufTable`: code lengths and symbols indexed by the next 12 bits of the stream.
struct HufTable {
    lens: [u8; HUF_TABLE_LEN],
    syms: [u8; HUF_TABLE_LEN],
}

/// `Huf_Build`: `bits[num_syms] == 0` if `num_syms` is odd; the tree must be complete.
fn huf_build(t: &mut HufTable, bits: &[u8], num_syms: usize) {
    let mut counts0 = [0u32; HUF_MAX_BITS as usize + 1];
    {
        let mut i = 0;
        while i < num_syms {
            counts0[bits[i] as usize] += 1;
            counts0[bits[i + 1] as usize] += 1;
            i += 2;
        }
    }
    {
        let mut r = 0usize;
        let mut i = HUF_MAX_BITS as usize;
        while i != 0 {
            let num = (counts0[i] as usize) << (HUF_MAX_BITS as usize - i);
            counts0[i] = r as u32;
            if num != 0 {
                t.lens[r..r + num].fill(i as u8);
                r += num;
            }
            i -= 1;
        }
        counts0[0] = 0;
        debug_assert_eq!(r, HUF_TABLE_LEN);
    }
    for (sym, &nb) in bits[..num_syms].iter().enumerate() {
        if nb != 0 {
            let code = counts0[nb as usize] as usize;
            let num = HUF_TABLE_LEN >> nb;
            counts0[nb as usize] = (code + num) as u32;
            t.syms[code..code + num].fill(sym as u8);
        }
    }
}

/// how many bytes (src) was moved back from original value.
const HUF_SRC_OFFSET: usize = 3;

/// `SET_bitOffset_TO_PAD`: bit offset of the last set bit (padding marker) in `src[..len]`.
///
/// # Safety
/// `src[len - 1]` must be readable and `len > 0`.
#[inline(always)]
unsafe fn bit_offset_to_pad(src: *const u8, len: usize) -> Result<isize, ZstdError> {
    // SAFETY: caller guarantees `src + len - 1` is readable.
    let last = unsafe { *src.add(len - 1) } as u32;
    if last == 0 {
        return Err(ZstdError::Data);
    }
    Ok((len * 8) as isize - (8 - highest_set_bit_32(last)) as isize)
}

/// `Huf_Decompress_1stream`. `src` is `data_ptr - HUF_SRC_OFFSET`.
///
/// # Safety
/// `src .. src + HUF_SRC_OFFSET + src_len` must be readable (3 bytes before data are allowed to be
/// read), `dest .. dest + dest_len` writable.
unsafe fn huf_decompress_1stream(t: &HufTable, src: *const u8, src_len: usize, dest: *mut u8, dest_len: usize) -> SRes {
    if src_len == 0 {
        return Err(ZstdError::Data);
    }
    // SAFETY: src + 3 + src_len - 1 is readable (caller).
    let mut bit_offset = unsafe { bit_offset_to_pad(src.add(HUF_SRC_OFFSET), src_len)? };
    if dest_len != 0 {
        let lens = t.lens.as_ptr();
        let syms = t.syms.as_ptr();
        // HUF_GET_STATE: reads 4 bytes ending at byte (bitOffset >> 3) of data.
        macro_rules! get_state {
            ($bo:expr, $nb:expr) => {{
                debug_assert!($bo >= 0);
                // SAFETY: bo >= 0 and bo < src_len * 8, so the 4 bytes [src + (bo>>3), +4) lie in
                // [data - 3, data + src_len).
                (unsafe { rd32(src.offset($bo >> 3)) } >> (12 + ($bo as u32 & 7) - $nb)) & ((1 << HUF_MAX_BITS) - 1)
            }};
        }
        let mut v = get_state!(bit_offset, 0u32);
        for i in 0..dest_len {
            // SAFETY: v < 4096 (masked); dest + i < dest + dest_len.
            unsafe {
                let nb = *lens.add(v as usize) as u32;
                *dest.add(i) = *syms.add(v as usize);
                v = get_state!(bit_offset, nb);
                bit_offset -= nb as isize;
            }
            if bit_offset < 0 {
                return Err(ZstdError::Data);
            }
        }
    }
    if bit_offset == 0 { Ok(()) } else { Err(ZstdError::Data) }
}

/// `Huf_Decompress_4stream`. `src` is `data_ptr + (6 - HUF_SRC_OFFSET)`, `src_len >= 10`.
///
/// # Safety
/// `src - 3 .. src - 3 + src_len` (i.e. the whole huffman stream incl. the 6-byte jump table)
/// must be readable, `dest .. dest + dest_len` writable.
unsafe fn huf_decompress_4stream(t: &HufTable, src: *const u8, src_len: usize, dest: *mut u8, dest_len: usize) -> SRes {
    let delta = dest_len.div_ceil(4);
    let mut sizes = [0usize; 3];
    // SAFETY: the 6-byte jump table lies at src - 3 .. src + 3.
    unsafe {
        let jt = src.sub(6 - HUF_SRC_OFFSET);
        sizes[0] = u16::from_le_bytes([*jt, *jt.add(1)]) as usize;
        if sizes[0] == 0 {
            return Err(ZstdError::Data);
        }
        sizes[1] = u16::from_le_bytes([*jt.add(2), *jt.add(3)]) as usize;
        if sizes[1] == 0 {
            return Err(ZstdError::Data);
        }
        sizes[1] += sizes[0];
        sizes[2] = u16::from_le_bytes([*jt.add(4), *jt.add(5)]) as usize;
        if sizes[2] == 0 {
            return Err(ZstdError::Data);
        }
        sizes[2] += sizes[1];
    }
    let src_len = src_len - 6;
    if src_len <= sizes[2] {
        return Err(ZstdError::Data);
    }
    // SAFETY: stream k ends inside [src + 3, src + 3 + src_len).
    let base = unsafe { src.add(HUF_SRC_OFFSET) };
    let mut bo0 = unsafe { bit_offset_to_pad(base, sizes[0])? };
    let mut bo1 = unsafe { bit_offset_to_pad(base, sizes[1])? };
    let mut bo2 = unsafe { bit_offset_to_pad(base, sizes[2])? };
    let mut bo3 = unsafe { bit_offset_to_pad(base, src_len)? };
    let sizes_bits = [(sizes[0] * 8) as isize, (sizes[1] * 8) as isize, (sizes[2] * 8) as isize];

    let lens = t.lens.as_ptr();
    let syms = t.syms.as_ptr();

    macro_rules! get_state {
        ($bo:expr, $nb:expr) => {{
            debug_assert!($bo >= 0 && ($bo >> 3) < src_len as isize);
            // SAFETY: 0 <= bo < src_len * 8: reads [src + (bo>>3), +4) within [data - 3, data + src_len).
            (unsafe { rd32(src.offset($bo >> 3)) } >> (12 + ($bo as u32 & 7) - $nb)) & ((1 << HUF_MAX_BITS) - 1)
        }};
    }
    // HUF_DECODE_2: decode with preloaded state `v`
    macro_rules! decode2 {
        ($v:ident, $bo:ident, $d:expr) => {{
            // SAFETY: v < 4096; destination is inside dest[..dest_len] (see loop bounds).
            unsafe {
                let nb = *lens.add($v as usize) as u32;
                *$d = *syms.add($v as usize);
                $v = get_state!($bo, nb);
                $bo -= nb as isize;
            }
            if $bo < 0 {
                return Err(ZstdError::Data);
            }
        }};
    }
    // HUF_DECODE: decode without preload
    macro_rules! decode1 {
        ($bo:ident, $d:expr) => {{
            let v = get_state!($bo, 0u32);
            // SAFETY: v < 4096; destination is inside dest[..dest_len].
            unsafe {
                $bo -= *lens.add(v as usize) as isize;
                *$d = *syms.add(v as usize);
            }
            if $bo < 0 {
                return Err(ZstdError::Data);
            }
        }};
    }

    let n3 = dest_len - delta * 3;
    let mut i = 0usize;
    if n3 != 0 {
        let mut v0 = get_state!(bo0, 0u32);
        let mut v1 = get_state!(bo1, 0u32);
        let mut v2 = get_state!(bo2, 0u32);
        let mut v3 = get_state!(bo3, 0u32);
        while i != n3 {
            // SAFETY (pointer arithmetic): i < n3 <= delta, so dest + i + 3*delta < dest + dest_len.
            unsafe {
                decode2!(v3, bo3, dest.add(i + delta * 3));
                decode2!(v2, bo2, dest.add(i + delta * 2));
                decode2!(v1, bo1, dest.add(i + delta));
                decode2!(v0, bo0, dest.add(i));
            }
            i += 1;
        }
    }
    if bo3 != sizes_bits[2] {
        return Err(ZstdError::Data);
    }
    let rem = dest_len & 3;
    if rem != 0 {
        let lim = i + 4 - rem;
        while i != lim {
            // SAFETY: i < delta, so dest + i + 2*delta < dest + 3*delta <= dest + dest_len.
            unsafe {
                decode1!(bo2, dest.add(i + delta * 2));
                decode1!(bo1, dest.add(i + delta));
                decode1!(bo0, dest.add(i));
            }
            i += 1;
        }
    }
    if bo0 != 0 || bo1 != sizes_bits[0] || bo2 != sizes_bits[1] {
        return Err(ZstdError::Data);
    }
    Ok(())
}

/// `Huf_DecodeTable`. (in.len != 0); at least 2 bytes in `inp` will be processed.
fn huf_decode_table(t: &mut HufTable, buf: &[u8], inp: &mut InPair) -> SRes {
    let mut weights = [0u8; HUF_MAX_SYMBS + 2]; // +1 for extra write for loop unroll
    let mut num_syms: usize;
    let header = buf[inp.pos] as usize;
    inp.pos += 1;
    inp.len -= 1;
    if header >= 128 {
        // direct representation: 4 bits field (0-15) per weight
        num_syms = header - 127;
        let num_bytes = num_syms.div_ceil(2);
        if inp.len < num_bytes {
            return Err(ZstdError::Data);
        }
        let ws = &buf[inp.pos..inp.pos + num_bytes];
        inp.pos += num_bytes;
        inp.len -= num_bytes;
        for (i, &b) in ws.iter().enumerate() {
            weights[i * 2] = b >> 4;
            weights[i * 2 + 1] = b & 0xf;
        }
    } else {
        const MAX_ACCURACY_LOG_FOR_WEIGHTS: u32 = 6;
        let mut table = [0u32; 1 << MAX_ACCURACY_LOG_FOR_WEIGHTS];
        if inp.len < header {
            return Err(ZstdError::Data);
        }
        let mut fse_stream = InPair { pos: inp.pos, len: header };
        inp.pos += header;
        inp.len -= header;
        let accuracy = fse_decode_header(
            &mut table,
            buf,
            &mut fse_stream,
            MAX_ACCURACY_LOG_FOR_WEIGHTS,
            16, // num weight symbols max (max-symbol is 15)
        )?;
        // (srcLen > 0) after FSE_DecodeHeader(); at least 2 bytes were processed, so
        // we are allowed to access src[-1].
        let data = fse_stream.pos;
        let src_len = fse_stream.len;
        let last = buf[data + src_len - 1] as u32;
        if last == 0 {
            return Err(ZstdError::Data);
        }
        let mut bit_offset: isize = (src_len * 8) as isize - (8 - highest_set_bit_32(last)) as isize;
        let acc = accuracy as u32;
        // src -= accuracy >> 2 (== 1)
        let src_base = data as isize - (acc >> 2) as isize;
        let mut state1: u32 = acc << FSE_REC_LEN_OFFSET;
        let mut state2: u32 = state1;
        num_syms = 0;
        macro_rules! weight_decode {
            ($st:ident) => {{
                let bits = rec_len($st);
                let p = (src_base + (bit_offset >> 3)) as usize;
                let mut r = get_ui16(buf, p);
                r >>= bit_offset as u32 & 7;
                bit_offset -= bits as isize;
                if bit_offset < 0 {
                    if bit_offset + bits as isize != 0 {
                        return Err(ZstdError::Data);
                    }
                    break;
                }
                r &= 0xff;
                r >>= 8 - bits;
                $st = table[(rec_state($st) + r) as usize];
                weights[num_syms] = rec_sym($st) as u8;
                num_syms += 1;
            }};
        }
        loop {
            weight_decode!(state1);
            weight_decode!(state2);
            if num_syms == HUF_MAX_SYMBS {
                return Err(ZstdError::Data);
            }
        }
    }

    // Build using weights:
    let mut sum: u32 = 0;
    {
        // numSyms >= 1
        weights[num_syms] = 0;
        let mut i = 0;
        loop {
            sum += (1u32 << weights[i]) & !1u32;
            sum += (1u32 << weights[i + 1]) & !1u32;
            i += 2;
            if i >= num_syms {
                break;
            }
        }
        if sum == 0 {
            return Err(ZstdError::Data);
        }
    }
    {
        let max_bits = highest_set_bit_32(sum) + 1;
        {
            let left = (1u32 << max_bits) - sum;
            // (left) must be power of 2 in correct stream
            if left & (left - 1) != 0 {
                return Err(ZstdError::Data);
            }
            weights[num_syms] = highest_set_bit_32(left) as u8;
            num_syms += 1;
        }
        weights[num_syms] = 0; // for loop unroll
        for wt in weights[..num_syms].iter_mut() {
            let wv = *wt as u32;
            if wv != 0 {
                let wv = max_bits.wrapping_sub(wv);
                if wv > HUF_MAX_BITS {
                    return Err(ZstdError::Data);
                }
                *wt = wv as u8;
            }
        }
    }
    huf_build(t, &weights, num_syms);
    Ok(())
}

const SEQ_MODE_PREDEF: u32 = 0;
const SEQ_MODE_RLE: u32 = 1;
const SEQ_MODE_FSE: u32 = 2;
const SEQ_MODE_REPEAT: u32 = 3;

/// `FSE_Decode_SeqTable`
fn fse_decode_seq_table(
    table: &mut [FseRecord],
    buf: &[u8],
    inp: &mut InPair,
    predef_accuracy: u32,
    num_symbols_max: usize,
    predefs: &[FseRecord],
    seq_mode: u32,
) -> Result<u8, ZstdError> {
    if seq_mode == SEQ_MODE_FSE {
        return fse_decode_header(table, buf, inp, predef_accuracy + 3, num_symbols_max);
    }
    if seq_mode == SEQ_MODE_PREDEF {
        table[..1 << predef_accuracy].copy_from_slice(predefs);
        return Ok(predef_accuracy as u8);
    }
    debug_assert_eq!(seq_mode, SEQ_MODE_RLE);
    if inp.len == 0 {
        return Err(ZstdError::Data);
    }
    inp.len -= 1;
    let sym = buf[inp.pos] as usize;
    inp.pos += 1;
    if sym >= num_symbols_max {
        return Err(ZstdError::Data);
    }
    table[0] = sym as u32 + if num_symbols_max == NUM_ML_SYMBOLS { MATCH_LEN_MIN as u32 } else { 0 };
    Ok(0)
}

struct FseTables {
    of: [FseRecord; 1 << 8],
    ll: [FseRecord; 1 << 9],
    ml: [FseRecord; 1 << 9],
}

/// `CZstdDec1`: block decoder state + window.
pub(crate) struct Dec1 {
    /// window buffer (`win_Base` of CZstdDec; allocated size = `win.len()`)
    pub(crate) win: Vec<u8>,
    /// `cycSize`: cyclic buffer size in cyclic mode, ContentSize otherwise.
    cyc_size: usize,
    pub(crate) win_pos: usize,
    reps: [usize; 3],
    ll_accuracy: u8,
    of_accuracy: u8,
    ml_accuracy: u8,
    lit_huf_was_set: bool,
    literals_base: Vec<u8>,
    /// from header
    win_size: usize,
    /// totalOutCheck <= winSize
    total_out_check: usize,
    fse: Box<FseTables>,
    huf: Box<HufTable>,
}

/// accuracy=1 is not used by zstd
const SEQ_TABLES_WERE_NOT_SET_ML_ACCURACY: u8 = 1;

impl Dec1 {
    fn new() -> Self {
        Dec1 {
            win: Vec::new(),
            cyc_size: 0,
            win_pos: 0,
            reps: [1, 4, 8],
            ll_accuracy: 0,
            of_accuracy: 0,
            ml_accuracy: SEQ_TABLES_WERE_NOT_SET_ML_ACCURACY,
            lit_huf_was_set: false,
            literals_base: Vec::new(),
            win_size: 0,
            total_out_check: 0,
            fse: Box::new(FseTables { of: [0; 256], ll: [0; 512], ml: [0; 512] }),
            huf: Box::new(HufTable { lens: [0; HUF_TABLE_LEN], syms: [0; HUF_TABLE_LEN] }),
        }
    }

    /// `ZstdDec1_Init`
    fn init(&mut self) {
        self.reps = [1, 4, 8];
        self.ml_accuracy = SEQ_TABLES_WERE_NOT_SET_ML_ACCURACY;
        self.lit_huf_was_set = false;
        self.total_out_check = 0;
    }

    #[inline]
    fn block_size_limit(&self) -> u32 {
        if self.win_size < BLOCK_SIZE_MAX { self.win_size as u32 } else { BLOCK_SIZE_MAX as u32 }
    }

    #[inline]
    fn update_total_out(&mut self, size: usize) {
        let toc = self.total_out_check + size;
        self.total_out_check = if toc >= self.win_size { self.win_size } else { toc };
    }
}

// ---------- copy helpers ----------

const COPY_CHUNK_SIZE: usize = 16;
const COPY_OFFSET_MIN: usize = 16;

#[inline(always)]
unsafe fn copy16(dest: *mut u8, src: *const u8) {
    // SAFETY: caller guarantees 16 readable / writable bytes and that a 16-byte chunk read
    // happens before it is overwritten (src + 16 <= dest or src >= dest + 16).
    unsafe { (dest as *mut [u8; 16]).write_unaligned((src as *const [u8; 16]).read_unaligned()) }
}

#[inline(always)]
unsafe fn copy4x2(dest: *mut u8, src: *const u8) {
    // SAFETY: offset >= 4: each 4-byte read happens before the 4-byte write that could overlap.
    unsafe {
        let a = (src as *const u32).read_unaligned();
        (dest as *mut u32).write_unaligned(a);
        let b = (src.add(4) as *const u32).read_unaligned();
        (dest.add(4) as *mut u32).write_unaligned(b);
    }
}

/// `COPY_PREPARE`: rounds `len` up to the chunk size, but never writes past `rem`.
/// Returns `None` if everything was copied.
#[inline(always)]
unsafe fn copy_prepare(dest: &mut *mut u8, src: &mut *const u8, mut len: usize, mut rem: usize) -> Option<usize> {
    len += COPY_CHUNK_SIZE - 1;
    len &= !(COPY_CHUNK_SIZE - 1);
    if len > rem {
        len = rem;
        rem &= COPY_CHUNK_SIZE - 1;
        if rem != 0 {
            len -= rem;
            // SAFETY: rem bytes fit in the window ([winPos, winLimit)); src has them (see callers).
            unsafe {
                loop {
                    **dest = **src;
                    *dest = dest.add(1);
                    *src = src.add(1);
                    rem -= 1;
                    if rem == 0 {
                        break;
                    }
                }
            }
            if len == 0 {
                return None;
            }
        }
    }
    Some(len)
}

/// `CopyLiterals`: (len != 0), (len <= rem).
///
/// # Safety
/// `dest..dest+rem` writable; `src..src+len+15` readable (literal buffers have 16+ bytes of slack).
#[inline(always)]
unsafe fn copy_literals(mut dest: *mut u8, mut src: *const u8, len: usize, rem: usize) {
    // SAFETY: see function contract.
    unsafe {
        let Some(mut len) = copy_prepare(&mut dest, &mut src, len, rem) else { return };
        loop {
            copy16(dest, src);
            src = src.add(16);
            dest = dest.add(16);
            len -= COPY_CHUNK_SIZE;
            if len == 0 {
                break;
            }
        }
    }
}

/// `CopyMatch`. (len != 0); if wrap (offset > winPos): `cyc_size >= offset + COPY_CHUNK_SIZE`.
///
/// # Safety
/// `win + win_pos .. + rem` writable, `offset <= total written history` (checked by caller), and
/// `win + cyc_size` within the allocation when wrapping.
#[inline(always)]
unsafe fn copy_match(offset: usize, mut len: usize, win: *mut u8, win_pos: usize, mut rem: usize, cyc_size: usize) {
    // SAFETY: all accesses stay in [win, win + win_pos + rem) for writes and in the window
    // history for reads, per the function contract and the C invariants noted inline.
    unsafe {
        let mut dest = win.add(win_pos);
        let mut src: *const u8;
        if offset > win_pos {
            let mut back = offset - win_pos;
            src = dest.add(cyc_size - offset);
            // (src >= dest) here
            if back < len + (COPY_CHUNK_SIZE - 1) {
                if back >= len {
                    loop {
                        *dest = *src;
                        dest = dest.add(1);
                        src = src.add(1);
                        len -= 1;
                        if len == 0 {
                            break;
                        }
                    }
                    return;
                }
                // back < len
                len -= back;
                rem -= back;
                loop {
                    *dest = *src;
                    dest = dest.add(1);
                    src = src.add(1);
                    back -= 1;
                    if back == 0 {
                        break;
                    }
                }
                src = dest.sub(offset);
            }
        } else {
            src = dest.sub(offset);
        }

        // --- MAIN COPY ---
        // if (src >= dest), then ((size_t)(src - dest) >= COPY_CHUNK_SIZE)
        let Some(mut len) = copy_prepare(&mut dest, &mut src, len, rem) else { return };
        // now (len == COPY_CHUNK_SIZE * x)
        if offset >= COPY_OFFSET_MIN {
            loop {
                copy16(dest, src);
                src = src.add(16);
                dest = dest.add(16);
                len -= COPY_CHUNK_SIZE;
                if len == 0 {
                    break;
                }
            }
        } else if offset >= 4 {
            loop {
                copy4x2(dest, src);
                copy4x2(dest.add(8), src.add(8));
                src = src.add(16);
                dest = dest.add(16);
                len -= 16;
                if len == 0 {
                    break;
                }
            }
        } else {
            // (offset < 4)
            let b0 = *src;
            if offset < 2 {
                let v64 = (b0 as u64).wrapping_mul(0x0101_0101_0101_0101);
                loop {
                    (dest as *mut u64).write_unaligned(v64);
                    (dest.add(8) as *mut u64).write_unaligned(v64);
                    dest = dest.add(16);
                    len -= 16;
                    if len == 0 {
                        break;
                    }
                }
            } else if offset == 2 {
                let b1 = *src.add(1);
                loop {
                    *dest = b0;
                    *dest.add(1) = b1;
                    dest = dest.add(2);
                    len -= 2;
                    if len == 0 {
                        break;
                    }
                }
            } else {
                // (offset == 3)
                let end = dest.add(len);
                let lim = end.sub(2);
                let b1 = *src.add(1);
                let b2 = *src.add(2);
                loop {
                    *dest = b0;
                    *dest.add(1) = b1;
                    *dest.add(2) = b2;
                    dest = dest.add(3);
                    if dest >= lim {
                        break;
                    }
                }
                let lim = end.sub(1); // points to last byte that must be written
                if dest <= lim {
                    *dest = b0;
                    if dest != lim {
                        *dest.add(1) = b1;
                    }
                }
            }
        }
    }
}

// ---------- sequences ----------

/// SEQ_SRC_OFFSET (64-bit loads): how many bytes `src` was moved back from original value.
const SEQ_SRC_OFFSET: usize = 7;
/// BIT_OFFSET_DELTA_BITS == 1: bitOffset == number_of_unprocessed_bits - 1
const BIT_OFFSET_DELTA_BITS: isize = 1;
const BIT_OFFSET_DELTA_BYTES: usize = 1;

/// `MAX_BACKWARD_DEPTH`: bytes before the sequence bitstream that may be read.
const MAX_BACKWARD_DEPTH: usize = (NUM_OFFSET_SYMBOLS_MAX - 1 + 16 + 16 + 7) / 8 + 7 + BIT_OFFSET_DELTA_BYTES;

struct Vars {
    num_seqs: u32,
    literals_len: u32,
    literals: *const u8,
}

/// `Decompress_Sequences`.
///
/// `src == real_data_ptr - SEQ_SRC_OFFSET - BIT_OFFSET_DELTA_BYTES`, `src_len != 0`.
///
/// # Safety
/// The `MAX_BACKWARD_DEPTH` bytes before the real sequence data and the data itself must be
/// readable; `vars.literals` must have `literals_len + 15` readable bytes; the window must have
/// room up to `win_limit`.
#[allow(unused_assignments)]
unsafe fn decompress_sequences(p: &mut Dec1, src: *const u8, src_len: usize, win_limit: usize, vars: &Vars) -> SRes {
    let ll_t: &[FseRecord; 512] = &p.fse.ll;
    let of_t: &[FseRecord; 256] = &p.fse.of;
    let ml_t: &[FseRecord; 512] = &p.fse.ml;
    let mut num_seqs = vars.num_seqs;
    let mut literals = vars.literals;
    let mut literals_len = vars.literals_len as isize;
    debug_assert!(win_limit <= p.win.len());
    let win = p.win.as_mut_ptr();
    let mut win_pos = p.win_pos;
    let cyc_size = p.cyc_size;
    let mut total_out_check = p.total_out_check;
    let win_size = p.win_size;
    let mut reps_0 = p.reps[0];
    let mut reps_1 = p.reps[1];
    let mut reps_2 = p.reps[2];

    // SET_bitOffset_TO_PAD(bitOffset, src + SEQ_SRC_OFFSET, srcLen + BIT_OFFSET_DELTA_BYTES)
    // SAFETY: last byte of the sequence data is readable.
    let mut bit_offset: isize =
        unsafe { bit_offset_to_pad(src.add(SEQ_SRC_OFFSET), src_len + BIT_OFFSET_DELTA_BYTES)? };
    bit_offset -= BIT_OFFSET_DELTA_BITS;

    // SAFETY (for all loads below): the reads are at src + 4 + (bo >> 3) (32-bit) or
    // src + (bo >> 3) (64-bit), with -63 <= bo <= the initial value; they stay inside
    // [real - MAX_BACKWARD_DEPTH, real + src_len), which the caller guarantees readable.
    macro_rules! get_shift {
        ($bo:expr) => {
            (7 ^ ($bo as u32 & 7))
        };
    }
    macro_rules! fse_init_state {
        ($t:ident, $acc:expr) => {{
            let bits = $acc as u32;
            let mut r = unsafe { rd32(src.offset(4 + (bit_offset >> 3))) };
            r <<= get_shift!(bit_offset);
            r >>= 1;
            r >>= 31 ^ bits;
            bit_offset -= bits as isize;
            debug_assert!((r as usize) < $t.len());
            unsafe { *$t.get_unchecked(r as usize) }
        }};
    }
    macro_rules! fse_preload {
        () => {{ let x: u64 = unsafe { rd64(src.offset(bit_offset >> 3)) }; x << get_shift!(bit_offset) }};
    }
    macro_rules! fse_update_state {
        ($st:ident, $t:ident, $v:ident) => {{
            let bits = rec_len($st);
            let mut r = $v;
            $v <<= bits;
            r >>= 1;
            bit_offset -= bits as isize;
            r >>= 63 ^ bits;
            let idx = (rec_state($st) as u64 + r) as usize;
            debug_assert!(idx < $t.len());
            // SAFETY: FSE tables built by fse_generate/predefs satisfy base + (1 << nb) <= size.
            $st = unsafe { *$t.get_unchecked(idx) };
        }};
    }

    let mut state_ll = fse_init_state!(ll_t, p.ll_accuracy);
    let mut state_of = fse_init_state!(of_t, p.of_accuracy);
    let mut state_ml = fse_init_state!(ml_t, p.ml_accuracy);
    if bit_offset < 0 {
        return Err(ZstdError::Data);
    }

    loop {
        let mut v: u64 = fse_preload!();
        let ll_sym = rec_sym(state_ll);
        let of_code = state_of & 0xff;
        if of_code == 0 {
            if ll_sym == 0 {
                std::mem::swap(&mut reps_0, &mut reps_1);
            }
        } else {
            bit_offset -= of_code as isize;
            if of_code == 1 {
                // read 1 bit
                if (((ll_sym as u64).wrapping_sub(1)) ^ v) & (1u64 << 63) != 0 {
                    v <<= 1;
                    let offset = reps_2;
                    reps_2 = reps_1;
                    reps_1 = reps_0;
                    reps_0 = offset;
                } else if ll_sym == 0 {
                    // litLen == 0 && bit == 1
                    v <<= 1;
                    reps_2 = reps_1;
                    reps_1 = reps_0;
                    reps_0 -= 1;
                    if reps_0 == 0 {
                        // original-zstd decoder : input is corrupted; force offset to 1
                        reps_0 += 1;
                    }
                } else {
                    // litLen != 0 && bit == 0
                    v <<= 1;
                    std::mem::swap(&mut reps_0, &mut reps_1);
                }
            } else {
                // (2 <= of_code)
                reps_2 = reps_1;
                reps_1 = reps_0;
                reps_0 = (1usize << of_code) - 3 + (v >> (64 - of_code)) as usize;
                v <<= of_code;
            }
        }

        let mut match_len = rec_sym(state_ml) as usize;
        if match_len >= 32 + MATCH_LEN_MIN {
            let i = match_len - MATCH_LEN_MIN;
            debug_assert!(i < NUM_ML_SYMBOLS);
            // SAFETY: ml symbols are < NUM_ML_SYMBOLS (+3 bias).
            let extra = unsafe { *SEQ_ML_EXTRA.get_unchecked(i) } as u32;
            match_len = unsafe { *SEQ_ML_BASES.get_unchecked(i) } as usize;
            bit_offset -= extra as isize;
            match_len += (v >> (64 - extra)) as usize;
            v = fse_preload!();
        }

        {
            let mut lit_len = ll_sym as usize;
            if lit_len != 0 {
                if lit_len >= 16 {
                    debug_assert!(lit_len < NUM_LL_SYMBOLS);
                    // SAFETY: ll symbols are < NUM_LL_SYMBOLS.
                    let extra = unsafe { *SEQ_LL_EXTRA.get_unchecked(lit_len) } as u32;
                    lit_len = unsafe { *SEQ_LL_BASES.get_unchecked(lit_len) } as usize;
                    bit_offset -= extra as isize;
                    lit_len += (v >> (64 - extra)) as usize;
                    v = fse_preload!();
                }
                literals_len -= lit_len as isize;
                if literals_len < 0 {
                    return Err(ZstdError::Data);
                }
                total_out_check += lit_len;
                let rem = win_limit - win_pos;
                if lit_len > rem {
                    return Err(ZstdError::Data);
                }
                // SAFETY: window has `rem` writable bytes at win_pos; literals has lit_len + 15
                // readable bytes (literal buffers are padded).
                unsafe { copy_literals(win.add(win_pos), literals, lit_len, rem) };
                literals = unsafe { literals.add(lit_len) };
                win_pos += lit_len;
            }
        }

        macro_rules! copy_match_step {
            () => {{
                if reps_0 > win_size || reps_0 > total_out_check {
                    return Err(ZstdError::Data);
                }
                total_out_check += match_len;
                let rem = win_limit - win_pos;
                if match_len > rem {
                    return Err(ZstdError::Data);
                }
                let wp = win_pos;
                win_pos += match_len;
                // SAFETY: 1 <= reps_0 <= history; writes bounded by rem; see copy_match.
                unsafe { copy_match(reps_0, match_len, win, wp, rem, cyc_size) };
            }};
        }

        num_seqs -= 1;
        if num_seqs == 0 {
            copy_match_step!();
            break;
        }
        fse_update_state!(state_ll, ll_t, v);
        fse_update_state!(state_ml, ml_t, v);
        fse_update_state!(state_of, of_t, v);
        if bit_offset < 0 {
            return Err(ZstdError::Data);
        }
        copy_match_step!();
    }

    if bit_offset != (BIT_OFFSET_DELTA_BYTES * 8) as isize - BIT_OFFSET_DELTA_BITS {
        return Err(ZstdError::Data);
    }

    if literals_len != 0 {
        let rem = win_limit - win_pos;
        if literals_len as usize > rem {
            return Err(ZstdError::Data);
        }
        // SAFETY: as above.
        unsafe { copy_literals(win.add(win_pos), literals, literals_len as usize, rem) };
        win_pos += literals_len as usize;
        total_out_check += literals_len as usize;
    }
    if total_out_check >= win_size {
        total_out_check = win_size;
    }
    p.total_out_check = total_out_check;
    p.win_pos = win_pos;
    p.reps = [reps_0, reps_1, reps_2];
    Ok(())
}

const LIT_BLOCK_TYPE_FLAG_RLE_OR_TREELESS: u32 = 1;
const LIT_BLOCK_TYPE_FLAG_COMPRESSED: u32 = 2;

/// slack after literal buffers / temp input buffer (`k_Lit_AfterAvail`)
const LIT_AFTER_AVAIL: usize = 1 << 6;
/// `kTempBuffer_PreSize`
const TEMP_BUFFER_PRE_SIZE: usize = 1 << 6;
const _: () = assert!(TEMP_BUFFER_PRE_SIZE >= MAX_BACKWARD_DEPTH);
const _: () = assert!(LIT_AFTER_AVAIL >= COPY_CHUNK_SIZE - 1);

impl Dec1 {
    /// `ZstdDec1_DecodeBlock`. `buf[start .. start + in_size]` is the compressed block;
    /// `after_avail` readable bytes follow it in `buf`, and `buf` holds enough bytes before
    /// `start` (see `need_temp_buffer_for_input`).
    /// `out_limit` is a strong limit, `<= block_size_limit()`. `in_size != 0`.
    fn decode_block(&mut self, buf: &[u8], start: usize, in_size: usize, after_avail: usize, out_limit: usize) -> SRes {
        debug_assert!(start + in_size + after_avail <= buf.len());
        let mut src = start;
        let mut in_size = in_size;
        let b0 = buf[src] as u32;
        src += 1;
        in_size -= 1;
        let num_lits: u32;
        let compressed_size: u32;
        let mut literals_ptr: *const u8 = self.literals_base.as_ptr();

        if (b0 & LIT_BLOCK_TYPE_FLAG_COMPRESSED) == 0 {
            // we need at least one additional byte for (numSeqs).
            let mut nl = b0 >> 3;
            if b0 & 4 != 0 {
                if in_size < 1 + 1 {
                    return Err(ZstdError::Data);
                }
                nl >>= 1;
                let mut v = get_ui16(buf, src);
                src += 2;
                in_size -= 2;
                if (b0 & 8) == 0 {
                    src -= 1;
                    in_size += 1;
                    v &= 0xff;
                }
                nl += v << 4;
            }
            num_lits = nl;
            compressed_size = if (b0 & LIT_BLOCK_TYPE_FLAG_RLE_OR_TREELESS) == 0 { nl } else { 1 };
        } else if in_size < 4 {
            return Err(ZstdError::Data);
        } else {
            let mode4_streams = b0 & 0xc;
            let num_bytes = (3 * mode4_streams + 32) >> 4;
            let num_bits = 4 * num_bytes - 2;
            let mask = (16u32 << num_bits) - 1;
            let cs = get_ui32(buf, src);
            num_lits = (get_ui32(buf, src - 1) >> 4) & mask;
            src += num_bytes as usize;
            in_size -= num_bytes as usize;
            let cs = (cs >> num_bits) & mask;
            if cs == 0 {
                return Err(ZstdError::Data); // (compressedSize == 0) is not allowed
            }
            compressed_size = cs;
        }

        let literals_len = num_lits;
        if compressed_size as usize >= in_size {
            return Err(ZstdError::Data);
        }
        let lit_stream = src;
        src += compressed_size as usize;
        in_size -= compressed_size as usize;
        // inSize != 0
        let num_seqs: u32;
        let literals_dest: *mut u8;
        {
            let mut ns = buf[src] as u32;
            src += 1;
            in_size -= 1;
            if ns > 127 {
                if in_size == 0 {
                    return Err(ZstdError::Data);
                }
                ns -= 128;
                let b1 = buf[src] as u32;
                src += 1;
                in_size -= 1;
                if ns == 127 {
                    if in_size == 0 {
                        return Err(ZstdError::Data);
                    }
                    ns = buf[src] as u32 + 127;
                    src += 1;
                    in_size -= 1;
                }
                ns = (ns << 8) + b1;
            }
            if ns as usize * MATCH_LEN_MIN + num_lits as usize > out_limit {
                return Err(ZstdError::Data);
            }
            num_seqs = ns;
            if ns == 0 {
                if in_size != 0 {
                    return Err(ZstdError::Data);
                }
                debug_assert!(self.win_pos + num_lits as usize <= self.win.len());
                // SAFETY: win_pos + out_limit <= win.len() (allocation invariant), num_lits <= out_limit.
                literals_dest = unsafe { self.win.as_mut_ptr().add(self.win_pos) };
            } else {
                literals_dest = self.literals_base.as_mut_ptr();
            }
        }

        if (b0 & LIT_BLOCK_TYPE_FLAG_COMPRESSED) == 0 {
            if b0 & LIT_BLOCK_TYPE_FLAG_RLE_OR_TREELESS != 0 {
                // SAFETY: literals_dest has room for num_lits (+16 when literals_base).
                unsafe {
                    std::ptr::write_bytes(literals_dest, buf[lit_stream], num_lits as usize);
                    if num_seqs != 0 {
                        std::ptr::write_bytes(literals_dest.add(num_lits as usize), 0, COPY_CHUNK_SIZE);
                    }
                }
            } else if num_seqs != 0
                && (src + in_size - lit_stream) - num_lits as usize + after_avail >= COPY_CHUNK_SIZE - 1
            {
                // we have additional space in input stream after literals stream:
                // we use direct copy of raw literals in input stream
                literals_ptr = buf[lit_stream..].as_ptr();
            } else {
                // SAFETY: lit_stream + num_lits <= buf.len(); dest has room (see above).
                unsafe {
                    std::ptr::copy_nonoverlapping(buf.as_ptr().add(lit_stream), literals_dest, num_lits as usize);
                    if num_seqs != 0 {
                        std::ptr::write_bytes(literals_dest.add(num_lits as usize), 0, COPY_CHUNK_SIZE);
                    }
                }
            }
        } else {
            let mut huf_stream = InPair { pos: lit_stream, len: compressed_size as usize };
            if (b0 & LIT_BLOCK_TYPE_FLAG_RLE_OR_TREELESS) == 0 {
                huf_decode_table(&mut self.huf, buf, &mut huf_stream)?;
                self.lit_huf_was_set = true;
            } else if !self.lit_huf_was_set {
                return Err(ZstdError::Data);
            }
            if (b0 & 0xc) == 0 {
                // SAFETY: huf_stream.pos >= start + 3 (literal header is >= 3 bytes), so 3 bytes
                // before it are readable; the stream lies inside buf.
                unsafe {
                    huf_decompress_1stream(
                        &self.huf,
                        buf.as_ptr().add(huf_stream.pos - HUF_SRC_OFFSET),
                        huf_stream.len,
                        literals_dest,
                        num_lits as usize,
                    )?
                };
            } else {
                // 6 bytes for the jump table + 4x1 bytes of end-padding Bytes
                if huf_stream.len < 6 + 4 {
                    return Err(ZstdError::Data);
                }
                // the condition from original-zstd decoder:
                if num_lits < 6 {
                    return Err(ZstdError::Data);
                }
                // SAFETY: the whole huffman stream is inside buf.
                unsafe {
                    huf_decompress_4stream(
                        &self.huf,
                        buf.as_ptr().add(huf_stream.pos + 6 - HUF_SRC_OFFSET),
                        huf_stream.len,
                        literals_dest,
                        num_lits as usize,
                    )?
                };
            }
        }

        if num_seqs == 0 {
            self.win_pos += num_lits as usize;
            self.update_total_out(num_lits as usize);
            return Ok(());
        }

        let mut inp = InPair { pos: src, len: in_size };
        if inp.len == 0 {
            return Err(ZstdError::Data);
        }
        inp.len -= 1;
        let mode = buf[inp.pos] as u32;
        inp.pos += 1;
        if mode & 3 != 0 {
            return Err(ZstdError::Data); // Reserved bits
        }
        let tables_were_set = |ml_acc: u8| ml_acc != SEQ_TABLES_WERE_NOT_SET_ML_ACCURACY;
        let seq_mode = mode >> 6;
        if seq_mode == SEQ_MODE_REPEAT {
            if !tables_were_set(self.ml_accuracy) {
                return Err(ZstdError::Data);
            }
        } else {
            self.ll_accuracy =
                fse_decode_seq_table(&mut self.fse.ll, buf, &mut inp, 6, NUM_LL_SYMBOLS, &PREDEF_RECORDS_LL, seq_mode)?;
        }
        let seq_mode = (mode >> 4) & 3;
        if seq_mode == SEQ_MODE_REPEAT {
            if !tables_were_set(self.ml_accuracy) {
                return Err(ZstdError::Data);
            }
        } else {
            self.of_accuracy = fse_decode_seq_table(
                &mut self.fse.of,
                buf,
                &mut inp,
                5,
                NUM_OFFSET_SYMBOLS_MAX,
                &PREDEF_RECORDS_OF,
                seq_mode,
            )?;
        }
        let seq_mode = (mode >> 2) & 3;
        if seq_mode == SEQ_MODE_REPEAT {
            if !tables_were_set(self.ml_accuracy) {
                return Err(ZstdError::Data);
            }
        } else {
            self.ml_accuracy =
                fse_decode_seq_table(&mut self.fse.ml, buf, &mut inp, 6, NUM_ML_SYMBOLS, &PREDEF_RECORDS_ML, seq_mode)?;
        }
        if inp.len == 0 {
            return Err(ZstdError::Data);
        }
        let vars = Vars { num_seqs, literals_len, literals: literals_ptr };
        let win_limit = self.win_pos + out_limit;
        // SAFETY: the caller guarantees MAX_BACKWARD_DEPTH readable bytes before the block's
        // sequence data (temp buffer pre-size or need_temp_buffer_for_input check).
        debug_assert!(inp.pos >= SEQ_SRC_OFFSET + BIT_OFFSET_DELTA_BYTES + 8);
        unsafe {
            let p = buf.as_ptr().add(inp.pos).sub(SEQ_SRC_OFFSET + BIT_OFFSET_DELTA_BYTES);
            decompress_sequences(self, p, inp.len, win_limit, &vars)
        }
    }
}

/// `ZstdDec1_NeedTempBufferForInput`: (in_size != 0). It must do similar to decode_block().
fn need_temp_buffer_for_input(before_size: usize, src: &[u8], in_size: usize) -> bool {
    // we have at least 3 bytes before seq data: litBlockType, numSeqs, seqMode
    const MIN_BLOCK_LZ_HEADERS_SIZE: usize = 3;
    if before_size >= MAX_BACKWARD_DEPTH - MIN_BLOCK_LZ_HEADERS_SIZE {
        return false;
    }
    let b0 = src[0] as u32;
    let mut pos: usize;
    if (b0 & LIT_BLOCK_TYPE_FLAG_COMPRESSED) == 0 {
        let mut num_lits = b0 >> 3;
        pos = 1;
        if b0 & 4 != 0 {
            if in_size < 3 {
                return false;
            }
            num_lits >>= 1;
            let mut v = get_ui16(src, 1);
            pos = 3;
            if (b0 & 8) == 0 {
                pos = 2;
                v &= 0xff;
            }
            num_lits += v << 4;
        }
        if b0 & LIT_BLOCK_TYPE_FLAG_RLE_OR_TREELESS != 0 {
            num_lits = 1;
        }
        pos += num_lits as usize;
    } else if in_size < 5 {
        return false;
    } else {
        let mode4_streams = b0 & 0xc;
        let num_bytes = (3 * mode4_streams + 48) >> 4;
        let num_bits = 4 * num_bytes - 6;
        let mut cs = get_ui32(src, 1);
        cs >>= num_bits;
        cs &= (16u32 << num_bits) - 1;
        if cs == 0 {
            return false;
        }
        pos = num_bytes as usize + cs as usize;
    }
    if pos >= in_size {
        return false;
    }
    {
        let mut num_seqs = src[pos] as u32;
        pos += 1;
        if num_seqs > 127 {
            if pos >= in_size {
                return false;
            }
            num_seqs -= 128;
            let b1 = src[pos] as u32;
            pos += 1;
            if num_seqs == 127 {
                if pos >= in_size {
                    return false;
                }
                num_seqs = src[pos] as u32 + 127;
                pos += 1;
            }
            num_seqs = (num_seqs << 8) + b1;
        }
        if num_seqs == 0 {
            return false;
        }
    }
    // we will have one additional byte for seqMode:
    if before_size + pos >= MAX_BACKWARD_DEPTH - 1 {
        return false;
    }
    true
}

// ---------- ZSTD FRAME ----------

const BLOCK_TYPE_RAW: u8 = 0;
const BLOCK_TYPE_RLE: u8 = 1;
const BLOCK_TYPE_COMPRESSED: u8 = 2;
const BLOCK_TYPE_RESERVED: u8 = 3;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum FrameState {
    // begin: states that require 4 bytes:
    Signature,
    Hash,
    SkipHeader,
    // end of states that require 4 bytes
    SkipData,
    FrameHeader,
    AfterHeader,
    Block,
    Data,
    Finished,
}

/// `CZstdDecState` (without the `outBuf_fromCaller` mode, which 7-Zip's coder doesn't use).
#[derive(Clone, Debug, Default)]
pub(crate) struct DecState {
    pub status: Option<ZstdStatus>,
    pub disable_hash: bool,
    pub out_size_defined: bool,
    /// in/out: position in the input buffer passed to `decode`.
    pub in_pos: usize,
    /// out: decoded data available in `win()[wr_pos..win_pos]`.
    pub win_pos: usize,
    /// in/out
    pub wr_pos: usize,
    /// out
    pub need_write_size: usize,
    /// total in all frames
    pub out_size: u64,
    /// out decoded in all frames (it can be >= outSize)
    pub out_processed: u64,
    pub info: ZstdDecInfo,
}

impl DecState {
    #[inline]
    pub fn status(&self) -> ZstdStatus {
        self.status.unwrap_or(ZstdStatus::NotSpecified)
    }
}

/// `CZstdDec`
pub(crate) struct ZstdDec {
    frame_state: FrameState,
    temp_size: usize,
    temp: [u8; 16], // 14 is required (+2 for 8-byte reads)
    descriptor: u8,
    window_descriptor: u8,
    is_last_block: bool,
    block_type: u8,
    is_error_state: bool,
    hash_error: bool,
    disable_hash: bool,
    is_cyclic_mode: bool,
    block_size: u32,
    dictionary_id: u32,
    /// for compressed blocks only
    cur_block_unpack_rem: u32,
    in_temp_pos: u32,
    content_size: u64,
    content_processed: u64,
    xxh64: Xxh64State,
    in_temp: Vec<u8>,
    pub(crate) decoder: Dec1,
}

const RLE_BYTE_INDEX_IN_TEMP: usize = 3;

impl ZstdDec {
    /// `ZstdDec_Create`
    pub fn new() -> Self {
        ZstdDec {
            frame_state: FrameState::Signature,
            temp_size: 0,
            temp: [0; 16],
            descriptor: 0,
            window_descriptor: 0,
            is_last_block: false,
            block_type: 0,
            is_error_state: false,
            hash_error: false,
            disable_hash: false,
            is_cyclic_mode: false,
            block_size: 0,
            dictionary_id: 0,
            cur_block_unpack_rem: 0,
            in_temp_pos: 0,
            content_size: 0,
            content_processed: 0,
            xxh64: Xxh64State::new(),
            in_temp: Vec::new(),
            decoder: Dec1::new(),
        }
    }

    /// `ZstdDec_GET_UNPROCESSED_XXH64_SIZE`
    #[inline]
    fn unprocessed_xxh64_size(&self) -> usize {
        (self.content_processed as usize) & 31
    }

    /// `ZstdDec_AllocateMisc`
    fn allocate_misc(&mut self) {
        if self.decoder.literals_base.is_empty() {
            self.decoder.literals_base = vec![0u8; BLOCK_SIZE_MAX + LIT_AFTER_AVAIL];
        }
        if self.in_temp.is_empty() {
            // we need k_Lit_AfterAvail here for owerread from raw literals stream
            self.in_temp = vec![0u8; BLOCK_SIZE_MAX + TEMP_BUFFER_PRE_SIZE + LIT_AFTER_AVAIL];
        }
    }

    /// `ZstdDec_Init_ForNewFrame`
    fn init_for_new_frame(&mut self) {
        self.frame_state = FrameState::Signature;
        self.temp_size = 0;
        self.is_error_state = false;
        self.hash_error = false;
        self.is_cyclic_mode = false;
        self.content_processed = 0;
        self.xxh64 = Xxh64State::new();
        self.decoder.init();
    }

    /// `ZstdDec_Init`
    pub fn init(&mut self) {
        self.init_for_new_frame();
        self.decoder.win_pos = 0;
        self.temp = [0; 16];
    }

    pub fn win(&self) -> &[u8] {
        &self.decoder.win
    }

    /// `ZstdDec_UpdateState`
    fn update_state(&mut self, b: u8, info: &mut ZstdDecInfo) -> FrameState {
        let mut temp_size = self.temp_size;
        self.temp[temp_size] = b;
        temp_size += 1;
        self.temp_size = temp_size;

        if self.frame_state == FrameState::Block {
            if temp_size < 3 {
                return FrameState::Block;
            }
            let mut b0 = u32::from_le_bytes(self.temp[..4].try_into().unwrap());
            let typ = ((b0 >> 1) & 3) as u8;
            if typ == BLOCK_TYPE_RLE && temp_size == 3 {
                return FrameState::Block;
            }
            info.num_blocks += 1;
            if typ == BLOCK_TYPE_RESERVED {
                self.is_error_state = true; // SZ_ERROR_UNSUPPORTED
                return FrameState::Block;
            }
            self.block_type = typ;
            self.is_last_block = (b0 & 1) != 0;
            self.in_temp_pos = 0;
            self.temp_size = 0;
            b0 >>= 3;
            b0 &= 0x1f_ffff;
            if b0 == 0 {
                // empty RAW/RLE blocks are allowed in original-zstd decoder
                if typ == BLOCK_TYPE_COMPRESSED {
                    self.is_error_state = true;
                    return FrameState::Block;
                }
                if !self.is_last_block {
                    return FrameState::Block;
                }
                if self.descriptor & DESCRIPTOR_FLAG_CHECKSUM != 0 {
                    return FrameState::Hash;
                }
                return FrameState::Finished;
            }
            self.block_size = b0;
            {
                let mut block_lim = self.decoder.block_size_limit();
                // compressed and uncompressed block sizes cannot be larger than min(kBlockSizeMax, window_size)
                if b0 > block_lim {
                    self.is_error_state = true; // SZ_ERROR_UNSUPPORTED;
                    return FrameState::Block;
                }
                if descriptor_is_content_size_defined(self.descriptor) {
                    let rem = self.content_size.wrapping_sub(self.content_processed);
                    if (block_lim as u64) > rem {
                        block_lim = rem as u32;
                    }
                }
                self.cur_block_unpack_rem = block_lim;
                // uncompressed block size cannot be larger than remain data size:
                if typ != BLOCK_TYPE_COMPRESSED && b0 > block_lim {
                    self.is_error_state = true; // SZ_ERROR_UNSUPPORTED;
                    return FrameState::Block;
                }
            }
            return FrameState::Data;
        }

        if self.frame_state < FrameState::SkipData {
            if temp_size != 4 {
                return self.frame_state;
            }
            let v = u32::from_le_bytes(self.temp[..4].try_into().unwrap());
            if self.frame_state == FrameState::Signature {
                if v == 0xfd2f_b528 {
                    self.temp_size = 0;
                    info.num_data_frames += 1;
                    return FrameState::FrameHeader;
                }
                if (v & 0xffff_fff0) == 0x184d_2a50 {
                    self.temp_size = 0;
                    info.num_skip_frames += 1;
                    return FrameState::SkipHeader;
                }
                self.is_error_state = true;
                return FrameState::Signature;
            }
            if self.frame_state == FrameState::Hash {
                info.checksum_defined = true;
                info.checksum = v;
                if !self.disable_hash {
                    let un = self.unprocessed_xxh64_size();
                    if self.decoder.win_pos < un {
                        // unexpected code failure
                        self.is_error_state = true;
                    } else {
                        let wp = self.decoder.win_pos;
                        let d = self.xxh64.digest(&self.decoder.win[wp - un..wp], self.content_processed);
                        if d as u32 != v {
                            self.hash_error = true;
                        }
                    }
                }
                return FrameState::Finished;
            }
            // (frameState == SkipHeader)
            self.block_size = v;
            info.skip_frames_size += v as u64;
            self.temp_size = 0;
            // we allow SkipData state with (blockSize == 0).
            return FrameState::SkipData;
        }

        // FrameHeader
        let descriptor = self.temp[0];
        self.descriptor = descriptor;
        if descriptor & DESCRIPTOR_FLAG_RESERVED != 0 {
            self.is_error_state = true;
            return FrameState::FrameHeader;
        }
        {
            let n = descriptor_content_size_flag3(descriptor);
            temp_size = temp_size.wrapping_sub(((0x9a56_3422u32 >> (n * 4)) & 0xf) as usize);
        }
        if temp_size != (4usize >> (3 - descriptor_dictionary_id_flag(descriptor))) {
            return FrameState::FrameHeader;
        }
        info.descriptor_or |= descriptor;
        info.descriptor_not_or |= !descriptor;

        let mut h = 1usize;
        {
            let mut wd = 0u8;
            if descriptor & DESCRIPTOR_FLAG_SINGLE == 0 {
                wd = self.temp[h];
                h += 1;
                if info.window_descriptor_max < wd {
                    info.window_descriptor_max = wd;
                }
            }
            self.window_descriptor = wd;
        }
        {
            let mut n = descriptor_dictionary_id_flag(descriptor);
            let mut d = 0u32;
            if n != 0 {
                n = 1 << (n - 1);
                d = u32::from_le_bytes(self.temp[h..h + 4].try_into().unwrap()) & (u32::MAX >> (32 - 8 * n));
                h += n as usize;
            }
            self.dictionary_id = d;
            if d != 0 {
                if info.dictionary_id == 0 {
                    info.dictionary_id = d;
                } else if info.dictionary_id != d {
                    info.are_dictionary_id_different = true;
                }
            }
        }
        {
            let mut n = descriptor_content_size_flag3(descriptor);
            let mut v = 0u64;
            if n != 0 {
                n >>= 1;
                if n == 1 {
                    v = 256;
                }
                v += u64::from_le_bytes(self.temp[h..h + 8].try_into().unwrap()) & (u64::MAX >> (64 - (8u32 << n)));
                if info.content_size_max < v {
                    info.content_size_max = v;
                }
                info.content_size_total = info.content_size_total.wrapping_add(v);
            } else {
                info.are_content_size_unknown = true;
            }
            self.content_size = v;
        }
        self.temp_size = 0;
        info.checksum_defined = false;
        FrameState::AfterHeader
    }

    /// `ZstdDec_Update_XXH`
    fn update_xxh(&mut self, xxh64_win_pos: usize) {
        if !self.disable_hash && (self.descriptor & DESCRIPTOR_FLAG_CHECKSUM) != 0 {
            let size = (self.decoder.win_pos - xxh64_win_pos) & !31usize;
            if size != 0 {
                self.xxh64.update_blocks(&self.decoder.win[xxh64_win_pos..xxh64_win_pos + size]);
            }
        }
    }

    /// `ZstdDec_DecodeBlock` (frame level). Decodes no more than one non-empty block.
    fn decode_block_frame(&mut self, ds: &mut DecState, in_buf: &[u8], mut win_limit_add: usize) -> SRes {
        let in_size = in_buf.len();
        let win_pos_at_func_start = self.decoder.win_pos;
        ds.status = Some(ZstdStatus::NotSpecified);

        if ds.out_size_defined {
            if ds.out_size < ds.out_processed {
                ds.status = Some(ZstdStatus::OutReached);
                return Ok(());
            }
            let rem = ds.out_size - ds.out_processed;
            if win_limit_add as u64 >= rem {
                win_limit_add = rem as usize;
            }
        }
        let win_limit = self.decoder.win_pos + win_limit_add;

        while !self.is_error_state {
            let mut in_cur = in_size - ds.in_pos;

            if self.frame_state == FrameState::Data {
                if self.decoder.win_pos != win_pos_at_func_start {
                    return Err(ZstdError::Fail); // it's unexpected
                }
                if self.block_type != BLOCK_TYPE_COMPRESSED {
                    // it's RLE or RAW block.
                    let mut out_cur = win_limit - self.decoder.win_pos;
                    if out_cur > self.block_size as usize {
                        out_cur = self.block_size as usize;
                    }
                    let wp = self.decoder.win_pos;
                    if self.block_type == BLOCK_TYPE_RAW {
                        if out_cur > in_cur {
                            out_cur = in_cur;
                        }
                        self.decoder.win[wp..wp + out_cur].copy_from_slice(&in_buf[ds.in_pos..ds.in_pos + out_cur]);
                        ds.in_pos += out_cur;
                    } else {
                        self.decoder.win[wp..wp + out_cur].fill(self.temp[RLE_BYTE_INDEX_IN_TEMP]);
                    }
                    {
                        let xxh64_win_pos = wp - self.unprocessed_xxh64_size();
                        self.decoder.win_pos += out_cur;
                        self.decoder.update_total_out(out_cur);
                        self.content_processed += out_cur as u64;
                        self.update_xxh(xxh64_win_pos);
                    }
                    ds.out_processed += out_cur as u64;
                    self.block_size -= out_cur as u32;
                    if self.block_size != 0 {
                        ds.status = Some(if ds.out_size_defined && ds.out_size <= ds.out_processed {
                            ZstdStatus::OutReached
                        } else if self.block_type == BLOCK_TYPE_RAW && in_size == ds.in_pos {
                            ZstdStatus::NeedsMoreInput
                        } else {
                            ZstdStatus::NotFinished
                        });
                        return Ok(());
                    }
                } else {
                    // kBlockType_Compressed
                    let mut in_temp_pos = self.in_temp_pos as usize;
                    let rem = self.block_size as usize - in_temp_pos;
                    let src_pos = ds.in_pos;
                    let use_temp = in_temp_pos != 0
                        || in_cur < rem
                        || need_temp_buffer_for_input(src_pos, &in_buf[src_pos..], rem);
                    let after_avail;
                    if use_temp {
                        if in_cur > rem {
                            in_cur = rem;
                        }
                        if in_cur != 0 {
                            // we clear data for backward lookahead reading
                            if in_temp_pos == 0 {
                                self.in_temp[TEMP_BUFFER_PRE_SIZE - MAX_BACKWARD_DEPTH..TEMP_BUFFER_PRE_SIZE].fill(0);
                            }
                            let d = TEMP_BUFFER_PRE_SIZE + in_temp_pos;
                            self.in_temp[d..d + in_cur].copy_from_slice(&in_buf[src_pos..src_pos + in_cur]);
                            ds.in_pos += in_cur;
                            in_temp_pos += in_cur;
                            self.in_temp_pos = in_temp_pos as u32;
                        }
                        if in_temp_pos != self.block_size as usize {
                            ds.status = Some(ZstdStatus::NeedsMoreInput);
                            return Ok(());
                        }
                        let e = TEMP_BUFFER_PRE_SIZE + in_temp_pos;
                        self.in_temp[e..e + COPY_CHUNK_SIZE].fill(0);
                        after_avail = LIT_AFTER_AVAIL;
                    } else {
                        // we use direct decoding from (src) buffer:
                        after_avail = in_cur - rem;
                        ds.in_pos += rem;
                    }

                    let win_pos = self.decoder.win_pos;
                    let out_limit = self.cur_block_unpack_rem as usize;
                    let r = if use_temp {
                        self.decoder.decode_block(
                            &self.in_temp,
                            TEMP_BUFFER_PRE_SIZE,
                            self.block_size as usize,
                            after_avail,
                            out_limit,
                        )
                    } else {
                        self.decoder.decode_block(in_buf, src_pos, self.block_size as usize, after_avail, out_limit)
                    };
                    if let Err(e) = r {
                        self.is_error_state = true;
                        return Err(e);
                    }
                    {
                        let xxh64_win_pos = win_pos - self.unprocessed_xxh64_size();
                        let num = self.decoder.win_pos - win_pos;
                        ds.out_processed += num as u64;
                        self.content_processed += num as u64;
                        self.update_xxh(xxh64_win_pos);
                    }
                }

                if !self.is_last_block {
                    self.frame_state = FrameState::Block;
                    if ds.out_size_defined && ds.out_size < ds.out_processed {
                        ds.status = Some(ZstdStatus::OutReached);
                        return Ok(());
                    }
                    // we exit only if (winPos) was changed in this function call:
                    if self.decoder.win_pos != win_pos_at_func_start {
                        ds.status = Some(if in_size == ds.in_pos {
                            ZstdStatus::NeedsMoreInput
                        } else {
                            ZstdStatus::NotFinished
                        });
                        return Ok(());
                    }
                    // current decoded block was empty: try to decode more blocks
                    continue;
                }

                // decoded block was last in frame
                if self.descriptor & DESCRIPTOR_FLAG_CHECKSUM != 0 {
                    self.frame_state = FrameState::Hash;
                    if ds.out_size_defined && ds.out_size < ds.out_processed {
                        ds.status = Some(ZstdStatus::OutReached);
                        return Ok(());
                    }
                } else {
                    self.frame_state = FrameState::Finished;
                }
                continue;
            }

            if self.frame_state == FrameState::Finished {
                ds.status = Some(ZstdStatus::FinishedFrame);
                if descriptor_is_content_size_defined(self.descriptor) && self.content_size != self.content_processed {
                    return Err(ZstdError::Data);
                }
                if self.hash_error {
                    return Err(ZstdError::Crc);
                }
                return Ok(());
            }

            if self.frame_state == FrameState::AfterHeader {
                return Ok(()); // we need memory allocation for that state
            }

            if self.frame_state == FrameState::SkipData {
                let mut block_size = self.block_size;
                if in_cur > block_size as usize {
                    in_cur = block_size as usize;
                }
                ds.in_pos += in_cur;
                block_size -= in_cur as u32;
                self.block_size = block_size;
                if block_size == 0 {
                    self.frame_state = FrameState::Signature;
                    // we notify the caller that skip frame was finished:
                    ds.status = Some(ZstdStatus::FinishedFrame);
                    return Ok(());
                }
                ds.status = Some(ZstdStatus::NeedsMoreInput);
                return Ok(());
            }

            if in_cur == 0 {
                ds.status = Some(ZstdStatus::NeedsMoreInput);
                return Ok(());
            }

            let b = in_buf[ds.in_pos];
            ds.in_pos += 1;
            self.frame_state = self.update_state(b, &mut ds.info);
        }

        ds.status = Some(ZstdStatus::NotSpecified);
        self.is_error_state = true;
        Err(ZstdError::Data)
    }

    /// `ZstdDec_Decode`. `in_buf[ds.in_pos..]` is the available input.
    pub fn decode(&mut self, ds: &mut DecState, in_buf: &[u8]) -> SRes {
        ds.need_write_size = 0;
        ds.status = Some(ZstdStatus::NotSpecified);
        self.disable_hash = ds.disable_hash;

        loop {
            if ds.wr_pos > self.decoder.win_pos {
                return Err(ZstdError::Fail);
            }
            if self.frame_state == FrameState::Finished {
                // we need to set positions to zero for new frame.
                if ds.wr_pos != self.decoder.win_pos {
                    return Err(ZstdError::Fail);
                }
                self.decoder.win_pos = 0;
                ds.win_pos = 0;
                ds.wr_pos = 0;
                self.init_for_new_frame();
            }

            let mut win_pos = self.decoder.win_pos;
            let size;
            {
                let next = self.decoder.cyc_size;
                if next != 0 && next <= win_pos && self.is_cyclic_mode {
                    // so we need to wrap (winPos) and (wrPos) over (cycSize).
                    let delta = next;
                    if ds.wr_pos < delta {
                        return Err(ZstdError::Fail);
                    }
                    // we move extra data after (decoder.cycSize) to start of cyclic buffer:
                    win_pos -= delta;
                    if win_pos != 0 {
                        if win_pos >= delta {
                            return Err(ZstdError::Fail);
                        }
                        self.decoder.win.copy_within(delta..delta + win_pos, 0);
                    }
                    self.decoder.win_pos = win_pos;
                    ds.win_pos = win_pos;
                    ds.wr_pos -= delta;
                }
                if win_pos > next {
                    return Err(ZstdError::Fail);
                }
                size = next - win_pos;
            }

            // note: decode_block_frame() uses (winLimit = winPos + size) only for RLE and RAW blocks
            let res = self.decode_block_frame(ds, in_buf, size);
            ds.win_pos = self.decoder.win_pos;
            res?;

            if self.frame_state != FrameState::AfterHeader {
                let mut end = self.decoder.win_pos; // end pos for all data flushing
                if ds.status() != ZstdStatus::FinishedFrame {
                    // we will request flush only when wrap in cyclic buffer can be required in next call.
                    if !self.is_cyclic_mode {
                        return Ok(());
                    }
                    let delta = self.decoder.cyc_size;
                    if end < delta {
                        return Ok(());
                    }
                    end = delta;
                }
                ds.need_write_size = end - ds.wr_pos;
                return Ok(());
            }

            // ZSTD2_STATE_AFTER_HEADER
            let mut use_cyclic = false;
            let mut cyc_size: usize;
            if self.dictionary_id != 0 {
                return Err(ZstdError::Unsupported);
            }
            {
                let mut win_size = self.content_size;
                let mut win_size_allocate = win_size;
                let descriptor = self.descriptor;
                if descriptor & DESCRIPTOR_FLAG_SINGLE == 0 {
                    let wd = self.window_descriptor as u64;
                    win_size = (8 + (wd & 7)) << ((wd >> 3) + 10 - 3);
                    if !descriptor_is_content_size_defined(descriptor) || win_size_allocate > win_size {
                        win_size_allocate = win_size;
                        use_cyclic = true;
                    }
                }
                if ds.info.window_size_max < win_size {
                    ds.info.window_size_max = win_size;
                }
                if ds.info.window_size_allocate_max < win_size_allocate {
                    ds.info.window_size_allocate_max = win_size_allocate;
                }
                // more strict check to be compatible with original-zstd
                if win_size > (1u64 << MAX_WINDOW_SIZE_LOG) {
                    return Err(ZstdError::Unsupported);
                }
                cyc_size = win_size_allocate as usize;
                if cyc_size as u64 != win_size_allocate {
                    return Err(ZstdError::Mem);
                }
                self.decoder.win_size = if win_size < BLOCK_SIZE_MAX as u64 { win_size as usize } else { cyc_size };
            }

            self.allocate_misc();
            {
                let mut d = cyc_size;
                if self.decoder.win_pos != ds.wr_pos {
                    return Err(ZstdError::Fail);
                }
                self.decoder.win_pos = 0;
                ds.wr_pos = 0;
                ds.win_pos = 0;

                if use_cyclic {
                    // cyclic buffer size must be at least (COPY_CHUNK_SIZE - 1) bytes larger than
                    // window size; we align (cycSize) for (kBlockSizeMax).
                    let align_size = BLOCK_SIZE_MAX;
                    cyc_size += (1 << 7) + align_size;
                    cyc_size &= !(align_size - 1);
                    if cyc_size < d {
                        return Err(ZstdError::Mem);
                    }
                    // in cyclic buffer mode we allow to decode one additional block that exceeds (cycSize).
                    d = cyc_size + BLOCK_SIZE_MAX;
                    if d < cyc_size {
                        return Err(ZstdError::Mem);
                    }
                }
                const MIN_WIN_ALLOC_SIZE: usize = 1 << 12;
                if d < MIN_WIN_ALLOC_SIZE {
                    d = MIN_WIN_ALLOC_SIZE;
                }
                if d > self.decoder.win.len() {
                    if !self.decoder.win.is_empty() {
                        let k_extra = if use_cyclic || d >= (1 << 20) { 2 * BLOCK_SIZE_MAX } else { 0 };
                        let mut i = if use_cyclic { 17 } else { 12 };
                        while i < usize::BITS {
                            let d2 = (1usize << i) + k_extra;
                            if d2 >= d {
                                d = d2;
                                break;
                            }
                            i += 1;
                        }
                    }
                    self.decoder.win = Vec::new();
                    let mut v = Vec::new();
                    if v.try_reserve_exact(d).is_err() {
                        return Err(ZstdError::Mem);
                    }
                    v.resize(d, 0);
                    self.decoder.win = v;
                }
                self.decoder.cyc_size = cyc_size;
                self.is_cyclic_mode = use_cyclic;
            }
            self.frame_state = FrameState::Block;
        }
    }

    /// `ZstdDec_GetResInfo`
    pub fn get_res_info(&self, ds: &DecState, mut res: SRes) -> ZstdResInfo {
        let mut stat = ZstdResInfo::default();
        if self.frame_state != FrameState::Finished {
            if self.frame_state == FrameState::Signature {
                stat.extra_size = self.temp_size as u8;
                if ds.info.num_frames() == 0 {
                    res = Err(ZstdError::NoArchive);
                }
            } else {
                stat.is_non_finished_frame = true;
                if res.is_ok() && ds.status() == ZstdStatus::NeedsMoreInput {
                    res = Err(ZstdError::InputEof);
                }
            }
        }
        stat.decode_res = res;
        stat
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bases() {
        assert_eq!(SEQ_LL_BASES[35], 0x10000);
        assert_eq!(SEQ_LL_BASES[24], 48);
        assert_eq!(SEQ_ML_BASES[52], 0x10003);
        assert_eq!(SEQ_ML_BASES[42], 99);
        assert_eq!(SEQ_LL_EXTRA, SEQ_LL_EXTRA_C);
        assert_eq!(SEQ_ML_EXTRA, SEQ_ML_EXTRA_C);
    }

    /// Port of `Print_Predef` self-check: FSE_Generate of the predefined distributions must give
    /// the precomputed record tables.
    #[test]
    fn predef_tables() {
        let ll: [i16; 36] = [
            4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1,
        ];
        let of: [i16; 29] =
            [1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1];
        let ml: [i16; 53] = [
            1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
        ];
        let mut t = [0u32; 64];
        fse_generate(&mut t, &ll, 36, 6, 0);
        assert_eq!(t, PREDEF_RECORDS_LL);
        let mut t = [0u32; 32];
        fse_generate(&mut t, &of, 29, 5, 0);
        assert_eq!(t, PREDEF_RECORDS_OF);
        let mut t = [0u32; 64];
        fse_generate(&mut t, &ml, 53, 6, 3);
        assert_eq!(t, PREDEF_RECORDS_ML);
    }
}
