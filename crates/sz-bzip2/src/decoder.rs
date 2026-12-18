//! Port of 7z2606-src/CPP/7zip/Compress/BZip2Decoder.{h,cpp}, Mtf8.h (CMtf8Decoder) and the
//! parts of HuffmanDecoder.h used by the BZip2 decoder.
//!
//! The bit parser (`Base`) is the resumable state machine of the original: it works on whatever
//! input chunk `BufRead::fill_buf` returns and the decoder `consume`s exactly the bytes the
//! parser moved into its bit buffer, so no input beyond the stream end is consumed (except up
//! to a few bytes that 7-Zip also counts as processed).
//!
//! Multithreading: 7-Zip runs one "scout" thread that parses the next block while the main
//! thread does the inverse BWT. Here:
//! * with `set_decode_all_streams(true)` (whole .bz2 files) the blocks are also *parsed* in
//!   parallel: worker threads find block signatures in read-ahead input and parse + decode the
//!   blocks speculatively; the calling thread verifies each block position (see [`spec`]);
//! * otherwise the calling thread parses blocks and up to `num_threads - 1` worker threads run
//!   the inverse BWT / RLE / CRC of several blocks in parallel.
//!
//! In both modes results are written strictly in order and errors are reported in stream
//! order, so output and results are the same as in single-thread mode.

mod spec;

use std::collections::VecDeque;
use std::io::{self, BufRead, Write};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, mpsc};

use sz_core::{CoderProgress, Decoder, Result, SzError};

use crate::consts::*;

const K_NUM_TABLE_BITS: u32 = 9;
const K_OUT_BUF_SIZE: usize = 1 << 20;
const K_PROGRESS_STEP: u64 = 1 << 16;
/// 19.03: we allow additional 8 selectors to support files created by lbzip2.
const K_NUM_SELECTORS_MAX_DECODER: usize = K_NUM_SELECTORS_MAX as usize + 8;

const NB: u32 = K_MAX_HUFFMAN_LEN;
const TB: u32 = K_NUM_TABLE_BITS;
const NUM_SYMBOLS_ARR: usize = (1 << TB) + K_MAX_ALPHA_SIZE - (TB as usize + 1);

// ---------------------------------------------------------------- Huffman decoder

/// `NHuffman::CDecoder<kMaxHuffmanLen, kMaxAlphaSize, kNumTableBits>`.
#[derive(Clone)]
struct HuffDec {
    limits: [u32; (NB + 2 - TB) as usize],
    poses: [u32; (NB - TB) as usize],
    lens: [u8; 1 << TB],
    symbols: [u16; NUM_SYMBOLS_ARR],
}

impl HuffDec {
    fn new() -> Self {
        HuffDec { limits: [0; (NB + 2 - TB) as usize], poses: [0; (NB - TB) as usize], lens: [0; 1 << TB], symbols: [0; NUM_SYMBOLS_ARR] }
    }

    /// Build in k_BuildMode_Partial.
    fn build(&mut self, lens: &[u8; K_MAX_ALPHA_SIZE]) -> bool {
        let nb = NB as usize;
        let tb = TB as usize;
        let mut counts = [0u32; NB as usize + 1];
        for &l in lens.iter() {
            counts[l as usize] += 1;
        }
        let mut sum: u32 = 0;
        for c in counts.iter().take(tb + 1).skip(1) {
            sum = (sum << 1) + c;
        }
        let mut start_pos = sum;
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
        self.limits[nb + 1 - tb] = 1 << nb;
        if start_pos > (1 << nb) {
            return false;
        }
        let mut sum2 = 0usize;
        for (i, c) in counts.iter_mut().enumerate().take(tb + 1).skip(1) {
            let cnt = (*c as usize) << (tb - i);
            *c = (sum2 >> (tb - i)) as u32;
            self.lens[sum2..sum2 + cnt].fill(i as u8);
            sum2 += cnt;
        }
        for (sym, &l) in lens.iter().enumerate() {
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

    /// Decodes from `v0` (next bits in the high bits). Returns (symbol, numBits);
    /// numBits > kMaxHuffmanLen means a bad code.
    #[inline(always)]
    fn decode(&self, v0: u32) -> (u32, u32) {
        let v1 = v0 >> (32 - TB);
        if v1 >= self.limits[0] {
            let val = v0 >> (32 - NB);
            let mut num_bits = TB + 1;
            if val >= self.limits[1] {
                loop {
                    num_bits += 1;
                    if val < self.limits[(num_bits - TB) as usize] {
                        break;
                    }
                }
            }
            if num_bits > NB {
                return (0, num_bits);
            }
            let idx = (val >> (NB - num_bits)).wrapping_sub(self.poses[(num_bits - (TB + 1)) as usize]);
            (self.symbols[idx as usize] as u32, num_bits)
        } else {
            (self.symbols[v1 as usize] as u32, self.lens[v1 as usize] as u32)
        }
    }
}

// ---------------------------------------------------------------- block buffers

/// Per-block working memory: symbol counters, the T^-1 vector and the block bytes
/// (the C code keeps them in one allocation: counters[256] + tt[kBlockSizeMax] + bytes).
pub(crate) struct BlockBuf {
    counters: [u32; 256],
    tt: Vec<u32>,
    bytes: Vec<u8>,
}

impl BlockBuf {
    fn new() -> Box<Self> {
        Box::new(BlockBuf {
            counters: [0; 256],
            tt: vec![0u32; K_BLOCK_SIZE_MAX as usize],
            bytes: vec![0u8; K_BLOCK_SIZE_MAX as usize + 1],
        })
    }
}

#[derive(Clone, Copy, Default)]
struct BlockProps {
    block_size: u32,
    orig_ptr: u32,
    rand_mode: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    StreamSignature,
    BlockSignature,
    BlockStart,
    OrigBits,
    InUse,
    InUse2,
    NumTables,
    NumSelectors,
    Selectors,
    Levels,
    BlockSymbols,
    StreamFinished,
}

/// SZ_ERROR_DATA.
struct DataErr;
type SRes = std::result::Result<(), DataErr>;

/// Bit input over one chunk (CBitDecoder::_buf/_lim).
struct Chunk<'a> {
    data: &'a [u8],
    pos: usize,
}

/// `READ_BITS(res, num)`: returns `Ok(())` from the enclosing function when the chunk is
/// exhausted (the state machine resumes on the next call).
macro_rules! read_bits {
    ($s:ident, $c:ident, $num:expr) => {{
        let num: u32 = $num;
        while $s.num_bits < num {
            if $c.pos == $c.data.len() {
                return Ok(());
            }
            $s.value |= ($c.data[$c.pos] as u32) << (24 - $s.num_bits);
            $s.num_bits += 8;
            $c.pos += 1;
        }
        let r = $s.value >> (32 - num);
        $s.value <<= num;
        $s.num_bits -= num;
        r
    }};
}

/// CBase: the bit-level parser.
struct Base {
    num_bits: u32,
    value: u32,

    num_in_use: u32,
    group_index: u32,
    group_size: u32,
    run_power: u32,
    run_counter: u32,
    block_size: u32,
    block_size_max: u32,

    state: State,
    state2: u32,
    state3: u32,
    state4: u32,
    state5: u32,
    num_tables: u32,
    num_selectors: u32,

    props: BlockProps,

    mtf: [u64; 32],
    selectors: Box<[u8]>,
    huffs: Box<[HuffDec]>,
    lens: [u8; K_MAX_ALPHA_SIZE],
    temp: [u8; 10],

    crc: u32,
    combined_crc: CombinedCrc,

    is_bz: bool,
    stream_crc_error: bool,
    minor_error: bool,
    need_more_input: bool,
    decode_all_streams: bool,

    num_streams: u64,
    num_blocks: u64,
    finished_pack_size: u64,

    /// Buffer the current block's symbols are parsed into.
    blk: Option<Box<BlockBuf>>,
}

impl Base {
    fn new() -> Self {
        Base {
            num_bits: 0,
            value: 0,
            num_in_use: 0,
            group_index: 0,
            group_size: 0,
            run_power: 0,
            run_counter: 0,
            block_size: 0,
            block_size_max: 0,
            state: State::StreamSignature,
            state2: 0,
            state3: 0,
            state4: 0,
            state5: 0,
            num_tables: 0,
            num_selectors: 0,
            props: BlockProps::default(),
            mtf: [0; 32],
            selectors: vec![0u8; K_NUM_SELECTORS_MAX_DECODER].into_boxed_slice(),
            huffs: vec![HuffDec::new(); K_NUM_TABLES_MAX as usize].into_boxed_slice(),
            lens: [0; K_MAX_ALPHA_SIZE],
            temp: [0; 10],
            crc: 0,
            combined_crc: CombinedCrc::new(),
            is_bz: false,
            stream_crc_error: false,
            minor_error: false,
            need_more_input: false,
            decode_all_streams: false,
            num_streams: 0,
            num_blocks: 0,
            finished_pack_size: 0,
            blk: None,
        }
    }

    fn init_num_streams2(&mut self) {
        self.stream_crc_error = false;
        self.minor_error = false;
        self.need_more_input = false;
        self.num_streams = 0;
        self.num_blocks = 0;
        self.finished_pack_size = 0;
    }

    fn align_to_byte(&mut self) {
        let bits = self.num_bits & 7;
        self.num_bits -= bits;
        self.value <<= bits;
    }

    fn read_stream_signature2(&mut self, c: &mut Chunk) -> SRes {
        loop {
            let b = read_bits!(self, c, 8) as u8;
            if (self.state2 == 0 && b != K_AR_SIG0)
                || (self.state2 == 1 && b != K_AR_SIG1)
                || (self.state2 == 2 && b != K_AR_SIG2)
                || (self.state2 == 3 && (b <= K_AR_SIG3 || b > K_AR_SIG3 + K_BLOCK_SIZE_MULT_MAX as u8))
            {
                return Err(DataErr);
            }
            self.state2 += 1;
            if self.state2 == 4 {
                self.block_size_max = (b - K_AR_SIG3) as u32 * K_BLOCK_SIZE_STEP;
                self.combined_crc = CombinedCrc::new();
                self.state = State::BlockSignature;
                self.state2 = 0;
                return Ok(());
            }
        }
    }

    fn read_block_signature2(&mut self, c: &mut Chunk) -> SRes {
        while self.state2 < 10 {
            let b = read_bits!(self, c, 8);
            self.temp[self.state2 as usize] = b as u8;
            self.state2 += 1;
        }
        self.crc = u32::from_be_bytes([self.temp[6], self.temp[7], self.temp[8], self.temp[9]]);
        if is_block_sig(&self.temp) {
            if !self.is_bz {
                self.num_streams += 1;
            }
            self.num_blocks += 1;
            self.is_bz = true;
            self.combined_crc.update(self.crc);
            self.state = State::BlockStart;
            return Ok(());
        }
        if !is_end_sig(&self.temp) {
            return Err(DataErr);
        }
        if !self.is_bz {
            self.num_streams += 1;
        }
        self.is_bz = true;
        if self.value != 0 {
            self.minor_error = true;
        }
        self.align_to_byte();
        self.state = State::StreamFinished;
        if self.crc != self.combined_crc.digest() {
            self.stream_crc_error = true;
            return Err(DataErr);
        }
        Ok(())
    }

    fn read_block2(&mut self, c: &mut Chunk) -> SRes {
        if self.state != State::BlockSymbols {
            if self.state == State::BlockStart {
                if self.props.rand_mode != 0 {
                    self.props.rand_mode = read_bits!(self, c, 1);
                }
                self.state = State::OrigBits;
            }
            if self.state == State::OrigBits {
                self.props.orig_ptr = read_bits!(self, c, K_NUM_ORIG_BITS);
                if self.props.orig_ptr >= self.block_size_max {
                    return Err(DataErr);
                }
                self.state = State::InUse;
            }
            if self.state == State::InUse {
                self.state2 = read_bits!(self, c, 16);
                self.state = State::InUse2;
                self.state3 = 0;
                self.num_in_use = 0;
                self.mtf = [0; 32];
            }
            if self.state == State::InUse2 {
                while self.state3 < 256 {
                    if self.state2 & (0x8000u32 >> (self.state3 >> 4)) != 0 {
                        let b = read_bits!(self, c, 1);
                        if b != 0 {
                            let pos = self.num_in_use;
                            self.num_in_use += 1;
                            self.mtf[(pos >> 3) as usize] |= (self.state3 as u64) << ((pos & 7) << 3);
                        }
                    }
                    self.state3 += 1;
                }
                if self.num_in_use == 0 {
                    return Err(DataErr);
                }
                self.state = State::NumTables;
            }
            if self.state == State::NumTables {
                self.num_tables = read_bits!(self, c, K_NUM_TABLES_BITS);
                self.state = State::NumSelectors;
                if self.num_tables < K_NUM_TABLES_MIN || self.num_tables > K_NUM_TABLES_MAX {
                    return Err(DataErr);
                }
            }
            if self.state == State::NumSelectors {
                self.num_selectors = read_bits!(self, c, K_NUM_SELECTORS_BITS);
                self.state = State::Selectors;
                self.state2 = 0x543210;
                self.state3 = 0;
                self.state4 = 0;
                if self.num_selectors == 0 {
                    return Err(DataErr);
                }
            }
            if self.state == State::Selectors {
                const K_MTF_BITS: u32 = 4;
                const K_MTF_MASK: u32 = (1 << K_MTF_BITS) - 1;
                loop {
                    loop {
                        let b = read_bits!(self, c, 1);
                        if b == 0 {
                            break;
                        }
                        self.state4 += 1;
                        if self.state4 >= self.num_tables {
                            return Err(DataErr);
                        }
                    }
                    let tmp = (self.state2 >> (K_MTF_BITS * self.state4)) & K_MTF_MASK;
                    let mask = (1u32 << ((self.state4 + 1) * K_MTF_BITS)) - 1;
                    self.state4 = 0;
                    self.state2 = ((self.state2 << K_MTF_BITS) & mask) | (self.state2 & !mask) | tmp;
                    // 20.01: here we keep compatibility with bzip2-1.0.8 decoder:
                    if self.state3 < K_NUM_SELECTORS_MAX {
                        self.selectors[self.state3 as usize] = tmp as u8;
                    }
                    self.state3 += 1;
                    if self.state3 >= self.num_selectors {
                        break;
                    }
                }
                if self.num_selectors > K_NUM_SELECTORS_MAX {
                    self.num_selectors = K_NUM_SELECTORS_MAX;
                }
                self.state = State::Levels;
                self.state2 = 0;
                self.state3 = 0;
            }
            if self.state == State::Levels {
                loop {
                    if self.state3 == 0 {
                        self.state3 = read_bits!(self, c, K_NUM_LEVELS_BITS);
                        self.state4 = 0;
                        self.state5 = 0;
                    }
                    let alpha_size = self.num_in_use + 2;
                    while self.state4 < alpha_size {
                        loop {
                            if self.state3 < 1 || self.state3 > K_MAX_HUFFMAN_LEN {
                                return Err(DataErr);
                            }
                            if self.state5 == 0 {
                                let b = read_bits!(self, c, 1);
                                if b == 0 {
                                    break;
                                }
                            }
                            self.state5 = 1;
                            let b = read_bits!(self, c, 1);
                            self.state5 = 0;
                            self.state3 += 1;
                            self.state3 -= b << 1;
                        }
                        self.lens[self.state4 as usize] = self.state3 as u8;
                        self.state5 = 0;
                        self.state4 += 1;
                    }
                    // 19.03: we use non-full Build() to support lbzip2 archives.
                    for i in self.state4 as usize..K_MAX_ALPHA_SIZE {
                        self.lens[i] = 0;
                    }
                    if !self.huffs[self.state2 as usize].build(&self.lens) {
                        return Err(DataErr);
                    }
                    self.state3 = 0;
                    self.state2 += 1;
                    if self.state2 >= self.num_tables {
                        break;
                    }
                }
                self.blk.as_mut().expect("block buffer").counters = [0; 256];
                self.state = State::BlockSymbols;
                self.group_index = 0;
                self.group_size = K_GROUP_SIZE;
                self.run_power = 0;
                self.run_counter = 0;
                self.block_size = 0;
            }
            if self.state != State::BlockSymbols {
                return Err(DataErr);
            }
        }
        self.read_symbols(c)
    }

    /// The STATE_BLOCK_SYMBOLS loop of ReadBlock2 (Huffman + RLE2 + MTF).
    #[inline(never)]
    fn read_symbols(&mut self, c: &mut Chunk) -> SRes {
        let blk = self.blk.as_mut().expect("block buffer");
        let counters = &mut blk.counters;
        let bytes = &mut blk.bytes[..];
        let data = c.data;
        let mut pos = c.pos;
        let mut val = self.value;
        let mut num_bits = self.num_bits;
        let mut block_size = self.block_size;
        let mut run_counter = self.run_counter;
        let mut run_power = self.run_power;
        let mut group_size = self.group_size;
        let mut group_index = self.group_index;
        let block_size_max = self.block_size_max;
        let num_in_use = self.num_in_use;
        let num_selectors = self.num_selectors;
        let mtf = &mut self.mtf;
        let selectors = &self.selectors;
        let huffs = &self.huffs;
        let mut huf = &huffs[selectors[group_index as usize] as usize];

        macro_rules! save {
            () => {
                self.value = val;
                self.num_bits = num_bits;
                self.block_size = block_size;
                self.run_counter = run_counter;
                self.run_power = run_power;
                self.group_size = group_size;
                self.group_index = group_index;
                c.pos = pos;
            };
        }

        loop {
            if group_size == 0 {
                group_index += 1;
                if group_index >= num_selectors {
                    save!();
                    return Err(DataErr);
                }
                huf = &huffs[selectors[group_index as usize] as usize];
                group_size = K_GROUP_SIZE;
            }

            if num_bits < K_MAX_HUFFMAN_LEN && pos != data.len() {
                val |= (data[pos] as u32) << (24 - num_bits);
                num_bits += 8;
                pos += 1;
                if num_bits < K_MAX_HUFFMAN_LEN && pos != data.len() {
                    val |= (data[pos] as u32) << (24 - num_bits);
                    num_bits += 8;
                    pos += 1;
                    if num_bits < K_MAX_HUFFMAN_LEN && pos != data.len() {
                        val |= (data[pos] as u32) << (24 - num_bits);
                        num_bits += 8;
                        pos += 1;
                    }
                }
            }

            let (sym, len) = huf.decode(val);
            if len > K_MAX_HUFFMAN_LEN {
                save!();
                return Err(DataErr);
            }
            if num_bits < len {
                save!();
                return Ok(());
            }
            val <<= len;
            num_bits -= len;
            group_size -= 1;

            if sym < 2 {
                run_counter = run_counter.wrapping_add((sym + 1) << run_power);
                run_power += 1;
                if block_size_max - block_size < run_counter {
                    save!();
                    return Err(DataErr);
                }
                continue;
            }

            if run_counter != 0 {
                let b = (mtf[0] & 0xFF) as usize;
                counters[b] += run_counter;
                run_power = 0;
                bytes[block_size as usize..(block_size + run_counter) as usize].fill(b as u8);
                block_size += run_counter;
                run_counter = 0;
            }

            let sym = sym - 1;
            if sym < num_in_use {
                if block_size >= block_size_max {
                    save!();
                    return Err(DataErr);
                }
                let lim = (sym >> 3) as usize;
                let p = (sym & 7) << 3;
                let next = mtf[lim];
                let mut prev = (next >> p) & 0xFF;
                bytes[block_size as usize] = prev as u8;
                block_size += 1;
                counters[prev as usize] += 1;
                for m in mtf.iter_mut().take(lim) {
                    let n0 = *m;
                    *m = (n0 << 8) | prev;
                    prev = n0 >> 56;
                }
                let mask = (0x100u64 << p).wrapping_sub(1);
                mtf[lim] = (next & !mask) | (((next << 8) | prev) & mask);
                continue;
            }
            if sym != num_in_use {
                save!();
                return Err(DataErr);
            }
            break;
        }

        // additional item that is read in DecodeBlock1 for prefetching
        bytes[block_size as usize] = 0;
        save!();
        self.props.block_size = block_size;
        self.state = State::BlockSignature;
        self.state2 = 0;
        if self.props.orig_ptr < self.props.block_size { Ok(()) } else { Err(DataErr) }
    }
}

// ---------------------------------------------------------------- inverse BWT

/// DecodeBlock1: computes the T^(-1) vector.
fn decode_block1(blk: &mut BlockBuf, block_size: u32) {
    let mut sum = 0u32;
    for c in blk.counters.iter_mut() {
        let v = *c;
        *c = sum;
        sum += v;
    }
    let counters = &mut blk.counters;
    let tt = &mut blk.tt[..];
    let bytes = &blk.bytes[..=block_size as usize];
    let mut c = bytes[0] as usize;
    for i in 0..block_size as usize {
        let c1 = c;
        let pos = counters[c1] as usize;
        c = bytes[i + 1] as usize;
        counters[c1] = pos as u32 + 1;
        tt[pos] = ((i as u32) << 8) | bytes[pos] as u32;
    }
}

/// CSpecState: inverse BWT walk + RLE1 decoding + block CRC.
struct SpecState {
    t_pos: u32,
    prev_byte: u32,
    reps: i32,
    crc: BZip2Crc,
    block_size: u32,
    rand_to_go: i32,
    rand_index: u32,
}

impl SpecState {
    fn init(tt: &[u32], block_size: u32, orig_ptr: u32, rand_mode: u32) -> Self {
        let t_pos = tt[(tt[orig_ptr as usize] >> 8) as usize];
        let mut s = SpecState { t_pos, prev_byte: t_pos & 0xFF, reps: 0, crc: BZip2Crc::new(), block_size, rand_to_go: -1, rand_index: 0 };
        if rand_mode != 0 {
            s.rand_index = 1;
            s.rand_to_go = K_RAND_NUMS[0] as i32 - 2;
        }
        s
    }

    fn finished(&self) -> bool {
        self.reps <= 0 && self.block_size == 0
    }

    #[inline(always)]
    fn rand_step(&mut self, b: &mut u32) {
        if self.rand_to_go >= 0 {
            if self.rand_to_go == 0 {
                *b ^= 1;
                self.rand_to_go = K_RAND_NUMS[self.rand_index as usize] as i32;
                self.rand_index += 1;
                self.rand_index &= 0x1FF;
            }
            self.rand_to_go -= 1;
        }
    }

    /// Fills `out` as far as possible; returns the number of bytes written.
    #[inline(never)]
    fn decode(&mut self, tt: &[u32], out: &mut [u8]) -> usize {
        let lim = out.len();
        if lim == 0 {
            return 0;
        }
        let mut d = 0usize;
        let mut prev_byte = self.prev_byte;
        let mut reps = self.reps;
        let mut crc = self.crc;

        while reps > 0 {
            reps -= 1;
            out[d] = prev_byte as u8;
            d += 1;
            crc.update_byte(prev_byte as u8);
            if d == lim {
                break;
            }
        }

        let mut t_pos = self.t_pos;
        let mut block_size = self.block_size;
        const REP: i32 = K_RLE_MODE_REP_SIZE as i32;

        if d != lim && block_size != 0 {
            if self.rand_to_go < 0 {
                // fast path: not randomised
                loop {
                    let b = t_pos & 0xFF;
                    t_pos = tt[(t_pos >> 8) as usize];
                    block_size -= 1;
                    if reps != -REP {
                        if b != prev_byte {
                            reps = 0;
                        }
                        reps -= 1;
                        prev_byte = b;
                        out[d] = b as u8;
                        d += 1;
                        crc.update_byte(b as u8);
                        if d == lim || block_size == 0 {
                            break;
                        }
                        continue;
                    }
                    reps = b as i32;
                    while reps != 0 {
                        reps -= 1;
                        out[d] = prev_byte as u8;
                        d += 1;
                        crc.update_byte(prev_byte as u8);
                        if d == lim {
                            break;
                        }
                    }
                    if d == lim || block_size == 0 {
                        break;
                    }
                }
            } else {
                loop {
                    let mut b = t_pos & 0xFF;
                    t_pos = tt[(t_pos >> 8) as usize];
                    block_size -= 1;
                    self.rand_step(&mut b);
                    if reps != -REP {
                        if b != prev_byte {
                            reps = 0;
                        }
                        reps -= 1;
                        prev_byte = b;
                        out[d] = b as u8;
                        d += 1;
                        crc.update_byte(b as u8);
                        if d == lim || block_size == 0 {
                            break;
                        }
                        continue;
                    }
                    reps = b as i32;
                    while reps != 0 {
                        reps -= 1;
                        out[d] = prev_byte as u8;
                        d += 1;
                        crc.update_byte(prev_byte as u8);
                        if d == lim {
                            break;
                        }
                    }
                    if d == lim || block_size == 0 {
                        break;
                    }
                }
            }
        }

        if block_size == 1 && reps == -REP {
            let mut b = t_pos & 0xFF;
            t_pos = tt[(t_pos >> 8) as usize];
            block_size -= 1;
            self.rand_step(&mut b);
            reps = b as i32;
        }

        self.t_pos = t_pos;
        self.prev_byte = prev_byte;
        self.reps = reps;
        self.crc = crc;
        self.block_size = block_size;
        d
    }
}

// ---------------------------------------------------------------- MT jobs

struct Job {
    blk: Box<BlockBuf>,
    props: BlockProps,
    out: Vec<u8>,
    result: mpsc::SyncSender<JobDone>,
}

struct JobDone {
    blk: Option<Box<BlockBuf>>,
    out: Vec<u8>,
    crc: u32,
}

/// Decodes a parsed block (inverse BWT + RLE) into `out`; returns the block CRC.
fn decode_block_to_vec(blk: &mut BlockBuf, props: BlockProps, out: &mut Vec<u8>) -> u32 {
    decode_block1(blk, props.block_size);
    let mut spec = SpecState::init(&blk.tt, props.block_size, props.orig_ptr, props.rand_mode);
    out.clear();
    let mut len = 0usize;
    let mut cap = (props.block_size as usize + (props.block_size as usize >> 2)).max(1 << 16);
    loop {
        if out.len() < cap {
            out.resize(cap, 0);
        }
        let n = spec.decode(&blk.tt, &mut out[len..]);
        len += n;
        if spec.finished() {
            break;
        }
        cap *= 2;
    }
    out.truncate(len);
    spec.crc.digest()
}

fn run_job(mut job: Job) {
    let crc = decode_block_to_vec(&mut job.blk, job.props, &mut job.out);
    let _ = job.result.send(JobDone { blk: Some(job.blk), out: job.out, crc });
}

enum PendingData {
    Rx(mpsc::Receiver<JobDone>),
    Ready(JobDone),
}

/// Parser counters at the time a block is handed to the MT queue: the single-thread decoder
/// stops at this point if the block fails, so they are restored when it does.
#[derive(Clone, Copy)]
struct Snap {
    num_streams: u64,
    num_blocks: u64,
    finished_pack_size: u64,
    in_consumed: u64,
    num_bits: u32,
    is_bz: bool,
    minor_error: bool,
    stream_crc_error: bool,
    need_more_input: bool,
}

/// An in-flight block in MT mode.
struct Pending {
    data: PendingData,
    snap: Snap,
    crc: u32,
    /// `nextRes` at the time the block was submitted (used if the output limit cuts it).
    next_res: HRes,
}

/// Ok(true) = S_OK, Ok(false) = S_FALSE.
type HRes = Result<bool>;

fn clone_hres(r: &HRes) -> HRes {
    match r {
        Ok(b) => Ok(*b),
        Err(e) => Err(clone_err(e)),
    }
}

fn clone_err(e: &SzError) -> SzError {
    match e {
        SzError::Io(io) => SzError::Io(io::Error::new(io.kind(), io.to_string())),
        SzError::Unsupported(s) => SzError::Unsupported(s.clone()),
        SzError::Data(s) => SzError::Data(s.clone()),
        SzError::Crc => SzError::Crc,
        SzError::WrongPassword => SzError::WrongPassword,
        SzError::UnexpectedEnd => SzError::UnexpectedEnd,
        SzError::NotArchive => SzError::NotArchive,
        SzError::Headers(s) => SzError::Headers(s.clone()),
        SzError::Aborted => SzError::Aborted,
        SzError::InvalidArg(s) => SzError::InvalidArg(s.clone()),
        SzError::OutOfMemory => SzError::OutOfMemory,
        SzError::Other(s) => SzError::Other(s.clone()),
    }
}

// ---------------------------------------------------------------- decoder

/// BZip2 decoder (`NCompress::NBZip2::CDecoder`).
///
/// `decode` errors: `SzError::Crc` (block or stream CRC mismatch), `SzError::UnexpectedEnd`
/// (input ended inside a stream: `need_more_input()`), `SzError::Data` (anything else,
/// including — with `set_decode_all_streams(true)` — data after the last stream that is not a
/// bzip2 stream; check `is_bz()` / `finished_pack_size()` as Bz2Handler.cpp does).
pub struct BZip2Decoder {
    base: Base,
    num_threads: u32,
    finish_mode: bool,

    out_size: Option<u64>,
    out_pos_total: u64,
    out_written: u64,
    out_buf: Vec<u8>,
    out_pos: usize,

    in_consumed: u64,

    calced_block_crc: u32,
    block_finished: bool,
    block_crc_error: bool,

    // blocks travel between the pool, the decoder and the MT jobs as Box<BlockBuf>
    #[allow(clippy::vec_box)]
    free_blocks: Vec<Box<BlockBuf>>,
    free_outs: spec::OutPool,
}

impl Default for BZip2Decoder {
    fn default() -> Self {
        Self::new()
    }
}

/// Reads the next input chunk, retrying on `Interrupted`.
fn fill(inp: &mut dyn BufRead) -> io::Result<&[u8]> {
    loop {
        match inp.fill_buf() {
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    inp.fill_buf()
}

impl BZip2Decoder {
    pub fn new() -> Self {
        BZip2Decoder {
            base: Base::new(),
            num_threads: 1,
            finish_mode: false,
            out_size: None,
            out_pos_total: 0,
            out_written: 0,
            out_buf: Vec::new(),
            out_pos: 0,
            in_consumed: 0,
            calced_block_crc: 0,
            block_finished: false,
            block_crc_error: false,
            free_blocks: Vec::new(),
            free_outs: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Decode concatenated bzip2 streams (`Base.DecodeAllStreams`, used for .bz2 files).
    pub fn set_decode_all_streams(&mut self, v: bool) {
        self.base.decode_all_streams = v;
    }

    /// Number of threads (ICompressSetCoderMt). `> 1` enables multithreaded block decoding.
    ///
    /// With `set_decode_all_streams(true)` and more than one thread, the decoder reads its input
    /// ahead in large segments to parse blocks in parallel, so it may consume bytes of the input
    /// after the end of the last stream (trailing data). `input_processed_size()`,
    /// `finished_pack_size()` and `in_processed()` still report the exact stream positions.
    pub fn set_num_threads(&mut self, n: u32) {
        self.num_threads = n.max(1);
    }

    /// Streams seen by the last decode (`Base.NumStreams`).
    pub fn num_streams(&self) -> u64 {
        self.base.num_streams
    }
    /// Blocks seen by the last decode (`GetNumBlocks`).
    pub fn num_blocks(&self) -> u64 {
        self.base.num_blocks
    }
    /// `Base.IsBz`: the current position started a bzip2 stream (false after trailing junk).
    pub fn is_bz(&self) -> bool {
        self.base.is_bz
    }
    /// Block or stream CRC error (`GetCrcError`).
    pub fn crc_error(&self) -> bool {
        self.block_crc_error || self.base.stream_crc_error
    }
    /// Non-zero padding bits after the end-of-stream marker (`Base.MinorError`).
    pub fn minor_error(&self) -> bool {
        self.base.minor_error
    }
    /// Input ended inside a stream (`Base.NeedMoreInput`).
    pub fn need_more_input(&self) -> bool {
        self.base.need_more_input
    }
    /// Input position after the last finished stream (`Base.FinishedPackSize`).
    pub fn finished_pack_size(&self) -> u64 {
        self.base.finished_pack_size
    }
    /// Input bytes moved into the bit decoder (`GetInputProcessedSize`). Equal to the bytes
    /// consumed from the `BufRead`.
    pub fn input_processed_size(&self) -> u64 {
        self.in_consumed
    }
    /// Unpacked bytes produced (`GetOutProcessedSize`).
    pub fn out_processed_size(&self) -> u64 {
        self.out_written + self.out_pos as u64
    }

    fn in_stream_size(&self) -> u64 {
        self.in_consumed - (self.base.num_bits >> 3) as u64
    }

    fn start_new_stream(&mut self) {
        self.base.state = State::StreamSignature;
        self.base.state2 = 0;
        self.base.is_bz = false;
    }

    fn read_stream_signature(&mut self, inp: &mut dyn BufRead) -> HRes {
        loop {
            let chunk = fill(inp)?;
            let finished = chunk.is_empty();
            let mut c = Chunk { data: chunk, pos: 0 };
            let r = self.base.read_stream_signature2(&mut c);
            let used = c.pos;
            inp.consume(used);
            self.in_consumed += used as u64;
            if r.is_err() {
                return Ok(false);
            }
            if self.base.state == State::BlockSignature {
                return Ok(true);
            }
            if finished {
                self.base.need_more_input = true;
                return Ok(false);
            }
        }
    }

    fn start_read(&mut self, inp: &mut dyn BufRead) -> HRes {
        self.start_new_stream();
        self.read_stream_signature(inp)
    }

    fn read_block_signature(&mut self, inp: &mut dyn BufRead) -> HRes {
        loop {
            let chunk = fill(inp)?;
            let finished = chunk.is_empty();
            let mut c = Chunk { data: chunk, pos: 0 };
            let r = self.base.read_block_signature2(&mut c);
            let used = c.pos;
            inp.consume(used);
            self.in_consumed += used as u64;
            if self.base.state == State::StreamFinished {
                self.base.finished_pack_size = self.in_consumed;
            }
            if r.is_err() {
                return Ok(false);
            }
            if self.base.state != State::BlockSignature {
                return Ok(true);
            }
            if finished {
                self.base.need_more_input = true;
                return Ok(false);
            }
        }
    }

    fn read_block(&mut self, inp: &mut dyn BufRead) -> HRes {
        if self.base.blk.is_none() {
            self.base.blk = Some(self.free_blocks.pop().unwrap_or_else(BlockBuf::new));
        }
        loop {
            let chunk = fill(inp)?;
            let finished = chunk.is_empty();
            let mut c = Chunk { data: chunk, pos: 0 };
            let r = self.base.read_block2(&mut c);
            let used = c.pos;
            inp.consume(used);
            self.in_consumed += used as u64;
            if r.is_err() {
                return Ok(false);
            }
            if self.base.state == State::BlockSignature {
                return Ok(true);
            }
            if finished {
                self.base.need_more_input = true;
                return Ok(false);
            }
        }
    }

    fn flush(&mut self, out: &mut dyn Write) -> Result<()> {
        if self.out_pos != 0 {
            out.write_all(&self.out_buf[..self.out_pos])?;
        }
        self.out_written += self.out_pos as u64;
        self.out_pos = 0;
        Ok(())
    }

    /// DecodeBlock (single-thread path): inverse BWT into the 1 MiB output buffer.
    fn decode_block(&mut self, props: BlockProps, out: &mut dyn Write) -> HRes {
        self.calced_block_crc = 0;
        self.block_finished = false;
        if self.out_buf.len() < K_OUT_BUF_SIZE {
            self.out_buf.resize(K_OUT_BUF_SIZE, 0);
        }
        let blk = self.base.blk.as_mut().expect("block buffer");
        decode_block1(blk, props.block_size);
        let mut spec = SpecState::init(&blk.tt, props.block_size, props.orig_ptr, props.rand_mode);
        loop {
            let mut size = K_OUT_BUF_SIZE - self.out_pos;
            if let Some(os) = self.out_size {
                let rem = os - self.out_pos_total;
                if size as u64 >= rem {
                    size = rem as usize;
                    if size == 0 {
                        return Ok(!self.finish_mode);
                    }
                }
            }
            let tt = &self.base.blk.as_ref().expect("block buffer").tt;
            let processed = spec.decode(tt, &mut self.out_buf[self.out_pos..self.out_pos + size]);
            self.out_pos_total += processed as u64;
            self.out_pos += processed;
            if processed >= size {
                self.flush(out)?;
            }
            if spec.finished() {
                self.block_finished = true;
                self.calced_block_crc = spec.crc.digest();
                return Ok(true);
            }
        }
    }

    fn snap(&self) -> Snap {
        let b = &self.base;
        Snap {
            num_streams: b.num_streams,
            num_blocks: b.num_blocks,
            finished_pack_size: b.finished_pack_size,
            in_consumed: self.in_consumed,
            num_bits: b.num_bits,
            is_bz: b.is_bz,
            minor_error: b.minor_error,
            stream_crc_error: b.stream_crc_error,
            need_more_input: b.need_more_input,
        }
    }

    fn restore(&mut self, s: Snap) {
        let b = &mut self.base;
        b.num_streams = s.num_streams;
        b.num_blocks = s.num_blocks;
        b.finished_pack_size = s.finished_pack_size;
        self.in_consumed = s.in_consumed;
        b.num_bits = s.num_bits;
        b.is_bz = s.is_bz;
        b.minor_error = s.minor_error;
        b.stream_crc_error = s.stream_crc_error;
        b.need_more_input = s.need_more_input;
    }

    /// Writes a finished MT block. Returns `None` to continue or the result to return (then the
    /// parser counters are reset to where the single-thread decoder would have stopped).
    fn finish_pending(&mut self, p: Pending, out: &mut dyn Write) -> Option<HRes> {
        let snap = p.snap;
        let r = self.finish_pending2(p, out);
        if r.is_some() {
            self.restore(snap);
        }
        r
    }

    fn finish_pending2(&mut self, p: Pending, out: &mut dyn Write) -> Option<HRes> {
        let done = match p.data {
            PendingData::Ready(d) => d,
            PendingData::Rx(rx) => match rx.recv() {
                Ok(d) => d,
                Err(_) => return Some(Err(SzError::Other("bzip2 worker thread failed".into()))),
            },
        };
        let mut n = done.out.len();
        let mut finished = true;
        if let Some(os) = self.out_size {
            let rem = os - self.out_pos_total;
            if n as u64 > rem {
                n = rem as usize;
                finished = false;
            }
        }
        let wr = if n != 0 { out.write_all(&done.out[..n]) } else { Ok(()) };
        self.out_pos_total += n as u64;
        self.out_written += n as u64;
        if let Some(b) = done.blk {
            self.free_blocks.push(b);
        }
        if let Ok(mut p) = self.free_outs.lock()
            && p.len() < 64
        {
            p.push(done.out);
        }
        if let Err(e) = wr {
            return Some(Err(e.into()));
        }
        if !finished {
            if self.finish_mode {
                return Some(Ok(false));
            }
            return Some(p.next_res);
        }
        if done.crc != p.crc {
            self.block_crc_error = true;
            return Some(Ok(false));
        }
        None
    }

    fn drain(&mut self, queue: &mut VecDeque<Pending>, out: &mut dyn Write) -> Option<HRes> {
        while let Some(p) = queue.pop_front() {
            if let Some(r) = self.finish_pending(p, out) {
                return Some(r);
            }
        }
        None
    }

    /// DecodeStreams.
    fn decode_streams(&mut self, inp: &mut dyn BufRead, out: &mut dyn Write, progress: Option<&dyn CoderProgress>) -> HRes {
        if self.num_threads <= 1 {
            let mut plain = PlainIn(inp);
            if !self.start_read(&mut plain)? {
                return Ok(false);
            }
            return self.decode_loop(&mut plain, out, progress, None);
        }
        // whole-file mode: parse blocks in parallel (the decoder may read past the last stream)
        let spec_mode = self.base.decode_all_streams;
        let num_workers = if spec_mode { self.num_threads as usize } else { (self.num_threads - 1) as usize };
        let pool = self.free_outs.clone();
        let stop = Arc::new(AtomicBool::new(false));
        std::thread::scope(|scope| {
            let (job_tx, job_rx) = mpsc::channel::<spec::WorkJob>();
            let job_rx = Arc::new(Mutex::new(job_rx));
            let (msg_tx, msg_rx) = mpsc::channel::<spec::WorkerMsg>();
            let mut spawned = 0usize;
            let mut spawn_workers = |n: usize| {
                while spawned < n {
                    let rx = job_rx.clone();
                    let msgs = spec_mode.then(|| msg_tx.clone());
                    let (pool, stop) = (pool.clone(), stop.clone());
                    scope.spawn(move || spec::worker_loop(rx, msgs, pool, stop));
                    spawned += 1;
                }
            };
            let r = if spec_mode {
                spawn_workers(num_workers);
                let mut minp = spec::MtInput::new(inp, num_workers, job_tx.clone(), msg_rx, pool.clone());
                let mut ctx = MtCtx { job_tx: Some(job_tx), queue: VecDeque::new(), started: true, num_workers, spawn: &mut spawn_workers };
                let r = match self.start_read(&mut minp) {
                    Ok(true) => self.decode_loop(&mut minp, out, progress, Some(&mut ctx)),
                    other => other,
                };
                stop.store(true, std::sync::atomic::Ordering::Relaxed);
                ctx.queue.clear();
                ctx.job_tx = None;
                drop(minp); // workers exit when all job senders are gone
                r
            } else {
                drop(msg_rx);
                let mut plain = PlainIn(inp);
                match self.start_read(&mut plain) {
                    Ok(true) => {
                        let mut ctx =
                            MtCtx { job_tx: Some(job_tx), queue: VecDeque::new(), started: false, num_workers, spawn: &mut spawn_workers };
                        let r = self.decode_loop(&mut plain, out, progress, Some(&mut ctx));
                        ctx.queue.clear();
                        ctx.job_tx = None; // workers exit
                        r
                    }
                    other => other,
                }
            };
            drop(msg_tx);
            r
        })
    }

    /// Takes the speculatively decoded block for the block whose signature the parser has just
    /// read, if there is a valid one, and moves the input past it. Returns `Ok(None)` if the
    /// block must be parsed sequentially.
    fn adopt_spec(&mut self, inp: &mut dyn BlockSource, crc: u32) -> Result<Option<(BlockProps, JobDone)>> {
        let start_bit = self.in_consumed * 8 - self.base.num_bits as u64;
        if start_bit < 80 {
            return Ok(None);
        }
        let Some(sd) = inp.take_spec(start_bit - 80) else { return Ok(None) };
        let m = self.base.block_size_max;
        // parsed with the largest block size: the same parse is valid for this stream iff
        // the block fits its limit (otherwise the sequential parser reports the error)
        if sd.props.block_size > m || sd.props.orig_ptr >= m || sd.stored_crc != crc || sd.end_bit <= start_bit {
            return Ok(None);
        }
        let q = sd.end_bit.div_ceil(8);
        let r = (sd.end_bit & 7) as u32;
        if r != 0 {
            inp.skip_to(q - 1);
            let b = match fill(&mut *inp)?.first() {
                Some(&b) => b,
                None => return Err(SzError::Other("E_FAIL".into())),
            };
            inp.consume(1);
            self.base.value = ((b as u32) << 24) << r;
            self.base.num_bits = 8 - r;
        } else {
            inp.skip_to(q);
            self.base.value = 0;
            self.base.num_bits = 0;
        }
        self.in_consumed = q;
        self.base.props = sd.props;
        self.base.state = State::BlockSignature;
        self.base.state2 = 0;
        Ok(Some((sd.props, JobDone { blk: None, out: sd.out, crc: sd.crc })))
    }

    /// The main loop of DecodeStreams. With `mt == None` this is the single-thread code of
    /// 7-Zip; with `mt` blocks are handed to worker threads once a second block is seen.
    fn decode_loop(
        &mut self,
        inp: &mut dyn BlockSource,
        out: &mut dyn Write,
        progress: Option<&dyn CoderProgress>,
        mut mt: Option<&mut MtCtx>,
    ) -> HRes {
        let mut ready: Option<JobDone> = None;
        let mut in_prev: u64 = 0;
        let mut out_prev: u64 = 0;
        let mut was_finished = false;
        let mut crc: u32 = 0;
        let mut next_crc: u32 = 0;
        let mut next_res: HRes = Ok(true);
        let mut pack_pos: u64 = 0;
        let mut props = BlockProps::default();

        macro_rules! ret {
            ($e:expr) => {{
                let r: HRes = $e;
                if let Some(ctx) = mt.as_deref_mut() {
                    if let Some(r2) = self.drain(&mut ctx.queue, out) {
                        return r2;
                    }
                }
                return r;
            }};
        }

        loop {
            if let Some(p) = progress {
                let out_cur = self.out_processed_size();
                if pack_pos - in_prev >= K_PROGRESS_STEP || out_cur - out_prev >= K_PROGRESS_STEP {
                    if let Err(e) = p.progress(pack_pos, out_cur) {
                        ret!(Err(e));
                    }
                    in_prev = pack_pos;
                    out_prev = out_cur;
                }
            }

            if props.block_size == 0 && (was_finished || !matches!(next_res, Ok(true))) {
                ret!(clone_hres(&next_res));
            }

            if !was_finished && self.base.state == State::BlockSignature {
                next_res = self.read_block_signature(inp);
                next_crc = self.base.crc;
                pack_pos = self.in_consumed;
                was_finished = true;
                if !matches!(next_res, Ok(true)) {
                    continue;
                }
                if self.base.state == State::StreamFinished {
                    if !self.base.decode_all_streams {
                        was_finished = true;
                        continue;
                    }
                    next_res = self.start_read(inp);
                    if self.base.need_more_input {
                        if self.base.state2 == 0 {
                            self.base.need_more_input = false;
                        }
                        was_finished = true;
                        next_res = Ok(true);
                        continue;
                    }
                    if !matches!(next_res, Ok(true)) {
                        continue;
                    }
                    was_finished = false;
                    continue;
                }
                was_finished = false;
            }

            if props.block_size == 0 {
                crc = next_crc;
                if self.base.state != State::BlockStart {
                    ret!(Err(SzError::Other("E_FAIL".into())));
                }
                if mt.is_some() {
                    match self.adopt_spec(inp, crc) {
                        Ok(Some((p, done))) => {
                            props = p;
                            ready = Some(done);
                            continue;
                        }
                        Ok(None) => {}
                        Err(e) => ret!(Err(e)),
                    }
                }
                self.base.props.rand_mode = 1;
                match self.read_block(inp) {
                    Ok(true) => {}
                    other => ret!(other),
                }
                props = self.base.props;
                continue;
            }

            // decode block `props`
            let use_mt = match mt.as_deref_mut() {
                Some(ctx) => {
                    if !ctx.started && !was_finished && matches!(next_res, Ok(true)) {
                        // there is a next block: start multithreading
                        (ctx.spawn)(ctx.num_workers);
                        ctx.started = true;
                    }
                    ctx.started
                }
                None => false,
            };
            if use_mt {
                let ctx = mt.as_deref_mut().unwrap();
                // keep at most num_workers + 1 blocks in flight
                while ctx.queue.len() > ctx.num_workers {
                    let p = ctx.queue.pop_front().unwrap();
                    if let Some(r) = self.finish_pending(p, out) {
                        return r;
                    }
                }
                if let Some(done) = ready.take() {
                    let snap = self.snap();
                    ctx.queue.push_back(Pending { data: PendingData::Ready(done), snap, crc, next_res: clone_hres(&next_res) });
                    props.block_size = 0;
                    continue;
                }
                let blk = self.base.blk.take().expect("block buffer");
                let (tx, rx) = mpsc::sync_channel(1);
                let out_vec = self.free_outs.lock().ok().and_then(|mut p| p.pop()).unwrap_or_default();
                let job = Job { blk, props, out: out_vec, result: tx };
                ctx.job_tx.as_ref().unwrap().send(spec::WorkJob::Bwt(job)).map_err(|_| SzError::Other("bzip2 worker failed".into()))?;
                let snap = self.snap();
                ctx.queue.push_back(Pending { data: PendingData::Rx(rx), snap, crc, next_res: clone_hres(&next_res) });
                props.block_size = 0;
                continue;
            }

            match self.decode_block(props, out) {
                Ok(true) => {}
                other => ret!(other),
            }
            if !self.block_finished {
                ret!(clone_hres(&next_res));
            }
            props.block_size = 0;
            if self.calced_block_crc != crc {
                self.block_crc_error = true;
                ret!(Ok(false));
            }
        }
    }
}

/// The decoder's input: a plain `BufRead`, or the read-ahead input of the parallel parser.
trait BlockSource: BufRead {
    /// Speculative result for the block whose signature starts at absolute bit `_pos`.
    fn take_spec(&mut self, _pos: u64) -> Option<spec::SpecDone> {
        None
    }
    /// Moves the input position forward to the absolute byte offset `_pos`.
    fn skip_to(&mut self, _pos: u64) {}
}

struct PlainIn<'a>(&'a mut dyn BufRead);

impl io::Read for PlainIn<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl BufRead for PlainIn<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.0.fill_buf()
    }
    fn consume(&mut self, amt: usize) {
        self.0.consume(amt)
    }
}

impl BlockSource for PlainIn<'_> {}

impl BlockSource for spec::MtInput<'_> {
    fn take_spec(&mut self, pos: u64) -> Option<spec::SpecDone> {
        spec::MtInput::take_spec(self, pos)
    }
    fn skip_to(&mut self, pos: u64) {
        spec::MtInput::skip_to(self, pos)
    }
}

struct MtCtx<'a> {
    job_tx: Option<mpsc::Sender<spec::WorkJob>>,
    queue: VecDeque<Pending>,
    started: bool,
    num_workers: usize,
    spawn: &'a mut dyn FnMut(usize),
}

impl Decoder for BZip2Decoder {
    fn set_finish_mode(&mut self, finish: bool) {
        self.finish_mode = finish;
    }

    fn decode(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        // InitOutSize
        self.out_pos_total = 0;
        self.out_size = out_size;
        self.block_crc_error = false;
        self.base.init_num_streams2();
        // InitInputBuffer
        self.in_consumed = 0;
        self.base.num_bits = 0;
        self.base.value = 0;
        self.out_written = 0;
        self.out_pos = 0;

        let res = self.decode_streams(input, output, progress);
        let fr = self.flush(output);
        match res {
            Ok(true) => fr,
            Ok(false) => {
                if self.crc_error() {
                    Err(SzError::Crc)
                } else if self.base.need_more_input {
                    Err(SzError::UnexpectedEnd)
                } else {
                    Err(SzError::Data(String::new()))
                }
            }
            Err(e) => Err(e),
        }
    }

    fn in_processed(&self) -> Option<u64> {
        Some(self.in_stream_size())
    }
}
