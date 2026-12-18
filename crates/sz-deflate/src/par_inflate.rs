//! Parallel Inflate of a single Deflate stream (new in RustyZip, not in 7-Zip).
//!
//! The technique of pugz and rapidgzip. The compressed stream is cut into pieces of `piece`
//! bytes. A worker searches its piece for the first plausible block start (a dynamic Huffman
//! header that parses into complete codes, or a stored block whose LEN/NLEN match), then decodes
//! from there without knowing the 32 KiB of output that precede it: a back-reference into that
//! unknown window yields a marker symbol (`MARKER + k`, `k` = window index) instead of a byte.
//! A worker stops at the first block boundary at or after the end of its piece.
//!
//! One driver thread walks the stream in order. When the boundary it is at is where a worker's
//! piece starts, it replaces that piece's markers with bytes from the real window and emits the
//! piece. Anywhere else (no plausible start found, a false start, a worker that stopped early)
//! it decodes sequentially up to the next piece start. So every emitted byte comes from an
//! in-order chain of blocks, and a wrong guess only costs speed.
//!
//! The driver never emits more than `out_limit` bytes and reports any problem (data error,
//! input ending before the final block, output limit) as [`ParInflateEnd::Failed`] with the
//! number of bytes emitted, which are a correct prefix of the stream's output. The caller can
//! then rerun its usual decoder and skip that prefix, to get its exact error behaviour.

use crate::consts::*;
use crate::decoder::DeflateDecoder;
use crate::huffman::*;
use std::collections::BTreeMap;
use std::sync::{Condvar, Mutex};
use sz_core::{CoderProgress, Result};
use sz_hash::crc32::{crc32_combine, crc32_update};

/// Deflate window.
const WINDOW: usize = 1 << 15;
/// Marker for window byte `k` (0 = oldest) is `MARKER + k`; literals are < 256.
const MARKER: u16 = 256;
/// Below this compressed size the sequential decoder is used.
pub const MIN_PACK_SIZE: u64 = 4 << 20;

/// Tuning of [`inflate_parallel_with`].
#[derive(Clone, Copy, Debug)]
pub struct ParInflateParams {
    /// Compressed bytes per piece.
    pub piece: u64,
    /// Compressed bytes a worker may read past the end of its piece to reach a block boundary.
    pub margin: u64,
    /// A worker stops (at a block boundary) once its piece produced this many symbols.
    pub piece_out_cap: usize,
    /// Compressed bytes the driver reads at a time when decoding sequentially.
    pub seq_read: usize,
    /// Pieces kept in flight per worker.
    pub lookahead_per_worker: usize,
    /// Most symbols one block may add to a buffer: a longer block (a decompression bomb, or an
    /// unusual encoder) makes a worker give up its piece and the driver hand over to the
    /// streaming decoder (`Failed`), so memory stays bounded. zlib blocks stay below 4 MiB.
    pub max_block_out: usize,
    /// Total bytes of finished pieces waiting for the driver before workers pause.
    pub mem_budget: usize,
    /// Largest compressed read of the driver (one block that does not fit fails).
    pub max_seq_read: usize,
}

impl Default for ParInflateParams {
    fn default() -> Self {
        ParInflateParams {
            piece: 1 << 20,
            margin: 1 << 20,
            piece_out_cap: 8 << 20,
            seq_read: 4 << 20,
            lookahead_per_worker: 2,
            max_block_out: 8 << 20,
            mem_budget: 256 << 20,
            max_seq_read: 64 << 20,
        }
    }
}

/// How [`inflate_parallel`] ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParInflateEnd {
    /// The final block was decoded. `in_size` = bytes up to the end of the final block.
    /// `pieces` = worker pieces used (the rest was decoded in order by the driver).
    Done { in_size: u64, out_size: u64, crc32: u32, pieces: u64 },
    /// The stream could not be decoded to its end; `written` bytes (a correct prefix of the
    /// output) were passed to the sink.
    Failed { written: u64 },
}

// ---------------------------------------------------------------------------------------------
// Bit input over a slice

struct Bits<'a> {
    data: &'a [u8],
    /// Next byte to load (may run past `data.len()`: missing bytes read as zero).
    pos: usize,
    buf: u64,
    cnt: u32,
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8], bit: u64) -> Self {
        let mut b = Bits { data, pos: (bit / 8) as usize, buf: 0, cnt: 0 };
        let r = (bit % 8) as u32;
        if r != 0 {
            b.refill();
            b.consume(r);
        }
        b
    }

    /// Ensures at least 56 bits in `buf`.
    #[inline(always)]
    fn refill(&mut self) {
        if let Some(w) = self.data.get(self.pos..self.pos + 8) {
            let w = u64::from_le_bytes(w.try_into().unwrap());
            self.buf |= w << self.cnt;
            self.pos += ((63 - self.cnt) >> 3) as usize;
            self.cnt |= 56;
        } else {
            self.refill_slow();
        }
    }

    #[cold]
    fn refill_slow(&mut self) {
        while self.cnt <= 56 {
            let b = self.data.get(self.pos).copied().unwrap_or(0);
            self.buf |= (b as u64) << self.cnt;
            self.pos += 1;
            self.cnt += 8;
        }
    }

    /// Bits consumed so far, relative to the start of `data`.
    #[inline]
    fn bit_pos(&self) -> u64 {
        self.pos as u64 * 8 - self.cnt as u64
    }

    /// Bits used beyond the end of `data`.
    #[inline]
    fn overrun(&self) -> bool {
        self.bit_pos() > self.data.len() as u64 * 8
    }

    #[inline(always)]
    fn consume(&mut self, n: u32) {
        debug_assert!(n <= self.cnt);
        self.buf >>= n;
        self.cnt -= n;
    }

    /// Takes `n <= 16` bits, refilling if needed.
    #[inline(always)]
    fn take(&mut self, n: u32) -> u32 {
        if self.cnt < n {
            self.refill();
        }
        let v = (self.buf & ((1u64 << n) - 1)) as u32;
        self.consume(n);
        v
    }

    #[inline]
    fn align(&mut self) {
        let n = self.cnt & 7;
        self.consume(n);
    }

    /// Decodes one Huffman symbol; requires enough bits in `buf` (15).
    #[inline(always)]
    fn sym(&mut self, table: &[u32], bits: u32) -> u32 {
        let mut e = table[(self.buf & ((1u64 << bits) - 1)) as usize];
        if e & E_SUB != 0 {
            self.consume(bits);
            let sb = (e >> E_EXTRA_SHIFT) & 0x1F;
            e = table[(e >> E_VAL_SHIFT) as usize + (self.buf & ((1u64 << sb) - 1)) as usize];
        }
        self.consume(e & E_LEN_MASK);
        e
    }
}

// ---------------------------------------------------------------------------------------------
// Block decoding

/// Output symbol: `u8` with a known window, `u16` with markers for an unknown one.
trait Sym: Copy + Default + Send + 'static {
    fn lit(b: u8) -> Self;
}
impl Sym for u8 {
    #[inline(always)]
    fn lit(b: u8) -> u8 {
        b
    }
}
impl Sym for u16 {
    #[inline(always)]
    fn lit(b: u8) -> u16 {
        b as u16
    }
}

/// Where a block starts. Huffman blocks are identified by their header bit; stored blocks by
/// the byte of their LEN field (`pos` = byte * 8), since the padding before it is ambiguous.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Key {
    pos: u64,
    stored: bool,
}

/// A block start with what is known of its header (only used for stored blocks, whose header
/// bits are behind the key).
#[derive(Clone, Copy, Debug)]
struct Start {
    key: Key,
    final_block: bool,
}

impl Start {
    /// Same block start. A stored block found by searching is assumed non-final (its header
    /// bits are not located), so for stored starts the final flag must agree too.
    fn same(&self, o: &Start) -> bool {
        self.key == o.key && (!self.key.stored || self.final_block == o.final_block)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DecErr {
    Data,
    NoInput,
    /// The output passed the hard limit inside a block.
    Limit,
}

enum RunEnd {
    /// The next block (not decoded) starts here.
    Stopped(Start),
    /// The final block ended at this absolute bit.
    Final(u64),
    /// The block at `at` failed; output holds only the blocks before it.
    Error { at: Start, err: DecErr },
}

struct Tables {
    lit: Box<[u32]>,
    dist: Box<[u32]>,
    level: LevelDecoder,
    fixed: bool,
}

/// Sum of 2^(max - len) over used codes, and the number of used codes.
fn kraft(lens: &[u8], max: u32) -> (u32, usize) {
    let mut s = 0u32;
    let mut n = 0usize;
    for &l in lens {
        if l != 0 {
            s += 1 << (max - l as u32);
            n += 1;
        }
    }
    (s, n)
}

impl Tables {
    fn new() -> Self {
        Tables {
            lit: vec![0u32; LIT_TABLE_SIZE].into_boxed_slice(),
            dist: vec![0u32; DIST_TABLE_SIZE].into_boxed_slice(),
            level: LevelDecoder::new(),
            fixed: false,
        }
    }

    fn set_fixed(&mut self) -> bool {
        if self.fixed {
            return true;
        }
        let mut levels = Levels::default();
        levels.set_fixed_levels();
        let ok = build_table(&mut self.lit, &levels.lit_len_levels, LIT_TABLE_BITS, DeflateDecoder::entry_lit(false))
            && build_table(&mut self.dist, &levels.dist_levels, DIST_TABLE_BITS, DeflateDecoder::entry_dist(false));
        self.fixed = ok;
        ok
    }

    /// Reads the tables of a dynamic block (after its 3 header bits). `strict` adds the checks
    /// used to find block starts: every code complete (a single distance code allowed) and an
    /// end-of-block code present, as zlib and 7-Zip write them.
    fn read_dynamic(&mut self, br: &mut Bits, strict: bool) -> std::result::Result<(), DecErr> {
        self.fixed = false;
        br.refill();
        let nlit = br.take(K_NUM_LEN_CODES_FIELD_SIZE) as usize + K_NUM_LIT_LEN_CODES_MIN;
        let ndist = br.take(K_NUM_DIST_CODES_FIELD_SIZE) as usize + K_NUM_DIST_CODES_MIN;
        let ncl = br.take(K_NUM_LEVEL_CODES_FIELD_SIZE) as usize + K_NUM_LEVEL_CODES_MIN;
        if ndist > K_DIST_TABLE_SIZE32 || (strict && nlit > 286) {
            return Err(DecErr::Data);
        }
        let mut cl = [0u8; K_LEVEL_TABLE_SIZE];
        for &idx in &K_CODE_LENGTH_ALPHABET_ORDER[..ncl] {
            cl[idx as usize] = br.take(K_LEVEL_FIELD_SIZE) as u8;
        }
        if strict {
            let (s, n) = kraft(&cl, 7);
            if !(s == 1 << 7 || n == 1) {
                return Err(DecErr::Data);
            }
        }
        if !self.level.build(&cl, false) {
            return Err(DecErr::Data);
        }
        let total = nlit + ndist;
        let mut lens = [0u8; K_FIXED_MAIN_TABLE_SIZE + K_FIXED_DIST_TABLE_SIZE];
        let mut i = 0usize;
        while i < total {
            br.refill();
            let pair = self.level.lens[LEVEL_REV[(br.buf & 0x7F) as usize] as usize] as u32;
            br.consume(pair & 7);
            let sym = (pair >> 3) as usize;
            if sym < K_TABLE_DIRECT_LEVELS {
                lens[i] = sym as u8;
                i += 1;
                continue;
            }
            if sym >= K_LEVEL_TABLE_SIZE {
                return Err(DecErr::Data);
            }
            let (num_bits, base, value) = if sym == K_TABLE_LEVEL_REP_NUMBER {
                if i == 0 {
                    return Err(DecErr::Data);
                }
                (2, 0, lens[i - 1])
            } else {
                let s = (sym - K_TABLE_LEVEL0_NUMBER) << 2;
                (3 + s as u32, s << 1, 0)
            };
            let num = i + 3 + base + br.take(num_bits) as usize;
            if num > total {
                return Err(DecErr::Data);
            }
            lens[i..num].fill(value);
            i = num;
        }
        if br.overrun() {
            return Err(DecErr::NoInput);
        }
        let mut levels = Levels::default();
        levels.lit_len_levels[..nlit].copy_from_slice(&lens[..nlit]);
        levels.dist_levels[..ndist].copy_from_slice(&lens[nlit..total]);
        if strict {
            if levels.lit_len_levels[K_SYMBOL_END_OF_BLOCK] == 0 || kraft(&levels.lit_len_levels, 15).0 != 1 << 15 {
                return Err(DecErr::Data);
            }
            let (s, n) = kraft(&levels.dist_levels, 15);
            if !(s == 1 << 15 || n <= 1) {
                return Err(DecErr::Data);
            }
        }
        if !build_table(&mut self.lit, &levels.lit_len_levels, LIT_TABLE_BITS, DeflateDecoder::entry_lit(false))
            || !build_table(&mut self.dist, &levels.dist_levels, DIST_TABLE_BITS, DeflateDecoder::entry_dist(false))
        {
            return Err(DecErr::Data);
        }
        Ok(())
    }
}

/// Appends a match of `len` symbols at distance `dist` (<= out.len()).
#[inline(always)]
fn copy_match<T: Sym>(out: &mut Vec<T>, dist: usize, len: usize) {
    let s = out.len() - dist;
    if dist >= len {
        out.extend_from_within(s..s + len);
    } else {
        // periodic with period `dist`: copy from `s` in chunks that keep the phase
        let mut copied = 0;
        while copied < len {
            let n = (len - copied).min(dist + copied);
            out.extend_from_within(s..s + n);
            copied += n;
        }
    }
}

/// Decodes Huffman symbols up to the end-of-block code.
fn decode_huffman<T: Sym>(br: &mut Bits, out: &mut Vec<T>, t: &Tables, limit: usize) -> std::result::Result<(), DecErr> {
    let lit = &t.lit[..];
    let dist_t = &t.dist[..];
    loop {
        br.refill();
        if br.pos > br.data.len() + 8 {
            return Err(DecErr::NoInput);
        }
        // one iteration adds at most one match (258) or two literals
        if out.len() > limit {
            return Err(DecErr::Limit);
        }
        let e = br.sym(lit, LIT_TABLE_BITS);
        if e & E_LIT != 0 {
            out.push(T::lit((e >> E_VAL_SHIFT) as u8));
            // a second symbol from the same refill (>= 41 bits left)
            let e2 = br.sym(lit, LIT_TABLE_BITS);
            if e2 & E_LIT != 0 {
                out.push(T::lit((e2 >> E_VAL_SHIFT) as u8));
                continue;
            }
            br.refill();
            if let Some(r) = length_dist(br, out, dist_t, e2)? {
                return r;
            }
            continue;
        }
        if let Some(r) = length_dist(br, out, dist_t, e)? {
            return r;
        }
    }
}

/// Handles a non-literal entry. Returns `Some(Ok)` at end of block. Requires >= 41 bits.
#[inline(always)]
fn length_dist<T: Sym>(
    br: &mut Bits,
    out: &mut Vec<T>,
    dist_t: &[u32],
    e: u32,
) -> std::result::Result<Option<std::result::Result<(), DecErr>>, DecErr> {
    if e & (E_EOB | E_BAD) != 0 {
        return if e & E_EOB != 0 { Ok(Some(Ok(()))) } else { Err(DecErr::Data) };
    }
    let ex = (e >> E_EXTRA_SHIFT) & 0x1F;
    let len = ((e >> E_VAL_SHIFT) + ((br.buf as u32) & ((1u32 << ex) - 1))) as usize;
    br.consume(ex);
    if br.cnt < 28 {
        br.refill();
    }
    let d = br.sym(dist_t, DIST_TABLE_BITS);
    if d & E_BAD != 0 {
        return Err(DecErr::Data);
    }
    let dx = (d >> E_EXTRA_SHIFT) & 0x1F;
    let dist = ((d >> E_VAL_SHIFT) + ((br.buf as u32) & ((1u32 << dx) - 1))) as usize;
    br.consume(dx);
    if dist > out.len() {
        return Err(DecErr::Data);
    }
    copy_match(out, dist, len);
    Ok(None)
}

/// Decodes blocks of `data` (stream bytes from `base`) from `start`, appending to `out`.
/// Stops before the first block whose key is at or after `stop` (but never before the first
/// block), after the final block, or once `out.len() >= cap` at a block boundary. A block that
/// takes `out` past `limit` fails with [`DecErr::Limit`].
/// Returns the end and the number of blocks decoded.
#[allow(clippy::too_many_arguments)]
fn run<T: Sym>(
    t: &mut Tables,
    data: &[u8],
    base: u64,
    start: Start,
    stop: u64,
    cap: usize,
    limit: usize,
    out: &mut Vec<T>,
) -> (RunEnd, usize) {
    let base_bits = base * 8;
    let mut br = Bits::new(data, start.key.pos - base_bits);
    let mut first_stored = start.key.stored;
    let mut blocks = 0usize;
    loop {
        let block_out = out.len();
        let st;
        let kind;
        if first_stored {
            first_stored = false;
            st = start;
            kind = K_BLOCK_STORED;
        } else {
            let h = base_bits + br.bit_pos();
            br.refill();
            let final_block = br.take(1) == 1;
            let btype = br.take(2);
            if btype == K_BLOCK_STORED {
                br.align();
                st = Start { key: Key { pos: base_bits + br.bit_pos(), stored: true }, final_block };
            } else {
                st = Start { key: Key { pos: h, stored: false }, final_block };
            }
            if btype > K_BLOCK_DYNAMIC_HUFFMAN || br.overrun() {
                let at = Start { key: Key { pos: h, stored: false }, final_block };
                let err = if br.overrun() { DecErr::NoInput } else { DecErr::Data };
                return (RunEnd::Error { at, err }, blocks);
            }
            kind = btype;
        }
        if blocks > 0 && (st.key.pos >= stop || out.len() >= cap) {
            return (RunEnd::Stopped(st), blocks);
        }
        let r = match kind {
            K_BLOCK_STORED => {
                // `br` is byte aligned at the LEN field
                let p = ((st.key.pos - base_bits) / 8) as usize;
                match data.get(p..p + 4) {
                    None => Err(DecErr::NoInput),
                    Some(h) => {
                        let len = u16::from_le_bytes([h[0], h[1]]) as usize;
                        let nlen = u16::from_le_bytes([h[2], h[3]]) as usize;
                        if len != (!nlen & 0xFFFF) {
                            Err(DecErr::Data)
                        } else if out.len() + len > limit {
                            Err(DecErr::Limit)
                        } else if let Some(src) = data.get(p + 4..p + 4 + len) {
                            out.extend(src.iter().map(|&b| T::lit(b)));
                            br = Bits::new(data, ((p + 4 + len) * 8) as u64);
                            Ok(())
                        } else {
                            Err(DecErr::NoInput)
                        }
                    }
                }
            }
            K_BLOCK_FIXED_HUFFMAN => {
                if t.set_fixed() {
                    decode_huffman(&mut br, out, t, limit)
                } else {
                    Err(DecErr::Data)
                }
            }
            _ => match t.read_dynamic(&mut br, false) {
                Ok(()) => decode_huffman(&mut br, out, t, limit),
                Err(e) => Err(e),
            },
        };
        let r = match r {
            Ok(()) if br.overrun() => Err(DecErr::NoInput),
            r => r,
        };
        if let Err(e) = r {
            out.truncate(block_out);
            return (RunEnd::Error { at: st, err: e }, blocks);
        }
        blocks += 1;
        if st.final_block {
            return (RunEnd::Final(base_bits + br.bit_pos()), blocks);
        }
    }
}

/// Finds the first plausible block start in `[from, to)` (absolute bits): a stored block (LEN =
/// !NLEN, zero bits before it) or a dynamic Huffman header that passes the strict checks.
fn find_start(t: &mut Tables, data: &[u8], base: u64, from: u64, to: u64) -> Option<Start> {
    let base_bits = base * 8;
    let to = to.min(base_bits + data.len() as u64 * 8);
    let mut b = from.max(base_bits);
    while b < to {
        let lb = (b - base_bits) as usize;
        let byte = lb / 8;
        let shift = (lb % 8) as u32;
        if shift == 0
            && byte >= 1
            && let Some(h) = data.get(byte..byte + 4)
            && h[0] == !h[2]
            && h[1] == !h[3]
            && data[byte - 1] >> 5 == 0
        {
            return Some(Start { key: Key { pos: b, stored: true }, final_block: false });
        }
        let mut w = [0u8; 4];
        let avail = data.len().saturating_sub(byte).min(4);
        w[..avail].copy_from_slice(&data[byte..byte + avail]);
        let v = u32::from_le_bytes(w) >> shift;
        if (v >> 1) & 3 == K_BLOCK_DYNAMIC_HUFFMAN && (v >> 3) & 31 <= 29 && (v >> 8) & 31 <= 29 {
            let mut br = Bits::new(data, lb as u64 + 3);
            if t.read_dynamic(&mut br, true).is_ok() {
                return Some(Start { key: Key { pos: b, stored: false }, final_block: v & 1 == 1 });
            }
        }
        b += 1;
    }
    None
}

// ---------------------------------------------------------------------------------------------
// Pieces

enum PieceEnd {
    Next(Start),
    Final(u64),
}

struct Piece {
    start: Start,
    end: PieceEnd,
    /// Output up to and including the last marker (resolved by the driver).
    head: Vec<u16>,
    /// The rest of the output, as bytes.
    tail: Vec<u8>,
    tail_crc: u32,
    /// Compressed position reached (for progress).
    end_pos: u64,
}

type ReadAt<'a> = &'a (dyn Fn(u64, &mut [u8]) -> std::io::Result<usize> + Sync);

fn read_range(read_at: ReadAt, pos: u64, len: u64, pack_size: u64) -> std::io::Result<Vec<u8>> {
    let len = len.min(pack_size.saturating_sub(pos)) as usize;
    let mut v = vec![0u8; len];
    let mut got = 0;
    while got < len {
        match read_at(pos + got as u64, &mut v[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    v.truncate(got);
    Ok(v)
}

/// Decodes piece `i` (>= 1). `None` if no usable start was found.
fn decode_piece(t: &mut Tables, read_at: ReadAt, pack_size: u64, i: u64, p: &ParInflateParams) -> Option<Piece> {
    let rs = i * p.piece;
    let re = ((i + 1) * p.piece).min(pack_size);
    let data = read_range(read_at, rs, re - rs + p.margin, pack_size).ok()?;
    let stop = if re >= pack_size { u64::MAX } else { re * 8 };
    let mut from = rs * 8;
    let mut out: Vec<u16> = Vec::with_capacity(WINDOW + 4 * p.piece as usize);
    loop {
        let start = find_start(t, &data, rs, from, re * 8)?;
        out.clear();
        out.extend((0..WINDOW as u16).map(|k| MARKER + k));
        let cap = WINDOW + p.piece_out_cap;
        let (end, blocks) = run::<u16>(t, &data, rs, start, stop, cap, cap + p.max_block_out, &mut out);
        let end = match end {
            RunEnd::Stopped(s) => PieceEnd::Next(s),
            RunEnd::Final(e) => PieceEnd::Final(e),
            // an oversized block: leave this stretch to the driver
            RunEnd::Error { err: DecErr::Limit, .. } => return None,
            // a start is trusted once two blocks decode; an error later ends the piece there
            RunEnd::Error { at, .. } if blocks >= 2 => PieceEnd::Next(at),
            RunEnd::Error { .. } => {
                from = start.key.pos + 1;
                continue;
            }
        };
        let body = &out[WINDOW..];
        let split = body.iter().rposition(|&v| v >= MARKER).map_or(0, |k| k + 1);
        let head = body[..split].to_vec();
        let tail: Vec<u8> = body[split..].iter().map(|&v| v as u8).collect();
        let tail_crc = crc32_update(0, &tail);
        let end_pos = match end {
            PieceEnd::Next(s) => s.key.pos / 8,
            PieceEnd::Final(e) => e.div_ceil(8),
        };
        return Some(Piece { start, end, head, tail, tail_crc, end_pos });
    }
}

struct State {
    next_claim: u64,
    driver_at: u64,
    results: BTreeMap<u64, Option<Piece>>,
    /// Bytes held by `results`.
    mem: usize,
    stop: bool,
}

impl State {
    fn put(&mut self, i: u64, r: Option<Piece>) {
        self.mem += r.as_ref().map_or(0, Piece::mem);
        self.results.insert(i, r);
    }
    fn take(&mut self, i: u64) -> Option<Option<Piece>> {
        let r = self.results.remove(&i)?;
        self.mem -= r.as_ref().map_or(0, Piece::mem);
        Some(r)
    }
}

impl Piece {
    fn mem(&self) -> usize {
        self.head.len() * 2 + self.tail.len()
    }
}

// ---------------------------------------------------------------------------------------------
// Driver

struct Driver<'a> {
    sink: &'a mut dyn FnMut(&[u8]) -> Result<()>,
    progress: Option<&'a dyn CoderProgress>,
    out_limit: u64,
    written: u64,
    crc: u32,
    /// Last <= WINDOW bytes of output.
    window: Vec<u8>,
    in_pos: u64,
    pieces: u64,
}

impl Driver<'_> {
    /// Emits output. Returns `false` if the output limit was reached (bytes beyond it dropped).
    fn emit(&mut self, b: &[u8]) -> Result<bool> {
        let room = self.out_limit - self.written;
        let ok = (b.len() as u64) <= room;
        let b = if ok { b } else { &b[..room as usize] };
        if !b.is_empty() {
            (self.sink)(b)?;
            self.written += b.len() as u64;
            self.crc = crc32_update(self.crc, b);
            self.push_window(b);
        }
        Ok(ok)
    }

    /// Appends emitted bytes to the window (keeps the last `WINDOW`).
    fn push_window(&mut self, b: &[u8]) {
        if b.len() >= WINDOW {
            self.window.clear();
            self.window.extend_from_slice(&b[b.len() - WINDOW..]);
        } else {
            self.window.extend_from_slice(b);
            if self.window.len() > WINDOW {
                let d = self.window.len() - WINDOW;
                self.window.drain(..d);
            }
        }
    }

    fn report(&self) -> Result<()> {
        match self.progress {
            Some(p) => p.progress(self.in_pos, self.written),
            None => Ok(()),
        }
    }

    /// Emits a piece. Returns `false` on an unresolvable marker or the output limit.
    fn consume(&mut self, p: &Piece) -> Result<bool> {
        let Some((head, head_crc)) = resolve_head(&p.head, &self.window) else {
            return Ok(false);
        };
        let room = self.out_limit - self.written;
        if (head.len() as u64) > room {
            self.emit(&head)?;
            return Ok(false);
        }
        if !head.is_empty() {
            (self.sink)(&head)?;
            self.written += head.len() as u64;
            self.crc = crc32_combine(self.crc, head_crc, head.len() as u64);
            self.push_window(&head);
        }
        // the tail's CRC is known: combine instead of recomputing
        let room = self.out_limit - self.written;
        if (p.tail.len() as u64) > room {
            self.emit(&p.tail)?;
            return Ok(false);
        }
        if !p.tail.is_empty() {
            (self.sink)(&p.tail)?;
            self.written += p.tail.len() as u64;
            self.crc = crc32_combine(self.crc, p.tail_crc, p.tail.len() as u64);
            self.push_window(&p.tail);
        }
        self.in_pos = p.end_pos;
        self.pieces += 1;
        self.report()?;
        Ok(true)
    }
}

/// Replaces the markers of `head` with window bytes; returns the bytes and their CRC. `None`
/// if a marker points before the start of the stream (window shorter than `WINDOW`).
fn resolve_head(head: &[u16], window: &[u8]) -> Option<(Vec<u8>, u32)> {
    use rayon::prelude::*;
    const PAR_CHUNK: usize = 1 << 18;
    if head.is_empty() {
        return Some((Vec::new(), 0));
    }
    // lut[v] = byte for symbol v; 64 Ki entries so that any u16 indexes it
    let mut lut = vec![0u8; 1 << 16];
    for (i, l) in lut[..256].iter_mut().enumerate() {
        *l = i as u8;
    }
    let off = WINDOW - window.len();
    let m = MARKER as usize + off;
    lut[m..m + window.len()].copy_from_slice(window);
    if off != 0 && head.iter().any(|&v| v >= MARKER && ((v - MARKER) as usize) < off) {
        return None;
    }
    let mut out = vec![0u8; head.len()];
    let fill = |o: &mut [u8], h: &[u16]| -> u32 {
        for (b, &v) in o.iter_mut().zip(h) {
            *b = lut[v as usize];
        }
        crc32_update(0, o)
    };
    if head.len() < 2 * PAR_CHUNK {
        let crc = fill(&mut out, head);
        return Some((out, crc));
    }
    let crcs: Vec<(u32, usize)> =
        out.par_chunks_mut(PAR_CHUNK).zip(head.par_chunks(PAR_CHUNK)).map(|(o, h)| (fill(o, h), o.len())).collect();
    let crc = crcs.iter().fold(0u32, |c, &(x, n)| crc32_combine(c, x, n as u64));
    Some((out, crc))
}

enum Seq {
    /// Reached a block start at or after the stop position.
    At(Start),
    Final(u64),
    Failed,
}

/// Decodes sequentially from `cur` to the first block start at or after `stop`.
fn decode_seq(
    t: &mut Tables,
    d: &mut Driver,
    read_at: ReadAt,
    pack_size: u64,
    mut cur: Start,
    stop: u64,
    p: &ParInflateParams,
) -> Result<Seq> {
    let mut read_len = p.seq_read as u64;
    let mut out: Vec<u8> = Vec::new();
    loop {
        let base = cur.key.pos / 8;
        let data = read_range(read_at, base, read_len, pack_size)?;
        // a short read is the end of the input too (archive shorter than its headers say)
        let at_end = base + data.len() as u64 >= pack_size || (data.len() as u64) < read_len;
        out.clear();
        out.extend_from_slice(&d.window);
        let prefix = out.len();
        // never buffer much more than the item can still produce
        let room = (d.out_limit - d.written).min(usize::MAX as u64 / 2) as usize;
        let cap = prefix + p.seq_read.min(room + 1);
        let limit = prefix + (p.seq_read + p.max_block_out).min(room + 1);
        let (end, blocks) = run::<u8>(t, &data, base, cur, stop, cap, limit, &mut out);
        if !d.emit(&out[prefix..])? {
            return Ok(Seq::Failed);
        }
        match end {
            RunEnd::Stopped(s) => {
                cur = s;
                d.in_pos = s.key.pos / 8;
                d.report()?;
                if s.key.pos >= stop {
                    return Ok(Seq::At(s));
                }
            }
            RunEnd::Final(e) => {
                d.in_pos = e.div_ceil(8);
                return Ok(Seq::Final(e));
            }
            RunEnd::Error { at, err } => {
                // Data / Limit: the streaming decoder takes over (same output, bounded memory)
                if err != DecErr::NoInput || at_end {
                    return Ok(Seq::Failed);
                }
                if blocks == 0 {
                    // one block larger than the buffer
                    if read_len >= p.max_seq_read as u64 {
                        return Ok(Seq::Failed);
                    }
                    read_len *= 2;
                }
                cur = at;
            }
        }
    }
}

/// [`inflate_parallel_with`] with default parameters.
pub fn inflate_parallel(
    read_at: ReadAt,
    pack_size: u64,
    out_limit: u64,
    threads: usize,
    sink: &mut dyn FnMut(&[u8]) -> Result<()>,
    progress: Option<&dyn CoderProgress>,
) -> Result<ParInflateEnd> {
    inflate_parallel_with(read_at, pack_size, out_limit, threads, sink, progress, &ParInflateParams::default())
}

/// Decodes the Deflate stream in the first `pack_size` bytes of `read_at` with `threads`
/// threads (one driver, the rest piece workers), passing the output to `sink` in order.
/// `Err` only for I/O errors and errors from `sink` / `progress` (e.g. abort).
pub fn inflate_parallel_with(
    read_at: ReadAt,
    pack_size: u64,
    out_limit: u64,
    threads: usize,
    sink: &mut dyn FnMut(&[u8]) -> Result<()>,
    progress: Option<&dyn CoderProgress>,
    p: &ParInflateParams,
) -> Result<ParInflateEnd> {
    let p = *p;
    let num_pieces = pack_size.div_ceil(p.piece).max(1);
    let workers = threads.saturating_sub(1).max(1);
    let lookahead = (workers * p.lookahead_per_worker).max(2) as u64;
    let state = Mutex::new(State { next_claim: 1, driver_at: 1, results: BTreeMap::new(), mem: 0, stop: false });
    let cv = Condvar::new();

    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                let mut t = Tables::new();
                loop {
                    let i = {
                        let mut g = state.lock().unwrap();
                        loop {
                            if g.stop || g.next_claim >= num_pieces {
                                return;
                            }
                            // the piece the driver waits for is always claimable
                            if g.next_claim == g.driver_at || (g.next_claim < g.driver_at + lookahead && g.mem < p.mem_budget) {
                                break;
                            }
                            g = cv.wait(g).unwrap();
                        }
                        g.next_claim += 1;
                        g.next_claim - 1
                    };
                    let r = decode_piece(&mut t, read_at, pack_size, i, &p);
                    let mut g = state.lock().unwrap();
                    g.put(i, r);
                    cv.notify_all();
                }
            });
        }

        let mut d = Driver { sink, progress, out_limit, written: 0, crc: 0, window: Vec::new(), in_pos: 0, pieces: 0 };
        let result = (|| -> Result<ParInflateEnd> {
            let mut t = Tables::new();
            let mut cur = Start { key: Key { pos: 0, stored: false }, final_block: false };
            let mut next = 1u64;
            let fail = |d: &Driver| Ok(ParInflateEnd::Failed { written: d.written });
            let done = |d: &Driver, e: u64| {
                Ok(ParInflateEnd::Done { in_size: e.div_ceil(8), out_size: d.written, crc32: d.crc, pieces: d.pieces })
            };
            loop {
                // the next piece that may continue the chain
                let mut target: Option<Piece> = None;
                while next < num_pieces {
                    let r = {
                        let mut g = state.lock().unwrap();
                        loop {
                            if let Some(r) = g.take(next) {
                                cv.notify_all();
                                break r;
                            }
                            g = cv.wait(g).unwrap();
                        }
                    };
                    match r {
                        Some(pc) if pc.start.key.pos > cur.key.pos || pc.start.same(&cur) => {
                            target = Some(pc);
                            break;
                        }
                        _ => {
                            next += 1;
                            let mut g = state.lock().unwrap();
                            g.driver_at = next;
                            cv.notify_all();
                        }
                    }
                }
                match target {
                    Some(pc) if pc.start.same(&cur) => {
                        if !d.consume(&pc)? {
                            return fail(&d);
                        }
                        next += 1;
                        {
                            let mut g = state.lock().unwrap();
                            g.driver_at = next;
                            cv.notify_all();
                        }
                        match pc.end {
                            PieceEnd::Next(s) => cur = s,
                            PieceEnd::Final(e) => return done(&d, e),
                        }
                    }
                    Some(pc) => {
                        // decode up to the piece's start, then look at it again
                        let stop = pc.start.key.pos;
                        {
                            let mut g = state.lock().unwrap();
                            g.put(next, Some(pc));
                        }
                        match decode_seq(&mut t, &mut d, read_at, pack_size, cur, stop, &p)? {
                            Seq::At(s) => cur = s,
                            Seq::Final(e) => return done(&d, e),
                            Seq::Failed => return fail(&d),
                        }
                    }
                    None => match decode_seq(&mut t, &mut d, read_at, pack_size, cur, u64::MAX, &p)? {
                        Seq::At(_) => return fail(&d),
                        Seq::Final(e) => return done(&d, e),
                        Seq::Failed => return fail(&d),
                    },
                }
            }
        })();
        let mut g = state.lock().unwrap();
        g.stop = true;
        cv.notify_all();
        drop(g);
        result
    })
}
