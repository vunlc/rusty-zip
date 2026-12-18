//! Port of 7z2606-src/CPP/7zip/Compress/DeflateDecoder.cpp, DeflateDecoder.h, BitlDecoder.h,
//! BitlDecoder.cpp, LzOutWindow.cpp, LzOutWindow.h (and the decode side of HuffmanDecoder.h,
//! see `huffman.rs`).
//!
//! Semantics follow `NCompress::NDeflate::NDecoder::CCoder` (block parsing, table checks,
//! finish-input mode, keep-history mode, NSIS mode, out-size limit). The implementation is
//! restructured for speed:
//! * 64-bit bit buffer refilled 8 bytes at a time from the `BufRead` slice (fast loop), with a
//!   lazy byte-at-a-time slow path near slice ends, so that exactly the bytes used by the stream
//!   are consumed from the input;
//! * two-level Huffman tables with pre-decoded length / distance bases;
//! * a linear output window (64 KiB history + 1 MiB output chunk) with wide match copies.

use crate::consts::*;
use crate::huffman::*;
use std::io::{BufRead, Write};
use sz_core::{CoderProgress, Decoder, Result, SzError};

/// History kept in front of the output chunk (max deflate64 distance).
const HIST: usize = 1 << 16;
/// Output produced between flushes.
const CHUNK: usize = 1 << 20;
/// Smallest output chunk (used when the unpacked size is known to be small).
const MIN_CHUNK: usize = 1 << 16;
/// Longest deflate64 match.
const MAX_MATCH64: usize = 65538;
/// Bytes after `flush_at`: one maximal match plus wild-copy overrun.
const WIN_SLACK: usize = MAX_MATCH64 + 64;
/// Bytes the fast loop needs available in the input slice.
const FAST_IN_MARGIN: usize = 16;

fn data_err() -> SzError {
    SzError::Data(String::new())
}

/// Bit input over a `BufRead`: bytes are only `consume`d once (some of) their bits are used.
struct BitIn<'a> {
    src: &'a mut dyn BufRead,
    /// Current `fill_buf` slice (valid until the next `consume`/`fill_buf` on `src`).
    ptr: *const u8,
    len: usize,
    /// Bytes of the slice already moved into `bitbuf`.
    pos: usize,
    bitbuf: u64,
    bitcnt: u32,
    consumed: u64,
}

impl<'a> BitIn<'a> {
    fn new(src: &'a mut dyn BufRead) -> Self {
        BitIn { src, ptr: std::ptr::null(), len: 0, pos: 0, bitbuf: 0, bitcnt: 0, consumed: 0 }
    }

    /// Consumes the used part of the current slice and fetches the next one.
    /// Returns `false` at end of input.
    #[cold]
    fn next_slice(&mut self) -> Result<bool> {
        if self.pos != 0 {
            self.src.consume(self.pos);
            self.consumed += self.pos as u64;
        }
        self.pos = 0;
        self.len = 0;
        self.ptr = std::ptr::null();
        loop {
            match self.src.fill_buf() {
                Ok(b) => {
                    self.ptr = b.as_ptr();
                    self.len = b.len();
                    return Ok(self.len != 0);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Slow path: loads one byte. Requires `bitcnt <= 56` and a clean buffer above `bitcnt`.
    #[inline]
    fn load_byte(&mut self) -> Result<()> {
        if self.pos == self.len && !self.next_slice()? {
            return Err(SzError::UnexpectedEnd);
        }
        debug_assert!(self.pos < self.len && self.bitcnt <= 56);
        // SAFETY: pos < len and ptr/len describe the live fill_buf slice.
        let b = unsafe { *self.ptr.add(self.pos) };
        self.pos += 1;
        self.bitbuf |= (b as u64) << self.bitcnt;
        self.bitcnt += 8;
        Ok(())
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> Result<u32> {
        debug_assert!(n <= 16);
        while self.bitcnt < n {
            self.load_byte()?;
        }
        let v = (self.bitbuf & ((1u64 << n) - 1)) as u32;
        self.bitbuf >>= n;
        self.bitcnt -= n;
        Ok(v)
    }

    fn align_to_byte(&mut self) {
        let n = self.bitcnt & 7;
        self.bitbuf >>= n;
        self.bitcnt -= n;
    }

    /// Leaves fast mode: drops look-ahead garbage and gives back whole unused bytes to the
    /// current slice, so that `bitcnt < 8` afterwards.
    #[inline]
    fn enter_slow_mode(&mut self) {
        // In fast mode all buffered bytes come from the current slice. A slow-mode load that
        // failed at end of input can leave bits of an already consumed slice in the buffer:
        // those cannot be given back and stay.
        let k = ((self.bitcnt >> 3) as usize).min(self.pos);
        self.pos -= k;
        self.bitcnt -= 8 * k as u32;
        self.bitbuf &= (1u64 << self.bitcnt) - 1;
    }

    /// Lazy table decode (slow path): loads bytes only while the code needs them.
    #[inline]
    fn decode_slow(&mut self, table: &[u32], table_bits: u32) -> Result<u32> {
        loop {
            let mut e = table[(self.bitbuf & ((1u64 << table_bits) - 1)) as usize];
            let need = if e & E_SUB != 0 {
                let sb = (e >> E_EXTRA_SHIFT) & 0x1F;
                let idx = (e >> E_VAL_SHIFT) as usize + ((self.bitbuf >> table_bits) & ((1u64 << sb) - 1)) as usize;
                e = table[idx];
                table_bits + (e & E_LEN_MASK)
            } else {
                e & E_LEN_MASK
            };
            if need <= self.bitcnt {
                self.bitbuf >>= need;
                self.bitcnt -= need;
                return Ok(e);
            }
            self.load_byte()?;
        }
    }

    /// Final sync: consumes the bytes whose bits were used.
    fn finish(&mut self) {
        self.enter_slow_mode();
        if self.pos != 0 {
            self.src.consume(self.pos);
            self.consumed += self.pos as u64;
            self.pos = 0;
        }
        self.len = 0;
        self.ptr = std::ptr::null();
    }
}

enum FastExit {
    Limit,
    Eob,
    Bad,
}

/// Deflate / Deflate64 decoder (CCoder).
pub struct DeflateDecoder {
    deflate64: bool,
    nsis: bool,
    keep_history: bool,
    need_finish_input: bool,

    win: Vec<u8>,
    /// Flush / fast-loop output limit (HIST + chunk).
    flush_at: usize,
    pos: usize,
    flushed: usize,
    out_was_init: bool,

    lit: Box<[u32]>,
    dist: Box<[u32]>,
    tables_fixed: bool,
    level: LevelDecoder,

    final_block: bool,
    stored_mode: bool,
    stored_block_size: u32,
    finished: bool,

    in_processed: u64,
    out_processed: u64,
}

impl DeflateDecoder {
    pub fn new(deflate64: bool) -> Self {
        DeflateDecoder {
            deflate64,
            nsis: false,
            keep_history: false,
            need_finish_input: false,
            win: Vec::new(),
            flush_at: 0,
            pos: 0,
            flushed: 0,
            out_was_init: false,
            lit: vec![0u32; LIT_TABLE_SIZE].into_boxed_slice(),
            dist: vec![0u32; DIST_TABLE_SIZE].into_boxed_slice(),
            tables_fixed: false,
            level: LevelDecoder::new(),
            final_block: false,
            stored_mode: false,
            stored_block_size: 0,
            finished: false,
            in_processed: 0,
            out_processed: 0,
        }
    }

    /// `SetNsisMode`: stored blocks have no NLEN check.
    pub fn set_nsis_mode(&mut self, nsis: bool) {
        self.nsis = nsis;
    }
    /// `Set_KeepHistory`: the next `decode` keeps the window of the previous one (CAB MSZIP).
    pub fn set_keep_history(&mut self, keep: bool) {
        self.keep_history = keep;
    }
    /// `Set_NeedFinishInput` (same as `set_finish_mode`): when `out_size` is given, the stream
    /// must end (end-of-block symbols, then the final block) right after `out_size` bytes.
    pub fn set_need_finish_input(&mut self, v: bool) {
        self.need_finish_input = v;
    }
    /// `IsFinished`: the final block was fully decoded.
    pub fn is_finished(&self) -> bool {
        self.finished
    }
    /// `IsFinalBlock`: the last block header read had BFINAL set.
    pub fn is_final_block(&self) -> bool {
        self.final_block
    }
    /// Bytes written by the last `decode`.
    pub fn out_processed(&self) -> u64 {
        self.out_processed
    }
    pub fn is_deflate64(&self) -> bool {
        self.deflate64
    }

    pub(crate) fn entry_lit(deflate64: bool) -> impl Fn(usize) -> u32 {
        let (start, bits) = if deflate64 { (&K_LEN_START64, &K_LEN_DIRECT_BITS64) } else { (&K_LEN_START32, &K_LEN_DIRECT_BITS32) };
        move |sym| {
            if sym < 256 {
                E_LIT | ((sym as u32) << E_VAL_SHIFT)
            } else if sym == K_SYMBOL_END_OF_BLOCK {
                E_EOB
            } else {
                let s = sym - K_SYMBOL_MATCH;
                ((start[s] as u32 + K_MATCH_MIN_LEN) << E_VAL_SHIFT) | ((bits[s] as u32) << E_EXTRA_SHIFT)
            }
        }
    }

    pub(crate) fn entry_dist(deflate64: bool) -> impl Fn(usize) -> u32 {
        // Deflate (32 KiB window): distance symbols 30, 31 give distances >= 32 KiB, which
        // CLzOutWindow::CopyBlock rejects (distance >= _bufSize).
        let n = if deflate64 { K_DIST_TABLE_SIZE64 } else { K_DIST_TABLE_SIZE32 };
        move |sym| {
            if sym < n { ((K_DIST_START[sym] + 1) << E_VAL_SHIFT) | ((K_DIST_DIRECT_BITS[sym] as u32) << E_EXTRA_SHIFT) } else { E_BAD }
        }
    }

    fn decode_levels(&mut self, inp: &mut BitIn, levels: &mut [u8], num_symbols: usize) -> Result<bool> {
        let mut i = 0usize;
        loop {
            // CDecoder7b::Decode (lazy)
            let sym = loop {
                let pair = self.level.lens[LEVEL_REV[(inp.bitbuf & 0x7F) as usize] as usize] as u32;
                let n = pair & 7;
                if n <= inp.bitcnt {
                    inp.bitbuf >>= n;
                    inp.bitcnt -= n;
                    break (pair >> 3) as usize;
                }
                inp.load_byte()?;
            };
            if sym < K_TABLE_DIRECT_LEVELS {
                levels[i] = sym as u8;
                i += 1;
            } else {
                if sym >= K_LEVEL_TABLE_SIZE {
                    return Ok(false);
                }
                let num_bits;
                let mut num;
                let symbol;
                if sym == K_TABLE_LEVEL_REP_NUMBER {
                    if i == 0 {
                        return Ok(false);
                    }
                    num_bits = 2;
                    num = 0;
                    symbol = levels[i - 1];
                } else {
                    let s = (sym - K_TABLE_LEVEL0_NUMBER) << 2;
                    num_bits = 3 + s as u32;
                    num = s << 1;
                    symbol = 0;
                }
                num += i + 3 + inp.read_bits(num_bits)? as usize;
                if num > num_symbols {
                    return Ok(false);
                }
                levels[i..num].fill(symbol);
                i = num;
            }
            if i >= num_symbols {
                return Ok(true);
            }
        }
    }

    /// ReadTables. Returns Ok(false) for data errors.
    fn read_tables(&mut self, inp: &mut BitIn) -> Result<bool> {
        self.final_block = inp.read_bits(K_FINAL_BLOCK_FIELD_SIZE)? == K_FINAL_BLOCK;
        let block_type = inp.read_bits(K_BLOCK_TYPE_FIELD_SIZE)?;
        if block_type > K_BLOCK_DYNAMIC_HUFFMAN {
            return Ok(false);
        }
        if block_type == K_BLOCK_STORED {
            self.stored_mode = true;
            inp.align_to_byte();
            let lo = inp.read_bits(8)?;
            let hi = inp.read_bits(8)?;
            self.stored_block_size = lo | (hi << 8);
            if self.nsis {
                return Ok(true);
            }
            let lo = inp.read_bits(8)?;
            let hi = inp.read_bits(8)?;
            let n = lo | (hi << 8);
            return Ok(self.stored_block_size == (!n & 0xFFFF));
        }
        self.stored_mode = false;

        if block_type == K_BLOCK_FIXED_HUFFMAN {
            if self.tables_fixed {
                return Ok(true);
            }
            let mut levels = Levels::default();
            levels.set_fixed_levels();
            let ok = build_table(&mut self.lit, &levels.lit_len_levels, LIT_TABLE_BITS, Self::entry_lit(self.deflate64))
                && build_table(&mut self.dist, &levels.dist_levels, DIST_TABLE_BITS, Self::entry_dist(self.deflate64));
            self.tables_fixed = ok;
            return Ok(ok);
        }
        self.tables_fixed = false;

        let num_lit_len_levels = inp.read_bits(K_NUM_LEN_CODES_FIELD_SIZE)? as usize + K_NUM_LIT_LEN_CODES_MIN;
        let num_dist_levels = inp.read_bits(K_NUM_DIST_CODES_FIELD_SIZE)? as usize + K_NUM_DIST_CODES_MIN;
        let num_level_codes = inp.read_bits(K_NUM_LEVEL_CODES_FIELD_SIZE)? as usize + K_NUM_LEVEL_CODES_MIN;

        if !self.deflate64 && num_dist_levels > K_DIST_TABLE_SIZE32 {
            return Ok(false);
        }

        let mut level_levels = [0u8; K_LEVEL_TABLE_SIZE];
        for &idx in &K_CODE_LENGTH_ALPHABET_ORDER[..num_level_codes] {
            level_levels[idx as usize] = inp.read_bits(K_LEVEL_FIELD_SIZE)? as u8;
        }
        if !self.level.build(&level_levels, false) {
            return Ok(false);
        }

        let mut tmp = [0u8; K_FIXED_MAIN_TABLE_SIZE + K_FIXED_DIST_TABLE_SIZE];
        if !self.decode_levels(inp, &mut tmp, num_lit_len_levels + num_dist_levels)? {
            return Ok(false);
        }
        let mut levels = Levels::default();
        levels.lit_len_levels[..num_lit_len_levels].copy_from_slice(&tmp[..num_lit_len_levels]);
        levels.dist_levels[..num_dist_levels].copy_from_slice(&tmp[num_lit_len_levels..num_lit_len_levels + num_dist_levels]);

        if !build_table(&mut self.lit, &levels.lit_len_levels, LIT_TABLE_BITS, Self::entry_lit(self.deflate64)) {
            return Ok(false);
        }
        Ok(build_table(&mut self.dist, &levels.dist_levels, DIST_TABLE_BITS, Self::entry_dist(self.deflate64)))
    }

    /// Allocates (or grows) the window: small outputs get a small window, so creating a
    /// decoder per small file stays cheap.
    fn ensure_window(&mut self, out_size: Option<u64>) {
        let chunk = match out_size {
            Some(n) => (n.min(CHUNK as u64) as usize).max(MIN_CHUNK).next_power_of_two().min(CHUNK),
            None => CHUNK,
        };
        if self.win.is_empty() || self.flush_at < HIST + chunk {
            let flush_at = HIST + chunk;
            let mut w = vec![0u8; flush_at + WIN_SLACK];
            if self.out_was_init && self.keep_history && self.pos != 0 {
                // keep the history (CAB MSZIP): last HIST bytes
                let start = self.pos.saturating_sub(HIST);
                let n = self.pos - start;
                w[..n].copy_from_slice(&self.win[start..self.pos]);
                self.pos = n;
            }
            self.win = w;
            self.flush_at = flush_at;
        }
    }

    /// Writes pending output and slides the window if the chunk is full.
    fn flush(&mut self, out: &mut dyn Write) -> Result<()> {
        if self.pos > self.flushed {
            out.write_all(&self.win[self.flushed..self.pos])?;
            self.out_processed += (self.pos - self.flushed) as u64;
            self.flushed = self.pos;
        }
        if self.pos >= self.flush_at {
            self.win.copy_within(self.pos - HIST..self.pos, 0);
            self.pos = HIST;
            self.flushed = HIST;
        }
        Ok(())
    }

    /// The hot loop. Decodes symbols while input has `FAST_IN_MARGIN` bytes and the output
    /// position is below `out_lim` (which leaves room for a maximal match).
    ///
    /// # Safety
    /// `inp.len - inp.pos >= FAST_IN_MARGIN`, `self.pos < out_lim`,
    /// `out_lim + max_match + 32 <= self.win.len()`, `inp.bitcnt < 8` with a clean buffer.
    #[inline(always)]
    unsafe fn fast_loop<const D64: bool>(&mut self, inp: &mut BitIn, out_lim: usize) -> FastExit {
        let lit = self.lit.as_ptr();
        let dist_t = self.dist.as_ptr();
        let base = self.win.as_mut_ptr();
        // SAFETY: all pointer arithmetic below stays within the slice / window per the
        // documented preconditions; the input pointer never passes `ip_end + 15`.
        unsafe {
            let ip_start = inp.ptr;
            let ip_end = ip_start.add(inp.len - FAST_IN_MARGIN);
            let mut ip = ip_start.add(inp.pos);
            let mut op = base.add(self.pos);
            let op_end = base.add(out_lim);
            let mut bb = inp.bitbuf;
            let mut bc = inp.bitcnt;

            macro_rules! refill {
                () => {
                    debug_assert!(ip.add(8) <= ip_start.add(inp.len));
                    bb |= u64::from_le((ip as *const u64).read_unaligned()) << bc;
                    ip = ip.add(((63 - bc) >> 3) as usize);
                    bc |= 56;
                };
            }

            let exit = 'outer: loop {
                if ip > ip_end || op >= op_end {
                    break FastExit::Limit;
                }
                refill!();
                let mut e = *lit.add((bb & ((1 << LIT_TABLE_BITS) - 1)) as usize);
                loop {
                    // here: bc >= 56 (just refilled) and `e` is the entry for the next symbol
                    if e & E_SUB != 0 {
                        bb >>= LIT_TABLE_BITS;
                        bc -= LIT_TABLE_BITS;
                        let sb = (e >> E_EXTRA_SHIFT) & 0x1F;
                        e = *lit.add((e >> E_VAL_SHIFT) as usize + (bb & ((1u64 << sb) - 1)) as usize);
                    }
                    let l = e & E_LEN_MASK;
                    bb >>= l;
                    bc -= l;
                    if e & E_LIT != 0 {
                        *op = (e >> E_VAL_SHIFT) as u8;
                        op = op.add(1);
                        // next literal: refill and preload, staying in the inner loop
                        if ip > ip_end || op >= op_end {
                            continue 'outer;
                        }
                        refill!();
                        e = *lit.add((bb & ((1 << LIT_TABLE_BITS) - 1)) as usize);
                        continue;
                    }
                    if e & (E_EOB | E_BAD) != 0 {
                        if e & E_EOB != 0 {
                            break 'outer FastExit::Eob;
                        }
                        break 'outer FastExit::Bad;
                    }
                    // length
                    let ex = (e >> E_EXTRA_SHIFT) & 0x1F;
                    let len = ((e >> E_VAL_SHIFT) + ((bb as u32) & ((1u32 << ex) - 1))) as usize;
                    bb >>= ex;
                    bc -= ex;
                    if D64 && bc < 32 {
                        refill!();
                    }
                    // distance
                    let mut d = *dist_t.add((bb & ((1 << DIST_TABLE_BITS) - 1)) as usize);
                    if d & E_SUB != 0 {
                        bb >>= DIST_TABLE_BITS;
                        bc -= DIST_TABLE_BITS;
                        let sb = (d >> E_EXTRA_SHIFT) & 0x1F;
                        d = *dist_t.add((d >> E_VAL_SHIFT) as usize + (bb & ((1u64 << sb) - 1)) as usize);
                    }
                    let l = d & E_LEN_MASK;
                    bb >>= l;
                    bc -= l;
                    if d & E_BAD != 0 {
                        break 'outer FastExit::Bad;
                    }
                    let ex = (d >> E_EXTRA_SHIFT) & 0x1F;
                    let dist = ((d >> E_VAL_SHIFT) + ((bb as u32) & ((1u32 << ex) - 1))) as usize;
                    bb >>= ex;
                    bc -= ex;
                    if dist > op.offset_from(base) as usize {
                        break 'outer FastExit::Bad;
                    }
                    if ip > ip_end || op.add(len) >= op_end {
                        copy_match(op, dist, len);
                        op = op.add(len);
                        continue 'outer;
                    }
                    // preload the next entry before the copy (hides the table-load latency)
                    refill!();
                    e = *lit.add((bb & ((1 << LIT_TABLE_BITS) - 1)) as usize);
                    copy_match(op, dist, len);
                    op = op.add(len);
                }
            };
            inp.pos = ip.offset_from(ip_start) as usize;
            inp.bitbuf = bb;
            inp.bitcnt = bc;
            self.pos = op.offset_from(base) as usize;
            exit
        }
    }

    /// Writes a match of `len` bytes at window position `pos` (slow path, exact).
    fn copy_match_slow(&mut self, dist: usize, len: usize) {
        debug_assert!(dist <= self.pos && self.pos + len + 32 <= self.win.len());
        // SAFETY: bounds asserted above (window has WIN_SLACK after flush_at and pos < flush_at).
        unsafe {
            let op = self.win.as_mut_ptr().add(self.pos);
            copy_match(op, dist, len);
        }
        self.pos += len;
    }

    fn decode_stream(
        &mut self,
        inp: &mut BitIn,
        out: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        let finish = self.need_finish_input && out_size.is_some();
        let mut remaining = out_size.unwrap_or(u64::MAX);
        let mut need_read_table = true;
        let max_match = if self.deflate64 { MAX_MATCH64 } else { K_MATCH_MAX_LEN32 as usize };
        let mut last_progress_in = 0u64;

        loop {
            if remaining == 0 && !finish {
                break;
            }
            if need_read_table {
                if self.final_block {
                    self.finished = true;
                    break;
                }
                if !self.read_tables(inp)? {
                    return Err(data_err());
                }
                need_read_table = false;
            }

            if self.stored_mode {
                if finish && remaining == 0 && self.stored_block_size != 0 {
                    return Err(data_err());
                }
                let mut num = (self.stored_block_size as u64).min(remaining) as usize;
                self.stored_block_size -= num as u32;
                remaining -= num as u64;
                debug_assert!(inp.bitcnt == 0 || self.nsis);
                // NSIS: bits may remain in the bit buffer
                while num != 0 && inp.bitcnt >= 8 {
                    if self.pos >= self.flush_at {
                        self.flush(out)?;
                    }
                    let b = inp.read_bits(8)? as u8;
                    self.win[self.pos] = b;
                    self.pos += 1;
                    num -= 1;
                }
                while num != 0 {
                    if self.pos >= self.flush_at {
                        self.flush(out)?;
                        if let Some(p) = progress {
                            p.progress(inp.consumed + inp.pos as u64, self.out_processed)?;
                        }
                    }
                    if inp.pos == inp.len && !inp.next_slice()? {
                        return Err(SzError::UnexpectedEnd);
                    }
                    let k = num.min(self.flush_at - self.pos).min(inp.len - inp.pos);
                    // SAFETY: k <= remaining slice bytes and <= free window space.
                    unsafe {
                        std::ptr::copy_nonoverlapping(inp.ptr.add(inp.pos), self.win.as_mut_ptr().add(self.pos), k);
                    }
                    inp.pos += k;
                    self.pos += k;
                    num -= k;
                }
                need_read_table = self.stored_block_size == 0;
                continue;
            }

            let mut got_eob = false;
            while remaining != 0 {
                if self.pos >= self.flush_at {
                    self.flush(out)?;
                    if let Some(p) = progress {
                        let in_now = inp.consumed + inp.pos as u64;
                        p.progress(in_now, self.out_processed)?;
                        last_progress_in = in_now;
                    }
                }
                if inp.len - inp.pos >= FAST_IN_MARGIN {
                    let mut out_lim = self.flush_at;
                    if remaining < (self.flush_at + max_match) as u64 {
                        let lim = (self.pos as u64 + remaining).saturating_sub(max_match as u64);
                        out_lim = out_lim.min(lim as usize);
                    }
                    if self.pos < out_lim {
                        let start = self.pos;
                        // SAFETY: preconditions checked just above; bitcnt < 8 holds in slow mode.
                        let r = unsafe {
                            if self.deflate64 { self.fast_loop::<true>(inp, out_lim) } else { self.fast_loop::<false>(inp, out_lim) }
                        };
                        inp.enter_slow_mode();
                        remaining -= (self.pos - start) as u64;
                        match r {
                            FastExit::Limit => continue,
                            FastExit::Eob => {
                                got_eob = true;
                                break;
                            }
                            FastExit::Bad => return Err(data_err()),
                        }
                    }
                }
                // slow path: one symbol
                let e = inp.decode_slow(&self.lit, LIT_TABLE_BITS)?;
                if e & E_LIT != 0 {
                    self.win[self.pos] = (e >> E_VAL_SHIFT) as u8;
                    self.pos += 1;
                    remaining -= 1;
                    continue;
                }
                if e & E_EOB != 0 {
                    got_eob = true;
                    break;
                }
                if e & E_BAD != 0 {
                    return Err(data_err());
                }
                let ex = (e >> E_EXTRA_SHIFT) & 0x1F;
                let len = (e >> E_VAL_SHIFT) as usize + inp.read_bits(ex)? as usize;
                let d = inp.decode_slow(&self.dist, DIST_TABLE_BITS)?;
                if d & E_BAD != 0 {
                    return Err(data_err());
                }
                let ex = (d >> E_EXTRA_SHIFT) & 0x1F;
                let dist = (d >> E_VAL_SHIFT) as usize + inp.read_bits(ex)? as usize;
                if dist > self.pos {
                    return Err(data_err());
                }
                let loc = (len as u64).min(remaining) as usize;
                self.copy_match_slow(dist, loc);
                remaining -= loc as u64;
                // (a match cut by out_size: the rest is dropped, as CCoder does when it
                // finishes without resuming)
            }
            if got_eob {
                need_read_table = true;
            } else if finish && remaining == 0 {
                let e = inp.decode_slow(&self.lit, LIT_TABLE_BITS)?;
                if e & E_EOB == 0 {
                    return Err(data_err());
                }
                need_read_table = true;
            }
            if let Some(p) = progress {
                let in_now = inp.consumed + inp.pos as u64;
                if in_now - last_progress_in >= (1 << 21) {
                    self.flush(out)?;
                    p.progress(in_now, self.out_processed)?;
                    last_progress_in = in_now;
                }
            }
        }
        Ok(())
    }
}

/// Copies `len` bytes from `op - dist` to `op` (LZ77 semantics: overlapping allowed).
/// May write up to 16 bytes past `op + len`.
///
/// # Safety
/// `dist >= 1`, `op - dist` and `op + len + 16` inside the same allocation.
#[inline(always)]
unsafe fn copy_match(op: *mut u8, dist: usize, len: usize) {
    debug_assert!(dist >= 1);
    // SAFETY: per the function contract.
    unsafe {
        let mut src = op.sub(dist) as *const u8;
        let mut dst = op;
        let end = op.add(len);
        if dist >= 16 {
            loop {
                (dst as *mut [u8; 16]).write_unaligned((src as *const [u8; 16]).read_unaligned());
                src = src.add(16);
                dst = dst.add(16);
                if dst >= end {
                    break;
                }
            }
        } else if dist >= 8 {
            loop {
                (dst as *mut u64).write_unaligned((src as *const u64).read_unaligned());
                src = src.add(8);
                dst = dst.add(8);
                if dst >= end {
                    break;
                }
            }
        } else if dist == 1 {
            let v = u64::from_ne_bytes([*src; 8]);
            loop {
                (dst as *mut u64).write_unaligned(v);
                (dst.add(8) as *mut u64).write_unaligned(v);
                dst = dst.add(16);
                if dst >= end {
                    break;
                }
            }
        } else {
            // 2..=7: expand the pattern to 8 bytes, then step by a multiple of dist.
            if len <= 8 {
                for i in 0..len {
                    *dst.add(i) = *src.add(i);
                }
                return;
            }
            for i in 0..8 {
                *dst.add(i) = *src.add(i);
            }
            let step = 8 - 8 % dist; // multiple of dist, >= 6
            let mut d2 = dst.add(step);
            let s2 = dst as *const u8;
            let pat = (s2 as *const u64).read_unaligned();
            while d2 < end {
                (d2 as *mut u64).write_unaligned(pat);
                d2 = d2.add(step);
            }
        }
    }
}

impl Decoder for DeflateDecoder {
    fn set_finish_mode(&mut self, finish: bool) {
        self.need_finish_input = finish;
    }

    fn decode(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        self.ensure_window(out_size);
        // CLzOutWindow::Init(_outWasInit & _keepHistory)
        if !(self.out_was_init && self.keep_history) {
            self.pos = 0;
        } else if self.pos >= self.flush_at {
            self.win.copy_within(self.pos - HIST..self.pos, 0);
            self.pos = HIST;
        }
        self.out_was_init = true;
        self.flushed = self.pos;
        self.out_processed = 0;
        self.final_block = false;
        self.finished = false;
        self.stored_mode = false;

        let mut inp = BitIn::new(input);
        let res = self.decode_stream(&mut inp, output, out_size, progress);
        inp.finish();
        self.in_processed = inp.consumed;
        let fres = self.flush(output);
        res?;
        fres
    }

    fn in_processed(&self) -> Option<u64> {
        Some(self.in_processed)
    }
}
