//! Port of 7z2606-src/C/Lzma2DecMt.c: LZMA2 decoding, single-threaded (`Lzma2Dec_Decode_ST`)
//! and multithreaded over independent blocks (dictionary resets), using [`crate::mtdec`].
//!
//! The MT path produces exactly the same output as the ST path: a block is decoded in parallel
//! only when the parser proves it is self-contained and fits the block limits; any other case
//! (oversized block, truncated / corrupt data, declared output size reached) falls back to the ST
//! decoder from the start of that block, exactly like Lzma2DecMt.c switches to its ST mode.

use crate::lzma2_dec::{Lzma2Dec, Lzma2ParseStatus};
use crate::lzma_dec::{FinishMode, LzmaStatus, SRes};
use crate::mtdec::with_ordered_pool;
use std::io::{BufRead, Read, Write};
use sz_core::{CoderProgress, Result, SzError};

/// Default `outBlockMax` (LZMA2DECMT_OUT_BLOCK_MAX_DEFAULT).
pub const LZMA2DECMT_OUT_BLOCK_MAX_DEFAULT: usize = 1 << 28;

/// CLzma2DecMtProps.
#[derive(Debug, Clone, Copy)]
pub struct Lzma2DecMtProps {
    pub in_buf_size_st: usize,
    pub out_step_st: usize,
    pub num_threads: u32,
    pub in_buf_size_mt: usize,
    pub out_block_max: usize,
    pub in_block_max: usize,
}

impl Default for Lzma2DecMtProps {
    /// Lzma2DecMtProps_Init.
    fn default() -> Self {
        Lzma2DecMtProps {
            in_buf_size_st: 1 << 20,
            out_step_st: 1 << 20,
            num_threads: 1,
            in_buf_size_mt: 1 << 18,
            out_block_max: LZMA2DECMT_OUT_BLOCK_MAX_DEFAULT,
            in_block_max: LZMA2DECMT_OUT_BLOCK_MAX_DEFAULT + LZMA2DECMT_OUT_BLOCK_MAX_DEFAULT / 16,
        }
    }
}

/// Outcome counters of [`lzma2_decode`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Lzma2DecodeStats {
    pub in_processed: u64,
    pub out_processed: u64,
    /// True if the multithreaded path decoded at least one block.
    pub used_mt: bool,
}

fn data_err() -> SzError {
    SzError::Data(String::new())
}

/// `Lzma2Dec_Decode_ST` with a fresh decoder. Decodes `input` (consuming only stream bytes) to
/// `output`. `out_size` is the remaining expected output size.
#[allow(clippy::too_many_arguments)]
pub fn lzma2_decode_st(
    dec: &mut Lzma2Dec,
    prop: u8,
    props: &Lzma2DecMtProps,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    out_size: Option<u64>,
    finish_mode: bool,
    progress: Option<&dyn CoderProgress>,
    stats: &mut Lzma2DecodeStats,
) -> Result<()> {
    dec.allocate(prop)?;
    dec.init();
    let in_base = stats.in_processed;
    let out_base = stats.out_processed;
    let mut in_prev = stats.in_processed;
    let mut out_prev = stats.out_processed;
    let mut out_processed: u64 = 0;
    let mut wr_pos = dec.decoder.dic_pos;
    loop {
        let data = input.fill_buf()?;
        let dic_pos = dec.decoder.dic_pos;
        let mut size = {
            let mut next = dec.decoder.dic_buf_size();
            if next - wr_pos > props.out_step_st {
                next = wr_pos + props.out_step_st;
            }
            next - dic_pos
        };
        let mut finish = FinishMode::Any;
        if let Some(os) = out_size {
            let rem = os - out_processed;
            if size as u64 >= rem {
                size = rem as usize;
                if finish_mode {
                    finish = FinishMode::End;
                }
            }
        }
        let r = dec.decode_to_dic(dic_pos + size, data, finish);
        let in_processed = r.consumed;
        input.consume(in_processed);
        stats.in_processed += in_processed as u64;
        let out_cur = dec.decoder.dic_pos - dic_pos;
        out_processed += out_cur as u64;
        stats.out_processed = out_base + out_processed;
        let out_finished = out_size.is_some_and(|os| os <= out_processed);
        let need_stop = r.res != SRes::Ok
            || (in_processed == 0 && out_cur == 0)
            || r.status == LzmaStatus::FinishedWithMark
            || (!finish_mode && out_finished);
        if need_stop || out_cur >= size {
            output.write_all(&dec.decoder.dic[wr_pos..dec.decoder.dic_pos])?;
            if dec.decoder.dic_pos == dec.decoder.dic_buf_size() {
                dec.decoder.dic_pos = 0;
            }
            wr_pos = dec.decoder.dic_pos;
            if need_stop {
                if r.res != SRes::Ok {
                    return Err(data_err());
                }
                if r.status == LzmaStatus::FinishedWithMark {
                    if finish_mode && out_size.is_some_and(|os| os != out_processed) {
                        return Err(data_err());
                    }
                    return Ok(());
                }
                if !finish_mode && out_finished {
                    return Ok(());
                }
                if r.status == LzmaStatus::NeedsMoreInput {
                    return Err(SzError::UnexpectedEnd);
                }
                return Err(data_err());
            }
        }
        if let Some(p) = progress {
            if stats.in_processed - in_prev >= 1 << 22 || stats.out_processed - out_prev >= 1 << 22 {
                p.progress(stats.in_processed - in_base, stats.out_processed - out_base)?;
                in_prev = stats.in_processed;
                out_prev = stats.out_processed;
            }
        }
    }
}

/// `BufRead` over a list of owned byte pieces followed by another reader.
struct ChainRead<'a> {
    pieces: Vec<Vec<u8>>,
    idx: usize,
    pos: usize,
    rest: &'a mut dyn BufRead,
}

impl Read for ChainRead<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = {
            let d = self.fill_buf()?;
            let n = d.len().min(buf.len());
            buf[..n].copy_from_slice(&d[..n]);
            n
        };
        self.consume(n);
        Ok(n)
    }
}

impl BufRead for ChainRead<'_> {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        while self.idx < self.pieces.len() && self.pos == self.pieces[self.idx].len() {
            self.idx += 1;
            self.pos = 0;
        }
        if self.idx < self.pieces.len() {
            return Ok(&self.pieces[self.idx][self.pos..]);
        }
        self.rest.fill_buf()
    }
    fn consume(&mut self, amt: usize) {
        if self.idx < self.pieces.len() {
            self.pos += amt;
        } else {
            self.rest.consume(amt);
        }
    }
}

/// One parsed self-contained block.
struct Block {
    data: Vec<u8>,
    out_size: usize,
}

enum ParseOutcome {
    /// Independent block; `end_of_stream` if it ends with the end marker.
    Block(Block, bool),
    /// Block can't be decoded in MT mode; ST must continue from these bytes.
    Fallback(Vec<u8>),
}

/// Parses the next block (role of Lzma2DecMt_MtCallback_Parse). `carry` holds already-consumed
/// bytes that start the block.
fn parse_block(
    input: &mut dyn BufRead,
    carry: Vec<u8>,
    props: &Lzma2DecMtProps,
    out_rem: Option<u64>,
    consumed: &mut u64,
) -> Result<(ParseOutcome, Vec<u8>)> {
    let mut p = Lzma2Dec::new();
    p.init();
    let mut limit = props.out_block_max;
    if let Some(rem) = out_rem {
        if limit as u64 >= rem {
            limit = rem as usize;
        }
    }
    let mut blk = carry;
    let mut carry_pos = 0usize;
    loop {
        // feed carried bytes first, then the input
        let (status, used) = if carry_pos < blk.len() {
            let (s, u) = p.parse(limit - p.decoder.dic_pos, &blk[carry_pos..], true);
            carry_pos += u;
            (s, u)
        } else {
            let data = input.fill_buf()?;
            if data.is_empty() {
                return Ok((ParseOutcome::Fallback(blk), Vec::new()));
            }
            let (s, u) = p.parse(limit - p.decoder.dic_pos, data, true);
            blk.extend_from_slice(&data[..u]);
            input.consume(u);
            *consumed += u as u64;
            carry_pos = blk.len();
            (s, u)
        };
        let _ = used;
        if blk.len() > props.in_block_max {
            return Ok((ParseOutcome::Fallback(blk), Vec::new()));
        }
        match status {
            Lzma2ParseStatus::NewChunk => {
                if p.unpack_size as usize > props.out_block_max - p.decoder.dic_pos {
                    return Ok((ParseOutcome::Fallback(blk), Vec::new()));
                }
            }
            Lzma2ParseStatus::NewBlock => {
                // small blocks (< 16 KiB) are merged with the next one, as in Lzma2DecMt.c
                if p.decoder.dic_pos < (1 << 14) {
                    continue;
                }
                // the control byte of the next block was read: it starts the next block
                debug_assert_eq!(carry_pos, blk.len());
                let next = vec![blk.pop().expect("control byte")];
                let out_size = p.decoder.dic_pos;
                return Ok((ParseOutcome::Block(Block { data: blk, out_size }, false), next));
            }
            Lzma2ParseStatus::Lzma(LzmaStatus::NeedsMoreInput) => {}
            Lzma2ParseStatus::Lzma(LzmaStatus::FinishedWithMark) => {
                if carry_pos != blk.len() {
                    return Ok((ParseOutcome::Fallback(blk), Vec::new()));
                }
                let out_size = p.decoder.dic_pos;
                return Ok((ParseOutcome::Block(Block { data: blk, out_size }, true), Vec::new()));
            }
            _ => return Ok((ParseOutcome::Fallback(blk), Vec::new())),
        }
    }
}

/// Decodes one block in a worker (role of Lzma2DecMt_MtCallback_PreCode / _Code).
fn code_block(prop: u8, blk: &Block, end_of_stream: bool) -> Option<Vec<u8>> {
    let mut d = Lzma2Dec::new();
    d.allocate_probs(prop).ok()?;
    d.decoder.set_dic(vec![0u8; blk.out_size]);
    d.init();
    let r = d.decode_to_dic(blk.out_size, &blk.data, FinishMode::End);
    if r.res != SRes::Ok || r.consumed != blk.data.len() || d.decoder.dic_pos != blk.out_size {
        return None;
    }
    let ok = if end_of_stream {
        r.status == LzmaStatus::FinishedWithMark
    } else {
        r.status == LzmaStatus::NeedsMoreInput
    };
    if !ok {
        return None;
    }
    Some(d.decoder.take_dic())
}

/// Lzma2DecMt_Decode: decodes an LZMA2 stream with `props.num_threads` threads.
#[allow(clippy::too_many_arguments)]
pub fn lzma2_decode(
    prop: u8,
    props: &Lzma2DecMtProps,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    out_size: Option<u64>,
    finish_mode: bool,
    progress: Option<&dyn CoderProgress>,
    stats: &mut Lzma2DecodeStats,
) -> Result<()> {
    *stats = Lzma2DecodeStats::default();
    if prop > 40 {
        return Err(SzError::Unsupported("LZMA2 dictionary property".into()));
    }
    if props.num_threads <= 1 {
        let mut dec = Lzma2Dec::new();
        return lzma2_decode_st(&mut dec, prop, props, input, output, out_size, finish_mode, progress, stats);
    }

    // ---- MT mode ----
    let num_threads = props.num_threads as usize;
    let mut consumed: u64 = 0;
    let mut written: u64 = 0;
    let mut parsed_out: u64 = 0;
    let mut mt_err: Option<SzError> = None;
    // input bytes the ST continuation must decode, in stream order
    let mut st_pieces: Vec<Vec<u8>> = Vec::new();
    let mut need_st = false;

    with_ordered_pool::<(Block, Option<Vec<u8>>), _>(num_threads, |pool| {
        let mut carry: Vec<u8> = Vec::new();
        let mut stop_parsing = false;
        let mut parse_fallback: Option<Vec<u8>> = None;
        let mut worker_failed = false;
        loop {
            while !stop_parsing && pool.pending() <= num_threads {
                let out_rem = out_size.map(|os| os - parsed_out.min(os));
                match parse_block(input, std::mem::take(&mut carry), props, out_rem, &mut consumed) {
                    Err(e) => {
                        mt_err = Some(e);
                        stop_parsing = true;
                    }
                    Ok((ParseOutcome::Fallback(blk), _)) => {
                        parse_fallback = Some(blk);
                        stop_parsing = true;
                    }
                    Ok((ParseOutcome::Block(b, end), next)) => {
                        parsed_out += b.out_size as u64;
                        carry = next;
                        if end {
                            stop_parsing = true;
                        }
                        pool.submit(move || {
                            let out = code_block(prop, &b, end);
                            (b, out)
                        });
                    }
                }
            }
            let Some((b, out)) = pool.next_result() else { break };
            if mt_err.is_some() {
                continue;
            }
            match out {
                Some(out) if !worker_failed => {
                    if let Err(e) = output.write_all(&out) {
                        mt_err = Some(e.into());
                        stop_parsing = true;
                        continue;
                    }
                    written += out.len() as u64;
                    stats.used_mt = true;
                    if let Some(p) = progress {
                        if let Err(e) = p.progress(consumed, written) {
                            mt_err = Some(e);
                            stop_parsing = true;
                        }
                    }
                }
                _ => {
                    // this block and all later ones go to the ST decoder
                    worker_failed = true;
                    stop_parsing = true;
                    st_pieces.push(b.data);
                }
            }
        }
        if worker_failed {
            need_st = true;
            st_pieces.push(std::mem::take(&mut carry));
        }
        if let Some(blk) = parse_fallback {
            need_st = true;
            st_pieces.push(blk);
        }
    });
    if let Some(e) = mt_err {
        stats.in_processed = consumed;
        stats.out_processed = written;
        return Err(e);
    }
    if !need_st {
        stats.in_processed = consumed;
        stats.out_processed = written;
        if finish_mode && out_size.is_some_and(|os| os != written) {
            return Err(data_err());
        }
        return Ok(());
    }
    let pieces = st_pieces;
    // ST continuation from the first block that was not decoded in MT mode
    let pieces: Vec<Vec<u8>> = pieces.into_iter().filter(|p| !p.is_empty()).collect();
    let piece_bytes: u64 = pieces.iter().map(|p| p.len() as u64).sum();
    let mut chain = ChainRead { pieces, idx: 0, pos: 0, rest: input };
    let mut st_stats = Lzma2DecodeStats::default();
    let mut dec = Lzma2Dec::new();
    let res = lzma2_decode_st(
        &mut dec,
        prop,
        props,
        &mut chain,
        output,
        out_size.map(|os| os.saturating_sub(written)),
        finish_mode,
        progress,
        &mut st_stats,
    );
    // bytes consumed from `input` = MT consumption - piece bytes not consumed by ST
    stats.in_processed = consumed - piece_bytes + st_stats.in_processed;
    stats.out_processed = written + st_stats.out_processed;
    res
}
