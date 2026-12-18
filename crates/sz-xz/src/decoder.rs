//! Port of 7z2606-src/CPP/7zip/Compress/XzDecoder.cpp (`NCompress::NXz::CDecoder` /
//! `CComDecoder`) and of the stream drivers of 7z2606-src/C/XzDec.c: `XzDecMt_Decode_ST`,
//! `XzDecMt_Decode`, and the block-parallel decoding of `XzDecMt_Callback_*` + MtDec.c.
//!
//! Multi-threaded decoding (as in 7-Zip): the calling thread parses the stream; every block whose
//! header stores both pack and unpack sizes is read whole and decoded on a worker thread into
//! its own output buffer (`XzUnpacker` in "out-buf" random block mode). Results are written in
//! block order. Blocks without sizes (or too large for the memory limit, or past the requested
//! output size) are decoded on the calling thread, exactly as the single-threaded decoder does.

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::sync::atomic::{AtomicBool, Ordering};

use crossbeam_channel as chan;
use sz_core::{CoderProgress, Decoder, Result, SzError};

use crate::xz::*;
use crate::xz_dec::*;

/// `XzDecMtProps.outStep_ST`
const OUT_STEP_ST: usize = 1 << 20;
const PROGRESS_STEP: u64 = 1 << 22;

/// `NCompress::NXz::CDecoder` + `CComDecoder`.
pub struct XzDecoder {
    finish_mode: bool,
    num_threads: u32,
    mem_use_max: u64,
    concatenated: bool,
    stat: XzStatInfo,
    dec: XzUnpacker,
    out_buf: Vec<u8>,
}

impl Default for XzDecoder {
    fn default() -> Self {
        Self::new()
    }
}

/// Bookkeeping of `CXzDecMt` used by the single-threaded loop.
struct Ctx<'a> {
    dec: &'a mut XzUnpacker,
    out_buf: &'a mut [u8],
    out_pos: usize,
    out_size: Option<u64>,
    finish_mode: bool,
    in_processed: u64,
    out_processed: u64,
    code_res: SRes,
    status: CoderStatus,
    progress: Option<&'a dyn CoderProgress>,
    in_prev: u64,
    out_prev: u64,
}

fn io_err(e: std::io::Error) -> SzError {
    SzError::Io(e)
}

fn fill_buf(input: &mut dyn BufRead) -> Result<&[u8]> {
    loop {
        match input.fill_buf() {
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io_err(e)),
        }
    }
    input.fill_buf().map_err(io_err)
}

impl Ctx<'_> {
    fn flush(&mut self, output: &mut dyn Write) -> Result<()> {
        if self.out_pos != 0 {
            output.write_all(&self.out_buf[..self.out_pos]).map_err(io_err)?;
            self.out_pos = 0;
        }
        Ok(())
    }

    fn report_progress(&mut self, force: bool) -> Result<()> {
        if let Some(p) = self.progress
            && (force || self.in_processed - self.in_prev >= PROGRESS_STEP || self.out_processed - self.out_prev >= PROGRESS_STEP)
        {
            p.progress(self.in_processed, self.out_processed)?;
            self.in_prev = self.in_processed;
            self.out_prev = self.out_processed;
        }
        Ok(())
    }

    /// One iteration of the `XzDecMt_Decode_ST` loop. Returns (consumed input, finished).
    fn step(&mut self, output: &mut dyn Write, src: &[u8], src_finished: bool) -> Result<(usize, bool)> {
        let mut out_size = OUT_STEP_ST - self.out_pos;
        let mut finish_mode = CoderFinishMode::Any;
        if let Some(limit) = self.out_size {
            let rem = limit - self.out_processed;
            if out_size as u64 >= rem {
                out_size = rem as usize;
                if self.finish_mode {
                    finish_mode = CoderFinishMode::End;
                }
            }
        }
        let r = self.dec.code(Some(&mut self.out_buf[self.out_pos..]), out_size, src, src_finished, finish_mode);
        self.code_res = r.res;
        self.status = r.status;
        self.out_pos += r.dest_len;
        self.in_processed += r.src_len as u64;
        self.out_processed += r.dest_len as u64;
        let finished = ((r.src_len == 0 && r.dest_len == 0) || r.res.is_err()) && !self.dec.header_parsed_ok;
        if finished || r.dest_len >= out_size {
            self.flush(output)?;
        }
        if r.res.is_ok() {
            self.report_progress(false)?;
        }
        Ok((r.src_len, finished))
    }
}

/// A block handed to a worker thread.
struct Job {
    seq: u64,
    flags: XzStreamFlags,
    /// block header + packed data + padding + check
    data: Vec<u8>,
    unpack_size: usize,
    /// input offset of the block start
    in_offset: u64,
    /// memory accounted for this job
    bytes: u64,
}

struct JobResult {
    seq: u64,
    out: Vec<u8>,
    /// `Ok` and `FinishedWithMark` if the block was decoded correctly
    res: SRes,
    status: CoderStatus,
    src_len: usize,
    in_offset: u64,
    data: Vec<u8>,
    unpack_size: u64,
    bytes: u64,
}

/// Decodes one block in random block mode (`XzDecMt_Callback_Code` for a whole block).
fn decode_job(dec: &mut XzUnpacker, job: Job, out: Vec<u8>) -> JobResult {
    let mut out = out;
    if out.len() < job.unpack_size {
        out.resize(job.unpack_size, 0);
    } else {
        out.truncate(job.unpack_size);
    }
    dec.init();
    dec.stream_flags = job.flags;
    dec.prepare_to_random_block_decoding();
    dec.set_out_buf(Some(out));
    let r = dec.code(None, job.unpack_size, &job.data, true, CoderFinishMode::End);
    let mut out = dec.take_out_buf();
    let written = dec.out_data_written;
    out.truncate(written);
    let mut res = r.res;
    let mut status = r.status;
    if res.is_ok() && (status != CoderStatus::FinishedWithMark || r.src_len != job.data.len()) {
        res = Err(XzError::Data);
        status = CoderStatus::NotSpecified;
    }
    JobResult {
        seq: job.seq,
        out,
        res,
        status,
        src_len: r.src_len,
        in_offset: job.in_offset,
        data: job.data,
        unpack_size: job.unpack_size as u64,
        bytes: job.bytes,
    }
}

/// State of the multi-threaded block pipeline on the calling thread.
struct MtPipe<'s> {
    job_tx: Option<chan::Sender<Job>>,
    res_rx: chan::Receiver<JobResult>,
    buf_tx: chan::Sender<Vec<u8>>,
    data_pool: Vec<Vec<u8>>,
    abort: &'s AtomicBool,
    next_seq: u64,
    next_write: u64,
    ready: BTreeMap<u64, JobResult>,
    in_flight: usize,
    in_flight_bytes: u64,
    pending_out: u64,
    max_in_flight: usize,
    max_in_flight_bytes: u64,
    /// the first failed job (in stream order): (res, status, in_processed)
    failed: Option<(SRes, CoderStatus, u64)>,
}

impl MtPipe<'_> {
    /// Writes the results that are ready, in stream order, then waits until at most `wait_for`
    /// jobs are in flight.
    fn drain(&mut self, ctx: &mut Ctx, output: &mut dyn Write, wait_for: usize) -> Result<()> {
        loop {
            while let Some(r) = self.ready.remove(&self.next_write) {
                self.next_write += 1;
                self.in_flight -= 1;
                self.in_flight_bytes -= r.bytes;
                self.pending_out -= r.unpack_size;
                if self.failed.is_some() {
                    continue;
                }
                if !r.out.is_empty() {
                    output.write_all(&r.out).map_err(io_err)?;
                    ctx.out_processed += r.out.len() as u64;
                }
                if let Err(e) = r.res {
                    self.failed = Some((Err(e), r.status, r.in_offset + r.src_len as u64));
                    self.abort.store(true, Ordering::Relaxed);
                } else {
                    ctx.report_progress(false)?;
                }
                let mut data = r.data;
                data.clear();
                if self.data_pool.len() < self.max_in_flight {
                    self.data_pool.push(data);
                }
                let _ = self.buf_tx.try_send(r.out);
            }
            if self.in_flight <= wait_for {
                return Ok(());
            }
            match self.res_rx.recv() {
                Ok(r) => {
                    self.ready.insert(r.seq, r);
                }
                Err(_) => return Err(SzError::Other("xz: worker thread failed".into())),
            }
        }
    }

    fn poll(&mut self) {
        while let Ok(r) = self.res_rx.try_recv() {
            self.ready.insert(r.seq, r);
        }
    }
}

impl XzDecoder {
    pub fn new() -> Self {
        XzDecoder {
            finish_mode: false,
            num_threads: 1,
            mem_use_max: (std::mem::size_of::<usize>() as u64) << 28,
            concatenated: true,
            stat: XzStatInfo::default(),
            dec: XzUnpacker::new(),
            out_buf: Vec::new(),
        }
    }

    /// ICompressSetCoderMt::SetNumberOfThreads
    pub fn set_num_threads(&mut self, n: u32) {
        self.num_threads = n.max(1);
    }

    /// ICompressSetMemLimit::SetMemLimit
    pub fn set_mem_limit(&mut self, mem: u64) {
        self.mem_use_max = mem;
    }

    /// If `false`, decoding stops after the first xz stream (and its stream padding); the
    /// following data are left unread in the input. Default: `true` (decode all concatenated
    /// streams, as 7-Zip does).
    pub fn set_concatenated(&mut self, v: bool) {
        self.concatenated = v;
    }

    /// `CDecoder::Stat` of the last `decode`.
    pub fn stat(&self) -> &XzStatInfo {
        &self.stat
    }

    /// `CDecoder::Decode`
    pub fn decode_stream(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        out_size: Option<u64>,
        finish: bool,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        self.stat = XzStatInfo::default();
        if self.out_buf.len() != OUT_STEP_ST {
            self.out_buf = vec![0u8; OUT_STEP_ST];
        }
        self.dec.init();
        self.dec.set_out_buf(None);
        let use_mt = self.num_threads > 1;
        self.dec.parse_mode = use_mt;
        self.dec.single_stream = !self.concatenated;
        let mut ctx = Ctx {
            dec: &mut self.dec,
            out_buf: &mut self.out_buf,
            out_pos: 0,
            out_size,
            finish_mode: finish,
            in_processed: 0,
            out_processed: 0,
            code_res: Ok(()),
            status: CoderStatus::NotSpecified,
            progress,
            in_prev: 0,
            out_prev: 0,
        };
        if use_mt {
            run_mt(&mut ctx, input, output, self.num_threads as usize, self.mem_use_max)?;
        } else {
            run_st(&mut ctx, input, output)?;
        }
        let Ctx { in_processed, out_processed, code_res, mut status, .. } = ctx;
        let dec = &mut self.dec;
        dec.parse_mode = false;
        dec.header_parsed_ok = false;
        if !self.concatenated && code_res.is_ok() && dec.num_finished_streams != 0 && dec.state == XzState::StreamHeader && dec.pos == 0 {
            // single-stream mode: the stream (and its padding) ended before the next signature
            dec.state = XzState::StreamPadding;
            status = CoderStatus::NeedsMoreInput;
        }
        // decoding was stopped by the output size limit (C: `parsing_Truncated` of the MT decoder;
        // we apply it to the single-threaded path too, so that a partial decode requested by the
        // caller is not reported as a data error unless finish mode is set)
        let truncated = out_size == Some(out_processed);
        xz_stat_info_set_stat(dec, finish, in_processed, code_res, status, truncated, &mut self.stat);
        self.stat.out_size = out_processed;
        self.stat.is_mt = use_mt;
        if let Some(p) = progress {
            p.progress(self.stat.in_size, out_processed)?;
        }
        let mut res = self.stat.decode_res;
        if res.is_ok()
            && finish
            && let Some(limit) = out_size
            && limit != out_processed
        {
            res = Err(XzError::Data);
        }
        res.map_err(SzError::from)
    }
}

/// `XzDecMt_Decode_ST`
fn run_st(ctx: &mut Ctx, input: &mut dyn BufRead, output: &mut dyn Write) -> Result<()> {
    loop {
        let buf = fill_buf(input)?;
        let src_finished = buf.is_empty();
        let (n, finished) = ctx.step(output, buf, src_finished)?;
        input.consume(n);
        if finished {
            return Ok(());
        }
    }
}

/// Reads exactly `len` bytes into `dst` (appending). Returns false on a short read.
fn read_payload(input: &mut dyn BufRead, dst: &mut Vec<u8>, mut len: usize) -> Result<bool> {
    while len != 0 {
        let buf = fill_buf(input)?;
        if buf.is_empty() {
            return Ok(false);
        }
        let n = buf.len().min(len);
        dst.extend_from_slice(&buf[..n]);
        input.consume(n);
        len -= n;
    }
    Ok(true)
}

/// `XzDecMt_Decode` with `numThreads > 1`.
fn run_mt(ctx: &mut Ctx, input: &mut dyn BufRead, output: &mut dyn Write, num_threads: usize, mem_use_max: u64) -> Result<()> {
    let abort = AtomicBool::new(false);
    let max_in_flight = num_threads * 2;
    let (job_tx, job_rx) = chan::bounded::<Job>(max_in_flight);
    let (res_tx, res_rx) = chan::unbounded::<JobResult>();
    let (buf_tx, buf_rx) = chan::bounded::<Vec<u8>>(max_in_flight + num_threads);
    let block_max = mem_use_max / 2 / num_threads as u64;

    std::thread::scope(|s| -> Result<()> {
        for _ in 0..num_threads {
            let job_rx = job_rx.clone();
            let res_tx = res_tx.clone();
            let buf_rx = buf_rx.clone();
            let abort = &abort;
            s.spawn(move || {
                let mut dec = XzUnpacker::new();
                while let Ok(job) = job_rx.recv() {
                    let out = buf_rx.try_recv().unwrap_or_default();
                    let r = if abort.load(Ordering::Relaxed) {
                        JobResult {
                            seq: job.seq,
                            out,
                            res: Err(XzError::Fail),
                            status: CoderStatus::NotSpecified,
                            src_len: 0,
                            in_offset: job.in_offset,
                            data: job.data,
                            unpack_size: job.unpack_size as u64,
                            bytes: job.bytes,
                        }
                    } else {
                        decode_job(&mut dec, job, out)
                    };
                    if res_tx.send(r).is_err() {
                        break;
                    }
                }
            });
        }
        drop(job_rx);
        drop(res_tx);
        drop(buf_rx);

        let mut pipe = MtPipe {
            job_tx: Some(job_tx),
            res_rx,
            buf_tx,
            data_pool: Vec::new(),
            abort: &abort,
            next_seq: 0,
            next_write: 0,
            ready: BTreeMap::new(),
            in_flight: 0,
            in_flight_bytes: 0,
            pending_out: 0,
            max_in_flight,
            max_in_flight_bytes: (mem_use_max / 2).max(1),
            failed: None,
        };
        let r = mt_loop(ctx, input, output, &mut pipe, block_max);
        // stop the workers
        pipe.job_tx = None;
        if r.is_err() {
            abort.store(true, Ordering::Relaxed);
        }
        let r = r.and_then(|_| pipe.drain(ctx, output, 0));
        if r.is_err() {
            abort.store(true, Ordering::Relaxed);
            while pipe.res_rx.recv().is_ok() {}
            return r;
        }
        if let Some((res, status, in_processed)) = pipe.failed {
            ctx.code_res = res;
            ctx.status = status;
            ctx.in_processed = in_processed;
            // no extra size in this state (see XzStatInfo_SetStat)
            ctx.dec.state = XzState::Block;
        }
        Ok(())
    })
}

fn mt_loop(ctx: &mut Ctx, input: &mut dyn BufRead, output: &mut dyn Write, pipe: &mut MtPipe, block_max: u64) -> Result<()> {
    loop {
        let buf = fill_buf(input)?;
        let src_finished = buf.is_empty();
        let (n, finished) = ctx.step(output, buf, src_finished)?;
        input.consume(n);
        if finished {
            return Ok(());
        }
        if !ctx.dec.header_parsed_ok {
            continue;
        }
        ctx.dec.header_parsed_ok = false;
        let block = ctx.dec.block;
        let unpack = block.unpack_size;
        let out_room = match ctx.out_size {
            Some(limit) => limit.saturating_sub(ctx.out_processed + pipe.pending_out) >= unpack,
            None => true,
        };
        let check_size = xz_flags_check_size(ctx.dec.stream_flags) as u64;
        let eligible = block.has_pack_size()
            && block.has_unpack_size()
            && unpack != 0
            && unpack <= block_max
            && (unpack as usize) as u64 == unpack
            && block.pack_size < (1u64 << 62)
            && out_room;
        if eligible {
            let header_size = ctx.dec.block_header_size;
            let payload = (block.pack_size + ((0u64.wrapping_sub(block.pack_size)) & 3) + check_size) as usize;
            let in_offset = ctx.in_processed - header_size as u64;
            let mut data = pipe.data_pool.pop().unwrap_or_default();
            data.clear();
            data.reserve(header_size + payload);
            data.extend_from_slice(&ctx.dec.buf[..header_size]);
            let complete = read_payload(input, &mut data, payload)?;
            if !complete {
                // truncated input: decode what we have on this thread (gives the same result
                // as the single-threaded decoder)
                pipe.drain(ctx, output, 0)?;
                if pipe.failed.is_some() {
                    return Ok(());
                }
                if let Err(e) = ctx.dec.init_block_decoder() {
                    ctx.code_res = Err(e);
                    ctx.status = CoderStatus::NotSpecified;
                    return Ok(());
                }
                let mut pos = header_size;
                loop {
                    let (n, finished) = ctx.step(output, &data[pos..], false)?;
                    pos += n;
                    if finished || pos == data.len() {
                        break;
                    }
                }
                continue;
            }
            ctx.in_processed += payload as u64;
            ctx.dec.update_index(header_size as u64 + block.pack_size + check_size, unpack);
            ctx.dec.state = XzState::BlockHeader;
            ctx.dec.pos = 0;
            ctx.flush(output)?;
            let job_bytes = data.len() as u64 + unpack;
            let job =
                Job { seq: pipe.next_seq, flags: ctx.dec.stream_flags, unpack_size: unpack as usize, in_offset, data, bytes: job_bytes };
            pipe.next_seq += 1;
            pipe.in_flight += 1;
            pipe.in_flight_bytes += job_bytes;
            pipe.pending_out += unpack;
            if pipe.job_tx.as_ref().unwrap().send(job).is_err() {
                return Err(SzError::Other("xz: worker thread failed".into()));
            }
            pipe.poll();
            pipe.drain(ctx, output, usize::MAX)?;
            // limit the number of jobs and the memory in flight
            while pipe.failed.is_none()
                && pipe.in_flight > 0
                && (pipe.in_flight >= pipe.max_in_flight || pipe.in_flight_bytes > pipe.max_in_flight_bytes)
            {
                let w = pipe.in_flight - 1;
                pipe.drain(ctx, output, w)?;
            }
            if pipe.failed.is_some() {
                return Ok(());
            }
        } else {
            pipe.drain(ctx, output, 0)?;
            if pipe.failed.is_some() {
                return Ok(());
            }
            if let Err(e) = ctx.dec.init_block_decoder() {
                ctx.code_res = Err(e);
                ctx.status = CoderStatus::NotSpecified;
                return Ok(());
            }
        }
    }
}

impl Decoder for XzDecoder {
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
        let finish = self.finish_mode;
        self.decode_stream(input, output, out_size, finish, progress)
    }

    fn in_processed(&self) -> Option<u64> {
        Some(self.stat.in_size)
    }
}
