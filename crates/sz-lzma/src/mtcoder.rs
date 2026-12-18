//! Port of 7z2606-src/C/MtCoder.c (block-parallel coder driver).
//!
//! The input is cut into blocks of `block_size` bytes; each block is coded independently by
//! one of up to `num_threads` worker threads (each with its own coder state, like
//! `CMtCoderThread::index` selecting `coders[index]` in the C code); coded blocks are written
//! out strictly in order. As in MtCoder.c, at most
//! `MTCODER_GET_NUM_BLOCKS_FROM_THREADS(numThreads)` (+1..3 for small blocks) blocks are in
//! flight, a block is "finished" (the last one) when it is shorter than `block_size`, and an
//! input that is an exact multiple of `block_size` gets a trailing empty finished block.
//!
//! Difference from the C structure (output is identical): the Rust `Read`/`Write` streams are not
//! `Send`, so the calling thread does all reading and writing (the C code reads in the worker
//! that holds `readEvent` and writes in the worker that finished the next block in order);
//! workers only code. Worker threads are started lazily, one per read block, up to the limit.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use sz_core::{CoderProgress, SzError};

pub const MTCODER_THREADS_MAX: usize = 256;

#[inline]
pub const fn mtcoder_get_num_blocks_from_threads(n: usize) -> usize {
    n + n / 8 + 1
}
pub const MTCODER_BLOCKS_MAX: usize = mtcoder_get_num_blocks_from_threads(MTCODER_THREADS_MAX) + 3;

/// Input of the coder.
pub enum MtInput<'a> {
    Stream(&'a mut dyn Read),
    Mem(&'a [u8]),
}

/// Progress sink handed to the per-block coder (`CMtProgressThunk`): `add(in_delta, out_delta)`.
/// Returns `Err(Aborted)` once any error occurred in the coder (MtProgress_GetError).
pub struct BlockProgress<'a> {
    shared: &'a Shared,
    in_size: u64,
    out_size: u64,
}

impl BlockProgress<'_> {
    /// `MtProgressThunk_Progress`: absolute in/out sizes of the current block.
    pub fn progress(&mut self, in_size: u64, out_size: u64) -> Result<(), SzError> {
        let din = in_size.wrapping_sub(self.in_size);
        let dout = out_size.wrapping_sub(self.out_size);
        self.in_size = in_size;
        self.out_size = out_size;
        self.shared.total_in.fetch_add(din, Ordering::Relaxed);
        self.shared.total_out.fetch_add(dout, Ordering::Relaxed);
        if self.shared.stop.load(Ordering::Relaxed) {
            return Err(SzError::Aborted);
        }
        Ok(())
    }
}

pub struct Shared {
    stop: AtomicBool,
    total_in: AtomicU64,
    total_out: AtomicU64,
}

enum InBlock<'a> {
    Owned(Vec<u8>, usize),
    Borrowed(&'a [u8]),
}

impl InBlock<'_> {
    fn data(&self) -> &[u8] {
        match self {
            InBlock::Owned(v, n) => &v[..*n],
            InBlock::Borrowed(s) => s,
        }
    }
}

struct Job<'a> {
    index: u64,
    input: InBlock<'a>,
    out: Vec<u8>,
    finished: bool,
}

struct Done<'a> {
    index: u64,
    input: InBlock<'a>,
    out: Vec<u8>,
    res: Result<(), SzError>,
}

/// `SeqInStream_ReadMax`.
pub fn read_max(r: &mut dyn Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut pos = 0;
    while pos < buf.len() {
        match r.read(&mut buf[pos..]) {
            Ok(0) => break,
            Ok(n) => pos += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(pos)
}

/// `MtCoder_Code`.
///
/// * `coders`: one coder state per possible thread (`coders.len()` limits the thread count).
/// * `code(coder, src, finished, out, progress)`: codes one block, appending to `out`.
/// * `write(data)`: called on the calling thread, in block order.
#[allow(clippy::too_many_arguments)]
pub fn mt_code<W, C, Wr>(
    input: MtInput<'_>,
    block_size: usize,
    num_threads_max: usize,
    coders: &mut [W],
    code: C,
    mut write: Wr,
    progress: Option<&dyn CoderProgress>,
) -> Result<(), SzError>
where
    W: Send,
    C: Fn(&mut W, &[u8], bool, &mut Vec<u8>, &mut BlockProgress<'_>) -> Result<(), SzError> + Sync,
    Wr: FnMut(&[u8]) -> Result<(), SzError>,
{
    if block_size == 0 {
        return Err(SzError::InvalidArg("block size".into()));
    }
    let num_threads = num_threads_max.clamp(1, MTCODER_THREADS_MAX).min(coders.len().max(1));
    let mut num_blocks_max = mtcoder_get_num_blocks_from_threads(num_threads);
    if block_size < (1 << 26) {
        num_blocks_max += 1;
    }
    if block_size < (1 << 24) {
        num_blocks_max += 1;
    }
    if block_size < (1 << 22) {
        num_blocks_max += 1;
    }
    num_blocks_max = num_blocks_max.min(MTCODER_BLOCKS_MAX);

    let shared = Shared { stop: AtomicBool::new(false), total_in: AtomicU64::new(0), total_out: AtomicU64::new(0) };
    let shared = &shared;
    let code = &code;

    let mut input = input;
    let (job_tx, job_rx) = mpsc::channel::<Job<'_>>();
    let job_rx = Mutex::new(job_rx);
    let job_rx = &job_rx;
    let (done_tx, done_rx) = mpsc::channel::<Done<'_>>();

    std::thread::scope(|scope| {
        let mut coders_iter = coders.iter_mut();
        let mut num_started = 0usize;
        let mut first_err: Option<SzError> = None;
        let mut read_processed = 0u64;
        let mut stop_reading = false;
        let mut next_read: u64 = 0;
        let mut next_write: u64 = 0;
        let mut in_flight = 0usize;
        let mut ready: BTreeMap<u64, Done<'_>> = BTreeMap::new();
        let mut free_in: Vec<Vec<u8>> = Vec::new();
        let mut free_out: Vec<Vec<u8>> = Vec::new();

        let fail = |e: SzError, first_err: &mut Option<SzError>| {
            shared.stop.store(true, Ordering::Relaxed);
            if first_err.is_none() {
                *first_err = Some(e);
            }
        };

        loop {
            // Read and dispatch blocks while there is room.
            while !stop_reading && first_err.is_none() && in_flight < num_blocks_max {
                let (blk, finished) = match &mut input {
                    MtInput::Stream(r) => {
                        let mut buf = free_in.pop().unwrap_or_default();
                        if buf.len() != block_size {
                            buf = vec![0u8; block_size];
                        }
                        match read_max(*r, &mut buf) {
                            Ok(n) => {
                                read_processed += n as u64;
                                (InBlock::Owned(buf, n), n != block_size)
                            }
                            Err(e) => {
                                fail(SzError::Io(e), &mut first_err);
                                stop_reading = true;
                                break;
                            }
                        }
                    }
                    MtInput::Mem(d) => {
                        let start = read_processed as usize;
                        let n = block_size.min(d.len() - start);
                        read_processed += n as u64;
                        (InBlock::Borrowed(&d[start..start + n]), read_processed as usize == d.len())
                    }
                };
                if finished {
                    stop_reading = true;
                }
                // Start one more worker per read block, up to the limit (MtCoder.c ThreadFunc2).
                if num_started < num_threads
                    && in_flight >= num_started
                    && let Some(coder) = coders_iter.next()
                {
                    num_started += 1;
                    let done_tx = done_tx.clone();
                    scope.spawn(move || {
                        loop {
                            let job = {
                                let rx = job_rx.lock().unwrap();
                                rx.recv()
                            };
                            let Ok(mut job) = job else { break };
                            job.out.clear();
                            let mut bp = BlockProgress { shared, in_size: 0, out_size: 0 };
                            let res = if shared.stop.load(Ordering::Relaxed) {
                                Err(SzError::Aborted)
                            } else {
                                code(coder, job.input.data(), job.finished, &mut job.out, &mut bp)
                            };
                            if res.is_err() {
                                shared.stop.store(true, Ordering::Relaxed);
                            }
                            if done_tx.send(Done { index: job.index, input: job.input, out: job.out, res }).is_err() {
                                break;
                            }
                        }
                    });
                }
                let out = free_out.pop().unwrap_or_default();
                job_tx.send(Job { index: next_read, input: blk, out, finished }).expect("worker alive");
                next_read += 1;
                in_flight += 1;
            }

            if in_flight == 0 {
                break;
            }

            // Wait for a coded block.
            let d = done_rx.recv().expect("worker alive");
            ready.insert(d.index, d);
            while let Some(d) = ready.remove(&next_write) {
                in_flight -= 1;
                next_write += 1;
                match d.res {
                    Ok(()) if first_err.is_none() => {
                        if let Err(e) = write(&d.out) {
                            fail(e, &mut first_err);
                        }
                    }
                    Ok(()) => {}
                    Err(e) => fail(e, &mut first_err),
                }
                if let InBlock::Owned(v, _) = d.input {
                    free_in.push(v);
                }
                free_out.push(d.out);
            }
            if first_err.is_none()
                && let Some(p) = progress
            {
                let i = shared.total_in.load(Ordering::Relaxed);
                let o = shared.total_out.load(Ordering::Relaxed);
                if let Err(e) = p.progress(i, o) {
                    fail(e, &mut first_err);
                }
            }
            if first_err.is_some() {
                stop_reading = true;
            }
        }
        drop(job_tx);
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    })
}
