//! Parallel block parsing for multithreaded decoding of whole .bz2 files.
//!
//! 7-Zip (BZip2Decoder.cpp) parses blocks on one "scout" thread, so its decoding speed is
//! bounded by the Huffman / MTF parser. Here the input is read ahead in large segments, worker
//! threads scan the segments for the 48-bit block signature at every bit offset, and each
//! candidate position is parsed *and* decoded (inverse BWT, RLE, CRC) speculatively by a worker.
//!
//! The calling thread still walks the stream exactly as the single-thread decoder does: it reads
//! every stream header and block signature itself, and a block is taken from a speculative
//! result only if that result was parsed from the very bit position where the sequential parser
//! stands, with limits that the real stream header allows. Every other case (no candidate,
//! failed or truncated speculative parse, a block that breaks the stream's block size limit)
//! falls back to the sequential parser, so output, results and errors are the same as with one
//! thread. False signature matches inside compressed data only cost wasted work.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{self, BufRead, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};

use super::{Base, BlockBuf, BlockProps, Chunk, State, decode_block_to_vec};
use crate::consts::{K_BLOCK_SIG, K_BLOCK_SIZE_MAX};

/// Input segment size. A valid block is at most ~2.3 MB of compressed data (at most
/// 900_001 symbols of up to 20 bits + tables), so a block that starts in segment `k` always ends
/// inside segments `k` and `k + 1`.
pub(super) const SEG_SIZE: usize = 4 << 20;

/// 48-bit block signature as an integer.
const BLOCK_MAGIC: u64 = ((K_BLOCK_SIG[0] as u64) << 40)
    | ((K_BLOCK_SIG[1] as u64) << 32)
    | ((K_BLOCK_SIG[2] as u64) << 24)
    | ((K_BLOCK_SIG[3] as u64) << 16)
    | ((K_BLOCK_SIG[4] as u64) << 8)
    | K_BLOCK_SIG[5] as u64;

/// For each value of byte `i + 2`: bit `s` set if a signature starting at bit `s` of byte `i`
/// has that byte value there (bits 16..24 of the big-endian 64-bit window at `i`).
const SCAN_FILTER: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut s = 0;
    while s < 8 {
        let w = (BLOCK_MAGIC << 16) >> s;
        t[((w >> 40) & 0xFF) as usize] |= 1 << s;
        s += 1;
    }
    t
};

#[inline(always)]
fn check_window(w: u64, mut m: u8, bit_base: u64, out: &mut Vec<u64>) {
    while m != 0 {
        let s = m.trailing_zeros();
        m &= m - 1;
        if (w >> (16 - s)) & 0xFFFF_FFFF_FFFF == BLOCK_MAGIC {
            out.push(bit_base + s as u64);
        }
    }
}

/// Absolute bit positions of block signatures that start inside `seg` (whose first byte is at
/// absolute offset `base`); `next` is the start of the following data (only 8 bytes are used).
pub(super) fn scan_block_sigs(seg: &[u8], next: &[u8], base: u64) -> Vec<u64> {
    let mut out = Vec::new();
    let n = seg.len();
    let main = n.saturating_sub(8);
    let mut i = 0;
    while i < main {
        // cheap filter on byte i + 2, then a full check of the candidate shifts
        let m = SCAN_FILTER[seg[i + 2] as usize];
        if m != 0 {
            let w = u64::from_be_bytes(seg[i..i + 8].try_into().unwrap());
            check_window(w, m, (base + i as u64) * 8, &mut out);
        }
        i += 1;
    }
    // tail: the window crosses into `next` (zero-padded; the signature ends with a 1 bit, so
    // padding never completes a match)
    let mut tmp = [0u8; 16];
    let tail = &seg[main..];
    tmp[..tail.len()].copy_from_slice(tail);
    let nn = next.len().min(16 - tail.len());
    tmp[tail.len()..tail.len() + nn].copy_from_slice(&next[..nn]);
    for j in 0..tail.len() {
        let w = u64::from_be_bytes(tmp[j..j + 8].try_into().unwrap());
        let m = SCAN_FILTER[tmp[j + 2] as usize];
        check_window(w, m, (base + (main + j) as u64) * 8, &mut out);
    }
    out
}

/// A finished speculative block: the parsed block decoded to bytes.
pub(super) struct SpecDone {
    pub props: BlockProps,
    /// Absolute bit position right after the block's last symbol.
    pub end_bit: u64,
    /// Block CRC stored after the signature.
    pub stored_crc: u32,
    pub out: Vec<u8>,
    /// CRC of `out`.
    pub crc: u32,
}

pub(super) enum WorkJob {
    /// Inverse BWT of a block parsed by the calling thread.
    Bwt(super::Job),
    Scan {
        idx: u64,
        seg: Arc<Vec<u8>>,
        next: Option<Arc<Vec<u8>>>,
    },
    Spec {
        pos: u64,
        seg_base: u64,
        seg: Arc<Vec<u8>>,
        next: Option<Arc<Vec<u8>>>,
    },
}

pub(super) enum WorkerMsg {
    Scan { idx: u64, cands: Vec<u64> },
    Spec { pos: u64, done: Option<SpecDone> },
}

pub(super) type OutPool = Arc<Mutex<Vec<Vec<u8>>>>;

/// Worker-local state for speculative parsing.
pub(super) struct SpecWorker {
    base: Option<Base>,
    pool: OutPool,
}

impl SpecWorker {
    pub fn new(pool: OutPool) -> Self {
        SpecWorker { base: None, pool }
    }

    /// Parses (and decodes) the block whose signature starts at absolute bit `pos`.
    fn run<'s>(&mut self, pos: u64, seg_base: u64, seg: &'s [u8], next: Option<&'s [u8]>) -> Option<SpecDone> {
        let base = self.base.get_or_insert_with(|| {
            let mut b = Base::new();
            b.blk = Some(BlockBuf::new());
            b
        });
        // the stream header is not known here: use the largest block size; the caller checks
        // the parsed block against the real limit
        base.block_size_max = K_BLOCK_SIZE_MAX;
        base.state = State::BlockSignature;
        base.state2 = 0;
        base.is_bz = true;
        base.props = BlockProps { block_size: 0, orig_ptr: 0, rand_mode: 1 };
        let byte = pos >> 3;
        let r = (pos & 7) as u32;
        debug_assert!(byte >= seg_base && byte < seg_base + seg.len() as u64);
        let mut off = (byte - seg_base) as usize;
        if r != 0 {
            base.value = ((seg[off] as u32) << 24) << r;
            base.num_bits = 8 - r;
            off += 1;
        } else {
            base.value = 0;
            base.num_bits = 0;
        }
        let chunks: [(u64, &'s [u8]); 2] = [(seg_base, seg), (seg_base + seg.len() as u64, next.unwrap_or(&[]))];
        let mut ci = 0usize;
        let mut c = Chunk { data: &seg[off..], pos: 0 };
        let mut chunk_abs = seg_base + off as u64;
        // switches `c` to the next chunk; false at the end of the available data
        let mut next_chunk = |c: &mut Chunk<'s>, chunk_abs: &mut u64| -> bool {
            ci += 1;
            if ci >= chunks.len() || chunks[ci].1.is_empty() {
                return false;
            }
            *chunk_abs = chunks[ci].0;
            *c = Chunk { data: chunks[ci].1, pos: 0 };
            true
        };
        // block signature + stored CRC
        loop {
            if base.read_block_signature2(&mut c).is_err() {
                return None;
            }
            if base.state != State::BlockSignature {
                break;
            }
            if !next_chunk(&mut c, &mut chunk_abs) {
                return None;
            }
        }
        if base.state != State::BlockStart {
            return None;
        }
        // block body
        loop {
            if base.read_block2(&mut c).is_err() {
                return None;
            }
            if base.state == State::BlockSignature {
                break;
            }
            if !next_chunk(&mut c, &mut chunk_abs) {
                return None;
            }
        }
        let end_bit = (chunk_abs + c.pos as u64) * 8 - base.num_bits as u64;
        let props = base.props;
        let stored_crc = base.crc;
        let mut out = self.pool.lock().ok().and_then(|mut p| p.pop()).unwrap_or_default();
        let blk = base.blk.as_mut().expect("block buffer");
        let crc = decode_block_to_vec(blk, props, &mut out);
        Some(SpecDone { props, end_bit, stored_crc, out, crc })
    }
}

/// Worker thread body: runs jobs until the job channel closes.
pub(super) fn worker_loop(
    jobs: Arc<Mutex<mpsc::Receiver<WorkJob>>>,
    msgs: Option<mpsc::Sender<WorkerMsg>>,
    pool: OutPool,
    stop: Arc<AtomicBool>,
) {
    let mut w = SpecWorker::new(pool);
    loop {
        let job = {
            let Ok(g) = jobs.lock() else { return };
            g.recv()
        };
        let Ok(job) = job else { return };
        match job {
            WorkJob::Bwt(j) => super::run_job(j),
            WorkJob::Scan { idx, seg, next } => {
                let cands = if stop.load(Ordering::Relaxed) {
                    Vec::new()
                } else {
                    let nx: &[u8] = next.as_deref().map(|v| &v[..]).unwrap_or(&[]);
                    std::panic::catch_unwind(|| scan_block_sigs(&seg, nx, idx * SEG_SIZE as u64)).unwrap_or_default()
                };
                if let Some(m) = &msgs {
                    let _ = m.send(WorkerMsg::Scan { idx, cands });
                }
            }
            WorkJob::Spec { pos, seg_base, seg, next } => {
                let done = if stop.load(Ordering::Relaxed) {
                    None
                } else {
                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        w.run(pos, seg_base, &seg, next.as_deref().map(|v| &v[..]))
                    }));
                    match r {
                        Ok(d) => d,
                        Err(_) => {
                            // the worker state may be inconsistent after a panic
                            w.base = None;
                            None
                        }
                    }
                };
                if let Some(m) = &msgs {
                    let _ = m.send(WorkerMsg::Spec { pos, done });
                }
            }
        }
    }
}

struct Seg {
    idx: u64,
    data: Arc<Vec<u8>>,
}

impl Seg {
    fn base(&self) -> u64 {
        self.idx * SEG_SIZE as u64
    }
    fn end(&self) -> u64 {
        self.base() + self.data.len() as u64
    }
}

/// The calling thread's input in parallel-parse mode: a `BufRead` over read-ahead segments that
/// also schedules the signature scans and speculative block jobs.
pub(super) struct MtInput<'a> {
    inner: &'a mut dyn BufRead,
    /// Segments from the one holding `pos` onward.
    segs: VecDeque<Seg>,
    /// Logical (consumed) absolute position.
    pos: u64,
    num_read: u64,
    eof: bool,
    err: Option<io::Error>,
    ahead: u64,
    limit: usize,

    job_tx: mpsc::Sender<WorkJob>,
    msg_rx: mpsc::Receiver<WorkerMsg>,
    pool: OutPool,
    /// Scans are dispatched for segments `< scans_sent`; results merged for `< next_merge`.
    scans_sent: u64,
    next_merge: u64,
    scan_results: BTreeMap<u64, Vec<u64>>,
    pending: VecDeque<u64>,
    inflight: HashSet<u64>,
    results: HashMap<u64, Option<SpecDone>>,
    /// Candidates before this bit position are stale.
    min_valid: u64,
}

impl<'a> MtInput<'a> {
    pub fn new(
        inner: &'a mut dyn BufRead,
        num_workers: usize,
        job_tx: mpsc::Sender<WorkJob>,
        msg_rx: mpsc::Receiver<WorkerMsg>,
        pool: OutPool,
    ) -> Self {
        MtInput {
            inner,
            segs: VecDeque::new(),
            pos: 0,
            num_read: 0,
            eof: false,
            err: None,
            ahead: ((num_workers as u64) << 21).max(4 * SEG_SIZE as u64),
            limit: num_workers * 2 + 4,
            job_tx,
            msg_rx,
            pool,
            scans_sent: 0,
            next_merge: 0,
            scan_results: BTreeMap::new(),
            pending: VecDeque::new(),
            inflight: HashSet::new(),
            results: HashMap::new(),
            min_valid: 0,
        }
    }

    fn read_end(&self) -> u64 {
        self.segs.back().map(|s| s.end()).unwrap_or(self.pos)
    }

    fn seg_by_idx(&self, idx: u64) -> Option<&Seg> {
        let first = self.segs.front()?.idx;
        if idx < first {
            return None;
        }
        self.segs.get((idx - first) as usize)
    }

    /// Reads one segment from the inner stream.
    fn read_segment(&mut self) {
        let mut v: Vec<u8> = Vec::with_capacity(SEG_SIZE);
        while v.len() < SEG_SIZE {
            match self.inner.fill_buf() {
                Ok([]) => {
                    self.eof = true;
                    break;
                }
                Ok(b) => {
                    let n = b.len().min(SEG_SIZE - v.len());
                    v.extend_from_slice(&b[..n]);
                    self.inner.consume(n);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    self.err = Some(e);
                    self.eof = true;
                    break;
                }
            }
        }
        if !v.is_empty() {
            let idx = self.num_read;
            self.num_read += 1;
            self.segs.push_back(Seg { idx, data: Arc::new(v) });
        }
        // a segment is scanned once the next one (or the end of input) is known
        while self.scans_sent < self.num_read && (self.scans_sent + 1 < self.num_read || self.eof) {
            let idx = self.scans_sent;
            self.scans_sent += 1;
            let Some(seg) = self.seg_by_idx(idx).map(|s| s.data.clone()) else {
                // already passed by the reader position: nothing to scan
                self.scan_results.insert(idx, Vec::new());
                continue;
            };
            let next = self.seg_by_idx(idx + 1).map(|s| s.data.clone());
            if self.job_tx.send(WorkJob::Scan { idx, seg, next }).is_err() {
                self.scan_results.insert(idx, Vec::new());
            }
        }
        self.merge_scans();
    }

    fn merge_scans(&mut self) {
        while let Some(c) = self.scan_results.remove(&self.next_merge) {
            let mv = self.min_valid;
            self.pending.extend(c.into_iter().filter(|&p| p >= mv));
            self.next_merge += 1;
        }
    }

    fn recycle(&self, out: Vec<u8>) {
        if let Ok(mut p) = self.pool.lock()
            && p.len() < 64
        {
            p.push(out);
        }
    }

    fn handle(&mut self, m: WorkerMsg) {
        match m {
            WorkerMsg::Scan { idx, cands } => {
                self.scan_results.insert(idx, cands);
                self.merge_scans();
            }
            WorkerMsg::Spec { pos, done } => {
                self.inflight.remove(&pos);
                if pos < self.min_valid {
                    if let Some(d) = done {
                        self.recycle(d.out);
                    }
                } else {
                    self.results.insert(pos, done);
                }
            }
        }
    }

    fn dispatch_one(&mut self, p: u64) -> bool {
        let k = (p >> 3) / SEG_SIZE as u64;
        let Some(seg) = self.seg_by_idx(k) else { return false };
        let (seg_base, seg) = (seg.base(), seg.data.clone());
        let next = self.seg_by_idx(k + 1).map(|s| s.data.clone());
        if self.job_tx.send(WorkJob::Spec { pos: p, seg_base, seg, next }).is_err() {
            return false;
        }
        self.inflight.insert(p);
        true
    }

    fn dispatch(&mut self) {
        while self.inflight.len() + self.results.len() < self.limit {
            let Some(p) = self.pending.pop_front() else { break };
            if p < self.min_valid {
                continue;
            }
            self.dispatch_one(p);
        }
    }

    /// Non-blocking: collects worker messages, reads ahead, dispatches jobs.
    fn top_up(&mut self) {
        while let Ok(m) = self.msg_rx.try_recv() {
            self.handle(m);
        }
        while !self.eof && self.read_end() < self.pos + self.ahead {
            self.read_segment();
        }
        self.dispatch();
    }

    /// Returns the speculative result for the block whose signature starts at absolute bit
    /// `pos`, waiting for it if it is being computed. `None`: parse it sequentially.
    pub fn take_spec(&mut self, pos: u64) -> Option<SpecDone> {
        if pos > self.min_valid {
            self.min_valid = pos;
            let stale: Vec<u64> = self.results.keys().copied().filter(|&p| p < pos).collect();
            for p in stale {
                if let Some(Some(d)) = self.results.remove(&p) {
                    self.recycle(d.out);
                }
            }
            while self.pending.front().is_some_and(|&p| p < pos) {
                self.pending.pop_front();
            }
        }
        self.top_up();
        loop {
            if let Some(r) = self.results.remove(&pos) {
                self.dispatch();
                return r;
            }
            if self.inflight.contains(&pos) {
                match self.msg_rx.recv() {
                    Ok(m) => {
                        // keep the workers busy while waiting
                        self.handle(m);
                        self.dispatch();
                    }
                    Err(_) => return None,
                }
                continue;
            }
            if self.pending.front() == Some(&pos) {
                self.pending.pop_front();
                if !self.dispatch_one(pos) {
                    return None;
                }
                continue;
            }
            let k = (pos >> 3) / SEG_SIZE as u64;
            if k >= self.next_merge && k < self.scans_sent {
                // the scan of its segment is still running
                match self.msg_rx.recv() {
                    Ok(m) => {
                        // keep the workers busy while waiting
                        self.handle(m);
                        self.dispatch();
                    }
                    Err(_) => return None,
                }
                continue;
            }
            return None;
        }
    }

    /// Moves the logical position forward to `pos` (inside data read or still to be read).
    pub fn skip_to(&mut self, pos: u64) {
        debug_assert!(pos >= self.pos);
        self.pos = pos;
        while self.segs.front().is_some_and(|s| s.end() <= self.pos) && self.segs.len() > 1 {
            self.segs.pop_front();
        }
    }
}

impl Read for MtInput<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let b = self.fill_buf()?;
        let n = b.len().min(buf.len());
        buf[..n].copy_from_slice(&b[..n]);
        self.consume(n);
        Ok(n)
    }
}

impl BufRead for MtInput<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.top_up();
        loop {
            while self.segs.front().is_some_and(|s| s.end() <= self.pos) && self.segs.len() > 1 {
                self.segs.pop_front();
            }
            if self.segs.front().is_some_and(|s| s.end() > self.pos) {
                break;
            }
            if self.eof {
                if let Some(e) = self.err.take() {
                    return Err(e);
                }
                return Ok(&[]);
            }
            self.read_segment();
        }
        let s = self.segs.front().expect("segment");
        let off = (self.pos - s.base()) as usize;
        Ok(&s.data[off..])
    }

    fn consume(&mut self, amt: usize) {
        self.pos += amt as u64;
    }
}

impl Drop for MtInput<'_> {
    fn drop(&mut self) {
        let res: Vec<_> = self.results.drain().filter_map(|(_, d)| d).collect();
        for d in res {
            self.recycle(d.out);
        }
    }
}
