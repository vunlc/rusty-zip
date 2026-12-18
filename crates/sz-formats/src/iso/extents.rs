//! Port of CExtentsStream (7z2606-src/CPP/7zip/Common/LimitedStreams.{h,cpp}) plus the
//! copy / extract-loop helpers shared by the ISO and UDF handlers (CCopyCoderBase + CLocalProgress
//! usage of IsoHandler.cpp / UdfHandler.cpp).

use std::collections::HashSet;
use std::io::{self, Write};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use sz_core::{AskMode, ExtractCallback, InStream, InStreamRef, OpResult, Result, SzError};

/// CSeekExtent.
#[derive(Debug, Clone, Copy)]
pub struct SeekExtent {
    pub phy: u64,
    pub virt: u64,
}

/// CExtentsStream: a virtual stream made of extents of another stream. `extents` is sorted by
/// `virt`; the last entry is a sentinel whose `virt` is the total size.
pub struct ExtentsInStream {
    pub stream: InStreamRef,
    pub extents: Vec<SeekExtent>,
}

impl ExtentsInStream {
    pub fn new(stream: InStreamRef, extents: Vec<SeekExtent>) -> Self {
        debug_assert!(!extents.is_empty());
        ExtentsInStream { stream, extents }
    }
}

impl ExtentsInStream {
    /// Number of leading virtual bytes that exist in the underlying stream (what a sequential
    /// copy would get before hitting the end of the image).
    pub fn readable_prefix(&self) -> io::Result<u64> {
        let stream_size = self.stream.size()?;
        let mut done = 0u64;
        for w in self.extents.windows(2) {
            let len = w[1].virt - w[0].virt;
            let avail = available(stream_size, w[0].phy, len);
            done += avail;
            if avail != len {
                break;
            }
        }
        Ok(done)
    }
}

impl InStream for ExtentsInStream {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        let total = self.extents.last().map_or(0, |e| e.virt);
        if pos >= total || buf.is_empty() {
            return Ok(0);
        }
        // last extent with virt <= pos
        let i = match self.extents.binary_search_by(|e| e.virt.cmp(&pos)) {
            Ok(i) => i,
            Err(i) => i - 1,
        };
        let e = self.extents[i];
        let next = self.extents[i + 1].virt;
        let n = (buf.len() as u64).min(next - pos) as usize;
        self.stream.read_at(e.phy + (pos - e.virt), &mut buf[..n])
    }
    fn size(&self) -> io::Result<u64> {
        Ok(self.extents.last().map_or(0, |e| e.virt))
    }
}

/// Copy buffer size for extraction (big sequential reads).
pub const COPY_BUF_SIZE: usize = 1 << 20;

/// CCopyCoder::Code with an output-size limit: copies up to `size` bytes of `stream` starting at
/// `pos` into `out` (if any). Returns the number of bytes copied (less than `size` at end of
/// stream). `progress(done)` is called after each chunk.
pub fn copy_range(
    stream: &dyn InStream,
    pos: u64,
    size: u64,
    mut out: Option<&mut (dyn Write + Send)>,
    buf: &mut Vec<u8>,
    progress: &mut dyn FnMut(u64) -> Result<()>,
) -> Result<u64> {
    let cap = (size as usize).clamp(1, COPY_BUF_SIZE);
    if buf.len() < cap {
        buf.resize(cap, 0);
    }
    let mut done = 0u64;
    while done < size {
        let want = ((size - done) as usize).min(buf.len());
        let n = stream.read_full_at(pos + done, &mut buf[..want])?;
        if n == 0 {
            break;
        }
        if let Some(w) = out.as_mut() {
            w.write_all(&buf[..n])?;
        }
        done += n as u64;
        progress(done)?;
        if n < want {
            break;
        }
    }
    Ok(done)
}

/// Number of bytes of `[pos, pos + size)` that exist in a stream of `stream_size` bytes
/// (what `copy_range` would return; used in test mode, where the data is not needed).
pub fn available(stream_size: u64, pos: u64, size: u64) -> u64 {
    stream_size.saturating_sub(pos).min(size)
}

/// Unpack size of an item (for progress).
pub type SizeFn<'a> = dyn Fn(u32) -> u64 + Sync + 'a;
/// Extracts one item: `(index, callback, progress base, scratch buffer)`.
pub type ExtractOneFn<'a> = dyn Fn(u32, &dyn ExtractCallback, u64, &mut Vec<u8>) -> Result<()> + Sync + 'a;

/// Drives `Extract()` for handlers whose items are independent byte ranges: calls
/// `one(index, cb, base, buf)` for each index, in parallel when allowed (each index is
/// processed by one thread). `sizes(index)` is the unpack size used for progress.
pub fn run_extract(indices: &[u32], cb: &dyn ExtractCallback, paths_unique: bool, sizes: &SizeFn, one: &ExtractOneFn) -> Result<()> {
    let total: u64 = indices.iter().map(|&i| sizes(i)).fold(0u64, |a, b| a.wrapping_add(b));
    cb.set_total(total);
    let threads = crate::common::sys::number_of_processors().min(8) as usize;
    if threads > 1 && indices.len() > 1 && paths_unique && cb.allow_parallel() {
        return run_parallel(indices, cb, sizes, one, threads.min(indices.len()));
    }
    let mut buf = Vec::new();
    let mut completed = 0u64;
    for &index in indices {
        cb.set_completed(completed)?;
        one(index, cb, completed, &mut buf)?;
        completed = completed.wrapping_add(sizes(index));
    }
    cb.set_completed(completed)?;
    Ok(())
}

fn run_parallel(indices: &[u32], cb: &dyn ExtractCallback, sizes: &SizeFn, one: &ExtractOneFn, workers: usize) -> Result<()> {
    let next = AtomicUsize::new(0);
    let abort = AtomicBool::new(false);
    let first_error: Mutex<Option<SzError>> = Mutex::new(None);
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                let mut buf = Vec::new();
                let pcb = ParallelCb { cb, reported: std::cell::Cell::new(0) };
                loop {
                    if abort.load(Ordering::Relaxed) {
                        return;
                    }
                    let k = next.fetch_add(1, Ordering::Relaxed);
                    if k >= indices.len() {
                        return;
                    }
                    let index = indices[k];
                    pcb.reported.set(0);
                    let size = sizes(index);
                    let r = one(index, &pcb, 0, &mut buf).and_then(|_| cb.add_completed(size.saturating_sub(pcb.reported.get())));
                    if let Err(e) = r {
                        abort.store(true, Ordering::Relaxed);
                        let mut fe = first_error.lock().unwrap_or_else(|e| e.into_inner());
                        if fe.is_none() {
                            *fe = Some(e);
                        }
                        return;
                    }
                }
            });
        }
    });
    match first_error.into_inner().unwrap_or_else(|e| e.into_inner()) {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// `true` when no path repeats (parallel extraction can't reorder overwrites).
pub fn paths_unique(paths: impl Iterator<Item = String>) -> bool {
    let mut seen = HashSet::new();
    for p in paths {
        if !seen.insert(p) {
            return false;
        }
    }
    true
}

/// Adapts per-item `set_completed(base + n)` calls to `add_completed` deltas.
struct ParallelCb<'a> {
    cb: &'a dyn ExtractCallback,
    reported: std::cell::Cell<u64>,
}

// SAFETY: a ParallelCb is used by exactly one worker thread; `Sync` is only required by the
// `Progress` supertrait bound and the Cell is never shared between threads.
unsafe impl Sync for ParallelCb<'_> {}

impl sz_core::Progress for ParallelCb<'_> {
    fn set_total(&self, _total: u64) {}
    fn set_completed(&self, completed: u64) -> Result<()> {
        let prev = self.reported.replace(completed);
        if completed > prev {
            self.cb.add_completed(completed - prev)?;
        }
        self.cb.check_break()
    }
    fn add_completed(&self, delta: u64) -> Result<()> {
        self.cb.add_completed(delta)
    }
    fn check_break(&self) -> Result<()> {
        self.cb.check_break()
    }
}

impl ExtractCallback for ParallelCb<'_> {
    fn get_stream(&self, index: u32, mode: AskMode) -> Result<Option<Box<dyn Write + Send>>> {
        self.cb.get_stream(index, mode)
    }
    fn prepare(&self, index: u32, mode: AskMode) -> Result<()> {
        self.cb.prepare(index, mode)
    }
    fn set_operation_result(&self, index: u32, result: OpResult, encrypted: bool) -> Result<()> {
        self.cb.set_operation_result(index, result, encrypted)
    }
    fn password(&self) -> Result<String> {
        self.cb.password()
    }
    fn allow_parallel(&self) -> bool {
        true
    }
}

/// NWindows::NTime::GetSecondsSince1601.
pub fn seconds_since_1601(year: u32, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> Option<u64> {
    if !(1601..10000).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    let num_years = year - 1601;
    let mut num_days: u32 = num_years * 365 + num_years / 4 - num_years / 100 + num_years / 400;
    let mut ms = [31u32, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) {
        ms[1] = 29;
    }
    for m in ms.iter().take((month - 1) as usize) {
        num_days += m;
    }
    num_days += day - 1;
    Some((((num_days as u64) * 24 + hour as u64) * 60 + min as u64) * 60 + sec as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use sz_core::stream::MemInStream;

    #[test]
    fn extents() {
        let base: InStreamRef = Arc::new(MemInStream::new((0u8..100).collect::<Vec<_>>()));
        let s = ExtentsInStream::new(
            base,
            vec![SeekExtent { phy: 50, virt: 0 }, SeekExtent { phy: 10, virt: 5 }, SeekExtent { phy: 0, virt: 8 }],
        );
        let mut b = [0u8; 8];
        s.read_exact_at(0, &mut b).unwrap();
        assert_eq!(b, [50, 51, 52, 53, 54, 10, 11, 12]);
        assert_eq!(s.read_at(8, &mut b).unwrap(), 0);
    }

    #[test]
    fn secs1601() {
        // 1970-01-01 = 11644473600 s after 1601-01-01
        assert_eq!(seconds_since_1601(1970, 1, 1, 0, 0, 0), Some(11_644_473_600));
        assert_eq!(seconds_since_1601(1600, 1, 1, 0, 0, 0), None);
    }
}
