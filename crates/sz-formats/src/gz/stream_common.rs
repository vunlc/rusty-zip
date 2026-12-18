//! ProgressUtils / DummyOutStream helpers shared by the single-stream handlers (gz, bz2, xz,
//! lzma, zstd, Z) (CSingleMethodProps is in `crate::common::handler_out`):
//! * [`PosReader`] — a `BufRead` over an [`InStream`] that counts consumed bytes
//!   (GetInputProcessedSize of the decoders' input buffers);
//! * [`SpillBuffer`] — decoded data kept in memory up to a limit, then in an unlinked
//!   temporary file; used by `item_stream()` so a GUI can open `x.tar.gz` → `x.tar` (7-Zip does
//!   this by extracting the stream to a temp file / sequential open, which sz-core lacks);
//! * [`ExtractProgress`] — CLocalProgress for one item;
//! * [`UpdateProgress`] — CLocalProgress as update code initialises it
//!   (`lps->Init(updateCallback, true)`): SetRatioInfo + SetCompleted(inSize);
//! * [`decode_for_open`] — the decode-to-[`SpillBuffer`] step of `item_stream_with`, with the
//!   bytes reported to the open callback and cancellation (7-Zip's File Manager shows the
//!   progress of extracting the item to a temp file at this point).

use std::fs::File;
use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use sz_core::stream::{FileInStream, MemInStream};
use sz_core::{CoderProgress, InStream, InStreamRef, OpenCallback, Progress, Result, SzError};

/// Buffered reader over an [`InStream`] counting consumed bytes.
pub struct PosReader {
    stream: InStreamRef,
    /// Stream position of `buf[end]`.
    file_pos: u64,
    buf: Box<[u8]>,
    start: usize,
    end: usize,
    consumed: u64,
}

impl PosReader {
    pub fn new(stream: InStreamRef, pos: u64, cap: usize) -> Self {
        PosReader { stream, file_pos: pos, buf: vec![0u8; cap].into_boxed_slice(), start: 0, end: 0, consumed: 0 }
    }
    /// Bytes consumed since creation (or the last `reset_count`).
    pub fn processed(&self) -> u64 {
        self.consumed
    }
    /// Stream position of the next byte to be consumed.
    pub fn position(&self) -> u64 {
        self.file_pos - (self.end - self.start) as u64
    }
    pub fn stream_size(&self) -> u64 {
        self.stream.size().unwrap_or(0)
    }
    /// Reads one byte (ReadAlignedByte / ReadByte); `None` at end of stream.
    pub fn read_byte(&mut self) -> io::Result<Option<u8>> {
        if self.start == self.end && self.fill_buf()?.is_empty() {
            return Ok(None);
        }
        let b = self.buf[self.start];
        self.consume(1);
        Ok(Some(b))
    }
}

impl Read for PosReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.start == self.end && out.len() >= self.buf.len() {
            let n = self.stream.read_at(self.file_pos, out)?;
            self.file_pos += n as u64;
            self.consumed += n as u64;
            return Ok(n);
        }
        let avail = self.fill_buf()?;
        let n = avail.len().min(out.len());
        out[..n].copy_from_slice(&avail[..n]);
        self.consume(n);
        Ok(n)
    }
}

impl BufRead for PosReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
            let n = self.stream.read_at(self.file_pos, &mut self.buf)?;
            self.file_pos += n as u64;
            self.end = n;
        }
        Ok(&self.buf[self.start..self.end])
    }
    fn consume(&mut self, amt: usize) {
        let amt = amt.min(self.end - self.start);
        self.start += amt;
        self.consumed += amt as u64;
    }
}

/// Default memory limit of [`SpillBuffer`] before it moves to a temporary file.
pub const SPILL_MEM_LIMIT: usize = 64 << 20;

/// Output collected in memory, spilling to an unlinked temp file past `limit` bytes.
pub struct SpillBuffer {
    mem: Vec<u8>,
    file: Option<File>,
    limit: usize,
    size: u64,
}

impl SpillBuffer {
    pub fn new(limit: usize) -> Self {
        SpillBuffer { mem: Vec::new(), file: None, limit, size: 0 }
    }

    fn create_temp() -> io::Result<File> {
        let dir = std::env::temp_dir();
        for i in 0..1000u32 {
            let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
            let p = dir.join(format!("rustyzip-{}-{t:x}-{i}.tmp", std::process::id()));
            match std::fs::OpenOptions::new().read(true).write(true).create_new(true).open(&p) {
                Ok(f) => {
                    // unlinked: the data disappears when the stream is dropped
                    let _ = std::fs::remove_file(&p);
                    return Ok(f);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::other("can't create temp file"))
    }

    /// Finishes and returns a random-access stream over the data.
    pub fn into_stream(mut self) -> Result<InStreamRef> {
        match self.file.take() {
            None => Ok(Arc::new(MemInStream::new(self.mem))),
            Some(mut f) => {
                f.flush()?;
                f.seek(SeekFrom::Start(0))?;
                Ok(Arc::new(FileInStream::from_file(f)?))
            }
        }
    }
}

impl Write for SpillBuffer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.file.is_none() && self.mem.len() + data.len() > self.limit {
            let mut f = Self::create_temp()?;
            f.write_all(&self.mem)?;
            self.mem = Vec::new();
            self.file = Some(f);
        }
        match &mut self.file {
            Some(f) => f.write_all(data)?,
            None => self.mem.extend_from_slice(data),
        }
        self.size += data.len() as u64;
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Output bytes between two open-progress reports of [`decode_for_open`].
pub const OPEN_PROGRESS_STEP: u64 = 1 << 20;

/// Shared state of [`decode_for_open`]: the decoder's `Progress` (it keeps the packed position
/// the decoder reports and polls the callback for cancellation) and the first callback error.
pub struct OpenDecodeState<'a> {
    cb: &'a dyn OpenCallback,
    /// The unpacked size is unknown: progress is the packed position against the packed size.
    use_pack: bool,
    pack: AtomicU64,
    failed: AtomicBool,
    err: Mutex<Option<SzError>>,
}

impl OpenDecodeState<'_> {
    fn check(&self, r: Result<()>) -> Result<()> {
        if let Err(e) = &r {
            self.failed.store(true, Ordering::Relaxed);
            let mut slot = self.err.lock().unwrap();
            if slot.is_none() {
                *slot = Some(match e {
                    SzError::Aborted => SzError::Aborted,
                    e => SzError::Other(e.to_string()),
                });
            }
        }
        r
    }
}

impl Progress for OpenDecodeState<'_> {
    fn set_completed(&self, completed: u64) -> Result<()> {
        self.pack.store(completed, Ordering::Relaxed);
        self.check(self.cb.check_break())
    }
    fn add_completed(&self, delta: u64) -> Result<()> {
        self.pack.fetch_add(delta, Ordering::Relaxed);
        self.check(self.cb.check_break())
    }
    fn check_break(&self) -> Result<()> {
        self.check(self.cb.check_break())
    }
}

impl CoderProgress for OpenDecodeState<'_> {
    fn progress(&self, in_size: u64, _out_size: u64) -> Result<()> {
        Progress::set_completed(self, in_size)
    }
}

/// Output of [`decode_for_open`]: collects the decoded data and reports it every
/// [`OPEN_PROGRESS_STEP`] bytes; a write fails once the callback has cancelled.
pub struct OpenDecodeSink<'a> {
    st: &'a OpenDecodeState<'a>,
    buf: SpillBuffer,
    pos: u64,
    reported: u64,
}

impl OpenDecodeSink<'_> {
    /// Counts `n` decoded bytes that are not kept (e.g. the folder data before a 7z item).
    pub fn advance(&mut self, n: u64) -> io::Result<()> {
        self.pos += n;
        if self.st.failed.load(Ordering::Relaxed) {
            return Err(io::Error::other("aborted"));
        }
        if self.pos - self.reported >= OPEN_PROGRESS_STEP {
            self.reported = self.pos;
            let v = if self.st.use_pack { self.st.pack.load(Ordering::Relaxed) } else { self.pos };
            self.st.check(self.st.cb.open_set_completed(None, Some(v))).map_err(|_| io::Error::other("aborted"))?;
        }
        Ok(())
    }
}

impl Write for OpenDecodeSink<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.st.failed.load(Ordering::Relaxed) {
            return Err(io::Error::other("aborted"));
        }
        self.buf.write_all(data)?;
        self.advance(data.len() as u64)?;
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Decodes an item into memory / an unlinked temp file for `InArchive::item_stream_with`.
/// The open callback gets `open_set_total(None, unpack_size)` (or the packed size when the
/// unpacked size is unknown) and `open_set_completed(None, bytes)` every [`OPEN_PROGRESS_STEP`]
/// decoded bytes (the decoder's packed position in packed mode). An error from the callback
/// stops the decoder and is returned (`Aborted`); the partial data (and its temp file) is
/// dropped. `decode` writes to the sink and passes the `Progress` / `CoderProgress` to the decoder.
pub fn decode_for_open<T>(
    cb: &dyn OpenCallback,
    unpack_size: Option<u64>,
    pack_size: Option<u64>,
    decode: impl FnOnce(&mut OpenDecodeSink<'_>, &OpenDecodeState<'_>) -> Result<T>,
) -> Result<(T, InStreamRef)> {
    let st = OpenDecodeState {
        cb,
        use_pack: unpack_size.is_none() && pack_size.is_some(),
        pack: AtomicU64::new(0),
        failed: AtomicBool::new(false),
        err: Mutex::new(None),
    };
    if let Some(total) = unpack_size.or(pack_size) {
        cb.open_set_total(None, Some(total));
    }
    let mut sink = OpenDecodeSink { st: &st, buf: SpillBuffer::new(SPILL_MEM_LIMIT), pos: 0, reported: 0 };
    let r = decode(&mut sink, &st);
    let (pos, buf) = (sink.pos, sink.buf);
    let err = st.err.lock().unwrap().take();
    if let Some(e) = err {
        drop(buf);
        return Err(e);
    }
    let t = r?;
    let v = if st.use_pack { pack_size.unwrap_or(0) } else { pos };
    cb.open_set_completed(None, Some(v))?;
    Ok((t, buf.into_stream()?))
}

/// CLocalProgress for a single-item extraction or update: reports input bytes
/// (`in_size_is_main`) or output bytes, offset by `base`.
pub struct ExtractProgress<'a> {
    pub cb: &'a dyn Progress,
    pub in_base: u64,
    pub out_base: u64,
    pub in_size_is_main: bool,
}

impl CoderProgress for ExtractProgress<'_> {
    fn progress(&self, in_size: u64, out_size: u64) -> Result<()> {
        if self.in_size_is_main { self.cb.set_completed(self.in_base + in_size) } else { self.cb.set_completed(self.out_base + out_size) }
    }
}

/// CLocalProgress initialised for update (`lps->Init(updateCallback, true)`, SendRatio and
/// SendProgress): each coder report becomes SetRatioInfo(InSize + in, OutSize + out) followed
/// by SetCompleted(in) (`_inSizeIsMain`). Coders report at block granularity.
pub struct UpdateProgress<'a> {
    pub cb: &'a dyn Progress,
    pub in_base: u64,
    pub out_base: u64,
}

impl CoderProgress for UpdateProgress<'_> {
    fn progress(&self, in_size: u64, out_size: u64) -> Result<()> {
        let (i, o) = (self.in_base + in_size, self.out_base + out_size);
        self.cb.set_ratio_info(i, o)?;
        self.cb.set_completed(i)
    }
}

/// Copies the whole `stream` from `pos` to `out` (NCompress::CopyStream with the update's
/// CLocalProgress: the copy coder reports SetRatioInfo(total, total) per 1 MiB chunk).
pub fn copy_stream(stream: &dyn InStream, mut pos: u64, out: &mut dyn Write, cb: &dyn Progress) -> Result<u64> {
    let mut buf = vec![0u8; 1 << 20];
    let mut total = 0;
    loop {
        let n = stream.read_at(pos, &mut buf)?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n])?;
        pos += n as u64;
        total += n as u64;
        cb.set_ratio_info(total, total)?;
        cb.set_completed(total)?;
    }
    Ok(total)
}

/// Writer that counts and optionally discards (CDummyOutStream).
pub struct CountWriter<'a> {
    pub inner: Option<&'a mut (dyn Write + Send)>,
    pub size: u64,
}

impl Write for CountWriter<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = match &mut self.inner {
            Some(w) => w.write(data)?,
            None => data.len(),
        };
        self.size += n as u64;
        Ok(n)
    }
    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        if let Some(w) = &mut self.inner {
            w.write_all(data)?;
        }
        self.size += data.len() as u64;
        Ok(())
    }
    fn flush(&mut self) -> io::Result<()> {
        match &mut self.inner {
            Some(w) => w.flush(),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn spill() {
        let mut s = SpillBuffer::new(10);
        s.write_all(b"0123456").unwrap();
        s.write_all(b"789abcdef").unwrap();
        let st = s.into_stream().unwrap();
        let mut b = vec![0u8; 16];
        st.read_exact_at(0, &mut b).unwrap();
        assert_eq!(&b, b"0123456789abcdef");
    }
    #[test]
    fn pos_reader() {
        let st: InStreamRef = Arc::new(MemInStream::new((0u8..200).collect::<Vec<_>>()));
        let mut r = PosReader::new(st, 10, 16);
        assert_eq!(r.read_byte().unwrap(), Some(10));
        let mut b = [0u8; 40];
        r.read_exact(&mut b).unwrap();
        assert_eq!(b[0], 11);
        assert_eq!(r.processed(), 41);
        assert_eq!(r.position(), 51);
    }
}
