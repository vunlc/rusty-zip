//! Stream abstractions. Port of the IInStream / ISequentialOutStream model of
//! 7z2606-src/CPP/7zip/IStream.h and helpers from CPP/7zip/Common/{StreamObjects,LimitedStreams,
//! StreamUtils}.cpp.
//!
//! Archive input is *positional* (`InStream::read_at`) so several worker threads can read
//! one archive concurrently (used by parallel extraction).

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::{Arc, Mutex};

/// Random-access, thread-safe input stream (archive files, volumes, sub-streams).
pub trait InStream: Send + Sync {
    /// Reads up to `buf.len()` bytes at `pos`. Returns 0 at end of stream.
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize>;
    /// Total size in bytes.
    fn size(&self) -> io::Result<u64>;

    /// Reads exactly `buf.len()` bytes or fails with UnexpectedEof.
    fn read_exact_at(&self, mut pos: u64, mut buf: &mut [u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let n = self.read_at(pos, buf)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            pos += n as u64;
            buf = &mut buf[n..];
        }
        Ok(())
    }

    /// Reads as many bytes as available up to `buf.len()`; returns the count.
    fn read_full_at(&self, mut pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        let mut done = 0;
        while done < buf.len() {
            let n = self.read_at(pos, &mut buf[done..])?;
            if n == 0 {
                break;
            }
            done += n;
            pos += n as u64;
        }
        Ok(done)
    }
}

pub type InStreamRef = Arc<dyn InStream>;

/// A file opened for positional reads.
pub struct FileInStream {
    file: File,
    size: u64,
}

impl FileInStream {
    pub fn open(path: impl AsRef<std::path::Path>) -> io::Result<Self> {
        let file = File::open(path)?;
        let size = file.metadata()?.len();
        Ok(FileInStream { file, size })
    }
    pub fn from_file(file: File) -> io::Result<Self> {
        let size = file.metadata()?.len();
        Ok(FileInStream { file, size })
    }
}

impl InStream for FileInStream {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            if pos >= self.size {
                return Ok(0);
            }
            loop {
                match self.file.read_at(buf, pos) {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    r => return r,
                }
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
            self.file.seek_read(buf, pos)
        }
    }
    fn size(&self) -> io::Result<u64> {
        Ok(self.size)
    }
}

/// In-memory stream.
pub struct MemInStream {
    data: Arc<[u8]>,
}

impl MemInStream {
    pub fn new(data: impl Into<Arc<[u8]>>) -> Self {
        MemInStream { data: data.into() }
    }
    pub fn data(&self) -> &[u8] {
        &self.data
    }
}

impl InStream for MemInStream {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        let len = self.data.len() as u64;
        if pos >= len {
            return Ok(0);
        }
        let start = pos as usize;
        let n = buf.len().min(self.data.len() - start);
        buf[..n].copy_from_slice(&self.data[start..start + n]);
        Ok(n)
    }
    fn size(&self) -> io::Result<u64> {
        Ok(self.data.len() as u64)
    }
}

/// A window `[offset, offset + len)` of another stream.
pub struct SubInStream {
    inner: InStreamRef,
    offset: u64,
    len: u64,
}

impl SubInStream {
    pub fn new(inner: InStreamRef, offset: u64, len: u64) -> Self {
        SubInStream { inner, offset, len }
    }
}

impl InStream for SubInStream {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        if pos >= self.len {
            return Ok(0);
        }
        let n = (buf.len() as u64).min(self.len - pos) as usize;
        self.inner.read_at(self.offset + pos, &mut buf[..n])
    }
    fn size(&self) -> io::Result<u64> {
        Ok(self.len)
    }
}

/// Wraps a seekable reader (e.g. a decoded nested stream) behind a mutex.
pub struct LockedInStream<T: Read + Seek + Send> {
    inner: Mutex<T>,
    size: u64,
}

impl<T: Read + Seek + Send> LockedInStream<T> {
    pub fn new(mut inner: T) -> io::Result<Self> {
        let size = inner.seek(SeekFrom::End(0))?;
        Ok(LockedInStream { inner: Mutex::new(inner), size })
    }
}

impl<T: Read + Seek + Send> InStream for LockedInStream<T> {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.seek(SeekFrom::Start(pos))?;
        g.read(buf)
    }
    fn size(&self) -> io::Result<u64> {
        Ok(self.size)
    }
}

/// Concatenation of several streams (multi-volume archives). Port of Archive/Common/MultiStream.
pub struct MultiInStream {
    parts: Vec<(u64, InStreamRef)>, // (global start offset, stream)
    total: u64,
}

impl MultiInStream {
    pub fn new(streams: Vec<InStreamRef>) -> io::Result<Self> {
        let mut parts = Vec::with_capacity(streams.len());
        let mut total = 0u64;
        for s in streams {
            let sz = s.size()?;
            parts.push((total, s));
            total += sz;
        }
        Ok(MultiInStream { parts, total })
    }
}

impl InStream for MultiInStream {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        if pos >= self.total || buf.is_empty() {
            return Ok(0);
        }
        let idx = match self.parts.binary_search_by(|(start, _)| start.cmp(&pos)) {
            Ok(i) => i,
            Err(i) => i - 1,
        };
        // skip zero-length parts
        let mut i = idx;
        while i < self.parts.len() {
            let (start, s) = &self.parts[i];
            let local = pos - start;
            let sz = s.size()?;
            if local < sz {
                let n = (buf.len() as u64).min(sz - local) as usize;
                return s.read_at(local, &mut buf[..n]);
            }
            i += 1;
        }
        Ok(0)
    }
    fn size(&self) -> io::Result<u64> {
        Ok(self.total)
    }
}

/// `Read + Seek` cursor over an [`InStream`].
#[derive(Clone)]
pub struct InStreamReader {
    stream: InStreamRef,
    pos: u64,
}

impl InStreamReader {
    pub fn new(stream: InStreamRef) -> Self {
        InStreamReader { stream, pos: 0 }
    }
    pub fn at(stream: InStreamRef, pos: u64) -> Self {
        InStreamReader { stream, pos }
    }
    pub fn position(&self) -> u64 {
        self.pos
    }
    pub fn stream(&self) -> &InStreamRef {
        &self.stream
    }
}

impl Read for InStreamReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.stream.read_at(self.pos, buf)?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for InStreamReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let new = match pos {
            SeekFrom::Start(p) => p as i128,
            SeekFrom::Current(d) => self.pos as i128 + d as i128,
            SeekFrom::End(d) => self.stream.size()? as i128 + d as i128,
        };
        if new < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "seek before start"));
        }
        self.pos = new as u64;
        Ok(self.pos)
    }
}

/// Output stream that can seek (archive being written).
pub trait WriteSeek: Write + Seek + Send {}
impl<T: Write + Seek + Send> WriteSeek for T {}

/// Read + Seek + Send.
pub trait ReadSeek: Read + Seek + Send {}
impl<T: Read + Seek + Send> ReadSeek for T {}

/// Reader limited to `limit` bytes that counts bytes consumed. Port of CLimitedSequentialInStream.
pub struct LimitedReader<R> {
    inner: R,
    remaining: u64,
    processed: u64,
    pub was_finished: bool,
}

impl<R: Read> LimitedReader<R> {
    pub fn new(inner: R, limit: u64) -> Self {
        LimitedReader { inner, remaining: limit, processed: 0, was_finished: false }
    }
    pub fn processed(&self) -> u64 {
        self.processed
    }
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read> Read for LimitedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            self.was_finished = true;
            return Ok(0);
        }
        let n = (buf.len() as u64).min(self.remaining) as usize;
        let r = self.inner.read(&mut buf[..n])?;
        if r == 0 && n != 0 {
            self.was_finished = true;
        }
        self.remaining -= r as u64;
        self.processed += r as u64;
        Ok(r)
    }
}

/// Writer that counts bytes. Port of CCountedOutStream / COutStreamWithCRC (without CRC).
pub struct CountingWriter<W> {
    pub inner: W,
    pub count: u64,
}

impl<W: Write> CountingWriter<W> {
    pub fn new(inner: W) -> Self {
        CountingWriter { inner, count: 0 }
    }
}

impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.count += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Discards all data (CDummyOutStream when testing).
pub struct NullWriter;
impl Write for NullWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Reads until `buf` is full or EOF (ReadStream in StreamUtils.cpp). Returns bytes read.
pub fn read_full<R: Read + ?Sized>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut done = 0;
    while done < buf.len() {
        match r.read(&mut buf[done..]) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

/// Copies all data, returning bytes copied, with a progress hook per chunk.
pub fn copy_with_progress<R: Read + ?Sized, W: Write + ?Sized>(
    r: &mut R,
    w: &mut W,
    mut progress: impl FnMut(u64) -> crate::Result<()>,
) -> crate::Result<u64> {
    let mut buf = vec![0u8; 1 << 17];
    let mut total = 0u64;
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        w.write_all(&buf[..n])?;
        total += n as u64;
        progress(total)?;
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reader_seek_read() {
        let s: InStreamRef = Arc::new(MemInStream::new((0u8..100).collect::<Vec<_>>()));
        let mut r = InStreamReader::new(s.clone());
        r.seek(SeekFrom::Start(10)).unwrap();
        let mut b = [0u8; 5];
        r.read_exact(&mut b).unwrap();
        assert_eq!(b, [10, 11, 12, 13, 14]);
        assert_eq!(r.seek(SeekFrom::End(-1)).unwrap(), 99);
        let sub: InStreamRef = Arc::new(SubInStream::new(s.clone(), 90, 20));
        assert_eq!(sub.size().unwrap(), 20);
        let mut big = [0u8; 20];
        assert_eq!(sub.read_full_at(0, &mut big).unwrap(), 10);
        assert_eq!(big[0], 90);
    }
    #[test]
    fn multi() {
        let a: InStreamRef = Arc::new(MemInStream::new(vec![1u8, 2, 3]));
        let b: InStreamRef = Arc::new(MemInStream::new(vec![4u8, 5]));
        let m = MultiInStream::new(vec![a, b]).unwrap();
        let mut buf = [0u8; 5];
        m.read_exact_at(0, &mut buf).unwrap();
        assert_eq!(buf, [1, 2, 3, 4, 5]);
        let mut b2 = [0u8; 2];
        m.read_exact_at(2, &mut b2).unwrap();
        assert_eq!(b2, [3, 4]);
    }
}
