//! Helpers shared by the single-stream handlers (gz, bz2, xz, lzma, zstd, Z):
//! * [`SingleMethodProps`] — port of CSingleMethodProps from
//!   7z2606-src/CPP/7zip/Archive/Common/HandlerOut.{h,cpp} (missing from `crate::common`);
//! * [`PosReader`] — a `BufRead` over an [`InStream`] that counts consumed bytes
//!   (GetInputProcessedSize of the decoders' input buffers);
//! * [`SpillBuffer`] — decoded data kept in memory up to a limit, then in an unlinked
//!   temporary file; used by `item_stream()` so a GUI can open `x.tar.gz` → `x.tar` (7-Zip does
//!   this by extracting the stream to a temp file / sequential open, which sz-core lacks);
//! * [`ExtractProgress`] — CLocalProgress for one item.

use crate::common::handler_out::CommonMethodProps;
use crate::common::method_props::{parse_prop_to_u32, OneMethodInfo};
use std::fs::File;
use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};
use std::sync::Arc;
use sz_core::stream::{FileInStream, MemInStream};
use sz_core::{CoderPropId, CoderProgress, InStream, InStreamRef, Progress, PropValue, Result, SzError};

/// CSingleMethodProps: one method's parameters + level + threads / memory.
#[derive(Debug, Clone)]
pub struct SingleMethodProps {
    pub method: OneMethodInfo,
    pub common: CommonMethodProps,
    level: u32,
}

impl Default for SingleMethodProps {
    fn default() -> Self {
        SingleMethodProps { method: OneMethodInfo::default(), common: CommonMethodProps::default(), level: u32::MAX }
    }
}

impl SingleMethodProps {
    /// Init.
    pub fn init(&mut self) {
        *self = SingleMethodProps::default();
    }

    /// GetLevel: 5 if not set.
    pub fn get_level(&self) -> u32 {
        if self.level == u32::MAX { 5 } else { self.level }
    }

    /// SetProperty.
    pub fn set_property(&mut self, name: &str, value: &PropValue) -> Result<()> {
        let name = name.to_ascii_lowercase();
        if name.is_empty() {
            return Err(SzError::InvalidArg("empty property name".into()));
        }
        if let Some(rest) = name.strip_prefix('x') {
            let mut a = 9;
            parse_prop_to_u32(rest, value, &mut a)?;
            self.level = a;
            self.method.add_prop_level(a);
            return Ok(());
        }
        if self.common.set_common_property(&name, value)? {
            return Ok(());
        }
        self.method.parse_method_from_prop(&name, value)
    }

    /// SetProperties.
    pub fn set_properties(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.init();
        for (n, v) in props {
            self.set_property(n, v)?;
        }
        Ok(())
    }

    /// Coder properties of the method (CMethodProps::SetCoderProps).
    pub fn coder_props(&self) -> Vec<(CoderPropId, PropValue)> {
        self.method.coder_props(None)
    }
}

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
        if self.in_size_is_main {
            self.cb.set_completed(self.in_base + in_size)
        } else {
            self.cb.set_completed(self.out_base + out_size)
        }
    }
}

/// Copies the whole `stream` from `pos` to `out` (CopyStream), reporting progress.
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
    #[test]
    fn single_props() {
        let mut p = SingleMethodProps::default();
        p.set_properties(&[("x".into(), PropValue::U32(7)), ("mt".into(), PropValue::U32(3))]).unwrap();
        assert_eq!(p.get_level(), 7);
        assert_eq!(p.common.num_threads, 3);
        assert_eq!(p.coder_props(), vec![(CoderPropId::Level, PropValue::U32(7))]);
    }
}
