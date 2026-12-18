//! Port of 7z2606-src/CPP/7zip/Archive/Nsis/NsisDecode.{h,cpp}: the NSIS data stream decoder
//! (Copy / Deflate (NSIS mode) / BZip2 (NSIS variant) / LZMA, with the optional x86 BCJ filter
//! used by 7-Zip's own NSIS-based installers 4.38 - 9.08).
//!
//! 7-Zip reads decompressed data from the decoder objects as `ISequentialInStream`s. Here:
//! * LZMA is decoded on demand with `LzmaDec` (port of `NCompress::NLzma::CDecoder::Read`),
//! * NSIS-bzip2 uses the private pull decoder in `bzip2.rs`,
//! * Deflate (whose Rust decoder is push-style) runs on a helper thread that streams its output
//!   through a bounded channel.

use super::bzip2::NsisBzip2Decoder;
use crossbeam_channel::{Receiver, Sender};
use std::io::{self, BufReader, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use sz_core::codec::FilterReader;
use sz_core::{Decoder as _, InStreamRef, Result, SzError};
use sz_filters::{BranchFilter, BranchKind};
use sz_lzma::lzma_dec::{FinishMode, LzmaDec, SRes};

/// NMethodType::EEnum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Copy = 0,
    Deflate = 1,
    BZip2 = 2,
    Lzma = 3,
}

const K_MASK_IS_COMPRESSED: u32 = 1 << 31;
/// kInputBufSize (NsisIn.cpp): size of `Buffer`.
pub const K_INPUT_BUF_SIZE: usize = 1 << 20;

fn s_false() -> SzError {
    SzError::Data(String::new())
}

/// Positional reader over the (limited) archive stream; counts consumed bytes.
pub(crate) struct RawReader {
    stream: InStreamRef,
    pub pos: u64,
    end: u64,
    counter: Option<Arc<AtomicU64>>,
}

impl RawReader {
    pub fn new(stream: InStreamRef, pos: u64, end: u64) -> Self {
        RawReader { stream, pos, end, counter: None }
    }
}

impl Read for RawReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.end {
            return Ok(0);
        }
        let n = (buf.len() as u64).min(self.end - self.pos) as usize;
        let r = self.stream.read_at(self.pos, &mut buf[..n])?;
        self.pos += r as u64;
        if let Some(c) = &self.counter {
            c.fetch_add(r as u64, Ordering::Relaxed);
        }
        Ok(r)
    }
}

/// Reads exactly `buf.len()` bytes (ReadStream_FALSE): `S_FALSE` if the stream is shorter.
fn read_exact_false(r: &mut dyn Read, buf: &mut [u8]) -> Result<()> {
    let n = sz_core::stream::read_full(r, buf)?;
    if n != buf.len() {
        return Err(s_false());
    }
    Ok(())
}

// ------------------------------------------------------------------ Deflate via thread

const PIPE_CHUNK: usize = 1 << 18;

struct ChanWriter {
    tx: Sender<std::result::Result<Vec<u8>, SzError>>,
    /// Buffers given back by the reader (avoids allocating / faulting in fresh chunks).
    recycled: Receiver<Vec<u8>>,
    buf: Vec<u8>,
}

impl Write for ChanWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut d = data;
        while !d.is_empty() {
            let n = (PIPE_CHUNK - self.buf.len()).min(d.len());
            self.buf.extend_from_slice(&d[..n]);
            d = &d[n..];
            if self.buf.len() == PIPE_CHUNK {
                let next = match self.recycled.try_recv() {
                    Ok(mut b) => {
                        b.clear();
                        b
                    }
                    Err(_) => Vec::with_capacity(PIPE_CHUNK),
                };
                let full = std::mem::replace(&mut self.buf, next);
                self.tx.send(Ok(full)).map_err(|_| io::Error::from(SzError::Aborted))?;
            }
        }
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Pull side of a push decoder running on a helper thread.
pub(crate) struct PipeReader {
    rx: Receiver<std::result::Result<Vec<u8>, SzError>>,
    recycle: Sender<Vec<u8>>,
    cur: Vec<u8>,
    pos: usize,
    eof: bool,
}

impl PipeReader {
    fn spawn_deflate(input: RawReader, nsis_mode: bool) -> Result<PipeReader> {
        let (tx, rx) = crossbeam_channel::bounded(4);
        let (recycle, recycled) = crossbeam_channel::bounded(8);
        std::thread::Builder::new()
            .name("nsis-deflate".into())
            .spawn(move || {
                let mut dec = sz_deflate::DeflateDecoder::new(false);
                dec.set_nsis_mode(nsis_mode);
                let mut inp = BufReader::with_capacity(1 << 16, input);
                let mut w = ChanWriter { tx: tx.clone(), recycled, buf: Vec::with_capacity(PIPE_CHUNK) };
                let r = dec.decode(&mut inp, &mut w, None, None);
                let rest = std::mem::take(&mut w.buf);
                if !rest.is_empty() {
                    let _ = tx.send(Ok(rest));
                }
                if let Err(e) = r
                    && !matches!(e, SzError::Aborted)
                {
                    let _ = tx.send(Err(e));
                }
            })
            .map_err(SzError::Io)?;
        Ok(PipeReader { rx, recycle, cur: Vec::new(), pos: 0, eof: false })
    }
}

impl Read for PipeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.pos < self.cur.len() {
                let n = buf.len().min(self.cur.len() - self.pos);
                buf[..n].copy_from_slice(&self.cur[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            if self.eof || buf.is_empty() {
                return Ok(0);
            }
            match self.rx.recv() {
                Ok(Ok(v)) => {
                    let old = std::mem::replace(&mut self.cur, v);
                    self.pos = 0;
                    if old.capacity() == PIPE_CHUNK {
                        let _ = self.recycle.try_send(old);
                    }
                }
                Ok(Err(e)) => {
                    self.eof = true;
                    return Err(e.into());
                }
                Err(_) => {
                    self.eof = true;
                    return Ok(0);
                }
            }
        }
    }
}

// ------------------------------------------------------------------ LZMA (pull)

/// NCompress::NLzma::CDecoder used as ISequentialInStream (FinishStream = false,
/// out size not defined).
pub(crate) struct LzmaStream {
    dec: Box<LzmaDec>,
    input: RawReader,
    in_buf: Vec<u8>,
    in_pos: usize,
    in_lim: usize,
    read_eof: bool,
    error: bool,
}

impl Read for LzmaStream {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        if self.error {
            return Err(s_false().into());
        }
        let mut done = 0usize;
        loop {
            if self.in_pos == self.in_lim && !self.read_eof {
                self.in_pos = 0;
                self.in_lim = 0;
                let n = self.input.read(&mut self.in_buf)?;
                if n == 0 {
                    self.read_eof = true;
                }
                self.in_lim = n;
            }
            let (written, r) = self.dec.decode_to_buf(&mut data[done..], &self.in_buf[self.in_pos..self.in_lim], FinishMode::Any);
            self.in_pos += r.consumed;
            done += written;
            if r.res != SRes::Ok {
                self.error = true;
                return Err(s_false().into());
            }
            if r.consumed == 0 && written == 0 {
                return Ok(done);
            }
        }
    }
}

// ------------------------------------------------------------------ decoder

pub(crate) enum CodecStream {
    Deflate(PipeReader),
    BZip2(Box<NsisBzip2Decoder<BufReader<RawReader>>>),
    Lzma(Box<LzmaStream>),
}

impl Read for CodecStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            CodecStream::Deflate(r) => r.read(buf),
            CodecStream::BZip2(r) => r.read(buf),
            CodecStream::Lzma(r) => r.read(buf),
        }
    }
}

enum DecStream {
    Plain(CodecStream),
    Filtered(FilterReader<CodecStream, BranchFilter>),
}

impl DecStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            DecStream::Plain(r) => r.read(buf),
            DecStream::Filtered(r) => r.read(buf),
        }
    }
    fn into_codec(self) -> CodecStream {
        match self {
            DecStream::Plain(c) => c,
            DecStream::Filtered(f) => f.into_inner().0,
        }
    }
}

/// Result of [`Decoder::decode`]: (packSizeRes, unpackSizeRes) are valid even on error.
pub(crate) struct DecodeRes {
    pub res: Result<()>,
    pub pack_size: u32,
    pub unpack_size: u32,
}

/// CDecoder.
pub(crate) struct Decoder {
    dec: Option<DecStream>,
    in_counter: Arc<AtomicU64>,
    lzma_cache: Option<Box<LzmaDec>>,

    /// InputStream (the limited NSIS archive stream) and its current position / size.
    pub input: Option<InStreamRef>,
    pub input_pos: u64,
    pub input_end: u64,
    /// The pos in unpacked for solid, the pos in packed for non-solid.
    pub stream_pos: u64,

    pub method: Method,
    pub filter_flag: bool,
    pub solid: bool,
    pub is_nsis_deflate: bool,

    /// Temp buffer (`Buffer`).
    pub buffer: Vec<u8>,
}

impl Default for Decoder {
    fn default() -> Self {
        Decoder {
            dec: None,
            in_counter: Arc::new(AtomicU64::new(0)),
            lzma_cache: None,
            input: None,
            input_pos: 0,
            input_end: 0,
            stream_pos: 0,
            method: Method::Copy,
            filter_flag: false,
            solid: true,
            is_nsis_deflate: true,
            buffer: Vec::new(),
        }
    }
}

impl Decoder {
    pub fn release(&mut self) {
        self.release_codec();
        self.input = None;
    }

    fn release_codec(&mut self) {
        if let Some(d) = self.dec.take()
            && let CodecStream::Lzma(l) = d.into_codec()
        {
            self.lzma_cache = Some(l.dec);
        }
    }

    /// GetInputProcessedSize.
    pub fn input_processed(&self) -> u64 {
        self.in_counter.load(Ordering::Relaxed)
    }

    /// CDecoder::Init: reads the optional filter flag and the LZMA properties from `raw`, then
    /// starts the codec on the rest of `raw`. Returns `useFilter`.
    pub fn init(&mut self, mut raw: RawReader) -> Result<bool> {
        self.release_codec();
        let mut use_filter = false;
        if !matches!(self.method, Method::Deflate | Method::BZip2 | Method::Lzma) {
            return Err(SzError::Unsupported(String::new()));
        }
        if self.filter_flag {
            let mut flag = [0u8; 1];
            read_exact_false(&mut raw, &mut flag)?;
            if flag[0] > 1 {
                return Err(SzError::Unsupported(String::new()));
            }
            use_filter = flag[0] != 0;
        }
        let mut props = [0u8; 5];
        if self.method == Method::Lzma {
            read_exact_false(&mut raw, &mut props)?;
        }
        self.in_counter.store(0, Ordering::Relaxed);
        raw.counter = Some(self.in_counter.clone());
        let codec = match self.method {
            Method::Deflate => CodecStream::Deflate(PipeReader::spawn_deflate(raw, self.is_nsis_deflate)?),
            Method::BZip2 => CodecStream::BZip2(Box::new(NsisBzip2Decoder::new(BufReader::with_capacity(1 << 17, raw)))),
            Method::Lzma => {
                let mut dec = self.lzma_cache.take().unwrap_or_else(|| Box::new(LzmaDec::new()));
                dec.allocate(&props).map_err(|e| match e {
                    SzError::OutOfMemory => SzError::OutOfMemory,
                    _ => SzError::Unsupported(String::new()),
                })?;
                dec.init();
                CodecStream::Lzma(Box::new(LzmaStream {
                    dec,
                    input: raw,
                    in_buf: vec![0u8; 1 << 20],
                    in_pos: 0,
                    in_lim: 0,
                    read_eof: false,
                    error: false,
                }))
            }
            Method::Copy => unreachable!(),
        };
        self.dec = Some(if use_filter {
            DecStream::Filtered(FilterReader::new(codec, BranchFilter::new(BranchKind::X86, false)))
        } else {
            DecStream::Plain(codec)
        });
        Ok(use_filter)
    }

    /// Read (ReadStream over the decoder stream): fills `data` unless the stream ends.
    pub fn read(&mut self, data: &mut [u8]) -> Result<usize> {
        let Some(d) = self.dec.as_mut() else { return Err(SzError::Other("E_FAIL".into())) };
        let mut done = 0;
        while done < data.len() {
            match d.read(&mut data[done..]) {
                Ok(0) => break,
                Ok(n) => done += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(done)
    }

    /// SetToPos (solid): skips decoded data up to `pos`. `S_FALSE` (Data) if the stream ends.
    pub fn set_to_pos(&mut self, pos: u64, progress: &mut dyn FnMut(u64, u64) -> Result<()>) -> Result<()> {
        if self.stream_pos > pos {
            return Err(SzError::Other("E_FAIL".into()));
        }
        let in_start = self.input_processed();
        let mut offset = 0u64;
        let mut buf = std::mem::take(&mut self.buffer);
        let r = (|| {
            while self.stream_pos < pos {
                let size = ((pos - self.stream_pos).min(buf.len() as u64)) as usize;
                let n = self.read(&mut buf[..size])?;
                if n == 0 {
                    return Err(s_false());
                }
                self.stream_pos += n as u64;
                offset += n as u64;
                progress(self.input_processed() - in_start, offset)?;
            }
            Ok(())
        })();
        self.buffer = buf;
        r
    }

    fn input_read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let s = self.input.as_ref().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
        let mut raw = RawReader::new(s.clone(), self.input_pos, self.input_end);
        let n = sz_core::stream::read_full(&mut raw, buf)?;
        self.input_pos = raw.pos;
        Ok(n)
    }

    /// CDecoder::Decode.
    pub fn decode(
        &mut self,
        mut out_buf: Option<&mut Vec<u8>>,
        mut unpack_size_defined: bool,
        mut unpack_size: u32,
        mut real_out: Option<&mut (dyn Write + Send)>,
        progress: &mut dyn FnMut(u64, u64) -> Result<()>,
    ) -> DecodeRes {
        let mut r = DecodeRes { res: Ok(()), pack_size: 0, unpack_size: 0 };
        let mut buf = std::mem::take(&mut self.buffer);
        let res = self.decode_inner(&mut r, &mut buf, &mut out_buf, &mut unpack_size_defined, &mut unpack_size, &mut real_out, progress);
        self.buffer = buf;
        r.res = res;
        r
    }

    #[allow(clippy::too_many_arguments)]
    fn decode_inner(
        &mut self,
        r: &mut DecodeRes,
        buffer: &mut [u8],
        out_buf: &mut Option<&mut Vec<u8>>,
        unpack_size_defined: &mut bool,
        unpack_size: &mut u32,
        real_out: &mut Option<&mut (dyn Write + Send)>,
        progress: &mut dyn FnMut(u64, u64) -> Result<()>,
    ) -> Result<()> {
        if self.solid {
            let mut temp = [0u8; 4];
            let n = self.read(&mut temp)?;
            self.stream_pos += n as u64;
            if n != 4 {
                return Err(s_false());
            }
            let size = u32::from_le_bytes(temp);
            if *unpack_size_defined && size != *unpack_size {
                return Err(s_false());
            }
            *unpack_size = size;
            *unpack_size_defined = true;
        } else {
            let mut temp = [0u8; 4];
            let n = self.input_read(&mut temp)?;
            self.stream_pos += n as u64;
            if n != 4 {
                return Err(s_false());
            }
            let mut size = u32::from_le_bytes(temp);
            if size & K_MASK_IS_COMPRESSED == 0 {
                if *unpack_size_defined && size != *unpack_size {
                    return Err(s_false());
                }
                r.pack_size = size;
                if let Some(ob) = out_buf.as_mut() {
                    ob.clear();
                    ob.reserve(size as usize);
                }
                let mut offset = 0u64;
                while size > 0 {
                    let cur = (size as usize).min(buffer.len());
                    let n = self.input_read(&mut buffer[..cur])?;
                    if n == 0 {
                        return Err(s_false());
                    }
                    if let Some(ob) = out_buf.as_mut() {
                        ob.extend_from_slice(&buffer[..n]);
                    }
                    offset += n as u64;
                    size -= n as u32;
                    self.stream_pos += n as u64;
                    r.unpack_size += n as u32;
                    if let Some(w) = real_out.as_mut() {
                        w.write_all(&buffer[..n])?;
                    }
                    progress(offset, offset)?;
                }
                return Ok(());
            }
            size &= !K_MASK_IS_COMPRESSED;
            r.pack_size = size;
            let s = self.input.clone().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
            let end = (self.input_pos + size as u64).min(self.input_end);
            let raw = RawReader::new(s, self.input_pos, end);
            self.init(raw)?;
        }

        if let Some(ob) = out_buf.as_mut() {
            ob.clear();
            if *unpack_size_defined {
                ob.reserve(*unpack_size as usize);
            }
        }

        let in_start = self.input_processed();
        if !*unpack_size_defined {
            *unpack_size = 0xFFFF_FFFF;
        }
        let mut offset = 0u32;
        loop {
            let rem = (*unpack_size - offset) as usize;
            if rem == 0 {
                break;
            }
            let size = buffer.len().min(rem);
            let n = self.read(&mut buffer[..size])?;
            if n == 0 {
                if *unpack_size_defined {
                    return Err(s_false());
                }
                break;
            }
            if let Some(ob) = out_buf.as_mut() {
                ob.extend_from_slice(&buffer[..n]);
            }
            self.stream_pos += n as u64;
            offset += n as u32;
            let in_size = self.input_processed() - in_start;
            if self.solid {
                r.pack_size = in_size as u32;
            }
            r.unpack_size += n as u32;
            progress(in_size, offset as u64)?;
            if let Some(w) = real_out.as_mut() {
                w.write_all(&buffer[..n])?;
            }
        }
        Ok(())
    }
}
