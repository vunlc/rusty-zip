//! Port of 7z2606-src/CPP/7zip/Common/InBuffer.{h,cpp} (the parts used by the bit decoders)
//! plus `ReadStream` from StreamUtils.cpp.
//!
//! The buffer copies chunks out of the caller's `BufRead` and consumes them immediately, so it
//! may read ahead of the logical end of the compressed stream (up to one chunk). All decoders in
//! this crate are used by handlers that bound the input (zip / lzh / arj pack size, or the end of
//! a `.Z` file). `processed_size()` reports the logical position, like 7-Zip.

use std::io::{self, BufRead};

/// Reads into `buf` until it is full or the input ends (port of `ReadStream`).
pub(crate) fn read_full(src: &mut dyn BufRead, buf: &mut [u8]) -> io::Result<usize> {
    let mut done = 0;
    while done < buf.len() {
        let chunk = match src.fill_buf() {
            Ok(c) => c,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if chunk.is_empty() {
            break;
        }
        let n = chunk.len().min(buf.len() - done);
        buf[done..done + n].copy_from_slice(&chunk[..n]);
        src.consume(n);
        done += n;
    }
    Ok(done)
}

/// Byte source with "extra bytes" semantics: after the end of the real data `read_byte`
/// returns 0xFF and counts `num_extra_bytes` (CInBuffer behaviour).
pub(crate) struct InBuffer<'a> {
    src: &'a mut dyn BufRead,
    buf: Box<[u8]>,
    pos: usize,
    lim: usize,
    /// Bytes of the real stream located before `buf[0]`.
    processed: u64,
    pub num_extra_bytes: u32,
    was_finished: bool,
    err: Option<io::Error>,
}

impl<'a> InBuffer<'a> {
    pub fn new(src: &'a mut dyn BufRead, buf_size: usize) -> Self {
        InBuffer {
            src,
            buf: vec![0u8; buf_size.max(16)].into_boxed_slice(),
            pos: 0,
            lim: 0,
            processed: 0,
            num_extra_bytes: 0,
            was_finished: false,
            err: None,
        }
    }

    /// Size of the real stream data already handed out (GetStreamSize).
    #[allow(dead_code)]
    pub fn stream_size(&self) -> u64 {
        self.processed + self.pos as u64
    }

    /// Virtual processed size including extra bytes (GetProcessedSize).
    pub fn processed_size(&self) -> u64 {
        self.processed + self.num_extra_bytes as u64 + self.pos as u64
    }

    /// Takes a pending IO error (reads after an error behave like end of data).
    pub fn take_err(&mut self) -> Option<io::Error> {
        self.err.take()
    }

    #[cold]
    fn read_block(&mut self) -> bool {
        if self.was_finished {
            return false;
        }
        self.processed += self.pos as u64;
        self.pos = 0;
        self.lim = 0;
        loop {
            let chunk = match self.src.fill_buf() {
                Ok(c) => c,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    self.err = Some(e);
                    self.was_finished = true;
                    return false;
                }
            };
            let n = chunk.len().min(self.buf.len());
            self.buf[..n].copy_from_slice(&chunk[..n]);
            self.src.consume(n);
            self.lim = n;
            self.was_finished = n == 0;
            return n != 0;
        }
    }

    #[cold]
    fn read_byte_from_new_block(&mut self) -> u8 {
        if !self.read_block() {
            self.num_extra_bytes += 1;
            return 0xFF;
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        b
    }

    #[inline(always)]
    pub fn read_byte(&mut self) -> u8 {
        if self.pos < self.lim {
            let b = self.buf[self.pos];
            self.pos += 1;
            b
        } else {
            self.read_byte_from_new_block()
        }
    }
}
