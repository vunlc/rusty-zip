//! Port of 7z2606-src/CPP/7zip/Compress/LzOutWindow.{h,cpp} and Common/OutBuffer.{h,cpp}:
//! circular LZ history window that writes completed data to the output stream.

use std::io::{self, Write};

pub(crate) struct OutWindow<'a> {
    buf: Box<[u8]>,
    pos: usize,
    stream_pos: usize,
    over_dict: bool,
    processed: u64,
    out: &'a mut dyn Write,
}

impl<'a> OutWindow<'a> {
    pub fn new(size: usize, out: &'a mut dyn Write) -> Self {
        OutWindow {
            buf: vec![0u8; size].into_boxed_slice(),
            pos: 0,
            stream_pos: 0,
            over_dict: false,
            processed: 0,
            out,
        }
    }

    /// Total bytes put into the window (GetProcessedSize).
    pub fn processed_size(&self) -> u64 {
        self.processed + (self.pos - self.stream_pos) as u64
    }

    /// Writes pending data (COutBuffer::Flush).
    pub fn flush(&mut self) -> io::Result<()> {
        if self.pos > self.stream_pos {
            self.out.write_all(&self.buf[self.stream_pos..self.pos])?;
            self.processed += (self.pos - self.stream_pos) as u64;
        }
        if self.pos == self.buf.len() {
            self.over_dict = true;
            self.pos = 0;
        }
        self.stream_pos = self.pos;
        Ok(())
    }

    #[inline(always)]
    pub fn put_byte(&mut self, b: u8) -> io::Result<()> {
        self.buf[self.pos] = b;
        self.pos += 1;
        if self.pos == self.buf.len() {
            return self.flush();
        }
        Ok(())
    }

    /// Copies `len` bytes from `distance + 1` bytes back. Returns `Ok(false)` if the distance
    /// points before the start of the data (CLzOutWindow::CopyBlock).
    #[inline]
    pub fn copy_block(&mut self, distance: u32, mut len: u32) -> io::Result<bool> {
        let size = self.buf.len();
        let distance = distance as usize;
        let mut src = self.pos.wrapping_sub(distance + 1);
        if distance >= self.pos {
            if !self.over_dict || distance >= size {
                return Ok(false);
            }
            src = src.wrapping_add(size);
        }
        let len_us = len as usize;
        if size - self.pos > len_us && size - src > len_us {
            let dst = self.pos;
            if src + len_us <= dst {
                self.buf.copy_within(src..src + len_us, dst);
            } else {
                for i in 0..len_us {
                    self.buf[dst + i] = self.buf[src + i];
                }
            }
            self.pos += len_us;
            return Ok(true);
        }
        while len != 0 {
            if src == size {
                src = 0;
            }
            self.buf[self.pos] = self.buf[src];
            src += 1;
            self.pos += 1;
            if self.pos == size {
                self.flush()?;
            }
            len -= 1;
        }
        Ok(true)
    }
}
