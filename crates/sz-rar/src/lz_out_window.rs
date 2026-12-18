//! Port of 7z2606-src/CPP/7zip/Compress/LzOutWindow.h/.cpp (CLzOutWindow) and
//! 7z2606-src/CPP/7zip/Common/OutBuffer.h/.cpp (COutBuffer), as used by the RAR 1.5 / 2.x
//! decoders.

use std::io::{self, Write};

/// Persistent window state (kept between solid calls).
pub struct LzWindow {
    buf: Vec<u8>,
    pos: u32,
    limit_pos: u32,
    stream_pos: u32,
    buf_size: u32,
    processed: u64,
    over_dict: bool,
}

impl LzWindow {
    pub fn new() -> Self {
        LzWindow { buf: Vec::new(), pos: 0, limit_pos: 0, stream_pos: 0, buf_size: 0, processed: 0, over_dict: false }
    }

    /// `Create`
    pub fn create(&mut self, size: u32) {
        if self.buf.len() as u32 == size && self.buf_size == size {
            return;
        }
        self.buf = vec![0; size as usize];
        self.buf_size = size;
    }

    /// `Init(solid)`
    pub fn init(&mut self, solid: bool) {
        if !solid {
            self.stream_pos = 0;
            self.limit_pos = self.buf_size;
            self.pos = 0;
            self.processed = 0;
            self.over_dict = false;
        }
    }

    /// `GetProcessedSize`
    pub fn processed_size(&self) -> u64 {
        let mut res = self.processed + self.pos as u64 - self.stream_pos as u64;
        if self.stream_pos > self.pos {
            res += self.buf_size as u64;
        }
        res
    }

    /// Binds the window to an output stream for one decode call.
    pub fn bind<'a>(&'a mut self, out: &'a mut dyn Write) -> OutWindow<'a> {
        OutWindow { w: self, out, err: None }
    }
}

impl Default for LzWindow {
    fn default() -> Self {
        Self::new()
    }
}

/// CLzOutWindow bound to its output stream.
pub struct OutWindow<'a> {
    pub w: &'a mut LzWindow,
    out: &'a mut dyn Write,
    /// First write error (COutBuffer stores it in ErrorCode / throws).
    pub err: Option<io::Error>,
}

impl OutWindow<'_> {
    /// `FlushPart`
    fn flush_part(&mut self) {
        let w = &mut *self.w;
        let size = if w.stream_pos >= w.pos { w.buf_size - w.stream_pos } else { w.pos - w.stream_pos };
        if self.err.is_none() {
            if let Err(e) = self.out.write_all(&w.buf[w.stream_pos as usize..(w.stream_pos + size) as usize]) {
                self.err = Some(e);
            }
        }
        w.stream_pos += size;
        if w.stream_pos == w.buf_size {
            w.stream_pos = 0;
        }
        if w.pos == w.buf_size {
            w.over_dict = true;
            w.pos = 0;
        }
        w.limit_pos = if w.stream_pos > w.pos { w.stream_pos } else { w.buf_size };
        w.processed += size as u64;
    }

    /// `Flush`
    pub fn flush(&mut self) -> io::Result<()> {
        while self.w.stream_pos != self.w.pos {
            self.flush_part();
            if self.err.is_some() {
                break;
            }
        }
        match self.err.take() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    #[cold]
    fn flush_with_check(&mut self) {
        while self.w.stream_pos != self.w.pos {
            self.flush_part();
            if self.err.is_some() {
                // keep the window consistent so decoding can stop cleanly
                if self.w.pos == self.w.buf_size {
                    self.w.pos = 0;
                    self.w.over_dict = true;
                }
                self.w.stream_pos = self.w.pos;
                self.w.limit_pos = self.w.buf_size;
                break;
            }
        }
    }

    /// `PutByte`
    #[inline(always)]
    pub fn put_byte(&mut self, b: u8) {
        let w = &mut *self.w;
        let pos = w.pos as usize;
        w.buf[pos] = b;
        w.pos += 1;
        if w.pos == w.limit_pos {
            self.flush_with_check();
        }
    }

    /// `CopyBlock`: `distance` is zero-based.
    #[inline]
    pub fn copy_block(&mut self, distance: u32, mut len: u32) -> bool {
        let w = &mut *self.w;
        let mut pos = w.pos.wrapping_sub(distance).wrapping_sub(1);
        if distance >= w.pos {
            if !w.over_dict || distance >= w.buf_size {
                return false;
            }
            pos = pos.wrapping_add(w.buf_size);
        }
        if w.limit_pos - w.pos > len && w.buf_size - pos > len {
            let (src, dst) = (pos as usize, w.pos as usize);
            w.pos += len;
            if dst >= src + len as usize || src >= dst + len as usize {
                w.buf.copy_within(src..src + len as usize, dst);
            } else {
                for k in 0..len as usize {
                    w.buf[dst + k] = w.buf[src + k];
                }
            }
        } else {
            loop {
                let w = &mut *self.w;
                if pos == w.buf_size {
                    pos = 0;
                }
                let pos2 = w.pos;
                w.buf[pos2 as usize] = w.buf[pos as usize];
                pos += 1;
                w.pos = pos2 + 1;
                if w.pos == w.limit_pos {
                    self.flush_with_check();
                }
                len -= 1;
                if len == 0 {
                    break;
                }
            }
        }
        true
    }

    pub fn processed_size(&self) -> u64 {
        self.w.processed_size()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_and_wrap() {
        let mut w = LzWindow::new();
        w.create(8);
        w.init(false);
        let mut out = Vec::new();
        {
            let mut ow = w.bind(&mut out);
            for b in b"abc" {
                ow.put_byte(*b);
            }
            assert!(ow.copy_block(2, 10));
            assert!(!ow.copy_block(100, 1));
            ow.flush().unwrap();
        }
        assert_eq!(&out, b"abcabcabcabca");
    }
}
