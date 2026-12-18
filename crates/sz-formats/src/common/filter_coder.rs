//! Port of 7z2606-src/CPP/7zip/Common/FilterCoder.{h,cpp}: CFilterCoder as a reading
//! (decoding) and a writing (encoding) stream adapter.
//!
//! Unlike a single `Filter::filter` call per buffer, a filter may leave an unprocessed tail
//! (AES processes whole 16-byte blocks except in the last call); the tail is moved to the front
//! and filtered again together with the following data, and at the end of the stream the
//! remaining bytes get one more `filter` call (WinZip AES CTR then processes a partial block).

use std::io::{self, Read, Write};
use sz_core::Filter;

const BUF_SIZE: usize = 1 << 17;

/// CFilterCoder in decoding mode (ISequentialInStream::Read).
pub struct FilterCoderReader<R: Read, F: Filter> {
    inner: R,
    filter: F,
    buf: Box<[u8]>,
    buf_pos: usize,
    conv_pos: usize,
    conv_size: usize,
}

impl<R: Read, F: Filter> FilterCoderReader<R, F> {
    pub fn new(inner: R, filter: F) -> Self {
        FilterCoderReader { inner, filter, buf: vec![0u8; BUF_SIZE].into_boxed_slice(), buf_pos: 0, conv_pos: 0, conv_size: 0 }
    }
    pub fn into_inner(self) -> (R, F) {
        (self.inner, self.filter)
    }
}

impl<R: Read, F: Filter> Read for FilterCoderReader<R, F> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.conv_size != 0 {
                let size = out.len().min(self.conv_size);
                out[..size].copy_from_slice(&self.buf[self.conv_pos..self.conv_pos + size]);
                self.conv_pos += size;
                self.conv_size -= size;
                return Ok(size);
            }
            if self.conv_pos != 0 {
                self.buf.copy_within(self.conv_pos..self.buf_pos, 0);
                self.buf_pos -= self.conv_pos;
                self.conv_pos = 0;
            }
            // ReadStream: fill the buffer as far as possible
            while self.buf_pos < self.buf.len() {
                match self.inner.read(&mut self.buf[self.buf_pos..]) {
                    Ok(0) => break,
                    Ok(n) => self.buf_pos += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
            let buf_pos = self.buf_pos;
            let conv = self.filter.filter(&mut self.buf[..buf_pos]);
            self.conv_size = conv;
            if conv == 0 {
                if buf_pos == 0 {
                    return Ok(0);
                }
                // BCJ: the tail stays unconverted
                self.conv_size = buf_pos;
                continue;
            }
            if conv > buf_pos {
                // AES decoder: partial block at the end of the stream (S_FALSE)
                self.conv_size = 0;
                return Err(io::Error::new(io::ErrorKind::InvalidData, "filter: incomplete block"));
            }
        }
    }
}

/// CFilterCoder in encoding mode (ISequentialOutStream::Write + OutStreamFinish).
pub struct FilterCoderWriter<W: Write, F: Filter> {
    inner: W,
    filter: F,
    buf: Box<[u8]>,
    buf_pos: usize,
    conv_pos: usize,
    conv_size: usize,
}

impl<W: Write, F: Filter> FilterCoderWriter<W, F> {
    pub fn new(inner: W, filter: F) -> Self {
        FilterCoderWriter { inner, filter, buf: vec![0u8; BUF_SIZE].into_boxed_slice(), buf_pos: 0, conv_pos: 0, conv_size: 0 }
    }

    fn flush2(&mut self) -> io::Result<()> {
        if self.conv_size != 0 {
            self.inner.write_all(&self.buf[self.conv_pos..self.conv_pos + self.conv_size])?;
            self.conv_pos += self.conv_size;
            self.conv_size = 0;
        }
        if self.conv_pos != 0 {
            self.buf.copy_within(self.conv_pos..self.buf_pos, 0);
            self.buf_pos -= self.conv_pos;
            self.conv_pos = 0;
        }
        Ok(())
    }

    /// OutStreamFinish: filters and writes the remaining bytes. Returns the inner writer.
    pub fn finish(mut self) -> io::Result<W> {
        loop {
            self.flush2()?;
            if self.buf_pos == 0 {
                break;
            }
            let mut buf_pos = self.buf_pos;
            let conv = self.filter.filter(&mut self.buf[..buf_pos]);
            self.conv_size = conv;
            if conv == 0 {
                self.conv_size = buf_pos;
            } else if conv > buf_pos {
                // AES (CBC) encoder: pad the last block with zeros
                if conv > self.buf.len() {
                    return Err(io::Error::other("filter: block too large"));
                }
                self.buf[buf_pos..conv].fill(0);
                buf_pos = conv;
                self.buf_pos = buf_pos;
                self.conv_size = self.filter.filter(&mut self.buf[..conv]);
                if self.conv_size != buf_pos {
                    return Err(io::Error::other("filter error"));
                }
            }
        }
        self.inner.flush()?;
        Ok(self.inner)
    }
}

impl<W: Write, F: Filter> Write for FilterCoderWriter<W, F> {
    fn write(&mut self, mut data: &[u8]) -> io::Result<usize> {
        let total = data.len();
        while !data.is_empty() {
            self.flush2()?;
            if self.buf_pos != self.buf.len() {
                let num = data.len().min(self.buf.len() - self.buf_pos);
                self.buf[self.buf_pos..self.buf_pos + num].copy_from_slice(&data[..num]);
                data = &data[num..];
                self.buf_pos += num;
                if self.buf_pos != self.buf.len() {
                    continue;
                }
            }
            let bp = self.buf_pos;
            self.conv_size = self.filter.filter(&mut self.buf[..bp]);
            if self.conv_size == 0 {
                break;
            }
            if self.conv_size > bp {
                self.conv_size = 0;
                return Err(io::Error::other("filter error"));
            }
        }
        Ok(total - data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        // data stays buffered until finish (the filter may need whole blocks)
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Filter that processes whole 4-byte blocks, but everything when given < 4 bytes.
    struct Blocks4(u8);
    impl Filter for Blocks4 {
        fn filter(&mut self, data: &mut [u8]) -> usize {
            let n = if data.len() < 4 { data.len() } else { data.len() & !3 };
            for b in &mut data[..n] {
                *b ^= self.0;
                self.0 = self.0.wrapping_add(1);
            }
            n
        }
    }

    #[test]
    fn tail_is_filtered() {
        let data: Vec<u8> = (0..300_007u32).map(|i| (i * 7) as u8).collect();
        let mut w = FilterCoderWriter::new(Vec::new(), Blocks4(3));
        for c in data.chunks(1000) {
            w.write_all(c).unwrap();
        }
        let enc = w.finish().unwrap();
        let expect: Vec<u8> = data.iter().enumerate().map(|(i, &b)| b ^ (3u8.wrapping_add(i as u8))).collect();
        assert!(enc == expect);
        let mut r = FilterCoderReader::new(&enc[..], Blocks4(3));
        let mut dec = Vec::new();
        r.read_to_end(&mut dec).unwrap();
        assert!(dec == data);
    }
}
