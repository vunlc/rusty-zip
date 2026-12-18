//! Port of 7z2606-src/CPP/7zip/Archive/Common/OutStreamWithCRC.{h,cpp}: a writer that counts
//! bytes and computes CRC-32 of everything written (the inner stream is optional, as when
//! testing archives).

use super::crc::crc32_update;
use std::io::{self, Write};

pub struct OutStreamWithCrc<W: Write> {
    stream: Option<W>,
    size: u64,
    crc: u32,
    calculate: bool,
}

impl<W: Write> OutStreamWithCrc<W> {
    pub fn new(stream: Option<W>, calculate: bool) -> Self {
        OutStreamWithCrc { stream, size: 0, crc: 0, calculate }
    }
    /// Init.
    pub fn init(&mut self, calculate: bool) {
        self.size = 0;
        self.calculate = calculate;
        self.crc = 0;
    }
    pub fn enable_calc(&mut self, calculate: bool) {
        self.calculate = calculate;
    }
    pub fn init_crc(&mut self) {
        self.crc = 0;
    }
    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn crc(&self) -> u32 {
        self.crc
    }
    pub fn release_stream(&mut self) -> Option<W> {
        self.stream.take()
    }
    pub fn stream_mut(&mut self) -> Option<&mut W> {
        self.stream.as_mut()
    }
}

impl<W: Write> Write for OutStreamWithCrc<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = match &mut self.stream {
            Some(s) => s.write(data)?,
            None => data.len(),
        };
        if self.calculate {
            self.crc = crc32_update(self.crc, &data[..n]);
        }
        self.size += n as u64;
        Ok(n)
    }
    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        if let Some(s) = &mut self.stream {
            s.write_all(data)?;
        }
        if self.calculate {
            self.crc = crc32_update(self.crc, data);
        }
        self.size += data.len() as u64;
        Ok(())
    }
    fn flush(&mut self) -> io::Result<()> {
        match &mut self.stream {
            Some(s) => s.flush(),
            None => Ok(()),
        }
    }
}
