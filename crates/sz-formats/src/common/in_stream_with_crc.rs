//! Port of 7z2606-src/CPP/7zip/Archive/Common/InStreamWithCRC.{h,cpp}
//! (CSequentialInStreamWithCRC): a reader that counts bytes and computes CRC-32 of what was read.

use super::crc::crc32_update;
use std::io::{self, Read};

pub struct SequentialInStreamWithCrc<R: Read> {
    stream: R,
    size: u64,
    crc: u32,
    was_finished: bool,
    full_size: u64,
}

impl<R: Read> SequentialInStreamWithCrc<R> {
    pub fn new(stream: R) -> Self {
        SequentialInStreamWithCrc { stream, size: 0, crc: 0, was_finished: false, full_size: u64::MAX }
    }
    /// SetFullSize (reported by GetSize; `u64::MAX` = unknown).
    pub fn set_full_size(&mut self, full_size: u64) {
        self.full_size = full_size;
    }
    pub fn full_size(&self) -> u64 {
        self.full_size
    }
    pub fn init(&mut self) {
        self.size = 0;
        self.crc = 0;
        self.was_finished = false;
    }
    pub fn crc(&self) -> u32 {
        self.crc
    }
    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn was_finished(&self) -> bool {
        self.was_finished
    }
    pub fn into_inner(self) -> R {
        self.stream
    }
    pub fn get_mut(&mut self) -> &mut R {
        &mut self.stream
    }
}

impl<R: Read> Read for SequentialInStreamWithCrc<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = loop {
            match self.stream.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                r => break r?,
            }
        };
        if !buf.is_empty() {
            self.size += n as u64;
            if n == 0 {
                self.was_finished = true;
            } else {
                self.crc = crc32_update(self.crc, &buf[..n]);
            }
        }
        Ok(n)
    }
}
