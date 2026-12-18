//! Port of 7z2606-src/CPP/7zip/Common/InBuffer.h/.cpp (CInBufferBase),
//! 7z2606-src/CPP/7zip/Compress/BitmDecoder.h (NBitm::CDecoder, used by RAR 1.5 / 2.x) and the
//! `CBitDecoder` class of 7z2606-src/CPP/7zip/Compress/Rar3Decoder.h.

use crate::huffman::BitSource;
use std::io::{self, Read};

/// Default input block size (`Create(1 << 20)` in the RAR decoders).
pub const IN_BUF_SIZE: usize = 1 << 20;

/// CInBuffer: buffered byte reader. Reads past the end return 0xFF and count `num_extra`.
///
/// Note: like 7-Zip's CInBuffer, this reads ahead from `src` (up to the buffer size); callers
/// pass a stream bounded to the packed data of the item.
pub struct InBuffer<'a> {
    src: &'a mut dyn Read,
    buf: Vec<u8>,
    pos: usize,
    lim: usize,
    processed: u64,
    pub num_extra: u32,
    finished: bool,
    pub err: Option<io::Error>,
}

impl<'a> InBuffer<'a> {
    /// `SetStream` + `Init`. `buf` is a reusable allocation (resized to [`IN_BUF_SIZE`]).
    pub fn new(src: &'a mut dyn Read, mut buf: Vec<u8>) -> Self {
        if buf.len() != IN_BUF_SIZE {
            buf = vec![0; IN_BUF_SIZE];
        }
        InBuffer { src, buf, pos: 0, lim: 0, processed: 0, num_extra: 0, finished: false, err: None }
    }

    /// Returns the buffer allocation for reuse.
    pub fn into_buf(self) -> Vec<u8> {
        self.buf
    }

    /// `ReadBlock`
    #[cold]
    fn read_block(&mut self) -> bool {
        if self.finished {
            return false;
        }
        self.processed += self.pos as u64;
        self.pos = 0;
        self.lim = 0;
        loop {
            match self.src.read(&mut self.buf) {
                Ok(0) => {
                    self.finished = true;
                    return false;
                }
                Ok(n) => {
                    self.lim = n;
                    return true;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    self.err = Some(e);
                    self.finished = true;
                    return false;
                }
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn read_byte_from_new_block(&mut self) -> u8 {
        if !self.read_block() {
            self.num_extra += 1;
            return 0xFF;
        }
        let b = self.buf[0];
        self.pos = 1;
        b
    }

    /// `ReadByte`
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

    /// `GetProcessedSize` (includes virtual extra bytes).
    pub fn processed_size(&self) -> u64 {
        self.processed + self.num_extra as u64 + self.pos as u64
    }

    /// `GetStreamSize` (real bytes consumed).
    pub fn stream_size(&self) -> u64 {
        self.processed + self.pos as u64
    }

    pub fn take_err(&mut self) -> Option<io::Error> {
        self.err.take()
    }
}

const K_NUM_BIG_VALUE_BITS: u32 = 32;
const K_NUM_VALUE_BITS: u32 = 24;
const K_MASK: u32 = (1 << K_NUM_VALUE_BITS) - 1;

/// NBitm::CDecoder<CInBuffer> (MSB-first bit reader used by RAR 1.5 / 2.x).
pub struct BitmDecoder<'a> {
    bit_pos: u32,
    value: u32,
    pub stream: InBuffer<'a>,
}

impl<'a> BitmDecoder<'a> {
    /// `SetStream` + `Init`.
    pub fn new(stream: InBuffer<'a>) -> Self {
        let mut d = BitmDecoder { bit_pos: K_NUM_BIG_VALUE_BITS, value: 0, stream };
        d.normalize();
        d
    }

    pub fn processed_size(&self) -> u64 {
        self.stream.processed_size() - ((K_NUM_BIG_VALUE_BITS - self.bit_pos) >> 3) as u64
    }

    pub fn extra_bits_were_read(&self) -> bool {
        self.stream.num_extra > 4 || K_NUM_BIG_VALUE_BITS - self.bit_pos < (self.stream.num_extra << 3)
    }

    #[inline(always)]
    fn normalize(&mut self) {
        while self.bit_pos >= 8 {
            self.value = (self.value << 8) | self.stream.read_byte() as u32;
            self.bit_pos -= 8;
        }
    }

    #[inline(always)]
    pub fn get_value(&self, num_bits: u32) -> u32 {
        ((self.value >> (8 - self.bit_pos)) & K_MASK) >> (K_NUM_VALUE_BITS - num_bits)
    }

    #[inline(always)]
    pub fn move_pos(&mut self, num_bits: u32) {
        self.bit_pos += num_bits;
        self.normalize();
    }

    #[inline(always)]
    pub fn read_bits(&mut self, num_bits: u32) -> u32 {
        let res = self.get_value(num_bits);
        self.move_pos(num_bits);
        res
    }
}

impl BitSource for BitmDecoder<'_> {
    #[inline(always)]
    fn get_value(&mut self, num_bits: u32) -> u32 {
        BitmDecoder::get_value(self, num_bits)
    }
    #[inline(always)]
    fn move_pos(&mut self, num_bits: u32) {
        BitmDecoder::move_pos(self, num_bits)
    }
}

/// NRar3::CBitDecoder: `bit_pos` = number of buffered bits in `value`.
pub struct Rar3BitDecoder<'a> {
    value: u32,
    bit_pos: u32,
    pub stream: InBuffer<'a>,
}

impl<'a> Rar3BitDecoder<'a> {
    pub fn new(stream: InBuffer<'a>) -> Self {
        Rar3BitDecoder { value: 0, bit_pos: 0, stream }
    }

    pub fn extra_bits_were_read(&self) -> bool {
        self.stream.num_extra > 4 || self.bit_pos < (self.stream.num_extra << 3)
    }

    pub fn processed_size(&self) -> u64 {
        self.stream.processed_size() - (self.bit_pos >> 3) as u64
    }

    pub fn align_to_byte(&mut self) {
        self.bit_pos &= !7;
        self.value &= (1u32 << self.bit_pos).wrapping_sub(1);
    }

    #[inline(always)]
    pub fn get_value(&mut self, num_bits: u32) -> u32 {
        if self.bit_pos < num_bits {
            self.bit_pos += 8;
            self.value = (self.value << 8) | self.stream.read_byte() as u32;
            if self.bit_pos < num_bits {
                self.bit_pos += 8;
                self.value = (self.value << 8) | self.stream.read_byte() as u32;
            }
        }
        self.value >> (self.bit_pos - num_bits)
    }

    #[inline(always)]
    pub fn move_pos(&mut self, num_bits: u32) {
        self.bit_pos -= num_bits;
        self.value &= (1u32 << self.bit_pos) - 1;
    }

    #[inline(always)]
    pub fn read_bits(&mut self, num_bits: u32) -> u32 {
        let res = self.get_value(num_bits);
        self.move_pos(num_bits);
        res
    }

    #[inline(always)]
    pub fn read_bits_upto8(&mut self, num_bits: u32) -> u32 {
        if self.bit_pos < num_bits {
            self.bit_pos += 8;
            self.value = (self.value << 8) | self.stream.read_byte() as u32;
        }
        self.bit_pos -= num_bits;
        let res = self.value >> self.bit_pos;
        self.value &= (1u32 << self.bit_pos) - 1;
        res
    }

    pub fn read_byte_from_aligned(&mut self) -> u8 {
        if self.bit_pos == 0 {
            return self.stream.read_byte();
        }
        let bits_pos = self.bit_pos - 8;
        let b = (self.value >> bits_pos) as u8;
        self.value &= (1u32 << bits_pos) - 1;
        self.bit_pos = bits_pos;
        b
    }
}

impl BitSource for Rar3BitDecoder<'_> {
    #[inline(always)]
    fn get_value(&mut self, num_bits: u32) -> u32 {
        Rar3BitDecoder::get_value(self, num_bits)
    }
    #[inline(always)]
    fn move_pos(&mut self, num_bits: u32) {
        Rar3BitDecoder::move_pos(self, num_bits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitm_reads_msb_first() {
        let data = [0b1010_1100u8, 0xFF, 0x00];
        let mut r: &[u8] = &data;
        let mut d = BitmDecoder::new(InBuffer::new(&mut r, Vec::new()));
        assert_eq!(d.read_bits(1), 1);
        assert_eq!(d.read_bits(3), 0b010);
        assert_eq!(d.read_bits(8), 0b1100_1111);
        assert!(!d.extra_bits_were_read());
    }

    #[test]
    fn rar3_bits_and_extra() {
        let data = [0x12u8, 0x34];
        let mut r: &[u8] = &data;
        let mut d = Rar3BitDecoder::new(InBuffer::new(&mut r, Vec::new()));
        assert_eq!(d.read_bits(4), 1);
        assert_eq!(d.read_bits(8), 0x23);
        assert_eq!(d.read_bits(4), 4);
        assert!(!d.extra_bits_were_read());
        assert_eq!(d.read_bits(8), 0xFF);
        assert!(d.extra_bits_were_read());
    }
}
