//! Port of 7z2606-src/CPP/7zip/Compress/BitlEncoder.h (with the COutBuffer part of
//! CPP/7zip/Common/OutBuffer.cpp folded in): LSB-first bit writer.
//!
//! Produces exactly the bytes `CBitlEncoder` produces, using a 64-bit accumulator.

pub struct BitWriter {
    pub out: Vec<u8>,
    buf: u64,
    cnt: u32,
}

impl BitWriter {
    pub fn new() -> Self {
        BitWriter { out: Vec::new(), buf: 0, cnt: 0 }
    }

    /// A writer appending to `out`.
    pub fn from_vec(out: Vec<u8>) -> Self {
        BitWriter { out, buf: 0, cnt: 0 }
    }

    pub fn with_capacity(n: usize) -> Self {
        BitWriter { out: Vec::with_capacity(n), buf: 0, cnt: 0 }
    }

    /// WriteBits: writes the low `num_bits` (<= 16) bits of `value`.
    #[inline(always)]
    pub fn write_bits(&mut self, value: u32, num_bits: u32) {
        debug_assert!(num_bits <= 16 && self.cnt < 32);
        self.buf |= ((value as u64) & ((1u64 << num_bits) - 1)) << self.cnt;
        self.cnt += num_bits;
        if self.cnt >= 32 {
            self.out.extend_from_slice(&(self.buf as u32).to_le_bytes());
            self.buf >>= 32;
            self.cnt -= 32;
        }
    }

    /// FlushByte: pads the current byte with zero bits.
    pub fn flush_byte(&mut self) {
        while self.cnt > 0 {
            self.out.push(self.buf as u8);
            self.buf >>= 8;
            self.cnt = self.cnt.saturating_sub(8);
        }
        self.buf = 0;
        self.cnt = 0;
    }

    /// WriteByte (stream must be byte aligned).
    pub fn write_bytes(&mut self, data: &[u8]) {
        debug_assert!(self.cnt.is_multiple_of(8));
        self.flush_byte();
        self.out.extend_from_slice(data);
    }

    /// Bits pending in the accumulator (not yet in `out`).
    pub fn pending_bits(&self) -> u32 {
        self.cnt
    }

    /// GetProcessedSize: bytes written so far, counting a partial byte.
    pub fn processed_size(&self) -> u64 {
        self.out.len() as u64 + self.cnt.div_ceil(8) as u64
    }

    /// Moves out the complete bytes produced so far (keeps pending bits).
    pub fn take_bytes(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }
}

impl Default for BitWriter {
    fn default() -> Self {
        Self::new()
    }
}
