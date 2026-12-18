//! Port of 7z2606-src/CPP/7zip/Compress/BitlDecoder.h (LSB-first, `NBitl::CDecoder`) and
//! 7z2606-src/CPP/7zip/Compress/BitmDecoder.h (MSB-first, `NBitm::CDecoder`) over [`InBuffer`].

use crate::inbuf::InBuffer;

const K_NUM_BIG_VALUE_BITS: u32 = 32;
const K_NUM_VALUE_BITS: u32 = 24;
const K_MASK: u32 = (1 << K_NUM_VALUE_BITS) - 1;

/// LSB-first bit decoder that also keeps a bit-reversed copy for Huffman decoding
/// (`NBitl::CDecoder<CInBuffer>`).
pub(crate) struct BitlDecoder<'a> {
    bit_pos: u32,
    value: u32,
    normal_value: u32,
    pub stream: InBuffer<'a>,
}

impl<'a> BitlDecoder<'a> {
    pub fn new(stream: InBuffer<'a>) -> Self {
        BitlDecoder { bit_pos: K_NUM_BIG_VALUE_BITS, value: 0, normal_value: 0, stream }
    }

    /// Virtual processed size (GetProcessedSize).
    pub fn processed_size(&self) -> u64 {
        self.stream.processed_size() - ((K_NUM_BIG_VALUE_BITS - self.bit_pos) >> 3) as u64
    }

    #[allow(dead_code)]
    pub fn extra_bits_were_read(&self) -> bool {
        self.stream.num_extra_bytes > 4
            || K_NUM_BIG_VALUE_BITS - self.bit_pos < (self.stream.num_extra_bytes << 3)
    }

    #[inline(always)]
    fn normalize(&mut self) {
        while self.bit_pos >= 8 {
            let b = self.stream.read_byte() as u32;
            self.normal_value |= b << (K_NUM_BIG_VALUE_BITS - self.bit_pos);
            self.value = (self.value << 8) | (b as u8).reverse_bits() as u32;
            self.bit_pos -= 8;
        }
    }

    /// Next `num_bits` bits, first stream bit as the most significant one.
    #[inline(always)]
    pub fn get_value(&mut self, num_bits: u32) -> u32 {
        self.normalize();
        ((self.value >> (8 - self.bit_pos)) & K_MASK) >> (K_NUM_VALUE_BITS - num_bits)
    }

    #[inline(always)]
    pub fn move_pos(&mut self, num_bits: u32) {
        self.bit_pos += num_bits;
        self.normal_value >>= num_bits;
    }

    #[inline(always)]
    pub fn read_bits(&mut self, num_bits: u32) -> u32 {
        self.normalize();
        let res = self.normal_value & ((1u32 << num_bits) - 1);
        self.move_pos(num_bits);
        res
    }

    #[inline(always)]
    pub fn read_aligned_byte(&mut self) -> u8 {
        if self.bit_pos == K_NUM_BIG_VALUE_BITS {
            return self.stream.read_byte();
        }
        let b = (self.normal_value & 0xFF) as u8;
        self.move_pos(8);
        b
    }
}

/// MSB-first bit decoder (`NBitm::CDecoder<CInBuffer>`).
pub(crate) struct BitmDecoder<'a> {
    bit_pos: u32,
    value: u32,
    pub stream: InBuffer<'a>,
}

impl<'a> BitmDecoder<'a> {
    /// Creates the decoder and performs the initial `Normalize()` (Init()).
    pub fn new(stream: InBuffer<'a>) -> Self {
        let mut d = BitmDecoder { bit_pos: K_NUM_BIG_VALUE_BITS, value: 0, stream };
        d.normalize();
        d
    }

    pub fn processed_size(&self) -> u64 {
        self.stream.processed_size() - ((K_NUM_BIG_VALUE_BITS - self.bit_pos) >> 3) as u64
    }

    pub fn extra_bits_were_read(&self) -> bool {
        self.stream.num_extra_bytes > 4
            || K_NUM_BIG_VALUE_BITS - self.bit_pos < (self.stream.num_extra_bytes << 3)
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

    pub fn read_align_bits(&mut self) -> u32 {
        self.read_bits((K_NUM_BIG_VALUE_BITS - self.bit_pos) & 7)
    }
}
