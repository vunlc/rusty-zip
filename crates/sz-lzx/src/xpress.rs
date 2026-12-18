//! Port of 7z2606-src/CPP/7zip/Compress/XpressDecoder.{h,cpp}: XPRESS Huffman (LZ77 +
//! Huffman, used by WIM chunks).

use crate::huffman::{BuildMode, HuffmanDecoder};
use sz_core::{Result, SzError};

/// (out) buffer must be larger than (outSize) by this value.
pub const ADDITIONAL_OUTPUT_BUF_SIZE: usize = 32;

const NUM_HUFF_BITS: u32 = 15;
const NUM_TABLE_BITS: u32 = 10;
const NUM_LEN_BITS: u32 = 4;
const LEN_MASK: u32 = (1 << NUM_LEN_BITS) - 1;
const NUM_POS_SLOTS: usize = 16;
const NUM_SYMS: usize = 256 + (NUM_POS_SLOTS << NUM_LEN_BITS);

/// Decode_WithExceedWrite. `out.len()` must be at least `out_size + ADDITIONAL_OUTPUT_BUF_SIZE`
/// (match copies may write up to 32 bytes after `out_size`).
pub fn decode_with_exceed_write(input: &[u8], out: &mut [u8], out_size: usize) -> Result<()> {
    let mut dec = XpressDecoder::new();
    dec.decode(input, out, out_size)
}

/// Reusable XPRESS decoder (keeps the Huffman table allocation).
pub struct XpressDecoder {
    huff: HuffmanDecoder<NUM_HUFF_BITS, NUM_TABLE_BITS>,
}

impl Default for XpressDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl XpressDecoder {
    pub fn new() -> Self {
        XpressDecoder { huff: HuffmanDecoder::new(NUM_SYMS) }
    }

    pub fn decode(&mut self, input: &[u8], out: &mut [u8], out_size: usize) -> Result<()> {
        assert!(out.len() >= out_size + ADDITIONAL_OUTPUT_BUF_SIZE);
        if decode_impl(&mut self.huff, input, out, out_size) { Ok(()) } else { Err(SzError::Data(String::new())) }
    }
}

fn decode_impl(huff: &mut HuffmanDecoder<NUM_HUFF_BITS, NUM_TABLE_BITS>, input: &[u8], out: &mut [u8], out_size: usize) -> bool {
    let in_size = input.len();
    if in_size < NUM_SYMS / 2 + 4 {
        return false;
    }
    {
        let mut levels = [0u8; NUM_SYMS];
        for i in 0..NUM_SYMS / 2 {
            let b = input[i];
            levels[i * 2] = b & 0xF;
            levels[i * 2 + 1] = b >> 4;
        }
        if !huff.build(&levels, BuildMode::Full) {
            return false;
        }
    }

    let lim = in_size - 1; // index of last byte
    let mut inp = NUM_SYMS / 2;
    let get16 = |i: usize| u16::from_le_bytes([input[i], input[i + 1]]) as u32;
    let mut value: u32 = (get16(inp) << 16) | get16(inp + 2);
    inp += 4;
    let mut bit_pos: u32 = 0; // how many bits in value were processed
    let mut dest = 0usize;
    let out_lim = out_size;

    macro_rules! normalize {
        () => {
            if bit_pos > 16 {
                if inp >= lim {
                    return false;
                }
                bit_pos -= 16;
                value |= get16(inp) << bit_pos;
                inp += 2;
            }
        };
    }

    loop {
        let (sym, nb) = huff.decode(value);
        bit_pos += nb;
        value <<= nb;
        normalize!();

        if dest >= out_lim {
            return sym == 256 && value == 0 && inp == lim + 1;
        }

        if sym < 256 {
            out[dest] = sym as u8;
            dest += 1;
        } else {
            let dist_bits = (sym as u8 as u32) >> NUM_LEN_BITS;
            let mut len = sym & LEN_MASK;
            if len == LEN_MASK {
                if inp > lim {
                    return false;
                }
                len = input[inp] as u32;
                inp += 1;
                if len == 0xFF {
                    if inp >= lim {
                        return false;
                    }
                    len = get16(inp);
                    inp += 2;
                } else {
                    len += LEN_MASK;
                }
            }
            len += 3;
            let len = len as usize;
            if len > out_lim - dest {
                return false;
            }
            if dist_bits == 0 {
                // d == 1
                if dest == 0 {
                    return false;
                }
                let b = out[dest - 1];
                out[dest..dest + len].fill(b);
                dest += len;
            } else {
                let mut d = value >> (32 - dist_bits);
                bit_pos += dist_bits;
                value <<= dist_bits;
                d += 1 << dist_bits;
                normalize!();
                let d = d as usize;
                if d > dest {
                    return false;
                }
                copy_match(out, dest, d, len);
                dest += len;
            }
        }
    }
}

/// Overlapping LZ copy of `len` bytes from `dest - offset` (offset >= 2).
#[inline(always)]
fn copy_match(out: &mut [u8], dest: usize, offset: usize, len: usize) {
    debug_assert!(offset >= 1 && offset <= dest && dest + len <= out.len());
    if offset >= len {
        out.copy_within(dest - offset..dest - offset + len, dest);
    } else if offset >= 8 {
        let mut d = dest;
        let end = dest + len;
        while d < end {
            let n = (end - d).min(offset);
            out.copy_within(d - offset..d - offset + n, d);
            d += n;
        }
    } else {
        for i in dest..dest + len {
            out[i] = out[i - offset];
        }
    }
}
