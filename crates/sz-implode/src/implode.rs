//! Port of 7z2606-src/CPP/7zip/Compress/ImplodeDecoder.{h,cpp} and ImplodeHuffmanDecoder.{h,cpp}
//! (PKZIP method 6, "Implode").

use std::io::{BufRead, Write};

use sz_core::{CoderProgress, Decoder, Result, SzError};

use crate::bits::BitlDecoder;
use crate::inbuf::InBuffer;
use crate::outwin::OutWindow;

const K_NUM_HUFFMAN_BITS: u32 = 16;
const K_MAX_HUFF_TABLE_SIZE: usize = 1 << 8;

/// Implode Huffman decoder (`NImplode::NDecoder::CHuffmanDecoder`).
struct HuffmanDecoder {
    limits: [u32; K_NUM_HUFFMAN_BITS as usize + 1],
    poses: [u32; K_NUM_HUFFMAN_BITS as usize + 1],
    symbols: [u8; K_MAX_HUFF_TABLE_SIZE],
}

impl HuffmanDecoder {
    fn new() -> Self {
        HuffmanDecoder {
            limits: [0; K_NUM_HUFFMAN_BITS as usize + 1],
            poses: [0; K_NUM_HUFFMAN_BITS as usize + 1],
            symbols: [0; K_MAX_HUFF_TABLE_SIZE],
        }
    }

    fn build(&mut self, lens: &[u8], num_symbols: usize) -> bool {
        let mut counts = [0u32; K_NUM_HUFFMAN_BITS as usize + 1];
        for &l in &lens[..num_symbols] {
            counts[l as usize] += 1;
        }
        let k_max_value: u32 = 1 << K_NUM_HUFFMAN_BITS;
        let mut start_pos = k_max_value;
        let mut sum = 0u32;
        for i in 1..=K_NUM_HUFFMAN_BITS as usize {
            let cnt = counts[i];
            let range = cnt << (K_NUM_HUFFMAN_BITS as usize - i);
            if start_pos < range {
                return false;
            }
            start_pos -= range;
            self.limits[i] = start_pos;
            self.poses[i] = sum;
            sum += cnt;
            counts[i] = sum;
        }
        if start_pos != 0 {
            return false;
        }
        for (i, &l) in lens[..num_symbols].iter().enumerate() {
            let len = l as usize;
            if len != 0 {
                counts[len] -= 1;
                self.symbols[counts[len] as usize] = i as u8;
            }
        }
        true
    }

    #[inline(always)]
    fn decode(&self, bs: &mut BitlDecoder) -> u32 {
        let val = bs.get_value(K_NUM_HUFFMAN_BITS);
        let mut num_bits = 1usize;
        while val < self.limits[num_bits] {
            num_bits += 1;
        }
        let idx = self.poses[num_bits] + ((val - self.limits[num_bits]) >> (K_NUM_HUFFMAN_BITS as usize - num_bits));
        let sym = self.symbols[idx as usize];
        bs.move_pos(num_bits as u32);
        sym as u32
    }
}

const K_NUM_LEN_DIRECT_BITS: u32 = 8;
const K_NUM_DIST_DIRECT_BITS_SMALL: u32 = 6;
const K_NUM_DIST_DIRECT_BITS_BIG: u32 = 7;
const K_LIT_TABLE_SIZE: usize = 1 << 8;
const K_DIST_TABLE_SIZE: usize = 64;
const K_LEN_TABLE_SIZE: usize = 64;
const K_HISTORY_SIZE: usize = (1 << K_NUM_DIST_DIRECT_BITS_BIG) * K_DIST_TABLE_SIZE; // 8 KB

/// Implode decoder (`NCompress::NImplode::NDecoder::CCoder`).
///
/// Needs the zip general purpose flags: bit 1 = 8 KiB dictionary, bit 2 = 3 Shannon-Fano trees
/// (literal tree present). Set them with [`ImplodeDecoder::set_flags`] or
/// `set_decoder_props(&[flags as u8])` exactly as ZipHandler.cpp does (`(Byte)item.Flags`).
/// `decode` requires `out_size`. Input may be read ahead of the stream end (bounded by caller).
pub struct ImplodeDecoder {
    flags: u8,
    full_stream_mode: bool,
    in_processed: u64,
    lit_decoder: HuffmanDecoder,
    len_decoder: HuffmanDecoder,
    dist_decoder: HuffmanDecoder,
}

impl Default for ImplodeDecoder {
    fn default() -> Self {
        Self::new()
    }
}

fn build_huff(bs: &mut BitlDecoder, decoder: &mut HuffmanDecoder, num_symbols: usize) -> bool {
    let mut levels = [0u8; K_MAX_HUFF_TABLE_SIZE];
    let mut num_records = bs.read_aligned_byte() as u32 + 1;
    let mut index = 0usize;
    loop {
        let b = bs.read_aligned_byte() as usize;
        let level = (b & 0xF) + 1;
        let rep = (b >> 4) + 1;
        if index + rep > num_symbols {
            return false;
        }
        for _ in 0..rep {
            levels[index] = level as u8;
            index += 1;
        }
        num_records -= 1;
        if num_records == 0 {
            break;
        }
    }
    if index != num_symbols {
        return false;
    }
    decoder.build(&levels, num_symbols)
}

impl ImplodeDecoder {
    pub fn new() -> Self {
        ImplodeDecoder {
            flags: 0,
            full_stream_mode: false,
            in_processed: 0,
            lit_decoder: HuffmanDecoder::new(),
            len_decoder: HuffmanDecoder::new(),
            dist_decoder: HuffmanDecoder::new(),
        }
    }

    /// Sets the zip general-purpose bit flags (only the low byte is used).
    pub fn set_flags(&mut self, flags: u16) {
        self.flags = flags as u8;
    }

    fn code_real(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        let Some(un_pack_size) = out_size else {
            return Err(SzError::InvalidArg("Implode decoder requires the unpacked size".into()));
        };
        self.in_processed = 0;
        let mut win = OutWindow::new(K_HISTORY_SIZE << 1, output); // 16 KB
        let mut bs = BitlDecoder::new(InBuffer::new(input, 1 << 18));

        let num_dist_direct_bits =
            if self.flags & 2 != 0 { K_NUM_DIST_DIRECT_BITS_BIG } else { K_NUM_DIST_DIRECT_BITS_SMALL };
        let literals_on = self.flags & 4 != 0;
        let min_match_len: u32 = if literals_on { 3 } else { 2 };

        if literals_on && !build_huff(&mut bs, &mut self.lit_decoder, K_LIT_TABLE_SIZE) {
            self.in_processed = bs.processed_size();
            return Err(SzError::Data(String::new()));
        }
        if !build_huff(&mut bs, &mut self.len_decoder, K_LEN_TABLE_SIZE)
            || !build_huff(&mut bs, &mut self.dist_decoder, K_DIST_TABLE_SIZE)
        {
            self.in_processed = bs.processed_size();
            return Err(SzError::Data(String::new()));
        }

        let mut prev_progress: u64 = 0;
        let mut more_out = false;
        let mut pos: u64 = 0;

        while pos < un_pack_size {
            if pos - prev_progress >= (1 << 18) {
                if let Some(p) = progress {
                    prev_progress = pos;
                    p.progress(bs.processed_size(), pos)?;
                }
            }
            if bs.read_bits(1) != 0 {
                let b = if literals_on {
                    self.lit_decoder.decode(&mut bs) as u8
                } else {
                    bs.read_bits(8) as u8
                };
                win.put_byte(b)?;
                pos += 1;
            } else {
                let low_dist_bits = bs.read_bits(num_dist_direct_bits);
                let mut dist = self.dist_decoder.decode(&mut bs);
                dist = (dist << num_dist_direct_bits) + low_dist_bits;
                let mut len = self.len_decoder.decode(&mut bs);
                if len == K_LEN_TABLE_SIZE as u32 - 1 {
                    len += bs.read_bits(K_NUM_LEN_DIRECT_BITS);
                }
                len += min_match_len;
                {
                    let limit = un_pack_size - pos;
                    if len as u64 > limit {
                        more_out = true;
                        len = limit as u32;
                    }
                }
                loop {
                    if (dist as u64) < pos {
                        win.copy_block(dist, len)?;
                        pos += len as u64;
                        break;
                    }
                    win.put_byte(0)?;
                    pos += 1;
                    len -= 1;
                    if len == 0 {
                        break;
                    }
                }
            }
        }

        win.flush()?;
        self.in_processed = bs.processed_size();
        if let Some(e) = bs.stream.take_err() {
            return Err(e.into());
        }
        let mut ok = true;
        if self.full_stream_mode && more_out {
            ok = false;
        }
        if pos != un_pack_size {
            ok = false;
        }
        if ok { Ok(()) } else { Err(SzError::Data(String::new())) }
    }
}

impl Decoder for ImplodeDecoder {
    /// `props[0]` = low byte of the zip item's general purpose flags. Empty props are rejected
    /// (E_NOTIMPL in 7-Zip).
    fn set_decoder_props(&mut self, props: &[u8]) -> Result<()> {
        if props.is_empty() {
            return Err(SzError::Unsupported(String::new()));
        }
        self.flags = props[0];
        Ok(())
    }

    fn set_finish_mode(&mut self, finish: bool) {
        self.full_stream_mode = finish;
    }

    fn decode(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        self.code_real(input, output, out_size, progress)
    }

    fn in_processed(&self) -> Option<u64> {
        Some(self.in_processed)
    }
}
