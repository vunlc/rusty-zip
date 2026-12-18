//! Port of 7z2606-src/CPP/7zip/Compress/LzhDecoder.{h,cpp}: LZH -lh4- .. -lh7- decoder (also used
//! by ARJ methods 1..3 with a 26624-byte dictionary).

use std::io::{BufRead, Write};

use sz_core::{CoderProgress, Decoder, Result, SzError};

use crate::bits::BitmDecoder;
use crate::huffman::{BuildMode, HuffmanDecoder};
use crate::inbuf::InBuffer;
use crate::outwin::OutWindow;

const K_MATCH_MIN_LEN: u32 = 3;
const K_MATCH_MAX_LEN: u32 = 256;
const NC: usize = (256 + K_MATCH_MAX_LEN - K_MATCH_MIN_LEN + 1) as usize;
const NUM_CODE_BITS: u32 = 16;
const NUM_DIC_BITS_MAX: u32 = 25;
const NT: usize = (NUM_CODE_BITS + 3) as usize;
const NP: usize = (NUM_DIC_BITS_MAX + 1) as usize;
const NPT: usize = NP; // Max(NT, NP)
const NUM_C_BITS: u32 = 9;
const K_WINDOW_SIZE_MIN: u32 = 1 << 16;

/// LZH decoder (`NCompress::NLzh::NDecoder::CCoder`).
///
/// Set the dictionary size (`1 << dict_bits` for lh4..lh7, 26624 for ARJ 1..3) with
/// [`LzhDecoder::set_dict_size`]. `decode` needs `out_size`; the input is expected to be bounded
/// by the item's pack size (the decoder may read ahead). Check `in_processed()` against the
/// pack size as LzhHandler.cpp / ArjHandler.cpp do.
pub struct LzhDecoder {
    symbol_t: i32,
    symbol_c: i32,
    dict_size: u32,
    decoder_t: HuffmanDecoder,
    decoder_c: HuffmanDecoder,
    in_processed: u64,
}

impl Default for LzhDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl LzhDecoder {
    pub fn new() -> Self {
        LzhDecoder {
            symbol_t: -1,
            symbol_c: -1,
            dict_size: 1 << 16,
            decoder_t: HuffmanDecoder::new(NUM_CODE_BITS, NPT, 7),
            decoder_c: HuffmanDecoder::new(NUM_CODE_BITS, NC, 10),
            in_processed: 0,
        }
    }

    pub fn set_dict_size(&mut self, dict_size: u32) {
        self.dict_size = dict_size;
    }

    /// Input bytes used by the last decode (GetInputProcessedSize).
    pub fn input_processed_size(&self) -> u64 {
        self.in_processed
    }

    fn read_tp(&mut self, bs: &mut BitmDecoder, num: usize, num_bits: u32, spec: i32) -> bool {
        self.symbol_t = -1;
        let n = bs.read_bits(num_bits) as usize;
        if n == 0 {
            let s = bs.read_bits(num_bits) as usize;
            self.symbol_t = s as i32;
            return s < num;
        }
        if n > num {
            return false;
        }
        let mut lens = [0u8; NPT];
        let mut i = 0usize;
        loop {
            let mut val = bs.get_value(16);
            let mut c = val >> 13;
            let mut mov = 3;
            if c == 7 {
                while val & (1 << 12) != 0 {
                    val += val;
                    c += 1;
                }
                if c > 16 {
                    return false;
                }
                mov = c - 3;
            }
            lens[i] = c as u8;
            i += 1;
            bs.move_pos(mov);
            if i as i32 == spec {
                i += bs.read_bits(2) as usize;
            }
            if i >= n {
                break;
            }
        }
        self.decoder_t.build(&lens, BuildMode::Full)
    }

    fn read_c(&mut self, bs: &mut BitmDecoder) -> bool {
        self.symbol_c = -1;
        let n = bs.read_bits(NUM_C_BITS) as usize;
        if n == 0 {
            let s = bs.read_bits(NUM_C_BITS) as usize;
            self.symbol_c = s as i32;
            return s < NC;
        }
        if n > NC {
            return false;
        }
        let mut lens = [0u8; NC];
        let mut i = 0usize;
        loop {
            let mut c = self.symbol_t as u32;
            if self.symbol_t < 0 {
                c = self.decoder_t.decode_full(bs);
            }
            if c <= 2 {
                if c == 0 {
                    c = 1;
                } else if c == 1 {
                    c = bs.read_bits(4) + 3;
                } else {
                    c = bs.read_bits(NUM_C_BITS) + 20;
                }
                if i + c as usize > n {
                    return false;
                }
                for _ in 0..c {
                    lens[i] = 0;
                    i += 1;
                }
            } else {
                lens[i] = (c - 2) as u8;
                i += 1;
            }
            if i >= n {
                break;
            }
        }
        self.decoder_c.build(&lens, BuildMode::Full)
    }

    fn code_real(
        &mut self,
        bs: &mut BitmDecoder,
        win: &mut OutWindow,
        mut rem: u32,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<bool> {
        let mut block_size: u32 = 0;
        while rem != 0 {
            if block_size == 0 {
                if bs.extra_bits_were_read() {
                    return Ok(false);
                }
                if let Some(p) = progress {
                    p.progress(bs.processed_size(), win.processed_size())?;
                }
                block_size = bs.read_bits(16);
                if block_size == 0 {
                    return Ok(false);
                }
                if !self.read_tp(bs, NT, 5, 3) {
                    return Ok(false);
                }
                if !self.read_c(bs) {
                    return Ok(false);
                }
                let pbit = if self.dict_size <= (1 << 14) { 4 } else { 5 };
                if !self.read_tp(bs, NP, pbit, -1) {
                    return Ok(false);
                }
            }
            block_size -= 1;

            let mut number = self.symbol_c as u32;
            if self.symbol_c < 0 {
                number = self.decoder_c.decode_full(bs);
            }
            if number < 256 {
                win.put_byte(number as u8)?;
                rem -= 1;
            } else {
                let len = number - 256 + K_MATCH_MIN_LEN;
                let mut dist = self.symbol_t as u32;
                if self.symbol_t < 0 {
                    dist = self.decoder_t.decode_full(bs);
                }
                if dist > 1 {
                    dist -= 1;
                    dist = (1u32 << dist) + bs.read_bits(dist);
                }
                if dist >= self.dict_size {
                    return Ok(false);
                }
                if len > rem {
                    return Ok(false);
                }
                if !win.copy_block(dist, len)? {
                    return Ok(false);
                }
                rem -= len;
            }
        }
        if block_size != 0 {
            return Ok(false);
        }
        if bs.read_align_bits() != 0 {
            return Ok(false);
        }
        if bs.extra_bits_were_read() {
            return Ok(false);
        }
        Ok(true)
    }

    /// Port of `CCoder::Code(inStream, outStream, UInt32 outSize, progress)`.
    pub fn code(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        out_size: u32,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        let win_size = self.dict_size.max(K_WINDOW_SIZE_MIN) as usize;
        let mut win = OutWindow::new(win_size, output);
        let mut bs = BitmDecoder::new(InBuffer::new(input, 1 << 17));
        let r = self.code_real(&mut bs, &mut win, out_size, progress);
        self.in_processed = bs.processed_size();
        let io_err = bs.stream.take_err();
        // CCoderReleaser flushes the window even on failure.
        let fr = win.flush();
        let ok = r?;
        if let Some(e) = io_err {
            return Err(e.into());
        }
        fr?;
        if ok { Ok(()) } else { Err(SzError::Data(String::new())) }
    }
}

impl Decoder for LzhDecoder {
    fn decode(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        let Some(size) = out_size else {
            return Err(SzError::InvalidArg("LZH decoder requires the unpacked size".into()));
        };
        let size = u32::try_from(size).map_err(|_| SzError::Unsupported("LZH item > 4 GiB".into()))?;
        self.code(input, output, size, progress)
    }

    fn in_processed(&self) -> Option<u64> {
        Some(self.in_processed)
    }
}
