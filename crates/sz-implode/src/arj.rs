//! Port of the ARJ method 4 decoder embedded in 7z2606-src/CPP/7zip/Archive/ArjHandler.cpp
//! (`NCompress::NArj::NDecoder::CCoder`). ARJ methods 1..3 use [`crate::LzhDecoder`] with
//! [`ARJ_LZH_DICT_SIZE`].

use std::io::{BufRead, Write};

use sz_core::{CoderProgress, Decoder, Result, SzError};

use crate::bits::BitmDecoder;
use crate::inbuf::InBuffer;
use crate::outwin::OutWindow;

const K_MATCH_MIN_LEN: u32 = 3;
const K_WINDOW_SIZE: usize = 1 << 15; // must be >= (1 << 14)

/// Dictionary size ArjHandler.cpp passes to the LZH decoder for methods 1..3 (`kHistorySize`).
pub const ARJ_LZH_DICT_SIZE: u32 = 26624;

/// ARJ method 4 ("fastest") decoder.
#[derive(Default)]
pub struct ArjDecoder {
    in_processed: u64,
}

impl ArjDecoder {
    pub fn new() -> Self {
        ArjDecoder { in_processed: 0 }
    }

    /// Input bytes used by the last decode (GetInputProcessedSize).
    pub fn input_processed_size(&self) -> u64 {
        self.in_processed
    }

    fn code_real(
        bs: &mut BitmDecoder,
        win: &mut OutWindow,
        mut rem: u32,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<bool> {
        const K_STEP: u32 = 1 << 20;
        let mut next: u32 = 0;
        if rem > K_STEP && progress.is_some() {
            next = rem - K_STEP;
        }
        while rem != 0 {
            if rem <= next {
                if bs.extra_bits_were_read() {
                    return Ok(false);
                }
                if let Some(p) = progress {
                    p.progress(bs.processed_size(), win.processed_size())?;
                }
                next = 0;
                if rem > K_STEP {
                    next = rem - K_STEP;
                }
            }
            let len: u32;
            {
                const K_NUM_BITS: u32 = 7 + 7;
                let val = bs.get_value(K_NUM_BITS);
                if val & (1u32 << (K_NUM_BITS - 1)) == 0 {
                    win.put_byte((val >> 5) as u8)?;
                    bs.move_pos(1 + 8);
                    rem -= 1;
                    continue;
                }
                let mut w: u32 = 1;
                let mut flag: u32 = 1 << (K_NUM_BITS - 2);
                while w < 7 {
                    if val & flag == 0 {
                        break;
                    }
                    w += 1;
                    flag >>= 1;
                }
                let read_bits = (if w != 7 { 1 } else { 0 }) + w * 2;
                let mask = (1u32 << w) - 1;
                len = mask + K_MATCH_MIN_LEN - 1 + ((val >> (K_NUM_BITS - read_bits)) & mask);
                bs.move_pos(read_bits);
            }
            {
                const K_NUM_BITS: u32 = 4 + 13;
                let val = bs.get_value(K_NUM_BITS);
                let mut read_bits: u32 = 1;
                let w: u32 = if val & (1u32 << 16) == 0 {
                    9
                } else if val & (1u32 << 15) == 0 {
                    10
                } else if val & (1u32 << 14) == 0 {
                    11
                } else if val & (1u32 << 13) == 0 {
                    12
                } else {
                    read_bits = 0;
                    13
                };
                read_bits += w + w - 9;
                let dist = (1u32 << w) - (1 << 9) + ((val >> (K_NUM_BITS - read_bits)) & ((1 << w) - 1));
                bs.move_pos(read_bits);
                if len > rem {
                    return Ok(false);
                }
                if !win.copy_block(dist, len)? {
                    return Ok(false);
                }
                rem -= len;
            }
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
        let mut win = OutWindow::new(K_WINDOW_SIZE, output);
        let mut bs = BitmDecoder::new(InBuffer::new(input, 1 << 17));
        let r = Self::code_real(&mut bs, &mut win, out_size, progress);
        self.in_processed = bs.processed_size();
        let io_err = bs.stream.take_err();
        let fr = win.flush();
        let ok = r?;
        if let Some(e) = io_err {
            return Err(e.into());
        }
        fr?;
        if ok { Ok(()) } else { Err(SzError::Data(String::new())) }
    }
}

impl Decoder for ArjDecoder {
    fn decode(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        let Some(size) = out_size else {
            return Err(SzError::InvalidArg("ARJ decoder requires the unpacked size".into()));
        };
        let size = u32::try_from(size).map_err(|_| SzError::Unsupported("ARJ item > 4 GiB".into()))?;
        self.code(input, output, size, progress)
    }

    fn in_processed(&self) -> Option<u64> {
        Some(self.in_processed)
    }
}
