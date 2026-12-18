//! Port of 7z2606-src/CPP/7zip/Compress/ShrinkDecoder.{h,cpp} (PKZIP method 1, "Shrink":
//! dynamic LZW with partial clearing).

use std::io::{BufRead, Write};

use sz_core::{CoderProgress, Decoder, Result, SzError};

use crate::inbuf::read_full;

const NUM_MAX_BITS: u32 = 13;
const NUM_ITEMS: usize = 1 << NUM_MAX_BITS;
const OUT_BUF_SIZE: usize = 1 << 16;
const IN_BUF_SIZE: usize = 1 << 15; // >= 8
const EMPTY: u16 = 256; // don't change it

/// Shrink decoder (`NCompress::NShrink::CDecoder`).
///
/// Shrink streams have no end marker: decoding stops when `out_size` bytes were produced or
/// the input ends, so the caller must bound the input (zip pack size). The decoder reads its
/// input in 32 KiB chunks and may consume input beyond the stream end; `in_processed()`
/// reports the logical size.
pub struct ShrinkDecoder {
    full_stream_mode: bool,
    in_processed: u64,
    parents: Box<[u16; NUM_ITEMS]>,
    suffixes: Box<[u8; NUM_ITEMS]>,
    stack: Box<[u8; NUM_ITEMS]>,
}

impl Default for ShrinkDecoder {
    fn default() -> Self {
        Self::new()
    }
}

#[inline(always)]
fn get_ui24or32(buf: &[u8], p: usize) -> u32 {
    u32::from_le_bytes([buf[p], buf[p + 1], buf[p + 2], buf[p + 3]])
}

impl ShrinkDecoder {
    pub fn new() -> Self {
        ShrinkDecoder {
            full_stream_mode: false,
            in_processed: 0,
            parents: Box::new([0; NUM_ITEMS]),
            suffixes: Box::new([0; NUM_ITEMS]),
            stack: Box::new([0; NUM_ITEMS]),
        }
    }

    fn code_real(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        const OUT_TOTAL_SIZE: usize = OUT_BUF_SIZE + NUM_ITEMS;
        let mut out_buf = vec![0u8; OUT_TOTAL_SIZE];
        let mut in_buf = vec![0u8; IN_BUF_SIZE + 16]; // + 16 for overread
        self.parents.fill(EMPTY);
        self.suffixes.fill(0);
        self.in_processed = 0;
        let parents = &mut *self.parents;
        let suffixes = &mut *self.suffixes;
        let stack = &mut *self.stack;

        // Ok(true) = S_OK, Ok(false) = S_FALSE (default code for ERROR)
        let mut res: Result<bool> = Ok(false);
        let mut src: usize = 0;
        let mut src_end: usize = 0;
        let mut bit_pos: u32 = 0;
        let mut progress_counter: u32 = 0;
        let mut out_processed: u64 = 0;
        let mut out_pos: usize = 0;
        let mut num_bits: u32 = 9;
        let mut head: usize = 256;
        let mut last_sym: usize = 256;
        let mut last_char: u8 = 0;
        let mut more_out = false;

        'outer: loop {
            let mut eof_check = false;
            if let Some(os) = out_size {
                if out_processed >= os {
                    if !self.full_stream_mode || more_out {
                        res = Ok(true);
                        break;
                    }
                    eof_check = true;
                }
            }
            if let Some(p) = progress {
                if progress_counter >= (1 << 12) {
                    progress_counter = 0;
                    p.progress(self.in_processed, out_processed)?;
                }
            }
            {
                let rem = src_end - src;
                if rem < 4 + 2 && (src_end == 0 || src_end == IN_BUF_SIZE) {
                    self.in_processed += src as u64;
                    in_buf.copy_within(src..src_end, 0);
                    progress_counter += 16;
                    let r = read_full(input, &mut in_buf[rem..IN_BUF_SIZE]);
                    let num = match r {
                        Ok(n) => n,
                        Err(e) => {
                            src = 0;
                            res = Err(e.into());
                            break;
                        }
                    };
                    src = 0;
                    src_end = rem + num;
                    in_buf[src_end..src_end + 4].fill(0);
                }
            }

            let mut sym: usize;
            {
                if src + ((bit_pos + num_bits + 7) >> 3) as usize > src_end {
                    res = Ok(true); // OK: end of stream : (num_avail_bits < numBits)
                    break;
                }
                sym = ((get_ui24or32(&in_buf, src) >> bit_pos) & ((1u32 << num_bits) - 1)) as usize;
                bit_pos += num_bits;
                src += (bit_pos >> 3) as usize;
                bit_pos &= 7;
            }

            if sym == 256 {
                // ESCAPE_SYMBOL
                if head == 256 {
                    break; // ERROR: we expect that first Symbol is not ESCAPE_SYMBOL
                }
                if src + ((bit_pos + num_bits + 7) >> 3) as usize > src_end {
                    break; // ERROR: end of stream
                }
                sym = ((get_ui24or32(&in_buf, src) >> bit_pos) & ((1u32 << num_bits) - 1)) as usize;
                bit_pos += num_bits;
                src += (bit_pos >> 3) as usize;
                bit_pos &= 7;

                if sym == 1 {
                    if num_bits >= NUM_MAX_BITS {
                        break;
                    }
                    num_bits += 1;
                    continue;
                }
                if sym != 2 {
                    break; // ERROR: unsupported control code
                }
                // ---------- Free leaf nodes ----------
                for i in 256..NUM_ITEMS {
                    stack[i] = 0;
                }
                for i in 257..NUM_ITEMS {
                    stack[parents[i] as usize] = 1;
                }
                for i in 257..NUM_ITEMS {
                    if stack[i] == 0 {
                        parents[i] = EMPTY;
                    }
                }
                progress_counter += 1;
                head = 257;
                continue;
            }

            if eof_check {
                res = Ok(true);
                break;
            }

            loop {
                if head >= NUM_ITEMS {
                    break 'outer; // v26.05: we require creation of new NODE.
                }
                head += 1;
                if parents[head - 1] == EMPTY {
                    break;
                }
            }
            parents[head - 1] = last_sym as u16;
            suffixes[head - 1] = last_char; // temporary suffix for "KwKwK" case processing.

            last_sym = sym;
            let mut cur = sym;
            let mut i = 0usize;
            if cur >= 256 {
                loop {
                    stack[i] = suffixes[cur];
                    i += 1;
                    cur = parents[cur] as usize;
                    // check for cyclic links and Orphan
                    if i >= NUM_ITEMS || cur == EMPTY as usize {
                        break 'outer;
                    }
                    if cur <= 256 {
                        break;
                    }
                }
            }
            stack[i] = cur as u8;
            i += 1;
            last_char = cur as u8;
            suffixes[head - 1] = cur as u8; // replace the temporary suffix with the actual one.

            let mut num = i;
            if let Some(os) = out_size {
                let limit = os - out_processed;
                if i as u64 > limit {
                    more_out = true;
                    num = limit as usize;
                    if num == 0 {
                        break;
                    }
                }
            }
            out_processed += num as u64;
            for k in 0..num {
                out_buf[out_pos + k] = stack[i - 1 - k];
            }
            out_pos += num;

            if out_pos >= OUT_BUF_SIZE {
                let write = OUT_BUF_SIZE;
                progress_counter += 16;
                output.write_all(&out_buf[..write])?;
                out_pos -= write;
                out_buf.copy_within(write..write + out_pos, 0);
            }
        }

        // loop_exit:
        {
            let res2 = output.write_all(&out_buf[..out_pos]);
            if matches!(res, Ok(true)) {
                if let Err(e) = res2 {
                    res = Err(e.into());
                }
            }
        }
        src += ((bit_pos + 7) >> 3) as usize;
        self.in_processed += src as u64;
        if matches!(res, Ok(true)) && self.full_stream_mode {
            if bit_pos != 0 && (in_buf[src - 1] >> bit_pos) != 0 {
                res = Ok(false);
            }
            if more_out {
                res = Ok(false);
            }
            if let Some(os) = out_size {
                if os != out_processed {
                    res = Ok(false);
                }
            }
        }
        match res {
            Ok(true) => Ok(()),
            Ok(false) => Err(SzError::Data(String::new())),
            Err(e) => Err(e),
        }
    }
}

impl Decoder for ShrinkDecoder {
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
