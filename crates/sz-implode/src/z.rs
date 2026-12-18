//! Port of 7z2606-src/CPP/7zip/Compress/ZDecoder.{h,cpp}: Unix `compress` (.Z, LZW) decoder.
//!
//! There is no end-of-payload marker in a Z stream: the decoder stops at the end of the input
//! or on an error. Built with `Z7_ZDECODER_BIT9_COMPAT` (kNumMinBits = 9) as 7-Zip 26.06.

use std::io::{BufRead, Write};

use sz_core::{CoderProgress, Decoder, Result, SzError};

use crate::inbuf::read_full;

const PROGRESS_COUNTER_MAX: u32 = 64;
const K_NUM_MAX_BITS: u32 = 16;
const K_OUT_BUF_SIZE: usize = 1 << 16;
const K_IN_BUF_SIZE: usize = 1 << 16;
const K_NUM_BITS_MASK: u32 = 0x7f;
const K_NUM_BITS_START: u32 = 9;
const K_NUM_MIN_BITS: u32 = 9;
const SPEC_NUM_ITEMS_513: usize = (1 << 9) + 1;
const NUM_ITEMS_ALLOC: usize = 1 << K_NUM_MAX_BITS;

/// `kRecommendedCheckSize`: `check_stream` on >= 64 bytes gives a low false-detection rate.
pub const RECOMMENDED_CHECK_SIZE: usize = 64;

#[inline(always)]
fn get_ui24or32(buf: &[u8], p: usize) -> u32 {
    u32::from_le_bytes([buf[p], buf[p + 1], buf[p + 2], buf[p + 3]])
}

/// Decodes a whole `.Z` stream (header included) from `input`.
///
/// `output == None` only parses the stream (used by the handler's open-time full check).
/// Returns `Err(SzError::Data)` for bad signature / properties / corrupt data (S_FALSE).
pub fn decode(
    input: &mut dyn BufRead,
    mut output: Option<&mut dyn Write>,
    progress: Option<&dyn CoderProgress>,
) -> Result<()> {
    let data_err = || SzError::Data(String::new());
    let mut in_buf = vec![0u8; K_IN_BUF_SIZE + 16]; // + 16 for overread
    let mut src_end: usize;
    {
        let size = read_full(input, &mut in_buf[..K_IN_BUF_SIZE])?;
        if size < 3 || in_buf[0] != 0x1f || in_buf[1] != 0x9d {
            return Err(data_err());
        }
        src_end = size;
        in_buf[src_end..src_end + 4].fill(0);
    }

    let mut prop = in_buf[2] as u32;
    let max_bits = prop & K_NUM_BITS_MASK;
    if !(K_NUM_MIN_BITS..=K_NUM_MAX_BITS).contains(&max_bits) {
        return Err(data_err());
    }
    let mut num_items: usize = 1 << max_bits;

    let decode_output = output.is_some();
    // parents[], LENS[], SUFFIXES[] with the same extra slack as the C code.
    let mut out_buf: Vec<u8> = Vec::new();
    let mut parents: Vec<u16> = Vec::new();
    let mut lens: Vec<u16> = Vec::new();
    let mut suffixes: Vec<u8> = Vec::new();
    if decode_output {
        out_buf = vec![0u8; K_OUT_BUF_SIZE + NUM_ITEMS_ALLOC];
        parents = vec![0u16; NUM_ITEMS_ALLOC + 64];
        lens = vec![0u16; NUM_ITEMS_ALLOC + 64];
        suffixes = vec![0u8; NUM_ITEMS_ALLOC + 64];
    }

    if num_items < SPEC_NUM_ITEMS_513 {
        num_items = SPEC_NUM_ITEMS_513;
    }

    let mut in_processed: u64 = 0;
    let mut out_processed: u64 = 0;
    let mut progress_counter: u32 = 0;
    let mut res: Result<()> = Ok(());
    prop >>= 7;
    let block_sym: usize = ((prop.wrapping_sub(1)) ^ 256) as usize;
    let mut head: usize = prop as usize + 256;
    let mut prev: usize = head;
    let mut out_pos: usize = 0;
    let mut num_bits: u32 = K_NUM_BITS_START;
    let mut src: usize = 3;
    let mut rem_bits: u32 = 0;
    let mut mask: usize = 0;

    loop {
        if rem_bits >= num_bits {
            let bit_pos = (0u32.wrapping_sub(rem_bits)) & 7;
            let mut sym = ((get_ui24or32(&in_buf, src) >> bit_pos) as usize) & mask;
            rem_bits -= num_bits;
            src += ((bit_pos + num_bits) >> 3) as usize;
            if sym >= head {
                res = Err(data_err());
                break;
            }
            if sym != block_sym {
                if decode_output {
                    parents[head] = sym as u16;
                    if sym < 256 {
                        lens[head] = 0;
                        suffixes[prev] = sym as u8;
                    } else {
                        let mut len = lens[sym] as usize;
                        lens[head] = (len + 1) as u16;
                        let mut cur = parents[sym] as usize;
                        out_pos += len;
                        let mut s = out_pos;
                        out_pos += 1;
                        while len != 0 {
                            out_buf[s] = suffixes[cur];
                            s -= 1;
                            cur = parents[cur] as usize;
                            len -= 1;
                        }
                        suffixes[prev] = cur as u8;
                        out_buf[s] = cur as u8;
                        sym = suffixes[sym] as usize;
                    }
                    out_buf[out_pos] = sym as u8;
                    out_pos += 1;
                    if out_pos >= K_OUT_BUF_SIZE {
                        let write = K_OUT_BUF_SIZE;
                        out_processed += write as u64;
                        progress_counter += 1;
                        if progress_counter >= PROGRESS_COUNTER_MAX {
                            if let Some(p) = progress {
                                progress_counter = 0;
                                p.progress(in_processed + src as u64, out_processed)?;
                            }
                        }
                        if let Some(o) = output.as_mut() {
                            o.write_all(&out_buf[..write])?;
                        }
                        out_pos -= write;
                        out_buf.copy_within(write..write + out_pos, 0);
                    }
                }

                prev = head;
                if head >= num_items {
                    continue;
                }
                let h = head;
                head += 1;
                if h <= mask {
                    continue;
                }
                if num_items == SPEC_NUM_ITEMS_513 {
                    num_items = 1 << 9;
                    head = num_items;
                }
                src += (((rem_bits + 7) >> 3) % num_bits) as usize;
                num_bits += 1;
            } else {
                // NEW BLOCK
                if num_items < SPEC_NUM_ITEMS_513 {
                    num_items = SPEC_NUM_ITEMS_513;
                }
                head = 257;
                src += (((rem_bits + 7) >> 3) % num_bits) as usize;
                num_bits = K_NUM_BITS_START;
            }
            rem_bits = 0;
        }

        {
            // ---------- PROVIDE INPUT DATA ----------
            if rem_bits == 0 {
                let mut rem = src_end - src;
                if rem < num_bits as usize && src_end == K_IN_BUF_SIZE {
                    in_processed += src as u64;
                    progress_counter += 1;
                    in_buf.copy_within(src..src_end, 0);
                    let num = match read_full(input, &mut in_buf[rem..K_IN_BUF_SIZE]) {
                        Ok(n) => n,
                        Err(e) => {
                            res = Err(e.into());
                            break;
                        }
                    };
                    if progress_counter >= PROGRESS_COUNTER_MAX {
                        if let Some(p) = progress {
                            progress_counter = 0;
                            p.progress(in_processed, out_processed + out_pos as u64)?;
                        }
                    }
                    rem += num;
                    src = 0;
                    src_end = rem;
                }
                if rem >= num_bits as usize {
                    rem -= rem % num_bits as usize;
                }
                rem_bits = (rem * 8) as u32;
            }

            mask = (1usize << num_bits) - 1;

            if rem_bits < num_bits {
                if rem_bits >= 8 || ((in_buf[src] as u32) << rem_bits) >= (1 << 8) {
                    res = Err(data_err());
                }
                break;
            }
        }
    }

    if let Some(o) = output.as_mut() {
        let res2 = o.write_all(&out_buf[..out_pos]);
        if res.is_ok() {
            res2?;
        }
    }
    res
}

/// Quick validity check of the start of a Z stream (`NCompress::NZ::CheckStream`).
///
/// Returns `false` if `data.len() < 3`, the signature / properties are wrong or a decoding
/// error was found; `true` if `data` is a plausible prefix of a Z stream.
pub fn check_stream(data: &[u8]) -> bool {
    let size = data.len();
    if size < 3 || data[0] != 0x1f || data[1] != 0x9d {
        return false;
    }
    let mut prop = data[2] as u32;
    let max_bits = prop & K_NUM_BITS_MASK;
    if !(K_NUM_MIN_BITS..=K_NUM_MAX_BITS).contains(&max_bits) {
        return false;
    }
    let mut num_items: u32 = 1 << max_bits;
    prop >>= 7;
    let block_sym: u32 = prop.wrapping_sub(1) ^ 256;
    let mut head: u32 = prop + 256;
    // `src` indexes `data` shifted by 3: data byte index = src + 3 - ... (see C code);
    // we keep the C pointer arithmetic with an offset of 3 so that GetUi24or32_TOP(src - 1)
    // reads data[src + 3 - 3 .. src + 3 - 1] relative to the payload start.
    let get_top = |p: usize| -> u32 {
        // GetUi24or32_TOP(p) with p = src - 1: bytes p[1], p[2], p[3]
        ((data[p + 1] as u32) << 8) | ((data[p + 2] as u32) << 16) | ((data[p + 3] as u32) << 24)
    };
    let mut src: usize = 0; // C: src (points to data start), src_end = src + size - 3
    let src_end: usize = size - 3;
    'new_block: loop {
        if num_items < SPEC_NUM_ITEMS_513 as u32 {
            num_items = SPEC_NUM_ITEMS_513 as u32;
        }
        let mut num_bits: u32 = K_NUM_BITS_START;
        loop {
            let mut rem_bits: i32;
            {
                let mut rem = src_end - src;
                if rem >= num_bits as usize {
                    rem = num_bits as usize;
                }
                rem_bits = (rem * 8) as i32;
            }
            loop {
                rem_bits -= num_bits as i32;
                if rem_bits < 0 {
                    return true; // we don't check the tail because stream is not full
                }
                let bit_pos = (rem_bits & 7) as u32;
                src += ((bit_pos + num_bits) >> 3) as usize;
                // C: GetUi24or32_TOP(src - (4 - 3)) with src pointing to data[0] (header start)
                let sym = (get_top(src - 1) << bit_pos) >> (32 - num_bits);
                if sym >= head {
                    return false;
                }
                if sym != block_sym {
                    let h = head;
                    if head >= num_items || {
                        head += 1;
                        (h >> num_bits) == 0
                    } {
                        if rem_bits == 0 {
                            break;
                        }
                        continue;
                    }
                    src += (rem_bits as u32 >> 3) as usize;
                    if num_items == SPEC_NUM_ITEMS_513 as u32 {
                        num_items = 1 << 9;
                        head = num_items;
                    }
                    num_bits += 1;
                    break;
                }
                // NEW BLOCK
                src += (rem_bits as u32 >> 3) as usize;
                head = 257;
                continue 'new_block;
            }
        }
    }
}

/// `.Z` decoder as a [`Decoder`]: decodes the complete Z stream (with its 3-byte header).
/// `out_size` is ignored (the stream has no size field and no end marker).
#[derive(Default)]
pub struct ZDecoder;

impl ZDecoder {
    pub fn new() -> Self {
        ZDecoder
    }
}

impl Decoder for ZDecoder {
    fn decode(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        _out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        decode(input, Some(output), progress)
    }
}
