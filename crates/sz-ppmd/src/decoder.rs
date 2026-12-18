//! Port of 7z2606-src/CPP/7zip/Compress/PpmdDecoder.cpp -- 7z PPMd (Ppmd7z) decoder.

use std::io::{BufRead, Write};

use sz_core::{CoderProgress, Decoder, Result, SzError};

use crate::common::*;
use crate::ppmd7::*;
use crate::ppmd7dec::RangeDec7;

const K_BUF_SIZE: usize = 1 << 16;

/// Converts the "input ended / failed" state of a [`BufReadIn`] into an error
/// (CHECK_EXTRA_ERROR: the stream's error if there was one, else a data error).
pub(crate) fn extra_error(inp: &mut BufReadIn<'_>) -> SzError {
    match inp.err.take() {
        Some(e) => io_err(e),
        None => SzError::UnexpectedEnd,
    }
}

/// 7z method 0x030401 decoder (NCompress::NPpmd::CDecoder).
pub struct Ppmd7Decoder {
    ppmd: Ppmd7,
    rc: RangeDec7,
    order: u32,
    props_set: bool,
    finish_stream: bool,
    out_buf: Vec<u8>,
    in_processed: u64,
}

impl Default for Ppmd7Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Ppmd7Decoder {
    pub fn new() -> Self {
        Ppmd7Decoder {
            ppmd: Ppmd7::new(),
            rc: RangeDec7::new(),
            order: 0,
            props_set: false,
            finish_stream: false,
            out_buf: Vec::new(),
            in_processed: 0,
        }
    }
}

impl Decoder for Ppmd7Decoder {
    /// SetDecoderProperties2: 5 bytes = order (u8) + memory size (u32 LE).
    fn set_decoder_props(&mut self, props: &[u8]) -> Result<()> {
        if props.len() < 5 {
            return Err(SzError::InvalidArg("PPMd: properties must be 5 bytes".into()));
        }
        let order = props[0] as u32;
        let mem_size = u32::from_le_bytes([props[1], props[2], props[3], props[4]]);
        if !(PPMD7_MIN_ORDER..=PPMD7_MAX_ORDER).contains(&order)
            || !(PPMD7_MIN_MEM_SIZE..=PPMD7_MAX_MEM_SIZE).contains(&mem_size)
        {
            return Err(SzError::Unsupported(format!("PPMd: order {order}, memory {mem_size}")));
        }
        self.order = order;
        if !self.ppmd.alloc(mem_size) {
            self.props_set = false;
            return Err(SzError::OutOfMemory);
        }
        self.props_set = true;
        Ok(())
    }

    fn set_finish_mode(&mut self, finish: bool) {
        self.finish_stream = finish;
    }

    fn decode(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        self.in_processed = 0;
        if !self.props_set {
            return Err(SzError::InvalidArg("PPMd: decoder properties were not set".into()));
        }
        if self.out_buf.len() != K_BUF_SIZE {
            self.out_buf = vec![0u8; K_BUF_SIZE];
        }
        let mut inp = BufReadIn::new(input);
        let res = self.decode_inner(&mut inp, output, out_size, progress);
        self.in_processed = inp.processed();
        res
    }

    fn in_processed(&self) -> Option<u64> {
        Some(self.in_processed)
    }
}

impl Ppmd7Decoder {
    fn decode_inner(
        &mut self,
        inp: &mut BufReadIn<'_>,
        output: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        // kStatus_NeedInit
        if !self.rc.init_7z(inp) {
            if inp.extra {
                return Err(extra_error(inp));
            }
            return Err(SzError::Data("PPMd: bad range coder start".into()));
        }
        if inp.extra {
            return Err(extra_error(inp));
        }
        self.ppmd.init(self.order);

        let mut processed: u64 = 0;
        loop {
            // CodeSpec
            let mut size = K_BUF_SIZE;
            if let Some(os) = out_size {
                let rem = os - processed;
                if (size as u64) > rem {
                    size = rem as usize;
                }
            }

            let mut sym = 0i32;
            let mut n = 0usize;
            {
                let buf = &mut self.out_buf[..size];
                let ppmd = &mut self.ppmd;
                let rc = &mut self.rc;
                while n < buf.len() {
                    sym = ppmd.decode_symbol_7z(rc, inp);
                    if inp.extra || sym < 0 {
                        break;
                    }
                    buf[n] = sym as u8;
                    n += 1;
                }
            }
            processed += n as u64;

            output.write_all(&self.out_buf[..n])?;

            if inp.extra {
                return Err(extra_error(inp));
            }

            let mut finished = false;
            if sym >= 0 {
                if !self.finish_stream || out_size != Some(processed) || self.rc.code == 0 {
                    // S_OK: continue
                } else {
                    return Err(SzError::Data("PPMd: stream does not end at the expected size".into()));
                }
            } else {
                if sym != PPMD7_SYM_END || self.rc.code != 0 {
                    return Err(SzError::Data(String::new()));
                }
                finished = true;
            }

            if finished {
                break;
            }
            if let Some(p) = progress {
                p.progress(inp.processed(), processed)?;
            }
            if let Some(os) = out_size {
                if processed >= os {
                    break;
                }
            }
        }
        Ok(())
    }
}
