//! Port of 7z2606-src/CPP/7zip/Compress/PpmdZip.cpp -- zip method 98 (PPMd var.I rev.1, Ppmd8).
//!
//! The stream starts with a 2-byte little-endian header:
//! `(order - 1) | ((memMB - 1) << 4) | (restoreMethod << 12)`, followed by the Ppmd8 range coder
//! data that ends with an end marker.

use std::io::{BufRead, Read, Write};

use sz_core::{CoderProgress, CoderPropId, Decoder, Encoder, PropValue, Result, SzError};

use crate::common::*;
use crate::decoder::extra_error;
use crate::ppmd8::*;
use crate::ppmd8dec::RangeDec8;
use crate::ppmd8enc::RangeEnc8;

const K_BUF_SIZE: usize = 1 << 20;

/// Zip PPMd decoder (NCompress::NPpmdZip::CDecoder).
pub struct PpmdZipDecoder {
    full_file_mode: bool,
    ppmd: Ppmd8,
    rc: RangeDec8,
    out_buf: Vec<u8>,
    in_processed: u64,
}

impl Default for PpmdZipDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl PpmdZipDecoder {
    /// `CDecoder(fullFileMode = true)`.
    pub fn new() -> Self {
        Self::with_full_file_mode(true)
    }

    /// In full-file mode the end marker must follow the data and the range coder must finish
    /// cleanly (same switch as `set_finish_mode`).
    pub fn with_full_file_mode(full_file_mode: bool) -> Self {
        PpmdZipDecoder { full_file_mode, ppmd: Ppmd8::new(), rc: RangeDec8::new(), out_buf: Vec::new(), in_processed: 0 }
    }

    fn decode_inner(
        &mut self,
        inp: &mut BufReadIn<'_>,
        output: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        {
            let b0 = inp.read_byte();
            let b1 = inp.read_byte();
            if inp.extra {
                return Err(extra_error(inp));
            }
            let val = u16::from_le_bytes([b0, b1]) as u32;
            let order = (val & 0xF) + 1;
            let mem = ((val >> 4) & 0xFF) + 1;
            let restor = val >> 12;
            if order < 2 || restor > 2 {
                return Err(SzError::Data("PPMd: bad zip PPMd header".into()));
            }
            // PPMD8_FREEZE_SUPPORT is not defined
            if restor == 2 {
                return Err(SzError::Unsupported("PPMd: FREEZE restore method".into()));
            }
            if !self.ppmd.alloc(mem << 20) {
                return Err(SzError::OutOfMemory);
            }
            if !self.rc.init(inp) {
                return Err(SzError::Data("PPMd: bad range coder start".into()));
            }
            self.ppmd.init(order, restor);
        }

        let mut was_finished = false;
        let mut processed: u64 = 0;

        loop {
            let mut size = K_BUF_SIZE;
            if let Some(os) = out_size {
                let rem = os - processed;
                if (size as u64) > rem {
                    size = rem as usize;
                    if size == 0 {
                        break;
                    }
                }
            }

            let mut sym;
            let mut n = 0usize;
            {
                let buf = &mut self.out_buf[..size];
                let ppmd = &mut self.ppmd;
                let rc = &mut self.rc;
                loop {
                    sym = ppmd.decode_symbol(rc, inp);
                    if inp.extra || sym < 0 {
                        break;
                    }
                    buf[n] = sym as u8;
                    n += 1;
                    if n == buf.len() {
                        break;
                    }
                }
            }
            processed += n as u64;

            output.write_all(&self.out_buf[..n])?;

            if inp.extra {
                return Err(extra_error(inp));
            }

            if sym < 0 {
                if sym != PPMD8_SYM_END {
                    return Err(SzError::Data(String::new()));
                }
                was_finished = true;
                break;
            }

            if let Some(p) = progress {
                p.progress(inp.processed(), processed)?;
            }
        }

        if let Some(e) = inp.err.take() {
            return Err(io_err(e));
        }

        if self.full_file_mode {
            if !was_finished {
                let res = self.ppmd.decode_symbol(&mut self.rc, inp);
                if let Some(e) = inp.err.take() {
                    return Err(io_err(e));
                }
                if inp.extra || res != PPMD8_SYM_END {
                    return Err(SzError::Data("PPMd: no end marker".into()));
                }
            }
            if !self.rc.is_finished_ok() {
                return Err(SzError::Data("PPMd: range decoder did not finish cleanly".into()));
            }
        }
        Ok(())
    }
}

impl Decoder for PpmdZipDecoder {
    fn set_finish_mode(&mut self, finish: bool) {
        self.full_file_mode = finish;
    }

    fn decode(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        self.in_processed = 0;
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

// ---------- Encoder ----------

/// Encoder properties (NCompress::NPpmdZip::CEncProps). `u32::MAX` / `-1` mean "not set".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PpmdZipEncProps {
    pub mem_size_mb: u32,
    pub reduce_size: u32,
    pub order: i32,
    pub restor: i32,
}

impl Default for PpmdZipEncProps {
    fn default() -> Self {
        PpmdZipEncProps { mem_size_mb: u32::MAX, reduce_size: u32::MAX, order: -1, restor: -1 }
    }
}

impl PpmdZipEncProps {
    /// CEncProps::Normalize
    pub fn normalize(&mut self, level: i32) {
        let mut level = level;
        if level < 0 {
            level = 5;
        }
        if level == 0 {
            level = 1;
        }
        if level > 9 {
            level = 9;
        }
        if self.mem_size_mb == u32::MAX {
            self.mem_size_mb = 1 << (level - 1);
        }
        const K_MULT: u32 = 16;
        let mut m = 1u32;
        while m < self.mem_size_mb {
            if self.reduce_size <= (m << 20) / K_MULT {
                self.mem_size_mb = m;
                break;
            }
            m <<= 1;
        }
        if self.order == -1 {
            self.order = 3 + level;
        }
        if self.restor == -1 {
            self.restor = if level < 7 {
                PPMD8_RESTORE_METHOD_RESTART as i32
            } else {
                PPMD8_RESTORE_METHOD_CUT_OFF as i32
            };
        }
    }

    /// Normalized properties for `level`.
    pub fn for_level(level: i32) -> Self {
        let mut p = Self::default();
        p.normalize(level);
        p
    }
}

/// Zip PPMd encoder (NCompress::NPpmdZip::CEncoder).
pub struct PpmdZipEncoder {
    ppmd: Ppmd8,
    props: PpmdZipEncProps,
    in_buf: Vec<u8>,
}

impl Default for PpmdZipEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl PpmdZipEncoder {
    pub fn new() -> Self {
        let mut props = PpmdZipEncProps::default();
        props.normalize(-1);
        PpmdZipEncoder { ppmd: Ppmd8::new(), props, in_buf: Vec::new() }
    }

    /// Current (normalized) properties.
    pub fn enc_props(&self) -> PpmdZipEncProps {
        self.props
    }
}

impl Encoder for PpmdZipEncoder {
    /// SetCoderProperties: UsedMemorySize, Order, Algorithm (restore method), Level, ReduceSize
    /// (NumThreads ignored).
    fn set_props(&mut self, props: &[(CoderPropId, PropValue)]) -> Result<()> {
        let mut level: i32 = -1;
        let mut p = PpmdZipEncProps::default();
        for (id, value) in props {
            let id = *id;
            if id as u32 > CoderPropId::ReduceSize as u32 {
                continue;
            }
            if id == CoderPropId::ReduceSize {
                p.reduce_size = u32::MAX;
                if let Some(v) = value.as_u64() {
                    if v < u32::MAX as u64 {
                        p.reduce_size = v as u32;
                    }
                }
                continue;
            }
            let v = match *value {
                PropValue::U32(v) => v,
                _ => return Err(SzError::InvalidArg(format!("PPMd: property {id:?}"))),
            };
            match id {
                CoderPropId::UsedMemorySize => {
                    if !((1 << 20)..=(1 << 28)).contains(&v) {
                        return Err(SzError::InvalidArg("PPMd: memory size".into()));
                    }
                    p.mem_size_mb = v >> 20;
                }
                CoderPropId::Order => {
                    if !(PPMD8_MIN_ORDER..=PPMD8_MAX_ORDER).contains(&v) {
                        return Err(SzError::InvalidArg("PPMd: order".into()));
                    }
                    p.order = v as i32;
                }
                CoderPropId::NumThreads => {}
                CoderPropId::Level => level = v as i32,
                CoderPropId::Algorithm => {
                    if v >= PPMD8_RESTORE_METHOD_UNSUPPPORTED {
                        return Err(SzError::InvalidArg("PPMd: restore method".into()));
                    }
                    p.restor = v as i32;
                }
                _ => return Err(SzError::InvalidArg(format!("PPMd: property {id:?}"))),
            }
        }
        p.normalize(level);
        self.props = p;
        Ok(())
    }

    fn encode(
        &mut self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        _in_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        if self.in_buf.len() != K_BUF_SIZE {
            self.in_buf = vec![0u8; K_BUF_SIZE];
        }
        if !self.ppmd.alloc(self.props.mem_size_mb << 20) {
            return Err(SzError::OutOfMemory);
        }
        let mut out: Vec<u8> = Vec::with_capacity(K_BUF_SIZE + (K_BUF_SIZE >> 4));
        let mut rc = RangeEnc8::new();
        self.ppmd.init(self.props.order as u32, self.props.restor as u32);

        {
            let val = (self.props.order as u32 - 1)
                + ((self.props.mem_size_mb - 1) << 4)
                + ((self.props.restor as u32) << 12);
            out.push((val & 0xFF) as u8);
            out.push((val >> 8) as u8);
        }

        let mut processed: u64 = 0;
        let mut out_processed: u64 = 0;
        loop {
            let size = loop {
                match input.read(&mut self.in_buf) {
                    Ok(n) => break n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                }
            };
            if size == 0 {
                self.ppmd.encode_symbol(&mut rc, &mut out, -1);
                rc.flush(&mut out);
                output.write_all(&out)?;
                return Ok(());
            }

            processed += size as u64;
            for &b in &self.in_buf[..size] {
                self.ppmd.encode_symbol(&mut rc, &mut out, b as i32);
            }
            output.write_all(&out)?;
            out_processed += out.len() as u64;
            out.clear();

            if let Some(p) = progress {
                p.progress(processed, out_processed)?;
            }
        }
    }
}
