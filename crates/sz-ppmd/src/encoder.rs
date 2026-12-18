//! Port of 7z2606-src/CPP/7zip/Compress/PpmdEncoder.cpp -- 7z PPMd (Ppmd7z) encoder.

use std::io::{Read, Write};

use sz_core::{CoderProgress, CoderPropId, Encoder, PropValue, Result, SzError};

use crate::ppmd7::*;
use crate::ppmd7enc::RangeEnc7z;

const K_BUF_SIZE: usize = 1 << 20;

const K_ORDERS: [u8; 10] = [3, 4, 4, 5, 5, 6, 8, 16, 24, 32];

/// Encoder properties (NCompress::NPpmd::CEncProps). `u32::MAX` / `-1` mean "not set".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ppmd7EncProps {
    pub mem_size: u32,
    pub reduce_size: u32,
    pub order: i32,
}

impl Default for Ppmd7EncProps {
    fn default() -> Self {
        Ppmd7EncProps { mem_size: u32::MAX, reduce_size: u32::MAX, order: -1 }
    }
}

impl Ppmd7EncProps {
    /// CEncProps::Normalize
    pub fn normalize(&mut self, level: i32) {
        let mut level = level;
        if level < 0 {
            level = 5;
        }
        if level > 9 {
            level = 9;
        }
        if self.mem_size == u32::MAX {
            self.mem_size = 1u32 << (level + 19);
        }
        const K_MULT: u32 = 16;
        if self.mem_size / K_MULT > self.reduce_size {
            for i in 16..32 {
                let m = 1u32 << i;
                if self.reduce_size <= m / K_MULT {
                    if self.mem_size > m {
                        self.mem_size = m;
                    }
                    break;
                }
            }
        }
        if self.order == -1 {
            self.order = K_ORDERS[level as usize] as i32;
        }
    }

    /// Normalized properties for `level` (as `CEncoder` gets them from `SetCoderProperties`).
    pub fn for_level(level: i32) -> Self {
        let mut p = Self::default();
        p.normalize(level);
        p
    }
}

/// 7z method 0x030401 encoder (NCompress::NPpmd::CEncoder).
pub struct Ppmd7Encoder {
    ppmd: Ppmd7,
    props: Ppmd7EncProps,
    in_buf: Vec<u8>,
}

impl Default for Ppmd7Encoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Ppmd7Encoder {
    pub fn new() -> Self {
        let mut props = Ppmd7EncProps::default();
        props.normalize(-1);
        Ppmd7Encoder { ppmd: Ppmd7::new(), props, in_buf: Vec::new() }
    }

    /// Current (normalized) properties.
    pub fn enc_props(&self) -> Ppmd7EncProps {
        self.props
    }
}

impl Encoder for Ppmd7Encoder {
    /// SetCoderProperties: UsedMemorySize, Order, Level, ReduceSize (NumThreads ignored).
    fn set_props(&mut self, props: &[(CoderPropId, PropValue)]) -> Result<()> {
        let mut level: i32 = -1;
        let mut p = Ppmd7EncProps::default();
        for (id, value) in props {
            let id = *id;
            if id as u32 > CoderPropId::ReduceSize as u32 {
                continue;
            }
            if id == CoderPropId::ReduceSize {
                if let Some(v) = value.as_u64() {
                    if v < u32::MAX as u64 {
                        p.reduce_size = v as u32;
                    }
                }
                continue;
            }

            if id == CoderPropId::UsedMemorySize {
                // here we have selected (4 GiB - 1 KiB) as replacement for (4 GiB) MEM_SIZE.
                const K_PPMD_DEFAULT_4G: u32 = 0u32.wrapping_sub(1 << 10);
                let mut v = match *value {
                    PropValue::U64(v64) => {
                        if v64 > (1u64 << 32) {
                            return Err(SzError::InvalidArg("PPMd: memory size".into()));
                        }
                        if v64 == (1u64 << 32) { K_PPMD_DEFAULT_4G } else { v64 as u32 }
                    }
                    PropValue::U32(v) => v,
                    _ => return Err(SzError::InvalidArg("PPMd: memory size".into())),
                };
                if v > PPMD7_MAX_MEM_SIZE {
                    v = K_PPMD_DEFAULT_4G;
                }
                // here we restrict MEM_SIZE for Encoder.
                if v < (1u32 << 16) || (v & 3) != 0 {
                    return Err(SzError::InvalidArg("PPMd: memory size".into()));
                }
                p.mem_size = v;
                continue;
            }

            let v = match *value {
                PropValue::U32(v) => v,
                _ => return Err(SzError::InvalidArg(format!("PPMd: property {id:?}"))),
            };
            match id {
                CoderPropId::Order => {
                    if !(2..=32).contains(&v) {
                        return Err(SzError::InvalidArg("PPMd: order".into()));
                    }
                    p.order = v as i32;
                }
                CoderPropId::NumThreads => {}
                CoderPropId::Level => level = v as i32,
                _ => return Err(SzError::InvalidArg(format!("PPMd: property {id:?}"))),
            }
        }
        p.normalize(level);
        self.props = p;
        Ok(())
    }

    /// WriteCoderProperties: order (u8) + memory size (u32 LE).
    fn props(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(5);
        v.push(self.props.order as u8);
        v.extend_from_slice(&self.props.mem_size.to_le_bytes());
        v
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
        if !self.ppmd.alloc(self.props.mem_size) {
            return Err(SzError::OutOfMemory);
        }
        let mut out: Vec<u8> = Vec::with_capacity(K_BUF_SIZE + (K_BUF_SIZE >> 4));
        let mut rc = RangeEnc7z::new();
        self.ppmd.init(self.props.order as u32);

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
                // We don't write EndMark in PPMD-7z.
                rc.flush(&mut out);
                output.write_all(&out)?;
                return Ok(());
            }
            self.ppmd.encode_symbols_7z(&mut rc, &mut out, &self.in_buf[..size]);
            output.write_all(&out)?;
            out_processed += out.len() as u64;
            out.clear();

            processed += size as u64;
            if let Some(p) = progress {
                p.progress(processed, out_processed)?;
            }
        }
    }
}
