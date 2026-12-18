//! Port of 7z2606-src/CPP/7zip/Compress/LzmaEncoder.cpp and Lzma2Encoder.cpp.
//!
//! `sz_core::Encoder` front ends. `set_props` parses the coder properties exactly like
//! `SetLzmaProp` / `SetLzma2Prop` (fresh `CLzmaEncProps` on every call, VT type checks,
//! properties with an id above `kReduceSize` ignored, ...). `kExpectedDataSize` is the
//! `ICompressSetCoderPropertiesOpt` property: it is applied as `LzmaEnc_SetDataSize` /
//! `Lzma2Enc_SetDataSize` (the C `SetCoderProperties` ignores it).

use crate::lzma_enc::{LzmaEnc, LzmaEncProps};
use crate::lzma2_enc::{Lzma2Enc, Lzma2EncProps};
use std::io::{Read, Write};
use sz_core::codec::CoderProps;
use sz_core::{CoderProgress, CoderPropId, Encoder, PropValue, Result, SzError};

fn invalid(what: &str) -> SzError {
    SzError::InvalidArg(format!("LZMA encoder property: {what}"))
}

/// `ParseMatchFinder`: "hc4", "hc5", "bt2".."bt5" (case-insensitive). Returns (btMode, numHashBytes).
pub fn parse_match_finder(s: &str) -> Option<(i32, i32)> {
    let b: Vec<u32> = s.chars().map(|c| c as u32).collect();
    let low = |c: u32| c | 0x20;
    let mut i = 0usize;
    let get = |i: usize| b.get(i).copied().unwrap_or(0);
    let c = low(get(i));
    i += 1;
    if c == 'h' as u32 {
        if low(get(i)) != 'c' as u32 {
            return None;
        }
        i += 1;
        let num = get(i) as i32 - '0' as i32;
        i += 1;
        if !(4..=5).contains(&num) || get(i) != 0 {
            return None;
        }
        return Some((0, num));
    }
    if c != 'b' as u32 {
        return None;
    }
    if low(get(i)) != 't' as u32 {
        return None;
    }
    i += 1;
    let num = get(i) as i32 - '0' as i32;
    i += 1;
    if !(2..=5).contains(&num) || get(i) != 0 {
        return None;
    }
    Some((1, num))
}

/// `NCompress::NLzma::SetLzmaProp`.
pub fn set_lzma_prop(id: CoderPropId, prop: &PropValue, ep: &mut LzmaEncProps) -> Result<()> {
    match id {
        CoderPropId::MatchFinder => {
            let PropValue::Str(s) = prop else { return Err(invalid("match finder type")) };
            let (bt, nhb) = parse_match_finder(s).ok_or_else(|| invalid("match finder"))?;
            ep.bt_mode = bt;
            ep.num_hash_bytes = nhb;
            return Ok(());
        }
        // Thread affinity / groups: Windows-only in 7-Zip; accepted (type-checked) and ignored.
        CoderPropId::Affinity | CoderPropId::AffinityInGroup => {
            return match prop {
                PropValue::U64(_) => Ok(()),
                _ => Err(invalid("affinity")),
            };
        }
        CoderPropId::ThreadGroup => {
            return match prop {
                PropValue::U32(_) => Ok(()),
                _ => Err(invalid("thread group")),
            };
        }
        CoderPropId::HashBits => {
            let PropValue::U32(v) = prop else { return Err(invalid("hash bits")) };
            ep.num_hash_out_bits = *v;
            return Ok(());
        }
        _ => {}
    }
    if id as u32 > CoderPropId::ReduceSize as u32 {
        return Ok(());
    }
    if id == CoderPropId::ReduceSize {
        let PropValue::U64(v) = prop else { return Err(invalid("reduce size")) };
        ep.reduce_size = *v;
        return Ok(());
    }
    if id == CoderPropId::DictionarySize
        && let PropValue::U64(v) = prop
    {
        let v = *v;
        if v > (1u64 << 32) {
            return Err(invalid("dictionary size"));
        }
        ep.dict_size = if v == 1u64 << 32 { u32::MAX } else { v as u32 };
        return Ok(());
    }
    let PropValue::U32(v) = prop else { return Err(invalid("type")) };
    let v = *v;
    match id {
        CoderPropId::DefaultProp => {
            if v > 32 {
                return Err(invalid("dictionary bits"));
            }
            ep.dict_size = if v == 32 { u32::MAX } else { 1u32 << v };
        }
        CoderPropId::Level => ep.level = v as i32,
        CoderPropId::NumFastBytes => ep.fb = v as i32,
        CoderPropId::MatchFinderCycles => ep.mc = v,
        CoderPropId::Algorithm => ep.algo = v as i32,
        CoderPropId::DictionarySize => ep.dict_size = v,
        CoderPropId::PosStateBits => ep.pb = v as i32,
        CoderPropId::LitPosBits => ep.lp = v as i32,
        CoderPropId::LitContextBits => ep.lc = v as i32,
        CoderPropId::NumThreads => ep.num_threads = v as i32,
        _ => return Err(invalid("unsupported id")),
    }
    Ok(())
}

/// `ICompressSetCoderPropertiesOpt`: the expected data size, if present.
fn expected_data_size(props: &CoderProps) -> Option<u64> {
    let mut r = None;
    for (id, v) in props {
        if *id == CoderPropId::ExpectedDataSize
            && let PropValue::U64(x) = v
        {
            r = Some(*x);
        }
    }
    r
}

/// LZMA encoder (`NCompress::NLzma::CEncoder`). `props()` returns the 5-byte LZMA properties
/// (lc/lp/pb byte + dictionary size). Set `CoderPropId::EndMarker` for streams that need the
/// end-of-stream marker (e.g. ZIP method 14 with the EOS flag, .lzma with unknown size).
pub struct LzmaEncoder {
    enc: LzmaEnc,
    in_processed: u64,
}

impl Default for LzmaEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl LzmaEncoder {
    pub fn new() -> Self {
        LzmaEncoder { enc: LzmaEnc::new(), in_processed: 0 }
    }
    /// Direct access to the core encoder (e.g. for `set_props` with an `LzmaEncProps`).
    pub fn inner(&mut self) -> &mut LzmaEnc {
        &mut self.enc
    }
    /// Bytes read from the input by the last `encode` (`_inputProcessed`).
    pub fn in_processed(&self) -> u64 {
        self.in_processed
    }
    /// `IsWriteEndMark` (the ZIP handler sets general-purpose flag bit 1 from it).
    pub fn is_write_end_mark(&self) -> bool {
        self.enc.is_write_end_mark()
    }
    /// The 5 property bytes (`WriteCoderProperties`).
    pub fn props_bytes(&self) -> [u8; 5] {
        self.enc.write_properties()
    }
    /// Encodes an in-memory buffer (`LzmaEnc_MemEncode`: direct input, no copying into the
    /// match finder window). The expected data size (`LzmaEnc_SetDataSize`, which MemEncode
    /// sets to `input.len()`) is restored afterwards, so a later `encode` on this object gives
    /// the same output as on a fresh encoder with the same properties.
    pub fn encode_mem(&mut self, input: &[u8], output: &mut dyn Write, progress: Option<&dyn CoderProgress>) -> Result<()> {
        let eos = self.enc.is_write_end_mark();
        let expected = self.enc.data_size();
        let r = self.enc.mem_encode(input, output, eos, progress);
        self.enc.set_data_size(expected);
        self.in_processed = input.len() as u64;
        r
    }
}

impl Encoder for LzmaEncoder {
    fn set_props(&mut self, props: &CoderProps) -> Result<()> {
        let mut ep = LzmaEncProps::default();
        for (id, v) in props {
            match id {
                CoderPropId::EndMarker => {
                    let PropValue::Bool(b) = v else { return Err(invalid("end marker")) };
                    ep.write_end_mark = *b;
                }
                _ => set_lzma_prop(*id, v, &mut ep)?,
            }
        }
        self.enc.set_props(&ep)?;
        if let Some(s) = expected_data_size(props) {
            self.enc.set_data_size(s);
        }
        Ok(())
    }

    fn props(&self) -> Vec<u8> {
        self.enc.write_properties().to_vec()
    }

    fn encode(
        &mut self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        _in_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        let r = self.enc.encode(input, output, progress);
        match r {
            Ok(n) => {
                self.in_processed = n;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
}

/// LZMA2 encoder (`NCompress::NLzma2::CEncoder`). `props()` returns the 1-byte dictionary
/// property. Multithreading: `NumThreads` = total threads (block threads x LZMA threads),
/// `BlockSize` = block size for block-level multithreading.
pub struct Lzma2Encoder {
    enc: Lzma2Enc,
}

impl Default for Lzma2Encoder {
    fn default() -> Self {
        Self::new()
    }
}

/// `SetLzma2Prop`.
pub fn set_lzma2_prop(id: CoderPropId, prop: &PropValue, p: &mut Lzma2EncProps) -> Result<()> {
    match id {
        CoderPropId::BlockSize => match prop {
            PropValue::U32(v) => p.block_size = *v as u64,
            PropValue::U64(v) => p.block_size = *v,
            _ => return Err(invalid("block size")),
        },
        CoderPropId::NumThreads => {
            let PropValue::U32(v) = prop else { return Err(invalid("threads")) };
            p.num_total_threads = *v as i32;
        }
        CoderPropId::NumThreadGroups => {
            let PropValue::U32(v) = prop else { return Err(invalid("thread groups")) };
            if *v >= 1 << 16 {
                return Err(invalid("thread groups"));
            }
            p.num_thread_groups = *v;
        }
        _ => set_lzma_prop(id, prop, &mut p.lzma_props)?,
    }
    Ok(())
}

impl Lzma2Encoder {
    pub fn new() -> Self {
        Lzma2Encoder { enc: Lzma2Enc::new() }
    }
    pub fn inner(&mut self) -> &mut Lzma2Enc {
        &mut self.enc
    }
    /// Encodes an in-memory buffer (direct input; block-MT splits it without copying).
    pub fn encode_mem(&mut self, input: &[u8], output: &mut dyn Write, progress: Option<&dyn CoderProgress>) -> Result<()> {
        self.enc.encode_mem(input, output, progress)
    }
}

impl Encoder for Lzma2Encoder {
    fn set_props(&mut self, props: &CoderProps) -> Result<()> {
        let mut p = Lzma2EncProps::default();
        for (id, v) in props {
            set_lzma2_prop(*id, v, &mut p)?;
        }
        self.enc.set_props(&p)?;
        if let Some(s) = expected_data_size(props) {
            self.enc.set_data_size(s);
        }
        Ok(())
    }

    fn props(&self) -> Vec<u8> {
        vec![self.enc.write_properties()]
    }

    fn encode(
        &mut self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        _in_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        self.enc.encode(input, output, progress)
    }
}
