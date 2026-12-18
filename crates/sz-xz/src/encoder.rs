//! Port of 7z2606-src/CPP/7zip/Compress/XzEncoder.cpp (`NCompress::NXz::CEncoder`).

use std::io::{Read, Write};

use sz_core::codec::CoderProps;
use sz_core::{CoderProgress, CoderPropId, Encoder, PropValue, Result, SzError};
use sz_lzma::encoder::set_lzma2_prop;

use crate::xz::*;
use crate::xz_enc::{XzEnc, XzProps};

/// `g_NamePairs`
const NAME_PAIRS: [(u64, &str); 7] = [
    (XZ_ID_DELTA, "Delta"),
    (XZ_ID_X86, "BCJ"),
    (XZ_ID_PPC, "PPC"),
    (XZ_ID_IA64, "IA64"),
    (XZ_ID_ARM, "ARM"),
    (XZ_ID_ARMT, "ARMT"),
    (XZ_ID_SPARC, "SPARC"),
];

/// `FilterIdFromName`
fn filter_id_from_name(name: &str) -> Option<u32> {
    NAME_PAIRS.iter().find(|(_, n)| n.eq_ignore_ascii_case(name)).map(|(id, _)| *id as u32)
}

/// `ConvertStringToUInt32`: returns (value, number of digits consumed); stops on overflow.
fn convert_string_to_u32(s: &str) -> (u32, usize) {
    let mut v: u32 = 0;
    for (i, c) in s.bytes().enumerate() {
        if !c.is_ascii_digit() {
            return (v, i);
        }
        let d = (c - b'0') as u32;
        match v.checked_mul(10).and_then(|x| x.checked_add(d)) {
            Some(x) => v = x,
            None => return (0, 0),
        }
    }
    (v, s.len())
}

fn invalid(what: &str) -> SzError {
    SzError::InvalidArg(format!("xz encoder property: {what}"))
}

/// xz encoder (`NCompress::NXz::CEncoder`). It has no coder properties (`props()` is empty).
///
/// Properties (`set_props`): `Level`, `DictionarySize` and the other LZMA2 properties,
/// `NumThreads` (total threads), `BlockSize2` (xz block size; `u64::MAX` = solid),
/// `CheckSize` (0, 4, 8 or 32 bytes => none / CRC32 / CRC64 / SHA-256), `Filter`
/// (`"BCJ"`, `"ARM"`, `"Delta:4"`, ... or a numeric xz filter id), `ReduceSize` and
/// `ExpectedDataSize`. `xz_props` can also be set directly, as the 7-Zip xz handler does.
pub struct XzEncoder {
    pub xz_props: XzProps,
    encoder: XzEnc,
}

impl Default for XzEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl XzEncoder {
    pub fn new() -> Self {
        XzEncoder { xz_props: XzProps::default(), encoder: XzEnc::new() }
    }

    /// `CEncoder::InitCoderProps`
    pub fn init_coder_props(&mut self) {
        self.xz_props = XzProps::default();
    }

    /// `CEncoder::SetCheckSize`
    pub fn set_check_size(&mut self, check_size_in_bytes: u32) -> Result<()> {
        self.xz_props.check_id = match check_size_in_bytes {
            0 => XZ_CHECK_NO,
            4 => XZ_CHECK_CRC32,
            8 => XZ_CHECK_CRC64,
            32 => XZ_CHECK_SHA256,
            _ => return Err(invalid("check size")),
        };
        Ok(())
    }

    /// `XzEnc_SetDataSize` (`ICompressSetCoderPropertiesOpt` / `kExpectedDataSize`)
    pub fn set_data_size(&mut self, size: u64) {
        self.encoder.set_data_size(size);
    }

    /// `CEncoder::SetCoderPropertiesOpt` with `kExpectedDataSize`: the per-item hook (e.g. for
    /// every zip entry). Unlike `set_props`, it keeps all other properties. Same as
    /// [`set_data_size`](Self::set_data_size).
    pub fn set_expected_data_size(&mut self, size: u64) {
        self.encoder.set_data_size(size);
    }

    /// `CEncoder::SetCoderProp`
    pub fn set_coder_prop(&mut self, id: CoderPropId, prop: &PropValue) -> Result<()> {
        match id {
            CoderPropId::NumThreads => {
                let PropValue::U32(v) = prop else { return Err(invalid("threads")) };
                self.xz_props.num_total_threads = *v as i32;
                Ok(())
            }
            CoderPropId::CheckSize => {
                let PropValue::U32(v) = prop else { return Err(invalid("check size")) };
                self.set_check_size(*v)
            }
            CoderPropId::BlockSize2 => {
                self.xz_props.block_size = match prop {
                    PropValue::U32(v) => *v as u64,
                    PropValue::U64(v) => *v,
                    _ => return Err(invalid("block size")),
                };
                Ok(())
            }
            CoderPropId::ReduceSize => {
                let PropValue::U64(v) = prop else { return Err(invalid("reduce size")) };
                self.xz_props.reduce_size = *v;
                Ok(())
            }
            CoderPropId::Filter => {
                match prop {
                    PropValue::U32(id32) => {
                        if *id32 as u64 == XZ_ID_DELTA {
                            return Err(invalid("filter"));
                        }
                        self.xz_props.filter_props.id = *id32;
                    }
                    PropValue::Str(full) => {
                        let mut name: &str = full;
                        let (mut id32, n) = convert_string_to_u32(name);
                        if n != 0 {
                            name = &name[n..];
                        } else if name.len() >= 5 && name[..5].eq_ignore_ascii_case("Delta") {
                            name = &name[5..];
                            id32 = XZ_ID_DELTA as u32;
                        } else {
                            id32 = filter_id_from_name(full).ok_or_else(|| invalid("filter"))?;
                        }
                        if id32 as u64 == XZ_ID_DELTA {
                            let c = name.as_bytes().first().copied().unwrap_or(0);
                            if c != b'-' && c != b':' {
                                return Err(invalid("delta"));
                            }
                            name = &name[1..];
                            let (delta, n) = convert_string_to_u32(name);
                            if n == 0 || n != name.len() || delta == 0 || delta > 256 {
                                return Err(invalid("delta"));
                            }
                            self.xz_props.filter_props.delta = delta;
                        }
                        self.xz_props.filter_props.id = id32;
                    }
                    _ => return Err(invalid("filter")),
                }
                Ok(())
            }
            _ => set_lzma2_prop(id, prop, &mut self.xz_props.lzma2_props),
        }
    }
}

impl Encoder for XzEncoder {
    /// `SetCoderProperties` (fresh `XzProps_Init` first) + `SetCoderPropertiesOpt`.
    fn set_props(&mut self, props: &CoderProps) -> Result<()> {
        self.xz_props = XzProps::default();
        for (id, v) in props {
            self.set_coder_prop(*id, v)?;
        }
        for (id, v) in props {
            if *id == CoderPropId::ExpectedDataSize
                && let PropValue::U64(s) = v
            {
                self.encoder.set_data_size(*s);
            }
        }
        Ok(())
    }

    fn encode(
        &mut self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        _in_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        self.encoder.set_props(&self.xz_props);
        self.encoder.encode(output, input, progress)
    }
}
