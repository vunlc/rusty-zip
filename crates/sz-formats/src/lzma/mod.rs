//! Port of 7z2606-src/CPP/7zip/Archive/LzmaHandler.cpp ("lzma" and "lzma86", read only, as in
//! 7-Zip).
//!
//! Concatenated streams are decoded in sequence (`CodeResume`). lzma86 streams with filter
//! id 1 are passed through the x86 BCJ decoder (`sz_filters`). `item_stream()` decodes into
//! memory / a temp file (see `gz::stream_common::SpillBuffer`).

use crate::gz::stream_common::{CountWriter, ExtractProgress, PosReader, decode_for_open};
use std::io::{Read, Write};
use sz_core::codec::FilterWriter;
use sz_core::error::error_flags;
use sz_core::registry::arc_flags;
use sz_core::{
    ArcInfo, AskMode, CoderProgress, Decoder, ExtractCallback, InArchive, InStreamRef, IsArcResult, OpResult, OpenCallback, OutArchive,
    Progress, PropId, PropValue, Result, SzError,
};
use sz_filters::{BranchFilter, BranchKind};
use sz_lzma::LzmaDecoder;
use sz_lzma::lzma_alone::check_dic_size;
use sz_lzma::lzma_dec::{FinishMode, LzmaDec, SRes};

/// kProps.
pub const PROPS: [PropId; 3] = [PropId::Size, PropId::PackSize, PropId::Method];
/// kArcProps.
pub const ARC_PROPS: [PropId; 2] = [PropId::NumStreams, PropId::Method];

fn check_dic_size_p(p: &[u8]) -> bool {
    check_dic_size(u32::from_le_bytes(p[..4].try_into().unwrap()))
}

/// CHeader.
#[derive(Debug, Clone, Copy, Default)]
struct Header {
    size: u64,
    filter_id: u8,
    lzma_props: [u8; 5],
}

impl Header {
    fn prop(&self) -> u8 {
        self.lzma_props[0]
    }
    fn dic_size(&self) -> u32 {
        u32::from_le_bytes(self.lzma_props[1..5].try_into().unwrap())
    }
    fn has_size(&self) -> bool {
        self.size != u64::MAX
    }
    /// CHeader::Parse.
    fn parse(buf: &[u8], is_there_filter: bool) -> Option<Header> {
        let mut h = Header::default();
        if is_there_filter {
            h.filter_id = buf[0];
        }
        let sig = &buf[usize::from(is_there_filter)..];
        h.lzma_props.copy_from_slice(&sig[..5]);
        h.size = u64::from_le_bytes(sig[5..13].try_into().unwrap());
        let ok = h.lzma_props[0] < 5 * 5 * 9
            && h.filter_id < 2
            && (!h.has_size() || h.size < (1u64 << 56))
            && check_dic_size_p(&h.lzma_props[1..]);
        ok.then_some(h)
    }
}

/// IsArc_Lzma.
pub fn is_arc_lzma(p: &[u8]) -> IsArcResult {
    const HEADER_SIZE: usize = 1 + 4 + 8;
    if p.len() < HEADER_SIZE {
        return IsArcResult::NeedMoreInput;
    }
    if p[0] >= 5 * 5 * 9 {
        return IsArcResult::No;
    }
    let unpack_size = u64::from_le_bytes(p[5..13].try_into().unwrap());
    if unpack_size != u64::MAX && unpack_size >= (1u64 << 56) {
        return IsArcResult::No;
    }
    if unpack_size != 0 {
        if p.len() < HEADER_SIZE + 2 {
            return IsArcResult::NeedMoreInput;
        }
        if p[HEADER_SIZE] != 0 {
            return IsArcResult::No;
        }
        if unpack_size != u64::MAX && p[HEADER_SIZE + 1] & 0x80 != 0 {
            return IsArcResult::No;
        }
    }
    if !check_dic_size_p(&p[1..]) {
        return IsArcResult::No;
    }
    IsArcResult::Yes
}

/// IsArc_Lzma86.
pub fn is_arc_lzma86(p: &[u8]) -> IsArcResult {
    if p.is_empty() {
        return IsArcResult::NeedMoreInput;
    }
    if p[0] != 0 && p[0] != 1 {
        return IsArcResult::No;
    }
    is_arc_lzma(&p[1..])
}

/// DictSizeToString.
fn dict_size_to_string(mut val: u32) -> String {
    for i in 0..32 {
        if 1u32 << i == val {
            return i.to_string();
        }
    }
    let mut c = 'b';
    if val & ((1 << 20) - 1) == 0 {
        val >>= 20;
        c = 'm';
    } else if val & ((1 << 10) - 1) == 0 {
        val >>= 10;
        c = 'k';
    }
    format!("{val}{c}")
}

/// NArchive::NLzma::CHandler (`lzma86` selects the lzma86 variant).
pub struct LzmaHandler {
    lzma86: bool,
    is_arc: bool,
    data_after_end: bool,
    need_more_input: bool,
    unsupported: bool,
    data_error: bool,
    pack_size_defined: bool,
    unpack_size_defined: bool,
    num_streams_defined: bool,
    header: Header,
    stream: Option<InStreamRef>,
    pack_size: u64,
    unpack_size: u64,
    num_streams: u64,
}

/// CLocalProgress with InSize / OutSize offsets.
struct OffsetProgress<'a> {
    inner: ExtractProgress<'a>,
    in_base: u64,
}
impl CoderProgress for OffsetProgress<'_> {
    fn progress(&self, in_size: u64, out_size: u64) -> Result<()> {
        self.inner.progress(self.in_base + in_size, out_size)
    }
}

impl LzmaHandler {
    pub fn new(lzma86: bool) -> Self {
        LzmaHandler {
            lzma86,
            is_arc: false,
            data_after_end: false,
            need_more_input: false,
            unsupported: false,
            data_error: false,
            pack_size_defined: false,
            unpack_size_defined: false,
            num_streams_defined: false,
            header: Header::default(),
            stream: None,
            pack_size: 0,
            unpack_size: 0,
            num_streams: 0,
        }
    }

    fn header_size(&self) -> usize {
        5 + 8 + usize::from(self.lzma86)
    }

    /// GetMethod.
    fn method(&self) -> PropValue {
        if self.stream.is_none() {
            return PropValue::Empty;
        }
        let mut s = String::new();
        if self.header.filter_id != 0 {
            s.push_str("BCJ ");
        }
        s.push_str("LZMA:");
        s.push_str(&dict_size_to_string(self.header.dic_size()));
        let mut d = self.header.prop() as u32;
        let lc = d % 9;
        d /= 9;
        let pb = d / 5;
        let lp = d % 5;
        if lc != 3 {
            s.push_str(&format!(":lc{lc}"));
        }
        if lp != 0 {
            s.push_str(&format!(":lp{lp}"));
        }
        if pb != 2 {
            s.push_str(&format!(":pb{pb}"));
        }
        PropValue::Str(s)
    }

    /// CDecoder::Code for one stream. `Ok(false)` = S_FALSE, `Err(Unsupported)` = E_NOTIMPL.
    fn code_one(
        dec: &mut LzmaDecoder,
        header: &Header,
        rd: &mut PosReader,
        out: &mut CountWriter,
        progress: &dyn CoderProgress,
    ) -> Result<bool> {
        if header.filter_id > 1 {
            return Err(SzError::Unsupported("filter".into()));
        }
        dec.set_decoder_props(&header.lzma_props)?;
        let size = header.has_size().then_some(header.size);
        let start_out = out.size;
        let res = if header.filter_id == 1 {
            let mut w = FilterWriter::new(&mut *out, BranchFilter::new(BranchKind::X86, false));
            let r = dec.decode_resume(rd, &mut w, size, Some(progress));
            let r2 = w.finish().map(|_| ()).map_err(SzError::from);
            r.and(r2)
        } else {
            dec.decode_resume(rd, &mut *out, size, Some(progress))
        };
        match res {
            Ok(()) => {}
            Err(SzError::Data(_) | SzError::UnexpectedEnd) => return Ok(false),
            Err(e) => return Err(e),
        }
        Ok(!(header.has_size() && out.size - start_out != header.size))
    }

    /// The Extract body after PrepareOperation.
    fn decode_all(&mut self, out: Option<&mut (dyn Write + Send)>, cb: &dyn Progress) -> Result<OpResult> {
        let stream = self.stream.clone().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
        let mut rd = PosReader::new(stream, 0, 1 << 20);
        let mut out = CountWriter { inner: out, size: 0 };
        let mut dec = LzmaDecoder::new();
        dec.set_finish_mode(true);
        let header_size = self.header_size();

        let mut first_item = true;
        let mut pack_size = 0u64;
        let mut unpack_size = 0u64;
        let mut num_streams = 0u64;
        let mut data_after_end = false;
        let mut ok = true; // hres == S_OK

        loop {
            cb.set_completed(pack_size)?;
            let mut buf = [0u8; 14];
            let mut processed = 0;
            while processed < header_size {
                let n = rd.read(&mut buf[processed..header_size])?;
                if n == 0 {
                    break;
                }
                processed += n;
            }
            if processed != header_size {
                if processed != 0 {
                    data_after_end = true;
                }
                break;
            }
            let Some(st) = Header::parse(&buf, self.lzma86) else {
                data_after_end = true;
                break;
            };
            num_streams += 1;
            first_item = false;

            let progress =
                OffsetProgress { inner: ExtractProgress { cb, in_base: 0, out_base: 0, in_size_is_main: true }, in_base: rd.processed() };
            let r = Self::code_one(&mut dec, &st, &mut rd, &mut out, &progress);
            pack_size = rd.processed();
            unpack_size = out.size;
            match r {
                Ok(true) => {}
                Ok(false) => {
                    ok = false;
                    break;
                }
                Err(SzError::Unsupported(_)) => {
                    self.unsupported = true;
                    ok = false;
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        out.flush()?;

        if first_item {
            self.is_arc = false;
            ok = false;
        } else {
            if data_after_end {
                self.data_after_end = true;
            } else if dec.needs_more_input() {
                self.need_more_input = true;
            }
            self.pack_size = pack_size;
            self.unpack_size = unpack_size;
            self.num_streams = num_streams;
            self.pack_size_defined = true;
            self.unpack_size_defined = true;
            self.num_streams_defined = true;
        }

        Ok(if !self.is_arc {
            OpResult::IsNotArc
        } else if self.need_more_input {
            OpResult::UnexpectedEnd
        } else if self.unsupported {
            OpResult::UnsupportedMethod
        } else if self.data_after_end {
            OpResult::DataAfterEnd
        } else if !ok {
            OpResult::DataError
        } else {
            OpResult::Ok
        })
    }
}

impl InArchive for LzmaHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, _cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        let header_size = self.header_size();
        let mut buf = [0u8; 1 << 7];
        let mut processed = 0;
        while processed < buf.len() {
            let n = stream.read_at(processed as u64, &mut buf[processed..])?;
            if n == 0 {
                break;
            }
            processed += n;
        }
        if processed < header_size + 2 {
            return Err(SzError::NotArchive);
        }
        let Some(header) = Header::parse(&buf, self.lzma86) else { return Err(SzError::NotArchive) };
        let start = &buf[header_size..processed];
        if start[0] != 0 {
            return Err(SzError::NotArchive);
        }
        self.pack_size = stream.size()?;
        if start.len() > 10 && header.size == 0 && header.lzma_props[0] == 0 {
            return Err(SzError::NotArchive);
        }

        // LzmaDecode(outBuf[2 KiB], start, LZMA_FINISH_ANY): only SZ_ERROR_DATA etc. reject.
        const OUT_LIMIT: u64 = 1 << 11;
        let out_size = OUT_LIMIT.min(header.size) as usize;
        let mut d = LzmaDec::new();
        d.allocate_probs(&header.lzma_props)?;
        d.set_dic(vec![0u8; out_size.max(1)]);
        d.init();
        let r = d.decode_to_dic(out_size, start, FinishMode::Any);
        if r.res != SRes::Ok {
            return Err(SzError::NotArchive);
        }

        self.header = header;
        self.is_arc = true;
        self.stream = Some(stream);
        Ok(())
    }

    fn close(&mut self) {
        self.is_arc = false;
        self.data_after_end = false;
        self.need_more_input = false;
        self.unsupported = false;
        self.data_error = false;
        self.pack_size_defined = false;
        self.unpack_size_defined = false;
        self.num_streams_defined = false;
        self.pack_size = 0;
        self.stream = None;
    }

    fn num_items(&self) -> u32 {
        1
    }

    fn item_property(&self, _index: u32, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::Size if self.stream.is_some() && self.header.has_size() => PropValue::U64(self.header.size),
            PropId::PackSize if self.pack_size_defined => PropValue::U64(self.pack_size),
            PropId::Method => self.method(),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::PhySize if self.pack_size_defined => PropValue::U64(self.pack_size),
            PropId::NumStreams if self.num_streams_defined => PropValue::U64(self.num_streams),
            PropId::UnpackSize if self.unpack_size_defined => PropValue::U64(self.unpack_size),
            PropId::Method => self.method(),
            PropId::ErrorFlags => {
                let mut v = 0;
                if !self.is_arc {
                    v |= error_flags::IS_NOT_ARC;
                }
                if self.need_more_input {
                    v |= error_flags::UNEXPECTED_END;
                }
                if self.data_after_end {
                    v |= error_flags::DATA_AFTER_END;
                }
                if self.unsupported {
                    v |= error_flags::UNSUPPORTED_METHOD;
                }
                if self.data_error {
                    v |= error_flags::DATA_ERROR;
                }
                PropValue::U32(v)
            }
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        &PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        &ARC_PROPS
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        if let Some(ind) = indices {
            if ind.is_empty() {
                return Ok(());
            }
            if ind != [0] {
                return Err(SzError::InvalidArg("index".into()));
            }
        }
        if self.pack_size_defined {
            cb.set_total(self.pack_size);
        }
        let ask = if test { AskMode::Test } else { AskMode::Extract };
        let mut real_out = cb.get_stream(0, ask)?;
        if !test && real_out.is_none() {
            return Ok(());
        }
        cb.prepare(0, ask)?;
        let res = self.decode_all(real_out.as_mut().map(|w| w.as_mut() as &mut (dyn Write + Send)), cb)?;
        drop(real_out);
        cb.set_operation_result(0, res, false)
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        self.item_stream_with(index, &sz_core::NoOpenCallback)
    }

    /// Decodes the whole stream into memory / a temp file, reporting the bytes to `cb`.
    fn item_stream_with(&mut self, index: u32, cb: &dyn OpenCallback) -> Result<Option<InStreamRef>> {
        let Some(stream) = self.stream.clone() else { return Ok(None) };
        if index != 0 {
            return Ok(None);
        }
        let unpack = if self.unpack_size_defined { Some(self.unpack_size) } else { sz_core::archive::prop_u64(self, 0, PropId::Size) };
        let pack = if self.pack_size_defined { Some(self.pack_size) } else { stream.size().ok() };
        let (r, s) = decode_for_open(cb, unpack, pack, |out, p| self.decode_all(Some(out), p))?;
        if r == OpResult::IsNotArc {
            return Ok(None);
        }
        Ok(Some(s))
    }

    fn as_out(&mut self) -> Option<&mut dyn OutArchive> {
        None
    }
}

fn create_lzma() -> Box<dyn InArchive> {
    Box::new(LzmaHandler::new(false))
}

fn create_lzma86() -> Box<dyn InArchive> {
    Box::new(LzmaHandler::new(true))
}

/// REGISTER_ARC_I_CLS_NO_SIG(CHandler(false), "lzma", "lzma", NULL, 0xA, 0,
/// kStartOpen | kKeepName, IsArc_Lzma).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "lzma",
        ext: "lzma",
        add_ext: "",
        id: 0xA,
        signatures: &[],
        signature_offset: 0,
        flags: arc_flags::START_OPEN | arc_flags::KEEP_NAME,
        time_flags: 0,
        create: create_lzma,
        can_update: false,
        is_arc: Some(is_arc_lzma),
    }
}

/// REGISTER_ARC_I_CLS_NO_SIG(CHandler(true), "lzma86", "lzma86", NULL, 0xB, 0, kKeepName,
/// IsArc_Lzma86).
pub fn arc_info_lzma86() -> ArcInfo {
    ArcInfo {
        name: "lzma86",
        ext: "lzma86",
        add_ext: "",
        id: 0xB,
        signatures: &[],
        signature_offset: 0,
        flags: arc_flags::KEEP_NAME,
        time_flags: 0,
        create: create_lzma86,
        can_update: false,
        is_arc: Some(is_arc_lzma86),
    }
}

/// Both formats, in 7-Zip's registration order.
pub fn arc_infos() -> Vec<ArcInfo> {
    vec![arc_info(), arc_info_lzma86()]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn method_string() {
        assert_eq!(dict_size_to_string(1 << 24), "24");
        assert_eq!(dict_size_to_string(3 << 20), "3m");
        assert_eq!(dict_size_to_string(3 << 10), "3k");
        assert_eq!(dict_size_to_string(5), "5b");
    }
    #[test]
    fn is_arc() {
        let mut h = vec![0x5D, 0, 0, 0x80, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        assert_eq!(is_arc_lzma(&h), IsArcResult::NeedMoreInput);
        h.extend_from_slice(&[0, 0x80]);
        assert_eq!(is_arc_lzma(&h), IsArcResult::Yes);
        h[3] = 0x50;
        assert_eq!(is_arc_lzma(&h), IsArcResult::No);
        h[3] = 0x80;
        let mut h86 = vec![2];
        h86.extend_from_slice(&h);
        assert_eq!(is_arc_lzma86(&h86), IsArcResult::No);
        h86[0] = 1;
        assert_eq!(is_arc_lzma86(&h86), IsArcResult::Yes);
    }
}
