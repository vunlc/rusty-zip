//! Port of 7z2606-src/CPP/7zip/Archive/GzHandler.cpp (read multi-member gzip, write one member).
//!
//! New beyond 7-Zip: when the thread count (`mt`) is > 1 and the input is larger than one
//! chunk, compression uses `sz_deflate::compress_parallel` (pigz technique); the output is still
//! a single standard gzip member. With `mt=1` (or small inputs) the output is byte-identical to
//! 7-Zip's.

use super::stream_common::{ExtractProgress, PosReader, UpdateProgress, copy_stream, decode_for_open};
use crate::common::crc::crc32_update;
use crate::common::handler_out::{HandlerTimeOptions, SingleMethodProps};
use crate::common::in_stream_with_crc::SequentialInStreamWithCrc;
use std::io::Write;
use sz_core::error::error_flags;
use sz_core::time::prec;
use sz_core::{
    AskMode, Decoder, Encoder, ExtractCallback, FileTime, InArchive, InStreamRef, IsArcResult, OpResult, OpenCallback, OutArchive,
    Progress, PropId, PropValue, Result, SzError, UpdateCallback, UpdateItem, WriteSeek,
};
use sz_deflate::{DeflateDecoder, DeflateEncoder, DeflateProps};

const SIGNATURE_0: u8 = 0x1F;
const SIGNATURE_1: u8 = 0x8B;
/// NCompressionMethod::kDeflate.
const SIGNATURE_2: u8 = 8;

mod flags {
    pub const CRC: u8 = 1 << 1;
    pub const EXTRA: u8 = 1 << 2;
    pub const NAME: u8 = 1 << 3;
    pub const COMMENT: u8 = 1 << 4;
    pub const RESERVED: u8 = 0xE0;
}

mod extra_flags {
    pub const MAXIMUM: u8 = 2;
    pub const FASTEST: u8 = 4;
}

/// NHostOS::kUnix (non-Windows build).
const HOST_OS: u8 = 3;

const HOST_OSES: [&str; 20] = [
    "FAT",
    "AMIGA",
    "VMS",
    "Unix",
    "VM/CMS",
    "Atari",
    "HPFS",
    "Macintosh",
    "Z-System",
    "CP/M",
    "TOPS-20",
    "NTFS",
    "SMS/QDOS",
    "Acorn",
    "VFAT",
    "MVS",
    "BeOS",
    "Tandem",
    "OS/400",
    "OS/X",
];

const NAME_MAX_LEN: usize = 1 << 12;
const COMMENT_MAX_LEN: usize = 1 << 16;

/// kProps.
pub const PROPS: [PropId; 6] = [PropId::Path, PropId::Size, PropId::PackSize, PropId::MTime, PropId::HostOS, PropId::Crc];
/// kArcProps.
pub const ARC_PROPS: [PropId; 2] = [PropId::HeadersSize, PropId::NumStreams];

/// CItem.
#[derive(Debug, Clone, Default)]
struct GzItem {
    flags: u8,
    extra_flags: u8,
    host_os: u8,
    time: u32,
    crc: u32,
    size32: u32,
    name: Vec<u8>,
    comment: Vec<u8>,
}

impl GzItem {
    fn name_is_present(&self) -> bool {
        self.flags & flags::NAME != 0
    }
    fn copy_meta_props_from(&mut self, a: &GzItem) {
        self.flags = a.flags;
        self.host_os = a.host_os;
        self.time = a.time;
        self.name = a.name.clone();
        self.comment = a.comment.clone();
    }
    fn copy_data_props_from(&mut self, a: &GzItem) {
        self.extra_flags = a.extra_flags;
        self.crc = a.crc;
        self.size32 = a.size32;
    }

    /// ReadHeader. `None` = S_FALSE (bad header or end of input).
    fn read_header(rd: &mut PosReader) -> Result<Option<GzItem>> {
        let mut it = GzItem::default();
        let mut buf = [0u8; 10];
        for b in buf.iter_mut() {
            match rd.read_byte()? {
                Some(v) => *b = v,
                None => return Ok(None),
            }
        }
        if buf[0] != SIGNATURE_0 || buf[1] != SIGNATURE_1 || buf[2] != SIGNATURE_2 {
            return Ok(None);
        }
        it.flags = buf[3];
        if it.flags & flags::RESERVED != 0 {
            return Ok(None);
        }
        it.time = u32::from_le_bytes(buf[4..8].try_into().unwrap());
        it.extra_flags = buf[8];
        it.host_os = buf[9];
        let read_u16 = |rd: &mut PosReader| -> Result<Option<u32>> {
            let (Some(a), Some(b)) = (rd.read_byte()?, rd.read_byte()?) else { return Ok(None) };
            Ok(Some(a as u32 | (b as u32) << 8))
        };
        if it.flags & flags::EXTRA != 0 {
            let Some(xlen) = read_u16(rd)? else { return Ok(None) };
            for _ in 0..xlen {
                if rd.read_byte()?.is_none() {
                    return Ok(None);
                }
            }
        }
        let read_string = |rd: &mut PosReader, limit: usize| -> Result<Option<Vec<u8>>> {
            let mut s = Vec::new();
            for _ in 0..limit {
                match rd.read_byte()? {
                    None => return Ok(None),
                    Some(0) => return Ok(Some(s)),
                    Some(b) => s.push(b),
                }
            }
            Ok(None)
        };
        if it.name_is_present() {
            let Some(s) = read_string(rd, NAME_MAX_LEN)? else { return Ok(None) };
            it.name = s;
        }
        if it.flags & flags::COMMENT != 0 {
            let Some(s) = read_string(rd, COMMENT_MAX_LEN)? else { return Ok(None) };
            it.comment = s;
        }
        if it.flags & flags::CRC != 0 && read_u16(rd)?.is_none() {
            return Ok(None);
        }
        Ok(Some(it))
    }

    /// WriteHeader.
    fn write_header(&self, out: &mut dyn Write) -> Result<u64> {
        let mut buf = [0u8; 10];
        buf[0] = SIGNATURE_0;
        buf[1] = SIGNATURE_1;
        buf[2] = SIGNATURE_2;
        buf[3] = self.flags & flags::NAME;
        buf[4..8].copy_from_slice(&self.time.to_le_bytes());
        buf[8] = self.extra_flags;
        buf[9] = self.host_os;
        out.write_all(&buf)?;
        let mut n = 10;
        if self.name_is_present() {
            out.write_all(&self.name)?;
            out.write_all(&[0])?;
            n += self.name.len() as u64 + 1;
        }
        Ok(n)
    }

    fn write_footer(&self, out: &mut dyn Write) -> Result<()> {
        let mut buf = [0u8; 8];
        buf[..4].copy_from_slice(&self.crc.to_le_bytes());
        buf[4..].copy_from_slice(&self.size32.to_le_bytes());
        out.write_all(&buf)?;
        Ok(())
    }
}

/// Is_Deflate.
fn is_deflate(p: &[u8]) -> IsArcResult {
    if p.is_empty() {
        return IsArcResult::NeedMoreInput;
    }
    let b = p[0];
    let p = &p[1..];
    let typ = (b >> 1) & 3;
    if typ == 3 {
        return IsArcResult::No;
    }
    if typ == 0 {
        // Stored (uncompressed data)
        if (b >> 3) != 0 {
            return IsArcResult::No;
        }
        if p.len() < 4 {
            return IsArcResult::NeedMoreInput;
        }
        let r = !u16::from_le_bytes([p[2], p[3]]);
        if u16::from_le_bytes([p[0], p[1]]) != r {
            return IsArcResult::No;
        }
    } else if typ == 2 {
        // Dynamic Huffman
        if p.is_empty() {
            return IsArcResult::NeedMoreInput;
        }
        if (p[0] & 0x1F) + 1 > 30 {
            return IsArcResult::No;
        }
    }
    IsArcResult::Yes
}

/// IsArc_Gz.
pub fn is_arc_gz(p: &[u8]) -> IsArcResult {
    if p.len() < 10 {
        return IsArcResult::NeedMoreInput;
    }
    if p[0] != SIGNATURE_0 || p[1] != SIGNATURE_1 || p[2] != SIGNATURE_2 {
        return IsArcResult::No;
    }
    let fl = p[3];
    if fl & flags::RESERVED != 0 {
        return IsArcResult::No;
    }
    let ef = p[8];
    if ef != 0 && ef != extra_flags::MAXIMUM && ef != extra_flags::FASTEST {
        return IsArcResult::No;
    }
    let mut p = &p[10..];
    if fl & flags::EXTRA != 0 {
        if p.len() < 2 {
            return IsArcResult::NeedMoreInput;
        }
        let mut xlen = u16::from_le_bytes([p[0], p[1]]) as usize;
        p = &p[2..];
        while xlen != 0 {
            if xlen < 4 {
                return IsArcResult::No;
            }
            if p.len() < 4 {
                return IsArcResult::NeedMoreInput;
            }
            let len = u16::from_le_bytes([p[2], p[3]]) as usize;
            p = &p[4..];
            xlen -= 4;
            if len > xlen {
                return IsArcResult::No;
            }
            if len > p.len() {
                return IsArcResult::NeedMoreInput;
            }
            p = &p[len..];
            xlen -= len;
        }
    }
    for (flag, max) in [(flags::NAME, NAME_MAX_LEN), (flags::COMMENT, COMMENT_MAX_LEN)] {
        if fl & flag != 0 {
            let limit = max.min(p.len());
            let i = p[..limit].iter().position(|&c| c == 0).unwrap_or(limit);
            if i == p.len() {
                return IsArcResult::NeedMoreInput;
            }
            if i == limit {
                return IsArcResult::No;
            }
            p = &p[i + 1..];
        }
    }
    if fl & flags::CRC != 0 {
        if p.len() < 2 {
            return IsArcResult::NeedMoreInput;
        }
        p = &p[2..];
    }
    is_deflate(p)
}

/// FileTime_To_UnixTime (UInt32 result, clamped).
pub(crate) fn filetime_to_unix32(t: &FileTime) -> u32 {
    let (s, _) = t.to_unix();
    s.clamp(0, u32::MAX as i64) as u32
}

/// Writer computing CRC-32 and size of everything written (COutStreamWithCRC).
struct CrcWriter<'a> {
    inner: Option<&'a mut dyn Write>,
    crc: u32,
    size: u64,
}

impl Write for CrcWriter<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let n = match &mut self.inner {
            Some(w) => w.write(data)?,
            None => data.len(),
        };
        self.crc = crc32_update(self.crc, &data[..n]);
        self.size += n as u64;
        Ok(n)
    }
    fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
        if let Some(w) = &mut self.inner {
            w.write_all(data)?;
        }
        self.crc = crc32_update(self.crc, data);
        self.size += data.len() as u64;
        Ok(())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match &mut self.inner {
            Some(w) => w.flush(),
            None => Ok(()),
        }
    }
}

/// Gzip handler (NArchive::NGz::CHandler).
pub struct GzHandler {
    item: GzItem,
    is_arc: bool,
    data_after_end: bool,
    need_more_input: bool,
    pack_size_defined: bool,
    unpack_size_defined: bool,
    num_streams_defined: bool,
    pack_size: u64,
    unpack_size: u64,
    num_streams: u64,
    header_size: u64,
    stream: Option<InStreamRef>,
    props: SingleMethodProps,
    time_options: HandlerTimeOptions,
}

impl Default for GzHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl GzHandler {
    pub fn new() -> Self {
        GzHandler {
            item: GzItem::default(),
            is_arc: false,
            data_after_end: false,
            need_more_input: false,
            pack_size_defined: false,
            unpack_size_defined: false,
            num_streams_defined: false,
            pack_size: 0,
            unpack_size: 0,
            num_streams: 0,
            header_size: 0,
            stream: None,
            props: SingleMethodProps::default(),
            time_options: HandlerTimeOptions::default(),
        }
    }

    /// The Extract decode loop. Returns the operation result.
    fn decode_all(&mut self, out: Option<&mut dyn Write>, cb: &dyn Progress) -> Result<OpResult> {
        let stream = self.stream.clone().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
        let stream_size = stream.size()?;
        let mut rd = PosReader::new(stream, 0, 1 << 20);
        let mut out = CrcWriter { inner: out, crc: 0, size: 0 };
        let mut first_item = true;
        let mut pack_size = 0u64;
        let mut num_streams = 0u64;
        let mut crc_error = false;
        let result_ok;
        self.data_after_end = false;
        self.need_more_input = false;
        let mut decoder = DeflateDecoder::new(false);

        loop {
            cb.set_completed(pack_size)?;
            let r = GzItem::read_header(&mut rd)?;
            if r.is_none() && first_item {
                self.is_arc = false;
                result_ok = false;
                break;
            }
            if pack_size == stream_size && !first_item {
                result_ok = true;
                break;
            }
            let Some(item) = r else {
                self.data_after_end = true;
                result_ok = false;
                break;
            };
            num_streams += 1;
            first_item = false;

            let start_offset = out.size;
            out.crc = 0;
            let progress = ExtractProgress { cb, in_base: 0, out_base: 0, in_size_is_main: true };
            let base = rd.processed();
            let progress = BaseProgress { inner: &progress, base };
            let res = decoder.decode(&mut rd, &mut out, None, Some(&progress));
            pack_size = rd.processed();
            match res {
                Ok(()) => {}
                Err(SzError::UnexpectedEnd) => {
                    pack_size = stream_size;
                    self.need_more_input = true;
                    result_ok = false;
                    break;
                }
                Err(SzError::Data(_)) => {
                    result_ok = false;
                    break;
                }
                Err(e) => return Err(e),
            }
            // AlignToByte is implied: the decoder consumed the last partial byte.
            let mut footer = [0u8; 8];
            let mut got = 0;
            while got < 8 {
                match rd.read_byte()? {
                    Some(b) => {
                        footer[got] = b;
                        got += 1;
                    }
                    None => break,
                }
            }
            pack_size = rd.processed();
            if got != 8 {
                self.need_more_input = true;
                result_ok = false;
                break;
            }
            let crc = u32::from_le_bytes(footer[..4].try_into().unwrap());
            let size32 = u32::from_le_bytes(footer[4..].try_into().unwrap());
            let _ = item;
            if crc != out.crc || size32 != (out.size - start_offset) as u32 {
                crc_error = true;
                result_ok = false;
                break;
            }
        }
        out.flush()?;

        if !first_item {
            self.pack_size = pack_size;
            self.unpack_size = out.size;
            self.num_streams = num_streams;
            self.pack_size_defined = true;
            self.unpack_size_defined = true;
            self.num_streams_defined = true;
        }

        Ok(if !self.is_arc {
            OpResult::IsNotArc
        } else if self.need_more_input {
            OpResult::UnexpectedEnd
        } else if crc_error {
            OpResult::CrcError
        } else if self.data_after_end {
            OpResult::DataAfterEnd
        } else if !result_ok {
            OpResult::DataError
        } else {
            OpResult::Ok
        })
    }

    /// SetProperties.
    fn set_properties_impl(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.time_options.init();
        self.props.init();
        for (name, value) in props {
            let name = name.to_ascii_lowercase();
            if name.is_empty() {
                return Err(SzError::InvalidArg("empty property name".into()));
            }
            if self.time_options.parse(&name, value)? {
                if self.time_options.write_ctime.val || self.time_options.write_atime.val {
                    return Err(SzError::InvalidArg(name));
                }
                let p = self.time_options.prec;
                if p != u32::MAX && p != 0 && p != prec::UNIX as u32 && p != prec::HIGH_PREC as u32 && p != prec::BASE as u32 {
                    return Err(SzError::InvalidArg(name));
                }
                continue;
            }
            self.props.set_property(&name, value)?;
        }
        Ok(())
    }

    /// UpdateArchive (new data).
    fn update_archive(
        &self,
        out: &mut dyn Write,
        mut unpack_size: u64,
        item: &mut GzItem,
        ui: &UpdateItem,
        cb: &dyn UpdateCallback,
    ) -> Result<()> {
        let Some(file_in) = cb.get_stream(0)? else {
            return Err(SzError::Other("S_FALSE: can't open the input file".into()));
        };
        // IStreamGetProps: size and mtime from the client item
        unpack_size = unpack_size.max(ui.size);
        if self.time_options.write_mtime.val
            && let Some(t) = &ui.mtime
        {
            item.time = filetime_to_unix32(t);
        }
        cb.set_total(unpack_size);
        cb.set_completed(0)?;

        let level = self.props.get_level();
        item.extra_flags = if level >= 7 { extra_flags::MAXIMUM } else { extra_flags::FASTEST };
        item.host_os = HOST_OS;
        item.write_header(out)?;

        let threads = self.props.common.num_threads.max(1) as usize;
        let progress = UpdateProgress { cb, in_base: 0, out_base: 0 };
        let (crc, size) = if threads > 1 && unpack_size > sz_deflate::DEFAULT_CHUNK_SIZE as u64 {
            let mut dp = DeflateProps::default();
            for (id, v) in self.props.coder_props() {
                if (id as u32) < sz_core::CoderPropId::ReduceSize as u32 && !dp.set_prop(id, &v) {
                    return Err(SzError::InvalidArg(format!("unsupported deflate property {id:?}")));
                }
            }
            let mut file_in = file_in;
            let r = sz_deflate::compress_parallel(file_in.as_mut(), out, &dp, threads, 0, Some(&progress))?;
            (r.crc32, r.in_size)
        } else {
            let mut enc = DeflateEncoder::new(false);
            enc.set_props(&self.props.coder_props())?;
            let mut crc_in = SequentialInStreamWithCrc::new(file_in);
            enc.encode(&mut crc_in, out, Some(unpack_size), Some(&progress))?;
            (crc_in.crc(), crc_in.size())
        };
        item.crc = crc;
        item.size32 = size as u32;
        item.write_footer(out)?;
        cb.set_operation_result(0, OpResult::Ok)
    }
}

/// Adds `base` to the input size reported by a coder.
struct BaseProgress<'a> {
    inner: &'a dyn sz_core::CoderProgress,
    base: u64,
}
impl sz_core::CoderProgress for BaseProgress<'_> {
    fn progress(&self, in_size: u64, out_size: u64) -> Result<()> {
        self.inner.progress(self.base + in_size, out_size)
    }
}

impl InArchive for GzHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, _cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        // OpenSeq: read the first header
        let mut rd = PosReader::new(stream.clone(), 0, 1 << 16);
        let Some(item) = GzItem::read_header(&mut rd)? else { return Err(SzError::NotArchive) };
        self.header_size = rd.processed();
        self.item = item;
        self.is_arc = false;
        let size = stream.size()?;
        if size < 8 {
            return Err(SzError::NotArchive);
        }
        self.pack_size = size;
        let mut footer = [0u8; 8];
        stream.read_exact_at(size - 8, &mut footer)?;
        self.item.crc = u32::from_le_bytes(footer[..4].try_into().unwrap());
        self.item.size32 = u32::from_le_bytes(footer[4..].try_into().unwrap());
        self.stream = Some(stream);
        self.is_arc = true;
        Ok(())
    }

    fn close(&mut self) {
        self.is_arc = false;
        self.data_after_end = false;
        self.need_more_input = false;
        self.pack_size_defined = false;
        self.unpack_size_defined = false;
        self.num_streams_defined = false;
        self.pack_size = 0;
        self.header_size = 0;
        self.stream = None;
    }

    fn num_items(&self) -> u32 {
        1
    }

    fn item_property(&self, _index: u32, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::Path if self.item.name_is_present() => PropValue::Str(crate::common::utf_convert::utf8_to_unicode(&self.item.name)),
            // gzip specification: MTIME = 0 means no time stamp is available.
            PropId::MTime if self.item.time != 0 => PropValue::Time(FileTime::from_unix_secs(self.item.time as i64)),
            PropId::TimeType if self.item.time != 0 => PropValue::U32(1),
            PropId::Size => {
                if self.unpack_size_defined {
                    PropValue::U64(self.unpack_size)
                } else if self.stream.is_some() {
                    PropValue::U64(self.item.size32 as u64)
                } else {
                    PropValue::Empty
                }
            }
            PropId::PackSize if self.pack_size_defined || self.stream.is_some() => PropValue::U64(self.pack_size),
            PropId::HostOS => match HOST_OSES.get(self.item.host_os as usize) {
                Some(s) => PropValue::Str(s.to_string()),
                None => PropValue::Str(self.item.host_os.to_string()),
            },
            PropId::Crc if self.stream.is_some() => PropValue::U32(self.item.crc),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::PhySize if self.pack_size_defined => PropValue::U64(self.pack_size),
            PropId::UnpackSize if self.unpack_size_defined => PropValue::U64(self.unpack_size),
            PropId::NumStreams if self.num_streams_defined => PropValue::U64(self.num_streams),
            PropId::HeadersSize if self.header_size != 0 => PropValue::U64(self.header_size),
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
                PropValue::U32(v)
            }
            PropId::Name if self.item.name_is_present() => {
                PropValue::Str(format!("{}.gz", crate::common::utf_convert::utf8_to_unicode(&self.item.name)))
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
        cb.set_total(if self.pack_size_defined || self.stream.is_some() { self.pack_size } else { 0 });
        let ask = if test { AskMode::Test } else { AskMode::Extract };
        let mut real_out = cb.get_stream(0, ask)?;
        if !test && real_out.is_none() {
            return Ok(());
        }
        cb.prepare(0, ask)?;
        let res = self.decode_all(real_out.as_mut().map(|w| w.as_mut() as &mut dyn Write), cb)?;
        drop(real_out);
        cb.set_operation_result(0, res, false)
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        self.item_stream_with(index, &sz_core::NoOpenCallback)
    }

    /// Decodes the whole stream into memory / a temp file (see `stream_common`), reporting
    /// the bytes to `cb`.
    fn item_stream_with(&mut self, index: u32, cb: &dyn OpenCallback) -> Result<Option<InStreamRef>> {
        if index != 0 || self.stream.is_none() {
            return Ok(None);
        }
        let unpack = self.unpack_size_defined.then_some(self.unpack_size);
        let pack = if self.pack_size_defined || self.stream.is_some() { Some(self.pack_size) } else { None };
        let (r, s) = decode_for_open(cb, unpack, pack, |out, p| self.decode_all(Some(out), p))?;
        if r == OpResult::IsNotArc {
            return Ok(None);
        }
        Ok(Some(s))
    }

    fn set_open_properties(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.set_properties_impl(props)
    }

    fn as_out(&mut self) -> Option<&mut dyn OutArchive> {
        Some(self)
    }
}

impl OutArchive for GzHandler {
    /// GetFileTimeType.
    fn file_time_type(&self) -> u32 {
        // GET_FileTimeType_NotDefined_for_GetFileTimeType == kWindows in 7-Zip 22+
        let not_defined = 0;
        if if self.is_arc { self.item.time == 0 } else { !self.time_options.write_mtime.val } { not_defined } else { 1 }
    }

    fn set_properties(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.set_properties_impl(props)
    }

    /// UpdateItems.
    fn update(&mut self, out: &mut dyn WriteSeek, items: &[UpdateItem], cb: &dyn UpdateCallback) -> Result<()> {
        if items.len() != 1 {
            return Err(SzError::InvalidArg("gzip stores exactly one file".into()));
        }
        let ui = &items[0];
        let mut new_item = GzItem::default();
        if !ui.new_props {
            new_item.copy_meta_props_from(&self.item);
        } else {
            new_item.host_os = HOST_OS;
            if self.time_options.write_mtime.val {
                new_item.time = ui.mtime.as_ref().map(filetime_to_unix32).unwrap_or(0);
            }
            let name = match ui.name.rfind('/') {
                Some(p) => &ui.name[p + 1..],
                None => &ui.name[..],
            };
            new_item.name = name.as_bytes().to_vec();
            if !new_item.name.is_empty() {
                new_item.flags |= flags::NAME;
            }
            if ui.is_dir {
                return Err(SzError::InvalidArg("gzip can't store a folder".into()));
            }
        }
        if ui.new_data {
            let r = self.update_archive(out, ui.size, &mut new_item, ui, cb);
            out.flush()?;
            return r;
        }
        if ui.index_in_archive != Some(0) {
            return Err(SzError::InvalidArg("index in archive".into()));
        }
        let Some(stream) = self.stream.clone() else { return Err(SzError::Unsupported(String::new())) };
        new_item.copy_data_props_from(&self.item);
        let mut offset = 0;
        if ui.new_props {
            new_item.write_header(out)?;
            offset += self.header_size;
        }
        copy_stream(stream.as_ref(), offset, out, cb)?;
        out.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn is_arc() {
        let mut h = vec![0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 3];
        assert_eq!(is_arc_gz(&h), IsArcResult::NeedMoreInput);
        h.push(0x03); // fixed huffman
        assert_eq!(is_arc_gz(&h), IsArcResult::Yes);
        h[3] = 0x20;
        assert_eq!(is_arc_gz(&h), IsArcResult::No);
        h[3] = flags::NAME;
        assert_eq!(is_arc_gz(&h), IsArcResult::NeedMoreInput);
    }
}
