//! Port of 7z2606-src/CPP/7zip/Archive/ArjHandler.cpp (the method-4 decoder embedded there lives
//! in `sz_implode::ArjDecoder`; methods 1..3 use `sz_implode::LzhDecoder`).

use std::io::{BufReader, Write};
use std::sync::Arc;

use sz_core::archive::{AskMode, ExtractCallback, InArchive, OpenCallback};
use sz_core::error::error_flags;
use sz_core::registry::IsArcResult;
use sz_core::stream::{InStreamReader, LimitedReader};
use sz_core::util::{get_u16, get_u32};
use sz_core::{ArcInfo, CoderProgress, FileTime, InStreamRef, OpResult, PropId, PropValue, Result, SzError};

use crate::common::crc::crc32;
use crate::common::out_stream_with_crc::OutStreamWithCrc;

const BLOCK_SIZE_MIN: usize = 30;
const BLOCK_SIZE_MAX: usize = 2600;
const SIG0: u8 = 0x60;
const SIG1: u8 = 0xEA;

mod method {
    pub const STORED: u8 = 0;
    pub const COMPRESSED_1A: u8 = 1;
    pub const COMPRESSED_1B: u8 = 2;
    pub const COMPRESSED_1C: u8 = 3;
    pub const COMPRESSED_2: u8 = 4;
}

mod file_type {
    pub const ARCHIVE_HEADER: u8 = 2;
    pub const DIRECTORY: u8 = 3;
}

mod flags {
    pub const GARBLED: u8 = 1 << 0;
    pub const VOLUME: u8 = 1 << 2;
    pub const EXT_FILE: u8 = 1 << 3;
}

mod host_os {
    pub const MSDOS: u8 = 0;
    pub const WIN95: u8 = 10;
}

const HOST_OS: [&str; 11] = ["MSDOS", "PRIMOS", "UNIX", "AMIGA", "MAC", "OS/2", "APPLE GS", "ATARI ST", "NEXT", "VAX VMS", "WIN95"];

/// Converts archive bytes the way 7-Zip's MultiByteToUnicodeString does on macOS
/// (g_ForceToUTF8: UTF-8 decoding; bytes of invalid sequences map to U+EF00 + byte).
pub(crate) fn multi_byte_to_unicode(b: &[u8]) -> String {
    crate::common::utf_convert::utf8_to_unicode(b)
}

/// PropVariant_SetFrom_DosTime: DOS time is local time; 7-Zip's LocalFileTimeToFileTime on POSIX
/// uses the *current* time zone bias.
pub(crate) fn dos_time_to_prop(dos: u32) -> PropValue {
    match dos_time_to_file_time(dos) {
        Some(local) => {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
            let bias = sz_core::time::local_offset_secs(now);
            let utc = (local as i64).wrapping_sub(bias * sz_core::time::TICKS_PER_SEC as i64) as u64;
            PropValue::Time(FileTime::with_prec(utc, sz_core::time::prec::DOS))
        }
        None => PropValue::Empty,
    }
}

/// NTime::DosTime_To_FileTime (non-Windows: GetSecondsSince1601 without time zone conversion).
pub(crate) fn dos_time_to_file_time(dos: u32) -> Option<u64> {
    let year = 1980 + (dos >> 25);
    let month = (dos >> 21) & 0xF;
    let day = (dos >> 16) & 0x1F;
    let hour = (dos >> 11) & 0x1F;
    let min = (dos >> 5) & 0x3F;
    let sec = (dos & 0x1F) * 2;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    let num_years = (year - 1601) as u64;
    let mut num_days = num_years * 365 + num_years / 4 - num_years / 100 + num_years / 400;
    let mut ms = [31u64, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) {
        ms[1] = 29;
    }
    num_days += ms[..(month - 1) as usize].iter().sum::<u64>();
    num_days += (day - 1) as u64;
    let secs = ((num_days * 24 + hour as u64) * 60 + min as u64) * 60 + sec as u64;
    Some(secs * sz_core::time::TICKS_PER_SEC)
}

/// IsArc_Arj.
pub fn is_arc_arj(p: &[u8]) -> IsArcResult {
    if p.len() < BLOCK_SIZE_MIN + 4 {
        return IsArcResult::NeedMoreInput;
    }
    if p[0] != SIG0 || p[1] != SIG1 {
        return IsArcResult::No;
    }
    let block_size = get_u16(p, 2) as usize;
    if !(BLOCK_SIZE_MIN..=BLOCK_SIZE_MAX).contains(&block_size) {
        return IsArcResult::No;
    }
    let p = &p[4..];
    let header_size = p[0] as usize;
    if header_size < BLOCK_SIZE_MIN || header_size > block_size || p[6] != file_type::ARCHIVE_HEADER || p[28] > 8 {
        return IsArcResult::No;
    }
    if block_size + 4 <= p.len() && get_u32(p, block_size) != crc32(&p[..block_size]) {
        return IsArcResult::No;
    }
    IsArcResult::Yes
}

/// ReadString: zero-terminated string inside `p`; returns (string, bytes used incl. the zero).
fn read_string(p: &[u8]) -> Option<(Vec<u8>, usize)> {
    let i = p.iter().position(|&c| c == 0)?;
    Some((p[..i].to_vec(), i + 1))
}

#[derive(Default, Clone)]
struct ArcHeader {
    host_os: u8,
    ctime: u32,
    mtime: u32,
    archive_size: u32,
    secur_size: u16,
    name: Vec<u8>,
    comment: Vec<u8>,
}

impl ArcHeader {
    fn parse(&mut self, p: &[u8]) -> bool {
        let header_size = p[0] as usize;
        if header_size < BLOCK_SIZE_MIN || header_size > p.len() {
            return false;
        }
        self.host_os = p[3];
        if p[6] != file_type::ARCHIVE_HEADER {
            return false;
        }
        self.ctime = get_u32(p, 8);
        self.mtime = get_u32(p, 12);
        self.archive_size = get_u32(p, 16);
        self.secur_size = get_u16(p, 26);
        let mut pos = header_size;
        let Some((name, n)) = read_string(&p[pos..]) else { return false };
        self.name = name;
        pos += n;
        let Some((comment, _)) = read_string(&p[pos..]) else { return false };
        self.comment = comment;
        true
    }
}

#[derive(Default, Clone, Copy)]
struct ExtendedInfo {
    size: u64,
    crc_error: bool,
}

impl ExtendedInfo {
    fn to_prop(self) -> PropValue {
        if self.size == 0 {
            return PropValue::Empty;
        }
        let mut s = format!("Extended:{}", self.size as u32);
        if self.crc_error {
            s.push_str(":CRC_ERROR");
        }
        PropValue::Str(s)
    }
}

#[derive(Default, Clone)]
struct Item {
    name: Vec<u8>,
    comment: Vec<u8>,
    mtime: u32,
    pack_size: u32,
    size: u32,
    file_crc: u32,
    split_pos: u32,
    host_os: u8,
    flags: u8,
    method: u8,
    file_type: u8,
    file_access_mode: u16,
    data_position: u64,
    extended_info: ExtendedInfo,
}

impl Item {
    fn is_encrypted(&self) -> bool {
        self.flags & flags::GARBLED != 0
    }
    fn is_dir(&self) -> bool {
        self.file_type == file_type::DIRECTORY
    }
    fn is_split_after(&self) -> bool {
        self.flags & flags::VOLUME != 0
    }
    fn is_split_before(&self) -> bool {
        self.flags & flags::EXT_FILE != 0
    }
    fn win_attrib(&self) -> u32 {
        let mut a = match self.host_os {
            host_os::MSDOS | host_os::WIN95 => self.file_access_mode as u32,
            _ => 0,
        };
        if self.is_dir() {
            a |= sz_core::prop::attrib::DIRECTORY;
        }
        a
    }

    fn parse(&mut self, p: &[u8]) -> bool {
        let header_size = p[0] as usize;
        if header_size < BLOCK_SIZE_MIN || header_size > p.len() {
            return false;
        }
        self.host_os = p[3];
        self.flags = p[4];
        self.method = p[5];
        self.file_type = p[6];
        self.mtime = get_u32(p, 8);
        self.pack_size = get_u32(p, 12);
        self.size = get_u32(p, 16);
        self.file_crc = get_u32(p, 20);
        self.file_access_mode = get_u16(p, 26);
        self.split_pos = 0;
        if self.is_split_before() && header_size >= 34 {
            self.split_pos = get_u32(p, 30);
        }
        let mut pos = header_size;
        let Some((name, n)) = read_string(&p[pos..]) else { return false };
        self.name = name;
        pos += n;
        let Some((comment, _)) = read_string(&p[pos..]) else { return false };
        self.comment = comment;
        true
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum ErrorType {
    #[default]
    Ok,
    Corrupted,
    UnexpectedEnd,
}

/// CArc: sequential header reader.
struct Arc0<'a> {
    stream: &'a InStreamRef,
    processed: u64,
    num_files: u64,
    error: ErrorType,
    block_size: usize,
    block: Vec<u8>,
    callback: Option<&'a dyn OpenCallback>,
}

impl Arc0<'_> {
    /// Read: ReadStream at the current position; returns bytes read.
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let n = self.stream.read_full_at(self.processed, buf)?;
        self.processed += n as u64;
        Ok(n)
    }

    /// ReadBlock. Returns `filled`.
    fn read_block(&mut self, mut ext: Option<&mut ExtendedInfo>) -> Result<bool> {
        self.error = ErrorType::Ok;
        let mut buf = [0u8; 4];
        let sign_size = if ext.is_some() { 0 } else { 2 };
        if self.read(&mut buf[..sign_size + 2])? != sign_size + 2 {
            self.error = ErrorType::UnexpectedEnd;
            return Ok(false);
        }
        if ext.is_none() && (buf[0] != SIG0 || buf[1] != SIG1) {
            self.error = ErrorType::Corrupted;
            return Ok(false);
        }
        self.block_size = get_u16(&buf, sign_size) as usize;
        if self.block_size == 0 {
            return Ok(false); // end of archive
        }
        if ext.is_none() && !(BLOCK_SIZE_MIN..=BLOCK_SIZE_MAX).contains(&self.block_size) {
            self.error = ErrorType::Corrupted;
            return Ok(false);
        }
        let read_size = self.block_size + 4;
        if self.block.len() < read_size {
            self.block.resize(read_size, 0);
        }
        if let Some(e) = ext.as_deref_mut() {
            e.size += self.block_size as u64;
        }
        let mut block = std::mem::take(&mut self.block);
        let n = self.read(&mut block[..read_size]);
        self.block = block;
        if n? != read_size {
            self.error = ErrorType::UnexpectedEnd;
            return Ok(false);
        }
        let bs = self.block_size;
        if get_u32(&self.block, bs) != crc32(&self.block[..bs]) {
            match ext {
                Some(e) => e.crc_error = true,
                None => {
                    self.error = ErrorType::Corrupted;
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn skip_extended_headers(&mut self, ext: &mut ExtendedInfo) -> Result<()> {
        *ext = ExtendedInfo::default();
        let mut i = 0u32;
        loop {
            if !self.read_block(Some(ext))? {
                return Ok(());
            }
            if let Some(cb) = self.callback
                && i & 0xFF == 0
            {
                cb.open_set_completed(Some(self.num_files), Some(self.processed))?;
            }
            i = i.wrapping_add(1);
        }
    }
}

/// ARJ archive handler (read-only).
#[derive(Default)]
pub struct ArjHandler {
    items: Vec<Item>,
    stream: Option<InStreamRef>,
    phy_size: u64,
    header: ArcHeader,
    is_arc: bool,
    error: ErrorType,
    ext_info: ExtendedInfo,
}

const ARC_PROPS: &[PropId] = &[PropId::Name, PropId::CTime, PropId::MTime, PropId::HostOS, PropId::Comment, PropId::Characts];

const PROPS: &[PropId] = &[
    PropId::Path,
    PropId::IsDir,
    PropId::Size,
    PropId::Position,
    PropId::PackSize,
    PropId::MTime,
    PropId::Attrib,
    PropId::Encrypted,
    PropId::Crc,
    PropId::Method,
    PropId::HostOS,
    PropId::Comment,
    PropId::Characts,
];

fn set_time(dos: u32) -> PropValue {
    if dos == 0 { PropValue::Empty } else { dos_time_to_prop(dos) }
}

fn host_os_prop(v: u8) -> PropValue {
    PropValue::Str(HOST_OS.get(v as usize).map(|s| s.to_string()).unwrap_or_else(|| v.to_string()))
}

fn unicode_prop(s: &[u8]) -> PropValue {
    if s.is_empty() { PropValue::Empty } else { PropValue::Str(multi_byte_to_unicode(s)) }
}

/// Reports decoder progress as completed unpacked bytes (CLocalProgress).
struct LocalProgress<'a> {
    cb: &'a dyn ExtractCallback,
    base_out: u64,
}

impl CoderProgress for LocalProgress<'_> {
    fn progress(&self, _in_size: u64, out_size: u64) -> Result<()> {
        self.cb.set_completed(self.base_out + out_size)
    }
}

impl ArjHandler {
    pub fn new() -> Self {
        Self::default()
    }

    fn open2(&mut self, stream: &InStreamRef, cb: &dyn OpenCallback) -> Result<()> {
        let end_pos = stream.size()?;
        let mut arc =
            Arc0 { stream, processed: 0, num_files: 0, error: ErrorType::Ok, block_size: 0, block: Vec::new(), callback: Some(cb) };
        // CArc::Open
        let filled = arc.read_block(None)?;
        self.error = arc.error;
        if !filled {
            return Err(SzError::NotArchive);
        }
        let bs = arc.block_size;
        if !self.header.parse(&arc.block[..bs]) {
            return Err(SzError::NotArchive);
        }
        self.is_arc = true;
        let mut ext = ExtendedInfo::default();
        arc.skip_extended_headers(&mut ext)?;
        self.ext_info = ext;

        self.phy_size = arc.processed;
        if self.header.archive_size != 0 {
            self.phy_size = self.header.archive_size as u64 + self.header.secur_size as u64;
        }

        loop {
            let mut item = Item::default();
            arc.error = ErrorType::Ok;
            // GetNextItem
            let mut filled = arc.read_block(None)?;
            if filled {
                filled = false;
                let bs = arc.block_size;
                if !item.parse(&arc.block[..bs]) {
                    arc.error = ErrorType::Corrupted;
                } else {
                    let mut ext = ExtendedInfo::default();
                    arc.skip_extended_headers(&mut ext)?;
                    item.extended_info = ext;
                    filled = true;
                }
            }
            if arc.error != ErrorType::Ok {
                break;
            }
            if !filled {
                if self.header.archive_size == 0 {
                    self.phy_size = arc.processed;
                }
                break;
            }
            item.data_position = arc.processed;
            let pos = item.data_position + item.pack_size as u64;
            self.items.push(item);
            if self.header.archive_size == 0 {
                self.phy_size = pos;
            }
            if pos > end_pos {
                arc.error = ErrorType::UnexpectedEnd;
                break;
            }
            arc.num_files = self.items.len() as u64;
            arc.processed = pos;
            if self.items.len() & 0xFF == 0 {
                cb.open_set_completed(Some(arc.num_files), Some(arc.processed))?;
            }
        }
        self.error = arc.error;
        Ok(())
    }

    fn extract_item(&self, index: u32, test: bool, cb: &dyn ExtractCallback, total_unpacked: u64) -> Result<()> {
        let item = &self.items[index as usize];
        let ask_mode = if test { AskMode::Test } else { AskMode::Extract };
        let real_out = cb.get_stream(index, ask_mode)?;
        if item.is_dir() {
            cb.prepare(index, ask_mode)?;
            drop(real_out);
            return cb.set_operation_result(index, OpResult::Ok, false);
        }
        if !test && real_out.is_none() {
            return Ok(());
        }
        cb.prepare(index, ask_mode)?;
        let stream = self.stream.as_ref().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
        let mut out = OutStreamWithCrc::new(real_out, true);
        let mut input = BufReader::with_capacity(
            1 << 16,
            LimitedReader::new(InStreamReader::at(stream.clone(), item.data_position), item.pack_size as u64),
        );
        let progress = LocalProgress { cb, base_out: total_unpacked };
        let mut op_res = OpResult::Ok;
        let mut result: Result<bool> = Ok(true);
        if item.is_encrypted() {
            op_res = OpResult::UnsupportedMethod;
        } else {
            match item.method {
                method::STORED => {
                    result = sz_core::stream::copy_with_progress(&mut input, &mut out, |n| cb.set_completed(total_unpacked + n))
                        .map(|n| n == item.pack_size as u64);
                }
                method::COMPRESSED_1A | method::COMPRESSED_1B | method::COMPRESSED_1C => {
                    let mut d = sz_implode::LzhDecoder::new();
                    d.set_dict_size(sz_implode::ARJ_LZH_DICT_SIZE);
                    result =
                        d.code(&mut input, &mut out, item.size, Some(&progress)).map(|_| d.input_processed_size() == item.pack_size as u64);
                }
                method::COMPRESSED_2 => {
                    let mut d = sz_implode::ArjDecoder::new();
                    result =
                        d.code(&mut input, &mut out, item.size, Some(&progress)).map(|_| d.input_processed_size() == item.pack_size as u64);
                }
                _ => op_res = OpResult::UnsupportedMethod,
            }
        }
        if op_res == OpResult::Ok {
            match result {
                Ok(true) => {
                    op_res = if out.crc() == item.file_crc { OpResult::Ok } else { OpResult::CrcError };
                }
                Ok(false) | Err(SzError::Data(_)) | Err(SzError::UnexpectedEnd) => op_res = OpResult::DataError,
                Err(e) => return Err(e),
            }
        }
        if let Some(mut w) = out.release_stream() {
            w.flush()?;
        }
        cb.set_operation_result(index, op_res, item.is_encrypted())
    }
}

impl InArchive for ArjHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        self.open2(&stream, cb)?;
        self.stream = Some(stream);
        Ok(())
    }

    fn close(&mut self) {
        self.is_arc = false;
        self.error = ErrorType::Ok;
        self.ext_info = ExtendedInfo::default();
        self.header = ArcHeader::default();
        self.phy_size = 0;
        self.items.clear();
        self.stream = None;
    }

    fn num_items(&self) -> u32 {
        self.items.len() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let item = self.items.get(index as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
        Ok(match prop {
            PropId::Path => PropValue::Str(crate::common::item_name_utils::get_os_path(&multi_byte_to_unicode(&item.name))),
            PropId::IsDir => PropValue::Bool(item.is_dir()),
            PropId::Size => PropValue::U32(item.size),
            PropId::PackSize => PropValue::U32(item.pack_size),
            PropId::Position if item.is_split_before() || item.is_split_after() => PropValue::U64(item.split_pos as u64),
            PropId::Attrib => PropValue::U32(item.win_attrib()),
            PropId::Encrypted => PropValue::Bool(item.is_encrypted()),
            PropId::Crc => PropValue::U32(item.file_crc),
            PropId::Method => PropValue::U32(item.method as u32),
            PropId::HostOS => host_os_prop(item.host_os),
            PropId::MTime => set_time(item.mtime),
            PropId::Comment => unicode_prop(&item.comment),
            PropId::Characts => item.extended_info.to_prop(),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::PhySize => PropValue::U64(self.phy_size),
            PropId::Name => unicode_prop(&self.header.name),
            PropId::CTime => set_time(self.header.ctime),
            PropId::MTime => set_time(self.header.mtime),
            PropId::HostOS => {
                if self.is_arc {
                    host_os_prop(self.header.host_os)
                } else {
                    PropValue::Empty
                }
            }
            PropId::Comment => unicode_prop(&self.header.comment),
            PropId::ErrorFlags => {
                let mut v = 0;
                if !self.is_arc {
                    v |= error_flags::IS_NOT_ARC;
                }
                match self.error {
                    ErrorType::UnexpectedEnd => v |= error_flags::UNEXPECTED_END,
                    ErrorType::Corrupted => v |= error_flags::HEADERS_ERROR,
                    ErrorType::Ok => {}
                }
                PropValue::U32(v)
            }
            PropId::Characts => self.ext_info.to_prop(),
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        ARC_PROPS
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let all: Vec<u32>;
        let indices: &[u32] = match indices {
            Some(i) => i,
            None => {
                all = (0..self.items.len() as u32).collect();
                &all
            }
        };
        if indices.is_empty() {
            return Ok(());
        }
        let mut total = 0u64;
        for &i in indices {
            let item = self.items.get(i as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
            total += item.size as u64;
        }
        cb.set_total(total);
        let mut total_unpacked = 0u64;
        for &index in indices {
            cb.set_completed(total_unpacked)?;
            self.extract_item(index, test, cb, total_unpacked)?;
            let item = &self.items[index as usize];
            if !item.is_dir() {
                total_unpacked += item.size as u64;
            }
        }
        cb.set_completed(total_unpacked)
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        let item = self.items.get(index as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
        // 7-Zip's ARJ handler has no IInArchiveGetStream; stored items are still exposed for
        // nested opening without a temporary file.
        if item.method != method::STORED || item.is_encrypted() || item.is_dir() || item.size != item.pack_size {
            return Ok(None);
        }
        let Some(s) = &self.stream else { return Ok(None) };
        Ok(Some(Arc::new(sz_core::stream::SubInStream::new(s.clone(), item.data_position, item.pack_size as u64))))
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(ArjHandler::new())
}

/// REGISTER_ARC_I("Arj", "arj", NULL, 4, k_Signature, 0, 0, IsArc_Arj).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "Arj",
        ext: "arj",
        add_ext: "",
        id: 4,
        signatures: &[&[SIG0, SIG1]],
        signature_offset: 0,
        flags: 0,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: Some(is_arc_arj),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dos_time() {
        // 2024-05-06 07:08:10
        let dos = (44u32 << 25) | (5 << 21) | (6 << 16) | (7 << 11) | (8 << 5) | 5;
        let t = dos_time_to_file_time(dos).unwrap();
        let ft = FileTime::new(t);
        assert_eq!(ft.to_unix().0, 1_714_979_290);
        assert!(dos_time_to_file_time(0).is_none());
    }

    #[test]
    fn is_arc() {
        assert_eq!(is_arc_arj(&[0x60, 0xEA]), IsArcResult::NeedMoreInput);
        assert_eq!(is_arc_arj(&[0u8; 40]), IsArcResult::No);
    }
}
