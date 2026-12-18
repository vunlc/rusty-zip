//! Port of 7z2606-src/CPP/7zip/Archive/Zip/ZipIn.{h,cpp}: locating and parsing the zip
//! headers (local headers, central directory, ECD / Zip64 ECD, data descriptors), SFX stub
//! detection, multi-volume (.zip/.z01 and .zip.001) handling.
//!
//! The archive streams are positional (`InStream::read_at`), so 7-Zip's
//! `Stream->Seek/Read` pair becomes an explicit `stream_pos`. Item data is later read through
//! `item_data_stream()` with positional reads, which lets several threads extract at once.

use super::header::{
    CENTRAL_HEADER_SIZE, DATA_DESCRIPTOR_SIZE64, ECD_SIZE, ECD64_FULL_SIZE, ECD64_LOCATOR_SIZE, ECD64_MAIN_SIZE, LOCAL_HEADER_SIZE,
    MARKER_SIZE, extra_id, flags, host_os, method, signature,
};
use super::item::{ExtraBlock, ExtraSubBlock, Item};
use std::io;
use std::sync::Arc;
use sz_core::util::{get_u16, get_u32, get_u64};
use sz_core::{InStream, InStreamRef, IsArcResult, OpenCallback, SzError};

/// Internal result: `False` = S_FALSE, `UnexpectEnd` = CUnexpectEnd exception,
/// `Err` = any other HRESULT / CSystemException.
#[derive(Debug)]
pub(crate) enum E {
    False,
    UnexpectEnd,
    Err(SzError),
}

impl From<SzError> for E {
    fn from(e: SzError) -> Self {
        E::Err(e)
    }
}
impl From<io::Error> for E {
    fn from(e: io::Error) -> Self {
        E::Err(SzError::from(e))
    }
}

pub(crate) type R<T> = std::result::Result<T, E>;

const SEQ_BUFFER_SIZE: usize = 1 << 17;

fn is_32_max(v: u64) -> bool {
    v == 0xFFFF_FFFF
}
fn is_16_max(v: u64) -> bool {
    v == 0xFFFF
}

/// CEcd.
#[derive(Debug, Clone, Copy, Default)]
struct Ecd {
    this_disk: u16,
    cd_disk: u16,
    num_entries_in_this_disk: u16,
    num_entries: u16,
    size: u32,
    offset: u32,
    comment_size: u16,
}

impl Ecd {
    /// (p) doesn't include signature.
    fn parse(p: &[u8]) -> Ecd {
        Ecd {
            this_disk: get_u16(p, 0),
            cd_disk: get_u16(p, 2),
            num_entries_in_this_disk: get_u16(p, 4),
            num_entries: get_u16(p, 6),
            size: get_u32(p, 8),
            offset: get_u32(p, 12),
            comment_size: get_u16(p, 16),
        }
    }
    fn is_empty_arc(&self) -> bool {
        self.this_disk == 0
            && self.cd_disk == 0
            && self.num_entries_in_this_disk == 0
            && self.num_entries == 0
            && self.size == 0
            && self.offset == 0
    }
}

/// CCdInfo.
#[derive(Debug, Clone, Copy, Default)]
pub struct CdInfo {
    pub is_from_ecd64: bool,
    pub comment_size: u16,
    pub version_made: u16,
    pub version_need_extract: u16,
    pub this_disk: u32,
    pub cd_disk: u32,
    pub num_entries_in_this_disk: u64,
    pub num_entries: u64,
    pub size: u64,
    pub offset: u64,
}

impl CdInfo {
    /// (p) includes signature.
    fn parse_ecd32(&mut self, p: &[u8]) {
        self.is_from_ecd64 = false;
        let p = &p[4..];
        self.this_disk = get_u16(p, 0) as u32;
        self.cd_disk = get_u16(p, 2) as u32;
        self.num_entries_in_this_disk = get_u16(p, 4) as u64;
        self.num_entries = get_u16(p, 6) as u64;
        self.size = get_u32(p, 8) as u64;
        self.offset = get_u32(p, 12) as u64;
        self.comment_size = get_u16(p, 16);
    }
    /// (p) excludes signature.
    fn parse_ecd64e(&mut self, p: &[u8]) {
        self.is_from_ecd64 = true;
        self.version_made = get_u16(p, 0);
        self.version_need_extract = get_u16(p, 2);
        self.this_disk = get_u32(p, 4);
        self.cd_disk = get_u32(p, 8);
        self.num_entries_in_this_disk = get_u64(p, 12);
        self.num_entries = get_u64(p, 20);
        self.size = get_u64(p, 28);
        self.offset = get_u64(p, 36);
    }
    fn are_overflow_values(&self) -> bool {
        self.size >= 1 << 63 || self.offset >= 1 << 63 || self.offset.wrapping_add(self.size) >= 1 << 63
    }
    fn is_empty_arc(&self) -> bool {
        self.this_disk == 0
            && self.cd_disk == 0
            && self.num_entries_in_this_disk == 0
            && self.num_entries == 0
            && self.size == 0
            && self.offset == 0
    }
}

/// CLocator.
#[derive(Debug, Clone, Copy, Default)]
struct Locator {
    ecd64_disk: u32,
    num_disks: u32,
    ecd64_offset: u64,
}

impl Locator {
    fn parse(p: &[u8]) -> Locator {
        Locator { ecd64_disk: get_u32(p, 0), ecd64_offset: get_u64(p, 4), num_disks: get_u32(p, 12) }
    }
    fn is_ecd64_offset_overflow(&self) -> bool {
        self.ecd64_offset >= 1 << 63
    }
    fn is_empty_arc(&self) -> bool {
        self.ecd64_disk == 0 && self.num_disks == 0 && self.ecd64_offset == 0
    }
}

/// CInArchiveInfo.
#[derive(Debug, Clone, Default)]
pub struct InArchiveInfo {
    /// Base offset of start of archive in stream (can be negative if the stub is missing).
    pub base: i64,
    pub marker_pos: u64,
    pub marker_pos2: u64,
    pub finish_pos: u64,
    pub file_end_pos: u64,
    pub first_item_relat_offset: u64,
    pub marker_vol_index: i32,
    pub cd_was_read: bool,
    pub is_span_mode: bool,
    pub there_is_tail: bool,
    pub comment: Vec<u8>,
}

impl InArchiveInfo {
    fn clear(&mut self) {
        *self = InArchiveInfo { marker_vol_index: -1, ..Default::default() };
    }
}

/// CVols::CSubStreamInfo.
#[derive(Clone, Default)]
pub struct SubStreamInfo {
    pub stream: Option<InStreamRef>,
    pub size: u64,
}

/// CVols.
#[derive(Clone, Default)]
pub struct Vols {
    pub streams: Vec<SubStreamInfo>,
    /// -1 for StartStream, -2 for ZipStream at multivol detection, >= 0 volume index.
    pub stream_index: i32,
    pub disable_vols_search: bool,
    pub start_is_exe: bool,
    pub start_is_z: bool,
    pub start_is_zip: bool,
    pub is_upper_case: bool,
    pub missing_zip: bool,
    pub ecd_was_read: bool,
    pub start_vol_index: i32,
    pub start_parsing_vol: i32,
    pub num_vols: u32,
    pub end_vol_index: i32,
    pub base_name: String,
    pub missing_name: String,
    pub zip_stream: Option<InStreamRef>,
    pub ecd: CdInfo,
    pub total_bytes_size: u64,
}

impl Vols {
    fn clear_refs(&mut self) {
        self.streams.clear();
        self.zip_stream = None;
        self.total_bytes_size = 0;
    }
    fn clear(&mut self) {
        let ecd = self.ecd;
        *self = Vols { stream_index: -1, start_vol_index: -1, end_vol_index: -1, ecd, ..Default::default() };
    }
}

/// Concatenation of all volumes; missing volumes make reads in them fail.
/// Replaces CVolStream (sequential reading across volumes) with positional access.
struct VolsInStream {
    parts: Vec<(u64, Option<InStreamRef>, u64)>, // (start, stream, size)
    total: u64,
}

impl InStream for VolsInStream {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || pos >= self.total {
            return Ok(0);
        }
        let i = match self.parts.binary_search_by(|p| p.0.cmp(&pos)) {
            Ok(i) => i,
            Err(i) => i - 1,
        };
        let mut i = i;
        while i < self.parts.len() {
            let (start, s, size) = &self.parts[i];
            let local = pos - start;
            if local < *size {
                let Some(s) = s else {
                    return Err(io::Error::from(SzError::UnexpectedEnd));
                };
                let n = (buf.len() as u64).min(size - local) as usize;
                return s.read_at(local, &mut buf[..n]);
            }
            i += 1;
        }
        Ok(0)
    }
    fn size(&self) -> io::Result<u64> {
        Ok(self.total)
    }
}

/// Source of header bytes for the shared header parsers (the buffered archive cursor while
/// opening, or a byte slice when re-reading a local header for extraction).
pub(crate) trait HeaderReader {
    fn safe_read(&mut self, buf: &mut [u8]) -> R<()>;
    fn skip(&mut self, num: usize) -> R<()> {
        let mut buf = [0u8; 1 << 10];
        let mut num = num;
        while num != 0 {
            let step = num.min(buf.len());
            self.safe_read(&mut buf[..step])?;
            num -= step;
        }
        Ok(())
    }
    fn read_u32(&mut self) -> R<u32> {
        let mut b = [0u8; 4];
        self.safe_read(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn read_u64(&mut self) -> R<u64> {
        let mut b = [0u8; 8];
        self.safe_read(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn read_buffer(&mut self, size: usize) -> R<Vec<u8>> {
        let mut v = vec![0u8; size];
        if size != 0 {
            self.safe_read(&mut v)?;
        }
        Ok(v)
    }
    fn set_headers_warning(&mut self) {}
    fn set_extra_minor_error(&mut self) {}
}

/// Slice-backed header reader.
pub(crate) struct SliceReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        SliceReader { data, pos: 0 }
    }
}

impl HeaderReader for SliceReader<'_> {
    fn safe_read(&mut self, buf: &mut [u8]) -> R<()> {
        if self.data.len() - self.pos < buf.len() {
            self.pos = self.data.len();
            return Err(E::UnexpectEnd);
        }
        buf.copy_from_slice(&self.data[self.pos..self.pos + buf.len()]);
        self.pos += buf.len();
        Ok(())
    }
    fn skip(&mut self, num: usize) -> R<()> {
        if self.data.len() - self.pos < num {
            self.pos = self.data.len();
            return Err(E::UnexpectEnd);
        }
        self.pos += num;
        Ok(())
    }
}

/// ReadFileName: returns (name truncated at the first NUL, ok) where `ok` means there are
/// no NULs except at the tail.
fn read_file_name<H: HeaderReader + ?Sized>(r: &mut H, size: usize) -> R<(Vec<u8>, bool)> {
    if size == 0 {
        return Ok((Vec::new(), true));
    }
    let buf = r.read_buffer(size)?;
    let mut i = size;
    while i > 0 && buf[i - 1] == 0 {
        i -= 1;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(size);
    let ok = len == i;
    let mut buf = buf;
    buf.truncate(len);
    Ok((buf, ok))
}

/// ReadExtra. `cd` = (LocalHeaderPos, Disk) of the central directory item, if reading a CD item.
fn read_extra<H: HeaderReader + ?Sized>(
    r: &mut H,
    item_name: &[u8],
    mut extra_size: usize,
    extra: &mut ExtraBlock,
    unpack_size: &mut u64,
    pack_size: &mut u64,
    mut cd: Option<(&mut u64, &mut u32)>,
) -> R<bool> {
    extra.clear();
    while extra_size >= 4 {
        let pair = r.read_u32()?;
        let id = pair & 0xFFFF;
        let mut size = (pair >> 16) as usize;
        extra_size -= 4;
        if size > extra_size {
            r.set_headers_warning();
            extra.error = true;
            r.skip(extra_size)?;
            return Ok(false);
        }
        extra_size -= size;
        if id == extra_id::ZIP64 {
            extra.is_zip64 = true;
            let mut is_ok = true;
            if cd.is_none() && size == 16 && !is_32_max(*unpack_size) && !is_32_max(*pack_size) {
                // Win10 Explorer writes Zip64 extra without 0xFFFFFFFF in 32-bit fields.
                if r.read_u64()? != *unpack_size {
                    is_ok = false;
                }
                if r.read_u64()? != *pack_size {
                    is_ok = false;
                }
                size = 0;
            } else {
                if is_32_max(*unpack_size) {
                    if size < 8 {
                        is_ok = false;
                    } else {
                        size -= 8;
                        *unpack_size = r.read_u64()?;
                    }
                }
                if is_ok && is_32_max(*pack_size) {
                    if size < 8 {
                        is_ok = false;
                    } else {
                        size -= 8;
                        *pack_size = r.read_u64()?;
                    }
                }
                if let Some((lhp, disk)) = cd.as_mut() {
                    if is_ok && is_32_max(**lhp) {
                        if size < 8 {
                            is_ok = false;
                        } else {
                            size -= 8;
                            **lhp = r.read_u64()?;
                        }
                    }
                    if is_ok && is_16_max(**disk as u64) {
                        if size < 4 {
                            is_ok = false;
                        } else {
                            size -= 4;
                            **disk = r.read_u32()?;
                        }
                    }
                }
            }
            if !is_ok || size != 0 {
                r.set_headers_warning();
                extra.error = true;
                extra.is_zip64_error = true;
            }
            r.skip(size)?;
        } else {
            let data = r.read_buffer(size)?;
            let sb = ExtraSubBlock { id, data };
            if id == extra_id::IZ_UNICODE_NAME && !sb.check_iz_unicode(item_name) {
                extra.error = true;
            }
            extra.sub_blocks.push(sb);
        }
    }
    if extra_size != 0 {
        r.set_extra_minor_error();
        extra.minor_error = true;
        r.skip(extra_size)?;
    }
    Ok(true)
}

fn check_dos_time(dos_time: u32) -> bool {
    if dos_time == 0 {
        return true;
    }
    let month = (dos_time >> 21) & 0xF;
    let day = (dos_time >> 16) & 0x1F;
    let hour = (dos_time >> 11) & 0x1F;
    let min = (dos_time >> 5) & 0x3F;
    let sec = (dos_time & 0x1F) * 2;
    !(!(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 59)
}

/// ReadLocalItem (signature already read). `disk` is the current volume index.
fn read_local_item<H: HeaderReader + ?Sized>(r: &mut H, item: &mut Item, disk: u32) -> R<bool> {
    item.disk = disk;
    const PURE: usize = LOCAL_HEADER_SIZE - 4;
    let mut p = [0u8; PURE];
    r.safe_read(&mut p)?;
    if p.iter().all(|&b| b == 0) {
        return Ok(false);
    }
    item.extract_version.version = p[0];
    item.extract_version.host_os = p[1];
    item.flags = get_u16(&p, 2);
    item.method = get_u16(&p, 4);
    item.time = get_u32(&p, 6);
    item.crc = get_u32(&p, 10);
    item.pack_size = get_u32(&p, 14) as u64;
    item.size = get_u32(&p, 18) as u64;
    let name_size = get_u16(&p, 22) as usize;
    let extra_size = get_u16(&p, 24) as usize;
    let (name, is_ok_name) = read_file_name(r, name_size)?;
    item.name = name;
    item.local_full_header_size = (LOCAL_HEADER_SIZE + name_size + extra_size) as u32;
    item.descriptor_was_read = false;
    if extra_size > 0 {
        let name = item.name.clone();
        let mut size = item.size;
        let mut pack = item.pack_size;
        let mut extra = std::mem::take(&mut item.local_extra);
        let res = read_extra(r, &name, extra_size, &mut extra, &mut size, &mut pack, None);
        item.local_extra = extra;
        item.size = size;
        item.pack_size = pack;
        res?;
    }
    if !check_dos_time(item.time) {
        r.set_headers_warning();
    }
    if item.name.len() != name_size {
        if !is_ok_name {
            return Ok(false);
        }
        r.set_headers_warning();
    }
    Ok(true)
}

/// ReadCdItem (signature already read).
fn read_cd_item<H: HeaderReader + ?Sized>(r: &mut H, item: &mut Item) -> R<()> {
    item.from_central = true;
    let mut p = [0u8; CENTRAL_HEADER_SIZE - 4];
    r.safe_read(&mut p)?;
    item.made_by_version.version = p[0];
    item.made_by_version.host_os = p[1];
    item.extract_version.version = p[2];
    item.extract_version.host_os = p[3];
    item.flags = get_u16(&p, 4);
    item.method = get_u16(&p, 6);
    item.time = get_u32(&p, 8);
    item.crc = get_u32(&p, 12);
    item.pack_size = get_u32(&p, 16) as u64;
    item.size = get_u32(&p, 20) as u64;
    let name_size = get_u16(&p, 24) as usize;
    let extra_size = get_u16(&p, 26) as usize;
    let comment_size = get_u16(&p, 28) as usize;
    item.disk = get_u16(&p, 30) as u32;
    item.internal_attrib = get_u16(&p, 32);
    item.external_attrib = get_u32(&p, 34);
    item.local_header_pos = get_u32(&p, 38) as u64;
    item.name = read_file_name(r, name_size)?.0;
    if extra_size > 0 {
        let name = item.name.clone();
        let mut extra = std::mem::take(&mut item.central_extra);
        let mut size = item.size;
        let mut pack = item.pack_size;
        let mut lhp = item.local_header_pos;
        let mut disk = item.disk;
        let res = read_extra(r, &name, extra_size, &mut extra, &mut size, &mut pack, Some((&mut lhp, &mut disk)));
        item.central_extra = extra;
        item.size = size;
        item.pack_size = pack;
        item.local_header_pos = lhp;
        item.disk = disk;
        res?;
    }
    item.comment = r.read_buffer(comment_size)?;
    Ok(())
}

/// FlagsAreSame.
fn flags_are_same(i1: &Item, i2_cd: &Item) -> bool {
    if i1.method != i2_cd.method {
        return false;
    }
    let mut mask = (i1.flags ^ i2_cd.flags) as u32;
    if mask == 0 {
        return true;
    }
    match i1.method {
        method::DEFLATE => mask &= 0x7FF9,
        m => {
            if m <= method::IMPLODE {
                mask &= 0x7FFF;
            }
        }
    }
    if mask & flags::UTF8 as u32 != 0 && ((i1.name.is_ascii() && i2_cd.name.is_ascii()) || (i2_cd.flags & flags::UTF8) != 0) {
        mask &= !(flags::UTF8 as u32);
    }
    mask &= !(flags::DESCRIPTOR_USED_MASK as u32);
    mask == 0
}

fn are_equal_paths_ignore_slashes(s1: &[u8], s2: &[u8]) -> bool {
    if s1.len() != s2.len() {
        return false;
    }
    s1.iter().zip(s2).all(|(&a, &b)| {
        let a = if a == b'\\' { b'/' } else { a };
        let b = if b == b'\\' { b'/' } else { b };
        a == b
    })
}

/// AreItemsEqual.
fn are_items_equal(local: &Item, cd: &Item) -> bool {
    if !flags_are_same(local, cd) {
        return false;
    }
    if !local.has_descriptor() && (cd.pack_size != local.pack_size || cd.size != local.size || (cd.crc != local.crc && cd.crc != 0)) {
        return false;
    }
    if cd.name != local.name {
        let h = cd.get_host_os();
        if (h == host_os::FAT || h == host_os::NTFS) && !are_equal_paths_ignore_slashes(&cd.name, &local.name) {
            // pkzip 2.50 uses DOS encoding in central dir and WIN encoding in local header.
            if h != host_os::FAT || cd.made_by_version.version < 25 || cd.made_by_version.version > 40 {
                return false;
            }
        }
    }
    true
}

fn find_item(items: &[Item], item: &Item) -> Option<usize> {
    let (mut left, mut right) = (0usize, items.len());
    loop {
        if left >= right {
            return None;
        }
        let index = (left + right) / 2;
        let i2 = &items[index];
        if item.disk < i2.disk {
            right = index;
        } else if item.disk > i2.disk {
            left = index + 1;
        } else if item.local_header_pos == i2.local_header_pos {
            return Some(index);
        } else if item.local_header_pos < i2.local_header_pos {
            right = index;
        } else {
            left = index + 1;
        }
    }
}

fn is_strange_item(item: &Item) -> bool {
    item.name.len() > (1 << 14) || item.method > (1 << 8)
}

/// FindPK_4: may access data up to and including `limit + 3`.
fn find_pk4(b: &[u8], mut p: usize, limit: usize) -> usize {
    loop {
        if p >= limit {
            return limit;
        }
        let c = b[p + 1];
        if c == 0x4B {
            if b[p] == 0x50 {
                return p;
            }
            p += 1;
            continue;
        }
        if c == 0x50 {
            if b[p + 2] == 0x4B {
                return p + 1;
            }
            p += 2;
            continue;
        }
        let c = b[p + 3];
        p += 4;
        if c == 0x4B {
            if b[p - 2] == 0x50 {
                return p - 2;
            }
            p -= 1;
            continue;
        }
        if c == 0x50 && b[p] == 0x4B {
            return p - 1;
        }
    }
}

/// IsArc_Zip.
pub fn is_arc_zip(p: &[u8]) -> IsArcResult {
    let mut size = p.len();
    if size < 8 {
        return IsArcResult::NeedMoreInput;
    }
    if p[0] != b'P' {
        return IsArcResult::No;
    }
    let mut p = p;
    let sig = get_u32(p, 0);
    if sig == signature::NO_SPAN || sig == signature::SPAN {
        p = &p[4..];
        size -= 4;
    }
    let sig = get_u32(p, 0);
    if sig == signature::ECD64 {
        if size < ECD64_FULL_SIZE {
            return IsArcResult::NeedMoreInput;
        }
        let record_size = get_u64(p, 4);
        if record_size < ECD64_MAIN_SIZE as u64 || record_size > ECD64_MAIN_SIZE as u64 + (1 << 20) {
            return IsArcResult::No;
        }
        let mut cd = CdInfo::default();
        cd.parse_ecd64e(&p[12..]);
        return if cd.is_empty_arc() { IsArcResult::Yes } else { IsArcResult::No };
    }
    if sig == signature::ECD {
        if size < ECD_SIZE {
            return IsArcResult::NeedMoreInput;
        }
        let ecd = Ecd::parse(&p[4..]);
        return if ecd.is_empty_arc() { IsArcResult::Yes } else { IsArcResult::No };
    }
    if sig != signature::LOCAL_FILE_HEADER {
        return IsArcResult::No;
    }
    if size < LOCAL_HEADER_SIZE {
        return IsArcResult::NeedMoreInput;
    }
    if p[4..LOCAL_HEADER_SIZE].iter().all(|&b| b == 0) {
        return IsArcResult::NeedMoreInput;
    }
    let name_size = get_u16(p, 4 + 22) as usize;
    let mut extra_size = get_u16(p, 4 + 24) as usize;
    let extra_offset = LOCAL_HEADER_SIZE + name_size;
    {
        let rem = (size - LOCAL_HEADER_SIZE).min(name_size);
        let p2 = &p[LOCAL_HEADER_SIZE..LOCAL_HEADER_SIZE + rem];
        if let Some(i) = p2.iter().position(|&c| c == 0) {
            // we support some "bad" zip archives that contain zeros after name
            if p2[i + 1..].iter().any(|&c| c != 0) {
                return IsArcResult::No;
            }
        }
    }
    if size < extra_offset {
        return IsArcResult::NeedMoreInput;
    }
    if extra_size > 0 {
        let mut q = extra_offset;
        size -= extra_offset;
        while extra_size != 0 {
            if extra_size < 4 {
                // 7-Zip before 9.31 created incorrect WzAES Extra in folder's local headers.
                return IsArcResult::Yes;
            }
            if size < 4 {
                return IsArcResult::NeedMoreInput;
            }
            let data_size = get_u16(p, q + 2) as usize;
            size -= 4;
            extra_size -= 4;
            q += 4;
            if data_size > extra_size {
                if name_size == 0 || name_size > (1 << 9) || extra_size > (1 << 9) {
                    return IsArcResult::No;
                }
                return IsArcResult::Yes;
            }
            if data_size > size {
                return IsArcResult::NeedMoreInput;
            }
            size -= data_size;
            extra_size -= data_size;
            q += data_size;
        }
    }
    IsArcResult::Yes
}

fn is_arc_zip_2(p: &[u8], is_final: bool) -> IsArcResult {
    let r = is_arc_zip(p);
    if r == IsArcResult::NeedMoreInput && is_final { IsArcResult::No } else { r }
}

/// CInArchive.
pub struct ZipInArchive {
    buffer: Vec<u8>,
    buf_pos: usize,
    buf_cached: usize,
    stream_pos: u64,
    cnt: u64,
    in_buf_mode: bool,
    is_arc_open: bool,
    can_start_new_vol: bool,
    signature: u32,
    stream_ref: Option<InStreamRef>,
    stream: Option<InStreamRef>,
    start_stream: Option<InStreamRef>,
    /// Concatenated volumes (multivol) used for item data access.
    vols_stream: Option<(InStreamRef, Vec<u64>)>,

    pub arc_info: InArchiveInfo,
    pub is_arc: bool,
    pub is_zip64: bool,
    pub is_apk: bool,
    pub is_cd_unsorted: bool,
    pub headers_error: bool,
    pub headers_warning: bool,
    pub extra_minor_error: bool,
    pub unexpected_end: bool,
    pub locals_were_read: bool,
    pub locals_center_merged: bool,
    pub no_central_dir: bool,
    pub overflow32bit: bool,
    pub cd_num_entries_overflow_16bit: bool,
    pub marker_is_found: bool,
    pub marker_is_safe: bool,
    pub is_multi_vol: bool,
    pub use_disk_in_single_vol: bool,
    pub ecd_vol_index: u32,
    pub vols: Vols,
    pub force_read_locals_mode: bool,
    pub disable_vols_read: bool,
    pub disable_find_marker: bool,
}

impl Default for ZipInArchive {
    fn default() -> Self {
        let mut a = ZipInArchive {
            buffer: Vec::new(),
            buf_pos: 0,
            buf_cached: 0,
            stream_pos: 0,
            cnt: 0,
            in_buf_mode: false,
            is_arc_open: false,
            can_start_new_vol: false,
            signature: 0,
            stream_ref: None,
            stream: None,
            start_stream: None,
            vols_stream: None,
            arc_info: InArchiveInfo::default(),
            is_arc: false,
            is_zip64: false,
            is_apk: false,
            is_cd_unsorted: false,
            headers_error: false,
            headers_warning: false,
            extra_minor_error: false,
            unexpected_end: false,
            locals_were_read: false,
            locals_center_merged: false,
            no_central_dir: false,
            overflow32bit: false,
            cd_num_entries_overflow_16bit: false,
            marker_is_found: false,
            marker_is_safe: false,
            is_multi_vol: false,
            use_disk_in_single_vol: false,
            ecd_vol_index: 0,
            vols: Vols::default(),
            force_read_locals_mode: false,
            disable_vols_read: false,
            disable_find_marker: false,
        };
        a.close();
        a
    }
}

impl HeaderReader for ZipInArchive {
    fn safe_read(&mut self, buf: &mut [u8]) -> R<()> {
        let (processed, res) = self.read_from_cache(buf);
        res?;
        if processed != buf.len() {
            return Err(E::UnexpectEnd);
        }
        Ok(())
    }
    fn set_headers_warning(&mut self) {
        self.headers_warning = true;
    }
    fn set_extra_minor_error(&mut self) {
        self.extra_minor_error = true;
    }
}

/// Callback->SetCompleted(files, &_cnt).
fn progress(cb: Option<&dyn OpenCallback>, files: Option<u64>, bytes: u64) -> R<()> {
    if let Some(cb) = cb {
        cb.open_set_completed(files, Some(bytes))?;
    }
    Ok(())
}

impl ZipInArchive {
    pub fn get_phy_size(&self) -> u64 {
        if self.is_multi_vol { self.arc_info.finish_pos } else { (self.arc_info.finish_pos as i64).wrapping_sub(self.arc_info.base) as u64 }
    }

    pub fn get_offset(&self) -> u64 {
        if self.is_multi_vol { 0 } else { self.arc_info.base as u64 }
    }

    pub fn is_open(&self) -> bool {
        self.is_arc_open
    }

    pub fn are_there_errors(&self) -> bool {
        self.headers_error || self.unexpected_end || !self.vols.missing_name.is_empty()
    }

    pub fn is_local_offset_ok(&self, item: &Item) -> bool {
        if item.from_local {
            return true;
        }
        (self.get_offset() as i64).wrapping_add(item.local_header_pos as i64) >= 0
    }

    pub fn get_embedded_stub_size(&self) -> u64 {
        if self.arc_info.cd_was_read {
            return self.arc_info.first_item_relat_offset;
        }
        if self.is_multi_vol {
            return 0;
        }
        (self.arc_info.marker_pos2 as i64).wrapping_sub(self.arc_info.base) as u64
    }

    pub fn can_update(&self) -> bool {
        !(self.are_there_errors()
            || self.is_multi_vol
            || self.arc_info.base < 0
            || (self.arc_info.marker_pos2 as i64) < self.arc_info.base
            || self.arc_info.there_is_tail
            || self.get_embedded_stub_size() != 0
            || self.is_apk
            || self.is_cd_unsorted)
    }

    pub fn get_base_stream(&self) -> Option<&InStreamRef> {
        self.stream_ref.as_ref()
    }

    fn get_avail(&self) -> usize {
        self.buf_cached - self.buf_pos
    }
    fn init_buf(&mut self) {
        self.buf_pos = 0;
        self.buf_cached = 0;
    }
    fn disable_buf_mode(&mut self) {
        self.init_buf();
        self.in_buf_mode = false;
    }
    fn skip_lookahed(&mut self, skip: usize) {
        self.buf_pos += skip;
        self.cnt += skip as u64;
    }
    fn get_virt_stream_pos(&self) -> u64 {
        self.stream_pos - self.buf_cached as u64 + self.buf_pos as u64
    }

    /// ClearRefs.
    pub fn clear_refs(&mut self) {
        self.stream_ref = None;
        self.stream = None;
        self.start_stream = None;
        self.vols_stream = None;
        self.vols.clear();
    }

    /// Close.
    pub fn close(&mut self) {
        self.cnt = 0;
        self.disable_buf_mode();
        self.is_arc_open = false;
        self.is_arc = false;
        self.is_zip64 = false;
        self.is_apk = false;
        self.is_cd_unsorted = false;
        self.headers_error = false;
        self.headers_warning = false;
        self.extra_minor_error = false;
        self.unexpected_end = false;
        self.locals_were_read = false;
        self.locals_center_merged = false;
        self.no_central_dir = false;
        self.overflow32bit = false;
        self.cd_num_entries_overflow_16bit = false;
        self.marker_is_found = false;
        self.marker_is_safe = false;
        self.is_multi_vol = false;
        self.use_disk_in_single_vol = false;
        self.ecd_vol_index = 0;
        self.arc_info.clear();
        self.clear_refs();
    }

    fn cur_stream(&self) -> R<&InStreamRef> {
        self.stream.as_ref().ok_or(E::False)
    }

    /// Stream->Read at stream_pos into buffer[start..].
    fn stream_read_into_buffer(&mut self, start: usize) -> R<usize> {
        let s = self.cur_stream()?.clone();
        let n = loop {
            match s.read_at(self.stream_pos, &mut self.buffer[start..]) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                r => break r?,
            }
        };
        self.stream_pos += n as u64;
        Ok(n)
    }

    /// ReadStream: reads until `data` is full or EOF.
    fn stream_read_full(&mut self, data: &mut [u8]) -> R<usize> {
        let s = self.cur_stream()?.clone();
        let n = s.read_full_at(self.stream_pos, data)?;
        self.stream_pos += n as u64;
        Ok(n)
    }

    fn seek_save_pos(&mut self, offset: u64) {
        self.stream_pos = offset;
    }

    /// SeekToVol: keeps the cached region if possible.
    fn seek_to_vol(&mut self, vol_index: i32, offset: u64) -> R<()> {
        if vol_index != self.vols.stream_index {
            if self.is_multi_vol && vol_index >= 0 {
                let i = vol_index as usize;
                if i >= self.vols.streams.len() {
                    return Err(E::False);
                }
                let Some(s) = self.vols.streams[i].stream.clone() else { return Err(E::False) };
                self.stream = Some(s);
            } else if vol_index == -2 {
                let Some(s) = self.vols.zip_stream.clone() else { return Err(E::False) };
                self.stream = Some(s);
            } else {
                self.stream = self.start_stream.clone();
            }
            self.vols.stream_index = vol_index;
        } else if offset <= self.stream_pos {
            let back = self.stream_pos - offset;
            if back <= self.buf_cached as u64 {
                self.buf_pos = self.buf_cached - back as usize;
                return Ok(());
            }
        }
        self.init_buf();
        self.seek_save_pos(offset);
        Ok(())
    }

    fn allocate_buffer(&mut self, size: usize) {
        if size <= self.buffer.len() {
            return;
        }
        if self.buf_pos != self.buf_cached {
            let p = self.get_virt_stream_pos();
            self.seek_save_pos(p);
        }
        self.init_buf();
        self.buffer = vec![0u8; size];
    }

    /// ReadFromCache: reads from cache and from Stream. Returns (processed, result).
    fn read_from_cache(&mut self, data: &mut [u8]) -> (usize, R<()>) {
        let mut processed = 0usize;
        let mut off = 0usize;
        let mut size = data.len();
        loop {
            if size == 0 {
                return (processed, Ok(()));
            }
            let avail = self.get_avail();
            if avail != 0 {
                let cur = size.min(avail);
                data[off..off + cur].copy_from_slice(&self.buffer[self.buf_pos..self.buf_pos + cur]);
                off += cur;
                size -= cur;
                processed += cur;
                self.buf_pos += cur;
                self.cnt += cur as u64;
                self.can_start_new_vol = false;
                continue;
            }
            self.init_buf();
            if self.in_buf_mode {
                match self.stream_read_into_buffer(0) {
                    Ok(cur) => {
                        self.buf_pos = 0;
                        self.buf_cached = cur;
                        if cur != 0 {
                            self.can_start_new_vol = false;
                            continue;
                        }
                    }
                    Err(e) => return (processed, Err(e)),
                }
            } else {
                match self.stream_read_full(&mut data[off..off + size]) {
                    Ok(cur) => {
                        off += cur;
                        size -= cur;
                        processed += cur;
                        self.cnt += cur as u64;
                        if cur != 0 {
                            self.can_start_new_vol = false;
                            break;
                        }
                    }
                    Err(e) => return (processed, Err(e)),
                }
            }
            if !self.is_multi_vol
                || !self.can_start_new_vol
                || self.vols.stream_index < 0
                || (self.vols.stream_index as usize) + 1 >= self.vols.streams.len()
            {
                break;
            }
            let s = &self.vols.streams[self.vols.stream_index as usize + 1];
            let Some(st) = s.stream.clone() else { break };
            self.vols.stream_index += 1;
            self.stream_pos = 0;
            self.stream = Some(st);
        }
        let _ = off;
        (processed, Ok(()))
    }

    fn read_from_cache_false(&mut self, data: &mut [u8]) -> R<()> {
        let (processed, res) = self.read_from_cache(data);
        res?;
        if processed != data.len() {
            return Err(E::False);
        }
        Ok(())
    }

    /// LookAhead.
    fn look_ahead(&mut self, min_required: usize) -> R<()> {
        loop {
            let avail = self.get_avail();
            if min_required <= avail {
                return Ok(());
            }
            if self.buf_pos != 0 {
                if avail != 0 {
                    self.buffer.copy_within(self.buf_pos..self.buf_cached, 0);
                }
                self.buf_pos = 0;
                self.buf_cached = avail;
            }
            let pos = self.buf_cached;
            let processed = self.stream_read_into_buffer(pos)?;
            self.buf_cached += processed;
            if processed != 0 {
                continue;
            }
            if !self.is_multi_vol
                || !self.can_start_new_vol
                || self.vols.stream_index < 0
                || (self.vols.stream_index as usize) + 1 >= self.vols.streams.len()
            {
                return Ok(());
            }
            let s = &self.vols.streams[self.vols.stream_index as usize + 1];
            let Some(st) = s.stream.clone() else { return Ok(()) };
            self.vols.stream_index += 1;
            self.stream_pos = 0;
            self.stream = Some(st);
        }
    }

    fn read_signature(&mut self) -> R<()> {
        self.can_start_new_vol = true;
        self.signature = self.read_u32()?;
        Ok(())
    }

    fn skip64(&mut self, mut num: u64, num_files: usize, cb: Option<&dyn OpenCallback>) -> R<()> {
        if num == 0 {
            return Ok(());
        }
        loop {
            let step = num.min(1 << 24) as usize;
            self.skip(step)?;
            num -= step as u64;
            if num == 0 {
                return Ok(());
            }
            progress(cb, Some(num_files as u64), self.cnt)?;
        }
    }

    /// FindMarker.
    fn find_marker(&mut self, search_limit: Option<u64>, cb: Option<&dyn OpenCallback>) -> R<()> {
        self.arc_info.marker_pos = self.get_virt_stream_pos();
        self.arc_info.marker_pos2 = self.arc_info.marker_pos;
        self.arc_info.marker_vol_index = self.vols.stream_index;
        self.cnt = 0;
        self.can_start_new_vol = false;

        if search_limit == Some(0) {
            let mut start_buf = [0u8; MARKER_SIZE];
            self.read_from_cache_false(&mut start_buf)?;
            let marker = u32::from_le_bytes(start_buf);
            self.signature = marker;
            if marker == signature::NO_SPAN || marker == signature::SPAN {
                self.read_from_cache_false(&mut start_buf)?;
                self.signature = u32::from_le_bytes(start_buf);
            }
            if self.signature != signature::ECD && self.signature != signature::ECD64 && self.signature != signature::LOCAL_FILE_HEADER {
                return Err(E::False);
            }
            self.arc_info.marker_pos2 = self.get_virt_stream_pos() - 4;
            self.arc_info.is_span_mode = marker == signature::SPAN;
            return Ok(());
        }

        const CHECK_SIZE: usize = 1 << 16;
        const BUF_SIZE: usize = 1 << 17;
        self.allocate_buffer(BUF_SIZE);
        self.in_buf_mode = true;
        let mut progress_prev = 0u64;

        loop {
            self.look_ahead(BUF_SIZE)?;
            let avail = self.get_avail();
            let mut limit_pos;
            let is_finished = avail < BUF_SIZE;
            if is_finished {
                const MIN_ALLOWED: usize = 4;
                if avail <= MIN_ALLOWED {
                    if !self.is_multi_vol || self.vols.stream_index < 0 || (self.vols.stream_index as usize) + 1 >= self.vols.streams.len()
                    {
                        break;
                    }
                    self.skip_lookahed(avail);
                    let s = &self.vols.streams[self.vols.stream_index as usize + 1];
                    let Some(st) = s.stream.clone() else { break };
                    self.init_buf();
                    self.vols.stream_index += 1;
                    self.stream_pos = 0;
                    self.stream = Some(st);
                    continue;
                }
                limit_pos = avail - MIN_ALLOWED;
            } else {
                limit_pos = avail - CHECK_SIZE;
            }
            if let Some(sl) = search_limit {
                if self.cnt > sl {
                    break;
                }
                let rem = sl - self.cnt;
                if limit_pos as u64 > rem {
                    limit_pos = rem as usize + 1;
                }
            }
            if limit_pos == 0 {
                break;
            }
            let p_start = self.buf_pos;
            let limit = p_start + limit_pos;
            let mut p = p_start;
            loop {
                p = find_pk4(&self.buffer, p, limit);
                if p >= limit {
                    break;
                }
                let rem = (p_start + avail - p).min(CHECK_SIZE);
                let res = is_arc_zip_2(&self.buffer[p..p + rem], is_finished);
                if res != IsArcResult::No {
                    if rem < MARKER_SIZE {
                        return Err(E::False);
                    }
                    self.signature = get_u32(&self.buffer, p);
                    self.skip_lookahed(p - p_start);
                    self.arc_info.marker_vol_index = self.vols.stream_index;
                    self.arc_info.marker_pos = self.get_virt_stream_pos();
                    self.arc_info.marker_pos2 = self.arc_info.marker_pos;
                    self.skip_lookahed(4);
                    if self.signature == signature::NO_SPAN || self.signature == signature::SPAN {
                        if rem < MARKER_SIZE * 2 {
                            return Err(E::False);
                        }
                        self.arc_info.is_span_mode = self.signature == signature::SPAN;
                        self.signature = get_u32(&self.buffer, p + 4);
                        self.arc_info.marker_pos2 += 4;
                        self.skip_lookahed(4);
                    }
                    return Ok(());
                }
                p += 1;
            }
            if !self.is_multi_vol && is_finished {
                break;
            }
            self.skip_lookahed(p - p_start);
            if cb.is_some() && self.cnt - progress_prev >= (1 << 23) {
                progress_prev = self.cnt;
                progress(cb, None, self.cnt)?;
            }
        }
        Err(E::False)
    }

    /// IncreaseRealPosition.
    fn increase_real_position(&mut self, mut offset: u64, is_finished: &mut bool) -> R<()> {
        *is_finished = false;
        loop {
            let avail = self.get_avail();
            if offset <= avail as u64 {
                self.buf_pos += offset as usize;
                self.cnt += offset;
                return Ok(());
            }
            self.cnt += avail as u64;
            offset -= avail as u64;
            self.buf_cached = 0;
            self.buf_pos = 0;
            if !self.in_buf_mode {
                break;
            }
            self.can_start_new_vol = true;
            let _ = self.look_ahead(1);
            if self.get_avail() == 0 {
                return Ok(());
            }
        }
        if !self.is_multi_vol {
            self.cnt += offset;
            self.stream_pos += offset;
            return Ok(());
        }
        loop {
            if offset == 0 {
                return Ok(());
            }
            if self.vols.stream_index < 0 {
                return Err(E::False);
            }
            if self.vols.stream_index as usize >= self.vols.streams.len() {
                *is_finished = true;
                return Ok(());
            }
            {
                let s = &self.vols.streams[self.vols.stream_index as usize];
                if s.stream.is_none() {
                    *is_finished = true;
                    return Ok(());
                }
                if self.stream_pos > s.size {
                    return Err(E::False);
                }
                let rem = s.size - self.stream_pos;
                if offset <= rem {
                    self.cnt += offset;
                    self.stream_pos += offset;
                    return Ok(());
                }
                let sz = s.size;
                self.seek_save_pos(sz);
                offset -= rem;
                self.cnt += rem;
            }
            self.stream = None;
            self.stream_pos = 0;
            self.vols.stream_index += 1;
            if self.vols.stream_index as usize >= self.vols.streams.len() {
                *is_finished = true;
                return Ok(());
            }
            let s2 = &self.vols.streams[self.vols.stream_index as usize];
            let Some(st) = s2.stream.clone() else {
                *is_finished = true;
                return Ok(());
            };
            self.stream = Some(st);
            self.seek_save_pos(0);
        }
    }

    /// FindDescriptor.
    fn find_descriptor(&mut self, item: &mut Item, num_files: usize, cb: Option<&dyn OpenCallback>) -> R<()> {
        let mut packed_size = 0u64;
        let mut progress_prev = self.cnt;
        loop {
            const NEXT_SIG: usize = 4;
            let descriptor_size4 = item.get_descriptor_size() + NEXT_SIG;
            if descriptor_size4 > self.buffer.len() {
                return Err(E::Err(SzError::Other("buffer".into())));
            }
            self.can_start_new_vol = true;
            self.look_ahead(descriptor_size4)?;
            let avail = self.get_avail();
            if avail < descriptor_size4 {
                item.pack_size = packed_size + avail as u64;
                if item.method == 0 {
                    item.size = item.pack_size;
                }
                self.skip_lookahed(avail);
                return Ok(());
            }
            let p_start = self.buf_pos;
            let limit = p_start + (avail - descriptor_size4);
            let mut p = p_start;
            while p <= limit {
                p = find_pk4(&self.buffer, p, limit + 1);
                if p > limit {
                    break;
                }
                if get_u32(&self.buffer, p) != signature::DATA_DESCRIPTOR {
                    p += 1;
                    continue;
                }
                let sig = get_u32(&self.buffer, p + descriptor_size4 - NEXT_SIG);
                if sig != signature::LOCAL_FILE_HEADER && sig != signature::CENTRAL_FILE_HEADER {
                    p += 1;
                    continue;
                }
                let pack_size_cur = packed_size + (p - p_start) as u64;
                if descriptor_size4 == DATA_DESCRIPTOR_SIZE64 + NEXT_SIG {
                    let dps = get_u64(&self.buffer, p + 8);
                    if dps != pack_size_cur {
                        p += 1;
                        continue;
                    }
                    item.size = get_u64(&self.buffer, p + 16);
                } else {
                    let dps = get_u32(&self.buffer, p + 8);
                    if dps != pack_size_cur as u32 {
                        p += 1;
                        continue;
                    }
                    item.size = get_u32(&self.buffer, p + 12) as u64;
                }
                item.pack_size = pack_size_cur;
                item.descriptor_was_read = true;
                item.crc = get_u32(&self.buffer, p + 4);
                let skip = (p - p_start) + descriptor_size4 - NEXT_SIG;
                self.skip_lookahed(skip);
                return Ok(());
            }
            let skip = p - p_start;
            self.skip_lookahed(skip);
            packed_size += skip as u64;
            if cb.is_some() && self.cnt - progress_prev >= (1 << 22) {
                progress_prev = self.cnt;
                progress(cb, Some(num_files as u64), self.cnt)?;
            }
        }
    }

    /// TryEcd64.
    fn try_ecd64(&mut self, offset: u64, cd_info: &mut CdInfo) -> R<()> {
        if offset >= 1 << 63 {
            return Err(E::False);
        }
        let mut buf = [0u8; ECD64_FULL_SIZE];
        self.seek_to_vol(self.vols.stream_index, offset)?;
        self.read_from_cache_false(&mut buf)?;
        if get_u32(&buf, 0) != signature::ECD64 {
            return Err(E::False);
        }
        let main_size = get_u64(&buf, 4);
        if main_size < ECD64_MAIN_SIZE as u64 || main_size > (1 << 40) {
            return Err(E::False);
        }
        cd_info.parse_ecd64e(&buf[12..]);
        if cd_info.are_overflow_values() {
            return Err(E::False);
        }
        Ok(())
    }

    /// FindCd.
    fn find_cd(&mut self, check_offset_mode: bool) -> R<()> {
        self.init_buf();
        let end_pos = self.cur_stream()?.size()?;
        self.stream_pos = end_pos;
        const BUF_SIZE_MAX: usize = 1 << 17;
        let buf_size = if end_pos < BUF_SIZE_MAX as u64 { end_pos as usize } else { BUF_SIZE_MAX };
        if buf_size < ECD_SIZE {
            return Err(E::False);
        }
        self.allocate_buffer(BUF_SIZE_MAX);
        {
            self.seek_save_pos(end_pos - buf_size as u64);
            let s = self.cur_stream()?.clone();
            let processed = s.read_full_at(self.stream_pos, &mut self.buffer[..buf_size])?;
            self.stream_pos += processed as u64;
            self.buf_cached = processed;
            self.buf_pos = 0;
            self.cnt += processed as u64;
            if processed != buf_size {
                return Err(E::False);
            }
        }
        let mut i = buf_size - ECD_SIZE + 1;
        loop {
            // search backward for 'P'
            loop {
                if i == 0 {
                    return Err(E::False);
                }
                i -= 1;
                if self.buffer[i] == 0x50 {
                    break;
                }
            }
            if get_u32(&self.buffer, i) != signature::ECD {
                continue;
            }
            let mut cd_info = self.vols.ecd;
            cd_info.parse_ecd32(&self.buffer[i..]);
            self.vols.ecd = cd_info;

            if i >= ECD64_LOCATOR_SIZE {
                let locator_index = i - ECD64_LOCATOR_SIZE;
                if get_u32(&self.buffer, locator_index) == signature::ECD64_LOCATOR {
                    let locator = Locator::parse(&self.buffer[locator_index + 4..]);
                    let mut num_disks = locator.num_disks;
                    if num_disks == 0 {
                        num_disks = 1;
                    }
                    let this_disk = self.vols.ecd.this_disk;
                    if (this_disk == num_disks - 1 || is_16_max(this_disk as u64))
                        && locator.ecd64_disk < num_disks
                        && !locator.is_ecd64_offset_overflow()
                    {
                        if locator.ecd64_disk != this_disk && !is_16_max(this_disk as u64) {
                            return Err(E::Err(SzError::Unsupported("zip64 locator disk".into())));
                        }
                        let abs_ecd64 = (end_pos - buf_size as u64 + i as u64).wrapping_sub((ECD64_LOCATOR_SIZE + ECD64_FULL_SIZE) as u64);
                        if locator_index >= ECD64_FULL_SIZE && (check_offset_mode || abs_ecd64 == locator.ecd64_offset) {
                            let e64 = locator_index - ECD64_FULL_SIZE;
                            if get_u32(&self.buffer, e64) == signature::ECD64 && get_u64(&self.buffer, e64 + 4) == ECD64_MAIN_SIZE as u64 {
                                let mut cd = self.vols.ecd;
                                cd.parse_ecd64e(&self.buffer[e64 + 12..]);
                                self.vols.ecd = cd;
                                if cd.are_overflow_values() {
                                    return Err(E::False);
                                }
                                self.arc_info.base = abs_ecd64.wrapping_sub(locator.ecd64_offset) as i64;
                                return Ok(());
                            }
                        }
                        if abs_ecd64 != locator.ecd64_offset {
                            let mut cd = self.vols.ecd;
                            if self.try_ecd64(locator.ecd64_offset, &mut cd).is_ok() {
                                self.vols.ecd = cd;
                                self.arc_info.base = 0;
                                return Ok(());
                            }
                        }
                        if check_offset_mode
                            && self.arc_info.marker_pos != 0
                            && self.arc_info.marker_pos.wrapping_add(locator.ecd64_offset) != abs_ecd64
                        {
                            let mut cd = self.vols.ecd;
                            if self.try_ecd64(self.arc_info.marker_pos + locator.ecd64_offset, &mut cd).is_ok() {
                                self.vols.ecd = cd;
                                self.arc_info.base = self.arc_info.marker_pos as i64;
                                return Ok(());
                            }
                        }
                    }
                }
            }
            let cd = self.vols.ecd;
            if cd.cd_disk <= cd.this_disk {
                if cd.cd_disk != cd.this_disk {
                    return Ok(());
                }
                let abs_ecd_pos = end_pos - buf_size as u64 + i as u64;
                let cd_end = cd.size.wrapping_add(cd.offset);
                self.arc_info.base = 0;
                if abs_ecd_pos != cd_end {
                    self.arc_info.base = abs_ecd_pos.wrapping_sub(cd_end) as i64;
                }
                return Ok(());
            }
        }
    }

    /// TryReadCd.
    fn try_read_cd(
        &mut self,
        items: &mut Vec<Item>,
        cd_info: &CdInfo,
        cd_offset: u64,
        cd_size: u64,
        cb: Option<&dyn OpenCallback>,
    ) -> R<()> {
        items.clear();
        self.is_cd_unsorted = false;
        if (cd_offset as i64) < 0 {
            return Err(E::False);
        }
        self.seek_to_vol(if self.is_multi_vol { cd_info.cd_disk as i32 } else { -1 }, cd_offset)?;
        self.in_buf_mode = true;
        self.cnt = 0;
        if let Some(cb) = cb {
            cb.open_set_total(Some(cd_info.num_entries), if self.is_multi_vol { Some(self.vols.total_bytes_size) } else { None });
        }
        let mut num_file_expected = cd_info.num_entries;
        let mut total_files_defined = true;
        let is_correct_num_entries = cd_info.is_from_ecd64 || num_file_expected >= (1 << 16);
        while self.cnt < cd_size {
            self.can_start_new_vol = true;
            if self.read_u32()? != signature::CENTRAL_FILE_HEADER {
                return Err(E::False);
            }
            self.can_start_new_vol = false;
            let mut cd_item = Item::default();
            read_cd_item(self, &mut cd_item)?;
            if let Some(prev) = items.last()
                && !self.is_cd_unsorted
                && (cd_item.disk < prev.disk || (cd_item.disk == prev.disk && cd_item.local_header_pos < prev.local_header_pos))
            {
                self.is_cd_unsorted = true;
            }
            items.push(cd_item);
            if let Some(cbr) = cb
                && (items.len() & 0xFFF) == 0
            {
                let num_files = items.len() as u64;
                if num_files > num_file_expected && total_files_defined {
                    if is_correct_num_entries {
                        total_files_defined = false;
                    } else {
                        while num_files > num_file_expected {
                            num_file_expected += 1 << 16;
                        }
                    }
                    cbr.open_set_total(total_files_defined.then_some(num_file_expected), None);
                }
                progress(cb, Some(num_files), self.cnt)?;
            }
        }
        self.can_start_new_vol = true;
        if self.cnt == cd_size { Ok(()) } else { Err(E::False) }
    }

    /// ReadCd.
    fn read_cd(
        &mut self,
        items: &mut Vec<Item>,
        cd_disk: &mut u32,
        cd_offset: &mut u64,
        cd_size: &mut u64,
        cb: Option<&dyn OpenCallback>,
    ) -> R<()> {
        let mut check_offset_mode = true;
        if self.is_multi_vol {
            if self.vols.end_vol_index == -1 {
                return Err(E::False);
            }
            self.stream = self.vols.streams[self.vols.end_vol_index as usize].stream.clone();
            if !self.vols.start_is_zip {
                check_offset_mode = false;
            }
        } else {
            self.stream = self.start_stream.clone();
        }
        if !self.vols.ecd_was_read {
            self.find_cd(check_offset_mode)?;
        }
        let cd_info = self.vols.ecd;
        *cd_size = cd_info.size;
        *cd_offset = cd_info.offset;
        *cd_disk = cd_info.cd_disk;
        if !self.is_multi_vol && cd_info.this_disk != cd_info.cd_disk {
            return Err(E::False);
        }
        let base = if self.is_multi_vol { 0 } else { self.arc_info.base as u64 };
        let mut res = self.try_read_cd(items, &cd_info, base.wrapping_add(*cd_offset), *cd_size, cb);
        if matches!(res, Err(E::False)) && !self.is_multi_vol && base != self.arc_info.marker_pos {
            res = self.try_read_cd(items, &cd_info, self.arc_info.marker_pos + *cd_offset, *cd_size, cb);
            if res.is_ok() {
                self.arc_info.base = self.arc_info.marker_pos as i64;
            }
        }
        res
    }

    /// ReadLocals.
    fn read_locals(&mut self, items: &mut Vec<Item>, cb: Option<&dyn OpenCallback>) -> R<()> {
        items.clear();
        let mut progress_prev = self.cnt;
        if let Some(cb) = cb {
            cb.open_set_total(None, if self.is_multi_vol { Some(self.vols.total_bytes_size) } else { None });
        }
        while self.signature == signature::LOCAL_FILE_HEADER {
            let mut item = Item { local_header_pos: self.get_virt_stream_pos() - 4, ..Default::default() };
            if !self.is_multi_vol {
                item.local_header_pos = (item.local_header_pos as i64).wrapping_sub(self.arc_info.base) as u64;
            }
            let r: R<()> = (|| {
                let disk = if self.is_multi_vol && self.vols.stream_index >= 0 { self.vols.stream_index as u32 } else { 0 };
                read_local_item(self, &mut item, disk)?;
                item.from_local = true;
                let mut is_finished = false;
                if item.has_descriptor() {
                    self.find_descriptor(&mut item, items.len(), cb)?;
                    is_finished = !item.descriptor_was_read;
                } else {
                    if item.pack_size >= (1u64 << 62) {
                        return Err(E::UnexpectEnd);
                    }
                    self.increase_real_position(item.pack_size, &mut is_finished)?;
                }
                items.push(std::mem::take(&mut item));
                if is_finished {
                    return Err(E::UnexpectEnd);
                }
                self.read_signature()
            })();
            match r {
                Ok(()) => {}
                Err(E::UnexpectEnd) => {
                    if items.is_empty() || (items.len() == 1 && is_strange_item(&items[0])) {
                        return Err(E::False);
                    }
                    return Err(E::UnexpectEnd);
                }
                Err(e) => return Err(e),
            }
            if cb.is_some() && ((items.len() & 0xFF) == 0 || self.cnt - progress_prev >= (1 << 22)) {
                progress_prev = self.cnt;
                progress(cb, Some(items.len() as u64), self.cnt)?;
            }
        }
        if items.len() == 1 && self.signature != signature::CENTRAL_FILE_HEADER && is_strange_item(&items[0]) {
            return Err(E::False);
        }
        Ok(())
    }

    /// CVols::ParseArcName.
    fn parse_arc_name(&mut self, cb: &dyn OpenCallback) -> R<()> {
        let Some(full) = cb.archive_name() else { return Ok(()) };
        let name = full.rsplit('/').next().unwrap_or(&full).to_string();
        let Some(dot_pos) = name.rfind('.') else { return Ok(()) };
        let ext = &name[dot_pos + 1..];
        let base = &name[..dot_pos + 1];
        self.vols.start_vol_index = -1;
        if ext.is_empty() {
            return Ok(());
        }
        let c = ext.as_bytes()[0];
        self.vols.is_upper_case = c.is_ascii_uppercase();
        if ext.eq_ignore_ascii_case("zip") {
            self.vols.base_name = base.to_string();
            self.vols.start_is_z = true;
            self.vols.start_is_zip = true;
            return Ok(());
        } else if ext.eq_ignore_ascii_case("exe") {
            self.vols.start_is_exe = true;
            self.vols.base_name = base.to_string();
            self.vols.start_vol_index = 0;
            self.vols.disable_vols_search = true;
            return Ok(());
        } else if c == b'z' || c == b'Z' {
            if ext.len() < 3 {
                return Ok(());
            }
            let (vol_num, n) = crate::common::method_props::parse_u32_prefix(&ext[1..]);
            if n != ext.len() - 1 || !(1..=(1 << 30)).contains(&vol_num) {
                return Ok(());
            }
            self.vols.start_vol_index = (vol_num - 1) as i32;
            self.vols.base_name = base.to_string();
            self.vols.start_is_z = true;
        } else {
            return Ok(());
        }
        let vol_name = format!("{}{}", self.vols.base_name, if self.vols.is_upper_case { "ZIP" } else { "zip" });
        match cb.volume_stream(&vol_name) {
            Some(s) => self.vols.zip_stream = Some(s),
            None => {
                if self.vols.missing_name.is_empty() {
                    self.vols.missing_zip = true;
                    self.vols.missing_name = vol_name;
                }
            }
        }
        Ok(())
    }

    /// ReadVols2.
    fn read_vols2(
        &mut self,
        cb: &dyn OpenCallback,
        start: u32,
        last_disk: i32,
        zip_disk: i32,
        num_missing_vols_max: u32,
        num_missing_vols: &mut u32,
    ) -> R<()> {
        if self.vols.disable_vols_search {
            return Ok(());
        }
        *num_missing_vols = 0;
        let mut i = start;
        loop {
            if last_disk >= 0 && i >= last_disk as u32 {
                break;
            }
            if (i as usize) < self.vols.streams.len() && self.vols.streams[i as usize].stream.is_some() {
                i += 1;
                continue;
            }

            let stream: Option<InStreamRef> = if i as i32 == zip_disk {
                self.vols.zip_stream.clone()
            } else if i as i32 == self.vols.start_vol_index {
                self.start_stream.clone()
            } else {
                let v = i + 1;
                let vol_name = format!(
                    "{}{}{}{}",
                    self.vols.base_name,
                    if self.vols.is_upper_case { 'Z' } else { 'z' },
                    if v < 10 { "0" } else { "" },
                    v
                );
                let mut s = cb.volume_stream(&vol_name);
                if s.is_none() && i == 0 {
                    let exe = format!("{}{}", self.vols.base_name, if self.vols.is_upper_case { "EXE" } else { "exe" });
                    s = cb.volume_stream(&exe);
                }
                if s.is_none() {
                    if i == 1 && self.vols.start_is_exe {
                        return Ok(());
                    }
                    if self.vols.missing_name.is_empty() {
                        self.vols.missing_name = vol_name;
                    }
                    *num_missing_vols += 1;
                    if *num_missing_vols > num_missing_vols_max {
                        return Ok(());
                    }
                    if last_disk == -1 && *num_missing_vols != 0 {
                        return Ok(());
                    }
                    i += 1;
                    continue;
                }
                s
            };
            let Some(stream) = stream else {
                i += 1;
                continue;
            };
            let size = stream.size()?;
            while i as usize >= self.vols.streams.len() {
                self.vols.streams.push(SubStreamInfo::default());
            }
            self.vols.num_vols += 1;
            self.vols.total_bytes_size += size;
            self.vols.streams[i as usize] = SubStreamInfo { stream: Some(stream), size };
            if i as i32 == zip_disk {
                self.vols.end_vol_index = self.vols.streams.len() as i32 - 1;
                break;
            }
            i += 1;
        }
        Ok(())
    }

    /// ReadVols.
    fn read_vols(&mut self, cb: &dyn OpenCallback) -> R<()> {
        self.parse_arc_name(cb)?;
        if !self.vols.start_is_z && !self.vols.start_is_exe {
            return Ok(());
        }
        let mut zip_disk: i32 = -1;
        let mut cd_disk: i32 = -1;
        if self.vols.start_is_zip {
            self.vols.zip_stream = self.start_stream.clone();
        }
        if self.vols.zip_stream.is_some() {
            self.stream = self.vols.zip_stream.clone();
            if self.vols.start_is_zip {
                self.vols.stream_index = -1;
            } else {
                self.vols.stream_index = -2;
                self.init_buf();
            }
            let res = self.find_cd(true);
            match res {
                Ok(()) => {
                    let ecd = self.vols.ecd;
                    zip_disk = ecd.this_disk as i32;
                    self.vols.ecd_was_read = true;
                    if ecd.this_disk == 0 || ecd.this_disk >= (1 << 30) || ecd.this_disk < ecd.cd_disk {
                        return Ok(());
                    }
                    cd_disk = ecd.cd_disk as i32;
                    if self.vols.start_vol_index < 0 {
                        self.vols.start_vol_index = ecd.this_disk as i32;
                    } else if self.vols.start_vol_index as u32 >= ecd.this_disk {
                        return Ok(());
                    }
                    let mut nm = 0;
                    if cd_disk != zip_disk {
                        self.read_vols2(cb, cd_disk as u32, zip_disk, zip_disk, 0, &mut nm)?;
                    }
                }
                Err(E::False) => {}
                Err(e) => return Err(e),
            }
        }
        if self.vols.start_vol_index < 0 {
            return Ok(());
        }
        let mut nm = 0;
        if cd_disk != 0 {
            const NUM_MISSING_VOLS_MAX: u32 = 1 << 12;
            self.read_vols2(cb, 0, if cd_disk < 0 { -1 } else { cd_disk }, zip_disk, NUM_MISSING_VOLS_MAX, &mut nm)?;
        }
        {
            if self.vols.streams.is_empty() && self.vols.start_vol_index > (1 << 20) {
                return Ok(());
            }
            let svi = self.vols.start_vol_index as usize;
            if svi >= self.vols.streams.len() || self.vols.streams[svi].stream.is_none() {
                self.read_vols2(cb, svi as u32, zip_disk, zip_disk, 0, &mut nm)?;
            }
        }
        if self.vols.zip_stream.is_some() {
            if self.vols.streams.is_empty() && zip_disk > (1 << 10) {
                return Ok(());
            }
            if zip_disk >= 0 {
                self.read_vols2(cb, zip_disk as u32, zip_disk + 1, zip_disk, 0, &mut nm)?;
            }
        }
        if !self.vols.streams.is_empty() {
            self.is_multi_vol = true;
            let start_z = self.vols.start_vol_index;
            if start_z >= 0 && (start_z as usize) < self.vols.streams.len() {
                for i in 0..=start_z as usize {
                    if self.vols.streams[i].stream.is_none() {
                        self.vols.start_parsing_vol = start_z;
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    /// ReadHeaders.
    fn read_headers(&mut self, items: &mut Vec<Item>, cb: Option<&dyn OpenCallback>) -> R<()> {
        self.allocate_buffer(SEQ_BUFFER_SIZE);
        self.in_buf_mode = false;
        let mut res: R<()> = Ok(());
        let mut locals_were_read = false;
        let mut cd_size = 0u64;
        let mut cd_relat_offset = 0u64;
        let mut cd_disk = 0u32;
        let mut cd_abs_offset = 0u64;

        if self.force_read_locals_mode {
            self.is_arc = true;
            res = Err(E::False);
        } else if !self.marker_is_found || !self.marker_is_safe {
            self.is_arc = true;
            res = self.read_cd(items, &mut cd_disk, &mut cd_relat_offset, &mut cd_size, cb);
            match res {
                Ok(()) => self.read_signature()?,
                Err(E::False) => {}
                Err(e) => return Err(e),
            }
        } else {
            // _signature must be kLocalFileHeader or kEcd or kEcd64
            self.seek_to_vol(self.arc_info.marker_vol_index, self.arc_info.marker_pos2 + 4)?;
            self.can_start_new_vol = false;
            if self.signature == signature::ECD64 {
                self.is_zip64 = true;
                let record_size = self.read_u64()?;
                if record_size < ECD64_MAIN_SIZE as u64 || record_size >= (1 << 62) {
                    return Err(E::False);
                }
                let mut buf = [0u8; ECD64_MAIN_SIZE];
                self.safe_read(&mut buf)?;
                let mut cd = CdInfo::default();
                cd.parse_ecd64e(&buf);
                if !cd.is_empty_arc() {
                    return Err(E::False);
                }
                self.skip64(record_size - ECD64_MAIN_SIZE as u64, 0, cb)?;
                self.read_signature()?;
                if self.signature != signature::ECD64_LOCATOR {
                    return Err(E::False);
                }
                let mut buf = [0u8; ECD64_LOCATOR_SIZE - 4];
                self.safe_read(&mut buf)?;
                if !Locator::parse(&buf).is_empty_arc() {
                    return Err(E::False);
                }
                self.read_signature()?;
                if self.signature != signature::ECD {
                    return Err(E::False);
                }
            }
            if self.signature == signature::ECD {
                let mut buf = [0u8; ECD_SIZE - 4];
                self.safe_read(&mut buf)?;
                if !Ecd::parse(&buf).is_empty_arc() {
                    return Err(E::False);
                }
                self.arc_info.base = self.arc_info.marker_pos as i64;
                self.is_arc = true;
                self.seek_to_vol(self.arc_info.marker_vol_index, self.arc_info.marker_pos2)?;
                self.read_signature()?;
            } else {
                let mut first_item = Item::default();
                let disk = if self.is_multi_vol && self.vols.stream_index >= 0 { self.vols.stream_index as u32 } else { 0 };
                match read_local_item(self, &mut first_item, disk) {
                    Ok(true) => {}
                    Ok(false) | Err(E::UnexpectEnd) => return Err(E::False),
                    Err(e) => return Err(e),
                }
                self.is_arc = true;
                res = self.read_cd(items, &mut cd_disk, &mut cd_relat_offset, &mut cd_size, cb);
                if res.is_ok() {
                    res = self.read_signature();
                }
                if let Err(E::UnexpectEnd) = res {
                    res = Err(E::False);
                }
                match res {
                    Ok(()) | Err(E::False) => {}
                    Err(e) => return Err(e),
                }
                if res.is_ok() && items.is_empty() {
                    res = Err(E::False);
                }
                if res.is_ok() {
                    if (self.arc_info.marker_pos2 as i64) < self.arc_info.base {
                        res = Err(E::False);
                    } else {
                        first_item.local_header_pos = (self.arc_info.marker_pos2 as i64 - self.arc_info.base) as u64;
                        let mut index: Option<usize> = None;
                        let mut min_disk = u32::MAX;
                        let mut min_lhp = u64::MAX;
                        if !self.is_cd_unsorted {
                            index = find_item(items, &first_item);
                        } else {
                            for (i, cd_item) in items.iter().enumerate() {
                                if cd_item.disk == first_item.disk && cd_item.local_header_pos == first_item.local_header_pos {
                                    index = Some(i);
                                }
                                if i == 0 || cd_item.disk < min_disk || (cd_item.disk == min_disk && cd_item.local_header_pos < min_lhp) {
                                    min_disk = cd_item.disk;
                                    min_lhp = cd_item.local_header_pos;
                                }
                            }
                        }
                        match index {
                            None => res = Err(E::False),
                            Some(ix) if !are_items_equal(&first_item, &items[ix]) => res = Err(E::False),
                            Some(_) => {
                                self.arc_info.cd_was_read = true;
                                self.arc_info.first_item_relat_offset =
                                    if self.is_cd_unsorted { min_lhp } else { items[0].local_header_pos };
                            }
                        }
                    }
                }
            }
        }

        let mut cd_items: Vec<Item> = Vec::new();
        let mut need_set_base = false;
        let mut num_cd_items = items.len();

        if res.is_err() {
            // ---------- LOCALS-CD-MODE ----------
            items.clear();
            locals_were_read = true;
            self.headers_error = false;
            self.headers_warning = false;
            self.extra_minor_error = false;
            self.in_buf_mode = true;
            self.arc_info.base = 0;

            if !self.disable_find_marker {
                if !self.marker_is_found {
                    if !self.is_multi_vol || self.vols.start_parsing_vol != 0 {
                        return Err(E::False);
                    }
                    self.seek_to_vol(0, self.arc_info.marker_pos2)?;
                } else {
                    if self.arc_info.marker_pos != 0 {
                        self.arc_info.base = self.arc_info.marker_pos2 as i64;
                    }
                    self.seek_to_vol(self.arc_info.marker_vol_index, self.arc_info.marker_pos2)?;
                }
            }
            self.cnt = 0;
            self.read_signature()?;
            self.locals_were_read = true;
            self.read_locals(items, cb)?;

            if self.signature != signature::CENTRAL_FILE_HEADER {
                if items.is_empty() {
                    return Err(E::False);
                }
                let mut is_error = true;
                let apk_size = self.signature;
                const APK_FOOTER_SIZE: u32 = 16 + 8;
                if (APK_FOOTER_SIZE..=(1 << 20)).contains(&apk_size) && self.read_u32()? == 0 {
                    let apk = self.read_buffer(apk_size as usize)?;
                    self.read_signature()?;
                    let footer = &apk[(apk_size - APK_FOOTER_SIZE) as usize..];
                    if self.signature == signature::CENTRAL_FILE_HEADER
                        && get_u64(footer, 0) == apk_size as u64
                        && &footer[8..24] == b"APK Sig Block 42"
                    {
                        is_error = false;
                        self.is_apk = true;
                    }
                }
                if is_error {
                    self.no_central_dir = true;
                    self.headers_error = true;
                    return Ok(());
                }
            }

            self.in_buf_mode = true;
            cd_abs_offset = self.get_virt_stream_pos() - 4;
            cd_disk = self.vols.stream_index as u32;
            let processed_cnt_start = self.cnt;
            loop {
                let mut cd_item = Item::default();
                read_cd_item(self, &mut cd_item)?;
                cd_items.push(cd_item);
                if cb.is_some() && (cd_items.len() & 0xFFF) == 0 {
                    progress(cb, Some(items.len() as u64), self.cnt)?;
                }
                self.read_signature()?;
                if self.signature != signature::CENTRAL_FILE_HEADER {
                    break;
                }
            }
            cd_size = self.cnt - processed_cnt_start;
            need_set_base = true;
            num_cd_items = cd_items.len();
            cd_relat_offset = (cd_abs_offset as i64).wrapping_sub(self.arc_info.base) as u64;
            if !cd_items.is_empty() {
                self.arc_info.cd_was_read = true;
                self.arc_info.first_item_relat_offset = cd_items[0].local_header_pos;
            }
        }

        let mut cd_info = CdInfo::default();
        let mut locator = Locator::default();
        let mut is_zip64 = false;
        let ecd64_abs_offset = self.get_virt_stream_pos() - 4;
        let mut ecd64_disk = -1i32;

        if self.signature == signature::ECD64 {
            ecd64_disk = self.vols.stream_index;
            self.is_zip64 = true;
            is_zip64 = true;
            let record_size = self.read_u64()?;
            if record_size < ECD64_MAIN_SIZE as u64 || record_size >= (1 << 62) {
                self.headers_error = true;
                return Ok(());
            }
            let mut buf = [0u8; ECD64_MAIN_SIZE];
            self.safe_read(&mut buf)?;
            cd_info.parse_ecd64e(&buf);
            if cd_info.are_overflow_values() {
                self.headers_error = true;
                return Ok(());
            }
            self.skip64(record_size - ECD64_MAIN_SIZE as u64, items.len(), cb)?;
            self.read_signature()?;
            if self.signature != signature::ECD64_LOCATOR {
                self.headers_error = true;
                return Ok(());
            }
            let mut buf = [0u8; ECD64_LOCATOR_SIZE - 4];
            self.safe_read(&mut buf)?;
            locator = Locator::parse(&buf);
            if locator.is_ecd64_offset_overflow() {
                self.headers_error = true;
                return Ok(());
            }
            self.read_signature()?;
        }

        if self.signature != signature::ECD {
            self.headers_error = true;
            return Ok(());
        }
        self.can_start_new_vol = false;

        // ---------- ECD ----------
        let ecd = {
            let mut buf = [0u8; ECD_SIZE - 4];
            self.safe_read(&mut buf)?;
            Ecd::parse(&buf)
        };
        macro_rules! copy16 {
            ($f:ident) => {
                if !is_zip64 || !is_16_max(ecd.$f as u64) {
                    cd_info.$f = ecd.$f as _;
                }
            };
        }
        macro_rules! copy32 {
            ($f:ident) => {
                if !is_zip64 || !is_32_max(ecd.$f as u64) {
                    cd_info.$f = ecd.$f as _;
                }
            };
        }
        copy16!(this_disk);
        copy16!(cd_disk);
        copy16!(num_entries_in_this_disk);
        copy16!(num_entries);
        copy32!(size);
        copy32!(offset);

        let mut cd_ok = true;
        if cd_info.size as u32 != cd_size as u32 {
            cd_ok = false;
        }
        if is_zip64 && (cd_info.num_entries != num_cd_items as u64 || cd_info.size != cd_size) {
            cd_ok = false;
        }

        if self.is_multi_vol {
            if cd_disk != cd_info.cd_disk {
                self.headers_error = true;
            }
        } else if need_set_base && cd_ok {
            let old_base = self.arc_info.base as u64;
            if is_zip64 {
                if ecd64_disk == self.vols.start_vol_index {
                    let new_base = (ecd64_abs_offset as i64).wrapping_sub(locator.ecd64_offset as i64);
                    if new_base <= ecd64_abs_offset as i64 {
                        if !locals_were_read || new_base <= self.arc_info.marker_pos2 as i64 {
                            self.arc_info.base = new_base;
                            cd_relat_offset = (cd_abs_offset as i64).wrapping_sub(new_base) as u64;
                        } else {
                            cd_ok = false;
                        }
                    }
                }
            } else if num_cd_items != 0 && cd_disk as i32 == self.vols.start_vol_index {
                let new_base = (cd_abs_offset as i64).wrapping_sub(cd_info.offset as i64);
                if new_base <= cd_abs_offset as i64 {
                    if !locals_were_read || new_base <= self.arc_info.marker_pos2 as i64 {
                        self.arc_info.base = new_base;
                        cd_relat_offset = cd_info.offset;
                    } else {
                        let delta = (new_base as u64).wrapping_sub(self.arc_info.base as u64);
                        if delta as u32 == 0 {
                            self.overflow32bit = true;
                        } else {
                            cd_ok = false;
                        }
                    }
                } else {
                    cd_ok = false;
                }
            }
            if locals_were_read {
                let delta = old_base.wrapping_sub(self.arc_info.base as u64);
                if delta != 0 {
                    for it in items.iter_mut() {
                        it.local_header_pos = it.local_header_pos.wrapping_add(delta);
                    }
                }
            }
        }

        if !cd_ok {
            self.headers_error = true;
        }
        self.ecd_vol_index = cd_info.this_disk;

        if !self.is_multi_vol {
            if self.ecd_vol_index == 0 && self.vols.missing_zip && self.vols.start_is_exe {
                self.vols.missing_name.clear();
                self.vols.missing_zip = false;
            }
            if locals_were_read && self.ecd_vol_index != 0 {
                for it in items.iter_mut() {
                    it.disk = self.ecd_vol_index;
                }
            }
            self.use_disk_in_single_vol = true;
        }

        if is_zip64
            && ((cd_info.this_disk == 0 && ecd64_abs_offset != (self.arc_info.base.wrapping_add(locator.ecd64_offset as i64)) as u64)
                || cd_info.num_entries != num_cd_items as u64
                || cd_info.size != cd_size
                || (cd_info.offset != cd_relat_offset && !items.is_empty()))
        {
            self.headers_error = true;
            return Ok(());
        }

        if cd_ok && !cd_items.is_empty() {
            // ---------- merge Central Directory Items ----------
            let mut items2: Vec<usize> = Vec::new();
            let mut next_local_index: i64 = 0;
            self.locals_center_merged = true;
            for (i, cd_item) in cd_items.iter().enumerate() {
                if cb.is_some() && (i & 0x3FFF) == 0 {
                    progress(cb, Some((items.len() + items2.len()) as u64), self.cnt)?;
                }
                let mut index: Option<usize> = None;
                if next_local_index != -1 && (next_local_index as usize) < items.len() {
                    let it = &items[next_local_index as usize];
                    if it.disk == cd_item.disk
                        && (it.local_header_pos == cd_item.local_header_pos
                            || (self.overflow32bit && it.local_header_pos as u32 as u64 == cd_item.local_header_pos))
                    {
                        index = Some(next_local_index as usize);
                        next_local_index += 1;
                    } else {
                        next_local_index = -1;
                    }
                }
                if index.is_none() {
                    index = find_item(items, cd_item);
                }
                let Some(index) = index else {
                    items2.push(i);
                    self.headers_error = true;
                    continue;
                };
                let it = &mut items[index];
                if it.name != cd_item.name
                    || it.pack_size != cd_item.pack_size
                    || it.size != cd_item.size
                    || !flags_are_same(it, cd_item)
                    || it.crc != cd_item.crc
                {
                    self.headers_error = true;
                    continue;
                }
                it.made_by_version = cd_item.made_by_version;
                it.central_extra = cd_item.central_extra.clone();
                it.internal_attrib = cd_item.internal_attrib;
                it.external_attrib = cd_item.external_attrib;
                it.comment = cd_item.comment.clone();
                it.from_central = cd_item.from_central;
                if cd_item.flags & flags::UTF8 != 0 {
                    it.flags |= flags::UTF8;
                }
            }
            for k in items2 {
                items.push(cd_items[k].clone());
            }
        }

        if ecd.num_entries < ecd.num_entries_in_this_disk {
            self.headers_error = true;
        }
        if ecd.this_disk == 0 && ecd.num_entries != ecd.num_entries_in_this_disk {
            self.headers_error = true;
        }
        if is_zip64 {
            if cd_info.num_entries != items.len() as u64 || (ecd.num_entries as usize != items.len() && ecd.num_entries != 0xFFFF) {
                self.headers_error = true;
            }
        } else {
            if ecd.num_entries as usize > items.len() {
                self.headers_error = true;
            }
            if cd_info.num_entries != num_cd_items as u64 {
                if cd_info.num_entries as u16 != num_cd_items as u16 {
                    self.headers_error = true;
                } else {
                    self.cd_num_entries_overflow_16bit = true;
                }
            }
        }

        self.arc_info.comment = self.read_buffer(ecd.comment_size as usize)?;
        self.in_buf_mode = false;

        if cd_info.num_entries as u16 != num_cd_items as u16
            || cd_info.size as u32 != cd_size as u32
            || (cd_info.offset as u32 != cd_relat_offset as u32 && !items.is_empty())
        {
            self.headers_error = true;
        }
        Ok(())
    }

    /// Open. Returns `Err(E::False)` if the stream is not a zip archive.
    pub(crate) fn open(
        &mut self,
        stream: InStreamRef,
        search_limit: Option<u64>,
        cb: Option<&dyn OpenCallback>,
        items: &mut Vec<Item>,
    ) -> R<()> {
        items.clear();
        self.close();
        let start_pos = 0u64;
        self.arc_info.file_end_pos = stream.size()?;
        self.stream_pos = self.arc_info.file_end_pos;
        self.start_stream = Some(stream.clone());
        self.stream = Some(stream.clone());
        self.disable_buf_mode();

        let mut vol_was_requested = false;
        if !self.disable_vols_read
            && let Some(cb) = cb
            && (start_pos == 0 || search_limit != Some(0))
        {
            vol_was_requested = true;
            self.read_vols(cb)?;
        }

        if self.disable_find_marker {
            self.seek_to_vol(-1, start_pos)?;
            self.stream_ref = Some(stream.clone());
            self.stream = Some(stream.clone());
            self.marker_is_found = true;
            self.marker_is_safe = true;
            self.arc_info.marker_pos = start_pos;
            self.arc_info.marker_pos2 = start_pos;
        } else if self.is_multi_vol && self.vols.start_parsing_vol == 0 && (self.vols.start_parsing_vol as usize) < self.vols.streams.len()
        {
            self.seek_to_vol(0, 0)?;
            match self.find_marker(Some(0), cb) {
                Ok(()) => {
                    self.marker_is_found = true;
                    self.marker_is_safe = true;
                }
                Err(E::False) => {}
                Err(e) => return Err(e),
            }
        } else {
            let spv = self.vols.start_parsing_vol;
            if self.is_multi_vol && (spv as usize) < self.vols.streams.len() && self.vols.streams[spv as usize].stream.is_some() {
                let off = if self.vols.stream_index == self.vols.start_vol_index { start_pos } else { 0 };
                self.seek_to_vol(spv, off)?;
            } else {
                self.seek_to_vol(-1, start_pos)?;
            }
            let res = self.find_marker(search_limit, cb);
            let cur_pos = self.arc_info.marker_pos2 + 4;
            match res {
                Ok(()) => self.marker_is_found = true,
                Err(e) => {
                    if !self.is_multi_vol {
                        return Err(e);
                    }
                }
            }
            if self.arc_info.is_span_mode && !vol_was_requested {
                if let Some(cb) = cb {
                    self.read_vols(cb)?;
                }
                if self.is_multi_vol && self.marker_is_found && self.arc_info.marker_vol_index < 0 {
                    self.arc_info.marker_vol_index = self.vols.start_vol_index;
                }
            }
            self.marker_is_safe = !self.is_multi_vol || (self.arc_info.marker_vol_index == 0 && self.arc_info.marker_pos == 0);
            if self.is_multi_vol {
                let svi = self.vols.start_vol_index;
                if svi >= 0 && (svi as usize) < self.vols.streams.len() {
                    self.stream = self.vols.streams[svi as usize].stream.clone();
                    if self.stream.is_some() {
                        self.seek_save_pos(cur_pos);
                    } else {
                        self.is_multi_vol = false;
                    }
                } else {
                    self.is_multi_vol = false;
                }
            }
            if !self.is_multi_vol {
                if self.vols.stream_index != -1 {
                    self.stream = self.start_stream.clone();
                    self.vols.stream_index = -1;
                    self.init_buf();
                    self.seek_save_pos(cur_pos);
                }
                self.arc_info.marker_vol_index = -1;
                self.stream_ref = Some(stream.clone());
                self.stream = Some(stream.clone());
            }
        }

        if !self.is_multi_vol {
            self.vols.clear_refs();
        }

        let res = match self.read_headers(items, cb) {
            Err(E::UnexpectEnd) => {
                if items.is_empty() {
                    return Err(E::False);
                }
                self.unexpected_end = true;
                Ok(())
            }
            r => r,
        };

        if self.is_multi_vol {
            self.arc_info.finish_pos = self.arc_info.file_end_pos;
            let si = self.vols.stream_index;
            if si >= 0 && (si as usize) < self.vols.streams.len() && self.get_virt_stream_pos() < self.vols.streams[si as usize].size {
                self.arc_info.there_is_tail = true;
            }
            // positional access to all volumes
            let mut parts = Vec::new();
            let mut starts = Vec::new();
            let mut total = 0u64;
            for s in &self.vols.streams {
                starts.push(total);
                parts.push((total, s.stream.clone(), s.size));
                total += s.size;
            }
            let vs: InStreamRef = Arc::new(VolsInStream { parts, total });
            self.vols_stream = Some((vs, starts));
        } else {
            self.arc_info.finish_pos = self.get_virt_stream_pos();
            self.arc_info.there_is_tail = self.arc_info.file_end_pos > self.arc_info.finish_pos;
        }
        self.disable_buf_mode();
        self.buffer = Vec::new();
        self.is_arc_open = true;
        if !self.is_multi_vol {
            self.vols.streams.clear();
        }
        res
    }

    /// GetItemStream as a positional stream: returns (stream, absolute position of the local
    /// header, or of the packed data if `seek_pack_data`). `None` if the data is unavailable.
    pub fn item_stream_pos(&self, item: &Item, seek_pack_data: bool) -> Option<(InStreamRef, u64)> {
        let mut pos = item.local_header_pos;
        if seek_pack_data {
            pos += item.local_full_header_size as u64;
        }
        if !self.is_multi_vol {
            if self.use_disk_in_single_vol && item.disk != self.ecd_vol_index {
                return None;
            }
            let p = (pos as i64).wrapping_add(self.arc_info.base);
            if p < 0 {
                return None;
            }
            return Some((self.stream_ref.clone()?, p as u64));
        }
        let (vs, starts) = self.vols_stream.as_ref()?;
        let d = item.disk as usize;
        if d >= self.vols.streams.len() || self.vols.streams[d].stream.is_none() {
            return None;
        }
        Some((vs.clone(), starts[d] + pos))
    }

    /// Read_LocalItem_After_CdItem, using positional reads (callable from several threads).
    /// Returns `Ok(Some(headers_error))` on success, `Ok(None)` if the data is unavailable
    /// (S_FALSE with isAvail = false) and `Err(E::False)` if the local header doesn't match.
    pub(crate) fn read_local_item_after_cd_item(&self, item: &mut Item) -> R<Option<bool>> {
        if item.from_local {
            return Ok(Some(false));
        }
        let (stream, offset) = if self.is_multi_vol {
            let d = item.disk as usize;
            if d >= self.vols.streams.len() {
                return Ok(None);
            }
            match &self.vols.streams[d].stream {
                Some(s) => (s.clone(), item.local_header_pos),
                None => return Ok(None),
            }
        } else {
            if self.use_disk_in_single_vol && item.disk != self.ecd_vol_index {
                return Ok(None);
            }
            let off = (item.local_header_pos as i64).wrapping_add(self.arc_info.base);
            if self.arc_info.base < 0 && off < 0 {
                return Ok(None);
            }
            match &self.stream_ref {
                Some(s) => (s.clone(), off as u64),
                None => return Ok(None),
            }
        };
        let mut head = [0u8; LOCAL_HEADER_SIZE];
        let n = stream.read_full_at(offset, &mut head).map_err(|_| E::False)?;
        if n != LOCAL_HEADER_SIZE || get_u32(&head, 0) != signature::LOCAL_FILE_HEADER {
            return Err(E::False);
        }
        let name_size = get_u16(&head, 26) as usize;
        let extra_size = get_u16(&head, 28) as usize;
        let mut buf = vec![0u8; LOCAL_HEADER_SIZE - 4 + name_size + extra_size];
        buf[..LOCAL_HEADER_SIZE - 4].copy_from_slice(&head[4..]);
        let got = stream.read_full_at(offset + LOCAL_HEADER_SIZE as u64, &mut buf[LOCAL_HEADER_SIZE - 4..]).map_err(|_| E::False)?;
        buf.truncate(LOCAL_HEADER_SIZE - 4 + got);
        let mut local = Item::default();
        let mut r = SliceReader::new(&buf);
        // errors in name/extra reading are treated like the C++ catch(...) => S_FALSE
        if read_local_item(&mut r, &mut local, 0).is_err() {
            return Err(E::False);
        }
        if !are_items_equal(&local, item) {
            return Err(E::False);
        }
        let mut headers_error = false;
        item.local_full_header_size = local.local_full_header_size;
        item.local_extra = local.local_extra.clone();
        if item.crc != local.crc && !local.has_descriptor() {
            item.crc = local.crc;
            headers_error = true;
        }
        if (item.flags ^ local.flags) & flags::DESCRIPTOR_USED_MASK != 0 {
            item.flags ^= flags::DESCRIPTOR_USED_MASK;
            headers_error = true;
        }
        item.from_local = true;
        Ok(Some(headers_error))
    }

    /// CheckDescriptor (positional).
    fn check_descriptor(&self, item: &Item) -> R<()> {
        if !item.has_descriptor() {
            return Ok(());
        }
        let Some((stream, pos)) = self.item_stream_pos(item, true) else { return Err(E::False) };
        let dsize = item.get_descriptor_size();
        let mut buf = [0u8; DATA_DESCRIPTOR_SIZE64];
        let n = stream.read_full_at(pos + item.pack_size, &mut buf[..dsize])?;
        if n != dsize || get_u32(&buf, 0) != signature::DATA_DESCRIPTOR {
            return Err(E::False);
        }
        let crc = get_u32(&buf, 4);
        let (pack, unpack) = if item.local_extra.is_zip64 {
            (get_u64(&buf, 8), get_u64(&buf, 16))
        } else {
            (get_u32(&buf, 8) as u64, get_u32(&buf, 12) as u64)
        };
        if crc != item.crc || item.pack_size != pack || item.size != unpack {
            return Err(E::False);
        }
        Ok(())
    }

    /// Read_LocalItem_After_CdItem_Full.
    pub(crate) fn read_local_item_after_cd_item_full(&self, item: &mut Item) -> R<()> {
        if item.from_local {
            return Ok(());
        }
        let headers_error = self.read_local_item_after_cd_item(item)?;
        if headers_error != Some(false) {
            return Err(E::False);
        }
        if item.has_descriptor() {
            return self.check_descriptor(item);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pk4() {
        let mut b = vec![0u8; 64];
        b[10] = b'P';
        b[11] = b'K';
        assert_eq!(find_pk4(&b, 0, 60), 10);
        assert_eq!(find_pk4(&b, 11, 60), 60);
        b[3] = b'P';
        b[4] = b'K';
        assert_eq!(find_pk4(&b, 0, 60), 3);
    }
    #[test]
    fn isarc() {
        assert_eq!(is_arc_zip(b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"), IsArcResult::Yes);
        assert_eq!(is_arc_zip(b"MZ\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"), IsArcResult::No);
    }
}
