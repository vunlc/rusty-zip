//! Port of 7z2606-src/CPP/7zip/Archive/Tar/TarIn.{h,cpp}: header record parsing (ustar,
//! GNU long names / links / old-GNU sparse, pax extended headers) and IsArc_Tar.

use super::item::header::{self, link_flag as lf, RECORD_SIZE};
use super::item::{ItemEx, PaxExtra, PaxTime, PaxTimes, SparseBlock};
use super::str_to_int::{dec_u32, dec_u64, oct_u64};
use std::io::{BufReader, Seek};
use sz_core::stream::{read_full, InStreamReader};
use sz_core::util::{get_be32, get_be64};
use sz_core::{InStreamRef, IsArcResult, OpenCallback, Result};

/// EErrorType.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ErrorType {
    #[default]
    Ok,
    Corrupted,
    UnexpectedEnd,
}

/// IsBufNonZero.
#[inline]
pub fn is_buf_non_zero(data: &[u8]) -> bool {
    let (pre, mid, post) = {
        // SAFETY: u64 has no invalid bit patterns; align_to returns a correctly aligned middle.
        unsafe { data.align_to::<u64>() }
    };
    pre.iter().any(|&b| b != 0) || mid.iter().any(|&w| w != 0) || post.iter().any(|&b| b != 0)
}

/// OctalToNumber: `size`-byte field (stops at NUL), leading spaces skipped; the number must
/// be followed by a space or NUL.
fn octal_to_number(src: &[u8], allow_empty: bool) -> Option<u64> {
    let n = src.iter().position(|&c| c == 0).unwrap_or(src.len());
    let sz = &src[..n];
    let mut i = 0;
    while i < sz.len() && sz[i] == b' ' {
        i += 1;
    }
    if i == sz.len() {
        return if allow_empty { Some(0) } else { None };
    }
    let (res, end) = oct_u64(&sz[i..]);
    let end = i + end;
    if end == sz.len() || sz[end] == b' ' {
        // overflow returns end == i (a digit), which fails here unless the field is empty
        if end == i && sz.get(i).is_some_and(|c| c.is_ascii_digit()) {
            return None;
        }
        Some(res)
    } else {
        None
    }
}

/// OctalToNumber32 (8-byte field).
fn octal_to_number32(src: &[u8], allow_empty: bool) -> Option<u32> {
    let v = octal_to_number(&src[..8], allow_empty)?;
    if v <= 0xFFFF_FFFF { Some(v as u32) } else { None }
}

/// ParseInt64 (12-byte field, base-256 signed or octal). Returns (value, is_bin).
fn parse_int64(p: &[u8]) -> Option<(i64, bool)> {
    let h = get_be32(p, 0);
    let val = get_be64(p, 4) as i64;
    if h == 1 << 31 {
        return if (val >> 63) & 1 == 0 { Some((val, true)) } else { None };
    }
    if h == 0xFFFF_FFFF {
        return if (val >> 63) & 1 != 0 { Some((val, true)) } else { None };
    }
    let u = octal_to_number(&p[..12], false)?;
    Some((u as i64, false))
}

/// ParseInt64_MTime.
fn parse_int64_mtime(p: &[u8]) -> Option<(i64, bool)> {
    // rare case tar : ZEROs in Docker-Windows TARs; pax record: single ZERO byte + junk; spaces
    if p[0] != 0 {
        for &c in &p[..12] {
            if c != b' ' {
                return parse_int64(p);
            }
        }
    }
    Some((0, false))
}

/// ParseSize. Returns (value, is_bin).
fn parse_size(p: &[u8]) -> Option<(u64, bool)> {
    if get_be32(p, 0) == 1 << 31 {
        // GNU extension
        let val = get_be64(p, 4);
        return if (val >> 63) & 1 == 0 { Some((val, true)) } else { None };
    }
    // 20.03: allow empty size for 'V' Label entry
    octal_to_number(&p[..12], true).map(|v| (v, false))
}

/// IsArc_Tar.
pub fn is_arc_tar(p: &[u8]) -> IsArcResult {
    if p.len() < RECORD_SIZE {
        return IsArcResult::NeedMoreInput;
    }
    let mut o = header::NAME_SIZE;
    // we allow empty Mode value for LongName prefix items
    if octal_to_number32(&p[o..], true).is_none() {
        return IsArcResult::No;
    }
    o += 8 + 8 + 8;
    if parse_size(&p[o..]).is_none() {
        return IsArcResult::No;
    }
    o += 12;
    if parse_int64_mtime(&p[o..]).is_none() {
        return IsArcResult::No;
    }
    o += 12;
    if octal_to_number32(&p[o..], false).is_none() {
        return IsArcResult::No;
    }
    IsArcResult::Yes
}

/// ReadString: bytes up to the first NUL within `size`.
fn read_string(s: &[u8]) -> Vec<u8> {
    let n = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    s[..n].to_vec()
}

/// CTempBuffer.
#[derive(Default)]
struct TempBuffer {
    buffer: Vec<u8>,
    /// Number of characters before zero byte (string_size <= item.pack_size).
    string_size: usize,
    is_non_zero_tail: bool,
    string_size_is_confirmed: bool,
}

impl TempBuffer {
    fn init(&mut self) {
        self.string_size = 0;
        self.is_non_zero_tail = false;
        self.string_size_is_confirmed = false;
    }
    fn copy_to_string(&self) -> Vec<u8> {
        self.buffer[..self.string_size].to_vec()
    }
}

/// Buffered positional reader used while parsing headers (SeqStream + InStream of CArchive).
pub struct HeaderReader {
    inner: BufReader<InStreamReader>,
    pub pos: u64,
}

impl HeaderReader {
    pub fn new(stream: InStreamRef, pos: u64) -> Self {
        HeaderReader { inner: BufReader::with_capacity(1 << 16, InStreamReader::at(stream, pos)), pos }
    }
    /// ReadStream: reads up to `buf.len()` bytes; returns the count.
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let n = read_full(&mut self.inner, buf)?;
        self.pos += n as u64;
        Ok(n)
    }
    /// Seek(STREAM_SEEK_CUR).
    pub fn skip(&mut self, n: u64) -> Result<()> {
        if n == 0 {
            return Ok(());
        }
        if n <= i64::MAX as u64 {
            self.inner.seek_relative(n as i64)?;
        } else {
            self.inner.seek(std::io::SeekFrom::Start(self.pos.wrapping_add(n)))?;
        }
        self.pos = self.pos.wrapping_add(n);
        Ok(())
    }
}

/// CPaxInfo.
#[derive(Default)]
struct PaxInfo {
    times: PaxTimes,
    double_tag_error: bool,
    tag_parsing_error: bool,
    unknown_lines_overflow: bool,
    size_defined: bool,
    uid_defined: bool,
    gid_defined: bool,
    path_defined: bool,
    link_defined: bool,
    user_defined: bool,
    group_defined: bool,
    schily_fflags_defined: bool,

    size: u64,
    uid: u32,
    gid: u32,

    path: Vec<u8>,
    link: Vec<u8>,
    user: Vec<u8>,
    group: Vec<u8>,
    unknown_lines: Vec<u8>,
    schily_fflags: Vec<u8>,
}

/// ParseID.
fn parse_id(val: &[u8], defined: &mut bool, double_tag_error: &mut bool, res: &mut u32) -> bool {
    if *defined {
        *double_tag_error = true;
    }
    if val.is_empty() {
        return false;
    }
    let (v, end) = dec_u32(val);
    if end != val.len() {
        return false;
    }
    *res = v;
    *defined = true;
    true
}

/// ParsePaxTime.
fn parse_pax_time(src: &[u8], pt: &mut PaxTime, double_tag_error: &mut bool) -> bool {
    if pt.is_defined() {
        *double_tag_error = true;
    }
    pt.clear();
    let mut s = src;
    let mut is_negative = false;
    if s.first() == Some(&b'-') {
        is_negative = true;
        s = &s[1..];
    }
    let (mut sec, end) = dec_u64(s);
    if end == 0 {
        return false;
    }
    if sec >= 1u64 << 63 {
        return false;
    }
    if is_negative {
        sec = (sec as i64).wrapping_neg() as u64;
    }
    pt.sec = sec as i64;
    if end == s.len() {
        pt.ns = 0;
        pt.num_digits = 0;
        return true;
    }
    if s[end] != b'.' {
        return false;
    }
    let s = &s[end + 1..];
    let mut ns: u32 = 0;
    const NS_DIGITS: usize = 9;
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        if !c.is_ascii_digit() {
            return false;
        }
        // we ignore digits after 9 digits as GNU TAR
        if i < NS_DIGITS {
            ns = ns * 10 + (c - b'0') as u32;
        }
        i += 1;
    }
    pt.num_digits = i.min(NS_DIGITS) as i32;
    while i < NS_DIGITS {
        ns *= 10;
        i += 1;
    }
    if is_negative && ns != 0 {
        pt.sec -= 1;
        ns = 1_000_000_000 - ns;
    }
    pt.ns = ns;
    true
}

impl PaxInfo {
    /// ParsePax.
    fn parse_pax(&mut self, data: &[u8], is_file: bool) -> bool {
        *self = PaxInfo::default();
        let mut s = data;
        while !s.is_empty() {
            let rem = s.len();
            let mut i = 0usize;
            loop {
                // we use limitation for size of (size) field
                if i > 24 || i >= rem {
                    return false;
                }
                if s[i] == b' ' {
                    break;
                }
                i += 1;
            }
            if i == 0 {
                return false;
            }
            let (size, end) = dec_u32(s);
            let size = size as usize;
            let offset = end + 1;
            if size > rem || size <= offset + 1 || offset != i + 1 || s[size - 1] != b'\n' {
                return false;
            }
            if s[offset..size].contains(&0) {
                return false;
            }
            let Some(eq) = s[offset..size - 1].iter().position(|&c| c == b'=') else { return false };
            let eq = offset + eq;
            let name = &s[offset..eq];
            let val = &s[eq + 1..size - 1];

            let mut parsed = false;
            if is_file {
                let mut is_detected_name = true;
                // only lower case (name) is supported
                match name {
                    b"path" => {
                        if self.path_defined {
                            self.double_tag_error = true;
                        }
                        self.path = val.to_vec();
                        self.path_defined = true;
                        parsed = true;
                    }
                    b"linkpath" => {
                        if self.link_defined {
                            self.double_tag_error = true;
                        }
                        self.link = val.to_vec();
                        self.link_defined = true;
                        parsed = true;
                    }
                    b"uname" => {
                        if self.user_defined {
                            self.double_tag_error = true;
                        }
                        self.user = val.to_vec();
                        self.user_defined = true;
                        parsed = true;
                    }
                    b"gname" => {
                        if self.group_defined {
                            self.double_tag_error = true;
                        }
                        self.group = val.to_vec();
                        self.group_defined = true;
                        parsed = true;
                    }
                    b"uid" => {
                        parsed = parse_id(val, &mut self.uid_defined, &mut self.double_tag_error, &mut self.uid);
                    }
                    b"gid" => {
                        parsed = parse_id(val, &mut self.gid_defined, &mut self.double_tag_error, &mut self.gid);
                    }
                    b"size" => {
                        if self.size_defined {
                            self.double_tag_error = true;
                        }
                        self.size_defined = false;
                        if !val.is_empty() {
                            let (v, end2) = dec_u64(val);
                            if end2 == val.len() {
                                self.size = v;
                                self.size_defined = true;
                                parsed = true;
                            }
                        }
                    }
                    b"mtime" => parsed = parse_pax_time(val, &mut self.times.mtime, &mut self.double_tag_error),
                    b"atime" => parsed = parse_pax_time(val, &mut self.times.atime, &mut self.double_tag_error),
                    b"ctime" => parsed = parse_pax_time(val, &mut self.times.ctime, &mut self.double_tag_error),
                    b"SCHILY.fflags" => {
                        if self.schily_fflags_defined {
                            self.double_tag_error = true;
                        }
                        self.schily_fflags = val.to_vec();
                        self.schily_fflags_defined = true;
                        parsed = true;
                    }
                    _ => is_detected_name = false,
                }
                if is_detected_name && !parsed {
                    self.tag_parsing_error = true;
                }
            }
            if !parsed && !self.unknown_lines_overflow {
                let add_size = size - offset;
                if self.unknown_lines.len() + add_size < (1 << 16) {
                    self.unknown_lines.extend_from_slice(&s[offset..size]);
                } else {
                    self.unknown_lines_overflow = true;
                }
            }
            s = &s[size..];
        }
        true
    }
}

/// CArchive (TarIn.h).
#[derive(Default)]
pub struct TarArchive {
    pub phy_size_defined: bool,
    pub is_warning: bool,
    pub pax_global_defined: bool,
    pub is_pax_global_error: bool,
    pub are_pax_items: bool,
    pub are_gnu: bool,
    pub are_posix: bool,
    pub are_pax: bool,
    pub are_mtime: bool,
    pub are_atime: bool,
    pub are_ctime: bool,
    pub are_pax_path: bool,
    pub are_pax_link: bool,
    pub are_long_name: bool,
    pub are_long_link: bool,
    pub path_prefix_was_used: bool,
    pub are_schily_fflags: bool,

    /// temp internal var for ReadItem().
    pub filled: bool,
    error: ErrorType,

    pub phy_size: u64,
    pub headers_size: u64,
    pub error_type: ErrorType,

    pub num_files: u64,
    num_files_prev: u64,
    pos_prev: u64,

    pub pax_global: PaxExtra,

    name_buf: TempBuffer,
    link_buf: TempBuffer,
    pax_buf: TempBuffer,
    pax_buf_global: TempBuffer,
}

type R<'a> = &'a mut HeaderReader;

impl TarArchive {
    pub fn clear(&mut self) {
        *self = TarArchive::default();
    }

    fn progress(&mut self, item: &ItemEx, pos_offset: u64, cb: Option<&dyn OpenCallback>) -> Result<()> {
        let Some(cb) = cb else { return Ok(()) };
        let pos = item.get_data_pos() + pos_offset;
        if self.num_files - self.num_files_prev < (1 << 16) && pos.wrapping_sub(self.pos_prev) < (1 << 28) {
            return Ok(());
        }
        self.pos_prev = pos;
        self.num_files_prev = self.num_files;
        cb.set_completed(pos)
    }

    /// GetNextItemReal.
    fn get_next_item_real(&mut self, rd: R, item: &mut ItemEx, cb: Option<&dyn OpenCallback>) -> Result<()> {
        let mut buf = [0u8; RECORD_SIZE];
        item.method_error = false;
        self.error = ErrorType::Ok;
        self.filled = false;

        let mut there_are_empty_records = false;
        loop {
            let processed = rd.read(&mut buf)?;
            if processed == 0 {
                if !there_are_empty_records {
                    self.error = ErrorType::UnexpectedEnd; // "There are no trailing zero-filled records"
                }
                return Ok(());
            }
            if processed != RECORD_SIZE {
                if !there_are_empty_records {
                    self.error = ErrorType::UnexpectedEnd;
                }
                return Ok(());
            }
            if is_buf_non_zero(&buf) {
                break;
            }
            item.header_size += RECORD_SIZE as u64;
            there_are_empty_records = true;
            self.progress(item, 0, cb)?;
        }
        if there_are_empty_records {
            // "There are data after end of archive"
            return Ok(());
        }

        self.error = ErrorType::Corrupted;

        let mut p = header::NAME_SIZE;
        // we allow empty Mode value for LongName prefix items
        let Some(mode) = octal_to_number32(&buf[p..], true) else { return Ok(()) };
        item.mode = mode;
        p += 8;
        item.uid = octal_to_number32(&buf[p..], false).unwrap_or(0);
        p += 8;
        item.gid = octal_to_number32(&buf[p..], false).unwrap_or(0);
        p += 8;

        let Some((pack_size, is_bin)) = parse_size(&buf[p..]) else { return Ok(()) };
        item.pack_size = pack_size;
        item.pack_size_is_bin = is_bin;
        item.size = pack_size;
        item.size_is_bin = is_bin;
        p += 12;
        let Some((mtime, mtime_bin)) = parse_int64_mtime(&buf[p..]) else { return Ok(()) };
        item.mtime = mtime;
        item.mtime_is_bin = mtime_bin;
        p += 12;

        let Some(check_sum) = octal_to_number32(&buf[p..], false) else { return Ok(()) };
        buf[p..p + 8].fill(b' ');
        p += 8;

        item.link_flag = buf[p];
        p += 1;

        item.link_name = read_string(&buf[p..p + header::NAME_SIZE]);
        p += header::NAME_SIZE;

        item.magic.copy_from_slice(&buf[p..p + 8]);
        p += 8;

        item.user = read_string(&buf[p..p + header::USER_NAME_SIZE]);
        p += header::USER_NAME_SIZE;
        item.group = read_string(&buf[p..p + header::GROUP_NAME_SIZE]);
        p += header::GROUP_NAME_SIZE;

        item.device_major_defined = buf[p] != 0;
        if item.device_major_defined {
            let Some(v) = octal_to_number32(&buf[p..], false) else { return Ok(()) };
            item.device_major = v;
        }
        p += 8;
        item.device_minor_defined = buf[p] != 0;
        if item.device_minor_defined {
            let Some(v) = octal_to_number32(&buf[p..], false) else { return Ok(()) };
            item.device_minor = v;
        }
        p += 8;

        if buf[p] != 0 && item.is_magic_ustar_5chars() && item.link_flag != b'L' {
            item.prefix_was_used = true;
            let mut name = read_string(&buf[p..p + header::PREFIX_SIZE]);
            name.push(b'/');
            let n = buf[..header::NAME_SIZE].iter().position(|&c| c == 0).unwrap_or(header::NAME_SIZE);
            name.extend_from_slice(&buf[..n]);
            item.name = name;
        } else {
            item.name = read_string(&buf[..header::NAME_SIZE]);
        }

        if item.link_flag == lf::HARD_LINK {
            item.pack_size = 0;
            item.size = 0;
        }

        if item.link_flag == lf::DIRECTORY {
            // GNU tar ignores Size field, if LinkFlag is kDirectory
            item.pack_size = 0;
        }

        // TAR standard requires sum of unsigned byte values; some old TAR programs use signed.
        {
            let sum0: u32 = buf.iter().map(|&b| b as u32).sum();
            if sum0 != check_sum {
                let sum: i32 = buf.iter().map(|&b| b as i8 as i32).sum();
                if sum as u32 != check_sum {
                    return Ok(());
                }
                item.is_signed_checksum = true;
            }
        }

        item.header_size += RECORD_SIZE as u64;

        if item.link_flag == lf::SPARSE {
            // OLD GNU format: PackSize = cumulative size of all non-empty blocks of the file.
            // We read actual file size from 'realsize' member of oldgnu_header:
            let Some((size, size_bin)) = parse_size(&buf[483..]) else { return Ok(()) };
            item.size = size;
            item.size_is_bin = size_bin;
            if item.size < item.pack_size {
                return Ok(());
            }
            let mut p = 386usize;
            let mut end = 0u64;
            let mut pack_sum = 0u64;
            let mut num_records = 4u32;
            let mut is_extended = buf[p + 4 * 24];
            loop {
                if is_extended > 1 {
                    return Ok(());
                }
                loop {
                    if get_be32(&buf, p) == 0 {
                        if is_extended != 0 {
                            return Ok(());
                        }
                        break;
                    }
                    let Some((offset, _)) = parse_size(&buf[p..]) else { return Ok(()) };
                    let Some((bsize, _)) = parse_size(&buf[p + 12..]) else { return Ok(()) };
                    let sb = SparseBlock { offset, size: bsize };
                    p += 24;
                    if sb.offset < end || item.size < sb.offset || item.size - sb.offset < sb.size {
                        return Ok(());
                    }
                    // optional check:
                    if sb.size != 0 && ((end & 0x1ff) != 0 || (sb.offset & 0x1ff) != 0) {
                        item.method_error = true; // relaxed check
                    }
                    end = sb.offset + sb.size;
                    pack_sum += sb.size;
                    item.sparse_blocks.push(sb);
                    num_records -= 1;
                    if num_records == 0 {
                        break;
                    }
                }
                if is_extended == 0 {
                    break;
                }
                let processed = rd.read(&mut buf)?;
                if processed != RECORD_SIZE {
                    self.error = ErrorType::UnexpectedEnd;
                    return Ok(());
                }
                item.header_size += RECORD_SIZE as u64;
                self.progress(item, 0, cb)?;
                p = 0;
                num_records = 21;
                is_extended = buf[21 * 24];
            }
            // optional checks for strict size consistency:
            if end != item.size || pack_sum != item.pack_size {
                item.method_error = true; // relaxed check
            }
        }

        if item.pack_size >= 1u64 << 63 {
            return Ok(());
        }
        self.filled = true;
        self.error = ErrorType::Ok;
        Ok(())
    }

    /// ReadDataToBuffer.
    fn read_data_to_buffer(&mut self, rd: R, item: &ItemEx, which: u8, string_limit: usize) -> Result<()> {
        let tb = match which {
            0 => &mut self.name_buf,
            1 => &mut self.link_buf,
            2 => &mut self.pax_buf,
            _ => &mut self.pax_buf_global,
        };
        tb.init();
        let mut pack_size = item.get_pack_size_aligned();
        if pack_size == 0 {
            return Ok(());
        }
        let size = (string_limit as u64).min(pack_size) as usize;
        if tb.buffer.len() < size {
            tb.buffer.resize(size, 0);
        }
        let processed = rd.read(&mut tb.buffer[..size])?;
        if processed != size {
            self.error = ErrorType::UnexpectedEnd;
            return Ok(());
        }
        pack_size -= size as u64;
        let p = &tb.buffer[..size];
        let i = p.iter().position(|&c| c == 0).unwrap_or(size);
        if i as u64 >= item.pack_size {
            tb.string_size_is_confirmed = true;
        }
        if i as u64 > item.pack_size {
            tb.string_size = item.pack_size as usize;
            tb.is_non_zero_tail = true;
        } else {
            tb.string_size = i;
            if i != size {
                tb.string_size_is_confirmed = true;
                if is_buf_non_zero(&p[i..]) {
                    tb.is_non_zero_tail = true;
                }
            }
        }
        if pack_size == 0 {
            return Ok(());
        }
        // InStream is always available: seek over the rest.
        rd.skip(pack_size)
    }

    /// ReadItem2.
    fn read_item2(&mut self, rd: R, item: &mut ItemEx, cb: Option<&dyn OpenCallback>) -> Result<()> {
        let header_pos = item.header_pos;
        *item = ItemEx::default();
        item.header_pos = header_pos;

        self.name_buf.init();
        self.link_buf.init();
        self.pax_buf.init();
        self.pax_buf_global.init();

        let mut num_extra_records = 0u64;

        loop {
            self.progress(item, 0, cb)?;
            self.get_next_item_real(rd, item, cb)?;

            if !self.filled {
                if self.error == ErrorType::Ok
                    && (num_extra_records != 0
                        || item.long_name_was_used
                        || item.long_link_was_used
                        || item.num_pax_records != 0)
                {
                    self.error = ErrorType::Corrupted;
                }
                return Ok(());
            }
            if self.error != ErrorType::Ok {
                return Ok(());
            }

            num_extra_records += 1;

            let lflag = item.link_flag;
            if lflag == lf::GNU_LONG_NAME || lflag == lf::GNU_LONG_LINK {
                // GNU tar ignores item.Name after LinkFlag test
                let which = if lflag == lf::GNU_LONG_NAME { 0 } else { 1 };
                const LONG_NAME_SIZE_MAX: usize = 1 << 14;
                self.read_data_to_buffer(rd, item, which, LONG_NAME_SIZE_MAX)?;
                if self.error != ErrorType::Ok {
                    return Ok(());
                }
                if lflag == lf::GNU_LONG_NAME {
                    item.long_name_was_used_2 = item.long_name_was_used;
                    item.long_name_was_used = true;
                } else {
                    item.long_link_was_used_2 = item.long_link_was_used;
                    item.long_link_was_used = true;
                }
                let tb = if which == 0 { &mut self.name_buf } else { &mut self.link_buf };
                if !tb.string_size_is_confirmed {
                    tb.string_size = 0;
                }
                item.header_size += item.get_pack_size_aligned();
                if tb.string_size == 0 || tb.string_size as u64 + 1 != item.pack_size {
                    item.header_error = true;
                }
                if tb.is_non_zero_tail {
                    item.header_error = true;
                }
                continue;
            }

            if lflag == lf::GLOBAL || lflag == lf::PAX || lflag == lf::PAX_2 {
                const PARSING_PAX_SIZE_MAX: usize = 1 << 26;
                let is_start_header = item.header_size == RECORD_SIZE as u64;
                let which = if lflag == lf::GLOBAL { 3 } else { 2 };
                self.read_data_to_buffer(rd, item, which, PARSING_PAX_SIZE_MAX)?;
                if self.error != ErrorType::Ok {
                    return Ok(());
                }
                item.header_size += item.get_pack_size_aligned();
                let tb = if which == 3 { &self.pax_buf_global } else { &self.pax_buf };
                if tb.string_size as u64 != item.pack_size || tb.string_size == 0 || tb.is_non_zero_tail {
                    item.pax_error = true;
                }
                item.num_pax_records += 1;
                if lflag != lf::GLOBAL {
                    item.pax_extra.record_path = item.name.clone();
                    continue;
                }
                {
                    if self.pax_global_defined {
                        self.is_pax_global_error = true;
                    }
                    let mut pax_info = PaxInfo::default();
                    let sz = self.pax_buf_global.string_size;
                    if pax_info.parse_pax(&self.pax_buf_global.buffer[..sz], false) {
                        self.pax_global.raw_lines = pax_info.unknown_lines;
                        self.pax_global.record_path = item.name.clone();
                        self.pax_global_defined = true;
                    } else {
                        self.is_pax_global_error = true;
                    }
                    if is_start_header && item.num_pax_records == 1 && num_extra_records == 1 {
                        // we skip global pax header info after parsing
                        item.header_pos += item.header_size;
                        item.header_size = 0;
                        item.num_pax_records = 0;
                        num_extra_records = 0;
                    } else {
                        self.is_pax_global_error = true;
                    }
                }
                continue;
            }
            break;
        }

        // we still use name from main header, if long_name is bad
        if item.long_name_was_used && self.name_buf.string_size != 0 {
            item.name = self.name_buf.copy_to_string();
        }
        if item.long_link_was_used {
            // we use empty link, if long_link is bad
            item.link_name = self.link_buf.copy_to_string();
        }

        self.error = ErrorType::Ok;

        if self.pax_buf.string_size != 0 {
            let mut pax_info = PaxInfo::default();
            let sz = self.pax_buf.string_size;
            if !pax_info.parse_pax(&self.pax_buf.buffer[..sz], true) {
                item.pax_error = true;
            } else {
                if pax_info.path_defined {
                    item.name = std::mem::take(&mut pax_info.path);
                    item.pax_path_was_used = true;
                }
                if pax_info.link_defined {
                    item.link_name = std::mem::take(&mut pax_info.link);
                    item.pax_link_was_used = true;
                }
                if pax_info.user_defined {
                    item.user = std::mem::take(&mut pax_info.user);
                }
                if pax_info.group_defined {
                    item.group = std::mem::take(&mut pax_info.group);
                }
                if pax_info.schily_fflags_defined {
                    item.schily_fflags = std::mem::take(&mut pax_info.schily_fflags);
                }
                if pax_info.uid_defined {
                    item.uid = pax_info.uid;
                }
                if pax_info.gid_defined {
                    item.gid = pax_info.gid;
                }
                if pax_info.size_defined {
                    let pi_size = pax_info.size;
                    // GNU TAR ignores (item.Size) in that case
                    if item.size != 0 && item.size != pi_size {
                        item.pax_error = true;
                    }
                    if pi_size >= 1u64 << 63 {
                        item.pax_error = true;
                    } else {
                        item.size = pi_size;
                        item.pack_size = pi_size;
                        item.pax_size_was_used = true;
                    }
                }
                item.pax_times = pax_info.times;
                item.pax_extra.raw_lines = std::mem::take(&mut pax_info.unknown_lines);
                if pax_info.unknown_lines_overflow {
                    item.pax_overflow = true;
                }
                if pax_info.tag_parsing_error || pax_info.double_tag_error {
                    item.pax_error = true;
                }
            }
        }
        Ok(())
    }

    /// ReadItem.
    pub fn read_item(&mut self, rd: R, item: &mut ItemEx, cb: Option<&dyn OpenCallback>) -> Result<()> {
        self.error = ErrorType::Ok;
        self.filled = false;
        item.header_pos = self.phy_size;

        let res = self.read_item2(rd, item, cb);

        if self.error != ErrorType::Ok {
            self.error_type = self.error;
        }
        res?;

        if self.filled {
            if item.is_magic_gnu() {
                self.are_gnu = true;
            } else if item.is_magic_posix_ustar_00() {
                self.are_posix = true;
            }
            if item.num_pax_records != 0 {
                self.are_pax = true;
            }
            if item.pax_times.mtime.is_defined() {
                self.are_mtime = true;
            }
            if item.pax_times.atime.is_defined() {
                self.are_atime = true;
            }
            if item.pax_times.ctime.is_defined() {
                self.are_ctime = true;
            }
            if !item.schily_fflags.is_empty() {
                self.are_schily_fflags = true;
            }
            if item.pax_path_was_used {
                self.are_pax_path = true;
            }
            if item.pax_link_was_used {
                self.are_pax_link = true;
            }
            if item.long_name_was_used {
                self.are_long_name = true;
            }
            if item.long_link_was_used {
                self.are_long_link = true;
            }
            if item.prefix_was_used {
                self.path_prefix_was_used = true;
            }
            if item.is_pax_extended_header() {
                self.are_pax_items = true;
            }
            if item.is_there_warning() || item.header_error || item.pax_error {
                self.is_warning = true;
            }
        }

        let header_end = item.header_pos + item.header_size;
        // we don't count skipped records
        self.headers_size += item.header_size;
        self.phy_size = header_end;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pax_time() {
        let mut pt = PaxTime::default();
        let mut d = false;
        assert!(parse_pax_time(b"1700000000.123456789123", &mut pt, &mut d));
        assert_eq!((pt.sec, pt.ns, pt.num_digits), (1700000000, 123456789, 9));
        assert!(parse_pax_time(b"-1.5", &mut pt, &mut d));
        assert!(d);
        assert_eq!((pt.sec, pt.ns, pt.num_digits), (-2, 500000000, 1));
        assert!(!parse_pax_time(b"12x", &mut pt, &mut d));
    }

    #[test]
    fn octal() {
        assert_eq!(octal_to_number(b"  0644 \0", false), Some(0o644));
        assert_eq!(octal_to_number(b"        ", false), None);
        assert_eq!(octal_to_number(b"        ", true), Some(0));
        assert_eq!(octal_to_number(b"0644x\0\0\0", false), None);
        let mut f = [0u8; 12];
        f[0] = 0x80;
        f[4..].copy_from_slice(&(9u64 << 30).to_be_bytes());
        assert_eq!(parse_size(&f), Some((9u64 << 30, true)));
    }

    #[test]
    fn pax_parse() {
        let mut p = PaxInfo::default();
        let data = b"30 mtime=1700000000.123456789\n21 path=a/b/long.txt\n13 foo=barxy\n";
        assert!(p.parse_pax(data, true));
        assert!(p.path_defined);
        assert_eq!(p.path, b"a/b/long.txt");
        assert_eq!(p.unknown_lines, b"foo=barxy\n");
    }
}
