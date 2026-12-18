//! Port of 7z2606-src/CPP/7zip/Archive/CpioHandler.cpp (REGISTER_ARC_I "Cpio", read only):
//! binary LE / BE, portable ASCII (odc, "070707"), new ASCII (newc, "070701") and new CRC
//! ("070702") formats, hard links grouped by (dev, inode).

use crate::common::item_name_utils::get_os_path;
use crate::gz::stream_common::ExtractProgress;
use crate::tar::input::HeaderReader;
use crate::tar::str_to_int::{hex_u32, oct_u64};
use std::io::Write;
use std::sync::Arc;
use sz_core::error::error_flags;
use sz_core::registry::arc_flags;
use sz_core::stream::SubInStream;
use sz_core::{
    ArcInfo, AskMode, CoderProgress, ExtractCallback, FileTime, InArchive, InStreamRef, IsArcResult, OpResult, OpenCallback, OutArchive,
    PropId, PropValue, Result, SzError,
};

const MAGIC_BIN0: u8 = 0xC7;
const MAGIC_BIN1: u8 = 0x71;
const MAGIC_HEX: u8 = b'1';
const MAGIC_HEX_CRC: u8 = b'2';
const MAGIC_OCT: u8 = b'7';

const NAME_TRAILER: &[u8] = b"TRAILER!!!";

const BIN_RECORD_SIZE: usize = 2 + 8 * 2 + 2 * 4;
const OCT_RECORD_SIZE: usize = 6 + 8 * 6 + 2 * 11;
const HEX_RECORD_SIZE: usize = 6 + 13 * 8;
const RECORD_SIZE_MAX: usize = HEX_RECORD_SIZE;

const NAME_SIZE_MAX: u32 = 1 << 12;

mod lin {
    pub const S_IFMT: u32 = 0o170000;
    pub const S_IFDIR: u32 = 0o040000;
    pub const S_IFLNK: u32 = 0o120000;
    pub const S_IFCHR: u32 = 0o020000;
    pub const S_IFBLK: u32 = 0o060000;
    pub const S_IFIFO: u32 = 0o010000;
}

/// EType.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CpioType {
    #[default]
    BinLe,
    BinBe,
    Oct,
    Hex,
    HexCrc,
}

const TYPES: [&str; 5] = ["Binary LE", "Binary BE", "Portable ASCII", "New ASCII", "New CRC"];

/// CItem.
#[derive(Debug, Clone, Default)]
struct Item {
    inode: u32,
    main_index_for_inode: usize,
    mode: u32,
    mtime: u32,
    dev_major: u32,
    dev_minor: u32,
    size: u64,
    name: Vec<u8>,
    num_links: u32,
    uid: u32,
    gid: u32,
    rdev_major: u32,
    rdev_minor: u32,
    chk_sum: u32,
    align_mask: u32,
    ty: CpioType,
    header_size: u32,
    header_pos: u64,
    /// Symlink target.
    data: Vec<u8>,
}

impl Item {
    fn aligned_size(&self, size: u32) -> u32 {
        (size + self.align_mask) & !self.align_mask
    }
    fn pack_size(&self) -> u64 {
        let m = self.align_mask as u64;
        (self.size + m) & !m
    }
    fn is_same_inode_dev(&self, o: &Item) -> bool {
        self.inode == o.inode && self.dev_major == o.dev_major && self.dev_minor == o.dev_minor
    }
    fn is_bin(&self) -> bool {
        matches!(self.ty, CpioType::BinLe | CpioType::BinBe)
    }
    fn is_crc_format(&self) -> bool {
        self.ty == CpioType::HexCrc
    }
    fn is_dir(&self) -> bool {
        self.mode & lin::S_IFMT == lin::S_IFDIR
    }
    fn is_symlink(&self) -> bool {
        self.mode & lin::S_IFMT == lin::S_IFLNK
    }
    fn is_trailer(&self) -> bool {
        self.name == NAME_TRAILER
    }
    fn data_position(&self) -> u64 {
        self.header_pos + self.header_size as u64
    }
}

/// EErrorType.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum ErrorType {
    #[default]
    Ok,
    BadSignature,
    Corrupted,
    UnexpectedEnd,
}

fn check_oct_record(p: &[u8]) -> bool {
    p[6..OCT_RECORD_SIZE].iter().all(|&c| c.wrapping_sub(b'0') <= 7)
}

fn check_hex_record(p: &[u8]) -> bool {
    p[6..HEX_RECORD_SIZE].iter().all(|&c| c.is_ascii_digit() || matches!(c & !0x20, b'A'..=b'F'))
}

/// ReadHex: ConvertHexStringToUInt32 on 8 chars.
fn read_hex(p: &[u8]) -> u32 {
    hex_u32(&p[..8]).0
}
/// ReadOct6.
fn read_oct6(p: &[u8]) -> u32 {
    oct_u64(&p[..6]).0 as u32
}
/// ReadOct11.
fn read_oct11(p: &[u8]) -> u64 {
    oct_u64(&p[..11]).0
}

fn get_ui16(p: &[u8]) -> u32 {
    u16::from_le_bytes([p[0], p[1]]) as u32
}
fn get_be16(p: &[u8]) -> u32 {
    u16::from_be_bytes([p[0], p[1]]) as u32
}
/// Get32spec: two little-endian 16-bit halves, high half first.
fn get32spec(p: &[u8]) -> u32 {
    (get_ui16(p) << 16) + get_ui16(&p[2..])
}

/// IsArc_Cpio.
pub fn is_arc_cpio(p: &[u8]) -> IsArcResult {
    let size = p.len();
    if size < BIN_RECORD_SIZE {
        return IsArcResult::NeedMoreInput;
    }
    let name_pos;
    let name_size;
    let mode;
    let mut rdev_major = 0;
    if p[0] == b'0' {
        if &p[1..5] != b"7070" {
            return IsArcResult::No;
        }
        if p[5] == MAGIC_OCT {
            if size < OCT_RECORD_SIZE {
                return IsArcResult::NeedMoreInput;
            }
            if !check_oct_record(p) {
                return IsArcResult::No;
            }
            mode = read_oct6(&p[6 + 2 * 6..]);
            name_size = read_oct6(&p[6 + 7 * 6 + 11..]);
            name_pos = OCT_RECORD_SIZE;
        } else if p[5] == MAGIC_HEX || p[5] == MAGIC_HEX_CRC {
            if size < HEX_RECORD_SIZE {
                return IsArcResult::NeedMoreInput;
            }
            if !check_hex_record(p) {
                return IsArcResult::No;
            }
            mode = read_hex(&p[6 + 8..]);
            rdev_major = read_hex(&p[6 + 9 * 8..]);
            name_size = read_hex(&p[6 + 11 * 8..]);
            name_pos = HEX_RECORD_SIZE;
        } else {
            return IsArcResult::No;
        }
    } else {
        if p[0] == MAGIC_BIN0 && p[1] == MAGIC_BIN1 {
            mode = get_ui16(&p[6..]);
            name_size = get_ui16(&p[20..]);
        } else if p[0] == MAGIC_BIN1 && p[1] == MAGIC_BIN0 {
            mode = get_be16(&p[6..]);
            name_size = get_be16(&p[20..]);
        } else {
            return IsArcResult::No;
        }
        name_pos = BIN_RECORD_SIZE;
    }
    if mode >= 1 << 16 {
        return IsArcResult::No;
    }
    if rdev_major != 0 {
        let t = mode & lin::S_IFMT;
        if t != lin::S_IFCHR && t != lin::S_IFBLK {
            return IsArcResult::No;
        }
    }
    if name_size == 0 || name_size > NAME_SIZE_MAX {
        return IsArcResult::No;
    }
    let mut lim = name_pos + name_size as usize - 1;
    if lim >= size {
        lim = size;
    } else if p[lim] != 0 {
        return IsArcResult::No;
    }
    if p[name_pos.min(lim)..lim].contains(&0) {
        return IsArcResult::No;
    }
    IsArcResult::Yes
}

/// CInArchive::GetNextItem. Returns the error type; `item` is filled on success.
fn get_next_item(rd: &mut HeaderReader, item: &mut Item) -> Result<ErrorType> {
    let mut p = [0u8; RECORD_SIZE_MAX];
    macro_rules! read_stream {
        ($range:expr) => {{
            let r = $range;
            let want = r.len();
            if rd.read(&mut p[r])? != want {
                return Ok(ErrorType::UnexpectedEnd);
            }
        }};
    }
    read_stream!(0..BIN_RECORD_SIZE);

    let name_size;
    let name_pos;
    if p[0] != b'0' {
        if p[0] == MAGIC_BIN0 && p[1] == MAGIC_BIN1 {
            item.ty = CpioType::BinLe;
        } else if p[0] == MAGIC_BIN1 && p[1] == MAGIC_BIN0 {
            let mut i = 2;
            while i < BIN_RECORD_SIZE {
                p.swap(i, i + 1);
                i += 2;
            }
            item.ty = CpioType::BinBe;
        } else {
            return Ok(ErrorType::BadSignature);
        }
        item.align_mask = 2 - 1;
        item.dev_major = 0;
        item.rdev_major = 0;
        item.chk_sum = 0;
        item.dev_minor = get_ui16(&p[2..]);
        item.inode = get_ui16(&p[4..]);
        item.mode = get_ui16(&p[6..]);
        item.uid = get_ui16(&p[8..]);
        item.gid = get_ui16(&p[10..]);
        item.num_links = get_ui16(&p[12..]);
        item.rdev_minor = get_ui16(&p[14..]);
        item.mtime = get32spec(&p[16..]);
        name_size = get_ui16(&p[20..]);
        item.size = get32spec(&p[22..]) as u64;
        name_pos = BIN_RECORD_SIZE;
    } else {
        if &p[1..5] != b"7070" {
            return Ok(ErrorType::BadSignature);
        }
        if p[5] == MAGIC_OCT {
            item.ty = CpioType::Oct;
            read_stream!(BIN_RECORD_SIZE..OCT_RECORD_SIZE);
            item.align_mask = 0;
            item.dev_major = 0;
            item.rdev_major = 0;
            item.chk_sum = 0;
            if !check_oct_record(&p) {
                return Ok(ErrorType::Corrupted);
            }
            let f = |y: usize| &p[6 + y..];
            item.dev_minor = read_oct6(f(0));
            item.inode = read_oct6(f(6));
            item.mode = read_oct6(f(2 * 6));
            item.uid = read_oct6(f(3 * 6));
            item.gid = read_oct6(f(4 * 6));
            item.num_links = read_oct6(f(5 * 6));
            item.rdev_minor = read_oct6(f(6 * 6));
            let mtime64 = read_oct11(f(7 * 6));
            item.mtime = if mtime64 <= u32::MAX as u64 { mtime64 as u32 } else { 0 };
            name_size = read_oct6(f(7 * 6 + 11));
            item.size = read_oct11(f(8 * 6 + 11));
            name_pos = OCT_RECORD_SIZE;
        } else {
            item.ty = match p[5] {
                MAGIC_HEX => CpioType::Hex,
                MAGIC_HEX_CRC => CpioType::HexCrc,
                _ => return Ok(ErrorType::BadSignature),
            };
            // errorType = Corrupted from here on (but a short read is UnexpectedEnd)
            read_stream!(BIN_RECORD_SIZE..HEX_RECORD_SIZE);
            if !check_hex_record(&p) {
                return Ok(ErrorType::Corrupted);
            }
            item.align_mask = 4 - 1;
            let f = |y: usize| read_hex(&p[6 + y * 8..]);
            item.inode = f(0);
            item.mode = f(1);
            item.uid = f(2);
            item.gid = f(3);
            item.num_links = f(4);
            item.mtime = f(5);
            item.size = f(6) as u64;
            item.dev_major = f(7);
            item.dev_minor = f(8);
            item.rdev_major = f(9);
            item.rdev_minor = f(10);
            name_size = f(11);
            item.chk_sum = f(12);
            if item.ty == CpioType::Hex && item.chk_sum != 0 {
                return Ok(ErrorType::Corrupted);
            }
            name_pos = HEX_RECORD_SIZE;
        }
    }

    if item.mode >= 1 << 16 {
        return Ok(ErrorType::Corrupted);
    }
    // Size must be 0 for FIFOs and directories
    if (item.is_dir() || item.mode & lin::S_IFMT == lin::S_IFIFO) && item.size != 0 {
        return Ok(ErrorType::Corrupted);
    }
    if name_size == 0 || name_size > NAME_SIZE_MAX {
        return Ok(ErrorType::Corrupted);
    }
    item.header_size = item.aligned_size(name_pos as u32 + name_size);
    let rem = (item.header_size as usize) - name_pos;
    let mut s = vec![0u8; rem];
    let processed = rd.read(&mut s)?;
    if processed != rem {
        item.name.clear();
        return Ok(ErrorType::UnexpectedEnd);
    }
    let name_size = name_size as usize;
    let pad_error = s[name_size..].iter().any(|&c| c != 0);
    let len = s[..name_size].iter().position(|&c| c == 0).unwrap_or(name_size);
    s.truncate(len);
    item.name = s;
    if len + 1 != name_size || pad_error {
        return Ok(ErrorType::Corrupted);
    }
    Ok(ErrorType::Ok)
}

/// NArchive::NCpio::CHandler.
#[derive(Default)]
pub struct CpioHandler {
    items: Vec<Item>,
    stream: Option<InStreamRef>,
    phy_size: u64,
    ty: CpioType,
    error: ErrorType,
    is_arc: bool,
    more_than_one_hard_links_error: bool,
    num_links_error: bool,
    pad_error: bool,
    symlink_error: bool,
}

/// kProps.
pub const PROPS: [PropId; 18] = [
    PropId::Path,
    PropId::IsDir,
    PropId::Size,
    PropId::PackSize,
    PropId::MTime,
    PropId::PosixAttrib,
    PropId::Links,
    PropId::INode,
    PropId::UserId,
    PropId::GroupId,
    PropId::DevMajor,
    PropId::DevMinor,
    PropId::DeviceMajor,
    PropId::DeviceMinor,
    PropId::Checksum,
    PropId::SymLink,
    PropId::StreamId,
    PropId::Offset,
];
/// kArcProps.
pub const ARC_PROPS: [PropId; 1] = [PropId::SubType];

/// COutStreamWithSum (byte sum checksum of the "new CRC" format).
struct SumWriter<'a> {
    inner: Option<&'a mut (dyn Write + Send)>,
    sum: u32,
    calculate: bool,
}

impl Write for SumWriter<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.write_all(data)?;
        Ok(data.len())
    }
    fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
        if let Some(w) = &mut self.inner {
            w.write_all(data)?;
        }
        if self.calculate {
            self.sum = data.iter().fold(self.sum, |s, &b| s.wrapping_add(b as u32));
        }
        Ok(())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn os_string(s: &[u8]) -> String {
    crate::common::utf_convert::utf8_to_unicode(s)
}

impl CpioHandler {
    pub fn new() -> Self {
        Self::default()
    }

    fn open_impl(&mut self, stream: &InStreamRef, cb: &dyn OpenCallback) -> Result<()> {
        let end_pos = stream.size()?;
        cb.open_set_total(None, Some(end_pos));
        let mut rd = HeaderReader::new(stream.clone(), 0);
        loop {
            let mut item = Item { header_pos: rd.pos, ..Item::default() };
            self.error = get_next_item(&mut rd, &mut item)?;
            if self.error != ErrorType::Ok {
                if matches!(self.error, ErrorType::BadSignature | ErrorType::Corrupted) {
                    rd.pos = item.header_pos;
                }
                break;
            }
            if self.items.is_empty() {
                self.ty = item.ty;
            } else if self.items.last().unwrap().ty != item.ty {
                self.error = ErrorType::Corrupted;
                rd.pos = item.header_pos;
                break;
            }
            if item.is_trailer() {
                break;
            }
            item.main_index_for_inode = self.items.len();
            let data_size = item.pack_size();
            let is_symlink = item.is_symlink();
            let size = item.size;
            let header_pos = item.header_pos;
            self.items.push(item);

            // arc.Processed += dataSize
            if rd.pos.checked_add(data_size).is_none_or(|p| p > end_pos) {
                rd.pos = rd.pos.wrapping_add(data_size);
                self.error = ErrorType::UnexpectedEnd;
                break;
            }
            if is_symlink && data_size <= 1 << 12 && size != 0 {
                let mut buf = vec![0u8; data_size as usize];
                if rd.read(&mut buf)? != buf.len() {
                    self.error = ErrorType::UnexpectedEnd;
                    break;
                }
                let size = size as usize;
                if buf[size..].iter().any(|&c| c != 0) {
                    self.pad_error = true;
                }
                if buf[..size].contains(&0) {
                    self.symlink_error = true;
                } else {
                    buf.truncate(size);
                    self.items.last_mut().unwrap().data = buf;
                }
            } else {
                rd.skip(data_size)?;
            }
            if self.items.len() & 0xFFF == 0 {
                cb.open_set_completed(Some(self.items.len() as u64), Some(header_pos))?;
            }
        }
        self.phy_size = rd.pos;

        if self.error != ErrorType::Ok {
            if self.items.is_empty() {
                return Err(SzError::NotArchive);
            }
            if self.items.len() == 1 && self.items[0].is_bin() {
                return Err(SzError::NotArchive);
            }
        } else {
            // Read tailing zeros (512-byte alignment only).
            const TAIL_SIZE_MAX: usize = 1 << 9;
            let pos = (self.phy_size as usize) & (TAIL_SIZE_MAX - 1);
            if pos != 0 {
                let rem = TAIL_SIZE_MAX - pos;
                let mut buf = vec![0u8; rem];
                let mut rd2 = HeaderReader::new(stream.clone(), self.phy_size);
                let processed = rd2.read(&mut buf)?;
                if processed == rem && buf.iter().all(|&c| c == 0) {
                    self.phy_size += processed as u64;
                }
            }
        }

        // Group hard links by (dev, inode).
        let items = &self.items;
        let mut indices: Vec<usize> = (0..items.len()).collect();
        indices.sort_by(|&a, &b| {
            let (i1, i2) = (&items[a], &items[b]);
            i1.dev_major
                .cmp(&i2.dev_major)
                .then(i1.dev_minor.cmp(&i2.dev_minor))
                .then(i1.inode.cmp(&i2.inode))
                .then(i2.is_dir().cmp(&i1.is_dir()))
                .then(a.cmp(&b))
        });
        let mut i = 0;
        while i < indices.len() {
            let k;
            {
                let base = &self.items[indices[i]];
                if base.is_dir() {
                    i += 1;
                    continue;
                }
                if i != 0 {
                    let prev = &self.items[indices[i - 1]];
                    if !prev.is_dir() && base.is_same_inode_dev(prev) {
                        self.more_than_one_hard_links_error = true;
                    }
                }
                if base.size != 0 {
                    if base.num_links != 1 {
                        self.num_links_error = true;
                    }
                    i += 1;
                    continue;
                }
                let mut kk = i + 1;
                while kk < indices.len() {
                    let it = &self.items[indices[kk]];
                    if it.is_dir() || !it.is_same_inode_dev(base) {
                        break;
                    }
                    kk += 1;
                    if it.size != 0 {
                        break;
                    }
                }
                k = kk;
            }
            let num_links = (k - i) as u32;
            loop {
                let main = indices[k - 1];
                let item = &mut self.items[indices[i]];
                if item.num_links != num_links {
                    self.num_links_error = true;
                }
                i += 1;
                if i == k {
                    break;
                }
                item.main_index_for_inode = main;
            }
        }
        Ok(())
    }
}

impl InArchive for CpioHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        let r = self.open_impl(&stream, cb);
        if r.is_err() {
            self.close();
            return r;
        }
        self.is_arc = true;
        self.stream = Some(stream);
        Ok(())
    }

    fn close(&mut self) {
        *self = CpioHandler::default();
    }

    fn num_items(&self) -> u32 {
        self.items.len() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let item = &self.items[index as usize];
        Ok(match prop {
            PropId::Path => PropValue::Str(get_os_path(&os_string(&item.name))),
            PropId::IsDir => PropValue::Bool(item.is_dir()),
            PropId::Size => PropValue::U64(self.items[item.main_index_for_inode].size),
            PropId::PackSize => PropValue::U64(item.pack_size()),
            PropId::MTime if item.mtime != 0 => PropValue::Time(FileTime::from_unix_secs(item.mtime as i64)),
            PropId::PosixAttrib => PropValue::U32(item.mode),
            PropId::INode => PropValue::U32(item.inode),
            PropId::StreamId if !item.is_dir() => PropValue::U32(item.main_index_for_inode as u32),
            PropId::DevMajor => PropValue::U32(item.dev_major),
            PropId::DevMinor => PropValue::U32(item.dev_minor),
            PropId::UserId => PropValue::U32(item.uid),
            PropId::GroupId => PropValue::U32(item.gid),
            PropId::SymLink if item.is_symlink() && !item.data.is_empty() => PropValue::Str(os_string(&item.data)),
            PropId::Links => PropValue::U32(item.num_links),
            PropId::DeviceMajor => PropValue::U32(item.rdev_major),
            PropId::DeviceMinor => PropValue::U32(item.rdev_minor),
            PropId::Checksum if item.is_crc_format() => PropValue::U32(item.chk_sum),
            PropId::Offset => PropValue::U64(item.data_position()),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::SubType => PropValue::Str(TYPES[self.ty as usize].to_string()),
            PropId::PhySize => PropValue::U64(self.phy_size),
            PropId::INode => PropValue::Bool(true),
            PropId::ErrorFlags => {
                let mut v = 0;
                if !self.is_arc {
                    v |= error_flags::IS_NOT_ARC;
                }
                match self.error {
                    ErrorType::UnexpectedEnd => v |= error_flags::UNEXPECTED_END,
                    ErrorType::Corrupted => v |= error_flags::HEADERS_ERROR,
                    _ => {}
                }
                PropValue::U32(v)
            }
            PropId::WarningFlags => {
                let mut v = 0;
                if self.more_than_one_hard_links_error {
                    v |= error_flags::UNSUPPORTED_FEATURE;
                }
                if self.num_links_error || self.pad_error || self.symlink_error {
                    v |= error_flags::HEADERS_ERROR;
                }
                if v != 0 { PropValue::U32(v) } else { PropValue::Empty }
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
        let all: Vec<u32>;
        let indices = match indices {
            Some(i) => i,
            None => {
                all = (0..self.items.len() as u32).collect();
                &all
            }
        };
        if indices.is_empty() {
            return Ok(());
        }
        let stream = self.stream.clone().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
        let total: u64 = indices.iter().map(|&i| self.items[self.items[i as usize].main_index_for_inode].size).sum();
        cb.set_total(total);
        let ask = if test { AskMode::Test } else { AskMode::Extract };
        let mut buf = vec![0u8; 1 << 20];
        let (mut total_pack, mut total_unpack) = (0u64, 0u64);
        for (n, &index) in indices.iter().enumerate() {
            let lps = ExtractProgress { cb, in_base: total_pack, out_base: total_unpack, in_size_is_main: false };
            lps.progress(0, 0)?;
            let _ = n;
            let item2 = &self.items[index as usize];
            let item = &self.items[item2.main_index_for_inode];
            let mut out = cb.get_stream(index, ask)?;
            total_pack += item2.pack_size();
            total_unpack += item.size;
            if item2.is_dir() {
                cb.prepare(index, ask)?;
                cb.set_operation_result(index, OpResult::Ok, false)?;
                continue;
            }
            if !test && out.is_none() {
                continue;
            }
            cb.prepare(index, ask)?;
            let mut w =
                SumWriter { inner: out.as_mut().map(|w| w.as_mut() as &mut (dyn Write + Send)), sum: 0, calculate: item.is_crc_format() };
            // CopyCoder with size limit
            let mut pos = item.data_position();
            let mut rem = item.size;
            let mut copied = 0u64;
            while rem != 0 {
                let cur = rem.min(buf.len() as u64) as usize;
                let got = stream.read_at(pos, &mut buf[..cur])?;
                if got == 0 {
                    break;
                }
                w.write_all(&buf[..got])?;
                pos += got as u64;
                rem -= got as u64;
                copied += got as u64;
                lps.progress(copied, copied)?;
            }
            let sum = w.sum;
            drop(out);
            let mut res = OpResult::DataError;
            if copied == item.size {
                res = OpResult::Ok;
                if item.is_crc_format() && item.chk_sum != sum {
                    res = OpResult::CrcError;
                }
            }
            cb.set_operation_result(index, res, false)?;
        }
        let lps = ExtractProgress { cb, in_base: total_pack, out_base: total_unpack, in_size_is_main: false };
        lps.progress(0, 0)?;
        Ok(())
    }

    /// GetStream: the data of the inode's main item.
    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        let Some(stream) = self.stream.clone() else { return Ok(None) };
        let item2 = &self.items[index as usize];
        let item = &self.items[item2.main_index_for_inode];
        Ok(Some(Arc::new(SubInStream::new(stream, item.data_position(), item.size))))
    }

    fn as_out(&mut self) -> Option<&mut dyn OutArchive> {
        None
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(CpioHandler::new())
}

const SIGNATURES: &[&[u8]] = &[b"07070", &[MAGIC_BIN0, MAGIC_BIN1], &[MAGIC_BIN1, MAGIC_BIN0]];

/// REGISTER_ARC_I("Cpio", "cpio", NULL, 0xED, k_Signature, 0, kMultiSignature, IsArc_Cpio).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "Cpio",
        ext: "cpio",
        add_ext: "",
        id: 0xED,
        signatures: SIGNATURES,
        signature_offset: 0,
        flags: arc_flags::MULTI_SIGNATURE,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: Some(is_arc_cpio),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hex_record_check() {
        let mut p = b"070701".to_vec();
        p.extend(std::iter::repeat_n(b'0', 13 * 8));
        assert!(check_hex_record(&p));
        p[10] = b'a';
        assert!(check_hex_record(&p));
        p[10] = b'g';
        assert!(!check_hex_record(&p));
    }
}
