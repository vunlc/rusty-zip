//! Port of 7z2606-src/CPP/7zip/Archive/LzhHandler.cpp (the lh4..lh7 decoder is
//! `sz_implode::LzhDecoder`, a port of CPP/7zip/Compress/LzhDecoder.cpp).

use std::io::{BufReader, Write};
use std::sync::Arc;

use sz_core::archive::{AskMode, ExtractCallback, InArchive, OpenCallback};
use sz_core::error::error_flags;
use sz_core::registry::IsArcResult;
use sz_core::stream::{InStreamReader, LimitedReader, SubInStream};
use sz_core::util::{get_u16, get_u32};
use sz_core::{ArcInfo, CoderProgress, FileTime, InStreamRef, OpResult, PropId, PropValue, Result, SzError};

use crate::arj::{dos_time_to_prop, multi_byte_to_unicode};

const METHOD_ID_SIZE: usize = 5;
const EXT_ID_FILE_NAME: u8 = 0x01;
const EXT_ID_DIR_NAME: u8 = 0x02;
const EXT_ID_UNIX_TIME: u8 = 0x54;
const BASIC_PART_SIZE: usize = 22;

/// CRC-16 (-IBM, -ANSI), poly 0xA001 reflected (g_LzhCrc16Table).
static CRC16_TABLE: [u16; 256] = {
    let mut t = [0u16; 256];
    let mut i = 0;
    while i < 256 {
        let mut r = i as u32;
        let mut j = 0;
        while j < 8 {
            r = (r >> 1) ^ (0xA001 & 0u32.wrapping_sub(r & 1));
            j += 1;
        }
        t[i] = r as u16;
        i += 1;
    }
    t
};

/// LzhCrc16Update.
pub fn lzh_crc16_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc = CRC16_TABLE[((crc ^ b as u32) & 0xFF) as usize] as u32 ^ (crc >> 8);
    }
    crc
}

/// IsArc_Lzh.
pub fn is_arc_lzh(p: &[u8]) -> IsArcResult {
    if p.len() < 2 + BASIC_PART_SIZE {
        return IsArcResult::NeedMoreInput;
    }
    if p[2] != b'-' || p[3] != b'l' || p[4] != b'h' || p[6] != b'-' {
        return IsArcResult::No;
    }
    let n = p[5];
    if n != b'd' && !(b'0'..=b'7').contains(&n) {
        return IsArcResult::No;
    }
    IsArcResult::Yes
}

#[derive(Clone)]
struct Extension {
    kind: u8,
    data: Vec<u8>,
}

impl Extension {
    /// GetString: SetFrom_CalcLen (stops at the first zero).
    fn get_string(&self) -> Vec<u8> {
        let n = self.data.iter().position(|&c| c == 0).unwrap_or(self.data.len());
        self.data[..n].to_vec()
    }
}

#[derive(Clone, Default)]
struct Item {
    name: Vec<u8>,
    method: [u8; METHOD_ID_SIZE],
    level: u8,
    os_id: u8,
    pack_size: u32,
    size: u32,
    modified_time: u32,
    crc: u16,
    extensions: Vec<Extension>,
    data_position: u64,
}

impl Item {
    fn is_valid_method(&self) -> bool {
        self.method[0] == b'-' && self.method[1] == b'l' && self.method[4] == b'-'
    }
    fn is_lh_method(&self) -> bool {
        self.is_valid_method() && self.method[2] == b'h'
    }
    fn is_dir(&self) -> bool {
        self.is_lh_method() && self.method[3] == b'd'
    }
    fn is_copy_method(&self) -> bool {
        (self.is_lh_method() && self.method[3] == b'0') || (self.is_valid_method() && self.method[2] == b'z' && self.method[3] == b'4')
    }
    fn is_lh4_group_method(&self) -> bool {
        self.is_lh_method() && matches!(self.method[3], b'4'..=b'7')
    }
    fn num_dict_bits(&self) -> u32 {
        if !self.is_lh_method() {
            return 0;
        }
        match self.method[3] {
            b'1' => 12,
            b'2' | b'3' => 13,
            b'4' => 12,
            b'5' => 13,
            b'6' => 15,
            b'7' => 16,
            _ => 0,
        }
    }
    fn find_ext(&self, kind: u8) -> Option<&Extension> {
        self.extensions.iter().find(|e| e.kind == kind)
    }
    fn unix_time(&self) -> Option<u32> {
        match self.find_ext(EXT_ID_UNIX_TIME) {
            Some(e) if e.data.len() >= 4 => Some(get_u32(&e.data, 0)),
            _ => (self.level == 2).then_some(self.modified_time),
        }
    }
    fn dir_name(&self) -> Vec<u8> {
        self.find_ext(EXT_ID_DIR_NAME).map(|e| e.get_string()).unwrap_or_default()
    }
    fn file_name(&self) -> Vec<u8> {
        match self.find_ext(EXT_ID_FILE_NAME) {
            Some(e) => e.get_string(),
            None => self.name.clone(),
        }
    }
    fn get_name(&self) -> Vec<u8> {
        let mut s = self.dir_name();
        for c in s.iter_mut() {
            if *c == 0xFF {
                *c = b'\\';
            }
        }
        if !s.is_empty() && *s.last().unwrap() != b'\\' {
            s.push(b'\\');
        }
        s.extend_from_slice(&self.file_name());
        s
    }
}

const OS_PAIRS: &[(u8, &str)] = &[
    (0, "MS-DOS"),
    (b'M', "MS-DOS"),
    (b'2', "OS/2"),
    (b'9', "OS9"),
    (b'K', "OS/68K"),
    (b'3', "OS/386"),
    (b'H', "HUMAN"),
    (b'U', "UNIX"),
    (b'C', "CP/M"),
    (b'F', "FLEX"),
    (b'm', "Mac"),
    (b'R', "Runser"),
    (b'T', "TownsOS"),
    (b'X', "XOSK"),
    (b'w', "Windows 95"),
    (b'W', "Windows NT"),
    (b'J', "Java VM"),
];

const PROPS: &[PropId] =
    &[PropId::Path, PropId::IsDir, PropId::Size, PropId::PackSize, PropId::MTime, PropId::Crc, PropId::Method, PropId::HostOS];

/// Sequential reader over the archive stream (ReadStream semantics: short reads at EOF).
struct SeqIn<'a> {
    stream: &'a InStreamRef,
    pos: u64,
}

impl SeqIn<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let n = self.stream.read_full_at(self.pos, buf)?;
        self.pos += n as u64;
        Ok(n)
    }
    /// ReadStream_FALSE: Ok(false) if fewer bytes are available.
    fn read_exact(&mut self, buf: &mut [u8]) -> Result<bool> {
        Ok(self.read(buf)? == buf.len())
    }
}

enum NextItem {
    /// S_OK; `filled` tells whether an item was read.
    Ok(bool),
    /// S_FALSE: headers error.
    False,
}

fn calc_sum(data: &[u8]) -> u8 {
    data.iter().fold(0u8, |a, &b| a.wrapping_add(b))
}

/// GetNextItem.
fn get_next_item(s: &mut SeqIn<'_>, item: &mut Item) -> Result<NextItem> {
    let mut start = [0u8; 2];
    let n = s.read(&mut start)?;
    if n == 0 {
        return Ok(NextItem::Ok(false));
    }
    if n == 1 {
        return Ok(if start[0] == 0 { NextItem::Ok(false) } else { NextItem::False });
    }
    if start[0] == 0 && start[1] == 0 {
        return Ok(NextItem::Ok(false));
    }
    let mut header = [0u8; 256];
    let n = s.read(&mut header[..BASIC_PART_SIZE])?;
    if n != BASIC_PART_SIZE {
        return Ok(if start[0] == 0 { NextItem::Ok(false) } else { NextItem::False });
    }
    item.method.copy_from_slice(&header[..METHOD_ID_SIZE]);
    if !item.is_valid_method() {
        return Ok(NextItem::Ok(false));
    }
    let mut p = METHOD_ID_SIZE;
    item.pack_size = get_u32(&header, p);
    item.size = get_u32(&header, p + 4);
    item.modified_time = get_u32(&header, p + 8);
    item.level = header[p + 13];
    p += 14;
    if item.level > 2 {
        return Ok(NextItem::False);
    }
    let header_size: usize;
    if item.level < 2 {
        header_size = start[0] as usize;
        if header_size < BASIC_PART_SIZE {
            return Ok(NextItem::False);
        }
        if !s.read_exact(&mut header[BASIC_PART_SIZE..header_size])? {
            return Ok(NextItem::False);
        }
        if start[1] != calc_sum(&header[..header_size]) {
            return Ok(NextItem::False);
        }
        let name_len = header[p] as usize;
        p += 1;
        if p + name_len + 2 > header_size {
            return Ok(NextItem::False);
        }
        let raw = &header[p..p + name_len];
        let n = raw.iter().position(|&c| c == 0).unwrap_or(name_len);
        item.name = raw[..n].to_vec();
        p += name_len;
    } else {
        header_size = start[0] as usize | ((start[1] as usize) << 8);
    }
    item.crc = get_u16(&header, p);
    p += 2;
    if item.level != 0 {
        if item.level == 2 && !s.read_exact(&mut header[BASIC_PART_SIZE..BASIC_PART_SIZE + 2])? {
            return Ok(NextItem::False);
        }
        if p + 3 > header_size {
            return Ok(NextItem::False);
        }
        item.os_id = header[p];
        p += 1;
        let mut next_size = get_u16(&header, p) as usize;
        while next_size != 0 {
            if next_size < 3 {
                return Ok(NextItem::False);
            }
            if item.level == 1 {
                if (item.pack_size as usize) < next_size {
                    return Ok(NextItem::False);
                }
                item.pack_size -= next_size as u32;
            }
            if item.extensions.len() >= 1 << 8 {
                return Ok(NextItem::False);
            }
            let mut kind = [0u8; 1];
            if !s.read_exact(&mut kind)? {
                return Ok(NextItem::False);
            }
            next_size -= 3;
            let mut data = vec![0u8; next_size];
            if !s.read_exact(&mut data)? {
                return Ok(NextItem::False);
            }
            item.extensions.push(Extension { kind: kind[0], data });
            let mut hdr2 = [0u8; 2];
            if !s.read_exact(&mut hdr2)? {
                return Ok(NextItem::False);
            }
            next_size = get_u16(&hdr2, 0) as usize;
        }
    }
    Ok(NextItem::Ok(true))
}

/// COutStreamWithCRC of LzhHandler.cpp (CRC-16).
struct OutCrc16 {
    stream: Option<Box<dyn Write + Send>>,
    crc: u32,
}

impl Write for OutCrc16 {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let n = match &mut self.stream {
            Some(s) => s.write(data)?,
            None => data.len(),
        };
        self.crc = lzh_crc16_update(self.crc, &data[..n]);
        Ok(n)
    }
    fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
        if let Some(s) = &mut self.stream {
            s.write_all(data)?;
        }
        self.crc = lzh_crc16_update(self.crc, data);
        Ok(())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match &mut self.stream {
            Some(s) => s.flush(),
            None => Ok(()),
        }
    }
}

struct LocalProgress<'a> {
    cb: &'a dyn ExtractCallback,
    base_out: u64,
}

impl CoderProgress for LocalProgress<'_> {
    fn progress(&self, _in_size: u64, out_size: u64) -> Result<()> {
        self.cb.set_completed(self.base_out + out_size)
    }
}

/// LZH / LHA archive handler (read-only).
#[derive(Default)]
pub struct LzhHandler {
    items: Vec<Item>,
    stream: Option<InStreamRef>,
    phy_size: u64,
    error_flags: u32,
    is_arc: bool,
}

impl LzhHandler {
    pub fn new() -> Self {
        Self::default()
    }

    fn extract_item(&self, index: u32, test: bool, cb: &dyn ExtractCallback, base_out: u64) -> Result<u64> {
        let item = &self.items[index as usize];
        let ask_mode = if test { AskMode::Test } else { AskMode::Extract };
        let real_out = cb.get_stream(index, ask_mode)?;
        if item.is_dir() {
            cb.prepare(index, ask_mode)?;
            drop(real_out);
            cb.set_operation_result(index, OpResult::Ok, false)?;
            return Ok(0);
        }
        if !test && real_out.is_none() {
            return Ok(0);
        }
        cb.prepare(index, ask_mode)?;
        let stream = self.stream.as_ref().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
        let mut out = OutCrc16 { stream: real_out, crc: 0 };
        let mut input = BufReader::with_capacity(
            1 << 16,
            LimitedReader::new(InStreamReader::at(stream.clone(), item.data_position), item.pack_size as u64),
        );
        let mut op_res = OpResult::Ok;
        let res: Result<bool>;
        if item.is_copy_method() {
            res = sz_core::stream::copy_with_progress(&mut input, &mut out, |n| cb.set_completed(base_out + n))
                .map(|n| n == item.pack_size as u64);
        } else if item.is_lh4_group_method() {
            let mut d = sz_implode::LzhDecoder::new();
            d.set_dict_size(1u32 << item.num_dict_bits());
            let progress = LocalProgress { cb, base_out };
            res = d.code(&mut input, &mut out, item.size, Some(&progress)).map(|_| d.input_processed_size() == item.pack_size as u64);
        } else {
            op_res = OpResult::UnsupportedMethod;
            res = Ok(true);
        }
        if op_res == OpResult::Ok {
            match res {
                Ok(true) => {
                    if out.crc != item.crc as u32 {
                        op_res = OpResult::CrcError;
                    }
                }
                Ok(false) | Err(SzError::Data(_)) | Err(SzError::UnexpectedEnd) => op_res = OpResult::DataError,
                Err(e) => return Err(e),
            }
        }
        out.flush()?;
        drop(out);
        cb.set_operation_result(index, op_res, false)?;
        Ok(item.size as u64)
    }
}

impl InArchive for LzhHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        let end_pos = stream.size()?;
        let mut s = SeqIn { stream: &stream, pos: 0 };
        let mut need_set_total = true;
        loop {
            let mut item = Item::default();
            let res = get_next_item(&mut s, &mut item)?;
            item.data_position = s.pos;
            let filled = match res {
                NextItem::False => {
                    self.error_flags = error_flags::HEADERS_ERROR;
                    break;
                }
                NextItem::Ok(f) => f,
            };
            self.phy_size = item.data_position;
            if !filled {
                break;
            }
            let pack = item.pack_size as u64;
            let data_pos = item.data_position;
            self.items.push(item);
            self.is_arc = true;
            let new_pos = data_pos + pack;
            s.pos = new_pos;
            if new_pos > end_pos {
                self.phy_size = end_pos;
                self.error_flags = error_flags::UNEXPECTED_END;
                break;
            }
            self.phy_size = new_pos;
            if need_set_total {
                cb.open_set_total(None, Some(end_pos));
                need_set_total = false;
            }
            if self.items.len().is_multiple_of(100) {
                cb.open_set_completed(Some(self.items.len() as u64), Some(data_pos))?;
            }
        }
        if self.items.is_empty() {
            return Err(SzError::NotArchive);
        }
        self.stream = Some(stream);
        Ok(())
    }

    fn close(&mut self) {
        self.is_arc = false;
        self.phy_size = 0;
        self.error_flags = 0;
        self.items.clear();
        self.stream = None;
    }

    fn num_items(&self) -> u32 {
        self.items.len() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let item = self.items.get(index as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
        Ok(match prop {
            PropId::Path => {
                let mut s = crate::common::item_name_utils::win_path_to_os_path(&multi_byte_to_unicode(&item.get_name()));
                if s.ends_with('/') {
                    s.pop();
                }
                if s.is_empty() { PropValue::Empty } else { PropValue::Str(s) }
            }
            PropId::IsDir => PropValue::Bool(item.is_dir()),
            PropId::Size => PropValue::U64(item.size as u64),
            PropId::PackSize => PropValue::U64(item.pack_size as u64),
            PropId::Crc => PropValue::U32(item.crc as u32),
            PropId::HostOS => {
                // TypePairToString takes the last matching pair.
                let name = OS_PAIRS.iter().rev().find(|p| p.0 == item.os_id).map(|p| p.1);
                PropValue::Str(name.map(|s| s.to_string()).unwrap_or_else(|| item.os_id.to_string()))
            }
            PropId::MTime => match item.unix_time() {
                Some(t) => PropValue::Time(FileTime::from_unix_secs(t as i64)),
                None => dos_time_to_prop(item.modified_time),
            },
            PropId::Method => {
                let n = item.method.iter().position(|&c| c == 0).unwrap_or(METHOD_ID_SIZE);
                PropValue::Str(multi_byte_to_unicode(&item.method[..n]))
            }
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::PhySize => PropValue::U64(self.phy_size),
            PropId::ErrorFlags => {
                let mut v = self.error_flags;
                if !self.is_arc {
                    v |= error_flags::IS_NOT_ARC;
                }
                PropValue::U32(v)
            }
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        &[]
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
            total += self.items.get(i as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?.size as u64;
        }
        cb.set_total(total);
        let mut done = 0u64;
        for &index in indices {
            cb.set_completed(done)?;
            done += self.extract_item(index, test, cb, done)?;
        }
        cb.set_completed(done)
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        // Not in 7-Zip (no IInArchiveGetStream): stored items exposed for nested archives.
        let item = self.items.get(index as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
        if !item.is_copy_method() || item.size != item.pack_size {
            return Ok(None);
        }
        let Some(s) = &self.stream else { return Ok(None) };
        Ok(Some(Arc::new(SubInStream::new(s.clone(), item.data_position, item.pack_size as u64))))
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(LzhHandler::new())
}

/// REGISTER_ARC_I("Lzh", "lzh lha", NULL, 6, k_Signature, 2, 0, IsArc_Lzh).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "Lzh",
        ext: "lzh lha",
        add_ext: "",
        id: 6,
        signatures: &[b"-lh"],
        signature_offset: 2,
        flags: 0,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: Some(is_arc_lzh),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn crc16() {
        // CRC-16/ARC check value
        assert_eq!(lzh_crc16_update(0, b"123456789"), 0xBB3D);
    }
}
