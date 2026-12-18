//! Port of 7z2606-src/CPP/7zip/Archive/ArHandler.cpp (REGISTER_ARC_I "Ar", read only):
//! Unix ar (GNU/SVR4 and BSD long names), static libraries (`.a` symbol tables shown as
//! "1.txt" / "2.txt"), Microsoft `.lib` (second linker member) and Debian packages (`.deb`,
//! `MainSubfile` = the single `data.tar.*`).

use crate::common::item_name_utils::get_os_path_remove_tail_slash;
use crate::gz::stream_common::ExtractProgress;
use crate::tar::input::HeaderReader;
use crate::tar::str_to_int::{dec_u64, oct_u64};
use std::io::Write;
use std::sync::Arc;
use sz_core::error::error_flags;
use sz_core::stream::{MemInStream, SubInStream};
use sz_core::{
    ArcInfo, AskMode, CoderProgress, ExtractCallback, FileTime, InArchive, InStreamRef, IsArcResult, OpResult, OpenCallback, OutArchive,
    PropId, PropValue, Result, SzError,
};

const SIGNATURE: [u8; 8] = *b"!<arch>\n";

const NAME_SIZE: usize = 16;
const TIME_SIZE: usize = 12;
const USER_SIZE: usize = 6;
const MODE_SIZE: usize = 8;
const SIZE_SIZE: usize = 10;
const HEADER_SIZE: usize = NAME_SIZE + TIME_SIZE + USER_SIZE * 2 + MODE_SIZE + SIZE_SIZE + 1 + 1;

/// EType.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum ArType {
    #[default]
    Ar,
    ALib,
    Deb,
    Lib,
}

const TYPE_EXTENSIONS: [&str; 4] = ["ar", "a", "deb", "lib"];

/// CItem.
#[derive(Debug, Clone, Default)]
struct Item {
    name: Vec<u8>,
    size: u64,
    mtime: u32,
    user: u32,
    group: u32,
    mode: u32,
    header_pos: u64,
    header_size: u64,
    text_file_index: i32,
    same_name_index: i32,
}

impl Item {
    fn data_pos(&self) -> u64 {
        self.header_pos + self.header_size
    }
    fn first(&self) -> u8 {
        self.name.first().copied().unwrap_or(0)
    }
}

/// RemoveTailSpaces.
fn remove_tail_spaces(s: &[u8]) -> &[u8] {
    let n = s.iter().rposition(|&c| c != b' ').map_or(0, |p| p + 1);
    &s[..n]
}

/// The string as a C string (stops at the first NUL).
fn c_str(s: &[u8]) -> &[u8] {
    &s[..s.iter().position(|&c| c == 0).unwrap_or(s.len())]
}

/// OctalToNumber32.
fn octal_to_number32(s: &[u8]) -> Option<u32> {
    let sz = c_str(remove_tail_spaces(s));
    if sz.is_empty() || sz == b"-1" {
        return Some(0);
    }
    let (v, end) = oct_u64(sz);
    (end == sz.len() && v <= u32::MAX as u64).then_some(v as u32)
}

/// DecimalToNumber.
fn decimal_to_number(s: &[u8]) -> Option<u64> {
    let sz = c_str(remove_tail_spaces(s));
    if sz.is_empty() || sz == b"-1" {
        return Some(0);
    }
    let (v, end) = dec_u64(sz);
    (end == sz.len()).then_some(v)
}

/// DecimalToNumber32.
fn decimal_to_number32(s: &[u8]) -> Option<u32> {
    let v = decimal_to_number(s)?;
    (v <= u32::MAX as u64).then_some(v as u32)
}

/// CInArchive::GetNextItem. `Ok(false)` = not filled; `Err(NotArchive)` = S_FALSE.
fn get_next_item(rd: &mut HeaderReader, item: &mut Item, bsd: &mut bool) -> Result<bool> {
    let mut header = [0u8; HEADER_SIZE];
    item.header_pos = rd.pos;
    item.header_size = HEADER_SIZE as u64;
    let n = rd.read(&mut header)?;
    if n != HEADER_SIZE {
        return Ok(false);
    }
    if header[HEADER_SIZE - 2] != 0x60 || header[HEADER_SIZE - 1] != 0x0A {
        return Ok(false);
    }
    if header[..HEADER_SIZE - 2].contains(&0) {
        return Ok(false);
    }
    let s_false = || SzError::NotArchive;
    let mut long_name_len = 0u32;
    let cur = &header[..];
    if cur[0] == b'#' && cur[1] == b'1' && cur[2] == b'/' && cur[3] != 0 {
        long_name_len = decimal_to_number32(&cur[3..NAME_SIZE]).ok_or_else(s_false)?;
        if long_name_len >= 1 << 12 {
            long_name_len = 0;
        }
    } else {
        item.name = remove_tail_spaces(&cur[..NAME_SIZE]).to_vec();
    }
    let mut p = NAME_SIZE;
    item.mtime = decimal_to_number32(&cur[p..p + TIME_SIZE]).ok_or_else(s_false)?;
    p += TIME_SIZE;
    item.user = decimal_to_number32(&cur[p..p + USER_SIZE]).ok_or_else(s_false)?;
    p += USER_SIZE;
    item.group = decimal_to_number32(&cur[p..p + USER_SIZE]).ok_or_else(s_false)?;
    p += USER_SIZE;
    item.mode = octal_to_number32(&cur[p..p + MODE_SIZE]).ok_or_else(s_false)?;
    p += MODE_SIZE;
    item.size = decimal_to_number(&cur[p..p + SIZE_SIZE]).ok_or_else(s_false)?;

    if long_name_len != 0 && long_name_len as u64 <= item.size {
        *bsd = true;
        let mut s = vec![0u8; long_name_len as usize];
        let n = rd.read(&mut s)?;
        s.truncate(n);
        item.name = c_str(&s).to_vec();
        if n != long_name_len as usize {
            return Ok(false);
        }
        item.size -= long_name_len as u64;
        item.header_size += long_name_len as u64;
    }
    Ok(true)
}

/// NArchive::NAr::CHandler.
#[derive(Default)]
pub struct ArHandler {
    is_arc: bool,
    items: Vec<Item>,
    stream: Option<InStreamRef>,
    phy_size: u64,
    main_subfile: Option<u32>,
    ty: ArType,
    sub_type_bsd: bool,
    long_names_file_index: Option<usize>,
    num_lib_files: usize,
    error_message: String,
    lib_files: [Vec<u8>; 2],
}

/// kProps.
pub const PROPS: [PropId; 6] = [PropId::Path, PropId::Size, PropId::MTime, PropId::PosixAttrib, PropId::UserId, PropId::GroupId];
/// kArcProps.
pub const ARC_PROPS: [PropId; 1] = [PropId::SubType];

fn get_be32(p: &[u8]) -> u32 {
    u32::from_be_bytes(p[..4].try_into().unwrap())
}
fn get_ui32(p: &[u8]) -> u32 {
    u32::from_le_bytes(p[..4].try_into().unwrap())
}
fn get32(p: &[u8], be: bool) -> u32 {
    if be { get_be32(p) } else { get_ui32(p) }
}

/// `Err(())` = S_FALSE.
type SFalse = std::result::Result<(), ()>;

impl ArHandler {
    pub fn new() -> Self {
        Self::default()
    }

    fn update_error_message(&mut self, s: &str) {
        if !self.error_message.is_empty() {
            self.error_message.push('\n');
        }
        self.error_message.push_str(s);
    }

    fn read_data(stream: &InStreamRef, pos: u64, size: usize) -> Result<Option<Vec<u8>>> {
        let mut p = vec![0u8; size];
        let mut done = 0;
        while done < size {
            let n = stream.read_at(pos + done as u64, &mut p[done..])?;
            if n == 0 {
                return Ok(None);
            }
            done += n;
        }
        Ok(Some(p))
    }

    /// ParseLongNames. `Ok(false)` = S_FALSE.
    fn parse_long_names(&mut self, stream: &InStreamRef) -> Result<bool> {
        let Some(file_index) = self.items.iter().position(|it| it.name == b"//") else { return Ok(true) };
        let item = &self.items[file_index];
        if item.size > 1 << 30 {
            return Ok(false);
        }
        let size = item.size as usize;
        // ReadStream_FALSE: a short read is an error (S_FALSE)
        let Some(p) = Self::read_data(stream, item.data_pos(), size)? else { return Ok(false) };
        for item2 in self.items.iter_mut() {
            if item2.first() != b'/' {
                continue;
            }
            let ptr = c_str(&item2.name[1..]);
            let (pos, end) = crate::tar::str_to_int::dec_u32(ptr);
            if end != ptr.len() || end == 0 {
                continue;
            }
            let mut pos = pos as usize;
            if pos >= size {
                continue;
            }
            let start = pos;
            loop {
                if pos >= size {
                    return Ok(false);
                }
                let c = p[pos];
                if c == 0 || c == 0x0A {
                    break;
                }
                pos += 1;
            }
            item2.name = p[start..pos].to_vec();
        }
        self.long_names_file_index = Some(file_index);
        Ok(true)
    }

    /// ChangeDuplicateNames.
    fn change_duplicate_names(&mut self) {
        for i in 1..self.items.len() {
            if self.items[i].first() == b'/' {
                continue;
            }
            if self.items[i].name == self.items[i - 1].name {
                if self.items[i - 1].same_name_index < 0 {
                    self.items[i - 1].same_name_index = 0;
                }
                self.items[i].same_name_index = self.items[i - 1].same_name_index + 1;
            }
        }
        for item in self.items.iter_mut() {
            if item.same_name_index < 0 {
                continue;
            }
            let mut n = format!("{}.", item.same_name_index + 1).into_bytes();
            n.extend_from_slice(&item.name);
            item.name = n;
        }
    }

    /// FindItem: binary search by header position.
    fn find_item(&self, offset: u32) -> Option<usize> {
        let (mut left, mut right) = (0, self.items.len());
        while left != right {
            let mid = (left + right) / 2;
            let mid_val = self.items[mid].header_pos;
            if offset as u64 == mid_val {
                return Some(mid);
            }
            if (offset as u64) < mid_val {
                right = mid;
            } else {
                left = mid + 1;
            }
        }
        None
    }

    /// AddFunc.
    fn add_func(&mut self, offset: u32, data: &[u8], pos: &mut usize) -> SFalse {
        let file_index = self.find_item(offset).ok_or(())?;
        let mut i = *pos;
        loop {
            if i >= data.len() {
                return Err(());
            }
            let c = data[i];
            i += 1;
            if c == 0 {
                break;
            }
        }
        let name = &self.items[file_index].name;
        let s = &mut self.lib_files[self.num_lib_files];
        s.extend_from_slice(name);
        if name.last() == Some(&b'/') {
            s.pop();
        }
        s.extend_from_slice(b"    ");
        s.extend_from_slice(c_str(&data[*pos..]));
        s.push(b'\n');
        *pos = i;
        Ok(())
    }

    /// ParseLibSymbols. `Ok(Err(()))` = S_FALSE.
    fn parse_lib_symbols(&mut self, stream: &InStreamRef, file_index: usize) -> Result<SFalse> {
        let item = &self.items[file_index];
        if item.name != b"/" && item.name != b"__.SYMDEF" && item.name != b"__.SYMDEF SORTED" {
            return Ok(Ok(()));
        }
        if item.size > 1 << 30 || item.size < 4 {
            return Ok(Ok(()));
        }
        let size = item.size as usize;
        let is_gnu_or_ms = item.name == b"/";
        let Some(p) = Self::read_data(stream, item.data_pos(), size)? else { return Ok(Err(())) };
        let mut pos;

        if !is_gnu_or_ms {
            // "__.SYMDEF" parsing (BSD)
            let mut found = false;
            pos = 0;
            for be in [false, true] {
                let table_size = get32(&p, be) as usize;
                pos = 4;
                if size - pos < table_size || table_size & 7 != 0 {
                    continue;
                }
                let mut names_start = pos + table_size;
                if size - names_start < 4 {
                    continue;
                }
                let names_size = get32(&p[names_start..], be) as usize;
                names_start += 4;
                if names_start + names_size != size {
                    continue;
                }
                let num_symbols = table_size >> 3;
                let names = &p[names_start..names_start + names_size];
                let mut i = 0;
                while i < num_symbols {
                    let mut name_pos = get32(&p[pos..], be) as usize;
                    let offset = get32(&p[pos + 4..], be);
                    if self.add_func(offset, names, &mut name_pos).is_err() {
                        break;
                    }
                    i += 1;
                    pos += 8;
                }
                if i == num_symbols {
                    pos = size;
                    self.ty = ArType::ALib;
                    self.sub_type_bsd = true;
                    found = true;
                    break;
                }
            }
            if !found {
                return Ok(Err(()));
            }
        } else if self.num_lib_files == 0 {
            // archive symbol table (GNU)
            let num_symbols = get_be32(&p) as usize;
            pos = 4;
            if num_symbols > (size - pos) / 4 {
                return Ok(Err(()));
            }
            pos += 4 * num_symbols;
            for i in 0..num_symbols {
                let offset = get_be32(&p[4 + i * 4..]);
                if self.add_func(offset, &p, &mut pos).is_err() {
                    return Ok(Err(()));
                }
            }
            self.ty = ArType::ALib;
        } else {
            // Second linker file (Microsoft .lib)
            let num_members = get_ui32(&p) as usize;
            pos = 4;
            if num_members > (size - pos) / 4 {
                return Ok(Err(()));
            }
            pos += 4 * num_members;
            if size - pos < 4 {
                return Ok(Err(()));
            }
            let num_symbols = get_ui32(&p[pos..]) as usize;
            pos += 4;
            if num_symbols > (size - pos) / 2 {
                return Ok(Err(()));
            }
            let index_start = pos;
            pos += 2 * num_symbols;
            for i in 0..num_symbols {
                let index = u16::from_le_bytes([p[index_start + i * 2], p[index_start + i * 2 + 1]]) as usize;
                if index == 0 || index > num_members {
                    return Ok(Err(()));
                }
                let offset = get_ui32(&p[index * 4..]);
                if self.add_func(offset, &p, &mut pos).is_err() {
                    return Ok(Err(()));
                }
            }
            self.ty = ArType::Lib;
        }
        // size can be 2-byte aligned in linux files
        if pos != size && pos + (pos & 1) != size {
            return Ok(Err(()));
        }
        self.items[file_index].text_file_index = self.num_lib_files as i32;
        self.num_lib_files += 1;
        Ok(Ok(()))
    }

    fn open_impl(&mut self, stream: &InStreamRef, cb: &dyn OpenCallback) -> Result<()> {
        let file_size = stream.size()?;
        let mut sig = [0u8; 8];
        if file_size < 8 {
            return Err(SzError::NotArchive);
        }
        stream.read_exact_at(0, &mut sig)?;
        if sig != SIGNATURE {
            return Err(SzError::NotArchive);
        }
        let mut rd = HeaderReader::new(stream.clone(), 8);
        cb.open_set_total(None, Some(file_size));
        cb.open_set_completed(Some(self.items.len() as u64), Some(rd.pos))?;
        let mut bsd = false;
        let mut item = Item { text_file_index: -1, same_name_index: -1, ..Item::default() };
        loop {
            if !get_next_item(&mut rd, &mut item, &mut bsd)? {
                break;
            }
            self.items.push(item.clone());
            // SkipData: Seek(dataSize + (dataSize & 1), CUR)
            rd.skip(item.size + (item.size & 1))?;
            if self.items.len() & 0xFF == 0 {
                cb.open_set_completed(Some(self.items.len() as u64), Some(rd.pos))?;
            }
        }
        if self.items.is_empty() && rd.pos != file_size {
            return Err(SzError::NotArchive);
        }
        self.is_arc = true;
        self.sub_type_bsd = bsd;

        if !self.parse_long_names(stream)? {
            self.update_error_message("Long file names parsing error");
        }
        if let Some(i) = self.long_names_file_index {
            self.items.remove(i);
        }

        if self.items.first().is_some_and(|it| it.name == b"debian-binary") {
            self.ty = ArType::Deb;
            self.items.remove(0);
            for (i, it) in self.items.iter().enumerate() {
                if it.name.starts_with(b"data.tar.") {
                    if self.main_subfile.is_none() {
                        self.main_subfile = Some(i as u32);
                    } else {
                        self.main_subfile = None;
                        break;
                    }
                }
            }
        } else {
            self.change_duplicate_names();
            let mut error = false;
            for li in 0..2.min(self.items.len()) {
                if self.parse_lib_symbols(stream, li)?.is_err() {
                    error = true;
                }
            }
            if error {
                self.update_error_message("Library symbols information error");
            }
        }
        self.phy_size = rd.pos;
        Ok(())
    }

    fn item_size(&self, item: &Item) -> u64 {
        if item.text_file_index >= 0 { self.lib_files[item.text_file_index as usize].len() as u64 } else { item.size }
    }
}

impl InArchive for ArHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        if let Err(e) = self.open_impl(&stream, cb) {
            self.close();
            return Err(e);
        }
        self.stream = Some(stream);
        Ok(())
    }

    fn close(&mut self) {
        *self = ArHandler::default();
    }

    fn num_items(&self) -> u32 {
        self.items.len() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let item = &self.items[index as usize];
        Ok(match prop {
            PropId::Path => {
                if item.text_file_index >= 0 {
                    PropValue::Str(if item.text_file_index == 0 { "1.txt" } else { "2.txt" }.into())
                } else {
                    PropValue::Str(get_os_path_remove_tail_slash(&crate::common::utf_convert::utf8_to_unicode(&item.name)))
                }
            }
            PropId::Size | PropId::PackSize => PropValue::U64(self.item_size(item)),
            PropId::MTime if item.mtime != 0 => PropValue::Time(FileTime::from_unix_secs(item.mtime as i64)),
            PropId::UserId if item.user != 0 => PropValue::U32(item.user),
            PropId::GroupId if item.group != 0 => PropValue::U32(item.group),
            PropId::PosixAttrib if item.text_file_index < 0 => PropValue::U32(item.mode),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::PhySize => PropValue::U64(self.phy_size),
            PropId::MainSubfile => match self.main_subfile {
                Some(i) => PropValue::U32(i),
                None => PropValue::Empty,
            },
            PropId::Extension => PropValue::Str(TYPE_EXTENSIONS[self.ty as usize].into()),
            PropId::ShortComment | PropId::SubType => {
                let mut s = TYPE_EXTENSIONS[self.ty as usize].to_string();
                if self.sub_type_bsd {
                    s.push_str(":BSD");
                }
                PropValue::Str(s)
            }
            PropId::ErrorFlags => PropValue::U32(if self.is_arc { 0 } else { error_flags::IS_NOT_ARC }),
            PropId::Warning if !self.error_message.is_empty() => PropValue::Str(self.error_message.clone()),
            PropId::IsNotArcType if self.ty != ArType::Deb => PropValue::Bool(true),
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
        let total: u64 = indices.iter().map(|&i| self.item_size(&self.items[i as usize])).sum();
        cb.set_total(total);
        let ask = if test { AskMode::Test } else { AskMode::Extract };
        let mut buf = vec![0u8; 1 << 20];
        let mut current_total = 0u64;
        for &index in indices {
            let lps = ExtractProgress { cb, in_base: current_total, out_base: current_total, in_size_is_main: false };
            lps.progress(0, 0)?;
            let item = &self.items[index as usize];
            let mut out = cb.get_stream(index, ask)?;
            current_total += self.item_size(item);
            if !test && out.is_none() {
                continue;
            }
            cb.prepare(index, ask)?;
            if test {
                // 7-Zip doesn't read the data in test mode
                cb.set_operation_result(index, OpResult::Ok, false)?;
                continue;
            }
            let mut res = OpResult::Ok;
            if item.text_file_index >= 0 {
                if let Some(w) = out.as_mut() {
                    w.write_all(&self.lib_files[item.text_file_index as usize])?;
                }
            } else {
                let mut pos = item.data_pos();
                let mut rem = item.size;
                let mut copied = 0;
                while rem != 0 {
                    let cur = rem.min(buf.len() as u64) as usize;
                    let got = stream.read_at(pos, &mut buf[..cur])?;
                    if got == 0 {
                        break;
                    }
                    if let Some(w) = out.as_mut() {
                        w.write_all(&buf[..got])?;
                    }
                    pos += got as u64;
                    rem -= got as u64;
                    copied += got as u64;
                    lps.progress(copied, copied)?;
                }
                if copied != item.size {
                    res = OpResult::DataError;
                }
            }
            drop(out);
            cb.set_operation_result(index, res, false)?;
        }
        let lps = ExtractProgress { cb, in_base: current_total, out_base: current_total, in_size_is_main: false };
        lps.progress(0, 0)?;
        Ok(())
    }

    /// GetStream.
    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        let Some(stream) = self.stream.clone() else { return Ok(None) };
        let item = &self.items[index as usize];
        if item.text_file_index >= 0 {
            let data = self.lib_files[item.text_file_index as usize].clone();
            return Ok(Some(Arc::new(MemInStream::new(data))));
        }
        Ok(Some(Arc::new(SubInStream::new(stream, item.data_pos(), item.size))))
    }

    fn as_out(&mut self) -> Option<&mut dyn OutArchive> {
        None
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(ArHandler::new())
}

const SIGNATURES: &[&[u8]] = &[&SIGNATURE];

/// REGISTER_ARC_I("Ar", "ar a deb udeb lib", NULL, 0xEC, kSignature, 0, 0, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "Ar",
        ext: "ar a deb udeb lib",
        add_ext: "",
        id: 0xEC,
        signatures: SIGNATURES,
        signature_offset: 0,
        flags: 0,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: None,
    }
}

/// 7-Zip registers ar / deb / lib as one format ("Ar"); the sub-type is reported through
/// `SubType` / `Extension`.
pub fn arc_infos() -> Vec<ArcInfo> {
    vec![arc_info()]
}

/// Signature check usable as an IsArc function (7-Zip has none for Ar).
pub fn is_arc_ar(p: &[u8]) -> IsArcResult {
    if p.len() < SIGNATURE.len() {
        return if SIGNATURE.starts_with(p) { IsArcResult::NeedMoreInput } else { IsArcResult::No };
    }
    if p[..8] == SIGNATURE { IsArcResult::Yes } else { IsArcResult::No }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn numbers() {
        assert_eq!(decimal_to_number(b"123   "), Some(123));
        assert_eq!(decimal_to_number(b"      "), Some(0));
        assert_eq!(decimal_to_number(b"-1    "), Some(0));
        assert_eq!(decimal_to_number(b"12 3  "), None);
        assert_eq!(octal_to_number32(b"100644  "), Some(0o100644));
        assert_eq!(octal_to_number32(b"8"), None);
    }
}
