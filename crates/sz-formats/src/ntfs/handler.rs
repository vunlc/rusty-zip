//! Port of 7z2606-src/CPP/7zip/Archive/NtfsHandler.cpp: CHeader, CAttr, CMftRec, CDatabase and
//! CHandler (IInArchive + IArchiveGetRawProps + IInArchiveGetStream + ISetProperties).

use super::stream::{EMPTY_EXTENT, Extent, NtfsInStream};
use crate::common::method_props::prop_to_bool;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use sz_core::stream::MemInStream;
use sz_core::util::{get_u16, get_u32, get_u64};
use sz_core::{
    AskMode, ExtractCallback, FileTime, InArchive, InStream, InStreamRef, OpResult, OpenCallback, PropId, PropSlot, PropValue, Result,
    SzError,
};

const VIRTUAL_FOLDER_SYSTEM: &str = "[SYSTEM]";
const VIRTUAL_FOLDER_LOST_NORMAL: &str = "[LOST]";
const VIRTUAL_FOLDER_LOST_DELETED: &str = "[UNKNOWN]";
const NUM_SYS_RECS: usize = 16;

const REC_INDEX_VOLUME: usize = 3;
const REC_INDEX_ROOT_DIR: usize = 5;
const REC_INDEX_BAD_CLUS: usize = 8;
const REC_INDEX_SECURITY: usize = 9;

/// k_Signature (at offset 3).
pub const SIGNATURE: [u8; 9] = *b"NTFS    \0";

const K_MFT_RECORD_SIZE_LOG_MAX: u32 = 12;

/// CHeader.
#[derive(Debug, Clone, Copy, Default)]
pub struct Header {
    pub sector_size_log: u32,
    pub cluster_size_log: u32,
    pub mft_record_size_log: u32,
    pub num_sectors: u64,
    pub num_clusters: u64,
    pub mft_cluster: u64,
    pub serial_number: u64,
}

fn get_log(num: u32) -> u32 {
    let mut i = 0;
    while i < 31 {
        if 1u32 << i == num {
            break;
        }
        i += 1;
    }
    i
}

impl Header {
    pub fn phy_size_clusters(&self) -> u64 {
        self.num_clusters << self.cluster_size_log
    }
    pub fn phy_size_max(&self) -> u64 {
        (self.num_sectors + 1) << self.sector_size_log
    }
    pub fn cluster_size(&self) -> u32 {
        1u32 << self.cluster_size_log
    }

    /// CHeader::Parse (`p` holds at least 512 bytes).
    pub fn parse(p: &[u8]) -> Option<Header> {
        if get_u16(p, 0x1FE) != 0xAA55 {
            return None;
        }
        if p[0] != 0xE9 && (p[0] != 0xEB || p[2] != 0x90) {
            return None;
        }
        if p[3..3 + SIGNATURE.len()] != SIGNATURE {
            return None;
        }
        if p[14..21].iter().any(|&b| b != 0) {
            return None;
        }
        let mut h = Header::default();
        let t = get_log(get_u16(p, 11) as u32);
        if !(9..=12).contains(&t) {
            return None;
        }
        h.sector_size_log = t;
        let v = p[13] as u32;
        let sectors_per_cluster_log = if v <= 0x80 { get_log(v) } else { 0x100 - v };
        h.cluster_size_log = h.sector_size_log + sectors_per_cluster_log;
        if h.cluster_size_log > 21 {
            return None;
        }
        if p[21] != 0xF8 {
            return None;
        }
        if get_u16(p, 22) != 0 {
            return None;
        }
        if get_u32(p, 32) != 0 {
            return None;
        }
        if p[0x25] != 0 {
            return None;
        }
        if p[0x26] != 0x80 && p[0x26] != 0 {
            return None;
        }
        if p[0x27] != 0 {
            return None;
        }
        h.num_sectors = get_u64(p, 0x28);
        if h.num_sectors >= 1u64 << (62 - h.sector_size_log) {
            return None;
        }
        h.num_clusters = h.num_sectors >> sectors_per_cluster_log;
        h.mft_cluster = get_u64(p, 0x30);
        if h.mft_cluster > h.num_clusters {
            return None;
        }
        h.serial_number = get_u64(p, 0x48);
        let n = get_u32(p, 0x40);
        h.mft_record_size_log = if n <= 0x7f { get_log(n) + h.cluster_size_log } else { 0x100u32.wrapping_sub(n) };
        if h.mft_record_size_log < h.sector_size_log || h.mft_record_size_log > K_MFT_RECORD_SIZE_LOG_MAX {
            return None;
        }
        let n = get_u32(p, 0x44);
        if n < 0x100 { Some(h) } else { None }
    }
}

/// CMftRef helpers.
#[inline]
fn ref_index(v: u64) -> u64 {
    v & ((1u64 << 48) - 1)
}
#[inline]
fn ref_number(v: u64) -> u16 {
    (v >> 48) as u16
}

const ATTR_TYPE_STANDARD_INFO: u32 = 0x10;
const ATTR_TYPE_FILE_NAME: u32 = 0x30;
const ATTR_TYPE_VOLUME_NAME: u32 = 0x60;
const ATTR_TYPE_VOLUME_INFO: u32 = 0x70;
const ATTR_TYPE_DATA: u32 = 0x80;
const ATTR_TYPE_REPARSE_POINT: u32 = 0xC0;

const FILE_NAME_TYPE_WIN32: u8 = 1;
const FILE_NAME_TYPE_DOS: u8 = 2;
const FILE_NAME_TYPE_WIN32_DOS: u8 = 3;

/// GetString: UTF-16 units up to the first NUL.
fn get_string(p: &[u8], len: usize) -> Vec<u16> {
    let mut v = Vec::with_capacity(len);
    for i in 0..len {
        let c = get_u16(p, i * 2);
        if c == 0 {
            break;
        }
        v.push(c);
    }
    v
}

fn u16_to_string(s: &[u16]) -> String {
    char::decode_utf16(s.iter().copied()).map(|r| r.unwrap_or('\u{FFFD}')).collect()
}

/// CFileNameAttr.
#[derive(Debug, Clone, Default)]
struct FileNameAttr {
    parent_dir_ref: u64,
    name: Vec<u16>,
    name_type: u8,
}

impl FileNameAttr {
    fn is_dos(&self) -> bool {
        self.name_type == FILE_NAME_TYPE_DOS
    }
    fn is_win32(&self) -> bool {
        self.name_type == FILE_NAME_TYPE_WIN32
    }
    fn parse(p: &[u8]) -> Option<FileNameAttr> {
        let size = p.len();
        if size < 0x42 {
            return None;
        }
        let len = p[0x40] as usize;
        if 0x42 + len * 2 > size {
            return None;
        }
        Some(FileNameAttr {
            parent_dir_ref: get_u64(p, 0),
            name_type: p[0x41],
            name: if len != 0 { get_string(&p[0x42..], len) } else { Vec::new() },
        })
    }
}

/// CSiAttr.
#[derive(Debug, Clone, Copy, Default)]
struct SiAttr {
    ctime: u64,
    mtime: u64,
    this_rec_mtime: u64,
    atime: u64,
    attrib: u32,
    security_id: u32,
}

impl SiAttr {
    fn parse(&mut self, p: &[u8]) -> bool {
        if p.len() < 0x24 {
            return false;
        }
        self.ctime = get_u64(p, 0);
        self.mtime = get_u64(p, 8);
        self.this_rec_mtime = get_u64(p, 0x10);
        self.atime = get_u64(p, 0x18);
        self.attrib = get_u32(p, 0x20);
        self.security_id = if p.len() >= 0x38 { get_u32(p, 0x34) } else { 0 };
        true
    }
}

const COMPRESSION_UNIT_VAL_4: u8 = 4;

/// CAttr.
#[derive(Debug, Clone)]
struct Attr {
    next_attr_index: usize,
    non_resident: u8,
    compression_unit: u8,
    name: Vec<u16>,
    data: Vec<u8>,
    low_vcn: u64,
    high_vcn: u64,
    allocated_size: u64,
    size: u64,
    pack_size: u64,
    initialized_size: u64,
}

impl Default for Attr {
    fn default() -> Self {
        Attr {
            next_attr_index: 0,
            non_resident: 0,
            compression_unit: 0,
            name: Vec::new(),
            data: Vec::new(),
            low_vcn: u64::MAX,
            high_vcn: 0,
            allocated_size: 0,
            size: 0,
            pack_size: 0,
            initialized_size: 0,
        }
    }
}

impl Attr {
    fn is_compression_unit_supported(&self) -> bool {
        self.compression_unit == 0 || self.compression_unit == COMPRESSION_UNIT_VAL_4
    }
    fn get_size(&self) -> u64 {
        if self.non_resident != 0 { self.size } else { self.data.len() as u64 }
    }
    fn get_pack_size(&self) -> u64 {
        if self.non_resident == 0 {
            return self.data.len() as u64;
        }
        if self.compression_unit != 0 { self.pack_size } else { self.allocated_size }
    }

    /// CAttr::ParseAttr: returns (len, type); len == 0 on error.
    fn parse_attr(&mut self, p: &[u8]) -> (u32, u32) {
        let size = p.len();
        if size < 4 {
            return (0, 0);
        }
        let ty = get_u32(p, 0);
        if ty == 0xFFFF_FFFF {
            return (8, ty);
        }
        if size < 0x18 {
            return (0, ty);
        }
        let len = get_u32(p, 4);
        if len as usize > size || (len & 7) != 0 {
            return (0, ty);
        }
        self.non_resident = p[8];
        {
            let name_len = p[9] as u32;
            let name_offset = get_u16(p, 0x0A) as u32;
            if name_offset & 1 != 0 {
                return (0, ty);
            }
            if name_len != 0 {
                if name_offset + name_len * 2 > len {
                    return (0, ty);
                }
                self.name = get_string(&p[name_offset as usize..], name_len as usize);
            }
        }
        let data_size: u32;
        let offs: u32;
        if self.non_resident != 0 {
            if len < 0x40 {
                return (0, ty);
            }
            self.low_vcn = get_u64(p, 0x10);
            self.high_vcn = get_u64(p, 0x18);
            self.allocated_size = get_u64(p, 0x28);
            self.size = get_u64(p, 0x30);
            self.pack_size = self.size;
            self.initialized_size = get_u64(p, 0x38);
            offs = get_u16(p, 0x20) as u32;
            self.compression_unit = p[0x22];
            if self.compression_unit != 0 {
                if len < 0x48 {
                    return (0, ty);
                }
                self.pack_size = get_u64(p, 0x40);
            }
            data_size = len.wrapping_sub(offs);
        } else {
            if len < 0x18 {
                return (0, ty);
            }
            data_size = get_u32(p, 0x10);
            offs = get_u16(p, 0x14) as u32;
        }
        if len < offs || len - offs < data_size {
            return (0, ty);
        }
        self.data = p[offs as usize..(offs + data_size) as usize].to_vec();
        (len, ty)
    }

    /// CAttr::ParseExtents. `extents` ends with an empty extent on entry and on success.
    fn parse_extents(&self, extents: &mut Vec<Extent>, num_clusters_max: u64, compression_unit: u8) -> bool {
        let mut vcn = self.low_vcn;
        let high_vcn1 = self.high_vcn.wrapping_add(1);
        if vcn >= high_vcn1 && vcn != 0 {
            return false;
        }
        if high_vcn1 >= 1u64 << 63 || Some(vcn) != extents.last().map(|e| e.virt) {
            return false;
        }
        extents.pop();
        let p = &self.data;
        let mut pos = 0usize;
        let mut size = p.len();
        let mut lcn = 0u64;
        loop {
            if size == 0 {
                break;
            }
            size -= 1;
            let b = p[pos] as usize;
            pos += 1;
            if b == 0 {
                break;
            }
            let num = b & 0xF;
            if num == 0 || num > 8 || num > size {
                return false;
            }
            let mut v = 0u64;
            for i in (0..num).rev() {
                v = (v << 8) | p[pos + i] as u64;
            }
            if v == 0 {
                return false;
            }
            pos += num;
            size -= num;
            if high_vcn1.wrapping_sub(vcn) < v {
                return false;
            }
            let mut e = Extent { virt: vcn, phy: 0 };
            vcn += v;

            let num = b >> 4;
            if num == 0 {
                if compression_unit == 0 {
                    return false;
                }
                e.phy = EMPTY_EXTENT;
            } else {
                if num > 8 || num > size {
                    return false;
                }
                let mut i = num - 1;
                let mut v = p[pos + i] as i8 as i64 as u64;
                while i != 0 {
                    i -= 1;
                    v = (v << 8) | p[pos + i] as u64;
                }
                pos += num;
                size -= num;
                lcn = lcn.wrapping_add(v);
                if lcn > num_clusters_max {
                    return false;
                }
                e.phy = lcn;
            }
            extents.push(e);
        }
        extents.push(Extent { virt: vcn, phy: EMPTY_EXTENT });
        high_vcn1 == vcn
    }
}

/// CompareAttr (sort by name, unnamed first, then LowVcn).
fn compare_attr(a1: &Attr, a2: &Attr) -> std::cmp::Ordering {
    use std::cmp::Ordering::*;
    match (a1.name.is_empty(), a2.name.is_empty()) {
        (true, false) => return Less,
        (false, true) => return Greater,
        (false, false) => {
            let c = a1.name.cmp(&a2.name);
            if c != Equal {
                return c;
            }
        }
        _ => {}
    }
    a1.low_vcn.cmp(&a2.low_vcn)
}

/// Result of DataParseExtents: S_FALSE / E_FAIL.
enum ExtentsError {
    False,
    Fail,
}

/// DataParseExtents.
fn data_parse_extents(
    cluster_size_log: u32,
    attrs: &[Attr],
    attr_index: usize,
    num_phys_clusters: u64,
) -> std::result::Result<Vec<Extent>, ExtentsError> {
    let mut extents = vec![Extent { virt: 0, phy: EMPTY_EXTENT }];
    let attr0 = &attrs[attr_index];
    let lim = attr0.next_attr_index;
    if attr0.allocated_size < attr0.size
        || attrs[lim - 1].high_vcn.wrapping_add(1) != (attr0.allocated_size >> cluster_size_log)
        || (attr0.allocated_size & ((1u64 << cluster_size_log) - 1)) != 0
    {
        return Err(ExtentsError::False);
    }
    for a in &attrs[attr_index..lim] {
        if !a.parse_extents(&mut extents, num_phys_clusters, attr0.compression_unit) {
            return Err(ExtentsError::False);
        }
    }
    let mut num_clusters = 0u64;
    for k in 1..extents.len() {
        let e = extents[k - 1];
        let next = extents[k].virt;
        if next <= e.virt {
            return Err(ExtentsError::Fail);
        }
        if !e.is_empty() {
            num_clusters += next - e.virt;
        }
    }
    let pack_size_calc = num_clusters << cluster_size_log;
    if (pack_size_calc >> cluster_size_log) != num_clusters {
        return Err(ExtentsError::False);
    }
    if attr0.compression_unit != 0 {
        if pack_size_calc != attr0.pack_size {
            return Err(ExtentsError::False);
        }
    } else if pack_size_calc != attr0.allocated_size {
        return Err(ExtentsError::False);
    }
    Ok(extents)
}

/// CVolumeInfo.
#[derive(Debug, Clone, Default)]
struct VolumeInfo {
    vol_name: Vec<u16>,
    fs_ver_major: i32,
    fs_ver_minor: u8,
}

const MAGIC_FILE: u32 = 0x454C_4946;
const MAGIC_BAAD: u32 = 0x4441_4142;
const MAGIC_INDX: u32 = 0x5844_4e49;
const MAGIC_HOLE: u32 = 0x454c_4f48;
const MAGIC_RSTR: u32 = 0x5254_5352;
const MAGIC_RCRD: u32 = 0x4452_4352;
const MAGIC_CHKD: u32 = 0x444b_4843;
const MAGIC_FFFFFFFF: u32 = 0xFFFF_FFFF;

/// CMftRec.
#[derive(Debug, Clone, Default)]
struct MftRec {
    magic: u32,
    seq_number: u16,
    flags: u16,
    base_mft_ref: u64,
    my_num_name_links: u32,
    my_item_index: i32,
    reparse_data_index: i32,
    data_attrs: Vec<Attr>,
    file_names: Vec<FileNameAttr>,
    si_attr: SiAttr,
}

impl MftRec {
    fn new() -> Self {
        MftRec { my_item_index: -1, reparse_data_index: -1, ..Default::default() }
    }
    fn find_win32_name_for_dos_name(&self, dos_name_index: usize) -> i32 {
        let cur = &self.file_names[dos_name_index];
        if cur.is_dos() {
            for (i, next) in self.file_names.iter().enumerate() {
                if next.is_win32() && cur.parent_dir_ref == next.parent_dir_ref {
                    return i as i32;
                }
            }
        }
        -1
    }
    fn find_dos_name(&self, name_index: usize) -> i32 {
        let cur = &self.file_names[name_index];
        if cur.is_win32() {
            for (i, next) in self.file_names.iter().enumerate() {
                if next.is_dos() && cur.parent_dir_ref == next.parent_dir_ref {
                    return i as i32;
                }
            }
        }
        -1
    }
    fn is_magic_empty(&self) -> bool {
        self.magic <= 5
    }
    fn is_magic_file(&self) -> bool {
        self.magic == MAGIC_FILE
    }
    fn is_magic_can_ignore(&self) -> bool {
        self.is_magic_empty()
            || matches!(self.magic, MAGIC_BAAD | MAGIC_INDX | MAGIC_HOLE | MAGIC_RSTR | MAGIC_RCRD | MAGIC_CHKD | MAGIC_FFFFFFFF)
    }
    fn in_use(&self) -> bool {
        (self.flags & 1) != 0
    }
    fn is_dir(&self) -> bool {
        (self.flags & 2) != 0
    }
    fn get_size(&self, data_index: usize) -> u64 {
        self.data_attrs[data_index].get_size()
    }

    /// ParseDataNames.
    fn parse_data_names(&mut self) {
        self.data_attrs.sort_by(compare_attr);
        let n = self.data_attrs.len();
        let mut i = 0;
        while i < n {
            let start = i;
            i += 1;
            while i < n && self.data_attrs[start].name == self.data_attrs[i].name {
                i += 1;
            }
            self.data_attrs[start].next_attr_index = i;
        }
    }

    /// CMftRec::GetStream. `Ok(None)` is S_FALSE.
    fn get_stream(
        &self,
        main: &InStreamRef,
        data_index: i32,
        cluster_size_log: u32,
        num_phys_clusters: u64,
    ) -> Result<Option<InStreamRef>> {
        if data_index >= 0 {
            let di = data_index as usize;
            let attr0 = &self.data_attrs[di];
            let lim = attr0.next_attr_index;
            let num_non_resident = self.data_attrs[di..lim].iter().filter(|a| a.non_resident != 0).count();
            let ref_num = lim - di;
            if num_non_resident != 0 || ref_num != 1 {
                if num_non_resident != ref_num || !attr0.is_compression_unit_supported() {
                    return Ok(None);
                }
                if cluster_size_log > 12 && attr0.compression_unit != 0 {
                    return Ok(None);
                }
                let extents = match data_parse_extents(cluster_size_log, &self.data_attrs, di, num_phys_clusters) {
                    Ok(e) => e,
                    Err(ExtentsError::False) => return Ok(None),
                    Err(ExtentsError::Fail) => return Err(SzError::Other("NTFS: bad extents (E_FAIL)".into())),
                };
                let s = NtfsInStream::new(
                    extents,
                    attr0.size,
                    attr0.initialized_size,
                    cluster_size_log,
                    attr0.compression_unit as u32,
                    main.clone(),
                    self.in_use(),
                );
                return Ok(Some(Arc::new(s)));
            }
            return Ok(Some(Arc::new(MemInStream::new(attr0.data.clone()))));
        }
        Ok(Some(Arc::new(MemInStream::new(Vec::new()))))
    }

    /// GetNumExtents.
    fn get_num_extents(&self, data_index: i32, cluster_size_log: u32, num_phys_clusters: u64) -> u32 {
        if data_index < 0 {
            return 0;
        }
        let di = data_index as usize;
        let attr0 = &self.data_attrs[di];
        let lim = attr0.next_attr_index;
        let num_non_resident = self.data_attrs[di..lim].iter().filter(|a| a.non_resident != 0).count();
        let ref_num = lim - di;
        if num_non_resident != 0 || ref_num != 1 {
            if num_non_resident != ref_num || !attr0.is_compression_unit_supported() {
                return 0;
            }
            if cluster_size_log > 12 && attr0.compression_unit != 0 {
                return 0;
            }
            return match data_parse_extents(cluster_size_log, &self.data_attrs, di, num_phys_clusters) {
                Ok(e) => (e.len() - 1) as u32,
                Err(_) => 0,
            };
        }
        0
    }

    /// CMftRec::ParseRec. `p` holds one record (fixups are applied in place).
    fn parse_rec(
        &mut self,
        p: &mut [u8],
        sector_size_log: u32,
        num_sectors: u32,
        rec_number: u32,
        reparse_data_vector: &mut Vec<Vec<u8>>,
        mut vol_info: Option<&mut VolumeInfo>,
    ) -> bool {
        self.magic = get_u32(p, 0);
        if !self.is_magic_file() {
            return self.is_magic_can_ignore();
        }
        {
            let usa_offset = get_u16(p, 4) as u32;
            let num_usa_items = get_u16(p, 6) as u32;
            if (usa_offset & 1) != 0
                || usa_offset + num_usa_items * 2 > (1u32 << sector_size_log) - 2
                || num_usa_items.wrapping_sub(1) != num_sectors
            {
                return false;
            }
            if usa_offset >= 0x30 {
                let iii = get_u32(p, 0x2C);
                if iii != rec_number && iii != 0 {
                    return false;
                }
            }
            let usn = get_u16(p, usa_offset as usize);
            for i in 1..num_usa_items as usize {
                let pp = (i << sector_size_log) - 2;
                if get_u16(p, pp) != usn {
                    return false;
                }
                let orig = [p[usa_offset as usize + i * 2], p[usa_offset as usize + i * 2 + 1]];
                p[pp..pp + 2].copy_from_slice(&orig);
            }
        }
        self.seq_number = get_u16(p, 0x10);
        let attr_offs = get_u16(p, 0x14) as u32;
        self.flags = get_u16(p, 0x16);
        let bytes_in_use = get_u32(p, 0x18);
        let bytes_alloc = get_u32(p, 0x1C);
        self.base_mft_ref = get_u64(p, 0x20);
        let limit = num_sectors << sector_size_log;
        if attr_offs >= limit || (attr_offs & 7) != 0 || (bytes_in_use & 7) != 0 || bytes_in_use > limit || bytes_alloc != limit {
            return false;
        }
        let limit = bytes_in_use;
        let mut t = attr_offs;
        loop {
            if t >= limit {
                return false;
            }
            let mut attr = Attr::default();
            let (len, ty) = attr.parse_attr(&p[t as usize..limit as usize]);
            if len == 0 || limit - t < len {
                return false;
            }
            t += len;
            if ty == 0xFFFF_FFFF {
                if t != limit {
                    return false;
                }
                break;
            }
            match ty {
                ATTR_TYPE_FILE_NAME => {
                    if attr.non_resident != 0 {
                        return false;
                    }
                    match FileNameAttr::parse(&attr.data) {
                        Some(f) => self.file_names.push(f),
                        None => return false,
                    }
                }
                ATTR_TYPE_STANDARD_INFO => {
                    if attr.non_resident != 0 || !self.si_attr.parse(&attr.data) {
                        return false;
                    }
                }
                ATTR_TYPE_DATA => self.data_attrs.push(attr),
                ATTR_TYPE_REPARSE_POINT => {
                    if attr.non_resident == 0 && self.reparse_data_index < 0 {
                        self.reparse_data_index = reparse_data_vector.len() as i32;
                        reparse_data_vector.push(attr.data);
                    }
                }
                _ => {
                    if let Some(vi) = vol_info.as_deref_mut()
                        && attr.non_resident == 0
                    {
                        if ty == ATTR_TYPE_VOLUME_NAME && vi.vol_name.is_empty() {
                            vi.vol_name = get_string(&attr.data, attr.data.len() / 2);
                        } else if ty == ATTR_TYPE_VOLUME_INFO && attr.data.len() >= 12 {
                            vi.fs_ver_major = attr.data[8] as i32;
                            vi.fs_ver_minor = attr.data[9];
                        }
                    }
                }
            }
        }
        true
    }
}

const ITEM_DATA_INDEX_IS_EMPTY_FILE: i32 = -1;
const ITEM_DATA_INDEX_IS_DIR: i32 = -2;
const PARENT_FOLDER_INDEX_LOST: i32 = -2;
const PARENT_FOLDER_INDEX_DELETED: i32 = -3;

/// CItem.
#[derive(Debug, Clone, Copy)]
struct Item {
    rec_index: u32,
    name_index: u32,
    /// index in DataAttrs, -1 empty file, -2 dir.
    data_index: i32,
    /// index in Items, -1 root, -2 [LOST], -3 [UNKNOWN].
    parent_folder: i32,
    /// main item of an alt stream, else -1.
    parent_host: i32,
}

impl Item {
    fn is_alt_stream(&self) -> bool {
        self.parent_host != -1
    }
    fn is_dir(&self) -> bool {
        self.data_index == ITEM_DATA_INDEX_IS_DIR
    }
}

const K_ITEM_PROPS: &[PropId] = &[
    PropId::Path,
    PropId::IsDir,
    PropId::Size,
    PropId::PackSize,
    PropId::MTime,
    PropId::CTime,
    PropId::ATime,
    PropId::ChangeTime,
    PropId::Attrib,
    PropId::Links,
    PropId::INode,
    PropId::NumBlocks,
    PropId::NumAltStreams,
    PropId::IsAltStream,
    PropId::ShortName,
    PropId::IsDeleted,
];

/// kArcProps in 7-Zip's order, with the user-defined (kpidUserDefined + n) entries.
const ARC_LAYOUT: &[PropSlot] = &[
    PropSlot::Std(PropId::VolumeName),
    PropSlot::Std(PropId::FileSystem),
    PropSlot::Std(PropId::ClusterSize),
    PropSlot::Std(PropId::SectorSize),
    PropSlot::User("MFT Record Size"),
    PropSlot::Std(PropId::HeadersSize),
    PropSlot::Std(PropId::CTime),
    PropSlot::Std(PropId::Id),
];

/// kArcProps. The "MFT Record Size" entry (kpidUserDefined) has no `PropId`; it is available via
/// [`NtfsHandler::mft_record_size`].
const K_ARC_PROPS: &[PropId] =
    &[PropId::VolumeName, PropId::FileSystem, PropId::ClusterSize, PropId::SectorSize, PropId::HeadersSize, PropId::CTime, PropId::Id];

/// CHandler + CDatabase.
pub struct NtfsHandler {
    items: Vec<Item>,
    recs: Vec<MftRec>,
    header: Header,
    phy_size: u64,
    there_are_alt_streams: bool,
    show_system_files: bool,
    show_deleted_files: bool,
    system_folder_index: i32,
    lost_folder_index_normal: i32,
    lost_folder_index_deleted: i32,
    in_stream: Option<InStreamRef>,
    reparse_data_vector: Vec<Vec<u8>>,
    secur_data: Vec<u8>,
    secur_offsets: Vec<u32>,
    secur_ids: Vec<u32>,
    volume_info: VolumeInfo,
    virt_folder_names: Vec<&'static str>,
}

impl Default for NtfsHandler {
    fn default() -> Self {
        Self::new()
    }
}

/// CopyName: `\` and `/` inside a name become `_`.
fn copy_name(name: &[u16]) -> String {
    let v: Vec<u16> = name.iter().map(|&c| if c == b'\\' as u16 || c == b'/' as u16 { b'_' as u16 } else { c }).collect();
    u16_to_string(&v)
}

fn ntfs_time(t: u64) -> PropValue {
    PropValue::Time(FileTime::new(t))
}

const LONG_PATH: &str = "[LONG_PATH]/[LONG_PATH_ITEM]";

impl NtfsHandler {
    pub fn new() -> Self {
        NtfsHandler {
            items: Vec::new(),
            recs: Vec::new(),
            header: Header::default(),
            phy_size: 0,
            there_are_alt_streams: false,
            // InitProps: system files shown by default, deleted files hidden.
            show_system_files: true,
            show_deleted_files: false,
            system_folder_index: -1,
            lost_folder_index_normal: -1,
            lost_folder_index_deleted: -1,
            in_stream: None,
            reparse_data_vector: Vec::new(),
            secur_data: Vec::new(),
            secur_offsets: Vec::new(),
            secur_ids: Vec::new(),
            volume_info: VolumeInfo { fs_ver_major: -1, ..Default::default() },
            virt_folder_names: Vec::new(),
        }
    }

    /// "MFT Record Size" archive property (kpidUserDefined in 7-Zip).
    pub fn mft_record_size(&self) -> u32 {
        1u32 << self.header.mft_record_size_log
    }

    /// The parsed boot sector.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// IArchiveGetRawProps::GetParent: (parent index or -1, is_alt_stream_parent).
    pub fn parent(&self, index: u32) -> (i32, bool) {
        let mut par = -1;
        let mut alt = false;
        if let Some(item) = self.items.get(index as usize) {
            if item.parent_host >= 0 {
                alt = true;
                par = if item.rec_index as usize == REC_INDEX_ROOT_DIR { -1 } else { item.parent_host };
            } else if (item.rec_index as usize) < NUM_SYS_RECS {
                if self.show_system_files && item.rec_index as usize != REC_INDEX_ROOT_DIR {
                    par = self.system_folder_index;
                }
            } else if item.parent_folder >= 0 {
                par = item.parent_folder;
            } else if item.parent_folder == PARENT_FOLDER_INDEX_LOST {
                par = self.lost_folder_index_normal;
            } else if item.parent_folder == PARENT_FOLDER_INDEX_DELETED {
                par = self.lost_folder_index_deleted;
            }
        }
        (par, alt)
    }

    fn clear(&mut self) {
        self.items.clear();
        self.recs.clear();
        self.clear_secur_info();
        self.virt_folder_names.clear();
        self.system_folder_index = -1;
        self.lost_folder_index_normal = -1;
        self.lost_folder_index_deleted = -1;
        self.there_are_alt_streams = false;
        self.volume_info = VolumeInfo { fs_ver_major: -1, ..Default::default() };
        self.reparse_data_vector.clear();
        self.phy_size = 0;
    }

    fn clear_secur_info(&mut self) {
        self.secur_ids.clear();
        self.secur_offsets.clear();
        self.secur_data = Vec::new();
    }

    fn find_dir_item_for_mft_rec(&self, rec_index: u64) -> i32 {
        if rec_index >= self.recs.len() as u64 {
            return -1;
        }
        let rec = &self.recs[rec_index as usize];
        if !rec.is_dir() {
            return -1;
        }
        rec.my_item_index
    }

    /// CDatabase::GetItemPath.
    fn item_path(&self, index: usize) -> String {
        let item0 = &self.items[index];
        let mut alt_name: Option<&[u16]> = None;
        let mut size = 0usize;
        if item0.is_alt_stream() {
            let rec = &self.recs[item0.rec_index as usize];
            let n = &rec.data_attrs[item0.data_index as usize].name;
            size = n.len() + 1;
            if item0.rec_index as usize == REC_INDEX_ROOT_DIR {
                return format!(":{}", copy_name(n));
            }
            alt_name = Some(n);
        }
        // size check pass
        let mut item = item0;
        let mut i = 0u32;
        loop {
            size += self.recs[item.rec_index as usize].file_names[item.name_index as usize].name.len();
            if i > 256 || size >= 1 << 15 {
                return LONG_PATH.to_string();
            }
            if item.rec_index as usize == REC_INDEX_ROOT_DIR {
                break;
            }
            if (item.rec_index as usize) < NUM_SYS_RECS {
                break;
            }
            let index2 = item.parent_folder;
            if index2 >= 0 {
                item = &self.items[index2 as usize];
                size += 1;
                i += 1;
                continue;
            }
            break;
        }
        // build pass
        let mut comps: Vec<String> = Vec::new();
        let mut item = item0;
        loop {
            let name = &self.recs[item.rec_index as usize].file_names[item.name_index as usize].name;
            comps.push(copy_name(name));
            if item.rec_index as usize == REC_INDEX_ROOT_DIR {
                break;
            }
            let serv = if (item.rec_index as usize) < NUM_SYS_RECS {
                VIRTUAL_FOLDER_SYSTEM
            } else {
                let index2 = item.parent_folder;
                if index2 >= 0 {
                    item = &self.items[index2 as usize];
                    continue;
                }
                if index2 == -1 {
                    break;
                }
                if index2 == PARENT_FOLDER_INDEX_LOST { VIRTUAL_FOLDER_LOST_NORMAL } else { VIRTUAL_FOLDER_LOST_DELETED }
            };
            comps.push(serv.to_string());
            break;
        }
        comps.reverse();
        let mut s = comps.join("/");
        if let Some(a) = alt_name {
            s.push(':');
            s.push_str(&copy_name(a));
        }
        s
    }

    /// CDatabase::ParseSecuritySDS.
    fn parse_security_sds(&mut self, stream: &dyn InStream, size: usize) -> bool {
        const DUP_STEP: usize = 1 << 18;
        if size == 0 || (size & 3) != 0 {
            return false;
        }
        if ((size - 1) & DUP_STEP) == 0 {
            return false;
        }
        let skip_dup_size = ((size - 1) & !(DUP_STEP * 2 - 1)) / 2;
        let alloc_size = size - skip_dup_size;
        let mut data = vec![0u8; alloc_size];
        let mut pos_in_file = 0usize;
        let mut dest_pos = 0usize;
        let mut id_prev = 0u32;
        self.secur_offsets.push(0);
        loop {
            let mut rem = size - pos_in_file;
            if rem == 0 {
                break;
            }
            rem = rem.min(DUP_STEP * 2);
            if dest_pos + rem > alloc_size {
                return false;
            }
            let pbase = dest_pos;
            match stream.read_full_at(pos_in_file as u64, &mut data[pbase..pbase + rem]) {
                Ok(n) if n == rem => {}
                _ => return false,
            }
            let read_size = rem;
            if rem < DUP_STEP {
                return false;
            }
            rem -= DUP_STEP;
            if data[pbase..pbase + rem] != data[pbase + DUP_STEP..pbase + DUP_STEP + rem] {
                return false;
            }
            let mut pos = 0usize;
            loop {
                const ENTRY_SIZE: usize = 20;
                let mut id = 0u32;
                let skip = (pos & 0xF) != 0 || rem < ENTRY_SIZE || {
                    id = get_u32(&data, pbase + pos + 4);
                    id == 0
                };
                if skip {
                    if rem < 4 {
                        break;
                    }
                    if get_u32(&data, pbase + pos) != 0 {
                        return false;
                    }
                    pos += 4;
                    rem -= 4;
                    continue;
                }
                if id <= id_prev {
                    return false;
                }
                id_prev = id;
                if get_u64(&data, pbase + pos + 8) != (pos_in_file + pos) as u64 {
                    return false;
                }
                let entry_size = get_u32(&data, pbase + pos + 16) as usize;
                if entry_size < ENTRY_SIZE || (entry_size & 3) != 0 || rem < entry_size {
                    return false;
                }
                rem -= entry_size;
                {
                    let mut hash = 0u32;
                    let mut p2 = pbase + pos + ENTRY_SIZE;
                    let end = pbase + pos + entry_size;
                    while p2 < end {
                        hash = hash.rotate_left(3).wrapping_add(get_u32(&data, p2));
                        p2 += 4;
                    }
                    if hash != get_u32(&data, pbase + pos) {
                        return false;
                    }
                }
                let from = pbase + pos + ENTRY_SIZE;
                data.copy_within(from..from + entry_size - ENTRY_SIZE, dest_pos);
                pos += entry_size;
                dest_pos += entry_size - ENTRY_SIZE;
                self.secur_offsets.push(dest_pos as u32);
                self.secur_ids.push(id);
            }
            pos_in_file += read_size;
        }
        data.truncate(dest_pos);
        self.secur_data = data;
        true
    }

    /// CDatabase::Open.
    fn open_db(&mut self, stream: &InStreamRef, cb: &dyn OpenCallback) -> Result<()> {
        self.clear();
        let mut hdr = [0u8; 1024];
        if stream.read_full_at(0, &mut hdr[..512])? != 512 {
            return Err(SzError::NotArchive);
        }
        self.header = Header::parse(&hdr[..512]).ok_or(SzError::NotArchive)?;
        let h = self.header;
        let file_size = stream.size()?;
        self.phy_size = h.phy_size_clusters();
        if file_size < self.phy_size {
            return Err(SzError::NotArchive);
        }
        let phy_size_max = h.phy_size_max();
        if file_size >= phy_size_max {
            let (a, b) = hdr.split_at_mut(512);
            if let Ok(512) = stream.read_full_at(h.num_sectors << h.sector_size_log, &mut b[..512])
                && a[..512] == b[..512]
            {
                self.phy_size = phy_size_max;
            }
        }

        let rec_size = 1usize << h.mft_record_size_log;
        let mut rec0 = vec![0u8; rec_size];
        if stream.read_full_at(h.mft_cluster << h.cluster_size_log, &mut rec0)? != rec_size {
            return Err(SzError::NotArchive);
        }
        let num_sectors_in_rec = 1u32 << (h.mft_record_size_log - h.sector_size_log);
        let mft_stream;
        let mft_size;
        {
            let mut mft_rec = MftRec::new();
            if !mft_rec.parse_rec(&mut rec0, h.sector_size_log, num_sectors_in_rec, 0, &mut self.reparse_data_vector, None) {
                return Err(SzError::NotArchive);
            }
            if !mft_rec.is_magic_file() {
                return Err(SzError::NotArchive);
            }
            mft_rec.parse_data_names();
            if mft_rec.data_attrs.is_empty() || mft_rec.data_attrs[0].non_resident == 0 {
                return Err(SzError::NotArchive);
            }
            mft_stream = match mft_rec.get_stream(stream, 0, h.cluster_size_log, h.num_clusters)? {
                Some(s) => s,
                None => return Err(SzError::NotArchive),
            };
            mft_size = mft_rec.data_attrs[0].size;
        }
        if (mft_size >> 4) > h.phy_size_clusters() {
            return Err(SzError::NotArchive);
        }
        let num_files = mft_size >> h.mft_record_size_log;
        if num_files > 1 << 30 {
            return Err(SzError::NotArchive);
        }
        cb.open_set_total(Some(num_files), Some(mft_size));
        // CObjectVector reserves pointers only; cap our reservation by what the file can hold.
        self.recs.reserve((num_files.min(file_size >> h.mft_record_size_log) as usize).min(1 << 20));

        // kBufSize = 32 KB in 7-Zip; a bigger multiple of the record size gives the same records.
        let buf_size = (1usize << 20).max(rec_size);
        let mut buf = vec![0u8; buf_size];
        let mut pos64 = 0u64;
        loop {
            if (self.recs.len() & 0x3FFF) == 0 {
                cb.open_set_completed(Some(self.recs.len() as u64), Some(pos64))?;
            }
            let mut read_size = buf_size;
            let rem = mft_size - pos64;
            if read_size as u64 > rem {
                read_size = rem as usize;
            }
            if read_size < rec_size {
                break;
            }
            match mft_stream.read_full_at(pos64, &mut buf[..read_size]) {
                Ok(n) if n == read_size => {}
                Ok(_) => return Err(SzError::NotArchive),
                Err(e) => {
                    let e: SzError = e.into();
                    return Err(match e {
                        SzError::Io(e) => SzError::Io(e),
                        SzError::Aborted => SzError::Aborted,
                        _ => SzError::NotArchive,
                    });
                }
            }
            pos64 += read_size as u64;
            let mut off = 0;
            while read_size - off >= rec_size {
                let rec_index = self.recs.len();
                let mut rec = MftRec::new();
                let vol = if rec_index == REC_INDEX_VOLUME { Some(&mut self.volume_info) } else { None };
                if !rec.parse_rec(
                    &mut buf[off..off + rec_size],
                    h.sector_size_log,
                    num_sectors_in_rec,
                    rec_index as u32,
                    &mut self.reparse_data_vector,
                    vol,
                ) {
                    return Err(SzError::NotArchive);
                }
                self.recs.push(rec);
                off += rec_size;
                if (self.recs.len() & 0x3FFF) == 0 {
                    cb.open_set_completed(Some(self.recs.len() as u64), Some(pos64))?;
                }
            }
        }
        drop(buf);

        // merge extension records into their base records
        for i in 0..self.recs.len() {
            let rec = &self.recs[i];
            if !rec.is_magic_file() || rec.base_mft_ref == 0 {
                continue;
            }
            let ref_idx = ref_index(rec.base_mft_ref);
            if ref_idx >= self.recs.len() as u64 {
                return Err(SzError::NotArchive);
            }
            let ref_idx = ref_idx as usize;
            let ref_rec = &self.recs[ref_idx];
            if !ref_rec.is_magic_file() {
                continue;
            }
            let mut move_attrs = ref_rec.seq_number == ref_number(rec.base_mft_ref) && ref_rec.base_mft_ref == 0;
            if rec.in_use() && ref_rec.in_use() {
                if !move_attrs {
                    return Err(SzError::NotArchive);
                }
            } else if rec.in_use() || ref_rec.in_use() {
                move_attrs = false;
            }
            if move_attrs && ref_idx != i {
                let da = std::mem::take(&mut self.recs[i].data_attrs);
                let fnames = std::mem::take(&mut self.recs[i].file_names);
                let r = &mut self.recs[ref_idx];
                r.data_attrs.extend(da);
                r.file_names.extend(fnames);
            }
        }

        for rec in self.recs.iter_mut() {
            if rec.is_magic_file() {
                rec.parse_data_names();
            }
        }

        for i in 0..self.recs.len() {
            {
                let rec = &self.recs[i];
                if !rec.is_magic_file() || rec.base_mft_ref != 0 {
                    continue;
                }
                if i < NUM_SYS_RECS && !self.show_system_files {
                    continue;
                }
                if !rec.in_use() && !self.show_deleted_files {
                    continue;
                }
            }
            let rec = &mut self.recs[i];
            rec.my_num_name_links = rec.file_names.len() as u32;
            let mut index_of_unnamed_stream: i32 = -1;
            if !rec.is_dir() {
                let mut di = 0;
                while di < rec.data_attrs.len() {
                    let attr = &rec.data_attrs[di];
                    if attr.name.is_empty() {
                        index_of_unnamed_stream = di as i32;
                        break;
                    }
                    di = attr.next_attr_index;
                }
            }
            if rec.file_names.is_empty() {
                let mut need_show = true;
                if i < NUM_SYS_RECS {
                    need_show = false;
                    let mut di = 0;
                    while di < rec.data_attrs.len() {
                        if rec.get_size(di) != 0 {
                            need_show = true;
                            break;
                        }
                        di = rec.data_attrs[di].next_attr_index;
                    }
                }
                if need_show {
                    let name = format!("[NONAME]-{i}");
                    rec.file_names.push(FileNameAttr {
                        parent_dir_ref: u64::MAX,
                        name: name.encode_utf16().collect(),
                        name_type: FILE_NAME_TYPE_WIN32_DOS,
                    });
                }
            }
            for t in 0..rec.file_names.len() {
                if rec.find_win32_name_for_dos_name(t) >= 0 {
                    rec.my_num_name_links -= 1;
                    continue;
                }
                let mut item = Item {
                    rec_index: i as u32,
                    name_index: t as u32,
                    data_index: if rec.is_dir() {
                        ITEM_DATA_INDEX_IS_DIR
                    } else if index_of_unnamed_stream < 0 {
                        ITEM_DATA_INDEX_IS_EMPTY_FILE
                    } else {
                        index_of_unnamed_stream
                    },
                    parent_folder: -1,
                    parent_host: -1,
                };
                if rec.my_item_index < 0 {
                    rec.my_item_index = self.items.len() as i32;
                }
                self.items.push(item);
                item.parent_host = (self.items.len() - 1) as i32;
                if (self.items.len() & 0xFFFFF) == 0 {
                    cb.open_set_completed(Some(self.items.len() as u64), None)?;
                }
                let mut di = 0;
                while di < rec.data_attrs.len() {
                    let attr = &rec.data_attrs[di];
                    if rec.is_dir() || di as i32 != index_of_unnamed_stream {
                        // $BadClus:$Bad is sparse file for all clusters. So we skip it.
                        let is_bad = i == REC_INDEX_BAD_CLUS && attr.name == "$Bad".encode_utf16().collect::<Vec<_>>();
                        if !is_bad {
                            self.there_are_alt_streams = true;
                            item.data_index = di as i32;
                            self.items.push(item);
                            if (self.items.len() & 0xFFFFF) == 0 {
                                cb.open_set_completed(Some(self.items.len() as u64), None)?;
                            }
                        }
                    }
                    di = attr.next_attr_index;
                }
            }
        }

        if self.recs.len() > REC_INDEX_SECURITY {
            let sds: Vec<u16> = "$SDS".encode_utf16().collect();
            let rec = &self.recs[REC_INDEX_SECURITY];
            let mut di = 0;
            let mut found: Option<(usize, u64)> = None;
            while di < rec.data_attrs.len() {
                let attr = &rec.data_attrs[di];
                if attr.name == sds {
                    found = Some((di, attr.get_size()));
                    break;
                }
                di = attr.next_attr_index;
            }
            if let Some((di, size64)) = found {
                let s = self.recs[REC_INDEX_SECURITY].get_stream(stream, di as i32, h.cluster_size_log, h.num_clusters)?;
                // RINOK(S_FALSE) makes the whole Open fail
                let s = s.ok_or(SzError::NotArchive)?;
                if size64 <= 1u64 << 29 && !self.parse_security_sds(s.as_ref(), size64 as usize) {
                    self.clear_secur_info();
                }
            }
        }

        let mut unknown_normal = false;
        let mut unknown_deleted = false;
        for i in 0..self.items.len() {
            let item = self.items[i];
            let rec = &self.recs[item.rec_index as usize];
            let parent_ref = rec.file_names[item.name_index as usize].parent_dir_ref;
            let ref_idx = ref_index(parent_ref);
            if ref_idx == REC_INDEX_ROOT_DIR as u64 {
                continue;
            }
            let mut index = self.find_dir_item_for_mft_rec(ref_idx);
            if index < 0 || self.recs[ref_idx as usize].seq_number != ref_number(parent_ref) {
                if rec.in_use() {
                    unknown_normal = true;
                    index = PARENT_FOLDER_INDEX_LOST;
                } else {
                    unknown_deleted = true;
                    index = PARENT_FOLDER_INDEX_DELETED;
                }
            }
            self.items[i].parent_folder = index;
        }

        if REC_INDEX_ROOT_DIR < self.recs.len() {
            let my = self.recs[REC_INDEX_ROOT_DIR].my_item_index;
            if my >= 0 {
                self.system_folder_index = my;
                let ni = self.items[my as usize].name_index as usize;
                self.recs[REC_INDEX_ROOT_DIR].file_names[ni].name = VIRTUAL_FOLDER_SYSTEM.encode_utf16().collect();
            }
        }

        let mut virt_index = self.items.len() as i32;
        if self.show_system_files && self.system_folder_index < 0 {
            self.system_folder_index = virt_index;
            virt_index += 1;
            self.virt_folder_names.push(VIRTUAL_FOLDER_SYSTEM);
        }
        if unknown_normal {
            self.lost_folder_index_normal = virt_index;
            virt_index += 1;
            self.virt_folder_names.push(VIRTUAL_FOLDER_LOST_NORMAL);
        }
        if unknown_deleted {
            self.lost_folder_index_deleted = virt_index;
            self.virt_folder_names.push(VIRTUAL_FOLDER_LOST_DELETED);
        }
        Ok(())
    }

    /// Raw property kpidNtReparse.
    pub fn nt_reparse(&self, index: u32) -> Option<&[u8]> {
        let item = self.items.get(index as usize)?;
        let rec = &self.recs[item.rec_index as usize];
        if rec.reparse_data_index >= 0 {
            let r = &self.reparse_data_vector[rec.reparse_data_index as usize];
            if !r.is_empty() {
                return Some(r);
            }
        }
        None
    }

    /// Raw property kpidNtSecure.
    pub fn nt_secure(&self, index: u32) -> Option<&[u8]> {
        let item = self.items.get(index as usize)?;
        let rec = &self.recs[item.rec_index as usize];
        let id = rec.si_attr.security_id;
        if id == 0 {
            return None;
        }
        let idx = self.secur_ids.binary_search(&id).ok()?;
        let offset = self.secur_offsets[idx] as usize;
        let size = (self.secur_offsets[idx + 1] as usize).wrapping_sub(offset);
        if self.secur_data.len() >= offset && self.secur_data.len() - offset >= size {
            return Some(&self.secur_data[offset..offset + size]);
        }
        None
    }

    fn item_stream_impl(&self, index: u32) -> Result<Option<InStreamRef>> {
        let Some(stream) = self.in_stream.as_ref() else { return Ok(None) };
        let Some(item) = self.items.get(index as usize) else { return Ok(None) };
        let rec = &self.recs[item.rec_index as usize];
        rec.get_stream(stream, item.data_index, self.header.cluster_size_log, self.header.num_clusters)
    }

    /// One item of CHandler::Extract (after GetStream). Returns the item's result.
    fn extract_item(
        &self,
        index: u32,
        test: bool,
        cb: &dyn ExtractCallback,
        buf: &mut [u8],
        progress: &dyn Fn(u64) -> Result<()>,
    ) -> Result<()> {
        let mode = if test { AskMode::Test } else { AskMode::Extract };
        let out = cb.get_stream(index, mode)?;
        if index as usize >= self.items.len() || self.items[index as usize].is_dir() {
            drop(out);
            cb.prepare(index, mode)?;
            return cb.set_operation_result(index, OpResult::Ok, false);
        }
        if !test && out.is_none() {
            return Ok(());
        }
        let mut out = out;
        cb.prepare(index, mode)?;
        let item = self.items[index as usize];
        let rec = &self.recs[item.rec_index as usize];
        let unpack_size = if item.data_index >= 0 { rec.data_attrs[item.data_index as usize].get_size() } else { 0 };
        let mut res = OpResult::DataError;
        match self.item_stream_impl(index)? {
            None => res = OpResult::UnsupportedMethod,
            Some(s) => {
                let mut total = 0u64;
                let r: Result<()> = (|| {
                    loop {
                        let n = s.read_at(total, buf)?;
                        if n == 0 {
                            return Ok(());
                        }
                        if let Some(w) = out.as_mut() {
                            w.write_all(&buf[..n])?;
                        }
                        total += n as u64;
                        progress(total)?;
                    }
                })();
                match r {
                    Ok(()) => {
                        if total == unpack_size {
                            res = OpResult::Ok;
                        }
                    }
                    Err(SzError::Data(_)) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        drop(out);
        cb.set_operation_result(index, res, false)
    }
}

impl InArchive for NtfsHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        match self.open_db(&stream, cb) {
            Ok(()) => {
                self.in_stream = Some(stream);
                Ok(())
            }
            Err(e) => {
                self.close();
                Err(e)
            }
        }
    }

    fn close(&mut self) {
        self.clear();
        self.in_stream = None;
    }

    fn num_items(&self) -> u32 {
        (self.items.len() + self.virt_folder_names.len()) as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let index_u = index as usize;
        if index_u >= self.items.len() {
            let Some(name) = self.virt_folder_names.get(index_u - self.items.len()) else {
                return Ok(PropValue::Empty);
            };
            return Ok(match prop {
                PropId::Name | PropId::Path => PropValue::Str(name.to_string()),
                PropId::IsDir => PropValue::Bool(true),
                PropId::IsDeleted if index as i32 == self.lost_folder_index_deleted => PropValue::Bool(true),
                _ => PropValue::Empty,
            });
        }
        let item = &self.items[index_u];
        let rec = &self.recs[item.rec_index as usize];
        let data = if item.data_index >= 0 { Some(&rec.data_attrs[item.data_index as usize]) } else { None };
        let h = &self.header;
        Ok(match prop {
            PropId::Path => PropValue::Str(self.item_path(index_u)),
            PropId::INode => PropValue::U32(item.rec_index),
            PropId::StreamId => match item.data_index {
                d if d >= 0 => PropValue::U64(((item.rec_index as u64) << 32) | d as u64),
                _ => PropValue::Empty,
            },
            PropId::Name => {
                let s = if item.is_alt_stream() {
                    &data.expect("alt stream has data").name
                } else {
                    &rec.file_names[item.name_index as usize].name
                };
                PropValue::Str(u16_to_string(s))
            }
            PropId::ShortName => {
                if !item.is_alt_stream() {
                    let d = rec.find_dos_name(item.name_index as usize);
                    if d >= 0 { PropValue::Str(u16_to_string(&rec.file_names[d as usize].name)) } else { PropValue::Empty }
                } else {
                    PropValue::Empty
                }
            }
            PropId::IsDir => PropValue::Bool(item.is_dir()),
            PropId::IsAltStream => PropValue::Bool(item.is_alt_stream()),
            PropId::IsDeleted => PropValue::Bool(!rec.in_use()),
            PropId::MTime => ntfs_time(rec.si_attr.mtime),
            PropId::CTime => ntfs_time(rec.si_attr.ctime),
            PropId::ATime => ntfs_time(rec.si_attr.atime),
            PropId::ChangeTime => ntfs_time(rec.si_attr.this_rec_mtime),
            PropId::Attrib => {
                if item.is_alt_stream() && item.rec_index as usize == REC_INDEX_ROOT_DIR {
                    PropValue::Empty
                } else {
                    let mut a = rec.si_attr.attrib;
                    if item.is_dir() {
                        a |= sz_core::prop::attrib::DIRECTORY;
                    }
                    PropValue::U32(a & 0xFFFF)
                }
            }
            PropId::Links => {
                if rec.my_num_name_links != 1 {
                    PropValue::U32(rec.my_num_name_links)
                } else {
                    PropValue::Empty
                }
            }
            PropId::NumAltStreams => {
                if !item.is_alt_stream() {
                    let mut num = 0u32;
                    let mut i = 0;
                    while i < rec.data_attrs.len() {
                        i = rec.data_attrs[i].next_attr_index;
                        num += 1;
                    }
                    if num != 0 && !rec.is_dir() && rec.data_attrs[0].name.is_empty() {
                        num -= 1;
                    }
                    if num != 0 { PropValue::U32(num) } else { PropValue::Empty }
                } else {
                    PropValue::Empty
                }
            }
            PropId::Size => match data {
                Some(d) => PropValue::U64(d.get_size()),
                None if !item.is_dir() => PropValue::U64(0),
                None => PropValue::Empty,
            },
            PropId::PackSize => match data {
                Some(d) => PropValue::U64(d.get_pack_size()),
                None if !item.is_dir() => PropValue::U64(0),
                None => PropValue::Empty,
            },
            PropId::NumBlocks => match data {
                Some(_) => PropValue::U32(rec.get_num_extents(item.data_index, h.cluster_size_log, h.num_clusters)),
                None => PropValue::Empty,
            },
            PropId::NtReparse => match self.nt_reparse(index) {
                Some(d) => PropValue::Bytes(d.to_vec()),
                None => PropValue::Empty,
            },
            PropId::NtSecure => match self.nt_secure(index) {
                Some(d) => PropValue::Bytes(d.to_vec()),
                None => PropValue::Empty,
            },
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        let vol_rec = self.recs.get(REC_INDEX_VOLUME);
        let h = &self.header;
        Ok(match prop {
            PropId::ClusterSize => PropValue::U32(h.cluster_size()),
            PropId::PhySize => PropValue::U64(self.phy_size),
            PropId::CTime => vol_rec.map(|r| ntfs_time(r.si_attr.ctime)).unwrap_or_default(),
            PropId::MTime => vol_rec.map(|r| ntfs_time(r.si_attr.mtime)).unwrap_or_default(),
            PropId::ShortComment | PropId::VolumeName => {
                if self.volume_info.vol_name.is_empty() {
                    PropValue::Empty
                } else {
                    PropValue::Str(u16_to_string(&self.volume_info.vol_name))
                }
            }
            PropId::FileSystem => {
                let mut s = String::from("NTFS");
                if self.volume_info.fs_ver_major >= 0 {
                    s.push_str(&format!(" {}.{}", self.volume_info.fs_ver_major, self.volume_info.fs_ver_minor));
                }
                PropValue::Str(s)
            }
            PropId::SectorSize => PropValue::U32(1u32 << h.sector_size_log),
            PropId::Id => PropValue::U64(h.serial_number),
            PropId::IsTree => PropValue::Bool(true),
            PropId::IsDeleted => PropValue::Bool(self.show_deleted_files),
            PropId::IsAltStream => PropValue::Bool(self.there_are_alt_streams),
            PropId::INode => PropValue::Bool(true),
            PropId::Warning => {
                if self.lost_folder_index_normal >= 0 {
                    PropValue::Str("There are lost files".into())
                } else {
                    PropValue::Empty
                }
            }
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        K_ITEM_PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        K_ARC_PROPS
    }

    fn user_archive_props(&self) -> Vec<(&'static str, PropValue)> {
        vec![("MFT Record Size", PropValue::U32(self.mft_record_size()))]
    }

    fn archive_prop_layout(&self) -> Vec<PropSlot> {
        ARC_LAYOUT.to_vec()
    }

    fn item_parent(&self, index: u32) -> Option<(u32, bool)> {
        let (par, alt) = self.parent(index);
        u32::try_from(par).ok().map(|p| (p, alt))
    }

    /// GetRawPropInfo: kpidNtReparse, kpidNtSecure.
    fn raw_prop_ids(&self) -> &[PropId] {
        &[PropId::NtReparse, PropId::NtSecure]
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let all: Vec<u32>;
        let indices = match indices {
            Some(i) => i,
            None => {
                all = (0..self.num_items()).collect();
                &all
            }
        };
        if indices.is_empty() {
            return Ok(());
        }
        let size_of = |index: u32| -> u64 {
            match self.items.get(index as usize) {
                Some(item) if item.data_index >= 0 => self.recs[item.rec_index as usize].get_size(item.data_index as usize),
                _ => 0,
            }
        };
        let total: u64 = indices.iter().map(|&i| size_of(i)).sum();
        cb.set_total(total);

        const BUF_SIZE: usize = 1 << 18;
        let num_files = indices.iter().filter(|&&i| size_of(i) != 0).count();
        let workers = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(8).min(num_files);
        if !cb.allow_parallel() || workers < 2 {
            let mut buf = vec![0u8; BUF_SIZE];
            let mut done = 0u64;
            for &index in indices {
                cb.set_completed(done)?;
                let base = done;
                self.extract_item(index, test, cb, &mut buf, &|d| cb.set_completed(base + d))?;
                done += size_of(index);
            }
            return cb.set_completed(done);
        }

        // Parallel extraction: items are independent byte ranges read positionally.
        let next = AtomicUsize::new(0);
        let abort = AtomicBool::new(false);
        let first_error: Mutex<Option<SzError>> = Mutex::new(None);
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    let mut buf = vec![0u8; BUF_SIZE];
                    loop {
                        if abort.load(Ordering::Relaxed) {
                            return;
                        }
                        let k = next.fetch_add(1, Ordering::Relaxed);
                        if k >= indices.len() {
                            return;
                        }
                        let index = indices[k];
                        let reported = AtomicU64::new(0);
                        let progress = |d: u64| -> Result<()> {
                            let prev = reported.swap(d, Ordering::Relaxed);
                            if d > prev {
                                cb.add_completed(d - prev)?;
                            }
                            cb.check_break()
                        };
                        let r = self.extract_item(index, test, cb, &mut buf, &progress).and_then(|_| {
                            let rep = reported.load(Ordering::Relaxed);
                            cb.add_completed(size_of(index).saturating_sub(rep))
                        });
                        if let Err(e) = r {
                            abort.store(true, Ordering::Relaxed);
                            let mut fe = first_error.lock().unwrap();
                            if fe.is_none() {
                                *fe = Some(e);
                            }
                            return;
                        }
                    }
                });
            }
        });
        match first_error.into_inner().unwrap() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        match self.item_stream_impl(index) {
            Ok(s) => Ok(s),
            Err(SzError::Other(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// ISetProperties: `ld` (show deleted files), `ls` (show system files); `mt*`, `memuse*`
    /// are accepted and ignored.
    fn set_open_properties(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.show_system_files = true;
        self.show_deleted_files = false;
        for (name, v) in props {
            let lower = name.to_ascii_lowercase();
            if lower == "ld" {
                self.show_deleted_files = prop_to_bool(v)?;
            } else if lower == "ls" {
                self.show_system_files = prop_to_bool(v)?;
            } else if lower.starts_with("mt") || lower.starts_with("memuse") {
            } else {
                return Err(SzError::InvalidArg(name.clone()));
            }
        }
        Ok(())
    }
}
