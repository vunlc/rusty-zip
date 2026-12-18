//! Port of 7z2606-src/CPP/7zip/Archive/FatHandler.cpp: CHeader, CItem, CDatabase and CHandler
//! (IInArchive + IArchiveGetRawProps + IInArchiveGetStream), plus the CClusterInStream use of
//! CPP/7zip/Common/LimitedStreams.cpp for item streams.

use crate::common::item_name_utils::normalize_slashes_in_file_name_for_os_path;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use sz_core::time::{TICKS_PER_SEC, local_offset_secs, prec};
use sz_core::util::{get_u16, get_u32};
use sz_core::{
    AskMode, ExtractCallback, FileTime, InArchive, InStream, InStreamRef, IsArcResult, OpResult, OpenCallback, PropId, PropSlot, PropValue,
    Result, SzError,
};

const FAT_ITEM_USED_BY_DIR_MASK: u32 = 1 << 31;
const HEADER_SIZE: usize = 512;

/// S_FALSE during open: "not this archive type".
fn s_false() -> SzError {
    SzError::NotArchive
}

/// CHeader.
#[derive(Debug, Clone, Default)]
pub struct Header {
    pub num_fat_bits: u8,
    pub sector_size_log: u8,
    pub sectors_per_cluster_log: u8,
    pub cluster_size_log: u8,
    pub num_fats: u8,
    pub media_type: u8,
    pub vol_fields_defined: bool,
    pub headers_warning: bool,
    pub fat_size: u32,
    pub bad_cluster: u32,
    pub num_reserved_sectors: u16,
    pub num_sectors: u32,
    pub num_fat_sectors: u32,
    pub root_dir_sector: u32,
    pub num_root_dir_sectors: u32,
    pub data_sector: u32,
    pub sectors_per_track: u16,
    pub num_heads: u16,
    pub num_hidden_sectors: u32,
    pub vol_id: u32,
    pub flags: u16,
    pub fs_info_sector: u16,
    pub root_cluster: u32,
}

impl Header {
    pub fn is_fat32(&self) -> bool {
        self.num_fat_bits == 32
    }
    pub fn phy_size(&self) -> u64 {
        (self.num_sectors as u64) << self.sector_size_log
    }
    pub fn sector_size(&self) -> u32 {
        1 << self.sector_size_log
    }
    pub fn cluster_size(&self) -> u32 {
        1 << self.cluster_size_log
    }
    pub fn cluster_to_sector(&self, c: u32) -> u32 {
        self.data_sector.wrapping_add(c.wrapping_sub(2) << self.sectors_per_cluster_log)
    }
    pub fn is_eoc(&self, c: u32) -> bool {
        c > self.bad_cluster
    }
    pub fn is_eoc_and_unused(&self, c: u32) -> bool {
        c > self.bad_cluster && (c & FAT_ITEM_USED_BY_DIR_MASK) == 0
    }
    pub fn is_valid_cluster(&self, c: u32) -> bool {
        c >= 2 && c < self.fat_size
    }
    pub fn size_to_sectors(&self, size: u32) -> u32 {
        ((size as u64 + self.sector_size() as u64 - 1) >> self.sector_size_log) as u32
    }
    pub fn calc_fat_size_in_sectors(&self) -> u32 {
        let bytes = (self.fat_size as u64 * (self.num_fat_bits as u64 / 4)).div_ceil(2) as u32;
        self.size_to_sectors(bytes)
    }
    pub fn fat_sector(&self) -> u32 {
        let mut index = if self.is_fat32() && (self.flags & 0x80) != 0 { (self.flags & 0xF) as u32 } else { 0 };
        if index > self.num_fats as u32 {
            index = 0;
        }
        self.num_reserved_sectors as u32 + index * self.num_fat_sectors
    }
    pub fn file_pack_size(&self, unpack_size: u32) -> u64 {
        let mask = self.cluster_size() as u64 - 1;
        (unpack_size as u64 + mask) & !mask
    }
    pub fn num_clusters(&self, size: u32) -> u32 {
        ((size as u64 + self.cluster_size() as u64 - 1) >> self.cluster_size_log) as u32
    }

    /// CHeader::Parse.
    pub fn parse(&mut self, p: &[u8]) -> bool {
        if p.len() < HEADER_SIZE || get_u16(p, 0x1FE) != 0xAA55 {
            return false;
        }
        self.headers_warning = false;
        let code_offset: i32 = match p[0] {
            0xE9 => 3 + get_u16(p, 1) as i16 as i32,
            0xEB => {
                if p[2] != 0x90 {
                    return false;
                }
                2 + p[1] as i8 as i32
            }
            _ => return false,
        };
        {
            let num = get_u16(p, 11) as u32;
            let mut i = 9u32;
            let mut m = 1u32 << i;
            loop {
                if m == num {
                    break;
                }
                m <<= 1;
                i += 1;
                if i > 12 {
                    return false;
                }
            }
            self.sector_size_log = i as u8;
        }
        {
            let num = p[13] as u32;
            let mut i = 0u32;
            let mut m = 1u32;
            loop {
                if m == num {
                    break;
                }
                m <<= 1;
                i += 1;
                if i > 7 {
                    return false;
                }
            }
            self.sectors_per_cluster_log = i as u8;
            i += self.sector_size_log as u32;
            self.cluster_size_log = i as u8;
            if i > 18 {
                return false;
            }
        }
        self.num_reserved_sectors = get_u16(p, 14);
        if self.num_reserved_sectors == 0 {
            return false;
        }
        self.num_fats = p[16];
        if self.num_fats < 1 || self.num_fats > 4 {
            return false;
        }
        let is_ok_offset = code_offset == 0 || code_offset == (if p[0] == 0xEB { 2 } else { 3 });
        let num_root_dir_entries = get_u16(p, 17) as u32;
        if num_root_dir_entries == 0 {
            if code_offset < 90 && !is_ok_offset {
                return false;
            }
            self.num_fat_bits = 32;
            self.num_root_dir_sectors = 0;
        } else {
            if code_offset < 62 - 24 && !is_ok_offset {
                return false;
            }
            self.num_fat_bits = 0;
            let mask = (1u32 << (self.sector_size_log - 5)) - 1;
            if num_root_dir_entries & mask != 0 {
                return false;
            }
            self.num_root_dir_sectors = num_root_dir_entries >> (self.sector_size_log - 5);
        }
        self.num_sectors = get_u16(p, 19) as u32;
        if self.num_sectors == 0 {
            self.num_sectors = get_u32(p, 32);
        }
        self.media_type = p[21];
        self.num_fat_sectors = get_u16(p, 22) as u32;
        self.sectors_per_track = get_u16(p, 24);
        self.num_heads = get_u16(p, 26);
        self.num_hidden_sectors = get_u32(p, 28);

        let mut cur_offset = 36i32;
        let mut q = 36usize;
        if self.is_fat32() {
            if self.num_fat_sectors != 0 {
                return false;
            }
            self.num_fat_sectors = get_u32(p, q);
            if self.num_fat_sectors >= 1 << 24 {
                return false;
            }
            self.flags = get_u16(p, q + 4);
            if get_u16(p, q + 6) != 0 {
                return false;
            }
            self.root_cluster = get_u32(p, q + 8);
            self.fs_info_sector = get_u16(p, q + 12);
            if p[q + 16..q + 28].iter().any(|&b| b != 0) {
                return false;
            }
            q += 28;
            cur_offset += 28;
        }
        self.vol_fields_defined = false;
        if code_offset >= cur_offset + 3 {
            self.vol_fields_defined = p[q + 2] == 0x29;
            if self.vol_fields_defined {
                if code_offset < cur_offset + 26 {
                    return false;
                }
                self.vol_id = get_u32(p, q + 3);
            }
        }
        if self.num_fat_sectors == 0 {
            return false;
        }
        let root = self.num_reserved_sectors as u64 + self.num_fat_sectors as u64 * self.num_fats as u64;
        // UInt32 arithmetic in the original: num_fat_sectors < 2^24 and num_fats <= 4, so it fits.
        self.root_dir_sector = root as u32;
        self.data_sector = self.root_dir_sector.wrapping_add(self.num_root_dir_sectors);
        if self.num_sectors < self.data_sector {
            return false;
        }
        let num_data_sectors = self.num_sectors - self.data_sector;
        let num_clusters = num_data_sectors >> self.sectors_per_cluster_log;
        self.bad_cluster = 0x0FFF_FFF7;
        if self.num_fat_bits != 32 {
            if num_clusters >= 0xFFF5 {
                return false;
            }
            self.num_fat_bits = if num_clusters < 0xFF5 { 12 } else { 16 };
            self.bad_cluster &= (1u32 << self.num_fat_bits) - 1;
        }
        self.fat_size = num_clusters + 2;
        if self.fat_size > self.bad_cluster {
            return false;
        }
        if self.calc_fat_size_in_sectors() > self.num_fat_sectors {
            self.fat_size = (((self.num_fat_sectors as u64) << (3 + self.sector_size_log)) / self.num_fat_bits as u64) as u32;
            self.headers_warning = true;
        }
        true
    }
}

/// IsArc_Fat.
pub fn is_arc_fat(p: &[u8]) -> IsArcResult {
    if p.len() < HEADER_SIZE {
        return IsArcResult::NeedMoreInput;
    }
    let mut h = Header::default();
    if h.parse(p) { IsArcResult::Yes } else { IsArcResult::No }
}

/// CItem.
#[derive(Debug, Clone, Default)]
struct Item {
    size: u32,
    attrib: u8,
    ctime2: u8,
    adate: u16,
    /// Long name without the NUL terminator (`None`: no long name).
    long_name: Option<Vec<u16>>,
    dos_name: [u8; 11],
    flags: u8,
    mtime: u32,
    ctime: u32,
    cluster: u32,
    parent: i32,
}

impl Item {
    fn name_is_low(&self) -> bool {
        self.flags & 0x8 != 0
    }
    fn ext_is_low(&self) -> bool {
        self.flags & 0x10 != 0
    }
    fn is_dir(&self) -> bool {
        self.attrib & 0x10 != 0
    }

    fn short_name(&self) -> String {
        let mut s = copy_and_trim(&self.dos_name[..8], self.name_is_low());
        let ext = copy_and_trim(&self.dos_name[8..], self.ext_is_low());
        if !ext.is_empty() {
            s.push(b'.');
            s.extend_from_slice(&ext);
        }
        fat_string_to_unicode(&s)
    }

    fn name(&self) -> String {
        let mut name = match &self.long_name {
            Some(w) => char::decode_utf16(w.iter().copied()).map(|r| r.unwrap_or('\u{FFFD}')).collect(),
            None => self.short_name(),
        };
        if name.is_empty() {
            name.push('_');
        }
        normalize_slashes_in_file_name_for_os_path(&mut name);
        name
    }
}

/// CopyAndTrim: removes trailing spaces, optionally lower-cases 'A'..'Z'.
fn copy_and_trim(src: &[u8], to_lower: bool) -> Vec<u8> {
    let mut size = src.len();
    while size > 0 && src[size - 1] == b' ' {
        size -= 1;
    }
    src[..size].iter().map(|&c| if to_lower && c.is_ascii_uppercase() { c + 0x20 } else { c }).collect()
}

/// FatStringToUnicode (CP_OEMCP; the non-Windows build converts as UTF-8, mapping bytes of
/// invalid sequences to the escape range U+EF00 + byte like 7-Zip's Utf8_To_Utf16).
fn fat_string_to_unicode(s: &[u8]) -> String {
    crate::common::utf_convert::utf8_to_unicode(s)
}

/// ParseLongName: returns the number of words including the NUL terminator, or 0.
fn parse_long_name(buf: &mut [u16], mut num_words: usize) -> usize {
    let mut i = 0;
    while i < num_words {
        let c = buf[i];
        if c == 0 {
            break;
        }
        if c == 0xFFFF {
            return 0;
        }
        i += 1;
    }
    if i == 0 {
        return 0;
    }
    buf[i] = 0;
    num_words -= i;
    i += 1;
    if num_words > 1 {
        num_words -= 1;
        if buf[i..i + num_words].iter().any(|&w| w != 0xFFFF) {
            return 0;
        }
    }
    i
}

/// `TIME_GetBias()` of the non-Windows build: seconds to add to local time to get UTC (uses the
/// *current* offset, like 7-Zip).
fn time_bias() -> i64 {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    -local_offset_secs(now)
}

/// DosTime_To_FileTime (non-Windows: GetSecondsSince1601) + LocalFileTimeToFileTime.
fn dos_time_to_utc_ticks(dos: u32) -> Option<u64> {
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
    let local = secs * TICKS_PER_SEC;
    Some((local as i64).wrapping_add(time_bias() * TICKS_PER_SEC as i64) as u64)
}

/// PropVariant_SetFrom_DosTime.
fn dos_time_prop(dos: u32) -> PropValue {
    match dos_time_to_utc_ticks(dos) {
        Some(t) => PropValue::Time(FileTime::with_prec(t, prec::DOS)),
        None => PropValue::Empty,
    }
}

/// FatTimeToProp.
fn fat_time_prop(dos: u32, ms10: u32) -> PropValue {
    match dos_time_to_utc_ticks(dos) {
        Some(t) => PropValue::Time(FileTime::with_prec(t.wrapping_add(ms10 as u64 * 100_000), prec::BASE + 2)),
        None => PropValue::Empty,
    }
}

/// CClusterInStream: a file as a list of clusters of the data area.
pub struct ClusterInStream {
    stream: InStreamRef,
    start_offset: u64,
    block_size_log: u8,
    size: u64,
    /// Cluster numbers relative to the data area (`cluster - 2`).
    vector: Vec<u32>,
}

impl InStream for ClusterInStream {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if pos >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let mut size = (buf.len() as u64).min(self.size - pos);
        let log = self.block_size_log;
        let block_size = 1u64 << log;
        let index = (pos >> log) as usize;
        let offset_in_block = pos & (block_size - 1);
        let phy_block = self.vector[index];
        // Coalesce physically contiguous clusters into one read.
        let mut num_blocks = 1usize;
        let mut avail = block_size - offset_in_block;
        while avail < size
            && index + num_blocks < self.vector.len()
            && self.vector[index + num_blocks] == phy_block.wrapping_add(num_blocks as u32)
        {
            avail += block_size;
            num_blocks += 1;
        }
        size = size.min(avail);
        let phy = self.start_offset + ((phy_block as u64) << log) + offset_in_block;
        self.stream.read_at(phy, &mut buf[..size as usize])
    }
    fn size(&self) -> std::io::Result<u64> {
        Ok(self.size)
    }
}

/// CHandler (+ CDatabase).
pub struct FatHandler {
    items: Vec<Item>,
    fat: Vec<u32>,
    header: Header,
    stream: Option<InStreamRef>,
    num_free_clusters: u32,
    num_dir_clusters: u32,
    num_cur_used_bytes: u64,
    phy_size: u64,
    vol_mtime: u32,
    vol_label: [u8; 11],
    vol_item_defined: bool,
}

impl Default for FatHandler {
    fn default() -> Self {
        Self::new()
    }
}

const ITEM_PROPS: &[PropId] = &[
    PropId::Path,
    PropId::IsDir,
    PropId::Size,
    PropId::PackSize,
    PropId::MTime,
    PropId::CTime,
    PropId::ATime,
    PropId::Attrib,
    PropId::ShortName,
];

/// kArcProps in 7-Zip's order, with the user-defined (kpidUserDefined + n) entries.
const ARC_LAYOUT: &[PropSlot] = &[
    PropSlot::Std(PropId::FileSystem),
    PropSlot::Std(PropId::ClusterSize),
    PropSlot::Std(PropId::FreeSpace),
    PropSlot::Std(PropId::HeadersSize),
    PropSlot::Std(PropId::MTime),
    PropSlot::Std(PropId::VolumeName),
    PropSlot::User("FATs"),
    PropSlot::Std(PropId::SectorSize),
    PropSlot::Std(PropId::Id),
];

/// kArcProps without the handler-defined "FATs" (kpidUserDefined), see [`FatHandler::num_fats_prop`].
const ARC_PROPS: &[PropId] = &[
    PropId::FileSystem,
    PropId::ClusterSize,
    PropId::FreeSpace,
    PropId::HeadersSize,
    PropId::MTime,
    PropId::VolumeName,
    PropId::SectorSize,
    PropId::Id,
];

impl FatHandler {
    pub fn new() -> Self {
        FatHandler {
            items: Vec::new(),
            fat: Vec::new(),
            header: Header::default(),
            stream: None,
            num_free_clusters: 0,
            num_dir_clusters: 0,
            num_cur_used_bytes: 0,
            phy_size: 0,
            vol_mtime: 0,
            vol_label: [0; 11],
            vol_item_defined: false,
        }
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The handler-defined "FATs" archive property (kpidNumFats = kpidUserDefined), which
    /// `PropId` can't express: shown only when the number of FATs isn't 2.
    pub fn num_fats_prop(&self) -> Option<(&'static str, PropValue)> {
        (self.stream.is_some() && self.header.num_fats != 2).then_some(("FATs", PropValue::U32(self.header.num_fats as u32)))
    }

    /// GetParent (IArchiveGetRawProps): parent folder index, or -1.
    pub fn parent(&self, index: u32) -> i32 {
        self.items.get(index as usize).map_or(-1, |i| i.parent)
    }

    /// GetRawProp(kpidName): the long name as UTF-16 (without terminator), if present.
    pub fn long_name_utf16(&self, index: u32) -> Option<&[u16]> {
        self.items.get(index as usize)?.long_name.as_deref()
    }

    fn clear(&mut self) {
        self.phy_size = 0;
        self.vol_item_defined = false;
        self.num_dir_clusters = 0;
        self.num_cur_used_bytes = 0;
        self.items.clear();
        self.fat = Vec::new();
    }

    fn headers_size(&self) -> u64 {
        let h = &self.header;
        ((h.data_sector as u64) + ((self.num_dir_clusters as u64) << h.sectors_per_cluster_log)) << h.sector_size_log
    }

    fn open_progress_fat(&self, cb: &dyn OpenCallback, change_total: bool) -> Result<()> {
        if change_total {
            let fat_bytes = (self.header.calc_fat_size_in_sectors() as u64) << self.header.sector_size_log;
            let total = fat_bytes + ((self.header.fat_size.wrapping_sub(self.num_free_clusters) as u64) << self.header.cluster_size_log);
            cb.open_set_total(None, Some(total));
        }
        cb.open_set_completed(None, Some(self.num_cur_used_bytes))
    }

    fn item_path(&self, mut index: usize) -> String {
        let mut parts: Vec<String> = Vec::new();
        loop {
            let item = &self.items[index];
            parts.push(item.name());
            if item.parent < 0 {
                break;
            }
            index = item.parent as usize;
        }
        parts.reverse();
        parts.join("/")
    }

    /// ReadStream_FALSE at an absolute position.
    fn read_exact(stream: &dyn InStream, pos: u64, buf: &mut [u8]) -> Result<()> {
        match stream.read_exact_at(pos, buf) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Err(s_false()),
            Err(e) => Err(e.into()),
        }
    }

    /// CDatabase::ReadDir.
    fn read_dir(&mut self, stream: &dyn InStream, cb: &dyn OpenCallback, parent: i32, mut cluster: u32, level: u32) -> Result<()> {
        let start_index = self.items.len();
        if start_index >= (1 << 30) || level > 256 {
            return Err(s_false());
        }
        let mut block_size = self.header.cluster_size();
        let cluster_mode = self.header.is_fat32() || parent >= 0;
        let mut pos_in_arc = 0u64;
        if !cluster_mode {
            block_size = self.header.sector_size();
            pos_in_arc = (self.header.root_dir_sector as u64) << self.header.sector_size_log;
        }
        let mut byte_buf = vec![0u8; block_size as usize];

        const NUM_LFN_RECORDS_MAX: usize = 20;
        const NUM_LFN_WORDS_IN_RECORD: usize = 13;
        let mut lfn_buf = [0u16; NUM_LFN_RECORDS_MAX * NUM_LFN_WORDS_IN_RECORD + 1];

        let mut cur_dir_bytes_read = 0u32;
        let mut sector_index = 0u32;
        let mut num_lfn_records = 0usize;
        let mut lfn_record_index = 0usize;
        let mut check_sum: i32 = -1;
        let mut is_record_error = false;

        let mut pos = block_size;
        loop {
            if pos == block_size {
                pos = 0;
                if cluster_mode {
                    if self.header.is_eoc(cluster) {
                        break;
                    }
                    if !self.header.is_valid_cluster(cluster) {
                        return Err(s_false());
                    }
                    pos_in_arc = (self.header.cluster_to_sector(cluster) as u64) << self.header.sector_size_log;
                    let new_cluster = self.fat[cluster as usize];
                    if new_cluster & FAT_ITEM_USED_BY_DIR_MASK != 0 {
                        return Err(s_false());
                    }
                    self.fat[cluster as usize] |= FAT_ITEM_USED_BY_DIR_MASK;
                    cluster = new_cluster;
                    self.num_dir_clusters += 1;
                    if self.num_dir_clusters & 0xFF == 0 {
                        cb.open_set_completed(Some(self.items.len() as u64), Some(self.num_cur_used_bytes))?;
                    }
                    self.num_cur_used_bytes += self.header.cluster_size() as u64;
                } else {
                    let si = sector_index;
                    sector_index += 1;
                    if si >= self.header.num_root_dir_sectors {
                        break;
                    }
                }
                if cur_dir_bytes_read >= 1 << 21 {
                    return Err(s_false());
                }
                Self::read_exact(stream, pos_in_arc, &mut byte_buf)?;
                pos_in_arc += block_size as u64;
                cur_dir_bytes_read += block_size;
            }

            if is_record_error {
                self.header.headers_warning = true;
                num_lfn_records = 0;
                lfn_record_index = 0;
                check_sum = -1;
            }

            let p = &byte_buf[pos as usize..pos as usize + 32];
            pos += 32;

            if p[0] == 0 {
                break;
            }
            is_record_error = true;

            if p[0] == 0xE5 {
                if num_lfn_records == 0 {
                    is_record_error = false;
                }
                continue;
            }

            let attrib = p[11];
            if attrib & 0x3F == 0xF {
                let long_index = (p[0] & 0x3F) as usize;
                if long_index == 0 || long_index > NUM_LFN_RECORDS_MAX || p[0] > 0x7F || get_u16(p, 26) != 0 {
                    return Err(s_false());
                }
                let is_last = p[0] & 0x40 != 0;
                if num_lfn_records == 0 {
                    if !is_last {
                        continue; // orphan
                    }
                    num_lfn_records = long_index;
                } else if is_last || long_index != lfn_record_index {
                    return Err(s_false());
                }
                lfn_record_index = long_index - 1;
                if p[12] == 0 {
                    let dest = &mut lfn_buf[NUM_LFN_WORDS_IN_RECORD * lfn_record_index..];
                    // LDIR_Name1 (5 chars), LDIR_Name2 (6), LDIR_Name3 (2).
                    let srcs = (0..5).map(|k| 1 + k * 2).chain((0..6).map(|k| 14 + k * 2)).chain((0..2).map(|k| 28 + k * 2));
                    for (d, off) in dest.iter_mut().zip(srcs) {
                        *d = get_u16(p, off);
                    }
                    if is_last {
                        check_sum = p[13] as i32;
                    }
                    if check_sum == p[13] as i32 {
                        is_record_error = false;
                    }
                    continue;
                }
                check_sum = -1;
                continue;
            }

            if lfn_record_index != 0 {
                self.header.headers_warning = true;
            }

            let type_in_attrib = attrib & 0x18;
            if type_in_attrib == 0x18 {
                return Err(s_false());
            }
            if type_in_attrib == 8 {
                if !self.vol_item_defined && level == 0 {
                    self.vol_item_defined = true;
                    self.vol_label.copy_from_slice(&p[..11]);
                    self.vol_mtime = get_u32(p, 22);
                    is_record_error = false;
                }
            } else if &p[..11] == b".          " || &p[..11] == b"..         " {
                if num_lfn_records == 0 && type_in_attrib == 0x10 {
                    is_record_error = false;
                }
            } else {
                let mut item = Item::default();
                item.dos_name.copy_from_slice(&p[..11]);
                if item.dos_name[0] == 5 {
                    item.dos_name[0] = 0xE5;
                }
                item.attrib = attrib;
                item.flags = p[12];
                item.size = get_u32(p, 28);
                item.cluster = get_u16(p, 26) as u32;
                if self.header.num_fat_bits > 16 {
                    item.cluster |= (get_u16(p, 20) as u32) << 16;
                }
                item.ctime = get_u32(p, 14);
                item.ctime2 = p[13];
                item.adate = get_u16(p, 18);
                item.mtime = get_u32(p, 22);
                item.parent = parent;
                if !item.is_dir() {
                    self.num_cur_used_bytes += self.header.file_pack_size(item.size);
                }
                if num_lfn_records == 0 {
                    is_record_error = false;
                } else if check_sum >= 0 && lfn_record_index == 0 {
                    let mut sum: u8 = 0;
                    for &c in &item.dos_name {
                        sum = (sum << 7).wrapping_add(sum >> 1).wrapping_add(c);
                    }
                    if sum as i32 == check_sum {
                        let num_words = parse_long_name(&mut lfn_buf, num_lfn_records * NUM_LFN_WORDS_IN_RECORD);
                        if num_words > 1 {
                            item.long_name = Some(lfn_buf[..num_words - 1].to_vec());
                            is_record_error = false;
                        }
                    }
                }
                if item.long_name.is_none() && &p[..11] == b"           " {
                    let s = format!("[NONAME]-{}", self.items.len() - start_index);
                    item.long_name = Some(s.bytes().map(|b| b as u16).collect());
                    self.header.headers_warning = true;
                }
                self.items.push(item);
            }
            num_lfn_records = 0;
        }

        if is_record_error {
            self.header.headers_warning = true;
        }

        let finish_index = self.items.len();
        for i in start_index..finish_index {
            if self.items[i].is_dir() {
                let c = self.items[i].cluster;
                self.read_dir(stream, cb, i as i32, c, level + 1)?;
            }
        }
        Ok(())
    }

    /// CDatabase::Open.
    fn open_db(&mut self, stream: &InStreamRef, cb: &dyn OpenCallback) -> Result<()> {
        self.clear();
        let s = stream.as_ref();
        let mut num_free_clusters_defined = false;
        let mut buf = [0u8; HEADER_SIZE];
        Self::read_exact(s, 0, &mut buf)?;
        if !self.header.parse(&buf) {
            return Err(s_false());
        }
        let file_size = s.size()?;
        if self.header.is_fat32() {
            let off = (self.header.fs_info_sector as u64) << self.header.sector_size_log;
            let ok = off + HEADER_SIZE as u64 <= file_size
                && s.read_exact_at(off, &mut buf).is_ok()
                && get_u32(&buf, 508) == 0xaa55_0000
                && get_u32(&buf, 0) == 0x4161_5252
                && get_u32(&buf, 484) == 0x6141_7272;
            if ok {
                self.num_free_clusters = get_u32(&buf, 488);
                num_free_clusters_defined = self.num_free_clusters <= self.header.fat_size;
            } else {
                self.header.headers_warning = true;
            }
        }
        if !num_free_clusters_defined {
            self.num_free_clusters = 0;
        }

        let fat_size = self.header.fat_size as usize;
        let mut fat = vec![0u32; fat_size];
        self.open_progress_fat(cb, true)?;
        let mut pos = (self.header.fat_sector() as u64) << self.header.sector_size_log;
        if self.header.num_fat_bits == 32 {
            const BUF_SIZE: usize = 1 << 15;
            let mut byte_buf = vec![0u8; BUF_SIZE];
            let mut i = 0usize;
            loop {
                let mut size = fat_size - i;
                if size == 0 {
                    break;
                }
                size = size.min(BUF_SIZE / 4);
                let read_size = (self.header.size_to_sectors((size * 4) as u32) as usize) << self.header.sector_size_log;
                Self::read_exact(s, pos, &mut byte_buf[..read_size])?;
                pos += read_size as u64;
                self.num_cur_used_bytes += read_size as u64;
                let dest = &mut fat[i..i + size];
                let mut free = 0u32;
                let (words, _) = byte_buf.as_chunks::<4>();
                for (d, src) in dest.iter_mut().zip(words) {
                    let v = u32::from_le_bytes(*src) & 0x0FFF_FFFF;
                    *d = v;
                    free += (v.wrapping_sub(1)) >> 31;
                }
                if !num_free_clusters_defined {
                    self.num_free_clusters += free;
                }
                i += size;
                if i & 0xFFFFF == 0 {
                    self.open_progress_fat(cb, !num_free_clusters_defined)?;
                }
            }
        } else {
            let buf_size = (self.header.calc_fat_size_in_sectors() as usize) << self.header.sector_size_log;
            self.num_cur_used_bytes += buf_size as u64;
            // 2 extra bytes: FAT12 entries are read as 16-bit words.
            let mut byte_buf = vec![0u8; buf_size + 2];
            Self::read_exact(s, pos, &mut byte_buf[..buf_size])?;
            let p = &byte_buf;
            if self.header.num_fat_bits == 16 {
                for (j, f) in fat.iter_mut().enumerate() {
                    *f = get_u16(p, j * 2) as u32;
                }
            } else {
                for (j, f) in fat.iter_mut().enumerate() {
                    *f = ((get_u16(p, j * 3 / 2) as u32) >> ((j & 1) << 2)) & 0xFFF;
                }
            }
            if !num_free_clusters_defined {
                self.num_free_clusters = fat.iter().map(|&v| v.wrapping_sub(1) >> 31).sum();
            }
        }
        self.fat = fat;
        self.open_progress_fat(cb, true)?;

        if (self.fat[0] & 0xFF) != self.header.media_type as u32 && (self.fat[0] & 0xFF) < 0xF0 {
            return Err(s_false());
        }
        let root = self.header.root_cluster;
        self.read_dir(s, cb, -1, root, 0)?;
        self.phy_size = self.header.phy_size();
        Ok(())
    }

    /// CHandler::GetStream. `None` is S_FALSE.
    fn get_stream(&self, index: u32) -> Option<ClusterInStream> {
        let stream = self.stream.clone()?;
        let item = &self.items[index as usize];
        let h = &self.header;
        let mut vector = Vec::with_capacity(h.num_clusters(item.size) as usize);
        let mut cluster = item.cluster;
        let mut size = item.size;
        if size == 0 {
            if cluster != 0 {
                return None;
            }
        } else {
            let cluster_size = h.cluster_size();
            loop {
                if !h.is_valid_cluster(cluster) {
                    return None;
                }
                vector.push(cluster - 2);
                cluster = self.fat[cluster as usize];
                if size <= cluster_size {
                    break;
                }
                size -= cluster_size;
            }
            if !h.is_eoc_and_unused(cluster) {
                return None;
            }
        }
        Some(ClusterInStream {
            stream,
            start_offset: (h.data_sector as u64) << h.sector_size_log,
            block_size_log: h.cluster_size_log,
            size: item.size as u64,
            vector,
        })
    }

    /// One iteration of the CHandler::Extract loop. `progress(d)` reports bytes copied so far.
    fn extract_one(
        &self,
        index: u32,
        test: bool,
        cb: &dyn ExtractCallback,
        buf: &mut Vec<u8>,
        progress: &dyn Fn(u64) -> Result<()>,
    ) -> Result<()> {
        let mode = if test { AskMode::Test } else { AskMode::Extract };
        let item = &self.items[index as usize];
        let out = cb.get_stream(index, mode)?;
        if item.is_dir() {
            cb.prepare(index, mode)?;
            drop(out);
            return cb.set_operation_result(index, OpResult::Ok, false);
        }
        if !test && out.is_none() {
            return Ok(());
        }
        cb.prepare(index, mode)?;
        let mut out = out;
        let mut res = OpResult::DataError;
        if let Some(s) = self.get_stream(index) {
            if buf.is_empty() {
                buf.resize(1 << 20, 0);
            }
            let mut done = 0u64;
            loop {
                let n = s.read_at(done, buf)?;
                if n == 0 {
                    break;
                }
                if let Some(w) = out.as_mut() {
                    w.write_all(&buf[..n])?;
                }
                done += n as u64;
                progress(done)?;
            }
            if done == item.size as u64 {
                res = OpResult::Ok;
            }
        }
        drop(out);
        cb.set_operation_result(index, res, false)
    }

    /// Parallel variant of the extract loop (an extension over 7-Zip, which extracts
    /// sequentially): items are independent cluster chains, read with positional reads.
    fn extract_parallel(&self, indices: &[u32], test: bool, cb: &dyn ExtractCallback, workers: usize) -> Result<()> {
        let next = AtomicUsize::new(0);
        let abort = AtomicBool::new(false);
        let first_error: Mutex<Option<SzError>> = Mutex::new(None);
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    let mut buf = Vec::new();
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
                        let progress = |d: u64| {
                            let prev = reported.swap(d, Ordering::Relaxed);
                            if d > prev {
                                cb.add_completed(d - prev)?;
                            }
                            cb.check_break()
                        };
                        let r = self.extract_one(index, test, cb, &mut buf, &progress).and_then(|_| {
                            let item = &self.items[index as usize];
                            let size = if item.is_dir() { 0 } else { item.size as u64 };
                            cb.add_completed(size.saturating_sub(reported.load(Ordering::Relaxed)))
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
}

impl InArchive for FatHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        match self.open_db(&stream, cb) {
            Ok(()) => {
                self.stream = Some(stream);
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
        self.stream = None;
    }

    fn num_items(&self) -> u32 {
        self.items.len() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let Some(item) = self.items.get(index as usize) else {
            return Ok(PropValue::Empty);
        };
        Ok(match prop {
            PropId::Path => PropValue::Str(self.item_path(index as usize)),
            PropId::Name => PropValue::Str(item.name()),
            PropId::ShortName => PropValue::Str(item.short_name()),
            PropId::IsDir => PropValue::Bool(item.is_dir()),
            PropId::MTime => dos_time_prop(item.mtime),
            PropId::CTime => fat_time_prop(item.ctime, item.ctime2 as u32),
            PropId::ATime => dos_time_prop((item.adate as u32) << 16),
            PropId::Attrib => PropValue::U32(item.attrib as u32),
            PropId::Size if !item.is_dir() => PropValue::U64(item.size as u64),
            PropId::PackSize if !item.is_dir() => PropValue::U64(self.header.file_pack_size(item.size)),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        if self.stream.is_none() {
            return Ok(PropValue::Empty);
        }
        let h = &self.header;
        Ok(match prop {
            PropId::FileSystem => PropValue::Str(format!("FAT{}", h.num_fat_bits)),
            PropId::ClusterSize => PropValue::U32(h.cluster_size()),
            PropId::PhySize => PropValue::U64(self.phy_size),
            PropId::FreeSpace => PropValue::U64((self.num_free_clusters as u64) << h.cluster_size_log),
            PropId::HeadersSize => PropValue::U64(self.headers_size()),
            PropId::MTime if self.vol_item_defined => dos_time_prop(self.vol_mtime),
            PropId::ShortComment | PropId::VolumeName if self.vol_item_defined => {
                PropValue::Str(fat_string_to_unicode(&copy_and_trim(&self.vol_label, false)))
            }
            PropId::SectorSize => PropValue::U32(1 << h.sector_size_log),
            PropId::Id if h.vol_fields_defined => PropValue::U32(h.vol_id),
            PropId::IsTree => PropValue::Bool(true),
            PropId::WarningFlags if h.headers_warning => PropValue::U32(sz_core::error::error_flags::HEADERS_ERROR),
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        ITEM_PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        ARC_PROPS
    }

    fn user_archive_props(&self) -> Vec<(&'static str, PropValue)> {
        self.num_fats_prop().into_iter().collect()
    }

    fn archive_prop_layout(&self) -> Vec<PropSlot> {
        ARC_LAYOUT.to_vec()
    }

    fn item_parent(&self, index: u32) -> Option<(u32, bool)> {
        u32::try_from(self.parent(index)).ok().map(|p| (p, false))
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let all: Vec<u32>;
        let indices: &[u32] = match indices {
            Some(i) => i,
            None => {
                all = (0..self.num_items()).collect();
                &all
            }
        };
        if indices.is_empty() {
            return Ok(());
        }
        if indices.iter().any(|&i| i as usize >= self.items.len()) {
            return Err(SzError::InvalidArg("index".into()));
        }
        let mut total = 0u64;
        let mut num_files = 0usize;
        for &i in indices {
            let item = &self.items[i as usize];
            if !item.is_dir() {
                total += item.size as u64;
                num_files += 1;
            }
        }
        cb.set_total(total);

        let workers = (crate::common::sys::number_of_processors() as usize).min(num_files);
        if workers > 1 && cb.allow_parallel() {
            self.extract_parallel(indices, test, cb, workers)?;
            return cb.set_completed(total);
        }
        let mut buf = Vec::new();
        let mut completed = 0u64;
        for &index in indices {
            cb.set_completed(completed)?;
            let base = completed;
            self.extract_one(index, test, cb, &mut buf, &|d| cb.set_completed(base + d))?;
            let item = &self.items[index as usize];
            if !item.is_dir() {
                completed += item.size as u64;
            }
        }
        cb.set_completed(completed)
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        if index as usize >= self.items.len() || self.items[index as usize].is_dir() {
            return Ok(None);
        }
        Ok(self.get_stream(index).map(|s| Arc::new(s) as InStreamRef))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_names() {
        let mut it = Item { dos_name: *b"README  TXT", ..Default::default() };
        assert_eq!(it.short_name(), "README.TXT");
        it.flags = 0x18;
        assert_eq!(it.short_name(), "readme.txt");
        it.dos_name = *b"DIR        ";
        assert_eq!(it.short_name(), "dir");
        it.dos_name = *b"           ";
        assert_eq!(it.name(), "_");
    }

    #[test]
    fn long_name_parse() {
        let mut b = [0u16; 27];
        for (i, c) in "abc".encode_utf16().enumerate() {
            b[i] = c;
        }
        for w in b.iter_mut().take(13).skip(4) {
            *w = 0xFFFF;
        }
        assert_eq!(parse_long_name(&mut b, 13), 4);
        let mut b2 = [0u16; 14];
        b2[0] = b'x' as u16;
        b2[2] = 5; // garbage after terminator
        assert_eq!(parse_long_name(&mut b2, 13), 0);
    }

    #[test]
    fn dos_time() {
        assert!(dos_time_to_utc_ticks(0).is_none());
        // 2024-02-30 is accepted (day <= 31) like GetSecondsSince1601.
        let d = (44u32 << 25) | (2 << 21) | (30 << 16);
        assert!(dos_time_to_utc_ticks(d).is_some());
        let bad_sec = (44u32 << 25) | (2 << 21) | (1 << 16) | 30;
        assert!(dos_time_to_utc_ticks(bad_sec).is_none());
    }
}
