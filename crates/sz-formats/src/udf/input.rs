//! Port of 7z2606-src/CPP/7zip/Archive/Udf/UdfIn.{h,cpp} (UDF / ECMA-167).

use std::collections::HashMap;
use sz_core::registry::IsArcResult;
use sz_core::{InStreamRef, OpenCallback, Result, SzError};

const NUM_PARTITIONS_MAX: usize = 64;
const NUM_LOG_VOLUMES_MAX: usize = 64;
const NUM_RECURSION_LEVELS_MAX: i32 = 1 << 10;
const NUM_ITEMS_MAX: usize = 1 << 27;
const NUM_FILES_MAX: usize = 1 << 28;
const NUM_REFS_MAX: u32 = 1 << 28;
const NUM_EXTENTS_MAX: u32 = 1 << 30;
const FILE_NAME_LENGTH_TOTAL_MAX: u64 = 1 << 33;
const INLINE_EXTENTS_SIZE_MAX: u64 = 1 << 33;

#[inline]
fn g16(p: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([p[o], p[o + 1]])
}
#[inline]
fn g32(p: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(p[o..o + 4].try_into().unwrap())
}
#[inline]
fn g64(p: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(p[o..o + 8].try_into().unwrap())
}

// ---------- CRC-16 (CCITT, poly 0x1021) ----------

const fn crc16_table() -> [u16; 256] {
    let mut t = [0u16; 256];
    let mut i = 0;
    while i < 256 {
        let mut r = (i as u32) << 8;
        let mut j = 0;
        while j < 8 {
            r = ((r << 1) ^ (0x1021 & 0u32.wrapping_sub(r >> 15))) & 0xFFFF;
            j += 1;
        }
        t[i] = r as u16;
        i += 1;
    }
    t
}
static CRC16_TABLE: [u16; 256] = crc16_table();

fn crc16_calc(data: &[u8]) -> u32 {
    let mut v: u16 = 0;
    for &b in data {
        v = CRC16_TABLE[(((v >> 8) as u8) ^ b) as usize] ^ (v << 8);
    }
    v as u32
}

/// S_FALSE / error carrier of CInArchive.
#[derive(Debug)]
pub enum InErr {
    Sys(SzError),
    False,
}
impl From<SzError> for InErr {
    fn from(e: SzError) -> Self {
        InErr::Sys(e)
    }
}
impl From<std::io::Error> for InErr {
    fn from(e: std::io::Error) -> Self {
        InErr::Sys(e.into())
    }
}
type R<T> = std::result::Result<T, InErr>;

// ---------- ECMA Part 1 ----------

/// ParseDString.
fn parse_dstring(data: &[u8]) -> String {
    let mut res = String::new();
    if data.is_empty() {
        return res;
    }
    let ty = data[0];
    let data = &data[1..];
    if ty == 8 {
        for &c in data {
            if c == 0 {
                break;
            }
            res.push(c as char);
        }
    } else if ty == 16 {
        let n = data.len() & !1;
        let mut units = Vec::with_capacity(n / 2);
        for c in data[..n].as_chunks::<2>().0 {
            let u = u16::from_be_bytes([c[0], c[1]]);
            if u == 0 {
                break;
            }
            units.push(u);
        }
        res = char::decode_utf16(units).map(|r| r.unwrap_or('\u{FFFD}')).collect();
    } else {
        res.push_str("[unknown]");
    }
    res
}

/// CDString32 / CDString128 (fixed-size, last byte = used length).
fn dstring_fixed(data: &[u8]) -> String {
    let size = data[data.len() - 1] as usize;
    parse_dstring(&data[..size.min(data.len() - 1)])
}

/// ECMA 1/7.3 timestamp (CTime).
#[derive(Debug, Clone, Copy, Default)]
pub struct UdfTime {
    pub data: [u8; 12],
}

impl UdfTime {
    pub fn parse(p: &[u8]) -> Self {
        let mut t = UdfTime::default();
        t.data.copy_from_slice(&p[..12]);
        t
    }
    pub fn get_type(&self) -> u32 {
        (self.data[1] >> 4) as u32
    }
    pub fn is_local(&self) -> bool {
        self.get_type() == 1
    }
    pub fn get_minutes_offset(&self) -> i32 {
        let mut t = ((self.data[0] as i32) | ((self.data[1] as i32) << 8)) & 0xFFF;
        if (t >> 11) != 0 {
            t -= 1 << 12;
        }
        if !(-(60 * 24)..=60 * 24).contains(&t) { 0 } else { t }
    }
    pub fn get_year(&self) -> u32 {
        self.data[2] as u32 | ((self.data[3] as u32) << 8)
    }
}

/// CRegId (ECMA 1/7.4, UDF 2.1.5 EntityID).
#[derive(Debug, Clone, Copy, Default)]
pub struct RegId {
    pub flags: u8,
    pub id: [u8; 23],
    pub suffix: [u8; 8],
}

fn add_comment_chars(dest: &mut String, s: &[u8]) {
    for &c in s {
        if c == 0 {
            break;
        }
        // `char` is unsigned on arm64 (the reference build): only 0x01..0x1F map to '_'
        dest.push(if c < 0x20 { '_' } else { c as char });
    }
}

impl RegId {
    pub fn parse(p: &[u8]) -> Self {
        let mut r = RegId { flags: p[0], ..Default::default() };
        r.id.copy_from_slice(&p[1..24]);
        r.suffix.copy_from_slice(&p[24..32]);
        r
    }
    pub fn add_comment_to(&self, s: &mut String) {
        add_comment_chars(s, &self.id);
    }
    pub fn add_udf_version_to(&self, s: &mut String) {
        let minor = self.suffix[0];
        let major = self.suffix[1];
        if major != 0 || minor != 0 {
            s.push_str(&format!("{major:X}.{minor:02X}"));
        }
    }
}

// ---------- ECMA Part 3 ----------

/// CExtent.
#[derive(Debug, Clone, Copy, Default)]
pub struct Extent {
    pub len: u32,
    pub pos: u32,
}
impl Extent {
    fn parse(p: &[u8]) -> Self {
        Extent { len: g32(p, 0), pos: g32(p, 4) }
    }
}

/// CTag (ECMA 3/7.2).
#[derive(Debug, Clone, Copy, Default)]
struct Tag {
    id: u16,
    crc_len: u16,
}

impl Tag {
    fn parse(p: &[u8], size: usize) -> Option<Tag> {
        if size < 16 {
            return None;
        }
        let mut sum: u32 = 0;
        for &b in &p[..16] {
            sum = sum.wrapping_add(b as u32);
        }
        if (sum.wrapping_sub(p[4] as u32)) as u8 != p[4] || p[5] != 0 {
            return None;
        }
        let id = g16(p, 0);
        let version = g16(p, 2);
        if version != 2 && version != 3 {
            return None;
        }
        let crc = g16(p, 8) as u32;
        let crc_len = g16(p, 10);
        if size >= 16 + crc_len as usize && crc == crc16_calc(&p[16..16 + crc_len as usize]) {
            return Some(Tag { id, crc_len });
        }
        None
    }
}

const DESC_TYPE_PRIM_VOL: u16 = 1;
const DESC_TYPE_ANCHOR_VOL_PTR: u16 = 2;
const DESC_TYPE_PARTITION: u16 = 5;
const DESC_TYPE_LOGICAL_VOL: u16 = 6;
const DESC_TYPE_TERMINATING: u16 = 8;
const DESC_TYPE_FILE_SET: u16 = 256;
const DESC_TYPE_FILE_ID: u16 = 257;
const DESC_TYPE_FILE: u16 = 261;
const DESC_TYPE_EXTENDED_FILE: u16 = 266;

/// CPrimeVol (ECMA 3/10.1).
#[derive(Debug, Clone, Default)]
pub struct PrimeVol {
    pub primary_volume_descriptor_number: u32,
    pub volume_id: [u8; 32],
    pub volume_sequence_number: u16,
    pub maximum_volume_sequence_number: u16,
    pub volume_set_id: Vec<u8>,
    pub application_id: RegId,
    pub recording_time: UdfTime,
    pub impl_id: RegId,
}

impl PrimeVol {
    fn parse(p: &[u8]) -> Self {
        let mut v = PrimeVol { primary_volume_descriptor_number: g32(p, 20), ..Default::default() };
        v.volume_id.copy_from_slice(&p[24..56]);
        v.volume_sequence_number = g16(p, 56);
        v.maximum_volume_sequence_number = g16(p, 58);
        v.volume_set_id = p[72..200].to_vec();
        v.application_id = RegId::parse(&p[344..]);
        v.recording_time = UdfTime::parse(&p[376..]);
        v.impl_id = RegId::parse(&p[388..]);
        v
    }
}

/// CPartition (ECMA 3/10.5).
#[derive(Debug, Clone, Default)]
pub struct Partition {
    pub pos: u32,
    pub len: u32,
    pub flags: u16,
    pub number: u16,
    pub contents_id: RegId,
    pub access_type: u32,
    pub impl_id: RegId,
    pub map: HashMap<u32, u32>,
    pub is_metadata: bool,
}

/// CLogBlockAddr (lb_addr).
#[derive(Debug, Clone, Copy, Default)]
pub struct LogBlockAddr {
    pub pos: u32,
    pub partition_ref: u16,
}

/// CLongAllocDesc (long_ad).
#[derive(Debug, Clone, Copy, Default)]
pub struct LongAllocDesc {
    pub len: u32,
    pub location: LogBlockAddr,
}

impl LongAllocDesc {
    fn parse(p: &[u8]) -> Self {
        LongAllocDesc { len: g32(p, 0), location: LogBlockAddr { pos: g32(p, 4), partition_ref: g16(p, 8) } }
    }
    pub fn get_len(&self) -> u32 {
        self.len & 0x3FFF_FFFF
    }
}

/// CPartitionMap.
#[derive(Debug, Clone, Default)]
pub struct PartitionMap {
    pub partition_index: usize,
    pub ty: u8,
    pub volume_sequence_number: u16,
    pub partition_number: u16,
    pub partition_type_id: RegId,
    pub metadata_file_location: u32,
}

const ICB_FILE_TYPE_DIR: u8 = 4;
const ICB_FILE_TYPE_FILE: u8 = 5;
const ICB_FILE_TYPE_REAL_TIME_FILE: u8 = 249;
const ICB_FILE_TYPE_METADATA: u8 = 250;
const ICB_FILE_TYPE_METADATA_MIRROR: u8 = 251;
const ICB_FILE_TYPE_METADATA_BITMAP: u8 = 252;

const ICB_DESC_TYPE_SHORT: u16 = 0;
const ICB_DESC_TYPE_LONG: u16 = 1;
const ICB_DESC_TYPE_INLINE: u16 = 3;

/// CIcbTag.
#[derive(Debug, Clone, Copy, Default)]
pub struct IcbTag {
    pub file_type: u8,
    pub flags: u16,
}
impl IcbTag {
    pub fn is_dir(&self) -> bool {
        self.file_type == ICB_FILE_TYPE_DIR
    }
    pub fn get_descriptor_type(&self) -> u16 {
        self.flags & 3
    }
}

const FILEID_CHARACS_DIR: u8 = 1 << 1;
const FILEID_CHARACS_DELETED: u8 = 1 << 2;
const FILEID_CHARACS_PARENT: u8 = 1 << 3;

/// CFile.
#[derive(Debug, Clone)]
pub struct File {
    pub item_index: i32,
    pub id: Vec<u8>,
}
impl Default for File {
    fn default() -> Self {
        File { item_index: -1, id: Vec::new() }
    }
}
impl File {
    pub fn get_name(&self) -> String {
        parse_dstring(&self.id)
    }
}

/// CMyExtent.
#[derive(Debug, Clone, Copy, Default)]
pub struct MyExtent {
    pub pos: u32,
    pub len: u32,
    pub partition_ref: u32,
}
impl MyExtent {
    pub fn get_len(&self) -> u32 {
        self.len & 0x3FFF_FFFF
    }
    pub fn get_type(&self) -> u32 {
        self.len >> 30
    }
    pub fn is_rec_and_alloc(&self) -> bool {
        self.get_type() == 0
    }
}

/// CItem.
#[derive(Debug, Clone, Default)]
pub struct Item {
    pub icb_tag: IcbTag,
    pub file_link_count: u16,
    pub size: u64,
    pub num_log_block_recorded: u64,
    pub a_time: UdfTime,
    pub m_time: UdfTime,
    pub attrib_time: UdfTime,
    pub create_time: UdfTime,
    pub is_extended: bool,
    pub is_inline: bool,
    pub inline_data: Vec<u8>,
    pub extents: Vec<MyExtent>,
    pub sub_files: Vec<u32>,
}

impl Item {
    fn parse(&mut self, p: &[u8]) {
        self.file_link_count = g16(p, 48);
        self.size = g64(p, 56);
        let mut o = 0usize;
        if self.is_extended {
            o += 8;
        }
        self.num_log_block_recorded = g64(p, o + 64);
        self.a_time = UdfTime::parse(&p[o + 72..]);
        self.m_time = UdfTime::parse(&p[o + 84..]);
        if self.is_extended {
            self.create_time = UdfTime::parse(&p[o + 96..]);
            o += 12;
        }
        self.attrib_time = UdfTime::parse(&p[o + 96..]);
    }

    pub fn is_rec_and_alloc(&self) -> bool {
        self.extents.iter().all(|e| e.is_rec_and_alloc())
    }

    pub fn get_chunks_sum_size(&self) -> u64 {
        if self.is_inline {
            return self.inline_data.len() as u64;
        }
        self.extents.iter().map(|e| e.get_len() as u64).sum()
    }

    pub fn check_chunk_sizes(&self) -> bool {
        self.get_chunks_sum_size() == self.size
    }

    pub fn is_dir(&self) -> bool {
        self.icb_tag.is_dir()
    }
}

/// CRef.
#[derive(Debug, Clone, Copy)]
pub struct Ref {
    pub file_index: u32,
    pub parent: i32,
}

/// CFileSet (ECMA 4/14.1).
#[derive(Debug, Clone, Default)]
pub struct FileSet {
    pub refs: Vec<Ref>,
    pub recording_time: UdfTime,
    pub file_set_number: u32,
    pub file_set_desc_number: u32,
    pub logical_volume_id: Vec<u8>,
    pub id: [u8; 32],
    pub copyright_id: [u8; 32],
    pub abstract_id: [u8; 32],
    pub root_dir_icb: LongAllocDesc,
    pub domain_id: RegId,
}

/// CLogVol (ECMA 3/10.6).
#[derive(Debug, Clone, Default)]
pub struct LogVol {
    pub partition_maps: Vec<PartitionMap>,
    pub file_sets: Vec<FileSet>,
    pub block_size: u32,
    pub id: Vec<u8>,
    pub domain_id: RegId,
    pub file_set_location: LongAllocDesc,
    pub impl_id: RegId,
}
impl LogVol {
    pub fn get_name(&self) -> String {
        dstring_fixed(&self.id)
    }
}

/// CFileId (ECMA 4/14.4).
struct FileId {
    file_characteristics: u8,
    id: Vec<u8>,
    icb: LongAllocDesc,
}

impl FileId {
    fn parse(p: &[u8]) -> Option<(FileId, usize)> {
        const FIXED: usize = 38;
        let size = p.len();
        if size < FIXED {
            return None;
        }
        let tag = Tag::parse(p, size)?;
        if tag.id != DESC_TYPE_FILE_ID {
            return None;
        }
        let file_characteristics = p[18];
        let id_len = p[19] as usize;
        let icb = LongAllocDesc::parse(&p[20..]);
        let imp_len = g16(p, 36) as usize;
        if size < FIXED + id_len + imp_len {
            return None;
        }
        let mut processed = FIXED + imp_len;
        let id = p[processed..processed + id_len].to_vec();
        processed += id_len;
        while processed & 3 != 0 {
            if processed >= size || p[processed] != 0 {
                return None;
            }
            processed += 1;
        }
        if tag.crc_len as usize + 16 != processed {
            return None;
        }
        Some((FileId { file_characteristics, id, icb }, processed))
    }
}

/// IsArc_Udf.
pub fn is_arc_udf(p: &[u8]) -> IsArcResult {
    let mut res = IsArcResult::No;
    let mut sec_log_size = 11u32;
    loop {
        if sec_log_size < 9 {
            return res;
        }
        let offset = (256usize) << sec_log_size;
        let buf_size = 1usize << sec_log_size;
        if offset + buf_size > p.len() {
            res = IsArcResult::NeedMoreInput;
        } else if let Some(tag) = Tag::parse(&p[offset..], buf_size)
            && tag.id == DESC_TYPE_ANCHOR_VOL_PTR
            && g32(p, offset + 12) == 256
            && tag.crc_len >= 16
        {
            return IsArcResult::Yes;
        }
        sec_log_size -= 2;
    }
}

/// CInArchive.
#[derive(Default)]
pub struct InArchive {
    pub log_vols: Vec<LogVol>,
    pub items: Vec<Item>,
    pub files: Vec<File>,
    pub partitions: Vec<Partition>,

    pub sec_log_size: u32,
    pub phy_size: u64,
    pub file_size: u64,

    pub is_arc: bool,
    pub unsupported: bool,
    pub unexpected_end: bool,
    pub no_end_anchor: bool,

    pub prime_vols: Vec<PrimeVol>,

    stream: Option<InStreamRef>,
    processed_progress_bytes: u64,
    /// CProgressImp::_numFiles / _numBytes: the last values sent (SetCompleted() repeats them).
    progress_last: (u64, u64),
    file_name_length_total: u64,
    num_refs: u32,
    num_extents: u32,
    inline_extents_size: u64,
}

impl InArchive {
    pub fn clear(&mut self) {
        self.is_arc = false;
        self.unsupported = false;
        self.unexpected_end = false;
        self.no_end_anchor = false;
        self.phy_size = 0;
        self.file_size = 0;
        self.partitions.clear();
        self.log_vols.clear();
        self.prime_vols.clear();
        self.items.clear();
        self.files.clear();
        self.file_name_length_total = 0;
        self.num_refs = 0;
        self.num_extents = 0;
        self.inline_extents_size = 0;
        self.processed_progress_bytes = 0;
        self.progress_last = (0, 0);
        self.stream = None;
    }

    fn update_phy_size(&mut self, v: u64) {
        if self.phy_size < v {
            self.phy_size = v;
        }
    }

    fn update_phy_size_ext(&mut self, e: &Extent) {
        self.update_phy_size(((e.pos as u64) << self.sec_log_size) + e.len as u64);
    }

    pub fn check_extent(&self, vol_index: usize, partition_ref: u32, block_pos: u32, len: u32) -> bool {
        let vol = &self.log_vols[vol_index];
        let Some(pm) = vol.partition_maps.get(partition_ref as usize) else { return false };
        let partition = &self.partitions[pm.partition_index];
        (block_pos as u64 * vol.block_size as u64 + len as u64) <= ((partition.len as u64) << self.sec_log_size)
    }

    pub fn check_item_extents(&self, vol_index: usize, item: &Item) -> bool {
        item.extents.iter().all(|e| self.check_extent(vol_index, e.partition_ref, e.pos, e.get_len()))
    }

    /// Absolute offset of a block of a partition reference.
    pub fn block_offset(&self, vol_index: usize, partition_ref: u32, block_pos: u32) -> u64 {
        let vol = &self.log_vols[vol_index];
        let partition = &self.partitions[vol.partition_maps[partition_ref as usize].partition_index];
        ((partition.pos as u64) << self.sec_log_size) + block_pos as u64 * vol.block_size as u64
    }

    fn read(&mut self, vol_index: usize, partition_ref: u32, block_pos: u32, buf: &mut [u8]) -> R<()> {
        let len = buf.len() as u32;
        if !self.check_extent(vol_index, partition_ref, block_pos, len) {
            return Err(InErr::False);
        }
        let mut offset = self.block_offset(vol_index, partition_ref, block_pos);
        let stream = self.stream.clone().unwrap();
        let n = stream.read_full_at(offset, buf)?;
        offset += len as u64;
        self.update_phy_size(offset);
        if n != buf.len() {
            if offset > self.file_size {
                self.unexpected_end = true;
            }
            return Err(InErr::False);
        }
        Ok(())
    }

    fn read_lad(&mut self, vol_index: usize, lad: &LongAllocDesc, buf: &mut [u8]) -> R<()> {
        self.read(vol_index, lad.location.partition_ref as u32, lad.location.pos, &mut buf[..lad.get_len() as usize])
    }

    fn read_from_file(&mut self, vol_index: usize, item_index: usize) -> R<Vec<u8>> {
        let item = &self.items[item_index];
        if item.size >= 1 << 30 {
            return Err(InErr::False);
        }
        if item.is_inline {
            return Ok(item.inline_data.clone());
        }
        let mut buf = vec![0u8; item.size as usize];
        let extents = item.extents.clone();
        let mut pos = 0usize;
        for e in &extents {
            let len = e.get_len() as usize;
            if pos + len > buf.len() {
                return Err(InErr::False);
            }
            self.read(vol_index, e.partition_ref, e.pos, &mut buf[pos..pos + len])?;
            pos += len;
        }
        Ok(buf)
    }

    fn read_file_item(
        &mut self,
        vol_index: usize,
        fs_index: usize,
        lad: &LongAllocDesc,
        is_dir: bool,
        mut num_recurse_allowed: i32,
        cb: Option<&dyn OpenCallback>,
    ) -> R<()> {
        if self.files.len().is_multiple_of(100)
            && let Some(cb) = cb
        {
            self.progress_last = (self.files.len() as u64, self.processed_progress_bytes);
            cb.open_set_completed(Some(self.progress_last.0), Some(self.progress_last.1))?;
        }
        if num_recurse_allowed == 0 {
            return Err(InErr::False);
        }
        num_recurse_allowed -= 1;
        let file_index = self.files.len() - 1;
        let partition_ref = lad.location.partition_ref as usize;
        let vol = &self.log_vols[vol_index];
        if partition_ref >= vol.partition_maps.len() {
            return Err(InErr::False);
        }
        let pi = vol.partition_maps[partition_ref].partition_index;
        let key = lad.location.pos;
        const RECURSED_ERROR_VALUE: u32 = u32::MAX;
        if let Some(&value) = self.partitions[pi].map.get(&key) {
            if value == RECURSED_ERROR_VALUE {
                return Err(InErr::False);
            }
            self.files[file_index].item_index = value as i32;
        } else {
            let value = self.items.len() as u32;
            self.files[file_index].item_index = value as i32;
            if self.partitions[pi].map.insert(key, RECURSED_ERROR_VALUE).is_some() {
                return Err(InErr::False);
            }
            self.read_item(vol_index, fs_index as i32, lad, is_dir, num_recurse_allowed, cb)?;
            if self.partitions[pi].map.insert(key, value).is_none() {
                return Err(InErr::False);
            }
        }
        Ok(())
    }

    /// `fs_index < 0` means a metadata file.
    fn read_item(
        &mut self,
        vol_index: usize,
        fs_index: i32,
        lad: &LongAllocDesc,
        is_dir: bool,
        num_recurse_allowed: i32,
        cb: Option<&dyn OpenCallback>,
    ) -> R<()> {
        if self.items.len() >= NUM_ITEMS_MAX {
            return Err(InErr::False);
        }
        let item_index = self.items.len();
        self.items.push(Item::default());
        let block_size = self.log_vols[vol_index].block_size;
        let size = lad.get_len() as usize;
        if size != block_size as usize {
            return Err(InErr::False);
        }
        let mut buf = vec![0u8; size];
        self.read_lad(vol_index, lad, &mut buf)?;
        let p = &buf[..];
        let tag = Tag::parse(p, size).ok_or(InErr::False)?;

        let mut item = Item { is_extended: tag.id == DESC_TYPE_EXTENDED_FILE, ..Default::default() };
        let ext_off = if item.is_extended { 40 } else { 0 };
        if size < ext_off + 176 {
            return Err(InErr::False);
        }
        if tag.id != DESC_TYPE_FILE && tag.id != DESC_TYPE_EXTENDED_FILE {
            return Err(InErr::False);
        }
        item.icb_tag = IcbTag { file_type: p[16 + 11], flags: g16(p, 16 + 18) };
        let ft = item.icb_tag.file_type;
        if fs_index < 0 {
            if ft != ICB_FILE_TYPE_METADATA && ft != ICB_FILE_TYPE_METADATA_MIRROR && ft != ICB_FILE_TYPE_METADATA_BITMAP {
                return Err(InErr::False);
            }
        } else if ft != ICB_FILE_TYPE_DIR && ft != ICB_FILE_TYPE_FILE && ft != ICB_FILE_TYPE_REAL_TIME_FILE {
            return Err(InErr::False);
        }
        item.parse(p);
        self.processed_progress_bytes += item.num_log_block_recorded.wrapping_mul(block_size as u64) + size as u64;

        let extended_attr_len = g32(p, 168 + ext_off);
        let alloc_descriptors_len = g32(p, 172 + ext_off);
        if extended_attr_len & 3 != 0 {
            return Err(InErr::False);
        }
        let mut pos = 176 + ext_off;
        if extended_attr_len as usize > size - pos {
            return Err(InErr::False);
        }
        pos += extended_attr_len as usize;
        let desc_type = item.icb_tag.get_descriptor_type();
        if alloc_descriptors_len as usize > size - pos {
            return Err(InErr::False);
        }
        if desc_type == ICB_DESC_TYPE_INLINE {
            item.is_inline = true;
            item.inline_data = p[pos..pos + alloc_descriptors_len as usize].to_vec();
        } else {
            item.is_inline = false;
            if desc_type != ICB_DESC_TYPE_SHORT && desc_type != ICB_DESC_TYPE_LONG {
                return Err(InErr::False);
            }
            let mut i = 0u32;
            while i < alloc_descriptors_len {
                let q = pos + i as usize;
                let e = if desc_type == ICB_DESC_TYPE_SHORT {
                    if i + 8 > alloc_descriptors_len {
                        return Err(InErr::False);
                    }
                    i += 8;
                    MyExtent { len: g32(p, q), pos: g32(p, q + 4), partition_ref: lad.location.partition_ref as u32 }
                } else {
                    if i + 16 > alloc_descriptors_len {
                        return Err(InErr::False);
                    }
                    i += 16;
                    let l = LongAllocDesc::parse(&p[q..]);
                    MyExtent { pos: l.location.pos, partition_ref: l.location.partition_ref as u32, len: l.len }
                };
                item.extents.push(e);
            }
        }

        if is_dir != item.icb_tag.is_dir() {
            return Err(InErr::False);
        }

        if item.icb_tag.is_dir() {
            if fs_index < 0 {
                return Err(InErr::False);
            }
            if !item.check_chunk_sizes() || !self.check_item_extents(vol_index, &item) {
                return Err(InErr::False);
            }
            self.items[item_index] = item;
            let buf2 = self.read_from_file(vol_index, item_index)?;
            {
                let it = &mut self.items[item_index];
                it.size = 0;
                it.extents = Vec::new();
                it.inline_data = Vec::new();
            }
            let mut p2 = &buf2[..];
            while !p2.is_empty() {
                let (file_id, cur) = FileId::parse(p2).ok_or(InErr::False)?;
                p2 = &p2[cur..];
                if file_id.file_characteristics & FILEID_CHARACS_PARENT != 0 {
                    continue;
                }
                if file_id.file_characteristics & FILEID_CHARACS_DELETED != 0 {
                    continue;
                }
                self.file_name_length_total += file_id.id.len() as u64;
                if self.file_name_length_total > FILE_NAME_LENGTH_TOTAL_MAX {
                    return Err(InErr::False);
                }
                let fi = self.files.len() as u32;
                self.items[item_index].sub_files.push(fi);
                if self.files.len() >= NUM_FILES_MAX {
                    return Err(InErr::False);
                }
                self.files.push(File { item_index: -1, id: file_id.id });
                self.read_file_item(
                    vol_index,
                    fs_index as usize,
                    &file_id.icb,
                    file_id.file_characteristics & FILEID_CHARACS_DIR != 0,
                    num_recurse_allowed,
                    cb,
                )?;
            }
        } else {
            if item.extents.len() as u32 > NUM_EXTENTS_MAX - self.num_extents {
                return Err(InErr::False);
            }
            self.num_extents += item.extents.len() as u32;
            if item.inline_data.len() as u64 > INLINE_EXTENTS_SIZE_MAX - self.inline_extents_size {
                return Err(InErr::False);
            }
            self.inline_extents_size += item.inline_data.len() as u64;
            self.items[item_index] = item;
        }
        Ok(())
    }

    fn fill_refs(
        &mut self,
        vol_index: usize,
        fs_index: usize,
        file_index: u32,
        parent: i32,
        mut num_recurse_allowed: i32,
        cb: Option<&dyn OpenCallback>,
    ) -> R<()> {
        if self.num_refs & 0xFFF == 0
            && let Some(cb) = cb
        {
            cb.open_set_completed(Some(self.progress_last.0), Some(self.progress_last.1))?;
        }
        if num_recurse_allowed == 0 {
            return Err(InErr::False);
        }
        num_recurse_allowed -= 1;
        if self.num_refs >= NUM_REFS_MAX {
            return Err(InErr::False);
        }
        self.num_refs += 1;
        let fs = &mut self.log_vols[vol_index].file_sets[fs_index];
        let new_parent = fs.refs.len() as i32;
        fs.refs.push(Ref { file_index, parent });
        let ii = self.files[file_index as usize].item_index;
        if ii < 0 {
            return Err(InErr::False);
        }
        let n = self.items[ii as usize].sub_files.len();
        for i in 0..n {
            let sub = self.items[ii as usize].sub_files[i];
            self.fill_refs(vol_index, fs_index, sub, new_parent, num_recurse_allowed, cb)?;
        }
        Ok(())
    }

    fn open2(&mut self, cb: Option<&dyn OpenCallback>) -> R<()> {
        let stream = self.stream.clone().unwrap();
        self.clear();
        self.stream = Some(stream.clone());
        let file_size = stream.size()?;
        self.file_size = file_size;

        let mut buf = vec![0u8; 1 << 11];
        self.sec_log_size = 11;
        loop {
            if self.sec_log_size < 9 {
                return Err(InErr::False);
            }
            let offset = 256u64 << self.sec_log_size;
            if offset < file_size {
                let buf_size = 1usize << self.sec_log_size;
                let read = stream.read_full_at(offset, &mut buf[..buf_size])?;
                if read == buf_size
                    && let Some(tag) = Tag::parse(&buf, read)
                    && tag.id == DESC_TYPE_ANCHOR_VOL_PTR
                    && g32(&buf, 12) == 256
                    && tag.crc_len >= 16
                {
                    break;
                }
            }
            self.sec_log_size -= 2;
        }
        self.phy_size = (256u64 + 1) << self.sec_log_size;
        self.is_arc = true;

        let extent_vds = Extent::parse(&buf[16..]);
        {
            let extent_vds2 = Extent::parse(&buf[24..]);
            self.update_phy_size_ext(&extent_vds);
            self.update_phy_size_ext(&extent_vds2);
        }

        let sls = self.sec_log_size;
        let buf_size = 1usize << sls;
        let mut location = 0u32;
        loop {
            if location >= (extent_vds.len >> sls) {
                return Err(InErr::False);
            }
            {
                let offs = ((extent_vds.pos as u64) + location as u64) << sls;
                let n = stream.read_full_at(offs, &mut buf[..buf_size])?;
                if n != buf_size {
                    if offs + buf_size as u64 > self.file_size {
                        self.unexpected_end = true;
                    }
                    return Err(InErr::False);
                }
            }
            location += 1;
            let tag = Tag::parse(&buf, buf_size).ok_or(InErr::False)?;
            if tag.id == DESC_TYPE_TERMINATING {
                break;
            }
            if tag.id == DESC_TYPE_PRIM_VOL {
                self.prime_vols.push(PrimeVol::parse(&buf));
                continue;
            }
            if tag.id == DESC_TYPE_PARTITION {
                if self.partitions.len() >= NUM_PARTITIONS_MAX {
                    return Err(InErr::False);
                }
                let partition = Partition {
                    flags: g16(&buf, 20),
                    number: g16(&buf, 22),
                    contents_id: RegId::parse(&buf[24..]),
                    access_type: g32(&buf, 184),
                    pos: g32(&buf, 188),
                    len: g32(&buf, 192),
                    impl_id: RegId::parse(&buf[196..]),
                    map: HashMap::new(),
                    is_metadata: false,
                };
                self.partitions.push(partition);
                continue;
            }
            if tag.id == DESC_TYPE_LOGICAL_VOL {
                if self.log_vols.len() >= NUM_LOG_VOLUMES_MAX {
                    return Err(InErr::False);
                }
                let mut vol = LogVol { id: buf[84..212].to_vec(), block_size: g32(&buf, 212), ..Default::default() };
                if vol.block_size != 1u32 << sls {
                    return Err(InErr::False);
                }
                vol.domain_id = RegId::parse(&buf[216..]);
                vol.file_set_location = LongAllocDesc::parse(&buf[248..]);
                vol.impl_id = RegId::parse(&buf[272..]);
                let map_table_len = g32(&buf, 264);
                let num_partition_maps = g32(&buf, 268);
                if num_partition_maps as usize > NUM_PARTITIONS_MAX {
                    return Err(InErr::False);
                }
                let mut pos = 440usize;
                if map_table_len as usize > buf_size - pos {
                    return Err(InErr::False);
                }
                let pos_limit = pos + map_table_len as usize;
                for _ in 0..num_partition_maps {
                    if pos + 2 > pos_limit {
                        return Err(InErr::False);
                    }
                    let mut pm = PartitionMap { ty: buf[pos], ..Default::default() };
                    let len = buf[pos + 1] as usize;
                    if pos + len > pos_limit {
                        return Err(InErr::False);
                    }
                    if pm.ty == 1 {
                        if len != 6 {
                            return Err(InErr::False);
                        }
                        pm.volume_sequence_number = g16(&buf, pos + 2);
                        pm.partition_number = g16(&buf, pos + 4);
                    } else if pm.ty == 2 {
                        if len != 64 {
                            return Err(InErr::False);
                        }
                        if g16(&buf, pos + 2) != 0 {
                            return Err(InErr::False);
                        }
                        pm.partition_type_id = RegId::parse(&buf[pos + 4..]);
                        pm.volume_sequence_number = g16(&buf, pos + 36);
                        pm.partition_number = g16(&buf, pos + 38);
                        if &pm.partition_type_id.id[..] != b"*UDF Metadata Partition" {
                            return Err(InErr::False);
                        }
                        pm.metadata_file_location = g32(&buf, pos + 40);
                    } else {
                        return Err(InErr::False);
                    }
                    pos += len;
                    vol.partition_maps.push(pm);
                }
                self.log_vols.push(vol);
                continue;
            }
        }

        let mut total_size = 0u64;
        for vi in 0..self.log_vols.len() {
            for pmi in 0..self.log_vols[vi].partition_maps.len() {
                let pn = self.log_vols[vi].partition_maps[pmi].partition_number;
                let ty = self.log_vols[vi].partition_maps[pmi].ty;
                let Some(i) = self.partitions.iter().position(|p| p.number == pn) else {
                    return Err(InErr::False);
                };
                self.log_vols[vi].partition_maps[pmi].partition_index = i;
                if ty != 2 {
                    total_size += (self.partitions[i].len as u64) << sls;
                }
            }
        }

        for vi in 0..self.log_vols.len() {
            for pmi in 0..self.log_vols[vi].partition_maps.len() {
                let pm = self.log_vols[vi].partition_maps[pmi].clone();
                if pm.ty != 2 {
                    continue;
                }
                {
                    let mut lad = LongAllocDesc {
                        len: self.log_vols[vi].block_size,
                        location: LogBlockAddr { pos: pm.metadata_file_location, partition_ref: pmi as u16 },
                    };
                    for (pmi2, pm2) in self.log_vols[vi].partition_maps.iter().enumerate() {
                        if pm2.partition_number == pm.partition_number && pm2.ty == 1 {
                            lad.location.partition_ref = pmi2 as u16;
                            break;
                        }
                    }
                    self.read_item(vi, -1, &lad, false, 1, cb)?;
                }
                {
                    let item = self.items.last().unwrap();
                    if !self.check_item_extents(vi, item) {
                        return Err(InErr::False);
                    }
                    if item.extents.len() != 1 {
                        if item.extents.is_empty() {
                            return Err(InErr::False);
                        }
                        // Windows 10 writes empty record item.Extents[1]
                        if item.extents[1..].iter().any(|e| e.get_len() != 0) {
                            return Err(InErr::False);
                        }
                    }
                    let e = item.extents[0];
                    let part = &self.partitions[pm.partition_index];
                    let mut mp = part.clone();
                    mp.is_metadata = true;
                    mp.pos = part.pos.wrapping_add(e.pos);
                    mp.len = e.len >> sls;
                    self.partitions.push(mp);
                    self.log_vols[vi].partition_maps[pmi].partition_index = self.partitions.len() - 1;
                }
            }
        }

        if let Some(cb) = cb {
            cb.open_set_total(None, Some(total_size));
        }

        for vi in 0..self.log_vols.len() {
            let next_extent = self.log_vols[vi].file_set_location;
            {
                if next_extent.get_len() < 512 {
                    return Err(InErr::False);
                }
                let size = next_extent.get_len() as usize;
                let mut buf2 = vec![0u8; size];
                self.read_lad(vi, &next_extent, &mut buf2)?;
                let p = &buf2[..];
                let tag = Tag::parse(p, size).ok_or(InErr::False)?;
                if tag.id != DESC_TYPE_FILE_SET {
                    return Err(InErr::False);
                }
                let mut fs = FileSet {
                    recording_time: UdfTime::parse(&p[16..]),
                    file_set_number: g32(p, 40),
                    file_set_desc_number: g32(p, 44),
                    logical_volume_id: p[112..240].to_vec(),
                    root_dir_icb: LongAllocDesc::parse(&p[400..]),
                    domain_id: RegId::parse(&p[416..]),
                    ..Default::default()
                };
                fs.id.copy_from_slice(&p[304..336]);
                fs.copyright_id.copy_from_slice(&p[336..368]);
                fs.abstract_id.copy_from_slice(&p[368..400]);
                self.log_vols[vi].file_sets.push(fs);
            }
            for fsi in 0..self.log_vols[vi].file_sets.len() {
                let file_index = self.files.len() as u32;
                self.files.push(File::default());
                let root = self.log_vols[vi].file_sets[fsi].root_dir_icb;
                self.read_file_item(vi, fsi, &root, true, NUM_RECURSION_LEVELS_MAX, cb)?;
                self.fill_refs(vi, fsi, file_index, -1, NUM_RECURSION_LEVELS_MAX, cb)?;
            }
        }

        for vi in 0..self.log_vols.len() {
            let vol = &self.log_vols[vi];
            let mut ends = Vec::new();
            for fs in &vol.file_sets {
                for r in &fs.refs {
                    let item = &self.items[self.files[r.file_index as usize].item_index as usize];
                    let size = item.size;
                    if !item.is_rec_and_alloc() || !item.check_chunk_sizes() || !self.check_item_extents(vi, item) {
                        continue;
                    }
                    for e in &item.extents {
                        let len = e.get_len();
                        if len == 0 {
                            continue;
                        }
                        if size < len as u64 {
                            break;
                        }
                        ends.push(self.block_offset(vi, e.partition_ref, e.pos) + len as u64);
                    }
                }
            }
            for e in ends {
                self.update_phy_size(e);
            }
        }

        {
            let sec_mask = (1u64 << sls) - 1;
            self.phy_size = (self.phy_size + sec_mask) & !sec_mask;
        }
        self.no_end_anchor = true;

        if self.phy_size < file_size {
            let mut rem = file_size - self.phy_size;
            let sec_size = 1usize << sls;
            let mut pos = self.phy_size;
            for _sec in 0..1024 {
                if rem == 0 {
                    break;
                }
                let read_size = (sec_size as u64).min(rem) as usize;
                let read_size = stream.read_full_at(pos, &mut buf[..read_size])?;
                if read_size == 0 {
                    break;
                }
                pos += read_size as u64;
                if read_size == sec_size
                    && let Some(tag) = Tag::parse(&buf, read_size)
                    && tag.id == DESC_TYPE_ANCHOR_VOL_PTR
                    && g32(&buf, 12) == ((file_size - rem) >> sls) as u32
                {
                    self.no_end_anchor = false;
                    rem -= read_size as u64;
                    self.phy_size = file_size - rem;
                    continue;
                }
                if buf[..read_size].iter().any(|&b| b != 0) {
                    break;
                }
                rem -= read_size as u64;
            }
            if rem == 0 {
                self.phy_size = file_size;
            }
        }
        Ok(())
    }

    /// CInArchive::Open.
    pub fn open(&mut self, stream: InStreamRef, cb: Option<&dyn OpenCallback>) -> Result<()> {
        self.stream = Some(stream);
        match self.open2(cb) {
            Ok(()) => Ok(()),
            Err(InErr::Sys(e)) => Err(e),
            Err(InErr::False) => {
                if self.is_arc && !self.unexpected_end {
                    self.unsupported = true;
                }
                Err(SzError::NotArchive)
            }
        }
    }

    // ---------- comment ----------

    pub fn get_comment(&self) -> String {
        let mut s = String::new();
        s.push_str("Primary Volumes:\n");
        for (i, pv) in self.prime_vols.iter().enumerate() {
            if i != 0 {
                s.push('\n');
            }
            add_u32(&mut s, "PrimaryVolumeDescriptorNumber", pv.primary_volume_descriptor_number);
            add_u32(&mut s, "VolumeSequenceNumber", pv.volume_sequence_number as u32);
            if pv.maximum_volume_sequence_number != 1 {
                add_u32(&mut s, "MaximumVolumeSequenceNumber", pv.maximum_volume_sequence_number as u32);
            }
            add_prop_name(&mut s, "VolumeId");
            s.push_str(&dstring_fixed(&pv.volume_id));
            s.push('\n');
            add_prop_name(&mut s, "VolumeSetId");
            s.push_str(&dstring_fixed(&pv.volume_set_id));
            s.push('\n');
            add_reg_id(&mut s, "ApplicationId", &pv.application_id);
            add_reg_id_impl(&mut s, "ImplementationId", &pv.impl_id);
        }
        s.push_str("Partitions:\n");
        for (i, part) in self.partitions.iter().enumerate() {
            if i != 0 {
                s.push('\n');
            }
            add_u32(&mut s, "PartitionIndex", i as u32);
            add_u32(&mut s, "PartitionNumber", part.number as u32);
            if part.is_metadata {
                add_u32(&mut s, "IsMetadata", 1);
            } else {
                add_reg_id(&mut s, "ContentsId", &part.contents_id);
                add_reg_id_impl(&mut s, "ImplementationId", &part.impl_id);
                add_prop_name(&mut s, "AccessType");
                s.push_str(&type_to_string(PARTITION_TYPES, part.access_type));
                s.push('\n');
            }
            add_u64(&mut s, "Size", (part.len as u64) << self.sec_log_size);
            add_u64(&mut s, "Pos", (part.pos as u64) << self.sec_log_size);
        }
        s.push_str("Logical Volumes:\n");
        for (i, vol) in self.log_vols.iter().enumerate() {
            if i != 0 {
                s.push('\n');
            }
            if self.log_vols.len() != 1 {
                add_u32(&mut s, "Number", i as u32);
            }
            add_prop_name(&mut s, "Id");
            s.push_str(&vol.get_name());
            s.push('\n');
            add_u32(&mut s, "BlockSize", vol.block_size);
            add_reg_id_domain(&mut s, "DomainId", &vol.domain_id);
            add_reg_id_impl(&mut s, "ImplementationId", &vol.impl_id);
            s.push_str("  Partition Maps:\n");
            for (j, pm) in vol.partition_maps.iter().enumerate() {
                if j != 0 {
                    s.push('\n');
                }
                add_u32_2(&mut s, "PartitionMap", j as u32);
                add_u32_2(&mut s, "Type", pm.ty as u32);
                add_u32_2(&mut s, "VolumeSequenceNumber", pm.volume_sequence_number as u32);
                add_u32_2(&mut s, "PartitionNumber", pm.partition_number as u32);
                if pm.ty == 2 {
                    add_u32_2(&mut s, "MetadataFileLocation", pm.metadata_file_location);
                    s.push_str("  ");
                    add_reg_id_udf_id(&mut s, "PartitionTypeId", &pm.partition_type_id);
                }
            }
            s.push_str("  File Sets:\n");
            for (j, fs) in vol.file_sets.iter().enumerate() {
                if j != 0 {
                    s.push('\n');
                }
                s.push_str("  ");
                add_u32(&mut s, "FileSetNumber", fs.file_set_number);
                s.push_str("  ");
                add_u32(&mut s, "FileSetDescNumber", fs.file_set_desc_number);
                s.push_str("  ");
                add_prop_name(&mut s, "LogicalVolumeId");
                s.push_str(&dstring_fixed(&fs.logical_volume_id));
                s.push('\n');
                add_dstring32(&mut s, "Id", &fs.id);
                add_dstring32(&mut s, "CopyrightId", &fs.copyright_id);
                add_dstring32(&mut s, "AbstractId", &fs.abstract_id);
                s.push_str("  ");
                add_reg_id_domain(&mut s, "DomainId", &fs.domain_id);
            }
        }
        s
    }

    /// GetItemPath.
    pub fn get_item_path(
        &self,
        vol_index: usize,
        fs_index: usize,
        mut ref_index: usize,
        show_vol_name: bool,
        show_fs_name: bool,
    ) -> String {
        let vol = &self.log_vols[vol_index];
        let fs = &vol.file_sets[fs_index];
        let mut name = String::new();
        loop {
            let r = &fs.refs[ref_index];
            if r.parent < 0 {
                break;
            }
            ref_index = r.parent as usize;
            update_with_name(&mut name, &get_spec_name(self.files[r.file_index as usize].get_name()));
        }
        if show_fs_name {
            update_with_name(&mut name, &format!("File Set {fs_index}"));
        }
        if show_vol_name {
            let mut n2 = vol.get_name();
            if n2.is_empty() {
                n2 = "Volume".into();
            }
            update_with_name(&mut name, &format!("{vol_index}-{n2}"));
        }
        name
    }
}

fn get_spec_name(name: String) -> String {
    if name.trim_matches(|c| c == ' ' || c == '\n' || c == '\t').is_empty() {
        return "[]".into();
    }
    name
}

fn update_with_name(res: &mut String, add: &str) {
    if res.is_empty() {
        *res = add.to_string();
    } else {
        res.insert(0, '/');
        res.insert_str(0, add);
    }
}

const PARTITION_TYPES: &[Option<&str>] =
    &[Some("Pseudo-Overwritable"), Some("Read-Only"), Some("Write-Once"), Some("Rewritable"), Some("Overwritable")];

const OS_CLASSES: &[Option<&str>] = &[
    None,
    Some("DOS"),
    Some("OS/2"),
    Some("Macintosh OS"),
    Some("UNIX"),
    Some("Windows 9x"),
    Some("Windows NT"),
    Some("OS/400"),
    Some("BeOS"),
    Some("Windows CE"),
];

const OS_IDS_UNIX: &[Option<&str>] = &[
    None,
    Some("AIX"),
    Some("SUN OS / Solaris"),
    Some("HP/UX"),
    Some("Silicon Graphics Irix"),
    Some("Linux"),
    Some("MKLinux"),
    Some("FreeBSD"),
    Some("NetBSD"),
];

/// TypeToString.
fn type_to_string(table: &[Option<&str>], v: u32) -> String {
    match table.get(v as usize).copied().flatten() {
        Some(s) => s.to_string(),
        None => v.to_string(),
    }
}

fn add_prop_name(s: &mut String, name: &str) {
    s.push_str("  ");
    s.push_str(name);
    s.push_str(": ");
}
fn add_u32(s: &mut String, name: &str, v: u32) {
    add_prop_name(s, name);
    s.push_str(&v.to_string());
    s.push('\n');
}
fn add_u32_2(s: &mut String, name: &str, v: u32) {
    s.push_str("  ");
    add_u32(s, name, v);
}
fn add_u64(s: &mut String, name: &str, v: u64) {
    add_prop_name(s, name);
    s.push_str(&v.to_string());
    s.push('\n');
}
fn add_reg_id(s: &mut String, name: &str, ri: &RegId) {
    add_prop_name(s, name);
    ri.add_comment_to(s);
    s.push('\n');
}
fn add_reg_id_domain(s: &mut String, name: &str, ri: &RegId) {
    add_prop_name(s, name);
    ri.add_comment_to(s);
    let mut s2 = String::new();
    ri.add_udf_version_to(&mut s2);
    if !s2.is_empty() {
        s.push_str("::");
        s.push_str(&s2);
    }
    s.push('\n');
}
fn add_os_class_id(s: &mut String, p: &[u8]) {
    let os_class = p[0];
    if os_class != 0 {
        s.push_str("::");
        s.push_str(&type_to_string(OS_CLASSES, os_class as u32));
    }
    let os_id = p[1];
    if os_id != 0 {
        s.push_str("::");
        if os_class == 4 {
            s.push_str(&type_to_string(OS_IDS_UNIX, os_id as u32));
        } else {
            s.push_str(&os_id.to_string());
        }
    }
}
fn add_reg_id_impl(s: &mut String, name: &str, ri: &RegId) {
    add_prop_name(s, name);
    ri.add_comment_to(s);
    add_os_class_id(s, &ri.suffix);
    s.push('\n');
}
fn add_reg_id_udf_id(s: &mut String, name: &str, ri: &RegId) {
    add_prop_name(s, name);
    ri.add_comment_to(s);
    let mut s2 = String::new();
    ri.add_udf_version_to(&mut s2);
    if !s2.is_empty() {
        s.push_str("::");
        s.push_str(&s2);
    }
    add_os_class_id(s, &ri.suffix[2..]);
    s.push('\n');
}
fn add_dstring32(s: &mut String, name: &str, d: &[u8; 32]) {
    s.push_str("  ");
    add_prop_name(s, name);
    s.push_str(&dstring_fixed(d));
    s.push('\n');
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn crc16() {
        // CRC-16/XMODEM("123456789") = 0x31C3
        assert_eq!(crc16_calc(b"123456789"), 0x31C3);
    }
    #[test]
    fn dstrings() {
        assert_eq!(parse_dstring(b"\x08abc\0x"), "abc");
        assert_eq!(parse_dstring(b"\x10\0a\0b"), "ab");
        assert_eq!(parse_dstring(b"\x05zz"), "[unknown]");
        let mut d = [0u8; 32];
        d[0] = 8;
        d[1] = b'Q';
        d[31] = 2;
        assert_eq!(dstring_fixed(&d), "Q");
    }
}
