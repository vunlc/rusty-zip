//! Port of 7z2606-src/CPP/7zip/Archive/VhdxHandler.cpp (Hyper-V VHDX disk images: fixed, dynamic
//! and differencing images with parent chains; the log is detected but, as in 7-Zip, not replayed).

use crate::mbr::handler_cont::{ImgRead, ImgStream, ImgStreamFlags, get_img_ext, img_extract};
use std::io;
use std::sync::Arc;
use sz_core::util::{get_u16, get_u32, get_u64, set_u32};
use sz_core::{ArcInfo, ExtractCallback, InArchive, InStreamRef, OpenCallback, PropId, PropSlot, PropValue, Result, SzError};

// ---------------------------------------------------------------------------------------------
// CRC-32C (Castagnoli), reversed poly 0x82F63B78.

const CRC32C_POLY: u32 = 0x82f6_3b78;

const fn gen_crc32c_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut r = i as u32;
        let mut j = 0;
        while j < 8 {
            r = (r >> 1) ^ (CRC32C_POLY & 0u32.wrapping_sub(r & 1));
            j += 1;
        }
        t[i] = r;
        i += 1;
    }
    t
}

static CRC32C_TABLE: [u32; 256] = gen_crc32c_table();

/// Crc32c_Calc.
pub fn crc32c(data: &[u8]) -> u32 {
    let mut v = 0xFFFF_FFFFu32;
    for &b in data {
        v = CRC32C_TABLE[((v ^ b as u32) & 0xFF) as usize] ^ (v >> 8);
    }
    v ^ 0xFFFF_FFFF
}

// ---------------------------------------------------------------------------------------------

const SIGNATURE: &[u8] = b"vhdxfile";

const BITMAP_SIZE_LOG: u32 = 20;
const BITMAP_SIZE: usize = 1 << BITMAP_SIZE_LOG;

fn is_zero_arr(p: &[u8]) -> bool {
    p.iter().all(|&b| b == 0)
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Guid([u8; 16]);

impl Guid {
    fn is_zero(&self) -> bool {
        is_zero_arr(&self.0)
    }
    fn from(p: &[u8]) -> Self {
        let mut g = [0u8; 16];
        g.copy_from_slice(&p[..16]);
        Guid(g)
    }
    /// AddHexToString (ConvertDataToHex_Lower).
    fn hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
    /// ParseFromFormatedHexString: "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}".
    fn parse_formatted(s: &str) -> Option<Guid> {
        const LEN: usize = 16 * 2 + 4 + 2;
        let c: Vec<u16> = s.encode_utf16().collect();
        if c.len() != LEN || c[0] != b'{' as u16 || c[LEN - 1] != b'}' as u16 {
            return None;
        }
        let hex = |ch: u16| -> Option<u32> {
            let ch = char::from_u32(ch as u32)?;
            ch.to_digit(16)
        };
        let mut g = [0u8; 16];
        let mut pos = 0usize;
        let mut i = 1;
        while i < LEN - 1 {
            if i == 9 || i == 14 || i == 19 || i == 24 {
                if c[i] != b'-' as u16 {
                    return None;
                }
                i += 1;
                continue;
            }
            let v = (hex(c[i])? << 4) | hex(c[i + 1])?;
            let mut pos2 = pos;
            if pos < 8 {
                pos2 ^= if pos < 4 { 3 } else { 1 };
            }
            g[pos2] = v as u8;
            pos += 1;
            i += 2;
        }
        Some(Guid(g))
    }
}

fn is_non_aligned(v: u64) -> bool {
    v & 0xFFFFF != 0
}

const HEADER_GUID_FILE_WRITE: usize = 0;
const HEADER_GUID_DATA_WRITE: usize = 1;
const HEADER_GUID_LOG: usize = 2;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Header {
    sequence_number: u64,
    log_length: u32,
    log_offset: u64,
    guids: [Guid; 3],
}

const HEADER2_SIZE: usize = 1 << 12;

impl Header {
    /// CHeader::Parse (zeroes the checksum field of `p` like the original).
    fn parse(p: &mut [u8]) -> Option<Header> {
        if get_u32(p, 0) != 0x6461_6568 {
            return None;
        }
        let crc = get_u32(p, 4);
        set_u32(p, 4, 0);
        if crc32c(&p[..HEADER2_SIZE]) != crc {
            return None;
        }
        let mut h = Header { sequence_number: get_u64(p, 8), ..Default::default() };
        for i in 0..3 {
            h.guids[i] = Guid::from(&p[0x10 + 0x10 * i..]);
        }
        h.log_length = get_u32(p, 0x44);
        h.log_offset = get_u64(p, 0x48);
        if get_u16(p, 0x42) != 1 {
            return None;
        }
        if is_non_aligned(h.log_length as u64) || is_non_aligned(h.log_offset) {
            return None;
        }
        Some(h)
    }
}

const BAT_GUID: [u8; 16] = [0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42, 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08];
const METADATA_REGION_GUID: [u8; 16] = [0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B, 0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E];

#[derive(Clone, Copy, Default)]
struct RegionEntry {
    offset: u64,
    len: u32,
    required: u32,
}

impl RegionEntry {
    fn parse(p: &[u8]) -> Option<RegionEntry> {
        let e = RegionEntry { offset: get_u64(p, 0x10), len: get_u32(p, 0x18), required: get_u32(p, 0x1c) };
        if is_non_aligned(e.offset) || is_non_aligned(e.len as u64) {
            return None;
        }
        e.offset.checked_add(e.len as u64)?;
        Some(e)
    }
    fn end_pos(&self) -> u64 {
        self.offset + self.len as u64
    }
}

#[derive(Default)]
struct Region {
    bat: Option<RegionEntry>,
    meta: Option<RegionEntry>,
    end_pos: u64,
    data_size: u64,
}

const REGION_SIZE: usize = 1 << 16;
const NUM_REGION_ENTRIES_MAX: u32 = (1 << 11) - 1;

impl Region {
    /// CRegion::Parse (zeroes the checksum field of `p`).
    fn parse(p: &mut [u8]) -> Option<Region> {
        if get_u32(p, 0) != 0x6967_6572 {
            return None;
        }
        let crc = get_u32(p, 4);
        set_u32(p, 4, 0);
        if crc32c(&p[..REGION_SIZE]) != crc {
            return None;
        }
        let count = get_u32(p, 8);
        if get_u32(p, 12) != 0 || count > NUM_REGION_ENTRIES_MAX {
            return None;
        }
        let mut r = Region::default();
        for i in 0..count as usize {
            let p2 = &p[0x10 + 0x20 * i..];
            let e = RegionEntry::parse(p2)?;
            r.data_size += e.len as u64;
            r.end_pos = r.end_pos.max(e.end_pos());
            if p2[..16] == BAT_GUID {
                if r.bat.is_some() {
                    return None;
                }
                r.bat = Some(e);
            } else if p2[..16] == METADATA_REGION_GUID {
                if r.meta.is_some() {
                    return None;
                }
                r.meta = Some(e);
            } else if e.required != 0 {
                return None;
            }
        }
        Some(r)
    }
}

struct MetaEntry {
    guid: [u8; 16],
    offset: u32,
    len: u32,
    flags0: u32,
}

impl MetaEntry {
    fn is_required(&self) -> bool {
        self.flags0 & 4 != 0
    }
    fn check_limit(&self, region_size: usize) -> bool {
        (self.offset as usize) <= region_size && (self.len as usize) <= region_size - self.offset as usize
    }
    fn parse(p: &[u8]) -> Option<MetaEntry> {
        let mut guid = [0u8; 16];
        guid.copy_from_slice(&p[..16]);
        let e = MetaEntry { guid, offset: get_u32(p, 0x10), len: get_u32(p, 0x14), flags0: get_u32(p, 0x18) };
        let flags1 = get_u32(p, 0x1C);
        if e.offset != 0 && e.offset < (1 << 16) {
            return None;
        }
        if e.len > (1 << 20) || (e.len == 0 && e.offset != 0) {
            return None;
        }
        if (e.flags0 >> 3) != 0 || (flags1 & 3) != 0 {
            return None;
        }
        Some(e)
    }
}

#[derive(Default, Clone)]
struct MetaHeader {
    guid_defined: bool,
    virtual_disk_size_defined: bool,
    locator_defined: bool,
    block_size_log: u32,
    logical_sector_size_log: u32,
    physical_sector_size_log: u32,
    flags: u32,
    virtual_disk_size: u64,
    guid: Guid,
    parent_pairs: Vec<(String, String)>,
}

fn get_log_size(size: u32) -> u32 {
    for k in 0..32 {
        if (1u32 << k) == size {
            return k;
        }
    }
    32
}

const METADATA_SIG: &[u8; 8] = b"metadata";
const NUM_META_ENTRIES_MAX: u32 = (1 << 11) - 1;

const FILE_PARAMETERS: [u8; 16] = [0x37, 0x67, 0xa1, 0xca, 0x36, 0xfa, 0x43, 0x4d, 0xb3, 0xb6, 0x33, 0xf0, 0xaa, 0x44, 0xe7, 0x6b];
const VIRTUAL_DISK_SIZE: [u8; 16] = [0x24, 0x42, 0xa5, 0x2f, 0x1b, 0xcd, 0x76, 0x48, 0xb2, 0x11, 0x5d, 0xbe, 0xd8, 0x3b, 0xf4, 0xb8];
const VIRTUAL_DISK_ID: [u8; 16] = [0xab, 0x12, 0xca, 0xbe, 0xe6, 0xb2, 0x23, 0x45, 0x93, 0xef, 0xc3, 0x09, 0xe0, 0x00, 0xc7, 0x46];
const LOGICAL_SECTOR_SIZE: [u8; 16] = [0x1d, 0xbf, 0x41, 0x81, 0x6f, 0xa9, 0x09, 0x47, 0xba, 0x47, 0xf2, 0x33, 0xa8, 0xfa, 0xab, 0x5f];
const PHYSICAL_SECTOR_SIZE: [u8; 16] = [0xc7, 0x48, 0xa3, 0xcd, 0x5d, 0x44, 0x71, 0x44, 0x9c, 0xc9, 0xe9, 0x88, 0x52, 0x51, 0xc5, 0x56];
const PARENT_LOCATOR: [u8; 16] = [0x2d, 0x5f, 0xd3, 0xa8, 0x0b, 0xb3, 0x4d, 0x45, 0xab, 0xf7, 0xd3, 0xd8, 0x48, 0x34, 0xab, 0x0c];

/// GetString16: UTF-16LE without NUL characters.
fn get_string16(p: &[u8]) -> Option<String> {
    if p.len() & 1 != 0 {
        return None;
    }
    let units: Vec<u16> = p.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
    if units.contains(&0) {
        return None;
    }
    Some(char::decode_utf16(units).map(|r| r.unwrap_or('\u{FFFD}')).collect())
}

impl MetaHeader {
    fn is_leave_block_allocated(&self) -> bool {
        self.flags & 1 != 0
    }
    fn is_has_parent(&self) -> bool {
        self.flags & 2 != 0
    }
    fn find_parent_key(&self, name: &str) -> Option<usize> {
        self.parent_pairs.iter().position(|(k, _)| k == name)
    }

    fn parse(&mut self, p: &[u8]) -> bool {
        self.parse2(p).is_some()
    }

    fn parse2(&mut self, p: &[u8]) -> Option<()> {
        let size = p.len();
        if size < 32 || &p[..8] != METADATA_SIG || get_u16(p, 8) != 0 {
            return None;
        }
        let count = get_u16(p, 10) as u32;
        if count > NUM_META_ENTRIES_MAX || !is_zero_arr(&p[12..32]) {
            return None;
        }
        for i in 0..count as usize {
            let off = 32 + 32 * i;
            if off + 32 > size {
                return None;
            }
            let e = MetaEntry::parse(&p[off..])?;
            if !e.check_limit(size) {
                return None;
            }
            let p2 = &p[e.offset as usize..(e.offset + e.len) as usize];
            if e.guid == FILE_PARAMETERS {
                if self.block_size_log != 0 || e.len != 8 {
                    return None;
                }
                let v = get_u32(p2, 0);
                self.flags = get_u32(p2, 4);
                self.block_size_log = get_log_size(v);
                if !(20..=28).contains(&self.block_size_log) || (self.flags >> 2) != 0 {
                    return None;
                }
            } else if e.guid == VIRTUAL_DISK_SIZE {
                if self.virtual_disk_size_defined || e.len != 8 {
                    return None;
                }
                self.virtual_disk_size = get_u64(p2, 0);
                self.virtual_disk_size_defined = true;
            } else if e.guid == VIRTUAL_DISK_ID {
                if e.len != 16 {
                    return None;
                }
                self.guid = Guid::from(p2);
                self.guid_defined = true;
            } else if e.guid == LOGICAL_SECTOR_SIZE {
                if self.logical_sector_size_log != 0 || e.len != 4 {
                    return None;
                }
                self.logical_sector_size_log = get_log_size(get_u32(p2, 0));
                if self.logical_sector_size_log != 9 && self.logical_sector_size_log != 12 {
                    return None;
                }
            } else if e.guid == PHYSICAL_SECTOR_SIZE {
                if self.physical_sector_size_log != 0 || e.len != 4 {
                    return None;
                }
                self.physical_sector_size_log = get_log_size(get_u32(p2, 0));
                if self.physical_sector_size_log != 9 && self.physical_sector_size_log != 12 {
                    return None;
                }
            } else if e.guid == PARENT_LOCATOR {
                if self.locator_defined || e.len < 20 {
                    return None;
                }
                self.locator_defined = true;
                if get_u16(p2, 16) != 0 {
                    return None;
                }
                let kv_count = get_u16(p2, 18) as u32;
                if 20 + kv_count * 12 > e.len {
                    return None;
                }
                for k in 0..kv_count as usize {
                    let p3 = &p2[20 + k * 12..];
                    let key_off = get_u32(p3, 0);
                    let val_off = get_u32(p3, 4);
                    let key_len = get_u16(p3, 8) as u32;
                    let val_len = get_u16(p3, 10) as u32;
                    if key_off > e.len || key_len > e.len - key_off {
                        return None;
                    }
                    if val_off > e.len || val_len > e.len - val_off {
                        return None;
                    }
                    let key = get_string16(&p2[key_off as usize..(key_off + key_len) as usize])?;
                    let val = get_string16(&p2[val_off as usize..(val_off + val_len) as usize])?;
                    self.parent_pairs.push((key, val));
                }
            } else if e.is_required() {
                return None;
            }
        }
        if self.block_size_log == 0 || self.logical_sector_size_log == 0 || !self.virtual_disk_size_defined {
            return None;
        }
        if (self.virtual_disk_size as u32) & (1u32 << self.logical_sector_size_log) != 0 {
            return None;
        }
        if self.virtual_disk_size > (1u64 << 46) {
            return None;
        }
        Some(())
    }
}

const PAYLOAD_BLOCK_NOT_PRESENT: u32 = 0;
const PAYLOAD_BLOCK_UNDEFINED: u32 = 1;
const PAYLOAD_BLOCK_ZERO: u32 = 2;
const PAYLOAD_BLOCK_UNMAPPED: u32 = 3;
const PAYLOAD_BLOCK_FULLY_PRESENT: u32 = 6;
const PAYLOAD_BLOCK_PARTIALLY_PRESENT: u32 = 7;
const SB_BLOCK_NOT_PRESENT: u32 = 0;
const SB_BLOCK_PRESENT: u32 = 6;

#[inline]
fn bat_offset(v: u64) -> u64 {
    v & !0xFFFFFu64
}
#[inline]
fn bat_state(v: u64) -> u32 {
    (v as u32) & 7
}

/// Information about a child image used for parent validation and cycle detection.
#[derive(Clone, Copy)]
struct ChildInfo {
    parent_guid: Option<Guid>,
    file_write_guid: Guid,
    phy_size: u64,
}

/// One level of a VHDX chain (the C++ CHandler object minus the stream position state).
pub struct VhdxImage {
    stream: InStreamRef,
    phy_size: u64,
    bat: Vec<u64>,
    bitmaps: Vec<Vec<u8>>,
    chunk_ratio_log: u32,
    chunk_ratio: usize,
    total_bat_entries: usize,
    meta: MetaHeader,
    header: Header,
    num_used_blocks: u32,
    num_used_bitmaps: u32,
    headers_size: u64,
    num_levels: u32,
    pack_size_total: u64,
    parent: Option<Arc<VhdxImage>>,
    error_message: String,
    creator: String,
    non_empty_log: bool,
    is_data_contiguous: bool,
    parent_guid: Option<Guid>,
    parent_names: Vec<String>,
    parent_name_used: String,
    level: u32,
    is_cyclic: bool,
    is_cyclic_or_cyclic_parent: bool,
}

fn s_false() -> SzError {
    SzError::NotArchive
}

impl VhdxImage {
    fn new(stream: InStreamRef, level: u32) -> Self {
        VhdxImage {
            stream,
            phy_size: 0,
            bat: Vec::new(),
            bitmaps: Vec::new(),
            chunk_ratio_log: 0,
            chunk_ratio: 0,
            total_bat_entries: 0,
            meta: MetaHeader::default(),
            header: Header::default(),
            num_used_blocks: 0,
            num_used_bitmaps: 0,
            headers_size: 0,
            num_levels: 0,
            pack_size_total: 0,
            parent: None,
            error_message: String::new(),
            creator: String::new(),
            non_empty_log: false,
            is_data_contiguous: false,
            parent_guid: None,
            parent_names: Vec::new(),
            parent_name_used: String::new(),
            level,
            is_cyclic: false,
            is_cyclic_or_cyclic_parent: false,
        }
    }

    fn add_error_message(&mut self, m: &str) {
        if !self.error_message.is_empty() {
            self.error_message.push('\n');
        }
        self.error_message.push_str(m);
    }

    fn update_phy_size(&mut self, v: u64) {
        if self.phy_size < v {
            self.phy_size = v;
        }
    }

    fn is_diff(&self) -> bool {
        self.meta.is_has_parent()
    }

    fn add_type_string(&self, s: &mut String) {
        if self.is_diff() {
            s.push_str("Differencing");
        } else if self.meta.is_leave_block_allocated() {
            s.push_str(if self.is_data_contiguous { "fixed" } else { "fixed-non-cont" });
        } else {
            s.push_str("dynamic");
        }
    }

    fn pack_size(&self) -> u64 {
        (self.num_used_blocks as u64) << self.meta.block_size_log
    }

    fn parent_sequence(&self) -> String {
        // The original appends `this->ParentName_Used` for each differencing level.
        let mut res = String::new();
        let mut p = Some(self);
        while let Some(q) = p {
            if !q.is_diff() {
                break;
            }
            if !res.is_empty() {
                res.push_str(" -> ");
            }
            res.push_str(&self.parent_name_used);
            p = q.parent.as_deref();
        }
        res
    }

    fn are_parents_ok(&self) -> bool {
        if self.is_cyclic_or_cyclic_parent {
            return false;
        }
        let mut p = self;
        while p.is_diff() {
            match p.parent.as_deref() {
                Some(q) => p = q,
                None => return false,
            }
        }
        true
    }

    fn read_exact(&self, pos: u64, buf: &mut [u8]) -> Result<()> {
        self.stream.read_exact_at(pos, buf).map_err(|e| if e.kind() == io::ErrorKind::UnexpectedEof { s_false() } else { SzError::Io(e) })
    }

    fn parse_bat(&mut self) -> bool {
        let m = &self.meta;
        self.chunk_ratio_log = BITMAP_SIZE_LOG + 3 + m.logical_sector_size_log - m.block_size_log;
        self.chunk_ratio = 1usize << self.chunk_ratio_log;
        let is_diff = self.is_diff();
        let block_size = 1u32 << m.block_size_log;
        let up = match m.virtual_disk_size.checked_add(block_size as u64 - 1) {
            Some(v) => v,
            None => return false,
        };
        let num_data_blocks = up >> m.block_size_log;
        let total64 = if is_diff {
            let num_bitmaps = (num_data_blocks + self.chunk_ratio as u64 - 1) >> self.chunk_ratio_log;
            num_bitmaps.wrapping_mul(self.chunk_ratio as u64 + 1)
        } else {
            num_data_blocks.wrapping_add(num_data_blocks.wrapping_sub(1) >> self.chunk_ratio_log)
        };
        if total64 > self.bat.len() as u64 {
            return false;
        }
        let total = total64 as usize;
        self.total_bat_entries = total;

        let mut is_cont = !is_diff && m.is_leave_block_allocated();
        let mut prev_block_offset = 0u64;
        let mut max_block_offset = 0u64;
        let mut rem_entries = self.chunk_ratio + 1;
        let mut phy = self.phy_size;
        let mut used_bitmaps = 0u32;
        let mut used_blocks = 0u32;
        for i in 0..total {
            let v = self.bat[i];
            if v & 0xFFFF8 != 0 {
                return false;
            }
            let offset = bat_offset(v);
            let state = bat_state(v);
            rem_entries -= 1;
            if rem_entries == 0 {
                rem_entries = self.chunk_ratio + 1;
                if state == SB_BLOCK_PRESENT {
                    is_cont = false;
                    if !is_diff || offset == 0 {
                        return false;
                    }
                    let lim = match offset.checked_add(BITMAP_SIZE as u64) {
                        Some(l) => l,
                        None => return false,
                    };
                    phy = phy.max(lim);
                    used_bitmaps += 1;
                } else if state != SB_BLOCK_NOT_PRESENT {
                    return false;
                }
            } else if state == PAYLOAD_BLOCK_FULLY_PRESENT || state == PAYLOAD_BLOCK_PARTIALLY_PRESENT {
                if offset == 0 {
                    return false;
                }
                max_block_offset = max_block_offset.max(offset);
                if state == PAYLOAD_BLOCK_PARTIALLY_PRESENT {
                    is_cont = false;
                    if !is_diff {
                        return false;
                    }
                } else if is_cont {
                    if prev_block_offset != 0 && prev_block_offset + block_size as u64 != offset {
                        is_cont = false;
                    } else {
                        prev_block_offset = offset;
                    }
                }
                used_blocks += 1;
            } else if state == PAYLOAD_BLOCK_UNMAPPED
                || state == PAYLOAD_BLOCK_NOT_PRESENT
                || state == PAYLOAD_BLOCK_UNDEFINED
                || state == PAYLOAD_BLOCK_ZERO
            {
                is_cont = false;
            } else {
                return false;
            }
        }
        self.num_used_bitmaps += used_bitmaps;
        self.num_used_blocks += used_blocks;
        self.is_data_contiguous = is_cont;
        if max_block_offset != 0 {
            let lim = match max_block_offset.checked_add(block_size as u64) {
                Some(l) => l,
                None => return false,
            };
            phy = phy.max(lim);
            if max_block_offset >= 1u64 << 62 {
                self.phy_size = phy;
                return false;
            }
        }
        self.phy_size = phy;
        true
    }

    fn check_bat(&self) -> bool {
        let up = match self.phy_size.checked_add(BITMAP_SIZE as u64 * 8 - 1) {
            Some(u) => u,
            None => return false,
        };
        let use_map_size64 = up >> (BITMAP_SIZE_LOG + 3);
        let use_map_size = use_map_size64 as usize;
        let block_size_mb = 1u32 << (self.meta.block_size_log - BITMAP_SIZE_LOG);
        if use_map_size as u64 != use_map_size64 || use_map_size == 0 || use_map_size > (1usize << 28) {
            return true;
        }
        let mut use_map = vec![0u8; use_map_size];
        let mut rem_entries = self.chunk_ratio + 1;
        for i in 0..self.total_bat_entries {
            let v = self.bat[i];
            let offset = bat_offset(v);
            let state = bat_state(v);
            let index = offset >> BITMAP_SIZE_LOG;
            let mut num_blocks = 1u32;
            rem_entries -= 1;
            if rem_entries == 0 {
                rem_entries = self.chunk_ratio + 1;
                if state != SB_BLOCK_PRESENT {
                    continue;
                }
            } else {
                if state != PAYLOAD_BLOCK_FULLY_PRESENT && state != PAYLOAD_BLOCK_PARTIALLY_PRESENT {
                    continue;
                }
                num_blocks = block_size_mb;
            }
            for k in 0..num_blocks as u64 {
                let index2 = index + k;
                let flag = 1u8 << (index2 & 7);
                let byte_index = (index2 >> 3) as usize;
                if byte_index >= use_map_size {
                    return false;
                }
                if use_map[byte_index] & flag != 0 {
                    return false;
                }
                use_map[byte_index] |= flag;
            }
        }
        true
    }

    /// CHandler::Open3.
    fn open3(&mut self) -> Result<()> {
        {
            let mut header = [0u8; 512];
            self.read_exact(0, &mut header)?;
            if &header[..8] != SIGNATURE {
                return Err(s_false());
            }
            let mut i = 8;
            while i < 512 {
                let c = get_u16(&header, i);
                if !(0x20..=0x7F).contains(&c) {
                    break;
                }
                self.creator.push(c as u8 as char);
                i += 2;
            }
        }
        self.headers_size = 1 << 20;
        let mut headers = [Header::default(); 2];
        {
            let mut buf = vec![0u8; HEADER2_SIZE];
            for (i, h) in headers.iter_mut().enumerate() {
                self.read_exact((1u64 << 16) * (1 + i as u64), &mut buf)?;
                *h = Header::parse(&mut buf).ok_or_else(s_false)?;
            }
        }
        let main_index = if headers[0].sequence_number > headers[1].sequence_number {
            0
        } else if headers[0].sequence_number < headers[1].sequence_number {
            1
        } else {
            if headers[0] != headers[1] {
                return Err(s_false());
            }
            0
        };
        let h = headers[main_index];
        self.header = h;
        if h.log_length != 0 {
            self.headers_size += h.log_length as u64;
            self.update_phy_size(h.log_offset + h.log_length as u64);
            if !h.guids[HEADER_GUID_LOG].is_zero() {
                self.non_empty_log = true;
                self.add_error_message("non-empty LOG was not replayed");
            }
        }

        let region = {
            let mut temp = vec![0u8; REGION_SIZE * 2];
            self.read_exact((1u64 << 16) * 3, &mut temp)?;
            let mut num_tables = 1;
            if temp[..REGION_SIZE] != temp[REGION_SIZE..] {
                self.add_error_message("Region tables mismatch");
                num_tables = 2;
            }
            let mut correct: Option<Region> = None;
            for _ in 0..num_tables {
                // The original parses the first table each time (the second-table seek is
                // commented out), and Parse() zeroes the CRC field in place.
                match Region::parse(&mut temp[..REGION_SIZE]) {
                    Some(r) => {
                        if correct.is_none() {
                            correct = Some(r);
                        }
                    }
                    None => self.add_error_message("Incorrect region table"),
                }
            }
            correct.ok_or_else(s_false)?
        };

        self.update_phy_size(1 << 20);
        self.headers_size += region.data_size;
        self.update_phy_size(region.end_pos);
        {
            let e = region.meta.ok_or_else(s_false)?;
            if e.len == 0 {
                return Err(s_false());
            }
            let mut temp = vec![0u8; e.len as usize];
            self.read_exact(e.offset, &mut temp)?;
            if !self.meta.parse(&temp) {
                return Err(s_false());
            }
        }
        {
            let e = region.bat.ok_or_else(s_false)?;
            if e.len == 0 {
                return Err(s_false());
            }
            let mut temp = vec![0u8; e.len as usize];
            self.read_exact(e.offset, &mut temp)?;
            self.bat = temp.as_chunks::<8>().0.iter().map(|c| u64::from_le_bytes(*c)).collect();
            if !self.parse_bat() {
                return Err(s_false());
            }
            if !self.check_bat() {
                self.add_error_message("BAT overlap");
            }
        }

        if let Some(i) = self.meta.find_parent_key("parent_linkage") {
            self.parent_guid = Guid::parse_formatted(&self.meta.parent_pairs[i].1);
        }
        for key in ["relative_path", "volume_path", "absolute_win32_path"] {
            if let Some(i) = self.meta.find_parent_key(key) {
                self.parent_names.push(self.meta.parent_pairs[i].1.clone());
            }
        }
        if self.meta.is_has_parent() {
            if !self.meta.locator_defined {
                self.add_error_message("Parent locator is not defined");
            } else {
                if self.parent_guid.is_none() {
                    self.add_error_message("Parent GUID is not defined");
                }
                if self.parent_names.is_empty() {
                    self.add_error_message("Parent VHDX file name is not defined");
                }
            }
        } else if self.meta.locator_defined {
            self.add_error_message("Unexpected parent locator");
        }
        Ok(())
    }

    fn child_info(&self) -> ChildInfo {
        ChildInfo { parent_guid: self.parent_guid, file_write_guid: self.header.guids[HEADER_GUID_FILE_WRITE], phy_size: self.phy_size }
    }

    /// CHandler::Open2. `children[0]` is the direct child (`_child`), then its child, etc.
    fn open2(stream: InStreamRef, level: u32, children: &[ChildInfo], cb: &dyn OpenCallback) -> Result<VhdxImage> {
        let mut img = VhdxImage::new(stream, level);
        if level >= (1 << 20) {
            return Err(s_false());
        }
        img.open3()?;
        img.num_levels = 1;
        img.pack_size_total = img.pack_size();

        if let Some(child) = children.first() {
            if child.parent_guid != Some(img.header.guids[HEADER_GUID_DATA_WRITE]) {
                return Err(s_false());
            }
            for c in children {
                if img.header.guids[HEADER_GUID_FILE_WRITE] == c.file_write_guid && img.phy_size == c.phy_size {
                    img.is_cyclic = true;
                    img.is_cyclic_or_cyclic_parent = true;
                    img.add_error_message("Cyclic parent archive was blocked");
                    return Ok(img);
                }
            }
        }

        if !img.meta.is_has_parent() || !img.meta.locator_defined || img.parent_guid.is_none() || img.parent_names.is_empty() {
            return Ok(img);
        }
        img.parent_name_used = img.parent_names[0].clone();
        const NUM_LEVELS_MAX: u32 = 1 << 8;
        if img.level >= NUM_LEVELS_MAX - 1 {
            img.add_error_message("Too many parent levels");
            return Ok(img);
        }
        let mut chain = Vec::with_capacity(children.len() + 1);
        chain.push(img.child_info());
        chain.extend_from_slice(children);
        match img.open_parent(cb, &chain) {
            Ok(()) => {}
            Err(SzError::NotArchive) => {
                // (the "Can't parse parent" message is unreachable in the original: OpenParent
                // returns S_OK after a failed parent parse)
                let name = img.parent_name_used.clone();
                img.add_error_message(&format!("Missing parent VHDX file : {name}"));
            }
            Err(e) => return Err(e),
        }
        Ok(img)
    }

    /// CHandler::OpenParent. Returns `Err(NotArchive)` (S_FALSE) when no parent file was found.
    fn open_parent(&mut self, cb: &dyn OpenCallback, chain: &[ChildInfo]) -> Result<()> {
        let mut next: Option<(InStreamRef, String)> = None;
        for n in &self.parent_names {
            let mut name = n.clone();
            if name.starts_with(".\\") {
                name.drain(..2);
            }
            if let Some(s) = cb.volume_stream(&name) {
                next = Some((s, name));
                break;
            }
        }
        let Some((stream, name)) = next else {
            return Err(s_false());
        };
        self.parent_name_used = name;
        match VhdxImage::open2(stream, self.level + 1, chain, cb) {
            Ok(parent) => {
                if parent.is_cyclic_or_cyclic_parent {
                    self.is_cyclic_or_cyclic_parent = true;
                }
                self.num_levels = parent.num_levels + 1;
                self.pack_size_total += parent.pack_size();
                self.parent = Some(Arc::new(parent));
                // BitMaps are read only if the parent was opened.
                let total_bytes = (self.num_used_bitmaps as u64) << BITMAP_SIZE_LOG;
                if total_bytes != 0 {
                    cb.open_set_total(None, Some(total_bytes));
                }
                let mut num_bytes = 0u64;
                let mut i = self.chunk_ratio;
                while i < self.total_bat_entries {
                    let v = self.bat[i];
                    let mut buf = Vec::new();
                    if bat_state(v) == SB_BLOCK_PRESENT {
                        cb.open_set_completed(None, Some(num_bytes))?;
                        num_bytes += BITMAP_SIZE as u64;
                        buf = vec![0u8; BITMAP_SIZE];
                        self.read_exact(bat_offset(v), &mut buf)?;
                    }
                    self.bitmaps.push(buf);
                    i += self.chunk_ratio + 1;
                }
                Ok(())
            }
            Err(SzError::Aborted) => Err(SzError::Aborted),
            Err(_) => Ok(()),
        }
    }

    fn add_comment(&self, s: &mut String) {
        add_comment_u64(s, "VirtualDiskSize", self.meta.virtual_disk_size, false);
        add_comment_u64(s, "PhysicalSize", self.phy_size, false);
        if !self.error_message.is_empty() {
            add_comment_name(s, "Error");
            s.push_str(&self.error_message);
            s.push('\n');
        }
        if self.meta.guid_defined {
            add_comment_name(s, "Id");
            s.push_str(&self.meta.guid.hex());
            s.push('\n');
        }
        add_comment_u64(s, "SequenceNumber", self.header.sequence_number, false);
        add_comment_u64(s, "LogLength", self.header.log_length as u64, true);
        for (i, g) in self.header.guids.iter().enumerate() {
            if g.is_zero() {
                continue;
            }
            s.push_str(match i {
                0 => "FileWrite",
                1 => "DataWrite",
                _ => "Log",
            });
            add_comment_name(s, "Guid");
            s.push_str(&g.hex());
            s.push('\n');
        }
        add_comment_bool(s, "HasParent", self.meta.is_has_parent());
        add_comment_bool(s, "Fixed", self.meta.is_leave_block_allocated());
        if self.meta.is_leave_block_allocated() {
            add_comment_bool(s, "DataContiguous", self.is_data_contiguous);
        }
        add_comment_block_size(s, "BlockSize", self.meta.block_size_log);
        add_comment_block_size(s, "LogicalSectorSize", self.meta.logical_sector_size_log);
        add_comment_block_size(s, "PhysicalSectorSize", self.meta.physical_sector_size_log);
        {
            let pack = self.pack_size();
            add_comment_u64(s, "PackSize", pack, true);
            let headers = self.headers_size + ((self.num_used_bitmaps as u64) << BITMAP_SIZE_LOG);
            add_comment_u64(s, "HeadersSize", headers, true);
            add_comment_u64(s, "FreeSpace", self.phy_size.wrapping_sub(pack).wrapping_sub(headers), true);
        }
        if !self.meta.parent_pairs.is_empty() {
            s.push_str("Parent:\n");
            for (k, v) in &self.meta.parent_pairs {
                s.push_str("  ");
                s.push_str(k);
                s.push_str(": ");
                s.push_str(v);
                s.push('\n');
            }
            s.push('\n');
        }
    }

    /// Reads from the physical file (ReadPhy): fails (S_FALSE) outside `_phySize`.
    fn read_phy(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let size = buf.len() as u64;
        if offset > self.phy_size || offset + size > self.phy_size {
            return Err(SzError::Data(String::new()).into());
        }
        self.stream.read_full_at(offset, buf)
    }

    /// CHandler::Read for one call: returns bytes produced at virtual position `pos`.
    fn read_virt(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        let vsize = self.meta.virtual_disk_size;
        if pos >= vsize {
            return Ok(0);
        }
        let mut size = (buf.len() as u64).min(vsize - pos) as usize;
        if size == 0 {
            return Ok(0);
        }
        let block_index = (pos >> self.meta.block_size_log) as usize;
        let chunk_index = block_index >> self.chunk_ratio_log;
        let chunk_ratio = 1usize << self.chunk_ratio_log;
        let block_index2 = chunk_index * (chunk_ratio + 1) + (block_index & (chunk_ratio - 1));
        let v = self.bat[block_index2];
        let block_offset = bat_offset(v);
        let block_state = bat_state(v);
        let block_size = 1u32 << self.meta.block_size_log;
        let offset_in_block = (pos as u32) & (block_size - 1);
        size = size.min((block_size - offset_in_block) as usize);

        let mut need_parent = false;
        let mut need_read = false;
        if block_state == PAYLOAD_BLOCK_FULLY_PRESENT {
            need_read = true;
        } else if block_state == PAYLOAD_BLOCK_NOT_PRESENT {
            if self.is_diff() {
                need_parent = true;
            }
        } else if block_state == PAYLOAD_BLOCK_PARTIALLY_PRESENT {
            let p = match self.bitmaps.get(chunk_index) {
                Some(b) if !b.is_empty() => b,
                _ => return Err(SzError::Data(String::new()).into()),
            };
            const BIT_MAP_UNIT_LOG: u32 = 3;
            let sector_index = pos >> self.meta.logical_sector_size_log;
            let offs = ((sector_index >> 3) as usize) & ((BITMAP_SIZE - 1) & !((1usize << (BIT_MAP_UNIT_LOG - 3)) - 1));
            let mut sector2 = (sector_index as u32) & ((1 << BIT_MAP_UNIT_LOG) - 1);
            let mut bits = (p[offs] as u32) >> sector2;
            let sector_size = 1u32 << self.meta.logical_sector_size_log;
            let offset_in_sector = (pos as u32) & (sector_size - 1);
            let bit = bits & 1;
            if bit != 0 {
                need_read = true;
            } else {
                need_parent = true;
            }
            let mut rem = sector_size - offset_in_sector;
            sector2 += 1;
            while sector2 < (1 << BIT_MAP_UNIT_LOG) {
                bits >>= 1;
                if bit != (bits & 1) {
                    break;
                }
                rem += sector_size;
                sector2 += 1;
            }
            size = size.min(rem as usize);
        }

        let buf = &mut buf[..size];
        if need_parent {
            let Some(parent) = self.parent.as_deref() else {
                return Err(SzError::Data(String::new()).into());
            };
            // ReadStream on the parent's stream: reads as much as available.
            let mut done = 0;
            while done < size {
                let n = parent.read_virt(pos + done as u64, &mut buf[done..])?;
                if n == 0 {
                    break;
                }
                done += n;
            }
            return Ok(done);
        }
        if need_read {
            return self.read_phy(block_offset + offset_in_block as u64, buf);
        }
        buf.fill(0);
        Ok(size)
    }
}

fn add_comment_name(s: &mut String, name: &str) {
    s.push_str(name);
    s.push_str(": ");
}

fn add_comment_bool(s: &mut String, name: &str, v: bool) {
    add_comment_name(s, name);
    s.push(if v { '+' } else { '-' });
    s.push('\n');
}

fn add_comment_u64(s: &mut String, name: &str, v: u64, show_mb: bool) {
    add_comment_name(s, name);
    s.push_str(&v.to_string());
    if show_mb {
        s.push_str(&format!(" ({} MiB)", v >> 20));
    }
    s.push('\n');
}

fn add_comment_block_size(s: &mut String, name: &str, log: u32) {
    if log != 0 {
        add_comment_u64(s, name, 1u64 << log, false);
    }
}

/// The virtual disk stream of a VHDX chain.
struct VhdxStream(Arc<VhdxImage>);

impl ImgRead for VhdxStream {
    fn read_img(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read_virt(pos, buf)
    }
    fn img_size(&self) -> u64 {
        self.0.meta.virtual_disk_size
    }
}

const ITEM_PROPS: &[PropId] = &[PropId::Size, PropId::PackSize];

/// kArcProps in 7-Zip's order, with the user-defined (kpidUserDefined + n) entries.
const ARC_LAYOUT: &[PropSlot] = &[
    PropSlot::Std(PropId::ClusterSize),
    PropSlot::Std(PropId::SectorSize),
    PropSlot::Std(PropId::Method),
    PropSlot::Std(PropId::NumVolumes),
    PropSlot::Std(PropId::TotalPhySize),
    PropSlot::User("Parent"),
    PropSlot::Std(PropId::CreatorApp),
    PropSlot::Std(PropId::Comment),
    PropSlot::Std(PropId::Id),
];

/// kArcProps without the handler-defined "Parent" property (kpidUserDefined has no `PropId`;
/// the parent chain is also shown in the Comment).
const ARC_PROPS: &[PropId] = &[
    PropId::ClusterSize,
    PropId::SectorSize,
    PropId::Method,
    PropId::NumVolumes,
    PropId::TotalPhySize,
    PropId::CreatorApp,
    PropId::Comment,
    PropId::Id,
];

/// VHDX handler (NArchive::NVhdx::CHandler).
#[derive(Default)]
pub struct VhdxHandler {
    img: Option<Arc<VhdxImage>>,
    img_ext: Option<&'static str>,
    flags: Arc<ImgStreamFlags>,
}

impl VhdxHandler {
    pub fn new() -> Self {
        Self::default()
    }

    /// "Parent" archive property (kpidUserDefined in 7-Zip): the parent sequence of a
    /// differencing image.
    pub fn parent_property(&self) -> Option<String> {
        let img = self.img.as_deref()?;
        img.is_diff().then(|| img.parent_sequence())
    }

    fn get_stream(&self) -> Option<InStreamRef> {
        let img = self.img.as_ref()?;
        if !img.are_parents_ok() {
            return None;
        }
        Some(Arc::new(ImgStream(VhdxStream(img.clone()))))
    }
}

impl InArchive for VhdxHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        let img = VhdxImage::open2(stream, 0, &[], cb)?;
        self.img = Some(Arc::new(img));
        if let Some(s) = self.get_stream() {
            self.img_ext = get_img_ext(s.as_ref());
        }
        Ok(())
    }

    fn close(&mut self) {
        self.img = None;
        self.img_ext = None;
        self.flags.clear();
    }

    fn num_items(&self) -> u32 {
        if self.img.is_some() { 1 } else { 0 }
    }

    fn item_property(&self, _index: u32, prop: PropId) -> Result<PropValue> {
        let Some(img) = self.img.as_deref() else {
            return Ok(PropValue::Empty);
        };
        Ok(match prop {
            PropId::Size => PropValue::U64(img.meta.virtual_disk_size),
            PropId::PackSize => PropValue::U64(img.pack_size_total),
            PropId::Extension => PropValue::Str(self.img_ext.unwrap_or("img").to_string()),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        let Some(img) = self.img.as_deref() else {
            return Ok(PropValue::Empty);
        };
        Ok(match prop {
            PropId::MainSubfile => PropValue::U32(0),
            PropId::ClusterSize => PropValue::U32(1u32 << img.meta.block_size_log),
            PropId::SectorSize => PropValue::U32(1u32 << img.meta.logical_sector_size_log),
            PropId::ShortComment | PropId::Method => {
                let mut s = String::new();
                img.add_type_string(&mut s);
                if img.is_diff() {
                    s.push_str(" -> ");
                    let mut p = Some(img);
                    while let Some(q) = p {
                        if !q.is_diff() {
                            break;
                        }
                        p = q.parent.as_deref();
                    }
                    match p {
                        Some(q) => q.add_type_string(&mut s),
                        None => s.push('?'),
                    }
                }
                PropValue::Str(s)
            }
            PropId::Comment => {
                let mut s = String::new();
                if img.num_levels > 1 {
                    add_comment_u64(&mut s, "NumVolumeLevels", img.num_levels as u64, false);
                    add_comment_u64(&mut s, "PackSizeTotal", img.pack_size_total, true);
                    s.push_str("----\n");
                }
                let mut p = img;
                loop {
                    if p.level != 0 || p.parent.is_some() {
                        add_comment_u64(&mut s, "VolumeLevel", p.level as u64 + 1, false);
                    }
                    p.add_comment(&mut s);
                    let Some(parent) = p.parent.as_deref() else {
                        break;
                    };
                    s.push_str("----\n");
                    s.push('\n');
                    if !p.parent_name_used.is_empty() {
                        add_comment_name(&mut s, "Name");
                        s.push_str(&p.parent_name_used);
                        s.push('\n');
                    }
                    p = parent;
                }
                PropValue::Str(s)
            }
            PropId::CreatorApp if !img.creator.is_empty() => PropValue::Str(img.creator.clone()),
            PropId::Id if img.meta.guid_defined => PropValue::Str(img.meta.guid.hex()),
            PropId::Name if img.meta.guid_defined => PropValue::Str(format!("{}.vhdx", img.meta.guid.hex())),
            PropId::PhySize => PropValue::U64(img.phy_size),
            PropId::TotalPhySize => {
                let mut sum = 0u64;
                let mut p = Some(img);
                while let Some(q) = p {
                    sum += q.phy_size;
                    p = q.parent.as_deref();
                }
                PropValue::U64(sum)
            }
            PropId::NumVolumes if img.num_levels != 1 => PropValue::U32(img.num_levels),
            PropId::Error => {
                let mut s = String::new();
                let mut p = Some(img);
                while let Some(q) = p {
                    if !q.error_message.is_empty() {
                        if !s.is_empty() {
                            s.push('\n');
                        }
                        s.push_str(&q.error_message);
                    }
                    p = q.parent.as_deref();
                }
                if s.is_empty() { PropValue::Empty } else { PropValue::Str(s) }
            }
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
        vec![("Parent", self.parent_property().into())]
    }

    fn archive_prop_layout(&self) -> Vec<PropSlot> {
        ARC_LAYOUT.to_vec()
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let size = self.img.as_ref().map(|i| i.meta.virtual_disk_size).unwrap_or(0);
        let s = self.get_stream();
        img_extract(Ok(s), size, &self.flags, indices, test, cb)
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        if index != 0 {
            return Ok(None);
        }
        Ok(self.get_stream())
    }
}

/// IsArc: VHDX has no IsArc function; the signature check is done by the format registry.
fn create() -> Box<dyn InArchive> {
    Box::new(VhdxHandler::new())
}

/// REGISTER_ARC_I("VHDX", "vhdx avhdx", NULL, 0xc4, kSignature, 0, 0, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "VHDX",
        ext: "vhdx avhdx",
        add_ext: "",
        id: 0xC4,
        signatures: &[SIGNATURE],
        signature_offset: 0,
        flags: 0,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_vector() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn guid_parse() {
        let g = Guid::parse_formatted("{00112233-4455-6677-8899-AABBCCDDEEFF}").unwrap();
        assert_eq!(g.hex(), "33221100554477668899aabbccddeeff");
        assert!(Guid::parse_formatted("{0011223-4455-6677-8899-AABBCCDDEEFF}").is_none());
    }
}
