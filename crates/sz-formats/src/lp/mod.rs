//! Port of 7z2606-src/CPP/7zip/Archive/LpHandler.cpp (Android dynamic partitions, "super"
//! image / lpmake output). Items are the logical partitions; each is exposed as a random-access
//! stream assembled from its extents (LINEAR = data in the image, ZERO = zero fill).

pub mod extents_stream;

pub use extents_stream::{ExtentsStream, SeekExtent};

use crate::sparse::flags_to_string;
use std::sync::Arc;
use sz_core::error::error_flags;
use sz_core::stream::SubInStream;
use sz_core::util::{get_u16, get_u32, get_u64};
use sz_core::{
    ArcInfo, AskMode, ExtractCallback, InArchive, InStreamRef, IsArcResult, OpResult, OpenCallback, PropId, PropValue,
    Result, SzError,
};

const LP_METADATA_MAJOR_VERSION: u16 = 10;
const SECTOR_SIZE_LOG: u32 = 9;
const LP_PARTITION_RESERVED_BYTES: usize = 4096;
const LP_METADATA_GEOMETRY_SIZE: usize = 4096;
const LP_METADATA_HEADER_MAGIC: u32 = 0x414C5030;

/// k_Signature (at offset LP_PARTITION_RESERVED_BYTES).
pub const SIGNATURE: [u8; 8] = [0x67, 0x44, 0x6c, 0x61, 0x34, 0, 0, 0];

const NAME_LEN: usize = 36;
const GEOMETRY_SIZE: usize = 0x34;
const META_PARTITION_SIZE: u32 = 52;
const META_EXTENT_SIZE: u32 = 24;
const GROUP_SIZE: u32 = 48;
const DEVICE_SIZE: u32 = 64;
const HEADER10_SIZE: usize = 128;
const HEADER12_SIZE: usize = 256;

const LP_TARGET_TYPE_LINEAR: u32 = 0;
const LP_TARGET_TYPE_ZERO: u32 = 1;

const PARTITION_ATTR: [&str; 4] = ["READONLY", "SLOT_SUFFIXED", "UPDATED", "DISABLED"];
const METHODS: [&str; 2] = ["RAW", "ZERO"];
const HEADER_FLAGS: [&str; 1] = ["VIRTUAL_AB"];

/// AddName36ToString.
fn add_name36(s: &mut String, name: &[u8], strict: bool) {
    for &c in &name[..NAME_LEN] {
        if c == 0 {
            return;
        }
        let c = if strict && c < 32 { b'_' } else { c };
        // AString holds raw bytes; names are ASCII by spec. Map high bytes as Latin-1.
        s.push(c as char);
    }
}

/// `NExt::IsArc_Ext_PhySize`: ext superblock check (via `crate::ext::is_arc_ext`) plus the
/// physical size `NumBlocks << BlockBits` from the superblock.
pub(crate) fn ext_phy_size(buf: &[u8]) -> Option<u64> {
    if crate::ext::is_arc_ext(buf) != IsArcResult::Yes || buf.len() < 1024 + 0x158 {
        return None;
    }
    let p = &buf[1024..];
    let block_bits = get_u32(p, 0x18).checked_add(10)?;
    let mut num_blocks = get_u32(p, 0x04) as u64;
    let feature_incompat = get_u32(p, 0x60);
    if feature_incompat & 0x80 != 0 {
        num_blocks |= (get_u32(p, 0x150) as u64) << 32;
    }
    if block_bits >= 63 {
        return None;
    }
    Some(num_blocks << block_bits)
}

#[derive(Default, Clone, Copy)]
struct Geometry {
    metadata_max_size: u32,
    metadata_slot_count: u32,
    logical_block_size: u32,
}

impl Geometry {
    fn parse(&mut self, p: &[u8]) -> bool {
        self.metadata_max_size = get_u32(p, 40);
        self.metadata_slot_count = get_u32(p, 44);
        self.logical_block_size = get_u32(p, 48);
        if self.metadata_slot_count == 0 || self.metadata_slot_count >= 1 << 20 {
            return false;
        }
        if self.metadata_max_size == 0 {
            return false;
        }
        self.metadata_max_size & ((1 << SECTOR_SIZE_LOG) - 1) == 0
    }
    fn total_metadata_size(&self) -> u64 {
        LP_PARTITION_RESERVED_BYTES as u64
            + LP_METADATA_GEOMETRY_SIZE as u64 * 2
            + (self.metadata_max_size as u64 * self.metadata_slot_count as u64) * 2
    }
}

#[derive(Default, Clone, Copy)]
struct Descriptor {
    offset: u32,
    num_entries: u32,
    entry_size: u32,
}

impl Descriptor {
    fn parse(p: &[u8]) -> Self {
        Descriptor { offset: get_u32(p, 0), num_entries: get_u32(p, 4), entry_size: get_u32(p, 8) }
    }
    fn check_limits(&self, limit: u32) -> bool {
        if self.entry_size == 0 {
            return false;
        }
        let size = self.num_entries.wrapping_mul(self.entry_size);
        if size / self.entry_size != self.num_entries {
            return false;
        }
        !(self.offset > limit || limit - self.offset < size)
    }
}

#[derive(Clone)]
struct Partition {
    name: [u8; NAME_LEN],
    attributes: u32,
    first_extent_index: u32,
    num_extents: u32,
    group_index: u32,
    methods_mask: u32,
    num_sectors: u64,
    num_sectors_pack: u64,
    ext: Option<&'static str>,
}

impl Partition {
    fn parse(p: &[u8]) -> Self {
        let mut name = [0u8; NAME_LEN];
        name.copy_from_slice(&p[..NAME_LEN]);
        Partition {
            name,
            attributes: get_u32(p, 36),
            first_extent_index: get_u32(p, 40),
            num_extents: get_u32(p, 44),
            group_index: get_u32(p, 48),
            methods_mask: 0,
            num_sectors: 0,
            num_sectors_pack: 0,
            ext: None,
        }
    }
    fn size(&self) -> u64 {
        self.num_sectors << SECTOR_SIZE_LOG
    }
    fn pack_size(&self) -> u64 {
        self.num_sectors_pack << SECTOR_SIZE_LOG
    }
}

#[derive(Clone, Copy)]
struct Extent {
    num_sectors: u64,
    target_type: u32,
    target_data: u64,
    target_source: u32,
}

impl Extent {
    fn parse(p: &[u8]) -> Self {
        Extent {
            num_sectors: get_u64(p, 0),
            target_type: get_u32(p, 8),
            target_data: get_u64(p, 12),
            target_source: get_u32(p, 20),
        }
    }
    fn is_raw(&self) -> bool {
        self.target_type == LP_TARGET_TYPE_LINEAR
    }
}

fn add_comment_u64(s: &mut String, name: &str, v: u64) {
    s.push(' ');
    s.push_str(name);
    s.push('=');
    s.push_str(&v.to_string());
}

fn is_buf_zero(d: &[u8]) -> bool {
    d.iter().all(|&b| b == 0)
}

fn check_sha256(data: &[u8], checksum: &[u8]) -> bool {
    sz_hash::sha256::sha256(data)[..] == checksum[..32]
}

fn check_sha256_cs_offset(data: &mut [u8], hash_offset: usize) -> bool {
    let mut cs = [0u8; 32];
    cs.copy_from_slice(&data[hash_offset..hash_offset + 32]);
    data[hash_offset..hash_offset + 32].fill(0);
    check_sha256(data, &cs)
}

/// The LP handler (NArchive::NLp::CHandler).
#[derive(Default)]
pub struct LpHandler {
    items: Vec<Partition>,
    extents: Vec<Extent>,
    stream: Option<InStreamRef>,
    total_size: u64,
    geom: Geometry,
    major_version: u16,
    minor_version: u16,
    flags: u32,
    main_file_index: Option<u32>,
    methods_mask: u32,
    header_warning: bool,
    groups_string: String,
    devices_string: String,
    device_arc_name: String,
}

const PROPS: &[PropId] = &[
    PropId::Path,
    PropId::Size,
    PropId::PackSize,
    PropId::Characts,
    PropId::Method,
    PropId::NumBlocks,
    PropId::Offset,
];
const ARC_PROPS: &[PropId] = &[PropId::UnpackVer, PropId::Method, PropId::ClusterSize, PropId::Name, PropId::Comment];

impl LpHandler {
    pub fn new() -> Self {
        Self::default()
    }

    fn open2(&mut self, stream: &InStreamRef) -> Result<()> {
        let rd = |pos: u64, b: &mut [u8]| stream.read_exact_at(pos, b).map_err(|_| SzError::NotArchive);
        {
            let mut buf = [0u8; GEOMETRY_SIZE];
            rd(LP_PARTITION_RESERVED_BYTES as u64, &mut buf)?;
            if buf[..8] != SIGNATURE {
                return Err(SzError::NotArchive);
            }
            if !self.geom.parse(&buf) {
                return Err(SzError::NotArchive);
            }
            if !check_sha256_cs_offset(&mut buf, 8) {
                return Err(SzError::NotArchive);
            }
        }
        let mut pos = 0u64;
        let mut buffer = vec![0u8; LP_METADATA_GEOMETRY_SIZE * 2];
        rd(pos, &mut buffer[..LP_PARTITION_RESERVED_BYTES])?;
        pos += LP_PARTITION_RESERVED_BYTES as u64;
        if !is_buf_zero(&buffer[..LP_PARTITION_RESERVED_BYTES]) {
            self.header_warning = true;
        }
        rd(pos, &mut buffer)?;
        pos += buffer.len() as u64;
        if buffer[..LP_METADATA_GEOMETRY_SIZE] != buffer[LP_METADATA_GEOMETRY_SIZE..]
            || !is_buf_zero(&buffer[GEOMETRY_SIZE..LP_METADATA_GEOMETRY_SIZE])
        {
            self.header_warning = true;
        }
        rd(pos, &mut buffer[..HEADER10_SIZE])?;
        pos += HEADER10_SIZE as u64;
        let p = &buffer[..];
        let magic = get_u32(p, 0);
        let major = get_u16(p, 4);
        let minor = get_u16(p, 6);
        let header_size = get_u32(p, 8) as usize;
        let tables_size = get_u32(p, 44);
        let mut tables_checksum = [0u8; 32];
        tables_checksum.copy_from_slice(&p[48..80]);
        let d_parts = Descriptor::parse(&p[80..]);
        let d_ext = Descriptor::parse(&p[92..]);
        let d_groups = Descriptor::parse(&p[104..]);
        let d_dev = Descriptor::parse(&p[116..]);
        if magic != LP_METADATA_HEADER_MAGIC || major != LP_METADATA_MAJOR_VERSION || header_size < HEADER10_SIZE {
            return Err(SzError::NotArchive);
        }
        self.flags = 0;
        if header_size > HEADER10_SIZE {
            if header_size != HEADER12_SIZE {
                return Err(SzError::NotArchive);
            }
            rd(pos, &mut buffer[HEADER10_SIZE..header_size])?;
            pos += (header_size - HEADER10_SIZE) as u64;
            self.flags = get_u32(&buffer, HEADER10_SIZE);
        }
        self.major_version = major;
        self.minor_version = minor;
        if !check_sha256_cs_offset(&mut buffer[..header_size], 12) {
            return Err(SzError::NotArchive);
        }
        if self.geom.metadata_max_size < tables_size
            || ((self.geom.metadata_max_size - tables_size) as usize) < header_size
        {
            return Err(SzError::NotArchive);
        }
        let mut buffer = vec![0u8; tables_size as usize];
        rd(pos, &mut buffer)?;
        let total_meta_size = self.geom.total_metadata_size();
        self.total_size = total_meta_size;
        if !check_sha256(&buffer, &tables_checksum) {
            return Err(SzError::NotArchive);
        }
        {
            let d = d_parts;
            if !d.check_limits(tables_size) || d.entry_size != META_PARTITION_SIZE {
                return Err(SzError::NotArchive);
            }
            for i in 0..d.num_entries {
                let off = (d.offset + i * d.entry_size) as usize;
                let part = Partition::parse(&buffer[off..]);
                let ext_limit = part.first_extent_index.wrapping_add(part.num_extents);
                if ext_limit < part.first_extent_index
                    || ext_limit > d_ext.num_entries
                    || part.group_index >= d_groups.num_entries
                {
                    return Err(SzError::NotArchive);
                }
                self.items.push(part);
            }
        }
        {
            let d = d_ext;
            if !d.check_limits(tables_size) || d.entry_size != META_EXTENT_SIZE {
                return Err(SzError::NotArchive);
            }
            for i in 0..d.num_entries {
                let off = (d.offset + i * d.entry_size) as usize;
                let e = Extent::parse(&buffer[off..]);
                if e.is_raw() {
                    if e.target_source >= d_dev.num_entries {
                        return Err(SzError::NotArchive);
                    }
                    let end_sector = e.target_data.wrapping_add(e.num_sectors);
                    let end_offset = end_sector.wrapping_shl(SECTOR_SIZE_LOG);
                    if self.total_size < end_offset {
                        self.total_size = end_offset;
                    }
                }
                self.methods_mask |= 1u32.wrapping_shl(e.target_type);
                self.extents.push(e);
            }
        }
        {
            let d = d_groups;
            if !d.check_limits(tables_size) || d.entry_size != GROUP_SIZE {
                return Err(SzError::NotArchive);
            }
            let mut s = String::new();
            for i in 0..d.num_entries {
                let off = (d.offset + i * d.entry_size) as usize;
                let g = &buffer[off..];
                let flags = get_u32(g, 36);
                let maximum_size = get_u64(g, 40);
                if self.total_size < maximum_size {
                    self.total_size = maximum_size;
                }
                s.push_str("  ");
                add_name36(&mut s, g, true);
                add_comment_u64(&mut s, "maximum_size", maximum_size);
                add_comment_u64(&mut s, "flags", flags as u64);
                s.push('\n');
            }
            self.groups_string = s;
        }
        {
            let d = d_dev;
            if !d.check_limits(tables_size) || d.entry_size != DEVICE_SIZE {
                return Err(SzError::NotArchive);
            }
            let mut s = String::new();
            for i in 0..d.num_entries {
                let off = (d.offset + i * d.entry_size) as usize;
                let v = &buffer[off..];
                let first_logical_sector = get_u64(v, 0);
                let alignment = get_u32(v, 8);
                let alignment_offset = get_u32(v, 12);
                let size = get_u64(v, 16);
                let name = &v[24..24 + NAME_LEN];
                let flags = get_u32(v, 60);
                if total_meta_size > first_logical_sector.wrapping_shl(SECTOR_SIZE_LOG) {
                    return Err(SzError::NotArchive);
                }
                if self.total_size < size {
                    self.total_size = size;
                }
                s.push_str("  ");
                if i == 0 {
                    add_name36(&mut self.device_arc_name, name, true);
                }
                add_name36(&mut s, name, true);
                add_comment_u64(&mut s, "size", size);
                add_comment_u64(&mut s, "first_logical_sector", first_logical_sector);
                add_comment_u64(&mut s, "alignment", alignment as u64);
                add_comment_u64(&mut s, "alignment_offset", alignment_offset as u64);
                add_comment_u64(&mut s, "flags", flags as u64);
                s.push('\n');
            }
            self.devices_string = s;
        }
        let n_ext = self.extents.len() as u32;
        for part in &mut self.items {
            if part.first_extent_index > n_ext || part.num_extents > n_ext - part.first_extent_index {
                return Err(SzError::NotArchive);
            }
            let mut num_sectors = 0u64;
            let mut num_sectors_pack = 0u64;
            let mut methods = 0u32;
            for k in 0..part.num_extents {
                let e = &self.extents[(part.first_extent_index + k) as usize];
                num_sectors = num_sectors.wrapping_add(e.num_sectors);
                if e.is_raw() {
                    num_sectors_pack = num_sectors_pack.wrapping_add(e.num_sectors);
                }
                methods |= 1u32.wrapping_shl(e.target_type);
            }
            part.num_sectors = num_sectors;
            part.num_sectors_pack = num_sectors_pack;
            part.methods_mask = methods;
        }
        Ok(())
    }

    /// CHandler::GetStream. `Ok(None)` = S_FALSE.
    fn get_stream(&self, index: u32) -> Result<Option<InStreamRef>> {
        let Some(stream) = &self.stream else { return Ok(None) };
        let Some(item) = self.items.get(index as usize) else { return Ok(None) };
        let n_ext = self.extents.len() as u32;
        if item.first_extent_index > n_ext || item.num_extents > n_ext - item.first_extent_index {
            return Ok(None);
        }
        if item.num_extents == 0 {
            return Ok(Some(Arc::new(SubInStream::new(stream.clone(), 0, 0))));
        }
        if item.num_extents == 1 {
            let e = &self.extents[item.first_extent_index as usize];
            if e.is_raw() {
                let pos = e.target_data.wrapping_shl(SECTOR_SIZE_LOG);
                if pos >> SECTOR_SIZE_LOG != e.target_data {
                    return Ok(None);
                }
                let size = item.size();
                if pos.checked_add(size).is_none() {
                    return Ok(None);
                }
                return Ok(Some(Arc::new(SubInStream::new(stream.clone(), pos, size))));
            }
        }
        let mut list = Vec::with_capacity(item.num_extents as usize + 1);
        let mut virt = 0u64;
        for k in 0..item.num_extents {
            let e = &self.extents[(item.first_extent_index + k) as usize];
            let num_sectors = e.num_sectors;
            if num_sectors == 0 {
                continue;
            }
            let num_bytes = num_sectors.wrapping_shl(SECTOR_SIZE_LOG);
            if num_bytes >> SECTOR_SIZE_LOG != num_sectors {
                return Ok(None);
            }
            if num_bytes >= (1u64 << 63) - virt {
                return Ok(None);
            }
            let se_virt = virt;
            virt += num_bytes;
            let phy_sector = e.target_data;
            let phy = match e.target_type {
                LP_TARGET_TYPE_ZERO => {
                    if phy_sector != 0 {
                        return Ok(None);
                    }
                    None
                }
                LP_TARGET_TYPE_LINEAR => {
                    let phy = phy_sector.wrapping_shl(SECTOR_SIZE_LOG);
                    if phy >> SECTOR_SIZE_LOG != phy_sector || phy >= 1u64 << 63 {
                        return Ok(None);
                    }
                    Some(phy)
                }
                _ => return Ok(None),
            };
            list.push(SeekExtent { virt: se_virt, phy });
        }
        list.push(SeekExtent { virt, phy: Some(0) });
        Ok(Some(Arc::new(ExtentsStream::new(stream.clone(), list))))
    }
}

impl InArchive for LpHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, _cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        if let Err(e) = self.open2(&stream) {
            self.close();
            return Err(e);
        }
        self.stream = Some(stream);
        let mut main = None;
        let mut num_non_empty = 0;
        for i in 0..self.items.len() {
            if self.items[i].num_sectors == 0 {
                continue;
            }
            main = Some(i as u32);
            num_non_empty += 1;
            if let Ok(Some(s)) = self.get_stream(i as u32) {
                let mut buf = vec![0u8; 1 << 11];
                if s.read_exact_at(0, &mut buf).is_ok() {
                    if let Some(ext_size) = ext_phy_size(&buf) {
                        if ext_size == self.items[i].size() {
                            self.items[i].ext = Some("ext");
                        }
                    }
                }
            }
        }
        if num_non_empty == 1 {
            self.main_file_index = main;
        }
        Ok(())
    }

    fn close(&mut self) {
        *self = Self::default();
    }

    fn num_items(&self) -> u32 {
        self.items.len() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let Some(item) = self.items.get(index as usize) else { return Ok(PropValue::Empty) };
        Ok(match prop {
            PropId::Path => {
                let mut s = String::new();
                add_name36(&mut s, &item.name, false);
                if s.is_empty() {
                    s = index.to_string();
                }
                if item.num_extents != 0 {
                    s.push('.');
                    s.push_str(item.ext.unwrap_or("img"));
                }
                PropValue::Str(s)
            }
            PropId::Size => PropValue::U64(item.size()),
            PropId::PackSize => PropValue::U64(item.pack_size()),
            PropId::NumBlocks => PropValue::U32(item.num_extents),
            PropId::Method if item.methods_mask != 0 => PropValue::Str(flags_to_string(&METHODS, item.methods_mask)),
            PropId::Offset if item.num_extents != 0 => match self.extents.get(item.first_extent_index as usize) {
                Some(e) => PropValue::U64(e.target_data.wrapping_shl(SECTOR_SIZE_LOG)),
                None => PropValue::Empty,
            },
            PropId::Characts => PropValue::Str(format!(
                "group:{} {}",
                item.group_index,
                flags_to_string(&PARTITION_ATTR, item.attributes)
            )),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::MainSubfile => self.main_file_index.map_or(PropValue::Empty, PropValue::U32),
            PropId::PhySize => PropValue::U64(self.total_size),
            PropId::Method if self.methods_mask != 0 => PropValue::Str(flags_to_string(&METHODS, self.methods_mask)),
            PropId::UnpackVer => PropValue::Str(format!("{}.{}", self.major_version, self.minor_version)),
            PropId::ClusterSize => PropValue::U32(self.geom.logical_block_size),
            PropId::Comment => {
                let mut s = String::new();
                s.push_str(&format!("metadata_slot_count: {}\n", self.geom.metadata_slot_count));
                s.push_str(&format!("metadata_max_size: {}\n", self.geom.metadata_max_size));
                if self.flags != 0 {
                    s.push_str("flags: ");
                    s.push_str(&flags_to_string(&HEADER_FLAGS, self.flags));
                    s.push('\n');
                }
                if !self.groups_string.is_empty() {
                    s.push_str("Groups:\n");
                    s.push_str(&self.groups_string);
                }
                if !self.devices_string.is_empty() {
                    s.push_str("BlockDevices:\n");
                    s.push_str(&self.devices_string);
                }
                PropValue::Str(s)
            }
            PropId::Name if !self.device_arc_name.is_empty() => {
                PropValue::Str(format!("{}.lpimg", self.device_arc_name))
            }
            PropId::WarningFlags if self.header_warning => PropValue::U32(error_flags::HEADERS_ERROR),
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
        let total: u64 = indices.iter().map(|&i| self.items[i as usize].size()).sum();
        cb.set_total(total);
        let mut buf = vec![0u8; 1 << 20];
        let mut total_done = 0u64;
        for &index in indices {
            cb.set_completed(total_done)?;
            let mode = if test { AskMode::Test } else { AskMode::Extract };
            let mut out = cb.get_stream(index, mode)?;
            let size = self.items[index as usize].size();
            let base = total_done;
            total_done += size;
            if !test && out.is_none() {
                continue;
            }
            cb.prepare(index, mode)?;
            let mut op_res = OpResult::UnsupportedMethod;
            if let Some(s) = self.get_stream(index)? {
                // CCopyCoder with no size limit: copies until end of stream.
                let mut done = 0u64;
                let mut failed = None;
                loop {
                    match s.read_at(done, &mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if let Some(w) = out.as_mut() {
                                w.write_all(&buf[..n])?;
                            }
                            done += n as u64;
                            cb.set_completed(base + done)?;
                        }
                        Err(e) => {
                            failed = Some(SzError::from(e));
                            break;
                        }
                    }
                }
                if let Some(e) = failed {
                    return Err(e);
                }
                op_res = if done == size {
                    OpResult::Ok
                } else if done < size {
                    OpResult::UnexpectedEnd
                } else {
                    OpResult::DataError
                };
            }
            drop(out);
            cb.set_operation_result(index, op_res, false)?;
        }
        cb.set_completed(total_done)?;
        Ok(())
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        self.get_stream(index)
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(LpHandler::new())
}

const SIGNATURES: &[&[u8]] = &[&SIGNATURE];

/// REGISTER_ARC_I("LP", "lpimg img", NULL, 0xc1, k_Signature, LP_PARTITION_RESERVED_BYTES, 0, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "LP",
        ext: "lpimg img",
        add_ext: "",
        id: 0xC1,
        signatures: SIGNATURES,
        signature_offset: LP_PARTITION_RESERVED_BYTES as u32,
        flags: 0,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: None,
    }
}
