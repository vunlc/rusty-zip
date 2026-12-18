//! Port of 7z2606-src/CPP/7zip/Archive/VhdHandler.cpp (Microsoft Virtual PC / Hyper-V VHD disk
//! images: fixed, dynamic and differencing with a chain of parent images opened through
//! `OpenCallback::volume_stream`).

use crate::mbr::handler_cont::{ImgRead, ImgStream, ImgStreamFlags, get_img_ext, img_extract};
use std::io;
use std::sync::{Arc, Mutex};
use sz_core::stream::SubInStream;
use sz_core::util::{get_be16, get_be32, get_be64, get_u16, get_u32};
use sz_core::{ArcInfo, ExtractCallback, FileTime, InArchive, InStreamRef, OpenCallback, PropId, PropSlot, PropValue, Result, SzError};

/// kSignature.
pub const SIGNATURE: [u8; 11] = *b"conectix\0\0\0";

const UNUSED_BLOCK: u32 = 0xFFFF_FFFF;

const DISK_TYPE_FIXED: u32 = 2;
const DISK_TYPE_DIFF: u32 = 4;

const DISK_TYPES: [&str; 5] = ["0", "1", "Fixed", "Dynamic", "Differencing"];

const SECTOR_SIZE_LOG: u32 = 9;
const SECTOR_SIZE: u32 = 1 << SECTOR_SIZE_LOG;
const HEADER_SIZE: usize = 512;
const DYN_SIZE: usize = 1024;

fn not_arc() -> SzError {
    SzError::NotArchive
}

fn data_err() -> io::Error {
    SzError::Data(String::new()).into()
}

#[derive(Clone, Default)]
struct Footer {
    data_offset: u64,
    ctime: u32,
    creator_app: u32,
    creator_version: u32,
    creator_host_os: u32,
    current_size: u64,
    disk_type: u32,
    id: [u8; 16],
    saved_state: u8,
}

/// CheckBlock.
fn check_block(p: &[u8], size: usize, check_sum_offset: usize, zero_offset: usize) -> bool {
    let mut sum = 0u32;
    for &b in &p[..check_sum_offset] {
        sum = sum.wrapping_add(b as u32);
    }
    for &b in &p[check_sum_offset + 4..size] {
        sum = sum.wrapping_add(b as u32);
    }
    if !sum != get_be32(p, check_sum_offset) {
        return false;
    }
    p[zero_offset..size].iter().all(|&b| b == 0)
}

impl Footer {
    fn is_fixed(&self) -> bool {
        self.disk_type == DISK_TYPE_FIXED
    }
    fn add_type_string(&self, s: &mut String) {
        match DISK_TYPES.get(self.disk_type as usize) {
            Some(t) => s.push_str(t),
            None => s.push_str(&self.disk_type.to_string()),
        }
    }
    /// CFooter::Parse.
    fn parse(p: &[u8]) -> Option<Footer> {
        if p[..SIGNATURE.len()] != SIGNATURE {
            return None;
        }
        if (p[11] & 0xfe) != 2 {
            return None;
        }
        let mut f = Footer {
            data_offset: get_be64(p, 0x10),
            ctime: get_be32(p, 0x18),
            creator_app: get_u32(p, 0x1C),
            creator_version: get_be32(p, 0x20),
            creator_host_os: get_u32(p, 0x24),
            current_size: get_be64(p, 0x30),
            disk_type: get_be32(p, 0x3C),
            ..Default::default()
        };
        // 2048 GB - our relaxed limit
        if f.current_size > (1u64 << 41) {
            return None;
        }
        if f.disk_type < DISK_TYPE_FIXED {
            return None;
        }
        if f.disk_type == DISK_TYPE_FIXED {
            if f.data_offset != u64::MAX {
                return None;
            }
        } else {
            if f.disk_type > DISK_TYPE_DIFF {
                return None;
            }
            if f.data_offset >= (1u64 << 42) {
                return None;
            }
        }
        f.id.copy_from_slice(&p[0x44..0x54]);
        f.saved_state = p[0x54];
        check_block(p, HEADER_SIZE, 0x40, 0x55).then_some(f)
    }
}

#[derive(Clone, Copy, Default)]
struct ParentLocatorEntry {
    code_native: [u8; 4],
    data_len: u32,
    data_offset: u64,
}

impl ParentLocatorEntry {
    fn parse(p: &[u8]) -> Option<Self> {
        let e = ParentLocatorEntry { code_native: [p[0], p[1], p[2], p[3]], data_len: get_be32(p, 0x08), data_offset: get_be64(p, 0x10) };
        (get_be32(p, 0x0C) == 0).then_some(e)
    }
}

#[derive(Clone, Default)]
struct DynHeader {
    table_offset: u64,
    num_blocks: u32,
    block_size_log: u32,
    parent_id: [u8; 16],
    relative_name_was_used: bool,
    parent_name: String,
    relative_parent_name_from_locator: String,
    parent_locators: [ParentLocatorEntry; 8],
}

impl DynHeader {
    fn num_bitmap_bytes(&self) -> u32 {
        let step = SECTOR_SIZE * SECTOR_SIZE * 8;
        let num_sectors = (1u64 << self.block_size_log).div_ceil(step as u64);
        (num_sectors as u32) << SECTOR_SIZE_LOG
    }

    /// CDynHeader::Parse.
    fn parse(p: &[u8]) -> Option<DynHeader> {
        if &p[..8] != b"cxsparse" {
            return None;
        }
        if get_be64(p, 8) != u64::MAX {
            return None;
        }
        let mut d = DynHeader { table_offset: get_be64(p, 0x10), num_blocks: get_be32(p, 0x1C), ..Default::default() };
        {
            let block_size = get_be32(p, 0x20);
            let mut i = 19u32;
            loop {
                if i > 31 {
                    return None;
                }
                if (1u64 << i) == block_size as u64 {
                    break;
                }
                i += 1;
            }
            d.block_size_log = i;
        }
        if get_u32(p, 0x3C) != 0 {
            return None;
        }
        d.parent_id.copy_from_slice(&p[0x28..0x38]);
        {
            let mut units = Vec::new();
            for i in 0..256 {
                let c = get_be16(p, 0x40 + i * 2);
                if c == 0 {
                    break;
                }
                units.push(c);
            }
            d.parent_name = char::decode_utf16(units).map(|r| r.unwrap_or('\u{FFFD}')).collect();
        }
        for i in 0..8 {
            d.parent_locators[i] = ParentLocatorEntry::parse(&p[0x240 + i * 24..])?;
        }
        check_block(p, DYN_SIZE, 0x24, 0x240 + 8 * 24).then_some(d)
    }
}

/// One VHD level (CHandler of one file in the chain).
struct VhdLevel {
    stream: InStreamRef,
    pos_in_arc_limit: u64,
    start_offset: u64,
    phy_size: u64,
    footer: Footer,
    dyn_h: DynHeader,
    bat: Vec<u32>,
    num_used_blocks: u32,
    parent: Option<Box<VhdLevel>>,
    error_message: String,
    /// (BitMapTag, BitMap)
    bitmap: Mutex<(u32, Vec<u8>)>,
}

impl VhdLevel {
    fn new(stream: InStreamRef) -> Self {
        VhdLevel {
            stream,
            pos_in_arc_limit: 0,
            start_offset: 0,
            phy_size: 0,
            footer: Footer::default(),
            dyn_h: DynHeader::default(),
            bat: Vec::new(),
            num_used_blocks: 0,
            parent: None,
            error_message: String::new(),
            bitmap: Mutex::new((UNUSED_BLOCK, Vec::new())),
        }
    }

    fn there_is_dynamic(&self) -> bool {
        !self.footer.is_fixed()
    }
    fn need_parent(&self) -> bool {
        self.footer.disk_type == DISK_TYPE_DIFF
    }
    fn pack_size(&self) -> u64 {
        if self.there_is_dynamic() { (self.num_used_blocks as u64) << self.dyn_h.block_size_log } else { self.footer.current_size }
    }
    fn are_parents_ok(&self) -> bool {
        let mut p = self;
        while p.need_parent() {
            match p.parent.as_deref() {
                Some(q) => p = q,
                None => return false,
            }
        }
        true
    }
    fn update_phy_size(&mut self, v: u64) {
        if self.phy_size < v {
            self.phy_size = v;
        }
    }
    fn add_error_message(&mut self, message: &str, name: Option<&str>) {
        if !self.error_message.is_empty() {
            self.error_message.push('\n');
        }
        self.error_message.push_str(message);
        if let Some(n) = name {
            self.error_message.push_str(": ");
            self.error_message.push_str(n);
        }
    }

    /// ReadPhy_noCheckLimit (ReadStream_FALSE semantics: a short read is S_FALSE).
    fn read_phy_no_check_limit(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let n = self.stream.read_full_at(self.start_offset + offset, buf)?;
        if n != buf.len() {
            return Err(data_err());
        }
        Ok(())
    }

    /// ReadPhy.
    fn read_phy(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if offset > self.pos_in_arc_limit || buf.len() as u64 > self.pos_in_arc_limit - offset {
            return Err(data_err());
        }
        self.read_phy_no_check_limit(offset, buf)
    }

    /// Open3. `Err(NotArchive)` = S_FALSE.
    fn open3(&mut self) -> Result<()> {
        let start_pos = 0u64;
        self.start_offset = start_pos;
        let mut header = [0u8; HEADER_SIZE];
        self.stream.read_exact_at(start_pos, &mut header).map_err(|_| not_arc())?;
        let header_footer = Footer::parse(&header);
        let header_is_ok = header_footer.is_some();
        if let Some(f) = header_footer {
            self.footer = f;
        }

        if header_is_ok && self.footer.is_fixed() {
            if start_pos < self.footer.current_size {
                return Err(not_arc());
            }
            self.pos_in_arc_limit = self.footer.current_size;
            self.phy_size = self.footer.current_size + HEADER_SIZE as u64;
            self.start_offset = start_pos - self.footer.current_size;
            return Ok(());
        }

        let file_size = self.stream.size()?;
        if file_size < HEADER_SIZE as u64 {
            return Err(not_arc());
        }
        let mut buf = [0u8; DYN_SIZE];
        self.stream.read_exact_at(file_size - HEADER_SIZE as u64, &mut buf[..HEADER_SIZE]).map_err(|_| not_arc())?;

        if !header_is_ok {
            self.footer = Footer::parse(&buf).ok_or_else(not_arc)?;
            if !self.footer.is_fixed() {
                return Err(not_arc()); // we can't open Dynamic Archive backward.
            }
            self.pos_in_arc_limit = self.footer.current_size;
            self.phy_size = self.footer.current_size + HEADER_SIZE as u64;
            if file_size < self.phy_size {
                return Err(not_arc());
            }
            self.start_offset = file_size - self.phy_size;
            return Ok(());
        }

        // (headerIsOK && Footer.ThereIsDynamic())
        self.phy_size = HEADER_SIZE as u64;
        let pos_in_arc = file_size - start_pos;
        self.pos_in_arc_limit = pos_in_arc;

        let mut header_and_footer_are_equal = false;
        if header[..] == buf[..HEADER_SIZE] {
            header_and_footer_are_equal = true;
            self.pos_in_arc_limit = pos_in_arc - HEADER_SIZE as u64;
            self.phy_size = file_size - self.start_offset;
        }

        self.read_phy(self.footer.data_offset, &mut buf).map_err(|_| not_arc())?;
        self.dyn_h = DynHeader::parse(&buf).ok_or_else(not_arc)?;

        self.update_phy_size(self.footer.data_offset + DYN_SIZE as u64);

        for i in 0..8 {
            let loc = self.dyn_h.parent_locators[i];
            if loc.data_offset < (1u64 << 42) && loc.data_len < (1u32 << 30) {
                self.update_phy_size(loc.data_offset + loc.data_len as u64);
            }
            const NAME_BUF_SIZE_MAX: u32 = 1024;
            if loc.data_len <= NAME_BUF_SIZE_MAX
                && loc.data_offset < self.pos_in_arc_limit
                && loc.data_offset + loc.data_len as u64 <= self.pos_in_arc_limit
                && &loc.code_native == b"W2ru"
                && loc.data_len & 1 == 0
            {
                // "W2ru" locator: path as little-endian UTF-16
                let mut name_buf = vec![0u8; loc.data_len as usize];
                self.read_phy(loc.data_offset, &mut name_buf).map_err(|_| not_arc())?;
                let mut units = Vec::new();
                for j in 0..(loc.data_len as usize >> 1) {
                    let c = get_u16(&name_buf, j * 2);
                    if c == 0 {
                        break;
                    }
                    units.push(c);
                }
                let mut dest: String = char::decode_utf16(units).map(|r| r.unwrap_or('\u{FFFD}')).collect();
                if dest.starts_with(".\\") {
                    dest.drain(..2);
                }
                self.dyn_h.relative_parent_name_from_locator = dest;
            }
        }

        if self.dyn_h.num_blocks >= 1u32 << 31 {
            return Err(not_arc());
        }
        if self.footer.current_size == 0 {
            if self.dyn_h.num_blocks != 0 {
                return Err(not_arc());
            }
            self.update_phy_size(self.dyn_h.table_offset);
        } else {
            if ((self.footer.current_size - 1) >> self.dyn_h.block_size_log) + 1 != self.dyn_h.num_blocks as u64 {
                return Err(not_arc());
            }
            let num_bat_bytes = self.dyn_h.num_blocks as usize * 4;
            let num_bat_bytes_aligned = (num_bat_bytes + SECTOR_SIZE as usize - 1) & !(SECTOR_SIZE as usize - 1);
            self.update_phy_size(self.dyn_h.table_offset + num_bat_bytes_aligned as u64);

            let mut raw = Vec::new();
            raw.try_reserve_exact(num_bat_bytes_aligned).map_err(|_| SzError::OutOfMemory)?;
            raw.resize(num_bat_bytes_aligned, 0);
            self.read_phy(self.dyn_h.table_offset, &mut raw).map_err(|_| not_arc())?;
            let mut max_bat_val = 0u32;
            let mut bat = Vec::with_capacity(self.dyn_h.num_blocks as usize);
            for (k, c) in raw.as_chunks::<4>().0.iter().enumerate() {
                let v = u32::from_be_bytes(*c);
                if k < self.dyn_h.num_blocks as usize {
                    bat.push(v);
                    if v != UNUSED_BLOCK {
                        max_bat_val = max_bat_val.max(v);
                        self.num_used_blocks += 1;
                    }
                }
            }
            self.bat = bat;
            if self.num_used_blocks != 0 {
                let block_size = 1u64 << self.dyn_h.block_size_log;
                self.update_phy_size(((max_bat_val as u64) << SECTOR_SIZE_LOG) + self.dyn_h.num_bitmap_bytes() as u64 + block_size);
            }
        }

        if header_and_footer_are_equal {
            return Ok(());
        }

        if self.start_offset + self.phy_size + HEADER_SIZE as u64 > file_size {
            self.pos_in_arc_limit = self.phy_size;
            self.phy_size += HEADER_SIZE as u64;
            return Ok(());
        }

        self.read_phy_no_check_limit(self.phy_size, &mut buf[..HEADER_SIZE]).map_err(|_| not_arc())?;
        if header[..] == buf[..HEADER_SIZE] {
            self.pos_in_arc_limit = self.phy_size;
            self.phy_size += HEADER_SIZE as u64;
            return Ok(());
        }

        if self.phy_size == 0x800 {
            // WHY does empty archive contain additional empty sector?
            // We skip that sector and check footer again.
            if buf[..SECTOR_SIZE as usize].iter().all(|&b| b == 0) {
                self.read_phy(self.phy_size + SECTOR_SIZE as u64, &mut buf[..HEADER_SIZE]).map_err(|_| not_arc())?;
                if header[..] == buf[..HEADER_SIZE] {
                    self.phy_size += SECTOR_SIZE as u64;
                    self.pos_in_arc_limit = self.phy_size;
                    self.phy_size += HEADER_SIZE as u64;
                    return Ok(());
                }
            }
        }
        self.add_error_message("Can't find footer", None);
        self.pos_in_arc_limit = self.phy_size;
        self.phy_size += HEADER_SIZE as u64;
        Ok(())
    }

    /// CHandler::Read at virtual position `pos` (`pos < CurrentSize`, `buf` non-empty).
    fn read_virt(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        if pos >= self.footer.current_size {
            return Ok(0);
        }
        let mut size = (buf.len() as u64).min(self.footer.current_size - pos) as usize;
        if size == 0 {
            return Ok(0);
        }

        if self.footer.is_fixed() {
            if pos > self.pos_in_arc_limit {
                return Err(data_err());
            }
            size = (size as u64).min(self.pos_in_arc_limit - pos) as usize;
            return self.stream.read_at(self.start_offset + pos, &mut buf[..size]);
        }

        let block_index = (pos >> self.dyn_h.block_size_log) as u32;
        if block_index >= self.dyn_h.num_blocks {
            return Err(SzError::Other("VHD: block index".into()).into()); // E_FAIL
        }
        let block_sect_index = self.bat[block_index as usize];
        let block_size = 1u32 << self.dyn_h.block_size_log;
        let mut offset_in_block = (pos as u32) & (block_size - 1);
        size = size.min((block_size - offset_in_block) as usize);
        let data = &mut buf[..size];

        if block_sect_index == UNUSED_BLOCK {
            return match self.parent.as_deref() {
                Some(p) => p.read_virt(pos, data),
                None => {
                    data.fill(0);
                    Ok(size)
                }
            };
        }

        let new_pos = (block_sect_index as u64) << SECTOR_SIZE_LOG;
        let mut bm = self.bitmap.lock().unwrap_or_else(|e| e.into_inner());
        let bm_size = self.dyn_h.num_bitmap_bytes() as usize;
        if bm.1.len() != bm_size {
            bm.1 = vec![0u8; bm_size];
            bm.0 = UNUSED_BLOCK;
        }
        if bm.0 != block_index {
            bm.0 = UNUSED_BLOCK;
            self.read_phy(new_pos, &mut bm.1)?;
            bm.0 = block_index;
        }
        self.read_phy(new_pos + bm_size as u64 + offset_in_block as u64, data)?;
        let mut rem = size;
        let mut done = 0usize;
        while rem != 0 {
            let cur = ((0x200 - (offset_in_block & 0x1FF)) as usize).min(rem);
            let bmi = offset_in_block >> SECTOR_SIZE_LOG;
            if (bm.1[(bmi >> 3) as usize] >> (7 ^ (bmi & 7))) & 1 == 0 {
                match self.parent.as_deref() {
                    Some(p) => {
                        // InStream_SeekSet + ReadStream_FALSE
                        let mut got = 0usize;
                        while got < cur {
                            let n = p.read_virt(pos + (done + got) as u64, &mut data[done + got..done + cur])?;
                            if n == 0 {
                                return Err(data_err());
                            }
                            got += n;
                        }
                    }
                    None => {
                        if data[done..done + cur].iter().any(|&b| b != 0) {
                            return Err(data_err());
                        }
                    }
                }
            }
            offset_in_block += cur as u32;
            done += cur;
            rem -= cur;
        }
        Ok(done)
    }
}

/// The virtual disk of a dynamic / differencing chain.
struct VhdStream(Arc<VhdLevel>);

impl ImgRead for VhdStream {
    fn read_img(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read_virt(pos, buf)
    }
    fn img_size(&self) -> u64 {
        self.0.footer.current_size
    }
}

// VHD start time: 2000-01-01
const VHD_TIME_START_VALUE: u64 = 3600 * 24 * (399 * 365 + 24 * 4);

/// VhdTimeToFileTime: VHD time -> FILETIME, then LocalFileTimeToFileTime (POSIX 7-Zip uses the
/// current UTC bias).
fn vhd_time_to_file_time(vhd_time: u32) -> PropValue {
    let v = (VHD_TIME_START_VALUE + vhd_time as u64) * 10_000_000;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let bias = -sz_core::time::local_offset_secs(now);
    let utc = (v as i64).wrapping_add(bias * 10_000_000) as u64;
    PropValue::Time(FileTime::new(utc))
}

/// DecodeString.
fn decode_string(mut val: u32) -> String {
    let mut s = String::new();
    loop {
        let b = val as u8;
        if !(0x20..=0x7F).contains(&b) {
            break;
        }
        s.push(b as char);
        val >>= 8;
        if val == 0 {
            break;
        }
    }
    s
}

const ITEM_PROPS: &[PropId] = &[PropId::Size, PropId::PackSize, PropId::CTime];

/// kArcProps in 7-Zip's order, with the user-defined (kpidUserDefined + n) entries.
const ARC_LAYOUT: &[PropSlot] = &[
    PropSlot::Std(PropId::Offset),
    PropSlot::Std(PropId::CTime),
    PropSlot::Std(PropId::ClusterSize),
    PropSlot::Std(PropId::Method),
    PropSlot::Std(PropId::NumVolumes),
    PropSlot::Std(PropId::TotalPhySize),
    PropSlot::User("Parent"),
    PropSlot::Std(PropId::CreatorApp),
    PropSlot::Std(PropId::HostOS),
    PropSlot::User("Saved State"),
    PropSlot::Std(PropId::Id),
];

/// kArcProps without the handler-defined "Parent" (kpidUserDefined) and "Saved State"
/// (kpidUserDefined + 1) properties, which `PropId` can't express; see
/// [`VhdHandler::parent_property`] / [`VhdHandler::saved_state`].
const ARC_PROPS: &[PropId] = &[
    PropId::Offset,
    PropId::CTime,
    PropId::ClusterSize,
    PropId::Method,
    PropId::NumVolumes,
    PropId::TotalPhySize,
    PropId::CreatorApp,
    PropId::HostOS,
    PropId::Id,
];

/// NArchive::NVhd::CHandler.
#[derive(Default)]
pub struct VhdHandler {
    top: Option<Arc<VhdLevel>>,
    num_levels: u32,
    img_ext: Option<&'static str>,
    flags: Arc<ImgStreamFlags>,
}

impl VhdHandler {
    pub fn new() -> Self {
        Self::default()
    }

    /// "Parent" archive property (kpidUserDefined in 7-Zip).
    pub fn parent_property(&self) -> Option<String> {
        let top = self.top.as_deref()?;
        if !top.need_parent() {
            return None;
        }
        let mut res = String::new();
        let mut p = Some(top);
        while let Some(q) = p {
            if !q.need_parent() {
                break;
            }
            if !res.is_empty() {
                res.push_str(" -> ");
            }
            // (7-Zip checks `Dyn.RelativeNameWasUsed` of the top handler for every level)
            let (main, another) = if top.dyn_h.relative_name_was_used {
                (&q.dyn_h.relative_parent_name_from_locator, &q.dyn_h.parent_name)
            } else {
                (&q.dyn_h.parent_name, &q.dyn_h.relative_parent_name_from_locator)
            };
            res.push_str(main);
            if main != another && !another.is_empty() {
                res.push_str(" (");
                res.push_str(another);
                res.push(')');
            }
            p = q.parent.as_deref();
        }
        Some(res)
    }

    /// "Saved State" archive property (kpidUserDefined + 1 in 7-Zip).
    pub fn saved_state(&self) -> Option<bool> {
        self.top.as_ref().map(|t| t.footer.saved_state != 0)
    }

    /// Open2: opens the chain of parents.
    fn open2(&mut self, stream: InStreamRef, cb: &dyn OpenCallback) -> Result<()> {
        // levels[0] is this handler; each next one is the parent of the previous.
        let mut levels: Vec<VhdLevel> = Vec::new();
        let mut names: Vec<String> = Vec::new();
        let mut next_stream = stream;
        let mut name: Option<String> = None;
        let mut message: Option<&str> = None;
        let mut is_cyclic = false;
        let mut num_levels = 0u32;

        loop {
            let mut handler = VhdLevel::new(next_stream.clone());
            let res = handler.open3();
            if let Err(e) = res {
                if levels.is_empty() {
                    return Err(e);
                }
                message = Some("Parent volume parsing error");
                break;
            }
            if let Some(child) = levels.last()
                && child.dyn_h.parent_id != handler.footer.id
            {
                message = Some("Different ID in parent volume");
                break;
            }
            num_levels += 1;

            if handler.footer.disk_type != DISK_TYPE_DIFF {
                levels.push(handler);
                break;
            }

            let mut use_relative = true;
            let mut cur_name = handler.dyn_h.relative_parent_name_from_locator.clone();
            if cur_name.is_empty() {
                use_relative = false;
                cur_name = handler.dyn_h.parent_name.clone();
            }
            handler.dyn_h.relative_name_was_used = use_relative;
            name = Some(cur_name.clone());

            if num_levels >= 1 << 8 {
                levels.push(handler);
                message = Some("Too many parent volumes");
                break;
            }

            if names.iter().any(|n| n.to_lowercase() == cur_name.to_lowercase()) {
                levels.push(handler);
                is_cyclic = true;
                break;
            }

            // we convert Windows backslashes to OS path separators.
            let conv = cur_name.replace('\\', "/");
            name = Some(conv.clone());
            let mut ns = cb.volume_stream(&conv);
            let mut used_name = conv;

            if ns.is_none()
                && use_relative
                && !handler.dyn_h.parent_name.is_empty()
                && handler.dyn_h.parent_name != handler.dyn_h.relative_parent_name_from_locator
            {
                let pn = handler.dyn_h.parent_name.clone();
                if names.iter().any(|n| n.to_lowercase() == pn.to_lowercase()) {
                    levels.push(handler);
                    is_cyclic = true;
                    break;
                }
                let conv2 = pn.replace('\\', "/");
                ns = cb.volume_stream(&conv2);
                if ns.is_some() {
                    used_name = pn.clone();
                    name = Some(pn);
                    handler.dyn_h.relative_name_was_used = false;
                }
            }

            let Some(s) = ns else {
                levels.push(handler);
                message = Some("Missing volume");
                break;
            };
            names.push(used_name);
            levels.push(handler);
            next_stream = s;
        }

        if is_cyclic {
            message = Some("cyclic chain to parent volume");
        }
        if let Some(m) = message {
            levels[0].add_error_message(m, name.as_deref());
        }

        // Link the chain: parent of levels[i] is levels[i + 1].
        let mut parent: Option<Box<VhdLevel>> = None;
        while levels.len() > 1 {
            let mut l = levels.pop().unwrap();
            l.parent = parent.take();
            parent = Some(Box::new(l));
        }
        let mut top = levels.pop().unwrap();
        top.parent = parent;
        self.top = Some(Arc::new(top));
        self.num_levels = num_levels;
        Ok(())
    }

    /// GetStream: `None` = S_FALSE.
    fn get_stream(&self) -> Option<InStreamRef> {
        let top = self.top.as_ref()?;
        if top.footer.is_fixed() {
            return Some(Arc::new(SubInStream::new(top.stream.clone(), top.start_offset, top.footer.current_size)));
        }
        if !top.are_parents_ok() {
            return None;
        }
        Some(Arc::new(ImgStream(VhdStream(top.clone()))))
    }
}

impl InArchive for VhdHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        self.open2(stream, cb)?;
        if let Some(s) = self.get_stream() {
            self.img_ext = get_img_ext(s.as_ref());
        }
        Ok(())
    }

    fn close(&mut self) {
        self.top = None;
        self.num_levels = 0;
        self.img_ext = None;
        self.flags.clear();
    }

    fn num_items(&self) -> u32 {
        1
    }

    fn item_property(&self, _index: u32, prop: PropId) -> Result<PropValue> {
        let Some(top) = self.top.as_deref() else {
            return Ok(PropValue::Empty);
        };
        Ok(match prop {
            PropId::Size => PropValue::U64(top.footer.current_size),
            PropId::PackSize => PropValue::U64(top.pack_size()),
            PropId::CTime => vhd_time_to_file_time(top.footer.ctime),
            PropId::Extension => PropValue::Str(self.img_ext.unwrap_or("img").to_string()),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        let Some(top) = self.top.as_deref() else {
            return Ok(PropValue::Empty);
        };
        Ok(match prop {
            PropId::MainSubfile => PropValue::U32(0),
            PropId::CTime => vhd_time_to_file_time(top.footer.ctime),
            PropId::ClusterSize if top.there_is_dynamic() => PropValue::U32(1u32 << top.dyn_h.block_size_log),
            PropId::ShortComment | PropId::Method => {
                let mut s = String::new();
                top.footer.add_type_string(&mut s);
                if top.need_parent() {
                    s.push_str(" -> ");
                    let mut p = Some(top);
                    while let Some(q) = p {
                        if !q.need_parent() {
                            break;
                        }
                        p = q.parent.as_deref();
                    }
                    match p {
                        Some(q) => q.footer.add_type_string(&mut s),
                        None => s.push('?'),
                    }
                }
                PropValue::Str(s)
            }
            PropId::CreatorApp => {
                let s = decode_string(top.footer.creator_app);
                let mut res = s.trim_end().to_string();
                res.push(' ');
                res.push_str(&format!("{}.{}", top.footer.creator_version >> 16, top.footer.creator_version & 0xFFFF));
                PropValue::Str(res)
            }
            PropId::HostOS => {
                if top.footer.creator_host_os == 0x6B32_6957 {
                    PropValue::Str("Windows".into())
                } else {
                    PropValue::Str(decode_string(top.footer.creator_host_os))
                }
            }
            PropId::Id => PropValue::Str(top.footer.id.iter().map(|b| format!("{b:02X}")).collect()),
            PropId::Offset => PropValue::U64(top.start_offset),
            PropId::PhySize => PropValue::U64(top.phy_size),
            PropId::TotalPhySize => {
                let mut sum = 0u64;
                let mut p = Some(top);
                while let Some(q) = p {
                    sum += q.phy_size;
                    p = q.parent.as_deref();
                }
                PropValue::U64(sum)
            }
            PropId::NumVolumes if self.num_levels != 1 => PropValue::U32(self.num_levels),
            PropId::Error if !top.error_message.is_empty() => PropValue::Str(top.error_message.clone()),
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        ITEM_PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        ARC_PROPS
    }

    /// kArcProps user-defined entries, in order: "Parent", "Saved State".
    fn user_archive_props(&self) -> Vec<(&'static str, PropValue)> {
        vec![("Parent", self.parent_property().into()), ("Saved State", self.saved_state().into())]
    }

    fn archive_prop_layout(&self) -> Vec<PropSlot> {
        ARC_LAYOUT.to_vec()
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let size = self.top.as_ref().map(|t| t.footer.current_size).unwrap_or(0);
        img_extract(Ok(self.get_stream()), size, &self.flags, indices, test, cb)
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        if index != 0 {
            return Ok(None);
        }
        Ok(self.get_stream())
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(VhdHandler::new())
}

/// REGISTER_ARC_I("VHD", "vhd", NULL, 0xDC, kSignature, 0, NArcInfoFlags::kUseGlobalOffset, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "VHD",
        ext: "vhd",
        add_ext: "",
        id: 0xDC,
        signatures: &[&SIGNATURE],
        signature_offset: 0,
        flags: sz_core::registry::arc_flags::USE_GLOBAL_OFFSET,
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
    fn strings() {
        assert_eq!(decode_string(u32::from_le_bytes(*b"vpc ")), "vpc ");
        assert_eq!(decode_string(u32::from_le_bytes(*b"ab\0\0")), "ab");
        assert_eq!(decode_string(0), "");
    }
    #[test]
    fn bitmap_bytes() {
        let d = DynHeader { block_size_log: 21, ..Default::default() };
        assert_eq!(d.num_bitmap_bytes(), 512);
    }
}
