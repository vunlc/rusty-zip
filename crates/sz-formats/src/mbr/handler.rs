//! Port of 7z2606-src/CPP/7zip/Archive/MbrHandler.cpp (CHandler : CHandlerCont).

use super::handler_cont::{cont_extract, cont_get_stream};
use sz_core::util::get_u32;
use sz_core::{
    ExtractCallback, InArchive, InStream, InStreamRef, IsArcResult, OpResult, OpenCallback, PropId, PropSlot, PropValue, Result, SzError,
};

#[derive(Debug, Clone, Copy, Default)]
struct Chs {
    head: u8,
    sect_cyl: u8,
    cyl8: u8,
}

impl Chs {
    fn get_sector(&self) -> u32 {
        (self.sect_cyl & 0x3F) as u32
    }
    fn get_cyl(&self) -> u32 {
        ((self.sect_cyl as u32) >> 6 << 8) | self.cyl8 as u32
    }
    fn parse(p: &[u8]) -> Chs {
        Chs { head: p[0], sect_cyl: p[1], cyl8: p[2] }
    }
    fn check(&self) -> bool {
        if (self.head | self.sect_cyl | self.cyl8) == 0 {
            return true;
        }
        self.get_sector() > 0
    }
    fn to_prop_string(self) -> String {
        format!("{}-{}-{}", self.get_cyl(), self.head, self.get_sector())
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Partition {
    status: u8,
    begin_chs: Chs,
    ty: u8,
    end_chs: Chs,
    lba: u32,
    num_blocks: u32,
}

impl Partition {
    fn is_empty(&self) -> bool {
        self.ty == 0
    }
    fn is_extended(&self) -> bool {
        self.ty == 5 || self.ty == 0xF
    }
    fn get_limit(&self) -> u32 {
        self.lba.wrapping_add(self.num_blocks)
    }
    fn get_pos(&self, sector_size_log: u32) -> u64 {
        (self.lba as u64) << sector_size_log
    }
    fn get_size(&self, sector_size_log: u32) -> u64 {
        (self.num_blocks as u64) << sector_size_log
    }
    fn check_lba_limits(&self) -> bool {
        u32::MAX - self.lba >= self.num_blocks
    }
    /// Returns `None` if the entry is invalid (Parse() == false).
    fn parse(p: &[u8]) -> Option<Partition> {
        let part = Partition {
            status: p[0],
            begin_chs: Chs::parse(&p[1..]),
            ty: p[4],
            end_chs: Chs::parse(&p[5..]),
            lba: get_u32(p, 8),
            num_blocks: get_u32(p, 12),
        };
        if part.ty == 0 {
            return Some(part);
        }
        if part.status != 0 && part.status != 0x80 {
            return None;
        }
        (part.begin_chs.check() && part.end_chs.check() && part.num_blocks > 0 && part.check_lba_limits()).then_some(part)
    }
}

struct PartType {
    id: u32,
    ext: Option<&'static str>,
    name: &'static str,
}

const FAT: Option<&str> = Some("fat");
const TYPE_WINDOWS_NTFS: u8 = 7;

const PART_TYPES: &[PartType] = &[
    PartType { id: 0x01, ext: FAT, name: "FAT12" },
    PartType { id: 0x04, ext: FAT, name: "FAT16 DOS 3.0+" },
    PartType { id: 0x05, ext: None, name: "Extended" },
    PartType { id: 0x06, ext: FAT, name: "FAT16 DOS 3.31+" },
    PartType { id: 0x07, ext: Some("ntfs"), name: "NTFS" },
    PartType { id: 0x0B, ext: FAT, name: "FAT32" },
    PartType { id: 0x0C, ext: FAT, name: "FAT32-LBA" },
    PartType { id: 0x0E, ext: FAT, name: "FAT16-LBA" },
    PartType { id: 0x0F, ext: None, name: "Extended-LBA" },
    PartType { id: 0x11, ext: FAT, name: "FAT12-Hidden" },
    PartType { id: 0x14, ext: FAT, name: "FAT16-Hidden < 32 MB" },
    PartType { id: 0x16, ext: FAT, name: "FAT16-Hidden >= 32 MB" },
    PartType { id: 0x1B, ext: FAT, name: "FAT32-Hidden" },
    PartType { id: 0x1C, ext: FAT, name: "FAT32-LBA-Hidden" },
    PartType { id: 0x1E, ext: FAT, name: "FAT16-LBA-WIN95-Hidden" },
    PartType { id: 0x27, ext: Some("ntfs"), name: "NTFS-WinRE" },
    PartType { id: 0x82, ext: None, name: "Solaris x86 / Linux swap" },
    PartType { id: 0x83, ext: None, name: "Linux" },
    PartType { id: 0x8E, ext: Some("lvm"), name: "Linux LVM" },
    PartType { id: 0xA5, ext: None, name: "BSD slice" },
    PartType { id: 0xBE, ext: None, name: "Solaris 8 boot" },
    PartType { id: 0xBF, ext: None, name: "New Solaris x86" },
    PartType { id: 0xC2, ext: None, name: "Linux-Hidden" },
    PartType { id: 0xC3, ext: None, name: "Linux swap-Hidden" },
    PartType { id: 0xEE, ext: None, name: "GPT" },
    PartType { id: 0xEE, ext: None, name: "EFI" },
];

fn find_part_type(ty: u32) -> Option<&'static PartType> {
    PART_TYPES.iter().find(|t| t.id == ty)
}

#[derive(Debug, Clone, Default)]
struct Item {
    is_real: bool,
    is_prim: bool,
    was_parsed: bool,
    file_system: Option<&'static str>,
    size: u64,
    part: Partition,
}

const NTFS_SIGNATURE: &[u8; 9] = b"NTFS    \0";

fn is_ntfs(p: &[u8]) -> bool {
    if p[0x1FE] != 0x55 || p[0x1FF] != 0xAA {
        return false;
    }
    match p[0] {
        0xE9 => {}
        0xEB => {
            if p[2] != 0x90 {
                return false;
            }
        }
        _ => return false,
    }
    &p[3..12] == NTFS_SIGNATURE
}

fn is_exfat(p: &[u8]) -> bool {
    if p[0x1FE] != 0x55 || p[0x1FF] != 0xAA {
        return false;
    }
    if p[0] != 0xEB || p[1] != 0x76 || p[2] != 0x90 {
        return false;
    }
    &p[3..11] == b"EXFAT   "
}

const UDF_START_POS: usize = 0x8000;
const UDF_SIGNATURE: [u8; 8] = [0, b'B', b'E', b'A', b'0', b'1', 1, 0];

/// `GetFileSystem(stream at pos, partitionSize)`: detects NTFS / exFAT / FAT / UDF.
pub fn get_file_system(stream: &dyn InStream, pos: u64, partition_size: u64) -> Option<&'static str> {
    const HEADER_SIZE: usize = 1 << 9;
    if partition_size < HEADER_SIZE as u64 {
        return None;
    }
    let mut buf = [0u8; HEADER_SIZE];
    stream.read_exact_at(pos, &mut buf).ok()?;
    if is_ntfs(&buf) {
        return Some("NTFS");
    }
    if is_exfat(&buf) {
        return Some("exFAT");
    }
    // `if (NFat::IsArc_Fat(buf, kHeaderSize))`: any non-zero k_IsArc_Res counts.
    if crate::fat::is_arc_fat(&buf) != IsArcResult::No {
        return Some("FAT");
    }
    const HEADER_SIZE2: usize = UDF_START_POS + (1 << 9);
    if partition_size >= HEADER_SIZE2 as u64 && buf.iter().all(|&b| b == 0) {
        let mut buffer = vec![0u8; HEADER_SIZE2];
        if stream.read_exact_at(pos + HEADER_SIZE as u64, &mut buffer[HEADER_SIZE..]).is_ok()
            && buffer[UDF_START_POS..UDF_START_POS + 8] == UDF_SIGNATURE
        {
            return Some("UDF");
        }
    }
    None
}

/// kProps (handler-defined Primary / Begin CHS / End CHS are in [`MbrHandler::extra_item_props`]).
const PROPS: &[PropId] = &[PropId::Path, PropId::Size, PropId::FileSystem, PropId::Offset];
const ARC_PROPS: &[PropId] = &[PropId::SectorSize, PropId::Id];

/// Names of the handler-defined item properties (kpidUserDefined + 0..2).
pub const EXTRA_PROP_NAMES: [&str; 3] = ["Primary", "Begin CHS", "End CHS"];

/// MBR partition table handler.
#[derive(Default)]
pub struct MbrHandler {
    items: Vec<Item>,
    total_size: u64,
    signature: u32,
    sector_size_log: u32,
    stream: Option<InStreamRef>,
}

/// S_FALSE inside ReadTables.
struct NotArc;

impl MbrHandler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Handler-defined item properties (kpidPrimary, kpidBegChs, kpidEndChs) as
    /// `(name, value)` pairs in kProps order, the way `7zz l -slt` prints them (empty values
    /// for the non-partition items).
    pub fn extra_item_props(&self, index: u32) -> Vec<(&'static str, PropValue)> {
        let Some(item) = self.items.get(index as usize) else { return Vec::new() };
        if !item.is_real {
            return EXTRA_PROP_NAMES.iter().map(|&n| (n, PropValue::Empty)).collect();
        }
        vec![
            (EXTRA_PROP_NAMES[0], PropValue::Bool(item.is_prim)),
            (EXTRA_PROP_NAMES[1], PropValue::Str(item.part.begin_chs.to_prop_string())),
            (EXTRA_PROP_NAMES[2], PropValue::Str(item.part.end_chs.to_prop_string())),
        ]
    }

    fn extract_info(&self, index: u32) -> (OpResult, u64, u64) {
        let item = &self.items[index as usize];
        (OpResult::Ok, item.part.get_pos(self.sector_size_log), item.size)
    }

    fn read_tables(&mut self, stream: &dyn InStream, base_lba: u32, lba: u32, level: u32) -> std::result::Result<(), NotArc> {
        if level >= 128 || self.items.len() >= 128 {
            return Err(NotArc);
        }
        const NUM_HEADER_PARTS: usize = 4;
        let mut parts = [Partition::default(); NUM_HEADER_PARTS];
        if level == 0 {
            self.sector_size_log = 9;
        }
        let sector_size = 1u32 << self.sector_size_log;
        let mut buf_size = sector_size as usize;
        if level == 0 && self.total_size >= (1 << 12) {
            buf_size = 1 << 12;
        }
        {
            let mut buf = vec![0u8; buf_size];
            let new_pos = (lba as u64) << self.sector_size_log;
            if new_pos + buf_size as u64 > self.total_size {
                return Err(NotArc);
            }
            stream.read_exact_at(new_pos, &mut buf).map_err(|_| NotArc)?;
            if buf[0x1FE] != 0x55 || buf[0x1FF] != 0xAA {
                return Err(NotArc);
            }
            if level == 0 {
                self.signature = get_u32(&buf, 0x1B8);
            }
            for (i, p) in parts.iter_mut().enumerate() {
                *p = Partition::parse(&buf[0x1BE + 16 * i..]).ok_or(NotArc)?;
            }
        }

        // 23.02: try to detect 4kn format (4 KB sectors)
        if level == 0 && buf_size >= (1 << 12) {
            let mut last_lim = 0u32;
            let mut first_lba = 0u32;
            let mut num_blocks = 0u32;
            for part in &parts {
                if part.is_empty() {
                    continue;
                }
                if first_lba == 0 && part.num_blocks != 0 {
                    first_lba = part.lba;
                    num_blocks = part.num_blocks;
                }
                let new_lim = part.get_limit();
                if new_lim < last_lim {
                    return Err(NotArc);
                }
                last_lim = new_lim;
            }
            if last_lim != 0 {
                let lim12 = (last_lim as u64) << 12;
                if lim12 <= self.total_size && get_file_system(stream, (first_lba as u64) << 12, (num_blocks as u64) << 12).is_some() {
                    self.sector_size_log = 12;
                }
            }
        }

        let mut lim_lba = lba.wrapping_add(1);
        if lim_lba == 0 {
            return Err(NotArc);
        }

        for part in parts.iter_mut() {
            if part.is_empty() {
                continue;
            }
            let num_items = self.items.len();
            let mut new_lba = lba.wrapping_add(part.lba);
            if part.is_extended() {
                new_lba = base_lba.wrapping_add(part.lba);
                if new_lba < lim_lba {
                    return Err(NotArc);
                }
                // S_FALSE from the nested table is ignored.
                let _ = self.read_tables(stream, if level < 1 { new_lba } else { base_lba }, new_lba, level + 1);
            }
            if new_lba < lim_lba {
                return Err(NotArc);
            }
            part.lba = new_lba;
            if !part.check_lba_limits() {
                return Err(NotArc);
            }
            let mut n = Item { part: *part, ..Default::default() };
            let mut add_item = false;
            if num_items == self.items.len() {
                n.is_prim = level == 0;
                n.is_real = true;
                add_item = true;
            } else {
                let back_limit = self.items.last().unwrap().part.get_limit();
                let part_limit = part.get_limit();
                if back_limit < part_limit {
                    n.is_real = false;
                    n.part.lba = back_limit;
                    n.part.num_blocks = part_limit - back_limit;
                    add_item = true;
                }
            }
            if add_item {
                if n.part.get_limit() < lim_lba {
                    return Err(NotArc);
                }
                lim_lba = n.part.get_limit();
                n.size = n.part.get_size(self.sector_size_log);
                self.items.push(n);
            }
        }
        Ok(())
    }
}

impl InArchive for MbrHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, _cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        self.total_size = stream.size()?;
        if self.read_tables(stream.as_ref(), 0, 0, 0).is_err() || self.items.is_empty() {
            self.close();
            return Err(SzError::NotArchive);
        }
        let lba_limit = self.items.last().unwrap().part.get_limit();
        let lim = (lba_limit as u64) << self.sector_size_log;
        if lim < self.total_size {
            let mut n = Item::default();
            n.part.lba = lba_limit;
            n.size = self.total_size - lim;
            n.is_real = false;
            self.items.push(n);
        }
        let ssl = self.sector_size_log;
        for item in &mut self.items {
            if item.part.ty != TYPE_WINDOWS_NTFS {
                continue;
            }
            item.file_system = get_file_system(stream.as_ref(), item.part.get_pos(ssl), item.size);
            item.was_parsed = true;
        }
        self.stream = Some(stream);
        Ok(())
    }

    fn close(&mut self) {
        self.total_size = 0;
        self.items.clear();
        self.stream = None;
    }

    fn num_items(&self) -> u32 {
        self.items.len() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let Some(item) = self.items.get(index as usize) else { return Ok(PropValue::Empty) };
        let part = &item.part;
        Ok(match prop {
            PropId::Path => {
                let mut s = index.to_string();
                if item.is_real {
                    s.push('.');
                    let mut ext = None;
                    if let Some(fs) = item.file_system {
                        ext = Some("");
                        s.push_str(&fs.to_ascii_lowercase());
                    } else if !item.was_parsed
                        && let Some(t) = find_part_type(part.ty as u32)
                    {
                        ext = t.ext;
                    }
                    s.push_str(ext.unwrap_or("img"));
                }
                PropValue::Str(s)
            }
            PropId::FileSystem => {
                if !item.is_real {
                    return Ok(PropValue::Empty);
                }
                let mut res = part.ty.to_string();
                if let Some(fs) = item.file_system {
                    res = fs.to_string();
                } else if !item.was_parsed
                    && let Some(t) = find_part_type(part.ty as u32)
                {
                    res = t.name.to_string();
                }
                PropValue::Str(res)
            }
            PropId::Size | PropId::PackSize => PropValue::U64(item.size),
            PropId::Offset => PropValue::U64(part.get_pos(self.sector_size_log)),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::MainSubfile => {
                let mut main: Option<usize> = None;
                for (i, it) in self.items.iter().enumerate() {
                    if it.is_real {
                        if main.is_some() {
                            main = None;
                            break;
                        }
                        main = Some(i);
                    }
                }
                main.map(|m| PropValue::U32(m as u32)).unwrap_or_default()
            }
            PropId::PhySize => PropValue::U64(self.total_size),
            PropId::SectorSize => PropValue::U32(1 << self.sector_size_log),
            PropId::Id => PropValue::U32(self.signature),
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        ARC_PROPS
    }

    fn user_item_props(&self, index: u32) -> Vec<(&'static str, PropValue)> {
        self.extra_item_props(index)
    }

    fn item_prop_layout(&self) -> Vec<PropSlot> {
        PROPS.iter().map(|&p| PropSlot::Std(p)).chain(EXTRA_PROP_NAMES.iter().map(|&n| PropSlot::User(n))).collect()
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let Some(stream) = self.stream.clone() else { return Ok(()) };
        cont_extract(&stream, self.num_items(), indices, test, cb, &|i| self.extract_info(i))
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        let Some(stream) = self.stream.as_ref() else { return Ok(None) };
        if index as usize >= self.items.len() {
            return Ok(None);
        }
        cont_get_stream(stream, self.extract_info(index))
    }
}
