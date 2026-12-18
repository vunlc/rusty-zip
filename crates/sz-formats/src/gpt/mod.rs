//! Port of 7z2606-src/CPP/7zip/Archive/GptHandler.cpp (GUID Partition Table, CHandlerCont).

use crate::mbr::get_file_system;
use crate::mbr::handler_cont::{cont_extract, cont_get_stream, read_zero_tail};
use sz_core::stream::InStreamReader;
use sz_core::util::{get_u16, get_u32, get_u64};
use sz_core::{ArcInfo, ExtractCallback, InArchive, InStreamRef, OpResult, OpenCallback, PropId, PropValue, Result, SzError};

/// k_Signature ("EFI PART", revision 1.0).
pub const SIGNATURE: [u8; 12] = *b"EFI PART\x00\x00\x01\x00";

/// g_PartitionFlags.
const PARTITION_FLAGS: &[(u32, &str)] =
    &[(0, "Sys"), (1, "Ignore"), (2, "Legacy"), (60, "Win-Read-only"), (62, "Win-Hidden"), (63, "Win-Not-Automount")];

const NAME_LEN: usize = 36;

#[derive(Clone)]
struct Partition {
    ty: [u8; 16],
    id: [u8; 16],
    first_lba: u64,
    last_lba: u64,
    flags: u64,
    /// Detected later.
    ext: Option<&'static str>,
    name: [u8; NAME_LEN * 2],
}

impl Partition {
    fn is_unused(&self) -> bool {
        self.ty.iter().all(|&b| b == 0)
    }
    fn get_size(&self, ssl: u32) -> u64 {
        (self.last_lba - self.first_lba + 1) << ssl
    }
    fn get_pos(&self, ssl: u32) -> u64 {
        self.first_lba << ssl
    }
    fn get_end(&self, ssl: u32) -> u64 {
        (self.last_lba + 1) << ssl
    }
    fn parse(p: &[u8]) -> Partition {
        Partition {
            ty: p[0..16].try_into().unwrap(),
            id: p[16..32].try_into().unwrap(),
            first_lba: get_u64(p, 32),
            last_lba: get_u64(p, 40),
            flags: get_u64(p, 48),
            ext: None,
            name: p[56..56 + NAME_LEN * 2].try_into().unwrap(),
        }
    }
}

struct PartType {
    id: u32,
    ext: Option<&'static str>,
    ty: &'static str,
}

const PART_TYPES: &[PartType] = &[
    PartType { id: 0x21686148, ext: None, ty: "BIOS Boot" },
    PartType { id: 0xC12A7328, ext: None, ty: "EFI System" },
    PartType { id: 0x024DEE41, ext: None, ty: "MBR" },
    PartType { id: 0xE3C9E316, ext: None, ty: "Windows MSR" },
    PartType { id: 0xEBD0A0A2, ext: None, ty: "Windows BDP" },
    PartType { id: 0x5808C8AA, ext: None, ty: "Windows LDM Metadata" },
    PartType { id: 0xAF9B60A0, ext: None, ty: "Windows LDM Data" },
    PartType { id: 0xDE94BBA4, ext: None, ty: "Windows Recovery" },
    PartType { id: 0x0FC63DAF, ext: None, ty: "Linux Data" },
    PartType { id: 0x0657FD6D, ext: None, ty: "Linux Swap" },
    PartType { id: 0x44479540, ext: None, ty: "Linux root (x86)" },
    PartType { id: 0x4F68BCE3, ext: None, ty: "Linux root (x86-64)" },
    PartType { id: 0x69DAD710, ext: None, ty: "Linux root (ARM)" },
    PartType { id: 0xB921B045, ext: None, ty: "Linux root (ARM64)" },
    PartType { id: 0x993D8D3D, ext: None, ty: "Linux root (IA-64)" },
    PartType { id: 0x83BD6B9D, ext: None, ty: "FreeBSD Boot" },
    PartType { id: 0x516E7CB4, ext: None, ty: "FreeBSD Data" },
    PartType { id: 0x516E7CB5, ext: None, ty: "FreeBSD Swap" },
    PartType { id: 0x516E7CB6, ext: Some("ufs"), ty: "FreeBSD UFS" },
    PartType { id: 0x516E7CB8, ext: None, ty: "FreeBSD Vinum" },
    PartType { id: 0x516E7CB8, ext: Some("zfs"), ty: "FreeBSD ZFS" },
    PartType { id: 0x48465300, ext: Some("hfsx"), ty: "HFS+" },
    PartType { id: 0x7C3457EF, ext: Some("apfs"), ty: "APFS" },
];

fn find_part_type(guid: &[u8]) -> Option<&'static PartType> {
    let val = get_u32(guid, 0);
    PART_TYPES.iter().find(|t| t.id == val)
}

/// RawLeGuidToString (upper-case hex, no braces).
pub fn raw_le_guid_to_string(g: &[u8]) -> String {
    const POS: [usize; 16] = [6, 4, 2, 0, 11, 9, 16, 14, 19, 21, 24, 26, 28, 30, 32, 34];
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut s = [b'-'; 36];
    for i in 0..16 {
        let p = POS[i];
        s[p] = HEX[(g[i] >> 4) as usize];
        s[p + 1] = HEX[(g[i] & 0xF) as usize];
    }
    String::from_utf8(s.to_vec()).unwrap()
}

/// Flags64ToString.
fn flags64_to_string(pairs: &[(u32, &str)], mut flags: u64) -> String {
    let mut s = String::new();
    for &(bit, name) in pairs {
        let flag = 1u64 << bit;
        if flags & flag != 0 && !name.is_empty() {
            if !s.is_empty() {
                s.push(' ');
            }
            s.push_str(name);
        }
        flags &= !flag;
    }
    if flags != 0 {
        if !s.is_empty() {
            s.push(' ');
        }
        s.push_str(&format!("0x{flags:X}"));
    }
    s
}

const PROPS: &[PropId] = &[PropId::Path, PropId::Size, PropId::FileSystem, PropId::Characts, PropId::Offset, PropId::Id];
const ARC_PROPS: &[PropId] = &[PropId::SectorSize, PropId::Id];

/// GPT handler.
#[derive(Default)]
pub struct GptHandler {
    items: Vec<Partition>,
    total_size: u64,
    sector_size_log: u32,
    guid: [u8; 16],
    stream: Option<InStreamRef>,
}

impl GptHandler {
    pub fn new() -> Self {
        Self::default()
    }

    fn extract_info(&self, index: u32) -> (OpResult, u64, u64) {
        let item = &self.items[index as usize];
        (OpResult::Ok, item.get_pos(self.sector_size_log), item.get_size(self.sector_size_log))
    }

    fn open2(&mut self, stream: &InStreamRef) -> Result<()> {
        const BUF_SIZE: usize = 2 << 12;
        let mut buffer = vec![0u8; BUF_SIZE];
        stream.read_exact_at(0, &mut buffer).map_err(|_| SzError::NotArchive)?;
        if buffer[0x1FE] != 0x55 || buffer[0x1FF] != 0xAA {
            return Err(SzError::NotArchive);
        }
        let mut ssl = 9u32;
        loop {
            if ssl > 12 {
                return Err(SzError::NotArchive);
            }
            let off = 1usize << ssl;
            if buffer[off..off + SIGNATURE.len()] == SIGNATURE {
                break;
            }
            ssl += 3;
        }
        self.sector_size_log = ssl;
        let sector_size = 1u32 << ssl;
        let hdr_off = sector_size as usize;
        {
            let header_size = get_u32(&buffer, hdr_off + 12);
            if header_size > sector_size {
                return Err(SzError::NotArchive);
            }
            let crc = get_u32(&buffer, hdr_off + 0x10);
            buffer[hdr_off + 0x10..hdr_off + 0x14].fill(0);
            if crate::common::crc::crc32(&buffer[hdr_off..hdr_off + header_size as usize]) != crc {
                return Err(SzError::NotArchive);
            }
        }
        let buf = &buffer[hdr_off..];
        let cur_lba = get_u64(buf, 0x18);
        if cur_lba != 1 {
            return Err(SzError::NotArchive);
        }
        let backup_lba = get_u64(buf, 0x20);
        self.guid.copy_from_slice(&buf[0x38..0x48]);
        let table_lba = get_u64(buf, 0x48);
        if table_lba < 2 || (table_lba >> (63 - ssl)) != 0 {
            return Err(SzError::NotArchive);
        }
        let num_entries = get_u32(buf, 0x50);
        if num_entries > (1 << 16) {
            return Err(SzError::NotArchive);
        }
        let entry_size = get_u32(buf, 0x54);
        if !(128..=(1 << 12)).contains(&entry_size) {
            return Err(SzError::NotArchive);
        }
        let entries_crc = get_u32(buf, 0x58);

        let table_size = entry_size * num_entries;
        let table_size_aligned = (table_size + sector_size - 1) & !(sector_size - 1);
        let mut table = vec![0u8; table_size_aligned as usize];
        let table_offset = table_lba * sector_size as u64;
        stream.read_exact_at(table_offset, &mut table).map_err(|_| SzError::NotArchive)?;
        if crate::common::crc::crc32(&table[..table_size as usize]) != entries_crc {
            return Err(SzError::NotArchive);
        }
        self.total_size = table_offset + table_size_aligned as u64;
        for i in 0..num_entries as usize {
            let item = Partition::parse(&table[i * entry_size as usize..]);
            if item.is_unused() {
                continue;
            }
            if item.last_lba < item.first_lba {
                return Err(SzError::NotArchive);
            }
            if (item.last_lba >> (63 - ssl)) != 0 {
                return Err(SzError::NotArchive);
            }
            let end_pos = item.get_end(ssl);
            if self.total_size < end_pos {
                self.total_size = end_pos;
            }
            self.items.push(item);
        }
        {
            if (backup_lba >> (63 - ssl)) != 0 {
                return Err(SzError::NotArchive);
            }
            let end = (backup_lba + 1) * sector_size as u64;
            if self.total_size < end {
                self.total_size = end;
            }
        }
        {
            let file_end = stream.size()?;
            if self.total_size < file_end {
                let rem = file_end - self.total_size;
                const REM_MAX: u64 = 1 << 22;
                if rem <= REM_MAX {
                    let mut r = InStreamReader::at(stream.clone(), self.total_size);
                    if let Ok((false, num_zeros)) = read_zero_tail(&mut r, REM_MAX) {
                        self.total_size += num_zeros;
                    }
                }
            }
        }
        Ok(())
    }
}

impl InArchive for GptHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, _cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        if let Err(e) = self.open2(&stream) {
            self.close();
            return Err(e);
        }
        let ssl = self.sector_size_log;
        for item in &mut self.items {
            let Some(t) = find_part_type(&item.ty) else { continue };
            if t.ext.is_some() {
                item.ext = t.ext;
                continue;
            }
            if t.ty.len() >= 7
                && t.ty[..7].eq_ignore_ascii_case("Windows")
                && let Some(fs) = get_file_system(stream.as_ref(), item.get_pos(ssl), item.get_size(ssl))
            {
                item.ext = Some(fs);
            }
        }
        self.stream = Some(stream);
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
        let ssl = self.sector_size_log;
        Ok(match prop {
            PropId::Path => {
                // Windows BDP partitions can have identical names, so the index goes first.
                let mut s = index.to_string();
                let units: Vec<u16> = (0..NAME_LEN).map(|i| get_u16(&item.name, i * 2)).take_while(|&c| c != 0).collect();
                if !units.is_empty() {
                    s.push('.');
                    s.extend(char::decode_utf16(units).map(|r| r.unwrap_or('\u{FFFD}')));
                }
                s.push('.');
                match item.ext {
                    Some(e) => s.push_str(&e.to_ascii_lowercase()),
                    None => s.push_str("img"),
                }
                PropValue::Str(s)
            }
            PropId::Size | PropId::PackSize => PropValue::U64(item.get_size(ssl)),
            PropId::Offset => PropValue::U64(item.get_pos(ssl)),
            PropId::FileSystem => PropValue::Str(match find_part_type(&item.ty) {
                Some(t) => t.ty.to_string(),
                None => raw_le_guid_to_string(&item.ty),
            }),
            PropId::Id => PropValue::Str(raw_le_guid_to_string(&item.id)),
            PropId::Characts => PropValue::Str(flags64_to_string(PARTITION_FLAGS, item.flags)),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::MainSubfile if self.items.len() == 1 => PropValue::U32(0),
            PropId::PhySize => PropValue::U64(self.total_size),
            PropId::SectorSize => PropValue::U32(1 << self.sector_size_log),
            PropId::Id => PropValue::Str(raw_le_guid_to_string(&self.guid)),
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

fn create() -> Box<dyn InArchive> {
    Box::new(GptHandler::new())
}

/// REGISTER_ARC_I("GPT", "gpt mbr", NULL, 0xCB, k_Signature, 1 << 9, 0, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "GPT",
        ext: "gpt mbr",
        add_ext: "",
        id: 0xCB,
        signatures: &[&SIGNATURE],
        signature_offset: 1 << 9,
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
    fn guid_and_flags() {
        let g: Vec<u8> = (0u8..16).collect();
        assert_eq!(raw_le_guid_to_string(&g), "03020100-0504-0706-0809-0A0B0C0D0E0F");
        assert_eq!(flags64_to_string(PARTITION_FLAGS, 1 | (1 << 63)), "Sys Win-Not-Automount");
        assert_eq!(flags64_to_string(PARTITION_FLAGS, 1 | (1 << 5)), "Sys 0x20");
        assert_eq!(flags64_to_string(PARTITION_FLAGS, 0), "");
    }
}
