//! Port of 7z2606-src/CPP/7zip/Archive/ApmHandler.cpp (Apple Partition Map, CHandlerCont).

use crate::dmg::handler::{find_apple_fs_ext, is_apple_fs_or_unknown};
use crate::mbr::handler_cont::{cont_extract, cont_get_stream};
use sz_core::error::error_flags;
use sz_core::util::{get_be32, get_u32};
use sz_core::{ArcInfo, ExtractCallback, InArchive, InStreamRef, IsArcResult, OpResult, OpenCallback, PropId, PropValue, Result, SzError};

const SIG0: u8 = b'E';
const SIG1: u8 = b'R';

/// k_Flags.
const FLAGS: &[(u32, &str)] = &[
    (0, "VALID"),
    (1, "ALLOCATED"),
    (2, "IN_USE"),
    (3, "BOOTABLE"),
    (4, "READABLE"),
    (5, "WRITABLE"),
    (6, "OS_PIC_CODE"),
    (8, "ChainCompatible"),
    (9, "RealDeviceDriver"),
    (30, "MOUNTED_AT_STARTUP"),
    (31, "STARTUP"),
];

const DPME_FLAGS_VALID: u32 = 1 << 0;
const DPME_FLAGS_ALLOCATED: u32 = 1 << 1;

const STR_SIZE: usize = 32;
const SECTOR_SIZE: usize = 512;

#[derive(Clone)]
struct Item {
    start_block: u32,
    num_blocks: u32,
    flags: u32,
    /// Two 32-char arrays: name, then type.
    name_type: [u8; STR_SIZE * 2],
}

impl Item {
    fn get_type(&self) -> &[u8] {
        &self.name_type[STR_SIZE..]
    }
    fn is_valid_and_allocated(&self) -> bool {
        self.flags & (DPME_FLAGS_VALID | DPME_FLAGS_ALLOCATED) != 0
    }
    fn parse(p: &[u8]) -> Option<Item> {
        if get_u32(p, 0) != 0x4d50 {
            return None; // "PM"
        }
        Some(Item {
            start_block: get_be32(p, 8),
            num_blocks: get_be32(p, 0xC),
            flags: get_be32(p, 0x58),
            name_type: p[0x10..0x10 + STR_SIZE * 2].try_into().unwrap(),
        })
    }
}

/// GetString: up to the first NUL within 32 bytes.
fn get_string(src: &[u8]) -> &[u8] {
    let src = &src[..STR_SIZE];
    match src.iter().position(|&c| c == 0) {
        Some(n) => &src[..n],
        None => src,
    }
}

/// AString -> PROPVARIANT: each byte becomes one char.
fn bytes_to_string(b: &[u8]) -> String {
    b.iter().map(|&c| c as char).collect()
}

/// FlagsToString(pairs) (32-bit).
fn flags_to_string(pairs: &[(u32, &str)], mut flags: u32) -> String {
    let mut s = String::new();
    for &(bit, name) in pairs {
        let flag = 1u32 << bit;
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

/// IsArc_Apm.
pub fn is_arc_apm(p: &[u8]) -> IsArcResult {
    if p.len() < SECTOR_SIZE {
        return IsArcResult::NeedMoreInput;
    }
    if get_u32(p, 12) != 0 {
        return IsArcResult::No;
    }
    let mut v = get_u32(p, 0);
    v ^= SIG0 as u32 | (SIG1 as u32) << 8;
    if v & !(0xFu32 << 17) != 0 {
        return IsArcResult::No;
    }
    if (0x116u32 >> (v >> 17)) & 1 != 0 { IsArcResult::Yes } else { IsArcResult::No }
}

const PROPS: &[PropId] = &[PropId::Path, PropId::Size, PropId::Offset, PropId::Characts];
const ARC_PROPS: &[PropId] = &[PropId::ClusterSize];

/// Apple Partition Map handler.
#[derive(Default)]
pub struct ApmHandler {
    items: Vec<Item>,
    block_size_log: u32,
    is_arc: bool,
    phy_size: u64,
    stream: Option<InStreamRef>,
}

impl ApmHandler {
    pub fn new() -> Self {
        Self::default()
    }

    fn blocks_to_bytes(&self, i: u32) -> u64 {
        (i as u64) << self.block_size_log
    }

    fn extract_info(&self, index: u32) -> (OpResult, u64, u64) {
        let item = &self.items[index as usize];
        (OpResult::Ok, self.blocks_to_bytes(item.start_block), self.blocks_to_bytes(item.num_blocks))
    }

    fn open2(&mut self, stream: &InStreamRef) -> Result<()> {
        let mut buf = [0u8; SECTOR_SIZE];
        let mut pos = 0u64;
        let read_sector = |buf: &mut [u8; SECTOR_SIZE], pos: &mut u64| -> Result<()> {
            stream.read_exact_at(*pos, buf).map_err(|_| SzError::NotArchive)?;
            *pos += SECTOR_SIZE as u64;
            Ok(())
        };
        // Driver Descriptor Map (DDM)
        read_sector(&mut buf, &mut pos)?;
        if get_u32(&buf, 12) != 0 {
            return Err(SzError::NotArchive);
        }
        let mut v = get_u32(&buf, 0);
        v ^= SIG0 as u32 | (SIG1 as u32) << 8;
        if v & !(0xFu32 << 17) != 0 {
            return Err(SzError::NotArchive);
        }
        v >>= 16;
        if v == 0 || v & (v - 1) != 0 {
            return Err(SzError::NotArchive);
        }
        // v == { 16,8,4,2 } : block size (x256 bytes)
        let a = (0x30210u32 >> v) & 3;
        let mut num_pad_sectors = (1u32 << a) - 1;
        let block_size_log_from_header = 9 + a;
        self.block_size_log = block_size_log_from_header;

        let num_blocks_from_header = get_be32(&buf, 4);
        let pad_sectors_from_header = num_pad_sectors;
        for k in 0..pad_sectors_from_header {
            read_sector(&mut buf, &mut pos)?;
            // Z7_APM_SWITCH_TO_512_BYTES
            if k == 0 && get_u32(&buf, 0) == 0x4d50 && get_be32(&buf, 8) == 1 {
                num_pad_sectors = 0;
                self.block_size_log = 9;
                break;
            }
        }

        let mut num_blocks = 0u32;
        let mut i = 0u32;
        loop {
            if i != 0 || self.block_size_log == block_size_log_from_header {
                read_sector(&mut buf, &mut pos)?;
            }
            let item = Item::parse(&buf).ok_or(SzError::NotArchive)?;
            let num_blocks_in_map = get_be32(&buf, 4);
            if num_blocks_in_map > (1 << 8) || num_blocks_in_map <= i {
                return Err(SzError::NotArchive);
            }
            let finish = item.start_block.wrapping_add(item.num_blocks);
            if finish < item.start_block {
                return Err(SzError::NotArchive);
            }
            num_blocks = num_blocks.max(finish);
            self.items.push(item);
            pos += (num_pad_sectors as u64) << 9;
            i += 1;
            if i == num_blocks_in_map {
                break;
            }
        }
        self.phy_size = self.blocks_to_bytes(num_blocks);
        let phys_size = (num_blocks_from_header as u64) << block_size_log_from_header;
        if self.phy_size < phys_size {
            self.phy_size = phys_size;
        }
        self.is_arc = true;
        Ok(())
    }
}

impl InArchive for ApmHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, _cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        if let Err(e) = self.open2(&stream) {
            self.close();
            return Err(e);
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
        Ok(match prop {
            PropId::Path => {
                let mut s = bytes_to_string(get_string(&item.name_type));
                if s.is_empty() {
                    s = index.to_string();
                }
                let ty = get_string(item.get_type());
                let ty = match find_apple_fs_ext(ty) {
                    Some(ext) => ext.to_string(),
                    None => bytes_to_string(ty),
                };
                if !ty.is_empty() {
                    s.push('.');
                    s.push_str(&ty);
                }
                PropValue::Str(s)
            }
            PropId::Size | PropId::PackSize => PropValue::U64(self.blocks_to_bytes(item.num_blocks)),
            PropId::Offset => PropValue::U64(self.blocks_to_bytes(item.start_block)),
            PropId::Characts => PropValue::Str(flags_to_string(FLAGS, item.flags)),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::MainSubfile => {
                let mut main: Option<usize> = None;
                for (i, item) in self.items.iter().enumerate() {
                    if !item.is_valid_and_allocated() {
                        continue;
                    }
                    if is_apple_fs_or_unknown(get_string(item.get_type())) {
                        if main.is_some() {
                            main = None;
                            break;
                        }
                        main = Some(i);
                    }
                }
                main.map(|m| PropValue::U32(m as u32)).unwrap_or_default()
            }
            PropId::ClusterSize => PropValue::U32(1 << self.block_size_log),
            PropId::PhySize => PropValue::U64(self.phy_size),
            PropId::ErrorFlags if !self.is_arc => PropValue::U32(error_flags::IS_NOT_ARC),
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
    Box::new(ApmHandler::new())
}

/// k_Signature.
const SIGNATURE: [u8; 2] = [SIG0, SIG1];

/// REGISTER_ARC_I("APM", "apm", NULL, 0xD4, k_Signature, 0, 0, IsArc_Apm).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "APM",
        ext: "apm",
        add_ext: "",
        id: 0xD4,
        signatures: &[&SIGNATURE],
        signature_offset: 0,
        flags: 0,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: Some(is_arc_apm),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn is_arc() {
        let mut b = [0u8; 512];
        b[0] = b'E';
        b[1] = b'R';
        b[2] = 0x02; // block size 512 (BE 0x0200)
        assert_eq!(is_arc_apm(&b), IsArcResult::Yes);
        b[2] = 0x08; // 2048
        assert_eq!(is_arc_apm(&b), IsArcResult::Yes);
        b[2] = 0x03;
        assert_eq!(is_arc_apm(&b), IsArcResult::No);
        assert_eq!(is_arc_apm(&b[..10]), IsArcResult::NeedMoreInput);
    }
}
