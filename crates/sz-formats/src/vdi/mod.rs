//! Port of 7z2606-src/CPP/7zip/Archive/VdiHandler.cpp (VirtualBox VDI disk images).

use crate::mbr::handler_cont::{ImgRead, ImgStream, ImgStreamFlags, get_img_ext, img_extract};
use std::io;
use std::sync::Arc;
use sz_core::util::{get_u32, get_u64};
use sz_core::{ArcInfo, ExtractCallback, InArchive, InStreamRef, OpenCallback, PropId, PropValue, Result, SzError, error::error_flags};

/// k_Signature (at offset 0x40).
pub const SIGNATURE: [u8; 4] = [0x7F, 0x10, 0xDA, 0xBE];

const CLUSTER_BITS: u32 = 20;
const CLUSTER_SIZE: u32 = 1 << CLUSTER_BITS;
/// VDI_IMAGE_BLOCK_ZERO = (~1).
const CLUSTER_TYPE_ZERO: u32 = 0xFFFF_FFFE;

#[inline]
fn is_cluster_allocated(v: u32) -> bool {
    v < CLUSTER_TYPE_ZERO
}

const DISK_TYPES: [&str; 5] = ["0", "Dynamic", "Static", "Undo", "Diff"];

const NUM_GUIDS: usize = 4;
const GUID_TYPE_CREAT: usize = 0;
const GUID_TYPE_LINK: usize = 2;
const GUID_TYPE_PMODIF: usize = 3;
const GUID_NAMES: [&str; NUM_GUIDS] = ["Creat ", "Modif ", "Link  ", "PModif"];

fn is_empty_guid(g: &[u8; 16]) -> bool {
    g.iter().all(|&b| b == 0)
}

/// RawLeGuidToString_Braced (upper-case hex; callers lower-case it).
pub(crate) fn raw_le_guid_to_string_braced(g: &[u8]) -> String {
    const POS: [usize; 16] = [6, 4, 2, 0, 11, 9, 16, 14, 19, 21, 24, 26, 28, 30, 32, 34];
    let mut s = [0u8; 36];
    for &p in &[8usize, 13, 18, 23] {
        s[p] = b'-';
    }
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for i in 0..16 {
        let p = POS[i];
        s[p] = HEX[(g[i] >> 4) as usize];
        s[p + 1] = HEX[(g[i] & 0xF) as usize];
    }
    format!("{{{}}}", std::str::from_utf8(&s).unwrap())
}

/// The virtual disk reader (CHandler::Read).
struct VdiImage {
    stream: InStreamRef,
    data_offset: u32,
    table: Vec<u32>,
    size: u64,
}

impl ImgRead for VdiImage {
    fn read_img(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        let cluster = pos >> CLUSTER_BITS;
        let low_bits = (pos as u32) & (CLUSTER_SIZE - 1);
        let size = buf.len().min((CLUSTER_SIZE - low_bits) as usize);
        let buf = &mut buf[..size];
        if let Some(&v) = self.table.get(cluster as usize)
            && is_cluster_allocated(v)
        {
            let offset = self.data_offset as u64 + ((v as u64) << CLUSTER_BITS) + low_bits as u64;
            return self.stream.read_at(offset, buf);
        }
        buf.fill(0);
        Ok(size)
    }
    fn img_size(&self) -> u64 {
        self.size
    }
}

const ITEM_PROPS: &[PropId] = &[PropId::Size, PropId::PackSize];
const ARC_PROPS: &[PropId] = &[PropId::HeadersSize, PropId::Method, PropId::Comment, PropId::Name];

/// NArchive::NVdi::CHandler.
#[derive(Default)]
pub struct VdiHandler {
    img: Option<Arc<ImgStream<VdiImage>>>,
    data_offset: u32,
    phy_size: u64,
    size: u64,
    image_type: u32,
    is_arc: bool,
    unsupported: bool,
    guids: [[u8; 16]; NUM_GUIDS],
    img_ext: Option<&'static str>,
    flags: Arc<ImgStreamFlags>,
}

impl VdiHandler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Open2. On failure the handler keeps `is_arc` / `unsupported` like the C++ code.
    fn open2(&mut self, stream: &InStreamRef) -> Result<()> {
        const HEADER_SIZE: usize = 512;
        let mut buf = [0u8; HEADER_SIZE];
        stream.read_exact_at(0, &mut buf).map_err(|_| SzError::NotArchive)?;
        if buf[0x40..0x44] != SIGNATURE {
            return Err(SzError::NotArchive);
        }
        let version = get_u32(&buf, 0x44);
        if version >= 0x20000 {
            return Err(SzError::NotArchive);
        }
        if version < 0x10000 {
            self.unsupported = true;
            return Err(SzError::NotArchive);
        }
        const HEADER_OFFSET: u32 = 0x48;
        const GUIDS_OFFSETS: u32 = 0x188;
        let header_size = get_u32(&buf, HEADER_OFFSET as usize);
        if !(GUIDS_OFFSETS - HEADER_OFFSET..=0x200 - HEADER_OFFSET).contains(&header_size) {
            return Err(SzError::NotArchive);
        }
        self.image_type = get_u32(&buf, 0x4C);
        let table_offset = get_u32(&buf, 0x154);
        if table_offset < 0x200 {
            return Err(SzError::NotArchive);
        }
        self.data_offset = get_u32(&buf, 0x158);
        let sector_size = get_u32(&buf, 0x168);
        if sector_size != 0x200 {
            return Err(SzError::NotArchive);
        }
        self.size = get_u64(&buf, 0x170);
        let block_size = get_u32(&buf, 0x178);
        let total_blocks = get_u32(&buf, 0x180);
        let num_allocated_blocks = get_u32(&buf, 0x184);

        self.is_arc = true;

        if self.data_offset < table_offset {
            return Err(SzError::NotArchive);
        }
        if self.image_type > 4 {
            self.unsupported = true;
        }
        if block_size != CLUSTER_SIZE {
            self.unsupported = true;
            return Err(SzError::NotArchive);
        }
        if header_size >= GUIDS_OFFSETS + (NUM_GUIDS as u32) * 16 - HEADER_OFFSET {
            for (i, g) in self.guids.iter_mut().enumerate() {
                let o = GUIDS_OFFSETS as usize + 16 * i;
                g.copy_from_slice(&buf[o..o + 16]);
            }
            if !is_empty_guid(&self.guids[GUID_TYPE_LINK]) || !is_empty_guid(&self.guids[GUID_TYPE_PMODIF]) {
                self.unsupported = true;
            }
        }
        {
            let size2 = (total_blocks as u64) << CLUSTER_BITS;
            if size2 < self.size {
                self.unsupported = true;
                return Err(SzError::NotArchive);
            }
        }
        {
            let table_reserved = self.data_offset - table_offset;
            if (table_reserved >> 2) < total_blocks {
                return Err(SzError::NotArchive);
            }
        }
        self.phy_size = self.data_offset as u64 + ((num_allocated_blocks as u64) << CLUSTER_BITS);

        let num_bytes = total_blocks as usize * 4;
        let mut raw = vec![0u8; num_bytes];
        stream.read_exact_at(table_offset as u64, &mut raw).map_err(|_| SzError::NotArchive)?;
        let table: Vec<u32> = raw.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c)).collect();
        for &v in &table {
            if !is_cluster_allocated(v) {
                continue;
            }
            if v >= num_allocated_blocks {
                self.unsupported = true;
                return Err(SzError::NotArchive);
            }
        }
        self.img = Some(Arc::new(ImgStream(VdiImage { stream: stream.clone(), data_offset: self.data_offset, table, size: self.size })));
        Ok(())
    }

    /// GetStream: `None` when unsupported (S_FALSE).
    fn get_stream(&self) -> Option<InStreamRef> {
        if self.unsupported {
            return None;
        }
        self.img.clone().map(|s| s as InStreamRef)
    }
}

impl InArchive for VdiHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, _cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        match self.open2(&stream) {
            Ok(()) => {
                if let Some(s) = self.get_stream() {
                    self.img_ext = get_img_ext(s.as_ref());
                }
                Ok(())
            }
            Err(e) => {
                self.close();
                Err(e)
            }
        }
    }

    fn close(&mut self) {
        let flags = self.flags.clone();
        *self = Self { flags, ..Default::default() };
        self.flags.clear();
    }

    fn num_items(&self) -> u32 {
        1
    }

    fn item_property(&self, _index: u32, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::Size => PropValue::U64(self.size),
            PropId::PackSize => PropValue::U64(self.phy_size.wrapping_sub(self.data_offset as u64)),
            PropId::Extension => PropValue::Str(self.img_ext.unwrap_or("img").to_string()),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::MainSubfile => PropValue::U32(0),
            PropId::PhySize if self.phy_size != 0 => PropValue::U64(self.phy_size),
            PropId::HeadersSize => PropValue::U64(self.data_offset as u64),
            PropId::Method => PropValue::Str(
                DISK_TYPES.get(self.image_type as usize).map(|s| s.to_string()).unwrap_or_else(|| self.image_type.to_string()),
            ),
            PropId::ErrorFlags => {
                let mut v = 0;
                if !self.is_arc {
                    v |= error_flags::IS_NOT_ARC;
                }
                if self.unsupported {
                    v |= error_flags::UNSUPPORTED_METHOD;
                }
                if self.img.is_none() && v == 0 && self.is_arc {
                    v = error_flags::HEADERS_ERROR;
                }
                if v != 0 { PropValue::U32(v) } else { PropValue::Empty }
            }
            PropId::Comment => {
                let mut s = String::new();
                for i in 0..NUM_GUIDS {
                    let g = &self.guids[i];
                    if !is_empty_guid(g) {
                        s.push_str(GUID_NAMES[i]);
                        s.push_str(" : ");
                        s.push_str(&raw_le_guid_to_string_braced(g).to_ascii_lowercase());
                        s.push('\n');
                    }
                }
                if s.is_empty() { PropValue::Empty } else { PropValue::Str(s) }
            }
            PropId::Name => {
                let g = &self.guids[GUID_TYPE_CREAT];
                if !is_empty_guid(g) {
                    PropValue::Str(format!("{}.vdi", raw_le_guid_to_string_braced(g)).to_ascii_lowercase())
                } else {
                    PropValue::Empty
                }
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

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        img_extract(Ok(self.get_stream()), self.size, &self.flags, indices, test, cb)
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        if index != 0 {
            return Ok(None);
        }
        Ok(self.get_stream())
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(VdiHandler::new())
}

/// REGISTER_ARC_I("VDI", "vdi", NULL, 0xC9, k_Signature, 0x40, 0, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "VDI",
        ext: "vdi",
        add_ext: "",
        id: 0xC9,
        signatures: &[&SIGNATURE],
        signature_offset: 0x40,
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
    fn guid_string() {
        let g: Vec<u8> = (0u8..16).collect();
        assert_eq!(raw_le_guid_to_string_braced(&g), "{03020100-0504-0706-0809-0A0B0C0D0E0F}");
    }
}
