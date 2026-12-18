//! Port of 7z2606-src/CPP/7zip/Archive/AvbHandler.cpp (Android Verified Boot footer: a partition
//! image with an "AVBf" footer at its end). A `CHandlerCont`-style handler with one item: the
//! original image (`[0, original_image_size)`).
//!
//! Note: the reference build (Bundles/Format7zF/Arc_gcc.mak) has AvbHandler commented out, so
//! `reference/7zz` does not know this format.

use crate::lp::ext_phy_size;
use crate::mbr::handler_cont::{cont_extract, cont_get_stream};
use sz_core::registry::arc_flags;
use sz_core::util::{get_be32, get_be64};
use sz_core::{ArcInfo, ExtractCallback, InArchive, InStreamRef, OpResult, OpenCallback, PropId, PropValue, Result, SzError};

const VBMETA_MAX_SIZE: u64 = 64 * 1024;
/// k_Signature: "AVBf" + major version 1.
pub const SIGNATURE: [u8; 8] = [b'A', b'V', b'B', b'f', 0, 0, 0, 1];
const FOOTER_SIZE: usize = 64;
const AVB_VBMETA_IMAGE_HEADER_SIZE: u64 = 256;
const AVB_FOOTER_VERSION_MAJOR: u32 = 1;
const DESCRIPTOR_SIZE: usize = 16;
const AVB_DESCRIPTOR_TAG_HASHTREE: u64 = 1;
const HASHTREE_SIZE_MIN: usize = 164;

#[derive(Default, Clone, Copy)]
struct Footer {
    version_major: u32,
    version_minor: u32,
    original_image_size: u64,
    vbmeta_offset: u64,
    vbmeta_size: u64,
}

/// AddNameToString: fails on an embedded NUL.
fn add_name(s: &mut String, name: &[u8]) -> bool {
    for &c in name {
        if c == 0 {
            return false;
        }
        s.push(c as char);
    }
    true
}

/// The AVB handler (NArchive::NAvb::CHandler).
#[derive(Default)]
pub struct AvbHandler {
    stream: Option<InStreamRef>,
    phy_size: u64,
    footer: Footer,
    name: String,
    ext: Option<&'static str>,
}

const PROPS: &[PropId] = &[PropId::Size, PropId::PackSize];
const ARC_PROPS: &[PropId] = &[PropId::Name];

impl AvbHandler {
    pub fn new() -> Self {
        Self::default()
    }

    fn open2(&mut self, stream: &InStreamRef) -> Result<()> {
        let bad = || SzError::NotArchive;
        let file_size = stream.size()?;
        if file_size < FOOTER_SIZE as u64 {
            return Err(bad());
        }
        let mut buf = [0u8; FOOTER_SIZE];
        stream.read_exact_at(file_size - FOOTER_SIZE as u64, &mut buf).map_err(|_| bad())?;
        if buf[..8] != SIGNATURE {
            return Err(bad());
        }
        let p = &buf;
        self.footer = Footer {
            version_major: get_be32(p, 4),
            version_minor: get_be32(p, 8),
            original_image_size: get_be64(p, 12),
            vbmeta_offset: get_be64(p, 20),
            vbmeta_size: get_be64(p, 28),
        };
        let f = self.footer;
        if f.vbmeta_size > VBMETA_MAX_SIZE || f.vbmeta_size < AVB_VBMETA_IMAGE_HEADER_SIZE {
            return Err(bad());
        }
        if buf[36..].iter().any(|&b| b != 0) {
            return Err(bad());
        }
        let mut buf = vec![0u8; f.vbmeta_size as usize];
        stream.read_exact_at(f.vbmeta_offset, &mut buf).map_err(|_| bad())?;
        // AvbVBMetaImageHeader::Parse
        if get_be32(&buf, 0) != 0x41564230 {
            return Err(bad());
        }
        if get_be32(&buf, 4) != AVB_FOOTER_VERSION_MAJOR {
            return Err(bad());
        }
        let auth_size = get_be64(&buf, 12);
        let aux_size = get_be64(&buf, 20);
        let descriptors_offset = get_be64(&buf, 96);
        let descriptors_size = get_be64(&buf, 104);

        let mut offset = AVB_VBMETA_IMAGE_HEADER_SIZE as usize;
        let mut rem = (f.vbmeta_size - AVB_VBMETA_IMAGE_HEADER_SIZE) as usize;
        const ALIGN_MASK: usize = 64 - 1;
        if auth_size != 0 {
            if (rem as u64) < auth_size {
                return Err(bad());
            }
            let u = auth_size as usize;
            if u & ALIGN_MASK != 0 {
                return Err(bad());
            }
            offset += u;
            rem -= u;
        }
        if rem & ALIGN_MASK != 0
            || aux_size < descriptors_size
            || rem as u64 != aux_size
            || (rem as u64) < descriptors_offset
            || rem as u64 - descriptors_offset < descriptors_size
        {
            return Err(bad());
        }
        let mut rem = descriptors_size as usize;
        offset += descriptors_offset as usize;
        while rem != 0 {
            if rem < DESCRIPTOR_SIZE {
                return Err(bad());
            }
            let tag = get_be64(&buf, offset);
            let size = get_be64(&buf, offset + 8);
            offset += DESCRIPTOR_SIZE;
            rem -= DESCRIPTOR_SIZE;
            if size > rem as u64 {
                return Err(bad());
            }
            let desc_size = size as usize;
            if tag == AVB_DESCRIPTOR_TAG_HASHTREE {
                if desc_size < HASHTREE_SIZE_MIN {
                    return Err(bad());
                }
                let partition_name_len = get_be32(&buf, offset + 88) as usize;
                let pos = HASHTREE_SIZE_MIN;
                if partition_name_len > desc_size - pos {
                    return Err(bad());
                }
                self.name.clear();
                if !add_name(&mut self.name, &buf[offset + pos..offset + pos + partition_name_len]) {
                    return Err(bad());
                }
            }
            offset += desc_size;
            rem -= desc_size;
        }
        self.phy_size = file_size;
        Ok(())
    }

    /// GetItem_ExtractInfo.
    fn extract_info(&self, index: u32) -> (OpResult, u64, u64) {
        if index != 0 {
            return (OpResult::Unavailable, 0, 0);
        }
        (OpResult::Ok, 0, self.footer.original_image_size)
    }

    /// Footer version (major, minor).
    pub fn footer_version(&self) -> (u32, u32) {
        (self.footer.version_major, self.footer.version_minor)
    }
}

impl InArchive for AvbHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, _cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        if self.open2(&stream).is_err() {
            self.close();
            return Err(SzError::NotArchive);
        }
        self.stream = Some(stream.clone());
        if let Ok(Some(s)) = cont_get_stream(&stream, self.extract_info(0)) {
            let mut buf = vec![0u8; 1 << 11];
            if s.read_exact_at(0, &mut buf).is_ok() {
                if let Some(ext_size) = ext_phy_size(&buf) {
                    if ext_size == self.footer.original_image_size {
                        self.ext = Some("ext");
                    }
                }
            }
        }
        Ok(())
    }

    fn close(&mut self) {
        *self = Self::default();
    }

    fn num_items(&self) -> u32 {
        1
    }

    fn item_property(&self, _index: u32, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::Path if !self.name.is_empty() => {
                PropValue::Str(format!("{}.{}", self.name, self.ext.unwrap_or("img")))
            }
            PropId::PackSize | PropId::Size => PropValue::U64(self.footer.original_image_size),
            PropId::Extension => PropValue::Str(self.ext.unwrap_or("img").into()),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::MainSubfile => PropValue::U32(0),
            PropId::PhySize => PropValue::U64(self.phy_size),
            PropId::Name if !self.name.is_empty() => PropValue::Str(format!("{}.avb", self.name)),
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
        cont_extract(&stream, 1, indices, test, cb, &|i| self.extract_info(i))
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        let Some(stream) = &self.stream else { return Ok(None) };
        cont_get_stream(stream, self.extract_info(index))
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(AvbHandler::new())
}

/// REGISTER_ARC_I_NO_SIG("AVB", "avb img", NULL, 0xc0, 0, NArcInfoFlags::kBackwardOpen, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "AVB",
        ext: "avb img",
        add_ext: "",
        id: 0xC0,
        signatures: &[],
        signature_offset: 0,
        flags: arc_flags::BACKWARD_OPEN,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: None,
    }
}
