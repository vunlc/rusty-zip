//! Port of 7z2606-src/CPP/7zip/Archive/FatHandler.cpp (FAT12/16/32 file system image reader).

pub mod handler;

pub use handler::{FatHandler, Header, is_arc_fat};

use sz_core::{ArcInfo, InArchive};

/// k_Signature.
const SIGNATURE: [u8; 2] = [0x55, 0xAA];

fn create() -> Box<dyn InArchive> {
    Box::new(FatHandler::new())
}

/// REGISTER_ARC_I("FAT", "fat img", NULL, 0xDA, k_Signature, 0x1FE, 0, IsArc_Fat).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "FAT",
        ext: "fat img",
        add_ext: "",
        id: 0xDA,
        signatures: &[&SIGNATURE],
        signature_offset: 0x1FE,
        flags: 0,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: Some(is_arc_fat),
    }
}
