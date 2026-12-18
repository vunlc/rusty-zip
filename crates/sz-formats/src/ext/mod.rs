//! Port of 7z2606-src/CPP/7zip/Archive/ExtHandler.cpp (registration part; the reader is in
//! `handler`).

pub mod handler;

pub use handler::{is_arc_ext, is_arc_ext_phy_size, ExtHandler};

use sz_core::{ArcInfo, InArchive};

fn create() -> Box<dyn InArchive> {
    Box::new(ExtHandler::new())
}

/// k_Signature (s_magic 0xEF53 at 0x438).
const SIGNATURES: &[&[u8]] = &[&[0x53, 0xEF]];

/// REGISTER_ARC_I("Ext", "ext ext2 ext3 ext4 img", NULL, 0xC7, k_Signature, 0x438, 0, IsArc_Ext).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "Ext",
        ext: "ext ext2 ext3 ext4 img",
        add_ext: "",
        id: 0xC7,
        signatures: SIGNATURES,
        signature_offset: 0x438,
        flags: 0,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: Some(is_arc_ext),
    }
}
