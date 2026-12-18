//! Port of 7z2606-src/CPP/7zip/Archive/ApfsHandler.cpp (REGISTER_ARC_I "APFS").

mod handler;

pub use handler::{is_arc_apfs, ApfsExtraProp, ApfsHandler};

use sz_core::{ArcInfo, InArchive};

/// k_Signature: "NXSB" plus one byte of the following field (block_size).
const SIGNATURE: &[u8] = &[b'N', b'X', b'S', b'B', 0];

fn create() -> Box<dyn InArchive> {
    Box::new(ApfsHandler::new())
}

/// REGISTER_ARC_I("APFS", "apfs img", NULL, 0xc3, k_Signature, k_SignatureOffset, 0, IsArc_APFS).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "APFS",
        ext: "apfs img",
        add_ext: "",
        id: 0xc3,
        signatures: &[SIGNATURE],
        signature_offset: 32,
        flags: 0,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: Some(is_arc_apfs),
    }
}
