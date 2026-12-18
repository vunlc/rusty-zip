//! Port of 7z2606-src/CPP/7zip/Archive/XarHandler.cpp (REGISTER_ARC_I "Xar") and of
//! CPP/Common/MyXml.cpp (shared with the Dmg handler).

pub mod handler;
pub mod xml;

pub use handler::XarHandler;

use sz_core::{ArcInfo, InArchive};

/// k_Signature: "xar!" + 0 (header size high byte).
const SIGNATURE: &[&[u8]] = &[&[b'x', b'a', b'r', b'!', 0]];

fn create() -> Box<dyn InArchive> {
    Box::new(XarHandler::new())
}

/// REGISTER_ARC_I("Xar", "xar pkg xip", NULL, 0xE1, k_Signature, 0, 0, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "Xar",
        ext: "xar pkg xip",
        add_ext: "",
        id: 0xE1,
        signatures: SIGNATURE,
        signature_offset: 0,
        flags: 0,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: None,
    }
}
