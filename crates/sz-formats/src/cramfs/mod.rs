//! Port of 7z2606-src/CPP/7zip/Archive/CramfsHandler.cpp (registration and module layout).

pub mod handler;

pub use handler::{CramfsHandler, Header};

use sz_core::{ArcInfo, InArchive};

const SIGNATURES: &[&[u8]] = &[handler::SIGNATURE];

fn create() -> Box<dyn InArchive> {
    Box::new(CramfsHandler::new())
}

/// REGISTER_ARC_I("CramFS", "cramfs", NULL, 0xD3, kSignature, 16, 0, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "CramFS",
        ext: "cramfs",
        add_ext: "",
        id: 0xD3,
        signatures: SIGNATURES,
        signature_offset: 16,
        flags: 0,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: None,
    }
}
