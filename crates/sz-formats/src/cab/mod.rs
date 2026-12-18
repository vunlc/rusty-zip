//! Port of 7z2606-src/CPP/7zip/Archive/Cab/* (CabRegister.cpp: format registration).

pub mod block_in_stream;
pub mod handler;
pub mod header;
pub mod input;
pub mod item;

pub use handler::CabHandler;

use sz_core::{ArcInfo, InArchive};

const SIGNATURES: &[&[u8]] = &[&header::MARKER];

fn create() -> Box<dyn InArchive> {
    Box::new(CabHandler::new())
}

/// REGISTER_ARC_I("Cab", "cab", NULL, 8, NHeader::kMarker, 0, 0, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "Cab",
        ext: "cab",
        add_ext: "",
        id: 8,
        signatures: SIGNATURES,
        signature_offset: 0,
        flags: 0,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: None,
    }
}
