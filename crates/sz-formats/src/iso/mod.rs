//! Port of 7z2606-src/CPP/7zip/Archive/Iso/IsoRegister.cpp and the module layout of
//! CPP/7zip/Archive/Iso/* (ISO 9660 + Joliet + Rock Ridge, El Torito boot images).

pub mod extents;
pub mod handler;
pub mod input;
pub mod item;

pub use handler::IsoHandler;

use sz_core::{ArcInfo, InArchive};

/// k_Signature.
const SIGNATURES: &[&[u8]] = &[b"CD001"];

fn create() -> Box<dyn InArchive> {
    Box::new(IsoHandler::new())
}

/// REGISTER_ARC_I("Iso", "iso img", NULL, 0xE7, k_Signature, kStartPos + 1, 0, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "Iso",
        ext: "iso img",
        add_ext: "",
        id: 0xE7,
        signatures: SIGNATURES,
        signature_offset: item::START_POS + 1,
        flags: 0,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: None,
    }
}
