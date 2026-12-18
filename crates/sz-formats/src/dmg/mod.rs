//! Port of the registration part of 7z2606-src/CPP/7zip/Archive/DmgHandler.cpp
//! (REGISTER_ARC_I "Dmg") and module layout of the Dmg handler.

pub mod adc;
pub mod handler;

pub use handler::{DmgHandler, DmgInStream};

use sz_core::registry::arc_flags;
use sz_core::{ArcInfo, InArchive};

const SIGNATURE: &[&[u8]] = &[&[b'k', b'o', b'l', b'y', 0, 0, 0, 4, 0, 0, 2, 0]];

fn create() -> Box<dyn InArchive> {
    Box::new(DmgHandler::new())
}

/// REGISTER_ARC_I("Dmg", "dmg", NULL, 0xE4, k_Signature, 0, kBackwardOpen | kUseGlobalOffset, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "Dmg",
        ext: "dmg",
        add_ext: "",
        id: 0xE4,
        signatures: SIGNATURE,
        signature_offset: 0,
        flags: arc_flags::BACKWARD_OPEN | arc_flags::USE_GLOBAL_OFFSET,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: None,
    }
}
