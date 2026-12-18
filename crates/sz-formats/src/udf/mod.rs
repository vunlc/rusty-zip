//! Port of the registration in 7z2606-src/CPP/7zip/Archive/Udf/UdfHandler.cpp and the module
//! layout of CPP/7zip/Archive/Udf/* (UDF / ECMA-167).

pub mod handler;
pub mod input;

pub use handler::UdfHandler;
pub use input::is_arc_udf;

use sz_core::registry::arc_flags;
use sz_core::{ArcInfo, InArchive};

/// kIsoStartPos.
const ISO_START_POS: u32 = 0x8000;

/// k_Signature (kMultiSignature: `0 BEA01 1 0` or `1 CD001`).
const SIGNATURES: &[&[u8]] = &[&[0, b'B', b'E', b'A', b'0', b'1', 1, 0], &[1, b'C', b'D', b'0', b'0', b'1']];

fn create() -> Box<dyn InArchive> {
    Box::new(UdfHandler::new())
}

/// REGISTER_ARC_I("Udf", "udf iso img", NULL, 0xE0, k_Signature, kIsoStartPos,
/// kMultiSignature | kStartOpen, IsArc_Udf).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "Udf",
        ext: "udf iso img",
        add_ext: "",
        id: 0xE0,
        signatures: SIGNATURES,
        signature_offset: ISO_START_POS,
        flags: arc_flags::MULTI_SIGNATURE | arc_flags::START_OPEN,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: Some(is_arc_udf),
    }
}
