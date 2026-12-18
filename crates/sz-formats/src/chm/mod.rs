//! Port of 7z2606-src/CPP/7zip/Archive/Chm/* (registration at the end of ChmHandler.cpp:
//! the "Chm" and "Hxs" formats share one handler).

pub mod handler;
pub mod input;

pub use handler::ChmHandler;

use sz_core::registry::arc_flags;
use sz_core::{ArcInfo, InArchive};

const CHM_SIGNATURES: &[&[u8]] = &[&[b'I', b'T', b'S', b'F', 3, 0, 0, 0, 0x60, 0, 0, 0]];
const HXS_SIGNATURES: &[&[u8]] = &[&[b'I', b'T', b'O', b'L', b'I', b'T', b'L', b'S', 1, 0, 0, 0, 0x28, 0, 0, 0]];

fn create_chm() -> Box<dyn InArchive> {
    Box::new(ChmHandler::new(false))
}

fn create_hxs() -> Box<dyn InArchive> {
    Box::new(ChmHandler::new(true))
}

/// REGISTER_ARC_I_CLS(CHandler(false), "Chm", "chm chi chq chw", NULL, 0xE9, k_Signature, 0, 0, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "Chm",
        ext: "chm chi chq chw",
        add_ext: "",
        id: 0xE9,
        signatures: CHM_SIGNATURES,
        signature_offset: 0,
        flags: 0,
        time_flags: 0,
        create: create_chm,
        can_update: false,
        is_arc: None,
    }
}

/// REGISTER_ARC_I_CLS(CHandler(true), "Hxs", "hxs hxi hxr hxq hxw lit", NULL, 0xCE, k_Signature, 0,
/// NArcInfoFlags::kFindSignature, NULL).
pub fn hxs_arc_info() -> ArcInfo {
    ArcInfo {
        name: "Hxs",
        ext: "hxs hxi hxr hxq hxw lit",
        add_ext: "",
        id: 0xCE,
        signatures: HXS_SIGNATURES,
        signature_offset: 0,
        flags: arc_flags::FIND_SIGNATURE,
        time_flags: 0,
        create: create_hxs,
        can_update: false,
        is_arc: None,
    }
}
