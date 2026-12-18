//! Port of 7z2606-src/CPP/7zip/Archive/HfsHandler.{h,cpp}: HFS+ / HFSX (and HFS wrappers with an
//! embedded HFS+ volume) reader. The decmpfs decoder shared with APFS lives in [`decmpfs`].

pub mod decmpfs;
pub mod handler;

pub use handler::{is_arc_hfs, HfsHandler};

use sz_core::registry::arc_flags;
use sz_core::{ArcInfo, InArchive};

/// k_Signature: "BD", "H+\0\4", "HX\0\5".
const SIGNATURES: &[&[u8]] = &[b"BD", &[b'H', b'+', 0, 4], &[b'H', b'X', 0, 5]];

fn create() -> Box<dyn InArchive> {
    Box::new(HfsHandler::new())
}

/// REGISTER_ARC_I("HFS", "hfs hfsx", NULL, 0xE3, k_Signature, kHeaderPadSize,
/// NArcInfoFlags::kMultiSignature, IsArc_HFS).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "HFS",
        ext: "hfs hfsx",
        add_ext: "",
        id: 0xE3,
        signatures: SIGNATURES,
        signature_offset: handler::HEADER_PAD_SIZE as u32,
        flags: arc_flags::MULTI_SIGNATURE,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: Some(is_arc_hfs),
    }
}
