//! Port of 7z2606-src/CPP/7zip/Archive/SquashfsHandler.cpp (registration and module layout).

pub mod cached;
pub mod handler;
pub mod lzo;

pub use handler::{Header, SquashfsHandler};

use sz_core::registry::arc_flags;
use sz_core::{ArcInfo, InArchive};

/// k_Signature: "hsqs", "sqsh", "shsq", "qshs".
const SIGNATURES: &[&[u8]] = &[b"hsqs", b"sqsh", b"shsq", b"qshs"];

fn create() -> Box<dyn InArchive> {
    Box::new(SquashfsHandler::new())
}

/// REGISTER_ARC_I("SquashFS", "squashfs", NULL, 0xD2, k_Signature, 0, NArcInfoFlags::kMultiSignature, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "SquashFS",
        ext: "squashfs",
        add_ext: "",
        id: 0xD2,
        signatures: SIGNATURES,
        signature_offset: 0,
        flags: arc_flags::MULTI_SIGNATURE,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: None,
    }
}
