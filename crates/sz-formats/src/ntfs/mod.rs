//! Port of 7z2606-src/CPP/7zip/Archive/NtfsHandler.cpp (NTFS file system image reader).

pub mod handler;
pub mod stream;

pub use handler::{Header, NtfsHandler};
pub use stream::{lznt1_dec, Extent, NtfsInStream};

use sz_core::{ArcInfo, InArchive};

fn create() -> Box<dyn InArchive> {
    Box::new(NtfsHandler::new())
}

/// REGISTER_ARC_I("NTFS", "ntfs img", NULL, 0xD9, k_Signature, 3, 0, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "NTFS",
        ext: "ntfs img",
        add_ext: "",
        id: 0xD9,
        signatures: &[&handler::SIGNATURE],
        signature_offset: 3,
        flags: 0,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: None,
    }
}
