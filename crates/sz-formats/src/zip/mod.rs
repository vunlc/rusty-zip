//! Port of 7z2606-src/CPP/7zip/Archive/Zip/ZipRegister.cpp and the module layout of
//! CPP/7zip/Archive/Zip/*.

pub mod add_common;
pub mod crypto;
pub mod decode;
pub mod handler;
pub mod handler_out;
pub mod header;
pub mod input;
pub mod item;
pub mod out;
pub mod update;

pub use handler::ZipHandler;
pub use input::is_arc_zip;

use sz_core::registry::arc_flags;
use sz_core::{ArcInfo, InArchive};

/// k_Signature.
const SIGNATURES: &[&[u8]] = &[
    &[0x50, 0x4B, 0x03, 0x04],             // Local
    &[0x50, 0x4B, 0x05, 0x06],             // Ecd
    &[0x50, 0x4B, 0x06, 0x06],             // Ecd64
    &[0x50, 0x4B, 0x07, 0x08, 0x50, 0x4B], // Span / Descriptor
    &[0x50, 0x4B, 0x30, 0x30, 0x50, 0x4B], // NoSpan
];

fn create() -> Box<dyn InArchive> {
    Box::new(ZipHandler::new())
}

/// TIME_PREC_TO_ARC_FLAGS_MASK(kWindows | kUnix | kDOS) | TIME_PREC_TO_ARC_FLAGS_TIME_DEFAULT(kWindows).
const TIME_FLAGS: u32 = (1 << 0) | (1 << 1) | (1 << 2);

/// REGISTER_ARC_IO("zip", ...).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "zip",
        ext: "zip z01 zipx jar xpi odt ods docx xlsx epub ipa apk appx",
        add_ext: "",
        id: 1,
        signatures: SIGNATURES,
        signature_offset: 0,
        flags: arc_flags::FIND_SIGNATURE
            | arc_flags::MULTI_SIGNATURE
            | arc_flags::USE_GLOBAL_OFFSET
            | arc_flags::CTIME
            | arc_flags::ATIME
            | arc_flags::MTIME
            | arc_flags::MTIME_DEFAULT,
        time_flags: TIME_FLAGS,
        create,
        can_update: true,
        is_arc: Some(is_arc_zip),
    }
}
