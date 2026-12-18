//! Port of 7z2606-src/CPP/7zip/Archive/7z/*: the 7z archive handler (read, extract, update).
//! Registration: port of 7zRegister.cpp.

pub mod compression_mode;
pub mod decode;
pub mod encode;
pub mod extract;
pub mod handler;
pub mod handler_out;
pub mod header;
pub mod input;
pub mod item;
pub mod mixer;
pub mod out;
pub mod update;

pub use handler::SevenZHandler;
pub use input::is_arc_7z;

use sz_core::registry::arc_flags;
use sz_core::{ArcInfo, InArchive};

fn create() -> Box<dyn InArchive> {
    Box::new(SevenZHandler::new())
}

static SIGNATURES: &[&[u8]] = &[&header::SIGNATURE];

/// TIME_PREC_TO_ARC_FLAGS_MASK(NFileTimeType::kWindows).
const TIME_FLAGS: u32 = 1 << 0;

/// REGISTER_ARC_IO_DECREMENT_SIG("7z", "7z", NULL, 7, k_Signature_Dec, 0,
/// NArcInfoFlags::kFindSignature | kCTime | kATime | kMTime | kMTime_Default, ...).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "7z",
        ext: "7z",
        add_ext: "",
        id: 7,
        signatures: SIGNATURES,
        signature_offset: 0,
        flags: arc_flags::FIND_SIGNATURE | arc_flags::CTIME | arc_flags::ATIME | arc_flags::MTIME | arc_flags::MTIME_DEFAULT,
        time_flags: TIME_FLAGS,
        create,
        can_update: true,
        is_arc: Some(is_arc_7z),
    }
}
