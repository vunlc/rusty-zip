//! Port of 7z2606-src/CPP/7zip/Archive/Tar/* (TarRegister.cpp: format registration).

pub mod handler;
pub mod input;
pub mod item;
pub mod out;
pub mod str_to_int;
pub mod update;

pub use handler::TarHandler;
pub use input::is_arc_tar;

use sz_core::registry::arc_flags;
use sz_core::{ArcInfo, InArchive};

const SIGNATURES: &[&[u8]] = &[b"ustar"];

fn create() -> Box<dyn InArchive> {
    Box::new(TarHandler::new())
}

/// TIME_PREC_TO_ARC_FLAGS_MASK(kWindows | kUnix | k1ns) | TIME_PREC_TO_ARC_FLAGS_TIME_DEFAULT(kUnix).
const TIME_FLAGS: u32 = (1 << 0) | (1 << 1) | (1 << 3) | (1 << 27);

/// REGISTER_ARC_IO("tar", "tar ova", NULL, 0xEE, k_Signature, kUstarMagic_Offset, ...).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "tar",
        ext: "tar ova",
        add_ext: "",
        id: 0xEE,
        signatures: SIGNATURES,
        signature_offset: item::header::USTAR_MAGIC_OFFSET,
        flags: arc_flags::START_OPEN
            | arc_flags::SYM_LINKS
            | arc_flags::HARD_LINKS
            | arc_flags::MTIME
            | arc_flags::MTIME_DEFAULT,
        time_flags: TIME_FLAGS,
        create,
        can_update: true,
        is_arc: Some(is_arc_tar),
    }
}
