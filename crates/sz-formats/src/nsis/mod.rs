//! Port of 7z2606-src/CPP/7zip/Archive/Nsis/NsisRegister.cpp (and the module layout of
//! 7z2606-src/CPP/7zip/Archive/Nsis/*): NSIS installers (Nullsoft Scriptable Install System),
//! including the NSIS script decompiler (`[NSIS].nsi`).

mod bzip2;
pub mod decode;
mod entries;
mod handler;
pub mod input;
mod script;
mod script_cmds;

pub use handler::NsisHandler;

/// Test helper: converts a one-block standard bzip2 stream to the NSIS bzip2 variant.
#[doc(hidden)]
pub use bzip2::standard_to_nsis_single_block;

use sz_core::registry::arc_flags;
use sz_core::{ArcInfo, InArchive};

fn create() -> Box<dyn InArchive> {
    Box::new(NsisHandler::new())
}

/// REGISTER_ARC_I("Nsis", "nsis", NULL, 0x9, kSignature, 4,
///   NArcInfoFlags::kFindSignature | NArcInfoFlags::kUseGlobalOffset, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "Nsis",
        ext: "nsis",
        add_ext: "",
        id: 0x9,
        signatures: &[&input::K_SIGNATURE],
        signature_offset: 4,
        flags: arc_flags::FIND_SIGNATURE | arc_flags::USE_GLOBAL_OFFSET,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: None,
    }
}
