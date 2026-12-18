//! Port of 7z2606-src/CPP/7zip/Archive/MbrHandler.cpp (handler: see `handler`), plus the shared
//! container base `handler_cont` (HandlerCont.cpp) used by the other container/image handlers.

pub mod handler;
pub mod handler_cont;
pub use handler::{EXTRA_PROP_NAMES, MbrHandler, get_file_system};
pub use handler_cont::*;

use sz_core::registry::arc_flags;
use sz_core::{ArcInfo, InArchive};

fn create() -> Box<dyn InArchive> {
    Box::new(MbrHandler::new())
}

/// REGISTER_ARC_I_NO_SIG("MBR", "mbr", NULL, 0xDB, 0, NArcInfoFlags::kPureStartOpen, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "MBR",
        ext: "mbr",
        add_ext: "",
        id: 0xDB,
        signatures: &[],
        signature_offset: 0,
        flags: arc_flags::PURE_START_OPEN,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: None,
    }
}
