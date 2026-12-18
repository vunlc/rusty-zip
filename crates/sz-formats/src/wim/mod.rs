//! Port of 7z2606-src/CPP/7zip/Archive/Wim/* (WimRegister.cpp: format registration).

pub mod handler;
pub mod handler_out;
pub mod input;
pub mod xml;

pub use handler::WimHandler;
pub use handler_out::WimRootProps;

use sz_core::registry::arc_flags;
use sz_core::{ArcInfo, InArchive};

const SIGNATURES: &[&[u8]] = &[&input::SIGNATURE];

fn create() -> Box<dyn InArchive> {
    Box::new(WimHandler::new())
}

/// REGISTER_ARC_IO("wim", "wim swm esd ppkg", NULL, 0xE6, kSignature, 0,
///   NArcInfoFlags::kAltStreams | kNtSecure | kSymLinks | kHardLinks | kCTime | kATime | kMTime
///   | kMTime_Default, TIME_PREC_TO_ARC_FLAGS_MASK(k_PropVar_TimePrec_100ns)
///   | TIME_PREC_TO_ARC_FLAGS_TIME_DEFAULT(k_PropVar_TimePrec_100ns), NULL)
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "wim",
        ext: "wim swm esd ppkg",
        add_ext: "",
        id: 0xE6,
        signatures: SIGNATURES,
        signature_offset: 0,
        flags: arc_flags::ALT_STREAMS
            | arc_flags::NT_SECURE
            | arc_flags::SYM_LINKS
            | arc_flags::HARD_LINKS
            | arc_flags::CTIME
            | arc_flags::ATIME
            | arc_flags::MTIME
            | arc_flags::MTIME_DEFAULT,
        time_flags: TIME_FLAGS,
        create,
        can_update: true,
        is_arc: None,
    }
}

/// TIME_PREC_TO_ARC_FLAGS_MASK(k_PropVar_TimePrec_100ns = 3)
/// | TIME_PREC_TO_ARC_FLAGS_TIME_DEFAULT(k_PropVar_TimePrec_100ns).
const TIME_FLAGS: u32 = (1 << 3) | (3 << 27);
