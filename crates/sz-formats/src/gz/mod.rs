//! Port of 7z2606-src/CPP/7zip/Archive/GzHandler.cpp (REGISTER_ARC_IO "gzip").

pub mod handler;
pub mod stream_common;

pub use handler::{GzHandler, is_arc_gz};

use sz_core::registry::arc_flags;
use sz_core::{ArcInfo, InArchive};

const SIGNATURES: &[&[u8]] = &[&[0x1F, 0x8B, 8]];

fn create() -> Box<dyn InArchive> {
    Box::new(GzHandler::new())
}

/// REGISTER_ARC_IO("gzip", "gz gzip tgz tpz apk", "* * .tar .tar .tar", 0xEF, ...).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "gzip",
        ext: "gz gzip tgz tpz apk",
        add_ext: "* * .tar .tar .tar",
        id: 0xEF,
        signatures: SIGNATURES,
        signature_offset: 0,
        flags: arc_flags::KEEP_NAME | arc_flags::MTIME | arc_flags::MTIME_DEFAULT,
        // TIME_PREC_TO_ARC_FLAGS_MASK(kUnix) | TIME_PREC_TO_ARC_FLAGS_TIME_DEFAULT(kUnix)
        time_flags: (1 << 1) | (1 << 27),
        create,
        can_update: true,
        is_arc: Some(is_arc_gz),
    }
}
