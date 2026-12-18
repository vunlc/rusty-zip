//! Registration records for formats, codecs and hashes. Port of CArcInfo (ArchiveExports.cpp /
//! RegisterArc.h), CCodecInfo (RegisterCodec.h) and CHasherInfo.

use crate::archive::InArchive;
use crate::codec::{Decoder, Encoder, Filter, Hasher};

/// NArcInfoFlags.
pub mod arc_flags {
    pub const KEEP_NAME: u32 = 1 << 0;
    pub const ALT_STREAMS: u32 = 1 << 1;
    pub const NT_SECURE: u32 = 1 << 2;
    pub const FIND_SIGNATURE: u32 = 1 << 3;
    pub const MULTI_SIGNATURE: u32 = 1 << 4;
    pub const USE_GLOBAL_OFFSET: u32 = 1 << 5;
    pub const START_OPEN: u32 = 1 << 6;
    pub const PURE_START_OPEN: u32 = 1 << 7;
    pub const BACKWARD_OPEN: u32 = 1 << 8;
    pub const PRE_ARC: u32 = 1 << 9;
    pub const SYM_LINKS: u32 = 1 << 10;
    pub const HARD_LINKS: u32 = 1 << 11;
    pub const BY_EXT_ONLY_OPEN: u32 = 1 << 12;
    pub const HASH_HANDLER: u32 = 1 << 13;
    pub const CTIME: u32 = 1 << 14;
    pub const CTIME_DEFAULT: u32 = 1 << 15;
    pub const ATIME: u32 = 1 << 16;
    pub const ATIME_DEFAULT: u32 = 1 << 17;
    pub const MTIME: u32 = 1 << 18;
    pub const MTIME_DEFAULT: u32 = 1 << 19;
}

/// Result of a quick signature check (k_IsArc_Res_*).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsArcResult {
    No,
    Yes,
    NeedMoreInput,
}

/// Format description (CArcInfo).
pub struct ArcInfo {
    /// Name as shown by 7-Zip (`-t` value, case-insensitive): "zip", "7z", "tar"...
    pub name: &'static str,
    /// Space-separated extensions, first is default: "zip z01 zipx jar ..."
    pub ext: &'static str,
    /// Extension to add after extraction for compressors, e.g. gz: "* .tar"
    pub add_ext: &'static str,
    /// Class id byte (the `k` in {23170F69-40C1-278A-1000-000110kk0000}).
    pub id: u8,
    /// Signatures (one, or several when MULTI_SIGNATURE).
    pub signatures: &'static [&'static [u8]],
    pub signature_offset: u32,
    pub flags: u32,
    pub time_flags: u32,
    pub create: fn() -> Box<dyn InArchive>,
    /// Whether the handler implements `OutArchive`.
    pub can_update: bool,
    pub is_arc: Option<fn(&[u8]) -> IsArcResult>,
}

impl ArcInfo {
    pub fn extensions(&self) -> impl Iterator<Item = &'static str> {
        self.ext.split_whitespace()
    }
    pub fn default_ext(&self) -> &'static str {
        self.ext.split_whitespace().next().unwrap_or("")
    }
    pub fn has_flag(&self, f: u32) -> bool {
        self.flags & f != 0
    }
}

/// The kinds of objects a codec entry creates.
pub enum CoderFactory {
    Coder {
        decoder: Option<fn() -> Box<dyn Decoder>>,
        encoder: Option<fn() -> Box<dyn Encoder>>,
    },
    Filter {
        decoder: Option<fn() -> Box<dyn Filter>>,
        encoder: Option<fn() -> Box<dyn Filter>>,
    },
}

/// Codec description (CCodecInfo).
pub struct CodecInfo {
    /// 7z method id, e.g. 0x030101 for LZMA, 0x21 for LZMA2.
    pub id: u64,
    pub name: &'static str,
    pub num_streams: u32,
    pub factory: CoderFactory,
}

/// Hash description (CHasherInfo).
pub struct HashInfo {
    pub id: u64,
    pub name: &'static str,
    pub digest_size: u32,
    pub create: fn() -> Box<dyn Hasher>,
}
