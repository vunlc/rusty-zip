//! RustyZip Zstandard decoder.
//!
//! Port of 7z2606-src/C/ZstdDec.c, C/ZstdDec.h and CPP/7zip/Compress/ZstdDecoder.cpp.
//! 7-Zip has a zstd decoder only (no encoder); XXH64 comes from `sz-hash`.

mod decoder;
mod zstd_dec;

pub use decoder::ZstdDecoder;
pub use zstd_dec::{
    DESCRIPTOR_FLAG_CHECKSUM, MAX_WINDOW_SIZE_LOG, ZstdDecInfo, ZstdError, ZstdResInfo, ZstdStatus,
};

/// Zstandard frame magic (little endian u32).
pub const ZSTD_FRAME_SIGNATURE: u32 = 0xfd2f_b528;
/// Skippable frame magic (low 4 bits are user-defined).
pub const ZSTD_SKIP_FRAME_SIGNATURE: u32 = 0x184d_2a50;
pub const ZSTD_SKIP_FRAME_SIGNATURE_MASK: u32 = 0xffff_fff0;
/// Codec id of zstd in 7z / zip (method 93).
pub const ZSTD_METHOD_ID: u64 = 0x4F71101;
