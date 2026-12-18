//! Port of 7z2606-src/C/7zCrc.c usage: CRC-32 helpers re-exported from `sz-hash`.

pub use sz_hash::{crc32_combine, crc32_update};

/// CRC-32 of a whole buffer.
#[inline]
pub fn crc32(data: &[u8]) -> u32 {
    crc32_update(0, data)
}
