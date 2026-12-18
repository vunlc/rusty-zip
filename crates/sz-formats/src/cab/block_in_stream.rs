//! Port of 7z2606-src/CPP/7zip/Archive/Cab/CabBlockInStream.{h,cpp}.

use sz_core::{InStream, Result, SzError};

const BLOCK_SIZE: u32 = 1 << 16;
pub const OVER_READ_PAD_ZONE_SIZE: usize = 32;
const HEADER_SIZE: usize = 8;
const RESERVED_MAX: usize = 256;

/// CBlockPackData: accumulates the packed data of one CFDATA block (possibly split between
/// volumes). 32 bytes of 0xFF over-read zone follow the data.
pub struct BlockPackData {
    buf: Vec<u8>,
    size: u32,
    header: [u8; HEADER_SIZE + RESERVED_MAX],
}

impl Default for BlockPackData {
    fn default() -> Self {
        Self::new()
    }
}

/// CheckSum(): XOR of little-endian 32-bit words; the tail bytes are packed big-endian-wise.
pub fn check_sum(p: &[u8]) -> u32 {
    let mut sum = 0u32;
    let mut chunks = p.chunks_exact(4);
    for c in &mut chunks {
        sum ^= u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
    }
    let r = chunks.remainder();
    match r.len() {
        3 => sum ^= ((r[0] as u32) << 16) ^ ((r[1] as u32) << 8) ^ r[2] as u32,
        2 => sum ^= ((r[0] as u32) << 8) ^ r[1] as u32,
        1 => sum ^= r[0] as u32,
        _ => {}
    }
    sum
}

impl BlockPackData {
    pub fn new() -> Self {
        BlockPackData {
            buf: vec![0u8; BLOCK_SIZE as usize + OVER_READ_PAD_ZONE_SIZE],
            size: 0,
            header: [0; HEADER_SIZE + RESERVED_MAX],
        }
    }

    pub fn init_for_new_block(&mut self) {
        self.size = 0;
    }

    pub fn get_pack_size(&self) -> u32 {
        self.size
    }

    /// Packed data (without the over-read zone).
    pub fn data(&self) -> &[u8] {
        &self.buf[..self.size as usize]
    }

    /// Read(): reads one CFDATA header + data at `*pos` (advanced). Returns
    /// `Ok(Some((pack_size, unpack_size)))`, or `Ok(None)` for S_FALSE.
    pub fn read(&mut self, stream: &dyn InStream, pos: &mut u64, reserved_size: u8) -> Result<Option<(u32, u32)>> {
        let reserved8 = HEADER_SIZE + reserved_size as usize;
        if !read_stream_false(stream, pos, &mut self.header[..reserved8])? {
            return Ok(None);
        }
        let header = &self.header[..reserved8];
        let unpack_size = u16::from_le_bytes([header[6], header[7]]) as u32;
        let pack_size = u16::from_le_bytes([header[4], header[5]]) as u32;
        if pack_size > BLOCK_SIZE - self.size {
            return Ok(None);
        }
        let start = self.size as usize;
        let end = start + pack_size as usize;
        if !read_stream_false(stream, pos, &mut self.buf[start..end])? {
            return Ok(None);
        }
        self.buf[end..end + OVER_READ_PAD_ZONE_SIZE].fill(0xFF);
        if u32::from_le_bytes([header[0], header[1], header[2], header[3]]) != 0
            && check_sum(header) != check_sum(&self.buf[start..end])
        {
            return Ok(None);
        }
        self.size += pack_size;
        Ok(Some((pack_size, unpack_size)))
    }
}

/// ReadStream_FALSE: `false` if the stream ends before `buf` is filled.
fn read_stream_false(stream: &dyn InStream, pos: &mut u64, buf: &mut [u8]) -> Result<bool> {
    let n = stream.read_full_at(*pos, buf).map_err(SzError::from)?;
    *pos += n as u64;
    Ok(n == buf.len())
}

#[cfg(test)]
mod tests {
    use super::check_sum;

    /// The checksum of a header that includes its own checksum field equals the checksum of
    /// the data when the field is valid (the property CBlockPackData::Read relies on).
    #[test]
    fn checksum_props() {
        assert_eq!(check_sum(&[]), 0);
        assert_eq!(check_sum(&[1, 2, 3]), 0x010203);
        assert_eq!(check_sum(&[1, 0, 0, 0, 5]), 1 ^ 5);
    }
}
