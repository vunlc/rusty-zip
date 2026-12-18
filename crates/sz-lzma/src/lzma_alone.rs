//! `.lzma` ("LZMA alone") file header: 5 bytes of LZMA properties + 8-byte little-endian unpacked
//! size (all ones = unknown size, stream ends with the end marker).
//! Validation ported from 7z2606-src/CPP/7zip/Archive/LzmaHandler.cpp (CHeader::Parse, CheckDicSize).

use sz_core::{Result, SzError};

/// Size of the .lzma header.
pub const LZMA_ALONE_HEADER_SIZE: usize = 13;

/// Parsed .lzma header (CHeader without the lzma86 filter byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LzmaAloneHeader {
    /// LZMA properties (lc/lp/pb byte + dictionary size), as passed to `LzmaDecoder`.
    pub props: [u8; 5],
    /// Unpacked size, or `None` when unknown (stored as 0xFFFF_FFFF_FFFF_FFFF).
    pub unpack_size: Option<u64>,
}

/// CheckDicSize: the dictionary size must be 1, 2^n, 3*2^n or 0xFFFFFFFF.
pub fn check_dic_size(dic_size: u32) -> bool {
    if dic_size == 1 {
        return true;
    }
    for i in 0..=30u32 {
        if dic_size == (2u32 << i) || dic_size == (3u32 << i) {
            return true;
        }
    }
    dic_size == 0xFFFF_FFFF
}

impl LzmaAloneHeader {
    /// CHeader::Parse (isThereFilter = false). Fails with `NotArchive` if the header is not a
    /// plausible .lzma header.
    pub fn parse(buf: &[u8; LZMA_ALONE_HEADER_SIZE]) -> Result<LzmaAloneHeader> {
        let mut props = [0u8; 5];
        props.copy_from_slice(&buf[..5]);
        let size = u64::from_le_bytes(buf[5..13].try_into().unwrap());
        let has_size = size != u64::MAX;
        let dic = u32::from_le_bytes(props[1..5].try_into().unwrap());
        if props[0] < 5 * 5 * 9 && (!has_size || size < (1u64 << 56)) && check_dic_size(dic) {
            Ok(LzmaAloneHeader { props, unpack_size: has_size.then_some(size) })
        } else {
            Err(SzError::NotArchive)
        }
    }

    /// Serializes the header (13 bytes).
    pub fn to_bytes(&self) -> [u8; LZMA_ALONE_HEADER_SIZE] {
        let mut b = [0u8; LZMA_ALONE_HEADER_SIZE];
        b[..5].copy_from_slice(&self.props);
        b[5..].copy_from_slice(&self.unpack_size.unwrap_or(u64::MAX).to_le_bytes());
        b
    }

    /// Dictionary size from the properties.
    pub fn dic_size(&self) -> u32 {
        u32::from_le_bytes(self.props[1..5].try_into().unwrap())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let h = LzmaAloneHeader { props: [0x5D, 0, 0, 0x10, 0], unpack_size: Some(1234) };
        assert_eq!(LzmaAloneHeader::parse(&h.to_bytes()).unwrap(), h);
        let h = LzmaAloneHeader { props: [0x5D, 0, 0, 0x30, 0], unpack_size: None };
        let b = h.to_bytes();
        assert_eq!(&b[5..], &[0xFF; 8]);
        assert_eq!(LzmaAloneHeader::parse(&b).unwrap(), h);
        // 5 MiB is not 2^n or 3*2^n
        let bad = LzmaAloneHeader { props: [0x5D, 0, 0, 0x50, 0], unpack_size: None };
        assert!(LzmaAloneHeader::parse(&bad.to_bytes()).is_err());
        assert!(check_dic_size(1) && check_dic_size(3 << 20) && !check_dic_size(5));
    }
}
