//! Port of 7z2606-src/CPP/7zip/Archive/7z/7zHeader.{h,cpp}: signature, property ids (NID),
//! method ids.

pub const SIGNATURE_SIZE: usize = 6;
pub const SIGNATURE: [u8; SIGNATURE_SIZE] = [b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C];
pub const MAJOR_VERSION: u8 = 0;
/// Minor version written by 7-Zip (FillSignature).
pub const MINOR_VERSION: u8 = 4;
pub const START_HEADER_SIZE: u32 = 20;
/// kHeaderSize: signature (6) + version (2) + start header crc (4) + start header (20).
pub const HEADER_SIZE: usize = 32;

/// NID::EEnum.
pub mod nid {
    pub const END: u64 = 0;
    pub const HEADER: u64 = 1;
    pub const ARCHIVE_PROPERTIES: u64 = 2;
    pub const ADDITIONAL_STREAMS_INFO: u64 = 3;
    pub const MAIN_STREAMS_INFO: u64 = 4;
    pub const FILES_INFO: u64 = 5;
    pub const PACK_INFO: u64 = 6;
    pub const UNPACK_INFO: u64 = 7;
    pub const SUB_STREAMS_INFO: u64 = 8;
    pub const SIZE: u64 = 9;
    pub const CRC: u64 = 10;
    pub const FOLDER: u64 = 11;
    pub const CODERS_UNPACK_SIZE: u64 = 12;
    pub const NUM_UNPACK_STREAM: u64 = 13;
    pub const EMPTY_STREAM: u64 = 14;
    pub const EMPTY_FILE: u64 = 15;
    pub const ANTI: u64 = 16;
    pub const NAME: u64 = 17;
    pub const CTIME: u64 = 18;
    pub const ATIME: u64 = 19;
    pub const MTIME: u64 = 20;
    pub const WIN_ATTRIB: u64 = 21;
    pub const COMMENT: u64 = 22;
    pub const ENCODED_HEADER: u64 = 23;
    pub const START_POS: u64 = 24;
    pub const DUMMY: u64 = 25;
}

pub const K_COPY: u64 = 0;
pub const K_DELTA: u64 = 3;
pub const K_ARM64: u64 = 0xA;
pub const K_RISCV: u64 = 0xB;
pub const K_LZMA2: u64 = 0x21;
pub const K_SWAP2: u64 = 0x20302;
pub const K_SWAP4: u64 = 0x20304;
pub const K_LZMA: u64 = 0x30101;
pub const K_PPMD: u64 = 0x30401;
pub const K_DEFLATE: u64 = 0x40108;
pub const K_DEFLATE64: u64 = 0x40109;
pub const K_BZIP2: u64 = 0x40202;
pub const K_BCJ: u64 = 0x3030103;
pub const K_BCJ2: u64 = 0x303011B;
pub const K_PPC: u64 = 0x3030205;
pub const K_IA64: u64 = 0x3030401;
pub const K_ARM: u64 = 0x3030501;
pub const K_ARMT: u64 = 0x3030701;
pub const K_SPARC: u64 = 0x3030805;
pub const K_AES: u64 = 0x6F10701;

/// IsFilterMethod.
pub fn is_filter_method(m: u64) -> bool {
    matches!(
        m,
        K_DELTA | K_ARM64 | K_RISCV | K_BCJ | K_BCJ2 | K_PPC | K_IA64 | K_ARM | K_ARMT | K_SPARC | K_SWAP2 | K_SWAP4
    )
}
