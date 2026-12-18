//! Port of 7z2606-src/CPP/7zip/Archive/Rar/RarHeader.h (RAR 1.5 - 4.x block constants).

pub const MARKER_SIZE: usize = 7;
pub const ARCHIVE_SOLID: u32 = 0x1;

/// `NBlockType`.
pub mod block_type {
    pub const MARKER: u8 = 0x72;
    pub const ARCHIVE_HEADER: u8 = 0x73;
    pub const FILE_HEADER: u8 = 0x74;
    pub const COMMENT_HEADER: u8 = 0x75;
    pub const OLD_AUTHENTICITY: u8 = 0x76;
    pub const OLD_SUB_BLOCK: u8 = 0x77;
    pub const RECOVERY_RECORD: u8 = 0x78;
    pub const AUTHENTICITY: u8 = 0x79;
    pub const SUB_BLOCK: u8 = 0x7A;
    pub const END_OF_ARCHIVE: u8 = 0x7B;
}

/// `NHeader::NArchive`.
pub mod archive {
    pub const VOLUME: u32 = 1;
    pub const COMMENT: u32 = 2;
    pub const LOCK: u32 = 4;
    pub const SOLID: u32 = 8;
    /// 'volname.partN.rar'
    pub const NEW_VOL_NAME: u32 = 0x10;
    pub const AUTHENTICITY: u32 = 0x20;
    pub const RECOVERY: u32 = 0x40;
    pub const BLOCK_ENCRYPTION: u32 = 0x80;
    /// set only by RAR 3.0 and later
    pub const FIRST_VOLUME: u32 = 0x100;

    pub const END_OF_ARC_FLAGS_NEXT_VOL: u32 = 1;
    pub const END_OF_ARC_FLAGS_DATA_CRC: u32 = 2;
    pub const END_OF_ARC_FLAGS_REV_SPACE: u32 = 4;
    pub const END_OF_ARC_FLAGS_VOL_NUMBER: u32 = 8;

    pub const HEADER_SIZE_MIN: usize = 7;
    pub const ARCHIVE_HEADER_SIZE: usize = 13;
    pub const BLOCK_HEADERS_ARE_ENCRYPTED: u32 = 0x80;
}

/// `NHeader::NFile`.
pub mod file {
    pub const SPLIT_BEFORE: u16 = 1 << 0;
    pub const SPLIT_AFTER: u16 = 1 << 1;
    pub const ENCRYPTED: u16 = 1 << 2;
    pub const COMMENT: u16 = 1 << 3;
    pub const SOLID: u16 = 1 << 4;

    pub const DICT_BIT_START: u32 = 5;
    pub const NUM_DICT_BITS: u32 = 3;
    pub const DICT_MASK: u32 = (1 << NUM_DICT_BITS) - 1;
    pub const DICT_DIRECTORY_VALUE: u32 = 0x7;

    pub const SIZE_64_BITS: u16 = 1 << 8;
    pub const UNICODE_NAME: u16 = 1 << 9;
    pub const SALT: u16 = 1 << 10;
    pub const OLD_VERSION: u16 = 1 << 11;
    pub const EXT_TIME: u16 = 1 << 12;

    pub const LONG_BLOCK: u16 = 1 << 15;

    pub const LABEL_FILE_ATTRIBUTE: u32 = 0x08;
    pub const WIN_FILE_DIRECTORY_ATTRIBUTE_MASK: u32 = 0x10;

    pub const HOST_MSDOS: u8 = 0;
    pub const HOST_OS2: u8 = 1;
    pub const HOST_WIN32: u8 = 2;
    pub const HOST_UNIX: u8 = 3;
    pub const HOST_MACOS: u8 = 4;
    pub const HOST_BEOS: u8 = 5;
}

/// `NBlock`.
pub mod block {
    pub const LONG_BLOCK: u16 = 1 << 15;
}

/// `NBlock::CBlock`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Block {
    pub crc: u16,
    pub block_type: u8,
    pub flags: u16,
    pub head_size: u16,
}
