//! Port of 7z2606-src/CPP/7zip/Archive/Zip/ZipHeader.h.

pub const MARKER_SIZE: usize = 4;

pub mod signature {
    pub const LOCAL_FILE_HEADER: u32 = 0x0403_4B50;
    pub const DATA_DESCRIPTOR: u32 = 0x0807_4B50;
    pub const CENTRAL_FILE_HEADER: u32 = 0x0201_4B50;
    pub const ECD: u32 = 0x0605_4B50;
    pub const ECD64: u32 = 0x0606_4B50;
    pub const ECD64_LOCATOR: u32 = 0x0706_4B50;
    pub const SPAN: u32 = 0x0807_4B50;
    /// PK00, replaces SPAN if there is only one segment.
    pub const NO_SPAN: u32 = 0x3030_4B50;
}

pub const LOCAL_HEADER_SIZE: usize = 4 + 26;
pub const DATA_DESCRIPTOR_SIZE32: usize = 4 + 4 + 4 * 2;
pub const DATA_DESCRIPTOR_SIZE64: usize = 4 + 4 + 8 * 2;
pub const CENTRAL_HEADER_SIZE: usize = 4 + 42;

pub const ECD_SIZE: usize = 22;
pub const ECD64_MAIN_SIZE: usize = 44;
pub const ECD64_FULL_SIZE: usize = 12 + ECD64_MAIN_SIZE;
pub const ECD64_LOCATOR_SIZE: usize = 20;

pub mod method {
    pub const STORE: u16 = 0;
    pub const SHRINK: u16 = 1;
    pub const REDUCE1: u16 = 2;
    pub const REDUCE2: u16 = 3;
    pub const REDUCE3: u16 = 4;
    pub const REDUCE4: u16 = 5;
    pub const IMPLODE: u16 = 6;
    pub const TOKENIZE: u16 = 7;
    pub const DEFLATE: u16 = 8;
    pub const DEFLATE64: u16 = 9;
    pub const PK_IMPLODING: u16 = 10;
    pub const BZIP2: u16 = 12;
    pub const LZMA: u16 = 14;
    pub const TERSE: u16 = 18;
    pub const LZ77: u16 = 19;
    pub const ZSTD_PK: u16 = 20;
    pub const ZSTD_WZ: u16 = 93;
    pub const MP3: u16 = 94;
    pub const XZ: u16 = 95;
    pub const JPEG: u16 = 96;
    pub const WAV_PACK: u16 = 97;
    pub const PPMD: u16 = 98;
    pub const WZ_AES: u16 = 99;

    pub const MADE_BY_PROGRAM_VERSION: u8 = 63;

    pub const EXTRACT_VERSION_DEFAULT: u8 = 10;
    pub const EXTRACT_VERSION_DIR: u8 = 20;
    pub const EXTRACT_VERSION_ZIP_CRYPTO: u8 = 20;
    pub const EXTRACT_VERSION_DEFLATE: u8 = 20;
    pub const EXTRACT_VERSION_DEFLATE64: u8 = 21;
    pub const EXTRACT_VERSION_ZIP64: u8 = 45;
    pub const EXTRACT_VERSION_BZIP2: u8 = 46;
    pub const EXTRACT_VERSION_AES: u8 = 51;
    pub const EXTRACT_VERSION_LZMA: u8 = 63;
    pub const EXTRACT_VERSION_PPMD: u8 = 63;
    pub const EXTRACT_VERSION_XZ: u8 = 20;
}

pub mod extra_id {
    pub const ZIP64: u32 = 0x01;
    pub const NTFS: u32 = 0x0A;
    pub const UNIX0: u32 = 0x0D;
    pub const STRONG_ENCRYPT: u32 = 0x17;
    pub const IZ_NT_SECURITY_DESCRIPTOR: u32 = 0x4453;
    pub const UNIX_TIME: u32 = 0x5455;
    pub const UNIX1: u32 = 0x5855;
    pub const IZ_UNICODE_COMMENT: u32 = 0x6375;
    pub const IZ_UNICODE_NAME: u32 = 0x7075;
    pub const UNIX2: u32 = 0x7855;
    pub const UNIX_N: u32 = 0x7875;
    pub const WZ_AES: u32 = 0x9901;
    pub const APK_ALIGN: u32 = 0xD935;
}

pub mod ntfs_extra {
    pub const TAG_TIME: u16 = 1;
    pub const MTIME: usize = 0;
    pub const ATIME: usize = 1;
    pub const CTIME: usize = 2;
}

pub mod unix_time {
    pub const MTIME: usize = 0;
    pub const ATIME: usize = 1;
    pub const CTIME: usize = 2;
}

pub mod unix_extra {
    pub const ATIME: usize = 0;
    pub const MTIME: usize = 1;
}

pub mod flags {
    pub const ENCRYPTED: u16 = 1 << 0;
    pub const LZMA_EOS: u16 = 1 << 1;
    pub const DESCRIPTOR_USED_MASK: u16 = 1 << 3;
    pub const STRONG_ENCRYPTED: u16 = 1 << 6;
    pub const UTF8: u16 = 1 << 11;
    pub const ALT_STREAM: u16 = 1 << 14;
    pub const IMPLODE_DICTIONARY_SIZE_MASK: u16 = 1 << 1;
    pub const IMPLODE_LITERALS_ON_MASK: u16 = 1 << 2;
}

pub mod host_os {
    pub const FAT: u8 = 0;
    pub const AMIGA: u8 = 1;
    pub const VMS: u8 = 2;
    pub const UNIX: u8 = 3;
    pub const VM_CMS: u8 = 4;
    pub const ATARI: u8 = 5;
    pub const HPFS: u8 = 6;
    pub const MAC: u8 = 7;
    pub const Z_SYSTEM: u8 = 8;
    pub const CPM: u8 = 9;
    pub const TOPS20: u8 = 10;
    pub const NTFS: u8 = 11;
    pub const QDOS: u8 = 12;
    pub const ACORN: u8 = 13;
    pub const VFAT: u8 = 14;
    pub const MVS: u8 = 15;
    pub const BEOS: u8 = 16;
    pub const TANDEM: u8 = 17;
    pub const OS400: u8 = 18;
    pub const OSX: u8 = 19;
}

pub mod amiga_attrib {
    pub const IFMT: u32 = 0o6000;
    pub const IFDIR: u32 = 0o4000;
    pub const IFREG: u32 = 0o2000;
}
