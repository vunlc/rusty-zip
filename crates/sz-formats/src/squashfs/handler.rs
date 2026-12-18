//! Port of 7z2606-src/CPP/7zip/Archive/SquashfsHandler.cpp (NArchive::NSquashfs::CHandler).
//!
//! Supports SquashFS 1.x - 4.x (both byte orders for < 4), methods ZLIB, LZMA (incl. the
//! "LZMA Spec" variant without per-block properties and the `sqlz` mixed LZMA/ZLIB images),
//! LZO (7-Zip's own decoder, see `lzo.rs`), XZ and ZSTD. LZ4 is rejected (as in 7-Zip).

use super::cached::BlockCache;
use super::lzo::lzo_decode;
use std::io::Write;
use std::sync::{Arc, Mutex};
use sz_core::stream::MemInStream;
use sz_core::{
    AskMode, ExtractCallback, FileTime, InArchive, InStream, InStreamRef, OpResult, OpenCallback, PropId, PropValue, Result, SzError,
};
use sz_deflate::ZlibDecoder;
use sz_lzma::lzma_dec::{FinishMode, LzmaDec, LzmaStatus, SRes};

const NUM_FILES_MAX: u32 = 1 << 28;
const NUM_DIR_LEVELS_MAX: u32 = 1 << 10;

const SIGNATURE32_LE: u32 = 0x7371_7368;
const SIGNATURE32_BE: u32 = 0x6873_7173;
const SIGNATURE32_LZ: u32 = 0x7173_6873;
const SIGNATURE32_B2: u32 = 0x7368_7371;

pub const METHOD_ZLIB: u16 = 1;
pub const METHOD_LZMA: u16 = 2;
pub const METHOD_LZO: u16 = 3;
pub const METHOD_XZ: u16 = 4;
pub const METHOD_ZSTD: u16 = 6;

const METHODS: [&str; 7] = ["0", "ZLIB", "LZMA", "LZO", "XZ", "LZ4", "ZSTD"];

const METADATA_BLOCK_SIZE_LOG: u32 = 13;
const METADATA_BLOCK_SIZE: u32 = 1 << METADATA_BLOCK_SIZE_LOG;

const TYPE_DIR: u16 = 1;
const TYPE_FILE: u16 = 2;
const TYPE_LNK: u16 = 3;
const TYPE_BLK: u16 = 4;
const TYPE_CHR: u16 = 5;
const TYPE_FIFO: u16 = 6;
const TYPE_SOCK: u16 = 7;

const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;
const S_IFBLK: u32 = 0o060000;
const S_IFCHR: u32 = 0o020000;
const S_IFIFO: u32 = 0o010000;
const S_IFSOCK: u32 = 0o140000;

const TYPE_TO_MODE: [u32; 15] =
    [0, S_IFDIR, S_IFREG, S_IFLNK, S_IFBLK, S_IFCHR, S_IFIFO, S_IFSOCK, S_IFDIR, S_IFREG, S_IFLNK, S_IFBLK, S_IFCHR, S_IFIFO, S_IFSOCK];

const FLAG_CHECK: u32 = 2;

const FLAG_NAMES: [&str; 12] = [
    "UNCOMPRESSED_INODES",
    "UNCOMPRESSED_DATA",
    "CHECK",
    "UNCOMPRESSED_FRAGMENTS",
    "NO_FRAGMENTS",
    "ALWAYS_FRAGMENTS",
    "DUPLICATES_REMOVED",
    "EXPORTABLE",
    "UNCOMPRESSED_XATTRS",
    "NO_XATTRS",
    "COMPRESSOR_OPTIONS",
    "UNCOMPRESSED_IDS",
];

const NOT_COMPRESSED_BIT16: u32 = 1 << 15;
const NOT_COMPRESSED_BIT32: u32 = 1 << 24;

#[inline]
fn compressed_block_size(size: u32) -> u32 {
    size & !NOT_COMPRESSED_BIT32
}
#[inline]
fn is_compressed_block(size: u32) -> bool {
    size & NOT_COMPRESSED_BIT32 == 0
}

const HEADER_SIZE3: usize = 0x77;
const FRAG_EMPTY: u32 = u32::MAX;

#[inline]
fn g16(p: &[u8], be: bool) -> u16 {
    let a = [p[0], p[1]];
    if be { u16::from_be_bytes(a) } else { u16::from_le_bytes(a) }
}
#[inline]
fn g32(p: &[u8], be: bool) -> u32 {
    let a = [p[0], p[1], p[2], p[3]];
    if be { u32::from_be_bytes(a) } else { u32::from_le_bytes(a) }
}
#[inline]
fn g64(p: &[u8], be: bool) -> u64 {
    let a: [u8; 8] = p[..8].try_into().unwrap();
    if be { u64::from_be_bytes(a) } else { u64::from_le_bytes(a) }
}
#[inline]
fn le16(p: &[u8]) -> u16 {
    g16(p, false)
}
#[inline]
fn le32(p: &[u8]) -> u32 {
    g32(p, false)
}
#[inline]
fn le64(p: &[u8]) -> u64 {
    g64(p, false)
}

fn data_err() -> SzError {
    SzError::Data(String::new())
}

/// FlagsToString (PropVariantUtils.cpp) for a name table.
pub(crate) fn flags_to_string(names: &[&str], mut flags: u32) -> String {
    let mut s = String::new();
    for (i, name) in names.iter().enumerate() {
        let flag = 1u32 << i;
        if flags & flag != 0 && !name.is_empty() {
            if !s.is_empty() {
                s.push(' ');
            }
            s.push_str(name);
            flags &= !flag;
        }
    }
    if flags != 0 {
        if !s.is_empty() {
            s.push(' ');
        }
        s.push_str(&format!("0x{flags:X}"));
    }
    s
}

/// CHeader.
#[derive(Debug, Clone, Default)]
pub struct Header {
    pub be: bool,
    pub several_methods: bool,
    pub num_uids: u8,
    pub num_gids: u8,
    pub num_inodes: u32,
    pub ctime: u32,
    pub block_size: u32,
    pub num_frags: u32,
    pub method: u16,
    pub block_size_log: u16,
    pub flags: u16,
    pub num_ids: u16,
    pub major: u16,
    pub minor: u16,
    pub root_inode: u64,
    pub size: u64,
    pub uid_table: u64,
    pub gid_table: u64,
    pub xattr_id_table: u64,
    pub inode_table: u64,
    pub dir_table: u64,
    pub frag_table: u64,
    pub lookup_table: u64,
}

impl Header {
    fn parse3(&mut self, p: &[u8]) {
        let be = self.be;
        self.method = METHOD_ZLIB;
        self.size = g32(&p[0x08..], be) as u64;
        self.uid_table = g32(&p[0x0C..], be) as u64;
        self.gid_table = g32(&p[0x10..], be) as u64;
        self.inode_table = g32(&p[0x14..], be) as u64;
        self.dir_table = g32(&p[0x18..], be) as u64;
        self.block_size = g16(&p[0x20..], be) as u32;
        self.block_size_log = g16(&p[0x22..], be);
        self.flags = p[0x24] as u16;
        self.num_uids = p[0x25];
        self.num_gids = p[0x26];
        self.ctime = g32(&p[0x27..], be);
        self.root_inode = g64(&p[0x2B..], be);
        self.num_frags = 0;
        self.frag_table = self.uid_table;
        if self.major >= 2 {
            self.block_size = g32(&p[0x33..], be);
            self.num_frags = g32(&p[0x37..], be);
            self.frag_table = g32(&p[0x3B..], be) as u64;
            if self.major == 3 {
                self.size = g64(&p[0x3F..], be);
                self.uid_table = g64(&p[0x47..], be);
                self.gid_table = g64(&p[0x4F..], be);
                self.inode_table = g64(&p[0x57..], be);
                self.dir_table = g64(&p[0x5F..], be);
                self.frag_table = g64(&p[0x67..], be);
                self.lookup_table = g64(&p[0x6F..], be);
            }
        }
    }

    fn parse4(&mut self, p: &[u8]) {
        self.ctime = le32(&p[0x08..]);
        self.block_size = le32(&p[0x0C..]);
        self.num_frags = le32(&p[0x10..]);
        self.method = le16(&p[0x14..]);
        self.block_size_log = le16(&p[0x16..]);
        self.flags = le16(&p[0x18..]);
        self.num_ids = le16(&p[0x1A..]);
        self.root_inode = le64(&p[0x20..]);
        self.size = le64(&p[0x28..]);
        self.uid_table = le64(&p[0x30..]);
        self.xattr_id_table = le64(&p[0x38..]);
        self.inode_table = le64(&p[0x40..]);
        self.dir_table = le64(&p[0x48..]);
        self.frag_table = le64(&p[0x50..]);
        self.lookup_table = le64(&p[0x58..]);
        self.gid_table = 0;
    }

    /// CHeader::Parse (`p` holds at least 0x77 bytes).
    pub fn parse(&mut self, p: &[u8]) -> bool {
        *self = Header::default();
        match le32(p) {
            SIGNATURE32_LE => {}
            SIGNATURE32_BE => self.be = true,
            SIGNATURE32_LZ => self.several_methods = true,
            SIGNATURE32_B2 => {
                self.several_methods = true;
                self.be = true;
            }
            _ => return false,
        }
        let be = self.be;
        self.num_inodes = g32(&p[4..], be);
        self.major = g16(&p[0x1C..], be);
        self.minor = g16(&p[0x1E..], be);
        if self.major <= 3 {
            self.parse3(p);
        } else {
            if be {
                return false;
            }
            self.parse4(p);
        }
        self.inode_table < self.dir_table
            && self.dir_table <= self.frag_table
            && self.frag_table <= self.size
            && self.uid_table <= self.size
            && self.block_size_log >= 12
            && self.block_size_log < 31
            && self.block_size == 1u32 << self.block_size_log
    }

    pub fn is_supported(&self) -> bool {
        self.major > 0 && self.major <= 4 && self.block_size_log <= 23
    }
    pub fn is_old_version(&self) -> bool {
        self.major < 4
    }
    pub fn need_check_data(&self) -> bool {
        (self.flags as u32) & (1 << FLAG_CHECK) != 0
    }
    pub fn file_name_offset(&self) -> usize {
        if self.major <= 2 {
            3
        } else if self.major == 3 {
            5
        } else {
            8
        }
    }
    pub fn sym_link_offset(&self) -> usize {
        if self.major <= 1 {
            5
        } else if self.major <= 2 {
            6
        } else if self.major == 3 {
            18
        } else {
            24
        }
    }
    pub fn spec_guid_index(&self) -> u32 {
        if self.major <= 1 { 0xF } else { 0xFF }
    }
}

/// CNode.
#[derive(Debug, Clone, Copy)]
struct Node {
    typ: u16,
    mode: u16,
    uid: u16,
    gid: u16,
    frag: u32,
    offset: u32,
    file_size: u64,
    start_block: u64,
}

impl Default for Node {
    fn default() -> Self {
        Node { typ: 0, mode: 0, uid: 0, gid: 0, frag: FRAG_EMPTY, offset: 0, file_size: 0, start_block: 0 }
    }
}

impl Node {
    fn is_dir(&self) -> bool {
        self.typ == TYPE_DIR || self.typ == TYPE_DIR + 7
    }
    fn is_link(&self) -> bool {
        self.typ == TYPE_LNK || self.typ == TYPE_LNK + 7
    }
    fn get_size(&self) -> u64 {
        if self.is_dir() { 0 } else { self.file_size }
    }
    fn there_are_frags(&self) -> bool {
        self.frag != FRAG_EMPTY
    }
    fn num_blocks(&self, h: &Header) -> u64 {
        (self.file_size >> h.block_size_log) + (!self.there_are_frags() && (self.file_size & (h.block_size as u64 - 1)) != 0) as u64
    }

    fn parse1(&mut self, p: &[u8], h: &Header) -> u32 {
        let be = h.be;
        let size = p.len() as u32;
        if size < 4 {
            return 0;
        }
        {
            let t = g16(p, be) as u32;
            if be {
                self.typ = (t >> 12) as u16;
                self.mode = (t & 0xFFF) as u16;
                self.uid = (p[2] >> 4) as u16;
                self.gid = (p[2] & 0xF) as u16;
            } else {
                self.typ = (t & 0xF) as u16;
                self.mode = (t >> 4) as u16;
                self.uid = (p[2] & 0xF) as u16;
                self.gid = (p[2] >> 4) as u16;
            }
        }
        self.file_size = 0;
        self.start_block = 0;
        self.frag = FRAG_EMPTY;

        if self.typ == 0 {
            let t = p[3];
            if be {
                self.typ = (t >> 4) as u16;
                self.offset = (t & 0xF) as u32;
            } else {
                self.typ = (t & 0xF) as u16;
                self.offset = (t >> 4) as u32;
            }
            return if self.typ == TYPE_FIFO || self.typ == TYPE_SOCK { 4 } else { 0 };
        }

        self.typ -= 1;
        self.uid = self.uid.wrapping_add((self.typ / 5) * 16);
        self.typ = (self.typ % 5) + 1;

        if self.typ == TYPE_FILE {
            if size < 15 {
                return 0;
            }
            self.start_block = g32(&p[7..], be) as u64;
            let t = g32(&p[11..], be);
            self.file_size = t as u64;
            let mut num_blocks = t >> h.block_size_log;
            if t & (h.block_size - 1) != 0 {
                num_blocks += 1;
            }
            let pos = num_blocks as u64 * 2 + 15;
            return if pos <= size as u64 { pos as u32 } else { 0 };
        }

        if self.typ == TYPE_DIR {
            if size < 14 {
                return 0;
            }
            let t = g32(&p[3..], be);
            if be {
                self.file_size = (t >> 13) as u64;
                self.offset = t & 0x1FFF;
            } else {
                self.file_size = (t & 0x7FFFF) as u64;
                self.offset = t >> 19;
            }
            let sb = g32(&p[10..], be);
            self.start_block = if be { sb & 0xFF_FFFF } else { sb >> 8 } as u64;
            return 14;
        }

        if size < 5 {
            return 0;
        }

        if self.typ == TYPE_LNK {
            let len = g16(&p[3..], be) as u32;
            self.file_size = len as u64;
            let len = len + 5;
            return if len <= size { len } else { 0 };
        }
        5
    }

    fn parse2(&mut self, p: &[u8], h: &Header) -> u32 {
        let be = h.be;
        let size = p.len() as u32;
        if size < 4 {
            return 0;
        }
        {
            let t = g16(p, be) as u32;
            if be {
                self.typ = (t >> 12) as u16;
                self.mode = (t & 0xFFF) as u16;
            } else {
                self.typ = (t & 0xF) as u16;
                self.mode = (t >> 4) as u16;
            }
        }
        self.uid = p[2] as u16;
        self.gid = p[3] as u16;

        if self.typ == TYPE_FILE {
            if size < 24 {
                return 0;
            }
            self.start_block = g32(&p[8..], be) as u64;
            self.frag = g32(&p[12..], be);
            self.offset = g32(&p[16..], be);
            let t = g32(&p[20..], be);
            self.file_size = t as u64;
            let mut num_blocks = t >> h.block_size_log;
            if !self.there_are_frags() && (t & (h.block_size - 1)) != 0 {
                num_blocks += 1;
            }
            let pos = num_blocks as u64 * 4 + 24;
            return if pos <= size as u64 { pos as u32 } else { 0 };
        }

        self.file_size = 0;
        self.start_block = 0;
        self.frag = FRAG_EMPTY;

        if self.typ == TYPE_DIR {
            if size < 15 {
                return 0;
            }
            let t = g32(&p[4..], be);
            if be {
                self.file_size = (t >> 13) as u64;
                self.offset = t & 0x1FFF;
            } else {
                self.file_size = (t & 0x7FFFF) as u64;
                self.offset = t >> 19;
            }
            let sb = g32(&p[11..], be);
            self.start_block = if be { sb & 0xFF_FFFF } else { sb >> 8 } as u64;
            return 15;
        }

        if self.typ == TYPE_DIR + 7 {
            if size < 18 {
                return 0;
            }
            let t = g32(&p[4..], be);
            let t2 = g16(&p[7..], be) as u32;
            if be {
                self.file_size = (t >> 5) as u64;
                self.offset = t2 & 0x1FFF;
            } else {
                self.file_size = (t & 0x7FF_FFFF) as u64;
                self.offset = t2 >> 3;
            }
            let sb = g32(&p[12..], be);
            self.start_block = if be { sb & 0xFF_FFFF } else { sb >> 8 } as u64;
            let i_count = g16(&p[16..], be) as u32;
            let mut pos = 18u32;
            for _ in 0..i_count {
                if pos + 8 > size {
                    return 0;
                }
                pos += 8 + p[(pos + 7) as usize] as u32 + 1;
                if pos > size {
                    return 0;
                }
            }
            return pos;
        }

        if self.typ == TYPE_FIFO || self.typ == TYPE_SOCK {
            return 4;
        }
        if size < 6 {
            return 0;
        }
        if self.typ == TYPE_LNK {
            let len = g16(&p[4..], be) as u32;
            self.file_size = len as u64;
            let len = len + 6;
            return if len <= size { len } else { 0 };
        }
        if self.typ == TYPE_BLK || self.typ == TYPE_CHR {
            return 6;
        }
        0
    }

    fn parse3(&mut self, p: &[u8], h: &Header) -> u32 {
        let be = h.be;
        let size = p.len() as u32;
        if size < 12 {
            return 0;
        }
        {
            let t = g16(p, be) as u32;
            if be {
                self.typ = (t >> 12) as u16;
                self.mode = (t & 0xFFF) as u16;
            } else {
                self.typ = (t & 0xF) as u16;
                self.mode = (t >> 4) as u16;
            }
        }
        self.uid = p[2] as u16;
        self.gid = p[3] as u16;
        self.file_size = 0;
        self.start_block = 0;

        if self.typ == TYPE_FILE || self.typ == TYPE_FILE + 7 {
            let offset = if self.typ == TYPE_FILE {
                if size < 32 {
                    return 0;
                }
                self.start_block = g64(&p[12..], be);
                self.frag = g32(&p[20..], be);
                self.offset = g32(&p[24..], be);
                self.file_size = g32(&p[28..], be) as u64;
                32
            } else {
                if size < 40 {
                    return 0;
                }
                self.start_block = g64(&p[16..], be);
                self.frag = g32(&p[24..], be);
                self.offset = g32(&p[28..], be);
                self.file_size = g64(&p[32..], be);
                40
            };
            let pos = self.num_blocks(h).saturating_mul(4).saturating_add(offset);
            return if pos <= size as u64 { pos as u32 } else { 0 };
        }

        if size < 16 {
            return 0;
        }

        if self.typ == TYPE_DIR {
            if size < 28 {
                return 0;
            }
            let t = g32(&p[16..], be);
            if be {
                self.file_size = (t >> 13) as u64;
                self.offset = t & 0x1FFF;
            } else {
                self.file_size = (t & 0x7FFFF) as u64;
                self.offset = t >> 19;
            }
            self.start_block = g32(&p[20..], be) as u64;
            return 28;
        }

        if self.typ == TYPE_DIR + 7 {
            if size < 31 {
                return 0;
            }
            let t = g32(&p[16..], be);
            let t2 = g16(&p[19..], be) as u32;
            if be {
                self.file_size = (t >> 5) as u64;
                self.offset = t2 & 0x1FFF;
            } else {
                self.file_size = (t & 0x7FF_FFFF) as u64;
                self.offset = t2 >> 3;
            }
            self.start_block = g32(&p[21..], be) as u64;
            let i_count = g16(&p[25..], be) as u32;
            let mut pos = 31u32;
            for _ in 0..i_count {
                if pos + 9 > size {
                    return 0;
                }
                pos += 9 + p[(pos + 8) as usize] as u32 + 1;
                if pos > size {
                    return 0;
                }
            }
            return pos;
        }

        if self.typ == TYPE_FIFO || self.typ == TYPE_SOCK {
            return 16;
        }
        if size < 18 {
            return 0;
        }
        if self.typ == TYPE_LNK {
            let len = g16(&p[16..], be) as u32;
            self.file_size = len as u64;
            let len = len + 18;
            return if len <= size { len } else { 0 };
        }
        if self.typ == TYPE_BLK || self.typ == TYPE_CHR {
            return 18;
        }
        0
    }

    fn parse4(&mut self, p: &[u8], h: &Header) -> u32 {
        let size = p.len() as u32;
        if size < 20 {
            return 0;
        }
        self.typ = le16(p);
        self.mode = le16(&p[2..]);
        self.uid = le16(&p[4..]);
        self.gid = le16(&p[6..]);
        self.file_size = 0;
        self.start_block = 0;

        if self.typ == TYPE_FILE || self.typ == TYPE_FILE + 7 {
            let offset = if self.typ == TYPE_FILE {
                if size < 32 {
                    return 0;
                }
                self.start_block = le32(&p[16..]) as u64;
                self.frag = le32(&p[20..]);
                self.offset = le32(&p[24..]);
                self.file_size = le32(&p[28..]) as u64;
                32
            } else {
                if size < 56 {
                    return 0;
                }
                self.start_block = le64(&p[16..]);
                self.file_size = le64(&p[24..]);
                self.frag = le32(&p[44..]);
                self.offset = le32(&p[48..]);
                56
            };
            let pos = self.num_blocks(h).saturating_mul(4).saturating_add(offset);
            return if pos <= size as u64 { pos as u32 } else { 0 };
        }

        if self.typ == TYPE_DIR {
            if size < 32 {
                return 0;
            }
            self.start_block = le32(&p[16..]) as u64;
            self.file_size = le16(&p[24..]) as u64;
            self.offset = le16(&p[26..]) as u32;
            return 32;
        }

        if self.typ == TYPE_DIR + 7 {
            if size < 40 {
                return 0;
            }
            self.file_size = le32(&p[20..]) as u64;
            self.start_block = le32(&p[24..]) as u64;
            let i_count = le16(&p[32..]) as u32;
            self.offset = le16(&p[34..]) as u32;
            let mut pos = 40u32;
            for _ in 0..i_count {
                if pos + 12 > size {
                    return 0;
                }
                let name_len = le32(&p[(pos + 8) as usize..]);
                pos = pos.wrapping_add(12).wrapping_add(name_len).wrapping_add(1);
                if pos > size || name_len > (1 << 10) {
                    return 0;
                }
            }
            return pos;
        }

        let mut offset: u32 = 20;
        match self.typ {
            t if t == TYPE_FIFO || t == TYPE_FIFO + 7 || t == TYPE_SOCK || t == TYPE_SOCK + 7 => {}
            t if t == TYPE_LNK || t == TYPE_LNK + 7 => {
                if size < 24 {
                    return 0;
                }
                let len = le32(&p[20..]);
                self.file_size = len as u64;
                offset = len.wrapping_add(24);
                if size < offset || len > (1 << 30) {
                    return 0;
                }
            }
            t if t == TYPE_BLK || t == TYPE_BLK + 7 || t == TYPE_CHR || t == TYPE_CHR + 7 => {
                if size < 24 {
                    return 0;
                }
                offset = 24;
            }
            _ => return 0,
        }
        if self.typ >= 8 {
            if size < offset + 4 {
                return 0;
            }
            offset += 4;
        }
        offset
    }
}

/// CItem.
#[derive(Debug, Clone, Copy)]
struct Item {
    node: i32,
    parent: i32,
    ptr: u32,
}

/// CData.
#[derive(Debug, Default)]
struct Data {
    data: Vec<u8>,
    pack_pos: Vec<u32>,
    unpack_pos: Vec<u32>,
}

/// CFrag.
#[derive(Debug, Clone, Copy)]
struct Frag {
    start_block: u64,
    size: u32,
}

/// LzmaDecode (LzmaDec.c) over an `LzmaDec` that is reused between calls.
/// Returns `(dest_len, src_len, status)`; `Err(Data)` for SZ_ERROR_DATA / SZ_ERROR_INPUT_EOF,
/// `Err(Unsupported)` for bad properties.
pub(crate) fn lzma_decode(
    dec: &mut LzmaDec,
    dic_buf: &mut Vec<u8>,
    out: &mut Vec<u8>,
    dest_len: usize,
    src: &[u8],
    props: &[u8],
) -> Result<(usize, usize, LzmaStatus)> {
    const RC_INIT_SIZE: usize = 5;
    if src.len() < RC_INIT_SIZE {
        return Err(data_err());
    }
    dec.allocate_probs(props)?;
    let mut dic = std::mem::take(dic_buf);
    dic.clear();
    dic.resize(dest_len, 0);
    dec.set_dic(dic);
    dec.init();
    let r = dec.decode_to_dic(dest_len, src, FinishMode::End);
    let written = dec.dic_pos;
    let dic = dec.take_dic();
    out.extend_from_slice(&dic[..written]);
    *dic_buf = dic;
    if r.res != SRes::Ok || r.status == LzmaStatus::NeedsMoreInput {
        return Err(data_err());
    }
    Ok((written, r.consumed, r.status))
}

/// Bounded output: appends to a `Vec` but fails (like CBufPtrSeqOutStream returning E_FAIL)
/// once `limit` bytes are exceeded.
struct BoundedVecWriter<'a> {
    out: &'a mut Vec<u8>,
    limit: usize,
}

impl Write for BoundedVecWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let rem = self.limit.saturating_sub(self.out.len());
        if rem == 0 {
            return Err(SzError::Data("output buffer overflow".into()).into());
        }
        let n = rem.min(buf.len());
        self.out.extend_from_slice(&buf[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Per-thread decoding state: the method detection flags of CHandler, the decoder objects, the
/// input buffer and the handler's single cached data block (`_cachedBlock`, which lets consecutive
/// small files share one decoded fragment block).
pub(crate) struct Codec {
    method: u16,
    several_methods: bool,
    no_props_lzma: bool,
    need_check_lzma: bool,
    block_size: u32,
    zlib: Option<ZlibDecoder>,
    lzma: Option<LzmaDec>,
    lzma_dic: Vec<u8>,
    zstd: Option<sz_zstd::ZstdDecoder>,
    xz: Option<Box<sz_xz::XzUnpacker>>,
    in_buf: Vec<u8>,
    cached_block: Vec<u8>,
    cached_start: u64,
    cached_pack: u32,
    cached_unpack: u32,
}

impl Codec {
    fn new(h: &Header, no_props_lzma: bool, need_check_lzma: bool, method: u16) -> Self {
        Codec {
            method,
            several_methods: h.several_methods,
            no_props_lzma,
            need_check_lzma,
            block_size: h.block_size,
            zlib: None,
            lzma: None,
            lzma_dic: Vec::new(),
            zstd: None,
            xz: None,
            in_buf: Vec::new(),
            cached_block: Vec::new(),
            cached_start: 0,
            cached_pack: 0,
            cached_unpack: 0,
        }
    }

    fn clear_cache(&mut self) {
        self.cached_start = 0;
        self.cached_pack = 0;
        self.cached_unpack = 0;
    }

    fn read_byte(stream: &dyn InStream, pos: u64) -> Result<u8> {
        let mut b = [0u8; 1];
        stream.read_exact_at(pos, &mut b).map_err(|_| data_err())?;
        Ok(b[0])
    }

    /// CHandler::Decompress: decodes the `in_size` bytes at `pos`, appending to `out`.
    /// `bounded` = output limited to `out_size_max` also for ZLIB (data blocks); metadata ZLIB
    /// output goes to a dynamic buffer in 7-Zip.
    fn decompress(
        &mut self,
        stream: &dyn InStream,
        pos: u64,
        in_size: u32,
        out: &mut Vec<u8>,
        out_size_max: u32,
        bounded: bool,
    ) -> Result<()> {
        let mut method = self.method;
        if self.several_methods {
            let b = Self::read_byte(stream, pos)?;
            method = if b == 0x5D { METHOD_LZMA } else { METHOD_ZLIB };
        }
        if method == METHOD_ZLIB && self.need_check_lzma {
            let b = Self::read_byte(stream, pos)?;
            if b == 0 {
                self.no_props_lzma = true;
                method = METHOD_LZMA;
                self.method = METHOD_LZMA;
            }
            self.need_check_lzma = false;
        }

        let in_size_us = in_size as usize;
        if self.in_buf.len() < in_size_us {
            self.in_buf.resize(in_size_us, 0);
        }
        // ReadStream_FALSE (for ZLIB 7-Zip reads through a limited stream: a short read shows up
        // as a decoding error, which gives the same result).
        stream.read_exact_at(pos, &mut self.in_buf[..in_size_us]).map_err(|e| match e.kind() {
            std::io::ErrorKind::UnexpectedEof => data_err(),
            _ => SzError::Io(e),
        })?;
        let input = &self.in_buf[..in_size_us];
        let start_len = out.len();

        match method {
            METHOD_ZLIB => {
                let dec = self.zlib.get_or_insert_with(ZlibDecoder::new);
                let mut inp: &[u8] = input;
                if bounded {
                    let mut w = BoundedVecWriter { out, limit: start_len + out_size_max as usize };
                    sz_core::Decoder::decode(dec, &mut inp, &mut w, None, None)?;
                } else {
                    sz_core::Decoder::decode(dec, &mut inp, out, None, None)?;
                }
                if sz_core::Decoder::in_processed(dec) != Some(in_size as u64) {
                    return Err(data_err());
                }
            }
            METHOD_LZO => {
                out.resize(start_len + out_size_max as usize, 0);
                let r = lzo_decode(&mut out[start_len..], input);
                let Some((dest_len, src_len)) = r else {
                    out.truncate(start_len);
                    return Err(data_err());
                };
                out.truncate(start_len + dest_len);
                if src_len != in_size_us {
                    return Err(data_err());
                }
            }
            METHOD_LZMA => {
                let mut props = [0u8; 5];
                let mut src = input;
                let mut dest_len = out_size_max as usize;
                if self.no_props_lzma {
                    props[0] = 0x5D;
                    props[1..5].copy_from_slice(&self.block_size.to_le_bytes());
                } else {
                    const PROPS_SIZE: usize = 5 + 8;
                    if in_size_us < PROPS_SIZE {
                        return Err(data_err());
                    }
                    props.copy_from_slice(&src[..5]);
                    let out_size = le64(&src[5..]);
                    if out_size > out_size_max as u64 {
                        return Err(data_err());
                    }
                    dest_len = out_size as usize;
                    src = &src[PROPS_SIZE..];
                }
                let dec = self.lzma.get_or_insert_with(LzmaDec::new);
                let (_, src_len, status) = lzma_decode(dec, &mut self.lzma_dic, out, dest_len, src, &props)?;
                if status != LzmaStatus::FinishedWithMark && status != LzmaStatus::MaybeFinishedWithoutMark {
                    return Err(data_err());
                }
                if src_len != src.len() {
                    return Err(data_err());
                }
            }
            METHOD_ZSTD => {
                let dec = self.zstd.get_or_insert_with(sz_zstd::ZstdDecoder::new);
                sz_core::Decoder::set_finish_mode(dec, true);
                let mut inp: &[u8] = input;
                let mut w = BoundedVecWriter { out, limit: start_len + out_size_max as usize };
                sz_core::Decoder::decode(dec, &mut inp, &mut w, None, None)?;
                let ri = *dec.res_info();
                if ri.is_non_finished_frame || ri.extra_size != 0 || dec.in_processed_size() != in_size as u64 {
                    return Err(data_err());
                }
            }
            METHOD_XZ => {
                let xz = self.xz.get_or_insert_with(|| Box::new(sz_xz::XzUnpacker::new()));
                return xz_decode(xz, input, out, out_size_max as usize);
            }
            _ => return Err(SzError::Unsupported(format!("SquashFS method {method}"))),
        }
        Ok(())
    }
}

/// Whether XZ-compressed SquashFS blocks can be decoded (the sz-xz decoder is wired in).
pub fn xz_available() -> bool {
    true
}

/// XzUnpacker_CodeFull for one block: the xz stream must be finished and use all input.
fn xz_decode(xz: &mut sz_xz::XzUnpacker, input: &[u8], out: &mut Vec<u8>, out_size_max: usize) -> Result<()> {
    use sz_xz::{CoderFinishMode, CoderStatus, XzError};
    xz.init();
    let start = out.len();
    out.resize(start + out_size_max, 0);
    let r = xz.code(Some(&mut out[start..]), out_size_max, input, true, CoderFinishMode::End);
    out.truncate(start + r.dest_len.min(out_size_max));
    if let Err(e) = r.res {
        return Err(match e {
            XzError::Unsupported => SzError::Unsupported("xz".into()),
            XzError::Mem => SzError::OutOfMemory,
            XzError::Fail => SzError::Other("xz decoder failure".into()),
            _ => data_err(),
        });
    }
    if r.status != CoderStatus::NeedsMoreInput || !xz.is_stream_was_finished() {
        return Err(data_err());
    }
    if r.src_len != input.len() {
        return Err(data_err());
    }
    Ok(())
}

/// Block list of one file (`_blockCompressed`, `_blockOffsets` filled by GetPackSize).
#[derive(Debug, Default, Clone)]
struct BlockList {
    compressed: Vec<bool>,
    offsets: Vec<u64>,
}

/// Everything parsed at open time; shared (read-only) by the handler, extraction workers and
/// item streams.
pub(crate) struct Archive {
    h: Header,
    stream: InStreamRef,
    items: Vec<Item>,
    nodes: Vec<Node>,
    nodes_pos: Vec<u32>,
    inodes: Data,
    dirs: Data,
    frags: Vec<Frag>,
    uids: Vec<u8>,
    gids: Vec<u8>,
    size_calculated: u64,
    utf8: bool,
    method: u16,
    no_props_lzma: bool,
    need_check_lzma: bool,
}

/// Open-time state (CHandler members used by Open2).
struct Opener<'a> {
    h: Header,
    stream: &'a dyn InStream,
    codec: Codec,
    items: Vec<Item>,
    nodes: Vec<Node>,
    nodes_pos: Vec<u32>,
    inodes: Data,
    dirs: Data,
    utf8: bool,
    cb: &'a dyn OpenCallback,
}

impl Opener<'_> {
    /// ReadMetadataBlock: `pack_size` in = allowed limit, returns the real pack size.
    fn read_metadata_block(&mut self, pos: u64, pack_size: u32, out: &mut Vec<u8>) -> Result<u32> {
        let offset: u32 = if self.h.need_check_data() { 3 } else { 2 };
        if offset > pack_size {
            return Err(data_err());
        }
        let mut temp = [0u8; 3];
        self.stream.read_exact_at(pos, &mut temp[..offset as usize]).map_err(|_| data_err())?;
        let mut size = g16(&temp, self.h.be) as u32;
        let is_compressed = size & NOT_COMPRESSED_BIT16 == 0;
        if size != NOT_COMPRESSED_BIT16 {
            size &= !NOT_COMPRESSED_BIT16;
        }
        if size > METADATA_BLOCK_SIZE {
            return Err(data_err());
        }
        let pack_size2 = offset + size;
        if pack_size2 > pack_size {
            return Err(data_err());
        }
        let data_pos = pos + offset as u64;
        if is_compressed {
            self.codec.decompress(self.stream, data_pos, size, out, METADATA_BLOCK_SIZE, false)?;
        } else {
            let start = out.len();
            out.resize(start + size as usize, 0);
            self.stream.read_exact_at(data_pos, &mut out[start..]).map_err(|_| data_err())?;
        }
        Ok(pack_size2)
    }

    fn read_metadata_block2(&mut self, pos: u64) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.read_metadata_block(pos, METADATA_BLOCK_SIZE + 3, &mut out)?;
        Ok(out)
    }

    fn read_data(&mut self, start: u64, end: u64) -> Result<Data> {
        if end < start {
            return Err(data_err());
        }
        let size64 = end - start;
        if size64 >= 1 << 32 {
            return Err(data_err());
        }
        let size = size64 as u32;
        let mut data = Data::default();
        let mut out = Vec::new();
        let mut pack_pos = 0u32;
        while pack_pos != size {
            data.pack_pos.push(pack_pos);
            data.unpack_pos.push(out.len() as u32);
            let pack_size = self.read_metadata_block(start + pack_pos as u64, size - pack_pos, &mut out)?;
            if out.len() as u64 > u32::MAX as u64 {
                return Err(data_err());
            }
            pack_pos += pack_size;
        }
        data.data = out;
        Ok(data)
    }

    fn open_dir(&mut self, parent: i32, start_block: u32, offset: u32, level: u32) -> Result<i32> {
        if level > NUM_DIR_LEVELS_MAX {
            return Err(data_err());
        }
        let bi = self.inodes.pack_pos.binary_search(&start_block).map_err(|_| data_err())?;
        let unpack_pos = self.inodes.unpack_pos[bi].checked_add(offset).ok_or_else(data_err)?;
        let node_index = self.nodes_pos.binary_search(&unpack_pos).map_err(|_| data_err())?;
        let n = self.nodes[node_index];
        if !n.is_dir() {
            return Ok(node_index as i32);
        }
        if n.start_block as u32 as u64 != n.start_block {
            return Err(data_err());
        }
        let bi = self.dirs.pack_pos.binary_search(&(n.start_block as u32)).map_err(|_| data_err())?;
        let unpack_pos = self.dirs.unpack_pos[bi].checked_add(n.offset).ok_or_else(data_err)?;
        if unpack_pos as usize > self.dirs.data.len() {
            return Err(data_err());
        }
        let mut rem = self.dirs.data.len() as u32 - unpack_pos;
        let mut p = unpack_pos as usize;
        let mut file_size = n.file_size as u32;
        // for some squashfs files: fileSize = rem + 3  !!!
        if self.h.major >= 3 {
            if file_size < 3 {
                return Err(data_err());
            }
            file_size -= 3;
        }
        if file_size > rem {
            return Err(data_err());
        }
        rem = file_size;

        let be = self.h.be;
        let name_offset = self.h.file_name_offset() as u32;
        // (StartBlock, Offset) of each new item
        let mut temp_items: Vec<(u32, u32)> = Vec::new();
        while rem != 0 {
            let count;
            let temp_start_block;
            {
                let d = &self.dirs.data;
                if self.h.major <= 2 {
                    if rem < 4 {
                        return Err(data_err());
                    }
                    count = d[p] as u32;
                    let sb = g32(&d[p..], be);
                    temp_start_block = if be { sb & 0xFF_FFFF } else { sb >> 8 };
                    p += 4;
                    rem -= 4;
                } else {
                    if self.h.major == 3 {
                        if rem < 9 {
                            return Err(data_err());
                        }
                        count = d[p] as u32;
                        p += 1;
                        rem -= 1;
                    } else {
                        if rem < 12 {
                            return Err(data_err());
                        }
                        count = le32(&d[p..]);
                        p += 4;
                        rem -= 4;
                    }
                    temp_start_block = g32(&d[p..], be);
                    p += 8;
                    rem -= 8;
                }
            }
            let count = count.wrapping_add(1);
            let mut i = 0u32;
            while i < count {
                i += 1;
                if rem == 0 {
                    return Err(data_err());
                }
                if rem < name_offset {
                    return Err(data_err());
                }
                if self.items.len() as u32 >= NUM_FILES_MAX {
                    return Err(data_err());
                }
                let num_files = self.items.len() as u64;
                if num_files & 0xFFFF == 0 {
                    self.cb.open_set_completed(Some(num_files), None)?;
                }
                let d = &self.dirs.data;
                let item = Item { node: -1, parent, ptr: p as u32 };
                let (t_offset, size);
                if self.h.is_old_version() {
                    let t = g16(&d[p..], be) as u32;
                    t_offset = if be { t >> 3 } else { t & 0x1FFF };
                    size = d[p + 2] as u32;
                } else {
                    t_offset = le16(&d[p..]) as u32;
                    size = le16(&d[p + 6..]) as u32;
                }
                p += name_offset as usize;
                rem -= name_offset;
                let size = size + 1;
                if rem < size {
                    return Err(data_err());
                }
                if self.utf8 {
                    let name = &d[p..p + size as usize];
                    let name = match name.iter().position(|&c| c == 0) {
                        Some(z) => &name[..z],
                        None => name,
                    };
                    if std::str::from_utf8(name).is_err() {
                        self.utf8 = false;
                    }
                }
                p += size as usize;
                rem -= size;
                self.items.push(item);
                temp_items.push((temp_start_block, t_offset));
            }
        }

        let start_item_index = self.items.len() - temp_items.len();
        for (i, &(sb, off)) in temp_items.iter().enumerate() {
            let index = start_item_index + i;
            let node = self.open_dir(index as i32, sb, off, level + 1)?;
            self.items[index].node = node;
        }
        Ok(node_index as i32)
    }
}

/// Converts open-time errors: everything that is S_FALSE in 7-Zip becomes "not an archive".
fn open_err(e: SzError) -> SzError {
    match e {
        SzError::Io(_) | SzError::Aborted | SzError::OutOfMemory | SzError::Unsupported(_) => e,
        _ => SzError::NotArchive,
    }
}

impl Archive {
    fn open2(stream: InStreamRef, cb: &dyn OpenCallback) -> Result<Archive> {
        let mut buf = [0u8; HEADER_SIZE3];
        stream.read_exact_at(0, &mut buf).map_err(|_| SzError::NotArchive)?;
        let mut h = Header::default();
        if !h.parse(&buf) {
            return Err(SzError::NotArchive);
        }
        if !h.is_supported() {
            return Err(SzError::Unsupported(format!("SquashFS {}.{}", h.major, h.minor)));
        }
        let need_check_lzma = match h.method {
            METHOD_ZLIB => true,
            METHOD_LZMA | METHOD_LZO | METHOD_XZ | METHOD_ZSTD => false,
            m => return Err(SzError::Unsupported(format!("SquashFS method {m}"))),
        };
        let codec = Codec::new(&h, false, need_check_lzma, h.method);
        let mut o = Opener {
            h: h.clone(),
            stream: stream.as_ref(),
            codec,
            items: Vec::new(),
            nodes: Vec::new(),
            nodes_pos: Vec::new(),
            inodes: Data::default(),
            dirs: Data::default(),
            utf8: true,
            cb,
        };

        let mut frags = Vec::new();
        if h.num_frags != 0 {
            if h.num_frags > NUM_FILES_MAX {
                return Err(SzError::NotArchive);
            }
            frags.reserve(h.num_frags as usize);
            let big_frag = (h.major > 2) as u32;
            let frag_ptrs_in_block_log = METADATA_BLOCK_SIZE_LOG - (3 + big_frag);
            let num_blocks = (h.num_frags + (1 << frag_ptrs_in_block_log) - 1) >> frag_ptrs_in_block_log;
            let num_blocks_bytes = (num_blocks as usize) << (2 + big_frag);
            let mut data = vec![0u8; num_blocks_bytes];
            stream.read_exact_at(h.frag_table, &mut data).map_err(|_| SzError::NotArchive)?;
            let be = h.be;
            for i in 0..num_blocks as usize {
                let offset = if big_frag != 0 { g64(&data[i * 8..], be) } else { g32(&data[i * 4..], be) as u64 };
                let buf = o.read_metadata_block2(offset).map_err(open_err)?;
                let unpack_size = buf.len() as u32;
                let mut rem_size = (h.num_frags << (3 + big_frag)) & (METADATA_BLOCK_SIZE - 1);
                if rem_size == 0 || i as u32 != num_blocks - 1 {
                    rem_size = METADATA_BLOCK_SIZE;
                }
                if unpack_size != rem_size {
                    return Err(SzError::NotArchive);
                }
                let mut j = 0usize;
                while j < unpack_size as usize {
                    if big_frag != 0 {
                        frags.push(Frag { start_block: g64(&buf[j..], be), size: g32(&buf[j + 8..], be) });
                        j += 16;
                    } else {
                        frags.push(Frag { start_block: g32(&buf[j..], be) as u64, size: g32(&buf[j + 4..], be) });
                        j += 8;
                    }
                }
            }
            if frags.len() as u32 != h.num_frags {
                return Err(SzError::NotArchive);
            }
        }

        o.inodes = o.read_data(h.inode_table, h.dir_table).map_err(open_err)?;
        o.dirs = o.read_data(h.dir_table, h.frag_table).map_err(open_err)?;

        let abs_offset = h.root_inode >> 16;
        if abs_offset >= 1 << 32 {
            return Err(SzError::NotArchive);
        }
        {
            let total_size = o.inodes.data.len() as u32;
            const MIN_NODE_PARSE_SIZE: u32 = 4;
            if h.num_inodes > total_size / MIN_NODE_PARSE_SIZE {
                return Err(SzError::NotArchive);
            }
            o.nodes_pos.reserve(h.num_inodes as usize);
            o.nodes.reserve(h.num_inodes as usize);
            let mut pos = 0u32;
            for _ in 0..h.num_inodes {
                let mut n = Node::default();
                let p = &o.inodes.data[pos as usize..];
                let size = match h.major {
                    1 => n.parse1(p, &h),
                    2 => n.parse2(p, &h),
                    3 => n.parse3(p, &h),
                    _ => n.parse4(p, &h),
                };
                if size == 0 {
                    return Err(SzError::NotArchive);
                }
                o.nodes_pos.push(pos);
                o.nodes.push(n);
                pos += size;
            }
            if pos != total_size {
                return Err(SzError::NotArchive);
            }
        }
        o.open_dir(-1, abs_offset as u32, (h.root_inode & 0xFFFF) as u32, 0).map_err(open_err)?;

        let mut uids;
        let mut gids = Vec::new();
        if h.major < 4 {
            uids = vec![0u8; h.num_uids as usize * 4];
            if !uids.is_empty() {
                stream.read_exact_at(h.uid_table, &mut uids).map_err(|_| SzError::NotArchive)?;
            }
            gids = vec![0u8; h.num_gids as usize * 4];
            if !gids.is_empty() {
                stream.read_exact_at(h.gid_table, &mut gids).map_err(|_| SzError::NotArchive)?;
            }
        } else {
            let size = h.num_ids as u32 * 4;
            uids = vec![0u8; size as usize];
            let num_blocks = size.div_ceil(METADATA_BLOCK_SIZE);
            let mut data = vec![0u8; (num_blocks as usize) << 3];
            stream.read_exact_at(h.uid_table, &mut data).map_err(|_| SzError::NotArchive)?;
            for i in 0..num_blocks as usize {
                let offset = le64(&data[i * 8..]);
                let buf = o.read_metadata_block2(offset).map_err(open_err)?;
                let mut rem_size = size & (METADATA_BLOCK_SIZE - 1);
                if rem_size == 0 || i as u32 != num_blocks - 1 {
                    rem_size = METADATA_BLOCK_SIZE;
                }
                if buf.len() != rem_size as usize {
                    return Err(SzError::NotArchive);
                }
                let at = METADATA_BLOCK_SIZE as usize * i;
                uids[at..at + rem_size as usize].copy_from_slice(&buf);
            }
        }

        let mut size_calculated = h.size;
        {
            const ALIGN_SIZE: u64 = 1 << 12;
            let rem = (0u64.wrapping_sub(h.size) & (ALIGN_SIZE - 1)) as usize;
            if rem != 0 {
                let mut buf = vec![0u8; rem];
                if stream.read_exact_at(h.size, &mut buf).is_ok() && buf.iter().all(|&b| b == 0) {
                    size_calculated = h.size + rem as u64;
                }
            }
        }

        let codec = o.codec;
        Ok(Archive {
            h,
            stream: stream.clone(),
            items: o.items,
            nodes: o.nodes,
            nodes_pos: o.nodes_pos,
            inodes: o.inodes,
            dirs: o.dirs,
            frags,
            uids,
            gids,
            size_calculated,
            utf8: o.utf8,
            method: codec.method,
            no_props_lzma: codec.no_props_lzma,
            need_check_lzma: codec.need_check_lzma,
        })
    }

    fn new_codec(&self) -> Codec {
        Codec::new(&self.h, self.no_props_lzma, self.need_check_lzma, self.method)
    }

    fn node_of(&self, index: usize) -> &Node {
        &self.nodes[self.items[index].node as usize]
    }

    fn name_bytes(&self, item: &Item) -> &[u8] {
        let d = &self.dirs.data;
        let p = item.ptr as usize;
        let size = if self.h.is_old_version() { d[p + 2] as usize } else { g16(&d[p + 6..], self.h.be) as usize } + 1;
        let name = &d[p + self.h.file_name_offset()..p + self.h.file_name_offset() + size];
        match name.iter().position(|&c| c == 0) {
            Some(z) => &name[..z],
            None => name,
        }
    }

    /// GetPath (bytes, `/` separated).
    fn path_bytes(&self, index: usize) -> Vec<u8> {
        let mut parts = Vec::new();
        let mut i = index as i32;
        while i >= 0 {
            let item = &self.items[i as usize];
            parts.push(self.name_bytes(item));
            i = item.parent;
        }
        let mut out = Vec::new();
        for (k, part) in parts.iter().rev().enumerate() {
            if k != 0 {
                out.push(b'/');
            }
            out.extend_from_slice(part);
        }
        out
    }

    /// GetPackSize; fills the block list when `blocks` is given. `None` = false.
    fn pack_size(&self, index: usize, mut blocks: Option<&mut BlockList>) -> Option<u64> {
        let item = &self.items[index];
        let node = &self.nodes[item.node as usize];
        let ptr = self.nodes_pos[item.node as usize] as usize;
        let p = &self.inodes.data[ptr..];
        let be = self.h.be;
        let mut total_pack = 0u64;
        if node.is_link() || node.file_size == 0 {
            return Some(node.file_size);
        }
        let num_blocks = node.num_blocks(&self.h);
        if let Some(b) = blocks.as_deref_mut() {
            b.offsets.clear();
            b.compressed.clear();
            b.offsets.push(0);
        }
        if self.h.major <= 1 {
            let p = p.get(15..)?;
            for i in 0..num_blocks as usize {
                let mut t = g16(p.get(i * 2..i * 2 + 2)?, be) as u32;
                if let Some(b) = blocks.as_deref_mut() {
                    b.compressed.push(t & NOT_COMPRESSED_BIT16 == 0);
                }
                if t != NOT_COMPRESSED_BIT16 {
                    t &= !NOT_COMPRESSED_BIT16;
                }
                total_pack += t as u64;
                if let Some(b) = blocks.as_deref_mut() {
                    b.offsets.push(total_pack);
                }
            }
        } else {
            let offset = if self.h.major <= 2 {
                24
            } else if node.typ == TYPE_FILE {
                32
            } else if node.typ == TYPE_FILE + 7 {
                if self.h.major <= 3 { 40 } else { 56 }
            } else {
                return None;
            };
            let p = p.get(offset..)?;
            for i in 0..num_blocks as usize {
                let t = g32(p.get(i * 4..i * 4 + 4)?, be);
                if let Some(b) = blocks.as_deref_mut() {
                    b.compressed.push(is_compressed_block(t));
                }
                let size = compressed_block_size(t);
                if size > self.h.block_size {
                    return None;
                }
                total_pack += size as u64;
                if let Some(b) = blocks.as_deref_mut() {
                    b.offsets.push(total_pack);
                }
            }
            if node.there_are_frags() {
                let frag = self.frags.get(node.frag as usize)?;
                if node.offset == 0 {
                    let size = compressed_block_size(frag.size);
                    if size > self.h.block_size {
                        return None;
                    }
                    total_pack += size as u64;
                }
            }
        }
        Some(total_pack)
    }

    /// CHandler::ReadBlock.
    fn read_block(&self, codec: &mut Codec, node: &Node, blocks: &BlockList, block_index: u64, dest: &mut [u8]) -> Result<()> {
        let mut offset_in_block = 0u32;
        let (compressed, mut block_offset, pack_block_size);
        if (block_index as usize) < blocks.compressed.len() {
            let bi = block_index as usize;
            compressed = blocks.compressed[bi];
            block_offset = blocks.offsets[bi];
            pack_block_size = (blocks.offsets[bi + 1] - block_offset) as u32;
            block_offset += node.start_block;
        } else {
            if !node.there_are_frags() {
                return Err(data_err());
            }
            let frag = self.frags.get(node.frag as usize).ok_or_else(data_err)?;
            offset_in_block = node.offset;
            if offset_in_block > self.h.block_size {
                return Err(data_err());
            }
            block_offset = frag.start_block;
            pack_block_size = compressed_block_size(frag.size);
            compressed = is_compressed_block(frag.size);
        }

        if pack_block_size == 0 {
            // sparse file ???
            dest.fill(0);
            return Ok(());
        }

        if block_offset != codec.cached_start || pack_block_size != codec.cached_pack {
            codec.clear_cache();
            let mut cache = std::mem::take(&mut codec.cached_block);
            cache.clear();
            let r = if compressed {
                let bs = self.h.block_size;
                codec.decompress(self.stream.as_ref(), block_offset, pack_block_size, &mut cache, bs, true)
            } else if pack_block_size > self.h.block_size {
                Err(data_err())
            } else {
                cache.resize(pack_block_size as usize, 0);
                self.stream.read_exact_at(block_offset, &mut cache).map_err(|e| match e.kind() {
                    std::io::ErrorKind::UnexpectedEof => data_err(),
                    _ => SzError::Io(e),
                })
            };
            let unpack = cache.len() as u32;
            codec.cached_block = cache;
            r?;
            codec.cached_unpack = unpack;
            codec.cached_start = block_offset;
            codec.cached_pack = pack_block_size;
        }

        if codec.cached_unpack < offset_in_block || ((codec.cached_unpack - offset_in_block) as usize) < dest.len() {
            return Err(data_err());
        }
        let o = offset_in_block as usize;
        dest.copy_from_slice(&codec.cached_block[o..o + dest.len()]);
        Ok(())
    }

    /// GetStream: the data source for a non-directory item.
    fn open_item(&self, index: usize) -> Option<ItemSource> {
        let node = *self.node_of(index);
        let p = &self.inodes.data[self.nodes_pos[self.items[index].node as usize] as usize..];
        if node.file_size == 0 || node.is_link() {
            if node.is_link() {
                let off = self.h.sym_link_offset();
                let end = off.checked_add(node.file_size as usize)?;
                return Some(ItemSource::Mem(p.get(off..end)?.to_vec()));
            }
            return Some(ItemSource::Mem(Vec::new()));
        }
        let mut blocks = BlockList::default();
        self.pack_size(index, Some(&mut blocks))?;
        Some(ItemSource::Blocks(node, blocks))
    }

    /// Copies one item to `out`: returns `Ok(true)` if all `file_size` bytes were produced.
    fn copy_item(
        &self,
        codec: &mut Codec,
        src: &ItemSource,
        out: &mut Option<Box<dyn Write + Send>>,
        buf: &mut Vec<u8>,
    ) -> Result<std::result::Result<u64, SzError>> {
        match src {
            ItemSource::Mem(d) => {
                if let Some(w) = out.as_mut() {
                    w.write_all(d)?;
                }
                Ok(Ok(d.len() as u64))
            }
            ItemSource::Blocks(node, blocks) => {
                let bs_log = self.h.block_size_log as u32;
                let bs = 1u64 << bs_log;
                let size = node.file_size;
                let n = size.div_ceil(bs);
                buf.resize(bs as usize, 0);
                let mut done = 0u64;
                for bi in 0..n {
                    let cur = bs.min(size - (bi << bs_log)) as usize;
                    if let Err(e) = self.read_block(codec, node, blocks, bi, &mut buf[..cur]) {
                        return Ok(Err(e));
                    }
                    if let Some(w) = out.as_mut() {
                        w.write_all(&buf[..cur])?;
                    }
                    done += cur as u64;
                }
                Ok(Ok(done))
            }
        }
    }

    fn extract_one(&self, codec: &mut Codec, index: u32, test: bool, cb: &dyn ExtractCallback, buf: &mut Vec<u8>) -> Result<()> {
        let mode = if test { AskMode::Test } else { AskMode::Extract };
        let mut out = cb.get_stream(index, mode)?;
        let node = *self.node_of(index as usize);
        if node.is_dir() {
            drop(out);
            cb.prepare(index, mode)?;
            return cb.set_operation_result(index, OpResult::Ok, false);
        }
        if !test && out.is_none() {
            return Ok(());
        }
        cb.prepare(index, mode)?;
        let unpack_size = node.get_size();
        let mut res = OpResult::DataError;
        match self.open_item(index as usize) {
            None => res = OpResult::UnsupportedMethod,
            Some(src) => match self.copy_item(codec, &src, &mut out, buf)? {
                Ok(total) => {
                    if total == unpack_size {
                        res = OpResult::Ok;
                    }
                }
                Err(e) => match e {
                    SzError::Unsupported(_) => res = OpResult::UnsupportedMethod,
                    SzError::Io(_) | SzError::Aborted | SzError::OutOfMemory | SzError::Other(_) => return Err(e),
                    _ => {}
                },
            },
        }
        drop(out);
        cb.set_operation_result(index, res, false)
    }
}

/// Splits `indices` into at most `n` contiguous chunks of roughly equal total size (contiguous
/// runs keep fragment-block locality inside each worker's cache).
pub(crate) fn balanced_chunks(indices: &[u32], n: usize, size_of: impl Fn(u32) -> u64) -> Vec<&[u32]> {
    let total: u64 = indices.iter().map(|&i| size_of(i) + 1).sum();
    let target = total.div_ceil(n.max(1) as u64).max(1);
    let mut out = Vec::with_capacity(n + 1);
    let mut start = 0;
    let mut acc = 0u64;
    for (k, &i) in indices.iter().enumerate() {
        acc += size_of(i) + 1;
        if acc >= target {
            out.push(&indices[start..=k]);
            start = k + 1;
            acc = 0;
        }
    }
    if start < indices.len() {
        out.push(&indices[start..]);
    }
    out
}

/// Source of an item's data.
enum ItemSource {
    Mem(Vec<u8>),
    Blocks(Node, BlockList),
}

/// Random-access stream over one file (CSquashfsInStream: CCachedInStream + ReadBlock).
struct FileStream {
    arc: Arc<Archive>,
    node: Node,
    blocks: BlockList,
    state: Mutex<(Codec, BlockCache)>,
}

impl InStream for FileStream {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (codec, cache) = &mut *g;
        let arc = &self.arc;
        let node = &self.node;
        let blocks = &self.blocks;
        let r = cache.read(pos, buf, &mut |bi, dest| arc.read_block(codec, node, blocks, bi, dest));
        r.map_err(std::io::Error::from)
    }
    fn size(&self) -> std::io::Result<u64> {
        Ok(self.node.file_size)
    }
}

const ITEM_PROPS: &[PropId] =
    &[PropId::Path, PropId::IsDir, PropId::Size, PropId::PackSize, PropId::MTime, PropId::PosixAttrib, PropId::UserId, PropId::GroupId];

const ARC_PROPS: &[PropId] = &[
    PropId::HeadersSize,
    PropId::FileSystem,
    PropId::Method,
    PropId::ClusterSize,
    PropId::BigEndian,
    PropId::CTime,
    PropId::Characts,
    PropId::CodePage,
];

/// NArchive::NSquashfs::CHandler.
#[derive(Default)]
pub struct SquashfsHandler {
    arc: Option<Arc<Archive>>,
}

impl SquashfsHandler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parsed superblock of the open archive.
    pub fn header(&self) -> Option<&Header> {
        self.arc.as_ref().map(|a| &a.h)
    }
}

impl InArchive for SquashfsHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        let arc = Archive::open2(stream, cb)?;
        self.arc = Some(Arc::new(arc));
        Ok(())
    }

    fn close(&mut self) {
        self.arc = None;
    }

    fn num_items(&self) -> u32 {
        self.arc.as_ref().map_or(0, |a| a.items.len() as u32)
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let Some(a) = self.arc.as_ref() else { return Ok(PropValue::Empty) };
        let index = index as usize;
        if index >= a.items.len() {
            return Err(SzError::InvalidArg("index".into()));
        }
        let item = &a.items[index];
        let node = &a.nodes[item.node as usize];
        let is_dir = node.is_dir();
        let be = a.h.be;
        Ok(match prop {
            PropId::Path => {
                // 7-Zip on macOS converts both CP_UTF8 and CP_OEMCP names with
                // ConvertUTF8ToUnicode (g_ForceToUTF8): invalid bytes become U+EF00 + byte.
                let b = a.path_bytes(index);
                PropValue::Str(crate::common::utf_convert::utf8_to_unicode(&b))
            }
            PropId::IsDir => PropValue::Bool(is_dir),
            PropId::Size if !is_dir => PropValue::U64(node.get_size()),
            PropId::PackSize if !is_dir => a.pack_size(index, None).map_or(PropValue::Empty, PropValue::U64),
            PropId::MTime => {
                let offset = match a.h.major {
                    1 => {
                        if node.typ == TYPE_FILE {
                            3
                        } else if node.typ == TYPE_DIR {
                            7
                        } else {
                            0
                        }
                    }
                    2 => {
                        if node.typ == TYPE_FILE {
                            4
                        } else if node.typ == TYPE_DIR {
                            8
                        } else if node.typ == TYPE_DIR + 7 {
                            9
                        } else {
                            0
                        }
                    }
                    3 => 4,
                    4 => 8,
                    _ => 0,
                };
                if offset != 0 {
                    let p = a.nodes_pos[item.node as usize] as usize + offset;
                    match a.inodes.data.get(p..p + 4) {
                        Some(b) => PropValue::Time(FileTime::from_unix_secs(g32(b, be) as i64)),
                        None => PropValue::Empty,
                    }
                } else {
                    PropValue::Empty
                }
            }
            PropId::PosixAttrib => {
                if node.typ != 0 && (node.typ as usize) < TYPE_TO_MODE.len() {
                    PropValue::U32((node.mode as u32 & 0xFFF) | TYPE_TO_MODE[node.typ as usize])
                } else {
                    PropValue::Empty
                }
            }
            PropId::UserId | PropId::GroupId => {
                let mut id = node.uid as u32;
                let mut ids = &a.uids;
                if prop == PropId::GroupId {
                    id = node.gid as u32;
                    if a.h.major < 4 {
                        if id == a.h.spec_guid_index() {
                            id = node.uid as u32;
                        } else {
                            ids = &a.gids;
                        }
                    }
                }
                let offset = id as usize * 4;
                if offset < ids.len() { PropValue::U32(g32(&ids[offset..], be)) } else { PropValue::Empty }
            }
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        let Some(a) = self.arc.as_ref() else { return Ok(PropValue::Empty) };
        let h = &a.h;
        Ok(match prop {
            PropId::Method => {
                let s = if a.no_props_lzma {
                    "LZMA Spec".to_string()
                } else if h.several_methods {
                    "LZMA ZLIB".to_string()
                } else if (h.method as usize) < METHODS.len() {
                    METHODS[h.method as usize].to_string()
                } else {
                    h.method.to_string()
                };
                PropValue::Str(s)
            }
            PropId::FileSystem => {
                let mut s = String::from("SquashFS");
                if h.several_methods {
                    s.push_str("-LZMA");
                }
                s.push_str(&format!(" {}.{}", h.major, h.minor));
                PropValue::Str(s)
            }
            PropId::ClusterSize => PropValue::U32(h.block_size),
            PropId::BigEndian => PropValue::Bool(h.be),
            PropId::CTime if h.ctime != 0 => PropValue::Time(FileTime::from_unix_secs(h.ctime as i64)),
            PropId::Characts => PropValue::Str(flags_to_string(&FLAG_NAMES, h.flags as u32)),
            PropId::PhySize => PropValue::U64(a.size_calculated),
            PropId::HeadersSize if a.size_calculated >= h.inode_table => PropValue::U64(a.size_calculated - h.inode_table),
            PropId::CodePage => PropValue::Str(if a.utf8 { "UTF-8" } else { "OEM" }.into()),
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        ITEM_PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        ARC_PROPS
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let Some(a) = self.arc.clone() else { return Ok(()) };
        let all: Vec<u32>;
        let indices = match indices {
            Some(i) => i,
            None => {
                all = (0..a.items.len() as u32).collect();
                &all
            }
        };
        if indices.is_empty() {
            return Ok(());
        }
        let total: u64 = indices.iter().map(|&i| a.node_of(i as usize).get_size()).sum();
        cb.set_total(total);

        let threads = rayon::current_num_threads();
        if cb.allow_parallel() && threads > 1 && indices.len() > 1 && total >= (4 << 20) {
            // Contiguous chunks keep fragment-block locality inside each worker's cache.
            use rayon::prelude::*;
            let chunks = balanced_chunks(indices, threads * 4, |i| a.node_of(i as usize).get_size());
            return chunks.par_iter().try_for_each(|ch| {
                let mut codec = a.new_codec();
                let mut buf = Vec::new();
                for &i in ch.iter() {
                    a.extract_one(&mut codec, i, test, cb, &mut buf)?;
                    cb.add_completed(a.node_of(i as usize).get_size())?;
                }
                Ok(())
            });
        }

        let mut codec = a.new_codec();
        let mut buf = Vec::new();
        let mut done = 0u64;
        for &i in indices {
            cb.set_completed(done)?;
            a.extract_one(&mut codec, i, test, cb, &mut buf)?;
            done += a.node_of(i as usize).get_size();
        }
        cb.set_completed(done)?;
        Ok(())
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        let Some(a) = self.arc.clone() else { return Ok(None) };
        let index = index as usize;
        if index >= a.items.len() || a.node_of(index).is_dir() {
            return Ok(None);
        }
        Ok(match a.open_item(index) {
            None => None,
            Some(ItemSource::Mem(d)) => Some(Arc::new(MemInStream::new(d))),
            Some(ItemSource::Blocks(node, blocks)) => {
                let bs_log = a.h.block_size_log as u32;
                let mut cache_size_log = 22u32;
                if cache_size_log <= bs_log {
                    cache_size_log = bs_log + 1;
                }
                let cache = BlockCache::new(bs_log, cache_size_log - bs_log, node.file_size);
                let codec = a.new_codec();
                Some(Arc::new(FileStream { arc: a.clone(), node, blocks, state: Mutex::new((codec, cache)) }))
            }
        })
    }
}
