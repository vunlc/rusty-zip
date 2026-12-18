//! Port of 7z2606-src/CPP/7zip/Archive/DmgHandler.cpp (Apple UDIF disk images) and of
//! Base64ToBin from CPP/7zip/Archive/Base64Handler.cpp.
//!
//! Extraction follows 7-Zip's per-block logic exactly (result codes, zero filling, CRC over
//! non-`Zero2` blocks), but compressed blocks are decoded in parallel batches (each `mish`
//! chunk is an independent stream) and written in order.

use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use rayon::prelude::*;
use sz_core::error::error_flags;
use sz_core::{
    AskMode, Decoder, ExtractCallback, InArchive, InStream, InStreamRef, OpResult, OpenCallback, PropId, PropValue, Result, SzError,
};

use crate::common::crc::{crc32_combine, crc32_update};
use crate::xar::xml::{Xml, XmlItem};

use super::adc::adc_decode;

#[inline]
fn get16(p: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([p[o], p[o + 1]])
}
#[inline]
fn get32(p: &[u8], o: usize) -> u32 {
    u32::from_be_bytes(p[o..o + 4].try_into().unwrap())
}
#[inline]
fn get64(p: &[u8], o: usize) -> u64 {
    u64::from_be_bytes(p[o..o + 8].try_into().unwrap())
}

// allocation limits for compressed blocks for GetStream() interface:
const K_NUM_CHUNKS_MAX: usize = 128;
const K_CHUNK_SIZE_MAX: u64 = 1 << 28;
const K_CHUNKS_TOTAL_SIZE_MAX: u64 = 1 << (std::mem::size_of::<usize>() + 24);
const K_XML_SIZE_MAX: u64 = (1u64 << (std::mem::size_of::<usize>() / 4 + 30)) - 256;

pub const METHOD_ZERO_0: u32 = 0; // sparse
pub const METHOD_COPY: u32 = 1;
pub const METHOD_ZERO_2: u32 = 2; // sparse : without file CRC calculation
pub const METHOD_ADC: u32 = 0x8000_0004;
pub const METHOD_ZLIB: u32 = 0x8000_0005;
pub const METHOD_BZIP2: u32 = 0x8000_0006;
pub const METHOD_LZFSE: u32 = 0x8000_0007;
pub const METHOD_XZ: u32 = 0x8000_0008;
pub const METHOD_COMMENT: u32 = 0x7FFF_FFFE;
pub const METHOD_END: u32 = 0xFFFF_FFFF;

#[derive(Debug, Clone, Copy)]
struct Block {
    ty: u32,
    unp_pos: u64,
    pack_pos: u64,
    pack_size: u64,
}

impl Block {
    fn need_crc(&self) -> bool {
        self.ty != METHOD_ZERO_2
    }
    fn is_zero_method(&self) -> bool {
        (self.ty & !METHOD_ZERO_2) == 0
    }
    fn is_clustered_method(&self) -> bool {
        !self.is_zero_method()
    }
    fn need_allocate_buffer(&self) -> bool {
        self.ty > METHOD_ZERO_2
    }
}

const K_CHECKSUM_TYPE_CRC: u32 = 2;
const K_CHECKSUM_SIZE_MAX: usize = 0x80;

#[derive(Clone)]
struct Checksum {
    ty: u32,
    num_bits: u32,
    data: [u8; K_CHECKSUM_SIZE_MAX],
}

impl Default for Checksum {
    fn default() -> Self {
        Checksum { ty: 0, num_bits: 0, data: [0; K_CHECKSUM_SIZE_MAX] }
    }
}

fn hex(data: &[u8], upper: bool) -> String {
    let digits: &[u8; 16] = if upper { b"0123456789ABCDEF" } else { b"0123456789abcdef" };
    let mut s = String::with_capacity(data.len() * 2);
    for &b in data {
        s.push(digits[(b >> 4) as usize] as char);
        s.push(digits[(b & 15) as usize] as char);
    }
    s
}

impl Checksum {
    fn parse(&mut self, p: &[u8]) {
        self.ty = get32(p, 0);
        self.num_bits = get32(p, 4);
        self.data.copy_from_slice(&p[8..8 + K_CHECKSUM_SIZE_MAX]);
    }
    fn is_crc32(&self) -> bool {
        self.ty == K_CHECKSUM_TYPE_CRC && self.num_bits == 32
    }
    fn get_crc32(&self) -> u32 {
        get32(&self.data, 0)
    }
    fn print_type(&self, s: &mut String) {
        if self.num_bits == 0 {
            return;
        }
        if self.is_crc32() {
            s.push_str("CRC");
        } else {
            s.push_str(&format!("Checksum{}-{}", self.ty, self.num_bits));
        }
    }
    fn print(&self, s: &mut String) {
        if self.num_bits == 0 {
            return;
        }
        let num_bits = (K_CHECKSUM_SIZE_MAX as u32 * 8).min(self.num_bits);
        let num_bytes = ((num_bits + 7) >> 3) as usize;
        s.push_str(&hex(&self.data[..num_bytes], num_bytes <= 8));
    }
    fn print_with_name(&self, s: &mut String) {
        if self.num_bits == 0 {
            return;
        }
        self.print_type(s);
        s.push_str(": ");
        self.print(s);
    }
    fn add_to_comment(&self, s: &mut String, name: &str) {
        let mut s2 = String::new();
        self.print_with_name(&mut s2);
        if !s2.is_empty() {
            add_to_comment_prop(s, name, &s2);
        }
    }
}

fn add_to_comment_prop(s: &mut String, name: &str, val: &str) {
    s.push_str(name);
    s.push_str(": ");
    s.push_str(val);
    s.push('\n');
}

fn add_to_comment_u64(s: &mut String, v: u64, name: &str) {
    s.push_str(name);
    s.push_str(": ");
    s.push_str(&v.to_string());
    s.push('\n');
}

#[derive(Clone, Default)]
struct File {
    size: u64,
    blocks: Vec<Block>,
    pack_size: u64,
    start_pack_pos: u64,
    block_size_max: u64,
    start_unpack_sector: u64,
    num_unpack_sectors: u64,
    descriptor: i32,
    is_correct: bool,
    full_file_checksum: bool,
    name: Vec<u8>,
    checksum: Checksum,
}

const K_SECTOR_NUMBER_LIMIT: u64 = 1 << (63 - 9);

impl File {
    fn unpack_size_of_block(&self, i: usize) -> u64 {
        (if i == self.blocks.len() - 1 { self.size } else { self.blocks[i + 1].unp_pos }) - self.blocks[i].unp_pos
    }

    /// CFile::Parse. `Err(())` == S_FALSE.
    fn parse(&mut self, p: &[u8]) -> std::result::Result<(), ()> {
        const K_HEAD_SIZE: usize = 0xCC;
        let size = p.len();
        if size < K_HEAD_SIZE {
            return Err(());
        }
        if get32(p, 0) != 0x6D69_7368 {
            // "mish"
            return Err(());
        }
        if get32(p, 4) != 1 {
            return Err(());
        }
        self.start_unpack_sector = get64(p, 8);
        self.num_unpack_sectors = get64(p, 0x10);
        self.start_pack_pos = get64(p, 0x18);
        self.descriptor = get32(p, 0x24) as i32;
        self.checksum.parse(&p[0x40..]);
        let num_blocks = get32(p, 0xC8);
        const K_RECORD_SIZE: u64 = 40;
        if num_blocks as u64 * K_RECORD_SIZE + K_HEAD_SIZE as u64 != size as u64 {
            return Err(());
        }
        self.blocks.reserve(num_blocks as usize);
        self.full_file_checksum = true;
        let mut i: u32 = 0;
        while i < num_blocks {
            let r = &p[K_HEAD_SIZE + i as usize * 40..];
            let ty = get32(r, 0);
            let a = get64(r, 8);
            if a >= K_SECTOR_NUMBER_LIMIT {
                return Ok(());
            }
            let unp_pos = a << 9;
            let a = get64(r, 0x10);
            if a >= K_SECTOR_NUMBER_LIMIT {
                return Ok(());
            }
            let unp_size = a << 9;
            let new_size = unp_pos + unp_size;
            if new_size >= 1 << 63 {
                return Ok(());
            }
            let b = Block { ty, unp_pos, pack_pos: get64(r, 0x18), pack_size: get64(r, 0x20) };
            if b.unp_pos != self.size {
                return Ok(());
            }
            if b.ty == METHOD_COMMENT {
                i += 1;
                continue;
            }
            if b.ty == METHOD_END {
                break;
            }
            if unp_size != 0 {
                const K_MAX_POS: u64 = 1 << 63;
                if b.pack_pos >= K_MAX_POS || b.pack_size >= K_MAX_POS - b.pack_pos {
                    return Ok(());
                }
                if b.is_clustered_method() && self.block_size_max < unp_size {
                    self.block_size_max = unp_size;
                }
                self.pack_size += b.pack_size;
                if !b.need_crc() {
                    self.full_file_checksum = false;
                }
                self.blocks.push(b);
                self.size = new_size;
            }
            i += 1;
        }
        if i != num_blocks.wrapping_sub(1) {
            return Ok(());
        }
        if (self.size >> 9) == self.num_unpack_sectors {
            self.is_correct = true;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Default)]
struct ForkPair {
    offset: u64,
    len: u64,
}

impl ForkPair {
    fn parse(p: &[u8]) -> Self {
        ForkPair { offset: get64(p, 0), len: get64(p, 8) }
    }
    fn get_end_pos(&self) -> Option<u64> {
        self.offset.checked_add(self.len)
    }
    fn update_top(&self, limit: u64, top: &mut u64) -> bool {
        if self.offset > limit || self.len > limit - self.offset {
            return false;
        }
        let top2 = self.offset + self.len;
        if *top <= top2 {
            *top = top2;
        }
        true
    }
    fn print(&self, s: &mut String, name: &str) {
        if self.offset != 0 || self.len != 0 {
            s.push_str(name);
            s.push('-');
            add_to_comment_u64(s, self.offset, "offset");
            s.push_str(name);
            s.push('-');
            add_to_comment_u64(s, self.len, "length");
        }
    }
}

#[derive(Default)]
struct Methods {
    types: Vec<u32>,
}

impl Methods {
    fn update(&mut self, file: &File) {
        for b in &file.blocks {
            if self.types.len() >= 1 << 8 {
                break;
            }
            if let Err(pos) = self.types.binary_search(&b.ty) {
                self.types.insert(pos, b.ty);
            }
        }
    }
    fn add_to_string(&self, res: &mut String) {
        for &ty in &self.types {
            let s = match ty {
                METHOD_ZERO_0 => "Zero0".to_string(),
                METHOD_ZERO_2 => "Zero2".to_string(),
                METHOD_COPY => "Copy".to_string(),
                METHOD_ADC => "ADC".to_string(),
                METHOD_ZLIB => "ZLIB".to_string(),
                METHOD_BZIP2 => "BZip2".to_string(),
                METHOD_LZFSE => "LZFSE".to_string(),
                METHOD_XZ => "XZ".to_string(),
                _ => format!("{ty:X}"),
            };
            add_opt_spaced(res, &s);
        }
    }
}

fn add_opt_spaced(s: &mut String, a: &str) {
    if !s.is_empty() {
        s.push(' ');
    }
    s.push_str(a);
}

struct AppleName {
    is_fs: bool,
    ext: Option<&'static str>,
    apple_name: &'static str,
}

const K_NAMES: &[AppleName] = &[
    AppleName { is_fs: true, ext: Some("hfs"), apple_name: "Apple_HFS" },
    AppleName { is_fs: true, ext: Some("hfsx"), apple_name: "Apple_HFSX" },
    AppleName { is_fs: true, ext: Some("ufs"), apple_name: "Apple_UFS" },
    AppleName { is_fs: true, ext: Some("apfs"), apple_name: "Apple_APFS" },
    AppleName { is_fs: true, ext: Some("iso"), apple_name: "Apple_ISO" },
    AppleName { is_fs: false, ext: Some("efi_sys"), apple_name: "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" },
    AppleName { is_fs: false, ext: Some("free"), apple_name: "Apple_Free" },
    AppleName { is_fs: false, ext: Some("ddm"), apple_name: "DDM" },
    AppleName { is_fs: false, ext: None, apple_name: "Apple_partition_map" },
    AppleName { is_fs: false, ext: None, apple_name: " GPT " },
    AppleName { is_fs: false, ext: None, apple_name: "MBR" },
    AppleName { is_fs: false, ext: None, apple_name: "Driver" },
    AppleName { is_fs: false, ext: None, apple_name: "Patches" },
];

/// Find_Apple_FS_Ext.
pub fn find_apple_fs_ext(name: &[u8]) -> Option<&'static str> {
    K_NAMES.iter().find(|a| a.ext.is_some() && name == a.apple_name.as_bytes()).and_then(|a| a.ext)
}

/// Is_Apple_FS_Or_Unknown.
pub fn is_apple_fs_or_unknown(name: &[u8]) -> bool {
    // strstr() on a C string: the name ends at the first NUL
    let name = match name.iter().position(|&c| c == 0) {
        Some(n) => &name[..n],
        None => name,
    };
    for a in K_NAMES {
        let n = a.apple_name.as_bytes();
        if name.windows(n.len()).any(|w| w == n) {
            return a.is_fs;
        }
    }
    true
}

const ITEM_PROPS: &[PropId] = &[
    PropId::Path,
    PropId::Size,
    PropId::PackSize,
    PropId::Comment,
    PropId::Method,
    PropId::NumBlocks,
    PropId::ClusterSize,
    PropId::Checksum,
    PropId::Crc,
    PropId::Id,
];

const ARC_PROPS: &[PropId] = &[PropId::Method, PropId::NumBlocks, PropId::ClusterSize, PropId::Comment];

const K_SIGNATURE: [u8; 12] = [b'k', b'o', b'l', b'y', 0, 0, 0, 4, 0, 0, 2, 0];

fn is_koly(p: &[u8]) -> bool {
    p[..12] == K_SIGNATURE
}

// ---------- Base64ToBin (Base64Handler.cpp) ----------

const K_BASE64_TABLE: [u8; 256] = {
    let mut t = [77u8; 256];
    t[0] = 66;
    t[9] = 65;
    t[10] = 65;
    t[13] = 65;
    t[32] = 65;
    t[0xA0] = 65;
    t[b'+' as usize] = 62;
    t[b'/' as usize] = 63;
    t[b'=' as usize] = 64;
    let mut i = 0;
    while i < 10 {
        t[b'0' as usize + i] = 52 + i as u8;
        i += 1;
    }
    let mut i = 0;
    while i < 26 {
        t[b'A' as usize + i] = i as u8;
        t[b'a' as usize + i] = 26 + i as u8;
        i += 1;
    }
    t
};
const K_CODE_EQUALS: u8 = 64;
const K_CODE_SPACE: u8 = 65;
const K_CODE_ZERO: u8 = 66;

/// Base64ToBin: decodes the C string `src` (NUL or end of slice terminates). `None` on error.
pub fn base64_to_bin(src: &[u8]) -> Option<Vec<u8>> {
    let mut dest = Vec::with_capacity(src.len() / 4 * 3 + 4);
    let mut val: u32 = 1;
    let mut i = 0usize;
    let next = |i: &mut usize| -> u8 {
        let c = src.get(*i).copied().unwrap_or(0);
        *i += 1;
        K_BASE64_TABLE[c as usize]
    };
    loop {
        let c = next(&mut i);
        if c < 64 {
            val = (val << 6) | c as u32;
            if val & (1 << 24) == 0 {
                continue;
            }
            dest.push((val >> 16) as u8);
            dest.push((val >> 8) as u8);
            dest.push(val as u8);
            val = 1;
            continue;
        }
        if c == K_CODE_SPACE {
            continue;
        }
        if c == K_CODE_EQUALS {
            break;
        }
        if c == K_CODE_ZERO && val == 1 {
            return Some(dest);
        }
        return None;
    }
    if val < (1 << 12) {
        return None;
    }
    if val & (1 << 18) != 0 {
        dest.push((val >> 10) as u8);
        val <<= 2;
    } else if next(&mut i) != K_CODE_EQUALS {
        return None;
    }
    dest.push((val >> 4) as u8);
    loop {
        let c = next(&mut i);
        if c == K_CODE_SPACE {
            continue;
        }
        if c == K_CODE_ZERO {
            return Some(dest);
        }
        return None;
    }
}

fn find_key_pair<'a>(item: &'a XmlItem, key: &str, next_tag: &str) -> Option<&'a XmlItem> {
    let n = item.sub_items.len();
    for i in 0..n.saturating_sub(1) {
        let si = &item.sub_items[i];
        if si.is_tagged("key") && si.get_sub_string() == key.as_bytes() {
            let si1 = &item.sub_items[i + 1];
            if si1.is_tagged(next_tag) {
                return Some(si1);
            }
        }
    }
    None
}

fn get_string_from_key_pair<'a>(item: &'a XmlItem, key: &str, next_tag: &str) -> Option<&'a [u8]> {
    find_key_pair(item, key, next_tag).and_then(|s| s.get_sub_string_ptr())
}

/// S_FALSE from Open2.
fn not_arc() -> SzError {
    SzError::NotArchive
}

// ---------- decoders ----------

/// CDecoders: one set per worker thread.
#[derive(Default)]
struct Decoders {
    zlib: Option<sz_deflate::ZlibDecoder>,
    bzip2: Option<sz_bzip2::BZip2Decoder>,
    xz: Option<sz_xz::XzDecoder>,
    lzfse: Option<sz_lzfse::LzfseDecoder>,
}

impl Decoders {
    /// CDecoders::Code on an in-memory block: `pack` holds the available packed bytes
    /// (`block.pack_size` unless the file is truncated). Output is appended to `out`
    /// (partial on error). Errors: Data-like == S_FALSE, Unsupported == E_NOTIMPL.
    fn code(&mut self, pack: &[u8], block: &Block, unp_size: u64, out: &mut Vec<u8>) -> Result<()> {
        let processed: u64;
        let res: Result<()>;
        match block.ty {
            METHOD_ADC => return adc_decode(pack, block.pack_size, out, unp_size),
            METHOD_LZFSE => {
                let d = self.lzfse.get_or_insert_with(sz_lzfse::LzfseDecoder::new);
                let r = d.decode_slice(pack, out, Some(unp_size));
                if r.is_ok() && pack.len() as u64 != block.pack_size {
                    return Err(SzError::Data(String::new()));
                }
                return r;
            }
            METHOD_ZLIB => {
                let d = self.zlib.get_or_insert_with(sz_deflate::ZlibDecoder::new);
                let mut inp = pack;
                res = d.decode(&mut inp, out, Some(unp_size), None);
                processed = d.in_processed().unwrap_or(0);
            }
            METHOD_BZIP2 => {
                let d = self.bzip2.get_or_insert_with(sz_bzip2::BZip2Decoder::new);
                let mut inp = pack;
                res = d.decode(&mut inp, out, Some(unp_size), None);
                processed = d.in_processed().unwrap_or(0);
            }
            METHOD_XZ => {
                let d = self.xz.get_or_insert_with(sz_xz::XzDecoder::new);
                let mut inp = pack;
                res = d.decode_stream(&mut inp, out, Some(unp_size), true, None);
                processed = d.stat().in_size;
            }
            _ => return Err(SzError::Unsupported(String::new())),
        }
        res?;
        if processed != block.pack_size {
            return Err(SzError::Data(String::new()));
        }
        Ok(())
    }
}

/// Classifies a decoder error like 7-Zip's HRESULT handling in Extract:
/// `Ok(true)` = S_FALSE (data error), `Ok(false)` = E_NOTIMPL, `Err` = fatal.
fn classify(e: SzError) -> Result<bool> {
    match e {
        SzError::Unsupported(_) => Ok(false),
        SzError::Data(_) | SzError::Crc | SzError::UnexpectedEnd | SzError::Headers(_) | SzError::NotArchive | SzError::WrongPassword => {
            Ok(true)
        }
        e => Err(e),
    }
}

/// Reads `[pos, pos + len)` (fewer bytes at end of stream).
fn read_pack(stream: &dyn InStream, pos: u64, len: u64) -> Result<Vec<u8>> {
    let len = usize::try_from(len).map_err(|_| SzError::OutOfMemory)?;
    let mut v = Vec::new();
    v.try_reserve_exact(len).map_err(|_| SzError::OutOfMemory)?;
    // SAFETY: capacity is `len`; bytes beyond `n` are truncated before use. u8 has no invalid values,
    // but to avoid reading uninit memory we zero-initialize via resize instead.
    v.resize(len, 0);
    let n = stream.read_full_at(pos, &mut v)?;
    v.truncate(n);
    Ok(v)
}

// ---------- handler ----------

#[derive(Default)]
pub struct DmgHandler {
    master_crc_error: bool,
    headers_error: bool,
    data_fork_error: bool,
    rsrc_mode_was_used: bool,
    stream: Option<InStreamRef>,
    files: Arc<Vec<File>>,
    start_pos: u64,
    phy_size: u64,
    name: Vec<u8>,
    data_fork_pair: ForkPair,
    rsrc_pair: ForkPair,
    xml_pair: ForkPair,
    blob_pair: ForkPair,
    num_sectors: u64,
    segment_guid: [u8; 16],
    data_fork_checksum: Checksum,
    master_checksum: Checksum,
}

impl DmgHandler {
    pub fn new() -> Self {
        Self::default()
    }

    fn read_data(&self, stream: &dyn InStream, pair: &ForkPair) -> Result<Vec<u8>> {
        let size = usize::try_from(pair.len).map_err(|_| SzError::OutOfMemory)?;
        let mut buf = Vec::new();
        buf.try_reserve_exact(size).map_err(|_| SzError::OutOfMemory)?;
        buf.resize(size, 0);
        stream
            .read_exact_at(self.start_pos + pair.offset, &mut buf)
            .map_err(|e| if e.kind() == io::ErrorKind::UnexpectedEof { not_arc() } else { e.into() })?;
        Ok(buf)
    }

    fn parse_blob(&mut self, data: &[u8]) -> bool {
        const K_HEADER_SIZE: usize = 12;
        if data.len() < K_HEADER_SIZE {
            return false;
        }
        let p = data;
        if get32(p, 0) != 0xfade_0cc0 {
            return true;
        }
        let size = get32(p, 4);
        if size as usize != data.len() {
            return false;
        }
        let num = get32(p, 8);
        if num > (size - K_HEADER_SIZE as u32) / 8 {
            return false;
        }
        let limit = num * 8 + K_HEADER_SIZE as u32;
        let mut i = K_HEADER_SIZE as u32;
        while i < limit {
            let offset = get32(p, i as usize + 4);
            if offset < limit || offset > size - 8 {
                return false;
            }
            let p2 = &p[offset as usize..];
            let magic = get32(p2, 0);
            let len = get32(p2, 4);
            if size - offset < len || len < 8 {
                return false;
            }
            if magic == 0xfade_0c02 {
                if len < 11 * 4 {
                    return false;
                }
                let id_offset = get32(p2, 5 * 4);
                if id_offset >= len {
                    return false;
                }
                let len2 = (len - id_offset).min(1 << 8);
                let s = &p2[id_offset as usize..(id_offset + len2) as usize];
                let n = s.iter().position(|&c| c == 0).unwrap_or(s.len());
                self.name = s[..n].to_vec();
            }
            i += 8;
        }
        true
    }

    fn open2(&mut self, stream: &dyn InStream, cb: &dyn OpenCallback) -> Result<()> {
        let file_size = stream.size()?;
        self.start_pos = 0;
        const HEADER_SIZE: u64 = 0x200;
        let mut buf = [0u8; HEADER_SIZE as usize];
        if stream.read_full_at(self.start_pos, &mut buf)? != HEADER_SIZE as usize {
            return Err(not_arc());
        }
        let header_pos;
        let mut front_koly_mode = false;
        if is_koly(&buf) {
            header_pos = self.start_pos;
        } else {
            if self.start_pos != 0 {
                return Err(not_arc());
            }
            if file_size < HEADER_SIZE {
                return Err(not_arc());
            }
            header_pos = file_size - HEADER_SIZE;
            stream.read_exact_at(header_pos, &mut buf)?;
            if !is_koly(&buf) {
                return Err(not_arc());
            }
        }
        self.data_fork_pair = ForkPair::parse(&buf[0x18..]);
        self.rsrc_pair = ForkPair::parse(&buf[0x28..]);
        self.segment_guid.copy_from_slice(&buf[0x40..0x50]);
        self.data_fork_checksum.parse(&buf[0x50..]);
        self.xml_pair = ForkPair::parse(&buf[0xD8..]);
        self.blob_pair = ForkPair::parse(&buf[0x128..]);
        self.master_checksum.parse(&buf[0x160..]);
        self.num_sectors = get64(&buf, 0x1EC);

        if self.data_fork_pair.offset == HEADER_SIZE && header_pos + HEADER_SIZE < file_size {
            front_koly_mode = true;
        }
        let limit = if front_koly_mode { file_size } else { header_pos };
        let mut top = 0u64;
        if !self.data_fork_pair.update_top(limit, &mut top)
            || !self.xml_pair.update_top(limit, &mut top)
            || !self.rsrc_pair.update_top(limit, &mut top)
        {
            return Err(not_arc());
        }
        let use_blob = self.blob_pair.update_top(limit, &mut top);

        if front_koly_mode {
            self.phy_size = top;
        } else {
            self.phy_size = header_pos + HEADER_SIZE;
            self.start_pos = 0;
            if top != header_pos {
                let mut xml_pair2 = self.xml_pair;
                let sz = b"<?xml version";
                let len = sz.len() as u64;
                if xml_pair2.len > len {
                    xml_pair2.len = len;
                }
                let ok = xml_pair2.len >= len && matches!(self.read_data(stream, &xml_pair2), Ok(b) if b[..] == sz[..]);
                if !ok {
                    self.start_pos = header_pos - top;
                    self.phy_size = top + HEADER_SIZE;
                }
            }
        }

        if use_blob && self.blob_pair.len != 0 && self.blob_pair.len <= (1 << 24) {
            let blob = self.read_data(stream, &self.blob_pair.clone())?;
            if !self.parse_blob(&blob) {
                self.headers_error = true;
            }
        }

        let mut open_total = 0u64;
        let mut open_cur = 0u64;
        if self.data_fork_checksum.is_crc32() {
            open_total = self.data_fork_pair.len;
        }

        const RSRC_HEAD_SIZE: u32 = 0x100;
        let mut files: Vec<File> = Vec::new();
        if self.xml_pair.len == 0 {
            let can_use_rsrc = self.rsrc_pair.len >= RSRC_HEAD_SIZE as u64 && self.rsrc_pair.len <= (1 << 24);
            if !can_use_rsrc {
                return Err(not_arc());
            }
            self.rsrc_mode_was_used = true;
            let rsrc_buf = self.read_data(stream, &self.rsrc_pair.clone())?;
            let rlen = self.rsrc_pair.len;
            let p0 = &rsrc_buf[..];
            let head_size = get32(p0, 0);
            let footer_offset = get32(p0, 4);
            let main_data_size = get32(p0, 8);
            let footer_size = get32(p0, 12);
            if head_size != RSRC_HEAD_SIZE
                || footer_offset as u64 >= rlen
                || main_data_size as u64 >= rlen
                || footer_offset < main_data_size
                || footer_offset != head_size + main_data_size
            {
                return Err(not_arc());
            }
            {
                let footer_end = footer_offset as u64 + footer_size as u64;
                if footer_end != rlen {
                    let rem = rlen - footer_offset as u64;
                    if rem < footer_size as u64 || rem - footer_size as u64 != 4 || get32(p0, footer_end as usize) != 0 {
                        return Err(not_arc());
                    }
                }
            }
            if footer_size < 0x1e {
                return Err(not_arc());
            }
            if p0[..16] != p0[footer_offset as usize..footer_offset as usize + 16] {
                return Err(not_arc());
            }
            let p = &p0[footer_offset as usize..];
            if get16(p, 0x18) as u32 != 0x1c {
                return Err(not_arc());
            }
            let names_offset = get16(p, 0x1a) as u32;
            if names_offset > footer_size {
                return Err(not_arc());
            }
            let num_items = get16(p, 0x1c) as u32 + 1;
            if num_items * 8 + 0x1e > names_offset {
                return Err(not_arc());
            }
            for i in 0..num_items {
                let p2 = &p[0x1e + i as usize * 8..];
                let type_id = get32(p2, 0);
                const K_TYPE_ID_BLKX: u32 = 0x626c_6b78;
                if type_id != K_TYPE_ID_BLKX {
                    continue;
                }
                let num_files = get16(p2, 4) as u32 + 1;
                let offs = get16(p2, 6) as u32;
                if 0x1c + offs + 12 * num_files > names_offset {
                    return Err(not_arc());
                }
                for k in 0..num_files {
                    let p3 = &p[(0x1c + offs + k * 12) as usize..];
                    let name_pos = get16(p3, 2) as u32;
                    let block_offset = get32(p3, 4) & ((1 << 24) - 1);
                    if block_offset + 4 >= main_data_size {
                        return Err(not_arc());
                    }
                    let pblock = &p0[(head_size + block_offset) as usize..];
                    let block_size = get32(pblock, 0);
                    if main_data_size - (block_offset + 4) < block_size {
                        return Err(not_arc());
                    }
                    let mut name = Vec::new();
                    if name_pos != 0xffff {
                        let names_block_size = footer_size - names_offset;
                        if name_pos >= names_block_size {
                            return Err(not_arc());
                        }
                        let name_ptr = &p[(names_offset + name_pos) as usize..];
                        let name_len = name_ptr[0] as u32;
                        if names_block_size - name_pos <= name_len {
                            return Err(not_arc());
                        }
                        for &c in &name_ptr[1..=name_len as usize] {
                            if !(0x20..0x80).contains(&c) {
                                break;
                            }
                            name.push(c);
                        }
                    }
                    let mut file = File { name, ..Default::default() };
                    file.parse(&pblock[4..4 + block_size as usize]).map_err(|_| not_arc())?;
                    if !file.is_correct {
                        self.headers_error = true;
                    }
                    files.push(file);
                }
            }
        } else {
            if self.xml_pair.len > K_XML_SIZE_MAX {
                return Err(not_arc());
            }
            let size = self.xml_pair.len as usize;
            open_total += size as u64;
            cb.open_set_total(None, Some(open_total));
            let mut xml_str = Vec::new();
            xml_str.try_reserve_exact(size).map_err(|_| SzError::OutOfMemory)?;
            xml_str.resize(size, 0);
            let mut pos = 0usize;
            loop {
                const K_OPEN_STEP: usize = 1 << 24;
                let cur = K_OPEN_STEP.min(size - pos);
                stream
                    .read_exact_at(self.start_pos + self.xml_pair.offset + pos as u64, &mut xml_str[pos..pos + cur])
                    .map_err(|e| if e.kind() == io::ErrorKind::UnexpectedEof { not_arc() } else { e.into() })?;
                pos += cur;
                open_cur += cur as u64;
                if pos == size {
                    break;
                }
                cb.open_set_completed(None, Some(open_cur))?;
            }
            let mut xml = Xml::default();
            if !xml.parse(&xml_str) {
                return Err(not_arc());
            }
            drop(xml_str);
            if xml.root.name != b"plist" {
                return Err(not_arc());
            }
            let dict_item = xml.root.find_sub_tag_ptr("dict").ok_or_else(not_arc)?;
            let rf_dict = find_key_pair(dict_item, "resource-fork", "dict").ok_or_else(not_arc)?;
            let arr = find_key_pair(rf_dict, "blkx", "array").ok_or_else(not_arc)?;
            for item in &arr.sub_items {
                if !item.is_tagged("dict") {
                    continue;
                }
                let data_string = get_string_from_key_pair(item, "Data", "data").ok_or_else(not_arc)?;
                let raw = base64_to_bin(data_string).ok_or_else(not_arc)?;
                let mut file = File::default();
                let mut name = get_string_from_key_pair(item, "Name", "string");
                if name.is_none_or(|n| n.is_empty()) {
                    name = get_string_from_key_pair(item, "CFName", "string");
                }
                if let Some(n) = name {
                    file.name = n.to_vec();
                }
                file.parse(&raw).map_err(|_| not_arc())?;
                if !file.is_correct {
                    self.headers_error = true;
                }
                files.push(file);
            }
        }

        if self.master_checksum.is_crc32() {
            let mut crc = 0u32;
            let mut ok = true;
            for f in &files {
                let cs = &f.checksum;
                if cs.num_bits & 7 != 0 {
                    ok = false;
                    break;
                }
                let len = (cs.num_bits >> 3) as usize;
                if len > K_CHECKSUM_SIZE_MAX {
                    ok = false;
                    break;
                }
                crc = crc32_update(crc, &cs.data[..len]);
            }
            if ok {
                self.master_crc_error = crc != self.master_checksum.get_crc32();
            }
        }

        {
            let mut sec = 0u64;
            for f in &files {
                if f.start_unpack_sector != sec {
                    self.headers_error = true;
                }
                if f.num_unpack_sectors >= K_SECTOR_NUMBER_LIMIT {
                    self.headers_error = true;
                }
                sec = sec.wrapping_add(f.num_unpack_sectors);
                if sec >= K_SECTOR_NUMBER_LIMIT {
                    self.headers_error = true;
                }
            }
            if sec != self.num_sectors {
                self.headers_error = true;
            }
        }

        // data checksum calculation (parallel chunks combined with crc32_combine: same result)
        if self.data_fork_checksum.is_crc32() {
            match self.data_fork_pair.get_end_pos() {
                Some(end_pos) if self.data_fork_pair.offset < (1 << 63) => {
                    let seek_pos = self.start_pos + self.data_fork_pair.offset;
                    if seek_pos > file_size || end_pos > file_size - self.start_pos {
                        self.headers_error = true;
                    } else {
                        cb.open_set_total(None, Some(open_total));
                        let crc = parallel_crc(stream, seek_pos, self.data_fork_pair.len, open_cur, cb)?;
                        if self.data_fork_checksum.get_crc32() != crc {
                            self.data_fork_error = true;
                        }
                    }
                }
                _ => self.headers_error = true,
            }
        }
        self.files = Arc::new(files);
        Ok(())
    }

    fn reset(&mut self) {
        *self = DmgHandler::default();
    }

    fn item_path(&self, index: usize) -> String {
        let item = &self.files[index];
        let mut name = index.to_string();
        let mut num = 10usize;
        let mut num_digits = 1usize;
        while num < self.files.len() {
            num_digits += 1;
            num *= 10;
        }
        while name.len() < num_digits {
            name.insert(0, '0');
        }
        let iname = &item.name[..];
        let mut sub_name: Vec<u8> = Vec::new();
        if let Some(p1) = iname.iter().position(|&c| c == b'(') {
            let p1 = p1 + 1;
            if let Some(p2) = iname[p1..].iter().position(|&c| c == b')') {
                sub_name = iname[p1..p1 + p2].to_vec();
                if let Some(c) = sub_name.iter().position(|&c| c == b':') {
                    sub_name.truncate(c);
                }
            }
        } else {
            sub_name = iname.to_vec();
        }
        let is_trim = |c: &u8| *c == b' ' || *c == b'\n' || *c == b'\t';
        while sub_name.last().is_some_and(is_trim) {
            sub_name.pop();
        }
        let lead = sub_name.iter().take_while(|c| is_trim(c)).count();
        sub_name.drain(..lead);
        if !sub_name.is_empty() {
            if let Some(ext) = find_apple_fs_ext(&sub_name) {
                sub_name = ext.as_bytes().to_vec();
            }
            name.push('.');
            name.push_str(&crate::common::utf_convert::utf8_to_unicode(&sub_name));
        } else {
            let n2 = crate::common::utf_convert::utf8_to_unicode(iname);
            if !n2.is_empty() {
                name.push('_');
            }
            name.push_str(&n2);
        }
        name
    }

    /// Extracts one item (the body of the CHandler::Extract loop).
    fn extract_item(&self, index: usize, test: bool, cb: &dyn ExtractCallback, dec: &mut Decoders, total_unpack: u64) -> Result<()> {
        let stream = self.stream.as_ref().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
        let ask = if test { AskMode::Test } else { AskMode::Extract };
        let mut real_out = cb.get_stream(index as u32, ask)?;
        if !test && real_out.is_none() {
            return Ok(());
        }
        cb.prepare(index as u32, ask)?;
        let item = &self.files[index];
        let mut op_res = OpResult::Ok;
        if !item.is_correct {
            op_res = OpResult::HeadersError;
        } else {
            let need_crc = item.checksum.is_crc32();
            let mut crc = 0u32;
            let base_pos = self.start_pos + self.data_fork_pair.offset + item.start_pack_pos;
            let mut out = |data: &[u8], calc: bool, crc: &mut u32| -> Result<()> {
                if calc {
                    *crc = crc32_update(*crc, data);
                }
                if let Some(w) = real_out.as_mut() {
                    w.write_all(data)?;
                }
                Ok(())
            };
            let threads = crate::common::sys::number_of_processors().max(1) as usize;
            let mut pending: std::collections::VecDeque<(usize, Vec<u8>, Result<()>)> = Default::default();
            let mut copy_buf: Vec<u8> = Vec::new();
            let mut unp_pos = 0u64;
            for bi in 0..item.blocks.len() {
                cb.set_completed(total_unpack + unp_pos)?;
                let block = item.blocks[bi];
                if block.unp_pos != unp_pos {
                    op_res = OpResult::HeadersError;
                    break;
                }
                let unp_size = item.unpack_size_of_block(bi);
                let mut rem = unp_size; // CLimitedSequentialOutStream
                let calc = need_crc && block.need_crc();
                let mut res: Result<()> = Ok(());
                if block.is_zero_method() {
                    if block.pack_size != 0 {
                        op_res = OpResult::UnsupportedMethod;
                    }
                } else if block.ty == METHOD_COPY {
                    if unp_size != block.pack_size {
                        op_res = OpResult::UnsupportedMethod;
                    } else {
                        if copy_buf.is_empty() {
                            copy_buf.resize(1 << 20, 0);
                        }
                        let mut pos = base_pos + block.pack_pos;
                        let mut left = block.pack_size;
                        while left != 0 {
                            let want = (left as usize).min(copy_buf.len());
                            let n = stream.read_full_at(pos, &mut copy_buf[..want])?;
                            if n == 0 {
                                break;
                            }
                            let w = (n as u64).min(rem) as usize;
                            out(&copy_buf[..w], calc, &mut crc)?;
                            rem -= w as u64;
                            pos += n as u64;
                            left -= n as u64;
                            if n < want {
                                break;
                            }
                            cb.set_completed(total_unpack + unp_pos + (unp_size - rem))?;
                        }
                    }
                } else {
                    if pending.front().is_none_or(|p| p.0 != bi) {
                        pending.clear();
                        self.decode_batch(item, bi, threads, base_pos, dec, &mut pending)?;
                    }
                    let (_, data, r) = pending.pop_front().expect("decoded block");
                    let w = (data.len() as u64).min(rem) as usize;
                    out(&data[..w], calc, &mut crc)?;
                    rem -= w as u64;
                    res = r;
                }
                if let Err(e) = res {
                    match classify(e)? {
                        true => {}
                        false => op_res = OpResult::UnsupportedMethod,
                    }
                    if op_res == OpResult::Ok {
                        op_res = OpResult::DataError;
                    }
                }
                unp_pos += unp_size;
                if rem != 0 {
                    if !block.is_zero_method() && op_res == OpResult::Ok {
                        op_res = OpResult::DataError;
                    }
                    const ZERO: [u8; 1 << 14] = [0u8; 1 << 14];
                    while rem != 0 {
                        let n = (rem as usize).min(ZERO.len());
                        out(&ZERO[..n], calc, &mut crc)?;
                        rem -= n as u64;
                    }
                }
            }
            if need_crc && op_res == OpResult::Ok && crc != item.checksum.get_crc32() {
                op_res = OpResult::CrcError;
            }
        }
        drop(real_out);
        cb.set_operation_result(index as u32, op_res, false)
    }

    /// Decodes the compressed blocks starting at `first` (up to a batch limit) in parallel.
    fn decode_batch(
        &self,
        item: &File,
        first: usize,
        threads: usize,
        base_pos: u64,
        dec: &mut Decoders,
        pending: &mut std::collections::VecDeque<(usize, Vec<u8>, Result<()>)>,
    ) -> Result<()> {
        const BATCH_BYTES: u64 = 64 << 20;
        let max_blocks = (threads * 4).max(1);
        let stream = self.stream.as_ref().unwrap();
        let mut list = Vec::new();
        let mut bytes = 0u64;
        for bi in first..item.blocks.len() {
            let b = &item.blocks[bi];
            if b.is_zero_method() || b.ty == METHOD_COPY {
                continue;
            }
            let us = item.unpack_size_of_block(bi);
            if !list.is_empty() && (bytes + us > BATCH_BYTES || list.len() >= max_blocks) {
                break;
            }
            bytes += us;
            list.push(bi);
        }
        let run = |d: &mut Decoders, bi: usize| -> Result<(usize, Vec<u8>, Result<()>)> {
            let b = item.blocks[bi];
            let us = item.unpack_size_of_block(bi);
            let pack = read_pack(stream.as_ref(), base_pos + b.pack_pos, b.pack_size)?;
            let mut out = Vec::new();
            if out.try_reserve_exact(us.min(1 << 30) as usize).is_err() {
                return Err(SzError::OutOfMemory);
            }
            let r = d.code(&pack, &b, us, &mut out);
            Ok((bi, out, r))
        };
        if threads <= 1 || list.len() <= 1 {
            for bi in list {
                pending.push_back(run(dec, bi)?);
            }
        } else {
            type BlockResult = Result<(usize, Vec<u8>, Result<()>)>;
            let res: Vec<BlockResult> = list.par_iter().map_init(Decoders::default, |d, &bi| run(d, bi)).collect();
            for r in res {
                pending.push_back(r?);
            }
        }
        Ok(())
    }
}

/// CRC-32 of `[pos, pos + len)`, computed in parallel 8 MiB pieces and combined.
fn parallel_crc(stream: &dyn InStream, pos: u64, len: u64, open_cur: u64, cb: &dyn OpenCallback) -> Result<u32> {
    const PIECE: u64 = 8 << 20;
    const GROUP: u64 = 32; // pieces per progress step
    let mut crc = 0u32;
    let mut done = 0u64;
    while done < len {
        let group_len = (len - done).min(PIECE * GROUP);
        let n_pieces = group_len.div_ceil(PIECE);
        let parts: Vec<Result<(u32, u64)>> = (0..n_pieces)
            .into_par_iter()
            .map(|k| {
                let off = done + k * PIECE;
                let l = (len - off).min(PIECE) as usize;
                let mut buf = vec![0u8; l];
                stream.read_exact_at(pos + off, &mut buf)?;
                Ok((crc32_update(0, &buf), l as u64))
            })
            .collect();
        for p in parts {
            let (c, l) = p?;
            crc = crc32_combine(crc, c, l);
        }
        done += group_len;
        cb.open_set_completed(None, Some(open_cur + done))?;
    }
    Ok(crc)
}

impl InArchive for DmgHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.reset();
        match self.open2(stream.as_ref(), cb) {
            Ok(()) => {
                self.stream = Some(stream);
                Ok(())
            }
            Err(e) => {
                self.reset();
                Err(e)
            }
        }
    }

    fn close(&mut self) {
        self.reset();
    }

    fn num_items(&self) -> u32 {
        self.files.len() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let i = index as usize;
        let item = self.files.get(i).ok_or_else(|| SzError::InvalidArg("index".into()))?;
        Ok(match prop {
            PropId::Size => PropValue::U64(item.size),
            PropId::PackSize => PropValue::U64(item.pack_size),
            PropId::Crc => {
                if item.checksum.is_crc32() && item.full_file_checksum {
                    PropValue::U32(item.checksum.get_crc32())
                } else {
                    PropValue::Empty
                }
            }
            PropId::Checksum => {
                let mut s = String::new();
                item.checksum.print(&mut s);
                if s.is_empty() { PropValue::Empty } else { PropValue::Str(s) }
            }
            PropId::NumBlocks => PropValue::U32(item.blocks.len() as u32),
            PropId::ClusterSize => PropValue::U64(item.block_size_max),
            PropId::Method => {
                let mut s = String::new();
                if !item.is_correct {
                    add_opt_spaced(&mut s, "CORRUPTED");
                }
                let mut m = Methods::default();
                m.update(item);
                m.add_to_string(&mut s);
                let mut s2 = String::new();
                item.checksum.print_type(&mut s2);
                if !s2.is_empty() {
                    add_opt_spaced(&mut s, &s2);
                }
                if s.is_empty() { PropValue::Empty } else { PropValue::Str(s) }
            }
            PropId::Path => PropValue::Str(self.item_path(i)),
            PropId::Comment => PropValue::Str(crate::common::utf_convert::utf8_to_unicode(&item.name)),
            PropId::Id => PropValue::I64(item.descriptor as i64),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::Method => {
                let mut m = Methods::default();
                let mut checksum_types: Vec<u32> = Vec::new();
                for f in self.files.iter() {
                    m.update(f);
                    if checksum_types.len() < 1 << 8
                        && let Err(p) = checksum_types.binary_search(&f.checksum.ty)
                    {
                        checksum_types.insert(p, f.checksum.ty);
                    }
                }
                let mut s = String::new();
                m.add_to_string(&mut s);
                for &t in &checksum_types {
                    if t == K_CHECKSUM_TYPE_CRC {
                        add_opt_spaced(&mut s, "CRC");
                    } else {
                        add_opt_spaced(&mut s, "Checksum");
                        s.push_str(&t.to_string());
                    }
                }
                if s.is_empty() { PropValue::Empty } else { PropValue::Str(s) }
            }
            PropId::NumBlocks => PropValue::U64(self.files.iter().map(|f| f.blocks.len() as u64).sum()),
            PropId::ClusterSize => PropValue::U64(self.files.iter().map(|f| f.block_size_max).max().unwrap_or(0)),
            PropId::MainSubfile => {
                let mut main: Option<usize> = None;
                for (i, f) in self.files.iter().enumerate() {
                    if is_apple_fs_or_unknown(&f.name) {
                        if main.is_some() {
                            main = None;
                            break;
                        }
                        main = Some(i);
                    }
                }
                main.map(|i| PropValue::U32(i as u32)).unwrap_or_default()
            }
            PropId::Warning => {
                if self.master_crc_error {
                    PropValue::Str("Master CRC error".into())
                } else {
                    PropValue::Empty
                }
            }
            PropId::WarningFlags => {
                let mut v = 0u32;
                if self.headers_error {
                    v |= error_flags::HEADERS_ERROR;
                }
                if self.data_fork_error {
                    v |= error_flags::CRC_ERROR;
                }
                if v != 0 { PropValue::U32(v) } else { PropValue::Empty }
            }
            PropId::Offset => PropValue::U64(self.start_pos),
            PropId::PhySize => PropValue::U64(self.phy_size),
            PropId::Comment => {
                let mut s = String::new();
                if !self.name.is_empty() {
                    // AString comment: bytes map 1:1 to code points
                    add_to_comment_prop(&mut s, "Name", &crate::common::utf_convert::ascii_to_unicode(&self.name));
                }
                add_to_comment_u64(&mut s, self.num_sectors << 9, "unpack-size");
                add_to_comment_prop(&mut s, "ID", &hex(&self.segment_guid, false));
                self.master_checksum.add_to_comment(&mut s, "master-checksum");
                self.data_fork_checksum.add_to_comment(&mut s, "pack-checksum");
                self.data_fork_pair.print(&mut s, "pack");
                self.rsrc_pair.print(&mut s, "rsrc");
                self.xml_pair.print(&mut s, "xml");
                self.blob_pair.print(&mut s, "blob");
                if self.rsrc_mode_was_used {
                    s.push_str("RSRC_MODE\n");
                }
                if s.is_empty() { PropValue::Empty } else { PropValue::Str(s) }
            }
            PropId::Name => {
                if self.name.is_empty() {
                    PropValue::Empty
                } else {
                    PropValue::Str(format!("{}.dmg", crate::common::utf_convert::ascii_to_unicode(&self.name)))
                }
            }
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
        let all: Vec<u32>;
        let indices: &[u32] = match indices {
            Some(i) => i,
            None => {
                all = (0..self.files.len() as u32).collect();
                &all
            }
        };
        if indices.is_empty() {
            return Ok(());
        }
        let mut total = 0u64;
        for &i in indices {
            total += self.files.get(i as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?.size;
        }
        cb.set_total(total);
        let mut dec = Decoders::default();
        let mut total_unpack = 0u64;
        for &i in indices {
            cb.set_completed(total_unpack)?;
            self.extract_item(i as usize, test, cb, &mut dec, total_unpack)?;
            total_unpack += self.files[i as usize].size;
        }
        cb.set_completed(total_unpack)?;
        Ok(())
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        let files = self.files.clone();
        let Some(file) = files.get(index as usize) else { return Ok(None) };
        if !file.is_correct {
            return Ok(None);
        }
        for (i, b) in file.blocks.iter().enumerate() {
            if !b.need_allocate_buffer() {
                continue;
            }
            match b.ty {
                METHOD_ADC | METHOD_ZLIB | METHOD_BZIP2 | METHOD_LZFSE | METHOD_XZ => {
                    if file.unpack_size_of_block(i) > K_CHUNK_SIZE_MAX {
                        return Ok(None);
                    }
                }
                _ => return Ok(None),
            }
        }
        let Some(stream) = self.stream.clone() else { return Ok(None) };
        Ok(Some(Arc::new(DmgInStream {
            stream,
            files,
            file_index: index as usize,
            start_pos: self.start_pos + self.data_fork_pair.offset,
            cache: Mutex::new(ChunkCache::default()),
        })))
    }
}

// ---------- CInStream (GetStream) ----------

struct Chunk {
    block_index: usize,
    access_mark: u64,
    buf: Vec<u8>,
}

#[derive(Default)]
struct ChunkCache {
    error_mode: bool,
    chunks: Vec<Chunk>,
    total_size: u64,
    access_mark: u64,
    decoders: Decoders,
}

/// Random-access stream over one dmg partition (port of CInStream with its chunk cache).
pub struct DmgInStream {
    stream: InStreamRef,
    files: Arc<Vec<File>>,
    file_index: usize,
    start_pos: u64,
    cache: Mutex<ChunkCache>,
}

fn find_block(blocks: &[Block], pos: u64) -> usize {
    let (mut left, mut right) = (0usize, blocks.len());
    loop {
        let mid = (left + right) / 2;
        if mid == left {
            return left;
        }
        if pos < blocks[mid].unp_pos {
            right = mid;
        } else {
            left = mid;
        }
    }
}

fn to_io(e: SzError) -> io::Error {
    e.into()
}

impl InStream for DmgInStream {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        let file = &self.files[self.file_index];
        if buf.is_empty() || pos >= file.size {
            return Ok(0);
        }
        let mut size = (buf.len() as u64).min(file.size - pos) as usize;
        let block_index = find_block(&file.blocks, pos);
        let block = file.blocks[block_index];
        let unp_size = file.unpack_size_of_block(block_index);
        let offset = pos - block.unp_pos;
        size = (size as u64).min(unp_size - offset) as usize;
        if size == 0 {
            return Ok(0);
        }
        if block.is_zero_method() {
            buf[..size].fill(0);
            return Ok(size);
        }
        if block.need_allocate_buffer() && unp_size <= K_CHUNK_SIZE_MAX {
            let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if c.error_mode {
                return Err(to_io(SzError::OutOfMemory));
            }
            let idx = match c.chunks.iter().position(|ch| ch.block_index == block_index) {
                Some(i) => i,
                None => {
                    // choose a slot (LRU eviction within the count / total-size limits)
                    let chunk_index;
                    loop {
                        if c.chunks.is_empty() || (c.chunks.len() < K_NUM_CHUNKS_MAX && c.total_size + unp_size <= K_CHUNKS_TOTAL_SIZE_MAX)
                        {
                            c.chunks.push(Chunk { block_index: usize::MAX, access_mark: 0, buf: Vec::new() });
                            chunk_index = c.chunks.len() - 1;
                            break;
                        }
                        let mut ci = 0usize;
                        if c.chunks.len() == 1 {
                            chunk_index = 0;
                            break;
                        }
                        let mut min = c.chunks[0].access_mark;
                        for (i, ch) in c.chunks.iter().enumerate().skip(1) {
                            if ch.access_mark < min {
                                ci = i;
                                min = ch.access_mark;
                            }
                        }
                        let new_total = c.total_size - c.chunks[ci].buf.len() as u64;
                        if new_total + unp_size <= K_CHUNKS_TOTAL_SIZE_MAX {
                            chunk_index = ci;
                            break;
                        }
                        c.total_size = new_total;
                        c.chunks.remove(ci);
                    }
                    let c = &mut *c;
                    let mut out = std::mem::take(&mut c.chunks[chunk_index].buf);
                    c.total_size -= out.len() as u64;
                    c.chunks[chunk_index].block_index = usize::MAX;
                    c.chunks[chunk_index].access_mark = 0;
                    out.clear();
                    let pack = read_pack(self.stream.as_ref(), self.start_pos + file.start_pack_pos + block.pack_pos, block.pack_size)
                        .map_err(to_io)?;
                    let r = c.decoders.code(&pack, &block, unp_size, &mut out);
                    if let Err(e) = r {
                        return Err(to_io(e));
                    }
                    if out.len() as u64 != unp_size {
                        return Err(io::Error::other("E_FAIL"));
                    }
                    c.total_size += out.len() as u64;
                    c.chunks[chunk_index].buf = out;
                    c.chunks[chunk_index].block_index = block_index;
                    chunk_index
                }
            };
            let mark = c.access_mark;
            c.access_mark += 1;
            c.chunks[idx].access_mark = mark;
            let o = offset as usize;
            buf[..size].copy_from_slice(&c.chunks[idx].buf[o..o + size]);
            return Ok(size);
        }
        if block.ty != METHOD_COPY {
            return Err(io::Error::other("E_FAIL"));
        }
        self.stream.read_at(self.start_pos + file.start_pack_pos + block.pack_pos + offset, &mut buf[..size])
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.files[self.file_index].size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn base64() {
        assert_eq!(base64_to_bin(b"aGVsbG8=").unwrap(), b"hello");
        assert_eq!(base64_to_bin(b"aGVs\n\tbG8h").unwrap(), b"hello!");
        assert_eq!(base64_to_bin(b"aGk=").unwrap(), b"hi");
        assert!(base64_to_bin(b"a$").is_none());
    }
    #[test]
    fn apple_names() {
        assert_eq!(find_apple_fs_ext(b"Apple_HFS"), Some("hfs"));
        assert!(!is_apple_fs_or_unknown(b"Protective Master Boot Record (MBR : 0)"));
        assert!(is_apple_fs_or_unknown(b"disk image (Apple_HFS : 4)"));
        assert!(!is_apple_fs_or_unknown(b"Primary GPT Header : 1"));
    }
}
