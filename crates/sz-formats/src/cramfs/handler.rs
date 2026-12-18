//! Port of 7z2606-src/CPP/7zip/Archive/CramfsHandler.cpp (NArchive::NCramfs::CHandler).

use crate::squashfs::cached::BlockCache;
use crate::squashfs::handler::lzma_decode;
use std::io::Write;
use std::sync::{Arc, Mutex};
use sz_core::error::error_flags;
use sz_core::stream::MemInStream;
use sz_core::{AskMode, ExtractCallback, InArchive, InStream, InStreamRef, OpResult, OpenCallback, PropId, PropValue, Result, SzError};
use sz_deflate::ZlibDecoder;
use sz_lzma::lzma_dec::{LzmaDec, LzmaStatus};

pub const SIGNATURE: &[u8; 16] = b"Compressed ROMFS";

const ARC_SIZE_MAX: u32 = (256 + 16) << 20;
const NUM_FILES_MAX: u32 = 1 << 19;
const NUM_DIR_LEVELS_MAX: u32 = 1 << 8;

const HEADER_SIZE: u32 = 0x40;
const HEADER_NAME_SIZE: usize = 16;
const NODE_SIZE: u32 = 12;

const FLAG_FS_VER2: u32 = 1 << 0;

const FLAGS_BLOCK_SIZE_SHIFT: u32 = 11;
const FLAGS_BLOCK_SIZE_MASK: u32 = 7;
const FLAGS_METHOD_SHIFT: u32 = 14;
const FLAGS_METHOD_MASK: u32 = 3;

const METHOD_NONE: u32 = 0;
const METHOD_ZLIB: u32 = 1;
const METHOD_LZMA: u32 = 2;

const METHODS: [&str; 4] = ["Copy", "ZLIB", "LZMA", "Unknown"];

const FLAG_PAIRS: [(u32, &str); 5] = [(0, "Ver2"), (1, "SortedDirs"), (8, "Holes"), (9, "WrongSignature"), (10, "ShiftedRootOffset")];

const BLOCK_SIZE_LOG: u32 = 12;

#[inline]
fn get32(p: &[u8], be: bool) -> u32 {
    let a = [p[0], p[1], p[2], p[3]];
    if be { u32::from_be_bytes(a) } else { u32::from_le_bytes(a) }
}

fn get_mode(p: &[u8], be: bool) -> u32 {
    if be { u16::from_be_bytes([p[0], p[1]]) as u32 } else { u16::from_le_bytes([p[0], p[1]]) as u32 }
}

fn is_dir(p: &[u8], be: bool) -> bool {
    get_mode(p, be) & 0o170000 == 0o040000
}

fn get_size(p: &[u8], be: bool) -> u32 {
    if be { u32::from_be_bytes(p[4..8].try_into().unwrap()) >> 8 } else { get32(&p[4..], false) & 0xFF_FFFF }
}

fn get_name_len(p: &[u8], be: bool) -> u32 {
    if be { (p[8] & 0xFC) as u32 } else { ((p[8] as u32) & 0x3F) << 2 }
}

fn get_offset(p: &[u8], be: bool) -> u32 {
    if be { (u32::from_be_bytes(p[8..12].try_into().unwrap()) & 0x03FF_FFFF) << 2 } else { (get32(&p[8..], false) >> 6) << 2 }
}

/// FlagsToString for a (bit, name) pair table.
fn flags_to_string(mut flags: u32) -> String {
    let mut s = String::new();
    for &(bit, name) in FLAG_PAIRS.iter() {
        let flag = 1u32 << bit;
        if flags & flag != 0 && !name.is_empty() {
            if !s.is_empty() {
                s.push(' ');
            }
            s.push_str(name);
        }
        flags &= !flag;
    }
    if flags != 0 {
        if !s.is_empty() {
            s.push(' ');
        }
        s.push_str(&format!("0x{flags:X}"));
    }
    s
}

#[derive(Debug, Clone, Copy)]
struct Item {
    offset: u32,
    parent: i32,
}

/// CHeader.
#[derive(Debug, Clone, Default)]
pub struct Header {
    pub be: bool,
    pub size: u32,
    pub flags: u32,
    pub crc: u32,
    pub num_blocks: u32,
    pub num_files: u32,
    pub name: [u8; HEADER_NAME_SIZE],
}

impl Header {
    pub fn parse(&mut self, p: &[u8]) -> bool {
        if &p[16..32] != SIGNATURE {
            return false;
        }
        self.be = match u32::from_le_bytes(p[0..4].try_into().unwrap()) {
            0x28CD_3D45 => false,
            0x453D_CD28 => true,
            _ => return false,
        };
        let be = self.be;
        self.size = get32(&p[4..], be);
        self.flags = get32(&p[8..], be);
        self.crc = get32(&p[0x20..], be);
        self.num_blocks = get32(&p[0x28..], be);
        self.num_files = get32(&p[0x2C..], be);
        self.name.copy_from_slice(&p[0x30..0x40]);
        true
    }
    pub fn is_ver2(&self) -> bool {
        self.flags & FLAG_FS_VER2 != 0
    }
    fn block_size_shift(&self) -> u32 {
        (self.flags >> FLAGS_BLOCK_SIZE_SHIFT) & FLAGS_BLOCK_SIZE_MASK
    }
    fn method(&self) -> u32 {
        (self.flags >> FLAGS_METHOD_SHIFT) & FLAGS_METHOD_MASK
    }
}

fn data_err() -> SzError {
    SzError::Data(String::new())
}

struct Archive {
    h: Header,
    data: Vec<u8>, // `_data`, `_size == data.len()`
    items: Vec<Item>,
    headers_size: u32,
    phy_size: u32,
    error_flags: u32,
    method: u32,
    block_size_log: u32,
}

struct Opener {
    a: Archive,
}

impl Opener {
    fn update_phy_size(&mut self, s: u32) {
        if self.a.phy_size < s {
            self.a.phy_size = s;
        }
    }

    fn open_dir(&mut self, parent: i32, base_offset: u32, level: u32) -> Result<()> {
        let be = self.a.h.be;
        let p = &self.a.data[base_offset as usize..];
        if !is_dir(p, be) {
            return Ok(());
        }
        let mut offset = get_offset(p, be);
        let mut size = get_size(p, be);
        if offset == 0 && size == 0 {
            return Ok(());
        }
        let end = offset.wrapping_add(size);
        if offset < HEADER_SIZE || end > self.a.data.len() as u32 || end < offset || level > NUM_DIR_LEVELS_MAX {
            return Err(data_err());
        }
        self.update_phy_size(end);
        if end > self.a.headers_size {
            self.a.headers_size = end;
        }
        let start_index = self.a.items.len();
        while size != 0 {
            if size < NODE_SIZE || self.a.items.len() as u32 >= NUM_FILES_MAX {
                return Err(data_err());
            }
            self.a.items.push(Item { offset, parent });
            let node_len = NODE_SIZE + get_name_len(&self.a.data[offset as usize..], be);
            if size < node_len {
                return Err(data_err());
            }
            offset += node_len;
            size -= node_len;
        }
        let end_index = self.a.items.len();
        for i in start_index..end_index {
            let off = self.a.items[i].offset;
            self.open_dir(i as i32, off, level + 1)?;
        }
        Ok(())
    }
}

impl Archive {
    fn open2(stream: &dyn InStream) -> Result<Archive> {
        let mut buf = [0u8; HEADER_SIZE as usize];
        stream.read_exact_at(0, &mut buf).map_err(|_| SzError::NotArchive)?;
        let mut h = Header::default();
        if !h.parse(&buf) {
            return Err(SzError::NotArchive);
        }
        let mut method = METHOD_ZLIB;
        let mut block_size_log = BLOCK_SIZE_LOG;
        let mut phy_size = HEADER_SIZE;
        if h.is_ver2() {
            method = h.method();
            // FIX IT. Now we don't know correct way to work with collision in method field.
            if method == METHOD_NONE {
                method = METHOD_ZLIB;
            }
            block_size_log = BLOCK_SIZE_LOG + h.block_size_shift();
            if h.size < HEADER_SIZE || h.size > ARC_SIZE_MAX || h.num_files > NUM_FILES_MAX {
                return Err(SzError::NotArchive);
            }
            phy_size = h.size;
        } else {
            let size = stream.size()?.min(ARC_SIZE_MAX as u64);
            h.size = size as u32;
        }
        let mut data = vec![0u8; h.size.max(HEADER_SIZE) as usize];
        data[..HEADER_SIZE as usize].copy_from_slice(&buf);
        let processed = stream.read_full_at(HEADER_SIZE as u64, &mut data[HEADER_SIZE as usize..h.size as usize])?;
        if processed < NODE_SIZE as usize {
            return Err(SzError::NotArchive);
        }
        let size = HEADER_SIZE as usize + processed;
        data.truncate(size);
        let mut error_flags = 0;
        if h.is_ver2() {
            if size != h.size as usize {
                error_flags = error_flags::UNEXPECTED_END;
            } else {
                data[0x20..0x24].fill(0);
                if sz_hash::crc32_update(0, &data) != h.crc {
                    error_flags = error_flags::HEADERS_ERROR;
                }
            }
        }
        let num_files = h.num_files;
        let mut o = Opener { a: Archive { h, data, items: Vec::new(), headers_size: 0, phy_size, error_flags, method, block_size_log } };
        if o.a.h.is_ver2() && num_files >= 1 {
            o.a.items.reserve((num_files - 1) as usize);
        }
        o.open_dir(-1, HEADER_SIZE, 0).map_err(|_| SzError::NotArchive)?;

        if !o.a.h.is_ver2() {
            let be = o.a.h.be;
            let size = o.a.data.len() as u32;
            for i in 0..o.a.items.len() {
                let p = &o.a.data[o.a.items[i].offset as usize..];
                if is_dir(p, be) {
                    continue;
                }
                let offset = get_offset(p, be);
                if offset < HEADER_SIZE {
                    continue;
                }
                let num_blocks = o.a.num_blocks(get_size(p, be));
                if num_blocks == 0 {
                    continue;
                }
                let Some(start) = num_blocks.checked_mul(4).and_then(|v| v.checked_add(offset)) else { continue };
                if start > size {
                    continue;
                }
                let end = get32(&o.a.data[(start - 4) as usize..], be);
                if end >= start {
                    o.update_phy_size(end);
                }
            }
            // Read tailing zeros. Most cramfs archives use 4096-bytes aligned zeros
            const TAIL_SIZE_MAX: u32 = 1 << 12;
            let mut end_pos = o.a.phy_size.wrapping_add(TAIL_SIZE_MAX - 1) & !(TAIL_SIZE_MAX - 1);
            if end_pos > size {
                end_pos = size;
            }
            let mut pos = o.a.phy_size;
            while pos < end_pos && o.a.data[pos as usize] == 0 {
                pos += 1;
            }
            if pos == end_pos {
                o.a.phy_size = end_pos;
            }
        }
        Ok(o.a)
    }

    fn num_blocks(&self, size: u32) -> u32 {
        ((size as u64 + (1u64 << self.block_size_log) - 1) >> self.block_size_log) as u32
    }

    fn node(&self, index: usize) -> &[u8] {
        &self.data[self.items[index].offset as usize..]
    }

    fn path_bytes(&self, index: usize) -> Vec<u8> {
        let be = self.h.be;
        let mut parts = Vec::new();
        let mut i = index as i32;
        while i >= 0 {
            let item = &self.items[i as usize];
            let p = &self.data[item.offset as usize..];
            let size = get_name_len(p, be) as usize;
            let name = &p[NODE_SIZE as usize..(NODE_SIZE as usize + size).min(p.len())];
            let n = name.iter().position(|&c| c == 0).unwrap_or(name.len());
            parts.push(&name[..n]);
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

    fn pack_size(&self, index: usize) -> Option<u32> {
        let be = self.h.be;
        let p = self.node(index);
        let offset = get_offset(p, be);
        if offset < HEADER_SIZE {
            return None;
        }
        let num_blocks = self.num_blocks(get_size(p, be));
        if num_blocks == 0 {
            return Some(0);
        }
        let start = num_blocks.checked_mul(4)?.checked_add(offset)?;
        if start > self.data.len() as u32 {
            return None;
        }
        let end = get32(&self.data[(start - 4) as usize..], be);
        if end < start {
            return None;
        }
        Some(end - start)
    }

    /// GetStream checks: `Some((blocks_offset, num_blocks))` for block data, `Some((0, 0))` for
    /// an empty item, `None` = S_FALSE.
    fn file_blocks(&self, index: usize) -> Option<(u32, u32)> {
        let be = self.h.be;
        let p = self.node(index);
        let size = get_size(p, be);
        let num_blocks = self.num_blocks(size);
        let offset = get_offset(p, be);
        if offset < HEADER_SIZE {
            return if offset != 0 { None } else { Some((0, 0)) };
        }
        let len = self.data.len() as u64;
        if offset as u64 + num_blocks as u64 * 4 > len {
            return None;
        }
        let mut prev = offset;
        for i in 0..num_blocks {
            let next = get32(&self.data[(offset + i * 4) as usize..], be);
            if next < prev || next as u64 > len {
                return None;
            }
            prev = next;
        }
        Some((offset, num_blocks))
    }

    /// CHandler::ReadBlock.
    fn read_block(&self, dec: &mut Decoders, blocks_offset: u32, num_blocks: u32, block_index: u64, dest: &mut [u8]) -> Result<()> {
        if self.method != METHOD_ZLIB && self.method != METHOD_LZMA {
            // probably we must support no-compression archives here.
            return Err(SzError::Unsupported("CramFS method".into()));
        }
        let be = self.h.be;
        let p2 = blocks_offset as u64 + block_index * 4;
        let start =
            if block_index == 0 { blocks_offset as u64 + num_blocks as u64 * 4 } else { get32(&self.data[(p2 - 4) as usize..], be) as u64 };
        let end = get32(&self.data[p2 as usize..], be) as u64;
        if end < start || end > self.data.len() as u64 {
            return Err(data_err());
        }
        let input = &self.data[start as usize..end as usize];
        let in_size = input.len();

        if self.method == METHOD_LZMA {
            const LZMA_HEADER_SIZE: usize = 5 + 4;
            if in_size < LZMA_HEADER_SIZE {
                return Err(data_err());
            }
            let dest_size32 = u32::from_le_bytes(input[5..9].try_into().unwrap()) as usize;
            if dest_size32 > dest.len() {
                return Err(data_err());
            }
            let lz = dec.lzma.get_or_insert_with(LzmaDec::new);
            dec.out.clear();
            let r = lzma_decode(lz, &mut dec.lzma_dic, &mut dec.out, dest_size32, &input[LZMA_HEADER_SIZE..], &input[..5]);
            let (dest_len, src_len, status) = match r {
                Ok(v) => v,
                Err(SzError::Unsupported(_)) | Err(SzError::Data(_)) => return Err(data_err()),
                Err(e) => return Err(e),
            };
            if (status != LzmaStatus::FinishedWithMark && status != LzmaStatus::MaybeFinishedWithoutMark)
                || dest_len != dest_size32
                || src_len != in_size - LZMA_HEADER_SIZE
            {
                return Err(data_err());
            }
            // (bytes after dest_size32 are left as they are, as in 7-Zip)
            dest[..dest_len].copy_from_slice(&dec.out[..dest_len]);
            return Ok(());
        }

        let z = dec.zlib.get_or_insert_with(ZlibDecoder::new);
        let mut inp: &[u8] = input;
        let mut w = SliceWriter { buf: dest, pos: 0 };
        sz_core::Decoder::decode(z, &mut inp, &mut w, None, None)?;
        let written = w.pos;
        if sz_core::Decoder::in_processed(z) == Some(in_size as u64) && written == dest.len() { Ok(()) } else { Err(data_err()) }
    }

    fn copy_item(
        &self,
        dec: &mut Decoders,
        index: usize,
        out: &mut Option<Box<dyn Write + Send>>,
        buf: &mut Vec<u8>,
    ) -> Result<std::result::Result<u64, SzError>> {
        let Some((blocks_offset, num_blocks)) = self.file_blocks(index) else {
            return Ok(Err(SzError::Unsupported(String::new())));
        };
        if blocks_offset == 0 {
            return Ok(Ok(0));
        }
        let size = get_size(self.node(index), self.h.be) as u64;
        let bs = 1u64 << self.block_size_log;
        buf.resize(bs as usize, 0);
        let mut done = 0u64;
        for bi in 0..size.div_ceil(bs) {
            let cur = bs.min(size - bi * bs) as usize;
            if let Err(e) = self.read_block(dec, blocks_offset, num_blocks, bi, &mut buf[..cur]) {
                return Ok(Err(e));
            }
            if let Some(w) = out.as_mut() {
                w.write_all(&buf[..cur])?;
            }
            done += cur as u64;
        }
        Ok(Ok(done))
    }

    fn extract_one(&self, dec: &mut Decoders, index: u32, test: bool, cb: &dyn ExtractCallback, buf: &mut Vec<u8>) -> Result<()> {
        let be = self.h.be;
        let mode = if test { AskMode::Test } else { AskMode::Extract };
        let mut out = cb.get_stream(index, mode)?;
        let p = self.node(index as usize);
        if is_dir(p, be) {
            drop(out);
            cb.prepare(index, mode)?;
            return cb.set_operation_result(index, OpResult::Ok, false);
        }
        if !test && out.is_none() {
            return Ok(());
        }
        cb.prepare(index, mode)?;
        let mut cur_size = get_size(p, be) as u64;
        if get_offset(p, be) < HEADER_SIZE {
            cur_size = 0;
        }
        let mut res = OpResult::DataError;
        match self.copy_item(dec, index as usize, &mut out, buf)? {
            Ok(total) => {
                if total == cur_size {
                    res = OpResult::Ok;
                }
            }
            Err(SzError::Unsupported(_)) => res = OpResult::UnsupportedMethod,
            Err(e @ (SzError::Io(_) | SzError::Aborted | SzError::OutOfMemory | SzError::Other(_))) => return Err(e),
            Err(_) => {}
        }
        drop(out);
        cb.set_operation_result(index, res, false)
    }

    fn item_size(&self, index: usize) -> u64 {
        let p = self.node(index);
        if is_dir(p, self.h.be) { 0 } else { get_size(p, self.h.be) as u64 }
    }
}

/// Output into a fixed buffer (CBufPtrSeqOutStream): overflow is an error.
struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl Write for SliceWriter<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let rem = self.buf.len() - self.pos;
        if rem == 0 {
            return Err(SzError::Data("output buffer overflow".into()).into());
        }
        let n = rem.min(data.len());
        self.buf[self.pos..self.pos + n].copy_from_slice(&data[..n]);
        self.pos += n;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct Decoders {
    zlib: Option<ZlibDecoder>,
    lzma: Option<LzmaDec>,
    lzma_dic: Vec<u8>,
    out: Vec<u8>,
}

/// CCramfsInStream.
struct FileStream {
    arc: Arc<Archive>,
    blocks_offset: u32,
    num_blocks: u32,
    size: u64,
    state: Mutex<(Decoders, BlockCache)>,
}

impl InStream for FileStream {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (dec, cache) = &mut *g;
        let arc = &self.arc;
        let (bo, nb) = (self.blocks_offset, self.num_blocks);
        cache.read(pos, buf, &mut |bi, dest| arc.read_block(dec, bo, nb, bi, dest)).map_err(std::io::Error::from)
    }
    fn size(&self) -> std::io::Result<u64> {
        Ok(self.size)
    }
}

const ITEM_PROPS: &[PropId] = &[PropId::Path, PropId::IsDir, PropId::Size, PropId::PackSize, PropId::PosixAttrib];

const ARC_PROPS: &[PropId] = &[
    PropId::VolumeName,
    PropId::BigEndian,
    PropId::Characts,
    PropId::ClusterSize,
    PropId::Method,
    PropId::HeadersSize,
    PropId::NumSubFiles,
    PropId::NumBlocks,
];

/// NArchive::NCramfs::CHandler.
#[derive(Default)]
pub struct CramfsHandler {
    arc: Option<Arc<Archive>>,
}

impl CramfsHandler {
    pub fn new() -> Self {
        Self::default()
    }
}

impl InArchive for CramfsHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, _cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        self.arc = Some(Arc::new(Archive::open2(stream.as_ref())?));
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
        let be = a.h.be;
        let p = a.node(index);
        let dir = is_dir(p, be);
        Ok(match prop {
            PropId::Path => PropValue::Str(crate::common::utf_convert::utf8_to_unicode(&a.path_bytes(index))),
            PropId::IsDir => PropValue::Bool(dir),
            PropId::Size if !dir => PropValue::U32(get_size(p, be)),
            PropId::PackSize if !dir => a.pack_size(index).map_or(PropValue::Empty, PropValue::U32),
            PropId::PosixAttrib => PropValue::U32(get_mode(p, be)),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        let Some(a) = self.arc.as_ref() else {
            return Ok(if prop == PropId::ErrorFlags { PropValue::U32(error_flags::IS_NOT_ARC) } else { PropValue::Empty });
        };
        let h = &a.h;
        Ok(match prop {
            PropId::VolumeName => {
                // `prop = char *`: AllocBstrFromAscii (bytes map 1:1 to code points)
                PropValue::Str(crate::common::utf_convert::ascii_to_unicode(&h.name[..HEADER_NAME_SIZE]))
            }
            PropId::BigEndian => PropValue::Bool(h.be),
            PropId::Characts => PropValue::Str(flags_to_string(h.flags)),
            PropId::Method => PropValue::Str(METHODS[a.method as usize].into()),
            PropId::ClusterSize => PropValue::U32(1 << a.block_size_log),
            PropId::NumBlocks if h.is_ver2() => PropValue::U32(h.num_blocks),
            PropId::NumSubFiles if h.is_ver2() => PropValue::U32(h.num_files),
            PropId::PhySize => PropValue::U32(a.phy_size),
            PropId::HeadersSize => PropValue::U32(a.headers_size),
            PropId::ErrorFlags => PropValue::U32(a.error_flags),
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
        let total: u64 = indices.iter().map(|&i| a.item_size(i as usize)).sum();
        cb.set_total(total);

        let threads = rayon::current_num_threads();
        if cb.allow_parallel() && threads > 1 && indices.len() > 1 && total >= (4 << 20) {
            use rayon::prelude::*;
            let chunks = crate::squashfs::handler::balanced_chunks(indices, threads * 4, |i| a.item_size(i as usize));
            return chunks.par_iter().try_for_each(|ch| {
                let mut dec = Decoders::default();
                let mut buf = Vec::new();
                for &i in ch.iter() {
                    a.extract_one(&mut dec, i, test, cb, &mut buf)?;
                    cb.add_completed(a.item_size(i as usize))?;
                }
                Ok(())
            });
        }

        let mut dec = Decoders::default();
        let mut buf = Vec::new();
        let mut done = 0u64;
        for &i in indices {
            cb.set_completed(done)?;
            a.extract_one(&mut dec, i, test, cb, &mut buf)?;
            done += a.item_size(i as usize);
        }
        cb.set_completed(done)?;
        Ok(())
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        let Some(a) = self.arc.clone() else { return Ok(None) };
        let index = index as usize;
        if index >= a.items.len() || is_dir(a.node(index), a.h.be) {
            return Ok(None);
        }
        let Some((blocks_offset, num_blocks)) = a.file_blocks(index) else { return Ok(None) };
        if blocks_offset == 0 {
            return Ok(Some(Arc::new(MemInStream::new(Vec::new()))));
        }
        let size = get_size(a.node(index), a.h.be) as u64;
        let bsl = a.block_size_log;
        let cache = BlockCache::new(bsl, 21 - bsl, size);
        Ok(Some(Arc::new(FileStream { arc: a.clone(), blocks_offset, num_blocks, size, state: Mutex::new((Decoders::default(), cache)) })))
    }
}
