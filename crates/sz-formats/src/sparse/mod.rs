//! Port of 7z2606-src/CPP/7zip/Archive/SparseHandler.cpp (Android sparse image, libsparse /
//! simg2img format). A `CHandlerImg`-style handler: one item, the expanded raw image, exposed as a
//! random-access virtual stream.

use crate::mbr::handler_cont::{ImgRead, ImgStream, ImgStreamFlags, get_img_ext, img_extract};
use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use sz_core::error::error_flags;
use sz_core::util::{get_u16, get_u32};
use sz_core::{ArcInfo, ExtractCallback, InArchive, InStreamRef, OpenCallback, PropId, PropValue, Result, SzError};

const CHUNK_TYPE_RAW: u32 = 0xCAC1;
const CHUNK_TYPE_FILL: u32 = 0xCAC2;
const CHUNK_TYPE_DONT_CARE: u32 = 0xCAC3;
const CHUNK_TYPE_CRC32: u32 = 0xCAC4;

const MY_CHUNK_TYPE_FILL: u64 = 0;
const MY_CHUNK_TYPE_DONT_CARE: u64 = 1;
const MY_CHUNK_TYPE_RAW_START: u64 = 2;

const METHODS: [&str; 4] = ["RAW", "FILL", "SPARSE", "CRC32"];

const FILL_SIZE: usize = 4;
const HEADER_SIZE: usize = 28;
const CHUNK_HEADER_SIZE: usize = 12;

/// k_Signature.
pub const SIGNATURE: [u8; 6] = [0x3a, 0xff, 0x26, 0xed, 1, 0];

#[derive(Clone, Copy, Default)]
struct Chunk {
    virt_block: u32,
    fill: [u8; FILL_SIZE],
    /// `MY_CHUNK_TYPE_FILL`, `MY_CHUNK_TYPE_DONT_CARE`, or the physical offset of RAW data.
    phy_offset: u64,
}

/// FlagsToString(names[], flags).
pub(crate) fn flags_to_string(names: &[&str], mut flags: u32) -> String {
    let mut s = String::new();
    for (i, n) in names.iter().enumerate() {
        let flag = 1u32 << i;
        if flags & flag != 0 && !n.is_empty() {
            if !s.is_empty() {
                s.push(' ');
            }
            s.push_str(n);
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

/// Virtual stream (CHandler::Read / ReadPhy).
struct SparseStream {
    stream: InStreamRef,
    chunks: Arc<Vec<Chunk>>,
    block_size_log: u32,
    size: u64,
    virt_size_from_chunks: u64,
    phy_size: u64,
    flags: Arc<ImgStreamFlags>,
}

fn data_err() -> io::Error {
    SzError::Data(String::new()).into()
}

impl SparseStream {
    fn read_phy(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let size = buf.len() as u64;
        if offset > self.phy_size || offset + size > self.phy_size {
            return Err(data_err());
        }
        let n = self.stream.read_full_at(offset, buf)?;
        self.flags.pack_size_processed.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

impl ImgRead for SparseStream {
    fn img_size(&self) -> u64 {
        self.size
    }

    fn read_img(&self, pos: u64, data: &mut [u8]) -> io::Result<usize> {
        if pos >= self.virt_size_from_chunks {
            return Ok(0);
        }
        let mut size = (data.len() as u64).min(self.virt_size_from_chunks - pos);
        if size == 0 {
            return Ok(0);
        }
        let chunks = &self.chunks;
        if chunks.len() < 2 {
            return Err(data_err());
        }
        let block_index = (pos >> self.block_size_log) as u32;
        // binary search (the C++ code caches the previous index; lookup is O(log n) anyway)
        let mut left = 0usize;
        let mut right = chunks.len() - 1;
        loop {
            let mid = (left + right) / 2;
            if mid == left {
                break;
            }
            if block_index < chunks[mid].virt_block {
                right = mid;
            } else {
                left = mid;
            }
        }
        let c = chunks[left];
        let offset = pos - ((c.virt_block as u64) << self.block_size_log);
        {
            let num_blocks = chunks[left + 1].virt_block - c.virt_block;
            let rem = ((num_blocks as u64) << self.block_size_log) - offset;
            size = size.min(rem);
        }
        let size = size as usize;
        let data = &mut data[..size];
        let phy = c.phy_offset;
        if phy >= MY_CHUNK_TYPE_RAW_START {
            return self.read_phy(phy + offset, data);
        }
        let mut b = 0u8;
        if phy == MY_CHUNK_TYPE_FILL {
            let f = c.fill;
            if f[0] != f[1] || f[0] != f[2] || f[0] != f[3] {
                // As in 7-Zip, the pattern restarts at dest[0] of every read (reads made by the
                // copy loop start at 4-byte aligned positions, so output matches libsparse).
                for (i, d) in data.iter_mut().enumerate() {
                    *d = f[i & 3];
                }
                return Ok(size);
            }
            b = f[0];
        } else if phy != MY_CHUNK_TYPE_DONT_CARE {
            return Err(data_err());
        }
        data.fill(b);
        Ok(size)
    }
}

/// The Sparse handler (NArchive::NSparse::CHandler).
#[derive(Default)]
pub struct SparseHandler {
    stream: Option<InStreamRef>,
    chunks: Arc<Vec<Chunk>>,
    virt_size_from_chunks: u64,
    block_size_log: u32,
    phy_size: u64,
    method_flags: u32,
    is_arc: bool,
    headers_error: bool,
    unexpected_end: bool,
    num_chunks: u32,
    size: u64,
    img_ext: Option<&'static str>,
    flags: Arc<ImgStreamFlags>,
}

const PROPS: &[PropId] = &[PropId::Size, PropId::PackSize];
const ARC_PROPS: &[PropId] = &[PropId::ClusterSize, PropId::NumBlocks, PropId::Method];

fn get_log_size(size: u32) -> u32 {
    (0..32).find(|&k| (1u32 << k) == size).unwrap_or(32)
}

impl SparseHandler {
    pub fn new() -> Self {
        Self::default()
    }

    fn open2(&mut self, stream: &InStreamRef, cb: &dyn OpenCallback) -> Result<()> {
        let mut buf = [0u8; HEADER_SIZE];
        stream.read_exact_at(0, &mut buf).map_err(|_| SzError::NotArchive)?;
        if buf[..6] != SIGNATURE {
            return Err(SzError::NotArchive);
        }
        let file_hdr_sz = get_u16(&buf, 8);
        let chunk_hdr_sz = get_u16(&buf, 10);
        let block_size = get_u32(&buf, 12);
        let num_blocks_total = get_u32(&buf, 16);
        let num_chunks = get_u32(&buf, 20);
        if file_hdr_sz as usize != HEADER_SIZE || chunk_hdr_sz as usize != CHUNK_HEADER_SIZE {
            return Err(SzError::NotArchive);
        }
        self.num_chunks = num_chunks;
        let log = get_log_size(block_size);
        if !(2..32).contains(&log) {
            return Err(SzError::NotArchive);
        }
        self.block_size_log = log;
        self.size = (num_blocks_total as u64) << log;
        if num_chunks >= u32::MAX - 1 {
            return Err(SzError::NotArchive);
        }
        self.is_arc = true;
        let mut chunks: Vec<Chunk> = Vec::with_capacity((num_chunks as usize).min(1 << 20) + 1);
        let mut offset = HEADER_SIZE as u64;
        let mut virt_block = 0u32;
        let mut i = 0u32;
        while i < num_chunks {
            const MASK: u32 = (1 << 16) - 1;
            if i & MASK == MASK {
                cb.open_set_completed(None, Some(offset))?;
            }
            let mut hb = [0u8; CHUNK_HEADER_SIZE];
            let processed = stream.read_full_at(offset, &mut hb)?;
            if processed != CHUNK_HEADER_SIZE {
                offset += CHUNK_HEADER_SIZE as u64;
                break;
            }
            let ty = get_u32(&hb, 0);
            let num_blocks = get_u32(&hb, 4);
            let mut size = get_u32(&hb, 8);
            if !(CHUNK_TYPE_RAW..=CHUNK_TYPE_CRC32).contains(&ty) {
                return Err(SzError::NotArchive);
            }
            if (size as usize) < CHUNK_HEADER_SIZE {
                return Err(SzError::NotArchive);
            }
            let mut c = Chunk { phy_offset: offset + CHUNK_HEADER_SIZE as u64, virt_block, ..Default::default() };
            let data_pos = offset + CHUNK_HEADER_SIZE as u64;
            offset += size as u64;
            size -= CHUNK_HEADER_SIZE as u32;
            self.method_flags |= 1 << (ty - CHUNK_TYPE_RAW);
            if num_blocks > num_blocks_total - virt_block {
                return Err(SzError::NotArchive);
            }
            if ty == CHUNK_TYPE_CRC32 {
                if size as usize != FILL_SIZE || num_blocks != 0 {
                    return Err(SzError::NotArchive);
                }
                let n = stream.read_full_at(data_pos, &mut c.fill)?;
                if n != FILL_SIZE {
                    break;
                }
                i += 1;
                continue;
            }
            if num_blocks == 0 {
                return Err(SzError::NotArchive);
            }
            match ty {
                CHUNK_TYPE_DONT_CARE => {
                    if size != 0 {
                        return Err(SzError::NotArchive);
                    }
                    c.phy_offset = MY_CHUNK_TYPE_DONT_CARE;
                }
                CHUNK_TYPE_FILL => {
                    if size as usize != FILL_SIZE {
                        return Err(SzError::NotArchive);
                    }
                    c.phy_offset = MY_CHUNK_TYPE_FILL;
                    let n = stream.read_full_at(data_pos, &mut c.fill)?;
                    if n != FILL_SIZE {
                        break;
                    }
                }
                CHUNK_TYPE_RAW => {
                    let virt_size = num_blocks.wrapping_shl(log);
                    if size != virt_size || num_blocks != (virt_size >> log) {
                        return Err(SzError::NotArchive);
                    }
                }
                _ => return Err(SzError::NotArchive),
            }
            virt_block += num_blocks;
            chunks.push(c);
            i += 1;
        }
        if i != num_chunks {
            self.unexpected_end = true;
        } else if virt_block != num_blocks_total {
            self.headers_error = true;
        }
        self.phy_size = offset;
        chunks.push(Chunk { virt_block, phy_offset: offset, ..Default::default() });
        self.virt_size_from_chunks = (virt_block as u64) << log;
        self.chunks = Arc::new(chunks);
        self.stream = Some(stream.clone());
        Ok(())
    }

    /// CHandler::GetStream.
    fn get_stream(&self) -> Result<Option<InStreamRef>> {
        let Some(stream) = &self.stream else { return Ok(None) };
        if self.chunks.is_empty() || (self.chunks.len() < 2 && self.virt_size_from_chunks != 0) {
            return Ok(None);
        }
        Ok(Some(Arc::new(ImgStream(SparseStream {
            stream: stream.clone(),
            chunks: self.chunks.clone(),
            block_size_log: self.block_size_log,
            size: self.size,
            virt_size_from_chunks: self.virt_size_from_chunks,
            phy_size: self.phy_size,
            flags: self.flags.clone(),
        }))))
    }
}

impl InArchive for SparseHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        match self.open2(&stream, cb) {
            Ok(()) => {
                if let Ok(Some(s)) = self.get_stream() {
                    self.img_ext = get_img_ext(s.as_ref());
                }
                Ok(())
            }
            Err(e) => {
                self.stream = None;
                Err(e)
            }
        }
    }

    fn close(&mut self) {
        *self = Self::default();
    }

    fn num_items(&self) -> u32 {
        1
    }

    fn item_property(&self, _index: u32, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::Size => PropValue::U64(self.size),
            PropId::PackSize => PropValue::U64(self.phy_size),
            PropId::Extension => PropValue::Str(self.img_ext.unwrap_or("img").into()),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::MainSubfile => PropValue::U32(0),
            PropId::ClusterSize => PropValue::U32(1u32 << self.block_size_log),
            PropId::NumBlocks => PropValue::U32(self.num_chunks),
            PropId::PhySize if self.phy_size != 0 => PropValue::U64(self.phy_size),
            PropId::Method => PropValue::Str(flags_to_string(&METHODS, self.method_flags)),
            PropId::ErrorFlags => {
                let mut v = 0;
                if !self.is_arc {
                    v |= error_flags::IS_NOT_ARC;
                }
                if self.headers_error {
                    v |= error_flags::HEADERS_ERROR;
                }
                if self.unexpected_end {
                    v |= error_flags::UNEXPECTED_END;
                }
                if self.stream.is_none() && v == 0 && self.is_arc {
                    v = error_flags::HEADERS_ERROR;
                }
                if v != 0 { PropValue::U32(v) } else { PropValue::Empty }
            }
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        ARC_PROPS
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let s = self.get_stream();
        img_extract(s, self.size, &self.flags, indices, test, cb)
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        if index != 0 {
            return Ok(None);
        }
        self.get_stream()
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(SparseHandler::new())
}

const SIGNATURES: &[&[u8]] = &[&SIGNATURE];

/// REGISTER_ARC_I("Sparse", "simg img", NULL, 0xc2, k_Signature, 0, 0, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "Sparse",
        ext: "simg img",
        add_ext: "",
        id: 0xC2,
        signatures: SIGNATURES,
        signature_offset: 0,
        flags: 0,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: None,
    }
}
