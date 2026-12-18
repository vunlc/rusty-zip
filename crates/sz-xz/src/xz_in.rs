//! Port of 7z2606-src/C/XzIn.c: reading xz stream headers and indexes, and the backward scan
//! over concatenated streams (`Xzs_ReadBackward`) used by the archive handler to get sizes
//! without decompressing.

use std::io::Read;

use sz_core::{CoderProgress, InStream, Result, SzError};

use crate::xz::*;

/// `CXzBlockSizes`
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XzBlockSizes {
    /// block header + packed data + check (without block padding)
    pub total_size: u64,
    pub unpack_size: u64,
}

/// `CXzStream`
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct XzStreamInfo {
    pub flags: XzStreamFlags,
    pub blocks: Vec<XzBlockSizes>,
    /// offset of the stream header in the file
    pub start_offset: u64,
}

impl XzStreamInfo {
    /// `Xz_GetUnpackSize` (`XZ_SIZE_OVERFLOW` on overflow)
    pub fn unpack_size(&self) -> u64 {
        let mut size = 0u64;
        for b in &self.blocks {
            match size.checked_add(b.unpack_size) {
                Some(s) => size = s,
                None => return XZ_SIZE_OVERFLOW,
            }
        }
        size
    }

    /// `Xz_GetPackSize`: the sum of padded block sizes (`XZ_SIZE_OVERFLOW` on overflow)
    pub fn pack_size(&self) -> u64 {
        let mut size = 0u64;
        for b in &self.blocks {
            let v = match b.total_size.checked_add(3) {
                Some(v) => v & !3,
                None => return XZ_SIZE_OVERFLOW,
            };
            match size.checked_add(v) {
                Some(s) => size = s,
                None => return XZ_SIZE_OVERFLOW,
            }
        }
        size
    }

    pub fn check_type(&self) -> u32 {
        xz_flags_check_type(self.flags)
    }
}

/// `CXzs`: streams of the file, in reverse order (last stream of the file first), as
/// `Xzs_ReadBackward` produces them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct XzInfo {
    pub streams: Vec<XzStreamInfo>,
    /// physical size of the file
    pub phy_size: u64,
}

impl XzInfo {
    /// `Xzs_GetNumBlocks`
    pub fn num_blocks(&self) -> u64 {
        self.streams.iter().map(|s| s.blocks.len() as u64).sum()
    }

    /// `Xzs_GetUnpackSize` (`XZ_SIZE_OVERFLOW` on overflow)
    pub fn unpack_size(&self) -> u64 {
        let mut size = 0u64;
        for s in &self.streams {
            let u = s.unpack_size();
            if u == XZ_SIZE_OVERFLOW {
                return XZ_SIZE_OVERFLOW;
            }
            match size.checked_add(u) {
                Some(v) => size = v,
                None => return XZ_SIZE_OVERFLOW,
            }
        }
        size
    }

    /// The largest unpack size of one block (for choosing the multi-threaded decoder).
    pub fn max_block_unpack_size(&self) -> u64 {
        self.streams.iter().flat_map(|s| s.blocks.iter()).map(|b| b.unpack_size).max().unwrap_or(0)
    }

    /// Bit mask (`1 << check_type`) of the check types of all streams.
    pub fn check_types_mask(&self) -> u32 {
        self.streams.iter().fold(0, |m, s| m | (1 << s.check_type()))
    }
}

/// `Xz_ReadHeader`
pub fn xz_read_header(input: &mut dyn Read) -> std::result::Result<XzStreamFlags, XzError> {
    let mut buf = [0u8; XZ_STREAM_HEADER_SIZE];
    let n = read_max(input, &mut buf).map_err(|_| XzError::Fail)?;
    if n != XZ_STREAM_HEADER_SIZE || buf[..XZ_SIG_SIZE] != XZ_SIG {
        return Err(XzError::NoArchive);
    }
    xz_parse_header(&buf)
}

fn read_max(input: &mut dyn Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut done = 0;
    while done < buf.len() {
        match input.read(&mut buf[done..]) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

/// Result of [`xz_block_read_header`].
pub enum XzBlockHeader {
    Index,
    Block { block: XzBlock, header_size: usize },
}

/// `XzBlock_ReadHeader`
pub fn xz_block_read_header(input: &mut dyn Read) -> std::result::Result<XzBlockHeader, XzError> {
    let mut header = [0u8; XZ_BLOCK_HEADER_SIZE_MAX];
    if read_max(input, &mut header[..1]).map_err(|_| XzError::Fail)? != 1 {
        return Err(XzError::InputEof);
    }
    if header[0] == 0 {
        return Ok(XzBlockHeader::Index);
    }
    let header_size = ((header[0] as usize) << 2) + 4;
    if read_max(input, &mut header[1..header_size]).map_err(|_| XzError::Fail)? != header_size - 1 {
        return Err(XzError::InputEof);
    }
    Ok(XzBlockHeader::Block { block: XzBlock::parse(&header[..header_size])?, header_size })
}

/// `Xz_ParseIndex`: `buf` is the whole index (indicator byte .. CRC32).
pub fn xz_parse_index(buf: &[u8]) -> std::result::Result<Vec<XzBlockSizes>, XzError> {
    let mut size = buf.len();
    if size < 5 || buf[0] != 0 {
        return Err(XzError::Archive);
    }
    size -= 4;
    if sz_hash::crc32_update(0, &buf[..size]) != u32::from_le_bytes(buf[size..size + 4].try_into().unwrap()) {
        return Err(XzError::Archive);
    }
    let mut p = &buf[1..size];
    macro_rules! read_varint {
        ($v:expr) => {{
            let s = xz_read_var_int(p, &mut $v);
            if s == 0 {
                return Err(XzError::Archive);
            }
            p = &p[s..];
        }};
    }
    let mut num_blocks64 = 0u64;
    read_varint!(num_blocks64);
    if num_blocks64.saturating_mul(2) > p.len() as u64 {
        return Err(XzError::Archive);
    }
    let num_blocks = num_blocks64 as usize;
    let mut blocks = Vec::new();
    blocks.try_reserve_exact(num_blocks).map_err(|_| XzError::Mem)?;
    for _ in 0..num_blocks {
        let mut b = XzBlockSizes::default();
        read_varint!(b.total_size);
        read_varint!(b.unpack_size);
        if b.total_size == 0 {
            return Err(XzError::Archive);
        }
        blocks.push(b);
    }
    if p.len() >= 4 {
        return Err(XzError::Archive);
    }
    if p.iter().any(|&b| b != 0) {
        return Err(XzError::Archive);
    }
    Ok(blocks)
}

fn seek_read(stream: &dyn InStream, pos: u64, buf: &mut [u8]) -> std::result::Result<(), XzError> {
    // LookInStream_Read returns SZ_ERROR_INPUT_EOF on a short read
    match stream.read_full_at(pos, buf) {
        Ok(n) if n == buf.len() => Ok(()),
        Ok(_) => Err(XzError::InputEof),
        Err(_) => Err(XzError::Fail),
    }
}

const TEMP_BUF_SIZE: usize = 1 << 10;
const XZ_STREAM_BACKWARD_READING_PAD_MAX: u64 = 1 << 16;

fn footer_sig_check(buf: &[u8]) -> bool {
    buf[10] == XZ_FOOTER_SIG_0 && buf[11] == XZ_FOOTER_SIG_1
}

/// `Xz_ReadBackward`: `start_offset` is the position where the xz stream must end; on success
/// it is set to the start of the stream.
fn xz_read_backward(stream: &dyn InStream, start_offset: &mut u64) -> std::result::Result<XzStreamInfo, XzError> {
    let mut buf = [0u8; TEMP_BUF_SIZE];
    let mut pos = *start_offset;
    if (pos & 3) != 0 || pos < XZ_STREAM_FOOTER_SIZE as u64 {
        return Err(XzError::NoArchive);
    }
    pos -= XZ_STREAM_FOOTER_SIZE as u64;
    seek_read(stream, pos, &mut buf[..XZ_STREAM_FOOTER_SIZE])?;
    if !footer_sig_check(&buf) {
        pos += XZ_STREAM_FOOTER_SIZE as u64;
        loop {
            // pos != 0, (pos & 3) == 0
            let mut i = if pos >= TEMP_BUF_SIZE as u64 { TEMP_BUF_SIZE } else { pos as usize };
            pos -= i as u64;
            seek_read(stream, pos, &mut buf[..i])?;
            i /= 4;
            while i != 0 {
                if buf[(i - 1) * 4..i * 4] != [0, 0, 0, 0] {
                    break;
                }
                i -= 1;
            }
            pos += (i * 4) as u64;
            if *start_offset - pos > XZ_STREAM_BACKWARD_READING_PAD_MAX {
                return Err(XzError::NoArchive);
            }
            if i != 0 {
                break;
            }
            if pos == 0 {
                // all zeros up to the start of the file
                return Err(XzError::NoArchive);
            }
        }
        if pos < XZ_STREAM_FOOTER_SIZE as u64 {
            return Err(XzError::NoArchive);
        }
        pos -= XZ_STREAM_FOOTER_SIZE as u64;
        seek_read(stream, pos, &mut buf[..XZ_STREAM_FOOTER_SIZE])?;
        if !footer_sig_check(&buf) {
            return Err(XzError::NoArchive);
        }
    }
    let flags = u16::from_be_bytes([buf[8], buf[9]]);
    if !xz_flags_is_supported(flags) {
        return Err(XzError::Unsupported);
    }
    if u32::from_le_bytes(buf[..4].try_into().unwrap()) != sz_hash::crc32_update(0, &buf[4..10]) {
        return Err(XzError::Archive);
    }
    let index_size = (u32::from_le_bytes(buf[4..8].try_into().unwrap()) as u64 + 1) << 2;
    if pos < index_size {
        return Err(XzError::Archive);
    }
    pos -= index_size;
    if index_size >= (1u64 << (usize::BITS - 1)) {
        return Err(XzError::Mem);
    }
    let mut index = Vec::new();
    index.try_reserve_exact(index_size as usize).map_err(|_| XzError::Mem)?;
    index.resize(index_size as usize, 0);
    seek_read(stream, pos, &mut index).map_err(|e| if e == XzError::InputEof { XzError::Unsupported } else { e })?;
    let mut st = XzStreamInfo { flags, blocks: xz_parse_index(&index)?, start_offset: 0 };
    drop(index);

    let mut total = st.pack_size();
    if total == XZ_SIZE_OVERFLOW || total >= (1u64 << 63) {
        return Err(XzError::Archive);
    }
    total += XZ_STREAM_HEADER_SIZE as u64;
    if pos < total {
        return Err(XzError::Archive);
    }
    pos -= total;
    *start_offset = pos;
    st.start_offset = pos;

    let mut hdr = [0u8; XZ_STREAM_HEADER_SIZE];
    let n = stream.read_full_at(pos, &mut hdr).map_err(|_| XzError::Fail)?;
    if n != XZ_STREAM_HEADER_SIZE || hdr[..XZ_SIG_SIZE] != XZ_SIG {
        return Err(XzError::NoArchive);
    }
    let header_flags = xz_parse_header(&hdr)?;
    if header_flags != flags {
        return Err(XzError::Archive);
    }
    Ok(st)
}

/// `Xzs_ReadBackward`: reads all streams from the end of the file. On error, returns the error
/// together with the expected start offset of the stream that failed (as in C, `*startOffset`).
pub fn xzs_read_backward(
    stream: &dyn InStream,
    progress: Option<&dyn CoderProgress>,
) -> std::result::Result<XzInfo, (XzError, XzInfo, u64)> {
    let end_offset = stream.size().map_err(|_| (XzError::Fail, XzInfo::default(), 0))?;
    let mut info = XzInfo { streams: Vec::new(), phy_size: end_offset };
    let mut start_offset = end_offset;
    loop {
        match xz_read_backward(stream, &mut start_offset) {
            Ok(st) => info.streams.push(st),
            Err(e) => return Err((e, info, start_offset)),
        }
        if start_offset == 0 {
            return Ok(info);
        }
        if let Some(p) = progress {
            if p.progress(end_offset - start_offset, u64::MAX).is_err() {
                return Err((XzError::Fail, info, start_offset));
            }
        }
    }
}

/// Parses the indexes of all xz streams in `stream` (reading backward from its end, as the
/// 7-Zip xz handler does on open) without decompressing anything.
///
/// Streams are returned in file order.
pub fn parse_xz_index(stream: &dyn InStream) -> Result<XzInfo> {
    match xzs_read_backward(stream, None) {
        Ok(mut info) => {
            info.streams.reverse();
            Ok(info)
        }
        Err((e, _, _)) => Err(match e {
            XzError::Archive => SzError::Headers("xz index".into()),
            e => e.into(),
        }),
    }
}
