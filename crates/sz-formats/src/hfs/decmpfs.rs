//! Port of the decmpfs parts of 7z2606-src/CPP/7zip/Archive/HfsHandler.{h,cpp}
//! (CCompressHeader, MethodsMaskToProp, NHfs::CDecoder). Shared with the APFS handler.

use std::io::{Read, Write};
use sz_core::stream::NullWriter;
use sz_core::{Decoder, OpResult, Progress, PropValue, Result, SzError};
use sz_deflate::ZlibDecoder;

pub const DECMPFS_HEADER_SIZE: u32 = 16;

// static const UInt32 kMethod_1_NO_COMPRESSION = 1; // in xattr
pub const METHOD_ZLIB_ATTR: u32 = 3;
pub const METHOD_ZLIB_RSRC: u32 = 4;
// kMethod_DEDUP = 5
pub const METHOD_LZVN_ATTR: u32 = 7;
pub const METHOD_LZVN_RSRC: u32 = 8;
pub const METHOD_COPY_ATTR: u32 = 9;
pub const METHOD_COPY_RSRC: u32 = 10;
// kMethod_LZFSE_ATTR = 11
pub const METHOD_LZFSE_RSRC: u32 = 12;
// kMethod_ZBM_RSRC = 14

/// g_Methods.
const METHODS: [Option<&str>; 15] = [
    None,
    None,
    None,
    Some("ZLIB-attr"),
    Some("ZLIB-rsrc"),
    None,
    None,
    Some("LZVN-attr"),
    Some("LZVN-rsrc"),
    Some("COPY-attr"),
    Some("COPY-rsrc"),
    Some("LZFSE-attr"),
    Some("LZFSE-rsrc"),
    None,
    Some("ZBM-rsrc"),
];

const COPY_UNCOMPRESSED_MARKER: u8 = 0xcc;
const LZVN_UNCOMPRESSED_MARKER: u8 = 6;

/// kCompressionBlockSize.
const COMPRESSION_BLOCK_SIZE: u32 = 1 << 16;

#[inline]
fn get_ui32(p: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(p[off..off + 4].try_into().unwrap())
}
#[inline]
fn get_be16(p: &[u8], off: usize) -> u32 {
    u16::from_be_bytes([p[off], p[off + 1]]) as u32
}
#[inline]
fn get_be32(p: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(p[off..off + 4].try_into().unwrap())
}

/// CCompressHeader: the `com.apple.decmpfs` attribute header.
#[derive(Clone, Copy, Debug, Default)]
pub struct CompressHeader {
    pub unpack_size: u64,
    pub method: u32,
    pub data_pos: u8,
    pub is_correct: bool,
    pub is_supported: bool,
    pub is_resource: bool,
}

impl CompressHeader {
    pub fn clear(&mut self) {
        *self = CompressHeader::default();
    }

    /// CCompressHeader::Parse.
    pub fn parse(&mut self, p: &[u8]) {
        self.clear();
        let mut data_size = p.len();
        if data_size < DECMPFS_HEADER_SIZE as usize {
            return;
        }
        if get_ui32(p, 0) != 0x636D_7066 {
            // magic == "fpmc"
            return;
        }
        self.method = get_ui32(p, 4);
        self.unpack_size = u64::from_le_bytes(p[8..16].try_into().unwrap());
        data_size -= DECMPFS_HEADER_SIZE as usize;
        self.is_correct = true;

        let m = self.method;
        if m == METHOD_ZLIB_RSRC || m == METHOD_COPY_RSRC || m == METHOD_LZVN_RSRC || m == METHOD_LZFSE_RSRC {
            self.is_resource = true;
            if data_size == 0 {
                self.is_supported = m != METHOD_LZFSE_RSRC && m != METHOD_COPY_RSRC;
            }
            return;
        }

        if m == METHOD_ZLIB_ATTR || m == METHOD_COPY_ATTR || m == METHOD_LZVN_ATTR {
            if data_size == 0 {
                return;
            }
            let b = p[DECMPFS_HEADER_SIZE as usize];
            if (m == METHOD_ZLIB_ATTR && (b & 0xf) == 0xf)
                || (m == METHOD_COPY_ATTR && b == COPY_UNCOMPRESSED_MARKER)
                || (m == METHOD_LZVN_ATTR && b == LZVN_UNCOMPRESSED_MARKER)
            {
                data_size -= 1;
                if self.unpack_size != data_size as u64 {
                    return;
                }
                self.data_pos = DECMPFS_HEADER_SIZE as u8 + 1;
                self.is_supported = true;
            } else {
                if m != METHOD_COPY_ATTR {
                    self.is_supported = true;
                }
                self.data_pos = DECMPFS_HEADER_SIZE as u8;
            }
        }
    }

    pub fn is_method_compressed_inline(&self) -> bool {
        self.data_pos as u32 == DECMPFS_HEADER_SIZE
    }
    pub fn is_method_uncompressed_inline(&self) -> bool {
        self.data_pos as u32 == DECMPFS_HEADER_SIZE + 1
    }
    pub fn is_method_resource(&self) -> bool {
        self.is_resource
    }

    /// CCompressHeader::MethodToProp.
    pub fn method_to_prop(&self) -> PropValue {
        if !self.is_correct {
            return PropValue::Empty;
        }
        let name = METHODS.get(self.method as usize).copied().flatten();
        match name {
            Some(s) => PropValue::Str(s.to_string()),
            None => PropValue::Str(self.method.to_string()),
        }
    }
}

/// MethodsMaskToProp (FLAGS_TO_PROP(g_Methods, ...)).
pub fn methods_mask_to_prop(methods_mask: u32) -> PropValue {
    let mut flags = methods_mask;
    let mut s = String::new();
    for (i, name) in METHODS.iter().enumerate() {
        let flag = 1u32 << i;
        if flags & flag != 0 {
            if let Some(n) = name {
                if !s.is_empty() {
                    s.push(' ');
                }
                s.push_str(n);
                flags &= !flag;
            }
        }
    }
    if flags != 0 {
        if !s.is_empty() {
            s.push(' ');
        }
        s.push_str(&format!("0x{flags:X}"));
    }
    PropValue::Str(s)
}

/// Internal "S_FALSE" marker: data error that only sets the item's opRes.
enum Fail {
    False,
    Fatal(SzError),
}
impl From<SzError> for Fail {
    fn from(e: SzError) -> Self {
        Fail::Fatal(e)
    }
}
impl From<std::io::Error> for Fail {
    fn from(e: std::io::Error) -> Self {
        Fail::Fatal(e.into())
    }
}
type FResult<T> = std::result::Result<T, Fail>;

/// Maps a decoder error to S_FALSE (data errors) or a fatal error.
fn dec_err(e: SzError) -> Fail {
    match e {
        SzError::Data(_) | SzError::Crc | SzError::UnexpectedEnd | SzError::Headers(_) | SzError::NotArchive => {
            Fail::False
        }
        e => Fail::Fatal(e),
    }
}

/// ReadStream_FALSE: exact read or S_FALSE.
fn read_false(r: &mut dyn Read, buf: &mut [u8]) -> FResult<()> {
    let n = sz_core::stream::read_full(r, buf)?;
    if n != buf.len() {
        return Err(Fail::False);
    }
    Ok(())
}

/// Reborrows an optional output writer for a shorter lifetime.
fn reb<'a>(o: &'a mut Option<&mut dyn Write>) -> Option<&'a mut dyn Write> {
    match o {
        Some(w) => Some(&mut **w),
        None => None,
    }
}

/// Runs the zlib decoder on `src` with out_size; returns (in_processed, out_processed).
fn zlib_code(zlib: &mut ZlibDecoder, src: &[u8], out: Option<&mut dyn Write>, out_size: u64) -> FResult<(u64, u64)> {
    let mut input = src;
    let mut null = NullWriter;
    let w: &mut dyn Write = match out {
        Some(w) => w,
        None => &mut null,
    };
    zlib.decode(&mut input, w, Some(out_size), None).map_err(dec_err)?;
    Ok((zlib.in_processed().unwrap_or(0), zlib.out_processed()))
}

/// LZVN decode (LzvnMode) of `src` into exactly `out_size` bytes.
fn lzvn_code(
    lzvn: &mut sz_lzfse::LzfseDecoder,
    out_buf: &mut Vec<u8>,
    src: &[u8],
    out: Option<&mut dyn Write>,
    out_size: u64,
) -> FResult<()> {
    out_buf.clear();
    let r = lzvn.decode_slice(src, out_buf, Some(out_size));
    // CCoderReleaser flushes the produced part even on errors
    if let Some(w) = out {
        w.write_all(out_buf)?;
    }
    r.map_err(dec_err)
}

/// NHfs::CDecoder: decmpfs decoder (zlib / LZVN, inline or resource-fork).
pub struct DecmpfsDecoder {
    zlib: ZlibDecoder,
    lzvn: sz_lzfse::LzfseDecoder,
    table_buf: Vec<u8>,
    buf: Vec<u8>,
    out_buf: Vec<u8>,
}

impl DecmpfsDecoder {
    pub fn new(is_adler_optional: bool) -> Self {
        // Some new hfs files contain zlib resource fork without Adler checksum.
        let mut zlib = ZlibDecoder::new();
        zlib.is_adler_optional = is_adler_optional;
        DecmpfsDecoder {
            zlib,
            lzvn: sz_lzfse::LzfseDecoder::new_lzvn(),
            table_buf: Vec::new(),
            buf: vec![0u8; COMPRESSION_BLOCK_SIZE as usize + 0x10],
            out_buf: Vec::with_capacity(COMPRESSION_BLOCK_SIZE as usize),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn extract_resource_fork_zlib(
        &mut self,
        fork: &mut dyn Read,
        mut out: Option<&mut dyn Write>,
        fork_size: u64,
        unpack_size: u64,
        progress_start: u64,
        progress: &dyn Progress,
    ) -> FResult<()> {
        const HEADER_SIZE: usize = 0x100 + 8;
        let buf = &mut self.buf;
        read_false(fork, &mut buf[..HEADER_SIZE])?;
        let data_pos = get_be32(buf, 0);
        let map_pos = get_be32(buf, 4);
        let data_size = get_be32(buf, 8);
        let map_size = get_be32(buf, 12);
        const RES_MAP_SIZE: u32 = 50;
        if map_size != RES_MAP_SIZE
            || data_pos > map_pos
            || data_size != map_pos - data_pos
            || map_size as u64 > fork_size
            || map_pos as u64 != fork_size - map_size as u64
        {
            return Err(Fail::False);
        }
        let data_size2 = get_be32(buf, 0x100);
        if 4u32.wrapping_add(data_size2) != data_size || data_size2 < 8 || data_size2 > data_size {
            return Err(Fail::False);
        }
        let num_blocks = get_ui32(buf, 0x100 + 4);
        if ((data_size2 - 4) >> 3) < num_blocks {
            return Err(Fail::False);
        }
        {
            let up = unpack_size.wrapping_add(COMPRESSION_BLOCK_SIZE as u64 - 1);
            if up < unpack_size || up / COMPRESSION_BLOCK_SIZE as u64 != num_blocks as u64 {
                return Err(Fail::False);
            }
        }
        let table_size = (num_blocks << 3) as usize;
        let table = &mut self.table_buf;
        table.resize(table_size, 0);
        read_false(fork, table)?;
        let mut prev: u32 = 4 + table_size as u32;
        for i in 0..num_blocks as usize {
            let offs = get_ui32(table, i * 8);
            let size = get_ui32(table, i * 8 + 4);
            if size == 0 || prev != offs || offs > data_size2 || size > data_size2 - offs {
                return Err(Fail::False);
            }
            prev = offs + size;
        }
        if prev != data_size2 {
            return Err(Fail::False);
        }
        let mut out_pos: u64 = 0;
        for i in 0..num_blocks as usize {
            let rem = unpack_size - out_pos;
            if rem == 0 {
                return Err(Fail::False);
            }
            let block_size = (COMPRESSION_BLOCK_SIZE as u64).min(rem) as u32;
            let size = get_ui32(table, i * 8 + 4);
            if size > COMPRESSION_BLOCK_SIZE + 1 {
                return Err(Fail::False);
            }
            read_false(fork, &mut buf[..size as usize])?;
            if (buf[0] & 0xF) == 0xF {
                // (buf[0] = 0xff) is marker of uncompressed block in APFS
                if size - 1 != block_size {
                    return Err(Fail::False);
                }
                if let Some(w) = reb(&mut out) {
                    w.write_all(&buf[1..1 + block_size as usize])?;
                }
            } else {
                let (in_size, out_size) =
                    zlib_code(&mut self.zlib, &buf[..size as usize], reb(&mut out), block_size as u64)?;
                if out_size != block_size as u64 {
                    return Err(Fail::False);
                }
                // apfs file can contain junk (non-zeros) after data block.
                if in_size > size as u64 {
                    return Err(Fail::False);
                }
            }
            out_pos += block_size as u64;
            if (i & 0xFF) == 0 {
                progress.set_completed(progress_start + out_pos)?;
            }
        }
        if out_pos != unpack_size {
            return Err(Fail::False);
        }
        // We check Resource Map
        read_false(fork, &mut buf[..map_size as usize])?;
        let types = get_be16(buf, 24);
        let names = get_be16(buf, 26);
        let num_types = get_be16(buf, 28);
        if num_types != 0 || types != 28 || names != RES_MAP_SIZE {
            return Err(Fail::False);
        }
        let res_type = get_be32(buf, 30);
        let num_resources = get_be16(buf, 34);
        let res_list_offset = get_be16(buf, 36);
        if res_type != 0x636D_7066 {
            // cmpf
            return Err(Fail::False);
        }
        if num_resources != 0 || res_list_offset != 10 {
            return Err(Fail::False);
        }
        let entry_id = get_be16(buf, 38);
        let name_offset = get_be16(buf, 40);
        let resource_offset = get_be32(buf, 42) & 0xFF_FFFF;
        if entry_id != 1 || name_offset != 0xFFFF || resource_offset != 0 {
            return Err(Fail::False);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn extract_resource_fork_lzfse(
        &mut self,
        fork: &mut dyn Read,
        mut out: Option<&mut dyn Write>,
        fork_size: u64,
        unpack_size: u64,
        progress_start: u64,
        progress: &dyn Progress,
    ) -> FResult<()> {
        const NUM_BLOCKS_MAX: u32 = 1 << 29;
        if unpack_size >= NUM_BLOCKS_MAX as u64 * COMPRESSION_BLOCK_SIZE as u64 {
            return Err(Fail::False);
        }
        let num_blocks = unpack_size.div_ceil(COMPRESSION_BLOCK_SIZE as u64) as u32;
        let num_blocks2 = num_blocks + 1;
        let table_size = (num_blocks2 << 2) as usize;
        if table_size as u64 > fork_size {
            return Err(Fail::False);
        }
        let table = &mut self.table_buf;
        table.resize(table_size, 0);
        read_false(fork, table)?;
        {
            let mut prev = get_ui32(table, 0);
            if prev as usize != table_size {
                return Err(Fail::False);
            }
            for i in 1..num_blocks2 as usize {
                let offs = get_ui32(table, i * 4);
                if offs <= prev {
                    return Err(Fail::False);
                }
                prev = offs;
            }
            if prev as u64 != fork_size {
                return Err(Fail::False);
            }
        }
        let buf = &mut self.buf;
        let mut out_pos: u64 = 0;
        for i in 0..num_blocks as usize {
            let rem = unpack_size - out_pos;
            if rem == 0 {
                return Err(Fail::False);
            }
            let block_size = (COMPRESSION_BLOCK_SIZE as u64).min(rem) as u32;
            let size = get_ui32(table, i * 4 + 4) - get_ui32(table, i * 4);
            if size > COMPRESSION_BLOCK_SIZE + 1 {
                return Err(Fail::False);
            }
            read_false(fork, &mut buf[..size as usize])?;
            if buf[0] == LZVN_UNCOMPRESSED_MARKER {
                if size - 1 != block_size {
                    return Err(Fail::False);
                }
                if let Some(w) = reb(&mut out) {
                    w.write_all(&buf[1..1 + block_size as usize])?;
                }
            } else {
                lzvn_code(&mut self.lzvn, &mut self.out_buf, &buf[..size as usize], reb(&mut out), block_size as u64)?;
            }
            out_pos += block_size as u64;
            if (i & 0xFF) == 0 {
                progress.set_completed(progress_start + out_pos)?;
            }
        }
        Ok(())
    }

    /// Port of NHfs::CDecoder::Extract. `fork`: resource fork data stream from its start (None if
    /// absent); `out`: destination (None when testing); `data`: decmpfs xattr bytes.
    /// Returns opRes; Err only for fatal errors (output I/O, Aborted from progress).
    #[allow(clippy::too_many_arguments)]
    pub fn extract(
        &mut self,
        fork: Option<&mut dyn Read>,
        mut out: Option<&mut dyn Write>,
        fork_size: u64,
        header: &CompressHeader,
        data: Option<&[u8]>,
        progress_start: u64,
        progress: &dyn Progress,
    ) -> Result<OpResult> {
        let finish = |r: FResult<()>| -> Result<OpResult> {
            match r {
                Ok(()) => Ok(OpResult::Ok),
                Err(Fail::False) => Ok(OpResult::DataError),
                Err(Fail::Fatal(e)) => Err(e),
            }
        };

        if header.is_method_uncompressed_inline() {
            let Some(data) = data else { return Ok(OpResult::DataError) };
            let pos = (header.data_pos as usize).min(data.len());
            if let Some(w) = out {
                w.write_all(&data[pos..])?;
            }
            return Ok(OpResult::Ok);
        }

        if header.method == METHOD_ZLIB_ATTR || header.method == METHOD_LZVN_ATTR {
            let Some(data) = data else { return Ok(OpResult::DataError) };
            let pos = (header.data_pos as usize).min(data.len());
            let src = &data[pos..];
            if header.method == METHOD_ZLIB_ATTR {
                return match zlib_code(&mut self.zlib, src, out, header.unpack_size) {
                    Ok((in_size, out_size)) => {
                        if out_size == header.unpack_size && in_size == src.len() as u64 {
                            Ok(OpResult::Ok)
                        } else {
                            Ok(OpResult::DataError)
                        }
                    }
                    Err(Fail::False) => Ok(OpResult::DataError),
                    Err(Fail::Fatal(e)) => Err(e),
                };
            }
            if header.unpack_size > i32::MAX as u32 as u64 {
                return Ok(OpResult::DataError);
            }
            return finish(lzvn_code(&mut self.lzvn, &mut self.out_buf, src, reb(&mut out), header.unpack_size));
        }

        if header.method == METHOD_ZLIB_RSRC || header.method == METHOD_LZVN_RSRC {
            let Some(fork) = fork else { return Ok(OpResult::DataError) };
            let r = if header.method == METHOD_ZLIB_RSRC {
                self.extract_resource_fork_zlib(fork, out, fork_size, header.unpack_size, progress_start, progress)
            } else {
                self.extract_resource_fork_lzfse(fork, out, fork_size, header.unpack_size, progress_start, progress)
            };
            return finish(r);
        }
        Ok(OpResult::UnsupportedMethod)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct P;
    impl Progress for P {}

    fn hdr(method: u32, size: u64, tail: &[u8]) -> Vec<u8> {
        let mut v = b"fpmc".to_vec();
        v.extend_from_slice(&method.to_le_bytes());
        v.extend_from_slice(&size.to_le_bytes());
        v.extend_from_slice(tail);
        v
    }

    #[test]
    fn parse_and_inline() {
        let d = hdr(METHOD_ZLIB_ATTR, 5, b"\xffhello");
        let mut h = CompressHeader::default();
        h.parse(&d);
        assert!(h.is_correct && h.is_supported && h.is_method_uncompressed_inline());
        let mut dec = DecmpfsDecoder::new(true);
        let mut out = Vec::new();
        let r = dec.extract(None, Some(&mut out), 0, &h, Some(&d), 0, &P).unwrap();
        assert_eq!(r, OpResult::Ok);
        assert_eq!(out, b"hello");
        assert_eq!(h.method_to_prop(), PropValue::Str("ZLIB-attr".into()));

        let d = hdr(METHOD_LZFSE_RSRC, 5, b"");
        h.parse(&d);
        assert!(h.is_correct && !h.is_supported && h.is_resource);
        assert_eq!(methods_mask_to_prop((1 << 3) | (1 << 12) | (1 << 1)), PropValue::Str("ZLIB-attr LZFSE-rsrc 0x2".into()));
    }

    #[test]
    fn zlib_attr() {
        let data = b"hello hello hello hello hello".repeat(10);
        let mut enc = sz_deflate::ZlibEncoder::new();
        let z = sz_core::codec::encode_to_vec(&mut enc, &data).unwrap();
        let d = hdr(METHOD_ZLIB_ATTR, data.len() as u64, &z);
        let mut h = CompressHeader::default();
        h.parse(&d);
        assert!(h.is_method_compressed_inline());
        let mut dec = DecmpfsDecoder::new(true);
        let mut out = Vec::new();
        assert_eq!(dec.extract(None, Some(&mut out), 0, &h, Some(&d), 0, &P).unwrap(), OpResult::Ok);
        assert_eq!(out, data);
        assert_eq!(dec.extract(None, None, 0, &h, Some(&d), 0, &P).unwrap(), OpResult::Ok);
        // corrupt
        let mut bad = d.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert_eq!(dec.extract(None, None, 0, &h, Some(&bad), 0, &P).unwrap(), OpResult::DataError);
    }
}
