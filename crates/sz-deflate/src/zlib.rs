//! Port of 7z2606-src/CPP/7zip/Compress/ZlibDecoder.cpp, ZlibDecoder.h, ZlibEncoder.cpp,
//! ZlibEncoder.h.

use crate::decoder::DeflateDecoder;
use crate::encoder::DeflateEncoder;
use std::io::{BufRead, Read, Write};
use sz_core::codec::CoderProps;
use sz_core::{CoderProgress, Decoder, Encoder, Result, SzError};

pub const ADLER_INIT_VAL: u32 = 1;
const ADLER_MOD: u32 = 65521;
const ADLER_LOOP_MAX: usize = 5550;

/// Adler32_Update.
pub fn adler32_update(adler: u32, mut data: &[u8]) -> u32 {
    if data.is_empty() {
        return adler;
    }
    let mut a = adler & 0xffff;
    let mut b = adler >> 16;
    while !data.is_empty() {
        let cur = data.len().min(ADLER_LOOP_MAX);
        let (chunk, rest) = data.split_at(cur);
        let (quads, tail) = chunk.as_chunks::<4>();
        for q in quads {
            a += q[0] as u32;
            b += a;
            a += q[1] as u32;
            b += a;
            a += q[2] as u32;
            b += a;
            a += q[3] as u32;
            b += a;
        }
        for &x in tail {
            a += x as u32;
            b += a;
        }
        a %= ADLER_MOD;
        b %= ADLER_MOD;
        data = rest;
    }
    (b << 16) + a
}

/// IsZlib: checks the 2-byte zlib header.
pub fn is_zlib(p: &[u8]) -> bool {
    if p.len() < 2 {
        return false;
    }
    if (p[0] & 0xF) != 8 {
        return false;
    }
    if (p[0] >> 4) > 7 {
        return false;
    }
    if (p[1] & 0x20) != 0 {
        return false;
    }
    (((p[0] as u32) << 8) + p[1] as u32).is_multiple_of(31)
}

/// IsZlib_3bytes: zlib header plus a plausible first Deflate block header.
pub fn is_zlib_3bytes(p: &[u8]) -> bool {
    if p.len() < 3 || !is_zlib(p) {
        return false;
    }
    let val = p[2];
    let block_type = (val >> 1) & 0x3;
    if block_type == 3 {
        return false;
    }
    if block_type == crate::consts::K_BLOCK_STORED as u8 && (val >> 3) != 0 {
        return false;
    }
    true
}

/// COutStreamWithAdler.
struct AdlerWriter<'a> {
    inner: &'a mut dyn Write,
    adler: u32,
    size: u64,
}

impl Write for AdlerWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.adler = adler32_update(self.adler, &buf[..n]);
        self.size += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// CInStreamWithAdler.
struct AdlerReader<'a> {
    inner: &'a mut dyn Read,
    adler: u32,
    size: u64,
}

impl Read for AdlerReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.adler = adler32_update(self.adler, &buf[..n]);
        self.size += n as u64;
        Ok(n)
    }
}

fn read_up_to(input: &mut dyn BufRead, buf: &mut [u8]) -> Result<usize> {
    let mut got = 0;
    while got < buf.len() {
        let avail = match input.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        if avail.is_empty() {
            break;
        }
        let k = avail.len().min(buf.len() - got);
        buf[got..got + k].copy_from_slice(&avail[..k]);
        input.consume(k);
        got += k;
    }
    Ok(got)
}

/// Zlib decoder (NCompress::NZlib::CDecoder): 2-byte header, Deflate stream (finish mode),
/// big-endian Adler-32.
pub struct ZlibDecoder {
    deflate: DeflateDecoder,
    /// If set, a stream that ends right after the Deflate data (no Adler-32) is accepted.
    pub is_adler_optional: bool,
    in_processed: u64,
    out_processed: u64,
}

impl ZlibDecoder {
    pub fn new() -> Self {
        let mut deflate = DeflateDecoder::new(false);
        deflate.set_need_finish_input(true);
        ZlibDecoder { deflate, is_adler_optional: false, in_processed: 0, out_processed: 0 }
    }
    pub fn out_processed(&self) -> u64 {
        self.out_processed
    }
}

impl Default for ZlibDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Decoder for ZlibDecoder {
    fn decode(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        self.in_processed = 0;
        self.out_processed = 0;
        let mut hdr = [0u8; 2];
        let n = read_up_to(input, &mut hdr)?;
        self.in_processed = n as u64;
        if n < 2 || !is_zlib(&hdr) {
            return Err(SzError::Data("not a zlib stream".into()));
        }
        self.deflate.set_need_finish_input(true);
        let mut w = AdlerWriter { inner: output, adler: ADLER_INIT_VAL, size: 0 };
        let r = self.deflate.decode(input, &mut w, out_size, progress);
        self.in_processed += self.deflate.in_processed().unwrap_or(0);
        self.out_processed = w.size;
        r?;
        let mut footer = [0u8; 4];
        let n = read_up_to(input, &mut footer)?;
        self.in_processed += n as u64;
        if n == 4 {
            if u32::from_be_bytes(footer) != w.adler {
                return Err(SzError::Data("Adler-32 error".into()));
            }
        } else if !self.is_adler_optional {
            return Err(SzError::UnexpectedEnd);
        } else if n != 0 {
            self.in_processed -= n as u64;
            return Err(SzError::Data(String::new()));
        }
        Ok(())
    }

    fn in_processed(&self) -> Option<u64> {
        Some(self.in_processed)
    }
}

/// Zlib encoder (NCompress::NZlib::CEncoder): header 78 DA, Deflate, big-endian Adler-32.
pub struct ZlibEncoder {
    pub deflate: DeflateEncoder,
    in_processed: u64,
}

impl ZlibEncoder {
    pub fn new() -> Self {
        ZlibEncoder { deflate: DeflateEncoder::new(false), in_processed: 0 }
    }
    /// GetInputProcessedSize.
    pub fn in_processed(&self) -> u64 {
        self.in_processed
    }
}

impl Default for ZlibEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Encoder for ZlibEncoder {
    fn set_props(&mut self, props: &CoderProps) -> Result<()> {
        self.deflate.set_props(props)
    }

    fn encode(
        &mut self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        in_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        output.write_all(&[0x78, 0xDA])?;
        let mut r = AdlerReader { inner: input, adler: ADLER_INIT_VAL, size: 0 };
        let res = self.deflate.encode(&mut r, output, in_size, progress);
        self.in_processed = r.size;
        res?;
        output.write_all(&r.adler.to_be_bytes())?;
        Ok(())
    }
}
