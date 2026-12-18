//! Port of 7z2606-src/CPP/7zip/Archive/Zip/ZipHandler.cpp: CZipDecoder::Decode, CLzmaDecoder
//! (zip LZMA wrapper), COutStreamWithPadPKCS7 and SkipStreamData.
//!
//! The packed data is read with positional reads (`InStream::read_at`), so several decoders can
//! work on one archive at the same time (parallel extraction).

use super::crypto::{self, WZ_AES_MAC_SIZE, ZIP_CRYPTO_HEADER_SIZE};
use super::header::method;
use super::input::ZipInArchive;
use super::item::Item;
use crate::common::OutStreamWithCrc;
use std::io::{self, BufRead, Read, Write};
use sz_core::codec::FilterReader;
use sz_core::{CoderProgress, Decoder, Filter, InStreamRef, OpResult, Result, SzError};

// ---------------------------------------------------------------------------------------------
// Positional buffered reader limited to the packed size (CLimitedSequentialInStream).

/// Buffered reader over `InStream` positions [pos, pos + limit).
pub(crate) struct PackReader {
    stream: Option<InStreamRef>,
    pos: u64,
    /// Bytes not yet fetched from the stream.
    rem: u64,
    limit: u64,
    buf: Vec<u8>,
    start: usize,
    end: usize,
    eof: bool,
}

impl PackReader {
    pub fn new(buf_size: usize) -> Self {
        PackReader { stream: None, pos: 0, rem: 0, limit: 0, buf: vec![0u8; buf_size], start: 0, end: 0, eof: false }
    }
    pub fn init(&mut self, stream: InStreamRef, pos: u64, limit: u64) {
        self.stream = Some(stream);
        self.pos = pos;
        self.rem = limit;
        self.limit = limit;
        self.start = 0;
        self.end = 0;
        self.eof = false;
    }
    pub fn release(&mut self) {
        self.stream = None;
    }
    /// GetRem: bytes of the limit not consumed yet.
    pub fn get_rem(&self) -> u64 {
        self.rem + (self.end - self.start) as u64
    }
}

impl Read for PackReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.start == self.end && out.len() >= self.buf.len() {
            // large read: bypass the buffer
            let n = (out.len() as u64).min(self.rem) as usize;
            if n == 0 || self.eof {
                return Ok(0);
            }
            let s = self.stream.as_ref().expect("stream");
            let got = s.read_at(self.pos, &mut out[..n])?;
            if got == 0 {
                self.eof = true;
            }
            self.pos += got as u64;
            self.rem -= got as u64;
            return Ok(got);
        }
        let avail = self.fill_buf()?;
        let n = avail.len().min(out.len());
        out[..n].copy_from_slice(&avail[..n]);
        self.consume(n);
        Ok(n)
    }
}

impl BufRead for PackReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.start == self.end && self.rem != 0 && !self.eof {
            let n = (self.buf.len() as u64).min(self.rem) as usize;
            let s = self.stream.as_ref().expect("stream");
            let got = loop {
                match s.read_at(self.pos, &mut self.buf[..n]) {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    r => break r?,
                }
            };
            if got == 0 {
                self.eof = true;
            }
            self.pos += got as u64;
            self.rem -= got as u64;
            self.start = 0;
            self.end = got;
        }
        Ok(&self.buf[self.start..self.end])
    }
    fn consume(&mut self, amt: usize) {
        self.start = (self.start + amt).min(self.end);
    }
}

/// `&mut dyn Filter` as a `Filter` (for `FilterCoderReader`).
struct FilterRef<'a>(&'a mut dyn Filter);

impl Filter for FilterRef<'_> {
    fn init(&mut self) -> Result<()> {
        self.0.init()
    }
    fn filter(&mut self, data: &mut [u8]) -> usize {
        self.0.filter(data)
    }
    fn buffer_size(&self) -> usize {
        self.0.buffer_size()
    }
}

// ---------------------------------------------------------------------------------------------
// Coders

/// CCopyCoder used for kStore: copies at most `out_size` bytes.
#[derive(Default)]
struct CopyDecoder {
    processed: u64,
}

impl Decoder for CopyDecoder {
    fn decode(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        self.processed = 0;
        let mut prev = 0u64;
        loop {
            let rem = out_size.map(|s| s - self.processed).unwrap_or(u64::MAX);
            if rem == 0 {
                return Ok(());
            }
            let data = input.fill_buf()?;
            if data.is_empty() {
                return Ok(());
            }
            let n = (data.len() as u64).min(rem) as usize;
            output.write_all(&data[..n])?;
            input.consume(n);
            self.processed += n as u64;
            if let Some(p) = progress
                && self.processed - prev >= (1 << 20)
            {
                prev = self.processed;
                p.progress(self.processed, self.processed)?;
            }
        }
    }
    fn in_processed(&self) -> Option<u64> {
        Some(self.processed)
    }
}

const ZIP_LZMA_PROPS_SIZE: usize = 4 + 5;

/// CLzmaDecoder (zip wrapper): 2 bytes version, 2 bytes props size (5), 5 bytes props.
struct ZipLzmaDecoder {
    dec: sz_lzma::LzmaDecoder,
}

impl ZipLzmaDecoder {
    fn decode(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        let mut buf = [0u8; ZIP_LZMA_PROPS_SIZE];
        if sz_core::stream::read_full(input, &mut buf)? != ZIP_LZMA_PROPS_SIZE {
            return Err(SzError::Data(String::new()));
        }
        if buf[2] != 5 || buf[3] != 0 {
            return Err(SzError::Unsupported("LZMA properties".into()));
        }
        self.dec.set_decoder_props(&buf[4..])?;
        self.dec.decode(input, output, out_size, progress)
    }
}

enum MethodCoder {
    Generic {
        dec: Box<dyn Decoder>,
        finish_mode: bool,
    },
    Lzma(ZipLzmaDecoder),
    /// Apple's LZFSE (method 99 without a WinZip AES extra); gets the packed size as inSize.
    Lzfse(sz_lzfse::LzfseDecoder),
}

impl MethodCoder {
    fn in_processed(&self) -> Option<u64> {
        match self {
            MethodCoder::Generic { dec, .. } => dec.in_processed(),
            MethodCoder::Lzma(l) => l.dec.in_processed().map(|v| v + ZIP_LZMA_PROPS_SIZE as u64),
            // no ICompressGetInStreamProcessedSize
            MethodCoder::Lzfse(_) => None,
        }
    }
    fn has_finish_mode(&self) -> bool {
        match self {
            MethodCoder::Generic { finish_mode, .. } => *finish_mode,
            MethodCoder::Lzma(_) => true,
            MethodCoder::Lzfse(_) => false,
        }
    }
    /// The `inSize` argument of ICompressCoder::Code (only LZFSE uses it).
    fn set_in_size(&mut self, size: Option<u64>) {
        if let MethodCoder::Lzfse(d) = self {
            d.set_in_size(size);
        }
    }
    fn decode(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        match self {
            MethodCoder::Generic { dec, .. } => dec.decode(input, output, out_size, progress),
            MethodCoder::Lzma(l) => l.decode(input, output, out_size, progress),
            MethodCoder::Lzfse(d) => d.decode(input, output, out_size, progress),
        }
    }
}

/// Creates the decoder for zip method `id`; `None` = unsupported method.
fn create_coder(id: u16, flags: u16, num_threads: u32) -> Result<Option<MethodCoder>> {
    let generic = |dec: Box<dyn Decoder>| Some(MethodCoder::Generic { dec, finish_mode: true });
    Ok(match id {
        method::STORE => Some(MethodCoder::Generic { dec: Box::new(CopyDecoder::default()), finish_mode: false }),
        method::SHRINK => generic(Box::new(sz_implode::ShrinkDecoder::new())),
        method::IMPLODE => {
            let mut d = sz_implode::ImplodeDecoder::new();
            d.set_decoder_props(&[flags as u8])?;
            generic(Box::new(d))
        }
        method::DEFLATE => generic(Box::new(sz_deflate::DeflateDecoder::new(false))),
        method::DEFLATE64 => generic(Box::new(sz_deflate::DeflateDecoder::new(true))),
        method::BZIP2 => {
            let mut d = sz_bzip2::BZip2Decoder::new();
            d.set_num_threads(num_threads);
            generic(Box::new(d))
        }
        method::LZMA => Some(MethodCoder::Lzma(ZipLzmaDecoder { dec: sz_lzma::LzmaDecoder::new() })),
        method::PPMD => generic(Box::new(sz_ppmd::PpmdZipDecoder::with_full_file_mode(true))),
        method::XZ => {
            let mut d = sz_xz::XzDecoder::new();
            d.set_num_threads(num_threads);
            generic(Box::new(d))
        }
        method::ZSTD_WZ => generic(Box::new(sz_zstd::ZstdDecoder::new())),
        method::WZ_AES => Some(MethodCoder::Lzfse(sz_lzfse::LzfseDecoder::new())),
        _ => None,
    })
}

// ---------------------------------------------------------------------------------------------

/// COutStreamWithPadPKCS7.
struct PadPkcs7Writer<'a> {
    inner: &'a mut dyn Write,
    size: u64,
    pad_pos: u64,
    pad_size: u32,
    pad_failure: bool,
}

impl Write for PadPkcs7Writer<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut data = data;
        let mut written = 0usize;
        if self.size < self.pad_pos {
            let rem = self.pad_pos - self.size;
            let num = (data.len() as u64).min(rem) as usize;
            self.inner.write_all(&data[..num])?;
            self.size += num as u64;
            written = num;
            if self.size != self.pad_pos {
                return Ok(written);
            }
            data = &data[num..];
        }
        self.size += data.len() as u64;
        written += data.len();
        if self.pad_size != 0 {
            for &b in data {
                if b as u32 != self.pad_size {
                    self.pad_failure = true;
                }
            }
        }
        Ok(written)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

// ---------------------------------------------------------------------------------------------
// Parallel inflate of one large Deflate item (RustyZip extension, not in 7-Zip).

enum ParallelOutcome {
    /// Decoded completely; CRC, sizes and end of stream all match the headers.
    Ok,
    /// Anything else: `written` bytes (a correct prefix of the item) are already in `out`; the
    /// usual decoder reruns and skips them, so results and output match the sequential path.
    Fallback { written: u64 },
}

/// Drops the first `skip` bytes written (already written by the parallel inflater).
struct SkipWriter<'a> {
    inner: &'a mut dyn Write,
    skip: u64,
}

impl Write for SkipWriter<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.skip >= data.len() as u64 {
            self.skip -= data.len() as u64;
            return Ok(data.len());
        }
        let s = self.skip as usize;
        self.skip = 0;
        self.inner.write_all(&data[s..])?;
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Decodes a large unencrypted Deflate item with several threads (`sz_deflate::par_inflate`).
/// `None` when the item does not qualify.
fn parallel_deflate(
    archive: &ZipInArchive,
    item: &Item,
    out: Option<&mut dyn Write>,
    progress: Option<&dyn CoderProgress>,
    num_threads: u32,
) -> Result<Option<ParallelOutcome>> {
    use sz_deflate::par_inflate::{MIN_PACK_SIZE, ParInflateEnd, inflate_parallel};
    if num_threads < 2
        || item.method != method::DEFLATE
        || item.is_encrypted()
        || item.pack_size < MIN_PACK_SIZE
        || item.is_bad_descriptor()
    {
        return Ok(None);
    }
    let Some((stream, data_pos)) = archive.item_stream_pos(item, true) else {
        return Ok(None);
    };
    let read_at = |pos: u64, buf: &mut [u8]| stream.read_at(data_pos + pos, buf);
    let mut out = out;
    let mut sink = |b: &[u8]| -> Result<()> {
        if let Some(w) = out.as_mut() {
            w.write_all(b)?;
        }
        Ok(())
    };
    let end = inflate_parallel(&read_at, item.pack_size, item.size, num_threads as usize, &mut sink, progress)?;
    Ok(Some(match end {
        ParInflateEnd::Done { in_size, out_size, crc32, .. } if in_size == item.pack_size && out_size == item.size && crc32 == item.crc => {
            ParallelOutcome::Ok
        }
        ParInflateEnd::Done { out_size, .. } => ParallelOutcome::Fallback { written: out_size },
        ParInflateEnd::Failed { written } => ParallelOutcome::Fallback { written },
    }))
}

/// Per-worker decoder state (CZipDecoder): cached coders and the input buffer.
pub(crate) struct ZipDecoder {
    coders: Vec<(u16, MethodCoder)>,
    reader: PackReader,
}

impl Default for ZipDecoder {
    fn default() -> Self {
        ZipDecoder { coders: Vec::new(), reader: PackReader::new(1 << 16) }
    }
}

/// Maps a coder error to `Ok(Some(result))` (S_FALSE / E_NOTIMPL) or `Err` (fatal).
fn map_coder_error(e: SzError) -> Result<Option<OpResult>> {
    match e {
        SzError::Data(_) | SzError::UnexpectedEnd | SzError::Crc => Ok(Some(OpResult::DataError)),
        SzError::Unsupported(_) => Ok(Some(OpResult::UnsupportedMethod)),
        SzError::WrongPassword => Ok(Some(OpResult::WrongPassword)),
        e => Err(e),
    }
}

/// CDecoder::GetPadSize (ZipStrong.h): PKCS7 padding to the AES block size.
fn strong_pad_size(pack_size: u32) -> u32 {
    const AES_PAD_ALLIGN: u32 = 16;
    AES_PAD_ALLIGN - (pack_size & (AES_PAD_ALLIGN - 1))
}

/// Reader limited to `rem` bytes (CLimitedSequentialInStream over the filter input).
struct LimitRead<'a> {
    inner: &'a mut PackReader,
    rem: u64,
}

impl Read for LimitRead<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = (buf.len() as u64).min(self.rem) as usize;
        if n == 0 {
            return Ok(0);
        }
        let got = self.inner.read(&mut buf[..n])?;
        self.rem -= got as u64;
        Ok(got)
    }
}

/// Copies at most `size` bytes (CFilterCoder::Code with an output size).
fn copy_limited(r: &mut dyn Read, w: &mut dyn Write, size: u64, progress: Option<&dyn CoderProgress>) -> Result<u64> {
    let mut buf = vec![0u8; 1 << 16];
    let mut total = 0u64;
    while total < size {
        let n = ((size - total) as usize).min(buf.len());
        let got = r.read(&mut buf[..n])?;
        if got == 0 {
            break;
        }
        w.write_all(&buf[..got])?;
        total += got as u64;
        if let Some(p) = progress {
            p.progress(total, total)?;
        }
    }
    Ok(total)
}

/// Reads and discards the rest of `stream` (SkipStreamData). Returns whether there was data.
fn skip_stream_data(stream: &mut dyn Read) -> io::Result<bool> {
    let mut buf = [0u8; 1 << 12];
    let mut there_are_data = false;
    loop {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            return Ok(there_are_data);
        }
        there_are_data = true;
    }
}

impl ZipDecoder {
    /// CZipDecoder::Decode. `out` = None when testing. Returns the operation result.
    #[allow(clippy::too_many_arguments)]
    pub fn decode(
        &mut self,
        archive: &ZipInArchive,
        item: &Item,
        out: Option<&mut dyn Write>,
        password: &dyn Fn() -> Result<String>,
        progress: Option<&dyn CoderProgress>,
        num_threads: u32,
    ) -> Result<OpResult> {
        let mut out = out;
        let mut skip = 0u64;
        if let Some(r) = parallel_deflate(archive, item, out.as_mut().map(|w| &mut **w as &mut dyn Write), progress, num_threads)? {
            match r {
                ParallelOutcome::Ok => return Ok(OpResult::Ok),
                ParallelOutcome::Fallback { written } => skip = written,
            }
        }
        let res = match out {
            Some(w) if skip > 0 => {
                let mut sw = SkipWriter { inner: w, skip };
                self.decode_inner(archive, item, Some(&mut sw), password, progress, num_threads)
            }
            out => self.decode_inner(archive, item, out, password, progress, num_threads),
        };
        self.reader.release();
        res
    }

    fn decode_inner(
        &mut self,
        archive: &ZipInArchive,
        item: &Item,
        out: Option<&mut dyn Write>,
        password: &dyn Fn() -> Result<String>,
        progress: Option<&dyn CoderProgress>,
        num_threads: u32,
    ) -> Result<OpResult> {
        let mut need_crc = true;
        let mut wz_aes_mode = false;
        let mut pk_aes_mode = false;
        let bad_descriptor = item.is_bad_descriptor();
        if bad_descriptor {
            need_crc = false;
        }
        let mut id = item.method;
        let mut aes_field = None;
        if id == method::WZ_AES
            && let Some(f) = item.get_main_extra().get_wz_aes()
        {
            if !item.is_encrypted() {
                return Ok(OpResult::UnsupportedMethod);
            }
            wz_aes_mode = true;
            need_crc = f.need_crc();
            aes_field = Some(f);
        }
        if !wz_aes_mode && item.is_encrypted() && item.is_strong_encrypted() {
            if !item.central_extra.get_strong_crypto().1 {
                return Ok(OpResult::UnsupportedMethod);
            }
            pk_aes_mode = true;
        }

        let mut out_stream = OutStreamWithCrc::new(out, need_crc);

        let mut pack_size = item.pack_size;
        if wz_aes_mode {
            if pack_size < WZ_AES_MAC_SIZE as u64 {
                return Ok(OpResult::HeadersError);
            }
            pack_size -= WZ_AES_MAC_SIZE as u64;
        }
        let Some((stream, data_pos)) = archive.item_stream_pos(item, true) else {
            return Ok(OpResult::Unavailable);
        };
        self.reader.init(stream.clone(), data_pos, pack_size);

        // res = kDataError from here.
        let mut pwd_bytes: Vec<u8> = Vec::new();
        if item.is_encrypted() {
            if let Some(f) = &aes_field {
                id = f.method;
                if crypto::wz_aes_salt_size(f.strength).is_none() {
                    return Ok(OpResult::UnsupportedMethod);
                }
            }
            match password() {
                Ok(p) => pwd_bytes = p.into_bytes(),
                Err(SzError::WrongPassword) => return Ok(OpResult::WrongPassword),
                Err(e) => return Err(e),
            }
        }

        // find / create coder
        let m = match self.coders.iter().position(|(mid, _)| *mid == id) {
            Some(m) => m,
            None => {
                if id > 0xFF && id != method::WZ_AES {
                    return Ok(OpResult::UnsupportedMethod);
                }
                match create_coder(id, item.flags, num_threads)? {
                    Some(c) => {
                        self.coders.push((id, c));
                        self.coders.len() - 1
                    }
                    None => return Ok(OpResult::UnsupportedMethod),
                }
            }
        };
        // Implode reads the flags as its properties on each item.
        if id == method::IMPLODE
            && let MethodCoder::Generic { dec, .. } = &mut self.coders[m].1
        {
            dec.set_decoder_props(&[item.flags as u8])?;
        }

        let mut is_full_stream_expected = !item.has_descriptor() || item.pack_size != 0;
        let mut need_reminder_check = false;
        let mut data_after_end = false;
        let mut truncated_error = false;
        let mut lzma_eos_error = false;
        let mut headers_error = false;
        let mut pad_error = false;
        let mut read_from_filter = false;
        let use_unpack_limit = id == method::STORE
            || !item.has_descriptor()
            || item.size >= (1u64 << 32)
            || item.local_extra.is_zip64
            || item.central_extra.is_zip64;

        // crypto setup
        let mut filter: Option<Box<dyn Filter>> = None;
        let mut wz_dec: Option<Box<dyn crypto::WzAesDec>> = None;
        let mut strong_dec: Option<Box<dyn crypto::ZipStrongDec>> = None;

        let reader = &mut self.reader;
        let coder = &mut self.coders[m].1;

        let result: Result<()> = (|| {
            if item.is_encrypted() {
                if wz_aes_mode {
                    let f = aes_field.as_ref().unwrap();
                    let salt_size = crypto::wz_aes_salt_size(f.strength).unwrap();
                    let mut h = [0u8; 16 + 2];
                    let hs = salt_size + crypto::WZ_AES_PWD_VERIF_SIZE;
                    if sz_core::stream::read_full(reader, &mut h[..hs])? != hs {
                        return Err(SzError::Data(String::new()));
                    }
                    match crypto::wz_aes_decoder(f.strength, &pwd_bytes, &h[..salt_size], &h[salt_size..hs])? {
                        Some(d) => wz_dec = Some(d),
                        None => return Err(SzError::WrongPassword),
                    }
                } else if pk_aes_mode {
                    is_full_stream_expected = false;
                    match crypto::zip_strong_decoder(&pwd_bytes, reader, item.crc, item.size)? {
                        Some(d) => strong_dec = Some(d),
                        None => return Err(SzError::WrongPassword),
                    }
                } else {
                    let mut h = [0u8; ZIP_CRYPTO_HEADER_SIZE];
                    if sz_core::stream::read_full(reader, &mut h)? != ZIP_CRYPTO_HEADER_SIZE {
                        return Err(SzError::Data(String::new()));
                    }
                    let (f, dh) = crypto::zip_crypto_decoder(&pwd_bytes, &h)?;
                    // Info-ZIP: with descriptor the check byte is the high byte of the DOS time.
                    let v1 = dh[ZIP_CRYPTO_HEADER_SIZE - 1];
                    let v2 = if item.has_descriptor() { (item.time >> 8) as u8 } else { (item.crc >> 24) as u8 };
                    if v1 != v2 {
                        return Err(SzError::WrongPassword);
                    }
                    filter = Some(f);
                }
            }
            Ok(())
        })();
        match result {
            Ok(()) => {}
            Err(SzError::WrongPassword) => return Ok(OpResult::WrongPassword),
            Err(e) => {
                return Ok(match map_coder_error(e)? {
                    Some(r) => r,
                    None => OpResult::DataError,
                });
            }
        }

        let filt: Option<&mut dyn Filter> = if let Some(f) = filter.as_deref_mut() {
            Some(f)
        } else if let Some(f) = wz_dec.as_deref_mut() {
            Some(f as &mut dyn Filter)
        } else if let Some(f) = strong_dec.as_deref_mut() {
            Some(f as &mut dyn Filter)
        } else {
            None
        };

        let coder_pack_size = reader.get_rem();
        let mut wz_rest: Option<(bool, u64)> = None; // (there_are_data, rem)
        let code_result: Result<()> = (|| {
            match coder {
                MethodCoder::Generic { dec, .. } => dec.set_finish_mode(true),
                MethodCoder::Lzma(l) => l.dec.set_finish_mode(true),
                MethodCoder::Lzfse(_) => {}
            }
            coder.set_in_size(if is_full_stream_expected { Some(coder_pack_size) } else { None });
            if let Some(filt) = filt {
                if id == method::STORE {
                    // Here we decode the minimal required size, including padding.
                    let mut pad_size = 0u32;
                    if pk_aes_mode {
                        pad_size = strong_pad_size(item.size as u32);
                    }
                    let expected_size = item.size + pad_size as u64;
                    let mut size = coder_pack_size;
                    if item.size > coder_pack_size {
                        headers_error = true;
                    } else if expected_size != coder_pack_size {
                        headers_error = true;
                        if coder_pack_size > expected_size {
                            size = expected_size;
                        }
                    }
                    let mut fr = FilterReader::new(LimitRead { inner: &mut *reader, rem: size }, FilterRef(filt));
                    if pk_aes_mode {
                        let mut pw = PadPkcs7Writer { inner: &mut out_stream, size: 0, pad_pos: item.size, pad_size, pad_failure: false };
                        copy_limited(&mut fr, &mut pw, size, progress)?;
                        if pw.size != size {
                            truncated_error = true;
                        }
                        if pw.pad_failure {
                            pad_error = true;
                        }
                    } else {
                        copy_limited(&mut fr, &mut out_stream, size, progress)?;
                    }
                    if out_stream.size() != item.size {
                        truncated_error = true;
                    }
                    return Ok(());
                }
                read_from_filter = true;
                let mut br = io::BufReader::with_capacity(1 << 16, FilterReader::new(&mut *reader, FilterRef(filt)));
                coder.decode(&mut br, &mut out_stream, if use_unpack_limit { Some(item.size) } else { None }, progress)?;
                if let Some(processed) = coder.in_processed()
                    && coder.has_finish_mode()
                {
                    if pk_aes_mode {
                        // PKCS7 padding check
                        let pad_size = strong_pad_size(processed as u32);
                        if processed + pad_size as u64 > coder_pack_size {
                            truncated_error = true;
                        } else if processed + (pad_size as u64) < coder_pack_size {
                            data_after_end = true;
                        } else {
                            let mut buf = [0u8; 16 + 16];
                            let n = sz_core::stream::read_full(&mut br, &mut buf)?;
                            if n > pad_size as usize {
                                data_after_end = true;
                            } else if n < pad_size as usize {
                                truncated_error = true;
                            } else if buf[..n].iter().any(|&b| b as u32 != pad_size) {
                                pad_error = true;
                            }
                        }
                    } else {
                        if processed < coder_pack_size {
                            if is_full_stream_expected {
                                data_after_end = true;
                            }
                        } else if processed > coder_pack_size {
                            truncated_error = true;
                        }
                        need_reminder_check = is_full_stream_expected;
                    }
                }
                if wz_aes_mode {
                    let there = skip_stream_data(&mut br)?;
                    wz_rest = Some((there, 0));
                }
                return Ok(());
            }
            coder.decode(&mut *reader, &mut out_stream, if use_unpack_limit { Some(item.size) } else { None }, progress)?;
            if let Some(processed) = coder.in_processed()
                && coder.has_finish_mode()
            {
                if processed < coder_pack_size {
                    if is_full_stream_expected {
                        data_after_end = true;
                    }
                } else if processed > coder_pack_size {
                    truncated_error = true;
                }
                need_reminder_check = is_full_stream_expected;
            }
            Ok(())
        })();

        match code_result {
            Ok(()) => {
                if let MethodCoder::Lzma(l) = coder
                    && !l.dec.check_finish_status(item.is_lzma_eos())
                {
                    lzma_eos_error = true;
                }
            }
            Err(e) => {
                return Ok(match map_coder_error(e)? {
                    Some(r) => r,
                    None => OpResult::DataError,
                });
            }
        }
        let _ = read_from_filter;

        let mut crc_ok = true;
        let mut auth_ok = true;
        if need_crc {
            crc_ok = out_stream.crc() == item.crc;
        }
        if use_unpack_limit && out_stream.size() != item.size {
            truncated_error = true;
        }

        if wz_aes_mode {
            // read to the end from filter or from packed stream
            let there_are_data = match wz_rest {
                Some((t, _)) => t,
                None => match skip_stream_data(&mut *reader) {
                    Ok(t) => t,
                    Err(_) => {
                        auth_ok = false;
                        false
                    }
                },
            };
            if need_reminder_check && there_are_data {
                data_after_end = true;
            }
            if reader.get_rem() != 0 {
                truncated_error = true;
            } else {
                let mut mac = [0u8; WZ_AES_MAC_SIZE];
                let n = stream.read_full_at(data_pos + pack_size, &mut mac)?;
                if n != WZ_AES_MAC_SIZE {
                    auth_ok = false;
                } else if let Some(d) = wz_dec.as_deref_mut() {
                    auth_ok = d.check_mac(&mac);
                }
            }
        }

        let mut res = OpResult::CrcError;
        if crc_ok && auth_ok {
            res = OpResult::Ok;
            if data_after_end {
                res = OpResult::DataAfterEnd;
            } else if pad_error {
                res = OpResult::CrcError;
            } else if truncated_error {
                res = OpResult::UnexpectedEnd;
            } else if headers_error || lzma_eos_error {
                res = OpResult::HeadersError;
            } else if bad_descriptor {
                res = OpResult::UnexpectedEnd;
            }
        }
        Ok(res)
    }
}
