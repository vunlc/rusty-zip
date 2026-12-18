//! Port of 7z2606-src/CPP/7zip/Archive/Zip/ZipAddCommon.{h,cpp} (CAddCommon, CLzmaEncoder,
//! CCompressingResult) and ZipCompressionMode.h (CCompressionMethodMode).
//!
//! Difference from 7-Zip: the data of an item is compressed into a [`Spill`] buffer (memory,
//! then a temporary file) instead of directly into the archive. The method sequence
//! ([main, Store] fallback when the packed data is not smaller) and the crypto overhead rules are
//! the same; encryption is applied when the buffer is written to the archive (`update.rs`).

use super::crypto;
use super::handler::BaseProps;
use super::header::method;
use crate::common::OneMethodInfo;
use crate::common::crc::crc32_update;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use sz_core::{CoderProgress, CoderPropId, Encoder, PropValue, Result, SzError};

/// CCompressionMethodMode.
#[derive(Debug, Clone, Default)]
pub struct CompressionMethodMode {
    pub base: BaseProps,
    pub method_sequence: Vec<u8>,
    /// Password (Password_Defined when `Some`), already converted to bytes.
    pub password: Option<Vec<u8>>,
    pub force_seq_out_mode: bool,
    /// DataSizeReduce (largest file size), if defined.
    pub data_size_reduce: Option<u64>,
}

impl CompressionMethodMode {
    pub fn password_defined(&self) -> bool {
        self.password.is_some()
    }
    pub fn is_aes_mode(&self) -> bool {
        self.base.is_aes_mode
    }
    pub fn is_real_aes_mode(&self) -> bool {
        self.password_defined() && self.base.is_aes_mode
    }
    pub fn aes_key_mode(&self) -> u8 {
        self.base.aes_key_mode
    }
    pub fn main_method_info(&self) -> Option<&OneMethodInfo> {
        self.base.multi.methods.first()
    }
    /// Bytes added to the packed data by encryption (header + footer).
    pub fn crypto_overhead(&self) -> u64 {
        if !self.password_defined() {
            0
        } else if self.is_aes_mode() {
            (crypto::wz_aes_salt_size(self.aes_key_mode()).unwrap_or(16) + crypto::WZ_AES_PWD_VERIF_SIZE + crypto::WZ_AES_MAC_SIZE) as u64
        } else {
            crypto::ZIP_CRYPTO_HEADER_SIZE as u64
        }
    }
}

/// CCompressingResult.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CompressingResult {
    pub unpack_size: u64,
    pub pack_size: u64,
    pub crc: u32,
    pub method: u16,
    pub extract_version: u8,
    pub descriptor_mode: bool,
    pub lzma_eos: bool,
}

/// kUnpackZip64Limit.
const UNPACK_ZIP64_LIMIT: u64 = 0xF800_0000;

/// CAddCommon::Set_Pre_CompressionResult.
pub fn set_pre_compression_result(
    options: &CompressionMethodMode,
    in_seq_mode: bool,
    out_seq_mode: bool,
    unpack_size: u64,
) -> CompressingResult {
    let mut r = CompressingResult { unpack_size, pack_size: 1u64 << 60, ..Default::default() };
    if unpack_size < UNPACK_ZIP64_LIMIT {
        r.pack_size = 0xFFFF_FFFF - 1;
    }
    if r.pack_size < unpack_size {
        r.pack_size = unpack_size;
    }
    let m = options.method_sequence[0] as u16;
    if m == method::STORE && !options.password_defined() {
        r.pack_size = unpack_size;
    }
    r.crc = 0;
    r.lzma_eos = false;
    r.extract_version = method::EXTRACT_VERSION_DEFAULT;
    r.descriptor_mode = out_seq_mode;
    if options.password_defined() {
        r.extract_version = method::EXTRACT_VERSION_ZIP_CRYPTO;
        if options.is_aes_mode() {
            r.extract_version = method::EXTRACT_VERSION_AES;
        } else if in_seq_mode {
            r.descriptor_mode = true;
        }
    }
    r.method = m;
    let ver = match m {
        method::DEFLATE => method::EXTRACT_VERSION_DEFLATE,
        method::DEFLATE64 => method::EXTRACT_VERSION_DEFLATE64,
        method::XZ => method::EXTRACT_VERSION_XZ,
        method::PPMD => method::EXTRACT_VERSION_PPMD,
        method::BZIP2 => method::EXTRACT_VERSION_BZIP2,
        method::LZMA => {
            r.lzma_eos = options.main_method_info().map(|m| m.get_lzma_eos()).unwrap_or(false);
            method::EXTRACT_VERSION_LZMA
        }
        _ => 0,
    };
    if r.extract_version < ver {
        r.extract_version = ver;
    }
    r
}

// ---------------------------------------------------------------------------------------------
// Spill buffer

/// Output buffer of one compressed item: memory up to `mem_cap` bytes, the rest in an
/// (already unlinked) temporary file.
pub struct Spill {
    pub mem: Vec<u8>,
    file: Option<File>,
    file_len: u64,
    mem_cap: usize,
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn create_temp_file() -> io::Result<File> {
    let dir = std::env::temp_dir();
    loop {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!("rustyzip-{}-{}.tmp", std::process::id(), n));
        match std::fs::OpenOptions::new().read(true).write(true).create_new(true).open(&path) {
            Ok(f) => {
                // Unlink immediately: the data stays reachable through the handle and the file
                // disappears even if the process is killed.
                let _ = std::fs::remove_file(&path);
                return Ok(f);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
}

impl Spill {
    pub fn new(mem_cap: usize) -> Self {
        Spill { mem: Vec::new(), file: None, file_len: 0, mem_cap }
    }
    pub fn from_vec(v: Vec<u8>) -> Self {
        let cap = v.len();
        Spill { mem: v, file: None, file_len: 0, mem_cap: cap }
    }
    pub fn len(&self) -> u64 {
        self.mem.len() as u64 + self.file_len
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Bytes held in memory.
    pub fn mem_len(&self) -> usize {
        self.mem.len()
    }
    pub fn clear(&mut self) -> io::Result<()> {
        self.mem.clear();
        if let Some(f) = &mut self.file {
            f.set_len(0)?;
            f.seek(SeekFrom::Start(0))?;
        }
        self.file_len = 0;
        Ok(())
    }
    /// Writes the whole content to `out`.
    pub fn write_to(&mut self, out: &mut dyn Write) -> io::Result<()> {
        out.write_all(&self.mem)?;
        if let Some(file) = &mut self.file {
            file.seek(SeekFrom::Start(0))?;
            let mut buf = vec![0u8; 1 << 20];
            let mut rem = self.file_len;
            while rem != 0 {
                let n = (rem.min(buf.len() as u64)) as usize;
                file.read_exact(&mut buf[..n])?;
                out.write_all(&buf[..n])?;
                rem -= n as u64;
            }
        }
        Ok(())
    }
}

impl Write for Spill {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.file.is_none() {
            if self.mem.len() + data.len() <= self.mem_cap {
                self.mem.extend_from_slice(data);
                return Ok(data.len());
            }
            let room = self.mem_cap.saturating_sub(self.mem.len());
            if room > 0 {
                self.mem.extend_from_slice(&data[..room]);
                return Ok(room);
            }
            self.file = Some(create_temp_file()?);
        }
        let f = self.file.as_mut().unwrap();
        f.write_all(data)?;
        self.file_len += data.len() as u64;
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Encoders

/// CLzmaEncoder header: version major/minor, props size, then props.
pub const ZIP_LZMA_HEADER_SIZE: usize = 4 + 5;
const MY_VER_MAJOR: u8 = 26;
const MY_VER_MINOR: u8 = 6;

/// The encoder object (CAddCommon::_compressEncoder); LZMA is kept concrete for
/// ICompressSetCoderPropertiesOpt (kExpectedDataSize) and LzmaEnc_MemEncode.
pub enum EncoderKind {
    Generic(Box<dyn Encoder>),
    Lzma { enc: Box<sz_lzma::LzmaEncoder> },
    Xz { enc: Box<sz_xz::XzEncoder> },
}

/// An encoder for one zip method plus its extract version (CAddCommon::_compressEncoder).
pub struct MethodEncoder {
    pub method: u16,
    pub kind: EncoderKind,
    pub extract_version: u8,
    pub is_lzma_eos: bool,
    /// Zip LZMA header written before the stream.
    pub header: Vec<u8>,
}

impl MethodEncoder {
    /// SetCoderPropertiesOpt(kExpectedDataSize).
    pub fn set_expected_data_size(&mut self, size: u64) {
        match &mut self.kind {
            EncoderKind::Lzma { enc } => enc.inner().set_data_size(size),
            EncoderKind::Xz { enc } => enc.set_expected_data_size(size),
            EncoderKind::Generic(_) => {}
        }
    }

    /// Encodes an in-memory buffer.
    pub fn encode_mem(&mut self, data: &[u8], out: &mut dyn Write, progress: Option<&dyn CoderProgress>) -> Result<()> {
        out.write_all(&self.header)?;
        match &mut self.kind {
            EncoderKind::Generic(e) => {
                let mut r: &[u8] = data;
                e.encode(&mut r, out, Some(data.len() as u64), progress)
            }
            EncoderKind::Lzma { enc } => enc.encode_mem(data, out, progress),
            EncoderKind::Xz { enc } => {
                let mut r: &[u8] = data;
                enc.encode(&mut r, out, Some(data.len() as u64), progress)
            }
        }
    }

    /// Encodes a stream (CLzmaEncoder::Code writes the zip LZMA header first).
    pub fn encode_stream(&mut self, input: &mut dyn Read, out: &mut dyn Write, progress: Option<&dyn CoderProgress>) -> Result<()> {
        out.write_all(&self.header)?;
        match &mut self.kind {
            EncoderKind::Generic(e) => e.encode(input, out, None, progress),
            EncoderKind::Lzma { enc } => enc.encode(input, out, None, progress),
            EncoderKind::Xz { enc } => enc.encode(input, out, None, progress),
        }
    }
}

/// Coder properties of the main method (COneMethodInfo::SetCoderProps).
fn coder_props(m: Option<&OneMethodInfo>, reduce: Option<u64>) -> Vec<(CoderPropId, PropValue)> {
    match m {
        Some(m) => m.coder_props(reduce),
        None => Vec::new(),
    }
}

/// Creates the encoder for `m`. Store is handled by the caller.
pub fn create_encoder(options: &CompressionMethodMode, m: u16) -> Result<MethodEncoder> {
    let props = coder_props(options.main_method_info(), options.data_size_reduce);
    let mut header = Vec::new();
    let mut is_lzma_eos = false;
    let (enc, extract_version): (Box<dyn Encoder>, u8) = match m {
        method::DEFLATE | method::DEFLATE64 => {
            let mut e = sz_deflate::DeflateEncoder::new(m == method::DEFLATE64);
            e.set_props(&props)?;
            (Box::new(e), if m == method::DEFLATE64 { method::EXTRACT_VERSION_DEFLATE64 } else { method::EXTRACT_VERSION_DEFLATE })
        }
        method::PPMD => {
            let mut e = sz_ppmd::PpmdZipEncoder::new();
            e.set_props(&props)?;
            (Box::new(e), method::EXTRACT_VERSION_PPMD)
        }
        method::BZIP2 => {
            let mut e = sz_bzip2::BZip2Encoder::new();
            e.set_props(&props)?;
            (Box::new(e), method::EXTRACT_VERSION_BZIP2)
        }
        method::LZMA => {
            // CLzmaEncoder::SetCoderProperties
            let mut e = Box::new(sz_lzma::LzmaEncoder::new());
            e.set_props(&props)?;
            let p = e.props_bytes();
            header = vec![MY_VER_MAJOR, MY_VER_MINOR, p.len() as u8, 0];
            header.extend_from_slice(&p);
            debug_assert_eq!(header.len(), ZIP_LZMA_HEADER_SIZE);
            is_lzma_eos = e.is_write_end_mark();
            return Ok(MethodEncoder {
                method: m,
                kind: EncoderKind::Lzma { enc: e },
                extract_version: method::EXTRACT_VERSION_LZMA,
                is_lzma_eos,
                header,
            });
        }
        method::XZ => {
            let mut e = Box::new(sz_xz::XzEncoder::new());
            e.set_props(&props)?;
            return Ok(MethodEncoder {
                method: m,
                kind: EncoderKind::Xz { enc: e },
                extract_version: method::EXTRACT_VERSION_XZ,
                is_lzma_eos,
                header,
            });
        }
        _ => return Err(SzError::Unsupported(format!("zip method {m}"))),
    };
    Ok(MethodEncoder { method: m, kind: EncoderKind::Generic(enc), extract_version, is_lzma_eos, header })
}

/// Reader computing CRC and size of what was read (CSequentialInStreamWithCRC), reporting
/// read progress in steps of 1 MiB.
pub struct CrcReader<'p, R> {
    pub inner: R,
    pub crc: u32,
    pub size: u64,
    pub was_finished: bool,
    progress: Option<&'p (dyn Fn(u64) -> Result<()> + Sync)>,
    reported: u64,
}

impl<'p, R: Read> CrcReader<'p, R> {
    pub fn new(inner: R, progress: Option<&'p (dyn Fn(u64) -> Result<()> + Sync)>) -> Self {
        CrcReader { inner, crc: 0, size: 0, was_finished: false, progress, reported: 0 }
    }
    /// Reports the progress not reported yet.
    pub fn finish_progress(&mut self) -> Result<()> {
        if let Some(p) = self.progress
            && self.size > self.reported
        {
            p(self.size - self.reported)?;
            self.reported = self.size;
        }
        Ok(())
    }
}

impl<R: Read> Read for CrcReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = loop {
            match self.inner.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                r => break r?,
            }
        };
        if !buf.is_empty() {
            if n == 0 {
                self.was_finished = true;
            } else {
                self.crc = crc32_update(self.crc, &buf[..n]);
                self.size += n as u64;
                if let Some(p) = self.progress
                    && self.size - self.reported >= (1 << 20)
                {
                    let delta = self.size - self.reported;
                    self.reported = self.size;
                    p(delta).map_err(io::Error::from)?;
                }
            }
        }
        Ok(n)
    }
}

/// Result of compressing one item's data (unencrypted).
pub struct PackedData {
    pub res: CompressingResult,
    pub data: Spill,
}

/// Context for compressing items: per-thread encoder cache (CAddCommon instance).
pub struct AddCommon<'a> {
    pub options: &'a CompressionMethodMode,
    encoder: Option<MethodEncoder>,
}

/// How the item's input can be re-read for the Store fallback.
pub enum Input<'a> {
    /// Whole input already in memory.
    Mem(Vec<u8>),
    /// Stream; `reopen` gives a new stream from the beginning (None if impossible).
    Stream(Box<dyn Read + Send>, &'a mut dyn FnMut() -> Result<Option<Box<dyn Read + Send>>>),
}

impl<'a> AddCommon<'a> {
    pub fn new(options: &'a CompressionMethodMode) -> Self {
        AddCommon { options, encoder: None }
    }

    fn encoder(&mut self, m: u16) -> Result<&mut MethodEncoder> {
        let need = match &self.encoder {
            Some(e) => e.method != m,
            None => true,
        };
        if need {
            self.encoder = Some(create_encoder(self.options, m)?);
        }
        Ok(self.encoder.as_mut().unwrap())
    }

    /// CAddCommon::Compress, producing unencrypted packed data. `descriptor_mode` must already
    /// be decided by the caller (outSeqMode, or ZipCrypto with sequential input).
    /// `progress(delta_in)` is called while reading.
    #[allow(clippy::too_many_arguments)] // mirrors CAddCommon::Compress()'s parameters
    pub fn compress(
        &mut self,
        input: Input<'_>,
        expected_size: u64,
        descriptor_mode: bool,
        out_seq_mode: bool,
        mem_cap: usize,
        progress: &(dyn Fn(u64) -> Result<()> + Sync),
        coder_progress: Option<&dyn CoderProgress>,
    ) -> Result<PackedData> {
        let options = self.options;
        let mut num_test_methods = options.method_sequence.len();
        let mut input = input;
        let in_seq_mode = false; // we can always try to reopen the source
        if num_test_methods > 1 && (in_seq_mode || out_seq_mode) {
            num_test_methods = 1;
        }
        let overhead = options.crypto_overhead();
        let mut last: Option<PackedData> = None;
        for i in 0..num_test_methods {
            let m = options.method_sequence[i] as u16;
            let mut res = CompressingResult { extract_version: method::EXTRACT_VERSION_DEFAULT, descriptor_mode, ..Default::default() };
            if m == method::STORE && descriptor_mode {
                return Err(SzError::Unsupported("Store method with data descriptor".into()));
            }
            if options.password_defined() {
                res.extract_version = if options.is_aes_mode() { method::EXTRACT_VERSION_AES } else { method::EXTRACT_VERSION_ZIP_CRYPTO };
            }
            // (re)open input for the second method
            if i != 0 {
                match &mut input {
                    Input::Mem(_) => {}
                    Input::Stream(s, reopen) => match reopen()? {
                        Some(n) => *s = n,
                        None => break, // cannot re-read: keep the first result
                    },
                }
            }
            let mut data = Spill::new(mem_cap);
            if m == method::STORE {
                match &mut input {
                    Input::Mem(v) => {
                        if i == 0 {
                            progress(v.len() as u64)?;
                        }
                        res.crc = crc32_update(0, v);
                        res.unpack_size = v.len() as u64;
                        data = Spill::from_vec(std::mem::take(v));
                    }
                    Input::Stream(s, _) => {
                        let mut r = CrcReader::new(&mut **s, if i == 0 { Some(progress) } else { None });
                        let n = io::copy(&mut r, &mut data)?;
                        r.finish_progress()?;
                        res.crc = r.crc;
                        res.unpack_size = n;
                    }
                }
            } else {
                let me = self.encoder(m)?;
                if m == method::LZMA {
                    res.lzma_eos = me.is_lzma_eos;
                }
                if me.extract_version > res.extract_version {
                    res.extract_version = me.extract_version;
                }
                me.set_expected_data_size(expected_size);
                match &mut input {
                    Input::Mem(v) => {
                        me.encode_mem(v, &mut data, coder_progress)?;
                        if i == 0 {
                            progress(v.len() as u64)?;
                        }
                        res.crc = crc32_update(0, v);
                        res.unpack_size = v.len() as u64;
                    }
                    Input::Stream(s, _) => {
                        let mut r = CrcReader::new(&mut **s, if i == 0 { Some(progress) } else { None });
                        me.encode_stream(&mut r, &mut data, coder_progress)?;
                        if !r.was_finished {
                            // the encoder must read up to the end (inCrcStream->WasFinished())
                            let mut b = [0u8; 1];
                            if r.read(&mut b)? != 0 {
                                return Err(SzError::Other(format!(
                                    "encoder did not consume all input (read {} expected {})",
                                    r.size, expected_size
                                )));
                            }
                        }
                        r.finish_progress()?;
                        res.crc = r.crc;
                        res.unpack_size = r.size;
                    }
                }
            }
            res.method = m;
            res.pack_size = data.len() + overhead;
            let done = res.pack_size < res.unpack_size + overhead;
            last = Some(PackedData { res, data });
            if done {
                break;
            }
        }
        last.ok_or_else(|| SzError::Other("no compression method".into()))
    }
}
