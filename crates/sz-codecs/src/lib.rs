//! Codec registry. Port of 7z2606-src/CPP/7zip/Common/{CreateCoder.cpp, MethodId.cpp,
//! MethodProps.cpp, FilterCoder.cpp} and the `*Register.cpp` tables of CPP/7zip/Compress and
//! CPP/7zip/Crypto.
//!
//! * [`all_codecs`] lists every codec in the same order as `7zz i` (registration order).
//! * [`find_codec_by_id`] / [`find_codec_by_name`] (FindMethod / FindMethod_Index).
//! * [`create_decoder`] / [`create_encoder`] / [`create_filter`] (CreateCoder_Id).
//! * [`create_decoder_mt`]: ICompressSetCoderMt + ICompressSetMemLimit for decoders that support
//!   them (LZMA2, BZip2).
//! * [`create_crypto_filter`]: coders that also take a password (ICryptoSetPassword: 7zAES).
//! * [`method_props`]: `-m` method string parsing (MethodProps.cpp).
//!
//! FilterCoder.cpp corresponds to `sz_core::codec::{FilterReader, FilterWriter}`.

pub mod method_props;

pub use method_props::{MethodProps, OneMethodInfo, Prop};
pub use sz_core::registry::{CodecInfo, CoderFactory};

use std::io::{BufRead, Read, Write};
use std::sync::OnceLock;
use sz_core::codec::CryptoFilter;
use sz_core::{CoderProgress, Decoder, Encoder, Filter, Result, SzError};

/// Method ids (7zHeader.h `k_*` and the ids of the `*Register.cpp` files).
pub mod ids {
    pub const COPY: u64 = 0;
    pub const DELTA: u64 = 3;
    pub const ARM64: u64 = 0xA;
    pub const RISCV: u64 = 0xB;
    pub const LZMA2: u64 = 0x21;
    pub const SWAP2: u64 = 0x20302;
    pub const SWAP4: u64 = 0x20304;
    pub const LZMA: u64 = 0x30101;
    pub const PPMD: u64 = 0x30401;
    pub const DEFLATE: u64 = 0x40108;
    pub const DEFLATE64: u64 = 0x40109;
    pub const BZIP2: u64 = 0x40202;
    pub const BCJ: u64 = 0x3030103;
    pub const BCJ2: u64 = 0x303011B;
    pub const PPC: u64 = 0x3030205;
    pub const IA64: u64 = 0x3030401;
    pub const ARM: u64 = 0x3030501;
    pub const ARMT: u64 = 0x3030701;
    pub const SPARC: u64 = 0x3030805;
    pub const AES: u64 = 0x6F10701;
    pub const AES256CBC: u64 = 0x6F00181;
}

// ---------------------------------------------------------------------------------------------
// Copy coder (Compress/CopyCoder.cpp, CopyRegister.cpp). Used when sz-filters doesn't provide it.

/// NCompress::CCopyCoder: copies input to output (`out_size` limits the copy when known).
#[derive(Default)]
pub struct CopyCoder {
    total: u64,
}

impl CopyCoder {
    fn run(
        &mut self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        limit: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        self.total = 0;
        let mut buf = vec![0u8; 1 << 17];
        loop {
            let mut want = buf.len();
            if let Some(l) = limit {
                let rem = l - self.total;
                if rem == 0 {
                    break;
                }
                want = want.min(rem.min(usize::MAX as u64) as usize);
            }
            let n = match input.read(&mut buf[..want]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            output.write_all(&buf[..n])?;
            self.total += n as u64;
            if let Some(p) = progress {
                p.progress(self.total, self.total)?;
            }
        }
        Ok(())
    }
}

impl Decoder for CopyCoder {
    fn decode(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        // CopyCoder reads until end of input or `out_size`; a short stream is not an error.
        self.total = 0;
        loop {
            let avail = {
                let b = input.fill_buf()?;
                if b.is_empty() {
                    break;
                }
                let mut n = b.len();
                if let Some(l) = out_size {
                    let rem = l - self.total;
                    if rem == 0 {
                        break;
                    }
                    n = n.min(rem.min(usize::MAX as u64) as usize);
                }
                output.write_all(&b[..n])?;
                n
            };
            input.consume(avail);
            self.total += avail as u64;
            if let Some(p) = progress {
                p.progress(self.total, self.total)?;
            }
        }
        Ok(())
    }
    fn in_processed(&self) -> Option<u64> {
        Some(self.total)
    }
}

impl Encoder for CopyCoder {
    fn encode(
        &mut self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        _in_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        self.run(input, output, None, progress)
    }
}

fn copy_dec() -> Box<dyn Decoder> {
    Box::new(CopyCoder::default())
}
fn copy_enc() -> Box<dyn Encoder> {
    Box::new(CopyCoder::default())
}

// ---------------------------------------------------------------------------------------------
// Coders whose crates don't export a registration record.

fn lzma_dec() -> Box<dyn Decoder> {
    Box::new(sz_lzma::LzmaDecoder::new())
}
fn lzma2_dec() -> Box<dyn Decoder> {
    Box::new(sz_lzma::Lzma2Decoder::new())
}
fn bzip2_dec() -> Box<dyn Decoder> {
    Box::new(sz_bzip2::BZip2Decoder::new())
}
fn bzip2_enc() -> Box<dyn Encoder> {
    Box::new(sz_bzip2::BZip2Encoder::new())
}

mod lzma_enc {
    //! LZMA / LZMA2 encoder constructors (sz-lzma encoder side).
    use sz_core::Encoder;
    pub fn lzma() -> Option<fn() -> Box<dyn Encoder>> {
        lzma_encoder_ctor()
    }
    pub fn lzma2() -> Option<fn() -> Box<dyn Encoder>> {
        lzma2_encoder_ctor()
    }
    // TODO(sz-lzma encoder): switch to sz_lzma::{LzmaEncoder, Lzma2Encoder} once exported.
    fn lzma_enc() -> Box<dyn Encoder> {
        Box::new(sz_lzma::LzmaEncoder::new())
    }
    fn lzma2_enc() -> Box<dyn Encoder> {
        Box::new(sz_lzma::Lzma2Encoder::new())
    }
    fn lzma_encoder_ctor() -> Option<fn() -> Box<dyn Encoder>> {
        Some(lzma_enc)
    }
    fn lzma2_encoder_ctor() -> Option<fn() -> Box<dyn Encoder>> {
        Some(lzma2_enc)
    }
}

fn clone_factory(f: &CoderFactory) -> CoderFactory {
    match f {
        CoderFactory::Coder { decoder, encoder } => CoderFactory::Coder { decoder: *decoder, encoder: *encoder },
        CoderFactory::Filter { decoder, encoder } => CoderFactory::Filter { decoder: *decoder, encoder: *encoder },
    }
}

fn clone_info(c: &CodecInfo) -> CodecInfo {
    CodecInfo { id: c.id, name: c.name, num_streams: c.num_streams, factory: clone_factory(&c.factory) }
}

fn coder(id: u64, name: &'static str, decoder: Option<fn() -> Box<dyn Decoder>>, encoder: Option<fn() -> Box<dyn Encoder>>) -> CodecInfo {
    CodecInfo { id, name, num_streams: 1, factory: CoderFactory::Coder { decoder, encoder } }
}

/// The order of `7zz i` (registration order of the 7-Zip build).
const ORDER: &[u64] = &[
    ids::BCJ2,
    ids::BCJ,
    ids::PPC,
    ids::IA64,
    ids::ARM,
    ids::ARMT,
    ids::SPARC,
    ids::ARM64,
    ids::RISCV,
    ids::SWAP2,
    ids::SWAP4,
    ids::BZIP2,
    ids::COPY,
    ids::DEFLATE64,
    ids::DEFLATE,
    ids::DELTA,
    ids::LZMA2,
    ids::LZMA,
    ids::PPMD,
    0x40301, // Rar1
    0x40302, // Rar2
    0x40303, // Rar3
    0x40305, // Rar5
    ids::AES,
    ids::AES256CBC,
];

fn build() -> Vec<CodecInfo> {
    let mut all: Vec<CodecInfo> = Vec::new();
    let mut add = |c: CodecInfo| {
        if !all.iter().any(|x| x.id == c.id) {
            all.push(c);
        }
    };
    for c in sz_filters::all_codecs() {
        add(c);
    }
    add(coder(ids::BZIP2, "BZip2", Some(bzip2_dec), Some(bzip2_enc)));
    add(coder(ids::COPY, "Copy", Some(copy_dec), Some(copy_enc)));
    for c in sz_deflate::codecs() {
        add(clone_info(c));
    }
    add(coder(ids::LZMA2, "LZMA2", Some(lzma2_dec), lzma_enc::lzma2()));
    add(coder(ids::LZMA, "LZMA", Some(lzma_dec), lzma_enc::lzma()));
    add(clone_info(&sz_ppmd::PPMD_CODEC));
    for c in sz_rar::codec_infos() {
        add(c);
    }
    for c in sz_crypto::all_codecs() {
        add(clone_info(c));
    }
    let pos = |id: u64| ORDER.iter().position(|&x| x == id).unwrap_or(ORDER.len());
    all.sort_by_key(|c| pos(c.id));
    all
}

/// All codecs, in 7-Zip registration order (`7zz i`).
pub fn all_codecs() -> &'static [CodecInfo] {
    static ALL: OnceLock<Vec<CodecInfo>> = OnceLock::new();
    ALL.get_or_init(build)
}

/// FindMethod by id.
pub fn find_codec_by_id(id: u64) -> Option<&'static CodecInfo> {
    all_codecs().iter().find(|c| c.id == id)
}

/// FindMethod_Index by name (case-insensitive ASCII, as StringsAreEqualNoCase_Ascii).
pub fn find_codec_by_name(name: &str) -> Option<&'static CodecInfo> {
    all_codecs().iter().find(|c| c.name.eq_ignore_ascii_case(name))
}

/// FindMethod_Index(name, encode): only codecs that can create the requested direction.
pub fn find_codec_by_name_dir(name: &str, encode: bool) -> Option<&'static CodecInfo> {
    all_codecs().iter().find(|c| c.name.eq_ignore_ascii_case(name) && has_direction(c, encode))
}

/// FindMethod(id) -> name.
pub fn method_name(id: u64) -> Option<&'static str> {
    find_codec_by_id(id).map(|c| c.name)
}

/// Whether the codec is a filter (CCodecInfo::IsFilter).
pub fn is_filter(c: &CodecInfo) -> bool {
    matches!(c.factory, CoderFactory::Filter { .. })
}

/// Whether the codec can create a coder for the direction.
pub fn has_direction(c: &CodecInfo, encode: bool) -> bool {
    // BCJ2 (4 streams) has no single-stream factory: handlers instantiate
    // sz_filters::Bcj2Encoder / Bcj2Decoder directly; both directions exist.
    if c.id == ids::BCJ2 {
        return true;
    }
    match &c.factory {
        CoderFactory::Coder { decoder, encoder } => {
            if encode {
                encoder.is_some()
            } else {
                decoder.is_some()
            }
        }
        CoderFactory::Filter { decoder, encoder } => {
            if encode {
                encoder.is_some()
            } else {
                decoder.is_some()
            }
        }
    }
}

/// ConvertMethodIdToString: upper-case hex, two digits per byte ("21", "30101", "6F10701").
pub fn method_id_to_string(id: u64) -> String {
    let mut s = Vec::new();
    let mut v = id;
    loop {
        for _ in 0..2 {
            let d = (v & 0xF) as u8;
            s.push(if d < 10 { b'0' + d } else { b'A' + d - 10 });
            v >>= 4;
        }
        if v == 0 {
            break;
        }
    }
    s.reverse();
    String::from_utf8(s).unwrap()
}

/// A created coder (CCreatedCoder).
pub enum CreatedCoder {
    Decoder(Box<dyn Decoder>),
    Encoder(Box<dyn Encoder>),
    Filter(Box<dyn Filter>),
}

/// CreateCoder_Id: decoder for a non-filter method.
pub fn create_decoder(id: u64) -> Option<Box<dyn Decoder>> {
    match &find_codec_by_id(id)?.factory {
        CoderFactory::Coder { decoder, .. } => decoder.map(|f| f()),
        CoderFactory::Filter { .. } => None,
    }
}

/// CreateCoder_Id: encoder for a non-filter method.
pub fn create_encoder(id: u64) -> Option<Box<dyn Encoder>> {
    match &find_codec_by_id(id)?.factory {
        CoderFactory::Coder { encoder, .. } => encoder.map(|f| f()),
        CoderFactory::Filter { .. } => None,
    }
}

/// CreateCoder_Id for filters (BCJ, Delta, AES...).
pub fn create_filter(id: u64, encode: bool) -> Option<Box<dyn Filter>> {
    match &find_codec_by_id(id)?.factory {
        CoderFactory::Filter { decoder, encoder } => (if encode { *encoder } else { *decoder }).map(|f| f()),
        CoderFactory::Coder { .. } => None,
    }
}

/// Creates any single-stream coder for `id` in the given direction.
pub fn create_coder(id: u64, encode: bool) -> Option<CreatedCoder> {
    match &find_codec_by_id(id)?.factory {
        CoderFactory::Filter { decoder, encoder } => (if encode { *encoder } else { *decoder }).map(|f| CreatedCoder::Filter(f())),
        CoderFactory::Coder { decoder, encoder } => {
            if encode {
                encoder.map(|f| CreatedCoder::Encoder(f()))
            } else {
                decoder.map(|f| CreatedCoder::Decoder(f()))
            }
        }
    }
}

/// Coders that accept a password (ICryptoSetPassword). Only 7zAES in 7-Zip's codec list.
pub fn create_crypto_filter(id: u64, encode: bool) -> Option<Box<dyn CryptoFilter>> {
    if id != ids::AES {
        return None;
    }
    if encode { Some(Box::new(sz_crypto::SevenZAesEncoder::new())) } else { Some(Box::new(sz_crypto::SevenZAesDecoder::new())) }
}

/// Whether `id` needs a password (the coder implements ICryptoSetPassword).
pub fn is_crypto(id: u64) -> bool {
    id == ids::AES
}

/// Decoder with ICompressSetCoderMt::SetNumberOfThreads / ICompressSetMemLimit::SetMemLimit
/// applied for coders that support them (as 7zDecode.cpp does in MT mode).
/// Returns `(decoder, mt_was_used)`.
pub fn create_decoder_mt(id: u64, num_threads: u32, mem_limit: u64) -> Option<(Box<dyn Decoder>, bool)> {
    match id {
        ids::LZMA2 => {
            let mut d = sz_lzma::Lzma2Decoder::new();
            d.set_num_threads(num_threads);
            d.set_mem_limit(mem_limit);
            Some((Box::new(d), true))
        }
        ids::BZIP2 => {
            let mut d = sz_bzip2::BZip2Decoder::new();
            d.set_num_threads(num_threads);
            Some((Box::new(d), true))
        }
        _ => create_decoder(id).map(|d| (d, false)),
    }
}

/// Error for unsupported methods (E_NOTIMPL).
pub fn unsupported(id: u64) -> SzError {
    SzError::Unsupported(format!("method {}", method_name(id).map(str::to_string).unwrap_or_else(|| method_id_to_string(id))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_to_string() {
        assert_eq!(method_id_to_string(0x21), "21");
        assert_eq!(method_id_to_string(0x30101), "030101");
        assert_eq!(method_id_to_string(0), "00");
        assert_eq!(method_id_to_string(0x6F10701), "06F10701");
    }

    #[test]
    fn lookup() {
        assert_eq!(find_codec_by_name("lzma2").unwrap().id, ids::LZMA2);
        assert_eq!(find_codec_by_name("COPY").unwrap().id, ids::COPY);
        assert_eq!(find_codec_by_id(ids::AES).unwrap().name, "7zAES");
        assert!(create_decoder(ids::LZMA).is_some());
        assert!(create_filter(ids::AES, false).is_some());
        assert!(create_crypto_filter(ids::AES, true).is_some());
        let mut c = create_decoder(ids::COPY).unwrap();
        let out = sz_core::codec::decode_to_vec(c.as_mut(), b"hello", Some(5)).unwrap();
        assert_eq!(out, b"hello");
    }

    #[test]
    fn method_string() {
        let mut m = OneMethodInfo::default();
        m.parse_method_from_string("LZMA2:d=64m:fb=64").unwrap();
        assert_eq!(m.method_name, "LZMA2");
        assert_eq!(m.get(sz_core::CoderPropId::DictionarySize), Some(&sz_core::PropValue::U32(64 << 20)));
        let mut p = OneMethodInfo::default();
        p.parse_method_from_string("PPMd:mem=256m:o=32").unwrap();
        assert_eq!(p.get(sz_core::CoderPropId::Order), Some(&sz_core::PropValue::U32(32)));
        assert_eq!(p.get(sz_core::CoderPropId::UsedMemorySize), Some(&sz_core::PropValue::U32(256 << 20)));
    }
}
