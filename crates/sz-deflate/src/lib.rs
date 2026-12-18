//! Deflate / Deflate64 codecs and the zlib wrappers.
//!
//! Port of 7z2606-src/CPP/7zip/Compress/{DeflateConst.h, DeflateDecoder.*, DeflateEncoder.*,
//! HuffmanDecoder.h, BitlDecoder.*, BitlEncoder.h, LzOutWindow.*, DeflateRegister.cpp,
//! Deflate64Register.cpp, ZlibDecoder.*, ZlibEncoder.*} and CPP/7zip/Archive/DeflateProps.*,
//! plus a parallel (pigz-style) Deflate compressor and a parallel inflater (pugz / rapidgzip
//! style) used by the zip handler for large entries.

pub mod bitwriter;
pub mod consts;
pub mod decoder;
pub mod encoder;
pub mod huffman;
mod lz_private;
pub mod par_inflate;
pub mod parallel;
pub mod props;
pub mod zlib;

pub use decoder::DeflateDecoder;
pub use encoder::DeflateEncoder;
pub use parallel::{DEFAULT_CHUNK_SIZE, ParallelDeflateResult, compress_chunk, compress_parallel};
pub use props::DeflateProps;
pub use zlib::{ZlibDecoder, ZlibEncoder};

use sz_core::registry::{CodecInfo, CoderFactory};
use sz_core::{Decoder, Encoder};

/// 7z / zip method id of Deflate.
pub const DEFLATE_METHOD_ID: u64 = 0x40108;
/// 7z / zip method id of Deflate64.
pub const DEFLATE64_METHOD_ID: u64 = 0x40109;

fn create_dec() -> Box<dyn Decoder> {
    Box::new(DeflateDecoder::new(false))
}
fn create_enc() -> Box<dyn Encoder> {
    Box::new(DeflateEncoder::new(false))
}
fn create_dec64() -> Box<dyn Decoder> {
    Box::new(DeflateDecoder::new(true))
}
fn create_enc64() -> Box<dyn Encoder> {
    Box::new(DeflateEncoder::new(true))
}

/// DeflateRegister.cpp: REGISTER_CODEC_2(Deflate, CreateDec, CreateEnc, 0x40108, "Deflate")
pub static DEFLATE_CODEC: CodecInfo = CodecInfo {
    id: DEFLATE_METHOD_ID,
    name: "Deflate",
    num_streams: 1,
    factory: CoderFactory::Coder { decoder: Some(create_dec), encoder: Some(create_enc) },
};

/// Deflate64Register.cpp: REGISTER_CODEC_2(Deflate64, CreateDec, CreateEnc, 0x40109, "Deflate64")
pub static DEFLATE64_CODEC: CodecInfo = CodecInfo {
    id: DEFLATE64_METHOD_ID,
    name: "Deflate64",
    num_streams: 1,
    factory: CoderFactory::Coder { decoder: Some(create_dec64), encoder: Some(create_enc64) },
};

/// All codecs of this crate.
pub fn codecs() -> [&'static CodecInfo; 2] {
    [&DEFLATE_CODEC, &DEFLATE64_CODEC]
}
