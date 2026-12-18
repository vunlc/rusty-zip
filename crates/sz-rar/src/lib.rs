//! RustyZip RAR decoders.
//!
//! Port of 7z2606-src/CPP/7zip/Compress/{Rar1Decoder, Rar2Decoder, Rar3Decoder, Rar3Vm,
//! Rar5Decoder, RarCodecsRegister}.cpp/.h plus the parts of HuffmanDecoder.h, BitmDecoder.h,
//! LzOutWindow and InBuffer they use.
//!
//! According to the unRAR license, this code may not be used to develop a program that creates
//! RAR archives.
//!
//! Notes on the `Decoder` contract:
//! * The decoders read ahead from the input (like 7-Zip's CInBuffer); give them a stream that is
//!   bounded to the packed data.
//! * Solid mode is selected with the props byte (bit 0), exactly as in 7-Zip; RAR5 takes the
//!   two-byte props of `CItem::Get_DictSize` / solid / v7.
//! * `Rar2Decoder` additionally needs the packed size (`set_pack_size`), which 7-Zip passes as
//!   the `inSize` argument.

#![allow(clippy::too_many_arguments, clippy::needless_range_loop)]

pub mod huffman;
pub mod in_buffer;
pub mod lz_out_window;
pub mod rar1;
pub mod rar2;
pub mod rar3;
pub mod rar3_vm;
pub mod rar5;

pub use rar1::Rar1Decoder;
pub use rar2::Rar2Decoder;
pub use rar3::Rar3Decoder;
pub use rar5::Rar5Decoder;

use sz_core::registry::{CodecInfo, CoderFactory};
use sz_core::{Decoder, SzError};

/// Method ids (RarCodecsRegister.cpp: `0x40300 + n`).
pub const RAR1_METHOD_ID: u64 = 0x40301;
pub const RAR2_METHOD_ID: u64 = 0x40302;
pub const RAR3_METHOD_ID: u64 = 0x40303;
pub const RAR5_METHOD_ID: u64 = 0x40305;

/// S_FALSE
#[inline]
pub(crate) fn data_err() -> SzError {
    SzError::Data(String::new())
}

pub(crate) fn io_to_sz(e: std::io::Error) -> SzError {
    SzError::from(e)
}

fn create_rar1() -> Box<dyn Decoder> {
    Box::new(Rar1Decoder::new())
}
fn create_rar2() -> Box<dyn Decoder> {
    Box::new(Rar2Decoder::new())
}
fn create_rar3() -> Box<dyn Decoder> {
    Box::new(Rar3Decoder::new())
}
fn create_rar5() -> Box<dyn Decoder> {
    Box::new(Rar5Decoder::new())
}

/// The RAR codecs (decoders only), as registered by RarCodecsRegister.cpp.
pub fn codec_infos() -> Vec<CodecInfo> {
    let mk = |id, name, f: fn() -> Box<dyn Decoder>| CodecInfo {
        id,
        name,
        num_streams: 1,
        factory: CoderFactory::Coder { decoder: Some(f), encoder: None },
    };
    vec![
        mk(RAR1_METHOD_ID, "Rar1", create_rar1),
        mk(RAR2_METHOD_ID, "Rar2", create_rar2),
        mk(RAR3_METHOD_ID, "Rar3", create_rar3),
        mk(RAR5_METHOD_ID, "Rar5", create_rar5),
    ]
}
