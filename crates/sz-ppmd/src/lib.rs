//! PPMd codecs: Port of 7z2606-src/C/{Ppmd.h, Ppmd7.c, Ppmd7.h, Ppmd7Dec.c, Ppmd7Enc.c,
//! Ppmd7aDec.c, Ppmd8.c, Ppmd8.h, Ppmd8Dec.c, Ppmd8Enc.c} and
//! 7z2606-src/CPP/7zip/Compress/{PpmdDecoder.cpp, PpmdEncoder.cpp, PpmdZip.cpp, PpmdRegister.cpp}.
//!
//! * [`Ppmd7Decoder`] / [`Ppmd7Encoder`]: 7z method `PPMD` (id 0x030401), PPMdH with 7z range coder.
//! * [`PpmdZipDecoder`] / [`PpmdZipEncoder`]: zip method 98, PPMd var.I rev.1 (Ppmd8).
//! * [`Ppmd7`] model with both range decoder flavours ([`Ppmd7::decode_symbol_7z`] and
//!   [`Ppmd7::decode_symbol_7a`] for RAR3 / .pmd), [`Ppmd8`] model, and the range coders, for
//!   format handlers that drive the models directly.
//!
//! The models keep 7-Zip's exact memory layout and sub-allocator behaviour, so the compressed
//! output is bit-identical to 7-Zip's.

// The code mirrors 7-Zip's C control flow (nested ifs, index loops over fixed tables) on purpose.
#![allow(clippy::collapsible_if, clippy::collapsible_else_if, clippy::needless_range_loop, clippy::manual_div_ceil)]

mod common;
mod decoder;
mod encoder;
mod ppmd7;
mod ppmd7dec;
mod ppmd7enc;
mod ppmd8;
mod ppmd8dec;
mod ppmd8enc;
mod zip;

pub use common::{
    BufReadIn, ByteIn, ByteOut, See, SliceIn, PPMD_BIN_SCALE, PPMD_INT_BITS, PPMD_NUM_INDEXES, PPMD_PERIOD_BITS,
};
pub use decoder::Ppmd7Decoder;
pub use encoder::{Ppmd7EncProps, Ppmd7Encoder};
pub use ppmd7::{
    Ppmd7, PPMD7_MAX_MEM_SIZE, PPMD7_MAX_ORDER, PPMD7_MIN_MEM_SIZE, PPMD7_MIN_ORDER, PPMD7_SYM_END, PPMD7_SYM_ERROR,
};
pub use ppmd7dec::RangeDec7;
pub use ppmd7enc::RangeEnc7z;
pub use ppmd8::{
    Ppmd8, PPMD8_MAX_ORDER, PPMD8_MIN_ORDER, PPMD8_RESTORE_METHOD_CUT_OFF, PPMD8_RESTORE_METHOD_RESTART,
    PPMD8_RESTORE_METHOD_UNSUPPPORTED, PPMD8_SYM_END, PPMD8_SYM_ERROR,
};
pub use ppmd8dec::RangeDec8;
pub use ppmd8enc::RangeEnc8;
pub use zip::{PpmdZipDecoder, PpmdZipEncProps, PpmdZipEncoder};

use sz_core::registry::{CodecInfo, CoderFactory};
use sz_core::{Decoder, Encoder};

/// 7z method id of PPMd (PpmdRegister.cpp).
pub const PPMD_METHOD_ID: u64 = 0x030401;
/// Zip compression method number of PPMd var.I rev.1.
pub const ZIP_METHOD_PPMD: u16 = 98;

fn create_decoder() -> Box<dyn Decoder> {
    Box::new(Ppmd7Decoder::new())
}
fn create_encoder() -> Box<dyn Encoder> {
    Box::new(Ppmd7Encoder::new())
}

/// Codec registration record (REGISTER_CODEC_E(PPMD, CDecoder(), CEncoder(), 0x30401, "PPMD")).
pub static PPMD_CODEC: CodecInfo = CodecInfo {
    id: PPMD_METHOD_ID,
    name: "PPMD",
    num_streams: 1,
    factory: CoderFactory::Coder { decoder: Some(create_decoder), encoder: Some(create_encoder) },
};
