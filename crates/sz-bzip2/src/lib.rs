//! Port of 7z2606-src/CPP/7zip/Compress/{BZip2Decoder.cpp, BZip2Encoder.cpp, BZip2Const.h,
//! BZip2Crc.cpp, Mtf8.h} and 7z2606-src/C/BwtSort.c.
//!
//! * [`BZip2Decoder`] — implements `sz_core::Decoder` (multi-stream and multithreaded options).
//! * [`BZip2Encoder`] — implements `sz_core::Encoder`; output is byte-identical to 7-Zip's
//!   encoder for any thread count.

pub mod bwt_sort;
pub mod consts;
mod decoder;
mod encoder;

pub use consts::{is_block_sig, is_end_sig};
pub use decoder::BZip2Decoder;
pub use encoder::{BZip2Encoder, K_NUM_PASSES_MAX};
