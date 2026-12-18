//! Port of the legacy decoders of 7z2606-src/CPP/7zip/Compress/{ShrinkDecoder.cpp,
//! ImplodeDecoder.cpp, ImplodeHuffmanDecoder.cpp, ZDecoder.cpp, LzhDecoder.cpp, BitlDecoder.h,
//! BitmDecoder.h, HuffmanDecoder.h, LzOutWindow.cpp} and the ARJ decoder from
//! CPP/7zip/Archive/ArjHandler.cpp.
//!
//! * [`ShrinkDecoder`] — zip method 1 (Shrink).
//! * [`ImplodeDecoder`] — zip method 6 (Implode); needs the zip item flags.
//! * [`z`] / [`ZDecoder`] — Unix `compress` (.Z).
//! * [`LzhDecoder`] — LZH -lh4-..-lh7- and ARJ methods 1..3.
//! * [`ArjDecoder`] — ARJ method 4.

mod bits;
mod huffman;
mod inbuf;
mod outwin;

pub mod arj;
pub mod implode;
pub mod lzh;
pub mod shrink;
pub mod z;

pub use arj::{ARJ_LZH_DICT_SIZE, ArjDecoder};
pub use implode::ImplodeDecoder;
pub use lzh::LzhDecoder;
pub use shrink::ShrinkDecoder;
pub use z::ZDecoder;
