//! Port of 7z2606-src/C/Xz*.c and 7z2606-src/CPP/7zip/Compress/Xz{Decoder,Encoder}.cpp:
//! the xz container (stream / block / index parsing, checks, filter chains), a single- and
//! multi-threaded decoder and a single- and multi-threaded encoder.

pub mod xz;
pub mod xz_dec;

pub use xz::{XzBlock, XzCheck, XzError, XzFilter, XzStreamFlags};
pub use xz_dec::{CoderFinishMode, CoderStatus, XzStatInfo, XzUnpacker};
