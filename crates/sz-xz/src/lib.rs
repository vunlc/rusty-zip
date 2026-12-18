//! Port of 7z2606-src/C/Xz*.c and 7z2606-src/CPP/7zip/Compress/Xz{Decoder,Encoder}.cpp:
//! the xz container (stream / block / index parsing, checks, filter chains), a single- and
//! multi-threaded decoder and a single- and multi-threaded encoder.

pub mod decoder;
pub mod encoder;
pub mod xz;
pub mod xz_dec;
pub mod xz_enc;
pub mod xz_in;

pub use decoder::XzDecoder;
pub use encoder::XzEncoder;
pub use xz::{XzBlock, XzCheck, XzError, XzFilter, XzStreamFlags};
pub use xz_dec::{CoderFinishMode, CoderStatus, XzStatInfo, XzState, XzUnpacker};
pub use xz_enc::{XZ_PROPS_BLOCK_SIZE_AUTO, XZ_PROPS_BLOCK_SIZE_SOLID, XzEnc, XzFilterProps, XzProps};
pub use xz_in::{XzBlockSizes, XzInfo, XzStreamInfo, parse_xz_index};
