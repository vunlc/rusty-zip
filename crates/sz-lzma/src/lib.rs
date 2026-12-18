//! Port of 7z2606-src/C/{LzmaDec.c, LzmaEnc.c, Lzma2Dec.c, Lzma2Enc.c, Lzma2DecMt.c, MtCoder.c,
//! MtDec.c} and CPP/7zip/Compress/{LzmaDecoder,LzmaEncoder,Lzma2Decoder,Lzma2Encoder}.cpp.

// ---- decoder side ----
pub mod decoder;
pub mod lzma2_dec;
pub mod lzma2_dec_mt;
pub mod lzma_alone;
pub mod lzma_dec;
pub mod mtdec;
pub use decoder::{Lzma2Decoder, LzmaDecoder};
pub use lzma_alone::LzmaAloneHeader;

// ---- encoder side ----
pub mod lzma_enc;
pub mod encoder;
pub mod lzma2_enc;
pub mod mtcoder;
pub use encoder::{Lzma2Encoder, LzmaEncoder};
