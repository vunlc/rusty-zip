//! Port of 7z2606-src/CPP/7zip/Crypto (crate root; registrations from 7zAesRegister.cpp, MyAesReg.cpp).
//!
//! Port of 7z2606-src/C/{Aes.c, AesOpt.c} and CPP/7zip/Crypto/{MyAes, HmacSha1, HmacSha256,
//! Pbkdf2HmacSha1, RandGen, ZipCrypto, WzAes, ZipStrong, 7zAes, Rar20Crypto, RarAes,
//! Rar5Aes}.cpp. AES uses the ARMv8 crypto extension (`AESE`/`AESD`/`AESMC`/`AESIMC`) on
//! aarch64 when available (runtime-detected), with 7-Zip's table implementation as fallback.

pub mod aes;
pub mod hmac;
pub mod pbkdf2;
pub mod rand_gen;
pub mod rar20;
pub mod rar5_aes;
pub mod rar_aes;
pub mod seven_z_aes;
pub mod wz_aes;
pub mod zip_crypto;
pub mod zip_strong;

pub use aes::{AES_BLOCK_SIZE, AesCbcDecoder, AesCbcEncoder, AesCtr, AesState, aes_hw_supported};
pub use hmac::{HmacSha1, HmacSha256, hmac_sha1, hmac_sha256};
pub use pbkdf2::pbkdf2_hmac_sha1;
pub use rand_gen::RandGen;
pub use rar_aes::Rar3AesDecoder;
pub use rar5_aes::Rar5AesDecoder;
pub use rar20::Rar20Decoder;
pub use seven_z_aes::{SEVEN_Z_AES_METHOD_ID, SevenZAesDecoder, SevenZAesEncoder};
pub use wz_aes::{WZ_AES_MAC_SIZE, WZ_AES_PWD_VERIF_SIZE, WzAesDecoder, WzAesEncoder};
pub use zip_crypto::{ZIP_CRYPTO_HEADER_SIZE, ZipCryptoDecoder, ZipCryptoEncoder};
pub use zip_strong::ZipStrongDecoder;

use sz_core::CodecInfo;
use sz_core::codec::Filter;
use sz_core::registry::CoderFactory;

fn new_aes_dec() -> Box<dyn Filter> {
    Box::new(SevenZAesDecoder::new())
}
fn new_aes_enc() -> Box<dyn Filter> {
    Box::new(SevenZAesEncoder::new())
}
fn new_aes256cbc_dec() -> Box<dyn Filter> {
    Box::new(AesCbcDecoder::with_key_size(32))
}
fn new_aes256cbc_enc() -> Box<dyn Filter> {
    Box::new(AesCbcEncoder::with_key_size(32))
}

static CODECS: [CodecInfo; 2] = [
    // 7zAesRegister.cpp: REGISTER_FILTER_E(SzAES, CDecoder, CEncoder, 0x6F10701, "7zAES")
    CodecInfo {
        id: SEVEN_Z_AES_METHOD_ID,
        name: "7zAES",
        num_streams: 1,
        factory: CoderFactory::Filter { decoder: Some(new_aes_dec), encoder: Some(new_aes_enc) },
    },
    // MyAesReg.cpp: REGISTER_FILTER_E(AES256CBC, CAesCbcDecoder(32), CAesCbcEncoder(32), 0x6F00181, "AES256CBC")
    CodecInfo {
        id: 0x06F0_0181,
        name: "AES256CBC",
        num_streams: 1,
        factory: CoderFactory::Filter { decoder: Some(new_aes256cbc_dec), encoder: Some(new_aes256cbc_enc) },
    },
];

/// Codec registrations of this crate (7zAES and AES256CBC filters).
pub fn all_codecs() -> &'static [CodecInfo] {
    &CODECS
}
