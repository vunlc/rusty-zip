//! Port of the crypto glue in 7z2606-src/CPP/7zip/Archive/Zip/ZipHandler.cpp (CZipDecoder) and
//! ZipAddCommon.cpp (CAddCommon): thin adapters over the `sz-crypto` ZipCrypto / WinZip AES /
//! PKWARE strong encryption coders (CPP/7zip/Crypto/{ZipCrypto,WzAes,ZipStrong}.cpp).

use sz_core::codec::CryptoFilter;
use sz_core::{Filter, Result, SzError};
use sz_crypto::{WzAesDecoder, WzAesEncoder, ZipCryptoDecoder, ZipCryptoEncoder, ZipStrongDecoder};

/// NCrypto::NWzAes::kMacSize.
pub const WZ_AES_MAC_SIZE: usize = 10;
/// NCrypto::NZip::kHeaderSize.
pub const ZIP_CRYPTO_HEADER_SIZE: usize = 12;
/// NCrypto::NWzAes::kPwdVerifSize.
pub const WZ_AES_PWD_VERIF_SIZE: usize = 2;

/// Salt size for WinZip AES strength 1..3 (AES-128/192/256).
pub fn wz_aes_salt_size(strength: u8) -> Option<usize> {
    match strength {
        1 => Some(8),
        2 => Some(12),
        3 => Some(16),
        _ => None,
    }
}

/// WinZip AES decoder: a decrypting filter that also authenticates the ciphertext.
pub trait WzAesDec: Filter {
    /// Compares the HMAC-SHA1 code of all filtered data with `mac`.
    fn check_mac(&mut self, mac: &[u8]) -> bool;
}

/// WinZip AES encoder.
pub trait WzAesEnc: Filter {
    /// HMAC-SHA1 authentication code (10 bytes) of all filtered data.
    fn mac(&mut self) -> [u8; WZ_AES_MAC_SIZE];
}

/// PKWARE strong encryption decoder (ZipStrong.cpp).
pub trait ZipStrongDec: Filter {}

impl WzAesDec for WzAesDecoder {
    fn check_mac(&mut self, mac: &[u8]) -> bool {
        match <&[u8; WZ_AES_MAC_SIZE]>::try_from(mac) {
            Ok(m) => WzAesDecoder::check_mac(self, m),
            Err(_) => false,
        }
    }
}

impl WzAesEnc for WzAesEncoder {
    fn mac(&mut self) -> [u8; WZ_AES_MAC_SIZE] {
        self.write_footer()
    }
}

impl ZipStrongDec for ZipStrongDecoder {}

/// ZipCrypto decoder: returns the decrypting filter and the decrypted 12-byte header
/// (`_header` after `Init_BeforeDecode`).
pub fn zip_crypto_decoder(password: &[u8], header: &[u8; ZIP_CRYPTO_HEADER_SIZE]) -> Result<(Box<dyn Filter>, [u8; 12])> {
    let mut d = ZipCryptoDecoder::new();
    d.set_password(password);
    let h = d.init_header(header);
    Ok((Box::new(d), h))
}

/// WinZip AES decoder. Returns `Ok(None)` when the password verifier doesn't match.
pub fn wz_aes_decoder(strength: u8, password: &[u8], salt: &[u8], verifier: &[u8]) -> Result<Option<Box<dyn WzAesDec>>> {
    let mut d = WzAesDecoder::with_mode(strength as u32)?;
    // CryptoSetPassword: E_INVALIDARG for passwords longer than 99 bytes
    d.try_set_password(password)?;
    let pv: [u8; WZ_AES_PWD_VERIF_SIZE] =
        verifier.try_into().map_err(|_| SzError::Data("WinZip AES header".into()))?;
    if !d.read_header(salt, &pv)? {
        return Ok(None);
    }
    Ok(Some(Box::new(d)))
}

/// PKWARE strong encryption decoder: reads its header from `header_src`.
/// Returns `Ok(None)` for a wrong password.
pub fn zip_strong_decoder(
    password: &[u8],
    header_src: &mut dyn std::io::Read,
    crc: u32,
    unpack_size: u64,
) -> Result<Option<Box<dyn ZipStrongDec>>> {
    let mut d = ZipStrongDecoder::new();
    d.set_password(password);
    d.read_header(header_src, crc, unpack_size)?;
    if !d.init_and_check_password()? {
        return Ok(None);
    }
    Ok(Some(Box::new(d)))
}

/// ZipCrypto encoder: returns the encrypted 12-byte header and the encrypting filter.
/// `check` is the 16-bit check value (`crc >> 16` or the DOS time); its high byte is stored
/// in the last header byte.
pub fn zip_crypto_encoder(password: &[u8], check: u16) -> Result<([u8; ZIP_CRYPTO_HEADER_SIZE], Box<dyn Filter>)> {
    let mut e = ZipCryptoEncoder::new();
    e.set_password(password);
    let h = e.write_header(check as u32);
    Ok((h, Box::new(e)))
}

/// WinZip AES encoder: returns salt + password verifier and the encrypting filter.
pub fn wz_aes_encoder(strength: u8, password: &[u8]) -> Result<(Vec<u8>, Box<dyn WzAesEnc>)> {
    let mut e = WzAesEncoder::with_mode(strength as u32)?;
    e.try_set_password(password)?;
    let h = e.write_header();
    Ok((h, Box::new(e)))
}

/// Whether the crypto coders are available (used by tests to skip encryption cases).
pub fn crypto_available() -> bool {
    true
}
