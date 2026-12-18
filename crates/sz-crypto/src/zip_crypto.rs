//! Port of 7z2606-src/CPP/7zip/Crypto/ZipCrypto.cpp, ZipCrypto.h (PKWARE traditional
//! "ZipCrypto" stream cipher).
//!
//! How the zip handler drives it (ZipHandler.cpp / ZipAddCommon.cpp):
//!
//! * Decoder: `set_password(pw)`; read the 12-byte encryption header that precedes the data;
//!   `init_header(&header)` (re-derives the keys from the password and decrypts the header,
//!   leaving the cipher positioned for the data); compare `check_byte()` (= decrypted
//!   `header[11]`) with `(crc >> 24) as u8`, or with `(dos_time >> 8) as u8` when the item has a
//!   data descriptor (general-purpose flag bit 3). Mismatch => wrong password. Then pass the
//!   compressed data through `filter`.
//! * Encoder: `set_password(pw)`; `write_header(check16)` returns the 12 encrypted header bytes
//!   to write before the data, where `check16` is `crc >> 16` (CRC of the plain data) or
//!   `dos_time & 0xFFFF` in descriptor mode (only the high byte, `check16 >> 8`, is stored, as
//!   PKZIP 2.0+ does). Then `filter` the compressed data. Pack size grows by 12.
//!
//! `filter` always processes the whole buffer.

use std::io::Read;
use sz_core::codec::{CryptoFilter, Filter};
use sz_core::{Result, SzError};
use sz_hash::crc32::crc_update_byte;

use crate::rand_gen::RandGen;

/// `kHeaderSize`.
pub const ZIP_CRYPTO_HEADER_SIZE: usize = 12;

#[derive(Clone, Copy, Default)]
struct Keys {
    k0: u32,
    k1: u32,
    k2: u32,
}

impl Keys {
    #[inline(always)]
    fn update(&mut self, b: u8) {
        self.k0 = crc_update_byte(self.k0, b);
        self.k1 = self.k1.wrapping_add(self.k0 & 0xFF).wrapping_mul(0x8088405).wrapping_add(1);
        self.k2 = crc_update_byte(self.k2, (self.k1 >> 24) as u8);
    }
    /// `CCipher::CryptoSetPassword`.
    fn from_password(pw: &[u8]) -> Keys {
        let mut k = Keys { k0: 0x12345678, k1: 0x23456789, k2: 0x34567890 };
        for &b in pw {
            k.update(b);
        }
        k
    }
}

/// One cipher step per byte (`DECRYPT_BYTE_1/2`, `CEncoder::Filter`). The whole cost is the
/// serial key-update chain, so the two CRC steps use the ARMv8 `CRC32B` instruction (lower
/// latency than the table lookup) when available.
macro_rules! zip_crypto_loop {
    ($keys:expr, $data:expr, $enc:expr, $crc_byte:path) => {{
        let mut k0 = $keys.k0;
        let mut k1 = $keys.k1;
        let mut k2 = $keys.k2;
        for d in $data.iter_mut() {
            let temp = k2 | 2;
            let s = (temp.wrapping_mul(temp ^ 1) >> 8) as u8;
            let c = *d;
            let p = if $enc { c } else { c ^ s };
            *d = c ^ s;
            k0 = $crc_byte(k0, p);
            k1 = k1.wrapping_add(k0 & 0xFF).wrapping_mul(0x8088405).wrapping_add(1);
            k2 = $crc_byte(k2, (k1 >> 24) as u8);
        }
        $keys.k0 = k0;
        $keys.k1 = k1;
        $keys.k2 = k2;
    }};
}

fn code_sw<const ENC: bool>(keys: &mut Keys, data: &mut [u8]) {
    zip_crypto_loop!(keys, data, ENC, crc_update_byte)
}

#[cfg(target_arch = "aarch64")]
mod hw {
    use super::Keys;
    use core::arch::aarch64::__crc32b;

    #[inline]
    #[target_feature(enable = "crc")]
    fn crc_byte(v: u32, b: u8) -> u32 {
        __crc32b(v, b)
    }

    /// # Safety
    /// The CPU must support the `crc` feature.
    #[target_feature(enable = "crc")]
    pub(super) unsafe fn code_hw<const ENC: bool>(keys: &mut Keys, data: &mut [u8]) {
        debug_assert!(std::arch::is_aarch64_feature_detected!("crc"));
        zip_crypto_loop!(keys, data, ENC, crc_byte)
    }
}

#[inline]
fn code<const ENC: bool>(keys: &mut Keys, data: &mut [u8]) {
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("crc") {
            // SAFETY: feature checked just above.
            unsafe { hw::code_hw::<ENC>(keys, data) };
            return;
        }
    }
    code_sw::<ENC>(keys, data)
}

/// `NCrypto::NZip::CDecoder`.
#[derive(Clone, Default)]
pub struct ZipCryptoDecoder {
    keys: Keys,
    key_mem: Keys,
    header: [u8; ZIP_CRYPTO_HEADER_SIZE],
}

impl ZipCryptoDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// `ReadHeader`: reads the 12 header bytes (they are decrypted by [`Self::init_before_decode`]).
    pub fn read_header(&mut self, input: &mut dyn Read) -> Result<()> {
        input.read_exact(&mut self.header).map_err(|e| match e.kind() {
            std::io::ErrorKind::UnexpectedEof => SzError::UnexpectedEnd,
            _ => SzError::Io(e),
        })
    }

    /// `Init_BeforeDecode`: restores the password keys and decrypts the stored header.
    pub fn init_before_decode(&mut self) {
        self.keys = self.key_mem;
        let mut h = self.header;
        self.decrypt(&mut h);
        self.header = h;
    }

    /// `ReadHeader` + `Init_BeforeDecode` from an in-memory header. Returns the decrypted
    /// header; compare its last byte ([`Self::check_byte`]) with the expected check byte.
    pub fn init_header(&mut self, header: &[u8; ZIP_CRYPTO_HEADER_SIZE]) -> [u8; ZIP_CRYPTO_HEADER_SIZE] {
        self.header = *header;
        self.init_before_decode();
        self.header
    }

    /// The decrypted header (`_header` after `Init_BeforeDecode`).
    pub fn decrypted_header(&self) -> &[u8; ZIP_CRYPTO_HEADER_SIZE] {
        &self.header
    }

    /// `_header[kHeaderSize - 1]`: must equal `(crc >> 24) as u8`, or `(dos_time >> 8) as u8`
    /// for items with a data descriptor.
    pub fn check_byte(&self) -> u8 {
        self.header[ZIP_CRYPTO_HEADER_SIZE - 1]
    }

    #[inline]
    fn decrypt(&mut self, data: &mut [u8]) {
        code::<false>(&mut self.keys, data);
    }
}

impl Filter for ZipCryptoDecoder {
    fn filter(&mut self, data: &mut [u8]) -> usize {
        self.decrypt(data);
        data.len()
    }
}

impl CryptoFilter for ZipCryptoDecoder {
    fn set_password(&mut self, password: &[u8]) {
        self.key_mem = Keys::from_password(password);
        self.keys = self.key_mem;
    }
}

impl Drop for ZipCryptoDecoder {
    fn drop(&mut self) {
        self.keys = Keys::default();
        self.key_mem = Keys::default();
    }
}

/// `NCrypto::NZip::CEncoder`.
#[derive(Clone, Default)]
pub struct ZipCryptoEncoder {
    keys: Keys,
    key_mem: Keys,
}

impl ZipCryptoEncoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// `WriteHeader_Check16`: returns the encrypted 12-byte header (11 random bytes + the high
    /// byte of `crc_or_time_check`, which is the 16-bit check value `crc >> 16` or
    /// `dos_time & 0xFFFF`). Resets the cipher to the password keys first.
    pub fn write_header(&mut self, crc_or_time_check: u32) -> [u8; ZIP_CRYPTO_HEADER_SIZE] {
        let mut h = [0u8; ZIP_CRYPTO_HEADER_SIZE];
        RandGen::fill(&mut h[..ZIP_CRYPTO_HEADER_SIZE - 1]);
        h[ZIP_CRYPTO_HEADER_SIZE - 1] = ((crc_or_time_check as u16) >> 8) as u8;
        self.keys = self.key_mem;
        self.encrypt(&mut h);
        h
    }

    #[inline]
    fn encrypt(&mut self, data: &mut [u8]) {
        code::<true>(&mut self.keys, data);
    }
}

impl Filter for ZipCryptoEncoder {
    fn filter(&mut self, data: &mut [u8]) -> usize {
        self.encrypt(data);
        data.len()
    }
}

impl CryptoFilter for ZipCryptoEncoder {
    fn set_password(&mut self, password: &[u8]) {
        self.key_mem = Keys::from_password(password);
        self.keys = self.key_mem;
    }
}

impl Drop for ZipCryptoEncoder {
    fn drop(&mut self) {
        self.keys = Keys::default();
        self.key_mem = Keys::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sw_and_hw_paths_agree() {
        let data: Vec<u8> = (0..10_007u32).map(|i| (i.wrapping_mul(2654435761) >> 11) as u8).collect();
        for enc in [false, true] {
            let k = Keys::from_password(b"secret");
            let (mut ka, mut kb) = (k, k);
            let (mut a, mut b) = (data.clone(), data.clone());
            if enc {
                code_sw::<true>(&mut ka, &mut a);
                code::<true>(&mut kb, &mut b);
            } else {
                code_sw::<false>(&mut ka, &mut a);
                code::<false>(&mut kb, &mut b);
            }
            assert_eq!(a, b);
            assert_eq!((ka.k0, ka.k1, ka.k2), (kb.k0, kb.k1, kb.k2));
        }
    }
    #[test]
    fn roundtrip_and_check() {
        let data: Vec<u8> = (0..3000u32).map(|i| (i * 11) as u8).collect();
        let mut enc = ZipCryptoEncoder::new();
        enc.set_password(b"secret");
        let crc = sz_hash::crc32_update(0, &data);
        let header = enc.write_header(crc >> 16);
        let mut ct = data.clone();
        enc.filter(&mut ct);
        assert_ne!(ct, data);

        let mut dec = ZipCryptoDecoder::new();
        dec.set_password(b"secret");
        let h = dec.init_header(&header);
        assert_eq!(h[11], (crc >> 24) as u8);
        assert_eq!(dec.check_byte(), (crc >> 24) as u8);
        let mut pt = ct.clone();
        dec.filter(&mut pt[..1000]);
        dec.filter(&mut pt[1000..]);
        assert_eq!(pt, data);

        // re-init with same password works again
        dec.init_header(&header);
        let mut pt2 = ct.clone();
        dec.filter(&mut pt2);
        assert_eq!(pt2, data);
    }
}
