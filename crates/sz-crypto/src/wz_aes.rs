//! Port of 7z2606-src/CPP/7zip/Crypto/WzAes.cpp, WzAes.h (WinZip AES, Brian Gladman's scheme:
//! PBKDF2-HMAC-SHA1 x1000, AES-CTR with a little-endian counter starting at 1, HMAC-SHA1-80).
//!
//! How the zip handler drives it:
//!
//! * Decoder: `set_key_mode(strength)` from the 0x9901 extra field (1/2/3 = AES-128/192/256);
//!   `set_password(pw)`; read `salt_size()` salt bytes + 2 password-verifier bytes that precede
//!   the data; `read_header(salt, pv)` derives the keys and returns `Ok(false)` for a wrong
//!   password. Pass the remaining `pack_size - add_pack_size()` bytes through `filter`; then
//!   read the 10-byte authentication code that follows the data and call `check_mac(&mac)`.
//! * Encoder: `set_key_mode`, `set_password`, `write_header()` (random salt + verifier, write
//!   them before the data), `filter` the data, `write_footer()` (10-byte MAC after the data).
//!
//! `filter` processes whole 16-byte blocks; a final partial block is allowed only in the last
//! call (the encoder/decoder then process all bytes).

use std::io::Read;
use sz_core::codec::{CryptoFilter, Filter};
use sz_core::{Result, SzError};

use crate::aes::AesCtr;
use crate::hmac::HmacSha1;
use crate::pbkdf2::pbkdf2_hmac_sha1;
use crate::rand_gen::RandGen;

/// `kPasswordSizeMax`.
pub const WZ_AES_PASSWORD_SIZE_MAX: usize = 99;
pub const WZ_AES_SALT_SIZE_MAX: usize = 16;
/// `kPwdVerifSize`.
pub const WZ_AES_PWD_VERIF_SIZE: usize = 2;
/// `kMacSize`.
pub const WZ_AES_MAC_SIZE: usize = 10;
const K_AES_KEY_SIZE_MAX: usize = 32;
const K_NUM_KEY_GEN_ITERATIONS: u32 = 1000;

pub const KEY_SIZE_MODE_AES128: u32 = 1;
pub const KEY_SIZE_MODE_AES192: u32 = 2;
pub const KEY_SIZE_MODE_AES256: u32 = 3;

/// `CKeyInfo`.
#[derive(Clone)]
struct KeyInfo {
    key_size_mode: u32,
    salt: [u8; WZ_AES_SALT_SIZE_MAX],
    pwd_verif_computed: [u8; WZ_AES_PWD_VERIF_SIZE],
    password: Vec<u8>,
}

impl KeyInfo {
    fn key_size(&self) -> usize {
        8 * self.key_size_mode as usize + 8
    }
    fn salt_size(&self) -> usize {
        4 * self.key_size_mode as usize + 4
    }
    fn wipe(&mut self) {
        self.password.iter_mut().for_each(|b| *b = 0);
        self.salt = [0; WZ_AES_SALT_SIZE_MAX];
        self.pwd_verif_computed = [0; WZ_AES_PWD_VERIF_SIZE];
    }
}

/// `CBaseCoder`.
#[derive(Clone)]
struct BaseCoder {
    key: KeyInfo,
    hmac: HmacSha1,
    hmac_over_calc: usize,
    aes: AesCtr,
}

impl BaseCoder {
    fn new() -> Self {
        BaseCoder {
            key: KeyInfo {
                key_size_mode: KEY_SIZE_MODE_AES256,
                salt: [0; WZ_AES_SALT_SIZE_MAX],
                pwd_verif_computed: [0; WZ_AES_PWD_VERIF_SIZE],
                password: Vec::new(),
            },
            hmac: HmacSha1::new(&[]),
            hmac_over_calc: 0,
            aes: AesCtr::with_key_size(32),
        }
    }

    fn set_key_mode(&mut self, mode: u32) -> bool {
        if !(KEY_SIZE_MODE_AES128..=KEY_SIZE_MODE_AES256).contains(&mode) {
            return false;
        }
        self.key.key_size_mode = mode;
        true
    }

    fn set_password(&mut self, pw: &[u8]) -> Result<()> {
        if pw.len() > WZ_AES_PASSWORD_SIZE_MAX {
            return Err(SzError::InvalidArg("WinZip AES password is too long".into()));
        }
        self.key.password.iter_mut().for_each(|b| *b = 0);
        self.key.password = pw.to_vec();
        Ok(())
    }

    /// `Init2`.
    fn init2(&mut self) {
        self.hmac_over_calc = 0;
        const DK_SIZE_MAX32: usize = (2 * K_AES_KEY_SIZE_MAX + WZ_AES_PWD_VERIF_SIZE + 3) / 4;
        let mut dk = [0u8; DK_SIZE_MAX32 * 4];
        let key_size = self.key.key_size();
        let dk_size = 2 * key_size + ((WZ_AES_PWD_VERIF_SIZE + 3) & !3);
        let salt_size = self.key.salt_size();
        pbkdf2_hmac_sha1(
            &self.key.password,
            &self.key.salt[..salt_size],
            K_NUM_KEY_GEN_ITERATIONS,
            &mut dk[..dk_size],
        );
        self.hmac.set_key(&dk[key_size..2 * key_size]);
        self.key.pwd_verif_computed.copy_from_slice(&dk[2 * key_size..2 * key_size + WZ_AES_PWD_VERIF_SIZE]);
        self.aes.set_key_size(key_size);
        self.aes.set_key(&dk[..key_size]).expect("valid AES key size");
        self.aes.set_iv(&[0u8; 16]);
        self.aes.init().expect("key is set");
        dk.fill(0);
    }
}

macro_rules! common_api {
    () => {
        /// `SetKeyMode`: 1 = AES-128, 2 = AES-192, 3 = AES-256 (default).
        pub fn set_key_mode(&mut self, mode: u32) -> bool {
            self.b.set_key_mode(mode)
        }
        pub fn key_mode(&self) -> u32 {
            self.b.key.key_size_mode
        }
        /// Salt size for the current key mode (8, 12 or 16).
        pub fn salt_size(&self) -> usize {
            self.b.key.salt_size()
        }
        /// `GetHeaderSize`: salt + 2-byte verifier.
        pub fn header_size(&self) -> usize {
            self.b.key.salt_size() + WZ_AES_PWD_VERIF_SIZE
        }
        /// `GetAddPackSize`: header + 10-byte MAC.
        pub fn add_pack_size(&self) -> usize {
            self.header_size() + WZ_AES_MAC_SIZE
        }
        /// `CryptoSetPassword` with the length check (max 99 bytes).
        pub fn try_set_password(&mut self, pw: &[u8]) -> Result<()> {
            self.b.set_password(pw)
        }
    };
}

/// `NCrypto::NWzAes::CDecoder`.
#[derive(Clone)]
pub struct WzAesDecoder {
    b: BaseCoder,
    pwd_verif_from_archive: [u8; WZ_AES_PWD_VERIF_SIZE],
}

impl Default for WzAesDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl WzAesDecoder {
    /// AES-256 mode by default.
    pub fn new() -> Self {
        WzAesDecoder { b: BaseCoder::new(), pwd_verif_from_archive: [0; 2] }
    }

    /// Decoder for key size mode 1/2/3.
    pub fn with_mode(mode: u32) -> Result<Self> {
        let mut d = Self::new();
        if !d.set_key_mode(mode) {
            return Err(SzError::Unsupported(format!("WinZip AES strength {mode}")));
        }
        Ok(d)
    }

    common_api!();

    /// `ReadHeader` from a stream (salt + verifier).
    pub fn read_header_from(&mut self, input: &mut dyn Read) -> Result<()> {
        let mut temp = [0u8; WZ_AES_SALT_SIZE_MAX + WZ_AES_PWD_VERIF_SIZE];
        let n = self.header_size();
        input.read_exact(&mut temp[..n]).map_err(|e| match e.kind() {
            std::io::ErrorKind::UnexpectedEof => SzError::UnexpectedEnd,
            _ => SzError::Io(e),
        })?;
        let ss = self.salt_size();
        self.b.key.salt[..ss].copy_from_slice(&temp[..ss]);
        self.pwd_verif_from_archive.copy_from_slice(&temp[ss..ss + 2]);
        Ok(())
    }

    /// `Init_and_CheckPassword`: derives the keys; `false` = wrong password.
    pub fn init_and_check_password(&mut self) -> bool {
        self.b.init2();
        self.b.key.pwd_verif_computed == self.pwd_verif_from_archive
    }

    /// `ReadHeader` + `Init_and_CheckPassword`: `salt` must be `salt_size()` bytes.
    /// Returns `Ok(true)` if the password verifier matches.
    pub fn read_header(&mut self, salt: &[u8], pv: &[u8; 2]) -> Result<bool> {
        let ss = self.salt_size();
        if salt.len() != ss {
            return Err(SzError::InvalidArg(format!("WinZip AES salt must be {ss} bytes")));
        }
        self.b.key.salt[..ss].copy_from_slice(salt);
        self.pwd_verif_from_archive = *pv;
        Ok(self.init_and_check_password())
    }

    /// `CheckMac`: compares the 10-byte authentication code stored after the data.
    /// Call after all data went through `filter`.
    pub fn check_mac(&mut self, mac: &[u8; WZ_AES_MAC_SIZE]) -> bool {
        let mac2 = self.b.hmac.finalize();
        let ok = mac[..] == mac2[..WZ_AES_MAC_SIZE];
        ok && self.b.hmac_over_calc == 0
    }
}

impl Filter for WzAesDecoder {
    /// `CDecoder::Filter`: HMAC over the ciphertext, then AES-CTR.
    fn filter(&mut self, data: &mut [u8]) -> usize {
        let mut size = data.len();
        if size >= 16 {
            size &= !15;
        }
        let b = &mut self.b;
        if b.hmac_over_calc < size {
            b.hmac.update(&data[b.hmac_over_calc..size]);
            b.hmac_over_calc = size;
        }
        let done = b.aes.filter(&mut data[..size]);
        b.hmac_over_calc -= done;
        done
    }
}

impl CryptoFilter for WzAesDecoder {
    fn set_password(&mut self, password: &[u8]) {
        let pw = &password[..password.len().min(WZ_AES_PASSWORD_SIZE_MAX)];
        let _ = self.b.set_password(pw);
    }
}

impl Drop for WzAesDecoder {
    fn drop(&mut self) {
        self.b.key.wipe();
    }
}

/// `NCrypto::NWzAes::CEncoder`.
#[derive(Clone)]
pub struct WzAesEncoder {
    b: BaseCoder,
}

impl Default for WzAesEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl WzAesEncoder {
    pub fn new() -> Self {
        WzAesEncoder { b: BaseCoder::new() }
    }

    pub fn with_mode(mode: u32) -> Result<Self> {
        let mut e = Self::new();
        if !e.set_key_mode(mode) {
            return Err(SzError::Unsupported(format!("WinZip AES strength {mode}")));
        }
        Ok(e)
    }

    common_api!();

    /// `WriteHeader`: generates a random salt, derives keys; returns salt || 2-byte verifier
    /// to be written before the encrypted data.
    pub fn write_header(&mut self) -> Vec<u8> {
        let ss = self.salt_size();
        let mut salt = [0u8; WZ_AES_SALT_SIZE_MAX];
        RandGen::fill(&mut salt[..ss]);
        self.b.key.salt = salt;
        self.b.init2();
        let mut v = Vec::with_capacity(ss + WZ_AES_PWD_VERIF_SIZE);
        v.extend_from_slice(&salt[..ss]);
        v.extend_from_slice(&self.b.key.pwd_verif_computed);
        v
    }

    /// `WriteFooter`: the 10-byte HMAC-SHA1 authentication code to append after the data.
    pub fn write_footer(&mut self) -> [u8; WZ_AES_MAC_SIZE] {
        let mac = self.b.hmac.finalize();
        mac[..WZ_AES_MAC_SIZE].try_into().unwrap()
    }
}

impl Filter for WzAesEncoder {
    /// `CEncoder::Filter`: AES-CTR, then HMAC over the produced ciphertext.
    fn filter(&mut self, data: &mut [u8]) -> usize {
        let n = self.b.aes.filter(data);
        self.b.hmac.update(&data[..n]);
        n
    }
}

impl CryptoFilter for WzAesEncoder {
    fn set_password(&mut self, password: &[u8]) {
        let pw = &password[..password.len().min(WZ_AES_PASSWORD_SIZE_MAX)];
        let _ = self.b.set_password(pw);
    }
}

impl Drop for WzAesEncoder {
    fn drop(&mut self) {
        self.b.key.wipe();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_filter<F: Filter>(f: &mut F, data: &mut [u8], chunk: usize) {
        let mut pos = 0;
        while pos < data.len() {
            let end = (pos + chunk).min(data.len());
            let n = f.filter(&mut data[pos..end]);
            pos += if n == 0 { end - pos } else { n };
        }
    }

    #[test]
    fn roundtrip_all_modes() {
        let data: Vec<u8> = (0..5003u32).map(|i| (i * 13 + 1) as u8).collect();
        for mode in 1..=3 {
            let mut enc = WzAesEncoder::with_mode(mode).unwrap();
            enc.set_password(b"pass word");
            let header = enc.write_header();
            assert_eq!(header.len(), enc.header_size());
            let mut ct = data.clone();
            run_filter(&mut enc, &mut ct, 4096);
            let mac = enc.write_footer();

            let mut dec = WzAesDecoder::with_mode(mode).unwrap();
            dec.set_password(b"pass word");
            let ss = dec.salt_size();
            assert!(dec.read_header(&header[..ss], &header[ss..].try_into().unwrap()).unwrap());
            let mut pt = ct.clone();
            run_filter(&mut dec, &mut pt, 1000);
            assert_eq!(pt, data);
            assert!(dec.check_mac(&mac));

            let mut bad = WzAesDecoder::with_mode(mode).unwrap();
            bad.set_password(b"wrong");
            let ok = bad.read_header(&header[..ss], &header[ss..].try_into().unwrap()).unwrap();
            if ok {
                // 1/65536 chance of a verifier collision: the MAC must still fail
                let mut pt = ct.clone();
                run_filter(&mut bad, &mut pt, 4096);
                assert!(!bad.check_mac(&mac));
            }
        }
    }
}
