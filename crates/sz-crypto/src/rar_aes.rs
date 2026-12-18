//! Port of 7z2606-src/CPP/7zip/Crypto/RarAes.cpp, RarAes.h (RAR 3.x AES-128-CBC with the
//! SHA-1 based 2^18-round key derivation, including the original RAR SHA-1 "buffer
//! modification" quirk emulated by `UpdatePswDataSha1`).
//!
//! RAR handler usage: `set_decoder_props(salt8)` (empty = no salt), `set_password(utf16le)`,
//! `init()` (derives key + IV, cached until password/salt change), then `filter`.

use sz_core::codec::{CryptoFilter, Filter};
use sz_core::{Result, SzError};
use sz_hash::Sha1;

use crate::aes::AesCbcDecoder;

/// `kAesKeySize`.
pub const RAR3_AES_KEY_SIZE: usize = 16;
const K_PASSWORD_LEN_BYTES_MAX: usize = 127 * 2;
const K_SALT_SIZE: usize = 8;

/// `UpdatePswDataSha1`: replaces a 64-byte block with the last 16 words of its SHA-1 message
/// schedule, stored little-endian (what the old RAR SHA-1 code left in the caller's buffer).
fn update_psw_data_sha1(data: &mut [u8]) {
    let mut w = [0u32; 80];
    for i in 0..16 {
        w[i] = u32::from_be_bytes(data[i * 4..i * 4 + 4].try_into().unwrap());
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }
    for i in 0..16 {
        data[i * 4..i * 4 + 4].copy_from_slice(&w[80 - 16 + i].to_le_bytes());
    }
}

/// `NCrypto::NRar3::CDecoder`.
#[derive(Clone)]
pub struct Rar3AesDecoder {
    aes: AesCbcDecoder,
    salt: [u8; K_SALT_SIZE],
    there_is_salt: bool,
    need_calc: bool,
    password: Vec<u8>,
    key: [u8; RAR3_AES_KEY_SIZE],
    iv: [u8; 16],
}

impl Default for Rar3AesDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Rar3AesDecoder {
    pub fn new() -> Self {
        Rar3AesDecoder {
            aes: AesCbcDecoder::with_key_size(RAR3_AES_KEY_SIZE),
            salt: [0; K_SALT_SIZE],
            there_is_salt: false,
            need_calc: true,
            password: Vec::new(),
            key: [0; RAR3_AES_KEY_SIZE],
            iv: [0; 16],
        }
    }

    /// `CDecoder::SetPassword` (UTF-16LE bytes, truncated to 254 bytes).
    pub fn set_password_bytes(&mut self, data: &[u8]) {
        let data = &data[..data.len().min(K_PASSWORD_LEN_BYTES_MAX)];
        let same = data == &self.password[..];
        if !self.need_calc && !same {
            self.need_calc = true;
        }
        self.password.iter_mut().for_each(|b| *b = 0);
        self.password = data.to_vec();
    }

    /// `CDecoder::CalcKey`.
    fn calc_key(&mut self) {
        if !self.need_calc {
            return;
        }
        let mut buf = [0u8; K_PASSWORD_LEN_BYTES_MAX + K_SALT_SIZE];
        buf[..self.password.len()].copy_from_slice(&self.password);
        let mut raw_size = self.password.len();
        if self.there_is_salt {
            buf[raw_size..raw_size + K_SALT_SIZE].copy_from_slice(&self.salt);
            raw_size += K_SALT_SIZE;
        }
        let mut sha = Sha1::new();
        const K_NUM_ROUNDS: u32 = 1 << 18;
        const K_BLOCK_SIZE: u32 = 64;
        let mut pos: u32 = 0;
        for i in 0..K_NUM_ROUNDS {
            sha.update(&buf[..raw_size]);
            let end_pos = (pos + raw_size as u32) & !(K_BLOCK_SIZE - 1);
            if end_pos > pos + K_BLOCK_SIZE {
                let mut cur_pos = pos & !(K_BLOCK_SIZE - 1);
                cur_pos += K_BLOCK_SIZE;
                loop {
                    let off = (cur_pos - pos) as usize;
                    update_psw_data_sha1(&mut buf[off..off + 64]);
                    cur_pos += K_BLOCK_SIZE;
                    if cur_pos == end_pos {
                        break;
                    }
                }
            }
            pos += raw_size as u32;
            sha.update(&i.to_le_bytes()[..3]);
            pos += 3;
            if i % (K_NUM_ROUNDS / 16) == 0 {
                let digest = sha.clone().finalize();
                self.iv[(i / (K_NUM_ROUNDS / 16)) as usize] = digest[4 * 4 + 3];
            }
        }
        let digest = sha.finalize();
        for i in 0..4 {
            for j in 0..4 {
                self.key[i * 4 + j] = digest[i * 4 + 3 - j];
            }
        }
        buf.fill(0);
        self.need_calc = false;
    }

    /// Derived key and IV (after `init`).
    pub fn key_and_iv(&self) -> ([u8; RAR3_AES_KEY_SIZE], [u8; 16]) {
        (self.key, self.iv)
    }
}

impl Filter for Rar3AesDecoder {
    /// `CDecoder::Init`.
    fn init(&mut self) -> Result<()> {
        self.calc_key();
        let key = self.key;
        self.aes.set_key(&key)?;
        let iv = self.iv;
        self.aes.set_iv(&iv);
        self.aes.init()
    }
    fn filter(&mut self, data: &mut [u8]) -> usize {
        self.aes.filter(data)
    }
    /// `CDecoder::SetDecoderProperties2`: 8-byte salt (or empty = no salt).
    fn set_decoder_props(&mut self, data: &[u8]) -> Result<()> {
        let prev = self.there_is_salt;
        self.there_is_salt = false;
        if data.is_empty() {
            if !self.need_calc && prev {
                self.need_calc = true;
            }
            return Ok(());
        }
        if data.len() < 8 {
            return Err(SzError::InvalidArg("RAR3 salt".into()));
        }
        self.there_is_salt = true;
        let same = prev && self.salt[..] == data[..K_SALT_SIZE];
        self.salt.copy_from_slice(&data[..K_SALT_SIZE]);
        if !self.need_calc && !same {
            self.need_calc = true;
        }
        Ok(())
    }
}

impl CryptoFilter for Rar3AesDecoder {
    fn set_password(&mut self, password: &[u8]) {
        self.set_password_bytes(password);
    }
}

impl Drop for Rar3AesDecoder {
    fn drop(&mut self) {
        self.password.iter_mut().for_each(|b| *b = 0);
        self.salt = [0; K_SALT_SIZE];
        self.key = [0; RAR3_AES_KEY_SIZE];
        self.iv = [0; 16];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()
    }

    #[test]
    fn key_derivation_is_stable_and_cached() {
        let mut d = Rar3AesDecoder::new();
        d.set_decoder_props(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        d.set_password(&utf16("password"));
        d.init().unwrap();
        let (k1, iv1) = d.key_and_iv();
        // same inputs: cached, no recompute
        d.set_password(&utf16("password"));
        d.init().unwrap();
        assert_eq!(d.key_and_iv(), (k1, iv1));
        // different salt -> different key
        d.set_decoder_props(&[1, 2, 3, 4, 5, 6, 7, 9]).unwrap();
        d.init().unwrap();
        assert_ne!(d.key_and_iv().0, k1);
    }

    #[test]
    fn long_password_quirk_path() {
        // > 64 bytes so that UpdatePswDataSha1 modifies the buffer
        let mut d = Rar3AesDecoder::new();
        d.set_decoder_props(&[9; 8]).unwrap();
        d.set_password(&utf16("a very long password that spans more than one sha block!!"));
        d.init().unwrap();
        let (k, _) = d.key_and_iv();
        assert_ne!(k, [0; 16]);
    }
}
