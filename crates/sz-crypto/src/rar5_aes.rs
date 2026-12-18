//! Port of 7z2606-src/CPP/7zip/Crypto/Rar5Aes.cpp, Rar5Aes.h (RAR 5 AES-256-CBC,
//! PBKDF2-HMAC-SHA256 with 2^n iterations, password check value, MAC conversion of
//! checksums). One derived key set is cached globally, as in 7-Zip.

use std::sync::Mutex;
use sz_core::codec::{CryptoFilter, Filter};
use sz_core::{Result, SzError};
use sz_hash::sha256::sha256;

use crate::aes::AesCbcDecoder;
use crate::hmac::HmacSha256;

pub const RAR5_SALT_SIZE: usize = 16;
pub const RAR5_PSW_CHECK_SIZE32: usize = 2;
pub const RAR5_AES_KEY_SIZE: usize = 32;
const K_NUM_ITERATIONS_LOG_MAX: u32 = 24;
const K_PSW_CHECK_CSUM_SIZE32: usize = 1;
const K_CHECK_SIZE32: usize = RAR5_PSW_CHECK_SIZE32 + K_PSW_CHECK_CSUM_SIZE32;

/// `NCryptoFlags`.
pub mod crypto_flags {
    pub const PSW_CHECK: u64 = 1 << 0;
    pub const USE_MAC: u64 = 1 << 1;
}

/// `CKey` (+ `CKeyBase`).
#[derive(Clone, Default)]
struct Key {
    key32: [u8; RAR5_AES_KEY_SIZE],
    hash_key32: [u8; 32],
    check_calced32: [u32; RAR5_PSW_CHECK_SIZE32],
    password: Vec<u8>,
    need_calc: bool,
    num_iterations_log: u32,
    salt: [u8; RAR5_SALT_SIZE],
}

impl Key {
    fn is_key_equal_to(&self, k: &Key) -> bool {
        self.num_iterations_log == k.num_iterations_log && self.salt == k.salt && self.password == k.password
    }
    fn wipe(&mut self) {
        self.password.iter_mut().for_each(|b| *b = 0);
        self.salt = [0; RAR5_SALT_SIZE];
        self.key32 = [0; RAR5_AES_KEY_SIZE];
        self.hash_key32 = [0; 32];
        self.check_calced32 = [0; RAR5_PSW_CHECK_SIZE32];
    }
}

static G_KEY: Mutex<Option<Key>> = Mutex::new(None);

/// `ReadVarInt` (returns bytes used, 0 = error).
fn read_var_int(p: &[u8], max_size: usize, val: &mut u64) -> usize {
    *val = 0;
    let mut i = 0;
    while i < max_size && i < 10 {
        let b = p[i];
        *val |= ((b & 0x7F) as u64) << (7 * i);
        i += 1;
        if b & 0x80 == 0 {
            return i;
        }
    }
    0
}

/// `NCrypto::NRar5::CDecoder`.
#[derive(Clone)]
pub struct Rar5AesDecoder {
    aes: AesCbcDecoder,
    key: Key,
    check32: [u32; RAR5_PSW_CHECK_SIZE32],
    can_check: bool,
    flags: u64,
    /// `_iv`.
    pub iv: [u8; 16],
}

impl Default for Rar5AesDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Rar5AesDecoder {
    pub fn new() -> Self {
        Rar5AesDecoder {
            aes: AesCbcDecoder::with_key_size(RAR5_AES_KEY_SIZE),
            key: Key { need_calc: true, ..Default::default() },
            check32: [0; RAR5_PSW_CHECK_SIZE32],
            can_check: false,
            flags: 0,
            iv: [0; 16],
        }
    }

    fn is_there_check(&self) -> bool {
        self.flags & crypto_flags::PSW_CHECK != 0
    }

    /// `UseMAC`: checksums in the archive are HMAC-converted.
    pub fn use_mac(&self) -> bool {
        self.flags & crypto_flags::USE_MAC != 0
    }

    /// `SetDecoderProps(p, size, includeIV, isService)`: parses the RAR5 encryption record
    /// (version, flags, log2 iterations, salt, [IV], [check value + checksum]).
    pub fn set_decoder_props_rar5(&mut self, p: &[u8], include_iv: bool, is_service: bool) -> Result<()> {
        let uns = || SzError::Unsupported("RAR5 encryption record".into());
        let mut version = 0u64;
        let num = read_var_int(p, p.len(), &mut version);
        if num == 0 {
            return Err(uns());
        }
        let p = &p[num..];
        if version != 0 {
            return Err(uns());
        }
        let mut flags = 0u64;
        let num = read_var_int(p, p.len(), &mut flags);
        if num == 0 {
            return Err(uns());
        }
        self.flags = flags;
        let mut p = &p[num..];
        let is_check = self.is_there_check();
        if p.len() != 1 + RAR5_SALT_SIZE + if include_iv { 16 } else { 0 } + if is_check { K_CHECK_SIZE32 * 4 } else { 0 } {
            return Err(uns());
        }
        if self.key.num_iterations_log != p[0] as u32 {
            self.key.num_iterations_log = p[0] as u32;
            self.key.need_calc = true;
        }
        p = &p[1..];
        if self.key.salt[..] != p[..RAR5_SALT_SIZE] {
            self.key.salt.copy_from_slice(&p[..RAR5_SALT_SIZE]);
            self.key.need_calc = true;
        }
        p = &p[RAR5_SALT_SIZE..];
        if include_iv {
            self.iv.copy_from_slice(&p[..16]);
            p = &p[16..];
        }
        self.can_check = true;
        if is_check {
            for i in 0..RAR5_PSW_CHECK_SIZE32 {
                self.check32[i] = u32::from_le_bytes(p[i * 4..i * 4 + 4].try_into().unwrap());
            }
            let digest = sha256(&p[..RAR5_PSW_CHECK_SIZE32 * 4]);
            self.can_check = digest[..K_PSW_CHECK_CSUM_SIZE32 * 4]
                == p[RAR5_PSW_CHECK_SIZE32 * 4..RAR5_PSW_CHECK_SIZE32 * 4 + K_PSW_CHECK_CSUM_SIZE32 * 4];
            if self.can_check && is_service {
                self.can_check = p[..RAR5_PSW_CHECK_SIZE32 * 4].iter().any(|&b| b != 0);
            }
        }
        if self.key.num_iterations_log <= K_NUM_ITERATIONS_LOG_MAX {
            Ok(())
        } else {
            Err(uns())
        }
    }

    /// `CDecoder::SetPassword` (UTF-8 bytes for RAR5).
    pub fn set_password_bytes(&mut self, data: &[u8]) {
        if data != &self.key.password[..] {
            self.key.need_calc = true;
            self.key.password.iter_mut().for_each(|b| *b = 0);
            self.key.password = data.to_vec();
        }
    }

    /// `CalcKey_and_CheckPassword`: derives keys (or takes them from the global cache);
    /// returns `false` if the stored check value proves the password wrong.
    pub fn calc_key_and_check_password(&mut self) -> bool {
        if self.key.need_calc {
            {
                let g = G_KEY.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(gk) = g.as_ref() {
                    if !gk.need_calc && self.key.is_key_equal_to(gk) {
                        self.key.key32 = gk.key32;
                        self.key.hash_key32 = gk.hash_key32;
                        self.key.check_calced32 = gk.check_calced32;
                        self.key.need_calc = false;
                    }
                }
            }
            if self.key.need_calc {
                let mut psw_check = [0u8; 32];
                {
                    let base = HmacSha256::new(&self.key.password);
                    let mut ctx = base.clone();
                    ctx.update(&self.key.salt);
                    ctx.update(&0x1000000u32.to_le_bytes()); // big-endian 1
                    let mut u = ctx.finalize();
                    let mut key = u;
                    let mut num_iterations: u32 = (1u32 << self.key.num_iterations_log) - 1;
                    for i in 0..3 {
                        while num_iterations != 0 {
                            let mut ctx = base.clone();
                            ctx.update(&u);
                            u = ctx.finalize();
                            for s in 0..32 {
                                key[s] ^= u[s];
                            }
                            num_iterations -= 1;
                        }
                        match i {
                            0 => self.key.key32 = key,
                            1 => self.key.hash_key32 = key,
                            _ => psw_check = key,
                        }
                        num_iterations = 16;
                    }
                }
                let w = |i: usize| u32::from_le_bytes(psw_check[i * 4..i * 4 + 4].try_into().unwrap());
                self.key.check_calced32[0] = w(0) ^ w(2) ^ w(4) ^ w(6);
                self.key.check_calced32[1] = w(1) ^ w(3) ^ w(5) ^ w(7);
                self.key.need_calc = false;
                *G_KEY.lock().unwrap_or_else(|e| e.into_inner()) = Some(self.key.clone());
            }
        }
        if self.is_there_check() && self.can_check {
            return self.key.check_calced32 == self.check32;
        }
        true
    }

    /// `Hmac_Convert_Crc32`: MAC-converted CRC32 stored in archives with `use_mac()`.
    pub fn hmac_convert_crc32(&self, crc: u32) -> u32 {
        let mut ctx = HmacSha256::new(&self.key.hash_key32);
        ctx.update(&crc.to_le_bytes());
        let h = ctx.finalize();
        let mut crc = 0u32;
        for i in 0..8 {
            crc ^= u32::from_le_bytes(h[i * 4..i * 4 + 4].try_into().unwrap());
        }
        crc
    }

    /// `Hmac_Convert_32Bytes`: MAC-converted BLAKE2sp digest.
    pub fn hmac_convert_32bytes(&self, data: &mut [u8; 32]) {
        let mut ctx = HmacSha256::new(&self.key.hash_key32);
        ctx.update(data);
        *data = ctx.finalize();
    }
}

impl Filter for Rar5AesDecoder {
    /// `CDecoder::Init`.
    fn init(&mut self) -> Result<()> {
        self.calc_key_and_check_password();
        let k = self.key.key32;
        self.aes.set_key(&k)?;
        let iv = self.iv;
        self.aes.set_iv(&iv);
        self.aes.init()
    }
    fn filter(&mut self, data: &mut [u8]) -> usize {
        self.aes.filter(data)
    }
}

impl CryptoFilter for Rar5AesDecoder {
    fn set_password(&mut self, password: &[u8]) {
        self.set_password_bytes(password);
    }
}

impl Drop for Rar5AesDecoder {
    fn drop(&mut self) {
        self.key.wipe();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hmac::hmac_sha256;

    /// PBKDF2-HMAC-SHA256 reference for checking the derivation.
    fn pbkdf2_sha256(pw: &[u8], salt: &[u8], iters: u32) -> [u8; 32] {
        let mut s = salt.to_vec();
        s.extend_from_slice(&1u32.to_be_bytes());
        let mut u = hmac_sha256(pw, &s);
        let mut t = u;
        for _ in 1..iters {
            u = hmac_sha256(pw, &u);
            for i in 0..32 {
                t[i] ^= u[i];
            }
        }
        t
    }

    fn record(log: u8, salt: &[u8; 16], iv: Option<&[u8; 16]>, check: Option<[u8; 8]>) -> Vec<u8> {
        let mut r = vec![0u8]; // version
        r.push(if check.is_some() { 1 } else { 0 }); // flags
        r.push(log);
        r.extend_from_slice(salt);
        if let Some(iv) = iv {
            r.extend_from_slice(iv);
        }
        if let Some(c) = check {
            r.extend_from_slice(&c);
            r.extend_from_slice(&sha256(&c)[..4]);
        }
        r
    }

    #[test]
    fn derivation_and_check() {
        let salt = [7u8; 16];
        let log = 5u8;
        let pw = b"secret";
        // expected values per RAR5 spec
        let key = pbkdf2_sha256(pw, &salt, 1 << log);
        let hash_key = pbkdf2_sha256(pw, &salt, (1 << log) + 16);
        let psw = pbkdf2_sha256(pw, &salt, (1 << log) + 32);
        let mut check = [0u8; 8];
        for i in 0..32 {
            check[i % 8] ^= psw[i];
        }
        let mut d = Rar5AesDecoder::new();
        d.set_decoder_props_rar5(&record(log, &salt, Some(&[1; 16]), Some(check)), true, false).unwrap();
        d.set_password(pw);
        assert!(d.calc_key_and_check_password());
        assert_eq!(d.key.key32, key);
        assert_eq!(d.key.hash_key32, hash_key);
        d.init().unwrap();
        assert_eq!(d.iv, [1; 16]);

        let mut bad = Rar5AesDecoder::new();
        bad.set_decoder_props_rar5(&record(log, &salt, None, Some(check)), false, false).unwrap();
        bad.set_password(b"wrong");
        assert!(!bad.calc_key_and_check_password());
    }
}
