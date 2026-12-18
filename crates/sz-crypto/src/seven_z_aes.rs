//! Port of 7z2606-src/CPP/7zip/Crypto/7zAes.cpp, 7zAes.h, 7zAesRegister.cpp (7z AES-256-CBC
//! with SHA-256 key stretching, method id 0x06F10701).
//!
//! Key = SHA-256 over 2^NumCyclesPower repetitions of (salt || password || 64-bit LE counter)
//! (NumCyclesPower 0x3F = no hashing: key = salt || password, zero padded). Derived keys are
//! cached per coder (16 entries) and globally (32 entries), as in 7-Zip.
//!
//! The password is the UTF-16LE encoding of the user's password (the 7z handler converts it).
//! Encoder: `set_password`, `reset_init_vector()` (random 16-byte IV), `props()` for the
//! folder coder properties, `init()`, then `filter`. Decoder: `set_decoder_props(props)`,
//! `set_password`, `init()`, `filter`.

use std::sync::Mutex;
use sz_core::codec::{CryptoFilter, Filter};
use sz_core::{Result, SzError};
use sz_hash::Sha256;

use crate::aes::{AesCbcDecoder, AesCbcEncoder};
use crate::rand_gen::RandGen;

pub const SEVEN_Z_AES_METHOD_ID: u64 = 0x06F1_0701;
/// `kKeySize`.
pub const SEVEN_Z_AES_KEY_SIZE: usize = 32;
const K_SALT_SIZE_MAX: usize = 16;
const K_IV_SIZE_MAX: usize = 16;
const K_NUM_CYCLES_POWER_SUPPORTED_MAX: u32 = 24;

/// `CKeyInfo`.
#[derive(Clone, Default)]
struct KeyInfo {
    num_cycles_power: u32,
    salt_size: usize,
    salt: [u8; K_SALT_SIZE_MAX],
    password: Vec<u8>,
    key: [u8; SEVEN_Z_AES_KEY_SIZE],
}

impl KeyInfo {
    fn clear_props(&mut self) {
        self.num_cycles_power = 0;
        self.salt_size = 0;
        self.salt = [0; K_SALT_SIZE_MAX];
    }

    fn is_equal_to(&self, a: &KeyInfo) -> bool {
        self.salt_size == a.salt_size
            && self.num_cycles_power == a.num_cycles_power
            && self.salt[..self.salt_size] == a.salt[..a.salt_size]
            && self.password == a.password
    }

    /// `CKeyInfo::CalcKey`.
    fn calc_key(&mut self) {
        if self.num_cycles_power == 0x3F {
            let mut pos = 0;
            while pos < self.salt_size {
                self.key[pos] = self.salt[pos];
                pos += 1;
            }
            let mut i = 0;
            while i < self.password.len() && pos < SEVEN_Z_AES_KEY_SIZE {
                self.key[pos] = self.password[i];
                pos += 1;
                i += 1;
            }
            while pos < SEVEN_Z_AES_KEY_SIZE {
                self.key[pos] = 0;
                pos += 1;
            }
            return;
        }
        const K_UNR_POW: u32 = 6;
        let num_unroll: u32 = 1 << self.num_cycles_power.min(K_UNR_POW);
        let buf_size = 8 + self.salt_size + self.password.len();
        let unroll_size = buf_size * num_unroll as usize;
        let mut buf = vec![0u8; unroll_size];
        buf[..self.salt_size].copy_from_slice(&self.salt[..self.salt_size]);
        buf[self.salt_size..self.salt_size + self.password.len()].copy_from_slice(&self.password);
        for i in 1..num_unroll as usize {
            buf.copy_within(0..buf_size, i * buf_size);
        }
        let mut sha = Sha256::new();
        let num_rounds: u32 = 1u32 << self.num_cycles_power;
        let mut r: u32 = 0;
        loop {
            let mut i = r;
            r = r.wrapping_add(num_unroll);
            let mut dest = buf_size - 8;
            loop {
                buf[dest..dest + 4].copy_from_slice(&i.to_le_bytes());
                i = i.wrapping_add(1);
                dest += buf_size;
                if i >= r {
                    break;
                }
            }
            sha.update(&buf);
            if r >= num_rounds {
                break;
            }
        }
        self.key = sha.finalize();
        buf.fill(0);
    }

    fn wipe(&mut self) {
        self.password.iter_mut().for_each(|b| *b = 0);
        self.num_cycles_power = 0;
        self.salt_size = 0;
        self.salt = [0; K_SALT_SIZE_MAX];
        self.key = [0; SEVEN_Z_AES_KEY_SIZE];
    }
}

/// `CKeyInfoCache`.
#[derive(Clone)]
struct KeyInfoCache {
    size: usize,
    keys: Vec<KeyInfo>,
}

impl KeyInfoCache {
    const fn new(size: usize) -> Self {
        KeyInfoCache { size, keys: Vec::new() }
    }
    fn get_key(&mut self, key: &mut KeyInfo) -> bool {
        if let Some(i) = self.keys.iter().position(|c| key.is_equal_to(c)) {
            key.key = self.keys[i].key;
            if i != 0 {
                let k = self.keys.remove(i);
                self.keys.insert(0, k);
            }
            return true;
        }
        false
    }
    fn find_and_add(&mut self, key: &KeyInfo) {
        if let Some(i) = self.keys.iter().position(|c| key.is_equal_to(c)) {
            if i != 0 {
                let k = self.keys.remove(i);
                self.keys.insert(0, k);
            }
            return;
        }
        self.add(key);
    }
    fn add(&mut self, key: &KeyInfo) {
        if self.keys.len() >= self.size {
            if let Some(mut k) = self.keys.pop() {
                k.wipe();
            }
        }
        self.keys.insert(0, key.clone());
    }
}

static G_GLOBAL_KEY_CACHE: Mutex<KeyInfoCache> = Mutex::new(KeyInfoCache::new(32));

/// `CBase`.
#[derive(Clone)]
struct Base {
    cached_keys: KeyInfoCache,
    key: KeyInfo,
    iv: [u8; K_IV_SIZE_MAX],
    iv_size: usize,
}

impl Base {
    fn new() -> Self {
        Base { cached_keys: KeyInfoCache::new(16), key: KeyInfo::default(), iv: [0; K_IV_SIZE_MAX], iv_size: 0 }
    }

    /// `CBase::PrepareKey`.
    fn prepare_key(&mut self) {
        let mut global = G_GLOBAL_KEY_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        let mut found = false;
        if !self.cached_keys.get_key(&mut self.key) {
            found = global.get_key(&mut self.key);
            if !found {
                self.key.calc_key();
            }
            self.cached_keys.add(&self.key);
        }
        if !found {
            global.find_and_add(&self.key);
        }
    }

    fn set_password(&mut self, pw: &[u8]) {
        self.key.password.iter_mut().for_each(|b| *b = 0);
        self.key.password = pw.to_vec();
    }
}

/// `NCrypto::N7z::CDecoder`.
#[derive(Clone)]
pub struct SevenZAesDecoder {
    base: Base,
    aes: AesCbcDecoder,
}

impl Default for SevenZAesDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl SevenZAesDecoder {
    pub fn new() -> Self {
        SevenZAesDecoder { base: Base::new(), aes: AesCbcDecoder::with_key_size(SEVEN_Z_AES_KEY_SIZE) }
    }

    /// Derived AES key (valid after `init`).
    pub fn key(&self) -> &[u8; SEVEN_Z_AES_KEY_SIZE] {
        &self.base.key.key
    }
}

impl Filter for SevenZAesDecoder {
    /// `CBaseCoder::Init`: derives the key (cached) and initializes AES-CBC.
    fn init(&mut self) -> Result<()> {
        self.base.prepare_key();
        self.aes.set_key(&self.base.key.key)?;
        self.aes.set_iv(&self.base.iv);
        self.aes.init()
    }
    fn filter(&mut self, data: &mut [u8]) -> usize {
        self.aes.filter(data)
    }
    /// `CDecoder::SetDecoderProperties2`.
    fn set_decoder_props(&mut self, data: &[u8]) -> Result<()> {
        let b = &mut self.base;
        b.key.clear_props();
        b.iv_size = 0;
        b.iv = [0; K_IV_SIZE_MAX];
        if data.is_empty() {
            return Ok(());
        }
        let b0 = data[0] as u32;
        b.key.num_cycles_power = b0 & 0x3F;
        if b0 & 0xC0 == 0 {
            return if data.len() == 1 { Ok(()) } else { Err(SzError::InvalidArg("7zAES props".into())) };
        }
        if data.len() <= 1 {
            return Err(SzError::InvalidArg("7zAES props".into()));
        }
        let b1 = data[1] as usize;
        let salt_size = ((b0 as usize >> 7) & 1) + (b1 >> 4);
        let iv_size = ((b0 as usize >> 6) & 1) + (b1 & 0x0F);
        if data.len() != 2 + salt_size + iv_size {
            return Err(SzError::InvalidArg("7zAES props".into()));
        }
        b.key.salt_size = salt_size;
        b.key.salt[..salt_size].copy_from_slice(&data[2..2 + salt_size]);
        b.iv[..iv_size].copy_from_slice(&data[2 + salt_size..2 + salt_size + iv_size]);
        b.iv_size = iv_size;
        if b.key.num_cycles_power <= K_NUM_CYCLES_POWER_SUPPORTED_MAX || b.key.num_cycles_power == 0x3F {
            Ok(())
        } else {
            Err(SzError::Unsupported(format!("7zAES NumCyclesPower {}", b.key.num_cycles_power)))
        }
    }
}

impl CryptoFilter for SevenZAesDecoder {
    fn set_password(&mut self, password: &[u8]) {
        self.base.set_password(password);
    }
}

impl Drop for SevenZAesDecoder {
    fn drop(&mut self) {
        self.base.key.wipe();
        self.base.iv = [0; K_IV_SIZE_MAX];
    }
}

/// `NCrypto::N7z::CEncoder`.
#[derive(Clone)]
pub struct SevenZAesEncoder {
    base: Base,
    aes: AesCbcEncoder,
}

impl Default for SevenZAesEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl SevenZAesEncoder {
    /// NumCyclesPower = 19 (as 7-Zip), no salt, no IV until [`Self::reset_init_vector`].
    pub fn new() -> Self {
        let mut base = Base::new();
        base.key.num_cycles_power = 19;
        SevenZAesEncoder { base, aes: AesCbcEncoder::with_key_size(SEVEN_Z_AES_KEY_SIZE) }
    }

    /// `ICryptoResetInitVector::ResetInitVector`: new random 16-byte IV.
    pub fn reset_init_vector(&mut self) {
        self.base.iv = [0; K_IV_SIZE_MAX];
        self.base.iv_size = 16;
        RandGen::fill(&mut self.base.iv);
    }

    /// Not in 7-Zip's encoder (always 19); for tests / tools. 0..=24 or 0x3F.
    pub fn set_num_cycles_power(&mut self, n: u32) {
        self.base.key.num_cycles_power = n;
    }

    /// Sets an explicit IV (tests / deterministic output).
    pub fn set_iv(&mut self, iv: &[u8]) {
        self.base.iv = [0; K_IV_SIZE_MAX];
        self.base.iv[..iv.len()].copy_from_slice(iv);
        self.base.iv_size = iv.len();
    }

    /// Sets an explicit salt (7-Zip's encoder writes no salt; tests only).
    pub fn set_salt(&mut self, salt: &[u8]) {
        self.base.key.salt = [0; K_SALT_SIZE_MAX];
        self.base.key.salt[..salt.len()].copy_from_slice(salt);
        self.base.key.salt_size = salt.len();
    }
}

impl Filter for SevenZAesEncoder {
    fn init(&mut self) -> Result<()> {
        self.base.prepare_key();
        self.aes.set_key(&self.base.key.key)?;
        self.aes.set_iv(&self.base.iv);
        self.aes.init()
    }
    fn filter(&mut self, data: &mut [u8]) -> usize {
        self.aes.filter(data)
    }
    /// `WriteCoderProperties`.
    fn props(&self) -> Vec<u8> {
        let b = &self.base;
        let k = &b.key;
        let mut props = vec![
            (k.num_cycles_power
                | if k.salt_size == 0 { 0 } else { 1 << 7 }
                | if b.iv_size == 0 { 0 } else { 1 << 6 }) as u8,
        ];
        if k.salt_size != 0 || b.iv_size != 0 {
            props.push(
                (((if k.salt_size == 0 { 0 } else { k.salt_size - 1 }) << 4)
                    | (if b.iv_size == 0 { 0 } else { b.iv_size - 1 })) as u8,
            );
            props.extend_from_slice(&k.salt[..k.salt_size]);
            props.extend_from_slice(&b.iv[..b.iv_size]);
        }
        props
    }
}

impl CryptoFilter for SevenZAesEncoder {
    fn set_password(&mut self, password: &[u8]) {
        self.base.set_password(password);
    }
}

impl Drop for SevenZAesEncoder {
    fn drop(&mut self) {
        self.base.key.wipe();
        self.base.iv = [0; K_IV_SIZE_MAX];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()
    }

    #[test]
    fn roundtrip() {
        let data: Vec<u8> = (0..4096u32).map(|i| (i * 3) as u8).collect();
        let mut enc = SevenZAesEncoder::new();
        enc.set_num_cycles_power(10);
        enc.set_password(&utf16("pässword"));
        enc.reset_init_vector();
        let props = enc.props();
        assert_eq!(props.len(), 2 + 16);
        enc.init().unwrap();
        let mut ct = data.clone();
        assert_eq!(enc.filter(&mut ct), 4096);

        let mut dec = SevenZAesDecoder::new();
        dec.set_decoder_props(&props).unwrap();
        dec.set_password(&utf16("pässword"));
        dec.init().unwrap();
        let mut pt = ct.clone();
        dec.filter(&mut pt);
        assert_eq!(pt, data);
        assert_eq!(dec.key(), &enc.base.key.key);
    }

    #[test]
    fn calc_key_matches_naive() {
        // naive definition: SHA-256 over (salt||pw||ctr64) for ctr in 0..2^n
        for n in [0u32, 3, 6, 9] {
            let mut k = KeyInfo { num_cycles_power: n, salt_size: 3, ..Default::default() };
            k.salt[..3].copy_from_slice(b"abc");
            k.password = utf16("pw");
            k.calc_key();
            let mut sha = Sha256::new();
            for c in 0u64..(1 << n) {
                sha.update(b"abc");
                sha.update(&utf16("pw"));
                sha.update(&c.to_le_bytes());
            }
            assert_eq!(k.key, sha.finalize(), "n = {n}");
        }
        let mut k = KeyInfo { num_cycles_power: 0x3F, salt_size: 2, ..Default::default() };
        k.salt[..2].copy_from_slice(b"xy");
        k.password = b"pq".to_vec();
        k.calc_key();
        assert_eq!(&k.key[..4], b"xypq");
        assert!(k.key[4..].iter().all(|&b| b == 0));
    }

    #[test]
    fn bad_props() {
        let mut d = SevenZAesDecoder::new();
        assert!(d.set_decoder_props(&[0x19]).is_ok());
        assert!(d.set_decoder_props(&[0x19, 0]).is_err());
        assert!(d.set_decoder_props(&[0x40 | 25, 0x0F, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
    }
}
