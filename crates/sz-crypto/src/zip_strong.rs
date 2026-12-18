//! Port of 7z2606-src/CPP/7zip/Crypto/ZipStrong.cpp, ZipStrong.h (PKWARE "strong encryption",
//! password-based AES only, decoding only).
//!
//! Zip handler usage: `set_password`; `read_header(stream, item.crc, item.size)` reads the
//! decryption header that precedes the data (IV size + IV, then the 4-byte size and the
//! `remSize` bytes of the encrypted random data / password validation record);
//! `init_and_check_password()` -> `Ok(false)` = wrong password, `Err(Unsupported)` = format
//! not supported. Then AES-CBC data goes through `filter`; the plain data is followed by
//! PKCS#7 padding of `pad_size(pack_size)` bytes.

use std::io::Read;
use sz_core::codec::{CryptoFilter, Filter};
use sz_core::{Result, SzError};
use sz_hash::sha1::SHA1_DIGEST_SIZE;
use sz_hash::Sha1;

use crate::aes::{AesCbcDecoder, AES_BLOCK_SIZE};

const K_AES128: u32 = 0x660E;
/// `kAesPadAllign`.
pub const ZIP_STRONG_PAD_ALIGN: u32 = AES_BLOCK_SIZE as u32;

/// `DeriveKey2`.
fn derive_key2(digest: &[u8; SHA1_DIGEST_SIZE], c: u8) -> [u8; SHA1_DIGEST_SIZE] {
    let mut buf = [c; 64];
    for i in 0..SHA1_DIGEST_SIZE {
        buf[i] ^= digest[i];
    }
    let mut sha = Sha1::new();
    sha.update(&buf);
    sha.finalize()
}

/// `DeriveKey`: CryptDeriveKey-compatible 32-byte key from a SHA-1 context.
fn derive_key(sha: Sha1) -> [u8; 32] {
    let digest = sha.finalize();
    let a = derive_key2(&digest, 0x36);
    let b = derive_key2(&digest, 0x5C);
    let mut key = [0u8; 32];
    key[..20].copy_from_slice(&a);
    key[20..].copy_from_slice(&b[..12]);
    key
}

/// `NCrypto::NZipStrong::CDecoder`.
#[derive(Clone)]
pub struct ZipStrongDecoder {
    cbc: AesCbcDecoder,
    master_key: [u8; 32],
    key_size: usize,
    buf: Vec<u8>,
    iv_size: usize,
    iv: [u8; 16],
    rem_size: u32,
}

impl Default for ZipStrongDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl ZipStrongDecoder {
    pub fn new() -> Self {
        ZipStrongDecoder {
            cbc: AesCbcDecoder::new(),
            master_key: [0; 32],
            key_size: 0,
            buf: Vec::new(),
            iv_size: 0,
            iv: [0; 16],
            rem_size: 0,
        }
    }

    /// `ReadHeader(inStream, crc, unpackSize)`.
    pub fn read_header(&mut self, input: &mut dyn Read, crc: u32, unpack_size: u64) -> Result<()> {
        fn rd(input: &mut dyn Read, buf: &mut [u8]) -> Result<()> {
            input.read_exact(buf).map_err(|e| match e.kind() {
                std::io::ErrorKind::UnexpectedEof => SzError::UnexpectedEnd,
                _ => SzError::Io(e),
            })
        }
        let mut temp = [0u8; 4];
        rd(input, &mut temp[..2])?;
        self.iv_size = u16::from_le_bytes([temp[0], temp[1]]) as usize;
        if self.iv_size == 0 {
            self.iv = [0; 16];
            self.iv[..4].copy_from_slice(&crc.to_le_bytes());
            self.iv[4..12].copy_from_slice(&unpack_size.to_le_bytes());
            self.iv_size = 12;
        } else if self.iv_size == 16 {
            rd(input, &mut self.iv)?;
        } else {
            return Err(SzError::Unsupported("ZipStrong IV size".into()));
        }
        rd(input, &mut temp)?;
        self.rem_size = u32::from_le_bytes(temp);
        if self.rem_size < 16 || self.rem_size > (1 << 18) {
            return Err(SzError::Unsupported("ZipStrong header size".into()));
        }
        self.buf.resize(self.rem_size as usize, 0);
        rd(input, &mut self.buf)
    }

    /// `Init_and_CheckPassword`.
    pub fn init_and_check_password(&mut self) -> Result<bool> {
        let uns = |s: &str| Err(SzError::Unsupported(format!("ZipStrong: {s}")));
        let rem = self.rem_size as usize;
        if rem < 16 {
            return uns("header");
        }
        let p = &mut self.buf;
        let g16 = |p: &[u8], o: usize| u16::from_le_bytes([p[o], p[o + 1]]) as u32;
        let format = g16(p, 0);
        if format != 3 {
            return uns("format");
        }
        let mut alg_id = g16(p, 2);
        if alg_id < K_AES128 {
            return uns("algorithm");
        }
        alg_id -= K_AES128;
        if alg_id > 2 {
            return uns("algorithm");
        }
        let bit_len = g16(p, 4);
        let flags = g16(p, 6);
        if alg_id * 64 + 128 != bit_len {
            return uns("bit length");
        }
        self.key_size = 16 + alg_id as usize * 8;
        let cert = flags & 2 != 0;
        if flags & 0x4000 != 0 {
            return uns("flags");
        }
        if cert || flags & 1 == 0 {
            return uns("certificates");
        }
        let mut rd_size = g16(p, 8) as usize;
        if rd_size + 16 > rem {
            return uns("rd size");
        }
        let k_pad = ZIP_STRONG_PAD_ALIGN as usize;
        if rd_size < k_pad || rd_size & (k_pad - 1) != 0 {
            return uns("rd size");
        }
        p.copy_within(10..10 + rd_size, 0);
        let mut p2 = rd_size + 10;
        let reserved = u32::from_le_bytes(p[p2..p2 + 4].try_into().unwrap());
        p2 += 4;
        if reserved != 0 {
            return uns("reserved");
        }
        let mut valid_size = g16(p, p2) as usize;
        p2 += 2;
        let valid_offset = p2;
        if valid_size & 0xF != 0 || valid_offset + valid_size != rem {
            return uns("validation size");
        }
        self.cbc.set_key(&self.master_key[..self.key_size])?;
        self.cbc.set_iv(&self.iv);
        self.cbc.init()?;
        self.cbc.filter(&mut p[..rd_size]);
        rd_size -= k_pad;
        if p[rd_size..rd_size + k_pad].iter().any(|&b| b as usize != k_pad) {
            return Ok(false);
        }
        let mut sha = Sha1::new();
        sha.update(&self.iv[..self.iv_size]);
        sha.update(&p[..rd_size]);
        let mut file_key = derive_key(sha);
        self.cbc.set_key(&file_key[..self.key_size])?;
        file_key.fill(0);
        self.cbc.set_iv(&self.iv);
        self.cbc.init()?;
        p.copy_within(valid_offset..valid_offset + valid_size, 0);
        self.cbc.filter(&mut p[..valid_size]);
        if valid_size < 4 {
            return uns("validation size");
        }
        valid_size -= 4;
        let stored = u32::from_le_bytes(p[valid_size..valid_size + 4].try_into().unwrap());
        Ok(stored == sz_hash::crc32_update(0, &p[..valid_size]))
    }

    /// `GetPadSize`: PKCS#7 padding length following `pack_size32` bytes of plain data.
    pub fn pad_size(&self, pack_size32: u32) -> u32 {
        ZIP_STRONG_PAD_ALIGN - (pack_size32 & (ZIP_STRONG_PAD_ALIGN - 1))
    }

    /// AES key size (16/24/32) found by `init_and_check_password`.
    pub fn key_size(&self) -> usize {
        self.key_size
    }
}

impl Filter for ZipStrongDecoder {
    fn filter(&mut self, data: &mut [u8]) -> usize {
        self.cbc.filter(data)
    }
}

impl CryptoFilter for ZipStrongDecoder {
    /// `CKeyInfo::SetPassword`.
    fn set_password(&mut self, password: &[u8]) {
        let mut sha = Sha1::new();
        sha.update(password);
        self.master_key = derive_key(sha);
    }
}

impl Drop for ZipStrongDecoder {
    fn drop(&mut self) {
        self.iv = [0; 16];
        self.master_key = [0; 32];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aes::AesCbcEncoder;

    /// Builds a synthetic strong-encryption decryption header the way PKWARE does.
    fn make_header(pw: &[u8], crc: u32, size: u64, alg: u32) -> Vec<u8> {
        let key_size = 16 + (alg - K_AES128) as usize * 8;
        let mut iv = [0u8; 16];
        iv[..4].copy_from_slice(&crc.to_le_bytes());
        iv[4..12].copy_from_slice(&size.to_le_bytes());
        let mut sha = Sha1::new();
        sha.update(pw);
        let master = derive_key(sha);
        // random data (padded with 16 x 0x10)
        let mut rd: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(37)).collect();
        rd.extend_from_slice(&[16u8; 16]);
        let rd_plain = rd[..32].to_vec();
        let mut e = AesCbcEncoder::new();
        e.set_key(&master[..key_size]).unwrap();
        e.set_iv(&iv);
        e.filter(&mut rd);
        let mut sha = Sha1::new();
        sha.update(&iv[..12]);
        sha.update(&rd_plain);
        let fk = derive_key(sha);
        let mut valid: Vec<u8> = (0..12u8).collect();
        let c = sz_hash::crc32_update(0, &valid);
        valid.extend_from_slice(&c.to_le_bytes());
        let mut e2 = AesCbcEncoder::new();
        e2.set_key(&fk[..key_size]).unwrap();
        e2.set_iv(&iv);
        e2.filter(&mut valid);
        let mut rec = Vec::new();
        rec.extend_from_slice(&3u16.to_le_bytes());
        rec.extend_from_slice(&(alg as u16).to_le_bytes());
        rec.extend_from_slice(&((alg - K_AES128) as u16 * 64 + 128).to_le_bytes());
        rec.extend_from_slice(&1u16.to_le_bytes());
        rec.extend_from_slice(&(rd.len() as u16).to_le_bytes());
        rec.extend_from_slice(&rd);
        rec.extend_from_slice(&0u32.to_le_bytes());
        rec.extend_from_slice(&(valid.len() as u16).to_le_bytes());
        rec.extend_from_slice(&valid);
        let mut h = Vec::new();
        h.extend_from_slice(&0u16.to_le_bytes());
        h.extend_from_slice(&(rec.len() as u32).to_le_bytes());
        h.extend_from_slice(&rec);
        h
    }

    #[test]
    fn password_check() {
        for alg in [0x660E, 0x660F, 0x6610] {
            let h = make_header(b"pw", 0x12345678, 1000, alg);
            let mut d = ZipStrongDecoder::new();
            d.set_password(b"pw");
            d.read_header(&mut &h[..], 0x12345678, 1000).unwrap();
            assert!(d.init_and_check_password().unwrap());
            let mut d = ZipStrongDecoder::new();
            d.set_password(b"bad");
            d.read_header(&mut &h[..], 0x12345678, 1000).unwrap();
            assert!(!d.init_and_check_password().unwrap());
        }
    }
}
