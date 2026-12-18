//! Port of the hasher registration wrappers: CPP/Common/{CrcReg, XzCrc64Reg, Xxh64Reg, Md5Reg,
//! Sha1Reg, Sha256Reg, Sha512Reg, Sha3Reg, CksumReg}.cpp and `CBlake2spHasher` from
//! CPP/7zip/Archive/Rar/Rar5Handler.cpp.
//!
//! Digest byte order is exactly what the 7-Zip `IHasher::Final()` writes:
//! CRC32 / CRC64 / XXH64 / CKSUM store the integer little-endian (`SetUi32` / `SetUi64`);
//! 7-Zip's `HashHexToString` prints digests of <= 8 bytes as that little-endian number in
//! upper-case hex (so "123456789" shows `CBF43926`), longer digests as lower-case hex bytes.

use sz_core::HashInfo;
use sz_core::codec::Hasher;

use crate::blake2sp::Blake2sp;
use crate::bzip2_crc::Cksum;
use crate::crc32::{CRC_INIT_VAL, crc_update};
use crate::crc64::crc64_update;
use crate::md5::Md5;
use crate::sha1::Sha1;
use crate::sha3::{Sha3, sha3_block_size_from_digest_size};
use crate::sha256::Sha256;
use crate::sha512::Sha512;
use crate::xxh64::Xxh64;

/// `CCrcHasher` (id 0x1, "CRC32", 4 bytes).
#[derive(Clone, Debug)]
pub struct Crc32Hasher {
    crc: u32,
}
impl Default for Crc32Hasher {
    fn default() -> Self {
        Self::new()
    }
}
impl Crc32Hasher {
    pub fn new() -> Self {
        Crc32Hasher { crc: CRC_INIT_VAL }
    }
    /// The CRC value of the data so far.
    pub fn value(&self) -> u32 {
        self.crc ^ CRC_INIT_VAL
    }
}
impl Hasher for Crc32Hasher {
    fn update(&mut self, data: &[u8]) {
        self.crc = crc_update(self.crc, data);
    }
    fn finalize(&mut self) -> Vec<u8> {
        let v = self.value();
        self.reset();
        v.to_le_bytes().to_vec()
    }
    fn reset(&mut self) {
        self.crc = CRC_INIT_VAL;
    }
    fn digest_size(&self) -> usize {
        4
    }
}

/// `CXzCrc64Hasher` (id 0x4, "CRC64", 8 bytes).
#[derive(Clone, Debug, Default)]
pub struct Crc64Hasher {
    crc: u64,
}
impl Crc64Hasher {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn value(&self) -> u64 {
        self.crc
    }
}
impl Hasher for Crc64Hasher {
    fn update(&mut self, data: &[u8]) {
        self.crc = crc64_update(self.crc, data);
    }
    fn finalize(&mut self) -> Vec<u8> {
        let v = self.crc;
        self.reset();
        v.to_le_bytes().to_vec()
    }
    fn reset(&mut self) {
        self.crc = 0;
    }
    fn digest_size(&self) -> usize {
        8
    }
}

/// `CXxh64Hasher` (id 0x211, "XXH64", 8 bytes).
#[derive(Clone, Debug, Default)]
pub struct Xxh64Hasher {
    s: Xxh64,
}
impl Xxh64Hasher {
    pub fn new() -> Self {
        Self::default()
    }
}
impl Hasher for Xxh64Hasher {
    fn update(&mut self, data: &[u8]) {
        self.s.update(data);
    }
    fn finalize(&mut self) -> Vec<u8> {
        let v = self.s.digest();
        self.reset();
        v.to_le_bytes().to_vec()
    }
    fn reset(&mut self) {
        self.s = Xxh64::new();
    }
    fn digest_size(&self) -> usize {
        8
    }
}

/// `CMd5Hasher` (id 0x208, "MD5", 16 bytes).
#[derive(Clone, Debug, Default)]
pub struct Md5Hasher {
    s: Md5,
}
impl Md5Hasher {
    pub fn new() -> Self {
        Self::default()
    }
}
impl Hasher for Md5Hasher {
    fn update(&mut self, data: &[u8]) {
        self.s.update(data);
    }
    fn finalize(&mut self) -> Vec<u8> {
        self.s.finalize_reset().to_vec()
    }
    fn reset(&mut self) {
        self.s.reset();
    }
    fn digest_size(&self) -> usize {
        16
    }
}

/// `CSha1Hasher` (id 0x201, "SHA1", 20 bytes).
#[derive(Clone, Debug, Default)]
pub struct Sha1Hasher {
    s: Sha1,
}
impl Sha1Hasher {
    pub fn new() -> Self {
        Self::default()
    }
    /// `SetCoderProperties(kDefaultProp = algo)`: 0 default, 1 software, 2 hardware.
    pub fn set_algo(&mut self, algo: u32) -> bool {
        self.s.set_function(algo)
    }
}
impl Hasher for Sha1Hasher {
    fn update(&mut self, data: &[u8]) {
        self.s.update(data);
    }
    fn finalize(&mut self) -> Vec<u8> {
        self.s.finalize_reset().to_vec()
    }
    fn reset(&mut self) {
        self.s.reset();
    }
    fn digest_size(&self) -> usize {
        20
    }
}

/// `CSha256Hasher` (id 0xA, "SHA256", 32 bytes).
#[derive(Clone, Debug, Default)]
pub struct Sha256Hasher {
    s: Sha256,
}
impl Sha256Hasher {
    pub fn new() -> Self {
        Self::default()
    }
    /// 0 default, 1 software, 2 hardware.
    pub fn set_algo(&mut self, algo: u32) -> bool {
        self.s.set_function(algo)
    }
}
impl Hasher for Sha256Hasher {
    fn update(&mut self, data: &[u8]) {
        self.s.update(data);
    }
    fn finalize(&mut self) -> Vec<u8> {
        self.s.finalize_reset().to_vec()
    }
    fn reset(&mut self) {
        self.s.reset();
    }
    fn digest_size(&self) -> usize {
        32
    }
}

macro_rules! sha512_hasher {
    ($name:ident, $size:expr, $doc:expr) => {
        #[doc = $doc]
        #[derive(Clone, Debug)]
        pub struct $name {
            s: Sha512,
        }
        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }
        impl $name {
            pub fn new() -> Self {
                $name { s: Sha512::with_digest_size($size) }
            }
            /// 0 default, 1 software, 2 hardware.
            pub fn set_algo(&mut self, algo: u32) -> bool {
                self.s.set_function(algo)
            }
        }
        impl Hasher for $name {
            fn update(&mut self, data: &[u8]) {
                self.s.update(data);
            }
            fn finalize(&mut self) -> Vec<u8> {
                self.s.finalize_vec()
            }
            fn reset(&mut self) {
                self.s.reset();
            }
            fn digest_size(&self) -> usize {
                $size
            }
        }
    };
}
sha512_hasher!(Sha384Hasher, 48, "`CSha512Hasher(48)` (id 0x222, \"SHA384\").");
sha512_hasher!(Sha512Hasher, 64, "`CSha512Hasher(64)` (id 0x223, \"SHA512\").");

/// `CSha3Hasher` for SHA3-256 (id 0x231, "SHA3-256", 32 bytes).
#[derive(Clone, Debug)]
pub struct Sha3_256Hasher {
    s: Sha3,
}
impl Default for Sha3_256Hasher {
    fn default() -> Self {
        Self::new()
    }
}
impl Sha3_256Hasher {
    pub fn new() -> Self {
        Sha3_256Hasher { s: Sha3::new(sha3_block_size_from_digest_size(32)) }
    }
}
impl Hasher for Sha3_256Hasher {
    fn update(&mut self, data: &[u8]) {
        self.s.update(data);
    }
    fn finalize(&mut self) -> Vec<u8> {
        let mut d = vec![0u8; 32];
        self.s.final_into(&mut d, false);
        d
    }
    fn reset(&mut self) {
        self.s.reset();
    }
    fn digest_size(&self) -> usize {
        32
    }
}

/// `CBlake2spHasher` (id 0x202, "BLAKE2sp", 32 bytes).
#[derive(Clone, Debug, Default)]
pub struct Blake2spHasher {
    s: Box<Blake2sp>,
}
impl Blake2spHasher {
    pub fn new() -> Self {
        Self::default()
    }
}
impl Hasher for Blake2spHasher {
    fn update(&mut self, data: &[u8]) {
        self.s.update(data);
    }
    fn finalize(&mut self) -> Vec<u8> {
        self.s.finalize_reset().to_vec()
    }
    fn reset(&mut self) {
        self.s.reset();
    }
    fn digest_size(&self) -> usize {
        32
    }
}

/// `CCksumHasher` (id 0x203, "CKSUM", 4 bytes). Not compiled into the reference `7zz`, so it is
/// not part of [`all_hashes`]; available for callers that want POSIX `cksum`.
#[derive(Clone, Debug, Default)]
pub struct CksumHasher {
    s: Cksum,
}
impl CksumHasher {
    pub fn new() -> Self {
        Self::default()
    }
}
impl Hasher for CksumHasher {
    fn update(&mut self, data: &[u8]) {
        self.s.update(data);
    }
    fn finalize(&mut self) -> Vec<u8> {
        let v = self.s.digest();
        self.reset();
        v.to_le_bytes().to_vec()
    }
    fn reset(&mut self) {
        self.s = Cksum::new();
    }
    fn digest_size(&self) -> usize {
        4
    }
}

fn mk<H: Hasher + Default + 'static>() -> Box<dyn Hasher> {
    Box::new(H::default())
}

static HASHES: [HashInfo; 10] = [
    HashInfo { id: 0x1, name: "CRC32", digest_size: 4, create: mk::<Crc32Hasher> },
    HashInfo { id: 0x208, name: "MD5", digest_size: 16, create: mk::<Md5Hasher> },
    HashInfo { id: 0x201, name: "SHA1", digest_size: 20, create: mk::<Sha1Hasher> },
    HashInfo { id: 0xA, name: "SHA256", digest_size: 32, create: mk::<Sha256Hasher> },
    HashInfo { id: 0x231, name: "SHA3-256", digest_size: 32, create: mk::<Sha3_256Hasher> },
    HashInfo { id: 0x222, name: "SHA384", digest_size: 48, create: mk::<Sha384Hasher> },
    HashInfo { id: 0x223, name: "SHA512", digest_size: 64, create: mk::<Sha512Hasher> },
    HashInfo { id: 0x211, name: "XXH64", digest_size: 8, create: mk::<Xxh64Hasher> },
    HashInfo { id: 0x4, name: "CRC64", digest_size: 8, create: mk::<Crc64Hasher> },
    HashInfo { id: 0x202, name: "BLAKE2sp", digest_size: 32, create: mk::<Blake2spHasher> },
];

/// All hashers, in the order the reference `7zz i` lists them.
pub fn all_hashes() -> &'static [HashInfo] {
    &HASHES
}

/// Finds a hasher by (case-insensitive) name, e.g. "sha256".
pub fn find_hash(name: &str) -> Option<&'static HashInfo> {
    HASHES.iter().find(|h| h.name.eq_ignore_ascii_case(name))
}

/// Finds a hasher by method id.
pub fn find_hash_by_id(id: u64) -> Option<&'static HashInfo> {
    HASHES.iter().find(|h| h.id == id)
}

/// Formats a digest the way 7-Zip's `HashHexToString` does (<= 8 bytes: little-endian number
/// in upper-case hex; longer: lower-case hex bytes).
pub fn digest_to_string(digest: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(digest.len() * 2);
    if digest.len() > 8 {
        for b in digest {
            let _ = write!(s, "{b:02x}");
        }
    } else {
        for b in digest.iter().rev() {
            let _ = write!(s, "{b:02X}");
        }
    }
    s
}
