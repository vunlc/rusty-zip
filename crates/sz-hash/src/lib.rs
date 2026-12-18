//! Port of 7z2606-src/C hash/CRC sources and CPP/Common/*Reg.cpp (crate root).
//!
//! Port of 7z2606-src/C/{7zCrc.c, 7zCrcOpt.c, XzCrc64.c, XzCrc64Opt.c, Xxh64.c, Md5.c, Sha1.c,
//! Sha1Opt.c, Sha256.c, Sha256Opt.c, Sha512.c, Sha512Opt.c, Sha3.c, Blake2s.c},
//! CPP/Common/{CrcReg, XzCrc64Reg, Xxh64Reg, Md5Reg, Sha1Reg, Sha256Reg, Sha512Reg, Sha3Reg,
//! CksumReg}.cpp, CPP/7zip/Compress/BZip2Crc.cpp and the BLAKE2sp hasher of
//! CPP/7zip/Archive/Rar/Rar5Handler.cpp.
//!
//! Hardware paths (aarch64, runtime-detected): CRC32 instructions (+PMULL merge of 3 parallel
//! chains), SHA1/SHA256 (`sha2`) and SHA512 (`sha3`) crypto extensions.

pub mod blake2sp;
pub mod bzip2_crc;
pub mod crc32;
pub mod crc64;
pub mod md5;
pub mod reg;
pub mod sha1;
pub mod sha256;
pub mod sha3;
pub mod sha512;
pub mod xxh64;

pub use blake2sp::Blake2sp;
pub use bzip2_crc::{BZip2CombinedCrc, BZip2Crc, Cksum};
pub use crc32::{Crc32, crc32_combine, crc32_update};
pub use crc64::crc64_update;
pub use md5::Md5;
pub use reg::{
    Blake2spHasher, CksumHasher, Crc32Hasher, Crc64Hasher, Md5Hasher, Sha1Hasher, Sha3_256Hasher, Sha256Hasher, Sha384Hasher, Sha512Hasher,
    Xxh64Hasher, all_hashes, digest_to_string, find_hash, find_hash_by_id,
};
pub use sha1::Sha1;
pub use sha3::Sha3;
pub use sha256::Sha256;
pub use sha512::Sha512;
pub use xxh64::{Xxh64, Xxh64State};
