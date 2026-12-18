#![allow(dead_code)]

use std::path::Path;

/// One entry parsed from the local header at offset 0 of a single-entry zip.
pub struct ZipEntry {
    pub method: u16,
    pub crc: u32,
    pub unpack_size: u64,
    pub packed: Vec<u8>,
}

pub fn parse_single_entry_zip(zip: &[u8]) -> ZipEntry {
    assert_eq!(&zip[..4], b"PK\x03\x04", "no local header");
    let u16_at = |o: usize| u16::from_le_bytes([zip[o], zip[o + 1]]);
    let u32_at = |o: usize| u32::from_le_bytes([zip[o], zip[o + 1], zip[o + 2], zip[o + 3]]);
    let flags = u16_at(6);
    assert_eq!(flags & 8, 0, "data descriptor not expected");
    let method = u16_at(8);
    let crc = u32_at(14);
    let csize = u32_at(18) as usize;
    let usize_ = u32_at(22) as u64;
    let nlen = u16_at(26) as usize;
    let xlen = u16_at(28) as usize;
    let start = 30 + nlen + xlen;
    ZipEntry { method, crc, unpack_size: usize_, packed: zip[start..start + csize].to_vec() }
}

/// Creates a zip of `data` with reference 7zz and returns the parsed entry.
pub fn zip_with_7zz(dir: &Path, data: &[u8], method: &str, level: u32) -> ZipEntry {
    let f = dir.join("f.bin");
    std::fs::write(&f, data).unwrap();
    let z = dir.join("x.zip");
    let _ = std::fs::remove_file(&z);
    let mm = format!("-mm={method}");
    let mx = format!("-mx={level}");
    sz_testutil::run_7zz(&["a", "-tzip", &mm, &mx, "-mmt=1", "-bd", "-bso0", "x.zip", "f.bin"], Some(dir));
    let zip = std::fs::read(&z).unwrap();
    parse_single_entry_zip(&zip)
}

/// Minimal table CRC-32 for tests.
pub fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for i in 0..256u32 {
        let mut c = i;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xEDB88320 ^ (c >> 1) } else { c >> 1 };
        }
        table[i as usize] = c;
    }
    let mut c = !0u32;
    for &b in data {
        c = table[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    !c
}

/// Wraps a raw deflate stream into a gzip file.
pub fn gzip_wrap(deflate: &[u8], crc: u32, size: u64) -> Vec<u8> {
    let mut v = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
    v.extend_from_slice(deflate);
    v.extend_from_slice(&crc.to_le_bytes());
    v.extend_from_slice(&(size as u32).to_le_bytes());
    v
}
