//! Differential tests: decrypt entries produced by `reference/7zz` with our decoders.
//!
//! * `.zip` with `-mem=ZipCrypto -mm=Copy` -> `ZipCryptoDecoder`
//! * `.zip` with `-mem=AES128/192/256 -mm=Copy` -> `WzAesDecoder` (incl. MAC check)
//! * `.7z` with `-m0=Copy -mhc=off` + password -> `SevenZAesDecoder`
//!
//! The archives are parsed minimally (central directory / plain 7z header) right here.

use sz_core::codec::{CryptoFilter, Filter};
use sz_crypto::{SevenZAesDecoder, WzAesDecoder, ZipCryptoDecoder, SEVEN_Z_AES_METHOD_ID};
use sz_testutil::{gen_data, reference_7zz, run_7zz, DataKind};

/// 7z passwords are UTF-16LE; zip passwords are the (ASCII) bytes.
const PASSWORD: &str = "Pa$$w0rd-日本";
const ZIP_PASSWORD: &str = "Pa$$w0rd-42";

fn corpus() -> Vec<(String, Vec<u8>)> {
    let mut v = Vec::new();
    let sizes = [1usize, 15, 16, 17, 100, 4096, 65_537, 300_001];
    for (i, &s) in sizes.iter().enumerate() {
        let kind = if i % 2 == 0 { DataKind::Random } else { DataKind::Text };
        v.push((format!("f{i}_{s}.bin"), gen_data(kind, s, 1000 + i as u64)));
    }
    v
}

fn u16le(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

/// Pushes `data` through a filter in irregular chunks, re-feeding unprocessed tails like
/// `CFilterCoder` does.
fn run_filter(f: &mut dyn Filter, data: &mut [u8], chunk: usize) {
    let mut pos = 0;
    while pos < data.len() {
        let end = (pos + chunk).min(data.len());
        let n = f.filter(&mut data[pos..end]);
        if n == 0 {
            // only a final tail < 16 may be left; give the rest in one call
            let n2 = f.filter(&mut data[pos..]);
            assert!(n2 > 0, "filter made no progress at {pos}/{}", data.len());
            pos += n2;
        } else {
            pos += n;
        }
    }
}

struct ZipEntry {
    name: String,
    flags: u16,
    method: u16,
    time: u16,
    crc: u32,
    pack_size: usize,
    data_offset: usize,
    aes_strength: Option<u8>,
}

fn parse_zip(z: &[u8]) -> Vec<ZipEntry> {
    let eocd = (0..=z.len() - 22).rev().find(|&i| u32le(z, i) == 0x0605_4b50).expect("EOCD");
    let n = u16le(z, eocd + 10) as usize;
    let mut p = u32le(z, eocd + 16) as usize;
    let mut out = Vec::new();
    for _ in 0..n {
        assert_eq!(u32le(z, p), 0x0201_4b50);
        let flags = u16le(z, p + 8);
        let method = u16le(z, p + 10);
        let time = u16le(z, p + 12);
        let crc = u32le(z, p + 16);
        let pack_size = u32le(z, p + 20) as usize;
        let nl = u16le(z, p + 28) as usize;
        let xl = u16le(z, p + 30) as usize;
        let cl = u16le(z, p + 32) as usize;
        let lho = u32le(z, p + 42) as usize;
        let name = String::from_utf8_lossy(&z[p + 46..p + 46 + nl]).into_owned();
        let extra = &z[p + 46 + nl..p + 46 + nl + xl];
        let mut aes_strength = None;
        let mut e = 0;
        while e + 4 <= extra.len() {
            let id = u16le(extra, e);
            let sz = u16le(extra, e + 2) as usize;
            if id == 0x9901 && sz >= 7 {
                aes_strength = Some(extra[e + 4 + 4]);
            }
            e += 4 + sz;
        }
        assert_eq!(u32le(z, lho), 0x0403_4b50);
        let lnl = u16le(z, lho + 26) as usize;
        let lxl = u16le(z, lho + 28) as usize;
        out.push(ZipEntry {
            name,
            flags,
            method,
            time,
            crc,
            pack_size,
            data_offset: lho + 30 + lnl + lxl,
            aes_strength,
        });
        p += 46 + nl + xl + cl;
    }
    out
}

fn make_zip(dir: &std::path::Path, files: &[(String, Vec<u8>)], em: &str) -> Vec<u8> {
    for (n, d) in files {
        std::fs::write(dir.join(n), d).unwrap();
    }
    let arc = format!("t_{em}.zip");
    let pw = format!("-p{ZIP_PASSWORD}");
    let mem = format!("-mem={em}");
    let mut args = vec!["a", "-tzip", pw.as_str(), mem.as_str(), "-mm=Copy", arc.as_str()];
    args.extend(files.iter().map(|(n, _)| n.as_str()));
    run_7zz(&args, Some(dir));
    std::fs::read(dir.join(&arc)).unwrap()
}

#[test]
fn zipcrypto_entries_from_7zz() {
    if reference_7zz().is_none() {
        eprintln!("reference 7zz not found; skipping");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let files = corpus();
    let z = make_zip(dir.path(), &files, "ZipCrypto");
    let entries = parse_zip(&z);
    assert_eq!(entries.len(), files.len());
    for ent in &entries {
        let plain = &files.iter().find(|(n, _)| *n == ent.name).unwrap().1;
        assert_eq!(ent.flags & 1, 1, "{} not encrypted", ent.name);
        assert_eq!(ent.method, 0);
        assert_eq!(ent.pack_size, plain.len() + 12);
        let expected_check = if ent.flags & 8 != 0 { (ent.time >> 8) as u8 } else { (ent.crc >> 24) as u8 };
        let hdr: [u8; 12] = z[ent.data_offset..ent.data_offset + 12].try_into().unwrap();
        for chunk in [7usize, 4096, 1 << 20] {
            let mut d = ZipCryptoDecoder::new();
            d.set_password(ZIP_PASSWORD.as_bytes());
            d.init().unwrap();
            d.init_header(&hdr);
            assert_eq!(d.check_byte(), expected_check, "{}: check byte", ent.name);
            let mut data = z[ent.data_offset + 12..ent.data_offset + ent.pack_size].to_vec();
            run_filter(&mut d, &mut data, chunk);
            assert!(data == *plain, "{}: ZipCrypto plaintext mismatch", ent.name);
            assert_eq!(sz_hash::crc32_update(0, &data), ent.crc);
        }
        // wrong password -> check byte mismatch (deterministic for this fixed input)
        let mut d = ZipCryptoDecoder::new();
        d.set_password(b"wrong password");
        d.init_header(&hdr);
        let mut data = z[ent.data_offset + 12..ent.data_offset + ent.pack_size].to_vec();
        d.filter(&mut data);
        assert!(d.check_byte() != expected_check || data != *plain);
    }
}

#[test]
fn winzip_aes_entries_from_7zz() {
    if reference_7zz().is_none() {
        eprintln!("reference 7zz not found; skipping");
        return;
    }
    let files = corpus();
    for (em, mode) in [("AES128", 1u8), ("AES192", 2), ("AES256", 3)] {
        let dir = tempfile::tempdir().unwrap();
        let z = make_zip(dir.path(), &files, em);
        let entries = parse_zip(&z);
        assert_eq!(entries.len(), files.len());
        for ent in &entries {
            let plain = &files.iter().find(|(n, _)| *n == ent.name).unwrap().1;
            assert_eq!(ent.method, 99, "{} method", ent.name);
            assert_eq!(ent.aes_strength, Some(mode));
            for chunk in [5usize, 1000, 1 << 20] {
                let mut d = WzAesDecoder::with_mode(mode as u32).unwrap();
                d.set_password(ZIP_PASSWORD.as_bytes());
                let ss = d.salt_size();
                assert_eq!(ent.pack_size, ss + 2 + plain.len() + 10);
                let o = ent.data_offset;
                let salt = &z[o..o + ss];
                let pv: [u8; 2] = z[o + ss..o + ss + 2].try_into().unwrap();
                assert!(d.read_header(salt, &pv).unwrap(), "{em} {}: password check", ent.name);
                d.init().unwrap();
                let body = o + ss + 2;
                let mut data = z[body..body + plain.len()].to_vec();
                run_filter(&mut d, &mut data, chunk);
                assert!(data == *plain, "{em} {}: plaintext mismatch", ent.name);
                let mac: [u8; 10] = z[body + plain.len()..body + plain.len() + 10].try_into().unwrap();
                assert!(d.check_mac(&mac), "{em} {}: MAC mismatch", ent.name);
            }
            // wrong password
            let mut d = WzAesDecoder::with_mode(mode as u32).unwrap();
            d.set_password(b"nope");
            let ss = d.salt_size();
            let o = ent.data_offset;
            let pv: [u8; 2] = z[o + ss..o + ss + 2].try_into().unwrap();
            assert!(!d.read_header(&z[o..o + ss], &pv).unwrap());
        }
    }
}

// ---- minimal 7z reader for an uncompressed (-mhc=off) header ----

struct Rd<'a> {
    b: &'a [u8],
    p: usize,
}
impl Rd<'_> {
    fn byte(&mut self) -> u8 {
        self.p += 1;
        self.b[self.p - 1]
    }
    fn num(&mut self) -> u64 {
        let first = self.byte();
        let mut mask = 0x80u8;
        let mut v = 0u64;
        for i in 0..8 {
            if first & mask == 0 {
                let high = (first & (mask.wrapping_sub(1))) as u64;
                return v | (high << (8 * i));
            }
            v |= (self.byte() as u64) << (8 * i);
            mask >>= 1;
        }
        v
    }
    fn bytes(&mut self, n: usize) -> &[u8] {
        self.p += n;
        &self.b[self.p - n..self.p]
    }
}

#[test]
fn seven_z_aes_from_7zz() {
    if reference_7zz().is_none() {
        eprintln!("reference 7zz not found; skipping");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let plain = gen_data(DataKind::Mixed, 200_003, 77);
    std::fs::write(dir.path().join("a.bin"), &plain).unwrap();
    let pw = format!("-p{PASSWORD}");
    run_7zz(&["a", "-t7z", pw.as_str(), "-m0=Copy", "-mhc=off", "-mhe=off", "t.7z", "a.bin"], Some(dir.path()));
    let a = std::fs::read(dir.path().join("t.7z")).unwrap();
    assert_eq!(&a[..6], b"7z\xBC\xAF\x27\x1C");
    let next_off = u64::from_le_bytes(a[12..20].try_into().unwrap()) as usize;
    let next_size = u64::from_le_bytes(a[20..28].try_into().unwrap()) as usize;
    let h = &a[32 + next_off..32 + next_off + next_size];
    let mut r = Rd { b: h, p: 0 };
    assert_eq!(r.byte(), 0x01, "kHeader (header must be uncompressed)");
    assert_eq!(r.byte(), 0x04, "kMainStreamsInfo");
    assert_eq!(r.byte(), 0x06, "kPackInfo");
    let pack_pos = r.num() as usize;
    let num_pack = r.num();
    assert_eq!(num_pack, 1);
    assert_eq!(r.byte(), 0x09, "kSize");
    let pack_size = r.num() as usize;
    while r.byte() != 0x00 {}
    assert_eq!(r.byte(), 0x07, "kUnpackInfo");
    assert_eq!(r.byte(), 0x0B, "kFolder");
    assert_eq!(r.num(), 1);
    assert_eq!(r.byte(), 0, "external");
    let num_coders = r.num();
    let mut aes_props = None;
    let mut aes_index = 0;
    let mut total_out = 0;
    for ci in 0..num_coders {
        let flag = r.byte();
        let id = r.bytes((flag & 0x0F) as usize).iter().fold(0u64, |acc, &x| (acc << 8) | x as u64);
        let outs = if flag & 0x10 != 0 {
            let _ins = r.num();
            r.num()
        } else {
            1
        };
        let props = if flag & 0x20 != 0 {
            let n = r.num() as usize;
            r.bytes(n).to_vec()
        } else {
            Vec::new()
        };
        if id == SEVEN_Z_AES_METHOD_ID {
            aes_props = Some(props);
            aes_index = ci;
        }
        total_out += outs;
    }
    for _ in 0..total_out - 1 {
        r.num();
        r.num();
    }
    assert_eq!(r.byte(), 0x0C, "kCodersUnpackSize");
    let mut unpack_sizes = Vec::new();
    for _ in 0..total_out {
        unpack_sizes.push(r.num() as usize);
    }
    let props = aes_props.expect("7zAES coder in folder");
    let aes_unpack = unpack_sizes[aes_index as usize];
    assert_eq!(pack_size % 16, 0);

    for chunk in [16usize * 3 + 5, 1 << 16] {
        let mut d = SevenZAesDecoder::new();
        d.set_decoder_props(&props).unwrap();
        d.set_password(&utf16le(PASSWORD));
        d.init().unwrap();
        let mut data = a[32 + pack_pos..32 + pack_pos + pack_size].to_vec();
        run_filter(&mut d, &mut data, chunk);
        assert_eq!(aes_unpack, plain.len());
        assert!(data[..plain.len()] == plain[..], "7zAES plaintext mismatch");
    }
}

/// 7-Zip passes 7z passwords to 7zAES as UTF-16LE.
fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()
}
