//! Special zip cases: Zip64, names and code pages, comments, data descriptors, volumes, SFX
//! stubs, malicious names, damaged archives.

mod zip_common;
use std::io::{Cursor, Read};
use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use sz_core::{InArchive, InStreamRef, OpResult, OutArchive, PropId, PropValue};
use sz_formats::zip::ZipHandler;
use zip_common::*;

fn python_fixtures() -> Option<tempfile::TempDir> {
    if !Path::new("/usr/bin/python3").exists() {
        eprintln!("note: python3 missing, skipping");
        return None;
    }
    let dir = scratch_dir("py");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/zip_fixtures/make_fixtures.py");
    let o = std::process::Command::new("/usr/bin/python3").arg("-I").arg(&script).arg(dir.path()).output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    Some(dir)
}

#[test]
fn comments() {
    let Some(dir) = python_fixtures() else { return };
    let mut h = open_zip(&dir.path().join("comments.zip"));
    assert_eq!(h.archive_property(PropId::Comment).unwrap(), PropValue::Str("archive comment".into()));
    assert_eq!(prop_str(&h, 0, PropId::Comment).as_deref(), Some("item comment"));
    assert_eq!(prop_str(&h, 1, PropId::Comment), None);
    let (data, r) = extract_all(&mut h, None, false);
    assert!(all_ok(&r));
    assert_eq!(data["a.txt"], b"hello ".repeat(100));
    // the comment survives an update
    let items: Vec<_> = (0..h.num_items())
        .map(|i| sz_core::UpdateItem { index_in_archive: Some(i), name: prop_str(&h, i, PropId::Path).unwrap(), ..Default::default() })
        .collect();
    let cb = MemUpdate { files: vec![None, None], password: None, results: Mutex::new(Vec::new()), opens: AtomicU64::new(0) };
    let mut out = Cursor::new(Vec::new());
    h.update(&mut out, &items, &cb).unwrap();
    let h2 = open_mem(out.into_inner()).unwrap();
    assert_eq!(h2.archive_property(PropId::Comment).unwrap(), PropValue::Str("archive comment".into()));
    assert_eq!(prop_str(&h2, 0, PropId::Comment).as_deref(), Some("item comment"));
}

#[test]
fn data_descriptors() {
    let Some(dir) = python_fixtures() else { return };
    let mut h = open_zip(&dir.path().join("dd.zip"));
    let c = prop_str(&h, 0, PropId::Characts).unwrap();
    assert!(c.contains("Descriptor"), "{c}");
    for parallel in [false, true] {
        let (data, r) = extract_all(&mut h, None, parallel);
        assert!(all_ok(&r), "{r:?}");
        assert_eq!(data["stream1.txt"], b"streamed data ".repeat(1000));
        assert_eq!(data["dir/stream2.bin"], (0..=255u8).collect::<Vec<_>>().repeat(300));
    }
    // locals-only mode (ros): FindDescriptor path
    let mut h = try_open_zip(&dir.path().join("dd.zip"), &[("ros".into(), PropValue::Empty)]).unwrap();
    let (data, r) = extract_all(&mut h, None, false);
    assert!(all_ok(&r), "{r:?}");
    assert_eq!(data.len(), 3);
}

/// Replaces `from` by `to` (same length) everywhere in `z`.
fn patch(z: &mut [u8], from: &[u8], to: &[u8]) -> usize {
    assert_eq!(from.len(), to.len());
    let mut n = 0;
    let mut i = 0;
    while i + from.len() <= z.len() {
        if &z[i..i + from.len()] == from {
            z[i..i + from.len()].copy_from_slice(to);
            n += 1;
            i += from.len();
        } else {
            i += 1;
        }
    }
    n
}

#[test]
fn names_utf8_and_code_pages() {
    let files = vec![
        ("plain.txt".to_string(), b"1".to_vec()),
        ("ünïcödé/ファイル.txt".to_string(), b"2".to_vec()),
        ("XXX.txt".to_string(), b"3".to_vec()),
    ];
    let mut z = create_zip(&files, &[("m", PropValue::Str("Copy".into()))], None).unwrap();
    // CP437 bytes for "äöü" without the UTF-8 flag (like old DOS / Windows zips)
    assert_eq!(patch(&mut z, b"XXX.txt", b"\x84\x94\x81.txt"), 2);
    // CRC of name is not stored, so the archive stays valid
    let h = open_mem(z.clone()).unwrap();
    let names: Vec<String> = (0..h.num_items()).map(|i| prop_str(&h, i, PropId::Path).unwrap()).collect();
    assert_eq!(names, vec!["plain.txt", "ünïcödé/ファイル.txt", "äöü.txt"]);
    let c = prop_str(&h, 1, PropId::Characts).unwrap_or_default();
    assert!(c.contains("UTF8"), "{c}");
    // forced code page: cp=866 (Cyrillic DOS) changes the decoding of non-UTF-8 names
    let mut h = ZipHandler::new();
    h.set_open_properties(&[("cp".into(), PropValue::U32(1252))]).unwrap();
    let s: InStreamRef = Arc::new(sz_core::stream::MemInStream::new(z));
    h.open(s, None, &sz_core::NoOpenCallback).unwrap();
    assert_eq!(prop_str(&h, 2, PropId::Path).unwrap(), "\u{201E}\u{201D}\u{81}.txt");
}

#[test]
fn malicious_names_unchanged() {
    let files = vec![
        ("../evil.txt".to_string(), b"1".to_vec()),
        ("/abs/path.txt".to_string(), b"2".to_vec()),
        ("a/../../b.txt".to_string(), b"3".to_vec()),
    ];
    let z = create_zip(&files, &[], None).unwrap();
    let h = open_mem(z).unwrap();
    let names: Vec<String> = (0..h.num_items()).map(|i| prop_str(&h, i, PropId::Path).unwrap()).collect();
    assert_eq!(names, vec!["../evil.txt", "/abs/path.txt", "a/../../b.txt"]);
}

#[test]
fn sfx_stub_and_update() {
    let files = corpus();
    let z = create_zip(&files, &[], None).unwrap();
    let mut stub = vec![0x4Du8, 0x5A];
    stub.extend(std::iter::repeat_n(0x90u8, 5000));
    let mut sfx = stub.clone();
    sfx.extend_from_slice(&z);
    let mut h = open_mem(sfx.clone()).unwrap();
    assert_eq!(h.archive_property(PropId::Offset).unwrap(), PropValue::U64(stub.len() as u64));
    let (_, r) = extract_all(&mut h, None, true);
    assert!(all_ok(&r));
    // update keeps the stub
    let items: Vec<_> = (0..h.num_items())
        .map(|i| sz_core::UpdateItem { index_in_archive: Some(i), name: prop_str(&h, i, PropId::Path).unwrap(), ..Default::default() })
        .collect();
    let cb = MemUpdate { files: vec![None; items.len()], password: None, results: Mutex::new(Vec::new()), opens: AtomicU64::new(0) };
    let mut out = Cursor::new(Vec::new());
    h.update(&mut out, &items, &cb).unwrap();
    let o = out.into_inner();
    assert!(o == sfx, "copy-update of an sfx archive must reproduce it");
}

#[test]
fn damaged_archives_do_not_panic() {
    let files = corpus();
    let z = create_zip(&files, &[], None).unwrap();
    // truncated at many points
    for cut in [10usize, 100, 1000, z.len() / 2, z.len() - 30, z.len() - 1] {
        if let Ok(mut h) = open_mem(z[..cut].to_vec()) {
            let _ = test_all(&mut h, None, false);
            let _ = h.archive_property(PropId::ErrorFlags);
        }
    }
    // flipped bytes
    let mut rng = sz_testutil::Rng::new(5);
    for _ in 0..50 {
        let mut d = z.clone();
        for _ in 0..8 {
            let i = rng.below(d.len() as u64) as usize;
            d[i] ^= 1 << rng.below(8);
        }
        if let Ok(mut h) = open_mem(d) {
            let r = test_all(&mut h, None, true);
            let _ = r;
        }
    }
    // truncated data area: the central directory is missing
    let cut = z.len() / 2;
    let h = open_mem(z[..cut].to_vec());
    if let Ok(h) = h {
        let PropValue::U32(f) = h.archive_property(PropId::ErrorFlags).unwrap() else { panic!() };
        assert!(f != 0);
    }
}

#[test]
fn split_zip_001_parts() {
    // .zip.001 / .002: concatenated parts (7-Zip's Split handler); open over MultiInStream
    let files = corpus();
    let z = create_zip(&files, &[], None).unwrap();
    let parts: Vec<InStreamRef> =
        z.chunks(100_000).map(|c| Arc::new(sz_core::stream::MemInStream::new(c.to_vec())) as InStreamRef).collect();
    let multi: InStreamRef = Arc::new(sz_core::stream::MultiInStream::new(parts).unwrap());
    let mut h = ZipHandler::new();
    h.open(multi, None, &sz_core::NoOpenCallback).unwrap();
    let (data, r) = extract_all(&mut h, None, true);
    assert!(all_ok(&r));
    assert_eq!(data.len(), files.len());
}

#[test]
fn spanned_zip_z01() {
    if !Path::new("/usr/bin/zip").exists() {
        return;
    }
    let dir = scratch_dir("span");
    let src = dir.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    let mut want = Vec::new();
    for i in 0..4 {
        let d = sz_testutil::gen_data(sz_testutil::DataKind::Random, 150_000, i);
        std::fs::write(src.join(format!("r{i}.bin")), &d).unwrap();
        want.push((format!("r{i}.bin"), d));
    }
    let arc = dir.path().join("sp.zip");
    let o = std::process::Command::new("/usr/bin/zip")
        .args(["-q", "-r", "-s", "200k", arc.to_str().unwrap(), "."])
        .current_dir(&src)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(dir.path().join("sp.z01").exists());
    for first in ["sp.zip", "sp.z01"] {
        let mut h = open_zip(&dir.path().join(first));
        assert_eq!(h.archive_property(PropId::IsVolume).unwrap(), PropValue::Bool(true), "{first}");
        let (data, r) = extract_all(&mut h, None, first == "sp.zip");
        assert!(all_ok(&r), "{first}: {r:?}");
        for (n, d) in &want {
            assert!(data.get(n) == Some(d), "{first}: {n}");
        }
    }
    // missing volume is reported
    std::fs::remove_file(dir.path().join("sp.z02")).unwrap();
    let h = open_zip(&dir.path().join("sp.zip"));
    match h.archive_property(PropId::Error).unwrap() {
        PropValue::Str(s) => assert!(s.contains("Missing volume"), "{s}"),
        v => panic!("{v:?}"),
    }
}

/// A reader producing `n` zero bytes.
struct Zeros(u64);
impl Read for Zeros {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let n = (b.len() as u64).min(self.0) as usize;
        b[..n].fill(0);
        self.0 -= n as u64;
        Ok(n)
    }
}

struct ZeroUpdate(u64);
impl sz_core::Progress for ZeroUpdate {}
impl sz_core::UpdateCallback for ZeroUpdate {
    fn get_stream(&self, item: usize) -> sz_core::Result<Option<Box<dyn Read + Send>>> {
        Ok(Some(if item == 0 { Box::new(Zeros(self.0)) } else { Box::new(Cursor::new(b"tail".to_vec())) }))
    }
}

#[test]
fn zip64_large_file() {
    // 4 GiB + 1 MiB of zeros, written by us (parallel Deflate) and checked by 7zz and by us
    let size = (4u64 << 30) + (1 << 20);
    let dir = scratch_dir("z64");
    let p = dir.path().join("big.zip");
    {
        let mut h = ZipHandler::new();
        h.set_properties(&[("x".into(), PropValue::U32(1))]).unwrap();
        let items = vec![new_file_item("zeros.bin", size), new_file_item("tail.txt", 4)];
        let mut f = std::fs::File::create(&p).unwrap();
        h.update(&mut f, &items, &ZeroUpdate(size)).unwrap();
    }
    let mut h = open_zip(&p);
    assert_eq!(h.item_property(0, PropId::Size).unwrap(), PropValue::U64(size));
    assert!(prop_str(&h, 0, PropId::Characts).unwrap().contains("Zip64"));
    let r = test_all(&mut h, None, true);
    assert!(all_ok(&r), "{r:?}");
    if have_7zz() {
        let (ok, out) = sz_testutil::try_7zz(&["t", p.to_str().unwrap()], None);
        assert!(ok && out.contains("Everything is Ok"), "{out}");
    }
}

#[test]
fn zip64_many_entries() {
    let n = 70_000;
    let files: Vec<(String, Vec<u8>)> = (0..n).map(|i| (format!("d{}/{i}", i % 100), vec![(i % 251) as u8])).collect();
    let z = create_zip(&files, &[], None).unwrap();
    let mut h = open_mem(z.clone()).unwrap();
    assert_eq!(h.num_items(), n as u32);
    assert_eq!(h.archive_property(PropId::Bit64).unwrap(), PropValue::Bool(true));
    let r = test_all(&mut h, None, true);
    assert_eq!(r.len(), n);
    assert!(all_ok(&r));
    if have_7zz() {
        let dir = scratch_dir("z64n");
        let p = dir.path().join("many.zip");
        std::fs::write(&p, &z).unwrap();
        let (ok, out) = sz_testutil::try_7zz(&["t", p.to_str().unwrap()], None);
        assert!(ok && out.contains("Everything is Ok"), "{out}");
    }
}

#[test]
fn read_7zz_zip64_large_file() {
    if !have_7zz() {
        return;
    }
    let dir = scratch_dir("z64r");
    let src = dir.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    let size = (4u64 << 30) + 12345;
    std::fs::File::create(src.join("sparse.bin")).unwrap().set_len(size).unwrap();
    let arc = dir.path().join("r.zip");
    sz_testutil::run_7zz(&["a", "-tzip", "-mx=1", arc.to_str().unwrap(), "sparse.bin"], Some(&src));
    let mut h = open_zip(&arc);
    assert_eq!(h.item_property(0, PropId::Size).unwrap(), PropValue::U64(size));
    let r = test_all(&mut h, None, false);
    assert_eq!(r.get(&0), Some(&OpResult::Ok));
}

/// Builds a one-item zip archive with `packed` data stored under `method`.
fn raw_zip(name: &str, method: u16, packed: &[u8], crc: u32, size: u32) -> Vec<u8> {
    let mut z = Vec::new();
    let hdr = |z: &mut Vec<u8>, central: bool| {
        z.extend_from_slice(if central { b"PK\x01\x02" } else { b"PK\x03\x04" });
        if central {
            z.extend_from_slice(&63u16.to_le_bytes());
        }
        z.extend_from_slice(&63u16.to_le_bytes()); // version needed
        z.extend_from_slice(&0u16.to_le_bytes()); // flags
        z.extend_from_slice(&method.to_le_bytes());
        z.extend_from_slice(&0x5A21_6B00u32.to_le_bytes()); // dos time
        z.extend_from_slice(&crc.to_le_bytes());
        z.extend_from_slice(&(packed.len() as u32).to_le_bytes());
        z.extend_from_slice(&size.to_le_bytes());
        z.extend_from_slice(&(name.len() as u16).to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes()); // extra
        if central {
            z.extend_from_slice(&[0u8; 8]); // comment, disk, internal attr
            z.extend_from_slice(&0u32.to_le_bytes()); // external attr
            z.extend_from_slice(&0u32.to_le_bytes()); // local header offset
        }
        z.extend_from_slice(name.as_bytes());
    };
    hdr(&mut z, false);
    z.extend_from_slice(packed);
    let cd = z.len();
    hdr(&mut z, true);
    let cd_size = z.len() - cd;
    z.extend_from_slice(b"PK\x05\x06");
    z.extend_from_slice(&[0u8; 4]);
    z.extend_from_slice(&1u16.to_le_bytes());
    z.extend_from_slice(&1u16.to_le_bytes());
    z.extend_from_slice(&(cd_size as u32).to_le_bytes());
    z.extend_from_slice(&(cd as u32).to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z
}

fn tool_compress(tool: &str, args: &[&str], data: &[u8]) -> Option<Vec<u8>> {
    if !Path::new(tool).exists() {
        eprintln!("note: {tool} missing, skipping");
        return None;
    }
    let dir = scratch_dir("tool");
    let i = dir.path().join("in");
    let o = dir.path().join("out");
    std::fs::write(&i, data).unwrap();
    let mut a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    for s in a.iter_mut() {
        *s = s.replace("{in}", i.to_str().unwrap()).replace("{out}", o.to_str().unwrap());
    }
    let st = std::process::Command::new(tool).args(&a).output().unwrap();
    assert!(st.status.success(), "{tool}: {}", String::from_utf8_lossy(&st.stderr));
    Some(std::fs::read(&o).unwrap())
}

fn check_raw_method(method: u16, packed: Vec<u8>, data: &[u8], name: &str) {
    let crc = sz_hash::crc32_update(0, data);
    let z = raw_zip("f.txt", method, &packed, crc, data.len() as u32);
    let mut h = open_mem(z).unwrap();
    let m = prop_str(&h, 0, PropId::Method).unwrap();
    assert!(m.starts_with(name), "{m}");
    let (out, r) = extract_all(&mut h, None, false);
    assert!(all_ok(&r), "{name}: {r:?}");
    assert!(out["f.txt"] == data, "{name}: data differs");
    // damaged stream: error, not a panic
    let mut bad = packed.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 0x55;
    let z = raw_zip("f.txt", method, &bad, crc, data.len() as u32);
    let mut h = open_mem(z).unwrap();
    let r = test_all(&mut h, None, false);
    assert!(r[&0] != OpResult::Ok, "{name}: damaged data accepted");
}

#[test]
fn read_xz_zstd_lzfse_methods() {
    let data = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 300_000, 21);
    if have_7zz() {
        let dir = scratch_dir("xz");
        let arc = make_7zz_zip(dir.path(), &[("x.bin".to_string(), data.clone())], &["-mm=XZ"]);
        let mut h = open_zip(&arc);
        let m = prop_str(&h, 0, PropId::Method).unwrap();
        assert_eq!(m, "xz");
        for par in [false, true] {
            let (out, r) = extract_all(&mut h, None, par);
            assert!(all_ok(&r), "{r:?}");
            assert!(out["x.bin"] == data);
        }
    }
    if let Some(p) = tool_compress("/opt/homebrew/bin/zstd", &["-q", "-f", "-3", "{in}", "-o", "{out}"], &data) {
        check_raw_method(93, p, &data, "zstd");
    }
    if let Some(p) = tool_compress("/usr/bin/compression_tool", &["-encode", "-a", "lzfse", "-i", "{in}", "-o", "{out}"], &data) {
        check_raw_method(99, p, &data, "LZFSE");
    }
}

#[path = "names_common/mod.rs"]
mod names;

/// Stored zip with raw name bytes, general-purpose flags `flag`, Unix host, and an archive
/// comment.
fn zip_with_names(names: &[&[u8]], flag: u16, comment: &[u8]) -> Vec<u8> {
    let (mut loc, mut cen) = (Vec::new(), Vec::new());
    for n in names {
        let d = b"hi";
        let crc = sz_hash::crc32_update(0, d);
        let off = loc.len() as u32;
        loc.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        for v in [20u16, flag, 0, 0, 0x21] {
            loc.extend_from_slice(&v.to_le_bytes());
        }
        for v in [crc, 2, 2] {
            loc.extend_from_slice(&v.to_le_bytes());
        }
        loc.extend_from_slice(&(n.len() as u16).to_le_bytes());
        loc.extend_from_slice(&0u16.to_le_bytes());
        loc.extend_from_slice(n);
        loc.extend_from_slice(d);
        cen.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        for v in [0x31Eu16, 20, flag, 0, 0, 0x21] {
            cen.extend_from_slice(&v.to_le_bytes());
        }
        for v in [crc, 2, 2] {
            cen.extend_from_slice(&v.to_le_bytes());
        }
        for v in [n.len() as u16, 0, 0, 0, 0] {
            cen.extend_from_slice(&v.to_le_bytes());
        }
        cen.extend_from_slice(&(0o100644u32 << 16).to_le_bytes());
        cen.extend_from_slice(&off.to_le_bytes());
        cen.extend_from_slice(n);
    }
    let mut z = loc.clone();
    z.extend_from_slice(&cen);
    z.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    for v in [0u16, 0, names.len() as u16, names.len() as u16] {
        z.extend_from_slice(&v.to_le_bytes());
    }
    z.extend_from_slice(&(cen.len() as u32).to_le_bytes());
    z.extend_from_slice(&(loc.len() as u32).to_le_bytes());
    z.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    z.extend_from_slice(comment);
    z
}

/// Names flagged UTF-8 (bit 11) with invalid bytes, and an archive comment with invalid bytes:
/// ConvertUTF8ToUnicode / MultiByteToUnicodeString(CP_ACP) give U+EF00 + byte, as with 7zz.
#[test]
fn invalid_utf8_names() {
    let names: [&[u8]; 4] = [b"caf\xE9.txt", b"ok\xE2\x82.txt", b"\xED\xA0\x80s.txt", b"good\xC3\xA9.txt"];
    let z = zip_with_names(&names, 0x800, b"caf\xE9 good\xC3\xA9 ok\xE2\x82");
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("names.zip");
    std::fs::write(&p, &z).unwrap();
    let h = names::open(Box::new(ZipHandler::new()), &p);
    names::check_against_7zz(
        h.as_ref(),
        &p,
        "zip",
        &["caf\u{EFE9}.txt", "ok\u{EFE2}\u{EF82}.txt", "\u{EFED}\u{EFA0}\u{EF80}s.txt", "good\u{E9}.txt"],
    );
    let want = "caf\u{EFE9} good\u{E9} ok\u{EFE2}\u{EF82}";
    assert_eq!(h.archive_property(PropId::Comment).unwrap(), PropValue::Str(want.into()));
    if sz_testutil::reference_7zz().is_some() {
        let out = sz_testutil::run_7zz(&["l", "-slt", "-tzip", p.to_str().unwrap()], None);
        let arc = &out[..out.find("\n----------\n").unwrap()];
        assert!(arc.contains(&format!("\nComment = {want}\n")), "{arc}");
    }
}
