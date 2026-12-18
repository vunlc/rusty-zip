//! cpio: archives written by bsdcpio (odc, newc, bin LE) plus crafted "new CRC" (070702) and
//! binary big-endian variants; listing vs `7zz l -slt`, data vs the source tree, hard links,
//! symlinks, CRC errors.

#[path = "tar_common/mod.rs"]
mod common;

use common::*;
use std::collections::BTreeMap;
use std::path::Path;
use sz_core::{InArchive, OpResult, PropId, PropValue};
use sz_formats::cpio::CpioHandler;

fn cpio() -> Box<dyn InArchive> {
    Box::new(CpioHandler::new())
}

fn make_tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    std::fs::create_dir_all(root.join("d/sub")).unwrap();
    for (n, d) in [
        ("d/a.txt", b"hello cpio\n".to_vec()),
        ("d/empty", Vec::new()),
        ("d/sub/big.bin", sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 300_001, 51)),
        ("d/sub/odd", b"abc".to_vec()),
    ] {
        std::fs::write(root.join(n), &d).unwrap();
        files.insert(n.to_string(), d);
    }
    std::fs::hard_link(root.join("d/a.txt"), root.join("d/hard.txt")).unwrap();
    files.insert("d/hard.txt".into(), b"hello cpio\n".to_vec());
    std::os::unix::fs::symlink("a.txt", root.join("d/sym")).unwrap();
    files
}

/// Walks a newc archive and rewrites it as the "new CRC" (070702) variant.
fn newc_to_crc(a: &mut [u8]) {
    let hex = |p: &[u8]| u32::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap() as usize;
    let mut pos = 0;
    while pos + 110 <= a.len() && &a[pos..pos + 6] == b"070701" {
        let h = pos;
        let size = hex(&a[h + 6 + 6 * 8..h + 6 + 7 * 8]);
        let name_size = hex(&a[h + 6 + 11 * 8..h + 6 + 12 * 8]);
        let data = (h + 110 + name_size + 3) & !3;
        let trailer = &a[h + 110..h + 110 + name_size - 1] == b"TRAILER!!!";
        let sum: u32 = a[data..data + size].iter().map(|&b| b as u32).fold(0, u32::wrapping_add);
        a[h + 5] = b'2';
        a[h + 6 + 12 * 8..h + 6 + 13 * 8].copy_from_slice(format!("{sum:08X}").as_bytes());
        if trailer {
            break;
        }
        pos = (data + size + 3) & !3;
    }
}

/// Walks a binary LE archive and byte-swaps the 16-bit header fields (binary BE variant).
fn bin_le_to_be(a: &mut [u8]) {
    let mut pos = 0;
    while pos + 26 <= a.len() && a[pos] == 0xC7 && a[pos + 1] == 0x71 {
        let h = pos;
        let g16 = |o: usize| u16::from_le_bytes([a[h + o], a[h + o + 1]]) as usize;
        let name_size = g16(20);
        let size = (g16(22) << 16) + g16(24);
        let trailer = &a[h + 26..h + 26 + name_size - 1] == b"TRAILER!!!";
        for i in (0..26).step_by(2) {
            a.swap(h + i, h + i + 1);
        }
        if trailer {
            break;
        }
        let data = (h + 26 + name_size + 1) & !1;
        pos = (data + size + 1) & !1;
    }
}

fn check(path: &Path, files: &BTreeMap<String, Vec<u8>>, sub_type: &str) {
    let mut h = open_path(cpio(), path).unwrap();
    let (arc, items) = slt(path, &[]);
    let d = compare_items(h.as_ref(), &items, &[]);
    assert!(d.is_empty(), "{}: {}", path.display(), d.join("\n"));
    assert!(prop_str(h.as_ref(), 0, PropId::Path).is_some());
    assert_eq!(h.archive_property(PropId::SubType).unwrap(), PropValue::Str(sub_type.into()));
    if let Some(s) = arc.get("Physical Size") {
        assert_eq!(h.archive_property(PropId::PhySize).unwrap(), PropValue::U64(s.parse().unwrap()), "{}", path.display());
    }
    let (data, res) = extract_all(h.as_mut(), false);
    assert!(all_ok(&res), "{}: {res:?}", path.display());
    let mut seen = 0;
    for i in 0..h.num_items() {
        let p = prop_str(h.as_ref(), i, PropId::Path).unwrap();
        let p = p.trim_start_matches("./");
        if let Some(want) = files.get(p) {
            assert!(data.get(&i).map(Vec::as_slice).unwrap_or(&[]) == &want[..], "{}: {p}", path.display());
            seen += 1;
        }
        if p == "d/sym" {
            assert_eq!(prop_str(h.as_ref(), i, PropId::SymLink).as_deref(), Some("a.txt"));
        }
    }
    assert_eq!(seen, files.len(), "{}", path.display());
    assert!(all_ok(&test_all(h.as_mut())));
}

#[test]
fn read_all_variants() {
    if !have_7zz() || !have_tool("cpio") {
        return;
    }
    let t = tmpdir();
    let files = make_tree(&t.path().join("src"));
    for (f, ty) in [("odc", "Portable ASCII"), ("newc", "New ASCII"), ("bin", "Binary LE")] {
        sh(&t.path().join("src"), &format!("find d | cpio -o -H {f} > ../{f}.cpio 2>/dev/null"));
        check(&t.path().join(format!("{f}.cpio")), &files, ty);
    }
    let mut crc = std::fs::read(t.path().join("newc.cpio")).unwrap();
    newc_to_crc(&mut crc);
    std::fs::write(t.path().join("crc.cpio"), &crc).unwrap();
    check(&t.path().join("crc.cpio"), &files, "New CRC");

    let mut be = std::fs::read(t.path().join("bin.cpio")).unwrap();
    bin_le_to_be(&mut be);
    std::fs::write(t.path().join("be.cpio"), &be).unwrap();
    check(&t.path().join("be.cpio"), &files, "Binary BE");

    // checksum error in the CRC variant
    let mut h = open_path(cpio(), &t.path().join("crc.cpio")).unwrap();
    let big = (0..h.num_items()).find(|&i| prop_str(h.as_ref(), i, PropId::Path).unwrap() == "d/sub/big.bin").unwrap();
    let off = match h.item_property(big, PropId::Offset).unwrap() {
        PropValue::U64(o) => o as usize,
        v => panic!("{v:?}"),
    };
    crc[off + 1000] ^= 0x55;
    let p = t.path().join("crcbad.cpio");
    std::fs::write(&p, &crc).unwrap();
    h = open_path(cpio(), &p).unwrap();
    let r = test_all(h.as_mut());
    assert_eq!(r[&big], OpResult::CrcError);
    let (ok, _) = sz_testutil::try_7zz(&["t", p.to_str().unwrap()], None);
    assert!(!ok);

    // truncated archive: items before the cut are still listed (UnexpectedEnd)
    let newc = std::fs::read(t.path().join("newc.cpio")).unwrap();
    let h = open_mem(cpio(), newc[..newc.len() - 600].to_vec(), None).unwrap();
    assert!(h.num_items() > 0);
    assert!(open_mem(cpio(), b"0707010000 garbage".to_vec(), None).is_err());
}

#[path = "names_common/mod.rs"]
mod names;

/// newc ("070701") entry.
fn newc_entry(name: &[u8], data: &[u8], mode: u32, ino: u32) -> Vec<u8> {
    let mut r = b"070701".to_vec();
    for v in [ino, mode, 0, 0, 1, 0, data.len() as u32, 0, 0, 0, 0, name.len() as u32 + 1, 0] {
        r.extend_from_slice(format!("{v:08X}").as_bytes());
    }
    r.extend_from_slice(name);
    r.push(0);
    while !r.len().is_multiple_of(4) {
        r.push(0);
    }
    r.extend_from_slice(data);
    while !r.len().is_multiple_of(4) {
        r.push(0);
    }
    r
}

/// Names with invalid UTF-8 become U+EF00 + byte, as with 7zz (MultiByteToUnicodeString on
/// macOS = ConvertUTF8ToUnicode), in the listing and in the extracted names.
#[test]
fn invalid_utf8_names() {
    let mut a = Vec::new();
    let names: [&[u8]; 4] = [b"caf\xE9.txt", b"ok\xE2\x82.txt", b"\xED\xA0\x80s.txt", b"good\xC3\xA9.txt"];
    for (i, n) in names.iter().enumerate() {
        a.extend(newc_entry(n, b"hi\n", 0o100644, i as u32 + 1));
    }
    a.extend(newc_entry(b"TRAILER!!!", b"", 0, 0));
    a.resize(a.len().next_multiple_of(512), 0);
    let dir = tmpdir();
    let p = dir.path().join("names.cpio");
    std::fs::write(&p, &a).unwrap();
    let h = names::open(Box::new(CpioHandler::new()), &p);
    names::check_against_7zz(
        h.as_ref(),
        &p,
        "cpio",
        &["caf\u{EFE9}.txt", "ok\u{EFE2}\u{EF82}.txt", "\u{EFED}\u{EFA0}\u{EF80}s.txt", "good\u{E9}.txt"],
    );
}
