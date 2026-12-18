//! ar / a / lib / deb: BSD archives made by macOS `ar` (long names, duplicate names,
//! `__.SYMDEF` static libraries), crafted GNU archives ("/" symbol table + "//" long names) and
//! Debian packages; listing vs `7zz l -slt`, data vs `7zz x`.

#[path = "tar_common/mod.rs"]
mod common;

use common::*;
use std::path::Path;
use sz_core::{InArchive, PropId, PropValue};
use sz_formats::ar::ArHandler;

fn ar() -> Box<dyn InArchive> {
    Box::new(ArHandler::new())
}

/// Lists, extracts and compares everything with 7zz. Returns the handler.
fn check(path: &Path) -> Box<dyn InArchive> {
    let mut h = open_path(ar(), path).unwrap();
    // -tAr: without it 7zz follows MainSubfile of .deb into data.tar.*
    let (arc, items) = slt(path, &["-tAr"]);
    let d = compare_items(h.as_ref(), &items, &[]);
    assert!(d.is_empty(), "{}: {}", path.display(), d.join("\n"));
    let d = compare_arc(h.as_ref(), &arc, &[PropId::SubType, PropId::PhySize, PropId::Warning]);
    assert!(d.is_empty(), "{}: {}", path.display(), d.join("\n"));
    let (data, res) = extract_all(h.as_mut(), false);
    assert!(all_ok(&res), "{res:?}");
    let dir = path.with_extension("x");
    sz_testutil::run_7zz(&["x", "-tAr", "-y", &format!("-o{}", dir.display()), path.to_str().unwrap()], None);
    let paths: Vec<String> = (0..h.num_items()).map(|i| prop_str(h.as_ref(), i, PropId::Path).unwrap()).collect();
    for i in 0..h.num_items() {
        let p = paths[i as usize].clone();
        if paths[i as usize + 1..].contains(&p) {
            continue; // 7zz -y keeps the last of same-named items
        }
        let theirs = std::fs::read(dir.join(&p)).unwrap_or_else(|e| panic!("{}: {p}: {e}", path.display()));
        assert!(theirs == data.get(&i).cloned().unwrap_or_default(), "{}: {p}", path.display());
    }
    assert!(all_ok(&test_all(h.as_mut())));
    h
}

fn gnu_header(name: &str, size: usize) -> Vec<u8> {
    let h = format!("{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n", 1_700_000_000u32, 0, 0, "100644");
    assert_eq!(h.len(), 60);
    h.into_bytes()
}

fn push_member(a: &mut Vec<u8>, name: &str, data: &[u8]) -> u32 {
    let off = a.len() as u32;
    a.extend_from_slice(&gnu_header(name, data.len()));
    a.extend_from_slice(data);
    if data.len() & 1 != 0 {
        a.push(b'\n');
    }
    off
}

#[test]
fn bsd_ar_and_static_lib() {
    if !have_7zz() || !have_tool("ar") {
        return;
    }
    let t = tmpdir();
    std::fs::write(t.path().join("short.txt"), b"short\n").unwrap();
    std::fs::write(t.path().join("a very long member name.txt"), sz_testutil::gen_data(sz_testutil::DataKind::Text, 5001, 1)).unwrap();
    std::fs::create_dir_all(t.path().join("d2")).unwrap();
    std::fs::write(t.path().join("d2/short.txt"), b"second short with the same name").unwrap();
    // -S: no symbol table (ranlib rejects non-Mach-O members)
    sh(t.path(), "ar -rcS plain.a short.txt 'a very long member name.txt' && ar -qS plain.a d2/short.txt");
    let h = check(&t.path().join("plain.a"));
    assert_eq!(h.archive_property(PropId::SubType).unwrap(), PropValue::Str("ar:BSD".into()));
    let paths: Vec<_> = (0..h.num_items()).map(|i| prop_str(h.as_ref(), i, PropId::Path).unwrap()).collect();
    // duplicate names get "N." prefixes only when adjacent (ChangeDuplicateNames)
    assert_eq!(paths, ["short.txt", "a very long member name.txt", "short.txt"]);

    if have_tool("cc") {
        std::fs::write(t.path().join("f1.c"), "int func_one(void) { return 1; }\nint data_one = 5;\n").unwrap();
        std::fs::write(t.path().join("f2.c"), "int func_two(int x) { return x * 2; }\n").unwrap();
        sh(t.path(), "cc -c f1.c f2.c && ar -rcs libx.a f1.o f2.o");
        let h = check(&t.path().join("libx.a"));
        assert_eq!(h.archive_property(PropId::SubType).unwrap(), PropValue::Str("a:BSD".into()));
        assert_eq!(prop_str(h.as_ref(), 0, PropId::Path).as_deref(), Some("1.txt"));
    }
}

#[test]
fn gnu_ar_with_symbols_and_long_names() {
    if !have_7zz() {
        return;
    }
    let t = tmpdir();
    let long_names = b"a_rather_long_object_name.o/\nanother_long_object_file.o/\n".to_vec();
    let o1 = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 777, 2);
    let o2 = b"tiny".to_vec();
    let o3 = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 1000, 3);
    // symbol table needs member offsets: compute the layout first
    let syms: [(&str, usize); 3] = [("sym_alpha", 0), ("sym_beta", 1), ("sym_gamma", 2)];
    let mut names = Vec::new();
    for (s, _) in syms {
        names.extend_from_slice(s.as_bytes());
        names.push(0);
    }
    let symtab_len = 4 + 4 * syms.len() + names.len();
    let mut pos = 8 + 60 + symtab_len + (symtab_len & 1);
    pos += 60 + long_names.len() + (long_names.len() & 1);
    let mut offs = Vec::new();
    for d in [&o1, &o2, &o3] {
        offs.push(pos as u32);
        pos += 60 + d.len() + (d.len() & 1);
    }
    let mut symtab = (syms.len() as u32).to_be_bytes().to_vec();
    for (_, m) in syms {
        symtab.extend_from_slice(&offs[m].to_be_bytes());
    }
    symtab.extend_from_slice(&names);

    let mut a = b"!<arch>\n".to_vec();
    push_member(&mut a, "/", &symtab);
    push_member(&mut a, "//", &long_names);
    assert_eq!(push_member(&mut a, "/0", &o1), offs[0]);
    assert_eq!(push_member(&mut a, "short.o/", &o2), offs[1]);
    assert_eq!(push_member(&mut a, "/29", &o3), offs[2]);
    let p = t.path().join("gnu.a");
    std::fs::write(&p, &a).unwrap();
    let h = check(&p);
    assert_eq!(h.archive_property(PropId::SubType).unwrap(), PropValue::Str("a".into()));
    let paths: Vec<_> = (0..h.num_items()).map(|i| prop_str(h.as_ref(), i, PropId::Path).unwrap()).collect();
    assert_eq!(paths, ["1.txt", "a_rather_long_object_name.o", "short.o", "another_long_object_file.o"]);
}

#[test]
fn deb_package() {
    if !have_7zz() || !have_tool("tar") {
        return;
    }
    let t = tmpdir();
    std::fs::create_dir_all(t.path().join("root/usr/bin")).unwrap();
    std::fs::write(t.path().join("root/usr/bin/tool"), b"#!/bin/sh\necho hi\n").unwrap();
    std::fs::write(t.path().join("control"), b"Package: x\nVersion: 1\n").unwrap();
    sh(t.path(), "tar -czf control.tar.gz control && tar -czf data.tar.gz -C root usr");
    // dpkg-deb layout: GNU-style ar with debian-binary first (macOS ar would add __.SYMDEF)
    let mut a = b"!<arch>\n".to_vec();
    push_member(&mut a, "debian-binary", b"2.0\n");
    push_member(&mut a, "control.tar.gz", &std::fs::read(t.path().join("control.tar.gz")).unwrap());
    push_member(&mut a, "data.tar.gz", &std::fs::read(t.path().join("data.tar.gz")).unwrap());
    std::fs::write(t.path().join("x.deb"), &a).unwrap();
    let mut h = check(&t.path().join("x.deb"));
    assert_eq!(h.archive_property(PropId::SubType).unwrap(), PropValue::Str("deb".into()));
    assert_eq!(h.archive_property(PropId::MainSubfile).unwrap(), PropValue::U32(1));
    assert_eq!(h.archive_property(PropId::IsNotArcType).unwrap(), PropValue::Empty);
    // the data.tar.gz member opens as gzip through item_stream
    let s = h.item_stream(1).unwrap().unwrap();
    let mut gz: Box<dyn InArchive> = Box::new(sz_formats::gz::GzHandler::new());
    gz.open(s, None, &sz_core::NoOpenCallback).unwrap();
    let (_, r) = extract_all(gz.as_mut(), false);
    assert!(all_ok(&r));
}

#[path = "names_common/mod.rs"]
mod names;

/// GNU ar names with invalid UTF-8 ('/'-terminated, 16-byte field): U+EF00 + byte, as with 7zz.
#[test]
fn invalid_utf8_names() {
    let mut a = b"!<arch>\n".to_vec();
    for n in [&b"caf\xE9.txt/"[..], b"ok\xE2\x82.t/", b"good\xC3\xA9.t/"] {
        let d = b"hi\n";
        let mut h = Vec::new();
        h.extend_from_slice(n);
        h.resize(16, b' ');
        for (v, w) in [("0", 12), ("0", 6), ("0", 6), ("100644", 8), ("3", 10)] {
            h.extend_from_slice(v.as_bytes());
            h.resize(h.len() + w - v.len(), b' ');
        }
        h.extend_from_slice(b"`\n");
        assert_eq!(h.len(), 60);
        a.extend(h);
        a.extend_from_slice(d);
        a.push(b'\n');
    }
    let dir = tmpdir();
    let p = dir.path().join("names.a");
    std::fs::write(&p, &a).unwrap();
    let h = names::open(Box::new(ArHandler::new()), &p);
    names::check_against_7zz(h.as_ref(), &p, "ar", &["caf\u{EFE9}.txt", "ok\u{EFE2}\u{EF82}.t", "good\u{E9}.t"]);
}
