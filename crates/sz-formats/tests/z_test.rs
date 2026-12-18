//! .Z: files made by macOS `compress` (-b 9..16), listing vs `7zz l -slt`, extraction,
//! corrupt data, nested tar via `item_stream`.

#[path = "tar_common/mod.rs"]
mod common;

use common::*;
use sz_core::{InArchive, OpResult, PropId, PropValue};
use sz_formats::z::ZHandler;

fn zh() -> Box<dyn InArchive> {
    Box::new(ZHandler::new())
}

#[test]
fn read_compress_files() {
    if !have_7zz() || !have_tool("compress") {
        return;
    }
    let t = tmpdir();
    let data = sz_testutil::gen_data(sz_testutil::DataKind::Text, 1_200_000, 41);
    std::fs::write(t.path().join("f.txt"), &data).unwrap();
    for bits in [9, 12, 16] {
        sh(t.path(), &format!("compress -b {bits} -c f.txt > b{bits}.Z"));
        let p = t.path().join(format!("b{bits}.Z"));
        let mut h = open_path(zh(), &p).unwrap();
        let (arc, items) = slt(&p, &[]);
        let d = compare_items(h.as_ref(), &items, &[PropId::Path]);
        assert!(d.is_empty(), "{bits}: {}", d.join("\n"));
        assert_eq!(arc.get("Type").map(String::as_str), Some("Z"));
        let (out, r) = extract_all(h.as_mut(), false);
        assert_eq!(r[&0], OpResult::Ok);
        assert!(out[&0] == data, "bits {bits}");
        assert_eq!(h.archive_property(PropId::PhySizeCantBeDetected).unwrap(), PropValue::Bool(true));
    }
    // corrupt: cut inside the header-check window keeps the signature; mangle the codes
    let mut bad = std::fs::read(t.path().join("b16.Z")).unwrap();
    for b in bad[200..400].iter_mut() {
        *b = 0xFF;
    }
    let p = t.path().join("bad.Z");
    std::fs::write(&p, &bad).unwrap();
    let mut h = open_path(zh(), &p).unwrap();
    let r = test_all(h.as_mut());
    let (ok, _) = sz_testutil::try_7zz(&["t", p.to_str().unwrap()], None);
    assert_eq!(r[&0] == OpResult::Ok, ok);
    assert!(open_mem(zh(), b"\x1f\x9d\x00xx".to_vec(), None).is_err());
}

#[test]
fn nested_tar_via_item_stream() {
    if !have_tool("compress") || !have_tool("tar") {
        return;
    }
    let t = tmpdir();
    std::fs::create_dir_all(t.path().join("src/d")).unwrap();
    std::fs::write(t.path().join("src/d/a.txt"), b"nested Z").unwrap();
    sh(t.path(), "tar -cf x.tar -C src d && compress -c x.tar > x.taz");
    let mut h = open_path(zh(), &t.path().join("x.taz")).unwrap();
    let s = h.item_stream(0).unwrap().unwrap();
    let mut tar: Box<dyn InArchive> = Box::new(sz_formats::tar::TarHandler::new());
    tar.open(s, None, &sz_core::NoOpenCallback).unwrap();
    let (d, r) = extract_all(tar.as_mut(), false);
    assert!(all_ok(&r));
    let i = (0..tar.num_items()).find(|&i| prop_str(tar.as_ref(), i, PropId::Path).unwrap() == "d/a.txt").unwrap();
    assert_eq!(d[&i], b"nested Z");
}
