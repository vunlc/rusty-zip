//! bzip2: reading files made by `bzip2` and `7zz -tbzip2` (incl. multi-stream), listing vs
//! `7zz l -slt`, error cases vs `7zz t`, writing (byte identity with `7zz a -tbzip2`, any
//! thread count), nested tar via `item_stream`.

#[path = "tar_common/mod.rs"]
mod common;

use common::*;
use std::io::Cursor;
use std::path::Path;
use sz_core::{InArchive, OpResult, OutArchive, PropId, PropValue};
use sz_formats::bz2::Bz2Handler;

fn bz2() -> Box<dyn InArchive> {
    Box::new(Bz2Handler::new())
}

fn set_mt(h: &mut Box<dyn InArchive>, mt: u32) {
    h.set_open_properties(&[("mt".to_string(), PropValue::U32(mt))]).unwrap();
}

fn check(path: &Path, expect: &[u8]) {
    for mt in [1, 4] {
        let mut h = bz2();
        set_mt(&mut h, mt);
        let mut h = open_path(h, path).unwrap();
        let (_, items) = slt(path, &[]);
        let d = compare_items(h.as_ref(), &items, &[PropId::Path]);
        assert!(d.is_empty(), "{}: {}", path.display(), d.join("\n"));
        let (data, res) = extract_all(h.as_mut(), false);
        assert_eq!(res[&0], OpResult::Ok, "{}", path.display());
        assert!(data[&0] == expect, "{} mt={mt}", path.display());
        let len = std::fs::metadata(path).unwrap().len();
        assert_eq!(h.archive_property(PropId::PhySize).unwrap(), PropValue::U64(len));
        assert_eq!(h.item_property(0, PropId::Size).unwrap(), PropValue::U64(expect.len() as u64));
    }
}

#[test]
fn read_bzip2_and_7zz_files() {
    if !have_7zz() || !have_tool("bzip2") {
        return;
    }
    let t = tmpdir();
    let data = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 3_000_000, 21);
    std::fs::write(t.path().join("f.bin"), &data).unwrap();
    let z = sz_testutil::reference_7zz().unwrap();
    let z = z.to_str().unwrap();
    sh(t.path(), "bzip2 -9 -c f.bin > b9.bz2");
    sh(t.path(), "bzip2 -1 -c f.bin > b1.bz2");
    sh(t.path(), &format!("{z} a -tbzip2 -mx9 -mmt=4 z9.bz2 f.bin > /dev/null"));
    for n in ["b9.bz2", "b1.bz2", "z9.bz2"] {
        check(&t.path().join(n), &data);
    }
    sh(t.path(), "cat b9.bz2 b1.bz2 > multi.bz2");
    let mut both = data.clone();
    both.extend_from_slice(&data);
    check(&t.path().join("multi.bz2"), &both);
    let mut h = open_path(bz2(), &t.path().join("multi.bz2")).unwrap();
    assert!(all_ok(&test_all(h.as_mut())));
    assert_eq!(h.archive_property(PropId::NumStreams).unwrap(), PropValue::U64(2));
    assert!(matches!(h.archive_property(PropId::NumBlocks).unwrap(), PropValue::U64(n) if n >= 6));

    let b9 = std::fs::read(t.path().join("b9.bz2")).unwrap();
    let mut trunc = b9.clone();
    trunc.truncate(b9.len() / 2);
    let mut junk = b9.clone();
    junk.extend_from_slice(b"junk after the end");
    let mut bad = b9.clone();
    bad[b9.len() / 2] ^= 0x10;
    for (name, d, want) in [
        ("trunc.bz2", trunc, &[OpResult::UnexpectedEnd][..]),
        ("junk.bz2", junk, &[OpResult::DataAfterEnd][..]),
        ("bad.bz2", bad, &[OpResult::CrcError, OpResult::DataError][..]),
    ] {
        let p = t.path().join(name);
        std::fs::write(&p, &d).unwrap();
        for mt in [1, 4] {
            let mut h = bz2();
            set_mt(&mut h, mt);
            let mut h = open_path(h, &p).unwrap();
            let r = test_all(h.as_mut());
            assert!(want.contains(&r[&0]), "{name} mt={mt}: {:?}", r[&0]);
        }
        let (ok, out) = sz_testutil::try_7zz(&["t", p.to_str().unwrap()], None);
        assert!(!ok || name == "junk.bz2", "{name}: {out}");
    }
    assert!(open_mem(bz2(), b"BZh9 not really".to_vec(), None).is_err());
}

fn write_bz2(props: &[(&str, PropValue)], data: &[u8]) -> Vec<u8> {
    let mut h = Bz2Handler::new();
    let props: Vec<(String, PropValue)> = props.iter().map(|(n, v)| (n.to_string(), v.clone())).collect();
    h.set_properties(&props).unwrap();
    let items = vec![new_file("f.txt", data.len() as u64, fixed_time(), None)];
    let mut out = Cursor::new(Vec::new());
    h.update(&mut out, &items, &MemUpdate::new(vec![Some(data.to_vec())])).unwrap();
    out.into_inner()
}

#[test]
fn write_identical_to_7zz() {
    if !have_7zz() {
        return;
    }
    let t = tmpdir();
    let data = sz_testutil::gen_data(sz_testutil::DataKind::Text, 2_500_000, 5);
    std::fs::write(t.path().join("f.txt"), &data).unwrap();
    for (x, mt) in [(1u32, 1u32), (5, 1), (9, 4)] {
        let name = format!("x{x}.bz2");
        sz_testutil::run_7zz(&["a", "-tbzip2", &format!("-mmt={mt}"), &format!("-mx{x}"), &name, "f.txt"], Some(t.path()));
        let want = std::fs::read(t.path().join(&name)).unwrap();
        let ours = write_bz2(&[("mt", PropValue::U32(mt)), ("x", PropValue::U32(x))], &data);
        assert!(ours == want, "-mx{x} -mmt{mt}: {} vs {} bytes", ours.len(), want.len());
        let ours8 = write_bz2(&[("mt", PropValue::U32(8)), ("x", PropValue::U32(x))], &data);
        assert!(ours8 == want, "-mx{x} mt8");
    }
    let ours = write_bz2(&[("mt", PropValue::U32(4))], &data);
    let p = t.path().join("ours.bz2");
    std::fs::write(&p, &ours).unwrap();
    let out = sz_testutil::run_7zz(&["t", p.to_str().unwrap()], None);
    assert!(out.contains("Everything is Ok"), "{out}");
    if have_tool("bzip2") {
        sh(t.path(), "bzip2 -t ours.bz2");
    }
}

#[test]
fn nested_tar_via_item_stream() {
    if !have_tool("tar") {
        return;
    }
    let t = tmpdir();
    std::fs::create_dir_all(t.path().join("src/d")).unwrap();
    std::fs::write(t.path().join("src/d/a.txt"), b"nested bz2").unwrap();
    sh(t.path(), "tar -cjf x.tbz -C src d");
    let mut h = open_path(bz2(), &t.path().join("x.tbz")).unwrap();
    let s = h.item_stream(0).unwrap().unwrap();
    let mut tar: Box<dyn InArchive> = Box::new(sz_formats::tar::TarHandler::new());
    tar.open(s, None, &sz_core::NoOpenCallback).unwrap();
    let (d, r) = extract_all(tar.as_mut(), false);
    assert!(all_ok(&r));
    let i = (0..tar.num_items()).find(|&i| prop_str(tar.as_ref(), i, PropId::Path).unwrap() == "d/a.txt").unwrap();
    assert_eq!(d[&i], b"nested bz2");
}
