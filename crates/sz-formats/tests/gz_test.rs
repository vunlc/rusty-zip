//! gzip: reading files made by `gzip` and `7zz -tgzip` (listing vs `7zz l -slt`, data vs the
//! original), error cases, writing (byte identity with `7zz a -tgzip -mmt=1`, parallel
//! compression validated by `gzip -t` / `7zz t`), nested tar via `item_stream`.

#[path = "tar_common/mod.rs"]
mod common;

use common::*;
use std::io::Cursor;
use std::path::Path;
use sz_core::{InArchive, OpResult, OutArchive, PropId, PropValue};
use sz_formats::gz::GzHandler;

fn gz() -> Box<dyn InArchive> {
    Box::new(GzHandler::new())
}

fn check(path: &Path, expect: &[u8], want: OpResult) {
    let mut h = open_path(gz(), path).unwrap();
    let (_, items) = slt(path, &[]);
    let d = compare_items(h.as_ref(), &items, &[]);
    assert!(d.is_empty(), "{}: {}", path.display(), d.join("\n"));
    let (data, res) = extract_all(h.as_mut(), false);
    assert_eq!(res[&0], want, "{}", path.display());
    if want == OpResult::Ok {
        assert!(data[&0] == expect, "{}", path.display());
        // after extraction: Size/PhySize/NumStreams known
        let (arc, items) = slt(path, &[]);
        let _ = items;
        assert_eq!(fmt_prop(PropId::PhySize, &h.archive_property(PropId::PhySize).unwrap()), arc["Physical Size"]);
    }
}

#[test]
fn read_gzip_and_7zz_files() {
    if !have_7zz() || !have_tool("gzip") {
        return;
    }
    let t = tmpdir();
    let data = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 2_500_000, 11);
    std::fs::write(t.path().join("f.bin"), &data).unwrap();
    sh(t.path(), "touch -t 202405060708.10 f.bin");
    for (name, cmd) in [
        ("g6.gz", "gzip -6 -c f.bin > g6.gz"),
        ("g1n.gz", "gzip -1 -n -c f.bin > g1n.gz"),
        ("g9.gz", "gzip -9 -c f.bin > g9.gz"),
        ("z9.gz", "7zz_ a -tgzip -mx9 z9.gz f.bin > /dev/null"),
        ("z1.gz", "7zz_ a -tgzip -mx1 z1.gz f.bin > /dev/null"),
    ] {
        let cmd = cmd.replace("7zz_", sz_testutil::reference_7zz().unwrap().to_str().unwrap());
        sh(t.path(), &cmd);
        check(&t.path().join(name), &data, OpResult::Ok);
    }
    // multi-member
    sh(t.path(), "cat g6.gz g1n.gz > multi.gz");
    let mut both = data.clone();
    both.extend_from_slice(&data);
    check(&t.path().join("multi.gz"), &both, OpResult::Ok);
    let mut h = open_path(gz(), &t.path().join("multi.gz")).unwrap();
    assert!(all_ok(&test_all(h.as_mut())));
    assert_eq!(h.archive_property(PropId::NumStreams).unwrap(), PropValue::U64(2));
    assert_eq!(h.archive_property(PropId::UnpackSize).unwrap(), PropValue::U64(both.len() as u64));

    // errors (compared with 7zz t)
    let g6 = std::fs::read(t.path().join("g6.gz")).unwrap();
    let mut trunc = g6.clone();
    trunc.truncate(g6.len() - 100);
    let mut junk = g6.clone();
    junk.extend_from_slice(b"junk after the end");
    let mut bad_crc = g6.clone();
    let n = bad_crc.len();
    bad_crc[n - 8] ^= 1;
    for (name, d, want) in [
        ("trunc.gz", trunc, OpResult::UnexpectedEnd),
        ("junk.gz", junk, OpResult::DataAfterEnd),
        ("crc.gz", bad_crc, OpResult::CrcError),
    ] {
        let p = t.path().join(name);
        std::fs::write(&p, &d).unwrap();
        let mut h = open_path(gz(), &p).unwrap();
        let r = test_all(h.as_mut());
        assert_eq!(r[&0], want, "{name}");
        let (ok, out) = sz_testutil::try_7zz(&["t", p.to_str().unwrap()], None);
        assert!(!ok || want == OpResult::DataAfterEnd, "{name}: {out}");
    }
    assert!(open_mem(gz(), b"not gzip at all".to_vec(), None).is_err());
}

fn write_gz(props: &[(&str, PropValue)], name: &str, data: &[u8], mtime: sz_core::FileTime) -> Vec<u8> {
    let mut h = GzHandler::new();
    let props: Vec<(String, PropValue)> = props.iter().map(|(n, v)| (n.to_string(), v.clone())).collect();
    h.set_properties(&props).unwrap();
    let items = vec![new_file(name, data.len() as u64, mtime, None)];
    let mut out = Cursor::new(Vec::new());
    h.update(&mut out, &items, &MemUpdate::new(vec![Some(data.to_vec())])).unwrap();
    out.into_inner()
}

#[test]
fn write_identical_to_7zz_mt1() {
    if !have_7zz() {
        return;
    }
    let t = tmpdir();
    let data = sz_testutil::gen_data(sz_testutil::DataKind::Text, 1_200_000, 4);
    std::fs::write(t.path().join("f.txt"), &data).unwrap();
    sh(t.path(), "touch -t 202405060708.10 f.txt");
    let mtime = sz_core::FileTime::from_system(std::fs::metadata(t.path().join("f.txt")).unwrap().modified().unwrap());
    for x in [1u32, 5, 9] {
        let name = format!("x{x}.gz");
        sz_testutil::run_7zz(&["a", "-tgzip", "-mmt=1", &format!("-mx{x}"), &name, "f.txt"], Some(t.path()));
        let want = std::fs::read(t.path().join(&name)).unwrap();
        let ours = write_gz(&[("mt", PropValue::U32(1)), ("x", PropValue::U32(x))], "f.txt", &data, mtime);
        assert!(ours == want, "-mx{x}: {} vs {} bytes", ours.len(), want.len());
    }
}

#[test]
fn write_parallel_is_valid_gzip() {
    if !have_7zz() {
        return;
    }
    let t = tmpdir();
    let data = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 9_000_000, 8);
    let ours = write_gz(&[("mt", PropValue::U32(8)), ("x", PropValue::U32(5))], "big.bin", &data, fixed_time());
    let p = t.path().join("big.bin.gz");
    std::fs::write(&p, &ours).unwrap();
    let out = sz_testutil::run_7zz(&["t", p.to_str().unwrap()], None);
    assert!(out.contains("Everything is Ok"), "{out}");
    if have_tool("gzip") {
        sh(t.path(), "gzip -t big.bin.gz");
        let d = std::process::Command::new("gzip").args(["-dc", p.to_str().unwrap()]).output().unwrap().stdout;
        assert!(d == data);
    }
    let mut h = open_path(gz(), &p).unwrap();
    assert_eq!(prop_str(h.as_ref(), 0, PropId::Path).unwrap(), "big.bin");
    let (d, r) = extract_all(h.as_mut(), false);
    assert!(all_ok(&r));
    assert!(d[&0] == data);
}

#[test]
fn nested_tar_via_item_stream() {
    if !have_tool("tar") {
        return;
    }
    let t = tmpdir();
    std::fs::create_dir_all(t.path().join("src/d")).unwrap();
    std::fs::write(t.path().join("src/d/a.txt"), b"nested!").unwrap();
    sh(t.path(), "tar -czf x.tar.gz -C src d");
    let mut h = open_path(gz(), &t.path().join("x.tar.gz")).unwrap();
    let s = h.item_stream(0).unwrap().unwrap();
    let mut tar: Box<dyn InArchive> = Box::new(sz_formats::tar::TarHandler::new());
    tar.open(s, None, &sz_core::NoOpenCallback).unwrap();
    let (d, r) = extract_all(tar.as_mut(), false);
    assert!(all_ok(&r));
    let i = (0..tar.num_items()).find(|&i| prop_str(tar.as_ref(), i, PropId::Path).unwrap() == "d/a.txt").unwrap();
    assert_eq!(d[&i], b"nested!");
}
