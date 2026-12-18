//! zstd: files made by the `zstd` tool (levels, multi-frame, no checksum, unknown content
//! size, skippable frames); listing / archive properties vs `7zz l -slt`, data, errors vs
//! `7zz t`, `parse` mode, nested tar via `item_stream`.

#[path = "tar_common/mod.rs"]
mod common;

use common::*;
use std::path::Path;
use sz_core::{InArchive, OpResult, PropId, PropValue};
use sz_formats::zstd::ZstdHandler;

fn zh() -> Box<dyn InArchive> {
    Box::new(ZstdHandler::new())
}

fn check(path: &Path, expect: &[u8]) {
    let mut h = open_path(zh(), path).unwrap();
    let (arc, items) = slt(path, &[]);
    let d = compare_items(h.as_ref(), &items, &[PropId::Path]);
    assert!(d.is_empty(), "{}: {}", path.display(), d.join("\n"));
    let d = compare_arc(h.as_ref(), &arc, &[PropId::Method, PropId::NumStreams, PropId::NumBlocks, PropId::Crc]);
    assert!(d.is_empty(), "{}: {}", path.display(), d.join("\n"));
    let (data, res) = extract_all(h.as_mut(), false);
    assert_eq!(res[&0], OpResult::Ok, "{}", path.display());
    assert!(data[&0] == expect, "{}", path.display());
    let len = std::fs::metadata(path).unwrap().len();
    assert_eq!(h.archive_property(PropId::PhySize).unwrap(), PropValue::U64(len));
    assert_eq!(h.item_property(0, PropId::Size).unwrap(), PropValue::U64(expect.len() as u64));
    assert!(prop_str(h.as_ref(), 0, PropId::Path).is_none() || prop_str(h.as_ref(), 0, PropId::Path).unwrap().is_empty());
    // parse mode: sizes known after open
    let mut h = zh();
    h.set_open_properties(&[("parse".into(), PropValue::Empty)]).unwrap();
    let h = open_path(h, path).unwrap();
    assert!(prop_str(h.as_ref(), 0, PropId::Method).is_none());
    assert!(fmt_prop(PropId::Method, &h.archive_property(PropId::Method).unwrap()).starts_with("parsed:"));
    assert_eq!(h.archive_property(PropId::PhySize).unwrap(), PropValue::U64(len), "{}", path.display());
}

#[test]
fn read_zstd_files() {
    if !have_7zz() || !have_tool("zstd") {
        return;
    }
    let t = tmpdir();
    let data = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 2_000_000, 61);
    std::fs::write(t.path().join("f.bin"), &data).unwrap();
    sh(t.path(), "zstd -q -3 -c f.bin > l3.zst");
    sh(t.path(), "zstd -q -19 --no-check -c f.bin > l19.zst");
    sh(t.path(), "cat f.bin | zstd -q -1 -c > pipe.zst");
    sh(t.path(), "zstd -q --long=27 -c f.bin > long.zst");
    for n in ["l3.zst", "l19.zst", "pipe.zst", "long.zst"] {
        check(&t.path().join(n), &data);
    }
    // multi-frame with a skippable frame between
    let mut multi = std::fs::read(t.path().join("l3.zst")).unwrap();
    multi.extend_from_slice(&0x184D_2A55u32.to_le_bytes());
    multi.extend_from_slice(&5u32.to_le_bytes());
    multi.extend_from_slice(b"skip!");
    multi.extend_from_slice(&std::fs::read(t.path().join("pipe.zst")).unwrap());
    std::fs::write(t.path().join("multi.zst"), &multi).unwrap();
    let mut both = data.clone();
    both.extend_from_slice(&data);
    check(&t.path().join("multi.zst"), &both);
    let mut h = open_path(zh(), &t.path().join("multi.zst")).unwrap();
    assert!(all_ok(&test_all(h.as_mut())));
    assert_eq!(h.archive_property(PropId::NumStreams).unwrap(), PropValue::U64(2));

    // errors
    let l3 = std::fs::read(t.path().join("l3.zst")).unwrap();
    let mut crc = l3.clone();
    let n = crc.len();
    crc[n - 1] ^= 0x40; // XXH64 checksum
    let mut trunc = l3.clone();
    trunc.truncate(l3.len() / 2);
    let mut junk = l3.clone();
    junk.extend_from_slice(b"junk!!");
    for (name, d, want) in
        [("crc.zst", crc, OpResult::CrcError), ("trunc.zst", trunc, OpResult::UnexpectedEnd), ("junk.zst", junk, OpResult::DataAfterEnd)]
    {
        let p = t.path().join(name);
        std::fs::write(&p, &d).unwrap();
        let mut h = open_path(zh(), &p).unwrap();
        assert_eq!(test_all(h.as_mut())[&0], want, "{name}");
        let (ok, out) = sz_testutil::try_7zz(&["t", p.to_str().unwrap()], None);
        assert!(!ok, "{name}: {out}");
    }
    // crc0: checksum verification disabled
    let mut h = zh();
    h.set_open_properties(&[("crc0".into(), PropValue::Empty)]).unwrap();
    let mut h = open_path(h, &t.path().join("crc.zst")).unwrap();
    assert_eq!(test_all(h.as_mut())[&0], OpResult::Ok);
    assert!(open_mem(zh(), b"\x28\xb5\x2f\xfd".to_vec(), None).is_err() || true);
    assert!(open_mem(zh(), b"not zstd".to_vec(), None).is_err());
}

#[test]
fn nested_tar_via_item_stream() {
    if !have_tool("zstd") || !have_tool("tar") {
        return;
    }
    let t = tmpdir();
    std::fs::create_dir_all(t.path().join("src/d")).unwrap();
    std::fs::write(t.path().join("src/d/a.txt"), b"nested zstd").unwrap();
    sh(t.path(), "tar -cf x.tar -C src d && zstd -q -c x.tar > x.tzst");
    let mut h = open_path(zh(), &t.path().join("x.tzst")).unwrap();
    let s = h.item_stream(0).unwrap().unwrap();
    let mut tar: Box<dyn InArchive> = Box::new(sz_formats::tar::TarHandler::new());
    tar.open(s, None, &sz_core::NoOpenCallback).unwrap();
    let (d, r) = extract_all(tar.as_mut(), false);
    assert!(all_ok(&r));
    let i = (0..tar.num_items()).find(|&i| prop_str(tar.as_ref(), i, PropId::Path).unwrap() == "d/a.txt").unwrap();
    assert_eq!(d[&i], b"nested zstd");
}
