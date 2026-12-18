//! xz: files made by xz-utils (presets, checks, BCJ filter, multi-block, multi-stream) and by
//! `7zz a -txz`; listing / archive properties vs `7zz l -slt`, data, errors vs `7zz t`, random
//! access `item_stream`, writing (byte identity with `7zz a -txz`, validity with `xz -t`).

#[path = "tar_common/mod.rs"]
mod common;

use common::*;
use std::io::Cursor;
use std::path::Path;
use sz_core::{InArchive, OpResult, OutArchive, PropId, PropValue};
use sz_formats::xz::XzHandler;

fn xzh() -> Box<dyn InArchive> {
    Box::new(XzHandler::new())
}

fn check(path: &Path, expect: &[u8]) {
    for mt in [1u32, 4] {
        let mut h = xzh();
        h.set_open_properties(&[("mt".into(), PropValue::U32(mt))]).unwrap();
        let mut h = open_path(h, path).unwrap();
        let (arc, items) = slt(path, &[]);
        let d = compare_items(h.as_ref(), &items, &[PropId::Path]);
        assert!(d.is_empty(), "{}: {}", path.display(), d.join("\n"));
        let d = compare_arc(
            h.as_ref(),
            &arc,
            &[PropId::Method, PropId::NumStreams, PropId::NumBlocks, PropId::ClusterSize, PropId::Characts, PropId::PhySize],
        );
        assert!(d.is_empty(), "{}: {}", path.display(), d.join("\n"));
        let (data, res) = extract_all(h.as_mut(), false);
        assert_eq!(res[&0], OpResult::Ok, "{} mt={mt}", path.display());
        assert!(data[&0] == expect, "{} mt={mt}", path.display());
    }
    // random access stream
    let mut h = open_path(xzh(), path).unwrap();
    let s = h.item_stream(0).unwrap().unwrap();
    assert_eq!(s.size().unwrap(), expect.len() as u64);
    for &pos in &[expect.len() as u64 / 2, 0, expect.len() as u64 - 100, 12345] {
        let mut buf = vec![0u8; 100];
        s.read_exact_at(pos, &mut buf).unwrap();
        assert!(buf == expect[pos as usize..pos as usize + 100], "{} @{pos}", path.display());
    }
}

#[test]
fn read_xz_files() {
    if !have_7zz() || !have_tool("xz") {
        return;
    }
    let t = tmpdir();
    let data = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 3_000_000, 71);
    std::fs::write(t.path().join("f.bin"), &data).unwrap();
    let z = sz_testutil::reference_7zz().unwrap();
    let z = z.to_str().unwrap();
    for cmd in [
        "xz -6 -c f.bin > p6.xz",
        "xz -1 --check=sha256 -c f.bin > sha.xz",
        "xz -0 --check=none -c f.bin > none.xz",
        "xz --check=crc32 --x86 --lzma2=preset=3 -c f.bin > bcj.xz",
        "xz -T4 --block-size=500000 -c f.bin > blocks.xz",
        &format!("{z} a -txz -mx5 -mmt=4 z5.xz f.bin > /dev/null"),
    ] {
        sh(t.path(), cmd);
    }
    for n in ["p6.xz", "sha.xz", "none.xz", "bcj.xz", "blocks.xz", "z5.xz"] {
        check(&t.path().join(n), &data);
    }
    sh(t.path(), "cat p6.xz blocks.xz > multi.xz");
    let mut both = data.clone();
    both.extend_from_slice(&data);
    check(&t.path().join("multi.xz"), &both);
    let h = open_path(xzh(), &t.path().join("multi.xz")).unwrap();
    assert_eq!(h.archive_property(PropId::NumStreams).unwrap(), PropValue::U64(2));

    let p6 = std::fs::read(t.path().join("p6.xz")).unwrap();
    let mut trunc = p6.clone();
    trunc.truncate(p6.len() / 2);
    let mut junk = p6.clone();
    junk.extend_from_slice(b"junk after the stream");
    let mut bad = p6.clone();
    bad[p6.len() / 2] ^= 0x22;
    for (name, d, want) in [
        ("trunc.xz", trunc, &[OpResult::UnexpectedEnd][..]),
        ("junk.xz", junk, &[OpResult::DataAfterEnd][..]),
        ("bad.xz", bad, &[OpResult::DataError, OpResult::CrcError][..]),
    ] {
        let p = t.path().join(name);
        std::fs::write(&p, &d).unwrap();
        for mt in [1u32, 4] {
            let mut h = xzh();
            h.set_open_properties(&[("mt".into(), PropValue::U32(mt))]).unwrap();
            let mut h = open_path(h, &p).unwrap();
            let r = test_all(h.as_mut());
            assert!(want.contains(&r[&0]), "{name} mt={mt}: {:?}", r[&0]);
        }
        let (ok, out) = sz_testutil::try_7zz(&["t", p.to_str().unwrap()], None);
        assert!(!ok, "{name}: {out}");
    }
    assert!(open_mem(xzh(), b"\xfd7zXZ\0garbage".to_vec(), None).is_err());
}

fn write_xz(props: &[(&str, PropValue)], data: &[u8]) -> Vec<u8> {
    let mut h = XzHandler::new();
    let props: Vec<(String, PropValue)> = props.iter().map(|(n, v)| (n.to_string(), v.clone())).collect();
    h.set_properties(&props).unwrap();
    let items = vec![new_file("f.bin", data.len() as u64, fixed_time(), None)];
    let mut out = Cursor::new(Vec::new());
    h.update(&mut out, &items, &MemUpdate::new(vec![Some(data.to_vec())])).unwrap();
    out.into_inner()
}

#[test]
fn write_xz_files() {
    if !have_7zz() {
        return;
    }
    let t = tmpdir();
    let data = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 2_500_000, 72);
    std::fs::write(t.path().join("f.bin"), &data).unwrap();
    type Case<'a> = (&'a [&'a str], &'a [(&'a str, PropValue)]);
    let cases: &[Case] = &[
        (&["-mx1", "-mmt=1"], &[("x", PropValue::U32(1)), ("mt", PropValue::U32(1))]),
        (&["-mx5", "-mmt=1"], &[("x", PropValue::U32(5)), ("mt", PropValue::U32(1))]),
        (&["-mx5", "-mmt=4"], &[("x", PropValue::U32(5)), ("mt", PropValue::U32(4))]),
        (
            &["-mx3", "-mmt=1", "-mf=BCJ", "-mcrc8"],
            &[("x", PropValue::U32(3)), ("mt", PropValue::U32(1)), ("f", PropValue::Str("BCJ".into())), ("crc8", PropValue::Empty)],
        ),
    ];
    for (i, (args, props)) in cases.iter().enumerate() {
        let name = format!("ref{i}.xz");
        let mut a = vec!["a", "-txz"];
        a.extend_from_slice(args);
        a.push(&name);
        a.push("f.bin");
        sz_testutil::run_7zz(&a, Some(t.path()));
        let want = std::fs::read(t.path().join(&name)).unwrap();
        let ours = write_xz(props, &data);
        let p = t.path().join(format!("ours{i}.xz"));
        std::fs::write(&p, &ours).unwrap();
        let out = sz_testutil::run_7zz(&["t", p.to_str().unwrap()], None);
        assert!(out.contains("Everything is Ok"), "{args:?}: {out}");
        if have_tool("xz") {
            sh(t.path(), &format!("xz -t ours{i}.xz"));
        }
        assert!(ours == want, "{args:?}: ours {} vs 7zz {} bytes", ours.len(), want.len());
    }
    // empty update: an empty xz stream
    let mut h = XzHandler::new();
    let mut out = Cursor::new(Vec::new());
    h.update(&mut out, &[], &MemUpdate::new(vec![])).unwrap();
    let p = t.path().join("empty.xz");
    std::fs::write(&p, out.into_inner()).unwrap();
    let (ok, o) = sz_testutil::try_7zz(&["t", p.to_str().unwrap()], None);
    assert!(ok, "{o}");
}
