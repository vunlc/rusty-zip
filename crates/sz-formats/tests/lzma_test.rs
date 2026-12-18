//! lzma / lzma86: files made by xz-utils (`lzma`) and crafted with sz_lzma (known size, end
//! marker, concatenated streams, lzma86 with and without x86 BCJ), compared with
//! `7zz l -slt` / `7zz x` / `7zz t`.

#[path = "tar_common/mod.rs"]
mod common;

use common::*;
use std::path::Path;
use sz_core::{CoderPropId, Encoder, InArchive, OpResult, PropId, PropValue};
use sz_formats::lzma::LzmaHandler;

fn handler(lzma86: bool) -> Box<dyn InArchive> {
    Box::new(LzmaHandler::new(lzma86))
}

/// .lzma / .lzma86 bytes for `data` (`filter`: None = .lzma, Some(id) = lzma86).
fn craft(data: &[u8], filter: Option<u8>, known_size: bool, dict: u32) -> Vec<u8> {
    let mut enc = sz_lzma::LzmaEncoder::new();
    enc.set_props(&[(CoderPropId::DictionarySize, PropValue::U32(dict)), (CoderPropId::EndMarker, PropValue::Bool(!known_size))]).unwrap();
    let mut input = data.to_vec();
    if filter == Some(1) {
        let mut state = 0;
        sz_filters::x86_convert(&mut input, 0, &mut state, true);
    }
    let mut packed = Vec::new();
    enc.encode_mem(&input, &mut packed, None).unwrap();
    let mut out = Vec::new();
    if let Some(f) = filter {
        out.push(f);
    }
    out.extend_from_slice(&enc.props_bytes());
    let size = if known_size { data.len() as u64 } else { u64::MAX };
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&packed);
    out
}

fn check(path: &Path, lzma86: bool, expect: &[u8], streams: u64) {
    let t_arg = if lzma86 { "-tlzma86" } else { "-tlzma" };
    let mut h = open_path(handler(lzma86), path).unwrap();
    let (_, items) = slt(path, &[t_arg]);
    let d = compare_items(h.as_ref(), &items, &[PropId::Path]);
    assert!(d.is_empty(), "{}: {}", path.display(), d.join("\n"));
    let (data, res) = extract_all(h.as_mut(), false);
    assert_eq!(res[&0], OpResult::Ok, "{}", path.display());
    assert!(data[&0] == expect, "{}", path.display());
    assert_eq!(h.archive_property(PropId::NumStreams).unwrap(), PropValue::U64(streams));
    let len = std::fs::metadata(path).unwrap().len();
    assert_eq!(h.archive_property(PropId::PhySize).unwrap(), PropValue::U64(len));
    // 7zz extracts the same bytes
    let dir = path.with_extension("out");
    std::fs::create_dir_all(&dir).unwrap();
    sz_testutil::run_7zz(&["x", t_arg, "-y", &format!("-o{}", dir.display()), path.to_str().unwrap()], None);
    let f = std::fs::read_dir(&dir).unwrap().next().unwrap().unwrap().path();
    assert!(std::fs::read(f).unwrap() == expect, "7zz output differs for {}", path.display());
}

#[test]
fn read_lzma_files() {
    if !have_7zz() {
        return;
    }
    let t = tmpdir();
    let data = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 1_500_000, 31);
    std::fs::write(t.path().join("f.bin"), &data).unwrap();
    if have_tool("lzma") {
        sh(t.path(), "lzma -6 -c f.bin > x6.lzma");
        sh(t.path(), "lzma -1 -c f.bin > x1.lzma");
        check(&t.path().join("x6.lzma"), false, &data, 1);
        check(&t.path().join("x1.lzma"), false, &data, 1);
    }
    let known = craft(&data, None, true, 1 << 20);
    let eos = craft(&data, None, false, 3 << 20);
    std::fs::write(t.path().join("known.lzma"), &known).unwrap();
    std::fs::write(t.path().join("eos.lzma"), &eos).unwrap();
    check(&t.path().join("known.lzma"), false, &data, 1);
    check(&t.path().join("eos.lzma"), false, &data, 1);
    let mut cat = known.clone();
    cat.extend_from_slice(&eos);
    std::fs::write(t.path().join("cat.lzma"), &cat).unwrap();
    let mut both = data.clone();
    both.extend_from_slice(&data);
    check(&t.path().join("cat.lzma"), false, &both, 2);

    // errors
    let mut trunc = known.clone();
    trunc.truncate(known.len() - 1000);
    let mut junk = known.clone();
    junk.extend_from_slice(b"some junk after the end of the stream");
    for (name, d, want) in [("trunc.lzma", trunc, OpResult::UnexpectedEnd), ("junk.lzma", junk, OpResult::DataAfterEnd)] {
        let p = t.path().join(name);
        std::fs::write(&p, &d).unwrap();
        let mut h = open_path(handler(false), &p).unwrap();
        assert_eq!(test_all(h.as_mut())[&0], want, "{name}");
        let (ok, out) = sz_testutil::try_7zz(&["t", "-tlzma", p.to_str().unwrap()], None);
        assert!(!ok, "{name}: {out}");
    }
    assert!(open_mem(handler(false), b"\x5d\0\0\x10\0 not lzma data".to_vec(), None).is_err());
}

#[test]
fn read_lzma86_files() {
    if !have_7zz() {
        return;
    }
    let t = tmpdir();
    // x86-like data: many E8/E9 opcodes so that BCJ changes something
    let mut data = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 700_000, 32);
    for i in (0..data.len()).step_by(37) {
        data[i] = 0xE8;
    }
    for (name, filter) in [("plain.lzma86", 0u8), ("bcj.lzma86", 1)] {
        let a = craft(&data, Some(filter), true, 1 << 22);
        let p = t.path().join(name);
        std::fs::write(&p, &a).unwrap();
        check(&p, true, &data, 1);
        let h = open_path(handler(true), &p).unwrap();
        let m = prop_str(h.as_ref(), 0, PropId::Method).unwrap();
        assert_eq!(m, if filter == 1 { "BCJ LZMA:22" } else { "LZMA:22" });
    }
}
