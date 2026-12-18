//! PPMd (.pmd) handler tests. Version 8 (PPMd var.I rev.1) files are produced here with
//! sz-ppmd's Ppmd8 encoder; version 7 (var.H, Ppmd7a range coder) has no encoder in the
//! workspace, so its decoder path is checked differentially against reference/7zz on arbitrary
//! payloads (both must produce the same bytes and the same result).

mod misc_common;

use misc_common::*;
use sz_core::{InArchive, OpResult, PropId, PropValue};
use sz_formats::ppmd_arc::{PpmdHandler, arc_info};
use sz_ppmd::{Ppmd8, RangeEnc8};

fn handler() -> Box<dyn InArchive> {
    Box::new(PpmdHandler::new())
}

fn header(ver: u32, order: u32, mem_mb: u32, restor: u32, name: &[u8], time: u32, attrib: u32) -> Vec<u8> {
    let mut h = 0x84AC_AF8Fu32.to_le_bytes().to_vec();
    h.extend_from_slice(&attrib.to_le_bytes());
    let info = (order - 1) | ((mem_mb - 1) << 4) | (ver << 12);
    h.extend_from_slice(&(info as u16).to_le_bytes());
    h.extend_from_slice(&((name.len() as u32 | (restor << 14)) as u16).to_le_bytes());
    h.extend_from_slice(&time.to_le_bytes());
    h.extend_from_slice(name);
    h
}

fn pmd8(data: &[u8], order: u32, mem_mb: u32, restor: u32, name: &[u8]) -> Vec<u8> {
    let time = (44u32 << 25) | (5 << 21) | (6 << 16) | (7 << 11) | (8 << 5) | 5;
    let mut out = header(8, order, mem_mb, restor, name, time, 0x20);
    let mut p = Box::new(Ppmd8::new());
    assert!(p.alloc(mem_mb << 20));
    p.init(order, restor);
    let mut rc = RangeEnc8::new();
    rc.init();
    for &b in data {
        p.encode_symbol(&mut rc, &mut out, b as i32);
    }
    p.encode_symbol(&mut rc, &mut out, -1);
    rc.flush(&mut out);
    out
}

#[test]
fn ppmd_registration() {
    let i = arc_info();
    assert_eq!((i.name, i.ext, i.id), ("Ppmd", "pmd", 0xD));
    assert_eq!(i.signatures, &[&[0x8Fu8, 0xAF, 0xAC, 0x84][..]]);
}

#[test]
fn ppmd8_vs_7zz() {
    let mut mixed = text_bytes(200_000, 1);
    mixed.extend_from_slice(&rand_bytes(50_000, 2));
    let cases: Vec<(&str, Vec<u8>, u32, u32, u32)> = vec![
        ("text.pmd", text_bytes(300_000, 3), 6, 16, 0),
        ("mixed.pmd", mixed, 8, 2, 1), // small memory: restore method "cut off"
        ("restart.pmd", text_bytes(400_000, 4), 16, 1, 0),
        ("empty.pmd", vec![], 4, 1, 0),
    ];
    let dir = tempfile::tempdir().unwrap();
    for (name, data, order, mem, restor) in cases {
        let enc = pmd8(&data, order, mem, restor, b"orig name.txt");
        let mut h = open_mem(handler(), enc.clone(), Some(name)).unwrap();
        assert_eq!(item_path(&*h, 0), "orig name.txt");
        let m = format!("PPMdI:o{order}:mem{mem}m{}", if restor != 0 { format!(":r{restor}") } else { String::new() });
        assert_eq!(h.archive_property(PropId::Method).unwrap(), PropValue::Str(m));
        let (out, res) = extract_all(&mut *h);
        assert_eq!(res[&0], OpResult::Ok, "{name}");
        assert!(out[&0] == data, "{name}");
        assert_eq!(h.archive_property(PropId::PhySize).unwrap(), PropValue::U64(enc.len() as u64));
        if !have_7zz() {
            continue;
        }
        let path = write_fixture(dir.path(), name, &enc);
        let mut h = open_file(handler(), &path).unwrap();
        assert_listing_eq(&*h, &path, None, &[]);
        assert_extract_eq(&mut *h, &path, None, &dir.path().join(format!("x_{name}")));
    }
}

#[test]
fn ppmd_errors_and_v7_vs_7zz() {
    let data = text_bytes(100_000, 5);
    let enc = pmd8(&data, 6, 8, 0, b"a.txt");
    // truncated stream
    let mut h = open_mem(handler(), enc[..enc.len() - 200].to_vec(), None).unwrap();
    let (_, res) = extract(&mut *h, None, true);
    assert_eq!(res[&0], OpResult::UnexpectedEnd);
    // unsupported: version 6, version 8 with restore method 2 is rejected at open (restor > 2 only)
    let v6 = header(6, 4, 1, 0, b"x", 0, 0);
    let mut h = open_mem(handler(), [v6, vec![1, 2, 3, 4, 5]].concat(), None).unwrap();
    let (_, res) = extract(&mut *h, None, true);
    assert_eq!(res[&0], OpResult::UnsupportedMethod);
    assert_eq!(h.archive_property(PropId::Method).unwrap(), PropValue::Str("PPMdG:o4:mem1m".into()));
    let r2 = header(8, 4, 1, 2, b"x", 0, 0);
    let mut h = open_mem(handler(), [r2, vec![0; 8]].concat(), None).unwrap();
    let (_, res) = extract(&mut *h, None, true);
    assert_eq!(res[&0], OpResult::UnsupportedMethod);
    let mut bad = header(8, 4, 1, 0, b"x", 0, 0);
    bad[9] = 0xF0; // version 15
    assert!(open_mem(handler(), bad, None).is_err());
    assert!(open_mem(handler(), b"\x8f\xaf\xac\x84".to_vec(), None).is_err());

    if !have_7zz() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let exe = sz_testutil::reference_7zz().unwrap();
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    // version 7 (PPMd var.H): arbitrary payloads decode to *some* bytes until an error / end
    for (k, &(order, mem)) in [(4u32, 1u32), (6, 4), (8, 16), (16, 2), (2, 1)].iter().enumerate() {
        for seed in 0..4u64 {
            let mut f = header(7, order, mem, 0, format!("v7_{k}_{seed}").as_bytes(), 0x5021_0000, 0);
            let payload = if seed == 0 { vec![0u8; 3000] } else { rand_bytes(3000 + seed as usize * 1000, seed + k as u64) };
            f.extend_from_slice(&payload);
            files.push((format!("v7_{k}_{seed}.pmd"), f));
        }
    }
    files.push(("trunc8.pmd".into(), enc[..enc.len() - 200].to_vec()));
    let mut corrupt = enc.clone();
    corrupt[5000] ^= 0x40;
    files.push(("corrupt8.pmd".into(), corrupt));
    for (name, f) in files {
        let p = write_fixture(dir.path(), &name, &f);
        let mut h = open_file(handler(), &p).unwrap();
        assert_listing_eq(&*h, &p, None, &[]);
        let (ours, res) = extract_all(&mut *h);
        let o = std::process::Command::new(&exe).args(["e", "-so", p.to_str().unwrap()]).output().unwrap();
        assert!(o.stdout == ours[&0], "{name}: {} vs {} bytes", ours[&0].len(), o.stdout.len());
        let log = String::from_utf8_lossy(&o.stderr).into_owned();
        let expect = match res[&0] {
            OpResult::Ok => "",
            OpResult::DataError => "Data Error",
            OpResult::UnexpectedEnd => "Unexpected end of data",
            r => panic!("{name}: {r:?}"),
        };
        assert_eq!(o.status.success(), expect.is_empty(), "{name}: {log}");
        assert!(log.contains(expect), "{name}: {log}");
    }
}

#[test]
#[ignore = "benchmark: cargo test --release --test ppmd_read -- --ignored --nocapture"]
fn bench_ppmd8() {
    let data = text_bytes(24 << 20, 81);
    let enc = pmd8(&data, 6, 16, 0, b"big.txt");
    let dir = tempfile::tempdir().unwrap();
    let p = write_fixture(dir.path(), "big.pmd", &enc);
    bench_vs_7zz("ppmd8 o6 24 MiB text", handler, &p, data.len() as u64);
}
