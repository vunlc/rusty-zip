//! Mub (fat Mach-O) handler tests: system universal binaries and a synthetic little-endian
//! (0xB9FAF10E) container, compared with `reference/7zz`.

mod misc_common;

use misc_common::*;
use std::path::Path;
use sz_core::{PropId, PropValue};
use sz_formats::mub::MubHandler;

const SOURCES: &[&str] = &["/usr/bin/true", "/bin/ls", "/usr/lib/dyld", "/usr/bin/zip"];

#[test]
fn mub_system_binaries_match_7zz() {
    if !have_7zz() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let mut n = 0;
    for (i, src) in SOURCES.iter().enumerate() {
        let p = Path::new(src);
        if !p.exists() {
            continue;
        }
        let Ok(mut h) = open_file(Box::new(MubHandler::new()), p) else { continue };
        assert_listing_eq(h.as_ref(), p, Some("Mub"), &[]);
        assert_extract_eq(h.as_mut(), p, Some("Mub"), &tmp.path().join(format!("x{i}")));
        n += 1;
    }
    if n == 0 {
        eprintln!("note: no universal binaries found");
    }
}

/// Builds a fat container with the given records (cpu type, subtype, data, align).
fn build_fat(be: bool, recs: &[(u32, u32, Vec<u8>, u32)]) -> Vec<u8> {
    let w = |v: u32| if be { v.to_be_bytes() } else { v.to_le_bytes() };
    let mut out = Vec::new();
    out.extend_from_slice(&w(0xCAFEBABE));
    if !be {
        out[..4].copy_from_slice(&[0xB9, 0xFA, 0xF1, 0x0E]);
    }
    out.extend_from_slice(&w(recs.len() as u32));
    let mut off = 8 + 20 * recs.len() as u32;
    let mut offsets = Vec::new();
    for (_, _, d, a) in recs {
        let al = 1u32 << a;
        off = off.div_ceil(al) * al;
        offsets.push(off);
        off += d.len() as u32;
    }
    for ((t, s, d, a), o) in recs.iter().zip(&offsets) {
        for v in [*t, *s, *o, d.len() as u32, *a] {
            out.extend_from_slice(&w(v));
        }
    }
    for ((_, _, d, _), o) in recs.iter().zip(&offsets) {
        out.resize(*o as usize, 0);
        out.extend_from_slice(d);
    }
    out
}

#[test]
fn mub_synthetic_le_and_be() {
    let recs = vec![
        (0x0100_0007u32, 3u32, rand_bytes(1000, 1), 4u32),
        (0x0100_000C, 0x8000_0002, rand_bytes(3000, 2), 12),
        (7, 3, rand_bytes(10, 3), 0),
        (99, 5, rand_bytes(77, 4), 2),
    ];
    for be in [true, false] {
        let data = build_fat(be, &recs);
        let mut h = open_mem(Box::new(MubHandler::new()), data.clone(), Some("prog.mub")).unwrap();
        assert_eq!(h.num_items(), 4);
        assert_eq!(h.archive_property(PropId::BigEndian).unwrap(), PropValue::Bool(be));
        let names: Vec<String> = (0..4).map(|i| item_path(h.as_ref(), i)).collect();
        assert_eq!(names, ["prog.x64", "prog.arm64e", "prog.x86", "prog.cpu99_r5"]);
        let (d, r) = extract_all(h.as_mut());
        assert!(all_ok(&r));
        for (i, rec) in recs.iter().enumerate() {
            assert_eq!(d[&(i as u32)], rec.2);
        }
        if have_7zz() {
            let tmp = tempfile::tempdir().unwrap();
            let p = write_fixture(tmp.path(), "prog.mub", &data);
            let mut h = open_file(Box::new(MubHandler::new()), &p).unwrap();
            assert_listing_eq(h.as_ref(), &p, Some("Mub"), &[]);
            assert_extract_eq(h.as_mut(), &p, Some("Mub"), &tmp.path().join("x"));
        }
        // without an archive name the path is empty and the extension holds the cpu name
        let h = open_mem(Box::new(MubHandler::new()), data, None).unwrap();
        assert_eq!(h.item_property(0, PropId::Path).unwrap(), PropValue::Empty);
        assert_eq!(h.item_property(0, PropId::Extension).unwrap(), PropValue::Str("x64".into()));
    }
}

#[test]
fn mub_truncated_item_is_unexpected_end() {
    let recs = vec![(0x0100_0007u32, 3u32, rand_bytes(1000, 1), 0u32)];
    let mut data = build_fat(true, &recs);
    data.truncate(data.len() - 10);
    let mut h = open_mem(Box::new(MubHandler::new()), data, Some("a")).unwrap();
    let (_, r) = extract_all(h.as_mut());
    assert_eq!(r[&0], sz_core::OpResult::UnexpectedEnd);
}

#[test]
fn mub_rejects_bad_headers() {
    // too many records
    let mut d = vec![0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 9];
    d.resize(400, 0);
    assert!(open_mem(Box::new(MubHandler::new()), d, None).is_err());
    // Java class file style magic with junk records
    let mut d = vec![0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 1];
    d.extend_from_slice(&[0, 0x12, 0x34, 0x56, 0, 0, 0, 0, 0, 0, 0, 28, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert!(open_mem(Box::new(MubHandler::new()), d, None).is_err());
}
