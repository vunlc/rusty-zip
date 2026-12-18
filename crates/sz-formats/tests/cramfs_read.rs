//! CramFS handler tests: fixtures made by util-linux mkfs.cramfs (see
//! fixtures/squashfs/README.md), compared against reference/7zz (`l -slt`, `x`).

mod img_common;

use img_common::*;
use std::path::PathBuf;
use sz_core::{InArchive, OpResult, PropId, PropValue};
use sz_formats::cramfs;

fn fixture(name: &str) -> PathBuf {
    fixture_dir("cramfs").join(name)
}

fn create() -> Box<dyn InArchive> {
    (cramfs::arc_info().create)()
}

fn check(name: &str, be: bool) {
    let path = fixture(name);
    let mut h = open_path(create, &path).unwrap();
    assert_eq!(h.archive_property(PropId::BigEndian).unwrap(), PropValue::Bool(be));
    assert_eq!(h.archive_property(PropId::Method).unwrap(), PropValue::Str("ZLIB".into()));
    assert!(h.num_items() >= 17);
    if !have_7zz() {
        assert!(all_ok(&test_all(&mut *h)));
        return;
    }
    compare_listing(&*h, &path, "CramFS", &[]);
    let slt = slt_7zz(&path, "CramFS");
    let phy = h.archive_property(PropId::PhySize).unwrap().as_u64().map(|v| v.to_string());
    assert_eq!(phy, slt.arc.get("Physical Size").cloned());
    compare_extract(&mut *h, &path, "CramFS");
}

#[test]
fn little_endian() {
    check("le.cramfs", false);
}

#[test]
fn big_endian() {
    check("be.cramfs", true);
}

#[test]
fn page_size_8k_is_unsupported_like_7zip() {
    // mkfs.cramfs -b 8192 doesn't record the page size; 7-Zip assumes 4 KiB pages, so the block
    // pointer checks fail for multi-page files ("Unsupported Method"), small files still work.
    let path = fixture("b8k.cramfs");
    let mut h = open_path(create, &path).unwrap();
    if have_7zz() {
        compare_listing(&*h, &path, "CramFS", &[]);
    }
    let r = test_all(&mut *h);
    let mut unsupported = Vec::new();
    for (&i, &v) in &r {
        match v {
            OpResult::Ok => {}
            OpResult::UnsupportedMethod => unsupported.push(prop_str(&*h, i, PropId::Path).unwrap()),
            other => panic!("item {i}: {other:?}"),
        }
    }
    unsupported.sort();
    if have_7zz() {
        let (_, out) = sz_testutil::try_7zz(&["t", "-tCramFS", path.to_str().unwrap()], None);
        let mut theirs: Vec<String> =
            out.lines().filter_map(|l| l.strip_prefix("ERROR: Unsupported Method : ")).map(|s| s.trim().to_string()).collect();
        theirs.sort();
        assert_eq!(unsupported, theirs);
    }
    assert!(!unsupported.is_empty());
}

#[test]
fn random_access_item_stream() {
    let path = fixture("be.cramfs");
    let mut h = open_path(create, &path).unwrap();
    let (data, res) = extract(&mut *h, None);
    assert!(all_ok(&res));
    for i in 0..h.num_items() {
        if is_dir(&*h, i) {
            continue;
        }
        let s = h.item_stream(i).unwrap().expect("stream");
        let whole = read_stream_all(&s);
        assert_eq!(whole, data[&i]);
        let n = whole.len() as u64;
        let mut pos = n;
        while pos > 0 {
            let start = pos.saturating_sub(2999);
            let mut buf = vec![0u8; (pos - start) as usize];
            s.read_exact_at(start, &mut buf).unwrap();
            assert_eq!(&buf[..], &whole[start as usize..pos as usize]);
            pos = start;
        }
    }
}

#[test]
fn headers_crc_error_flag() {
    let mut d = std::fs::read(fixture("le.cramfs")).unwrap();
    let last = d.len() - 1;
    d[last] ^= 1;
    let h = open_mem(create, d).unwrap();
    assert_eq!(h.archive_property(PropId::ErrorFlags).unwrap(), PropValue::U32(1 << 1));
}

#[test]
fn not_cramfs() {
    assert!(open_mem(create, vec![0u8; 4096]).is_err());
}
