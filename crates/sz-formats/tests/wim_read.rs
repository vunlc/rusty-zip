//! WIM reader tests. Archives are generated at test time with `reference/7zz a -twim`
//! (stored), then optionally rewritten by test-only code into XPRESS / LZX compressed WIMs or
//! a split .swm set (see wim_common). Listing and extracted bytes are compared with 7zz.

mod cab_common;
mod wim_common;
use cab_common::*;
use std::path::{Path, PathBuf};
use sz_core::{InArchive, OpResult, PropId, PropValue};
use sz_formats::wim::{self, WimHandler};
use wim_common::*;

fn create() -> Box<dyn InArchive> {
    (wim::arc_info().create)()
}

/// Source tree: nested dirs, duplicate contents, empty file/dir, unicode and odd names, a
/// multi-chunk file of nibble data (XPRESS-encodable) and a random file.
fn make_tree(root: &Path) {
    put(root, "src/a.txt", b"hello\n");
    put(root, "src/sub/dup.txt", b"hello\n");
    put(root, "src/sub/deep/nib.bin", &nibble_data(100_000, 1));
    put(root, "src/sub/deep/rand.bin", &random_data(70_000, 2));
    put(root, "src/zero.txt", b"");
    put(root, "src/\u{4e2d}\u{6587} \u{e9}t\u{e9}.txt", &nibble_data(1000, 3));
    put(root, "src/back\\slash.txt", b"x");
    put(root, "src/exact32k.bin", &nibble_data(32768, 4));
    std::fs::create_dir_all(root.join("src/empty")).unwrap();
}

fn make_7zz_wim(dir: &Path, name: &str) -> PathBuf {
    make_tree(dir);
    let arc = dir.join(name);
    sz_testutil::run_7zz(&["a", "-twim", arc.to_str().unwrap(), "src"], Some(dir));
    arc
}

fn check_against_7zz(arc: &Path) {
    let mut h = open_path(create, arc).unwrap();
    compare_listing(h.as_ref(), arc, "wim", &[]);
    compare_extract(h.as_mut(), arc, "wim");
}

#[test]
fn stored_single_image_matches_7zz() {
    if !have_7zz() {
        return;
    }
    let d = scratch("wim1");
    let arc = make_7zz_wim(d.path(), "t.wim");
    check_against_7zz(&arc);

    // SHA-1 raw property == SHA-1 of the extracted data; root properties are available
    let mut h = WimHandler::new();
    let s: sz_core::InStreamRef = std::sync::Arc::new(sz_core::stream::FileInStream::open(&arc).unwrap());
    h.open(s, None, &OpenCb { path: Some(arc.clone()) }).unwrap();
    let (data, res) = extract(&mut h, None);
    let mut n = 0;
    for i in 0..h.num_items() {
        if let PropValue::Bytes(sha) = h.item_property(i, PropId::Sha1).unwrap() {
            let mut c = sz_hash::Sha1::new();
            c.update(&data[&i]);
            assert_eq!(c.finalize().to_vec(), sha);
            assert_eq!(res[&i], OpResult::Ok);
            n += 1;
        }
    }
    assert!(n >= 6);
    assert_eq!(h.root_property(PropId::IsDir), PropValue::Bool(true));
    assert_eq!(h.num_images(), 1);
    // user-defined archive props ("Boot Image" is empty: no boot image) and GetParent
    let user = InArchive::user_archive_props(&h);
    assert_eq!(user, vec![("Images", PropValue::U32(1)), ("Boot Image", PropValue::Empty)]);
    assert_eq!(check_prop_layouts(&h, Some(0)).0, ["Images", "Boot Image"]);
    assert_eq!(InArchive::raw_prop_ids(&h), [PropId::Sha1, PropId::NtReparse, PropId::NtSecure]);
    let path = |i: u32| match h.item_property(i, PropId::Path).unwrap() {
        PropValue::Str(s) => s,
        _ => String::new(),
    };
    let mut with_parent = 0;
    for i in 0..h.num_items() {
        if let Some((p, false)) = h.item_parent(i) {
            assert!(path(i).starts_with(&format!("{}/", path(p))), "{} / {}", path(i), path(p));
            with_parent += 1;
        }
    }
    assert!(with_parent > 0);
}

#[test]
fn multi_image_matches_7zz() {
    if !have_7zz() {
        return;
    }
    let d = scratch("wimm");
    let r = d.path();
    put(r, "1/a/x.txt", b"one\n");
    put(r, "1/top.bin", &random_data(40_000, 5));
    put(r, "2/b/y.txt", b"two\n");
    put(r, "2/same.txt", b"one\n");
    put(r, "3/z.txt", b"three\n");
    let arc = r.join("m.wim");
    sz_testutil::run_7zz(&["a", "-twim", "-mis=on", arc.to_str().unwrap(), "1", "2", "3"], Some(r));
    check_against_7zz(&arc);
    let h = open_path(create, &arc).unwrap();
    // [1].xml is an item when image numbers are shown
    let names: Vec<String> = (0..h.num_items()).filter_map(|i| prop_str(h.as_ref(), i, PropId::Path)).collect();
    assert!(names.contains(&"[1].xml".to_string()), "{names:?}");
    assert!(names.contains(&"2/same.txt".to_string()));

    // "im" open property selects one image
    let mut h = create();
    h.set_open_properties(&[("im".into(), PropValue::U32(2))]).unwrap();
    let s: sz_core::InStreamRef = std::sync::Arc::new(sz_core::stream::FileInStream::open(&arc).unwrap());
    h.open(s, None, &OpenCb { path: Some(arc.clone()) }).unwrap();
    let names: Vec<String> = (0..h.num_items()).filter_map(|i| prop_str(h.as_ref(), i, PropId::Path)).collect();
    assert!(names.contains(&"same.txt".to_string()) && names.contains(&"b/y.txt".to_string()), "{names:?}");
    assert!(!names.iter().any(|n| n.contains("x.txt")));
}

#[test]
fn xpress_compressed_matches_7zz() {
    if !have_7zz() {
        return;
    }
    let d = scratch("wimx");
    let src = std::fs::read(make_7zz_wim(d.path(), "t.wim")).unwrap();
    let arc = d.path().join("x.wim");
    std::fs::write(&arc, compress_wim(&src, Method::Xpress)).unwrap();
    assert!(test_7zz_ok(&arc, "wim"), "7zz rejects the test XPRESS encoder output");
    check_against_7zz(&arc);
    let h = open_path(create, &arc).unwrap();
    assert_eq!(h.archive_property(PropId::Method).unwrap(), PropValue::Str("XPress:15".into()));
    // the nibble-data file really went through the encoder (4-bit literals)
    let i = (0..h.num_items()).find(|&i| prop_str(h.as_ref(), i, PropId::Path).as_deref() == Some("src/sub/deep/nib.bin")).unwrap();
    let (PropValue::U64(size), PropValue::U64(pack)) =
        (h.item_property(i, PropId::Size).unwrap(), h.item_property(i, PropId::PackSize).unwrap())
    else {
        panic!()
    };
    assert!(pack < size * 6 / 10, "{pack} {size}");
}

#[test]
fn lzx_compressed_matches_7zz() {
    if !have_7zz() {
        return;
    }
    let d = scratch("wiml");
    let src = std::fs::read(make_7zz_wim(d.path(), "t.wim")).unwrap();
    let arc = d.path().join("l.wim");
    std::fs::write(&arc, compress_wim(&src, Method::Lzx)).unwrap();
    assert!(test_7zz_ok(&arc, "wim"), "7zz rejects the test LZX encoder output");
    check_against_7zz(&arc);
}

#[test]
fn lzms_compressed_matches_7zz() {
    if !have_7zz() {
        return;
    }
    let d = scratch("wimz");
    let src = std::fs::read(make_7zz_wim(d.path(), "t.wim")).unwrap();
    let arc = d.path().join("z.wim");
    std::fs::write(&arc, compress_wim(&src, Method::Lzms)).unwrap();
    assert!(test_7zz_ok(&arc, "wim"), "7zz rejects the test LZMS encoder output");
    check_against_7zz(&arc);
    let h = open_path(create, &arc).unwrap();
    assert_eq!(h.archive_property(PropId::Method).unwrap(), PropValue::Str("LZMS:15".into()));
    let i = (0..h.num_items()).find(|&i| prop_str(h.as_ref(), i, PropId::Path).as_deref() == Some("src/sub/deep/nib.bin")).unwrap();
    let (PropValue::U64(size), PropValue::U64(pack)) =
        (h.item_property(i, PropId::Size).unwrap(), h.item_property(i, PropId::PackSize).unwrap())
    else {
        panic!()
    };
    assert!(pack < size * 6 / 10, "{pack} {size}");
}

#[test]
fn solid_lzms_matches_7zz() {
    if !have_7zz() {
        return;
    }
    let d = scratch("wimsol");
    let src = std::fs::read(make_7zz_wim(d.path(), "t.wim")).unwrap();
    let arc = d.path().join("s.esd");
    std::fs::write(&arc, solidify_wim(&src)).unwrap();
    assert!(test_7zz_ok(&arc, "wim"), "7zz rejects the test solid WIM");
    check_against_7zz(&arc);
    let mut h = open_path(create, &arc).unwrap();
    assert_eq!(h.archive_property(PropId::UnpackVer).unwrap(), PropValue::Str("0.14".into()));
    // extracting a subset in reverse order exercises the solid chunk cache
    let n = h.num_items();
    let idx: Vec<u32> = (0..n).rev().collect();
    let (_, res) = extract(h.as_mut(), Some(&idx));
    assert!(all_ok(&res), "{res:?}");
    // solid archives can't be updated
    assert_eq!(h.archive_property(PropId::ReadOnly).unwrap(), PropValue::Bool(true));
}

#[test]
fn split_swm_matches_7zz() {
    if !have_7zz() {
        return;
    }
    let d = scratch("wims");
    let src = std::fs::read(make_7zz_wim(d.path(), "t.wim")).unwrap();
    let (p1, p2) = split_wim(&src);
    let arc = d.path().join("s.swm");
    std::fs::write(&arc, p1).unwrap();
    std::fs::write(d.path().join("s2.swm"), p2).unwrap();
    assert!(test_7zz_ok(&arc, "wim"), "7zz rejects the test split set");
    check_against_7zz(&arc);
    let h = open_path(create, &arc).unwrap();
    assert_eq!(h.archive_property(PropId::NumVolumes).unwrap(), PropValue::U32(2));

    // without the second part the data streams are missing (like 7zz: data errors)
    let only = d.path().join("o.swm");
    std::fs::copy(&arc, &only).unwrap();
    let mut h = open_path(create, &only).unwrap();
    let r = test_all(h.as_mut());
    assert!(r.values().any(|&v| v == OpResult::DataError), "{r:?}");
    assert!(!test_7zz_ok(&only, "wim"));
}

#[test]
fn corrupted_data_is_reported() {
    if !have_7zz() {
        return;
    }
    let d = scratch("wimc");
    let src = std::fs::read(make_7zz_wim(d.path(), "t.wim")).unwrap();
    // flip a byte inside the first data stream ("hello\n" or the first stored file)
    let p = parse_wim(&src);
    let s = p.streams.iter().find(|s| !s.resource.is_metadata() && s.resource.pack_size > 0).unwrap();
    let mut bad = src.clone();
    bad[s.resource.offset as usize] ^= 0x55;
    let mut h = open_mem(create, bad).unwrap();
    let r = test_all(h.as_mut());
    assert!(r.values().any(|&v| v == OpResult::CrcError), "{r:?}");

    // the same with compressed data: data error or CRC error, never a panic
    let x = compress_wim(&src, Method::Xpress);
    let px = parse_wim(&x);
    for s in px.streams.iter().filter(|s| !s.resource.is_metadata()) {
        let mut b = x.clone();
        let o = (s.resource.offset + s.resource.pack_size / 2) as usize;
        b[o] ^= 0xFF;
        if let Ok(mut h) = open_mem(create, b) {
            let _ = test_all(h.as_mut());
        }
    }
}

#[test]
fn damaged_inputs_do_not_panic() {
    if !have_7zz() {
        return;
    }
    let d = scratch("wimd");
    let src = std::fs::read(make_7zz_wim(d.path(), "t.wim")).unwrap();
    for data in [src.clone(), compress_wim(&src, Method::Lzx), compress_wim(&src, Method::Lzms)] {
        let len = data.len();
        for cut in [0usize, 8, 0xD0, len / 3, len / 2, len - 100, len - 1] {
            if let Ok(mut h) = open_mem(create, data[..cut].to_vec()) {
                let _ = test_all(h.as_mut());
            }
        }
        let mut x = 12345u32;
        for _ in 0..300 {
            let mut b = data.clone();
            for _ in 0..4 {
                x = x.wrapping_mul(1103515245).wrapping_add(12345);
                let o = (x as usize >> 3) % len;
                b[o] = (x >> 20) as u8;
            }
            if let Ok(mut h) = open_mem(create, b) {
                for i in 0..h.num_items().min(64) {
                    for &p in h.item_prop_ids() {
                        let _ = h.item_property(i, p);
                    }
                }
                let _ = test_all(h.as_mut());
            }
        }
    }
    assert!(open_mem(create, b"MSWIM\0\0\0".to_vec()).is_err());
    assert!(open_mem(create, vec![0u8; 300]).is_err());
}
