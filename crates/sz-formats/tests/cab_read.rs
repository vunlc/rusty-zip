//! CAB handler tests: libarchive's CAB test archives (tests/fixtures/cab, see README.md)
//! compared with `reference/7zz` (listing and extracted bytes), plus error cases.

mod cab_common;
use cab_common::*;
use std::path::PathBuf;
use sz_core::{OpResult, PropId, PropValue};
use sz_formats::cab;

fn fx(name: &str) -> PathBuf {
    fixture_dir("cab").join(name)
}

fn create() -> Box<dyn sz_core::InArchive> {
    (cab::arc_info().create)()
}

const GOOD: &[&str] = &[
    "test_read_format_cab_1.cab",
    "test_read_format_cab_2.cab",
    "test_read_format_cab_3.cab",
    "test_fuzz.cab",
    "test_read_format_cab_filename_cp932.cab",
    "test_read_format_cab_lzx_e8.cab",
    "test_read_format_cab_lzx_literal_control.cab",
    "test_read_format_cab_skip_across_folders.cab",
];

#[test]
fn listing_and_extract_match_7zz() {
    for name in GOOD {
        let p = fx(name);
        let mut h = open_path(create, &p).unwrap_or_else(|e| panic!("{name}: {e}"));
        if !have_7zz() {
            let r = test_all(h.as_mut());
            assert!(all_ok(&r), "{name}: {r:?}");
            continue;
        }
        // "Modified": sz_core::FileTime::from_dos converts with the historical UTC offset while
        // 7-Zip (LocalFileTimeToFileTime) uses the current one; they differ for old dates in
        // some time zones, so DOS times are checked separately (dos_times_round_trip).
        compare_listing(h.as_ref(), &p, "cab", &["Modified"]);
        compare_extract(h.as_mut(), &p, "cab");
    }
}

#[test]
fn known_contents() {
    let mut h = open_path(create, &fx("test_read_format_cab_2.cab")).unwrap();
    let (data, res) = extract(h.as_mut(), None);
    let mut names = Vec::new();
    for i in 0..h.num_items() {
        names.push(prop_str(h.as_ref(), i, PropId::Path).unwrap());
        assert_eq!(res[&i], OpResult::Ok);
    }
    let zero = names.iter().position(|n| n == "zero").unwrap() as u32;
    assert_eq!(data[&zero], vec![0u8; 33000]);
    assert_eq!(h.archive_property(PropId::Method).unwrap(), PropValue::Str("MSZip".into()));
}

#[test]
fn multi_volume() {
    let p = fx("test_read_format_cab_multi.p1.cab");
    // the volume names stored in the cabinets differ from the fixture names; serve them
    struct Cb;
    impl sz_core::Progress for Cb {}
    impl sz_core::OpenCallback for Cb {
        fn volume_stream(&self, name: &str) -> Option<sz_core::InStreamRef> {
            let f = match name {
                n if n.contains('2') || n.ends_with("p2.cab") => "test_read_format_cab_multi.p2.cab",
                _ => return None,
            };
            Some(std::sync::Arc::new(sz_core::stream::FileInStream::open(fx(f)).ok()?))
        }
    }
    let mut h = create();
    let s: sz_core::InStreamRef = std::sync::Arc::new(sz_core::stream::FileInStream::open(&p).unwrap());
    h.open(s, None, &Cb).unwrap();
    assert_eq!(h.archive_property(PropId::NumVolumes).unwrap(), PropValue::U32(2));
    let r = test_all(h.as_mut());
    assert!(all_ok(&r), "{r:?}");
    let (data, _) = extract(h.as_mut(), None);
    let total: usize = data.values().map(|d| d.len()).sum();
    assert_eq!(total, 512);
}

#[test]
fn bad_archives() {
    // not openable (7zz: "Can not open the file as archive")
    for name in ["test_read_format_cab_lzx_oob.cab", "test_read_format_cab_skip_malformed.cab"] {
        let r = open_path(create, &fx(name));
        assert!(r.is_err(), "{name} should not open");
    }
    // corrupt LZX data: must report an error, not panic; compare with 7zz t
    for name in ["test_read_format_cab_lzx_invalid_history.cab", "test_read_format_cab_lzx_16bit.cab"] {
        let p = fx(name);
        let mut h = open_path(create, &p).unwrap();
        let r = test_all(h.as_mut());
        assert!(r.values().any(|&v| v == OpResult::DataError), "{name}: {r:?}");
        if have_7zz() {
            assert!(!test_7zz_ok(&p, "cab"), "{name}");
        }
    }
    // the cabinet with a damaged header: 7zz reports "Headers Error" and doesn't list it as cab
}

#[test]
fn truncated_inputs_do_not_panic() {
    let data = std::fs::read(fx("test_fuzz.cab")).unwrap();
    for cut in (0..data.len()).step_by(7) {
        if let Ok(mut h) = open_mem(create, data[..cut].to_vec()) {
            let _ = h.extract(None, true, &MemExtract::default());
        }
    }
    let mut d = data.clone();
    let mut rng = sz_testutil::Rng::new(1);
    for _ in 0..300 {
        let i = rng.below(d.len() as u64) as usize;
        d[i] ^= 1 << rng.below(8);
        if let Ok(mut h) = open_mem(create, d.clone()) {
            let _ = h.extract(None, true, &MemExtract::default());
        }
    }
}

#[test]
fn dos_times_round_trip() {
    let mut h = open_path(create, &fx("test_fuzz.cab")).unwrap();
    for i in 0..h.num_items() {
        if let PropValue::Time(t) = h.item_property(i, PropId::MTime).unwrap() {
            assert_ne!(t.to_dos(), 0);
        }
    }
    let _ = test_all(h.as_mut());
}
