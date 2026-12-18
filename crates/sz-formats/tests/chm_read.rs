//! CHM handler tests: tests/fixtures/chm/testChm.chm (see README.md) compared with
//! `reference/7zz` (listing and extracted bytes), plus robustness on damaged copies.

mod cab_common;
use cab_common::*;
use std::path::PathBuf;
use sz_core::{OpResult, PropId, PropValue};
use sz_formats::chm;

fn fx(name: &str) -> PathBuf {
    fixture_dir("chm").join(name)
}

fn create() -> Box<dyn sz_core::InArchive> {
    (chm::arc_info().create)()
}

fn create_hxs() -> Box<dyn sz_core::InArchive> {
    (chm::hxs_arc_info().create)()
}

#[test]
fn listing_and_extract_match_7zz() {
    let p = fx("testChm.chm");
    let mut h = open_path(create, &p).unwrap();
    assert_eq!(h.num_items(), 92);
    if !have_7zz() {
        let r = test_all(h.as_mut());
        assert!(all_ok(&r), "{r:?}");
        return;
    }
    compare_listing(h.as_ref(), &p, "chm", &[]);
    compare_extract(h.as_mut(), &p, "chm");
}

#[test]
fn extract_subsets() {
    // extracting single items / sparse index sets must give the same bytes as a full run
    let p = fx("testChm.chm");
    let mut h = open_path(create, &p).unwrap();
    let (all, _) = extract(h.as_mut(), None);
    let n = h.num_items();
    for step in [1u32, 3, 7, 13] {
        let idx: Vec<u32> = (0..n).step_by(step as usize).collect();
        let (part, res) = extract(h.as_mut(), Some(&idx));
        for i in &idx {
            if matches!(h.item_property(*i, PropId::IsDir).unwrap(), PropValue::Bool(true)) {
                continue;
            }
            assert_eq!(res.get(i), Some(&OpResult::Ok));
            assert_eq!(part.get(i), all.get(i), "item {i} step {step}");
        }
    }
}

#[test]
fn not_hxs() {
    assert!(open_path(create_hxs, &fx("testChm.chm")).is_err());
}

#[test]
fn damaged_inputs_do_not_panic() {
    let data = std::fs::read(fx("testChm.chm")).unwrap();
    for cut in [0usize, 10, 0x60, 0x100, 0x1000, 0x4000, 50_000, 100_000, data.len() - 1] {
        if let Ok(mut h) = open_mem(create, data[..cut].to_vec()) {
            let _ = h.extract(None, true, &MemExtract::default());
        }
    }
    let mut rng = sz_testutil::Rng::new(7);
    for _ in 0..60 {
        let mut d = data.clone();
        for _ in 0..4 {
            let i = rng.below(d.len() as u64) as usize;
            d[i] ^= 1 << rng.below(8);
        }
        if let Ok(mut h) = open_mem(create, d) {
            let _ = h.extract(None, true, &MemExtract::default());
        }
    }
}
