//! Split handler tests: `name.001`, `name.002`, ... and `xaa`, `xab` volumes joined into one item,
//! compared with `reference/7zz l -slt -tSplit` / `x`.

mod img_common;
use img_common::*;
use sz_core::{InArchive, PropId, PropValue};
use sz_formats::split::SplitHandler;

fn create() -> Box<dyn InArchive> {
    Box::new(SplitHandler::new())
}

fn write_vols(dir: &std::path::Path, names: &[&str], data: &[u8], chunk: usize) {
    for (i, c) in data.chunks(chunk).enumerate() {
        std::fs::write(dir.join(names[i]), c).unwrap();
    }
}

#[test]
fn numbered_volumes() {
    let dir = scratch("split");
    let data = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 2_500_000, 11);
    write_vols(dir.path(), &["data.bin.001", "data.bin.002", "data.bin.003"], &data, 1_000_000);
    let first = dir.path().join("data.bin.001");
    let mut h = open_path(create, &first).unwrap();
    assert_eq!(h.num_items(), 1);
    assert_eq!(prop_str(h.as_ref(), 0, PropId::Path).unwrap(), "data.bin");
    assert_eq!(h.archive_property(PropId::NumVolumes).unwrap(), PropValue::U32(3));
    assert_eq!(h.archive_property(PropId::PhySize).unwrap(), PropValue::U64(1_000_000));
    if have_7zz() {
        compare_listing(h.as_ref(), &first, "Split", &[]);
        compare_extract(h.as_mut(), &first, "Split");
    }
    let (d, r) = extract(h.as_mut(), None);
    assert!(all_ok(&r));
    assert!(d[&0] == data);
    let s = h.item_stream(0).unwrap().unwrap();
    let mut buf = vec![0u8; 5000];
    s.read_exact_at(999_000, &mut buf).unwrap();
    assert_eq!(buf[..], data[999_000..1_004_000]);
}

#[test]
fn latin_volumes() {
    let dir = scratch("splitaa");
    let data = sz_testutil::gen_data(sz_testutil::DataKind::Text, 70_000, 12);
    write_vols(dir.path(), &["xaa", "xab", "xac"], &data, 30_000);
    let first = dir.path().join("xaa");
    let mut h = open_path(create, &first).unwrap();
    assert_eq!(prop_str(h.as_ref(), 0, PropId::Path).unwrap(), "x");
    if have_7zz() {
        compare_listing(h.as_ref(), &first, "Split", &[]);
        compare_extract(h.as_mut(), &first, "Split");
    }
}

#[test]
fn single_volume_rules() {
    let dir = scratch("split1");
    std::fs::write(dir.path().join("a.001"), b"abc").unwrap();
    std::fs::write(dir.path().join("baa"), b"abc").unwrap();
    // a single "*.001" is accepted; a single latin-postfix volume is not
    assert!(open_path(create, &dir.path().join("a.001")).is_ok());
    assert!(open_path(create, &dir.path().join("baa")).is_err());
    // a name without a volume number is rejected; no name at all too
    std::fs::write(dir.path().join("plain.txt"), b"abc").unwrap();
    assert!(open_path(create, &dir.path().join("plain.txt")).is_err());
    assert!(open_mem(create, b"abc".to_vec()).is_err());
}
