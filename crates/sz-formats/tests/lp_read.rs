//! Android LP ("super" dynamic partitions) handler tests: a test-only lpmake-like writer,
//! compared with reference 7zz.

mod img_common;
use img_common::*;
use sz_core::{InArchive, OpResult, PropId, PropValue};
use sz_formats::lp;

fn sha256(d: &[u8]) -> [u8; 32] {
    sz_hash::sha256::sha256(d)
}

fn name36(s: &str) -> [u8; 36] {
    let mut n = [0u8; 36];
    n[..s.len()].copy_from_slice(s.as_bytes());
    n
}

struct Part {
    name: &'static str,
    attrs: u32,
    /// (num_sectors, target_type, target_data (sector))
    extents: Vec<(u64, u32, u64)>,
}

const MAX_META: u32 = 4096;
const FIRST_LOGICAL_SECTOR: u64 = 2048; // 1 MiB

/// Builds a super image; `data` is placed at FIRST_LOGICAL_SECTOR*512.
fn build(parts: &[Part], data: &[u8], header12: bool) -> Vec<u8> {
    let total = FIRST_LOGICAL_SECTOR as usize * 512 + data.len();
    let mut img = vec![0u8; total];
    // geometry
    let mut g = vec![0u8; 0x34];
    g[..8].copy_from_slice(&lp::SIGNATURE);
    g[4..8].copy_from_slice(&0x34u32.to_le_bytes()); // struct_size (signature includes it)
    g[40..44].copy_from_slice(&MAX_META.to_le_bytes());
    g[44..48].copy_from_slice(&1u32.to_le_bytes());
    g[48..52].copy_from_slice(&4096u32.to_le_bytes());
    let cs = sha256(&g);
    g[8..40].copy_from_slice(&cs);
    img[4096..4096 + 0x34].copy_from_slice(&g);
    img[8192..8192 + 0x34].copy_from_slice(&g);
    // tables
    let mut parts_t = Vec::new();
    let mut ext_t = Vec::new();
    let mut ext_index = 0u32;
    for p in parts {
        parts_t.extend_from_slice(&name36(p.name));
        parts_t.extend_from_slice(&p.attrs.to_le_bytes());
        parts_t.extend_from_slice(&ext_index.to_le_bytes());
        parts_t.extend_from_slice(&(p.extents.len() as u32).to_le_bytes());
        parts_t.extend_from_slice(&0u32.to_le_bytes()); // group 0
        for &(ns, ty, td) in &p.extents {
            ext_t.extend_from_slice(&ns.to_le_bytes());
            ext_t.extend_from_slice(&ty.to_le_bytes());
            ext_t.extend_from_slice(&td.to_le_bytes());
            ext_t.extend_from_slice(&0u32.to_le_bytes());
            ext_index += 1;
        }
    }
    let mut groups_t = Vec::new();
    groups_t.extend_from_slice(&name36("default"));
    groups_t.extend_from_slice(&0u32.to_le_bytes());
    groups_t.extend_from_slice(&0u64.to_le_bytes());
    let mut dev_t = Vec::new();
    dev_t.extend_from_slice(&FIRST_LOGICAL_SECTOR.to_le_bytes());
    dev_t.extend_from_slice(&(1u32 << 20).to_le_bytes());
    dev_t.extend_from_slice(&0u32.to_le_bytes());
    dev_t.extend_from_slice(&(total as u64).to_le_bytes());
    dev_t.extend_from_slice(&name36("super"));
    dev_t.extend_from_slice(&0u32.to_le_bytes());
    let mut tables = Vec::new();
    let desc = |off: usize, n: usize, sz: usize| {
        let mut d = Vec::new();
        d.extend_from_slice(&(off as u32).to_le_bytes());
        d.extend_from_slice(&(n as u32).to_le_bytes());
        d.extend_from_slice(&(sz as u32).to_le_bytes());
        d
    };
    let d_parts = desc(0, parts.len(), 52);
    tables.extend_from_slice(&parts_t);
    let d_ext = desc(tables.len(), ext_t.len() / 24, 24);
    tables.extend_from_slice(&ext_t);
    let d_groups = desc(tables.len(), 1, 48);
    tables.extend_from_slice(&groups_t);
    let d_dev = desc(tables.len(), 1, 64);
    tables.extend_from_slice(&dev_t);
    let hsize = if header12 { 256 } else { 128 };
    let mut h = vec![0u8; hsize];
    h[0..4].copy_from_slice(&0x414C5030u32.to_le_bytes());
    h[4..6].copy_from_slice(&10u16.to_le_bytes());
    h[6..8].copy_from_slice(&(if header12 { 2u16 } else { 0 }).to_le_bytes());
    h[8..12].copy_from_slice(&(hsize as u32).to_le_bytes());
    h[44..48].copy_from_slice(&(tables.len() as u32).to_le_bytes());
    h[48..80].copy_from_slice(&sha256(&tables));
    h[80..92].copy_from_slice(&d_parts);
    h[92..104].copy_from_slice(&d_ext);
    h[104..116].copy_from_slice(&d_groups);
    h[116..128].copy_from_slice(&d_dev);
    if header12 {
        h[128..132].copy_from_slice(&1u32.to_le_bytes()); // VIRTUAL_AB
    }
    let cs = sha256(&h);
    h[12..44].copy_from_slice(&cs);
    let mpos = 12288;
    img[mpos..mpos + hsize].copy_from_slice(&h);
    img[mpos + hsize..mpos + hsize + tables.len()].copy_from_slice(&tables);
    // backup copy of slot 0
    let bpos = mpos + MAX_META as usize;
    img.copy_within(mpos..mpos + MAX_META as usize, bpos);
    let dpos = FIRST_LOGICAL_SECTOR as usize * 512;
    img[dpos..].copy_from_slice(data);
    img
}

fn sample(header12: bool) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let data = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 96 * 1024, 5);
    let s = FIRST_LOGICAL_SECTOR;
    let parts = vec![
        // system: 16 KiB linear, 8 KiB zero, empty extent, 4 KiB linear (from data+64K)
        Part { name: "system_a", attrs: 1, extents: vec![(32, 0, s), (16, 1, 0), (0, 0, s), (8, 0, s + 128)] },
        Part { name: "vendor_a", attrs: 0, extents: vec![(64, 0, s + 32)] },
        Part { name: "odm_b", attrs: 2 | 8, extents: vec![] },
    ];
    let img = build(&parts, &data, header12);
    let mut sys = data[..16384].to_vec();
    sys.extend_from_slice(&[0u8; 8192]);
    sys.extend_from_slice(&data[65536..65536 + 4096]);
    let vendor = data[16384..16384 + 32768].to_vec();
    (img, sys, vendor, data)
}

#[test]
fn lp_basic() {
    let (img, sys, vendor, _) = sample(true);
    let mut h = open_mem(lp::arc_info().create, img.clone()).unwrap();
    assert_eq!(h.num_items(), 3);
    assert_eq!(prop_str(h.as_ref(), 0, PropId::Path).unwrap(), "system_a.img");
    assert_eq!(prop_str(h.as_ref(), 1, PropId::Path).unwrap(), "vendor_a.img");
    assert_eq!(prop_str(h.as_ref(), 2, PropId::Path).unwrap(), "odm_b");
    assert_eq!(prop_str(h.as_ref(), 0, PropId::Method).unwrap(), "RAW ZERO");
    assert_eq!(prop_str(h.as_ref(), 0, PropId::Characts).unwrap(), "group:0 READONLY");
    assert_eq!(prop_str(h.as_ref(), 2, PropId::Characts).unwrap(), "group:0 SLOT_SUFFIXED DISABLED");
    assert_eq!(h.item_property(0, PropId::Size).unwrap(), PropValue::U64(sys.len() as u64));
    assert_eq!(h.item_property(0, PropId::PackSize).unwrap(), PropValue::U64(20480));
    assert_eq!(h.item_property(1, PropId::Offset).unwrap(), PropValue::U64((FIRST_LOGICAL_SECTOR + 32) * 512));
    assert_eq!(h.archive_property(PropId::UnpackVer).unwrap(), PropValue::Str("10.2".into()));
    assert_eq!(h.archive_property(PropId::Name).unwrap(), PropValue::Str("super.lpimg".into()));
    assert_eq!(h.archive_property(PropId::PhySize).unwrap(), PropValue::U64(img.len() as u64));
    assert_eq!(h.archive_property(PropId::MainSubfile).unwrap(), PropValue::Empty);
    let c = prop_str_arc(h.as_ref(), PropId::Comment);
    assert!(c.contains("flags: VIRTUAL_AB\n"), "{c}");
    assert!(c.contains("  default maximum_size=0 flags=0\n"), "{c}");
    let (d, r) = extract(h.as_mut(), None);
    assert!(all_ok(&r), "{r:?}");
    assert!(d[&0] == sys);
    assert!(d[&1] == vendor);
    assert!(d[&2].is_empty());
    let s = h.item_stream(0).unwrap().unwrap();
    assert!(read_stream_all(&s) == sys);
    let mut b = [0u8; 64];
    s.read_exact_at(16384 + 8192 - 32, &mut b).unwrap();
    assert_eq!(&b[..32], &[0u8; 32]);
    assert_eq!(&b[32..], &sys[16384 + 8192..16384 + 8192 + 32]);
}

fn prop_str_arc(h: &dyn InArchive, id: PropId) -> String {
    match h.archive_property(id).unwrap() {
        PropValue::Str(s) => s,
        _ => String::new(),
    }
}

#[test]
fn lp_bad_checksum() {
    let (mut img, ..) = sample(false);
    img[12288 + 200] ^= 1; // tables
    assert!(open_mem(lp::arc_info().create, img).is_err());
    assert!(open_mem(lp::arc_info().create, vec![0u8; 20000]).is_err());
}

#[test]
fn lp_vs_7zz() {
    if !have_7zz() {
        return;
    }
    for header12 in [false, true] {
        let (img, ..) = sample(header12);
        let dir = scratch("lp");
        let p = dir.path().join("super.img");
        std::fs::write(&p, &img).unwrap();
        let mut h = open_path(lp::arc_info().create, &p).unwrap();
        // 7zz's multi-line printer drops the trailing LF of Comment: compare it separately.
        let slt = compare_listing(h.as_ref(), &p, "LP", &["Comment"]);
        let c = prop_str_arc(h.as_ref(), PropId::Comment);
        assert_eq!(c.trim_end_matches('\n'), slt.arc["Comment"]);
        compare_extract(h.as_mut(), &p, "LP");
        let r = test_all(h.as_mut());
        assert!(r.values().all(|&v| v == OpResult::Ok));
    }
}
