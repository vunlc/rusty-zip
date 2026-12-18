//! APM handler tests: hdiutil-made Apple Partition Map disk (HFS+) and synthetic maps with 512
//! and 2048-byte blocks, compared with `reference/7zz l -slt -tAPM` / `x`.

mod img_common;
use img_common::*;
use sz_core::{InArchive, PropId, PropValue};
use sz_formats::apm::ApmHandler;

fn create() -> Box<dyn InArchive> {
    Box::new(ApmHandler::new())
}

fn check_file(p: &std::path::Path) -> Box<dyn InArchive> {
    let mut h = open_path(create, p).unwrap();
    if have_7zz() {
        compare_listing(h.as_ref(), p, "APM", &[]);
        compare_extract(h.as_mut(), p, "APM");
    }
    let (data, r) = extract(h.as_mut(), None);
    assert!(all_ok(&r));
    for i in 0..h.num_items() {
        let s = h.item_stream(i).unwrap().unwrap();
        assert_eq!(read_stream_all(&s), data[&i]);
    }
    h
}

struct Ent<'a> {
    start: u32,
    num: u32,
    flags: u32,
    name: &'a str,
    ty: &'a str,
}

/// DDM with `block_size`, map entries in consecutive blocks starting at block 1.
fn synthetic_apm(block_size: usize, total_blocks: u32, ents: &[Ent]) -> Vec<u8> {
    let mut d = sz_testutil::gen_data(sz_testutil::DataKind::Text, total_blocks as usize * block_size, 3);
    d[..block_size].fill(0);
    d[0] = b'E';
    d[1] = b'R';
    d[2..4].copy_from_slice(&(block_size as u16).to_be_bytes());
    d[4..8].copy_from_slice(&total_blocks.to_be_bytes());
    for (i, e) in ents.iter().enumerate() {
        let off = (i + 1) * block_size;
        let b = &mut d[off..off + block_size];
        b.fill(0);
        b[0] = b'P';
        b[1] = b'M';
        b[4..8].copy_from_slice(&(ents.len() as u32).to_be_bytes());
        b[8..12].copy_from_slice(&e.start.to_be_bytes());
        b[12..16].copy_from_slice(&e.num.to_be_bytes());
        b[0x10..0x10 + e.name.len()].copy_from_slice(e.name.as_bytes());
        b[0x30..0x30 + e.ty.len()].copy_from_slice(e.ty.as_bytes());
        b[0x58..0x5C].copy_from_slice(&e.flags.to_be_bytes());
    }
    d
}

#[test]
fn synthetic_512() {
    let dir = scratch("apm");
    let ents = [
        Ent { start: 1, num: 63, flags: 3, name: "Apple", ty: "Apple_partition_map" },
        Ent { start: 64, num: 100, flags: 0x33, name: "disk", ty: "Apple_HFS" },
        Ent { start: 164, num: 20, flags: 0x4000_0013 | (1 << 12), name: "", ty: "Apple_Free" },
        Ent { start: 184, num: 50, flags: 0x3, name: "Driver", ty: "Apple_Driver43" },
    ];
    let p = dir.path().join("synth.apm");
    std::fs::write(&p, synthetic_apm(512, 300, &ents)).unwrap();
    let h = check_file(&p);
    assert_eq!(prop_str(h.as_ref(), 1, PropId::Path).unwrap(), "disk.hfs");
    assert_eq!(h.archive_property(PropId::PhySize).unwrap(), PropValue::U64(300 * 512));
}

#[test]
fn synthetic_2048() {
    let dir = scratch("apm2k");
    let ents = [
        Ent { start: 1, num: 3, flags: 3, name: "Apple", ty: "Apple_partition_map" },
        Ent { start: 4, num: 40, flags: 0x33, name: "disk", ty: "Apple_HFS" },
    ];
    let p = dir.path().join("synth2k.apm");
    std::fs::write(&p, synthetic_apm(2048, 64, &ents)).unwrap();
    let h = check_file(&p);
    assert_eq!(h.archive_property(PropId::ClusterSize).unwrap(), PropValue::U32(2048));
}

#[test]
fn hdiutil_apm() {
    if !have_hdiutil() {
        return;
    }
    let dir = scratch("apmhd");
    let dmg = dir.path().join("disk.dmg");
    if !hdiutil_create(&dmg, "8m", "HFS+", "SPUD", "TAPM") {
        return;
    }
    let Some(raw) = hdiutil_to_raw(&dmg, &dir.path().join("disk")) else { return };
    let h = check_file(&raw);
    assert_eq!(h.archive_property(PropId::MainSubfile).unwrap(), PropValue::U32(1));
}

#[test]
fn rejects() {
    assert!(open_mem(create, vec![0u8; 2048]).is_err());
    let mut d = synthetic_apm(512, 10, &[Ent { start: 1, num: 1, flags: 3, name: "a", ty: "b" }]);
    d[512] = b'X';
    assert!(open_mem(create, d).is_err());
}
