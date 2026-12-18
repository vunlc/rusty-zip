//! MBR handler tests: hdiutil-made MBR disk (FAT partition) and a synthetic MBR with an
//! extended partition chain, compared with `reference/7zz l -slt -tMBR` / `x`.

mod img_common;
use img_common::*;
use std::path::Path;
use sz_core::{InArchive, PropId, PropValue};
use sz_formats::mbr::{EXTRA_PROP_NAMES, MbrHandler};

fn create() -> Box<dyn InArchive> {
    Box::new(MbrHandler::new())
}

/// Checks the handler-defined props (Primary, Begin CHS, End CHS) against 7zz.
fn check_extra(path: &Path) {
    let slt = slt_7zz(path, "MBR");
    let mut h = MbrHandler::new();
    let s: sz_core::InStreamRef = std::sync::Arc::new(sz_core::stream::FileInStream::open(path).unwrap());
    h.open(s, None, &sz_core::NoOpenCallback).unwrap();
    for (i, b) in slt.items.iter().enumerate() {
        let extra = h.extra_item_props(i as u32);
        for name in EXTRA_PROP_NAMES {
            let ours = extra.iter().find(|(n, _)| *n == name).map(|(_, v)| match v {
                PropValue::Bool(b) => {
                    if *b {
                        "+".to_string()
                    } else {
                        "-".to_string()
                    }
                }
                PropValue::Str(s) => s.clone(),
                PropValue::Empty => String::new(),
                v => format!("{v:?}"),
            });
            // 7zz prints every column of an item, with an empty value when the prop is empty.
            assert_eq!(ours.unwrap_or_default(), b.get(name).cloned().unwrap_or_default(), "item {i} {name}");
        }
    }
}

fn put_part(sec: &mut [u8], i: usize, status: u8, ty: u8, lba: u32, num: u32, chs: [u8; 3]) {
    let p = &mut sec[0x1BE + 16 * i..0x1BE + 16 * (i + 1)];
    p[0] = status;
    p[1..4].copy_from_slice(&chs);
    p[4] = ty;
    p[5..8].copy_from_slice(&chs);
    p[8..12].copy_from_slice(&lba.to_le_bytes());
    p[12..16].copy_from_slice(&num.to_le_bytes());
}

/// MBR with two primaries, an extended partition holding two logical partitions, and a tail.
fn synthetic_mbr() -> Vec<u8> {
    let total_sectors = 4096usize;
    let mut d = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, total_sectors * 512, 99);
    let set_sig = |d: &mut [u8], lba: usize| {
        let s = &mut d[lba * 512..lba * 512 + 512];
        s[0x1BE..0x1FE].fill(0);
        s[0x1FE] = 0x55;
        s[0x1FF] = 0xAA;
    };
    set_sig(&mut d, 0);
    d[0x1B8..0x1BC].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    {
        let s = &mut d[..512];
        put_part(s, 0, 0x80, 0x83, 63, 500, [1, 1, 0]);
        put_part(s, 1, 0x00, 0x0C, 600, 300, [0, 0, 0]);
        put_part(s, 2, 0x00, 0x05, 1000, 2000, [0, 0, 0]);
    }
    // EBR 1 at 1000: logical at 1000+63 (100 sectors), next EBR at base+200
    set_sig(&mut d, 1000);
    {
        let s = &mut d[1000 * 512..1001 * 512];
        put_part(s, 0, 0, 0x07, 63, 100, [0, 0, 0]);
        put_part(s, 1, 0, 0x05, 200, 300, [0, 0, 0]);
    }
    set_sig(&mut d, 1200);
    {
        let s = &mut d[1200 * 512..1201 * 512];
        put_part(s, 0, 0, 0x8E, 63, 200, [0, 0, 0]);
    }
    d
}

#[test]
fn synthetic_extended_chain() {
    let dir = scratch("mbr");
    let p = dir.path().join("synth.mbr");
    std::fs::write(&p, synthetic_mbr()).unwrap();
    let mut h = open_path(create, &p).unwrap();
    let paths: Vec<String> = (0..h.num_items()).map(|i| prop_str(h.as_ref(), i, PropId::Path).unwrap()).collect();
    assert!(paths.len() >= 4, "{paths:?}");
    // the user-defined columns through the trait: every item lists all of them, in kProps order
    for i in 0..h.num_items() {
        let user: Vec<&str> = h.user_item_props(i).iter().map(|(n, _)| *n).collect();
        assert_eq!(user, EXTRA_PROP_NAMES, "item {i}");
    }
    assert_eq!(h.user_item_props(0)[0].1, PropValue::Bool(true));
    assert_eq!(check_prop_layouts(h.as_ref(), Some(0)).1, EXTRA_PROP_NAMES);
    if have_7zz() {
        compare_listing(h.as_ref(), &p, "MBR", &[]);
        compare_extract(h.as_mut(), &p, "MBR");
        check_extra(&p);
    }
    // random access through item streams equals extracted data
    let (data, _) = extract(h.as_mut(), None);
    for i in 0..h.num_items() {
        let s = h.item_stream(i).unwrap().unwrap();
        assert_eq!(read_stream_all(&s), data[&i]);
    }
}

#[test]
fn hdiutil_mbr_fat() {
    if !have_hdiutil() {
        return;
    }
    let dir = scratch("mbrfat");
    let dmg = dir.path().join("disk.dmg");
    if !hdiutil_create(&dmg, "8m", "MS-DOS", "MBRSPUD", "TMBR") {
        return;
    }
    {
        let Some(att) = hdiutil_attach(&dmg) else { return };
        if let Some(m) = &att.mount {
            std::fs::write(m.join("HELLO.TXT"), b"hello from mbr").unwrap();
            std::fs::write(m.join("data.bin"), sz_testutil::gen_data(sz_testutil::DataKind::Random, 300_000, 5)).unwrap();
        }
    }
    let Some(raw) = hdiutil_to_raw(&dmg, &dir.path().join("disk")) else { return };
    let mut h = open_path(create, &raw).unwrap();
    assert_eq!(h.num_items(), 1);
    assert_eq!(h.archive_property(PropId::MainSubfile).unwrap(), PropValue::U32(0));
    if have_7zz() {
        compare_listing(h.as_ref(), &raw, "MBR", &[]);
        compare_extract(h.as_mut(), &raw, "MBR");
        check_extra(&raw);
    }
    // nested: MBR -> FAT
    let s = h.item_stream(0).unwrap().unwrap();
    let mut fat = open_stream(sz_formats::fat::arc_info().create, s).unwrap();
    let names: Vec<String> = (0..fat.num_items()).filter_map(|i| prop_str(fat.as_ref(), i, PropId::Path)).collect();
    assert!(names.iter().any(|n| n == "HELLO.TXT"), "{names:?}");
    let idx = names.iter().position(|n| n == "HELLO.TXT").unwrap() as u32;
    let (d, r) = extract(fat.as_mut(), Some(&[idx]));
    assert!(all_ok(&r));
    assert_eq!(d[&idx], b"hello from mbr");
}

#[test]
fn rejects_non_mbr() {
    assert!(open_mem(create, vec![0u8; 4096]).is_err());
    assert!(open_mem(create, vec![]).is_err());
    let mut d = synthetic_mbr();
    d[0x1BE] = 0x42; // bad status byte
    assert!(open_mem(create, d).is_err());
}

#[path = "dfvfs_common/mod.rs"]
mod dfvfs;

/// Real-world images from dfVFS (tests/fixtures/mbr/README.md): a primary and a logical
/// (extended chain) Linux partition plus unallocated tail, and an MBR whose Linux partition
/// holds a GPT disk (opened through `item_stream`, as 7-Zip opens the nested level).
#[test]
fn dfvfs_images_match_7zz() {
    let dir = scratch("mbr-dfvfs");
    let p = dfvfs::unpack("mbr", "mbr.raw", dir.path());
    let h = dfvfs::check_against_7zz(create, &p, "MBR", &[]);
    assert_eq!(h.num_items(), 3);
    assert_eq!(h.item_property(1, PropId::Offset).unwrap(), PropValue::U64(67072));
    let p = dfvfs::unpack("mbr", "gpt_in_mbr.raw", dir.path());
    let mut h = dfvfs::check_against_7zz(create, &p, "MBR", &[]);
    assert_eq!(h.num_items(), 2);
    let s = h.item_stream(0).unwrap().unwrap();
    let g = open_stream(|| Box::new(sz_formats::gpt::GptHandler::new()), s).unwrap();
    assert_eq!(g.num_items(), 1);
    assert_eq!(prop_str(g.as_ref(), 0, PropId::Path).as_deref(), Some("0.Linux filesystem.img"));
}
