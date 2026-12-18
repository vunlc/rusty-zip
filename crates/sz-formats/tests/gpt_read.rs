//! GPT handler tests: hdiutil-made GPT disk and a synthetic GPT with several partition types,
//! names and attribute flags, compared with `reference/7zz l -slt -tGPT` / `x`.

mod img_common;
use img_common::*;
use sz_core::{InArchive, PropId};
use sz_formats::gpt::GptHandler;

fn create() -> Box<dyn InArchive> {
    Box::new(GptHandler::new())
}

fn crc(d: &[u8]) -> u32 {
    sz_hash::crc32_update(0, d)
}

/// Parses "XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX" into on-disk (mixed-endian) GUID bytes.
fn guid(s: &str) -> [u8; 16] {
    let h: Vec<u8> =
        s.replace('-', "").as_bytes().chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap()).collect();
    let mut g = [0u8; 16];
    g[0..4].copy_from_slice(&[h[3], h[2], h[1], h[0]]);
    g[4..6].copy_from_slice(&[h[5], h[4]]);
    g[6..8].copy_from_slice(&[h[7], h[6]]);
    g[8..16].copy_from_slice(&h[8..16]);
    g
}

struct Part<'a> {
    ty: &'a str,
    first: u64,
    last: u64,
    flags: u64,
    name: &'a str,
}

fn synthetic_gpt(parts: &[Part], total_sectors: u64, ssl: u32) -> Vec<u8> {
    let ss = 1usize << ssl;
    let mut d = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, total_sectors as usize * ss, 7);
    // protective MBR
    d[..512].fill(0);
    d[0x1BE + 4] = 0xEE;
    d[0x1BE + 8..0x1BE + 12].copy_from_slice(&1u32.to_le_bytes());
    d[0x1BE + 12..0x1BE + 16].copy_from_slice(&((total_sectors - 1) as u32).to_le_bytes());
    d[0x1FE] = 0x55;
    d[0x1FF] = 0xAA;
    // entries (128 x 128 bytes) at LBA 2
    let num_entries = 128usize;
    let mut table = vec![0u8; num_entries * 128];
    for (i, p) in parts.iter().enumerate() {
        let e = &mut table[i * 128..(i + 1) * 128];
        e[0..16].copy_from_slice(&guid(p.ty));
        e[16..32].copy_from_slice(&guid(&format!("{:08X}-1111-2222-3333-444455556666", 0xA0 + i)));
        e[32..40].copy_from_slice(&p.first.to_le_bytes());
        e[40..48].copy_from_slice(&p.last.to_le_bytes());
        e[48..56].copy_from_slice(&p.flags.to_le_bytes());
        for (k, u) in p.name.encode_utf16().enumerate() {
            e[56 + 2 * k..58 + 2 * k].copy_from_slice(&u.to_le_bytes());
        }
    }
    let table_off = 2 * ss;
    d[table_off..table_off + table.len()].copy_from_slice(&table);
    // header at LBA 1
    let mut hdr = vec![0u8; ss];
    hdr[0..12].copy_from_slice(b"EFI PART\x00\x00\x01\x00");
    hdr[12..16].copy_from_slice(&0x5Cu32.to_le_bytes());
    hdr[0x18..0x20].copy_from_slice(&1u64.to_le_bytes());
    hdr[0x20..0x28].copy_from_slice(&(total_sectors - 1).to_le_bytes());
    hdr[0x28..0x30].copy_from_slice(&34u64.to_le_bytes());
    hdr[0x30..0x38].copy_from_slice(&(total_sectors - 34).to_le_bytes());
    hdr[0x38..0x48].copy_from_slice(&guid("49024E88-F403-4B22-9515-4738A74737C2"));
    hdr[0x48..0x50].copy_from_slice(&2u64.to_le_bytes());
    hdr[0x50..0x54].copy_from_slice(&(num_entries as u32).to_le_bytes());
    hdr[0x54..0x58].copy_from_slice(&128u32.to_le_bytes());
    hdr[0x58..0x5C].copy_from_slice(&crc(&table).to_le_bytes());
    let c = crc(&hdr[..0x5C]);
    hdr[0x10..0x14].copy_from_slice(&c.to_le_bytes());
    d[ss..2 * ss].copy_from_slice(&hdr);
    d
}

fn check_file(p: &std::path::Path) {
    let mut h = open_path(create, p).unwrap();
    if have_7zz() {
        compare_listing(h.as_ref(), p, "GPT", &[]);
        compare_extract(h.as_mut(), p, "GPT");
    }
    let (data, r) = extract(h.as_mut(), None);
    assert!(all_ok(&r));
    for i in 0..h.num_items() {
        let s = h.item_stream(i).unwrap().unwrap();
        assert_eq!(read_stream_all(&s), data[&i]);
    }
}

#[test]
fn synthetic_partitions() {
    let dir = scratch("gpt");
    let parts = [
        Part { ty: "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7", first: 40, last: 139, flags: 0, name: "Basic data" },
        Part { ty: "0FC63DAF-8483-4772-8E79-3D69D8477DE4", first: 140, last: 300, flags: 1 | (1 << 63), name: "linux" },
        Part { ty: "12345678-9ABC-DEF0-1122-334455667788", first: 301, last: 301, flags: 1 << 5, name: "" },
        Part { ty: "48465300-0000-11AA-AA11-00306543ECAC", first: 302, last: 400, flags: 1 << 2, name: "Mac HD ü" },
        Part { ty: "C12A7328-F81F-11D2-BA4B-00A0C93EC93B", first: 401, last: 450, flags: 0, name: "EFI" },
    ];
    let p = dir.path().join("synth.gpt");
    std::fs::write(&p, synthetic_gpt(&parts, 512, 9)).unwrap();
    check_file(&p);
    let h = open_path(create, &p).unwrap();
    assert_eq!(h.num_items(), 5);
    assert_eq!(prop_str(h.as_ref(), 3, PropId::Path).unwrap(), "3.Mac HD ü.hfsx");
    assert_eq!(prop_str(h.as_ref(), 1, PropId::Characts).unwrap(), "Sys Win-Not-Automount");
    // trailing zeros up to 4 MiB are counted into the physical size
    let mut d = std::fs::read(&p).unwrap();
    let base = d.len() as u64;
    d.extend_from_slice(&vec![0u8; 10000]);
    let h = open_mem(create, d.clone()).unwrap();
    assert_eq!(h.archive_property(PropId::PhySize).unwrap().as_u64(), Some(base + 10000));
    d.push(1);
    let h = open_mem(create, d).unwrap();
    assert_eq!(h.archive_property(PropId::PhySize).unwrap().as_u64(), Some(base));
}

#[test]
fn sector_4k() {
    let dir = scratch("gpt4k");
    let parts = [Part { ty: "0FC63DAF-8483-4772-8E79-3D69D8477DE4", first: 10, last: 60, flags: 0, name: "4k" }];
    let p = dir.path().join("synth4k.gpt");
    std::fs::write(&p, synthetic_gpt(&parts, 64, 12)).unwrap();
    check_file(&p);
}

#[test]
fn hdiutil_gpt() {
    if !have_hdiutil() {
        return;
    }
    let dir = scratch("gpthd");
    let dmg = dir.path().join("disk.dmg");
    if !hdiutil_create(&dmg, "8m", "MS-DOS", "GPTSPUD", "TGPT") {
        return;
    }
    let Some(raw) = hdiutil_to_raw(&dmg, &dir.path().join("disk")) else { return };
    check_file(&raw);
    let mut h = open_path(create, &raw).unwrap();
    assert!(prop_str(h.as_ref(), 0, PropId::Path).unwrap().ends_with(".fat"));
    let s = h.item_stream(0).unwrap().unwrap();
    assert!(open_stream(sz_formats::fat::arc_info().create, s).is_ok());
}

#[test]
fn rejects_bad_crc() {
    let parts = [Part { ty: "0FC63DAF-8483-4772-8E79-3D69D8477DE4", first: 40, last: 50, flags: 0, name: "x" }];
    let mut d = synthetic_gpt(&parts, 128, 9);
    assert!(open_mem(create, d.clone()).is_ok());
    d[2 * 512 + 60] ^= 1; // entry name byte -> table CRC mismatch
    assert!(open_mem(create, d).is_err());
    assert!(open_mem(create, vec![0u8; 9000]).is_err());
}

#[path = "dfvfs_common/mod.rs"]
mod dfvfs;

/// Real-world images from dfVFS (tests/fixtures/gpt/README.md): two Linux partitions in
/// partition entries 0 and 1, and in entries 0 and 2 (a gap in the entry array).
#[test]
fn dfvfs_images_match_7zz() {
    let dir = scratch("gpt-dfvfs");
    for name in ["gpt.raw", "gpt_non_sequential.raw"] {
        let p = dfvfs::unpack("gpt", name, dir.path());
        let h = dfvfs::check_against_7zz(create, &p, "GPT", &[]);
        assert_eq!(h.num_items(), 2, "{name}");
        assert_eq!(prop_str(h.as_ref(), 1, PropId::Path).as_deref(), Some("1.Linux filesystem.img"));
    }
}
