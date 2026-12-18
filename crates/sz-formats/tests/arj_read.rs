//! ARJ handler tests: archives built here (test-only writer + the test-only LZH / ARJ-4
//! encoders of sz-implode) are listed / extracted and compared with reference/7zz.

#[path = "../../sz-implode/tests/common/mod.rs"]
mod implode_common;
mod misc_common;

use implode_common::{arj4_encode, crc32, lzh_encode};
use misc_common::*;
use sz_core::{InArchive, OpResult, PropId, PropValue};
use sz_formats::arj::{ArjHandler, arc_info};

fn handler() -> Box<dyn InArchive> {
    Box::new(ArjHandler::new())
}

fn block(out: &mut Vec<u8>, b: &[u8], ext: &[(&[u8], bool)]) {
    out.extend_from_slice(&[0x60, 0xEA]);
    out.extend_from_slice(&(b.len() as u16).to_le_bytes());
    out.extend_from_slice(b);
    out.extend_from_slice(&crc32(b).to_le_bytes());
    for (e, bad_crc) in ext {
        out.extend_from_slice(&(e.len() as u16).to_le_bytes());
        out.extend_from_slice(e);
        let c = crc32(e) ^ if *bad_crc { 1 } else { 0 };
        out.extend_from_slice(&c.to_le_bytes());
    }
    out.extend_from_slice(&[0, 0]);
}

struct Entry {
    name: &'static [u8],
    comment: &'static [u8],
    data: Vec<u8>,
    method: u8,
    dir: bool,
    host: u8,
    flags: u8,
    mode: u16,
    mtime: u32,
    ext: Vec<(&'static [u8], bool)>,
}

fn entry(name: &'static [u8], data: Vec<u8>, method: u8) -> Entry {
    Entry {
        name,
        comment: b"",
        data,
        method,
        dir: false,
        host: 2,
        flags: 0,
        mode: 0o100644,
        mtime: dos(2023, 7, 14, 10, 20, 30),
        ext: vec![],
    }
}

fn dos(y: u32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> u32 {
    ((y - 1980) << 25) | (mo << 21) | (d << 16) | (h << 11) | (mi << 5) | (s / 2)
}

fn pack(method: u8, data: &[u8]) -> Vec<u8> {
    match method {
        0 => data.to_vec(),
        1..=3 => lzh_encode(data, sz_implode::ARJ_LZH_DICT_SIZE as usize, 65535),
        4 => arj4_encode(data),
        _ => data.to_vec(),
    }
}

fn make_arj(entries: &[Entry], arc_comment: &[u8], main_ext: &[(&[u8], bool)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut main = vec![0u8; 30];
    main[0] = 30;
    main[1] = 11;
    main[2] = 1;
    main[3] = 0; // MSDOS
    main[6] = 2;
    main[8..12].copy_from_slice(&dos(2022, 1, 2, 3, 4, 6).to_le_bytes());
    main[12..16].copy_from_slice(&dos(2024, 2, 29, 23, 59, 58).to_le_bytes());
    main.extend_from_slice(b"test.arj\0");
    main.extend_from_slice(arc_comment);
    main.push(0);
    block(&mut out, &main, main_ext);
    for e in entries {
        let packed = pack(e.method, &e.data);
        let mut fh = vec![0u8; if e.flags & 8 != 0 { 34 } else { 30 }];
        fh[0] = fh.len() as u8;
        fh[1] = 11;
        fh[2] = 1;
        fh[3] = e.host;
        fh[4] = e.flags;
        fh[5] = if e.dir { 0 } else { e.method };
        fh[6] = if e.dir { 3 } else { 0 };
        fh[8..12].copy_from_slice(&e.mtime.to_le_bytes());
        let (p, s) = if e.dir { (0, 0) } else { (packed.len() as u32, e.data.len() as u32) };
        fh[12..16].copy_from_slice(&p.to_le_bytes());
        fh[16..20].copy_from_slice(&s.to_le_bytes());
        fh[20..24].copy_from_slice(&(if e.dir { 0 } else { crc32(&e.data) }).to_le_bytes());
        fh[26..28].copy_from_slice(&e.mode.to_le_bytes());
        if e.flags & 8 != 0 {
            fh[30..34].copy_from_slice(&12345u32.to_le_bytes());
        }
        fh.extend_from_slice(e.name);
        fh.push(0);
        fh.extend_from_slice(e.comment);
        fh.push(0);
        block(&mut out, &fh, &e.ext);
        if !e.dir {
            out.extend_from_slice(&packed);
        }
    }
    out.extend_from_slice(&[0x60, 0xEA, 0, 0]);
    out
}

fn sample_entries() -> Vec<Entry> {
    let mut v = Vec::new();
    let mut d = entry(b"docs", vec![], 0);
    d.dir = true;
    d.mode = 0x10;
    d.host = 0;
    v.push(d);
    let mut e = entry(b"docs/readme.txt", text_bytes(5000, 1), 1);
    e.comment = b"file comment";
    e.host = 0;
    e.mode = 0x21; // A + R
    v.push(e);
    v.push(entry(b"stored.bin", rand_bytes(3000, 2), 0));
    v.push(entry(b"m2.txt", text_bytes(70_000, 3), 2));
    let mut e = entry(b"m3.bin", rand_bytes(40_000, 4), 3);
    e.ext = vec![(b"\x01ext-data", false)];
    e.host = 10;
    e.mode = 0x20;
    v.push(e);
    let mut e = entry("caf\u{e9}/\u{65e5}\u{672c}.txt".as_bytes().to_vec().leak(), text_bytes(100_000, 5), 4);
    e.mtime = dos(2001, 12, 31, 0, 0, 0);
    v.push(e);
    v.push(entry(b"empty.txt", vec![], 0));
    v.push(entry(b"zeros", vec![0u8; 200_000], 4));
    let mut e = entry(b"amiga.dat", text_bytes(100, 6), 1);
    e.host = 3;
    e.mtime = 0;
    v.push(e);
    v
}

#[test]
fn arj_registration() {
    let i = arc_info();
    assert_eq!(i.name, "Arj");
    assert_eq!(i.id, 4);
    assert_eq!(i.signatures, &[&[0x60u8, 0xEA][..]]);
    let data = make_arj(&sample_entries(), b"", &[]);
    assert_eq!((i.is_arc.unwrap())(&data), sz_core::IsArcResult::Yes);
    assert_eq!((i.is_arc.unwrap())(b"PK\x03\x04xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"), sz_core::IsArcResult::No);
}

#[test]
fn arj_list_and_extract_vs_7zz() {
    set_local_time_mode(true);
    let data = make_arj(&sample_entries(), b"archive comment", &[(b"main-ext-1", false), (b"main-ext-2", true)]);
    let mut h = open_mem(handler(), data.clone(), Some("test.arj")).unwrap();
    assert_eq!(h.num_items(), 9);
    assert_eq!(item_path(&*h, 5), "caf\u{e9}/\u{65e5}\u{672c}.txt");
    assert_eq!(h.archive_property(PropId::Characts).unwrap(), PropValue::Str("Extended:20:CRC_ERROR".into()));
    assert_eq!(h.item_property(4, PropId::Characts).unwrap(), PropValue::Str("Extended:9".into()));
    let (out, res) = extract_all(&mut *h);
    assert!(all_ok(&res), "{res:?}");
    let entries = sample_entries();
    for (i, e) in entries.iter().enumerate() {
        if !e.dir {
            assert!(out[&(i as u32)] == e.data, "item {i}");
        }
    }
    let (_, res) = extract(&mut *h, None, true);
    assert!(all_ok(&res));

    if !have_7zz() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path(), "test.arj", &data);
    assert_listing_eq(&*h, &path, None, &[]);
    let xdir = dir.path().join("x");
    assert_extract_eq(&mut *h, &path, None, &xdir);
}

#[test]
fn arj_errors() {
    set_local_time_mode(true);
    // CRC error, data error, unsupported method, encrypted item
    let mut e1 = entry(b"crc.txt", text_bytes(3000, 7), 4);
    let mut e2 = entry(b"enc.txt", text_bytes(100, 8), 0);
    e2.flags = 1; // garbled
    let e3 = entry(b"m7.bin", text_bytes(100, 9), 7);
    let mut e4 = entry(b"split.bin", text_bytes(100, 10), 0);
    e4.flags = 8 | 4; // ext file + volume
    e1.ext = vec![];
    let mut data = make_arj(&[e1, e2, e3, e4], b"", &[]);
    // flip the stored CRC of item 0: its file header is the second block
    let first = 4 + u16::from_le_bytes([data[2], data[3]]) as usize + 4 + 2;
    let crc_off = first + 4 + 20;
    data[crc_off] ^= 0x55;
    // fix the header CRC
    let bs = u16::from_le_bytes([data[first + 2], data[first + 3]]) as usize;
    let c = crc32(&data[first + 4..first + 4 + bs]);
    data[first + 4 + bs..first + 8 + bs].copy_from_slice(&c.to_le_bytes());

    let mut h = open_mem(handler(), data.clone(), Some("e.arj")).unwrap();
    assert_eq!(h.num_items(), 4);
    let (_, res) = extract(&mut *h, None, true);
    assert_eq!(res[&0], OpResult::CrcError);
    assert_eq!(res[&1], OpResult::UnsupportedMethod);
    assert_eq!(res[&2], OpResult::UnsupportedMethod);
    assert_eq!(res[&3], OpResult::Ok);
    assert_eq!(h.item_property(3, PropId::Position).unwrap(), PropValue::U64(12345));
    assert_eq!(h.item_property(1, PropId::Encrypted).unwrap(), PropValue::Bool(true));

    // truncated archive: items before the cut are listed, UnexpectedEnd flagged
    let cut = data.len() - 40;
    let h2 = open_mem(handler(), data[..cut].to_vec(), Some("t.arj")).unwrap();
    let flags = h2.archive_property(PropId::ErrorFlags).unwrap().as_u32().unwrap();
    assert_eq!(flags, sz_core::error::error_flags::UNEXPECTED_END);

    // corrupt data of a method-4 item: data or CRC error, never a panic
    let e = entry(b"x.bin", text_bytes(50_000, 11), 4);
    let good = make_arj(&[e], b"", &[]);
    for k in 0..40 {
        let mut d = good.clone();
        let p = 80 + (k * 997) % (good.len() - 100);
        d[p] ^= 0x10;
        if let Ok(mut h) = open_mem(handler(), d, None) {
            let _ = extract(&mut *h, None, true);
        }
    }

    if !have_7zz() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path(), "e.arj", &data);
    assert_listing_eq(&*h, &path, None, &[]);
    let p2 = write_fixture(dir.path(), "t.arj", &data[..cut]);
    assert_listing_eq(&*h2, &p2, None, &[]);
    let (_ok, log) = run_7zz_utc(&["t", path.to_str().unwrap()]);
    assert!(log.contains("CRC Failed : crc.txt") || log.contains("CRC Failed"), "{log}");
    assert!(log.contains("Unsupported Method : enc.txt") || log.contains("Unsupported"), "{log}");
}

#[test]
fn not_arj() {
    assert!(open_mem(handler(), b"hello world, not an archive at all..........".to_vec(), None).is_err());
    assert!(open_mem(handler(), vec![], None).is_err());
}

#[test]
#[ignore = "benchmark: cargo test --release --test arj_read -- --ignored --nocapture"]
fn bench_arj() {
    let mut entries = Vec::new();
    for k in 0..6 {
        entries.push(entry(b"big.txt", text_bytes(2 << 20, 60 + k), if k % 2 == 0 { 1 } else { 4 }));
    }
    let total: u64 = entries.iter().map(|e| e.data.len() as u64).sum();
    let data = make_arj(&entries, b"", &[]);
    let dir = tempfile::tempdir().unwrap();
    let p = write_fixture(dir.path(), "big.arj", &data);
    bench_vs_7zz("arj m1/m4 6x2MiB", handler, &p, total);
}
