//! LZH handler tests: level 0 / 1 / 2 headers with extensions, methods lh0 / lz4 / lh4..lh7 /
//! lhd (built here with the test-only LZH encoder of sz-implode), compared with reference/7zz.

#[path = "../../sz-implode/tests/common/mod.rs"]
mod implode_common;
mod misc_common;

use implode_common::{crc16_lzh, lzh_encode};
use misc_common::*;
use sz_core::{InArchive, OpResult, PropId, PropValue};
use sz_formats::lzh::{LzhHandler, arc_info};

fn handler() -> Box<dyn InArchive> {
    Box::new(LzhHandler::new())
}

struct Entry {
    method: &'static [u8; 5],
    level: u8,
    name: Vec<u8>,
    data: Vec<u8>,
    os: u8,
    time: u32,
    /// (type, data) extension headers (level 1 / 2)
    ext: Vec<(u8, Vec<u8>)>,
}

fn e(method: &'static [u8; 5], level: u8, name: &str, data: Vec<u8>) -> Entry {
    Entry { method, level, name: name.as_bytes().to_vec(), data, os: b'U', time: 0x5021_7A4B, ext: vec![] }
}

fn pack(m: &[u8; 5], data: &[u8]) -> Vec<u8> {
    let bits = match m[3] {
        b'4' => 12,
        b'5' => 13,
        b'6' => 15,
        b'7' => 16,
        _ => return data.to_vec(),
    };
    if &m[..3] != b"-lh" {
        return data.to_vec();
    }
    lzh_encode(data, 1 << bits, 65535)
}

fn ext_blocks(ext: &[(u8, Vec<u8>)]) -> Vec<u8> {
    // each: type, data, next size (u16) -- the first size lives in the base header
    let mut v = Vec::new();
    for (i, (t, d)) in ext.iter().enumerate() {
        v.push(*t);
        v.extend_from_slice(d);
        let next = ext.get(i + 1).map(|(_, d)| d.len() + 3).unwrap_or(0);
        v.extend_from_slice(&(next as u16).to_le_bytes());
    }
    v
}

fn make_lzh(entries: &[Entry]) -> Vec<u8> {
    let mut out = Vec::new();
    for en in entries {
        let packed = if en.method[3] == b'd' { vec![] } else { pack(en.method, &en.data) };
        let crc = crc16_lzh(&en.data);
        let first_ext = en.ext.first().map(|(_, d)| d.len() + 3).unwrap_or(0) as u16;
        let exts = ext_blocks(&en.ext);
        match en.level {
            0 | 1 => {
                let mut h = Vec::new();
                h.extend_from_slice(en.method);
                let psize = packed.len() + if en.level == 1 { exts.len() } else { 0 };
                h.extend_from_slice(&(psize as u32).to_le_bytes());
                h.extend_from_slice(&(en.data.len() as u32).to_le_bytes());
                h.extend_from_slice(&en.time.to_le_bytes());
                h.push(0x20);
                h.push(en.level);
                h.push(en.name.len() as u8);
                h.extend_from_slice(&en.name);
                h.extend_from_slice(&crc.to_le_bytes());
                if en.level == 1 {
                    h.push(en.os);
                    h.extend_from_slice(&first_ext.to_le_bytes());
                }
                let sum = h.iter().fold(0u8, |a, &b| a.wrapping_add(b));
                out.push(h.len() as u8);
                out.push(sum);
                out.extend_from_slice(&h);
                if en.level == 1 {
                    out.extend_from_slice(&exts);
                }
            }
            _ => {
                let mut h = Vec::new();
                h.extend_from_slice(en.method);
                h.extend_from_slice(&(packed.len() as u32).to_le_bytes());
                h.extend_from_slice(&(en.data.len() as u32).to_le_bytes());
                h.extend_from_slice(&en.time.to_le_bytes());
                h.push(0x20);
                h.push(2);
                h.extend_from_slice(&crc.to_le_bytes());
                h.push(en.os);
                h.extend_from_slice(&first_ext.to_le_bytes());
                let total = 2 + h.len() + exts.len();
                out.extend_from_slice(&(total as u16).to_le_bytes());
                out.extend_from_slice(&h);
                out.extend_from_slice(&exts);
            }
        }
        out.extend_from_slice(&packed);
    }
    out.push(0);
    out
}

fn sample() -> Vec<Entry> {
    let mut v = Vec::new();
    let mut d = e(b"-lhd-", 1, "", vec![]);
    d.ext = vec![(0x02, b"dir1\xffsub".to_vec()), (0x54, 0x6000_0000u32.to_le_bytes().to_vec())];
    v.push(d);
    let mut f = e(b"-lh5-", 1, "a.txt", text_bytes(30_000, 1));
    f.ext = vec![(0x02, b"dir1\xffsub\xff".to_vec()), (0x01, b"long name.txt".to_vec())];
    f.os = b'M';
    v.push(f);
    v.push(e(b"-lh0-", 0, "stored.bin", rand_bytes(5000, 2)));
    v.push(e(b"-lz4-", 0, "DIR\\lz4.bin", rand_bytes(100, 3)));
    let mut f = e(b"-lh6-", 2, "", text_bytes(100_000, 4));
    f.ext = vec![(0x00, vec![0, 0]), (0x01, b"six.txt".to_vec()), (0x02, b"d2\xff".to_vec())];
    f.time = 1_600_000_000;
    f.os = b'w';
    v.push(f);
    let mut f = e(b"-lh7-", 2, "", rand_bytes(70_000, 5));
    f.ext = vec![(0x01, b"seven.bin".to_vec())];
    f.os = b'Z'; // unknown -> number
    v.push(f);
    v.push(e(b"-lh4-", 0, "four.txt", text_bytes(20_000, 6)));
    v.push(e(b"-lh5-", 0, "empty", vec![]));
    let mut f = e(b"-lh5-", 1, "", vec![0u8; 150_000]);
    f.ext = vec![(0x01, "z\u{e9}ros".as_bytes().to_vec())];
    f.os = b'J';
    v.push(f);
    v
}

#[test]
fn lzh_registration() {
    let i = arc_info();
    assert_eq!((i.name, i.ext, i.id, i.signature_offset), ("Lzh", "lzh lha", 6, 2));
    let data = make_lzh(&sample());
    assert_eq!((i.is_arc.unwrap())(&data), sz_core::IsArcResult::Yes);
}

#[test]
fn lzh_list_and_extract_vs_7zz() {
    set_local_time_mode(true);
    let entries = sample();
    let data = make_lzh(&entries);
    let mut h = open_mem(handler(), data.clone(), Some("t.lzh")).unwrap();
    assert_eq!(h.num_items(), entries.len() as u32);
    assert_eq!(item_path(&*h, 0), "dir1/sub");
    assert_eq!(item_path(&*h, 1), "dir1/sub/long name.txt");
    assert_eq!(item_path(&*h, 3), "DIR/lz4.bin");
    assert_eq!(item_path(&*h, 4), "d2/six.txt");
    assert_eq!(h.item_property(5, PropId::HostOS).unwrap(), PropValue::Str("90".into()));
    assert_eq!(h.item_property(4, PropId::Method).unwrap(), PropValue::Str("-lh6-".into()));
    let (out, res) = extract_all(&mut *h);
    assert!(all_ok(&res), "{res:?}");
    for (i, en) in entries.iter().enumerate() {
        if en.method[3] != b'd' {
            assert!(out[&(i as u32)] == en.data, "item {i}");
        }
    }
    if !have_7zz() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path(), "t.lzh", &data);
    // level-0 headers have no OS id: 7-Zip reports an uninitialized byte there.
    let r = ref_listing(&path, None);
    let ours = our_items(&*h);
    assert_eq!(ours.len(), r.items.len());
    for (i, (a, b)) in ours.iter().zip(r.items.iter()).enumerate() {
        let lvl0 = entries[i].level == 0;
        let a: Vec<_> = a.iter().filter(|(n, _)| !(lvl0 && n == "Host OS")).collect();
        let b: Vec<_> = b.iter().filter(|(n, _)| !(lvl0 && n == "Host OS")).collect();
        assert_eq!(a, b, "item {i}\n{}", r.raw);
    }
    let ref_arc: Fields = r.arc.iter().filter(|(n, _)| n != "Path" && n != "Type").cloned().collect();
    assert_eq!(our_arc_props(&*h), ref_arc);
    assert_extract_eq(&mut *h, &path, None, &dir.path().join("x"));
}

#[test]
fn lzh_errors() {
    let mut entries = vec![
        e(b"-lh5-", 1, "crc.txt", text_bytes(10_000, 7)),
        e(b"-lh1-", 0, "lh1.txt", text_bytes(100, 8)),
        e(b"-lh0-", 0, "ok.txt", text_bytes(100, 9)),
    ];
    entries[0].os = b'U';
    let mut data = make_lzh(&entries);
    // corrupt CRC16 of item 0 (level 1: after name) and fix the header sum
    let hsize = data[0] as usize;
    let crc_pos = 2 + 5 + 4 + 4 + 4 + 2 + 1 + 7;
    data[crc_pos] ^= 0xFF;
    data[1] = data[2..2 + hsize].iter().fold(0u8, |a, &b| a.wrapping_add(b));
    let mut h = open_mem(handler(), data.clone(), None).unwrap();
    let (_, res) = extract(&mut *h, None, true);
    assert_eq!(res[&0], OpResult::CrcError);
    assert_eq!(res[&1], OpResult::UnsupportedMethod);
    assert_eq!(res[&2], OpResult::Ok);

    // bad header sum on the 2nd item: headers error, first item kept
    let mut d2 = data.clone();
    let second = 2 + hsize + u32::from_le_bytes(d2[7..11].try_into().unwrap()) as usize;
    d2[second + 1] ^= 1;
    let h2 = open_mem(handler(), d2.clone(), None).unwrap();
    assert_eq!(h2.num_items(), 1);
    assert_eq!(h2.archive_property(PropId::ErrorFlags).unwrap().as_u32().unwrap(), sz_core::error::error_flags::HEADERS_ERROR);
    // truncated payload
    let cut = data.len() - 50;
    let h3 = open_mem(handler(), data[..cut].to_vec(), None).unwrap();
    assert_eq!(h3.archive_property(PropId::ErrorFlags).unwrap().as_u32().unwrap(), sz_core::error::error_flags::UNEXPECTED_END);
    assert_eq!(h3.archive_property(PropId::PhySize).unwrap(), PropValue::U64(cut as u64));
    assert!(open_mem(handler(), b"\0\0not lzh at all, really not".to_vec(), None).is_err());

    // random corruption never panics
    let good = make_lzh(&[e(b"-lh7-", 2, "", text_bytes(60_000, 12))]);
    for k in 0..60 {
        let mut d = good.clone();
        let p = 40 + (k * 811) % (good.len() - 50);
        d[p] ^= 0x08;
        if let Ok(mut h) = open_mem(handler(), d, None) {
            let _ = extract(&mut *h, None, true);
        }
    }

    if !have_7zz() {
        return;
    }
    set_local_time_mode(true);
    let dir = tempfile::tempdir().unwrap();
    for (name, d, hh) in [("e2.lzh", &d2, &h2), ("e3.lzh", &data[..cut].to_vec(), &h3)] {
        let p = write_fixture(dir.path(), name, d);
        let r = ref_listing(&p, Some("lzh"));
        assert_eq!(r.items.len() as u32, hh.num_items(), "{}", r.raw);
        let ref_phy = r.arc.iter().find(|(n, _)| n == "Physical Size").map(|(_, v)| v.clone());
        assert_eq!(ref_phy, Some(prop_to_string(&hh.archive_property(PropId::PhySize).unwrap(), PropId::PhySize)));
    }
    let p = write_fixture(dir.path(), "e.lzh", &data);
    let (_ok, log) = run_7zz_utc(&["t", p.to_str().unwrap()]);
    assert!(log.contains("CRC Failed") && log.contains("Unsupported"), "{log}");
}

#[test]
#[ignore = "benchmark: cargo test --release --test lzh_read -- --ignored --nocapture"]
fn bench_lzh() {
    let mut entries = Vec::new();
    for k in 0..8 {
        let mut f = e(b"-lh7-", 2, "", text_bytes(2 << 20, 80 + k));
        f.ext = vec![(0x01, format!("f{k}.txt").into_bytes())];
        entries.push(f);
    }
    for k in 0..2000 {
        let mut f = e(b"-lh5-", 1, "", text_bytes(1000 + k, 90 + k as u64));
        f.ext = vec![(0x01, format!("small{k}.txt").into_bytes())];
        entries.push(f);
    }
    let total: u64 = entries.iter().map(|e| e.data.len() as u64).sum();
    let data = make_lzh(&entries);
    let dir = tempfile::tempdir().unwrap();
    let p = write_fixture(dir.path(), "big.lzh", &data);
    bench_vs_7zz("lzh lh7 8x2MiB + 2000 small", handler, &p, total);
}
