//! Intel HEX handler tests (files generated here), compared with reference/7zz.

mod misc_common;

use misc_common::*;
use sz_core::{InArchive, IsArcResult, PropId, PropValue};
use sz_formats::ihex::{IhexHandler, arc_info, is_arc_ihex};

fn handler() -> Box<dyn InArchive> {
    Box::new(IhexHandler::new())
}

fn record(out: &mut String, ty: u8, addr: u16, data: &[u8], eol: &str) {
    let mut bytes = vec![data.len() as u8, (addr >> 8) as u8, addr as u8, ty];
    bytes.extend_from_slice(data);
    let sum = bytes.iter().fold(0u8, |a, &b| a.wrapping_add(b));
    bytes.push(sum.wrapping_neg());
    out.push(':');
    for b in bytes {
        out.push_str(&format!("{b:02X}"));
    }
    out.push_str(eol);
}

/// Data records of `data` at linear address `base`, 16 (or `per_line`) bytes per line.
fn data_records(out: &mut String, base: u32, data: &[u8], per_line: usize, eol: &str) {
    for (i, chunk) in data.chunks(per_line).enumerate() {
        record(out, 0, (base as usize + i * per_line) as u16, chunk, eol);
    }
}

/// A file with several blocks: contiguous runs, a gap, a segment record (type 2), an extended
/// linear address record (type 4), start address records (3, 5) and mixed line ends.
fn sample() -> (String, Vec<(u32, Vec<u8>)>) {
    let mut s = String::new();
    let b0 = rand_bytes(100, 1);
    data_records(&mut s, 0x0100, &b0, 16, "\r\n");
    let b1 = rand_bytes(40, 2);
    data_records(&mut s, 0x2000, &b1, 32, "\n");
    record(&mut s, 3, 0, &[0x12, 0x34, 0x56, 0x78], "\n");
    record(&mut s, 2, 0, &[0x10, 0x00], "\r\n"); // segment 0x1000 -> base 0x10000
    let b2 = rand_bytes(300, 3);
    data_records(&mut s, 0x0000, &b2, 255, "\n");
    record(&mut s, 4, 0, &[0x00, 0x08], "\r\n"); // linear 0x0008_0000
    let b3 = text_bytes(1000, 4);
    data_records(&mut s, 0xF000, &b3, 64, "\n\n");
    record(&mut s, 5, 0, &[0, 0, 0, 0], "\n");
    record(&mut s, 1, 0, &[], "\r\n");
    let blocks = vec![(0x100, b0), (0x2000, b1), (0x10000, b2), (0x8F000, b3)];
    (s, blocks)
}

#[test]
fn ihex_registration() {
    let i = arc_info();
    assert_eq!((i.name, i.ext, i.id), ("IHex", "ihex", 0xCD));
    assert!(i.signatures.is_empty());
    let (s, _) = sample();
    assert_eq!(is_arc_ihex(s.as_bytes()), IsArcResult::Yes);
    assert_eq!(is_arc_ihex(b":0"), IsArcResult::NeedMoreInput);
    assert_eq!(is_arc_ihex(b"x"), IsArcResult::No);
    // a type-4 record among the first lines is rejected (7-Zip compares with binary zeros)
    let mut t = String::new();
    record(&mut t, 4, 0, &[0, 1], "\n");
    record(&mut t, 0, 0, &[1, 2, 3], "\n");
    record(&mut t, 1, 0, &[], "\n");
    assert_eq!(is_arc_ihex(t.as_bytes()), IsArcResult::No);
}

#[test]
fn ihex_list_and_extract_vs_7zz() {
    let (s, blocks) = sample();
    let data = s.into_bytes();
    let mut h = open_mem(handler(), data.clone(), Some("a.ihex")).unwrap();
    assert_eq!(h.num_items(), blocks.len() as u32);
    for (i, (va, d)) in blocks.iter().enumerate() {
        assert_eq!(h.item_property(i as u32, PropId::Va).unwrap(), PropValue::U32(*va));
        assert_eq!(h.item_property(i as u32, PropId::Size).unwrap(), PropValue::U64(d.len() as u64));
    }
    assert_eq!(h.archive_property(PropId::PhySize).unwrap(), PropValue::U64(data.len() as u64));
    let (out, res) = extract_all(&mut *h);
    assert!(all_ok(&res));
    for (i, (_, d)) in blocks.iter().enumerate() {
        assert!(&out[&(i as u32)] == d);
    }
    if !have_7zz() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path(), "a.ihex", &data);
    assert_listing_eq(&*h, &path, None, &[]);
    assert_extract_eq(&mut *h, &path, None, &dir.path().join("x"));

    // single block, trailing garbage after EOF record (PhySize stops after the line end)
    let mut s = String::new();
    data_records(&mut s, 0, &rand_bytes(64, 9), 16, "\r\n");
    record(&mut s, 1, 0, &[], "\r\n");
    s.push_str("trailing text");
    let h1 = open_mem(handler(), s.clone().into_bytes(), None).unwrap();
    assert_eq!(h1.num_items(), 1);
    assert_eq!(h1.item_property(0, PropId::Path).unwrap(), PropValue::Empty);
    let p1 = write_fixture(dir.path(), "one.ihex", s.as_bytes());
    let r = ref_listing(&p1, None);
    let phy = r.arc.iter().find(|(n, _)| n == "Physical Size").unwrap().1.clone();
    assert_eq!(phy, prop_to_string(&h1.archive_property(PropId::PhySize).unwrap(), PropId::PhySize));
}

#[test]
fn ihex_errors() {
    let (s, _) = sample();
    let good = s.into_bytes();
    // checksum error in the middle
    let mut bad = good.clone();
    let p = good.len() / 2;
    let p = p + good[p..].iter().position(|&c| c == b':').unwrap() + 3;
    bad[p] = if bad[p] == b'0' { b'1' } else { b'0' };
    let h = open_mem(handler(), bad, None);
    assert!(h.is_err());
    // missing EOF record: unexpected end
    let cut = good.len() - 13;
    let mut hh = IhexHandler::new();
    let s: sz_core::InStreamRef = std::sync::Arc::new(sz_core::stream::MemInStream::new(good[..cut].to_vec()));
    assert!(hh.open(s, None, &sz_core::NoOpenCallback).is_err());
    assert_eq!(hh.archive_property(PropId::ErrorFlags).unwrap().as_u32().unwrap(), sz_core::error::error_flags::UNEXPECTED_END);
    // too many blank lines between records
    let mut t = String::new();
    data_records(&mut t, 0, &[1, 2, 3, 4, 5, 6, 7, 8], 2, "\n");
    t.push_str(&"\n".repeat(20));
    record(&mut t, 1, 0, &[], "\n");
    let mut hh = IhexHandler::new();
    let s: sz_core::InStreamRef = std::sync::Arc::new(sz_core::stream::MemInStream::new(t.into_bytes()));
    assert!(hh.open(s, None, &sz_core::NoOpenCallback).is_err());
    assert_eq!(hh.archive_property(PropId::ErrorFlags).unwrap().as_u32().unwrap(), sz_core::error::error_flags::DATA_ERROR);
}

#[test]
#[ignore = "benchmark: cargo test --release --test ihex_read -- --ignored --nocapture"]
fn bench_ihex() {
    let mut s = String::with_capacity(80 << 20);
    let data = rand_bytes(16 << 20, 78);
    for (seg, chunk) in data.chunks(1 << 16).enumerate() {
        record(&mut s, 4, 0, &[(seg >> 8) as u8, seg as u8], "\r\n");
        data_records(&mut s, 0, chunk, 32, "\r\n");
    }
    record(&mut s, 1, 0, &[], "\r\n");
    // the first record must be a data record (IsArc)
    let mut s2 = String::new();
    record(&mut s2, 0, 0, &[1], "\n");
    record(&mut s2, 0, 1, &[2], "\n");
    record(&mut s2, 0, 2, &[3], "\n");
    s2.push_str(&s);
    let dir = tempfile::tempdir().unwrap();
    let p = write_fixture(dir.path(), "big.ihex", s2.as_bytes());
    bench_vs_7zz("ihex 16 MiB", handler, &p, data.len() as u64);
}
