//! FLV handler tests: crafted FLV files, compared with reference/7zz.

mod misc_common;

use misc_common::*;
use sz_core::{PropId, PropValue};
use sz_formats::flv;

fn tag(t: u8, data: &[u8], ts: u32) -> Vec<u8> {
    let mut v = vec![t];
    v.extend_from_slice(&(data.len() as u32).to_be_bytes()[1..]);
    v.extend_from_slice(&ts.to_be_bytes()[1..]);
    v.push((ts >> 24) as u8);
    v.extend_from_slice(&[0, 0, 0]);
    v.extend_from_slice(data);
    v.extend_from_slice(&(11 + data.len() as u32).to_be_bytes());
    v
}

fn header(flags: u8) -> Vec<u8> {
    let mut v = b"FLV\x01".to_vec();
    v.push(flags);
    v.extend_from_slice(&9u32.to_be_bytes());
    v.extend_from_slice(&0u32.to_be_bytes());
    v
}

/// Audio (mp3 44k stereo, aac) + video (h263, vp6) interleaved, plus metadata and trailing junk.
fn mixed_flv() -> Vec<u8> {
    let mut f = header(5);
    f.extend(tag(18, b"\x02\x00\x0aonMetaData\x08\x00\x00\x00\x00", 0));
    for i in 0..40u32 {
        let v = rand_bytes(100 + i as usize * 7, i as u64);
        let mut d = vec![if i % 3 == 0 { 0x14 } else { 0x22 }];
        d.extend_from_slice(&v);
        f.extend(tag(9, &d, i * 40));
        let mut a = vec![if i % 2 == 0 { 0x2f } else { 0xa2 }];
        a.extend_from_slice(&text_bytes(60 + i as usize, i as u64 + 100));
        f.extend(tag(8, &a, i * 40 + 5));
    }
    // a tag with a non-zero stream id ends parsing
    let mut bad = tag(8, b"\x2fxyz", 0);
    bad[8] = 1;
    f.extend(bad);
    f
}

/// One audio stream only: items are raw codec data (".aac").
fn raw_flv() -> Vec<u8> {
    let mut f = header(4);
    for i in 0..10u32 {
        let mut a = vec![0xae];
        a.extend_from_slice(&rand_bytes(33 + i as usize, i as u64));
        f.extend(tag(8, &a, i));
    }
    f
}

fn check_against_7zz(data: &[u8], name: &str) {
    if !have_7zz() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path(), name, data);
    let mut h = open_file(Box::new(flv::FlvHandler::new()), &path).unwrap();
    assert_listing_eq(h.as_ref(), &path, None, &["Tail Size"]);

    let out = dir.path().join("out");
    let (ok, log) = run_7zz_utc(&["x", "-y", &format!("-o{}", out.display()), path.to_str().unwrap()]);
    assert!(ok, "{log}");
    let (d, r) = extract_all(h.as_mut());
    assert!(all_ok(&r));
    let stem = name.strip_suffix(".flv").unwrap();
    for i in 0..h.num_items() {
        let ext = match h.item_property(i, PropId::Extension).unwrap() {
            PropValue::Str(s) => s,
            v => panic!("{v:?}"),
        };
        let theirs = std::fs::read(out.join(format!("{stem}.{ext}"))).unwrap();
        assert_eq!(d[&i], theirs, "item {i}");
    }
}

#[test]
fn flv_mixed_matches_7zz() {
    check_against_7zz(&mixed_flv(), "mixed.flv");
}

#[test]
fn flv_raw_matches_7zz() {
    check_against_7zz(&raw_flv(), "raw.flv");
}

#[test]
fn flv_props() {
    let h = open_mem(Box::new(flv::FlvHandler::new()), mixed_flv(), None).unwrap();
    assert_eq!(h.num_items(), 2);
    assert_eq!(h.item_property(0, PropId::Extension).unwrap(), PropValue::Str("video.flv".into()));
    assert_eq!(h.item_property(1, PropId::Comment).unwrap(), PropValue::Str("mp3 44 kHz 16-bit stereo".into()));
    assert_eq!(h.item_property(0, PropId::NumBlocks).unwrap(), PropValue::U32(40));
    assert_eq!(h.archive_property(PropId::IsNotArcType).unwrap(), PropValue::Bool(true));

    let h = open_mem(Box::new(flv::FlvHandler::new()), raw_flv(), None).unwrap();
    assert_eq!(h.item_property(0, PropId::Extension).unwrap(), PropValue::Str("aac".into()));
}

#[test]
fn flv_rejects() {
    assert!(open_mem(Box::new(flv::FlvHandler::new()), b"FLV\x01\x05\0\0\0\x09\0\0\0\0".to_vec(), None).is_err());
    assert!(open_mem(Box::new(flv::FlvHandler::new()), b"FLV\x02\x05\0\0\0\x09\0\0\0\0".to_vec(), None).is_err());
    // raw mode requires one sub type
    let mut f = header(4);
    f.extend(tag(8, b"\x2fab", 0));
    f.extend(tag(8, b"\xafab", 0));
    assert!(open_mem(Box::new(flv::FlvHandler::new()), f, None).is_err());
}
