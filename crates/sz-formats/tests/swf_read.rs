//! SWF / SWFc handler tests: crafted Flash files (uncompressed, zlib "CWS", LZMA "ZWS"),
//! compared with reference/7zz.

mod misc_common;

use misc_common::*;
use sz_core::{Encoder, IsArcResult, OpResult, PropId, PropValue};
use sz_formats::swf;

struct BitWriter {
    out: Vec<u8>,
    acc: u32,
    n: u32,
}
impl BitWriter {
    fn put(&mut self, v: u32, bits: u32) {
        for i in (0..bits).rev() {
            self.acc = (self.acc << 1) | ((v >> i) & 1);
            self.n += 1;
            if self.n == 8 {
                self.out.push(self.acc as u8);
                self.acc = 0;
                self.n = 0;
            }
        }
    }
    fn finish(mut self) -> Vec<u8> {
        if self.n != 0 {
            self.out.push((self.acc << (8 - self.n)) as u8);
        }
        self.out
    }
}

fn swf_tag(out: &mut Vec<u8>, type_: u32, data: &[u8], long: bool) {
    if long || data.len() >= 0x3F {
        out.extend_from_slice(&((type_ << 6 | 0x3F) as u16).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    } else {
        out.extend_from_slice(&((type_ << 6 | data.len() as u32) as u16).to_le_bytes());
    }
    out.extend_from_slice(data);
}

/// Body of an SWF file (everything after the 8-byte header).
fn swf_body() -> Vec<u8> {
    let mut bw = BitWriter { out: Vec::new(), acc: 0, n: 0 };
    bw.put(15, 5);
    for v in [0, 11000, 0, 8000] {
        bw.put(v, 15);
    }
    let mut b = bw.finish();
    b.extend_from_slice(&(24u16 << 8).to_le_bytes()); // frame rate 24.0
    b.extend_from_slice(&3u16.to_le_bytes()); // frames
    swf_tag(&mut b, 69, &[0x08, 0, 0, 0], false); // FileAttributes
    swf_tag(&mut b, 77, &text_bytes(300, 1), false); // Metadata (long form)
    swf_tag(&mut b, 9, &[0xff, 0x80, 0x00], false); // SetBackgroundColor
    swf_tag(&mut b, 2, &rand_bytes(50, 2), true); // DefineShape, long form with small size
    swf_tag(&mut b, 1, &[], false); // ShowFrame
    swf_tag(&mut b, 3, &[1, 2, 3], false); // NULL description -> "3"
    swf_tag(&mut b, 41, &rand_bytes(20, 3), false); // "41"
    swf_tag(&mut b, 82, &rand_bytes(5000, 4), false); // DoABC
    swf_tag(&mut b, 91, &rand_bytes(10, 5), false); // DefineFont4 (last table entry)
    swf_tag(&mut b, 600, &rand_bytes(7, 6), false); // out of table
    swf_tag(&mut b, 1, &[], false);
    b.extend_from_slice(&[0, 0]); // End
    b
}

fn swf_file(ver: u8) -> Vec<u8> {
    let body = swf_body();
    let mut f = vec![b'F', b'W', b'S', ver];
    f.extend_from_slice(&(body.len() as u32 + 8).to_le_bytes());
    f.extend_from_slice(&body);
    f
}

fn cws_file() -> Vec<u8> {
    let body = swf_body();
    let mut f = vec![b'C', b'W', b'S', 10];
    f.extend_from_slice(&(body.len() as u32 + 8).to_le_bytes());
    let mut enc = sz_deflate::ZlibEncoder::new();
    enc.encode(&mut &body[..], &mut f, Some(body.len() as u64), None).unwrap();
    f
}

fn zws_file(dict: u32, extra_tail: bool) -> Vec<u8> {
    let body = swf_body();
    let props = sz_lzma::lzma_enc::LzmaEncProps { dict_size: dict, ..Default::default() };
    let (p, stream) = sz_lzma::lzma_enc::lzma_encode(&body, &props, false).unwrap();
    let mut f = vec![b'Z', b'W', b'S', 13];
    f.extend_from_slice(&(body.len() as u32 + 8).to_le_bytes());
    f.extend_from_slice(&(stream.len() as u32).to_le_bytes());
    f.extend_from_slice(&p);
    f.extend_from_slice(&stream);
    if extra_tail {
        f.extend_from_slice(b"JUNKJUNK");
    }
    f
}

#[test]
fn swf_tags_match_7zz() {
    if !have_7zz() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path(), "movie.swf", &swf_file(9));
    let mut h = open_file(Box::new(swf::SwfHandler::new()), &path).unwrap();
    assert_eq!(h.num_items(), 11);
    assert_listing_eq(h.as_ref(), &path, None, &[]);
    assert_extract_eq(h.as_mut(), &path, None, &dir.path().join("out"));
}

fn check_swfc(data: Vec<u8>, method: &str) {
    let swf = swf_file(0);
    let mut h = open_mem(Box::new(swf::SwfcHandler::new()), data.clone(), None).unwrap();
    assert_eq!(h.item_property(0, PropId::Method).unwrap(), PropValue::Str(method.into()));
    let (d, r) = extract_all(h.as_mut());
    assert_eq!(r[&0], OpResult::Ok);
    // the item is the uncompressed file with the original version byte
    let mut expect = swf.clone();
    expect[3] = data[3];
    assert_eq!(d[&0], expect);
    let (_, r) = extract(h.as_mut(), None, true);
    assert_eq!(r[&0], OpResult::Ok);

    if !have_7zz() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path(), "movie.swf", &data);
    let mut h = open_file(Box::new(swf::SwfcHandler::new()), &path).unwrap();
    assert_listing_eq(h.as_ref(), &path, None, &["Tail Size"]);
    let out = dir.path().join("out");
    let (ok, log) = run_7zz_utc(&["x", "-y", &format!("-o{}", out.display()), path.to_str().unwrap()]);
    assert!(ok, "{log}");
    let theirs = std::fs::read(out.join("movie~.swf")).unwrap();
    let (d, _) = extract_all(h.as_mut());
    assert_eq!(d[&0], theirs);
}

#[test]
fn swfc_zlib_matches_7zz() {
    check_swfc(cws_file(), "zlib");
}

#[test]
fn swfc_lzma_matches_7zz() {
    check_swfc(zws_file(1 << 16, false), "LZMA:16");
    check_swfc(zws_file(3 << 20, true), "LZMA:3m");
    check_swfc(zws_file(48 << 10, false), "LZMA:48k");
}

#[test]
fn swfc_phy_size_after_zlib_extract() {
    let data = cws_file();
    let mut h = open_mem(Box::new(swf::SwfcHandler::new()), data.clone(), None).unwrap();
    assert_eq!(h.archive_property(PropId::PhySize).unwrap(), PropValue::Empty);
    extract(h.as_mut(), None, true);
    assert_eq!(h.archive_property(PropId::PhySize).unwrap(), PropValue::U64(data.len() as u64));
}

#[test]
fn swfc_corrupt_is_data_error() {
    let mut data = cws_file();
    let n = data.len();
    data[n - 2] ^= 0x55; // adler
    let mut h = open_mem(Box::new(swf::SwfcHandler::new()), data, None).unwrap();
    let (_, r) = extract(h.as_mut(), None, true);
    assert_eq!(r[&0], OpResult::DataError);
}

#[test]
fn swf_is_arc() {
    assert_eq!(swf::is_arc_swf(&swf_file(9)), IsArcResult::Yes);
    assert_eq!(swf::is_arc_swf(b"FWS"), IsArcResult::NeedMoreInput);
    assert_eq!(swf::is_arc_swf(&cws_file()), IsArcResult::No);
    assert_eq!(swf::is_arc_swfc(&cws_file()), IsArcResult::Yes);
    assert_eq!(swf::is_arc_swfc(&zws_file(1 << 16, false)), IsArcResult::Yes);
    assert_eq!(swf::is_arc_swfc(&swf_file(9)), IsArcResult::No);
    // wrong size field -> SWF open fails
    let mut f = swf_file(9);
    f[4] = f[4].wrapping_add(1);
    assert!(open_mem(Box::new(swf::SwfHandler::new()), f, None).is_err());
    let infos = swf::arc_infos();
    assert_eq!(infos[0].name, "SWFc");
    assert_eq!(infos[1].name, "SWF");
}
