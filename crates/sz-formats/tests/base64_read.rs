//! Base64 handler tests (inputs encoded here), compared with reference/7zz.

mod misc_common;

use misc_common::*;
use sz_core::{InArchive, IsArcResult, OpResult, PropId, PropValue};
use sz_formats::base64::{Base64Handler, arc_info, base64_to_bin_cstr, is_arc_base64};

fn handler() -> Box<dyn InArchive> {
    Box::new(Base64Handler::new())
}

const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn encode(data: &[u8], line: usize, eol: &str, pad: bool) -> String {
    let mut s = String::new();
    for c in data.chunks(3) {
        let v = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        let n = c.len() + 1;
        for i in 0..4 {
            if i < n {
                s.push(ALPHA[((v >> (18 - 6 * i)) & 63) as usize] as char);
            } else if pad {
                s.push('=');
            }
        }
    }
    if line == 0 {
        return s;
    }
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && i % line == 0 {
            out.push_str(eol);
        }
        out.push(ch);
    }
    out.push_str(eol);
    out
}

#[test]
fn base64_registration() {
    let i = arc_info();
    assert_eq!((i.name, i.ext, i.id), ("Base64", "b64", 0xC5));
    assert!(i.has_flag(sz_core::registry::arc_flags::BY_EXT_ONLY_OPEN));
    assert_eq!(is_arc_base64(b"aGVsbG8gd29ybGQ="), IsArcResult::Yes);
    assert_eq!(is_arc_base64(b"aGVsbG8gd29ybGQ"), IsArcResult::NeedMoreInput);
    assert_eq!(is_arc_base64(b"a b c d e f g h i j k l m="), IsArcResult::No);
    assert_eq!(base64_to_bin_cstr(b"SGVsbG8=").unwrap(), b"Hello");
}

fn cases() -> Vec<(&'static str, Vec<u8>, Vec<u8>, OpResult)> {
    let d1 = rand_bytes(100_000, 1);
    let d2 = text_bytes(70_001, 2);
    let d3 = rand_bytes(5, 3);
    let mut v = vec![
        ("wrapped.b64", d1.clone(), encode(&d1, 76, "\r\n", true).into_bytes(), OpResult::Ok),
        ("pad2.b64", d2.clone(), encode(&d2, 64, "\n", true).into_bytes(), OpResult::Ok),
        ("one_line.b64", d3.clone(), encode(&d3, 0, "", true).into_bytes(), OpResult::Ok),
    ];
    // no padding, length % 3 == 0: "maybe finished" is OK
    let d4 = rand_bytes(999, 4);
    v.push(("nopad.b64", d4.clone(), encode(&d4, 60, "\n", false).into_bytes(), OpResult::Ok));
    // no padding with a partial group: data decoded, but reported as unexpected end
    let d5 = rand_bytes(1000, 5);
    v.push(("nopad2.b64", vec![], encode(&d5, 60, "\n", false).into_bytes(), OpResult::UnexpectedEnd));
    // trailing spaces / tabs / NBSP after the data
    let mut t = encode(&d4, 60, "\n", true).into_bytes();
    t.extend_from_slice(b" \t \xA0\r\n");
    v.push(("trail.b64", d4.clone(), t, OpResult::Ok));
    // garbage after the padding: data stops there
    let mut g = encode(&d2, 76, "\n", true).into_bytes();
    g.extend_from_slice(b"-----END-----\n");
    v.push(("garbage.b64", d2.clone(), g, OpResult::Ok));
    // unexpected char in the middle
    let mut m = encode(&d1, 76, "\n", true).into_bytes();
    let mid = m.len() / 2;
    m[mid] = b'*';
    v.push(("bad.b64", vec![], m, OpResult::DataError));
    // dangling '=' at the end of input: unexpected end
    let mut u = encode(&d3, 0, "", true).into_bytes();
    u.truncate(u.len() - 1);
    v.push(("trunc.b64", vec![], u, OpResult::UnexpectedEnd));
    v
}

#[test]
fn base64_extract_vs_7zz() {
    let dir = tempfile::tempdir().unwrap();
    for (name, expect, enc, op) in cases() {
        let mut h = open_mem(handler(), enc.clone(), Some(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        let (out, res) = extract_all(&mut *h);
        assert_eq!(res[&0], op, "{name}");
        if op == OpResult::Ok {
            assert!(out[&0] == expect, "{name}");
        }
        if !have_7zz() {
            continue;
        }
        let path = write_fixture(dir.path(), name, &enc);
        assert_listing_eq(&*h, &path, None, &[]);
        let (_ok, so) = run_7zz_utc(&["e", "-so", path.to_str().unwrap()]);
        let exe = sz_testutil::reference_7zz().unwrap();
        let o = std::process::Command::new(exe).args(["e", "-so", path.to_str().unwrap()]).output().unwrap();
        assert!(o.stdout == out[&0], "{name}: data differs from 7zz ({so:.200})");
        if op != OpResult::Ok {
            assert!(!o.status.success(), "{name}");
        }
    }
}

#[test]
fn base64_not_arc() {
    assert!(open_mem(handler(), b"not base64 !!".to_vec(), None).is_err());
    assert!(open_mem(handler(), b"   ".to_vec(), None).is_err());
    assert!(open_mem(handler(), vec![], None).is_err());
    let h = open_mem(handler(), b"aGVsbG8=".to_vec(), None).unwrap();
    assert_eq!(h.item_property(0, PropId::Size).unwrap(), PropValue::U64(5));
    assert_eq!(h.item_property(0, PropId::PackSize).unwrap(), PropValue::U64(8));
}

#[test]
#[ignore = "benchmark: cargo test --release --test base64_read -- --ignored --nocapture"]
fn bench_base64() {
    let data = rand_bytes(48 << 20, 77);
    let enc = encode(&data, 76, "\n", true);
    let dir = tempfile::tempdir().unwrap();
    let p = write_fixture(dir.path(), "big.b64", enc.as_bytes());
    bench_vs_7zz("base64 48 MiB", handler, &p, data.len() as u64);
}
