//! MSLZ ("SZDD") handler tests: files compressed here with a test-only LZSS encoder, compared
//! with reference/7zz.

mod misc_common;

use misc_common::*;
use sz_core::{InArchive, OpResult, PropId, PropValue};
use sz_formats::mslz::{MslzHandler, arc_info};

fn handler() -> Box<dyn InArchive> {
    Box::new(MslzHandler::new())
}

const SIG: [u8; 9] = [0x53, 0x5A, 0x44, 0x44, 0x88, 0xF0, 0x27, 0x33, 0x41];

/// Greedy LZSS encoder for the SZDD format (4 KiB ring, positions start at 4096 - 16,
/// match length 3..18). `use_spaces` lets matches refer to the initial space-filled window.
fn szdd_encode(data: &[u8], replace: u8, use_spaces: bool) -> Vec<u8> {
    let mut out = SIG.to_vec();
    out.push(replace);
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    const START: usize = 4096 - 16;
    let mut ring = vec![b' '; 4096];
    ring[START..].fill(0);
    let mut i = 0;
    let mut flags_pos = 0;
    let mut nbits = 8;
    let put_flag = |out: &mut Vec<u8>, lit: bool, flags_pos: &mut usize, nbits: &mut u32| {
        if *nbits == 8 {
            *flags_pos = out.len();
            out.push(0);
            *nbits = 0;
        }
        if lit {
            out[*flags_pos] |= 1 << *nbits;
        }
        *nbits += 1;
    };
    while i < data.len() {
        // search the last 4000 bytes (and optionally the initial spaces) for the longest match
        let mut best_len = 0;
        let mut best_pos = 0usize;
        let max_len = (data.len() - i).min(18);
        let lo = i.saturating_sub(4000);
        for j in (lo..i).rev() {
            let mut l = 0;
            while l < max_len && data[j + l] == data[i + l] {
                l += 1;
            }
            if l > best_len {
                best_len = l;
                best_pos = (j + START) & 0xFFF;
                if l == max_len {
                    break;
                }
            }
        }
        if use_spaces && i < 90 && best_len < 3 {
            let l = data[i..].iter().take(max_len).take_while(|&&c| c == b' ').count();
            if l >= 3 {
                best_len = l;
                best_pos = 100; // a space-filled position never written before i reaches it
            }
        }
        if best_len >= 3 {
            put_flag(&mut out, false, &mut flags_pos, &mut nbits);
            out.push(best_pos as u8);
            out.push((((best_pos >> 4) & 0xF0) | (best_len - 3)) as u8);
            for k in 0..best_len {
                ring[(i + k + START) & 0xFFF] = data[i + k];
            }
            i += best_len;
        } else {
            put_flag(&mut out, true, &mut flags_pos, &mut nbits);
            out.push(data[i]);
            ring[(i + START) & 0xFFF] = data[i];
            i += 1;
        }
    }
    out
}

#[test]
fn mslz_registration() {
    let i = arc_info();
    assert_eq!((i.name, i.ext, i.id), ("MsLZ", "mslz", 0xD5));
    assert_eq!(i.signatures, &[&SIG[..]]);
    assert!(i.is_arc.is_none());
}

#[test]
fn mslz_extract_vs_7zz() {
    let mut big = text_bytes(300_000, 1);
    big.extend_from_slice(&rand_bytes(100_000, 2));
    let cases: Vec<(&str, u8, Vec<u8>, &str)> = vec![
        ("SETUP.EX_", 0, big.clone(), "SETUP.EXE"),
        ("readme.tx_", 0, text_bytes(20_000, 3), "readme.txt"),
        ("driver.in_", b'f', text_bytes(5000, 4), "driver.inf"),
        ("odd.ab_", b'*', rand_bytes(300, 5), "odd.ab_42"),
        ("plain.ab_", 0, b"   spaces   at start".to_vec(), "plain.ab"),
        ("empty.da_", b'T', vec![], "empty.daT"),
    ];
    let dir = tempfile::tempdir().unwrap();
    for (name, rep, data, expect_name) in cases {
        let enc = szdd_encode(&data, rep, name.starts_with("plain"));
        let mut h = open_mem(handler(), enc.clone(), Some(name)).unwrap();
        assert_eq!(item_path(&*h, 0), expect_name);
        assert_eq!(h.archive_property(PropId::PhySize).unwrap(), PropValue::Empty);
        let (out, res) = extract_all(&mut *h);
        assert_eq!(res[&0], OpResult::Ok, "{name}");
        assert!(out[&0] == data, "{name}");
        assert_eq!(h.archive_property(PropId::PhySize).unwrap(), PropValue::U64(enc.len() as u64));
        if !have_7zz() {
            continue;
        }
        let path = write_fixture(dir.path(), name, &enc);
        let mut h = open_file(handler(), &path).unwrap();
        assert_listing_eq(&*h, &path, None, &[]);
        assert_extract_eq(&mut *h, &path, None, &dir.path().join(format!("x_{name}")));
    }
}

#[test]
fn mslz_errors() {
    let data = text_bytes(50_000, 9);
    let enc = szdd_encode(&data, b'E', false);
    // data after end
    let mut tail = enc.clone();
    tail.extend_from_slice(b"junk");
    let mut h = open_mem(handler(), tail.clone(), None).unwrap();
    let (out, res) = extract_all(&mut *h);
    assert_eq!(res[&0], OpResult::DataAfterEnd);
    assert!(out[&0] == data);
    assert_eq!(h.archive_property(PropId::ErrorFlags).unwrap(), PropValue::U32(sz_core::error::error_flags::DATA_AFTER_END));
    // truncated
    let mut h = open_mem(handler(), enc[..enc.len() - 100].to_vec(), None).unwrap();
    let (_, res) = extract(&mut *h, None, true);
    assert_eq!(res[&0], OpResult::UnexpectedEnd);
    assert_eq!(h.archive_property(PropId::ErrorFlags).unwrap(), PropValue::U32(sz_core::error::error_flags::UNEXPECTED_END));
    // declared size smaller than the stream content: match overruns -> data error
    let mut small = enc.clone();
    small[10..14].copy_from_slice(&((data.len() - 1) as u32).to_le_bytes());
    let mut h = open_mem(handler(), small.clone(), None).unwrap();
    let (_, res) = extract(&mut *h, None, true);
    assert!(matches!(res[&0], OpResult::DataError | OpResult::DataAfterEnd), "{:?}", res[&0]);
    // too big unpack size: not an archive
    let mut huge = enc.clone();
    huge[10..14].copy_from_slice(&0x8000_0001u32.to_le_bytes());
    assert!(open_mem(handler(), huge, None).is_err());
    assert!(open_mem(handler(), b"SZDD".to_vec(), None).is_err());

    if !have_7zz() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for (n, d) in [("t.mslz", &tail), ("s.mslz", &small)] {
        let p = write_fixture(dir.path(), n, d);
        let mut h = open_file(handler(), &p).unwrap();
        let (ours, res) = extract_all(&mut *h);
        let exe = sz_testutil::reference_7zz().unwrap();
        let o = std::process::Command::new(exe).args(["e", "-so", p.to_str().unwrap()]).output().unwrap();
        assert!(o.stdout == ours[&0], "{n}");
        let log = String::from_utf8_lossy(&o.stderr).into_owned() + &String::from_utf8_lossy(&o.stdout[..0]);
        match res[&0] {
            OpResult::DataAfterEnd => assert!(log.contains("data after the end"), "{n}: {log}"),
            OpResult::DataError => assert!(log.contains("Data Error"), "{n}: {log}"),
            r => panic!("{n}: {r:?}"),
        }
    }
}

/// A random but valid SZDD token stream (fast to generate). Returns (file, unpacked size).
fn random_szdd(n_tokens: usize, seed: u64) -> (Vec<u8>, u32) {
    let r = rand_bytes(n_tokens * 3, seed);
    let mut body = Vec::with_capacity(n_tokens * 2);
    let mut size = 0u32;
    let mut i = 0;
    while i < n_tokens {
        let flags = r[i * 3] | 0x11; // mostly matches, some literals
        body.push(flags);
        for b in 0..8 {
            let k = (i + b) % n_tokens * 3;
            if flags >> b & 1 != 0 {
                body.push(r[k + 1]);
                size += 1;
            } else {
                body.push(r[k + 1]);
                body.push(r[k + 2]);
                size += (r[k + 2] & 0xF) as u32 + 3;
            }
        }
        i += 8;
    }
    let mut f = SIG.to_vec();
    f.push(0);
    f.extend_from_slice(&size.to_le_bytes());
    f.extend_from_slice(&body);
    (f, size)
}

#[test]
#[ignore = "benchmark: cargo test --release --test mslz_read -- --ignored --nocapture"]
fn bench_mslz() {
    let (f, size) = random_szdd(12 << 20, 79);
    let dir = tempfile::tempdir().unwrap();
    let p = write_fixture(dir.path(), "big.ex_", &f);
    // the output must match 7zz's
    let mut h = open_file(handler(), &p).unwrap();
    let (ours, res) = extract_all(&mut *h);
    assert_eq!(res[&0], OpResult::Ok);
    assert_eq!(ours[&0].len(), size as usize);
    if have_7zz() {
        let exe = sz_testutil::reference_7zz().unwrap();
        let o = std::process::Command::new(exe).args(["e", "-so", p.to_str().unwrap()]).output().unwrap();
        assert!(o.stdout == ours[&0]);
    }
    bench_vs_7zz("mslz", handler, &p, size as u64);
}
