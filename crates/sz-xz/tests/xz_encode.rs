//! Differential tests for the xz encoder: output must be byte-identical to
//! `reference/7zz a -txz -mmt=1` (same properties as the 7-Zip xz handler passes), and
//! multi-threaded output must decode correctly (and match `7zz -mmt=N` with the same block size).

use std::path::Path;

use sz_core::{CoderPropId, Decoder, Encoder, PropValue};
use sz_testutil::{DataKind, gen_data, reference_7zz, try_7zz};
use sz_xz::{XzDecoder, XzEncoder};

fn xz_7zz(dir: &Path, data: &[u8], args: &[&str]) -> Option<Vec<u8>> {
    reference_7zz()?;
    let inp = dir.join("in.bin");
    let out = dir.join("out.xz");
    std::fs::write(&inp, data).unwrap();
    let _ = std::fs::remove_file(&out);
    let mut a = vec!["a", "-txz", "-y", "-bso0", "-bsp0", out.to_str().unwrap(), inp.to_str().unwrap()];
    a.extend_from_slice(args);
    let (ok, msg) = try_7zz(&a, None);
    assert!(ok, "7zz {args:?} failed: {msg}");
    Some(std::fs::read(&out).unwrap())
}

/// Properties as `NArchive::NXz::CHandler::UpdateItems` sets them.
fn encode(data: &[u8], extra: &[(CoderPropId, PropValue)]) -> Vec<u8> {
    let mut props = vec![
        (CoderPropId::Level, PropValue::U32(5)),
        (CoderPropId::ReduceSize, PropValue::U64(data.len() as u64)),
        (CoderPropId::CheckSize, PropValue::U32(4)),
    ];
    props.extend_from_slice(extra);
    let mut e = XzEncoder::new();
    e.set_props(&props).unwrap();
    let mut out = Vec::new();
    e.encode(&mut &data[..], &mut out, Some(data.len() as u64), None).unwrap();
    out
}

fn decode(xz: &[u8]) -> Vec<u8> {
    let mut d = XzDecoder::new();
    d.set_finish_mode(true);
    let mut out = Vec::new();
    d.decode(&mut &xz[..], &mut out, None, None).unwrap();
    out
}

fn lvl(l: u32) -> (CoderPropId, PropValue) {
    (CoderPropId::Level, PropValue::U32(l))
}

fn threads(n: u32) -> (CoderPropId, PropValue) {
    (CoderPropId::NumThreads, PropValue::U32(n))
}

#[test]
fn identical_to_7zz_levels() {
    let dir = tempfile::tempdir().unwrap();
    let data = gen_data(DataKind::Mixed, 1_500_000, 3);
    for l in [1u32, 5, 9] {
        let Some(theirs) = xz_7zz(dir.path(), &data, &[&format!("-mx={l}"), "-mmt=1"]) else {
            eprintln!("7zz not found; skipping");
            return;
        };
        let ours = encode(&data, &[lvl(l), threads(1)]);
        assert!(ours == theirs, "level {l}: {} vs {} bytes", ours.len(), theirs.len());
        assert!(decode(&ours) == data);
    }
    // small / empty / other data kinds
    for (kind, len) in [(DataKind::Text, 70_000), (DataKind::Random, 100_000), (DataKind::Zeros, 300_000), (DataKind::Text, 0)] {
        let d = gen_data(kind, len, 8);
        let theirs = xz_7zz(dir.path(), &d, &["-mx=5", "-mmt=1"]).unwrap();
        let ours = encode(&d, &[threads(1)]);
        assert!(ours == theirs, "{len}");
        assert!(decode(&ours) == d);
    }
}

#[test]
fn identical_to_7zz_filters_and_checks() {
    let dir = tempfile::tempdir().unwrap();
    let data = gen_data(DataKind::Binary, 800_000, 4);
    let cases: [(&str, PropValue); 5] = [
        ("-mf=BCJ", PropValue::Str("BCJ".into())),
        ("-mf=ARM64", PropValue::U32(0xa)),
        ("-mf=Delta:4", PropValue::Str("Delta:4".into())),
        ("-mf=ARMT", PropValue::Str("armt".into())),
        ("-mf=SPARC", PropValue::Str("SPARC".into())),
    ];
    for (arg, f) in cases {
        let Some(theirs) = xz_7zz(dir.path(), &data, &[arg, "-mx=5", "-mmt=1"]) else {
            eprintln!("7zz not found; skipping");
            return;
        };
        let ours = encode(&data, &[threads(1), (CoderPropId::Filter, f)]);
        assert!(ours == theirs, "{arg}");
        assert!(decode(&ours) == data, "{arg}");
    }
    // check types
    for (arg, size) in [("-mcrc0", 0u32), ("-mcrc8", 8), ("-mcrc32", 32)] {
        let r = xz_7zz(dir.path(), &data, &[arg, "-mx=3", "-mmt=1"]);
        let ours = encode(&data, &[lvl(3), threads(1), (CoderPropId::CheckSize, PropValue::U32(size))]);
        assert!(decode(&ours) == data);
        if let Some(theirs) = r {
            assert!(ours == theirs, "{arg}");
        }
    }
}

#[test]
fn multithreaded_blocks() {
    let dir = tempfile::tempdir().unwrap();
    let data = gen_data(DataKind::Mixed, 6 << 20, 12);
    // fixed block size, 4 threads: deterministic, equal to 7zz with the same settings
    let ours = encode(&data, &[lvl(1), threads(4), (CoderPropId::BlockSize2, PropValue::U64(1 << 20))]);
    assert!(decode(&ours) == data);
    let mut d = XzDecoder::new();
    d.set_num_threads(4);
    let mut out = Vec::new();
    d.decode(&mut &ours[..], &mut out, None, None).unwrap();
    assert!(out == data);
    assert_eq!(d.stat().num_blocks, 6);
    let single = encode(&data, &[lvl(1), threads(1), (CoderPropId::BlockSize2, PropValue::U64(1 << 20))]);
    assert!(decode(&single) == data);
    if let Some(theirs) = xz_7zz(dir.path(), &data, &["-mx=1", "-mmt=4", "-ms=1m"]) {
        assert!(ours == theirs, "MT output differs from 7zz ({} vs {})", ours.len(), theirs.len());
    }
    // auto block size with threads (7zz default for -mmt=N)
    let ours = encode(&data, &[lvl(1), threads(4)]);
    assert!(decode(&ours) == data);
    if let Some(theirs) = xz_7zz(dir.path(), &data, &["-mx=1", "-mmt=4"]) {
        assert!(ours == theirs, "MT(auto) output differs from 7zz ({} vs {})", ours.len(), theirs.len());
    }
    // with a filter
    let ours = encode(
        &data,
        &[lvl(1), threads(3), (CoderPropId::Filter, PropValue::Str("BCJ".into())), (CoderPropId::BlockSize2, PropValue::U64(1 << 20))],
    );
    assert!(decode(&ours) == data);
}

#[test]
fn bad_props() {
    let mut e = XzEncoder::new();
    assert!(e.set_props(&[(CoderPropId::CheckSize, PropValue::U32(5))]).is_err());
    assert!(e.set_props(&[(CoderPropId::Filter, PropValue::Str("Delta:0".into()))]).is_err());
    assert!(e.set_props(&[(CoderPropId::Filter, PropValue::Str("Delta".into()))]).is_err());
    assert!(e.set_props(&[(CoderPropId::Filter, PropValue::Str("nope".into()))]).is_err());
    assert!(e.set_props(&[(CoderPropId::Filter, PropValue::U32(3))]).is_err());
    assert!(e.set_props(&[(CoderPropId::Filter, PropValue::Str("Delta-256".into()))]).is_ok());
}

/// `set_expected_data_size` (per-entry hook) keeps the other properties: one encoder object
/// encoding several inputs gives the same streams as fresh encoders whose `set_props` include
/// `ExpectedDataSize`.
#[test]
fn set_expected_data_size_keeps_props() {
    let base = |t: u32| {
        vec![
            (CoderPropId::Level, PropValue::U32(3)),
            (CoderPropId::CheckSize, PropValue::U32(8)),
            (CoderPropId::Filter, PropValue::Str("Delta:4".into())),
            (CoderPropId::NumThreads, PropValue::U32(t)),
            (CoderPropId::BlockSize2, PropValue::U64(1 << 16)),
        ]
    };
    let inputs =
        [gen_data(DataKind::Text, 100_000, 41), gen_data(DataKind::Binary, 3_000, 42), Vec::new(), gen_data(DataKind::Mixed, 250_000, 43)];
    for t in [1u32, 3] {
        let mut reused = XzEncoder::new();
        reused.set_props(&base(t)).unwrap();
        for d in &inputs {
            reused.set_expected_data_size(d.len() as u64);
            let mut ours = Vec::new();
            reused.encode(&mut &d[..], &mut ours, Some(d.len() as u64), None).unwrap();

            let mut p = base(t);
            p.push((CoderPropId::ExpectedDataSize, PropValue::U64(d.len() as u64)));
            let mut fresh = XzEncoder::new();
            fresh.set_props(&p).unwrap();
            let mut want = Vec::new();
            fresh.encode(&mut &d[..], &mut want, Some(d.len() as u64), None).unwrap();
            assert!(ours == want, "t{t} len {}", d.len());
            assert_eq!(reused.xz_props.check_id, sz_xz::xz::XZ_CHECK_CRC64);
            assert_eq!(decode(&ours), *d);
        }
    }
}
