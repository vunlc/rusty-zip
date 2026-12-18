//! Differential tests against the reference 7zz: our decoders must decode 7zz's PPMd streams and
//! our encoders must produce byte-identical streams.
#![allow(clippy::type_complexity)]

use std::path::Path;

use sz_core::codec::{decode_to_vec, encode_to_vec};
use sz_core::{CoderPropId, Decoder, Encoder, PropValue};
use sz_ppmd::*;
use sz_testutil::{gen_data, reference_7zz, run_7zz, DataKind};

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("sz-ppmd-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn test_files() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("text", gen_data(DataKind::Text, 400_000, 1)),
        ("mixed", gen_data(DataKind::Mixed, 1_500_000, 2)),
        ("binary", gen_data(DataKind::Binary, 300_000, 3)),
        ("random", gen_data(DataKind::Random, 65_537, 4)),
        ("small", b"abracadabra abracadabra".to_vec()),
    ]
}

/// Returns (packed stream, coder props) of a single-file .7z made with -mhc=off.
fn parse_7z(arc: &[u8]) -> (Vec<u8>, Vec<u8>) {
    assert_eq!(&arc[..6], b"7z\xBC\xAF\x27\x1C");
    let nho = u64::from_le_bytes(arc[12..20].try_into().unwrap()) as usize;
    let packed = arc[32..32 + nho].to_vec();
    let header = &arc[32 + nho..];
    let pat = [0x23u8, 0x03, 0x04, 0x01, 0x05];
    let pos = header.windows(5).position(|w| w == pat).expect("PPMd coder record in header");
    let props = header[pos + 5..pos + 10].to_vec();
    (packed, props)
}

/// Returns (packed data, uncompressed size, method) of the first entry of a .zip.
fn parse_zip(arc: &[u8]) -> (Vec<u8>, u64, u16) {
    let eocd = arc.windows(4).rposition(|w| w == b"PK\x05\x06").expect("EOCD");
    let cd = u32::from_le_bytes(arc[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    assert_eq!(&arc[cd..cd + 4], b"PK\x01\x02");
    let method = u16::from_le_bytes(arc[cd + 10..cd + 12].try_into().unwrap());
    let csize = u32::from_le_bytes(arc[cd + 20..cd + 24].try_into().unwrap()) as usize;
    let usize_ = u32::from_le_bytes(arc[cd + 24..cd + 28].try_into().unwrap()) as u64;
    let lho = u32::from_le_bytes(arc[cd + 42..cd + 46].try_into().unwrap()) as usize;
    assert_eq!(&arc[lho..lho + 4], b"PK\x03\x04");
    let n = u16::from_le_bytes(arc[lho + 26..lho + 28].try_into().unwrap()) as usize;
    let e = u16::from_le_bytes(arc[lho + 28..lho + 30].try_into().unwrap()) as usize;
    let start = lho + 30 + n + e;
    (arc[start..start + csize].to_vec(), usize_, method)
}

fn make_archive(dir: &Path, name: &str, data: &[u8], args: &[&str]) -> Vec<u8> {
    let f = dir.join(name);
    std::fs::write(&f, data).unwrap();
    let arc = dir.join(format!("{name}.arc"));
    let _ = std::fs::remove_file(&arc);
    let mut a: Vec<&str> = args.to_vec();
    let arc_s = arc.to_str().unwrap().to_string();
    a.push(&arc_s);
    a.push(name);
    run_7zz(&a, Some(dir));
    std::fs::read(&arc).unwrap()
}

#[test]
fn ppmd7_byte_identical_with_7zz() {
    if reference_7zz().is_none() {
        eprintln!("reference 7zz missing; skipping");
        return;
    }
    let dir = tmpdir("7z");
    let configs: [(&str, u32, u32); 5] =
        [("16m", 16 << 20, 6), ("1m", 1 << 20, 16), ("64k", 1 << 16, 32), ("2m", 2 << 20, 2), ("192k", 192 << 10, 8)];
    for (name, data) in test_files() {
        for &(mem_s, mem, order) in &configs {
            let m = format!("-m0=PPMd:mem={mem_s}:o={order}");
            let arc = make_archive(&dir, name, &data, &["a", "-t7z", &m, "-mhc=off", "-mmt=1", "-bd", "-bso0"]);
            let (packed, props) = parse_7z(&arc);

            // decode 7zz's stream
            let mut dec = Ppmd7Decoder::new();
            dec.set_decoder_props(&props).unwrap();
            dec.set_finish_mode(true);
            let out = decode_to_vec(&mut dec, &packed, Some(data.len() as u64)).unwrap();
            assert!(out == data, "decode mismatch {name} {m}");

            // encode and compare bytes
            let mut enc = Ppmd7Encoder::new();
            enc.set_props(&[
                (CoderPropId::UsedMemorySize, PropValue::U32(mem)),
                (CoderPropId::Order, PropValue::U32(order)),
                (CoderPropId::Level, PropValue::U32(5)),
                (CoderPropId::ReduceSize, PropValue::U64(data.len() as u64)),
            ])
            .unwrap();
            assert_eq!(enc.props(), props, "props mismatch {name} {m}");
            let ours = encode_to_vec(&mut enc, &data).unwrap();
            assert_eq!(ours.len(), packed.len(), "length mismatch {name} {m}");
            assert!(ours == packed, "byte mismatch {name} {m}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ppmd7_levels_byte_identical_with_7zz() {
    if reference_7zz().is_none() {
        eprintln!("reference 7zz missing; skipping");
        return;
    }
    let dir = tmpdir("7zlvl");
    let data = gen_data(DataKind::Mixed, 1_000_000, 9);
    for level in [1u32, 3, 5, 7, 9] {
        let mx = format!("-mx={level}");
        let arc = make_archive(&dir, "lvl", &data, &["a", "-t7z", "-m0=PPMd", &mx, "-mhc=off", "-mmt=1", "-bd", "-bso0"]);
        let (packed, props) = parse_7z(&arc);
        let mut enc = Ppmd7Encoder::new();
        enc.set_props(&[
            (CoderPropId::Level, PropValue::U32(level)),
            (CoderPropId::ReduceSize, PropValue::U64(data.len() as u64)),
        ])
        .unwrap();
        assert_eq!(enc.props(), props, "props mismatch level {level}");
        let ours = encode_to_vec(&mut enc, &data).unwrap();
        assert!(ours == packed, "byte mismatch level {level}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zip_ppmd_byte_identical_with_7zz() {
    if reference_7zz().is_none() {
        eprintln!("reference 7zz missing; skipping");
        return;
    }
    let dir = tmpdir("zip");
    // (extra args, props to set besides Level/ReduceSize)
    let variants: Vec<(Vec<&str>, Vec<(CoderPropId, PropValue)>)> = vec![
        (vec![], vec![]),
        (
            vec!["-mmem=1m", "-mo=16"],
            vec![
                (CoderPropId::UsedMemorySize, PropValue::U32(1 << 20)),
                (CoderPropId::Order, PropValue::U32(16)),
            ],
        ),
        (vec!["-mmem=1m", "-mo=3"], vec![(CoderPropId::UsedMemorySize, PropValue::U32(1 << 20)), (CoderPropId::Order, PropValue::U32(3))]),
    ];
    for (name, data) in test_files() {
        for level in [1u32, 5, 7, 9] {
            for (extra, props) in &variants {
                let mx = format!("-mx={level}");
                let mut args = vec!["a", "-tzip", "-mm=PPMd", &mx, "-mmt=1", "-bd", "-bso0"];
                args.extend(extra.iter().copied());
                let arc = make_archive(&dir, name, &data, &args);
                let (packed, size, method) = parse_zip(&arc);
                assert_eq!(size, data.len() as u64);
                if method == 0 {
                    // 7-Zip stores the file when PPMd does not make it smaller.
                    let mut enc = PpmdZipEncoder::new();
                    let mut p = props.clone();
                    p.push((CoderPropId::Level, PropValue::U32(level)));
                    p.push((CoderPropId::ReduceSize, PropValue::U64(data.len() as u64)));
                    enc.set_props(&p).unwrap();
                    let ours = encode_to_vec(&mut enc, &data).unwrap();
                    assert!(ours.len() >= data.len(), "7zz stored {name} but PPMd compresses");
                    continue;
                }
                assert_eq!(method, ZIP_METHOD_PPMD);

                let mut dec = PpmdZipDecoder::new();
                let out = decode_to_vec(&mut dec, &packed, Some(size)).unwrap();
                assert!(out == data, "decode mismatch {name} {args:?}");

                let mut enc = PpmdZipEncoder::new();
                let mut p = props.clone();
                p.push((CoderPropId::Level, PropValue::U32(level)));
                p.push((CoderPropId::ReduceSize, PropValue::U64(data.len() as u64)));
                enc.set_props(&p).unwrap();
                let ours = encode_to_vec(&mut enc, &data).unwrap();
                assert_eq!(ours[..2], packed[..2], "header mismatch {name} {args:?}");
                assert_eq!(ours.len(), packed.len(), "length mismatch {name} {args:?}");
                assert!(ours == packed, "byte mismatch {name} {args:?}");
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn seven_zz_extracts_our_streams() {
    // Build a zip by hand around our PPMd stream is the zip handler's job; here we check that
    // 7zz can decode a 7z PPMd stream we produced by re-using its own archive container.
    if reference_7zz().is_none() {
        eprintln!("reference 7zz missing; skipping");
        return;
    }
    let dir = tmpdir("x");
    let data = gen_data(DataKind::Text, 200_000, 5);
    let arc = make_archive(&dir, "t", &data, &["a", "-t7z", "-m0=PPMd:mem=1m:o=8", "-mhc=off", "-mmt=1", "-bd", "-bso0"]);
    let (packed, _props) = parse_7z(&arc);
    let mut enc = Ppmd7Encoder::new();
    enc.set_props(&[
        (CoderPropId::UsedMemorySize, PropValue::U32(1 << 20)),
        (CoderPropId::Order, PropValue::U32(8)),
        (CoderPropId::ReduceSize, PropValue::U64(data.len() as u64)),
    ])
    .unwrap();
    let ours = encode_to_vec(&mut enc, &data).unwrap();
    assert_eq!(ours.len(), packed.len());
    let mut patched = arc.clone();
    patched[32..32 + ours.len()].copy_from_slice(&ours);
    let p = dir.join("patched.7z");
    std::fs::write(&p, &patched).unwrap();
    let out = run_7zz(&["t", p.to_str().unwrap(), "-bd"], Some(&dir));
    assert!(out.contains("Everything is Ok"), "{out}");
    let _ = std::fs::remove_dir_all(&dir);
}
