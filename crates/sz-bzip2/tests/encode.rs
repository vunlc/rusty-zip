mod common;

use common::*;
use sz_bzip2::{BZip2Decoder, BZip2Encoder};
use sz_core::codec::{decode_to_vec, encode_to_vec};
use sz_core::{CoderPropId, Decoder, Encoder, PropValue};
use sz_testutil::{DataKind, gen_data};

fn encode(data: &[u8], level: u32, threads: u32) -> Vec<u8> {
    let mut e = BZip2Encoder::new();
    e.set_props(&[(CoderPropId::Level, PropValue::U32(level)), (CoderPropId::NumThreads, PropValue::U32(threads))])
        .unwrap();
    encode_to_vec(&mut e, data).unwrap()
}

fn special_inputs() -> Vec<(String, Vec<u8>)> {
    vec![
        ("ab_periodic".into(), b"ab".repeat(300_000)),
        ("abc_periodic".into(), b"abcabcabd".repeat(50_000)),
        ("zeros_long".into(), vec![0u8; 2_000_000]),
        ("runs".into(), (0..1_200_000u32).map(|i| ((i / 300) % 5) as u8 * 50).collect()),
        ("allbytes".into(), (0..600_000u32).map(|i| (i % 256) as u8).collect()),
        ("rle_edge".into(), {
            let mut v = Vec::new();
            for n in 1..600 {
                v.extend(std::iter::repeat_n((n % 251) as u8, n));
            }
            v
        }),
    ]
}

#[test]
fn byte_identical_to_7zz() {
    if sz_testutil::reference_7zz().is_none() {
        eprintln!("7zz not found; skipping");
        return;
    }
    let mut inputs = sz_testutil::small_corpus();
    inputs.extend(special_inputs());
    let mut checked = 0;
    for (name, data) in &inputs {
        for &level in &[1u32, 5, 9] {
            if level == 9 && data.len() > 1_600_000 {
                continue;
            }
            let ref_out = ref_bzip2(data, &[&format!("-mx={level}"), "-mmt=1"], &format!("e{name}{level}")).unwrap();
            let ours = encode(data, level, 1);
            assert!(ours == ref_out, "bzip2 -mx={level} {name}: ours {} vs 7zz {}", ours.len(), ref_out.len());
            let ours_mt = encode(data, level, 4);
            assert!(ours_mt == ref_out, "bzip2 MT -mx={level} {name}");
            checked += 1;
        }
    }
    eprintln!("checked {checked} streams");
}

#[test]
fn byte_identical_to_7zz_mt_and_props() {
    if sz_testutil::reference_7zz().is_none() {
        return;
    }
    let data = gen_data(DataKind::Mixed, 3_500_000, 42);
    for &level in &[1u32, 5, 7] {
        let ref_out = ref_bzip2(&data, &[&format!("-mx={level}"), "-mmt=4"], &format!("mt{level}")).unwrap();
        for &t in &[1u32, 2, 4, 7] {
            assert!(encode(&data, level, t) == ref_out, "level {level} threads {t}");
        }
    }
    // explicit dictionary size / passes: -md=300k -mpass=3
    let ref_out = ref_bzip2(&data[..1_000_000], &["-md=300000b", "-mpass=3", "-mmt=1"], "props").unwrap();
    let mut e = BZip2Encoder::new();
    e.set_props(&[
        (CoderPropId::DictionarySize, PropValue::U32(300_000)),
        (CoderPropId::NumPasses, PropValue::U32(3)),
    ])
    .unwrap();
    assert_eq!(e.block_size_mult(), 3);
    assert_eq!(e.num_passes(), 3);
    assert!(encode_to_vec(&mut e, &data[..1_000_000]).unwrap() == ref_out);
}

#[test]
fn roundtrip_and_7zz_decodes() {
    for (name, data) in sz_testutil::small_corpus().iter().chain(special_inputs().iter()) {
        for &(level, t) in &[(1u32, 1u32), (6, 3), (9, 2)] {
            if level == 9 && data.len() > 1_600_000 {
                continue;
            }
            let packed = encode(data, level, t);
            for &dt in &[1u32, 4] {
                let mut d = BZip2Decoder::new();
                d.set_num_threads(dt);
                d.set_finish_mode(true);
                let out = decode_to_vec(&mut d, &packed, None).unwrap();
                assert!(out == *data, "{name} level {level}");
            }
            if data.len() < 100_000 && level == 6 {
                if let Some((ok, out)) = ref_unbzip2(&packed, &format!("rt{name}")) {
                    assert!(ok && out == *data, "7zz failed to decode our {name}");
                }
            }
        }
    }
}

#[test]
fn props_defaults_and_errors() {
    let e = BZip2Encoder::new();
    assert_eq!((e.block_size_mult(), e.num_passes()), (9, 1));
    let mut e = BZip2Encoder::new();
    for (lvl, mult, passes) in [(0u32, 1u32, 1u32), (1, 1, 1), (2, 3, 1), (4, 7, 1), (5, 9, 1), (7, 9, 2), (9, 9, 7), (12, 9, 7)] {
        e.set_props(&[(CoderPropId::Level, PropValue::U32(lvl))]).unwrap();
        assert_eq!((e.block_size_mult(), e.num_passes()), (mult, passes), "level {lvl}");
    }
    e.set_props(&[(CoderPropId::NumPasses, PropValue::U32(50)), (CoderPropId::DictionarySize, PropValue::U32(1))])
        .unwrap();
    assert_eq!((e.block_size_mult(), e.num_passes()), (1, 10));
    assert!(e.set_props(&[(CoderPropId::Order, PropValue::U32(1))]).is_err());
    assert!(e.set_props(&[(CoderPropId::Level, PropValue::U64(1))]).is_err());
    assert!(e.set_props(&[(CoderPropId::ReduceSize, PropValue::U64(1))]).is_ok());
    // empty input
    let mut e = BZip2Encoder::new();
    let p = encode_to_vec(&mut e, &[]).unwrap();
    assert_eq!(p.len(), 14);
    let mut d = BZip2Decoder::new();
    assert!(decode_to_vec(&mut d, &p, None).unwrap().is_empty());
}
