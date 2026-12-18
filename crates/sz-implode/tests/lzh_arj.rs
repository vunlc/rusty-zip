mod common;

use common::*;
use sz_core::codec::decode_to_vec;
use sz_implode::{ARJ_LZH_DICT_SIZE, ArjDecoder, LzhDecoder};
use sz_testutil::{DataKind, gen_data};

fn corpus() -> Vec<(String, Vec<u8>)> {
    let mut v = vec![
        ("one".to_string(), vec![b'x']),
        ("abab".to_string(), b"abababababababababababababababababab".to_vec()),
        ("aaaa".to_string(), vec![b'a'; 1000]),
    ];
    for (i, k) in [DataKind::Text, DataKind::Mixed, DataKind::Random, DataKind::Zeros, DataKind::Binary]
        .into_iter()
        .enumerate()
    {
        for (j, &n) in [100usize, 5000, 70_000, 250_000].iter().enumerate() {
            v.push((format!("{k:?}_{n}"), gen_data(k, n, (i * 10 + j) as u64 + 7)));
        }
    }
    v
}

fn lzh_decode(dict: u32, packed: &[u8], size: usize) -> (sz_core::Result<()>, Vec<u8>, u64) {
    let mut d = LzhDecoder::new();
    d.set_dict_size(dict);
    let mut out = Vec::new();
    let mut inp: &[u8] = packed;
    let r = d.code(&mut inp, &mut out, size as u32, None);
    (r, out, d.input_processed_size())
}

#[test]
fn lzh_roundtrip_and_7zz() {
    let mut n7 = 0;
    for (name, data) in corpus() {
        for &(method, bits) in &[("-lh4-", 12u32), ("-lh5-", 13), ("-lh6-", 15), ("-lh7-", 16)] {
            let dict = 1usize << bits;
            for &blk in &[65535usize, 777] {
                let packed = lzh_encode(&data, dict, blk);
                let (r, out, inp) = lzh_decode(dict as u32, &packed, data.len());
                r.unwrap_or_else(|e| panic!("{name} {method} blk={blk}: {e}"));
                assert!(out == data, "lzh mismatch {name} {method} blk={blk}");
                assert_eq!(inp, packed.len() as u64, "{name} {method}");
                // Decoder trait path
                let mut d = LzhDecoder::new();
                d.set_dict_size(dict as u32);
                let out2 = decode_to_vec(&mut d, &packed, Some(data.len() as u64)).unwrap();
                assert!(out2 == data);
                if blk == 777 && data.len() > 1000 {
                    continue; // 7zz cross-check on the main block size only
                }
                let arc = make_lzh(method, &packed, &data);
                if let Some((ok, out7)) = extract_with_7zz(&arc, "lzh", &format!("lzh{n7}")) {
                    assert!(ok, "7zz failed on {name} {method}");
                    assert!(out7 == data, "7zz output mismatch {name} {method}");
                    n7 += 1;
                }
            }
        }
    }
    eprintln!("7zz cross-checks: {n7}");
    if sz_testutil::reference_7zz().is_some() {
        assert!(n7 > 50, "n7={n7}");
    }
}

#[test]
fn arj_roundtrip_and_7zz() {
    let mut n7 = 0;
    for (name, data) in corpus() {
        // methods 1..3 use the LZH decoder with a 26624-byte dictionary
        let packed = lzh_encode(&data, ARJ_LZH_DICT_SIZE as usize, 65535);
        let (r, out, inp) = lzh_decode(ARJ_LZH_DICT_SIZE, &packed, data.len());
        r.unwrap_or_else(|e| panic!("{name} arj1: {e}"));
        assert!(out == data, "arj1 mismatch {name}");
        assert_eq!(inp, packed.len() as u64);
        let arc = make_arj(1, &packed, &data);
        if let Some((ok, out7)) = extract_with_7zz(&arc, "arj", &format!("arj1_{n7}")) {
            assert!(ok && out7 == data, "7zz arj1 {name}");
            n7 += 1;
        }

        let packed = arj4_encode(&data);
        let mut d = ArjDecoder::new();
        let mut out = Vec::new();
        let mut src: &[u8] = &packed;
        d.code(&mut src, &mut out, data.len() as u32, None)
            .unwrap_or_else(|e| panic!("{name} arj4: {e}"));
        assert!(out == data, "arj4 mismatch {name}");
        assert_eq!(d.input_processed_size(), packed.len() as u64, "{name}");
        let mut d2 = ArjDecoder::new();
        assert!(decode_to_vec(&mut d2, &packed, Some(data.len() as u64)).unwrap() == data);
        let arc = make_arj(4, &packed, &data);
        if let Some((ok, out7)) = extract_with_7zz(&arc, "arj", &format!("arj4_{n7}")) {
            assert!(ok && out7 == data, "7zz arj4 {name}");
            n7 += 1;
        }
    }
    eprintln!("7zz cross-checks: {n7}");
    if sz_testutil::reference_7zz().is_some() {
        assert!(n7 > 30, "n7={n7}");
    }
}

#[test]
fn lzh_arj_errors() {
    let data = gen_data(DataKind::Text, 40_000, 99);
    let packed = lzh_encode(&data, 1 << 13, 65535);
    // truncated input
    let (r, _, _) = lzh_decode(1 << 13, &packed[..packed.len() / 2], data.len());
    assert!(r.is_err());
    // out size larger than stream content
    let (r, _, _) = lzh_decode(1 << 13, &packed, data.len() + 10);
    assert!(r.is_err());
    // too small dictionary for the distances used
    let big = lzh_encode(&data, 1 << 16, 65535);
    let (r, _, _) = lzh_decode(1 << 12, &big, data.len());
    assert!(r.is_err());
    // random corruption: must never panic
    let mut seed = 12345u64;
    for i in 0..300 {
        let mut c = packed.clone();
        for _ in 0..(1 + i % 4) {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let p = (seed >> 33) as usize % c.len();
            c[p] ^= 1 << ((seed >> 20) % 8);
        }
        let (r, out, _) = lzh_decode(1 << 13, &c, data.len());
        if r.is_ok() {
            assert_eq!(out.len(), data.len());
        }
    }
    let a4 = arj4_encode(&data);
    let mut d = ArjDecoder::new();
    let mut src: &[u8] = &a4[..a4.len() / 2];
    assert!(d.code(&mut src, &mut Vec::new(), data.len() as u32, None).is_err());
    for i in 0..300 {
        let mut c = a4.clone();
        for _ in 0..(1 + i % 4) {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let p = (seed >> 33) as usize % c.len();
            c[p] ^= 1 << ((seed >> 20) % 8);
        }
        let mut d = ArjDecoder::new();
        let mut src: &[u8] = &c;
        let mut out = Vec::new();
        if d.code(&mut src, &mut out, data.len() as u32, None).is_ok() {
            assert_eq!(out.len(), data.len());
        }
    }
}
