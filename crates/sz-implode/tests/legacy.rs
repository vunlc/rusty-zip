mod common;

use common::*;
use sz_core::codec::decode_to_vec;
use sz_core::{Decoder, SzError};
use sz_implode::{ImplodeDecoder, ShrinkDecoder};
use sz_testutil::{DataKind, gen_data};

fn corpus() -> Vec<(String, Vec<u8>)> {
    let mut v = vec![
        ("one".to_string(), vec![b'x']),
        ("abab".to_string(), b"abababababababababababababab".to_vec()),
        ("kwkwk".to_string(), b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_vec()),
    ];
    for (i, k) in [DataKind::Text, DataKind::Mixed, DataKind::Random, DataKind::Zeros, DataKind::Binary]
        .into_iter()
        .enumerate()
    {
        for (j, &n) in [100usize, 5000, 70_000, 300_000].iter().enumerate() {
            v.push((format!("{k:?}_{n}"), gen_data(k, n, (i * 10 + j) as u64 + 1)));
        }
    }
    v
}

#[test]
fn shrink_roundtrip_and_7zz() {
    for (name, data) in corpus() {
        for &clear_every in &[0usize, 300] {
            let packed = shrink_encode(&data, clear_every);
            let mut d = ShrinkDecoder::new();
            d.set_finish_mode(true);
            let out = decode_to_vec(&mut d, &packed, Some(data.len() as u64))
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(out == data, "shrink mismatch {name} clear_every={clear_every}");
            assert_eq!(d.in_processed(), Some(packed.len() as u64), "{name}");
            // without size: decodes to the end of input
            let mut d2 = ShrinkDecoder::new();
            let out2 = decode_to_vec(&mut d2, &packed, None).unwrap();
            assert!(out2 == data);
            if data.len() <= 70_000 || clear_every == 0 {
                let zip = make_zip("f.bin", 1, 0, &packed, &data);
                if let Some((ok, ref_out)) = extract_with_7zz(&zip, "zip", &format!("shr{}", name)) {
                    assert!(ok, "7zz failed on shrink {name}");
                    assert!(ref_out == data, "7zz output differs for shrink {name}");
                }
            }
        }
    }
}

#[test]
fn shrink_errors() {
    let data = gen_data(DataKind::Text, 20000, 5);
    let packed = shrink_encode(&data, 0);
    // first symbol escape is an error
    let mut bad = vec![0u8; 4];
    bad[0] = 0x00;
    bad[1] = 0x01; // 256 in 9 bits LSB-first: bit 8 set
    let mut d = ShrinkDecoder::new();
    assert!(matches!(decode_to_vec(&mut d, &bad, Some(10)), Err(SzError::Data(_))));
    // truncated stream in finish mode with known size -> data error
    let mut d = ShrinkDecoder::new();
    d.set_finish_mode(true);
    let r = decode_to_vec(&mut d, &packed[..packed.len() / 2], Some(data.len() as u64));
    assert!(matches!(r, Err(SzError::Data(_))));
    // random garbage never panics
    let mut rng = sz_testutil::Rng::new(9);
    for i in 0..200 {
        let mut g = packed.clone();
        for _ in 0..5 {
            let p = rng.below(g.len() as u64) as usize;
            g[p] ^= 1 << rng.below(8);
        }
        let mut d = ShrinkDecoder::new();
        d.set_finish_mode(i % 2 == 0);
        let _ = decode_to_vec(&mut d, &g, Some(data.len() as u64));
    }
}

#[test]
fn implode_roundtrip_and_7zz() {
    let mut n7 = 0;
    for (ci, (name, data)) in corpus().into_iter().enumerate() {
        for &flags in &[0u16, 2, 4, 6] {
            for &zp in &[false, true] {
                if zp && !name.starts_with("Zeros") {
                    continue;
                }
                let packed = implode_encode(&data, flags, ci as u64 * 7 + flags as u64, zp);
                let mut d = ImplodeDecoder::new();
                d.set_decoder_props(&[flags as u8]).unwrap();
                d.set_finish_mode(true);
                let out = decode_to_vec(&mut d, &packed, Some(data.len() as u64))
                    .unwrap_or_else(|e| panic!("{name} flags={flags}: {e}"));
                assert!(out == data, "implode mismatch {name} flags={flags}");
                assert_eq!(d.in_processed(), Some(packed.len() as u64), "{name} flags={flags}");
                if data.len() <= 70_000 {
                    let zip = make_zip("f.bin", 6, flags, &packed, &data);
                    if let Some((ok, ref_out)) =
                        extract_with_7zz(&zip, "zip", &format!("imp{}{}{}", name, flags, zp))
                    {
                        n7 += 1;
                        assert!(ok, "7zz failed on implode {name} flags={flags}");
                        assert!(ref_out == data, "7zz output differs for implode {name} flags={flags}");
                    }
                }
            }
        }
    }
    eprintln!("7zz implode checks: {n7}");
    assert!(sz_testutil::reference_7zz().is_none() || n7 > 20);
}

#[test]
fn implode_errors() {
    let mut d = ImplodeDecoder::new();
    assert!(matches!(d.set_decoder_props(&[]), Err(SzError::Unsupported(_))));
    d.set_flags(6);
    assert!(matches!(decode_to_vec(&mut d, &[1, 2, 3], None), Err(SzError::InvalidArg(_))));
    // bad tree (incomplete code)
    let bad = [0u8, 0x00, 0, 0x00, 0, 0x00];
    assert!(matches!(decode_to_vec(&mut d, &bad, Some(10)), Err(SzError::Data(_))));
    let data = gen_data(DataKind::Mixed, 30000, 3);
    let packed = implode_encode(&data, 6, 1, false);
    let mut rng = sz_testutil::Rng::new(4);
    for _ in 0..200 {
        let mut g = packed.clone();
        let p = rng.below(g.len() as u64) as usize;
        g[p] ^= 1 << rng.below(8);
        let mut d = ImplodeDecoder::new();
        d.set_flags(6);
        let _ = decode_to_vec(&mut d, &g, Some(data.len() as u64));
    }
    // truncated input: decoder reads 0xFF padding, result must not be Ok with the right data
    let mut d = ImplodeDecoder::new();
    d.set_flags(6);
    d.set_finish_mode(true);
    let r = decode_to_vec(&mut d, &packed[..packed.len() / 2], Some(data.len() as u64));
    if let Ok(v) = r {
        assert!(v != data);
    }
}
