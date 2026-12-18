//! Round-trip tests of the PPMd coders on the standard corpus, including heavy memory pressure
//! (model restarts, GlueFreeBlocks, CutOff/RestoreModel paths).

use sz_core::codec::{decode_to_vec, encode_to_vec};
use sz_core::{CoderPropId, Decoder, Encoder, PropValue, SzError};
use sz_ppmd::*;
use sz_testutil::{DataKind, gen_data, small_corpus};

fn ppmd7_roundtrip(data: &[u8], mem: u32, order: u32) {
    let mut enc = Ppmd7Encoder::new();
    enc.set_props(&[(CoderPropId::UsedMemorySize, PropValue::U32(mem)), (CoderPropId::Order, PropValue::U32(order))]).unwrap();
    let packed = encode_to_vec(&mut enc, data).unwrap();
    let props = enc.props();
    assert_eq!(props[0] as u32, order);
    assert_eq!(u32::from_le_bytes(props[1..5].try_into().unwrap()), mem);

    let mut dec = Ppmd7Decoder::new();
    dec.set_decoder_props(&props).unwrap();
    dec.set_finish_mode(true);
    let out = decode_to_vec(&mut dec, &packed, Some(data.len() as u64)).unwrap();
    assert!(out == data, "ppmd7 mismatch len {} mem {mem} order {order}", data.len());
    assert_eq!(dec.in_processed(), Some(packed.len() as u64));
}

fn zip_roundtrip(data: &[u8], props: &[(CoderPropId, PropValue)]) {
    let mut enc = PpmdZipEncoder::new();
    enc.set_props(props).unwrap();
    let packed = encode_to_vec(&mut enc, data).unwrap();

    // with known size
    let mut dec = PpmdZipDecoder::new();
    let out = decode_to_vec(&mut dec, &packed, Some(data.len() as u64)).unwrap();
    assert!(out == data, "zip ppmd mismatch len {} props {:?}", data.len(), enc.enc_props());
    assert_eq!(dec.in_processed(), Some(packed.len() as u64));

    // without size: stops at the end marker; trailing bytes must stay unconsumed
    let mut with_tail = packed.clone();
    with_tail.extend_from_slice(b"TAIL");
    let mut dec = PpmdZipDecoder::new();
    let mut inp: &[u8] = &with_tail;
    let mut out = Vec::new();
    dec.decode(&mut inp, &mut out, None, None).unwrap();
    assert!(out == data);
    assert_eq!(inp, b"TAIL");
}

#[test]
fn ppmd7_corpus_default_props() {
    for (name, data) in small_corpus() {
        let mut enc = Ppmd7Encoder::new();
        let packed = encode_to_vec(&mut enc, &data).unwrap();
        let props = enc.props();
        assert_eq!(props, vec![6, 0, 0, 0, 1]); // order 6, 16 MiB
        let mut dec = Ppmd7Decoder::new();
        dec.set_decoder_props(&props).unwrap();
        let out = decode_to_vec(&mut dec, &packed, Some(data.len() as u64)).unwrap();
        assert!(out == data, "{name}");
    }
}

#[test]
fn ppmd7_memory_pressure() {
    let mixed = gen_data(DataKind::Mixed, 1_500_000, 11);
    let text = gen_data(DataKind::Text, 700_000, 12);
    let bin = gen_data(DataKind::Binary, 500_000, 13);
    for (mem, order) in [(1 << 16, 32), (1 << 16, 2), (1 << 18, 16), (1 << 20, 32), (3 << 20, 8)] {
        ppmd7_roundtrip(&mixed, mem, order);
        ppmd7_roundtrip(&text, mem, order);
        ppmd7_roundtrip(&bin, mem, order);
    }
}

#[test]
fn ppmd7_level_props() {
    let data = gen_data(DataKind::Text, 100_000, 3);
    for level in 0..=9u32 {
        let mut enc = Ppmd7Encoder::new();
        enc.set_props(&[(CoderPropId::Level, PropValue::U32(level)), (CoderPropId::ReduceSize, PropValue::U64(data.len() as u64))])
            .unwrap();
        let p = enc.enc_props();
        let mut expect = Ppmd7EncProps { reduce_size: data.len() as u32, ..Default::default() };
        expect.normalize(level as i32);
        assert_eq!(p, expect);
        let packed = encode_to_vec(&mut enc, &data).unwrap();
        let mut dec = Ppmd7Decoder::new();
        dec.set_decoder_props(&enc.props()).unwrap();
        assert!(decode_to_vec(&mut dec, &packed, Some(data.len() as u64)).unwrap() == data);
    }
}

#[test]
fn ppmd7_props_normalize_matches_7zip() {
    // level 5: 16 MiB, order 6; level 9: 256 MiB, order 32; level 1: 1 MiB, order 4
    assert_eq!(Ppmd7EncProps::for_level(5), Ppmd7EncProps { mem_size: 16 << 20, reduce_size: u32::MAX, order: 6 });
    assert_eq!(Ppmd7EncProps::for_level(9), Ppmd7EncProps { mem_size: 256 << 20, reduce_size: u32::MAX, order: 32 });
    assert_eq!(Ppmd7EncProps::for_level(1), Ppmd7EncProps { mem_size: 1 << 20, reduce_size: u32::MAX, order: 4 });
    let mut p = Ppmd7EncProps { reduce_size: 1000, ..Default::default() };
    p.normalize(5);
    assert_eq!(p.mem_size, 1 << 16);
    let mut enc = Ppmd7Encoder::new();
    assert!(enc.set_props(&[(CoderPropId::UsedMemorySize, PropValue::U32(1000))]).is_err());
    assert!(enc.set_props(&[(CoderPropId::Order, PropValue::U32(33))]).is_err());
    enc.set_props(&[(CoderPropId::UsedMemorySize, PropValue::U64(1 << 32))]).unwrap();
    assert_eq!(enc.enc_props().mem_size, 0u32.wrapping_sub(1 << 10));
}

#[test]
fn zip_corpus_levels() {
    for (name, data) in small_corpus() {
        for level in [1u32, 5, 9] {
            let props = [(CoderPropId::Level, PropValue::U32(level)), (CoderPropId::ReduceSize, PropValue::U64(data.len() as u64))];
            zip_roundtrip(&data, &props);
            let _ = &name;
        }
    }
}

#[test]
fn zip_memory_pressure_restart_and_cutoff() {
    let mixed = gen_data(DataKind::Mixed, 1_500_000, 21);
    let text = gen_data(DataKind::Text, 1_200_000, 22);
    let bin = gen_data(DataKind::Binary, 800_000, 23);
    for restor in [0u32, 1] {
        for order in [2u32, 6, 16] {
            let props = [
                (CoderPropId::UsedMemorySize, PropValue::U32(1 << 20)),
                (CoderPropId::Order, PropValue::U32(order)),
                (CoderPropId::Algorithm, PropValue::U32(restor)),
            ];
            zip_roundtrip(&mixed, &props);
            zip_roundtrip(&text, &props);
            zip_roundtrip(&bin, &props);
        }
    }
}

#[test]
fn zip_props_and_header() {
    let p = PpmdZipEncProps::for_level(5);
    assert_eq!(p, PpmdZipEncProps { mem_size_mb: 16, reduce_size: u32::MAX, order: 8, restor: 0 });
    let p = PpmdZipEncProps::for_level(9);
    assert_eq!(p, PpmdZipEncProps { mem_size_mb: 256, reduce_size: u32::MAX, order: 12, restor: 1 });
    let p = PpmdZipEncProps::for_level(0);
    assert_eq!(p, PpmdZipEncProps { mem_size_mb: 1, reduce_size: u32::MAX, order: 4, restor: 0 });

    let mut enc = PpmdZipEncoder::new();
    let packed = encode_to_vec(&mut enc, b"hello hello hello").unwrap();
    let val = u16::from_le_bytes([packed[0], packed[1]]);
    assert_eq!(val & 0xF, 8 - 1);
    assert_eq!((val >> 4) & 0xFF, 16 - 1);
    assert_eq!(val >> 12, 0);

    assert!(enc.set_props(&[(CoderPropId::Algorithm, PropValue::U32(2))]).is_err());
    assert!(enc.set_props(&[(CoderPropId::Order, PropValue::U32(17))]).is_err());
    assert!(enc.set_props(&[(CoderPropId::UsedMemorySize, PropValue::U32(1 << 29))]).is_err());
}

#[test]
fn corrupt_and_truncated_inputs_do_not_panic() {
    let data = gen_data(DataKind::Mixed, 200_000, 5);
    // 7z flavour
    let mut enc = Ppmd7Encoder::new();
    enc.set_props(&[(CoderPropId::UsedMemorySize, PropValue::U32(1 << 16)), (CoderPropId::Order, PropValue::U32(8))]).unwrap();
    let packed = encode_to_vec(&mut enc, &data).unwrap();
    let props = enc.props();
    let mut rng = sz_testutil::Rng::new(99);
    for round in 0..40 {
        let mut bad = packed.clone();
        if round % 2 == 0 {
            for _ in 0..1 + rng.below(8) {
                let i = rng.below(bad.len() as u64) as usize;
                bad[i] ^= 1 << rng.below(8);
            }
        } else {
            bad.truncate(rng.below(bad.len() as u64) as usize);
        }
        let mut dec = Ppmd7Decoder::new();
        dec.set_decoder_props(&props).unwrap();
        dec.set_finish_mode(true);
        let r = decode_to_vec(&mut dec, &bad, Some(data.len() as u64));
        if let Err(e) = r {
            assert!(matches!(e, SzError::Data(_) | SzError::UnexpectedEnd), "{e:?}");
        }
    }
    // zip flavour
    let mut enc = PpmdZipEncoder::new();
    enc.set_props(&[(CoderPropId::UsedMemorySize, PropValue::U32(1 << 20)), (CoderPropId::Algorithm, PropValue::U32(1))]).unwrap();
    let packed = encode_to_vec(&mut enc, &data).unwrap();
    for round in 0..40 {
        let mut bad = packed.clone();
        if round % 2 == 0 {
            for _ in 0..1 + rng.below(8) {
                let i = 2 + rng.below(bad.len() as u64 - 2) as usize;
                bad[i] ^= 1 << rng.below(8);
            }
        } else {
            bad.truncate(rng.below(bad.len() as u64) as usize);
        }
        let mut dec = PpmdZipDecoder::new();
        let r = decode_to_vec(&mut dec, &bad, Some(data.len() as u64));
        if let Err(e) = r {
            assert!(matches!(e, SzError::Data(_) | SzError::UnexpectedEnd), "{e:?}");
        }
    }
    // pure garbage through the raw model APIs (7z, 7a/RAR, 8)
    let garbage = gen_data(DataKind::Random, 100_000, 77);
    let mut m7 = Ppmd7::new();
    assert!(m7.alloc(1 << 16));
    for rar in [false, true] {
        m7.init(16);
        let mut rc = RangeDec7::new();
        let mut inp = SliceIn::new(&garbage);
        let ok = if rar { rc.init_7a(&mut inp) } else { rc.init_7z(&mut inp) || true };
        if ok {
            for _ in 0..300_000 {
                let s = if rar { m7.decode_symbol_7a(&mut rc, &mut inp) } else { m7.decode_symbol_7z(&mut rc, &mut inp) };
                if s < 0 || inp.extra {
                    break;
                }
            }
        }
    }
    let mut m8 = Ppmd8::new();
    assert!(m8.alloc(1 << 20));
    for restor in [0, 1] {
        m8.init(16, restor);
        let mut rc = RangeDec8::new();
        let mut inp = SliceIn::new(&garbage);
        rc.init(&mut inp);
        for _ in 0..300_000 {
            let s = m8.decode_symbol(&mut rc, &mut inp);
            if s < 0 || inp.extra {
                break;
            }
        }
    }
}

#[test]
fn raw_model_api_roundtrip() {
    for (mem, order) in [(1u32 << 20, 8u32), (PPMD7_MIN_MEM_SIZE * 8, 64), (1 << 16, 64)] {
        raw7(mem, order);
    }
}

fn raw7(mem: u32, order: u32) {
    let data = gen_data(DataKind::Mixed, 300_000, 8);
    // Ppmd7 with 7z coder
    let mut m = Ppmd7::new();
    assert!(m.alloc(mem));
    m.init(order);
    let mut rc = RangeEnc7z::new();
    let mut out = Vec::new();
    m.encode_symbols_7z(&mut rc, &mut out, &data);
    m.encode_symbol_7z(&mut rc, &mut out, -1); // end marker
    rc.flush(&mut out);
    m.init(order);
    let mut rd = RangeDec7::new();
    let mut inp = SliceIn::new(&out);
    assert!(rd.init_7z(&mut inp));
    let mut dec = Vec::new();
    loop {
        let s = m.decode_symbol_7z(&mut rd, &mut inp);
        if s < 0 {
            assert_eq!(s, PPMD7_SYM_END);
            break;
        }
        dec.push(s as u8);
    }
    assert!(rd.is_finished_ok());
    assert!(dec == data);
}

/// Long random-input fuzz of the raw models (debug builds check every arena access).
/// Run with `cargo test -p sz-ppmd --test roundtrip -- --ignored`.
#[test]
#[ignore]
fn fuzz_models_long() {
    let mut rng = sz_testutil::Rng::new(1234);
    for iter in 0..600u64 {
        let len = 1000 + rng.below(200_000) as usize;
        let kind = [DataKind::Random, DataKind::Text, DataKind::Mixed, DataKind::Binary][rng.below(4) as usize];
        let mut buf = gen_data(kind, len, iter);
        // random corruption of a valid-looking stream
        for _ in 0..rng.below(20) {
            let i = rng.below(buf.len() as u64) as usize;
            buf[i] = rng.next_u64() as u8;
        }
        let order = 2 + rng.below(63) as u32;
        let mem = PPMD7_MIN_MEM_SIZE + 4 * rng.below(1 << 16) as u32;
        let mut m7 = Ppmd7::new();
        assert!(m7.alloc(mem));
        m7.init(order);
        let mut rc = RangeDec7::new();
        let mut inp = SliceIn::new(&buf);
        let rar = rng.below(2) == 0;
        if rar {
            rc.init_7a(&mut inp);
        } else {
            rc.init_7z(&mut inp);
        }
        for _ in 0..400_000 {
            let s = if rar { m7.decode_symbol_7a(&mut rc, &mut inp) } else { m7.decode_symbol_7z(&mut rc, &mut inp) };
            if s < 0 || inp.extra {
                break;
            }
        }
        // encoder on arbitrary data with tiny memory
        let mut out = Vec::new();
        let mut re = RangeEnc7z::new();
        m7.init(order);
        m7.encode_symbols_7z(&mut re, &mut out, &buf[..buf.len().min(50_000)]);

        let order8 = 2 + rng.below(15) as u32;
        let mut m8 = Ppmd8::new();
        assert!(m8.alloc(((1 + rng.below(4)) as u32) << 16));
        m8.init(order8, rng.below(2) as u32);
        let mut rc8 = RangeDec8::new();
        let mut inp = SliceIn::new(&buf);
        rc8.init(&mut inp);
        for _ in 0..400_000 {
            let s = m8.decode_symbol(&mut rc8, &mut inp);
            if s < 0 || inp.extra {
                break;
            }
        }
        let mut out = Vec::new();
        let mut re8 = RangeEnc8::new();
        m8.init(order8, rng.below(2) as u32);
        for &b in &buf[..buf.len().min(50_000)] {
            m8.encode_symbol(&mut re8, &mut out, b as i32);
        }
    }
}
