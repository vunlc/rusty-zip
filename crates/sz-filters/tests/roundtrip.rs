//! Round-trip and chunking tests (no reference binary needed).

use std::io::BufReader;
use sz_core::{CoderPropId, Decoder, Filter, PropValue, SzError};
use sz_filters::*;
use sz_testutil::{DataKind, Rng, gen_data};

fn data_set() -> Vec<Vec<u8>> {
    let mut v = vec![
        Vec::new(),
        vec![0xe8],
        vec![0xe8, 0, 0, 0],
        vec![0xe8, 1, 2, 3, 4],
        vec![0x0f, 0x80, 0xff, 0xff, 0xff, 0xff, 0xe8],
        gen_data(DataKind::Binary, 100_003, 1),
        gen_data(DataKind::Random, 65_537, 2),
        gen_data(DataKind::Mixed, 200_000, 3),
        gen_data(DataKind::Zeros, 1000, 4),
    ];
    let mut ff = vec![0xe8u8; 4097];
    ff.extend(std::iter::repeat_n(0xffu8, 999));
    v.push(ff);
    v
}

/// Drives a filter like CFilterCoder with random chunk sizes (unprocessed tails are kept).
fn chunked(f: &mut dyn Filter, data: &[u8], rng: &mut Rng) -> Vec<u8> {
    f.init().unwrap();
    let mut out = Vec::new();
    let mut buf: Vec<u8> = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let n = (1 + rng.below(40_000) as usize).min(data.len() - pos);
        buf.extend_from_slice(&data[pos..pos + n]);
        pos += n;
        let k = f.filter(&mut buf);
        assert!(k <= buf.len());
        out.extend(buf.drain(..k));
    }
    f.filter(&mut buf);
    out.extend(buf);
    out
}

#[test]
fn branch_roundtrip_and_chunk_invariance() {
    let mut rng = Rng::new(7);
    for kind in BranchKind::ALL {
        for d in data_set() {
            let mut whole = d.clone();
            let mut f = BranchFilter::new(kind, true);
            let n = f.filter(&mut whole);
            assert!(n <= d.len());
            let enc = chunked(&mut BranchFilter::new(kind, true), &d, &mut rng);
            assert!(
                enc == whole,
                "{kind:?}: chunked encoding differs from whole-buffer encoding"
            );
            let dec = chunked(&mut BranchFilter::new(kind, false), &enc, &mut rng);
            assert!(dec == d, "{kind:?}: round trip failed (len {})", d.len());
        }
    }
}

#[test]
fn branch_ids_and_props() {
    for k in BranchKind::ALL {
        assert_eq!(BranchKind::from_method_id(k.method_id()), Some(k));
        assert_eq!(BranchKind::from_name(k.name()), Some(k));
    }
    let mut f = BranchFilter::new(BranchKind::Arm64, true);
    assert!(
        f.set_props(&[(CoderPropId::BranchOffset, PropValue::U32(6))])
            .is_err()
    );
    f.set_props(&[(CoderPropId::BranchOffset, PropValue::U32(0x1000))])
        .unwrap();
    assert_eq!(f.props(), vec![0, 0x10, 0, 0]);
    let mut d = BranchFilter::new(BranchKind::Arm64, false);
    d.set_decoder_props(&[0, 0x10, 0, 0]).unwrap();
    assert_eq!(d.start_offset(), 0x1000);
    assert!(matches!(
        d.set_decoder_props(&[1, 0, 0, 0]),
        Err(SzError::Unsupported(_))
    ));
    assert!(matches!(
        d.set_decoder_props(&[1, 0]),
        Err(SzError::Unsupported(_))
    ));
    let mut x = BranchFilter::new(BranchKind::X86, false);
    assert!(x.set_decoder_props(&[]).is_ok());
    assert!(x.set_decoder_props(&[1]).is_err());
    // offset round trip
    let data = gen_data(DataKind::Binary, 50_000, 9);
    let mut e = data.clone();
    f.init().unwrap();
    f.filter(&mut e);
    d.init().unwrap();
    d.filter(&mut e);
    assert_eq!(e, data);
}

fn naive_delta_encode(data: &[u8], dist: usize) -> Vec<u8> {
    (0..data.len())
        .map(|i| data[i].wrapping_sub(if i >= dist { data[i - dist] } else { 0 }))
        .collect()
}

#[test]
fn delta_matches_naive_with_chunking() {
    let mut rng = Rng::new(3);
    let data = gen_data(DataKind::Mixed, 70_000, 5);
    for dist in [1usize, 2, 3, 4, 5, 8, 16, 100, 255, 256] {
        let expect = naive_delta_encode(&data, dist);
        for _ in 0..3 {
            let mut e = DeltaFilter::new(true);
            e.set_props(&[(CoderPropId::DefaultProp, PropValue::U32(dist as u32))])
                .unwrap();
            assert_eq!(e.props(), vec![(dist - 1) as u8]);
            // tiny chunks too (sizes below the distance)
            let mut out = Vec::new();
            e.init().unwrap();
            let mut pos = 0;
            while pos < data.len() {
                let lim = if rng.below(2) == 0 { 7 } else { 3000 };
                let n = (1 + rng.below(lim) as usize).min(data.len() - pos);
                let mut c = data[pos..pos + n].to_vec();
                assert_eq!(e.filter(&mut c), n);
                out.extend(c);
                pos += n;
            }
            assert!(out == expect, "delta {dist} encode");
            let mut d = DeltaFilter::new(false);
            d.set_decoder_props(&[(dist - 1) as u8]).unwrap();
            d.init().unwrap();
            let mut back = Vec::new();
            let mut pos = 0;
            while pos < out.len() {
                let lim = if rng.below(2) == 0 { 5 } else { 5000 };
                let n = (1 + rng.below(lim) as usize).min(out.len() - pos);
                let mut c = out[pos..pos + n].to_vec();
                d.filter(&mut c);
                back.extend(c);
                pos += n;
            }
            assert!(back == data, "delta {dist} decode");
        }
    }
    let mut e = DeltaFilter::new(true);
    assert!(
        e.set_props(&[(CoderPropId::DefaultProp, PropValue::U32(0))])
            .is_err()
    );
    assert!(
        e.set_props(&[(CoderPropId::DefaultProp, PropValue::U32(257))])
            .is_err()
    );
    assert!(
        e.set_props(&[(CoderPropId::DictionarySize, PropValue::U32(4))])
            .is_err()
    );
    assert!(
        e.set_props(&[(CoderPropId::ReduceSize, PropValue::U64(4))])
            .is_ok()
    );
}

#[test]
fn swap_roundtrip() {
    let data = gen_data(DataKind::Random, 1003, 1);
    for w in [2usize, 4] {
        let mut s = ByteSwap::new(w);
        let mut b = data.clone();
        let n = s.filter(&mut b);
        assert_eq!(n, data.len() & !(w - 1));
        assert_eq!(&b[n..], &data[n..]);
        assert_eq!(b[0], data[w - 1]);
        s.filter(&mut b);
        assert_eq!(b, data);
    }
}

#[test]
fn copy_coder() {
    let data = gen_data(DataKind::Mixed, 500_000, 1);
    let mut c = CopyCoder::new();
    let out = sz_core::codec::decode_to_vec(&mut c, &data, None).unwrap();
    assert_eq!(out, data);
    let out = sz_core::codec::decode_to_vec(&mut c, &data, Some(1234)).unwrap();
    assert_eq!(out, &data[..1234]);
    assert_eq!(c.in_processed(), Some(1234));
    let out = sz_core::codec::encode_to_vec(&mut c, &data).unwrap();
    assert_eq!(out, data);
}

#[test]
fn codec_table() {
    let c = all_codecs();
    let get = |n: &str| c.iter().find(|x| x.name == n).map(|x| x.id);
    assert_eq!(get("BCJ"), Some(0x3030103));
    assert_eq!(get("BCJ2"), Some(0x303011B));
    assert_eq!(get("PPC"), Some(0x3030205));
    assert_eq!(get("IA64"), Some(0x3030401));
    assert_eq!(get("ARM"), Some(0x3030501));
    assert_eq!(get("ARMT"), Some(0x3030701));
    assert_eq!(get("SPARC"), Some(0x3030805));
    assert_eq!(get("ARM64"), Some(0xa));
    assert_eq!(get("RISCV"), Some(0xb));
    assert_eq!(get("Delta"), Some(3));
    assert_eq!(get("Copy"), Some(0));
    assert_eq!(get("Swap2"), Some(0x20302));
    assert_eq!(get("Swap4"), Some(0x20304));
    assert_eq!(c.iter().find(|x| x.name == "BCJ2").unwrap().num_streams, 4);
}

// ------------------------------------------------------------------ BCJ2

fn enc_bcj2(data: &[u8], bufs: Option<(usize, usize)>) -> [Vec<u8>; 4] {
    let mut e = Bcj2Encoder::new();
    if let Some((inb, outb)) = bufs {
        e.set_in_buf_size(inb);
        for i in 0..4 {
            e.set_out_buf_size(i, outb + i);
        }
    }
    let mut s: [Vec<u8>; 4] = Default::default();
    let [m, c, j, r] = &mut s;
    let mut inp = data;
    e.encode(&mut inp, m, c, j, r, Some(data.len() as u64), None)
        .unwrap();
    s
}

fn dec_bcj2(
    s: &[Vec<u8>; 4],
    caps: [usize; 4],
    out_buf: usize,
    out_size: Option<u64>,
) -> sz_core::Result<Vec<u8>> {
    let mut d = Bcj2Decoder::new();
    d.set_finish_mode(true);
    d.set_out_buf_size(out_buf);
    let mut rs: Vec<BufReader<&[u8]>> = (0..4)
        .map(|i| BufReader::with_capacity(caps[i], &s[i][..]))
        .collect();
    let mut out = Vec::new();
    let [a, b, c, e] = &mut rs[..] else {
        unreachable!()
    };
    d.decode(a, b, c, e, &mut out, out_size, None)?;
    Ok(out)
}

#[test]
fn bcj2_roundtrip_buffers() {
    let mut rng = Rng::new(99);
    for data in data_set() {
        let s = enc_bcj2(&data, None);
        // encoder output must not depend on its buffer sizes
        for bufs in [(4usize, 4usize), (5, 8), (1000, 12), (4096, 4)] {
            let s2 = enc_bcj2(&data, Some(bufs));
            assert!(s2 == s, "encoder output depends on buffer sizes {bufs:?}");
        }
        for _ in 0..6 {
            let caps: [usize; 4] = std::array::from_fn(|_| 1 + rng.below(9) as usize);
            let ob = 1 + rng.below(17) as usize;
            let out = dec_bcj2(&s, caps, ob, Some(data.len() as u64)).unwrap();
            assert!(out == data, "round trip failed caps {caps:?} ob {ob}");
        }
        let out = dec_bcj2(&s, [1 << 16; 4], 1 << 18, Some(data.len() as u64)).unwrap();
        assert!(out == data);
        // unknown size: decodes until MAIN ends
        let mut d = Bcj2Decoder::new();
        let mut out = Vec::new();
        let [mut a, mut b, mut c, mut e] = [&s[0][..], &s[1][..], &s[2][..], &s[3][..]];
        d.decode(&mut a, &mut b, &mut c, &mut e, &mut out, None, None)
            .unwrap();
        assert!(out == data);
        assert_eq!(d.out_processed(), data.len() as u64);
        assert!(a.is_empty() && b.is_empty() && c.is_empty());
    }
}

#[test]
fn bcj2_relat_limit_prop() {
    let data = gen_data(DataKind::Binary, 300_000, 5);
    let mut e = Bcj2Encoder::new();
    assert!(
        e.set_props(&[(CoderPropId::DictionarySize, PropValue::U32((1 << 31) + 1))])
            .is_err()
    );
    assert!(
        e.set_props(&[(CoderPropId::Order, PropValue::U32(1))])
            .is_err()
    );
    e.set_props(&[
        (CoderPropId::DictionarySize, PropValue::U32(0)),
        (CoderPropId::Level, PropValue::U32(5)),
    ])
    .unwrap();
    let mut s: [Vec<u8>; 4] = Default::default();
    let [m, c, j, r] = &mut s;
    let mut inp = &data[..];
    e.encode(&mut inp, m, c, j, r, None, None).unwrap();
    // relat limit 0 disables conversion
    assert!(s[1].is_empty() && s[2].is_empty());
    assert_eq!(s[0], data);
    assert_eq!(
        dec_bcj2(&s, [100; 4], 1000, Some(data.len() as u64)).unwrap(),
        data
    );
}

#[test]
fn bcj2_corrupt_streams() {
    let data = gen_data(DataKind::Binary, 100_000, 8);
    let s = enc_bcj2(&data, None);
    assert!(!s[1].is_empty());
    // truncated CALL stream (not a multiple of 4)
    let mut t = s.clone();
    t[1].truncate(t[1].len() - 2);
    assert!(dec_bcj2(&t, [3; 4], 64, Some(data.len() as u64)).is_err());
    // missing RC stream
    let mut t = s.clone();
    t[3].clear();
    assert!(dec_bcj2(&t, [64; 4], 64, Some(data.len() as u64)).is_err());
    // bad RC header (first byte must be 0)
    let mut t = s.clone();
    t[3][0] = 1;
    assert!(matches!(
        dec_bcj2(&t, [64; 4], 64, Some(data.len() as u64)),
        Err(SzError::Data(_))
    ));
    // output size larger than the data
    assert!(dec_bcj2(&s, [64; 4], 64, Some(data.len() as u64 + 1)).is_err());
}
