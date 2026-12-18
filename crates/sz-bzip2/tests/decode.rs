mod common;

use common::*;
use sz_bzip2::BZip2Decoder;
use sz_core::codec::decode_to_vec;
use sz_core::{Decoder, SzError};
use sz_testutil::{DataKind, gen_data};

fn dec(packed: &[u8], threads: u32, all: bool) -> (sz_core::Result<Vec<u8>>, BZip2Decoder) {
    let mut d = BZip2Decoder::new();
    d.set_num_threads(threads);
    d.set_decode_all_streams(all);
    d.set_finish_mode(true);
    let r = decode_to_vec(&mut d, packed, None);
    (r, d)
}

fn inputs() -> Vec<(String, Vec<u8>)> {
    let mut v = sz_testutil::small_corpus();
    v.retain(|(_, d)| !d.is_empty());
    v.push(("text3m".into(), gen_data(DataKind::Text, 3_000_000, 77)));
    v.push(("mixed2m".into(), gen_data(DataKind::Mixed, 2_500_000, 78)));
    v.push(("aabb".into(), b"ab".repeat(400_000)));
    v.push(("runs".into(), (0..2_000_000u32).map(|i| ((i / 1000) % 7) as u8).collect()));
    v
}

#[test]
fn decode_system_bzip2() {
    for (name, data) in inputs() {
        for &level in &[1u32, 9] {
            let Some(packed) = system_bzip2(&data, level, &format!("sys{name}{level}")) else {
                return;
            };
            for &t in &[1u32, 4] {
                let (r, d) = dec(&packed, t, true);
                let out = r.unwrap_or_else(|e| panic!("{name} -{level} t{t}: {e}"));
                assert!(out == data, "{name} -{level} t{t}");
                assert_eq!(d.input_processed_size(), packed.len() as u64);
                assert_eq!(d.in_processed(), Some(packed.len() as u64));
                assert_eq!(d.num_streams(), 1);
            }
        }
    }
}

#[test]
fn decode_7zz_bzip2() {
    for (name, data) in inputs() {
        for args in [&["-mx=1"][..], &["-mx=5"], &["-mx=9", "-mmt=4"]] {
            let Some(packed) = ref_bzip2(&data, args, &format!("ref{name}{}", args[0])) else {
                return;
            };
            for &t in &[1u32, 3, 8] {
                let (r, d) = dec(&packed, t, false);
                let out = r.unwrap_or_else(|e| panic!("{name} {args:?} t{t}: {e}"));
                assert!(out == data, "{name} {args:?} t{t}");
                assert_eq!(d.input_processed_size(), packed.len() as u64);
            }
        }
    }
}

#[test]
fn multi_stream_and_trailing() {
    let a = gen_data(DataKind::Text, 500_000, 1);
    let b = gen_data(DataKind::Mixed, 300_000, 2);
    let Some(pa) = system_bzip2(&a, 9, "ms_a") else { return };
    let pb = system_bzip2(&b, 1, "ms_b").unwrap();
    let mut cat = pa.clone();
    cat.extend_from_slice(&pb);
    for &t in &[1u32, 4] {
        // all streams
        let (r, d) = dec(&cat, t, true);
        let mut expect = a.clone();
        expect.extend_from_slice(&b);
        assert!(r.unwrap() == expect);
        assert_eq!(d.num_streams(), 2);
        // first stream only
        let (r, d) = dec(&cat, t, false);
        assert!(r.unwrap() == a);
        assert_eq!(d.num_streams(), 1);
        assert_eq!(d.input_processed_size(), pa.len() as u64);
        // trailing junk after the stream: S_FALSE with is_bz == false (data after end)
        let mut junk = pa.clone();
        junk.extend_from_slice(b"JUNKJUNK");
        let (r, d) = dec(&junk, t, true);
        assert!(matches!(r, Err(SzError::Data(_))));
        assert!(!d.is_bz());
        assert_eq!(d.finished_pack_size(), pa.len() as u64);
        assert_eq!(d.out_processed_size(), a.len() as u64);
    }
    // decoding from a BufRead stops exactly at the stream end
    let mut inp: &[u8] = &cat;
    let mut d = BZip2Decoder::new();
    let mut out = Vec::new();
    d.decode(&mut inp, &mut out, None, None).unwrap();
    assert_eq!(inp.len(), pb.len());
    assert!(out == a);
}

#[test]
fn corrupted_data() {
    let data = gen_data(DataKind::Text, 1_200_000, 5);
    let Some(packed) = system_bzip2(&data, 9, "corrupt") else { return };
    for &t in &[1u32, 4] {
        // truncated
        let (r, d) = dec(&packed[..packed.len() / 2], t, true);
        assert!(matches!(r, Err(SzError::UnexpectedEnd)), "{:?}", r.err());
        assert!(d.need_more_input());
        // block CRC error: flip the stored block CRC (bytes 10..14)
        let mut c = packed.clone();
        c[12] ^= 0x10;
        let (r, d) = dec(&c, t, true);
        assert!(matches!(r, Err(SzError::Crc)), "{:?}", r.err());
        assert!(d.crc_error());
        // random bit flips: never panic; never Ok with wrong data
        let mut rng = sz_testutil::Rng::new(t as u64);
        for _ in 0..60 {
            let mut g = packed.clone();
            let p = 14 + rng.below((g.len() - 14) as u64) as usize;
            g[p] ^= 1 << rng.below(8);
            let (r, _) = dec(&g, t, true);
            if let Ok(v) = r {
                assert!(v == data);
            }
        }
    }
    // not bzip2
    let (r, d) = dec(b"BZh0", 1, true);
    assert!(matches!(r, Err(SzError::Data(_))));
    assert_eq!(d.num_streams(), 0);
    let (r, d) = dec(b"", 1, true);
    assert!(r.is_err());
    assert_eq!(d.num_streams(), 0);
}

#[test]
fn out_size_limit() {
    let data = gen_data(DataKind::Mixed, 1_000_000, 9);
    let Some(packed) = system_bzip2(&data, 1, "limit") else { return };
    for &t in &[1u32, 4] {
        let mut d = BZip2Decoder::new();
        d.set_num_threads(t);
        let out = decode_to_vec(&mut d, &packed, Some(250_000)).unwrap();
        assert!(out[..] == data[..250_000]);
        let mut d = BZip2Decoder::new();
        d.set_num_threads(t);
        d.set_finish_mode(true);
        assert!(decode_to_vec(&mut d, &packed, Some(250_000)).is_err());
        let mut d = BZip2Decoder::new();
        d.set_num_threads(t);
        d.set_finish_mode(true);
        assert!(decode_to_vec(&mut d, &packed, Some(data.len() as u64)).unwrap() == data);
    }
}

/// Everything observable about a decode run (input position only for successful runs: on
/// errors it may differ by the parser's few bytes of read-ahead, as with different buffer sizes).
fn summary(r: &sz_core::Result<Vec<u8>>, d: &BZip2Decoder) -> String {
    let kind = match r {
        Ok(v) => format!("ok {} {:08x} in={}", v.len(), sz_hash::crc32::crc_calc(v), d.input_processed_size()),
        Err(SzError::Crc) => "crc".into(),
        Err(SzError::UnexpectedEnd) => "end".into(),
        Err(SzError::Data(_)) => "data".into(),
        Err(e) => format!("other {e}"),
    };
    format!(
        "{kind} out={} streams={} blocks={} crc={} need={} bz={} minor={} fin={}",
        d.out_processed_size(),
        d.num_streams(),
        d.num_blocks(),
        d.crc_error(),
        d.need_more_input(),
        d.is_bz(),
        d.minor_error(),
        d.finished_pack_size()
    )
}

/// The parallel block parser (multithreaded whole-file mode) gives the same results as the
/// single-thread decoder: multi-segment streams, concatenated streams with different block
/// sizes, block sizes beyond the header's limit, trailing data and corrupted input.
#[test]
fn parallel_parse_matches_single_thread() {
    let a = gen_data(DataKind::Text, 2_000_000, 11);
    let b = gen_data(DataKind::Mixed, 700_000, 12);
    // incompressible: > 2 input segments of the parallel parser (4 MiB)
    let mut rng = sz_testutil::Rng::new(5);
    let c: Vec<u8> = (0..9_500_000).map(|_| rng.below(256) as u8).collect();
    let Some(pa) = system_bzip2(&a, 9, "pp_a") else { return };
    let pb = system_bzip2(&b, 1, "pp_b").unwrap();
    let pc = system_bzip2(&c, 9, "pp_c").unwrap();
    let mut cat = pa.clone();
    cat.extend_from_slice(&pc);
    cat.extend_from_slice(&pb);
    cat.extend_from_slice(&pa);
    let mut expect = a.clone();
    expect.extend_from_slice(&c);
    expect.extend_from_slice(&b);
    expect.extend_from_slice(&a);

    let check = |input: &[u8], what: &str| {
        let (r1, d1) = dec(input, 1, true);
        let s1 = summary(&r1, &d1);
        for t in [2u32, 5] {
            let (r, d) = dec(input, t, true);
            assert_eq!(summary(&r, &d), s1, "{what} t{t}");
            if let (Ok(x), Ok(y)) = (&r1, &r) {
                assert!(x == y, "{what} t{t}");
            }
        }
        r1
    };
    assert!(check(&cat, "clean").unwrap() == expect);
    // trailing junk
    let mut junk = cat.clone();
    junk.extend_from_slice(b"BZh9junk");
    let _ = check(&junk, "junk");
    // truncated inside the big stream and at a stream end
    let _ = check(&cat[..pa.len() + pc.len() / 2], "trunc1");
    let _ = check(&cat[..pa.len() + pc.len()], "trunc2");
    // header says 100k blocks but the blocks are 900k: errors from the sequential parser
    let mut small = pa.clone();
    small[3] = b'1';
    let _ = check(&small, "bsmax");
    // random corruption, also near segment boundaries
    let mut rng = sz_testutil::Rng::new(77);
    for i in 0..10 {
        let mut g = cat.clone();
        let p = if i % 3 == 0 { (4 << 20) + rng.below(4000) as usize - 2000 } else { 4 + rng.below((g.len() - 4) as u64) as usize };
        g[p] ^= 1 << rng.below(8);
        let _ = check(&g, &format!("flip {p}"));
    }
    // output size limit
    for lim in [1_000_000u64, 5_000_000, expect.len() as u64] {
        let mut outs = Vec::new();
        for t in [1u32, 4] {
            let mut d = BZip2Decoder::new();
            d.set_num_threads(t);
            d.set_decode_all_streams(true);
            outs.push(decode_to_vec(&mut d, &cat, Some(lim)).map_err(|e| e.to_string()));
        }
        assert!(outs[0] == outs[1], "limit {lim}");
    }
}
