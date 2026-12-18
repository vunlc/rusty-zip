//! Differential tests for the encoder side: byte-identical output vs the reference 7zz
//! (single-threaded), round trips through our decoder, multithreaded modes.
//!
//! 7-Zip cannot create .lzma files, so reference streams are taken from single-file .7z
//! archives built with `-mhc=off` (packed stream at offset 32, size = next header offset).

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use sz_core::{CoderPropId, Decoder, Encoder, PropValue};
use sz_lzma::{Lzma2Decoder, Lzma2Encoder, LzmaDecoder, LzmaEncoder};
use sz_testutil::{DataKind, gen_data, reference_7zz, run_7zz};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn tmp_dir() -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("enc7zz_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[derive(Debug)]
struct Packed {
    stream: Vec<u8>,
    props: Vec<u8>,
}

fn make_7z(data: &[u8], method_args: &[&str], lzma2: bool) -> Packed {
    let d = tmp_dir();
    std::fs::write(d.join("in.bin"), data).unwrap();
    let mut args = vec!["a", "-t7z", "-mhc=off", "-y", "a.7z", "in.bin"];
    args.extend_from_slice(method_args);
    run_7zz(&args, Some(&d));
    let a = std::fs::read(d.join("a.7z")).unwrap();
    let next_off = u64::from_le_bytes(a[12..20].try_into().unwrap()) as usize;
    let stream = a[32..32 + next_off].to_vec();
    let hdr = &a[32 + next_off..];
    let props = if lzma2 {
        let i = hdr.windows(3).position(|w| w == [0x21, 0x21, 0x01]).expect("lzma2 coder");
        vec![hdr[i + 3]]
    } else {
        let i = hdr.windows(5).position(|w| w == [0x23, 0x03, 0x01, 0x01, 0x05]).expect("lzma coder");
        hdr[i + 5..i + 10].to_vec()
    };
    let _ = std::fs::remove_dir_all(&d);
    Packed { stream, props }
}

fn corpus() -> Vec<(String, Vec<u8>)> {
    let mut v = vec![("empty".to_string(), Vec::new()), ("one".to_string(), vec![b'a'])];
    let kinds = [DataKind::Zeros, DataKind::Random, DataKind::Text, DataKind::Mixed, DataKind::Binary];
    for (ki, k) in kinds.iter().enumerate() {
        for (si, &s) in [100usize, 70_000, 600_000].iter().enumerate() {
            v.push((format!("{k:?}_{s}"), gen_data(*k, s, (ki * 7 + si) as u64 + 1)));
        }
    }
    v
}

/// Props the way the 7z handler passes them: method props, then kReduceSize (data size);
/// kExpectedDataSize via SetCoderPropertiesOpt.
fn handler_props(level: u32, threads: u32, extra: &[(CoderPropId, PropValue)], size: u64) -> Vec<(CoderPropId, PropValue)> {
    let mut v: Vec<(CoderPropId, PropValue)> = extra.to_vec();
    v.push((CoderPropId::Level, PropValue::U32(level)));
    v.push((CoderPropId::NumThreads, PropValue::U32(threads)));
    v.push((CoderPropId::ReduceSize, PropValue::U64(size)));
    v.push((CoderPropId::ExpectedDataSize, PropValue::U64(size)));
    v
}

fn enc_lzma(data: &[u8], props: &[(CoderPropId, PropValue)]) -> (Vec<u8>, Vec<u8>) {
    let mut e = LzmaEncoder::new();
    e.set_props(props).unwrap();
    let mut out = Vec::new();
    let mut inp: &[u8] = data;
    e.encode(&mut inp, &mut out, Some(data.len() as u64), None).unwrap();
    (e.props(), out)
}

fn enc_lzma2(data: &[u8], props: &[(CoderPropId, PropValue)]) -> (Vec<u8>, Vec<u8>) {
    let mut e = Lzma2Encoder::new();
    e.set_props(props).unwrap();
    let mut out = Vec::new();
    let mut inp: &[u8] = data;
    e.encode(&mut inp, &mut out, Some(data.len() as u64), None).unwrap();
    (e.props(), out)
}

fn dec_lzma(props: &[u8], stream: &[u8], size: Option<u64>) -> Vec<u8> {
    let mut d = LzmaDecoder::new();
    d.set_decoder_props(props).unwrap();
    d.set_finish_mode(true);
    let mut inp: &[u8] = stream;
    let mut out = Vec::new();
    d.decode(&mut inp, &mut out, size, None).unwrap();
    out
}

fn dec_lzma2(props: &[u8], stream: &[u8], size: Option<u64>) -> Vec<u8> {
    let mut d = Lzma2Decoder::new();
    d.set_decoder_props(props).unwrap();
    d.set_finish_mode(true);
    let mut inp: &[u8] = stream;
    let mut out = Vec::new();
    d.decode(&mut inp, &mut out, size, None).unwrap();
    out
}

fn first_diff(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b).position(|(x, y)| x != y).unwrap_or(a.len().min(b.len()))
}

#[test]
fn lzma_identical_to_7zz_st() {
    if reference_7zz().is_none() {
        eprintln!("7zz missing; skipping");
        return;
    }
    type Case<'a> = (u32, &'a str, &'a [(CoderPropId, PropValue)]);
    let cases: &[Case] = &[(1, "", &[]), (5, "", &[]), (9, "", &[]), (3, "", &[]), (7, "", &[])];
    for (name, data) in corpus() {
        if data.is_empty() {
            continue; // 7zz stores an empty file without a stream
        }
        for &(level, m, extra) in cases {
            let lvl = format!("-mx={level}");
            let meth = format!("-m0=lzma{m}");
            let p = make_7z(&data, &[&meth, &lvl, "-mmt=1"], false);
            let (props, out) = enc_lzma(&data, &handler_props(level, 1, extra, data.len() as u64));
            assert_eq!(props, p.props, "{name} level {level}: props");
            if out != p.stream {
                panic!(
                    "{name} level {level}: stream differs (ours {} vs 7zz {}, first diff at {})",
                    out.len(),
                    p.stream.len(),
                    first_diff(&out, &p.stream)
                );
            }
        }
    }
}

#[test]
fn lzma_custom_props_identical_to_7zz() {
    if reference_7zz().is_none() {
        eprintln!("7zz missing; skipping");
        return;
    }
    let data = gen_data(DataKind::Mixed, 400_000, 99);
    type Case<'a> = (&'a str, u32, Vec<(CoderPropId, PropValue)>);
    let cases: &[Case] = &[
        (":mf=hc4", 5, vec![(CoderPropId::MatchFinder, PropValue::Str("hc4".into()))]),
        (":mf=bt2", 5, vec![(CoderPropId::MatchFinder, PropValue::Str("BT2".into()))]),
        (":mf=bt3", 5, vec![(CoderPropId::MatchFinder, PropValue::Str("bt3".into()))]),
        (":mf=hc5", 5, vec![(CoderPropId::MatchFinder, PropValue::Str("hc5".into()))]),
        (":mf=bt5", 9, vec![(CoderPropId::MatchFinder, PropValue::Str("bt5".into()))]),
        (
            ":lc=0:lp=2:pb=0:d=64k",
            5,
            vec![
                (CoderPropId::LitContextBits, PropValue::U32(0)),
                (CoderPropId::LitPosBits, PropValue::U32(2)),
                (CoderPropId::PosStateBits, PropValue::U32(0)),
                (CoderPropId::DictionarySize, PropValue::U32(65536)),
            ],
        ),
        (
            ":lc=8:pb=4:fb=273:mc=1000",
            7,
            vec![
                (CoderPropId::LitContextBits, PropValue::U32(8)),
                (CoderPropId::PosStateBits, PropValue::U32(4)),
                (CoderPropId::NumFastBytes, PropValue::U32(273)),
                (CoderPropId::MatchFinderCycles, PropValue::U32(1000)),
            ],
        ),
        (":a=0:fb=5", 9, vec![(CoderPropId::Algorithm, PropValue::U32(0)), (CoderPropId::NumFastBytes, PropValue::U32(5))]),
        (":eos", 5, vec![(CoderPropId::EndMarker, PropValue::Bool(true))]),
        (":d=1m", 5, vec![(CoderPropId::DictionarySize, PropValue::U32(1 << 20))]),
    ];
    for (m, level, extra) in cases {
        let lvl = format!("-mx={level}");
        let meth = format!("-m0=lzma{m}");
        let p = make_7z(&data, &[&meth, &lvl, "-mmt=1"], false);
        let (props, out) = enc_lzma(&data, &handler_props(*level, 1, extra, data.len() as u64));
        assert_eq!(props, p.props, "{m}: props");
        assert!(
            out == p.stream,
            "{m}: stream differs (ours {} vs 7zz {}, first diff {})",
            out.len(),
            p.stream.len(),
            first_diff(&out, &p.stream)
        );
    }
}

#[test]
fn lzma2_identical_to_7zz_st() {
    if reference_7zz().is_none() {
        eprintln!("7zz missing; skipping");
        return;
    }
    for (name, data) in corpus() {
        if data.is_empty() {
            continue;
        }
        for level in [1u32, 5, 9] {
            let lvl = format!("-mx={level}");
            let p = make_7z(&data, &["-m0=lzma2", &lvl, "-mmt=1"], true);
            let (props, out) = enc_lzma2(&data, &handler_props(level, 1, &[], data.len() as u64));
            assert_eq!(props, p.props, "{name} level {level}: props");
            assert!(
                out == p.stream,
                "{name} level {level}: stream differs (ours {} vs 7zz {}, first diff {})",
                out.len(),
                p.stream.len(),
                first_diff(&out, &p.stream)
            );
        }
    }
}

#[test]
fn lzma2_mt_blocks_identical_to_7zz() {
    if reference_7zz().is_none() {
        eprintln!("7zz missing; skipping");
        return;
    }
    // Small dictionary -> small blocks -> many block threads. 7-Zip's block-MT output is
    // deterministic (each block is coded independently), so it must match byte for byte.
    let data = gen_data(DataKind::Mixed, 3_000_000, 5);
    for (d, level, threads) in [(65536u32, 5u32, 4u32), (1 << 18, 1, 8), (1 << 18, 5, 3)] {
        let lvl = format!("-mx={level}");
        let meth = format!("-m0=lzma2:d={}k", d >> 10);
        let mmt = format!("-mmt={threads}");
        let p = make_7z(&data, &[&meth, &lvl, &mmt], true);
        let extra = [(CoderPropId::DictionarySize, PropValue::U32(d))];
        let (props, out) = enc_lzma2(&data, &handler_props(level, threads, &extra, data.len() as u64));
        assert_eq!(props, p.props, "d={d} mt={threads}: props");
        assert!(
            out == p.stream,
            "d={d} level {level} mt={threads}: stream differs (ours {} vs 7zz {}, first diff {})",
            out.len(),
            p.stream.len(),
            first_diff(&out, &p.stream)
        );
        assert_eq!(dec_lzma2(&props, &out, Some(data.len() as u64)), data);
    }
}

#[test]
fn lzma_mt_match_finder_identical_to_7zz() {
    if reference_7zz().is_none() {
        eprintln!("7zz missing; skipping");
        return;
    }
    // -mmt=2 with LZMA uses the multithreaded (HASH + BT threads) match finder. Its output
    // is deterministic, so 7zz must produce exactly the same stream.
    for (name, data) in corpus() {
        if data.len() < 1000 {
            continue;
        }
        for level in [5u32, 9] {
            let lvl = format!("-mx={level}");
            let p = make_7z(&data, &["-m0=lzma", &lvl, "-mmt=2"], false);
            let (props, out) = enc_lzma(&data, &handler_props(level, 2, &[], data.len() as u64));
            assert_eq!(props, p.props);
            assert!(
                out == p.stream,
                "{name} level {level} MT mf: stream differs (ours {} vs 7zz {}, first diff {})",
                out.len(),
                p.stream.len(),
                first_diff(&out, &p.stream)
            );
        }
    }
}

#[test]
fn round_trip_all_modes() {
    let mut corpus = corpus();
    corpus.push(("Text_3m".into(), gen_data(DataKind::Text, 3_000_000, 3)));
    for (name, data) in &corpus {
        let big = data.len() > 1_000_000;
        for level in [0u32, 1, 4, 5, 9] {
            if big && level != 1 && level != 5 {
                continue;
            }
            // LZMA with end marker (ST match finder) and with known size (MT match finder).
            let extra = [(CoderPropId::EndMarker, PropValue::Bool(true))];
            let (props, out) = enc_lzma(data, &handler_props(level, 1, &extra, data.len() as u64));
            assert_eq!(&dec_lzma(&props, &out, None), data, "{name} l{level} eos");
            let (props, out) = enc_lzma(data, &handler_props(level, 2, &[], data.len() as u64));
            assert_eq!(&dec_lzma(&props, &out, Some(data.len() as u64)), data, "{name} l{level} t2");
            for threads in [1u32, 4] {
                let extra = [(CoderPropId::BlockSize, PropValue::U64(1 << 20))];
                let (props, out) = enc_lzma2(data, &handler_props(level, threads, &extra, data.len() as u64));
                assert_eq!(&dec_lzma2(&props, &out, Some(data.len() as u64)), data, "{name} lzma2 l{level} t{threads}");
            }
        }
    }
}

/// Reader that returns data in small irregular pieces, to exercise stream refills.
struct Chunky<'a> {
    data: &'a [u8],
    n: usize,
}
impl std::io::Read for Chunky<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.n = self.n.wrapping_mul(1103515245).wrapping_add(12345);
        let k = (self.n >> 16) % 5000 + 1;
        let k = k.min(buf.len()).min(self.data.len());
        buf[..k].copy_from_slice(&self.data[..k]);
        self.data = &self.data[k..];
        Ok(k)
    }
}

#[test]
fn chunked_input_and_unknown_size() {
    let data = gen_data(DataKind::Mixed, 2_500_000, 77);
    for threads in [1u32, 2] {
        let mut e = LzmaEncoder::new();
        e.set_props(&[
            (CoderPropId::Level, PropValue::U32(5)),
            (CoderPropId::NumThreads, PropValue::U32(threads)),
            (CoderPropId::DictionarySize, PropValue::U32(1 << 16)),
            (CoderPropId::EndMarker, PropValue::Bool(true)),
        ])
        .unwrap();
        let mut out = Vec::new();
        e.encode(&mut Chunky { data: &data, n: 1 }, &mut out, None, None).unwrap();
        assert_eq!(dec_lzma(&e.props(), &out, None), data);
    }
    for threads in [1u32, 2, 6] {
        let mut e = Lzma2Encoder::new();
        e.set_props(&[
            (CoderPropId::Level, PropValue::U32(5)),
            (CoderPropId::NumThreads, PropValue::U32(threads)),
            (CoderPropId::DictionarySize, PropValue::U32(1 << 16)),
        ])
        .unwrap();
        let mut out = Vec::new();
        e.encode(&mut Chunky { data: &data, n: 1 }, &mut out, None, None).unwrap();
        assert_eq!(dec_lzma2(&e.props(), &out, None), data, "lzma2 t{threads}");
    }
}

#[test]
fn encoder_reuse() {
    let a = gen_data(DataKind::Text, 500_000, 1);
    let b = gen_data(DataKind::Binary, 300_000, 2);
    for threads in [1u32, 2] {
        let mut e = LzmaEncoder::new();
        e.set_props(&[(CoderPropId::Level, PropValue::U32(5)), (CoderPropId::NumThreads, PropValue::U32(threads))]).unwrap();
        for d in [&a, &b, &a] {
            let mut out = Vec::new();
            let mut inp: &[u8] = d;
            e.encode(&mut inp, &mut out, Some(d.len() as u64), None).unwrap();
            assert_eq!(&dec_lzma(&e.props(), &out, Some(d.len() as u64)), d);
        }
    }
    let mut e = Lzma2Encoder::new();
    e.set_props(&[(CoderPropId::Level, PropValue::U32(5)), (CoderPropId::NumThreads, PropValue::U32(4))]).unwrap();
    for d in [&a, &b, &a] {
        let mut out = Vec::new();
        let mut inp: &[u8] = d;
        e.encode(&mut inp, &mut out, Some(d.len() as u64), None).unwrap();
        assert_eq!(&dec_lzma2(&e.props(), &out, Some(d.len() as u64)), d);
    }
}

#[test]
fn prop_parsing_errors() {
    let mut e = LzmaEncoder::new();
    assert!(e.set_props(&[(CoderPropId::MatchFinder, PropValue::Str("bt9".into()))]).is_err());
    assert!(e.set_props(&[(CoderPropId::LitContextBits, PropValue::U32(9))]).is_err());
    assert!(e.set_props(&[(CoderPropId::Level, PropValue::Str("x".into()))]).is_err());
    // props after kReduceSize are ignored
    assert!(e.set_props(&[(CoderPropId::BlockSize2, PropValue::Str("x".into()))]).is_ok());
    let mut e2 = Lzma2Encoder::new();
    assert!(e2.set_props(&[(CoderPropId::LitContextBits, PropValue::U32(4)), (CoderPropId::LitPosBits, PropValue::U32(1))]).is_err());
}

#[test]
fn mem_input_matches_stream_input() {
    let data = gen_data(DataKind::Mixed, 2_500_000, 21);
    for (level, threads) in [(1u32, 1u32), (5, 1), (5, 2), (9, 1)] {
        let props = handler_props(level, threads, &[], data.len() as u64);
        let (p1, s1) = enc_lzma(&data, &props);
        let mut e = LzmaEncoder::new();
        e.set_props(&props).unwrap();
        let mut s2 = Vec::new();
        e.encode_mem(&data, &mut s2, None).unwrap();
        assert_eq!(p1, e.props());
        assert!(s1 == s2, "lzma mem l{level} t{threads}");
    }
    for threads in [1u32, 6] {
        let extra = [(CoderPropId::DictionarySize, PropValue::U32(1 << 18))];
        let props = handler_props(5, threads, &extra, data.len() as u64);
        let (_, s1) = enc_lzma2(&data, &props);
        let mut e = Lzma2Encoder::new();
        e.set_props(&props).unwrap();
        let mut s2 = Vec::new();
        e.encode_mem(&data, &mut s2, None).unwrap();
        assert!(s1 == s2, "lzma2 mem t{threads}");
    }
}

struct AbortAfter(std::sync::atomic::AtomicU32);
impl sz_core::CoderProgress for AbortAfter {
    fn progress(&self, _i: u64, _o: u64) -> sz_core::Result<()> {
        if self.0.fetch_add(1, Ordering::Relaxed) >= 2 { Err(sz_core::SzError::Aborted) } else { Ok(()) }
    }
}

#[test]
fn progress_abort_propagates() {
    let data = gen_data(DataKind::Text, 3_000_000, 8);
    for threads in [1u32, 2] {
        let mut e = LzmaEncoder::new();
        e.set_props(&handler_props(5, threads, &[], data.len() as u64)).unwrap();
        let mut out = Vec::new();
        let p = AbortAfter(0.into());
        let r = e.encode(&mut &data[..], &mut out, None, Some(&p));
        assert!(matches!(r, Err(sz_core::SzError::Aborted)), "lzma t{threads}: {r:?}");
    }
    for threads in [1u32, 4] {
        let mut e = Lzma2Encoder::new();
        let extra = [(CoderPropId::BlockSize, PropValue::U64(1 << 18))];
        e.set_props(&handler_props(5, threads, &extra, data.len() as u64)).unwrap();
        let mut out = Vec::new();
        let p = AbortAfter(0.into());
        let r = e.encode(&mut &data[..], &mut out, None, Some(&p));
        assert!(matches!(r, Err(sz_core::SzError::Aborted)), "lzma2 t{threads}: {r:?}");
    }
}

/// Regression: `encode` (stream) after `encode_mem` on the same encoder object must read its
/// input (the direct-input state of the memory encode must not leak into the stream encode),
/// and give the same stream as a fresh encoder; also mem after stream and mem after mem.
#[test]
fn stream_encode_after_mem_encode() {
    let a = gen_data(DataKind::Text, 300_000, 31);
    let b = gen_data(DataKind::Mixed, 200_000, 32);
    let c = gen_data(DataKind::Binary, 50_000, 33);
    for threads in [1u32, 2] {
        let props = [(CoderPropId::Level, PropValue::U32(5)), (CoderPropId::NumThreads, PropValue::U32(threads))];
        let fresh_stream = |d: &[u8]| enc_lzma(d, &props).1;
        let fresh_mem = |d: &[u8]| {
            let mut e = LzmaEncoder::new();
            e.set_props(&props).unwrap();
            let mut out = Vec::new();
            e.encode_mem(d, &mut out, None).unwrap();
            out
        };
        let mut e = LzmaEncoder::new();
        e.set_props(&props).unwrap();
        for (mem, d) in [(true, &a), (false, &b), (true, &c), (true, &a), (false, &c), (false, &a)] {
            let mut out = Vec::new();
            if mem {
                e.encode_mem(d, &mut out, None).unwrap();
                assert!(out == fresh_mem(d), "lzma t{threads} mem {}", d.len());
            } else {
                e.encode(&mut &d[..], &mut out, None, None).unwrap();
                assert_eq!(e.in_processed(), d.len() as u64, "lzma t{threads}");
                assert!(out == fresh_stream(d), "lzma t{threads} stream {}", d.len());
            }
            assert_eq!(&dec_lzma(&e.props(), &out, Some(d.len() as u64)), d);
        }
    }
    for threads in [1u32, 4] {
        let props = [
            (CoderPropId::Level, PropValue::U32(5)),
            (CoderPropId::NumThreads, PropValue::U32(threads)),
            (CoderPropId::BlockSize, PropValue::U64(1 << 17)),
        ];
        let mut e = Lzma2Encoder::new();
        e.set_props(&props).unwrap();
        for (mem, d) in [(true, &a), (false, &b), (true, &c), (false, &a)] {
            let mut out = Vec::new();
            if mem {
                e.encode_mem(d, &mut out, None).unwrap();
            } else {
                e.encode(&mut &d[..], &mut out, None, None).unwrap();
                assert!(out == enc_lzma2(d, &props).1, "lzma2 t{threads} stream {}", d.len());
            }
            assert_eq!(&dec_lzma2(&e.props(), &out, Some(d.len() as u64)), d, "lzma2 t{threads} mem={mem}");
        }
    }
}
