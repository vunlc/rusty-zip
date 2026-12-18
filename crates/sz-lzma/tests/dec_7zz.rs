//! Differential tests: decode LZMA / LZMA2 streams produced by the reference 7zz.
//!
//! 7-Zip cannot create .lzma files (the lzma format is read-only), so the streams are taken
//! from single-file .7z archives built with `-mhc=off`: the packed stream starts at offset 32
//! and its size is the "next header offset" of the start header.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use sz_core::{Decoder, SzError};
use sz_lzma::lzma2_dec_mt::{Lzma2DecMtProps, Lzma2DecodeStats, lzma2_decode};
use sz_lzma::{Lzma2Decoder, LzmaDecoder};
use sz_testutil::{DataKind, gen_data, reference_7zz, run_7zz};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn tmp_dir() -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("dec7zz_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[derive(Debug)]
struct Packed {
    stream: Vec<u8>,
    props: Vec<u8>,
}

/// Creates a .7z with 7zz and returns the packed stream and coder properties.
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

fn decode_lzma(p: &Packed, out_size: Option<u64>, finish: bool) -> (Result<Vec<u8>, SzError>, u64) {
    let mut dec = LzmaDecoder::new();
    dec.set_decoder_props(&p.props).unwrap();
    dec.set_finish_mode(finish);
    let mut inp: &[u8] = &p.stream;
    let mut out = Vec::new();
    let r = dec.decode(&mut inp, &mut out, out_size, None).map(|_| out);
    (r, dec.in_processed().unwrap())
}

fn decode_lzma2(p: &Packed, out_size: Option<u64>, threads: u32) -> (Result<Vec<u8>, SzError>, u64) {
    let mut dec = Lzma2Decoder::new();
    dec.set_decoder_props(&p.props).unwrap();
    dec.set_finish_mode(true);
    dec.set_num_threads(threads);
    let mut inp: &[u8] = &p.stream;
    let mut out = Vec::new();
    let r = dec.decode(&mut inp, &mut out, out_size, None).map(|_| out);
    (r, dec.in_processed().unwrap())
}

fn corpus() -> Vec<(String, Vec<u8>)> {
    let mut v = vec![("one".to_string(), vec![b'a'])];
    let kinds = [DataKind::Zeros, DataKind::Random, DataKind::Text, DataKind::Mixed, DataKind::Binary];
    for (ki, k) in kinds.iter().enumerate() {
        for (si, &s) in [100usize, 70_000, 700_000].iter().enumerate() {
            v.push((format!("{k:?}_{s}"), gen_data(*k, s, (ki * 7 + si) as u64 + 1)));
        }
    }
    v
}

#[test]
fn lzma_from_7zz_levels() {
    if reference_7zz().is_none() {
        eprintln!("7zz missing; skipping");
        return;
    }
    for (name, data) in corpus() {
        for args in [
            &["-m0=lzma", "-mx=1"][..],
            &["-m0=lzma", "-mx=5"][..],
            &["-m0=lzma", "-mx=9"][..],
            &["-m0=lzma:mf=hc4", "-mx=5"][..],
            &["-m0=lzma:lc=0:lp=2:pb=0:d=64k", "-mx=5"][..],
            &["-m0=lzma:lc=8:lp=0:pb=4", "-mx=7"][..],
        ] {
            let p = make_7z(&data, args, false);
            let (r, inp) = decode_lzma(&p, Some(data.len() as u64), true);
            let out = r.unwrap_or_else(|e| panic!("{name} {args:?}: {e}"));
            assert!(out == data, "{name} {args:?}: output differs");
            assert_eq!(inp, p.stream.len() as u64, "{name} {args:?}: in_processed");
        }
    }
}

#[test]
fn lzma_eos_marker() {
    if reference_7zz().is_none() {
        return;
    }
    for (name, data) in corpus().into_iter().step_by(2) {
        let p = make_7z(&data, &["-m0=lzma:eos", "-mx=5"], false);
        // unknown size: must stop at the end marker
        let (r, inp) = decode_lzma(&p, None, false);
        assert!(r.unwrap() == data, "{name}");
        assert_eq!(inp, p.stream.len() as u64);
        // known size + finish mode: end marker after exactly out_size bytes is accepted
        let (r, inp) = decode_lzma(&p, Some(data.len() as u64), true);
        assert!(r.unwrap() == data, "{name}");
        assert_eq!(inp, p.stream.len() as u64);
        // trailing garbage must not be consumed
        let mut p2 = Packed { stream: p.stream.clone(), props: p.props.clone() };
        p2.stream.extend_from_slice(b"TRAILER");
        let (r, inp) = decode_lzma(&p2, None, false);
        assert!(r.unwrap() == data);
        assert_eq!(inp, p.stream.len() as u64);
    }
}

#[test]
fn lzma_partial_and_errors() {
    if reference_7zz().is_none() {
        return;
    }
    let data = gen_data(DataKind::Mixed, 400_000, 99);
    let p = make_7z(&data, &["-m0=lzma", "-mx=5"], false);
    // partial decode without finish mode
    let (r, _) = decode_lzma(&p, Some(1000), false);
    assert_eq!(r.unwrap(), &data[..1000]);
    // asking for more than the stream has: needs more input -> error
    let (r, _) = decode_lzma(&p, Some(data.len() as u64 + 10), true);
    assert!(r.is_err());
    // truncated input
    for cut in [0usize, 1, 4, 5, 6, 100, p.stream.len() / 2, p.stream.len() - 1] {
        let t = Packed { stream: p.stream[..cut].to_vec(), props: p.props.clone() };
        let (r, _) = decode_lzma(&t, Some(data.len() as u64), true);
        assert!(r.is_err(), "cut {cut}");
    }
    // corrupted input: must not panic
    let mut rng = sz_testutil::Rng::new(5);
    for _ in 0..300 {
        let mut c = p.stream.clone();
        for _ in 0..1 + rng.below(4) {
            let i = rng.below(c.len() as u64) as usize;
            c[i] ^= 1 << rng.below(8);
        }
        let t = Packed { stream: c, props: p.props.clone() };
        let _ = decode_lzma(&t, Some(data.len() as u64), true);
        let _ = decode_lzma(&t, None, false);
    }
}

#[test]
fn lzma2_from_7zz() {
    if reference_7zz().is_none() {
        return;
    }
    for (name, data) in corpus() {
        for args in [
            &["-m0=lzma2", "-mx=1", "-mmt=1"][..],
            &["-m0=lzma2", "-mx=5", "-mmt=1"][..],
            &["-m0=lzma2", "-mx=9", "-mmt=1"][..],
            &["-m0=lzma2:d=256k", "-mx=5", "-mmt=4"][..],
        ] {
            let p = make_7z(&data, args, true);
            for threads in [1u32, 4] {
                let (r, inp) = decode_lzma2(&p, Some(data.len() as u64), threads);
                let out = r.unwrap_or_else(|e| panic!("{name} {args:?} t{threads}: {e}"));
                assert!(out == data, "{name} {args:?} t{threads}: output differs");
                assert_eq!(inp, p.stream.len() as u64, "{name} {args:?} in_processed");
            }
        }
    }
}

#[test]
fn lzma2_mt_blocks() {
    if reference_7zz().is_none() {
        return;
    }
    // 6 MB with 256 KiB dictionary and 4 threads: 7-Zip splits into 1 MiB independent blocks
    let mut data = gen_data(DataKind::Mixed, 4_000_000, 3);
    data.extend(gen_data(DataKind::Text, 2_000_000, 4));
    let p = make_7z(&data, &["-m0=lzma2:d=256k", "-mx=5", "-mmt=4"], true);
    for threads in [1u32, 2, 3, 8] {
        let props =
            Lzma2DecMtProps { num_threads: threads, out_block_max: 1 << 20, in_block_max: (1 << 20) + (1 << 16), ..Default::default() };
        let mut stats = Lzma2DecodeStats::default();
        let mut inp: &[u8] = &p.stream;
        let mut out = Vec::new();
        lzma2_decode(p.props[0], &props, &mut inp, &mut out, Some(data.len() as u64), true, None, &mut stats).unwrap();
        assert!(out == data, "threads {threads}");
        assert_eq!(stats.in_processed, p.stream.len() as u64);
        assert_eq!(stats.used_mt, threads > 1);
        // unknown size + trailing data
        let mut s2 = p.stream.clone();
        s2.extend_from_slice(&[1, 2, 3]);
        let mut inp: &[u8] = &s2;
        let mut out = Vec::new();
        lzma2_decode(p.props[0], &props, &mut inp, &mut out, None, false, None, &mut stats).unwrap();
        assert!(out == data);
        assert_eq!(inp, &[1, 2, 3]);
        // small block limit forces ST fallback in the middle: still identical
        let props2 = Lzma2DecMtProps { out_block_max: 600_000, ..props };
        let mut inp: &[u8] = &p.stream;
        let mut out = Vec::new();
        lzma2_decode(p.props[0], &props2, &mut inp, &mut out, Some(data.len() as u64), true, None, &mut stats).unwrap();
        assert!(out == data);
    }
    // truncated / corrupt streams: MT and ST must agree on output prefix and error-ness
    let mut rng = sz_testutil::Rng::new(11);
    for iter in 0..40 {
        let mut c = p.stream.clone();
        if iter % 2 == 0 {
            c.truncate(rng.below(c.len() as u64) as usize);
        } else {
            let i = rng.below(c.len() as u64) as usize;
            c[i] ^= 1 << rng.below(8);
        }
        let mut results = Vec::new();
        for threads in [1u32, 4] {
            let props =
                Lzma2DecMtProps { num_threads: threads, out_block_max: 1 << 20, in_block_max: (1 << 20) + (1 << 16), ..Default::default() };
            let mut stats = Lzma2DecodeStats::default();
            let mut inp: &[u8] = &c;
            let mut out = Vec::new();
            let r = lzma2_decode(p.props[0], &props, &mut inp, &mut out, Some(data.len() as u64), true, None, &mut stats);
            results.push((r.is_ok(), out, stats.in_processed));
        }
        assert_eq!(results[0].0, results[1].0, "iter {iter}");
        assert!(results[0].1 == results[1].1, "iter {iter}: outputs differ");
        assert_eq!(results[0].2, results[1].2, "iter {iter}: in_processed");
    }
}

/// BufRead that hands out input in small chunks of varying size (exercises the decoder's
/// temp-buffer path for symbols split across input chunks).
struct Chunky<'a> {
    data: &'a [u8],
    pos: usize,
    rng: sz_testutil::Rng,
    cur: usize,
    max: u64,
}

impl std::io::Read for Chunky<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::io::BufRead;
        let n = {
            let d = self.fill_buf()?;
            let n = d.len().min(buf.len());
            buf[..n].copy_from_slice(&d[..n]);
            n
        };
        self.consume(n);
        Ok(n)
    }
}

impl std::io::BufRead for Chunky<'_> {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        if self.cur == 0 {
            self.cur = 1 + self.rng.below(self.max) as usize;
        }
        let end = (self.pos + self.cur).min(self.data.len());
        Ok(&self.data[self.pos..end])
    }
    fn consume(&mut self, amt: usize) {
        self.pos += amt;
        self.cur = self.cur.saturating_sub(amt);
    }
}

#[test]
fn chunked_input() {
    if reference_7zz().is_none() {
        return;
    }
    let data = gen_data(DataKind::Mixed, 300_000, 21);
    let p = make_7z(&data, &["-m0=lzma:eos", "-mx=5"], false);
    let p2 = make_7z(&data, &["-m0=lzma2:d=64k", "-mx=5", "-mmt=2"], true);
    for max in [1u64, 2, 7, 25, 300] {
        for finish in [false, true] {
            let mut dec = LzmaDecoder::new();
            dec.set_decoder_props(&p.props).unwrap();
            dec.set_finish_mode(finish);
            let mut src = p.stream.clone();
            src.extend_from_slice(b"xyz");
            let mut inp = Chunky { data: &src, pos: 0, rng: sz_testutil::Rng::new(max), cur: 0, max };
            let mut out = Vec::new();
            let size = if finish { Some(data.len() as u64) } else { None };
            dec.decode(&mut inp, &mut out, size, None).unwrap();
            assert!(out == data, "max {max}");
            assert_eq!(dec.in_processed(), Some(p.stream.len() as u64));
            assert_eq!(inp.pos, p.stream.len());
        }
        for threads in [1u32, 3] {
            let mut dec = Lzma2Decoder::new();
            dec.set_decoder_props(&p2.props).unwrap();
            dec.set_num_threads(threads);
            let mut src = p2.stream.clone();
            src.extend_from_slice(b"xyz");
            let mut inp = Chunky { data: &src, pos: 0, rng: sz_testutil::Rng::new(max), cur: 0, max };
            let mut out = Vec::new();
            dec.decode(&mut inp, &mut out, None, None).unwrap();
            assert!(out == data, "lzma2 max {max} t{threads}");
            assert_eq!(inp.pos, p2.stream.len());
        }
    }
}

#[test]
fn random_garbage_no_panic() {
    let mut rng = sz_testutil::Rng::new(1234);
    for i in 0..400 {
        let len = rng.below(3000) as usize;
        let mut g: Vec<u8> = (0..len).map(|_| rng.next_u64() as u8).collect();
        if i % 2 == 0 && !g.is_empty() {
            g[0] = 0; // valid range-coder start byte
        }
        let props = [(rng.below(225)) as u8, 0, 0, 1 + rng.below(4) as u8, 0];
        let mut dec = LzmaDecoder::new();
        dec.set_decoder_props(&props).unwrap();
        dec.set_finish_mode(i % 3 == 0);
        let mut inp: &[u8] = &g;
        let mut out = Vec::new();
        let size = if i % 4 == 0 { None } else { Some(rng.below(100_000)) };
        let _ = dec.decode(&mut inp, &mut out, size, None);
        let mut dec2 = Lzma2Decoder::new();
        dec2.set_decoder_props(&[rng.below(20) as u8]).unwrap();
        dec2.set_num_threads(1 + (i % 3) as u32);
        let mut inp: &[u8] = &g;
        let mut out = Vec::new();
        let _ = dec2.decode(&mut inp, &mut out, size, None);
    }
}
