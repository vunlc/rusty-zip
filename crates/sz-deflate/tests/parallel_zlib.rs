//! compress_parallel / compress_chunk and zlib wrapper tests.

mod common;

use common::*;
use sz_core::codec::{decode_to_vec, encode_to_vec};
use sz_core::{CoderPropId, Decoder, Encoder, PropValue, SzError};
use sz_deflate::zlib::adler32_update;
use sz_deflate::{
    compress_chunk, compress_parallel, DeflateDecoder, DeflateEncoder, DeflateProps, ZlibDecoder, ZlibEncoder,
};
use sz_testutil::{gen_data, DataKind};

fn par(data: &[u8], level: u32, threads: usize, chunk: usize) -> (Vec<u8>, sz_deflate::ParallelDeflateResult) {
    let mut out = Vec::new();
    let r = compress_parallel(&mut &data[..], &mut out, &DeflateProps::with_level(level), threads, chunk, None).unwrap();
    (out, r)
}

#[test]
fn parallel_roundtrip_and_crc() {
    let data = gen_data(DataKind::Mixed, 3_000_000, 77);
    for (threads, chunk) in [(4usize, 1usize << 18), (3, 1000), (1, 0), (8, 40_000)] {
        for level in [1u32, 5] {
            let (out, r) = par(&data, level, threads, chunk);
            assert_eq!(r.in_size, data.len() as u64);
            assert_eq!(r.out_size, out.len() as u64);
            assert_eq!(r.crc32, crc32(&data));
            let mut dec = DeflateDecoder::new(false);
            dec.set_finish_mode(true);
            let back = decode_to_vec(&mut dec, &out, Some(data.len() as u64)).unwrap();
            assert!(back == data, "threads={threads} chunk={chunk} level={level}");
            assert_eq!(dec.in_processed(), Some(out.len() as u64));
            assert!(dec.is_finished());
        }
    }
    // empty input
    let (out, r) = par(&[], 5, 4, 0);
    assert_eq!(r, sz_deflate::ParallelDeflateResult { in_size: 0, out_size: out.len() as u64, crc32: 0 });
    let back = decode_to_vec(&mut DeflateDecoder::new(false), &out, None).unwrap();
    assert!(back.is_empty());
}

#[test]
fn chunks_concatenate() {
    let data = gen_data(DataKind::Text, 200_000, 3);
    let props = DeflateProps::with_level(7);
    let a = compress_chunk(&[], &data[..70_000], false, &props);
    let b = compress_chunk(&data[..70_000], &data[70_000..150_000], false, &props);
    let c = compress_chunk(&data[..150_000], &data[150_000..], true, &props);
    // non-final chunks end with a sync flush
    assert_eq!(&a[a.len() - 4..], &[0, 0, 0xFF, 0xFF]);
    let mut all = a.clone();
    all.extend_from_slice(&b);
    all.extend_from_slice(&c);
    let back = decode_to_vec(&mut DeflateDecoder::new(false), &all, None).unwrap();
    assert!(back == data);
}

#[test]
fn parallel_ratio_close_to_single_thread() {
    let data = gen_data(DataKind::Mixed, 8_000_000, 11);
    for level in [1u32, 5, 9] {
        let mut enc = DeflateEncoder::new(false);
        enc.set_props(&[(CoderPropId::Level, PropValue::U32(level))]).unwrap();
        let single = encode_to_vec(&mut enc, &data).unwrap();
        let (multi, _) = par(&data, level, 8, 0);
        let ratio = multi.len() as f64 / single.len() as f64;
        eprintln!("level {level}: single {} multi {} ({:+.3}%)", single.len(), multi.len(), (ratio - 1.0) * 100.0);
        assert!(ratio < 1.01, "level {level}: parallel output {ratio} x single-threaded");
    }
}

#[test]
fn parallel_output_accepted_by_7zz() {
    if sz_testutil::reference_7zz().is_none() {
        eprintln!("reference 7zz missing; skipping");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let data = gen_data(DataKind::Mixed, 5_000_000, 21);
    let (out, r) = par(&data, 5, 6, 300_000);
    let gz = gzip_wrap(&out, r.crc32, r.in_size);
    std::fs::write(dir.path().join("p.gz"), &gz).unwrap();
    let (ok, msg) = sz_testutil::try_7zz(&["t", "p.gz"], Some(dir.path()));
    assert!(ok && msg.contains("Everything is Ok"), "{msg}");
    sz_testutil::run_7zz(&["x", "p.gz", "-oout", "-bso0"], Some(dir.path()));
    let back = std::fs::read(dir.path().join("out").join("p")).unwrap();
    assert!(back == data);
}

#[test]
fn zlib_roundtrip_and_errors() {
    assert_eq!(adler32_update(1, b"Wikipedia"), 0x11E6_0398);
    let data = gen_data(DataKind::Text, 500_000, 1);
    let mut enc = ZlibEncoder::new();
    enc.set_props(&[(CoderPropId::Level, PropValue::U32(9))]).unwrap();
    let z = encode_to_vec(&mut enc, &data).unwrap();
    assert_eq!(&z[..2], &[0x78, 0xDA]);
    assert_eq!(enc.in_processed(), data.len() as u64);
    let mut dec = ZlibDecoder::new();
    let mut tail = z.clone();
    tail.extend_from_slice(b"xyz");
    let mut inp: &[u8] = &tail;
    let mut back = Vec::new();
    dec.decode(&mut inp, &mut back, None, None).unwrap();
    assert!(back == data);
    assert_eq!(inp, b"xyz");
    assert_eq!(dec.in_processed(), Some(z.len() as u64));
    // bad adler
    let mut bad = z.clone();
    let n = bad.len();
    bad[n - 1] ^= 1;
    assert!(matches!(decode_to_vec(&mut ZlibDecoder::new(), &bad, None), Err(SzError::Data(_))));
    // missing adler
    assert!(matches!(decode_to_vec(&mut ZlibDecoder::new(), &z[..n - 4], None), Err(SzError::UnexpectedEnd)));
    let mut opt = ZlibDecoder::new();
    opt.is_adler_optional = true;
    assert!(decode_to_vec(&mut opt, &z[..n - 4], None).is_ok());
    // bad header
    assert!(matches!(decode_to_vec(&mut ZlibDecoder::new(), &[0x78, 0x00, 0, 0], None), Err(SzError::Data(_))));
}

#[test]
fn registry_entries() {
    let [d, d64] = sz_deflate::codecs();
    assert_eq!((d.id, d.name), (0x40108, "Deflate"));
    assert_eq!((d64.id, d64.name), (0x40109, "Deflate64"));
}
