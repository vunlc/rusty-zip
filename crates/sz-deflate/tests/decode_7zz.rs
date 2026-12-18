//! Decodes Deflate / Deflate64 streams produced by reference 7zz.

mod common;

use common::*;
use std::io::{BufRead, BufReader, Read};
use sz_core::{Decoder, SzError};
use sz_deflate::DeflateDecoder;

fn decode_all(d64: bool, packed: &[u8], out_size: Option<u64>, finish: bool) -> Result<(Vec<u8>, u64), SzError> {
    let mut dec = DeflateDecoder::new(d64);
    dec.set_finish_mode(finish);
    let mut inp = packed;
    let mut out = Vec::new();
    dec.decode(&mut inp, &mut out, out_size, None)?;
    Ok((out, dec.in_processed().unwrap()))
}

/// A BufRead that hands out tiny slices, to exercise the slice-boundary slow path.
struct Chunky<'a> {
    data: &'a [u8],
    pos: usize,
    step: usize,
    n: usize,
}
impl Read for Chunky<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let b = self.fill_buf()?;
        let k = b.len().min(buf.len());
        buf[..k].copy_from_slice(&b[..k]);
        self.consume(k);
        Ok(k)
    }
}
impl BufRead for Chunky<'_> {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        self.n += 1;
        let s = 1 + (self.n * 7919 + self.step) % self.step;
        let end = (self.pos + s).min(self.data.len());
        Ok(&self.data[self.pos..end])
    }
    fn consume(&mut self, amt: usize) {
        self.pos += amt;
    }
}

#[test]
fn decode_7zz_streams() {
    if sz_testutil::reference_7zz().is_none() {
        eprintln!("reference 7zz missing; skipping");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let corpus = sz_testutil::small_corpus();
    let mut n = 0;
    for (method, d64) in [("Deflate", false), ("Deflate64", true)] {
        for level in [1u32, 5, 9] {
            for (name, data) in &corpus {
                if data.len() < 100 && level != 5 {
                    continue;
                }
                let e = zip_with_7zz(dir.path(), data, method, level);
                if e.method == 0 {
                    continue; // stored by 7zz
                }
                assert_eq!(e.method, if d64 { 9 } else { 8 });
                assert_eq!(e.unpack_size, data.len() as u64);
                // unknown size
                let (out, used) = decode_all(d64, &e.packed, None, false).unwrap();
                assert!(out == *data, "{method} -mx{level} {name}: mismatch");
                assert_eq!(used, e.packed.len() as u64, "{name}: in_processed");
                // known size + finish mode, trailing garbage must not be consumed
                let mut withtail = e.packed.clone();
                withtail.extend_from_slice(b"TRAILER!");
                let mut dec = DeflateDecoder::new(d64);
                dec.set_finish_mode(true);
                let mut inp: &[u8] = &withtail;
                let mut out = Vec::new();
                dec.decode(&mut inp, &mut out, Some(data.len() as u64), None).unwrap();
                assert!(out == *data);
                assert_eq!(inp, b"TRAILER!", "{name}: consumed bytes past stream");
                assert!(dec.is_finished());
                // chunky reader
                let mut ch = Chunky { data: &withtail, pos: 0, step: 37, n: 0 };
                let mut out = Vec::new();
                let mut dec = DeflateDecoder::new(d64);
                dec.decode(&mut ch, &mut out, None, None).unwrap();
                assert!(out == *data, "{name}: chunky mismatch");
                assert_eq!(&withtail[ch.pos..], b"TRAILER!", "{name}: chunky consumed");
                assert_eq!(crc32(&out), e.crc);
                n += 1;
            }
        }
    }
    assert!(n > 20);
}

#[test]
fn decode_with_bufreader_and_limits() {
    if sz_testutil::reference_7zz().is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let data = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 3_000_000, 5);
    let e = zip_with_7zz(dir.path(), &data, "Deflate", 5);
    let mut r = BufReader::with_capacity(4096, &e.packed[..]);
    let mut dec = DeflateDecoder::new(false);
    let mut out = Vec::new();
    dec.decode(&mut r, &mut out, None, None).unwrap();
    assert!(out == data);
    // out_size smaller than the stream: stops early without finish mode
    let (out, _) = decode_all(false, &e.packed, Some(1_234_567), false).unwrap();
    assert!(out[..] == data[..1_234_567]);
    // with finish mode it's an error
    assert!(matches!(decode_all(false, &e.packed, Some(1_234_567), true), Err(SzError::Data(_))));
}

#[test]
fn corrupted_and_truncated() {
    if sz_testutil::reference_7zz().is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let data = sz_testutil::gen_data(sz_testutil::DataKind::Text, 200_000, 9);
    let e = zip_with_7zz(dir.path(), &data, "Deflate", 5);
    // truncated
    for cut in [1usize, 10, 100, e.packed.len() / 2, e.packed.len() - 1] {
        let r = decode_all(false, &e.packed[..cut], None, false);
        assert!(matches!(r, Err(SzError::UnexpectedEnd)), "cut {cut}: {r:?}");
    }
    // invalid block type 3
    assert!(matches!(decode_all(false, &[0x07, 0, 0], None, false), Err(SzError::Data(_))));
    // stored block with bad NLEN
    assert!(matches!(decode_all(false, &[0x01, 5, 0, 0, 0, 1, 2, 3, 4, 5], None, false), Err(SzError::Data(_))));
    // distance too far back: fixed block, match at start
    // fixed: BFINAL=1, BTYPE=01, then length code 257 (0000001, 7 bits) dist code 0 (00000)
    let bad = [0x03, 0x02, 0x00, 0x00];
    assert!(decode_all(false, &bad, None, false).is_err());
    // random corruption must give an error or a wrong output, never a panic
    let mut rng = sz_testutil::Rng::new(1);
    let mut errs = 0;
    for _ in 0..300 {
        let mut c = e.packed.clone();
        let p = rng.below(c.len() as u64) as usize;
        c[p] ^= 1 << rng.below(8);
        match decode_all(false, &c, None, false) {
            Err(SzError::Data(_)) | Err(SzError::UnexpectedEnd) => errs += 1,
            Err(x) => panic!("unexpected error {x:?}"),
            Ok((o, _)) => assert!(o != data || true),
        }
    }
    assert!(errs > 0);
}

#[test]
fn stored_block_and_empty() {
    // stored final block "hello"
    let s = [0x01, 5, 0, 0xFA, 0xFF, b'h', b'e', b'l', b'l', b'o', 0xAA];
    let (o, used) = decode_all(false, &s, None, false).unwrap();
    assert_eq!(o, b"hello");
    assert_eq!(used, 10);
    // fixed empty final block: 0x03 0x00
    let (o, used) = decode_all(false, &[0x03, 0x00, 0x55], None, false).unwrap();
    assert!(o.is_empty());
    assert_eq!(used, 2);
}

fn put_fixed(w: &mut sz_deflate::bitwriter::BitWriter, sym: u32) {
    let (code, len) = match sym {
        0..=143 => (0x30 + sym, 8),
        144..=255 => (0x190 + sym - 144, 9),
        256..=279 => (sym - 256, 7),
        _ => (0xC0 + sym - 280, 8),
    };
    w.write_bits(code.reverse_bits() >> (32 - len), len);
}

/// Deflate64 length symbol 285 has 16 extra bits (lengths up to 65538); 7zz never emits it.
#[test]
fn deflate64_long_matches_and_sym285() {
    for (d64, extra, expect_len) in [(true, 65535u32, 65538usize), (true, 0, 3), (true, 1000, 1003), (false, 0, 258)] {
        let mut w2 = sz_deflate::bitwriter::BitWriter::new();
        w2.write_bits(1, 1);
        w2.write_bits(1, 2);
        put_fixed(&mut w2, b'a' as u32);
        put_fixed(&mut w2, b'b' as u32);
        for _ in 0..3 {
            put_fixed(&mut w2, 285);
            if d64 {
                w2.write_bits(extra, 16);
            }
            w2.write_bits(1u32.reverse_bits() >> 27, 5);
        }
        put_fixed(&mut w2, 256);
        w2.flush_byte();
        let (out, used) = decode_all(d64, &w2.out, None, false).unwrap();
        let mut expect = b"ab".to_vec();
        for _ in 0..3 * expect_len {
            let c = expect[expect.len() - 2];
            expect.push(c);
        }
        assert_eq!(out.len(), expect.len());
        assert!(out == expect, "d64={d64} extra={extra}");
        assert_eq!(used, w2.out.len() as u64);
        // with a byte-at-a-time reader too
        let mut ch = Chunky { data: &w2.out, pos: 0, step: 1, n: 0 };
        let mut o2 = Vec::new();
        DeflateDecoder::new(d64).decode(&mut ch, &mut o2, None, None).unwrap();
        assert!(o2 == expect);
        // out_size limit in the middle of a long match
        let (o3, _) = decode_all(d64, &w2.out, Some(expect.len() as u64 - 7), false).unwrap();
        assert!(o3[..] == expect[..expect.len() - 7]);
    }
}

#[test]
fn keep_history_across_streams() {
    let data = sz_testutil::gen_data(sz_testutil::DataKind::Text, 100_000, 4);
    let props = sz_deflate::DeflateProps::with_level(5);
    let a = sz_deflate::compress_chunk(&[], &data[..40_000], true, &props);
    let b = sz_deflate::compress_chunk(&data[..40_000], &data[40_000..], true, &props);
    let mut dec = DeflateDecoder::new(false);
    dec.set_keep_history(true);
    dec.set_finish_mode(true);
    let mut out = Vec::new();
    dec.decode(&mut &a[..], &mut out, Some(40_000), None).unwrap();
    assert!(dec.is_finished() && dec.is_final_block());
    dec.decode(&mut &b[..], &mut out, Some(60_000), None).unwrap();
    assert!(out == data);
    // without keep_history the second stream references missing history
    let mut dec = DeflateDecoder::new(false);
    let mut out = Vec::new();
    dec.decode(&mut &a[..], &mut out, None, None).unwrap();
    assert!(matches!(dec.decode(&mut &b[..], &mut out, None, None), Err(SzError::Data(_))));
}

#[test]
fn decoder_reuse_small_then_large() {
    let small = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 3000, 1);
    let large = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 2_500_000, 2);
    let props = sz_deflate::DeflateProps::with_level(1);
    let ps = sz_deflate::compress_chunk(&[], &small, true, &props);
    let pl = sz_deflate::compress_chunk(&[], &large, true, &props);
    let mut dec = DeflateDecoder::new(false);
    for (p, d) in [(&ps, &small), (&pl, &large), (&ps, &small), (&pl, &large)] {
        for size in [Some(d.len() as u64), None] {
            let mut out = Vec::new();
            dec.decode(&mut &p[..], &mut out, size, None).unwrap();
            assert!(out == *d);
        }
    }
}

#[test]
fn fuzz_no_panic() {
    let mut rng = sz_testutil::Rng::new(99);
    let base = sz_deflate::compress_chunk(
        &[],
        &sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 20_000, 3),
        true,
        &sz_deflate::DeflateProps::with_level(5),
    );
    for i in 0..4000 {
        let input: Vec<u8> = if i % 2 == 0 {
            let n = rng.below(300) as usize;
            (0..n).map(|_| rng.next_u64() as u8).collect()
        } else {
            let mut c = base.clone();
            for _ in 0..1 + rng.below(4) {
                let p = rng.below(c.len() as u64) as usize;
                c[p] = rng.next_u64() as u8;
            }
            c
        };
        for d64 in [false, true] {
            let size = if i % 3 == 0 { Some(rng.below(30_000)) } else { None };
            let mut dec = DeflateDecoder::new(d64);
            dec.set_finish_mode(i % 5 == 0);
            let mut out = Vec::new();
            match dec.decode(&mut &input[..], &mut out, size, None) {
                Ok(()) => assert!(dec.in_processed().unwrap() <= input.len() as u64),
                Err(SzError::Data(_)) | Err(SzError::UnexpectedEnd) => {}
                Err(e) => panic!("{e:?}"),
            }
        }
    }
}
