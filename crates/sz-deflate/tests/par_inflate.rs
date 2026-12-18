//! Parallel inflate (par_inflate) against the sequential decoder: streams from the 7-Zip
//! encoder, the pigz-style parallel encoder and zlib (via python3, when available), with small
//! pieces so that many worker pieces, false starts and fallbacks are exercised.

mod common;

use common::*;
use sz_core::codec::encode_to_vec;
use sz_core::{CoderPropId, Decoder, Encoder, PropValue};
use sz_deflate::par_inflate::{ParInflateEnd, ParInflateParams, inflate_parallel_with};
use sz_deflate::{DeflateDecoder, DeflateEncoder, DeflateProps, compress_parallel};
use sz_testutil::{DataKind, gen_data};

fn params(piece: u64) -> ParInflateParams {
    ParInflateParams { piece, margin: piece, piece_out_cap: 1 << 20, seq_read: 1 << 16, ..ParInflateParams::default() }
}

/// Runs the parallel inflater over `comp`; returns the end and the emitted bytes.
fn par(comp: &[u8], out_limit: u64, threads: usize, p: &ParInflateParams) -> (ParInflateEnd, Vec<u8>) {
    let read_at = |pos: u64, buf: &mut [u8]| -> std::io::Result<usize> {
        let pos = pos as usize;
        if pos >= comp.len() {
            return Ok(0);
        }
        let n = buf.len().min(comp.len() - pos);
        buf[..n].copy_from_slice(&comp[pos..pos + n]);
        Ok(n)
    };
    let mut out = Vec::new();
    let mut sink = |b: &[u8]| -> sz_core::Result<()> {
        out.extend_from_slice(b);
        Ok(())
    };
    let end = inflate_parallel_with(&read_at, comp.len() as u64, out_limit, threads, &mut sink, None, p).unwrap();
    (end, out)
}

fn seven_zip_deflate(data: &[u8], level: u32) -> Vec<u8> {
    let mut e = DeflateEncoder::new(false);
    e.set_props(&[(CoderPropId::Level, PropValue::U32(level))]).unwrap();
    encode_to_vec(&mut e, data).unwrap()
}

fn pigz_deflate(data: &[u8], level: u32) -> Vec<u8> {
    let mut out = Vec::new();
    compress_parallel(&mut &data[..], &mut out, &DeflateProps::with_level(level), 4, 1 << 16, None).unwrap();
    out
}

/// Raw zlib deflate via python3; `None` if python3 is unavailable.
fn zlib_deflate(data: &[u8], level: u32) -> Option<Vec<u8>> {
    let d = tempfile::tempdir().unwrap();
    let (i, o) = (d.path().join("in"), d.path().join("out"));
    std::fs::write(&i, data).unwrap();
    let script = "import sys,zlib\nc=zlib.compressobj(int(sys.argv[3]),zlib.DEFLATED,-15)\nd=open(sys.argv[1],'rb').read()\nopen(sys.argv[2],'wb').write(c.compress(d)+c.flush())";
    let ok = std::process::Command::new("python3")
        .args(["-I", "-c", script])
        .arg(&i)
        .arg(&o)
        .arg(level.to_string())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    ok.then(|| std::fs::read(&o).unwrap())
}

fn check_done(name: &str, data: &[u8], comp: &[u8], threads: usize, p: &ParInflateParams) -> u64 {
    let (end, out) = par(comp, data.len() as u64, threads, p);
    match end {
        ParInflateEnd::Done { in_size, out_size, crc32: c, pieces } => {
            assert_eq!(in_size, comp.len() as u64, "{name}");
            assert_eq!(out_size, data.len() as u64, "{name}");
            assert!(out == data, "{name}: output differs");
            assert_eq!(c, crc32(data), "{name}");
            pieces
        }
        e => panic!("{name}: {e:?}"),
    }
}

fn mixed_data() -> Vec<u8> {
    let mut d = gen_data(DataKind::Text, 1_500_000, 1);
    d.extend(gen_data(DataKind::Random, 500_000, 2));
    d.extend(gen_data(DataKind::Binary, 1_000_000, 3));
    d.extend(gen_data(DataKind::Zeros, 300_000, 4));
    d.extend(gen_data(DataKind::Mixed, 1_500_000, 5));
    d
}

#[test]
fn matches_input_for_all_encoders() {
    let data = mixed_data();
    let mut streams = vec![
        ("7z-l1", seven_zip_deflate(&data, 1)),
        ("7z-l5", seven_zip_deflate(&data, 5)),
        ("7z-l9", seven_zip_deflate(&data, 9)),
        ("pigz-l5", pigz_deflate(&data, 5)),
    ];
    for l in [1, 6, 9] {
        if let Some(z) = zlib_deflate(&data, l) {
            streams.push((["zlib-1", "zlib-6", "zlib-9"][(l / 4) as usize], z));
        }
    }
    for (name, comp) in &streams {
        for (threads, piece) in [(4usize, 1u64 << 16), (8, 20_000), (3, 1 << 18)] {
            let pieces = check_done(name, &data, comp, threads, &params(piece));
            // most of the stream must come from worker pieces
            let total = (comp.len() as u64).div_ceil(piece);
            assert!(pieces * 2 >= total, "{name} threads={threads} piece={piece}: only {pieces} of {total} pieces used");
        }
    }
}

#[test]
fn small_and_degenerate_streams() {
    let p = params(1 << 12);
    for data in [Vec::new(), b"a".to_vec(), gen_data(DataKind::Zeros, 5_000_000, 0), gen_data(DataKind::Random, 300_000, 9)] {
        for (k, comp) in [seven_zip_deflate(&data, 5), pigz_deflate(&data, 1)].into_iter().enumerate() {
            check_done(&format!("degenerate len={} enc={k}", data.len()), &data, &comp, 4, &p);
        }
    }
}

/// Emitted bytes must be a prefix of what the sequential decoder produces.
fn check_prefix(name: &str, comp: &[u8], written: u64, out: &[u8]) {
    assert_eq!(written, out.len() as u64, "{name}");
    let mut dec = DeflateDecoder::new(false);
    let mut seq = Vec::new();
    let _ = dec.decode(&mut &comp[..], &mut seq, None, None);
    let n = seq.len().min(out.len());
    assert!(out[..n] == seq[..n], "{name}: emitted bytes differ from the sequential decoder");
}

#[test]
fn corrupt_truncated_and_limited_streams_fail_with_a_correct_prefix() {
    let data = mixed_data();
    let comp = seven_zip_deflate(&data, 5);
    let p = params(1 << 15);
    // truncated
    for cut in [comp.len() / 2, comp.len() - 1] {
        let (end, out) = par(&comp[..cut], data.len() as u64, 4, &p);
        let ParInflateEnd::Failed { written } = end else { panic!("truncated at {cut}: {end:?}") };
        check_prefix("truncated", &comp[..cut], written, &out);
        assert!(data.starts_with(&out));
    }
    // output limit
    let (end, out) = par(&comp, 1_000_000, 4, &p);
    assert_eq!(end, ParInflateEnd::Failed { written: 1_000_000 });
    assert!(out == data[..1_000_000]);
    // corrupted bytes: either a failure with a sequential-decoder prefix, or a full decode
    // whose CRC / size the caller checks
    for (i, pos) in [comp.len() / 3, comp.len() / 2, comp.len() * 4 / 5].into_iter().enumerate() {
        let mut bad = comp.clone();
        bad[pos] ^= 0x5A;
        let (end, out) = par(&bad, data.len() as u64, 4, &p);
        match end {
            ParInflateEnd::Failed { written } => check_prefix(&format!("corrupt {i}"), &bad, written, &out),
            ParInflateEnd::Done { out_size, crc32: c, .. } => {
                check_prefix(&format!("corrupt {i}"), &bad, out_size, &out);
                assert!(c != crc32(&data) || out == data);
            }
        }
    }
}

/// Regression: the sequential decoder panicked (slice index underflow in `BitIn::finish`) when a
/// slice-backed input ended inside a Huffman code with bits of the consumed slice buffered.
#[test]
fn sequential_decoder_truncated_slice_input_returns_error() {
    let data = mixed_data();
    let comp = seven_zip_deflate(&data, 5);
    for cut in (1..400).map(|k| comp.len() * k / 400) {
        let mut dec = DeflateDecoder::new(false);
        let mut out = Vec::new();
        assert!(dec.decode(&mut &comp[..cut], &mut out, None, None).is_err(), "cut {cut}");
        assert!(data.starts_with(&out), "cut {cut}");
    }
}

/// The input ends before `pack_size` (archive shorter than its headers say): must fail, not loop.
#[test]
fn source_shorter_than_pack_size_fails() {
    let data = mixed_data();
    let comp = seven_zip_deflate(&data, 5);
    for avail in [comp.len() / 10, comp.len() / 2, comp.len() - 3] {
        let src = &comp[..avail];
        let read_at = |pos: u64, buf: &mut [u8]| -> std::io::Result<usize> {
            let pos = pos as usize;
            if pos >= src.len() {
                return Ok(0);
            }
            let n = buf.len().min(src.len() - pos);
            buf[..n].copy_from_slice(&src[pos..pos + n]);
            Ok(n)
        };
        let mut out = Vec::new();
        let mut sink = |b: &[u8]| -> sz_core::Result<()> {
            out.extend_from_slice(b);
            Ok(())
        };
        let end = inflate_parallel_with(&read_at, comp.len() as u64, data.len() as u64, 4, &mut sink, None, &params(1 << 15)).unwrap();
        assert!(matches!(end, ParInflateEnd::Failed { .. }), "avail {avail}: {end:?}");
        assert!(data.starts_with(&out));
    }
}

/// LSB-first bit writer; Huffman codes are written MSB-first.
struct BitOut {
    v: Vec<u8>,
    acc: u64,
    n: u32,
}

impl BitOut {
    fn bits(&mut self, val: u32, len: u32) {
        self.acc |= (val as u64) << self.n;
        self.n += len;
        while self.n >= 8 {
            self.v.push(self.acc as u8);
            self.acc >>= 8;
            self.n -= 8;
        }
    }
    fn code(&mut self, code: u32, len: u32) {
        self.bits(code.reverse_bits() >> (32 - len), len);
    }
    fn finish(mut self) -> Vec<u8> {
        if self.n > 0 {
            self.v.push(self.acc as u8);
        }
        self.v
    }
}

/// Fixed-Huffman blocks of one literal 'A' then `matches` copies of (258, distance 1): 258
/// bytes per 13 bits. Returns the stream and its decoded size.
fn bomb(blocks: usize, matches: usize) -> (Vec<u8>, u64) {
    let mut w = BitOut { v: Vec::new(), acc: 0, n: 0 };
    for b in 0..blocks {
        w.bits((b + 1 == blocks) as u32, 1);
        w.bits(1, 2); // fixed Huffman
        w.code(0x30 + b'A' as u32, 8); // literal 'A'
        for _ in 0..matches {
            w.code(0b1100_0101, 8); // length symbol 285 = 258
            w.code(0, 5); // distance symbol 0 = 1
        }
        w.code(0, 7); // end of block
    }
    (w.finish(), (blocks * (1 + 258 * matches)) as u64)
}

/// A block that expands past `max_block_out` must not be buffered whole: the workers give up
/// such pieces and the driver hands over (`Failed`) with a correct prefix, quickly.
#[test]
fn oversized_blocks_are_not_buffered() {
    let p = ParInflateParams { max_block_out: 1 << 20, ..params(1 << 14) };
    for (blocks, matches) in [(1usize, 400_000usize), (6, 100_000)] {
        let (comp, size) = bomb(blocks, matches);
        let t = std::time::Instant::now();
        let (end, out) = par(&comp, size, 4, &p);
        let ParInflateEnd::Failed { written } = end else { panic!("{blocks}x{matches}: {end:?}") };
        assert_eq!(written, out.len() as u64);
        assert!(written <= 3 << 20, "{blocks}x{matches}: emitted {written}");
        assert!(out.iter().all(|&b| b == b'A'));
        assert!(t.elapsed().as_secs() < 10);
    }
    // within the limits the same kind of stream decodes in parallel
    let (comp, size) = bomb(40, 1000);
    let (end, out) = par(&comp, size, 4, &p);
    assert!(matches!(end, ParInflateEnd::Done { .. }), "{end:?}");
    assert_eq!(out.len() as u64, size);
    // and the sequential decoder agrees
    let mut dec = DeflateDecoder::new(false);
    let mut seq = Vec::new();
    dec.decode(&mut &comp[..], &mut seq, None, None).unwrap();
    assert!(seq == out);
}
