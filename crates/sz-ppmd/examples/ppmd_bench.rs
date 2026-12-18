//! Throughput benchmark:
//! `cargo run --release -p sz-ppmd --example ppmd_bench -- <file> [7z|zip] [level] [repetitions]`
//! Reports the best time of the repetitions.

use std::time::Instant;

use sz_core::codec::{decode_to_vec, encode_to_vec};
use sz_core::{CoderPropId, Decoder, Encoder, PropValue};
use sz_ppmd::*;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let data = std::fs::read(&args[1]).expect("input file");
    let kind = args.get(2).map(|s| s.as_str()).unwrap_or("7z");
    let level: u32 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(5);
    let reps: u32 = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(1);
    let mut best = (f64::MAX, f64::MAX);
    for _ in 0..reps {
        let (e, d) = run(&data, kind, level);
        best = (best.0.min(e), best.1.min(d));
    }
    println!(
        "{kind} level {level}: best encode {:.3}s ({:.1} MB/s), best decode {:.3}s ({:.1} MB/s)",
        best.0,
        data.len() as f64 / 1e6 / best.0,
        best.1,
        data.len() as f64 / 1e6 / best.1
    );
}

fn run(data: &[u8], kind: &str, level: u32) -> (f64, f64) {
    let mb = data.len() as f64 / 1e6;
    let data = data.to_vec();
    let props = [(CoderPropId::Level, PropValue::U32(level)), (CoderPropId::ReduceSize, PropValue::U64(data.len() as u64))];
    let (packed, enc_t, coder_props) = if kind == "zip" {
        let mut e = PpmdZipEncoder::new();
        e.set_props(&props).unwrap();
        let t = Instant::now();
        let p = encode_to_vec(&mut e, &data).unwrap();
        (p, t.elapsed(), Vec::new())
    } else {
        let mut e = Ppmd7Encoder::new();
        e.set_props(&props).unwrap();
        let t = Instant::now();
        let p = encode_to_vec(&mut e, &data).unwrap();
        (p, t.elapsed(), e.props())
    };
    let t = Instant::now();
    let out = if kind == "zip" {
        let mut d = PpmdZipDecoder::new();
        decode_to_vec(&mut d, &packed, Some(data.len() as u64)).unwrap()
    } else {
        let mut d = Ppmd7Decoder::new();
        d.set_decoder_props(&coder_props).unwrap();
        decode_to_vec(&mut d, &packed, Some(data.len() as u64)).unwrap()
    };
    let dec_t = t.elapsed();
    assert!(out == data);
    println!(
        "{kind} level {level}: {:.1} MB -> {:.1} MB ({:.2}%), encode {:.3}s ({:.1} MB/s), decode {:.3}s ({:.1} MB/s)",
        mb,
        packed.len() as f64 / 1e6,
        packed.len() as f64 * 100.0 / data.len() as f64,
        enc_t.as_secs_f64(),
        mb / enc_t.as_secs_f64(),
        dec_t.as_secs_f64(),
        mb / dec_t.as_secs_f64()
    );
    (enc_t.as_secs_f64(), dec_t.as_secs_f64())
}
