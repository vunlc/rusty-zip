//! Encoder benchmark: compresses a file with LZMA or LZMA2 using the same coder properties
//! the 7z handler passes (`-mx=<level> -mmt=<threads>`), prints MB/s and the packed size.
//!
//! usage: lzma_enc_bench <file> <lzma|lzma2> <level> [threads] [iterations] [extra: d=<bytes>]

use std::time::Instant;
use sz_core::{CoderPropId, Encoder, PropValue};
use sz_lzma::{Lzma2Encoder, LzmaEncoder};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let data = std::fs::read(&args[1]).unwrap();
    let lzma2 = args[2] == "lzma2";
    let level: u32 = args[3].parse().unwrap();
    let threads: u32 = args.get(4).map(|s| s.parse().unwrap()).unwrap_or(1);
    let iters: usize = args.get(5).map(|s| s.parse().unwrap()).unwrap_or(1);
    let mut props = Vec::new();
    if let Some(d) = args.get(6).and_then(|s| s.strip_prefix("d=")) {
        props.push((CoderPropId::DictionarySize, PropValue::U32(d.parse().unwrap())));
    }
    props.push((CoderPropId::Level, PropValue::U32(level)));
    props.push((CoderPropId::NumThreads, PropValue::U32(threads)));
    props.push((CoderPropId::ReduceSize, PropValue::U64(data.len() as u64)));
    props.push((CoderPropId::ExpectedDataSize, PropValue::U64(data.len() as u64)));
    let mut best = f64::MAX;
    let mut packed = 0usize;
    for _ in 0..iters {
        let mut enc: Box<dyn Encoder> = if lzma2 { Box::new(Lzma2Encoder::new()) } else { Box::new(LzmaEncoder::new()) };
        enc.set_props(&props).unwrap();
        let mut out = Vec::with_capacity(data.len() / 2);
        let mut inp: &[u8] = &data;
        let t = Instant::now();
        enc.encode(&mut inp, &mut out, Some(data.len() as u64), None).unwrap();
        best = best.min(t.elapsed().as_secs_f64());
        packed = out.len();
    }
    println!("{:.2} MB/s ({:.3} s) packed {} of {}", data.len() as f64 / best / 1e6, best, packed, data.len());
}
