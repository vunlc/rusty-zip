//! Benchmark helper for the xz encoder (no 7-Zip counterpart).
//! Usage: xz_enc_bench <file> <level> <threads> [out.xz]
//! Uses the properties the 7-Zip xz handler passes (level, reduce size, CRC32, threads).

use std::time::Instant;

use sz_core::{CoderPropId, Encoder, PropValue};
use sz_xz::XzEncoder;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let data = std::fs::read(&args[1]).unwrap();
    let level: u32 = args[2].parse().unwrap();
    let threads: u32 = args[3].parse().unwrap();
    let mut e = XzEncoder::new();
    e.set_props(&[
        (CoderPropId::Level, PropValue::U32(level)),
        (CoderPropId::ReduceSize, PropValue::U64(data.len() as u64)),
        (CoderPropId::CheckSize, PropValue::U32(4)),
        (CoderPropId::NumThreads, PropValue::U32(threads)),
    ])
    .unwrap();
    let mut out = Vec::with_capacity(data.len() / 2);
    let t = Instant::now();
    e.encode(&mut &data[..], &mut out, Some(data.len() as u64), None).unwrap();
    let el = t.elapsed().as_secs_f64();
    println!("level={level} threads={threads} out={} time={el:.3}s {:.1} MB/s", out.len(), data.len() as f64 / el / 1e6);
    if let Some(p) = args.get(4) {
        std::fs::write(p, &out).unwrap();
    }
}
