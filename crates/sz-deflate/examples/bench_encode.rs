//! Encode benchmark: `bench_encode <file> <level> [d64] [ref.zip]` — single-threaded encode,
//! optional byte comparison with the entry of a single-entry zip made by 7zz.
use std::time::Instant;
use sz_core::{CoderPropId, Encoder, PropValue};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let data = std::fs::read(&args[1]).unwrap();
    let level: u32 = args[2].parse().unwrap();
    let d64 = args.get(3).map(|s| s == "d64").unwrap_or(false);
    let mut enc = sz_deflate::DeflateEncoder::new(d64);
    enc.set_props(&[(CoderPropId::Level, PropValue::U32(level))]).unwrap();
    let mut out = Vec::new();
    let t = Instant::now();
    enc.encode(&mut &data[..], &mut out, None, None).unwrap();
    let dt = t.elapsed().as_secs_f64();
    println!("level {level}: {} -> {} bytes in {:.3}s = {:.1} MB/s", data.len(), out.len(), dt, data.len() as f64 / dt / 1e6);
    if let Some(z) = args.get(4) {
        let zip = std::fs::read(z).unwrap();
        let u16_at = |o: usize| u16::from_le_bytes([zip[o], zip[o + 1]]) as usize;
        let u32_at = |o: usize| u32::from_le_bytes([zip[o], zip[o + 1], zip[o + 2], zip[o + 3]]) as usize;
        let start = 30 + u16_at(26) + u16_at(28);
        let packed = &zip[start..start + u32_at(18)];
        println!("identical to 7zz: {}", packed == &out[..]);
    }
}
