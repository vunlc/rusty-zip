//! Decode benchmark: `bench_decode <single-entry.zip> [iters]` (Deflate or Deflate64 entry).
use std::time::Instant;
use sz_core::Decoder;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let zip = std::fs::read(&args[1]).unwrap();
    let iters: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(5);
    let u16_at = |o: usize| u16::from_le_bytes([zip[o], zip[o + 1]]) as usize;
    let u32_at = |o: usize| u32::from_le_bytes([zip[o], zip[o + 1], zip[o + 2], zip[o + 3]]) as usize;
    let method = u16_at(8);
    let csize = u32_at(18);
    let usize_ = u32_at(22);
    let start = 30 + u16_at(26) + u16_at(28);
    let packed = &zip[start..start + csize];
    let mut dec = sz_deflate::DeflateDecoder::new(method == 9);
    let mut best = f64::MAX;
    for _ in 0..iters {
        let mut sink = std::io::sink();
        let mut inp = packed;
        let t = Instant::now();
        dec.decode(&mut inp, &mut sink, Some(usize_ as u64), None).unwrap();
        best = best.min(t.elapsed().as_secs_f64());
        assert_eq!(dec.out_processed(), usize_ as u64);
    }
    println!("decode: {} -> {} bytes, best {:.4}s, {:.1} MB/s (unpacked)", csize, usize_, best, usize_ as f64 / best / 1e6);
}
