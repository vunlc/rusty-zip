//! `bench_many_entries <file> <count> <entry_size> [level] [fresh]` — encodes `count` entries of
//! `entry_size` bytes (consecutive slices of `file`, wrapping) single-threaded with one
//! `DeflateEncoder` (one `encode` call per entry, as the zip handler does); `fresh` creates a new
//! encoder per entry. Prints the best time of 3 runs.
use std::time::Instant;
use sz_core::{CoderPropId, Encoder, PropValue};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let data = std::fs::read(&args[1]).unwrap();
    let count: usize = args[2].parse().unwrap();
    let entry: usize = args[3].parse().unwrap();
    let level: u32 = args.get(4).map(|s| s.parse().unwrap()).unwrap_or(5);
    let fresh = args.get(5).map(|s| s == "fresh").unwrap_or(false);
    let mut best = f64::MAX;
    let mut total_out = 0usize;
    for _ in 0..3 {
        let t = Instant::now();
        let mut enc = sz_deflate::DeflateEncoder::new(false);
        enc.set_props(&[(CoderPropId::Level, PropValue::U32(level))]).unwrap();
        let mut out = Vec::with_capacity(entry * 2);
        total_out = 0;
        for i in 0..count {
            let off = (i * entry) % (data.len() - entry);
            if fresh {
                enc = sz_deflate::DeflateEncoder::new(false);
                enc.set_props(&[(CoderPropId::Level, PropValue::U32(level))]).unwrap();
            }
            out.clear();
            enc.encode(&mut &data[off..off + entry], &mut out, Some(entry as u64), None).unwrap();
            total_out += out.len();
        }
        best = best.min(t.elapsed().as_secs_f64());
    }
    println!(
        "{count} x {entry} B, level {level}{}: -> {total_out} bytes, best {best:.4}s = {:.1} MB/s",
        if fresh { " (fresh encoder)" } else { "" },
        (count * entry) as f64 / best / 1e6
    );
}
