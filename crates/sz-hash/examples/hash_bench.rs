//! Release-mode throughput of every hasher (compare with `7zz b -mm=<name> -mmt1`).
//! Usage: cargo run --release -p sz-hash --example hash_bench [buf_log2=20] [total_MiB=2048]

use std::time::Instant;
use sz_hash::all_hashes;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let log2: u32 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(20);
    let total_mib: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(2048);
    let buf: Vec<u8> = (0..1usize << log2).map(|i| (i.wrapping_mul(2654435761) >> 7) as u8).collect();
    println!("buffer 2^{log2} bytes, ~{total_mib} MiB per hash, 1 thread");
    for info in all_hashes() {
        let mut h = (info.create)();
        // scale work for slow hashes
        let mut total = total_mib << 20;
        if matches!(info.name, "MD5" | "SHA3-256" | "SHA384" | "SHA512" | "BLAKE2sp" | "CRC64") {
            total /= 4;
        }
        let iters = (total / buf.len()).max(1);
        h.update(&buf); // warm up
        let t = Instant::now();
        for _ in 0..iters {
            h.update(&buf);
        }
        let d = h.finalize();
        let secs = t.elapsed().as_secs_f64();
        let mbs = (iters * buf.len()) as f64 / secs / 1e6;
        println!("{:<9} {:>8.0} MB/s   ({})", info.name, mbs, sz_hash::digest_to_string(&d));
    }
    // bare crc32_update (zip path)
    let t = Instant::now();
    let mut c = 0u32;
    let iters = (total_mib << 20) / buf.len();
    for _ in 0..iters {
        c = sz_hash::crc32_update(c, &buf);
    }
    let secs = t.elapsed().as_secs_f64();
    println!("crc32_update {:>8.0} MB/s ({c:08X})", (iters * buf.len()) as f64 / secs / 1e6);
}
