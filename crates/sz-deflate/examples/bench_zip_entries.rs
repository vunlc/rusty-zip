//! `bench_zip_entries <zip> [fresh]` — decodes every Deflate entry of a zip (walking local
//! headers; no data descriptors), single-threaded, and checks CRC-32.
use std::time::Instant;
use sz_core::Decoder;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let zip = std::fs::read(&args[1]).unwrap();
    let fresh = args.get(2).map(|s| s == "fresh").unwrap_or(false);
    let u16_at = |o: usize| u16::from_le_bytes([zip[o], zip[o + 1]]) as usize;
    let u32_at = |o: usize| u32::from_le_bytes([zip[o], zip[o + 1], zip[o + 2], zip[o + 3]]);
    let mut best = f64::MAX;
    let mut stats = (0usize, 0u64);
    for _ in 0..5 {
        let t = Instant::now();
        let mut off = 0usize;
        let mut dec = sz_deflate::DeflateDecoder::new(false);
        let mut out = Vec::new();
        stats = (0, 0);
        while off + 30 <= zip.len() && u32_at(off) == 0x04034b50 {
            let method = u16_at(off + 8);
            let crc = u32_at(off + 14);
            let csize = u32_at(off + 18) as usize;
            let usize_ = u32_at(off + 22) as u64;
            let start = off + 30 + u16_at(off + 26) + u16_at(off + 28);
            let packed = &zip[start..start + csize];
            if method == 8 {
                if fresh {
                    dec = sz_deflate::DeflateDecoder::new(false);
                }
                out.clear();
                dec.set_finish_mode(true);
                dec.decode(&mut &packed[..], &mut out, Some(usize_), None).unwrap();
                assert_eq!(sz_hash::crc32_update(0, &out), crc);
                stats.0 += 1;
                stats.1 += usize_;
            }
            off = start + csize;
        }
        best = best.min(t.elapsed().as_secs_f64());
    }
    println!("{} deflate entries, {} bytes: best {:.4}s = {:.1} MB/s", stats.0, stats.1, best, stats.1 as f64 / best / 1e6);
}
