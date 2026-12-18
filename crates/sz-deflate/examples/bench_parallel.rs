//! `bench_parallel <file> <level> <threads,...> [chunk]` — compress_parallel scaling.
use std::time::Instant;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let data = std::fs::read(&args[1]).unwrap();
    let level: u32 = args[2].parse().unwrap();
    let chunk: usize = args.get(4).map(|s| s.parse().unwrap()).unwrap_or(0);
    let props = sz_deflate::DeflateProps::with_level(level);
    for t in args[3].split(',') {
        let threads: usize = t.parse().unwrap();
        let mut out = Vec::with_capacity(data.len());
        let st = Instant::now();
        let r = sz_deflate::compress_parallel(&mut &data[..], &mut out, &props, threads, chunk, None).unwrap();
        let dt = st.elapsed().as_secs_f64();
        println!(
            "level {level} threads {threads:2}: {} -> {} bytes in {:.3}s = {:.1} MB/s",
            r.in_size,
            r.out_size,
            dt,
            data.len() as f64 / dt / 1e6
        );
    }
}
