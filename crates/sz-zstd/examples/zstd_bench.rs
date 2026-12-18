//! `cargo run --release --example zstd_bench -- file.zst [iterations]`: decode throughput.
use std::io::Write;
use sz_core::Decoder;

struct Sink(u64);
impl Write for Sink {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0 += b.len() as u64;
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let data = std::fs::read(&args[1]).unwrap();
    let iters: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(3);
    let mut dec = sz_zstd::ZstdDecoder::new();
    let mut best = f64::MAX;
    let mut out = 0;
    for _ in 0..iters {
        let mut sink = Sink(0);
        let t = std::time::Instant::now();
        dec.decode(&mut &data[..], &mut sink, None, None).unwrap();
        best = best.min(t.elapsed().as_secs_f64());
        out = sink.0;
    }
    println!("{} -> {} bytes, best {:.3}s, {:.0} MB/s (output)", data.len(), out, best, out as f64 / best / 1e6);
}
