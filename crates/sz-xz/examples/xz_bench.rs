//! Benchmark / info helper for the xz decoder (no 7-Zip counterpart).
//! Usage: xz_bench <file.xz> [threads] [iterations]

use std::io::Write;
use std::time::Instant;

use sz_core::Decoder;
use sz_core::stream::MemInStream;
use sz_xz::{XzDecoder, parse_xz_index};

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
    let threads: u32 = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(1);
    let iters: u32 = args.get(3).map(|s| s.parse().unwrap()).unwrap_or(1);
    match parse_xz_index(&MemInStream::new(data.clone())) {
        Ok(info) => println!(
            "index: streams={} blocks={} unpack={} checks={:#x}",
            info.streams.len(),
            info.num_blocks(),
            info.unpack_size(),
            info.check_types_mask()
        ),
        Err(e) => println!("index: error {e:?}"),
    }
    let mut best = f64::MAX;
    for _ in 0..iters {
        let mut d = XzDecoder::new();
        d.set_num_threads(threads);
        let mut sink = Sink(0);
        let t = Instant::now();
        let r = d.decode(&mut &data[..], &mut sink, None, None);
        let el = t.elapsed().as_secs_f64();
        best = best.min(el);
        let st = d.stat();
        println!(
            "res={:?} out={} in={} streams={} blocks={} method={} mt={} time={:.3}s {:.1} MB/s",
            r,
            sink.0,
            st.in_size,
            st.num_streams,
            st.num_blocks,
            st.method_string(),
            st.is_mt,
            el,
            sink.0 as f64 / el / 1e6
        );
    }
    println!("best {:.3}s", best);
}
