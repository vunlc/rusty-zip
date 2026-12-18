//! Benchmark helper: `bz2bench c|d <level> <threads> <in> <out>` (compress / decompress files)
//! and reports MB/s of uncompressed data.
use std::io::{BufReader, BufWriter, Read, Write};
use std::time::Instant;

use sz_bzip2::{BZip2Decoder, BZip2Encoder};
use sz_core::{CoderPropId, Decoder, Encoder, PropValue};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let mode = &a[1];
    let level: u32 = a[2].parse().unwrap();
    let threads: u32 = a[3].parse().unwrap();
    let mut inp = BufReader::with_capacity(1 << 20, std::fs::File::open(&a[4]).unwrap());
    let mut out = BufWriter::with_capacity(1 << 20, std::fs::File::create(&a[5]).unwrap());
    let t = Instant::now();
    if mode == "c" {
        let mut e = BZip2Encoder::new();
        e.set_props(&[(CoderPropId::Level, PropValue::U32(level)), (CoderPropId::NumThreads, PropValue::U32(threads))])
            .unwrap();
        e.encode(&mut inp as &mut dyn Read, &mut out, None, None).unwrap();
    } else {
        let mut d = BZip2Decoder::new();
        d.set_num_threads(threads);
        d.set_decode_all_streams(true);
        d.decode(&mut inp, &mut out, None, None).unwrap();
    }
    out.flush().unwrap();
    let el = t.elapsed().as_secs_f64();
    let unpacked = if mode == "c" { std::fs::metadata(&a[4]).unwrap().len() } else { std::fs::metadata(&a[5]).unwrap().len() };
    println!("{:.3} s  {:.1} MB/s", el, unpacked as f64 / el / 1e6);
}
