//! Decoder benchmark: decodes the packed stream of a single-file `.7z` (made with `-mhc=off`,
//! coder LZMA or LZMA2) several times and prints MB/s of unpacked output.
//!
//! usage: lzma_dec_bench <file.7z> <unpacked_size> [threads] [iterations]

use std::time::Instant;
use sz_core::Decoder;
use sz_lzma::{Lzma2Decoder, LzmaDecoder};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let a = std::fs::read(&args[1]).unwrap();
    let size: u64 = args[2].parse().unwrap();
    let threads: u32 = args.get(3).map(|s| s.parse().unwrap()).unwrap_or(1);
    let iters: usize = args.get(4).map(|s| s.parse().unwrap()).unwrap_or(3);
    let next_off = u64::from_le_bytes(a[12..20].try_into().unwrap()) as usize;
    let stream = &a[32..32 + next_off];
    let hdr = &a[32 + next_off..];
    let mut best = f64::MAX;
    for _ in 0..iters {
        let mut dec: Box<dyn Decoder> =
            if let Some(i) = hdr.windows(3).position(|w| w == [0x21, 0x21, 0x01]) {
                let mut d = Lzma2Decoder::new();
                d.set_decoder_props(&hdr[i + 3..i + 4]).unwrap();
                d.set_num_threads(threads);
                Box::new(d)
            } else {
                let i = hdr.windows(5).position(|w| w == [0x23, 0x03, 0x01, 0x01, 0x05]).unwrap();
                let mut d = LzmaDecoder::new();
                d.set_decoder_props(&hdr[i + 5..i + 10]).unwrap();
                Box::new(d)
            };
        dec.set_finish_mode(true);
        let mut inp: &[u8] = stream;
        let t = Instant::now();
        dec.decode(&mut inp, &mut std::io::sink(), Some(size), None).unwrap();
        let el = t.elapsed().as_secs_f64();
        best = best.min(el);
    }
    println!("{:.1} MB/s ({:.3} s, {} bytes)", size as f64 / best / 1e6, best, size);
}
