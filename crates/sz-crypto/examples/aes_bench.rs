//! Release-mode single-thread throughput of the AES filters and the zip encryption filters
//! (compare with `7zz b -mm=aes256cbc -mmt1`; columns there are encode / decode MB/s).
//! Usage: cargo run --release -p sz-crypto --example aes_bench [buf_log2=20] [total_MiB=2048]

use std::time::Instant;
use sz_core::codec::{CryptoFilter, Filter};
use sz_crypto::{AesCbcDecoder, AesCbcEncoder, AesCtr, WzAesDecoder, WzAesEncoder, ZipCryptoDecoder};

fn bench(name: &str, f: &mut dyn Filter, buf: &mut [u8], total: usize) {
    let iters = (total / buf.len()).max(1);
    f.filter(buf); // warm up
    let t = Instant::now();
    for _ in 0..iters {
        let n = f.filter(buf);
        assert_eq!(n, buf.len());
    }
    let secs = t.elapsed().as_secs_f64();
    println!("{name:<22} {:>8.0} MB/s", (iters * buf.len()) as f64 / secs / 1e6);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let log2: u32 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(20);
    let total = args.get(2).and_then(|s| s.parse::<usize>().ok()).unwrap_or(2048) << 20;
    let mut buf: Vec<u8> = (0..1usize << log2).map(|i| (i.wrapping_mul(2654435761) >> 7) as u8).collect();
    println!("buffer 2^{log2} bytes, 1 thread, hw AES: {}", sz_crypto::aes_hw_supported());
    let key = [0x5Au8; 32];
    let iv = [0x33u8; 16];
    for (algo, tag) in [(1u32, "sw"), (2, "hw")] {
        if algo == 2 && !sz_crypto::aes_hw_supported() {
            continue;
        }
        let mut e = AesCbcEncoder::with_key_size(32);
        e.set_algo(algo).unwrap();
        e.set_key(&key).unwrap();
        e.set_iv(&iv);
        e.init().unwrap();
        bench(&format!("AES256-CBC enc ({tag})"), &mut e, &mut buf, total / if algo == 1 { 8 } else { 1 });
        let mut d = AesCbcDecoder::with_key_size(32);
        d.set_algo(algo).unwrap();
        d.set_key(&key).unwrap();
        d.set_iv(&iv);
        d.init().unwrap();
        bench(&format!("AES256-CBC dec ({tag})"), &mut d, &mut buf, total * if algo == 1 { 1 } else { 4 } / if algo == 1 { 8 } else { 1 });
        let mut c = AesCtr::with_key_size(32);
        c.set_algo(algo).unwrap();
        c.set_key(&key).unwrap();
        c.set_iv(&iv);
        c.init().unwrap();
        bench(&format!("AES256-CTR ({tag})"), &mut c, &mut buf, total * if algo == 1 { 1 } else { 4 } / if algo == 1 { 8 } else { 1 });
    }
    let mut we = WzAesEncoder::new();
    we.set_password(b"password");
    let hdr = we.write_header();
    we.init().unwrap();
    bench("WinZip AES-256 enc", &mut we, &mut buf, total);
    let mut wd = WzAesDecoder::new();
    wd.set_password(b"password");
    let ss = wd.salt_size();
    assert!(wd.read_header(&hdr[..ss], &[hdr[ss], hdr[ss + 1]]).unwrap());
    wd.init().unwrap();
    bench("WinZip AES-256 dec", &mut wd, &mut buf, total);
    let mut zd = ZipCryptoDecoder::new();
    zd.set_password(b"password");
    bench("ZipCrypto dec", &mut zd, &mut buf, total / 4);
}
