//! Filter throughput benchmark: `cargo run --release -p sz-filters --example bench [file]`.
//! Prints MB/s for encode/decode of each filter on the given file (default: a few large
//! universal binaries from /usr/bin + /usr/lib/dyld, which contain x86_64 and arm64 code).

use std::time::Instant;
use sz_core::Filter;
use sz_filters::*;

fn load() -> Vec<u8> {
    if let Some(p) = std::env::args().nth(1) {
        return std::fs::read(p).expect("read input");
    }
    let mut v = Vec::new();
    for p in [
        "/usr/bin/vim",
        "/usr/bin/sqlite3",
        "/usr/bin/dig",
        "/usr/lib/dyld",
    ] {
        if let Ok(d) = std::fs::read(p) {
            v.extend(d);
        }
    }
    v
}

fn best_of(n: usize, mut f: impl FnMut() -> f64) -> f64 {
    (0..n).map(|_| f()).fold(f64::MAX, f64::min)
}

fn mbps(bytes: usize, secs: f64) -> f64 {
    bytes as f64 / secs / 1e6
}

fn bench_filter(name: &str, data: &[u8], mut make: impl FnMut(bool) -> Box<dyn Filter>) {
    let mut buf = data.to_vec();
    // CFilterCoder-like: 1 MiB blocks
    let run = |buf: &mut Vec<u8>, f: &mut Box<dyn Filter>| {
        f.init().unwrap();
        let t = Instant::now();
        let mut pos = 0;
        while pos < buf.len() {
            let end = (pos + (1 << 20)).min(buf.len());
            let n = f.filter(&mut buf[pos..end]);
            pos += if n == 0 { end - pos } else { n };
        }
        t.elapsed().as_secs_f64()
    };
    let mut e = make(true);
    let te = best_of(5, || {
        buf.copy_from_slice(data);
        run(&mut buf, &mut e)
    });
    let enc = buf.clone();
    let mut d = make(false);
    let td = best_of(5, || {
        buf.copy_from_slice(&enc);
        run(&mut buf, &mut d)
    });
    assert!(buf == data, "{name}: round trip failed");
    println!(
        "{name:8} encode {:8.0} MB/s   decode {:8.0} MB/s",
        mbps(data.len(), te),
        mbps(data.len(), td)
    );
}

fn main() {
    let data = load();
    println!("input: {} bytes", data.len());
    for k in BranchKind::ALL {
        bench_filter(k.name(), &data, |e| Box::new(BranchFilter::new(k, e)));
    }
    bench_filter("Delta:4", &data, |e| {
        let mut f = DeltaFilter::new(e);
        f.set_distance(4).unwrap();
        Box::new(f)
    });
    bench_filter("Swap4", &data, |_| Box::new(ByteSwap::new(4)));

    // BCJ2
    let mut s: [Vec<u8>; 4] = Default::default();
    let te = best_of(10, || {
        for x in s.iter_mut() {
            x.clear();
        }
        let [m, c, j, r] = &mut s;
        let mut inp = &data[..];
        let t = Instant::now();
        Bcj2Encoder::new()
            .encode(&mut inp, m, c, j, r, Some(data.len() as u64), None)
            .unwrap();
        t.elapsed().as_secs_f64()
    });
    let mut out = Vec::with_capacity(data.len());
    let td = best_of(10, || {
        out.clear();
        let [mut a, mut b, mut c, mut e] = [&s[0][..], &s[1][..], &s[2][..], &s[3][..]];
        let t = Instant::now();
        Bcj2Decoder::new()
            .decode(
                &mut a,
                &mut b,
                &mut c,
                &mut e,
                &mut out,
                Some(data.len() as u64),
                None,
            )
            .unwrap();
        t.elapsed().as_secs_f64()
    });
    assert!(out == data);
    println!(
        "BCJ2     encode {:8.0} MB/s   decode {:8.0} MB/s",
        mbps(data.len(), te),
        mbps(data.len(), td)
    );
}
