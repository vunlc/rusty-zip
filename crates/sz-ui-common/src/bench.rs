//! Port of the framework parts of 7z2606-src/CPP/7zip/UI/Common/Bench.cpp: benchmark
//! parameters (`-mm`, `-mmt`, `-md`, iterations), the hash speed test (the "-mm=CRC32" mode of
//! `7z b`) and the rating helpers (GetUsage / MyMultDiv64 style math).
//!
//! The LZMA compression benchmark (default `7z b`) needs the LZMA encoder of sz-lzma, which
//! is not ported yet; [`run_benchmark`] returns `Unsupported` for it.

use crate::load_codecs::Codecs;
use std::time::Instant;
use sz_core::{Result, SzError};

/// Benchmark options (CBenchOptions + method props).
#[derive(Debug, Clone)]
pub struct BenchOptions {
    /// `-mm=` method ("LZMA" default, or a hash name like "CRC32", "*" = all hashes).
    pub method: String,
    pub num_threads: u32,
    pub num_iterations: u32,
    /// log2 of the largest buffer for hash tests (`-md`), default 2^22 like 7-Zip's table end.
    pub dict_log: u32,
}

impl Default for BenchOptions {
    fn default() -> Self {
        BenchOptions { method: "LZMA".into(), num_threads: 1, num_iterations: 1, dict_log: 22 }
    }
}

/// One measured line.
#[derive(Debug, Clone)]
pub struct BenchLine {
    pub method: String,
    pub size_log: u32,
    pub usage_percent: u64,
    pub speed_mb_s: u64,
}

/// Progress / output callback (IBenchPrintCallback + IBenchCallback).
pub trait BenchUi: Sync {
    fn check_break(&self) -> Result<()> {
        Ok(())
    }
    fn method_start(&self, _method: &str, _num_threads: u32) -> Result<()> {
        Ok(())
    }
    fn line(&self, _line: &BenchLine) -> Result<()> {
        Ok(())
    }
}

/// Runs the hash benchmark for one hasher: hashes a buffer of 2^size_log bytes repeatedly
/// for ~`min_time_ms` and returns MB/s.
pub fn hash_speed(info: &sz_core::HashInfo, size_log: u32, num_threads: u32, min_time_ms: u64) -> (u64, u64) {
    let size = 1usize << size_log;
    let mut data = vec![0u8; size];
    // RandGen: deterministic pseudo-random data
    let mut x: u32 = 0x1234_5678;
    for b in data.iter_mut() {
        x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        *b = (x >> 16) as u8;
    }
    let threads = num_threads.max(1) as usize;
    let start = Instant::now();
    let total: u64 = std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                let data = &data;
                s.spawn(move || {
                    let mut h = (info.create)();
                    let mut done = 0u64;
                    let t0 = Instant::now();
                    loop {
                        h.update(data);
                        done += data.len() as u64;
                        if done >= (1 << 26) && t0.elapsed().as_millis() as u64 >= min_time_ms {
                            break;
                        }
                        if t0.elapsed().as_millis() as u64 >= min_time_ms * 4 {
                            break;
                        }
                    }
                    let _ = h.finalize();
                    done
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap_or(0)).sum()
    });
    let el = start.elapsed().as_secs_f64().max(1e-9);
    ((total as f64 / el / 1_000_000.0) as u64, 100 * threads as u64)
}

/// Benchmark entry point (`b` command / GUI benchmark dialog).
pub fn run_benchmark(codecs: &Codecs, opts: &BenchOptions, ui: &dyn BenchUi) -> Result<Vec<BenchLine>> {
    let m = opts.method.as_str();
    let hashers: Vec<&'static sz_core::HashInfo> = if m == "*" {
        codecs.hashers.clone()
    } else if let Some(h) = codecs.find_hasher(m) {
        vec![h]
    } else if m.eq_ignore_ascii_case("LZMA") || m.eq_ignore_ascii_case("LZMA2") || m.is_empty() {
        return Err(SzError::Unsupported("LZMA benchmark needs the LZMA encoder (not ported yet); use -mm=CRC32".into()));
    } else {
        return Err(SzError::Unsupported(format!("benchmark method {m}")));
    };
    let mut lines = Vec::new();
    for h in hashers {
        ui.method_start(h.name, opts.num_threads)?;
        for _ in 0..opts.num_iterations.max(1) {
            for size_log in 10..=opts.dict_log.max(10) {
                ui.check_break()?;
                let (speed, usage) = hash_speed(h, size_log, opts.num_threads, 50);
                let l = BenchLine { method: h.name.to_string(), size_log, usage_percent: usage, speed_mb_s: speed };
                ui.line(&l)?;
                lines.push(l);
            }
        }
    }
    Ok(lines)
}
