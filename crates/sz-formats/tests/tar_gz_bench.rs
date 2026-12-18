//! Benchmarks (ignored by default; run with
//! `cargo test --release -p sz-formats --test tar_gz_bench -- --ignored --nocapture`):
//! * gzip compression: ours serial (mt=1), ours parallel (mt=N), `gzip -6`, `7zz a -tgzip`;
//! * gzip decompression: ours vs `gzip -dc` / `7zz t`;
//! * tar extraction to disk (many small files + one large file): ours vs `bsdtar -xf` / `7zz x`.

#[path = "tar_common/mod.rs"]
mod common;

use common::*;
use std::fs::File;
use std::io::{BufWriter, Cursor, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use sz_core::stream::FileInStream;
use sz_core::{AskMode, ExtractCallback, InArchive, OpResult, OutArchive, Progress, PropId, PropValue, Result};
use sz_formats::gz::GzHandler;
use sz_formats::tar::TarHandler;

fn time<T>(f: impl FnOnce() -> T) -> (T, f64) {
    let t = Instant::now();
    let r = f();
    (r, t.elapsed().as_secs_f64())
}

fn mbps(bytes: usize, secs: f64) -> String {
    format!("{secs:7.3} s  {:8.1} MB/s", bytes as f64 / secs / 1e6)
}

fn gz_compress(data: &[u8], mt: u32, level: u32) -> Vec<u8> {
    let mut h = GzHandler::new();
    h.set_properties(&[("mt".into(), PropValue::U32(mt)), ("x".into(), PropValue::U32(level))]).unwrap();
    let items = vec![new_file("f.bin", data.len() as u64, fixed_time(), None)];
    let mut out = Cursor::new(Vec::with_capacity(data.len() / 2));
    h.update(&mut out, &items, &MemUpdate::new(vec![Some(data.to_vec())])).unwrap();
    out.into_inner()
}

#[test]
#[ignore]
fn bench_gzip() {
    if !have_7zz() {
        return;
    }
    let t = tmpdir();
    let n = 256 << 20;
    let data = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, n, 81);
    let src = t.path().join("f.bin");
    std::fs::write(&src, &data).unwrap();
    let cpus = sz_formats::common::sys::number_of_processors();
    println!("input: {} MiB mixed data, {cpus} cpus", n >> 20);

    let (ser, s1) = time(|| gz_compress(&data, 1, 6));
    println!("compress  ours mt=1 -x6      {}  -> {} bytes", mbps(n, s1), ser.len());
    let (par, s2) = time(|| gz_compress(&data, cpus, 6));
    println!("compress  ours mt={cpus:<2} -x6     {}  -> {} bytes", mbps(n, s2), par.len());
    if have_tool("gzip") {
        let (_, s) = time(|| sh(t.path(), "gzip -6 -c f.bin > g.gz"));
        println!("compress  gzip -6            {}  -> {} bytes", mbps(n, s), std::fs::metadata(t.path().join("g.gz")).unwrap().len());
    }
    let (_, s) = time(|| sz_testutil::run_7zz(&["a", "-tgzip", "-mx5", "z.gz", "f.bin"], Some(t.path())));
    println!("compress  7zz -tgzip -mx5    {}  -> {} bytes", mbps(n, s), std::fs::metadata(t.path().join("z.gz")).unwrap().len());

    let p = t.path().join("ours.gz");
    std::fs::write(&p, &par).unwrap();
    let (_, s) = time(|| {
        let mut h = open_path(Box::new(GzHandler::new()), &p).unwrap();
        let r = test_all(h.as_mut());
        assert_eq!(r[&0], OpResult::Ok);
    });
    println!("decompress ours (test)       {}", mbps(n, s));
    if have_tool("gzip") {
        let (_, s) = time(|| sh(t.path(), "gzip -dc ours.gz > /dev/null"));
        println!("decompress gzip -dc          {}", mbps(n, s));
    }
    let (_, s) = time(|| sz_testutil::run_7zz(&["t", p.to_str().unwrap()], None));
    println!("decompress 7zz t             {}", mbps(n, s));
}

/// Extracts to disk (like 7-Zip's CArchiveExtractCallback, minimal: files + dirs).
struct DiskExtract {
    root: PathBuf,
    paths: Vec<(String, bool)>,
}

impl Progress for DiskExtract {}

impl ExtractCallback for DiskExtract {
    fn get_stream(&self, index: u32, mode: AskMode) -> Result<Option<Box<dyn Write + Send>>> {
        if mode != AskMode::Extract {
            return Ok(None);
        }
        let (p, is_dir) = &self.paths[index as usize];
        let full = self.root.join(p);
        if *is_dir {
            std::fs::create_dir_all(&full)?;
            return Ok(None);
        }
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent)?;
        }
        Ok(Some(Box::new(BufWriter::with_capacity(1 << 16, File::create(full)?))))
    }
    fn set_operation_result(&self, _index: u32, result: OpResult, _e: bool) -> Result<()> {
        assert_eq!(result, OpResult::Ok);
        Ok(())
    }
}

fn extract_ours(arc: &Path, out: &Path) {
    let s = Arc::new(FileInStream::open(arc).unwrap());
    let mut h: Box<dyn InArchive> = Box::new(TarHandler::new());
    h.open(s, None, &sz_core::NoOpenCallback).unwrap();
    let paths = (0..h.num_items())
        .map(|i| {
            let p = prop_str(h.as_ref(), i, PropId::Path).unwrap();
            let d = h.item_property(i, PropId::IsDir).unwrap() == PropValue::Bool(true);
            (p, d)
        })
        .collect();
    let cb = DiskExtract { root: out.to_path_buf(), paths };
    h.extract(None, false, &cb).unwrap();
}

#[test]
#[ignore]
fn bench_tar_extract() {
    if !have_7zz() || !have_tool("bsdtar") {
        return;
    }
    let t = tmpdir();
    let src = t.path().join("src");
    let mut total = 0usize;
    for d in 0..100 {
        let dir = src.join(format!("d{d:03}"));
        std::fs::create_dir_all(&dir).unwrap();
        for f in 0..200 {
            let data = sz_testutil::gen_data(sz_testutil::DataKind::Text, 1000 + (f * 37) % 8000, (d * 1000 + f) as u64);
            total += data.len();
            std::fs::write(dir.join(format!("f{f:03}.txt")), &data).unwrap();
        }
    }
    let big = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 512 << 20, 82);
    total += big.len();
    std::fs::write(src.join("big.bin"), &big).unwrap();
    drop(big);
    sh(t.path(), "bsdtar -cf x.tar -C src .");
    println!("tar: 20000 small files + 512 MiB file, {} MB total", total / 1_000_000);
    let arc = t.path().join("x.tar");
    for (name, run) in [("ours", 0), ("bsdtar -xf", 1), ("7zz x", 2)] {
        let out = t.path().join(format!("out{run}"));
        std::fs::create_dir_all(&out).unwrap();
        let (_, s) = time(|| match run {
            0 => extract_ours(&arc, &out),
            1 => {
                sh(&out, &format!("bsdtar -xf {}", arc.display()));
            }
            _ => {
                sz_testutil::run_7zz(&["x", "-y", &format!("-o{}", out.display()), arc.to_str().unwrap()], None);
            }
        });
        println!("extract {name:<12} {}", mbps(total, s));
        std::fs::remove_dir_all(&out).unwrap();
    }
}
