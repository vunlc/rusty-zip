//! Zip benchmark: RustyZip's zip handler (port of 7z2606-src/CPP/7zip/Archive/Zip) against
//! `reference/7zz` and macOS `ditto`.
//!
//! Usage: `cargo run --release -p sz-formats --example zip_bench -- [WORK_DIR] [--small N]
//! [--big-mib M] [--skip-ditto]`. Data sets (created once in WORK_DIR): N small text files of
//! ~4 KiB (default 20000) and one M MiB mixed file (default 1024).

use std::fs::File;
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Instant;
use sz_core::{
    AskMode, ExtractCallback, FileTime, InArchive, InStreamRef, OpResult, OutArchive, PropId, PropValue, UpdateCallback, UpdateItem,
};
use sz_formats::zip::ZipHandler;

struct Row {
    data: String,
    op: &'static str,
    tool: String,
    secs: f64,
    size: Option<u64>,
}

fn gen_small(dir: &Path, n: usize) {
    for i in 0..n {
        let p = dir.join(format!("d{:03}/f{i:05}.txt", i % 200));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        let len = 2048 + (i * 7919) % 4096;
        std::fs::write(p, sz_testutil::gen_data(sz_testutil::DataKind::Text, len, i as u64)).unwrap();
    }
}

fn gen_big(dir: &Path, mib: usize) {
    std::fs::create_dir_all(dir).unwrap();
    let mut f = BufWriter::new(File::create(dir.join("big.bin")).unwrap());
    // 64 MiB chunks of mixed data with different seeds
    for c in 0..mib.div_ceil(64) {
        let len = (64usize << 20).min((mib << 20) - c * (64 << 20));
        f.write_all(&sz_testutil::gen_data(sz_testutil::DataKind::Mixed, len, 1000 + c as u64)).unwrap();
    }
    f.flush().unwrap();
}

struct Entry {
    rel: String,
    path: PathBuf,
    is_dir: bool,
    size: u64,
    mode: u32,
    mtime: FileTime,
}

fn walk(base: &Path) -> Vec<Entry> {
    use std::os::unix::fs::MetadataExt;
    fn rec(base: &Path, p: &Path, out: &mut Vec<Entry>) {
        let mut v: Vec<_> = std::fs::read_dir(p).unwrap().flatten().map(|e| e.path()).collect();
        v.sort();
        for path in v {
            let md = std::fs::symlink_metadata(&path).unwrap();
            let rel = path.strip_prefix(base).unwrap().to_string_lossy().into_owned();
            out.push(Entry {
                rel,
                path: path.clone(),
                is_dir: md.is_dir(),
                size: if md.is_dir() { 0 } else { md.len() },
                mode: md.mode(),
                mtime: FileTime::from_system(md.modified().unwrap()),
            });
            if md.is_dir() {
                rec(base, &path, out);
            }
        }
    }
    let mut out = Vec::new();
    rec(base, base, &mut out);
    out
}

struct FsUpdate<'a>(&'a [Entry]);
impl sz_core::Progress for FsUpdate<'_> {}
impl UpdateCallback for FsUpdate<'_> {
    fn get_stream(&self, item: usize) -> sz_core::Result<Option<Box<dyn Read + Send>>> {
        Ok(Some(Box::new(File::open(&self.0[item].path)?)))
    }
}

fn our_compress(src: &Path, out: &Path, threads: u32) {
    let entries = walk(src);
    let items: Vec<UpdateItem> = entries
        .iter()
        .map(|e| UpdateItem {
            new_data: true,
            new_props: true,
            index_in_archive: None,
            name: e.rel.clone(),
            is_dir: e.is_dir,
            size: e.size,
            attrib: (if e.is_dir { 0x10 } else { 0x20 }) | 0x8000 | (e.mode << 16),
            mtime: Some(e.mtime),
            posix_attrib: Some(e.mode),
            ..Default::default()
        })
        .collect();
    let mut h = ZipHandler::new();
    h.set_properties(&[("x".into(), PropValue::U32(5)), ("mt".into(), PropValue::U32(threads))]).unwrap();
    let mut f = File::create(out).unwrap();
    h.update(&mut f, &items, &FsUpdate(&entries)).unwrap();
}

struct FsExtract {
    dest: PathBuf,
    names: Vec<(String, bool)>,
    parallel: bool,
    bad: std::sync::atomic::AtomicU32,
}
impl sz_core::Progress for FsExtract {}
impl ExtractCallback for FsExtract {
    fn get_stream(&self, index: u32, _mode: AskMode) -> sz_core::Result<Option<Box<dyn Write + Send>>> {
        let (name, is_dir) = &self.names[index as usize];
        let p = self.dest.join(name);
        if *is_dir {
            std::fs::create_dir_all(&p)?;
            return Ok(None);
        }
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent)?;
        }
        Ok(Some(Box::new(BufWriter::with_capacity(1 << 20, File::create(&p)?))))
    }
    fn set_operation_result(&self, _index: u32, result: OpResult, _encrypted: bool) -> sz_core::Result<()> {
        if result != OpResult::Ok {
            self.bad.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(())
    }
    fn allow_parallel(&self) -> bool {
        self.parallel
    }
}

fn our_extract(arc: &Path, dest: &Path, parallel: bool) {
    let mut h = ZipHandler::new();
    let s: InStreamRef = Arc::new(sz_core::stream::FileInStream::open(arc).unwrap());
    h.open(s, None, &sz_core::NoOpenCallback).unwrap();
    let names = (0..h.num_items())
        .map(|i| {
            let PropValue::Str(n) = h.item_property(i, PropId::Path).unwrap() else { panic!() };
            let d = h.item_property(i, PropId::IsDir).unwrap() == PropValue::Bool(true);
            (n, d)
        })
        .collect();
    let cb = FsExtract { dest: dest.to_path_buf(), names, parallel, bad: Default::default() };
    h.extract(None, false, &cb).unwrap();
    assert_eq!(cb.bad.load(std::sync::atomic::Ordering::Relaxed), 0, "extraction errors");
}

fn run(cmd: &mut Command) {
    let o = cmd.output().unwrap();
    assert!(o.status.success(), "{cmd:?}: {}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
}

fn time<F: FnOnce()>(f: F) -> f64 {
    let t = Instant::now();
    f();
    t.elapsed().as_secs_f64()
}

fn rm(p: &Path) {
    if p.is_dir() {
        std::fs::remove_dir_all(p).unwrap();
    } else if p.exists() {
        std::fs::remove_file(p).unwrap();
    }
}

fn same_tree(a: &Path, b: &Path) -> bool {
    let (x, y) = (walk(a), walk(b));
    x.len() == y.len()
        && x.iter().zip(&y).all(|(p, q)| p.rel == q.rel && p.size == q.size)
        && x.iter().filter(|e| !e.is_dir).all(|e| std::fs::read(&e.path).unwrap() == std::fs::read(b.join(&e.rel)).unwrap())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut work = std::env::temp_dir().join("rustyzip_zip_bench");
    let mut small = 20_000usize;
    let mut big_mib = 1024usize;
    let mut skip_ditto = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--small" => {
                i += 1;
                small = args[i].parse().unwrap();
            }
            "--big-mib" => {
                i += 1;
                big_mib = args[i].parse().unwrap();
            }
            "--skip-ditto" => skip_ditto = true,
            a => work = PathBuf::from(a),
        }
        i += 1;
    }
    let threads = sz_formats::common::sys::number_of_processors();
    let sevenzz = sz_testutil::reference_7zz();
    let ditto = Path::new("/usr/bin/ditto").exists() && !skip_ditto;
    std::fs::create_dir_all(&work).unwrap();
    let sets = [
        (format!("{small} x ~4 KiB text"), work.join(format!("small{small}")), true),
        (format!("1 x {big_mib} MiB mixed"), work.join(format!("big{big_mib}")), false),
    ];
    let mut rows = Vec::new();
    for (label, src, is_small) in &sets {
        let marker = src.with_extension("done");
        if !marker.exists() {
            rm(src);
            eprintln!("generating {label} in {}", src.display());
            if *is_small {
                gen_small(src, small)
            } else {
                gen_big(src, big_mib)
            }
            std::fs::write(&marker, b"").unwrap();
        }
        // warm the page cache so that the first tool measured is not penalized
        for e in walk(src).iter().filter(|e| !e.is_dir) {
            std::io::copy(&mut File::open(&e.path).unwrap(), &mut std::io::sink()).unwrap();
        }
        let out = work.join("out");
        rm(&out);
        std::fs::create_dir_all(&out).unwrap();
        let mut push = |op, tool: String, secs: f64, size: Option<u64>| {
            eprintln!("{label:>22} {op:>8} {tool:<28} {secs:8.2} s");
            rows.push(Row { data: label.clone(), op, tool, secs, size });
        };
        let size_of = |p: &Path| std::fs::metadata(p).ok().map(|m| m.len());

        // ---- compression ----
        let a1 = out.join("ours1.zip");
        let t = time(|| our_compress(src, &a1, 1));
        push("compress", "rustyzip mt=1".into(), t, size_of(&a1));
        let an = out.join("oursN.zip");
        let t = time(|| our_compress(src, &an, threads));
        push("compress", format!("rustyzip mt={threads}"), t, size_of(&an));
        let a7 = out.join("7zz.zip");
        if let Some(z) = &sevenzz {
            let a71 = out.join("7zz1.zip");
            let t =
                time(|| run(Command::new(z).args(["a", "-tzip", "-mx=5", "-mmt=1", "-bd", "-bso0"]).arg(&a71).arg(".").current_dir(src)));
            push("compress", "7zz -mx=5 -mmt=1".into(), t, size_of(&a71));
            // item order of `7zz a .` (directory enumeration order) can differ from ours
            if std::fs::read(&a71).unwrap() == std::fs::read(&a1).unwrap() {
                eprintln!("  rustyzip mt=1 archive is byte-identical to 7zz -mmt=1");
            }
            rm(&a71);
            let t = time(|| run(Command::new(z).args(["a", "-tzip", "-mx=5", "-bd", "-bso0"]).arg(&a7).arg(".").current_dir(src)));
            push("compress", "7zz -mx=5".into(), t, size_of(&a7));
        }
        let ad = out.join("ditto.zip");
        if ditto {
            let t = time(|| run(Command::new("/usr/bin/ditto").args(["-c", "-k", "--sequesterRsrc"]).arg(src).arg(&ad)));
            push("compress", "ditto -c -k".into(), t, size_of(&ad));
        }

        // ---- extraction (each tool extracts the same archive: our multi-threaded one) ----
        for (name, par) in [("rustyzip 1 thread", false), ("rustyzip parallel", true)] {
            let d = out.join("x");
            rm(&d);
            let t = time(|| our_extract(&an, &d, par));
            push("extract", name.into(), t, None);
            assert!(same_tree(src, &d), "{name}: extracted tree differs");
            rm(&d);
        }
        if let Some(z) = &sevenzz {
            let d = out.join("x");
            let t = time(|| run(Command::new(z).args(["x", "-bd", "-bso0"]).arg(&an).arg(format!("-o{}", d.display()))));
            push("extract", "7zz x".into(), t, None);
            rm(&d);
        }
        if ditto {
            let d = out.join("x");
            let t = time(|| run(Command::new("/usr/bin/ditto").args(["-x", "-k"]).arg(&an).arg(&d)));
            push("extract", "ditto -x -k".into(), t, None);
            rm(&d);
        }
        rm(&out);
    }
    println!("| data | operation | tool | time (s) | archive size |");
    println!("|---|---|---|---:|---:|");
    for r in rows {
        let size = r.size.map(|s| format!("{:.1} MiB", s as f64 / (1 << 20) as f64)).unwrap_or_default();
        println!("| {} | {} | {} | {:.2} | {} |", r.data, r.op, r.tool, r.secs, size);
    }
}
