//! Test helpers: locating the reference `7zz` built from 7z2606-src and generating corpora.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Path to the reference 7-Zip binary (`reference/7zz` at the workspace root), or `None`
/// (tests that need it should print a note and return early).
pub fn reference_7zz() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("RUSTYZIP_REF_7ZZ") {
        let p = PathBuf::from(p);
        if p.exists() {
            return Some(p);
        }
    }
    let p = workspace_root().join("reference/7zz");
    p.exists().then_some(p)
}

pub fn workspace_root() -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.pop();
    p
}

/// Runs reference 7zz with args; panics with output on failure. Returns stdout.
pub fn run_7zz(args: &[&str], cwd: Option<&Path>) -> String {
    let exe = reference_7zz().expect("reference 7zz missing");
    let mut c = Command::new(exe);
    c.args(args);
    if let Some(d) = cwd {
        c.current_dir(d);
    }
    let out = c.output().expect("run 7zz");
    if !out.status.success() {
        panic!("7zz {:?} failed: {}\n{}", args, String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    }
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Runs 7zz and returns (success, stdout+stderr) without panicking.
pub fn try_7zz(args: &[&str], cwd: Option<&Path>) -> (bool, String) {
    let exe = reference_7zz().expect("reference 7zz missing");
    let mut c = Command::new(exe);
    c.args(args);
    if let Some(d) = cwd {
        c.current_dir(d);
    }
    let out = c.output().expect("run 7zz");
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), s)
}

/// Deterministic xorshift PRNG.
pub struct Rng(u64);
impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed.wrapping_mul(0x9E3779B97F4A7C15) | 1)
    }
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n.max(1)
    }
}

/// Kinds of synthetic test data.
#[derive(Clone, Copy, Debug)]
pub enum DataKind {
    Zeros,
    Random,
    /// English-like text with repetition (compressible ~3x).
    Text,
    /// Mix of runs, text and random segments.
    Mixed,
    /// Pseudo executable-like data with x86/ARM64 branch patterns.
    Binary,
}

const WORDS: &[&str] = &[
    "the",
    "quick",
    "brown",
    "fox",
    "jumps",
    "over",
    "lazy",
    "dog",
    "archive",
    "compression",
    "seven",
    "zip",
    "rust",
    "port",
    "stream",
    "header",
    "block",
    "dictionary",
    "match",
    "literal",
    "length",
    "distance",
    "huffman",
    "entropy",
    "window",
    "buffer",
    "file",
    "folder",
    "\n",
    ", ",
    ". ",
    "data",
    "and",
    "of",
    "to",
];

pub fn gen_data(kind: DataKind, len: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng::new(seed);
    let mut v = Vec::with_capacity(len);
    match kind {
        DataKind::Zeros => v.resize(len, 0),
        DataKind::Random => {
            while v.len() < len {
                v.extend_from_slice(&r.next_u64().to_le_bytes());
            }
            v.truncate(len);
        }
        DataKind::Text => {
            while v.len() < len {
                let w = WORDS[r.below(WORDS.len() as u64) as usize];
                v.extend_from_slice(w.as_bytes());
                v.push(b' ');
            }
            v.truncate(len);
        }
        DataKind::Mixed => {
            while v.len() < len {
                let seg = 1 + r.below(5000) as usize;
                match r.below(4) {
                    0 => v.extend(std::iter::repeat_n(r.next_u64() as u8, seg)),
                    1 => v.extend(gen_data(DataKind::Text, seg, r.next_u64())),
                    2 => v.extend(gen_data(DataKind::Random, seg, r.next_u64())),
                    _ => {
                        // copy from earlier
                        if v.len() > 10 {
                            let start = r.below(v.len() as u64) as usize;
                            let n = seg.min(v.len() - start);
                            let chunk = v[start..start + n].to_vec();
                            v.extend(chunk);
                        }
                    }
                }
            }
            v.truncate(len);
        }
        DataKind::Binary => {
            while v.len() < len {
                match r.below(3) {
                    0 => {
                        v.push(0xE8);
                        v.extend_from_slice(&((r.below(1 << 16) as u32).wrapping_sub(1 << 15)).to_le_bytes());
                    }
                    1 => {
                        // ARM64 BL
                        let ins = 0x9400_0000u32 | (r.below(1 << 20) as u32);
                        v.extend_from_slice(&ins.to_le_bytes());
                    }
                    _ => v.extend(gen_data(DataKind::Text, 16, r.next_u64())),
                }
            }
            v.truncate(len);
        }
    }
    v
}

/// Standard small corpus: (name, data).
pub fn small_corpus() -> Vec<(String, Vec<u8>)> {
    let mut out = vec![("empty".to_string(), Vec::new()), ("one".to_string(), vec![b'a'])];
    let kinds = [DataKind::Zeros, DataKind::Random, DataKind::Text, DataKind::Mixed, DataKind::Binary];
    let sizes = [1usize, 100, 4096, 65_537, 300_000, 1_500_000];
    for (ki, k) in kinds.iter().enumerate() {
        for (si, &s) in sizes.iter().enumerate() {
            out.push((format!("{k:?}_{s}"), gen_data(*k, s, (ki * 31 + si) as u64 + 7)));
        }
    }
    out
}

/// Writes the corpus files into `dir` (with a nested folder) and returns their relative paths.
pub fn write_tree(dir: &Path, files: &[(String, Vec<u8>)]) -> Vec<String> {
    let mut names = Vec::new();
    for (i, (n, d)) in files.iter().enumerate() {
        let rel = if i % 3 == 0 { format!("sub/{n}.bin") } else { format!("{n}.bin") };
        let p = dir.join(&rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, d).unwrap();
        names.push(rel);
    }
    names
}

/// Compares two directory trees byte-for-byte; returns list of differences.
pub fn diff_trees(a: &Path, b: &Path) -> Vec<String> {
    let mut diffs = Vec::new();
    fn walk(base: &Path, p: &Path, out: &mut Vec<PathBuf>) {
        if let Ok(rd) = std::fs::read_dir(p) {
            for e in rd.flatten() {
                let path = e.path();
                out.push(path.strip_prefix(base).unwrap().to_path_buf());
                if path.is_dir() {
                    walk(base, &path, out);
                }
            }
        }
    }
    let mut la = Vec::new();
    let mut lb = Vec::new();
    walk(a, a, &mut la);
    walk(b, b, &mut lb);
    la.sort();
    lb.sort();
    if la != lb {
        diffs.push(format!("file lists differ: {la:?} vs {lb:?}"));
        return diffs;
    }
    for rel in la {
        let pa = a.join(&rel);
        let pb = b.join(&rel);
        if pa.is_file() && std::fs::read(&pa).ok() != std::fs::read(&pb).ok() {
            diffs.push(format!("content differs: {}", rel.display()));
        }
    }
    diffs
}
