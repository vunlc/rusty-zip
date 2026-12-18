//! Differential test: match finders vs the original C LzFind.c / LzFindMt.c (compiled from
//! 7z2606-src/C with the system `cc`, test-only; skipped if `cc` is missing).

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use sz_lzfind::{MatchFinder, MatchFinderApi};
use sz_testutil::{DataKind, gen_data};

fn build_ref() -> Option<PathBuf> {
    static R: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    R.get_or_init(build_ref_inner).clone()
}

fn build_ref_inner() -> Option<PathBuf> {
    let root = sz_testutil::workspace_root();
    let c = root.join("7z2606-src/C");
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("mf_ref");
    let mut cmd = Command::new("cc");
    cmd.args(["-O2", "-o"]).arg(&out).arg(root.join("crates/sz-lzfind/tests/c/mf_ref.c"));
    for f in ["LzFind.c", "LzFindMt.c", "LzFindOpt.c", "CpuArch.c", "Threads.c"] {
        cmd.arg(c.join(f));
    }
    cmd.arg("-I").arg(&c).arg("-lpthread");
    cmd.status().ok()?.success().then_some(out)
}

#[derive(Clone, Copy, Debug)]
pub struct Cfg {
    pub mt: bool,
    pub bt: bool,
    pub nhb: u32,
    pub nhb_min: u32,
    pub hist: u32,
    pub mml: u32,
    pub cut: u32,
    pub zip: bool,
    pub direct: bool,
    pub keep_before: u32,
    pub chunk: usize,
    pub big_hash: bool,
}

fn run_c(exe: &PathBuf, c: &Cfg, data: &[u8]) -> Vec<u8> {
    let args: Vec<String> = [
        c.mt as u32,
        c.bt as u32,
        c.nhb,
        c.nhb_min,
        c.hist,
        c.mml,
        c.cut,
        c.zip as u32,
        c.direct as u32,
        c.keep_before,
        c.chunk as u32,
        c.big_hash as u32,
    ]
    .iter()
    .map(|v| v.to_string())
    .collect();
    let mut child = Command::new(exe).args(&args).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let d = data.to_vec();
    let w = std::thread::spawn(move || {
        let _ = stdin.write_all(&d);
    });
    let out = child.wait_with_output().unwrap();
    w.join().unwrap();
    assert!(out.status.success(), "C ref failed for {c:?}");
    out.stdout
}

struct ChunkReader<'a> {
    data: &'a [u8],
    pos: usize,
    chunk: usize,
}
impl std::io::Read for ChunkReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut n = buf.len().min(self.data.len() - self.pos);
        if self.chunk != 0 {
            n = n.min(self.chunk);
        }
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn drive<M: MatchFinderApi>(mf: &mut M, zip_bt: Option<bool>, out: &mut Vec<u8>, zipmf: Option<&mut MatchFinder>) {
    let _ = zipmf;
    let mut d = vec![0u32; 1024];
    let mut x: u32 = 12345;
    mf.init();
    loop {
        let avail = mf.get_num_available_bytes();
        out.extend_from_slice(&avail.to_le_bytes());
        if avail == 0 {
            break;
        }
        x = x.wrapping_mul(1103515245).wrapping_add(12345);
        if (x >> 16) & 7 == 0 {
            let n = (1 + ((x >> 8) & 31)).min(avail);
            out.extend_from_slice(&u32::MAX.to_le_bytes());
            out.extend_from_slice(&n.to_le_bytes());
            mf.skip(n);
        } else {
            let num = mf.get_matches(&mut d);
            out.extend_from_slice(&(num as u32).to_le_bytes());
            for v in &d[..num] {
                out.extend_from_slice(&v.to_le_bytes());
            }
        }
        let _ = zip_bt;
    }
}

/// Wrapper to drive the zip variants through the same harness.
struct Zip<'a>(&'a mut MatchFinder);
impl MatchFinderApi for Zip<'_> {
    fn init(&mut self) {
        self.0.init()
    }
    fn get_num_available_bytes(&mut self) -> u32 {
        self.0.get_num_available_bytes()
    }
    fn get_pointer_to_current_pos(&self) -> *const u8 {
        self.0.get_pointer_to_current_pos()
    }
    fn get_matches(&mut self, d: &mut [u32]) -> usize {
        if self.0.bt_mode { self.0.bt3zip_get_matches(d) } else { self.0.hc3zip_get_matches(d) }
    }
    fn skip(&mut self, n: u32) {
        if self.0.bt_mode { self.0.bt3zip_skip(n) } else { self.0.hc3zip_skip(n) }
    }
}

pub fn run_rust(c: &Cfg, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut mf = MatchFinder::new();
    mf.bt_mode = c.bt;
    mf.num_hash_bytes = c.nhb;
    mf.num_hash_bytes_min = c.nhb_min;
    mf.cut_value = c.cut;
    mf.big_hash = c.big_hash;
    let mut rd = ChunkReader { data, pos: 0, chunk: c.chunk };
    if c.direct {
        unsafe { mf.set_direct_input(data.as_ptr(), data.len()) };
    } else {
        unsafe { mf.set_stream(&mut rd) };
    }
    if c.mt {
        let mut mt = sz_lzfind::MatchFinderMt::new(mf);
        mt.create(c.hist, c.keep_before, c.mml, 274).unwrap();
        if !c.direct {
            unsafe { mt.set_stream(&mut rd) };
        }
        drive(&mut mt, None, &mut out, None);
        mt.release_stream();
    } else {
        mf.create(c.hist, c.keep_before, c.mml, 274).unwrap();
        if c.zip {
            drive(&mut Zip(&mut mf), None, &mut out, None);
        } else {
            drive(&mut mf, None, &mut out, None);
        }
    }
    out
}

fn corpus() -> Vec<(String, Vec<u8>)> {
    let mut v = vec![
        ("empty".to_string(), vec![]),
        ("one".to_string(), vec![7u8]),
        ("four".to_string(), b"abab".to_vec()),
    ];
    for (k, n) in [
        (DataKind::Text, 300_000usize),
        (DataKind::Mixed, 400_000),
        (DataKind::Zeros, 100_000),
        (DataKind::Random, 70_000),
        (DataKind::Binary, 200_000),
    ] {
        v.push((format!("{k:?}"), gen_data(k, n, 5)));
    }
    v
}

fn first_diff(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b).position(|(x, y)| x != y).unwrap_or(a.len().min(b.len()))
}

fn check(exe: &PathBuf, c: Cfg) {
    for (name, data) in corpus() {
        let r = run_rust(&c, &data);
        let cr = run_c(exe, &c, &data);
        if r != cr {
            panic!(
                "mismatch {c:?} data={name}: rust {} bytes, C {} bytes, first diff at byte {}",
                r.len(),
                cr.len(),
                first_diff(&r, &cr)
            );
        }
    }
}

const BASE: Cfg = Cfg {
    mt: false,
    bt: true,
    nhb: 4,
    nhb_min: 2,
    hist: 1 << 16,
    mml: 273,
    cut: 32,
    zip: false,
    direct: false,
    keep_before: 0,
    chunk: 0,
    big_hash: false,
};

#[test]
fn st_modes_match_c() {
    let Some(exe) = build_ref() else {
        eprintln!("cc not available; skipping");
        return;
    };
    for (bt, nhb) in [(true, 2), (true, 3), (true, 4), (true, 5), (false, 4), (false, 5)] {
        check(&exe, Cfg { bt, nhb, ..BASE });
    }
    // small window: exercises MoveBlock / cyclic wrap / chunked reads
    check(&exe, Cfg { hist: 4096, chunk: 1000, mml: 64, ..BASE });
    check(&exe, Cfg { hist: 4096, chunk: 777, bt: false, nhb: 5, cut: 7, ..BASE });
    check(&exe, Cfg { direct: true, hist: 1 << 20, ..BASE });
    check(&exe, Cfg { direct: true, hist: 1 << 12, bt: false, ..BASE });
    // deflate variants
    for bt in [true, false] {
        check(&exe, Cfg { zip: true, bt, nhb: 3, nhb_min: 3, hist: 32 * 1024, mml: 258, cut: 24, ..BASE });
        check(
            &exe,
            Cfg { zip: true, bt, nhb: 3, nhb_min: 3, hist: 32 * 1024, mml: 258, cut: 24, chunk: 5000, ..BASE },
        );
    }
}

#[test]
fn mt_modes_match_c() {
    let Some(exe) = build_ref() else {
        eprintln!("cc not available; skipping");
        return;
    };
    for nhb in [2u32, 3, 4, 5] {
        check(&exe, Cfg { mt: true, nhb, ..BASE });
        check(&exe, Cfg { mt: true, nhb, big_hash: true, hist: 1 << 25, ..BASE });
    }
    check(&exe, Cfg { mt: true, hist: 4096, chunk: 1000, mml: 64, ..BASE });
    check(&exe, Cfg { mt: true, direct: true, ..BASE });
    check(&exe, Cfg { mt: true, direct: true, hist: 1 << 12, nhb: 5, ..BASE });
}

#[test]
fn sanity_outputs_nontrivial() {
    let data = gen_data(DataKind::Text, 200_000, 1);
    let st = run_rust(&BASE, &data);
    let mt = run_rust(&Cfg { mt: true, ..BASE }, &data);
    // both contain plenty of matches, and differ (different hash functions)
    let words = |v: &[u8]| v.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect::<Vec<_>>();
    let s = words(&st);
    let m = words(&mt);
    assert!(s.len() > 400_000, "st len {}", s.len());
    assert!(m.len() > 400_000, "mt len {}", m.len());
    assert_ne!(s, m);
}
