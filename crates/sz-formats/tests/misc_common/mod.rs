//! Shared helpers for the tests of the "misc" handlers (nsis, arj, lzh, rpm, swf, flv, pe, elf,
//! macho, mub, uefi, ihex, base64, mslz, com, ppmd): opening from memory / file, extracting into
//! memory, and comparing `l -slt` style listings and extracted bytes with `reference/7zz`.
//!
//! Listings are compared in UTC: 7zz is run with `TZ=UTC` and our times are formatted in UTC.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use sz_core::time::{TICKS_PER_SEC, prec};
use sz_core::{AskMode, ExtractCallback, InArchive, InStreamRef, OpResult, OpenCallback, Progress, PropId, PropValue, Result, SzError};

static LOCAL_TIME: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Switches listings to local time: 7zz runs with the inherited time zone and our times are
/// printed with the current local bias (as 7-Zip's FileTimeToLocalFileTime does). Needed for
/// formats storing DOS (local) times, which handlers convert with the process time zone.
pub fn set_local_time_mode(v: bool) {
    LOCAL_TIME.store(v, std::sync::atomic::Ordering::Relaxed);
}

fn local_mode() -> bool {
    LOCAL_TIME.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn have_7zz() -> bool {
    if sz_testutil::reference_7zz().is_none() {
        eprintln!("note: reference/7zz not found, skipping differential test");
        return false;
    }
    true
}

/// Open callback that knows the archive file name (some handlers look at the extension).
pub struct NameCb(pub Option<String>);
impl Progress for NameCb {}
impl OpenCallback for NameCb {
    fn archive_name(&self) -> Option<String> {
        self.0.clone()
    }
}

pub fn open_mem(mut h: Box<dyn InArchive>, data: Vec<u8>, name: Option<&str>) -> Result<Box<dyn InArchive>> {
    let s: InStreamRef = Arc::new(sz_core::stream::MemInStream::new(data));
    h.open(s, None, &NameCb(name.map(|s| s.to_string())))?;
    Ok(h)
}

pub fn open_file(mut h: Box<dyn InArchive>, path: &Path) -> Result<Box<dyn InArchive>> {
    let s: InStreamRef = Arc::new(sz_core::stream::FileInStream::open(path)?);
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
    h.open(s, None, &NameCb(name))?;
    Ok(h)
}

// ---------------------------------------------------------------- extraction into memory

pub struct MemExtract {
    pub data: Mutex<BTreeMap<u32, Vec<u8>>>,
    pub results: Mutex<BTreeMap<u32, OpResult>>,
}

struct VecSink {
    index: u32,
    buf: Vec<u8>,
    target: *const MemExtract,
}
// SAFETY: the MemExtract outlives the extraction call that owns the sinks.
unsafe impl Send for VecSink {}
impl Write for VecSink {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl Drop for VecSink {
    fn drop(&mut self) {
        // SAFETY: see above.
        let t = unsafe { &*self.target };
        t.data.lock().unwrap().insert(self.index, std::mem::take(&mut self.buf));
    }
}

impl Progress for MemExtract {}
impl ExtractCallback for MemExtract {
    fn get_stream(&self, index: u32, mode: AskMode) -> Result<Option<Box<dyn Write + Send>>> {
        if mode != AskMode::Extract {
            return Ok(None);
        }
        Ok(Some(Box::new(VecSink { index, buf: Vec::new(), target: self as *const _ })))
    }
    fn set_operation_result(&self, index: u32, result: OpResult, _encrypted: bool) -> Result<()> {
        self.results.lock().unwrap().insert(index, result);
        Ok(())
    }
    fn allow_parallel(&self) -> bool {
        false
    }
}

/// Extracts (or tests) the given items; returns index -> data and index -> result.
pub fn extract(h: &mut dyn InArchive, indices: Option<&[u32]>, test: bool) -> (BTreeMap<u32, Vec<u8>>, BTreeMap<u32, OpResult>) {
    let cb = MemExtract { data: Mutex::new(BTreeMap::new()), results: Mutex::new(BTreeMap::new()) };
    h.extract(indices, test, &cb).unwrap();
    let d = cb.data.lock().unwrap().clone();
    let r = cb.results.lock().unwrap().clone();
    (d, r)
}

pub fn extract_all(h: &mut dyn InArchive) -> (BTreeMap<u32, Vec<u8>>, BTreeMap<u32, OpResult>) {
    extract(h, None, false)
}

pub fn all_ok(r: &BTreeMap<u32, OpResult>) -> bool {
    r.values().all(|&v| v == OpResult::Ok)
}

pub fn item_path(h: &dyn InArchive, i: u32) -> String {
    match h.item_property(i, PropId::Path).unwrap() {
        PropValue::Str(s) => s,
        _ => String::new(),
    }
}

pub fn is_dir(h: &dyn InArchive, i: u32) -> bool {
    matches!(h.item_property(i, PropId::IsDir), Ok(PropValue::Bool(true)))
}

// ---------------------------------------------------------------- property formatting

/// ConvertUtcFileTimeToString2 in UTC without 'Z'.
fn time_utc(ticks: u64, ns100: u32, level: i32) -> String {
    let ticks = if local_mode() {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        (ticks as i64 + sz_core::time::local_offset_secs(now) * TICKS_PER_SEC as i64) as u64
    } else {
        ticks
    };
    let secs = (ticks / TICKS_PER_SEC) as i64 - 11_644_473_600;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (y, mo, d) = sz_core::time::civil_from_days(days);
    let mut s = format!("{y:04}-{mo:02}-{d:02} {:02}:{:02}:{:02}", rem / 3600, (rem % 3600) / 60, rem % 60);
    if level > 0 {
        s.push('.');
        let frac = format!("{:07}", ticks % TICKS_PER_SEC);
        s.push_str(&frac[..(level as usize).min(7)]);
        if level >= 8 {
            s.push((b'0' + (ns100 / 10) as u8) as char);
            if level >= 9 {
                s.push((b'0' + (ns100 % 10) as u8) as char);
            }
        }
    }
    s
}

fn posix_attrib(a: u32) -> String {
    const T: &[u8; 16] = b"0pc3d5b7-9lBsDEF";
    let mut s: Vec<u8> = vec![T[((a >> 12) & 0xF) as usize]];
    let mut mask = 1u32 << 8;
    while mask != 0 {
        s.push(if a & mask != 0 { b'r' } else { b'-' });
        mask >>= 1;
        s.push(if a & mask != 0 { b'w' } else { b'-' });
        mask >>= 1;
        s.push(if a & mask != 0 { b'x' } else { b'-' });
        mask >>= 1;
    }
    let n = s.len();
    if a & 0x800 != 0 {
        s[n - 7] = if a & (1 << 6) != 0 { b's' } else { b'S' };
    }
    if a & 0x400 != 0 {
        s[n - 4] = if a & (1 << 3) != 0 { b's' } else { b'S' };
    }
    if a & 0x200 != 0 {
        s[n - 1] = if a & 1 != 0 { b't' } else { b'T' };
    }
    let mut out = String::from_utf8(s).unwrap();
    let hi = a & !0xFFFF;
    if hi != 0 {
        out.push_str(&format!(" {hi:08X}"));
    }
    out
}

fn win_attrib(mut wa: u32) -> String {
    const C: &[u8; 30] = b"RHS8DAdNTsLCOIEVvX.PU.M......B";
    let is_posix = wa & 0x8000 != 0;
    let mut posix = 0;
    if is_posix {
        posix = wa >> 16;
        if wa & 0xF000_0000 != 0 {
            wa &= 0x3FFF;
        }
    }
    let mut s = String::new();
    for (i, &c) in C.iter().enumerate() {
        let flag = 1u32 << i;
        if wa & flag != 0 && c != b'.' {
            wa &= !flag;
            s.push(c as char);
        }
    }
    if wa != 0 {
        s.push_str(&format!(" {wa:08X}"));
    }
    if is_posix {
        s.push(' ');
        s.push_str(&posix_attrib(posix));
    }
    s
}

/// ConvertPropertyToString2 (level 9 = archive props; items use the list's time printing).
pub fn prop_to_string(v: &PropValue, prop: PropId) -> String {
    match v {
        PropValue::Empty => String::new(),
        PropValue::Str(s) => s.clone(),
        PropValue::Bool(b) => (if *b { "+" } else { "-" }).into(),
        PropValue::Time(t) => {
            let mut ns100 = 0u32;
            let mut digits = 7i32;
            let p = t.prec;
            if p != 0 && p <= prec::NS && t.ns100 < 100 {
                ns100 = t.ns100 as u32;
                digits = if p == prec::UNIX || p == prec::DOS {
                    0
                } else if p == prec::HIGH_PREC {
                    9
                } else {
                    let d = p as i32 - prec::BASE as i32;
                    if d < 0 { 7 } else { d }
                };
            }
            if t.ticks == 0 && ns100 == 0 {
                return String::new();
            }
            time_utc(t.ticks, ns100, digits.min(9))
        }
        PropValue::U32(x) => match prop {
            PropId::Crc => format!("{x:08X}"),
            PropId::Attrib => win_attrib(*x),
            PropId::PosixAttrib => posix_attrib(*x),
            PropId::Va => format!("0x{x:X}"),
            _ => x.to_string(),
        },
        PropValue::U64(x) => match prop {
            PropId::Va => format!("0x{x:X}"),
            PropId::INode => format!("{}-{}", x >> 48, x & ((1u64 << 48) - 1)),
            _ => x.to_string(),
        },
        PropValue::I64(x) => x.to_string(),
        PropValue::Bytes(_) => "?:65".into(),
    }
}

pub type Fields = Vec<(String, String)>;

/// Archive properties as `7zz l -slt` prints them after `Type = ` (PhySize first, then the
/// archive property list; empty values omitted). Error / warning lines are not produced.
pub fn our_arc_props(h: &dyn InArchive) -> Fields {
    let mut out = Fields::new();
    let mut push = |p: PropId| {
        let v = h.archive_property(p).unwrap_or_default();
        let s = prop_to_string(&v, p);
        if !s.is_empty() {
            out.push((p.name().to_string(), s));
        }
    };
    push(PropId::PhySize);
    for &p in h.archive_prop_ids() {
        push(p);
    }
    out
}

/// Item listing in `-slt` style: one `Fields` per item, every prop of `item_prop_ids()`
/// (empty values included, as 7zz prints `Name = ` for them). Attributes printed as 7zz's
/// techMode GetAttribString.
pub fn our_items(h: &dyn InArchive) -> Vec<Fields> {
    let mut items = Vec::new();
    for i in 0..h.num_items() {
        let mut f = Fields::new();
        for &p in h.item_prop_ids() {
            let v = h.item_property(i, p).unwrap_or_default();
            let s = if p == PropId::Attrib {
                let mut a = v.as_u32().unwrap_or(0);
                if is_dir(h, i) {
                    a |= 0x10;
                }
                win_attrib(a)
            } else {
                prop_to_string(&v, p)
            };
            f.push((p.name().to_string(), s));
        }
        items.push(f);
    }
    items
}

/// Parsed `7zz l -slt` output: (archive section fields, items).
pub struct RefListing {
    pub arc: Fields,
    pub items: Vec<Fields>,
    pub raw: String,
}

fn parse_fields(lines: &mut std::iter::Peekable<std::str::Lines<'_>>, stop_at_blank: bool) -> Fields {
    let mut f = Fields::new();
    while let Some(&line) = lines.peek() {
        if line.is_empty() && stop_at_blank {
            lines.next();
            break;
        }
        if line == "----------" || line == "----" {
            break;
        }
        lines.next();
        if let Some(pos) = line.find(" = ") {
            let name = line[..pos].to_string();
            let mut val = line[pos + 3..].to_string();
            if val.is_empty() && lines.peek() == Some(&"{") {
                lines.next();
                let mut v = Vec::new();
                for l in lines.by_ref() {
                    if l == "}" {
                        break;
                    }
                    v.push(l);
                }
                val = v.join("\n");
            }
            f.push((name, val));
        } else if let Some(name) = line.strip_suffix(" =") {
            f.push((name.to_string(), String::new()));
        }
    }
    f
}

pub fn run_7zz_utc(args: &[&str]) -> (bool, String) {
    let exe = sz_testutil::reference_7zz().expect("reference 7zz missing");
    let mut c = Command::new(exe);
    c.args(args);
    if !local_mode() {
        c.env("TZ", "UTC");
    }
    let out = c.output().expect("run 7zz");
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), s)
}

/// Runs `7zz l -slt [-t<type>] <path>` and parses it.
pub fn ref_listing(path: &Path, arc_type: Option<&str>) -> RefListing {
    let p = path.to_str().unwrap();
    let t;
    let mut args = vec!["l", "-slt"];
    if let Some(ty) = arc_type {
        t = format!("-t{ty}");
        args.push(&t);
    }
    args.push(p);
    let (_ok, raw) = run_7zz_utc(&args);
    let mut lines = raw.lines().peekable();
    // skip to the last "--" archive section
    let mut arc = Fields::new();
    while let Some(line) = lines.next() {
        if line == "--" {
            arc = parse_fields(&mut lines, true);
        }
        if line == "----------" {
            break;
        }
    }
    let mut items = Vec::new();
    while lines.peek().is_some() {
        let f = parse_fields(&mut lines, true);
        if f.is_empty() {
            continue;
        }
        items.push(f);
    }
    RefListing { arc, items, raw }
}

/// Compares our listing with 7zz's. `ignore` lists field names not compared (for example
/// user-defined property names sz-core can't express). Panics with a diff on mismatch.
pub fn assert_listing_eq(h: &dyn InArchive, path: &Path, arc_type: Option<&str>, ignore: &[&str]) {
    let r = ref_listing(path, arc_type);
    let keep = |f: &Fields| -> Fields { f.iter().filter(|(n, _)| !ignore.contains(&n.as_str())).cloned().collect() };
    let ref_arc: Fields = keep(&r.arc)
        .into_iter()
        .filter(|(n, _)| n != "Path" && n != "Type" && !n.starts_with("ERROR") && !n.starts_with("WARNING"))
        .collect();
    // "Tail Size" is printed by the UI layer (file size - physical size): check it that way.
    if let Some((_, tail)) = r.arc.iter().find(|(n, _)| n == "Tail Size") {
        let len = std::fs::metadata(path).unwrap().len();
        let phy = h.archive_property(PropId::PhySize).ok().and_then(|v| v.as_u64()).unwrap_or(0);
        assert_eq!(tail.parse::<u64>().unwrap(), len - phy, "tail size");
    }
    let ref_arc: Fields = ref_arc.into_iter().filter(|(n, _)| n != "Tail Size").collect();
    let our_arc = keep(&our_arc_props(h));
    assert_eq!(our_arc, ref_arc, "archive props differ; 7zz output:\n{}", r.raw);
    let ours: Vec<Fields> = our_items(h).iter().map(keep).collect();
    let refs: Vec<Fields> = r.items.iter().map(keep).collect();
    assert_eq!(ours.len(), refs.len(), "item count differs; 7zz output:\n{}", r.raw);
    for (i, (a, b)) in ours.iter().zip(refs.iter()).enumerate() {
        assert_eq!(a, b, "item {i} differs; 7zz output:\n{}", r.raw);
    }
}

/// Extracts with `7zz x` into `dir` and compares every non-dir item we extract with the
/// file 7zz wrote at the same path. Also checks that all our results are OK.
pub fn assert_extract_eq(h: &mut dyn InArchive, path: &Path, arc_type: Option<&str>, dir: &Path) {
    let out = format!("-o{}", dir.display());
    let t;
    let mut args = vec!["x", "-y", out.as_str()];
    if let Some(ty) = arc_type {
        t = format!("-t{ty}");
        args.push(&t);
    }
    args.push(path.to_str().unwrap());
    let (ok, log) = run_7zz_utc(&args);
    assert!(ok, "7zz x failed:\n{log}");
    let (data, res) = extract_all(h);
    assert!(all_ok(&res), "results: {res:?}");
    let mut n = 0;
    for i in 0..h.num_items() {
        if is_dir(h, i) {
            continue;
        }
        let p = item_path(h, i);
        let ours = data.get(&i).unwrap_or_else(|| panic!("no data for {p}"));
        let theirs = std::fs::read(dir.join(&p)).unwrap_or_else(|e| panic!("7zz output {p}: {e}"));
        assert!(ours == &theirs, "data of {p} differs (ours {} bytes, 7zz {} bytes)", ours.len(), theirs.len());
        n += 1;
    }
    assert!(n > 0 || h.num_items() == 0);
}

/// Writes `data` to `dir/name` and returns the path.
pub fn write_fixture(dir: &Path, name: &str, data: &[u8]) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, data).unwrap();
    p
}

/// Deterministic pseudo-random bytes.
pub fn rand_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

/// Compressible text-like bytes.
pub fn text_bytes(len: usize, seed: u64) -> Vec<u8> {
    const WORDS: &[&str] = &["alpha ", "beta ", "gamma ", "delta\n", "epsilon ", "zeta ", "eta, ", "theta.\n"];
    let r = rand_bytes(len, seed);
    let mut out = Vec::with_capacity(len + 8);
    let mut i = 0;
    while out.len() < len {
        out.extend_from_slice(WORDS[(r[i % r.len().max(1)] & 7) as usize].as_bytes());
        i += 1;
    }
    out.truncate(len);
    out
}

pub fn sz_err_is_not_arc(e: &SzError) -> bool {
    matches!(e, SzError::NotArchive)
}

/// Times `f` (best of `n` runs), in seconds.
pub fn time_best<T>(n: usize, mut f: impl FnMut() -> T) -> f64 {
    let mut best = f64::MAX;
    for _ in 0..n {
        let t = std::time::Instant::now();
        std::hint::black_box(f());
        best = best.min(t.elapsed().as_secs_f64());
    }
    best
}

/// Opens `path` with `create` and tests all items (no output) — what `7zz t` does.
pub fn open_and_test(create: fn() -> Box<dyn InArchive>, path: &Path) -> BTreeMap<u32, OpResult> {
    let mut h = open_file(create(), path).unwrap();
    extract(&mut *h, None, true).1
}

/// Prints a benchmark line comparing our open+test time with `7zz t` on the same file.
pub fn bench_vs_7zz(label: &str, create: fn() -> Box<dyn InArchive>, path: &Path, out_bytes: u64) {
    let ours = time_best(3, || {
        let r = open_and_test(create, path);
        assert!(all_ok(&r), "{r:?}");
    });
    let mb = out_bytes as f64 / 1e6;
    let mut line = format!("{label}: ours {:.3}s ({:.0} MB/s)", ours, mb / ours);
    if have_7zz() {
        let exe = sz_testutil::reference_7zz().unwrap();
        let theirs = time_best(3, || {
            let o = Command::new(&exe).args(["t", path.to_str().unwrap()]).output().unwrap();
            assert!(o.status.success());
        });
        line.push_str(&format!(", 7zz t {:.3}s ({:.0} MB/s)", theirs, mb / theirs));
    }
    eprintln!("{line}");
}

/// The handler's property layouts (kArcProps / kProps order) list exactly the standard ids of
/// `archive_prop_ids` / `item_prop_ids`, in order, and every user-defined property the handler
/// reports (for the archive and for item `item`) has a slot. Returns the user slot names
/// (archive, item).
pub fn check_prop_layouts(h: &dyn sz_core::InArchive, item: Option<u32>) -> (Vec<&'static str>, Vec<&'static str>) {
    use sz_core::PropSlot;
    fn split(l: &[PropSlot]) -> (Vec<sz_core::PropId>, Vec<&'static str>) {
        let std = l.iter().filter_map(|s| if let PropSlot::Std(p) = s { Some(*p) } else { None }).collect();
        let user = l.iter().filter_map(|s| if let PropSlot::User(n) = s { Some(*n) } else { None }).collect();
        (std, user)
    }
    let (std_a, user_a) = split(&h.archive_prop_layout());
    assert_eq!(std_a, h.archive_prop_ids(), "archive layout vs archive_prop_ids");
    for (n, _) in h.user_archive_props() {
        assert!(user_a.contains(&n), "archive user prop {n} has no slot in {user_a:?}");
    }
    let (std_i, user_i) = split(&h.item_prop_layout());
    assert_eq!(std_i, h.item_prop_ids(), "item layout vs item_prop_ids");
    if let Some(i) = item {
        for (n, _) in h.user_item_props(i) {
            assert!(user_i.contains(&n), "item user prop {n} has no slot in {user_i:?}");
        }
    }
    (user_a, user_i)
}
