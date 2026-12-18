//! Shared helpers for the RAR handler tests (adapted copy of the listing / extraction helpers
//! used by the other sz-formats tests, with password and volume support).
#![allow(dead_code)]

use std::collections::BTreeMap;
/// (data, (result, encrypted)) per item index.
pub type ExtractResult = (BTreeMap<u32, Vec<u8>>, BTreeMap<u32, (OpResult, bool)>);
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use sz_core::stream::FileInStream;
use sz_core::{AskMode, ExtractCallback, InArchive, InStreamRef, OpResult, OpenCallback, Progress, PropId, PropValue, Result, SzError};

pub const PASSWORD: &str = "password";

pub fn have_7zz() -> bool {
    if sz_testutil::reference_7zz().is_none() {
        eprintln!("note: reference/7zz not found, skipping differential test");
        return false;
    }
    true
}

pub fn fixture_dirs() -> Vec<PathBuf> {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rar");
    vec![base.clone(), base.join("rarfile")]
}

/// All fixture archives (files other than README).
pub fn fixtures() -> Vec<PathBuf> {
    let mut v = Vec::new();
    for d in fixture_dirs() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            if p.is_file() && !p.file_name().unwrap().to_string_lossy().ends_with(".md") {
                v.push(p);
            }
        }
    }
    v.sort();
    v
}

pub fn fixture(name: &str) -> PathBuf {
    for d in fixture_dirs() {
        let p = d.join(name);
        if p.exists() {
            return p;
        }
    }
    panic!("no fixture {name}");
}

/// Open callback with volume and password support.
pub struct OpenCb {
    pub path: PathBuf,
    pub password: Option<String>,
}

impl Progress for OpenCb {}
impl OpenCallback for OpenCb {
    fn password(&self) -> Result<String> {
        self.password.clone().ok_or(SzError::WrongPassword)
    }
    fn volume_stream(&self, name: &str) -> Option<InStreamRef> {
        let p = self.path.parent()?.join(name);
        let f = FileInStream::open(&p).ok()?;
        Some(Arc::new(f))
    }
    fn archive_name(&self) -> Option<String> {
        Some(self.path.file_name()?.to_string_lossy().into_owned())
    }
}

pub type Create = fn() -> Box<dyn InArchive>;

pub fn open_with(create: Create, path: &Path, password: Option<&str>) -> Result<Box<dyn InArchive>> {
    let mut h = create();
    let s: InStreamRef = Arc::new(FileInStream::open(path)?);
    h.open(s, None, &OpenCb { path: path.to_path_buf(), password: password.map(str::to_string) })?;
    Ok(h)
}

/// Collects extracted data in memory.
pub struct MemExtract {
    pub password: Option<String>,
    pub parallel: bool,
    pub data: Mutex<BTreeMap<u32, Vec<u8>>>,
    pub results: Mutex<BTreeMap<u32, (OpResult, bool)>>,
    pub completed: AtomicU64,
    pub total: AtomicU64,
}

impl MemExtract {
    pub fn new(password: Option<&str>, parallel: bool) -> Self {
        MemExtract {
            password: password.map(str::to_string),
            parallel,
            data: Mutex::new(BTreeMap::new()),
            results: Mutex::new(BTreeMap::new()),
            completed: AtomicU64::new(0),
            total: AtomicU64::new(0),
        }
    }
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
impl Progress for MemExtract {
    fn set_total(&self, total: u64) {
        self.total.store(total, Ordering::Relaxed);
    }
    fn set_completed(&self, c: u64) -> Result<()> {
        self.completed.store(c, Ordering::Relaxed);
        Ok(())
    }
    fn add_completed(&self, d: u64) -> Result<()> {
        self.completed.fetch_add(d, Ordering::Relaxed);
        Ok(())
    }
}
impl ExtractCallback for MemExtract {
    fn get_stream(&self, index: u32, mode: AskMode) -> Result<Option<Box<dyn Write + Send>>> {
        if mode != AskMode::Extract {
            return Ok(None);
        }
        Ok(Some(Box::new(VecSink { index, buf: Vec::new(), target: self as *const _ })))
    }
    fn set_operation_result(&self, index: u32, result: OpResult, encrypted: bool) -> Result<()> {
        self.results.lock().unwrap().insert(index, (result, encrypted));
        Ok(())
    }
    fn password(&self) -> Result<String> {
        self.password.clone().ok_or(SzError::WrongPassword)
    }
    fn allow_parallel(&self) -> bool {
        self.parallel
    }
}

/// Extracts (or tests) everything: (index -> data, index -> (result, encrypted)).
pub fn run_extract(h: &mut dyn InArchive, test: bool, parallel: bool, password: Option<&str>) -> ExtractResult {
    let cb = MemExtract::new(password, parallel);
    h.extract(None, test, &cb).unwrap();
    let d = cb.data.lock().unwrap().clone();
    let r = cb.results.lock().unwrap().clone();
    (d, r)
}

pub fn prop_str(h: &dyn InArchive, i: u32, p: PropId) -> Option<String> {
    match h.item_property(i, p).ok()? {
        PropValue::Str(s) => Some(s),
        _ => None,
    }
}

pub fn is_dir(h: &dyn InArchive, i: u32) -> bool {
    matches!(h.item_property(i, PropId::IsDir), Ok(PropValue::Bool(true)))
}

// ---------------------------------------------------------------------------------------------
// Property formatting as `7zz l -slt` prints it (copy of the relevant parts of
// UI/Common/PropIDUtils.cpp; kept local so these tests don't depend on sz-ui-common).

const WIN_ATTRIB_CHARS: &[u8; 30] = b"RHS8DAdNTsLCOIEVvX.PU.M......B";
const POSIX_TYPES: &[u8; 16] = b"0pc3d5b7-9lBsDEF";

pub fn posix_attrib_str(a: u32) -> String {
    let mut s: Vec<u8> = Vec::with_capacity(20);
    s.push(POSIX_TYPES[((a >> 12) & 0xF) as usize]);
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

pub fn win_attrib_str(mut wa: u32) -> String {
    let is_posix = wa & 0x8000 != 0;
    let mut posix = 0;
    if is_posix {
        posix = wa >> 16;
        if wa & 0xF000_0000 != 0 {
            wa &= 0x3FFF;
        }
    }
    let mut s = String::new();
    for (i, &c) in WIN_ATTRIB_CHARS.iter().enumerate() {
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
        s.push_str(&posix_attrib_str(posix));
    }
    s
}

fn time_str(t: sz_core::FileTime) -> String {
    use sz_core::time::{TICKS_PER_SEC, local_offset_secs, prec};
    let mut ns100 = 0u32;
    let mut level = 7i32;
    let p = t.prec;
    if p != 0 && p <= prec::NS && t.ns100 < 100 {
        ns100 = t.ns100 as u32;
        level = if p == prec::UNIX || p == prec::DOS {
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
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let ft = (t.ticks as i64).wrapping_add(local_offset_secs(now) * TICKS_PER_SEC as i64) as u64;
    let secs = (ft / TICKS_PER_SEC) as i64 - 11_644_473_600;
    let (y, mo, d) = sz_core::time::civil_from_days(secs.div_euclid(86400));
    let rem = secs.rem_euclid(86400);
    let mut s = format!("{y:04}-{mo:02}-{d:02} {:02}:{:02}:{:02}", rem / 3600, (rem % 3600) / 60, rem % 60);
    if level > 0 {
        s.push('.');
        let frac = format!("{:07}", ft % TICKS_PER_SEC);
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

/// ConvertPropertyToString2(prop, propID, level 9) as used by `l -slt`.
pub fn prop_to_string(id: PropId, v: &PropValue) -> String {
    match (id, v) {
        (_, PropValue::Empty) => String::new(),
        (_, PropValue::Str(s)) => s.clone(),
        // ConvertPropertyToString: a zero FILETIME is shown as empty
        (_, PropValue::Time(t)) if t.ticks == 0 => String::new(),
        (_, PropValue::Time(t)) => time_str(*t),
        (PropId::Crc, PropValue::U32(x)) => format!("{x:08X}"),
        (PropId::Attrib, PropValue::U32(x)) => win_attrib_str(*x),
        (PropId::PosixAttrib, PropValue::U32(x)) => posix_attrib_str(*x),
        (PropId::INode, PropValue::U64(x)) => format!("{}-{}", x >> 48, x & ((1u64 << 48) - 1)),
        (PropId::Va, PropValue::U32(x)) => format!("0x{x:X}"),
        (PropId::Va, PropValue::U64(x)) => format!("0x{x:X}"),
        (_, PropValue::U32(x)) => x.to_string(),
        (_, PropValue::U64(x)) => x.to_string(),
        (_, PropValue::I64(x)) => x.to_string(),
        (_, PropValue::Bool(b)) => {
            if *b {
                "+".into()
            } else {
                "-".into()
            }
        }
        (_, PropValue::Bytes(b)) => b.iter().map(|x| format!("{x:02x}")).collect(),
    }
}

/// Parsed `7zz l -slt` output: archive-level pairs (last `--` section) and item blocks.
#[derive(Debug, Default)]
pub struct Slt {
    pub arc: BTreeMap<String, String>,
    pub items: Vec<BTreeMap<String, String>>,
}

pub fn parse_slt(out: &str) -> Slt {
    let mut slt = Slt::default();
    let mut section = 0; // 0 before "--", 1 archive props, 2 items
    let mut lines = out.lines().peekable();
    let mut cur: Option<BTreeMap<String, String>> = None;
    while let Some(line) = lines.next() {
        if line == "--" {
            section = 1;
            slt.arc.clear();
            continue;
        }
        if line.starts_with("----------") {
            section = 2;
            continue;
        }
        if section == 0 {
            continue;
        }
        if line.is_empty() {
            if section == 2
                && let Some(b) = cur.take()
            {
                slt.items.push(b);
            }
            continue;
        }
        let Some((k, v)) = line.split_once(" = ").or_else(|| line.strip_suffix(" =").map(|k| (k, ""))) else {
            continue;
        };
        let mut v = v.to_string();
        if v.is_empty() && lines.peek() == Some(&"{") {
            lines.next();
            let mut parts = Vec::new();
            for l in lines.by_ref() {
                if l == "}" {
                    break;
                }
                parts.push(l.to_string());
            }
            v = parts.join("\n");
        }
        if section == 1 {
            slt.arc.insert(k.to_string(), v);
        } else {
            cur.get_or_insert_with(BTreeMap::new).insert(k.to_string(), v);
        }
    }
    if let Some(b) = cur.take() {
        slt.items.push(b);
    }
    slt
}
