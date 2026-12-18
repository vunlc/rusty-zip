//! Shared helpers for the iso / udf / dmg / hfs / apfs / xar tests (copied from tar_common;
//! included with `#[path = "apple_common/mod.rs"] mod common;`).
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use sz_core::time::{TICKS_PER_SEC, local_offset_secs, prec};
use sz_core::{
    AskMode, ExtractCallback, FileTime, InArchive, InStreamRef, OpResult, OpenCallback, Progress, PropId, PropValue, Result, SzError,
    UpdateCallback, UpdateItem,
};

pub fn have_7zz() -> bool {
    if sz_testutil::reference_7zz().is_none() {
        eprintln!("note: reference/7zz not found, skipping differential test");
        return false;
    }
    true
}

pub fn have_tool(name: &str) -> bool {
    let ok = Command::new("sh").arg("-c").arg(format!("command -v {name}")).output().map(|o| o.status.success()).unwrap_or(false);
    if !ok {
        eprintln!("note: {name} not found, skipping");
    }
    ok
}

/// Runs a shell command in `dir`; panics on failure.
pub fn sh(dir: &Path, cmd: &str) -> String {
    let out = Command::new("sh").arg("-c").arg(cmd).current_dir(dir).env("COPYFILE_DISABLE", "1").output().unwrap();
    if !out.status.success() {
        panic!("`{cmd}` failed: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    }
    String::from_utf8_lossy(&out.stdout).into_owned()
}

pub struct OpenCb {
    pub name: Option<String>,
}
impl Progress for OpenCb {}
impl OpenCallback for OpenCb {
    fn archive_name(&self) -> Option<String> {
        self.name.clone()
    }
}

pub fn open_path(mut h: Box<dyn InArchive>, path: &Path) -> Result<Box<dyn InArchive>> {
    let s: InStreamRef = Arc::new(sz_core::stream::FileInStream::open(path)?);
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
    h.open(s, None, &OpenCb { name })?;
    Ok(h)
}

pub fn open_mem(mut h: Box<dyn InArchive>, data: Vec<u8>, name: Option<&str>) -> Result<Box<dyn InArchive>> {
    let s: InStreamRef = Arc::new(sz_core::stream::MemInStream::new(data));
    h.open(s, None, &OpenCb { name: name.map(|s| s.to_string()) })?;
    Ok(h)
}

/// Collects extracted data in memory.
pub struct MemExtract {
    pub data: Mutex<BTreeMap<u32, Vec<u8>>>,
    pub results: Mutex<BTreeMap<u32, OpResult>>,
    pub parallel: bool,
    pub total: AtomicU64,
    pub completed: AtomicU64,
}

impl MemExtract {
    pub fn new(parallel: bool) -> Self {
        MemExtract {
            data: Mutex::new(BTreeMap::new()),
            results: Mutex::new(BTreeMap::new()),
            parallel,
            total: AtomicU64::new(0),
            completed: AtomicU64::new(0),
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
    fn set_operation_result(&self, index: u32, result: OpResult, _encrypted: bool) -> Result<()> {
        self.results.lock().unwrap().insert(index, result);
        Ok(())
    }
    fn allow_parallel(&self) -> bool {
        self.parallel
    }
}

pub fn prop_str(h: &dyn InArchive, i: u32, p: PropId) -> Option<String> {
    match h.item_property(i, p).unwrap() {
        PropValue::Str(s) => Some(s),
        PropValue::Empty => None,
        v => Some(format!("{v:?}")),
    }
}

/// Extracts all items: index -> data, and results.
pub fn extract_all(h: &mut dyn InArchive, parallel: bool) -> (BTreeMap<u32, Vec<u8>>, BTreeMap<u32, OpResult>) {
    let cb = MemExtract::new(parallel);
    h.extract(None, false, &cb).unwrap();
    let d = cb.data.lock().unwrap().clone();
    let r = cb.results.lock().unwrap().clone();
    (d, r)
}

pub fn test_all(h: &mut dyn InArchive) -> BTreeMap<u32, OpResult> {
    let cb = MemExtract::new(false);
    h.extract(None, true, &cb).unwrap();

    cb.results.lock().unwrap().clone()
}

pub fn all_ok(r: &BTreeMap<u32, OpResult>) -> bool {
    r.values().all(|&v| v == OpResult::Ok)
}

/// Update callback over in-memory files.
pub struct MemUpdate {
    pub files: Vec<Option<Vec<u8>>>,
    pub results: Mutex<Vec<(usize, OpResult)>>,
}

impl MemUpdate {
    pub fn new(files: Vec<Option<Vec<u8>>>) -> Self {
        MemUpdate { files, results: Mutex::new(Vec::new()) }
    }
}

impl Progress for MemUpdate {}
impl UpdateCallback for MemUpdate {
    fn get_stream(&self, item: usize) -> Result<Option<Box<dyn Read + Send>>> {
        Ok(self.files[item].clone().map(|d| Box::new(Cursor::new(d)) as Box<dyn Read + Send>))
    }
    fn set_operation_result(&self, item: usize, result: OpResult) -> Result<()> {
        self.results.lock().unwrap().push((item, result));
        Ok(())
    }
}

/// A new file item.
pub fn new_file(name: &str, size: u64, mtime: FileTime, mode: Option<u32>) -> UpdateItem {
    UpdateItem {
        new_data: true,
        new_props: true,
        name: name.to_string(),
        size,
        mtime: Some(mtime),
        posix_attrib: mode,
        ..Default::default()
    }
}

pub fn new_dir(name: &str, mtime: FileTime, mode: Option<u32>) -> UpdateItem {
    UpdateItem {
        new_data: true,
        new_props: true,
        name: name.to_string(),
        is_dir: true,
        mtime: Some(mtime),
        posix_attrib: mode,
        ..Default::default()
    }
}

pub fn tmpdir() -> tempfile::TempDir {
    tempfile::Builder::new().prefix("szfs-").tempdir().unwrap()
}

// ------------------------------------------------------------------------------------------
// `7zz l -slt` comparison

/// Parses `7zz l -slt` output: (archive props, item props).
pub fn parse_slt(out: &str) -> (BTreeMap<String, String>, Vec<BTreeMap<String, String>>) {
    let mut arc = BTreeMap::new();
    let mut items = Vec::new();
    let mut state = 0; // 0 before "--", 1 arc props, 2 items
    let mut cur: Option<BTreeMap<String, String>> = None;
    for line in out.lines() {
        if state == 0 {
            if line == "--" {
                state = 1;
            }
            continue;
        }
        if state == 1 {
            if line.starts_with("----------") {
                state = 2;
                continue;
            }
            if let Some((k, v)) = line.split_once(" = ") {
                arc.insert(k.to_string(), v.to_string());
            } else if let Some(k) = line.strip_suffix(" =") {
                arc.insert(k.to_string(), String::new());
            } else if !line.is_empty() && !line.ends_with(':') {
                // e.g. "Headers Error" under WARNINGS:
                arc.entry("_warnings".to_string()).or_insert_with(String::new).push_str(line);
            }
            continue;
        }
        if line.is_empty() {
            if let Some(c) = cur.take() {
                items.push(c);
            }
            continue;
        }
        let (k, v) = match line.split_once(" = ") {
            Some((k, v)) => (k, v),
            None => match line.strip_suffix(" =") {
                Some(k) => (k, ""),
                None => continue,
            },
        };
        cur.get_or_insert_with(BTreeMap::new).insert(k.to_string(), v.to_string());
    }
    if let Some(c) = cur.take() {
        items.push(c);
    }
    (arc, items)
}

pub fn slt(path: &Path, extra: &[&str]) -> (BTreeMap<String, String>, Vec<BTreeMap<String, String>>) {
    let mut args = vec!["l", "-slt"];
    args.extend_from_slice(extra);
    let p = path.to_str().unwrap();
    args.push(p);
    let (_, out) = sz_testutil::try_7zz(&args, None);
    parse_slt(&out)
}

fn file_time_to_local(ticks: u64) -> u64 {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    (ticks as i64).wrapping_add(local_offset_secs(now) * TICKS_PER_SEC as i64) as u64
}

fn time_to_string(t: &FileTime) -> String {
    let mut ns100 = 0u32;
    let mut num_digits = 7i32;
    let p = t.prec;
    if p != 0 && p <= prec::NS && t.ns100 < 100 {
        ns100 = t.ns100 as u32;
        if p == prec::UNIX || p == prec::DOS {
            num_digits = 0;
        } else if p == prec::HIGH_PREC {
            num_digits = 9;
        } else {
            num_digits = p as i32 - prec::BASE as i32;
            if num_digits < 0 {
                num_digits = 7;
            }
        }
    }
    if t.ticks == 0 && ns100 == 0 {
        return String::new();
    }
    let ft = file_time_to_local(t.ticks);
    let secs = (ft / TICKS_PER_SEC) as i64 - 11_644_473_600;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (y, mo, d) = sz_core::time::civil_from_days(days);
    let mut s = format!("{y:04}-{mo:02}-{d:02} {:02}:{:02}:{:02}", rem / 3600, (rem % 3600) / 60, rem % 60);
    if num_digits > 0 {
        s.push('.');
        let frac = format!("{:07}", ft % TICKS_PER_SEC);
        s.push_str(&frac[..(num_digits as usize).min(7)]);
        if num_digits >= 8 {
            s.push((b'0' + (ns100 / 10) as u8) as char);
            if num_digits >= 9 {
                s.push((b'0' + (ns100 % 10) as u8) as char);
            }
        }
    }
    s
}

fn posix_attrib_to_string(a: u32) -> String {
    const POSIX_TYPES: &[u8; 16] = b"0pc3d5b7-9lBsDEF";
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

/// Formats a property like `7zz l -slt`.
pub fn fmt_prop(id: PropId, v: &PropValue) -> String {
    match v {
        PropValue::Empty => String::new(),
        // `l -slt` prints line breaks inside values as '_'
        PropValue::Str(s) => s.replace(['\n', '\r'], "_"),
        PropValue::Bool(b) => if *b { "+" } else { "-" }.into(),
        PropValue::Time(t) => time_to_string(t),
        PropValue::U32(x) if id == PropId::Crc => format!("{x:08X}"),
        PropValue::U32(x) if id == PropId::PosixAttrib => posix_attrib_to_string(*x),
        PropValue::U32(x) => x.to_string(),
        PropValue::U64(x) => x.to_string(),
        PropValue::I64(x) => x.to_string(),
        PropValue::Bytes(b) => b.iter().map(|c| format!("{c:02x}")).collect(),
    }
}

/// Compares every item property in `item_prop_ids()` and `raw_prop_ids()` with 7zz's listing
/// of the same archive.
/// Returns a list of mismatches.
pub fn compare_items(h: &dyn InArchive, items: &[BTreeMap<String, String>], skip: &[PropId]) -> Vec<String> {
    let mut diffs = Vec::new();
    if items.len() != h.num_items() as usize {
        diffs.push(format!("item count: ours {} vs 7zz {}", h.num_items(), items.len()));
        return diffs;
    }
    for (i, it) in items.iter().enumerate() {
        for &id in h.item_prop_ids().iter().chain(h.raw_prop_ids()) {
            if skip.contains(&id) {
                continue;
            }
            let name = id.name();
            let Some(theirs) = it.get(name) else { continue };
            let ours = fmt_prop(id, &h.item_property(i as u32, id).unwrap());
            if &ours != theirs {
                diffs.push(format!("item {i} {name}: ours {ours:?} vs 7zz {theirs:?}"));
            }
        }
    }
    diffs
}

/// Compares archive properties (only keys 7zz printed and we list or answer).
pub fn compare_arc(h: &dyn InArchive, arc: &BTreeMap<String, String>, ids: &[PropId]) -> Vec<String> {
    let mut diffs = Vec::new();
    for &id in ids {
        let name = id.name();
        let ours = fmt_prop(id, &h.archive_property(id).unwrap());
        let theirs = arc.get(name).cloned().unwrap_or_default();
        if ours != theirs {
            diffs.push(format!("arc {name}: ours {ours:?} vs 7zz {theirs:?}"));
        }
    }
    diffs
}

/// Extracts with 7zz into a new directory and returns it.
pub fn extract_7zz(arc: &Path, dir: &Path) -> PathBuf {
    let out = dir.join(format!("x7_{}", arc.file_name().unwrap().to_string_lossy()));
    let o = format!("-o{}", out.display());
    sz_testutil::run_7zz(&["x", "-y", &o, arc.to_str().unwrap()], None);
    out
}

pub fn now_ft() -> FileTime {
    FileTime::from_system(std::time::SystemTime::now())
}

/// 2024-05-06 07:08:10 UTC, unix precision.
pub fn fixed_time() -> FileTime {
    FileTime::from_unix_secs(1_714_979_290)
}

pub fn sz_error_is_not_arc(e: &SzError) -> bool {
    matches!(e, SzError::NotArchive)
}

// ------------------------------------------------------------------------------------------
// Apple-format helpers

/// Builds the standard source tree used by the iso/udf/dmg/hfs/apfs/xar tests: nested folders,
/// long and unicode names, an empty file, a symlink (`with_link`), and a ~1.2 MB file.
pub fn make_src_tree(dir: &Path, with_link: bool) {
    use sz_testutil::{DataKind, gen_data};
    let w = |rel: &str, data: &[u8]| {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    };
    w("hello.txt", b"Hello, world!\n");
    w("empty.bin", b"");
    w("sub/text.txt", &gen_data(DataKind::Text, 20_000, 1));
    w("sub/deeper/deepest/mixed.bin", &gen_data(DataKind::Mixed, 70_000, 2));
    w("a very long file name that goes well beyond the classic limits of iso9660 level one names.txt", b"long\n");
    w("unicodé ünïcødé 日本語.txt", "unicode content ✓\n".as_bytes());
    w("big.bin", &gen_data(DataKind::Mixed, 1_200_000, 3));
    w("zeros.bin", &vec![0u8; 300_000]);
    std::fs::create_dir_all(dir.join("emptydir")).unwrap();
    if with_link {
        #[cfg(unix)]
        std::os::unix::fs::symlink("hello.txt", dir.join("link.txt")).unwrap();
    }
}

/// Writes all extracted files of `h` under `out` using the item's Path (dirs created).
/// Returns the per-item results.
pub fn extract_to_dir(h: &mut dyn InArchive, out: &Path) -> BTreeMap<u32, OpResult> {
    let (data, res) = extract_all(h, false);
    for i in 0..h.num_items() {
        let path = prop_str(h, i, PropId::Path).unwrap_or_default();
        let is_dir = matches!(h.item_property(i, PropId::IsDir).unwrap(), PropValue::Bool(true));
        let p = out.join(&path);
        if is_dir {
            std::fs::create_dir_all(&p).unwrap();
        } else if let Some(d) = data.get(&i) {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, d).unwrap();
        }
    }
    res
}

/// Returns `true` when `hdiutil` is usable (macOS).
pub fn have_hdiutil() -> bool {
    Path::new("/usr/bin/hdiutil").exists()
}

/// Opens `path` with handler `h`, panicking with a useful message.
pub fn open_or_panic(h: Box<dyn InArchive>, path: &Path) -> Box<dyn InArchive> {
    open_path(h, path).unwrap_or_else(|e| panic!("open {}: {e}", path.display()))
}

/// Extract callback writing files directly to disk (like the real extractor).
pub struct DirExtract {
    pub root: PathBuf,
    /// (path, is_dir) per item index
    pub items: Vec<(String, bool)>,
    pub results: Mutex<BTreeMap<u32, OpResult>>,
}

impl Progress for DirExtract {}
impl ExtractCallback for DirExtract {
    fn get_stream(&self, index: u32, mode: AskMode) -> Result<Option<Box<dyn Write + Send>>> {
        if mode != AskMode::Extract {
            return Ok(None);
        }
        let (path, is_dir) = &self.items[index as usize];
        let p = self.root.join(path);
        if *is_dir {
            std::fs::create_dir_all(&p)?;
            return Ok(None);
        }
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent)?;
        }
        Ok(Some(Box::new(std::fs::File::create(&p)?)))
    }
    fn set_operation_result(&self, index: u32, result: OpResult, _encrypted: bool) -> Result<()> {
        self.results.lock().unwrap().insert(index, result);
        Ok(())
    }
}

/// Extracts all items of `h` straight to files under `out` (parallel allowed).
pub fn extract_to_dir_streaming(h: &mut dyn InArchive, out: &Path) -> BTreeMap<u32, OpResult> {
    let items = (0..h.num_items())
        .map(|i| {
            let p = prop_str(h, i, PropId::Path).unwrap_or_default();
            let d = matches!(h.item_property(i, PropId::IsDir).unwrap(), PropValue::Bool(true));
            (p, d)
        })
        .collect();
    let cb = DirExtract { root: out.to_path_buf(), items, results: Mutex::new(BTreeMap::new()) };
    std::fs::create_dir_all(out).unwrap();
    h.extract(None, false, &cb).unwrap();
    cb.results.into_inner().unwrap()
}

/// The archive `Comment` printed by `7zz l -slt -t<ty>` (multi-line comments are printed as
/// `Comment = ` + `{` ... `}`); returned with `\n` line ends like the handler's value.
pub fn slt_comment(arc: &Path, ty: &str) -> Option<String> {
    let t = format!("-t{ty}");
    let (_, out) = sz_testutil::try_7zz(&["l", "-slt", &t, arc.to_str().unwrap()], None);
    let start = out.find("\nComment = ")? + "\nComment = ".len();
    let rest = &out[start..];
    if let Some(body) = rest.strip_prefix("\n{\n") {
        let end = body.find("\n}\n")?;
        let mut s = body[..end].to_string();
        s.push('\n');
        Some(s)
    } else {
        Some(rest.lines().next()?.to_string())
    }
}

/// Checks `InArchive::item_parent` (IArchiveGetRawProps::GetParent) against the item paths:
/// the parent's path followed by `/` (`:` for an alternate stream) prefixes the item's path.
/// Returns the number of items that have a parent.
pub fn check_item_parents(h: &dyn sz_core::InArchive) -> usize {
    let path = |i: u32| match h.item_property(i, sz_core::PropId::Path) {
        Ok(sz_core::PropValue::Str(s)) => s,
        _ => String::new(),
    };
    let mut n = 0;
    for i in 0..h.num_items() {
        if let Some((p, alt)) = h.item_parent(i) {
            let want = format!("{}{}", path(p), if alt { ':' } else { '/' });
            assert!(path(i).starts_with(&want), "item {i} {:?}: parent {p} {:?} (alt: {alt})", path(i), path(p));
            n += 1;
        }
    }
    n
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
