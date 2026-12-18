//! Shared helpers for the disk-image / file-system / container handler tests
//! (ntfs, fat, ext, squashfs, cramfs, vhd, vhdx, vdi, vmdk, qcow, mbr, gpt, apm, lvm, lp,
//! sparse, avb, split). `reference/7zz` is the oracle: listings (`l -slt`) and extracted bytes
//! (`x`) must match.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use sz_core::stream::{FileInStream, MemInStream};
use sz_core::{AskMode, ExtractCallback, InArchive, InStreamRef, OpResult, OpenCallback, Progress, PropId, PropValue, Result, SzError};

pub fn have_7zz() -> bool {
    if sz_testutil::reference_7zz().is_none() {
        eprintln!("note: reference/7zz not found, skipping differential test");
        return false;
    }
    true
}

pub fn scratch(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new().prefix(&format!("szimg-{name}-")).tempdir().unwrap()
}

/// Open callback with volume support (files next to `path`).
pub struct OpenCb {
    pub path: Option<PathBuf>,
}

impl Progress for OpenCb {}
impl OpenCallback for OpenCb {
    fn volume_stream(&self, name: &str) -> Option<InStreamRef> {
        let p = self.path.as_ref()?.parent()?.join(name);
        let f = FileInStream::open(&p).ok()?;
        Some(Arc::new(f))
    }
    fn archive_name(&self) -> Option<String> {
        Some(self.path.as_ref()?.file_name()?.to_string_lossy().into_owned())
    }
}

pub type Create = fn() -> Box<dyn InArchive>;

pub fn open_path(create: Create, path: &Path) -> Result<Box<dyn InArchive>> {
    let mut h = create();
    let s: InStreamRef = Arc::new(FileInStream::open(path)?);
    h.open(s, None, &OpenCb { path: Some(path.to_path_buf()) })?;
    Ok(h)
}

pub fn open_stream(create: Create, s: InStreamRef) -> Result<Box<dyn InArchive>> {
    let mut h = create();
    h.open(s, None, &OpenCb { path: None })?;
    Ok(h)
}

pub fn open_mem(create: Create, data: Vec<u8>) -> Result<Box<dyn InArchive>> {
    open_stream(create, Arc::new(MemInStream::new(data)))
}

/// Collects extracted data in memory.
#[derive(Default)]
pub struct MemExtract {
    pub data: Mutex<BTreeMap<u32, Vec<u8>>>,
    pub results: Mutex<BTreeMap<u32, OpResult>>,
    pub completed: AtomicU64,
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
    fn set_completed(&self, c: u64) -> Result<()> {
        self.completed.store(c, Ordering::Relaxed);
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
    fn password(&self) -> Result<String> {
        Err(SzError::WrongPassword)
    }
}

/// Extracts `indices` (all when `None`): (index -> data, index -> result).
pub fn extract(h: &mut dyn InArchive, indices: Option<&[u32]>) -> (BTreeMap<u32, Vec<u8>>, BTreeMap<u32, OpResult>) {
    let cb = MemExtract::default();
    h.extract(indices, false, &cb).unwrap();
    let d = cb.data.lock().unwrap().clone();
    let r = cb.results.lock().unwrap().clone();
    (d, r)
}

pub fn test_all(h: &mut dyn InArchive) -> BTreeMap<u32, OpResult> {
    let cb = MemExtract::default();
    h.extract(None, true, &cb).unwrap();
    cb.results.lock().unwrap().clone()
}

pub fn all_ok(r: &BTreeMap<u32, OpResult>) -> bool {
    r.values().all(|&v| v == OpResult::Ok)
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

/// Reads all of a random-access item stream.
pub fn read_stream_all(s: &InStreamRef) -> Vec<u8> {
    let n = s.size().unwrap() as usize;
    let mut v = vec![0u8; n];
    s.read_exact_at(0, &mut v).unwrap();
    v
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

/// Runs `7zz l -slt -t<ty> <arc>` and parses it.
pub fn slt_7zz(arc: &Path, ty: &str) -> Slt {
    let t = format!("-t{ty}");
    let out = sz_testutil::run_7zz(&["l", "-slt", &t, arc.to_str().unwrap()], None);
    parse_slt(&out)
}

/// Path that 7-Zip shows for item `i` (kpidPath, or `<archive stem>[.<kpidExtension>]` when the
/// handler gives no path, as CArc::GetItem_DefaultPath does).
pub fn ui_path(h: &dyn InArchive, i: u32, arc: &Path) -> String {
    if let Some(p) = prop_str(h, i, PropId::Path) {
        return p;
    }
    let stem = arc.file_stem().unwrap().to_string_lossy().into_owned();
    match prop_str(h, i, PropId::Extension) {
        Some(e) => format!("{stem}.{e}"),
        None => stem,
    }
}

/// Compares our listing with `7zz l -slt`: item count, every property in `item_prop_ids()` and
/// every archive property in `archive_prop_ids()` that 7zz prints (`skip` names are ignored).
/// Path is compared via [`ui_path`]. Returns the 7zz item blocks.
pub fn compare_listing(h: &dyn InArchive, arc: &Path, ty: &str, skip: &[&str]) -> Slt {
    let slt = slt_7zz(arc, ty);
    assert_eq!(slt.items.len(), h.num_items() as usize, "item count; 7zz: {:#?}", slt.items);
    for (i, b) in slt.items.iter().enumerate() {
        let i = i as u32;
        let path = ui_path(h, i, arc);
        // 7zz prints no Path line for items without kpidPath (single-item images).
        match (prop_str(h, i, PropId::Path), b.get("Path")) {
            (Some(p), t) => assert_eq!(Some(&p), t, "path of item {i}"),
            (None, t) => assert!(t.is_none() || t == Some(&path), "path of item {i}: {t:?} vs {path}"),
        }
        for &id in h.item_prop_ids() {
            let name = id.name();
            if id == PropId::Path || skip.contains(&name) {
                continue;
            }
            let ours = prop_to_string(id, &h.item_property(i, id).unwrap());
            let theirs = b.get(name).cloned().unwrap_or_default();
            // 7zz's multi-line printer drops a trailing LF.
            assert_eq!(ours.trim_end_matches('\n'), theirs, "item {i} ({path}) property {name}");
        }
    }
    for &id in h.archive_prop_ids() {
        let name = id.name();
        if skip.contains(&name) {
            continue;
        }
        let ours = prop_to_string(id, &h.archive_property(id).unwrap());
        let theirs = slt.arc.get(name).cloned().unwrap_or_default();
        assert_eq!(ours.trim_end_matches('\n'), theirs, "archive property {name}");
    }
    slt
}

/// Extracts with `7zz x -t<ty>` and compares every non-directory item's bytes with ours.
/// Also checks that `test` reports all items OK.
pub fn compare_extract(h: &mut dyn InArchive, arc: &Path, ty: &str) {
    let dir = scratch("x");
    let t = format!("-t{ty}");
    let o = format!("-o{}", dir.path().display());
    let (_ok, out) = sz_testutil::try_7zz(&["x", "-y", &t, &o, arc.to_str().unwrap()], None);
    let (data, res) = extract(h, None);
    for i in 0..h.num_items() {
        if is_dir(h, i) {
            continue;
        }
        let path = ui_path(h, i, arc);
        let ours = data.get(&i).unwrap_or_else(|| panic!("no data for {path}"));
        let theirs_p = dir.path().join(&path);
        let Ok(meta) = std::fs::symlink_metadata(&theirs_p) else {
            panic!("7zz didn't extract {path}: {out}");
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let theirs = std::fs::read(&theirs_p).unwrap();
        assert_eq!(res.get(&i), Some(&OpResult::Ok), "{path}");
        assert!(ours.len() == theirs.len() && *ours == theirs, "data differs: {path} ({} vs {})", ours.len(), theirs.len());
    }
    let r = test_all(h);
    assert!(all_ok(&r), "test: {r:?}");
}

/// Fixture directory for format `fmt` (tests/fixtures/<fmt>).
pub fn fixture_dir(fmt: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(fmt)
}

// ---------------------------------------------------------------------------------------------
// hdiutil helpers (macOS) for FAT / MBR / GPT / APM fixtures.

/// An attached disk image; detached on drop.
pub struct Attached {
    pub dev: String,
    pub mount: Option<PathBuf>,
}

impl Drop for Attached {
    fn drop(&mut self) {
        for _ in 0..5 {
            let st = std::process::Command::new("hdiutil").args(["detach", &self.dev, "-force"]).output();
            if matches!(st, Ok(ref o) if o.status.success()) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }
}

pub fn have_hdiutil() -> bool {
    cfg!(target_os = "macos") && Path::new("/usr/bin/hdiutil").exists()
}

/// `hdiutil create -size <size> -fs <fs> -layout <layout> -volname <vol> <out>` (out ends in .dmg).
pub fn hdiutil_create(out: &Path, size: &str, fs: &str, layout: &str, vol: &str) -> bool {
    let o = std::process::Command::new("hdiutil")
        .args(["create", "-quiet", "-size", size, "-fs", fs, "-layout", layout, "-volname", vol])
        .arg(out)
        .output();
    match o {
        Ok(o) if o.status.success() => true,
        Ok(o) => {
            eprintln!("hdiutil create failed: {}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
            false
        }
        Err(_) => false,
    }
}

/// Attaches an image read-write, returns the device + first mount point.
pub fn hdiutil_attach(img: &Path) -> Option<Attached> {
    let o = std::process::Command::new("hdiutil").args(["attach", "-nobrowse", "-owners", "off"]).arg(img).output().ok()?;
    if !o.status.success() {
        eprintln!("hdiutil attach failed: {}", String::from_utf8_lossy(&o.stderr));
        return None;
    }
    let s = String::from_utf8_lossy(&o.stdout);
    let mut dev = None;
    let mut mount = None;
    for line in s.lines() {
        let cols: Vec<&str> = line.split('\t').map(|c| c.trim()).collect();
        if dev.is_none() {
            dev = cols.first().map(|d| d.to_string());
        }
        if let Some(m) = cols.last()
            && m.starts_with('/')
            && !m.starts_with("/dev/")
        {
            mount = Some(PathBuf::from(m));
        }
    }
    Some(Attached { dev: dev?, mount })
}

/// `hdiutil convert -format UDTO` (raw); returns the path of the produced `.cdr`.
pub fn hdiutil_to_raw(img: &Path, out_base: &Path) -> Option<PathBuf> {
    let o =
        std::process::Command::new("hdiutil").args(["convert", "-quiet", "-format", "UDTO", "-o"]).arg(out_base).arg(img).output().ok()?;
    if !o.status.success() {
        eprintln!("hdiutil convert failed: {}", String::from_utf8_lossy(&o.stderr));
        return None;
    }
    let p = out_base.with_extension("cdr");
    p.exists().then_some(p)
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
