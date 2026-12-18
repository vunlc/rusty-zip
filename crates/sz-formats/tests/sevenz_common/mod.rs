//! Shared helpers for the 7z tests.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use sz_core::{
    AskMode, ExtractCallback, InArchive, InStreamRef, OpResult, OpenCallback, Progress, PropId, PropValue, Result,
    SzError,
};
use sz_formats::sevenz::SevenZHandler;

pub fn have_7zz() -> bool {
    if sz_testutil::reference_7zz().is_none() {
        eprintln!("note: reference/7zz not found, skipping differential test");
        return false;
    }
    true
}

/// Open callback with volume support (files next to `path`).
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
        let f = sz_core::stream::FileInStream::open(&p).ok()?;
        Some(Arc::new(f))
    }
    fn archive_name(&self) -> Option<String> {
        Some(self.path.file_name()?.to_string_lossy().into_owned())
    }
}

pub fn open_7z(path: &Path, password: Option<&str>) -> Result<SevenZHandler> {
    let mut h = SevenZHandler::new();
    let s: InStreamRef = Arc::new(sz_core::stream::FileInStream::open(path)?);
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
    pub asked_password: AtomicBool,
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
            asked_password: AtomicBool::new(false),
        }
    }
}

struct Sink {
    index: u32,
    buf: Vec<u8>,
    owner: *const MemExtract,
}
unsafe impl Send for Sink {}

impl Write for Sink {
    fn write(&mut self, d: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(d);
        Ok(d.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for Sink {
    fn drop(&mut self) {
        // SAFETY: the MemExtract outlives the extraction call that owns this sink.
        let owner = unsafe { &*self.owner };
        owner.data.lock().unwrap().insert(self.index, std::mem::take(&mut self.buf));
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
        Ok(Some(Box::new(Sink { index, buf: Vec::new(), owner: self as *const _ })))
    }
    fn set_operation_result(&self, index: u32, result: OpResult, encrypted: bool) -> Result<()> {
        self.results.lock().unwrap().insert(index, (result, encrypted));
        Ok(())
    }
    fn password(&self) -> Result<String> {
        self.asked_password.store(true, Ordering::Relaxed);
        self.password.clone().ok_or(SzError::WrongPassword)
    }
    fn allow_parallel(&self) -> bool {
        self.parallel
    }
}

pub fn prop_str(h: &SevenZHandler, i: u32, p: PropId) -> String {
    match h.item_property(i, p).unwrap() {
        PropValue::Str(s) => s,
        _ => String::new(),
    }
}

pub fn is_dir(h: &SevenZHandler, i: u32) -> bool {
    matches!(h.item_property(i, PropId::IsDir).unwrap(), PropValue::Bool(true))
}

/// Extracts everything into memory: path -> data (files only), and checks all results are Ok.
pub fn extract_all(h: &mut SevenZHandler, password: Option<&str>, parallel: bool) -> BTreeMap<String, Vec<u8>> {
    let cb = MemExtract::new(password, parallel);
    h.extract(None, false, &cb).unwrap();
    let results = cb.results.lock().unwrap();
    assert_eq!(results.len() as u32, h.num_items(), "every item gets a result");
    for (i, (r, _)) in results.iter() {
        assert_eq!(*r, OpResult::Ok, "item {i} {}", prop_str(h, *i, PropId::Path));
    }
    let data = cb.data.lock().unwrap();
    let mut out = BTreeMap::new();
    for i in 0..h.num_items() {
        if is_dir(h, i) {
            continue;
        }
        let name = prop_str(h, i, PropId::Path);
        out.insert(name, data.get(&i).cloned().unwrap_or_default());
    }
    out
}

/// Reads a directory tree into path -> data (files only), with `/` separators.
pub fn read_tree(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(base: &Path, p: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for e in std::fs::read_dir(p).unwrap().flatten() {
            let path = e.path();
            if path.is_dir() {
                walk(base, &path, out);
            } else {
                let rel = path.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/");
                out.insert(rel, std::fs::read(&path).unwrap());
            }
        }
    }
    let mut m = BTreeMap::new();
    walk(dir, dir, &mut m);
    m
}

/// Creates a corpus dir in `tmp` and returns (dir, files).
pub fn corpus_dir(tmp: &Path) -> (PathBuf, BTreeMap<String, Vec<u8>>) {
    let dir = tmp.join("src");
    std::fs::create_dir_all(&dir).unwrap();
    let files = sz_testutil::small_corpus();
    sz_testutil::write_tree(&dir, &files);
    let m = read_tree(&dir);
    (dir, m)
}
