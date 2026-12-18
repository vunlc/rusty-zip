//! Shared helpers for the zip tests.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use sz_core::{
    AskMode, ExtractCallback, FileTime, InArchive, InStreamRef, OpResult, OpenCallback, OutArchive, Progress,
    PropId, PropValue, Result, SzError, UpdateCallback, UpdateItem,
};
use sz_formats::zip::ZipHandler;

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

pub fn open_zip(path: &Path) -> ZipHandler {
    try_open_zip(path, &[]).unwrap()
}

pub fn try_open_zip(path: &Path, props: &[(String, PropValue)]) -> Result<ZipHandler> {
    let mut h = ZipHandler::new();
    if !props.is_empty() {
        h.set_open_properties(props)?;
    }
    let s: InStreamRef = Arc::new(sz_core::stream::FileInStream::open(path)?);
    h.open(s, None, &OpenCb { path: path.to_path_buf(), password: None })?;
    Ok(h)
}

pub fn open_mem(data: Vec<u8>) -> Result<ZipHandler> {
    let mut h = ZipHandler::new();
    let s: InStreamRef = Arc::new(sz_core::stream::MemInStream::new(data));
    h.open(s, None, &sz_core::NoOpenCallback)?;
    Ok(h)
}

pub fn prop_str(h: &ZipHandler, i: u32, p: PropId) -> Option<String> {
    match h.item_property(i, p).unwrap() {
        PropValue::Str(s) => Some(s),
        PropValue::Empty => None,
        v => Some(format!("{v:?}")),
    }
}

/// Collects extracted data in memory.
pub struct MemExtract {
    pub data: Mutex<BTreeMap<u32, Vec<u8>>>,
    pub results: Mutex<BTreeMap<u32, OpResult>>,
    pub password: Option<String>,
    pub parallel: bool,
    pub completed: AtomicU64,
    pub threads: Mutex<std::collections::HashSet<std::thread::ThreadId>>,
}

impl MemExtract {
    pub fn new(password: Option<&str>, parallel: bool) -> Self {
        MemExtract {
            data: Mutex::new(BTreeMap::new()),
            results: Mutex::new(BTreeMap::new()),
            password: password.map(|s| s.to_string()),
            parallel,
            completed: AtomicU64::new(0),
            threads: Mutex::new(Default::default()),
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
    fn add_completed(&self, d: u64) -> Result<()> {
        self.completed.fetch_add(d, Ordering::Relaxed);
        Ok(())
    }
}
impl ExtractCallback for MemExtract {
    fn get_stream(&self, index: u32, mode: AskMode) -> Result<Option<Box<dyn Write + Send>>> {
        self.threads.lock().unwrap().insert(std::thread::current().id());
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
        self.password.clone().ok_or(SzError::WrongPassword)
    }
    fn allow_parallel(&self) -> bool {
        self.parallel
    }
}

/// Extracts all items; returns path -> data for files, and the results.
pub fn extract_all(h: &mut ZipHandler, password: Option<&str>, parallel: bool) -> (BTreeMap<String, Vec<u8>>, BTreeMap<u32, OpResult>) {
    let cb = MemExtract::new(password, parallel);
    h.extract(None, false, &cb).unwrap();
    let data = cb.data.lock().unwrap();
    let mut out = BTreeMap::new();
    for i in 0..h.num_items() {
        let is_dir = matches!(h.item_property(i, PropId::IsDir).unwrap(), PropValue::Bool(true));
        if is_dir {
            continue;
        }
        let name = prop_str(h, i, PropId::Path).unwrap();
        if let Some(d) = data.get(&i) {
            out.insert(name, d.clone());
        }
    }
    let r = cb.results.lock().unwrap().clone();
    (out, r)
}

pub fn test_all(h: &mut ZipHandler, password: Option<&str>, parallel: bool) -> BTreeMap<u32, OpResult> {
    let cb = MemExtract::new(password, parallel);
    h.extract(None, true, &cb).unwrap();
    let r = cb.results.lock().unwrap().clone();
    r
}

pub fn all_ok(r: &BTreeMap<u32, OpResult>) -> bool {
    r.values().all(|&v| v == OpResult::Ok)
}

/// Update callback over in-memory files.
pub struct MemUpdate {
    pub files: Vec<Option<Vec<u8>>>,
    pub password: Option<String>,
    pub results: Mutex<Vec<(usize, OpResult)>>,
    pub opens: AtomicU64,
}

impl Progress for MemUpdate {}
impl UpdateCallback for MemUpdate {
    fn get_stream(&self, item: usize) -> Result<Option<Box<dyn Read + Send>>> {
        self.opens.fetch_add(1, Ordering::Relaxed);
        Ok(self.files[item].clone().map(|d| Box::new(Cursor::new(d)) as Box<dyn Read + Send>))
    }
    fn set_operation_result(&self, item: usize, result: OpResult) -> Result<()> {
        self.results.lock().unwrap().push((item, result));
        Ok(())
    }
    fn password(&self) -> Option<String> {
        self.password.clone()
    }
}

/// Fixed time used for new items: 2024-05-06 07:08:10 UTC.
pub fn fixed_time() -> FileTime {
    FileTime::from_unix(1_714_979_290, 0)
}

pub fn new_file_item(name: &str, size: u64) -> UpdateItem {
    UpdateItem {
        new_data: true,
        new_props: true,
        name: name.to_string(),
        size,
        attrib: 0x20 | 0x8000 | (0o100644 << 16),
        mtime: Some(fixed_time()),
        ..Default::default()
    }
}

pub fn new_dir_item(name: &str) -> UpdateItem {
    UpdateItem {
        new_data: true,
        new_props: true,
        name: name.to_string(),
        is_dir: true,
        attrib: 0x10 | 0x8000 | (0o40755 << 16),
        mtime: Some(fixed_time()),
        ..Default::default()
    }
}

/// Creates a zip in memory from (name, data) files (names ending with '/' are folders).
pub fn create_zip(files: &[(String, Vec<u8>)], props: &[(&str, PropValue)], password: Option<&str>) -> Result<Vec<u8>> {
    let mut h = ZipHandler::new();
    let props: Vec<(String, PropValue)> = props.iter().map(|(n, v)| (n.to_string(), v.clone())).collect();
    h.set_properties(&props)?;
    let mut items = Vec::new();
    let mut datas = Vec::new();
    for (n, d) in files {
        if let Some(dn) = n.strip_suffix('/') {
            items.push(new_dir_item(dn));
            datas.push(None);
        } else {
            items.push(new_file_item(n, d.len() as u64));
            datas.push(Some(d.clone()));
        }
    }
    let cb = MemUpdate { files: datas, password: password.map(|s| s.to_string()), results: Mutex::new(Vec::new()), opens: AtomicU64::new(0) };
    let mut out = Cursor::new(Vec::new());
    h.update(&mut out, &items, &cb)?;
    Ok(out.into_inner())
}

pub fn scratch_dir(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new().prefix(&format!("szzip-{name}-")).tempdir().unwrap()
}

/// Writes files to `dir` and runs 7zz with `args` in it.
pub fn make_7zz_zip(dir: &Path, files: &[(String, Vec<u8>)], args: &[&str]) -> PathBuf {
    let src = dir.join("src");
    for (n, d) in files {
        let p = src.join(n);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, d).unwrap();
    }
    let arc = dir.join("a.zip");
    let _ = std::fs::remove_file(&arc);
    let mut a: Vec<&str> = vec!["a", "-tzip", arc.to_str().unwrap()];
    a.extend_from_slice(args);
    a.push("-r");
    a.push(".");
    sz_testutil::run_7zz(&a, Some(&src));
    arc
}

pub fn corpus() -> Vec<(String, Vec<u8>)> {
    sz_testutil::small_corpus().into_iter().map(|(n, d)| (format!("{n}.bin"), d)).collect()
}
