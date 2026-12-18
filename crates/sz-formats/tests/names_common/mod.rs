//! Checks for item names with invalid UTF-8: 7-Zip (macOS) converts them with
//! ConvertUTF8ToUnicode, so every invalid byte becomes the escape point U+EF00 + byte, both in
//! `7zz l -slt` and in the names `7zz x` writes. Included with
//! `#[path = "names_common/mod.rs"] mod names;`.
#![allow(dead_code)]

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use sz_core::{InArchive, InStreamRef, OpenCallback, Progress, PropId, PropValue};

struct Cb;
impl Progress for Cb {}
impl OpenCallback for Cb {}

/// Opens `data` (written to `<dir>/<name>`) with `h`.
pub fn open(mut h: Box<dyn InArchive>, path: &Path) -> Box<dyn InArchive> {
    let s: InStreamRef = Arc::new(sz_core::stream::FileInStream::open(path).unwrap());
    h.open(s, None, &Cb).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    h
}

pub fn paths(h: &dyn InArchive) -> Vec<String> {
    (0..h.num_items())
        .map(|i| match h.item_property(i, PropId::Path).unwrap() {
            PropValue::Str(s) => s,
            v => panic!("item {i} path {v:?}"),
        })
        .collect()
}

fn is_dir(h: &dyn InArchive, i: u32) -> bool {
    matches!(h.item_property(i, PropId::IsDir).unwrap(), PropValue::Bool(true))
}

/// Every file / directory below `root`, relative, '/'-separated.
fn walk(root: &Path, rel: &str, out: &mut BTreeSet<String>) {
    for e in std::fs::read_dir(root.join(rel)).unwrap() {
        let e = e.unwrap();
        let name = e.file_name().into_string().expect("names written by 7zz are valid UTF-8");
        let r = if rel.is_empty() { name } else { format!("{rel}/{name}") };
        if e.file_type().unwrap().is_dir() {
            walk(root, &r, out);
        }
        out.insert(r);
    }
}

/// Compares our item paths with `7zz l -slt -t<ty>` and with the names `7zz x -t<ty>` creates
/// on disk; `expected` must all be among our paths. Skipped without 7zz.
pub fn check_against_7zz(h: &dyn InArchive, arc: &Path, ty: &str, expected: &[&str]) {
    let ours = paths(h);
    for e in expected {
        assert!(ours.iter().any(|p| p == e), "{e:?} not in {ours:?}");
    }
    if sz_testutil::reference_7zz().is_none() {
        eprintln!("note: reference/7zz not found, skipping differential test");
        return;
    }
    let t = format!("-t{ty}");
    let out = sz_testutil::run_7zz(&["l", "-slt", &t, arc.to_str().unwrap()], None);
    let body = &out[out.find("\n----------\n").expect("item list")..];
    let theirs: Vec<String> = body.lines().filter_map(|l| l.strip_prefix("Path = ")).map(str::to_string).collect();
    assert_eq!(ours, theirs, "7zz l -slt");

    let dir = tempfile::tempdir().unwrap();
    let o = format!("-o{}", dir.path().display());
    let _ = sz_testutil::try_7zz(&["x", "-y", &t, &o, arc.to_str().unwrap()], None);
    let mut on_disk = BTreeSet::new();
    walk(dir.path(), "", &mut on_disk);
    for (i, p) in ours.iter().enumerate() {
        assert!(on_disk.contains(p), "7zz x did not write {p:?} (item {i}, dir {}); on disk: {on_disk:?}", is_dir(h, i as u32));
    }
}
