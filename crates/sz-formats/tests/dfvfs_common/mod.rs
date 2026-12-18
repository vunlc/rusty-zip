//! Helpers for the real-world disk images from dfVFS's test_data (tests/fixtures/<fmt>/*.gz,
//! see the README.md next to them). Included with
//! `#[path = "dfvfs_common/mod.rs"] mod dfvfs;` after `mod img_common;`.
#![allow(dead_code)]

use crate::img_common::*;
use std::path::{Path, PathBuf};
use sz_core::InArchive;

/// Decompresses a `gzip -9 -n` file (no optional header fields) with the Deflate decoder.
pub fn gunzip(gz: &[u8]) -> Vec<u8> {
    assert_eq!(&gz[..4], &[0x1F, 0x8B, 8, 0]);
    let isize = u32::from_le_bytes(gz[gz.len() - 4..].try_into().unwrap()) as u64;
    let mut dec = sz_deflate::DeflateDecoder::new(false);
    sz_core::codec::decode_to_vec(&mut dec, &gz[10..gz.len() - 8], Some(isize)).unwrap()
}

/// Writes `tests/fixtures/<fmt>/<name>.gz` uncompressed as `<dir>/<name>` (the original file
/// name: differencing images find their parent by it).
pub fn unpack(fmt: &str, name: &str, dir: &Path) -> PathBuf {
    let gz = std::fs::read(fixture_dir(fmt).join(format!("{name}.gz"))).unwrap();
    let p = dir.join(name);
    std::fs::write(&p, gunzip(&gz)).unwrap();
    p
}

/// `l -slt`, extraction (bytes + results) and test mode of `path` against `7zz -t<ty>`.
pub fn check_against_7zz(create: Create, path: &Path, ty: &str, skip: &[&str]) -> Box<dyn InArchive> {
    let mut h = open_path(create, path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    if !have_7zz() {
        return h;
    }
    let slt = compare_listing(h.as_ref(), path, ty, skip);
    // handler-defined (kpidUserDefined) archive properties
    for (name, v) in h.user_archive_props() {
        let ours = prop_to_string(sz_core::PropId::Comment, &v);
        let theirs = slt.arc.get(name).cloned().unwrap_or_default();
        assert_eq!(ours, theirs, "archive property {name}");
    }
    for i in 0..h.num_items() {
        for (name, v) in h.user_item_props(i) {
            let ours = prop_to_string(sz_core::PropId::Comment, &v);
            let theirs = slt.items[i as usize].get(name).cloned().unwrap_or_default();
            assert_eq!(ours, theirs, "item {i} property {name}");
        }
    }
    compare_extract(h.as_mut(), path, ty);
    let t = format!("-t{ty}");
    let (ok, out) = sz_testutil::try_7zz(&["t", &t, path.to_str().unwrap()], None);
    assert!(ok && out.contains("Everything is Ok"), "{out}");
    h
}
