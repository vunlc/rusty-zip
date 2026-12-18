//! SquashFS handler tests: fixtures made by squashfs-tools 4.x (see fixtures/squashfs/README.md)
//! compared against reference/7zz (`l -slt`, `x`), plus random access through `item_stream`.

mod img_common;

use img_common::*;
use std::path::PathBuf;
use sz_core::{InArchive, OpResult, PropId, PropValue};
use sz_formats::squashfs;

fn fixture(name: &str) -> PathBuf {
    fixture_dir("squashfs").join(name)
}

fn create() -> Box<dyn InArchive> {
    (squashfs::arc_info().create)()
}

fn xz_supported() -> bool {
    squashfs::handler::xz_available()
}

fn check_fixture(name: &str, method: &str) {
    check_fixture_fs(name, method, "SquashFS 4.0", 15);
}

fn check_fixture_fs(name: &str, method: &str, fs: &str, min_items: u32) {
    let path = fixture(name);
    let mut h = open_path(create, &path).unwrap();
    assert_eq!(prop_str_arc(&*h, PropId::Method).as_deref(), Some(method));
    assert_eq!(prop_str_arc(&*h, PropId::FileSystem).as_deref(), Some(fs));
    assert!(h.num_items() >= min_items);
    if !have_7zz() {
        let r = test_all(&mut *h);
        assert!(all_ok(&r), "{r:?}");
        return;
    }
    compare_listing(&*h, &path, "SquashFS", &[]);
    let phy = h.archive_property(PropId::PhySize).unwrap();
    let slt = slt_7zz(&path, "SquashFS");
    assert_eq!(phy.as_u64().map(|v| v.to_string()), slt.arc.get("Physical Size").cloned());
    compare_extract(&mut *h, &path, "SquashFS");
}

fn prop_str_arc(h: &dyn InArchive, p: PropId) -> Option<String> {
    match h.archive_property(p).ok()? {
        PropValue::Str(s) => Some(s),
        _ => None,
    }
}

#[test]
fn gzip() {
    check_fixture("v4_gzip.squashfs", "ZLIB");
}

#[test]
fn gzip_128k_blocks() {
    check_fixture("v4_gzip_128k.squashfs", "ZLIB");
}

#[test]
fn gzip_no_fragments() {
    check_fixture("v4_gzip_nofrag.squashfs", "ZLIB");
}

#[test]
fn gzip_uncompressed_everything() {
    check_fixture("v4_gzip_uncomp.squashfs", "ZLIB");
}

#[test]
fn v3_little_endian() {
    check_fixture_fs("v3_le.squashfs", "ZLIB", "SquashFS 3.1", 11);
}

#[test]
fn v3_big_endian() {
    check_fixture_fs("v3_be.squashfs", "ZLIB", "SquashFS 3.1", 11);
    let h = open_path(create, &fixture("v3_be.squashfs")).unwrap();
    assert_eq!(h.archive_property(PropId::BigEndian).unwrap(), PropValue::Bool(true));
}

#[test]
fn v3_no_fragments() {
    check_fixture_fs("v3_le_nofrag.squashfs", "ZLIB", "SquashFS 3.1", 11);
}

#[test]
fn lzo() {
    check_fixture("v4_lzo.squashfs", "LZO");
}

#[test]
fn zstd() {
    check_fixture("v4_zstd.squashfs", "ZSTD");
}

#[test]
fn xz() {
    let path = fixture("v4_xz.squashfs");
    if !xz_supported() {
        // Metadata blocks are XZ-compressed too: open fails with "unsupported" until sz-xz is wired.
        assert!(open_path(create, &path).is_err());
        return;
    }
    check_fixture("v4_xz.squashfs", "XZ");
}

#[test]
fn lz4_is_unsupported() {
    // 7-Zip has no LZ4 support for SquashFS: open fails (E_NOTIMPL).
    let path = fixture("v4_lz4.squashfs");
    assert!(open_path(create, &path).is_err());
}

#[test]
fn not_squashfs() {
    assert!(open_mem(create, vec![0u8; 4096]).is_err());
    let mut d = std::fs::read(fixture("v4_gzip.squashfs")).unwrap();
    d.truncate(200);
    assert!(open_mem(create, d).is_err());
}

#[test]
fn random_access_item_stream() {
    for name in
        ["v4_gzip.squashfs", "v4_lzo.squashfs", "v4_zstd.squashfs", "v4_gzip_nofrag.squashfs", "v4_gzip_128k.squashfs", "v3_be.squashfs"]
    {
        let path = fixture(name);
        let mut h = open_path(create, &path).unwrap();
        let (data, res) = extract(&mut *h, None);
        assert!(all_ok(&res), "{name}: {res:?}");
        for i in 0..h.num_items() {
            if is_dir(&*h, i) {
                continue;
            }
            let s = h.item_stream(i).unwrap().expect("stream");
            let whole = read_stream_all(&s);
            assert_eq!(whole, data[&i], "{name} item {i}");
            // unaligned reads crossing block boundaries, backwards
            let n = whole.len() as u64;
            let mut pos = n;
            while pos > 0 {
                let start = pos.saturating_sub(3001);
                let mut buf = vec![0u8; (pos - start) as usize];
                s.read_exact_at(start, &mut buf).unwrap();
                assert_eq!(&buf[..], &whole[start as usize..pos as usize]);
                pos = start;
            }
        }
    }
}

#[test]
fn corrupt_data_block_reports_data_error() {
    let mut d = std::fs::read(fixture("v4_gzip_nofrag.squashfs")).unwrap();
    // The first data block starts right after the 96-byte superblock: corrupt its middle.
    for b in &mut d[200..260] {
        *b ^= 0x5A;
    }
    let mut h = open_mem(create, d).unwrap();
    let r = test_all(&mut *h);
    assert!(r.values().any(|&v| v == OpResult::DataError), "{r:?}");
}
