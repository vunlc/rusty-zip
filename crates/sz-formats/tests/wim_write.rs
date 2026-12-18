//! WIM writer tests: archives created / updated by our port must be byte-identical to
//! `reference/7zz a -twim` output, modulo the random GUID (header 0x18..0x28) and the
//! CREATIONTIME / LASTMODIFICATIONTIME values in the XML.
//!
//! Item attributes and times are taken from the 7zz archive itself (7zz gets them from
//! stat()), and the root folder properties (7-Zip's IArchiveGetRootProps of the update
//! callback, which sz-core doesn't have) are passed with `WimHandler::update_with_root`.

mod cab_common;
mod wim_common;
use cab_common::*;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use sz_core::stream::FileInStream;
use sz_core::{InArchive, InStreamRef, OutArchive, Progress, PropId, PropValue, Result, UpdateCallback, UpdateItem};
use sz_formats::wim::{WimHandler, WimRootProps};
use wim_common::*;

struct FsUpdate {
    root: PathBuf,
    items: Vec<UpdateItem>,
}

impl Progress for FsUpdate {}
impl UpdateCallback for FsUpdate {
    fn get_stream(&self, item: usize) -> Result<Option<Box<dyn Read + Send>>> {
        let p = self.root.join(&self.items[item].name);
        Ok(Some(Box::new(std::fs::File::open(p)?)))
    }
}

fn open_wim(arc: &Path) -> WimHandler {
    let mut h = WimHandler::new();
    let s: InStreamRef = Arc::new(FileInStream::open(arc).unwrap());
    h.open(s, None, &OpenCb { path: Some(arc.to_path_buf()) }).unwrap();
    h
}

fn root_props(h: &WimHandler) -> WimRootProps {
    let t = |p| match h.root_property(p) {
        PropValue::Time(t) => Some(t),
        _ => None,
    };
    WimRootProps {
        attrib: match h.root_property(PropId::Attrib) {
            PropValue::U32(a) => Some(a),
            _ => None,
        },
        ctime: t(PropId::CTime),
        atime: t(PropId::ATime),
        mtime: t(PropId::MTime),
        nt_secure: None,
    }
}

/// Update items describing the files of a 7zz-made archive as new items (data read from disk).
fn items_like(h: &WimHandler) -> Vec<UpdateItem> {
    let mut v = Vec::new();
    for i in 0..h.num_items() {
        let Some(path) = prop_str(h, i, PropId::Path) else { continue };
        let is_dir = is_dir(h, i);
        v.push(UpdateItem {
            new_data: true,
            new_props: true,
            index_in_archive: None,
            name: path,
            is_dir,
            size: match h.item_property(i, PropId::Size).unwrap() {
                PropValue::U64(s) => s,
                _ => 0,
            },
            attrib: match h.item_property(i, PropId::Attrib).unwrap() {
                PropValue::U32(a) => a,
                _ => 0,
            },
            mtime: match h.item_property(i, PropId::MTime).unwrap() {
                PropValue::Time(t) if t.ticks != 0 => Some(t),
                _ => None,
            },
            ..Default::default()
        });
    }
    v
}

fn write_ours(h: &mut WimHandler, root: &Path, items: Vec<UpdateItem>, rp: &WimRootProps) -> Vec<u8> {
    let cb = FsUpdate { root: root.to_path_buf(), items };
    let mut out = Cursor::new(Vec::new());
    h.update_with_root(&mut out, &cb.items, &cb, rp).unwrap();
    out.into_inner()
}

fn assert_same_wim(ours: &[u8], theirs: &[u8]) {
    let a = mask_wim(ours);
    let b = mask_wim(theirs);
    if a != b {
        let first = a.iter().zip(&b).position(|(x, y)| x != y);
        panic!("WIM differs: len {} vs {}, first difference at {:?}", a.len(), b.len(), first);
    }
}

#[test]
fn create_is_byte_identical_to_7zz() {
    if !have_7zz() {
        return;
    }
    let d = scratch("wimw");
    let r = d.path();
    // at most one file per folder: 7zz adds files in readdir() order, which we can't know
    put(r, "src/a.txt", b"hello\n");
    put(r, "src/sub/dup.txt", b"hello\n");
    put(r, "src/sub/deep/rand.bin", &random_data(200_000, 9));
    put(r, "src/z/zero.txt", b"");
    put(r, "src/\u{4e2d}\u{6587}/\u{e9}.txt", b"unicode");
    std::fs::create_dir_all(r.join("src/empty")).unwrap();
    std::fs::create_dir_all(r.join("src/empty2/inner")).unwrap();
    let arc = r.join("t.wim");
    sz_testutil::run_7zz(&["a", "-twim", arc.to_str().unwrap(), "src"], Some(r));
    let theirs = std::fs::read(&arc).unwrap();

    let h7 = open_wim(&arc);
    let items = items_like(&h7);
    let rp = root_props(&h7);
    let mut h = WimHandler::new();
    let ours = write_ours(&mut h, r, items, &rp);
    assert_same_wim(&ours, &theirs);

    // our archive is readable by 7zz and by us
    let ours_p = r.join("ours.wim");
    std::fs::write(&ours_p, &ours).unwrap();
    assert!(test_7zz_ok(&ours_p, "wim"));
    let mut h2 = open_path(|| Box::new(WimHandler::new()), &ours_p).unwrap();
    compare_listing(h2.as_ref(), &ours_p, "wim", &[]);
    compare_extract(h2.as_mut(), &ours_p, "wim");
}

#[test]
fn create_two_files_per_folder_matches_one_order() {
    if !have_7zz() {
        return;
    }
    let d = scratch("wimw2");
    let r = d.path();
    put(r, "src/one.txt", b"1");
    put(r, "src/two.txt", b"22");
    let arc = r.join("t.wim");
    sz_testutil::run_7zz(&["a", "-twim", arc.to_str().unwrap(), "src"], Some(r));
    let theirs = std::fs::read(&arc).unwrap();
    let h7 = open_wim(&arc);
    let items = items_like(&h7);
    let rp = root_props(&h7);
    let mut rev = items.clone();
    let n = rev.len();
    rev.swap(n - 1, n - 2);
    let a = write_ours(&mut WimHandler::new(), r, items, &rp);
    let b = write_ours(&mut WimHandler::new(), r, rev, &rp);
    let t = mask_wim(&theirs);
    assert!(mask_wim(&a) == t || mask_wim(&b) == t, "neither item order reproduces 7zz output");
}

#[test]
fn update_is_byte_identical_to_7zz() {
    if !have_7zz() {
        return;
    }
    let d = scratch("wimu");
    let r = d.path();
    put(r, "src/a.txt", b"hello\n");
    put(r, "src/sub/b.bin", &random_data(50_000, 3));
    let arc = r.join("t.wim");
    sz_testutil::run_7zz(&["a", "-twim", arc.to_str().unwrap(), "src"], Some(r));

    put(r, "new.txt", b"hello\n"); // duplicate content of src/a.txt
    let upd = r.join("u.wim");
    std::fs::copy(&arc, &upd).unwrap();
    sz_testutil::run_7zz(&["a", "-twim", upd.to_str().unwrap(), "new.txt"], Some(r));
    let theirs = std::fs::read(&upd).unwrap();
    let rp = root_props(&open_wim(&upd));

    // keep every old item, add new.txt (7-Zip feeds update items sorted by path)
    let mut h = open_wim(&arc);
    let mut items: Vec<UpdateItem> = Vec::new();
    for i in 0..h.num_items() {
        items.push(UpdateItem {
            new_data: false,
            new_props: false,
            index_in_archive: Some(i),
            name: prop_str(&h, i, PropId::Path).unwrap(),
            is_dir: is_dir(&h, i),
            ..Default::default()
        });
    }
    let h_new = open_wim(&upd);
    let new_idx = (0..h_new.num_items()).find(|&i| prop_str(&h_new, i, PropId::Path).as_deref() == Some("new.txt")).unwrap();
    let mut it = items_like(&h_new).remove(new_idx as usize);
    it.name = "new.txt".into();
    items.push(it);
    items.sort_by(|a, b| a.name.cmp(&b.name));
    let ours = write_ours(&mut h, r, items, &rp);
    assert_same_wim(&ours, &theirs);
}

#[test]
fn set_properties_and_errors() {
    let mut h = WimHandler::new();
    h.set_properties(&[("tc".into(), PropValue::Bool(true)), ("x".into(), PropValue::U32(9))]).unwrap();
    assert!(h.set_properties(&[("bogus".into(), PropValue::U32(1))]).is_err());
    // empty archive: root folder only, still a valid WIM
    let cb = FsUpdate { root: PathBuf::from("/nonexistent"), items: Vec::new() };
    let mut out = Cursor::new(Vec::new());
    h.set_properties(&[]).unwrap();
    h.update(&mut out, &[], &cb).unwrap();
    let data = out.into_inner();
    let h2 = open_mem(|| Box::new(WimHandler::new()), data.clone()).unwrap();
    assert_eq!(h2.num_items(), 0);
    if have_7zz() {
        let d = scratch("wime");
        let p = d.path().join("e.wim");
        std::fs::write(&p, &data).unwrap();
        assert!(test_7zz_ok(&p, "wim"));
    }
}
