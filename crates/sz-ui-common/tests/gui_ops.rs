//! Tests of the GUI engine operations ported from 7z2606-src/CPP/7zip/UI/Agent/AgentOut.cpp
//! (DoOperation with an archive folder prefix, RenameItem for folders, CreateFolder) and of the
//! ratio info that the update code sends (CLocalProgress / CMtCompressProgressMixer).
//! Archives are checked with the reference `7zz` when it is present.
#![cfg(feature = "registry")]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use sz_core::{PropId, Result, SzError};
use sz_testutil::{DataKind, gen_data, reference_7zz, try_7zz};
use sz_ui_common::set_properties::Property;
use sz_ui_common::{
    Codecs, DirItemsUi, OpenOptions, OpenUi, SilentUi, UpdateOptions, UpdateUi, create_folder, open_archive, rename_prefix, update,
};

/// Records SetRatioInfo calls.
#[derive(Default)]
struct RatioUi {
    calls: Mutex<Vec<(u64, u64)>>,
}
impl OpenUi for RatioUi {}
impl DirItemsUi for RatioUi {}
impl UpdateUi for RatioUi {
    fn set_ratio_info(&self, in_size: u64, out_size: u64) -> Result<()> {
        self.calls.lock().unwrap().push((in_size, out_size));
        Ok(())
    }
}

fn props(p: &[(&str, &str)]) -> Vec<Property> {
    p.iter().map(|(n, v)| Property { name: n.to_string(), value: v.to_string() }).collect()
}

fn opts(p: &[(&str, &str)]) -> UpdateOptions {
    UpdateOptions { method_props: props(p), ..Default::default() }
}

fn names(arc: &Path) -> Vec<(String, bool)> {
    let link = open_archive(arc, &OpenOptions::new(Codecs::load()), &SilentUi).unwrap();
    let mut v: Vec<(String, bool)> =
        (0..link.num_items()).map(|i| (link.item_path(i).unwrap(), link.top().is_item_dir(i).unwrap())).collect();
    v.sort();
    v
}

fn files(dir: &Path, list: &[(&str, Vec<u8>)]) -> Vec<PathBuf> {
    list.iter()
        .map(|(n, d)| {
            let p = dir.join(n);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, d).unwrap();
            p
        })
        .collect()
}

/// `7zz t` passes and `7zz x` gives exactly `expect` (path -> data).
fn check_with_7zz(arc: &Path, expect: &[(&str, &[u8])]) {
    if reference_7zz().is_none() {
        eprintln!("reference 7zz not found; skipping the 7zz check");
        return;
    }
    let a = arc.to_string_lossy();
    let (ok, out) = try_7zz(&["t", &a], None);
    assert!(ok, "{out}");
    let x = tempfile::tempdir().unwrap();
    let (ok, out) = try_7zz(&["x", &a, &format!("-o{}", x.path().display())], None);
    assert!(ok, "{out}");
    for (p, d) in expect {
        assert_eq!(fs::read(x.path().join(p)).unwrap(), *d, "{p}");
    }
}

fn pack_sizes(arc: &Path) -> (u64, u64) {
    let link = open_archive(arc, &OpenOptions::new(Codecs::load()), &SilentUi).unwrap();
    let (mut u, mut p) = (0, 0);
    for i in 0..link.num_items() {
        u += link.archive().item_property(i, PropId::Size).unwrap().as_u64().unwrap_or(0);
        p += link.archive().item_property(i, PropId::PackSize).unwrap().as_u64().unwrap_or(0);
    }
    (u, p)
}

/// SetRatioInfo during update: archive-wide (in, out) totals at block / chunk granularity.
#[test]
fn ratio_info_during_update() {
    let d = tempfile::tempdir().unwrap();
    let c = Codecs::load();
    let mut list: Vec<(String, Vec<u8>)> =
        (0..40).map(|i| (format!("s/f{i}.txt"), gen_data(DataKind::Text, 3000 + i * 100, i as u64))).collect();
    list.push(("big.txt".into(), gen_data(DataKind::Text, 6 << 20, 99)));
    let refs: Vec<(&str, Vec<u8>)> = list.iter().map(|(n, v)| (n.as_str(), v.clone())).collect();
    let src = files(&d.path().join("src"), &refs);
    let total: u64 = list.iter().map(|(_, v)| v.len() as u64).sum();

    let check = |name: &str, p: &[(&str, &str)], inputs: &[PathBuf], total: u64, copy_like: bool| {
        let arc = d.path().join(name);
        let ui = RatioUi::default();
        update(&c, &arc.to_string_lossy(), inputs, &opts(p), &ui).unwrap();
        let calls = ui.calls.lock().unwrap().clone();
        assert!(!calls.is_empty(), "{name}: no ratio info");
        // block granularity: far fewer calls than KiB processed
        assert!((calls.len() as u64) < total / 1024 + 64, "{name}: {} calls", calls.len());
        let (i, o) = *calls.last().unwrap();
        assert_eq!(i, total, "{name}");
        if copy_like {
            assert!(calls.iter().all(|(a, b)| a == b), "{name}");
            assert!(calls.windows(2).all(|w| w[0].0 <= w[1].0), "{name}");
        } else {
            assert!(o > 0 && o < i, "{name}: {o} / {i}");
        }
        (arc, o)
    };
    let all_src: Vec<PathBuf> = vec![d.path().join("src/s"), d.path().join("src/big.txt")];

    // zip: serial and multi-threaded paths (workers + chunked parallel Deflate) report the
    // sum of the packed sizes of the compressed items
    for (name, mt) in [("st.zip", "1"), ("mt.zip", "4")] {
        let (arc, o) = check(name, &[("mt", mt)], &all_src, total, false);
        assert_eq!(pack_sizes(&arc), (total, o), "{name}");
    }
    // zip Store (large items streamed directly): in == out
    check("store.zip", &[("x", "0"), ("mt", "2")], &all_src, total, true);
    // single-stream formats
    let big = vec![src.last().unwrap().clone()];
    let big_size = list.last().unwrap().1.len() as u64;
    for name in ["a.gz", "a.bz2", "a.xz"] {
        check(name, &[], &big, big_size, false);
    }
    let (_, o) = check("mt.gz", &[("mt", "4")], &big, big_size, false);
    assert!(o < big_size);
    // tar and wim copy the data: in == out
    check("a.tar", &[], &all_src, total, true);
    check("a.wim", &[], &all_src, total, true);
}

/// UpdateOptions::add_path_prefix (CAgent::DoOperation with the opened folder as prefix).
#[test]
fn add_into_archive_folder() {
    let d = tempfile::tempdir().unwrap();
    let c = Codecs::load();
    let first = files(&d.path().join("one"), &[("a.txt", b"old a".to_vec()), ("other.txt", b"other".to_vec())]);
    let arc = d.path().join("p.zip");
    let arc_s = arc.to_string_lossy().into_owned();
    // a.txt goes to docs/2024, other.txt to the root
    update(&c, &arc_s, &first[..1], &UpdateOptions { add_path_prefix: "docs/2024".into(), ..Default::default() }, &SilentUi).unwrap();
    update(&c, &arc_s, &first[1..], &UpdateOptions::default(), &SilentUi).unwrap();
    // a newer a.txt and a folder with a file, added into "/docs/2024/" (slashes are normalized)
    let second = files(&d.path().join("two"), &[("a.txt", b"new a".to_vec()), ("sub/b.txt", b"b".to_vec())]);
    let add = vec![second[0].clone(), d.path().join("two/sub")];
    update(&c, &arc_s, &add, &UpdateOptions { add_path_prefix: "/docs/2024/".into(), ..Default::default() }, &SilentUi).unwrap();
    assert_eq!(
        names(&arc),
        [
            ("docs/2024/a.txt".to_string(), false),
            ("docs/2024/sub".to_string(), true),
            ("docs/2024/sub/b.txt".to_string(), false),
            ("other.txt".to_string(), false)
        ]
    );
    check_with_7zz(&arc, &[("docs/2024/a.txt", b"new a"), ("docs/2024/sub/b.txt", b"b"), ("other.txt", b"other")]);
    // tar too
    let tar = d.path().join("p.tar");
    update(&c, &tar.to_string_lossy(), &add, &UpdateOptions { add_path_prefix: "x".into(), ..Default::default() }, &SilentUi).unwrap();
    assert_eq!(names(&tar), [("x/a.txt".to_string(), false), ("x/sub".to_string(), true), ("x/sub/b.txt".to_string(), false)]);
    check_with_7zz(&tar, &[("x/a.txt", b"new a"), ("x/sub/b.txt", b"b")]);
}

/// rename_prefix (CAgent::RenameItem of a folder without an item of its own) and
/// create_folder (CAgent::CreateFolder).
#[test]
fn rename_implied_folder_and_create_folder() {
    let d = tempfile::tempdir().unwrap();
    let c = Codecs::load();
    for ext in ["zip", "tar", "7z"] {
        let src = files(&d.path().join(format!("src_{ext}")), &[("a.txt", b"A".to_vec()), ("b.txt", b"B".to_vec())]);
        let arc = d.path().join(format!("r.{ext}"));
        let arc_s = arc.to_string_lossy().into_owned();
        // items "dir/sub/a.txt", "dir/b.txt", "dirx/b.txt"; no folder items
        update(&c, &arc_s, &src[..1], &UpdateOptions { add_path_prefix: "dir/sub".into(), ..Default::default() }, &SilentUi).unwrap();
        update(&c, &arc_s, &src[1..], &UpdateOptions { add_path_prefix: "dir".into(), ..Default::default() }, &SilentUi).unwrap();
        update(&c, &arc_s, &src[1..], &UpdateOptions { add_path_prefix: "dirx".into(), ..Default::default() }, &SilentUi).unwrap();
        assert_eq!(names(&arc).len(), 3, "{ext}");

        let mut link = open_archive(&arc, &OpenOptions::new(c.clone()), &SilentUi).unwrap();
        let e = rename_prefix(&mut link, "nothing", "x", &[], &SilentUi).unwrap_err();
        assert!(matches!(e, SzError::InvalidArg(_)), "{e:?}");
        rename_prefix(&mut link, "dir/", "new name", &[], &SilentUi).unwrap();
        assert_eq!(
            names(&arc),
            [("dirx/b.txt".to_string(), false), ("new name/b.txt".to_string(), false), ("new name/sub/a.txt".to_string(), false)],
            "{ext}"
        );

        let mut link = open_archive(&arc, &OpenOptions::new(c.clone()), &SilentUi).unwrap();
        create_folder(&mut link, "new name/empty", &[], &SilentUi).unwrap();
        let mut link = open_archive(&arc, &OpenOptions::new(c.clone()), &SilentUi).unwrap();
        let e = create_folder(&mut link, "new name/empty/", &[], &SilentUi).unwrap_err();
        assert!(matches!(&e, SzError::Io(io) if io.kind() == std::io::ErrorKind::AlreadyExists), "{e:?}");
        drop(link);
        assert_eq!(
            names(&arc),
            [
                ("dirx/b.txt".to_string(), false),
                ("new name/b.txt".to_string(), false),
                ("new name/empty".to_string(), true),
                ("new name/sub/a.txt".to_string(), false)
            ],
            "{ext}"
        );
        check_with_7zz(&arc, &[("dirx/b.txt", b"B"), ("new name/b.txt", b"B"), ("new name/sub/a.txt", b"A")]);
        if reference_7zz().is_some() {
            let (ok, out) = try_7zz(&["l", "-slt", &arc_s, "new name/empty"], None);
            assert!(ok && (out.contains("Folder = +") || out.contains("Attributes = D")), "{out}");
        }
    }
}
