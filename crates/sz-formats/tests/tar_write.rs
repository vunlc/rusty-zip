//! Tar writing: byte identity with `7zz a -ttar` (gnu and pax modes), `7zz t` / `7zz x` of our
//! archives, updating an existing archive.

#[path = "tar_common/mod.rs"]
mod common;

use common::*;
use std::io::Cursor;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use sz_core::{FileTime, InArchive, OutArchive, PropId, PropValue, UpdateItem};
use sz_formats::tar::TarHandler;

/// Builds update items for the paths 7zz stored (same order), from the files on disk.
fn items_like_7zz(arc: &Path, base: &Path) -> (Vec<UpdateItem>, Vec<Option<Vec<u8>>>) {
    let (_, list) = slt(arc, &[]);
    let mut items = Vec::new();
    let mut files = Vec::new();
    for it in list {
        let path = it["Path"].clone();
        let p = base.join(&path);
        let md = std::fs::symlink_metadata(&p).unwrap();
        let mtime = FileTime::from_system(md.modified().unwrap());
        let mut ui = UpdateItem {
            new_data: true,
            new_props: true,
            name: path.clone(),
            is_dir: md.is_dir(),
            mtime: Some(mtime),
            posix_attrib: Some(md.mode()),
            ..Default::default()
        };
        if md.file_type().is_symlink() {
            ui.symlink = Some(std::fs::read_link(&p).unwrap().to_string_lossy().into_owned());
            files.push(None);
        } else if md.is_dir() {
            files.push(None);
        } else {
            let d = std::fs::read(&p).unwrap();
            ui.size = d.len() as u64;
            files.push(Some(d));
        }
        items.push(ui);
    }
    (items, files)
}

fn write_tar(props: &[(&str, PropValue)], items: &[UpdateItem], files: Vec<Option<Vec<u8>>>) -> Vec<u8> {
    let mut h = TarHandler::new();
    let props: Vec<(String, PropValue)> = props.iter().map(|(n, v)| (n.to_string(), v.clone())).collect();
    h.set_properties(&props).unwrap();
    let mut out = Cursor::new(Vec::new());
    let cb = MemUpdate::new(files);
    h.update(&mut out, items, &cb).unwrap();
    out.into_inner()
}

fn make_tree(src: &Path) {
    std::fs::create_dir_all(src.join("d/empty")).unwrap();
    std::fs::write(src.join("d/f.txt"), b"hi\n").unwrap();
    std::fs::write(src.join("d/big.bin"), sz_testutil::gen_data(sz_testutil::DataKind::Text, 700_000, 3)).unwrap();
    let ln = src.join("d").join("L".repeat(90)).join("n".repeat(120));
    std::fs::create_dir_all(ln.parent().unwrap()).unwrap();
    std::fs::write(&ln, b"long").unwrap();
    std::fs::write(src.join("d/ünï.txt"), b"u").unwrap();
    std::os::unix::fs::symlink("f.txt", src.join("d/link")).unwrap();
    std::os::unix::fs::symlink("x".repeat(150), src.join("d/longlink")).unwrap();
    std::fs::set_permissions(src.join("d/f.txt"), std::os::unix::fs::PermissionsExt::from_mode(0o640)).unwrap();
}

#[test]
fn byte_identical_with_7zz() {
    if !have_7zz() {
        return;
    }
    let t = tmpdir();
    make_tree(&t.path().join("src"));
    // fixed whole-second times (sub-second parts would need -mtp to be written anyway)
    sh(t.path(), "find src -exec touch -h -t 202405060708.10 {} +");
    let base = t.path().join("src");
    for (name, sw, props) in [
        ("gnu.tar", vec![], vec![]),
        ("pax.tar", vec!["-mm=pax"], vec![("m", PropValue::Str("pax".into()))]),
        ("paxtp.tar", vec!["-mm=pax", "-mtp=1"], vec![("m", PropValue::Str("pax".into())), ("tp", PropValue::U32(1))]),
    ] {
        let mut args = vec!["a", "-ttar", "-snl"];
        args.extend(sw);
        args.push(name);
        args.push("d");
        sz_testutil::run_7zz(&args, Some(&base));
        let arc = base.join(name);
        let want = std::fs::read(&arc).unwrap();
        std::fs::remove_file(&arc).unwrap();
        std::fs::write(t.path().join(name), &want).unwrap();
        let (items, files) = items_like_7zz(&t.path().join(name), &base);
        let ours = write_tar(&props, &items, files);
        if ours != want {
            let pos = ours.iter().zip(&want).position(|(a, b)| a != b).unwrap_or(ours.len().min(want.len()));
            panic!("{name}: differs at {pos} (len {} vs {})", ours.len(), want.len());
        }
    }
}

#[test]
fn ours_pass_7zz_test_and_extract() {
    if !have_7zz() {
        return;
    }
    let t = tmpdir();
    let mut items = Vec::new();
    let mut files = Vec::new();
    let corpus = sz_testutil::small_corpus();
    items.push(new_dir("top", fixed_time(), Some(0o40755)));
    files.push(None);
    for (n, d) in &corpus {
        items.push(new_file(&format!("top/{n}.bin"), d.len() as u64, now_ft(), Some(0o100644)));
        files.push(Some(d.clone()));
    }
    let long = format!("top/{}/{}.txt", "p".repeat(200), "q".repeat(130));
    items.push(new_file(&long, 5, fixed_time(), None));
    files.push(Some(b"12345".to_vec()));
    let mut sl = new_file("top/sl", 0, fixed_time(), Some(0o120777));
    sl.symlink = Some("x".repeat(140));
    items.push(sl);
    files.push(None);
    for (mode, name) in [("gnu", "o_gnu.tar"), ("posix", "o_posix.tar")] {
        let data = write_tar(&[("m", PropValue::Str(mode.into())), ("tc", PropValue::Bool(true))], &items, files.clone());
        let p = t.path().join(name);
        std::fs::write(&p, &data).unwrap();
        let out = sz_testutil::run_7zz(&["t", p.to_str().unwrap()], None);
        assert!(out.contains("Everything is Ok"), "{out}");
        let (_, list) = slt(&p, &[]);
        assert_eq!(list.len(), items.len());
        assert_eq!(list[list.len() - 2]["Path"], long);
        assert_eq!(list[list.len() - 1]["Symbolic Link"], "x".repeat(140));
        let x = extract_7zz(&p, t.path());
        for (n, d) in &corpus {
            assert!(std::fs::read(x.join(format!("top/{n}.bin"))).unwrap() == *d, "{n}");
        }
        // and we read our own output back
        let mut h = open_path(Box::new(TarHandler::new()), &p).unwrap();
        let (data, res) = extract_all(h.as_mut(), true);
        assert!(all_ok(&res));
        for (i, f) in files.iter().enumerate() {
            if let Some(f) = f {
                assert!(data[&(i as u32)] == *f);
            }
        }
        assert!(compare_items(h.as_ref(), &list, &[]).is_empty());
    }
}

#[test]
fn update_existing_archive() {
    if !have_7zz() {
        return;
    }
    let t = tmpdir();
    let items = vec![
        new_file("a.txt", 3, fixed_time(), None),
        new_file("b.txt", 4, fixed_time(), None),
        new_file("c.txt", 5, fixed_time(), None),
    ];
    let files = vec![Some(b"aaa".to_vec()), Some(b"bbbb".to_vec()), Some(b"ccccc".to_vec())];
    let data = write_tar(&[], &items, files);
    let p = t.path().join("u.tar");
    std::fs::write(&p, &data).unwrap();

    let mut h = TarHandler::new();
    let s: sz_core::InStreamRef = std::sync::Arc::new(sz_core::stream::FileInStream::open(&p).unwrap());
    h.open(s, None, &sz_core::NoOpenCallback).unwrap();
    // keep a (unchanged), rename c (new props), drop b, add d
    let mut keep = UpdateItem { index_in_archive: Some(0), ..Default::default() };
    keep.name = "a.txt".into();
    let mut ren = new_file("renamed.txt", 0, fixed_time(), Some(0o100600));
    ren.new_data = false;
    ren.index_in_archive = Some(2);
    let add = new_file("d.txt", 2, fixed_time(), None);
    let upd = vec![keep, ren, add];
    let mut out = Cursor::new(Vec::new());
    let cb = MemUpdate::new(vec![None, None, Some(b"dd".to_vec())]);
    h.update(&mut out, &upd, &cb).unwrap();
    let p2 = t.path().join("u2.tar");
    std::fs::write(&p2, out.into_inner()).unwrap();
    let o = sz_testutil::run_7zz(&["t", p2.to_str().unwrap()], None);
    assert!(o.contains("Everything is Ok"), "{o}");
    let (_, list) = slt(&p2, &[]);
    let names: Vec<_> = list.iter().map(|i| i["Path"].clone()).collect();
    assert_eq!(names, ["a.txt", "renamed.txt", "d.txt"]);
    assert_eq!(list[1]["Mode"], "-rw-------");
    let x = extract_7zz(&p2, t.path());
    assert_eq!(std::fs::read(x.join("renamed.txt")).unwrap(), b"ccccc");
    assert_eq!(std::fs::read(x.join("d.txt")).unwrap(), b"dd");

    // set_properties validation
    let mut h = TarHandler::new();
    assert!(h.set_properties(&[("m".into(), PropValue::Str("bad".into()))]).is_err());
    assert!(h.set_properties(&[("zz".into(), PropValue::Empty)]).is_err());
    assert!(h.set_properties(&[("mt".into(), PropValue::U32(4)), ("x".into(), PropValue::U32(9))]).is_ok());
    let _ = h.item_prop_ids().contains(&PropId::Path);
}
