//! UDF handler tests against reference/7zz.
//!
//! Images are made at runtime: `newfs_udf` formats a raw image file (UDF 1.50 / 2.01 / 2.50 with
//! a metadata partition), which is attached without mounting, mounted with `diskutil`, filled
//! with files and ejected again. `hdiutil makehybrid -udf` images are also checked: 7-Zip
//! reports them as "Unsupported feature", and so must we.

#[path = "apple_common/mod.rs"]
mod common;

use common::*;
use std::path::{Path, PathBuf};
use std::process::Command;
use sz_core::error::error_flags;
use sz_core::{InArchive, PropId, PropValue};
use sz_formats::udf::UdfHandler;

fn have_tools() -> bool {
    let ok = Path::new("/sbin/newfs_udf").exists() && have_hdiutil() && Path::new("/usr/sbin/diskutil").exists();
    if !ok {
        eprintln!("note: newfs_udf/hdiutil/diskutil missing, skipping");
    }
    ok
}

/// Detaches the attached device on drop (also when a test panics).
struct Attached(String);
impl Drop for Attached {
    fn drop(&mut self) {
        let _ = Command::new("diskutil").args(["eject", &self.0]).output();
        let _ = Command::new("hdiutil").args(["detach", "-force", &self.0]).output();
    }
}

/// Formats a UDF image of `mb` MiB with revision `rev` and copies `src` into it.
fn make_udf(dir: &Path, name: &str, rev: &str, mb: u32, src: &Path) -> PathBuf {
    let img = dir.join(name);
    let f = std::fs::File::create(&img).unwrap();
    f.set_len((mb as u64) << 20).unwrap();
    drop(f);
    let o = Command::new("/sbin/newfs_udf").args(["-r", rev, "-v", "RustyUDF"]).arg(&img).output().unwrap();
    assert!(o.status.success(), "newfs_udf: {}", String::from_utf8_lossy(&o.stderr));
    let o = Command::new("hdiutil").args(["attach", "-imagekey", "diskimage-class=CRawDiskImage", "-nomount"]).arg(&img).output().unwrap();
    assert!(o.status.success(), "attach: {}", String::from_utf8_lossy(&o.stderr));
    let dev = String::from_utf8_lossy(&o.stdout).split_whitespace().next().unwrap().to_string();
    let guard = Attached(dev.clone());
    let mnt = dir.join(format!("mnt_{name}"));
    std::fs::create_dir_all(&mnt).unwrap();
    // diskutil can fail transiently while other images are (un)mounted: retry a few times
    let mut last = String::new();
    let mounted = (0..6).any(|k| {
        if k > 0 {
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        let o = Command::new("diskutil").args(["mount", "-mountPoint"]).arg(&mnt).arg(&dev).output().unwrap();
        last = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
        o.status.success()
    });
    assert!(mounted, "mount: {last}");
    let o = Command::new("cp").arg("-R").arg(format!("{}/", src.display())).arg(&mnt).env("COPYFILE_DISABLE", "1").output().unwrap();
    assert!(o.status.success(), "cp: {}", String::from_utf8_lossy(&o.stderr));
    drop(guard);
    img
}

fn open_udf(p: &Path) -> Box<dyn InArchive> {
    open_or_panic(Box::new(UdfHandler::new()), p)
}

/// Returns `false` when 7-Zip can't open the image (then our handler must fail too).
fn check_against_7zz(img: &Path, tmp: &Path) -> bool {
    let (ok7, out7) = sz_testutil::try_7zz(&["l", "-tUdf", img.to_str().unwrap()], None);
    if !ok7 {
        let mut h = UdfHandler::new();
        let s: sz_core::InStreamRef = std::sync::Arc::new(sz_core::stream::FileInStream::open(img).unwrap());
        assert!(h.open(s, None, &sz_core::NoOpenCallback).is_err(), "7zz fails but we open: {out7}");
        if out7.contains("Unsupported feature") {
            let f = h.archive_property(PropId::ErrorFlags).unwrap().as_u32().unwrap();
            assert!(f & error_flags::UNSUPPORTED_FEATURE != 0);
        }
        return false;
    }
    let mut h = open_udf(img);
    let (arc, items) = slt(img, &["-tUdf"]);
    assert_eq!(arc.get("Type").map(|s| s.as_str()), Some("Udf"), "{arc:?}");
    let d = compare_items(h.as_ref(), &items, &[]);
    assert!(d.is_empty(), "{}: {d:#?}", img.display());
    let d = compare_arc(
        h.as_ref(),
        &arc,
        &[PropId::UnpackVer, PropId::ClusterSize, PropId::SectorSize, PropId::CTime, PropId::MTime, PropId::PhySize],
    );
    assert!(d.is_empty(), "{}: {d:#?}", img.display());
    let c = h.archive_property(PropId::Comment).unwrap();
    assert_eq!(slt_comment(img, "Udf").as_deref(), c.as_str());

    let x7 = tmp.join(format!("x7_{}", img.file_name().unwrap().to_string_lossy()));
    let o = format!("-o{}", x7.display());
    sz_testutil::run_7zz(&["x", "-y", "-tUdf", &o, img.to_str().unwrap()], None);
    let ours = tmp.join(format!("ours_{}", img.file_name().unwrap().to_string_lossy()));
    let res = extract_to_dir(h.as_mut(), &ours);
    assert!(all_ok(&res), "{res:?}");
    let d = sz_testutil::diff_trees(&ours, &x7);
    assert!(d.is_empty(), "{d:#?}");
    let (data, _) = extract_all(h.as_mut(), true);
    for i in 0..h.num_items() {
        if let Some(s) = h.item_stream(i).unwrap() {
            let mut v = vec![0u8; s.size().unwrap() as usize];
            s.read_exact_at(0, &mut v).unwrap();
            assert_eq!(Some(&v), data.get(&i));
        }
    }
    assert!(all_ok(&test_all(h.as_mut())));
    let (ok, out) = sz_testutil::try_7zz(&["t", "-tUdf", img.to_str().unwrap()], None);
    assert!(ok && out.contains("Everything is Ok"), "{out}");
    true
}

#[test]
fn udf_revisions() {
    // which images can be opened at all is decided by 7zz, so there is nothing to check without it
    if !have_7zz() || !have_tools() {
        return;
    }
    let tmp = tmpdir();
    let src = tmp.path().join("src");
    make_src_tree(&src, false);
    // small tree: the macOS writer keeps the 2.50 metadata file in one extent
    let small = tmp.path().join("small");
    std::fs::create_dir_all(small.join("sub/deeper")).unwrap();
    std::fs::write(small.join("hello.txt"), b"Hello\n").unwrap();
    std::fs::write(small.join("sub/deeper/r.bin"), sz_testutil::gen_data(sz_testutil::DataKind::Random, 70_000, 4)).unwrap();
    std::fs::write(small.join("unicodé 日本.txt"), b"u\n").unwrap();
    let mut opened = Vec::new();
    for rev in ["2.01", "2.50", "1.50", "1.02", "2.60"] {
        for (k, s) in [("full", &src), ("small", &small)] {
            let img = make_udf(tmp.path(), &format!("u{rev}_{k}.img"), rev, 8, s);
            if check_against_7zz(&img, tmp.path()) {
                opened.push(format!("{rev}_{k}"));
            }
        }
    }
    eprintln!("opened by 7zz and compared: {opened:?}");
    assert!(opened.iter().any(|s| s.starts_with("2.01")) && opened.iter().any(|s| s.starts_with("2.50")), "{opened:?}");
}

#[test]
fn udf_unsupported_like_7zip() {
    if !have_tools() {
        return;
    }
    let tmp = tmpdir();
    let src = tmp.path().join("src");
    make_src_tree(&src, true);
    // a symlink makes the macOS UDF writer use an ICB file type 7-Zip doesn't accept
    let img = make_udf(tmp.path(), "link.img", "2.01", 8, &src);
    // hdiutil's UDF images are rejected by 7-Zip too
    let hyb = tmp.path().join("hyb.iso");
    let o = Command::new("hdiutil").args(["makehybrid", "-iso", "-joliet", "-udf", "-o"]).arg(&hyb).arg(&src).output().unwrap();
    assert!(o.status.success());
    for p in [&img, &hyb] {
        let mut h = UdfHandler::new();
        let s: sz_core::InStreamRef = std::sync::Arc::new(sz_core::stream::FileInStream::open(p).unwrap());
        assert!(h.open(s, None, &sz_core::NoOpenCallback).is_err(), "{}", p.display());
        let f = h.archive_property(PropId::ErrorFlags).unwrap().as_u32().unwrap();
        assert!(f & error_flags::UNSUPPORTED_FEATURE != 0, "{f:x}");
        if have_7zz() {
            let (ok, out) = sz_testutil::try_7zz(&["l", "-tUdf", p.to_str().unwrap()], None);
            assert!(!ok && out.contains("Unsupported feature"), "{out}");
        }
    }
}

#[test]
fn udf_empty_volume_and_not_arc() {
    if !have_tools() {
        return;
    }
    let tmp = tmpdir();
    let img = tmp.path().join("empty.img");
    std::fs::File::create(&img).unwrap().set_len(4 << 20).unwrap();
    let o = Command::new("/sbin/newfs_udf").args(["-r", "2.50", "-v", "Empty Vol"]).arg(&img).output().unwrap();
    assert!(o.status.success());
    let h = open_udf(&img);
    assert_eq!(h.num_items(), 0);
    assert_eq!(h.archive_property(PropId::ErrorFlags).unwrap(), PropValue::U32(0));
    if have_7zz() {
        let (arc, _) = slt(&img, &["-tUdf"]);
        let d = compare_arc(h.as_ref(), &arc, &[PropId::UnpackVer, PropId::PhySize, PropId::CTime, PropId::MTime]);
        assert!(d.is_empty(), "{d:#?}");
        assert_eq!(slt_comment(&img, "Udf").as_deref(), h.archive_property(PropId::Comment).unwrap().as_str());
    }
    // is_arc on the image head
    let head = std::fs::read(&img).unwrap();
    assert_eq!(sz_formats::udf::is_arc_udf(&head), sz_core::IsArcResult::Yes);
    assert_eq!(sz_formats::udf::is_arc_udf(&head[..1000]), sz_core::IsArcResult::NeedMoreInput);
    let mut h = UdfHandler::new();
    let s: sz_core::InStreamRef = std::sync::Arc::new(sz_core::stream::MemInStream::new(vec![0u8; 1 << 20]));
    assert!(h.open(s, None, &sz_core::NoOpenCallback).is_err());
}
