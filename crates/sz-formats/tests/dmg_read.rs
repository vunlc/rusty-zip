//! Differential tests of the Dmg handler against reference/7zz. Images are created at test time
//! with `hdiutil create -srcfolder` in every UDIF format (UDZO zlib, UDBZ bzip2, ULFO lzfse,
//! ULMO lzma/xz, UDCO adc, UDRO/UDRW raw) for HFS+ and APFS, then:
//! partition listing (`l -slt -tDmg`), partition bytes (`e -tDmg`), test results, and nested
//! opening of the main partition through `item_stream` (HFS / APFS handler) vs `7zz l`/`7zz x`.

#[path = "apple_common/mod.rs"]
mod common;

use common::*;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use sz_core::{InArchive, OpResult, PropId, PropValue};
use sz_formats::dmg::DmgHandler;

fn hdiutil_create(src: &Path, out: &Path, format: &str, fs: &str) -> bool {
    let st = Command::new("hdiutil")
        .args(["create", "-quiet", "-srcfolder"])
        .arg(src)
        .args(["-format", format, "-fs", fs, "-volname", "T", "-ov"])
        .arg(out)
        .status()
        .unwrap();
    st.success() && out.exists()
}

/// Paths written like `7zz e` / `7zz x` would (symlinks recreated).
fn write_items(h: &mut dyn InArchive, out: &Path) -> BTreeMap<u32, OpResult> {
    let (data, res) = extract_all(h, false);
    for i in 0..h.num_items() {
        let path = prop_str(h, i, PropId::Path).unwrap_or_default();
        let is_dir = matches!(h.item_property(i, PropId::IsDir).unwrap(), PropValue::Bool(true));
        let mode = h.item_property(i, PropId::PosixAttrib).unwrap().as_u32().unwrap_or(0);
        let p = out.join(&path);
        if is_dir {
            std::fs::create_dir_all(&p).unwrap();
        } else if let Some(d) = data.get(&i) {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            if mode & 0o170000 == 0o120000 && res.get(&i) == Some(&OpResult::Ok) {
                // APFS stores the link text with a terminating NUL
                let t = d.strip_suffix(&[0u8]).unwrap_or(d);
                std::os::unix::fs::symlink(String::from_utf8_lossy(t).as_ref(), &p).unwrap();
            } else {
                std::fs::write(&p, d).unwrap();
            }
        }
    }
    res
}

fn diff_nofollow(a: &Path, b: &Path) -> Vec<String> {
    fn walk(base: &Path, p: &Path, out: &mut Vec<PathBuf>) {
        if let Ok(rd) = std::fs::read_dir(p) {
            for e in rd.flatten() {
                let path = e.path();
                out.push(path.strip_prefix(base).unwrap().to_path_buf());
                if e.file_type().unwrap().is_dir() {
                    walk(base, &path, out);
                }
            }
        }
    }
    let (mut la, mut lb) = (Vec::new(), Vec::new());
    walk(a, a, &mut la);
    walk(b, b, &mut lb);
    la.sort();
    lb.sort();
    if la != lb {
        return vec![format!("file lists differ:\n{la:?}\n{lb:?}")];
    }
    let mut d = Vec::new();
    for rel in la {
        let (pa, pb) = (a.join(&rel), b.join(&rel));
        let ma = std::fs::symlink_metadata(&pa).unwrap();
        if ma.file_type().is_symlink() {
            if std::fs::read_link(&pa).ok() != std::fs::read_link(&pb).ok() {
                d.push(format!("link differs: {}", rel.display()));
            }
        } else if ma.is_file() && std::fs::read(&pa).ok() != std::fs::read(&pb).ok() {
            d.push(format!("content differs: {}", rel.display()));
        }
    }
    d
}

/// Full comparison of one image with 7zz.
fn check_image(img: &Path, scratch: &Path, fs: &str) {
    let tag = img.file_name().unwrap().to_string_lossy().into_owned();
    let mut h = open_or_panic(Box::new(DmgHandler::new()), img);

    // ---- partition listing ----
    let (arc, items) = slt(img, &["-tDmg"]);
    assert_eq!(arc.get("Type").map(String::as_str), Some("Dmg"), "{tag}");
    let d = compare_items(h.as_ref(), &items, &[]);
    assert!(d.is_empty(), "{tag}: {d:#?}");
    let d = compare_arc(h.as_ref(), &arc, &[PropId::Method, PropId::NumBlocks, PropId::ClusterSize, PropId::PhySize]);
    assert!(d.is_empty(), "{tag}: {d:#?}");
    let ours_comment = h.archive_property(PropId::Comment).unwrap();
    assert_eq!(ours_comment.as_str(), slt_comment(img, "Dmg").as_deref(), "{tag}");
    assert!(h.archive_property(PropId::WarningFlags).unwrap().is_empty(), "{tag}");
    assert!(h.archive_property(PropId::Warning).unwrap().is_empty(), "{tag}");

    // ---- partition bytes ----
    let ours = scratch.join(format!("ours_{tag}"));
    let res = write_items(h.as_mut(), &ours);
    assert!(all_ok(&res), "{tag}: {res:?}");
    let theirs = scratch.join(format!("x7_{tag}"));
    let o = format!("-o{}", theirs.display());
    sz_testutil::run_7zz(&["e", "-y", "-tDmg", &o, img.to_str().unwrap()], None);
    let d = diff_nofollow(&ours, &theirs);
    assert!(d.is_empty(), "{tag}: {d:#?}");
    assert!(all_ok(&test_all(h.as_mut())), "{tag}");

    // ---- nested partition through item_stream ----
    let main = h.archive_property(PropId::MainSubfile).unwrap().as_u32().expect("main subfile");
    let sub = h.item_stream(main).unwrap().expect("item_stream");
    assert_eq!(sub.size().unwrap(), h.item_property(main, PropId::Size).unwrap().as_u64().unwrap());
    // random access reads match the extracted partition
    let part_path = ours.join(prop_str(h.as_ref(), main, PropId::Path).unwrap());
    let part = std::fs::read(&part_path).unwrap();
    for &(pos, len) in &[(0u64, 4096usize), (1024, 100), (part.len() as u64 / 2 + 17, 70_000), (part.len() as u64 - 10, 10)] {
        let mut b = vec![0u8; len];
        sub.read_exact_at(pos, &mut b).unwrap();
        assert!(b[..] == part[pos as usize..pos as usize + len], "{tag}: item_stream at {pos}");
    }
    let mut nested: Box<dyn InArchive> =
        if fs == "APFS" { Box::new(sz_formats::apfs::ApfsHandler::new()) } else { Box::new(sz_formats::hfs::HfsHandler::new()) };
    nested.open(sub, None, &sz_core::NoOpenCallback).unwrap_or_else(|e| panic!("{tag}: nested open: {e}"));
    let (_, nitems) = slt(img, &["-sns"]);
    let d: Vec<String> = compare_items(nested.as_ref(), &nitems, &[])
        .into_iter()
        .filter(|d| !(d.contains("Private Directory Data_") && d.ends_with("Private Directory Data\"")))
        .collect();
    assert!(d.is_empty(), "{tag}: nested {d:#?}");
    let nours = scratch.join(format!("nested_ours_{tag}"));
    let nres = write_items(nested.as_mut(), &nours);
    assert!(all_ok(&nres), "{tag}: {nres:?}");
    let ntheirs = scratch.join(format!("nested_x7_{tag}"));
    let o = format!("-o{}", ntheirs.display());
    sz_testutil::run_7zz(&["x", "-y", "-sns", &o, img.to_str().unwrap()], None);
    let d = diff_nofollow(&nours, &ntheirs);
    assert!(d.is_empty(), "{tag}: nested {d:#?}");
}

fn run_formats(fs: &str, formats: &[&str]) {
    if !have_7zz() || !have_hdiutil() {
        return;
    }
    let dir = tmpdir();
    let src = dir.path().join("src");
    make_src_tree(&src, true);
    std::fs::write(src.join("sparse_zeros.bin"), vec![0u8; 2 << 20]).unwrap();
    for f in formats {
        let img = dir.path().join(format!("{}_{f}.dmg", fs.replace('+', "p")));
        if !hdiutil_create(&src, &img, f, fs) {
            eprintln!("note: hdiutil can't create {f} {fs}, skipped");
            continue;
        }
        if *f == "UDRW" {
            // UDRW is a raw (GPT) disk image without a koly trailer: not a Dmg for 7-Zip either
            let (ok7, _) = sz_testutil::try_7zz(&["l", "-tDmg", img.to_str().unwrap()], None);
            assert!(!ok7);
            assert!(open_path(Box::new(DmgHandler::new()), &img).is_err());
            continue;
        }
        check_image(&img, dir.path(), fs);
    }
}

#[test]
fn dmg_hfs_compressed() {
    run_formats("HFS+", &["UDZO", "UDBZ", "ULFO", "ULMO", "UDCO"]);
}

#[test]
fn dmg_hfs_raw() {
    run_formats("HFS+", &["UDRO", "UDRW"]);
}

#[test]
fn dmg_apfs() {
    run_formats("APFS", &["UDZO", "ULFO", "ULMO", "UDBZ", "UDRO"]);
}

/// Corrupted compressed data: per-item results must match `7zz t`.
#[test]
fn dmg_corrupted() {
    if !have_7zz() || !have_hdiutil() {
        return;
    }
    let dir = tmpdir();
    let src = dir.path().join("src");
    make_src_tree(&src, false);
    for f in ["UDZO", "ULFO", "UDBZ", "ULMO", "UDCO"] {
        let img = dir.path().join(format!("c_{f}.dmg"));
        if !hdiutil_create(&src, &img, f, "HFS+") {
            continue;
        }
        // corrupt bytes in the middle of the main partition's packed data
        let mut data = std::fs::read(&img).unwrap();
        let h = open_or_panic(Box::new(DmgHandler::new()), &img);
        let main = h.archive_property(PropId::MainSubfile).unwrap().as_u32().unwrap();
        let pk = |i: u32| h.item_property(i, PropId::PackSize).unwrap().as_u64().unwrap();
        let before: u64 = (0..main).map(pk).sum();
        let pos = (before + pk(main) / 2) as usize;
        drop(h);
        data[pos] ^= 0x55;
        data[pos + 1] ^= 0x1F;
        let bad = dir.path().join(format!("bad_{f}.dmg"));
        std::fs::write(&bad, &data).unwrap();

        let mut h = open_or_panic(Box::new(DmgHandler::new()), &bad);
        let res = test_all(h.as_mut());
        let (_, out) = sz_testutil::try_7zz(&["t", "-tDmg", bad.to_str().unwrap()], None);
        for i in 0..h.num_items() {
            let path = prop_str(h.as_ref(), i, PropId::Path).unwrap();
            let r = res.get(&i).copied().unwrap_or(OpResult::Ok);
            let msg = match r {
                OpResult::Ok => {
                    assert!(!out.contains(&format!(" : {path}\n")), "{f}: 7zz reports error for {path}:\n{out}");
                    continue;
                }
                OpResult::UnsupportedMethod => "Unsupported Method",
                OpResult::DataError => "Data Error",
                OpResult::CrcError => "CRC Failed",
                OpResult::HeadersError => "Headers Error",
                other => panic!("unexpected {other:?}"),
            };
            assert!(out.contains(&format!("ERROR: {msg} : {path}")), "{f}: 7zz lacks `{msg}` for {path}:\n{out}");
        }
        assert!(res.values().any(|&r| r != OpResult::Ok), "{f}: corruption not detected");
        // a data fork checksum (if present) reports a CRC warning, like 7zz's WARNINGS block
        let warn = h.archive_property(PropId::WarningFlags).unwrap().as_u32().is_some();
        assert_eq!(warn, out.contains("WARNINGS:"), "{f}:\n{out}");
    }
}

#[test]
fn dmg_encrypted_and_not_dmg() {
    if !have_7zz() || !have_hdiutil() {
        return;
    }
    let dir = tmpdir();
    let src = dir.path().join("src");
    make_src_tree(&src, false);
    let img = dir.path().join("enc.dmg");
    let mut child = Command::new("hdiutil")
        .args(["create", "-quiet", "-encryption", "AES-128", "-stdinpass", "-srcfolder"])
        .arg(&src)
        .args(["-format", "UDZO", "-volname", "E"])
        .arg(&img)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        child.stdin.take().unwrap().write_all(b"secret\0").unwrap();
    }
    if child.wait().unwrap().success() {
        let ours = open_path(Box::new(DmgHandler::new()), &img).is_ok();
        let (ok7, _) = sz_testutil::try_7zz(&["l", "-tDmg", img.to_str().unwrap()], None);
        assert_eq!(ours, ok7, "encrypted dmg: open result differs from 7zz");
        assert!(!ours);
    }
    // random data / truncated header
    let junk = sz_testutil::gen_data(sz_testutil::DataKind::Random, 100_000, 5);
    assert!(open_mem(Box::new(DmgHandler::new()), junk, None).is_err());
    assert!(open_mem(Box::new(DmgHandler::new()), vec![0u8; 100], None).is_err());
}

/// Perf: `cargo test --release --test dmg_read -- --ignored --nocapture dmg_speed`.
#[test]
#[ignore]
fn dmg_speed() {
    if !have_7zz() || !have_hdiutil() {
        return;
    }
    use sz_testutil::{DataKind, gen_data};
    let dir = tmpdir();
    let src = dir.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    for i in 0..4 {
        std::fs::write(src.join(format!("big{i}.bin")), gen_data(DataKind::Mixed, 50 << 20, i)).unwrap();
    }
    for i in 0..1000 {
        std::fs::write(src.join(format!("small{i}.txt")), gen_data(DataKind::Text, 20_000, 100 + i)).unwrap();
    }
    for f in ["UDZO", "ULFO", "UDBZ", "ULMO"] {
        let img = dir.path().join(format!("p_{f}.dmg"));
        assert!(hdiutil_create(&src, &img, f, "HFS+"));
        let t = std::time::Instant::now(); // includes open (data fork CRC), like 7zz's run
        let mut h = open_or_panic(Box::new(DmgHandler::new()), &img);
        let total: u64 = (0..h.num_items()).map(|i| h.item_property(i, PropId::Size).unwrap().as_u64().unwrap()).sum();
        let out = dir.path().join(format!("o_{f}"));
        let r = extract_to_dir_streaming(h.as_mut(), &out);
        let ours = t.elapsed().as_secs_f64();
        assert!(all_ok(&r));
        let o = format!("-o{}", dir.path().join(format!("o7_{f}")).display());
        let t = std::time::Instant::now();
        sz_testutil::run_7zz(&["e", "-y", "-tDmg", &o, img.to_str().unwrap()], None);
        let theirs = t.elapsed().as_secs_f64();
        eprintln!(
            "{f}: {} MB unpacked: ours {:.0} MB/s ({ours:.2}s), 7zz {:.0} MB/s ({theirs:.2}s)",
            total >> 20,
            total as f64 / ours / 1e6,
            total as f64 / theirs / 1e6
        );
        let _ = std::fs::remove_dir_all(&out);
    }
}
