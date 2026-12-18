//! ISO 9660 / Joliet / Rock Ridge / El Torito handler tests against reference/7zz.
//! Images are generated at runtime with `hdiutil makehybrid` (macOS).

#[path = "apple_common/mod.rs"]
mod common;

use common::*;
use std::path::{Path, PathBuf};
use sz_core::{InArchive, OpResult, PropId, PropValue};
use sz_formats::iso::IsoHandler;

fn make_iso(dir: &Path, name: &str, opts: &[&str], src: &Path) -> Option<PathBuf> {
    if !have_hdiutil() {
        eprintln!("note: hdiutil missing, skipping");
        return None;
    }
    let out = dir.join(name);
    let st = std::process::Command::new("hdiutil").arg("makehybrid").args(opts).arg("-o").arg(&out).arg(src).output().unwrap();
    assert!(st.status.success(), "hdiutil: {}", String::from_utf8_lossy(&st.stderr));
    Some(out)
}

fn open_iso(p: &Path) -> Box<dyn InArchive> {
    open_or_panic(Box::new(IsoHandler::new()), p)
}

/// Lists, extracts and tests `iso` and compares everything with 7zz.
fn check_against_7zz(iso: &Path, tmp: &Path) {
    let mut h = open_iso(iso);
    if !have_7zz() {
        return;
    }
    let (arc, items) = slt(iso, &["-tIso"]);
    assert_eq!(arc.get("Type").map(|s| s.as_str()), Some("Iso"));
    let d = compare_items(h.as_ref(), &items, &[]);
    assert!(d.is_empty(), "{}: {d:#?}", iso.display());
    let d = compare_arc(h.as_ref(), &arc, &[PropId::CTime, PropId::MTime, PropId::PhySize]);
    assert!(d.is_empty(), "{}: {d:#?}", iso.display());

    // extracted bytes (items without symlinks)
    let x7 = tmp.join(format!("x7_{}", iso.file_name().unwrap().to_string_lossy()));
    let o = format!("-o{}", x7.display());
    sz_testutil::run_7zz(&["x", "-y", "-tIso", "-snl", &o, iso.to_str().unwrap()], None);
    let (data, res) = extract_all(h.as_mut(), true);
    assert!(all_ok(&res), "{res:?}");
    for i in 0..h.num_items() {
        let path = prop_str(h.as_ref(), i, PropId::Path).unwrap();
        let is_dir = matches!(h.item_property(i, PropId::IsDir).unwrap(), PropValue::Bool(true));
        let p = x7.join(&path);
        if is_dir {
            assert!(p.is_dir(), "{path}");
            continue;
        }
        let link = prop_str(h.as_ref(), i, PropId::SymLink);
        if let Some(l) = link {
            assert_eq!(std::fs::read_link(&p).unwrap().to_string_lossy(), l, "{path}");
            continue;
        }
        let ours = data.get(&i).unwrap();
        // 7-Zip creates a symlink from the data when the mode says S_IFLNK
        let theirs = match std::fs::read_link(&p) {
            Ok(l) => l.to_string_lossy().into_owned().into_bytes(),
            Err(_) => std::fs::read(&p).unwrap_or_else(|e| panic!("{path}: {e}")),
        };
        assert!(ours == &theirs, "content of {path}");
        // item_stream gives the same bytes
        let s = h.item_stream(i).unwrap().unwrap();
        let mut v = vec![0u8; s.size().unwrap() as usize];
        s.read_exact_at(0, &mut v).unwrap();
        assert!(&v == ours, "stream of {path}");
    }
    // sequential extraction gives the same data
    let (data2, res2) = extract_all(h.as_mut(), false);
    assert!(all_ok(&res2));
    assert_eq!(data, data2);
    // test mode
    let r = test_all(h.as_mut());
    assert!(all_ok(&r));
    let (ok, out) = sz_testutil::try_7zz(&["t", "-tIso", iso.to_str().unwrap()], None);
    assert!(ok && out.contains("Everything is Ok"), "{out}");
}

#[test]
fn iso_variants() {
    let tmp = tmpdir();
    let src = tmp.path().join("src");
    make_src_tree(&src, true);
    for (name, opts) in [
        ("joliet.iso", &["-iso", "-joliet"][..]),
        ("plain.iso", &["-iso"][..]),
        ("hybrid_udf.iso", &["-iso", "-joliet", "-udf"][..]),
        ("hybrid_hfs.iso", &["-iso", "-joliet", "-hfs"][..]),
    ] {
        let Some(iso) = make_iso(tmp.path(), name, opts, &src) else { return };
        check_against_7zz(&iso, tmp.path());
    }
}

#[test]
fn iso_joliet_names_and_props() {
    let tmp = tmpdir();
    let src = tmp.path().join("src");
    make_src_tree(&src, true);
    let Some(iso) = make_iso(tmp.path(), "j.iso", &["-iso", "-joliet", "-publisher", "RustyZip Test"], &src) else {
        return;
    };
    let h = open_iso(&iso);
    let names: Vec<String> = (0..h.num_items()).map(|i| prop_str(h.as_ref(), i, PropId::Path).unwrap()).collect();
    assert!(names.iter().any(|n| n == "unicodé ünïcødé 日本語.txt"), "{names:?}");
    assert!(names.iter().any(|n| n == "sub/deeper/deepest/mixed.bin"), "{names:?}");
    let c = h.archive_property(PropId::Comment).unwrap();
    let c = c.as_str().unwrap().to_string();
    assert!(c.contains("VolumeSpaceSize: "), "{c}");
    if have_7zz() {
        assert_eq!(slt_comment(&iso, "Iso").as_deref(), Some(c.as_str()));
        // the primary (non-Joliet) volume has 8-bit ids: check the Publisher with -iso only
        let Some(iso2) = make_iso(tmp.path(), "p.iso", &["-iso", "-publisher", "RustyZip Test"], &src) else { return };
        let h2 = open_iso(&iso2);
        let c2 = h2.archive_property(PropId::Comment).unwrap().as_str().unwrap().to_string();
        assert!(c2.contains("Publisher: RUSTYZIP TEST\n"), "{c2}");
        assert_eq!(slt_comment(&iso2, "Iso").as_deref(), Some(c2.as_str()));
    }
    assert_eq!(h.archive_property(PropId::ErrorFlags).unwrap(), PropValue::U32(0));
}

/// Names with invalid UTF-8 in a plain (non-Joliet) image: 7-Zip converts them with
/// ConvertUTF8ToUnicode (bad bytes -> U+EF00 + byte) for both the listing and the names it
/// writes; the 8-bit volume ids of the comment map bytes 1:1 to code points.
#[test]
fn iso_invalid_utf8_names() {
    let tmp = tmpdir();
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("INVNAMEA.TXT"), b"hello\n").unwrap();
    std::fs::write(src.join("SURRNAME.TXT"), b"world\n").unwrap();
    let Some(iso) = make_iso(tmp.path(), "plain.iso", &["-iso", "-publisher", "PUBX"], &src) else { return };
    let mut d = std::fs::read(&iso).unwrap();
    let patch = |d: &mut Vec<u8>, from: &[u8], to: &[u8]| {
        let i = d.windows(from.len()).position(|w| w == from).unwrap_or_else(|| panic!("{from:?}"));
        d[i..i + to.len()].copy_from_slice(to);
    };
    // bad lead byte, truncated 2-byte sequence, truncated 3-byte sequence
    patch(&mut d, b"INVNAMEA.TXT", b"INV\xFF\xC3(\xE2A.TXT");
    // encoded surrogate (escaped byte by byte)
    patch(&mut d, b"SURRNAME.TXT", b"\xED\xA0\x80RNAME.TXT");
    // Publisher id of the primary volume descriptor (sector 16, offset 318)
    assert_eq!(&d[0x8000 + 318..0x8000 + 322], b"PUBX");
    d[0x8000 + 321] = 0xE9;
    let bad = tmp.path().join("bad.iso");
    std::fs::write(&bad, &d).unwrap();

    let h = open_iso(&bad);
    let names: Vec<String> = (0..h.num_items()).map(|i| prop_str(h.as_ref(), i, PropId::Path).unwrap()).collect();
    assert!(names.contains(&"INV\u{EFFF}\u{EFC3}(\u{EFE2}A.TXT".to_string()), "{names:?}");
    assert!(names.contains(&"\u{EFED}\u{EFA0}\u{EF80}RNAME.TXT".to_string()), "{names:?}");
    let c = h.archive_property(PropId::Comment).unwrap().as_str().unwrap().to_string();
    assert!(c.contains("Publisher: PUB\u{E9}\n"), "{c}");
    if have_7zz() {
        assert_eq!(slt_comment(&bad, "Iso").as_deref(), Some(c.as_str()));
        // listing, extracted names (x7.join(path) must exist), data and test mode
        check_against_7zz(&bad, tmp.path());
    }
}

#[test]
fn iso_el_torito() {
    let tmp = tmpdir();
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("readme.txt"), b"boot test\n").unwrap();
    let boot = sz_testutil::gen_data(sz_testutil::DataKind::Random, 4 * 2048, 9);
    std::fs::write(src.join("boot.img"), &boot).unwrap();
    for (name, extra) in [("noemul.iso", &["-no-emul-boot"][..]), ("floppy.iso", &[][..])] {
        let mut opts = vec!["-iso", "-joliet", "-eltorito-boot"];
        let bp = src.join("boot.img");
        let bps = bp.to_str().unwrap().to_string();
        opts.push(&bps);
        opts.extend_from_slice(extra);
        // floppy emulation needs a floppy-sized image
        if extra.is_empty() {
            let fl = vec![0x5Au8; 1440 * 1024];
            std::fs::write(&bp, &fl).unwrap();
        } else {
            std::fs::write(&bp, &boot).unwrap();
        }
        let Some(iso) = make_iso(tmp.path(), name, &opts, &src) else { return };
        let mut h = open_iso(&iso);
        let n = h.num_items();
        let boot_idx: Vec<u32> = (0..n).filter(|&i| prop_str(h.as_ref(), i, PropId::Path).unwrap().starts_with("[BOOT]/")).collect();
        assert_eq!(boot_idx.len(), 1, "{name}");
        if have_7zz() {
            let (_, items) = slt(&iso, &["-tIso"]);
            let d = compare_items(h.as_ref(), &items, &[]);
            assert!(d.is_empty(), "{name}: {d:#?}");
            // extract the boot image with explicit index, compare with 7zz
            let cb = MemExtract::new(false);
            h.extract(Some(&boot_idx), false, &cb).unwrap();
            assert_eq!(cb.results.lock().unwrap()[&boot_idx[0]], OpResult::Ok);
            let ours = cb.data.lock().unwrap()[&boot_idx[0]].clone();
            let x7 = tmp.path().join(format!("x7_{name}"));
            let o = format!("-o{}", x7.display());
            let bname = prop_str(h.as_ref(), boot_idx[0], PropId::Path).unwrap();
            sz_testutil::run_7zz(&["x", "-y", "-tIso", &o, iso.to_str().unwrap(), &bname], None);
            let theirs = std::fs::read(x7.join(&bname)).unwrap();
            assert!(ours == theirs, "{name}: boot image differs");
            // extract all (None) excludes boot images, as in 7-Zip's allFilesMode
            let (data, _) = extract_all(h.as_mut(), false);
            assert!(!data.contains_key(&boot_idx[0]));
        }
    }
}

#[test]
fn iso_not_archive_and_truncated() {
    let mut h = IsoHandler::new();
    let s: sz_core::InStreamRef = std::sync::Arc::new(sz_core::stream::MemInStream::new(vec![0u8; 40000]));
    assert!(h.open(s, None, &sz_core::NoOpenCallback).is_err());

    let tmp = tmpdir();
    let src = tmp.path().join("src");
    make_src_tree(&src, false);
    let Some(iso) = make_iso(tmp.path(), "t.iso", &["-iso", "-joliet"], &src) else { return };
    let data = std::fs::read(&iso).unwrap();
    // cut in the middle of file data: open works, some items fail with data error
    let cut = data.len() * 2 / 3;
    let p = tmp.path().join("cut.iso");
    std::fs::write(&p, &data[..cut]).unwrap();
    let mut h = open_iso(&p);
    let r = test_all(h.as_mut());
    assert!(r.values().any(|&v| v == OpResult::DataError));
    if have_7zz() {
        let (_, items) = slt(&p, &["-tIso"]);
        let d = compare_items(h.as_ref(), &items, &[]);
        assert!(d.is_empty(), "{d:#?}");
    }
}

/// Extraction throughput vs 7zz on a ~200 MB image (run with `--ignored`).
#[test]
#[ignore]
fn iso_perf() {
    let tmp = tmpdir();
    let src = tmp.path().join("src");
    std::fs::create_dir_all(src.join("many")).unwrap();
    let big = sz_testutil::gen_data(sz_testutil::DataKind::Random, 120 << 20, 1);
    std::fs::write(src.join("big.bin"), &big).unwrap();
    for i in 0..2000 {
        std::fs::write(src.join("many").join(format!("f{i}.txt")), &big[i * 40000..i * 40000 + 40000]).unwrap();
    }
    let Some(iso) = make_iso(tmp.path(), "perf.iso", &["-iso", "-joliet"], &src) else { return };
    let size = std::fs::metadata(&iso).unwrap().len() as f64;
    let ours_dir = tmp.path().join("ours");
    let t = std::time::Instant::now();
    let mut h = open_iso(&iso);
    extract_to_dir_streaming(h.as_mut(), &ours_dir);
    let el = t.elapsed().as_secs_f64();
    let x7 = tmp.path().join("x7");
    let o = format!("-o{}", x7.display());
    let t = std::time::Instant::now();
    sz_testutil::run_7zz(&["x", "-y", &o, iso.to_str().unwrap()], None);
    let el7 = t.elapsed().as_secs_f64();
    eprintln!(
        "ISO extract {:.0} MB: ours {:.3}s ({:.0} MB/s), 7zz {:.3}s ({:.0} MB/s)",
        size / 1e6,
        el,
        size / el / 1e6,
        el7,
        size / el7 / 1e6
    );
    assert!(sz_testutil::diff_trees(&ours_dir, &x7).is_empty());
}
