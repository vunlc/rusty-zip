//! Ext2/3/4 handler vs reference 7zz: committed fixtures (made with mke2fs, see
//! fixtures/ext/README.md) plus images generated at test time when `mke2fs` is available.

mod img_common;
use img_common::*;
use std::path::{Path, PathBuf};
use sz_core::{InArchive, IsArcResult, PropId};
use sz_formats::ext::{self, ExtHandler};

fn create() -> Box<dyn InArchive> {
    Box::new(ExtHandler::new())
}

fn open_ext(p: &Path) -> ExtHandler {
    let mut h = ExtHandler::new();
    let s: sz_core::InStreamRef = std::sync::Arc::new(sz_core::stream::FileInStream::open(p).unwrap());
    h.open(s, None, &OpenCb { path: Some(p.to_path_buf()) }).unwrap();
    h
}

/// Like `img_common::compare_extract`, but symlinks are skipped (7zz recreates them as links or
/// refuses "dangerous" ones, which is UI policy) and items 7zz reports as failed must fail with
/// the same result here.
fn compare_extract_ext(h: &mut ExtHandler, arc: &Path) {
    let dir = scratch("x");
    let o = format!("-o{}", dir.path().display());
    let (_ok, out) = sz_testutil::try_7zz(&["x", "-y", "-tExt", &o, arc.to_str().unwrap()], None);
    let mut errors = std::collections::BTreeMap::new();
    for line in out.lines() {
        if let Some(rest) = line.strip_prefix("ERROR: ")
            && let Some((msg, path)) = rest.split_once(" : ")
        {
            errors.insert(path.to_string(), msg.to_string());
        }
    }
    let (data, res) = extract(h, None);
    for i in 0..h.num_items() {
        if is_dir(h, i) || prop_str(h, i, PropId::SymLink).is_some() {
            continue;
        }
        let path = ui_path(h, i, arc);
        if let Some(msg) = errors.get(&path) {
            let want = match msg.as_str() {
                "Unsupported Method" => sz_core::OpResult::UnsupportedMethod,
                "Data Error" => sz_core::OpResult::DataError,
                m => panic!("unexpected 7zz error {m} for {path}"),
            };
            assert_eq!(res.get(&i), Some(&want), "{path}");
            continue;
        }
        assert_eq!(res.get(&i), Some(&sz_core::OpResult::Ok), "{path}");
        let theirs = std::fs::read(dir.path().join(&path)).unwrap_or_else(|e| panic!("{path}: {e}\n{out}"));
        assert!(data[&i] == theirs, "data differs: {path}");
    }
}

/// Full differential check of one image.
fn check_image(p: &Path) {
    let mut h = open_ext(p);
    if !have_7zz() {
        let r = test_all(&mut h);
        assert!(all_ok(&r), "{r:?}");
        return;
    }
    let slt = compare_listing(&h, p, "Ext", &[]);
    // handler-defined archive properties (kpidUserDefined + n)
    for (name, v) in h.extra_archive_props() {
        let ours = prop_to_string(PropId::NoProperty, &v);
        assert_eq!(ours, slt.arc.get(name).cloned().unwrap_or_default(), "archive property {name}");
    }
    compare_extract_ext(&mut h, p);
    // item streams give the same bytes as extraction, also at random offsets
    let (data, _) = extract(&mut h, None);
    let mut rng = sz_testutil::Rng::new(5);
    for i in 0..h.num_items() {
        if is_dir(&h, i) {
            assert!(h.item_stream(i).unwrap().is_none() || prop_str(&h, i, PropId::SymLink).is_some());
            continue;
        }
        let Some(d) = data.get(&i) else { continue };
        let s = h.item_stream(i).unwrap().expect("item stream");
        assert_eq!(&read_stream_all(&s), d);
        if !d.is_empty() {
            for _ in 0..20 {
                let a = rng.below(d.len() as u64) as usize;
                let b = (a + 1 + rng.below(70_000) as usize).min(d.len());
                let mut buf = vec![0u8; b - a];
                s.read_exact_at(a as u64, &mut buf).unwrap();
                assert_eq!(&buf[..], &d[a..b]);
            }
        }
    }
}

#[test]
fn ext2_1k_blocks_indirect_sparse_links() {
    let p = fixture_dir("ext").join("ext2_1k.img");
    check_image(&p);
    let h = open_ext(&p);
    let names: Vec<String> = (0..h.num_items()).map(|i| prop_str(&h, i, PropId::Path).unwrap()).collect();
    for n in ["dir1/dir2/double.bin", "sparse.bin", "slowlink", "fastlink", "dirlink", "name with spaces ü.txt"] {
        assert!(names.iter().any(|x| x == n), "{n} missing: {names:?}");
    }
    let i = names.iter().position(|x| x == "dirlink").unwrap() as u32;
    assert!(is_dir(&h, i), "symlink to a dir is reported as a folder");
    let user: Vec<&str> = InArchive::user_archive_props(&h).iter().map(|(n, _)| *n).collect();
    let want = ["Mount Time", "Last Check Time", "Revision", "inode Size", "Last Mounted"];
    assert_eq!(user, [&want[..], &["Incompatible Features", "Readonly-compatible Features", "Written KiB"]].concat());
    assert!(check_item_parents(&h) > 0);
    assert_eq!(check_prop_layouts(&h, Some(0)).0, user);
    assert_eq!(prop_str(&h, i, PropId::SymLink).as_deref(), Some("dir1"));
}

#[test]
fn ext4_extents_holes_64bit_csum() {
    check_image(&fixture_dir("ext").join("ext4_small.img"));
}

#[test]
fn is_arc_and_garbage() {
    let d = std::fs::read(fixture_dir("ext").join("ext4_small.img")).unwrap();
    assert_eq!(ext::is_arc_ext(&d[..4096]), IsArcResult::Yes);
    assert_eq!(ext::is_arc_ext_phy_size(&d[..4096]).1, d.len() as u64);
    assert_eq!(ext::is_arc_ext(&d[..1000]), IsArcResult::NeedMoreInput);
    assert!(open_mem(create, vec![0u8; 8192]).is_err());
    // truncated / damaged images must not panic
    for cut in [2048usize, 5000, 70_000, 400_000] {
        let _ = open_mem(create, d[..cut].to_vec()).map(|mut h| test_all(h.as_mut()));
    }
    let mut rng = sz_testutil::Rng::new(1);
    for _ in 0..30 {
        let mut x = d.clone();
        for _ in 0..20 {
            let k = 1024 + rng.below(200_000) as usize;
            x[k] = rng.next_u64() as u8;
        }
        if let Ok(mut h) = open_mem(create, x) {
            let _ = h.extract(None, true, &MemExtract::default());
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Images generated with mke2fs (Android SDK / e2fsprogs), when present.

fn mke2fs() -> Option<PathBuf> {
    let mut cands: Vec<PathBuf> = vec![
        "/opt/homebrew/opt/e2fsprogs/sbin/mke2fs".into(),
        "/usr/local/opt/e2fsprogs/sbin/mke2fs".into(),
        "/usr/sbin/mke2fs".into(),
        "/sbin/mke2fs".into(),
    ];
    if let Ok(home) = std::env::var("HOME") {
        cands.push(PathBuf::from(home).join("Library/Android/sdk/platform-tools/mke2fs"));
    }
    if let Ok(path) = std::env::var("PATH") {
        for d in path.split(':') {
            cands.push(Path::new(d).join("mke2fs"));
        }
    }
    let r = cands.into_iter().find(|p| p.exists());
    if r.is_none() {
        eprintln!("note: mke2fs not found, skipping generated-image test");
    }
    r
}

fn populate(src: &Path, big: usize) {
    // Large all-zero files become fully sparse (no indirect block), which 7-Zip reports as
    // "Unsupported Method" for block-mapped files; that case has its own test.
    let mut files: Vec<_> =
        sz_testutil::small_corpus().into_iter().filter(|(n, d)| !(n.starts_with("Zeros") && d.len() > 40_000)).collect();
    files.push(("big.bin".into(), sz_testutil::gen_data(sz_testutil::DataKind::Mixed, big, 3)));
    sz_testutil::write_tree(src, &files);
    let many = src.join("many");
    std::fs::create_dir_all(&many).unwrap();
    for i in 0..400 {
        std::fs::write(many.join(format!("entry_{i:04}_name_padding_padding.txt")), format!("{i}\n")).unwrap();
    }
    std::os::unix::fs::symlink("../sub", many.join("up_link")).unwrap();
    std::fs::hard_link(many.join("entry_0001_name_padding_padding.txt"), src.join("hard.txt")).unwrap();
}

fn make_image(dir: &Path, name: &str, args: &[&str], size: &str, big: usize) -> Option<PathBuf> {
    let m = mke2fs()?;
    let src = dir.join(format!("{name}_src"));
    std::fs::create_dir_all(&src).unwrap();
    populate(&src, big);
    let img = dir.join(format!("{name}.img"));
    let o = std::process::Command::new(m).arg("-q").args(args).arg("-d").arg(&src).arg(&img).arg(size).output().ok()?;
    if !o.status.success() {
        eprintln!("mke2fs failed: {}", String::from_utf8_lossy(&o.stderr));
        return None;
    }
    Some(img)
}

#[test]
fn generated_ext3_journal() {
    let d = scratch("ext3");
    if let Some(img) = make_image(d.path(), "e3", &["-t", "ext3", "-b", "4096"], "16M", 3 << 20) {
        check_image(&img);
    }
}

#[test]
fn generated_ext4_multi_group_1k() {
    let d = scratch("ext4mg");
    if let Some(img) = make_image(d.path(), "e4", &["-t", "ext4", "-b", "1024"], "24M", 5 << 20) {
        let h = open_ext(&img);
        assert!(h.num_items() > 400);
        check_image(&img);
    }
}

#[test]
fn generated_ext2_huge_dir_4k() {
    let d = scratch("ext2b");
    if let Some(img) = make_image(d.path(), "e2", &["-t", "ext2", "-b", "4096", "-O", "^dir_index"], "12M", 2 << 20) {
        check_image(&img);
    }
}

/// 7-Zip can't read inline-data directories; neither should we pretend to.
#[test]
fn generated_inline_data_matches_7zz_open_result() {
    let d = scratch("ext4inl");
    let Some(img) = make_image(d.path(), "inl", &["-t", "ext4", "-O", "inline_data,^has_journal"], "8M", 100_000) else {
        return;
    };
    let ours = open_path(create, &img);
    if !have_7zz() {
        return;
    }
    let (ok, _) = sz_testutil::try_7zz(&["l", "-tExt", img.to_str().unwrap()], None);
    assert_eq!(ours.is_ok(), ok, "open result differs from 7zz");
    if ok {
        let mut h = open_ext(&img);
        compare_listing(&h, &img, "Ext", &[]);
        compare_extract_ext(&mut h, &img);
    }
}

/// A fully sparse block-mapped file has no indirect block: 7-Zip reports Unsupported Method.
#[test]
fn generated_ext2_fully_sparse_file_unsupported_like_7zz() {
    let Some(m) = mke2fs() else { return };
    let d = scratch("ext2z");
    let src = d.path().join("s");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("z.bin"), vec![0u8; 1_500_000]).unwrap();
    std::fs::write(src.join("a.txt"), b"abc").unwrap();
    let img = d.path().join("z.img");
    let o = std::process::Command::new(m).args(["-q", "-t", "ext2", "-b", "4096", "-d"]).arg(&src).arg(&img).arg("12M").output().unwrap();
    assert!(o.status.success());
    let mut h = open_ext(&img);
    let r = test_all(&mut h);
    for i in 0..h.num_items() {
        let name = prop_str(&h, i, PropId::Path).unwrap();
        let want = if name == "z.bin" { sz_core::OpResult::UnsupportedMethod } else { sz_core::OpResult::Ok };
        assert_eq!(r[&i], want, "{name}");
    }
    if have_7zz() {
        let (ok, out) = sz_testutil::try_7zz(&["t", "-tExt", img.to_str().unwrap()], None);
        assert!(!ok && out.contains("Unsupported Method : z.bin"), "{out}");
        compare_listing(&h, &img, "Ext", &[]);
    }
}

/// Throughput check vs 7zz (`cargo test --release --test ext_read -- --ignored --nocapture`).
#[test]
#[ignore]
fn bench_ext_test_vs_7zz() {
    let Some(m) = mke2fs() else { return };
    let d = scratch("extbench");
    let src = d.path().join("s");
    std::fs::create_dir_all(src.join("small")).unwrap();
    std::fs::write(src.join("big.bin"), sz_testutil::gen_data(sz_testutil::DataKind::Random, 200 << 20, 1)).unwrap();
    for i in 0..5000 {
        std::fs::write(src.join("small").join(format!("f{i}.txt")), sz_testutil::gen_data(sz_testutil::DataKind::Text, 4000 + i, i as u64))
            .unwrap();
    }
    let img = d.path().join("b.img");
    let o = std::process::Command::new(m).args(["-q", "-t", "ext4", "-d"]).arg(&src).arg(&img).arg("400M").output().unwrap();
    assert!(o.status.success());
    let t = std::time::Instant::now();
    let mut h = open_ext(&img);
    let r = test_all(&mut h);
    let ours = t.elapsed();
    assert!(all_ok(&r));
    if have_7zz() {
        let t = std::time::Instant::now();
        sz_testutil::run_7zz(&["t", "-tExt", img.to_str().unwrap()], None);
        let theirs = t.elapsed();
        eprintln!("ext test (open + read all, 220 MB, 5000 small files): ours {ours:?}, 7zz {theirs:?}");
    }
}
