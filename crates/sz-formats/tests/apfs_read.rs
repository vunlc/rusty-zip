//! Differential tests of the APFS handler (port of ApfsHandler.cpp) against reference/7zz.
//! The APFS images are generated at run time with hdiutil (macOS only; skipped elsewhere).

#[path = "apple_common/mod.rs"]
mod common;

use common::*;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use sz_core::{InArchive, PropId, PropValue};
use sz_formats::apfs::{ApfsExtraProp, ApfsHandler, arc_info};

/// Detaches a mounted image on drop (also when a test panics).
struct Mounted(PathBuf);
impl Drop for Mounted {
    fn drop(&mut self) {
        for _ in 0..5 {
            let st = Command::new("hdiutil").arg("detach").arg(&self.0).arg("-quiet").status();
            if matches!(st, Ok(s) if s.success()) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        let _ = Command::new("hdiutil").arg("detach").arg("-force").arg(&self.0).arg("-quiet").status();
    }
}

fn run(cmd: &mut Command) -> String {
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "{cmd:?}: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Creates a raw APFS container image (`.cdr`) in `dir`. `fill` populates the mounted volume;
/// `extra_volume`: add a second volume "V2" with one file.
fn make_apfs(dir: &Path, name: &str, size_mb: u32, fill: &dyn Fn(&Path, &Path), extra_volume: bool) -> PathBuf {
    let dmg = dir.join(format!("{name}.dmg"));
    let mnt = dir.join(format!("{name}_mnt"));
    std::fs::create_dir_all(&mnt).unwrap();
    run(Command::new("hdiutil")
        .args(["create", "-quiet", "-size", &format!("{size_mb}m"), "-fs", "APFS", "-volname", "T", "-layout", "NONE"])
        .arg(&dmg));
    let out = run(Command::new("hdiutil").args(["attach", "-nobrowse", "-mountpoint"]).arg(&mnt).arg(&dmg));
    {
        let _guard = Mounted(mnt.clone());
        fill(&mnt, dir);
        if extra_volume {
            // "/dev/diskNsM ... <mountpoint>": the container is diskN
            let line = out.lines().find(|l| l.contains(&*mnt.to_string_lossy())).expect("attach output");
            let dev = line.split_whitespace().next().unwrap().trim_start_matches("/dev/");
            let container = dev.rsplit_once('s').unwrap().0.to_string();
            let mnt2 = dir.join(format!("{name}_mnt2"));
            std::fs::create_dir_all(&mnt2).unwrap();
            let o = run(Command::new("diskutil").args(["apfs", "addVolume", &container, "APFS", "V2", "-nomount"]));
            let vol = o.lines().find_map(|l| l.strip_prefix("Disk from APFS operation: ")).expect("addVolume output").trim().to_string();
            run(Command::new("diskutil").args(["mount", "-mountPoint"]).arg(&mnt2).arg(&vol));
            std::fs::write(mnt2.join("second.txt"), b"second volume\n").unwrap();
            // (if anything fails, detaching the image in `_guard` unmounts this volume too)
            run(Command::new("diskutil").arg("unmount").arg(&mnt2));
        }
    }
    let cdr = dir.join(format!("{name}.cdr"));
    run(Command::new("hdiutil").args(["convert", "-quiet", "-format", "UDTO", "-o"]).arg(&cdr).arg(&dmg));
    let _ = std::fs::remove_file(&dmg);
    cdr
}

fn fill_standard(mnt: &Path, work: &Path) {
    make_src_tree(mnt, true);
    // hard link + xattr
    std::fs::hard_link(mnt.join("sub/text.txt"), mnt.join("hardlink.txt")).unwrap();
    run(Command::new("xattr").args(["-w", "com.example.test", "attribute value"]).arg(mnt.join("hello.txt")));
    // decmpfs: small (inline zlib/LZVN) and big (resource fork) compressed files
    let small = work.join("comp_small_src.txt");
    std::fs::write(&small, "x".repeat(200_000)).unwrap();
    let big = work.join("comp_big_src.bin");
    let mut v = Vec::new();
    let mut r = sz_testutil::Rng::new(3);
    while v.len() < 1_900_000 {
        let pat: Vec<u8> = (0..64).map(|_| b"abcdefgh"[r.below(8) as usize]).collect();
        for _ in 0..10 {
            v.extend_from_slice(&pat);
        }
    }
    std::fs::write(&big, &v).unwrap();
    let tiny = work.join("comp_tiny_src.txt");
    std::fs::write(&tiny, "tiny tiny tiny tiny tiny tiny tiny tiny tiny\n".repeat(20)).unwrap();
    for (src, dst) in [(&small, "comp_small.txt"), (&big, "comp_big.bin"), (&tiny, "sub/comp_tiny.txt")] {
        run(Command::new("ditto").arg("--hfsCompression").arg(src).arg(mnt.join(dst)));
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    image: PathBuf,
    multi: PathBuf,
}

fn fixture() -> Option<&'static Fixture> {
    static F: OnceLock<Option<Fixture>> = OnceLock::new();
    F.get_or_init(|| {
        if !have_hdiutil() || !have_7zz() {
            return None;
        }
        let dir = tmpdir();
        let image = make_apfs(dir.path(), "std", 40, &fill_standard, false);
        let multi = make_apfs(
            dir.path(),
            "multi",
            // APFS allows one volume per 512 MiB of container
            600,
            &|m: &Path, _w: &Path| std::fs::write(m.join("first.txt"), b"first volume\n").unwrap(),
            true,
        );
        Some(Fixture { _dir: dir, image, multi })
    })
    .as_ref()
}

fn open(path: &Path) -> Box<dyn InArchive> {
    open_or_panic(Box::new(ApfsHandler::new()), path)
}

/// Extracts the `Comment = {...}` block of `7zz l -slt` output.
fn slt_comment(out: &str) -> String {
    let mut lines = out.lines();
    while let Some(l) = lines.next() {
        if l == "Comment = " {
            assert_eq!(lines.next(), Some("{"));
            let mut s = String::new();
            for l in lines.by_ref() {
                if l == "}" {
                    return s;
                }
                s.push_str(l);
                s.push('\n');
            }
        }
    }
    String::new()
}

fn open_concrete(path: &Path) -> ApfsHandler {
    let mut h = ApfsHandler::new();
    let s: sz_core::InStreamRef = std::sync::Arc::new(sz_core::stream::FileInStream::open(path).unwrap());
    h.open(s, None, &OpenCb { name: None }).unwrap();
    h
}

fn compare_listing(path: &Path) {
    let concrete = open_concrete(path);
    let h: &dyn InArchive = &concrete;
    let (_, out) = sz_testutil::try_7zz(&["l", "-slt", "-sns", path.to_str().unwrap()], None);
    let (arc, items) = parse_slt(&out);
    let diffs = compare_items(h, &items, &[]);
    assert!(diffs.is_empty(), "{diffs:#?}");
    // user-defined columns
    let mut diffs = Vec::new();
    for (i, it) in items.iter().enumerate() {
        for p in ApfsExtraProp::ALL {
            let v = concrete.extra_item_property(i as u32, p);
            let ours = fmt_prop(if p == ApfsExtraProp::AddTime { PropId::MTime } else { PropId::Size }, &v);
            if let Some(theirs) = it.get(p.name())
                && &ours != theirs
            {
                diffs.push(format!("item {i} {}: ours {ours:?} vs 7zz {theirs:?}", p.name()));
            }
        }
    }
    assert!(diffs.is_empty(), "{diffs:#?}");
    let d = compare_arc(
        h,
        &arc,
        &[PropId::Name, PropId::Characts, PropId::Id, PropId::ClusterSize, PropId::CTime, PropId::MTime, PropId::PhySize],
    );
    assert!(d.is_empty(), "{d:#?}");
    let ours = match h.archive_property(PropId::Comment).unwrap() {
        PropValue::Str(s) => s,
        v => panic!("{v:?}"),
    };
    assert_eq!(ours, slt_comment(&out));
}

#[test]
fn listing_matches_7zz() {
    let Some(f) = fixture() else { return };
    compare_listing(&f.image);
}

#[test]
fn multi_volume_listing_matches_7zz() {
    let Some(f) = fixture() else { return };
    compare_listing(&f.multi);
    let h = open(&f.multi);
    let paths: Vec<String> = (0..h.num_items()).map(|i| prop_str(&*h, i, PropId::Path).unwrap()).collect();
    assert!(paths.contains(&"Volume1".to_string()) && paths.contains(&"Volume2/second.txt".to_string()), "{paths:?}");
}

/// Expected data of `rel` in a 7zz output tree (symlinks: link text + NUL as stored).
fn expected_data(root: &Path, rel: &str) -> Option<Vec<u8>> {
    let p = root.join(rel);
    let md = std::fs::symlink_metadata(&p).ok()?;
    if md.file_type().is_symlink() {
        return Some(std::fs::read_link(&p).unwrap().to_string_lossy().as_bytes().to_vec());
    }
    if md.is_dir() {
        return None;
    }
    Some(std::fs::read(&p).unwrap())
}

fn check_extract(path: &Path, parallel: bool, min_files: usize) {
    let dir = tmpdir();
    let out7 = extract_7zz(path, dir.path());
    let mut h = open(path);
    let (data, res) = extract_all(&mut *h, parallel);
    assert!(all_ok(&res), "{res:?}");
    let mut n = 0;
    for i in 0..h.num_items() {
        if matches!(h.item_property(i, PropId::IsDir).unwrap(), PropValue::Bool(true)) {
            continue;
        }
        let rel = prop_str(&*h, i, PropId::Path).unwrap();
        let ours = data.get(&i).unwrap_or_else(|| panic!("no data for {rel}"));
        let Some(exp) = expected_data(&out7, &rel) else { panic!("7zz did not write {rel}") };
        let is_link = std::fs::symlink_metadata(out7.join(&rel)).unwrap().file_type().is_symlink();
        let ours_cmp: &[u8] = if is_link && ours.last() == Some(&0) { &ours[..ours.len() - 1] } else { ours };
        assert!(ours_cmp == &exp[..], "data differs: {rel} ({} vs {} bytes)", ours.len(), exp.len());
        n += 1;
    }
    assert!(n >= min_files, "{n} files");
}

#[test]
fn extract_matches_7zz() {
    let Some(f) = fixture() else { return };
    check_extract(&f.image, false, 20);
    check_extract(&f.image, true, 20);
    check_extract(&f.multi, true, 2);
}

#[test]
fn test_mode_and_props() {
    let Some(f) = fixture() else { return };
    let mut h = open(&f.image);
    let r = test_all(&mut *h);
    assert!(all_ok(&r), "{r:?}");
    let (ok, out) = sz_testutil::try_7zz(&["t", f.image.to_str().unwrap()], None);
    assert!(ok && out.contains("Everything is Ok"), "{out}");
    // decmpfs methods and alt streams are present
    let mut methods = BTreeMap::new();
    let mut alts = 0;
    for i in 0..h.num_items() {
        if let Some(m) = prop_str(&*h, i, PropId::Method) {
            *methods.entry(m).or_insert(0) += 1;
        }
        if matches!(h.item_property(i, PropId::IsAltStream).unwrap(), PropValue::Bool(true)) {
            alts += 1;
        }
    }
    assert!(methods.keys().any(|m| m.contains("rsrc")), "{methods:?}");
    assert!(alts > 0);
    assert_eq!(h.archive_property(PropId::IsTree).unwrap(), PropValue::Bool(true));
    // user-defined columns through the trait, in kProps order; parents agree with the paths
    let user: Vec<&str> = h.user_item_props(0).iter().map(|(n, _)| *n).collect();
    let want = ["Added Time", "Parent iNode", "Primary Name", "Generation", "Written Size", "Read Size", "BSD Flags"];
    assert_eq!(user, want);
    let (_, slots) = check_prop_layouts(&*h, Some(0));
    assert_eq!(slots, want);
    assert_eq!(h.item_prop_layout()[8], sz_core::PropSlot::User("Added Time")); // after ChangeTime
    assert!(check_item_parents(&*h) > 0);
    assert!((0..h.num_items()).any(|i| matches!(h.item_parent(i), Some((_, true)))));
}

#[test]
fn item_stream_random_access() {
    let Some(f) = fixture() else { return };
    let mut h = open(&f.image);
    let (data, _) = extract_all(&mut *h, false);
    let mut checked = 0;
    for i in 0..h.num_items() {
        let rel = prop_str(&*h, i, PropId::Path).unwrap();
        if rel != "big.bin" && rel != "sub/deeper/deepest/mixed.bin" {
            continue;
        }
        let s = h.item_stream(i).unwrap().expect("stream");
        let d = &data[&i];
        assert_eq!(s.size().unwrap(), d.len() as u64);
        for &(pos, len) in &[(0usize, 100usize), (4090, 20), (d.len() - 7, 7), (d.len() / 2, 70_000.min(d.len() / 2))] {
            let mut b = vec![0u8; len];
            s.read_exact_at(pos as u64, &mut b).unwrap();
            assert_eq!(&b[..], &d[pos..pos + len], "{rel} @{pos}");
        }
        checked += 1;
    }
    assert_eq!(checked, 2);
}

#[test]
fn signature_and_corruption() {
    let info = arc_info();
    assert_eq!(info.name, "APFS");
    assert_eq!(info.signature_offset, 32);
    let Some(f) = fixture() else { return };
    let mut data = std::fs::read(&f.image).unwrap();
    assert_eq!((info.is_arc.unwrap())(&data[..4096]), sz_core::IsArcResult::Yes);
    assert_eq!((info.is_arc.unwrap())(&data[..100]), sz_core::IsArcResult::NeedMoreInput);
    // break the superblock checksum
    data[100] ^= 0xFF;
    assert_eq!((info.is_arc.unwrap())(&data[..4096]), sz_core::IsArcResult::No);
    assert!(open_mem(Box::new(ApfsHandler::new()), data, None).is_err());
    // truncated container: opens or fails like 7zz, never panics
    let data = std::fs::read(&f.image).unwrap();
    for cut in [4096usize, 1 << 16, 1 << 20, 8 << 20] {
        let _ = open_mem(Box::new(ApfsHandler::new()), data[..cut].to_vec(), None).map(|mut h| test_all(&mut *h));
    }
}

/// A stream that replaces one block of a base image.
struct Overlay {
    base: std::sync::Arc<Vec<u8>>,
    pos: u64,
    block: Vec<u8>,
}
impl sz_core::InStream for Overlay {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let len = self.base.len() as u64;
        if pos >= len {
            return Ok(0);
        }
        let n = (buf.len() as u64).min(len - pos) as usize;
        buf[..n].copy_from_slice(&self.base[pos as usize..pos as usize + n]);
        for (i, b) in buf[..n].iter_mut().enumerate() {
            let p = pos + i as u64;
            if p >= self.pos && p < self.pos + self.block.len() as u64 {
                *b = self.block[(p - self.pos) as usize];
            }
        }
        Ok(n)
    }
    fn size(&self) -> std::io::Result<u64> {
        Ok(self.base.len() as u64)
    }
}

/// Replaces every occurrence of `from` in the image with `to` and re-signs the Fletcher
/// checksum of each patched 4 KiB block (the names are in fs-tree nodes and in older
/// checkpoint copies).
fn patch_image(d: &mut [u8], from: &[u8], to: &[u8]) -> usize {
    let bs = 4096;
    let mut n = 0;
    let mut i = 0;
    while let Some(p) = d[i..].windows(from.len()).position(|w| w == from) {
        let at = i + p;
        d[at..at + to.len()].copy_from_slice(to);
        let blk = at / bs * bs;
        let ck = fletcher64(&d[blk + 8..blk + bs]);
        d[blk..blk + 8].copy_from_slice(&ck.to_le_bytes());
        n += 1;
        i = at + 1;
    }
    n
}

/// A decmpfs-compressed (resource fork, LZVN) zip opens as a nested archive through
/// `item_stream`, and names with invalid UTF-8 (patched into the image: APFS itself rejects
/// them) are converted like ConvertUTF8ToUnicode in 7-Zip, in the listing and on disk.
#[test]
fn compressed_nested_archive_and_invalid_utf8_names() {
    if !have_hdiutil() || !have_7zz() {
        return;
    }
    let dir = tmpdir();
    let fill = |mnt: &Path, work: &Path| {
        let src = work.join("in");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("a.txt"), "nested data ".repeat(20_000)).unwrap();
        let zip = work.join("nested.zip");
        sz_testutil::run_7zz(&["a", "-tzip", "-mx0", zip.to_str().unwrap(), "a.txt"], Some(&src));
        run(Command::new("ditto").arg("--hfsCompression").arg(&zip).arg(mnt.join("nested.zip")));
        std::fs::write(mnt.join("INVNAMEQ.txt"), b"hi\n").unwrap();
        std::fs::create_dir_all(mnt.join("SURRDIRX")).unwrap();
        std::fs::write(mnt.join("SURRDIRX/f.txt"), b"in dir\n").unwrap();
    };
    let image = make_apfs(dir.path(), "nest", 20, &fill, false);
    let mut d = std::fs::read(&image).unwrap();
    assert!(patch_image(&mut d, b"INVNAMEQ", b"INV\xFF\xC3(\xE2Q") > 0);
    assert!(patch_image(&mut d, b"SURRDIRX", b"\xED\xA0\x80RDIRX") > 0);
    let bad = dir.path().join("bad.cdr");
    std::fs::write(&bad, &d).unwrap();

    compare_listing(&bad);
    check_extract(&bad, false, 3);
    let mut h = open(&bad);
    let paths: Vec<String> = (0..h.num_items()).map(|i| prop_str(&*h, i, PropId::Path).unwrap()).collect();
    assert!(paths.contains(&"INV\u{EFFF}\u{EFC3}(\u{EFE2}Q.txt".to_string()), "{paths:?}");
    assert!(paths.contains(&"\u{EFED}\u{EFA0}\u{EF80}RDIRX/f.txt".to_string()), "{paths:?}");

    let i = paths.iter().position(|p| p == "nested.zip").unwrap() as u32;
    assert!(prop_str(&*h, i, PropId::Method).unwrap().contains("rsrc"));
    let (data, _) = extract_all(&mut *h, false);
    let s = h.item_stream(i).unwrap().expect("stream of a compressed file");
    assert_eq!(s.size().unwrap(), data[&i].len() as u64);
    let mut v = vec![0u8; data[&i].len()];
    s.read_exact_at(0, &mut v).unwrap();
    assert!(v == data[&i]);
    let mut z: Box<dyn InArchive> = Box::new(sz_formats::zip::ZipHandler::new());
    z.open(s, None, &OpenCb { name: None }).unwrap();
    assert_eq!(z.num_items(), 1);
    assert_eq!(prop_str(&*z, 0, PropId::Path).as_deref(), Some("a.txt"));
    let (zd, zr) = extract_all(&mut *z, false);
    assert!(all_ok(&zr));
    assert_eq!(zd[&0], "nested data ".repeat(20_000).into_bytes());
}

fn fletcher64(data: &[u8]) -> u64 {
    let (mut a, mut b) = (0u64, 0u64);
    for c in data.as_chunks::<4>().0 {
        a += u32::from_le_bytes(*c) as u64;
        b += a;
    }
    let m = 0xffff_ffffu64;
    a %= m;
    b %= m;
    let b2 = (m - ((a + b) % m)) as u32 as u64;
    let a2 = (m - ((a + b2) % m)) as u32 as u64;
    (a2 << 32) | b2
}

/// Corrupts bytes of metadata blocks (re-signing the Fletcher checksum so the parser sees the
/// damage): open / list / test must never panic.
#[test]
fn fuzz_metadata_blocks() {
    let Some(f) = fixture() else { return };
    let base = std::sync::Arc::new(std::fs::read(&f.image).unwrap());
    // metadata blocks: non-zero blocks whose stored checksum is valid
    let bs = 4096usize;
    let meta: Vec<usize> = (0..base.len() / bs)
        .filter(|&i| {
            let b = &base[i * bs..(i + 1) * bs];
            b.iter().any(|&x| x != 0) && fletcher64(&b[8..]) == u64::from_le_bytes(b[..8].try_into().unwrap())
        })
        .collect();
    assert!(meta.len() > 5);
    let mut rng = sz_testutil::Rng::new(77);
    let mut opened = 0;
    for _ in 0..400 {
        let bi = meta[rng.below(meta.len() as u64) as usize];
        let mut block = base[bi * bs..(bi + 1) * bs].to_vec();
        for _ in 0..1 + rng.below(4) {
            let off = 32 + rng.below(bs as u64 - 32) as usize;
            block[off] = match rng.below(3) {
                0 => rng.next_u64() as u8,
                1 => 0xFF,
                _ => block[off] ^ (1 << rng.below(8)),
            };
        }
        let ck = fletcher64(&block[8..]);
        block[..8].copy_from_slice(&ck.to_le_bytes());
        let s: sz_core::InStreamRef = std::sync::Arc::new(Overlay { base: base.clone(), pos: (bi * bs) as u64, block });
        let mut h = ApfsHandler::new();
        if h.open(s, None, &OpenCb { name: None }).is_ok() {
            opened += 1;
            for i in 0..h.num_items() {
                for &p in h.item_prop_ids() {
                    let _ = h.item_property(i, p);
                }
                let _ = h.item_stream(i);
            }
            let _ = h.archive_property(PropId::Comment);
            let cb = MemExtract::new(true);
            let _ = h.extract(None, true, &cb);
        }
    }
    eprintln!("fuzz: {opened}/400 corrupted images opened");
}

struct DiskExtract {
    root: PathBuf,
    paths: Vec<(String, bool)>,
}
impl sz_core::Progress for DiskExtract {}
impl sz_core::ExtractCallback for DiskExtract {
    fn get_stream(&self, index: u32, mode: sz_core::AskMode) -> sz_core::Result<Option<Box<dyn std::io::Write + Send>>> {
        let (rel, is_dir) = &self.paths[index as usize];
        let p = self.root.join(rel);
        if *is_dir {
            std::fs::create_dir_all(&p)?;
            return Ok(None);
        }
        if mode != sz_core::AskMode::Extract {
            return Ok(None);
        }
        std::fs::create_dir_all(p.parent().unwrap())?;
        Ok(Some(Box::new(std::fs::File::create(p)?)))
    }
    fn set_operation_result(&self, _i: u32, r: sz_core::OpResult, _e: bool) -> sz_core::Result<()> {
        assert_eq!(r, sz_core::OpResult::Ok);
        Ok(())
    }
}

/// Throughput vs 7zz on a ~200 MB image (many small files + large files). Run with
/// `cargo test --release --test apfs_read -- --ignored --nocapture`.
#[test]
#[ignore]
fn perf_vs_7zz() {
    if !have_hdiutil() || !have_7zz() {
        return;
    }
    let dir = tmpdir();
    let img = make_apfs(
        dir.path(),
        "perf",
        300,
        &|m: &Path, _w: &Path| {
            use sz_testutil::{DataKind, gen_data};
            for i in 0..3000 {
                let p = m.join(format!("small/d{}/f{i}.bin", i % 30));
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(p, gen_data(DataKind::Mixed, 8_000 + (i * 37) % 40_000, i as u64)).unwrap();
            }
            std::fs::write(m.join("large1.bin"), gen_data(DataKind::Random, 80 << 20, 1)).unwrap();
            std::fs::write(m.join("large2.bin"), gen_data(DataKind::Text, 40 << 20, 2)).unwrap();
        },
        false,
    );
    let total: u64 = {
        let h = open(&img);
        (0..h.num_items()).filter_map(|i| sz_core::archive::prop_u64(&*h, i, PropId::Size)).sum()
    };
    // warm the page cache
    let _ = std::fs::read(&img).unwrap();
    let t = std::time::Instant::now();
    let (ok, _) = sz_testutil::try_7zz(&["t", "-mmt=1", img.to_str().unwrap()], None);
    assert!(ok);
    let t7 = t.elapsed().as_secs_f64();
    let t = std::time::Instant::now();
    let mut h = open(&img);
    let r = test_all(&mut *h);
    assert!(all_ok(&r));
    let ts = t.elapsed().as_secs_f64();
    let t = std::time::Instant::now();
    let (_d, r) = extract_all(&mut *h, true);
    assert!(all_ok(&r));
    let tp = t.elapsed().as_secs_f64();
    let x7 = dir.path().join("x7");
    let t = std::time::Instant::now();
    sz_testutil::run_7zz(&["x", "-y", &format!("-o{}", x7.display()), img.to_str().unwrap()], None);
    let tx7 = t.elapsed().as_secs_f64();
    // ours: extract to disk (parallel), same work as `7zz x`
    let xo = dir.path().join("xo");
    let paths: Vec<(String, bool)> = (0..h.num_items())
        .map(|i| (prop_str(&*h, i, PropId::Path).unwrap(), matches!(h.item_property(i, PropId::IsDir).unwrap(), PropValue::Bool(true))))
        .collect();
    let t = std::time::Instant::now();
    let cb = DiskExtract { root: xo.clone(), paths };
    h.extract(None, false, &cb).unwrap();
    let txo = t.elapsed().as_secs_f64();
    let d = sz_testutil::diff_trees(&x7, &xo);
    assert!(d.is_empty(), "{d:?}");
    let mb = total as f64 / 1e6;
    eprintln!("APFS {mb:.0} MB to disk: ours x (parallel) {:.0} MB/s vs 7zz x {:.0} MB/s", mb / txo, mb / tx7);
    eprintln!(
        "APFS {mb:.0} MB: 7zz t {:.0} MB/s | ours test (seq) {:.0} MB/s | ours extract-to-memory (parallel) {:.0} MB/s | 7zz x to disk {:.0} MB/s",
        mb / t7,
        mb / ts,
        mb / tp,
        mb / tx7
    );
}
