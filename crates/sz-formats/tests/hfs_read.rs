//! HFS+ / HFSX handler tests: images are generated at runtime with `hdiutil` (UDRW image,
//! attached, populated, detached, converted to a raw `.cdr`), including decmpfs-compressed files
//! (ditto --hfsCompression -> LZVN-rsrc; hand-made ZLIB-attr / LZVN-attr / ZLIB-rsrc / COPY /
//! unsupported LZFSE-rsrc xattrs), hard links, symlinks, resource forks and extended attributes.
//! Listings, extracted bytes and test results are compared with `reference/7zz`.

#[path = "apple_common/mod.rs"]
mod common;

use common::*;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use sz_core::{InArchive, OpResult, PropId, PropValue};
use sz_formats::hfs::HfsHandler;
use sz_testutil::{DataKind, gen_data};

/// Attached image; detached on drop (also on panic).
struct Mount {
    dir: PathBuf,
}
impl Drop for Mount {
    fn drop(&mut self) {
        for _ in 0..5 {
            let ok = Command::new("hdiutil").arg("detach").arg(&self.dir).output().map(|o| o.status.success());
            if ok.unwrap_or(false) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        let _ = Command::new("hdiutil").args(["detach", "-force"]).arg(&self.dir).output();
    }
}

fn run(cmd: &mut Command) {
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "{cmd:?}: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|c| format!("{c:02x}")).collect()
}

fn decmpfs_header(method: u32, size: u64) -> Vec<u8> {
    let mut v = b"fpmc".to_vec();
    v.extend_from_slice(&method.to_le_bytes());
    v.extend_from_slice(&size.to_le_bytes());
    v
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut enc = sz_deflate::ZlibEncoder::new();
    sz_core::codec::encode_to_vec(&mut enc, data).unwrap()
}

/// Raw LZVN stream for `data` (from Apple's encoder: the payload of a `bvxn` block).
fn lzvn(data: &[u8], dir: &Path) -> Option<Vec<u8>> {
    let i = dir.join("lzvn.in");
    let o = dir.join("lzvn.out");
    std::fs::write(&i, data).unwrap();
    let st = Command::new("compression_tool").args(["-encode", "-a", "lzfse", "-i"]).arg(&i).arg("-o").arg(&o).status().ok()?;
    if !st.success() {
        return None;
    }
    let enc = std::fs::read(&o).unwrap();
    if &enc[..4] != b"bvxn" {
        return None;
    }
    let pack = u32::from_le_bytes(enc[8..12].try_into().unwrap()) as usize;
    Some(enc[12..12 + pack].to_vec())
}

/// HFS resource fork holding zlib-compressed 64 KiB blocks (decmpfs method 4).
fn zlib_resource_fork(data: &[u8], uncompressed_block: Option<usize>) -> Vec<u8> {
    let blocks: Vec<Vec<u8>> = data
        .chunks(1 << 16)
        .enumerate()
        .map(|(i, c)| {
            if Some(i) == uncompressed_block {
                let mut v = vec![0xFFu8];
                v.extend_from_slice(c);
                v
            } else {
                zlib(c)
            }
        })
        .collect();
    let n = blocks.len();
    let table_size = n * 8;
    let mut res = Vec::new(); // data after the 4-byte length
    res.extend_from_slice(&(n as u32).to_le_bytes());
    let mut off = 4 + table_size;
    for b in &blocks {
        res.extend_from_slice(&(off as u32).to_le_bytes());
        res.extend_from_slice(&(b.len() as u32).to_le_bytes());
        off += b.len();
    }
    for b in &blocks {
        res.extend_from_slice(b);
    }
    let data_size2 = res.len() as u32;
    let data_size = data_size2 + 4;
    let data_pos = 0x100u32;
    let map_pos = data_pos + data_size;
    let mut f = vec![0u8; 0x100];
    f[0..4].copy_from_slice(&data_pos.to_be_bytes());
    f[4..8].copy_from_slice(&map_pos.to_be_bytes());
    f[8..12].copy_from_slice(&data_size.to_be_bytes());
    f[12..16].copy_from_slice(&50u32.to_be_bytes());
    f.extend_from_slice(&data_size2.to_be_bytes());
    f.extend_from_slice(&res);
    // resource map (50 bytes)
    let mut m = vec![0u8; 50];
    m[0..16].copy_from_slice(&f[0..16]);
    m[24..26].copy_from_slice(&28u16.to_be_bytes());
    m[26..28].copy_from_slice(&50u16.to_be_bytes());
    m[28..30].copy_from_slice(&0u16.to_be_bytes());
    m[30..34].copy_from_slice(b"cmpf");
    m[34..36].copy_from_slice(&0u16.to_be_bytes());
    m[36..38].copy_from_slice(&10u16.to_be_bytes());
    m[38..40].copy_from_slice(&1u16.to_be_bytes());
    m[40..42].copy_from_slice(&0xFFFFu16.to_be_bytes());
    f.extend_from_slice(&m);
    f
}

/// Makes `path` (an empty file) a decmpfs-compressed file.
fn set_decmpfs(path: &Path, decmpfs: &[u8], rsrc: Option<&[u8]>) {
    std::fs::write(path, b"").unwrap();
    if let Some(r) = rsrc {
        run(Command::new("xattr").args(["-wx", "com.apple.ResourceFork", &hex(r)]).arg(path));
    }
    run(Command::new("xattr").args(["-wx", "com.apple.decmpfs", &hex(decmpfs)]).arg(path));
    run(Command::new("chflags").arg("compressed").arg(path));
}

/// Creates a populated HFS+ (or HFSX) volume and returns the raw image path.
fn make_image(dir: &Path, fs: &str, name: &str, size_mb: u32, populate: &dyn Fn(&Path)) -> PathBuf {
    let dmg = dir.join(format!("{name}.dmg"));
    run(Command::new("hdiutil")
        .args(["create", "-quiet", "-size", &format!("{size_mb}m"), "-fs", fs, "-volname", "Vol", "-layout", "NONE"])
        .args(["-type", "UDIF", "-o"])
        .arg(&dmg));
    let mnt = dir.join(format!("{name}_mnt"));
    std::fs::create_dir_all(&mnt).unwrap();
    {
        run(Command::new("hdiutil").args(["attach", "-quiet", "-nobrowse", "-mountpoint"]).arg(&mnt).arg(&dmg));
        let _m = Mount { dir: mnt.clone() };
        populate(&mnt);
    }
    let cdr = dir.join(format!("{name}.cdr"));
    run(Command::new("hdiutil").args(["convert", "-quiet", "-format", "UDTO", "-o"]).arg(&cdr).arg(&dmg));
    std::fs::remove_file(&dmg).unwrap();
    cdr
}

fn populate_main(m: &Path, scratch: &Path) {
    let src = scratch.join("src_tree");
    make_src_tree(&src, true);
    run(Command::new("ditto").arg(&src).arg(m.join("tree")));
    // decmpfs via ditto (LZVN-rsrc on current macOS)
    let comp_src = scratch.join("comp_src");
    std::fs::create_dir_all(&comp_src).unwrap();
    std::fs::write(comp_src.join("text.txt"), gen_data(DataKind::Text, 600_000, 11)).unwrap();
    std::fs::write(comp_src.join("mixed.bin"), gen_data(DataKind::Mixed, 333_333, 12)).unwrap();
    std::fs::write(comp_src.join("random.bin"), gen_data(DataKind::Random, 100_000, 13)).unwrap();
    run(Command::new("ditto").arg("--hfsCompression").arg(&comp_src).arg(m.join("ditto")));

    let d = m.join("decmpfs");
    std::fs::create_dir_all(&d).unwrap();
    // ZLIB-attr (compressed inline)
    let data = b"zlib inline data, compressed into the xattr. ".repeat(40);
    let mut x = decmpfs_header(3, data.len() as u64);
    x.extend_from_slice(&zlib(&data));
    set_decmpfs(&d.join("zlib_attr.txt"), &x, None);
    // ZLIB-attr (uncompressed inline, 0xFF marker)
    let data = b"stored inline".to_vec();
    let mut x = decmpfs_header(3, data.len() as u64);
    x.push(0xFF);
    x.extend_from_slice(&data);
    set_decmpfs(&d.join("zlib_attr_stored.txt"), &x, None);
    // COPY-attr (uncompressed inline, 0xcc marker)
    let mut x = decmpfs_header(9, 6);
    x.push(0xCC);
    x.extend_from_slice(b"copied");
    set_decmpfs(&d.join("copy_attr.txt"), &x, None);
    // LZVN-attr (compressed inline, from Apple's LZVN encoder)
    let data = gen_data(DataKind::Text, 3000, 21);
    if let Some(z) = lzvn(&data, scratch) {
        let mut x = decmpfs_header(7, data.len() as u64);
        x.extend_from_slice(&z);
        set_decmpfs(&d.join("lzvn_attr.txt"), &x, None);
    }
    // ZLIB-rsrc: 3 blocks, the middle one stored (0xFF marker)
    let data = gen_data(DataKind::Mixed, 150_000, 22);
    let rsrc = zlib_resource_fork(&data, Some(1));
    set_decmpfs(&d.join("zlib_rsrc.bin"), &decmpfs_header(4, data.len() as u64), Some(&rsrc));
    // LZFSE-rsrc: listed, but 7-Zip reports "Unsupported compression method"
    let mut lz = Vec::new();
    for c in data.chunks(1 << 16) {
        lz.push(c.to_vec());
    }
    let mut f = Vec::new();
    let mut off = (lz.len() + 1) * 4;
    f.extend_from_slice(&(off as u32).to_le_bytes());
    for b in &lz {
        off += b.len() + 1;
        f.extend_from_slice(&(off as u32).to_le_bytes());
    }
    for b in &lz {
        f.push(6);
        f.extend_from_slice(b);
    }
    set_decmpfs(&d.join("lzfse_rsrc.bin"), &decmpfs_header(12, data.len() as u64), Some(&f));
    // bad ZLIB-attr data: listed; extraction gives a data error
    let mut x = decmpfs_header(3, 100);
    x.extend_from_slice(&[0x78, 0x9c, 1, 2, 3, 4, 5, 6, 7]);
    set_decmpfs(&d.join("bad_zlib.txt"), &x, None);

    // hard link, symlink, resource fork, xattrs
    std::fs::write(m.join("plain.txt"), b"plain\n").unwrap();
    run(Command::new("ln").arg(m.join("plain.txt")).arg(m.join("hard.txt")));
    run(Command::new("ln").arg("-s").arg("tree/hello.txt").arg(m.join("sym.txt")));
    std::fs::write(m.join("forked.txt"), b"data fork\n").unwrap();
    run(Command::new("xattr").args(["-w", "com.apple.ResourceFork", "resource fork bytes"]).arg(m.join("forked.txt")));
    run(Command::new("xattr").args(["-w", "user.note", "an extended attribute"]).arg(m.join("forked.txt")));

    // fragmented files (to use the extents overflow file)
    let frag = m.join("frag");
    std::fs::create_dir_all(&frag).unwrap();
    use std::io::Write;
    let mut files: Vec<std::fs::File> = (0..6).map(|i| std::fs::File::create(frag.join(format!("f{i}.bin"))).unwrap()).collect();
    for round in 0..40u64 {
        for (i, f) in files.iter_mut().enumerate() {
            f.write_all(&gen_data(DataKind::Random, 4096, round * 100 + i as u64)).unwrap();
            f.sync_all().unwrap();
        }
    }
}

/// Writes items like `7zz x` does (alt streams as `name:stream`, symlinks as links).
fn extract_like_7zz(h: &mut dyn InArchive, out: &Path) -> BTreeMap<u32, OpResult> {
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
                std::os::unix::fs::symlink(String::from_utf8_lossy(d).as_ref(), &p).unwrap();
            } else {
                std::fs::write(&p, d).unwrap();
            }
        }
    }
    res
}

/// Compares trees without following symlinks.
fn diff_trees_nofollow(a: &Path, b: &Path) -> Vec<String> {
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
    // the host file system may be case-insensitive: compare paths case-folded
    let fold = |v: &mut Vec<PathBuf>| {
        v.sort_by_key(|p| p.to_string_lossy().to_lowercase());
        v.dedup_by_key(|p| p.to_string_lossy().to_lowercase());
    };
    fold(&mut la);
    fold(&mut lb);
    let lower = |v: &Vec<PathBuf>| v.iter().map(|p| p.to_string_lossy().to_lowercase()).collect::<Vec<_>>();
    if lower(&la) != lower(&lb) {
        return vec![format!("file lists differ:\n{la:?}\n{lb:?}")];
    }
    let mut diffs = Vec::new();
    for rel in la {
        let (pa, pb) = (a.join(&rel), b.join(&rel));
        let pb = if pb.exists() || std::fs::symlink_metadata(&pb).is_ok() { pb } else { continue };
        let ma = std::fs::symlink_metadata(&pa).unwrap();
        if ma.file_type().is_symlink() {
            if std::fs::read_link(&pa).ok() != std::fs::read_link(&pb).ok() {
                diffs.push(format!("link differs: {}", rel.display()));
            }
        } else if ma.is_file() && std::fs::read(&pa).ok() != std::fs::read(&pb).ok() {
            diffs.push(format!("content differs: {}", rel.display()));
        }
    }
    diffs
}

/// Our per-item results vs. `7zz t` error lines.
fn check_results_vs_7zz(h: &dyn InArchive, res: &BTreeMap<u32, OpResult>, arc: &Path) {
    let (_, out) = sz_testutil::try_7zz(&["t", "-sns", arc.to_str().unwrap()], None);
    for i in 0..h.num_items() {
        let path = prop_str(h, i, PropId::Path).unwrap();
        let r = res.get(&i).copied().unwrap_or(OpResult::Ok);
        let msg = match r {
            OpResult::Ok => continue,
            OpResult::UnsupportedMethod => "Unsupported Method",
            OpResult::DataError => "Data Error",
            other => panic!("unexpected result {other:?} for {path}"),
        };
        assert!(out.contains(&format!("ERROR: {msg} : {path}")), "7zz t output lacks error for {path}:\n{out}");
    }
    let errors = out.lines().filter(|l| l.starts_with("ERROR:")).count();
    let ours = res.values().filter(|&&r| r != OpResult::Ok).count();
    assert_eq!(errors, ours, "{out}");
}

fn full_check(img: &Path, scratch: &Path, expect_errors: usize) {
    let mut h = open_or_panic(Box::new(HfsHandler::new()), img);
    let (arc, items) = slt(img, &["-sns"]);
    assert_eq!(arc.get("Type").map(String::as_str), Some("HFS"));
    // `7zz l -slt` prints the '\r' of ".HFS+ Private Directory Data\r" raw (the shared formatter
    // maps it to '_' and `lines()` drops it from 7zz's output): ignore that difference.
    let d: Vec<String> = compare_items(h.as_ref(), &items, &[])
        .into_iter()
        .filter(|d| !(d.contains("Private Directory Data_") && d.ends_with("Private Directory Data\"")))
        .collect();
    assert!(d.is_empty(), "{d:#?}");
    let d = compare_arc(
        h.as_ref(),
        &arc,
        &[PropId::Method, PropId::Characts, PropId::ClusterSize, PropId::FreeSpace, PropId::MTime, PropId::PhySize],
    );
    assert!(d.is_empty(), "{d:#?}");
    // archive CTime goes through LocalFileTimeToFileTime: compare loosely (DST bias may differ)
    assert!(!fmt_prop(PropId::CTime, &h.archive_property(PropId::CTime).unwrap()).is_empty());

    let ours = scratch.join(format!("ours_{}", img.file_name().unwrap().to_string_lossy()));
    let res = extract_like_7zz(h.as_mut(), &ours);
    let theirs = scratch.join(format!("x7_{}", img.file_name().unwrap().to_string_lossy()));
    let o = format!("-o{}", theirs.display());
    let _ = sz_testutil::try_7zz(&["x", "-y", "-sns", &o, img.to_str().unwrap()], None);
    let d = diff_trees_nofollow(&ours, &theirs);
    assert!(d.is_empty(), "{d:#?}");
    assert_eq!(res.values().filter(|&&r| r != OpResult::Ok).count(), expect_errors, "{res:?}");
    check_results_vs_7zz(h.as_ref(), &res, img);
    // test mode gives the same results
    let tres = test_all(h.as_mut());
    assert_eq!(tres, res);
}

#[test]
fn hfs_plus_and_decmpfs() {
    if !have_7zz() || !have_hdiutil() {
        return;
    }
    let t = tmpdir();
    let scratch = t.path().to_path_buf();
    let img = make_image(&scratch, "HFS+", "hfsplus", 24, &|m| populate_main(m, &scratch));
    full_check(&img, &scratch, 2); // lzfse_rsrc.bin (unsupported), bad_zlib.txt (data error)

    // methods present
    let h = open_or_panic(Box::new(HfsHandler::new()), &img);
    let ch = fmt_prop(PropId::Characts, &h.archive_property(PropId::Characts).unwrap());
    for m in ["ZLIB-attr", "ZLIB-rsrc", "LZVN-rsrc", "COPY-attr", "LZFSE-rsrc"] {
        assert!(ch.contains(m), "{ch}");
    }
    // GetParent agrees with the paths, for folders and alternate streams
    assert!(check_item_parents(h.as_ref()) > 0);
    assert!((0..h.num_items()).any(|i| matches!(h.item_parent(i), Some((_, true)))));
    // item_stream gives the data of uncompressed files (random access)
    let mut h = h;
    for i in 0..h.num_items() {
        let path = prop_str(h.as_ref(), i, PropId::Path).unwrap();
        if path == "Vol/tree/big.bin" {
            let s = h.item_stream(i).unwrap().expect("stream");
            let want = std::fs::read(scratch.join("src_tree/big.bin")).unwrap();
            assert_eq!(s.size().unwrap(), want.len() as u64);
            let mut buf = vec![0u8; 10_000];
            s.read_exact_at(123_457, &mut buf).unwrap();
            assert_eq!(&buf[..], &want[123_457..133_457]);
        }
        if path.starts_with("Vol/ditto/") && prop_str(h.as_ref(), i, PropId::Method).is_some() {
            assert!(h.item_stream(i).unwrap().is_none(), "compressed item has no stream");
        }
    }
}

#[test]
fn hfsx_case_sensitive() {
    if !have_7zz() || !have_hdiutil() {
        return;
    }
    let t = tmpdir();
    let scratch = t.path().to_path_buf();
    let img = make_image(&scratch, "Case-sensitive HFS+", "hfsx", 12, &|m| {
        // same content: the host file system of the test may be case-insensitive
        std::fs::write(m.join("Name.txt"), b"same").unwrap();
        std::fs::write(m.join("name.txt"), b"same").unwrap();
        let src = scratch.join("src_tree");
        make_src_tree(&src, true);
        run(Command::new("ditto").arg(&src).arg(m.join("tree")));
    });
    let h = open_or_panic(Box::new(HfsHandler::new()), &img);
    assert_eq!(h.archive_property(PropId::Method).unwrap(), PropValue::Str("HFSX".into()));
    assert_eq!(h.archive_property(PropId::Extension).unwrap(), PropValue::Str("hfsx".into()));
    let names: Vec<String> = (0..h.num_items()).map(|i| prop_str(h.as_ref(), i, PropId::Path).unwrap()).collect();
    assert!(names.contains(&"Vol/Name.txt".to_string()) && names.contains(&"Vol/name.txt".to_string()));
    drop(h);
    full_check(&img, &scratch, 0);
}

#[test]
fn not_hfs_and_truncated() {
    // random data is not HFS
    let r = open_mem(Box::new(HfsHandler::new()), gen_data(DataKind::Random, 4096, 1), None);
    assert!(matches!(r, Err(sz_core::SzError::NotArchive)));
    assert_eq!(sz_formats::hfs::is_arc_hfs(&[0u8; 100]), sz_core::IsArcResult::NeedMoreInput);
    if !have_hdiutil() {
        return;
    }
    let t = tmpdir();
    let img = make_image(t.path(), "HFS+", "small", 4, &|m| std::fs::write(m.join("a.txt"), b"a").unwrap());
    let data = std::fs::read(&img).unwrap();
    assert_eq!(sz_formats::hfs::is_arc_hfs(&data), sz_core::IsArcResult::Yes);
    // truncated to the header area: catalog can't be read
    let r = open_mem(Box::new(HfsHandler::new()), data[..8192].to_vec(), None);
    assert!(r.is_err());
    let info = sz_formats::hfs::arc_info();
    assert_eq!(info.name, "HFS");
    assert_eq!(info.id, 0xE3);
}

/// Throughput vs 7zz on a ~200 MB uncompressed + decmpfs HFS+ image. Run with
/// `cargo test --release -p sz-formats --test hfs_read -- --ignored --nocapture`.
#[test]
#[ignore]
fn hfs_extract_speed() {
    if !have_7zz() || !have_hdiutil() {
        return;
    }
    let t = tmpdir();
    let scratch = t.path().to_path_buf();
    let img = make_image(&scratch, "HFS+", "speed", 320, &|m| {
        let src = scratch.join("speed_src");
        std::fs::create_dir_all(src.join("small")).unwrap();
        for i in 0..4 {
            std::fs::write(src.join(format!("big{i}.bin")), gen_data(DataKind::Mixed, 40 << 20, i)).unwrap();
        }
        for i in 0..2000u64 {
            std::fs::write(src.join(format!("small/f{i}.txt")), gen_data(DataKind::Text, 8000 + (i as usize % 7) * 1000, i)).unwrap();
        }
        run(Command::new("ditto").arg(&src).arg(m.join("plain")));
        // decmpfs (LZVN) copy of part of the data
        std::fs::create_dir_all(scratch.join("speed_c")).unwrap();
        std::fs::write(scratch.join("speed_c/text.bin"), gen_data(DataKind::Text, 24 << 20, 77)).unwrap();
        run(Command::new("ditto").arg("--hfsCompression").arg(scratch.join("speed_c")).arg(m.join("comp")));
    });
    let mut h = open_or_panic(Box::new(HfsHandler::new()), &img);
    let total: u64 = (0..h.num_items()).filter_map(|i| h.item_property(i, PropId::Size).unwrap().as_u64()).sum();
    // warm the page cache
    let _ = std::fs::read(&img).unwrap();

    let t0 = std::time::Instant::now();
    let r = test_all(h.as_mut());
    let ours_t = t0.elapsed().as_secs_f64();
    assert!(all_ok(&r));
    let t0 = std::time::Instant::now();
    sz_testutil::run_7zz(&["t", img.to_str().unwrap()], None);
    let theirs_t = t0.elapsed().as_secs_f64();

    let out = scratch.join("ours_x");
    let t0 = std::time::Instant::now();
    extract_like_7zz(h.as_mut(), &out);
    let ours_x = t0.elapsed().as_secs_f64();
    let o = format!("-o{}", scratch.join("x7").display());
    let t0 = std::time::Instant::now();
    sz_testutil::run_7zz(&["x", "-y", &o, img.to_str().unwrap()], None);
    let theirs_x = t0.elapsed().as_secs_f64();
    let mb = total as f64 / 1e6;
    eprintln!(
        "HFS {mb:.0} MB: test ours {:.0} MB/s vs 7zz {:.0} MB/s; extract ours(mem+write) {:.0} MB/s vs 7zz x {:.0} MB/s",
        mb / ours_t,
        mb / theirs_t,
        mb / ours_x,
        mb / theirs_x
    );
}
