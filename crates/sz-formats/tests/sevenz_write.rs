//! 7z writing / updating tests: our archives must pass `7zz t` and extract identically,
//! single-file -mmt=1 archives must be byte-identical to 7zz, and update operations
//! (add / delete / rename) on 7zz-made archives must give the expected contents.

mod sevenz_common;

use sevenz_common::*;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use sz_core::time::FileTime;
use sz_core::{InArchive, OpResult, OutArchive, Progress, PropId, PropValue, Result, UpdateCallback, UpdateItem};
use sz_formats::sevenz::SevenZHandler;
use sz_testutil::{run_7zz, try_7zz};

/// Update callback serving new data from files on disk.
struct DiskCb {
    sources: Vec<Option<PathBuf>>,
    password: Option<String>,
    results: std::sync::Mutex<Vec<(usize, OpResult)>>,
}

impl Progress for DiskCb {}
impl UpdateCallback for DiskCb {
    fn get_stream(&self, item: usize) -> Result<Option<Box<dyn Read + Send>>> {
        match &self.sources[item] {
            Some(p) => Ok(Some(Box::new(File::open(p)?))),
            None => Ok(None),
        }
    }
    fn set_operation_result(&self, item: usize, r: OpResult) -> Result<()> {
        self.results.lock().unwrap().push((item, r));
        Ok(())
    }
    fn password(&self) -> Option<String> {
        self.password.clone()
    }
}

/// UpdateItem for a file / dir on disk, with the attributes 7-Zip computes on Unix.
fn disk_item(base: &Path, rel: &str) -> (UpdateItem, Option<PathBuf>) {
    use std::os::unix::fs::MetadataExt;
    let p = base.join(rel);
    let md = std::fs::symlink_metadata(&p).unwrap();
    let is_dir = md.is_dir();
    let mode = md.mode();
    let attrib = if is_dir { 0x10 } else { 0x20 } | 0x8000 | (mode << 16);
    let it = UpdateItem {
        new_data: true,
        new_props: true,
        name: rel.to_string(),
        is_dir,
        size: if is_dir { 0 } else { md.len() },
        attrib,
        mtime: Some(FileTime::from_system(md.modified().unwrap())),
        ctime: md.created().ok().map(FileTime::from_system),
        atime: md.accessed().ok().map(FileTime::from_system),
        posix_attrib: Some(mode),
        ..Default::default()
    };
    (it, if is_dir { None } else { Some(p) })
}

fn walk_rel(base: &Path) -> Vec<String> {
    fn walk(base: &Path, p: &Path, out: &mut Vec<String>) {
        let mut v: Vec<_> = std::fs::read_dir(p).unwrap().flatten().map(|e| e.path()).collect();
        v.sort();
        for path in v {
            out.push(path.strip_prefix(base).unwrap().to_string_lossy().into_owned());
            if path.is_dir() {
                walk(base, &path, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(base, base, &mut out);
    out
}

fn props(list: &[(&str, &str)]) -> Vec<(String, PropValue)> {
    list.iter().map(|(k, v)| (k.to_string(), if v.is_empty() { PropValue::Empty } else { PropValue::Str(v.to_string()) })).collect()
}

/// Writes a new archive of the whole `src` dir with our encoder.
fn write_new(src: &Path, arc: &Path, p: &[(&str, &str)], password: Option<&str>) {
    let mut items = Vec::new();
    let mut sources = Vec::new();
    for rel in walk_rel(src) {
        let (it, s) = disk_item(src, &rel);
        items.push(it);
        sources.push(s);
    }
    let mut h = SevenZHandler::new();
    h.set_properties(&props(p)).unwrap();
    let cb = DiskCb { sources, password: password.map(str::to_string), results: Default::default() };
    let mut f = File::create(arc).unwrap();
    h.update(&mut f, &items, &cb).unwrap();
}

/// `7zz t` + `7zz x` and compare with the source tree; also extract with our reader.
fn verify(arc: &Path, expected: &BTreeMap<String, Vec<u8>>, password: Option<&str>) {
    let a = arc.to_str().unwrap();
    let pw = password.map(|p| format!("-p{p}")).unwrap_or_else(|| "-p".into());
    run_7zz(&["t", "-bd", &pw, a], None);
    let out = arc.with_extension("out");
    let _ = std::fs::remove_dir_all(&out);
    run_7zz(&["x", "-bd", &pw, &format!("-o{}", out.display()), a], None);
    let got = read_tree(&out);
    assert_eq!(got.keys().collect::<Vec<_>>(), expected.keys().collect::<Vec<_>>());
    assert!(got == *expected, "7zz extraction differs");
    let mut h = open_7z(arc, password).unwrap();
    let ours = extract_all(&mut h, password, true);
    assert!(ours == *expected, "our extraction differs");
}

fn roundtrip(p: &[(&str, &str)]) {
    if !have_7zz() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (src, files) = corpus_dir(tmp.path());
    let arc = tmp.path().join("o.7z");
    write_new(&src, &arc, p, None);
    verify(&arc, &files, None);
}

#[test]
fn write_lzma2_default() {
    roundtrip(&[]);
}
#[test]
fn write_lzma2_mt_x1() {
    roundtrip(&[("x", "1"), ("mt", "4")]);
}
#[test]
fn write_lzma() {
    roundtrip(&[("0", "LZMA"), ("mt", "1")]);
}
#[test]
fn write_copy() {
    roundtrip(&[("x", "0")]);
}
#[test]
fn write_ppmd() {
    roundtrip(&[("0", "PPMd")]);
}
#[test]
fn write_bzip2() {
    roundtrip(&[("0", "BZip2"), ("mt", "4")]);
}
#[test]
fn write_deflate_and_deflate64_nonsolid() {
    roundtrip(&[("0", "Deflate"), ("s", "off")]);
    roundtrip(&[("0", "Deflate64"), ("s", "2f")]);
}
#[test]
fn write_filters() {
    roundtrip(&[("f", "BCJ")]);
    roundtrip(&[("f", "ARM64")]);
    roundtrip(&[("f", "Delta:4")]);
    roundtrip(&[("0", "Delta:2"), ("1", "LZMA")]);
}
#[test]
fn write_bcj2_bonds() {
    roundtrip(&[("0", "BCJ2"), ("1", "LZMA:d=1m"), ("2", "LZMA:d=64k"), ("3", "LZMA:d=64k"), ("b0:1", ""), ("b0s1:2", ""), ("b0s2:3", "")]);
}
#[test]
fn write_header_options_and_sorting() {
    roundtrip(&[("hc", "off")]);
    roundtrip(&[("qs", "on"), ("s", "e")]);
    roundtrip(&[("tc", "on"), ("ta", "on"), ("tr", "off")]);
}

#[test]
fn write_encrypted() {
    if !have_7zz() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (src, files) = corpus_dir(tmp.path());
    let arc = tmp.path().join("e.7z");
    write_new(&src, &arc, &[("he", "on")], Some("secret"));
    verify(&arc, &files, Some("secret"));
    // headers are encrypted: listing without the password fails
    let (ok, _) = try_7zz(&["l", "-pwrong", arc.to_str().unwrap()], None);
    assert!(!ok);
    // data-only encryption
    let arc2 = tmp.path().join("e2.7z");
    write_new(&src, &arc2, &[], Some("secret"));
    verify(&arc2, &files, Some("secret"));
    let (ok, _) = try_7zz(&["l", "-pwrong", arc2.to_str().unwrap()], None);
    assert!(ok);
}

/// Synthetic little-endian Mach-O arm64 file: the analysis must select ARM64 like 7zz.
fn macho_arm64(len: usize) -> Vec<u8> {
    let mut v = sz_testutil::gen_data(sz_testutil::DataKind::Binary, len, 99);
    v[..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    v[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes());
    v[16..20].copy_from_slice(&3u32.to_le_bytes());
    v[20..24].copy_from_slice(&200u32.to_le_bytes());
    v
}

/// Synthetic x86-64 PE file: BCJ (x5) / BCJ2 (x9) are selected by the analysis.
fn pe_x64(len: usize) -> Vec<u8> {
    let mut v = sz_testutil::gen_data(sz_testutil::DataKind::Binary, len, 98);
    v[..0x40].fill(0);
    v[0] = b'M';
    v[1] = b'Z';
    v[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    v[0x80..0x84].copy_from_slice(b"PE\0\0");
    v[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    v[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // sections
    v[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes()); // optional header size
    v[0x98..0x9A].copy_from_slice(&0x20Bu16.to_le_bytes());
    v[0x188..0x190].copy_from_slice(b".text\0\0\0");
    v
}

/// Single-file archives with -mmt=1 and fixed times must be byte-identical to 7zz.
#[test]
fn byte_identical_single_file() {
    if !have_7zz() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("text.txt", sz_testutil::gen_data(sz_testutil::DataKind::Text, 200_000, 1)),
        ("mixed.bin", sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 300_000, 2)),
        ("prog", macho_arm64(100_000)),
        ("app.exe", pe_x64(150_000)),
    ];
    let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    let methods: &[&[(&str, &str)]] = &[
        &[("0", "LZMA2"), ("mt", "1")],
        &[("0", "LZMA"), ("mt", "1")],
        &[("0", "LZMA2"), ("mt", "1"), ("x", "9")],
        &[("0", "LZMA"), ("mt", "1"), ("x", "1")],
    ];
    for (name, data) in &cases {
        let p = src.join(name);
        std::fs::write(&p, data).unwrap();
        File::options().write(true).open(&p).unwrap().set_modified(t).unwrap();
        for m in methods {
            let ours = tmp.path().join("ours.7z");
            let theirs = tmp.path().join("theirs.7z");
            let _ = std::fs::remove_file(&ours);
            let _ = std::fs::remove_file(&theirs);
            let (it, s) = disk_item(&src, name);
            let mut h = SevenZHandler::new();
            h.set_properties(&props(m)).unwrap();
            let cb = DiskCb { sources: vec![s], password: None, results: Default::default() };
            h.update(&mut File::create(&ours).unwrap(), &[it], &cb).unwrap();
            let mut args: Vec<String> = vec!["a".into(), "-bd".into(), theirs.to_str().unwrap().into()];
            for (k, v) in m.iter() {
                args.push(format!("-m{k}={v}"));
            }
            args.push(name.to_string());
            let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            run_7zz(&a, Some(&src));
            let x = std::fs::read(&ours).unwrap();
            let y = std::fs::read(&theirs).unwrap();
            assert!(x == y, "{name} {m:?}: ours {} bytes, 7zz {} bytes", x.len(), y.len());
        }
    }
}

/// Multi-file solid archive (tree incl. dirs and empty file) with -mmt=1: byte-identical.
#[test]
fn byte_identical_tree() {
    if !have_7zz() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    std::fs::create_dir_all(src.join("d1/d2")).unwrap();
    std::fs::create_dir_all(src.join("emptydir")).unwrap();
    let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
    let files = [
        ("a.txt", sz_testutil::gen_data(sz_testutil::DataKind::Text, 5000, 3)),
        ("d1/b.c", sz_testutil::gen_data(sz_testutil::DataKind::Text, 70_000, 4)),
        ("d1/d2/c.dat", sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 90_000, 5)),
        ("empty", Vec::new()),
        ("z.txt", sz_testutil::gen_data(sz_testutil::DataKind::Text, 1000, 6)),
    ];
    for (n, d) in &files {
        std::fs::write(src.join(n), d).unwrap();
    }
    // set times bottom-up (files then dirs)
    for rel in walk_rel(&src).iter().rev() {
        let p = src.join(rel);
        let f = File::open(&p).unwrap();
        f.set_modified(t).unwrap_or_else(|_| {
            File::options().write(true).open(&p).unwrap().set_modified(t).unwrap();
        });
    }
    File::open(&src).unwrap().set_modified(t).ok();
    for m in [&[("mt", "1")][..], &[("mt", "1"), ("qs", "on")][..], &[("mt", "1"), ("s", "off"), ("0", "LZMA")][..]] {
        let ours = tmp.path().join("ours.7z");
        let theirs = tmp.path().join("theirs.7z");
        let _ = std::fs::remove_file(&ours);
        let _ = std::fs::remove_file(&theirs);
        write_new(&src, &ours, m, None);
        let mut args: Vec<String> = vec!["a".into(), "-bd".into(), theirs.to_str().unwrap().into()];
        for (k, v) in m.iter() {
            args.push(format!("-m{k}={v}"));
        }
        args.push(".".into());
        let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        run_7zz(&a, Some(&src));
        let x = std::fs::read(&ours).unwrap();
        let y = std::fs::read(&theirs).unwrap();
        if x != y {
            let lo = run_7zz(&["l", "-slt", ours.to_str().unwrap()], None);
            let lt = run_7zz(&["l", "-slt", theirs.to_str().unwrap()], None);
            panic!("{m:?}: ours {} 7zz {}\n--- ours\n{lo}\n--- 7zz\n{lt}", x.len(), y.len());
        }
    }
}

// ------------------------------------------------------------------------------------------
// Update scenarios on archives made by 7zz.

/// Items that keep everything of the opened archive (optionally dropping / renaming some).
fn keep_items(h: &SevenZHandler, drop: &[&str], rename: &[(&str, &str)]) -> Vec<UpdateItem> {
    let mut v = Vec::new();
    for i in 0..h.num_items() {
        let path = prop_str(h, i, PropId::Path);
        if drop.contains(&path.as_str()) {
            continue;
        }
        let mut it = UpdateItem { index_in_archive: Some(i), name: path.clone(), is_dir: is_dir(h, i), ..Default::default() };
        if let Some((_, new)) = rename.iter().find(|(o, _)| *o == path) {
            it.new_props = true;
            it.name = new.to_string();
            if let PropValue::U32(a) = h.item_property(i, PropId::Attrib).unwrap() {
                it.attrib = a;
            }
            if let PropValue::Time(t) = h.item_property(i, PropId::MTime).unwrap() {
                it.mtime = Some(t);
            }
        }
        v.push(it);
    }
    v
}

fn update_arc(arc: &Path, out: &Path, p: &[(&str, &str)], items: Vec<UpdateItem>, sources: Vec<Option<PathBuf>>, pw: Option<&str>) {
    let mut h = open_7z(arc, pw).unwrap();
    h.set_properties(&props(p)).unwrap();
    let cb = DiskCb { sources, password: None, results: Default::default() };
    h.update(&mut File::create(out).unwrap(), &items, &cb).unwrap();
}

fn make_7zz_arc(tmp: &Path, args: &[&str]) -> (PathBuf, PathBuf, BTreeMap<String, Vec<u8>>) {
    let (src, files) = corpus_dir(tmp);
    let arc = tmp.join("in.7z");
    let mut a = vec!["a", "-bd", arc.to_str().unwrap()];
    a.extend_from_slice(args);
    a.push(".");
    run_7zz(&a, Some(&src));
    (src, arc, files)
}

#[test]
fn update_add_files() {
    if !have_7zz() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (_src, arc, mut files) = make_7zz_arc(tmp.path(), &[]);
    let extra = tmp.path().join("extra");
    std::fs::create_dir_all(&extra).unwrap();
    std::fs::write(extra.join("new1.txt"), b"brand new file").unwrap();
    std::fs::write(extra.join("new2.bin"), sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 200_000, 77)).unwrap();
    let h = open_7z(&arc, None).unwrap();
    let mut items = keep_items(&h, &[], &[]);
    let mut sources = vec![None; items.len()];
    drop(h);
    for n in ["new1.txt", "new2.bin"] {
        let (it, s) = disk_item(&extra, n);
        items.push(it);
        sources.push(s);
        files.insert(n.to_string(), std::fs::read(extra.join(n)).unwrap());
    }
    let out = tmp.path().join("added.7z");
    update_arc(&arc, &out, &[], items, sources, None);
    verify(&out, &files, None);
    // old solid blocks were copied without recompression
    let h = open_7z(&out, None).unwrap();
    assert!(matches!(h.archive_property(PropId::NumBlocks).unwrap(), PropValue::U32(n) if n >= 2));
}

#[test]
fn update_delete_from_solid_block() {
    if !have_7zz() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (_src, arc, mut files) = make_7zz_arc(tmp.path(), &["-mmt=1"]);
    let victims = ["Text_4096.bin", "sub/Mixed_300000.bin", "Random_65537.bin"];
    let h = open_7z(&arc, None).unwrap();
    let names: Vec<String> = (0..h.num_items()).map(|i| prop_str(&h, i, PropId::Path)).collect();
    let victims: Vec<&str> = victims.iter().copied().filter(|v| names.iter().any(|n| n == v)).collect();
    assert!(!victims.is_empty());
    let items = keep_items(&h, &victims, &[]);
    drop(h);
    for v in &victims {
        files.remove(*v);
    }
    let n = items.len();
    let out = tmp.path().join("deleted.7z");
    update_arc(&arc, &out, &[], items, vec![None; n], None);
    verify(&out, &files, None);
    // compare with 7zz d
    let ref_arc = tmp.path().join("ref.7z");
    std::fs::copy(&arc, &ref_arc).unwrap();
    let mut a = vec!["d", "-bd", ref_arc.to_str().unwrap()];
    a.extend(victims.iter().copied());
    run_7zz(&a, None);
    let lo = run_7zz(&["l", "-ba", out.to_str().unwrap()], None);
    let lt = run_7zz(&["l", "-ba", ref_arc.to_str().unwrap()], None);
    let names = |s: &str| s.lines().map(|l| l.rsplit(' ').next().unwrap().to_string()).collect::<Vec<_>>();
    assert_eq!(names(&lo), names(&lt));
}

#[test]
fn update_rename() {
    if !have_7zz() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (_src, arc, mut files) = make_7zz_arc(tmp.path(), &[]);
    let root = files.keys().find(|k| !k.contains('/')).unwrap().clone();
    let sub = files.keys().find(|k| k.starts_with("sub/")).unwrap().clone();
    let h = open_7z(&arc, None).unwrap();
    let items = keep_items(&h, &[], &[(root.as_str(), "renamed/new_name.txt"), (sub.as_str(), "sub/zz.bin")]);
    drop(h);
    let d = files.remove(&root).unwrap();
    files.insert("renamed/new_name.txt".into(), d);
    let d = files.remove(&sub).unwrap();
    files.insert("sub/zz.bin".into(), d);
    let n = items.len();
    let out = tmp.path().join("renamed.7z");
    update_arc(&arc, &out, &[], items, vec![None; n], None);
    verify(&out, &files, None);
}

#[test]
fn update_encrypted_repack() {
    if !have_7zz() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (_src, arc, mut files) = make_7zz_arc(tmp.path(), &["-pPW", "-mhe=on"]);
    let h = open_7z(&arc, Some("PW")).unwrap();
    let items = keep_items(&h, &["Mixed_100.bin"], &[]);
    drop(h);
    files.remove("Mixed_100.bin");
    let n = items.len();
    let out = tmp.path().join("enc_upd.7z");
    update_arc(&arc, &out, &[], items, vec![None; n], Some("PW"));
    verify(&out, &files, Some("PW"));
    // headers stay encrypted (password of the opened archive is reused)
    let (ok, _) = try_7zz(&["l", "-pwrong", out.to_str().unwrap()], None);
    assert!(!ok);
}

/// CLocalProgress::SetRatioInfo during 7z update: archive-wide (in, out) sizes at coder block
/// granularity; for BCJ2 folders the out size counts every pack stream (CMtEncMultiProgress).
#[test]
fn ratio_info_during_update() {
    struct RatioCb {
        disk: DiskCb,
        calls: std::sync::Mutex<Vec<(u64, u64)>>,
    }
    impl Progress for RatioCb {
        fn set_ratio_info(&self, in_size: u64, out_size: u64) -> Result<()> {
            self.calls.lock().unwrap().push((in_size, out_size));
            Ok(())
        }
    }
    impl UpdateCallback for RatioCb {
        fn get_stream(&self, item: usize) -> Result<Option<Box<dyn Read + Send>>> {
            self.disk.get_stream(item)
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("a.exe"), sz_testutil::gen_data(sz_testutil::DataKind::Binary, 6 << 20, 5)).unwrap();
    std::fs::write(src.join("b.txt"), sz_testutil::gen_data(sz_testutil::DataKind::Text, 3 << 20, 6)).unwrap();
    let total = (9u64) << 20;
    for (name, p) in [
        ("lzma2.7z", &[("x", "5"), ("mt", "1"), ("d", "1m")][..]),
        ("bcj2.7z", &[("f", "BCJ2"), ("mt", "1"), ("d", "1m")][..]),
        ("nonsolid.7z", &[("s", "off"), ("mt", "2")][..]),
    ] {
        let mut items = Vec::new();
        let mut sources = Vec::new();
        for rel in walk_rel(&src) {
            let (it, s) = disk_item(&src, &rel);
            items.push(it);
            sources.push(s);
        }
        let mut h = SevenZHandler::new();
        h.set_properties(&props(p)).unwrap();
        let cb = RatioCb { disk: DiskCb { sources, password: None, results: Default::default() }, calls: Default::default() };
        let arc = tmp.path().join(name);
        h.update(&mut File::create(&arc).unwrap(), &items, &cb).unwrap();
        let calls = cb.calls.into_inner().unwrap();
        assert!(calls.len() > 2, "{name}: {calls:?}");
        assert!((calls.len() as u64) < total / 1024 + 64, "{name}: {} calls", calls.len());
        assert!(calls.windows(2).all(|w| w[0].0 <= w[1].0), "{name}: in size not monotonic");
        let (i, o) = *calls.last().unwrap();
        assert_eq!(i, total, "{name}");
        // final OutSize = sum of the pack streams = archive - headers (HeadersSize includes the
        // 32-byte signature header)
        let h = open_7z(&arc, None).unwrap();
        let PropValue::U64(hs) = h.archive_property(PropId::HeadersSize).unwrap() else { panic!() };
        let len = std::fs::metadata(&arc).unwrap().len();
        assert_eq!(o, len - hs, "{name}");
        // intermediate out sizes are real packed sizes (never above the final one)
        assert!(calls.iter().all(|&(_, b)| b <= o), "{name}");
        assert!(calls.iter().any(|&(a, b)| a > 0 && a < total && b > 0), "{name}: no intermediate ratio");
    }
}
