//! FAT12/16/32 handler tests. Fixtures are made at test time with `hdiutil` (macOS) and compared
//! with `reference/7zz` (`l -slt -tFAT`, `x -tFAT`).

mod img_common;
use img_common::*;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use sz_core::{InArchive, InStreamRef, OpResult, PropId, PropValue};
use sz_formats::fat;

fn create() -> Box<dyn InArchive> {
    (fat::arc_info().create)()
}

/// Files written into every test volume: (relative path, data).
fn payload(big: bool) -> Vec<(String, Vec<u8>)> {
    use sz_testutil::{DataKind, gen_data};
    let mut v = vec![
        ("a.txt".to_string(), b"hello\n".to_vec()),
        ("empty".to_string(), Vec::new()),
        ("A Long File Name With Spaces.text".to_string(), b"long name content\n".to_vec()),
        ("UPPER.TXT".to_string(), b"upper".to_vec()),
        ("lower.txt".to_string(), b"lower".to_vec()),
        ("MiXeD.Txt".to_string(), b"mixed".to_vec()),
        ("sub/deep/er/rand.bin".to_string(), gen_data(DataKind::Random, 20_000, 1)),
        ("sub/ünïcødé ✓.txt".to_string(), "ünïcødé".as_bytes().to_vec()),
        ("sub/日本語のファイル名.txt".to_string(), b"jp".to_vec()),
        ("a.very.many.dots.name".to_string(), b"dots".to_vec()),
        (format!("{}.txt", "x".repeat(200)), b"long".to_vec()),
    ];
    let n_small = if big { 60 } else { 20 };
    for i in 0..n_small {
        v.push((format!("many/file{i:03}.dat"), gen_data(DataKind::Text, 1 + i * 37, i as u64)));
    }
    if big {
        v.push(("big/mixed.bin".to_string(), gen_data(DataKind::Mixed, 1_500_000, 7)));
        v.push(("big/text.txt".to_string(), gen_data(DataKind::Text, 300_001, 8)));
    } else {
        v.push(("big/mixed.bin".to_string(), gen_data(DataKind::Mixed, 150_000, 7)));
    }
    v
}

/// Creates a raw FAT volume image (no partition map) with `hdiutil`, filled with `files`.
/// Returns `None` if hdiutil is unavailable or fails (test is then skipped).
fn make_image(dir: &Path, name: &str, size: &str, fs: &str, files: &[(String, Vec<u8>)]) -> Option<PathBuf> {
    if !have_hdiutil() {
        eprintln!("note: hdiutil not available, skipping");
        return None;
    }
    let dmg = dir.join(format!("{name}.dmg"));
    if !hdiutil_create(&dmg, size, fs, "NONE", &name.to_uppercase()) {
        return None;
    }
    {
        let att = hdiutil_attach(&dmg)?;
        let mount = att.mount.clone()?;
        for (n, d) in files {
            let p = mount.join(n);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, d).unwrap();
        }
        // AppleDouble files ("._*") are created for extended attributes; keep the volume
        // deterministic by removing them (dot_clean merges/deletes them).
        let _ = std::process::Command::new("dot_clean").arg("-m").arg(&mount).output();
        // `att` drops here: detach.
    }
    hdiutil_to_raw(&dmg, &dir.join(name))
}

fn open(path: &Path) -> Box<dyn InArchive> {
    open_path(create, path).unwrap_or_else(|e| panic!("open {}: {e}", path.display()))
}

/// Full differential check of one image.
fn check_image(img: &Path, files: &[(String, Vec<u8>)], fs_name: &str) {
    let mut h = open(img);
    assert_eq!(h.archive_property(PropId::FileSystem).unwrap(), PropValue::Str(fs_name.into()));
    // Every payload file is present with the right data.
    let (data, res) = extract(h.as_mut(), None);
    assert!(all_ok(&res), "{res:?}");
    for (n, d) in files {
        let i = (0..h.num_items())
            .find(|&i| prop_str(h.as_ref(), i, PropId::Path).as_deref() == Some(n.as_str()))
            .unwrap_or_else(|| panic!("{n} not listed"));
        assert_eq!(&data[&i], d, "{n}");
        // Random access through item_stream.
        let s: InStreamRef = h.item_stream(i).unwrap().unwrap();
        assert_eq!(s.size().unwrap(), d.len() as u64);
        if d.len() > 10 {
            for &(off, len) in &[(1usize, 7usize), (d.len() / 2, d.len() / 3), (d.len() - 3, 3)] {
                let mut b = vec![0u8; len];
                s.read_exact_at(off as u64, &mut b).unwrap();
                assert_eq!(&b[..], &d[off..off + len], "{n} @ {off}");
            }
        }
    }
    if have_7zz() {
        compare_listing(h.as_ref(), img, "FAT", &[]);
        compare_extract(h.as_mut(), img, "FAT");
    }
}

#[test]
fn fat12() {
    let dir = scratch("fat12");
    let files = payload(false);
    let Some(img) = make_image(dir.path(), "f12", "2m", "MS-DOS FAT12", &files) else { return };
    check_image(&img, &files, "FAT12");
}

#[test]
fn fat16() {
    let dir = scratch("fat16");
    let files = payload(true);
    let Some(img) = make_image(dir.path(), "f16", "20m", "MS-DOS FAT16", &files) else { return };
    check_image(&img, &files, "FAT16");
}

#[test]
fn fat32() {
    let dir = scratch("fat32");
    let files = payload(true);
    let Some(img) = make_image(dir.path(), "f32", "40m", "MS-DOS FAT32", &files) else { return };
    check_image(&img, &files, "FAT32");
}

/// Parallel and sequential extraction give the same results; test mode reports OK.
#[test]
fn parallel_matches_sequential() {
    let dir = scratch("fatpar");
    let files = payload(false);
    let Some(img) = make_image(dir.path(), "fp", "4m", "MS-DOS FAT16", &files) else { return };
    let mut h = open(&img);
    let (d1, r1) = extract(h.as_mut(), None);
    let cb = MemExtract::default();
    struct Seq<'a>(&'a MemExtract);
    impl sz_core::Progress for Seq<'_> {}
    impl sz_core::ExtractCallback for Seq<'_> {
        fn get_stream(&self, i: u32, m: sz_core::AskMode) -> sz_core::Result<Option<Box<dyn std::io::Write + Send>>> {
            self.0.get_stream(i, m)
        }
        fn set_operation_result(&self, i: u32, r: OpResult, e: bool) -> sz_core::Result<()> {
            self.0.set_operation_result(i, r, e)
        }
        fn allow_parallel(&self) -> bool {
            false
        }
    }
    h.extract(None, false, &Seq(&cb)).unwrap();
    assert_eq!(*cb.data.lock().unwrap(), d1);
    assert_eq!(*cb.results.lock().unwrap(), r1);
    assert!(all_ok(&test_all(h.as_mut())));
    // Subset extraction.
    let idx: Vec<u32> = (0..h.num_items()).filter(|i| i % 3 == 0).collect();
    let (d2, r2) = extract(h.as_mut(), Some(&idx));
    assert_eq!(r2.len(), idx.len());
    for i in &idx {
        if let Some(d) = d2.get(i) {
            assert_eq!(d, &d1[i]);
        }
    }
}

/// A truncated image still opens (7-Zip supports truncated images) and files past the end give
/// errors; results must agree with 7zz's per-file test results.
#[test]
fn truncated() {
    let dir = scratch("fattr");
    let files = payload(false);
    let Some(img) = make_image(dir.path(), "ft", "2m", "MS-DOS FAT12", &files) else { return };
    let mut data = std::fs::read(&img).unwrap();
    // Cut the image in the middle of the biggest file.
    let big = &files.iter().find(|(n, _)| n == "big/mixed.bin").unwrap().1;
    let at = data.windows(64).position(|w| w == &big[..64]).expect("file data in image");
    data.truncate(at + 1000);
    let tr = dir.path().join("trunc.img");
    std::fs::write(&tr, &data).unwrap();
    let Ok(mut h) = open_path(create, &tr) else {
        // Directory clusters may have been cut off: then 7zz can't open it either.
        if have_7zz() {
            let (ok, _) = sz_testutil::try_7zz(&["l", "-tFAT", tr.to_str().unwrap()], None);
            assert!(!ok);
        }
        return;
    };
    let r = test_all(h.as_mut());
    if have_7zz() {
        // 7zz exits with an error ("Unexpected end of archive"), so parse its output directly.
        let (_ok, out) = sz_testutil::try_7zz(&["l", "-slt", "-tFAT", tr.to_str().unwrap()], None);
        let slt = parse_slt(&out);
        assert_eq!(slt.items.len(), h.num_items() as usize);
        for (i, b) in slt.items.iter().enumerate() {
            let i = i as u32;
            for &id in h.item_prop_ids() {
                let ours = prop_to_string(id, &h.item_property(i, id).unwrap());
                assert_eq!(ours, b.get(id.name()).cloned().unwrap_or_default(), "item {i} {}", id.name());
            }
        }
        for &id in h.archive_prop_ids() {
            let ours = prop_to_string(id, &h.archive_property(id).unwrap());
            assert_eq!(ours, slt.arc.get(id.name()).cloned().unwrap_or_default(), "{}", id.name());
        }
        let (_ok, out) = sz_testutil::try_7zz(&["t", "-tFAT", tr.to_str().unwrap()], None);
        let bad = r.values().filter(|&&v| v != OpResult::Ok).count();
        assert!(bad >= 1, "{r:?}");
        assert!(out.contains(&format!("Data Errors: {bad}")) || out.contains(&format!("Errors: {bad}")), "{bad}: {out}");
    }
}

#[test]
fn rejects_non_fat() {
    assert!(open_mem(create, vec![0u8; 4096]).is_err());
    assert!(open_mem(create, Vec::new()).is_err());
    let mut v = vec![0u8; 512];
    v[0x1FE] = 0x55;
    v[0x1FF] = 0xAA;
    assert!(open_mem(create, v.clone()).is_err());
    assert_eq!(fat::is_arc_fat(&v), sz_core::IsArcResult::No);
    assert_eq!(fat::is_arc_fat(&v[..100]), sz_core::IsArcResult::NeedMoreInput);
}

/// exFAT isn't supported by 7-Zip's FAT handler: both must reject it.
#[test]
fn exfat_rejected() {
    let dir = scratch("exfat");
    let Some(img) = make_image(dir.path(), "ex", "8m", "ExFAT", &[("a.txt".to_string(), b"x".to_vec())]) else {
        return;
    };
    assert!(open_path(create, &img).is_err());
    if have_7zz() {
        let (ok, _) = sz_testutil::try_7zz(&["l", "-tFAT", img.to_str().unwrap()], None);
        assert!(!ok);
    }
}

/// Hand-made FAT12 image with an odd layout: 3 FATs, a volume label, an orphan LFN entry and an
/// LFN with a bad checksum (headers warning), a "[NONAME]" entry, a deleted entry and a file whose
/// cluster chain is broken (data error). Compared with 7zz.
#[test]
fn crafted_fat12() {
    let img = crafted_image();
    let dir = scratch("fatcraft");
    let p = dir.path().join("crafted.img");
    std::fs::write(&p, &img).unwrap();
    let mut h = open_mem(create, img).unwrap();
    assert_eq!(h.archive_property(PropId::WarningFlags).unwrap(), PropValue::U32(sz_core::error::error_flags::HEADERS_ERROR));
    let names: Vec<String> = (0..h.num_items()).map(|i| prop_str(h.as_ref(), i, PropId::Path).unwrap()).collect();
    assert!(names.contains(&"[NONAME]-3".to_string()), "{names:?}");
    assert!(names.contains(&"Long Name.txt".to_string()), "{names:?}");
    assert!(names.contains(&"BADSUM.TXT".to_string()), "{names:?}");
    let (_, r) = extract(h.as_mut(), None);
    assert!(r.values().any(|&v| v == OpResult::DataError), "{r:?}");
    let s = h.item_stream(0).unwrap().unwrap();
    assert_eq!(read_stream_all(&s), b"0123456789".repeat(100));
    assert_eq!(h.user_archive_props(), vec![("FATs", PropValue::U32(3))]);
    assert_eq!(check_prop_layouts(h.as_ref(), Some(0)).0, ["FATs"]);
    assert_eq!(h.archive_prop_layout()[6], sz_core::PropSlot::User("FATs")); // between Label and Sector Size
    check_item_parents(h.as_ref());
    if have_7zz() {
        let mut h2 = open_path(create, &p).unwrap();
        compare_listing(h2.as_ref(), &p, "FAT", &[]);
        // per-item results vs 7zz test output
        let r = test_all(h2.as_mut());
        let bad = r.values().filter(|&&v| v != OpResult::Ok).count();
        let (_ok, out) = sz_testutil::try_7zz(&["t", "-tFAT", p.to_str().unwrap()], None);
        assert!(out.contains(&format!("Data Errors: {bad}")) || out.contains(&format!("Errors: {bad}")), "{bad}: {out}");
        assert!(fat::FatHandler::new().num_fats_prop().is_none());
    }
    // num_fats_prop through the concrete type
    let mut ch = fat::FatHandler::new();
    let st: InStreamRef = Arc::new(sz_core::stream::MemInStream::new(crafted_image()));
    ch.open(st, None, &sz_core::NoOpenCallback).unwrap();
    assert_eq!(ch.num_fats_prop(), Some(("FATs", PropValue::U32(3))));
}

/// Builds the crafted FAT12 image (512-byte sectors, 1 sector/cluster, 3 FATs).
fn crafted_image() -> Vec<u8> {
    const SEC: usize = 512;
    let num_sectors = 200usize;
    let mut img = vec![0u8; SEC * num_sectors];
    let b = &mut img[..SEC];
    b[0] = 0xEB;
    b[1] = 0x3C;
    b[2] = 0x90;
    b[3..11].copy_from_slice(b"MSWIN4.1");
    b[11..13].copy_from_slice(&512u16.to_le_bytes());
    b[13] = 1; // sectors per cluster
    b[14..16].copy_from_slice(&1u16.to_le_bytes()); // reserved
    b[16] = 3; // FATs
    b[17..19].copy_from_slice(&16u16.to_le_bytes()); // root entries (1 sector)
    b[19..21].copy_from_slice(&(num_sectors as u16).to_le_bytes());
    b[21] = 0xF8;
    b[22..24].copy_from_slice(&1u16.to_le_bytes()); // sectors per FAT
    b[36] = 0x80;
    b[38] = 0x29;
    b[39..43].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    b[43..54].copy_from_slice(b"CRAFTED    ");
    b[54..62].copy_from_slice(b"FAT12   ");
    b[0x1FE] = 0x55;
    b[0x1FF] = 0xAA;
    // FAT12 table
    let mut fat = vec![0u16; 300];
    fat[0] = 0xFF8;
    fat[1] = 0xFFF;
    // file 1: clusters 2,3 (1000 bytes)
    fat[2] = 3;
    fat[3] = 0xFFF;
    // file 2 ("Long Name.txt"): cluster 4
    fat[4] = 0xFFF;
    // broken file: cluster 5 -> 0 (free) => data error
    fat[5] = 0;
    // noname: cluster 6
    fat[6] = 0xFFF;
    // badsum: cluster 7
    fat[7] = 0xFFF;
    let mut fat_bytes = vec![0u8; SEC];
    for (j, &v) in fat.iter().enumerate().take(SEC * 2 / 3) {
        let off = j * 3 / 2;
        if j & 1 == 0 {
            fat_bytes[off] = v as u8;
            fat_bytes[off + 1] = (fat_bytes[off + 1] & 0xF0) | ((v >> 8) as u8 & 0xF);
        } else {
            fat_bytes[off] = (fat_bytes[off] & 0x0F) | (((v & 0xF) as u8) << 4);
            fat_bytes[off + 1] = (v >> 4) as u8;
        }
    }
    for k in 0..3 {
        img[SEC * (1 + k)..SEC * (2 + k)].copy_from_slice(&fat_bytes);
    }
    let root_off = SEC * 4;
    let data_off = SEC * 5;
    let cluster_off = |c: usize| data_off + (c - 2) * SEC;
    let dos_time: u32 = (44 << 25) | (5 << 21) | (6 << 16) | (7 << 11) | (8 << 5) | 5;
    let entry = |name: &[u8; 11], attrib: u8, cluster: u16, size: u32| {
        let mut e = [0u8; 32];
        e[..11].copy_from_slice(name);
        e[11] = attrib;
        e[13] = 57;
        e[14..18].copy_from_slice(&dos_time.to_le_bytes());
        e[18..20].copy_from_slice(&((dos_time >> 16) as u16).to_le_bytes());
        e[22..26].copy_from_slice(&dos_time.to_le_bytes());
        e[26..28].copy_from_slice(&cluster.to_le_bytes());
        e[28..32].copy_from_slice(&size.to_le_bytes());
        e
    };
    let lfn_checksum = |name: &[u8; 11]| {
        let mut sum: u8 = 0;
        for &c in name {
            sum = (sum << 7).wrapping_add(sum >> 1).wrapping_add(c);
        }
        sum
    };
    let lfn = |ord: u8, chars: &[u16], sum: u8| {
        let mut e = [0u8; 32];
        e[0] = ord;
        e[11] = 0x0F;
        e[13] = sum;
        let mut w = [0xFFFFu16; 13];
        for (i, &c) in chars.iter().enumerate() {
            w[i] = c;
        }
        if chars.len() < 13 {
            w[chars.len()] = 0;
        }
        for k in 0..5 {
            e[1 + k * 2..3 + k * 2].copy_from_slice(&w[k].to_le_bytes());
        }
        for k in 0..6 {
            e[14 + k * 2..16 + k * 2].copy_from_slice(&w[5 + k].to_le_bytes());
        }
        for k in 0..2 {
            e[28 + k * 2..30 + k * 2].copy_from_slice(&w[11 + k].to_le_bytes());
        }
        e
    };
    let mut entries: Vec<[u8; 32]> = Vec::new();
    entries.push(entry(b"FILE1   BIN", 0x20, 2, 1000));
    entries.push(entry(b"CRAFTED    ", 0x08, 0, 0)); // volume label
    let ln: Vec<u16> = "Long Name.txt".encode_utf16().collect();
    let short = *b"LONGNA~1TXT";
    entries.push(lfn(0x41, &ln, lfn_checksum(&short)));
    entries.push(entry(&short, 0x20, 4, 5));
    let mut del = entry(b"DELETED TXT", 0x20, 0, 0);
    del[0] = 0xE5;
    entries.push(del);
    entries.push(entry(b"BROKEN  BIN", 0x20, 5, 1000));
    entries.push(entry(b"           ", 0x20, 6, 3)); // NONAME
    let bad_short = *b"BADSUM  TXT";
    entries.push(lfn(0x41, &"bad checksum.txt".encode_utf16().take(12).collect::<Vec<_>>(), 0x11));
    entries.push(entry(&bad_short, 0x20, 7, 2));
    for (k, e) in entries.iter().enumerate() {
        img[root_off + k * 32..root_off + k * 32 + 32].copy_from_slice(e);
    }
    let file1 = b"0123456789".repeat(100);
    img[cluster_off(2)..cluster_off(2) + 1000].copy_from_slice(&file1);
    img[cluster_off(4)..cluster_off(4) + 5].copy_from_slice(b"hello");
    img[cluster_off(6)..cluster_off(6) + 3].copy_from_slice(b"abc");
    img[cluster_off(7)..cluster_off(7) + 2].copy_from_slice(b"zz");
    img
}

/// Throughput vs 7zz on a FAT32 image with many files (run with `--ignored --nocapture`).
#[test]
#[ignore]
fn bench_vs_7zz() {
    use std::time::Instant;
    let dir = scratch("fatbench");
    let mut files = Vec::new();
    for i in 0..3000 {
        files.push((format!("d{}/f{i}.txt", i % 30), sz_testutil::gen_data(sz_testutil::DataKind::Text, 2000 + i * 13, i as u64)));
    }
    files.push(("big.bin".to_string(), sz_testutil::gen_data(sz_testutil::DataKind::Random, 150_000_000, 3)));
    let Some(img) = make_image(dir.path(), "fb", "400m", "MS-DOS FAT32", &files) else { return };
    // Warm the page cache first so neither side measures disk reads.
    let _ = std::fs::read(&img).unwrap();
    let t = Instant::now();
    let mut h = open(&img);
    let r = test_all(h.as_mut());
    let ours = t.elapsed();
    assert!(all_ok(&r));
    let t = Instant::now();
    sz_testutil::run_7zz(&["t", "-tFAT", img.to_str().unwrap()], None);
    let theirs = t.elapsed();
    let t = Instant::now();
    let (d, _) = extract(h.as_mut(), None);
    let ours_x = t.elapsed();
    drop(d);
    eprintln!("FAT32 test: ours {ours:?} vs 7zz t {theirs:?}; ours extract-to-memory {ours_x:?}");
}
