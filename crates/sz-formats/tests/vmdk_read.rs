//! VMDK handler tests: images built by a test-only writer (monolithicSparse, streamOptimized
//! with zlib grains, descriptor file with FLAT / ZERO / SPARSE extents); `reference/7zz` is the
//! oracle.

mod img_common;
use img_common::*;
use std::path::Path;
use sz_core::{Encoder, OpResult, PropId, PropValue};
use sz_formats::vmdk;

const SECTOR: usize = 512;
const GRAIN_SECTORS: u64 = 128; // 64 KiB grains
const GRAIN: usize = GRAIN_SECTORS as usize * SECTOR;

fn put16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

#[allow(clippy::too_many_arguments)]
fn header(flags: u32, version: u32, capacity: u64, desc_off: u64, desc_size: u64, gd_off: u64, overhead: u64, algo: u16) -> Vec<u8> {
    let mut h = vec![0u8; SECTOR];
    h[..4].copy_from_slice(b"KDMV");
    put32(&mut h, 4, version);
    put32(&mut h, 8, flags);
    put64(&mut h, 0x0C, capacity);
    put64(&mut h, 0x14, GRAIN_SECTORS);
    put64(&mut h, 0x1C, desc_off);
    put64(&mut h, 0x24, desc_size);
    put32(&mut h, 0x2C, 512);
    put64(&mut h, 0x38, gd_off);
    put64(&mut h, 0x40, overhead);
    h[0x49..0x4D].copy_from_slice(b"\n \r\n");
    put16(&mut h, 0x4D, algo);
    h
}

fn descriptor(create_type: &str, cid: &str, extents: &str) -> String {
    format!(
        "# Disk DescriptorFile\nversion=1\nencoding=\"UTF-8\"\nCID={cid}\nparentCID=ffffffff\ncreateType=\"{create_type}\"\n\n# Extent description\n{extents}\n\n# The Disk Data Base\n#DDB\n\nddb.virtualHWVersion = \"4\"\nddb.adapterType = \"ide\"\n"
    )
}

/// `grains[i] = Some(data)` (GRAIN bytes) or None (unallocated).
fn build_sparse(grains: &[Option<Vec<u8>>], desc: Option<&str>) -> Vec<u8> {
    let capacity = grains.len() as u64 * GRAIN_SECTORS;
    let num_gde = capacity.div_ceil(GRAIN_SECTORS * 512);
    assert_eq!(num_gde, 1);
    let desc_sectors = if desc.is_some() { 20u64 } else { 0 };
    let gd = 1 + desc_sectors;
    let gt = gd + 1;
    let overhead = 128u64;
    let mut f = header(1 | 2, 1, capacity, if desc.is_some() { 1 } else { 0 }, desc_sectors, gd, overhead, 0);
    f.resize(overhead as usize * SECTOR, 0);
    if let Some(d) = desc {
        f[SECTOR..SECTOR + d.len()].copy_from_slice(d.as_bytes());
    }
    put32(&mut f, gd as usize * SECTOR, gt as u32);
    let mut next = overhead;
    for (i, g) in grains.iter().enumerate() {
        if let Some(d) = g {
            put32(&mut f, gt as usize * SECTOR + i * 4, next as u32);
            f.extend_from_slice(d);
            next += GRAIN_SECTORS;
        }
    }
    f
}

fn zlib(d: &[u8]) -> Vec<u8> {
    let mut e = sz_deflate::ZlibEncoder::new();
    let mut out = Vec::new();
    e.encode(&mut &d[..], &mut out, Some(d.len() as u64), None).unwrap();
    out
}

fn pad(f: &mut Vec<u8>) {
    let n = f.len().div_ceil(SECTOR) * SECTOR;
    f.resize(n, 0);
}

fn marker(num_sectors: u64, ty: u32) -> Vec<u8> {
    let mut m = vec![0u8; SECTOR];
    put64(&mut m, 0, num_sectors);
    put32(&mut m, 12, ty);
    m
}

fn build_stream_optimized(grains: &[Option<Vec<u8>>], desc: &str) -> Vec<u8> {
    let capacity = grains.len() as u64 * GRAIN_SECTORS;
    let flags = 1 | (1 << 16) | (1 << 17);
    let overhead = 128u64;
    let mut f = header(flags, 3, capacity, 1, 2, u64::MAX, overhead, 1);
    f.resize(overhead as usize * SECTOR, 0);
    f[SECTOR..SECTOR + desc.len()].copy_from_slice(desc.as_bytes());
    let mut gt = vec![0u8; 512 * 4];
    for (i, g) in grains.iter().enumerate() {
        if let Some(d) = g {
            let sector = f.len() / SECTOR;
            put32(&mut gt, i * 4, sector as u32);
            let z = zlib(d);
            let mut gh = vec![0u8; 12];
            put64(&mut gh, 0, i as u64 * GRAIN_SECTORS);
            put32(&mut gh, 8, z.len() as u32);
            f.extend_from_slice(&gh);
            f.extend_from_slice(&z);
            pad(&mut f);
        }
    }
    f.extend_from_slice(&marker(4, 1));
    let gt_sector = f.len() / SECTOR;
    f.extend_from_slice(&gt);
    f.extend_from_slice(&marker(1, 2));
    let gd_sector = f.len() / SECTOR;
    let mut gd = vec![0u8; SECTOR];
    put32(&mut gd, 0, gt_sector as u32);
    f.extend_from_slice(&gd);
    f.extend_from_slice(&marker(1, 3));
    f.extend_from_slice(&header(flags, 3, capacity, 1, 2, gd_sector as u64, overhead, 1));
    f.extend_from_slice(&marker(0, 0));
    f
}

fn rnd(n: usize, seed: u64) -> Vec<u8> {
    sz_testutil::gen_data(sz_testutil::DataKind::Mixed, n, seed)
}

fn sample_grains() -> (Vec<Option<Vec<u8>>>, Vec<u8>) {
    let mut g0 = rnd(GRAIN, 1);
    g0[510] = 0x55;
    g0[511] = 0xAA;
    let grains = vec![Some(g0), None, Some(rnd(GRAIN, 2)), Some(vec![0x11; GRAIN]), None, Some(rnd(GRAIN, 3)), None, None];
    let mut expect = Vec::new();
    for g in &grains {
        match g {
            Some(d) => expect.extend_from_slice(d),
            None => expect.resize(expect.len() + GRAIN, 0),
        }
    }
    (grains, expect)
}

/// Like `img_common::compare_listing`, but `7zz l -slt` prints no `Path` for items without
/// kpidPath (single-item image handlers), so the path is only checked when present.
fn compare_listing_img(h: &dyn sz_core::InArchive, arc: &Path, ty: &str, skip: &[&str]) -> Slt {
    let slt = slt_7zz(arc, ty);
    assert_eq!(slt.items.len(), h.num_items() as usize, "item count; 7zz: {:#?}", slt.items);
    for (i, b) in slt.items.iter().enumerate() {
        let i = i as u32;
        if let Some(p) = b.get("Path") {
            assert_eq!(p, &ui_path(h, i, arc), "path of item {i}");
        }
        for &id in h.item_prop_ids() {
            let name = id.name();
            if id == PropId::Path || skip.contains(&name) {
                continue;
            }
            let ours = prop_to_string(id, &h.item_property(i, id).unwrap());
            assert_eq!(ours, b.get(name).cloned().unwrap_or_default(), "item {i} property {name}");
        }
    }
    for &id in h.archive_prop_ids() {
        let name = id.name();
        if skip.contains(&name) {
            continue;
        }
        let ours = prop_to_string(id, &h.archive_property(id).unwrap());
        assert_eq!(ours, slt.arc.get(name).cloned().unwrap_or_default(), "archive property {name}");
    }
    slt
}

fn check_vs_7zz(path: &Path) {
    if let Ok(k) = std::env::var("SZ_KEEP_FIXTURES") {
        let _ = std::fs::copy(path, Path::new(&k).join(path.file_name().unwrap()));
    }
    if !have_7zz() {
        return;
    }
    let mut h = open_path(vmdk::arc_info().create, path).unwrap();
    let slt = compare_listing_img(h.as_ref(), path, "VMDK", &["Comment"]);
    let ours = h.archive_property(PropId::Comment).unwrap();
    let ours = ours.as_str().unwrap_or("").trim_end_matches('\n').to_string();
    assert_eq!(ours, slt.arc.get("Comment").cloned().unwrap_or_default(), "Comment");
    compare_extract(h.as_mut(), path, "VMDK");
}

#[test]
fn monolithic_sparse() {
    let dir = scratch("vmdk");
    let (grains, expect) = sample_grains();
    let desc = descriptor("monolithicSparse", "fffffffe", &format!("RW {} SPARSE \"sparse.vmdk\"", grains.len() as u64 * GRAIN_SECTORS));
    let path = dir.path().join("sparse.vmdk");
    std::fs::write(&path, build_sparse(&grains, Some(&desc))).unwrap();
    let mut h = open_path(vmdk::arc_info().create, &path).unwrap();
    assert_eq!(h.item_property(0, PropId::Size).unwrap(), PropValue::U64(expect.len() as u64));
    assert_eq!(prop_str(h.as_ref(), 0, PropId::Extension).as_deref(), Some("mbr"));
    assert_eq!(h.archive_property(PropId::Method).unwrap(), PropValue::Str("\"monolithicSparse\"".into()));
    assert_eq!(h.archive_property(PropId::Id).unwrap(), PropValue::Str("fffffffe".into()));
    let (data, res) = extract(h.as_mut(), None);
    assert_eq!(res.get(&0), Some(&OpResult::Ok));
    assert!(data[&0] == expect);
    check_vs_7zz(&path);
}

#[test]
fn stream_optimized() {
    let dir = scratch("vmdk");
    let (grains, expect) = sample_grains();
    let desc = descriptor("streamOptimized", "12345678", &format!("RW {} SPARSE \"so.vmdk\"", grains.len() as u64 * GRAIN_SECTORS));
    let img = build_stream_optimized(&grains, &desc);
    let path = dir.path().join("so.vmdk");
    std::fs::write(&path, &img).unwrap();
    let mut h = open_path(vmdk::arc_info().create, &path).unwrap();
    assert_eq!(h.archive_property(PropId::Method).unwrap(), PropValue::Str("\"streamOptimized\" zlib Marker".into()));
    assert_eq!(h.archive_property(PropId::PhySize).unwrap(), PropValue::U64(img.len() as u64));
    let (data, res) = extract(h.as_mut(), None);
    assert_eq!(res.get(&0), Some(&OpResult::Ok));
    assert!(data[&0] == expect);
    // random access through the item stream (exercises the grain cache)
    let s = h.item_stream(0).unwrap().unwrap();
    let mut b = vec![0u8; 5000];
    s.read_exact_at(2 * GRAIN as u64 + 100, &mut b).unwrap();
    assert_eq!(b[..], expect[2 * GRAIN + 100..2 * GRAIN + 5100]);
    check_vs_7zz(&path);

    // corrupt one compressed grain -> data error
    let mut bad = img.clone();
    let pos = 128 * SECTOR + 12 + 40;
    bad[pos] ^= 0xFF;
    let mut h = open_mem(vmdk::arc_info().create, bad).unwrap();
    let r = test_all(h.as_mut());
    assert_eq!(r.get(&0), Some(&OpResult::DataError));
}

#[test]
fn descriptor_multi_extent() {
    let dir = scratch("vmdk");
    let flat = rnd(8 * SECTOR * 16, 7);
    std::fs::write(dir.path().join("disk-flat.bin"), {
        let mut v = vec![0xEEu8; 4 * SECTOR];
        v.extend_from_slice(&flat);
        v
    })
    .unwrap();
    let (grains, sparse_expect) = sample_grains();
    std::fs::write(dir.path().join("disk-s001.vmdk"), build_sparse(&grains, None)).unwrap();
    let extents = format!(
        "RW {} FLAT \"disk-flat.bin\" 4\nRW {} SPARSE \"disk-s001.vmdk\"",
        flat.len() / SECTOR,
        grains.len() as u64 * GRAIN_SECTORS
    );
    let desc = descriptor("twoGbMaxExtentSparse", "abcdef01", &extents);
    let path = dir.path().join("disk.vmdk");
    std::fs::write(&path, &desc).unwrap();
    let mut expect = flat.clone();
    expect.extend_from_slice(&sparse_expect);
    if let Ok(k) = std::env::var("SZ_KEEP_FIXTURES") {
        for n in ["disk.vmdk", "disk-flat.bin", "disk-s001.vmdk"] {
            let _ = std::fs::copy(dir.path().join(n), Path::new(&k).join(n));
        }
    }
    let mut h = open_path(vmdk::arc_info().create, &path).unwrap();
    assert_eq!(h.archive_property(PropId::NumVolumes).unwrap(), PropValue::U32(2));
    let (data, res) = extract(h.as_mut(), None);
    assert_eq!(res.get(&0), Some(&OpResult::Ok));
    assert!(data[&0] == expect);
    check_vs_7zz(&path);

    // A ZERO extent: 7-Zip's Read() returns S_FALSE for extents without a stream, so
    // extraction reports a data error (faithfully reproduced).
    let extents0 = format!("RW {} FLAT \"disk-flat.bin\" 4\nRW 64 ZERO", flat.len() / SECTOR);
    let path0 = dir.path().join("zero.vmdk");
    std::fs::write(&path0, descriptor("monolithicFlat", "abcdef02", &extents0)).unwrap();
    let mut h = open_path(vmdk::arc_info().create, &path0).unwrap();
    assert_eq!(h.item_property(0, PropId::Size).unwrap(), PropValue::U64((flat.len() + 64 * SECTOR) as u64));
    assert_eq!(test_all(h.as_mut()).get(&0), Some(&OpResult::DataError));
    if have_7zz() {
        let (ok, out) = sz_testutil::try_7zz(&["t", "-tVMDK", path0.to_str().unwrap()], None);
        assert!(!ok && out.contains("Data Error"), "{out}");
    }

    // missing extent file
    std::fs::remove_file(dir.path().join("disk-s001.vmdk")).unwrap();
    let mut h = open_path(vmdk::arc_info().create, &path).unwrap();
    assert_eq!(h.archive_property(PropId::Error).unwrap(), PropValue::Str("Missing volume : disk-s001.vmdk".into()));
    assert_eq!(test_all(h.as_mut()).get(&0), Some(&OpResult::DataError));
    if have_7zz() {
        let (ok, out) = sz_testutil::try_7zz(&["t", "-tVMDK", path.to_str().unwrap()], None);
        assert!(!ok && out.contains("Data Error"), "{out}");
        let (_, out) = sz_testutil::try_7zz(&["l", "-slt", "-tVMDK", path.to_str().unwrap()], None);
        let slt = parse_slt(&out);
        assert_eq!(slt.arc.get("ERROR").map(|s| s.as_str()), Some("Missing volume : disk-s001.vmdk"));
    }

    // truncated FLAT extent: S_OK with 0 bytes and the "unavailable" flag
    std::fs::write(dir.path().join("disk-flat.bin"), vec![0u8; 4 * SECTOR + 1000]).unwrap();
    let mut h = open_path(vmdk::arc_info().create, &path0).unwrap();
    assert_eq!(test_all(h.as_mut()).get(&0), Some(&OpResult::Unavailable));
    if have_7zz() {
        let (ok, out) = sz_testutil::try_7zz(&["t", "-tVMDK", path0.to_str().unwrap()], None);
        assert!(!ok && out.contains("Unavailable data"), "{out}");
    }
}

#[test]
fn not_vmdk() {
    assert!(open_mem(vmdk::arc_info().create, b"KDMV".to_vec()).is_err());
    assert!(open_mem(vmdk::arc_info().create, vec![0u8; 4096]).is_err());
}

/// Throughput vs reference 7zz (`cargo test --release --test vmdk_read -- --ignored --nocapture`).
#[test]
#[ignore]
fn bench_vs_7zz() {
    if !have_7zz() {
        return;
    }
    let dir = scratch("vmdk-bench");
    let n = 4096; // 256 MiB
    let grains: Vec<Option<Vec<u8>>> = (0..n).map(|i| Some(sz_testutil::gen_data(sz_testutil::DataKind::Text, GRAIN, i as u64))).collect();
    for (name, img) in [("so.vmdk", build_stream_optimized_big(&grains)), ("sp.vmdk", build_sparse_big(&grains))] {
        let path = dir.path().join(name);
        std::fs::write(&path, &img).unwrap();
        let t = std::time::Instant::now();
        let mut h = open_path(vmdk::arc_info().create, &path).unwrap();
        assert!(all_ok(&test_all(h.as_mut())));
        let ours = t.elapsed();
        let t = std::time::Instant::now();
        sz_testutil::run_7zz(&["t", "-tVMDK", path.to_str().unwrap()], None);
        let theirs = t.elapsed();
        eprintln!("{name}: {} MiB: ours {ours:?}, 7zz {theirs:?}", (n * GRAIN) >> 20);
    }
}

fn build_stream_optimized_big(grains: &[Option<Vec<u8>>]) -> Vec<u8> {
    // multiple grain tables: reuse the small writer per 512-grain group is not possible, so
    // build it here.
    let capacity = grains.len() as u64 * GRAIN_SECTORS;
    let flags = 1 | (1 << 16) | (1 << 17);
    let overhead = 128u64;
    let mut f = header(flags, 3, capacity, 0, 0, u64::MAX, overhead, 1);
    f.resize(overhead as usize * SECTOR, 0);
    let mut gts = vec![vec![0u8; 512 * 4]; grains.len().div_ceil(512)];
    for (i, g) in grains.iter().enumerate() {
        if let Some(d) = g {
            let sector = f.len() / SECTOR;
            put32(&mut gts[i / 512], (i % 512) * 4, sector as u32);
            let z = zlib(d);
            let mut gh = vec![0u8; 12];
            put64(&mut gh, 0, i as u64 * GRAIN_SECTORS);
            put32(&mut gh, 8, z.len() as u32);
            f.extend_from_slice(&gh);
            f.extend_from_slice(&z);
            pad(&mut f);
        }
    }
    let mut gd = vec![0u8; (gts.len() * 4).div_ceil(SECTOR) * SECTOR];
    for (k, gt) in gts.iter().enumerate() {
        f.extend_from_slice(&marker(4, 1));
        put32(&mut gd, k * 4, (f.len() / SECTOR) as u32);
        f.extend_from_slice(gt);
    }
    f.extend_from_slice(&marker((gd.len() / SECTOR) as u64, 2));
    let gd_sector = f.len() / SECTOR;
    f.extend_from_slice(&gd);
    f.extend_from_slice(&marker(1, 3));
    f.extend_from_slice(&header(flags, 3, capacity, 0, 0, gd_sector as u64, overhead, 1));
    f.extend_from_slice(&marker(0, 0));
    f
}

fn build_sparse_big(grains: &[Option<Vec<u8>>]) -> Vec<u8> {
    let capacity = grains.len() as u64 * GRAIN_SECTORS;
    let num_gt = grains.len().div_ceil(512);
    let gd = 1u64;
    let gd_sectors = (num_gt * 4).div_ceil(SECTOR) as u64;
    let gt0 = gd + gd_sectors;
    let overhead = (gt0 + num_gt as u64 * 4).div_ceil(GRAIN_SECTORS) * GRAIN_SECTORS;
    let mut f = header(1, 1, capacity, 0, 0, gd, overhead, 0);
    f.resize(overhead as usize * SECTOR, 0);
    for k in 0..num_gt {
        put32(&mut f, gd as usize * SECTOR + k * 4, (gt0 + k as u64 * 4) as u32);
    }
    let mut next = overhead;
    for (i, g) in grains.iter().enumerate() {
        if let Some(d) = g {
            put32(&mut f, gt0 as usize * SECTOR + i * 4, next as u32);
            f.extend_from_slice(d);
            next += GRAIN_SECTORS;
        }
    }
    f
}
