//! VHD handler tests: images built by a test-only writer (fixed, dynamic, differencing chains);
//! `reference/7zz` is the oracle for listings and extracted bytes.

mod img_common;
use img_common::*;
use std::path::Path;
use sz_core::{InArchive, OpResult, PropId, PropValue};
use sz_formats::vhd;

fn create() -> Box<dyn InArchive> {
    (vhd::arc_info().create)()
}

/// A disk payload with an MBR signature (so the item extension is "mbr") and mixed content.
fn payload(size: usize, seed: u64) -> Vec<u8> {
    let mut d = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, size, seed);
    // one partition entry + boot signature
    d[0x1BE..0x1FE].fill(0);
    d[0x1BE + 4] = 0x0C;
    d[0x1BE + 8..0x1BE + 12].copy_from_slice(&1u32.to_le_bytes());
    d[0x1BE + 12..0x1BE + 16].copy_from_slice(&((size / 512 - 1) as u32).to_le_bytes());
    d[0x1FE] = 0x55;
    d[0x1FF] = 0xAA;
    d
}

fn checksum(p: &[u8], off: usize) -> u32 {
    let mut sum = 0u32;
    for (i, &b) in p.iter().enumerate() {
        if i < off || i >= off + 4 {
            sum = sum.wrapping_add(b as u32);
        }
    }
    !sum
}

fn footer(disk_type: u32, size: u64, id: [u8; 16], data_offset: u64) -> Vec<u8> {
    let mut f = vec![0u8; 512];
    f[..8].copy_from_slice(b"conectix");
    f[8..12].copy_from_slice(&2u32.to_be_bytes()); // features
    f[12..16].copy_from_slice(&0x10000u32.to_be_bytes());
    f[0x10..0x18].copy_from_slice(&data_offset.to_be_bytes());
    f[0x18..0x1C].copy_from_slice(&0x2E0B_1234u32.to_be_bytes()); // ctime
    f[0x1C..0x20].copy_from_slice(b"win ");
    f[0x20..0x24].copy_from_slice(&0x000A_0000u32.to_be_bytes());
    f[0x24..0x28].copy_from_slice(b"Wi2k");
    f[0x28..0x30].copy_from_slice(&size.to_be_bytes());
    f[0x30..0x38].copy_from_slice(&size.to_be_bytes());
    f[0x38..0x3C].copy_from_slice(&0x0F00_FF3Fu32.to_be_bytes());
    f[0x3C..0x40].copy_from_slice(&disk_type.to_be_bytes());
    f[0x44..0x54].copy_from_slice(&id);
    let c = checksum(&f, 0x40);
    f[0x40..0x44].copy_from_slice(&c.to_be_bytes());
    f
}

fn fixed_vhd(data: &[u8], id: [u8; 16]) -> Vec<u8> {
    let mut v = data.to_vec();
    v.extend(footer(2, data.len() as u64, id, u64::MAX));
    v
}

/// Block contents for the dynamic writer: `None` = unused BAT entry; otherwise per-sector
/// presence bits (all true for a dynamic disk).
struct DynSpec<'a> {
    size: u64,
    block_log: u32,
    data: &'a [u8],
    blocks: Vec<Option<Vec<bool>>>,
    id: [u8; 16],
    /// (parent id, parent name (absolute), relative locator)
    parent: Option<([u8; 16], String, String)>,
}

fn dynamic_vhd(s: &DynSpec) -> Vec<u8> {
    let block = 1usize << s.block_log;
    let num_blocks = s.size.div_ceil(block as u64) as usize;
    assert_eq!(s.blocks.len(), num_blocks);
    let disk_type = if s.parent.is_some() { 4 } else { 3 };
    let foot = footer(disk_type, s.size, s.id, 512);
    let mut f = foot.clone();
    // dynamic header at 512
    let mut d = vec![0u8; 1024];
    d[..8].copy_from_slice(b"cxsparse");
    d[8..16].copy_from_slice(&u64::MAX.to_be_bytes());
    let bat_off = 1536u64;
    let bat_bytes = (num_blocks * 4).div_ceil(512) * 512;
    d[0x10..0x18].copy_from_slice(&bat_off.to_be_bytes());
    d[0x18..0x1C].copy_from_slice(&0x10000u32.to_be_bytes());
    d[0x1C..0x20].copy_from_slice(&(num_blocks as u32).to_be_bytes());
    d[0x20..0x24].copy_from_slice(&(block as u32).to_be_bytes());
    let mut loc_data: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut extra_start = bat_off as usize + bat_bytes;
    if let Some((pid, pname, rel)) = &s.parent {
        d[0x28..0x38].copy_from_slice(pid);
        for (i, u) in pname.encode_utf16().enumerate() {
            d[0x40 + i * 2..0x42 + i * 2].copy_from_slice(&u.to_be_bytes());
        }
        let rel16: Vec<u8> = rel.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let e = 0x240;
        d[e..e + 4].copy_from_slice(b"W2ru");
        d[e + 4..e + 8].copy_from_slice(&512u32.to_be_bytes());
        d[e + 8..e + 12].copy_from_slice(&(rel16.len() as u32).to_be_bytes());
        d[e + 16..e + 24].copy_from_slice(&(extra_start as u64).to_be_bytes());
        loc_data.push((extra_start, rel16));
        extra_start += 512;
    }
    let c = checksum(&d, 0x24);
    d[0x24..0x28].copy_from_slice(&c.to_be_bytes());
    f.extend_from_slice(&d);
    f.resize(extra_start, 0);
    for (o, b) in &loc_data {
        f[*o..*o + b.len()].copy_from_slice(b);
    }
    let bitmap_bytes = (block / 512).div_ceil(8).div_ceil(512) * 512;
    let mut bat = vec![0xFFu8; bat_bytes];
    for (bi, b) in s.blocks.iter().enumerate() {
        let Some(present) = b else { continue };
        let sect = f.len() / 512;
        bat[bi * 4..bi * 4 + 4].copy_from_slice(&(sect as u32).to_be_bytes());
        let mut bm = vec![0u8; bitmap_bytes];
        let start = bi * block;
        let mut blk = vec![0u8; block];
        for (si, &p) in present.iter().enumerate() {
            if p {
                bm[si >> 3] |= 0x80 >> (si & 7);
                let a = start + si * 512;
                if a < s.data.len() {
                    let e = (a + 512).min(s.data.len());
                    blk[si * 512..si * 512 + (e - a)].copy_from_slice(&s.data[a..e]);
                }
            }
        }
        f.extend_from_slice(&bm);
        f.extend_from_slice(&blk);
    }
    f[bat_off as usize..bat_off as usize + bat_bytes].copy_from_slice(&bat);
    f.extend_from_slice(&foot);
    f
}

fn all_present(block_log: u32) -> Option<Vec<bool>> {
    Some(vec![true; (1usize << block_log) / 512])
}

/// Like `compare_listing`, but 7zz may exit with an error code (archives with an Error property).
fn compare_listing_err(h: &dyn InArchive, arc: &Path) -> Slt {
    let (_ok, out) = sz_testutil::try_7zz(&["l", "-slt", "-tVHD", arc.to_str().unwrap()], None);
    let slt = parse_slt(&out);
    assert_eq!(slt.items.len(), 1, "{out}");
    for &id in h.item_prop_ids() {
        let ours = prop_to_string(id, &h.item_property(0, id).unwrap());
        assert_eq!(ours, slt.items[0].get(id.name()).cloned().unwrap_or_default(), "{}", id.name());
    }
    for &id in h.archive_prop_ids() {
        let ours = prop_to_string(id, &h.archive_property(id).unwrap());
        assert_eq!(ours, slt.arc.get(id.name()).cloned().unwrap_or_default(), "{}", id.name());
    }
    slt
}

fn check_with_7zz(path: &Path, expected: &[u8]) -> Box<dyn InArchive> {
    let mut h = open_path(create, path).unwrap();
    let (d, r) = extract(h.as_mut(), None);
    assert_eq!(r.get(&0), Some(&OpResult::Ok));
    assert!(d[&0] == expected, "extracted data differs");
    if have_7zz() {
        compare_listing(h.as_ref(), path, "VHD", &[]);
        compare_extract(h.as_mut(), path, "VHD");
    }
    h
}

#[test]
fn fixed() {
    let dir = scratch("vhd-fixed");
    let data = payload(3 << 20, 1);
    let p = dir.path().join("fixed.vhd");
    std::fs::write(&p, fixed_vhd(&data, [7; 16])).unwrap();
    let mut h = check_with_7zz(&p, &data);
    assert_eq!(prop_str(h.as_ref(), 0, PropId::Extension).as_deref(), Some("mbr"));
    assert_eq!(h.archive_property(PropId::Method).unwrap(), PropValue::Str("Fixed".into()));
    assert_eq!(h.archive_property(PropId::HostOS).unwrap(), PropValue::Str("Windows".into()));
    assert_eq!(h.archive_property(PropId::CreatorApp).unwrap(), PropValue::Str("win 10.0".into()));
    assert_eq!(h.user_archive_props(), vec![("Parent", PropValue::Empty), ("Saved State", PropValue::Bool(false))]);
    assert_eq!(check_prop_layouts(h.as_ref(), Some(0)).0, ["Parent", "Saved State"]);
    let s = h.item_stream(0).unwrap().unwrap();
    let mut b = vec![0u8; 1000];
    s.read_exact_at(123_457, &mut b).unwrap();
    assert_eq!(&b[..], &data[123_457..124_457]);
}

fn dyn_spec(data: &[u8], block_log: u32, id: [u8; 16]) -> DynSpec<'_> {
    let block = 1usize << block_log;
    let nb = data.len().div_ceil(block);
    let blocks = (0..nb)
        .map(|i| {
            let s = &data[i * block..((i + 1) * block).min(data.len())];
            if s.iter().all(|&b| b == 0) { None } else { all_present(block_log) }
        })
        .collect();
    DynSpec { size: data.len() as u64, block_log, data, blocks, id, parent: None }
}

#[test]
fn dynamic() {
    let dir = scratch("vhd-dyn");
    let mut data = payload(5 << 20, 2);
    // a zero block (unused in BAT) and an odd tail size
    data[(1 << 20)..(2 << 20)].fill(0);
    data.truncate((5 << 20) - 512 * 3);
    let spec = dyn_spec(&data, 19, [9; 16]);
    assert!(spec.blocks.iter().any(|b| b.is_none()));
    let p = dir.path().join("dyn.vhd");
    std::fs::write(&p, dynamic_vhd(&spec)).unwrap();
    let mut h = check_with_7zz(&p, &data);
    assert_eq!(h.archive_property(PropId::Method).unwrap(), PropValue::Str("Dynamic".into()));
    assert_eq!(h.archive_property(PropId::ClusterSize).unwrap(), PropValue::U32(1 << 19));
    // random access through the item stream
    let s = h.item_stream(0).unwrap().unwrap();
    let mut rng = sz_testutil::Rng::new(5);
    for _ in 0..200 {
        let pos = rng.below(data.len() as u64) as usize;
        let len = (rng.below(70_000) as usize).min(data.len() - pos);
        let mut b = vec![0u8; len];
        s.read_exact_at(pos as u64, &mut b).unwrap();
        assert!(b[..] == data[pos..pos + len], "at {pos} len {len}");
    }
}

#[test]
fn differencing_chain() {
    let dir = scratch("vhd-diff");
    let base = payload(4 << 20, 3);
    let pid = [0x11; 16];
    let parent = dyn_spec(&base, 19, pid);
    std::fs::write(dir.path().join("parent.vhd"), dynamic_vhd(&parent)).unwrap();

    // child: block 0 fully new, block 1 partially new, block 2 unused, rest unused
    let mut child_data = base.clone();
    let block = 1usize << 19;
    let mut blocks: Vec<Option<Vec<bool>>> = vec![None; base.len() / block];
    let newd = sz_testutil::gen_data(sz_testutil::DataKind::Random, 2 * block, 99);
    child_data[512..block].copy_from_slice(&newd[512..block]); // keep the MBR sector of the parent
    let mut b0 = vec![true; block / 512];
    b0[0] = false;
    blocks[0] = Some(b0);
    let mut b1 = vec![false; block / 512];
    for (i, p) in b1.iter_mut().enumerate() {
        if i % 3 == 0 {
            *p = true;
            let a = block + i * 512;
            child_data[a..a + 512].copy_from_slice(&newd[block + i * 512..block + i * 512 + 512]);
        }
    }
    blocks[1] = Some(b1);
    let child = DynSpec {
        size: base.len() as u64,
        block_log: 19,
        data: &child_data,
        blocks,
        id: [0x22; 16],
        parent: Some((pid, "C:\\vms\\parent.vhd".into(), ".\\parent.vhd".into())),
    };
    let p = dir.path().join("child.vhd");
    std::fs::write(&p, dynamic_vhd(&child)).unwrap();
    let h = check_with_7zz(&p, &child_data);
    assert_eq!(h.archive_property(PropId::Method).unwrap(), PropValue::Str("Differencing -> Dynamic".into()));
    assert_eq!(h.archive_property(PropId::NumVolumes).unwrap(), PropValue::U32(2));
    let user = h.user_archive_props();
    assert_eq!(user.iter().map(|(n, _)| *n).collect::<Vec<_>>(), ["Parent", "Saved State"]);
    assert!(matches!(&user[0].1, PropValue::Str(s) if s.contains("parent.vhd")), "{user:?}");
    if have_7zz() {
        let slt = slt_7zz(&p, "VHD");
        assert_eq!(user[0].1.as_str(), slt.arc.get("Parent").map(String::as_str));
        assert_eq!(slt.arc.get("Saved State").map(String::as_str), Some("-"));
    }
    let hv = sz_formats::vhd::VhdHandler::new();
    drop(hv);

    // parent missing: opens with an error, extraction is unsupported (like 7-Zip)
    std::fs::remove_file(dir.path().join("parent.vhd")).unwrap();
    let mut h = open_path(create, &p).unwrap();
    let e = h.archive_property(PropId::Error).unwrap();
    assert_eq!(e, PropValue::Str("Missing volume: parent.vhd".into()));
    let (_d, r) = extract(h.as_mut(), None);
    assert_eq!(r.get(&0), Some(&OpResult::UnsupportedMethod));
    if have_7zz() {
        let slt = compare_listing_err(h.as_ref(), &p);
        assert_eq!(slt.arc.get("ERROR").map(|s| s.as_str()), Some("Missing volume: parent.vhd"));
    }
}

#[test]
fn parent_by_absolute_name() {
    // no relative locator: the parent is found by ParentName (backslashes -> '/', so give a
    // plain name).
    let dir = scratch("vhd-abs");
    let base = payload(1 << 20, 4);
    let pid = [0x33; 16];
    std::fs::write(dir.path().join("base.vhd"), fixed_vhd(&base, pid)).unwrap();
    let blocks = vec![None, None];
    let child = DynSpec {
        size: base.len() as u64,
        block_log: 19,
        data: &base,
        blocks,
        id: [0x44; 16],
        parent: Some((pid, "base.vhd".into(), "".into())),
    };
    let p = dir.path().join("c.vhd");
    std::fs::write(&p, dynamic_vhd(&child)).unwrap();
    let h = check_with_7zz(&p, &base);
    assert_eq!(h.archive_property(PropId::Method).unwrap(), PropValue::Str("Differencing -> Fixed".into()));
}

#[test]
fn wrong_parent_id_and_garbage() {
    let dir = scratch("vhd-bad");
    let base = payload(1 << 20, 5);
    std::fs::write(dir.path().join("base.vhd"), fixed_vhd(&base, [1; 16])).unwrap();
    let child = DynSpec {
        size: base.len() as u64,
        block_log: 19,
        data: &base,
        blocks: vec![None, None],
        id: [2; 16],
        parent: Some(([3; 16], "base.vhd".into(), "base.vhd".into())),
    };
    let p = dir.path().join("c.vhd");
    std::fs::write(&p, dynamic_vhd(&child)).unwrap();
    let h = open_path(create, &p).unwrap();
    assert_eq!(h.archive_property(PropId::Error).unwrap(), PropValue::Str("Different ID in parent volume: base.vhd".into()));
    if have_7zz() {
        let slt = compare_listing_err(h.as_ref(), &p);
        assert_eq!(slt.arc.get("ERROR").map(|s| s.as_str()), Some("Different ID in parent volume: base.vhd"));
    }
    assert!(open_mem(create, vec![0u8; 4096]).is_err());
    assert!(open_mem(create, b"conectix".to_vec()).is_err());
    // damaged checksum in footer
    let mut v = fixed_vhd(&base, [1; 16]);
    let n = v.len();
    v[n - 512 + 0x30] ^= 1;
    assert!(open_mem(create, v).is_err());
}

#[test]
fn corrupt_unused_sector_nonzero() {
    // dynamic disk without parent, bitmap bit 0 but data non-zero -> data error (as 7-Zip)
    let dir = scratch("vhd-bm");
    let data = payload(1 << 19, 6);
    let mut bits = vec![true; 1024];
    bits[5] = false;
    let spec = DynSpec { size: data.len() as u64, block_log: 19, data: &data, blocks: vec![Some(bits)], id: [5; 16], parent: None };
    let mut img = dynamic_vhd(&spec);
    // put non-zero data in sector 5 of the block (block starts after footer+dyn+bat+bitmap)
    let blk_start = 512 + 1024 + 512 + 512;
    img[blk_start + 5 * 512] = 0xAB;
    let p = dir.path().join("bm.vhd");
    std::fs::write(&p, &img).unwrap();
    let mut h = open_path(create, &p).unwrap();
    let (_d, r) = extract(h.as_mut(), None);
    assert_eq!(r.get(&0), Some(&OpResult::DataError));
    if have_7zz() {
        let (ok, out) = sz_testutil::try_7zz(&["t", "-tVHD", p.to_str().unwrap()], None);
        assert!(!ok && out.contains("Data Error"), "{out}");
    }
}

/// Benchmark: `cargo test --release --test vhd_read -- --ignored --nocapture`.
#[test]
#[ignore]
fn bench_dynamic_256m() {
    let dir = scratch("vhd-bench");
    let data = sz_testutil::gen_data(sz_testutil::DataKind::Random, 256 << 20, 1);
    let spec = dyn_spec(&data, 21, [1; 16]);
    let p = dir.path().join("b.vhd");
    std::fs::write(&p, dynamic_vhd(&spec)).unwrap();
    let mut h = open_path(create, &p).unwrap();
    let t = std::time::Instant::now();
    let r = test_all(h.as_mut());
    println!("ours: test {:?} {:?}", t.elapsed(), r);
    if have_7zz() {
        let t = std::time::Instant::now();
        sz_testutil::run_7zz(&["t", "-tVHD", p.to_str().unwrap()], None);
        println!("7zz t: {:?}", t.elapsed());
    }
}

#[path = "dfvfs_common/mod.rs"]
mod dfvfs;

/// Real-world images from dfVFS (tests/fixtures/vhd/README.md): a qemu dynamic disk, a Windows
/// differencing disk with its fixed parent (found by the relative parent name), and a qemu
/// image with a bad footer checksum that 7-Zip refuses to open as VHD.
#[test]
fn dfvfs_images_match_7zz() {
    let dir = scratch("vhd-dfvfs");
    let ext2 = dfvfs::unpack("vhd", "ext2.vhd", dir.path());
    let h = dfvfs::check_against_7zz(create, &ext2, "VHD", &[]);
    assert_eq!(h.item_property(0, PropId::Size).unwrap(), PropValue::U64(4212736));
    assert_eq!(prop_str(h.as_ref(), 0, PropId::Path), None);

    dfvfs::unpack("vhd", "ntfs-parent.vhd", dir.path());
    let diff = dfvfs::unpack("vhd", "ntfs-differential.vhd", dir.path());
    let h = dfvfs::check_against_7zz(create, &diff, "VHD", &[]);
    assert_eq!(h.archive_property(PropId::NumVolumes).unwrap(), PropValue::U32(2));
    let parent = h.user_archive_props().into_iter().find(|(n, _)| *n == "Parent").unwrap().1;
    assert!(parent.as_str().unwrap().starts_with("ntfs-parent.vhd ("), "{parent:?}");
    // without the parent the differencing image opens, but its data can't be read
    let alone = scratch("vhd-dfvfs-alone");
    let diff2 = alone.path().join("ntfs-differential.vhd");
    std::fs::copy(&diff, &diff2).unwrap();
    let mut h = open_path(create, &diff2).unwrap();
    let r = test_all(h.as_mut());
    assert!(!all_ok(&r), "{r:?}");
    if have_7zz() {
        let (ok, _) = sz_testutil::try_7zz(&["t", "-tVHD", diff2.to_str().unwrap()], None);
        assert!(!ok);
    }

    // image.vhd: the footer checksum (0xFFFFF683) doesn't match its bytes (0xFFFFEF25), so
    // CFooter::Parse fails and 7-Zip doesn't open it as VHD
    let img = dfvfs::unpack("vhd", "image.vhd", dir.path());
    assert!(open_path(create, &img).is_err());
    if have_7zz() {
        let (ok, out) = sz_testutil::try_7zz(&["l", "-tVHD", img.to_str().unwrap()], None);
        assert!(!ok && out.contains("Cannot open the file as [VHD] archive"), "{out}");
    }
}
