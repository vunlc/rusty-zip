//! VHDX handler tests: images built by a test-only writer, `reference/7zz` as the oracle.

mod img_common;
use img_common::*;
use std::path::Path;
use sz_core::{OpResult, PropId, PropValue};
use sz_formats::vhdx;

const MB: usize = 1 << 20;

fn crc32c(d: &[u8]) -> u32 {
    vhdx::crc32c(d)
}

fn put16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}
fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

const BAT_GUID: [u8; 16] = [0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42, 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08];
const META_GUID: [u8; 16] = [0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B, 0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E];
const FILE_PARAMETERS: [u8; 16] = [0x37, 0x67, 0xa1, 0xca, 0x36, 0xfa, 0x43, 0x4d, 0xb3, 0xb6, 0x33, 0xf0, 0xaa, 0x44, 0xe7, 0x6b];
const VIRTUAL_DISK_SIZE: [u8; 16] = [0x24, 0x42, 0xa5, 0x2f, 0x1b, 0xcd, 0x76, 0x48, 0xb2, 0x11, 0x5d, 0xbe, 0xd8, 0x3b, 0xf4, 0xb8];
const VIRTUAL_DISK_ID: [u8; 16] = [0xab, 0x12, 0xca, 0xbe, 0xe6, 0xb2, 0x23, 0x45, 0x93, 0xef, 0xc3, 0x09, 0xe0, 0x00, 0xc7, 0x46];
const LOGICAL_SECTOR_SIZE: [u8; 16] = [0x1d, 0xbf, 0x41, 0x81, 0x6f, 0xa9, 0x09, 0x47, 0xba, 0x47, 0xf2, 0x33, 0xa8, 0xfa, 0xab, 0x5f];
const PHYSICAL_SECTOR_SIZE: [u8; 16] = [0xc7, 0x48, 0xa3, 0xcd, 0x5d, 0x44, 0x71, 0x44, 0x9c, 0xc9, 0xe9, 0x88, 0x52, 0x51, 0xc5, 0x56];
const PARENT_LOCATOR: [u8; 16] = [0x2d, 0x5f, 0xd3, 0xa8, 0x0b, 0xb3, 0x4d, 0x45, 0xab, 0xf7, 0xd3, 0xd8, 0x48, 0x34, 0xab, 0x0c];

/// Block contents for the writer.
enum Blk {
    Absent,
    Full(Vec<u8>),
    /// Partially present (differencing only): data + per-sector presence.
    Partial(Vec<u8>, Vec<bool>),
}

struct Spec {
    virt_size: u64,
    block_log: u32,
    fixed: bool,
    /// (parent data-write guid, relative path)
    parent: Option<([u8; 16], String)>,
    file_write: [u8; 16],
    data_write: [u8; 16],
    disk_id: [u8; 16],
    blocks: Vec<Blk>,
}

fn guid_braced(g: &[u8; 16]) -> String {
    // inverse of ParseFromFormatedHexString
    let mut order = [0usize; 16];
    for (pos, o) in order.iter_mut().enumerate() {
        *o = if pos < 4 {
            pos ^ 3
        } else if pos < 8 {
            pos ^ 1
        } else {
            pos
        };
    }
    let h: Vec<String> = order.iter().map(|&i| format!("{:02X}", g[i])).collect();
    format!("{{{}-{}-{}-{}-{}}}", h[0..4].concat(), h[4..6].concat(), h[6..8].concat(), h[8..10].concat(), h[10..16].concat())
}

/// Writes a VHDX image (1 MiB headers area, metadata at 1 MiB, BAT at 2 MiB, data from 3 MiB).
fn build_vhdx(s: &Spec) -> Vec<u8> {
    let block = 1usize << s.block_log;
    let is_diff = s.parent.is_some();
    let chunk_ratio = 1usize << (20 + 3 + 9 - s.block_log);
    let num_blocks = s.virt_size.div_ceil(block as u64) as usize;
    let total_entries =
        if is_diff { num_blocks.div_ceil(chunk_ratio) * (chunk_ratio + 1) } else { num_blocks + (num_blocks - 1) / chunk_ratio };
    let mut f = vec![0u8; 3 * MB];
    // file identifier
    f[..8].copy_from_slice(b"vhdxfile");
    let creator = utf16("rusty-zip test");
    f[8..8 + creator.len()].copy_from_slice(&creator);
    // headers
    for (i, seq) in [(0usize, 5u64), (1, 6)] {
        let o = (1 + i) * 0x10000;
        let h = &mut f[o..o + 4096];
        h[..4].copy_from_slice(b"head");
        put64(h, 8, seq);
        h[0x10..0x20].copy_from_slice(&s.file_write);
        h[0x20..0x30].copy_from_slice(&s.data_write);
        put16(h, 0x42, 1);
        put32(h, 0x44, 0); // no log
        put64(h, 0x48, MB as u64);
        let crc = crc32c(h);
        put32(h, 4, crc);
    }
    // region table
    {
        let o = 3 * 0x10000;
        let r = &mut f[o..o + 0x10000];
        r[..4].copy_from_slice(b"regi");
        put32(r, 8, 2);
        r[0x10..0x20].copy_from_slice(&BAT_GUID);
        put64(r, 0x20, 2 * MB as u64);
        put32(r, 0x28, MB as u32);
        put32(r, 0x2C, 1);
        r[0x30..0x40].copy_from_slice(&META_GUID);
        put64(r, 0x40, MB as u64);
        put32(r, 0x48, MB as u32);
        put32(r, 0x4C, 1);
        let crc = crc32c(r);
        put32(r, 4, crc);
        let copy = r.to_vec();
        f[4 * 0x10000..5 * 0x10000].copy_from_slice(&copy);
    }
    // metadata
    {
        let m = &mut f[MB..2 * MB];
        m[..8].copy_from_slice(b"metadata");
        let mut entries: Vec<([u8; 16], Vec<u8>, u32)> = Vec::new();
        let mut fp = vec![0u8; 8];
        put32(&mut fp, 0, block as u32);
        put32(&mut fp, 4, (s.fixed as u32) | ((is_diff as u32) << 1));
        entries.push((FILE_PARAMETERS, fp, 4));
        entries.push((VIRTUAL_DISK_SIZE, s.virt_size.to_le_bytes().to_vec(), 4 | 2));
        entries.push((VIRTUAL_DISK_ID, s.disk_id.to_vec(), 4 | 2));
        entries.push((LOGICAL_SECTOR_SIZE, 512u32.to_le_bytes().to_vec(), 4 | 2));
        entries.push((PHYSICAL_SECTOR_SIZE, 4096u32.to_le_bytes().to_vec(), 4 | 2));
        if let Some((pguid, path)) = &s.parent {
            let pairs = [("parent_linkage".to_string(), guid_braced(pguid)), ("relative_path".to_string(), path.clone())];
            let mut loc = vec![0u8; 20 + pairs.len() * 12];
            loc[..16].copy_from_slice(&[0xb7, 0xef, 0x4a, 0xb0, 0x9e, 0xd1, 0x81, 0x4a, 0xb7, 0x89, 0x25, 0xb8, 0xe9, 0x44, 0x59, 0x13]);
            put16(&mut loc, 18, pairs.len() as u16);
            for (k, (key, val)) in pairs.iter().enumerate() {
                let (kb, vb) = (utf16(key), utf16(val));
                let ko = loc.len();
                loc.extend_from_slice(&kb);
                let vo = loc.len();
                loc.extend_from_slice(&vb);
                let e = 20 + k * 12;
                put32(&mut loc, e, ko as u32);
                put32(&mut loc, e + 4, vo as u32);
                put16(&mut loc, e + 8, kb.len() as u16);
                put16(&mut loc, e + 10, vb.len() as u16);
            }
            entries.push((PARENT_LOCATOR, loc, 4));
        }
        put16(m, 10, entries.len() as u16);
        let mut data_off = 0x10000usize;
        for (i, (g, d, flags)) in entries.iter().enumerate() {
            let e = 32 + 32 * i;
            m[e..e + 16].copy_from_slice(g);
            put32(m, e + 0x10, data_off as u32);
            put32(m, e + 0x14, d.len() as u32);
            put32(m, e + 0x18, *flags);
            m[data_off..data_off + d.len()].copy_from_slice(d);
            data_off += d.len().div_ceil(8) * 8;
        }
    }
    // data + BAT
    let mut bat = vec![0u64; total_entries];
    let mut bitmaps: Vec<Vec<u8>> = vec![Vec::new(); num_blocks.div_ceil(chunk_ratio)];
    for (bi, b) in s.blocks.iter().enumerate() {
        let idx = (bi / chunk_ratio) * (chunk_ratio + 1) + bi % chunk_ratio;
        let (data, state) = match b {
            Blk::Absent => continue,
            Blk::Full(d) => (d, 6u64),
            Blk::Partial(d, present) => {
                let bm = &mut bitmaps[bi / chunk_ratio];
                if bm.is_empty() {
                    bm.resize(MB, 0);
                }
                let sectors_per_block = block / 512;
                for (si, &p) in present.iter().enumerate() {
                    if p {
                        let sec = (bi % chunk_ratio) * sectors_per_block + si;
                        bm[sec / 8] |= 1 << (sec % 8);
                    }
                }
                (d, 7u64)
            }
        };
        let off = f.len();
        f.extend_from_slice(data);
        f.resize(off + block, 0);
        bat[idx] = off as u64 | state;
    }
    for (ci, bm) in bitmaps.iter().enumerate() {
        if bm.is_empty() {
            continue;
        }
        let off = f.len();
        f.extend_from_slice(bm);
        bat[ci * (chunk_ratio + 1) + chunk_ratio] = off as u64 | 6;
    }
    for (i, v) in bat.iter().enumerate() {
        put64(&mut f, 2 * MB + i * 8, *v);
    }
    f
}

fn rnd(n: usize, seed: u64) -> Vec<u8> {
    sz_testutil::gen_data(sz_testutil::DataKind::Random, n, seed)
}

fn mbr_like(n: usize, seed: u64) -> Vec<u8> {
    let mut d = rnd(n, seed);
    d[510] = 0x55;
    d[511] = 0xAA;
    d
}

fn dynamic_spec() -> (Spec, Vec<u8>) {
    let virt = 6 * MB as u64;
    let blocks = vec![Blk::Full(mbr_like(MB, 1)), Blk::Absent, Blk::Full(rnd(MB, 2)), Blk::Absent, Blk::Full(rnd(MB, 3)), Blk::Absent];
    let mut expect = vec![0u8; virt as usize];
    for (i, b) in blocks.iter().enumerate() {
        if let Blk::Full(d) = b {
            expect[i * MB..(i + 1) * MB].copy_from_slice(d);
        }
    }
    let spec = Spec {
        virt_size: virt,
        block_log: 20,
        fixed: false,
        parent: None,
        file_write: [1; 16],
        data_write: [2; 16],
        disk_id: *b"0123456789abcdef",
        blocks,
    };
    (spec, expect)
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
    let mut h = open_path(vhdx::arc_info().create, path).unwrap();
    let slt = compare_listing_img(h.as_ref(), path, "VHDX", &["Comment"]);
    let ours = h.archive_property(PropId::Comment).unwrap();
    let ours = ours.as_str().unwrap_or("").trim_end_matches('\n').to_string();
    assert_eq!(Some(&ours), slt.arc.get("Comment"), "Comment");
    compare_extract(h.as_mut(), path, "VHDX");
}

#[test]
fn dynamic_image() {
    let dir = scratch("vhdx");
    let (spec, expect) = dynamic_spec();
    let img = build_vhdx(&spec);
    let path = dir.path().join("dyn.vhdx");
    std::fs::write(&path, &img).unwrap();

    let mut h = open_path(vhdx::arc_info().create, &path).unwrap();
    assert_eq!(h.num_items(), 1);
    assert_eq!(h.item_property(0, PropId::Size).unwrap(), PropValue::U64(expect.len() as u64));
    assert_eq!(prop_str(h.as_ref(), 0, PropId::Extension).as_deref(), Some("mbr"));
    assert_eq!(prop_str(h.as_ref(), 0, PropId::Path), None);
    assert_eq!(h.archive_property(PropId::Method).unwrap(), PropValue::Str("dynamic".into()));
    assert_eq!(h.user_archive_props(), vec![("Parent", PropValue::Empty)]);
    assert_eq!(check_prop_layouts(h.as_ref(), Some(0)).0, ["Parent"]);
    let (data, res) = extract(h.as_mut(), None);
    assert_eq!(res.get(&0), Some(&OpResult::Ok));
    assert!(data[&0] == expect);
    let s = h.item_stream(0).unwrap().unwrap();
    let mut b = vec![0u8; 3000];
    s.read_exact_at(2 * MB as u64 - 1000, &mut b).unwrap();
    assert_eq!(b[..], expect[2 * MB - 1000..2 * MB + 2000]);
    check_vs_7zz(&path);
}

#[test]
fn fixed_image() {
    let dir = scratch("vhdx");
    let virt = 3 * MB;
    let blocks: Vec<Blk> = (0..3).map(|i| Blk::Full(rnd(MB, 10 + i))).collect();
    let mut expect = Vec::new();
    for b in &blocks {
        if let Blk::Full(d) = b {
            expect.extend_from_slice(d);
        }
    }
    let spec = Spec {
        virt_size: virt as u64,
        block_log: 20,
        fixed: true,
        parent: None,
        file_write: [3; 16],
        data_write: [4; 16],
        disk_id: [9; 16],
        blocks,
    };
    let path = dir.path().join("fixed.vhdx");
    std::fs::write(&path, build_vhdx(&spec)).unwrap();
    let mut h = open_path(vhdx::arc_info().create, &path).unwrap();
    assert_eq!(h.archive_property(PropId::Method).unwrap(), PropValue::Str("fixed".into()));
    let (data, _) = extract(h.as_mut(), None);
    assert!(data[&0] == expect);
    check_vs_7zz(&path);
}

#[test]
fn differencing_image() {
    let dir = scratch("vhdx");
    let (pspec, pexpect) = dynamic_spec();
    std::fs::write(dir.path().join("parent.vhdx"), build_vhdx(&pspec)).unwrap();
    // child: block 1 full, block 2 partial (first 100 sectors and sectors 1000..1010 present)
    let c1 = rnd(MB, 20);
    let c2 = rnd(MB, 21);
    let mut present = vec![false; MB / 512];
    for p in present.iter_mut().take(100) {
        *p = true;
    }
    for p in present.iter_mut().take(1010).skip(1000) {
        *p = true;
    }
    let mut blocks = vec![Blk::Absent, Blk::Full(c1.clone()), Blk::Partial(c2.clone(), present.clone())];
    blocks.extend((0..3).map(|_| Blk::Absent));
    let spec = Spec {
        virt_size: pspec.virt_size,
        block_log: 20,
        fixed: false,
        parent: Some((pspec.data_write, "parent.vhdx".into())),
        file_write: [7; 16],
        data_write: [8; 16],
        disk_id: [5; 16],
        blocks,
    };
    let path = dir.path().join("child.vhdx");
    std::fs::write(&path, build_vhdx(&spec)).unwrap();
    let mut expect = pexpect.clone();
    expect[MB..2 * MB].copy_from_slice(&c1);
    for (si, &p) in present.iter().enumerate() {
        if p {
            expect[2 * MB + si * 512..2 * MB + (si + 1) * 512].copy_from_slice(&c2[si * 512..(si + 1) * 512]);
        }
    }
    let mut h = open_path(vhdx::arc_info().create, &path).unwrap();
    assert_eq!(h.archive_property(PropId::Method).unwrap(), PropValue::Str("Differencing -> dynamic".into()));
    assert_eq!(h.archive_property(PropId::NumVolumes).unwrap(), PropValue::U32(2));
    let user = h.user_archive_props();
    assert_eq!(user.iter().map(|(n, _)| *n).collect::<Vec<_>>(), ["Parent"]);
    assert!(matches!(&user[0].1, PropValue::Str(s) if s.contains("parent.vhdx")), "{user:?}");
    if have_7zz() {
        assert_eq!(user[0].1.as_str(), slt_7zz(&path, "VHDX").arc.get("Parent").map(String::as_str));
    }
    let (data, res) = extract(h.as_mut(), None);
    assert_eq!(res.get(&0), Some(&OpResult::Ok));
    assert!(data[&0] == expect);
    check_vs_7zz(&path);

    // missing parent: opens, but the item is unsupported
    std::fs::remove_file(dir.path().join("parent.vhdx")).unwrap();
    let mut h = open_path(vhdx::arc_info().create, &path).unwrap();
    let e = h.archive_property(PropId::Error).unwrap();
    assert!(e.as_str().unwrap().contains("Missing parent VHDX file : parent.vhdx"), "{e:?}");
    assert_eq!(h.archive_property(PropId::Method).unwrap(), PropValue::Str("Differencing -> ?".into()));
    let r = test_all(h.as_mut());
    assert_eq!(r.get(&0), Some(&OpResult::UnsupportedMethod));
}

#[test]
fn corrupt_headers() {
    let (spec, _) = dynamic_spec();
    let img = build_vhdx(&spec);
    let mut bad = img.clone();
    bad[0x10000 + 100] ^= 1; // header 1 CRC
    assert!(open_mem(vhdx::arc_info().create, bad).is_err());
    assert!(open_mem(vhdx::arc_info().create, img[..0x30000].to_vec()).is_err());
    assert!(open_mem(vhdx::arc_info().create, b"not a vhdx".to_vec()).is_err());
    // region table copies differ -> error message, still opens
    let mut img2 = img.clone();
    img2[4 * 0x10000 + 0x100] = 1;
    let h = open_mem(vhdx::arc_info().create, img2).unwrap();
    let e = h.archive_property(PropId::Error).unwrap();
    assert_eq!(e.as_str(), Some("Region tables mismatch\nIncorrect region table"));
}

#[path = "dfvfs_common/mod.rs"]
mod dfvfs;

/// Real-world images from dfVFS (tests/fixtures/vhdx/README.md): a qemu dynamic disk and a
/// Windows differencing disk with its fixed parent (2 MiB blocks, 4 KiB physical sectors).
#[test]
fn dfvfs_images_match_7zz() {
    let create: Create = vhdx::arc_info().create;
    let dir = scratch("vhdx-dfvfs");
    let ext2 = dfvfs::unpack("vhdx", "ext2.vhdx", dir.path());
    let h = dfvfs::check_against_7zz(create, &ext2, "VHDX", &[]);
    assert_eq!(h.item_property(0, PropId::Size).unwrap(), PropValue::U64(4 << 20));

    let parent = dfvfs::unpack("vhdx", "fat-parent.vhdx", dir.path());
    dfvfs::check_against_7zz(create, &parent, "VHDX", &[]);
    let diff = dfvfs::unpack("vhdx", "fat-differential.vhdx", dir.path());
    let h = dfvfs::check_against_7zz(create, &diff, "VHDX", &[]);
    assert_eq!(h.archive_property(PropId::NumVolumes).unwrap(), PropValue::U32(2));

    // the differencing image without its parent: data can't be read (7zz agrees)
    let alone = scratch("vhdx-dfvfs-alone");
    let diff2 = alone.path().join("fat-differential.vhdx");
    std::fs::copy(&diff, &diff2).unwrap();
    let mut h = open_path(create, &diff2).unwrap();
    assert!(!all_ok(&test_all(h.as_mut())));
    if have_7zz() {
        let (ok, _) = sz_testutil::try_7zz(&["t", "-tVHDX", diff2.to_str().unwrap()], None);
        assert!(!ok);
    }
}
