//! VDI handler tests: images built by a test-only writer; `reference/7zz` is the oracle.

mod img_common;
use img_common::*;
use sz_core::{InArchive, OpResult, PropId, PropValue};
use sz_formats::vdi;

fn create() -> Box<dyn InArchive> {
    (vdi::arc_info().create)()
}

const MB: usize = 1 << 20;

/// Block kinds for the writer.
#[derive(Clone, Copy, PartialEq)]
enum B {
    Alloc,
    Free,
    Zero,
}

/// Builds a VDI with 1 MiB blocks. Allocated blocks are stored in reverse order to exercise
/// the block map.
fn build_vdi(data: &[u8], kinds: &[B], image_type: u32, creat: [u8; 16], modif: [u8; 16]) -> Vec<u8> {
    let total_blocks = kinds.len();
    let table_offset = 0x200usize;
    let data_offset = (table_offset + total_blocks * 4).div_ceil(0x1000) * 0x1000;
    let alloc: Vec<usize> = (0..total_blocks).filter(|&i| kinds[i] == B::Alloc).collect();
    let mut f = vec![0u8; data_offset];
    f[..40].copy_from_slice(b"<<< Oracle VM VirtualBox Disk Image >>>\n");
    f[0x40..0x44].copy_from_slice(&[0x7F, 0x10, 0xDA, 0xBE]);
    f[0x44..0x48].copy_from_slice(&0x0001_0001u32.to_le_bytes());
    f[0x48..0x4C].copy_from_slice(&0x180u32.to_le_bytes());
    f[0x4C..0x50].copy_from_slice(&image_type.to_le_bytes());
    f[0x154..0x158].copy_from_slice(&(table_offset as u32).to_le_bytes());
    f[0x158..0x15C].copy_from_slice(&(data_offset as u32).to_le_bytes());
    f[0x168..0x16C].copy_from_slice(&0x200u32.to_le_bytes());
    f[0x170..0x178].copy_from_slice(&(data.len() as u64).to_le_bytes());
    f[0x178..0x17C].copy_from_slice(&(MB as u32).to_le_bytes());
    f[0x180..0x184].copy_from_slice(&(total_blocks as u32).to_le_bytes());
    f[0x184..0x188].copy_from_slice(&(alloc.len() as u32).to_le_bytes());
    f[0x188..0x198].copy_from_slice(&creat);
    f[0x198..0x1A8].copy_from_slice(&modif);
    let n = alloc.len();
    for (bi, k) in kinds.iter().enumerate() {
        let v: u32 = match k {
            B::Free => 0xFFFF_FFFF,
            B::Zero => 0xFFFF_FFFE,
            B::Alloc => (n - 1 - alloc.iter().position(|&x| x == bi).unwrap()) as u32,
        };
        f[table_offset + bi * 4..table_offset + bi * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    for &bi in alloc.iter().rev() {
        let mut blk = vec![0u8; MB];
        let s = bi * MB;
        let e = (s + MB).min(data.len());
        blk[..e - s].copy_from_slice(&data[s..e]);
        f.extend_from_slice(&blk);
    }
    f
}

fn payload(size: usize, seed: u64) -> Vec<u8> {
    let mut d = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, size, seed);
    d[0x1FE] = 0x55;
    d[0x1FF] = 0xAA;
    d
}

#[test]
fn dynamic_with_free_and_zero_blocks() {
    let dir = scratch("vdi");
    let mut data = payload(5 * MB - 4096, 1);
    let kinds = [B::Alloc, B::Free, B::Alloc, B::Zero, B::Alloc];
    for (i, k) in kinds.iter().enumerate() {
        if *k != B::Alloc {
            let e = ((i + 1) * MB).min(data.len());
            data[i * MB..e].fill(0);
        }
    }
    let creat = [0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE, 1, 2, 3, 4, 5, 6, 7, 8];
    let modif = [0xAA; 16];
    let p = dir.path().join("disk.vdi");
    std::fs::write(&p, build_vdi(&data, &kinds, 1, creat, modif)).unwrap();
    let mut h = open_path(create, &p).unwrap();
    assert_eq!(prop_str(h.as_ref(), 0, PropId::Extension).as_deref(), Some("mbr"));
    assert_eq!(h.archive_property(PropId::Method).unwrap(), PropValue::Str("Dynamic".into()));
    assert_eq!(h.archive_property(PropId::Name).unwrap(), PropValue::Str("{76543210-ba98-fedc-0102-030405060708}.vdi".into()));
    let (d, r) = extract(h.as_mut(), None);
    assert_eq!(r[&0], OpResult::Ok);
    assert!(d[&0] == data);
    let s = h.item_stream(0).unwrap().unwrap();
    let mut b = vec![0u8; 3 * MB];
    s.read_exact_at(MB as u64 / 2, &mut b).unwrap();
    assert!(b[..] == data[MB / 2..MB / 2 + 3 * MB]);
    if have_7zz() {
        compare_listing(h.as_ref(), &p, "VDI", &[]);
        compare_extract(h.as_mut(), &p, "VDI");
    }
}

#[test]
fn static_image_and_unsupported() {
    let dir = scratch("vdi2");
    let data = payload(2 * MB, 2);
    let p = dir.path().join("s.vdi");
    std::fs::write(&p, build_vdi(&data, &[B::Alloc, B::Alloc], 2, [1; 16], [0; 16])).unwrap();
    let mut h = open_path(create, &p).unwrap();
    assert_eq!(h.archive_property(PropId::Method).unwrap(), PropValue::Str("Static".into()));
    if have_7zz() {
        compare_listing(h.as_ref(), &p, "VDI", &[]);
        compare_extract(h.as_mut(), &p, "VDI");
    }
    // image type 7 -> unsupported (opens, extraction reports unsupported method)
    let p2 = dir.path().join("u.vdi");
    std::fs::write(&p2, build_vdi(&data, &[B::Alloc, B::Alloc], 7, [1; 16], [0; 16])).unwrap();
    let mut h = open_path(create, &p2).unwrap();
    assert_eq!(h.archive_property(PropId::Method).unwrap(), PropValue::Str("7".into()));
    let (_d, r) = extract(h.as_mut(), None);
    assert_eq!(r[&0], OpResult::UnsupportedMethod);
    if have_7zz() {
        let (_ok, out) = sz_testutil::try_7zz(&["l", "-slt", "-tVDI", p2.to_str().unwrap()], None);
        assert!(out.contains("ERRORS:\nUnsupported method"), "{out}");
        let slt = parse_slt(&out);
        assert_eq!(slt.items.len(), 1);
        for &id in h.item_prop_ids() {
            let ours = prop_to_string(id, &h.item_property(0, id).unwrap());
            assert_eq!(ours, slt.items[0].get(id.name()).cloned().unwrap_or_default(), "{}", id.name());
        }
        for &id in h.archive_prop_ids() {
            let ours = prop_to_string(id, &h.archive_property(id).unwrap());
            assert_eq!(ours.trim_end(), slt.arc.get(id.name()).cloned().unwrap_or_default(), "{}", id.name());
        }
        let (ok, out) = sz_testutil::try_7zz(&["t", "-tVDI", p2.to_str().unwrap()], None);
        assert!(!ok && out.contains("Unsupported Method"), "{out}");
    }
    // garbage
    assert!(open_mem(create, vec![0u8; 1024]).is_err());
    let mut bad = build_vdi(&data, &[B::Alloc, B::Alloc], 1, [1; 16], [0; 16]);
    bad[0x169] = 0; // sector size 0x200 -> 0
    assert!(open_mem(create, bad).is_err());
}
