//! Android sparse image (SparseHandler) tests: hand-built images, compared with reference 7zz.

mod img_common;
use img_common::*;
use sz_core::{OpResult, PropId, PropValue};
use sz_formats::sparse;

const BS: usize = 4096;

/// Test-only libsparse writer. Chunks: (type, payload) where payload is RAW data / FILL word /
/// number of DONT_CARE blocks.
enum Ch {
    Raw(Vec<u8>),
    Fill(u32, u32),
    DontCare(u32),
    Crc(u32),
}

fn build(total_blocks: u32, chunks: &[Ch]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&0xed26ff3au32.to_le_bytes());
    v.extend_from_slice(&1u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&28u16.to_le_bytes());
    v.extend_from_slice(&12u16.to_le_bytes());
    v.extend_from_slice(&(BS as u32).to_le_bytes());
    v.extend_from_slice(&total_blocks.to_le_bytes());
    v.extend_from_slice(&(chunks.len() as u32).to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    for c in chunks {
        let (ty, nb, payload): (u16, u32, Vec<u8>) = match c {
            Ch::Raw(d) => (0xCAC1, (d.len() / BS) as u32, d.clone()),
            Ch::Fill(n, w) => (0xCAC2, *n, w.to_le_bytes().to_vec()),
            Ch::DontCare(n) => (0xCAC3, *n, Vec::new()),
            Ch::Crc(c) => (0xCAC4, 0, c.to_le_bytes().to_vec()),
        };
        v.extend_from_slice(&ty.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&nb.to_le_bytes());
        v.extend_from_slice(&(12 + payload.len() as u32).to_le_bytes());
        v.extend_from_slice(&payload);
    }
    v
}

fn expand(chunks: &[Ch]) -> Vec<u8> {
    let mut out = Vec::new();
    for c in chunks {
        match c {
            Ch::Raw(d) => out.extend_from_slice(d),
            Ch::Fill(n, w) => {
                for _ in 0..(*n as usize * BS / 4) {
                    out.extend_from_slice(&w.to_le_bytes());
                }
            }
            Ch::DontCare(n) => out.resize(out.len() + *n as usize * BS, 0),
            Ch::Crc(_) => {}
        }
    }
    out
}

fn sample() -> (Vec<Ch>, u32) {
    let raw1 = sz_testutil::gen_data(sz_testutil::DataKind::Random, 3 * BS, 1);
    let raw2 = sz_testutil::gen_data(sz_testutil::DataKind::Text, 5 * BS, 2);
    let chunks = vec![Ch::Raw(raw1), Ch::Fill(2, 0x41414141), Ch::DontCare(7), Ch::Fill(3, 0x04030201), Ch::Raw(raw2), Ch::Crc(0x12345678)];
    (chunks, 3 + 2 + 7 + 3 + 5)
}

#[test]
fn sparse_basic() {
    let (chunks, nb) = sample();
    let img = build(nb, &chunks);
    let want = expand(&chunks);
    let mut h = open_mem(sparse::arc_info().create, img.clone()).unwrap();
    assert_eq!(h.num_items(), 1);
    assert_eq!(h.item_property(0, PropId::Size).unwrap(), PropValue::U64(want.len() as u64));
    assert_eq!(h.item_property(0, PropId::PackSize).unwrap(), PropValue::U64(img.len() as u64));
    assert_eq!(h.archive_property(PropId::Method).unwrap(), PropValue::Str("RAW FILL SPARSE CRC32".into()));
    assert_eq!(h.archive_property(PropId::NumBlocks).unwrap(), PropValue::U32(6));
    assert_eq!(h.archive_property(PropId::ClusterSize).unwrap(), PropValue::U32(4096));
    assert_eq!(h.archive_property(PropId::ErrorFlags).unwrap(), PropValue::Empty);
    let (d, r) = extract(h.as_mut(), None);
    assert_eq!(r[&0], OpResult::Ok);
    assert!(d[&0] == want);
    // random access
    let s = h.item_stream(0).unwrap().unwrap();
    assert!(read_stream_all(&s) == want);
    let mut b = [0u8; 100];
    s.read_exact_at(3 * BS as u64 - 50, &mut b).unwrap();
    assert_eq!(&b[..], &want[3 * BS - 50..3 * BS + 50]);
}

#[test]
fn sparse_truncated() {
    let (chunks, nb) = sample();
    let img = build(nb, &chunks);
    // cut in the middle of the last RAW chunk's header region: header list ends early
    let cut = img.len() - 5 * BS - 16 - 10;
    let mut h = open_mem(sparse::arc_info().create, img[..cut].to_vec()).unwrap();
    assert_eq!(h.archive_property(PropId::ErrorFlags).unwrap(), PropValue::U32(sz_core::error::error_flags::UNEXPECTED_END));
    let r = test_all(h.as_mut());
    assert_ne!(r[&0], OpResult::Ok);
    // not sparse
    assert!(open_mem(sparse::arc_info().create, vec![0u8; 100]).is_err());
}

#[test]
fn sparse_vs_7zz() {
    if !have_7zz() {
        return;
    }
    let (chunks, nb) = sample();
    let img = build(nb, &chunks);
    let dir = scratch("sparse");
    let p = dir.path().join("system.simg");
    std::fs::write(&p, &img).unwrap();
    let mut h = open_path(sparse::arc_info().create, &p).unwrap();
    // `7zz l -slt` prints no Path for pathless image items, so the generic compare_listing
    // (which requires one) isn't usable; compare the properties directly.
    let slt = slt_7zz(&p, "Sparse");
    assert_eq!(slt.items.len(), 1);
    for &id in h.item_prop_ids() {
        let ours = prop_to_string(id, &h.item_property(0, id).unwrap());
        assert_eq!(&ours, slt.items[0].get(id.name()).unwrap_or(&String::new()), "{}", id.name());
    }
    for &id in h.archive_prop_ids() {
        let ours = prop_to_string(id, &h.archive_property(id).unwrap());
        assert_eq!(&ours, slt.arc.get(id.name()).unwrap_or(&String::new()), "{}", id.name());
    }
    let ours = prop_to_string(PropId::PhySize, &h.archive_property(PropId::PhySize).unwrap());
    assert_eq!(ours, slt.arc["Physical Size"]);
    compare_extract(h.as_mut(), &p, "Sparse");
}

#[test]
fn sparse_img_ext_mbr() {
    let mut raw = vec![0u8; 3 * BS];
    raw[0x1FE] = 0x55;
    raw[0x1FF] = 0xAA;
    let chunks = vec![Ch::Raw(raw), Ch::DontCare(5)];
    let img = build(8, &chunks);
    let mut h = open_mem(sparse::arc_info().create, img.clone()).unwrap();
    assert_eq!(prop_str(h.as_ref(), 0, PropId::Extension).unwrap(), "mbr");
    assert!(all_ok(&test_all(h.as_mut())));
    if !have_7zz() {
        return;
    }
    let dir = scratch("sparse-mbr");
    let p = dir.path().join("disk.simg");
    std::fs::write(&p, &img).unwrap();
    let mut h = open_path(sparse::arc_info().create, &p).unwrap();
    compare_extract(h.as_mut(), &p, "Sparse"); // 7zz names it disk.mbr
}
