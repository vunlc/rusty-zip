//! AVB (Android Verified Boot footer) handler tests. The reference 7zz build doesn't include
//! AvbHandler, so expected values come from the C++ logic.

mod img_common;
use img_common::*;
use sz_core::{OpResult, PropId, PropValue};
use sz_formats::avb;

/// Builds: image data, vbmeta (header + aux block with a hashtree descriptor), padding, footer.
fn build(data: &[u8], name: &str, auth_size: usize) -> Vec<u8> {
    let mut desc = vec![0u8; 164];
    desc[88..92].copy_from_slice(&(name.len() as u32).to_be_bytes());
    desc.extend_from_slice(name.as_bytes());
    while !desc.len().is_multiple_of(8) {
        desc.push(0);
    }
    let mut descs = Vec::new();
    descs.extend_from_slice(&1u64.to_be_bytes()); // HASHTREE
    descs.extend_from_slice(&(desc.len() as u64).to_be_bytes());
    descs.extend_from_slice(&desc);
    // a property descriptor too (ignored by the parser)
    let mut prop = Vec::new();
    prop.extend_from_slice(&1u64.to_be_bytes());
    prop.extend_from_slice(&1u64.to_be_bytes());
    prop.extend_from_slice(b"k\0v\0\0\0\0\0");
    descs.extend_from_slice(&0u64.to_be_bytes());
    descs.extend_from_slice(&(prop.len() as u64).to_be_bytes());
    descs.extend_from_slice(&prop);
    let mut aux = descs.clone();
    while !aux.len().is_multiple_of(64) {
        aux.push(0);
    }
    let mut hdr = vec![0u8; 256];
    hdr[0..4].copy_from_slice(b"AVB0");
    hdr[4..8].copy_from_slice(&1u32.to_be_bytes());
    hdr[12..20].copy_from_slice(&(auth_size as u64).to_be_bytes());
    hdr[20..28].copy_from_slice(&(aux.len() as u64).to_be_bytes());
    hdr[96..104].copy_from_slice(&0u64.to_be_bytes());
    hdr[104..112].copy_from_slice(&(descs.len() as u64).to_be_bytes());
    hdr[128..140].copy_from_slice(b"avbtool test");
    let mut vbmeta = hdr;
    vbmeta.extend(std::iter::repeat_n(0xAAu8, auth_size));
    vbmeta.extend_from_slice(&aux);
    let mut img = data.to_vec();
    let vb_off = img.len();
    img.extend_from_slice(&vbmeta);
    img.resize(img.len() + 4096 - img.len() % 4096 + 4096 - 64, 0);
    let mut f = vec![0u8; 64];
    f[0..8].copy_from_slice(&avb::SIGNATURE);
    f[8..12].copy_from_slice(&2u32.to_be_bytes());
    f[12..20].copy_from_slice(&(data.len() as u64).to_be_bytes());
    f[20..28].copy_from_slice(&(vb_off as u64).to_be_bytes());
    f[28..36].copy_from_slice(&(vbmeta.len() as u64).to_be_bytes());
    img.extend_from_slice(&f);
    img
}

#[test]
fn avb_basic() {
    let data = sz_testutil::gen_data(sz_testutil::DataKind::Random, 40000, 9);
    for auth in [0usize, 64 * 9] {
        let img = build(&data, "system", auth);
        let mut h = open_mem(avb::arc_info().create, img.clone()).unwrap();
        assert_eq!(h.num_items(), 1);
        assert_eq!(prop_str(h.as_ref(), 0, PropId::Path).unwrap(), "system.img");
        assert_eq!(prop_str(h.as_ref(), 0, PropId::Extension).unwrap(), "img");
        assert_eq!(h.item_property(0, PropId::Size).unwrap(), PropValue::U64(40000));
        assert_eq!(h.item_property(0, PropId::PackSize).unwrap(), PropValue::U64(40000));
        assert_eq!(h.archive_property(PropId::Name).unwrap(), PropValue::Str("system.avb".into()));
        assert_eq!(h.archive_property(PropId::PhySize).unwrap(), PropValue::U64(img.len() as u64));
        let (d, r) = extract(h.as_mut(), None);
        assert_eq!(r[&0], OpResult::Ok);
        assert!(d[&0] == data);
        let s = h.item_stream(0).unwrap().unwrap();
        assert!(read_stream_all(&s) == data);
        assert!(all_ok(&test_all(h.as_mut())));
    }
}

#[test]
fn avb_rejects_bad() {
    let data = vec![7u8; 1000];
    let img = build(&data, "boot", 0);
    // nonzero reserved footer byte
    let mut bad = img.clone();
    let n = bad.len();
    bad[n - 1] = 1;
    assert!(open_mem(avb::arc_info().create, bad).is_err());
    // unaligned auth block
    let img2 = build(&data, "boot", 10);
    assert!(open_mem(avb::arc_info().create, img2).is_err());
    // NUL inside the partition name
    let img3 = build(&data, "bo\0t", 0);
    assert!(open_mem(avb::arc_info().create, img3).is_err());
    assert!(open_mem(avb::arc_info().create, vec![0u8; 63]).is_err());
}
