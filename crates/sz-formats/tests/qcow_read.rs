//! QCOW handler tests: images built by a test-only writer (v1, v2, v3; plain, zero and
//! Deflate-compressed clusters); `reference/7zz` is the oracle.

mod img_common;
use img_common::*;
use sz_core::{InArchive, OpResult, PropId, PropValue, codec::encode_to_vec};
use sz_deflate::DeflateEncoder;
use sz_formats::qcow;

fn create() -> Box<dyn InArchive> {
    (qcow::arc_info().create)()
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum C {
    /// unallocated (reads as zeros)
    None,
    Plain,
    /// v3 zero cluster flag
    Zero,
    Compressed,
}

fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_be_bytes());
}
fn put64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_be_bytes());
}

fn deflate(d: &[u8]) -> Vec<u8> {
    let mut e = DeflateEncoder::new(false);
    encode_to_vec(&mut e, d).unwrap()
}

/// QCOW2 (version 2 or 3) writer. Layout: header, L1 (cluster 1), refcount table (cluster 2,
/// not filled), L2 tables, then data; compressed clusters are packed back to back at unaligned
/// byte offsets like qemu does.
fn build_qcow2(version: u32, cluster_bits: u32, data: &[u8], kinds: &[C], incompat: u64) -> Vec<u8> {
    let cs = 1usize << cluster_bits;
    let l2_entries = cs / 8;
    let num_clusters = kinds.len();
    assert_eq!(num_clusters, data.len().div_ceil(cs));
    let l1_size = num_clusters.div_ceil(l2_entries);
    let mut f = vec![0u8; 3 * cs];
    put32(&mut f, 0, 0x5146_49fb);
    put32(&mut f, 4, version);
    put32(&mut f, 0x14, cluster_bits);
    put64(&mut f, 0x18, data.len() as u64);
    put32(&mut f, 0x24, l1_size as u32);
    put64(&mut f, 0x28, cs as u64);
    put64(&mut f, 0x30, 2 * cs as u64);
    put32(&mut f, 0x38, 1);
    if version >= 3 {
        put64(&mut f, 0x48, incompat);
        put32(&mut f, 0x60, 4);
        put32(&mut f, 0x64, 0x68);
    }
    // L2 tables
    let l2_start = f.len();
    f.resize(l2_start + l1_size * cs, 0);
    for t in 0..l1_size {
        put64(&mut f, cs + t * 8, (1u64 << 63) | (l2_start + t * cs) as u64);
    }
    let mut entries = vec![0u64; num_clusters];
    for (i, k) in kinds.iter().enumerate() {
        let chunk = &data[i * cs..((i + 1) * cs).min(data.len())];
        match k {
            C::None => {}
            C::Zero => entries[i] = 1,
            C::Plain => {
                let off = f.len().div_ceil(cs) * cs;
                f.resize(off, 0);
                f.extend_from_slice(chunk);
                f.resize(off + cs, 0);
                entries[i] = (1u64 << 63) | off as u64;
            }
            C::Compressed => {
                let mut full = chunk.to_vec();
                full.resize(cs, 0);
                let c = deflate(&full);
                let off = f.len() as u64;
                f.extend_from_slice(&c);
                let nb = ((off + c.len() as u64 - 1) >> 9) - (off >> 9);
                let shift = 62 - (cluster_bits - 8);
                entries[i] = (1u64 << 62) | (nb << shift) | off;
            }
        }
    }
    for (i, &e) in entries.iter().enumerate() {
        let t = i / l2_entries;
        put64(&mut f, l2_start + t * cs + (i % l2_entries) * 8, e);
    }
    // pad to sector
    let n = f.len().div_ceil(512) * 512;
    f.resize(n, 0);
    f
}

/// QCOW v1 writer (uncompressed clusters only).
fn build_qcow1(cluster_bits: u32, l2_bits: u32, data: &[u8], kinds: &[C]) -> Vec<u8> {
    let cs = 1usize << cluster_bits;
    let l2_entries = 1usize << l2_bits;
    let num_clusters = kinds.len();
    let l1_size = (data.len() as u64).div_ceil(1u64 << (cluster_bits + l2_bits)) as usize;
    let mut f = vec![0u8; 0x30];
    put32(&mut f, 0, 0x5146_49fb);
    put32(&mut f, 4, 1);
    put64(&mut f, 0x18, data.len() as u64);
    f[0x20] = cluster_bits as u8;
    f[0x21] = l2_bits as u8;
    let l1_off = 0x200usize;
    put64(&mut f, 0x28, l1_off as u64);
    f.resize(l1_off + l1_size * 8, 0);
    let l2_start = f.len().div_ceil(512) * 512;
    f.resize(l2_start + l1_size * l2_entries * 8, 0);
    for t in 0..l1_size {
        put64(&mut f, l1_off + t * 8, (l2_start + t * l2_entries * 8) as u64);
    }
    let n = f.len().div_ceil(cs) * cs;
    f.resize(n, 0);
    for (i, k) in kinds.iter().enumerate().take(num_clusters) {
        if *k != C::Plain {
            continue;
        }
        let chunk = &data[i * cs..((i + 1) * cs).min(data.len())];
        let off = f.len();
        f.extend_from_slice(chunk);
        f.resize(off + cs, 0);
        put64(&mut f, l2_start + i * 8, off as u64);
    }
    f
}

fn payload(size: usize, seed: u64) -> Vec<u8> {
    let mut d = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, size, seed);
    d[0x1FE] = 0x55;
    d[0x1FF] = 0xAA;
    d
}

fn apply_kinds(data: &mut [u8], kinds: &[C], cs: usize) {
    for (i, k) in kinds.iter().enumerate() {
        if matches!(k, C::None | C::Zero) {
            let e = ((i + 1) * cs).min(data.len());
            data[i * cs..e].fill(0);
        }
    }
}

fn check(name: &str, img: Vec<u8>, data: &[u8]) -> Box<dyn InArchive> {
    let dir = scratch("qcow");
    let p = dir.path().join(name);
    std::fs::write(&p, img).unwrap();
    let mut h = open_path(create, &p).unwrap();
    let (d, r) = extract(h.as_mut(), None);
    assert_eq!(r[&0], OpResult::Ok, "{name}");
    assert!(d[&0] == data, "{name}: data differs");
    // random reads through the item stream
    let s = h.item_stream(0).unwrap().unwrap();
    let mut rng = sz_testutil::Rng::new(3);
    for _ in 0..100 {
        let pos = rng.below(data.len() as u64) as usize;
        let len = (rng.below(20_000) as usize).min(data.len() - pos);
        let mut b = vec![0u8; len];
        s.read_exact_at(pos as u64, &mut b).unwrap();
        assert!(b[..] == data[pos..pos + len], "{name} at {pos}");
    }
    if have_7zz() {
        compare_listing(h.as_ref(), &p, "QCOW", &[]);
        compare_extract(h.as_mut(), &p, "QCOW");
    }
    h
}

#[test]
fn v2_plain_and_compressed() {
    let cb = 16;
    let cs = 1usize << cb;
    let mut data = payload(40 * cs - 1000, 1);
    let kinds: Vec<C> = (0..40)
        .map(|i| match i % 4 {
            0 => C::Plain,
            1 => C::Compressed,
            2 => C::None,
            _ => C::Compressed,
        })
        .collect();
    apply_kinds(&mut data, &kinds, cs);
    let h = check("v2.qcow2", build_qcow2(2, cb, &data, &kinds, 0), &data);
    assert_eq!(h.archive_property(PropId::Method).unwrap(), PropValue::Str("Deflate".into()));
    assert_eq!(h.archive_property(PropId::UnpackVer).unwrap(), PropValue::U32(2));
    assert_eq!(prop_str(h.as_ref(), 0, PropId::Extension).as_deref(), Some("mbr"));
}

#[test]
fn v2_small_clusters_many_l2() {
    // 512-byte clusters: 64 entries per L2 table -> several L1 entries
    let cb = 9;
    let cs = 1usize << cb;
    let mut data = payload(300 * cs, 2);
    let kinds: Vec<C> = (0..300)
        .map(|i| {
            if i % 7 == 3 {
                C::None
            } else if i % 2 == 0 {
                C::Compressed
            } else {
                C::Plain
            }
        })
        .collect();
    apply_kinds(&mut data, &kinds, cs);
    check("small.qcow2", build_qcow2(2, cb, &data, &kinds, 0), &data);
}

#[test]
fn v3_zero_clusters_and_flags() {
    let cb = 12;
    let cs = 1usize << cb;
    let mut data = payload(64 * cs, 3);
    let kinds: Vec<C> = (0..64)
        .map(|i| match i % 5 {
            0 => C::Plain,
            1 => C::Zero,
            2 => C::Compressed,
            3 => C::None,
            _ => C::Plain,
        })
        .collect();
    apply_kinds(&mut data, &kinds, cs);
    let h = check("v3.qcow2", build_qcow2(3, cb, &data, &kinds, 1), &data);
    assert_eq!(h.archive_property(PropId::Characts).unwrap(), PropValue::Str("incompatible: Dirty".into()));
}

#[test]
fn v1_plain() {
    let cb = 12;
    let cs = 1usize << cb;
    let mut data = payload(100 * cs + 100, 4);
    let kinds: Vec<C> = (0..101).map(|i| if i % 3 == 1 { C::None } else { C::Plain }).collect();
    apply_kinds(&mut data, &kinds, cs);
    let h = check("v1.qcow", build_qcow1(cb, 5, &data, &kinds), &data);
    assert_eq!(h.archive_property(PropId::UnpackVer).unwrap(), PropValue::U32(1));
}

#[test]
fn corrupt_and_unsupported() {
    let cb = 12;
    let cs = 1usize << cb;
    let data = payload(8 * cs, 5);
    let kinds = vec![C::Compressed; 8];
    let mut img = build_qcow2(2, cb, &data, &kinds, 0);
    // corrupt the compressed stream of the first cluster
    let l2 = 3 * cs;
    let e = u64::from_be_bytes(img[l2..l2 + 8].try_into().unwrap());
    let off = (e & ((1u64 << (62 - (cb - 8))) - 1)) as usize;
    for b in &mut img[off + 2..off + 40] {
        *b ^= 0x5A;
    }
    let dir = scratch("qcow-bad");
    let p = dir.path().join("bad.qcow2");
    std::fs::write(&p, &img).unwrap();
    let mut h = open_path(create, &p).unwrap();
    let (_d, r) = extract(h.as_mut(), None);
    assert_eq!(r[&0], OpResult::DataError);
    if have_7zz() {
        let (ok, out) = sz_testutil::try_7zz(&["t", "-tQCOW", p.to_str().unwrap()], None);
        assert!(!ok && out.contains("Data Error"), "{out}");
    }
    // encrypted -> unsupported
    let mut img = build_qcow2(2, cb, &data, &[C::Plain; 8], 0);
    img[0x23] = 1;
    let p = dir.path().join("enc.qcow2");
    std::fs::write(&p, &img).unwrap();
    let mut h = open_path(create, &p).unwrap();
    assert_eq!(h.archive_property(PropId::Method).unwrap(), PropValue::Str("AESEncryption:1".into()));
    let (_d, r) = extract(h.as_mut(), None);
    assert_eq!(r[&0], OpResult::UnsupportedMethod);
    if have_7zz() {
        // 7zz exits with an error code here ("Unsupported method" error flag)
        let (_ok, out) = sz_testutil::try_7zz(&["l", "-slt", "-tQCOW", p.to_str().unwrap()], None);
        let slt = parse_slt(&out);
        assert!(out.contains("ERRORS:\nUnsupported method"), "{out}");
        assert_eq!(slt.items.len(), 1);
        for &id in h.item_prop_ids() {
            let ours = prop_to_string(id, &h.item_property(0, id).unwrap());
            assert_eq!(ours, slt.items[0].get(id.name()).cloned().unwrap_or_default(), "{}", id.name());
        }
        for &id in h.archive_prop_ids() {
            let ours = prop_to_string(id, &h.archive_property(id).unwrap());
            assert_eq!(ours, slt.arc.get(id.name()).cloned().unwrap_or_default(), "{}", id.name());
        }
    }
    assert_eq!(h.archive_property(PropId::ErrorFlags).unwrap(), PropValue::U32(sz_core::error::error_flags::UNSUPPORTED_METHOD));
    assert!(open_mem(create, vec![0u8; 512]).is_err());
    let mut img = build_qcow2(2, cb, &data, &[C::Plain; 8], 0);
    put32(&mut img, 4, 4); // version 4
    assert!(open_mem(create, img).is_err());
}

/// Benchmark: `cargo test --release --test qcow_read -- --ignored --nocapture`.
#[test]
#[ignore]
fn bench_compressed_256m() {
    let cb = 16;
    let cs = 1usize << cb;
    let n = (256 << 20) / cs;
    let data = sz_testutil::gen_data(sz_testutil::DataKind::Text, n * cs, 9);
    let kinds = vec![C::Compressed; n];
    let dir = scratch("qcow-bench");
    let p = dir.path().join("b.qcow2");
    std::fs::write(&p, build_qcow2(2, cb, &data, &kinds, 0)).unwrap();
    let mut h = open_path(create, &p).unwrap();
    let t = std::time::Instant::now();
    let r = test_all(h.as_mut());
    println!("ours test: {:?} {:?}", t.elapsed(), r);
    if have_7zz() {
        let t = std::time::Instant::now();
        sz_testutil::run_7zz(&["t", "-tQCOW", p.to_str().unwrap()], None);
        println!("7zz t: {:?}", t.elapsed());
    }
}
