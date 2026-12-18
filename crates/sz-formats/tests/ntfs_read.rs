//! NTFS handler tests. macOS has no NTFS writer, so a minimal NTFS image is built here (boot
//! sector + backup, $MFT with update-sequence fixups, $Volume, root dir, $Secure:$SDS, and user
//! files: resident / fragmented non-resident / initialized-size tail / sparse / LZNT1 compressed /
//! hard link / alternate streams / reparse point / deleted / lost). `reference/7zz` is the oracle.

mod img_common;
use img_common::*;
use std::sync::Arc;
use sz_core::{InArchive, InStreamRef, OpResult, PropId, PropValue};
use sz_formats::ntfs::NtfsHandler;

const SECTOR: usize = 512;
const CLUSTER: usize = 4096;
const REC_SIZE: usize = 1024;
const NUM_RECS: usize = 32;
const IMG_SIZE: usize = 4 << 20;
const MFT_LCN: u64 = 4;

fn create() -> Box<dyn InArchive> {
    Box::new(NtfsHandler::new())
}

// ------------------------------------------------------------------------------------------
// LZNT1 compressor (test-only, greedy).

fn lznt1_compress_chunk(data: &[u8]) -> Vec<u8> {
    assert!(data.len() <= 4096 && !data.is_empty());
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let flag_pos = out.len();
        out.push(0u8);
        let mut flags = 0u8;
        for bit in 0..8 {
            if pos >= data.len() {
                break;
            }
            let mut best_len = 0usize;
            let mut best_offs = 0usize;
            if pos > 0 {
                let mut nb = 4u32;
                while ((pos - 1) >> nb) != 0 {
                    nb += 1;
                }
                let max_len = ((0xFFFFusize >> nb) + 3).min(data.len() - pos);
                let max_offs = pos.min(1 << (16 - nb)).min(600);
                for offs in 1..=max_offs {
                    let mut l = 0;
                    while l < max_len && data[pos + l] == data[pos + l - offs] {
                        l += 1;
                    }
                    if l > best_len {
                        best_len = l;
                        best_offs = offs;
                    }
                }
                if best_len >= 3 {
                    let v = (((best_offs - 1) << (16 - nb)) | (best_len - 3)) as u16;
                    out.extend_from_slice(&v.to_le_bytes());
                    flags |= 1 << bit;
                    pos += best_len;
                    continue;
                }
            }
            out.push(data[pos]);
            pos += 1;
        }
        out[flag_pos] = flags;
    }
    if out.len() >= 4096 {
        // store uncompressed (requires a full chunk)
        let mut c = (0x3000u16 | 0xFFF).to_le_bytes().to_vec();
        let mut d = data.to_vec();
        d.resize(4096, 0);
        c.extend_from_slice(&d);
        return c;
    }
    let mut c = (0x8000u16 | 0x3000 | (out.len() as u16 - 1)).to_le_bytes().to_vec();
    c.extend_from_slice(&out);
    c
}

fn lznt1_compress(data: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    for ch in data.chunks(4096) {
        v.extend(lznt1_compress_chunk(ch));
    }
    v
}

// ------------------------------------------------------------------------------------------
// Image builder.

#[derive(Clone)]
enum Data {
    Resident(Vec<u8>),
    /// runs: (num clusters, Some(lcn) | None = sparse); size, initialized size, CU, pack size
    NonRes { runs: Vec<(u64, Option<u64>)>, size: u64, init: u64, cu: u8, pack: u64 },
}

struct Rec {
    index: usize,
    flags: u16,
    seq: u16,
    base_ref: u64,
    si: Option<(u64, u32, u32)>, // (time base, attrib, security id)
    names: Vec<(u64, u8, String)>, // (parent ref, type, name)
    datas: Vec<(String, Data)>,
    reparse: Option<Vec<u8>>,
    extra: Vec<(u32, Vec<u8>)>, // other resident attrs (type, value)
}

fn mref(index: u64, seq: u16) -> u64 {
    index | ((seq as u64) << 48)
}

fn encode_runs(runs: &[(u64, Option<u64>)]) -> Vec<u8> {
    fn ubytes(v: u64) -> Vec<u8> {
        let mut b = v.to_le_bytes().to_vec();
        while b.len() > 1 && b[b.len() - 1] == 0 {
            b.pop();
        }
        b
    }
    fn sbytes(v: i64) -> Vec<u8> {
        let b = v.to_le_bytes();
        for n in 1..=8 {
            let x = (v << (64 - 8 * n)) >> (64 - 8 * n);
            if x == v {
                return b[..n].to_vec();
            }
        }
        b.to_vec()
    }
    let mut out = Vec::new();
    let mut prev = 0i64;
    for &(len, lcn) in runs {
        let l = ubytes(len);
        let o = match lcn {
            Some(lcn) => {
                let d = lcn as i64 - prev;
                prev = lcn as i64;
                sbytes(d)
            }
            None => Vec::new(),
        };
        out.push((l.len() as u8) | ((o.len() as u8) << 4));
        out.extend(l);
        out.extend(o);
    }
    out.push(0);
    out
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()
}

fn pad8(v: &mut Vec<u8>) {
    while v.len() % 8 != 0 {
        v.push(0);
    }
}

fn resident_attr(ty: u32, name: &str, value: &[u8], id: u16) -> Vec<u8> {
    let name_u = utf16(name);
    let name_off = 0x18usize;
    let mut value_off = name_off + name_u.len();
    value_off = (value_off + 7) & !7;
    let mut a = vec![0u8; value_off];
    a[0..4].copy_from_slice(&ty.to_le_bytes());
    a[8] = 0;
    a[9] = (name_u.len() / 2) as u8;
    a[10..12].copy_from_slice(&(name_off as u16).to_le_bytes());
    a[14..16].copy_from_slice(&id.to_le_bytes());
    a[0x10..0x14].copy_from_slice(&(value.len() as u32).to_le_bytes());
    a[0x14..0x16].copy_from_slice(&(value_off as u16).to_le_bytes());
    a[name_off..name_off + name_u.len()].copy_from_slice(&name_u);
    a.extend_from_slice(value);
    pad8(&mut a);
    let len = a.len() as u32;
    a[4..8].copy_from_slice(&len.to_le_bytes());
    a
}

fn nonres_attr(name: &str, runs: &[(u64, Option<u64>)], size: u64, init: u64, cu: u8, pack: u64, id: u16) -> Vec<u8> {
    let name_u = utf16(name);
    let hdr = if cu != 0 { 0x48 } else { 0x40 };
    let name_off = hdr;
    let run_off = (name_off + name_u.len() + 7) & !7;
    let mut a = vec![0u8; run_off];
    let total: u64 = runs.iter().map(|r| r.0).sum();
    a[0..4].copy_from_slice(&0x80u32.to_le_bytes());
    a[8] = 1;
    a[9] = (name_u.len() / 2) as u8;
    a[10..12].copy_from_slice(&(name_off as u16).to_le_bytes());
    a[14..16].copy_from_slice(&id.to_le_bytes());
    a[0x10..0x18].copy_from_slice(&0u64.to_le_bytes());
    a[0x18..0x20].copy_from_slice(&(total - 1).to_le_bytes());
    a[0x20..0x22].copy_from_slice(&(run_off as u16).to_le_bytes());
    a[0x22] = cu;
    a[0x28..0x30].copy_from_slice(&(total * CLUSTER as u64).to_le_bytes());
    a[0x30..0x38].copy_from_slice(&size.to_le_bytes());
    a[0x38..0x40].copy_from_slice(&init.to_le_bytes());
    if cu != 0 {
        a[0x40..0x48].copy_from_slice(&pack.to_le_bytes());
    }
    a[name_off..name_off + name_u.len()].copy_from_slice(&name_u);
    a.extend(encode_runs(runs));
    pad8(&mut a);
    let len = a.len() as u32;
    a[4..8].copy_from_slice(&len.to_le_bytes());
    a
}

fn build_record(r: &Rec) -> Vec<u8> {
    let mut p = vec![0u8; REC_SIZE];
    p[0..4].copy_from_slice(b"FILE");
    p[4..6].copy_from_slice(&0x30u16.to_le_bytes());
    p[6..8].copy_from_slice(&3u16.to_le_bytes());
    p[0x10..0x12].copy_from_slice(&r.seq.to_le_bytes());
    p[0x12..0x14].copy_from_slice(&(r.names.len() as u16).to_le_bytes());
    p[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes());
    p[0x16..0x18].copy_from_slice(&r.flags.to_le_bytes());
    p[0x1C..0x20].copy_from_slice(&(REC_SIZE as u32).to_le_bytes());
    p[0x20..0x28].copy_from_slice(&r.base_ref.to_le_bytes());
    p[0x2C..0x30].copy_from_slice(&(r.index as u32).to_le_bytes());
    let mut attrs = Vec::new();
    let mut id = 0u16;
    if let Some((t, attrib, sec)) = r.si {
        let mut v = vec![0u8; 0x48];
        v[0..8].copy_from_slice(&t.to_le_bytes());
        v[8..16].copy_from_slice(&(t + 11_111_111).to_le_bytes());
        v[16..24].copy_from_slice(&(t + 22_222_222).to_le_bytes());
        v[24..32].copy_from_slice(&(t + 33_333_333).to_le_bytes());
        v[0x20..0x24].copy_from_slice(&attrib.to_le_bytes());
        v[0x34..0x38].copy_from_slice(&sec.to_le_bytes());
        attrs.extend(resident_attr(0x10, "", &v, id));
        id += 1;
    }
    for (parent, ty, name) in &r.names {
        let n = utf16(name);
        let mut v = vec![0u8; 0x42];
        v[0..8].copy_from_slice(&parent.to_le_bytes());
        v[0x40] = (n.len() / 2) as u8;
        v[0x41] = *ty;
        v.extend(n);
        attrs.extend(resident_attr(0x30, "", &v, id));
        id += 1;
    }
    for (ty, v) in &r.extra {
        attrs.extend(resident_attr(*ty, "", v, id));
        id += 1;
    }
    for (name, d) in &r.datas {
        match d {
            Data::Resident(v) => attrs.extend(resident_attr(0x80, name, v, id)),
            Data::NonRes { runs, size, init, cu, pack } => attrs.extend(nonres_attr(name, runs, *size, *init, *cu, *pack, id)),
        }
        id += 1;
    }
    if let Some(rp) = &r.reparse {
        attrs.extend(resident_attr(0xC0, "", rp, id));
        id += 1;
    }
    let _ = id;
    attrs.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    attrs.extend_from_slice(&[0u8; 4]);
    assert!(0x38 + attrs.len() <= REC_SIZE - 2, "record {} too big", r.index);
    p[0x38..0x38 + attrs.len()].copy_from_slice(&attrs);
    let in_use = (0x38 + attrs.len()) as u32;
    p[0x18..0x1C].copy_from_slice(&in_use.to_le_bytes());
    // update sequence fixups
    let usn: u16 = 7;
    p[0x30..0x32].copy_from_slice(&usn.to_le_bytes());
    for i in 1..=2usize {
        let pp = i * SECTOR - 2;
        let orig = [p[pp], p[pp + 1]];
        p[0x30 + i * 2..0x32 + i * 2].copy_from_slice(&orig);
        p[pp..pp + 2].copy_from_slice(&usn.to_le_bytes());
    }
    p
}

struct Expected {
    files: Vec<(String, Vec<u8>)>,
}

fn sds_entry(id: u32, offset: u64, sd: &[u8]) -> Vec<u8> {
    assert!(sd.len() % 4 == 0);
    let mut hash = 0u32;
    for c in sd.chunks(4) {
        hash = hash.rotate_left(3).wrapping_add(u32::from_le_bytes(c.try_into().unwrap()));
    }
    let mut e = Vec::new();
    e.extend_from_slice(&hash.to_le_bytes());
    e.extend_from_slice(&id.to_le_bytes());
    e.extend_from_slice(&offset.to_le_bytes());
    e.extend_from_slice(&((20 + sd.len()) as u32).to_le_bytes());
    e.extend_from_slice(sd);
    e
}

/// Builds the test image; returns (image, expected file contents by 7-Zip path).
fn build_image() -> (Vec<u8>, Expected) {
    let mut img = vec![0u8; IMG_SIZE];
    let num_sectors = (IMG_SIZE / SECTOR - 1) as u64;
    // boot sector
    {
        let b = &mut img[..SECTOR];
        b[0] = 0xEB;
        b[1] = 0x52;
        b[2] = 0x90;
        b[3..11].copy_from_slice(b"NTFS    ");
        b[11..13].copy_from_slice(&(SECTOR as u16).to_le_bytes());
        b[13] = (CLUSTER / SECTOR) as u8;
        b[21] = 0xF8;
        b[24..26].copy_from_slice(&63u16.to_le_bytes());
        b[26..28].copy_from_slice(&255u16.to_le_bytes());
        b[0x24] = 0x80;
        b[0x26] = 0x80;
        b[0x28..0x30].copy_from_slice(&num_sectors.to_le_bytes());
        b[0x30..0x38].copy_from_slice(&MFT_LCN.to_le_bytes());
        b[0x38..0x40].copy_from_slice(&2u64.to_le_bytes());
        b[0x40] = 0xF6; // 2^10 = 1024-byte records
        b[0x44] = 1;
        b[0x48..0x50].copy_from_slice(&0x1234_5678_9ABC_DEF0u64.to_le_bytes());
        b[0x1FE] = 0x55;
        b[0x1FF] = 0xAA;
    }
    let boot: Vec<u8> = img[..SECTOR].to_vec();
    img[num_sectors as usize * SECTOR..num_sectors as usize * SECTOR + SECTOR].copy_from_slice(&boot);

    let put = |img: &mut Vec<u8>, lcn: u64, data: &[u8]| {
        let off = lcn as usize * CLUSTER;
        img[off..off + data.len()].copy_from_slice(data);
    };

    let t0 = 133_500_000_000_000_000u64 + 1_234_567;
    let root = mref(5, 5);
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut recs: Vec<Rec> = Vec::new();
    let rec = |index: usize, flags: u16, names: Vec<(u64, u8, &str)>| Rec {
        index,
        flags,
        seq: index as u16,
        base_ref: 0,
        si: Some((t0 + index as u64 * 10_000_000, if flags & 2 != 0 { 0 } else { 0x20 }, 0)),
        names: names.into_iter().map(|(p, t, n)| (p, t, n.to_string())).collect(),
        datas: Vec::new(),
        reparse: None,
        extra: Vec::new(),
    };

    // 0: $MFT
    let mut r = rec(0, 1, vec![(root, 3, "$MFT")]);
    r.si.as_mut().unwrap().1 = 0x06;
    r.datas.push((
        String::new(),
        Data::NonRes {
            runs: vec![(((NUM_RECS * REC_SIZE) / CLUSTER) as u64, Some(MFT_LCN))],
            size: (NUM_RECS * REC_SIZE) as u64,
            init: (NUM_RECS * REC_SIZE) as u64,
            cu: 0,
            pack: 0,
        },
    ));
    recs.push(r);

    // 3: $Volume
    let mut r = rec(3, 1, vec![(root, 3, "$Volume")]);
    r.si.as_mut().unwrap().1 = 0x06;
    r.extra.push((0x60, utf16("TestVol")));
    r.extra.push((0x70, vec![0, 0, 0, 0, 0, 0, 0, 0, 3, 1, 0, 0]));
    r.datas.push((String::new(), Data::Resident(Vec::new())));
    recs.push(r);

    // 5: root dir with an alt stream
    let mut r = rec(5, 3, vec![(root, 3, ".")]);
    r.si.as_mut().unwrap().1 = 0x16;
    r.datas.push(("rootads".into(), Data::Resident(b"root stream".to_vec())));
    files.push((":rootads".into(), b"root stream".to_vec()));
    recs.push(r);

    // 9: $Secure with $SDS (256 KB duplicate layout)
    let sd = (0..20u8).map(|i| i.wrapping_mul(13)).collect::<Vec<u8>>();
    let sds_size = (1usize << 18) + 40;
    let mut sds = vec![0u8; sds_size];
    let e = sds_entry(0x100, 0, &sd);
    sds[..40].copy_from_slice(&e);
    sds[1 << 18..(1 << 18) + 40].copy_from_slice(&e);
    let sds_clusters = sds_size.div_ceil(CLUSTER) as u64;
    put(&mut img, 20, &sds);
    let mut r = rec(9, 1, vec![(root, 3, "$Secure")]);
    r.si.as_mut().unwrap().1 = 0x06;
    r.datas.push((
        "$SDS".into(),
        Data::NonRes { runs: vec![(sds_clusters, Some(20))], size: sds_size as u64, init: sds_size as u64, cu: 0, pack: 0 },
    ));
    files.push(("[SYSTEM]/$Secure:$SDS".into(), sds.clone()));
    files.push(("[SYSTEM]/$Secure".into(), Vec::new()));
    recs.push(r);

    // 16: directory "sub"
    recs.push(rec(16, 3, vec![(root, 3, "sub")]));
    let sub = mref(16, 16);

    // 17: resident file with long + DOS name, security id 0x100
    let mut r = rec(17, 1, vec![(root, 2, "LONGFI~1.TXT"), (root, 1, "LongFileName.txt")]);
    r.si.as_mut().unwrap().2 = 0x100;
    r.datas.push((String::new(), Data::Resident(b"hello, ntfs resident data\n".to_vec())));
    files.push(("LongFileName.txt".into(), b"hello, ntfs resident data\n".to_vec()));
    recs.push(r);

    // 18: fragmented non-resident file (runs 100..102, 200..201, 150; negative LCN delta)
    let big = sz_testutil::gen_data(sz_testutil::DataKind::Random, 6 * CLUSTER - 1000, 1);
    put(&mut img, 100, &big[..3 * CLUSTER]);
    put(&mut img, 200, &big[3 * CLUSTER..5 * CLUSTER]);
    put(&mut img, 150, &big[5 * CLUSTER..]);
    let mut r = rec(18, 1, vec![(root, 3, "big.bin")]);
    r.datas.push((
        String::new(),
        Data::NonRes {
            runs: vec![(3, Some(100)), (2, Some(200)), (1, Some(150))],
            size: big.len() as u64,
            init: big.len() as u64,
            cu: 0,
            pack: 0,
        },
    ));
    files.push(("big.bin".into(), big));
    recs.push(r);

    // 19: sub/partial.bin: initialized size < size
    let part = sz_testutil::gen_data(sz_testutil::DataKind::Text, 5000, 2);
    put(&mut img, 300, &part);
    // garbage after initialized size must not be visible
    put(&mut img, 300, &{
        let mut v = part.clone();
        v.extend(std::iter::repeat_n(0xAAu8, 3000));
        v
    });
    let mut r = rec(19, 1, vec![(sub, 3, "partial.bin")]);
    r.datas.push((
        String::new(),
        Data::NonRes { runs: vec![(3, Some(300))], size: 10000, init: 5000, cu: 0, pack: 0 },
    ));
    let mut pe = part.clone();
    pe.resize(10000, 0);
    files.push(("sub/partial.bin".into(), pe));
    recs.push(r);

    // 20: sparse file (CU = 4): unit0 phys, units 1-2 sparse, unit3 phys
    let unit = 16 * CLUSTER;
    let s0 = sz_testutil::gen_data(sz_testutil::DataKind::Random, unit, 3);
    let s3 = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, unit, 4);
    put(&mut img, 400, &s0);
    put(&mut img, 420, &s3);
    let mut sparse = s0.clone();
    sparse.extend(vec![0u8; 2 * unit]);
    sparse.extend(&s3);
    let mut r = rec(20, 1, vec![(root, 3, "sparse.bin")]);
    r.si.as_mut().unwrap().1 = 0x220;
    r.datas.push((
        String::new(),
        Data::NonRes {
            runs: vec![(16, Some(400)), (32, None), (16, Some(420))],
            size: sparse.len() as u64,
            init: sparse.len() as u64,
            cu: 4,
            pack: (32 * CLUSTER) as u64,
        },
    ));
    files.push(("sparse.bin".into(), sparse));
    recs.push(r);

    // 21: LZNT1 compressed file: unit0 compressed, unit1 stored raw, unit2 (partial) compressed
    let c0: Vec<u8> = sz_testutil::gen_data(sz_testutil::DataKind::Text, 500, 5).iter().copied().cycle().take(unit).collect();
    let c1 = sz_testutil::gen_data(sz_testutil::DataKind::Random, unit, 6);
    let c2 = sz_testutil::gen_data(sz_testutil::DataKind::Text, 5000, 7);
    let z0 = lznt1_compress(&c0);
    let z2 = lznt1_compress(&c2);
    let k0 = z0.len().div_ceil(CLUSTER) as u64;
    let k2 = z2.len().div_ceil(CLUSTER) as u64;
    assert!(k0 < 16 && k2 < 16, "test data not compressible: {k0} {k2}");
    put(&mut img, 500, &z0);
    put(&mut img, 520, &c1);
    put(&mut img, 540, &z2);
    let mut comp = c0.clone();
    comp.extend(&c1);
    comp.extend(&c2);
    let mut r = rec(21, 1, vec![(root, 3, "compressed.bin")]);
    r.si.as_mut().unwrap().1 = 0x820;
    r.datas.push((
        String::new(),
        Data::NonRes {
            runs: vec![(k0, Some(500)), (16 - k0, None), (16, Some(520)), (k2, Some(540)), (16 - k2, None)],
            size: comp.len() as u64,
            init: comp.len() as u64,
            cu: 4,
            pack: (k0 + 16 + k2) * CLUSTER as u64,
        },
    ));
    files.push(("compressed.bin".into(), comp));
    recs.push(r);

    // 22: hard link (two names)
    let mut r = rec(22, 1, vec![(root, 1, "hard1.txt"), (sub, 1, "hard2.txt")]);
    r.datas.push((String::new(), Data::Resident(b"hard linked".to_vec())));
    files.push(("hard1.txt".into(), b"hard linked".to_vec()));
    files.push(("sub/hard2.txt".into(), b"hard linked".to_vec()));
    recs.push(r);

    // 23: file with alternate streams (one resident, one non-resident)
    let adsbig = sz_testutil::gen_data(sz_testutil::DataKind::Binary, 5000, 8);
    put(&mut img, 600, &adsbig);
    let mut r = rec(23, 1, vec![(sub, 3, "ads.txt")]);
    r.datas.push((String::new(), Data::Resident(b"main".to_vec())));
    r.datas.push(("stream1".into(), Data::Resident(b"alt one".to_vec())));
    r.datas.push((
        "big".into(),
        Data::NonRes { runs: vec![(2, Some(600))], size: 5000, init: 5000, cu: 0, pack: 0 },
    ));
    files.push(("sub/ads.txt".into(), b"main".to_vec()));
    files.push(("sub/ads.txt:stream1".into(), b"alt one".to_vec()));
    files.push(("sub/ads.txt:big".into(), adsbig));
    recs.push(r);

    // 24: symlink (reparse point, IO_REPARSE_TAG_SYMLINK) without data
    let mut rp = Vec::new();
    let target = utf16("big.bin");
    rp.extend_from_slice(&0xA000_000Cu32.to_le_bytes());
    rp.extend_from_slice(&((12 + target.len() * 2) as u16).to_le_bytes());
    rp.extend_from_slice(&0u16.to_le_bytes());
    rp.extend_from_slice(&0u16.to_le_bytes()); // subst offset
    rp.extend_from_slice(&(target.len() as u16).to_le_bytes());
    rp.extend_from_slice(&(target.len() as u16).to_le_bytes()); // print offset
    rp.extend_from_slice(&(target.len() as u16).to_le_bytes());
    rp.extend_from_slice(&1u32.to_le_bytes()); // relative
    rp.extend_from_slice(&target);
    rp.extend_from_slice(&target);
    let mut r = rec(24, 1, vec![(root, 3, "link")]);
    r.si.as_mut().unwrap().1 = 0x420;
    r.reparse = Some(rp);
    recs.push(r);

    // 25: deleted file (not in use) - hidden unless `ld`
    let mut r = rec(25, 0, vec![(root, 3, "deleted.txt")]);
    r.datas.push((String::new(), Data::Resident(b"gone".to_vec())));
    recs.push(r);

    // 26: lost file (parent record 30 is not a directory)
    let mut r = rec(26, 1, vec![(mref(30, 30), 3, "lost.txt")]);
    r.datas.push((String::new(), Data::Resident(b"lost and found".to_vec())));
    files.push(("[LOST]/lost.txt".into(), b"lost and found".to_vec()));
    recs.push(r);

    // 27: base record with an extension record 28 holding its data
    let mut r = rec(27, 1, vec![(root, 3, "extended.txt")]);
    r.seq = 27;
    recs.push(r);
    let mut r = rec(28, 1, vec![]);
    r.si = None;
    r.base_ref = mref(27, 27);
    r.datas.push((String::new(), Data::Resident(b"data from extension record".to_vec())));
    files.push(("extended.txt".into(), b"data from extension record".to_vec()));
    recs.push(r);

    // write MFT
    for r in &recs {
        let b = build_record(r);
        let off = MFT_LCN as usize * CLUSTER + r.index * REC_SIZE;
        img[off..off + REC_SIZE].copy_from_slice(&b);
    }
    (img, Expected { files })
}

fn write_image(dir: &std::path::Path) -> (std::path::PathBuf, Expected) {
    let (img, exp) = build_image();
    let p = dir.join("test.ntfs");
    std::fs::write(&p, &img).unwrap();
    (p, exp)
}

fn find(h: &dyn InArchive, path: &str) -> u32 {
    (0..h.num_items()).find(|&i| prop_str(h, i, PropId::Path).as_deref() == Some(path)).unwrap_or_else(|| {
        let all: Vec<_> = (0..h.num_items()).map(|i| prop_str(h, i, PropId::Path)).collect();
        panic!("{path} not found in {all:?}")
    })
}

#[test]
fn open_and_extract() {
    let (img, exp) = build_image();
    let mut h = open_mem(create, img).unwrap();
    let (data, res) = extract(h.as_mut(), None);
    assert!(all_ok(&res), "{res:?}");
    for (path, want) in &exp.files {
        let i = find(h.as_ref(), path);
        assert_eq!(data[&i].len(), want.len(), "{path}");
        assert!(data[&i] == *want, "{path} differs");
    }
    // no deleted file by default, [LOST] virtual folder present
    assert!((0..h.num_items()).all(|i| prop_str(h.as_ref(), i, PropId::Path).as_deref() != Some("deleted.txt")));
    let lost = find(h.as_ref(), "[LOST]");
    assert!(is_dir(h.as_ref(), lost));
    assert_eq!(h.archive_property(PropId::Warning).unwrap(), PropValue::Str("There are lost files".into()));
    assert_eq!(h.archive_property(PropId::VolumeName).unwrap(), PropValue::Str("TestVol".into()));
    assert_eq!(h.archive_property(PropId::FileSystem).unwrap(), PropValue::Str("NTFS 3.1".into()));
    assert_eq!(h.archive_property(PropId::PhySize).unwrap(), PropValue::U64(IMG_SIZE as u64));

    // properties
    let i = find(h.as_ref(), "LongFileName.txt");
    assert_eq!(prop_str(h.as_ref(), i, PropId::ShortName).as_deref(), Some("LONGFI~1.TXT"));
    let i = find(h.as_ref(), "hard1.txt");
    assert_eq!(h.item_property(i, PropId::Links).unwrap(), PropValue::U32(2));
    let i = find(h.as_ref(), "sub/ads.txt");
    assert_eq!(h.item_property(i, PropId::NumAltStreams).unwrap(), PropValue::U32(2));
    let i = find(h.as_ref(), "sub/ads.txt:big");
    assert_eq!(h.item_property(i, PropId::IsAltStream).unwrap(), PropValue::Bool(true));
    let i = find(h.as_ref(), "big.bin");
    assert_eq!(h.item_property(i, PropId::NumBlocks).unwrap(), PropValue::U32(3));
    let i = find(h.as_ref(), "link");
    assert!(matches!(h.item_property(i, PropId::NtReparse).unwrap(), PropValue::Bytes(ref b) if b.len() > 20));
    let i = find(h.as_ref(), "LongFileName.txt");
    let sd: Vec<u8> = (0..20u8).map(|i| i.wrapping_mul(13)).collect();
    assert_eq!(h.item_property(i, PropId::NtSecure).unwrap(), PropValue::Bytes(sd));
}

#[test]
fn random_access_item_stream() {
    let (img, exp) = build_image();
    let mut h = open_mem(create, img).unwrap();
    for name in ["compressed.bin", "sparse.bin", "big.bin", "sub/partial.bin"] {
        let want = &exp.files.iter().find(|f| f.0 == name).unwrap().1;
        let i = find(h.as_ref(), name);
        let s: InStreamRef = h.item_stream(i).unwrap().unwrap();
        assert_eq!(s.size().unwrap(), want.len() as u64);
        assert!(read_stream_all(&s) == *want, "{name}");
        let mut rng = sz_testutil::Rng::new(9);
        for _ in 0..200 {
            let pos = rng.below(want.len() as u64) as usize;
            let len = 1 + rng.below(70000) as usize;
            let mut buf = vec![0u8; len];
            let n = s.read_full_at(pos as u64, &mut buf).unwrap();
            assert_eq!(n, len.min(want.len() - pos));
            assert!(buf[..n] == want[pos..pos + n], "{name} at {pos}+{len}");
        }
    }
}

#[test]
fn show_deleted_and_hide_system() {
    let (img, _) = build_image();
    let mut h = NtfsHandler::new();
    h.set_open_properties(&[("ld".into(), PropValue::Bool(true)), ("ls".into(), PropValue::Str("off".into()))]).unwrap();
    let s: InStreamRef = Arc::new(sz_core::stream::MemInStream::new(img));
    h.open(s, None, &sz_core::NoOpenCallback).unwrap();
    let paths: Vec<String> = (0..h.num_items()).filter_map(|i| prop_str(&h, i, PropId::Path)).collect();
    assert!(paths.iter().any(|p| p == "deleted.txt"), "{paths:?}");
    assert!(!paths.iter().any(|p| p.starts_with("[SYSTEM]")), "{paths:?}");
    let i = paths.iter().position(|p| p == "deleted.txt").unwrap() as u32;
    assert_eq!(h.item_property(i, PropId::IsDeleted).unwrap(), PropValue::Bool(true));
    assert!(h.set_open_properties(&[("zz".into(), PropValue::Empty)]).is_err());
}

#[test]
fn corrupt_lznt1_is_data_error() {
    let (mut img, _) = build_image();
    // break the first compressed chunk header of compressed.bin (cluster 500)
    let off = 500 * CLUSTER;
    img[off + 1] = 0x10; // chunk_size_order != 3
    let mut h = open_mem(create, img).unwrap();
    let i = find(h.as_ref(), "compressed.bin");
    let (_, res) = extract(h.as_mut(), Some(&[i]));
    assert_eq!(res[&i], OpResult::DataError);
}

#[test]
fn not_ntfs() {
    assert!(open_mem(create, vec![0u8; 8192]).is_err());
    let (mut img, _) = build_image();
    img[3] = b'X';
    assert!(open_mem(create, img).is_err());
    let (img, _) = build_image();
    assert!(open_mem(create, img[..100_000].to_vec()).is_err());
}

#[test]
fn matches_7zz() {
    if !have_7zz() {
        return;
    }
    let dir = scratch("ntfs");
    let (p, _) = write_image(dir.path());
    let mut h = open_path(create, &p).unwrap();
    let slt = compare_listing(h.as_ref(), &p, "NTFS", &[]);
    assert_eq!(slt.arc.get("Physical Size").map(|s| s.as_str()), Some(IMG_SIZE.to_string().as_str()));
    assert_eq!(slt.arc.get("MFT Record Size").map(|s| s.as_str()), Some("1024"));
    compare_extract_ntfs(h.as_mut(), &p);
}

/// Like `compare_extract`, but alternate streams (written by 7zz on macOS with ':' replaced)
/// are compared through `7zz e -so`.
fn compare_extract_ntfs(h: &mut dyn InArchive, arc: &std::path::Path) {
    let (data, res) = extract(h, None);
    assert!(all_ok(&res), "{res:?}");
    let exe = sz_testutil::reference_7zz().unwrap();
    for i in 0..h.num_items() {
        if is_dir(h, i) {
            continue;
        }
        let path = prop_str(h, i, PropId::Path).unwrap();
        let out = std::process::Command::new(&exe)
            .args(["e", "-so", "-tNTFS", arc.to_str().unwrap(), &path])
            .output()
            .unwrap();
        assert!(out.stdout == data[&i], "{path}: 7zz gave {} bytes, we {}", out.stdout.len(), data[&i].len());
    }
    let (ok, out) = sz_testutil::try_7zz(&["t", "-tNTFS", arc.to_str().unwrap()], None);
    assert!(ok, "{out}");
    assert!(all_ok(&test_all(h)));
}
