//! UEFI handler tests: firmware volumes / capsules built in test code (FFS files, every section
//! kind 7-Zip parses, LZMA and EFI/Tiano (LZH) compressed sections, nested volumes, Intel ME
//! descriptor), compared with `reference/7zz` (UEFIf / UEFIc).

mod misc_common;

use misc_common::*;
use std::path::Path;
use sz_core::{InArchive, OpResult, PropId, PropValue};
use sz_formats::uefi::UefiHandler;

// ---------------------------------------------------------------- builders

const FFS2: [u8; 16] = [0x78, 0xE5, 0x8C, 0x8C, 0x3D, 0x8A, 0x1C, 0x4F, 0x99, 0x35, 0x89, 0x61, 0x85, 0xC3, 0x2D, 0xD3];
const FFS1: [u8; 16] = [0xD9, 0x54, 0x93, 0x7A, 0x68, 0x04, 0x4A, 0x44, 0x81, 0xCE, 0x0B, 0xF6, 0x17, 0xD8, 0x90, 0xDF];
const LZMA_GUID: [u8; 16] = [0x98, 0x58, 0x4E, 0xEE, 0x14, 0x39, 0x59, 0x42, 0x9D, 0x6E, 0xDC, 0x7B, 0xD7, 0x94, 0x03, 0xCF];
const CRC_GUID: [u8; 16] = [0xB0, 0xCD, 0x1B, 0xFC, 0x31, 0x7D, 0xAA, 0x49, 0x93, 0x6A, 0xA4, 0x60, 0x0D, 0x9D, 0xD0, 0x83];
const TOPFILE_GUID: [u8; 16] = [0x2E, 0x06, 0xA0, 0x1B, 0x79, 0xC7, 0x82, 0x45, 0x85, 0x66, 0x33, 0x6A, 0xE8, 0xF7, 0x8F, 0x09];
const CAPSULE: [u8; 16] = [0xBD, 0x86, 0x66, 0x3B, 0x76, 0x0D, 0x30, 0x40, 0xB7, 0x0E, 0xB5, 0x51, 0x9E, 0x2F, 0xC5, 0xA0];
const CAPSULE_UEFI: [u8; 16] = [0xB9, 0x82, 0x91, 0x53, 0xB5, 0xAB, 0x91, 0x43, 0xB6, 0x9A, 0xE3, 0xA9, 0x43, 0xF7, 0x2F, 0xCC];
const CAPSULE2: [u8; 16] = [0x8B, 0xA6, 0x3C, 0x4A, 0x23, 0x77, 0xFB, 0x48, 0x80, 0x3D, 0x57, 0x8C, 0xC1, 0xFE, 0xC4, 0x4D];

fn guid(seed: u64) -> [u8; 16] {
    rand_bytes(16, seed).try_into().unwrap()
}

fn utf16z(s: &str) -> Vec<u8> {
    let mut v: Vec<u8> = s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    v.extend_from_slice(&[0, 0]);
    v
}

/// One section (24-bit size + type + data).
fn sect(typ: u8, data: &[u8]) -> Vec<u8> {
    let size = 4 + data.len() as u32;
    let mut v = size.to_le_bytes()[..3].to_vec();
    v.push(typ);
    v.extend_from_slice(data);
    v
}

/// Concatenates sections with 4-byte alignment (no padding after the last one).
fn sects(list: &[Vec<u8>]) -> Vec<u8> {
    let mut v = Vec::new();
    for s in list {
        while v.len() % 4 != 0 {
            v.push(0);
        }
        v.extend_from_slice(s);
    }
    v
}

fn lzma_raw(data: &[u8], dict: u32, end_mark: bool) -> Vec<u8> {
    let props = sz_lzma::lzma_enc::LzmaEncProps { dict_size: dict, ..Default::default() };
    let (p, s) = sz_lzma::lzma_enc::lzma_encode(data, &props, end_mark).unwrap();
    let mut v = p.to_vec();
    v.extend_from_slice(&(data.len() as u64).to_le_bytes());
    v.extend_from_slice(&s);
    v
}

/// COMPRESSION section.
fn compression_sect(ctype: u8, inner: &[u8], lzma_prefix: bool) -> Vec<u8> {
    let mut d = (inner.len() as u32).to_le_bytes().to_vec();
    d.push(ctype);
    match ctype {
        0 => d.extend_from_slice(inner),
        1 => d.extend_from_slice(&tiano(inner, 1 << 19)),
        3 => {
            d[4] = 1;
            d.extend_from_slice(&tiano(inner, 1 << 14));
        }
        _ => {
            if lzma_prefix {
                d.extend_from_slice(&[(inner.len() & 0xFF) as u8, (inner.len() >> 8) as u8, 0, 0x10]);
                d.extend_from_slice(&lzma_raw(inner, 1 << 16, false));
            } else {
                d.extend_from_slice(&lzma_raw(inner, 1 << 23, false));
            }
        }
    }
    sect(1, &d)
}

/// EFI / Tiano compressed body: packSize, unpackSize, LZH stream, 0 byte.
fn tiano(data: &[u8], dict: usize) -> Vec<u8> {
    let mut s = lzh_encode(data, dict, 300);
    s.push(0);
    let mut v = (s.len() as u32).to_le_bytes().to_vec();
    v.extend_from_slice(&(data.len() as u32).to_le_bytes());
    v.extend_from_slice(&s);
    v
}

/// GUID_DEFINED section.
fn guid_sect(g: &[u8; 16], attrib: u16, props: &[u8], data: &[u8]) -> Vec<u8> {
    let mut d = g.to_vec();
    d.extend_from_slice(&(24 + props.len() as u16).to_le_bytes());
    d.extend_from_slice(&attrib.to_le_bytes());
    d.extend_from_slice(props);
    d.extend_from_slice(data);
    sect(2, &d)
}

/// FFS file with valid header checksum / state.
fn ffs_file(g: &[u8; 16], typ: u8, attrib: u8, data: &[u8]) -> Vec<u8> {
    let tail = if attrib & 1 != 0 { 2 } else { 0 };
    let size = 24 + data.len() as u32 + tail;
    let mut v = g.to_vec();
    v.extend_from_slice(&[0, 0xAA, typ, attrib]);
    v.extend_from_slice(&size.to_le_bytes()[..3]);
    v.push(0xF8); // state: DATA_VALID (erase polarity 1)
    v.extend_from_slice(data);
    let sum = |v: &[u8], skip: &[usize]| -> u8 {
        let mut s = 0u8;
        for (i, &b) in v.iter().enumerate() {
            if !skip.contains(&i) {
                s = s.wrapping_add(b);
            }
        }
        s
    };
    let s = sum(&v[..24], &[0x17, 0x11]);
    v[0x10] = 0u8.wrapping_sub(s);
    if attrib & 0x40 != 0 {
        v[0x11] = 0;
        let s = sum(&v, &[0x17]);
        v[0x11] = 0u8.wrapping_sub(s);
    }
    if tail != 0 {
        let r = !(v[0x10] as u16 | ((v[0x11] as u16) << 8));
        v.extend_from_slice(&r.to_le_bytes());
    }
    v
}

/// Firmware volume containing `files` (8-byte aligned), padded with 0xFF to `size`.
fn volume(fs: &[u8; 16], files: &[Vec<u8>], extra_tail: &[u8], size: usize) -> Vec<u8> {
    let mut v = vec![0u8; 16];
    v.extend_from_slice(fs);
    v.extend_from_slice(&(size as u64).to_le_bytes());
    v.extend_from_slice(b"_FVH");
    v.extend_from_slice(&0x0004_FEFFu32.to_le_bytes());
    v.extend_from_slice(&0x48u16.to_le_bytes());
    v.extend_from_slice(&[0, 0]); // checksum
    v.extend_from_slice(&[0, 0, 0, 2]);
    v.extend_from_slice(&((size / 0x10) as u32).to_le_bytes());
    v.extend_from_slice(&0x10u32.to_le_bytes());
    v.extend_from_slice(&[0; 8]);
    assert_eq!(v.len(), 0x48);
    let mut s: u16 = 0;
    for c in v.chunks(2) {
        s = s.wrapping_add(u16::from_le_bytes([c[0], c[1]]));
    }
    v[0x32..0x34].copy_from_slice(&0u16.wrapping_sub(s).to_le_bytes());
    for f in files {
        while !v.len().is_multiple_of(8) {
            v.push(0xFF);
        }
        v.extend_from_slice(f);
    }
    v.extend_from_slice(extra_tail);
    assert!(v.len() <= size, "volume too small: {} > {size}", v.len());
    v.resize(size, 0xFF);
    v
}

fn pe_stub(len: usize) -> Vec<u8> {
    let mut d = vec![0u8; len];
    d[0] = b'M';
    d[1] = b'Z';
    d[0x3C] = 0x80;
    d[0x80..0x84].copy_from_slice(b"PE\0\0");
    for (i, b) in d.iter_mut().enumerate().skip(0x100) {
        *b = (i * 7) as u8;
    }
    d
}

fn depex(n: usize) -> Vec<u8> {
    let mut d = Vec::new();
    for i in 0..n {
        d.push(2); // PUSH
        d.extend_from_slice(&guid(100 + i as u64));
        if i > 0 {
            d.push(3); // AND
        }
    }
    d.push(8); // END
    d
}

fn inner_volume() -> Vec<u8> {
    let f = ffs_file(&guid(50), 1, 0, &text_bytes(300, 50));
    let d = ffs_file(&guid(51), 7, 0, &sects(&[sect(0x15, &utf16z("Inner")), sect(0x10, &rand_bytes(64, 51))]));
    volume(&FFS1, &[f, d], &[], 0x400)
}

/// The main test volume.
fn main_volume() -> Vec<u8> {
    let (files, junk) = main_files();
    volume(&FFS2, &files, &junk, 0x10000)
}

fn main_files() -> (Vec<Vec<u8>>, Vec<u8>) {
    let mut files = Vec::new();
    // 1. driver: UI, VERSION, PE32, DXE_DEPEX, RAW(png), FREEFORM_SUBTYPE_GUID
    let mut png = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    png.extend_from_slice(&rand_bytes(100, 2));
    let mut ff_sub = guid(3).to_vec();
    ff_sub.extend_from_slice(b"subtype guid payload");
    let mut ver = 5u16.to_le_bytes().to_vec();
    ver.extend_from_slice(&utf16z("1.0.5"));
    files.push(ffs_file(
        &guid(1),
        7,
        0,
        &sects(&[
            sect(0x15, &utf16z("MyDriver")),
            sect(0x14, &ver),
            sect(0x10, &pe_stub(600)),
            sect(0x13, &depex(2)),
            sect(0x19, &png),
            sect(0x18, &ff_sub),
        ]),
    ));
    // 2. application: LZMA compression section (with and without size prefix)
    let inner = sects(&[sect(0x10, &pe_stub(700)), sect(0x15, &utf16z("App"))]);
    files.push(ffs_file(&guid(4), 9, 0, &sects(&[compression_sect(2, &inner, false)])));
    let inner = sects(&[sect(0x19, &text_bytes(2000, 5)), sect(0x12, &rand_bytes(90, 6))]);
    files.push(ffs_file(&guid(5), 9, 0, &sects(&[compression_sect(2, &inner, true)])));
    // 3. freeform: COPY compression + GUID LZMA
    let copy_inner = sects(&[sect(0x19, &rand_bytes(33, 7)), sect(0x19, &rand_bytes(34, 8))]);
    let lz_inner = sects(&[sect(0x19, &text_bytes(5000, 9)), sect(0x16, &rand_bytes(17, 10))]);
    files.push(ffs_file(
        &guid(6),
        2,
        0,
        &sects(&[compression_sect(0, &copy_inner, false), guid_sect(&LZMA_GUID, 1, &[], &lzma_raw(&lz_inner, 1 << 20, true))]),
    ));
    // 4. DXE core: CRC32 guided section, unknown guided section with props, PEI depex (long)
    let crc_inner = sects(&[sect(0x10, &rand_bytes(120, 11))]);
    let crc = sz_hash::crc32_update(0, &crc_inner).to_le_bytes();
    let unk_inner = sects(&[sect(0x19, &rand_bytes(44, 12))]);
    files.push(ffs_file(
        &guid(7),
        5,
        0,
        &sects(&[
            guid_sect(&CRC_GUID, 2, &crc, &crc_inner),
            guid_sect(&guid(8), 1, &[1, 2, 3, 4, 5, 6, 7, 8], &unk_inner),
            sect(0x1B, &depex(30)),
        ]),
    ));
    // 5. volume image file with nested FV section
    files.push(ffs_file(&guid(9), 0x0B, 0, &sects(&[sect(0x17, &inner_volume())])));
    // 6. raw file, raw file holding a volume, pad files
    files.push(ffs_file(&TOPFILE_GUID, 1, 0, &text_bytes(500, 13)));
    files.push(ffs_file(&guid(14), 1, 0, &inner_volume()));
    files.push(ffs_file(&guid(15), 0xF0, 0, &[0xFF; 64]));
    files.push(ffs_file(&guid(16), 0xF0, 0, &rand_bytes(40, 16)));
    // 7. checksum + tail attributes, recovery
    files.push(ffs_file(&guid(17), 6, 0x40 | 0x02, &sects(&[sect(0x10, &rand_bytes(50, 17))])));
    files.push(ffs_file(&guid(18), 6, 0x01, &sects(&[sect(0x10, &rand_bytes(51, 18))])));
    // 8. same first 4 GUID bytes as file 1 -> full GUID name
    let mut g = guid(1);
    g[15] ^= 0x55;
    files.push(ffs_file(&g, 3, 0, &sects(&[sect(0x10, &rand_bytes(52, 19)), sect(0x19, &rand_bytes(53, 20))])));
    // 9. Tiano and EFI LZH compressed sections
    let lzh_inner = sects(&[sect(0x19, &text_bytes(3000, 21)), sect(0x15, &utf16z("TianoUI"))]);
    files.push(ffs_file(&guid(22), 7, 0, &sects(&[compression_sect(1, &lzh_inner, false)])));
    let efi_inner = sects(&[sect(0x19, &text_bytes(1500, 23))]);
    files.push(ffs_file(&guid(24), 7, 0, &sects(&[compression_sect(3, &efi_inner, false)])));
    // 10. RAW section holding a PE that FindExt accepts, and a wav
    let mut wav = b"RIFF\x10\0\0\0WAVEfmt ".to_vec();
    wav.extend_from_slice(&rand_bytes(80, 25));
    files.push(ffs_file(&guid(25), 7, 0, &sects(&[sect(0x19, &pe_stub(600)), sect(0x19, &wav)])));
    let mut junk = vec![0xFF; 40];
    junk.extend_from_slice(b"JUNK DATA");
    (files, junk)
}

#[test]
fn uefi_each_file_opens() {
    let (files, _) = main_files();
    for (i, f) in files.iter().enumerate() {
        let v = volume(&FFS2, std::slice::from_ref(f), &[], 0x4000);
        assert!(open_mem(Box::new(UefiHandler::new(false)), v, None).is_ok(), "file {i}");
    }
    for n in 1..=files.len() {
        let v = volume(&FFS2, &files[..n], &[], 0x10000);
        assert!(open_mem(Box::new(UefiHandler::new(false)), v, None).is_ok(), "prefix {n}");
    }
}

/// Volume with a file whose sections are broken ([ERROR] item + headers error).
fn error_volume() -> Vec<u8> {
    let mut bad = sect(0x19, &[1, 2, 3, 4]);
    bad[0] = 0x80; // section size larger than the file
    let files = vec![ffs_file(&guid(30), 2, 0, &bad), ffs_file(&guid(31), 7, 0, &sects(&[sect(0x10, &rand_bytes(20, 31))]))];
    volume(&FFS2, &files, &[], 0x200)
}

fn capsule_v1(body: &[u8]) -> Vec<u8> {
    let mut v = CAPSULE.to_vec();
    let strings_off = 80u32;
    let mut strings = Vec::new();
    let author_off = strings_off;
    strings.extend_from_slice(&utf16z("Some Author"));
    strings.extend_from_slice(&[0, 0]);
    let rev_off = strings_off + strings.len() as u32;
    strings.extend_from_slice(&utf16z("Rev 1"));
    strings.extend_from_slice(&utf16z("line2"));
    strings.extend_from_slice(&[0, 0]);
    let short_off = strings_off + strings.len() as u32;
    strings.extend_from_slice(&utf16z("Short"));
    strings.extend_from_slice(&[0, 0]);
    while strings.len() % 16 != 0 {
        strings.push(0);
    }
    let body_off = strings_off + strings.len() as u32;
    let total = body_off + body.len() as u32;
    for x in [80u32, 0, total, 0, 0, 0, 0, 0, 0, body_off, 0, author_off, rev_off, short_off, 0, 0] {
        v.extend_from_slice(&x.to_le_bytes());
    }
    assert_eq!(v.len(), 80);
    v.extend_from_slice(&strings);
    v.extend_from_slice(body);
    v
}

fn capsule_uefi(body: &[u8]) -> Vec<u8> {
    let mut v = CAPSULE_UEFI.to_vec();
    let hs = 0x20u32;
    for x in [hs, 0x10000, hs + body.len() as u32, 0] {
        v.extend_from_slice(&x.to_le_bytes());
    }
    v.extend_from_slice(body);
    v
}

fn capsule2(body: &[u8]) -> Vec<u8> {
    let mut v = CAPSULE2.to_vec();
    let hs = 0x20u32;
    for x in [hs, 0, hs + body.len() as u32] {
        v.extend_from_slice(&x.to_le_bytes());
    }
    v.extend_from_slice(&(hs as u16).to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.resize(hs as usize, 0);
    v.extend_from_slice(body);
    v
}

fn intel_me_body() -> Vec<u8> {
    let mut b = vec![0xFF; 16];
    b.extend_from_slice(&[0x5A, 0xA5, 0xF0, 0x0F]);
    b.extend_from_slice(&0x0004_0000u32.to_le_bytes()); // regAddr 0x40
    b.resize(0x40, 0);
    let regions: [u32; 8] = [0x0000_0000, 0x0002_0001, 0x0000_0FFF, 0x0000_0FFF, 0x0000_0FFF, 0x0001_0002, 0, 0x0000_0001];
    for r in regions {
        b.extend_from_slice(&r.to_le_bytes());
    }
    b.resize(3 * 4096, 0x11);
    for (i, x) in b.iter_mut().enumerate().skip(4096) {
        *x = (i % 251) as u8;
    }
    b
}

// ---------------------------------------------------------------- comparison

fn check(data: &[u8], name: &str, ty: &str, capsule: bool) {
    let tmp = tempfile::tempdir().unwrap();
    let p = write_fixture(tmp.path(), name, data);
    let mut h = open_file(Box::new(UefiHandler::new(capsule)), &p).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_listing_eq_ml(h.as_ref(), &p, Some(ty), &[]);
    assert_extract_eq(h.as_mut(), &p, Some(ty), &tmp.path().join("x"));
    let (_, r) = extract(h.as_mut(), None, true);
    assert!(all_ok(&r));
}

#[test]
fn uefi_volume_matches_7zz() {
    let v = main_volume();
    let h = open_mem(Box::new(UefiHandler::new(false)), v.clone(), None).unwrap();
    assert!(h.num_items() > 20);
    assert_eq!(h.archive_property(PropId::Method).unwrap(), PropValue::Str("COPY LZH LZMA".into()));
    if !have_7zz() {
        return;
    }
    check(&v, "main.fv", "UEFIf", false);
    check(&inner_volume(), "inner.fv", "UEFIf", false);
}

#[test]
fn uefi_error_volume_matches_7zz() {
    let v = error_volume();
    let h = open_mem(Box::new(UefiHandler::new(false)), v.clone(), None).unwrap();
    assert!(matches!(h.archive_property(PropId::ErrorFlags).unwrap(), PropValue::U32(_)));
    assert!((0..h.num_items()).any(|i| item_path(h.as_ref(), i).starts_with("[ERROR]")));
    if have_7zz() {
        // 7zz reports "Headers Error" (non-zero exit), so compare listing and bytes by hand.
        let tmp = tempfile::tempdir().unwrap();
        let p = write_fixture(tmp.path(), "err.fv", &v);
        let mut h = open_file(Box::new(UefiHandler::new(false)), &p).unwrap();
        assert_listing_eq_ml(h.as_ref(), &p, Some("UEFIf"), &[]);
        let r = ref_listing(&p, Some("UEFIf"));
        assert!(r.raw.contains("Headers Error"));
        let out = tmp.path().join("x");
        let (_ok, log) = run_7zz_utc(&["x", "-y", &format!("-o{}", out.display()), "-tUEFIf", p.to_str().unwrap()]);
        let (data, res) = extract_all(h.as_mut());
        assert!(all_ok(&res));
        for i in 0..h.num_items() {
            if is_dir(h.as_ref(), i) {
                continue;
            }
            let theirs = std::fs::read(out.join(item_path(h.as_ref(), i))).unwrap_or_else(|e| panic!("{e}\n{log}"));
            assert_eq!(data[&i], theirs);
        }
    }
}

#[test]
fn uefi_capsules_match_7zz() {
    let body = main_volume();
    let c1 = capsule_v1(&body);
    let h = open_mem(Box::new(UefiHandler::new(true)), c1.clone(), None).unwrap();
    let c = h.archive_property(PropId::Comment).unwrap();
    assert_eq!(c, PropValue::Str("\nAuthor: Some Author\nRevision: Rev 1\nline2\nShort Description: Short".into()));
    assert!(open_mem(Box::new(UefiHandler::new(false)), c1.clone(), None).is_err());
    if !have_7zz() {
        return;
    }
    check(&c1, "c1.scap", "UEFIc", true);
    check(&capsule_uefi(&inner_volume()), "c2.scap", "UEFIc", true);
    check(&capsule2(&inner_volume()), "c3.scap", "UEFIc", true);
    check(&capsule_uefi(&intel_me_body()), "me.scap", "UEFIc", true);
    // body that is not a FFS volume: single [VOL] item
    let mut nonffs = vec![0u8; 0x100];
    nonffs[16..32].copy_from_slice(&guid(77));
    check(&capsule_uefi(&nonffs), "nv.scap", "UEFIc", true);
}

#[test]
fn uefi_rejects_bad_input() {
    let mut v = main_volume();
    v[0x32] ^= 1; // header checksum
    assert!(open_mem(Box::new(UefiHandler::new(false)), v, None).is_err());
    let mut v = main_volume();
    v[0x48 + 0x10] ^= 1; // first file header checksum
    assert!(open_mem(Box::new(UefiHandler::new(false)), v, None).is_err());
    // capsule with sequence number != 0 -> E_NOTIMPL -> not archive
    let mut c = capsule_v1(&inner_volume());
    c[0x1C] = 1;
    assert!(open_mem(Box::new(UefiHandler::new(true)), c, None).is_err());
    assert!(open_mem(Box::new(UefiHandler::new(true)), vec![0; 100], None).is_err());
}

#[test]
fn uefi_item_streams_and_data() {
    let v = main_volume();
    let mut h = open_mem(Box::new(UefiHandler::new(false)), v, None).unwrap();
    let (data, res) = extract_all(h.as_mut());
    assert!(res.values().all(|&r| r == OpResult::Ok));
    // the decompressed LZMA text must appear as an item
    let want = text_bytes(5000, 9);
    assert!(data.values().any(|d| *d == want));
    let want = text_bytes(3000, 21);
    assert!(data.values().any(|d| *d == want), "Tiano section");
    let want = text_bytes(1500, 23);
    assert!(data.values().any(|d| *d == want), "EFI section");
    for i in 0..h.num_items() {
        if is_dir(h.as_ref(), i) {
            assert!(h.item_stream(i).unwrap().is_none());
            continue;
        }
        let s = h.item_stream(i).unwrap().unwrap();
        let mut b = vec![0u8; s.size().unwrap() as usize];
        s.read_exact_at(0, &mut b).unwrap();
        assert_eq!(&b, &data[&i]);
    }
}

/// Like `assert_listing_eq`, but trims the trailing '\n' of multi-line values (7zz's multi-line
/// printer drops the last empty line) and ignores Tail Size / errors.
pub fn assert_listing_eq_ml(h: &dyn InArchive, path: &Path, arc_type: Option<&str>, ignore: &[&str]) {
    let norm = |f: Fields| -> Fields {
        f.into_iter()
            .filter(|(n, _)| !ignore.contains(&n.as_str()))
            .map(|(n, v)| if v.contains('\n') { (n, v.trim_end_matches('\n').to_string()) } else { (n, v) })
            .collect()
    };
    let r = ref_listing(path, arc_type);
    let ref_arc: Fields = norm(r.arc.clone())
        .into_iter()
        .filter(|(n, _)| n != "Path" && n != "Type" && n != "Tail Size" && !n.starts_with("ERROR") && !n.starts_with("WARNING"))
        .collect();
    let ours_arc: Fields = norm(our_arc_props(h)).into_iter().map(|(n, v)| (n, v.trim_start_matches('\n').to_string())).collect();
    let ref_arc: Fields = ref_arc.into_iter().map(|(n, v)| (n, v.trim_start_matches('\n').to_string())).collect();
    assert_eq!(ours_arc, ref_arc, "archive props differ; 7zz output:\n{}", r.raw);
    let ours: Vec<Fields> = our_items(h).into_iter().map(norm).collect();
    let refs: Vec<Fields> = r.items.into_iter().map(norm).collect();
    assert_eq!(ours.len(), refs.len(), "item count differs; 7zz output:\n{}", r.raw);
    for (i, (a, b)) in ours.iter().zip(refs.iter()).enumerate() {
        assert_eq!(a, b, "item {i} differs; 7zz output:\n{}", r.raw);
    }
}

// ---------------------------------------------------------------- test-only LZH encoder
// (copied from crates/sz-implode/tests/common/mod.rs)

use std::collections::HashMap;
/// MSB-first bit writer.
#[derive(Default)]
pub struct BitWriterM {
    pub out: Vec<u8>,
    cur: u32,
    n: u32,
}

impl BitWriterM {
    pub fn write(&mut self, v: u32, bits: u32) {
        for i in (0..bits).rev() {
            self.cur = (self.cur << 1) | ((v >> i) & 1);
            self.n += 1;
            if self.n == 8 {
                self.out.push(self.cur as u8);
                self.cur = 0;
                self.n = 0;
            }
        }
    }
    pub fn finish(mut self) -> Vec<u8> {
        if self.n > 0 {
            self.out.push((self.cur << (8 - self.n)) as u8);
        }
        self.out
    }
}

// ---------------------------------------------------------------- LZH / ARJ test encoders

/// Huffman code lengths (max 16) for `freqs`; symbols with freq 0 get length 0.
/// Requires at least 2 used symbols. The result is a complete prefix code.
pub fn huff_lengths(freqs: &[u32], max_len: u8) -> Vec<u8> {
    let mut f: Vec<u64> = freqs.iter().map(|&x| x as u64).collect();
    loop {
        let used: Vec<usize> = (0..f.len()).filter(|&i| f[i] > 0).collect();
        assert!(used.len() >= 2);
        // simple O(n^2) Huffman
        let mut nodes: Vec<(u64, Vec<usize>)> = used.iter().map(|&i| (f[i], vec![i])).collect();
        let mut lens = vec![0u8; f.len()];
        while nodes.len() > 1 {
            nodes.sort_by_key(|n| std::cmp::Reverse(n.0));
            let a = nodes.pop().unwrap();
            let b = nodes.pop().unwrap();
            let mut syms = a.1;
            syms.extend(b.1);
            for &s in &syms {
                lens[s] += 1;
            }
            nodes.push((a.0 + b.0, syms));
        }
        if lens.iter().all(|&l| l <= max_len) {
            return lens;
        }
        for x in f.iter_mut() {
            if *x > 0 {
                *x = (*x).div_ceil(2);
            }
        }
    }
}

/// Canonical MSB-first codes (deflate style) for `lens`.
pub fn canonical_codes(lens: &[u8]) -> Vec<u32> {
    let mut count = [0u32; 33];
    for &l in lens {
        count[l as usize] += 1;
    }
    count[0] = 0;
    let mut next = [0u32; 33];
    let mut code = 0u32;
    for b in 1..33 {
        code = (code + count[b - 1]) << 1;
        next[b] = code;
    }
    lens.iter()
        .map(|&l| {
            if l == 0 {
                0
            } else {
                let c = next[l as usize];
                next[l as usize] += 1;
                c
            }
        })
        .collect()
}

#[derive(Clone, Copy)]
pub enum Tok {
    Lit(u8),
    /// (len, dist - 1)
    Match(u32, u32),
}

/// Greedy LZ77 tokenizer.
pub fn lz_tokens(data: &[u8], window: usize, min_len: usize, max_len: usize, max_dist_m1: usize) -> Vec<Tok> {
    let mut head: HashMap<[u8; 3], Vec<usize>> = HashMap::new();
    let mut toks = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let mut best = (0usize, 0usize);
        if pos + 3 <= data.len()
            && let Some(c) = head.get(&[data[pos], data[pos + 1], data[pos + 2]])
        {
            for &cand in c.iter().rev().take(24) {
                if pos - cand > window || pos - cand - 1 > max_dist_m1 {
                    break;
                }
                let mut l = 0;
                while pos + l < data.len() && l < max_len && data[cand + l] == data[pos + l] {
                    l += 1;
                }
                if l > best.0 {
                    best = (l, pos - cand - 1);
                }
            }
        }
        let step = if best.0 >= min_len {
            toks.push(Tok::Match(best.0 as u32, best.1 as u32));
            best.0
        } else {
            toks.push(Tok::Lit(data[pos]));
            1
        };
        for p in pos..pos + step {
            if p + 3 <= data.len() {
                head.entry([data[p], data[p + 1], data[p + 2]]).or_default().push(p);
            }
        }
        pos += step;
    }
    toks
}

fn write_pt_len(w: &mut BitWriterM, c: u8) {
    if c < 7 {
        w.write(c as u32, 3);
    } else {
        w.write(7, 3);
        for _ in 7..c {
            w.write(1, 1);
        }
        w.write(0, 1);
    }
}

/// Writes a T or P table (ReadTP format). `lens` with trailing zeros trimmed by the caller.
fn write_tp(w: &mut BitWriterM, lens: &[u8], num_bits: u32, spec: i32) {
    let used = lens.iter().filter(|&&l| l > 0).count();
    if used < 2 {
        let s = lens.iter().position(|&l| l > 0).unwrap_or(0);
        w.write(0, num_bits);
        w.write(s as u32, num_bits);
        return;
    }
    let n = lens.iter().rposition(|&l| l > 0).unwrap() + 1;
    w.write(n as u32, num_bits);
    let mut i = 0;
    while i < n {
        write_pt_len(w, lens[i]);
        i += 1;
        if i as i32 == spec {
            let mut k = 0;
            while k < 3 && i + k < n && lens[i + k] == 0 {
                k += 1;
            }
            w.write(k as u32, 2);
            i += k;
        }
    }
}

const LZH_NC: usize = 510;
const LZH_NT: usize = 19;

/// LZH -lh4-..-lh7- encoder (also ARJ methods 1..3 with dict 26624).
/// `block_tokens`: max tokens per block (tests multiple blocks).
pub fn lzh_encode(data: &[u8], dict_size: usize, block_tokens: usize) -> Vec<u8> {
    let pbit = if dict_size <= (1 << 14) { 4 } else { 5 };
    let np = {
        let mut b = 0;
        while (1usize << b) < dict_size {
            b += 1;
        }
        b + 1
    };
    let toks = lz_tokens(data, dict_size, 3, 256, dict_size - 1);
    let mut w = BitWriterM::default();
    for blk in toks.chunks(block_tokens.max(1)) {
        w.write(blk.len() as u32, 16);
        let mut cf = vec![0u32; LZH_NC];
        let mut pf = vec![0u32; np];
        let pclass = |d: u32| -> usize { if d == 0 { 0 } else { 32 - d.leading_zeros() as usize } };
        for t in blk {
            match *t {
                Tok::Lit(b) => cf[b as usize] += 1,
                Tok::Match(l, d) => {
                    cf[256 + l as usize - 3] += 1;
                    pf[pclass(d)] += 1;
                }
            }
        }
        let c_used = cf.iter().filter(|&&f| f > 0).count();
        let c_lens = if c_used >= 2 { huff_lengths(&cf, 16) } else { vec![0u8; LZH_NC] };
        // T symbols for C lens
        let mut tsyms: Vec<(u8, u32, u32)> = Vec::new(); // (sym, extra, extra_bits)
        if c_used >= 2 {
            let n = c_lens.iter().rposition(|&l| l > 0).unwrap() + 1;
            let mut i = 0;
            while i < n {
                if c_lens[i] == 0 {
                    let mut run = 0;
                    while i + run < n && c_lens[i + run] == 0 {
                        run += 1;
                    }
                    let mut r = run;
                    while r > 0 {
                        if r >= 20 {
                            let k = r.min(531);
                            tsyms.push((2, (k - 20) as u32, 9));
                            r -= k;
                        } else if r >= 3 {
                            let k = r.min(18);
                            tsyms.push((1, (k - 3) as u32, 4));
                            r -= k;
                        } else {
                            tsyms.push((0, 0, 0));
                            r -= 1;
                        }
                    }
                    i += run;
                } else {
                    tsyms.push((c_lens[i] + 2, 0, 0));
                    i += 1;
                }
            }
            let mut tf = vec![0u32; LZH_NT];
            for &(s, _, _) in &tsyms {
                tf[s as usize] += 1;
            }
            let t_used = tf.iter().filter(|&&f| f > 0).count();
            let t_lens = if t_used >= 2 { huff_lengths(&tf, 16) } else { tf.iter().map(|&f| (f > 0) as u8).collect() };
            write_tp(&mut w, &t_lens, 5, 3);
            let t_codes = canonical_codes(&t_lens);
            w.write(n as u32, 9);
            for &(s, e, eb) in &tsyms {
                if t_used >= 2 {
                    w.write(t_codes[s as usize], t_lens[s as usize] as u32);
                }
                if eb > 0 {
                    w.write(e, eb);
                }
            }
        } else {
            // special forms: T table single symbol, C table single symbol
            w.write(0, 5);
            w.write(0, 5);
            let s = cf.iter().position(|&f| f > 0).unwrap();
            w.write(0, 9);
            w.write(s as u32, 9);
        }
        let p_used = pf.iter().filter(|&&f| f > 0).count();
        let p_lens = if p_used >= 2 { huff_lengths(&pf, 16) } else { pf.iter().map(|&f| (f > 0) as u8).collect() };
        write_tp(&mut w, &p_lens, pbit, -1);
        let c_codes = canonical_codes(&c_lens);
        let p_codes = canonical_codes(&p_lens);
        for t in blk {
            let (csym, m) = match *t {
                Tok::Lit(b) => (b as usize, None),
                Tok::Match(l, d) => (256 + l as usize - 3, Some(d)),
            };
            if c_used >= 2 {
                w.write(c_codes[csym], c_lens[csym] as u32);
            }
            if let Some(d) = m {
                let p = pclass(d);
                if p_used >= 2 {
                    w.write(p_codes[p], p_lens[p] as u32);
                }
                if p > 1 {
                    w.write(d - (1 << (p - 1)), (p - 1) as u32);
                }
            }
        }
    }
    w.finish()
}

/// Writes the generated fixtures to $UEFI_DUMP_DIR (debug aid).
#[test]
fn uefi_dump_fixtures() {
    let Ok(dir) = std::env::var("UEFI_DUMP_DIR") else { return };
    let dir = Path::new(&dir);
    std::fs::write(dir.join("main.fv"), main_volume()).unwrap();
    std::fs::write(dir.join("inner.fv"), inner_volume()).unwrap();
    std::fs::write(dir.join("err.fv"), error_volume()).unwrap();
    std::fs::write(dir.join("c1.scap"), capsule_v1(&main_volume())).unwrap();
}
