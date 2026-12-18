//! RPM handler tests: crafted packages (lead + signature header + header + payload),
//! compared with `reference/7zz -trpm`.

mod misc_common;

use misc_common::*;
use sz_core::{Encoder, OpResult, PropId, PropValue};
use sz_formats::rpm;

enum Val<'a> {
    Str(&'a str),
    I32(u32),
    Bin(&'a [u8]),
}

/// Header structure: magic, reserved, nindex, hsize, index entries, data.
fn rpm_header(entries: &[(u32, Val<'_>)]) -> Vec<u8> {
    let mut index = Vec::new();
    let mut data = Vec::new();
    for (tag, v) in entries {
        let (ty, count, bytes): (u32, u32, Vec<u8>) = match v {
            Val::Str(s) => {
                let mut b = s.as_bytes().to_vec();
                b.push(0);
                (6, 1, b)
            }
            Val::I32(x) => {
                while data.len() % 4 != 0 {
                    data.push(0);
                }
                (4, 1, x.to_be_bytes().to_vec())
            }
            Val::Bin(b) => (7, b.len() as u32, b.to_vec()),
        };
        index.extend_from_slice(&tag.to_be_bytes());
        index.extend_from_slice(&ty.to_be_bytes());
        index.extend_from_slice(&(data.len() as u32).to_be_bytes());
        index.extend_from_slice(&count.to_be_bytes());
        data.extend_from_slice(&bytes);
    }
    let mut h = vec![0x8E, 0xAD, 0xE8, 0x01, 0, 0, 0, 0];
    h.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    h.extend_from_slice(&(data.len() as u32).to_be_bytes());
    h.extend_from_slice(&index);
    h.extend_from_slice(&data);
    h
}

fn lead(type_: u16, cpu: u16, name: &str, os: u16, sig_type: u16) -> Vec<u8> {
    let mut l = vec![0xED, 0xAB, 0xEE, 0xDB, 3, 0];
    l.extend_from_slice(&type_.to_be_bytes());
    l.extend_from_slice(&cpu.to_be_bytes());
    let mut n = [0u8; 66];
    n[..name.len()].copy_from_slice(name.as_bytes());
    l.extend_from_slice(&n);
    l.extend_from_slice(&os.to_be_bytes());
    l.extend_from_slice(&sig_type.to_be_bytes());
    l.extend_from_slice(&[0u8; 16]);
    assert_eq!(l.len(), 96);
    l
}

fn cpio_newc(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut add = |name: &str, data: &[u8], mode: u32, ino: u32| {
        let fields = [ino, mode, 0, 0, 1, 1_700_000_000, data.len() as u32, 0, 0, 0, 0, name.len() as u32 + 1, 0];
        out.extend_from_slice(b"070701");
        for f in fields {
            out.extend_from_slice(format!("{f:08X}").as_bytes());
        }
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out.extend_from_slice(data);
        while out.len() % 4 != 0 {
            out.push(0);
        }
    };
    for (i, (n, d)) in files.iter().enumerate() {
        add(n, d, 0o100644, i as u32 + 1);
    }
    add("TRAILER!!!", &[], 0, 0);
    out
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
    let mut enc = sz_deflate::DeflateEncoder::new(false);
    enc.encode(&mut &data[..], &mut out, Some(data.len() as u64), None).unwrap();
    out.extend_from_slice(&sz_hash::crc32_update(0, data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

/// Builds an RPM. `sig_size` adds RPMSIGTAG_SIZE to the signature header.
fn build_rpm(lead_bytes: Vec<u8>, sig: bool, sig_size: bool, header: Vec<u8>, payload: &[u8]) -> Vec<u8> {
    let mut f = lead_bytes;
    if sig {
        let mut ent: Vec<(u32, Val<'_>)> = vec![(1004, Val::Bin(&[0x11; 16]))];
        let total = (header.len() + payload.len()) as u32;
        if sig_size {
            ent.insert(0, (1000, Val::I32(total)));
        }
        f.extend(rpm_header(&ent));
        while !f.len().is_multiple_of(8) {
            f.push(0);
        }
    }
    f.extend_from_slice(&header);
    f.extend_from_slice(payload);
    f
}

fn std_header<'a>(compressor: Option<&'a str>, arch: Option<&'a str>, os: Option<&'a str>) -> Vec<u8> {
    let mut e = vec![
        (1000, Val::Str("hello")),
        (1001, Val::Str("2.10")),
        (1002, Val::Str("3.fc40")),
        (1006, Val::I32(1_700_000_123)),
        (1124, Val::Str("cpio")),
    ];
    if let Some(a) = arch {
        e.push((1022, Val::Str(a)));
    }
    if let Some(o) = os {
        e.push((1021, Val::Str(o)));
    }
    if let Some(c) = compressor {
        e.push((1125, Val::Str(c)));
    }
    rpm_header(&e)
}

fn payload_gz() -> Vec<u8> {
    let a = text_bytes(5000, 1);
    let b = rand_bytes(3000, 2);
    gzip(&cpio_newc(&[("./usr/bin/hello", &b), ("./usr/share/doc/hello/README", &a)]))
}

fn variants() -> Vec<(&'static str, Vec<u8>, &'static str)> {
    let gz = payload_gz();
    let mut xz = vec![0xFD, b'7', b'z', b'X', b'Z', 0];
    xz.extend(rand_bytes(100, 9));
    let mut zst = vec![0x28, 0xb5, 0x2f, 0xfd];
    zst.extend(rand_bytes(100, 10));
    let mut bz = b"BZh9".to_vec();
    bz.extend(rand_bytes(50, 11));
    vec![
        (
            "gzip.rpm",
            build_rpm(lead(0, 1, "hello-2.10", 1, 5), true, true, std_header(Some("gzip"), Some("x86_64"), Some("linux")), &gz),
            "hello-2.10-3.fc40.x86_64.cpio.gz",
        ),
        (
            "xz.rpm",
            build_rpm(lead(0, 19, "x", 1, 5), true, true, std_header(Some("xz"), Some("aarch64"), None), &xz),
            "hello-2.10-3.fc40.aarch64.cpio.xz",
        ),
        (
            "zst_sig.rpm",
            // no compressor tag: detected from the payload signature; no RPMSIGTAG_SIZE
            build_rpm(lead(0, 22, "x", 21, 5), true, false, std_header(None, None, None), &zst),
            "hello-2.10-3.fc40.riscv64.cpio.zst",
        ),
        (
            "bz_nosig.rpm",
            build_rpm(lead(0, 77, "x", 99, 0), false, false, std_header(None, None, None), &bz),
            "hello-2.10-3.fc40.77.cpio.bz2",
        ),
        (
            "src.rpm",
            build_rpm(
                lead(1, 1, "oldname-1.0", 3, 5),
                true,
                true,
                rpm_header(&[(1124, Val::Str("cpio")), (1125, Val::Str("lzma"))]),
                &rand_bytes(64, 12),
            ),
            "oldname-1.0.src.cpio.lzma",
        ),
        (
            "zstd_tag.rpm",
            build_rpm(lead(0, 0, "x", 1, 5), true, true, std_header(Some("zstd"), Some("noarch"), None), &zst),
            "hello-2.10-3.fc40.noarch.cpio.zst",
        ),
    ]
}

#[test]
fn rpm_names() {
    for (_, data, path) in variants() {
        let h = open_mem(Box::new(rpm::RpmHandler::new()), data, None).unwrap();
        assert_eq!(h.num_items(), 1);
        assert_eq!(item_path(h.as_ref(), 0), path);
    }
}

#[test]
fn rpm_matches_7zz() {
    if !have_7zz() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for (name, data, _) in variants() {
        let path = write_fixture(dir.path(), name, &data);
        let mut h = open_file(Box::new(rpm::RpmHandler::new()), &path).unwrap();
        assert_listing_eq(h.as_ref(), &path, Some("rpm"), &[]);
        assert_extract_eq(h.as_mut(), &path, Some("rpm"), &dir.path().join(format!("out_{name}")));
    }
}

#[test]
fn rpm_payload_and_props() {
    let gz = payload_gz();
    let data = build_rpm(lead(0, 1, "x", 1, 5), true, true, std_header(Some("gzip"), Some("x86_64"), None), &gz);
    let mut h = open_mem(Box::new(rpm::RpmHandler::new()), data.clone(), None).unwrap();
    assert_eq!(h.archive_property(PropId::PhySize).unwrap(), PropValue::U64(data.len() as u64));
    assert_eq!(h.archive_property(PropId::MainSubfile).unwrap(), PropValue::U32(0));
    assert_eq!(h.archive_property(PropId::Cpu).unwrap(), PropValue::Str("x86_64".into()));
    assert_eq!(h.archive_property(PropId::HostOS).unwrap(), PropValue::Str("Linux".into()));
    assert_eq!(h.archive_property(PropId::Name).unwrap(), PropValue::Str("hello-2.10-3.fc40.x86_64.rpm".into()));
    let (d, r) = extract_all(h.as_mut());
    assert_eq!(r[&0], OpResult::Ok);
    assert_eq!(d[&0], gz);
    let s = h.item_stream(0).unwrap().unwrap();
    assert_eq!(s.size().unwrap(), gz.len() as u64);

    // truncated payload: unexpected end
    let mut h = open_mem(Box::new(rpm::RpmHandler::new()), data[..data.len() - 10].to_vec(), None).unwrap();
    let (_, r) = extract(h.as_mut(), None, true);
    assert_eq!(r[&0], OpResult::UnexpectedEnd);
}

#[test]
fn rpm_rejects() {
    let mut l = lead(0, 1, "x", 1, 5);
    l[4] = 2; // major < 3
    assert!(open_mem(Box::new(rpm::RpmHandler::new()), build_rpm(l, true, true, std_header(None, None, None), b"payload"), None).is_err());
    let l = lead(0, 1, "x", 1, 7); // unknown signature type
    assert!(
        open_mem(Box::new(rpm::RpmHandler::new()), build_rpm(l, false, false, std_header(None, None, None), b"payload"), None).is_err()
    );
    // no payload bytes (6-byte payload signature can't be read)
    let l = lead(0, 1, "x", 1, 0);
    assert!(open_mem(Box::new(rpm::RpmHandler::new()), build_rpm(l, false, false, std_header(None, None, None), b"ab"), None).is_err());
}

/// Optional check on real packages: `SZ_REAL_RPM=/path/a.rpm:/path/b.rpm cargo test ...`.
#[test]
fn rpm_real_files_env() {
    let Ok(list) = std::env::var("SZ_REAL_RPM") else { return };
    if !have_7zz() {
        return;
    }
    for p in list.split(':').filter(|s| !s.is_empty()) {
        let path = std::path::Path::new(p);
        let mut h = open_file(Box::new(rpm::RpmHandler::new()), path).unwrap();
        assert_listing_eq(h.as_ref(), path, Some("rpm"), &["Tail Size"]);
        let dir = tempfile::tempdir().unwrap();
        assert_extract_eq(h.as_mut(), path, Some("rpm"), dir.path());
        eprintln!("ok: {p}");
    }
}
