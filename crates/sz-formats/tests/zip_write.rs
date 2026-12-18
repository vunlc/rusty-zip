//! Writing zip archives: round trips, 7zz acceptance and byte identity with `7zz -mmt=1`.

mod zip_common;
use std::io::Cursor;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::AtomicU64;
use sz_core::{InArchive, OutArchive, PropId, PropValue, UpdateItem};
use sz_formats::zip::ZipHandler;
use zip_common::*;

fn files_small() -> Vec<(String, Vec<u8>)> {
    let mut f = corpus();
    f.insert(0, ("sub/".to_string(), Vec::new()));
    for (n, _) in f.iter_mut() {
        if n.starts_with("Text") {
            *n = format!("sub/{n}");
        }
    }
    f
}

fn check_roundtrip(props: &[(&str, PropValue)], files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let z = create_zip(files, props, None).unwrap();
    let mut h = open_mem(z.clone()).unwrap();
    let (data, res) = extract_all(&mut h, None, false);
    assert!(all_ok(&res), "{res:?}");
    for (n, d) in files {
        if n.ends_with('/') {
            continue;
        }
        assert!(data.get(n) == Some(d), "{n} differs ({props:?})");
    }
    if have_7zz() {
        let dir = scratch_dir("w7");
        let p = dir.path().join("o.zip");
        std::fs::write(&p, &z).unwrap();
        let (ok, out) = sz_testutil::try_7zz(&["t", p.to_str().unwrap()], None);
        assert!(ok && out.contains("Everything is Ok"), "7zz t failed for {props:?}:\n{out}");
        let outdir = dir.path().join("x");
        sz_testutil::run_7zz(&["x", p.to_str().unwrap(), &format!("-o{}", outdir.display())], None);
        for (n, d) in files {
            if n.ends_with('/') {
                assert!(outdir.join(n).is_dir());
                continue;
            }
            assert!(std::fs::read(outdir.join(n)).unwrap() == *d, "7zz extracted {n} differs");
        }
    }
    z
}

#[test]
fn roundtrip_store() {
    check_roundtrip(&[("m", PropValue::Str("Copy".into()))], &files_small());
}
#[test]
fn roundtrip_deflate_levels() {
    for x in [1u32, 5, 9] {
        check_roundtrip(&[("x", PropValue::U32(x))], &files_small());
    }
}
#[test]
fn roundtrip_deflate64() {
    check_roundtrip(&[("m", PropValue::Str("Deflate64".into()))], &files_small());
}
#[test]
fn roundtrip_bzip2() {
    check_roundtrip(&[("m", PropValue::Str("BZip2".into()))], &files_small());
    check_roundtrip(&[("m", PropValue::Str("BZip2".into())), ("mt", PropValue::U32(4)), ("x", PropValue::U32(9))], &files_small());
}

#[test]
fn roundtrip_lzma() {
    let mut files = files_small();
    files.push(("big.bin".into(), sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 10 << 20, 3)));
    let z = check_roundtrip(&[("m", PropValue::Str("LZMA".into()))], &files);
    let h = open_mem(z).unwrap();
    let m = prop_str(&h, h.num_items() - 1, PropId::Method).unwrap();
    assert!(m.starts_with("LZMA") && m.contains("eos"), "{m}");
    check_roundtrip(&[("m", PropValue::Str("LZMA".into())), ("mt", PropValue::U32(8)), ("x", PropValue::U32(9))], &files);
    check_roundtrip(&[("m", PropValue::Str("LZMA".into())), ("rws", PropValue::Empty)], &files_small());
}

#[test]
fn roundtrip_xz() {
    let mut files = files_small();
    files.push(("big.bin".into(), sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 10 << 20, 4)));
    check_roundtrip(&[("m", PropValue::Str("XZ".into()))], &files);
    check_roundtrip(&[("m", PropValue::Str("XZ".into())), ("mt", PropValue::U32(8))], &files);
}

#[test]
fn roundtrip_ppmd() {
    check_roundtrip(&[("m", PropValue::Str("PPMd".into()))], &files_small());
}
#[test]
fn roundtrip_descriptor_mode() {
    // rws = write data descriptors (streaming output); Store is not allowed there
    let z = check_roundtrip(&[("rws", PropValue::Empty)], &files_small());
    let mut h = open_mem(z).unwrap();
    let c = prop_str(&h, 1, PropId::Characts).unwrap();
    assert!(c.contains("Descriptor"), "{c}");
    assert!(all_ok(&test_all(&mut h, None, true)));
}

#[test]
fn mt_output_equals_st_output() {
    let files = files_small();
    let a = create_zip(&files, &[("mt", PropValue::U32(1))], None).unwrap();
    let b = create_zip(&files, &[("mt", PropValue::U32(8))], None).unwrap();
    assert!(a == b, "multi-threaded output differs from single-threaded output");
}

/// Writes `files` with fixed times/modes, makes `7zz a -tzip -mmt=1 args` and our archive with
/// the same items in the same order; returns both archives.
fn make_both(files: &[(String, Vec<u8>)], args: &[&str], props: &[(&str, PropValue)]) -> Option<(Vec<u8>, Vec<u8>)> {
    if !have_7zz() {
        return None;
    }
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch_dir("ident");
    let src = dir.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    let t = fixed_time().to_system();
    for (n, d) in files {
        let p = src.join(n);
        if n.ends_with('/') {
            std::fs::create_dir_all(&p).unwrap();
        } else {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, d).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
    }
    // directory times last (writing files changes them)
    for (n, _) in files {
        let p = src.join(n);
        if n.ends_with('/') {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let f = std::fs::File::open(&p).unwrap();
        f.set_modified(t).unwrap();
    }
    let arc = dir.path().join("ref.zip");
    let mut a: Vec<&str> = vec!["a", "-tzip", "-mmt=1", arc.to_str().unwrap()];
    a.extend_from_slice(args);
    a.push("-r");
    a.push(".");
    sz_testutil::run_7zz(&a, Some(&src));
    let reference = std::fs::read(&arc).unwrap();
    // same order as 7zz
    let h = open_mem(reference.clone()).unwrap();
    let mut items = Vec::new();
    let mut datas = Vec::new();
    for i in 0..h.num_items() {
        let name = prop_str(&h, i, PropId::Path).unwrap();
        let is_dir = matches!(h.item_property(i, PropId::IsDir).unwrap(), PropValue::Bool(true));
        let p = src.join(&name);
        let md = std::fs::metadata(&p).unwrap();
        let mode = md.permissions().mode();
        let mut it = if is_dir { new_dir_item(&name) } else { new_file_item(&name, md.len()) };
        it.attrib = (if is_dir { 0x10 } else { 0x20 }) | 0x8000 | (mode << 16);
        it.mtime = Some(sz_core::FileTime::from_system(md.modified().unwrap()));
        items.push(it);
        datas.push(if is_dir { None } else { Some(std::fs::read(&p).unwrap()) });
    }
    let mut ours = ZipHandler::new();
    let mut p: Vec<(String, PropValue)> = vec![("mt".into(), PropValue::U32(1))];
    p.extend(props.iter().map(|(n, v)| (n.to_string(), v.clone())));
    ours.set_properties(&p).unwrap();
    let cb = MemUpdate { files: datas, password: None, results: Mutex::new(Vec::new()), opens: AtomicU64::new(0) };
    let mut out = Cursor::new(Vec::new());
    ours.update(&mut out, &items, &cb).unwrap();
    Some((reference, out.into_inner()))
}

fn first_diff(a: &[u8], b: &[u8]) -> String {
    let n = a.iter().zip(b).position(|(x, y)| x != y).unwrap_or(a.len().min(b.len()));
    format!("sizes {} vs {}, first difference at {n}", a.len(), b.len())
}

#[test]
fn identical_to_7zz_mt1() {
    let files = files_small();
    for (args, props) in [
        (vec!["-mx=5"], vec![("x", PropValue::U32(5))]),
        (vec!["-mx=1"], vec![("x", PropValue::U32(1))]),
        (vec!["-mx=9"], vec![("x", PropValue::U32(9))]),
        (vec!["-mm=Copy"], vec![("m", PropValue::Str("Copy".into()))]),
        (vec!["-mm=BZip2"], vec![("m", PropValue::Str("BZip2".into()))]),
        (vec!["-mm=Deflate64", "-mx=7"], vec![("m", PropValue::Str("Deflate64".into())), ("x", PropValue::U32(7))]),
        (vec!["-mm=PPMd"], vec![("m", PropValue::Str("PPMd".into()))]),
    ] {
        if let Some((r, o)) = make_both(&files, &args, &props) {
            assert!(r == o, "{args:?}: {}", first_diff(&r, &o));
        }
    }
}

#[test]
fn identical_to_7zz_mt1_lzma_xz() {
    let files = files_small();
    for (args, props) in [
        (vec!["-mm=LZMA", "-mx=1"], vec![("m", PropValue::Str("LZMA".into())), ("x", PropValue::U32(1))]),
        (vec!["-mm=LZMA", "-mx=5"], vec![("m", PropValue::Str("LZMA".into())), ("x", PropValue::U32(5))]),
        (vec!["-mm=LZMA", "-mx=9"], vec![("m", PropValue::Str("LZMA".into())), ("x", PropValue::U32(9))]),
        (vec!["-mm=XZ", "-mx=5"], vec![("m", PropValue::Str("XZ".into())), ("x", PropValue::U32(5))]),
    ] {
        if let Some((r, o)) = make_both(&files, &args, &props) {
            assert!(r == o, "{args:?}: {}", first_diff(&r, &o));
        }
    }
}

#[test]
fn update_delete_rename_add() {
    let files = files_small();
    let z = create_zip(&files, &[], None).unwrap();
    let mut h = open_mem(z).unwrap();
    let n = h.num_items();
    // keep all but item 2, rename item 3, add a new file
    let mut items = Vec::new();
    let mut datas = Vec::new();
    let mut expect: Vec<(String, Vec<u8>)> = Vec::new();
    let (orig, _) = extract_all(&mut h, None, false);
    for i in 0..n {
        if i == 2 {
            continue;
        }
        let name = prop_str(&h, i, PropId::Path).unwrap();
        let is_dir = matches!(h.item_property(i, PropId::IsDir).unwrap(), PropValue::Bool(true));
        let mut it = UpdateItem { index_in_archive: Some(i), name: name.clone(), is_dir, ..Default::default() };
        let mut final_name = name.clone();
        if i == 3 {
            it.new_props = true;
            final_name = format!("renamed/{name}");
            it.name = final_name.clone();
            it.attrib = 0x20;
            it.mtime = Some(fixed_time());
        }
        if !is_dir {
            expect.push((final_name, orig[&name].clone()));
        }
        items.push(it);
        datas.push(None);
    }
    items.push(new_file_item("added.txt", 5));
    datas.push(Some(b"added".to_vec()));
    expect.push(("added.txt".into(), b"added".to_vec()));
    let cb = MemUpdate { files: datas, password: None, results: Mutex::new(Vec::new()), opens: AtomicU64::new(0) };
    let mut out = Cursor::new(Vec::new());
    h.update(&mut out, &items, &cb).unwrap();
    let z2 = out.into_inner();
    let mut h2 = open_mem(z2.clone()).unwrap();
    let (data, res) = extract_all(&mut h2, None, true);
    assert!(all_ok(&res));
    assert_eq!(data.len(), expect.len());
    for (n, d) in &expect {
        assert!(data.get(n) == Some(d), "{n}");
    }
    if have_7zz() {
        let dir = scratch_dir("upd");
        let p = dir.path().join("u.zip");
        std::fs::write(&p, &z2).unwrap();
        let (ok, out) = sz_testutil::try_7zz(&["t", p.to_str().unwrap()], None);
        assert!(ok, "{out}");
    }
}

#[test]
fn update_existing_7zz_archive() {
    if !have_7zz() {
        return;
    }
    let dir = scratch_dir("upd7");
    let files = corpus();
    let arc = make_7zz_zip(dir.path(), &files, &["-mx=3"]);
    let mut h = open_zip(&arc);
    // copy everything + add one: must copy raw data unchanged
    let mut items: Vec<UpdateItem> = (0..h.num_items())
        .map(|i| UpdateItem { index_in_archive: Some(i), name: prop_str(&h, i, PropId::Path).unwrap(), ..Default::default() })
        .collect();
    let mut datas: Vec<Option<Vec<u8>>> = vec![None; items.len()];
    items.push(new_file_item("new/file.txt", 3));
    datas.push(Some(b"new".to_vec()));
    let cb = MemUpdate { files: datas, password: None, results: Mutex::new(Vec::new()), opens: AtomicU64::new(0) };
    let out_path = dir.path().join("b.zip");
    let mut f = std::fs::File::create(&out_path).unwrap();
    h.update(&mut f, &items, &cb).unwrap();
    drop(f);
    let (ok, out) = sz_testutil::try_7zz(&["t", out_path.to_str().unwrap()], None);
    assert!(ok, "{out}");
    let orig = std::fs::read(&arc).unwrap();
    let new = std::fs::read(&out_path).unwrap();
    // the copied local records are byte-identical prefixes
    let cd_start = {
        let h0 = open_mem(orig.clone()).unwrap();
        let last = h0.num_items() - 1;
        let off = match h0.item_property(last, PropId::Offset).unwrap() {
            PropValue::U64(v) => v,
            _ => 0,
        };
        let ps = match h0.item_property(last, PropId::PackSize).unwrap() {
            PropValue::U64(v) => v,
            _ => 0,
        };
        (off + ps) as usize
    };
    assert!(orig[..cd_start - 100] == new[..cd_start - 100]);
}

fn external_tools_accept(z: &[u8]) {
    let dir = scratch_dir("ext");
    let p = dir.path().join("o.zip");
    std::fs::write(&p, z).unwrap();
    if Path::new("/usr/bin/unzip").exists() {
        let o = std::process::Command::new("/usr/bin/unzip").arg("-t").arg(&p).output().unwrap();
        assert!(o.status.success(), "unzip -t: {}", String::from_utf8_lossy(&o.stdout));
    }
    if Path::new("/usr/bin/ditto").exists() {
        let x = dir.path().join("dx");
        let o = std::process::Command::new("/usr/bin/ditto").arg("-x").arg("-k").arg(&p).arg(&x).output().unwrap();
        assert!(o.status.success(), "ditto: {}", String::from_utf8_lossy(&o.stderr));
    }
}

#[test]
fn unzip_and_ditto_accept() {
    let mut files = files_small();
    files.push(("ünïcödé/ファイル.txt".into(), b"utf8 name".to_vec()));
    external_tools_accept(&create_zip(&files, &[], None).unwrap());
    external_tools_accept(&create_zip(&files, &[("m", PropValue::Str("Copy".into()))], None).unwrap());
    external_tools_accept(&create_zip(&files, &[("rws", PropValue::Empty)], None).unwrap());
}

#[test]
fn many_small_plus_large_parallel() {
    let mut files = Vec::new();
    for i in 0..3000 {
        files.push((format!("d{}/f{i}.txt", i % 37), sz_testutil::gen_data(sz_testutil::DataKind::Text, 100 + (i * 7) % 5000, i as u64)));
    }
    files.push(("big.bin".into(), sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 24 << 20, 99)));
    files.push(("bigstore/zero.bin".into(), vec![0u8; 3 << 20]));
    let z = create_zip(&files, &[("mt", PropValue::U32(8))], None).unwrap();
    let mut h = open_mem(z.clone()).unwrap();
    let cb = MemExtract::new(None, true);
    h.extract(None, false, &cb).unwrap();
    assert!(all_ok(&cb.results.lock().unwrap()));
    assert!(cb.threads.lock().unwrap().len() > 1, "extraction was not parallel");
    let data = cb.data.lock().unwrap();
    for i in 0..h.num_items() {
        let n = prop_str(&h, i, PropId::Path).unwrap();
        let want = &files.iter().find(|(f, _)| *f == n).unwrap().1;
        assert!(data[&i] == *want, "{n}");
    }
    if have_7zz() {
        let dir = scratch_dir("par");
        let p = dir.path().join("o.zip");
        std::fs::write(&p, &z).unwrap();
        let (ok, out) = sz_testutil::try_7zz(&["t", p.to_str().unwrap()], None);
        assert!(ok, "{out}");
    }
}

#[test]
fn encrypted_roundtrip() {
    if !sz_formats::zip::crypto::crypto_available() {
        return;
    }
    let mut files = files_small();
    files.push(("big.bin".into(), sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 6 << 20, 7)));
    let dir = scratch_dir("enc");
    let cases: Vec<Vec<(&str, PropValue)>> = vec![
        vec![("em", PropValue::Str("ZipCrypto".into()))],
        vec![("em", PropValue::Str("ZipCrypto".into())), ("rws", PropValue::Empty)],
        vec![("em", PropValue::Str("AES128".into()))],
        vec![("em", PropValue::Str("AES192".into())), ("m", PropValue::Str("Copy".into()))],
        vec![("em", PropValue::Str("AES256".into())), ("mt", PropValue::U32(8))],
        vec![("em", PropValue::Str("ZipCrypto".into())), ("mt", PropValue::U32(1))],
    ];
    for props in cases {
        let z = create_zip(&files, &props, Some("Secret-pw1")).unwrap();
        let mut h = open_mem(z.clone()).unwrap();
        assert_eq!(h.item_property(1, PropId::Encrypted).unwrap(), PropValue::Bool(true));
        for parallel in [false, true] {
            let (data, r) = extract_all(&mut h, Some("Secret-pw1"), parallel);
            assert!(all_ok(&r), "{props:?}: {r:?}");
            for (n, d) in &files {
                if !n.ends_with('/') {
                    assert!(data.get(n) == Some(d), "{props:?}: {n}");
                }
            }
        }
        let r = test_all(&mut h, Some("wrong"), false);
        assert!(r.iter().filter(|(i, _)| **i != 0).all(|(_, v)| *v != sz_core::OpResult::Ok), "{props:?}: {r:?}");
        let p = dir.path().join("e.zip");
        std::fs::write(&p, &z).unwrap();
        if have_7zz() {
            let (ok, out) = sz_testutil::try_7zz(&["t", "-pSecret-pw1", p.to_str().unwrap()], None);
            assert!(ok && out.contains("Everything is Ok"), "7zz t failed for {props:?}:\n{out}");
        }
        let is_zc = matches!(&props[0].1, PropValue::Str(s) if s == "ZipCrypto");
        if is_zc && Path::new("/usr/bin/unzip").exists() {
            let o = std::process::Command::new("/usr/bin/unzip").args(["-t", "-P", "Secret-pw1"]).arg(&p).output().unwrap();
            assert!(o.status.success(), "unzip -t {props:?}: {}", String::from_utf8_lossy(&o.stdout));
        }
    }
}

#[test]
fn identical_to_7zz_mt1_streamed_items() {
    // items above the in-memory limit go through the streaming encoder path
    let files = vec![
        ("a.txt".to_string(), b"small".to_vec()),
        ("big.bin".to_string(), sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 12 << 20, 11)),
        ("z.txt".to_string(), sz_testutil::gen_data(sz_testutil::DataKind::Text, 50_000, 12)),
    ];
    for (args, props) in [
        (vec!["-mm=LZMA", "-mx=1"], vec![("m", PropValue::Str("LZMA".into())), ("x", PropValue::U32(1))]),
        (vec!["-mx=5"], vec![("x", PropValue::U32(5))]),
        (vec!["-mm=XZ", "-mx=1"], vec![("m", PropValue::Str("XZ".into())), ("x", PropValue::U32(1))]),
    ] {
        if let Some((r, o)) = make_both(&files, &args, &props) {
            assert!(r == o, "{args:?}: {}", first_diff(&r, &o));
        }
    }
}
