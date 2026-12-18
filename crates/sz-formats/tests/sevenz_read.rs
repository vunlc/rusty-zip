//! Reading / extracting archives made by the reference 7zz.

mod sevenz_common;
use sevenz_common::*;
use sz_core::{InArchive, OpResult, PropId, PropValue};

fn make(tmp: &std::path::Path, src: &std::path::Path, name: &str, args: &[&str]) -> std::path::PathBuf {
    let arc = tmp.join(name);
    let mut a = vec!["a", arc.to_str().unwrap()];
    a.extend_from_slice(args);
    a.push("-bd");
    a.push(".");
    sz_testutil::run_7zz(&a, Some(src));
    arc
}

fn roundtrip(args: &[&str]) {
    if !have_7zz() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (src, files) = corpus_dir(tmp.path());
    let arc = make(tmp.path(), &src, "t.7z", args);
    let mut h = open_7z(&arc, None).unwrap();
    for parallel in [false, true] {
        let got = extract_all(&mut h, None, parallel);
        assert_eq!(got.len(), files.len(), "{args:?}");
        for (k, v) in &files {
            assert!(got.get(k) == Some(v), "{args:?}: {k} differs");
        }
    }
    // test mode
    let cb = MemExtract::new(None, false);
    h.extract(None, true, &cb).unwrap();
    assert!(cb.results.lock().unwrap().values().all(|r| r.0 == OpResult::Ok));
}

#[test]
fn lzma2_default() {
    roundtrip(&[]);
}
#[test]
fn lzma2_mmt_blocks() {
    roundtrip(&["-m0=lzma2:d=1m:c=256k", "-mmt=4"]);
}
#[test]
fn lzma() {
    roundtrip(&["-m0=lzma", "-mx=3"]);
}
#[test]
fn non_solid() {
    roundtrip(&["-ms=off", "-mx=1"]);
}
#[test]
fn copy() {
    roundtrip(&["-mx=0"]);
}
#[test]
fn ppmd() {
    roundtrip(&["-m0=ppmd"]);
}
#[test]
fn bzip2() {
    roundtrip(&["-m0=bzip2", "-mmt=4"]);
}
#[test]
fn deflate() {
    roundtrip(&["-m0=deflate"]);
}
#[test]
fn deflate64() {
    roundtrip(&["-m0=deflate64"]);
}
#[test]
fn bcj_filter() {
    roundtrip(&["-mf=BCJ"]);
}
#[test]
fn bcj2_filter() {
    roundtrip(&["-mf=BCJ2"]);
}
#[test]
fn arm64_filter() {
    roundtrip(&["-mf=ARM64"]);
}
#[test]
fn delta_filter() {
    roundtrip(&["-mf=Delta:4"]);
}
#[test]
fn no_header_compression() {
    roundtrip(&["-mhc=off"]);
}
#[test]
fn chain_methods() {
    roundtrip(&["-m0=BCJ", "-m1=LZMA:d=20", "-mx=1"]);
}

#[test]
fn encrypted_data_and_headers() {
    if !have_7zz() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (src, files) = corpus_dir(tmp.path());
    // data only
    let arc = make(tmp.path(), &src, "e.7z", &["-psecret", "-mx=1"]);
    let mut h = open_7z(&arc, None).unwrap();
    assert!((0..h.num_items()).any(|i| matches!(h.item_property(i, PropId::Encrypted).unwrap(), PropValue::Bool(true))));
    let got = extract_all(&mut h, Some("secret"), true);
    assert_eq!(got, files);
    // wrong password -> data errors flagged encrypted
    let cb = MemExtract::new(Some("bad"), false);
    h.extract(None, true, &cb).unwrap();
    assert!(cb.results.lock().unwrap().values().any(|r| r.0 != OpResult::Ok && r.1));
    // encrypted headers
    let arc = make(tmp.path(), &src, "eh.7z", &["-psecret", "-mhe=on", "-mx=1"]);
    assert!(open_7z(&arc, None).is_err());
    assert!(matches!(open_7z(&arc, Some("bad")), Err(sz_core::SzError::WrongPassword)));
    let mut h = open_7z(&arc, Some("secret")).unwrap();
    let got = extract_all(&mut h, Some("secret"), false);
    assert_eq!(got, files);
}

#[test]
fn empty_files_dirs_and_props() {
    if !have_7zz() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    std::fs::create_dir_all(src.join("emptydir/inner")).unwrap();
    std::fs::write(src.join("e1"), b"").unwrap();
    std::fs::write(src.join("a.txt"), b"hello hello hello").unwrap();
    std::fs::write(src.join("emptydir/e2"), b"").unwrap();
    let arc = make(tmp.path(), &src, "x.7z", &[]);
    let mut h = open_7z(&arc, None).unwrap();
    let listing = sz_testutil::run_7zz(&["l", "-slt", arc.to_str().unwrap()], None);
    // compare a few properties with 7zz -slt
    for i in 0..h.num_items() {
        let path = prop_str(&h, i, PropId::Path);
        assert!(listing.contains(&format!("Path = {path}\n")), "{path}");
        let m = prop_str(&h, i, PropId::Method);
        if !m.is_empty() {
            assert!(listing.contains(&format!("Method = {m}\n")), "{m}");
        }
    }
    let m = match h.archive_property(PropId::Method).unwrap() {
        PropValue::Str(s) => s,
        _ => String::new(),
    };
    assert!(listing.contains(&format!("Method = {m}\n")), "arc method {m}");
    let got = extract_all(&mut h, None, false);
    assert_eq!(got.get("a.txt").unwrap(), b"hello hello hello");
    assert_eq!(got.get("e1").unwrap(), b"");
    assert_eq!(got.get("emptydir/e2").unwrap(), b"");
}

#[test]
fn multi_volume() {
    if !have_7zz() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (src, files) = corpus_dir(tmp.path());
    let arc = make(tmp.path(), &src, "v.7z", &["-v300k", "-mx=1"]);
    let first = arc.with_file_name("v.7z.001");
    assert!(first.exists());
    let _ = arc;
    let mut h = open_7z(&first, None).unwrap();
    let got = extract_all(&mut h, None, true);
    assert_eq!(got, files);
}

#[test]
fn partial_extract_from_solid() {
    if !have_7zz() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (src, files) = corpus_dir(tmp.path());
    let arc = make(tmp.path(), &src, "p.7z", &[]);
    let mut h = open_7z(&arc, None).unwrap();
    let n = h.num_items();
    let pick: Vec<u32> = (0..n).filter(|i| i % 4 == 1 && !is_dir(&h, *i)).collect();
    let cb = MemExtract::new(None, false);
    h.extract(Some(&pick), false, &cb).unwrap();
    let data = cb.data.lock().unwrap();
    for &i in &pick {
        let name = prop_str(&h, i, PropId::Path);
        assert_eq!(data.get(&i).unwrap(), files.get(&name).unwrap(), "{name}");
        assert_eq!(cb.results.lock().unwrap().get(&i).unwrap().0, OpResult::Ok);
    }
}

/// item_stream: a .tar stored inside a .7z is opened through the stream (no temp file),
/// for a Copy folder, a non-solid LZMA2 folder and a solid folder shared with other files.
#[test]
fn nested_tar_via_item_stream() {
    if !have_7zz() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (src, files) = corpus_dir(tmp.path());
    let tar = tmp.path().join("inner.tar");
    sz_testutil::run_7zz(&["a", "-ttar", tar.to_str().unwrap(), "-bd", "."], Some(&src));
    let tar_bytes = std::fs::read(&tar).unwrap();
    // A second directory: the tar plus other files (for the solid case).
    let outer = tmp.path().join("outer");
    std::fs::create_dir_all(&outer).unwrap();
    std::fs::write(outer.join("a_first.bin"), sz_testutil::gen_data(sz_testutil::DataKind::Text, 100_000, 1)).unwrap();
    std::fs::copy(&tar, outer.join("inner.tar")).unwrap();
    std::fs::write(outer.join("z_last.txt"), b"tail").unwrap();
    for (name, args) in [
        ("copy.7z", &["-mx=0"][..]),
        ("nonsolid.7z", &["-ms=off", "-mx=1"][..]),
        ("solid.7z", &["-ms=on", "-mx=5", "-mf=BCJ"][..]),
        ("bcj2.7z", &["-ms=on", "-mf=BCJ2"][..]),
    ] {
        let arc = make(tmp.path(), &outer, name, args);
        let mut h = open_7z(&arc, None).unwrap();
        let idx = (0..h.num_items()).find(|&i| prop_str(&h, i, PropId::Path) == "inner.tar").unwrap();
        let st = h.item_stream(idx).unwrap().expect("item_stream");
        assert_eq!(st.size().unwrap(), tar_bytes.len() as u64, "{name}");
        let mut got = vec![0u8; tar_bytes.len()];
        st.read_exact_at(0, &mut got).unwrap();
        assert!(got == tar_bytes, "{name}: stream data differs");
        // Open the nested tar from the stream and extract it.
        let mut t = sz_formats::tar::TarHandler::new();
        t.open(st, None, &OpenCb { path: arc.clone(), password: None }).unwrap();
        let cb = MemExtract::new(None, false);
        t.extract(None, false, &cb).unwrap();
        let data = cb.data.lock().unwrap();
        let mut n = 0;
        for i in 0..t.num_items() {
            let p = match t.item_property(i, PropId::Path).unwrap() {
                PropValue::Str(s) => s,
                _ => continue,
            };
            if let Some(v) = files.get(&p) {
                assert_eq!(data.get(&i).unwrap(), v, "{name}: {p}");
                n += 1;
            }
        }
        assert_eq!(n, files.len(), "{name}");
        // Directories have no stream; other items of the solid folder still work.
        let first = (0..h.num_items()).find(|&i| prop_str(&h, i, PropId::Path) == "a_first.bin").unwrap();
        let s1 = h.item_stream(first).unwrap().unwrap();
        let mut b = vec![0u8; 100_000];
        s1.read_exact_at(0, &mut b).unwrap();
        assert!(b == sz_testutil::gen_data(sz_testutil::DataKind::Text, 100_000, 1), "{name}");
    }
}
