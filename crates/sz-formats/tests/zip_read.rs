//! Reading zip archives made by the reference 7zz.

mod zip_common;
use zip_common::*;
use sz_core::{InArchive, OpResult, PropId, PropValue};

fn check_method(args: &[&str], method_prefix: &str) {
    if !have_7zz() {
        return;
    }
    let dir = scratch_dir("read");
    let files = corpus();
    let arc = make_7zz_zip(dir.path(), &files, args);
    let mut h = open_zip(&arc);
    assert_eq!(h.num_items() as usize, files.len());
    let mut saw_method = false;
    for i in 0..h.num_items() {
        let m = prop_str(&h, i, PropId::Method).unwrap();
        if m.starts_with(method_prefix) {
            saw_method = true;
        }
    }
    assert!(saw_method, "no item with method {method_prefix}");
    for parallel in [false, true] {
        let (data, res) = extract_all(&mut h, None, parallel);
        assert!(all_ok(&res), "{args:?}: {res:?}");
        for (n, d) in &files {
            assert_eq!(data.get(n).map(|v| v.len()), Some(d.len()), "{n}");
            assert!(data[n] == *d, "{n} differs");
        }
        assert!(all_ok(&test_all(&mut h, None, parallel)));
    }
}

#[test]
fn read_store() {
    check_method(&["-mm=Copy"], "Store");
}
#[test]
fn read_deflate() {
    check_method(&["-mm=Deflate", "-mx=5"], "Deflate");
}
#[test]
fn read_deflate_max() {
    check_method(&["-mm=Deflate", "-mx=9"], "Deflate");
}
#[test]
fn read_deflate64() {
    check_method(&["-mm=Deflate64"], "Deflate64");
}
#[test]
fn read_bzip2() {
    check_method(&["-mm=BZip2"], "BZip2");
}
#[test]
fn read_lzma() {
    check_method(&["-mm=LZMA"], "LZMA");
}
#[test]
fn read_ppmd() {
    check_method(&["-mm=PPMd"], "PPMd");
}

#[test]
fn list_matches_7zz() {
    if !have_7zz() {
        return;
    }
    let dir = scratch_dir("list");
    let mut files = corpus();
    files.push(("dir/inner/ä ö ü.txt".to_string(), b"umlaut".to_vec()));
    files.push(("日本語.txt".to_string(), b"jp".to_vec()));
    let arc = make_7zz_zip(dir.path(), &files, &["-mx=5"]);
    let h = open_zip(&arc);
    let out = sz_testutil::run_7zz(&["l", "-slt", arc.to_str().unwrap()], None);
    // parse 7zz -slt blocks
    let mut blocks: Vec<std::collections::BTreeMap<String, String>> = Vec::new();
    let mut started = false;
    for line in out.lines() {
        if line.starts_with("----------") {
            started = true;
            continue;
        }
        if !started {
            continue;
        }
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(" = ") {
            if k == "Path" {
                blocks.push(Default::default());
            }
            if let Some(b) = blocks.last_mut() {
                b.insert(k.to_string(), v.to_string());
            }
        }
    }
    assert_eq!(blocks.len(), h.num_items() as usize);
    for (i, b) in blocks.iter().enumerate() {
        let i = i as u32;
        assert_eq!(prop_str(&h, i, PropId::Path).as_deref(), Some(b["Path"].as_str()));
        assert_eq!(prop_str(&h, i, PropId::Method).as_deref(), Some(b["Method"].as_str()), "method of {}", b["Path"]);
        assert_eq!(prop_str(&h, i, PropId::HostOS).as_deref(), b.get("Host OS").map(|s| s.as_str()));
        if let Some(c) = b.get("Characteristics") {
            assert_eq!(prop_str(&h, i, PropId::Characts).as_deref(), Some(c.as_str()));
        }
        if let PropValue::U64(s) = h.item_property(i, PropId::Size).unwrap() {
            assert_eq!(s.to_string(), b["Size"]);
        }
        if let PropValue::U64(s) = h.item_property(i, PropId::PackSize).unwrap() {
            assert_eq!(s.to_string(), b["Packed Size"]);
        }
        match h.item_property(i, PropId::Crc).unwrap() {
            PropValue::U32(c) => assert_eq!(format!("{c:08X}"), b["CRC"]),
            _ => assert!(b.get("CRC").map(|s| s.is_empty()).unwrap_or(true)),
        }
        if let PropValue::U32(a) = h.item_property(i, PropId::Attrib).unwrap() {
            let s = &b["Attributes"];
            // 7zz prints e.g. "A -rw-r--r--" or "D drwxr-xr-x"; check the Windows part letter
            if a & 0x10 != 0 {
                assert!(s.starts_with('D'), "{s}");
            }
        }
    }
}

#[test]
fn wrong_and_missing_password() {
    if !have_7zz() || !sz_formats::zip::crypto::crypto_available() {
        return;
    }
    let dir = scratch_dir("pw");
    let files = vec![("a.txt".to_string(), b"hello hello hello hello".repeat(100))];
    for em in ["-mem=ZipCrypto", "-mem=AES256"] {
        let arc = make_7zz_zip(dir.path(), &files, &["-psecret", em]);
        let mut h = open_zip(&arc);
        let (data, r) = extract_all(&mut h, Some("secret"), false);
        assert!(all_ok(&r), "{em}: {r:?}");
        assert_eq!(data["a.txt"], files[0].1);
        let r = test_all(&mut h, Some("wrong"), false);
        assert!(r.values().all(|&v| v == OpResult::WrongPassword || v == OpResult::CrcError || v == OpResult::DataError), "{em}: {r:?}");
        let r = test_all(&mut h, None, false);
        assert!(r.values().all(|&v| v == OpResult::WrongPassword), "{em}: {r:?}");
    }
}

#[test]
fn not_zip() {
    assert!(open_mem(b"hello world, definitely not a zip file".to_vec()).is_err());
    assert!(open_mem(Vec::new()).is_err());
}
