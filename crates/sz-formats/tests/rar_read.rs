//! Differential tests of the RAR / RAR5 handlers against the reference `7zz` on the fixture
//! archives (libarchive and rarfile test suites): `l -slt`, `t` and `x` with password
//! "password".

mod rar_common;

use rar_common::*;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use sz_core::{InArchive, OpResult, PropId};
use sz_formats::rar::{Rar5Handler, RarHandler};

fn create_rar() -> Box<dyn InArchive> {
    Box::new(RarHandler::new())
}
fn create_rar5() -> Box<dyn InArchive> {
    Box::new(Rar5Handler::new())
}

/// `7zz t` error lines: path -> message (lowercase).
fn errors_7zz(out: &str) -> BTreeSet<(String, String)> {
    let mut s = BTreeSet::new();
    for line in out.lines() {
        if let Some(rest) = line.strip_prefix("ERROR: ")
            && let Some((msg, path)) = rest.rsplit_once(" : ")
        {
            s.insert((path.to_string(), norm_msg(msg)));
        }
    }
    s
}

/// Error messages, lowercase; the sz-core text of kUnsupportedMethod differs from 7zz's.
fn norm_msg(m: &str) -> String {
    let m = m.to_lowercase();
    if m == "unsupported compression method" {
        return "unsupported method".into();
    }
    m
}

/// Unpacked size above which the `x` comparison is skipped (the `t` comparison covers it).
const MAX_X_SIZE: u64 = 64 << 20;

fn check_fixture(path: &Path, problems: &mut Vec<String>) {
    let name = path.file_name().unwrap().to_string_lossy().into_owned();
    let p = path.to_str().unwrap();
    let (_ok, out) = sz_testutil::try_7zz(&["l", "-slt", "-ppassword", p], None);
    let slt = parse_slt(&out);
    let ty = slt.arc.get("Type").cloned().unwrap_or_default();
    let create: Create = match ty.as_str() {
        "Rar" => create_rar,
        "Rar5" => create_rar5,
        _ => {
            // 7zz can't open it (as RAR): neither may we.
            for (n, c) in [("Rar", create_rar as Create), ("Rar5", create_rar5 as Create)] {
                if let Ok(h) = open_with(c, path, Some(PASSWORD))
                    && h.num_items() != 0
                {
                    problems.push(format!("{name}: 7zz type '{ty}', but our {n} handler opened it"));
                }
            }
            return;
        }
    };
    let mut h = match open_with(create, path, Some(PASSWORD)) {
        Ok(h) => h,
        Err(e) => {
            problems.push(format!("{name}: 7zz opens it as {ty}, we fail: {e}"));
            return;
        }
    };

    // ---- listing
    if slt.items.len() != h.num_items() as usize {
        problems.push(format!("{name}: item count {} vs 7zz {}", h.num_items(), slt.items.len()));
        return;
    }
    let mut paths = Vec::new();
    for (i, b) in slt.items.iter().enumerate() {
        let i = i as u32;
        let path_i = prop_str(h.as_ref(), i, PropId::Path).unwrap_or_default();
        paths.push(path_i.clone());
        for &id in h.item_prop_ids() {
            let pname = id.name();
            let Some(theirs) = b.get(pname) else { continue };
            let ours = prop_to_string(id, &h.item_property(i, id).unwrap());
            if &ours != theirs {
                problems.push(format!("{name}: item {i} ({path_i}) {pname}: ours '{ours}' 7zz '{theirs}'"));
            }
        }
    }
    let mut arc_ids: Vec<PropId> = h.archive_prop_ids().to_vec();
    arc_ids.extend([PropId::PhySize, PropId::Offset]);
    for id in arc_ids {
        let pname = id.name();
        let mut ours = prop_to_string(id, &h.archive_property(id).unwrap());
        let theirs = slt.arc.get(pname).cloned().unwrap_or_default();
        if id == PropId::Comment {
            // `l -slt` prints the comment without its trailing line feed
            ours = ours.trim_end_matches('\n').to_string();
        }
        if ours != theirs {
            problems.push(format!("{name}: archive {pname}: ours '{ours}' 7zz '{theirs}'"));
        }
    }

    // ---- test: per-item errors
    let (_ok, tout) = sz_testutil::try_7zz(&["t", "-ppassword", p], None);
    let theirs = errors_7zz(&tout);
    let (_, res) = run_extract(h.as_mut(), true, false, Some(PASSWORD));
    let mut ours = BTreeSet::new();
    for (i, (r, enc)) in &res {
        if *r != OpResult::Ok {
            ours.insert((paths[*i as usize].clone(), norm_msg(r.message(*enc))));
        }
    }
    if ours != theirs {
        problems.push(format!("{name}: test errors: ours {ours:?} 7zz {theirs:?}"));
    }
    let (_, res_par) = run_extract(h.as_mut(), true, true, Some(PASSWORD));
    if res_par != res {
        problems.push(format!("{name}: parallel test results differ: {res_par:?} vs {res:?}"));
    }

    // ---- extract: bytes equal to 7zz x
    let total: u64 = (0..h.num_items())
        .filter_map(|i| match h.item_property(i, PropId::Size).unwrap() {
            sz_core::PropValue::U64(s) => Some(s),
            _ => None,
        })
        .sum();
    if total > MAX_X_SIZE {
        return;
    }
    let (data, xres) = run_extract(h.as_mut(), false, false, Some(PASSWORD));
    let (data_par, _) = run_extract(h.as_mut(), false, true, Some(PASSWORD));
    if data != data_par {
        problems.push(format!("{name}: parallel extraction differs"));
    }
    let dir = tempfile::Builder::new().prefix("szrar-x-").tempdir().unwrap();
    let o = format!("-o{}", dir.path().display());
    let (_, xout) = sz_testutil::try_7zz(&["x", "-y", "-ppassword", &o, p], None);
    for i in 0..h.num_items() {
        if is_dir(h.as_ref(), i) || xres.get(&i).map(|r| r.0) != Some(OpResult::Ok) {
            continue;
        }
        let path_i = &paths[i as usize];
        if path_i.contains(':') || path_i.starts_with('/') || path_i.contains("..") {
            continue;
        }
        // the 7-Zip UI refuses dangerous symbolic links (not a handler matter)
        if xout.contains(&format!("Dangerous link path was ignored : {path_i} ")) {
            continue;
        }
        let tp = dir.path().join(path_i);
        let Ok(meta) = std::fs::symlink_metadata(&tp) else {
            if xout.contains(&format!("Cannot open output file : errno=20 : Not a directory : {}", tp.display())) {
                continue; // a path through a refused symbolic link
            }
            problems.push(format!("{name}: 7zz did not extract {path_i}"));
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        // later items with the same path (versions / duplicates) overwrite earlier ones
        if paths.iter().filter(|p| *p == path_i).count() > 1 {
            continue;
        }
        let theirs = std::fs::read(&tp).unwrap();
        let empty = Vec::new();
        let ours = data.get(&i).unwrap_or(&empty);
        if *ours != theirs {
            problems.push(format!("{name}: data of {path_i} differs ({} vs {} bytes)", ours.len(), theirs.len()));
        }
    }
}

#[test]
fn rar_fixtures_vs_7zz() {
    if !have_7zz() {
        return;
    }
    let mut problems = Vec::new();
    let mut n = 0;
    for f in fixtures() {
        let t = std::time::Instant::now();
        check_fixture(&f, &mut problems);
        n += 1;
        let el = t.elapsed();
        if el.as_secs_f64() > 2.0 {
            eprintln!("slow: {} {:.1}s", f.display(), el.as_secs_f64());
        }
    }
    for p in &problems {
        eprintln!("{p}");
    }
    eprintln!("{n} fixtures, {} problems", problems.len());
    assert!(problems.is_empty(), "{} problems", problems.len());
}

#[test]
fn rar_parallel_matches_serial_progress() {
    // a non-solid RAR4 and RAR5 archive: every item gets exactly one result in both modes.
    for (name, c) in [("rar_compress_normal.rar", create_rar as Create), ("rar5_multiple_files.rar", create_rar5)] {
        let path = fixture(name);
        let mut h = open_with(c, &path, None).unwrap();
        let (d1, r1) = run_extract(h.as_mut(), false, false, None);
        let (d2, r2) = run_extract(h.as_mut(), false, true, None);
        assert_eq!(r1, r2, "{name}");
        assert_eq!(d1, d2, "{name}");
        assert!(r1.values().all(|r| r.0 == OpResult::Ok), "{name}: {r1:?}");
        let cnt: BTreeMap<u32, ()> = r1.keys().map(|k| (*k, ())).collect();
        assert_eq!(cnt.len() as u32, h.num_items());
    }
}

#[test]
fn rar_wrong_password_vs_7zz() {
    if !have_7zz() {
        return;
    }
    let mut problems = Vec::new();
    for f in fixtures() {
        let name = f.file_name().unwrap().to_string_lossy().into_owned();
        if !(name.contains("encrypt") || name.contains("psw")) {
            continue;
        }
        let p = f.to_str().unwrap();
        let (_ok, out) = sz_testutil::try_7zz(&["l", "-slt", "-pwrong", p], None);
        let slt = parse_slt(&out);
        let ty = slt.arc.get("Type").cloned().unwrap_or_default();
        let create: Create = match ty.as_str() {
            "Rar" => create_rar,
            "Rar5" => create_rar5,
            _ => {
                // encrypted headers + wrong password: neither 7zz nor we can list it
                let r4 = open_with(create_rar, &f, Some("wrong")).map(|h| h.num_items());
                let r5 = open_with(create_rar5, &f, Some("wrong")).map(|h| h.num_items());
                if matches!(r4, Ok(n) if n > 0) || matches!(r5, Ok(n) if n > 0) {
                    problems.push(format!("{name}: 7zz can't open with a wrong password, we can"));
                }
                continue;
            }
        };
        let mut h = match open_with(create, &f, Some("wrong")) {
            Ok(h) => h,
            Err(e) => {
                problems.push(format!("{name}: open failed: {e}"));
                continue;
            }
        };
        let paths: Vec<String> = (0..h.num_items()).map(|i| prop_str(h.as_ref(), i, PropId::Path).unwrap_or_default()).collect();
        let (_ok, tout) = sz_testutil::try_7zz(&["t", "-pwrong", p], None);
        let theirs = errors_7zz(&tout);
        let (_, res) = run_extract(h.as_mut(), true, false, Some("wrong"));
        let ours: BTreeSet<(String, String)> = res
            .iter()
            .filter(|(_, (r, _))| *r != OpResult::Ok)
            .map(|(i, (r, enc))| (paths[*i as usize].clone(), norm_msg(r.message(*enc))))
            .collect();
        if ours != theirs {
            problems.push(format!("{name}: ours {ours:?} 7zz {theirs:?}"));
        }
    }
    for p in &problems {
        eprintln!("{p}");
    }
    assert!(problems.is_empty());
}

/// Damaged archives (truncated, bytes flipped) must give errors, never panics.
#[test]
fn rar_corrupt_no_panic() {
    use std::sync::Arc;
    use sz_core::stream::MemInStream;
    let names = [
        "rar_compress_normal.rar",
        "rar_filter.rar",
        "rar_ppmd_use_after_free.rar",
        "rar15-comment.rar",
        "rar2-unix-owner.rar",
        "rar202-comment-psw.rar",
        "rar4_solid_encrypted.rar",
        "rar5_multiple_files_solid.rar",
        "rar5_arm.rar",
        "rar5_blake2.rar",
        "rar5_encrypted_filenames.rar",
        "rar5_solid_window_grow.rar",
    ];
    let mut rng = sz_testutil::Rng::new(0x5eed);
    let mut runs = 0;
    for name in names {
        let orig = std::fs::read(fixture(name)).unwrap();
        for k in 0..100 {
            let mut d = orig.clone();
            if k % 4 == 0 {
                let n = rng.below(d.len() as u64) as usize;
                d.truncate(n);
            } else {
                for _ in 0..1 + k % 3 {
                    let i = rng.below(d.len() as u64) as usize;
                    d[i] ^= 1 << rng.below(8);
                }
            }
            for c in [create_rar as Create, create_rar5] {
                let mut h = c();
                let s: sz_core::InStreamRef = Arc::new(MemInStream::new(d.clone()));
                let cb = OpenCb { path: std::path::PathBuf::from("/nonexistent/x.rar"), password: Some(PASSWORD.into()) };
                if h.open(s, None, &cb).is_ok() {
                    for parallel in [false, true] {
                        let ecb = MemExtract::new(Some(PASSWORD), parallel);
                        let _ = h.extract(None, true, &ecb);
                    }
                    for i in 0..h.num_items() {
                        for &id in h.item_prop_ids() {
                            let _ = h.item_property(i, id);
                        }
                    }
                    for &id in h.archive_prop_ids() {
                        let _ = h.archive_property(id);
                    }
                }
                runs += 1;
            }
        }
    }
    eprintln!("{runs} damaged archives processed");
}

/// Minimal RAR5 archive: a stored file "file.txt" followed by an "STM" service header (NTFS
/// alternate stream ":ads" of that file), as WinRAR writes with -os.
fn rar5_with_alt_stream() -> Vec<u8> {
    fn vint(mut n: u64, out: &mut Vec<u8>) {
        loop {
            let c = (n & 0x7F) as u8;
            n >>= 7;
            if n == 0 {
                out.push(c);
                return;
            }
            out.push(c | 0x80);
        }
    }
    fn header(body: &[u8], out: &mut Vec<u8>) {
        let mut h = Vec::new();
        vint(body.len() as u64, &mut h);
        h.extend_from_slice(body);
        out.extend_from_slice(&sz_hash::crc32::crc32_update(0, &h).to_le_bytes());
        out.extend_from_slice(&h);
    }
    // file (2) / service (3) header with a stored data area and an optional extra area
    fn file(ty: u64, name: &[u8], data: &[u8], extra: &[u8], out: &mut Vec<u8>) {
        let mut b = Vec::new();
        vint(ty, &mut b);
        vint(0x02 | u64::from(!extra.is_empty()), &mut b); // data area [+ extra area]
        if !extra.is_empty() {
            vint(extra.len() as u64, &mut b);
        }
        vint(data.len() as u64, &mut b);
        vint(0x04, &mut b); // file flags: CRC32 present
        vint(data.len() as u64, &mut b);
        vint(0x20, &mut b); // attributes
        b.extend_from_slice(&sz_hash::crc32::crc32_update(0, data).to_le_bytes());
        vint(0, &mut b); // compression info: version 0, stored
        vint(0, &mut b); // host OS: Windows
        vint(name.len() as u64, &mut b);
        b.extend_from_slice(name);
        b.extend_from_slice(extra);
        header(&b, out);
        out.extend_from_slice(data);
    }
    let mut a = b"Rar!\x1a\x07\x01\x00".to_vec();
    header(&[1, 0, 0], &mut a); // main archive header
    file(2, b"file.txt", b"main data\n", &[], &mut a);
    let mut rec = vec![0u8, 7]; // size, type 7 (service data): the stream name
    rec.extend_from_slice(b":ads");
    rec[0] = (rec.len() - 1) as u8;
    file(3, b"STM", b"stream data\n", &rec, &mut a);
    header(&[5, 0, 0], &mut a); // end of archive
    a
}

/// IArchiveGetRawProps::GetParent: the STM item's parent is its main file, of the alt-stream type.
#[test]
fn rar5_alt_stream_parent() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("stm.rar");
    std::fs::write(&p, rar5_with_alt_stream()).unwrap();
    let h = open_with(create_rar5, &p, None).unwrap();
    assert_eq!(h.num_items(), 2);
    assert_eq!(prop_str(h.as_ref(), 1, PropId::Path).as_deref(), Some("file.txt:ads"));
    assert_eq!(h.item_parent(0), None);
    assert_eq!(h.item_parent(1), Some((0, true)));
    assert_eq!(h.raw_prop_ids(), [PropId::Checksum, PropId::NtSecure]);
    if have_7zz() {
        let out = sz_testutil::run_7zz(&["l", "-slt", "-sns", p.to_str().unwrap()], None);
        assert!(out.contains("Path = file.txt:ads\n"), "{out}");
    }
}
