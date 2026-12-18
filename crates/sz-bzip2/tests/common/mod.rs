#![allow(dead_code)]

use std::path::PathBuf;
use std::process::Command;

pub fn tmp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("sz-bzip2-test-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Compresses `data` with `/usr/bin/bzip2 -N`.
pub fn system_bzip2(data: &[u8], level: u32, tag: &str) -> Option<Vec<u8>> {
    if !std::path::Path::new("/usr/bin/bzip2").exists() {
        return None;
    }
    let d = tmp_dir(tag);
    let p = d.join("f");
    std::fs::write(&p, data).unwrap();
    let out = Command::new("/usr/bin/bzip2").args(["-c", &format!("-{level}")]).arg(&p).output().unwrap();
    let _ = std::fs::remove_dir_all(&d);
    assert!(out.status.success());
    Some(out.stdout)
}

/// Compresses `data` with `7zz a -tbzip2 <args>`; returns the .bz2 file bytes.
pub fn ref_bzip2(data: &[u8], args: &[&str], tag: &str) -> Option<Vec<u8>> {
    sz_testutil::reference_7zz()?;
    let d = tmp_dir(tag);
    let p = d.join("f.bin");
    std::fs::write(&p, data).unwrap();
    let mut a = vec!["a", "-tbzip2", "-bd", "-bso0"];
    a.extend_from_slice(args);
    a.push("out.bz2");
    a.push("f.bin");
    sz_testutil::run_7zz(&a, Some(&d));
    let v = std::fs::read(d.join("out.bz2")).unwrap();
    let _ = std::fs::remove_dir_all(&d);
    Some(v)
}

/// Decompresses a .bz2 file with 7zz (`e -so`).
pub fn ref_unbzip2(packed: &[u8], tag: &str) -> Option<(bool, Vec<u8>)> {
    let exe = sz_testutil::reference_7zz()?;
    let d = tmp_dir(tag);
    let p = d.join("f.bz2");
    std::fs::write(&p, packed).unwrap();
    let out = Command::new(exe).args(["e", "-so"]).arg(&p).output().unwrap();
    let _ = std::fs::remove_dir_all(&d);
    Some((out.status.success(), out.stdout))
}
