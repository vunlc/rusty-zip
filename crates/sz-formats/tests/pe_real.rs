//! PE / TE / COFF handler tests on redistributable PE files found on macOS (pip / setuptools
//! launcher executables bundled with the Command Line Tools' Python, EFI drivers shipped with
//! macOS). Every file is compared with `reference/7zz` (`l -slt` and `x`). Tests skip
//! gracefully when the files or 7zz are absent.

mod misc_common;
mod pe_common;

use misc_common::*;
use pe_common::*;
use std::path::PathBuf;

fn candidates() -> Vec<PathBuf> {
    let mut v = Vec::new();
    let py = "/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/Current/lib";
    if let Ok(rd) = std::fs::read_dir(py) {
        for e in rd.flatten() {
            let sp = e.path().join("site-packages");
            for sub in ["pip/_vendor/distlib", "setuptools"] {
                if let Ok(rd2) = std::fs::read_dir(sp.join(sub)) {
                    for f in rd2.flatten() {
                        if f.path().extension().is_some_and(|x| x == "exe") {
                            v.push(f.path());
                        }
                    }
                }
            }
        }
    }
    let efi = "/System/Library/CoreServices/.diagnostics/Drivers/HardwareDrivers";
    if let Ok(rd) = std::fs::read_dir(efi) {
        let mut e: Vec<_> = rd.flatten().map(|f| f.path()).filter(|p| p.extension().is_some_and(|x| x == "efi")).collect();
        e.sort();
        v.extend(e.into_iter().take(6));
    }
    v.sort();
    v
}

#[test]
fn real_pe_files_match_7zz() {
    if !have_7zz() {
        return;
    }
    let files = candidates();
    if files.is_empty() {
        eprintln!("note: no redistributable PE files found on this system; skipping");
        return;
    }
    for f in &files {
        eprintln!("checking {}", f.display());
        check_pe_file_against_7zz(f, "PE");
    }
}

/// Extra local corpus: every `*.exe` / `*.dll` / `*.efi` / `*.sys` file (up to 64 MiB) in the
/// directory named by `RUSTYZIP_PE_DIR` (recursively), checked the same way.
#[test]
fn env_dir_pe_files_match_7zz() {
    let Ok(dir) = std::env::var("RUSTYZIP_PE_DIR") else { return };
    if !have_7zz() {
        return;
    }
    let mut stack = vec![PathBuf::from(dir)];
    let mut n = 0;
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let ext = p.extension().map(|x| x.to_string_lossy().to_lowercase()).unwrap_or_default();
            if !["exe", "dll", "efi", "sys"].contains(&ext.as_str()) {
                continue;
            }
            if std::fs::metadata(&p).map(|m| m.len() > 64 << 20).unwrap_or(true) {
                continue;
            }
            // only files 7zz opens as PE
            let (ok, out) = run_7zz_utc(&["l", "-tPE", p.to_str().unwrap()]);
            if !ok || !out.contains("Type = PE") {
                continue;
            }
            eprintln!("checking {}", p.display());
            check_pe_file_against_7zz(&p, "PE");
            n += 1;
        }
    }
    eprintln!("{n} files checked");
}
