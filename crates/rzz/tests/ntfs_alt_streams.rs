//! Differential tests of extraction (port of 7z2606-src/CPP/7zip/UI/Common/
//! ArchiveExtractCallback.cpp: ReadLink with kpidNtReparse, CLinkInfo, CorrectPathParts for
//! alternate streams, the alt-stream statistics) against the reference `7zz` binary.
//!
//! `fixtures/ntfs_links.ntfs.gz` is the synthetic NTFS image built by
//! crates/sz-formats/tests/ntfs_read.rs (`build_image`): relative symlink "link -> big.bin",
//! junction "junction" -> `\??\C:\Users\Public`, absolute symlink "sub/abslink.txt" ->
//! `\??\C:\abs dir\file.txt`, alternate streams (also one on the root folder).
//! Tests skip when `reference/7zz` is absent.

use std::path::{Path, PathBuf};
use std::process::Command;
use sz_testutil::reference_7zz;

fn rzz() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rzz"))
}

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run(bin: &Path, args: &[&str], cwd: &Path) -> Out {
    let o = Command::new(bin).args(args).current_dir(cwd).output().expect("run");
    Out {
        code: o.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

/// Output without the 2 program header lines.
fn body(s: &str) -> String {
    let lines: Vec<&str> = s.lines().collect();
    if lines.len() >= 3 && lines[0].is_empty() && (lines[1].starts_with("7-Zip") || lines[1].starts_with("RustyZip")) {
        lines[3..].join("\n")
    } else {
        lines.join("\n")
    }
}

macro_rules! need_7zz {
    () => {
        match reference_7zz() {
            Some(p) => p,
            None => {
                eprintln!("reference 7zz not found; skipping");
                return;
            }
        }
    };
}

/// Every entry below `dir` (not following links): kind, size, link target (with `dir`
/// replaced by "<OUT>").
fn tree(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if !dir.exists() {
        return out;
    }
    let prefix = std::fs::canonicalize(dir).unwrap().to_string_lossy().into_owned();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            let rel = p.strip_prefix(dir).unwrap().display().to_string();
            let m = std::fs::symlink_metadata(&p).unwrap();
            if m.is_dir() {
                out.push(format!("D {rel}"));
                stack.push(p);
            } else if m.file_type().is_symlink() {
                let t = std::fs::read_link(&p).unwrap().to_string_lossy().replace(&prefix, "<OUT>");
                out.push(format!("L {rel} -> {t}"));
            } else {
                out.push(format!("F {rel} {}", m.len()));
            }
        }
    }
    out.sort();
    out
}

/// Runs `cmd archive -o<out> args...` with both programs and compares exit code, stdout,
/// stderr and the extracted tree. Returns rzz's tree.
fn compare(z: &Path, w: &Path, arc: &str, cmd: &str, args: &[&str], tag: &str) -> Vec<String> {
    let (o7, or) = (format!("o7_{tag}"), format!("or_{tag}"));
    let run_one = |bin: &Path, o: &str| {
        let oo = format!("-o{o}");
        let mut a = vec![cmd, arc, oo.as_str()];
        a.extend_from_slice(args);
        run(bin, &a, w)
    };
    let a = run_one(z, &o7);
    let b = run_one(&rzz(), &or);
    assert_eq!(a.code, b.code, "{cmd} {args:?}\n{}\n{}", a.stdout, b.stdout);
    assert_eq!(body(&a.stdout), body(&b.stdout), "{cmd} {args:?}");
    assert_eq!(a.stderr, b.stderr, "{cmd} {args:?}");
    let (t7, tr) = (tree(&w.join(&o7)), tree(&w.join(&or)));
    assert_eq!(t7, tr, "{cmd} {args:?}");
    tr
}

/// Decompresses `gz` with rzz itself into `dir/<name without .gz>` (the name stored in the
/// gzip header, if any, is not used); returns that file name.
fn gunzip(gz: &Path, dir: &Path) -> String {
    let tmp = dir.join("gunzip_tmp");
    let r = run(&rzz(), &["e", gz.to_str().unwrap(), &format!("-o{}", tmp.display()), "-y"], dir);
    assert_eq!(r.code, 0, "{}", r.stdout);
    let f = std::fs::read_dir(&tmp).unwrap().next().unwrap().unwrap().path();
    let name = gz.file_stem().unwrap().to_string_lossy().into_owned();
    std::fs::rename(f, dir.join(&name)).unwrap();
    std::fs::remove_dir(&tmp).unwrap();
    assert!(std::fs::metadata(dir.join(&name)).unwrap().len() > 1 << 20);
    name
}

/// NTFS reparse points become links like in 7zz (relative as given, `\??\C:\x` absolute
/// targets relative to the output folder), alternate streams become "name:stream" files
/// (the root folder's stream is ":rootads"), and `-sns-`, `-snc`, `-snl-`, `-snld20`, `e`,
/// wildcards on streams and `t` match.
#[test]
fn ntfs_reparse_links_and_alt_streams_match_7zz() {
    let z = need_7zz!();
    let d = tempfile::tempdir().unwrap();
    let w = d.path();
    let arc = gunzip(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ntfs_links.ntfs.gz"), w);
    let tr = compare(&z, w, &arc, "x", &[], "full");
    for l in [
        "L link -> big.bin",
        "L junction -> <OUT>/Users/Public",
        "L sub/abslink.txt -> <OUT>/abs dir/file.txt",
        "F :rootads 11",
        "F sub/ads.txt:stream1 7",
        "F sub/ads.txt:big 5000",
    ] {
        assert!(tr.iter().any(|x| x == l), "{l}\n{tr:?}");
    }
    let r = run(&rzz(), &["t", &arc], w);
    assert!(r.stdout.contains("\nAlternate Streams: 4\nAlternate Streams Size: 267202\n"), "{}", r.stdout);
    let cases: &[(&str, &[&str])] = &[
        ("t", &[]),
        ("t", &["-sns-"]),
        ("x", &["-y", "-sns-"]),
        ("x", &["-snc"]),
        ("x", &["-snl-"]),
        ("x", &["-snld20"]),
        ("e", &["-y"]),
        ("x", &["-r", "*:big"]),
        ("x", &["-r", "-x!*:stream1"]),
        ("x", &["junction", "sub/abslink.txt"]),
        ("x", &["-snh"]),
    ];
    for (i, (cmd, args)) in cases.iter().enumerate() {
        compare(&z, w, &arc, cmd, args, &format!("c{i}"));
    }
}

/// The alt-stream statistics of `t` / `x` ("Files:", "Alternate Streams:", "Alternate
/// Streams Size:") on dfVFS's differential NTFS VHD.
#[test]
fn vhd_ntfs_alt_stream_stats_match_7zz() {
    let z = need_7zz!();
    let fx = Path::new(env!("CARGO_MANIFEST_DIR")).join("../sz-formats/tests/fixtures/vhd");
    if !fx.join("ntfs-differential.vhd.gz").exists() {
        eprintln!("vhd fixtures not found; skipping");
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let w = d.path();
    gunzip(&fx.join("ntfs-parent.vhd.gz"), w);
    let arc = gunzip(&fx.join("ntfs-differential.vhd.gz"), w);
    assert!(!compare(&z, w, &arc, "x", &[], "x").is_empty());
    compare(&z, w, &arc, "t", &[], "t");
    compare(&z, w, &arc, "t", &["-sns-"], "t2");
    let r = run(&rzz(), &["t", &arc], w);
    assert!(r.stdout.contains("\nAlternate Streams: 3\nAlternate Streams Size: 263308\n"), "{}", r.stdout);
}

/// APFS extended attributes are alternate streams: `x` creates "name:attr" files (no
/// overwrite question for "file" itself), as 7zz does on macOS.
#[test]
fn apfs_xattr_streams_match_7zz() {
    let z = need_7zz!();
    if !Path::new("/usr/bin/hdiutil").exists() {
        eprintln!("hdiutil not found; skipping");
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let w = d.path();
    let (dmg, mnt) = (w.join("t.dmg"), w.join("mnt"));
    std::fs::create_dir_all(&mnt).unwrap();
    let ok = |c: &mut Command| c.output().map(|o| o.status.success()).unwrap_or(false);
    if !ok(Command::new("hdiutil").args(["create", "-quiet", "-size", "8m", "-fs", "APFS", "-volname", "T", "-layout", "NONE"]).arg(&dmg))
        || !ok(Command::new("hdiutil").args(["attach", "-nobrowse", "-mountpoint"]).arg(&mnt).arg(&dmg))
    {
        eprintln!("hdiutil can't make an APFS image; skipping");
        return;
    }
    std::fs::write(mnt.join("file"), b"hello\n").unwrap();
    std::fs::create_dir_all(mnt.join("d")).unwrap();
    std::fs::write(mnt.join("d/f2"), b"x\n").unwrap();
    let filled = ok(Command::new("xattr").args(["-w", "com.example.test", "attribute value"]).arg(mnt.join("file")));
    assert!(
        ok(Command::new("hdiutil").args(["detach", "-quiet"]).arg(&mnt))
            || ok(Command::new("hdiutil").args(["detach", "-force", "-quiet"]).arg(&mnt))
    );
    assert!(filled);
    assert!(ok(Command::new("hdiutil").args(["convert", "-quiet", "-format", "UDTO", "-o"]).arg(w.join("t.cdr")).arg(&dmg)));
    let tr = compare(&z, w, "t.cdr", "x", &[], "x");
    assert!(tr.iter().any(|x| x == "F file:com.example.test 15"), "{tr:?}");
    compare(&z, w, "t.cdr", "x", &["-y"], "xy");
    compare(&z, w, "t.cdr", "t", &[], "t");
    compare(&z, w, "t.cdr", "x", &["-sns-"], "nosns");
    compare(&z, w, "t.cdr", "e", &["-y"], "e");
}
