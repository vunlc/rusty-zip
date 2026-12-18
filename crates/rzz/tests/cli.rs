//! Differential tests of the `rzz` console (port of 7z2606-src/CPP/7zip/UI/Console) against
//! the reference `7zz` binary. Tests skip when `reference/7zz` is absent.

use std::path::{Path, PathBuf};
use std::process::Command;
use sz_testutil::{diff_trees, gen_data, reference_7zz, small_corpus, write_tree, DataKind};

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

/// Drops the 3 header lines (empty, program name, prog info).
fn body(s: &str) -> String {
    let lines: Vec<&str> = s.lines().collect();
    if lines.len() >= 3 && lines[0].is_empty() && (lines[1].starts_with("7-Zip") || lines[1].starts_with("RustyZip")) {
        lines[3..].join("\n")
    } else {
        lines.join("\n")
    }
}

/// Replaces timestamps (time-zone and precision independent comparison is done separately).
fn without_lines(s: &str, prefixes: &[&str]) -> String {
    s.lines().filter(|l| !prefixes.iter().any(|p| l.starts_with(p))).collect::<Vec<_>>().join("\n")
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

fn make_tree(dir: &Path) {
    let corpus: Vec<(String, Vec<u8>)> = small_corpus().into_iter().filter(|(_, d)| d.len() <= 70_000).collect();
    write_tree(&dir.join("src"), &corpus);
    std::fs::create_dir_all(dir.join("src/emptydir")).unwrap();
}

#[test]
fn header_line() {
    let d = tempfile::tempdir().unwrap();
    let o = run(&rzz(), &["i"], d.path());
    assert!(o.stdout.starts_with("\nRustyZip (rzz) 0.1 : based on 7-Zip 26.06\n"), "{}", o.stdout);
    assert_eq!(o.code, 0);
}

#[test]
fn list_slt_matches_7zz() {
    let z = need_7zz!();
    let d = tempfile::tempdir().unwrap();
    make_tree(d.path());
    let r = run(&z, &["a", "-tzip", "ref.zip", "src", "-mx1"], d.path());
    assert_eq!(r.code, 0, "{}", r.stderr);
    for args in [vec!["l", "-slt", "ref.zip"], vec!["l", "ref.zip"], vec!["l", "ref.zip", "-r", "*.bin"], vec!["l", "-slt", "ref.zip", "src/sub/*"]] {
        let a = run(&z, &args, d.path());
        let b = run(&rzz(), &args, d.path());
        assert_eq!(a.code, b.code, "{args:?}");
        assert_eq!(body(&a.stdout), body(&b.stdout), "{args:?}");
    }
}

#[test]
fn test_summary_matches_7zz() {
    let z = need_7zz!();
    let d = tempfile::tempdir().unwrap();
    make_tree(d.path());
    run(&z, &["a", "-tzip", "ref.zip", "src"], d.path());
    let a = run(&z, &["t", "ref.zip"], d.path());
    let b = run(&rzz(), &["t", "ref.zip"], d.path());
    assert_eq!(b.code, 0, "{}", b.stderr);
    assert_eq!(body(&a.stdout), body(&b.stdout));
    let a = run(&z, &["t", "ref.zip", "-scrcCRC32"], d.path());
    let b = run(&rzz(), &["t", "ref.zip", "-scrcCRC32"], d.path());
    assert_eq!(body(&a.stdout), body(&b.stdout));
    // not an archive
    std::fs::write(d.path().join("junk.zip"), b"junk").unwrap();
    let a = run(&z, &["t", "junk.zip"], d.path());
    let b = run(&rzz(), &["t", "junk.zip"], d.path());
    assert_eq!(a.code, b.code);
    assert_eq!(body(&a.stdout), body(&b.stdout));
    assert_eq!(a.stderr, b.stderr);
}

#[test]
fn roundtrip_rzz_create_7zz_extract() {
    let z = need_7zz!();
    let d = tempfile::tempdir().unwrap();
    make_tree(d.path());
    let a = run(&rzz(), &["a", "-tzip", "r.zip", "src"], d.path());
    assert_eq!(a.code, 0, "{}\n{}", a.stdout, a.stderr);
    let t = run(&z, &["t", "r.zip"], d.path());
    assert_eq!(t.code, 0, "{}", t.stdout);
    let x = run(&z, &["x", "r.zip", "-oout"], d.path());
    assert_eq!(x.code, 0);
    assert!(diff_trees(&d.path().join("src"), &d.path().join("out/src")).is_empty());
    // listing of the rzz archive agrees between tools (except Version / Host OS details)
    let la = run(&z, &["l", "r.zip"], d.path());
    let lb = run(&rzz(), &["l", "r.zip"], d.path());
    assert_eq!(body(&la.stdout), body(&lb.stdout));
}

#[test]
fn roundtrip_7zz_create_rzz_extract() {
    let z = need_7zz!();
    let d = tempfile::tempdir().unwrap();
    make_tree(d.path());
    for m in ["-mx0", "-mx5", "-mm=BZip2"] {
        let _ = std::fs::remove_file(d.path().join("r.zip"));
        let _ = std::fs::remove_dir_all(d.path().join("out"));
        let a = run(&z, &["a", "-tzip", "r.zip", "src", m], d.path());
        assert_eq!(a.code, 0);
        let x = run(&rzz(), &["x", "r.zip", "-oout"], d.path());
        assert_eq!(x.code, 0, "{m}: {}\n{}", x.stdout, x.stderr);
        assert!(diff_trees(&d.path().join("src"), &d.path().join("out/src")).is_empty(), "{m}");
    }
}

#[test]
fn update_delete_rename_match_7zz() {
    let z = need_7zz!();
    let d = tempfile::tempdir().unwrap();
    make_tree(d.path());
    for bin in [z.clone(), rzz()] {
        let name = if bin == z { "a7.zip" } else { "ar.zip" };
        assert_eq!(run(&bin, &["a", "-tzip", name, "src/sub"], d.path()).code, 0);
        assert_eq!(run(&bin, &["u", name, "src/one.bin"], d.path()).code, 0);
        assert_eq!(run(&bin, &["d", name, "sub/Zeros_1.bin"], d.path()).code, 0);
        assert_eq!(run(&bin, &["rn", name, "one.bin", "uno.bin"], d.path()).code, 0);
    }
    let la = run(&z, &["l", "a7.zip"], d.path());
    let lb = run(&z, &["l", "ar.zip"], d.path());
    let strip = |s: &str| {
        body(s).lines().filter(|l| !l.starts_with("Path =") && !l.starts_with("Physical Size") && !l.starts_with("Listing")).map(|l| {
            // Compressed column differs between encoders
            if l.len() > 45 && l.as_bytes()[4] == b'-' { format!("{}{}", &l[..38], &l[51..]) } else { l.to_string() }
        }).collect::<Vec<_>>().join("\n")
    };
    let wa = without_lines(&strip(&la.stdout), &["---", "   Date"]);
    let wb = without_lines(&strip(&lb.stdout), &["---", "   Date"]);
    let names = |s: &str| s.lines().filter_map(|l| l.get(53..)).map(|x| x.to_string()).collect::<Vec<_>>();
    assert_eq!(names(&wa), names(&wb));
}

#[test]
fn path_traversal_contained() {
    let z = need_7zz!();
    let d = tempfile::tempdir().unwrap();
    let ok = Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(
            "import zipfile,sys\nz=zipfile.ZipFile(sys.argv[1],'w')\nz.writestr('../evil.txt','e1')\nz.writestr('/abs/path.txt','e2')\nz.writestr('a/../../b.txt','e3')\nz.writestr('ok.txt','ok')\nz.close()",
        )
        .arg(d.path().join("evil.zip"))
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        eprintln!("python3 not available; skipping");
        return;
    }
    for (bin, out) in [(&z, "o7"), (&rzz(), "or")] {
        let base = d.path().join(format!("{out}_base"));
        std::fs::create_dir_all(&base).unwrap();
        let r = run(bin, &["x", "../evil.zip", &format!("-o{out}"), "-y"], &base);
        assert!(r.code == 0 || r.code == 2, "{}", r.stderr);
    }
    // same tree, nothing outside the output directories
    assert!(diff_trees(&d.path().join("o7_base"), &d.path().join("or_base")).is_empty());
    assert!(!d.path().join("evil.txt").exists());
    assert!(!d.path().join("b.txt").exists());
    assert!(!Path::new("/abs/path.txt").exists());
    assert_eq!(std::fs::read(d.path().join("or_base/or/evil.txt")).unwrap(), b"e1");
}

#[test]
fn overwrite_modes_match_7zz() {
    let z = need_7zz!();
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d.path().join("src")).unwrap();
    std::fs::write(d.path().join("src/f.txt"), b"NEW").unwrap();
    run(&z, &["a", "-tzip", "o.zip", "src/f.txt"], d.path());
    for sw in ["-aoa", "-aos", "-aou", "-aot", "-y"] {
        for (bin, out) in [(&z, "o7"), (&rzz(), "or")] {
            let od = d.path().join(out);
            let _ = std::fs::remove_dir_all(&od);
            std::fs::create_dir_all(&od).unwrap();
            std::fs::write(od.join("f.txt"), b"OLD").unwrap();
            let r = run(bin, &["e", "o.zip", &format!("-o{out}"), sw], d.path());
            assert_eq!(r.code, 0, "{sw} {}", r.stderr);
        }
        assert!(diff_trees(&d.path().join("o7"), &d.path().join("or")).is_empty(), "{sw}");
    }
}

#[test]
fn wildcards_and_recursion_match_7zz() {
    let z = need_7zz!();
    let d = tempfile::tempdir().unwrap();
    make_tree(d.path());
    std::fs::write(d.path().join("src/sub/x.txt"), b"t").unwrap();
    std::fs::write(d.path().join("src/y.txt"), b"t").unwrap();
    let cases: &[&[&str]] = &[
        &["src"],
        &["src/*.txt"],
        &["-r", "src/*.txt"],
        &["-r", "*.txt"],
        &["-r0", "*.txt"],
        &["src", "-xr!*.bin"],
        &["src", "-x!src/sub"],
        &["-ir!*.txt"],
        &["src/sub/*", "-x!*Zeros*"],
    ];
    for (k, c) in cases.iter().enumerate() {
        let a7 = format!("w7_{k}.zip");
        let ar = format!("wr_{k}.zip");
        let mut args7 = vec!["a", "-tzip", a7.as_str()];
        args7.extend_from_slice(c);
        let mut argsr = vec!["a", "-tzip", ar.as_str()];
        argsr.extend_from_slice(c);
        let r7 = run(&z, &args7, d.path());
        let rr = run(&rzz(), &argsr, d.path());
        assert_eq!(r7.code, rr.code, "{c:?}: {}\n{}", r7.stdout, rr.stdout);
        if r7.code != 0 {
            continue;
        }
        let names = |arc: &str| {
            let o = run(&z, &["l", "-slt", arc], d.path());
            let mut v: Vec<String> = o.stdout.lines().filter(|l| l.starts_with("Path = ")).skip(1).map(|s| s.to_string()).collect();
            v.sort();
            v
        };
        assert_eq!(names(&a7), names(&ar), "{c:?}");
        // the "Scanning" / "Add new data" lines agree too
        let pick = |s: &str| s.lines().filter(|l| l.contains("file") && !l.starts_with("Files read")).map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(pick(&r7.stdout), pick(&rr.stdout), "{c:?}");
        // extracting with a wildcard selects the same items
        for (bin, arc, out) in [(&z, &a7, format!("x7_{k}")), (&rzz(), &ar, format!("xr_{k}"))] {
            run(bin, &["x", arc, &format!("-o{out}"), "-r", "*.txt"], d.path());
        }
        assert!(diff_trees(&d.path().join(format!("x7_{k}")), &d.path().join(format!("xr_{k}"))).is_empty(), "{c:?}");
    }
}

#[test]
fn hash_command_matches_7zz() {
    let z = need_7zz!();
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d.path().join("h/s")).unwrap();
    std::fs::write(d.path().join("h/a.txt"), gen_data(DataKind::Text, 5000, 1)).unwrap();
    std::fs::write(d.path().join("h/s/b.bin"), gen_data(DataKind::Random, 70000, 2)).unwrap();
    for args in [vec!["h", "h/a.txt"], vec!["h", "-scrcSHA256", "-scrcCRC32", "h/s/b.bin", "h/a.txt"]] {
        let a = run(&z, &args, d.path());
        let b = run(&rzz(), &args, d.path());
        assert_eq!(a.code, b.code);
        assert_eq!(body(&a.stdout), body(&b.stdout), "{args:?}");
    }
}

#[test]
fn command_line_errors_match_7zz() {
    let z = need_7zz!();
    let d = tempfile::tempdir().unwrap();
    for args in [vec!["q"], vec!["x"], vec!["x", "a.zip", "-zz"], vec!["a", "a.zip", "-up0q2"], vec!["x", "missing.zip"]] {
        let a = run(&z, &args, d.path());
        let b = run(&rzz(), &args, d.path());
        assert_eq!(a.code, b.code, "{args:?}");
        assert_eq!(a.stderr, b.stderr, "{args:?}");
    }
}
