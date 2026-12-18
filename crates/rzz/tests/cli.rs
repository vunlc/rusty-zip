//! Differential tests of the `rzz` console (port of 7z2606-src/CPP/7zip/UI/Console) against
//! the reference `7zz` binary. Tests skip when `reference/7zz` is absent.

use std::path::{Path, PathBuf};
use std::process::Command;
use sz_testutil::{DataKind, diff_trees, gen_data, reference_7zz, small_corpus, write_tree};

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
    for args in
        [vec!["l", "-slt", "ref.zip"], vec!["l", "ref.zip"], vec!["l", "ref.zip", "-r", "*.bin"], vec!["l", "-slt", "ref.zip", "src/sub/*"]]
    {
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
        body(s)
            .lines()
            .filter(|l| !l.starts_with("Path =") && !l.starts_with("Physical Size") && !l.starts_with("Listing"))
            .map(|l| {
                // Compressed column differs between encoders
                if l.len() > 45 && l.as_bytes()[4] == b'-' { format!("{}{}", &l[..38], &l[51..]) } else { l.to_string() }
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let wa = without_lines(&strip(&la.stdout), &["---", "   Date"]);
    let wb = without_lines(&strip(&lb.stdout), &["---", "   Date"]);
    let names = |s: &str| s.lines().filter_map(|l| l.get(53..)).map(|x| x.to_string()).collect::<Vec<_>>();
    assert_eq!(names(&wa), names(&wb));
}

/// Updating an existing 7z with method switches: 7zz's handler accepts update props at open
/// (7zHandlerOut.cpp SetProperties); an unknown prop fails the open in both tools.
#[test]
fn update_7z_with_method_props_matches_7zz() {
    let z = need_7zz!();
    let d = tempfile::tempdir().unwrap();
    make_tree(d.path());
    for bin in [z.clone(), rzz()] {
        let name = if bin == z { "a7.7z" } else { "ar.7z" };
        assert_eq!(run(&bin, &["a", name, "src/one.bin"], d.path()).code, 0);
        assert_eq!(run(&bin, &["a", "-mx9", "-mmt2", "-m0=LZMA2", name, "src/sub"], d.path()).code, 0, "{}", bin.display());
        let bad = run(&bin, &["a", "-mfoo=1", name, "src/one.bin"], d.path());
        assert_eq!(bad.code, 2);
        assert!(bad.stderr.contains("Cannot open the file as archive"), "{}", bad.stderr);
    }
    let names = |arc: &str| {
        let o = run(&z, &["l", "-slt", arc], d.path());
        assert_eq!(o.code, 0);
        o.stdout.lines().filter(|l| l.starts_with("Path = ")).skip(1).map(str::to_string).collect::<Vec<_>>()
    };
    assert_eq!(names("a7.7z"), names("ar.7z"));
}

/// Multithreaded LZMA2 in 7z: rzz shrinks the automatic block size so every block thread gets
/// a block (never below the dictionary). The archive must be byte-identical to 7zz given that
/// block size explicitly, and to plain 7zz when single-threaded.
#[test]
fn lzma2_mt_block_split_matches_7zz_with_explicit_block_size() {
    let z = need_7zz!();
    let d = tempfile::tempdir().unwrap();
    let files: Vec<(String, Vec<u8>)> = (0..8).map(|i| (format!("f{i}.bin"), gen_data(DataKind::Mixed, 1 << 20, 100 + i as u64))).collect();
    write_tree(&d.path().join("src"), &files);
    // -mx1: hc4, one LZMA thread per block, so -mmt4 gives 4 block threads. Auto block = 4 x 1 MiB
    // dictionary = 4 MiB, two blocks for 8 MiB; rzz splits into 8 MiB / 4 = 2 MiB blocks.
    let common = ["a", "-t7z", "-mx1", "-mtm-", "-mtc-", "-mta-"];
    let make = |bin: &Path, name: &str, extra: &[&str]| -> Vec<u8> {
        let mut a: Vec<&str> = common.to_vec();
        a.extend_from_slice(extra);
        a.extend_from_slice(&[name, "src"]);
        let o = run(bin, &a, d.path());
        assert_eq!(o.code, 0, "{} {}", bin.display(), o.stderr);
        std::fs::read(d.path().join(name)).unwrap()
    };
    let r_mt = make(&rzz(), "r_mt.7z", &["-mmt4", "-m0=LZMA2:d=1m"]);
    let z_split = make(&z, "z_split.7z", &["-mmt4", "-m0=LZMA2:d=1m:c=2m"]);
    let z_auto = make(&z, "z_auto.7z", &["-mmt4", "-m0=LZMA2:d=1m"]);
    assert!(r_mt == z_split, "rzz -mmt4 differs from 7zz with c=2m");
    assert!(r_mt != z_auto, "block size was not changed");
    let r_st = make(&rzz(), "r_st.7z", &["-mmt1", "-m0=LZMA2:d=1m"]);
    let z_st = make(&z, "z_st.7z", &["-mmt1", "-m0=LZMA2:d=1m"]);
    assert!(r_st == z_st, "single-threaded output differs from 7zz");
}

/// A large Deflate item takes the parallel inflate path (sz_deflate::par_inflate). Extracted
/// bytes, test output and error results must still match 7zz, for intact, corrupted and
/// truncated archives.
#[test]
fn large_deflate_item_parallel_inflate_matches_7zz() {
    let z = need_7zz!();
    let d = tempfile::tempdir().unwrap();
    let mut big = gen_data(DataKind::Text, 6 << 20, 1);
    big.extend(gen_data(DataKind::Random, 3 << 20, 2));
    big.extend(gen_data(DataKind::Mixed, 6 << 20, 3));
    write_tree(&d.path().join("src"), &[("big.bin".to_string(), big), ("small.txt".to_string(), b"small".to_vec())]);
    assert_eq!(run(&z, &["a", "-tzip", "-mmt1", "a.zip", "src"], d.path()).code, 0);
    let arc = std::fs::read(d.path().join("a.zip")).unwrap();
    assert!(arc.len() > 6 << 20, "item too small for the parallel path");
    let mut bad = arc.clone();
    for k in [arc.len() / 3, arc.len() / 2] {
        bad[k] ^= 0x55;
    }
    std::fs::write(d.path().join("bad.zip"), &bad).unwrap();
    std::fs::write(d.path().join("cut.zip"), &arc[..arc.len() * 7 / 10]).unwrap();
    for name in ["a.zip", "bad.zip", "cut.zip"] {
        let a = run(&z, &["t", name], d.path());
        let b = run(&rzz(), &["t", name], d.path());
        assert_eq!(a.code, b.code, "{name}");
        assert_eq!(body(&a.stdout), body(&b.stdout), "{name}");
        assert_eq!(a.stderr, b.stderr, "{name}");
        let (o7, or) = (format!("o7_{name}"), format!("or_{name}"));
        // rzz deletes broken files unless -kb (rzz only); 7zz keeps them
        let (o1, x) = (format!("o1_{name}"), &["x", "-kb", name, "-y"]);
        let a = run(&z, &["x", name, &format!("-o{o7}"), "-y"], d.path());
        let b = run(&rzz(), &[&x[..], &[&format!("-o{or}")]].concat(), d.path());
        let c = run(&rzz(), &[&x[..], &["-mmt1", &format!("-o{o1}")]].concat(), d.path());
        assert_eq!(a.code, b.code, "{name}");
        assert_eq!(b.code, c.code, "{name}");
        // the parallel path writes exactly what the sequential decoder writes
        assert!(diff_trees(&d.path().join(&o1), &d.path().join(&or)).is_empty(), "{name}: parallel and -mmt1 differ");
        // truncated input: 7-Zip's bit reader pads with 0xFF and writes a few more garbage bytes
        // before failing; rzz's sequential decoder stops at the end (see INTEGRATION-TODO)
        if name != "cut.zip" {
            assert!(diff_trees(&d.path().join(&o7), &d.path().join(&or)).is_empty(), "{name}: extracted files differ from 7zz");
        }
    }
    assert!(diff_trees(&d.path().join("src"), &d.path().join("or_a.zip/src")).is_empty());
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
        let r = run(bin, &["x", "../evil.zip", "-oout", "-y"], &base);
        assert!(r.code == 0 || r.code == 2, "{}", r.stderr);
    }
    // same tree, nothing outside the output directories
    let diffs = diff_trees(&d.path().join("o7_base"), &d.path().join("or_base"));
    assert!(diffs.is_empty(), "{diffs:?}");
    assert!(!d.path().join("evil.txt").exists());
    assert!(!d.path().join("b.txt").exists());
    assert!(!Path::new("/abs/path.txt").exists());
    assert_eq!(std::fs::read(d.path().join("or_base/out/evil.txt")).unwrap(), b"e1");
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

fn run_with_stdin(bin: &Path, args: &[&str], cwd: &Path, input: &str) -> Out {
    use std::io::Write;
    use std::process::Stdio;
    let mut c =
        Command::new(bin).args(args).current_dir(cwd).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    c.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    let o = c.wait_with_output().unwrap();
    Out {
        code: o.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

/// Without `-y` (ask before overwrite) a zip with distinct paths is extracted in parallel when
/// the output folder starts empty; duplicate names keep the in-order prompts of 7-Zip.
#[test]
fn ask_mode_extraction_matches_7zz() {
    let z = need_7zz!();
    let d = tempfile::tempdir().unwrap();
    make_tree(d.path());
    run(&z, &["a", "-tzip", "t.zip", "src"], d.path());
    for (bin, out) in [(&z, "a7"), (&rzz(), "ar")] {
        let r = run_with_stdin(bin, &["x", "t.zip", &format!("-o{out}")], d.path(), "");
        assert_eq!(r.code, 0, "{}", r.stderr);
    }
    assert!(diff_trees(&d.path().join("a7"), &d.path().join("ar")).is_empty());

    // two items named f.txt, then g.txt
    let made = Command::new("python3")
        .args([
            "-c",
            "import zipfile,warnings\nwarnings.simplefilter('ignore')\n\
             with zipfile.ZipFile('dup.zip','w') as z:\n z.writestr('f.txt','first')\n z.writestr('f.txt','second!')\n z.writestr('g.txt','g')",
        ])
        .current_dir(d.path())
        .status()
        .is_ok_and(|s| s.success());
    if !made {
        eprintln!("python3 not found; skipping the duplicate-name part");
        return;
    }
    for answer in ["n\n", "y\n", "u\n", "s\n"] {
        let mut outs = Vec::new();
        for (bin, out) in [(&z, "d7"), (&rzz(), "dr")] {
            // the prompt shows the output path, so both extract to "o"
            let _ = std::fs::remove_dir_all(d.path().join(out));
            let r = run_with_stdin(bin, &["x", "dup.zip", "-oo"], d.path(), answer);
            std::fs::rename(d.path().join("o"), d.path().join(out)).unwrap();
            outs.push((r.code, body(&r.stdout), r.stderr));
        }
        assert_eq!(outs[0], outs[1], "answer {answer:?}");
        assert!(diff_trees(&d.path().join("d7"), &d.path().join("dr")).is_empty(), "answer {answer:?}");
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
        let pick =
            |s: &str| s.lines().filter(|l| l.contains("file") && !l.starts_with("Files read")).map(|s| s.to_string()).collect::<Vec<_>>();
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

#[test]
fn benchmark_table_layout_matches_7zz() {
    let z = need_7zz!();
    let d = tempfile::tempdir().unwrap();
    // Layout of everything after the program header: digits collapsed, spacing collapsed
    // (column widths vary with the measured numbers). The "Compiler:" line names the
    // compiler and the 7zz build features, so only its prefix is compared.
    let shape = |s: &str| -> Vec<String> {
        s.lines()
            .skip_while(|l| !l.starts_with("Compiler:"))
            .map(|l| if l.starts_with("Compiler:") { "Compiler:".to_string() } else { l.to_string() })
            .map(|l| l.chars().map(|c| if c.is_ascii_digit() { '9' } else { c }).collect::<String>())
            .map(|l| l.split_whitespace().map(|w| if w.chars().all(|c| c == '9') { "N" } else { w }).collect::<Vec<_>>().join(" "))
            .collect()
    };
    // -mtic: fixed small complexity, so each pass is short.
    // LZMA table, hash/BW table, and the total bench (TotalBench: `-mm=*`)
    for args in [
        &["b", "1", "-md18", "-mmt1", "-mtic=20"][..],
        &["b", "-mm=crc32", "-mmt1", "-md12", "-mtic=10"][..],
        &["b", "-mm=*", "-mmt1", "-md16", "-mtic=10"][..],
    ] {
        let a = run(&z, args, d.path());
        let b = run(&rzz(), args, d.path());
        assert_eq!(a.code, 0, "{}", a.stderr);
        assert_eq!(b.code, 0, "{}", b.stderr);
        // CRC32:12 (the 12-table software CRC) is not built into 7zz for arm64 with
        // hardware CRC (Z7_CRC_HW_FORCE); sz-hash keeps it, so that row has numbers in rzz.
        let rz: String =
            b.stdout.lines().map(|l| if l.starts_with("CRC32:12 ") { "CRC32:12    \n".to_string() } else { format!("{l}\n") }).collect();
        let (sa, sb) = (shape(&a.stdout), shape(&rz));
        assert_eq!(sa, sb, "{args:?}\n--- 7zz\n{}\n--- rzz\n{}", a.stdout, b.stdout);
        // the system lines of Bench(): uname, page size, CPU brand
        assert!(b.stdout.contains("\nCompiler: "), "{}", b.stdout);
        assert!(b.stdout.contains("\nPageSize:"), "{}", b.stdout);
        assert!(b.stdout.contains("\nRAM size: "), "{}", b.stdout);
        assert!(!b.stdout.contains("RAM size:      ? MB"), "{}", b.stdout);
    }
    let b = run(&rzz(), &["b", "1", "-md18", "-mmt1", "-mtic=20"], d.path());
    assert!(b.stdout.contains(" d18 mt1 tic=20\n"), "{}", b.stdout);
    for l in [
        "                       Compressing  |                  Decompressing",
        "Dict     Speed Usage    R/U Rating  |      Speed Usage    R/U Rating",
    ] {
        assert!(b.stdout.contains(l), "{}", b.stdout);
    }
    let b = run(&rzz(), &["b", "-mm=*", "-mmt1", "-md16", "-mtic=10"], d.path());
    for l in
        ["Method           Speed Usage    R/U Rating   E/U Effec", "                 KiB/s     %   MIPS   MIPS     %     %", "AES256CBC:3 "]
    {
        assert!(b.stdout.lines().any(|x| x == l), "{l:?}\n{}", b.stdout);
    }
    assert!(b.stdout.lines().any(|l| l.starts_with("Tot:")), "{}", b.stdout);
}

fn write_hash_tree(dir: &Path) {
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("a.txt"), gen_data(DataKind::Text, 3000, 11)).unwrap();
    std::fs::write(dir.join("sub/b.txt"), gen_data(DataKind::Random, 20000, 12)).unwrap();
    std::fs::write(dir.join("c.txt"), b"third file\n").unwrap();
}

/// Create / add / update / delete / rename of hash archives (NHash::CHandler update):
/// identical console output and identical archive bytes.
#[test]
fn hash_archive_update_matches_7zz() {
    let z = need_7zz!();
    let d = tempfile::tempdir().unwrap();
    let (d7, dr) = (d.path().join("w7"), d.path().join("wr"));
    write_hash_tree(&d7);
    write_hash_tree(&dr);
    let steps: Vec<(Vec<&str>, &str)> = vec![
        (vec!["a", "s.sha256", "a.txt", "sub/b.txt"], "s.sha256"),
        (vec!["a", "s.sha256", "c.txt"], "s.sha256"),
        (vec!["u", "s.sha256", "a.txt"], "s.sha256"),
        (vec!["d", "s.sha256", "c.txt"], "s.sha256"),
        (vec!["rn", "s.sha256", "a.txt", "z.txt"], "s.sha256"),
        (vec!["a", "m.md5", "a.txt", "sub"], "m.md5"),
        (vec!["a", "-mflags=td", "t.sha1", "a.txt", "sub"], "t.sha1"),
        (vec!["a", "-mflags=z", "zz.sha256", "a.txt", "c.txt"], "zz.sha256"),
        (vec!["a", "-mm=sha1", "x.sha256", "a.txt"], "x.sha256"),
        (vec!["a", "c.crc32", "a.txt", "sub/b.txt"], "c.crc32"),
        // not a hash extension: falls back to 7z (bytes differ by mtime; output only)
        (vec!["a", "bad.foo", "a.txt"], ""),
    ];
    for (i, (args, arc)) in steps.iter().enumerate() {
        if i == 2 {
            // changed content for the `u` step
            std::fs::write(d7.join("a.txt"), b"changed\n").unwrap();
            std::fs::write(dr.join("a.txt"), b"changed\n").unwrap();
        }
        let a = run(&z, args, &d7);
        let b = run(&rzz(), args, &dr);
        assert_eq!(a.code, b.code, "{args:?}\n{}\n{}", a.stdout, b.stdout);
        assert_eq!(body(&a.stdout), body(&b.stdout), "{args:?}");
        assert_eq!(a.stderr, b.stderr, "{args:?}");
        if arc.is_empty() {
            continue;
        }
        let (fa, fb) = (std::fs::read(d7.join(arc)).ok(), std::fs::read(dr.join(arc)).ok());
        assert!(fa.is_some(), "{args:?}");
        assert_eq!(fa, fb, "{args:?}: archive contents differ");
    }
}

/// `l`, `l -slt`, `t` (verify) and the `x` refusal on hash files, including foreign
/// formats (BSD tag, CRLF, comments), CRC mismatches, missing files and bad lines.
#[test]
fn hash_archive_list_and_verify_match_7zz() {
    let z = need_7zz!();
    let d = tempfile::tempdir().unwrap();
    let w = d.path();
    write_hash_tree(w);
    let r = run(&z, &["a", "s.sha256", "a.txt", "sub/b.txt"], w);
    assert_eq!(r.code, 0, "{}", r.stdout);
    let s = std::fs::read_to_string(w.join("s.sha256")).unwrap();
    let ha = s.lines().next().unwrap()[..64].to_string();
    let bad = format!("{}0", &ha[..63]);
    std::fs::write(w.join("tag.sha256"), format!("SHA256 (a.txt) = {ha}\nSHA256 (sub/b.txt) = {}\n", &s.lines().nth(1).unwrap()[..64]))
        .unwrap();
    std::fs::write(w.join("crlf.sha256"), format!("{ha}  a.txt\r\n")).unwrap();
    std::fs::write(w.join("cm.sha256"), format!("; comment\n{ha} *a.txt\n")).unwrap();
    std::fs::write(w.join("mis.sha256"), format!("{bad}  a.txt\n{ha}  missing.txt\n")).unwrap();
    std::fs::write(w.join("bad.sha256"), "garbage line\n").unwrap();
    std::fs::write(w.join("only.sha256"), format!("{ha}\n")).unwrap();
    std::fs::create_dir_all(w.join("d")).unwrap();
    std::fs::copy(w.join("s.sha256"), w.join("d/s.sha256")).unwrap();
    let mut cases: Vec<Vec<&str>> = Vec::new();
    for f in ["s.sha256", "tag.sha256", "crlf.sha256", "cm.sha256", "mis.sha256", "bad.sha256", "only.sha256"] {
        cases.push(vec!["l", f]);
        cases.push(vec!["l", "-slt", f]);
        cases.push(vec!["t", f]);
    }
    cases.push(vec!["t", "-bb3", "s.sha256"]);
    cases.push(vec!["t", "s.sha256", "a.txt"]);
    cases.push(vec!["t", "-tHash", "s.sha256"]);
    cases.push(vec!["t", "d/s.sha256"]);
    cases.push(vec!["t", "-shd.", "d/s.sha256"]);
    cases.push(vec!["x", "-oout", "s.sha256"]);
    for args in &cases {
        let a = run(&z, args, w);
        let b = run(&rzz(), args, w);
        assert_eq!(a.code, b.code, "{args:?}\n{}\n{}", a.stdout, b.stdout);
        assert_eq!(body(&a.stdout), body(&b.stdout), "{args:?}");
        assert_eq!(a.stderr, b.stderr, "{args:?}");
    }
    assert!(!w.join("out").exists());
}

/// `i`: the Hash format line (last format entry) and the Codecs section.
#[test]
fn info_hash_and_codecs_match_7zz() {
    let z = need_7zz!();
    let d = tempfile::tempdir().unwrap();
    let a = run(&z, &["i"], d.path()).stdout;
    let b = run(&rzz(), &["i"], d.path()).stdout;
    let hash_line = |s: &str| s.lines().find(|l| l.contains("  Hash     ")).map(str::to_string);
    assert!(hash_line(&a).is_some());
    assert_eq!(hash_line(&a), hash_line(&b));
    let section = |s: &str| -> Vec<String> {
        s.lines().skip_while(|l| *l != "Codecs:").skip(1).take_while(|l| !l.is_empty()).map(str::to_string).collect()
    };
    let (ca, cb) = (section(&a), section(&b));
    assert!(!cb.is_empty(), "{b}");
    // the RAR codecs live in 7zz's Rar module; they are not registered in sz_codecs yet
    let ca_no_rar: Vec<&String> =
        ca.iter().filter(|l| !l.ends_with(" Rar1") && !l.ends_with(" Rar2") && !l.ends_with(" Rar3") && !l.ends_with(" Rar5")).collect();
    let cb_no_rar: Vec<&String> =
        cb.iter().filter(|l| !l.ends_with(" Rar1") && !l.ends_with(" Rar2") && !l.ends_with(" Rar3") && !l.ends_with(" Rar5")).collect();
    assert_eq!(ca_no_rar, cb_no_rar);
}

/// A small x86-64 ELF executable: one PT_LOAD segment and the sections .text, .shstrtab,
/// .symtab (sh_link -> .strtab, sh_info -> .text) and .strtab, so the ELF handler's
/// user-defined item columns ("Entry Size", "Link Section", "Info Section") have values.
fn tiny_elf() -> Vec<u8> {
    let text = [0x90u8; 64];
    let strtab = b"\0foo\0";
    let mut sym = vec![0u8; 24];
    sym.extend_from_slice(&1u32.to_le_bytes());
    sym.extend_from_slice(&[0x12, 0]);
    sym.extend_from_slice(&1u16.to_le_bytes());
    sym.extend_from_slice(&0x40_1000u64.to_le_bytes());
    sym.extend_from_slice(&0u64.to_le_bytes());
    let shstr: &[u8] = b"\0.text\0.shstrtab\0.symtab\0.strtab\0";
    let name = |n: &[u8]| shstr.windows(n.len()).position(|w| w == n).unwrap() as u32;
    let o_text = 64 + 56;
    let o_sym = (o_text + text.len() + 7) & !7;
    let o_str = o_sym + sym.len();
    let o_shs = o_str + strtab.len();
    let o_sh = (o_shs + shstr.len() + 7) & !7;
    // (name, type, flags, addr, offset, size, link, info, align, entsize)
    type Shdr = (u32, u32, u64, u64, usize, usize, u32, u32, u64, u64);
    let sections: [Shdr; 4] = [
        (name(b".text\0"), 1, 6, 0x40_1000, o_text, text.len(), 0, 0, 16, 0),
        (name(b".shstrtab\0"), 3, 0, 0, o_shs, shstr.len(), 0, 0, 1, 0),
        (name(b".symtab\0"), 2, 0, 0, o_sym, sym.len(), 4, 1, 8, 24),
        (name(b".strtab\0"), 3, 0, 0, o_str, strtab.len(), 0, 0, 1, 0),
    ];
    let mut b = Vec::new();
    b.extend_from_slice(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0");
    for v in [2u16, 62] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.extend_from_slice(&1u32.to_le_bytes());
    for v in [0x40_1000u64, 64, o_sh as u64] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.extend_from_slice(&0u32.to_le_bytes());
    for v in [64u16, 56, 1, 64, sections.len() as u16 + 1, 2] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.extend_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    b.extend_from_slice(&5u32.to_le_bytes()); // R+X
    for v in [o_text as u64, 0x40_1000, 0x40_1000, text.len() as u64, text.len() as u64, 0x1000] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.extend_from_slice(&text);
    b.resize(o_sym, 0);
    b.extend_from_slice(&sym);
    b.extend_from_slice(strtab);
    b.extend_from_slice(shstr);
    b.resize(o_sh + 64, 0); // + the null section header
    for (nm, ty, flags, addr, off, size, link, info, align, entsize) in sections {
        b.extend_from_slice(&nm.to_le_bytes());
        b.extend_from_slice(&ty.to_le_bytes());
        for v in [flags, addr, off as u64, size as u64] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&link.to_le_bytes());
        b.extend_from_slice(&info.to_le_bytes());
        b.extend_from_slice(&align.to_le_bytes());
        b.extend_from_slice(&entsize.to_le_bytes());
    }
    b
}

/// hdiutil-made 8 MiB MBR disk with one FAT partition, as a raw (.cdr) image. macOS only.
fn hdiutil_mbr_image(dir: &Path) -> Option<PathBuf> {
    if !cfg!(target_os = "macos") || !Path::new("/usr/bin/hdiutil").exists() {
        return None;
    }
    let dmg = dir.join("disk.dmg");
    let ok = |args: &[&str]| Command::new("hdiutil").args(args).current_dir(dir).output().is_ok_and(|o| o.status.success());
    if !ok(&["create", "-quiet", "-size", "8m", "-fs", "MS-DOS", "-layout", "MBRSPUD", "-volname", "TMBR", "disk.dmg"])
        || !ok(&["convert", "-quiet", "-format", "UDTO", "-o", "disk", "disk.dmg"])
    {
        eprintln!("hdiutil failed; skipping the MBR image");
        return None;
    }
    let _ = std::fs::remove_file(dmg);
    let p = dir.join("disk.cdr");
    p.exists().then_some(p)
}

/// sz-formats test fixture `<fmt>/<name>`.
fn format_fixture(fmt: &str, name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../sz-formats/tests/fixtures").join(fmt).join(name)
}

/// Fixed VHD (raw data + 512-byte footer) around `data`.
fn fixed_vhd(data: &[u8]) -> Vec<u8> {
    let mut f = vec![0u8; 512];
    f[..8].copy_from_slice(b"conectix");
    f[8..12].copy_from_slice(&2u32.to_be_bytes());
    f[12..16].copy_from_slice(&0x10000u32.to_be_bytes());
    f[0x10..0x18].copy_from_slice(&u64::MAX.to_be_bytes());
    f[0x18..0x1C].copy_from_slice(&0x2E0B_1234u32.to_be_bytes());
    f[0x1C..0x20].copy_from_slice(b"win ");
    f[0x20..0x24].copy_from_slice(&0x000A_0000u32.to_be_bytes());
    f[0x24..0x28].copy_from_slice(b"Wi2k");
    f[0x28..0x30].copy_from_slice(&(data.len() as u64).to_be_bytes());
    f[0x30..0x38].copy_from_slice(&(data.len() as u64).to_be_bytes());
    f[0x38..0x3C].copy_from_slice(&0x0F00_FF3Fu32.to_be_bytes());
    f[0x3C..0x40].copy_from_slice(&2u32.to_be_bytes()); // fixed
    f[0x44..0x54].copy_from_slice(&[7; 16]);
    let sum = f.iter().enumerate().filter(|(i, _)| !(0x40..0x44).contains(i)).fold(0u32, |a, (_, &b)| a.wrapping_add(b as u32));
    f[0x40..0x44].copy_from_slice(&(!sum).to_be_bytes());
    let mut v = data.to_vec();
    v.extend(f);
    v
}

/// `l -slt` of formats with handler-defined (kpidUserDefined) properties, some placed between
/// the standard ones (PE, VHD, NTFS, Ext), and with raw properties (NTFS "Link" / "NT
/// Security", WIM "SHA-1", RAR5 "Checksum"): the whole output must equal 7zz's. Also the MBR
/// item columns (and the "----" block of the nested FAT) and a Mach-O binary from the system.
#[test]
fn list_slt_user_props_match_7zz() {
    let z = need_7zz!();
    let d = tempfile::tempdir().unwrap();
    let dp = d.path();
    std::fs::write(dp.join("tiny.elf"), tiny_elf()).unwrap();
    std::fs::write(dp.join("fixed.vhd"), fixed_vhd(&gen_data(DataKind::Text, 1 << 20, 3))).unwrap();
    // (file, extra switches)
    let mut cases: Vec<(String, Vec<&str>)> = vec![("tiny.elf".into(), vec![]), ("fixed.vhd".into(), vec![])];
    let mut copy = |fmt: &str, name: &str, args: Vec<&'static str>| {
        if std::fs::copy(format_fixture(fmt, name), dp.join(name)).is_ok() {
            cases.push((name.to_string(), args));
        } else {
            eprintln!("fixture {fmt}/{name} missing; skipped");
        }
    };
    copy("ext", "ext2_1k.img", vec![]);
    copy("ext", "ext4_small.img", vec![]);
    copy("rar", "rar5_sfx.exe", vec!["-tPE"]); // PE: "Virtual Address" / "Comment" follow the user props
    copy("rar", "rar5_blake2.rar", vec![]); // raw kpidChecksum
    copy("ntfs", "dfvfs_ntfs.raw.gz", vec![]);
    if dp.join("dfvfs_ntfs.raw.gz").exists() {
        let r = run(&z, &["e", "-y", "dfvfs_ntfs.raw.gz"], dp);
        assert_eq!(r.code, 0, "{}", r.stderr);
        cases.push(("dfvfs_ntfs.raw".into(), vec![]));
    }
    write_tree(&dp.join("w"), &[("a.txt".to_string(), b"hello\n".to_vec()), ("d/b.bin".to_string(), gen_data(DataKind::Random, 5000, 1))]);
    let r = run(&z, &["a", "-twim", "t.wim", "w"], dp);
    assert_eq!(r.code, 0, "{}", r.stderr);
    cases.push(("t.wim".into(), vec![])); // raw kpidSha1, "Images"
    if let Some(p) = hdiutil_mbr_image(dp) {
        cases.push((p.file_name().unwrap().to_string_lossy().into_owned(), vec![]));
    }
    if std::fs::copy("/bin/ls", dp.join("ls.bin")).is_ok() {
        cases.push(("ls.bin".into(), vec![]));
    }
    for (n, extra) in &cases {
        let mut args = vec!["l", "-slt"];
        args.extend(extra.iter().copied());
        args.push(n.as_str());
        let a = run(&z, &args, dp);
        let b = run(&rzz(), &args, dp);
        assert_eq!(a.code, b.code, "{n}: {}", b.stderr);
        assert_eq!(body(&a.stdout), body(&b.stdout), "{n}");
    }
    let elf = run(&rzz(), &["l", "-slt", "tiny.elf"], dp).stdout;
    assert!(elf.contains("Entry Size = 24\nLink Section = .strtab\nInfo Section = .text\n"), "{elf}");
    if dp.join("dfvfs_ntfs.raw").exists() {
        let ntfs = run(&rzz(), &["l", "-slt", "dfvfs_ntfs.raw"], dp).stdout;
        assert!(ntfs.contains("\nSector Size = 512\nMFT Record Size = 1024\n"), "{ntfs}");
        assert!(ntfs.contains("\nNT Security = Administrators Administrators d:2 104\n"), "{ntfs}");
    }
}
