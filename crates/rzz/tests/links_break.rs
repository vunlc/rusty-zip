//! Differential tests of the `rzz` console (port of 7z2606-src/CPP/7zip/UI/Console and
//! UI/Common/ArchiveExtractCallback.cpp) against the reference `7zz` binary: hard links and
//! symbolic-link times on extraction, Ctrl+C (ConsoleClose), and the macOS behavior of
//! `-slp` / `-stm`. Tests skip when `reference/7zz` is absent.

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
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

fn sh(cmd: &str, cwd: &Path) -> bool {
    Command::new("sh").arg("-c").arg(cmd).current_dir(cwd).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
}

/// Every file and link below `dir` (not following links): type, link count, mtime; for
/// symbolic links also atime and target. Plus the sizes of the hard-link groups (inode sharing).
fn tree_state(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut inodes: BTreeMap<u64, u32> = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            let rel = p.strip_prefix(dir).unwrap().display().to_string();
            let m = std::fs::symlink_metadata(&p).unwrap();
            if m.is_dir() {
                stack.push(p);
            } else if m.file_type().is_symlink() {
                let t = std::fs::read_link(&p).unwrap();
                // an atime that is not in the archive is "now" (or macOS's value for UTIME_OMIT)
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
                let a = if (m.atime() - now).abs() < 120 { "now".to_string() } else { m.atime().to_string() };
                out.push(format!("L {rel} -> {} m={} a={a}", t.display(), m.mtime()));
            } else {
                *inodes.entry(m.ino()).or_default() += 1;
                out.push(format!("F {rel} n={} m={}", m.nlink(), m.mtime()));
            }
        }
    }
    out.sort();
    let mut groups: Vec<u32> = inodes.into_values().collect();
    groups.sort();
    out.push(format!("inode groups {groups:?}"));
    out
}

/// Items 1 and 2: hard links (kpidHardLink of tar; the kpidINode logic of cpio / xar:
/// PrepareHardLinks) and the times of extracted symbolic links (SetLinkFileTime with
/// AT_SYMLINK_NOFOLLOW), with the default, `-snh` and `-snh-`.
#[test]
fn hard_links_and_symlink_times_match_7zz() {
    let z = need_7zz!();
    let d = tempfile::tempdir().unwrap();
    let w = d.path();
    let src = w.join("src");
    std::fs::create_dir_all(src.join("d")).unwrap();
    std::fs::write(src.join("a"), b"hello\n").unwrap();
    std::fs::hard_link(src.join("a"), src.join("d/b")).unwrap();
    std::fs::hard_link(src.join("a"), src.join("c")).unwrap();
    std::os::unix::fs::symlink("a", src.join("sl")).unwrap();
    std::os::unix::fs::symlink("d", src.join("sd")).unwrap();
    assert!(sh("touch -t 202001010101 src/a && touch -h -t 201901010101 src/sl && touch -h -t 201801010101 src/sd", w));

    let mut arcs = Vec::new();
    for (name, args) in [("t7.tar", ["a", "-snh", "-snl", "t7.tar", "src"]), ("t7.7z", ["a", "-snh", "-snl", "t7.7z", "src"])] {
        assert_eq!(run(&z, &args, w).code, 0);
        arcs.push(name);
    }
    // bsdtar (libarchive) formats with inode numbers (cpio, xar) and tar hard links
    for (name, cmd) in [
        ("bsd.tar", "bsdtar cf bsd.tar src"),
        ("bsd.cpio", "bsdtar --format=cpio -cf bsd.cpio src"),
        ("newc.cpio", "bsdtar --format=newc -cf newc.cpio src"),
        ("x.xar", "bsdtar --format=xar -cf x.xar src"),
    ] {
        if sh(cmd, w) {
            arcs.push(name);
        } else {
            eprintln!("bsdtar can't make {name}; skipped");
        }
    }
    for arc in &arcs {
        for sw in ["", "-snh", "-snh-", "-y"] {
            let (o7, or) = (format!("o7_{arc}{sw}"), format!("or_{arc}{sw}"));
            let mut a7 = vec!["x".to_string(), format!("-o{o7}"), arc.to_string()];
            let mut ar = vec!["x".to_string(), format!("-o{or}"), arc.to_string()];
            if !sw.is_empty() {
                a7.insert(1, sw.to_string());
                ar.insert(1, sw.to_string());
            }
            let a7: Vec<&str> = a7.iter().map(String::as_str).collect();
            let ar: Vec<&str> = ar.iter().map(String::as_str).collect();
            let a = run(&z, &a7, w);
            let b = run(&rzz(), &ar, w);
            assert_eq!(a.code, b.code, "{arc} {sw}\n{}\n{}", a.stdout, b.stdout);
            assert_eq!(body(&a.stdout), body(&b.stdout), "{arc} {sw}");
            assert_eq!(tree_state(&w.join(&o7)), tree_state(&w.join(&or)), "{arc} {sw}");
        }
    }
    // the hard links really share an inode, and the link times are those of the links
    let st = tree_state(&w.join("or_newc.cpio"));
    assert!(st.contains(&"inode groups [3]".to_string()), "{st:?}");
    let sl = std::fs::symlink_metadata(w.join("or_t7.tar/src/sl")).unwrap();
    let a = std::fs::metadata(w.join("or_t7.tar/src/a")).unwrap();
    assert_ne!(sl.mtime(), a.mtime());
}

/// Item 3: ConsoleClose. SIGINT while `a` compresses: "Break signaled" on stderr, exit code 255
/// (NExitCode::kUserBreak), and no partial archive or temp file is left.
#[test]
fn sigint_during_add_matches_7zz() {
    let d = tempfile::tempdir().unwrap();
    let w = d.path();
    // 48 MiB of incompressible data: -mx9 -mmt1 takes many seconds
    let mut data = vec![0u8; 48 << 20];
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    for c in data.chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        c.copy_from_slice(&x.to_le_bytes()[..c.len()]);
    }
    std::fs::write(w.join("big"), &data).unwrap();
    drop(data);
    let mut bins = vec![("rzz", rzz())];
    if let Some(z) = reference_7zz() {
        bins.push(("7zz", z));
    }
    for (tag, bin) in bins {
        let arc = format!("{tag}.7z");
        let child = Command::new(&bin)
            .args(["a", "-mx9", "-mmt1", &arc, "big"])
            .current_dir(w)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(800));
        assert!(Command::new("kill").args(["-INT", &child.id().to_string()]).status().unwrap().success());
        let o = child.wait_with_output().unwrap();
        assert_eq!(o.status.code(), Some(255), "{tag}");
        assert_eq!(String::from_utf8_lossy(&o.stderr), "\n\nBreak signaled\n", "{tag}");
        let left: Vec<String> =
            std::fs::read_dir(w).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).filter(|n| n != "big").collect();
        assert!(left.is_empty(), "{tag}: {left:?}");
    }
}

/// Item 6: `-slp` (Z7_LARGE_PAGES: parsed; on macOS it only sets g_LargePageSize, shown as
/// "(LP)" by the benchmark) and `-stm` (no affinity API on macOS: logged with ENOSYS).
#[test]
fn slp_and_stm_match_7zz() {
    let z = need_7zz!();
    let d = tempfile::tempdir().unwrap();
    let w = d.path();
    std::fs::write(w.join("a.txt"), b"abc\n").unwrap();
    for sw in ["-slp", "-slp-", "-slp1:ps21", "-slp2:min12:failstop:nomadvise", "-slp:x", "-slpps21", "-stm", "-stm1", "-stmff", "-stmxz"] {
        let a = run(&z, &["a", sw, "-bso0", "x.7z", "a.txt"], w);
        let _ = std::fs::remove_file(w.join("x.7z"));
        let b = run(&rzz(), &["a", sw, "-bso0", "x.7z", "a.txt"], w);
        let _ = std::fs::remove_file(w.join("x.7z"));
        assert_eq!(a.code, b.code, "{sw}");
        assert_eq!(body(&a.stdout), body(&b.stdout), "{sw}");
        assert_eq!(a.stderr, b.stderr, "{sw}");
    }
    let ram = |bin: &Path, sw: &str| -> Vec<String> {
        let o = run(bin, &["b", sw, "-mmt1", "-md18", "-mtic=4"], w);
        o.stdout
            .lines()
            .filter(|l| l.starts_with("RAM "))
            .map(|l| l.split_whitespace().filter(|t| !t.chars().all(|c| c.is_ascii_digit())).collect::<Vec<_>>().join(" "))
            .collect()
    };
    for sw in ["-slp", "-slp1:ps21", "-slp-"] {
        let b = ram(&rzz(), sw);
        assert_eq!(ram(&z, sw), b, "{sw}");
        assert_eq!(b.len(), 2);
    }
    assert!(ram(&rzz(), "-slp1:ps21")[0].contains("MB (LP),"));
}

/// The console SFX module (Update.cpp: `-sfx` without a name is kDefaultSfxModule "7zCon.sfx";
/// a name without a path separator is looked up next to the program; RustyZip also takes the
/// Cargo binary "7zCon"). Needs `cargo build --release -p rzz -p sz-sfx` (skips without it).
#[test]
fn sfx_module_lookup_and_extract() {
    let module = rzz().parent().unwrap().join("7zCon");
    if !module.exists() {
        eprintln!("{} not built (cargo build -p sz-sfx); skipping", module.display());
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let w = d.path();
    let src = w.join("src");
    std::fs::create_dir_all(src.join("sub")).unwrap();
    std::fs::write(src.join("a.txt"), b"alpha\n".repeat(1000)).unwrap();
    std::fs::write(src.join("sub/b.bin"), (0..50_000u32).map(|i| (i * 7 % 251) as u8).collect::<Vec<_>>()).unwrap();
    let module_s = module.to_str().unwrap().to_string();
    let explicit = format!("-sfx{module_s}");
    for (name, sw) in [("s_default", "-sfx"), ("s_named", "-sfx7zCon.sfx"), ("s_path", explicit.as_str())] {
        let r = run(&rzz(), &["a", sw, name, "src"], w);
        // kSFXExtension is "" on Unix: no extension is added
        assert_eq!(r.code, 0, "{sw}\n{}{}", r.stdout, r.stderr);
        let sfx = w.join(name);
        assert!(sfx.exists(), "{sw}");
        // the module is copied first, then the archive
        let data = std::fs::read(&sfx).unwrap();
        let m = std::fs::read(&module).unwrap();
        assert_eq!(&data[..m.len()], &m[..], "{sw}");
        assert_eq!(&data[m.len()..m.len() + 6], b"7z\xBC\xAF\x27\x1C", "{sw}");
        // run it
        assert!(Command::new("chmod").args(["+x", sfx.to_str().unwrap()]).status().unwrap().success());
        let out = w.join(format!("out_{name}"));
        let o = Command::new(&sfx).arg(format!("-o{}", out.display())).arg("-y").current_dir(w).output().unwrap();
        assert_eq!(o.status.code(), Some(0), "{sw}\n{}", String::from_utf8_lossy(&o.stdout));
        assert_eq!(std::fs::read(out.join("src/a.txt")).unwrap(), std::fs::read(src.join("a.txt")).unwrap());
        assert_eq!(std::fs::read(out.join("src/sub/b.bin")).unwrap(), std::fs::read(src.join("sub/b.bin")).unwrap());
    }
    // `7zCon.sfx` given with a path is not looked up next to the program
    let r = run(&rzz(), &["a", "-sfx./7zCon.sfx", "s_bad", "src"], w);
    assert_eq!(r.code, 2);
    assert!(
        r.stdout.contains("cannot find specified SFX module\n./7zCon.sfx\nerrno=2 : No such file or directory\n"),
        "{}{}",
        r.stdout,
        r.stderr
    );
    if let Some(z) = reference_7zz() {
        // same error text as 7zz for a missing module
        let a = run(&z, &["a", "-sfxnope.sfx", "s_bad", "src"], w);
        let b = run(&rzz(), &["a", "-sfxnope.sfx", "s_bad", "src"], w);
        assert_eq!((a.code, body(&a.stdout), a.stderr), (b.code, body(&b.stdout), b.stderr));
        // and 7zz with the same module makes the same file
        let a = run(&z, &["a", &explicit, "s7", "src"], w);
        assert_eq!(a.code, 0);
        assert!(std::fs::read(w.join("s7")).unwrap() == std::fs::read(w.join("s_path")).unwrap());
    }
}
