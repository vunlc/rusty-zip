//! SFX end-to-end tests: archives made by the reference 7zz are appended to the 7zCon module
//! (`cat 7zCon a.7z > setup`), the result is run with `-o<dir>` and the output is compared
//! with the source tree.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use sz_testutil::{diff_trees, reference_7zz, run_7zz, small_corpus, write_tree};

fn module() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_7zCon"))
}

/// `cat 7zCon arc.7z > dir/name` (+x).
fn make_sfx(arc: &Path, dir: &Path, name: &str) -> PathBuf {
    let mut data = std::fs::read(module()).unwrap();
    data.extend(std::fs::read(arc).unwrap());
    let p = dir.join(name);
    std::fs::write(&p, data).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    p
}

fn run(exe: &Path, args: &[&str], stdin: Option<&str>) -> Output {
    use std::io::Write;
    let mut c = Command::new(exe);
    c.args(args).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    let mut child = c.spawn().expect("run sfx");
    {
        let mut si = child.stdin.take().unwrap();
        if let Some(s) = stdin {
            let _ = si.write_all(s.as_bytes());
        }
    }
    child.wait_with_output().unwrap()
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

fn source_tree(dir: &Path) {
    let corpus: Vec<_> = small_corpus().into_iter().filter(|(_, d)| d.len() <= 300_000).collect();
    write_tree(dir, &corpus);
}

/// Builds `<method>.7z` with 7zz, appends it to the module, extracts with -o and diffs.
fn roundtrip(tag: &str, switches: &[&str], password: Option<&str>) {
    if reference_7zz().is_none() {
        eprintln!("reference 7zz missing; skipping");
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let src = d.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    source_tree(&src);
    let arc = d.path().join(format!("{tag}.7z"));
    let mut args = vec!["a", "-bd", arc.to_str().unwrap()];
    args.extend_from_slice(switches);
    args.push(".");
    run_7zz(&args, Some(&src));
    let sfx = make_sfx(&arc, d.path(), &format!("{tag}_setup"));
    let out = d.path().join("out");
    let o_arg = format!("-o{}", out.display());
    let mut sargs = vec!["x", o_arg.as_str(), "-y"];
    let p_arg;
    if let Some(p) = password {
        p_arg = format!("-p{p}");
        sargs.push(&p_arg);
    }
    let o = run(&sfx, &sargs, None);
    assert!(o.status.success(), "{tag}: {}", text(&o));
    assert!(text(&o).contains("Everything is Ok"), "{}", text(&o));
    let diffs = diff_trees(&src, &out);
    assert!(diffs.is_empty(), "{tag}: {diffs:?}");

    // `t` without a password on an encrypted archive asks for it on stdin.
    if let Some(p) = password {
        let o = run(&sfx, &["t", "-bd"], Some(&format!("{p}\n")));
        assert!(o.status.success(), "{}", text(&o));
        assert!(text(&o).contains("Enter password:"), "{}", text(&o));
        let o = run(&sfx, &["t", "-bd", "-pwrong"], None);
        assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    }
}

#[test]
fn lzma2() {
    roundtrip("lzma2", &["-m0=lzma2", "-mx=5"], None);
}

#[test]
fn bcj2() {
    roundtrip("bcj2", &["-m0=BCJ2", "-m1=LZMA:d20", "-m2=LZMA:d20", "-m3=LZMA:d20", "-mb0:1", "-mb0s1:2", "-mb0s2:3"], None);
}

#[test]
fn aes_encrypted_headers() {
    roundtrip("aes", &["-m0=lzma2", "-psecret", "-mhe=on"], Some("secret"));
}

#[test]
fn aes_ppmd_delta_arm64() {
    roundtrip("mix", &["-m0=ARM64", "-m1=PPMd", "-psecret"], Some("secret"));
}

#[test]
fn commands_and_switches() {
    if reference_7zz().is_none() {
        eprintln!("reference 7zz missing; skipping");
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let src = d.path().join("src");
    std::fs::create_dir_all(src.join("dir")).unwrap();
    std::fs::write(src.join("dir/a.txt"), b"alpha\n").unwrap();
    std::fs::write(src.join("b.txt"), b"beta\n").unwrap();
    let arc = d.path().join("a.7z");
    run_7zz(&["a", "-bd", arc.to_str().unwrap(), "."], Some(&src));
    let sfx = make_sfx(&arc, d.path(), "setup");

    // help
    let o = run(&sfx, &["-?"], None);
    assert!(o.status.success());
    let t = text(&o);
    assert!(t.contains("Usage: 7zSFX [<command>] [<switches>...] [<file_name>...]"), "{t}");
    assert!(t.contains("-o{Directory}: set Output directory"), "{t}");

    // l
    let o = run(&sfx, &["l"], None);
    let t = text(&o);
    assert!(o.status.success(), "{t}");
    assert!(t.contains("Type = 7z") && t.contains("dir/a.txt") && t.contains("2 files, 1 folders"), "{t}");
    assert!(t.contains("Offset = "), "{t}");

    // t
    let o = run(&sfx, &["t"], None);
    assert!(o.status.success() && text(&o).contains("Everything is Ok"), "{}", text(&o));

    // e: no paths, with a wildcard
    let out = d.path().join("e_out");
    let o = run(&sfx, &["e", &format!("-o{}", out.display()), "*.txt"], None);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(std::fs::read(out.join("a.txt")).unwrap(), b"alpha\n");
    assert_eq!(std::fs::read(out.join("b.txt")).unwrap(), b"beta\n");
    assert!(!out.join("dir").exists());

    // x without -y: overwrite prompt; "n" keeps the old file, "a" replaces all
    let out = d.path().join("x_out");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("b.txt"), b"old").unwrap();
    let o = run(&sfx, &["x", &format!("-o{}", out.display())], Some("n\n"));
    let t = text(&o);
    assert!(o.status.success(), "{t}");
    assert!(t.contains("Would you like to replace the existing file:"), "{t}");
    assert_eq!(std::fs::read(out.join("b.txt")).unwrap(), b"old");
    assert_eq!(std::fs::read(out.join("dir/a.txt")).unwrap(), b"alpha\n");
    let o = run(&sfx, &["x", &format!("-o{}", out.display())], Some("a\n"));
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(std::fs::read(out.join("b.txt")).unwrap(), b"beta\n");
    // -y: no prompt
    std::fs::write(out.join("b.txt"), b"old").unwrap();
    let o = run(&sfx, &["-y", &format!("-o{}", out.display())], None);
    assert!(o.status.success() && !text(&o).contains("Would you like"), "{}", text(&o));
    assert_eq!(std::fs::read(out.join("b.txt")).unwrap(), b"beta\n");

    // errors: unknown command, bad switch
    let o = run(&sfx, &["q"], None);
    assert_eq!(o.status.code(), Some(7));
    assert!(text(&o).contains("ERROR: Unknown command:\nq"), "{}", text(&o));
    let o = run(&sfx, &["-zz"], None);
    assert_eq!(o.status.code(), Some(7));
    assert!(text(&o).contains("Command line error:"), "{}", text(&o));
}

#[test]
fn bare_module_is_not_an_archive() {
    let o = run(&module(), &["t"], None);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("Can't open as archive"), "{}", text(&o));
}
