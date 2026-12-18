//! Tar reading: archives made by bsdtar (ustar / pax / gnutar / v7) and 7zz, crafted edge cases;
//! listing compared with `7zz l -slt`, extraction compared with `7zz x`.

#[path = "tar_common/mod.rs"]
mod common;

use common::*;
use std::path::Path;
use sz_core::{InArchive, OpResult, PropId, PropValue};
use sz_formats::tar::TarHandler;

fn tar() -> Box<dyn InArchive> {
    Box::new(TarHandler::new())
}

const ARC_IDS: &[PropId] = &[PropId::PhySize, PropId::HeadersSize, PropId::CodePage, PropId::Characts, PropId::Comment];

/// Full differential check of one tar file.
fn check_tar(path: &Path, dir: &Path) {
    let mut h = open_path(tar(), path).unwrap_or_else(|e| panic!("open {}: {e}", path.display()));
    let (arc, items) = slt(path, &[]);
    let mut diffs = compare_items(h.as_ref(), &items, &[]);
    diffs.extend(compare_arc(h.as_ref(), &arc, ARC_IDS));
    assert!(diffs.is_empty(), "{}:\n{}", path.display(), diffs.join("\n"));

    // extraction: compare file contents with 7zz x
    let x7 = extract_7zz(path, dir);
    for parallel in [false, true] {
        let (data, res) = extract_all(h.as_mut(), parallel);
        for i in 0..h.num_items() {
            let is_dir = matches!(h.item_property(i, PropId::IsDir).unwrap(), PropValue::Bool(true));
            if is_dir {
                continue;
            }
            assert_eq!(res.get(&i), Some(&OpResult::Ok), "{} item {i}", path.display());
            let p = prop_str(h.as_ref(), i, PropId::Path).unwrap();
            let link = prop_str(h.as_ref(), i, PropId::SymLink);
            let hard = prop_str(h.as_ref(), i, PropId::HardLink);
            let fp = x7.join(&p);
            if link.is_some() {
                let target = std::fs::read_link(&fp).unwrap();
                assert_eq!(target.to_string_lossy().as_bytes(), &data[&i][..], "symlink {p}");
                continue;
            }
            if hard.is_some() {
                continue;
            }
            if let Ok(m) = std::fs::symlink_metadata(&fp)
                && m.is_file()
            {
                let want = std::fs::read(&fp).unwrap();
                assert_eq!(data[&i].len(), want.len(), "{p}");
                assert!(data[&i] == want, "{p} data differs");
            }
        }
    }
    assert!(all_ok(&test_all(h.as_mut())));
}

fn make_tree(src: &Path) {
    std::fs::create_dir_all(src.join("dir/empty")).unwrap();
    std::fs::create_dir_all(src.join("deep").join("x".repeat(60)).join("y".repeat(60))).unwrap();
    std::fs::write(src.join("a.txt"), b"hello\n").unwrap();
    std::fs::write(src.join("big.bin"), sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 3_000_000, 5)).unwrap();
    std::fs::write(src.join(format!("dir/{}.txt", "n".repeat(120))), b"long name").unwrap();
    std::fs::write(src.join("dir/ünïcødé €.txt"), "uni".as_bytes()).unwrap();
    std::fs::write(src.join("deep").join("x".repeat(60)).join("y".repeat(60)).join("f.txt"), b"deep").unwrap();
    std::os::unix::fs::symlink("a.txt", src.join("link")).unwrap();
    std::os::unix::fs::symlink(format!("dir/{}.txt", "n".repeat(120)), src.join("longlink")).unwrap();
    std::fs::hard_link(src.join("a.txt"), src.join("hard")).unwrap();
    for i in 0..50 {
        std::fs::write(src.join(format!("dir/small{i}.txt")), format!("{i}").repeat(i)).unwrap();
    }
}

#[test]
fn bsdtar_formats() {
    if !have_7zz() || !have_tool("tar") {
        return;
    }
    let t = tmpdir();
    let src = t.path().join("src");
    make_tree(&src);
    for fmt in ["pax", "gnutar", "ustar", "v7"] {
        let name = format!("{fmt}.tar");
        // ustar / v7 can't store some long names: bsdtar skips them with a warning (exit 1)
        let _ = std::process::Command::new("tar")
            .args(["--format", fmt, "-cf", &name, "-C", "src", "."])
            .current_dir(t.path())
            .env("COPYFILE_DISABLE", "1")
            .output()
            .unwrap();
        let p = t.path().join(&name);
        assert!(p.exists(), "{name}");
        check_tar(&p, t.path());
    }
}

#[test]
fn sevenzip_written_tars() {
    if !have_7zz() {
        return;
    }
    let t = tmpdir();
    let src = t.path().join("src");
    make_tree(&src);
    for name in ["gnu.tar", "posix.tar", "pax.tar"] {
        let args: Vec<&str> = match name {
            "gnu.tar" => vec!["a", "-ttar", "-snl", name, "src"],
            "posix.tar" => vec!["a", "-ttar", "-snl", "-mm=posix", name, "src"],
            _ => vec!["a", "-ttar", "-snl", "-mm=pax", "-mtp=3", "-mtc", "-mta", name, "src"],
        };
        sz_testutil::run_7zz(&args, Some(t.path()));
        check_tar(&t.path().join(name), t.path());
    }
}

// ------------------------------------------------------------------------------------------
// crafted headers

fn octal(buf: &mut [u8], v: u64) {
    let n = buf.len() - 1;
    let s = format!("{v:0n$o}");
    buf[..n].copy_from_slice(s.as_bytes());
    buf[n] = 0;
}

fn header(name: &[u8], flag: u8, size_field: &[u8; 12], extra: impl FnOnce(&mut [u8; 512])) -> [u8; 512] {
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name);
    octal(&mut h[100..108], 0o644);
    octal(&mut h[108..116], 0);
    octal(&mut h[116..124], 0);
    h[124..136].copy_from_slice(size_field);
    octal(&mut h[136..148], 1_700_000_000);
    h[156] = flag;
    h[257..265].copy_from_slice(b"ustar  \0");
    extra(&mut h);
    h[148..156].fill(b' ');
    let sum: u32 = h.iter().map(|&b| b as u32).sum();
    let s = format!("{sum:06o}\0 ");
    h[148..156].copy_from_slice(s.as_bytes());
    h
}

fn size_field(v: u64) -> [u8; 12] {
    let mut f = [0u8; 12];
    if v >= 1 << 33 {
        f[0] = 0x80;
        f[4..].copy_from_slice(&v.to_be_bytes());
    } else {
        octal(&mut f, v);
    }
    f
}

#[test]
fn crafted_edge_cases() {
    if !have_7zz() {
        return;
    }
    let t = tmpdir();

    // 1. > 8 GiB size in base-256 (truncated archive: only the header)
    let mut big = Vec::new();
    big.extend_from_slice(&header(b"huge.bin", b'0', &size_field(9 << 30), |_| {}));
    big.extend_from_slice(&[0u8; 1024]);
    let p = t.path().join("huge.tar");
    std::fs::write(&p, &big).unwrap();
    let h = open_path(tar(), &p).unwrap();
    assert_eq!(h.item_property(0, PropId::Size).unwrap(), PropValue::U64(9 << 30));
    let (arc, items) = slt(&p, &[]);
    let diffs = compare_items(h.as_ref(), &items, &[]);
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
    assert_eq!(fmt_prop(PropId::PhySize, &h.archive_property(PropId::PhySize).unwrap()), arc["Physical Size"]);
    assert_eq!(h.archive_property(PropId::ErrorFlags).unwrap(), PropValue::U32(sz_core::error::error_flags::UNEXPECTED_END));

    // 2. path traversal / absolute names come through unchanged
    let mut a = Vec::new();
    for n in [&b"../../evil.txt"[..], b"/abs/path.txt", b"a/../../b.txt", b"./c.txt"] {
        a.extend_from_slice(&header(n, b'0', &size_field(3), |_| {}));
        let mut d = [0u8; 512];
        d[..3].copy_from_slice(b"abc");
        a.extend_from_slice(&d);
    }
    a.extend_from_slice(&[0u8; 1024]);
    let p = t.path().join("trav.tar");
    std::fs::write(&p, &a).unwrap();
    let h = open_path(tar(), &p).unwrap();
    assert_eq!(prop_str(h.as_ref(), 0, PropId::Path).unwrap(), "../../evil.txt");
    assert_eq!(prop_str(h.as_ref(), 1, PropId::Path).unwrap(), "/abs/path.txt");
    let (arc, items) = slt(&p, &[]);
    let mut diffs = compare_items(h.as_ref(), &items, &[]);
    diffs.extend(compare_arc(h.as_ref(), &arc, ARC_IDS));
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));

    // 3. old GNU sparse file ('S'): 3 blocks (one in an extension record)
    let blocks: [(u64, u64); 5] = [(0, 512), (4096, 1024), (10240, 512), (20480, 512), (40960, 100)];
    let real = 41060u64;
    let pack: u64 = blocks.iter().map(|b| b.1).sum();
    let mut s = Vec::new();
    s.extend_from_slice(&header(b"sparse.bin", b'S', &size_field(pack), |h| {
        for (i, (o, z)) in blocks.iter().take(4).enumerate() {
            let p = 386 + 24 * i;
            octal(&mut h[p..p + 12], *o);
            octal(&mut h[p + 12..p + 24], *z);
        }
        h[482] = 1;
        octal(&mut h[483..495], real);
    }));
    let mut ext = [0u8; 512];
    octal(&mut ext[0..12], blocks[4].0);
    octal(&mut ext[12..24], blocks[4].1);
    s.extend_from_slice(&ext);
    let mut expect = vec![0u8; real as usize];
    for (bi, (o, z)) in blocks.iter().enumerate() {
        let d: Vec<u8> = (0..*z).map(|k| (k as u8) ^ (bi as u8 * 37 + 1)).collect();
        expect[*o as usize..(*o + *z) as usize].copy_from_slice(&d);
        s.extend_from_slice(&d);
    }
    let pad = (512 - s.len() % 512) % 512;
    s.extend(std::iter::repeat_n(0, pad));
    s.extend_from_slice(&[0u8; 1024]);
    let p = t.path().join("sparse.tar");
    std::fs::write(&p, &s).unwrap();
    let mut h = open_path(tar(), &p).unwrap();
    let (arc, items) = slt(&p, &[]);
    let mut diffs = compare_items(h.as_ref(), &items, &[]);
    diffs.extend(compare_arc(h.as_ref(), &arc, ARC_IDS));
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
    let (data, res) = extract_all(h.as_mut(), false);
    assert_eq!(res[&0], OpResult::Ok);
    assert!(data[&0] == expect);
    let x7 = extract_7zz(&p, t.path());
    assert!(std::fs::read(x7.join("sparse.bin")).unwrap() == expect);
    // item_stream of a sparse item
    let st = h.item_stream(0).unwrap().unwrap();
    let mut buf = vec![0u8; real as usize];
    st.read_exact_at(0, &mut buf).unwrap();
    assert!(buf == expect);

    // 4. GNU long name / long link records + signed checksum is accepted
    let long = format!("{}/{}", "d".repeat(80), "f".repeat(80));
    let mut g = Vec::new();
    let mut nm = long.clone().into_bytes();
    nm.push(0);
    g.extend_from_slice(&header(b"././@LongLink", b'L', &size_field(nm.len() as u64), |_| {}));
    let mut d = nm.clone();
    d.resize(512, 0);
    g.extend_from_slice(&d);
    g.extend_from_slice(&header(&long.as_bytes()[..100], b'0', &size_field(2), |_| {}));
    let mut d = [0u8; 512];
    d[..2].copy_from_slice(b"hi");
    g.extend_from_slice(&d);
    g.extend_from_slice(&[0u8; 1024]);
    let p = t.path().join("long.tar");
    std::fs::write(&p, &g).unwrap();
    let h = open_path(tar(), &p).unwrap();
    assert_eq!(prop_str(h.as_ref(), 0, PropId::Path).unwrap(), long);
    let (arc, items) = slt(&p, &[]);
    let mut diffs = compare_items(h.as_ref(), &items, &[]);
    diffs.extend(compare_arc(h.as_ref(), &arc, ARC_IDS));
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));

    // 5. garbage is not an archive; an empty "x.tar" (only zero records) is
    assert!(open_mem(tar(), vec![0x55; 2048], Some("x.bin")).is_err());
    assert!(open_mem(tar(), vec![0; 1024], Some("x.bin")).is_err());
    let h = open_mem(tar(), vec![0; 10240], Some("x.tar")).unwrap();
    assert_eq!(h.num_items(), 0);
}

#[test]
fn is_arc_signature() {
    use sz_core::IsArcResult;
    let h = header(b"a", b'0', &size_field(0), |_| {});
    assert_eq!(sz_formats::tar::is_arc_tar(&h), IsArcResult::Yes);
    assert_eq!(sz_formats::tar::is_arc_tar(&h[..100]), IsArcResult::NeedMoreInput);
    let mut bad = h;
    bad[148] = b'x';
    assert_eq!(sz_formats::tar::is_arc_tar(&bad), IsArcResult::No);
    let ai = sz_formats::tar::arc_info();
    assert_eq!(ai.name, "tar");
    assert_eq!(&h[257..262], ai.signatures[0]);
}

#[path = "names_common/mod.rs"]
mod names;

/// ustar header block for `name` (regular file of `size` bytes, or directory with `typeflag` '5').
fn ustar_header(name: &[u8], size: usize, typeflag: u8) -> [u8; 512] {
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name);
    h[100..108].copy_from_slice(if typeflag == b'5' { b"0000755\0" } else { b"0000644\0" });
    h[108..116].copy_from_slice(b"0000000\0");
    h[116..124].copy_from_slice(b"0000000\0");
    h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    h[136..148].copy_from_slice(b"14707362061\0");
    h[156] = typeflag;
    h[257..265].copy_from_slice(b"ustar\x0000");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|&b| b as u32).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    h
}

/// Names with invalid UTF-8 (bad lead byte, truncated sequence, encoded surrogate) are
/// converted with ConvertUTF8ToUnicode, as 7zz does (listing and extracted names); the code page
/// property doesn't change that on macOS (g_ForceToUTF8).
#[test]
fn invalid_utf8_names() {
    let mut tar = Vec::new();
    let names: [&[u8]; 4] = [b"caf\xE9.txt", b"ok\xE2\x82.txt", b"\xED\xA0\x80s.txt", b"good\xC3\xA9.txt"];
    tar.extend_from_slice(&ustar_header(b"d\xFF/", 0, b'5'));
    for n in names.iter().chain([&&b"d\xFF/f.txt"[..]]) {
        tar.extend_from_slice(&ustar_header(n, 3, b'0'));
        let mut blk = [0u8; 512];
        blk[..3].copy_from_slice(b"hi\n");
        tar.extend_from_slice(&blk);
    }
    tar.extend_from_slice(&[0u8; 1024]);
    let dir = tmpdir();
    let p = dir.path().join("names.tar");
    std::fs::write(&p, &tar).unwrap();
    let h = names::open(Box::new(TarHandler::new()), &p);
    names::check_against_7zz(
        h.as_ref(),
        &p,
        "tar",
        &["d\u{EFFF}", "caf\u{EFE9}.txt", "ok\u{EFE2}\u{EF82}.txt", "\u{EFED}\u{EFA0}\u{EF80}s.txt", "good\u{E9}.txt", "d\u{EFFF}/f.txt"],
    );
    // a code page other than UTF-8 gives the same names
    let mut h2 = TarHandler::new();
    h2.set_open_properties(&[("cp".to_string(), PropValue::U32(1252))]).unwrap();
    let h2 = names::open(Box::new(h2), &p);
    assert_eq!(names::paths(h2.as_ref()), names::paths(h.as_ref()));
}
