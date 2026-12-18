//! Differential tests of the Xar handler against reference/7zz. Archives are created at test
//! time with macOS `xar` (gzip / bzip2 / none / lzma / xz data, SHA1 / SHA256 / SHA512 / MD5 /
//! none checksums) and `pkgbuild` (.pkg).

#[path = "apple_common/mod.rs"]
mod common;

use common::*;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use sz_core::{InArchive, OpResult, PropId, PropValue};
use sz_formats::xar::XarHandler;

fn xar_create(dir: &Path, out: &Path, compression: &str, toc: &str, file: &str) -> bool {
    Command::new("xar")
        .arg("-cf")
        .arg(out)
        .arg(format!("--compression={compression}"))
        .arg(format!("--toc-cksum={toc}"))
        .arg(format!("--file-cksum={file}"))
        .arg("src") // xar's -C only applies to extraction: run in `dir`
        .current_dir(dir)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
        && out.exists()
}

fn write_items(h: &mut dyn InArchive, out: &Path) -> BTreeMap<u32, OpResult> {
    let (data, res) = extract_all(h, false);
    for i in 0..h.num_items() {
        let path = prop_str(h, i, PropId::Path).unwrap_or_default();
        let is_dir = matches!(h.item_property(i, PropId::IsDir).unwrap(), PropValue::Bool(true));
        let p = out.join(&path);
        if is_dir {
            std::fs::create_dir_all(&p).unwrap();
        } else if let Some(d) = data.get(&i) {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            if let Ok(PropValue::Str(link)) = h.item_property(i, PropId::SymLink) {
                std::os::unix::fs::symlink(link, &p).unwrap();
            } else {
                std::fs::write(&p, d).unwrap();
            }
        }
    }
    res
}

fn result_msg(r: OpResult) -> &'static str {
    match r {
        OpResult::UnsupportedMethod => "Unsupported Method",
        OpResult::DataError => "Data Error",
        OpResult::CrcError => "CRC Failed",
        OpResult::HeadersError => "Headers Error",
        OpResult::UnexpectedEnd => "Unexpected end of archive",
        other => panic!("unexpected {other:?}"),
    }
}

/// Our results must equal the `ERROR: <msg> : <path>` lines of `7zz t`.
fn check_test_vs_7zz(h: &mut dyn InArchive, arc: &Path) -> BTreeMap<u32, OpResult> {
    let res = test_all(h);
    let (_, out) = sz_testutil::try_7zz(&["t", "-tXar", arc.to_str().unwrap()], None);
    let mut ours_errors = 0;
    for i in 0..h.num_items() {
        let path = prop_str(h, i, PropId::Path).unwrap();
        let r = res.get(&i).copied().unwrap_or(OpResult::Ok);
        if r == OpResult::Ok {
            continue;
        }
        ours_errors += 1;
        let msg = result_msg(r);
        assert!(out.contains(&format!("ERROR: {msg} : {path}")), "7zz lacks `{msg}` for {path}:\n{out}");
    }
    let theirs = out.lines().filter(|l| l.starts_with("ERROR: ") && l.contains(" : ")).count();
    assert_eq!(ours_errors, theirs, "{res:?}\n{out}");
    res
}

fn full_check(arc_path: &Path, scratch: &Path, expect_errors: bool) {
    let tag = arc_path.file_name().unwrap().to_string_lossy().into_owned();
    let mut h = open_or_panic(Box::new(XarHandler::new()), arc_path);
    let (arc, items) = slt(arc_path, &["-tXar"]);
    assert_eq!(arc.get("Type").map(String::as_str), Some("Xar"), "{tag}");
    let d = compare_items(h.as_ref(), &items, &[PropId::INode]);
    assert!(d.is_empty(), "{tag}: {d:#?}");
    // iNode is printed by 7-Zip as "(v >> 48)-(v & (2^48 - 1))"
    for (i, it) in items.iter().enumerate() {
        let ours = match h.item_property(i as u32, PropId::INode).unwrap() {
            PropValue::U64(v) => format!("{}-{}", v >> 48, v & ((1 << 48) - 1)),
            _ => String::new(),
        };
        assert_eq!(Some(&ours), it.get("iNode"), "{tag}: item {i}");
    }
    let d = compare_arc(h.as_ref(), &arc, &[PropId::Method, PropId::PhySize, PropId::CTime, PropId::SubType]);
    assert!(d.is_empty(), "{tag}: {d:#?}");

    let res = check_test_vs_7zz(h.as_mut(), arc_path);
    assert_eq!(res.values().any(|&r| r != OpResult::Ok), expect_errors, "{tag}: {res:?}");

    let ours = scratch.join(format!("ours_{tag}"));
    let eres = write_items(h.as_mut(), &ours);
    assert_eq!(eres, res, "{tag}: extract vs test results");
    let theirs = scratch.join(format!("x7_{tag}"));
    let o = format!("-o{}", theirs.display());
    let _ = sz_testutil::try_7zz(&["x", "-y", "-tXar", &o, arc_path.to_str().unwrap()], None);
    if !expect_errors {
        let d = sz_testutil::diff_trees(&ours, &theirs);
        assert!(d.is_empty(), "{tag}: {d:#?}");
    }
    // parallel extraction gives the same data and results
    let (pdata, pres) = extract_all(h.as_mut(), true);
    let (sdata, _) = extract_all(h.as_mut(), false);
    assert_eq!(pres, res, "{tag}");
    assert!(pdata == sdata, "{tag}: parallel data differs");
    // item_stream: copy-method files and [TOC].xml
    for i in 0..h.num_items() {
        if let Some(s) = h.item_stream(i).unwrap() {
            let mut b = vec![0u8; s.size().unwrap() as usize];
            s.read_exact_at(0, &mut b).unwrap();
            assert!(sdata.get(&i).is_none_or(|d| *d == b), "{tag}: item_stream {i}");
        }
    }
}

fn src_dir() -> tempfile::TempDir {
    let dir = tmpdir();
    make_src_tree(&dir.path().join("src"), true);
    dir
}

#[test]
fn xar_methods_and_checksums() {
    if !have_7zz() || !have_tool("xar") {
        return;
    }
    let dir = src_dir();
    let combos = [
        ("gzip", "sha1", "sha1", false),
        ("gzip", "sha256", "sha256", false),
        ("gzip", "sha512", "sha512", false),
        ("bzip2", "sha1", "sha256", false),
        ("none", "md5", "md5", false),
        ("none", "none", "none", false),
        ("gzip", "md5", "sha1", false),
        ("lzma", "sha1", "sha1", true),
        ("xz", "sha1", "sha1", true),
    ];
    for (c, t, f, errors) in combos {
        let out = dir.path().join(format!("{c}_{t}_{f}.xar"));
        if !xar_create(dir.path(), &out, c, t, f) {
            eprintln!("note: xar cannot create {c}/{t}/{f}, skipped");
            continue;
        }
        // lzma/xz are only unsupported when the file really got compressed
        full_check(&out, dir.path(), errors);
    }
}

#[test]
fn xar_corrupted() {
    if !have_7zz() || !have_tool("xar") {
        return;
    }
    let dir = src_dir();
    for (c, t) in [("gzip", "sha1"), ("none", "sha256"), ("bzip2", "sha512")] {
        let out = dir.path().join(format!("c_{c}.xar"));
        assert!(xar_create(dir.path(), &out, c, t, t));
        let h = open_or_panic(Box::new(XarHandler::new()), &out);
        // corrupt the middle of the largest file's data
        let (mut best, mut off) = (0u64, 0u64);
        for i in 0..h.num_items() - 1 {
            if let (Some(p), Some(o)) =
                (h.item_property(i, PropId::PackSize).unwrap().as_u64(), h.item_property(i, PropId::Offset).unwrap().as_u64())
                && p > best
            {
                best = p;
                off = o;
            }
        }
        let mut data = std::fs::read(&out).unwrap();
        data[(off + best / 2) as usize] ^= 0x40;
        let bad = dir.path().join(format!("bad_{c}.xar"));
        std::fs::write(&bad, &data).unwrap();
        let mut h = open_or_panic(Box::new(XarHandler::new()), &bad);
        let res = check_test_vs_7zz(h.as_mut(), &bad);
        assert!(res.values().any(|&r| r != OpResult::Ok), "{c}: not detected");

        // corrupt TOC checksum -> CRC warning flag
        let mut data = std::fs::read(&out).unwrap();
        let hs = u16::from_be_bytes([data[4], data[5]]) as usize;
        let ps = u64::from_be_bytes(data[8..16].try_into().unwrap()) as usize;
        data[hs + ps] ^= 1;
        let badtoc = dir.path().join(format!("badtoc_{c}.xar"));
        std::fs::write(&badtoc, &data).unwrap();
        let h = open_or_panic(Box::new(XarHandler::new()), &badtoc);
        assert_eq!(h.archive_property(PropId::WarningFlags).unwrap(), PropValue::U32(sz_core::error::error_flags::CRC_ERROR));
        let (_, o7) = sz_testutil::try_7zz(&["l", badtoc.to_str().unwrap()], None);
        assert!(o7.contains("CRC Failed") || o7.contains("WARNINGS"), "{o7}");
    }
    assert!(open_mem(Box::new(XarHandler::new()), b"xar!\0\x1c\0\x01junk".to_vec(), None).is_err());
    assert!(open_mem(Box::new(XarHandler::new()), vec![0u8; 50], None).is_err());
}

#[test]
fn xar_pkg() {
    if !have_7zz() || !have_tool("pkgbuild") {
        return;
    }
    let dir = src_dir();
    let pkg = dir.path().join("t.pkg");
    let ok = Command::new("pkgbuild")
        .args(["--quiet", "--root"])
        .arg(dir.path().join("src"))
        .args(["--identifier", "com.example.rustyzip.test", "--version", "1.0", "--install-location", "/tmp/rz"])
        .arg(&pkg)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        eprintln!("note: pkgbuild failed, skipping");
        return;
    }
    full_check(&pkg, dir.path(), false);
    let h = open_or_panic(Box::new(XarHandler::new()), &pkg);
    assert_eq!(h.archive_property(PropId::SubType).unwrap(), PropValue::Str("pkg".into()));
    let main = h.archive_property(PropId::MainSubfile).unwrap().as_u32().unwrap();
    assert_eq!(prop_str(h.as_ref(), main, PropId::Path).unwrap(), "Payload");
}

/// Perf: `cargo test --release --test xar_read -- --ignored --nocapture xar_speed`.
#[test]
#[ignore]
fn xar_speed() {
    if !have_7zz() || !have_tool("xar") {
        return;
    }
    use sz_testutil::{DataKind, gen_data};
    let dir = tmpdir();
    let src = dir.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    for i in 0..3 {
        std::fs::write(src.join(format!("big{i}.bin")), gen_data(DataKind::Mixed, 40 << 20, i)).unwrap();
    }
    for i in 0..2000 {
        std::fs::write(src.join(format!("small{i}.txt")), gen_data(DataKind::Text, 30_000, 100 + i)).unwrap();
    }
    let arc = dir.path().join("p.xar");
    assert!(xar_create(dir.path(), &arc, "gzip", "sha1", "sha1"));
    let t = std::time::Instant::now();
    let mut h = open_or_panic(Box::new(XarHandler::new()), &arc);
    let total: u64 = (0..h.num_items()).filter_map(|i| h.item_property(i, PropId::Size).unwrap().as_u64()).sum();
    let r = extract_to_dir_streaming(h.as_mut(), &dir.path().join("o"));
    let ours = t.elapsed().as_secs_f64();
    assert!(all_ok(&r));
    let o = format!("-o{}", dir.path().join("o7").display());
    let t = std::time::Instant::now();
    sz_testutil::run_7zz(&["x", "-y", &o, arc.to_str().unwrap()], None);
    let theirs = t.elapsed().as_secs_f64();
    eprintln!(
        "xar gzip {} MB: ours {:.0} MB/s ({ours:.2}s), 7zz {:.0} MB/s ({theirs:.2}s)",
        total >> 20,
        total as f64 / ours / 1e6,
        total as f64 / theirs / 1e6
    );
}

/// A hand-made xar (the macOS tool can't write MD5 / lzma / xz): MD5 checksums, an lzma file
/// (unsupported), a zlib file with a wrong extracted checksum, an empty name, XML entities,
/// a symlink and a file without data.
#[test]
fn xar_crafted() {
    if !have_7zz() {
        return;
    }
    use sz_core::codec::encode_to_vec;
    let zlib = |d: &[u8]| encode_to_vec(&mut sz_deflate::ZlibEncoder::new(), d).unwrap();
    let sha1 = |d: &[u8]| {
        let mut h = sz_hash::Sha1::new();
        h.update(d);
        h.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    let md5 = |d: &[u8]| {
        let mut h = sz_hash::Md5::new();
        h.update(d);
        h.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    let plain = b"plain data, stored\n".to_vec();
    let text = sz_testutil::gen_data(sz_testutil::DataKind::Text, 5000, 9);
    let ztext = zlib(&text);
    let lz = b"not really lzma".to_vec();
    // heap: [toc checksum (sha1, 20 bytes)] [plain] [ztext] [ztext again] [lz]
    let mut heap = vec![0u8; 20];
    let o_plain = heap.len();
    heap.extend_from_slice(&plain);
    let o_z = heap.len();
    heap.extend_from_slice(&ztext);
    let o_z2 = heap.len();
    heap.extend_from_slice(&ztext);
    let o_lz = heap.len();
    heap.extend_from_slice(&lz);
    let file = |id: u32, name: &str, ty: &str, extra: &str, inner: &str| {
        format!(
            "<file id=\"{id}\"><name>{name}</name><type>{ty}</type><mode>0644</mode><uid>501</uid><gid>20</gid>\
             <user>u</user><group>g</group><mtime>2024-05-06T07:08:10Z</mtime><ctime>2024-05-06T07:08:11Z</ctime>\
             <atime>bad</atime><inode>{}</inode>{extra}{inner}</file>",
            (3u64 << 48) + id as u64
        )
    };
    let data = |off: usize, len: usize, size: usize, enc: &str, ext: &str, arc: &str, style: &str| {
        format!(
            "<data><length>{len}</length><offset>{off}</offset><size>{size}</size><encoding style=\"{enc}\"/>\
             <extracted-checksum style=\"{style}\">{ext}</extracted-checksum>\
             <archived-checksum style=\"{style}\">{arc}</archived-checksum></data>"
        )
    };
    let mut toc = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<xar><toc>");
    toc.push_str("<checksum style=\"sha1\"><offset>0</offset><size>20</size></checksum>");
    toc.push_str("<creation-time>2024-05-06T07:08:09</creation-time>");
    let dir_inner = [
        file(
            2,
            "a&amp;b &lt;md5&gt;.txt",
            "file",
            "",
            &data(o_plain, plain.len(), plain.len(), "application/octet-stream", &md5(&plain), &md5(&plain), "md5"),
        ),
        file(3, "z.txt", "file", "", &data(o_z, ztext.len(), text.len(), "application/x-gzip", &sha1(&text), &sha1(&ztext), "SHA1")),
        file(4, "badsum.txt", "file", "", &data(o_z2, ztext.len(), text.len(), "application/x-gzip", &sha1(b"x"), &sha1(&ztext), "sha1")),
        file(5, "l.lzma", "file", "", &data(o_lz, lz.len(), 100, "application/x-lzma", "00", "00", "sha1")),
        file(6, "", "file", "", ""),
        file(7, "link", "symlink", "<link type=\"file\">z.txt</link>", ""),
    ]
    .concat();
    toc.push_str(&file(1, "dir", "directory", "", &dir_inner));
    toc.push_str("</toc></xar>");
    let ztoc = zlib(toc.as_bytes());
    let mut arc = Vec::new();
    arc.extend_from_slice(b"xar!");
    arc.extend_from_slice(&28u16.to_be_bytes());
    arc.extend_from_slice(&1u16.to_be_bytes());
    arc.extend_from_slice(&(ztoc.len() as u64).to_be_bytes());
    arc.extend_from_slice(&(toc.len() as u64).to_be_bytes());
    arc.extend_from_slice(&1u32.to_be_bytes()); // SHA1
    arc.extend_from_slice(&ztoc);
    let mut h1 = sz_hash::Sha1::new();
    h1.update(&ztoc);
    heap[..20].copy_from_slice(&h1.finalize());
    arc.extend_from_slice(&heap);
    let dir = tmpdir();
    let p = dir.path().join("crafted.xar");
    std::fs::write(&p, &arc).unwrap();

    let mut h = open_or_panic(Box::new(XarHandler::new()), &p);
    assert_eq!(h.archive_property(PropId::WarningFlags).unwrap(), PropValue::U32(0));
    let (arcp, items) = slt(&p, &["-tXar"]);
    let d = compare_items(h.as_ref(), &items, &[PropId::INode]);
    assert!(d.is_empty(), "{d:#?}");
    let d = compare_arc(h.as_ref(), &arcp, &[PropId::Method, PropId::PhySize, PropId::CTime]);
    assert!(d.is_empty(), "{d:#?}");
    let res = check_test_vs_7zz(h.as_mut(), &p);
    let paths: Vec<String> = (0..h.num_items()).map(|i| prop_str(h.as_ref(), i, PropId::Path).unwrap()).collect();
    let by_name = |n: &str| paths.iter().position(|p| p == n).unwrap() as u32;
    assert_eq!(res[&by_name("dir/l.lzma")], OpResult::UnsupportedMethod);
    assert_eq!(res[&by_name("dir/badsum.txt")], OpResult::CrcError);
    assert_eq!(res[&by_name("dir/z.txt")], OpResult::Ok);
    assert_eq!(res[&by_name("dir/a&b <md5>.txt")], OpResult::Ok);
    assert_eq!(res[&by_name("dir/[5]")], OpResult::Ok);
    assert_eq!(h.item_parent(by_name("dir/z.txt")), Some((by_name("dir"), false)));
    assert_eq!(h.item_parent(by_name("dir")), None);
    assert!(check_item_parents(h.as_ref()) >= 6);
    assert_eq!(h.raw_prop_ids(), [PropId::Checksum]);
    assert!(matches!(h.item_property(by_name("dir/z.txt"), PropId::Checksum).unwrap(), PropValue::Bytes(ref b) if b.len() == 20));
    let (data, _) = extract_all(h.as_mut(), false);
    assert_eq!(data[&by_name("dir/z.txt")], text);
    assert_eq!(data[&by_name("dir/a&b <md5>.txt")], plain);
}

#[path = "names_common/mod.rs"]
mod names;

/// Names (and a symlink target) with invalid UTF-8 in the TOC XML: Utf8StringToProp
/// (ConvertUTF8ToUnicode) gives U+EF00 + byte, as with 7zz, in the listing and on disk.
#[test]
fn xar_invalid_utf8_names() {
    use sz_core::codec::encode_to_vec;
    let zlib = |d: &[u8]| encode_to_vec(&mut sz_deflate::ZlibEncoder::new(), d).unwrap();
    let sha1 = |d: &[u8]| {
        let mut h = sz_hash::Sha1::new();
        h.update(d);
        h.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    let data = b"hi\n";
    let mut heap = vec![0u8; 20];
    let off = heap.len();
    heap.extend_from_slice(data);
    let file = |id: u32, name: &[u8], inner: &[u8]| -> Vec<u8> {
        let mut v = format!("<file id=\"{id}\"><name>").into_bytes();
        v.extend_from_slice(name);
        v.extend_from_slice(b"</name>");
        v.extend_from_slice(inner);
        v.extend_from_slice(b"</file>");
        v
    };
    let file_data = format!(
        "<type>file</type><mode>0644</mode><data><length>{n}</length><offset>{o}</offset><size>{n}</size>\
         <encoding style=\"application/octet-stream\"/><extracted-checksum style=\"sha1\">{c}</extracted-checksum>\
         <archived-checksum style=\"sha1\">{c}</archived-checksum></data>",
        n = data.len(),
        o = off,
        c = sha1(data)
    );
    let mut toc = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<xar><toc>".to_vec();
    toc.extend_from_slice(b"<checksum style=\"sha1\"><offset>0</offset><size>20</size></checksum>");
    let mut dir_inner = b"<type>directory</type><mode>0755</mode>".to_vec();
    dir_inner.extend(file(2, b"caf\xE9.txt", file_data.as_bytes()));
    dir_inner.extend(file(3, b"ok\xE2\x82 &amp; \xED\xA0\x80.txt", file_data.as_bytes()));
    toc.extend(file(1, b"d\xFF", &dir_inner));
    toc.extend(file(4, b"good\xC3\xA9.txt", file_data.as_bytes()));
    toc.extend_from_slice(b"</toc></xar>");
    let ztoc = zlib(&toc);
    let mut arc = Vec::new();
    arc.extend_from_slice(b"xar!");
    arc.extend_from_slice(&28u16.to_be_bytes());
    arc.extend_from_slice(&1u16.to_be_bytes());
    arc.extend_from_slice(&(ztoc.len() as u64).to_be_bytes());
    arc.extend_from_slice(&(toc.len() as u64).to_be_bytes());
    arc.extend_from_slice(&1u32.to_be_bytes()); // SHA1
    arc.extend_from_slice(&ztoc);
    let mut h1 = sz_hash::Sha1::new();
    h1.update(&ztoc);
    heap[..20].copy_from_slice(&h1.finalize());
    arc.extend_from_slice(&heap);
    let dir = tmpdir();
    let p = dir.path().join("names.xar");
    std::fs::write(&p, &arc).unwrap();

    let mut h = names::open(Box::new(XarHandler::new()), &p);
    names::check_against_7zz(
        h.as_ref(),
        &p,
        "xar",
        &["d\u{EFFF}", "d\u{EFFF}/caf\u{EFE9}.txt", "d\u{EFFF}/ok\u{EFE2}\u{EF82} & \u{EFED}\u{EFA0}\u{EF80}.txt", "good\u{E9}.txt"],
    );
    let r = test_all(h.as_mut());
    assert!(all_ok(&r), "{r:?}");
}
