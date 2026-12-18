//! Tests with an in-test "stored" archive format (no real format handlers needed).
//!
//! Format "mock": "MOCKARC1" then entries { u16 name_len, name, u8 is_dir, u64 mtime_ticks,
//! u32 posix_mode, u64 size, data }. Items whose name contains "bad" report a data error.

use crate::extract::{ExtractOptions, OutDirMode, extract, extract_items};
use crate::extract_callback::{OverwriteMode, PathMode};
use crate::load_codecs::Codecs;
use crate::open_archive::{OpenOptions, open_archive};
use crate::ui::{ExtractUi, OpenUi, OverwriteAnswer, OverwriteFileInfo, SilentUi};
use crate::update::{UpdateOptions, delete_items, rename_item, update};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Mutex;
use sz_core::{
    ArcInfo, AskMode, ExtractCallback, FileTime, InArchive, InStreamRef, IsArcResult, OpResult, OpenCallback, OutArchive, PropId,
    PropValue, Result, SzError, UpdateCallback, UpdateItem, WriteSeek,
};

const MAGIC: &[u8] = b"MOCKARC1";

#[derive(Clone, Debug)]
struct Entry {
    name: String,
    is_dir: bool,
    mtime: u64,
    mode: u32,
    offset: u64,
    size: u64,
}

#[derive(Default)]
struct MockArchive {
    stream: Option<InStreamRef>,
    entries: Vec<Entry>,
    phy_size: u64,
}

fn read_at(s: &InStreamRef, pos: u64, n: usize) -> Result<Vec<u8>> {
    let mut b = vec![0u8; n];
    s.read_exact_at(pos, &mut b).map_err(|_| SzError::UnexpectedEnd)?;
    Ok(b)
}

impl InArchive for MockArchive {
    fn open(&mut self, stream: InStreamRef, _max: Option<u64>, _cb: &dyn OpenCallback) -> Result<()> {
        let size = stream.size()?;
        let m = read_at(&stream, 0, 8).map_err(|_| SzError::NotArchive)?;
        if m != MAGIC {
            return Err(SzError::NotArchive);
        }
        let mut pos = 8u64;
        let mut entries = Vec::new();
        while pos < size {
            let h = read_at(&stream, pos, 2)?;
            let nl = u16::from_le_bytes([h[0], h[1]]) as usize;
            pos += 2;
            let name = String::from_utf8(read_at(&stream, pos, nl)?).map_err(|_| SzError::Headers("name".into()))?;
            pos += nl as u64;
            let f = read_at(&stream, pos, 1 + 8 + 4 + 8)?;
            pos += 21;
            let is_dir = f[0] != 0;
            let mtime = u64::from_le_bytes(f[1..9].try_into().unwrap());
            let mode = u32::from_le_bytes(f[9..13].try_into().unwrap());
            let sz = u64::from_le_bytes(f[13..21].try_into().unwrap());
            entries.push(Entry { name, is_dir, mtime, mode, offset: pos, size: sz });
            pos += sz;
        }
        self.phy_size = pos;
        self.entries = entries;
        self.stream = Some(stream);
        Ok(())
    }
    fn close(&mut self) {
        self.stream = None;
        self.entries.clear();
    }
    fn num_items(&self) -> u32 {
        self.entries.len() as u32
    }
    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let e = &self.entries[index as usize];
        Ok(match prop {
            PropId::Path => PropValue::Str(e.name.clone()),
            PropId::IsDir => PropValue::Bool(e.is_dir),
            PropId::Size | PropId::PackSize => PropValue::U64(e.size),
            PropId::MTime => PropValue::Time(FileTime::with_prec(e.mtime, sz_core::time::prec::HUNDRED_NS)),
            PropId::PosixAttrib => PropValue::U32(e.mode),
            _ => PropValue::Empty,
        })
    }
    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::PhySize => PropValue::U64(self.phy_size),
            _ => PropValue::Empty,
        })
    }
    fn item_prop_ids(&self) -> &[PropId] {
        &[PropId::Path, PropId::IsDir, PropId::Size, PropId::MTime, PropId::PosixAttrib]
    }
    fn archive_prop_ids(&self) -> &[PropId] {
        &[PropId::PhySize]
    }
    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let all: Vec<u32> = (0..self.entries.len() as u32).collect();
        let list = indices.unwrap_or(&all);
        let total: u64 = list.iter().map(|&i| self.entries[i as usize].size).sum();
        cb.set_total(total);
        let mode = if test { AskMode::Test } else { AskMode::Extract };
        let s = self.stream.clone().unwrap();
        for &i in list {
            let e = &self.entries[i as usize];
            let w = cb.get_stream(i, mode)?;
            cb.prepare(i, mode)?;
            let data = read_at(&s, e.offset, e.size as usize)?;
            if let Some(mut w) = w {
                let half = data.len() / 2;
                w.write_all(&data[..half])?;
                if !e.name.contains("bad") {
                    w.write_all(&data[half..])?;
                }
            }
            cb.add_completed(e.size)?;
            let r = if e.name.contains("bad") { OpResult::DataError } else { OpResult::Ok };
            cb.set_operation_result(i, r, false)?;
        }
        Ok(())
    }
    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        let e = &self.entries[index as usize];
        Ok(Some(std::sync::Arc::new(sz_core::stream::SubInStream::new(self.stream.clone().unwrap(), e.offset, e.size))))
    }
    fn as_out(&mut self) -> Option<&mut dyn OutArchive> {
        Some(self)
    }
}

impl OutArchive for MockArchive {
    fn set_properties(&mut self, _props: &[(String, PropValue)]) -> Result<()> {
        Ok(())
    }
    fn update(&mut self, out: &mut dyn WriteSeek, items: &[UpdateItem], cb: &dyn UpdateCallback) -> Result<()> {
        out.write_all(MAGIC)?;
        for (k, it) in items.iter().enumerate() {
            let (data, mtime, mode, is_dir, name) = if !it.new_data {
                let i = it.index_in_archive.unwrap() as usize;
                let e = self.entries[i].clone();
                let d = read_at(self.stream.as_ref().unwrap(), e.offset, e.size as usize)?;
                let name = if it.new_props { it.name.clone() } else { e.name.clone() };
                (d, e.mtime, e.mode, e.is_dir, name)
            } else {
                cb.report_item(k, &it.name);
                let mut d = Vec::new();
                if !it.is_dir
                    && let Some(mut r) = cb.get_stream(k)?
                {
                    r.read_to_end(&mut d)?;
                }
                cb.set_operation_result(k, OpResult::Ok)?;
                (d, it.mtime.map(|t| t.ticks).unwrap_or(0), it.posix_attrib.unwrap_or(0), it.is_dir, it.name.clone())
            };
            out.write_all(&(name.len() as u16).to_le_bytes())?;
            out.write_all(name.as_bytes())?;
            out.write_all(&[is_dir as u8])?;
            out.write_all(&mtime.to_le_bytes())?;
            out.write_all(&mode.to_le_bytes())?;
            out.write_all(&(data.len() as u64).to_le_bytes())?;
            out.write_all(&data)?;
        }
        Ok(())
    }
}

fn mock_is_arc(p: &[u8]) -> IsArcResult {
    if p.len() < 8 {
        return IsArcResult::NeedMoreInput;
    }
    if &p[..8] == MAGIC { IsArcResult::Yes } else { IsArcResult::No }
}

static MOCK: ArcInfo = ArcInfo {
    name: "mock",
    ext: "mock",
    add_ext: "",
    id: 0xEE,
    signatures: &[b"MOCKARC1"],
    signature_offset: 0,
    flags: sz_core::registry::arc_flags::FIND_SIGNATURE,
    time_flags: 0,
    create: || Box::new(MockArchive::default()),
    can_update: true,
    is_arc: Some(mock_is_arc),
};

fn codecs() -> Codecs {
    Codecs::new(vec![&MOCK], sz_hash::all_hashes().iter().collect())
}

/// Writes a mock archive with raw entries (name, is_dir, mode, data).
fn write_raw(path: &Path, entries: &[(&str, bool, u32, &[u8])]) {
    let mut f = fs::File::create(path).unwrap();
    f.write_all(MAGIC).unwrap();
    for (n, d, m, data) in entries {
        f.write_all(&(n.len() as u16).to_le_bytes()).unwrap();
        f.write_all(n.as_bytes()).unwrap();
        f.write_all(&[*d as u8]).unwrap();
        f.write_all(&FileTime::from_unix(1_700_000_000, 0).ticks.to_le_bytes()).unwrap();
        f.write_all(&m.to_le_bytes()).unwrap();
        f.write_all(&(data.len() as u64).to_le_bytes()).unwrap();
        f.write_all(data).unwrap();
    }
}

fn names(link: &crate::ArchiveLink) -> Vec<String> {
    let mut v: Vec<String> = (0..link.num_items()).map(|i| link.item_path(i).unwrap()).collect();
    v.sort();
    v
}

fn opts_x(out: &Path) -> ExtractOptions {
    ExtractOptions { output_dir: out.to_string_lossy().into_owned(), overwrite_mode: OverwriteMode::Overwrite, ..Default::default() }
}

#[test]
fn create_list_extract_roundtrip() {
    let d = tempfile::tempdir().unwrap();
    let src = d.path().join("src");
    fs::create_dir_all(src.join("sub/empty")).unwrap();
    fs::write(src.join("a.txt"), b"hello").unwrap();
    fs::write(src.join("sub/b.bin"), vec![7u8; 100_000]).unwrap();
    fs::set_permissions(src.join("a.txt"), std::os::unix::fs::PermissionsExt::from_mode(0o640)).unwrap();
    let arc = d.path().join("t.mock");
    let arc_s = arc.to_string_lossy().into_owned();
    let c = codecs();
    let st = update(&c, &arc_s, std::slice::from_ref(&src), &UpdateOptions::default(), &SilentUi).unwrap();
    assert_eq!(st.todo.new_data.num_files, 2);
    assert_eq!(st.todo.new_data.num_dirs, 3);
    let link = open_archive(&arc, &OpenOptions::new(c.clone()), &SilentUi).unwrap();
    assert_eq!(link.format_name(), "mock");
    assert_eq!(names(&link), vec!["src", "src/a.txt", "src/sub", "src/sub/b.bin", "src/sub/empty"]);
    drop(link);
    let out = d.path().join("out");
    let xs = extract(&c, &opts_x(&out), std::slice::from_ref(&arc), &SilentUi).unwrap();
    assert_eq!(xs.num_files, 2);
    assert_eq!(xs.num_folders, 3);
    assert_eq!(xs.unpack_size, 100_005);
    assert_eq!(fs::read(out.join("src/a.txt")).unwrap(), b"hello");
    assert_eq!(fs::read(out.join("src/sub/b.bin")).unwrap(), vec![7u8; 100_000]);
    assert!(out.join("src/sub/empty").is_dir());
    let m1 = fs::metadata(src.join("a.txt")).unwrap();
    let m2 = fs::metadata(out.join("src/a.txt")).unwrap();
    // the mock stores 100ns ticks
    let ns = |t: std::time::SystemTime| t.duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() / 100;
    assert_eq!(ns(m1.modified().unwrap()), ns(m2.modified().unwrap()));
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(m2.permissions().mode() & 0o777, 0o640 & crate::extract_callback::umask_mask());
    // dir times are set at the end (after files were written into them)
    let d1 = fs::metadata(src.join("sub")).unwrap().modified().unwrap();
    let d2 = fs::metadata(out.join("src/sub")).unwrap().modified().unwrap();
    assert_eq!(ns(d1), ns(d2));
}

#[test]
fn path_traversal_is_contained() {
    let d = tempfile::tempdir().unwrap();
    let arc = d.path().join("evil.mock");
    write_raw(
        &arc,
        &[
            ("../evil.txt", false, 0o100644, b"e1"),
            ("/abs/path.txt", false, 0o100644, b"e2"),
            ("a/../../b.txt", false, 0o100644, b"e3"),
            ("ok/./c.txt", false, 0o100644, b"e4"),
            ("..", false, 0o100644, b"e5"),
        ],
    );
    let out = d.path().join("x").join("out");
    extract(&codecs(), &opts_x(&out), std::slice::from_ref(&arc), &SilentUi).unwrap();
    assert_eq!(fs::read(out.join("evil.txt")).unwrap(), b"e1");
    assert_eq!(fs::read(out.join("abs/path.txt")).unwrap(), b"e2");
    assert_eq!(fs::read(out.join("a/b.txt")).unwrap(), b"e3");
    assert_eq!(fs::read(out.join("ok/c.txt")).unwrap(), b"e4");
    assert_eq!(fs::read(out.join("_")).unwrap(), b"e5");
    assert!(!d.path().join("x").join("evil.txt").exists());
    assert!(!d.path().join("x").join("b.txt").exists());
    // nothing escaped
    let mut all = Vec::new();
    fn walk(p: &Path, v: &mut Vec<std::path::PathBuf>) {
        for e in fs::read_dir(p).unwrap() {
            let e = e.unwrap().path();
            v.push(e.clone());
            if e.is_dir() {
                walk(&e, v);
            }
        }
    }
    walk(d.path(), &mut all);
    for p in all {
        assert!(p.starts_with(d.path().join("x/out")) || p == d.path().join("x/out") || p == arc || p == d.path().join("x"), "{p:?}");
    }
}

#[test]
fn symlinks_safe_and_dangerous() {
    let d = tempfile::tempdir().unwrap();
    let arc = d.path().join("links.mock");
    write_raw(
        &arc,
        &[
            ("dir/target.txt", false, 0o100644, b"T"),
            ("dir/good", false, 0o120777, b"target.txt"),
            ("dir/bad_up", false, 0o120777, b"../../etc/passwd"),
            ("dir/abs", false, 0o120777, b"/etc/passwd"),
            ("dir/esc", false, 0o120777, b"sub/../../.."),
        ],
    );
    let out = d.path().join("out");
    struct Ui(Mutex<Vec<String>>);
    impl OpenUi for Ui {}
    impl ExtractUi for Ui {
        fn message_error(&self, m: &str) -> Result<()> {
            self.0.lock().unwrap().push(m.to_string());
            Ok(())
        }
    }
    let ui = Ui(Mutex::new(Vec::new()));
    let mut o = opts_x(&out);
    o.nt.keep_broken = true; // "bad_up" contains "bad": the mock reports a data error for it
    extract(&codecs(), &o, std::slice::from_ref(&arc), &ui).unwrap();
    let good = out.join("dir/good");
    assert_eq!(fs::read_link(&good).unwrap().to_string_lossy(), "target.txt");
    assert_eq!(fs::read(&good).unwrap(), b"T");
    let abs = out.join("dir/abs");
    // absolute link: the root prefix is removed -> "etc/passwd" relative to the output root
    if let Ok(t) = fs::read_link(&abs) {
        assert!(t.starts_with(&out) || !t.to_string_lossy().starts_with("/etc"), "{t:?}");
    }
    let esc = out.join("dir/esc");
    assert!(fs::read_link(&esc).is_err(), "dangerous link was created");
    let msgs = ui.0.lock().unwrap().clone();
    assert!(msgs.iter().any(|m| m.contains("Dangerous link path was ignored")), "{msgs:?}");
}

#[test]
fn overwrite_modes() {
    let d = tempfile::tempdir().unwrap();
    let arc = d.path().join("o.mock");
    write_raw(&arc, &[("f.txt", false, 0o100644, b"NEW")]);
    let out = d.path().join("out");
    fs::create_dir_all(&out).unwrap();
    let c = codecs();
    let run = |mode: OverwriteMode| {
        fs::write(out.join("f.txt"), b"OLD").unwrap();
        let mut o = opts_x(&out);
        o.overwrite_mode = mode;
        extract(&c, &o, std::slice::from_ref(&arc), &SilentUi).unwrap();
    };
    run(OverwriteMode::Skip);
    assert_eq!(fs::read(out.join("f.txt")).unwrap(), b"OLD");
    run(OverwriteMode::Overwrite);
    assert_eq!(fs::read(out.join("f.txt")).unwrap(), b"NEW");
    run(OverwriteMode::Rename);
    assert_eq!(fs::read(out.join("f.txt")).unwrap(), b"OLD");
    assert_eq!(fs::read(out.join("f_1.txt")).unwrap(), b"NEW");
    run(OverwriteMode::RenameExisting);
    assert_eq!(fs::read(out.join("f.txt")).unwrap(), b"NEW");
    assert_eq!(fs::read(out.join("f_2.txt")).unwrap(), b"OLD");

    // Ask -> UI answers
    struct Ask(Mutex<Vec<OverwriteAnswer>>, Mutex<u32>);
    impl OpenUi for Ask {}
    impl ExtractUi for Ask {
        fn ask_overwrite(&self, e: &OverwriteFileInfo, n: &OverwriteFileInfo) -> Result<OverwriteAnswer> {
            assert_eq!(e.size, Some(3));
            assert_eq!(n.path, "f.txt");
            *self.1.lock().unwrap() += 1;
            Ok(self.0.lock().unwrap().remove(0))
        }
    }
    let ui = Ask(Mutex::new(vec![OverwriteAnswer::No, OverwriteAnswer::Cancel]), Mutex::new(0));
    fs::write(out.join("f.txt"), b"OLD").unwrap();
    let mut o = opts_x(&out);
    o.overwrite_mode = OverwriteMode::Ask;
    extract(&c, &o, std::slice::from_ref(&arc), &ui).unwrap();
    assert_eq!(fs::read(out.join("f.txt")).unwrap(), b"OLD");
    let r = extract(&c, &o, std::slice::from_ref(&arc), &ui);
    assert!(matches!(r, Err(SzError::Aborted)), "{r:?}");
    assert_eq!(*ui.1.lock().unwrap(), 2);
}

#[test]
fn broken_files_deleted_unless_kept() {
    let d = tempfile::tempdir().unwrap();
    let arc = d.path().join("b.mock");
    write_raw(&arc, &[("bad.bin", false, 0o100644, &[1u8; 1000]), ("good.bin", false, 0o100644, b"ok")]);
    let out = d.path().join("out");
    struct Ui(Mutex<Vec<(String, OpResult)>>);
    impl OpenUi for Ui {}
    impl ExtractUi for Ui {
        fn set_operation_result(&self, p: &str, r: OpResult, _e: bool) -> Result<()> {
            self.0.lock().unwrap().push((p.to_string(), r));
            Ok(())
        }
    }
    let ui = Ui(Mutex::new(Vec::new()));
    extract(&codecs(), &opts_x(&out), std::slice::from_ref(&arc), &ui).unwrap();
    assert!(!out.join("bad.bin").exists());
    assert!(out.join("good.bin").exists());
    assert!(ui.0.lock().unwrap().contains(&("bad.bin".to_string(), OpResult::DataError)));
    let mut o = opts_x(&out);
    o.nt.keep_broken = true;
    extract(&codecs(), &o, std::slice::from_ref(&arc), &SilentUi).unwrap();
    assert_eq!(fs::metadata(out.join("bad.bin")).unwrap().len(), 500);
}

#[test]
fn path_modes_and_elim_dup() {
    let d = tempfile::tempdir().unwrap();
    let arc = d.path().join("top.mock");
    write_raw(&arc, &[("top", true, 0o40755, b""), ("top/a/f.txt", false, 0o100644, b"f"), ("top/g.txt", false, 0o100644, b"g")]);
    let c = codecs();
    // e: no paths
    let out = d.path().join("e");
    let mut o = opts_x(&out);
    o.path_mode = PathMode::NoPaths;
    extract(&c, &o, std::slice::from_ref(&arc), &SilentUi).unwrap();
    assert!(out.join("f.txt").is_file() && out.join("g.txt").is_file());
    // -spe with output dir named like the root folder
    let out = d.path().join("o2").join("top");
    let mut o = opts_x(&out);
    o.elim_dup = true;
    extract(&c, &o, std::slice::from_ref(&arc), &SilentUi).unwrap();
    assert!(out.join("a/f.txt").is_file(), "elim dup failed");
    assert!(!out.join("top").exists());
    // OutDirMode::AddArcName
    let out = d.path().join("o3");
    let mut o = opts_x(&out);
    o.out_dir_mode = OutDirMode::AddArcName;
    extract(&c, &o, std::slice::from_ref(&arc), &SilentUi).unwrap();
    assert!(out.join("top/top/g.txt").is_file());
    // GUI: extract selected items with current paths
    let mut link = open_archive(&arc, &OpenOptions::new(c.clone()), &SilentUi).unwrap();
    let out = d.path().join("o4");
    let mut o = opts_x(&out);
    o.path_mode = PathMode::CurPaths;
    o.remove_path_parts = vec!["top".into()];
    let idx: Vec<u32> = (0..link.num_items()).filter(|&i| link.item_path(i).unwrap().starts_with("top/a")).collect();
    let st = extract_items(&mut link, &idx, &o, &SilentUi).unwrap();
    assert_eq!(st.num_files, 1);
    assert!(out.join("a/f.txt").is_file());
}

#[test]
fn update_delete_rename() {
    let d = tempfile::tempdir().unwrap();
    let c = codecs();
    let f1 = d.path().join("one.txt");
    let f2 = d.path().join("two.txt");
    fs::write(&f1, b"1").unwrap();
    fs::write(&f2, b"2").unwrap();
    let arc = d.path().join("u.mock");
    let arc_s = arc.to_string_lossy().into_owned();
    update(&c, &arc_s, std::slice::from_ref(&f1), &UpdateOptions::default(), &SilentUi).unwrap();
    update(&c, &arc_s, std::slice::from_ref(&f2), &UpdateOptions::default(), &SilentUi).unwrap();
    let mut link = open_archive(&arc, &OpenOptions::new(c.clone()), &SilentUi).unwrap();
    assert_eq!(names(&link), vec!["one.txt", "two.txt"]);
    let i = (0..2).find(|&i| link.item_path(i).unwrap() == "one.txt").unwrap();
    rename_item(&mut link, i, "dir/uno.txt", &[], &SilentUi).unwrap();
    let mut link = open_archive(&arc, &OpenOptions::new(c.clone()), &SilentUi).unwrap();
    assert_eq!(names(&link), vec!["dir/uno.txt", "two.txt"]);
    let i = (0..2).find(|&i| link.item_path(i).unwrap() == "two.txt").unwrap();
    delete_items(&mut link, &[i], &[], &SilentUi).unwrap();
    let link = open_archive(&arc, &OpenOptions::new(c.clone()), &SilentUi).unwrap();
    assert_eq!(names(&link), vec!["dir/uno.txt"]);
    // no temp files left
    let left: Vec<_> = fs::read_dir(d.path()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    assert!(left.iter().all(|n| !n.contains(".tmp")), "{left:?}");
}

#[test]
fn sfx_stub_and_signature_search() {
    let d = tempfile::tempdir().unwrap();
    let raw = d.path().join("raw.mock");
    write_raw(&raw, &[("x.txt", false, 0o100644, b"payload")]);
    let mut data = vec![0x4Du8; 5000]; // "MZ..." like stub
    data.extend(fs::read(&raw).unwrap());
    let sfx = d.path().join("setup.exe");
    fs::write(&sfx, &data).unwrap();
    let link = open_archive(&sfx, &OpenOptions::new(codecs()), &SilentUi).unwrap();
    assert_eq!(link.top().arc_stream_offset, 5000);
    assert_eq!(names(&link), vec!["x.txt"]);
    // not an archive
    let junk = d.path().join("junk.bin");
    fs::write(&junk, vec![1u8; 3000]).unwrap();
    let r = open_archive(&junk, &OpenOptions::new(codecs()), &SilentUi);
    assert!(matches!(r, Err(SzError::NotArchive)), "{r:?}");
}

#[test]
fn nested_archive_via_main_subfile_absent() {
    // the mock has no kpidMainSubfile: only the outer archive is opened
    let d = tempfile::tempdir().unwrap();
    let a = d.path().join("a.mock");
    write_raw(&a, &[("inner.mock", false, 0o100644, b"MOCKARC1")]);
    let link = open_archive(&a, &OpenOptions::new(codecs()), &SilentUi).unwrap();
    assert_eq!(link.arcs.len(), 1);
}

#[test]
fn open_item_as_archive_nested() {
    let d = tempfile::tempdir().unwrap();
    let inner = d.path().join("inner.mock");
    write_raw(&inner, &[("deep.txt", false, 0o100644, b"deep data")]);
    let inner_bytes = fs::read(&inner).unwrap();
    let outer = d.path().join("outer.mock");
    write_raw(&outer, &[("x.txt", false, 0o100644, b"x"), ("inner.mock", false, 0o100644, &inner_bytes)]);
    let opts = OpenOptions::new(codecs());
    let mut link = open_archive(&outer, &opts, &SilentUi).unwrap();
    let idx = (0..link.num_items()).find(|&i| link.item_path(i).unwrap() == "inner.mock").unwrap();
    let mut nested = crate::open_archive::open_item_as_archive(&mut link, idx, &opts, &SilentUi).unwrap();
    assert_eq!(nested.num_items(), 1);
    assert_eq!(nested.item_path(0).unwrap(), "deep.txt");
    assert_eq!(nested.top().subfile_index, Some(idx));
    // extract from the nested archive
    let out = d.path().join("o");
    let st = crate::extract_items(&mut nested, &[0], &opts_x(&out), &SilentUi).unwrap();
    assert_eq!(st.num_files, 1);
    assert_eq!(fs::read(out.join("deep.txt")).unwrap(), b"deep data");
}

#[test]
fn hash_files_crc() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("h.txt");
    fs::write(&f, b"123456789").unwrap();
    let hb = crate::hash_files(&codecs(), &[f], &["CRC32".into()], &SilentUi).unwrap();
    assert_eq!(hb.num_files, 1);
    assert_eq!(hb.hashers[0].digest_string(crate::hash_calc::INDEX_CURRENT), "CBF43926");
}

#[test]
fn extract_with_crc_hash() {
    let d = tempfile::tempdir().unwrap();
    let arc = d.path().join("h.mock");
    write_raw(&arc, &[("h.txt", false, 0o100644, b"123456789")]);
    let mut o = opts_x(&d.path().join("o"));
    o.test_mode = true;
    o.hash_methods = vec!["CRC32".into()];
    let st = extract(&codecs(), &o, std::slice::from_ref(&arc), &SilentUi).unwrap();
    assert_eq!(st.num_files, 1);
    let hb = crate::extract::take_last_hash_bundle().unwrap();
    assert_eq!(hb.hashers[0].digest_string(crate::hash_calc::INDEX_CURRENT), "CBF43926");
}
