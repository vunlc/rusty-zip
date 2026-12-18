//! Mach-O handler tests: thin slices of system binaries / dylibs (extracted with `lipo`) and an
//! object file compiled with `cc` (when available), compared with `reference/7zz`.

mod misc_common;

use misc_common::*;
use std::path::{Path, PathBuf};
use std::process::Command;
use sz_core::{InArchive, PropId, PropValue};
use sz_formats::macho::MachoHandler;

const FAT_SOURCES: &[&str] =
    &["/usr/bin/true", "/bin/ls", "/usr/lib/dyld", "/usr/lib/libobjc-trampolines.dylib", "/usr/lib/system/libsystem_kernel.dylib"];

fn thin_slices(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for (k, src) in FAT_SOURCES.iter().enumerate() {
        if !Path::new(src).exists() {
            continue;
        }
        let Ok(o) = Command::new("lipo").arg("-archs").arg(src).output() else { continue };
        let archs = String::from_utf8_lossy(&o.stdout).to_string();
        for arch in archs.split_whitespace() {
            let p = dir.join(format!("m{k}_{arch}"));
            let ok = Command::new("lipo").args(["-thin", arch, "-output"]).arg(&p).arg(src).status();
            if matches!(ok, Ok(s) if s.success()) {
                out.push(p);
            }
        }
    }
    out
}

fn compile_object(dir: &Path) -> Option<PathBuf> {
    let c = dir.join("obj.c");
    std::fs::write(&c, "int g_data[100] = {1,2,3};\nstatic int bss[1000];\nconst char *s = \"hello\";\nint f(int x) { bss[x] = x; return x * 3 + g_data[x]; }\n").ok()?;
    let o = dir.join("obj.o");
    let st = Command::new("cc").args(["-c", "-O1", "-o"]).arg(&o).arg(&c).status().ok()?;
    st.success().then_some(o)
}

#[test]
fn macho_thin_slices_match_7zz() {
    if !have_7zz() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let mut files = thin_slices(tmp.path());
    if let Some(o) = compile_object(tmp.path()) {
        files.push(o);
    }
    if files.is_empty() {
        eprintln!("note: no Mach-O samples on this system");
        return;
    }
    for (i, f) in files.iter().enumerate() {
        let mut h = open_file(Box::new(MachoHandler::new()), f).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
        assert_listing_eq_ml(h.as_ref(), f, Some("MachO"), &[]);
        let out = tmp.path().join(format!("x{i}"));
        assert_extract_eq(h.as_mut(), f, Some("MachO"), &out);
        // test mode
        let (_, res) = extract(h.as_mut(), None, true);
        assert!(all_ok(&res));
    }
}

#[test]
fn macho_object_has_symtab_items() {
    let tmp = tempfile::tempdir().unwrap();
    let Some(o) = compile_object(tmp.path()) else { return };
    let h = open_file(Box::new(MachoHandler::new()), &o).unwrap();
    let names: Vec<String> = (0..h.num_items()).map(|i| item_path(h.as_ref(), i)).collect();
    assert!(names.iter().any(|n| n == "_SYMTAB_TABLE"), "{names:?}");
    assert!(names.iter().any(|n| n == "_SYMTAB_STRINGS"));
    assert_eq!(h.archive_property(PropId::Extension).unwrap(), PropValue::Str("o".into()));
}

#[test]
fn macho_rejects_tail_when_not_allowed() {
    let tmp = tempfile::tempdir().unwrap();
    let Some(o) = compile_object(tmp.path()) else { return };
    let mut data = std::fs::read(&o).unwrap();
    data.extend_from_slice(&[0u8; 100]);
    let mut h = MachoHandler::new();
    h.set_allow_tail(false);
    assert!(open_mem(Box::new(h), data.clone(), None).is_err());
    let h = open_mem(Box::new(MachoHandler::new()), data, None).unwrap();
    assert!(h.num_items() > 0);
}

#[test]
fn macho_rejects_garbage() {
    assert!(open_mem(Box::new(MachoHandler::new()), vec![0xCF, 0xFA, 0xED, 0xFE, 0, 0, 0, 0], None).is_err());
    assert!(open_mem(Box::new(MachoHandler::new()), b"not a macho file at all, really".to_vec(), None).is_err());
}

/// Like `assert_listing_eq`, but trims the trailing '\n' of multi-line values (7zz's multi-line
/// printer drops the last empty line).
pub fn assert_listing_eq_ml(h: &dyn InArchive, path: &Path, arc_type: Option<&str>, ignore: &[&str]) {
    let norm = |f: Fields| -> Fields {
        f.into_iter()
            .filter(|(n, _)| !ignore.contains(&n.as_str()))
            .map(|(n, v)| if v.contains('\n') { (n, v.trim_end_matches('\n').to_string()) } else { (n, v) })
            .collect()
    };
    let r = ref_listing(path, arc_type);
    let ref_arc: Fields = norm(r.arc.clone())
        .into_iter()
        .filter(|(n, _)| n != "Path" && n != "Type" && n != "Tail Size" && !n.starts_with("ERROR") && !n.starts_with("WARNING"))
        .collect();
    assert_eq!(norm(our_arc_props(h)), ref_arc, "archive props differ; 7zz output:\n{}", r.raw);
    let ours: Vec<Fields> = our_items(h).into_iter().map(norm).collect();
    let refs: Vec<Fields> = r.items.into_iter().map(norm).collect();
    assert_eq!(ours.len(), refs.len(), "item count differs; 7zz output:\n{}", r.raw);
    for (i, (a, b)) in ours.iter().zip(refs.iter()).enumerate() {
        assert_eq!(a, b, "item {i} differs");
    }
}
