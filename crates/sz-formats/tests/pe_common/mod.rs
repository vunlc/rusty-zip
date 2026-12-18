//! Helpers shared by the PE / TE / COFF tests.
#![allow(dead_code)]

use crate::misc_common::*;
use std::path::Path;
use sz_core::{InArchive, PropValue};
use sz_formats::pe::{PeHandler, TeHandler};

/// Opens like 7-Zip's OpenArchive does for kPreArc formats (tail allowed).
pub fn open_pe(path: &Path, arc_type: &str) -> Box<dyn InArchive> {
    let h: Box<dyn InArchive> = match arc_type {
        "PE" => {
            let mut h = PeHandler::new();
            h.set_allow_tail(true);
            Box::new(h)
        }
        "COFF" => Box::new(PeHandler::new_coff()),
        "TE" => {
            let mut h = TeHandler::new();
            h.set_allow_tail(true);
            Box::new(h)
        }
        _ => unreachable!(),
    };
    open_file(h, path).unwrap_or_else(|e| panic!("open {}: {e}", path.display()))
}

pub fn user_props(path: &Path, arc_type: &str) -> Vec<(&'static str, PropValue)> {
    let s: sz_core::InStreamRef = std::sync::Arc::new(sz_core::stream::FileInStream::open(path).unwrap());
    let cb = NameCb(None);
    match arc_type {
        "PE" | "COFF" => {
            let mut h = if arc_type == "PE" { PeHandler::new() } else { PeHandler::new_coff() };
            h.set_allow_tail(true);
            h.open(s, None, &cb).unwrap();
            h.user_archive_props()
        }
        _ => {
            let mut h = TeHandler::new();
            h.set_allow_tail(true);
            h.open(s, None, &cb).unwrap();
            h.user_archive_props()
        }
    }
}

pub const PE_USER_NAMES: &[&str] = &[
    "Repro Hash",
    "Image Size",
    "Section Alignment",
    "File Alignment",
    "Code Size",
    "Initialized Data Size",
    "Uninitialized Data Size",
    "Linker Version",
    "OS Version",
    "Image Version",
    "Subsystem Version",
    "Subsystem",
    "DLL Characteristics",
    "Stack Reserve",
    "Stack Commit",
    "Heap Reserve",
    "Heap Commit",
];

/// Raw text of an archive-level multi-line property (`Name = ` + `{ ... }`) from `7zz l -slt`
/// output: everything up to the last "}" line before the "----------" separator.
fn raw_multiline(raw: &str, name: &str) -> Option<String> {
    let lines: Vec<&str> = raw.lines().collect();
    let start = lines.iter().position(|l| *l == format!("{name} = "))?;
    if lines.get(start + 1) != Some(&"{") {
        return None;
    }
    let sep = lines.iter().position(|l| *l == "----------").unwrap_or(lines.len());
    let end = (start + 2..sep).rev().find(|&i| lines[i] == "}")?;
    Some(lines[start + 2..end].join("\n"))
}

/// Full comparison of one file with 7zz: listing (standard props through the shared helper,
/// user-defined props and the multi-line Comment separately) and extracted data.
pub fn check_pe_file_against_7zz(path: &Path, arc_type: &str) {
    let mut h = open_pe(path, arc_type);
    let mut ignore: Vec<&str> = PE_USER_NAMES.to_vec();
    ignore.push("Comment");
    ignore.push("Tail Size");
    assert_listing_eq(h.as_ref(), path, Some(arc_type), &ignore);

    let r = ref_listing(path, Some(arc_type));
    // "Tail Size" is printed by the UI (file size - physical size)
    let phy = h.archive_property(sz_core::PropId::PhySize).unwrap().as_u64().unwrap();
    let file_size = std::fs::metadata(path).unwrap().len();
    let tail: Vec<String> = r.arc.iter().filter(|(n, _)| n == "Tail Size").map(|(_, v)| v.clone()).collect();
    if file_size > phy {
        assert_eq!(tail, vec![(file_size - phy).to_string()], "tail of {}", path.display());
    } else {
        assert!(tail.is_empty());
    }
    let ours: Vec<(String, String)> =
        user_props(path, arc_type).into_iter().map(|(n, v)| (n.to_string(), prop_to_string(&v, sz_core::PropId::NoProperty))).collect();
    let theirs: Vec<(String, String)> = r.arc.iter().filter(|(n, _)| PE_USER_NAMES.contains(&n.as_str())).cloned().collect();
    assert_eq!(ours, theirs, "user props of {}:\n{}", path.display(), r.raw);

    if let PropValue::Str(s) = h.archive_property(sz_core::PropId::Comment).unwrap() {
        let ours = s.trim_end_matches('\n').to_string();
        let theirs = raw_multiline(&r.raw, "Comment").unwrap_or_else(|| panic!("no comment in 7zz output:\n{}", r.raw));
        assert_eq!(ours, theirs, "comment of {}", path.display());
    }

    let dir = tempfile::tempdir().unwrap();
    extract_compare(h.as_mut(), path, arc_type, dir.path());
}

/// Like `assert_extract_eq`, but tolerates items that 7zz itself reports as data errors
/// (truncated debug sections in some EFI files): our result must be the same error and the
/// partial data must be identical too.
pub fn extract_compare(h: &mut dyn InArchive, path: &Path, arc_type: &str, dir: &Path) {
    let out = format!("-o{}", dir.display());
    let t = format!("-t{arc_type}");
    let (_ok, log) = run_7zz_utc(&["x", "-y", &out, &t, path.to_str().unwrap()]);
    let (data, res) = extract_all(h);
    for i in 0..h.num_items() {
        let p = item_path(h, i);
        let theirs_err = log.contains(&format!("ERROR: Data Error : {p}\n"));
        let r = res[&i];
        if theirs_err {
            assert_eq!(r, sz_core::OpResult::DataError, "{p} in {}", path.display());
        } else {
            assert_eq!(r, sz_core::OpResult::Ok, "{p} in {}:\n{log}", path.display());
        }
        let theirs = std::fs::read(dir.join(&p)).unwrap_or_else(|e| panic!("7zz output {p}: {e}"));
        assert!(data[&i] == theirs, "data of {p} differs in {}", path.display());
    }
}
