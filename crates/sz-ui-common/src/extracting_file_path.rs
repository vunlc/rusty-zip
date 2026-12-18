//! Port of 7z2606-src/CPP/7zip/UI/Common/ExtractingFilePath.cpp.
//!
//! This is a security boundary: every archive item path is passed through [`correct_fs_path`]
//! before it is joined to the output directory. On posix (the build we mirror) 7-Zip:
//!  * turns "." and ".." path parts into empty parts, which are then removed
//!    (or replaced by "_" for the last part of a file path);
//!  * removes empty parts (from "//" or a leading "/"), so absolute paths become relative;
//!  * replaces the path separator inside a part by '_' (cannot occur after splitting);
//!  * with `-snt` (g_PathTrailReplaceMode) replaces trailing '.' and ' ' by '_'.

use std::sync::atomic::{AtomicBool, Ordering};

/// g_PathTrailReplaceMode (false on non-Windows; `-snt` sets it).
static PATH_TRAIL_REPLACE_MODE: AtomicBool = AtomicBool::new(false);

pub fn set_path_trail_replace_mode(v: bool) {
    PATH_TRAIL_REPLACE_MODE.store(v, Ordering::Relaxed);
}
pub fn path_trail_replace_mode() -> bool {
    PATH_TRAIL_REPLACE_MODE.load(Ordering::Relaxed)
}

const EMPTY_REPLACE_NAME: &str = "_";

fn replace_incorrect_chars(s: &mut String) {
    if s.contains('/') {
        *s = s.replace('/', "_");
    }
    // NUL can't be represented in a posix file name; 7-Zip's UString would end there.
    if let Some(p) = s.find('\0') {
        s.truncate(p);
    }
    if path_trail_replace_mode() {
        let mut chars: Vec<char> = s.chars().collect();
        let mut i = chars.len();
        while i != 0 {
            let c = chars[i - 1];
            if c != '.' && c != ' ' {
                break;
            }
            i -= 1;
            chars[i] = '_';
        }
        *s = chars.into_iter().collect();
    }
}

/// Correct_AltStream_Name.
pub fn correct_alt_stream_name(s: &mut String) {
    if s.len() >= 6 && s[s.len() - 6..].eq_ignore_ascii_case(":$DATA") {
        let l = s.len() - 6;
        s.truncate(l);
    }
    *s = s.chars().map(|c| if c == ':' || c == '\\' || c == '/' || c == '\u{202E}' { '_' } else { c }).collect();
    if s.is_empty() {
        s.push('_');
    }
}

fn correct_path_part(s: &mut String) {
    if s.is_empty() {
        return;
    }
    if s == "." || s == ".." {
        s.clear();
    } else {
        replace_incorrect_chars(s);
    }
}

/// Get_Correct_FsFile_Name: replaces unsupported characters, and replaces "." , ".." and "" with "_".
pub fn get_correct_fs_file_name(name: &str) -> String {
    let mut res = name.to_string();
    correct_path_part(&mut res);
    if res.is_empty() {
        res = EMPTY_REPLACE_NAME.into();
    }
    res
}

/// Correct_FsPath. See the module doc.
pub fn correct_fs_path(abs_is_allowed: bool, mut keep_and_replace_empty_prefixes: bool, parts: &mut Vec<String>, is_dir: bool) {
    let mut i = 0usize;
    if abs_is_allowed && !parts.is_empty() && parts[0].is_empty() {
        i = 1;
    }
    if i != 0 {
        keep_and_replace_empty_prefixes = false;
    }
    while i < parts.len() {
        let last = i == parts.len() - 1;
        let s = &mut parts[i];
        correct_path_part(s);
        if s.is_empty() {
            if !keep_and_replace_empty_prefixes && (is_dir || !last) {
                parts.remove(i);
                continue;
            }
            *s = EMPTY_REPLACE_NAME.into();
        } else {
            keep_and_replace_empty_prefixes = false;
        }
        i += 1;
    }
    if !is_dir {
        match parts.last_mut() {
            None => parts.push(EMPTY_REPLACE_NAME.into()),
            Some(s) if s.is_empty() => *s = EMPTY_REPLACE_NAME.into(),
            _ => {}
        }
    }
}

/// MakePathFromParts.
pub fn make_path_from_parts(parts: &[String]) -> String {
    parts.join("/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wildcard::split_path_to_parts;

    fn fix(p: &str, is_dir: bool) -> String {
        let mut v = split_path_to_parts(p);
        correct_fs_path(false, false, &mut v, is_dir);
        make_path_from_parts(&v)
    }

    #[test]
    fn traversal() {
        assert_eq!(fix("../evil", false), "evil");
        assert_eq!(fix("../../a/../b", false), "a/b");
        assert_eq!(fix("/abs/path", false), "abs/path");
        assert_eq!(fix("a//b", false), "a/b");
        assert_eq!(fix("a/./b", false), "a/b");
        assert_eq!(fix("..", false), "_");
        assert_eq!(fix("a/..", false), "a/_");
        assert_eq!(fix("a/..", true), "a");
        assert_eq!(fix("", false), "_");
        assert_eq!(fix("normal/name.txt", false), "normal/name.txt");
    }

    #[test]
    fn abs_allowed() {
        let mut v = split_path_to_parts("/abs/../path");
        correct_fs_path(true, false, &mut v, false);
        assert_eq!(make_path_from_parts(&v), "/abs/path");
    }

    #[test]
    fn keep_prefixes() {
        let mut v = split_path_to_parts("//a");
        correct_fs_path(false, true, &mut v, false);
        assert_eq!(v, vec!["_", "_", "a"]);
    }

    #[test]
    fn fs_name() {
        assert_eq!(get_correct_fs_file_name(".."), "_");
        assert_eq!(get_correct_fs_file_name("a/b"), "a_b");
        let mut s = "x:y:$DATA".to_string();
        correct_alt_stream_name(&mut s);
        assert_eq!(s, "x_y");
    }
}
