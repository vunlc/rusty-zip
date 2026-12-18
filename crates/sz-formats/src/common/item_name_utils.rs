//! Port of 7z2606-src/CPP/7zip/Archive/Common/ItemNameUtils.{h,cpp} for a `/`-separator OS.

/// OS path separator (WCHAR_PATH_SEPARATOR).
pub const OS_PATH_SEPAR: char = '/';

/// ReplaceSlashes_OsToUnix: no-op where the OS separator is `/`.
pub fn replace_slashes_os_to_unix(name: &mut String) {
    let _ = name;
}

/// GetOsPath.
pub fn get_os_path(name: &str) -> String {
    name.to_string()
}

/// GetOsPath_Remove_TailSlash.
pub fn get_os_path_remove_tail_slash(name: &str) -> String {
    let mut s = get_os_path(name);
    if s.ends_with(OS_PATH_SEPAR) {
        s.pop();
    }
    s
}

/// ReplaceToOsSlashes_Remove_TailSlash (`use_backslash_replacement` only matters on Windows).
pub fn replace_to_os_slashes_remove_tail_slash(name: &mut String, _use_backslash_replacement: bool) {
    if name.ends_with(OS_PATH_SEPAR) {
        name.pop();
    }
}

/// NormalizeSlashes_in_FileName_for_OsPath: `/` inside a single file name becomes `_`.
pub fn normalize_slashes_in_file_name_for_os_path(name: &mut String) {
    if name.contains('/') {
        *name = name.replace('/', "_");
    }
}

/// HasTailSlash (non-Windows: plain last byte check).
pub fn has_tail_slash(name: &[u8]) -> bool {
    name.last() == Some(&b'/')
}

/// WinPathToOsPath: `\` -> `/`.
pub fn win_path_to_os_path(name: &str) -> String {
    name.replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn basics() {
        let mut s = "a/b/".to_string();
        replace_to_os_slashes_remove_tail_slash(&mut s, false);
        assert_eq!(s, "a/b");
        assert!(has_tail_slash(b"x/"));
        assert!(!has_tail_slash(b""));
        assert_eq!(win_path_to_os_path("a\\b"), "a/b");
    }
}
