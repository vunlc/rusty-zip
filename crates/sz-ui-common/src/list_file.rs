//! Port of 7z2606-src/CPP/Common/ListFileUtils.cpp (reading @listfile names).

use std::path::Path;

pub const CP_UTF8: u32 = 65001;
pub const CP_UTF16LE: u32 = 1200;
pub const CP_UTF16BE: u32 = 1201;
pub const CP_ACP: u32 = 0;
pub const CP_OEMCP: u32 = 1;

fn add_name(strings: &mut Vec<String>, s: &str) {
    let mut s = s.trim_matches(|c: char| c == ' ' || c == '\t' || c == '\n' || c == '\r');
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s = &s[1..s.len() - 1];
    }
    if !s.is_empty() {
        strings.push(s.to_string());
    }
}

/// Error of [`read_names_from_list_file`].
#[derive(Debug)]
pub enum ListFileError {
    /// File system error.
    Io(std::io::Error),
    /// Incorrect content (bad encoding, zero chars).
    Incorrect,
}

/// ReadNamesFromListFile2.
pub fn read_names_from_list_file(path: &Path, code_page: u32) -> Result<Vec<String>, ListFileError> {
    let data = std::fs::read(path).map_err(ListFileError::Io)?;
    if data.len() as u64 >= (1u64 << 31) - 32 {
        return Err(ListFileError::Incorrect);
    }
    let u: String = if code_page == CP_UTF16LE || code_page == CP_UTF16BE {
        if data.len() & 1 != 0 {
            return Err(ListFileError::Incorrect);
        }
        let units: Vec<u16> = data
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| if code_page == CP_UTF16LE { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) })
            .collect();
        if units.contains(&0) {
            return Err(ListFileError::Incorrect);
        }
        char::decode_utf16(units).map(|r| r.unwrap_or('\u{FFFD}')).collect()
    } else {
        if data.contains(&0) {
            // s.ReleaseBuf_CalcLen() != fileSize
            return Err(ListFileError::Incorrect);
        }
        if code_page == CP_UTF8 {
            match String::from_utf8(data) {
                Ok(s) => s,
                Err(_) => return Err(ListFileError::Incorrect),
            }
        } else {
            sz_core::util::codepage_to_string(
                &data,
                if code_page == CP_OEMCP {
                    437
                } else if code_page == CP_ACP {
                    1252
                } else {
                    code_page
                },
            )
        }
    };
    let mut strings = Vec::new();
    let u = u.trim_start_matches('\u{FEFF}');
    let mut s = String::new();
    for c in u.chars() {
        if c == '\n' || c == '\r' {
            add_name(&mut strings, &s);
            s.clear();
        } else {
            s.push(c);
        }
    }
    add_name(&mut strings, &s);
    Ok(strings)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn list() {
        let d = std::env::temp_dir().join(format!("szui_list_{}", std::process::id()));
        std::fs::write(&d, "\u{FEFF}a.txt\r\n  \"b c.txt\" \n\n*.bin").unwrap();
        let v = read_names_from_list_file(&d, CP_UTF8).unwrap();
        assert_eq!(v, vec!["a.txt", "b c.txt", "*.bin"]);
        std::fs::remove_file(&d).ok();
    }
}
