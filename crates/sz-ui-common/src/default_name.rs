//! Port of 7z2606-src/CPP/7zip/UI/Common/{DefaultName.cpp, SortUtils.cpp}.

use crate::wildcard::compare_file_names;

fn get_default_name3(file_name: &str, extension: &str, add_sub_extension: &str) -> String {
    let fl: Vec<char> = file_name.chars().collect();
    let ext_len = extension.chars().count();
    if fl.len() > ext_len + 1 {
        let dot_pos = fl.len() - (ext_len + 1);
        if fl[dot_pos] == '.' {
            let tail: String = fl[dot_pos + 1..].iter().collect();
            if tail.to_lowercase() == extension.to_lowercase() {
                let left: String = fl[..dot_pos].iter().collect();
                return left + add_sub_extension;
            }
        }
    }
    if let Some(dot) = file_name.rfind('.') {
        if dot > 0 {
            return file_name[..dot].to_string() + add_sub_extension;
        }
    }
    if add_sub_extension.is_empty() {
        format!("{file_name}~")
    } else {
        format!("{file_name}{add_sub_extension}")
    }
}

/// GetDefaultName2: name of the item inside a "single file" archive (gz/bz2/xz...) or of the
/// folder that `-o*` / "Extract to <name>/" uses.
pub fn get_default_name2(file_name: &str, extension: &str, add_sub_extension: &str) -> String {
    let n = get_default_name3(file_name, extension, add_sub_extension);
    n.trim_end_matches([' ', '\n', '\t']).to_string()
}

/// SortFileNames: returns indices sorting `strings` with CompareFileNames.
pub fn sort_file_names(strings: &[String]) -> Vec<usize> {
    let mut idx: Vec<usize> = (0..strings.len()).collect();
    idx.sort_by(|&a, &b| compare_file_names(&strings[a], &strings[b]));
    idx
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names() {
        assert_eq!(get_default_name2("a.tar.gz", "gz", ""), "a.tar");
        assert_eq!(get_default_name2("a.tgz", "tgz", ".tar"), "a.tar");
        assert_eq!(get_default_name2("archive.zip", "zip", ""), "archive");
        assert_eq!(get_default_name2("archive", "zip", ""), "archive~");
        assert_eq!(get_default_name2("x.ZIP", "zip", ""), "x");
        assert_eq!(sort_file_names(&["b".into(), "a".into(), "a/b".into()]), vec![1, 2, 0]);
    }
}
