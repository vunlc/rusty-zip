//! Checksum results. Port of 7z2606-src/CPP/7zip/UI/GUI/HashGUI.cpp (AddHashBundleRes,
//! ShowHashResults): name / folders / files / size and the per-method digests shown in a
//! ListViewDialog titled "Checksum information".

use super::properties::ListViewDialog;
use crate::format;
use crate::ops::HashResult;

/// AddHashBundleRes.
pub fn result_pairs(hb: &HashResult) -> Vec<(String, String)> {
    let mut s = Vec::new();
    if hb.num_errors != 0 {
        s.push(("Errors".to_string(), hb.num_errors.to_string()));
    }
    let single = hb.num_files == 1 && hb.num_dirs == 0;
    if single && hb.first_file_name.is_some() {
        s.push(("Name".to_string(), hb.first_file_name.clone().unwrap_or_default()));
    } else {
        if hb.num_dirs != 0 {
            s.push(("Folders".to_string(), hb.num_dirs.to_string()));
        }
        s.push(("Files".to_string(), hb.num_files.to_string()));
    }
    s.push(("Size".to_string(), format!("{} bytes ({})", format::size_to_string(hb.total_size), size_short(hb.total_size))));
    for h in &hb.digests {
        if single {
            s.push((h.method.clone(), h.data.clone()));
        } else {
            s.push((format!("{} checksum for data", h.method), h.data.clone()));
            s.push((format!("{} checksum for data and names", h.method), h.data_and_names.clone()));
        }
    }
    s
}

/// AddSizeValue short form ("12 MiB").
fn size_short(v: u64) -> String {
    if v >= 10 << 30 {
        format!("{} GiB", v >> 30)
    } else if v >= 10 << 20 {
        format!("{} MiB", v >> 20)
    } else if v >= 10 << 10 {
        format!("{} KiB", v >> 10)
    } else {
        format!("{v} B")
    }
}

pub fn dialog(hb: &HashResult) -> ListViewDialog {
    ListViewDialog::new("Checksum information", result_pairs(hb))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::HashDigest;

    #[test]
    fn pairs() {
        let hb = HashResult {
            num_files: 1,
            num_dirs: 0,
            total_size: 5,
            first_file_name: Some("a.txt".into()),
            digests: vec![HashDigest { method: "CRC32".into(), data: "ABCD1234".into(), data_and_names: String::new() }],
            num_errors: 0,
        };
        let p = result_pairs(&hb);
        assert_eq!(p[0], ("Name".to_string(), "a.txt".to_string()));
        assert_eq!(p[2], ("CRC32".to_string(), "ABCD1234".to_string()));
    }
}
