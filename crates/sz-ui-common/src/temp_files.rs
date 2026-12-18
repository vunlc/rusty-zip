//! Port of 7z2606-src/CPP/7zip/UI/Common/TempFiles.cpp: files deleted on drop unless kept.

/// CTempFiles.
#[derive(Debug, Default)]
pub struct TempFiles {
    pub paths: Vec<String>,
    pub need_delete_files: bool,
}

impl TempFiles {
    pub fn new() -> Self {
        TempFiles { paths: Vec::new(), need_delete_files: true }
    }

    /// Clear: deletes the files (if `need_delete_files`) and forgets them.
    pub fn clear(&mut self) {
        while let Some(p) = self.paths.pop() {
            if self.need_delete_files {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
}

impl Drop for TempFiles {
    fn drop(&mut self) {
        self.clear();
    }
}
