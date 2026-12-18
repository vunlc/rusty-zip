//! Port of 7z2606-src/CPP/7zip/UI/Common/WorkDir.cpp (GetWorkDir, CWorkDirTempFile) and the
//! NWorkDir settings of ZipRegistry.h.

use std::path::{Path, PathBuf};

/// NWorkDir::NMode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WorkDirMode {
    #[default]
    System,
    Current,
    Specified,
}

/// NWorkDir::CInfo.
#[derive(Debug, Clone, Default)]
pub struct WorkDirInfo {
    pub mode: WorkDirMode,
    /// Windows-only in 7-Zip (removable drives); ignored on macOS like the posix build.
    pub for_removable_only: bool,
    pub path: String,
}

fn normalize_dir_prefix(mut s: String) -> String {
    if !s.ends_with('/') {
        s.push('/');
    }
    s
}

/// GetWorkDir: returns (temp folder prefix with '/', file name part of `path`).
pub fn get_work_dir(info: &WorkDirInfo, path: &str) -> (String, String) {
    let pos = path.rfind('/').map_or(0, |p| p + 1);
    let file_name = path[pos..].to_string();
    let temp_dir = match info.mode {
        WorkDirMode::Current => path[..pos].to_string(),
        WorkDirMode::Specified => info.path.clone(),
        WorkDirMode::System => std::env::temp_dir().to_string_lossy().into_owned(),
    };
    (normalize_dir_prefix(temp_dir), file_name)
}

/// CWorkDirTempFile: a temp file in the work dir that replaces the original at the end.
pub struct WorkDirTempFile {
    original_path: PathBuf,
    temp_path: PathBuf,
    moved: bool,
}

impl WorkDirTempFile {
    /// CreateTempFile: creates "<workdir>/<name>.tmpNNNN" (CTempFile::Create semantics).
    pub fn create(info: &WorkDirInfo, original_path: &Path) -> std::io::Result<(WorkDirTempFile, std::fs::File)> {
        let (dir, name) = get_work_dir(info, &original_path.to_string_lossy());
        std::fs::create_dir_all(&dir)?;
        let seed = std::process::id()
            ^ (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0));
        for i in 0..100u32 {
            let p = PathBuf::from(format!("{dir}{name}{:08X}.tmp", seed.wrapping_add(i.wrapping_mul(0x9E37_79B9))));
            match std::fs::OpenOptions::new().read(true).write(true).create_new(true).open(&p) {
                Ok(f) => return Ok((WorkDirTempFile { original_path: original_path.to_path_buf(), temp_path: p, moved: false }, f)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::other("cannot create temp file"))
    }

    pub fn original_path(&self) -> &Path {
        &self.original_path
    }
    pub fn temp_path(&self) -> &Path {
        &self.temp_path
    }

    /// MoveToOriginal.
    pub fn move_to_original(&mut self, delete_original: bool) -> std::io::Result<()> {
        if delete_original {
            let _ = std::fs::remove_file(&self.original_path);
        }
        match std::fs::rename(&self.temp_path, &self.original_path) {
            Ok(()) => {}
            Err(_) => {
                // different file systems
                std::fs::copy(&self.temp_path, &self.original_path)?;
                std::fs::remove_file(&self.temp_path)?;
            }
        }
        self.moved = true;
        Ok(())
    }
}

impl Drop for WorkDirTempFile {
    fn drop(&mut self) {
        if !self.moved {
            let _ = std::fs::remove_file(&self.temp_path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn work_dir() {
        let i = WorkDirInfo { mode: WorkDirMode::Current, ..Default::default() };
        assert_eq!(get_work_dir(&i, "/a/b/c.zip"), ("/a/b/".to_string(), "c.zip".to_string()));
        let i = WorkDirInfo { mode: WorkDirMode::Specified, path: "/w".into(), ..Default::default() };
        assert_eq!(get_work_dir(&i, "c.zip").0, "/w/");
    }
}
