//! File-system copy / move / delete with progress. Port of
//! 7z2606-src/CPP/7zip/UI/FileManager/FSFolderCopy.cpp (CopyFileSystemItems, MoveItems with
//! overwrite confirmation and the progress callback) and the delete logic of
//! PanelOperations.cpp (DeleteItems: Recycle Bin / permanent delete).

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sz_core::{FileTime, Result, SzError};

use crate::ops::{OpUi, OverwriteAnswer, OverwriteFileInfo};

/// Totals of a source scan.
#[derive(Debug, Default, Clone, Copy)]
pub struct ScanTotals {
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
}

/// Recursively counts files / bytes (symlinks are counted as files, not followed).
pub fn scan(paths: &[PathBuf], ui: Option<&dyn OpUi>) -> ScanTotals {
    let mut t = ScanTotals::default();
    let mut stack: Vec<PathBuf> = paths.to_vec();
    while let Some(p) = stack.pop() {
        if let Some(ui) = ui {
            if ui.is_cancelled() {
                break;
            }
        }
        let Ok(md) = fs::symlink_metadata(&p) else { continue };
        if md.is_dir() {
            t.dirs += 1;
            if let Ok(rd) = fs::read_dir(&p) {
                for e in rd.flatten() {
                    stack.push(e.path());
                }
            }
        } else {
            t.files += 1;
            t.bytes += md.len();
        }
    }
    t
}

fn file_info(path: &Path, is_fs: bool) -> OverwriteFileInfo {
    let md = fs::metadata(path).ok();
    OverwriteFileInfo {
        path: path.to_string_lossy().into_owned(),
        size: md.as_ref().map(|m| m.len()),
        mtime: md.and_then(|m| m.modified().ok()).map(FileTime::from_system),
        is_fs_file: is_fs,
    }
}

/// Generates a free name "name_1.ext", "name_2.ext"... (like 7-Zip's AutoRename: "name_N").
pub fn auto_rename(path: &Path) -> PathBuf {
    let parent = path.parent().unwrap_or(Path::new(""));
    let file = path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let (stem, ext) = match file.rfind('.') {
        Some(p) if p > 0 => (file[..p].to_string(), file[p..].to_string()),
        _ => (file.clone(), String::new()),
    };
    for i in 1u64.. {
        let cand = parent.join(format!("{stem}_{i}{ext}"));
        if fs::symlink_metadata(&cand).is_err() {
            return cand;
        }
    }
    unreachable!()
}

/// State shared over one copy operation.
struct CopyCtx<'a> {
    ui: &'a dyn OpUi,
    completed: u64,
    files_done: u64,
    files_total: u64,
    yes_all: bool,
    no_all: bool,
    buf: Vec<u8>,
    is_move: bool,
}

impl CopyCtx<'_> {
    fn check(&self) -> Result<()> {
        self.ui.wait_if_paused()?;
        if self.ui.is_cancelled() {
            return Err(SzError::Aborted);
        }
        Ok(())
    }

    /// Resolves an existing destination. Returns the final destination or None to skip.
    fn resolve_existing(&mut self, src: &Path, dest: &Path) -> Result<Option<PathBuf>> {
        if fs::symlink_metadata(dest).is_err() {
            return Ok(Some(dest.to_path_buf()));
        }
        if self.yes_all {
            return Ok(Some(dest.to_path_buf()));
        }
        if self.no_all {
            return Ok(None);
        }
        let ans = self.ui.ask_overwrite(&file_info(dest, true), &file_info(src, true));
        match ans {
            OverwriteAnswer::Yes => Ok(Some(dest.to_path_buf())),
            OverwriteAnswer::YesToAll => {
                self.yes_all = true;
                Ok(Some(dest.to_path_buf()))
            }
            OverwriteAnswer::No => Ok(None),
            OverwriteAnswer::NoToAll => {
                self.no_all = true;
                Ok(None)
            }
            OverwriteAnswer::AutoRename => Ok(Some(auto_rename(dest))),
            OverwriteAnswer::Cancel => Err(SzError::Aborted),
        }
    }

    fn copy_file(&mut self, src: &Path, dest: &Path) -> Result<()> {
        self.check()?;
        self.ui.set_current_file(&src.to_string_lossy());
        let md = fs::symlink_metadata(src)?;
        let Some(dest) = self.resolve_existing(src, dest)? else {
            self.completed += md.len();
            self.files_done += 1;
            self.ui.set_completed(self.completed);
            self.ui.set_files(self.files_done, self.files_total);
            return Ok(());
        };
        if self.is_move {
            if fs::symlink_metadata(&dest).is_ok() && !md.is_dir() {
                let _ = fs::remove_file(&dest);
            }
            if fs::rename(src, &dest).is_ok() {
                self.completed += md.len();
                self.files_done += 1;
                self.ui.set_completed(self.completed);
                self.ui.set_files(self.files_done, self.files_total);
                return Ok(());
            }
        }
        if md.file_type().is_symlink() {
            let target = fs::read_link(src)?;
            let _ = fs::remove_file(&dest);
            std::os::unix::fs::symlink(&target, &dest)?;
        } else {
            let mut inp = fs::File::open(src)?;
            let mut out = fs::File::create(&dest)?;
            loop {
                self.check().inspect_err(|_| {
                    drop(fs::remove_file(&dest));
                })?;
                let n = inp.read(&mut self.buf)?;
                if n == 0 {
                    break;
                }
                out.write_all(&self.buf[..n])?;
                self.completed += n as u64;
                self.ui.set_completed(self.completed);
            }
            drop(out);
            let _ = fs::set_permissions(&dest, md.permissions());
            if let Ok(m) = md.modified() {
                let _ = fs::File::options().write(true).open(&dest).and_then(|f| f.set_modified(m));
            }
        }
        if self.is_move {
            fs::remove_file(src)?;
        }
        self.files_done += 1;
        self.ui.set_files(self.files_done, self.files_total);
        Ok(())
    }

    fn copy_item(&mut self, src: &Path, dest: &Path) -> Result<()> {
        self.check()?;
        let md = fs::symlink_metadata(src)?;
        if md.is_dir() {
            if dest.starts_with(src) {
                return Err(SzError::Other(format!(
                    "Cannot copy '{}' into itself",
                    src.to_string_lossy()
                )));
            }
            if self.is_move && fs::symlink_metadata(dest).is_err() && fs::rename(src, dest).is_ok() {
                let t = scan(&[dest.to_path_buf()], None);
                self.completed += t.bytes;
                self.files_done += t.files;
                self.ui.set_completed(self.completed);
                self.ui.set_files(self.files_done, self.files_total);
                return Ok(());
            }
            fs::create_dir_all(dest)?;
            let mut entries: Vec<PathBuf> = fs::read_dir(src)?.flatten().map(|e| e.path()).collect();
            entries.sort();
            for e in entries {
                let name = e.file_name().unwrap_or_default().to_os_string();
                if let Err(err) = self.copy_item(&e, &dest.join(&name)) {
                    if matches!(err, SzError::Aborted) {
                        return Err(err);
                    }
                    self.ui.add_error_message(format!("{} : {}", e.to_string_lossy(), err));
                }
            }
            if self.is_move {
                let _ = fs::remove_dir(src);
            }
            Ok(())
        } else {
            self.copy_file(src, dest)
        }
    }
}

/// Copies or moves `sources` into the directory `dest_dir` (or to the exact path `dest_dir`
/// when `rename_single` is set and there is one source - "Copy To" a new name).
pub fn copy_items(
    sources: &[PathBuf],
    dest_dir: &Path,
    is_move: bool,
    rename_single: Option<&Path>,
    ui: Arc<dyn OpUi>,
) -> Result<()> {
    ui.set_title(if is_move { "Moving..." } else { "Copying..." });
    ui.set_status("Scanning...");
    let totals = scan(sources, Some(ui.as_ref()));
    ui.set_status("");
    ui.set_total(totals.bytes);
    ui.set_files(0, totals.files);
    let mut ctx = CopyCtx {
        ui: ui.as_ref(),
        completed: 0,
        files_done: 0,
        files_total: totals.files,
        yes_all: false,
        no_all: false,
        buf: vec![0u8; 1 << 20],
        is_move,
    };
    fs::create_dir_all(dest_dir).ok();
    for src in sources {
        let dest = match rename_single {
            Some(p) => p.to_path_buf(),
            None => dest_dir.join(src.file_name().unwrap_or_default()),
        };
        if dest == *src {
            if is_move {
                continue;
            }
            // Copy onto itself: 7-Zip reports an error; we auto-rename like Finder does.
            let d = auto_rename(&dest);
            if let Err(e) = ctx.copy_item(src, &d) {
                if matches!(e, SzError::Aborted) {
                    return Err(e);
                }
                ctx.ui.add_error_message(format!("{} : {}", src.to_string_lossy(), e));
            }
            continue;
        }
        if let Err(e) = ctx.copy_item(src, &dest) {
            if matches!(e, SzError::Aborted) {
                return Err(e);
            }
            ctx.ui.add_error_message(format!("{} : {}", src.to_string_lossy(), e));
        }
    }
    Ok(())
}

/// Moves items to the Trash (macOS: NSFileManager trashItemAtURL).
pub fn move_to_trash(path: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        use objc2_foundation::{NSFileManager, NSString, NSURL};
        let s = NSString::from_str(&path.to_string_lossy());
        let url = NSURL::fileURLWithPath(&s);
        let fm = NSFileManager::defaultManager();
        fm.trashItemAtURL_resultingItemURL_error(&url, None)
            .map_err(|e| SzError::Other(e.localizedDescription().to_string()))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        Err(SzError::Unsupported("Trash is not supported".into()))
    }
}

/// Deletes items (to Trash or permanently).
pub fn delete_items(paths: &[PathBuf], to_trash: bool, ui: Arc<dyn OpUi>) -> Result<()> {
    ui.set_title("Deleting...");
    let total = paths.len() as u64;
    ui.set_total(total);
    ui.set_files(0, total);
    for (i, p) in paths.iter().enumerate() {
        ui.wait_if_paused()?;
        if ui.is_cancelled() {
            return Err(SzError::Aborted);
        }
        ui.set_current_file(&p.to_string_lossy());
        let r = if to_trash {
            move_to_trash(p)
        } else {
            match fs::symlink_metadata(p) {
                Ok(md) if md.is_dir() => fs::remove_dir_all(p).map_err(SzError::from),
                Ok(_) => fs::remove_file(p).map_err(SzError::from),
                Err(e) => Err(e.into()),
            }
        };
        if let Err(e) = r {
            ui.add_error_message(format!("{} : {}", p.to_string_lossy(), e));
        }
        ui.set_completed(i as u64 + 1);
        ui.set_files(i as u64 + 1, total);
    }
    Ok(())
}

/// Splits a file into volumes (PanelSplitFile.cpp CThreadSplit).
pub fn split_file(src: &Path, dest_dir: &Path, volumes: &[u64], ui: Arc<dyn OpUi>) -> Result<()> {
    ui.set_title("Splitting...");
    let total = fs::metadata(src)?.len();
    ui.set_total(total);
    let name = src.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let mut inp = fs::File::open(src)?;
    let mut done = 0u64;
    let mut vol_index = 0usize;
    let mut buf = vec![0u8; 1 << 20];
    while done < total {
        let vol_size = *volumes.get(vol_index).or(volumes.last()).unwrap_or(&total);
        let part = dest_dir.join(format!("{name}.{:03}", vol_index + 1));
        ui.set_current_file(&part.to_string_lossy());
        let mut out = fs::File::create(&part)?;
        let mut left = vol_size.min(total - done);
        while left > 0 {
            ui.wait_if_paused()?;
            if ui.is_cancelled() {
                return Err(SzError::Aborted);
            }
            let chunk = left.min(buf.len() as u64) as usize;
            let n = inp.read(&mut buf[..chunk])?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n])?;
            done += n as u64;
            left -= n as u64;
            ui.set_completed(done);
        }
        vol_index += 1;
        ui.set_files(vol_index as u64, u64::MAX);
    }
    Ok(())
}

/// Finds the parts of a split file starting at `first` ("name.001", "name.002", ...).
/// Port of PanelSplitFile.cpp CVolSeqName / Combine logic.
pub fn find_split_parts(first: &Path) -> std::result::Result<(Vec<PathBuf>, String), &'static str> {
    let file = first.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let Some(dot) = file.rfind('.') else {
        return Err("Cannot detect file as split file");
    };
    let base = &file[..dot];
    let ext = &file[dot + 1..];
    if ext.is_empty() || !ext.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Cannot detect file as split file");
    }
    let width = ext.len();
    let start: u64 = ext.parse().unwrap_or(0);
    if start != 1 {
        return Err("Select only first part of split file");
    }
    let dir = first.parent().unwrap_or(Path::new(""));
    let mut parts = Vec::new();
    let mut n = start;
    loop {
        let p = dir.join(format!("{base}.{:0width$}", n, width = width));
        if !p.is_file() {
            break;
        }
        parts.push(p);
        n += 1;
    }
    if parts.len() < 2 {
        return Err("Cannot find more than one part of split file");
    }
    Ok((parts, base.to_string()))
}

/// Combines split parts into `dest`.
pub fn combine_files(parts: &[PathBuf], dest: &Path, ui: Arc<dyn OpUi>) -> Result<()> {
    ui.set_title("Combining...");
    let total: u64 = parts.iter().filter_map(|p| fs::metadata(p).ok()).map(|m| m.len()).sum();
    ui.set_total(total);
    let mut out = fs::File::create(dest)?;
    let mut buf = vec![0u8; 1 << 20];
    let mut done = 0u64;
    for (i, p) in parts.iter().enumerate() {
        ui.set_current_file(&p.to_string_lossy());
        let mut inp = fs::File::open(p)?;
        loop {
            ui.wait_if_paused()?;
            if ui.is_cancelled() {
                drop(out);
                let _ = fs::remove_file(dest);
                return Err(SzError::Aborted);
            }
            let n = inp.read(&mut buf)?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n])?;
            done += n as u64;
            ui.set_completed(done);
        }
        ui.set_files(i as u64 + 1, parts.len() as u64);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::OverwriteAnswer;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[derive(Default)]
    struct TestUi {
        completed: AtomicU64,
        errors: Mutex<Vec<String>>,
    }
    impl OpUi for TestUi {
        fn set_title(&self, _: &str) {}
        fn set_total(&self, _: u64) {}
        fn set_completed(&self, c: u64) {
            self.completed.store(c, Ordering::Relaxed);
        }
        fn set_files(&self, _: u64, _: u64) {}
        fn set_ratio_info(&self, _: u64, _: u64) {}
        fn set_current_file(&self, _: &str) {}
        fn set_status(&self, _: &str) {}
        fn ask_password(&self) -> Option<String> {
            None
        }
        fn ask_overwrite(&self, _: &OverwriteFileInfo, _: &OverwriteFileInfo) -> OverwriteAnswer {
            OverwriteAnswer::AutoRename
        }
        fn add_error_message(&self, m: String) {
            self.errors.lock().unwrap().push(m);
        }
        fn is_cancelled(&self) -> bool {
            false
        }
        fn wait_if_paused(&self) -> Result<()> {
            Ok(())
        }
        fn set_final_message(&self, _: String) {}
    }

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rustyzip-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn copy_move_and_rename() {
        let d = tmpdir("copy");
        let src = d.join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("a.txt"), b"hello").unwrap();
        fs::write(src.join("sub/b.bin"), vec![7u8; 3000]).unwrap();
        let dst = d.join("dst");
        let ui = Arc::new(TestUi::default());
        copy_items(&[src.clone()], &dst, false, None, ui.clone()).unwrap();
        assert_eq!(fs::read(dst.join("src/a.txt")).unwrap(), b"hello");
        assert_eq!(fs::read(dst.join("src/sub/b.bin")).unwrap().len(), 3000);
        assert_eq!(ui.completed.load(Ordering::Relaxed), 3005);
        // copying again triggers overwrite -> auto rename
        copy_items(&[src.join("a.txt")], &dst.join("src"), false, None, ui.clone()).unwrap();
        assert!(dst.join("src/a_1.txt").exists());
        // move
        let mv = d.join("moved");
        copy_items(&[src.clone()], &mv, true, None, ui.clone()).unwrap();
        assert!(!src.exists());
        assert!(mv.join("src/sub/b.bin").exists());
        assert!(ui.errors.lock().unwrap().is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn split_and_combine() {
        let d = tmpdir("split");
        let f = d.join("big.dat");
        let data: Vec<u8> = (0..10000u32).map(|i| (i % 251) as u8).collect();
        fs::write(&f, &data).unwrap();
        let ui = Arc::new(TestUi::default());
        let out = d.join("parts");
        fs::create_dir_all(&out).unwrap();
        split_file(&f, &out, &[3000], ui.clone()).unwrap();
        let (parts, base) = find_split_parts(&out.join("big.dat.001")).unwrap();
        assert_eq!(parts.len(), 4);
        assert_eq!(base, "big.dat");
        let comb = d.join("comb.dat");
        combine_files(&parts, &comb, ui).unwrap();
        assert_eq!(fs::read(&comb).unwrap(), data);
        let _ = fs::remove_dir_all(&d);
    }
}
