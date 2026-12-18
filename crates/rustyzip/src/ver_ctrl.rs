//! Port of 7z2606-src/CPP/7zip/UI/FileManager/VerCtrl.cpp (CApp::VerCtrl: the hidden "Ver Edit",
//! "Ver Commit", "Ver Revert" and "Ver Diff" commands of the File menu) and the menu rules of
//! MyLoadMenu.cpp (CFileMenu::Load, g_Zvc_IDs / g_Zvc_Strings).
//!
//! A tiny version control for single files: the "7vc" folder (registry value `7vc` of the File
//! Manager; `ver_ctrl_path` in settings.json) keeps a copy of each controlled file under
//! `<7vc>/<full folder path>/<name>`, older copies under `<7vc>/<folder>/_7vc/<name>/NNN`.
//! A file is "checked in" when it is read-only:
//! - Ver Edit: read-only file -> store a copy (if it differs from the stored one) and make it
//!   writable.
//! - Ver Commit: writable file -> round its mtime down (hour / minute / 2 s / 1 s) when that
//!   keeps it newer than the stored copy, and make it read-only.
//! - Ver Revert: writable file -> overwrite it with the stored copy (after a "Confirm File
//!   Replace" when the data differs), or only make it read-only when it is identical.
//! - Ver Diff: writable file -> run the Diff program with (stored copy, file).
//!
//! The commands are shown only in "super mode": when the Diff program is set (the same marker
//! MyLoadMenu.cpp uses for its other hidden commands) and the 7vc folder is set.
//!
//! macOS adaptation of the Windows read-only attribute: a file is read-only when it has no
//! write permission bit (Get_WinAttribPosix_From_PosixMode: `(mode & 0222) == 0`); setting it
//! removes the write bits (SetFileAttrib_PosixHighDetect), clearing it adds the owner's write
//! bit.

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// IDM_VER_EDIT .. IDM_VER_DIFF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerCtrlCmd {
    Edit,
    Commit,
    Revert,
    Diff,
}

/// g_Zvc_IDs / g_Zvc_Strings.
pub const MENU_ITEMS: [(VerCtrlCmd, &str); 4] = [
    (VerCtrlCmd::Edit, "Ver Edit (&1)"),
    (VerCtrlCmd::Commit, "Ver Commit"),
    (VerCtrlCmd::Revert, "Ver Revert"),
    (VerCtrlCmd::Diff, "Ver Diff (&0)"),
];

fn is_read_only(mode: u32) -> bool {
    mode & 0o222 == 0
}

/// CFileMenu::Load: the version control items for the selected file (`path`), given the Diff
/// program and the 7vc folder settings. A read-only file gets only "Ver Edit"; a writable one
/// "Ver Commit", "Ver Revert" and "Ver Diff".
pub fn menu_items(diff_path: &str, verc_path: &str, path: Option<&Path>) -> Vec<(VerCtrlCmd, &'static str)> {
    if diff_path.is_empty() || verc_path.is_empty() {
        return Vec::new();
    }
    let Some(md) = path.and_then(|p| fs::metadata(p).ok()) else { return Vec::new() };
    if md.is_dir() || md.len() >= (1u64 << 31) {
        return Vec::new();
    }
    let ro = is_read_only(md.permissions().mode());
    MENU_ITEMS.iter().copied().filter(|(id, _)| if ro { *id == VerCtrlCmd::Edit } else { *id != VerCtrlCmd::Edit }).collect()
}

/// ConvertPath_to_Ctrl + the 7vc prefix: `<7vc>/<dir of the file>/` (':' -> '_'; the leading
/// '/' of the absolute folder is dropped so the copy lives inside the 7vc folder).
fn ctrl_dir(verc_path: &str, dir_prefix: &str) -> String {
    let mut v = verc_path.to_string();
    if !v.ends_with('/') {
        v.push('/');
    }
    v + &dir_prefix.trim_start_matches('/').replace(':', "_")
}

/// FILETIME value (100 ns ticks since 1601) of a system time.
fn to_filetime(t: SystemTime) -> u64 {
    const EPOCH_DIFF: u64 = 116_444_736_000_000_000;
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => EPOCH_DIFF + d.as_secs() * 10_000_000 + u64::from(d.subsec_nanos() / 100),
        Err(e) => EPOCH_DIFF.saturating_sub((e.duration().as_nanos() / 100) as u64),
    }
}

fn from_filetime(v: u64) -> SystemTime {
    const EPOCH_DIFF: u64 = 116_444_736_000_000_000;
    if v >= EPOCH_DIFF {
        let t = v - EPOCH_DIFF;
        UNIX_EPOCH + Duration::new(t / 10_000_000, (t % 10_000_000) as u32 * 100)
    } else {
        let t = EPOCH_DIFF - v;
        UNIX_EPOCH - Duration::new(t / 10_000_000, (t % 10_000_000) as u32 * 100)
    }
}

/// CFileDataInfo: the whole file and its information (files up to 256 MiB).
#[derive(Debug, Clone)]
pub struct FileDataInfo {
    pub data: Vec<u8>,
    pub mtime: SystemTime,
    pub atime: SystemTime,
    pub ctime: Option<SystemTime>,
    pub mode: u32,
}

impl FileDataInfo {
    /// CFileDataInfo::Read.
    pub fn read(path: &Path) -> std::io::Result<FileDataInfo> {
        let md = fs::metadata(path)?;
        if md.len() > (1 << 28) {
            return Err(std::io::Error::other("The file is too big"));
        }
        let data = fs::read(path)?;
        if data.len() as u64 != md.len() {
            return Err(std::io::Error::other("Read error"));
        }
        Ok(FileDataInfo {
            data,
            mtime: md.modified()?,
            atime: md.accessed().unwrap_or(UNIX_EPOCH),
            ctime: md.created().ok(),
            mode: md.permissions().mode(),
        })
    }

    pub fn size(&self) -> u64 {
        self.data.len() as u64
    }
}

/// WriteFile (VerCtrl.cpp): creates `path` (CREATE_NEW unless `create_always`) with the data,
/// the times and the permissions of `fdi`.
pub fn write_file(path: &Path, create_always: bool, fdi: &FileDataInfo) -> Result<(), String> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true);
    if create_always {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    let mut f = opts.open(path).map_err(|e| err_text(&e, path))?;
    f.write_all(&fdi.data).map_err(|_| "Write error".to_string())?;
    let mut times = fs::FileTimes::new().set_accessed(fdi.atime).set_modified(fdi.mtime);
    if let Some(c) = fdi.ctime {
        use std::os::macos::fs::FileTimesExt;
        times = times.set_created(c);
    }
    f.set_times(times).map_err(|e| err_text(&e, path))?;
    drop(f);
    set_mode(path, fdi.mode)
}

fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o7777)).map_err(|e| err_text(&e, path))
}

fn err_text(e: &std::io::Error, path: &Path) -> String {
    format!("{}\n{}", sz_ui_common::error_msg::io_error_text(e), path.display())
}

/// ParseNumberString.
fn parse_number_string(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok().filter(|&v| v <= 0x7FFF_FFFF).map(|v| v as u32)
}

/// What the GUI has to do after [`ver_ctrl`].
#[derive(Debug)]
pub enum Outcome {
    Done,
    /// Nothing to do (no 7vc folder, no stored copy for Diff).
    Nothing,
    /// MessageBox_Error.
    Error(String),
    /// Ver Revert with different data: ask with "Confirm File Replace" (no extra buttons,
    /// "No" is the default) and call [`revert_write`] on "Yes".
    ConfirmRevert {
        path: PathBuf,
        path2: PathBuf,
        old: FileDataInfo,
        new: FileDataInfo,
    },
    /// Ver Diff: DiffFiles(path2, path).
    Diff {
        path2: PathBuf,
        path: PathBuf,
    },
}

/// CApp::VerCtrl for the selected file `path` (the caller checked: file system folder, one
/// selected item) and the 7vc folder `verc_path`.
pub fn ver_ctrl(cmd: VerCtrlCmd, path: &Path, verc_path: &str) -> Outcome {
    if verc_path.is_empty() {
        return Outcome::Nothing;
    }
    let path = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Outcome::Error("Incorrect file name".into());
    };
    let mut dir_prefix = dir.to_string_lossy().into_owned();
    if !dir_prefix.ends_with('/') {
        dir_prefix.push('/');
    }
    let file_name = name.to_string_lossy().into_owned();
    let dir_prefix2 = ctrl_dir(verc_path, &dir_prefix);
    let path2 = PathBuf::from(format!("{dir_prefix2}{file_name}"));

    let fdi = match FileDataInfo::read(&path) {
        Ok(f) => f,
        Err(e) => return Outcome::Error(err_text(&e, &path)),
    };
    let fdi2 = FileDataInfo::read(&path2).ok();
    let (same_data, same_time) = match &fdi2 {
        Some(f2) => (fdi.data == f2.data, to_filetime(fdi.mtime) == to_filetime(f2.mtime)),
        None => (false, false),
    };
    let are_identical = same_data && same_time;
    let read_only = is_read_only(fdi.mode);

    if cmd == VerCtrlCmd::Edit {
        if !read_only {
            return Outcome::Error("File is not read-only".into());
        }
        if !are_identical {
            if fdi2.is_some() {
                // the stored copy is moved to _7vc/<name>/NNN (next number)
                let d2 = format!("{dir_prefix2}_7vc/{file_name}/");
                let max_val = fs::read_dir(&d2)
                    .map(|rd| rd.flatten().filter_map(|e| parse_number_string(&e.file_name().to_string_lossy())).max())
                    .ok()
                    .flatten();
                let next = max_val.map_or(1, |v| v + 1);
                let path_num = PathBuf::from(format!("{d2}{next:03}"));
                if max_val.is_none()
                    && let Err(e) = fs::create_dir_all(&d2)
                {
                    return Outcome::Error(err_text(&e, Path::new(&d2)));
                }
                if let Err(e) = fs::rename(&path2, &path_num) {
                    return Outcome::Error(err_text(&e, &path2));
                }
            } else if let Err(e) = fs::create_dir_all(&dir_prefix2) {
                return Outcome::Error(err_text(&e, Path::new(&dir_prefix2)));
            }
            if let Err(e) = write_file(&path2, false, &fdi) {
                return Outcome::Error(e);
            }
        }
        return match set_mode(&path, fdi.mode | 0o200) {
            Ok(()) => Outcome::Done,
            Err(e) => Outcome::Error(e),
        };
    }

    if read_only {
        return Outcome::Error("File is read-only".into());
    }

    match cmd {
        VerCtrlCmd::Commit => {
            if same_data && !same_time {
                return Outcome::Error("Same data, but different timestamps.\nUse `Revert` to recover timestamp.".into());
            }
            let time_stamp_original = to_filetime(fdi.mtime);
            let time_stamp2 = fdi2.as_ref().map_or(0, |f| to_filetime(f.mtime));
            if time_stamp_original > time_stamp2 {
                const NTFS_PREC: u64 = 10_000_000;
                let mut time_stamp = time_stamp_original;
                for p in [60 * 60, 60, 2, 1] {
                    let prec = NTFS_PREC * p;
                    time_stamp = time_stamp_original / prec * prec;
                    if time_stamp > time_stamp2 {
                        break;
                    }
                }
                if time_stamp != time_stamp_original && time_stamp > time_stamp2 {
                    let m_time = from_filetime(time_stamp);
                    let f = match fs::OpenOptions::new().write(true).open(&path) {
                        Ok(f) => f,
                        Err(e) => return Outcome::Error(err_text(&e, &path)),
                    };
                    let mut times = fs::FileTimes::new().set_modified(m_time);
                    if fdi.ctime.is_some_and(|c| to_filetime(c) > time_stamp) {
                        use std::os::macos::fs::FileTimesExt;
                        times = times.set_created(m_time);
                    }
                    let _ = f.set_times(times);
                }
            }
            match set_mode(&path, fdi.mode & !0o222) {
                Ok(()) => Outcome::Done,
                Err(e) => Outcome::Error(e),
            }
        }
        VerCtrlCmd::Revert => {
            let Some(fdi2) = fdi2 else { return Outcome::Error("No file to revert".into()) };
            if !same_data || !same_time {
                if !same_data {
                    return Outcome::ConfirmRevert { path, path2, old: fdi, new: fdi2 };
                }
                return match write_file(&path, true, &fdi2) {
                    Ok(()) => Outcome::Done,
                    Err(e) => Outcome::Error(e),
                };
            }
            match set_mode(&path, fdi2.mode & !0o222) {
                Ok(()) => Outcome::Done,
                Err(e) => Outcome::Error(e),
            }
        }
        VerCtrlCmd::Diff | VerCtrlCmd::Edit => {
            if fdi2.is_none() {
                return Outcome::Nothing;
            }
            Outcome::Diff { path2, path }
        }
    }
}

/// Ver Revert after "Yes" in the confirmation: WriteFile(path, CREATE_ALWAYS, fdi2).
pub fn revert_write(path: &Path, new: &FileDataInfo) -> Result<(), String> {
    write_file(path, true, new)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode(p: &Path) -> u32 {
        fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn edit_commit_revert_cycle() {
        let d = tempfile::tempdir().unwrap();
        let vc = d.path().join("vc");
        let work = d.path().join("work");
        fs::create_dir_all(&work).unwrap();
        let f = work.join("a.txt");
        fs::write(&f, b"v1").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o444)).unwrap();
        let vcs = vc.to_string_lossy().into_owned();
        let stored = PathBuf::from(ctrl_dir(&vcs, &format!("{}/", work.display()))).join("a.txt");

        // menu: read-only file -> only Ver Edit; no diff program -> nothing
        assert_eq!(menu_items("opendiff", &vcs, Some(&f)).iter().map(|x| x.0).collect::<Vec<_>>(), vec![VerCtrlCmd::Edit]);
        assert!(menu_items("", &vcs, Some(&f)).is_empty());
        assert!(menu_items("opendiff", "", Some(&f)).is_empty());

        // Ver Edit: copy stored, file writable
        assert!(matches!(ver_ctrl(VerCtrlCmd::Edit, &f, &vcs), Outcome::Done));
        assert_eq!(fs::read(&stored).unwrap(), b"v1");
        assert!(mode(&f) & 0o200 != 0);
        assert_eq!(
            menu_items("opendiff", &vcs, Some(&f)).iter().map(|x| x.0).collect::<Vec<_>>(),
            vec![VerCtrlCmd::Commit, VerCtrlCmd::Revert, VerCtrlCmd::Diff]
        );
        assert!(matches!(ver_ctrl(VerCtrlCmd::Edit, &f, &vcs), Outcome::Error(e) if e == "File is not read-only"));

        // Ver Diff: (stored, file)
        match ver_ctrl(VerCtrlCmd::Diff, &f, &vcs) {
            Outcome::Diff { path2, path } => {
                assert_eq!(path2, stored);
                assert_eq!(path, std::path::absolute(&f).unwrap());
            }
            o => panic!("{o:?}"),
        }

        // change + Revert asks, revert_write restores
        fs::write(&f, b"v2 changed").unwrap();
        match ver_ctrl(VerCtrlCmd::Revert, &f, &vcs) {
            Outcome::ConfirmRevert { path, new, .. } => revert_write(&path, &new).unwrap(),
            o => panic!("{o:?}"),
        }
        assert_eq!(fs::read(&f).unwrap(), b"v1");

        // change + Commit: read-only, mtime rounded down but still newer than the stored copy
        fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(&f, b"v2").unwrap();
        let t = SystemTime::now() + Duration::from_secs(7200) + Duration::from_millis(1234);
        fs::File::options().write(true).open(&f).unwrap().set_modified(t).unwrap();
        assert!(matches!(ver_ctrl(VerCtrlCmd::Commit, &f, &vcs), Outcome::Done));
        assert_eq!(mode(&f) & 0o222, 0);
        let m = to_filetime(fs::metadata(&f).unwrap().modified().unwrap());
        assert_eq!(m % (3600 * 10_000_000), 0, "rounded to the hour");
        assert!(m > to_filetime(fs::metadata(&stored).unwrap().modified().unwrap()));

        // Ver Edit again: the old stored copy goes to _7vc/a.txt/001
        assert!(matches!(ver_ctrl(VerCtrlCmd::Edit, &f, &vcs), Outcome::Done));
        let hist = stored.parent().unwrap().join("_7vc/a.txt/001");
        assert_eq!(fs::read(hist).unwrap(), b"v1");
        assert_eq!(fs::read(&stored).unwrap(), b"v2");
    }

    #[test]
    fn helpers() {
        assert_eq!(ctrl_dir("/vc", "/Users/x/"), "/vc/Users/x/");
        assert_eq!(ctrl_dir("/vc/", "/a:b/"), "/vc/a_b/");
        assert_eq!(parse_number_string("007"), Some(7));
        assert_eq!(parse_number_string("7a"), None);
        assert_eq!(parse_number_string(""), None);
        let t = UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_700);
        assert_eq!(from_filetime(to_filetime(t)), t);
    }
}
