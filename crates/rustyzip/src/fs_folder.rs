//! File-system folder. Port of 7z2606-src/CPP/7zip/UI/FileManager/FSFolder.cpp (CFSFolder:
//! item list, columns, properties, folder size calculation, rename / create / delete) using
//! the POSIX file APIs instead of the Win32 ones.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sz_core::prop::attrib;
use sz_core::{FileTime, PropId, PropValue, Result, SzError};

use crate::folder::{CopyOptions, DirStat, Folder, FolderJob, FolderKind, FolderOps};
use crate::fs_ops;
use crate::ops::OpUi;

/// One directory entry (CDirItem).
#[derive(Debug, Clone)]
pub struct FsItem {
    pub name: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    pub pack_size: u64,
    pub mtime: Option<FileTime>,
    pub ctime: Option<FileTime>,
    pub atime: Option<FileTime>,
    pub attrib: u32,
}

/// FSFolder.cpp kProps (without the FS_SHOW_LINKS_INFO extras).
const FS_PROPS: [PropId; 10] = [
    PropId::Name,
    PropId::Size,
    PropId::MTime,
    PropId::CTime,
    PropId::ATime,
    PropId::Attrib,
    PropId::PackSize,
    PropId::Comment,
    PropId::NumSubDirs,
    PropId::NumSubFiles,
];

fn time_from(t: i64, ns: i64) -> FileTime {
    FileTime::from_unix(t, ns.clamp(0, 999_999_999) as u32)
}

/// Builds the Windows-style attribute word with the 7-Zip unix extension
/// (FILE_ATTRIBUTE_UNIX_EXTENSION | st_mode << 16), like NFind::CFileInfo on POSIX.
pub fn attrib_from_metadata(name: &str, md: &fs::Metadata, is_dir: bool) -> u32 {
    let mode = md.mode();
    let mut a = attrib::UNIX_EXTENSION | ((mode & 0xFFFF) << 16);
    if is_dir {
        a |= attrib::DIRECTORY;
    } else {
        a |= attrib::ARCHIVE;
    }
    if mode & 0o200 == 0 {
        a |= attrib::READONLY;
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt as _;
        const UF_HIDDEN: u32 = 0x8000;
        if md.st_flags() & UF_HIDDEN != 0 {
            a |= attrib::HIDDEN;
        }
    }
    if name.starts_with('.') {
        a |= attrib::HIDDEN;
    }
    if md.file_type().is_symlink() {
        a |= attrib::REPARSE_POINT;
    }
    a
}

fn read_item(path: &Path, name: String) -> Option<FsItem> {
    let lmd = fs::symlink_metadata(path).ok()?;
    let is_symlink = lmd.file_type().is_symlink();
    // Symlinks to directories are shown as folders (followed), broken links as files.
    let md = if is_symlink { fs::metadata(path).unwrap_or(lmd) } else { lmd };
    let is_dir = md.is_dir();
    let mut attrib = attrib_from_metadata(&name, &md, is_dir);
    if is_symlink {
        attrib |= sz_core::prop::attrib::REPARSE_POINT;
    }
    #[cfg(target_os = "macos")]
    let ctime = {
        use std::os::macos::fs::MetadataExt as _;
        Some(time_from(md.st_birthtime(), md.st_birthtime_nsec()))
    };
    #[cfg(not(target_os = "macos"))]
    let ctime = Some(time_from(md.ctime(), md.ctime_nsec()));
    Some(FsItem {
        name,
        is_dir,
        is_symlink,
        size: if is_dir { 0 } else { md.len() },
        pack_size: if is_dir { 0 } else { md.blocks() * 512 },
        mtime: Some(time_from(md.mtime(), md.mtime_nsec())),
        ctime,
        atime: Some(time_from(md.atime(), md.atime_nsec())),
        attrib,
    })
}

/// Recursively computes the size of a directory (CFSFolder::GetItemFullSize / GetFolderSize).
pub fn dir_stat(path: &Path) -> DirStat {
    let mut st = DirStat::default();
    let mut stack = vec![path.to_path_buf()];
    while let Some(p) = stack.pop() {
        let Ok(rd) = fs::read_dir(&p) else { continue };
        for e in rd.flatten() {
            let Ok(md) = e.metadata() else { continue };
            if md.is_dir() {
                st.num_dirs += 1;
                stack.push(e.path());
            } else {
                st.num_files += 1;
                st.size += md.len();
            }
        }
    }
    st
}

/// A real directory on disk.
pub struct FsFolder {
    dir: PathBuf,
    items: Vec<FsItem>,
}

impl FsFolder {
    /// Creates a folder object for `dir` (items are loaded by `load_items`).
    pub fn new(dir: impl Into<PathBuf>) -> FsFolder {
        let mut dir: PathBuf = dir.into();
        if dir.as_os_str().is_empty() {
            dir = PathBuf::from("/");
        }
        FsFolder { dir, items: Vec::new() }
    }

    /// Creates and loads.
    pub fn open(dir: impl Into<PathBuf>) -> Result<FsFolder> {
        let mut f = FsFolder::new(dir);
        f.load_items()?;
        Ok(f)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn item(&self, i: usize) -> &FsItem {
        &self.items[i]
    }

    fn item_path(&self, i: usize) -> PathBuf {
        self.dir.join(&self.items[i].name)
    }

    fn validate_name(name: &str) -> Result<()> {
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(SzError::InvalidArg(format!("Invalid file name: '{name}'")));
        }
        Ok(())
    }
}

impl Folder for FsFolder {
    fn load_items(&mut self) -> Result<()> {
        let rd = fs::read_dir(&self.dir)?;
        let mut items = Vec::new();
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if let Some(it) = read_item(&e.path(), name) {
                items.push(it);
            }
        }
        self.items = items;
        Ok(())
    }

    fn num_items(&self) -> usize {
        self.items.len()
    }

    fn item_name(&self, index: usize) -> &str {
        &self.items[index].name
    }

    fn item_prop(&self, index: usize, prop: PropId) -> PropValue {
        let it = &self.items[index];
        match prop {
            PropId::Name => PropValue::Str(it.name.clone()),
            PropId::IsDir => PropValue::Bool(it.is_dir),
            PropId::Size => {
                if it.is_dir {
                    PropValue::Empty
                } else {
                    PropValue::U64(it.size)
                }
            }
            PropId::PackSize => {
                if it.is_dir {
                    PropValue::Empty
                } else {
                    PropValue::U64(it.pack_size)
                }
            }
            PropId::MTime => it.mtime.into(),
            PropId::CTime => it.ctime.into(),
            PropId::ATime => it.atime.into(),
            PropId::Attrib => PropValue::U32(it.attrib),
            PropId::PosixAttrib => PropValue::U32(it.attrib >> 16),
            PropId::Prefix => PropValue::Str(String::new()),
            _ => PropValue::Empty,
        }
    }

    fn item_prop_ids(&self) -> Vec<PropId> {
        FS_PROPS.to_vec()
    }

    fn is_dir(&self, index: usize) -> bool {
        self.items[index].is_dir
    }

    fn item_size(&self, index: usize) -> Option<u64> {
        let it = &self.items[index];
        if it.is_dir { None } else { Some(it.size) }
    }

    fn bind_to_folder(&self, index: usize) -> Result<Box<dyn Folder>> {
        let p = self.item_path(index);
        if !self.items[index].is_dir {
            return Err(SzError::InvalidArg("not a folder".into()));
        }
        Ok(Box::new(FsFolder::open(p)?))
    }

    fn bind_to_parent(&self) -> Option<Box<dyn Folder>> {
        match self.dir.parent() {
            Some(p) => {
                let mut f = FsFolder::new(p);
                if f.load_items().is_err() {
                    return None;
                }
                Some(Box::new(f))
            }
            None => {
                // "/" -> Computer (like "C:\" -> Computer in 7-Zip).
                let mut c = crate::root_folder::ComputerFolder::new();
                let _ = c.load_items();
                Some(Box::new(c))
            }
        }
    }

    fn path(&self) -> String {
        let mut s = self.dir.to_string_lossy().into_owned();
        if !s.ends_with('/') {
            s.push('/');
        }
        s
    }

    fn kind(&self) -> FolderKind {
        FolderKind::FileSystem
    }

    fn fs_path(&self) -> Option<PathBuf> {
        Some(self.dir.clone())
    }

    fn item_fs_path(&self, index: usize) -> Option<PathBuf> {
        Some(self.item_path(index))
    }

    fn operations(&self) -> FolderOps {
        FolderOps::ALL
    }

    fn copy_to(&self, indices: &[usize], dest_dir: &Path, opts: CopyOptions) -> Result<FolderJob> {
        let sources: Vec<PathBuf> = indices.iter().map(|&i| self.item_path(i)).collect();
        let dest = dest_dir.to_path_buf();
        Ok(Box::new(move |ui: Arc<dyn OpUi>| fs_ops::copy_items(&sources, &dest, opts.is_move, None, ui)))
    }

    fn copy_from(&self, sources: &[PathBuf], is_move: bool) -> Result<FolderJob> {
        let sources = sources.to_vec();
        let dest = self.dir.clone();
        Ok(Box::new(move |ui: Arc<dyn OpUi>| fs_ops::copy_items(&sources, &dest, is_move, None, ui)))
    }

    fn delete(&self, indices: &[usize], to_trash: bool) -> Result<FolderJob> {
        let paths: Vec<PathBuf> = indices.iter().map(|&i| self.item_path(i)).collect();
        Ok(Box::new(move |ui: Arc<dyn OpUi>| fs_ops::delete_items(&paths, to_trash, ui)))
    }

    fn rename(&mut self, index: usize, new_name: &str) -> Result<()> {
        Self::validate_name(new_name)?;
        let from = self.item_path(index);
        let to = self.dir.join(new_name);
        if to != from && fs::symlink_metadata(&to).is_ok() && !from.to_string_lossy().eq_ignore_ascii_case(&to.to_string_lossy()) {
            return Err(SzError::Other(format!("File {} is already exist", new_name)));
        }
        fs::rename(&from, &to)?;
        Ok(())
    }

    fn create_folder(&mut self, name: &str) -> Result<()> {
        Self::validate_name(name)?;
        fs::create_dir(self.dir.join(name))?;
        Ok(())
    }

    fn create_file(&mut self, name: &str) -> Result<()> {
        Self::validate_name(name)?;
        fs::OpenOptions::new().write(true).create_new(true).open(self.dir.join(name))?;
        Ok(())
    }

    fn open_inside(&self, index: usize) -> Option<Result<Box<dyn Folder>>> {
        if self.items[index].is_dir {
            return None;
        }
        crate::folder::try_open_archive(&self.item_path(index))
    }

    fn dir_size_job(&self, index: usize) -> Option<Box<dyn FnOnce() -> DirStat + Send>> {
        if !self.items[index].is_dir {
            return None;
        }
        let p = self.item_path(index);
        Some(Box::new(move || dir_stat(&p)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_and_ops() {
        let d = std::env::temp_dir().join(format!("rustyzip-fsfolder-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("dir1")).unwrap();
        fs::write(d.join("file.txt"), b"12345").unwrap();
        fs::write(d.join(".hidden"), b"").unwrap();
        let mut f = FsFolder::open(&d).unwrap();
        assert_eq!(f.num_items(), 3);
        let i = (0..3).find(|&i| f.item_name(i) == "file.txt").unwrap();
        assert_eq!(f.item_size(i), Some(5));
        assert!(!f.is_dir(i));
        let h = (0..3).find(|&i| f.item_name(i) == ".hidden").unwrap();
        assert!(f.item_prop(h, PropId::Attrib).as_u32().unwrap() & attrib::HIDDEN != 0);
        let di = (0..3).find(|&i| f.item_name(i) == "dir1").unwrap();
        assert!(f.is_dir(di));
        assert_eq!(f.item_prop(di, PropId::Size), PropValue::Empty);
        f.create_folder("New Folder").unwrap();
        f.create_file("New File").unwrap();
        f.load_items().unwrap();
        assert_eq!(f.num_items(), 5);
        let nf = (0..5).find(|&i| f.item_name(i) == "New File").unwrap();
        f.rename(nf, "Renamed").unwrap();
        assert!(d.join("Renamed").exists());
        assert!(f.create_folder("a/b").is_err());
        assert_eq!(f.path(), format!("{}/", d.to_string_lossy()));
        let st = dir_stat(&d);
        assert_eq!(st.num_files, 3);
        assert_eq!(st.num_dirs, 2);
        let _ = fs::remove_dir_all(&d);
    }
}
