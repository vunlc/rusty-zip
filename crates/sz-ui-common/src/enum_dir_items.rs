//! Port of 7z2606-src/CPP/7zip/UI/Common/{EnumDirItems.cpp, DirItem.h, SortUtils.cpp}:
//! scanning of the file system for `a` / `u` / `h` (censor rules, recursion, wildcards,
//! `-snl` symbolic links, `-x` / `-i` filters) and the sorted archive list for `-ai`.

use crate::ui::{DirItemsStat, DirItemsUi};
use crate::wildcard::{Censor, CensorNode, CensorPathMode, check_path_to_root, compare_file_names, does_name_contain_wildcard};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use sz_core::prop::attrib;
use sz_core::{FileTime, Result, SzError};

const SCAN_PROGRESS_STEP_MASK: usize = (1 << 12) - 1;

/// CFileInfo (posix): what `stat` / `lstat` tells.
#[derive(Debug, Clone, Default)]
pub struct FileInfo {
    pub name: String,
    pub size: u64,
    pub ctime: FileTime,
    pub atime: FileTime,
    pub mtime: FileTime,
    /// Windows attributes + FILE_ATTRIBUTE_UNIX_EXTENSION + (mode << 16).
    pub attrib: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub dev: u64,
    pub ino: u64,
    pub nlink: u64,
    /// st_rdev (device numbers of character / block devices).
    pub rdev: u64,
}

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;
const S_IFBLK: u32 = 0o060000;
const S_IFCHR: u32 = 0o020000;

/// Get_WinAttribPosix_From_PosixMode.
pub fn win_attrib_posix_from_posix_mode(mode: u32) -> u32 {
    let mut a = if mode & S_IFMT == S_IFDIR { attrib::DIRECTORY } else { attrib::ARCHIVE };
    if mode & 0o222 == 0 {
        a |= attrib::READONLY;
    }
    a | attrib::UNIX_EXTENSION | ((mode & 0xFFFF) << 16)
}

impl FileInfo {
    pub fn from_metadata(name: String, md: &fs::Metadata) -> FileInfo {
        let mode = md.mode();
        let is_dir = mode & S_IFMT == S_IFDIR;
        FileInfo {
            name,
            size: if is_dir { 0 } else { md.size() },
            ctime: FileTime::from_unix(md.ctime(), md.ctime_nsec() as u32),
            atime: FileTime::from_unix(md.atime(), md.atime_nsec() as u32),
            mtime: FileTime::from_unix(md.mtime(), md.mtime_nsec() as u32),
            attrib: win_attrib_posix_from_posix_mode(mode),
            mode,
            uid: md.uid(),
            gid: md.gid(),
            dev: md.dev(),
            ino: md.ino(),
            nlink: md.nlink(),
            rdev: md.rdev(),
        }
    }

    /// CFileInfo::Find(path, followLink).
    pub fn find(path: &str, follow_link: bool) -> io::Result<FileInfo> {
        let p = if path.is_empty() { "." } else { path };
        let md = if follow_link { fs::metadata(p)? } else { fs::symlink_metadata(p)? };
        let mut name = get_name_from_path(path).to_string();
        if name.ends_with('/') {
            name.pop();
        }
        Ok(FileInfo::from_metadata(name, &md))
    }

    pub fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }
    pub fn is_posix_link(&self) -> bool {
        self.mode & S_IFMT == S_IFLNK
    }
    /// S_ISCHR || S_ISBLK.
    pub fn is_device(&self) -> bool {
        let t = self.mode & S_IFMT;
        t == S_IFCHR || t == S_IFBLK
    }
    /// major(st_rdev) / minor(st_rdev) of a character / block device.
    pub fn device_numbers(&self) -> Option<(u32, u32)> {
        self.is_device().then(|| (dev_major(self.rdev), dev_minor(self.rdev)))
    }
}

/// major(): <sys/types.h> encoding of `dev_t` (macOS: 8 bit major / 24 bit minor; Linux glibc).
#[cfg(target_os = "macos")]
fn dev_major(d: u64) -> u32 {
    ((d >> 24) & 0xFF) as u32
}
#[cfg(target_os = "macos")]
fn dev_minor(d: u64) -> u32 {
    (d & 0xFF_FFFF) as u32
}
#[cfg(not(target_os = "macos"))]
fn dev_major(d: u64) -> u32 {
    (((d >> 32) & 0xFFFF_F000) | ((d >> 8) & 0xFFF)) as u32
}
#[cfg(not(target_os = "macos"))]
fn dev_minor(d: u64) -> u32 {
    (((d >> 12) & 0xFFFF_FF00) | (d & 0xFF)) as u32
}

/// CUInt32_ToString_Map: owner / group ids with their names.
#[derive(Debug, Default)]
pub struct UInt32ToStringMap {
    pub numbers: Vec<u32>,
    pub strings: Vec<String>,
}

impl UInt32ToStringMap {
    fn add_u32(&mut self, v: u32) {
        if !self.numbers.contains(&v) {
            self.numbers.push(v);
        }
    }
    fn find(&self, v: u32) -> Option<usize> {
        self.numbers.iter().position(|&x| x == v)
    }
}

mod pw {
    use std::ffi::{CStr, c_char};
    unsafe extern "C" {
        fn getpwuid(uid: u32) -> *const *const c_char;
        fn getgrgid(gid: u32) -> *const *const c_char;
    }

    /// Reads the first field (`pw_name` / `gr_name`) of a `struct passwd` / `struct group`.
    fn first_name(p: *const *const c_char) -> String {
        if p.is_null() {
            return String::new();
        }
        // SAFETY: getpwuid / getgrgid return NULL or a pointer to a static struct whose first
        // member is `char *pw_name` / `char *gr_name` (macOS and Linux); the name is a
        // NUL-terminated C string (or NULL).
        unsafe {
            let name = *p;
            if name.is_null() {
                return String::new();
            }
            // ConvertUTF8ToUnicode
            CStr::from_ptr(name).to_string_lossy().into_owned()
        }
    }

    /// getpwuid(uid)->pw_name ("" if unknown).
    pub fn user_name(uid: u32) -> String {
        // SAFETY: plain libc call; the result is read before any other getpw* call.
        first_name(unsafe { getpwuid(uid) })
    }

    /// getgrgid(gid)->gr_name ("" if unknown).
    pub fn group_name(gid: u32) -> String {
        // SAFETY: as above.
        first_name(unsafe { getgrgid(gid) })
    }
}

fn get_name_from_path(path: &str) -> &str {
    let trimmed = path.strip_suffix('/').unwrap_or(path);
    match trimmed.rfind('/') {
        Some(p) => &trimmed[p + 1..],
        None => trimmed,
    }
}

/// FindFile_KeepDots: keeps the names "." and ".." when the path ends with them.
fn find_file_keep_dots(path: &str, follow_link: bool) -> io::Result<FileInfo> {
    let mut fi = FileInfo::find(path, follow_link)?;
    if path.is_empty() {
        return Ok(fi);
    }
    let b = path.as_bytes();
    let mut p = b.len() - 1;
    if b[p] != b'.' {
        return Ok(fi);
    }
    if p != 0 {
        let c = b[p - 1];
        if c != b'/' {
            if c != b'.' {
                return Ok(fi);
            }
            p -= 1;
            if p != 0 && b[p - 1] != b'/' {
                return Ok(fi);
            }
        }
    }
    fi.name = path[p..].to_string();
    Ok(fi)
}

/// CDirItem.
#[derive(Debug, Clone, Default)]
pub struct DirItem {
    pub fi: FileInfo,
    /// Symbolic link target (`-snl`): stored instead of the file data.
    pub reparse_data: Option<Vec<u8>>,
    pub phy_parent: i32,
    pub log_parent: i32,
    /// Index in `DirItems::owner_name_map` (`-snon`).
    pub owner_name_index: Option<usize>,
    /// Index in `DirItems::owner_group_map` (`-snon`).
    pub owner_group_index: Option<usize>,
}

impl DirItem {
    pub fn is_dir(&self) -> bool {
        self.fi.is_dir()
    }
    pub fn name(&self) -> &str {
        &self.fi.name
    }
    pub fn size(&self) -> u64 {
        self.fi.size
    }
}

impl std::ops::Deref for DirItem {
    type Target = FileInfo;
    fn deref(&self) -> &FileInfo {
        &self.fi
    }
}

/// Options of the scan (CDirItems flags).
#[derive(Debug, Clone, Copy, Default)]
pub struct EnumOptions {
    /// `-snl`: store symbolic links as links (don't follow them).
    pub sym_links: bool,
    pub exclude_dir_items: bool,
    pub exclude_file_items: bool,
    /// `-snon`: look up owner / group names (OwnerNameMap / OwnerGroupMap).
    pub store_owner_name: bool,
}

/// CDirItems.
#[derive(Debug, Default)]
pub struct DirItems {
    prefixes: Vec<String>,
    phy_parents: Vec<i32>,
    log_parents: Vec<i32>,
    pub items: Vec<DirItem>,
    pub stat: DirItemsStat,
    pub sym_links: bool,
    pub exclude_dir_items: bool,
    pub exclude_file_items: bool,
    pub store_owner_name: bool,
    pub owner_name_map: UInt32ToStringMap,
    pub owner_group_map: UInt32ToStringMap,
}

impl DirItems {
    pub fn new() -> Self {
        Self::default()
    }

    fn can_include_item(&self, is_dir: bool) -> bool {
        if is_dir { !self.exclude_dir_items } else { !self.exclude_file_items }
    }

    /// Adds an item standing for stdin (`-si`).
    pub fn add_std_in(&mut self) {
        let mut fi = FileInfo { attrib: attrib::ARCHIVE, ..Default::default() };
        let now = FileTime::from_system(std::time::SystemTime::now());
        fi.mtime = now;
        fi.ctime = now;
        fi.atime = now;
        self.items.push(DirItem { fi, reparse_data: None, phy_parent: -1, log_parent: -1, ..Default::default() });
    }

    /// AddDirFileInfo.
    pub fn add_dir_file_info(&mut self, phy_parent: i32, log_parent: i32, fi: FileInfo) {
        if fi.is_dir() {
            self.stat.num_dirs += 1;
        } else {
            self.stat.num_files += 1;
            self.stat.files_size += fi.size;
        }
        self.items.push(DirItem { fi, reparse_data: None, phy_parent, log_parent, ..Default::default() });
    }

    /// AddError.
    pub fn add_error(&mut self, path: &str, e: &io::Error, ui: &dyn DirItemsUi) -> Result<()> {
        self.stat.num_errors += 1;
        ui.scan_error(path, e)
    }

    fn scan_progress(&self, path: &str, ui: &dyn DirItemsUi) -> Result<()> {
        ui.scan_progress(&self.stat, path, true)
    }

    fn get_prefixes_path(&self, parents: &[i32], index: i32, name: &str) -> String {
        let mut parts: Vec<&str> = Vec::new();
        let mut i = index;
        while i >= 0 {
            parts.push(&self.prefixes[i as usize]);
            i = parents[i as usize];
        }
        let mut s = String::with_capacity(parts.iter().map(|p| p.len()).sum::<usize>() + name.len());
        for p in parts.iter().rev() {
            s.push_str(p);
        }
        s.push_str(name);
        s
    }

    /// Physical (file system) path of item `index`.
    pub fn get_phy_path(&self, index: usize) -> String {
        let di = &self.items[index];
        self.get_prefixes_path(&self.phy_parents, di.phy_parent, &di.fi.name)
    }

    /// Logical path (path inside the archive) of item `index`.
    pub fn get_log_path(&self, index: usize) -> String {
        let di = &self.items[index];
        self.get_prefixes_path(&self.log_parents, di.log_parent, &di.fi.name)
    }

    pub fn add_prefix(&mut self, phy_parent: i32, log_parent: i32, prefix: &str) -> i32 {
        self.phy_parents.push(phy_parent);
        self.log_parents.push(log_parent);
        self.prefixes.push(prefix.to_string());
        (self.prefixes.len() - 1) as i32
    }

    pub fn delete_last_prefix(&mut self) {
        self.phy_parents.pop();
        self.log_parents.pop();
        self.prefixes.pop();
    }

    /// EnumerateOneDir: directory entries with file info (follows links unless `sym_links`).
    fn enumerate_one_dir(&mut self, phy_prefix: &str, ui: &dyn DirItemsUi) -> Result<Vec<FileInfo>> {
        let dir = if phy_prefix.is_empty() { "." } else { phy_prefix };
        let rd = match fs::read_dir(dir) {
            Ok(r) => r,
            Err(e) => {
                self.add_error(phy_prefix, &e, ui)?;
                return Ok(Vec::new());
            }
        };
        let mut names = Vec::new();
        for entry in rd {
            match entry {
                Ok(de) => names.push(de.file_name().to_string_lossy().into_owned()),
                Err(e) => {
                    self.add_error(phy_prefix, &e, ui)?;
                    return Ok(Vec::new());
                }
            }
        }
        let mut files = Vec::with_capacity(names.len());
        for (i, name) in names.into_iter().enumerate() {
            let path = format!("{phy_prefix}{name}");
            let md = if self.sym_links { fs::symlink_metadata(&path) } else { fs::metadata(&path) };
            match md {
                Ok(md) => files.push(FileInfo::from_metadata(name, &md)),
                Err(e) => {
                    // a broken link when following links: 7-Zip reports an error
                    self.add_error(&path, &e, ui)?;
                    continue;
                }
            }
            if i & SCAN_PROGRESS_STEP_MASK == SCAN_PROGRESS_STEP_MASK {
                self.scan_progress(phy_prefix, ui)?;
            }
        }
        Ok(files)
    }

    /// EnumerateDir: adds everything under `phy_prefix`.
    fn enumerate_dir(&mut self, phy_parent: i32, log_parent: i32, phy_prefix: &str, ui: &dyn DirItemsUi) -> Result<()> {
        self.scan_progress(phy_prefix, ui)?;
        let files = self.enumerate_one_dir(phy_prefix, ui)?;
        for (i, fi) in files.into_iter().enumerate() {
            let is_dir = fi.is_dir();
            let name = fi.name.clone();
            if self.can_include_item(is_dir) {
                self.add_dir_file_info(phy_parent, log_parent, fi);
            }
            if i & SCAN_PROGRESS_STEP_MASK == SCAN_PROGRESS_STEP_MASK {
                self.scan_progress(phy_prefix, ui)?;
            }
            if is_dir {
                let name2 = format!("{name}/");
                let parent = self.add_prefix(phy_parent, log_parent, &name2);
                self.enumerate_dir(parent, parent, &format!("{phy_prefix}{name2}"), ui)?;
            }
        }
        Ok(())
    }

    /// EnumerateItems2: adds the given paths (and their subtrees); dir prefixes of the paths
    /// are not stored in the logical paths. Used by the GUI drag & drop / "Add" dialog.
    pub fn enumerate_items2(
        &mut self,
        phy_prefix: &str,
        log_prefix: &str,
        file_paths: &[String],
        mut requested_paths: Option<&mut Vec<String>>,
        ui: &dyn DirItemsUi,
    ) -> Result<()> {
        let phy_parent = if phy_prefix.is_empty() { -1 } else { self.add_prefix(-1, -1, phy_prefix) };
        let log_parent = if log_prefix.is_empty() { -1 } else { self.add_prefix(-1, -1, log_prefix) };
        for file_path in file_paths {
            let phy_path = format!("{phy_prefix}{file_path}");
            let fi = match find_file_keep_dots(&phy_path, !self.sym_links) {
                Ok(fi) => fi,
                Err(e) => {
                    self.add_error(&phy_path, &e, ui)?;
                    continue;
                }
            };
            if let Some(r) = requested_paths.as_deref_mut() {
                r.push(phy_path.clone());
            }
            let mut phy_prefix_cur = String::new();
            let mut phy_parent_cur = phy_parent;
            if let Some(d) = file_path.rfind('/') {
                phy_prefix_cur = file_path[..=d].to_string();
                phy_parent_cur = self.add_prefix(phy_parent, log_parent, &phy_prefix_cur);
            }
            let is_dir = fi.is_dir();
            let name = fi.name.clone();
            if self.can_include_item(is_dir) {
                self.add_dir_file_info(phy_parent_cur, log_parent, fi);
                let idx = self.items.len() - 1;
                self.set_link_info(idx, phy_prefix, ui)?;
            }
            if is_dir {
                let name2 = format!("{name}/");
                let parent = self.add_prefix(phy_parent_cur, log_parent, &name2);
                self.enumerate_dir(parent, parent, &format!("{phy_prefix}{phy_prefix_cur}{name2}"), ui)?;
            }
        }
        Ok(())
    }

    /// SetLinkInfo: reads the link target for `-snl`.
    fn set_link_info(&mut self, index: usize, phy_prefix: &str, ui: &dyn DirItemsUi) -> Result<()> {
        if !self.sym_links || !self.items[index].fi.is_posix_link() {
            return Ok(());
        }
        let path = format!("{phy_prefix}{}", self.items[index].fi.name);
        match fs::read_link(&path) {
            Ok(t) => {
                use std::os::unix::ffi::OsStrExt;
                let data = t.as_os_str().as_bytes().to_vec();
                self.stat.files_size -= self.items[index].fi.size;
                self.items[index].reparse_data = Some(data);
                Ok(())
            }
            Err(e) => self.add_error(&path, &e, ui),
        }
    }

    /// EnumerateItems: scans the file system for the censor rules.
    pub fn enumerate_items(
        &mut self,
        censor: &Censor,
        path_mode: CensorPathMode,
        add_path_prefix: &str,
        opts: &EnumOptions,
        ui: &dyn DirItemsUi,
    ) -> Result<()> {
        self.sym_links = opts.sym_links;
        self.exclude_dir_items = opts.exclude_dir_items;
        self.exclude_file_items = opts.exclude_file_items;
        self.store_owner_name = opts.store_owner_name;
        for pair in &censor.pairs {
            let phy_parent = if pair.prefix.is_empty() { -1 } else { self.add_prefix(-1, -1, &pair.prefix) };
            let mut log_parent = -1;
            if path_mode == CensorPathMode::AbsPath {
                log_parent = phy_parent;
            } else if !add_path_prefix.is_empty() {
                log_parent = self.add_prefix(-1, -1, add_path_prefix);
            }
            self.enumerate_dir_items(&[&pair.head], phy_parent, log_parent, &pair.prefix, &[], false, ui)?;
        }
        self.fill_device_sizes();
        Ok(())
    }

    /// FillDeviceSizes: block devices report size 0 in stat; with `-snon` also resolves the
    /// owner / group names (getpwuid / getgrgid once per id).
    fn fill_device_sizes(&mut self) {
        for i in 0..self.items.len() {
            if self.items[i].fi.mode & S_IFMT == S_IFBLK && self.items[i].fi.size == 0 {
                let p = self.get_phy_path(i);
                if let Ok(mut f) = fs::File::open(&p) {
                    use std::io::Seek;
                    if let Ok(sz) = f.seek(io::SeekFrom::End(0)) {
                        self.items[i].fi.size = sz;
                    }
                }
            }
            if self.store_owner_name {
                self.owner_name_map.add_u32(self.items[i].fi.uid);
                self.owner_group_map.add_u32(self.items[i].fi.gid);
            }
        }
        if self.store_owner_name {
            self.owner_name_map.strings = self.owner_name_map.numbers.iter().map(|&u| pw::user_name(u)).collect();
            self.owner_group_map.strings = self.owner_group_map.numbers.iter().map(|&g| pw::group_name(g)).collect();
            for i in 0..self.items.len() {
                let (uid, gid) = (self.items[i].fi.uid, self.items[i].fi.gid);
                self.items[i].owner_name_index = self.owner_name_map.find(uid);
                self.items[i].owner_group_index = self.owner_group_map.find(gid);
            }
        }
    }

    /// kpidUser of item `index` (`-snon`).
    pub fn owner_name(&self, index: usize) -> Option<&str> {
        self.items[index].owner_name_index.map(|i| self.owner_name_map.strings[i].as_str())
    }

    /// kpidGroup of item `index` (`-snon`).
    pub fn owner_group(&self, index: usize) -> Option<&str> {
        self.items[index].owner_group_index.map(|i| self.owner_group_map.strings[i].as_str())
    }

    /// EnumerateDirItems_Spec: adds the folder prefix, enumerates, removes the prefix again if
    /// nothing was added.
    #[allow(clippy::too_many_arguments)]
    fn enumerate_dir_items_spec(
        &mut self,
        chain: &[&CensorNode],
        phy_parent: i32,
        log_parent: i32,
        cur_folder_name: &str,
        phy_prefix: &str,
        add_parts: &[String],
        enter_to_sub_folders: bool,
        ui: &dyn DirItemsUi,
    ) -> Result<()> {
        let name2 = format!("{cur_folder_name}/");
        let parent = self.add_prefix(phy_parent, log_parent, &name2);
        let num_items = self.items.len();
        let res = self.enumerate_dir_items(chain, parent, parent, &format!("{phy_prefix}{name2}"), add_parts, enter_to_sub_folders, ui);
        if num_items == self.items.len() {
            self.delete_last_prefix();
        }
        res
    }

    /// EnumerateForItem.
    #[allow(clippy::too_many_arguments)]
    fn enumerate_for_item(
        &mut self,
        fi: FileInfo,
        chain: &[&CensorNode],
        phy_parent: i32,
        log_parent: i32,
        phy_prefix: &str,
        add_parts: &[String],
        mut enter_to_sub_folders: bool,
        ui: &dyn DirItemsUi,
    ) -> Result<()> {
        let cur_node = *chain.last().unwrap();
        let name = fi.name.clone();
        let mut new_parts: Vec<String> = add_parts.to_vec();
        new_parts.push(name.clone());
        let is_dir = fi.is_dir();
        let is_link = fi.is_posix_link();
        if check_path_to_root(chain, false, &new_parts, !is_dir) {
            return Ok(());
        }
        let mut dir_item_index = None;
        if check_path_to_root(chain, true, &new_parts, !is_dir) {
            if self.can_include_item(is_dir) {
                dir_item_index = Some(self.items.len());
                self.add_dir_file_info(phy_parent, log_parent, fi);
            }
            if is_dir {
                enter_to_sub_folders = true;
            }
        }
        if let Some(idx) = dir_item_index {
            self.set_link_info(idx, phy_prefix, ui)?;
            if self.items[idx].reparse_data.is_some() {
                return Ok(());
            }
        }
        if !is_link && !is_dir {
            return Ok(());
        }
        let mut next: Option<usize> = None;
        if add_parts.is_empty()
            && let Some(index) = cur_node.find_sub_node(&name)
        {
            next = Some(index);
            new_parts.clear();
        }
        let mut chain2: Vec<&CensorNode> = chain.to_vec();
        match next {
            Some(i) => chain2.push(&cur_node.sub_nodes[i]),
            None => {
                if !enter_to_sub_folders {
                    return Ok(());
                }
                if is_link {
                    return Ok(()); // we don't follow posix link
                }
            }
        }
        if !is_dir {
            // a posix link (not followed) that matched a sub node: nothing to enter
            return Ok(());
        }
        self.enumerate_dir_items_spec(&chain2, phy_parent, log_parent, &name, phy_prefix, &new_parts, enter_to_sub_folders, ui)
    }

    /// EnumerateDirItems.
    #[allow(clippy::too_many_arguments)]
    fn enumerate_dir_items(
        &mut self,
        chain: &[&CensorNode],
        phy_parent: i32,
        log_parent: i32,
        phy_prefix: &str,
        add_parts: &[String],
        mut enter_to_sub_folders: bool,
        ui: &dyn DirItemsUi,
    ) -> Result<()> {
        let cur_node = *chain.last().unwrap();
        if !enter_to_sub_folders && cur_node.need_check_sub_dirs() {
            enter_to_sub_folders = true;
        }
        self.scan_progress(phy_prefix, ui)?;

        if add_parts.is_empty() && !enter_to_sub_folders && can_use_fs_direct(cur_node) {
            let mut need_enter: Vec<bool> = Vec::new();
            for item in &cur_node.include_items {
                let name = &item.path_parts[0];
                let mut full_path = format!("{phy_prefix}{name}");
                if phy_prefix.is_empty() && !item.for_file && name.is_empty() {
                    full_path = "/".into();
                }
                let fi = match find_file_keep_dots(&full_path, !self.sym_links) {
                    Ok(fi) => fi,
                    Err(e) => {
                        self.add_error(&full_path, &e, ui)?;
                        continue;
                    }
                };
                let is_dir = fi.is_dir();
                if if is_dir { !item.for_dir } else { !item.for_file } {
                    let e = io::Error::from_raw_os_error(if is_dir { 21 } else { 20 });
                    self.add_error(&full_path, &e, ui)?;
                    continue;
                }
                if check_path_to_root(chain, false, std::slice::from_ref(&fi.name), !is_dir) {
                    continue;
                }
                let is_link = fi.is_posix_link();
                let fi_name = fi.name.clone();
                if self.can_include_item(is_dir) {
                    self.add_dir_file_info(phy_parent, log_parent, fi);
                    let idx = self.items.len() - 1;
                    self.set_link_info(idx, phy_prefix, ui)?;
                    if self.items[idx].reparse_data.is_some() {
                        continue;
                    }
                }
                if !is_link && !is_dir {
                    continue;
                }
                let mut new_parts = Vec::new();
                let mut chain2: Vec<&CensorNode> = chain.to_vec();
                match cur_node.find_sub_node(name) {
                    Some(index) => {
                        while need_enter.len() <= index {
                            need_enter.push(true);
                        }
                        need_enter[index] = false;
                        chain2.push(&cur_node.sub_nodes[index]);
                    }
                    None => {
                        if is_link {
                            continue;
                        }
                        new_parts.push(name.clone());
                    }
                }
                if !is_dir {
                    continue;
                }
                self.enumerate_dir_items_spec(&chain2, phy_parent, log_parent, &fi_name, phy_prefix, &new_parts, true, ui)?;
            }

            for (i, next_node) in cur_node.sub_nodes.iter().enumerate() {
                if i < need_enter.len() && !need_enter[i] {
                    continue;
                }
                let mut full_path = format!("{phy_prefix}{}", next_node.name);
                if next_node.name.is_empty() && phy_prefix.is_empty() {
                    full_path = "/".into();
                }
                let fi_name;
                if phy_prefix.is_empty() && next_node.name.is_empty() {
                    fi_name = String::new();
                } else {
                    match find_file_keep_dots(&full_path, !self.sym_links) {
                        Ok(fi) => {
                            if !fi.is_dir() {
                                let e = io::Error::from_raw_os_error(20);
                                self.add_error(&full_path, &e, ui)?;
                                continue;
                            }
                            fi_name = fi.name;
                        }
                        Err(e) => {
                            if !next_node.are_there_include_items() {
                                continue;
                            }
                            self.add_error(&full_path, &e, ui)?;
                            continue;
                        }
                    }
                }
                let mut chain2: Vec<&CensorNode> = chain.to_vec();
                chain2.push(next_node);
                self.enumerate_dir_items_spec(&chain2, phy_parent, log_parent, &fi_name, phy_prefix, &[], false, ui)?;
            }
            return Ok(());
        }

        let files = self.enumerate_one_dir(phy_prefix, ui)?;
        for (i, fi) in files.into_iter().enumerate() {
            self.enumerate_for_item(fi, chain, phy_parent, log_parent, phy_prefix, add_parts, enter_to_sub_folders, ui)?;
            if i & SCAN_PROGRESS_STEP_MASK == SCAN_PROGRESS_STEP_MASK {
                self.scan_progress(phy_prefix, ui)?;
            }
        }
        Ok(())
    }
}

/// CanUseFsDirect.
fn can_use_fs_direct(node: &CensorNode) -> bool {
    node.include_items.iter().all(|item| !item.recursive && item.path_parts.len() == 1 && !does_name_contain_wildcard(&item.path_parts[0]))
}

/// SortFileNames (SortUtils.cpp): indices sorted by CompareFileNames.
pub fn sort_file_names(strings: &[String]) -> Vec<usize> {
    let mut idx: Vec<usize> = (0..strings.len()).collect();
    idx.sort_by(|&a, &b| compare_file_names(&strings[a], &strings[b]));
    idx
}

/// EnumerateDirItemsAndSort (`-ai` / `-ax` archive lists). Returns (paths, full paths).
pub fn enumerate_dir_items_and_sort(
    censor: &Censor,
    path_mode: CensorPathMode,
    add_path_prefix: &str,
    ui: &dyn DirItemsUi,
) -> std::result::Result<(Vec<String>, Vec<String>, DirItemsStat), SzError> {
    let mut paths = Vec::new();
    let st;
    {
        let mut di = DirItems::new();
        let res = di.enumerate_items(censor, path_mode, add_path_prefix, &EnumOptions::default(), ui);
        st = di.stat;
        res?;
        for i in 0..di.items.len() {
            if !di.items[i].is_dir() {
                paths.push(di.get_phy_path(i));
            }
        }
    }
    if paths.is_empty() {
        return Err(SzError::Other("Cannot find archive".into()));
    }
    let full: Vec<String> =
        paths.iter().map(|p| std::path::absolute(p).map(|x| x.to_string_lossy().into_owned()).unwrap_or_else(|_| p.clone())).collect();
    let idx = sort_file_names(&full);
    let mut sp = Vec::with_capacity(idx.len());
    let mut sf: Vec<String> = Vec::with_capacity(idx.len());
    for (k, &i) in idx.iter().enumerate() {
        sp.push(paths[i].clone());
        sf.push(full[i].clone());
        if k > 0 && compare_file_names(&sf[k], &sf[k - 1]) == std::cmp::Ordering::Equal {
            return Err(SzError::Other(format!("Duplicate archive path:\n{}", sf[k])));
        }
    }
    Ok((sp, sf, st))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::SilentUi;
    use crate::wildcard::CensorPathProps;

    fn scan(root: &std::path::Path, pats: &[(&str, bool, bool)], sym_links: bool) -> Vec<String> {
        let mut c = Censor::default();
        for (p, include, rec) in pats {
            let props = CensorPathProps { recursive: *rec, ..Default::default() };
            c.add_pre_item(*include, p, props);
        }
        c.add_paths_to_censor(CensorPathMode::RelatPath).unwrap();
        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(root).unwrap();
        let mut di = DirItems::new();
        let r = di.enumerate_items(&c, CensorPathMode::RelatPath, "", &EnumOptions { sym_links, ..Default::default() }, &SilentUi);
        std::env::set_current_dir(prev).unwrap();
        r.unwrap();
        let mut v: Vec<String> = (0..di.items.len()).map(|i| di.get_log_path(i)).collect();
        v.sort();
        v
    }

    #[test]
    fn scan_tree() {
        let _g = crate::test_lock();
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        fs::create_dir_all(r.join("src/sub")).unwrap();
        fs::write(r.join("src/a.txt"), b"a").unwrap();
        fs::write(r.join("src/sub/b.bin"), b"b").unwrap();
        fs::write(r.join("top.bin"), b"c").unwrap();
        assert_eq!(scan(r, &[("src", true, false)], false), vec!["src", "src/a.txt", "src/sub", "src/sub/b.bin"]);
        assert_eq!(scan(r, &[("*.bin", true, true)], false), vec!["src/sub/b.bin", "top.bin"]);
        assert_eq!(scan(r, &[("*.bin", true, false)], false), vec!["top.bin"]);
        assert_eq!(scan(r, &[("src", true, false), ("*.bin", false, false)], false), vec!["src", "src/a.txt", "src/sub", "src/sub/b.bin"]);
        assert_eq!(scan(r, &[("src", true, false), ("*.bin", false, true)], false), vec!["src", "src/a.txt", "src/sub"]);
        std::os::unix::fs::symlink("a.txt", r.join("src/link")).unwrap();
        let v = scan(r, &[("src", true, false)], true);
        assert!(v.contains(&"src/link".to_string()));
    }
}
