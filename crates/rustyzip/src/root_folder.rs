//! Root folders. Port of 7z2606-src/CPP/7zip/UI/FileManager/RootFolder.cpp (CRootFolder:
//! "Computer", "Documents") and FSDrives.cpp (CFSDrives: the drives list with Total Size,
//! Free Space, Type, Label, File System, Cluster Size). On macOS the "drives" are `/` and the
//! volumes mounted under `/Volumes`.

use std::path::{Path, PathBuf};

use sz_core::{PropId, PropValue, Result, SzError};

use crate::folder::{Folder, FolderKind, FolderOps};
use crate::fs_folder::FsFolder;

/// IDS_COMPUTER.
pub const COMPUTER_NAME: &str = "Computer";
/// IDS_DOCUMENTS.
pub const DOCUMENTS_NAME: &str = "Documents";

#[derive(Debug, Clone, Default)]
struct DriveInfo {
    name: String,
    path: PathBuf,
    total: Option<u64>,
    free: Option<u64>,
    drive_type: String,
    label: String,
    fs_type: String,
    cluster: Option<u64>,
}

/// statfs() for one mount point.
fn statfs_info(path: &Path) -> Option<(u64, u64, String, u64, bool)> {
    use std::ffi::CString;
    let c = CString::new(path.to_string_lossy().as_bytes()).ok()?;
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c` is a valid NUL-terminated path and `st` a writable statfs struct.
    let r = unsafe { libc::statfs(c.as_ptr(), &mut st) };
    if r != 0 {
        return None;
    }
    let bsize = st.f_bsize as u64;
    let total = st.f_blocks as u64 * bsize;
    let free = st.f_bavail as u64 * bsize;
    #[cfg(target_os = "macos")]
    let fstype = {
        // SAFETY: f_fstypename is a NUL-terminated C char array.
        let bytes: Vec<u8> = st.f_fstypename.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
        String::from_utf8_lossy(&bytes).into_owned()
    };
    #[cfg(not(target_os = "macos"))]
    let fstype = String::new();
    #[cfg(target_os = "macos")]
    let local = (st.f_flags as u64 & libc::MNT_LOCAL as u64) != 0;
    #[cfg(not(target_os = "macos"))]
    let local = true;
    Some((total, free, fstype, bsize, local))
}

fn drive_type(fstype: &str, local: bool, is_root: bool) -> &'static str {
    // FSDrives.cpp kDriveTypes
    if !local {
        return "Remote";
    }
    match fstype {
        "cd9660" | "udf" | "cddafs" => "CD-ROM",
        "msdos" | "exfat" if !is_root => "Removable",
        _ => "Fixed",
    }
}

fn list_drives() -> Vec<DriveInfo> {
    let mut out = Vec::new();
    let mut mounts = vec![(String::from("/"), PathBuf::from("/"))];
    if let Ok(rd) = std::fs::read_dir("/Volumes") {
        let mut v: Vec<(String, PathBuf)> = rd
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                // Skip the symlink pointing back to "/" (the boot volume).
                if let Ok(t) = std::fs::read_link(&p) {
                    if t == Path::new("/") {
                        return None;
                    }
                }
                if !p.is_dir() {
                    return None;
                }
                Some((e.file_name().to_string_lossy().into_owned(), p))
            })
            .collect();
        v.sort_by(|a, b| crate::format::compare_file_names(&a.0, &b.0));
        mounts.extend(v);
    }
    let boot_label = std::fs::read_dir("/Volumes")
        .ok()
        .and_then(|rd| {
            rd.flatten().find_map(|e| {
                let p = e.path();
                match std::fs::read_link(&p) {
                    Ok(t) if t == Path::new("/") => Some(e.file_name().to_string_lossy().into_owned()),
                    _ => None,
                }
            })
        })
        .unwrap_or_default();
    for (name, path) in mounts {
        let is_root = path == Path::new("/");
        let mut d = DriveInfo {
            label: if is_root { boot_label.clone() } else { name.clone() },
            name,
            path: path.clone(),
            ..Default::default()
        };
        if let Some((total, free, fstype, bsize, local)) = statfs_info(&path) {
            d.total = Some(total);
            d.free = Some(free);
            d.drive_type = drive_type(&fstype, local, is_root).to_string();
            d.fs_type = fstype.to_uppercase();
            d.cluster = Some(bsize);
        }
        out.push(d);
    }
    out
}

/// "Computer": list of mounted volumes (CFSDrives).
pub struct ComputerFolder {
    drives: Vec<DriveInfo>,
}

impl ComputerFolder {
    pub fn new() -> ComputerFolder {
        ComputerFolder { drives: Vec::new() }
    }
}

impl Default for ComputerFolder {
    fn default() -> Self {
        Self::new()
    }
}

const DRIVE_PROPS: [PropId; 7] = [
    PropId::Name,
    PropId::TotalSize,
    PropId::FreeSpace,
    PropId::Type,
    PropId::VolumeName,
    PropId::FileSystem,
    PropId::ClusterSize,
];

impl Folder for ComputerFolder {
    fn load_items(&mut self) -> Result<()> {
        self.drives = list_drives();
        Ok(())
    }
    fn num_items(&self) -> usize {
        self.drives.len()
    }
    fn item_name(&self, index: usize) -> &str {
        &self.drives[index].name
    }
    fn item_prop(&self, index: usize, prop: PropId) -> PropValue {
        let d = &self.drives[index];
        match prop {
            PropId::Name => PropValue::Str(d.name.clone()),
            PropId::IsDir => PropValue::Bool(true),
            PropId::TotalSize => d.total.into(),
            PropId::FreeSpace => d.free.into(),
            PropId::Type => PropValue::Str(d.drive_type.clone()),
            PropId::VolumeName => PropValue::Str(d.label.clone()),
            PropId::FileSystem => PropValue::Str(d.fs_type.clone()),
            PropId::ClusterSize => d.cluster.into(),
            _ => PropValue::Empty,
        }
    }
    fn item_prop_ids(&self) -> Vec<PropId> {
        DRIVE_PROPS.to_vec()
    }
    fn is_dir(&self, _index: usize) -> bool {
        true
    }
    fn item_size(&self, index: usize) -> Option<u64> {
        self.drives[index].total
    }
    fn bind_to_folder(&self, index: usize) -> Result<Box<dyn Folder>> {
        Ok(Box::new(FsFolder::open(self.drives[index].path.clone())?))
    }
    fn bind_to_parent(&self) -> Option<Box<dyn Folder>> {
        let mut r = RootFolder::new();
        let _ = r.load_items();
        Some(Box::new(r))
    }
    fn path(&self) -> String {
        format!("{COMPUTER_NAME}/")
    }
    fn kind(&self) -> FolderKind {
        FolderKind::Computer
    }
    fn item_fs_path(&self, index: usize) -> Option<PathBuf> {
        Some(self.drives[index].path.clone())
    }
    fn operations(&self) -> FolderOps {
        FolderOps { copy_to: true, ..FolderOps::NONE }
    }
}

/// The top root (CRootFolder): "Computer" and "Documents".
pub struct RootFolder {
    names: Vec<&'static str>,
}

impl RootFolder {
    pub fn new() -> RootFolder {
        RootFolder { names: vec![COMPUTER_NAME, DOCUMENTS_NAME] }
    }
}

impl Default for RootFolder {
    fn default() -> Self {
        Self::new()
    }
}

/// Path of the user's Documents folder.
pub fn documents_dir() -> PathBuf {
    dirs::document_dir().or_else(dirs::home_dir).unwrap_or_else(|| PathBuf::from("/"))
}

impl Folder for RootFolder {
    fn load_items(&mut self) -> Result<()> {
        Ok(())
    }
    fn num_items(&self) -> usize {
        self.names.len()
    }
    fn item_name(&self, index: usize) -> &str {
        self.names[index]
    }
    fn item_prop(&self, index: usize, prop: PropId) -> PropValue {
        match prop {
            PropId::Name => PropValue::Str(self.names[index].to_string()),
            PropId::IsDir => PropValue::Bool(true),
            _ => PropValue::Empty,
        }
    }
    fn item_prop_ids(&self) -> Vec<PropId> {
        vec![PropId::Name]
    }
    fn is_dir(&self, _index: usize) -> bool {
        true
    }
    fn bind_to_folder(&self, index: usize) -> Result<Box<dyn Folder>> {
        match self.names[index] {
            COMPUTER_NAME => {
                let mut c = ComputerFolder::new();
                c.load_items()?;
                Ok(Box::new(c))
            }
            DOCUMENTS_NAME => Ok(Box::new(FsFolder::open(documents_dir())?)),
            _ => Err(SzError::InvalidArg("unknown root item".into())),
        }
    }
    fn bind_to_parent(&self) -> Option<Box<dyn Folder>> {
        None
    }
    fn path(&self) -> String {
        String::new()
    }
    fn kind(&self) -> FolderKind {
        FolderKind::Other
    }
    fn type_id(&self) -> String {
        "RootFolder".into()
    }
    fn item_fs_path(&self, index: usize) -> Option<PathBuf> {
        match self.names[index] {
            DOCUMENTS_NAME => Some(documents_dir()),
            _ => None,
        }
    }
    fn operations(&self) -> FolderOps {
        FolderOps::NONE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn computer_lists_root() {
        let mut c = ComputerFolder::new();
        c.load_items().unwrap();
        assert!(c.num_items() >= 1);
        assert_eq!(c.item_name(0), "/");
        assert!(c.item_prop(0, PropId::TotalSize).as_u64().unwrap() > 0);
        let r = RootFolder::new();
        assert_eq!(r.num_items(), 2);
        assert_eq!(r.path(), "");
    }
}
