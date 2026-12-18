//! Folder abstraction of the file manager. Port of 7z2606-src/CPP/7zip/UI/FileManager/IFolder.h
//! (IFolderFolder, IFolderOperations, IFolderGetSystemIconIndex, IFolderArchiveProperties,
//! IFolderSetFlatMode...) and the archive opening hook of FileFolderPluginOpen.cpp.

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};

use sz_core::{PropId, PropValue, Result, SzError};

use crate::ops::{OpUi, OverwriteMode};

/// What a folder supports (IFolderOperations + the FM's checks like IsThereReadOnlyFolder).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FolderOps {
    /// Items can be copied out of this folder (Copy To / Extract).
    pub copy_to: bool,
    /// Items can be moved out of this folder.
    pub move_to: bool,
    /// Files can be copied / moved into this folder (CopyFrom).
    pub copy_from: bool,
    pub delete: bool,
    pub rename: bool,
    pub create_folder: bool,
    pub create_file: bool,
    pub set_comment: bool,
}

impl FolderOps {
    pub const ALL: FolderOps = FolderOps {
        copy_to: true,
        move_to: true,
        copy_from: true,
        delete: true,
        rename: true,
        create_folder: true,
        create_file: true,
        set_comment: false,
    };
    pub const NONE: FolderOps = FolderOps {
        copy_to: false,
        move_to: false,
        copy_from: false,
        delete: false,
        rename: false,
        create_folder: false,
        create_file: false,
        set_comment: false,
    };
    /// IsThereReadOnlyFolder() == false.
    pub fn is_writable(&self) -> bool {
        self.delete || self.rename || self.create_folder
    }
}

/// Kind of folder (used for the column settings key and FM behaviour).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderKind {
    /// Real file system folder (CFSFolder).
    FileSystem,
    /// "Computer": the drives root (CFSDrives / CRootFolder).
    Computer,
    /// Folder inside an archive (CAgentFolder).
    Archive,
    /// Anything else.
    Other,
}

/// Options for [`Folder::copy_to`] (CCopyToOptions in IFolder.h / PanelCopy.cpp).
#[derive(Debug, Clone, Default)]
pub struct CopyOptions {
    pub is_move: bool,
    /// Test archive items (no output written).
    pub test_mode: bool,
    /// Password known for the archive (from opening).
    pub password: Option<String>,
    pub overwrite: OverwriteMode,
    /// Copy only the item names (no paths) - Extract with "No pathnames".
    pub no_paths: bool,
}

/// A long-running folder operation, executed on a worker thread with a progress UI.
pub type FolderJob = Box<dyn FnOnce(Arc<dyn OpUi>) -> Result<()> + Send>;

/// A folder that can be handed over from a worker thread.
pub type SendFolder = Box<dyn Folder + Send>;

/// Opens an archive on a worker thread ("Opening..." progress, FileFolderPluginOpen.cpp
/// CThreadArchiveOpen). `Err(SzError::NotArchive)` = not an archive: the FM opens the file
/// outside.
pub type OpenJob = Box<dyn FnOnce(Arc<dyn OpUi>) -> Result<SendFolder> + Send>;

/// `kpidUserDefined`: base of the handler-defined property ids.
pub const USER_PROP_BASE: u32 = 0x10000;

/// A column of a folder: a standard property or a handler-defined one
/// (`kpidUserDefined + n`, named by the folder).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ColKey {
    Std(PropId),
    User(u32),
}

impl ColKey {
    /// Id stored in the column settings (PROPID).
    pub fn to_u32(self) -> u32 {
        match self {
            ColKey::Std(p) => p as u32,
            ColKey::User(n) => USER_PROP_BASE + n,
        }
    }
    pub fn from_u32(v: u32) -> Option<ColKey> {
        if v >= USER_PROP_BASE { Some(ColKey::User(v - USER_PROP_BASE)) } else { PropId::from_u32(v).map(ColKey::Std) }
    }
    pub fn std(self) -> Option<PropId> {
        match self {
            ColKey::Std(p) => Some(p),
            ColKey::User(_) => None,
        }
    }
}

impl From<PropId> for ColKey {
    fn from(p: PropId) -> ColKey {
        ColKey::Std(p)
    }
}

impl PartialEq<PropId> for ColKey {
    fn eq(&self, other: &PropId) -> bool {
        *self == ColKey::Std(*other)
    }
}

/// Archive-specific queries (IFolderArchiveProperties / IArchiveFolder).
pub trait ArchiveFolder {
    /// Path of the archive file on disk.
    fn archive_path(&self) -> PathBuf;
    /// Format name ("zip", "7z", ...).
    fn archive_type(&self) -> String;
    /// Archive-level properties (shown by Properties at the archive root).
    fn archive_props(&self) -> Vec<(PropId, PropValue)>;
    /// Tests the given items (None = whole archive).
    fn test(&self, indices: Option<&[usize]>) -> Result<FolderJob>;
    /// Password used to open the archive, if any.
    fn password(&self) -> Option<String> {
        None
    }
    /// Handler-specific archive properties (kpidUserDefined), as (name, text).
    fn archive_extra_props(&self) -> Vec<(String, String)> {
        Vec::new()
    }
    /// Archive properties as (name, text) rows in the handler's order (GetArchivePropertyInfo),
    /// handler-defined ones interleaved.
    fn archive_props_text(&self) -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> = self
            .archive_props()
            .into_iter()
            .filter(|(_, val)| !val.is_empty())
            .map(|(p, val)| (p.name().to_string(), crate::format::prop_to_full_string(p, &val)))
            .collect();
        v.extend(self.archive_extra_props());
        v
    }
}

/// One folder of the file manager (IFolderFolder + IFolderOperations).
pub trait Folder {
    /// (Re)reads the item list.
    fn load_items(&mut self) -> Result<()>;
    fn num_items(&self) -> usize;
    fn item_name(&self, index: usize) -> &str;
    fn item_prop(&self, index: usize, prop: PropId) -> PropValue;
    /// Columns provided by this folder (IFolderFolder::GetPropertyInfo), first is Name.
    fn item_prop_ids(&self) -> Vec<PropId>;
    /// All columns in the folder's order, including handler-defined ones.
    fn columns(&self) -> Vec<ColKey> {
        self.item_prop_ids().into_iter().map(ColKey::Std).collect()
    }
    /// Display name of the handler-defined column `n`.
    fn user_column_name(&self, _n: u32) -> String {
        String::new()
    }
    /// Value of the handler-defined column `n` for an item.
    fn item_user_prop(&self, _index: usize, _n: u32) -> PropValue {
        PropValue::Empty
    }
    fn is_dir(&self, index: usize) -> bool;
    /// Size used for the status bar (GetItemSize). Default: the Size property.
    fn item_size(&self, index: usize) -> Option<u64> {
        self.item_prop(index, PropId::Size).as_u64()
    }
    fn bind_to_folder(&self, index: usize) -> Result<Box<dyn Folder>>;
    /// Parent folder; `None` at the root of an archive (the panel then returns to the folder
    /// that contains the archive) or at the Computer root.
    fn bind_to_parent(&self) -> Option<Box<dyn Folder>>;
    /// Display path shown in the address bar. File-system folders end with '/'.
    fn path(&self) -> String;
    fn kind(&self) -> FolderKind;
    /// Key used to store column settings per folder type (like 7-Zip's GetFolderTypeID).
    fn type_id(&self) -> String {
        match self.kind() {
            FolderKind::FileSystem => "FSFolder".into(),
            FolderKind::Computer => "FSDrives".into(),
            FolderKind::Archive => format!("7-Zip.{}", self.as_archive().map(|a| a.archive_type()).unwrap_or_default()),
            FolderKind::Other => "Other".into(),
        }
    }
    /// Real directory of a file-system folder.
    fn fs_path(&self) -> Option<PathBuf> {
        None
    }
    /// Real path of an item if it is a file-system item.
    fn item_fs_path(&self, _index: usize) -> Option<PathBuf> {
        None
    }
    fn operations(&self) -> FolderOps;

    /// Copies / extracts items to `dest_dir`.
    fn copy_to(&self, _indices: &[usize], _dest_dir: &Path, _opts: CopyOptions) -> Result<FolderJob> {
        Err(SzError::Unsupported("Operation is not supported.".into()))
    }
    /// Copies / moves files from disk into this folder (IFolderOperations::CopyFrom).
    fn copy_from(&self, _sources: &[PathBuf], _is_move: bool) -> Result<FolderJob> {
        Err(SzError::Unsupported("Operation is not supported.".into()))
    }
    fn delete(&self, _indices: &[usize], _to_trash: bool) -> Result<FolderJob> {
        Err(SzError::Unsupported("Operation is not supported.".into()))
    }
    fn rename(&mut self, _index: usize, _new_name: &str) -> Result<()> {
        Err(SzError::Unsupported("Operation is not supported.".into()))
    }
    fn create_folder(&mut self, _name: &str) -> Result<()> {
        Err(SzError::Unsupported("Operation is not supported.".into()))
    }
    fn create_file(&mut self, _name: &str) -> Result<()> {
        Err(SzError::Unsupported("Operation is not supported.".into()))
    }
    fn set_comment(&mut self, _index: usize, _comment: &str) -> Result<()> {
        Err(SzError::Unsupported("Operation is not supported.".into()))
    }
    /// "Open Inside": opens an item as an archive folder. `None` = not an archive / not possible.
    fn open_inside(&self, _index: usize) -> Option<Result<Box<dyn Folder>>> {
        None
    }
    /// "Open Inside" on a worker thread with progress. `None` = not possible (the FM then uses
    /// [`Folder::open_inside`]).
    fn open_inside_job(&self, _index: usize) -> Option<OpenJob> {
        None
    }
    /// Rename run as a progress operation (archives are rewritten). `None` = use
    /// [`Folder::rename`].
    fn rename_job(&self, _index: usize, _new_name: &str) -> Option<Result<FolderJob>> {
        None
    }
    /// Create Folder run as a progress operation. `None` = use [`Folder::create_folder`].
    fn create_folder_job(&self, _name: &str) -> Option<Result<FolderJob>> {
        None
    }
    /// IFolderSetFlatMode::SetFlatMode: list the items of all sub folders with a "Folder"
    /// (kpidPrefix) column. Returns true if the mode changed (the caller reloads the items).
    fn set_flat_mode(&mut self, _flat: bool) -> bool {
        false
    }
    /// Relative folder of an item in flat mode ("a/b/"), "" otherwise.
    fn item_prefix(&self, _index: usize) -> String {
        String::new()
    }
    /// IFolderAltStreams::AreAltStreamsSupported (`None` = the folder itself).
    fn alt_streams_supported(&self, _index: Option<usize>) -> bool {
        false
    }
    /// IFolderAltStreams::BindToAltStreams (`None` = the folder itself).
    fn bind_to_alt_streams(&self, _index: Option<usize>) -> Option<Box<dyn Folder>> {
        None
    }
    /// Archive hook.
    fn as_archive(&self) -> Option<&dyn ArchiveFolder> {
        None
    }
    /// Handler-specific item properties (kpidUserDefined) for the Properties dialog.
    fn item_extra_props(&self, _index: usize) -> Vec<(String, String)> {
        Vec::new()
    }
    /// Extra properties of the folder itself for the Properties dialog.
    fn folder_props(&self) -> Vec<(String, String)> {
        Vec::new()
    }
    /// Computes the full size of a directory item (folders / files counts) for the status bar
    /// (IFolderGetItemFullSize). Returns a closure that can run on a worker thread.
    fn dir_size_job(&self, _index: usize) -> Option<Box<dyn FnOnce() -> DirStat + Send>> {
        None
    }
}

/// Result of a recursive directory scan.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DirStat {
    pub size: u64,
    pub num_dirs: u64,
    pub num_files: u64,
}

/// Opens archives as folders. Implemented by the archive engine glue and registered with
/// [`set_archive_opener`].
pub trait ArchiveOpener: Send + Sync {
    /// `None` = the file is not an archive this opener handles; the FM then opens it outside.
    fn try_open(&self, path: &Path) -> Option<Result<Box<dyn Folder>>>;
    /// The same open, run on a worker thread with progress. `None` = not a file this opener
    /// handles.
    fn open_job(&self, _path: &Path) -> Option<OpenJob> {
        None
    }
}

static OPENER: OnceLock<RwLock<Option<Arc<dyn ArchiveOpener>>>> = OnceLock::new();

fn opener_cell() -> &'static RwLock<Option<Arc<dyn ArchiveOpener>>> {
    OPENER.get_or_init(|| RwLock::new(None))
}

/// Registers the archive opener.
pub fn set_archive_opener(opener: Arc<dyn ArchiveOpener>) {
    *opener_cell().write().unwrap_or_else(|e| e.into_inner()) = Some(opener);
}

/// The registered opener, if any.
pub fn archive_opener() -> Option<Arc<dyn ArchiveOpener>> {
    opener_cell().read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Asks the opener to open `path` as an archive.
pub fn try_open_archive(path: &Path) -> Option<Result<Box<dyn Folder>>> {
    archive_opener()?.try_open(path)
}

/// Asks the opener for a worker-thread open of `path`.
pub fn archive_open_job(path: &Path) -> Option<OpenJob> {
    archive_opener()?.open_job(path)
}
