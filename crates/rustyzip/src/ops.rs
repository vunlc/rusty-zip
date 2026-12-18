//! Operation interfaces between the GUI and the archive engine.
//! Port of the option sets of 7z2606-src/CPP/7zip/UI/GUI/CompressDialog.h (NCompressDialog::CInfo),
//! UI/GUI/ExtractDialog.h, UI/Common/ExtractMode.h (NPathMode / NOverwriteMode),
//! UI/Common/Update.h (NUpdateArchive), and the progress / overwrite / password callback
//! contracts of UI/FileManager/ProgressDialog2.h, OverwriteDialog.h, PasswordDialog.h.

use std::path::PathBuf;
use std::sync::{Arc, OnceLock, RwLock};

use serde::{Deserialize, Serialize};
use sz_core::FileTime;

/// NCompressDialog::NUpdateMode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum UpdateMode {
    /// "Add and replace files"
    #[default]
    Add,
    /// "Update and add files"
    Update,
    /// "Freshen existing files"
    Fresh,
    /// "Synchronize files"
    Sync,
}

/// NWildcard::ECensorPathMode as offered by the Add dialog ("Path mode").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum CompressPathMode {
    /// "Relative pathnames"
    #[default]
    Relative,
    /// "Full pathnames"
    Full,
    /// "Absolute pathnames"
    Absolute,
}

/// NExtract::NPathMode as offered by the Extract dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ExtractPathMode {
    /// "Full pathnames"
    #[default]
    Full,
    /// "No pathnames"
    No,
    /// "Absolute pathnames"
    Absolute,
}

/// NExtract::NOverwriteMode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum OverwriteMode {
    /// "Ask before overwrite"
    #[default]
    Ask,
    /// "Overwrite without prompt"
    Overwrite,
    /// "Skip existing files"
    Skip,
    /// "Auto rename"
    RenameNew,
    /// "Auto rename existing files"
    RenameExisting,
}

/// Answer of the "Confirm File Replace" dialog (NOverwriteDialog::NResult).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverwriteAnswer {
    Yes,
    YesToAll,
    No,
    NoToAll,
    AutoRename,
    Cancel,
}

/// Encryption method offered by the Add dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum EncryptionMethod {
    /// Format default (7z: AES-256, zip: ZipCrypto).
    #[default]
    Default,
    ZipCrypto,
    Aes256,
}

/// Options of the "Options" sub-dialog of Add to Archive (CompressOptionsDialog.rc).
/// `None` = the checkbox ":" is not set (use the format default).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct CompressNtOptions {
    pub store_symlinks: bool,
    pub store_hardlinks: bool,
    /// Disabled on macOS (no alternate data streams).
    pub alt_streams: bool,
    /// Disabled on macOS (no NT security descriptors).
    pub nt_security: bool,
    /// Timestamp precision (`-mtp`): None = default. Values as in 7-Zip: 0 = Windows (100 ns),
    /// 1 = Unix (1 s), 2 = DOS (2 s), 3 = Linux (1 ns), 16+N = 10^-N s.
    pub time_prec: Option<u32>,
    pub store_mtime: Option<bool>,
    pub store_ctime: Option<bool>,
    pub store_atime: Option<bool>,
    /// "Set archive time to latest file time" (`-stl`).
    pub set_arc_mtime: Option<bool>,
    /// "Do not change source files last access time".
    pub preserve_atime: bool,
}

/// Everything the "Add to Archive" dialog collects (NCompressDialog::CInfo + registry options).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompressRequest {
    /// Files / folders to add (absolute paths).
    pub sources: Vec<PathBuf>,
    /// Directory used as base for relative paths (the folder shown in the panel).
    pub base_dir: PathBuf,
    /// Full path of the archive to create / update.
    pub archive_path: PathBuf,
    /// Format name as listed in the dialog: "7z", "zip", "tar", "gzip", "bzip2", "xz", "wim".
    pub format: String,
    /// 0..=9 (0 = Store).
    pub level: u32,
    /// Method name ("LZMA2", "Deflate", ...); None = "*" auto (format default for the level).
    pub method: Option<String>,
    /// Dictionary size in bytes; None = auto.
    pub dict_size: Option<u64>,
    /// Word size (fast bytes) / PPMd order; None = auto.
    pub word_size: Option<u32>,
    /// Solid block: None = auto; Some(0) = non-solid; Some(64) = solid; Some(n) = 2^n bytes.
    pub solid_block_log: Option<u32>,
    /// Number of CPU threads; None = auto.
    pub threads: Option<u32>,
    /// Memory usage limit spec as 7-Zip stores it ("80%", "4096M"); None = auto (80%).
    pub mem_use: Option<String>,
    /// Volume sizes in bytes (empty = no split).
    pub volumes: Vec<u64>,
    /// Free-form "Parameters:" string (e.g. "mt=on x=9").
    pub parameters: String,
    pub update_mode: UpdateMode,
    pub path_mode: CompressPathMode,
    /// "Create SFX archive" (always false on macOS: control is disabled).
    pub create_sfx: bool,
    /// "Compress shared files" (open files for reading even if they are open for writing).
    pub compress_shared: bool,
    /// "Delete files after compression".
    pub delete_after: bool,
    pub nt: CompressNtOptions,
    /// Encryption password (empty = no encryption).
    pub password: String,
    pub encryption: EncryptionMethod,
    /// "Encrypt file names" (7z only).
    pub encrypt_names: bool,
}

impl Default for CompressRequest {
    fn default() -> Self {
        CompressRequest {
            sources: Vec::new(),
            base_dir: PathBuf::new(),
            archive_path: PathBuf::new(),
            format: "7z".into(),
            level: 5,
            method: None,
            dict_size: None,
            word_size: None,
            solid_block_log: None,
            threads: None,
            mem_use: None,
            volumes: Vec::new(),
            parameters: String::new(),
            update_mode: UpdateMode::Add,
            path_mode: CompressPathMode::Relative,
            create_sfx: false,
            compress_shared: false,
            delete_after: false,
            nt: CompressNtOptions::default(),
            password: String::new(),
            encryption: EncryptionMethod::Default,
            encrypt_names: false,
        }
    }
}

/// Everything the "Extract" dialog collects (CExtractDialog + NExtract options).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtractRequest {
    /// Archives to extract.
    pub archives: Vec<PathBuf>,
    /// Item indices inside the (single) archive to extract; None = all items.
    /// Set when extracting from inside an open archive folder.
    pub indices: Option<Vec<u32>>,
    /// Destination folder. A trailing `*` component means "archive name" (7-Zip convention
    /// for multi-archive extraction: `dir/*/`).
    pub output_dir: PathBuf,
    pub path_mode: ExtractPathMode,
    pub overwrite: OverwriteMode,
    /// Password typed in the dialog (None = ask when needed).
    pub password: Option<String>,
    /// "Eliminate duplication of root folder".
    pub elim_dup: bool,
    /// "Restore file security" (no-op on macOS).
    pub nt_security: bool,
    /// Keep files whose extraction failed (CRC / data error) instead of deleting them.
    pub keep_broken: bool,
    /// Test only (no files written).
    pub test_mode: bool,
}

impl Default for ExtractRequest {
    fn default() -> Self {
        ExtractRequest {
            archives: Vec::new(),
            indices: None,
            output_dir: PathBuf::new(),
            path_mode: ExtractPathMode::Full,
            overwrite: OverwriteMode::Ask,
            password: None,
            elim_dup: false,
            nt_security: false,
            keep_broken: false,
            test_mode: false,
        }
    }
}

/// Hash methods of the File > CRC submenu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashMethod {
    Crc32,
    Crc64,
    Xxh64,
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
    Sha3_256,
    Blake2sp,
    /// "*": all methods.
    All,
}

impl HashMethod {
    pub const MENU: [HashMethod; 11] = [
        HashMethod::Crc32,
        HashMethod::Crc64,
        HashMethod::Xxh64,
        HashMethod::Md5,
        HashMethod::Sha1,
        HashMethod::Sha256,
        HashMethod::Sha384,
        HashMethod::Sha512,
        HashMethod::Sha3_256,
        HashMethod::Blake2sp,
        HashMethod::All,
    ];
    pub fn name(self) -> &'static str {
        match self {
            HashMethod::Crc32 => "CRC-32",
            HashMethod::Crc64 => "CRC-64",
            HashMethod::Xxh64 => "XXH64",
            HashMethod::Md5 => "MD5",
            HashMethod::Sha1 => "SHA-1",
            HashMethod::Sha256 => "SHA-256",
            HashMethod::Sha384 => "SHA-384",
            HashMethod::Sha512 => "SHA-512",
            HashMethod::Sha3_256 => "SHA3-256",
            HashMethod::Blake2sp => "BLAKE2sp",
            HashMethod::All => "*",
        }
    }
}

/// Per-method result of a hash calculation (HashGUI.cpp AddHashBundleRes).
#[derive(Debug, Clone, Default)]
pub struct HashDigest {
    /// Method name ("CRC32", "SHA256", ...).
    pub method: String,
    /// Checksum for data (hex, upper-case like 7-Zip).
    pub data: String,
    /// Checksum for data and names.
    pub data_and_names: String,
}

/// Result of the hash operation shown in the "Checksum information" dialog.
#[derive(Debug, Clone, Default)]
pub struct HashResult {
    pub num_files: u64,
    pub num_dirs: u64,
    pub total_size: u64,
    /// When exactly one file was hashed: its name.
    pub first_file_name: Option<String>,
    pub digests: Vec<HashDigest>,
    pub num_errors: u64,
}

/// Benchmark settings (BenchmarkDialog).
#[derive(Debug, Clone, PartialEq)]
pub struct BenchRequest {
    /// Dictionary size in bytes.
    pub dict_size: u64,
    pub threads: u32,
    /// Number of passes (0 = until stopped).
    pub passes: u32,
}

/// One row of the benchmark dialog ("Current" / "Resulting" lines).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct BenchRow {
    /// Size processed (bytes).
    pub size: u64,
    /// Speed in bytes/second.
    pub speed: u64,
    /// CPU usage in percent (100 = one core).
    pub usage: u64,
    /// Rating / usage in MIPS.
    pub rpu: u64,
    /// Rating in MIPS.
    pub rating: u64,
}

/// Snapshot sent by the engine to the benchmark dialog.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct BenchProgress {
    pub comp_current: Option<BenchRow>,
    pub comp_result: Option<BenchRow>,
    pub decomp_current: Option<BenchRow>,
    pub decomp_result: Option<BenchRow>,
    pub total_usage: u64,
    pub total_rpu: u64,
    pub total_rating: u64,
    pub passes_done: u32,
    /// Free text lines for the log area on the right (per-pass results).
    pub log: Vec<String>,
    pub error: Option<String>,
}

/// Benchmark callback implemented by the GUI.
pub trait BenchUi: Send + Sync {
    fn update(&self, progress: BenchProgress);
    fn is_cancelled(&self) -> bool;
}

/// Information about a file shown in the overwrite dialog.
#[derive(Debug, Clone, Default)]
pub struct OverwriteFileInfo {
    /// Full path (or path inside the archive).
    pub path: String,
    pub size: Option<u64>,
    pub mtime: Option<FileTime>,
    /// The file is on disk (vs. an item in an archive).
    pub is_fs_file: bool,
}

/// Progress / interaction bridge implemented by the GUI (progress dialog + modal dialogs).
/// All methods may be called from worker threads; blocking methods (`ask_*`) block the
/// calling worker until the user answers.
pub trait OpUi: Send + Sync {
    /// Sets the main title ("Compressing", "Extracting", "Testing", "Copying...", ...).
    fn set_title(&self, title: &str);
    /// Total bytes to process (progress bar range). `u64::MAX` = unknown.
    fn set_total(&self, total: u64);
    /// Bytes processed so far.
    fn set_completed(&self, completed: u64);
    /// Files done / total files (`u64::MAX` total = unknown).
    fn set_files(&self, done: u64, total: u64);
    /// CProgressSync::Set_FilesProgressMode: the progress bar, percent and remaining time
    /// follow the file counters instead of the bytes (archive opening with a file count).
    fn set_files_progress_mode(&self, _files_mode: bool) {}
    /// Input / output sizes for the compression ratio and "Compressed size"
    /// (compressing: in = unpacked, out = packed; extracting: in = packed, out = unpacked).
    fn set_ratio_info(&self, in_size: u64, out_size: u64);
    /// Name of the file being processed.
    fn set_current_file(&self, name: &str);
    /// Status line text (e.g. "Scanning...", "Updating archive...").
    fn set_status(&self, status: &str);
    /// Asks for a password (Password dialog). None = cancelled.
    fn ask_password(&self) -> Option<String>;
    /// Asks whether to replace an existing file ("Confirm File Replace").
    fn ask_overwrite(&self, existing: &OverwriteFileInfo, new: &OverwriteFileInfo) -> OverwriteAnswer;
    /// Adds a line to the error list of the progress dialog.
    fn add_error_message(&self, msg: String);
    /// True after the user pressed Cancel (workers should stop with `SzError::Aborted`).
    fn is_cancelled(&self) -> bool;
    /// Blocks while the operation is paused. Returns `Err(Aborted)` if cancelled.
    fn wait_if_paused(&self) -> sz_core::Result<()>;
    /// Message shown in a message box after the operation finished (e.g. "There are no errors").
    fn set_final_message(&self, msg: String);
}

/// Archive engine operations used by the toolbar / menus. Implemented by the engine and
/// registered with [`set_archive_ops`].
pub trait ArchiveOps: Send + Sync {
    /// Format names offered in the "Archive format" combo of the Add dialog.
    fn update_formats(&self) -> Vec<String> {
        ["7z", "bzip2", "gzip", "tar", "wim", "xz", "zip"].iter().map(|s| s.to_string()).collect()
    }
    fn compress(&self, req: CompressRequest, ui: Arc<dyn OpUi>) -> sz_core::Result<()>;
    fn extract(&self, req: ExtractRequest, ui: Arc<dyn OpUi>) -> sz_core::Result<()>;
    fn test(&self, archives: Vec<PathBuf>, ui: Arc<dyn OpUi>) -> sz_core::Result<()>;
    fn hash(&self, paths: Vec<PathBuf>, method: HashMethod, ui: Arc<dyn OpUi>) -> sz_core::Result<HashResult>;
    fn benchmark(&self, req: BenchRequest, ui: Arc<dyn BenchUi>) -> sz_core::Result<()>;
}

static ARCHIVE_OPS: OnceLock<RwLock<Option<Arc<dyn ArchiveOps>>>> = OnceLock::new();

fn ops_cell() -> &'static RwLock<Option<Arc<dyn ArchiveOps>>> {
    ARCHIVE_OPS.get_or_init(|| RwLock::new(None))
}

/// Registers the archive engine.
pub fn set_archive_ops(ops: Arc<dyn ArchiveOps>) {
    *ops_cell().write().unwrap_or_else(|e| e.into_inner()) = Some(ops);
}

/// The registered engine, if any.
pub fn archive_ops() -> Option<Arc<dyn ArchiveOps>> {
    ops_cell().read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Message shown when an operation needs the engine but none is registered.
pub const NO_ENGINE_MESSAGE: &str =
    "The archive engine is not available in this build.\nThis operation requires the RustyZip archive engine.";
