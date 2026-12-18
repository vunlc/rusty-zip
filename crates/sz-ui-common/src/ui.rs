//! UI callback traits shared by the console (`rzz`) and the GUI (`rustyzip`).
//!
//! Port of the interfaces IOpenCallbackUI (ArchiveOpenCallback.h), IExtractCallbackUI +
//! IFolderArchiveExtractCallback (IFileExtractCallback.h), IUpdateCallbackUI2 (Update.h,
//! UpdateCallback.h), IDirItemsCallback (DirItem.h) and IHashCallbackUI (HashCalc.h).
//!
//! All traits are `Sync`: the zip handler extracts / compresses items on several threads, so
//! callbacks may be invoked concurrently. Every method returning `Result` can return
//! `Err(SzError::Aborted)` to cancel the operation (GUI "Cancel"); `check_break` is polled often.

use crate::open_archive::ArchiveLink;
use sz_core::{AskMode, FileTime, OpResult, Result, SzError};

/// NOverwriteAnswer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverwriteAnswer {
    Yes,
    YesToAll,
    No,
    NoToAll,
    AutoRename,
    Cancel,
}

/// File description shown in the overwrite prompt.
#[derive(Debug, Clone, Default)]
pub struct OverwriteFileInfo {
    pub path: String,
    pub size: Option<u64>,
    pub mtime: Option<FileTime>,
}

/// IOpenCallbackUI.
pub trait OpenUi: Sync {
    fn open_check_break(&self) -> Result<()> {
        Ok(())
    }
    fn open_set_total(&self, _files: Option<u64>, _bytes: Option<u64>) -> Result<()> {
        Ok(())
    }
    fn open_set_completed(&self, _files: Option<u64>, _bytes: Option<u64>) -> Result<()> {
        Ok(())
    }
    fn open_finished(&self) -> Result<()> {
        Ok(())
    }
    /// Password for archives with encrypted headers (Open_CryptoGetTextPassword).
    /// `Err(Aborted)` if the user cancels.
    fn open_password(&self) -> Result<String> {
        Err(SzError::Aborted)
    }
}

/// IExtractCallbackUI + IFolderArchiveExtractCallback + IProgress + ICompressProgressInfo.
pub trait ExtractUi: OpenUi {
    /// Total of the progress scale: unpacked bytes of the archive, or the packed size of all
    /// archives when several archives are extracted.
    fn set_total(&self, _total: u64) -> Result<()> {
        Ok(())
    }
    fn set_completed(&self, _completed: u64) -> Result<()> {
        Ok(())
    }
    /// Packed / unpacked bytes processed so far (for the ratio field).
    fn set_ratio_info(&self, _in_size: u64, _out_size: u64) -> Result<()> {
        Ok(())
    }
    /// Polled often (between items and inside long copies).
    fn check_break(&self) -> Result<()> {
        Ok(())
    }
    fn before_open(&self, _arc_path: &str, _test_mode: bool) -> Result<()> {
        Ok(())
    }
    /// Called after an archive was opened (or failed to open). `link` holds the error info
    /// when `result` is an error.
    fn open_result(&self, _arc_path: &str, _link: &ArchiveLink, _result: std::result::Result<(), &SzError>) -> Result<()> {
        Ok(())
    }
    fn there_are_no_files(&self) -> Result<()> {
        Ok(())
    }
    fn extract_result(&self, _result: std::result::Result<(), &SzError>) -> Result<()> {
        Ok(())
    }
    /// Overwrite prompt (only called in Ask mode).
    fn ask_overwrite(&self, _existing: &OverwriteFileInfo, _new: &OverwriteFileInfo) -> Result<OverwriteAnswer> {
        Ok(OverwriteAnswer::Yes)
    }
    /// Start of an item (`item_path` is the path inside the archive).
    fn prepare_operation(&self, _item_path: &str, _is_dir: bool, _mode: AskMode, _position: Option<u64>) -> Result<()> {
        Ok(())
    }
    /// PrepareOperation(NAskMode::kReadExternal): a hash archive item whose file is read from
    /// disk for verification (the console prints "H name" at every log level).
    fn prepare_read_external(&self, _item_path: &str, _is_dir: bool) -> Result<()> {
        Ok(())
    }
    /// Non-fatal error message (cannot create file, dangerous link ignored, ...).
    fn message_error(&self, _message: &str) -> Result<()> {
        Ok(())
    }
    /// End of an item.
    fn set_operation_result(&self, _item_path: &str, _result: OpResult, _encrypted: bool) -> Result<()> {
        Ok(())
    }
    /// Password for encrypted items (CryptoGetTextPassword). Asked once per operation.
    fn password(&self) -> Result<String> {
        self.open_password()
    }
}

/// CDirItemsStat.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DirItemsStat {
    pub num_dirs: u64,
    pub num_files: u64,
    pub num_alt_streams: u64,
    pub files_size: u64,
    pub alt_streams_size: u64,
    pub num_errors: u64,
}

impl DirItemsStat {
    pub fn total_bytes(&self) -> u64 {
        self.files_size + self.alt_streams_size
    }
}

/// IDirItemsCallback.
pub trait DirItemsUi: Sync {
    fn scan_error(&self, _path: &str, _error: &std::io::Error) -> Result<()> {
        Ok(())
    }
    fn scan_progress(&self, _stat: &DirItemsStat, _path: &str, _is_dir: bool) -> Result<()> {
        Ok(())
    }
}

/// CArcToDoStat: what `update` is going to do.
#[derive(Debug, Clone, Copy, Default)]
pub struct ArcToDoStat {
    pub new_data: DirItemsStat,
    pub old_data: DirItemsStat,
    pub delete_data: DirItemsStat,
}

/// CFinishArchiveStat.
#[derive(Debug, Clone, Copy, Default)]
pub struct FinishArchiveStat {
    pub out_arc_file_size: u64,
    pub num_volumes: u32,
    pub is_multi_volume: bool,
}

/// NUpdateNotifyOp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateNotifyOp {
    Add,
    Update,
    Analyze,
    Replicate,
    Repack,
    Skip,
    Delete,
    Header,
    HashRead,
    InFileChanged,
}

/// IUpdateCallbackUI2 (+ IDirItemsCallback, IOpenCallbackUI).
pub trait UpdateUi: OpenUi + DirItemsUi {
    fn set_total(&self, _total: u64) -> Result<()> {
        Ok(())
    }
    fn set_completed(&self, _completed: u64) -> Result<()> {
        Ok(())
    }
    fn set_ratio_info(&self, _in_size: u64, _out_size: u64) -> Result<()> {
        Ok(())
    }
    fn check_break(&self) -> Result<()> {
        Ok(())
    }
    fn set_num_items(&self, _stat: &ArcToDoStat) -> Result<()> {
        Ok(())
    }
    fn start_scanning(&self) -> Result<()> {
        Ok(())
    }
    fn finish_scanning(&self, _stat: &DirItemsStat) -> Result<()> {
        Ok(())
    }
    fn start_open_archive(&self, _name: &str) -> Result<()> {
        Ok(())
    }
    fn open_result(&self, _arc_path: &str, _link: &ArchiveLink, _result: std::result::Result<(), &SzError>) -> Result<()> {
        Ok(())
    }
    fn start_archive(&self, _name: &str, _updating: bool) -> Result<()> {
        Ok(())
    }
    fn finish_archive(&self, _stat: &FinishArchiveStat) -> Result<()> {
        Ok(())
    }
    /// A new data stream is requested for `name` (GetStream in the console UI).
    fn get_stream(&self, _name: &str, _is_dir: bool, _is_anti: bool, _mode: UpdateNotifyOp) -> Result<()> {
        Ok(())
    }
    /// A file can't be opened (it is skipped; counted as a warning).
    fn open_file_error(&self, _path: &str, _error: &std::io::Error) -> Result<()> {
        Ok(())
    }
    fn reading_file_error(&self, _path: &str, _error: &std::io::Error) -> Result<()> {
        Ok(())
    }
    fn set_operation_result(&self, _result: OpResult) -> Result<()> {
        Ok(())
    }
    /// Errors while reading items of the old archive (repack / copy).
    fn report_extract_result(&self, _result: OpResult, _encrypted: bool, _name: &str) -> Result<()> {
        Ok(())
    }
    fn report_update_operation(&self, _op: UpdateNotifyOp, _name: &str, _is_dir: bool) -> Result<()> {
        Ok(())
    }
    /// Password for encryption: `Ok(None)` = no encryption (CryptoGetTextPassword2).
    fn password_for_encryption(&self) -> Result<Option<String>> {
        Ok(None)
    }
    /// Password to read encrypted items of the existing archive.
    fn password(&self) -> Result<String> {
        self.open_password()
    }
    fn show_delete_file(&self, _name: &str, _is_dir: bool) -> Result<()> {
        Ok(())
    }
    fn deleting_after_archiving(&self, _path: &str, _is_dir: bool) -> Result<()> {
        Ok(())
    }
    fn finish_deleting_after_archiving(&self) -> Result<()> {
        Ok(())
    }
    fn move_arc_start(&self, _src_temp: &str, _dest: &str, _size: u64, _update_mode: i32) -> Result<()> {
        Ok(())
    }
    fn move_arc_progress(&self, _total: u64, _current: u64) -> Result<()> {
        Ok(())
    }
    fn move_arc_finish(&self) -> Result<()> {
        Ok(())
    }
}

/// IHashCallbackUI (+ IDirItemsCallback).
pub trait HashUi: DirItemsUi {
    fn start_scanning(&self) -> Result<()> {
        Ok(())
    }
    fn finish_scanning(&self, _stat: &DirItemsStat) -> Result<()> {
        Ok(())
    }
    fn set_num_files(&self, _num: u64) -> Result<()> {
        Ok(())
    }
    fn set_total(&self, _size: u64) -> Result<()> {
        Ok(())
    }
    fn set_completed(&self, _completed: u64) -> Result<()> {
        Ok(())
    }
    fn check_break(&self) -> Result<()> {
        Ok(())
    }
    fn before_first_file(&self, _hb: &crate::hash_calc::HashBundle) -> Result<()> {
        Ok(())
    }
    fn get_stream(&self, _name: &str, _is_folder: bool) -> Result<()> {
        Ok(())
    }
    fn open_file_error(&self, _path: &str, _error: &std::io::Error) -> Result<()> {
        Ok(())
    }
    /// One file is done; the hashes of the file are in `hb.current_digests()`.
    fn set_operation_result(&self, _file_size: u64, _hb: &crate::hash_calc::HashBundle, _show_hash: bool) -> Result<()> {
        Ok(())
    }
    fn after_last_file(&self, _hb: &crate::hash_calc::HashBundle) -> Result<()> {
        Ok(())
    }
}

/// A UI that does nothing and never prompts (overwrite = Yes, no password). Useful for
/// background operations and tests.
#[derive(Debug, Default, Clone, Copy)]
pub struct SilentUi;
impl OpenUi for SilentUi {}
impl ExtractUi for SilentUi {}
impl DirItemsUi for SilentUi {}
impl UpdateUi for SilentUi {}
impl HashUi for SilentUi {}
