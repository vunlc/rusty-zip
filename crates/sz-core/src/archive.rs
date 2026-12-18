//! Archive handler interfaces. Port of IInArchive / IOutArchive / IArchiveExtractCallback /
//! IArchiveOpenCallback / IArchiveUpdateCallback from 7z2606-src/CPP/7zip/Archive/IArchive.h.

use crate::error::{OpResult, Result, SzError};
use crate::prop::{PropId, PropValue};
use crate::stream::{InStreamRef, WriteSeek};
use crate::time::FileTime;
use std::io::{Read, Write};

/// Progress reporting shared by all callbacks. Methods take `&self` so callbacks can be used
/// from parallel workers; implementations use atomics / mutexes internally.
pub trait Progress: Sync {
    fn set_total(&self, _total: u64) {}
    /// Return `Err(SzError::Aborted)` to cancel.
    fn set_completed(&self, _completed: u64) -> Result<()> {
        Ok(())
    }
    /// Adds to the completed counter (parallel workers report deltas).
    fn add_completed(&self, _delta: u64) -> Result<()> {
        Ok(())
    }
    /// Polled by long-running loops; `Err(Aborted)` to cancel.
    fn check_break(&self) -> Result<()> {
        Ok(())
    }
}

/// NArchive::NExtract::NAskMode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AskMode {
    Extract,
    Test,
    Skip,
}

/// IArchiveExtractCallback (+ ICryptoGetTextPassword). Must be `Sync`: handlers that extract
/// in parallel call it from several threads (calls for one index come from one thread, in order:
/// `get_stream`, `prepare`, `set_operation_result`).
pub trait ExtractCallback: Progress {
    /// Returns the destination for item `index`, or `None` to skip writing (still decoded when
    /// testing). `mode` is `Test` when testing.
    fn get_stream(&self, index: u32, mode: AskMode) -> Result<Option<Box<dyn Write + Send>>>;
    fn prepare(&self, _index: u32, _mode: AskMode) -> Result<()> {
        Ok(())
    }
    /// Called after the item is fully processed; the stream returned by `get_stream` has
    /// already been dropped.
    fn set_operation_result(&self, index: u32, result: OpResult, encrypted: bool) -> Result<()>;
    /// ICryptoGetTextPassword. `Err(Aborted)` if the user cancels.
    fn password(&self) -> Result<String> {
        Err(SzError::WrongPassword)
    }
    /// Whether parallel extraction is allowed (false when output must be sequential,
    /// e.g. extracting to stdout).
    fn allow_parallel(&self) -> bool {
        true
    }
}

/// IArchiveOpenCallback + IArchiveOpenVolumeCallback + ICryptoGetTextPassword.
pub trait OpenCallback: Progress {
    fn password(&self) -> Result<String> {
        Err(SzError::WrongPassword)
    }
    /// Opens another volume by file name (same directory as the first volume).
    fn volume_stream(&self, _name: &str) -> Option<InStreamRef> {
        None
    }
    /// Name of the first volume / archive file.
    fn archive_name(&self) -> Option<String> {
        None
    }
}

/// A do-nothing open callback.
pub struct NoOpenCallback;
impl Progress for NoOpenCallback {}
impl OpenCallback for NoOpenCallback {}

/// One item of the new archive (IArchiveUpdateCallback::GetUpdateItemInfo + GetProperty).
#[derive(Debug, Clone, Default)]
pub struct UpdateItem {
    /// Data must be read from `UpdateCallback::get_stream`.
    pub new_data: bool,
    /// Properties below are new; otherwise taken from the old archive item.
    pub new_props: bool,
    /// Index in the currently opened archive (for copied / renamed items).
    pub index_in_archive: Option<u32>,
    /// Path inside archive with `/` separators (7-Zip uses WCHAR_PATH_SEPARATOR internally;
    /// handlers convert as needed).
    pub name: String,
    pub is_dir: bool,
    pub is_anti: bool,
    pub size: u64,
    pub attrib: u32,
    pub mtime: Option<FileTime>,
    pub ctime: Option<FileTime>,
    pub atime: Option<FileTime>,
    /// Unix mode (st_mode) when known.
    pub posix_attrib: Option<u32>,
    /// Target of a symbolic link (data stream holds the link text for formats storing it as data).
    pub symlink: Option<String>,
    pub user: Option<String>,
    pub group: Option<String>,
    pub comment: Option<String>,
}

/// IArchiveUpdateCallback + ICryptoGetTextPassword2.
pub trait UpdateCallback: Progress {
    /// Stream with the new data for `items[item]` (only called when `new_data`).
    /// `None` means the file couldn't be opened (skipped, reported via `set_operation_result`).
    fn get_stream(&self, item: usize) -> Result<Option<Box<dyn Read + Send>>>;
    fn set_operation_result(&self, _item: usize, _result: OpResult) -> Result<()> {
        Ok(())
    }
    /// Password for encryption, if encryption is requested.
    fn password(&self) -> Option<String> {
        None
    }
    /// Reports that the handler started processing `item` (for GUI file name display).
    fn report_item(&self, _item: usize, _name: &str) {}
    /// For multi-volume output: returns a writer for volume `index` (0-based) of `size` bytes.
    fn volume_stream(&self, _index: u32) -> Result<Option<Box<dyn WriteSeek>>> {
        Ok(None)
    }
}

/// IInArchive (+ IInArchiveGetStream, + ISetProperties for open-time options).
pub trait InArchive: Send {
    /// Opens archive from `stream`. `max_check_start` limits signature search.
    fn open(&mut self, stream: InStreamRef, max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()>;
    fn close(&mut self);
    fn num_items(&self) -> u32;
    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue>;
    fn archive_property(&self, prop: PropId) -> Result<PropValue>;
    /// Columns this format provides for items (GetPropertyInfo list).
    fn item_prop_ids(&self) -> &[PropId];
    /// Properties this format provides for the archive (GetArchivePropertyInfo list).
    fn archive_prop_ids(&self) -> &[PropId];
    /// Extracts items. `indices = None` means all items. Indices are sorted ascending.
    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()>;
    /// Random-access stream to an item's data, if the format supports it (used to open nested
    /// archives without temporary files).
    fn item_stream(&mut self, _index: u32) -> Result<Option<InStreamRef>> {
        Ok(None)
    }
    /// Open-time properties (ISetProperties): e.g. code page `cp`.
    fn set_open_properties(&mut self, _props: &[(String, PropValue)]) -> Result<()> {
        Ok(())
    }
    /// Update interface, if this format can write archives.
    fn as_out(&mut self) -> Option<&mut dyn OutArchive> {
        None
    }
}

/// IOutArchive + ISetProperties.
pub trait OutArchive {
    /// NUpdateNotifyOp time precision / file time type (GetFileTimeType). Default: Windows FILETIME.
    fn file_time_type(&self) -> u32 {
        0
    }
    /// Sets compression properties (`-m` switches): names like "x", "m", "mt", "em", "d", "0"...
    fn set_properties(&mut self, props: &[(String, PropValue)]) -> Result<()>;
    /// Writes a new archive to `out`. Items with `index_in_archive` refer to the archive this
    /// handler has open (if any).
    fn update(&mut self, out: &mut dyn WriteSeek, items: &[UpdateItem], cb: &dyn UpdateCallback) -> Result<()>;
}

/// Helper: string property or empty.
pub fn prop_string(arc: &dyn InArchive, index: u32, prop: PropId) -> Option<String> {
    match arc.item_property(index, prop).ok()? {
        PropValue::Str(s) => Some(s),
        _ => None,
    }
}

/// Helper: bool property (false if absent).
pub fn prop_bool(arc: &dyn InArchive, index: u32, prop: PropId) -> bool {
    matches!(arc.item_property(index, prop), Ok(PropValue::Bool(true)))
}

/// Helper: u64 property.
pub fn prop_u64(arc: &dyn InArchive, index: u32, prop: PropId) -> Option<u64> {
    arc.item_property(index, prop).ok()?.as_u64()
}
