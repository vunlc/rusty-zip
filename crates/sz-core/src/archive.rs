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
    /// ICompressProgressInfo::SetRatioInfo as forwarded by CLocalProgress during update:
    /// total unpacked bytes consumed so far and packed bytes written so far (archive-wide).
    fn set_ratio_info(&self, _in_size: u64, _out_size: u64) -> Result<()> {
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

/// [`ExtractCallback::external_file`]: the size of an external (on-disk) file and, when it was
/// asked to be opened, its stream.
pub type ExternalFile = (Option<u64>, Option<Box<dyn Read + Send>>);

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
    /// For handlers whose item data is in external files rather than in the archive (the Hash
    /// handler): CArchiveExtractCallback's IArchiveGetDiskProperty::GetDiskProperty(index,
    /// kpidSize) and IArchiveUpdateCallbackFile::GetStream2(index, NUpdateNotifyOp::kHashRead)
    /// for the on-disk file of item `index`.
    /// `open == false`: returns its size (`None` if it is missing or a directory) and no stream.
    /// `open == true`: opens it; a `None` stream means it could not be opened and the callback
    /// has already reported the error.
    /// Default: `Err(SzError::Unsupported)` (E_NOTIMPL: the callback has no external files).
    fn external_file(&self, _index: u32, _open: bool) -> Result<ExternalFile> {
        Err(SzError::Unsupported("external files (IArchiveUpdateCallbackFile)".into()))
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
    /// IArchiveOpenCallback::SetTotal(files, bytes). Handlers that count entries while opening
    /// (as their C++ passes `numFiles`) call this instead of `Progress::set_total`.
    /// Default: forwards the byte count (or the file count) to `set_total`.
    fn open_set_total(&self, files: Option<u64>, bytes: Option<u64>) {
        if let Some(v) = bytes.or(files) {
            self.set_total(v);
        }
    }
    /// IArchiveOpenCallback::SetCompleted(files, bytes); `Err(Aborted)` cancels the open.
    fn open_set_completed(&self, files: Option<u64>, bytes: Option<u64>) -> Result<()> {
        match bytes.or(files) {
            Some(v) => self.set_completed(v),
            None => self.check_break(),
        }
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
    /// Numeric owner ids (kpidUserId / kpidGroupId).
    pub user_id: Option<u32>,
    pub group_id: Option<u32>,
    /// Target (path inside archive) when this item is a hard link to an earlier item (kpidHardLink).
    pub hard_link: Option<String>,
    /// Device numbers for character/block device items (kpidDevMajor / kpidDevMinor).
    pub dev_major: Option<u32>,
    pub dev_minor: Option<u32>,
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

/// One entry of a handler's property table: a standard id or a user-defined prop
/// (`kpidUserDefined + n`) identified by its display name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropSlot {
    Std(PropId),
    User(&'static str),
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
    /// `item_stream` with progress and cancellation, for handlers that must decode the item
    /// before returning a random-access stream (gz/bz2/xz/zstd/7z ...). Bytes go to
    /// `cb.open_set_total/open_set_completed`; `Err(Aborted)` from the callback cancels.
    /// Default: plain `item_stream`.
    fn item_stream_with(&mut self, index: u32, _cb: &dyn OpenCallback) -> Result<Option<InStreamRef>> {
        self.item_stream(index)
    }
    /// Open-time properties (ISetProperties): e.g. code page `cp`.
    fn set_open_properties(&mut self, _props: &[(String, PropValue)]) -> Result<()> {
        Ok(())
    }
    /// Update interface, if this format can write archives.
    /// Handler-specific archive properties: 7-Zip's `kpidUserDefined + n` ids with names from
    /// GetArchivePropertyInfo. Their position among the standard ones comes from
    /// `archive_prop_layout`; values are looked up here by name.
    fn user_archive_props(&self) -> Vec<(&'static str, PropValue)> {
        Vec::new()
    }
    /// Handler-specific item properties (`kpidUserDefined + n` with names from GetPropertyInfo).
    fn user_item_props(&self, _index: u32) -> Vec<(&'static str, PropValue)> {
        Vec::new()
    }
    /// Full archive-property order as in the handler's kArcProps table (GetArchivePropertyInfo
    /// order), interleaving standard ids and user props. Default: the standard ids only.
    fn archive_prop_layout(&self) -> Vec<PropSlot> {
        self.archive_prop_ids().iter().map(|&p| PropSlot::Std(p)).collect()
    }
    /// Full item-property order as in the handler's kProps table (GetPropertyInfo order).
    fn item_prop_layout(&self) -> Vec<PropSlot> {
        self.item_prop_ids().iter().map(|&p| PropSlot::Std(p)).collect()
    }
    /// IArchiveGetRawProps::GetNumRawProps/GetRawPropInfo: ids whose values are raw bytes
    /// (`item_property` returns `PropValue::Bytes`), e.g. NtSecure, Checksum, Sha1, NtReparse.
    fn raw_prop_ids(&self) -> &[PropId] {
        &[]
    }
    /// IArchiveGetRawProps::GetParent: `(parent index, is_alt_stream)` for handlers whose items
    /// form a tree by index (NTFS/HFS/APFS alternate streams, WIM). `None` = path-based.
    fn item_parent(&self, _index: u32) -> Option<(u32, bool)> {
        None
    }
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
