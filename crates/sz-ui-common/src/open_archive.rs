//! Port of 7z2606-src/CPP/7zip/UI/Common/{OpenArchive.cpp, ArchiveOpenCallback.cpp}:
//! format detection (by `-t` type chain, extension, signature, IsArc functions, SFX/stub
//! scanning), nested archives (CArchiveLink), multi-volume archives (volume callback),
//! archive error / warning flags, and item path helpers (CArc::GetItem*).

use crate::default_name::get_default_name2;
use crate::load_codecs::{Codecs, ext_info, find_extension};
use crate::set_properties::{Property, convert_properties};
use crate::ui::OpenUi;
use crate::wildcard::{extract_file_name_from_path, split_path_to_parts};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc as StdArc, Mutex};
use sz_core::error::error_flags;
use sz_core::registry::{IsArcResult, arc_flags};
use sz_core::stream::{FileInStream, MemInStream, SubInStream};
use sz_core::time::prec;
use sz_core::{ArcInfo, FileTime, InArchive, InStreamRef, OpenCallback, Progress, PropId, PropValue, Result, SzError};

/// kMaxCheckStartPosition.
pub const MAX_CHECK_START_POSITION: u64 = 1 << 23;

/// COpenSpecFlags.
#[derive(Debug, Clone, Copy, Default)]
pub struct OpenSpecFlags {
    pub can_return_frontal: bool,
    pub can_return_tail: bool,
    pub can_return_mid: bool,
}

impl OpenSpecFlags {
    pub fn can_return_non_start(&self) -> bool {
        self.can_return_tail || self.can_return_mid
    }
}

/// COpenType: one element of the `-t` type chain.
#[derive(Debug, Clone)]
pub struct OpenType {
    pub format_index: Option<usize>,
    pub spec_forced_type: OpenSpecFlags,
    pub spec_main_type: OpenSpecFlags,
    pub spec_wrong_ext: OpenSpecFlags,
    pub spec_unknown_ext: OpenSpecFlags,
    pub recursive: bool,
    pub can_return_arc: bool,
    pub can_return_parser: bool,
    pub is_hash_type: bool,
    pub each_pos: bool,
    pub zeros_tail_is_allowed: bool,
    pub max_start_offset: Option<u64>,
}

impl Default for OpenType {
    fn default() -> Self {
        OpenType {
            format_index: None,
            spec_forced_type: OpenSpecFlags { can_return_frontal: true, can_return_tail: true, can_return_mid: true },
            spec_main_type: OpenSpecFlags { can_return_frontal: true, ..Default::default() },
            spec_wrong_ext: OpenSpecFlags::default(),
            spec_unknown_ext: OpenSpecFlags { can_return_frontal: true, can_return_tail: true, can_return_mid: true },
            recursive: true,
            can_return_arc: true,
            can_return_parser: false,
            is_hash_type: false,
            each_pos: false,
            zeros_tail_is_allowed: false,
            max_start_offset: None,
        }
    }
}

impl OpenType {
    pub fn get_spec(&self, is_forced: bool, is_main: bool, is_unknown: bool) -> OpenSpecFlags {
        if is_forced {
            self.spec_forced_type
        } else if is_main {
            self.spec_main_type
        } else if is_unknown {
            self.spec_unknown_ext
        } else {
            self.spec_wrong_ext
        }
    }
}

/// ParseComplexSize: number with optional b/k/m/g/t suffix.
pub fn parse_complex_size(s: &str) -> Option<u64> {
    let digits = s.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    let number: u64 = s[..digits].parse().ok()?;
    let rest = &s[digits..];
    if rest.is_empty() {
        return Some(number);
    }
    if rest.len() != 1 {
        return None;
    }
    let bits = match rest.as_bytes()[0].to_ascii_lowercase() {
        b'b' => return Some(number),
        b'k' => 10,
        b'm' => 20,
        b'g' => 30,
        b't' => 40,
        _ => return None,
    };
    if number >= 1u64 << (64 - bits) {
        return None;
    }
    Some(number << bits)
}

fn parse_type_params(s: &str, t: &mut OpenType) -> bool {
    if s.is_empty() {
        return true;
    }
    if s.len() == 1 {
        match s {
            "e" => t.each_pos = true,
            "a" => t.can_return_arc = true,
            "r" => t.recursive = true,
            _ => return false,
        }
        return true;
    }
    if let Some(rest) = s.strip_prefix('s')
        && let Some(v) = parse_complex_size(rest)
    {
        t.max_start_offset = Some(v);
        return true;
    }
    false
}

fn parse_type(codecs: &Codecs, s: &str) -> Option<OpenType> {
    let mut t = OpenType::default();
    let (name, rest) = match s.find(':') {
        Some(p) => (&s[..p], Some(&s[p + 1..])),
        None => (s, None),
    };
    let index = codecs.find_format_for_archive_type(name);
    t.recursive = false;
    if index.is_none() {
        if name.starts_with('*') {
            if name.len() != 1 {
                return None;
            }
        } else if name.starts_with('#') {
            if name.len() != 1 {
                return None;
            }
            t.can_return_arc = false;
            t.can_return_parser = true;
        } else if name.eq_ignore_ascii_case("hash") {
            t.is_hash_type = true;
        } else {
            return None;
        }
    }
    t.format_index = index;
    if let Some(rest) = rest {
        for p in rest.split(':') {
            if p.is_empty() || !parse_type_params(p, &mut t) {
                return None;
            }
        }
    }
    Some(t)
}

/// ParseOpenTypes: parses `-t` values like `zip`, `*`, `#`, `tar.gz`, `zip:s0`.
pub fn parse_open_types(codecs: &Codecs, s: &str) -> Option<Vec<OpenType>> {
    let mut types = Vec::new();
    let mut is_hash = false;
    if s.is_empty() {
        return Some(types);
    }
    for name in s.split('.') {
        if name.is_empty() {
            return None;
        }
        let t = parse_type(codecs, name)?;
        if is_hash {
            return None;
        }
        if t.is_hash_type {
            is_hash = true;
        }
        types.push(t);
    }
    Some(types)
}

/// CArcErrorInfo.
#[derive(Debug, Clone, Default)]
pub struct ArcErrorInfo {
    pub there_is_tail: bool,
    pub unexpected_end: bool,
    pub ignore_tail: bool,
    pub error_flags_defined: bool,
    pub error_flags: u32,
    pub warning_flags: u32,
    /// If the archive was opened as another format than this one, or with offset when this
    /// equals the format of the opened archive.
    pub error_format_index: Option<usize>,
    pub tail_size: u64,
    pub error_message: String,
    pub warning_message: String,
}

impl ArcErrorInfo {
    pub fn clear_errors(&mut self) {
        let efi = self.error_format_index;
        *self = ArcErrorInfo::default();
        self.error_format_index = efi;
    }
    pub fn is_arc_after_non_open(&self) -> bool {
        self.error_flags_defined && self.error_flags & error_flags::IS_NOT_ARC == 0
    }
    pub fn need_tail_warning(&self) -> bool {
        !self.ignore_tail && self.there_is_tail
    }
    pub fn is_there_error_or_warning(&self) -> bool {
        self.error_flags != 0
            || self.warning_flags != 0
            || self.need_tail_warning()
            || self.unexpected_end
            || !self.error_message.is_empty()
            || !self.warning_message.is_empty()
    }
    pub fn are_there_errors(&self) -> bool {
        self.error_flags != 0 || self.unexpected_end
    }
    pub fn are_there_warnings(&self) -> bool {
        self.warning_flags != 0 || self.need_tail_warning()
    }
    pub fn get_warning_flags(&self) -> u32 {
        let mut a = self.warning_flags;
        if self.need_tail_warning() && self.error_flags & error_flags::DATA_AFTER_END == 0 {
            a |= error_flags::DATA_AFTER_END;
        }
        a
    }
    pub fn get_error_flags(&self) -> u32 {
        let mut a = self.error_flags;
        if self.unexpected_end {
            a |= error_flags::UNEXPECTED_END;
        }
        a
    }
}

/// Error flag texts (kpv_ErrorFlags_* -> strings used by PrintErrorFlags / GUI).
pub fn error_flags_strings(flags: u32) -> Vec<String> {
    const NAMES: [&str; 11] = [
        "Is not archive",
        "Headers Error",
        "Headers Error in encrypted archive. Wrong password?",
        "Unavailable start of archive",
        "Unconfirmed start of archive",
        "Unexpected end of archive",
        "There are data after the end of archive",
        "Unsupported method",
        "Unsupported feature",
        "Data Error",
        "CRC Error",
    ];
    let mut v = Vec::new();
    let mut f = flags;
    for (i, n) in NAMES.iter().enumerate() {
        let bit = 1u32 << i;
        if f & bit != 0 {
            v.push(n.to_string());
            f &= !bit;
        }
    }
    if f != 0 {
        v.push(format!("Error: 0x{f:X}"));
    }
    v
}

/// CReadArcItem.
#[derive(Debug, Clone, Default)]
pub struct ReadArcItem {
    /// Path from root (including alt stream name, if alt stream).
    pub path: String,
    /// Path parts without the alt stream name.
    pub path_parts: Vec<String>,
    pub main_path: String,
    pub alt_stream_name: String,
    pub is_alt_stream: bool,
    pub is_dir: bool,
    pub main_is_dir: bool,
    pub parent_index: Option<u32>,
}

/// CArc: one opened archive (the top archive or a nested one).
pub struct Arc {
    pub archive: Box<dyn InArchive>,
    pub in_stream: Option<InStreamRef>,
    /// Path shown to the user (file path, or item path for nested archives).
    pub path: String,
    pub file_path: String,
    pub default_name: String,
    pub format_index: usize,
    /// Index of this archive inside its parent (nested archives).
    pub subfile_index: Option<u32>,
    /// Modification time of the archive file, used for items without mtime.
    pub mtime: Option<FileTime>,
    pub error_info: ArcErrorInfo,
    pub phy_size: Option<u64>,
    /// Offset reported by the handler (kpidOffset).
    pub offset: i64,
    pub avail_phy_size: u64,
    pub file_size: u64,
    /// Start of the stream given to the handler inside the file (SFX / stub scan).
    pub arc_stream_offset: u64,
    pub is_tree: bool,
    pub ask_deleted: bool,
    pub ask_alt_stream: bool,
    pub ask_aux: bool,
    pub is_read_only: bool,
}

impl std::fmt::Debug for Arc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Arc")
            .field("path", &self.path)
            .field("format_index", &self.format_index)
            .field("offset", &self.offset)
            .field("phy_size", &self.phy_size)
            .finish()
    }
}

fn arc_prop_bool(a: &dyn InArchive, p: PropId) -> bool {
    matches!(a.archive_property(p), Ok(PropValue::Bool(true)))
}

fn read_error_flags(v: Result<PropValue>) -> (u32, bool) {
    match v {
        Ok(PropValue::U32(x)) => (x, true),
        Ok(PropValue::U64(x)) => (x as u32, true),
        _ => (0, false),
    }
}

impl Arc {
    pub fn info(&self, codecs: &Codecs) -> &'static ArcInfo {
        let _ = codecs;
        codecs.formats[self.format_index]
    }

    /// GetGlobalOffset.
    pub fn global_offset(&self) -> i64 {
        self.arc_stream_offset as i64 + self.offset
    }

    /// GetItem_Path.
    pub fn get_item_path(&self, index: u32) -> Result<String> {
        let p = match self.archive.item_property(index, PropId::Path)? {
            PropValue::Str(s) => s,
            PropValue::Empty => String::new(),
            _ => return Err(SzError::Other("E_FAIL".into())),
        };
        if p.is_empty() {
            return self.get_item_default_path(index);
        }
        Ok(p)
    }

    /// GetItem_DefaultPath.
    pub fn get_item_default_path(&self, index: u32) -> Result<String> {
        if self.is_item_dir(index)? {
            return Ok(String::new());
        }
        let mut r = self.default_name.clone();
        match self.archive.item_property(index, PropId::Extension)? {
            PropValue::Str(e) => {
                r.push('.');
                r.push_str(&e);
            }
            PropValue::Empty => {}
            _ => return Err(SzError::Other("E_FAIL".into())),
        }
        Ok(r)
    }

    /// GetItem_Path2 (adds "[DELETED]/" for deleted items).
    pub fn get_item_path2(&self, index: u32) -> Result<String> {
        let mut p = self.get_item_path(index)?;
        if self.ask_deleted && self.is_item_bool(index, PropId::IsDeleted)? {
            p.insert_str(0, "[DELETED]/");
        }
        Ok(p)
    }

    pub fn is_item_bool(&self, index: u32, p: PropId) -> Result<bool> {
        Ok(match self.archive.item_property(index, p)? {
            PropValue::Bool(b) => b,
            _ => false,
        })
    }

    /// Archive_IsItem_Dir.
    pub fn is_item_dir(&self, index: u32) -> Result<bool> {
        self.is_item_bool(index, PropId::IsDir)
    }
    pub fn is_item_anti(&self, index: u32) -> Result<bool> {
        self.is_item_bool(index, PropId::IsAnti)
    }
    pub fn is_item_aux(&self, index: u32) -> Result<bool> {
        self.is_item_bool(index, PropId::IsAux)
    }
    pub fn is_item_alt_stream(&self, index: u32) -> Result<bool> {
        self.is_item_bool(index, PropId::IsAltStream)
    }

    /// GetItem_Size.
    pub fn get_item_size(&self, index: u32) -> Result<Option<u64>> {
        Ok(self.archive.item_property(index, PropId::Size)?.as_u64())
    }

    /// GetItem_MTime (falls back to the archive file time; fixes precision via kpidTimeType).
    pub fn get_item_mtime(&self, index: u32) -> Result<Option<FileTime>> {
        match self.archive.item_property(index, PropId::MTime)? {
            PropValue::Time(t) => {
                let mut t = crate::prop_id_utils::normalize_time(t);
                if t.prec == 0
                    && let Ok(PropValue::U32(v)) = self.archive.item_property(index, PropId::TimeType)
                {
                    t.prec = match v {
                        0 => prec::HUNDRED_NS,
                        1 => prec::UNIX,
                        2 => prec::DOS,
                        x => x as u8,
                    };
                }
                Ok(Some(t))
            }
            PropValue::Empty => Ok(self.mtime),
            _ => Err(SzError::Other("E_FAIL".into())),
        }
    }

    /// CArc::GetItem.
    pub fn get_item(&self, index: u32, write_to_alt_stream_if_colon: bool) -> Result<ReadArcItem> {
        let mut item = ReadArcItem { is_dir: self.is_item_dir(index)?, ..Default::default() };
        item.main_is_dir = item.is_dir;
        item.path = self.get_item_path2(index)?;
        item.main_path = item.path.clone();
        if self.ask_alt_stream {
            item.is_alt_stream = self.is_item_alt_stream(index)?;
        }
        let mut need_find_alt_stream = false;
        if item.is_alt_stream {
            need_find_alt_stream = true;
            // GetRawProps->GetParent: parentType == NParentType::kAltStream
            if let Some((parent, true)) = self.archive.item_parent(index) {
                match self.archive.item_property(index, PropId::Name)? {
                    PropValue::Str(s) => item.alt_stream_name = s,
                    PropValue::Empty => {}
                    _ => return Err(SzError::Other("E_FAIL".into())),
                }
                need_find_alt_stream = false;
                item.parent_index = Some(parent);
                item.main_path = self.get_item_path2(parent)?;
                item.main_is_dir = self.is_item_dir(parent)?;
            }
        }
        if (write_to_alt_stream_if_colon || need_find_alt_stream)
            && let Some(colon) = find_alt_stream_colon_in_path(&item.path)
        {
            item.main_path.truncate(colon);
            item.alt_stream_name = item.path[colon + 1..].to_string();
            item.main_is_dir = colon == 0 || item.path.as_bytes()[colon - 1] == b'/';
            item.is_alt_stream = true;
        }
        item.path_parts = split_path_to_parts(&item.main_path);
        Ok(item)
    }

    /// Reads the error / warning / phy-size properties after Open (CArc::ReadBasicProps).
    fn read_basic_props(&mut self, start_pos: u64, open_ok: bool) {
        self.phy_size = None;
        self.offset = 0;
        self.avail_phy_size = self.file_size.saturating_sub(start_pos);
        self.error_info.clear_errors();
        let (f, d) = read_error_flags(self.archive.archive_property(PropId::ErrorFlags));
        self.error_info.error_flags = f;
        self.error_info.error_flags_defined = d;
        self.error_info.warning_flags = read_error_flags(self.archive.archive_property(PropId::WarningFlags)).0;
        match self.archive.archive_property(PropId::Error) {
            Ok(PropValue::Str(s)) => self.error_info.error_message = s,
            Ok(PropValue::Empty) | Err(_) => {}
            Ok(_) => self.error_info.error_message = "Unknown error".into(),
        }
        match self.archive.archive_property(PropId::Warning) {
            Ok(PropValue::Str(s)) => self.error_info.warning_message = s,
            Ok(PropValue::Empty) | Err(_) => {}
            Ok(_) => self.error_info.warning_message = "Unknown warning".into(),
        }
        if open_ok || self.error_info.is_arc_after_non_open() {
            self.phy_size = self.archive.archive_property(PropId::PhySize).ok().and_then(|v| v.as_u64());
            self.offset = match self.archive.archive_property(PropId::Offset) {
                Ok(PropValue::I64(v)) => v,
                Ok(PropValue::U64(v)) => v as i64,
                Ok(PropValue::U32(v)) => v as i64,
                _ => 0,
            };
            let global_offset = start_pos as i64 + self.offset;
            self.avail_phy_size = (self.file_size as i64 - global_offset).max(0) as u64;
            if let Some(phy) = self.phy_size {
                let end_pos = (global_offset + phy as i64) as u64;
                if end_pos < self.file_size {
                    self.avail_phy_size = phy;
                    self.error_info.there_is_tail = true;
                    self.error_info.tail_size = self.file_size - end_pos;
                } else if end_pos > self.file_size {
                    self.error_info.unexpected_end = true;
                }
            }
        }
    }

    fn read_ask_flags(&mut self) {
        let a = self.archive.as_ref();
        self.is_tree = arc_prop_bool(a, PropId::IsTree);
        self.ask_deleted = arc_prop_bool(a, PropId::IsDeleted);
        self.ask_alt_stream = arc_prop_bool(a, PropId::IsAltStream);
        self.ask_aux = arc_prop_bool(a, PropId::IsAux);
        self.is_read_only = arc_prop_bool(a, PropId::ReadOnly);
    }

    /// Item's DefaultName computation of CArc::OpenStream.
    fn set_default_name(&mut self, codecs: &Codecs) {
        let file_name = extract_file_name_from_path(&self.path).to_string();
        let extension = match file_name.rfind('.') {
            Some(p) => file_name[p + 1..].to_string(),
            None => String::new(),
        };
        let ai = codecs.formats[self.format_index];
        self.default_name = if ai.extensions().next().is_none() {
            get_default_name2(&file_name, "", "")
        } else {
            let sub = find_extension(ai, &extension).unwrap_or(0);
            let (ext, add) = ext_info(ai, sub);
            get_default_name2(&file_name, ext, add)
        };
    }
}

/// FindAltStreamColon_in_Path.
pub fn find_alt_stream_colon_in_path(path: &str) -> Option<usize> {
    let mut colon = None;
    for (i, c) in path.char_indices() {
        if c == ':' {
            if colon.is_none() {
                colon = Some(i);
            }
            continue;
        }
        if c == '/' {
            colon = None;
        }
    }
    colon
}

/// Options for opening (COpenOptions).
#[derive(Clone)]
pub struct OpenOptions {
    pub codecs: Codecs,
    /// `-t` type chain (empty = autodetect, recursive into nested archives like 7-Zip).
    pub types: Vec<OpenType>,
    /// `-stx` excluded formats (indices into `codecs.formats`).
    pub excluded_formats: Vec<usize>,
    /// Open-time properties (`-m` switches given to `l`/`x`), e.g. `cp=866`.
    pub props: Vec<Property>,
    /// Read the archive from stdin (`-si`); it is buffered in memory.
    pub std_in_mode: bool,
    /// Open from this stream instead of a file (GUI: nested archive, virtual paths).
    pub stream: Option<InStreamRef>,
    /// Password known in advance (`-p`); otherwise `OpenUi::open_password` is asked.
    pub password: Option<String>,
}

impl OpenOptions {
    pub fn new(codecs: Codecs) -> Self {
        OpenOptions {
            codecs,
            types: Vec::new(),
            excluded_formats: Vec::new(),
            props: Vec::new(),
            std_in_mode: false,
            stream: None,
            password: None,
        }
    }
}

/// COpenCallbackImp: forwards progress / password to the UI and opens volumes.
pub(crate) struct OpenCallbackImp<'a> {
    pub ui: &'a dyn OpenUi,
    pub folder_prefix: PathBuf,
    pub sub_archive_mode: AtomicBool,
    pub password_was_asked: AtomicBool,
    pub password: Mutex<Option<String>>,
    /// (name, size) of volumes opened through `volume_stream`.
    pub volumes: Mutex<Vec<(String, u64)>>,
    pub file_name: String,
    /// Offset added to completed bytes when scanning (CArchiveOpenCallback_Offset).
    pub offset: std::sync::atomic::AtomicU64,
}

impl<'a> OpenCallbackImp<'a> {
    pub fn new(ui: &'a dyn OpenUi, folder_prefix: PathBuf, file_name: String, password: Option<String>) -> Self {
        OpenCallbackImp {
            ui,
            folder_prefix,
            sub_archive_mode: AtomicBool::new(false),
            password_was_asked: AtomicBool::new(false),
            password: Mutex::new(password),
            volumes: Mutex::new(Vec::new()),
            file_name,
            offset: std::sync::atomic::AtomicU64::new(0),
        }
    }
}

/// IProgress of COpenCallbackImp: handlers report open progress through
/// IArchiveOpenCallback (`open_set_total` / `open_set_completed`); a plain SetTotal is ignored
/// and a plain SetCompleted only checks for a break, as in ArchiveOpenCallback.cpp.
impl Progress for OpenCallbackImp<'_> {
    fn set_total(&self, _total: u64) {}
    fn set_completed(&self, _completed: u64) -> Result<()> {
        self.ui.open_check_break()
    }
    fn add_completed(&self, _delta: u64) -> Result<()> {
        self.ui.open_check_break()
    }
    fn check_break(&self) -> Result<()> {
        self.ui.open_check_break()
    }
}

impl OpenCallback for OpenCallbackImp<'_> {
    /// COpenCallbackImp::SetTotal -> Callback->Open_SetTotal(files, bytes).
    fn open_set_total(&self, files: Option<u64>, bytes: Option<u64>) {
        // CArchiveOpenCallback_Offset::SetTotal ignores the totals of a handler opened at an offset.
        if self.offset.load(Ordering::Relaxed) == 0 {
            let _ = self.ui.open_set_total(files, bytes);
        }
    }

    /// COpenCallbackImp::SetCompleted -> Callback->Open_SetCompleted(files, bytes). While the
    /// archive is searched at an offset, the bytes are relative to the whole file
    /// (CArchiveOpenCallback_Offset).
    fn open_set_completed(&self, files: Option<u64>, bytes: Option<u64>) -> Result<()> {
        let off = self.offset.load(Ordering::Relaxed);
        let bytes = if off != 0 { Some(off + bytes.unwrap_or(0)) } else { bytes };
        self.ui.open_set_completed(files, bytes)
    }

    fn password(&self) -> Result<String> {
        if let Some(p) = self.password.lock().unwrap().clone() {
            self.password_was_asked.store(true, Ordering::Relaxed);
            return Ok(p);
        }
        self.password_was_asked.store(true, Ordering::Relaxed);
        let p = self.ui.open_password()?;
        *self.password.lock().unwrap() = Some(p.clone());
        Ok(p)
    }

    fn volume_stream(&self, name: &str) -> Option<InStreamRef> {
        if self.sub_archive_mode.load(Ordering::Relaxed) {
            return None;
        }
        if self.ui.open_check_break().is_err() {
            return None;
        }
        if !crate::extract_callback::is_safe_path(name) {
            return None;
        }
        let full = self.folder_prefix.join(name);
        let md = std::fs::metadata(&full).ok()?;
        if md.is_dir() {
            return None;
        }
        let s = FileInStream::open(&full).ok()?;
        self.volumes.lock().unwrap().push((name.to_string(), md.len()));
        Some(StdArc::new(s))
    }

    fn archive_name(&self) -> Option<String> {
        Some(self.file_name.clone())
    }
}

/// CArchiveLink: the stack of opened archives (outer first, nested last).
pub struct ArchiveLink {
    pub codecs: Codecs,
    pub arcs: Vec<Arc>,
    pub non_open_error_info: ArcErrorInfo,
    pub non_open_arc_path: String,
    /// Other volumes used by the top archive (full paths).
    pub volume_paths: Vec<String>,
    pub volumes_size: u64,
    pub password_was_asked: bool,
    /// Password that opened the archive (reused for extraction).
    pub password: Option<String>,
    pub is_open: bool,
}

impl std::fmt::Debug for ArchiveLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArchiveLink").field("arcs", &self.arcs).field("is_open", &self.is_open).finish()
    }
}

/// Maps a handler open error to "not an archive" (S_FALSE) or a fatal error.
fn is_s_false(e: &SzError) -> bool {
    matches!(
        e,
        SzError::NotArchive
            | SzError::Headers(_)
            | SzError::Data(_)
            | SzError::UnexpectedEnd
            | SzError::Crc
            | SzError::WrongPassword
            | SzError::Unsupported(_)
    )
}

fn test_signature(data: &[u8], sig: &[u8]) -> bool {
    data.len() >= sig.len() && &data[..sig.len()] == sig
}

const PRE_ARC_FORMATS: [&str; 5] = ["pe", "elf", "macho", "mub", "te"];

fn is_pre_arc_format(ai: &ArcInfo) -> bool {
    ai.has_flag(arc_flags::PRE_ARC) || PRE_ARC_FORMATS.iter().any(|n| ai.name.eq_ignore_ascii_case(n))
}

struct OpenAttempt {
    arc: Arc,
}

impl ArchiveLink {
    pub fn new(codecs: Codecs) -> Self {
        ArchiveLink {
            codecs,
            arcs: Vec::new(),
            non_open_error_info: ArcErrorInfo::default(),
            non_open_arc_path: String::new(),
            volume_paths: Vec::new(),
            volumes_size: 0,
            password_was_asked: false,
            password: None,
            is_open: false,
        }
    }

    /// The innermost opened archive (CArchiveLink::GetArc).
    pub fn top(&self) -> &Arc {
        self.arcs.last().expect("archive is not open")
    }
    pub fn top_mut(&mut self) -> &mut Arc {
        self.arcs.last_mut().expect("archive is not open")
    }
    /// The innermost archive's handler.
    pub fn archive(&self) -> &dyn InArchive {
        self.top().archive.as_ref()
    }
    pub fn archive_mut(&mut self) -> &mut dyn InArchive {
        self.top_mut().archive.as_mut()
    }
    pub fn num_items(&self) -> u32 {
        self.archive().num_items()
    }
    /// Path of item `index` of the innermost archive.
    pub fn item_path(&self, index: u32) -> Result<String> {
        self.top().get_item_path2(index)
    }
    pub fn item_property(&self, index: u32, p: PropId) -> Result<PropValue> {
        self.archive().item_property(index, p)
    }
    pub fn format_name(&self) -> &'static str {
        self.codecs.formats[self.top().format_index].name
    }

    pub fn close(&mut self) {
        for a in self.arcs.iter_mut().rev() {
            a.archive.close();
        }
        self.arcs.clear();
        self.is_open = false;
    }

    /// Error text for a failed open, like the console prints it (Print_OpenArchive_Error).
    pub fn open_error_text(&self) -> String {
        if self.password_was_asked {
            return "Cannot open encrypted archive. Wrong password?".into();
        }
        if let Some(fi) = self.non_open_error_info.error_format_index {
            return format!("Cannot open the file as [{}] archive", self.codecs.formats[fi].name);
        }
        "Cannot open the file as archive".into()
    }

    /// CArchiveLink::Open_Strict (Open3): opens `path` (or `op.stream`) with nested archives.
    /// Returns `Err(NotArchive)` (S_FALSE) when the file can't be opened as an archive; the
    /// link then holds `non_open_error_info`. Fatal errors (IO, Aborted) are returned as is.
    pub fn open(&mut self, path: &str, op: &OpenOptions, ui: &dyn OpenUi) -> Result<()> {
        let res = self.open2(path, op, ui);
        let fin = ui.open_finished();
        res?;
        fin?;
        if self.non_open_error_info.error_format_index.is_some() {
            return Err(SzError::NotArchive);
        }
        Ok(())
    }

    fn open2(&mut self, path: &str, op: &OpenOptions, ui: &dyn OpenUi) -> Result<()> {
        self.volumes_size = 0;
        self.volume_paths.clear();
        let (prefix, name) = if op.stream.is_none() && !op.std_in_mode {
            let full = std::path::absolute(Path::new(path)).unwrap_or_else(|_| PathBuf::from(path));
            let prefix = full.parent().map(Path::to_path_buf).unwrap_or_default();
            let name = full.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
            std::fs::metadata(&full)?;
            (prefix, name)
        } else {
            (PathBuf::new(), path.to_string())
        };
        let cb = OpenCallbackImp::new(ui, prefix.clone(), name, op.password.clone());
        if op.stream.is_some() || op.std_in_mode {
            cb.sub_archive_mode.store(true, Ordering::Relaxed);
        }
        let res = self.open_impl(path, op, &cb);
        self.password_was_asked = cb.password_was_asked.load(Ordering::Relaxed);
        self.password = cb.password.lock().unwrap().clone();
        res?;
        for (n, sz) in cb.volumes.lock().unwrap().iter() {
            self.volume_paths.push(prefix.join(n).to_string_lossy().into_owned());
            self.volumes_size += sz;
        }
        Ok(())
    }

    /// CArchiveLink::Open.
    fn open_impl(&mut self, path: &str, op: &OpenOptions, cb: &OpenCallbackImp) -> Result<()> {
        self.close();
        self.non_open_error_info = ArcErrorInfo::default();
        if op.types.len() >= 32 {
            return Err(SzError::Unsupported("too many types".into()));
        }
        let mut res_spec: Result<()>;
        loop {
            res_spec = Ok(());
            let open_type = if !op.types.is_empty() {
                if self.arcs.len() < op.types.len() {
                    op.types[op.types.len() - self.arcs.len() - 1].clone()
                } else {
                    let latest = op.types[0].clone();
                    if !latest.recursive {
                        break;
                    }
                    latest
                }
            } else {
                if self.arcs.len() >= 32 {
                    break;
                }
                OpenType::default()
            };

            if self.arcs.is_empty() {
                let stream: InStreamRef = if let Some(s) = &op.stream {
                    s.clone()
                } else if op.std_in_mode {
                    let mut buf = Vec::new();
                    std::io::Read::read_to_end(&mut std::io::stdin().lock(), &mut buf)?;
                    StdArc::new(MemInStream::new(buf))
                } else {
                    StdArc::new(FileInStream::open(path)?)
                };
                match open_stream(&op.codecs, &open_type, &op.excluded_formats, &op.props, path, stream, cb)? {
                    Ok(a) => {
                        let mut arc = a.arc;
                        arc.file_path = path.to_string();
                        self.arcs.push(arc);
                    }
                    Err(info) => {
                        self.non_open_error_info = info;
                        self.non_open_arc_path = path.to_string();
                        return Err(SzError::NotArchive);
                    }
                }
                continue;
            }

            if op.types.len() > self.arcs.len() {
                res_spec = Err(SzError::Unsupported(String::new()));
            }
            let arc = self.arcs.last_mut().unwrap();
            let main_subfile = match arc.archive.archive_property(PropId::MainSubfile) {
                Ok(PropValue::U32(v)) => v,
                _ => break,
            };
            if main_subfile >= arc.archive.num_items() {
                break;
            }
            // IInArchiveGetStream::GetStream; handlers that must decode the item first report
            // the bytes through the open callback and stop on a break.
            let sub_stream = match arc.archive.item_stream_with(main_subfile, cb) {
                Err(SzError::Aborted) => return Err(SzError::Aborted),
                Ok(Some(s)) => s,
                _ => break,
            };
            let arc2_path = arc.get_item_path(main_subfile)?;
            let zeros_tail = arc.is_item_bool(main_subfile, PropId::ZerosTailIsAllowed).unwrap_or(false);
            let mut ot = open_type.clone();
            ot.zeros_tail_is_allowed = zeros_tail;
            cb.sub_archive_mode.store(true, Ordering::Relaxed);
            let r = open_stream(&op.codecs, &ot, &[], &op.props, &arc2_path, sub_stream, cb)?;
            res_spec = if op.types.is_empty() { Ok(()) } else { Err(SzError::NotArchive) };
            match r {
                Err(info) => {
                    self.non_open_error_info = info;
                    self.non_open_arc_path = arc2_path;
                    break;
                }
                Ok(a) => {
                    let mut arc2 = a.arc;
                    arc2.subfile_index = Some(main_subfile);
                    arc2.mtime = self.arcs.last().unwrap().get_item_mtime(main_subfile)?;
                    self.arcs.push(arc2);
                }
            }
        }
        self.is_open = !self.arcs.is_empty();
        if let Err(SzError::Unsupported(_)) = &res_spec {
            return Err(SzError::NotArchive);
        }
        res_spec
    }
}

/// Simple API for the GUI: opens `path` with autodetection (or `opts.types`) and returns the
/// link. On failure, the error is `NotArchive` / `WrongPassword` (encrypted headers) or the
/// IO / abort error.
pub fn open_archive(path: &Path, opts: &OpenOptions, ui: &dyn OpenUi) -> Result<ArchiveLink> {
    let mut link = ArchiveLink::new(opts.codecs.clone());
    let p = path.to_string_lossy().into_owned();
    match link.open(&p, opts, ui) {
        Ok(()) => Ok(link),
        Err(SzError::NotArchive) if link.password_was_asked => Err(SzError::WrongPassword),
        Err(e) => Err(e),
    }
}

/// FileManager CPanel::OpenItemAsArchive (IInArchiveGetStream path): opens item `index` of
/// the top archive of `parent` as a nested archive, reading it through the handler's item
/// stream. Handlers that decode the item before returning the stream (gz, bz2, xz, 7z ...)
/// report the bytes to `ui` (`open_set_total` / `open_set_completed`) and stop with
/// `Err(Aborted)` when `ui` breaks. Returns `Err(Unsupported)` if the handler can't give a
/// seekable stream for the item; the caller then extracts the item to a temporary folder
/// (like 7-Zip's GUI) and opens that file with [`open_archive`].
pub fn open_item_as_archive(parent: &mut ArchiveLink, index: u32, opts: &OpenOptions, ui: &dyn OpenUi) -> Result<ArchiveLink> {
    let item_path = parent.item_path(index)?;
    let mtime = parent.top().get_item_mtime(index)?;
    let stream = {
        let cb = OpenCallbackImp::new(ui, PathBuf::new(), item_path.clone(), parent.password.clone());
        cb.sub_archive_mode.store(true, Ordering::Relaxed);
        parent.archive_mut().item_stream_with(index, &cb)?
    }
    .ok_or_else(|| SzError::Unsupported("the archive handler has no stream for this item".into()))?;
    let mut op = opts.clone();
    op.stream = Some(stream);
    op.std_in_mode = false;
    let mut link = ArchiveLink::new(opts.codecs.clone());
    match link.open(&item_path, &op, ui) {
        Ok(()) => {
            if let Some(top) = link.arcs.first_mut() {
                top.subfile_index = Some(index);
                top.mtime = mtime;
            }
            Ok(link)
        }
        Err(SzError::NotArchive) if link.password_was_asked => Err(SzError::WrongPassword),
        Err(e) => Err(e),
    }
}

/// Like [`open_archive`] but always returns the link (with error info) and the result.
pub fn open_archive_ex(path: &str, opts: &OpenOptions, ui: &dyn OpenUi) -> (ArchiveLink, Result<()>) {
    let mut link = ArchiveLink::new(opts.codecs.clone());
    let r = link.open(path, opts, ui);
    (link, r)
}

fn new_arc(codecs: &Codecs, index: usize, path: &str, stream: &InStreamRef, file_size: u64, props: &[Property]) -> Result<Arc> {
    let mut archive = (codecs.formats[index].create)();
    if !props.is_empty() {
        archive.set_open_properties(&convert_properties(props))?;
    }
    Ok(Arc {
        archive,
        in_stream: Some(stream.clone()),
        path: path.to_string(),
        file_path: String::new(),
        default_name: String::new(),
        format_index: index,
        subfile_index: None,
        mtime: None,
        error_info: ArcErrorInfo::default(),
        phy_size: None,
        offset: 0,
        avail_phy_size: file_size,
        file_size,
        arc_stream_offset: 0,
        is_tree: false,
        ask_deleted: false,
        ask_alt_stream: false,
        ask_aux: false,
        is_read_only: false,
    })
}

/// Calls the handler's Open. `Ok(true)` = opened, `Ok(false)` = S_FALSE (not an archive /
/// broken), `Err` = fatal.
fn try_open(arc: &mut Arc, stream: InStreamRef, limit: Option<u64>, cb: &OpenCallbackImp) -> Result<bool> {
    match arc.archive.open(stream, limit, cb) {
        Ok(()) => Ok(true),
        Err(e) if is_s_false(&e) => {
            // Handlers that report errors only through the result still mark the archive.
            let (f, d) = read_error_flags(arc.archive.archive_property(PropId::ErrorFlags));
            if !d {
                let flag = match e {
                    SzError::Headers(_) => error_flags::HEADERS_ERROR,
                    SzError::UnexpectedEnd => error_flags::UNEXPECTED_END,
                    SzError::Data(_) => error_flags::DATA_ERROR,
                    SzError::Crc => error_flags::CRC_ERROR,
                    SzError::Unsupported(_) => error_flags::UNSUPPORTED_METHOD,
                    SzError::WrongPassword => error_flags::HEADERS_ERROR,
                    _ => error_flags::IS_NOT_ARC,
                };
                arc.error_info.error_flags = flag;
                arc.error_info.error_flags_defined = flag != error_flags::IS_NOT_ARC;
                let _ = f;
            }
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// CArc::OpenStream / OpenStream2. Returns `Ok(Err(non_open_error_info))` for S_FALSE.
fn open_stream(
    codecs: &Codecs,
    mode: &OpenType,
    excluded: &[usize],
    props: &[Property],
    path: &str,
    stream: InStreamRef,
    cb: &OpenCallbackImp,
) -> Result<std::result::Result<OpenAttempt, ArcErrorInfo>> {
    let file_name = extract_file_name_from_path(path).to_string();
    let extension = match file_name.rfind('.') {
        Some(p) => file_name[p + 1..].to_string(),
        None => String::new(),
    };
    let nf = codecs.formats.len();
    let mut is_main_format = vec![false; nf];
    let max_start_offset = mode.max_start_offset.unwrap_or(MAX_CHECK_START_POSITION);
    let mut non_open = ArcErrorInfo::default();
    let file_size = stream.size()?;

    let mut order: Vec<usize> = Vec::new();
    let mut search_marker_in_handler = false;
    let mut is_forced = false;
    let num_main_types;
    let mut is_unknown_ext = false;
    let format_index = mode.format_index;

    if let Some(fi) = format_index {
        is_forced = true;
        order.push(fi);
        num_main_types = 1;
        is_main_format[fi] = true;
        search_marker_in_handler = true;
    } else {
        let mut num_finded = 0usize;
        let mut is_prearc_ext = false;
        let (mut is_zip, mut is_rar) = (false, false);
        {
            let b = extension.as_bytes();
            if let Some(&c) = b.first()
                && matches!(c, b'z' | b'Z' | b'r' | b'R')
                && b.len() > 1
                && b[1..].iter().all(u8::is_ascii_digit)
            {
                if c == b'z' || c == b'Z' {
                    is_zip = true;
                } else {
                    is_rar = true;
                }
            }
        }
        for i in 0..nf {
            let ai = codecs.formats[i];
            if !mode.can_return_arc && codecs.is_split(i) {
                continue;
            }
            if excluded.contains(&i) {
                continue;
            }
            if is_pre_arc_format(ai) {
                is_prearc_ext = true;
            }
            if find_extension(ai, &extension).is_some() || (is_zip && codecs.is_zip(i)) || (is_rar && codecs.is_rar(i)) {
                order.insert(num_finded, i);
                num_finded += 1;
                is_main_format[i] = true;
            } else {
                order.push(i);
            }
        }
        if order.len() >= 2 {
            let mut head = vec![0u8; 1 << 10];
            let n = stream.read_full_at(0, &mut head)?;
            head.truncate(n);
            let mut order2: Vec<usize> = Vec::new();
            let mut slots: Vec<Option<usize>> = order.iter().map(|&x| Some(x)).collect();
            if num_finded == 0 || extension.eq_ignore_ascii_case("exe") {
                // signature search was here
            } else if extension == "000" || extension == "001" {
                if let Some(pos) = order.iter().position(|&i| codecs.formats[i].name.eq_ignore_ascii_case("rar")) {
                    let k_rar = [0x52u8, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00];
                    if head.len() >= 16 && test_signature(&head, &k_rar) && head[9] == 0x73 && head[10] & 1 != 0 {
                        order2.push(order[pos]);
                        slots[pos] = None;
                        if pos >= num_finded {
                            num_finded += 1;
                        }
                    }
                }
            } else {
                if n == 0 {
                    return Ok(Err(non_open));
                }
                for slot in slots.iter_mut().take(num_finded) {
                    if let Some(idx) = *slot
                        && codecs.formats[idx].has_flag(arc_flags::BACKWARD_OPEN)
                    {
                        order2.push(idx);
                        *slot = None;
                    }
                }
                // MakeCheckOrder(NULL, 0) and MakeCheckOrder(data)
                for data in [&[][..], &head[..]] {
                    for slot in slots.iter_mut().take(num_finded) {
                        let Some(idx) = *slot else { continue };
                        let ai = codecs.formats[idx];
                        if ai.signature_offset == 0 {
                            if ai.signatures.is_empty() {
                                if !data.is_empty() {
                                    continue;
                                }
                            } else if !ai.signatures.iter().any(|s| s.len() <= data.len() && test_signature(data, s)) {
                                continue;
                            }
                        }
                        order2.push(idx);
                        *slot = None;
                    }
                }
            }
            order2.extend(slots.into_iter().flatten());
            order = order2;
        }
        if order.len() >= 2 {
            let i_iso = order.iter().position(|&i| codecs.formats[i].name.eq_ignore_ascii_case("iso"));
            let i_udf = order.iter().position(|&i| codecs.formats[i].name.eq_ignore_ascii_case("udf"));
            if let (Some(a), Some(b)) = (i_iso, i_udf)
                && b > a
            {
                order.swap(a, b);
            }
        }
        num_main_types = num_finded;
        is_unknown_ext = num_main_types == 0 || is_prearc_ext;
    }

    let mut skip_frontal = vec![false; nf];

    // ---------- OPEN main type by extension ----------
    if mode.can_return_arc {
        let num_check = if format_index.is_some() { num_main_types } else { order.len() };
        for (i, &fi) in order.iter().enumerate().take(num_check) {
            let ai = codecs.formats[fi];
            let mut exact_only = false;
            if i >= num_main_types {
                if !ai.has_flag(arc_flags::BACKWARD_OPEN) {
                    continue;
                }
                exact_only = true;
            }
            cb.open_set_total(None, Some(file_size));
            let mut arc = new_arc(codecs, fi, path, &stream, file_size, props)?;
            let limit = if !exact_only && search_marker_in_handler { Some(max_start_offset) } else { Some(0) };
            let ok = try_open(&mut arc, stream.clone(), limit, cb)?;
            let saved_flags = arc.error_info.clone();
            arc.read_basic_props(0, ok);
            if !ok && !arc.error_info.error_flags_defined && saved_flags.error_flags_defined {
                arc.error_info.error_flags = saved_flags.error_flags;
                arc.error_info.error_flags_defined = true;
            }
            if !ok {
                let is_arc = arc.error_info.is_arc_after_non_open();
                if !mode.can_return_parser || !is_arc {
                    skip_frontal[fi] = true;
                }
                if exact_only {
                    continue;
                }
                if i == 0 && num_main_types == 1 {
                    let mut e = arc.error_info.clone();
                    e.error_format_index = Some(fi);
                    non_open = e;
                    if !mode.can_return_parser && is_arc && !is_pre_arc_format(ai) {
                        return Ok(Err(non_open));
                    }
                }
                continue;
            }
            let spec = mode.get_spec(is_forced, is_main_format[fi], is_unknown_ext);
            let mut there_is_tail = arc.error_info.there_is_tail;
            if there_is_tail && mode.zeros_tail_is_allowed {
                let off = (arc.offset + arc.phy_size.unwrap_or(0) as i64) as u64;
                check_zeros_tail(&stream, &mut arc, off)?;
                if arc.error_info.ignore_tail {
                    there_is_tail = false;
                }
            }
            if arc.offset > 0
                && (exact_only
                    || !search_marker_in_handler
                    || !spec.can_return_non_start()
                    || mode.max_start_offset.is_some_and(|m| arc.offset as u64 > m))
            {
                continue;
            }
            if there_is_tail {
                if arc.offset > 0 {
                    if !spec.can_return_mid {
                        continue;
                    }
                } else if !spec.can_return_frontal {
                    continue;
                }
            }
            if (arc.offset > 0 || there_is_tail) && format_index.is_none() && is_pre_arc_format(ai) {
                continue;
            }
            arc.error_info.error_format_index = non_open.error_format_index;
            return Ok(Ok(finish_open(codecs, arc)));
        }
    }

    if let Some(format_index) = format_index
        && !mode.can_return_parser
    {
        if let Some(m) = mode.max_start_offset {
            if m == 0 {
                return Ok(Err(non_open));
            }
        } else {
            let ai = codecs.formats[format_index];
            if find_extension(ai, &extension).is_some() && ai.has_flag(arc_flags::FIND_SIGNATURE) && search_marker_in_handler {
                return Ok(Err(non_open));
            }
        }
    }

    // ---------- Check all possible START archives ----------
    let buf_size = (1usize << 20).min(file_size as usize);
    let mut buf = vec![0u8; buf_size];
    let processed = stream.read_full_at(0, &mut buf)?;
    if processed == 0 {
        return Ok(Err(non_open));
    }
    buf.truncate(processed);
    let end_of_file = processed as u64 >= file_size || processed < buf_size;
    {
        let mut sorted: Vec<usize> = Vec::new();
        let mut split_index = None;
        for &form in &order {
            if skip_frontal[form] {
                continue;
            }
            let ai = codecs.formats[form];
            if codecs.is_split(form) {
                split_index = Some(form);
                continue;
            }
            if ai.has_flag(arc_flags::BY_EXT_ONLY_OPEN) {
                continue;
            }
            if let Some(f) = ai.is_arc {
                match f(&buf) {
                    IsArcResult::No => continue,
                    IsArcResult::NeedMoreInput if end_of_file => continue,
                    _ => {}
                }
                sorted.insert(0, form);
                continue;
            }
            let mut need_check = ai.signatures.is_empty()
                || ai.has_flag(arc_flags::PURE_START_OPEN)
                || ai.has_flag(arc_flags::START_OPEN)
                || ai.has_flag(arc_flags::BACKWARD_OPEN);
            let mut matched = false;
            for sig in ai.signatures {
                let off = ai.signature_offset as usize;
                if buf.len() < off + sig.len() {
                    if !end_of_file {
                        need_check = true;
                    }
                } else if &buf[off..off + sig.len()] == *sig {
                    matched = true;
                    break;
                }
            }
            if matched {
                sorted.insert(0, form);
                continue;
            }
            if need_check {
                sorted.push(form);
            }
        }
        if let Some(s) = split_index {
            sorted.insert(0, s);
        }
        for &fi in &sorted {
            let ai = codecs.formats[fi];
            cb.open_set_total(None, Some(file_size));
            let mut arc = new_arc(codecs, fi, path, &stream, file_size, props)?;
            let ok = try_open(&mut arc, stream.clone(), Some(0), cb)?;
            if !ok {
                skip_frontal[fi] = true;
                continue;
            }
            arc.read_basic_props(0, true);
            if arc.offset > 0 {
                continue;
            }
            if mode.can_return_arc {
                let spec = mode.get_spec(is_forced, is_main_format[fi], is_unknown_ext);
                let mut open_cur = false;
                if !arc.error_info.there_is_tail {
                    open_cur = true;
                } else {
                    if mode.zeros_tail_is_allowed {
                        let off = arc.phy_size.unwrap_or(0);
                        check_zeros_tail(&stream, &mut arc, off)?;
                        if arc.error_info.ignore_tail {
                            open_cur = true;
                        }
                    }
                    if !open_cur {
                        open_cur = spec.can_return_frontal;
                        if format_index.is_none() && is_pre_arc_format(ai) {
                            open_cur = false;
                        }
                    }
                }
                if open_cur {
                    arc.error_info.error_format_index = non_open.error_format_index;
                    return Ok(Ok(finish_open(codecs, arc)));
                }
            }
            skip_frontal[fi] = true;
        }
    }

    // ---------- PARSER (signature scan for SFX / archives with a stub) ----------
    if !mode.can_return_arc {
        return Ok(Err(non_open));
    }
    let scan_limit = max_start_offset.min(file_size.saturating_sub(1));
    // candidate (format, signature) list
    let mut cands: Vec<(usize, &'static [u8])> = Vec::new();
    for &fi in &order {
        let ai = codecs.formats[fi];
        if ai.has_flag(arc_flags::BY_EXT_ONLY_OPEN) {
            continue;
        }
        for sig in ai.signatures {
            if sig.len() >= 2 {
                cands.push((fi, sig));
            }
        }
    }
    if cands.is_empty() {
        return Ok(Err(non_open));
    }
    let max_sig = cands.iter().map(|c| c.1.len() + codecs.formats[c.0].signature_offset as usize).max().unwrap_or(0);
    const CHUNK: usize = 1 << 20;
    let mut pos: u64 = 1;
    let mut chunk = vec![0u8; CHUNK + max_sig];
    while pos <= scan_limit {
        cb.check_break()?;
        let n = stream.read_full_at(pos, &mut chunk)?;
        if n < 2 {
            break;
        }
        let scan_n = (n.saturating_sub(1)).min(CHUNK).min((scan_limit - pos + 1) as usize);
        let mut found: Option<(u64, usize)> = None;
        'outer: for k in 0..scan_n {
            let b0 = chunk[k];
            for &(fi, sig) in &cands {
                if sig[0] != b0 {
                    continue;
                }
                let ai = codecs.formats[fi];
                let abs = pos + k as u64;
                if abs < ai.signature_offset as u64 {
                    continue;
                }
                if k + sig.len() > n || &chunk[k..k + sig.len()] != sig {
                    continue;
                }
                let start = abs - ai.signature_offset as u64;
                if start == 0 && skip_frontal[fi] {
                    continue;
                }
                if let Some(f) = ai.is_arc {
                    let mut tmp = vec![0u8; 1 << 16];
                    let m = stream.read_full_at(start, &mut tmp)?;
                    match f(&tmp[..m]) {
                        IsArcResult::No => continue,
                        IsArcResult::NeedMoreInput if start + (m as u64) >= file_size => continue,
                        _ => {}
                    }
                }
                let sub: InStreamRef = StdArc::new(SubInStream::new(stream.clone(), start, file_size - start));
                let mut arc = new_arc(codecs, fi, path, &stream, file_size, props)?;
                arc.file_size = file_size - start;
                cb.offset.store(start, Ordering::Relaxed);
                let ok = try_open(&mut arc, sub.clone(), Some(0), cb)?;
                cb.offset.store(0, Ordering::Relaxed);
                arc.read_basic_props(0, ok);
                if !ok {
                    if !mode.can_return_parser && format_index.is_none() && arc.error_info.is_arc_after_non_open() {
                        let mut e = arc.error_info.clone();
                        e.error_format_index = Some(fi);
                        return Ok(Err(e));
                    }
                    continue;
                }
                if arc.phy_size == Some(0) {
                    continue;
                }
                let spec = mode.get_spec(is_forced, is_main_format[fi], is_unknown_ext);
                let mut there_is_tail = arc.error_info.there_is_tail;
                if there_is_tail && mode.zeros_tail_is_allowed {
                    let off = (arc.offset + arc.phy_size.unwrap_or(0) as i64) as u64;
                    check_zeros_tail(&sub, &mut arc, off)?;
                    if arc.error_info.ignore_tail {
                        there_is_tail = false;
                    }
                }
                let item_offset = start as i64 + arc.offset;
                let mut open_cur = if item_offset != 0 {
                    if there_is_tail { spec.can_return_mid } else { spec.can_return_tail }
                } else {
                    !there_is_tail || spec.can_return_frontal || format_index.is_some()
                };
                if !open_cur && !there_is_tail && spec.can_return_tail {
                    open_cur = true;
                }
                if open_cur && arc.phy_size.is_some() {
                    arc.arc_stream_offset = start;
                    arc.in_stream = Some(sub);
                    arc.error_info.error_format_index = non_open.error_format_index;
                    return Ok(Ok(finish_open(codecs, arc)));
                }
                // skip over this archive
                found = Some((start + arc.phy_size.unwrap_or(1).max(1), fi));
                break 'outer;
            }
        }
        match found {
            Some((next, _)) => pos = next.max(pos + 1),
            None => pos += scan_n.max(1) as u64,
        }
    }
    Ok(Err(non_open))
}

/// CArc::CheckZerosTail.
fn check_zeros_tail(stream: &InStreamRef, arc: &mut Arc, offset: u64) -> Result<()> {
    let size = stream.size()?;
    if offset > size {
        return Ok(());
    }
    let mut pos = offset;
    let mut buf = vec![0u8; 1 << 16];
    while pos < size {
        let n = stream.read_at(pos, &mut buf)?;
        if n == 0 {
            break;
        }
        if buf[..n].iter().any(|&b| b != 0) {
            return Ok(());
        }
        pos += n as u64;
    }
    arc.error_info.ignore_tail = true;
    Ok(())
}

fn finish_open(codecs: &Codecs, mut arc: Arc) -> OpenAttempt {
    arc.read_ask_flags();
    arc.set_default_name(codecs);
    OpenAttempt { arc }
}

/// Sets the archive file mtime (CArc::MTime) from the file system (used for items without
/// a modification time).
pub fn set_arc_mtime_from_file(arc: &mut Arc, path: &Path) {
    if let Ok(md) = std::fs::metadata(path)
        && let Ok(t) = md.modified()
    {
        arc.mtime = Some(FileTime::from_system(t));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn complex_size() {
        assert_eq!(parse_complex_size("10"), Some(10));
        assert_eq!(parse_complex_size("1k"), Some(1024));
        assert_eq!(parse_complex_size("2m"), Some(2 << 20));
        assert_eq!(parse_complex_size("1x"), None);
        assert_eq!(parse_complex_size("k"), None);
    }
    #[test]
    fn alt_colon() {
        assert_eq!(find_alt_stream_colon_in_path("a/b:c"), Some(3));
        assert_eq!(find_alt_stream_colon_in_path("a:b/c"), None);
    }
    #[test]
    fn flags() {
        assert_eq!(error_flags_strings(error_flags::HEADERS_ERROR | error_flags::CRC_ERROR), vec!["Headers Error", "CRC Error"]);
    }
}
