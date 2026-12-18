//! Port of 7z2606-src/CPP/7zip/UI/Common/ArchiveExtractCallback.cpp (+ ExtractMode.h,
//! CPP/7zip/Common/FilePathAutoRename.cpp).
//!
//! Turns archive items into files: path processing (full / current / no paths, removal of
//! eliminated prefixes), path sanitizing (`correct_fs_path`, never writes outside the output
//! directory), overwrite modes, timestamps, unix mode bits, symbolic / hard links (created at
//! the end, after the "dangerous link" checks of 7-Zip 26), directory timestamps.
//!
//! Differences from 7-Zip (documented):
//! * the handler may call this callback from several threads (parallel zip extraction), so
//!   per-item state is kept in a map keyed by item index; file creation / overwrite prompts are
//!   serialized;
//! * when `keep_broken` is false (default), a file whose extraction failed (CRC / data error)
//!   is deleted. 7-Zip keeps such files; `rzz -kb` restores that behaviour.

use crate::extracting_file_path::{correct_alt_stream_name, correct_fs_path, get_correct_fs_file_name, make_path_from_parts};
use crate::hash_calc::{HashBundle, ItemHasher};
use crate::open_archive::{Arc, ReadArcItem};
use crate::ui::{ExtractUi, OverwriteAnswer, OverwriteFileInfo};
use crate::wildcard::{CensorNode, compare_file_names, split_path_to_parts};
use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc as StdArc, Mutex, OnceLock};
use sz_core::prop::attrib;
use sz_core::{AskMode, ExtractCallback, FileTime, OpResult, Progress, PropId, PropValue, Result, SzError};

const CANT_AUTO_RENAME: &str = "Cannot create file with auto name";
const CANT_RENAME_FILE: &str = "Cannot rename existing file";
const CANT_DELETE_OUTPUT_FILE: &str = "Cannot delete output file";
const CANT_DELETE_OUTPUT_DIR: &str = "Cannot delete output folder";
const CANT_OPEN_OUT_FILE: &str = "Cannot open output file";
const CANT_CREATE_HARD_LINK: &str = "Cannot create hard link";
const CANT_CREATE_SYM_LINK: &str = "Cannot create symbolic link";
const HARD_LINK_TO_SYM_LINK_IGNORED: &str = "Hard link to symbolic link was ignored";
const CANT_DELETE_FILE_FOR_SYM_LINK: &str = "Cannot delete file for symbolic link creation";
const CANT_DELETE_DIR_FOR_SYM_LINK: &str = "Cannot delete directory for symbolic link creation";

/// k_LinkDataSize_LIMIT.
const LINK_DATA_SIZE_LIMIT: u64 = 1 << 12;
/// k_DangLevel_MAX_for_Link_over_Link.
const DANG_LEVEL_MAX_FOR_LINK_OVER_LINK: u32 = 9;

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;

/// NExtract::NPathMode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathMode {
    FullPaths,
    CurPaths,
    NoPaths,
    AbsPaths,
    NoPathsAlt,
}

/// NExtract::NOverwriteMode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverwriteMode {
    Ask,
    Overwrite,
    Skip,
    Rename,
    RenameExisting,
}

/// CExtractNtOptions (the parts that apply to macOS).
#[derive(Debug, Clone)]
pub struct ExtractNtOptions {
    pub sym_links: bool,
    pub hard_links: bool,
    pub alt_streams: bool,
    /// `-snc`: '_' instead of ':' between the file name and the alt stream name.
    pub replace_colon_for_alt_stream: bool,
    /// `-snld` level; 7-Zip default is 5. Values >= 20 disable all link checks.
    pub sym_links_dangerous_level: u32,
    pub pre_allocate_out_file: bool,
    /// Keep partially extracted files after a data / CRC error (7-Zip always keeps them).
    pub keep_broken: bool,
}

impl Default for ExtractNtOptions {
    fn default() -> Self {
        ExtractNtOptions {
            sym_links: true,
            hard_links: true,
            alt_streams: true,
            replace_colon_for_alt_stream: false,
            sym_links_dangerous_level: 5,
            pre_allocate_out_file: false,
            keep_broken: false,
        }
    }
}

/// g_umask.mask = ~umask & 0777 (determined once by probing; std has no umask()).
pub fn umask_mask() -> u32 {
    static MASK: OnceLock<u32> = OnceLock::new();
    *MASK.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("rzz-umask-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = fs::remove_dir(&dir);
        let m = match fs::DirBuilder::new().mode(0o777).create(&dir) {
            Ok(()) => {
                let m = fs::metadata(&dir).map(|md| md.mode() & 0o777).unwrap_or(0o755);
                let _ = fs::remove_dir(&dir);
                m
            }
            Err(_) => 0o755,
        };
        m & 0o777
    })
}

/// CLinkLevelsInfo.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinkLevelsInfo {
    pub is_absolute: bool,
    pub parent_dir_dots_after_non_parent: bool,
    pub low_level: i32,
    pub final_level: i32,
}

impl LinkLevelsInfo {
    pub fn parse(path: &str) -> Self {
        let mut r = LinkLevelsInfo { is_absolute: path.starts_with('/'), ..Default::default() };
        let mut non_parent_dir = false;
        let mut level = 0i32;
        for (i, s) in split_path_to_parts(path).iter().enumerate() {
            if s.is_empty() {
                if i == 0 {
                    r.is_absolute = true;
                }
                continue;
            }
            if s == "." {
                continue;
            }
            if s == ".." {
                if r.is_absolute || non_parent_dir {
                    r.parent_dir_dots_after_non_parent = true;
                }
                level -= 1;
                if r.low_level > level {
                    r.low_level = level;
                }
            } else {
                non_parent_dir = true;
                level += 1;
            }
        }
        r.final_level = level;
        r
    }
}

/// IsSafePath: relative, never goes above its start, and names something below it.
pub fn is_safe_path(path: &str) -> bool {
    let li = LinkLevelsInfo::parse(path);
    !li.is_absolute && li.low_level >= 0 && li.final_level > 0
}

/// CensorNode_CheckPath2 / CensorNode_CheckPath: an alt stream is also matched as
/// "name:stream".
pub fn censor_node_check_path(node: &CensorNode, item: &ReadArcItem) -> bool {
    let mut found = false;
    let mut include = false;
    if let Some(inc) = node.check_path_vect(&item.path_parts, !item.main_is_dir) {
        include = inc;
        if !inc || !item.is_alt_stream {
            return inc;
        }
        found = true;
    }
    if !item.is_alt_stream {
        return false;
    }
    let mut parts2 = item.path_parts.clone();
    if parts2.is_empty() {
        parts2.push(String::new());
    }
    let back = parts2.last_mut().unwrap();
    back.push(':');
    back.push_str(&item.alt_stream_name);
    if let Some(inc2) = node.check_path_vect(&parts2, true) {
        return inc2;
    }
    found && include
}

/// CArchiveExtractCallback::CorrectPathParts (removePartsForAltStreams is false in the console
/// and in Extract.cpp).
fn correct_path_parts(item: &mut ReadArcItem, path_mode: PathMode, keep_and_replace_empty_dir_prefixes: bool, replace_colon: bool) {
    let parts = &mut item.path_parts;
    if !item.is_alt_stream || !parts.is_empty() || path_mode != PathMode::NoPathsAlt {
        correct_fs_path(path_mode == PathMode::AbsPaths, keep_and_replace_empty_dir_prefixes, parts, item.main_is_dir);
    }
    if item.is_alt_stream {
        let mut s = item.alt_stream_name.clone();
        correct_alt_stream_name(&mut s);
        let mut need_colon = true;
        if parts.is_empty() {
            parts.push(String::new());
            if path_mode == PathMode::NoPathsAlt {
                s = get_correct_fs_file_name(&s);
                need_colon = false;
            }
        }
        let name = parts.last_mut().unwrap();
        if need_colon {
            name.push(if replace_colon { '_' } else { ':' });
        }
        name.push_str(&s);
    }
}

/// AutoRenamePath: "name.ext" -> "name_N.ext" with the smallest free N (binary search like
/// 7-Zip).
pub fn auto_rename_path(path: &str) -> Option<String> {
    let dot = path.rfind('.');
    let slash = path.rfind('/');
    let (mut name, ext) = match dot {
        Some(d) if slash.map_or(d > 0, |s| d > s + 1) => (path[..d].to_string(), path[d..].to_string()),
        _ => (path.to_string(), String::new()),
    };
    name.push('_');
    let make = |v: u32| format!("{name}{v}{ext}");
    let exists = |p: &str| fs::symlink_metadata(p).is_ok();
    let (mut left, mut right) = (1u32, 1u32 << 30);
    while left != right {
        let mid = (left + right) / 2;
        if exists(&make(mid)) {
            left = mid + 1;
        } else {
            right = mid;
        }
    }
    let p = make(right);
    if exists(&p) { None } else { Some(p) }
}

/// CLinkInfo.
#[derive(Debug, Clone, Default)]
pub struct LinkInfo {
    pub is_hard_link: bool,
    pub is_relative: bool,
    pub link_path: String,
    /// k_LinkType_WSL (from a WSL reparse point).
    pub is_wsl: bool,
    /// k_LinkType_Junction (from a mount-point reparse point).
    pub is_junction: bool,
    /// The path is a Windows path (from reparse data or a "\\??\\" prefix): its root prefixes
    /// are removed by GetRootPrefixSize_WINDOWS.
    pub is_windows_path: bool,
}

impl LinkInfo {
    /// Parse_from_LinuxData.
    pub fn parse_from_linux_data(data: &[u8]) -> Option<LinkInfo> {
        if data.len() as u64 >= LINK_DATA_SIZE_LIMIT {
            return None;
        }
        let s = std::str::from_utf8(data).ok()?;
        if s.is_empty() {
            return None;
        }
        Some(LinkInfo { is_hard_link: false, is_relative: !s.starts_with('/'), link_path: s.to_string(), ..Default::default() })
    }

    /// Remove_AbsPathPrefixes.
    fn remove_abs_path_prefixes(&mut self) {
        while !self.link_path.is_empty() {
            let mut n = 0;
            if !self.is_wsl {
                n = if self.is_windows_path {
                    get_root_prefix_size_windows(self.link_path.as_bytes())
                } else {
                    usize::from(self.link_path.starts_with('/'))
                };
            }
            if n == 0 {
                if !self.link_path.starts_with('/') {
                    break;
                }
                n = 1;
            }
            self.is_relative = false;
            self.link_path.replace_range(..n, "");
        }
    }

    /// Normalize_to_RelativeSafe.
    pub fn normalize_to_relative_safe(&mut self, remove_path_parts: &[String]) {
        // RemoveRedundantPathSeparators (keeps "//" at the start)
        let mut out = String::with_capacity(self.link_path.len());
        for c in self.link_path.chars() {
            if c == '/' && out.len() >= 2 && out.ends_with('/') {
                continue;
            }
            out.push(c);
        }
        self.link_path = out;
        self.remove_abs_path_prefixes();
        if self.link_path.is_empty() || self.is_relative || remove_path_parts.is_empty() {
            return;
        }
        let mut parts = split_path_to_parts(&self.link_path);
        let bad_prefix = remove_path_parts
            .iter()
            .enumerate()
            .any(|(i, r)| i >= parts.len() || compare_file_names(r, &parts[i]) != std::cmp::Ordering::Equal);
        if !bad_prefix {
            parts.drain(..remove_path_parts.len());
        }
        self.link_path = make_path_from_parts(&parts);
        self.remove_abs_path_prefixes();
    }
}

/// IsDrivePath ("c:/", only '/' is a separator outside Windows).
fn is_drive_path(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'/'
}

/// NName::GetRootPrefixSize_WINDOWS (FileName.cpp) with '/' as the separator: device paths
/// "//./", super paths "//?/c:/" "//?/UNC/server/share/", drive paths "c:/", network paths
/// "//server/share/" and "/".
fn get_root_prefix_size_windows(s: &[u8]) -> usize {
    let at = |i: usize| s.get(i).copied().unwrap_or(0);
    let is_sep = |c: u8| c == b'/';
    let find_separ = |from: usize| s.get(from..).and_then(|t| t.iter().position(|&c| is_sep(c)));
    // GetRootPrefixSize_Of_NetworkPath: "server/share/"
    let network = |from: usize| -> usize {
        let Some(pos) = find_separ(from) else { return 0 };
        let Some(pos2) = find_separ(from + pos + 1) else { return 0 };
        pos + pos2 + 2
    };
    if is_sep(at(0)) && is_sep(at(1)) && at(2) == b'.' && is_sep(at(3)) {
        return 4; // kDevicePathPrefixSize
    }
    if is_sep(at(0)) && is_sep(at(1)) && at(2) == b'?' && is_sep(at(3)) {
        // GetRootPrefixSize_Of_SuperPath
        if at(4) | 0x20 == b'u' && at(5) | 0x20 == b'n' && at(6) | 0x20 == b'c' && is_sep(at(7)) {
            let size = network(8);
            return if size == 0 { 0 } else { 8 + size };
        }
        return match find_separ(4) {
            Some(pos) => 4 + pos + 1,
            None => 0,
        };
    }
    // GetRootPrefixSize_Of_SimplePath
    if at(0).is_ascii_alphabetic() && at(1) == b':' && is_sep(at(2)) {
        return 3;
    }
    if !is_sep(at(0)) {
        return 0;
    }
    if at(1) == 0 || !is_sep(at(1)) {
        return 1;
    }
    let size = network(2);
    if size == 0 { 0 } else { 2 + size }
}

/// CProcessedFileInfo.
#[derive(Debug, Clone, Default)]
pub struct ProcessedFileInfo {
    pub attrib: Option<u32>,
    pub ctime: Option<FileTime>,
    pub atime: Option<FileTime>,
    pub mtime: Option<FileTime>,
}

impl ProcessedFileInfo {
    fn set_from_posix_attrib(&mut self, a: u32) {
        self.attrib = Some((a << 16) | attrib::UNIX_EXTENSION);
    }
    pub fn is_linux_sym_link(&self) -> bool {
        matches!(self.attrib, Some(a) if (a >> 16) & S_IFMT == S_IFLNK)
    }
}

/// Item properties read before extraction (the handler is borrowed mutably during
/// `extract`, so everything the callback needs is collected up front).
#[derive(Debug, Clone, Default)]
pub struct PreItem {
    pub item: ReadArcItem,
    pub fi: ProcessedFileInfo,
    pub size: Option<u64>,
    pub encrypted: bool,
    pub is_anti: bool,
    pub position: Option<u64>,
    pub link: LinkInfo,
    /// Archive_Get_HardLinkNode: `(StreamId, INode)` when the archive reports kpidINode
    /// (Ask_INode) and the item has an iNode.
    pub hard_link_node: Option<HardLinkNode>,
}

/// CHardLinkNode: items with equal `(stream_id, inode)` are hard links to one file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HardLinkNode {
    pub stream_id: u64,
    pub inode: u64,
}

/// CHardLinks: sorted ids of the iNodes shared by 2+ items and the disk path of the first
/// extracted item of each.
#[derive(Debug, Default)]
struct HardLinks {
    ids: Vec<HardLinkNode>,
    links: Vec<String>,
}

/// Reads the per-item properties of `indices` (or all items).
pub fn read_pre_items(arc: &Arc, indices: Option<&[u32]>) -> Result<HashMap<u32, PreItem>> {
    let a = arc.archive.as_ref();
    let mut map = HashMap::new();
    let all: Vec<u32>;
    let list = match indices {
        Some(l) => l,
        None => {
            all = (0..a.num_items()).collect();
            &all
        }
    };
    map.reserve(list.len());
    let get_time = |i: u32, p: PropId| -> Result<Option<FileTime>> {
        match a.item_property(i, p)? {
            PropValue::Time(t) => Ok(Some(t)),
            PropValue::Empty => Ok(None),
            _ => Err(SzError::Other("E_FAIL".into())),
        }
    };
    // Ask_INode (kpidINode archive property)
    let ask_inode = matches!(a.archive_property(PropId::INode), Ok(PropValue::Bool(true)));
    for &i in list {
        let item = arc.get_item(i, false)?;
        let hard_link_node = if ask_inode {
            // Archive_Get_HardLinkNode
            match a.item_property(i, PropId::INode)?.as_u64() {
                Some(inode) => {
                    let stream_id = a.item_property(i, PropId::StreamId)?.as_u64().unwrap_or(u64::MAX);
                    Some(HardLinkNode { stream_id, inode })
                }
                None => None,
            }
        } else {
            None
        };
        let mut fi = ProcessedFileInfo::default();
        match a.item_property(i, PropId::PosixAttrib)? {
            PropValue::U32(v) => fi.set_from_posix_attrib(v),
            PropValue::Empty => {}
            _ => return Err(SzError::Other("E_FAIL".into())),
        }
        match a.item_property(i, PropId::Attrib)? {
            PropValue::U32(v) => fi.attrib = Some(v),
            PropValue::Empty => {}
            _ => return Err(SzError::Other("E_FAIL".into())),
        }
        fi.ctime = get_time(i, PropId::CTime)?;
        fi.atime = get_time(i, PropId::ATime)?;
        fi.mtime = get_time(i, PropId::MTime)?;
        let position = match a.item_property(i, PropId::Position)? {
            PropValue::U64(v) => Some(v),
            PropValue::Empty => None,
            _ => return Err(SzError::Other("E_FAIL".into())),
        };
        // ReadLink
        let mut link = LinkInfo::default();
        if let PropValue::Str(s) = a.item_property(i, PropId::HardLink)? {
            link = LinkInfo { is_hard_link: true, is_relative: false, link_path: s, ..Default::default() };
        }
        if let PropValue::Str(s) = a.item_property(i, PropId::SymLink)? {
            link = LinkInfo { is_hard_link: false, is_relative: true, link_path: s, ..Default::default() };
        }
        if !link.link_path.is_empty() {
            // rar5 returns absolute kpidSymLink paths with a "\??\" prefix ("/??/" here)
            if link.link_path.starts_with("/??/") {
                link.is_relative = false;
                link.link_path.replace_range(1..2, "/");
                link.is_windows_path = true;
                if link.link_path.len() >= 8 && link.link_path[..8].eq_ignore_ascii_case("//?/UNC/") {
                    // "\\?\UNC\path" -> "\\path"
                    link.link_path.replace_range(..6, "");
                    link.link_path.replace_range(..1, "/");
                } else if is_drive_path(&link.link_path[4..]) {
                    link.link_path.replace_range(..4, "");
                }
            }
        } else if a.raw_prop_ids().contains(&PropId::NtReparse)
            && let PropValue::Bytes(data) = a.item_property(i, PropId::NtReparse)?
            && !data.is_empty()
        {
            // Parse_from_WindowsReparseData (a parse failure is ignored)
            if let Some(r) = crate::prop_id_utils::parse_reparse_link(&data) {
                link = LinkInfo {
                    is_hard_link: false,
                    is_relative: r.is_relative,
                    link_path: r.path,
                    is_wsl: r.is_wsl,
                    is_junction: r.is_junction,
                    is_windows_path: !r.is_wsl,
                };
            }
        }
        map.insert(
            i,
            PreItem {
                item,
                fi,
                size: a.item_property(i, PropId::Size)?.as_u64(),
                encrypted: matches!(a.item_property(i, PropId::Encrypted)?, PropValue::Bool(true)),
                is_anti: matches!(a.item_property(i, PropId::IsAnti)?, PropValue::Bool(true)),
                position,
                link,
                hard_link_node,
            },
        );
    }
    Ok(map)
}

/// What the output writer leaves behind when the handler drops it.
#[derive(Default)]
struct WriterSlot {
    file: Option<fs::File>,
    mem: Option<Vec<u8>>,
    processed: u64,
    error: Option<io::Error>,
    hasher: Option<ItemHasher>,
}

/// Output stream given to the handler: file (buffered) / memory (link data) / stdout / sink,
/// optionally hashed (COutStreamWithHash).
struct OutWriter {
    target: OutTarget,
    hasher: Option<ItemHasher>,
    processed: u64,
    slot: StdArc<Mutex<WriterSlot>>,
}

enum OutTarget {
    File(io::BufWriter<fs::File>),
    Mem(Vec<u8>),
    StdOut,
    Null,
    Taken,
}

impl Write for OutWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = match &mut self.target {
            OutTarget::File(f) => f.write(buf)?,
            OutTarget::Mem(m) => {
                m.extend_from_slice(buf);
                buf.len()
            }
            OutTarget::StdOut => io::stdout().lock().write(buf)?,
            OutTarget::Null | OutTarget::Taken => buf.len(),
        };
        if let Some(h) = &mut self.hasher {
            h.update(&buf[..n]);
        }
        self.processed += n as u64;
        Ok(n)
    }
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        match &mut self.target {
            OutTarget::File(f) => f.write_all(buf)?,
            OutTarget::Mem(m) => m.extend_from_slice(buf),
            OutTarget::StdOut => io::stdout().lock().write_all(buf)?,
            OutTarget::Null | OutTarget::Taken => {}
        }
        if let Some(h) = &mut self.hasher {
            h.update(buf);
        }
        self.processed += buf.len() as u64;
        Ok(())
    }
    fn flush(&mut self) -> io::Result<()> {
        match &mut self.target {
            OutTarget::File(f) => f.flush(),
            OutTarget::StdOut => io::stdout().lock().flush(),
            _ => Ok(()),
        }
    }
}

impl Drop for OutWriter {
    fn drop(&mut self) {
        let mut slot = self.slot.lock().unwrap();
        slot.processed = self.processed;
        slot.hasher = self.hasher.take();
        match std::mem::replace(&mut self.target, OutTarget::Taken) {
            OutTarget::File(f) => match f.into_inner() {
                Ok(file) => slot.file = Some(file),
                Err(e) => slot.error = Some(io::Error::new(e.error().kind(), e.error().to_string())),
            },
            OutTarget::Mem(m) => slot.mem = Some(m),
            OutTarget::StdOut => {
                if let Err(e) = io::stdout().lock().flush() {
                    slot.error = Some(e);
                }
            }
            _ => {}
        }
    }
}

/// State of one item between `get_stream` and `set_operation_result`.
#[derive(Default)]
struct ItemState {
    item: ReadArcItem,
    fi: ProcessedFileInfo,
    encrypted: bool,
    extract_mode: bool,
    item_failure: bool,
    cur_size: Option<u64>,
    disk_file_path: String,
    need_set_attrib: bool,
    is_symlink_in_data: bool,
    file_created: bool,
    hash_used: bool,
    skipped: bool,
    slot: Option<StdArc<Mutex<WriterSlot>>>,
}

struct DirPathTime {
    path: String,
    atime: Option<FileTime>,
    mtime: Option<FileTime>,
}

struct PostLink {
    item_path: String,
    item_path_parts: Vec<String>,
    fi: ProcessedFileInfo,
    full_processed_path_from: String,
    link: LinkInfo,
}

/// Statistics collected by the callback (CDecompressStat parts).
#[derive(Debug, Default, Clone, Copy)]
pub struct ExtractCounters {
    pub num_folders: u64,
    pub num_files: u64,
    pub unpack_size: u64,
    pub num_alt_streams: u64,
    pub alt_streams_unpack_size: u64,
}

/// Parameters of one archive extraction (CArchiveExtractCallback::Init / InitForMulti).
pub struct ExtractCallbackParams<'p> {
    pub nt: ExtractNtOptions,
    /// Censor used for items in std-in mode (items are not known before extraction).
    pub wildcard_censor: Option<&'p CensorNode>,
    pub std_out_mode: bool,
    pub test_mode: bool,
    pub dir_path: String,
    pub remove_path_parts: Vec<String>,
    pub pack_size: u64,
    pub path_mode: PathMode,
    pub multi_archives: bool,
    pub keep_and_replace_empty_dir_prefixes: bool,
    pub elim_prefix_mode: bool,
    pub hash_methods: Option<&'p Mutex<HashBundle>>,
    pub password: Option<String>,
    /// Packed bytes of the previous archives (multi-archive progress).
    pub pack_processed_before: u64,
    /// Total of the progress bar in multi-archive mode.
    pub multi_total: u64,
    /// Hash archive (format with the HASH_HANDLER flag): DirPathPrefix_for_HashFiles, the
    /// folder of the files whose hashes are checked.
    pub hash_dir_prefix: Option<String>,
}

/// CArchiveExtractCallback.
pub struct ArchiveExtractCallback<'a> {
    ui: &'a dyn ExtractUi,
    p: ExtractCallbackParams<'a>,
    arc_mtime: Option<FileTime>,
    items: HashMap<u32, PreItem>,
    dir_path_prefix: String,
    dir_path_prefix_full: String,
    overwrite_mode: &'a Mutex<OverwriteMode>,
    fs_lock: Mutex<()>,
    /// Folders created or found by `create_complex_directory` in this extraction, so that each
    /// is `mkdir`ed once rather than once per item below it. Cleared whenever extraction
    /// removes or renames something.
    known_dirs: Mutex<std::collections::HashSet<String>>,
    states: Mutex<HashMap<u32, ItemState>>,
    extracted_folders: Mutex<Vec<DirPathTime>>,
    post_links: Mutex<Vec<PostLink>>,
    hard_links: Mutex<HardLinks>,
    /// Bytes read from the external file of each hash archive item (GetStream2 streams).
    external_read: Mutex<HashMap<u32, StdArc<AtomicU64>>>,
    password: Mutex<Option<String>>,
    progress_total: AtomicU64,
    completed: AtomicU64,
    out_completed: AtomicU64,
    num_folders: AtomicU64,
    num_files: AtomicU64,
    num_alt_streams: AtomicU64,
    alt_streams_unpack_size: AtomicU64,
    unpack_size: AtomicU64,
    aborted: AtomicBool,
    /// `output_paths_disjoint()`, computed on first use.
    paths_disjoint: OnceLock<bool>,
    /// `ask_mode_parallel_ok()`, computed on first use (before anything is written).
    ask_parallel: OnceLock<bool>,
}

fn normalize_dir_prefix(s: &str) -> String {
    let mut s = s.to_string();
    if !s.is_empty() && !s.ends_with('/') {
        s.push('/');
    }
    s
}

/// MyMultDiv64.
fn mult_div64(mut unp_cur: u64, mut unp_total: u64, mut pack_total: u64) -> u64 {
    const K_MAX: u64 = 1 << 31;
    while pack_total > K_MAX {
        pack_total >>= 1;
        unp_total >>= 1;
    }
    while unp_cur > K_MAX {
        unp_cur >>= 1;
        unp_total >>= 1;
    }
    if unp_total == 0 {
        unp_total = 1;
    }
    unp_cur * pack_total / unp_total
}

fn to_system(t: &FileTime) -> std::time::SystemTime {
    t.to_system()
}

fn set_path_times(path: &str, atime: Option<FileTime>, mtime: Option<FileTime>) -> bool {
    if atime.is_none() && mtime.is_none() {
        return true;
    }
    let Ok(f) = fs::File::open(path) else { return false };
    let mut ft = fs::FileTimes::new();
    if let Some(a) = atime {
        ft = ft.set_accessed(to_system(&a));
    }
    if let Some(m) = mtime {
        ft = ft.set_modified(to_system(&m));
    }
    f.set_times(ft).is_ok()
}

/// SetFileAttrib_PosixHighDetect.
fn set_file_attrib_posix_high_detect(path: &str, a: u32) -> bool {
    let Ok(st) = fs::symlink_metadata(path) else { return false };
    let st_mode = st.mode();
    let mut mode;
    if a & attrib::UNIX_EXTENSION != 0 {
        mode = a >> 16;
        if mode & S_IFMT == S_IFDIR {
            if st_mode & S_IFMT != S_IFDIR {
                return true;
            }
            mode |= 0o700;
        } else if mode & S_IFMT != S_IFREG || st_mode & S_IFMT != S_IFREG {
            return true;
        }
    } else if st_mode & S_IFMT == S_IFLNK {
        return true;
    } else {
        if st_mode & S_IFMT == S_IFDIR || a & attrib::READONLY == 0 {
            return true;
        }
        mode = st_mode & !0o222;
    }
    mode &= umask_mask();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).is_ok()
}

fn file_or_dir_exists_raw(path: &str) -> Option<fs::Metadata> {
    fs::symlink_metadata(path).ok()
}

fn is_abs(path: &str) -> bool {
    path.starts_with('/')
}

/// NName::GetFullPath(dirPrefix, path).
fn get_full_path(dir_prefix: &str, path: &str) -> String {
    let joined = if is_abs(path) { path.to_string() } else { format!("{dir_prefix}{path}") };
    let mut out: Vec<&str> = Vec::new();
    for p in joined.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            x => out.push(x),
        }
    }
    format!("/{}", out.join("/"))
}

impl<'a> ArchiveExtractCallback<'a> {
    pub fn new(
        ui: &'a dyn ExtractUi,
        arc: &Arc,
        items: HashMap<u32, PreItem>,
        params: ExtractCallbackParams<'a>,
        overwrite_mode: &'a Mutex<OverwriteMode>,
    ) -> Self {
        let dir_path_prefix = normalize_dir_prefix(&params.dir_path);
        let full =
            std::path::absolute(&params.dir_path).map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| params.dir_path.clone());
        let dir_path_prefix_full = normalize_dir_prefix(&full);
        let password = params.password.clone();
        let pack_size = params.pack_size;
        ArchiveExtractCallback {
            ui,
            arc_mtime: arc.mtime,
            items,
            dir_path_prefix,
            dir_path_prefix_full,
            overwrite_mode,
            fs_lock: Mutex::new(()),
            known_dirs: Mutex::new(std::collections::HashSet::new()),
            states: Mutex::new(HashMap::new()),
            extracted_folders: Mutex::new(Vec::new()),
            post_links: Mutex::new(Vec::new()),
            hard_links: Mutex::new(HardLinks::default()),
            external_read: Mutex::new(HashMap::new()),
            password: Mutex::new(password),
            progress_total: AtomicU64::new(pack_size),
            completed: AtomicU64::new(0),
            out_completed: AtomicU64::new(0),
            num_folders: AtomicU64::new(0),
            num_files: AtomicU64::new(0),
            num_alt_streams: AtomicU64::new(0),
            alt_streams_unpack_size: AtomicU64::new(0),
            unpack_size: AtomicU64::new(0),
            aborted: AtomicBool::new(false),
            paths_disjoint: OnceLock::new(),
            ask_parallel: OnceLock::new(),
            p: params,
        }
    }

    /// PrepareHardLinks: collects the iNodes that 2+ of the items to extract share (only for
    /// handlers with kpidINode: cpio, xar, ext, ntfs, wim, apfs). The extraction then writes the
    /// first such item and links the others to it. `indices = None` means all items.
    /// Extract.cpp calls it unless std-in / test mode, and only with `-snh` (default on).
    pub fn prepare_hard_links(&self, indices: Option<&[u32]>) {
        let mut hl = self.hard_links.lock().unwrap();
        *hl = HardLinks::default();
        let mut ids: Vec<HardLinkNode> = Vec::new();
        let mut push = |pre: &PreItem| {
            if let Some(h) = pre.hard_link_node
                && !pre.item.is_alt_stream
                && !pre.item.is_dir
            {
                ids.push(h);
            }
        };
        match indices {
            Some(list) => list.iter().filter_map(|i| self.items.get(i)).for_each(&mut push),
            None => self.items.values().for_each(&mut push),
        }
        ids.sort_unstable();
        // we keep only items that have 2 or more items
        let mut k = 0usize;
        let mut num_same = 1u32;
        for i in 1..ids.len() {
            if ids[i] != ids[i - 1] {
                num_same = 1;
            } else {
                num_same += 1;
                if num_same == 2 {
                    ids[k] = ids[i - 1];
                    k += 1;
                }
            }
        }
        ids.truncate(k);
        hl.links = vec![String::new(); ids.len()];
        hl.ids = ids;
    }

    /// Hash_GetFullFilePath: the disk file a hash archive item refers to.
    fn hash_full_file_path(&self, index: u32) -> Option<String> {
        let prefix = self.p.hash_dir_prefix.as_ref()?;
        let pre = self.items.get(&index)?;
        let mut item = pre.item.clone();
        correct_path_parts(&mut item, self.p.path_mode, self.p.keep_and_replace_empty_dir_prefixes, self.p.nt.replace_colon_for_alt_stream);
        let processed = make_path_from_parts(&item.path_parts);
        Some(if self.p.path_mode != PathMode::AbsPaths || !is_abs(&processed) { format!("{prefix}{processed}") } else { processed })
    }

    pub fn counters(&self) -> ExtractCounters {
        ExtractCounters {
            num_folders: self.num_folders.load(Ordering::Relaxed),
            num_files: self.num_files.load(Ordering::Relaxed),
            num_alt_streams: self.num_alt_streams.load(Ordering::Relaxed),
            alt_streams_unpack_size: self.alt_streams_unpack_size.load(Ordering::Relaxed),
            unpack_size: self.unpack_size.load(Ordering::Relaxed),
        }
    }

    /// Password that was used (for the next archive / nested archives).
    pub fn password_used(&self) -> Option<String> {
        self.password.lock().unwrap().clone()
    }

    fn send_message_error(&self, message: &str, path: &str) -> Result<()> {
        self.ui.message_error(&format!("{message} : {path}"))
    }
    fn send_message_error_with_error(&self, e: &io::Error, message: &str, path: &str) -> Result<()> {
        self.ui.message_error(&format!("{message} : {} : {path}", crate::error_msg::io_error_text(e)))
    }
    fn send_message_error2(&self, e: Option<&io::Error>, message: &str, p1: &str, p2: &str) -> Result<()> {
        let mut s = message.to_string();
        if let Some(e) = e {
            s.push_str(" : ");
            s.push_str(&crate::error_msg::io_error_text(e));
        }
        s.push_str(" : ");
        s.push_str(p1);
        s.push_str(" : ");
        s.push_str(p2);
        self.ui.message_error(&s)
    }

    /// GetFiTimesCAM: mtime falls back to the archive's mtime.
    fn times(&self, fi: &ProcessedFileInfo) -> (Option<FileTime>, Option<FileTime>) {
        (fi.atime, fi.mtime.or(self.arc_mtime))
    }

    /// CreateComplexDirectory.
    fn create_complex_directory(&self, st: &mut ItemState, dir_parts: &[String], is_final: bool) -> String {
        let is_abs_path = dir_parts.first().is_some_and(|s| s.is_empty());
        let mut full = if self.p.path_mode == PathMode::AbsPaths && is_abs_path { String::new() } else { self.dir_path_prefix.clone() };
        for (i, s) in dir_parts.iter().enumerate() {
            if i != 0 {
                full.push('/');
            }
            full.push_str(s);
            let is_final_dir = i == dir_parts.len() - 1 && is_final && st.item.is_dir;
            if full.is_empty() {
                if is_final_dir {
                    st.item_failure = true;
                }
                continue;
            }
            let exists_dir = || fs::metadata(&full).map(|m| m.is_dir()).unwrap_or(false);
            // a parent folder: mkdir on an existing one only fails, so once is enough
            if !is_final_dir && !self.known_dirs.lock().unwrap().insert(full.clone()) {
                continue;
            }
            if !is_final_dir || !exists_dir() {
                let mut mode = umask_mask();
                if is_final_dir
                    && let Some(a) = st.fi.attrib
                    && a & attrib::UNIX_EXTENSION != 0
                {
                    mode = a >> 16;
                    if mode & S_IFMT == S_IFDIR {
                        mode |= 0o700;
                    } else {
                        mode = umask_mask();
                    }
                    mode &= umask_mask();
                }
                let res = fs::DirBuilder::new().mode(mode).create(&full);
                let ok = res.is_ok();
                if is_final_dir && ok {
                    st.need_set_attrib = false;
                    st.item_failure = false;
                    // _dirAttrib_wasSet
                    st.file_created = true;
                }
                if is_final_dir && !exists_dir() {
                    st.item_failure = true;
                    let e = res.err().unwrap_or_else(|| io::Error::other("error"));
                    let _ = self.send_message_error_with_error(&e, "Cannot create folder", &full);
                }
            }
        }
        full
    }

    /// CreateFolders.
    fn create_folders(&self, st: &mut ItemState, has_link: bool) {
        let mut parts = st.item.path_parts.clone();
        let mut is_final = true;
        if !parts.is_empty() && (!st.item.is_dir || has_link) {
            parts.pop();
            is_final = false;
        }
        if parts.is_empty() && !self.p.elim_prefix_mode {
            return;
        }
        if parts.is_empty() && !st.item.path_parts.is_empty() {
            return;
        }
        let full = self.create_complex_directory(st, &parts, is_final);
        if !st.item.is_dir || full.is_empty() || st.item_failure {
            return;
        }
        let (atime, mtime) = self.times(&st.fi);
        if atime.is_some() || mtime.is_some() {
            set_path_times(&full, atime, mtime);
            self.extracted_folders.lock().unwrap().push(DirPathTime { path: full, atime, mtime });
        }
    }

    /// CheckExistFile. Returns `Ok(true)` when the item must be skipped (needExit).
    fn check_exist_file(&self, st: &ItemState, full: &mut String, size: Option<u64>) -> Result<bool> {
        let Some(md) = file_or_dir_exists_raw(full) else { return Ok(false) };
        let mut mode = *self.overwrite_mode.lock().unwrap();
        if mode == OverwriteMode::Skip {
            return Ok(true);
        }
        if mode == OverwriteMode::Ask {
            let existing =
                OverwriteFileInfo { path: full.clone(), size: Some(md.len()), mtime: md.modified().ok().map(FileTime::from_system) };
            let new = OverwriteFileInfo { path: st.item.path.clone(), size, mtime: st.fi.mtime };
            let answer = self.ui.ask_overwrite(&existing, &new)?;
            let mut om = self.overwrite_mode.lock().unwrap();
            match answer {
                OverwriteAnswer::Cancel => return Err(SzError::Aborted),
                OverwriteAnswer::No => return Ok(true),
                OverwriteAnswer::NoToAll => {
                    *om = OverwriteMode::Skip;
                    return Ok(true);
                }
                OverwriteAnswer::Yes => {}
                OverwriteAnswer::YesToAll => *om = OverwriteMode::Overwrite,
                OverwriteAnswer::AutoRename => *om = OverwriteMode::Rename,
            }
            mode = if answer == OverwriteAnswer::Yes { OverwriteMode::Overwrite } else { *om };
        }
        if mode != OverwriteMode::Rename {
            // renaming or deleting the existing item may remove a known folder
            self.known_dirs.lock().unwrap().clear();
        }
        match mode {
            OverwriteMode::Rename => match auto_rename_path(full) {
                Some(p) => *full = p,
                None => {
                    self.send_message_error(CANT_AUTO_RENAME, full)?;
                    return Err(SzError::Other(CANT_AUTO_RENAME.into()));
                }
            },
            OverwriteMode::RenameExisting => {
                let Some(exist_path) = auto_rename_path(full) else {
                    self.send_message_error(CANT_AUTO_RENAME, full)?;
                    return Err(SzError::Other(CANT_AUTO_RENAME.into()));
                };
                if let Err(e) = fs::rename(&*full, &exist_path) {
                    self.send_message_error2(Some(&e), CANT_RENAME_FILE, &exist_path, full)?;
                    return Err(SzError::Other(CANT_RENAME_FILE.into()));
                }
            }
            _ => {
                if md.is_dir() {
                    if let Err(e) = fs::remove_dir(&*full) {
                        self.send_message_error_with_error(&e, CANT_DELETE_OUTPUT_DIR, full)?;
                        return Ok(true);
                    }
                } else if let Err(e) = fs::remove_file(&*full)
                    && e.kind() != io::ErrorKind::NotFound
                {
                    self.send_message_error_with_error(&e, CANT_DELETE_OUTPUT_FILE, full)?;
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// SetLink: records the link for the end of extraction and creates an empty placeholder.
    fn set_link(&self, st: &ItemState, from: &str, link: &LinkInfo) -> Result<()> {
        if link.link_path.is_empty() {
            return Ok(());
        }
        if !self.p.nt.sym_links && !link.is_hard_link {
            return Ok(());
        }
        self.post_links.lock().unwrap().push(PostLink {
            item_path: st.item.path.clone(),
            item_path_parts: st.item.path_parts.clone(),
            fi: st.fi.clone(),
            full_processed_path_from: from.to_string(),
            link: link.clone(),
        });
        let _ = self.delete_link_file_always_or_remove_empty_dir(from, false);
        if fs::OpenOptions::new().write(true).create_new(true).open(from).is_err() {
            self.send_message_error("Cannot create temporary link file", from)?;
        }
        Ok(())
    }

    fn delete_link_file_always_or_remove_empty_dir(&self, path: &str, check_empty: bool) -> Result<()> {
        self.known_dirs.lock().unwrap().clear();
        let Some(md) = file_or_dir_exists_raw(path) else { return Ok(()) };
        let res = if md.is_dir() {
            fs::remove_dir(path)
        } else {
            if check_empty && !md.file_type().is_symlink() && md.len() != 0 {
                return self.send_message_error("Temporary link file is not empty", path);
            }
            fs::remove_file(path)
        };
        match res {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => self.send_message_error_with_error(
                &e,
                if md.is_dir() { CANT_DELETE_DIR_FOR_SYM_LINK } else { CANT_DELETE_FILE_FOR_SYM_LINK },
                path,
            ),
        }
    }

    /// Whether no two items to extract go to the same output path, no file goes where another
    /// item needs a folder, and no item is a hard link to another. Errs towards `false` (case-insensitive, conservative about
    /// path-part removal).
    fn output_paths_disjoint(&self) -> bool {
        // a hard link needs its target extracted first
        let mut nodes = std::collections::HashSet::new();
        for pre in self.items.values() {
            if pre.link.is_hard_link && !pre.link.link_path.is_empty() || pre.hard_link_node.is_some_and(|n| !nodes.insert(n)) {
                return false;
            }
        }
        paths_disjoint(self.items.values().map(|pre| {
            let it = &pre.item;
            let parts = &it.path_parts;
            let keep = match self.p.path_mode {
                PathMode::FullPaths | PathMode::CurPaths => {
                    let rp = self.p.remove_path_parts.len();
                    if parts.len() > rp { &parts[rp..] } else { &parts[..] }
                }
                PathMode::NoPaths => &parts[parts.len().saturating_sub(1)..],
                PathMode::NoPathsAlt if it.is_alt_stream => &parts[..0],
                PathMode::NoPathsAlt => &parts[parts.len().saturating_sub(1)..],
                PathMode::AbsPaths => &parts[..],
            };
            let mut key: Vec<String> = keep.to_vec();
            if it.is_alt_stream {
                let base = key.pop().unwrap_or_default();
                key.push(format!("{base}:{}", it.alt_stream_name));
            }
            (key, it.is_dir && !it.is_alt_stream)
        }))
    }

    /// Ask mode: extracting into a missing or empty folder, with full paths, nothing exists yet
    /// where an item goes, so with disjoint paths no overwrite prompt can occur. Should one occur
    /// anyway (a name the file system maps onto another), it is asked under `fs_lock` as usual.
    fn ask_mode_parallel_ok(&self) -> bool {
        let p = &self.p;
        if p.path_mode != PathMode::FullPaths || !p.remove_path_parts.is_empty() || p.elim_prefix_mode || p.hash_dir_prefix.is_some() {
            return false;
        }
        let dir = self.dir_path_prefix_full.trim_end_matches('/');
        if dir.is_empty() {
            return false;
        }
        match fs::read_dir(dir) {
            Ok(mut entries) => entries.next().is_none(),
            Err(e) => e.kind() == io::ErrorKind::NotFound,
        }
    }

    /// GetExtractStream. Returns `None` when the item must be skipped (needExit), `Some(None)`
    /// when no file is written but the (hash) stream is still used (links, directories).
    fn get_extract_stream(&self, index: u32, st: &mut ItemState, pre: &PreItem) -> Result<Option<Option<OutTarget>>> {
        let guard = self.fs_lock.lock().unwrap();
        let mut link = pre.link.clone();
        if !link.link_path.is_empty() {
            link.normalize_to_relative_safe(&self.p.remove_path_parts);
        }
        correct_path_parts(
            &mut st.item,
            self.p.path_mode,
            self.p.keep_and_replace_empty_dir_prefixes,
            self.p.nt.replace_colon_for_alt_stream,
        );
        let processed_path = make_path_from_parts(&st.item.path_parts);
        // A plain file (no link, not an anti-item) skips the existence check: it is created with
        // O_EXCL below, and only if that finds an existing item is the check (and any overwrite
        // prompt) done, as before. When nothing exists the check does nothing.
        let plain_file = !st.item.is_dir && !pre.is_anti && link.link_path.is_empty() && pre.hard_link_node.is_none();
        if !pre.is_anti {
            self.create_folders(st, !link.link_path.is_empty());
        }
        let mut full = processed_path.clone();
        if self.p.path_mode != PathMode::AbsPaths || !is_abs(&processed_path) {
            full = format!("{}{}", self.dir_path_prefix, full);
        }
        let _ = index;
        if st.item.is_dir {
            st.disk_file_path = full.clone();
            if pre.is_anti {
                let _ = fs::remove_dir(&full);
            }
            if link.link_path.is_empty() {
                if !pre.is_anti && !st.file_created {
                    self.set_attrib(st, &full);
                }
                // v26.04: the (hash) stream is used for directory items too
                st.file_created = false;
                return Ok(Some(None));
            }
        } else if !plain_file && self.check_exist_file(st, &mut full, pre.size)? {
            return Ok(None);
        }
        st.disk_file_path = full.clone();
        if pre.is_anti {
            return Ok(None);
        }
        if !link.link_path.is_empty() {
            self.set_link(st, &full, &link)?;
            return Ok(Some(None));
        }
        if !st.item.is_alt_stream
            && !st.item.is_dir
            && let Some(h) = pre.hard_link_node
        {
            let mut hl = self.hard_links.lock().unwrap();
            if let Ok(link_index) = hl.ids.binary_search(&h) {
                let existing = &mut hl.links[link_index];
                if existing.is_empty() {
                    *existing = full.clone();
                } else {
                    let exist_path = existing.clone();
                    drop(hl);
                    if !self.create_hard_link2(&full, &exist_path)? {
                        return Ok(None);
                    }
                    self.set_attrib(st, &st.disk_file_path);
                    // the (hash) stream is used, but no file is written
                    return Ok(Some(None));
                }
            }
        }

        // ---------- CREATE WRITE FILE ----------
        // The file is created after `fs_lock` is released, with O_EXCL, so that workers create
        // files in parallel. If something exists at `full` (from before, or created meanwhile by
        // another worker: duplicate names, also ones differing only in case), CheckExistFile and
        // the open are done under the lock, as serialized extraction does them.
        let mut oo = fs::OpenOptions::new();
        oo.write(true);
        if let Some(a) = st.fi.attrib {
            let mut mode: u32 = 0o666;
            let mut need = true;
            if a & attrib::UNIX_EXTENSION != 0 {
                mode = a >> 16;
                if mode & S_IFMT != S_IFREG {
                    need = false;
                }
            } else if a & attrib::READONLY != 0 {
                mode &= !0o222;
            }
            if need {
                oo.mode(mode & umask_mask());
            }
        }
        st.need_set_attrib = false;
        drop(guard);
        let opened = match oo.clone().create_new(true).open(&full) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let _guard = self.fs_lock.lock().unwrap();
                if self.check_exist_file(st, &mut full, pre.size)? {
                    return Ok(None);
                }
                st.disk_file_path = full.clone();
                oo.create(true).truncate(true).open(&full)
            }
            r => r,
        };
        let file = match opened {
            Ok(f) => f,
            Err(e) => {
                self.send_message_error_with_error(&e, CANT_OPEN_OUT_FILE, &full)?;
                return Ok(None);
            }
        };
        st.file_created = true;
        if let Some(sz) = st.cur_size {
            if sz != 0 && sz < LINK_DATA_SIZE_LIMIT && st.fi.is_linux_sym_link() {
                st.is_symlink_in_data = true;
                drop(file);
                return Ok(Some(Some(OutTarget::Mem(Vec::with_capacity(sz as usize)))));
            }
            if self.p.nt.pre_allocate_out_file && sz > (1 << 12) {
                let _ = file.set_len(sz);
            }
        }
        let cap = match st.cur_size {
            Some(s) if s < (1 << 18) => (s as usize).max(1 << 12),
            _ => 1 << 18,
        };
        Ok(Some(Some(OutTarget::File(io::BufWriter::with_capacity(cap, file)))))
    }

    /// SetAttrib (only in extract mode, not for failed items).
    fn set_attrib(&self, st: &ItemState, path: &str) {
        if st.item_failure || path.is_empty() || self.p.std_out_mode || !st.extract_mode {
            return;
        }
        if let Some(a) = st.fi.attrib
            && !set_file_attrib_posix_high_detect(path, a)
        {
            let e = io::Error::last_os_error();
            let _ = self.send_message_error_with_error(&e, "Cannot set file attribute", path);
        }
    }

    /// CloseFile + CloseReparseAndFile.
    fn close_file(&self, st: &mut ItemState, op_ok: bool) -> Result<()> {
        let Some(slot) = st.slot.take() else { return Ok(()) };
        let mut slot = std::mem::take(&mut *slot.lock().unwrap());
        let mut res: Result<()> = Ok(());
        let mut link_to_set = None;
        if st.is_symlink_in_data {
            let mem = slot.mem.take().unwrap_or_default();
            st.cur_size = Some(mem.len() as u64);
            if Some(mem.len() as u64) == st.cur_size && op_ok {
                match LinkInfo::parse_from_linux_data(&mem) {
                    Some(l) => link_to_set = Some(l),
                    None => {
                        res = self.send_message_error("Incorrect reparse stream", &st.item.path);
                        // write the data as a regular file
                        let _ = fs::write(&st.disk_file_path, &mem);
                    }
                }
            } else {
                let _ = fs::write(&st.disk_file_path, &mem);
            }
        }
        if let Some(e) = slot.error.take() {
            return Err(SzError::Io(e));
        }
        if let Some(file) = slot.file.take() {
            st.cur_size = Some(slot.processed);
            if self.p.nt.pre_allocate_out_file
                && let Ok(md) = file.metadata()
                && md.len() > slot.processed
            {
                let _ = file.set_len(slot.processed);
            }
            let (atime, mtime) = self.times(&st.fi);
            if atime.is_some() || mtime.is_some() {
                let mut ft = fs::FileTimes::new();
                if let Some(a) = atime {
                    ft = ft.set_accessed(a.to_system());
                }
                if let Some(m) = mtime {
                    ft = ft.set_modified(m.to_system());
                }
                let _ = file.set_times(ft);
            }
            drop(file);
        }
        res?;
        if let Some(mut l) = link_to_set {
            // the empty file was created, so we must delete it before link creation
            if let Err(e) = fs::remove_file(&st.disk_file_path) {
                self.send_message_error_with_error(&e, "can't delete file", &st.disk_file_path)?;
            }
            l.normalize_to_relative_safe(&self.p.remove_path_parts);
            let from = st.disk_file_path.clone();
            self.set_link(st, &from, &l)?;
            st.need_set_attrib = false;
        }
        Ok(())
    }

    /// Creates the recorded links (SetPostLinks) and sets directory times (SetDirsTimes).
    /// Must be called after `InArchive::extract` returned (CloseArc).
    pub fn finish(&self) -> Result<()> {
        let links = std::mem::take(&mut *self.post_links.lock().unwrap());
        let mut res = Ok(());
        for l in &links {
            match self.set_link2(l) {
                Ok(true) => {
                    // SetLinkFileTime_to_FS: utimensat(AT_SYMLINK_NOFOLLOW) on the link itself
                    // (for hard links that is the shared iNode). Errors are ignored like in 7-Zip.
                    let (atime, mtime) = self.times(&l.fi);
                    let _ = crate::sys::set_link_file_time(&l.full_processed_path_from, atime, mtime);
                }
                Ok(false) => {}
                Err(e) => {
                    if res.is_ok() {
                        res = Err(e);
                    }
                }
            }
        }
        // SetDirsTimes: deepest folders first
        let mut dirs = std::mem::take(&mut *self.extracted_folders.lock().unwrap());
        dirs.sort_by_key(|d| std::cmp::Reverse(d.path.bytes().filter(|&b| b == b'/').count()));
        for d in &dirs {
            set_path_times(&d.path, d.atime, d.mtime);
        }
        res
    }

    /// CheckLinkPath_in_FS_for_pathParts.
    fn check_link_path_in_fs_for_path_parts(path: &str, v: &[String]) -> bool {
        let mut path2 = path.to_string();
        for p in v {
            path2.push_str(p);
            if let Ok(md) = fs::symlink_metadata(&path2)
                && md.file_type().is_symlink()
            {
                return false;
            }
            path2.push('/');
        }
        true
    }

    /// CheckLinkPath_in_FS.
    fn check_link_path_in_fs(&self, pl: &PostLink, relative_prefix: &str) -> bool {
        if pl.item_path_parts.is_empty() || pl.link.link_path.is_empty() {
            return false;
        }
        let mut path = String::new();
        let s = &pl.item_path_parts[0];
        if !s.is_empty() && !is_abs(s) {
            path = self.dir_path_prefix_full.clone();
        }
        if !Self::check_link_path_in_fs_for_path_parts(&path, &pl.item_path_parts) {
            return false;
        }
        path.push_str(relative_prefix);
        let v = split_path_to_parts(&pl.link.link_path);
        Self::check_link_path_in_fs_for_path_parts(&path, &v)
    }

    /// CreateHardLink2. Returns whether the link was created.
    fn create_hard_link2(&self, new_file_path: &str, exist_file_path: &str) -> Result<bool> {
        if self.p.nt.sym_links_dangerous_level <= DANG_LEVEL_MAX_FOR_LINK_OVER_LINK
            && let Ok(md) = fs::symlink_metadata(exist_file_path)
            && md.file_type().is_symlink()
        {
            self.send_message_error2(None, HARD_LINK_TO_SYM_LINK_IGNORED, new_file_path, exist_file_path)?;
            return Ok(false);
        }
        if let Err(e) = fs::hard_link(exist_file_path, new_file_path) {
            self.send_message_error2(Some(&e), CANT_CREATE_HARD_LINK, new_file_path, exist_file_path)?;
            return Ok(false);
        }
        Ok(true)
    }

    /// SetLink2. Returns whether a link was created.
    fn set_link2(&self, pl: &PostLink) -> Result<bool> {
        let link = &pl.link;
        let from = &pl.full_processed_path_from;
        let level = self.p.nt.sym_links_dangerous_level;
        if level < 20 {
            let li = LinkLevelsInfo::parse(&link.link_path);
            let mut relative_prefix = String::new();
            let is_dang = if li.is_absolute
                || li.parent_dir_dots_after_non_parent
                || (level <= 5 && link.is_relative && li.final_level < 1)
                || (level <= 5 && link.is_relative && li.low_level < 0)
            {
                true
            } else {
                let mut path = String::new();
                if link.is_relative {
                    let mut v = pl.item_path_parts.clone();
                    while let Some(last) = v.pop() {
                        if !last.is_empty() {
                            break;
                        }
                    }
                    path = make_path_from_parts(&v);
                    path = normalize_dir_prefix(&path);
                    relative_prefix = path.clone();
                }
                path.push_str(&link.link_path);
                !is_safe_path(&path)
            };
            let message = if is_dang {
                Some("Dangerous link path was ignored")
            } else if level <= DANG_LEVEL_MAX_FOR_LINK_OVER_LINK && !self.check_link_path_in_fs(pl, &relative_prefix) {
                Some("Dangerous link via another link was ignored")
            } else {
                None
            };
            if let Some(m) = message {
                self.send_message_error2(None, m, &pl.item_path, &link.link_path)?;
                return Ok(false);
            }
        }
        let target = if link.is_hard_link || !link.is_relative {
            get_full_path(&self.dir_path_prefix_full, &link.link_path)
        } else {
            link.link_path.clone()
        };
        if target.is_empty() {
            self.send_message_error("Empty link", from)?;
            return Ok(false);
        }
        if link.is_hard_link {
            self.delete_link_file_always_or_remove_empty_dir(from, true)?;
            return self.create_hard_link2(from, &target);
        }
        self.delete_link_file_always_or_remove_empty_dir(from, true)?;
        if let Err(e) = std::os::unix::fs::symlink(&target, from) {
            self.send_message_error_with_error(&e, CANT_CREATE_SYM_LINK, from)?;
            return Ok(false);
        }
        Ok(true)
    }

    fn get_password(&self) -> Result<String> {
        let mut p = self.password.lock().unwrap();
        if let Some(s) = &*p {
            return Ok(s.clone());
        }
        let s = self.ui.password()?;
        *p = Some(s.clone());
        Ok(s)
    }

    fn report_completed(&self, v: u64) -> Result<()> {
        if self.p.multi_archives {
            let total = self.progress_total.load(Ordering::Relaxed);
            let pack = self.p.pack_processed_before + mult_div64(v, total, self.p.pack_size);
            self.ui.set_completed(pack)
        } else {
            self.ui.set_completed(v)
        }
    }
}

impl Progress for ArchiveExtractCallback<'_> {
    fn set_total(&self, total: u64) {
        self.progress_total.store(total, Ordering::Relaxed);
        if !self.p.multi_archives {
            let _ = self.ui.set_total(total);
        }
    }
    fn set_completed(&self, completed: u64) -> Result<()> {
        self.completed.store(completed, Ordering::Relaxed);
        self.report_completed(completed)
    }
    fn add_completed(&self, delta: u64) -> Result<()> {
        let v = self.completed.fetch_add(delta, Ordering::Relaxed) + delta;
        self.report_completed(v)
    }
    fn check_break(&self) -> Result<()> {
        if self.aborted.load(Ordering::Relaxed) {
            return Err(SzError::Aborted);
        }
        self.ui.check_break()
    }
}

/// The GetStream2 stream: counts the bytes read (the handler's Size_from_Disk).
struct CountingReader {
    inner: fs::File,
    n: StdArc<AtomicU64>,
}

impl Read for CountingReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let r = self.inner.read(buf)?;
        self.n.fetch_add(r as u64, Ordering::Relaxed);
        Ok(r)
    }
}

impl ExtractCallback for ArchiveExtractCallback<'_> {
    fn get_stream(&self, index: u32, ask_mode: AskMode) -> Result<Option<Box<dyn Write + Send>>> {
        self.ui.check_break()?;
        let pre = match self.items.get(&index) {
            Some(p) => p.clone(),
            None => return Err(SzError::Other(format!("unexpected item index {index}"))),
        };
        let mut st =
            ItemState { item: pre.item.clone(), fi: pre.fi.clone(), encrypted: pre.encrypted, cur_size: pre.size, ..Default::default() };
        st.extract_mode = ask_mode == AskMode::Extract && !self.p.test_mode;
        let is_split = pre.position.is_some();
        let result = (|| -> Result<Option<Box<dyn Write + Send>>> {
            if !self.p.nt.alt_streams && st.item.is_alt_stream {
                return Ok(None);
            }
            if let Some(c) = self.p.wildcard_censor
                && !censor_node_check_path(c, &st.item)
            {
                return Ok(None);
            }
            let parts = &mut st.item.path_parts;
            if parts.is_empty() && st.item.is_dir {
                return Ok(None);
            }
            let mut num_remove = 0usize;
            match self.p.path_mode {
                PathMode::FullPaths | PathMode::CurPaths => {
                    let rp = &self.p.remove_path_parts;
                    if !rp.is_empty() {
                        let mut bad_prefix = parts.len() < rp.len();
                        if !bad_prefix {
                            if parts.len() == rp.len() && !st.item.main_is_dir {
                                bad_prefix = true;
                            }
                            if !bad_prefix {
                                bad_prefix =
                                    rp.iter().zip(parts.iter()).any(|(a, b)| compare_file_names(a, b) != std::cmp::Ordering::Equal);
                            }
                        }
                        if bad_prefix {
                            if ask_mode == AskMode::Extract && !self.p.test_mode {
                                st.skipped = true;
                                return Err(SzError::Other("E_FAIL".into()));
                            }
                        } else {
                            num_remove = rp.len();
                        }
                    }
                }
                PathMode::NoPaths => {
                    if !parts.is_empty() {
                        num_remove = parts.len() - 1;
                    }
                }
                PathMode::NoPathsAlt => {
                    if st.item.is_alt_stream {
                        num_remove = parts.len();
                    } else if !parts.is_empty() {
                        num_remove = parts.len() - 1;
                    }
                }
                PathMode::AbsPaths => {}
            }
            parts.drain(..num_remove);

            let mut target = None;
            if ask_mode == AskMode::Extract && !self.p.test_mode {
                if self.p.std_out_mode {
                    target = Some(OutTarget::StdOut);
                } else {
                    if is_split {
                        self.ui.prepare_operation(&st.item.path, st.item.is_dir, ask_mode, pre.position)?;
                        self.ui.set_operation_result(&st.item.path, OpResult::UnsupportedMethod, st.encrypted)?;
                        st.skipped = true;
                        return Ok(None);
                    }
                    match self.get_extract_stream(index, &mut st, &pre) {
                        Ok(Some(t)) => target = t,
                        // anti items, skipped files: no stream, but the operation is still
                        // reported (and counted) by the handlers like in 7-Zip.
                        Ok(None) => return Ok(None),
                        Err(e) => {
                            st.skipped = true;
                            return Err(e);
                        }
                    }
                }
            }
            let hasher = match self.p.hash_methods {
                Some(hb) if ask_mode == AskMode::Extract || ask_mode == AskMode::Test => {
                    st.hash_used = true;
                    Some(hb.lock().unwrap().new_item_hasher())
                }
                _ => None,
            };
            if target.is_none() && hasher.is_some() {
                target = Some(OutTarget::Null);
            }
            match target {
                Some(t) => {
                    let slot = StdArc::new(Mutex::new(WriterSlot::default()));
                    st.slot = Some(slot.clone());
                    Ok(Some(Box::new(OutWriter { target: t, hasher, processed: 0, slot })))
                }
                None => Ok(None),
            }
        })();
        if !st.skipped {
            self.states.lock().unwrap().insert(index, st);
        }
        if let Err(SzError::Aborted) = &result {
            self.aborted.store(true, Ordering::Relaxed);
        }
        result
    }

    /// IArchiveGetDiskProperty::GetDiskProperty(kpidSize) / GetStream2(kHashRead).
    fn external_file(&self, index: u32, open: bool) -> Result<sz_core::ExternalFile> {
        let Some(full) = self.hash_full_file_path(index) else {
            return Err(SzError::Unsupported("external files (IArchiveUpdateCallbackFile)".into()));
        };
        if !open {
            // fi.Find_FollowLink(fullProcessedPath) && !fi.IsDir()
            return Ok((fs::metadata(&full).ok().filter(|m| !m.is_dir()).map(|m| m.len()), None));
        }
        match fs::File::open(&full) {
            Ok(f) => {
                let size = f.metadata().ok().map(|m| m.len());
                let n = StdArc::new(AtomicU64::new(0));
                self.external_read.lock().unwrap().insert(index, n.clone());
                Ok((size, Some(Box::new(CountingReader { inner: f, n }))))
            }
            Err(e) => {
                // SendMessageError_with_LastError(kCantOpenInFile, fullProcessedPath)
                self.send_message_error_with_error(&e, "Cannot open input file", &full)?;
                Ok((None, None))
            }
        }
    }

    fn prepare(&self, index: u32, ask_mode: AskMode) -> Result<()> {
        let states = self.states.lock().unwrap();
        let Some(st) = states.get(&index) else { return Ok(()) };
        let mode = if ask_mode == AskMode::Extract && self.p.test_mode { AskMode::Test } else { ask_mode };
        let path = st.item.path.clone();
        let is_dir = st.item.is_dir;
        drop(states);
        if self.p.hash_dir_prefix.is_some() {
            // NAskMode::kReadExternal
            return self.ui.prepare_read_external(&path, is_dir);
        }
        let pos = self.items.get(&index).and_then(|p| p.position);
        self.ui.prepare_operation(&path, is_dir, mode, pos)
    }

    fn set_operation_result(&self, index: u32, op_res: OpResult, encrypted: bool) -> Result<()> {
        let Some(mut st) = self.states.lock().unwrap().remove(&index) else {
            return Ok(());
        };
        let enc = encrypted || st.encrypted;
        // hash: Final
        let mut slot_hasher = None;
        if st.hash_used
            && let Some(slot) = &st.slot
        {
            let mut s = slot.lock().unwrap();
            slot_hasher = s.hasher.take();
            st.cur_size = Some(s.processed);
        }
        if st.hash_used
            && let Some(hb) = self.p.hash_methods
        {
            let mut hb = hb.lock().unwrap();
            match slot_hasher {
                Some(h) => hb.final_item(h, st.item.is_dir, st.item.is_alt_stream, &st.item.path),
                None => {
                    let h = hb.new_item_hasher();
                    hb.final_item(h, st.item.is_dir, st.item.is_alt_stream, &st.item.path)
                }
            }
        }
        let close_res = self.close_file(&mut st, op_res == OpResult::Ok);
        if op_res != OpResult::Ok && !self.p.nt.keep_broken && st.file_created && !st.item.is_dir && !st.disk_file_path.is_empty() {
            let _ = fs::remove_file(&st.disk_file_path);
        }
        close_res?;
        if st.cur_size.is_none() && self.p.hash_dir_prefix.is_some() {
            // GetUnpackSize(): kpidSize of a hash item is the size read from disk (Size_from_Disk)
            st.cur_size = self.external_read.lock().unwrap().remove(&index).map(|n| n.load(Ordering::Relaxed));
        }
        if st.cur_size.is_none() {
            st.cur_size = self.items.get(&index).and_then(|p| p.size);
        }
        if let Some(sz) = st.cur_size {
            if st.item.is_alt_stream {
                self.alt_streams_unpack_size.fetch_add(sz, Ordering::Relaxed);
            } else {
                self.unpack_size.fetch_add(sz, Ordering::Relaxed);
            }
        }
        if st.item.is_dir {
            self.num_folders.fetch_add(1, Ordering::Relaxed);
        } else if st.item.is_alt_stream {
            self.num_alt_streams.fetch_add(1, Ordering::Relaxed);
        } else {
            self.num_files.fetch_add(1, Ordering::Relaxed);
        }
        self.out_completed.fetch_add(st.cur_size.unwrap_or(0), Ordering::Relaxed);
        if st.need_set_attrib {
            let p = st.disk_file_path.clone();
            self.set_attrib(&st, &p);
        }
        self.ui.set_operation_result(&st.item.path, op_res, enc)
    }

    fn password(&self) -> Result<String> {
        self.get_password()
    }

    /// Parallel extraction never reorders writes to one file: it needs output paths that no
    /// two items share (else 7-Zip's in-order result, last item wins or one prompt per item, is
    /// kept by extracting in order). In ask-before-overwrite mode it also needs an empty output
    /// folder, so that no prompt can occur.
    fn allow_parallel(&self) -> bool {
        if self.p.test_mode {
            return true;
        }
        if self.p.std_out_mode {
            return false;
        }
        if matches!(*self.overwrite_mode.lock().unwrap(), OverwriteMode::Ask)
            && !*self.ask_parallel.get_or_init(|| self.ask_mode_parallel_ok())
        {
            return false;
        }
        *self.paths_disjoint.get_or_init(|| self.output_paths_disjoint())
    }
}

/// Helper used by the GUI: the default output directory name for an archive.
pub fn default_output_dir(arc_path: &Path, default_name: &str) -> PathBuf {
    let parent = arc_path.parent().unwrap_or(Path::new("."));
    parent.join(get_correct_fs_file_name(default_name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_paths() {
        assert!(is_safe_path("a"));
        assert!(is_safe_path("a/b"));
        assert!(is_safe_path("a/../b"));
        assert!(!is_safe_path("../a"));
        assert!(!is_safe_path("/a"));
        assert!(!is_safe_path("a/.."));
        assert!(!is_safe_path(""));
        assert!(!is_safe_path("."));
    }

    #[test]
    fn link_levels() {
        let l = LinkLevelsInfo::parse("a/../../b");
        assert_eq!(l.low_level, -1);
        assert!(l.parent_dir_dots_after_non_parent);
        let l = LinkLevelsInfo::parse("../x");
        assert_eq!(l.low_level, -1);
        assert_eq!(l.final_level, 0);
        assert!(!l.parent_dir_dots_after_non_parent);
    }

    #[test]
    fn link_normalize() {
        let mut l = LinkInfo { is_hard_link: false, is_relative: false, link_path: "///etc//passwd".into(), ..Default::default() };
        l.normalize_to_relative_safe(&[]);
        assert_eq!(l.link_path, "etc/passwd");
        let mut l = LinkInfo { is_hard_link: true, is_relative: false, link_path: "top/a/b".into(), ..Default::default() };
        l.normalize_to_relative_safe(&["top".to_string()]);
        assert_eq!(l.link_path, "a/b");
    }

    #[test]
    fn auto_rename() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f.txt");
        fs::write(&p, b"x").unwrap();
        let s = p.to_string_lossy().into_owned();
        let r = auto_rename_path(&s).unwrap();
        assert!(r.ends_with("f_1.txt"));
        fs::write(&r, b"x").unwrap();
        assert!(auto_rename_path(&s).unwrap().ends_with("f_2.txt"));
        assert!(auto_rename_path(&dir.path().join(".hidden").to_string_lossy()).unwrap().ends_with(".hidden_1"));
    }

    #[test]
    fn full_path() {
        assert_eq!(get_full_path("/out/", "a/../b"), "/out/b");
        assert_eq!(get_full_path("/out/", "../../x"), "/x");
    }

    /// REPARSE_DATA_BUFFER: mount point (`flags` None) or symlink.
    fn reparse(tag: u32, flags: Option<u32>, subs: &str, print: &str) -> Vec<u8> {
        let u = |s: &str| s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        let (s, p) = (u(subs), u(print));
        let mut body = Vec::new();
        for v in [0, s.len(), s.len(), p.len()] {
            body.extend_from_slice(&(v as u16).to_le_bytes());
        }
        if let Some(f) = flags {
            body.extend_from_slice(&f.to_le_bytes());
        }
        body.extend_from_slice(&s);
        body.extend_from_slice(&p);
        let mut r = tag.to_le_bytes().to_vec();
        r.extend_from_slice(&(body.len() as u16).to_le_bytes());
        r.extend_from_slice(&[0, 0]);
        r.extend_from_slice(&body);
        r
    }

    fn link_from_reparse(data: &[u8]) -> LinkInfo {
        let r = crate::prop_id_utils::parse_reparse_link(data).unwrap();
        let mut l = LinkInfo {
            is_relative: r.is_relative,
            link_path: r.path,
            is_wsl: r.is_wsl,
            is_junction: r.is_junction,
            is_windows_path: !r.is_wsl,
            ..Default::default()
        };
        l.normalize_to_relative_safe(&[]);
        l
    }

    #[test]
    fn windows_root_prefixes() {
        for (s, n) in [
            ("//?/C:/Users/Public", 7),
            ("//?/UNC/srv/share/x", 18),
            ("//./COM1", 4),
            ("C:/x", 3),
            ("C:x", 0),
            ("//server/share/x", 15),
            ("//server", 0),
            ("/a", 1),
            ("a/b", 0),
        ] {
            assert_eq!(get_root_prefix_size_windows(s.as_bytes()), n, "{s}");
        }
    }

    #[test]
    fn links_from_nt_reparse_data() {
        // junction to "\??\C:\Users\Public": relative to the root of the output folder
        let l = link_from_reparse(&reparse(0xA000_0003, None, "\\??\\C:\\Users\\Public", "C:\\Users\\Public"));
        assert!(l.is_junction && !l.is_relative);
        assert_eq!(l.link_path, "Users/Public");
        // absolute symlink (flags 0)
        let l = link_from_reparse(&reparse(0xA000_000C, Some(0), "\\??\\C:\\abs dir\\file.txt", "C:\\abs dir\\file.txt"));
        assert!(!l.is_junction && !l.is_relative);
        assert_eq!(l.link_path, "abs dir/file.txt");
        // relative symlink (SYMLINK_FLAG_RELATIVE)
        let l = link_from_reparse(&reparse(0xA000_000C, Some(1), "..\\big.bin", "..\\big.bin"));
        assert!(l.is_relative);
        assert_eq!(l.link_path, "../big.bin");
        // UNC target
        let l = link_from_reparse(&reparse(0xA000_000C, Some(0), "\\??\\UNC\\srv\\share\\f", "\\\\srv\\share\\f"));
        assert_eq!(l.link_path, "f");
        // WSL symlink: UTF-8 name (invalid bytes escaped as ConvertUTF8ToUnicode does)
        let mut wsl = 0xA000_001Du32.to_le_bytes().to_vec();
        let name = b"dir/t\xFFx";
        wsl.extend_from_slice(&((4 + name.len()) as u16).to_le_bytes());
        wsl.extend_from_slice(&[0, 0]);
        wsl.extend_from_slice(&2u32.to_le_bytes());
        wsl.extend_from_slice(name);
        let l = link_from_reparse(&wsl);
        assert!(l.is_wsl && l.is_relative);
        assert!(l.link_path.starts_with("dir/t") && l.link_path.ends_with('x') && !l.link_path.contains('\u{FFFD}'), "{:?}", l.link_path);
        // not a link
        assert!(crate::prop_id_utils::parse_reparse_link(&[1, 2, 3]).is_none());
    }

    #[test]
    fn alt_stream_path_parts() {
        let item = |parts: &[&str], name: &str| ReadArcItem {
            path_parts: parts.iter().map(|s| s.to_string()).collect(),
            alt_stream_name: name.into(),
            is_alt_stream: true,
            ..Default::default()
        };
        let mut i = item(&["sub", "ads.txt"], "stream1:$DATA");
        correct_path_parts(&mut i, PathMode::FullPaths, false, false);
        assert_eq!(i.path_parts, ["sub", "ads.txt:stream1"]);
        // a stream of the root folder (CArc::GetItem: MainIsDir = true)
        let mut i = item(&[], "rootads");
        i.main_is_dir = true;
        correct_path_parts(&mut i, PathMode::FullPaths, false, false);
        assert_eq!(i.path_parts, [":rootads"]);
        let mut i = item(&["f"], "a/b");
        correct_path_parts(&mut i, PathMode::FullPaths, false, true);
        assert_eq!(i.path_parts, ["f_a_b"]);
        let mut i = item(&[], "s");
        i.main_is_dir = true;
        correct_path_parts(&mut i, PathMode::NoPathsAlt, false, false);
        assert_eq!(i.path_parts, ["s"]);
    }

    #[test]
    fn umask_is_sane() {
        let m = umask_mask();
        assert!(m & 0o700 == 0o700, "{m:o}");
    }
}

/// `true` when no two items share a path and no file is a parent folder of another item.
/// Comparison ignores case, so it errs towards `false`. `items` yields `(path parts, is_dir)`.
fn paths_disjoint<I: IntoIterator<Item = (Vec<String>, bool)>>(items: I) -> bool {
    let mut files = std::collections::HashSet::new();
    let mut dirs = std::collections::HashSet::new();
    for (parts, is_dir) in items {
        if parts.is_empty() {
            if is_dir {
                continue;
            }
            return false;
        }
        let mut prefix = String::new();
        for (k, part) in parts.iter().enumerate() {
            if k > 0 {
                prefix.push('/');
            }
            prefix.push_str(&part.to_lowercase());
            if k + 1 == parts.len() && !is_dir {
                if dirs.contains(&prefix) || !files.insert(prefix.clone()) {
                    return false;
                }
            } else {
                if files.contains(&prefix) {
                    return false;
                }
                dirs.insert(prefix.clone());
            }
        }
    }
    true
}

#[cfg(test)]
mod paths_disjoint_tests {
    use super::paths_disjoint;

    fn check(items: &[(&str, bool)]) -> bool {
        paths_disjoint(items.iter().map(|&(p, d)| (p.split('/').filter(|s| !s.is_empty()).map(String::from).collect(), d)))
    }

    #[test]
    fn disjoint_and_conflicting_paths() {
        assert!(check(&[("a", true), ("a/b", false), ("a/c", false), ("a", true), ("d/e/f", false), ("", true)]));
        assert!(!check(&[("a/b", false), ("A/B", false)]));
        assert!(!check(&[("a", false), ("a/b", false)]));
        assert!(!check(&[("a/b", false), ("a", false)]));
        assert!(!check(&[("a", false), ("a", true)]));
        assert!(!check(&[("", false)]));
    }
}
