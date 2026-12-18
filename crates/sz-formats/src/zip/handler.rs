//! Port of 7z2606-src/CPP/7zip/Archive/Zip/ZipHandler.{h,cpp}: CHandler (IInArchive part):
//! properties, open, close and extract.
//!
//! Speed addition: when the extract callback allows it, items are decoded by several worker
//! threads (each with its own decoder and positional reads of the archive).

use super::decode::ZipDecoder;
use super::header::{method, ntfs_extra, unix_time};
use super::input::{E, ZipInArchive};
use super::item::{CP_OEMCP, ExtraBlock, Item, add_opt_spaced};
use crate::common::item_name_utils;
use crate::common::{CommonMethodProps, HandlerTimeOptions, MultiMethodProps};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use sz_core::error::error_flags;
use sz_core::time::prec;
use sz_core::{
    AskMode, CoderProgress, ExtractCallback, FileTime, InArchive, InStreamRef, OpResult, OpenCallback, OutArchive, PropId, PropValue,
    Result, SzError,
};

/// Extraction workers for archives of small items: file creation, not decoding, bounds those,
/// and on APFS it is fastest with about 6 threads (20k-file test: 0.44 s at 6, 0.73 s at 18).
const SMALL_ITEM_WORKERS: usize = 6;
/// Average unpacked item size at or below which `SMALL_ITEM_WORKERS` applies.
const SMALL_ITEM_AVG_SIZE: u64 = 256 << 10;

const HOST_OS: [&str; 20] = [
    "FAT",
    "AMIGA",
    "VMS",
    "Unix",
    "VM/CMS",
    "Atari",
    "HPFS",
    "Macintosh",
    "Z-System",
    "CP/M",
    "TOPS-20",
    "NTFS",
    "SMS/QDOS",
    "Acorn",
    "VFAT",
    "MVS",
    "BeOS",
    "Tandem",
    "OS/400",
    "OS/X",
];

/// kMethodNames1 (index = method id, up to kZstdPk).
pub(crate) const METHOD_NAMES1: [Option<&str>; 21] = [
    Some("Store"),
    Some("Shrink"),
    Some("Reduce1"),
    Some("Reduce2"),
    Some("Reduce3"),
    Some("Reduce4"),
    Some("Implode"),
    None, // "Tokenize"
    Some("Deflate"),
    Some("Deflate64"),
    Some("PKImploding"),
    None,
    Some("BZip2"),
    None,
    Some("LZMA"),
    None,
    None,
    None,
    None,
    None,
    None,
];
pub(crate) const METHOD_NAMES2_START: u16 = method::ZSTD_WZ;
/// kMethodNames2 (index = method id - kZstdWz, up to kWzAES).
pub(crate) const METHOD_NAMES2: [&str; 7] = ["zstd", "MP3", "xz", "Jpeg", "WavPack", "PPMd", "LZFSE"];

const DEFLATE_LEVELS: [&str; 4] = ["Normal", "Maximum", "Fast", "Fastest"];

const STRONG_CRYPTO_PAIRS: [(u16, &str); 11] = [
    (0x6601, "DES"),
    (0x6602, "RC2a"),
    (0x6603, "3DES-168"),
    (0x6609, "3DES-112"),
    (0x660E, "pkAES-128"),
    (0x660F, "pkAES-192"),
    (0x6610, "pkAES-256"),
    (0x6702, "RC2"),
    (0x6720, "Blowfish"),
    (0x6721, "Twofish"),
    (0x6801, "RC4"),
];

/// g_HeaderCharacts.
const HEADER_CHARACTS: [(u32, &str); 5] = [(0, "Encrypt"), (3, "Descriptor"), (6, "StrongCrypto"), (11, "UTF8"), (14, "Alt")];

/// kProps.
const PROPS: [PropId; 17] = [
    PropId::Path,
    PropId::IsDir,
    PropId::Size,
    PropId::PackSize,
    PropId::MTime,
    PropId::CTime,
    PropId::ATime,
    PropId::Attrib,
    PropId::Encrypted,
    PropId::Comment,
    PropId::Crc,
    PropId::Method,
    PropId::Characts,
    PropId::HostOS,
    PropId::UnpackVer,
    PropId::VolumeIndex,
    PropId::Offset,
];

/// kArcProps.
const ARC_PROPS: [PropId; 8] = [
    PropId::EmbeddedStubSize,
    PropId::Bit64,
    PropId::Comment,
    PropId::Characts,
    PropId::TotalPhySize,
    PropId::IsVolume,
    PropId::VolumeIndex,
    PropId::NumVolumes,
];

/// CBaseProps.
#[derive(Debug, Clone, Default)]
pub struct BaseProps {
    pub multi: MultiMethodProps,
    pub is_aes_mode: bool,
    pub aes_key_mode: u8,
}

impl BaseProps {
    pub fn init(&mut self) {
        self.multi.init();
        self.is_aes_mode = false;
        self.aes_key_mode = 3;
    }
}

/// FlagsToString for g_HeaderCharacts.
fn flags_to_string(flags: u32) -> String {
    let mut s = String::new();
    let mut flags = flags;
    for (bit, name) in HEADER_CHARACTS {
        let f = 1u32 << bit;
        if flags & f != 0 {
            add_opt_spaced(&mut s, name);
            flags &= !f;
        }
    }
    if flags != 0 {
        add_opt_spaced(&mut s, &format!("0x{:X}", flags));
    }
    s
}

fn ntfs_unix_time_to_prop(from_central: bool, extra: &ExtraBlock, ntfs_index: usize, unix_index: usize) -> Option<FileTime> {
    if let Some(ft) = extra.get_ntfs_time(ntfs_index) {
        return Some(FileTime::with_prec(ft, prec::HUNDRED_NS));
    }
    let t = extra.get_unix_time(from_central, unix_index)?;
    let mut f = FileTime::from_unix_secs(t as i64);
    f.prec = prec::UNIX;
    Some(f)
}

/// The zip archive handler (CHandler).
pub struct ZipHandler {
    pub(crate) items: Vec<Item>,
    pub(crate) archive: ZipInArchive,
    pub(crate) props: BaseProps,
    pub(crate) time_options: HandlerTimeOptions,
    pub(crate) main_method: i32,
    pub(crate) force_aes_mode: bool,
    pub(crate) remove_sfx_block: bool,
    pub(crate) force_local: bool,
    pub(crate) force_utf8: bool,
    pub(crate) force_seq_out_mode: bool,
    pub(crate) force_open_seq: bool,
    pub(crate) force_code_page: bool,
    pub(crate) specified_code_page: u32,
}

impl Default for ZipHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl ZipHandler {
    pub fn new() -> Self {
        let mut h = ZipHandler {
            items: Vec::new(),
            archive: ZipInArchive::default(),
            props: BaseProps::default(),
            time_options: HandlerTimeOptions::default(),
            main_method: -1,
            force_aes_mode: false,
            remove_sfx_block: false,
            force_local: false,
            force_utf8: false,
            force_seq_out_mode: false,
            force_open_seq: false,
            force_code_page: false,
            specified_code_page: CP_OEMCP,
        };
        h.init_method_props();
        h
    }

    /// InitMethodProps.
    pub(crate) fn init_method_props(&mut self) {
        self.props.init();
        self.time_options.init();
        self.time_options.prec = prec::DEFAULT as u32;
        self.main_method = -1;
        self.force_aes_mode = false;
        self.remove_sfx_block = false;
        self.force_local = false;
        self.force_utf8 = false;
        self.force_seq_out_mode = false;
        self.force_open_seq = false;
        self.force_code_page = false;
        self.specified_code_page = CP_OEMCP;
    }

    pub(crate) fn common_props(&self) -> &CommonMethodProps {
        &self.props.multi.common
    }

    /// Items as read from the archive (for update code and tests).
    pub fn items(&self) -> &[Item] {
        &self.items
    }

    fn item_path(&self, item: &Item) -> String {
        let mut res = item.get_unicode_string(&item.name, false, self.force_code_page, self.specified_code_page);
        item_name_utils::replace_to_os_slashes_remove_tail_slash(&mut res, item.is_made_by_unix());
        res
    }

    fn method_string(item: &Item) -> String {
        let extra = item.get_main_extra();
        let mut m = String::new();
        let mut is_wz_aes = false;
        let mut id = item.method;
        if id == method::WZ_AES
            && let Some(f) = extra.get_wz_aes()
        {
            m.push_str("AES-");
            m.push_str(&((f.strength as u32 + 1) * 64).to_string());
            id = f.method;
            is_wz_aes = true;
        }
        if item.is_encrypted() && !is_wz_aes {
            if item.is_strong_encrypted() {
                let (f, ok) = extra.get_strong_crypto();
                if ok {
                    match STRONG_CRYPTO_PAIRS.iter().find(|p| p.0 == f.alg_id) {
                        Some(p) => m.push_str(p.1),
                        None => {
                            m.push_str("StrongCrypto:");
                            m.push_str(&f.alg_id.to_string());
                        }
                    }
                    if f.certificate_is_used() {
                        m.push_str("-Cert");
                    }
                } else {
                    m.push_str("StrongCrypto");
                }
            } else {
                m.push_str("ZipCrypto");
            }
        }
        if !m.is_empty() {
            m.push(' ');
        }
        let name: Option<&str> = if (id as usize) < METHOD_NAMES1.len() {
            METHOD_NAMES1[id as usize]
        } else if id >= METHOD_NAMES2_START && ((id - METHOD_NAMES2_START) as usize) < METHOD_NAMES2.len() {
            Some(METHOD_NAMES2[(id - METHOD_NAMES2_START) as usize])
        } else {
            None
        };
        match name {
            Some(s) => m.push_str(s),
            None => m.push_str(&id.to_string()),
        }
        let mut level = item.get_deflate_level();
        if level != 0 {
            if id == method::LZMA {
                if level & 1 != 0 {
                    m.push_str(":eos");
                }
                level &= !1;
            } else if id == method::DEFLATE {
                m.push(':');
                m.push_str(DEFLATE_LEVELS[level as usize]);
                level = 0;
            }
            if level != 0 {
                m.push_str(":v");
                m.push_str(&level.to_string());
            }
        }
        m
    }

    fn get_property(&self, index: u32, prop: PropId) -> PropValue {
        let Some(item) = self.items.get(index as usize) else { return PropValue::Empty };
        let extra = item.get_main_extra();
        match prop {
            PropId::Path => PropValue::Str(self.item_path(item)),
            PropId::IsDir => PropValue::Bool(item.is_dir()),
            PropId::Size => {
                if !item.is_bad_descriptor() {
                    PropValue::U64(item.size)
                } else {
                    PropValue::Empty
                }
            }
            PropId::PackSize => PropValue::U64(item.pack_size),
            PropId::CTime => ntfs_unix_time_to_prop(item.from_central, extra, ntfs_extra::CTIME, unix_time::CTIME)
                .map(PropValue::Time)
                .unwrap_or(PropValue::Empty),
            PropId::ATime => ntfs_unix_time_to_prop(item.from_central, extra, ntfs_extra::ATIME, unix_time::ATIME)
                .map(PropValue::Time)
                .unwrap_or(PropValue::Empty),
            PropId::MTime => match ntfs_unix_time_to_prop(item.from_central, extra, ntfs_extra::MTIME, unix_time::MTIME) {
                Some(t) => PropValue::Time(t),
                None => {
                    if item.time != 0 {
                        FileTime::from_dos(item.time).map(PropValue::Time).unwrap_or(PropValue::Empty)
                    } else {
                        PropValue::Empty
                    }
                }
            },
            PropId::TimeType => {
                let t = if extra.get_ntfs_time(ntfs_extra::MTIME).is_some() {
                    0 // kWindows
                } else if extra.get_unix_time(item.from_central, unix_time::MTIME).is_some() {
                    1 // kUnix
                } else {
                    2 // kDOS
                };
                PropValue::U32(t)
            }
            PropId::Attrib => PropValue::U32(item.get_win_attrib()),
            PropId::PosixAttrib => item.get_posix_attrib().map(PropValue::U32).unwrap_or(PropValue::Empty),
            PropId::Encrypted => PropValue::Bool(item.is_encrypted()),
            PropId::Comment => {
                if !item.comment.is_empty() {
                    // BytesToString stops at the first zero byte.
                    let c = &item.comment;
                    let len = c.iter().position(|&b| b == 0).unwrap_or(c.len());
                    PropValue::Str(item.get_unicode_string(&c[..len], true, self.force_code_page, self.specified_code_page))
                } else {
                    PropValue::Empty
                }
            }
            PropId::Crc => {
                if item.is_there_crc() {
                    PropValue::U32(item.crc)
                } else {
                    PropValue::Empty
                }
            }
            PropId::Method => PropValue::Str(Self::method_string(item)),
            PropId::Characts => {
                let mut s = String::new();
                if item.from_local {
                    add_opt_spaced(&mut s, "Local");
                    item.local_extra.print_info(&mut s);
                    if item.from_central {
                        add_opt_spaced(&mut s, ":");
                        add_opt_spaced(&mut s, "Central");
                    }
                }
                if item.from_central {
                    item.central_extra.print_info(&mut s);
                }
                let flags = (item.flags as u32) & !6u32;
                if flags != 0 {
                    let s2 = flags_to_string(flags);
                    if !s2.is_empty() {
                        if !s.is_empty() {
                            add_opt_spaced(&mut s, ":");
                        }
                        add_opt_spaced(&mut s, &s2);
                    }
                }
                if item.is_bad_descriptor() {
                    add_opt_spaced(&mut s, "Descriptor_ERROR");
                }
                if s.is_empty() { PropValue::Empty } else { PropValue::Str(s) }
            }
            PropId::HostOS => {
                if item.from_central {
                    let h = item.made_by_version.host_os as usize;
                    PropValue::Str(HOST_OS.get(h).map(|s| s.to_string()).unwrap_or_else(|| h.to_string()))
                } else {
                    PropValue::Empty
                }
            }
            PropId::UnpackVer => PropValue::U32(item.extract_version.version as u32),
            PropId::VolumeIndex => PropValue::U32(item.disk),
            PropId::Offset => PropValue::U64(item.local_header_pos),
            _ => PropValue::Empty,
        }
    }

    fn get_archive_property(&self, prop: PropId) -> PropValue {
        let a = &self.archive;
        match prop {
            PropId::Bit64 => {
                if a.is_zip64 {
                    PropValue::Bool(true)
                } else {
                    PropValue::Empty
                }
            }
            PropId::Comment => {
                let c = &a.arc_info.comment;
                if c.is_empty() {
                    PropValue::Empty
                } else {
                    let len = c.iter().position(|&b| b == 0).unwrap_or(c.len());
                    // MultiByteToUnicodeString(..., CP_ACP): UTF-8 on macOS when valid.
                    PropValue::Str(super::item::bytes_to_unicode(&c[..len], super::item::CP_ACP))
                }
            }
            PropId::PhySize => PropValue::U64(a.get_phy_size()),
            PropId::Offset => PropValue::U64(a.get_offset()),
            PropId::EmbeddedStubSize => {
                let s = a.get_embedded_stub_size();
                if s != 0 { PropValue::U64(s) } else { PropValue::Empty }
            }
            PropId::TotalPhySize => {
                if a.is_multi_vol {
                    PropValue::U64(a.vols.total_bytes_size)
                } else {
                    PropValue::Empty
                }
            }
            PropId::VolumeIndex => {
                if a.is_multi_vol {
                    PropValue::U32(a.vols.start_vol_index as u32)
                } else {
                    PropValue::Empty
                }
            }
            PropId::IsVolume => {
                if a.is_multi_vol {
                    PropValue::Bool(true)
                } else {
                    PropValue::Empty
                }
            }
            PropId::NumVolumes => {
                if a.is_multi_vol {
                    PropValue::U32(a.vols.streams.len() as u32)
                } else {
                    PropValue::Empty
                }
            }
            PropId::Characts => {
                let mut s = String::new();
                if a.locals_were_read {
                    add_opt_spaced(&mut s, "Local");
                    if a.locals_center_merged {
                        add_opt_spaced(&mut s, "Central");
                    }
                }
                if a.is_zip64 {
                    add_opt_spaced(&mut s, "Zip64");
                }
                if a.is_cd_unsorted {
                    add_opt_spaced(&mut s, "Unsorted_CD");
                }
                if a.is_apk {
                    add_opt_spaced(&mut s, "apk");
                }
                if a.extra_minor_error {
                    add_opt_spaced(&mut s, "Minor_Extra_ERROR");
                }
                if s.is_empty() { PropValue::Empty } else { PropValue::Str(s) }
            }
            PropId::WarningFlags => {
                let mut v = 0;
                if a.headers_warning {
                    v |= error_flags::HEADERS_ERROR;
                }
                if v != 0 { PropValue::U32(v) } else { PropValue::Empty }
            }
            PropId::Warning => {
                let mut s = String::new();
                if a.overflow32bit {
                    add_opt_spaced(&mut s, "32-bit overflow in headers");
                }
                if a.cd_num_entries_overflow_16bit {
                    add_opt_spaced(&mut s, "16-bit overflow for number of files in headers");
                }
                if s.is_empty() { PropValue::Empty } else { PropValue::Str(s) }
            }
            PropId::Error => {
                if !a.vols.missing_name.is_empty() {
                    PropValue::Str(format!("Missing volume : {}", a.vols.missing_name))
                } else {
                    PropValue::Empty
                }
            }
            PropId::ErrorFlags => {
                let mut v = 0;
                if !a.is_arc {
                    v |= error_flags::IS_NOT_ARC;
                }
                if a.headers_error {
                    v |= error_flags::HEADERS_ERROR;
                }
                if a.unexpected_end {
                    v |= error_flags::UNEXPECTED_END;
                }
                if a.arc_info.base < 0 {
                    let stub = a.get_embedded_stub_size();
                    if stub < a.arc_info.base.unsigned_abs() {
                        v |= error_flags::UNAVAILABLE_START;
                    }
                }
                if a.no_central_dir {
                    v |= error_flags::UNCONFIRMED_START;
                }
                PropValue::U32(v)
            }
            PropId::ReadOnly => {
                if a.is_open() && !a.can_update() {
                    PropValue::Bool(true)
                } else {
                    PropValue::Empty
                }
            }
            _ => PropValue::Empty,
        }
    }

    /// CHandler::SetProperties (shared by open and update).
    pub fn set_properties_impl(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.init_method_props();
        for (name, prop) in props {
            let name = name.to_ascii_lowercase();
            if name.is_empty() {
                return Err(SzError::InvalidArg("empty property name".into()));
            }
            if name == "em" {
                let PropValue::Str(m) = prop else {
                    return Err(SzError::InvalidArg("em".into()));
                };
                if m.len() >= 3 && m[..3].eq_ignore_ascii_case("AES") {
                    let mut rest = &m[3..];
                    let mut v: u32 = 3;
                    if !rest.is_empty() {
                        if let Some(r) = rest.strip_prefix('-') {
                            rest = r;
                        }
                        let (val, n) = crate::common::method_props::parse_u32_prefix(rest);
                        if n != rest.len() || val % 64 != 0 {
                            return Err(SzError::InvalidArg(format!("em={m}")));
                        }
                        v = val / 64;
                        v = v.wrapping_sub(2);
                        if v >= 3 {
                            return Err(SzError::InvalidArg(format!("em={m}")));
                        }
                        v += 1;
                    }
                    self.props.aes_key_mode = v as u8;
                    self.props.is_aes_mode = true;
                    self.force_aes_mode = true;
                } else if m.eq_ignore_ascii_case("ZipCrypto") {
                    self.props.is_aes_mode = false;
                    self.force_aes_mode = true;
                } else {
                    return Err(SzError::InvalidArg(format!("em={m}")));
                }
            } else if name == "cl" {
                self.force_local = crate::common::method_props::prop_to_bool(prop)?;
                if self.force_local {
                    self.force_utf8 = false;
                }
            } else if name == "cu" {
                self.force_utf8 = crate::common::method_props::prop_to_bool(prop)?;
                if self.force_utf8 {
                    self.force_local = false;
                }
            } else if name == "cp" {
                let mut cp = CP_OEMCP;
                crate::common::method_props::parse_prop_to_u32("", prop, &mut cp)?;
                self.force_code_page = true;
                self.specified_code_page = cp;
            } else if name == "rsfx" {
                self.remove_sfx_block = crate::common::method_props::prop_to_bool(prop)?;
            } else if name == "rws" {
                self.force_seq_out_mode = crate::common::method_props::prop_to_bool(prop)?;
            } else if name == "ros" {
                self.force_open_seq = crate::common::method_props::prop_to_bool(prop)?;
            } else if name == "m" && matches!(prop, PropValue::U32(_)) {
                let PropValue::U32(id) = prop else { unreachable!() };
                if *id > 0xFF {
                    return Err(SzError::InvalidArg("m".into()));
                }
                self.main_method = *id as i32;
            } else if !self.time_options.parse(&name, prop)? {
                self.props.multi.set_property(&name, prop)?;
            }
        }
        let n = self.props.multi.get_num_empty_methods();
        self.props.multi.methods.drain(..n);
        if self.props.multi.methods.len() > 1 {
            return Err(SzError::InvalidArg("zip supports only one method".into()));
        }
        if let Some(m) = self.props.multi.methods.first() {
            let method_name = &m.method_name;
            if !method_name.is_empty() {
                let (id, n) = crate::common::method_props::parse_u32_prefix(method_name);
                if n == method_name.len() && id <= 0xFF {
                    self.main_method = id as i32;
                } else if method_name.eq_ignore_ascii_case("Copy") {
                    self.main_method = 0;
                }
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // Extract

    fn extract_impl(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let all: Vec<u32>;
        let indices: &[u32] = match indices {
            Some(i) => i,
            None => {
                all = (0..self.items.len() as u32).collect();
                &all
            }
        };
        if indices.is_empty() {
            return Ok(());
        }
        let mut total = 0u64;
        for &i in indices {
            let item = self.items.get(i as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
            total = total.wrapping_add(item.size);
        }
        cb.set_total(total);

        let num_threads = self.common_props().num_threads.max(1);
        let workers = (num_threads as usize).min(indices.len());
        if workers > 1 && cb.allow_parallel() {
            // Large Deflate items first, one at a time with every thread (parallel inflate),
            // then the rest spread over the workers.
            let (big, rest): (Vec<u32>, Vec<u32>) = indices.iter().partition(|&&i| self.is_parallel_inflate_item(i));
            if !big.is_empty() {
                let mut decoder = ZipDecoder::default();
                for &index in &big {
                    let size = self.items[index as usize].size;
                    let progress = ItemProgress { cb, parallel: true, base: 0, reported: AtomicU64::new(0) };
                    self.extract_one(&mut decoder, index, test, cb, &progress, num_threads)?;
                    cb.add_completed(size.saturating_sub(progress.reported.load(Ordering::Relaxed)))?;
                }
            }
            let mut workers = workers.min(rest.len());
            if !test && !rest.is_empty() {
                // File creation contends in the kernel (APFS): creating many small files scales to
                // about 6 threads and slows down beyond that, so small-item archives use fewer workers.
                let unpacked: u64 = rest.iter().map(|&i| self.items[i as usize].size).sum();
                if unpacked / rest.len() as u64 <= SMALL_ITEM_AVG_SIZE {
                    workers = workers.min(SMALL_ITEM_WORKERS);
                }
            }
            return match workers {
                0 => Ok(()),
                n => self.extract_parallel(&rest, test, cb, n),
            };
        }

        let mut decoder = ZipDecoder::default();
        let mut completed = 0u64;
        for &index in indices {
            cb.set_completed(completed)?;
            let size = self.items[index as usize].size;
            let progress = ItemProgress { cb, parallel: false, base: completed, reported: AtomicU64::new(0) };
            self.extract_one(&mut decoder, index, test, cb, &progress, num_threads)?;
            completed = completed.wrapping_add(size);
        }
        cb.set_completed(completed)?;
        Ok(())
    }

    /// A Deflate item large enough for `sz_deflate::par_inflate`.
    fn is_parallel_inflate_item(&self, index: u32) -> bool {
        let item = &self.items[index as usize];
        item.method == super::header::method::DEFLATE
            && !item.is_encrypted()
            && !item.is_dir()
            && item.pack_size >= sz_deflate::par_inflate::MIN_PACK_SIZE
    }

    /// Body of the extract loop for one item.
    fn extract_one(
        &self,
        decoder: &mut ZipDecoder,
        index: u32,
        test: bool,
        cb: &dyn ExtractCallback,
        progress: &ItemProgress<'_>,
        num_threads: u32,
    ) -> Result<()> {
        let mut item = self.items[index as usize].clone();
        let is_local_offset_ok = self.archive.is_local_offset_ok(&item);
        let skip = !is_local_offset_ok && !item.is_dir();
        let ask_mode = if skip {
            AskMode::Skip
        } else if test {
            AskMode::Test
        } else {
            AskMode::Extract
        };
        let mut real_out = cb.get_stream(index, ask_mode)?;
        let encrypted = item.is_encrypted();

        if !is_local_offset_ok {
            cb.prepare(index, ask_mode)?;
            drop(real_out);
            return cb.set_operation_result(index, OpResult::Unavailable, encrypted);
        }

        let mut headers_error = false;
        if !item.from_local {
            let r = self.archive.read_local_item_after_cd_item(&mut item);
            let is_avail = match r {
                Ok(Some(he)) => {
                    headers_error = he;
                    None
                }
                Ok(None) => Some(false),
                Err(E::False) | Err(E::UnexpectEnd) => Some(true),
                Err(E::Err(e)) => return Err(e),
            };
            if let Some(is_avail) = is_avail {
                if item.is_dir() || real_out.is_some() || test {
                    cb.prepare(index, ask_mode)?;
                    drop(real_out);
                    return cb.set_operation_result(
                        index,
                        if is_avail { OpResult::HeadersError } else { OpResult::Unavailable },
                        encrypted,
                    );
                }
                return Ok(());
            }
        }

        if item.is_dir() {
            cb.prepare(index, ask_mode)?;
            drop(real_out);
            return cb.set_operation_result(index, OpResult::Ok, encrypted);
        }

        if !test && real_out.is_none() {
            return Ok(());
        }

        cb.prepare(index, ask_mode)?;
        let password = || cb.password();
        let mut op_res = decoder.decode(
            &self.archive,
            &item,
            real_out.as_mut().map(|w| w.as_mut() as &mut dyn std::io::Write),
            &password,
            Some(progress),
            num_threads,
        )?;
        if let Some(w) = real_out.as_mut() {
            w.flush()?;
        }
        drop(real_out);
        if op_res == OpResult::Ok && headers_error {
            op_res = OpResult::HeadersError;
        }
        cb.set_operation_result(index, op_res, encrypted)
    }

    fn extract_parallel(&self, indices: &[u32], test: bool, cb: &dyn ExtractCallback, workers: usize) -> Result<()> {
        let next = AtomicUsize::new(0);
        let abort = AtomicBool::new(false);
        let first_error: Mutex<Option<SzError>> = Mutex::new(None);
        // Large items get the remaining threads for multi-threaded decoders (BZip2).
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    let mut decoder = ZipDecoder::default();
                    loop {
                        if abort.load(Ordering::Relaxed) {
                            return;
                        }
                        let k = next.fetch_add(1, Ordering::Relaxed);
                        if k >= indices.len() {
                            return;
                        }
                        let index = indices[k];
                        let size = self.items[index as usize].size;
                        let progress = ItemProgress { cb, parallel: true, base: 0, reported: AtomicU64::new(0) };
                        let r = self.extract_one(&mut decoder, index, test, cb, &progress, 1).and_then(|_| {
                            let rep = progress.reported.load(Ordering::Relaxed);
                            cb.add_completed(size.saturating_sub(rep))
                        });
                        if let Err(e) = r {
                            abort.store(true, Ordering::Relaxed);
                            let mut fe = first_error.lock().unwrap();
                            if fe.is_none() {
                                *fe = Some(e);
                            }
                            return;
                        }
                    }
                });
            }
        });
        match first_error.into_inner().unwrap() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

/// CLocalProgress for one item: reports unpacked bytes.
struct ItemProgress<'a> {
    cb: &'a dyn ExtractCallback,
    parallel: bool,
    base: u64,
    reported: AtomicU64,
}

impl CoderProgress for ItemProgress<'_> {
    fn progress(&self, _in_size: u64, out_size: u64) -> Result<()> {
        if self.parallel {
            let prev = self.reported.swap(out_size, Ordering::Relaxed);
            if out_size > prev {
                self.cb.add_completed(out_size - prev)?;
            }
            self.cb.check_break()
        } else {
            self.cb.set_completed(self.base.wrapping_add(out_size))
        }
    }
}

impl InArchive for ZipHandler {
    fn open(&mut self, stream: InStreamRef, max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        self.archive.force_read_locals_mode = self.force_open_seq;
        let mut items = Vec::new();
        let res = self.archive.open(stream, max_check_start, Some(cb), &mut items);
        match res {
            Ok(()) => {
                self.items = items;
                Ok(())
            }
            Err(e) => {
                self.items.clear();
                self.archive.clear_refs();
                match e {
                    E::False | E::UnexpectEnd => Err(SzError::NotArchive),
                    E::Err(e) => Err(e),
                }
            }
        }
    }

    fn close(&mut self) {
        self.items.clear();
        self.archive.close();
    }

    fn num_items(&self) -> u32 {
        self.items.len() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        Ok(self.get_property(index, prop))
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(self.get_archive_property(prop))
    }

    fn item_prop_ids(&self) -> &[PropId] {
        &PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        &ARC_PROPS
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        self.extract_impl(indices, test, cb)
    }

    fn set_open_properties(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.set_properties_impl(props)
    }

    fn as_out(&mut self) -> Option<&mut dyn OutArchive> {
        Some(self)
    }
}
