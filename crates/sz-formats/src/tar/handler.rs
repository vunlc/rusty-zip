//! Port of 7z2606-src/CPP/7zip/Archive/Tar/TarHandler.{h,cpp}: IInArchive (open, properties,
//! extract) and IInArchiveGetStream (incl. the old-GNU sparse stream).
//!
//! Differences from 7-Zip (documented):
//! * no IArchiveOpenSeq (sz-core has no sequential open); archives are always random access;
//! * extraction can run on several threads (items are independent once headers are parsed):
//!   hard-link items are processed after all other items, and the sequential path is used
//!   when the callback forbids parallel output or names repeat;
//! * in test mode the data of plain items is not read: tar has no checksum, so 7-Zip's test
//!   result only depends on whether the data is present, which is checked from the stream size.

use super::input::{ErrorType, HeaderReader, TarArchive, is_buf_non_zero};
use super::item::{EncodingCharacts, ItemEx, PaxTime, add_opt_spaced};
use crate::common::handler_out::HandlerTimeOptions;
use crate::common::item_name_utils::replace_to_os_slashes_remove_tail_slash;
use crate::common::method_props::parse_prop_to_u32;
use std::collections::HashSet;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use sz_core::error::error_flags;
use sz_core::stream::{MemInStream, SubInStream};
use sz_core::time::{FileTime, TICKS_PER_SEC, UNIX_EPOCH_TICKS, prec};
use sz_core::{
    AskMode, ExtractCallback, InArchive, InStream, InStreamRef, OpResult, OpenCallback, OutArchive, PropId, PropValue, Result, SzError,
};

/// CP_UTF8.
pub const CP_UTF8: u32 = 65001;
/// CP_OEMCP.
pub const CP_OEMCP: u32 = 1;

/// kProps.
pub const PROPS: [PropId; 18] = [
    PropId::Path,
    PropId::IsDir,
    PropId::Size,
    PropId::PackSize,
    PropId::MTime,
    PropId::CTime,
    PropId::ATime,
    PropId::PosixAttrib,
    PropId::User,
    PropId::Group,
    PropId::UserId,
    PropId::GroupId,
    PropId::SymLink,
    PropId::HardLink,
    PropId::Characts,
    PropId::Comment,
    PropId::DeviceMajor,
    PropId::DeviceMinor,
];

/// kArcProps.
pub const ARC_PROPS: [PropId; 4] = [PropId::HeadersSize, PropId::CodePage, PropId::Characts, PropId::Comment];

const CHARACTS_PREFIX: &str = "PREFIX";

/// Tar handler (NArchive::NTar::CHandler).
pub struct TarHandler {
    pub(crate) items: Vec<ItemEx>,
    pub(crate) stream: Option<InStreamRef>,
    is_arc: bool,
    pub(crate) posix_mode_was_forced: bool,
    pub(crate) posix_mode: bool,
    pub(crate) force_code_page: bool,
    pub(crate) specified_code_page: u32,
    pub(crate) cur_code_page: u32,
    pub(crate) open_code_page: u32,
    pub(crate) handler_time_options: HandlerTimeOptions,
    encoding_characts: EncodingCharacts,
    pub(crate) arc: TarArchive,
}

impl Default for TarHandler {
    fn default() -> Self {
        Self::new()
    }
}

/// UnixTime64_To_FileTime64: fails before 1601.
fn unix_time64_to_filetime64(sec: i64) -> Option<u64> {
    let v = (sec as i128) * TICKS_PER_SEC as i128 + UNIX_EPOCH_TICKS as i128;
    if v < 0 || v > u64::MAX as i128 { None } else { Some(v as u64) }
}

/// PaxTimeToProp (pt is defined).
fn pax_time_to_prop(pt: &PaxTime) -> PropValue {
    let Some(mut v) = unix_time64_to_filetime64(pt.sec) else { return PropValue::Empty };
    if pt.ns != 0 {
        v += (pt.ns / 100) as u64;
    }
    PropValue::Time(FileTime { ticks: v, prec: prec::BASE + pt.num_digits as u8, ns100: (pt.ns % 100) as u8 })
}

/// AddSpecCharToString.
fn add_spec_char(c: u8, s: &mut String) {
    if c <= 0x20 || c > 127 {
        s.push('[');
        s.push(char::from_digit((c >> 4) as u32, 16).unwrap());
        s.push(char::from_digit((c & 15) as u32, 16).unwrap());
        s.push(']');
    } else {
        s.push(c as char);
    }
}

/// AddSpecBools.
fn add_spec_bools(s: &mut String, name: &str, b1: bool, b2: bool) {
    if b1 {
        add_opt_spaced(s, name);
        if b2 {
            s.push('*');
        }
    }
}

/// AddSpecUInt64.
fn add_spec_u64(s: &mut String, name: &str, v: u64) {
    if v != 0 {
        add_opt_spaced(s, name);
        if v > 1 {
            s.push(':');
            s.push_str(&v.to_string());
        }
    }
}

/// `CPropVariant = AString`: each byte becomes one char (7-Zip doesn't decode these strings).
fn latin1(s: &[u8]) -> String {
    s.iter().map(|&c| c as char).collect()
}

/// CHandler::TarStringToUnicode: ConvertUTF8ToUnicode for CP_UTF8, else
/// MultiByteToUnicodeString2(cp). On macOS g_ForceToUTF8 is set (UTF-8 locale), so
/// MultiByteToUnicodeString2 also does ConvertUTF8ToUnicode whatever the code page is: invalid
/// bytes become U+EF00 + byte in both cases (checked against 7zz with `-mcp=1252` / `-mcp=437`).
pub(crate) fn tar_string_to_unicode(s: &[u8], _cp: u32) -> String {
    crate::common::utf_convert::utf8_to_unicode(s)
}

impl TarHandler {
    pub fn new() -> Self {
        let mut h = TarHandler {
            items: Vec::new(),
            stream: None,
            is_arc: false,
            posix_mode_was_forced: false,
            posix_mode: false,
            force_code_page: false,
            specified_code_page: CP_UTF8,
            cur_code_page: CP_UTF8,
            open_code_page: CP_UTF8,
            handler_time_options: HandlerTimeOptions::default(),
            encoding_characts: EncodingCharacts::default(),
            arc: TarArchive::default(),
        };
        h.init();
        h
    }

    /// Init.
    pub(crate) fn init(&mut self) {
        self.force_code_page = false;
        self.cur_code_page = CP_UTF8;
        self.specified_code_page = CP_UTF8;
        self.posix_mode = false;
        self.posix_mode_was_forced = false;
        self.handler_time_options.init();
    }

    /// Parsed items.
    pub fn items(&self) -> &[ItemEx] {
        &self.items
    }

    fn to_unicode(&self, s: &[u8], to_os: bool) -> String {
        let mut d = tar_string_to_unicode(s, self.cur_code_page);
        if to_os {
            replace_to_os_slashes_remove_tail_slash(&mut d, true);
        }
        d
    }

    /// Open2.
    fn open2(&mut self, stream: InStreamRef, cb: &dyn OpenCallback) -> Result<()> {
        let end_pos = stream.size()?;
        self.arc.phy_size_defined = true;
        let mut rd = HeaderReader::new(stream.clone(), 0);
        let mut item = ItemEx::default();
        loop {
            self.arc.num_files = self.items.len() as u64;
            self.arc.read_item(&mut rd, &mut item, Some(cb))?;
            if !self.arc.filled {
                break;
            }
            self.is_arc = true;
            let name = std::mem::take(&mut item.item.name);
            item.encoding_characts.check(&name);
            item.item.name = name;
            self.encoding_characts.update(&item.encoding_characts);
            let skip = item.get_pack_size_aligned();
            self.items.push(item.clone());
            rd.skip(skip)?;
            self.arc.phy_size = rd.pos;
            if self.arc.phy_size > end_pos {
                self.arc.error_type = ErrorType::UnexpectedEnd;
                break;
            }
        }
        self.open_code_page = self.cur_code_page;

        if self.items.is_empty() {
            if self.arc.error_type != ErrorType::Ok {
                self.is_arc = false;
                return Err(SzError::NotArchive);
            }
            let Some(name) = cb.archive_name() else { return Err(SzError::NotArchive) };
            let n = name.len();
            if n < 4 || !name.is_char_boundary(n - 4) || !name[n - 4..].eq_ignore_ascii_case(".tar") {
                return Err(SzError::NotArchive);
            }
        }
        self.is_arc = true;
        Ok(())
    }

    fn get_archive_property(&self, prop: PropId) -> PropValue {
        match prop {
            PropId::PhySize => {
                if self.arc.phy_size_defined {
                    return PropValue::U64(self.arc.phy_size);
                }
            }
            PropId::HeadersSize => {
                if self.arc.phy_size_defined {
                    return PropValue::U64(self.arc.headers_size);
                }
            }
            PropId::ErrorFlags => {
                let mut flags = 0;
                if !self.is_arc {
                    flags |= error_flags::IS_NOT_ARC;
                } else {
                    match self.arc.error_type {
                        ErrorType::UnexpectedEnd => flags = error_flags::UNEXPECTED_END,
                        ErrorType::Corrupted => flags = error_flags::HEADERS_ERROR,
                        ErrorType::Ok => {}
                    }
                }
                if flags != 0 {
                    return PropValue::U32(flags);
                }
            }
            PropId::WarningFlags => {
                if self.arc.is_warning {
                    return PropValue::U32(error_flags::HEADERS_ERROR);
                }
            }
            PropId::CodePage => {
                let name = match self.open_code_page {
                    CP_OEMCP => "OEM".to_string(),
                    CP_UTF8 => "UTF-8".to_string(),
                    cp => cp.to_string(),
                };
                return PropValue::Str(name);
            }
            PropId::Characts => {
                let a = &self.arc;
                let mut s = String::new();
                let flags = [
                    (a.are_gnu, "GNU"),
                    (a.are_posix, "POSIX"),
                    (a.are_pax_items, "PAX_ITEM"),
                    (a.path_prefix_was_used, CHARACTS_PREFIX),
                    (a.are_long_name, "LongName"),
                    (a.are_long_link, "LongLink"),
                    (a.are_pax, "PAX"),
                    (a.are_pax_path, "path"),
                    (a.are_pax_link, "linkpath"),
                    (a.are_mtime, "mtime"),
                    (a.are_atime, "atime"),
                    (a.are_ctime, "ctime"),
                    (a.are_schily_fflags, "SCHILY.fflags"),
                    (a.is_pax_global_error, "PAX_GLOBAL_ERROR"),
                ];
                for (b, n) in flags {
                    if b {
                        add_opt_spaced(&mut s, n);
                    }
                }
                add_opt_spaced(&mut s, &self.encoding_characts.get_characts_string());
                return PropValue::Str(s);
            }
            PropId::Comment if self.arc.pax_global_defined => {
                let mut s = Vec::new();
                self.arc.pax_global.print_to_string(&mut s);
                if !s.is_empty() {
                    return PropValue::Str(latin1(&s));
                }
            }
            _ => {}
        }
        PropValue::Empty
    }

    fn get_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let item = self.items.get(index as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
        Ok(match prop {
            PropId::Path => PropValue::Str(self.to_unicode(&item.name, true)),
            PropId::IsDir => PropValue::Bool(item.is_dir()),
            PropId::Size => PropValue::U64(item.get_unpack_size()),
            PropId::PackSize => PropValue::U64(item.get_pack_size_aligned()),
            PropId::MTime => {
                if item.pax_times.mtime.is_defined() {
                    pax_time_to_prop(&item.pax_times.mtime)
                } else {
                    // we allow (item->MTime == 0)
                    match unix_time64_to_filetime64(item.mtime) {
                        Some(t) => {
                            // Int64 UnixTime instead of basic UInt32 range is reported as Base
                            let p = if item.mtime_is_bin { prec::BASE } else { prec::UNIX };
                            PropValue::Time(FileTime::with_prec(t, p))
                        }
                        None => PropValue::Empty,
                    }
                }
            }
            PropId::ATime if item.pax_times.atime.is_defined() => pax_time_to_prop(&item.pax_times.atime),
            PropId::CTime if item.pax_times.ctime.is_defined() => pax_time_to_prop(&item.pax_times.ctime),
            PropId::PosixAttrib => PropValue::U32(item.get_combined_mode()),
            PropId::User if !item.user.is_empty() => PropValue::Str(self.to_unicode(&item.user, false)),
            PropId::Group if !item.group.is_empty() => PropValue::Str(self.to_unicode(&item.group, false)),
            PropId::UserId => PropValue::U32(item.uid),
            PropId::GroupId => PropValue::U32(item.gid),
            PropId::DeviceMajor if item.device_major_defined => PropValue::U32(item.device_major),
            PropId::DeviceMinor if item.device_minor_defined => PropValue::U32(item.device_minor),
            PropId::SymLink if item.is_sym_link() && !item.link_name.is_empty() => PropValue::Str(self.to_unicode(&item.link_name, false)),
            PropId::HardLink if item.is_hard_link() && !item.link_name.is_empty() => {
                PropValue::Str(self.to_unicode(&item.link_name, false))
            }
            PropId::Characts => PropValue::Str(item_characts(item)),
            PropId::Comment => {
                let mut s = Vec::new();
                item.pax_extra.print_to_string(&mut s);
                if s.is_empty() { PropValue::Empty } else { PropValue::Str(latin1(&s)) }
            }
            _ => PropValue::Empty,
        })
    }

    /// GetStream.
    fn get_stream(&self, index: u32) -> Result<Option<InStreamRef>> {
        let item = self.items.get(index as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
        let Some(stream) = &self.stream else { return Ok(None) };
        if item.is_sparse() {
            if item.method_error {
                return Err(SzError::Unsupported(String::new())); // E_NOTIMPL
            }
            let mut phy_offsets = Vec::with_capacity(item.sparse_blocks.len());
            let mut offs = 0u64;
            for sb in &item.sparse_blocks {
                phy_offsets.push(offs);
                offs += sb.size;
            }
            return Ok(Some(Arc::new(SparseInStream {
                stream: stream.clone(),
                data_pos: item.get_data_pos(),
                size: item.size,
                blocks: item.sparse_blocks.clone(),
                phy_offsets,
            })));
        }
        if item.is_sym_link() {
            return Ok(Some(Arc::new(MemInStream::new(item.link_name.clone()))));
        }
        Ok(Some(Arc::new(SubInStream::new(stream.clone(), item.get_data_pos(), item.pack_size))))
    }

    /// Body of the Extract loop for one item (non-sequential mode).
    fn extract_one(&self, index: u32, test: bool, cb: &dyn ExtractCallback, buf: &mut Vec<u8>, base: u64) -> Result<()> {
        let item = &self.items[index as usize];
        let stream = self.stream.as_ref().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
        let ask_mode = if test { AskMode::Test } else { AskMode::Extract };
        let mut real_out = cb.get_stream(index, ask_mode)?;
        let unpack_size = item.get_unpack_size();
        if item.is_dir() {
            cb.prepare(index, ask_mode)?;
            drop(real_out);
            return cb.set_operation_result(index, OpResult::Ok, false);
        }
        if !test && real_out.is_none() {
            return Ok(());
        }
        cb.prepare(index, ask_mode)?;

        let mut op_res = OpResult::Ok;
        let mut written = 0u64;
        let has_out = real_out.is_some();
        // CLimitedSequentialOutStream(unpackSize): extra input bytes are dropped.
        let mut out = |data: &[u8], written: &mut u64| -> Result<()> {
            let n = (data.len() as u64).min(unpack_size - *written) as usize;
            if let Some(w) = real_out.as_mut() {
                w.write_all(&data[..n])?;
            }
            *written += n as u64;
            Ok(())
        };
        if item.is_sparse() {
            match self.get_stream(index) {
                Err(SzError::Unsupported(_)) => op_res = OpResult::HeadersError,
                Err(e) => return Err(e),
                Ok(None) => op_res = OpResult::DataError,
                Ok(Some(s)) => {
                    let mut pos = 0u64;
                    if buf.len() < (1 << 20) {
                        buf.resize(1 << 20, 0);
                    }
                    loop {
                        let n = s.read_at(pos, buf)?;
                        if n == 0 {
                            break;
                        }
                        out(&buf[..n], &mut written)?;
                        pos += n as u64;
                        cb.set_completed(base + written)?;
                    }
                }
            }
        } else if item.is_sym_link() {
            out(&item.link_name, &mut written)?;
        } else if !has_out {
            // test mode: tar has no checksum; the result depends only on the data being present
            let size = stream.size()?;
            let avail = size.saturating_sub(item.get_data_pos()).min(item.get_pack_size_aligned());
            written = avail.min(unpack_size);
        } else {
            let mut pos = item.get_data_pos();
            let mut rem = unpack_size.min(item.get_pack_size_aligned());
            let cap = (rem as usize).clamp(1, 1 << 20);
            if buf.len() < cap {
                buf.resize(cap, 0);
            }
            while rem != 0 {
                let want = (rem as usize).min(buf.len());
                let n = stream.read_full_at(pos, &mut buf[..want])?;
                if n == 0 {
                    break;
                }
                out(&buf[..n], &mut written)?;
                pos += n as u64;
                rem -= n as u64;
                if n < want {
                    break;
                }
                cb.set_completed(base + written)?;
            }
        }
        if op_res == OpResult::Ok && written != unpack_size {
            op_res = OpResult::DataError;
        }
        if let Some(w) = real_out.as_mut() {
            w.flush()?;
        }
        drop(real_out);
        cb.set_operation_result(index, op_res, false)
    }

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
            total = total.wrapping_add(item.get_unpack_size());
        }
        cb.set_total(total);

        let threads = crate::common::sys::number_of_processors().min(8) as usize;
        if threads > 1 && indices.len() > 1 && cb.allow_parallel() && self.can_extract_parallel(indices) {
            return self.extract_parallel(indices, test, cb, threads.min(indices.len()));
        }

        let mut buf = Vec::new();
        let mut completed = 0u64;
        for &index in indices {
            cb.set_completed(completed)?;
            self.extract_one(index, test, cb, &mut buf, completed)?;
            completed += self.items[index as usize].get_unpack_size();
        }
        cb.set_completed(completed)?;
        Ok(())
    }

    /// Parallel output is safe when no path repeats (later entries overwrite earlier ones).
    fn can_extract_parallel(&self, indices: &[u32]) -> bool {
        let mut seen = HashSet::with_capacity(indices.len());
        indices.iter().all(|&i| seen.insert(self.items[i as usize].name.as_slice()))
    }

    fn extract_parallel(&self, indices: &[u32], test: bool, cb: &dyn ExtractCallback, workers: usize) -> Result<()> {
        // hard links refer to earlier items: create them after everything else
        let (links, normal): (Vec<u32>, Vec<u32>) = indices.iter().partition(|&&i| self.items[i as usize].is_hard_link());
        let next = AtomicUsize::new(0);
        let abort = AtomicBool::new(false);
        let first_error: Mutex<Option<SzError>> = Mutex::new(None);
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    let mut buf = Vec::new();
                    let pcb = ParallelCb { cb, reported: std::cell::Cell::new(0) };
                    loop {
                        if abort.load(Ordering::Relaxed) {
                            return;
                        }
                        let k = next.fetch_add(1, Ordering::Relaxed);
                        if k >= normal.len() {
                            return;
                        }
                        let index = normal[k];
                        pcb.reported.set(0);
                        let size = self.items[index as usize].get_unpack_size();
                        let r = self
                            .extract_one(index, test, &pcb, &mut buf, 0)
                            .and_then(|_| cb.add_completed(size.saturating_sub(pcb.reported.get())));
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
        if let Some(e) = first_error.into_inner().unwrap() {
            return Err(e);
        }
        let mut buf = Vec::new();
        for &index in &links {
            let pcb = ParallelCb { cb, reported: std::cell::Cell::new(0) };
            self.extract_one(index, test, &pcb, &mut buf, 0)?;
        }
        Ok(())
    }
}

/// Adapts per-item `set_completed(base + n)` calls of `extract_one` to `add_completed` deltas
/// for parallel workers.
struct ParallelCb<'a> {
    cb: &'a dyn ExtractCallback,
    reported: std::cell::Cell<u64>,
}

// SAFETY: a ParallelCb is used by exactly one worker thread; `Sync` is only required by the
// `Progress` supertrait bound and the Cell is never shared between threads.
unsafe impl Sync for ParallelCb<'_> {}

impl sz_core::Progress for ParallelCb<'_> {
    fn set_total(&self, _total: u64) {}
    fn set_completed(&self, completed: u64) -> Result<()> {
        let prev = self.reported.replace(completed);
        if completed > prev {
            self.cb.add_completed(completed - prev)?;
        }
        self.cb.check_break()
    }
    fn add_completed(&self, delta: u64) -> Result<()> {
        self.cb.add_completed(delta)
    }
    fn check_break(&self) -> Result<()> {
        self.cb.check_break()
    }
}

impl ExtractCallback for ParallelCb<'_> {
    fn get_stream(&self, index: u32, mode: AskMode) -> Result<Option<Box<dyn Write + Send>>> {
        self.cb.get_stream(index, mode)
    }
    fn prepare(&self, index: u32, mode: AskMode) -> Result<()> {
        self.cb.prepare(index, mode)
    }
    fn set_operation_result(&self, index: u32, result: OpResult, encrypted: bool) -> Result<()> {
        self.cb.set_operation_result(index, result, encrypted)
    }
    fn password(&self) -> Result<String> {
        self.cb.password()
    }
    fn allow_parallel(&self) -> bool {
        true
    }
}

/// kpidCharacts of an item.
fn item_characts(item: &ItemEx) -> String {
    let mut s = String::new();
    add_spec_char(item.link_flag, &mut s);
    if item.is_magic_gnu() {
        add_opt_spaced(&mut s, "GNU");
    } else if item.is_magic_posix_ustar_00() {
        add_opt_spaced(&mut s, "POSIX");
    } else {
        s.push(' ');
        for &c in &item.magic {
            add_spec_char(c, &mut s);
        }
    }
    if item.is_signed_checksum {
        add_opt_spaced(&mut s, "SignedChecksum");
    }
    if item.prefix_was_used {
        add_opt_spaced(&mut s, CHARACTS_PREFIX);
    }
    add_opt_spaced(&mut s, &item.encoding_characts.get_characts_string());
    add_spec_bools(&mut s, "LongName", item.long_name_was_used, item.long_name_was_used_2);
    add_spec_bools(&mut s, "LongLink", item.long_link_was_used, item.long_link_was_used_2);
    if item.mtime_is_bin {
        add_opt_spaced(&mut s, "bin_mtime");
    }
    if item.pack_size_is_bin {
        add_opt_spaced(&mut s, "bin_psize");
    }
    if item.size_is_bin {
        add_opt_spaced(&mut s, "bin_size");
    }
    add_spec_u64(&mut s, "PAX", item.num_pax_records);
    if item.pax_times.mtime.is_defined() {
        add_opt_spaced(&mut s, "mtime");
    }
    if item.pax_times.atime.is_defined() {
        add_opt_spaced(&mut s, "atime");
    }
    if item.pax_times.ctime.is_defined() {
        add_opt_spaced(&mut s, "ctime");
    }
    if item.pax_path_was_used {
        add_opt_spaced(&mut s, "pax_path");
    }
    if item.pax_link_was_used {
        add_opt_spaced(&mut s, "pax_linkpath");
    }
    if item.pax_size_was_used {
        add_opt_spaced(&mut s, "pax_size");
    }
    if !item.schily_fflags.is_empty() {
        add_opt_spaced(&mut s, "SCHILY.fflags=");
        s.push_str(&latin1(&item.schily_fflags));
    }
    if item.is_sparse() {
        add_opt_spaced(&mut s, "SPARSE");
    }
    if item.is_there_warning() {
        add_opt_spaced(&mut s, "WARNING");
    }
    if item.header_error {
        add_opt_spaced(&mut s, "ERROR");
    }
    if item.method_error {
        add_opt_spaced(&mut s, "METHOD_ERROR");
    }
    if item.pax_error {
        add_opt_spaced(&mut s, "PAX_error");
    }
    if !item.pax_extra.raw_lines.is_empty() {
        add_opt_spaced(&mut s, "PAX_unsupported_line");
    }
    if item.pax_overflow {
        add_opt_spaced(&mut s, "PAX_overflow");
    }
    s
}

/// CSparseStream: virtual file of `size` bytes with data blocks at `blocks` (zeros elsewhere).
struct SparseInStream {
    stream: InStreamRef,
    data_pos: u64,
    size: u64,
    blocks: Vec<super::item::SparseBlock>,
    phy_offsets: Vec<u64>,
}

impl InStream for SparseInStream {
    fn read_at(&self, virt_pos: u64, data: &mut [u8]) -> std::io::Result<usize> {
        if data.is_empty() || virt_pos >= self.size {
            return Ok(0);
        }
        let mut size = (data.len() as u64).min(self.size - virt_pos) as usize;
        if self.blocks.is_empty() {
            data[..size].fill(0);
            return Ok(size);
        }
        let (mut left, mut right) = (0usize, self.blocks.len());
        loop {
            let mid = (left + right) / 2;
            if mid == left {
                break;
            }
            if virt_pos < self.blocks[mid].offset {
                right = mid;
            } else {
                left = mid;
            }
        }
        let sb = self.blocks[left];
        let relat = virt_pos.wrapping_sub(sb.offset);
        if virt_pos >= sb.offset && relat < sb.size {
            size = (size as u64).min(sb.size - relat) as usize;
            let phy_pos = self.phy_offsets[left] + relat;
            self.stream.read_at(self.data_pos + phy_pos, &mut data[..size])
        } else {
            let next = if virt_pos < sb.offset {
                sb.offset
            } else if left + 1 < self.blocks.len() {
                self.blocks[left + 1].offset
            } else {
                self.size
            };
            size = (size as u64).min(next - virt_pos) as usize;
            data[..size].fill(0);
            Ok(size)
        }
    }
    fn size(&self) -> std::io::Result<u64> {
        Ok(self.size)
    }
}

impl InArchive for TarHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        match self.open2(stream.clone(), cb) {
            Ok(()) => {
                self.stream = Some(stream);
                Ok(())
            }
            Err(e) => {
                self.items.clear();
                Err(e)
            }
        }
    }

    fn close(&mut self) {
        self.is_arc = false;
        self.arc.clear();
        self.encoding_characts.clear();
        self.items.clear();
        self.stream = None;
    }

    fn num_items(&self) -> u32 {
        self.items.len() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        self.get_property(index, prop)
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

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        match self.get_stream(index) {
            Err(SzError::Unsupported(_)) => Ok(None),
            r => r,
        }
    }

    fn set_open_properties(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.set_properties_impl(props)
    }

    fn as_out(&mut self) -> Option<&mut dyn OutArchive> {
        Some(self)
    }
}

impl TarHandler {
    /// SetProperties.
    pub(crate) fn set_properties_impl(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.init();
        for (name, prop) in props {
            let name = name.to_ascii_lowercase();
            if name.is_empty() {
                return Err(SzError::InvalidArg("empty property name".into()));
            }
            if let Some(rest) = name.strip_prefix('x') {
                // some clients write 'x' property. So we support it
                let mut level = 0;
                parse_prop_to_u32(rest, prop, &mut level)?;
            } else if name == "cp" {
                let mut cp = CP_OEMCP;
                parse_prop_to_u32("", prop, &mut cp)?;
                self.force_code_page = true;
                self.cur_code_page = cp;
                self.specified_code_page = cp;
            } else if name.starts_with("mt") || name.starts_with("memuse") {
            } else if name == "m" {
                let PropValue::Str(s) = prop else { return Err(SzError::InvalidArg("m".into())) };
                if s.eq_ignore_ascii_case("pax") || s.eq_ignore_ascii_case("posix") {
                    self.posix_mode = true;
                } else if s.eq_ignore_ascii_case("gnu") {
                    self.posix_mode = false;
                } else {
                    return Err(SzError::InvalidArg(format!("m={s}")));
                }
                self.posix_mode_was_forced = true;
            } else if !self.handler_time_options.parse(&name, prop)? {
                return Err(SzError::InvalidArg(name));
            }
        }
        Ok(())
    }
}

/// Used by tests: true if the whole buffer is zero.
pub fn is_zero(data: &[u8]) -> bool {
    !is_buf_non_zero(data)
}
