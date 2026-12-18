//! Port of 7z2606-src/CPP/7zip/Archive/7z/7zHandler.{h,cpp} and 7zProperties.cpp: the
//! IInArchive side of the 7z handler (open, properties, extract).

use super::decode::{DecodeParams, FolderDecoder};
use super::extract::{ExtractEnv, extract};
use super::handler_out::OutHandler;
use super::header::*;
use super::input::{CryptoVars, InArchive as Reader};
use super::item::{DbEx, NUM_NO_INDEX};
use std::io::{self, Write};
use std::sync::Arc;
use sz_core::error::error_flags;
use sz_core::stream::{InStreamRef, MultiInStream};
use sz_core::util::get_u32;
use sz_core::{ExtractCallback, FileTime, InArchive, OpenCallback, OutArchive, PropId, PropValue, Result, SzError};

const K_ID_ENCRYPTED: u64 = 97;
const K_ID_METHOD: u64 = 98;
const K_ID_BLOCK: u64 = 99;

/// kPropMap: 7z property id -> PropId.
fn map_prop(id: u64) -> Option<PropId> {
    Some(match id {
        nid::NAME => PropId::Path,
        nid::SIZE => PropId::Size,
        nid::PACK_INFO => PropId::PackSize,
        nid::CTIME => PropId::CTime,
        nid::MTIME => PropId::MTime,
        nid::ATIME => PropId::ATime,
        nid::WIN_ATTRIB => PropId::Attrib,
        nid::START_POS => PropId::Position,
        nid::CRC => PropId::Crc,
        nid::ANTI => PropId::IsAnti,
        K_ID_ENCRYPTED => PropId::Encrypted,
        K_ID_METHOD => PropId::Method,
        K_ID_BLOCK => PropId::Block,
        _ => return None,
    })
}

const ARC_PROPS: &[PropId] = &[PropId::HeadersSize, PropId::Method, PropId::Solid, PropId::NumBlocks];

/// The 7z handler (NArchive::N7z::CHandler).
pub struct SevenZHandler {
    pub(crate) stream: Option<InStreamRef>,
    pub(crate) db: DbEx,
    /// Password state of the opened archive (encrypted headers).
    pub(crate) crypto: CryptoVars,
    pop_ids: Vec<PropId>,
    pub(crate) num_threads: u32,
    pub(crate) mem_usage_decompress: u64,
    pub(crate) out: OutHandler,
}

impl Default for SevenZHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl SevenZHandler {
    pub fn new() -> Self {
        let common = crate::common::handler_out::CommonMethodProps::default();
        SevenZHandler {
            stream: None,
            db: DbEx::default(),
            crypto: CryptoVars::default(),
            pop_ids: Vec::new(),
            num_threads: common.num_threads,
            mem_usage_decompress: common.mem_usage_decompress,
            out: OutHandler::new(),
        }
    }

    /// The opened database (for the update code).
    pub fn database(&self) -> &DbEx {
        &self.db
    }

    fn fill_pop_ids(&mut self) {
        let mut src: Vec<u64> = self.db.arc_info.file_info_pop_ids.clone();
        src.retain(|&x| x != nid::EMPTY_STREAM && x != nid::EMPTY_FILE);
        let mut dest: Vec<u64> = Vec::new();
        for id in
            [nid::NAME, nid::ANTI, nid::SIZE, nid::PACK_INFO, nid::CTIME, nid::MTIME, nid::ATIME, nid::WIN_ATTRIB, nid::CRC, nid::COMMENT]
        {
            if let Some(p) = src.iter().position(|&x| x == id) {
                dest.push(id);
                src.remove(p);
            }
        }
        dest.extend(src);
        dest.push(K_ID_ENCRYPTED);
        dest.push(K_ID_METHOD);
        dest.push(K_ID_BLOCK);
        for id in [nid::MTIME, nid::PACK_INFO, nid::SIZE, nid::NAME] {
            if let Some(p) = dest.iter().position(|&x| x == id) {
                dest.remove(p);
            }
            dest.insert(0, id);
        }
        self.pop_ids = dest.into_iter().filter_map(map_prop).collect();
    }

    fn is_folder_encrypted(&self, folder: u32) -> bool {
        if folder == NUM_NO_INDEX {
            return false;
        }
        self.db.folders.parse_folder_ex(folder as usize).map(|f| f.is_encrypted()).unwrap_or(false)
    }

    /// SetMethodToProp.
    fn method_prop(&self, folder: u32) -> PropValue {
        if folder == NUM_NO_INDEX {
            return PropValue::Empty;
        }
        let Ok(f) = self.db.folders.parse_folder_ex(folder as usize) else { return PropValue::Empty };
        let mut parts: Vec<String> = Vec::new();
        let mut len = 0usize;
        let mut truncated = false;
        for c in &f.coders {
            if len > 256 - 32 {
                truncated = true;
                break;
            }
            let s = coder_method_string(c.method_id, &c.props);
            len += s.len() + 1;
            parts.push(s);
        }
        // 7-Zip fills its buffer from the end, so the first coder ends up last.
        parts.reverse();
        let mut s = parts.join(" ");
        if truncated {
            s = format!("... {s}");
        }
        PropValue::Str(s)
    }

    fn open_impl(&mut self, stream: InStreamRef, max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        let mut stream = stream;
        // Multi-volume: name.7z.001 + name.7z.002 + ... (7-Zip does this in its Split handler).
        if let Some(name) = cb.archive_name()
            && let Some(base) = name.strip_suffix(".001")
        {
            let mut vols: Vec<InStreamRef> = vec![stream.clone()];
            let mut n = 2u32;
            while let Some(v) = cb.volume_stream(&format!("{base}.{n:03}")) {
                vols.push(v);
                n += 1;
            }
            if vols.len() > 1 {
                stream = Arc::new(MultiInStream::new(vols)?);
            }
        }
        let mut reader = Reader::new();
        self.db.is_arc = false;
        if !reader.open(stream.clone(), max_check_start)? {
            return Err(SzError::NotArchive);
        }
        self.db.is_arc = true;
        let get_password = || cb.password();
        let params = DecodeParams {
            get_password: Some(&get_password),
            mt_mode: true,
            num_threads: self.num_threads,
            mem_usage: self.mem_usage_decompress,
        };
        let mut crypto = CryptoVars::default();
        let r = reader.read_database(&mut self.db, &params, &mut crypto);
        self.crypto = crypto;
        match r {
            Ok(true) => {}
            Ok(false) => {
                if self.crypto.is_encrypted && self.db.there_is_header_error {
                    return Err(SzError::WrongPassword);
                }
                if self.db.unsupported_feature_error {
                    return Err(SzError::Unsupported("7z feature".into()));
                }
                if self.db.there_is_header_error {
                    return Err(SzError::Headers(String::new()));
                }
                return Err(SzError::NotArchive);
            }
            Err(e) => {
                if self.crypto.is_encrypted && matches!(e, SzError::Data(_) | SzError::Crc | SzError::UnexpectedEnd | SzError::Headers(_)) {
                    return Err(SzError::WrongPassword);
                }
                return Err(e);
            }
        }
        self.stream = Some(stream);
        self.fill_pop_ids();
        Ok(())
    }
}

/// GetStringForSizeValue.
pub(crate) fn size_value_string(val: u32) -> String {
    for i in 0..32 {
        if (1u32 << i) == val {
            return i.to_string();
        }
    }
    if val & ((1 << 20) - 1) == 0 {
        format!("{}m", val >> 20)
    } else if val & ((1 << 10) - 1) == 0 {
        format!("{}k", val >> 10)
    } else {
        format!("{val}b")
    }
}

/// GetLzma2String.
pub(crate) fn lzma2_string(d: u32) -> String {
    if d > 40 {
        String::new()
    } else if d & 1 == 0 {
        ((d >> 1) + 12).to_string()
    } else {
        let mut d = (d >> 1) + 1;
        let mut c = 'k';
        if d >= 10 {
            c = 'm';
            d -= 10;
        }
        format!("{}{}", 3u32 << d, c)
    }
}

fn method_name_or_hex(id: u64) -> String {
    match sz_codecs::method_name(id) {
        Some(n) => n.to_string(),
        None => {
            // ConvertMethodIdToString: two upper-case hex digits per byte
            let mut s = String::new();
            let mut v = id;
            let mut bytes = Vec::new();
            loop {
                bytes.push((v & 0xFF) as u8);
                v >>= 8;
                if v == 0 {
                    break;
                }
            }
            for b in bytes.iter().rev() {
                s.push_str(&format!("{b:02X}"));
            }
            s
        }
    }
}

/// One coder of SetMethodToProp.
fn coder_method_string(id: u64, props: &[u8]) -> String {
    let (name, s): (&str, String) = match id {
        K_LZMA => {
            let mut s = String::new();
            if props.len() == 5 {
                s = size_value_string(get_u32(props, 1));
                let mut d = props[0] as u32;
                if d != 0x5D {
                    let lc = d % 9;
                    d /= 9;
                    let pb = d / 5;
                    let lp = d % 5;
                    if lc != 3 {
                        s += &format!(":lc{lc}");
                    }
                    if lp != 0 {
                        s += &format!(":lp{lp}");
                    }
                    if pb != 2 {
                        s += &format!(":pb{pb}");
                    }
                }
            }
            ("LZMA", s)
        }
        K_LZMA2 => ("LZMA2", if props.len() == 1 { lzma2_string(props[0] as u32) } else { String::new() }),
        K_PPMD => {
            ("PPMD", if props.len() == 5 { format!("o{}:mem{}", props[0], size_value_string(get_u32(props, 1))) } else { String::new() })
        }
        K_DELTA => ("Delta", if props.len() == 1 { (props[0] as u32 + 1).to_string() } else { String::new() }),
        K_ARM64 | K_RISCV => {
            (if id == K_ARM64 { "ARM64" } else { "RISCV" }, if props.len() == 4 { get_u32(props, 0).to_string() } else { String::new() })
        }
        K_BCJ2 => ("BCJ2", String::new()),
        K_BCJ => ("BCJ", String::new()),
        K_AES => ("7zAES", if !props.is_empty() { (props[0] & 0x3F).to_string() } else { String::new() }),
        _ => return method_name_or_hex(id),
    };
    if s.is_empty() { name.to_string() } else { format!("{name}:{s}") }
}

fn time_prop(v: &super::item::UInt64DefVector, i: usize) -> PropValue {
    match v.get_item(i) {
        Some(t) => PropValue::Time(FileTime::with_prec(t, sz_core::time::prec::HUNDRED_NS)),
        None => PropValue::Empty,
    }
}

impl InArchive for SevenZHandler {
    fn open(&mut self, stream: InStreamRef, max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        let r = self.open_impl(stream, max_check_start, cb);
        if r.is_err() {
            // keep the error flags of `db` for archive_property(ErrorFlags)
            self.stream = None;
            let flags = (self.db.is_arc, self.db.there_is_header_error, self.db.unexpected_end, self.db.unsupported_feature_error);
            self.db = DbEx::default();
            (self.db.is_arc, self.db.there_is_header_error, self.db.unexpected_end, self.db.unsupported_feature_error) = flags;
        }
        r
    }

    fn close(&mut self) {
        self.stream = None;
        self.db = DbEx::default();
        self.crypto = CryptoVars::default();
        self.pop_ids.clear();
    }

    fn num_items(&self) -> u32 {
        self.db.files.len() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let i = index as usize;
        let Some(item) = self.db.files.get(i) else { return Err(SzError::InvalidArg("index".into())) };
        let folder = self.db.file_index_to_folder_index_map.get(i).copied().unwrap_or(NUM_NO_INDEX);
        Ok(match prop {
            PropId::IsDir => PropValue::Bool(item.is_dir),
            PropId::Size => PropValue::U64(item.size),
            PropId::PackSize => {
                if folder != NUM_NO_INDEX {
                    if self.db.folder_start_file_index[folder as usize] == index {
                        PropValue::U64(self.db.folder_full_pack_size(folder as usize))
                    } else {
                        PropValue::Empty
                    }
                } else {
                    PropValue::U64(0)
                }
            }
            PropId::Position => self.db.start_pos.get_item(i).map(PropValue::U64).unwrap_or(PropValue::Empty),
            PropId::CTime => time_prop(&self.db.ctime, i),
            PropId::ATime => time_prop(&self.db.atime, i),
            PropId::MTime => time_prop(&self.db.mtime, i),
            PropId::Attrib => {
                if self.db.attrib.valid_and_defined(i) {
                    PropValue::U32(self.db.attrib.vals[i])
                } else {
                    PropValue::Empty
                }
            }
            PropId::Crc => {
                if item.crc_defined {
                    PropValue::U32(item.crc)
                } else {
                    PropValue::Empty
                }
            }
            PropId::Encrypted => PropValue::Bool(self.is_folder_encrypted(folder)),
            PropId::IsAnti => PropValue::Bool(self.db.is_item_anti(i)),
            PropId::Path => {
                // GetPath_Prop: names >= 16 KiB symbols are not returned.
                if self.db.name_offsets.len() > i + 1 && self.db.name_offsets[i + 1] - self.db.name_offsets[i] > (1 << 14) {
                    PropValue::Empty
                } else {
                    let p = self.db.get_path(i);
                    if p.is_empty() && self.db.name_offsets.is_empty() { PropValue::Empty } else { PropValue::Str(p) }
                }
            }
            PropId::Method => self.method_prop(folder),
            PropId::Block => {
                if folder != NUM_NO_INDEX {
                    PropValue::U32(folder)
                } else {
                    PropValue::Empty
                }
            }
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        let db = &self.db;
        Ok(match prop {
            PropId::Method => {
                let pm = &db.folders.parsed_methods;
                let mut s = String::new();
                for &id in &pm.ids {
                    if !s.is_empty() {
                        s.push(' ');
                    }
                    if id == K_LZMA2 {
                        s += "LZMA2:";
                        s += &lzma2_string(pm.lzma2_prop as u32);
                    } else if id == K_LZMA {
                        s += "LZMA:";
                        s += &size_value_string(pm.lzma_dic);
                    } else {
                        s += &method_name_or_hex(id);
                    }
                }
                PropValue::Str(s)
            }
            PropId::Solid => PropValue::Bool(db.is_solid()),
            PropId::NumBlocks => PropValue::U32(db.folders.num_folders),
            PropId::HeadersSize => PropValue::U64(db.headers_size),
            PropId::PhySize => PropValue::U64(db.phy_size),
            PropId::Offset => {
                if db.arc_info.start_position != 0 {
                    PropValue::U64(db.arc_info.start_position)
                } else {
                    PropValue::Empty
                }
            }
            PropId::WarningFlags => {
                let mut v = 0;
                if db.start_header_was_recovered {
                    v |= error_flags::HEADERS_ERROR;
                }
                if db.unsupported_feature_warning {
                    v |= error_flags::UNSUPPORTED_FEATURE;
                }
                if v != 0 { PropValue::U32(v) } else { PropValue::Empty }
            }
            PropId::ErrorFlags => {
                let mut v = 0;
                if !db.is_arc {
                    v |= error_flags::IS_NOT_ARC;
                }
                if db.there_is_header_error {
                    v |= error_flags::HEADERS_ERROR;
                }
                if db.unexpected_end {
                    v |= error_flags::UNEXPECTED_END;
                }
                if db.unsupported_feature_error {
                    v |= error_flags::UNSUPPORTED_FEATURE;
                }
                PropValue::U32(v)
            }
            PropId::ReadOnly => {
                if !db.can_update() {
                    PropValue::Bool(true)
                } else {
                    PropValue::Empty
                }
            }
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        &self.pop_ids
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        ARC_PROPS
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let Some(stream) = self.stream.as_ref() else { return Err(SzError::Other("archive is not open".into())) };
        let env = ExtractEnv {
            db: &self.db,
            stream,
            num_threads: self.num_threads,
            mem_usage: self.mem_usage_decompress,
            check_crc: self.out.crc_size() != 0,
        };
        extract(&env, indices, test, cb)
    }

    /// IInArchiveGetStream::GetStream. 7-Zip's 7z CHandler doesn't implement it (its File
    /// Manager extracts a nested archive to a temp file instead); this does the equivalent
    /// in-process so the GUI can open an archive stored inside a 7z:
    /// * a folder of a single Copy coder: a zero-copy window of the packed data;
    /// * any other folder (solid or not): the folder is decoded up to the end of the item
    ///   (exactly what extraction of that one item does) into memory / an unlinked temp file
    ///   (`SpillBuffer`), and the CRC is checked like CFolderOutStream does.
    ///
    /// Returns `None` for directories and for encrypted folders when no password is known
    /// (the caller then falls back to extraction, which can ask for one).
    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        self.item_stream_with(index, &sz_core::NoOpenCallback)
    }

    /// [`Self::item_stream`] reporting the decoded folder bytes (`offset + size` in total) to
    /// `cb`; `Err(Aborted)` from the callback stops the decoder.
    fn item_stream_with(&mut self, index: u32, cb: &dyn OpenCallback) -> Result<Option<InStreamRef>> {
        let i = index as usize;
        let Some(item) = self.db.files.get(i) else { return Err(SzError::InvalidArg("index".into())) };
        if item.is_dir {
            return Ok(None);
        }
        let (size, crc, crc_defined) = (item.size, item.crc, item.crc_defined);
        let Some(stream) = self.stream.clone() else { return Err(SzError::Other("archive is not open".into())) };
        let folder = self.db.file_index_to_folder_index_map[i];
        if folder == NUM_NO_INDEX || size == 0 {
            return Ok(Some(Arc::new(sz_core::stream::MemInStream::new(Vec::new()))));
        }
        let fi = folder as usize;
        // Offset of the item in the folder's unpacked data.
        let start_file = self.db.folder_start_file_index[fi] as usize;
        let offset: u64 = self.db.files[start_file..i].iter().map(|f| f.size).sum();
        let f = self.db.folders.parse_folder_ex(fi)?;
        if f.is_encrypted() && !self.crypto.password_is_defined {
            return Ok(None);
        }
        if f.coders.len() == 1 && f.coders[0].method_id == K_COPY && f.pack_streams.len() == 1 {
            let pack = self.db.folders.fo_start_pack_stream_index[fi] as usize;
            let pos = self.db.arc_info.data_start_position + self.db.folders.pack_positions[pack];
            if offset + size > self.db.folders.stream_pack_size(pack) {
                return Err(SzError::UnexpectedEnd);
            }
            return Ok(Some(Arc::new(sz_core::stream::SubInStream::new(stream, pos + offset, size))));
        }

        let params =
            DecodeParams { get_password: None, mt_mode: true, num_threads: self.num_threads, mem_usage: self.mem_usage_decompress };
        let mut crypto = CryptoVars {
            is_encrypted: self.crypto.is_encrypted,
            password_is_defined: self.crypto.password_is_defined,
            password: self.crypto.password.clone(),
        };
        let start_pos = self.db.arc_info.data_start_position;
        let folders = &self.db.folders;
        let (_, s) = crate::gz::stream_common::decode_for_open(cb, Some(offset + size), None, |sink, progress| {
            let mut out = ItemCapture { skip: offset, rem: size, crc: sz_hash::Crc32::new(), sink };
            let r = FolderDecoder::new().decode(
                &stream,
                start_pos,
                folders,
                fi,
                &mut out,
                Some(progress as &dyn sz_core::CoderProgress),
                &params,
                &mut crypto,
            );
            match r {
                Err(e) if !super::mixer::is_cut(&e) => return Err(e),
                _ => {}
            }
            if out.rem != 0 {
                return Err(SzError::UnexpectedEnd);
            }
            if crc_defined && out.crc.digest() != crc {
                return Err(SzError::Crc);
            }
            Ok(())
        })?;
        Ok(Some(s))
    }

    fn set_open_properties(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        // 7zz is built without Z7_EXTRACT_ONLY, so the handler's one ISetProperties is the
        // 7zHandlerOut.cpp version: it accepts every update property (`-mx9`, `-m0=...`) when the
        // archive is opened for update, and shares -mmt / -memuse with extraction.
        OutArchive::set_properties(self, props)
    }

    fn as_out(&mut self) -> Option<&mut dyn OutArchive> {
        Some(self)
    }
}

/// Output of [`SevenZHandler::item_stream_with`]: drops the folder data before the item, keeps
/// the item (with its CRC) and cuts the decoder after it (WritingWasCut). All decoded bytes
/// count as open progress.
struct ItemCapture<'a, 'b> {
    skip: u64,
    rem: u64,
    crc: sz_hash::Crc32,
    sink: &'a mut crate::gz::stream_common::OpenDecodeSink<'b>,
}

impl Write for ItemCapture<'_, '_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.skip >= data.len() as u64 {
            self.skip -= data.len() as u64;
            self.sink.advance(data.len() as u64)?;
            return Ok(data.len());
        }
        if self.rem == 0 {
            return Err(super::mixer::broken_pipe());
        }
        let d = &data[self.skip as usize..];
        let n = (d.len() as u64).min(self.rem) as usize;
        self.crc.update(&d[..n]);
        self.sink.advance(self.skip)?;
        self.sink.write_all(&d[..n])?;
        self.rem -= n as u64;
        let used = self.skip as usize + n;
        self.skip = 0;
        Ok(used)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
