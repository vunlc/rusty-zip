//! Port of 7z2606-src/CPP/7zip/Archive/7z/7zHandlerOut.cpp (COutHandler + CHandler::UpdateItems,
//! SetMainMethod, SetHeaderMethod, SetProperties).

use super::compression_mode::{Bond2, CompressionMethodMode, MethodFull};
use super::handler::SevenZHandler;
use super::header::*;
use super::out::HeaderOptions;
use super::update::{UpdItem, UpdateOptions, update};
use crate::common::handler_out::{BoolPair, HandlerTimeOptions, MultiMethodProps};
use crate::common::method_props::{OneMethodInfo, parse_prop_to_u32, parse_u32_prefix, prop_to_bool, string_to_bool};
use sz_core::stream::WriteSeek;
use sz_core::{CoderPropId, OutArchive, PropValue, Result, SzError, UpdateCallback, UpdateItem};

const K_DECODER_COMPATIBILITY_VERSION: u32 = 2301;
const K_LZMA_NAME: &str = "LZMA";
const K_DEFAULT_METHOD_NAME: &str = "LZMA2";
const K_COPY_NAME: &str = "Copy";
const K_MATCH_FINDER_FOR_HEADERS: &str = "BT2";
const K_NUM_FAST_BYTES_FOR_HEADERS: u32 = 273;
const K_LEVEL_FOR_HEADERS: u32 = 5;
const K_DICTIONARY_FOR_HEADERS: u32 = 1 << 20;

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_UNIX_EXTENSION: u32 = 0x8000;

fn invalid(s: &str) -> SzError {
    SzError::InvalidArg(s.to_string())
}

/// g_filter_pairs.
const FILTER_PAIRS: &[(u64, &str)] = &[
    (K_DELTA, "Delta"),
    (K_ARM64, "ARM64"),
    (K_RISCV, "RISCV"),
    (K_SWAP2, "SWAP2"),
    (K_SWAP4, "SWAP4"),
    (K_BCJ, "BCJ"),
    (K_BCJ2, "BCJ2"),
    (K_PPC, "PPC"),
    (K_IA64, "IA64"),
    (K_ARM, "ARM"),
    (K_ARMT, "ARMT"),
    (K_SPARC, "SPARC"),
];

fn add_to_unique_sorted(v: &mut Vec<u64>, id: u64) {
    if let Err(p) = v.binary_search(&id) {
        v.insert(p, id);
    }
}

/// COutHandler.
#[derive(Debug, Clone)]
pub struct OutHandler {
    pub mm: MultiMethodProps,
    num_solid_files: u64,
    num_solid_bytes: u64,
    num_solid_bytes_defined: bool,
    solid_extension: bool,
    use_type_sorting: bool,
    compress_headers: bool,
    encrypt_headers_specified: bool,
    encrypt_headers: bool,
    time_options: HandlerTimeOptions,
    write_attrib: BoolPair,
    use_multi_thread_mixer: bool,
    remove_sfx_block: bool,
    decoder_compatibility_version: u32,
    enabled_filters: Vec<u64>,
    disabled_filters: Vec<u64>,
    bonds: Vec<Bond2>,
}

impl Default for OutHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl OutHandler {
    pub fn new() -> Self {
        let mut h = OutHandler {
            mm: MultiMethodProps::default(),
            num_solid_files: u64::MAX,
            num_solid_bytes: u64::MAX,
            num_solid_bytes_defined: false,
            solid_extension: false,
            use_type_sorting: false,
            compress_headers: true,
            encrypt_headers_specified: false,
            encrypt_headers: false,
            time_options: HandlerTimeOptions::default(),
            write_attrib: BoolPair::default(),
            use_multi_thread_mixer: true,
            remove_sfx_block: false,
            decoder_compatibility_version: K_DECODER_COMPATIBILITY_VERSION,
            enabled_filters: Vec::new(),
            disabled_filters: Vec::new(),
            bonds: Vec::new(),
        };
        h.init_props();
        h
    }

    pub fn crc_size(&self) -> u32 {
        self.mm.crc_size
    }

    fn init_solid(&mut self) {
        self.num_solid_files = u64::MAX;
        self.num_solid_bytes = u64::MAX;
        self.solid_extension = false;
        self.num_solid_bytes_defined = false;
    }

    /// InitProps7z.
    fn init_props_7z(&mut self) {
        self.remove_sfx_block = false;
        self.compress_headers = true;
        self.encrypt_headers_specified = false;
        self.encrypt_headers = false;
        self.time_options.init();
        self.write_attrib = BoolPair::default();
        self.use_multi_thread_mixer = true;
        self.init_solid();
        self.use_type_sorting = false;
        self.decoder_compatibility_version = K_DECODER_COMPATIBILITY_VERSION;
        self.enabled_filters.clear();
        self.disabled_filters.clear();
    }

    /// InitProps.
    fn init_props(&mut self) {
        self.mm.init();
        self.init_props_7z();
    }

    /// SetSolidFromString.
    fn set_solid_from_string(&mut self, s: &str) -> Result<()> {
        let s2: Vec<char> = s.to_ascii_lowercase().chars().collect();
        let mut i = 0;
        while i < s2.len() {
            let start = i;
            let mut v: u64 = 0;
            while i < s2.len() && s2[i].is_ascii_digit() {
                v = v.wrapping_mul(10).wrapping_add(s2[i] as u64 - '0' as u64);
                i += 1;
            }
            if start == i {
                if s2[i] != 'e' {
                    return Err(invalid(s));
                }
                i += 1;
                self.solid_extension = true;
                continue;
            }
            if i == s2.len() {
                return Err(invalid(s));
            }
            let c = s2[i];
            i += 1;
            if c == 'f' {
                self.num_solid_files = v.max(1);
            } else {
                let bits = match c {
                    'b' => 0,
                    'k' => 10,
                    'm' => 20,
                    'g' => 30,
                    't' => 40,
                    _ => return Err(invalid(s)),
                };
                self.num_solid_bytes = v << bits;
                self.num_solid_bytes_defined = true;
            }
        }
        Ok(())
    }

    /// SetSolidFromPROPVARIANT.
    fn set_solid_from_prop(&mut self, value: &PropValue) -> Result<()> {
        let is_solid = match value {
            PropValue::Empty => true,
            PropValue::Bool(b) => *b,
            PropValue::Str(s) => match string_to_bool(s) {
                Some(b) => b,
                None => return self.set_solid_from_string(s),
            },
            _ => return Err(invalid("s")),
        };
        if is_solid {
            self.init_solid();
        } else {
            self.num_solid_files = 1;
        }
        Ok(())
    }

    /// SetProperty.
    fn set_property(&mut self, name_spec: &str, value: &PropValue) -> Result<()> {
        let name = name_spec.to_ascii_lowercase();
        if name.is_empty() {
            return Err(invalid("empty property name"));
        }
        if let Some(rest) = name.strip_prefix('s') {
            if rest.is_empty() {
                return self.set_solid_from_prop(value);
            }
            if !matches!(value, PropValue::Empty) {
                return Err(invalid(&name));
            }
            return self.set_solid_from_string(rest);
        }
        let (_, index) = parse_u32_prefix(&name);
        if index == 0 {
            match name.as_str() {
                "rsfx" => {
                    self.remove_sfx_block = prop_to_bool(value)?;
                    return Ok(());
                }
                "hc" => {
                    self.compress_headers = prop_to_bool(value)?;
                    return Ok(());
                }
                "hcf" => {
                    return if prop_to_bool(value)? { Ok(()) } else { Err(invalid("hcf")) };
                }
                "he" => {
                    self.encrypt_headers = prop_to_bool(value)?;
                    self.encrypt_headers_specified = true;
                    return Ok(());
                }
                _ => {}
            }
            if self.time_options.parse(&name, value)? {
                let p = self.time_options.prec;
                // k_PropVar_TimePrec_0 = 0, k_PropVar_TimePrec_HighPrec = 3, k_PropVar_TimePrec_100ns = 16 + 7
                if p != u32::MAX && p != 0 && p != 3 && p != 16 + 7 {
                    return Err(invalid(&name));
                }
                return Ok(());
            }
            match name.as_str() {
                "tr" => {
                    self.write_attrib = BoolPair { val: prop_to_bool(value)?, def: true };
                    return Ok(());
                }
                "mtf" => {
                    self.use_multi_thread_mixer = prop_to_bool(value)?;
                    return Ok(());
                }
                "qs" => {
                    self.use_type_sorting = prop_to_bool(value)?;
                    return Ok(());
                }
                _ => {}
            }
            if let Some(rest) = name.strip_prefix("yv") {
                let mut v = 1 << 16;
                parse_prop_to_u32(rest, value, &mut v)?;
                self.decoder_compatibility_version = v;
                return Ok(());
            }
            if let Some(rest) = name.strip_prefix("yf") {
                let enabled = match rest {
                    "a" => true,
                    "d" => false,
                    _ => return Err(invalid(&name)),
                };
                let PropValue::Str(s) = value else { return Err(invalid(&name)) };
                let id = FILTER_PAIRS.iter().find(|(_, n)| n.eq_ignore_ascii_case(s)).map(|(id, _)| *id).ok_or_else(|| invalid(s))?;
                add_to_unique_sorted(if enabled { &mut self.enabled_filters } else { &mut self.disabled_filters }, id);
                return Ok(());
            }
        }
        self.mm.set_property(&name, value)
    }

    /// CHandler::SetProperties.
    pub fn set_properties(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.bonds.clear();
        self.init_props();
        for (name, value) in props {
            let mut name = name.to_ascii_lowercase();
            if name.is_empty() {
                return Err(invalid("empty property name"));
            }
            if name.contains(':') && name.starts_with('b') {
                if !matches!(value, PropValue::Empty) {
                    return Err(invalid(&name));
                }
                name.remove(0);
                let (out_coder, out_stream, rest) = parse_bond(&name)?;
                let Some(rest) = rest.strip_prefix(':') else { return Err(invalid(&name)) };
                let (in_coder, in_stream, rest) = parse_bond(rest)?;
                if in_stream != 0 || !rest.is_empty() {
                    return Err(invalid(&name));
                }
                self.bonds.push(Bond2 { out_coder, out_stream, in_coder });
                continue;
            }
            self.set_property(&name, value)?;
        }
        let num_empty = self.mm.get_num_empty_methods() as u32;
        if num_empty > 0 {
            if self.bonds.iter().any(|b| b.in_coder < num_empty || b.out_coder < num_empty) {
                return Err(invalid("bonds"));
            }
            for b in self.bonds.iter_mut() {
                b.in_coder -= num_empty;
                b.out_coder -= num_empty;
            }
            self.mm.methods.drain(..num_empty as usize);
        }
        let n = self.mm.methods.len() as u32;
        if self.bonds.iter().any(|b| b.in_coder >= n || b.out_coder >= n) {
            return Err(invalid("bonds"));
        }
        Ok(())
    }

    /// SetHeaderMethod.
    fn set_header_method(&self, header_method: &mut CompressionMethodMode) -> Result<()> {
        if !self.compress_headers {
            return Ok(());
        }
        let mut m = OneMethodInfo { method_name: K_LZMA_NAME.into(), ..Default::default() };
        m.add_prop_ascii(CoderPropId::MatchFinder, K_MATCH_FINDER_FOR_HEADERS);
        m.add_prop_level(K_LEVEL_FOR_HEADERS);
        m.add_prop32(CoderPropId::NumFastBytes, K_NUM_FAST_BYTES_FOR_HEADERS);
        m.add_prop32(CoderPropId::DictionarySize, K_DICTIONARY_FOR_HEADERS);
        m.add_prop_num_threads(1);
        header_method.methods.push(props_method_to_full_method(&m)?);
        Ok(())
    }

    /// SetMainMethod.
    fn set_main_method(&mut self, mode: &mut CompressionMethodMode) -> Result<()> {
        mode.bonds = self.bonds.clone();
        let mut methods = self.mm.methods.clone();
        for m in methods.iter_mut() {
            if m.method_name.is_empty() {
                m.method_name = K_DEFAULT_METHOD_NAME.into();
            }
        }
        if methods.is_empty() {
            let name = if self.mm.get_level() == 0 { K_COPY_NAME } else { K_DEFAULT_METHOD_NAME };
            methods.push(OneMethodInfo { method_name: name.into(), ..Default::default() });
            mode.default_method_was_inserted = true;
        }
        if !self.mm.filter_method.method_name.is_empty() {
            for b in mode.bonds.iter_mut() {
                b.in_coder += 1;
                b.out_coder += 1;
            }
            methods.insert(0, self.mm.filter_method.clone());
            mode.filter_was_inserted = true;
        }

        const K_SOLID_BYTES_MIN: u64 = 1 << 24;
        const K_SOLID_BYTES_MAX: u64 = 1 << 32;
        let mut need_solid = false;

        for one in methods.iter_mut() {
            self.mm.set_global_level_to(one);
            let num_threads_was_specified = one.get_num_threads() >= 0;
            if !num_threads_was_specified {
                MultiMethodProps::set_method_threads_to_if_not_found(one, mode.num_threads);
            }
            let mut full = props_method_to_full_method(one)?;
            full.set_num_threads = true;
            full.num_threads = mode.num_threads;
            if full.id != K_COPY {
                need_solid = true;
            }
            let mut dic_size: u64 = match full.id {
                K_LZMA | K_LZMA2 => one.get_lzma_dic_size(),
                K_PPMD => one.get_ppmd_mem_size(),
                K_DEFLATE => 1 << 15,
                K_DEFLATE64 => 1 << 16,
                K_BZIP2 => one.get_bzip2_block_size() as u64,
                _ => {
                    mode.methods.push(full);
                    continue;
                }
            };
            let mut num_solid_bytes: u64;
            if full.id == K_LZMA2 {
                let mut cs = dic_size << 2;
                const K_MIN: u64 = 1 << 20;
                const K_MAX: u64 = 1 << 28;
                cs = cs.clamp(K_MIN, K_MAX);
                if cs < dic_size {
                    cs = dic_size;
                }
                cs += K_MIN - 1;
                cs &= !(K_MIN - 1);
                num_solid_bytes = cs << 6;
                let cs = one.get_xz_block_size();
                if dic_size > cs {
                    dic_size = cs;
                }
                let _ = dic_size;
                num_solid_bytes = num_solid_bytes.min(1 << 34);
                full.set_num_threads = false;
                if !num_threads_was_specified && !mode.num_threads_was_forced && mode.memory_usage_limit_was_set {
                    let lzma_threads = one.get_lzma_num_threads().max(1);
                    let orig = mode.num_threads / lzma_threads;
                    if orig > 1 {
                        let mut nbt = orig;
                        let lzma_mem = one.get_lzma_mem_usage(false);
                        while nbt > 1 {
                            let mut size = nbt as u64 * (lzma_mem + cs);
                            let mut chunks = (nbt + nbt / 8 + 1) as u64;
                            if cs < (1 << 26) {
                                chunks += 1;
                            }
                            if cs < (1 << 24) {
                                chunks += 1;
                            }
                            if cs < (1 << 22) {
                                chunks += 1;
                            }
                            size += chunks * cs;
                            if size <= mode.memory_usage_limit {
                                break;
                            }
                            nbt -= 1;
                        }
                        if nbt == 0 {
                            nbt = 1;
                        }
                        if nbt != orig {
                            set_method_full_threads_replace(&mut full, nbt * lzma_threads);
                        }
                    }
                }
            } else {
                num_solid_bytes = (dic_size << 7).min(K_SOLID_BYTES_MAX);
            }
            mode.methods.push(full);
            if self.num_solid_bytes_defined {
                continue;
            }
            if num_solid_bytes < K_SOLID_BYTES_MIN {
                num_solid_bytes = K_SOLID_BYTES_MIN;
            }
            self.num_solid_bytes = num_solid_bytes;
            self.num_solid_bytes_defined = true;
        }
        if !self.num_solid_bytes_defined {
            self.num_solid_bytes = if need_solid { K_SOLID_BYTES_MAX } else { 0 };
        }
        self.num_solid_bytes_defined = true;
        Ok(())
    }
}

/// CMultiMethodProps::SetMethodThreadsTo_Replace applied to a CMethodFull.
fn set_method_full_threads_replace(m: &mut MethodFull, n: u32) {
    if let Some(i) = m.props.find_prop(CoderPropId::NumThreads) {
        m.props.props[i].value = PropValue::U32(n);
    } else {
        m.props.add_prop32(CoderPropId::NumThreads, n);
    }
}

/// ParseBond: "N[sM]".
fn parse_bond(s: &str) -> Result<(u32, u32, &str)> {
    let (coder, idx) = parse_u32_prefix(s);
    if idx == 0 {
        return Err(invalid(s));
    }
    let mut rest = &s[idx..];
    let mut stream = 0;
    if let Some(r) = rest.strip_prefix('s') {
        let (v, idx) = parse_u32_prefix(r);
        if idx == 0 {
            return Err(invalid(s));
        }
        stream = v;
        rest = &r[idx..];
    }
    Ok((coder, stream, rest))
}

/// PropsMethod_To_FullMethod.
fn props_method_to_full_method(m: &OneMethodInfo) -> Result<MethodFull> {
    let c = sz_codecs::find_codec_by_name_dir(&m.method_name, true)
        .ok_or_else(|| SzError::InvalidArg(format!("unsupported method: {}", m.method_name)))?;
    let mut f = MethodFull::new(c.id, c.num_streams);
    f.props = m.props.clone();
    Ok(f)
}

impl SevenZHandler {
    /// CHandler::UpdateItems.
    fn update_items(&mut self, out: &mut dyn WriteSeek, items: &[UpdateItem], cb: &dyn UpdateCallback) -> Result<()> {
        let db = if self.stream.is_some() { Some(&self.db) } else { None };
        if let Some(db) = db
            && !db.can_update()
        {
            return Err(SzError::Unsupported("7z: archive can't be updated".into()));
        }
        let o = &mut self.out;
        let to = &o.time_options;
        let mut need_ctime = to.write_ctime.def && to.write_ctime.val;
        let mut need_atime = to.write_atime.def && to.write_atime.val;
        let mut need_mtime = if to.write_mtime.def { to.write_mtime.val } else { true };
        let mut need_attrib = if o.write_attrib.def { o.write_attrib.val } else { true };
        if let Some(db) = db
            && !db.files.is_empty()
        {
            if !to.write_ctime.def {
                need_ctime = !db.ctime.defs.is_empty();
            }
            if !to.write_atime.def {
                need_atime = !db.atime.defs.is_empty();
            }
            if !to.write_mtime.def {
                need_mtime = !db.mtime.defs.is_empty();
            }
            if !o.write_attrib.def {
                need_attrib = !db.attrib.defs.is_empty();
            }
        }

        let mut upd: Vec<UpdItem> = Vec::with_capacity(items.len());
        for (i, it) in items.iter().enumerate() {
            let mut ui = UpdItem {
                new_props: it.new_props,
                new_data: it.new_data,
                index_in_archive: it.index_in_archive.map(|x| x as usize),
                index_in_client: i,
                ..Default::default()
            };
            let mut name = String::new();
            if let Some(idx) = ui.index_in_archive {
                let db = db.filter(|d| idx < d.files.len()).ok_or_else(|| invalid("index_in_archive"))?;
                let fi = &db.files[idx];
                if !ui.new_props {
                    name = db.get_path(idx);
                }
                ui.is_dir = fi.is_dir;
                ui.size = fi.size;
                ui.is_anti = db.is_item_anti(idx);
                if !ui.new_props {
                    let c = db.ctime.get_item(idx);
                    let a = db.atime.get_item(idx);
                    let m = db.mtime.get_item(idx);
                    ui.ctime_defined = c.is_some();
                    ui.ctime = c.unwrap_or(0);
                    ui.atime_defined = a.is_some();
                    ui.atime = a.unwrap_or(0);
                    ui.mtime_defined = m.is_some();
                    ui.mtime = m.unwrap_or(0);
                }
            }
            if ui.new_props {
                if need_attrib {
                    let mut attrib = it.attrib;
                    if attrib & FILE_ATTRIBUTE_UNIX_EXTENSION == 0
                        && let Some(mode) = it.posix_attrib
                    {
                        attrib |= FILE_ATTRIBUTE_UNIX_EXTENSION | (mode << 16);
                    }
                    if it.is_dir {
                        attrib |= FILE_ATTRIBUTE_DIRECTORY;
                    }
                    ui.attrib = attrib;
                    ui.attrib_defined = true;
                }
                let set_time = |t: Option<sz_core::FileTime>, v: &mut u64, d: &mut bool| {
                    *v = t.map(|t| t.ticks).unwrap_or(0);
                    *d = t.is_some();
                };
                if need_ctime {
                    set_time(it.ctime, &mut ui.ctime, &mut ui.ctime_defined);
                }
                if need_atime {
                    set_time(it.atime, &mut ui.atime, &mut ui.atime_defined);
                }
                if need_mtime {
                    set_time(it.mtime, &mut ui.mtime, &mut ui.mtime_defined);
                }
                name = it.name.clone();
                ui.is_dir = it.is_dir;
                ui.is_anti = it.is_anti;
                if ui.is_anti {
                    ui.attrib_defined = false;
                    ui.ctime_defined = false;
                    ui.atime_defined = false;
                    ui.mtime_defined = false;
                    ui.size = 0;
                }
            }
            ui.name = name;
            if ui.new_data {
                ui.size = 0;
                if !ui.is_dir {
                    ui.size = it.size;
                    if ui.size != 0 && ui.is_anti {
                        return Err(invalid("anti item with data"));
                    }
                }
            }
            upd.push(ui);
        }

        let mut method_mode = CompressionMethodMode {
            memory_usage_limit: o.mm.mem_usage_compress,
            memory_usage_limit_was_set: o.mm.mem_usage_was_set,
            num_threads: o.mm.num_threads.min(1024),
            num_threads_was_forced: o.mm.num_threads_was_forced,
            multi_thread_mixer: o.use_multi_thread_mixer,
            ..Default::default()
        };
        let mut header_method = CompressionMethodMode { multi_thread_mixer: o.use_multi_thread_mixer, ..Default::default() };

        o.set_main_method(&mut method_mode)?;
        o.set_header_method(&mut header_method)?;

        method_mode.password_is_defined = false;
        method_mode.password.clear();
        if let Some(p) = cb.password() {
            method_mode.password_is_defined = true;
            method_mode.password = p;
        }
        let mut compress_main_header = o.compress_headers;
        let mut encrypt_headers = false;
        let opened_pw = self.crypto.password_is_defined && self.stream.is_some();
        if !method_mode.password_is_defined && opened_pw {
            method_mode.password_is_defined = true;
            method_mode.password = self.crypto.password.clone();
        }
        if method_mode.password_is_defined {
            encrypt_headers = if o.encrypt_headers_specified { o.encrypt_headers } else { opened_pw };
            compress_main_header = true;
            if encrypt_headers {
                header_method.password_is_defined = true;
                header_method.password = method_mode.password.clone();
            }
        }
        if items.len() < 2 {
            compress_main_header = false;
        }

        let level = o.mm.get_level();
        let mut disabled = o.disabled_filters.clone();
        let add_disabled = |d: &mut Vec<u64>, id: u64| {
            if !o.enabled_filters.contains(&id) {
                add_to_unique_sorted(d, id);
            }
        };
        if o.decoder_compatibility_version < 2300 {
            add_disabled(&mut disabled, K_ARM64);
        }
        if o.decoder_compatibility_version < 2402 {
            add_disabled(&mut disabled, K_RISCV);
        }

        let options = UpdateOptions {
            method: &method_mode,
            header_method: if o.compress_headers || encrypt_headers { Some(&header_method) } else { None },
            use_filters: level != 0 && o.mm.auto_filter && !method_mode.filter_was_inserted,
            max_filter: level >= 8,
            analysis_level: o.mm.get_analysis_level(),
            num_solid_files: o.num_solid_files,
            num_solid_bytes: o.num_solid_bytes,
            solid_extension: o.solid_extension,
            use_type_sorting: o.use_type_sorting,
            remove_sfx_block: o.remove_sfx_block,
            multi_thread_mixer: o.use_multi_thread_mixer,
            need_ctime,
            need_atime,
            need_mtime,
            need_attrib,
            header_options: HeaderOptions { compress_main_header },
            disabled_filter_ids: disabled,
            old_password: if opened_pw { Some(self.crypto.password.clone()) } else { None },
        };
        update(self.stream.as_ref(), db, &upd, out, cb, &options)
    }
}

impl OutArchive for SevenZHandler {
    fn file_time_type(&self) -> u32 {
        0 // NFileTimeType::kWindows
    }

    fn set_properties(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.out.set_properties(props)?;
        // CHandler shares CMultiMethodProps between update and extraction (-mmt / -memuse).
        self.num_threads = self.out.mm.num_threads;
        self.mem_usage_decompress = self.out.mm.mem_usage_decompress;
        Ok(())
    }

    fn update(&mut self, out: &mut dyn WriteSeek, items: &[UpdateItem], cb: &dyn UpdateCallback) -> Result<()> {
        self.update_items(out, items, cb)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> PropValue {
        PropValue::Str(v.into())
    }

    #[test]
    fn solid_strings() {
        let mut h = OutHandler::new();
        h.set_properties(&[("s".into(), s("100f10me"))]).unwrap();
        assert_eq!(h.num_solid_files, 100);
        assert_eq!(h.num_solid_bytes, 10 << 20);
        assert!(h.solid_extension);
        h.set_properties(&[("s".into(), s("off"))]).unwrap();
        assert_eq!(h.num_solid_files, 1);
        assert!(h.set_properties(&[("s".into(), s("10x"))]).is_err());
    }

    #[test]
    fn main_method_defaults() {
        let mut h = OutHandler::new();
        h.set_properties(&[]).unwrap();
        let mut m = CompressionMethodMode::default();
        h.set_main_method(&mut m).unwrap();
        assert_eq!(m.methods.len(), 1);
        assert_eq!(m.methods[0].id, K_LZMA2);
        assert!(m.default_method_was_inserted);
        // d = 32 MiB at level 5 => cs = 128 MiB, solid = 8 GiB
        assert_eq!(h.num_solid_bytes, 128u64 << 26);

        let mut h = OutHandler::new();
        h.set_properties(&[("x".into(), PropValue::U32(0))]).unwrap();
        let mut m = CompressionMethodMode::default();
        h.set_main_method(&mut m).unwrap();
        assert_eq!(m.methods[0].id, K_COPY);
        assert_eq!(h.num_solid_bytes, 0);
    }

    #[test]
    fn bonds() {
        let mut h = OutHandler::new();
        h.set_properties(&[
            ("0".into(), s("BCJ2")),
            ("1".into(), s("LZMA")),
            ("2".into(), s("LZMA")),
            ("b0:1".into(), PropValue::Empty),
            ("b0s1:2".into(), PropValue::Empty),
        ])
        .unwrap();
        assert_eq!(h.bonds, vec![Bond2 { out_coder: 0, out_stream: 0, in_coder: 1 }, Bond2 { out_coder: 0, out_stream: 1, in_coder: 2 }]);
    }
}
