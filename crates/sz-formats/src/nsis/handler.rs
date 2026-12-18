//! Port of 7z2606-src/CPP/7zip/Archive/Nsis/NsisHandler.cpp (CHandler).
//!
//! NSIS_SCRIPT (the script decompiler) is not defined in 7-Zip's builds (see NsisIn.h), so
//! [`NsisHandler::new`] behaves like `7zz`. [`NsisHandler::with_script`] (or the open property
//! `script=on`) enables it: the archive then gets the extra items `[NSIS].nsi` (the decompiled
//! script) and the license files referenced by it, the archive name comes from the installer's
//! `Name` and the branding text is the archive comment.

use super::decode::Method;
use super::input::InArchive as NsisArchive;
use std::io::Write;
use sz_core::error::error_flags;
use sz_core::time::FileTime;
use sz_core::{AskMode, ExtractCallback, InArchive, InStreamRef, OpResult, OpenCallback, PropId, PropValue, Result, SzError};

const K_BCJ_METHOD: &str = "BCJ";
const K_UNKNOWN_METHOD: &str = "Unknown";
const K_METHODS: [&str; 4] = ["Copy", "Deflate", "BZip2", "LZMA"];

const K_PROPS: &[PropId] =
    &[PropId::Path, PropId::Size, PropId::PackSize, PropId::MTime, PropId::Attrib, PropId::Method, PropId::Solid, PropId::Offset];

const K_ARC_PROPS: &[PropId] =
    &[PropId::Method, PropId::Solid, PropId::Bit64, PropId::HeadersSize, PropId::EmbeddedStubSize, PropId::SubType];

/// AddDictProp.
fn add_dict_prop(s: &mut String, val: u32) {
    for i in 0..32 {
        if (1u32 << i) == val {
            s.push_str(&i.to_string());
            return;
        }
    }
    let mut val = val;
    let mut c = 'b';
    if val & ((1 << 20) - 1) == 0 {
        val >>= 20;
        c = 'm';
    } else if val & ((1 << 10) - 1) == 0 {
        val >>= 10;
        c = 'k';
    }
    s.push_str(&val.to_string());
    s.push(c);
}

/// GetMethod.
fn get_method(use_filter: bool, method: Method, dict: u32) -> String {
    let mut s = String::new();
    if use_filter {
        s.push_str(K_BCJ_METHOD);
        s.push(' ');
    }
    s.push_str(K_METHODS.get(method as usize).copied().unwrap_or(K_UNKNOWN_METHOD));
    if method == Method::Lzma {
        s.push(':');
        add_dict_prop(&mut s, dict);
    }
    s
}

/// UninstallerPatch.
fn uninstaller_patch(mut p: &[u8], dest: &mut [u8]) -> bool {
    let dest_size = dest.len();
    loop {
        if p.len() < 4 {
            return false;
        }
        let len = u32::from_le_bytes([p[0], p[1], p[2], p[3]]) as usize;
        if len == 0 {
            return p.len() == 4;
        }
        if p.len() < 8 {
            return false;
        }
        let offs = u32::from_le_bytes([p[4], p[5], p[6], p[7]]) as usize;
        p = &p[8..];
        if p.len() < len || offs > dest_size || len > dest_size - offs {
            return false;
        }
        dest[offs..offs + len].copy_from_slice(&p[..len]);
        p = &p[len..];
    }
}

fn out_ref<'a>(o: &'a mut Option<Box<dyn Write + Send>>) -> Option<&'a mut (dyn Write + Send + 'a)> {
    match o {
        Some(b) => Some(&mut **b),
        None => None,
    }
}

/// `S_FALSE` results of the decoder (data errors); everything else is a hard error.
fn is_s_false(e: &SzError) -> bool {
    matches!(e, SzError::Data(_) | SzError::UnexpectedEnd | SzError::NotArchive)
}

/// CHandler.
pub struct NsisHandler {
    archive: NsisArchive,
    method_string: String,
}

impl Default for NsisHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl NsisHandler {
    /// Handler as in 7-Zip builds (NSIS_SCRIPT not defined).
    pub fn new() -> Self {
        NsisHandler { archive: NsisArchive::new(false), method_string: String::new() }
    }

    /// Handler with the NSIS script decompiler enabled (NSIS_SCRIPT defined).
    pub fn with_script() -> Self {
        NsisHandler { archive: NsisArchive::new(true), method_string: String::new() }
    }

    /// Enables / disables the script decompiler for the next `open`.
    pub fn set_script_enabled(&mut self, v: bool) {
        self.archive.script_enabled = v;
    }

    fn script_enabled(&self) -> bool {
        self.archive.script_enabled
    }

    /// Access to the parsed archive (items, script, ...).
    pub fn archive(&self) -> &NsisArchive {
        &self.archive
    }

    /// The decompiled NSIS script (the `[NSIS].nsi` item).
    pub fn script(&self) -> &[u8] {
        &self.archive.script.buf
    }

    fn num_items_total(&self) -> usize {
        if self.script_enabled() { self.archive.items.len() + 1 + self.archive.license_files.len() } else { self.archive.items.len() }
    }

    /// GetUncompressedSize.
    fn uncompressed_size(&self, index: usize) -> Option<u32> {
        let item = &self.archive.items[index];
        if item.size_defined {
            Some(item.size)
        } else if self.archive.is_solid && item.estimated_size_defined {
            Some(item.estimated_size)
        } else if !item.is_empty_file {
            None
        } else {
            Some(0)
        }
    }

    /// GetCompressedSize.
    fn compressed_size(&self, index: usize) -> Option<u32> {
        let item = &self.archive.items[index];
        if item.compressed_size_defined {
            Some(item.compressed_size)
        } else if self.archive.is_solid {
            if index == 0 { Some(self.archive.first_header.data_size()) } else { None }
        } else if !item.is_compressed {
            Some(item.size)
        } else {
            None
        }
    }

    /// Bytes of the script / license pseudo item `index` (>= Items.Size()).
    fn pseudo_item_data(&self, index: usize) -> &[u8] {
        let n = self.archive.items.len();
        if index == n {
            return &self.archive.script.buf;
        }
        let lic = &self.archive.license_files[index - (n + 1)];
        if !lic.text.is_empty() {
            let end = (lic.size as usize).min(lic.text.len());
            &lic.text[..end]
        } else {
            let start = (lic.offset as usize).min(self.archive.data.len());
            let end = (start + lic.size as usize).min(self.archive.data.len());
            &self.archive.data[start..end]
        }
    }

    fn pseudo_item_size(&self, index: usize) -> u64 {
        let n = self.archive.items.len();
        if index == n { self.archive.script.len() as u64 } else { self.archive.license_files[index - (n + 1)].size as u64 }
    }
}

impl InArchive for NsisHandler {
    fn open(&mut self, stream: InStreamRef, max_check_start: Option<u64>, _cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        if let Err(e) = self.archive.open(stream, max_check_start) {
            self.archive.clear();
            return Err(match e {
                SzError::Aborted => SzError::Aborted,
                SzError::OutOfMemory => SzError::OutOfMemory,
                _ => SzError::NotArchive,
            });
        }
        let mut dict = self.archive.dictionary_size;
        if !self.archive.is_solid {
            for item in &self.archive.items {
                if item.dictionary_size > dict {
                    dict = item.dictionary_size;
                }
            }
        }
        self.method_string = get_method(self.archive.use_filter, self.archive.method, dict);
        Ok(())
    }

    fn close(&mut self) {
        self.archive.clear();
        self.archive.release();
    }

    fn num_items(&self) -> u32 {
        if !self.archive.is_arc {
            return 0;
        }
        self.num_items_total() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let index = index as usize;
        let n = self.archive.items.len();
        if index >= n {
            if index >= self.num_items_total() {
                return Err(SzError::InvalidArg("index".into()));
            }
            let name = if index == n {
                "[NSIS].nsi".to_string()
            } else {
                self.archive.convert_to_unicode(&self.archive.license_files[index - (n + 1)].name)
            };
            return Ok(match prop {
                PropId::Path => PropValue::Str(name),
                PropId::Size | PropId::PackSize => PropValue::U64(self.pseudo_item_size(index)),
                PropId::Solid => PropValue::Bool(false),
                _ => PropValue::Empty,
            });
        }
        let item = &self.archive.items[index];
        Ok(match prop {
            PropId::Offset => PropValue::U32(item.pos),
            PropId::Path => {
                // WinPathToOsPath
                let s = self.archive.reduced_name(index).replace('\\', "/");
                if s.is_empty() { PropValue::Empty } else { PropValue::Str(s) }
            }
            PropId::Size => match self.uncompressed_size(index) {
                Some(v) => PropValue::U64(v as u64),
                None => PropValue::Empty,
            },
            PropId::PackSize => match self.compressed_size(index) {
                Some(v) => PropValue::U64(v as u64),
                None => PropValue::Empty,
            },
            PropId::MTime => {
                if item.mtime_high > 0x0100_0000 && item.mtime_high < 0xFF00_0000 {
                    PropValue::Time(FileTime::new(((item.mtime_high as u64) << 32) | item.mtime_low as u64))
                } else {
                    PropValue::Empty
                }
            }
            PropId::Attrib => {
                if item.attrib_defined {
                    PropValue::U32(item.attrib)
                } else {
                    PropValue::Empty
                }
            }
            PropId::Method => {
                if self.archive.is_solid {
                    PropValue::Str(self.method_string.clone())
                } else {
                    PropValue::Str(get_method(
                        self.archive.use_filter,
                        if item.is_compressed { self.archive.method } else { Method::Copy },
                        item.dictionary_size,
                    ))
                }
            }
            PropId::Solid => PropValue::Bool(self.archive.is_solid),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        let a = &self.archive;
        Ok(match prop {
            PropId::SubType => {
                let mut s = a.format_description();
                if !a.is_installer {
                    if !s.is_empty() {
                        s.push(' ');
                    }
                    s.push_str("(Uninstall)");
                }
                if s.is_empty() { PropValue::Empty } else { PropValue::Str(s) }
            }
            PropId::Bit64 => {
                if a.is_64bit {
                    PropValue::Bool(true)
                } else {
                    PropValue::Empty
                }
            }
            PropId::Method => PropValue::Str(self.method_string.clone()),
            PropId::Solid => PropValue::Bool(a.is_solid),
            PropId::Offset => PropValue::U64(a.start_offset),
            PropId::PhySize => PropValue::U64(a.exe_stub.len() as u64 + a.first_header.arc_size as u64),
            PropId::EmbeddedStubSize => PropValue::U64(a.exe_stub.len() as u64),
            PropId::HeadersSize => PropValue::U32(a.first_header.header_size),
            PropId::ErrorFlags => {
                let mut v = 0u32;
                if !a.is_arc {
                    v |= error_flags::IS_NOT_ARC;
                }
                if a.is_truncated() {
                    v |= error_flags::UNEXPECTED_END;
                }
                PropValue::U32(v)
            }
            PropId::WarningFlags => {
                if a.createdir_processing_was_stopped || a.filename_processing_was_stopped {
                    PropValue::U32(error_flags::HEADERS_ERROR)
                } else {
                    PropValue::Empty
                }
            }
            PropId::Name => {
                let mut s: Vec<u8> = Vec::new();
                if a.script_enabled {
                    if !a.name.is_empty() {
                        s = a.name.clone();
                    }
                    if !a.is_installer {
                        if !s.is_empty() {
                            s.push(b'.');
                        }
                        s.extend_from_slice(b"Uninstall");
                    }
                }
                if s.is_empty() {
                    s.extend_from_slice(if a.is_installer { b"Install".as_slice() } else { b"Uninstall".as_slice() });
                }
                s.extend_from_slice(if a.exe_stub.is_empty() { b".nsis".as_slice() } else { b".exe".as_slice() });
                PropValue::Str(a.convert_to_unicode(&s))
            }
            PropId::ShortComment => {
                if !a.script_enabled || a.branding_text.is_empty() {
                    PropValue::Empty
                } else {
                    PropValue::Str(a.convert_to_unicode(&a.branding_text))
                }
            }
            _ => PropValue::Empty,
        })
    }

    fn set_open_properties(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        for (name, v) in props {
            if name.eq_ignore_ascii_case("script") {
                self.archive.script_enabled = match v {
                    PropValue::Empty => true,
                    PropValue::Bool(b) => *b,
                    PropValue::U32(x) => *x != 0,
                    PropValue::U64(x) => *x != 0,
                    PropValue::Str(t) => !(t.eq_ignore_ascii_case("off") || t == "-" || t == "0"),
                    _ => return Err(SzError::InvalidArg(name.clone())),
                };
            }
        }
        Ok(())
    }

    fn item_prop_ids(&self) -> &[PropId] {
        K_PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        K_ARC_PROPS
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let all: Vec<u32>;
        let indices: &[u32] = match indices {
            Some(i) => i,
            None => {
                all = (0..self.num_items()).collect();
                &all
            }
        };
        let num_items = indices.len();
        if num_items == 0 {
            return Ok(());
        }
        let n_items = self.archive.items.len();
        let is_solid = self.archive.is_solid;

        let mut total_size = 0u64;
        let mut solid_pos_max = 0u64;
        for &index in indices {
            let index = index as usize;
            if index >= self.num_items_total() {
                return Err(SzError::InvalidArg("index".into()));
            }
            if index >= n_items {
                total_size += self.pseudo_item_size(index);
            } else if is_solid {
                let size = self.uncompressed_size(index).unwrap_or(0);
                let pos = self.archive.pos_of_solid_item(index) + size as u64;
                if solid_pos_max < pos {
                    solid_pos_max = pos;
                }
            } else {
                total_size += self.compressed_size(index).unwrap_or(0) as u64;
            }
        }
        cb.set_total(total_size + solid_pos_max);

        if is_solid {
            let p = self.archive.data_stream_offset;
            self.archive.seek_to(p);
            self.archive.init_decoder()?;
            self.archive.decoder.stream_pos = 0;
        }

        let mut temp_buf: Vec<u8> = Vec::new();
        let mut temp_buf2: Vec<u8> = Vec::new();
        let mut temp_pos: u64 = u64::MAX;
        let mut prev_pos: u64 = u64::MAX;
        let mut solid_data_error = false;

        let mut cur_total_packed = 0u64;
        let mut cur_total_unpacked = 0u64;

        for i in 0..num_items {
            // CLocalProgress (InSize is the main value for non-solid archives).
            let base_in = cur_total_packed;
            let base_out = cur_total_unpacked + if is_solid { self.archive.decoder.stream_pos } else { 0 };
            let report = |in_size: u64, out_size: u64| -> Result<()> {
                cb.set_completed(if is_solid { base_out + out_size } else { base_in + in_size })
            };
            report(0, 0)?;
            let mut progress = |a: u64, b: u64| report(a, b);

            let mut cur_packed: u32 = 0;
            let mut cur_unpacked: u64 = 0;

            let ask_mode = if test { AskMode::Test } else { AskMode::Extract };
            let index = indices[i] as usize;
            let mut real_out = cb.get_stream(index as u32, ask_mode)?;
            let mut data_error = false;

            if index >= n_items {
                let data = self.pseudo_item_data(index);
                cur_unpacked = data.len() as u64;
                if !test && real_out.is_none() {
                    cur_total_unpacked += cur_unpacked;
                    continue;
                }
                cb.prepare(index as u32, ask_mode)?;
                if let Some(w) = real_out.as_mut() {
                    w.write_all(data)?;
                }
            } else {
                if !is_solid {
                    cur_packed = self.compressed_size(index).unwrap_or(0);
                }
                if !test && real_out.is_none() {
                    cur_total_packed += cur_packed as u64;
                    continue;
                }
                cb.prepare(index as u32, ask_mode)?;
                data_error = solid_data_error;

                let item_is_empty = self.archive.items[index].is_empty_file;
                let mut need_decompress = false;
                if !item_is_empty {
                    need_decompress = !solid_data_error;
                    if need_decompress && test && is_solid && self.archive.pos_of_solid_item(index) == prev_pos {
                        need_decompress = false;
                    }
                }

                if need_decompress {
                    let mut write_to_temp = false;
                    let mut read_from_temp = false;

                    if !is_solid {
                        let p = self.archive.pos_of_non_solid_item(index);
                        self.archive.seek_to(p);
                    } else {
                        let pos = self.archive.pos_of_solid_item(index);
                        if pos < self.archive.decoder.stream_pos {
                            if pos != temp_pos {
                                solid_data_error = true;
                                data_error = true;
                            }
                            read_from_temp = true;
                        } else {
                            match self.archive.decoder.set_to_pos(pos, &mut progress) {
                                Ok(()) => {
                                    if !test && i + 1 < num_items {
                                        let next = indices[i + 1] as usize;
                                        if next < n_items && self.archive.pos_of_solid_item(next) == pos {
                                            write_to_temp = true;
                                            temp_pos = pos;
                                        }
                                    }
                                }
                                Err(e) if is_s_false(&e) => {
                                    solid_data_error = true;
                                    data_error = true;
                                }
                                Err(e) => return Err(e),
                            }
                        }
                        prev_pos = pos;
                    }

                    // nsis 3.08 can use (PatchSize == 0) for uninstaller without patched section
                    let is_patched_uninstaller = self.archive.items[index].is_patched_uninstaller();
                    let patch_size = self.archive.items[index].patch_size;

                    if !data_error {
                        let mut write_to_temp1 = write_to_temp;
                        if is_patched_uninstaller {
                            if !read_from_temp {
                                write_to_temp = true;
                            }
                            write_to_temp1 = write_to_temp;
                            if self.archive.exe_stub.is_empty() {
                                if write_to_temp1 && !read_from_temp {
                                    temp_buf = Vec::new();
                                }
                                write_to_temp1 = false;
                            }
                        }

                        if read_from_temp {
                            if !is_patched_uninstaller && let Some(w) = real_out.as_mut() {
                                w.write_all(&temp_buf)?;
                            }
                        } else {
                            let out = if is_patched_uninstaller { None } else { out_ref(&mut real_out) };
                            let r = self.archive.decoder.decode(
                                if write_to_temp1 { Some(&mut temp_buf) } else { None },
                                is_patched_uninstaller,
                                patch_size,
                                out,
                                &mut progress,
                            );
                            cur_packed = r.pack_size;
                            cur_unpacked = if is_solid { 0 } else { r.unpack_size as u64 };
                            if let Err(e) = r.res {
                                if !is_s_false(&e) {
                                    return Err(e);
                                }
                                data_error = true;
                                if is_solid {
                                    solid_data_error = true;
                                }
                            }
                        }
                    }

                    if !data_error && is_patched_uninstaller {
                        if !self.archive.exe_stub.is_empty() {
                            let mut dest_buf = self.archive.exe_stub.clone();
                            data_error = !uninstaller_patch(&temp_buf, &mut dest_buf);
                            if let Some(w) = real_out.as_mut() {
                                w.write_all(&dest_buf)?;
                            }
                        }

                        if read_from_temp {
                            if let Some(w) = real_out.as_mut() {
                                w.write_all(&temp_buf2)?;
                            }
                        } else {
                            if !is_solid {
                                let p = self.archive.pos_of_non_solid_item(index) + 4 + cur_packed as u64;
                                self.archive.seek_to(p);
                            }
                            let r = self.archive.decoder.decode(
                                if write_to_temp { Some(&mut temp_buf2) } else { None },
                                false,
                                0,
                                out_ref(&mut real_out),
                                &mut progress,
                            );
                            cur_packed = cur_packed.wrapping_add(r.pack_size);
                            if !is_solid {
                                cur_unpacked += r.unpack_size as u64;
                            }
                            if let Err(e) = r.res {
                                if !is_s_false(&e) {
                                    return Err(e);
                                }
                                data_error = true;
                                if is_solid {
                                    solid_data_error = true;
                                }
                            }
                        }
                    }
                }
            }

            if let Some(mut w) = real_out.take() {
                w.flush()?;
            }
            cb.set_operation_result(index as u32, if data_error { OpResult::DataError } else { OpResult::Ok }, false)?;
            cur_total_packed += cur_packed as u64;
            cur_total_unpacked += cur_unpacked;
        }
        Ok(())
    }
}
