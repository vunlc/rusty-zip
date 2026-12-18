//! Port of 7z2606-src/CPP/7zip/Archive/Zip/ZipHandlerOut.cpp: CHandler::GetFileTimeType,
//! UpdateItems and SetProperties (IOutArchive / ISetProperties).

use super::add_common::CompressionMethodMode;
use super::handler::{ZipHandler, METHOD_NAMES1, METHOD_NAMES2, METHOD_NAMES2_START};
use super::header::method;
use super::item::{real_code_page, CP_OEMCP, CP_UTF8};
use super::update::{update, ZipUpdateItem};
use sz_core::time::prec;
use sz_core::util::string_to_codepage;
use sz_core::{FileTime, OutArchive, PropValue, Result, SzError, UpdateCallback, UpdateItem, WriteSeek};

/// FILE_ATTRIBUTE_UNIX_EXTENSION.
const FILE_ATTRIBUTE_UNIX_EXTENSION: u32 = 0x8000;
/// NCrypto::NWzAes::kPasswordSizeMax.
const WZ_AES_PASSWORD_SIZE_MAX: usize = 99;

/// IsSimpleAsciiString.
fn is_simple_ascii_string(s: &str) -> bool {
    s.chars().all(|c| (' '..='\u{7F}').contains(&c))
}

/// FindZipMethod.
fn find_zip_method(s: &str) -> Option<u16> {
    for (i, n) in METHOD_NAMES1.iter().enumerate() {
        if let Some(n) = n {
            if n.eq_ignore_ascii_case(s) {
                return Some(i as u16);
            }
        }
    }
    for (i, n) in METHOD_NAMES2.iter().enumerate() {
        if n.eq_ignore_ascii_case(s) {
            return Some(METHOD_NAMES2_START + i as u16);
        }
    }
    None
}

fn time_ticks(t: Option<FileTime>) -> u64 {
    t.map(|t| t.ticks).unwrap_or(0)
}

/// UtcFileTime_To_LocalDosTime.
fn utc_to_local_dos_time(ticks: u64) -> u32 {
    FileTime::new(ticks).to_dos()
}

impl ZipHandler {
    /// UpdateItems: converts the client's items to CUpdateItem.
    fn convert_items(&self, items: &[UpdateItem]) -> Result<(Vec<ZipUpdateItem>, bool, Option<u64>)> {
        let mut out = Vec::with_capacity(items.len());
        let mut there_are_aes_updates = false;
        let mut largest_size: Option<u64> = None;
        for (i, u) in items.iter().enumerate() {
            let mut ui = ZipUpdateItem {
                new_props: u.new_props,
                new_data: u.new_data,
                index_in_arc: u.index_in_archive,
                index_in_client: i,
                ..Default::default()
            };
            if let Some(idx) = u.index_in_archive {
                let input = self.items.get(idx as usize).ok_or_else(|| SzError::InvalidArg("index in archive".into()))?;
                if input.is_aes_encrypted() {
                    there_are_aes_updates = true;
                }
                if !u.new_props {
                    ui.is_dir = input.is_dir();
                }
            }
            if u.new_props {
                ui.attrib = u.attrib;
                if ui.attrib & FILE_ATTRIBUTE_UNIX_EXTENSION == 0 {
                    if let Some(mode) = u.posix_attrib {
                        ui.attrib |= FILE_ATTRIBUTE_UNIX_EXTENSION | (mode << 16);
                    }
                }
                ui.is_dir = u.is_dir;
                let mut name = u.name.clone();
                let to = &self.time_options;
                if to.write_mtime.val {
                    ui.ntfs_mtime = time_ticks(u.mtime);
                }
                if to.write_atime.val {
                    ui.ntfs_atime = time_ticks(u.atime);
                }
                if to.write_ctime.val {
                    ui.ntfs_ctime = time_ticks(u.ctime);
                }
                if to.prec != prec::DOS as u32 {
                    if to.prec == prec::UNIX as u32 || to.prec == prec::BASE as u32 {
                        ui.write_unix_time = ui.ntfs_mtime != 0;
                    } else {
                        ui.write_ntfs_time = ui.ntfs_mtime != 0 || ui.ntfs_atime != 0 || ui.ntfs_ctime != 0;
                    }
                }
                ui.time = utc_to_local_dos_time(ui.ntfs_mtime);

                // ReplaceSlashes_OsToUnix: names already use '/'.
                let mut need_slash = ui.is_dir;
                if name.ends_with('/') {
                    if !ui.is_dir {
                        return Err(SzError::InvalidArg(format!("{name}: name ends with '/' but is not a folder")));
                    }
                    need_slash = false;
                }
                if need_slash {
                    name.push('/');
                }

                let code_page = if self.force_code_page { self.specified_code_page } else { CP_OEMCP };
                let mut try_utf8 = true;
                if code_page != CP_UTF8 && self.force_local && !self.force_utf8 {
                    let (bytes, default_char_used) = encode_with_code_page(&name, code_page);
                    ui.name = bytes;
                    try_utf8 = !self.force_local && default_char_used;
                }
                let is_non_latin = !name.is_ascii();
                if try_utf8 {
                    ui.is_utf8 = is_non_latin;
                    ui.name = name.as_bytes().to_vec();
                } else if is_non_latin {
                    ui.name_utf = name.as_bytes().to_vec();
                }
                if ui.name.len() >= (1 << 16) || ui.name_utf.len() >= (1 << 16) - 128 {
                    return Err(SzError::InvalidArg("name is too long".into()));
                }
                if let Some(c) = &u.comment {
                    let a = if ui.is_utf8 { c.as_bytes().to_vec() } else { encode_with_code_page(c, code_page).0 };
                    if a.len() >= (1 << 16) {
                        return Err(SzError::InvalidArg("comment is too long".into()));
                    }
                    ui.comment = a;
                }
            }
            if u.new_data {
                let mut size = 0;
                if !ui.is_dir {
                    size = u.size;
                    largest_size = Some(largest_size.map_or(size, |l: u64| l.max(size)));
                }
                ui.size = size;
            }
            out.push(ui);
        }
        Ok((out, there_are_aes_updates, largest_size))
    }

    fn update_items(&mut self, out: &mut dyn WriteSeek, items: &[UpdateItem], cb: &dyn UpdateCallback) -> Result<()> {
        if self.archive.is_open() && !self.archive.can_update() {
            return Err(SzError::Unsupported("the archive can't be updated".into()));
        }
        let (update_items, there_are_aes_updates, largest) = self.convert_items(items)?;

        let mut options = CompressionMethodMode {
            base: self.props.clone(),
            data_size_reduce: largest,
            ..Default::default()
        };
        if let Some(pw) = cb.password() {
            if !self.force_aes_mode {
                options.base.is_aes_mode = there_are_aes_updates;
            }
            if !is_simple_ascii_string(&pw) {
                return Err(SzError::InvalidArg("the password must contain only ASCII characters".into()));
            }
            // UnicodeStringToMultiByte2(CP_OEMCP): ASCII only, so the bytes are the same.
            let bytes = pw.into_bytes();
            if options.base.is_aes_mode && bytes.len() > WZ_AES_PASSWORD_SIZE_MAX {
                return Err(SzError::InvalidArg("password is too long".into()));
            }
            options.password = Some(bytes);
        }

        let mut main_method = self.main_method;
        if main_method < 0 {
            if let Some(m) = self.props.multi.methods.first() {
                let name = &m.method_name;
                if !name.is_empty() {
                    match find_zip_method(name) {
                        Some(id) => main_method = id as i32,
                        None => {
                            if name.eq_ignore_ascii_case("BZip2") {
                                main_method = method::BZIP2 as i32;
                            } else {
                                return Err(SzError::Unsupported(format!("method {name} is not supported in zip")));
                            }
                        }
                    }
                }
            }
        }
        let main_method: u8 = if main_method < 0 {
            if self.props.multi.get_level() == 0 { method::STORE as u8 } else { method::DEFLATE as u8 }
        } else {
            main_method as u8
        };
        options.method_sequence.push(main_method);
        if main_method != method::STORE as u8 {
            options.method_sequence.push(method::STORE as u8);
        }
        options.force_seq_out_mode = self.force_seq_out_mode;

        let in_archive = if self.archive.is_open() { Some(&self.archive) } else { None };
        update(&self.items, &update_items, out, in_archive, self.remove_sfx_block, &options, cb)
    }
}

/// UnicodeStringToMultiByte(name, codePage, '_', defaultCharWasUsed).
fn encode_with_code_page(s: &str, cp: u32) -> (Vec<u8>, bool) {
    let cp = real_code_page(cp);
    if cp == CP_UTF8 {
        return (s.as_bytes().to_vec(), false);
    }
    match string_to_codepage(s, cp) {
        Some(b) => (b, false),
        None => {
            // replace unmappable characters with '_'
            let mut out = Vec::with_capacity(s.len());
            let mut used = false;
            for ch in s.chars() {
                let mut tmp = [0u8; 4];
                match string_to_codepage(ch.encode_utf8(&mut tmp), cp) {
                    Some(b) => out.extend_from_slice(&b),
                    None => {
                        out.push(b'_');
                        used = true;
                    }
                }
            }
            (out, used)
        }
    }
}

impl OutArchive for ZipHandler {
    fn file_time_type(&self) -> u32 {
        self.time_options.prec
    }

    fn set_properties(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.set_properties_impl(props)
    }

    fn update(&mut self, out: &mut dyn WriteSeek, items: &[UpdateItem], cb: &dyn UpdateCallback) -> Result<()> {
        self.update_items(out, items, cb)
    }
}
