//! Port of 7z2606-src/CPP/7zip/Archive/Wim/WimHandler.{h,cpp}: the WIM IInArchive part
//! (properties, multi-volume .swm open, extraction with SHA-1 check, SetProperties).

use super::input::*;
use crate::common::handler_out::{HandlerTimeOptions, parse_size_string};
use crate::common::method_props::{parse_prop_to_u32, prop_to_bool};
use std::io::Write;
use sz_core::error::error_flags;
use sz_core::util::{get_u16, get_u32, get_u64};
use sz_core::{
    AskMode, ExtractCallback, FileTime, InArchive, InStreamRef, OpResult, OpenCallback, PropId, PropSlot, PropValue, Result, SzError,
};

pub const NUM_IMAGES_MAX_UPDATE: i32 = 1 << 10;
const FILES_DIR_NAME: &str = "[DELETED]";

pub const PROPS: [PropId; 15] = [
    PropId::Path,
    PropId::IsDir,
    PropId::Size,
    PropId::PackSize,
    PropId::MTime,
    PropId::CTime,
    PropId::ATime,
    PropId::Attrib,
    PropId::Method,
    PropId::Solid,
    PropId::ShortName,
    PropId::INode,
    PropId::Links,
    PropId::IsAltStream,
    PropId::NumAltStreams,
];

/// kArcProps without the two user-defined ids ("Images", "Boot Image"): sz-core has no
/// user-defined property ids; they are available through `num_images()` / `boot_index()`.
pub const ARC_PROPS: [PropId; 12] = [
    PropId::Size,
    PropId::PackSize,
    PropId::Method,
    PropId::ClusterSize,
    PropId::CTime,
    PropId::MTime,
    PropId::Comment,
    PropId::UnpackVer,
    PropId::IsVolume,
    PropId::Volume,
    PropId::NumVolumes,
    PropId::Extension,
];

const METHODS: [&str; 4] = ["Copy", "XPress", "LZX", "LZMS"];

/// kpv_ErrorFlags_UnsupportedMethod.
const ERROR_FLAGS_UNSUPPORTED_METHOD: u32 = 1 << 3;

fn add_error_message(s: &mut String, message: &str) {
    if !s.is_empty() {
        s.push_str(". ");
    }
    s.push_str(message);
}

fn get_file_time(p: &[u8], off: usize) -> PropValue {
    PropValue::Time(FileTime::with_prec(get_u64(p, off), sz_core::time::prec::HUNDRED_NS))
}

fn method_to_prop(method: i32, chunk_size_bits: i32) -> PropValue {
    if method < 0 {
        return PropValue::Empty;
    }
    let mut s = if (method as usize) < METHODS.len() { METHODS[method as usize].to_string() } else { method.to_string() };
    if chunk_size_bits >= 0 {
        s.push(':');
        s.push_str(&chunk_size_bits.to_string());
    }
    PropValue::Str(s)
}

/// CVolumeName.
struct VolumeName {
    before: String,
    after: String,
}

impl VolumeName {
    fn new(name: &str) -> Self {
        let dot = name.rfind('.').unwrap_or(name.len());
        VolumeName { before: name[..dot].to_string(), after: name[dot..].to_string() }
    }
    fn get_next_name(&self, index: u32) -> String {
        format!("{}{}{}", self.before, index, self.after)
    }
}

/// NArchive::NWim::CHandler.
pub struct WimHandler {
    pub(crate) is_old_version: bool,
    pub(crate) show_image_number: bool,
    pub(crate) set_use_show_image_number: bool,
    pub(crate) set_show_image_number: bool,
    pub(crate) volumes: Vec<Volume>,
    pub(crate) db: Database,
    pub(crate) xmls: Vec<WimXml>,
    pub(crate) xml_in_comments: bool,
    pub(crate) error_in_part_number: bool,
    pub(crate) vol_error: bool,
    pub(crate) xml_error: bool,
    pub(crate) is_arc: bool,
    pub(crate) unsupported: bool,
    pub(crate) keep_mode_show_image_number: bool,
    pub(crate) disable_sha1_check: bool,
    mem_avail_was_set: bool,
    mem_avail: u64,
    pub(crate) num_xml_items: usize,
    pub(crate) num_ignore_items: usize,
    pub(crate) default_image_number: i32,
    pub(crate) version: u32,
    pub(crate) boot_index: u32,
    pub(crate) first_volume_index: i32,
    pub(crate) starting_image_index: u32,
    pub(crate) time_options: HandlerTimeOptions,
    pub(crate) phy_size: u64,
}

impl Default for WimHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl WimHandler {
    pub fn new() -> Self {
        let mut h = WimHandler {
            is_old_version: false,
            show_image_number: false,
            set_use_show_image_number: false,
            set_show_image_number: false,
            volumes: Vec::new(),
            db: Database::default(),
            xmls: Vec::new(),
            xml_in_comments: false,
            error_in_part_number: false,
            vol_error: false,
            xml_error: false,
            is_arc: false,
            unsupported: false,
            keep_mode_show_image_number: false,
            disable_sha1_check: false,
            mem_avail_was_set: false,
            mem_avail: 0,
            num_xml_items: 0,
            num_ignore_items: 0,
            default_image_number: -1,
            version: 0,
            boot_index: 0,
            first_volume_index: -1,
            starting_image_index: 1,
            time_options: HandlerTimeOptions::default(),
            phy_size: 0,
        };
        h.init_defaults();
        h.clear_errors();
        h
    }

    fn init_defaults(&mut self) {
        self.mem_avail_was_set = false;
        self.disable_sha1_check = false;
        self.set_use_show_image_number = false;
        self.set_show_image_number = false;
        self.default_image_number = -1;
        self.starting_image_index = 1;
        self.time_options.init();
    }

    fn clear_errors(&mut self) {
        self.error_in_part_number = false;
        self.vol_error = false;
        self.xml_error = false;
    }

    pub(crate) fn there_is_error(&self) -> bool {
        self.error_in_part_number || self.vol_error || self.xml_error || self.db.there_is_error()
    }

    pub(crate) fn is_update_supported(&self) -> bool {
        if self.there_is_error() {
            return false;
        }
        if self.db.images.len() > NUM_IMAGES_MAX_UPDATE as usize {
            return false;
        }
        if !self.db.solids.is_empty() {
            return false;
        }
        if self.volumes.is_empty() {
            return true;
        }
        if self.volumes.len() != 2 {
            return false;
        }
        if self.volumes[0].stream.is_some() {
            return false;
        }
        self.version == VERSION_NON_SOLID
    }

    fn init_mem_use_defaults(&mut self) {
        if self.mem_avail_was_set {
            return;
        }
        self.mem_avail_was_set = true;
        self.mem_avail = (std::mem::size_of::<usize>() as u64) << 29;
        match crate::common::sys::ram_size() {
            Some(m) => {
                self.mem_avail = m;
                self.db.mem_usage_limit = m / 32 * 31;
            }
            None => self.db.mem_usage_limit = u64::MAX,
        }
    }

    /// Number of images (the user-defined "Images" archive property).
    pub fn num_images(&self) -> u32 {
        self.db.images.len() as u32
    }

    /// The user-defined "Boot Image" archive property (0 = none).
    pub fn boot_index(&self) -> u32 {
        self.boot_index
    }

    fn open_impl(&mut self, in_stream: InStreamRef, cb: &dyn OpenCallback) -> Result<bool> {
        let mut seq_name: Option<VolumeName> = None;
        let mut num_volumes: u32 = 1;
        let mut i: u32 = 1;
        while i <= num_volumes {
            let cur_stream: InStreamRef = if i == 1 {
                in_stream.clone()
            } else {
                let Some(sn) = seq_name.as_ref() else {
                    i += 1;
                    continue;
                };
                match cb.volume_stream(&sn.get_next_name(i)) {
                    Some(s) => s,
                    None => {
                        // S_FALSE: volume not found
                        i += 1;
                        continue;
                    }
                }
            };
            let mut header = Header::default();
            self.db.phy_size = 0;
            let res = read_header(cur_stream.as_ref(), &mut header, &mut self.db.phy_size);
            if i == 1 {
                self.phy_size = self.db.phy_size;
            }
            match res {
                Ok(true) => {}
                Ok(false) => {
                    if i != 1 {
                        i += 1;
                        continue;
                    }
                    return Ok(false);
                }
                Err(e) => return Err(e),
            }
            self.is_arc = true;
            if i == 1 {
                self.boot_index = header.boot_index;
                self.version = header.version;
                self.is_old_version = header.is_old_version();
                self.init_mem_use_defaults();
            }
            if self.first_volume_index >= 0 && !header.are_from_same_mv_archive(&self.volumes[self.first_volume_index as usize].header) {
                break;
            }
            if self.volumes.len() > header.part_number as usize && self.volumes[header.part_number as usize].stream.is_some() {
                break;
            }
            let mut xml = WimXml { vol_index: header.part_number, ..Default::default() };
            let mut res = self.db.open_xml(cur_stream.as_ref(), &header).map(|(r, data)| {
                xml.data = data;
                r
            });
            if let Ok(true) = res {
                if !xml.parse() {
                    self.xml_error = true;
                }
                if xml.is_encrypted {
                    self.unsupported = true;
                    return Ok(false);
                }
                let mut total_files = xml.get_total_files_and_dirs();
                if total_files >= 1 << 30 {
                    total_files = 0;
                }
                total_files += 16 + xml.images.len() as u64 * 4;
                if total_files >= 1 << 30 {
                    total_files = 0;
                }
                res = self.db.open(cur_stream.as_ref(), &header, total_files as usize, Some(cb));
                if i == 1 {
                    self.phy_size = self.db.phy_size;
                }
                if header.part_number == 1 {
                    self.is_old_version = self.db.is_old_version;
                    self.starting_image_index = self.db.get_start_image_index();
                }
            }
            match res {
                Ok(true) => {}
                Ok(false) => {
                    if i == 1 {
                        return Ok(false);
                    }
                    self.vol_error = true;
                    i += 1;
                    continue;
                }
                Err(e) => return Err(e),
            }
            while self.volumes.len() <= header.part_number as usize {
                self.volumes.push(Volume::default());
            }
            let part_number = header.part_number;
            let num_parts = header.num_parts;
            {
                let volume = &mut self.volumes[part_number as usize];
                volume.header = header;
                volume.stream = Some(cur_stream);
            }
            if self.first_volume_index < 0 {
                self.first_volume_index = part_number as i32;
            }
            if self.xmls.is_empty() || xml.data != self.xmls[0].data {
                xml.file_name = format!("[{}].xml", xml.vol_index);
                self.xmls.push(xml);
            }
            if i == 1 {
                if part_number != 1 {
                    break;
                }
                num_volumes = num_parts as u32;
                match cb.archive_name() {
                    Some(n) => {
                        let n = match n.rfind('/') {
                            Some(p) => n[p + 1..].to_string(),
                            None => n,
                        };
                        seq_name = Some(VolumeName::new(&n));
                    }
                    None => break,
                }
            }
            i += 1;
        }

        self.db.is_old_version = self.is_old_version;
        if !self.db.fill_and_check(&self.volumes)? {
            return Ok(false);
        }
        let default_image_index = self.default_image_number - self.starting_image_index as i32;
        let mut show_image_number = self.db.images.len() != 1 && default_image_index < 0;
        if !show_image_number && self.set_use_show_image_number {
            show_image_number = self.set_show_image_number;
        }
        if !show_image_number && self.keep_mode_show_image_number {
            show_image_number = true;
        }
        self.show_image_number = show_image_number;
        self.db.generate_sorted_items(default_image_index, show_image_number);
        self.db.extract_reparse_streams(&self.volumes, Some(cb))?;
        if !self.db.check_part_number_in_items(self.volumes.len()) {
            self.error_in_part_number = true;
        }
        self.xml_in_comments = !self.show_image_number;
        self.num_xml_items = if self.xml_in_comments { 0 } else { self.xmls.len() };
        self.num_ignore_items = if self.db.there_are_deleted_streams { 1 } else { 0 };
        Ok(true)
    }

    fn total_items(&self) -> usize {
        self.db.sorted_items.len() + self.num_xml_items + self.db.virtual_roots.len() + self.num_ignore_items
    }

    /// GetSecurity: the security descriptor of an item (raw kpidNtSecure).
    pub(crate) fn get_security(&self, real_index: usize) -> Option<&[u8]> {
        let item = &self.db.items[real_index];
        if item.is_alt_stream || item.image_index < 0 {
            return None;
        }
        let image = &self.db.images[item.image_index as usize];
        let secur_id = get_u32(&image.meta, item.offset + 0xC) as usize;
        if secur_id >= image.secur_offsets.len() || secur_id.wrapping_add(1) >= image.secur_offsets.len() {
            return None;
        }
        let offs = image.secur_offsets[secur_id] as usize;
        let len = (image.secur_offsets[secur_id + 1] as usize).wrapping_sub(offs);
        let buf = &image.meta;
        if offs <= buf.len() && buf.len() - offs >= len {
            return Some(&buf[offs..offs + len]);
        }
        None
    }

    /// GetRootProp (IArchiveGetRootProps).
    pub fn root_property(&self, prop: PropId) -> PropValue {
        if !self.db.images.is_empty() && self.db.num_excluded_items != 0 {
            let image = &self.db.images[self.db.index_of_user_image as usize];
            let item = &self.db.items[image.start_item];
            if !item.is_dir || item.image_index != self.db.index_of_user_image {
                return PropValue::Empty;
            }
            let m = &image.meta;
            let o = item.offset;
            let old = self.db.is_old_version;
            return match prop {
                PropId::IsDir => PropValue::Bool(true),
                PropId::Attrib => PropValue::U32(get_u32(m, o + 8)),
                PropId::CTime => get_file_time(m, o + if old { 0x18 } else { 0x28 }),
                PropId::ATime => get_file_time(m, o + if old { 0x20 } else { 0x30 }),
                PropId::MTime => get_file_time(m, o + if old { 0x28 } else { 0x38 }),
                _ => PropValue::Empty,
            };
        }
        PropValue::Empty
    }

    /// GetRootRawProp(kpidNtSecure).
    pub fn root_security(&self) -> Option<&[u8]> {
        if !self.db.images.is_empty() && self.db.num_excluded_items != 0 {
            let image = &self.db.images[self.db.index_of_user_image as usize];
            let item = &self.db.items[image.start_item];
            if !item.is_dir || item.image_index != self.db.index_of_user_image {
                return None;
            }
            return self.get_security(image.start_item);
        }
        None
    }

    /// GetParent (IArchiveGetRawProps): (parent index or u32::MAX, is_alt_stream).
    pub fn parent_of(&self, index: u32) -> (u32, bool) {
        let index = index as usize;
        if index >= self.db.sorted_items.len() {
            return (u32::MAX, false);
        }
        let item = &self.db.items[self.db.sorted_items[index] as usize];
        if item.image_index >= 0 {
            let mut parent = u32::MAX;
            if item.parent >= 0 {
                if self.db.excluded_item != item.parent {
                    parent = self.db.items[item.parent as usize].index_in_sorted as u32;
                }
            } else {
                let image = &self.db.images[item.image_index as usize];
                if image.virtual_root_index >= 0 {
                    parent = (self.db.sorted_items.len() + self.num_xml_items) as u32 + image.virtual_root_index as u32;
                }
            }
            (parent, item.is_alt_stream)
        } else {
            ((self.db.sorted_items.len() + self.num_xml_items + self.db.virtual_roots.len()) as u32, false)
        }
    }

    /// GetRawProp: kpidSha1 / kpidNtReparse / kpidNtSecure as raw bytes.
    pub fn raw_property(&self, index: u32, prop: PropId) -> Option<Vec<u8>> {
        let index = index as usize;
        if index >= self.db.sorted_items.len() {
            return None;
        }
        let index2 = self.db.sorted_items[index] as usize;
        if prop == PropId::NtSecure {
            return self.get_security(index2).map(|s| s.to_vec());
        }
        let item = &self.db.items[index2];
        if prop == PropId::Sha1 {
            if item.stream_index >= 0 {
                return Some(self.db.data_streams[item.stream_index as usize].hash.to_vec());
            }
            if self.is_old_version {
                return None;
            }
            let m = &self.db.images[item.image_index as usize].meta;
            let h = &m[item.offset + item.get_hash_field_offset()..][..HASH_SIZE];
            if is_empty_sha(h) {
                return None;
            }
            return Some(h.to_vec());
        }
        if prop == PropId::NtReparse && !self.is_old_version {
            if item.stream_index < 0 || index2 >= self.db.item_to_reparse.len() {
                return None;
            }
            let ri = self.db.item_to_reparse[index2];
            if ri < 0 {
                return None;
            }
            let buf = &self.db.reparse_items[ri as usize];
            if buf.is_empty() {
                return None;
            }
            return Some(buf.clone());
        }
        None
    }

    fn extract_impl(&mut self, indices: Option<&[u32]>, test_mode: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let all: Vec<u32>;
        let indices: &[u32] = match indices {
            Some(i) => i,
            None => {
                all = (0..self.total_items() as u32).collect();
                &all
            }
        };
        if indices.is_empty() {
            return Ok(());
        }
        let db = &self.db;
        let mut total_size = 0u64;
        for &index in indices {
            let mut index = index as usize;
            if index < db.sorted_items.len() {
                let stream_index = db.items[db.sorted_items[index] as usize].stream_index;
                if stream_index >= 0 {
                    let si = &db.data_streams[stream_index as usize];
                    total_size += db.get_unpack_size_of_resource(&si.resource);
                }
            } else {
                index -= db.sorted_items.len();
                if index < self.num_xml_items {
                    total_size += self.xmls[index].data.len() as u64;
                }
            }
        }
        cb.set_total(total_size);

        let mut unpacker = Unpacker::new();
        unpacker.mem_usage_limit = db.mem_usage_limit;
        unpacker.mem_usage = db.mem_usage;
        total_size = 0;
        let mut prev_success_stream_index: i32 = -1;
        let ask_mode = if test_mode { AskMode::Test } else { AskMode::Extract };
        for &index0 in indices {
            cb.set_completed(total_size)?;
            let mut current_item_unpacked = 0u64;
            let mut op_res = OpResult::Ok;
            let mut index = index0 as usize;
            if index >= self.total_items() {
                return Err(SzError::InvalidArg("index".into()));
            }
            let mut real_out = cb.get_stream(index0, ask_mode)?;
            if index >= db.sorted_items.len() {
                index -= db.sorted_items.len();
                if !test_mode && real_out.is_none() && index < self.num_xml_items {
                    continue;
                }
                cb.prepare(index0, ask_mode)?;
                if index < self.num_xml_items {
                    let data = &self.xmls[index].data;
                    current_item_unpacked = data.len() as u64;
                    if let Some(o) = real_out.as_mut() {
                        o.write_all(data)?;
                    }
                }
            } else {
                let item = &db.items[db.sorted_items[index] as usize];
                let stream_index = item.stream_index;
                if stream_index < 0 {
                    if !item.is_dir && !test_mode && real_out.is_none() {
                        continue;
                    }
                    cb.prepare(index0, ask_mode)?;
                    if !item.is_dir && db.item_has_stream(item) {
                        op_res = OpResult::DataError;
                    }
                } else {
                    let si = &db.data_streams[stream_index as usize];
                    current_item_unpacked = db.get_unpack_size_of_resource(&si.resource);
                    if !test_mode && real_out.is_none() {
                        continue;
                    }
                    cb.prepare(index0, ask_mode)?;
                    if si.part_number as usize >= self.volumes.len() || self.volumes[si.part_number as usize].stream.is_none() {
                        op_res = OpResult::Unavailable;
                    } else if stream_index != prev_success_stream_index || real_out.is_some() {
                        let vol = &self.volumes[si.part_number as usize];
                        let need_digest = !si.is_empty_hash() && !self.disable_sha1_check;
                        let base = total_size;
                        let mut prog = |_pack: u64, out: u64| cb.set_completed(base + out);
                        let res = unpacker.unpack(
                            vol.stream.as_ref().unwrap().as_ref(),
                            &si.resource,
                            &vol.header,
                            Some(db.db_ref()),
                            real_out.as_mut().map(|o| o as &mut dyn Write),
                            Some(&mut prog),
                            need_digest,
                        );
                        match res {
                            Ok((true, digest)) => {
                                if !need_digest || digest.as_ref() == Some(&si.hash) {
                                    prev_success_stream_index = stream_index;
                                } else {
                                    op_res = OpResult::CrcError;
                                }
                            }
                            Ok((false, _)) => op_res = OpResult::DataError,
                            Err(SzError::Unsupported(_)) => op_res = OpResult::UnsupportedMethod,
                            Err(e) => return Err(e),
                        }
                    }
                }
            }
            drop(real_out);
            cb.set_operation_result(index0, op_res, false)?;
            total_size += current_item_unpacked;
        }
        cb.set_completed(total_size)?;
        Ok(())
    }

    /// SetProperties (ISetProperties).
    pub(crate) fn set_properties_impl(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.init_defaults();
        for (name, prop) in props {
            let name = name.to_ascii_lowercase();
            if name.is_empty() {
                return Err(SzError::InvalidArg("empty property name".into()));
            }
            if let Some(rest) = name.strip_prefix('x') {
                let mut level = 0;
                parse_prop_to_u32(rest, prop, &mut level)?;
            } else if name == "is" {
                self.set_show_image_number = prop_to_bool(prop)?;
                self.set_use_show_image_number = true;
            } else if name == "im" {
                let mut image = u32::MAX;
                parse_prop_to_u32("", prop, &mut image)?;
                self.default_image_number = image as i32;
            } else if name.starts_with("mt") {
            } else if let Some(rest) = name.strip_prefix("memuse") {
                self.init_mem_use_defaults();
                let v = parse_size_string(rest, prop, self.mem_avail).ok_or_else(|| SzError::InvalidArg("memuse".into()))?;
                self.db.mem_usage_limit = v;
            } else if let Some(rest) = name.strip_prefix("crc") {
                let mut crc_size = 1;
                parse_prop_to_u32(rest, prop, &mut crc_size)?;
                self.disable_sha1_check = crc_size == 0;
            } else if !self.time_options.parse(&name, prop)? {
                return Err(SzError::InvalidArg(format!("unsupported property: {name}")));
            }
        }
        Ok(())
    }

    /// KeepModeForNextOpen.
    pub fn keep_mode_for_next_open(&mut self) {
        self.keep_mode_show_image_number = self.show_image_number;
    }
}

impl InArchive for WimHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        match self.open_impl(stream, cb) {
            Ok(true) => Ok(()),
            Ok(false) => {
                let unsupported = self.unsupported;
                self.close();
                if unsupported { Err(SzError::Unsupported("WIM: encrypted ESD".into())) } else { Err(SzError::NotArchive) }
            }
            Err(e) => {
                self.close();
                Err(e)
            }
        }
    }

    fn close(&mut self) {
        self.starting_image_index = 1;
        self.first_volume_index = -1;
        self.phy_size = 0;
        self.db.clear();
        self.volumes.clear();
        self.xmls.clear();
        self.xml_in_comments = false;
        self.num_xml_items = 0;
        self.num_ignore_items = 0;
        self.clear_errors();
        self.is_arc = false;
        self.unsupported = false;
    }

    fn num_items(&self) -> u32 {
        self.total_items() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let db = &self.db;
        let mut index = index as usize;
        if index < db.sorted_items.len() {
            if matches!(prop, PropId::Sha1 | PropId::NtReparse | PropId::NtSecure) {
                return Ok(self.raw_property(index as u32, prop).map(PropValue::Bytes).unwrap_or(PropValue::Empty));
            }
            let real_index = db.sorted_items[index] as usize;
            let item = &db.items[real_index];
            let mut si: Option<&StreamInfo> = None;
            let mut vol: Option<&Volume> = None;
            if item.stream_index >= 0 {
                let s = &db.data_streams[item.stream_index as usize];
                si = Some(s);
                if (s.part_number as usize) < self.volumes.len() {
                    vol = Some(&self.volumes[s.part_number as usize]);
                }
            }
            let main_item = if item.is_alt_stream { &db.items[item.parent as usize] } else { item };
            let metadata: Option<(&[u8], usize)> =
                if main_item.image_index >= 0 { Some((&db.images[main_item.image_index as usize].meta, main_item.offset)) } else { None };
            let old = db.is_old_version;
            return Ok(match prop {
                PropId::Path => {
                    if item.image_index >= 0 {
                        PropValue::Str(db.get_item_path(real_index, self.show_image_number))
                    } else {
                        PropValue::Str(format!("{}/{}", FILES_DIR_NAME, item.stream_index))
                    }
                }
                PropId::Name => {
                    if item.image_index >= 0 {
                        PropValue::Str(db.get_item_name(real_index))
                    } else {
                        PropValue::Str(item.stream_index.to_string())
                    }
                }
                PropId::ShortName => {
                    if item.image_index >= 0 && !item.is_alt_stream {
                        db.get_short_name(real_index).map(PropValue::Str).unwrap_or(PropValue::Empty)
                    } else {
                        PropValue::Empty
                    }
                }
                PropId::PackSize => match si {
                    Some(si) => {
                        if !si.resource.is_solid_small() {
                            PropValue::U64(si.resource.pack_size)
                        } else if si.resource.solid_index >= 0 {
                            let ss = &db.solids[si.resource.solid_index as usize];
                            if ss.first_small_stream == item.stream_index {
                                PropValue::U64(db.data_streams[ss.stream_index].resource.pack_size)
                            } else {
                                PropValue::Empty
                            }
                        } else {
                            PropValue::Empty
                        }
                    }
                    None if !item.is_dir => PropValue::U64(0),
                    None => PropValue::Empty,
                },
                PropId::Size => match si {
                    Some(si) => {
                        if si.resource.is_solid() {
                            if si.resource.is_solid_big() {
                                if si.resource.solid_index >= 0 {
                                    PropValue::U64(db.solids[si.resource.solid_index as usize].unpack_size)
                                } else {
                                    PropValue::Empty
                                }
                            } else {
                                PropValue::U64(si.resource.pack_size)
                            }
                        } else {
                            PropValue::U64(si.resource.unpack_size)
                        }
                    }
                    None if !item.is_dir => PropValue::U64(0),
                    None => PropValue::Empty,
                },
                PropId::IsDir => PropValue::Bool(item.is_dir),
                PropId::IsAltStream => PropValue::Bool(item.is_alt_stream),
                PropId::NumAltStreams => match metadata {
                    Some((m, o)) if !item.is_alt_stream => {
                        let rs = if old { DIR_RECORD_SIZE_OLD } else { DIR_RECORD_SIZE };
                        let mut n = get_u16(m, o + rs - 6) as u32;
                        if n != 0 {
                            if !item.is_dir {
                                n -= 1;
                            }
                            PropValue::U32(n)
                        } else {
                            PropValue::Empty
                        }
                    }
                    _ => PropValue::Empty,
                },
                PropId::Attrib => match metadata {
                    Some((m, o)) if !item.is_alt_stream => PropValue::U32(get_u32(m, o + 8)),
                    _ => PropValue::Empty,
                },
                PropId::CTime => metadata.map(|(m, o)| get_file_time(m, o + if old { 0x18 } else { 0x28 })).unwrap_or(PropValue::Empty),
                PropId::ATime => metadata.map(|(m, o)| get_file_time(m, o + if old { 0x20 } else { 0x30 })).unwrap_or(PropValue::Empty),
                PropId::MTime => metadata.map(|(m, o)| get_file_time(m, o + if old { 0x28 } else { 0x38 })).unwrap_or(PropValue::Empty),
                PropId::INode => match metadata {
                    Some((m, o)) if !self.is_old_version => {
                        let attrib = get_u32(m, o + 8);
                        let val = get_u64(m, o + 0x58);
                        if attrib & FILE_ATTRIBUTE_REPARSE_POINT == 0 && val != 0 { PropValue::U64(val) } else { PropValue::Empty }
                    }
                    _ => PropValue::Empty,
                },
                PropId::StreamId => {
                    if item.stream_index >= 0 {
                        PropValue::U32(item.stream_index as u32)
                    } else {
                        PropValue::Empty
                    }
                }
                PropId::Method => match si {
                    Some(si) => {
                        let mut method = -1;
                        let mut chunk_size_bits = -1;
                        let r = &si.resource;
                        if r.is_solid() {
                            if r.solid_index >= 0 {
                                let ss = &db.solids[r.solid_index as usize];
                                method = ss.method;
                                chunk_size_bits = ss.chunk_size_bits as i32;
                            }
                        } else if !r.is_compressed() {
                            method = 0;
                        } else if let Some(vol) = vol {
                            method = vol.header.method as i32;
                            chunk_size_bits = vol.header.chunk_size_bits as i32;
                        }
                        method_to_prop(method, chunk_size_bits)
                    }
                    None => PropValue::Empty,
                },
                PropId::Solid => si.map(|si| PropValue::Bool(si.resource.is_solid())).unwrap_or(PropValue::Empty),
                PropId::Links => si.map(|si| PropValue::U32(si.ref_count)).unwrap_or(PropValue::Empty),
                _ => PropValue::Empty,
            });
        }
        index -= db.sorted_items.len();
        if index < self.num_xml_items {
            return Ok(match prop {
                PropId::Path | PropId::Name => PropValue::Str(self.xmls[index].file_name.clone()),
                PropId::IsDir => PropValue::Bool(false),
                PropId::PackSize | PropId::Size => PropValue::U64(self.xmls[index].data.len() as u64),
                _ => PropValue::Empty,
            });
        }
        index -= self.num_xml_items;
        Ok(match prop {
            PropId::Path | PropId::Name => {
                if index < db.virtual_roots.len() {
                    PropValue::Str(db.images[db.virtual_roots[index] as usize].root_name.clone())
                } else {
                    PropValue::Str(FILES_DIR_NAME.to_string())
                }
            }
            PropId::IsDir => PropValue::Bool(true),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        let image: Option<&ImageInfo> =
            if self.xmls.len() == 1 && self.xmls[0].images.len() == 1 { Some(&self.xmls[0].images[0]) } else { None };
        let first_header = || {
            if self.xmls.is_empty() {
                return None;
            }
            let vol_index = self.xmls[0].vol_index as usize;
            if vol_index < self.volumes.len() { Some(&self.volumes[vol_index].header) } else { None }
        };
        Ok(match prop {
            PropId::PhySize => PropValue::U64(self.phy_size),
            PropId::Size => PropValue::U64(self.db.get_unpack_size()),
            PropId::PackSize => PropValue::U64(self.db.get_pack_size()),
            PropId::CTime | PropId::MTime => {
                let mut v = PropValue::Empty;
                if self.xmls.len() == 1 {
                    let xml = &self.xmls[0];
                    let mut best: Option<u64> = None;
                    for im in &xml.images {
                        let (def, t) = if prop == PropId::CTime { (im.ctime_defined, im.ctime) } else { (im.mtime_defined, im.mtime) };
                        if def {
                            best = Some(match best {
                                None => t,
                                Some(b) => {
                                    if prop == PropId::CTime {
                                        b.min(t)
                                    } else {
                                        b.max(t)
                                    }
                                }
                            });
                        }
                    }
                    if let Some(t) = best {
                        v = PropValue::Time(FileTime::with_prec(t, sz_core::time::prec::HUNDRED_NS));
                    }
                }
                v
            }
            PropId::Comment => match image {
                Some(image) => {
                    if self.xml_in_comments {
                        PropValue::Str(self.xmls[0].to_unicode())
                    } else if image.name_defined {
                        PropValue::Str(image.name.clone())
                    } else {
                        PropValue::Empty
                    }
                }
                None => PropValue::Empty,
            },
            PropId::UnpackVer => {
                let mut res = format!("{}.{}", self.version >> 16, (self.version >> 8) & 0xFF);
                let ver3 = self.version & 0xFF;
                if ver3 != 0 {
                    res.push_str(&format!(".{ver3}"));
                }
                PropValue::Str(res)
            }
            PropId::IsVolume => first_header().map(|h| PropValue::Bool(h.num_parts > 1)).unwrap_or(PropValue::Empty),
            PropId::Volume => first_header().map(|h| PropValue::U32(h.part_number as u32)).unwrap_or(PropValue::Empty),
            PropId::NumVolumes => {
                let n = self.volumes.len();
                if n != 0 { PropValue::U32(n as u32 - 1) } else { PropValue::Empty }
            }
            PropId::ClusterSize => first_header().map(|h| PropValue::U32(1u32 << h.chunk_size_bits)).unwrap_or(PropValue::Empty),
            PropId::Name => {
                if self.first_volume_index >= 0 {
                    let h = &self.volumes[self.first_volume_index as usize].header;
                    if get_u32(&h.guid, 0) != 0 {
                        // RawLeGuidToString; only the first 8 hex chars (Data1) are used
                        let mut s = format!("{:08X}", get_u32(&h.guid, 0));
                        let mut ext = "wim";
                        if h.num_parts != 1 {
                            s.push('_');
                            if h.part_number != 1 {
                                s.push_str(&h.part_number.to_string());
                            }
                            ext = "swm";
                        }
                        s.push('.');
                        s.push_str(ext);
                        PropValue::Str(s)
                    } else {
                        PropValue::Empty
                    }
                } else {
                    PropValue::Empty
                }
            }
            PropId::Extension => {
                if self.first_volume_index >= 0 {
                    let h = &self.volumes[self.first_volume_index as usize].header;
                    if h.num_parts > 1 {
                        let mut s = String::new();
                        if h.part_number != 1 {
                            s.push_str(&format!("{}.", h.part_number));
                        }
                        s.push_str("swm");
                        PropValue::Str(s)
                    } else {
                        PropValue::Empty
                    }
                } else {
                    PropValue::Empty
                }
            }
            PropId::Method => {
                let mut method_unknown = 0u32;
                let mut method_mask = 0u32;
                let mut chunk_size_bits = 0u32;
                for x in &self.xmls {
                    let header = &self.volumes[x.vol_index as usize].header;
                    let m = header.method;
                    if (m as usize) < METHODS.len() {
                        method_mask |= 1 << m;
                    } else {
                        method_unknown = m;
                    }
                    if chunk_size_bits < header.chunk_size_bits {
                        chunk_size_bits = header.chunk_size_bits;
                    }
                }
                let mut res = String::new();
                let mut num_methods = 0;
                for (i, name) in METHODS.iter().enumerate() {
                    if method_mask & (1 << i) != 0 {
                        if !res.is_empty() {
                            res.push(' ');
                        }
                        res.push_str(name);
                        num_methods += 1;
                    }
                }
                if method_unknown != 0 {
                    if !res.is_empty() {
                        res.push(' ');
                    }
                    res.push_str(&method_unknown.to_string());
                    num_methods += 1;
                }
                if num_methods == 1 && chunk_size_bits != 0 {
                    res.push(':');
                    res.push_str(&chunk_size_bits.to_string());
                }
                PropValue::Str(res)
            }
            PropId::IsTree => PropValue::Bool(true),
            PropId::IsAltStream => PropValue::Bool(self.db.there_are_alt_streams),
            PropId::INode => PropValue::Bool(true),
            PropId::ErrorFlags => {
                let mut flags = 0u32;
                if !self.is_arc {
                    flags |= error_flags::IS_NOT_ARC;
                }
                if self.db.headers_error || self.vol_error || self.error_in_part_number {
                    flags |= error_flags::HEADERS_ERROR;
                }
                if self.unsupported {
                    flags |= ERROR_FLAGS_UNSUPPORTED_METHOD;
                }
                PropValue::U32(flags)
            }
            PropId::Warning => {
                let mut s = String::new();
                if self.xml_error {
                    add_error_message(&mut s, "XML error");
                }
                if self.db.ref_count_error {
                    add_error_message(&mut s, "Some files have incorrect reference count");
                }
                if s.is_empty() { PropValue::Empty } else { PropValue::Str(s) }
            }
            PropId::ReadOnly => {
                if !self.is_update_supported() {
                    PropValue::Bool(true)
                } else {
                    PropValue::Empty
                }
            }
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        &PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        &ARC_PROPS
    }

    /// kArcProps user-defined entries, in order: "Images", "Boot Image".
    fn user_archive_props(&self) -> Vec<(&'static str, PropValue)> {
        let boot = if self.boot_index != 0 { PropValue::U32(self.boot_index) } else { PropValue::Empty };
        vec![("Images", PropValue::U32(self.num_images())), ("Boot Image", boot)]
    }

    fn archive_prop_layout(&self) -> Vec<PropSlot> {
        ARC_PROPS.iter().map(|&p| PropSlot::Std(p)).chain([PropSlot::User("Images"), PropSlot::User("Boot Image")]).collect()
    }

    fn item_parent(&self, index: u32) -> Option<(u32, bool)> {
        let (parent, alt) = self.parent_of(index);
        (parent != u32::MAX).then_some((parent, alt))
    }

    /// kRawProps.
    fn raw_prop_ids(&self) -> &[PropId] {
        &[PropId::Sha1, PropId::NtReparse, PropId::NtSecure]
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        self.extract_impl(indices, test, cb)
    }

    fn set_open_properties(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.set_properties_impl(props)
    }

    fn as_out(&mut self) -> Option<&mut dyn sz_core::OutArchive> {
        Some(self)
    }
}
