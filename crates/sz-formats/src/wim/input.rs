//! Port of 7z2606-src/CPP/7zip/Archive/Wim/WimIn.{h,cpp}: WIM header / resources /
//! stream table / directory metadata parsing, XML parsing and the chunked resource
//! unpacker (XPRESS / LZX / LZMS, solid resources).

use super::xml::{Xml, XmlItem};
use std::cmp::Ordering;
use std::io::Write;
use sz_core::util::{get_u16, get_u32, get_u64, set_u16, set_u32, set_u64};
use sz_core::{InStream, InStreamRef, OpenCallback, Result, SzError};
use sz_hash::Sha1;
use sz_lzx::{LzmsDecoder, LzxDecoder, XpressDecoder};

pub const DIR_RECORD_SIZE_OLD: usize = 62;
pub const DIR_RECORD_SIZE: usize = 102;
pub const DIR_RECORD_FIELD_OFFSET_OF_HASH: usize = 0x40;
pub const ALT_RECORD_FIELD_OFFSET_OF_HASH: usize = 0x10;
const DIR_RECORD_FIELD_OFFSET_OF_SUBDIR_OFFSET: usize = 0x10;
const DIR_RECORD_FIELD_OFFSET_OF_FILE_ID: usize = DIR_RECORD_FIELD_OFFSET_OF_SUBDIR_OFFSET;
const ALT_RECORD_FIELD_OFFSET_OF_FILE_ID: usize = 8;

pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

pub mod resource_flags {
    pub const METADATA: u8 = 1 << 1;
    pub const COMPRESSED: u8 = 1 << 2;
    pub const SOLID: u8 = 1 << 4;
    pub const UNDEFINED_FLAGS: u8 = 7 << 5;
}

pub const SOLID_SMALL_RESOURCE_SIZE_MARKER: u64 = 0;
pub const SOLID_BIG_RESOURCE_SIZE_MARKER: u64 = 1 << 32;

/// Internal result: `Ok(true)` = S_OK, `Ok(false)` = S_FALSE (data error),
/// `Err(Unsupported)` = E_NOTIMPL, `Err(OutOfMemory)` = E_OUTOFMEMORY.
pub type HRes = Result<bool>;

pub(crate) fn e_fail() -> SzError {
    SzError::Other("E_FAIL".into())
}

pub(crate) fn e_notimpl() -> SzError {
    SzError::Unsupported("WIM: unsupported method / feature".into())
}

/// RINOK for S_FALSE results.
macro_rules! rinok {
    ($e:expr) => {
        if !$e? {
            return Ok(false);
        }
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resource {
    pub pack_size: u64,
    pub offset: u64,
    pub unpack_size: u64,
    pub flags: u8,
    pub keep_solid: bool,
    pub solid_index: i32,
}

impl Default for Resource {
    fn default() -> Self {
        Resource { pack_size: 0, offset: 0, unpack_size: 0, flags: 0, keep_solid: false, solid_index: -1 }
    }
}

impl Resource {
    pub fn clear(&mut self) {
        *self = Resource::default();
    }
    pub fn get_end_limit(&self) -> u64 {
        self.offset.wrapping_add(self.pack_size)
    }
    pub fn parse(&mut self, p: &[u8]) {
        self.flags = p[7];
        self.pack_size = get_u64(p, 0) & ((1u64 << 56) - 1);
        self.offset = get_u64(p, 8);
        self.unpack_size = get_u64(p, 16);
        self.keep_solid = false;
        self.solid_index = -1;
    }
    pub fn update_phy_size(&self, phy_size: &mut u64) {
        let v = self.get_end_limit();
        if *phy_size < v {
            *phy_size = v;
        }
    }
    pub fn parse_and_update_phy_size(&mut self, p: &[u8], phy_size: &mut u64) {
        self.parse(p);
        self.update_phy_size(phy_size);
    }
    /// CResource::WriteTo (WimHandlerOut.cpp).
    pub fn write_to(&self, p: &mut [u8]) {
        set_u64(p, 0, self.pack_size);
        p[7] = self.flags;
        set_u64(p, 8, self.offset);
        set_u64(p, 16, self.unpack_size);
    }
    pub fn are_unknown_flags(&self) -> bool {
        self.flags & resource_flags::UNDEFINED_FLAGS != 0
    }
    pub fn is_metadata(&self) -> bool {
        self.flags & resource_flags::METADATA != 0
    }
    pub fn is_compressed(&self) -> bool {
        self.flags & resource_flags::COMPRESSED != 0
    }
    pub fn is_solid(&self) -> bool {
        self.flags & resource_flags::SOLID != 0
    }
    pub fn is_solid_big(&self) -> bool {
        self.is_solid() && self.unpack_size == SOLID_BIG_RESOURCE_SIZE_MARKER
    }
    pub fn is_solid_small(&self) -> bool {
        self.is_solid() && self.unpack_size == SOLID_SMALL_RESOURCE_SIZE_MARKER
    }
    pub fn is_empty(&self) -> bool {
        self.unpack_size == 0
    }
}

#[derive(Debug, Clone)]
pub struct Solid {
    pub stream_index: usize,
    /// index in DataStreams of first SolidSmall stream that refers to this solid block, or -1.
    pub first_small_stream: i32,
    pub solid_offset: u64,
    pub unpack_size: u64,
    pub method: i32,
    pub chunk_size_bits: u32,
    pub chunks: Vec<u64>,
}

impl Default for Solid {
    fn default() -> Self {
        Solid {
            stream_index: 0,
            first_small_stream: -1,
            solid_offset: 0,
            unpack_size: 0,
            method: -1,
            chunk_size_bits: 0,
            chunks: Vec::new(),
        }
    }
}

pub mod header_flags {
    pub const COMPRESSION: u32 = 1 << 1;
    pub const READ_ONLY: u32 = 1 << 2;
    pub const SPANNED: u32 = 1 << 3;
    pub const RESOURCE_ONLY: u32 = 1 << 4;
    pub const METADATA_ONLY: u32 = 1 << 5;
    pub const WRITE_IN_PROGRESS: u32 = 1 << 6;
    pub const REPARSE_POINT_FIXUP: u32 = 1 << 7;
    pub const XPRESS: u32 = 1 << 17;
    pub const LZX: u32 = 1 << 18;
    pub const LZMS: u32 = 1 << 19;
    pub const XPRESS2: u32 = 1 << 21;
    pub const METHOD_MASK: u32 = 0xFFFE_0000;
}

pub mod method {
    pub const XPRESS: u32 = 1;
    pub const LZX: u32 = 2;
    pub const LZMS: u32 = 3;
}

pub const VERSION_NON_SOLID: u32 = 0x10D00;
pub const VERSION_SOLID: u32 = 0xE00;
pub const HEADER_SIZE_MAX: usize = 0xD0;
pub const SIGNATURE_SIZE: usize = 8;
pub const SIGNATURE: [u8; SIGNATURE_SIZE] = [b'M', b'S', b'W', b'I', b'M', 0, 0, 0];
pub const CHUNK_SIZE_BITS: u32 = 15;
pub const CHUNK_SIZE: u32 = 1 << CHUNK_SIZE_BITS;
pub const HASH_SIZE: usize = 20;
pub const STREAM_INFO_SIZE: usize = 24 + 2 + 4 + HASH_SIZE;

fn get_log_val_min_dest(val: u32, mut i: u32, dest: &mut u32) -> bool {
    let mut v: u32 = 1 << i;
    while i < 32 {
        if v == val {
            *dest = i;
            return true;
        }
        v = v.wrapping_add(v);
        i += 1;
    }
    false
}

#[derive(Debug, Clone, Default)]
pub struct Header {
    pub version: u32,
    pub flags: u32,
    pub chunk_size: u32,
    pub chunk_size_bits: u32,
    pub guid: [u8; 16],
    pub part_number: u16,
    pub num_parts: u16,
    pub num_images: u32,
    pub boot_index: u32,
    is_old_version: bool,
    is_new_version: bool,
    pub method: u32,
    pub offset_resource: Resource,
    pub xml_resource: Resource,
    pub metadata_resource: Resource,
    pub integrity_resource: Resource,
}

impl Header {
    pub fn is_compressed(&self) -> bool {
        self.flags & header_flags::COMPRESSION != 0
    }
    pub fn is_old_version(&self) -> bool {
        self.is_old_version
    }
    pub fn is_new_version(&self) -> bool {
        self.is_new_version
    }
    pub fn is_solid_version(&self) -> bool {
        self.version == VERSION_SOLID
    }
    pub fn are_from_same_mv_archive(&self, h: &Header) -> bool {
        h.num_parts == self.num_parts && h.version == self.version && self.guid == h.guid
    }

    /// CHeader::Parse. Returns false for S_FALSE.
    pub fn parse(&mut self, p: &[u8], phy_size: &mut u64) -> bool {
        let header_size = get_u32(p, 8);
        *phy_size = header_size as u64;
        {
            let flags = get_u32(p, 0x10);
            self.flags = flags;
            let mut m = 0;
            if flags & header_flags::COMPRESSION != 0 {
                let mask = flags & header_flags::METHOD_MASK;
                if mask == header_flags::XPRESS || mask == header_flags::XPRESS2 {
                    m = method::XPRESS;
                } else if mask == header_flags::LZX {
                    m = method::LZX;
                } else if mask == header_flags::LZMS {
                    m = method::LZMS;
                } else {
                    return false;
                }
            }
            self.method = m;
        }
        {
            self.chunk_size = get_u32(p, 0x14);
            self.chunk_size_bits = CHUNK_SIZE_BITS;
            if self.chunk_size != 0 && !get_log_val_min_dest(self.chunk_size, 12, &mut self.chunk_size_bits) {
                return false;
            }
        }
        self.is_old_version = false;
        self.is_new_version = true;
        self.version = get_u32(p, 0x0C);
        if !self.is_solid_version() {
            if self.version < 0x10900 {
                return false;
            }
            self.is_new_version = self.version >= 0x10d00;
            if self.version < 0x10b00 || (self.version == 0x10b00 && header_size == 0x60) {
                self.is_old_version = true;
            }
        }
        self.boot_index = 0;
        let mut offset;
        if self.is_old_version() {
            if header_size != 0x60 {
                return false;
            }
            self.guid = [0; 16];
            offset = 0x18;
            self.part_number = 1;
            self.num_parts = 1;
        } else {
            if header_size < 0x74 {
                return false;
            }
            self.guid.copy_from_slice(&p[0x18..0x28]);
            self.part_number = get_u16(p, 0x28);
            self.num_parts = get_u16(p, 0x2A);
            if self.part_number == 0 || self.part_number > self.num_parts {
                return false;
            }
            offset = 0x2C;
            if self.is_new_version() {
                if header_size != 0xD0 {
                    return false;
                }
                self.num_images = get_u32(p, offset);
                offset += 4;
                self.boot_index = get_u32(p, offset + 0x48);
                self.integrity_resource.parse_and_update_phy_size(&p[offset + 0x4C..], phy_size);
            }
        }
        self.offset_resource.parse_and_update_phy_size(&p[offset..], phy_size);
        self.xml_resource.parse_and_update_phy_size(&p[offset + 0x18..], phy_size);
        self.metadata_resource.parse_and_update_phy_size(&p[offset + 0x30..], phy_size);
        true
    }

    /// CHeader::SetDefaultFields (WimHandlerOut.cpp).
    pub fn set_default_fields(&mut self, use_lzx: bool) {
        self.version = VERSION_NON_SOLID;
        self.flags = header_flags::REPARSE_POINT_FIXUP;
        self.chunk_size = 0;
        if use_lzx {
            self.flags |= header_flags::COMPRESSION | header_flags::LZX;
            self.chunk_size = CHUNK_SIZE;
            self.chunk_size_bits = CHUNK_SIZE_BITS;
        }
        sz_crypto::RandGen::fill(&mut self.guid);
        self.part_number = 1;
        self.num_parts = 1;
        self.num_images = 1;
        self.boot_index = 0;
        self.offset_resource.clear();
        self.xml_resource.clear();
        self.metadata_resource.clear();
        self.integrity_resource.clear();
    }

    /// CHeader::WriteToStream: serialized 0xD0-byte header.
    pub fn to_bytes(&self) -> [u8; HEADER_SIZE_MAX] {
        let mut p = [0u8; HEADER_SIZE_MAX];
        p[..SIGNATURE_SIZE].copy_from_slice(&SIGNATURE);
        set_u32(&mut p, 8, HEADER_SIZE_MAX as u32);
        set_u32(&mut p, 0xC, self.version);
        set_u32(&mut p, 0x10, self.flags);
        set_u32(&mut p, 0x14, self.chunk_size);
        p[0x18..0x28].copy_from_slice(&self.guid);
        set_u16(&mut p, 0x28, self.part_number);
        set_u16(&mut p, 0x2A, self.num_parts);
        set_u32(&mut p, 0x2C, self.num_images);
        self.offset_resource.write_to(&mut p[0x30..]);
        self.xml_resource.write_to(&mut p[0x48..]);
        self.metadata_resource.write_to(&mut p[0x60..]);
        self.integrity_resource.write_to(&mut p[0x7C..]);
        set_u32(&mut p, 0x78, self.boot_index);
        for b in &mut p[0x94..0x94 + 60] {
            *b = 0;
        }
        p
    }
}

pub fn is_empty_sha(h: &[u8]) -> bool {
    h[..HASH_SIZE].iter().all(|&b| b == 0)
}

/// COMPARE_HASHES: compares the hashes as 5 little-endian UInt32 words.
pub fn compare_hashes(a: &[u8], b: &[u8]) -> Ordering {
    for i in 0..5 {
        let x = get_u32(a, i * 4);
        let y = get_u32(b, i * 4);
        if x != y {
            return x.cmp(&y);
        }
    }
    Ordering::Equal
}

#[derive(Debug, Clone, Default)]
pub struct StreamInfo {
    pub resource: Resource,
    pub part_number: u16,
    pub ref_count: u32,
    pub id: u32,
    pub hash: [u8; HASH_SIZE],
}

impl StreamInfo {
    pub fn is_empty_hash(&self) -> bool {
        is_empty_sha(&self.hash)
    }
    /// CStreamInfo::WriteTo (WimHandlerOut.cpp).
    pub fn write_to(&self, p: &mut [u8]) {
        self.resource.write_to(p);
        set_u16(p, 0x18, self.part_number);
        set_u32(p, 0x1A, self.ref_count);
        p[0x1E..0x1E + HASH_SIZE].copy_from_slice(&self.hash);
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Item {
    pub offset: usize,
    pub index_in_sorted: i32,
    pub stream_index: i32,
    pub parent: i32,
    pub image_index: i32,
    pub is_dir: bool,
    pub is_dir_non_reparse: bool,
    pub is_alt_stream: bool,
    pub dir_level: u32,
}

impl Default for Item {
    fn default() -> Self {
        Item {
            offset: 0,
            index_in_sorted: -1,
            stream_index: -1,
            parent: -1,
            image_index: 0,
            is_dir: false,
            is_dir_non_reparse: false,
            is_alt_stream: false,
            dir_level: 0,
        }
    }
}

impl Item {
    pub fn has_metadata(&self) -> bool {
        self.image_index >= 0
    }
    pub fn get_hash_field_offset(&self) -> usize {
        if self.is_alt_stream { ALT_RECORD_FIELD_OFFSET_OF_HASH } else { DIR_RECORD_FIELD_OFFSET_OF_HASH }
    }
}

#[derive(Debug, Clone)]
pub struct Image {
    pub meta: Vec<u8>,
    pub secur_offsets: Vec<u32>,
    pub start_item: usize,
    pub num_items: usize,
    /// 1: root dir contains single subdir with empty name that is excluded from paths.
    pub num_empty_root_items: usize,
    pub virtual_root_index: i32,
    pub root_name: String,
    pub root_name_buf: Vec<u8>,
}

impl Default for Image {
    fn default() -> Self {
        Image {
            meta: Vec::new(),
            secur_offsets: Vec::new(),
            start_item: 0,
            num_items: 0,
            num_empty_root_items: 0,
            virtual_root_index: -1,
            root_name: String::new(),
            root_name_buf: Vec::new(),
        }
    }
}

impl Image {
    pub fn need_exclude_item_from_path_parent_index(&self, parent_index_of_item: i32) -> bool {
        parent_index_of_item < 0 && self.num_empty_root_items != 0
    }
}

#[derive(Debug, Clone, Default)]
pub struct ImageInfo {
    pub ctime_defined: bool,
    pub mtime_defined: bool,
    pub name_defined: bool,
    pub index_defined: bool,
    pub ctime: u64,
    pub mtime: u64,
    pub name: String,
    pub dir_count: u64,
    pub file_count: u64,
    pub index: u32,
    pub item_index_in_xml: i32,
}

impl ImageInfo {
    pub fn get_total_files_and_dirs(&self) -> u64 {
        let v = self.dir_count.wrapping_add(self.file_count);
        if v < self.dir_count { 0 } else { v }
    }

    /// CImageInfo::Parse.
    pub fn parse(&mut self, item: &XmlItem) {
        if let Some(t) = parse_time(item, "CREATIONTIME") {
            self.ctime_defined = true;
            self.ctime = t;
        }
        if let Some(t) = parse_time(item, "LASTMODIFICATIONTIME") {
            self.mtime_defined = true;
            self.mtime = t;
        }
        self.name_defined = true;
        self.name = item.get_sub_string_for_tag("NAME");
        if let Some(v) = parse_number64(&item.get_sub_string_for_tag("DIRCOUNT")) {
            self.dir_count = v;
        }
        if let Some(v) = parse_number64(&item.get_sub_string_for_tag("FILECOUNT")) {
            self.file_count = v;
        }
        match parse_number32(&item.get_prop_val("INDEX")) {
            Some(v) => {
                self.index = v;
                self.index_defined = true;
            }
            None => self.index_defined = false,
        }
    }
}

fn parse_number64(s: &str) -> Option<u64> {
    let (res, rest) = if let Some(h) = s.strip_prefix("0x") {
        if h.is_empty() {
            return None;
        }
        let n = h.bytes().take_while(|c| c.is_ascii_hexdigit()).count();
        let mut v: u64 = 0;
        for c in h[..n].chars() {
            v = v.wrapping_mul(16).wrapping_add(c.to_digit(16).unwrap() as u64);
        }
        (v, &h[n..])
    } else {
        if s.is_empty() {
            return None;
        }
        let (v, n) = crate::common::method_props::parse_u64_prefix(s);
        (v, &s[n..])
    };
    if rest.is_empty() { Some(res) } else { None }
}

fn parse_number32(s: &str) -> Option<u32> {
    let v = parse_number64(s)?;
    if v >= 1 << 32 { None } else { Some(v as u32) }
}

fn parse_time(item: &XmlItem, tag: &str) -> Option<u64> {
    let time_item = item.find_sub_tag_ptr(tag)?;
    let low = parse_number32(&time_item.get_sub_string_for_tag("LOWPART"))?;
    let high = parse_number32(&time_item.get_sub_string_for_tag("HIGHPART"))?;
    Some(((high as u64) << 32) | low as u64)
}

/// CWimXml.
#[derive(Debug, Clone, Default)]
pub struct WimXml {
    pub data: Vec<u8>,
    pub xml: Xml,
    pub vol_index: u16,
    pub is_encrypted: bool,
    pub images: Vec<ImageInfo>,
    pub file_name: String,
}

impl WimXml {
    pub fn get_total_files_and_dirs(&self) -> u64 {
        let mut sum: u64 = 0;
        for im in &self.images {
            let v = im.get_total_files_and_dirs();
            sum = sum.wrapping_add(v);
            if sum < v {
                return 0;
            }
        }
        sum
    }

    /// ToUnicode: UTF-16LE data with BOM -> string (empty if malformed).
    pub fn to_unicode(&self) -> String {
        let size = self.data.len();
        if size < 2 || size & 1 != 0 || size > (1 << 24) {
            return String::new();
        }
        if get_u16(&self.data, 0) != 0xFEFF {
            return String::new();
        }
        let mut units = Vec::with_capacity(size / 2);
        let mut i = 2;
        while i < size {
            let c = get_u16(&self.data, i);
            if c == 0 {
                break;
            }
            units.push(c);
            i += 2;
        }
        utf16_to_string(&units)
    }

    /// CWimXml::Parse.
    pub fn parse(&mut self) -> bool {
        self.is_encrypted = false;
        let utf = self.to_unicode();
        if !self.xml.parse(utf.as_bytes()) {
            return false;
        }
        if self.xml.root.name != "WIM" {
            return false;
        }
        for (i, item) in self.xml.root.sub_items.iter().enumerate() {
            if item.is_tagged("IMAGE") {
                let mut image_info = ImageInfo { item_index_in_xml: -1, ..Default::default() };
                image_info.parse(item);
                if !image_info.index_defined {
                    return false;
                }
                if image_info.index != self.images.len() as u32 + 1 && image_info.index != self.images.len() as u32 {
                    return false;
                }
                image_info.item_index_in_xml = i as i32;
                self.images.push(image_info);
            }
            if item.is_tagged("ESD") && item.sub_items.iter().any(|it| it.is_tagged("ENCRYPTED")) {
                self.is_encrypted = true;
            }
        }
        true
    }
}

/// UTF-16 units -> String (pairs combined, lone surrogates replaced).
pub fn utf16_to_string(units: &[u16]) -> String {
    char::decode_utf16(units.iter().copied()).map(|r| r.unwrap_or('\u{FFFD}')).collect()
}

#[derive(Clone, Default)]
pub struct Volume {
    pub header: Header,
    pub stream: Option<InStreamRef>,
}

/// The parts of CDatabase that the unpacker needs (solid resources).
#[derive(Clone, Copy)]
pub struct DbRef<'a> {
    pub solids: &'a [Solid],
    pub data_streams: &'a [StreamInfo],
}

impl DbRef<'_> {
    pub fn get_unpack_size_of_resource(&self, r: &Resource) -> u64 {
        get_unpack_size_of_resource(self.solids, r)
    }
}

fn get_unpack_size_of_resource(solids: &[Solid], r: &Resource) -> u64 {
    if !r.is_solid() {
        return r.unpack_size;
    }
    if r.unpack_size == SOLID_SMALL_RESOURCE_SIZE_MARKER {
        return r.pack_size;
    }
    if r.unpack_size == SOLID_BIG_RESOURCE_SIZE_MARKER && r.solid_index >= 0 {
        return solids[r.solid_index as usize].unpack_size;
    }
    0
}

/// ReadStream_FALSE at a position: Ok(false) on short read.
fn read_exact_at(stream: &dyn InStream, pos: u64, buf: &mut [u8]) -> HRes {
    let n = stream.read_full_at(pos, buf)?;
    Ok(n == buf.len())
}

/// Output of the unpacker: optional real stream + optional SHA-1 (COutStreamWithSha1).
pub struct OutSink<'a> {
    pub out: Option<&'a mut dyn Write>,
    pub sha: Option<Sha1>,
}

impl OutSink<'_> {
    fn write(&mut self, data: &[u8]) -> Result<()> {
        if let Some(sha) = &mut self.sha {
            sha.update(data);
        }
        if let Some(o) = &mut self.out {
            o.write_all(data)?;
        }
        Ok(())
    }
}

/// Progress for SetRatioInfo(packProcessed, outProcessed).
pub type RatioProgress<'a> = Option<&'a mut dyn FnMut(u64, u64) -> Result<()>>;

/// CUnpacker.
pub struct Unpacker {
    lzx: Option<Box<LzxDecoder>>,
    lzms: Option<Box<LzmsDecoder>>,
    xpress: Option<Box<XpressDecoder>>,
    sizes_buf: Vec<u8>,
    pack_buf: Vec<u8>,
    unpack_buf: Vec<u8>,
    copy_buf: Vec<u8>,
    solid_index: i32,
    unpacked_chunk_index: usize,
    pub total_packed: u64,
    pub mem_usage: u64,
    pub mem_usage_limit: u64,
}

impl Default for Unpacker {
    fn default() -> Self {
        Self::new()
    }
}

const ADDITIONAL_OUTPUT_BUF_SIZE: usize = if sz_lzx::lzx::ADDITIONAL_OUTPUT_BUF_SIZE > sz_lzx::xpress::ADDITIONAL_OUTPUT_BUF_SIZE {
    sz_lzx::lzx::ADDITIONAL_OUTPUT_BUF_SIZE
} else {
    sz_lzx::xpress::ADDITIONAL_OUTPUT_BUF_SIZE
};

impl Unpacker {
    pub fn new() -> Self {
        Unpacker {
            lzx: None,
            lzms: None,
            xpress: None,
            sizes_buf: Vec::new(),
            pack_buf: Vec::new(),
            unpack_buf: Vec::new(),
            copy_buf: Vec::new(),
            solid_index: -1,
            unpacked_chunk_index: 0,
            total_packed: 0,
            mem_usage: 0,
            mem_usage_limit: u64::MAX,
        }
    }

    /// UnpackChunk: decodes one chunk into `unpack_buf[..out_size]` and writes it to `out`.
    #[allow(clippy::too_many_arguments)]
    fn unpack_chunk(
        &mut self,
        method_: u32,
        chunk_size_bits: u32,
        in_size: usize,
        out_size: usize,
        stream: &dyn InStream,
        in_pos: u64,
        out: Option<&mut OutSink>,
    ) -> HRes {
        if method_ == method::XPRESS {
            if !(12..=16).contains(&chunk_size_bits) {
                return Err(e_notimpl());
            }
        } else {
            if chunk_size_bits < 15 {
                return Err(e_notimpl());
            }
            if method_ == method::LZX {
                if chunk_size_bits > 21 {
                    return Err(e_notimpl());
                }
            } else if method_ == method::LZMS {
                if chunk_size_bits > 30 {
                    return Err(e_notimpl());
                }
            } else {
                return Err(e_notimpl());
            }
        }
        let chunk_size = 1usize << chunk_size_bits;
        if self.unpack_buf.len() < chunk_size + ADDITIONAL_OUTPUT_BUF_SIZE {
            self.unpack_buf = vec![0u8; chunk_size + ADDITIONAL_OUTPUT_BUF_SIZE];
        }
        let mut res = false;
        let mut unpacked_size = 0usize;
        if in_size == out_size {
            unpacked_size = stream.read_full_at(in_pos, &mut self.unpack_buf[..out_size])?;
            res = true;
            self.total_packed += unpacked_size as u64;
        } else if in_size < chunk_size {
            const ADDITIONAL_INPUT_SIZE: usize = 32;
            if self.pack_buf.len() < chunk_size + ADDITIONAL_INPUT_SIZE {
                self.pack_buf = vec![0u8; chunk_size + ADDITIONAL_INPUT_SIZE];
            }
            if !read_exact_at(stream, in_pos, &mut self.pack_buf[..in_size])? {
                return Ok(false);
            }
            for b in &mut self.pack_buf[in_size..in_size + ADDITIONAL_INPUT_SIZE] {
                *b = 0xFF;
            }
            self.total_packed += in_size as u64;
            let input = &self.pack_buf[..in_size];
            if method_ == method::XPRESS {
                let dec = self.xpress.get_or_insert_with(|| Box::new(XpressDecoder::new()));
                if dec.decode(input, &mut self.unpack_buf, out_size).is_ok() {
                    res = true;
                    unpacked_size = out_size;
                }
            } else if method_ == method::LZX {
                let dec = self.lzx.get_or_insert_with(|| Box::new(LzxDecoder::new()));
                dec.set_wim_mode(true);
                if dec.set_dict_bits_and_alloc(chunk_size_bits).is_err() {
                    return Err(e_notimpl());
                }
                dec.set_keep_history_for_next(false);
                dec.set_keep_history(false);
                res = dec.code(input, out_size as u32).is_ok();
                unpacked_size = dec.unpack_size() as usize;
                let n = unpacked_size.min(out_size);
                self.unpack_buf[..n].copy_from_slice(&dec.unpack_data()[..n]);
                if res && !dec.was_block_finished() {
                    res = false;
                }
            } else {
                let dec = self.lzms.get_or_insert_with(|| Box::new(LzmsDecoder::new()));
                res = dec.code(input, &mut self.unpack_buf[..out_size]).is_ok();
                unpacked_size = dec.unpack_size();
            }
        }
        if unpacked_size != out_size {
            res = false;
            if unpacked_size < out_size {
                for b in &mut self.unpack_buf[unpacked_size..out_size] {
                    *b = 0;
                }
            }
        }
        if let Some(o) = out {
            o.write(&self.unpack_buf[..out_size])?;
        }
        Ok(res)
    }

    /// Unpack2.
    fn unpack2(
        &mut self,
        resource: &Resource,
        header: &Header,
        db: Option<DbRef>,
        stream: &dyn InStream,
        out: &mut OutSink,
        mut progress: RatioProgress,
    ) -> HRes {
        if resource.is_solid() {
            let Some(db) = db else { return Err(e_notimpl()) };
            if resource.flags != resource_flags::SOLID || resource.solid_index < 0 {
                return Err(e_notimpl());
            }
            let ss = &db.solids[resource.solid_index as usize];
            let chunk_size_bits = ss.chunk_size_bits;
            let chunk_size = 1usize << chunk_size_bits;
            let mut chunk_index = 0usize;
            let mut rem = ss.unpack_size;
            let mut offset_in_chunk = 0usize;
            if resource.is_solid_small() {
                let mut offs = resource.offset;
                if offs < ss.solid_offset {
                    return Ok(false);
                }
                offs -= ss.solid_offset;
                if offs > ss.unpack_size {
                    return Ok(false);
                }
                rem = resource.pack_size;
                if rem > ss.unpack_size - offs {
                    return Ok(false);
                }
                chunk_index = (offs >> chunk_size_bits) as usize;
                offset_in_chunk = (offs as usize) & (chunk_size - 1);
            }
            let mut pack_processed = 0u64;
            let mut out_processed = 0u64;
            if self.solid_index == resource.solid_index && self.unpacked_chunk_index == chunk_index {
                let mut cur = chunk_size - offset_in_chunk;
                if cur as u64 > rem {
                    cur = rem as usize;
                }
                out.write(&self.unpack_buf[offset_in_chunk..offset_in_chunk + cur])?;
                out_processed += cur as u64;
                rem -= cur as u64;
                offset_in_chunk = 0;
                chunk_index += 1;
            }
            loop {
                if rem == 0 {
                    return Ok(true);
                }
                if chunk_index + 1 >= ss.chunks.len() {
                    return Ok(false);
                }
                let offset = ss.chunks[chunk_index];
                let pack_size = (ss.chunks[chunk_index + 1] - offset) as usize;
                let rs = &db.data_streams[ss.stream_index].resource;
                let mut cur = chunk_size;
                let unpack_rem = ss.unpack_size - ((chunk_index as u64) << chunk_size_bits);
                if cur as u64 > unpack_rem {
                    cur = unpack_rem as usize;
                }
                self.solid_index = -1;
                self.unpacked_chunk_index = 0;
                // S_FALSE is ignored here (like the original)
                let _ = self.unpack_chunk(ss.method as u32, chunk_size_bits, pack_size, cur, stream, rs.offset + offset, None)?;
                self.solid_index = resource.solid_index;
                self.unpacked_chunk_index = chunk_index;
                if cur < offset_in_chunk {
                    return Err(e_fail());
                }
                cur -= offset_in_chunk;
                if cur as u64 > rem {
                    cur = rem as usize;
                }
                out.write(&self.unpack_buf[offset_in_chunk..offset_in_chunk + cur])?;
                if let Some(p) = progress.as_mut() {
                    pack_processed += pack_size as u64;
                    out_processed += cur as u64;
                    p(pack_processed, out_processed)?;
                }
                rem -= cur as u64;
                offset_in_chunk = 0;
                chunk_index += 1;
            }
        }

        if !resource.is_compressed() {
            if resource.pack_size != resource.unpack_size {
                return Ok(false);
            }
            self.total_packed += resource.pack_size;
            // CCopyCoder
            const BUF_SIZE: usize = 1 << 20;
            if self.copy_buf.len() < BUF_SIZE {
                self.copy_buf = vec![0u8; BUF_SIZE];
            }
            let mut done = 0u64;
            while done < resource.unpack_size {
                let cur = (resource.unpack_size - done).min(BUF_SIZE as u64) as usize;
                let n = stream.read_full_at(resource.offset + done, &mut self.copy_buf[..cur])?;
                if n == 0 {
                    break;
                }
                out.write(&self.copy_buf[..n])?;
                done += n as u64;
                if let Some(p) = progress.as_mut() {
                    p(done, done)?;
                }
            }
            return Ok(done == resource.unpack_size);
        }

        let unpack_size = resource.unpack_size;
        if unpack_size == 0 {
            return Ok(resource.pack_size == 0);
        }
        if unpack_size >= 1u64 << 63 {
            return Err(e_notimpl());
        }
        let chunk_size_bits = header.chunk_size_bits;
        let entry_size_shifts = if unpack_size < (1u64 << 32) { 2 } else { 3 };
        let table_size = ((unpack_size - 1) >> chunk_size_bits) << entry_size_shifts;
        if table_size > resource.pack_size {
            return Ok(false);
        }
        let mut out_processed = 0u64;
        let mut pack_offset = 0u64;
        loop {
            let buf_size;
            {
                let rem_table = ((unpack_size - out_processed - 1) >> chunk_size_bits) << entry_size_shifts;
                let mut bs = 8usize << 17;
                if bs as u64 >= rem_table {
                    bs = rem_table as usize;
                }
                buf_size = bs;
                if self.mem_usage + buf_size as u64 + (2u64 << chunk_size_bits) >= self.mem_usage_limit {
                    return Err(SzError::OutOfMemory);
                }
                if buf_size != 0 {
                    if self.sizes_buf.len() < buf_size {
                        self.sizes_buf.resize(buf_size, 0);
                    }
                    let pos = resource.offset + ((out_processed >> chunk_size_bits) << entry_size_shifts);
                    let mut tmp = std::mem::take(&mut self.sizes_buf);
                    let r = read_exact_at(stream, pos, &mut tmp[..buf_size]);
                    self.sizes_buf = tmp;
                    rinok!(r);
                }
            }
            self.solid_index = -1;
            self.unpacked_chunk_index = 0;
            let mut p = 0usize;
            loop {
                let mut next_offset = resource.pack_size - table_size;
                let out_size;
                {
                    let rem = unpack_size - out_processed;
                    if rem == 0 {
                        return Ok(true);
                    }
                    let mut os = 1usize << chunk_size_bits;
                    if os as u64 >= rem {
                        os = rem as usize;
                    } else {
                        if p >= buf_size {
                            break;
                        }
                        if entry_size_shifts == 2 {
                            next_offset = get_u32(&self.sizes_buf, p) as u64;
                            p += 4;
                        } else {
                            next_offset = get_u64(&self.sizes_buf, p);
                            p += 8;
                        }
                    }
                    out_size = os;
                }
                if next_offset < pack_offset {
                    return Ok(false);
                }
                let in_size64 = next_offset - pack_offset;
                let in_size = in_size64 as usize;
                if in_size as u64 != in_size64 {
                    return Ok(false);
                }
                if let Some(pr) = progress.as_mut() {
                    pr(pack_offset, out_processed)?;
                }
                let in_pos = resource.offset + table_size + pack_offset;
                pack_offset = next_offset;
                out_processed += out_size as u64;
                rinok!(self.unpack_chunk(header.method, chunk_size_bits, in_size, out_size, stream, in_pos, Some(out)));
            }
        }
    }

    /// Unpack: returns (S_OK / S_FALSE, digest if requested).
    #[allow(clippy::too_many_arguments)] // mirrors CUnpacker::Unpack()'s parameters
    pub fn unpack(
        &mut self,
        stream: &dyn InStream,
        resource: &Resource,
        header: &Header,
        db: Option<DbRef>,
        out: Option<&mut dyn Write>,
        progress: RatioProgress,
        need_digest: bool,
    ) -> Result<(bool, Option<[u8; HASH_SIZE]>)> {
        let mut sink = OutSink { out, sha: if need_digest { Some(Sha1::new()) } else { None } };
        let res = self.unpack2(resource, header, db, stream, &mut sink, progress)?;
        let digest = sink.sha.take().map(|s| s.finalize());
        Ok((res, digest))
    }

    /// UnpackData: unpacks a resource into a new buffer.
    pub fn unpack_data(
        &mut self,
        stream: &dyn InStream,
        resource: &Resource,
        header: &Header,
        db: Option<DbRef>,
        need_digest: bool,
    ) -> Result<(bool, Vec<u8>, Option<[u8; HASH_SIZE]>)> {
        let mut unpack_size64 = resource.unpack_size;
        if !resource.is_compressed() && !resource.is_solid() && resource.pack_size != unpack_size64 {
            return Ok((false, Vec::new(), None));
        }
        if let Some(db) = db {
            unpack_size64 = db.get_unpack_size_of_resource(resource);
        }
        let size = usize::try_from(unpack_size64).map_err(|_| SzError::OutOfMemory)?;
        let mut buf = BufPtrSeqOutStream { buf: Vec::new(), size };
        buf.buf.try_reserve_exact(size).map_err(|_| SzError::OutOfMemory)?;
        let (res, digest) = self.unpack(stream, resource, header, db, Some(&mut buf), None, need_digest)?;
        let mut v = buf.buf;
        v.resize(size, 0);
        Ok((res, v, digest))
    }
}

/// CBufPtrSeqOutStream.
struct BufPtrSeqOutStream {
    buf: Vec<u8>,
    size: usize,
}

impl Write for BufPtrSeqOutStream {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let rem = (self.size - self.buf.len()).min(data.len());
        self.buf.extend_from_slice(&data[..rem]);
        if rem != 0 || data.is_empty() { Ok(rem) } else { Err(std::io::Error::from(e_fail())) }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// ReadHeader. Returns Ok(false) for S_FALSE.
pub fn read_header(stream: &dyn InStream, h: &mut Header, phy_size: &mut u64) -> HRes {
    let mut p = [0u8; HEADER_SIZE_MAX];
    rinok!(read_exact_at(stream, 0, &mut p));
    if p[..SIGNATURE_SIZE] != SIGNATURE {
        return Ok(false);
    }
    Ok(h.parse(&p, phy_size))
}

const LONG_PATH: &str = "[LONG_PATH]/[LONG_PATH_ITEM]";
const ITEM_STRUCT_SIZE: u64 = std::mem::size_of::<Item>() as u64;

/// CheckName_and_Fix_in_Meta: `name_pos` is the position of the name in `data`
/// (the 16-bit length field is at `name_pos - 2`).
fn check_name_and_fix_in_meta(data: &mut [u8], name_pos: usize, num_bytes: usize) -> bool {
    let n = num_bytes / 2;
    for i in 0..n {
        if get_u16(data, name_pos + i * 2) == 0 {
            set_u16(data, name_pos - 2, (i * 2) as u16);
            return false;
        }
    }
    let end = name_pos + n * 2;
    if get_u16(data, end) != 0 {
        set_u16(data, end, 0);
        return false;
    }
    true
}

fn read_name(meta: &[u8], pos: usize, num_bytes: usize) -> Vec<u16> {
    (0..num_bytes / 2).map(|i| get_u16(meta, pos + i * 2)).collect()
}

fn set_root_names(image: &mut Image, value: u32) {
    let temp = value.to_string();
    image.root_name = temp.clone();
    let mut buf = Vec::with_capacity((temp.len() + 1) * 2);
    for b in temp.bytes() {
        buf.extend_from_slice(&(b as u16).to_le_bytes());
    }
    buf.extend_from_slice(&[0, 0]);
    image.root_name_buf = buf;
}

/// CDatabase.
pub struct Database {
    dir_start_offset: usize,
    pub data_streams: Vec<StreamInfo>,
    pub meta_streams: Vec<StreamInfo>,
    pub solids: Vec<Solid>,
    pub items: Vec<Item>,
    pub reparse_items: Vec<Vec<u8>>,
    pub item_to_reparse: Vec<i32>,
    pub images: Vec<Image>,
    is_old_version9: bool,
    pub is_old_version: bool,
    pub there_are_deleted_streams: bool,
    pub there_are_alt_streams: bool,
    pub ref_count_error: bool,
    pub headers_error: bool,
    pub sorted_items: Vec<u32>,
    pub index_of_user_image: i32,
    pub num_excluded_items: usize,
    pub excluded_item: i32,
    pub virtual_roots: Vec<u32>,
    pub phy_size: u64,
    pub mem_usage: u64,
    pub mem_usage_limit: u64,
    use_map: Vec<u8>,
}

impl Default for Database {
    fn default() -> Self {
        Database {
            dir_start_offset: 0,
            data_streams: Vec::new(),
            meta_streams: Vec::new(),
            solids: Vec::new(),
            items: Vec::new(),
            reparse_items: Vec::new(),
            item_to_reparse: Vec::new(),
            images: Vec::new(),
            is_old_version9: false,
            is_old_version: false,
            there_are_deleted_streams: false,
            there_are_alt_streams: false,
            ref_count_error: false,
            headers_error: false,
            sorted_items: Vec::new(),
            index_of_user_image: -1,
            num_excluded_items: 0,
            excluded_item: -1,
            virtual_roots: Vec::new(),
            phy_size: 0,
            mem_usage: 0,
            mem_usage_limit: u64::MAX,
            use_map: Vec::new(),
        }
    }
}

impl Database {
    pub fn db_ref(&self) -> DbRef<'_> {
        DbRef { solids: &self.solids, data_streams: &self.data_streams }
    }

    pub fn get_start_image_index(&self) -> u32 {
        if self.is_old_version9 { 0 } else { 1 }
    }
    fn get_dir_align_mask(&self) -> usize {
        if self.is_old_version9 { 3 } else { 7 }
    }
    fn get_dir_align_num_shifts(&self) -> u32 {
        if self.is_old_version9 { 2 } else { 3 }
    }

    pub fn get_name_offset(&self, item: &Item) -> usize {
        item.offset
            + if item.is_alt_stream {
                if self.is_old_version { 0x12 } else { 0x26 }
            } else if self.is_old_version {
                DIR_RECORD_SIZE_OLD
            } else {
                DIR_RECORD_SIZE
            }
    }

    fn update_mem_usage_add(&mut self, size: u64) -> Result<()> {
        self.mem_usage = self.mem_usage.wrapping_add(size);
        if self.mem_usage > self.mem_usage_limit {
            return Err(SzError::OutOfMemory);
        }
        Ok(())
    }

    pub fn update_mem_usage(&mut self, size: u64) -> Result<()> {
        if self.mem_usage_limit.wrapping_sub(self.mem_usage) < size {
            return Err(SzError::OutOfMemory);
        }
        self.mem_usage += size;
        Ok(())
    }

    pub fn there_is_error(&self) -> bool {
        self.ref_count_error || self.headers_error
    }

    pub fn get_num_user_items_in_image(&self, image_index: usize) -> usize {
        if self.index_of_user_image >= 0 && image_index != self.index_of_user_image as usize {
            return 0;
        }
        if image_index >= self.images.len() {
            return 0;
        }
        self.images[image_index].num_items - self.num_excluded_items
    }

    pub fn get_unpack_size_of_resource(&self, r: &Resource) -> u64 {
        get_unpack_size_of_resource(&self.solids, r)
    }

    pub fn get_pack_size_of_resource(&self, stream_index: usize) -> u64 {
        let r = &self.data_streams[stream_index].resource;
        if !r.is_solid_small() {
            return r.pack_size;
        }
        if r.solid_index >= 0 {
            let ss = &self.solids[r.solid_index as usize];
            if ss.first_small_stream == stream_index as i32 {
                return self.data_streams[ss.stream_index].resource.pack_size;
            }
        }
        0
    }

    pub fn get_unpack_size(&self) -> u64 {
        self.data_streams.iter().map(|s| s.resource.unpack_size).fold(0u64, |a, b| a.wrapping_add(b))
    }

    pub fn get_pack_size(&self) -> u64 {
        self.data_streams.iter().map(|s| s.resource.pack_size).fold(0u64, |a, b| a.wrapping_add(b))
    }

    pub fn clear(&mut self) {
        self.phy_size = 0;
        self.data_streams.clear();
        self.meta_streams.clear();
        self.solids.clear();
        self.items.clear();
        self.reparse_items.clear();
        self.item_to_reparse.clear();
        self.sorted_items.clear();
        self.images.clear();
        self.virtual_roots.clear();
        self.is_old_version = false;
        self.there_are_deleted_streams = false;
        self.there_are_alt_streams = false;
        self.ref_count_error = false;
        self.headers_error = false;
        self.mem_usage = 0;
    }

    /// GetShortName.
    pub fn get_short_name(&self, index: usize) -> Option<String> {
        let item = &self.items[index];
        let image = &self.images[item.image_index as usize];
        if image.need_exclude_item_from_path_parent_index(item.parent) {
            return None;
        }
        let mut pos = item.offset + if self.is_old_version { DIR_RECORD_SIZE_OLD } else { DIR_RECORD_SIZE };
        let len = get_u16(&image.meta, pos - 4) as usize;
        let file_name_len = get_u16(&image.meta, pos - 2) as usize;
        if file_name_len != 0 {
            pos += file_name_len + 2;
        }
        Some(utf16_to_string(&read_name(&image.meta, pos, len)))
    }

    /// GetItemName.
    pub fn get_item_name(&self, index: usize) -> String {
        let item = &self.items[index];
        let image = &self.images[item.image_index as usize];
        if image.need_exclude_item_from_path_parent_index(item.parent) {
            return image.root_name.clone();
        }
        let pos = self.get_name_offset(item);
        let len = get_u16(&image.meta, pos - 2) as usize;
        utf16_to_string(&read_name(&image.meta, pos, len))
    }

    /// Raw UTF-16 name (for kpidName raw prop): name bytes + terminating zero, or None.
    pub fn get_item_name_raw(&self, index: usize) -> Option<&[u8]> {
        let item = &self.items[index];
        let image = &self.images[item.image_index as usize];
        if image.num_empty_root_items == 0 || item.parent >= 0 {
            let pos = self.get_name_offset(item);
            let size = get_u16(&image.meta, pos - 2) as usize;
            if get_u16(&image.meta, pos + size) != 0 {
                return None;
            }
            return Some(&image.meta[pos..pos + size + 2]);
        }
        Some(&image.root_name_buf)
    }

    /// GetItemPath.
    pub fn get_item_path(&self, index1: usize, show_image_number: bool) -> String {
        let image = &self.images[self.items[index1].image_index as usize];
        let mut comps: Vec<(usize, bool)> = Vec::new(); // (item index, is_alt)
        let mut size: usize = 0;
        let mut new_level = 0usize;
        let mut need_colon = false;
        let mut index = index1 as i32;
        loop {
            let item = &self.items[index as usize];
            if item.dir_level > (1 << 12) {
                return LONG_PATH.to_string();
            }
            let cur = index as usize;
            index = item.parent;
            if !image.need_exclude_item_from_path_parent_index(index) {
                need_colon = item.is_alt_stream;
                let pos = self.get_name_offset(item);
                size += get_u16(&image.meta, pos - 2) as usize / 2;
                size += new_level;
                new_level = 1;
                if size >= 1 << 15 {
                    return LONG_PATH.to_string();
                }
                comps.push((cur, item.is_alt_stream));
            }
            if index < 0 {
                break;
            }
        }
        let mut s = String::with_capacity(size + 8);
        if show_image_number {
            s.push_str(&image.root_name);
            if new_level != 0 {
                s.push(if need_colon { ':' } else { '/' });
            }
        } else if need_colon {
            s.push(':');
        }
        for (k, &(ii, is_alt)) in comps.iter().rev().enumerate() {
            if k != 0 {
                s.push(if is_alt { ':' } else { '/' });
            }
            let item = &self.items[ii];
            let pos = self.get_name_offset(item);
            let len = get_u16(&image.meta, pos - 2) as usize;
            let units: Vec<u16> =
                read_name(&image.meta, pos, len).into_iter().map(|c| if c == b'/' as u16 { b'_' as u16 } else { c }).collect();
            s.push_str(&utf16_to_string(&units));
        }
        s
    }

    /// ParseDirItem.
    fn parse_dir_item(&mut self, dir: &mut [u8], mut pos: usize, parent: i32, dir_level: u32, cb: Option<&dyn OpenCallback>) -> HRes {
        let dir_size = dir.len();
        let align = self.get_dir_align_mask();
        if pos & align != 0 {
            return Ok(false);
        }
        let num_shifts = self.get_dir_align_num_shifts();
        let image_index = self.images.len() - 1;
        let mut num_items = 0u32;
        loop {
            if let Some(cb) = cb
                && self.items.len() & 0xFFFF == 0
            {
                cb.open_set_completed(Some(self.items.len() as u64), None)?;
            }
            if pos < self.dir_start_offset || pos > dir_size || dir_size - pos < 8 {
                return Ok(false);
            }
            let rem = dir_size - pos;
            let len64 = get_u64(dir, pos);
            if (rem as u64) < len64 {
                return Ok(false);
            }
            let len = len64 as usize;
            if len & align != 0 {
                return Ok(false);
            }
            macro_rules! check_used_map {
                ($p:expr, $num_bytes:expr) => {{
                    let num_checks = ($num_bytes) >> num_shifts;
                    let start = ($p) >> num_shifts;
                    for u in &mut self.use_map[start..start + num_checks] {
                        if *u != 0 {
                            return Ok(false);
                        }
                        *u = 1;
                    }
                }};
            }
            check_used_map!(pos, if len < 8 { 8 } else { len });
            if len == 0 {
                return Ok(true);
            }
            let dir_record_size = if self.is_old_version { DIR_RECORD_SIZE_OLD } else { DIR_RECORD_SIZE };
            if len < dir_record_size {
                return Ok(false);
            }
            let mut item = Item::default();
            let attrib = get_u32(dir, pos + 8);
            {
                let secur_id = get_u32(dir, pos + 0xC).wrapping_add(1);
                if secur_id != 0 && secur_id as usize >= self.images[image_index].secur_offsets.len() {
                    self.headers_error = true;
                }
            }
            let mut subdir_offset = 0usize;
            item.is_dir = attrib & FILE_ATTRIBUTE_DIRECTORY != 0;
            item.is_dir_non_reparse = attrib & FILE_ATTRIBUTE_DIRECTORY != 0 && attrib & FILE_ATTRIBUTE_REPARSE_POINT == 0;
            if !self.is_old_version || item.is_dir_non_reparse {
                let subdir_offset64 = get_u64(dir, pos + DIR_RECORD_FIELD_OFFSET_OF_SUBDIR_OFFSET);
                if subdir_offset64 > dir_size as u64 {
                    return Ok(false);
                }
                subdir_offset = subdir_offset64 as usize;
                if !item.is_dir_non_reparse && subdir_offset != 0 {
                    self.headers_error = true;
                }
            }
            let p = pos + dir_record_size;
            let num_alt_streams = get_u16(dir, p - 6) as usize;
            let short_name_len = get_u16(dir, p - 4) as usize;
            let mut file_name_len = get_u16(dir, p - 2) as usize;
            if short_name_len & 1 != 0 || file_name_len & 1 != 0 {
                return Ok(false);
            }
            let file_name_len2 = if file_name_len == 0 { 0 } else { file_name_len + 2 };
            {
                let names_sum = file_name_len2 + if short_name_len == 0 { 0 } else { short_name_len + 2 };
                let mut end = dir_record_size + names_sum;
                if end > len {
                    return Ok(false);
                }
                let mut p2 = p + names_sum;
                while end & align != 0 {
                    if dir[p2] != 0 {
                        self.headers_error = true;
                    }
                    p2 += 1;
                    end += 1;
                }
            }
            if !check_name_and_fix_in_meta(dir, p, file_name_len) || (file_name_len == 0 && short_name_len != 0) {
                self.headers_error = true;
                set_u16(dir, p - 4, 0);
                file_name_len = get_u16(dir, p - 2) as usize;
            } else if short_name_len != 0 {
                let data = p + file_name_len2;
                let mut i = 0usize;
                loop {
                    if get_u16(dir, data + i) == 0 {
                        set_u16(dir, p - 4, i as u16);
                        self.headers_error = true;
                        break;
                    }
                    i += 2;
                    if i >= short_name_len {
                        if get_u16(dir, data + i) != 0 {
                            set_u16(dir, data + i, 0);
                            self.headers_error = true;
                        }
                        break;
                    }
                }
            }
            self.update_mem_usage_add(ITEM_STRUCT_SIZE * 5 / 4)?;
            item.offset = pos;
            item.parent = parent;
            item.dir_level = dir_level;
            item.image_index = image_index as i32;
            let prev_index = self.items.len();
            self.items.push(item);
            pos += len;

            for _ in 0..num_alt_streams {
                if dir_size < pos || dir_size - pos < 8 {
                    return Ok(false);
                }
                let rem2 = dir_size - pos;
                let p2 = pos;
                let len2_64 = get_u64(dir, p2);
                if (rem2 as u64) < len2_64 {
                    return Ok(false);
                }
                let len2 = len2_64 as usize;
                if len2 & align != 0 {
                    return Ok(false);
                }
                let extra_offset = if self.is_old_version { 0x12usize } else { 0x26 };
                if len2 < extra_offset {
                    return Ok(false);
                }
                check_used_map!(pos, len2);
                if !self.is_old_version && get_u64(dir, p2 + 8) != 0 {
                    self.headers_error = true;
                }
                let mut file_name_len111 = get_u16(dir, p2 + extra_offset - 2) as usize;
                if file_name_len111 & 1 != 0 {
                    return Ok(false);
                }
                if ((extra_offset + file_name_len111 + 2 + align) & !align) > len2 {
                    return Ok(false);
                }
                if !check_name_and_fix_in_meta(dir, p2 + extra_offset, file_name_len111) {
                    self.headers_error = true;
                }
                file_name_len111 = get_u16(dir, p2 + extra_offset - 2) as usize;
                let prev_meta = item.offset;
                if file_name_len111 == 0
                    && !item.is_dir_non_reparse
                    && (self.is_old_version || is_empty_sha(&dir[prev_meta + DIR_RECORD_FIELD_OFFSET_OF_HASH..]))
                {
                    if self.is_old_version {
                        dir.copy_within(
                            p2 + ALT_RECORD_FIELD_OFFSET_OF_FILE_ID..p2 + ALT_RECORD_FIELD_OFFSET_OF_FILE_ID + 8,
                            prev_meta + DIR_RECORD_FIELD_OFFSET_OF_FILE_ID,
                        );
                    } else if !is_empty_sha(&dir[p2 + ALT_RECORD_FIELD_OFFSET_OF_HASH..]) {
                        dir.copy_within(
                            p2 + ALT_RECORD_FIELD_OFFSET_OF_HASH..p2 + ALT_RECORD_FIELD_OFFSET_OF_HASH + HASH_SIZE,
                            prev_meta + DIR_RECORD_FIELD_OFFSET_OF_HASH,
                        );
                    }
                } else {
                    self.update_mem_usage_add(ITEM_STRUCT_SIZE * 5 / 4)?;
                    self.there_are_alt_streams = true;
                    let item2 = Item {
                        offset: pos,
                        is_alt_stream: true,
                        parent: prev_index as i32,
                        dir_level,
                        image_index: image_index as i32,
                        ..Default::default()
                    };
                    self.items.push(item2);
                }
                pos += len2;
            }

            if parent < 0
                && num_items == 0
                && item.is_dir
                && (!self.is_old_version || item.is_dir_non_reparse)
                && dir_size - pos >= 8
                && get_u64(dir, pos) == 0
            {
                if file_name_len == 0 {
                    self.images[image_index].num_empty_root_items = 1;
                }
                if dir_size - pos >= 16 {
                    let next_list_pos = pos + 8;
                    if subdir_offset == 0 || (next_list_pos < subdir_offset && get_u64(dir, pos + 8) != 0) {
                        set_u64(dir, item.offset + DIR_RECORD_FIELD_OFFSET_OF_SUBDIR_OFFSET, next_list_pos as u64);
                    }
                }
            }
            num_items += 1;
        }
    }

    /// ParseImageDirs.
    fn parse_image_dirs(&mut self, buf: &mut [u8], cb: Option<&dyn OpenCallback>) -> HRes {
        let dir_size = buf.len();
        if dir_size < 8 {
            return Ok(false);
        }
        let mut pos: usize;
        let p = &*buf;
        let image_index = self.images.len() - 1;
        if self.is_old_version {
            let num_entries = get_u32(p, 4);
            if num_entries >= (1 << 28) || num_entries as usize > (dir_size >> 3) {
                return Ok(false);
            }
            let mut sum: u32 = 8;
            if num_entries != 0 {
                sum = num_entries * 8;
            }
            let so = &mut self.images[image_index].secur_offsets;
            so.clear();
            so.reserve(num_entries as usize + 1);
            so.push(sum);
            for i in 0..num_entries as usize {
                let pp = i * 8;
                let len = get_u32(p, pp);
                if i != 0 && get_u32(p, pp + 4) != 0 {
                    return Ok(false);
                }
                if len as usize > dir_size - sum as usize {
                    return Ok(false);
                }
                sum = sum.wrapping_add(len);
                if sum < len {
                    return Ok(false);
                }
                so.push(sum);
            }
            pos = sum as usize;
            let align = self.get_dir_align_mask();
            pos = (pos + align) & !align;
        } else {
            let total_len = get_u32(p, 0);
            pos = 8;
            if total_len != 0 {
                if total_len < 8 {
                    return Ok(false);
                }
                let mut num_entries = get_u32(p, 4);
                if total_len as usize > dir_size || num_entries > ((total_len - 8) >> 3) {
                    return Ok(false);
                }
                let mut sum: u32 = pos as u32 + num_entries * 8;
                num_entries += 1;
                let so = &mut self.images[image_index].secur_offsets;
                so.clear();
                so.reserve(num_entries as usize);
                loop {
                    so.push(sum);
                    num_entries -= 1;
                    if num_entries == 0 {
                        break;
                    }
                    let len = get_u64(p, pos);
                    pos += 8;
                    if len > (total_len - sum) as u64 {
                        return Ok(false);
                    }
                    sum += len as u32;
                }
                pos = sum as usize;
                pos = (pos + 7) & !7;
                if pos != ((total_len as usize + 7) & !7) {
                    return Ok(false);
                }
            }
        }
        if pos > dir_size {
            return Ok(false);
        }
        self.dir_start_offset = pos;
        self.images[image_index].start_item = self.items.len();
        {
            self.mem_usage = self.mem_usage.wrapping_sub(self.use_map.len() as u64);
            let use_map_size = (dir_size + self.get_dir_align_mask()) >> self.get_dir_align_num_shifts();
            self.update_mem_usage_add(use_map_size as u64)?;
            self.use_map = vec![0u8; use_map_size];
        }
        rinok!(self.parse_dir_item(buf, pos, -1, 0, cb));
        {
            let mut i = self.images[image_index].start_item;
            while i < self.items.len() {
                let item = self.items[i];
                if item.is_dir && (item.is_dir_non_reparse || !self.is_old_version) {
                    let offset = get_u64(buf, item.offset + DIR_RECORD_FIELD_OFFSET_OF_SUBDIR_OFFSET);
                    if offset != 0 {
                        rinok!(self.parse_dir_item(buf, offset as usize, i as i32, item.dir_level + 1, cb));
                    }
                }
                i += 1;
            }
        }
        let start_item = self.images[image_index].start_item;
        self.images[image_index].num_items = self.items.len() - start_item;
        if dir_size & self.get_dir_align_mask() != 0 {
            self.headers_error = true;
        } else {
            let start = self.dir_start_offset >> self.get_dir_align_num_shifts();
            if self.use_map[start.min(self.use_map.len())..].contains(&0) {
                self.headers_error = true;
            }
        }
        self.mem_usage = self.mem_usage.wrapping_sub(self.use_map.len() as u64);
        self.use_map = Vec::new();
        Ok(true)
    }

    /// OpenXml.
    pub fn open_xml(&mut self, stream: &dyn InStream, h: &Header) -> Result<(bool, Vec<u8>)> {
        if h.xml_resource.unpack_size >= 1u64 << 26 {
            return Err(SzError::OutOfMemory);
        }
        self.update_mem_usage(h.xml_resource.unpack_size * 4)?;
        let mut unpacker = Unpacker::new();
        unpacker.mem_usage = self.mem_usage;
        unpacker.mem_usage_limit = self.mem_usage_limit;
        let (res, xml, _) = unpacker.unpack_data(stream, &h.xml_resource, h, Some(self.db_ref()), false)?;
        Ok((res, xml))
    }

    /// CDatabase::Open (one volume).
    pub fn open(&mut self, stream: &dyn InStream, h: &Header, num_items_reserve: usize, cb: Option<&dyn OpenCallback>) -> HRes {
        self.is_old_version = h.is_old_version();
        self.is_old_version9 = h.version == 0x10900;
        let mut unpacker = Unpacker::new();
        unpacker.mem_usage = self.mem_usage;
        unpacker.mem_usage_limit = self.mem_usage_limit;
        {
            self.update_mem_usage(h.offset_resource.unpack_size)?;
            let (res, offset_buf, _) = unpacker.unpack_data(stream, &h.offset_resource, h, None, false)?;
            if !res {
                return Ok(false);
            }
            let stream_info_size = if h.is_old_version() { STREAM_INFO_SIZE + 2 } else { STREAM_INFO_SIZE };
            let num_items = offset_buf.len() / stream_info_size;
            if num_items * stream_info_size != offset_buf.len() {
                return Ok(false);
            }
            self.data_streams.reserve(num_items);
            let mut keep_solid = false;
            let mut hres = true;
            let mut p = 0usize;
            while p < offset_buf.len() {
                let mut s = StreamInfo::default();
                s.resource.parse(&offset_buf[p..]);
                if h.is_old_version() {
                    s.part_number = 1;
                    s.id = get_u32(&offset_buf, p + 24);
                    p += STREAM_INFO_SIZE + 2;
                } else {
                    s.part_number = get_u16(&offset_buf, p + 24);
                    p += STREAM_INFO_SIZE;
                }
                s.ref_count = get_u32(&offset_buf, p - HASH_SIZE - 4);
                s.hash.copy_from_slice(&offset_buf[p - HASH_SIZE..p]);
                if s.resource.are_unknown_flags() {
                    self.headers_error = true;
                }
                if s.part_number != h.part_number {
                    continue;
                }
                if s.resource.is_solid() {
                    s.resource.keep_solid = keep_solid;
                    keep_solid = true;
                } else {
                    s.resource.keep_solid = false;
                    keep_solid = false;
                }
                self.update_mem_usage_add(std::mem::size_of::<StreamInfo>() as u64)?;
                if !s.resource.is_metadata() {
                    self.data_streams.push(s);
                    continue;
                }
                if s.resource.is_solid() {
                    hres = false;
                    self.headers_error = true;
                    continue;
                }
                if s.ref_count == 0 {
                    continue;
                }
                if s.ref_count > 1 {
                    hres = false;
                    self.headers_error = true;
                    continue;
                }
                if s.part_number == 1 {
                    if s.resource.unpack_size >= 1u64 << 48 {
                        return Err(SzError::OutOfMemory);
                    }
                    self.update_mem_usage(s.resource.unpack_size)?;
                    self.meta_streams.push(s);
                } else {
                    self.headers_error = true;
                    continue;
                }
            }
            if !hres {
                return Ok(false);
            }
        }
        self.mem_usage = self.mem_usage.wrapping_sub(h.offset_resource.unpack_size);

        let mut need_boot_metadata = !h.metadata_resource.is_empty();
        if h.part_number == 1 {
            let mut num_non_deleted_images = 0u32;
            if h.is_new_version() && self.meta_streams.len() != h.num_images as usize {
                self.headers_error = true;
            }
            for i in 0..self.meta_streams.len() {
                let si = self.meta_streams[i].clone();
                if si.part_number != h.part_number {
                    continue;
                }
                si.resource.update_phy_size(&mut self.phy_size);
                let user_image = self.images.len() as u32 + self.get_start_image_index();
                let mut image = Image::default();
                set_root_names(&mut image, user_image);
                self.images.push(image);
                let (res, mut metadata, hash) = unpacker.unpack_data(stream, &si.resource, h, Some(self.db_ref()), true)?;
                if !res {
                    return Ok(false);
                }
                let hash = hash.unwrap_or([0; HASH_SIZE]);
                if compare_hashes(&hash, &si.hash) != Ordering::Equal && !(h.is_old_version() && si.is_empty_hash()) {
                    return Ok(false);
                }
                self.images.last_mut().unwrap().num_empty_root_items = 0;
                if self.items.is_empty() {
                    self.items.reserve(num_items_reserve);
                }
                let r = self.parse_image_dirs(&mut metadata, cb);
                self.images.last_mut().unwrap().meta = metadata;
                rinok!(r);
                if need_boot_metadata {
                    let same_res = h.metadata_resource.offset == si.resource.offset;
                    if same_res {
                        if h.metadata_resource.unpack_size != si.resource.unpack_size
                            || h.metadata_resource.pack_size != si.resource.pack_size
                            || h.metadata_resource.flags != si.resource.flags
                        {
                            return Ok(false);
                        }
                        need_boot_metadata = false;
                    }
                    if h.is_new_version() && si.ref_count == 1 {
                        num_non_deleted_images += 1;
                        let is_boot_index = h.boot_index == num_non_deleted_images;
                        if same_res != is_boot_index {
                            return Ok(false);
                        }
                    }
                }
            }
        }
        Ok(!need_boot_metadata)
    }

    /// ItemHasStream.
    pub fn item_has_stream(&self, item: &Item) -> bool {
        if item.image_index < 0 {
            return true;
        }
        let meta = &self.images[item.image_index as usize].meta;
        let mut off = item.offset;
        if self.is_old_version {
            if item.is_dir_non_reparse {
                return false;
            }
            off += if item.is_alt_stream { ALT_RECORD_FIELD_OFFSET_OF_FILE_ID } else { DIR_RECORD_FIELD_OFFSET_OF_FILE_ID };
            return get_u32(meta, off) != 0;
        }
        off += item.get_hash_field_offset();
        !is_empty_sha(&meta[off..])
    }

    /// FillAndCheck.
    pub fn fill_and_check(&mut self, volumes: &[Volume]) -> HRes {
        let mut sorted_by_hash: Vec<u32> = Vec::with_capacity(self.data_streams.len());
        {
            let mut iii = 0usize;
            while iii < self.data_streams.len() {
                if !self.data_streams[iii].resource.is_solid() {
                    sorted_by_hash.push(iii as u32);
                    iii += 1;
                    continue;
                }
                let mut solid_run_offset = 0u64;
                let num_solids_start = self.solids.len();
                let mut k = iii;
                while k < self.data_streams.len() {
                    let si = self.data_streams[k].clone();
                    let r = si.resource;
                    if !r.is_solid() {
                        break;
                    }
                    if !r.keep_solid && k != iii {
                        break;
                    }
                    if r.flags != resource_flags::SOLID {
                        return Ok(false);
                    }
                    if !r.is_solid_big() {
                        k += 1;
                        continue;
                    }
                    if !si.is_empty_hash() || si.ref_count != 1 {
                        return Ok(false);
                    }
                    self.data_streams[k].resource.solid_index = self.solids.len() as i32;
                    let mut ss = Solid { stream_index: k, solid_offset: solid_run_offset, ..Default::default() };
                    {
                        const SOLID_HEADER_SIZE: usize = 8 + 4 + 4;
                        let mut header = [0u8; SOLID_HEADER_SIZE];
                        if si.part_number as usize >= volumes.len() {
                            return Ok(false);
                        }
                        let Some(stream) = volumes[si.part_number as usize].stream.as_ref() else {
                            return Ok(false);
                        };
                        rinok!(read_exact_at(stream.as_ref(), r.offset, &mut header));
                        ss.unpack_size = get_u64(&header, 0);
                        if ss.unpack_size >= 1u64 << 63 {
                            return Ok(false);
                        }
                        solid_run_offset = solid_run_offset.wrapping_add(ss.unpack_size);
                        if solid_run_offset < ss.unpack_size {
                            return Ok(false);
                        }
                        let solid_chunk_size = get_u32(&header, 8);
                        if !get_log_val_min_dest(solid_chunk_size, 12, &mut ss.chunk_size_bits) {
                            return Ok(false);
                        }
                        ss.method = get_u32(&header, 12) as i32;
                        let num_chunks64 = (ss.unpack_size + ((1u64 << ss.chunk_size_bits) - 1)) >> ss.chunk_size_bits;
                        let sizes_buf_size64 = 4 * num_chunks64;
                        let mut offset = SOLID_HEADER_SIZE as u64 + sizes_buf_size64;
                        if offset > r.pack_size {
                            return Ok(false);
                        }
                        let sizes_buf_size = usize::try_from(sizes_buf_size64).map_err(|_| SzError::OutOfMemory)?;
                        self.update_mem_usage_add(num_chunks64 * 8 + std::mem::size_of::<Solid>() as u64 / 4 * 5 + 32)?;
                        let mut pack_sizes = vec![0u8; sizes_buf_size];
                        rinok!(read_exact_at(stream.as_ref(), r.offset + SOLID_HEADER_SIZE as u64, &mut pack_sizes));
                        let num_items = num_chunks64 as usize + 1;
                        ss.chunks = Vec::with_capacity(num_items);
                        for j in 0..num_items {
                            ss.chunks.push(offset);
                            if j + 1 == num_items {
                                break;
                            }
                            let pack_size = get_u32(&pack_sizes, j * 4) as u64;
                            offset = offset.wrapping_add(pack_size);
                            if offset < pack_size {
                                return Ok(false);
                            }
                        }
                        if offset != r.pack_size {
                            return Ok(false);
                        }
                    }
                    self.solids.push(ss);
                    k += 1;
                }
                while iii < k {
                    let r = self.data_streams[iii].resource;
                    if !r.is_solid_small() {
                        iii += 1;
                        continue;
                    }
                    if self.data_streams[iii].is_empty_hash() {
                        return Ok(false);
                    }
                    let mut left = num_solids_start;
                    let mut right = self.solids.len();
                    loop {
                        if left == right {
                            return Ok(false);
                        }
                        let mid = (left + right) / 2;
                        let ss = &mut self.solids[mid];
                        if r.offset < ss.solid_offset {
                            right = mid;
                            continue;
                        }
                        if r.offset - ss.solid_offset < ss.unpack_size {
                            self.data_streams[iii].resource.solid_index = mid as i32;
                            if ss.first_small_stream < 0 {
                                ss.first_small_stream = iii as i32;
                            }
                            break;
                        }
                        left = mid + 1;
                    }
                    sorted_by_hash.push(iii as u32);
                    iii += 1;
                }
            }
        }

        if self.solids.is_empty() {
            if sorted_by_hash.len() != self.data_streams.len() {
                return Err(e_fail());
            }
            {
                let ds = &self.data_streams;
                let mut i = 1;
                while i < ds.len() {
                    let s0 = &ds[i - 1];
                    let s1 = &ds[i];
                    if s0.part_number < s1.part_number {
                        i += 1;
                        continue;
                    }
                    if s0.part_number > s1.part_number {
                        break;
                    }
                    if s0.resource.offset < s1.resource.offset {
                        i += 1;
                        continue;
                    }
                    if s0.resource.offset > s1.resource.offset {
                        break;
                    }
                    if s0.resource.pack_size > s1.resource.pack_size {
                        break;
                    }
                    i += 1;
                }
                if i < ds.len() {
                    self.data_streams.sort_by(|a, b| {
                        a.part_number
                            .cmp(&b.part_number)
                            .then(a.resource.offset.cmp(&b.resource.offset))
                            .then(a.resource.pack_size.cmp(&b.resource.pack_size))
                    });
                }
            }
            for i in 1..self.data_streams.len() {
                let s0 = &self.data_streams[i - 1];
                let s1 = &self.data_streams[i];
                if s0.part_number == s1.part_number && s0.resource.get_end_limit() > s1.resource.offset {
                    return Ok(false);
                }
            }
        }

        {
            let streams = &self.data_streams;
            if self.is_old_version {
                sorted_by_hash.sort_by(|a, b| streams[*a as usize].id.cmp(&streams[*b as usize].id));
                for i in 1..sorted_by_hash.len() {
                    if streams[sorted_by_hash[i - 1] as usize].id >= streams[sorted_by_hash[i] as usize].id {
                        return Ok(false);
                    }
                }
            } else {
                sorted_by_hash.sort_by(|a, b| compare_hashes(&streams[*a as usize].hash, &streams[*b as usize].hash));
                if !sorted_by_hash.is_empty() {
                    if streams[sorted_by_hash[0] as usize].is_empty_hash() {
                        self.headers_error = true;
                    }
                    for i in 1..sorted_by_hash.len() {
                        if compare_hashes(&streams[sorted_by_hash[i - 1] as usize].hash, &streams[sorted_by_hash[i] as usize].hash)
                            != Ordering::Less
                        {
                            return Ok(false);
                        }
                    }
                }
            }
        }

        {
            let streams = &self.data_streams;
            for item in self.items.iter_mut() {
                item.stream_index = -1;
                let meta = &self.images[item.image_index as usize].meta;
                let off = item.offset;
                if self.is_old_version {
                    if !item.is_dir_non_reparse {
                        let o =
                            off + if item.is_alt_stream { ALT_RECORD_FIELD_OFFSET_OF_FILE_ID } else { DIR_RECORD_FIELD_OFFSET_OF_FILE_ID };
                        let id = get_u32(meta, o);
                        if id != 0 {
                            item.stream_index = sorted_by_hash
                                .binary_search_by(|&si| streams[si as usize].id.cmp(&id))
                                .map(|k| sorted_by_hash[k] as i32)
                                .unwrap_or(-1);
                        }
                    }
                } else {
                    let h = &meta[off + item.get_hash_field_offset()..][..HASH_SIZE];
                    if !is_empty_sha(h) {
                        item.stream_index = sorted_by_hash
                            .binary_search_by(|&si| compare_hashes(&streams[si as usize].hash, h))
                            .map(|k| sorted_by_hash[k] as i32)
                            .unwrap_or(-1);
                    }
                }
            }
        }

        {
            let mut ref_counts = vec![0u32; self.data_streams.len()];
            for item in &self.items {
                if item.stream_index >= 0 {
                    ref_counts[item.stream_index as usize] += 1;
                }
            }
            for (i, &rc) in ref_counts.iter().enumerate() {
                let s = &self.data_streams[i];
                if s.ref_count != rc && !s.resource.is_solid_big() {
                    self.ref_count_error = true;
                }
                if rc == 0 {
                    let r = &s.resource;
                    if !r.is_solid_big() || self.solids[r.solid_index as usize].first_small_stream < 0 {
                        self.items.push(Item { offset: 0, stream_index: i as i32, image_index: -1, ..Default::default() });
                        self.there_are_deleted_streams = true;
                    }
                }
            }
        }
        Ok(true)
    }

    /// GenerateSortedItems.
    pub fn generate_sorted_items(&mut self, image_index: i32, mut show_image_number: bool) {
        self.sorted_items.clear();
        self.virtual_roots.clear();
        self.index_of_user_image = image_index;
        self.num_excluded_items = 0;
        self.excluded_item = -1;
        let mut start_item = 0usize;
        let mut end_item = 0usize;
        if image_index < 0 {
            end_item = self.items.len();
            if self.images.len() == 1 {
                self.index_of_user_image = 0;
                if !show_image_number {
                    self.num_excluded_items = self.images[0].num_empty_root_items;
                }
            } else {
                show_image_number = true;
            }
        } else if (image_index as usize) < self.images.len() {
            let image = &self.images[image_index as usize];
            start_item = image.start_item;
            end_item = start_item + image.num_items;
            if !show_image_number {
                self.num_excluded_items = image.num_empty_root_items;
            }
        }
        if self.num_excluded_items != 0 {
            self.excluded_item = start_item as i32;
            start_item += self.num_excluded_items;
        }
        let items = &self.items;
        let mut sorted: Vec<u32> = (start_item as u32..end_item as u32).collect();
        sorted.sort_by(|a, b| {
            let i1 = &items[*a as usize];
            let i2 = &items[*b as usize];
            if i1.is_dir != i2.is_dir {
                return if i1.is_dir { Ordering::Less } else { Ordering::Greater };
            }
            if i1.is_dir_non_reparse != i2.is_dir_non_reparse {
                return if i1.is_dir_non_reparse { Ordering::Less } else { Ordering::Greater };
            }
            if i1.is_alt_stream != i2.is_alt_stream {
                return if i1.is_alt_stream { Ordering::Greater } else { Ordering::Less };
            }
            i1.stream_index.cmp(&i2.stream_index).then(i1.image_index.cmp(&i2.image_index)).then(i1.offset.cmp(&i2.offset))
        });
        for (i, &s) in sorted.iter().enumerate() {
            self.items[s as usize].index_in_sorted = i as i32;
        }
        self.sorted_items = sorted;
        if show_image_number {
            for i in 0..self.images.len() {
                if self.images[i].num_empty_root_items == 0 {
                    self.images[i].virtual_root_index = self.virtual_roots.len() as i32;
                    self.virtual_roots.push(i as u32);
                }
            }
        }
    }

    /// Check_PartNumber_in_Items.
    pub fn check_part_number_in_items(&self, num_volumes: usize) -> bool {
        for &ii in &self.sorted_items {
            let item = &self.items[ii as usize];
            if item.stream_index < 0 {
                continue;
            }
            if self.data_streams[item.stream_index as usize].part_number as usize >= num_volumes {
                return false;
            }
        }
        true
    }

    /// ExtractReparseStreams.
    pub fn extract_reparse_streams(&mut self, volumes: &[Volume], cb: Option<&dyn OpenCallback>) -> Result<()> {
        self.item_to_reparse.clear();
        self.reparse_items.clear();
        if self.is_old_version {
            return Ok(());
        }
        let mut stream_to_reparse: Vec<i32> = Vec::new();
        let mut unpacker = Unpacker::new();
        unpacker.mem_usage = self.mem_usage;
        unpacker.mem_usage_limit = self.mem_usage_limit;
        let mut total_packed_prev = 0u64;
        for index_in_sorted in 0..self.sorted_items.len() {
            let item_index = self.sorted_items[index_in_sorted] as usize;
            let item = self.items[item_index];
            if !item.has_metadata() || item.is_alt_stream {
                continue;
            }
            let meta = &self.images[item.image_index as usize].meta;
            let attrib = get_u32(meta, item.offset + 8);
            if attrib & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
                continue;
            }
            if item.stream_index < 0 {
                continue;
            }
            let si = self.data_streams[item.stream_index as usize].clone();
            if si.resource.unpack_size >= 1 << 16 {
                continue;
            }
            if stream_to_reparse.len() != self.data_streams.len() {
                stream_to_reparse = vec![-1; self.data_streams.len()];
            }
            if self.item_to_reparse.len() != self.items.len() {
                self.item_to_reparse = vec![-1; self.items.len()];
            }
            let tag = get_u32(meta, item.offset + 0x58);
            let reparse_index = stream_to_reparse[item.stream_index as usize];
            if let Some(cb) = cb
                && unpacker.total_packed - total_packed_prev >= 1 << 16
            {
                total_packed_prev = unpacker.total_packed;
                cb.open_set_completed(Some(self.items.len() as u64), Some(unpacker.total_packed))?;
            }

            let buf: Vec<u8> = if reparse_index >= 0 {
                let reparse = &self.reparse_items[reparse_index as usize];
                if tag == get_u32(reparse, 0) {
                    self.item_to_reparse[item_index] = reparse_index;
                    continue;
                }
                reparse.clone()
            } else {
                if si.part_number as usize >= volumes.len() {
                    continue;
                }
                let vol = &volumes[si.part_number as usize];
                let Some(stream) = vol.stream.as_ref() else { continue };
                let db = DbRef { solids: &self.solids, data_streams: &self.data_streams };
                let (res, b, digest) = unpacker.unpack_data(stream.as_ref(), &si.resource, &vol.header, Some(db), true)?;
                if !res {
                    continue;
                }
                if compare_hashes(&digest.unwrap_or([0; HASH_SIZE]), &si.hash) != Ordering::Equal {
                    continue;
                }
                b
            };
            let mut reparse = Vec::with_capacity(8 + buf.len());
            reparse.extend_from_slice(&tag.to_le_bytes());
            reparse.extend_from_slice(&(buf.len() as u32).to_le_bytes());
            reparse.extend_from_slice(&buf);
            self.reparse_items.push(reparse);
            self.item_to_reparse[item_index] = self.reparse_items.len() as i32 - 1;
            // NOTE: the original never stores into streamToReparse, so we don't either.
        }
        Ok(())
    }
}
