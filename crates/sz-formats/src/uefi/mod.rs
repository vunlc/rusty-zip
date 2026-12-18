//! Port of 7z2606-src/CPP/7zip/Archive/UefiHandler.cpp: UEFI capsules ("UEFIc") and firmware
//! volumes ("UEFIf"), with LZMA / EFI-Tiano (LZH) compressed sections, GUID-defined sections,
//! nested volumes and Intel ME flash descriptors.

use crate::elf::prop_utils::{
    add_space_if_not_empty, astring_to_string, flags_pairs_to_string, raw_le_guid_to_string, type_pair_to_string, type_to_string,
};
use std::sync::Arc;
use sz_core::error::error_flags;
use sz_core::registry::arc_flags;
use sz_core::stream::{MemInStream, SubInStream};
use sz_core::{ArcInfo, AskMode, ExtractCallback, InArchive, InStreamRef, OpResult, OpenCallback, PropId, PropValue, Result, SzError};
use sz_lzma::lzma_dec::{FinishMode, LzmaDec, LzmaStatus, SRes};

fn get16(p: &[u8]) -> u32 {
    u16::from_le_bytes([p[0], p[1]]) as u32
}
fn get32(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}
fn get64(p: &[u8]) -> u64 {
    u64::from_le_bytes(p[..8].try_into().unwrap())
}
fn get24(p: &[u8]) -> u32 {
    get32(p) & 0xFF_FFFF
}

const K_BUF_TOTAL_SIZE_MAX: usize = 1 << 29;
const K_NUM_FILES_MAX: usize = 1 << 18;
const K_LEVEL_MAX: u32 = 64;

const K_INTEL_ME_SIGNATURE: [u8; 20] =
    [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x5A, 0xA5, 0xF0, 0x0F];

fn is_intel_me(p: &[u8]) -> bool {
    p.len() >= K_INTEL_ME_SIGNATURE.len() && p[..K_INTEL_ME_SIGNATURE.len()] == K_INTEL_ME_SIGNATURE
}

const K_FV_HEADER_SIZE: u32 = 0x38;
const K_GUID_SIZE: usize = 16;

const CAPSULE_SIGNATURE: [u8; 16] = [0xBD, 0x86, 0x66, 0x3B, 0x76, 0x0D, 0x30, 0x40, 0xB7, 0x0E, 0xB5, 0x51, 0x9E, 0x2F, 0xC5, 0xA0];
const CAPSULE2_SIGNATURE: [u8; 16] = [0x8B, 0xA6, 0x3C, 0x4A, 0x23, 0x77, 0xFB, 0x48, 0x80, 0x3D, 0x57, 0x8C, 0xC1, 0xFE, 0xC4, 0x4D];
const CAPSULE_UEFI_SIGNATURE: [u8; 16] = [0xB9, 0x82, 0x91, 0x53, 0xB5, 0xAB, 0x91, 0x43, 0xB6, 0x9A, 0xE3, 0xA9, 0x43, 0xF7, 0x2F, 0xCC];

const K_FFS_GUID_OFFSET: usize = 16;

const FFS1_SIGNATURE: [u8; 16] = [0xD9, 0x54, 0x93, 0x7A, 0x68, 0x04, 0x4A, 0x44, 0x81, 0xCE, 0x0B, 0xF6, 0x17, 0xD8, 0x90, 0xDF];
const FFS2_SIGNATURE: [u8; 16] = [0x78, 0xE5, 0x8C, 0x8C, 0x3D, 0x8A, 0x1C, 0x4F, 0x99, 0x35, 0x89, 0x61, 0x85, 0xC3, 0x2D, 0xD3];
const MACFS_SIGNATURE: [u8; 16] = [0xAD, 0xEE, 0xAD, 0x04, 0xFF, 0x61, 0x31, 0x4D, 0xB6, 0xBA, 0x64, 0xF8, 0xBF, 0x90, 0x1F, 0x5A];

const GUIDS_FS: [[u8; 16]; 3] = [FFS1_SIGNATURE, FFS2_SIGNATURE, MACFS_SIGNATURE];

const K_FV_SIGNATURE: u32 = 0x4856_465F; // "_FVH"

const GUIDS: [[u8; 16]; 13] = [
    [0xB0, 0xCD, 0x1B, 0xFC, 0x31, 0x7D, 0xAA, 0x49, 0x93, 0x6A, 0xA4, 0x60, 0x0D, 0x9D, 0xD0, 0x83],
    [0x2E, 0x06, 0xA0, 0x1B, 0x79, 0xC7, 0x82, 0x45, 0x85, 0x66, 0x33, 0x6A, 0xE8, 0xF7, 0x8F, 0x09],
    [0x25, 0x4E, 0x37, 0x7E, 0x01, 0x8E, 0xEE, 0x4F, 0x87, 0xf2, 0x39, 0x0C, 0x23, 0xC6, 0x06, 0xCD],
    [0x97, 0xE5, 0x1B, 0x16, 0xC5, 0xE9, 0xDB, 0x49, 0xAE, 0x50, 0xC4, 0x62, 0xAB, 0x54, 0xEE, 0xDA],
    [0xDB, 0x7F, 0xAD, 0x77, 0x2A, 0xDF, 0x02, 0x43, 0x88, 0x98, 0xC7, 0x2E, 0x4C, 0xDB, 0xD0, 0xF4],
    [0xAB, 0x71, 0xCF, 0xF5, 0x4B, 0xB0, 0x7E, 0x4B, 0x98, 0x8A, 0xD8, 0xA0, 0xD4, 0x98, 0xE6, 0x92],
    [0x91, 0x45, 0x53, 0x7A, 0xCE, 0x37, 0x81, 0x48, 0xB3, 0xC9, 0x71, 0x38, 0x14, 0xF4, 0x5D, 0x6B],
    [0x84, 0xE6, 0x7A, 0x36, 0x5D, 0x33, 0x71, 0x46, 0xA1, 0x6D, 0x89, 0x9D, 0xBF, 0xEA, 0x6B, 0x88],
    [0x98, 0x07, 0x40, 0x24, 0x07, 0x38, 0x42, 0x4A, 0xB4, 0x13, 0xA1, 0xEC, 0xEE, 0x20, 0x5D, 0xD8],
    [0xEE, 0xA2, 0x3F, 0x28, 0x2C, 0x53, 0x4D, 0x48, 0x93, 0x83, 0x9F, 0x93, 0xB3, 0x6F, 0x0B, 0x7E],
    [0x9B, 0xD5, 0xB8, 0x98, 0xBA, 0xE8, 0xEE, 0x48, 0x98, 0xDD, 0xC2, 0x95, 0x39, 0x2F, 0x1E, 0xDB],
    [0x09, 0x6D, 0xE3, 0xC3, 0x94, 0x82, 0x97, 0x4B, 0xA8, 0x57, 0xD5, 0x28, 0x8F, 0xE3, 0x3E, 0x28],
    [0x18, 0x88, 0x53, 0x4A, 0xE0, 0x5A, 0xB2, 0x4E, 0xB2, 0xEB, 0x48, 0x8B, 0x23, 0x65, 0x70, 0x22],
];

const K_GUID_LZMA_COMPRESSED: [u8; 16] = [0x98, 0x58, 0x4E, 0xEE, 0x14, 0x39, 0x59, 0x42, 0x9D, 0x6E, 0xDC, 0x7B, 0xD7, 0x94, 0x03, 0xCF];

const GUID_NAMES: [&str; 13] = [
    "CRC",
    "VolumeTopFile",
    "ACPI",
    "ACPI2",
    "Main",
    "Intel32",
    "Intel64",
    "Intel32c",
    "Intel64c",
    "MacVolume",
    "MacUpdate.txt",
    "MacName",
    "Insyde",
];

const K_GUID_INDEX_CRC: usize = 0;

/// g_Sigs: (ext, signature).
const SIGS: &[(&str, &[u8])] = &[
    ("bmp", b"BM"),
    ("riff", b"RIFF"),
    ("pe", b"MZ"),
    ("gif", b"GIF89a"),
    ("png", &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]),
    ("jpg", &[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46]),
    ("rom", &[0x55, 0xAA]),
];

fn find_ext(p: &[u8]) -> Option<&'static str> {
    let size = p.len();
    let i = SIGS.iter().position(|(_, sig)| size >= sig.len() && &p[..sig.len()] == *sig)?;
    match i {
        0 => {
            if get32(&p[2..]) as usize > size || get32(&p[0xA..]) as usize > size {
                return None;
            }
        }
        1 => {
            if get32(&p[8..]) == 0x4556_4157 || get32(&p[0xC..]) == 0x2074_6D66 {
                return Some("wav");
            }
        }
        2 => {
            if size < 512 {
                return None;
            }
            let pe_offset = get32(&p[0x3C..]);
            if pe_offset >= 0x1000 || pe_offset as usize + 512 > size || pe_offset & 7 != 0 {
                return None;
            }
            if get32(&p[pe_offset as usize..]) != 0x0000_4550 {
                return None;
            }
        }
        _ => {}
    }
    Some(SIGS[i].0)
}

fn find_guid(p: &[u8]) -> Option<usize> {
    GUIDS.iter().position(|g| p[..K_GUID_SIZE] == g[..])
}

fn is_ffs(p: &[u8]) -> bool {
    if get32(&p[0x28..]) != K_FV_SIGNATURE {
        return false;
    }
    GUIDS_FS.iter().any(|g| p[K_FFS_GUID_OFFSET..K_FFS_GUID_OFFSET + 16] == g[..])
}

const FVB_ERASE_POLARITY: u32 = 1 << 11;

const FV_FILETYPE_RAW: u8 = 1;
const FV_FILETYPE_FFS_PAD: u8 = 0xF0;

const FILE_TYPES: &[&str] = &[
    "ALL",
    "RAW",
    "FREEFORM",
    "SECURITY_CORE",
    "PEI_CORE",
    "DXE_CORE",
    "PEIM",
    "DRIVER",
    "COMBINED_PEIM_DRIVER",
    "APPLICATION",
    "0xA",
    "VOLUME",
];

const FFS_ATTRIB_TAIL_PRESENT: u8 = 0x01;
const FFS_ATTRIB_CHECKSUM: u8 = 0x40;

const FFS_FILE_ATTRIBUTES: &[(u32, &str)] = &[(0, ""), (1, "RECOVERY"), (6, "")];

const FILE_DATA_VALID: u32 = 0x04;

const SECTION_COMPRESSION: u8 = 0x01;
const SECTION_GUID_DEFINED: u8 = 0x02;
const SECTION_DXE_DEPEX: u8 = 0x13;
const SECTION_VERSION: u8 = 0x14;
const SECTION_USER_INTERFACE: u8 = 0x15;
const SECTION_FIRMWARE_VOLUME_IMAGE: u8 = 0x17;
const SECTION_FREEFORM_SUBTYPE_GUID: u8 = 0x18;
const SECTION_RAW: u8 = 0x19;
const SECTION_PEI_DEPEX: u8 = 0x1B;

const GUIDED_SECTION_ATTRIBUTES: &[(u32, &str)] = &[(0, "PROCESSING_REQUIRED"), (1, "AUTH")];

const SECTION_TYPE: &[(u32, &str)] = &[
    (0x01, "COMPRESSION"),
    (0x02, "GUID"),
    (0x10, "efi"),
    (0x11, "PIC"),
    (0x12, "te"),
    (0x13, "DXE_DEPEX"),
    (0x14, "VERSION"),
    (0x15, "USER_INTERFACE"),
    (0x16, "COMPATIBILITY16"),
    (0x17, "VOLUME"),
    (0x18, "FREEFORM_SUBTYPE_GUID"),
    (0x19, "raw"),
    (0x1B, "PEI_DEPEX"),
];

const COMPRESSION_TYPE_NONE: u8 = 0;
const COMPRESSION_TYPE_LZH: u8 = 1;
const COMPRESSION_TYPE_LZMA: u8 = 2;

const METHODS: [&str; 3] = ["COPY", "LZH", "LZMA"];

fn add_guid(dest: &mut Vec<u8>, p: &[u8], full: bool) {
    let s = raw_le_guid_to_string(p);
    dest.extend_from_slice(if full { s.as_bytes() } else { &s.as_bytes()[..8] });
}

const EXPRESSION_COMMANDS: [&str; 10] = ["BEFORE", "AFTER", "PUSH", "AND", "OR", "NOT", "TRUE", "FALSE", "END", "SOR"];

fn parse_dependency_expression(p: &[u8]) -> Option<Vec<u8>> {
    let size = p.len();
    let mut res = Vec::new();
    let mut i = 0;
    while i < size {
        let command = p[i] as usize;
        i += 1;
        if command >= EXPRESSION_COMMANDS.len() {
            return None;
        }
        res.extend_from_slice(EXPRESSION_COMMANDS[command].as_bytes());
        if command < 3 {
            if i + K_GUID_SIZE > size {
                return None;
            }
            res.push(b' ');
            add_guid(&mut res, &p[i..], false);
            i += K_GUID_SIZE;
        }
        res.extend_from_slice(b"; ");
    }
    Some(res)
}

/// ParseUtf16zString + UnicodeStringToMultiByte (UTF-8 locale).
fn parse_utf16z_string2(p: &[u8]) -> Option<Vec<u8>> {
    let size = p.len();
    if size & 1 != 0 {
        return None;
    }
    let mut units = Vec::new();
    let mut i = 0;
    while i < size {
        let c = get16(&p[i..]) as u16;
        if c == 0 {
            break;
        }
        units.push(c);
        i += 2;
    }
    if i != size.wrapping_sub(2) {
        return None;
    }
    Some(String::from_utf16_lossy(&units).into_bytes())
}

/// AddSpaceAndString.
fn add_space_and_string(res: &mut Vec<u8>, s: &[u8]) {
    if !s.is_empty() {
        if !res.is_empty() {
            res.push(b' ');
        }
        res.extend_from_slice(s);
    }
}

const K_FILE_HEADER_SIZE: u32 = 24;

struct FfsFileHeader {
    check_header: u8,
    check_file: u8,
    attrib: u8,
    state: u8,
    guid_name: [u8; 16],
    type_: u8,
    size: u32,
}

impl FfsFileHeader {
    fn parse(p: &[u8]) -> Option<Self> {
        if p[..K_FILE_HEADER_SIZE as usize].iter().all(|&b| b == 0xFF) {
            return None;
        }
        Some(FfsFileHeader {
            guid_name: p[..16].try_into().unwrap(),
            check_header: p[0x10],
            check_file: p[0x11],
            type_: p[0x12],
            attrib: p[0x13],
            size: get24(&p[0x14..]),
            state: p[0x17],
        })
    }
    fn tail_reference(&self) -> u16 {
        self.check_header as u16 | ((self.check_file as u16) << 8)
    }
    fn is_there_tail(&self) -> bool {
        self.attrib & FFS_ATTRIB_TAIL_PRESENT != 0
    }
    fn is_there_file_checksum(&self) -> bool {
        self.attrib & FFS_ATTRIB_CHECKSUM != 0
    }
    fn tail_size(&self) -> u32 {
        if self.is_there_tail() { 2 } else { 0 }
    }
    fn data_size(&self) -> u32 {
        self.size.wrapping_sub(K_FILE_HEADER_SIZE).wrapping_sub(self.tail_size())
    }
    fn data_size2(&self, rem: u32) -> u32 {
        rem.wrapping_sub(K_FILE_HEADER_SIZE).wrapping_sub(self.tail_size())
    }

    /// `p` holds at least `size` bytes.
    fn check(&self, p: &[u8], size: u32) -> bool {
        if self.size > size {
            return false;
        }
        let tail_size = self.tail_size();
        if self.size < K_FILE_HEADER_SIZE + tail_size {
            return false;
        }
        {
            let mut sum: u32 = p[..K_FILE_HEADER_SIZE as usize].iter().map(|&b| b as u32).sum();
            sum = sum.wrapping_sub(p[0x17] as u32).wrapping_sub(p[0x11] as u32);
            if sum as u8 != 0 {
                return false;
            }
        }
        if self.is_there_file_checksum() {
            let check_size = (self.size - tail_size) as usize;
            let mut sum: u32 = 0;
            for &b in &p[..check_size] {
                sum = sum.wrapping_add(b as u32);
            }
            sum = sum.wrapping_sub(p[0x17] as u32);
            if sum as u8 != 0 {
                return false;
            }
        }
        if self.is_there_tail() && self.tail_reference() != !(get16(&p[self.size as usize - 2..]) as u16) {
            return false;
        }
        let polarity = 0;
        let mut i: i32 = 5;
        while i >= 0 {
            if ((self.state >> i) & 1) as i32 == polarity {
                if (1u32 << i) != FILE_DATA_VALID {
                    return false;
                }
                break;
            }
            i -= 1;
        }
        i >= 0
    }

    fn characts(&self) -> Vec<u8> {
        let mut s = Vec::new();
        if self.type_ == FV_FILETYPE_FFS_PAD {
            s.extend_from_slice(b"PAD");
        } else {
            s.extend_from_slice(type_to_string(FILE_TYPES, self.type_ as u32).as_bytes());
        }
        add_space_and_string(&mut s, flags_pairs_to_string(FFS_FILE_ATTRIBUTES, (self.attrib & 0xC7) as u32).as_bytes());
        s
    }
}

#[derive(Default, Clone)]
struct CapsuleHeader {
    header_size: u32,
    flags: u32,
    capsule_image_size: u32,
    sequence_number: u32,
    offset_to_split_information: u32,
    offset_to_capsule_body: u32,
    offset_to_oem_defined_header: u32,
    offset_to_author_information: u32,
    offset_to_revision_information: u32,
    offset_to_short_description: u32,
    offset_to_long_description: u32,
    offset_to_applicable_devices: u32,
}

impl CapsuleHeader {
    fn parse(&mut self, p: &[u8]) -> bool {
        *self = CapsuleHeader::default();
        self.header_size = get32(&p[0x10..]);
        self.flags = get32(&p[0x14..]);
        self.capsule_image_size = get32(&p[0x18..]);
        if self.header_size < 0x1C {
            return false;
        }
        if p[..16] == CAPSULE_SIGNATURE {
            if self.header_size != 80 {
                return false;
            }
            self.sequence_number = get32(&p[0x1C..]);
            self.offset_to_split_information = get32(&p[0x30..]);
            self.offset_to_capsule_body = get32(&p[0x34..]);
            self.offset_to_oem_defined_header = get32(&p[0x38..]);
            self.offset_to_author_information = get32(&p[0x3C..]);
            self.offset_to_revision_information = get32(&p[0x40..]);
            self.offset_to_short_description = get32(&p[0x44..]);
            self.offset_to_long_description = get32(&p[0x48..]);
            self.offset_to_applicable_devices = get32(&p[0x4C..]);
            true
        } else if p[..16] == CAPSULE2_SIGNATURE {
            self.offset_to_capsule_body = get16(&p[0x1C..]);
            self.offset_to_oem_defined_header = get16(&p[0x1E..]);
            true
        } else if p[..16] == CAPSULE_UEFI_SIGNATURE {
            self.offset_to_capsule_body = self.header_size;
            true
        } else {
            false
        }
    }
}

#[derive(Clone)]
struct Item {
    name: Vec<u8>,
    characts: Vec<u8>,
    parent: i32,
    method: i32,
    name_index: i32,
    num_childs: u32,
    is_dir: bool,
    skip: bool,
    there_are_sub_dirs: bool,
    there_is_unique_name: bool,
    keep_name: bool,
    buf_index: usize,
    offset: u32,
    size: u32,
}

impl Default for Item {
    fn default() -> Self {
        Item {
            name: Vec::new(),
            characts: Vec::new(),
            parent: -1,
            method: -1,
            name_index: -1,
            num_childs: 0,
            is_dir: false,
            skip: false,
            there_are_sub_dirs: false,
            there_is_unique_name: false,
            keep_name: true,
            buf_index: 0,
            offset: 0,
            size: 0,
        }
    }
}

impl Item {
    fn set_guid(&mut self, guid_name: &[u8], full: bool) {
        self.there_is_unique_name = true;
        match find_guid(guid_name) {
            Some(i) => self.name = GUID_NAMES[i].as_bytes().to_vec(),
            None => {
                self.name.clear();
                add_guid(&mut self.name, guid_name, full);
            }
        }
    }

    fn get_name(&self, num_childs_in_parent: i32) -> Vec<u8> {
        if num_childs_in_parent <= 1 || self.name_index < 0 {
            return self.name.clone();
        }
        let sz = (self.name_index as u32).to_string();
        let sz2 = (num_childs_in_parent as u32 - 1).to_string();
        let mut res = vec![b'0'; sz2.len().saturating_sub(sz.len())];
        res.extend_from_slice(sz.as_bytes());
        res.push(b'.');
        res.extend_from_slice(&self.name);
        res
    }
}

#[derive(Clone)]
struct Item2 {
    name: Vec<u8>,
    characts: Vec<u8>,
    main_index: usize,
    parent: i32,
}

const ITEM_PROPS: &[PropId] = &[PropId::Path, PropId::IsDir, PropId::Size, PropId::Method, PropId::Characts];
const ARC_PROPS: &[PropId] = &[PropId::Comment, PropId::Method, PropId::Characts];

/// Internal parse errors: `NotArc` = S_FALSE, `Other` = exceptions / hard errors.
type PResult<T> = std::result::Result<T, SzError>;

fn s_false<T>() -> PResult<T> {
    Err(SzError::NotArchive)
}

/// UEFI handler (NArchive::NUefi::CHandler); `capsule_mode` selects UEFIc vs UEFIf.
pub struct UefiHandler {
    items: Vec<Item>,
    items2: Vec<Item2>,
    bufs: Vec<Arc<[u8]>>,
    comment: String,
    methods_mask: u32,
    capsule_mode: bool,
    headers_error: bool,
    total_bufs_size: usize,
    h: CapsuleHeader,
    phy_size: u64,
}

impl UefiHandler {
    pub fn new(capsule_mode: bool) -> Self {
        UefiHandler {
            items: Vec::new(),
            items2: Vec::new(),
            bufs: Vec::new(),
            comment: String::new(),
            methods_mask: 0,
            capsule_mode,
            headers_error: false,
            total_bufs_size: 0,
            h: CapsuleHeader::default(),
            phy_size: 0,
        }
    }

    fn add_item(&mut self, item: Item) -> PResult<usize> {
        if self.items.len() >= K_NUM_FILES_MAX {
            return Err(SzError::OutOfMemory); // throw 2
        }
        self.items.push(item);
        Ok(self.items.len() - 1)
    }

    fn add_file_item_with_index(&mut self, mut item: Item) -> PResult<usize> {
        let mut name_index = self.items.len() as u32;
        if item.parent >= 0 {
            let p = &mut self.items[item.parent as usize];
            name_index = p.num_childs;
            p.num_childs += 1;
        }
        item.name_index = name_index as i32;
        self.add_item(item)
    }

    fn add_dir_item(&mut self, item: &mut Item) -> PResult<usize> {
        if item.parent >= 0 {
            self.items[item.parent as usize].there_are_sub_dirs = true;
        }
        item.is_dir = true;
        item.size = 0;
        self.add_item(item.clone())
    }

    fn check_buf(&mut self, size: usize) -> PResult<()> {
        if size > K_BUF_TOTAL_SIZE_MAX - self.total_bufs_size {
            return Err(SzError::OutOfMemory); // throw 1
        }
        self.total_bufs_size += size;
        Ok(())
    }

    fn push_buf(&mut self, buf: Vec<u8>) -> usize {
        self.bufs.push(Arc::from(buf));
        self.bufs.len() - 1
    }

    /// DecodeLzma: returns the new buffer index.
    fn decode_lzma(&mut self, data: &[u8]) -> PResult<usize> {
        if data.len() < 5 + 8 {
            return s_false();
        }
        let unpack_size = get64(&data[5..]);
        if unpack_size > 1 << 30 {
            return s_false();
        }
        self.check_buf(unpack_size as usize)?;
        let mut dec = LzmaDec::new();
        if dec.allocate_probs(&data[..5]).is_err() {
            // LzmaDecode fails (SZ_ERROR_UNSUPPORTED); the buffer was already added.
            self.push_buf(vec![0u8; unpack_size as usize]);
            return s_false();
        }
        dec.set_dic(vec![0u8; unpack_size as usize]);
        dec.init();
        let src = &data[13..];
        let r = dec.decode_to_dic(unpack_size as usize, src, FinishMode::End);
        let dest_len = dec.dic_pos;
        let buf = dec.take_dic();
        self.push_buf(buf);
        let mut res_ok = r.res == SRes::Ok;
        if res_ok && r.status == LzmaStatus::NeedsMoreInput {
            res_ok = false;
        }
        if !res_ok {
            return s_false();
        }
        if r.consumed != src.len()
            || dest_len as u64 != unpack_size
            || (r.status != LzmaStatus::FinishedWithMark && r.status != LzmaStatus::MaybeFinishedWithoutMark)
        {
            return s_false();
        }
        Ok(self.bufs.len() - 1)
    }

    /// EFI / Tiano LZH section: tries a 512 KiB (Tiano) and then a 16 KiB (EFI 1.1) window.
    fn decode_lzh(src_full: &[u8], uncompressed_size: u32) -> PResult<Vec<u8>> {
        let mut src = src_full;
        if src.len() < 8 {
            return s_false();
        }
        let mut pack_size = get32(src);
        let unpack_size = get32(&src[4..]);
        if uncompressed_size != unpack_size || src.len() as u32 - 8 != pack_size {
            return s_false();
        }
        if pack_size < 1 {
            return s_false();
        }
        pack_size -= 1;
        src = &src[8..];
        if src[pack_size as usize] != 0 {
            return s_false();
        }
        let input = &src[..pack_size as usize];
        let mut out: Vec<u8> = Vec::with_capacity(uncompressed_size as usize);
        let mut ok = false;
        for m in 0..2 {
            out.clear();
            let mut dec = sz_implode::LzhDecoder::new();
            dec.set_dict_size(if m == 0 { 1 << 19 } else { 1 << 14 });
            let mut inp: &[u8] = input;
            let mut w = BoundedVec { v: &mut out, limit: uncompressed_size as usize };
            if dec.code(&mut inp, &mut w, uncompressed_size, None).is_ok() {
                ok = true;
                break;
            }
        }
        if !ok {
            return s_false();
        }
        out.resize(uncompressed_size as usize, 0);
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn parse_sections(
        &mut self,
        buf_index: usize,
        pos_base: u32,
        size: u32,
        parent: i32,
        method: i32,
        level: u32,
        error: &mut bool,
    ) -> PResult<()> {
        *error = false;
        if level > K_LEVEL_MAX {
            return s_false();
        }
        let level = level + 1;
        let buf_data = self.bufs[buf_index].clone();
        let mut pos: u32 = 0;
        loop {
            if size == pos {
                return Ok(());
            }
            pos = (pos + 3) & !3u32;
            if pos > size {
                return s_false();
            }
            let rem = size - pos;
            if rem == 0 {
                return Ok(());
            }
            if rem < 4 {
                return s_false();
            }
            let p_start = (pos_base + pos) as usize;
            let p = &buf_data[p_start..];
            let sect_size = get24(p);
            let type_ = p[3];
            if sect_size > rem || sect_size < 4 {
                self.headers_error = true;
                *error = true;
                return Ok(());
            }
            let p = &p[..sect_size as usize];

            let mut item = Item { method, buf_index, parent, offset: pos_base + pos + 4, ..Default::default() };
            let sect_data_size = sect_size - 4;
            item.size = sect_data_size;
            item.name = type_pair_to_string(SECTION_TYPE, type_ as u32).into_bytes();

            if type_ == SECTION_COMPRESSION {
                if sect_size < 4 + 5 {
                    return s_false();
                }
                let uncompressed_size = get32(&p[4..]);
                let compression_type = p[8];
                let new_sect_size = sect_size - 9;
                let new_offset = pos_base + pos + 9;
                let p_start = &p[9..];
                item.keep_name = false;
                if compression_type > 2 {
                    return s_false();
                }
                item.name = METHODS[compression_type as usize].as_bytes().to_vec();
                let mut error2 = false;
                if compression_type == COMPRESSION_TYPE_NONE {
                    self.parse_sections(buf_index, new_offset, new_sect_size, parent, method, level, &mut error2)?;
                } else if compression_type == COMPRESSION_TYPE_LZH {
                    self.check_buf(uncompressed_size as usize)?;
                    let out = match Self::decode_lzh(p_start, uncompressed_size) {
                        Ok(o) => o,
                        Err(e) => {
                            self.push_buf(vec![0u8; uncompressed_size as usize]);
                            return Err(e);
                        }
                    };
                    let new_buf_index = self.push_buf(out);
                    self.parse_sections(new_buf_index, 0, uncompressed_size, parent, compression_type as i32, level, &mut error2)?;
                } else {
                    if new_sect_size < 4 + 5 + 8 {
                        return s_false();
                    }
                    let mut add_size = 4;
                    if p_start[0] == 0x5d && p_start[1] == 0 && p_start[2] == 0 && p_start[3] == 0x80 && p_start[4] == 0 {
                        add_size = 0;
                    }
                    let lz = &p_start[add_size..new_sect_size as usize];
                    let bi = self.decode_lzma(lz)?;
                    let lzma_uncompressed_size = self.bufs[bi].len();
                    if lzma_uncompressed_size < uncompressed_size as usize {
                        return s_false();
                    }
                    self.parse_sections(bi, 0, lzma_uncompressed_size as u32, parent, compression_type as i32, level, &mut error2)?;
                }
                self.methods_mask |= 1 << compression_type;
            } else if type_ == SECTION_GUID_DEFINED {
                const K_HEADER_SIZE: u32 = 4 + K_GUID_SIZE as u32 + 4;
                if sect_size < K_HEADER_SIZE {
                    return s_false();
                }
                item.set_guid(&p[4..], false);
                let data_offset = get16(&p[4 + K_GUID_SIZE..]);
                let attrib = get16(&p[4 + K_GUID_SIZE + 2..]);
                if data_offset > sect_size || data_offset < K_HEADER_SIZE {
                    return s_false();
                }
                let mut new_sect_size = sect_size - data_offset;
                item.size = new_sect_size;
                let mut new_offset = pos_base + pos + data_offset;
                item.offset = new_offset;
                let props_size = data_offset - K_HEADER_SIZE;
                add_space_and_string(&mut item.characts, flags_pairs_to_string(GUIDED_SECTION_ATTRIBUTES, attrib).as_bytes());

                let mut need_dir = true;
                let mut new_buf_index = buf_index;
                let mut new_method = method;

                if p[4..4 + K_GUID_SIZE] == K_GUID_LZMA_COMPRESSED {
                    let start = new_offset as usize;
                    let bi = self.decode_lzma(&buf_data[start..start + new_sect_size as usize])?;
                    self.methods_mask |= 1 << COMPRESSION_TYPE_LZMA;
                    new_buf_index = bi;
                    new_offset = 0;
                    new_sect_size = self.bufs[bi].len() as u32;
                    new_method = COMPRESSION_TYPE_LZMA as i32;
                } else if p[4..4 + K_GUID_SIZE] == GUIDS[K_GUID_INDEX_CRC] && props_size == 4 {
                    need_dir = false;
                    item.keep_name = false;
                    let start = new_offset as usize;
                    if crate::common::crc::crc32(&buf_data[start..start + new_sect_size as usize]) != get32(&p[K_HEADER_SIZE as usize..]) {
                        return s_false();
                    }
                } else if props_size != 0 {
                    let mut item2 = item.clone();
                    item2.name.extend_from_slice(b".prop");
                    item2.size = props_size;
                    item2.offset = pos_base + pos + K_HEADER_SIZE;
                    self.add_item(item2)?;
                }

                let mut new_parent = parent;
                if need_dir {
                    new_parent = self.add_dir_item(&mut item)? as i32;
                }
                let mut error2 = false;
                self.parse_sections(new_buf_index, new_offset, new_sect_size, new_parent, new_method, level, &mut error2)?;
            } else if type_ == SECTION_FIRMWARE_VOLUME_IMAGE {
                item.keep_name = false;
                let new_parent = self.add_dir_item(&mut item)? as i32;
                self.parse_volume(buf_index, pos_base + pos + 4, sect_size - 4, sect_size - 4, new_parent, method, level)?;
            } else {
                let mut need_add = true;
                let data = &p[4..];
                match type_ {
                    SECTION_RAW => {
                        const K_INSYDE_OFFSET: u32 = 12;
                        if sect_data_size >= K_FV_HEADER_SIZE + K_INSYDE_OFFSET {
                            let q = &data[K_INSYDE_OFFSET as usize..];
                            if is_ffs(q) && (sect_data_size - K_INSYDE_OFFSET) as u64 == get64(&q[0x20..]) {
                                need_add = false;
                                item.name = b"vol".to_vec();
                                let new_parent = self.add_dir_item(&mut item)? as i32;
                                self.parse_volume(
                                    buf_index,
                                    pos_base + pos + 4 + K_INSYDE_OFFSET,
                                    sect_data_size - K_INSYDE_OFFSET,
                                    sect_data_size - K_INSYDE_OFFSET,
                                    new_parent,
                                    method,
                                    level,
                                )?;
                            }
                            if need_add && let Some(ext) = find_ext(data) {
                                item.name = ext.as_bytes().to_vec();
                            }
                        }
                    }
                    SECTION_DXE_DEPEX | SECTION_PEI_DEPEX => {
                        if let Some(mut s) = parse_dependency_expression(data) {
                            if s.len() < (1 << 9) && item.parent >= 0 {
                                s.insert(0, b'[');
                                s.push(b']');
                                add_space_and_string(&mut self.items[item.parent as usize].characts, &s);
                                need_add = false;
                            } else {
                                self.check_buf(s.len())?;
                                item.size = s.len() as u32;
                                item.buf_index = self.push_buf(s);
                                item.offset = 0;
                            }
                        }
                    }
                    SECTION_VERSION => {
                        if sect_data_size > 2
                            && item.parent >= 0
                            && let Some(s) = parse_utf16z_string2(&data[2..])
                        {
                            let mut s2 = format!("ver:{} ", get16(data)).into_bytes();
                            s2.extend_from_slice(&s);
                            add_space_and_string(&mut self.items[item.parent as usize].characts, &s2);
                            need_add = false;
                        }
                    }
                    SECTION_USER_INTERFACE => {
                        if parent >= 0
                            && let Some(s) = parse_utf16z_string2(data)
                        {
                            self.items[parent as usize].name = s;
                            need_add = false;
                        }
                    }
                    SECTION_FREEFORM_SUBTYPE_GUID if sect_data_size as usize >= K_GUID_SIZE => {
                        item.set_guid(data, false);
                        item.size = sect_data_size - K_GUID_SIZE as u32;
                        item.offset = pos_base + pos + 4 + K_GUID_SIZE as u32;
                    }
                    _ => {}
                }
                if need_add {
                    self.add_file_item_with_index(item)?;
                }
            }
            pos += sect_size;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn parse_volume(
        &mut self,
        buf_index: usize,
        pos_base: u32,
        exact_size: u32,
        limit_size: u32,
        parent: i32,
        method: i32,
        level: u32,
    ) -> PResult<()> {
        if level > K_LEVEL_MAX {
            return s_false();
        }
        let level = level + 1;
        if exact_size < K_FV_HEADER_SIZE {
            return s_false();
        }
        let buf = self.bufs[buf_index].clone();
        let p = &buf[pos_base as usize..];
        if !is_ffs(p) {
            let mut item = Item { method, buf_index, parent, offset: pos_base, size: exact_size, ..Default::default() };
            if !is_ff_stream(&p[K_FFS_GUID_OFFSET..K_FFS_GUID_OFFSET + 16]) {
                item.set_guid(&p[K_FFS_GUID_OFFSET..], false);
            }
            item.name.extend_from_slice(b"[VOL]");
            self.add_item(item)?;
            return Ok(());
        }
        // CVolFfsHeader::Parse
        if get32(&p[0x28..]) != K_FV_SIGNATURE {
            return s_false();
        }
        let attribs = get32(&p[0x2C..]);
        if attribs & FVB_ERASE_POLARITY == 0 {
            return s_false();
        }
        let vol_size = get64(&p[0x20..]);
        let header_len = get16(&p[0x30..]);
        if header_len < K_FV_HEADER_SIZE || header_len & 7 != 0 || vol_size < header_len as u64 {
            return s_false();
        }
        if header_len > limit_size || vol_size > limit_size as u64 {
            return s_false();
        }
        {
            let mut check_calc: u32 = 0;
            let mut i = 0;
            while i < header_len {
                check_calc = check_calc.wrapping_add(get16(&p[i as usize..]));
                i += 2;
            }
            if check_calc & 0xFFFF != 0 {
                return s_false();
            }
        }
        let mut pos = K_FV_HEADER_SIZE;
        loop {
            if pos >= header_len {
                return s_false();
            }
            let num_blocks = get32(&p[pos as usize..]);
            let length = get32(&p[pos as usize + 4..]);
            pos += 8;
            if num_blocks == 0 && length == 0 {
                break;
            }
        }
        if pos != header_len {
            return s_false();
        }

        let mut guids: Vec<u32> = Vec::new();
        let vol_size = vol_size as u32;
        loop {
            let rem = vol_size.wrapping_sub(pos);
            if rem < K_FILE_HEADER_SIZE {
                break;
            }
            pos = (pos + 7) & !7u32;
            let rem = vol_size.wrapping_sub(pos);
            if rem < K_FILE_HEADER_SIZE {
                break;
            }
            let mut item = Item { method, buf_index, parent, ..Default::default() };
            let p_file = &p[pos as usize..pos as usize + rem as usize];
            let Some(fh) = FfsFileHeader::parse(p_file) else {
                let num_ff = count_ff_bytes(p_file);
                if num_ff != rem {
                    item.name = b"[junk]".to_vec();
                    item.offset = pos_base + pos + num_ff;
                    item.size = rem - num_ff;
                    self.add_item(item)?;
                }
                break;
            };
            if !fh.check(p_file, rem) {
                return s_false();
            }
            let offset = pos_base + pos + K_FILE_HEADER_SIZE;
            let sect_size = fh.data_size();
            item.offset = offset;
            item.size = sect_size;
            pos += fh.size;

            if fh.type_ == FV_FILETYPE_FFS_PAD
                && is_ff_stream(&p_file[K_FILE_HEADER_SIZE as usize..(K_FILE_HEADER_SIZE + sect_size) as usize])
            {
                continue;
            }

            let guid32 = get32(&fh.guid_name);
            let mut full = true;
            if let Err(ins) = guids.binary_search(&guid32) {
                guids.insert(ins, guid32);
                full = false;
            }
            item.set_guid(&fh.guid_name, full);
            item.characts = fh.characts();

            if fh.type_ == FV_FILETYPE_FFS_PAD || fh.type_ == FV_FILETYPE_RAW {
                let mut is_volume = false;
                if fh.type_ == FV_FILETYPE_RAW && sect_size >= K_FV_HEADER_SIZE && is_ffs(&p_file[K_FILE_HEADER_SIZE as usize..]) {
                    is_volume = true;
                }
                if is_volume {
                    let new_parent = self.add_dir_item(&mut item)? as i32;
                    let lim_size = fh.data_size2(rem);
                    self.parse_volume(buf_index, offset, sect_size, lim_size, new_parent, method, level)?;
                } else {
                    self.add_item(item)?;
                }
            } else {
                let new_parent = self.add_dir_item(&mut item)? as i32;
                let mut error2 = false;
                self.parse_sections(buf_index, offset, sect_size, new_parent, method, level + 1, &mut error2)?;
                if error2 {
                    item.is_dir = false;
                    item.size = sect_size;
                    item.name.splice(0..0, b"[ERROR]".iter().copied());
                    self.add_item(item)?;
                }
            }
        }
        Ok(())
    }

    fn parse_intel_me(&mut self, buf_index: usize, pos_base: u32, exact_size: u32, parent: i32, method: i32) -> PResult<()> {
        const REGION_NAMES: [&str; 8] = ["Descriptor", "BIOS", "ME", "GbE", "PDR", "Region5", "Region6", "Region7"];
        let buf = self.bufs[buf_index].clone();
        let p = &buf[pos_base as usize..];
        if exact_size < 16 + 16 {
            return s_false();
        }
        if !is_intel_me(p) {
            return s_false();
        }
        let v0 = get32(&p[20..]);
        let reg_addr = (v0 >> 12) & 0xFF0;
        let num_regions = 7;
        for i in 0..=num_regions {
            let offset = reg_addr + i * 4;
            if offset + 4 > exact_size {
                break;
            }
            let val = get32(&p[offset as usize..]);
            const K_MASK: u32 = 0xFFF;
            let lim = (val >> 16) & K_MASK;
            let base = val & K_MASK;
            if base == K_MASK && lim == 0 {
                continue;
            }
            if lim < base {
                continue;
            }
            let item_offset = pos_base + (base << 12);
            if item_offset > exact_size {
                continue;
            }
            let item = Item {
                name: REGION_NAMES[i as usize].as_bytes().to_vec(),
                method,
                buf_index,
                parent,
                offset: item_offset,
                size: (lim + 1 - base) << 12,
                ..Default::default()
            };
            self.add_item(item)?;
        }
        Ok(())
    }

    fn add_comment_string(&mut self, name: &str, pos: u32) {
        if pos < self.h.header_size || pos >= self.h.offset_to_capsule_body {
            return;
        }
        let limit = (self.h.offset_to_capsule_body - pos) & !1u32;
        let buf = &self.bufs[0][pos as usize..];
        let mut s: Vec<u16> = Vec::new();
        let mut i = 0u32;
        loop {
            if s.len() > (1 << 16) || i >= limit {
                return;
            }
            let mut c = get16(&buf[i as usize..]) as u16;
            i += 2;
            if c == 0 {
                if i >= limit {
                    return;
                }
                c = get16(&buf[i as usize..]) as u16;
                i += 2;
                if c == 0 {
                    break;
                }
                s.push(b'\n' as u16);
            }
            s.push(c);
        }
        if s.is_empty() {
            return;
        }
        self.comment.push('\n');
        self.comment.push_str(name);
        self.comment.push_str(": ");
        self.comment.push_str(&String::from_utf16_lossy(&s));
    }

    fn open_capsule(&mut self, stream: &InStreamRef) -> PResult<()> {
        const K_HEADER_SIZE: u32 = 80;
        let mut hb = [0u8; K_HEADER_SIZE as usize];
        read_false(stream, 0, &mut hb)?;
        let mut h = CapsuleHeader::default();
        if !h.parse(&hb) {
            return s_false();
        }
        if h.capsule_image_size < K_HEADER_SIZE
            || h.capsule_image_size < h.header_size
            || h.offset_to_capsule_body < h.header_size
            || h.offset_to_capsule_body > h.capsule_image_size
            || h.capsule_image_size > (1 << 30)
            || h.header_size > (1 << 28)
        {
            self.h = h;
            return s_false();
        }
        self.h = h.clone();
        self.phy_size = h.capsule_image_size as u64;
        if h.sequence_number != 0 || h.offset_to_split_information != 0 {
            return Err(SzError::Unsupported(String::new())); // E_NOTIMPL
        }
        self.check_buf(h.capsule_image_size as usize)?;
        let mut buf0 = vec![0u8; h.capsule_image_size as usize];
        buf0[..K_HEADER_SIZE as usize].copy_from_slice(&hb);
        read_false(stream, K_HEADER_SIZE as u64, &mut buf0[K_HEADER_SIZE as usize..])?;
        let buf_index = self.push_buf(buf0);

        self.add_comment_string("Author", h.offset_to_author_information);
        self.add_comment_string("Revision", h.offset_to_revision_information);
        self.add_comment_string("Short Description", h.offset_to_short_description);
        self.add_comment_string("Long Description", h.offset_to_long_description);

        let size = h.capsule_image_size - h.offset_to_capsule_body;
        if size >= 32 && is_intel_me(&self.bufs[buf_index][h.offset_to_capsule_body as usize..]) {
            return self.parse_intel_me(buf_index, h.offset_to_capsule_body, size, -1, -1);
        }
        self.parse_volume(buf_index, h.offset_to_capsule_body, size, size, -1, -1, 0)
    }

    fn open_fv(&mut self, stream: &InStreamRef) -> PResult<()> {
        let mut buf = [0u8; K_FV_HEADER_SIZE as usize];
        read_false(stream, 0, &mut buf)?;
        if !is_ffs(&buf) {
            return s_false();
        }
        if get32(&buf[0x2C..]) & FVB_ERASE_POLARITY == 0 {
            return s_false();
        }
        let vol_size = get64(&buf[0x20..]);
        let header_len = get16(&buf[0x30..]);
        if header_len < K_FV_HEADER_SIZE || header_len & 7 != 0 || vol_size < header_len as u64 {
            return s_false();
        }
        if vol_size > 1 << 30 {
            return s_false();
        }
        self.phy_size = vol_size;
        let fv_size32 = vol_size as u32;
        self.check_buf(fv_size32 as usize)?;
        let mut b = vec![0u8; fv_size32 as usize];
        read_false(stream, 0, &mut b)?;
        let bi = self.push_buf(b);
        self.parse_volume(bi, 0, fv_size32, fv_size32, -1, -1, 0)
    }

    fn open2(&mut self, stream: &InStreamRef) -> PResult<()> {
        if self.capsule_mode {
            self.open_capsule(stream)?;
        } else {
            self.open_fv(stream)?;
        }
        let num = self.items.len();
        let mut num_childs = vec![0i32; num];
        for it in &self.items {
            if it.parent >= 0 {
                num_childs[it.parent as usize] += 1;
            }
        }
        for i in 0..num {
            let parent = self.items[i].parent;
            if parent >= 0 {
                let unique = self.items[i].there_is_unique_name;
                let pi = &mut self.items[parent as usize];
                if num_childs[parent as usize] == 1 && (!unique || !pi.there_is_unique_name || !pi.there_are_sub_dirs) {
                    pi.skip = true;
                }
            }
        }
        let mut main_to_reduced: Vec<usize> = Vec::with_capacity(num);
        for i in 0..num {
            main_to_reduced.push(self.items2.len());
            let item = &self.items[i];
            if item.skip {
                continue;
            }
            let mut name = Vec::new();
            let mut num_items = -1;
            let mut parent = item.parent;
            if parent >= 0 {
                num_items = num_childs[parent as usize];
            }
            let name2 = item.get_name(num_items);
            let mut characts2 = item.characts.clone();
            if item.keep_name {
                name = name2.clone();
            }
            while parent >= 0 {
                let item3 = &self.items[parent as usize];
                if !item3.skip {
                    break;
                }
                if item3.keep_name {
                    let name3 = item3.get_name(-1);
                    if name.is_empty() {
                        name = name3;
                    } else {
                        let mut n = name3;
                        n.push(b'.');
                        n.extend_from_slice(&name);
                        name = n;
                    }
                }
                add_space_and_string(&mut characts2, &item3.characts);
                parent = item3.parent;
            }
            if name.is_empty() {
                name = name2;
            }
            self.items2.push(Item2 {
                name,
                characts: characts2,
                main_index: i,
                parent: if parent >= 0 { main_to_reduced[parent as usize] as i32 } else { -1 },
            });
        }
        Ok(())
    }

    /// GetStream: the item's bytes (inside one of the decoded buffers).
    fn get_stream(&self, index: u32) -> Option<InStreamRef> {
        let item = &self.items[self.items2[index as usize].main_index];
        if item.is_dir {
            return None;
        }
        let buf = &self.bufs[item.buf_index];
        if item.offset as usize > buf.len() {
            return None;
        }
        let size = (buf.len() - item.offset as usize).min(item.size as usize);
        let mem: InStreamRef = Arc::new(MemInStream::new(buf.clone()));
        Some(Arc::new(SubInStream::new(mem, item.offset as u64, size as u64)))
    }

    fn item_slice(&self, index: u32) -> Option<&[u8]> {
        let item = &self.items[self.items2[index as usize].main_index];
        if item.is_dir {
            return None;
        }
        let buf = &self.bufs[item.buf_index];
        if item.offset as usize > buf.len() {
            return None;
        }
        let size = (buf.len() - item.offset as usize).min(item.size as usize);
        Some(&buf[item.offset as usize..item.offset as usize + size])
    }
}

fn read_false(stream: &InStreamRef, pos: u64, buf: &mut [u8]) -> PResult<()> {
    crate::elf::read_false(stream, pos, buf)
}

fn count_ff_bytes(p: &[u8]) -> u32 {
    p.iter().take_while(|&&b| b == 0xFF).count() as u32
}

fn is_ff_stream(p: &[u8]) -> bool {
    count_ff_bytes(p) as usize == p.len()
}

/// Writer into a Vec that refuses to grow past `limit` (CBufPtrSeqOutStream).
struct BoundedVec<'a> {
    v: &'a mut Vec<u8>,
    limit: usize,
}

impl std::io::Write for BoundedVec<'_> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let n = b.len().min(self.limit - self.v.len());
        if n == 0 && !b.is_empty() {
            return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "buffer full"));
        }
        self.v.extend_from_slice(&b[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl InArchive for UefiHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, _cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        match self.open2(&stream) {
            Ok(()) => Ok(()),
            Err(SzError::Unsupported(_)) => Err(SzError::NotArchive), // E_NOTIMPL -> S_FALSE
            Err(e) => Err(e),
        }
    }

    fn close(&mut self) {
        self.phy_size = 0;
        self.total_bufs_size = 0;
        self.methods_mask = 0;
        self.items.clear();
        self.items2.clear();
        self.bufs.clear();
        self.comment.clear();
        self.headers_error = false;
        self.h = CapsuleHeader::default();
    }

    fn num_items(&self) -> u32 {
        self.items2.len() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let item2 = self.items2.get(index as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
        let item = &self.items[item2.main_index];
        Ok(match prop {
            PropId::Path => {
                let mut path = item2.name.clone();
                let mut cur = item2.parent;
                while cur >= 0 {
                    let item3 = &self.items2[cur as usize];
                    let mut n = item3.name.clone();
                    n.push(b'/');
                    n.extend_from_slice(&path);
                    path = n;
                    cur = item3.parent;
                }
                PropValue::Str(astring_to_string(&path))
            }
            PropId::IsDir => PropValue::Bool(item.is_dir),
            PropId::Method if item.method >= 0 => PropValue::Str(METHODS[item.method as usize].into()),
            PropId::Characts if !item2.characts.is_empty() => PropValue::Str(astring_to_string(&item2.characts)),
            PropId::Size if !item.is_dir => PropValue::U64(item.size as u64),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::Method => {
                let mut s = String::new();
                for (i, m) in METHODS.iter().enumerate() {
                    if self.methods_mask & (1 << i) != 0 {
                        add_space_if_not_empty(&mut s);
                        s.push_str(m);
                    }
                }
                if s.is_empty() { PropValue::Empty } else { PropValue::Str(s) }
            }
            PropId::Comment if !self.comment.is_empty() => PropValue::Str(self.comment.clone()),
            PropId::PhySize => PropValue::U64(self.phy_size),
            PropId::ErrorFlags if self.headers_error => PropValue::U32(error_flags::HEADERS_ERROR),
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        ITEM_PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        ARC_PROPS
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let all: Vec<u32>;
        let indices = match indices {
            Some(i) => i,
            None => {
                all = (0..self.items2.len() as u32).collect();
                &all
            }
        };
        if indices.is_empty() {
            return Ok(());
        }
        let total: u64 = indices.iter().map(|&i| self.items[self.items2[i as usize].main_index].size as u64).sum();
        cb.set_total(total);
        let mut completed = 0u64;
        let ask = if test { AskMode::Test } else { AskMode::Extract };
        for &index in indices {
            cb.set_completed(completed)?;
            let item = &self.items[self.items2[index as usize].main_index];
            let mut out = cb.get_stream(index, ask)?;
            completed += item.size as u64;
            if !test && out.is_none() {
                continue;
            }
            cb.prepare(index, ask)?;
            let res = if test || item.is_dir {
                OpResult::Ok
            } else {
                let mut r = OpResult::DataError;
                if let Some(data) = self.item_slice(index) {
                    if let Some(w) = out.as_mut() {
                        w.write_all(data)?;
                        w.flush()?;
                    }
                    if data.len() as u64 == item.size as u64 {
                        r = OpResult::Ok;
                    }
                }
                r
            };
            drop(out);
            cb.set_operation_result(index, res, false)?;
        }
        cb.set_completed(completed)?;
        Ok(())
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        if index as usize >= self.items2.len() {
            return Ok(None);
        }
        Ok(self.get_stream(index))
    }
}

fn create_c() -> Box<dyn InArchive> {
    Box::new(UefiHandler::new(true))
}
fn create_f() -> Box<dyn InArchive> {
    Box::new(UefiHandler::new(false))
}

const CAPSULE_SIGNATURES: &[&[u8]] = &[&CAPSULE_SIGNATURE, &CAPSULE2_SIGNATURE, &CAPSULE_UEFI_SIGNATURE];
const FFS_SIGNATURES: &[&[u8]] = &[&FFS1_SIGNATURE, &FFS2_SIGNATURE];

/// REGISTER_ARC_I_CLS(CHandler(true), "UEFIc", "scap", NULL, 0xD0, ..., 0, kMultiSignature | kFindSignature).
pub fn arc_info_uefic() -> ArcInfo {
    ArcInfo {
        name: "UEFIc",
        ext: "scap",
        add_ext: "",
        id: 0xD0,
        signatures: CAPSULE_SIGNATURES,
        signature_offset: 0,
        flags: arc_flags::MULTI_SIGNATURE | arc_flags::FIND_SIGNATURE,
        time_flags: 0,
        create: create_c,
        can_update: false,
        is_arc: None,
    }
}

/// REGISTER_ARC_I_CLS(CHandler(false), "UEFIf", "uefif", NULL, 0xD1, ..., kFfsGuidOffset, kMultiSignature | kFindSignature).
pub fn arc_info_uefif() -> ArcInfo {
    ArcInfo {
        name: "UEFIf",
        ext: "uefif",
        add_ext: "",
        id: 0xD1,
        signatures: FFS_SIGNATURES,
        signature_offset: K_FFS_GUID_OFFSET as u32,
        flags: arc_flags::MULTI_SIGNATURE | arc_flags::FIND_SIGNATURE,
        time_flags: 0,
        create: create_f,
        can_update: false,
        is_arc: None,
    }
}

/// Both formats in registration order (UEFIc, UEFIf).
pub fn arc_infos() -> Vec<ArcInfo> {
    vec![arc_info_uefic(), arc_info_uefif()]
}
