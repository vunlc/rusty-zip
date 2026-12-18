//! Port of 7z2606-src/CPP/7zip/Archive/PeHandler.cpp (namespaces NPe and NCoff): the PE
//! (portable executable) handler and the COFF object handler, which is the same class opened in
//! "COFF mode".

use super::res::{StringItem, TextFile, find_key, parse_string_res, parse_version, set_bitmap_header, set_icon_header};
use std::sync::Arc;
use sz_core::error::error_flags;
use sz_core::stream::{MemInStream, SubInStream};
use sz_core::util::{get_u16, get_u32, get_u64};
use sz_core::{
    AskMode, ExtractCallback, FileTime, InArchive, InStreamRef, IsArcResult, OpResult, OpenCallback, PropId, PropSlot, PropValue, Result,
    SzError,
};

pub(crate) const SIGNATURE32: u32 = 0x0000_4550;

pub(crate) const COFF_HEADER_SIZE: u32 = 20;
const PE_HEADER_SIZE: u32 = 4 + COFF_HEADER_SIZE;
const OPT_HEADER32_SIZE_MIN: u32 = 96;
const OPT_HEADER64_SIZE_MIN: u32 = 112;
const PE_IMAGE_FILE_DLL: u16 = 1 << 13;

pub(crate) const SECTION_SIZE: u32 = 40;
pub(crate) const NAME_SIZE: usize = 8;

const NUM_DIR_ITEMS_MAX: usize = 16;
const DIR_LINK_EXCEPTION: usize = 3;
const DIR_LINK_CERTIFICATE: usize = 4;
const DIR_LINK_BASERELOC: usize = 5;
const DIR_LINK_DEBUG: usize = 6;

const CHECKSUM_FIELD_OFFSET: u32 = 64;
const PE_OPT_HEADER_MAGIC_32: u16 = 0x10B;
const PE_OPT_HEADER_MAGIC_64: u16 = 0x20B;
const SUBSYSTEMS_EFI_FIRST: u16 = 10;
const SUBSYSTEMS_EFI_LAST: u16 = 13;

const FLAG: u32 = 1 << 31;
const MASK: u32 = !FLAG;

const FILE_SIZE_MAX: usize = 1 << 31;
const NUM_RES_ITEMS_MAX: usize = 1 << 23;
const START_SIZE: usize = 0x40;

/// kpidUserDefined (PropID.h).
pub const KPID_USER_DEFINED: u32 = 0x10000;

/// User-defined property ids of the PE handler (`kpidSectAlign = kpidUserDefined, ...`).
pub mod user_prop {
    use super::KPID_USER_DEFINED as U;
    pub const SECT_ALIGN: u32 = U;
    pub const FILE_ALIGN: u32 = U + 1;
    pub const LINKER_VER: u32 = U + 2;
    pub const OS_VER: u32 = U + 3;
    pub const IMAGE_VER: u32 = U + 4;
    pub const SUBSYS_VER: u32 = U + 5;
    pub const CODE_SIZE: u32 = U + 6;
    pub const IMAGE_SIZE: u32 = U + 7;
    pub const INIT_DATA_SIZE: u32 = U + 8;
    pub const UNINIT_DATA_SIZE: u32 = U + 9;
    // U + 10: kpidHeadersSizeUnInitDataSize (unused)
    pub const SUB_SYSTEM: u32 = U + 11;
    pub const DLL_CHARACTS: u32 = U + 12;
    pub const STACK_RESERVE: u32 = U + 13;
    pub const STACK_COMMIT: u32 = U + 14;
    pub const HEAP_RESERVE: u32 = U + 15;
    pub const HEAP_COMMIT: u32 = U + 16;
    pub const REPRO: u32 = U + 17;
}

/// One entry of a handler's archive property list (CStatProp of kArcProps): a standard
/// property, or a user-defined one (id >= kpidUserDefined) with its display name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArcPropEntry {
    Std(PropId),
    User { id: u32, name: &'static str },
}

/// kArcProps (in order).
pub const PE_ARC_PROPS: &[ArcPropEntry] = {
    use ArcPropEntry::{Std, User};
    use user_prop as u;
    &[
        Std(PropId::Cpu),
        Std(PropId::Bit64),
        Std(PropId::Characts),
        Std(PropId::CTime),
        User { id: u::REPRO, name: "Repro Hash" },
        Std(PropId::HeadersSize),
        Std(PropId::Checksum),
        Std(PropId::Name),
        User { id: u::IMAGE_SIZE, name: "Image Size" },
        User { id: u::SECT_ALIGN, name: "Section Alignment" },
        User { id: u::FILE_ALIGN, name: "File Alignment" },
        User { id: u::CODE_SIZE, name: "Code Size" },
        User { id: u::INIT_DATA_SIZE, name: "Initialized Data Size" },
        User { id: u::UNINIT_DATA_SIZE, name: "Uninitialized Data Size" },
        User { id: u::LINKER_VER, name: "Linker Version" },
        User { id: u::OS_VER, name: "OS Version" },
        User { id: u::IMAGE_VER, name: "Image Version" },
        User { id: u::SUBSYS_VER, name: "Subsystem Version" },
        User { id: u::SUB_SYSTEM, name: "Subsystem" },
        User { id: u::DLL_CHARACTS, name: "DLL Characteristics" },
        User { id: u::STACK_RESERVE, name: "Stack Reserve" },
        User { id: u::STACK_COMMIT, name: "Stack Commit" },
        User { id: u::HEAP_RESERVE, name: "Heap Reserve" },
        User { id: u::HEAP_COMMIT, name: "Heap Commit" },
        Std(PropId::Va),
        Std(PropId::Comment),
    ]
};

const STD_ARC_PROPS: &[PropId] = &[
    PropId::Cpu,
    PropId::Bit64,
    PropId::Characts,
    PropId::CTime,
    PropId::HeadersSize,
    PropId::Checksum,
    PropId::Name,
    PropId::Va,
    PropId::Comment,
];

/// kProps.
const ITEM_PROPS: &[PropId] =
    &[PropId::Path, PropId::Size, PropId::PackSize, PropId::VirtualSize, PropId::Characts, PropId::Offset, PropId::Va];

// ---------------------------------------------------------------- tables

/// CUInt32PCharPair g_HeaderCharacts (bit numbers).
const HEADER_CHARACTS: &[(u32, &str)] = &[
    (1, "Executable"),
    (13, "DLL"),
    (8, "32-bit"),
    (5, "LargeAddress"),
    (0, "NoRelocs"),
    (2, "NoLineNums"),
    (3, "NoLocalSyms"),
    (4, "AggressiveWsTrim"),
    (9, "NoDebugInfo"),
    (10, "RemovableRun"),
    (11, "NetRun"),
    (12, "System"),
    (14, "UniCPU"),
    (7, "Little-Endian"),
    (15, "Big-Endian"),
];

const DLL_CHARACTS: &[Option<&str>] = &[
    None,
    None,
    None,
    None,
    None,
    Some("HighEntropyVA"),
    Some("Relocated"),
    Some("Integrity"),
    Some("NX-Compatible"),
    Some("NoIsolation"),
    Some("NoSEH"),
    Some("NoBind"),
    Some("AppContainer"),
    Some("WDM"),
    Some("GuardCF"),
    Some("TerminalServerAware"),
];

pub(crate) const SECT_FLAGS: &[Option<&str>] = &[
    None,
    None,
    None,
    Some("NoPad"),
    None,
    Some("Code"),
    Some("InitializedData"),
    Some("UninitializedData"),
    Some("Other"),
    Some("Comments"),
    None, // OVER
    Some("Remove"),
    Some("COMDAT"),
    None,
    Some("NO_DEFER_SPEC_EXC"),
    Some("GP"), // MEM_FARDATA
    None,       // SYSHEAP
    Some("PURGEABLE"),
    Some("LOCKED"),
    Some("PRELOAD"),
    None,
    None,
    None,
    None,
    Some("ExtendedRelocations"),
    Some("Discardable"),
    Some("NotCached"),
    Some("NotPaged"),
    Some("Shared"),
    Some("Execute"),
    Some("Read"),
    Some("Write"),
];

pub(crate) const MACHINE_PAIRS: &[(u32, &str)] = &[
    (0x014C, "x86"),
    (0x014D, "I860"),
    (0x0162, "MIPS-R3000"),
    (0x0166, "MIPS-R4000"),
    (0x0168, "MIPS-R10000"),
    (0x0169, "MIPS-V2"),
    (0x0184, "Alpha"),
    (0x01A2, "SH3"),
    (0x01A3, "SH3-DSP"),
    (0x01A4, "SH3E"),
    (0x01A6, "SH4"),
    (0x01A8, "SH5"),
    (0x01C0, "ARM"),
    (0x01C2, "ARM-Thumb"),
    (0x01C4, "ARM-NT"),
    (0x01D3, "AM33"),
    (0x01F0, "PPC"),
    (0x01F1, "PPC-FP"),
    (0x01F2, "PPC-BE"),
    (0x0200, "IA-64"),
    (0x0266, "MIPS-16"),
    (0x0284, "Alpha-64"),
    (0x0366, "MIPS-FPU"),
    (0x0466, "MIPS-FPU16"),
    (0x0520, "TriCore"),
    (0x0CEF, "CEF"),
    (0x0EBC, "EFI"),
    (0x5032, "RISCV32"),
    (0x5064, "RISCV64"),
    (0x6232, "LOONGARCH32"),
    (0x6264, "LOONGARCH64"),
    (0x8664, "x64"),
    (0x9041, "M32R"),
    (0xA641, "ARM64EC"),
    (0xA64E, "ARM64X"),
    (0xAA64, "ARM64"),
    (0xC0EE, "CEE"),
];

pub(crate) const SUB_SYSTEMS: &[Option<&str>] = &[
    Some("Unknown"),
    Some("Native"),
    Some("Windows GUI"),
    Some("Windows CUI"),
    None, // "Old Windows CE"
    Some("OS2"),
    None,
    Some("Posix"),
    Some("Win9x"),
    Some("Windows CE"),
    Some("EFI"),
    Some("EFI Boot"),
    Some("EFI Runtime"),
    Some("EFI ROM"),
    Some("XBOX"),
    None,
    Some("Windows Boot"),
    Some("XBOX Catalog"),
];

const RES_TYPES: &[Option<&str>] = &[
    None,
    Some("CURSOR"),
    Some("BITMAP"),
    Some("ICON"),
    Some("MENU"),
    Some("DIALOG"),
    Some("STRING"),
    Some("FONTDIR"),
    Some("FONT"),
    Some("ACCELERATOR"),
    Some("RCDATA"),
    Some("MESSAGETABLE"),
    Some("GROUP_CURSOR"),
    None,
    Some("GROUP_ICON"),
    None,
    Some("VERSION"),
    Some("DLGINCLUDE"),
    None,
    Some("PLUGPLAY"),
    Some("VXD"),
    Some("ANICURSOR"),
    Some("ANIICON"),
    Some("HTML"),
    Some("MANIFEST"),
];

const DIR_NAMES: &[&str] = &[
    "EXPORT",
    "IMPORT",
    "RESOURCE",
    "EXCEPTION",
    "SECURITY",
    "BASERELOC",
    "DEBUG",
    "ARCHITECTURE",
    "GLOBALPTR",
    "TLS",
    "LOAD_CONFIG",
    "BOUND_IMPORT",
    "IAT",
    "DELAY_IMPORT",
    "COM_DESCRIPTOR",
];

// ---------------------------------------------------------------- PropVariantUtils

/// TypePairToString / PairToProp.
pub(crate) fn pair_to_string(pairs: &[(u32, &str)], value: u32) -> String {
    let mut p = None;
    for &(v, n) in pairs {
        if v == value {
            p = Some(n);
        }
    }
    p.map(|s| s.to_string()).unwrap_or_else(|| value.to_string())
}

/// TypeToString / TypeToProp.
pub(crate) fn type_to_string(table: &[Option<&str>], value: u32) -> String {
    match table.get(value as usize).copied().flatten() {
        Some(s) => s.to_string(),
        None => value.to_string(),
    }
}

fn add_opt_spaced(s: &mut String, name: &str) {
    if !s.is_empty() {
        s.push(' ');
    }
    s.push_str(name);
}

/// FlagsToString(const char * const *names, ...).
pub(crate) fn flags_to_string(names: &[Option<&str>], mut flags: u32) -> String {
    let mut s = String::new();
    for (i, name) in names.iter().enumerate() {
        let flag = 1u32 << i;
        if flags & flag != 0
            && let Some(n) = name
            && !n.is_empty()
        {
            add_opt_spaced(&mut s, n);
            flags &= !flag;
        }
    }
    if flags != 0 {
        if !s.is_empty() {
            s.push(' ');
        }
        s.push_str(&format!("0x{flags:X}"));
    }
    s
}

/// FlagsToString(const CUInt32PCharPair *pairs, ...).
pub(crate) fn flag_pairs_to_string(pairs: &[(u32, &str)], mut flags: u32) -> String {
    let mut s = String::new();
    for &(bit, name) in pairs {
        let flag = 1u32 << bit;
        if flags & flag != 0 && !name.is_empty() {
            add_opt_spaced(&mut s, name);
        }
        flags &= !flag;
    }
    if flags != 0 {
        if !s.is_empty() {
            s.push(' ');
        }
        s.push_str(&format!("0x{flags:X}"));
    }
    s
}

fn time_to_prop(unix_time: u32) -> PropValue {
    if unix_time != 0 { PropValue::Time(FileTime::from_unix_secs(unix_time as i64)) } else { PropValue::Empty }
}

// ---------------------------------------------------------------- structures

/// CalcCheckSum: PE image checksum of the first `size` bytes, with the 4 bytes at `exclude_pos`
/// treated as zero.
pub fn calc_checksum(stream: &InStreamRef, size: u32, exclude_pos: u32) -> Result<u32> {
    const BUF_SIZE: u32 = 1 << 15;
    const STEP: usize = 16;
    let mut buf = vec![0u8; BUF_SIZE as usize + STEP];
    let mut sum: u32 = 0;
    let mut pos: u32 = 0;
    loop {
        let rem = (size - pos).min(BUF_SIZE);
        if rem == 0 {
            break;
        }
        let processed = stream.read_full_at(pos as u64, &mut buf[..rem as usize])?;
        for j in 0..4u32 {
            let e = exclude_pos.wrapping_add(j);
            if pos <= e {
                let e = (e - pos) as usize;
                if e < processed {
                    buf[e] = 0;
                }
            }
        }
        let mut end = processed;
        while end & (STEP - 1) != 0 {
            buf[end] = 0;
            end += 1;
        }
        let mut sum2: u64 = 0;
        for c in buf[..end].as_chunks::<STEP>().0 {
            sum2 += get_u32(c, 0) as u64 + get_u32(c, 4) as u64 + get_u32(c, 8) as u64 + get_u32(c, 12) as u64;
        }
        sum2 = (sum2 as u32 as u64) + (sum2 >> 32);
        let sum3 = (sum2 as u32).wrapping_add((sum2 >> 32) as u32);
        sum = sum.wrapping_add((sum3 & 0xFFFF) + (sum3 >> 16));
        sum = (sum & 0xFFFF) + (sum >> 16);
        sum = (sum & 0xFFFF) + (sum >> 16);
        pos += processed as u32;
        if rem as usize != processed {
            break;
        }
    }
    Ok(sum.wrapping_add(pos))
}

#[derive(Default, Clone, Copy)]
struct Version {
    major: u16,
    minor: u16,
}

impl Version {
    fn parse(p: &[u8], off: usize) -> Self {
        Version { major: get_u16(p, off), minor: get_u16(p, off + 2) }
    }
    fn to_prop(self) -> PropValue {
        PropValue::Str(format!("{}.{}", self.major, self.minor))
    }
}

/// CHeader (COFF file header).
#[derive(Default, Clone, Copy)]
pub(crate) struct Header {
    pub machine: u16,
    pub num_sections: u16,
    pub time: u32,
    pub pointer_to_symbol_table: u32,
    pub num_symbols: u32,
    pub opt_header_size: u16,
    pub flags: u16,
}

impl Header {
    fn parse_base(p: &[u8]) -> Self {
        Header {
            machine: get_u16(p, 0),
            num_sections: get_u16(p, 2),
            time: get_u32(p, 4),
            pointer_to_symbol_table: get_u32(p, 8),
            num_symbols: get_u32(p, 12),
            opt_header_size: get_u16(p, 16),
            flags: get_u16(p, 18),
        }
    }

    /// CHeader::ParsePe (p: 24 bytes).
    fn parse_pe(p: &[u8]) -> Option<Self> {
        if get_u32(p, 0) != SIGNATURE32 {
            return None;
        }
        let h = Self::parse_base(&p[4..]);
        (h.opt_header_size as u32 >= OPT_HEADER32_SIZE_MIN).then_some(h)
    }

    /// CHeader::ParseCoff (p: 20 bytes).
    pub(crate) fn parse_coff(p: &[u8]) -> Option<Self> {
        let h = Self::parse_base(p);
        if h.pointer_to_symbol_table < COFF_HEADER_SIZE {
            return None;
        }
        if h.num_symbols >= (1 << 24) {
            return None;
        }
        if h.opt_header_size != 0 && (h.opt_header_size as u32) < OPT_HEADER32_SIZE_MIN {
            return None;
        }
        // 18.04: we reduce false detections
        if h.num_sections == 0 && h.opt_header_size == 0 {
            return None;
        }
        if MACHINE_PAIRS.iter().any(|&(v, _)| v == h.machine as u32) || h.machine == 0 {
            return Some(h);
        }
        None
    }

    fn is_dll(&self) -> bool {
        self.flags & PE_IMAGE_FILE_DLL != 0
    }
}

#[derive(Default, Clone, Copy)]
struct DirLink {
    va: u32,
    size: u32,
}

#[derive(Default, Clone)]
struct OptHeader {
    magic: u16,
    linker_ver_major: u8,
    linker_ver_minor: u8,
    code_size: u32,
    init_data_size: u32,
    uninit_data_size: u32,
    image_base: u64,
    sect_align: u32,
    file_align: u32,
    os_ver: Version,
    image_ver: Version,
    subsys_ver: Version,
    image_size: u32,
    headers_size: u32,
    check_sum: u32,
    sub_system: u16,
    dll_characts: u16,
    stack_reserve: u64,
    stack_commit: u64,
    heap_reserve: u64,
    heap_commit: u64,
    num_dir_items: u32,
    dir_items: [DirLink; NUM_DIR_ITEMS_MAX],
}

impl OptHeader {
    fn is_64bit(&self) -> bool {
        self.magic == PE_OPT_HEADER_MAGIC_64
    }

    fn num_file_align_bits(&self) -> i32 {
        (0..32).find(|&i| (1u32 << i) == self.file_align).unwrap_or(-1)
    }

    fn is_sub_system_efi(&self) -> bool {
        (SUBSYSTEMS_EFI_FIRST..=SUBSYSTEMS_EFI_LAST).contains(&self.sub_system)
    }

    /// COptHeader::Parse (`size` is 16-bit).
    fn parse(&mut self, p: &[u8], size: u32) -> bool {
        if size < OPT_HEADER32_SIZE_MIN {
            return false;
        }
        self.magic = get_u16(p, 0);
        if self.magic != PE_OPT_HEADER_MAGIC_32 && self.magic != PE_OPT_HEADER_MAGIC_64 {
            return false;
        }
        self.linker_ver_major = p[2];
        self.linker_ver_minor = p[3];
        self.code_size = get_u32(p, 4);
        self.init_data_size = get_u32(p, 8);
        self.uninit_data_size = get_u32(p, 12);
        self.sect_align = get_u32(p, 32);
        self.file_align = get_u32(p, 36);
        self.os_ver = Version::parse(p, 40);
        self.image_ver = Version::parse(p, 44);
        self.subsys_ver = Version::parse(p, 48);
        self.image_size = get_u32(p, 56);
        self.headers_size = get_u32(p, 60);
        self.check_sum = get_u32(p, 64);
        self.sub_system = get_u16(p, 68);
        self.dll_characts = get_u16(p, 70);
        let mut pos: u32;
        if self.is_64bit() {
            if size < OPT_HEADER64_SIZE_MIN {
                return false;
            }
            self.image_base = get_u64(p, 24);
            self.stack_reserve = get_u64(p, 72);
            self.stack_commit = get_u64(p, 80);
            self.heap_reserve = get_u64(p, 88);
            self.heap_commit = get_u64(p, 96);
            pos = 108;
        } else {
            self.image_base = get_u32(p, 28) as u64;
            self.stack_reserve = get_u32(p, 72) as u64;
            self.stack_commit = get_u32(p, 76) as u64;
            self.heap_reserve = get_u32(p, 80) as u64;
            self.heap_commit = get_u32(p, 84) as u64;
            pos = 92;
        }
        let mut num_dir_items = get_u32(p, pos as usize);
        self.num_dir_items = num_dir_items;
        if num_dir_items > (1 << 13) {
            return false;
        }
        pos += 4;
        if pos + 8 * num_dir_items > size {
            return false;
        }
        self.dir_items = [DirLink::default(); NUM_DIR_ITEMS_MAX];
        if num_dir_items > NUM_DIR_ITEMS_MAX as u32 {
            num_dir_items = NUM_DIR_ITEMS_MAX as u32;
        }
        for (i, d) in self.dir_items.iter_mut().enumerate().take(num_dir_items as usize) {
            let o = pos as usize + i * 8;
            *d = DirLink { va: get_u32(p, o), size: get_u32(p, o + 4) };
        }
        true
    }
}

/// CSection.
#[derive(Default, Clone)]
struct Section {
    name: Vec<u8>,
    extract_size: u32,
    v_size: u32,
    va: u32,
    p_size: u32,
    pa: u32,
    flags: u32,
    time: u32,
    is_real_sect: bool,
    is_debug: bool,
    is_additional_section: bool,
}

/// GetName: up to 8 bytes, stops at the first zero.
pub(crate) fn section_name(p: &[u8]) -> Vec<u8> {
    let n = p.iter().take(NAME_SIZE).position(|&c| c == 0).unwrap_or(NAME_SIZE.min(p.len()));
    p[..n].to_vec()
}

impl Section {
    fn parse(p: &[u8]) -> Self {
        let v_size = get_u32(p, 8);
        let p_size = get_u32(p, 16);
        Section {
            name: section_name(p),
            v_size,
            va: get_u32(p, 12),
            p_size,
            pa: get_u32(p, 20),
            flags: get_u32(p, 36),
            // v24.08: we extract only useful data (without extra padding bytes).
            extract_size: if v_size != 0 && v_size < p_size { v_size } else { p_size },
            ..Default::default()
        }
    }

    fn set_size_for_all(&mut self, size: u32) {
        self.p_size = size;
        self.v_size = size;
        self.extract_size = size;
    }

    fn update_total_size(&self, total: &mut u32) {
        let t = self.pa.wrapping_add(self.p_size);
        if *total < t {
            *total = t;
        }
    }

    fn named(name: &str) -> Self {
        Section { name: name.as_bytes().to_vec(), ..Default::default() }
    }
}

const ICON_HEADER_MAX: usize = 22;

/// CResItem.
#[derive(Clone, Copy)]
struct ResItem {
    type_: u32,
    id: u32,
    lang: u32,
    size: u32,
    offset: u32,
    header_size: u32,
    header: [u8; ICON_HEADER_MAX],
    enabled: bool,
}

impl ResItem {
    fn get_size(&self) -> u32 {
        self.size.wrapping_add(self.header_size)
    }
    fn is_bmp(&self) -> bool {
        self.type_ == 2
    }
    fn is_icon(&self) -> bool {
        self.type_ == 3
    }
    fn is_string(&self) -> bool {
        self.type_ == 6
    }
    fn is_rc_data(&self) -> bool {
        self.type_ == 10
    }
    fn is_version(&self) -> bool {
        self.type_ == 16
    }
    fn is_rc_data_or_unknown(&self) -> bool {
        self.is_rc_data() || self.type_ > 64
    }
}

/// CMixItem.
#[derive(Clone, Copy)]
struct MixItem {
    section_index: i32,
    resource_index: i32,
    string_index: i32,
    version_index: i32,
}

impl MixItem {
    fn new() -> Self {
        MixItem { section_index: -1, resource_index: -1, string_index: -1, version_index: -1 }
    }
    fn is_section_item(&self) -> bool {
        self.resource_index < 0 && self.string_index < 0 && self.version_index < 0
    }
}

/// CUsedBitmap.
#[derive(Default)]
struct UsedBitmap {
    buf: Vec<u8>,
}

impl UsedBitmap {
    fn alloc(&mut self, size: usize) {
        self.buf = vec![0u8; size.div_ceil(8)];
    }
    fn free(&mut self) {
        self.buf = Vec::new();
    }
    fn set_range(&mut self, from: usize, size: usize) -> bool {
        for i in 0..size {
            let pos = (from + i) >> 3;
            let mask = 1u8 << ((from + i) & 7);
            let b = self.buf[pos];
            if b & mask != 0 {
                return false;
            }
            self.buf[pos] = b | mask;
        }
        true
    }
}

#[derive(Clone, Copy)]
struct TableItem {
    offset: u32,
    id: u32,
}

/// Result of a sub-step that may return S_FALSE.
type Hr<T> = Result<Option<T>>;

// ---------------------------------------------------------------- handler

/// PE / COFF handler (NArchive::NPe::CHandler).
pub struct PeHandler {
    is_repro: bool,
    one_lang: bool,
    checksum_error: bool,
    sections_error: bool,
    stream: Option<InStreamRef>,
    sections: Vec<Section>,
    header: Header,
    coff_mode: bool,
    allow_tail: bool,
    total_size: u32,
    main_subfile: i32,
    mix_items: Vec<MixItem>,
    items: Vec<ResItem>,
    strings: Vec<StringItem>,
    version_files: Vec<(Vec<u8>, u32)>,
    version_full_string: String,
    version_short_string: String,
    original_filename: String,
    version_keys: Vec<(String, String)>,
    buf: Vec<u8>,
    resources_prefix: String,
    used_res: UsedBitmap,
    opt_header: OptHeader,
}

impl Default for PeHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl PeHandler {
    /// `CHandler()`: PE mode, tail not allowed.
    pub fn new() -> Self {
        Self::with_mode(false)
    }

    /// `CHandler(true)`: COFF object mode (tail allowed).
    pub fn new_coff() -> Self {
        Self::with_mode(true)
    }

    fn with_mode(coff_mode: bool) -> Self {
        PeHandler {
            is_repro: false,
            one_lang: false,
            checksum_error: false,
            sections_error: false,
            stream: None,
            sections: Vec::new(),
            header: Header::default(),
            coff_mode,
            allow_tail: coff_mode,
            total_size: 0,
            main_subfile: -1,
            mix_items: Vec::new(),
            items: Vec::new(),
            strings: Vec::new(),
            version_files: Vec::new(),
            version_full_string: String::new(),
            version_short_string: String::new(),
            original_filename: String::new(),
            version_keys: Vec::new(),
            buf: Vec::new(),
            resources_prefix: String::new(),
            used_res: UsedBitmap::default(),
            opt_header: OptHeader::default(),
        }
    }

    /// IArchiveAllowTail::AllowTail. 7-Zip's open code calls `AllowTail(true)` for every
    /// format with the kPreArc flag (PE, TE) before opening.
    pub fn set_allow_tail(&mut self, allow: bool) {
        self.allow_tail = allow;
    }

    fn is_opt(&self) -> bool {
        self.header.opt_header_size != 0
    }

    /// The handler's full archive property list (kArcProps) including user-defined entries.
    pub fn archive_prop_table(&self) -> &'static [ArcPropEntry] {
        PE_ARC_PROPS
    }

    /// GetArchiveProperty for a user-defined id (`kpidUserDefined + n`, see [`user_prop`]).
    pub fn user_archive_property(&self, id: u32) -> PropValue {
        use user_prop as u;
        if id == u::REPRO {
            return if self.is_repro { PropValue::U32(self.header.time) } else { PropValue::Empty };
        }
        if !self.is_opt() {
            return PropValue::Empty;
        }
        let o = &self.opt_header;
        match id {
            u::SECT_ALIGN => PropValue::U32(o.sect_align),
            u::FILE_ALIGN => PropValue::U32(o.file_align),
            u::LINKER_VER => Version { major: o.linker_ver_major as u16, minor: o.linker_ver_minor as u16 }.to_prop(),
            u::OS_VER => o.os_ver.to_prop(),
            u::IMAGE_VER => o.image_ver.to_prop(),
            u::SUBSYS_VER => o.subsys_ver.to_prop(),
            u::CODE_SIZE => PropValue::U32(o.code_size),
            u::INIT_DATA_SIZE => PropValue::U32(o.init_data_size),
            u::UNINIT_DATA_SIZE => PropValue::U32(o.uninit_data_size),
            u::IMAGE_SIZE => PropValue::U32(o.image_size),
            u::SUB_SYSTEM => PropValue::Str(type_to_string(SUB_SYSTEMS, o.sub_system as u32)),
            u::DLL_CHARACTS => PropValue::Str(flags_to_string(DLL_CHARACTS, o.dll_characts as u32)),
            u::STACK_RESERVE => PropValue::U64(o.stack_reserve),
            u::STACK_COMMIT => PropValue::U64(o.stack_commit),
            u::HEAP_RESERVE => PropValue::U64(o.heap_reserve),
            u::HEAP_COMMIT => PropValue::U64(o.heap_commit),
            _ => PropValue::Empty,
        }
    }

    /// User-defined archive properties that 7-Zip would print (non-empty, and not an empty
    /// string), in kArcProps order, with their names.
    pub fn user_archive_props(&self) -> Vec<(&'static str, PropValue)> {
        PE_ARC_PROPS
            .iter()
            .filter_map(|e| match *e {
                ArcPropEntry::User { id, name } => {
                    let v = self.user_archive_property(id);
                    (!v.is_empty() && v.as_str() != Some("")).then_some((name, v))
                }
                ArcPropEntry::Std(_) => None,
            })
            .collect()
    }

    fn get_archive_property(&self, prop: PropId) -> PropValue {
        match prop {
            PropId::PhySize => PropValue::U32(self.total_size),
            PropId::Comment => {
                let mut s = self.version_full_string.clone();
                s.push('\n');
                s.push_str("Data Directories: ");
                s.push_str(&self.opt_header.num_dir_items.to_string());
                s.push('\n');
                s.push('{');
                s.push('\n');
                let n = (self.opt_header.num_dir_items as usize).min(NUM_DIR_ITEMS_MAX);
                for i in 0..n {
                    let di = &self.opt_header.dir_items[i];
                    if di.va == 0 && di.size == 0 {
                        continue;
                    }
                    s.push_str("index=");
                    s.push_str(&i.to_string());
                    if i < DIR_NAMES.len() {
                        s.push_str(" name=");
                        s.push_str(DIR_NAMES[i]);
                    }
                    s.push_str(&format!(" VA=0x{:X}", di.va));
                    s.push_str(" Size=");
                    s.push_str(&di.size.to_string());
                    s.push('\n');
                }
                s.push('}');
                s.push('\n');
                PropValue::Str(s)
            }
            PropId::ShortComment => {
                if !self.version_short_string.is_empty() {
                    PropValue::Str(self.version_short_string.clone())
                } else {
                    PropValue::Str(pair_to_string(MACHINE_PAIRS, self.header.machine as u32))
                }
            }
            PropId::Name if !self.original_filename.is_empty() => PropValue::Str(self.original_filename.clone()),
            PropId::Warning if self.checksum_error => PropValue::Str("Checksum error".into()),
            PropId::WarningFlags if self.sections_error => PropValue::U32(error_flags::HEADERS_ERROR),
            PropId::Cpu => PropValue::Str(pair_to_string(MACHINE_PAIRS, self.header.machine as u32)),
            PropId::MTime | PropId::CTime if !self.is_repro => time_to_prop(self.header.time),
            PropId::Characts => PropValue::Str(flag_pairs_to_string(HEADER_CHARACTS, self.header.flags as u32)),
            PropId::MainSubfile if self.main_subfile >= 0 => PropValue::U32(self.main_subfile as u32),
            _ if self.is_opt() => {
                let o = &self.opt_header;
                match prop {
                    PropId::HeadersSize => PropValue::U32(o.headers_size),
                    PropId::Checksum => PropValue::U32(o.check_sum),
                    PropId::Extension => {
                        if self.header.is_dll() {
                            PropValue::Str("dll".into())
                        } else if o.is_sub_system_efi() {
                            PropValue::Str("efi".into())
                        } else {
                            PropValue::Empty
                        }
                    }
                    PropId::Bit64 if o.is_64bit() => PropValue::Bool(true),
                    PropId::Va => PropValue::U64(o.image_base),
                    _ => PropValue::Empty,
                }
            }
            _ => PropValue::Empty,
        }
    }

    /// ReadString: a length-prefixed UTF-16 string in the resource buffer.
    fn read_string(&self, offset: u32) -> Option<Vec<u16>> {
        let offset = offset as usize;
        if offset & 1 != 0 || offset >= self.buf.len() {
            return None;
        }
        let rem = self.buf.len() - offset;
        if rem < 2 {
            return None;
        }
        let len = get_u16(&self.buf, offset) as usize;
        if (rem - 2) / 2 < len {
            return None;
        }
        let src = &self.buf[offset + 2..];
        let mut out = Vec::with_capacity(len);
        for i in 0..len {
            let c = get_u16(src, i * 2);
            if c == 0 {
                break;
            }
            out.push(c);
        }
        Some(out)
    }

    fn add_res_name_to_string(&self, s: &mut String, id: u32) {
        if id & FLAG != 0
            && let Some(name) = self.read_string(id & MASK)
        {
            let q = b'"' as u16;
            let res: &[u16] = if name.len() > 1 && name[0] == q && *name.last().unwrap() == q {
                if name.len() != 2 { &name[1..name.len() - 1] } else { &[b'[' as u16, b']' as u16] }
            } else if !name.is_empty() {
                &name
            } else {
                &[b'[' as u16, b']' as u16]
            };
            s.push_str(&String::from_utf16_lossy(res));
            return;
        }
        s.push_str(&id.to_string());
    }

    fn add_lang_prefix(&self, s: &mut String, lang: u32) {
        if !self.one_lang {
            self.add_res_name_to_string(s, lang);
            s.push('/');
        }
    }

    fn get_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let mix = *self.mix_items.get(index as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
        let v = if mix.string_index >= 0 {
            let item = &self.strings[mix.string_index as usize];
            match prop {
                PropId::Path => {
                    let mut s = self.resources_prefix.clone();
                    self.add_lang_prefix(&mut s, item.lang);
                    s.push_str("string.txt");
                    PropValue::Str(s)
                }
                PropId::Size | PropId::PackSize => PropValue::U64(item.text.final_size() as u64),
                _ => PropValue::Empty,
            }
        } else if mix.version_index >= 0 {
            let (data, lang) = &self.version_files[mix.version_index as usize];
            match prop {
                PropId::Path => {
                    let mut s = self.resources_prefix.clone();
                    self.add_lang_prefix(&mut s, *lang);
                    s.push_str("version.txt");
                    PropValue::Str(s)
                }
                PropId::Size | PropId::PackSize => PropValue::U64(data.len() as u64),
                _ => PropValue::Empty,
            }
        } else if mix.resource_index >= 0 {
            let item = &self.items[mix.resource_index as usize];
            match prop {
                PropId::Path => {
                    let mut s = self.resources_prefix.clone();
                    self.add_lang_prefix(&mut s, item.lang);
                    match RES_TYPES.get(item.type_ as usize).copied().flatten() {
                        Some(p) => s.push_str(p),
                        None => self.add_res_name_to_string(&mut s, item.type_),
                    }
                    s.push('/');
                    self.add_res_name_to_string(&mut s, item.id);
                    if item.header_size != 0 {
                        if item.is_bmp() {
                            s.push_str(".bmp");
                        } else if item.is_icon() {
                            s.push_str(".ico");
                        }
                    }
                    PropValue::Str(s)
                }
                PropId::Size => PropValue::U64(item.get_size() as u64),
                PropId::PackSize => PropValue::U64(item.size as u64),
                _ => PropValue::Empty,
            }
        } else {
            let item = &self.sections[mix.section_index as usize];
            match prop {
                PropId::Path => {
                    let name: Vec<u8> = item.name.iter().map(|&c| if c == b'/' || c == b'\\' { b'_' } else { c }).collect();
                    // MultiByteToUnicodeString (ConvertUTF8ToUnicode on macOS)
                    PropValue::Str(crate::common::utf_convert::utf8_to_unicode(&name))
                }
                PropId::Size => PropValue::U64(item.extract_size as u64),
                PropId::PackSize => PropValue::U64(item.p_size as u64),
                PropId::VirtualSize => PropValue::U64(item.v_size as u64),
                PropId::Offset => PropValue::U32(item.pa),
                PropId::Va if item.is_real_sect => PropValue::U32(item.va),
                PropId::MTime | PropId::CTime if !self.is_repro => time_to_prop(if item.is_debug { item.time } else { self.header.time }),
                PropId::Characts if item.is_real_sect => {
                    const MY_IMAGE_SCN_ALIGN_MASK: u32 = 0x00F0_0000;
                    let mut s = flags_to_string(SECT_FLAGS, item.flags & !MY_IMAGE_SCN_ALIGN_MASK);
                    let align = (item.flags >> 20) & 0xF;
                    if align != 0 {
                        s.push_str(" align_");
                        s.push_str(&(1u32 << (align - 1)).to_string());
                    }
                    PropValue::Str(s)
                }
                PropId::ZerosTailIsAllowed if !item.is_real_sect => PropValue::Bool(true),
                _ => PropValue::Empty,
            }
        };
        Ok(v)
    }

    /// LoadDebugSections. Returns `Ok(None)` for S_FALSE.
    fn load_debug_sections(&mut self, stream: &InStreamRef) -> Hr<bool> {
        let mut there_is_section = false;
        let debug_link = self.opt_header.dir_items[DIR_LINK_DEBUG];
        if debug_link.size == 0 {
            return Ok(Some(false));
        }
        const ENTRY_SIZE: u32 = 28;
        let mut num_items = debug_link.size / ENTRY_SIZE;
        if num_items > 16 {
            return Ok(None);
        }
        // MAC's EFI file: numItems can be incorrect. Only first CDebugEntry entry is correct.
        if num_items * ENTRY_SIZE != debug_link.size && num_items > 1 {
            num_items = 1;
        }
        let mut pa: u64 = 0;
        let mut found = false;
        for sect in &self.sections {
            if sect.va <= debug_link.va && debug_link.va.wrapping_add(debug_link.size) <= sect.va.wrapping_add(sect.p_size) {
                pa = sect.pa as u64 + (debug_link.va - sect.va) as u64;
                found = true;
                break;
            }
        }
        if !found {
            // Exe for ARM requires S_OK
            return Ok(Some(false));
        }
        let mut buf = vec![0u8; debug_link.size as usize];
        if read_exact_false(stream, pa, &mut buf)?.is_none() {
            return Ok(None);
        }
        let mut off = 0usize;
        for i in 0..num_items {
            let p = &buf[off..];
            let de_time = get_u32(p, 4);
            let de_type = get_u32(p, 12);
            let de_size = get_u32(p, 16);
            let de_va = get_u32(p, 20);
            let de_pa = get_u32(p, 24);
            if de_size == 0 {
                // the original doesn't advance the entry pointer here
                continue;
            }
            if de_type == 0x10 {
                // IMAGE_DEBUG_TYPE_REPRO
                self.is_repro = true;
            }
            let total = de_pa.wrapping_add(de_size);
            if total > self.total_size {
                self.total_size = total;
                there_is_section = true;
                let mut sect = Section::named(&format!(".debug{i}"));
                sect.is_debug = true;
                sect.time = de_time;
                sect.va = de_va;
                sect.pa = de_pa;
                sect.set_size_for_all(de_size);
                self.sections.push(sect);
            }
            off += ENTRY_SIZE as usize;
        }
        Ok(Some(there_is_section))
    }

    /// ReadTable. `None` = S_FALSE.
    fn read_table(&mut self, mut offset: u32) -> Option<Vec<TableItem>> {
        if offset & 3 != 0 || offset as usize >= self.buf.len() {
            return None;
        }
        let rem = self.buf.len() - offset as usize;
        if rem < 16 {
            return None;
        }
        let num_name_items = get_u16(&self.buf, offset as usize + 12) as usize;
        let num_id_items = get_u16(&self.buf, offset as usize + 14) as usize;
        let num_items = num_name_items + num_id_items;
        if (rem - 16) / 8 < num_items {
            return None;
        }
        if !self.used_res.set_range(offset as usize, 16 + num_items * 8) {
            return None;
        }
        offset += 16;
        let mut items = Vec::with_capacity(num_items);
        for i in 0..num_items {
            let b = &self.buf[offset as usize..];
            let id = get_u32(b, 0);
            if (id & FLAG != 0) != (i < num_name_items) {
                return None;
            }
            items.push(TableItem { id, offset: get_u32(b, 4) });
            offset += 8;
        }
        Some(items)
    }

    fn check_item(&self, sect: &Section, item: &ResItem, offset: u64) -> bool {
        item.offset >= sect.va && offset <= self.buf.len() as u64 && self.buf.len() as u64 - offset >= item.size as u64
    }

    /// OpenResources. `Ok(false)` = S_FALSE.
    fn open_resources(&mut self, section_index: usize, stream: &InStreamRef, cb: &dyn OpenCallback) -> Result<bool> {
        let sect = self.sections[section_index].clone();
        let mut file_size = sect.p_size as usize;
        {
            let mut file_size_min = sect.p_size as usize;
            if sect.v_size < sect.p_size {
                file_size = sect.v_size as usize;
                file_size_min = file_size;
                let num_bits = self.opt_header.num_file_align_bits();
                if num_bits > 0 {
                    let mask = (1u32 << num_bits) - 1;
                    let end = (sect.v_size.wrapping_add(mask) & !mask) as usize;
                    if end > sect.v_size as usize {
                        file_size = if end <= sect.p_size as usize { end } else { sect.p_size as usize };
                    }
                }
            }
            if file_size > FILE_SIZE_MAX {
                return Ok(false);
            }
            cb.open_set_total(None, Some(file_size as u64));
            self.buf = vec![0u8; file_size];
            let mut pos = 0usize;
            while pos < file_size {
                cb.open_set_completed(None, Some(pos as u64))?;
                let rem = (file_size - pos).min(1 << 22);
                let n = stream.read_full_at(sect.pa as u64 + pos as u64, &mut self.buf[pos..pos + rem])?;
                if n == 0 {
                    if pos < file_size_min {
                        return Ok(false);
                    }
                    break;
                }
                pos += n;
            }
            // the rest of the buffer is already zero
        }

        self.used_res.alloc(file_size);
        let Some(spec_items) = self.read_table(0) else { return Ok(false) };
        self.one_lang = true;
        let mut strings_ok = true;
        let mut max_offset: u64 = 0;

        for item1 in &spec_items {
            if item1.offset & FLAG == 0 {
                return Ok(false);
            }
            let Some(spec_items2) = self.read_table(item1.offset & MASK) else { return Ok(false) };
            for item2 in &spec_items2 {
                if item2.offset & FLAG == 0 {
                    return Ok(false);
                }
                let Some(spec_items3) = self.read_table(item2.offset & MASK) else { return Ok(false) };
                let mut item = ResItem {
                    type_: item1.id,
                    id: item2.id,
                    lang: 0,
                    size: 0,
                    offset: 0,
                    header_size: 0,
                    header: [0; ICON_HEADER_MAX],
                    enabled: false,
                };
                for item3 in &spec_items3 {
                    if self.items.len() >= NUM_RES_ITEMS_MAX {
                        return Ok(false);
                    }
                    if item3.offset & FLAG != 0 {
                        return Ok(false);
                    }
                    let o3 = item3.offset as usize;
                    if o3 >= self.buf.len() || self.buf.len() - o3 < 16 {
                        return Ok(false);
                    }
                    let b = &self.buf[o3..];
                    item.lang = item3.id;
                    item.offset = get_u32(b, 0);
                    item.size = get_u32(b, 4);
                    if get_u32(b, 12) != 0 {
                        return Ok(false);
                    }
                    if self.one_lang
                        && let Some(last) = self.items.last()
                        && item.lang != last.lang
                    {
                        self.one_lang = false;
                    }
                    item.header_size = 0;

                    // size_t offset = item.Offset - sect.Va; (32-bit subtraction)
                    let offset = item.offset.wrapping_sub(sect.va) as u64;
                    if offset > max_offset {
                        max_offset = offset;
                    }
                    if offset + item.size as u64 > max_offset {
                        max_offset = offset + item.size as u64;
                    }

                    if self.check_item(&sect, &item, offset) {
                        let data = &self.buf[offset as usize..offset as usize + item.size as usize];
                        if item.is_bmp() {
                            item.header_size = set_bitmap_header(&mut item.header, data);
                        } else if item.is_icon() {
                            item.header_size = set_icon_header(&mut item.header, data);
                        } else if item.is_string() && strings_ok {
                            strings_ok = parse_string_res(&mut self.strings, item.id, item.lang, data);
                        }
                    }

                    if item.is_version() {
                        if offset > self.buf.len() as u64 || self.buf.len() as u64 - offset < item.size as u64 {
                            continue;
                        }
                        let mut f = TextFile::default();
                        if parse_version(&self.buf[offset as usize..], item.size, &mut f, &mut self.version_keys) {
                            let mut mix = MixItem::new();
                            mix.version_index = self.version_files.len() as i32;
                            mix.section_index = section_index as i32;
                            self.version_files.push((f.buf, item.lang));
                            self.mix_items.push(mix);
                            continue;
                        }
                    }
                    item.enabled = true;
                    self.items.push(item);
                }
            }
        }

        if strings_ok && !self.strings.is_empty() {
            for item in &mut self.items {
                if item.is_string() {
                    item.enabled = false;
                }
            }
            for i in 0..self.strings.len() {
                if self.strings[i].text.final_size() == 0 {
                    continue;
                }
                let mut mix = MixItem::new();
                mix.string_index = i as i32;
                mix.section_index = section_index as i32;
                self.mix_items.push(mix);
            }
        }

        self.used_res.free();

        // PSize can be much larger than VSize in some exe installers.
        if max_offset < sect.p_size as u64 {
            let end = file_size as u64;
            let mut i = max_offset;
            while i < end && self.buf[i as usize] == 0 {
                i += 1;
            }
            if i == end {
                max_offset = end;
            }
            let mut sect2 = Section::named(".rsrc_1");
            sect2.flags = 0;
            sect2.pa = sect.pa.wrapping_add(max_offset as u32);
            sect2.va = sect.va.wrapping_add(max_offset as u32);
            sect2.p_size = sect.p_size.wrapping_sub(max_offset as u32);
            if sect2.p_size != 0 {
                sect2.extract_size = sect2.p_size;
                sect2.v_size = sect2.p_size;
                sect2.time = 0;
                sect2.is_additional_section = true;
                self.sections.push(sect2);
            }
        }
        Ok(true)
    }

    fn close_resources(&mut self) {
        self.used_res.free();
        self.items.clear();
        self.strings.clear();
        self.version_files.clear();
        self.buf = Vec::new();
        self.version_full_string.clear();
        self.version_short_string.clear();
        self.original_filename.clear();
        self.version_keys.clear();
    }

    fn close_impl(&mut self) {
        self.total_size = 0;
        self.is_repro = false;
        self.checksum_error = false;
        self.sections_error = false;
        self.main_subfile = -1;
        self.stream = None;
        self.sections.clear();
        self.mix_items.clear();
        self.resources_prefix.clear();
        self.one_lang = false;
        self.header = Header::default();
        self.opt_header = OptHeader::default();
        self.close_resources();
    }

    /// Open2. `Ok(false)` = S_FALSE.
    fn open2(&mut self, stream: &InStreamRef, cb: &dyn OpenCallback) -> Result<bool> {
        let mut coff_offset = 0u32;
        if self.coff_mode {
            let mut h = [0u8; COFF_HEADER_SIZE as usize];
            if read_exact_false(stream, 0, &mut h)?.is_none() {
                return Ok(false);
            }
            match Header::parse_coff(&h) {
                Some(hd) => self.header = hd,
                None => return Ok(false),
            }
        } else {
            let pe_offset;
            {
                let mut h = [0u8; START_SIZE];
                if read_exact_false(stream, 0, &mut h)?.is_none() {
                    return Ok(false);
                }
                if h[0] != b'M' || h[1] != b'Z' {
                    return Ok(false);
                }
                pe_offset = get_u32(&h, 0x3C);
                if !check_pe_offset(pe_offset) {
                    return Ok(false);
                }
                coff_offset = pe_offset + 4;
            }
            let mut h = [0u8; PE_HEADER_SIZE as usize];
            if read_exact_false(stream, pe_offset as u64, &mut h)?.is_none() {
                return Ok(false);
            }
            match Header::parse_pe(&h) {
                Some(hd) => self.header = hd,
                None => return Ok(false),
            }
        }

        let opt_start = coff_offset + COFF_HEADER_SIZE;
        let buf_size = self.header.opt_header_size as u32 + self.header.num_sections as u32 * SECTION_SIZE;
        self.total_size = opt_start + buf_size;
        let mut buffer = vec![0u8; buf_size as usize];
        if read_exact_false(stream, opt_start as u64, &mut buffer)?.is_none() {
            return Ok(false);
        }

        if self.header.opt_header_size != 0 && !self.opt_header.parse(&buffer, self.header.opt_header_size as u32) {
            return Ok(false);
        }

        let mut pos = self.header.opt_header_size as usize;
        for i in 0..self.header.num_sections as usize {
            let mut sect = Section::parse(&buffer[pos..pos + SECTION_SIZE as usize]);
            pos += SECTION_SIZE as usize;
            sect.is_real_sect = true;
            if sect.name == b".reloc" {
                let dl = self.opt_header.dir_items[DIR_LINK_BASERELOC];
                if dl.va == sect.va && dl.size <= sect.p_size {
                    sect.extract_size = dl.size;
                }
            } else if sect.name == b".pdata" {
                let dl = self.opt_header.dir_items[DIR_LINK_EXCEPTION];
                if dl.va == sect.va && dl.size <= sect.p_size {
                    sect.extract_size = dl.size;
                }
            }
            if i != 0 {
                let prev = &self.sections[i - 1];
                if prev.pa < sect.pa && prev.pa.wrapping_add(prev.p_size) > sect.pa && sect.p_size != 0 && prev.p_size != 0 {
                    self.sections_error = true;
                }
            }
            self.sections.push(sect);
        }

        let mut total = self.total_size;
        for s in &self.sections {
            s.update_total_size(&mut total);
        }
        self.total_size = total;

        if self.is_opt() {
            let there_is_debug = match self.load_debug_sections(stream)? {
                None => return Ok(false),
                Some(b) => b,
            };

            let cert_link = self.opt_header.dir_items[DIR_LINK_CERTIFICATE];
            if cert_link.size != 0 {
                let mut sect = Section::named("CERTIFICATE");
                sect.va = 0;
                sect.pa = cert_link.va;
                sect.set_size_for_all(cert_link.size);
                sect.update_total_size(&mut self.total_size);
                self.sections.push(sect);
            }

            if there_is_debug {
                // sometime there is some data after debug section.
                const ALIGN: u32 = 1 << 12;
                let align_pos = self.total_size & (ALIGN - 1);
                if align_pos != 0 {
                    let size = ALIGN - align_pos;
                    let mut b = vec![0u8; ALIGN as usize];
                    let processed = stream.read_full_at(self.total_size as u64, &mut b[..size as usize])?;
                    let k = b[..processed].iter().position(|&c| c != 0).unwrap_or(processed);
                    if (processed as u32) < size && processed < 100 {
                        self.total_size = self.total_size.wrapping_add(processed as u32);
                    } else if (self.total_size.wrapping_add(k as u32) & 0x1FF) == 0 || (processed as u32) < size {
                        self.total_size = self.total_size.wrapping_add(k as u32);
                    }
                }
            }
        }

        if self.header.num_symbols > 0 && self.header.pointer_to_symbol_table >= opt_start {
            if self.header.num_symbols >= (1 << 24) {
                return Ok(false);
            }
            let mut size = self.header.num_symbols * 18;
            let mut b = [0u8; 4];
            if read_exact_false(stream, self.header.pointer_to_symbol_table as u64 + size as u64, &mut b)?.is_none() {
                return Ok(false);
            }
            let size2 = u32::from_le_bytes(b);
            if size2 >= (1 << 28) {
                return Ok(false);
            }
            size += size2;
            let mut sect = Section::named("COFF_SYMBOLS");
            sect.va = 0;
            sect.pa = self.header.pointer_to_symbol_table;
            sect.set_size_for_all(size);
            sect.update_total_size(&mut self.total_size);
            self.sections.push(sect);
        }

        {
            let mut sorted = self.sections.clone();
            sorted.sort_by(|a, b| a.pa.cmp(&b.pa).then(a.extract_size.cmp(&b.extract_size)));
            let mut limit: u32 = 1 << 12;
            let mut num = 0u32;
            for s in &sorted {
                if s.pa > limit {
                    let mut s2 = Section::named(&format!("[{num}]"));
                    num += 1;
                    s2.pa = limit;
                    s2.va = limit;
                    s2.set_size_for_all(s.pa - limit);
                    s2.is_additional_section = true;
                    self.sections.push(s2);
                    limit = s.pa;
                }
                let next = s.pa.wrapping_add(s.p_size);
                if next < s.pa {
                    break;
                }
                if next >= limit {
                    limit = next;
                }
            }
        }

        if self.is_opt() && self.opt_header.check_sum != 0 {
            let sum = calc_checksum(stream, self.total_size, opt_start + CHECKSUM_FIELD_OFFSET)?;
            self.checksum_error = sum != self.opt_header.check_sum;
        }

        if !self.allow_tail {
            let file_size = stream.size()?;
            if file_size > self.total_size as u64 {
                return Ok(false);
            }
        }

        let mut parse_resources = true;
        let mut main_size: u64 = 0;
        let mut main_size2: u64 = 0;

        let mut i = 0usize;
        while i < self.sections.len() {
            if self.is_opt() && parse_resources && self.sections[i].name == b".rsrc" {
                // 20.01: we try to parse only first copy of .rsrc section.
                parse_resources = false;
                let num_mix_items = self.mix_items.len();
                if self.open_resources(i, stream, cb)? {
                    // `UString = const char *`: bytes map 1:1 to code points (always ".rsrc" here)
                    let mut prefix = crate::common::utf_convert::ascii_to_unicode(&self.sections[i].name);
                    prefix.push('/');
                    self.resources_prefix = prefix;
                    for j in 0..self.items.len() {
                        let item = self.items[j];
                        if item.enabled {
                            let mut mix = MixItem::new();
                            mix.section_index = i as i32;
                            mix.resource_index = j as i32;
                            if item.is_rc_data_or_unknown() {
                                if item.size as u64 >= main_size {
                                    main_size2 = main_size;
                                    main_size = item.size as u64;
                                    self.main_subfile = self.mix_items.len() as i32;
                                } else if item.size as u64 >= main_size2 {
                                    main_size2 = item.size as u64;
                                }
                            }
                            self.mix_items.push(mix);
                        }
                    }
                    i += 1;
                    continue;
                }
                self.mix_items.truncate(num_mix_items);
                self.close_resources();
            }

            let sect = &self.sections[i];
            if sect.is_additional_section {
                if sect.p_size as u64 >= main_size {
                    main_size2 = main_size;
                    main_size = sect.p_size as u64;
                    self.main_subfile = self.mix_items.len() as i32;
                } else if sect.p_size as u64 >= main_size2 {
                    main_size2 = sect.p_size as u64;
                }
            }
            let mut mix = MixItem::new();
            mix.section_index = i as i32;
            self.mix_items.push(mix);
            i += 1;
        }

        if main_size2 >= (1 << 20) && main_size < main_size2 * 2 {
            self.main_subfile = -1;
        }

        for (i, mix) in self.mix_items.iter().enumerate() {
            if mix.string_index < 0 && mix.resource_index < 0 && self.sections[mix.section_index as usize].name == b"_winzip_" {
                self.main_subfile = i as i32;
                break;
            }
        }

        for (i, (k, v)) in self.version_keys.iter().enumerate() {
            if i != 0 {
                self.version_full_string.push('\n');
            }
            self.version_full_string.push_str(k);
            self.version_full_string.push_str(": ");
            self.version_full_string.push_str(v);
        }
        if let Some(k) = find_key(&self.version_keys, "OriginalFilename") {
            self.original_filename = self.version_keys[k].1.clone();
        }
        if let Some(k) = find_key(&self.version_keys, "FileDescription") {
            self.version_short_string = self.version_keys[k].1.clone();
        }
        if let Some(k) = find_key(&self.version_keys, "FileVersion") {
            self.version_short_string.push(' ');
            let v = self.version_keys[k].1.clone();
            self.version_short_string.push_str(&v);
        }
        Ok(true)
    }

    fn item_unpack_size(&self, mix: &MixItem) -> u64 {
        if mix.string_index >= 0 {
            self.strings[mix.string_index as usize].text.final_size() as u64
        } else if mix.version_index >= 0 {
            self.version_files[mix.version_index as usize].0.len() as u64
        } else if mix.resource_index >= 0 {
            self.items[mix.resource_index as usize].get_size() as u64
        } else {
            self.sections[mix.section_index as usize].extract_size as u64
        }
    }

    fn extract_impl(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let all: Vec<u32>;
        let indices: &[u32] = match indices {
            Some(i) => i,
            None => {
                all = (0..self.mix_items.len() as u32).collect();
                &all
            }
        };
        if indices.is_empty() {
            return Ok(());
        }
        let mut total = 0u64;
        for &i in indices {
            let mix = self.mix_items.get(i as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
            total += self.item_unpack_size(mix);
        }
        cb.set_total(total);
        let stream = self.stream.clone().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
        let ask_mode = if test { AskMode::Test } else { AskMode::Extract };
        let mut copy_buf: Vec<u8> = Vec::new();
        let mut completed = 0u64;
        for &index in indices {
            cb.set_completed(completed)?;
            let mix = self.mix_items[index as usize];
            let cur_size = self.item_unpack_size(&mix);
            let mut out = cb.get_stream(index, ask_mode)?;
            let mut is_ok = true;
            if !test && out.is_none() {
                completed += cur_size;
                continue;
            }
            cb.prepare(index, ask_mode)?;
            if mix.string_index >= 0 {
                if let Some(w) = out.as_mut() {
                    w.write_all(&self.strings[mix.string_index as usize].text.buf)?;
                }
            } else if mix.version_index >= 0 {
                if let Some(w) = out.as_mut() {
                    w.write_all(&self.version_files[mix.version_index as usize].0)?;
                }
            } else if mix.resource_index >= 0 {
                let sect = &self.sections[mix.section_index as usize];
                let item = &self.items[mix.resource_index as usize];
                let offset = item.offset.wrapping_sub(sect.va) as u64;
                if !self.check_item(sect, item, offset) {
                    is_ok = false;
                } else if let Some(w) = out.as_mut() {
                    if item.header_size != 0 {
                        w.write_all(&item.header[..item.header_size as usize])?;
                    }
                    w.write_all(&self.buf[offset as usize..offset as usize + item.size as usize])?;
                }
            } else {
                // CCopyCoder from the section's physical position
                let sect = &self.sections[mix.section_index as usize];
                let mut pos = sect.pa as u64;
                let mut rem = cur_size;
                if copy_buf.is_empty() {
                    copy_buf = vec![0u8; 1 << 17];
                }
                let mut copied = 0u64;
                while rem != 0 {
                    let want = (rem as usize).min(copy_buf.len());
                    let n = stream.read_full_at(pos, &mut copy_buf[..want])?;
                    if n == 0 {
                        break;
                    }
                    if let Some(w) = out.as_mut() {
                        w.write_all(&copy_buf[..n])?;
                    }
                    pos += n as u64;
                    rem -= n as u64;
                    copied += n as u64;
                    cb.set_completed(completed + copied)?;
                    if n < want {
                        break;
                    }
                }
                is_ok = copied == cur_size;
            }
            if let Some(w) = out.as_mut() {
                w.flush()?;
            }
            drop(out);
            cb.set_operation_result(index, if is_ok { OpResult::Ok } else { OpResult::DataError }, false)?;
            completed += cur_size;
        }
        cb.set_completed(completed)?;
        Ok(())
    }
}

/// ReadStream_FALSE at `pos`: `Ok(None)` if the stream ends early.
pub(crate) fn read_exact_false(stream: &InStreamRef, pos: u64, buf: &mut [u8]) -> Hr<()> {
    let n = stream.read_full_at(pos, buf)?;
    Ok((n == buf.len()).then_some(()))
}

fn check_pe_offset(pe: u32) -> bool {
    // ((pe & 7) == 0) is for most PE files. But there is unusual EFI-PE file that uses unaligned pe value.
    (0x40..=0x1000).contains(&pe)
}

/// IsArc_Pe.
pub fn is_arc_pe(p: &[u8]) -> IsArcResult {
    if p.len() < 2 {
        return IsArcResult::NeedMoreInput;
    }
    if p[0] != b'M' || p[1] != b'Z' {
        return IsArcResult::No;
    }
    if p.len() < START_SIZE {
        return IsArcResult::NeedMoreInput;
    }
    let pe = get_u32(p, 0x3C);
    if !check_pe_offset(pe) {
        return IsArcResult::No;
    }
    if (pe + PE_HEADER_SIZE) as usize > p.len() {
        return IsArcResult::NeedMoreInput;
    }
    if Header::parse_pe(&p[pe as usize..]).is_none() {
        return IsArcResult::No;
    }
    IsArcResult::Yes
}

/// IsArc_Coff.
pub fn is_arc_coff(p: &[u8]) -> IsArcResult {
    if p.len() < COFF_HEADER_SIZE as usize {
        return IsArcResult::NeedMoreInput;
    }
    if Header::parse_coff(p).is_none() {
        return IsArcResult::No;
    }
    IsArcResult::Yes
}

impl InArchive for PeHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close_impl();
        match self.open2(&stream, cb) {
            Ok(true) => {
                self.stream = Some(stream);
                Ok(())
            }
            Ok(false) => {
                self.close_impl();
                Err(SzError::NotArchive)
            }
            Err(e) => {
                self.close_impl();
                Err(e)
            }
        }
    }

    fn close(&mut self) {
        self.close_impl();
    }

    fn num_items(&self) -> u32 {
        self.mix_items.len() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        self.get_property(index, prop)
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(self.get_archive_property(prop))
    }

    fn item_prop_ids(&self) -> &[PropId] {
        ITEM_PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        STD_ARC_PROPS
    }

    fn user_archive_props(&self) -> Vec<(&'static str, PropValue)> {
        PeHandler::user_archive_props(self)
    }

    /// kArcProps order (the user-defined ids interleaved with the standard ones).
    fn archive_prop_layout(&self) -> Vec<PropSlot> {
        PE_ARC_PROPS
            .iter()
            .map(|e| match *e {
                ArcPropEntry::Std(p) => PropSlot::Std(p),
                ArcPropEntry::User { name, .. } => PropSlot::User(name),
            })
            .collect()
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        self.extract_impl(indices, test, cb)
    }

    /// GetStream.
    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        let mix = *self.mix_items.get(index as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
        let Some(stream) = self.stream.clone() else { return Ok(None) };
        let sect = &self.sections[mix.section_index as usize];
        if mix.is_section_item() {
            return Ok(Some(Arc::new(SubInStream::new(stream, sect.pa as u64, sect.extract_size as u64))));
        }
        let data: Vec<u8> = if mix.string_index >= 0 {
            self.strings[mix.string_index as usize].text.buf.clone()
        } else if mix.version_index >= 0 {
            self.version_files[mix.version_index as usize].0.clone()
        } else {
            let item = &self.items[mix.resource_index as usize];
            let offset = item.offset.wrapping_sub(sect.va) as u64;
            if !self.check_item(sect, item, offset) {
                return Err(SzError::Data(String::new())); // S_FALSE
            }
            let mut d = Vec::with_capacity(item.get_size() as usize);
            d.extend_from_slice(&item.header[..item.header_size as usize]);
            d.extend_from_slice(&self.buf[offset as usize..offset as usize + item.size as usize]);
            d
        };
        Ok(Some(Arc::new(MemInStream::new(data))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_strings() {
        assert_eq!(flag_pairs_to_string(HEADER_CHARACTS, 0x22), "Executable LargeAddress");
        assert_eq!(flag_pairs_to_string(HEADER_CHARACTS, 0x40), "0x40");
        assert_eq!(flags_to_string(DLL_CHARACTS, 0x8140), "Relocated NX-Compatible TerminalServerAware");
        assert_eq!(flags_to_string(SECT_FLAGS, 0x60000020), "Code Execute Read");
        assert_eq!(flags_to_string(SECT_FLAGS, 0x1), "0x1");
        assert_eq!(type_to_string(SUB_SYSTEMS, 4), "4");
        assert_eq!(pair_to_string(MACHINE_PAIRS, 0x8664), "x64");
        assert_eq!(pair_to_string(MACHINE_PAIRS, 7), "7");
    }

    #[test]
    fn checksum_small() {
        let data: Vec<u8> = (0..100u32).map(|i| i as u8).collect();
        let s: InStreamRef = Arc::new(MemInStream::new(data.clone()));
        // reference: 16-bit one's complement-ish fold as the original does
        let got = calc_checksum(&s, 100, 64).unwrap();
        let mut d = data.clone();
        d[64..68].fill(0);
        d.resize(112, 0);
        let mut sum2: u64 = d.chunks(4).map(|c| get_u32(c, 0) as u64).sum();
        sum2 = (sum2 as u32 as u64) + (sum2 >> 32);
        let sum3 = (sum2 as u32).wrapping_add((sum2 >> 32) as u32);
        let mut sum = (sum3 & 0xFFFF) + (sum3 >> 16);
        sum = (sum & 0xFFFF) + (sum >> 16);
        sum = (sum & 0xFFFF) + (sum >> 16);
        assert_eq!(got, sum + 100);
    }
}
