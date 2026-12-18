//! Port of 7z2606-src/CPP/7zip/Archive/MachoHandler.cpp: Mach-O executables / objects shown as
//! archives of segments and sections.

use crate::elf::prop_utils::{add_opt_spaced, flags_pairs_to_string, flags_to_string, type_to_string};
use crate::elf::read_false;
use crate::mub::cont::{extract_ranges, ExtractInfo};
use sz_core::registry::arc_flags;
use sz_core::{ArcInfo, ExtractCallback, InArchive, InStreamRef, OpResult, OpenCallback, PropId, PropValue, Result, SzError};

fn get32(p: &[u8], be: bool) -> u32 {
    let a = [p[0], p[1], p[2], p[3]];
    if be { u32::from_be_bytes(a) } else { u32::from_le_bytes(a) }
}
fn get64(p: &[u8], be: bool) -> u64 {
    let a: [u8; 8] = p[..8].try_into().unwrap();
    if be { u64::from_be_bytes(a) } else { u64::from_le_bytes(a) }
}

const CPU_ARCH_ABI64: u32 = 1 << 24;
const CPU_ARCH_ABI64_32: u32 = 1 << 25;
const CPU_ARCH_MASK_CPU: u32 = !(CPU_ARCH_ABI64 | CPU_ARCH_ABI64_32);

const CPU_TYPE_I386: u32 = 7;
const CPU_TYPE_ARM: u32 = 12;
const CPU_TYPE_PPC: u32 = 18;
const CPU_TYPE_AMD64: u32 = CPU_ARCH_ABI64 | CPU_TYPE_I386;
const CPU_TYPE_ARM64: u32 = CPU_ARCH_ABI64 | CPU_TYPE_ARM;
const CPU_TYPE_PPC64: u32 = CPU_ARCH_ABI64 | CPU_TYPE_PPC;
const CPU_TYPE_ARM64_32: u32 = CPU_ARCH_ABI64_32 | CPU_TYPE_ARM;

const CPU_SUBTYPE_MASK_FLAGS: u32 = 0xff00_0000;
const CPU_SUBTYPE_LIB64: u32 = 1 << 31;

/// k_CpuRecords: (type, subtype, name).
const CPU_RECORDS: &[(u32, u32, &str)] = &[
    (CPU_TYPE_ARM64, 0, "arm64"),
    (CPU_TYPE_ARM64, 1, "v8"),
    (CPU_TYPE_ARM64, 2, "e"),
    (CPU_TYPE_ARM64, 12, "e.x1"),
    (CPU_TYPE_ARM64_32, 1, "arm64_32"),
    (CPU_TYPE_AMD64, 3, "x64"),
    (CPU_TYPE_AMD64, 8, "h"),
    (CPU_TYPE_PPC64, 0, "ppc64"),
    (CPU_TYPE_PPC64, 100, "-970"),
    (CPU_TYPE_ARM, 0, "arm"),
    (CPU_TYPE_ARM, 1, "a500_arch"),
    (CPU_TYPE_ARM, 2, "a500"),
    (CPU_TYPE_ARM, 3, "a440"),
    (CPU_TYPE_ARM, 4, "m4"),
    (CPU_TYPE_ARM, 5, "v4t"),
    (CPU_TYPE_ARM, 6, "v6"),
    (CPU_TYPE_ARM, 7, "v5tej"),
    (CPU_TYPE_ARM, 8, "xscale"),
    (CPU_TYPE_ARM, 9, "v7"),
    (CPU_TYPE_ARM, 10, "v7f"),
    (CPU_TYPE_ARM, 11, "v7s"),
    (CPU_TYPE_ARM, 12, "v7k"),
    (CPU_TYPE_ARM, 13, "v8"),
    (CPU_TYPE_ARM, 14, "v6m"),
    (CPU_TYPE_ARM, 15, "v7m"),
    (CPU_TYPE_ARM, 16, "v7em"),
    (CPU_TYPE_ARM, 17, "v8m.main"),
    (CPU_TYPE_ARM, 18, "v8m.base"),
    (CPU_TYPE_ARM, 19, "v8.1m.main"),
    (CPU_TYPE_I386, 3, "x86"),
    (CPU_TYPE_I386, 4, "_i486"),
    (CPU_TYPE_I386, 0x84, "_i486sx"),
    (CPU_TYPE_I386, 5, "_pentium"),
    (CPU_TYPE_I386, 0x16, "_pentpro"),
    (CPU_TYPE_I386, 0x36, "_pentIIm3"),
    (CPU_TYPE_I386, 0x56, "_pentIIm5"),
    (CPU_TYPE_I386, 10, "_pentium4"),
    (CPU_TYPE_PPC, 0, "ppc"),
    (CPU_TYPE_PPC, 1, "601"),
    (CPU_TYPE_PPC, 2, "602"),
    (CPU_TYPE_PPC, 3, "603"),
    (CPU_TYPE_PPC, 4, "603e"),
    (CPU_TYPE_PPC, 5, "603ev"),
    (CPU_TYPE_PPC, 6, "604"),
    (CPU_TYPE_PPC, 7, "604e"),
    (CPU_TYPE_PPC, 8, "620"),
    (CPU_TYPE_PPC, 9, "750"),
    (CPU_TYPE_PPC, 10, "7400"),
    (CPU_TYPE_PPC, 11, "7450"),
    (CPU_TYPE_PPC, 100, "970"),
    (24, 0, "riscv"),
    (6, 1, "m68k"),
    (11, 0, "hppa"),
    (14, 0, "sparc"),
];

const LC_SEGMENT_32: u32 = 1;
const LC_SYMTAB: u32 = 2;
const LC_SEGMENT_64: u32 = 0x19;
const LC_UUID: u32 = 0x1b;
const LC_VERSION_MIN_MACOSX: u32 = 0x24;
const LC_VERSION_MIN_IPHONEOS: u32 = 0x25;
const LC_VERSION_MIN_TVOS: u32 = 0x2f;
const LC_VERSION_MIN_WATCHOS: u32 = 0x30;
const LC_SOURCE_VERSION: u32 = 0x2a;
const LC_BUILD_VERSION: u32 = 0x32;

const SECT_TYPE_MASK: u32 = 0x0000_00ff;
const SECT_ATTR_MASK: u32 = 0xffff_ff00;
const SECT_ATTR_ZEROFILL: u32 = 1;

const SECT_TYPES: &[&str] = &[
    "REGULAR",
    "ZEROFILL",
    "CSTRINGS",
    "4BYTE_LITERALS",
    "8BYTE_LITERALS",
    "LITERAL_POINTERS",
    "NON_LAZY_SYMBOL_POINTERS",
    "LAZY_SYMBOL_POINTERS",
    "SYMBOL_STUBS",
    "MOD_INIT_FUNC_POINTERS",
    "MOD_TERM_FUNC_POINTERS",
    "COALESCED",
    "GB_ZEROFILL",
    "INTERPOSING",
    "16BYTE_LITERALS",
    "DTRACE_DOF",
    "LAZY_DYLIB_SYMBOL_POINTERS",
    "THREAD_LOCAL_REGULAR",
    "THREAD_LOCAL_ZEROFILL",
    "THREAD_LOCAL_VARIABLES",
    "THREAD_LOCAL_VARIABLE_POINTERS",
    "THREAD_LOCAL_INIT_FUNCTION_POINTERS",
];

const K_TYPE_OBJECT: u32 = 1;
const K_TYPE_DYLIB: u32 = 6;
const K_TYPE_BUNDLE: u32 = 8;

const FILE_TYPES: &[&str] =
    &["0", "OBJECT", "EXECUTE", "FVMLIB", "CORE", "PRELOAD", "DYLIB", "DYLINKER", "BUNDLE", "DYLIB_STUB", "DSYM"];

const ARC_FLAGS: &[&str] = &[
    "NOUNDEFS",
    "INCRLINK",
    "DYLDLINK",
    "BINDATLOAD",
    "PREBOUND",
    "SPLIT_SEGS",
    "LAZY_INIT",
    "TWOLEVEL",
    "FORCE_FLAT",
    "NOMULTIDEFS",
    "NOFIXPREBINDING",
    "PREBINDABLE",
    "ALLMODSBOUND",
    "SUBSECTIONS_VIA_SYMBOLS",
    "CANONICAL",
    "WEAK_DEFINES",
    "BINDS_TO_WEAK",
    "ALLOW_STACK_EXECUTION",
    "ROOT_SAFE",
    "SETUID_SAFE",
    "NO_REEXPORTED_DYLIBS",
    "PIE",
    "DEAD_STRIPPABLE_DYLIB",
    "HAS_TLV_DESCRIPTORS",
    "NO_HEAP_EXECUTION",
];

const SECT_FLAGS: &[(u32, &str)] = &[
    (31, "PURE_INSTRUCTIONS"),
    (30, "NO_TOC"),
    (29, "STRIP_STATIC_SYMS"),
    (28, "NO_DEAD_STRIP"),
    (27, "LIVE_SUPPORT"),
    (26, "SELF_MODIFYING_CODE"),
    (25, "DEBUG"),
    (10, "SOME_INSTRUCTIONS"),
    (9, "EXT_RELOC"),
    (8, "LOC_RELOC"),
];

const SEGMENT_PROT: &[&str] = &["READ", "WRITE", "EXECUTE"];
const SEGMENT_FLAGS: &[&str] = &["SG_HIGHVM", "SG_FVMLIB", "SG_NORELOC", "SG_PROTECTED_VERSION_1", "SG_READ_ONLY"];

const PLATFORM_NAMES: &[&str] =
    &["", "MACOS", "IOS", "TVOS", "WATCHOS", "BRIDGEOS", "MACCATALYST", "IOSSIM", "TVOSSIM", "WATCHOSSIM", "DRIVERKIT"];
const TOOL_NAMES: &[&str] = &["", "CLANG", "SWIFT", "LD", "LLD"];

const K_NAME_SIZE: usize = 16;
const K_UUID_SIZE: usize = 16;
const MAX_COMMENT_LEN: usize = 1 << 12;

#[derive(Default, Clone, Copy)]
struct Segment {
    max_prot: u32,
    init_prot: u32,
    flags: u32,
}

#[derive(Default, Clone)]
struct Section {
    name: String,
    is_section: bool,
    seg_is_defined: bool,
    seg: Segment,
    va: u64,
    pa: u64,
    psize: u64,
    align: u32,
    flags: u32,
}

const ITEM_PROPS: &[PropId] =
    &[PropId::Path, PropId::Size, PropId::PackSize, PropId::Characts, PropId::Offset, PropId::Va, PropId::ClusterSize];
const ARC_PROPS: &[PropId] = &[
    PropId::Cpu,
    PropId::Bit64,
    PropId::BigEndian,
    PropId::Characts,
    PropId::Id,
    PropId::Comment,
    PropId::HeadersSize,
];

fn print_version(s: &mut String, name: &str, ver: u32) {
    s.push_str(name);
    s.push(' ');
    s.push_str(&(ver >> 16).to_string());
    s.push('.');
    s.push_str(&((ver >> 8) & 0xff).to_string());
    if ver & 0xff != 0 {
        s.push('.');
        s.push_str(&(ver & 0xff).to_string());
    }
    s.push('\n');
}

fn print_flags_string(res: &mut String, name: Option<&str>, names: &[&str], flags: u32) {
    let s = flags_to_string(names, flags);
    if !s.is_empty() {
        if let Some(n) = name {
            add_opt_spaced(res, n);
        }
        add_opt_spaced(res, &s);
    }
}

fn add_type_string_with_prefix(dest: &mut String, prefix: &str, table: &[&str], value: u32) {
    if let Some(p) = table.get(value as usize) {
        if !p.is_empty() {
            dest.push_str(p);
            return;
        }
    }
    dest.push_str(prefix);
    dest.push_str(&value.to_string());
}

/// GetCpuName (also used by the Mub handler).
pub fn get_cpu_name(cpu_type: u32, sub_type: u32) -> String {
    let mut s = String::new();
    let cpu32 = cpu_type & CPU_ARCH_MASK_CPU;
    let sub = sub_type & !CPU_SUBTYPE_MASK_FLAGS;
    let mut i_type: Option<usize> = None;
    let mut need_type = true;
    let mut need_sub_type = true;
    for (i, r) in CPU_RECORDS.iter().enumerate() {
        if r.0 == cpu_type {
            if r.1 == sub {
                need_sub_type = false;
            }
            if r.1 == sub || need_type {
                s.push_str(r.2);
            }
            need_type = false;
        }
        if r.0 == cpu32 && i_type.is_none() {
            i_type = Some(i);
        }
    }
    if need_type {
        match i_type {
            Some(i) => s.push_str(CPU_RECORDS[i].2),
            None => {
                s.push_str("cpu");
                s.push_str(&cpu32.to_string());
            }
        }
        if cpu_type & CPU_ARCH_ABI64 != 0 {
            s.push_str("_64");
        }
        if cpu_type & CPU_ARCH_ABI64_32 != 0 {
            s.push_str("_64_32");
        }
    }
    if need_sub_type {
        s.push_str("_r");
        s.push_str(&sub.to_string());
    }
    if sub_type & (CPU_SUBTYPE_MASK_FLAGS & !CPU_SUBTYPE_LIB64) != 0 {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        s.push_str("_caps_");
        s.push(HEX[(sub_type >> 28) as usize] as char);
        s.push(HEX[((sub_type >> 24) & 0xf) as usize] as char);
    } else if sub_type & CPU_SUBTYPE_LIB64 != 0 && cpu_type & CPU_ARCH_ABI64 == 0 {
        s.push_str("_lib64");
    }
    s
}

/// RawBeGuidToString.
fn raw_be_guid_to_string(g: &[u8]) -> String {
    let mut s = String::with_capacity(40);
    for (k, i) in (12u32..16 + 12).enumerate() {
        if i & 9 == 0 {
            s.push('-');
        }
        s.push_str(&format!("{:02X}", g[k]));
    }
    s
}

/// AddName: up to 16 chars, non-printable / slashes replaced with '_'.
fn add_name(dest: &mut String, name: &[u8]) {
    for &c in &name[..K_NAME_SIZE] {
        if c == 0 {
            break;
        }
        let c = if !(0x20..=0x7f).contains(&c) || c == b'/' || c == b'\\' { b'_' } else { c };
        dest.push(c as char);
    }
}

/// Mach-O handler (NArchive::NMacho::CHandler).
pub struct MachoHandler {
    stream: Option<InStreamRef>,
    sections: Vec<Section>,
    allow_tail: bool,
    be: bool,
    uuid_is_defined: bool,
    mode64: bool,
    cpu_type: u32,
    cpu_sub_type: u32,
    type_: u32,
    flags: u32,
    headers_size: u32,
    total_size: u64,
    comment: String,
    uuid: [u8; K_UUID_SIZE],
}

impl Default for MachoHandler {
    fn default() -> Self {
        Self::new()
    }
}

macro_rules! not_arc {
    () => {
        return Err(SzError::NotArchive)
    };
}

impl MachoHandler {
    /// `allow_tail` defaults to `true`: 7-Zip's opener calls AllowTail(true) for kPreArc formats.
    pub fn new() -> Self {
        MachoHandler {
            stream: None,
            sections: Vec::new(),
            allow_tail: true,
            be: false,
            uuid_is_defined: false,
            mode64: false,
            cpu_type: 0,
            cpu_sub_type: 0,
            type_: 0,
            flags: 0,
            headers_size: 0,
            total_size: 0,
            comment: String::new(),
            uuid: [0; K_UUID_SIZE],
        }
    }

    /// IArchiveAllowTail::AllowTail.
    pub fn set_allow_tail(&mut self, allow: bool) {
        self.allow_tail = allow;
    }

    fn add_spec_section(&mut self, addr: u32, size: u32, name: &str) {
        self.sections.push(Section {
            name: name.to_string(),
            va: addr as u64,
            pa: addr as u64,
            psize: size as u64,
            ..Default::default()
        });
    }

    fn open2(&mut self, stream: &InStreamRef) -> Result<()> {
        const K_START_HEADER_SIZE: usize = 7 * 4;
        let mut hdr = [0u8; K_START_HEADER_SIZE + 4];
        read_false(stream, 0, &mut hdr[..K_START_HEADER_SIZE])?;
        let be = (u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) >> 4) & 1 != 0;
        self.be = be;
        let h = |i: usize| get32(&hdr[i * 4..], be);
        let mode64 = h(0).wrapping_sub(0xFEEDFACE);
        if mode64 >= 2 {
            not_arc!();
        }
        self.mode64 = mode64 != 0;
        let mut num_commands = h(4);
        let commands_size = h(5);
        if num_commands == 0 || commands_size > (1 << 20) || num_commands > commands_size / 8 {
            not_arc!();
        }
        self.cpu_type = h(1);
        self.cpu_sub_type = h(2);
        self.type_ = h(3);
        self.flags = h(6);

        let start_header_size = K_START_HEADER_SIZE + 4 * mode64 as usize;
        self.headers_size = (start_header_size as u32) + commands_size;
        self.total_size = self.headers_size as u64;
        let mut buffer = vec![0u8; self.headers_size as usize];
        read_false(stream, K_START_HEADER_SIZE as u64, &mut buffer[K_START_HEADER_SIZE..])?;

        let mut off = start_header_size;
        let mut size = commands_size;
        loop {
            if size < 8 {
                not_arc!();
            }
            let buf = &buffer[off..];
            let cmd = get32(buf, be);
            let cmd_size = get32(&buf[4..], be);
            if cmd_size & (mode64 * 4 + 3) != 0 || cmd_size < 8 || size < cmd_size {
                not_arc!();
            }
            let buf = &buf[..cmd_size as usize];

            if cmd == LC_SEGMENT_32 || cmd == LC_SEGMENT_64 {
                let mut offs: u32 = if cmd == LC_SEGMENT_64 { 0x48 } else { 0x38 };
                if cmd_size < offs {
                    not_arc!();
                }
                let (vm_addr, vm_size, ph_addr, ph_size);
                if cmd == LC_SEGMENT_64 {
                    if mode64 == 0 {
                        not_arc!();
                    }
                    vm_addr = get64(&buf[0x18..], be);
                    vm_size = get64(&buf[0x20..], be);
                    ph_addr = get64(&buf[0x28..], be);
                    ph_size = get64(&buf[0x30..], be);
                } else {
                    vm_addr = get32(&buf[0x18..], be) as u64;
                    vm_size = get32(&buf[0x1C..], be) as u64;
                    ph_addr = get32(&buf[0x20..], be) as u64;
                    ph_size = get32(&buf[0x24..], be) as u64;
                }
                {
                    let total = ph_addr.wrapping_add(ph_size);
                    if total < ph_addr || total >= 1u64 << 62 {
                        not_arc!();
                    }
                    if self.total_size < total {
                        self.total_size = total;
                    }
                }
                let sw = (offs - 16) as usize;
                let seg_words = [get32(&buf[sw..], be), get32(&buf[sw + 4..], be), get32(&buf[sw + 8..], be), get32(&buf[sw + 12..], be)];
                let mut num_sections = seg_words[2];
                if num_sections > (1 << 8) {
                    not_arc!();
                }
                loop {
                    let mut sect = Section {
                        seg_is_defined: true,
                        seg: Segment { max_prot: seg_words[0], init_prot: seg_words[1], flags: seg_words[3] },
                        ..Default::default()
                    };
                    add_name(&mut sect.name, &buf[8..]);
                    if num_sections == 0 {
                        sect.va = vm_addr;
                        sect.pa = ph_addr;
                        sect.psize = ph_size;
                        let _ = vm_size;
                        self.sections.push(sect);
                        break;
                    }
                    let p_off = offs as usize;
                    let head_size: u32 = if cmd == LC_SEGMENT_64 { 0x50 } else { 0x44 };
                    offs += head_size;
                    if offs > cmd_size {
                        not_arc!();
                    }
                    let p = &buf[p_off..];
                    sect.is_section = true;
                    let vsize;
                    let d;
                    if cmd == LC_SEGMENT_64 {
                        sect.va = get64(&p[0x20..], be);
                        vsize = get64(&p[0x28..], be);
                        d = 0x30;
                    } else {
                        sect.va = get32(&p[0x20..], be) as u64;
                        vsize = get32(&p[0x24..], be) as u64;
                        d = 0x28;
                    }
                    sect.pa = get32(&p[d..], be) as u64;
                    sect.align = get32(&p[d + 4..], be);
                    sect.flags = get32(&p[d + 16..], be);
                    sect.psize = if sect.flags & SECT_TYPE_MASK == SECT_ATTR_ZEROFILL { 0 } else { vsize };
                    sect.name.clear();
                    add_name(&mut sect.name, &p[K_NAME_SIZE..]);
                    add_name(&mut sect.name, p);
                    self.sections.push(sect);
                    num_sections -= 1;
                    if num_sections == 0 {
                        break;
                    }
                }
                if offs != cmd_size {
                    not_arc!();
                }
            } else if cmd == LC_SYMTAB {
                if cmd_size != 6 * 4 {
                    not_arc!();
                }
                let symoff = get32(&buf[8..], be);
                let nsyms = get32(&buf[12..], be);
                let stroff = get32(&buf[16..], be);
                let strsize = get32(&buf[20..], be);
                let record_size = 12 + 4 * mode64;
                let table_size = record_size.wrapping_mul(nsyms);
                if table_size / record_size != nsyms {
                    not_arc!();
                }
                let end1 = symoff.wrapping_add(table_size);
                if end1 < symoff {
                    not_arc!();
                }
                let end2 = stroff.wrapping_add(strsize);
                if end2 < stroff {
                    not_arc!();
                }
                let end = end1.max(end2) as u64;
                if self.total_size < end {
                    self.total_size = end;
                    self.add_spec_section(symoff, table_size, "_SYMTAB_TABLE");
                    self.add_spec_section(stroff, strsize, "_SYMTAB_STRINGS");
                }
            } else if cmd == LC_BUILD_VERSION {
                const FIXED_SIZE: u32 = 4 * 6;
                if cmd_size < FIXED_SIZE {
                    not_arc!();
                }
                if self.comment.len() < MAX_COMMENT_LEN {
                    let w = |i: usize| get32(&buf[8 + i * 4..], be);
                    let s = &mut self.comment;
                    s.push_str("BUILD_VERSION:\n");
                    add_type_string_with_prefix(s, "platform_", PLATFORM_NAMES, w(0));
                    print_version(s, "", w(1));
                    print_version(s, "sdk", w(2));
                    let mut ntools = w(3);
                    if (cmd_size - FIXED_SIZE) / 8 != ntools {
                        not_arc!();
                    }
                    ntools = ntools.min(32);
                    for i in 0..ntools as usize {
                        let o = FIXED_SIZE as usize + i * 8;
                        add_type_string_with_prefix(s, "tool_", TOOL_NAMES, get32(&buf[o..], be));
                        print_version(s, "", get32(&buf[o + 4..], be));
                    }
                }
            } else if cmd == LC_SOURCE_VERSION {
                if cmd_size != 4 * 4 {
                    not_arc!();
                }
                if self.comment.len() < MAX_COMMENT_LEN {
                    let s = &mut self.comment;
                    s.push_str("SOURCE_VERSION: ");
                    let v64 = get64(&buf[8..], be);
                    s.push_str(&((v64 >> 40) as u32).to_string());
                    s.push_str(&format!(".{}", ((v64 >> 30) as u32) & 0x3ff));
                    let mut v = v64 as u32;
                    v &= (1 << 30) - 1;
                    if v != 0 {
                        s.push_str(&format!(".{}", v >> 20));
                        v &= (1 << 20) - 1;
                        if v != 0 {
                            s.push_str(&format!(".{}", v >> 10));
                            v &= (1 << 10) - 1;
                            if v != 0 {
                                s.push_str(&format!(".{v}"));
                            }
                        }
                    }
                    s.push('\n');
                }
            } else if cmd == LC_UUID {
                if cmd_size != 8 + K_UUID_SIZE as u32 {
                    not_arc!();
                }
                self.uuid.copy_from_slice(&buf[8..8 + K_UUID_SIZE]);
                self.uuid_is_defined = true;
            } else {
                let os = match cmd {
                    LC_VERSION_MIN_MACOSX => Some("MACOS"),
                    LC_VERSION_MIN_IPHONEOS => Some("IOS"),
                    LC_VERSION_MIN_TVOS => Some("TVOS"),
                    LC_VERSION_MIN_WATCHOS => Some("WATCHOS"),
                    _ => None,
                };
                if let Some(os) = os {
                    if cmd_size != 4 * 4 {
                        not_arc!();
                    }
                    if self.comment.len() < MAX_COMMENT_LEN {
                        let s = &mut self.comment;
                        s.push_str("VERSION_MIN:\n");
                        print_version(s, os, get32(&buf[8..], be));
                        print_version(s, "sdk", get32(&buf[12..], be));
                    }
                }
            }
            off += cmd_size as usize;
            size -= cmd_size;
            num_commands -= 1;
            if num_commands == 0 {
                break;
            }
        }
        if size != 0 {
            not_arc!();
        }
        Ok(())
    }
}

impl InArchive for MachoHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, _cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        self.open2(&stream)?;
        if !self.allow_tail {
            let file_size = stream.size()?;
            if file_size > self.total_size {
                return Err(SzError::NotArchive);
            }
        }
        self.stream = Some(stream);
        Ok(())
    }

    fn close(&mut self) {
        self.uuid_is_defined = false;
        self.comment.clear();
        self.total_size = 0;
        self.stream = None;
        self.sections.clear();
    }

    fn num_items(&self) -> u32 {
        self.sections.len() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let item = self.sections.get(index as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
        Ok(match prop {
            PropId::Path => PropValue::Str(item.name.clone()),
            PropId::Size | PropId::PackSize => PropValue::U64(item.psize),
            PropId::Characts => {
                let mut res = String::new();
                if item.is_section {
                    let s = type_to_string(SECT_TYPES, item.flags & SECT_TYPE_MASK);
                    if !s.is_empty() {
                        add_opt_spaced(&mut res, "sect_type:");
                        add_opt_spaced(&mut res, &s);
                    }
                    let s = flags_pairs_to_string(SECT_FLAGS, item.flags & SECT_ATTR_MASK);
                    if !s.is_empty() {
                        add_opt_spaced(&mut res, "sect_flags:");
                        add_opt_spaced(&mut res, &s);
                    }
                }
                if item.seg_is_defined {
                    let seg = &item.seg;
                    print_flags_string(&mut res, Some("seg_flags:"), SEGMENT_FLAGS, seg.flags);
                    print_flags_string(&mut res, Some("max_prot:"), SEGMENT_PROT, seg.max_prot);
                    print_flags_string(&mut res, Some("init_prot:"), SEGMENT_PROT, seg.init_prot);
                }
                if res.is_empty() { PropValue::Empty } else { PropValue::Str(res) }
            }
            PropId::Offset => PropValue::U64(item.pa),
            PropId::Va => PropValue::U64(item.va),
            PropId::ClusterSize => PropValue::U32(1u32.wrapping_shl(item.align)),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::ShortComment | PropId::Cpu => PropValue::Str(get_cpu_name(self.cpu_type, self.cpu_sub_type)),
            PropId::Characts => {
                let mut res = type_to_string(FILE_TYPES, self.type_);
                print_flags_string(&mut res, None, ARC_FLAGS, self.flags);
                PropValue::Str(res)
            }
            PropId::PhySize => PropValue::U64(self.total_size),
            PropId::HeadersSize => PropValue::U32(self.headers_size),
            PropId::Bit64 if self.mode64 => PropValue::Bool(true),
            PropId::BigEndian if self.be => PropValue::Bool(true),
            PropId::Extension => match self.type_ {
                K_TYPE_OBJECT => PropValue::Str("o".into()),
                K_TYPE_BUNDLE => PropValue::Str("bundle".into()),
                K_TYPE_DYLIB => PropValue::Str("dylib".into()),
                _ => PropValue::Empty,
            },
            PropId::Comment if !self.comment.is_empty() => PropValue::Str(self.comment.clone()),
            PropId::Id if self.uuid_is_defined => PropValue::Str(raw_be_guid_to_string(&self.uuid)),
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
        let Some(stream) = self.stream.clone() else { return Ok(()) };
        let info = |index: u32| {
            let s = &self.sections[index as usize];
            ExtractInfo { pos: s.pa, size: s.psize, result: OpResult::Ok }
        };
        extract_ranges(&stream, indices, self.num_items(), test, cb, &info, OpResult::DataError)
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(MachoHandler::new())
}

const SIGNATURES: &[&[u8]] =
    &[&[0xCE, 0xFA, 0xED, 0xFE], &[0xCF, 0xFA, 0xED, 0xFE], &[0xFE, 0xED, 0xFA, 0xCE], &[0xFE, 0xED, 0xFA, 0xCF]];

/// REGISTER_ARC_I("MachO", "macho", NULL, 0xDF, k_Signature, 0, kMultiSignature | kPreArc, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "MachO",
        ext: "macho",
        add_ext: "",
        id: 0xDF,
        signatures: SIGNATURES,
        signature_offset: 0,
        flags: arc_flags::MULTI_SIGNATURE | arc_flags::PRE_ARC,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cpu_names() {
        assert_eq!(get_cpu_name(CPU_TYPE_ARM64, 2 | 0x8000_0000), "arm64e");
        assert_eq!(get_cpu_name(CPU_TYPE_AMD64, 3), "x64");
        assert_eq!(get_cpu_name(CPU_TYPE_ARM64, 12), "arm64e.x1");
        assert_eq!(get_cpu_name(CPU_TYPE_I386, 3), "x86");
        assert_eq!(get_cpu_name(99, 0), "cpu99_r0");
        assert_eq!(get_cpu_name(CPU_TYPE_ARM64, 0x8100_0002), "arm64e_caps_81");
    }
}
