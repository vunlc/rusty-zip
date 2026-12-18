//! Port of 7z2606-src/CPP/7zip/Archive/ElfHandler.cpp: ELF executables / objects shown as
//! archives of segments (executables without section table) or sections.

pub(crate) mod prop_utils;

use crate::mub::cont::{ExtractInfo, extract_ranges};
use prop_utils::{astring_to_string, flags_pairs_to_string, flags_to_string, type_pair_to_string, type_to_string};
use sz_core::error::error_flags;
use sz_core::registry::arc_flags;
use sz_core::{ArcInfo, ExtractCallback, InArchive, InStreamRef, OpResult, OpenCallback, PropId, PropSlot, PropValue, Result, SzError};

fn get16(p: &[u8], be: bool) -> u16 {
    let a = [p[0], p[1]];
    if be { u16::from_be_bytes(a) } else { u16::from_le_bytes(a) }
}
fn get32(p: &[u8], be: bool) -> u32 {
    let a = [p[0], p[1], p[2], p[3]];
    if be { u32::from_be_bytes(a) } else { u32::from_le_bytes(a) }
}
fn get64(p: &[u8], be: bool) -> u64 {
    let a: [u8; 8] = p[..8].try_into().unwrap();
    if be { u64::from_be_bytes(a) } else { u64::from_le_bytes(a) }
}

const ELF_CLASS_32: u8 = 1;
const ELF_CLASS_64: u8 = 2;
const ELF_DATA_2LSB: u8 = 1;
const ELF_DATA_2MSB: u8 = 2;

const K_HEADER_SIZE32: u16 = 0x34;
const K_HEADER_SIZE64: u16 = 0x40;
const K_SEGMENT_SIZE32: u16 = 0x20;
const K_SEGMENT_SIZE64: u16 = 0x38;
const K_SECTION_SIZE32: u16 = 0x28;
const K_SECTION_SIZE64: u16 = 0x40;

#[derive(Default, Clone)]
struct Header {
    mode64: bool,
    be: bool,
    os: u8,
    type_: u16,
    machine: u16,
    prog_offset: u64,
    sect_offset: u64,
    flags: u32,
    header_size: u16,
    segment_entry_size: u16,
    num_segments: u16,
    section_entry_size: u16,
    num_sections: u16,
    names_sect_index: u16,
}

impl Header {
    fn parse(&mut self, p: &[u8]) -> bool {
        self.mode64 = match p[4] {
            ELF_CLASS_32 => false,
            ELF_CLASS_64 => true,
            _ => return false,
        };
        let be = match p[5] {
            ELF_DATA_2LSB => false,
            ELF_DATA_2MSB => true,
            _ => return false,
        };
        self.be = be;
        if p[6] != 1 {
            return false;
        }
        self.os = p[7];
        if p[9..16].iter().any(|&b| b != 0) {
            return false;
        }
        self.type_ = get16(&p[0x10..], be);
        self.machine = get16(&p[0x12..], be);
        if get32(&p[0x14..], be) != 1 {
            return false;
        }
        let q;
        if self.mode64 {
            self.prog_offset = get64(&p[0x20..], be);
            self.sect_offset = get64(&p[0x28..], be);
            q = &p[0x30..];
            if self.prog_offset & 7 != 0 || self.sect_offset & 7 != 0 {
                return false;
            }
        } else {
            self.prog_offset = get32(&p[0x1C..], be) as u64;
            self.sect_offset = get32(&p[0x20..], be) as u64;
            q = &p[0x24..];
            if self.prog_offset & 3 != 0 || self.sect_offset & 3 != 0 {
                return false;
            }
        }
        self.flags = get32(q, be);
        self.header_size = get16(&q[4..], be);
        if self.header_size != if self.mode64 { K_HEADER_SIZE64 } else { K_HEADER_SIZE32 } {
            return false;
        }
        self.segment_entry_size = get16(&q[6..], be);
        self.num_segments = get16(&q[8..], be);
        self.section_entry_size = get16(&q[10..], be);
        self.num_sections = get16(&q[12..], be);
        self.names_sect_index = get16(&q[14..], be);

        let hs = self.header_size as u64;
        if self.prog_offset < hs && (self.prog_offset != 0 || self.num_segments != 0) {
            return false;
        }
        if self.sect_offset < hs && (self.sect_offset != 0 || self.num_sections != 0) {
            return false;
        }
        if self.segment_entry_size == 0 {
            if self.num_segments != 0 {
                return false;
            }
        } else if self.segment_entry_size != if self.mode64 { K_SEGMENT_SIZE64 } else { K_SEGMENT_SIZE32 } {
            return false;
        }
        if self.section_entry_size == 0 {
            if self.num_sections != 0 {
                return false;
            }
        } else if self.section_entry_size != if self.mode64 { K_SECTION_SIZE64 } else { K_SECTION_SIZE32 } {
            return false;
        }
        true
    }

    fn headers_size(&self) -> u32 {
        self.header_size as u32
            + self.num_segments as u32 * self.segment_entry_size as u32
            + self.num_sections as u32 * self.section_entry_size as u32
    }
}

const PT_PHDR: u32 = 6;
const PT_GNU_STACK: u32 = 0x6474_e551;

const SEGMENT_TYPES: &[(u32, &str)] = &[
    (0, "Unused"),
    (1, "Loadable segment"),
    (2, "Dynamic linking tables"),
    (3, "Program interpreter path name"),
    (4, "Note section"),
    (5, "SHLIB"),
    (6, "Program header table"),
    (7, "TLS"),
    (0x6474e550, "GNU_EH_FRAME"),
    (PT_GNU_STACK, "GNU_STACK"),
    (0x6474e552, "GNU_RELRO"),
];

const SEGMENT_FLAGS: &[&str] = &["Execute", "Write", "Read"];

#[derive(Default, Clone, Copy)]
struct Segment {
    type_: u32,
    flags: u32,
    offset: u64,
    va: u64,
    size: u64,
    vsize: u64,
}

impl Segment {
    fn update_total_size(&self, total: &mut u64) {
        let t = self.offset.wrapping_add(self.size);
        if *total < t {
            *total = t;
        }
    }
    fn parse(p: &[u8], mode64: bool, be: bool) -> Segment {
        let mut s = Segment { type_: get32(p, be), ..Default::default() };
        if mode64 {
            s.flags = get32(&p[4..], be);
            s.offset = get64(&p[8..], be);
            s.va = get64(&p[0x10..], be);
            s.size = get64(&p[0x20..], be);
            s.vsize = get64(&p[0x28..], be);
        } else {
            s.offset = get32(&p[4..], be) as u64;
            s.va = get32(&p[8..], be) as u64;
            s.size = get32(&p[0x10..], be) as u64;
            s.vsize = get32(&p[0x14..], be) as u64;
            s.flags = get32(&p[0x18..], be);
        }
        s
    }
}

const SHN_UNDEF: u32 = 0;
const SHT_NOBITS: u32 = 8;

const SECT_TYPES: &[(u32, &str)] = &[
    (0, "NULL"),
    (1, "PROGBITS"),
    (2, "SYMTAB"),
    (3, "STRTAB"),
    (4, "RELA"),
    (5, "HASH"),
    (6, "DYNAMIC"),
    (7, "NOTE"),
    (8, "NOBITS"),
    (9, "REL"),
    (10, "SHLIB"),
    (11, "DYNSYM"),
    (12, "UNKNOWN12"),
    (13, "UNKNOWN13"),
    (14, "INIT_ARRAY"),
    (15, "FINI_ARRAY"),
    (16, "PREINIT_ARRAY"),
    (17, "GROUP"),
    (18, "SYMTAB_SHNDX"),
    (0x6ffffff5, "GNU_ATTRIBUTES"),
    (0x6ffffff6, "GNU_HASH"),
    (0x6ffffffd, "GNU_verdef"),
    (0x6ffffffe, "GNU_verneed"),
    (0x6fffffff, "GNU_versym"),
    (0x70000001, "ARM_EXIDX"),
    (0x70000002, "ARM_PREEMPTMAP"),
    (0x70000003, "ARM_ATTRIBUTES"),
    (0x70000004, "ARM_DEBUGOVERLAY"),
    (0x70000005, "ARM_OVERLAYSECTION"),
];

const SECTION_FLAGS: &[(u32, &str)] = &[
    (0, "WRITE"),
    (1, "ALLOC"),
    (2, "EXECINSTR"),
    (4, "MERGE"),
    (5, "STRINGS"),
    (6, "INFO_LINK"),
    (7, "LINK_ORDER"),
    (8, "OS_NONCONFORMING"),
    (9, "GROUP"),
    (10, "TLS"),
    (11, "COMPRESSED"),
    (12, "DP_SECTION"),
    (13, "XCORE_SHF_CP_SECTION"),
    (28, "64_LARGE"),
];

#[derive(Default, Clone, Copy)]
struct Section {
    name: u32,
    type_: u32,
    flags: u64,
    va: u64,
    offset: u64,
    vsize: u64,
    link: u32,
    info: u32,
    ent_size: u64,
}

impl Section {
    fn get_size(&self) -> u64 {
        if self.type_ == SHT_NOBITS { 0 } else { self.vsize }
    }
    fn update_total_size(&self, total: &mut u64) {
        let t = self.offset.wrapping_add(self.get_size());
        if *total < t {
            *total = t;
        }
    }
    fn parse(p: &[u8], mode64: bool, be: bool) -> Option<Section> {
        let mut s = Section { name: get32(p, be), type_: get32(&p[4..], be), ..Default::default() };
        if mode64 {
            s.flags = get64(&p[0x08..], be);
            s.va = get64(&p[0x10..], be);
            s.offset = get64(&p[0x18..], be);
            s.vsize = get64(&p[0x20..], be);
            s.link = get32(&p[0x28..], be);
            s.info = get32(&p[0x2C..], be);
            s.ent_size = get64(&p[0x38..], be);
        } else {
            s.flags = get32(&p[0x08..], be) as u64;
            s.va = get32(&p[0x0C..], be) as u64;
            s.offset = get32(&p[0x10..], be) as u64;
            s.vsize = get32(&p[0x14..], be) as u64;
            s.link = get32(&p[0x18..], be);
            s.info = get32(&p[0x1C..], be);
            s.ent_size = get32(&p[0x24..], be) as u64;
        }
        if s.ent_size >= 1 << 31 {
            return None;
        }
        if s.ent_size >= 1 << 10 && s.ent_size >= s.vsize && s.vsize != 0 {
            return None;
        }
        Some(s)
    }
}

/// g_Machines ("" = NULL entry).
const MACHINES: &[&str] = &[
    "None",
    "AT&T WE 32100",
    "SPARC",
    "Intel 386",
    "Motorola 68000",
    "Motorola 88000",
    "Intel 486",
    "Intel i860",
    "MIPS",
    "IBM S/370",
    "MIPS RS3000 LE",
    "RS6000",
    "",
    "",
    "",
    "PA-RISC",
    "nCUBE",
    "Fujitsu VPP500",
    "SPARC 32+",
    "Intel i960",
    "PowerPC",
    "PowerPC 64-bit",
    "IBM S/390",
    "SPU",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "NEX v800",
    "Fujitsu FR20",
    "TRW RH-32",
    "Motorola RCE",
    "ARM",
    "Alpha-STD",
    "Hitachi SH",
    "SPARC-V9",
    "Siemens Tricore",
    "ARC",
    "H8/300",
    "H8/300H",
    "H8S",
    "H8/500",
    "IA-64",
    "Stanford MIPS-X",
    "Motorola ColdFire",
    "M68HC12",
    "Fujitsu MMA",
    "Siemens PCP",
    "Sony nCPU",
    "Denso NDR1",
    "Motorola StarCore",
    "Toyota ME16",
    "ST100",
    "Advanced Logic TinyJ",
    "AMD64",
    "Sony DSP",
    "",
    "",
    "Siemens FX66",
    "ST9+",
    "ST7",
    "MC68HC16",
    "MC68HC11",
    "MC68HC08",
    "MC68HC05",
    "Silicon Graphics SVx",
    "ST19",
    "Digital VAX",
    "Axis CRIS",
    "Infineon JAVELIN",
    "Element 14 FirePath",
    "LSI ZSP",
    "MMIX",
    "HUANY",
    "SiTera Prism",
    "Atmel AVR",
    "Fujitsu FR30",
    "Mitsubishi D10V",
    "Mitsubishi D30V",
    "NEC v850",
    "Mitsubishi M32R",
    "Matsushita MN10300",
    "Matsushita MN10200",
    "picoJava",
    "OpenRISC",
    "ARC Tangent-A5",
    "Tensilica Xtensa",
    "Alphamosaic VideoCore",
    "Thompson MM GPP",
    "National Semiconductor 32K",
    "Tenor Network TPC",
    "Trebia SNP 1000",
    "ST200",
    "Ubicom IP2xxx",
    "MAX",
    "NS CompactRISC",
    "Fujitsu F2MC16",
    "TI msp430",
    "Blackfin (DSP)",
    "SE S1C33",
    "Sharp embedded",
    "Arca RISC",
    "Unicore",
    "eXcess",
    "DXP",
    "Altera Nios II",
    "NS CRX",
    "Motorola XGATE",
    "Infineon C16x/XC16x",
    "Renesas M16C",
    "Microchip Technology dsPIC30F",
    "Freescale CE",
    "Renesas M32C",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "Altium TSK3000",
    "Freescale RS08",
    "Analog Devices SHARC",
    "Cyan Technology eCOG2",
    "Sunplus S+core7 RISC",
    "NJR 24-bit DSP",
    "Broadcom VideoCore III",
    "Lattice FPGA",
    "SE C17",
    "TI TMS320C6000",
    "TI TMS320C2000",
    "TI TMS320C55x",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "STM 64bit VLIW Data Signal",
    "Cypress M8C",
    "Renesas R32C",
    "NXP TriMedia",
    "Qualcomm Hexagon",
    "Intel 8051",
    "STMicroelectronics STxP7x",
    "Andes",
    "Cyan Technology eCOG1X",
    "Dallas Semiconductor MAXQ30",
    "NJR 16-bit DSP",
    "M2000",
    "Cray NV2",
    "Renesas RX",
    "Imagination Technologies META",
    "MCST Elbrus",
    "Cyan Technology eCOG16",
    "National Semiconductor CR16",
    "Freescale ETPUnit",
    "Infineon SLE9X",
    "Intel L10M",
    "Intel K10M",
    "",
    "ARM64",
    "",
    "Atmel AVR32",
    "STM8",
    "Tilera TILE64",
    "Tilera TILEPro",
    "Xilinx MicroBlaze",
    "NVIDIA CUDA",
    "Tilera TILE-Gx",
    "CloudShield",
    "KIPO-KAIST Core-A 1st",
    "KIPO-KAIST Core-A 2nd",
    "Synopsys ARCompact V2",
    "Open8",
    "Renesas RL78",
    "Broadcom VideoCore V",
    "Renesas 78KOR",
    "Freescale 56800EX",
];

const MACHINE_PAIRS: &[(u32, &str)] = &[(243, "RISC-V"), (258, "LoongArch"), (0x9026, "Alpha"), (0xbaab, "Xilinx MicroBlaze")];

const OS: &[(u32, &str)] = &[
    (0, "None"),
    (1, "HP-UX"),
    (2, "NetBSD"),
    (3, "Linux"),
    (4, "Hurd"),
    (6, "Solaris"),
    (7, "AIX"),
    (8, "IRIX"),
    (9, "FreeBSD"),
    (10, "TRU64"),
    (11, "Novell Modesto"),
    (12, "OpenBSD"),
    (13, "OpenVMS"),
    (14, "HP NSK"),
    (15, "AROS"),
    (16, "FenixOS"),
    (17, "CloudABI"),
    (18, "OpenVOS"),
    (64, "Bare-metal TMS320C6000"),
    (65, "Linux TMS320C6000"),
    (97, "ARM"),
    (255, "Standalone"),
];

const K_MACHINE_MIPS: u16 = 8;
const K_MACHINE_ARM: u16 = 40;
const K_MACHINE_RISCV: u16 = 243;

const ARM_FLAGS: &[(u32, &str)] = &[(1, "HasEntry"), (9, "SF"), (10, "HF"), (23, "BE8")];
const MIPS_FLAGS: &[(u32, &str)] = &[
    (0, "NOREORDER"),
    (1, "PIC"),
    (2, "CPIC"),
    (3, "XGOT"),
    (4, "64BIT_WHIRL"),
    (5, "ABI2"),
    (6, "ABI_ON32"),
    (10, "NAN2008"),
    (25, "MicroMIPS"),
    (26, "M16"),
    (27, "MDMX"),
];
const RISCV_FLAGS: &[&str] = &["RVC", "", "", "RVE", "TSO"];

const ET_REL: u16 = 1;
const ET_DYN: u16 = 3;
const TYPES: &[&str] = &["None", "Relocatable file", "Executable file", "Shared object file", "Core file"];

const ITEM_PROPS: &[PropId] =
    &[PropId::Path, PropId::Size, PropId::VirtualSize, PropId::Offset, PropId::Va, PropId::Type, PropId::Characts];
const ARC_PROPS: &[PropId] =
    &[PropId::Cpu, PropId::Bit64, PropId::BigEndian, PropId::HostOS, PropId::Characts, PropId::Comment, PropId::HeadersSize];

/// Names of the user-defined item properties (kpidUserDefined + n) in kProps order:
/// "Entry Size" (kpidEntrySize), "Link Section" (kpidLinkSection), "Info Section" (kpidInfoSection).
pub const USER_ITEM_PROP_NAMES: &[&str] = &["Entry Size", "Link Section", "Info Section"];

/// ELF handler (NArchive::NElf::CHandler).
pub struct ElfHandler {
    segments: Vec<Segment>,
    sections: Vec<Section>,
    names_data: Vec<u8>,
    stream: Option<InStreamRef>,
    total_size: u64,
    header: Header,
    headers_error: bool,
    allow_tail: bool,
    stack_flags_defined: bool,
    stack_flags: u32,
}

impl Default for ElfHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl ElfHandler {
    /// Note: `allow_tail` defaults to `true`, because 7-Zip's archive opener always calls
    /// IArchiveAllowTail::AllowTail(true) for kPreArc formats (OpenArchive.cpp).
    pub fn new() -> Self {
        ElfHandler {
            segments: Vec::new(),
            sections: Vec::new(),
            names_data: Vec::new(),
            stream: None,
            total_size: 0,
            header: Header::default(),
            headers_error: false,
            allow_tail: true,
            stack_flags_defined: false,
            stack_flags: 0,
        }
    }

    /// IArchiveAllowTail::AllowTail.
    pub fn set_allow_tail(&mut self, allow: bool) {
        self.allow_tail = allow;
    }

    /// GetSectionName.
    fn section_name(&self, index: u32, show_null: bool) -> PropValue {
        if index as usize >= self.sections.len() {
            return PropValue::U32(index);
        }
        let section = &self.sections[index as usize];
        let offset = section.name as usize;
        if index == SHN_UNDEF {
            return if show_null { PropValue::Str("NULL".into()) } else { PropValue::Empty };
        }
        let p = &self.names_data;
        if offset < p.len()
            && let Some(end) = p[offset..].iter().position(|&c| c == 0)
        {
            return PropValue::Str(astring_to_string(&p[offset..offset + end]));
        }
        PropValue::Str("ERROR".into())
    }

    /// Values of the user-defined item properties, in kProps order
    /// (see [`USER_ITEM_PROP_NAMES`]). Empty for segments.
    pub fn user_item_props(&self, index: u32) -> Vec<(&'static str, PropValue)> {
        let ns = self.segments.len() as u32;
        if index < ns {
            return USER_ITEM_PROP_NAMES.iter().map(|&n| (n, PropValue::Empty)).collect();
        }
        let Some(item) = self.sections.get((index - ns) as usize) else { return Vec::new() };
        vec![
            ("Entry Size", PropValue::U64(item.ent_size)),
            ("Link Section", self.section_name(item.link, false)),
            ("Info Section", self.section_name(item.info, false)),
        ]
    }

    /// ELF has no user-defined archive properties.
    pub fn user_archive_props(&self) -> Vec<(&'static str, PropValue)> {
        Vec::new()
    }

    fn cpu_string(&self) -> String {
        let h = &self.header;
        let mut s = String::new();
        if let Some(n) = MACHINES.get(h.machine as usize) {
            s.push_str(n);
        }
        if s.is_empty() {
            s = type_pair_to_string(MACHINE_PAIRS, h.machine as u32);
        }
        let mut flags = h.flags;
        if flags != 0 {
            s.push(' ');
            if h.machine == K_MACHINE_ARM {
                s += &flags_pairs_to_string(ARM_FLAGS, flags & ((1 << 24) - 1));
                s += " ABI:";
                s += &(flags >> 24).to_string();
            } else if h.machine == K_MACHINE_MIPS {
                let ver = flags >> 28;
                s.push('v');
                s += &ver.to_string();
                flags &= (1 << 28) - 1;
                let abi = (flags >> 12) & 7;
                if abi != 0 {
                    s += " ABI:";
                    s += &abi.to_string();
                }
                flags &= !(7 << 12);
                s.push(' ');
                s += &flags_pairs_to_string(MIPS_FLAGS, flags);
            } else if h.machine == K_MACHINE_RISCV {
                s += "FLOAT_";
                let fl = (flags >> 1) & 3;
                if fl != 0 {
                    s += &(16u32 << fl).to_string();
                } else {
                    s += "SOFT";
                }
                s.push(' ');
                flags &= !6;
                s += &flags_to_string(RISCV_FLAGS, flags);
            } else {
                s += &format!("{flags:X}");
            }
        }
        s
    }

    fn open2(&mut self, stream: &InStreamRef) -> Result<()> {
        let mut h = [0u8; K_HEADER_SIZE64 as usize];
        read_false(stream, 0, &mut h)?;
        if u32::from_le_bytes([h[0], h[1], h[2], h[3]]) != 0x464c457f {
            return Err(SzError::NotArchive);
        }
        if !self.header.parse(&h) {
            return Err(SzError::NotArchive);
        }
        let hd = self.header.clone();
        self.total_size = hd.header_size as u64;

        let mut add_segments = false;
        let mut add_sections = false;
        if hd.num_segments == 0 || hd.num_sections > 1 {
            add_sections = true;
        } else {
            add_segments = true;
        }

        if hd.num_segments != 0 {
            if hd.prog_offset > 1 << 60 {
                return Err(SzError::NotArchive);
            }
            let size = hd.segment_entry_size as usize * hd.num_segments as usize;
            let mut buf = vec![0u8; size];
            read_false(stream, hd.prog_offset, &mut buf)?;
            let total = hd.prog_offset + size as u64;
            if self.total_size < total {
                self.total_size = total;
            }
            if add_segments {
                self.segments.reserve(hd.num_segments as usize);
            }
            for p in buf.chunks_exact(hd.segment_entry_size as usize) {
                let seg = Segment::parse(p, hd.mode64, hd.be);
                seg.update_total_size(&mut self.total_size);
                if seg.type_ == PT_GNU_STACK && !self.stack_flags_defined {
                    self.stack_flags = seg.flags;
                    self.stack_flags_defined = true;
                }
                if add_segments && seg.type_ != PT_PHDR {
                    self.segments.push(seg);
                }
            }
        }

        if hd.num_sections != 0 {
            if hd.sect_offset > 1 << 60 {
                return Err(SzError::NotArchive);
            }
            let size = hd.section_entry_size as usize * hd.num_sections as usize;
            let mut buf = vec![0u8; size];
            read_false(stream, hd.sect_offset, &mut buf)?;
            let total = hd.sect_offset + size as u64;
            if self.total_size < total {
                self.total_size = total;
            }
            if add_sections {
                self.sections.reserve(hd.num_sections as usize);
            }
            for p in buf.chunks_exact(hd.section_entry_size as usize) {
                let Some(sect) = Section::parse(p, hd.mode64, hd.be) else {
                    self.headers_error = true;
                    return Err(SzError::NotArchive);
                };
                sect.update_total_size(&mut self.total_size);
                if add_sections {
                    self.sections.push(sect);
                }
            }
        }

        if add_sections && (hd.names_sect_index as usize) < self.sections.len() {
            let sect = self.sections[hd.names_sect_index as usize];
            let size = sect.get_size();
            if size != 0 && size < 1 << 31 && (sect.offset as i64) >= 0 {
                let mut d = vec![0u8; size as usize];
                read_false(stream, sect.offset, &mut d)?;
                self.names_data = d;
            }
        }

        if !self.allow_tail {
            let file_size = stream.size()?;
            if file_size > self.total_size {
                return Err(SzError::NotArchive);
            }
        }
        Ok(())
    }
}

/// ReadStream_FALSE: exact read; short read means "not archive" (S_FALSE).
pub(crate) fn read_false(stream: &InStreamRef, pos: u64, buf: &mut [u8]) -> Result<()> {
    let n = stream.read_full_at(pos, buf)?;
    if n != buf.len() {
        return Err(SzError::NotArchive);
    }
    Ok(())
}

impl InArchive for ElfHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, _cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        self.open2(&stream)?;
        self.stream = Some(stream);
        Ok(())
    }

    fn close(&mut self) {
        self.total_size = 0;
        self.headers_error = false;
        self.stack_flags_defined = false;
        self.stream = None;
        self.segments.clear();
        self.sections.clear();
        self.names_data = Vec::new();
    }

    fn num_items(&self) -> u32 {
        (self.segments.len() + self.sections.len()) as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let ns = self.segments.len() as u32;
        if index < ns {
            let item = &self.segments[index as usize];
            return Ok(match prop {
                PropId::Path => PropValue::Str(index.to_string()),
                PropId::Offset => PropValue::U64(item.offset),
                PropId::Va => PropValue::U64(item.va),
                PropId::Size | PropId::PackSize => PropValue::U64(item.size),
                PropId::VirtualSize => PropValue::U64(item.vsize),
                PropId::Type => PropValue::Str(type_pair_to_string(SEGMENT_TYPES, item.type_)),
                PropId::Characts => PropValue::Str(flags_to_string(SEGMENT_FLAGS, item.flags)),
                _ => PropValue::Empty,
            });
        }
        let si = index - ns;
        let item = self.sections.get(si as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
        Ok(match prop {
            PropId::Path => self.section_name(si, true),
            PropId::Offset => PropValue::U64(item.offset),
            PropId::Va => PropValue::U64(item.va),
            PropId::Size | PropId::PackSize => PropValue::U64(item.get_size()),
            PropId::VirtualSize => PropValue::U64(item.get_size()),
            PropId::Type => PropValue::Str(type_pair_to_string(SECT_TYPES, item.type_)),
            PropId::Characts => PropValue::Str(flags_pairs_to_string(SECTION_FLAGS, item.flags as u32)),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        let h = &self.header;
        Ok(match prop {
            PropId::PhySize => PropValue::U64(self.total_size),
            PropId::HeadersSize => PropValue::U32(h.headers_size()),
            PropId::Bit64 if h.mode64 => PropValue::Bool(true),
            PropId::BigEndian if h.be => PropValue::Bool(true),
            PropId::ShortComment | PropId::Cpu => PropValue::Str(self.cpu_string()),
            PropId::HostOS => PropValue::Str(type_pair_to_string(OS, h.os as u32)),
            PropId::Characts => PropValue::Str(type_to_string(TYPES, h.type_ as u32)),
            PropId::Comment => {
                let mut s = String::new();
                if self.stack_flags_defined {
                    s += "STACK: ";
                    s += &flags_to_string(SEGMENT_FLAGS, self.stack_flags);
                    s.push('\n');
                }
                if h.num_segments != 0 {
                    s += &format!("Segments: {}\n", h.num_segments);
                }
                if h.num_sections != 0 {
                    s += &format!("Sections: {}\n", h.num_sections);
                }
                PropValue::Str(s)
            }
            PropId::Extension => match h.type_ {
                ET_DYN => PropValue::Str("so".into()),
                ET_REL => PropValue::Str("o".into()),
                _ => PropValue::Empty,
            },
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

    fn user_archive_props(&self) -> Vec<(&'static str, PropValue)> {
        ElfHandler::user_archive_props(self)
    }

    fn user_item_props(&self, index: u32) -> Vec<(&'static str, PropValue)> {
        ElfHandler::user_item_props(self, index)
    }

    fn item_prop_layout(&self) -> Vec<PropSlot> {
        ITEM_PROPS.iter().map(|&p| PropSlot::Std(p)).chain(USER_ITEM_PROP_NAMES.iter().map(|&n| PropSlot::User(n))).collect()
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let Some(stream) = self.stream.clone() else { return Ok(()) };
        let ns = self.segments.len() as u32;
        let info = |index: u32| {
            if index < ns {
                let s = &self.segments[index as usize];
                ExtractInfo { pos: s.offset, size: s.size, result: OpResult::Ok }
            } else {
                let s = &self.sections[(index - ns) as usize];
                ExtractInfo { pos: s.offset, size: s.get_size(), result: OpResult::Ok }
            }
        };
        extract_ranges(&stream, indices, self.num_items(), test, cb, &info, OpResult::DataError)
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(ElfHandler::new())
}

const SIGNATURES: &[&[u8]] = &[&[0x7F, b'E', b'L', b'F']];

/// REGISTER_ARC_I("ELF", "elf", NULL, 0xDE, k_Signature, 0, NArcInfoFlags::kPreArc, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "ELF",
        ext: "elf",
        add_ext: "",
        id: 0xDE,
        signatures: SIGNATURES,
        signature_offset: 0,
        flags: arc_flags::PRE_ARC,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: None,
    }
}
