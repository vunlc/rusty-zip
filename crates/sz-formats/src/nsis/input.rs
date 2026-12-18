//! Port of 7z2606-src/CPP/7zip/Archive/Nsis/NsisIn.{h,cpp} (archive parsing part): first header
//! search, header decompression, header block parsing, NSIS version / layout detection, string
//! decoding, item collection and sorting. The script decompiler (NSIS_SCRIPT) is in
//! `script.rs`; `read_entries` (which interleaves item collection and script output) lives there.

use super::decode::{Decoder, K_INPUT_BUF_SIZE, Method, RawReader};
use sz_core::{InStreamRef, Result, SzError};

pub const K_SCRIPT_SIZE_LIMIT: usize = 1 << 27;
pub const K_SIGNATURE_SIZE: usize = 16;
pub const K_SIGNATURE: [u8; K_SIGNATURE_SIZE] =
    [0xEF, 0xBE, 0xAD, 0xDE, b'N', b'u', b'l', b'l', b's', b'o', b'f', b't', b'I', b'n', b's', b't'];

pub const K_FLAGS_MASK: u32 = 0xF;
pub mod nflags {
    pub const UNINSTALL: u32 = 1;
    pub const NO_CRC: u32 = 4;
    pub const FORCE_CRC: u32 = 8;
}

const K_MASK_IS_COMPRESSED: u32 = 1 << 31;
pub(crate) const K_NUM_COMMAND_PARAMS: usize = 6;
pub(crate) const K_CMD_SIZE: usize = 4 + K_NUM_COMMAND_PARAMS * 4;
pub(crate) const K_ERROR_STR: &str = "$_ERROR_STR_";

/// Internal exception type (CInArchiveException / `throw 1`): makes Open return S_FALSE.
pub(crate) fn exc() -> SzError {
    SzError::NotArchive
}

#[derive(Debug, Clone, Copy, Default)]
pub struct FirstHeader {
    pub flags: u32,
    pub header_size: u32,
    pub arc_size: u32,
}

impl FirstHeader {
    pub fn there_is_crc(&self) -> bool {
        (self.flags & nflags::FORCE_CRC) != 0 || (self.flags & nflags::NO_CRC) == 0
    }
    pub fn data_size(&self) -> u32 {
        self.arc_size.wrapping_sub(if self.there_is_crc() { 4 } else { 0 })
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct BlockHeader {
    pub offset: u32,
    pub num: u32,
}

impl BlockHeader {
    fn parse(p: &[u8], bho_size: usize) -> Result<BlockHeader> {
        if bho_size == 12 && u32le(p, 4) != 0 {
            return Err(exc());
        }
        Ok(BlockHeader { offset: u32le(p, 0), num: u32le(p, bho_size - 4) })
    }
}

#[inline]
pub(crate) fn u32le(p: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([p[off], p[off + 1], p[off + 2], p[off + 3]])
}

/// CItem.
#[derive(Debug, Clone)]
pub struct Item {
    pub is_empty_file: bool,
    pub is_compressed: bool,
    pub size_defined: bool,
    pub compressed_size_defined: bool,
    pub estimated_size_defined: bool,
    pub attrib_defined: bool,
    pub is_uninstaller: bool,
    pub attrib: u32,
    pub pos: u32,
    pub size: u32,
    pub compressed_size: u32,
    pub estimated_size: u32,
    pub dictionary_size: u32,
    pub patch_size: u32,
    pub prefix: i32,
    /// FILETIME (dwHighDateTime << 32 | dwLowDateTime).
    pub mtime_low: u32,
    pub mtime_high: u32,
    pub name_a: Vec<u8>,
    pub name_u: Vec<u16>,
}

impl Default for Item {
    fn default() -> Self {
        Item {
            is_empty_file: false,
            is_compressed: true,
            size_defined: false,
            compressed_size_defined: false,
            estimated_size_defined: false,
            attrib_defined: false,
            is_uninstaller: false,
            attrib: 0,
            pos: 0,
            size: 0,
            compressed_size: 0,
            estimated_size: 0,
            dictionary_size: 1,
            patch_size: 0,
            prefix: -1,
            mtime_low: 0,
            mtime_high: 0,
            name_a: Vec::new(),
            name_u: Vec::new(),
        }
    }
}

impl Item {
    pub fn is_patched_uninstaller(&self) -> bool {
        self.patch_size != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum NsisType {
    Nsis2,
    Nsis3,
    Park1,
    Park2,
    Park3,
}

/// CLicenseFile.
#[derive(Debug, Clone, Default)]
pub struct LicenseFile {
    pub offset: u32,
    pub size: u32,
    pub name: Vec<u8>,
    pub text: Vec<u8>,
}

/// CSection.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Section {
    pub install_types: u32,
    pub flags: u32,
    pub start_cmd_index: u32,
    pub num_commands: u32,
    pub size_kb: u32,
    pub name: u32,
}

impl Section {
    #[allow(dead_code)]
    pub fn parse(p: &[u8]) -> Section {
        Section {
            name: u32le(p, 0),
            install_types: u32le(p, 4),
            flags: u32le(p, 8),
            start_cmd_index: u32le(p, 12),
            num_commands: u32le(p, 16),
            size_kb: u32le(p, 20),
        }
    }
}

/// CDynLimBuf: append-only byte buffer with a size limit and a sticky error flag.
#[derive(Default)]
pub struct DynLimBuf {
    pub buf: Vec<u8>,
    limit: usize,
    error: bool,
}

impl DynLimBuf {
    pub fn new(limit: usize) -> Self {
        DynLimBuf { buf: Vec::new(), limit, error: false }
    }
    #[inline]
    pub fn push(&mut self, c: u8) {
        if self.error {
            return;
        }
        if self.buf.len() >= self.limit {
            self.error = true;
            return;
        }
        self.buf.push(c);
    }
    #[inline]
    pub fn add(&mut self, s: &[u8]) {
        if self.error {
            return;
        }
        let rem = self.limit - self.buf.len();
        let mut len = s.len();
        if rem < len {
            len = rem;
            self.error = true;
        }
        self.buf.extend_from_slice(&s[..len]);
    }
    #[inline]
    pub fn s(&mut self, s: &str) {
        self.add(s.as_bytes());
    }
    pub fn is_error(&self) -> bool {
        self.error
    }
    pub fn len(&self) -> usize {
        self.buf.len()
    }
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    pub fn clear(&mut self) {
        self.buf.clear();
        self.error = false;
    }
}

// command ids (main layout: NSIS-3 Unicode without log)
#[allow(dead_code)]
pub(crate) mod ew {
    pub const INVALID_OPCODE: u32 = 0;
    pub const RET: u32 = 1;
    pub const NOP: u32 = 2;
    pub const ABORT: u32 = 3;
    pub const QUIT: u32 = 4;
    pub const CALL: u32 = 5;
    pub const UPDATETEXT: u32 = 6;
    pub const SLEEP: u32 = 7;
    pub const BRINGTOFRONT: u32 = 8;
    pub const CHDETAILSVIEW: u32 = 9;
    pub const SETFILEATTRIBUTES: u32 = 10;
    pub const CREATEDIR: u32 = 11;
    pub const IFFILEEXISTS: u32 = 12;
    pub const SETFLAG: u32 = 13;
    pub const IFFLAG: u32 = 14;
    pub const GETFLAG: u32 = 15;
    pub const RENAME: u32 = 16;
    pub const GETFULLPATHNAME: u32 = 17;
    pub const SEARCHPATH: u32 = 18;
    pub const GETTEMPFILENAME: u32 = 19;
    pub const EXTRACTFILE: u32 = 20;
    pub const DELETEFILE: u32 = 21;
    pub const MESSAGEBOX: u32 = 22;
    pub const RMDIR: u32 = 23;
    pub const STRLEN: u32 = 24;
    pub const ASSIGNVAR: u32 = 25;
    pub const STRCMP: u32 = 26;
    pub const READENVSTR: u32 = 27;
    pub const INTCMP: u32 = 28;
    pub const INTOP: u32 = 29;
    pub const INTFMT: u32 = 30;
    pub const PUSHPOP: u32 = 31;
    pub const FINDWINDOW: u32 = 32;
    pub const SENDMESSAGE: u32 = 33;
    pub const ISWINDOW: u32 = 34;
    pub const GETDLGITEM: u32 = 35;
    pub const SETCTLCOLORS: u32 = 36;
    pub const SETBRANDINGIMAGE: u32 = 37;
    pub const CREATEFONT: u32 = 38;
    pub const SHOWWINDOW: u32 = 39;
    pub const SHELLEXEC: u32 = 40;
    pub const EXECUTE: u32 = 41;
    pub const GETFILETIME: u32 = 42;
    pub const GETDLLVERSION: u32 = 43;
    pub const REGISTERDLL: u32 = 44;
    pub const CREATESHORTCUT: u32 = 45;
    pub const COPYFILES: u32 = 46;
    pub const REBOOT: u32 = 47;
    pub const WRITEINI: u32 = 48;
    pub const READINISTR: u32 = 49;
    pub const DELREG: u32 = 50;
    pub const WRITEREG: u32 = 51;
    pub const READREGSTR: u32 = 52;
    pub const REGENUM: u32 = 53;
    pub const FCLOSE: u32 = 54;
    pub const FOPEN: u32 = 55;
    pub const FPUTS: u32 = 56;
    pub const FGETS: u32 = 57;
    pub const FSEEK: u32 = 58;
    pub const FINDCLOSE: u32 = 59;
    pub const FINDNEXT: u32 = 60;
    pub const FINDFIRST: u32 = 61;
    pub const WRITEUNINSTALLER: u32 = 62;
    pub const SECTIONSET: u32 = 63;
    pub const INSTTYPESET: u32 = 64;
    pub const GETOSINFO: u32 = 65;
    pub const RESERVEDOPCODE: u32 = 66;
    pub const LOCKWINDOW: u32 = 67;
    pub const FPUTWS: u32 = 68;
    pub const FGETWS: u32 = 69;
    pub const LOG: u32 = 70;
    pub const FINDPROC: u32 = 71;
    pub const GETFONTVERSION: u32 = 72;
    pub const GETFONTNAME: u32 = 73;
    pub const NUM_CMDS: u32 = 74;
}

/// k_Commands[].NumParams.
pub(crate) const K_COMMAND_NUM_PARAMS: [u8; ew::NUM_CMDS as usize] = [
    0, 0, 1, 1, 0, 2, 6, 1, 0, 2, 2, 3, 3, 4, 4, 2, 4, 3, 2, 2, 6, 2, 6, 2, 2, 4, 5, 3, 6, 4, 4, 6, 5, 6, 3, 3, 2, 4, 5, 4, 6, 3, 3, 4, 6,
    6, 4, 1, 5, 4, 5, 6, 5, 5, 1, 4, 3, 4, 4, 1, 2, 3, 4, 5, 4, 6, 2, 1, 4, 4, 2, 2, 2, 2,
];

/// kShellStrings.
const K_SHELL_STRINGS: [Option<&str>; 62] = [
    Some("DESKTOP"),
    Some("INTERNET"),
    Some("SMPROGRAMS"),
    Some("CONTROLS"),
    Some("PRINTERS"),
    Some("DOCUMENTS"),
    Some("FAVORITES"),
    Some("SMSTARTUP"),
    Some("RECENT"),
    Some("SENDTO"),
    Some("BITBUCKET"),
    Some("STARTMENU"),
    None,
    Some("MUSIC"),
    Some("VIDEOS"),
    None,
    Some("DESKTOP"),
    Some("DRIVES"),
    Some("NETWORK"),
    Some("NETHOOD"),
    Some("FONTS"),
    Some("TEMPLATES"),
    Some("STARTMENU"),
    Some("SMPROGRAMS"),
    Some("SMSTARTUP"),
    Some("DESKTOP"),
    Some("APPDATA"),
    Some("PRINTHOOD"),
    Some("LOCALAPPDATA"),
    Some("ALTSTARTUP"),
    Some("ALTSTARTUP"),
    Some("FAVORITES"),
    Some("INTERNET_CACHE"),
    Some("COOKIES"),
    Some("HISTORY"),
    Some("APPDATA"),
    Some("WINDIR"),
    Some("SYSDIR"),
    Some("PROGRAM_FILES"),
    Some("PICTURES"),
    Some("PROFILE"),
    Some("SYSTEMX86"),
    Some("PROGRAM_FILESX86"),
    Some("PROGRAM_FILES_COMMON"),
    Some("PROGRAM_FILES_COMMONX8"),
    Some("TEMPLATES"),
    Some("DOCUMENTS"),
    Some("ADMINTOOLS"),
    Some("ADMINTOOLS"),
    Some("CONNECTIONS"),
    None,
    None,
    None,
    Some("MUSIC"),
    Some("PICTURES"),
    Some("VIDEOS"),
    Some("RESOURCES"),
    Some("RESOURCES_LOCALIZED"),
    Some("COMMON_OEM_LINKS"),
    Some("CDBURN_AREA"),
    None,
    Some("COMPUTERSNEARME"),
];

pub(crate) const K_VAR_INSTDIR: u32 = 21;
pub(crate) const K_VAR_OUTDIR: u32 = 22;
pub(crate) const K_VAR_EXEDIR: u32 = 23;
pub(crate) const K_VAR_TEMP: u32 = 25;
pub(crate) const K_VAR_PLUGINSDIR: u32 = 26;
pub(crate) const K_VAR_EXEPATH: u32 = 27;
pub(crate) const K_VAR_HWNDPARENT_225: u32 = 27;
pub(crate) const K_VAR_HWNDPARENT: u32 = 29;
pub(crate) const K_VAR_SPEC_OUTDIR_225: u32 = 29;
pub(crate) const K_VAR_SPEC_OUTDIR: u32 = 31;

const K_VAR_STRINGS: [&str; 12] =
    ["CMDLINE", "INSTDIR", "OUTDIR", "EXEDIR", "LANGUAGE", "TEMP", "PLUGINSDIR", "EXEPATH", "EXEFILE", "HWNDPARENT", "_CLICK", "_OUTDIR"];
const K_NUM_INTERNAL_VARS: u32 = 20 + K_VAR_STRINGS.len() as u32;

const NS_CODE_SKIP: u32 = 252;
const NS_CODE_VAR: u32 = 253;
const NS_CODE_SHELL: u32 = 254;
pub(crate) const NS_3_CODE_SHELL: u32 = 2;
pub(crate) const NS_3_CODE_VAR: u32 = 3;
pub(crate) const NS_3_CODE_SKIP: u32 = 4;
const PARK_CODE_SKIP: u32 = 0xE000;
const PARK_CODE_VAR: u32 = 0xE001;
const PARK_CODE_SHELL: u32 = 0xE002;
const PARK_CODE_LANG: u32 = 0xE003;

#[inline]
fn is_ns_spec_char(c: u32) -> bool {
    c >= NS_CODE_SKIP
}
#[inline]
fn is_park_spec_char(c: u32) -> bool {
    (PARK_CODE_SKIP..=PARK_CODE_LANG).contains(&c)
}
#[inline]
fn decode_number_from_2_chars(c0: u32, c1: u32) -> u32 {
    (c0 & 0x7F) | ((c1 & 0x7F) << 7)
}
#[inline]
fn convert_number_ns3_unicode(n: u32) -> u32 {
    (n & 0x7F) | (((n >> 8) & 0x7F) << 7)
}
#[inline]
fn convert_number_park(n: u32) -> u32 {
    n & 0x7FFF
}

const K_STRING_LEN_LIMIT: usize = 1 << 16;
const K_PATH_LEN_SMALL_LIMIT: usize = 60 + 260 * 4;
const K_PATH_LEN_BREAK_LIMIT: usize = 1 << 12;
const K_LONG_PATH_DIR: &str = "[LONG_PATH]";
const K_UNKNOWN_PATH_DIR: &str = "[UNKNOWN_PATH]";
const K_LONG_PATH_FILE: &str = "[LONG_PATH_FILE]";
const K_UNKNOWN_PATH_FILE: &str = "[UNKNOWN_PATH_FILE]";

fn ascii_u16(s: &str) -> Vec<u16> {
    s.bytes().map(|b| b as u16).collect()
}

/// Raw_AString / Raw_UString of ReadString2_Raw.
#[derive(Default)]
pub(crate) struct RawStr {
    pub a: Vec<u8>,
    pub u: Vec<u16>,
}

/// CInArchive.
pub struct InArchive {
    /// Whether the NSIS script decompiler is enabled (NSIS_SCRIPT).
    pub script_enabled: bool,
    pub script: DynLimBuf,
    pub data: Vec<u8>,
    pub items: Vec<Item>,
    pub is_arc: bool,
    pub is_unicode: bool,
    pub is_64bit: bool,
    pub createdir_processing_was_stopped: bool,
    pub filename_processing_was_stopped: bool,

    pub(crate) strings_pos: u32,
    pub(crate) num_string_chars: u32,
    pub(crate) size: usize,

    pub(crate) nsis_type: NsisType,
    pub(crate) is_nsis200: bool,
    pub(crate) is_nsis225: bool,
    pub(crate) log_cmd_is_enabled: bool,
    pub(crate) bad_cmd: i32,

    file_size: u64,
    header_is_compressed: bool,
    non_solid_start_offset: u32,

    // NSIS_SCRIPT state
    pub(crate) str_used: Vec<u8>,
    pub(crate) bh_pages: BlockHeader,
    pub(crate) bh_sections: BlockHeader,
    pub(crate) bh_ctl_colors: BlockHeader,
    pub(crate) bh_data: BlockHeader,
    pub(crate) after_header_size: u32,
    pub(crate) after_header: Vec<u8>,
    pub(crate) section_size: u32,
    /// Offset in `data` of the main language table strings (`_mainLang`).
    pub(crate) main_lang: Option<usize>,
    pub(crate) num_lang_strings: u32,
    pub(crate) lang_str_ids: Vec<u32>,
    pub(crate) num_on_func: u32,
    pub(crate) on_func_offset: u32,
    pub(crate) num_root_licenses: u32,
    pub(crate) no_parse_string_indexes: Vec<u32>,

    mem_usage_dirs: u32,
    mem_usage_files: u32,

    /// The limited stream that contains only the NSIS archive.
    pub(crate) stream: Option<InStreamRef>,
    pub start_offset: u64,
    pub data_stream_offset: u64,

    pub(crate) decoder: Decoder,
    pub exe_stub: Vec<u8>,
    pub first_header: FirstHeader,
    pub method: Method,
    pub dictionary_size: u32,
    pub is_solid: bool,
    pub use_filter: bool,
    pub filter_flag: bool,

    pub is_installer: bool,
    pub name: Vec<u8>,
    pub branding_text: Vec<u8>,
    pub u_prefixes: Vec<Vec<u16>>,
    pub a_prefixes: Vec<Vec<u8>>,

    pub license_files: Vec<LicenseFile>,
}

impl InArchive {
    pub fn new(script_enabled: bool) -> Self {
        InArchive {
            script_enabled,
            script: DynLimBuf::new(K_SCRIPT_SIZE_LIMIT),
            data: Vec::new(),
            items: Vec::new(),
            is_arc: false,
            is_unicode: false,
            is_64bit: false,
            createdir_processing_was_stopped: false,
            filename_processing_was_stopped: false,
            strings_pos: 0,
            num_string_chars: 0,
            size: 0,
            nsis_type: NsisType::Nsis2,
            is_nsis200: false,
            is_nsis225: false,
            log_cmd_is_enabled: false,
            bad_cmd: -1,
            file_size: 0,
            header_is_compressed: false,
            non_solid_start_offset: 0,
            str_used: Vec::new(),
            bh_pages: BlockHeader::default(),
            bh_sections: BlockHeader::default(),
            bh_ctl_colors: BlockHeader::default(),
            bh_data: BlockHeader::default(),
            after_header_size: 0,
            after_header: Vec::new(),
            section_size: 0,
            main_lang: None,
            num_lang_strings: 0,
            lang_str_ids: Vec::new(),
            num_on_func: 0,
            on_func_offset: 0,
            num_root_licenses: 0,
            no_parse_string_indexes: Vec::new(),
            mem_usage_dirs: 0,
            mem_usage_files: 0,
            stream: None,
            start_offset: 0,
            data_stream_offset: 0,
            decoder: Decoder::default(),
            exe_stub: Vec::new(),
            first_header: FirstHeader::default(),
            method: Method::Copy,
            dictionary_size: 1,
            is_solid: false,
            use_filter: false,
            filter_flag: false,
            is_installer: true,
            name: Vec::new(),
            branding_text: Vec::new(),
            u_prefixes: Vec::new(),
            a_prefixes: Vec::new(),
            license_files: Vec::new(),
        }
    }

    pub(crate) fn is_park(&self) -> bool {
        self.nsis_type >= NsisType::Park1
    }
    pub(crate) fn is_nsis3_or_higher(&self) -> bool {
        self.nsis_type == NsisType::Nsis3
    }

    // ---- bounds-safe data access (the C++ code relies on zero terminators inside the table)
    #[inline]
    pub(crate) fn d8(&self, off: usize) -> u32 {
        self.data.get(off).copied().unwrap_or(0) as u32
    }
    #[inline]
    pub(crate) fn d16(&self, off: usize) -> u32 {
        self.d8(off) | (self.d8(off + 1) << 8)
    }
    #[inline]
    pub(crate) fn d32(&self, off: usize) -> u32 {
        if off + 4 <= self.data.len() { u32le(&self.data, off) } else { self.d16(off) | (self.d16(off + 2) << 16) }
    }
    #[inline]
    pub(crate) fn str_off(&self, pos: u32) -> usize {
        self.strings_pos as usize + if self.is_unicode { pos as usize * 2 } else { pos as usize }
    }
    /// strlen of the ANSI string at `off` of `data`.
    pub(crate) fn strlen_at(&self, off: usize) -> usize {
        let d = self.data.get(off..).unwrap_or(&[]);
        d.iter().position(|&c| c == 0).unwrap_or(d.len())
    }
    /// GetUi16Str_Len at `off` of `data`.
    pub(crate) fn u16_strlen_at(&self, off: usize) -> usize {
        let mut n = 0;
        while off + n * 2 + 1 < self.data.len() && (self.data[off + n * 2] != 0 || self.data[off + n * 2 + 1] != 0) {
            n += 1;
        }
        n
    }

    fn num_internal_vars(&self) -> u32 {
        if self.is_nsis200 {
            K_NUM_INTERNAL_VARS - 3
        } else if self.is_nsis225 {
            K_NUM_INTERNAL_VARS - 2
        } else {
            K_NUM_INTERNAL_VARS
        }
    }
    pub(crate) fn get_num_internal_vars(&self) -> u32 {
        self.num_internal_vars()
    }

    /// GetVar2.
    pub(crate) fn get_var2(&self, res: &mut Vec<u8>, mut index: u32) {
        if index < 20 {
            if index >= 10 {
                res.push(b'R');
                index -= 10;
            }
            res.extend_from_slice(index.to_string().as_bytes());
        } else {
            let n = self.num_internal_vars();
            if index < n {
                if self.is_nsis225 && index >= K_VAR_EXEPATH {
                    index += 2;
                }
                res.extend_from_slice(K_VAR_STRINGS[(index - 20) as usize].as_bytes());
            } else {
                res.push(b'_');
                res.extend_from_slice((index - n).to_string().as_bytes());
                res.push(b'_');
            }
        }
    }

    /// GetVar.
    pub(crate) fn get_var(&self, res: &mut Vec<u8>, index: u32) {
        res.push(b'$');
        self.get_var2(res, index);
    }

    fn are_strings_equal_16and8(&self, off: usize, p8: &str) -> bool {
        let b = p8.as_bytes();
        let mut i = 0;
        loop {
            let c16 = self.d16(off + i * 2);
            let c = if i < b.len() { b[i] as u32 } else { 0 };
            if c16 != c {
                return false;
            }
            if c == 0 {
                return true;
            }
            i += 1;
        }
    }

    fn strcmp_eq_at(&self, off: usize, s: &str) -> bool {
        let len = self.strlen_at(off);
        &self.data[off.min(self.data.len())..(off + len).min(self.data.len())] == s.as_bytes()
    }

    /// GetShellString.
    pub(crate) fn get_shell_string(&mut self, s: &mut Vec<u8>, index1: u32, index2: u32) {
        if index1 & 0x80 != 0 {
            let offset = index1 & 0x3F;
            if offset >= self.num_string_chars {
                s.extend_from_slice(K_ERROR_STR.as_bytes());
                return;
            }
            if self.script_enabled {
                self.str_used[offset as usize] = 1;
                if index2 < self.num_string_chars {
                    self.str_used[index2 as usize] = 1;
                }
            }
            let mut p = self.strings_pos as usize;
            let mut id = -1;
            if self.is_unicode {
                p += offset as usize * 2;
                if self.are_strings_equal_16and8(p, "ProgramFilesDir") {
                    id = 0;
                } else if self.are_strings_equal_16and8(p, "CommonFilesDir") {
                    id = 1;
                }
            } else {
                p += offset as usize;
                if self.strcmp_eq_at(p, "ProgramFilesDir") {
                    id = 0;
                } else if self.strcmp_eq_at(p, "CommonFilesDir") {
                    id = 1;
                }
            }
            s.extend_from_slice(match id {
                0 => b"$PROGRAMFILES".as_slice(),
                1 => b"$COMMONFILES".as_slice(),
                _ => b"$_ERROR_UNSUPPORTED_VALUE_REGISTRY_".as_slice(),
            });
            if index1 & 0x40 != 0 {
                s.extend_from_slice(b"64");
            }
            if id < 0 {
                s.push(b'(');
                if self.is_unicode {
                    for i in 0..256 {
                        let c = self.d16(p + i * 2);
                        if c == 0 {
                            break;
                        }
                        if c < 0x80 {
                            s.push(c as u8);
                        }
                    }
                } else {
                    let len = self.strlen_at(p);
                    s.extend_from_slice(&self.data[p..p + len]);
                }
                s.push(b')');
            }
            return;
        }
        s.push(b'$');
        if let Some(Some(sz)) = K_SHELL_STRINGS.get(index1 as usize) {
            s.extend_from_slice(sz.as_bytes());
            return;
        }
        if let Some(Some(sz)) = K_SHELL_STRINGS.get(index2 as usize) {
            s.extend_from_slice(sz.as_bytes());
            return;
        }
        s.extend_from_slice(b"_ERROR_UNSUPPORTED_SHELL_[");
        s.extend_from_slice(format!("{index1},{index2}]").as_bytes());
    }

    /// Add_LangStr.
    pub(crate) fn add_lang_str(&mut self, res: &mut Vec<u8>, id: u32) {
        if self.script_enabled {
            self.lang_str_ids.push(id);
        }
        res.extend_from_slice(b"$(LSTR_");
        res.extend_from_slice(id.to_string().as_bytes());
        res.push(b')');
    }

    /// GetNsisString_Raw (ANSI).
    fn get_nsis_string_raw(&mut self, mut off: usize) -> Result<Vec<u8>> {
        let mut res: Vec<u8> = Vec::new();
        if self.nsis_type != NsisType::Nsis3 {
            loop {
                if res.len() >= K_STRING_LEN_LIMIT {
                    return Err(exc());
                }
                let mut c = self.d8(off);
                off += 1;
                if c == 0 {
                    return Ok(res);
                }
                if is_ns_spec_char(c) {
                    let c0 = self.d8(off);
                    off += 1;
                    if c0 == 0 {
                        return Ok(res);
                    }
                    if c != NS_CODE_SKIP {
                        let c1 = self.d8(off);
                        off += 1;
                        if c1 == 0 {
                            return Ok(res);
                        }
                        if c == NS_CODE_SHELL {
                            self.get_shell_string(&mut res, c0, c1);
                        } else {
                            let n = decode_number_from_2_chars(c0, c1);
                            if c == NS_CODE_VAR {
                                self.get_var(&mut res, n);
                            } else {
                                self.add_lang_str(&mut res, n);
                            }
                        }
                        continue;
                    }
                    c = c0;
                }
                res.push(c as u8);
            }
        }
        loop {
            if res.len() >= K_STRING_LEN_LIMIT {
                return Err(exc());
            }
            let mut c = self.d8(off);
            off += 1;
            if c <= NS_3_CODE_SKIP {
                if c == 0 {
                    return Ok(res);
                }
                let c0 = self.d8(off);
                off += 1;
                if c0 == 0 {
                    return Ok(res);
                }
                if c != NS_3_CODE_SKIP {
                    let c1 = self.d8(off);
                    off += 1;
                    if c1 == 0 {
                        return Ok(res);
                    }
                    if c == NS_3_CODE_SHELL {
                        self.get_shell_string(&mut res, c0, c1);
                    } else {
                        let n = decode_number_from_2_chars(c0, c1);
                        if c == NS_3_CODE_VAR {
                            self.get_var(&mut res, n);
                        } else {
                            self.add_lang_str(&mut res, n);
                        }
                    }
                    continue;
                }
                c = c0;
            }
            res.push(c as u8);
        }
    }

    /// GetNsisString_Unicode_Raw.
    fn get_nsis_string_unicode_raw(&mut self, mut off: usize) -> Result<Vec<u16>> {
        let mut res: Vec<u16> = Vec::new();
        let mut tmp: Vec<u8> = Vec::new();
        if self.is_park() {
            loop {
                if res.len() >= K_STRING_LEN_LIMIT {
                    return Err(exc());
                }
                let mut c = self.d16(off);
                off += 2;
                if c == 0 {
                    break;
                }
                if c < 0x80 {
                    res.push(c as u16);
                    continue;
                }
                if is_park_spec_char(c) {
                    let mut n = self.d16(off);
                    off += 2;
                    if n == 0 {
                        break;
                    }
                    if c != PARK_CODE_SKIP {
                        tmp.clear();
                        if c == PARK_CODE_SHELL {
                            self.get_shell_string(&mut tmp, n & 0xFF, n >> 8);
                        } else {
                            n = convert_number_park(n);
                            if c == PARK_CODE_VAR {
                                self.get_var(&mut tmp, n);
                            } else {
                                self.add_lang_str(&mut tmp, n);
                            }
                        }
                        res.extend(tmp.iter().map(|&b| b as u16));
                        continue;
                    }
                    c = n;
                }
                res.push(c as u16);
            }
            return Ok(res);
        }
        loop {
            if res.len() >= K_STRING_LEN_LIMIT {
                return Err(exc());
            }
            let c = self.d16(off);
            off += 2;
            if c > NS_3_CODE_SKIP {
                res.push(c as u16);
                continue;
            }
            if c == 0 {
                break;
            }
            let mut n = self.d16(off);
            off += 2;
            if n == 0 {
                break;
            }
            if c == NS_3_CODE_SKIP {
                res.push(n as u16);
                continue;
            }
            tmp.clear();
            if c == NS_3_CODE_SHELL {
                self.get_shell_string(&mut tmp, n & 0xFF, n >> 8);
            } else {
                n = convert_number_ns3_unicode(n);
                if c == NS_3_CODE_VAR {
                    self.get_var(&mut tmp, n);
                } else {
                    self.add_lang_str(&mut tmp, n);
                }
            }
            res.extend(tmp.iter().map(|&b| b as u16));
        }
        Ok(res)
    }

    /// ReadString2_Raw.
    pub(crate) fn read_string2_raw(&mut self, pos: u32) -> Result<RawStr> {
        let mut r = RawStr::default();
        if (pos as i32) < 0 {
            self.add_lang_str(&mut r.a, (-((pos as i32) + 1)) as u32);
        } else if pos >= self.num_string_chars {
            r.a.extend_from_slice(K_ERROR_STR.as_bytes());
        } else {
            let off = self.str_off(pos);
            if self.is_unicode {
                r.u = self.get_nsis_string_unicode_raw(off)?;
            } else {
                r.a = self.get_nsis_string_raw(off)?;
            }
            return Ok(r);
        }
        r.u = r.a.iter().map(|&b| b as u16).collect();
        Ok(r)
    }

    /// IsGoodString.
    pub(crate) fn is_good_string(&self, param: u32) -> bool {
        if param >= self.num_string_chars {
            return false;
        }
        if param == 0 {
            return true;
        }
        let p = self.strings_pos as usize;
        let c = if self.is_unicode { self.d16(p + param as usize * 2 - 2) } else { self.d8(p + param as usize - 1) };
        c == 0 || c == b'\\' as u32
    }

    /// AreTwoParamStringsEqual.
    pub(crate) fn are_two_param_strings_equal(&self, param1: u32, param2: u32) -> bool {
        if param1 == param2 {
            return true;
        }
        if param1 >= self.num_string_chars || param2 >= self.num_string_chars {
            return false;
        }
        let mut p1 = self.str_off(param1);
        let mut p2 = self.str_off(param2);
        if self.is_unicode {
            loop {
                let c = self.d16(p1);
                if c != self.d16(p2) {
                    return false;
                }
                if c == 0 {
                    return true;
                }
                p1 += 2;
                p2 += 2;
            }
        } else {
            loop {
                let c = self.d8(p1);
                if c != self.d8(p2) {
                    return false;
                }
                if c == 0 {
                    return true;
                }
                p1 += 1;
                p2 += 1;
            }
        }
    }

    /// IsDirectString_Equal.
    pub(crate) fn is_direct_string_equal(&self, offset: u32, s: &str) -> bool {
        if offset >= self.num_string_chars {
            return false;
        }
        let off = self.str_off(offset);
        if self.is_unicode { self.are_strings_equal_16and8(off, s) } else { self.strcmp_eq_at(off, s) }
    }

    /// GetFormatDescription.
    pub fn format_description(&self) -> String {
        let mut s = String::from("NSIS-");

        let c = if self.is_park() {
            s += "Park-";
            match self.nsis_type {
                NsisType::Park2 => '2',
                NsisType::Park3 => '3',
                _ => '1',
            }
        } else {
            if self.nsis_type == NsisType::Nsis3 { '3' } else { '2' }
        };
        s.push(c);
        if self.is_nsis200 {
            s += ".00";
        } else if self.is_nsis225 {
            s += ".25";
        }
        let mut add = |t: &str| {
            if !s.is_empty() {
                s.push(' ');
            }
            s += t;
        };
        if self.is_unicode {
            add("Unicode");
        }
        if self.is_64bit {
            add("64-bit");
        }
        if self.log_cmd_is_enabled {
            add("log");
        }
        if self.bad_cmd >= 0 {
            add("BadCmd=");
            s += &self.bad_cmd.to_string();
        }
        s
    }

    /// GetCmd: maps the command id of the detected layout to the main layout.
    pub(crate) fn get_cmd(&self, mut a: u32) -> u32 {
        if !self.is_park() {
            if !self.log_cmd_is_enabled {
                return a;
            }
            if a < ew::SECTIONSET {
                return a;
            }
            if a == ew::SECTIONSET {
                return ew::LOG;
            }
            return a - 1;
        }
        if a < ew::REGISTERDLL {
            return a;
        }
        if self.nsis_type >= NsisType::Park2 {
            if a == ew::REGISTERDLL {
                return ew::GETFONTVERSION;
            }
            a -= 1;
        }
        if self.nsis_type >= NsisType::Park3 {
            if a == ew::REGISTERDLL {
                return ew::GETFONTNAME;
            }
            a -= 1;
        }
        if a >= ew::FSEEK {
            if self.is_unicode {
                if a == ew::FSEEK {
                    return ew::FPUTWS;
                }
                if a == ew::FSEEK + 1 {
                    return ew::FPUTWS + 1;
                }
                a -= 2;
            }
            if a >= ew::SECTIONSET && self.log_cmd_is_enabled {
                if a == ew::SECTIONSET {
                    return ew::LOG;
                }
                return a - 1;
            }
            if a == ew::FPUTWS {
                return ew::FINDPROC;
            }
        }
        a
    }

    /// FindBadCmd.
    fn find_bad_cmd(&mut self, bh: &BlockHeader) {
        self.bad_cmd = -1;
        let mut p = bh.offset as usize;
        for _ in 0..bh.num {
            let id = self.get_cmd(self.d32(p));
            let pc = p;
            p += K_CMD_SIZE;
            if id >= ew::NUM_CMDS {
                continue;
            }
            if self.bad_cmd >= 0 && id >= self.bad_cmd as u32 {
                continue;
            }
            if self.is_nsis3_or_higher() {
                if id == ew::RESERVEDOPCODE {
                    self.bad_cmd = id as i32;
                    continue;
                }
            } else if id == ew::RESERVEDOPCODE || id == ew::GETOSINFO {
                self.bad_cmd = id as i32;
                continue;
            }
            let mut i = 6usize;
            while i != 0 {
                if self.d32(pc + i * 4) != 0 {
                    break;
                }
                i -= 1;
            }
            if id == ew::FINDPROC && i == 0 {
                self.bad_cmd = id as i32;
                continue;
            }
            if (K_COMMAND_NUM_PARAMS[id as usize] as usize) < i {
                self.bad_cmd = id as i32;
            }
        }
    }

    /// DetectNsisType.
    fn detect_nsis_type(&mut self, bh: &BlockHeader) {
        let mut strong_park = false;
        let mut strong_nsis = false;
        if self.num_string_chars > 2 {
            let sd = self.strings_pos as usize;
            let num = self.num_string_chars - 2;
            if self.is_unicode {
                for i in 0..num as usize {
                    if self.d16(sd + i * 2) == 0 {
                        let c2 = self.d16(sd + 2 + i * 2);
                        if c2 == NS_3_CODE_VAR && (self.d16(sd + 4 + i * 2) & 0x8080) == 0x8080 {
                            self.nsis_type = NsisType::Nsis3;
                            strong_nsis = true;
                            break;
                        }
                    }
                }
                if !strong_nsis {
                    self.nsis_type = NsisType::Park1;
                    strong_park = true;
                }
            } else {
                for i in 0..num as usize {
                    if self.d8(sd + i) == 0 {
                        let c2 = self.d8(sd + i + 1);
                        if c2 == NS_3_CODE_VAR && (self.d8(sd + i + 2) & 0x80) != 0 {
                            self.nsis_type = NsisType::Nsis3;
                            strong_nsis = true;
                            break;
                        }
                    }
                }
            }
        }

        if self.nsis_type == NsisType::Nsis2 && !self.is_unicode {
            let mut p2 = bh.offset as usize;
            for _ in 0..bh.num {
                let cmd = self.get_cmd(self.d32(p2));
                let pc = p2;
                p2 += K_CMD_SIZE;
                if cmd != ew::GETDLGITEM && cmd != ew::ASSIGNVAR {
                    continue;
                }
                let params: [u32; 6] = std::array::from_fn(|i| self.d32(pc + 4 + 4 * i));
                if cmd == ew::GETDLGITEM {
                    if self.is_var_str(params[1], K_VAR_HWNDPARENT_225) {
                        self.is_nsis225 = true;
                        if params[0] == K_VAR_SPEC_OUTDIR_225 {
                            self.is_nsis200 = true;
                            break;
                        }
                    }
                } else if params[0] == K_VAR_SPEC_OUTDIR_225 && params[2] == 0 && params[3] == 0 && self.is_var_str(params[1], K_VAR_OUTDIR)
                {
                    self.is_nsis225 = true;
                }
            }
        }

        let mut park_ver_was_detected = false;
        if !strong_nsis && !self.is_nsis225 && !self.is_nsis200 {
            let mut mask = 0u32;
            let num_insert_max = if self.is_unicode { 4 } else { 2 };
            let mut p2 = bh.offset as usize;
            for _ in 0..bh.num {
                let cmd = self.d32(p2);
                let pc = p2;
                p2 += K_CMD_SIZE;
                if cmd < ew::WRITEUNINSTALLER || cmd > ew::WRITEUNINSTALLER + num_insert_max {
                    continue;
                }
                let params: [u32; 6] = std::array::from_fn(|i| self.d32(pc + 4 + 4 * i));
                if params[4] != 0 || params[5] != 0 || params[0] <= 1 || params[3] <= 1 {
                    continue;
                }
                let alt_param = params[3];
                if !self.is_good_string(params[0]) || !self.is_good_string(alt_param) {
                    continue;
                }
                let mut additional = 0u32;
                if self.get_var_index_finished(alt_param, b'\\', &mut additional) != K_VAR_INSTDIR as i32 {
                    continue;
                }
                if self.are_two_param_strings_equal(alt_param + additional, params[0]) {
                    let num_inserts = cmd - ew::WRITEUNINSTALLER;
                    mask |= 1 << num_inserts;
                }
            }
            if mask == 1 {
                park_ver_was_detected = true;
            } else if mask != 0 {
                let mut new_type = self.nsis_type;
                if self.is_unicode {
                    match mask {
                        0x8 => new_type = NsisType::Park2,
                        0x10 => new_type = NsisType::Park3,
                        _ => {}
                    }
                } else {
                    match mask {
                        0x2 => new_type = NsisType::Park2,
                        0x4 => new_type = NsisType::Park3,
                        _ => {}
                    }
                }
                if new_type != self.nsis_type {
                    park_ver_was_detected = true;
                    self.nsis_type = new_type;
                }
            }
        }

        self.find_bad_cmd(bh);

        if self.bad_cmd < ew::REGISTERDLL as i32 {
            return;
        }
        if strong_park && !park_ver_was_detected && self.bad_cmd < ew::SECTIONSET as i32 {
            self.nsis_type = NsisType::Park3;
            self.log_cmd_is_enabled = true;
            self.find_bad_cmd(bh);
            if self.bad_cmd > 0 && self.bad_cmd < ew::SECTIONSET as i32 {
                self.nsis_type = NsisType::Park2;
                self.log_cmd_is_enabled = false;
                self.find_bad_cmd(bh);
                if self.bad_cmd > 0 && self.bad_cmd < ew::SECTIONSET as i32 {
                    self.nsis_type = NsisType::Park1;
                    self.find_bad_cmd(bh);
                }
            }
        }
        if self.bad_cmd >= ew::SECTIONSET as i32 {
            self.log_cmd_is_enabled = !self.log_cmd_is_enabled;
            self.find_bad_cmd(bh);
            if self.bad_cmd >= ew::SECTIONSET as i32 && self.log_cmd_is_enabled {
                self.log_cmd_is_enabled = false;
                self.find_bad_cmd(bh);
            }
        }
    }

    /// GetVarIndex.
    pub(crate) fn get_var_index(&self, str_pos: u32) -> i32 {
        if str_pos >= self.num_string_chars {
            return -1;
        }
        if self.is_unicode {
            if self.num_string_chars - str_pos < 3 * 2 {
                return -1;
            }
            let p = self.str_off(str_pos);
            let code = self.d16(p);
            if self.is_park() {
                if code != PARK_CODE_VAR {
                    return -1;
                }
                let n = self.d16(p + 2);
                if n == 0 {
                    return -1;
                }
                return convert_number_park(n) as i32;
            }
            if code != NS_3_CODE_VAR {
                return -1;
            }
            let n = self.d16(p + 2);
            if n == 0 {
                return -1;
            }
            return convert_number_ns3_unicode(n) as i32;
        }
        if self.num_string_chars - str_pos < 4 {
            return -1;
        }
        let p = self.str_off(str_pos);
        let c = self.d8(p);
        if self.nsis_type == NsisType::Nsis3 {
            if c != NS_3_CODE_VAR {
                return -1;
            }
        } else if c != NS_CODE_VAR {
            return -1;
        }
        let c0 = self.d8(p + 1);
        if c0 == 0 {
            return -1;
        }
        let c1 = self.d8(p + 2);
        if c1 == 0 {
            return -1;
        }
        decode_number_from_2_chars(c0, c1) as i32
    }

    /// GetVarIndex(strPos, resOffset).
    pub(crate) fn get_var_index_off(&self, str_pos: u32, res_offset: &mut u32) -> i32 {
        *res_offset = 0;
        let vi = self.get_var_index(str_pos);
        if vi < 0 {
            return vi;
        }
        if self.is_unicode {
            if self.num_string_chars - str_pos < 2 * 2 {
                return -1;
            }
            *res_offset = 2;
        } else {
            if self.num_string_chars - str_pos < 3 {
                return -1;
            }
            *res_offset = 3;
        }
        vi
    }

    /// GetVarIndexFinished.
    pub(crate) fn get_var_index_finished(&self, str_pos: u32, end_char: u8, res_offset: &mut u32) -> i32 {
        *res_offset = 0;
        let vi = self.get_var_index(str_pos);
        if vi < 0 {
            return vi;
        }
        let p = self.str_off(str_pos);
        if self.is_unicode {
            if self.num_string_chars - str_pos < 3 * 2 {
                return -1;
            }
            if self.d16(p + 4) != end_char as u32 {
                return -1;
            }
            *res_offset = 3;
        } else {
            if self.num_string_chars - str_pos < 4 {
                return -1;
            }
            if self.d8(p + 3) != end_char as u32 {
                return -1;
            }
            *res_offset = 4;
        }
        vi
    }

    /// IsVarStr.
    pub(crate) fn is_var_str(&self, str_pos: u32, var_index: u32) -> bool {
        if var_index > 0x7FFF {
            return false;
        }
        let mut ro = 0;
        self.get_var_index_finished(str_pos, 0, &mut ro) == var_index as i32
    }

    /// IsAbsolutePathVar.
    fn is_absolute_path_var(&self, str_pos: u32) -> bool {
        matches!(self.get_var_index(str_pos), v if v == K_VAR_INSTDIR as i32 || v == K_VAR_EXEDIR as i32 || v == K_VAR_TEMP as i32 || v == K_VAR_PLUGINSDIR as i32)
    }

    /// SetItemName.
    pub(crate) fn set_item_name(&mut self, item: &mut Item, str_pos: u32) -> Result<()> {
        item.prefix = -1;
        if self.filename_processing_was_stopped {
            if self.is_unicode {
                item.name_u = ascii_u16(K_UNKNOWN_PATH_FILE);
            } else {
                item.name_a = K_UNKNOWN_PATH_FILE.as_bytes().to_vec();
            }
            return Ok(());
        }
        let raw = self.read_string2_raw(str_pos)?;
        let is_abs = self.is_absolute_path_var(str_pos);
        if self.is_unicode {
            let len = raw.u.len();
            if len >= K_PATH_LEN_SMALL_LIMIT {
                item.name_u = ascii_u16(K_LONG_PATH_FILE);
            } else {
                if !is_abs && !is_absolute_path_u(&raw.u) {
                    item.prefix = self.u_prefixes.len() as i32 - 1;
                }
                item.name_u = raw.u;
            }
            if len >= K_PATH_LEN_BREAK_LIMIT {
                self.filename_processing_was_stopped = true;
            }
        } else {
            let len = raw.a.len();
            if len >= K_PATH_LEN_SMALL_LIMIT {
                item.name_a = K_LONG_PATH_FILE.as_bytes().to_vec();
            } else {
                if !is_abs && !is_absolute_path_a(&raw.a) {
                    item.prefix = self.a_prefixes.len() as i32 - 1;
                }
                item.name_a = raw.a;
            }
            if len >= K_PATH_LEN_BREAK_LIMIT {
                self.filename_processing_was_stopped = true;
            }
        }
        self.mem_usage_files = self.mem_usage_files.wrapping_add((item.name_a.len() + item.name_u.len() * 2 + 128) as u32);
        if self.mem_usage_files >= (1 << 29) {
            self.filename_processing_was_stopped = true;
        }
        Ok(())
    }

    /// The EW_CREATEDIR (SetOutPath) prefix collection of ReadEntries.
    pub(crate) fn add_out_path_prefix(
        &mut self,
        params: &[u32; 6],
        spec_outdir_var_index: u32,
        spec_outdir_u: &[u16],
        spec_outdir_a: &[u8],
    ) -> Result<()> {
        let mut par0 = params[0];
        let mut res_offset = 0;
        let idx = self.get_var_index_off(par0, &mut res_offset);
        if idx == spec_outdir_var_index as i32 || idx == K_VAR_OUTDIR as i32 {
            par0 = par0.wrapping_add(res_offset);
        }
        let mut raw = self.read_string2_raw(par0)?;
        if self.is_unicode {
            if idx == spec_outdir_var_index as i32 {
                raw.u.splice(0..0, spec_outdir_u.iter().copied());
            } else if idx == K_VAR_OUTDIR as i32 {
                let back = self.u_prefixes.last().cloned().unwrap_or_default();
                raw.u.splice(0..0, back);
            }
            if raw.u.len() >= K_PATH_LEN_BREAK_LIMIT {
                self.createdir_processing_was_stopped = true;
            }
            if raw.u.len() >= K_PATH_LEN_SMALL_LIMIT {
                raw.u = ascii_u16(K_LONG_PATH_DIR);
            }
            self.mem_usage_dirs = self.mem_usage_dirs.wrapping_add(raw.u.len() as u32 * 2);
        } else {
            if idx == spec_outdir_var_index as i32 {
                raw.a.splice(0..0, spec_outdir_a.iter().copied());
            } else if idx == K_VAR_OUTDIR as i32 {
                let back = self.a_prefixes.last().cloned().unwrap_or_default();
                raw.a.splice(0..0, back);
            }
            if raw.a.len() >= K_PATH_LEN_BREAK_LIMIT {
                self.createdir_processing_was_stopped = true;
            }
            if raw.a.len() >= K_PATH_LEN_SMALL_LIMIT {
                raw.a = K_LONG_PATH_DIR.as_bytes().to_vec();
            }
            self.mem_usage_dirs = self.mem_usage_dirs.wrapping_add(raw.a.len() as u32);
        }
        self.mem_usage_dirs = self.mem_usage_dirs.wrapping_add(64);
        if self.mem_usage_dirs >= (1 << 25) {
            self.createdir_processing_was_stopped = true;
            if self.is_unicode {
                raw.u = ascii_u16(K_UNKNOWN_PATH_DIR);
            } else {
                raw.a = K_UNKNOWN_PATH_DIR.as_bytes().to_vec();
            }
        }
        if self.is_unicode {
            self.u_prefixes.push(raw.u);
        } else {
            self.a_prefixes.push(raw.a);
        }
        Ok(())
    }

    fn compare_items(&self, i1: &Item, i2: &Item) -> std::cmp::Ordering {
        use std::cmp::Ordering::*;
        let c = i1.pos.cmp(&i2.pos);
        if c != Equal {
            return c;
        }
        if i1.is_empty_file {
            if !i2.is_empty_file {
                return Less;
            }
        } else if i2.is_empty_file {
            return Greater;
        }
        if self.is_unicode {
            if i1.prefix != i2.prefix {
                if i1.prefix < 0 {
                    return Less;
                }
                if i2.prefix < 0 {
                    return Greater;
                }
                let c = self.u_prefixes[i1.prefix as usize].cmp(&self.u_prefixes[i2.prefix as usize]);
                if c != Equal {
                    return c;
                }
            }
            i1.name_u.cmp(&i2.name_u)
        } else {
            if i1.prefix != i2.prefix {
                if i1.prefix < 0 {
                    return Less;
                }
                if i2.prefix < 0 {
                    return Greater;
                }
                let c = self.a_prefixes[i1.prefix as usize].cmp(&self.a_prefixes[i2.prefix as usize]);
                if c != Equal {
                    return c;
                }
            }
            i1.name_a.cmp(&i2.name_a)
        }
    }

    /// SortItems.
    fn sort_items(&mut self) -> Result<()> {
        let mut items = std::mem::take(&mut self.items);
        // CRecordVector::Sort (heap sort, not stable): ported exactly, because equal items
        // are merged below and the survivor depends on the resulting order.
        {
            let mut idx: Vec<usize> = (0..items.len()).collect();
            heap_sort(&mut idx, |&a, &b| self.compare_items(&items[a], &items[b]));
            let mut old: Vec<Option<Item>> = items.into_iter().map(Some).collect();
            items = idx.iter().map(|&i| old[i].take().unwrap()).collect();
        }
        {
            let mut out: Vec<Item> = Vec::with_capacity(items.len());
            for it in items.into_iter() {
                if let Some(i1) = out.last()
                    && !i1.is_empty_file
                    && i1.pos == it.pos
                {
                    let same = if self.is_unicode {
                        i1.name_u == it.name_u
                            && (i1.prefix == it.prefix
                                || (i1.prefix >= 0
                                    && it.prefix >= 0
                                    && self.u_prefixes[i1.prefix as usize] == self.u_prefixes[it.prefix as usize]))
                    } else {
                        i1.name_a == it.name_a
                            && (i1.prefix == it.prefix
                                || (i1.prefix >= 0
                                    && it.prefix >= 0
                                    && self.a_prefixes[i1.prefix as usize] == self.a_prefixes[it.prefix as usize]))
                    };
                    if same {
                        continue;
                    }
                }
                out.push(it);
            }
            items = out;
        }
        for i in 0..items.len() {
            if items[i].is_empty_file {
                continue;
            }
            let cur_pos = items[i].pos.wrapping_add(4);
            for next in i + 1..items.len() {
                let next_pos = items[next].pos;
                if cur_pos <= next_pos {
                    items[i].estimated_size_defined = true;
                    items[i].estimated_size = next_pos - cur_pos;
                    break;
                }
            }
        }
        self.items = items;
        if !self.is_solid {
            let stream = self.stream.clone().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
            for i in 0..self.items.len() {
                if self.items[i].is_empty_file {
                    continue;
                }
                let pos = self.pos_of_non_solid_item(i);
                let mut sig = [0u8; 10];
                let mut raw = RawReader::new(stream.clone(), pos, self.first_header.arc_size as u64);
                let n = sz_core::stream::read_full(&mut raw, &mut sig)?;
                if n < 4 {
                    return Err(exc());
                }
                let item = &mut self.items[i];
                let mut size = u32le(&sig, 0);
                if size & K_MASK_IS_COMPRESSED != 0 {
                    item.is_compressed = true;
                    size &= !K_MASK_IS_COMPRESSED;
                    if self.method == Method::Lzma {
                        if n < 9 {
                            return Err(exc());
                        }
                        let o = 4 + 1 + usize::from(self.filter_flag);
                        item.dictionary_size = u32le(&sig, o);
                    }
                } else {
                    item.is_compressed = false;
                    item.size = size;
                    item.size_defined = true;
                }
                item.compressed_size = size;
                item.compressed_size_defined = true;
            }
        }
        Ok(())
    }

    /// Parse.
    fn parse(&mut self) -> Result<()> {
        if self.size < 4 + 12 * 8 {
            self.is_64bit = false;
        } else {
            self.is_64bit = true;
            for k in 0..8 {
                if u32le(&self.data, 4 + 12 * k + 4) != 0 {
                    self.is_64bit = false;
                }
            }
        }
        let bho_size = if self.is_64bit { 12 } else { 8 };
        if self.size < 4 + bho_size * 8 {
            return Err(exc());
        }
        let bh = |k: usize, d: &[u8]| BlockHeader::parse(&d[4 + bho_size * k..], bho_size);
        let bh_entries = bh(2, &self.data)?;
        let bh_strings = bh(3, &self.data)?;
        let bh_lang_tables = bh(4, &self.data)?;
        let mut bh_font = BlockHeader::default();
        if self.script_enabled {
            self.bh_pages = bh(0, &self.data)?;
            self.bh_sections = bh(1, &self.data)?;
            self.bh_ctl_colors = bh(5, &self.data)?;
            bh_font = bh(6, &self.data)?;
            self.bh_data = bh(7, &self.data)?;
        }

        self.strings_pos = bh_strings.offset;
        if self.strings_pos as usize > self.size || bh_lang_tables.offset as usize > self.size || bh_entries.offset as usize > self.size {
            return Err(exc());
        }
        {
            if bh_lang_tables.offset < bh_strings.offset {
                return Err(exc());
            }
            let string_table_size = bh_lang_tables.offset - bh_strings.offset;
            if string_table_size < 2 {
                return Err(exc());
            }
            let sd = self.strings_pos as usize;
            if self.data[sd + string_table_size as usize - 1] != 0 {
                return Err(exc());
            }
            self.is_unicode = self.d16(sd) == 0;
            self.num_string_chars = string_table_size;
            if self.is_unicode {
                if string_table_size & 1 != 0 {
                    return Err(exc());
                }
                self.num_string_chars >>= 1;
                if self.data[sd + string_table_size as usize - 2] != 0 {
                    return Err(exc());
                }
            }
        }
        if bh_entries.num > (1 << 24) {
            return Err(exc());
        }
        if bh_entries.num as usize * K_CMD_SIZE > self.size - bh_entries.offset as usize {
            return Err(exc());
        }

        self.detect_nsis_type(&bh_entries);
        self.decoder.is_nsis_deflate = self.nsis_type != NsisType::Nsis3;

        if self.script_enabled {
            self.parse_script_header(&bh_entries, &bh_lang_tables, bh_font, bho_size)?;
        }

        self.read_entries(&bh_entries)?;

        if self.script_enabled {
            self.add_unreferenced_strings();
        }
        self.sort_items()
    }

    pub(crate) fn seek_to(&mut self, pos: u64) {
        self.decoder.input_pos = pos;
    }

    pub fn pos_of_solid_item(&self, index: usize) -> u64 {
        4 + self.first_header.header_size as u64 + self.items[index].pos as u64
    }
    pub fn pos_of_non_solid_item(&self, index: usize) -> u64 {
        self.data_stream_offset + self.non_solid_start_offset as u64 + 4 + self.items[index].pos as u64
    }

    /// InitDecoder (solid): starts the decoder at the current position of the stream.
    pub(crate) fn init_decoder(&mut self) -> Result<bool> {
        let stream = self.stream.clone().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
        let raw = RawReader::new(stream, self.decoder.input_pos, self.first_header.arc_size as u64);
        self.decoder.init(raw)
    }

    /// Open2.
    fn open2(&mut self, sig: &[u8]) -> Result<()> {
        const K_SIG_SIZE: usize = 4 + 1 + 5 + 2;
        if sig.len() < K_SIG_SIZE {
            return Err(exc());
        }
        self.header_is_compressed = true;
        self.is_solid = true;
        self.filter_flag = false;
        self.use_filter = false;
        self.dictionary_size = 1;
        self.after_header_size = 0;

        let mut compressed_header_size = u32le(sig, 0);
        if compressed_header_size == self.first_header.header_size {
            self.header_is_compressed = false;
            self.is_solid = false;
            self.method = Method::Copy;
        } else if let Some((d, f)) = is_lzma_flag(sig) {
            self.dictionary_size = d;
            self.filter_flag = f;
            self.method = Method::Lzma;
        } else if sig[3] == 0x80 {
            self.is_solid = false;
            if let Some((d, f)) = is_lzma_flag(&sig[4..]) {
                self.dictionary_size = d;
                self.filter_flag = f;
                self.method = Method::Lzma;
            } else if is_bzip2(&sig[4..]) {
                self.method = Method::BZip2;
            } else {
                self.method = Method::Deflate;
            }
        } else if is_bzip2(sig) {
            self.method = Method::BZip2;
        } else {
            self.method = Method::Deflate;
        }

        if self.is_solid {
            let p = self.data_stream_offset;
            self.seek_to(p);
        } else {
            self.header_is_compressed = (compressed_header_size & K_MASK_IS_COMPRESSED) != 0;
            compressed_header_size &= !K_MASK_IS_COMPRESSED;
            self.non_solid_start_offset = compressed_header_size;
            let p = self.data_stream_offset + 4;
            self.seek_to(p);
        }

        if self.first_header.header_size == 0 {
            return Err(exc());
        }
        let hs = self.first_header.header_size as usize;
        let mut data = Vec::new();
        data.try_reserve_exact(hs).map_err(|_| SzError::OutOfMemory)?;
        data.resize(hs, 0);
        self.data = data;
        self.size = hs;

        self.decoder.method = self.method;
        self.decoder.filter_flag = self.filter_flag;
        self.decoder.solid = self.is_solid;
        self.decoder.is_nsis_deflate = true;
        self.decoder.input = self.stream.clone();
        self.decoder.input_end = self.first_header.arc_size as u64;
        self.decoder.buffer = vec![0u8; K_INPUT_BUF_SIZE];
        self.decoder.stream_pos = 0;

        if self.header_is_compressed {
            let stream = self.stream.clone().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
            let raw = RawReader::new(stream, self.decoder.input_pos, self.first_header.arc_size as u64);
            self.use_filter = self.decoder.init(raw)?;
            if self.is_solid {
                let mut buf = [0u8; 4];
                let n = self.decoder.read(&mut buf)?;
                if n != 4 || u32le(&buf, 0) != self.first_header.header_size {
                    return Err(exc());
                }
            }
            {
                let mut data = std::mem::take(&mut self.data);
                let n = self.decoder.read(&mut data);
                self.data = data;
                if n? != hs {
                    return Err(exc());
                }
            }
            if self.script_enabled && self.is_solid {
                let mut ah = vec![0u8; 1 << 12];
                let n = self.decoder.read(&mut ah)?;
                ah.truncate(n);
                self.after_header_size = n as u32;
                self.after_header = ah;
            }
        } else {
            let stream = self.stream.clone().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
            let mut raw = RawReader::new(stream, self.decoder.input_pos, self.first_header.arc_size as u64);
            let mut data = std::mem::take(&mut self.data);
            let n = sz_core::stream::read_full(&mut raw, &mut data);
            self.data = data;
            if n? < hs {
                return Err(exc());
            }
        }
        self.parse()
    }

    /// Open. `stream` is positioned at its start (StartOffset = 0).
    pub fn open(&mut self, in_stream: InStreamRef, max_check_start: Option<u64>) -> Result<()> {
        self.clear();
        self.start_offset = 0;
        const K_START_HEADER_SIZE: usize = 4 * 7;
        const K_STEP: usize = 512;
        let mut buf = [0u8; K_STEP];
        let mut pos = self.start_offset;
        let mut buf_size;
        let mut pe_pos: u64 = u64::MAX;
        let file_size = in_stream.size()?;
        loop {
            buf_size = in_stream.read_full_at(pos, &mut buf)?;
            if buf_size < K_START_HEADER_SIZE {
                return Err(SzError::NotArchive);
            }
            if buf[4..4 + K_SIGNATURE_SIZE] == K_SIGNATURE {
                break;
            }
            if is_arc_pe(&buf[..buf_size]) {
                pe_pos = pos;
            }
            pos += K_STEP as u64;
            let proc = pos - self.start_offset;
            if let Some(m) = max_check_start
                && proc > m
            {
                if pe_pos == 0 {
                    if proc > (1 << 20) {
                        return Err(SzError::NotArchive);
                    }
                } else {
                    return Err(SzError::NotArchive);
                }
            }
        }

        if pe_pos == u64::MAX {
            let mut pos_cur = self.start_offset;
            loop {
                if pos_cur < K_STEP as u64 {
                    break;
                }
                pos_cur -= K_STEP as u64;
                if pos - pos_cur > (1 << 20) {
                    break;
                }
                let n = in_stream.read_full_at(pos_cur, &mut buf)?;
                if n < K_STEP {
                    break;
                }
                if is_arc_pe(&buf[..n]) {
                    pe_pos = pos_cur;
                    break;
                }
            }
            buf_size = in_stream.read_full_at(pos, &mut buf)?;
            if buf_size < K_START_HEADER_SIZE {
                return Err(SzError::NotArchive);
            }
        }

        self.start_offset = pos;
        let mut pe_size = 0u32;
        if pe_pos != u64::MAX {
            let pe_size64 = pos - pe_pos;
            if pe_size64 < (1 << 20) {
                pe_size = pe_size64 as u32;
                self.start_offset = pe_pos;
            }
        }

        self.data_stream_offset = pos + K_START_HEADER_SIZE as u64;
        self.first_header.flags = u32le(&buf, 0);
        if self.first_header.flags & !K_FLAGS_MASK != 0 {
            return Err(SzError::NotArchive);
        }
        self.is_installer = (self.first_header.flags & nflags::UNINSTALL) == 0;
        self.first_header.header_size = u32le(&buf, K_SIGNATURE_SIZE + 4);
        self.first_header.arc_size = u32le(&buf, K_SIGNATURE_SIZE + 8);
        if self.first_header.arc_size as usize <= K_START_HEADER_SIZE {
            return Err(SzError::NotArchive);
        }
        self.file_size = file_size;
        self.is_arc = true;

        if pe_size != 0 {
            let mut stub = vec![0u8; pe_size as usize];
            in_stream.read_exact_at(pe_pos, &mut stub).map_err(|_| SzError::NotArchive)?;
            self.exe_stub = stub;
        }

        // CLimitedInStream(pos, ArcSize)
        let avail = file_size.saturating_sub(pos).min(self.first_header.arc_size as u64);
        let lim: InStreamRef = std::sync::Arc::new(sz_core::stream::SubInStream::new(in_stream, pos, avail));
        self.stream = Some(lim);
        self.data_stream_offset -= pos;
        let res = self.open2(&buf[K_START_HEADER_SIZE..buf_size]);
        if res.is_err() {
            self.stream = None;
        }
        res
    }

    /// ConvertToUnicode.
    pub fn convert_to_unicode(&self, s: &[u8]) -> String {
        multibyte_to_string(s)
    }

    /// IsTruncated.
    pub fn is_truncated(&self) -> bool {
        self.file_size.wrapping_sub(self.start_offset) < self.first_header.arc_size as u64
    }

    /// GetReducedName (with '\\' separators, before WinPathToOsPath).
    pub fn reduced_name(&self, index: usize) -> String {
        let item = &self.items[index];
        let mut s: Vec<u16> = Vec::new();
        if item.prefix >= 0 {
            if self.is_unicode {
                s = self.u_prefixes[item.prefix as usize].clone();
            } else {
                s = multibyte_to_u16(&self.a_prefixes[item.prefix as usize]);
            }
            if !s.is_empty() && *s.last().unwrap() != b'\\' as u16 {
                s.push(b'\\' as u16);
            }
        }
        if self.is_unicode {
            s.extend_from_slice(&item.name_u);
            if item.name_u.is_empty() {
                s.extend(ascii_u16("file"));
            }
        } else {
            s.extend(multibyte_to_u16(&item.name_a));
            if item.name_a.is_empty() {
                s.extend(ascii_u16("file"));
            }
        }
        const K_REMOVE: &str = "$INSTDIR\\";
        let rl = K_REMOVE.len();
        if s.len() >= rl && s[..rl].iter().zip(K_REMOVE.bytes()).all(|(&a, b)| a < 0x80 && (a as u8).eq_ignore_ascii_case(&b)) {
            s.drain(..rl);
            if s.first() == Some(&(b'\\' as u16)) {
                s.remove(0);
            }
        }
        if item.is_patched_uninstaller() && self.exe_stub.is_empty() {
            s.extend(ascii_u16(".nsis"));
        }
        String::from_utf16_lossy(&s)
    }

    /// Clear2.
    fn clear2(&mut self) {
        self.is_unicode = false;
        self.nsis_type = NsisType::Nsis2;
        self.is_nsis225 = false;
        self.is_nsis200 = false;
        self.log_cmd_is_enabled = false;
        self.bad_cmd = -1;
        self.is_64bit = false;
        self.createdir_processing_was_stopped = false;
        self.filename_processing_was_stopped = false;
        self.mem_usage_dirs = 0;
        self.mem_usage_files = 0;
        self.name.clear();
        self.branding_text.clear();
        self.script.clear();
        self.license_files.clear();
        self.num_root_licenses = 0;
        self.num_lang_strings = 0;
        self.lang_str_ids.clear();
        self.no_parse_string_indexes.clear();
        self.main_lang = None;
        self.a_prefixes.clear();
        self.u_prefixes.clear();
        self.items.clear();
        self.exe_stub.clear();
    }

    /// Clear.
    pub fn clear(&mut self) {
        self.clear2();
        self.is_arc = false;
        self.stream = None;
    }

    pub fn release(&mut self) {
        self.decoder.release();
    }
}

/// CRecordVector::Sort (heap sort with SortRefDown).
fn heap_sort<T: Copy>(p: &mut [T], mut compare: impl FnMut(&T, &T) -> std::cmp::Ordering) {
    use std::cmp::Ordering::*;
    fn down<T: Copy>(p: &mut [T], mut k: usize, size: usize, cmp: &mut impl FnMut(&T, &T) -> std::cmp::Ordering) {
        let temp = p[k];
        loop {
            let mut s = (k << 1) + 1;
            if s > size {
                break;
            }
            if s < size && cmp(&p[s + 1], &p[s]) == Greater {
                s += 1;
            }
            if cmp(&temp, &p[s]) != Less {
                break;
            }
            p[k] = p[s];
            k = s;
        }
        p[k] = temp;
    }
    let mut size = p.len();
    if size <= 1 {
        return;
    }
    let mut i = size >> 1;
    size -= 1;
    loop {
        i -= 1;
        down(p, i, size, &mut compare);
        if i == 0 {
            break;
        }
    }
    loop {
        p.swap(0, size);
        size -= 1;
        down(p, 0, size, &mut compare);
        if size == 0 {
            break;
        }
    }
}

/// MultiByteToUnicodeString as 7-Zip does it on macOS (g_ForceToUTF8: UTF-8 decoding; the bytes
/// of invalid sequences map to the escape points U+EF00 + byte).
pub(crate) fn multibyte_to_string(b: &[u8]) -> String {
    crate::common::utf_convert::utf8_to_unicode(b)
}

/// MultiByteToUnicodeString (see [`multibyte_to_string`]).
pub(crate) fn multibyte_to_u16(s: &[u8]) -> Vec<u16> {
    multibyte_to_string(s).encode_utf16().collect()
}

fn is_letter(c: u32) -> bool {
    (b'a' as u32..=b'z' as u32).contains(&c) || (b'A' as u32..=b'Z' as u32).contains(&c)
}

/// IsAbsolutePath (non-Windows build: WCHAR_PATH_SEPARATOR is '/').
fn is_absolute_path_u(s: &[u16]) -> bool {
    let g = |i: usize| s.get(i).copied().unwrap_or(0) as u32;
    (g(0) == b'/' as u32 && g(1) == b'/' as u32) || (is_letter(g(0)) && g(1) == b':' as u32)
}
fn is_absolute_path_a(s: &[u8]) -> bool {
    let g = |i: usize| s.get(i).copied().unwrap_or(0) as u32;
    (g(0) == b'/' as u32 && g(1) == b'/' as u32) || (is_letter(g(0)) && g(1) == b':' as u32)
}

fn is_lzma(p: &[u8]) -> Option<u32> {
    if p.len() < 7 {
        return None;
    }
    let d = u32le(p, 1);
    (p[0] == 0x5D && p[1] == 0 && p[2] == 0 && p[5] == 0 && (p[6] & 0x80) == 0).then_some(d)
}

/// IsLZMA(p, dictionary, thereIsFlag).
fn is_lzma_flag(p: &[u8]) -> Option<(u32, bool)> {
    if let Some(d) = is_lzma(p) {
        return Some((d, false));
    }
    if p[0] <= 1
        && let Some(d) = is_lzma(&p[1..])
    {
        return Some((d, true));
    }
    None
}

fn is_bzip2(p: &[u8]) -> bool {
    p[0] == 0x31 && p[1] < 14
}

const K_PE_START_SIZE: usize = 0x40;
const K_PE_HEADER_SIZE: usize = 4 + 20;
const K_PE_OPT_HEADER32_SIZE_MIN: u32 = 96;

fn check_pe_offset(pe: u32) -> bool {
    (0x40..=0x1000).contains(&pe) && (pe & 7) == 0
}

/// IsArc_Pe.
fn is_arc_pe(p: &[u8]) -> bool {
    if p.len() < 2 || p[0] != b'M' || p[1] != b'Z' {
        return false;
    }
    if p.len() < K_PE_START_SIZE {
        return false;
    }
    let pe = u32le(p, 0x3C);
    if !check_pe_offset(pe) {
        return false;
    }
    let pe = pe as usize;
    if pe + K_PE_HEADER_SIZE > p.len() {
        return false;
    }
    if u32le(p, pe) != 0x0000_4550 {
        return false;
    }
    u16::from_le_bytes([p[pe + 4 + 16], p[pe + 4 + 17]]) as u32 >= K_PE_OPT_HEADER32_SIZE_MIN
}
