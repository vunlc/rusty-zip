//! Port of 7z2606-src/CPP/7zip/UI/Common/ArchiveCommandLine.{h,cpp}
//!
//! Differences: Windows-only switches (`-snz`, `-sns`, `-sni`, file-mapping `#` names, `-ad`,
//! `-seml`) are accepted and parsed but have no effect. `-slp` and `-stm` behave as in 7zz on
//! macOS: `-slp` is parsed (bad postfixes are errors) and only sets g_LargePageSize (the
//! benchmark's "(LP)" marks); `-stm` logs "Set process affinity mask: <mask> : ERROR :
//! errno=78 : Function not implemented" (no affinity API without Z7_AFFINITY_SUPPORTED). RustyZip adds one
//! switch, `-kb` (keep broken files after a data error; see `ExtractNtOptions::keep_broken`).

use crate::cmdline_parser::{Parser, SwitchForm};
use crate::extract::{ExtractOptions, OutDirMode};
use crate::extract_callback::{OverwriteMode, PathMode};
use crate::hash_calc::HashOptions;
use crate::list_file::{CP_ACP, CP_OEMCP, CP_UTF8, CP_UTF16BE, CP_UTF16LE, ListFileError, read_names_from_list_file};
use crate::open_archive::parse_complex_size;
use crate::set_properties::Property;
use crate::update::{ArcNameMode, RecursedType, RenamePair, UpdateArchiveCommand, UpdateOptions};
use crate::update_action::{ACTION_SET_ADD, ACTION_SET_DELETE, ACTION_SET_UPDATE, ActionSet, PairAction};
use crate::wildcard::{Censor, CensorPathMode, CensorPathProps, MarkMode, does_name_contain_wildcard};
use std::io::IsTerminal;
use std::path::Path;

/// CArcCmdLineException (CMessagePathException): message + optional offending string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArcCmdLineError {
    pub message: String,
    pub path: String,
}

impl ArcCmdLineError {
    pub fn new(message: &str, path: &str) -> Self {
        ArcCmdLineError { message: message.to_string(), path: path.to_string() }
    }
}

impl std::fmt::Display for ArcCmdLineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)?;
        if !self.path.is_empty() {
            write!(f, "\n{}", self.path)?;
        }
        Ok(())
    }
}

type R<T> = std::result::Result<T, ArcCmdLineError>;

/// NCommandType.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CommandType {
    #[default]
    Add = 0,
    Update,
    Delete,
    Test,
    Extract,
    ExtractFull,
    List,
    Benchmark,
    Info,
    Hash,
    Rename,
}

/// CArcCommand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ArcCommand {
    pub command_type: CommandType,
}

impl ArcCommand {
    pub fn is_from_extract_group(&self) -> bool {
        matches!(self.command_type, CommandType::Test | CommandType::Extract | CommandType::ExtractFull)
    }
    pub fn is_from_update_group(&self) -> bool {
        matches!(self.command_type, CommandType::Add | CommandType::Update | CommandType::Delete | CommandType::Rename)
    }
    pub fn is_test_command(&self) -> bool {
        self.command_type == CommandType::Test
    }
    pub fn get_path_mode(&self) -> PathMode {
        match self.command_type {
            CommandType::Test | CommandType::ExtractFull => PathMode::FullPaths,
            _ => PathMode::NoPaths,
        }
    }
}

/// k_OutStream_*
pub const OUT_STREAM_DISABLED: u32 = 0;
pub const OUT_STREAM_STDOUT: u32 = 1;
pub const OUT_STREAM_STDERR: u32 = 2;

/// CBoolPair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BoolPair {
    pub val: bool,
    pub def: bool,
}

/// CArcCmdLineOptions.
#[derive(Clone)]
pub struct ArcCmdLineOptions {
    pub help_mode: bool,
    pub case_sensitive_change: bool,
    pub case_sensitive: bool,
    pub is_in_terminal: bool,
    pub is_std_out_terminal: bool,
    pub is_std_err_terminal: bool,
    pub std_in_mode: bool,
    pub std_out_mode: bool,
    pub enable_headers: bool,
    pub disable_percents: bool,
    pub yes_to_all: bool,
    pub show_dialog: bool,
    pub tech_mode: bool,
    pub show_time: bool,
    pub list_path_separator_slash: BoolPair,
    /// `-slmu` / `-slsl` and `-slt`-style list timestamp in UTC (`g_Timestamp_Show_UTC`).
    pub timestamp_show_utc: Option<bool>,
    pub nt_security: BoolPair,
    pub alt_streams: BoolPair,
    pub hard_links: BoolPair,
    pub sym_links: BoolPair,
    pub store_owner_id: BoolPair,
    pub store_owner_name: BoolPair,
    pub list_fields: String,
    pub console_code_page: i32,
    pub censor: Censor,
    pub command: ArcCommand,
    pub archive_name: String,
    pub password_enabled: bool,
    pub password: String,
    pub hash_methods: Vec<String>,
    pub arc_censor: Censor,
    pub arc_name_for_std_in_mode: String,
    pub properties: Vec<Property>,
    pub extract_options: ExtractOptions,
    /// `OverwriteMode_Force` / `PathMode_Force`.
    pub overwrite_mode_force: bool,
    pub path_mode_force: bool,
    pub elim_dup_def: bool,
    pub update_options: UpdateOptions,
    pub hash_options: HashOptions,
    pub arc_type: String,
    pub excluded_arc_types: Vec<String>,
    pub number_for_out: u32,
    pub number_for_errors: u32,
    pub number_for_percents: u32,
    pub log_level: u32,
    pub num_iterations: u32,
    pub num_iterations_defined: bool,
    /// `-scrc` was given (hash methods for extract/test/hash).
    pub hash_switch: bool,
    /// `-shd`.
    pub hash_dir: String,
}

impl Default for ArcCmdLineOptions {
    fn default() -> Self {
        ArcCmdLineOptions {
            help_mode: false,
            case_sensitive_change: false,
            case_sensitive: false,
            is_in_terminal: false,
            is_std_out_terminal: false,
            is_std_err_terminal: false,
            std_in_mode: false,
            std_out_mode: false,
            enable_headers: false,
            disable_percents: false,
            yes_to_all: false,
            show_dialog: false,
            tech_mode: false,
            show_time: false,
            list_path_separator_slash: BoolPair { val: true, def: false },
            timestamp_show_utc: None,
            nt_security: BoolPair::default(),
            alt_streams: BoolPair::default(),
            hard_links: BoolPair::default(),
            sym_links: BoolPair::default(),
            store_owner_id: BoolPair::default(),
            store_owner_name: BoolPair::default(),
            list_fields: String::new(),
            console_code_page: -1,
            censor: Censor::default(),
            command: ArcCommand::default(),
            archive_name: String::new(),
            password_enabled: false,
            password: String::new(),
            hash_methods: Vec::new(),
            arc_censor: Censor::default(),
            arc_name_for_std_in_mode: String::new(),
            properties: Vec::new(),
            extract_options: ExtractOptions::default(),
            overwrite_mode_force: false,
            path_mode_force: false,
            elim_dup_def: false,
            update_options: UpdateOptions::default(),
            hash_options: HashOptions::default(),
            arc_type: String::new(),
            excluded_arc_types: Vec::new(),
            number_for_out: OUT_STREAM_STDOUT,
            number_for_errors: OUT_STREAM_STDERR,
            number_for_percents: OUT_STREAM_STDOUT,
            log_level: 0,
            num_iterations: 1,
            num_iterations_defined: false,
            hash_switch: false,
            hash_dir: String::new(),
        }
    }
}

#[allow(dead_code)]
mod key {
    pub const HELP1: usize = 0;
    pub const HELP2: usize = 1;
    pub const HELP3: usize = 2;
    pub const DISABLE_HEADERS: usize = 3;
    pub const DISABLE_PERCENTS: usize = 4;
    pub const SHOW_TIME: usize = 5;
    pub const LOG_LEVEL: usize = 6;
    pub const OUT_STREAM: usize = 7;
    pub const ERR_STREAM: usize = 8;
    pub const PERCENT_STREAM: usize = 9;
    pub const YES: usize = 10;
    pub const SHOW_DIALOG: usize = 11;
    pub const OVERWRITE: usize = 12;
    pub const ARCHIVE_TYPE: usize = 13;
    pub const EXCLUDED_ARC_TYPE: usize = 14;
    pub const PROPERTY: usize = 15;
    pub const OUTPUT_DIR: usize = 16;
    pub const WORKING_DIR: usize = 17;
    pub const INCLUDE: usize = 18;
    pub const EXCLUDE: usize = 19;
    pub const AR_INCLUDE: usize = 20;
    pub const AR_EXCLUDE: usize = 21;
    pub const NO_AR_NAME: usize = 22;
    pub const UPDATE: usize = 23;
    pub const VOLUME: usize = 24;
    pub const RECURSED: usize = 25;
    pub const AFFINITY: usize = 26;
    pub const SFX: usize = 27;
    pub const EMAIL: usize = 28;
    pub const HASH: usize = 29;
    pub const HASH_DIR: usize = 30;
    pub const EXTRACT_MEM_LIMIT: usize = 31;
    pub const STD_IN: usize = 32;
    pub const STD_OUT: usize = 33;
    pub const LARGE_PAGES: usize = 34;
    pub const LISTFILE_CHAR_SET: usize = 35;
    pub const CONSOLE_CHAR_SET: usize = 36;
    pub const TECH_MODE: usize = 37;
    pub const LIST_FIELDS: usize = 38;
    pub const LIST_PATH_SLASH: usize = 39;
    pub const LIST_TIMESTAMP_UTC: usize = 40;
    pub const PRESERVE_ATIME: usize = 41;
    pub const SHARE_FOR_WRITE: usize = 42;
    pub const STOP_AFTER_OPEN_ERROR: usize = 43;
    pub const CASE_SENSITIVE: usize = 44;
    pub const ARC_NAME_MODE: usize = 45;
    pub const USE_SLASH_MARK: usize = 46;
    pub const DISABLE_WILDCARD_PARSING: usize = 47;
    pub const ELIM_DUP: usize = 48;
    pub const FULL_PATH_MODE: usize = 49;
    pub const OUT_DIR_MODE: usize = 50;
    pub const HARD_LINKS: usize = 51;
    pub const SYM_LINKS_ALLOW_DANGEROUS: usize = 52;
    pub const SYM_LINKS: usize = 53;
    pub const NT_SECURITY: usize = 54;
    pub const STORE_OWNER_ID: usize = 55;
    pub const STORE_OWNER_NAME: usize = 56;
    pub const ZONE_FILE: usize = 57;
    pub const ALT_STREAMS: usize = 58;
    pub const REPLACE_COLON_FOR_ALT_STREAM: usize = 59;
    pub const WRITE_TO_ALT_STREAM_IF_COLON: usize = 60;
    pub const NAME_TRAIL_REPLACE: usize = 61;
    pub const DELETE_AFTER_COMPRESSING: usize = 62;
    pub const SET_ARC_MTIME: usize = 63;
    pub const PASSWORD: usize = 64;
    pub const KEEP_BROKEN: usize = 65;
}

const RECURSED_POST_CHAR_SET: &str = "0-";
const ARC_NAME_MODE_POST_CHAR_SET: &str = "sea";
const STREAM_POST_CHAR_SET: &str = "012";
const OVERWRITE_POST_CHAR_SET: &str = "asut";
const SOME_CLUDE_POST_STRING_MIN_SIZE: usize = 2;
const SOME_CLUDE_AFTER_RECURSED_POST_STRING_MIN_SIZE: usize = 2;

const SWITCH_FORMS: &[SwitchForm] = &[
    SwitchForm::simple("?"),
    SwitchForm::simple("h"),
    SwitchForm::simple("-help"),
    SwitchForm::simple("ba"),
    SwitchForm::simple("bd"),
    SwitchForm::simple("bt"),
    SwitchForm::string("bb", false, 0),
    SwitchForm::chr("bso", 1, STREAM_POST_CHAR_SET),
    SwitchForm::chr("bse", 1, STREAM_POST_CHAR_SET),
    SwitchForm::chr("bsp", 1, STREAM_POST_CHAR_SET),
    SwitchForm::simple("y"),
    SwitchForm::simple("ad"),
    SwitchForm::chr("ao", 1, OVERWRITE_POST_CHAR_SET),
    SwitchForm::string("t", false, 1),
    SwitchForm::string("stx", true, 1),
    SwitchForm::string("m", true, 1),
    SwitchForm::string("o", false, 1),
    SwitchForm::string("w", false, 0),
    SwitchForm::string("i", true, SOME_CLUDE_POST_STRING_MIN_SIZE),
    SwitchForm::string("x", true, SOME_CLUDE_POST_STRING_MIN_SIZE),
    SwitchForm::string("ai", true, SOME_CLUDE_POST_STRING_MIN_SIZE),
    SwitchForm::string("ax", true, SOME_CLUDE_POST_STRING_MIN_SIZE),
    SwitchForm::simple("an"),
    SwitchForm::string("u", true, 1),
    SwitchForm::string("v", true, 1),
    SwitchForm::chr("r", 0, RECURSED_POST_CHAR_SET),
    SwitchForm::string("stm", false, 0),
    SwitchForm::string("sfx", false, 0),
    SwitchForm::string("seml", false, 0),
    SwitchForm::string("scrc", true, 0),
    SwitchForm::string("shd", false, 1),
    SwitchForm::string("smemx", false, 0),
    SwitchForm::string("si", false, 0),
    SwitchForm::simple("so"),
    SwitchForm::string("slp", false, 0),
    SwitchForm::string("scs", false, 0),
    SwitchForm::string("scc", false, 0),
    SwitchForm::simple("slt"),
    SwitchForm::string("slf", false, 1),
    SwitchForm::minus("slsl"),
    SwitchForm::minus("slmu"),
    SwitchForm::simple("ssp"),
    SwitchForm::simple("ssw"),
    SwitchForm::simple("sse"),
    SwitchForm::minus("ssc"),
    SwitchForm::chr("sa", 1, ARC_NAME_MODE_POST_CHAR_SET),
    SwitchForm::string("spm", false, 0),
    SwitchForm::simple("spd"),
    SwitchForm::minus("spe"),
    SwitchForm::string("spf", false, 0),
    SwitchForm::chr("spo", 1, "dcr"),
    SwitchForm::minus("snh"),
    SwitchForm::string("snld", false, 0),
    SwitchForm::minus("snl"),
    SwitchForm::simple("sni"),
    SwitchForm::minus("snoi"),
    SwitchForm::minus("snon"),
    SwitchForm::string("snz", false, 0),
    SwitchForm::minus("sns"),
    SwitchForm::simple("snr"),
    SwitchForm::simple("snc"),
    SwitchForm::minus("snt"),
    SwitchForm::simple("sdel"),
    SwitchForm::simple("stl"),
    SwitchForm::string("p", false, 0),
    SwitchForm::minus("kb"),
];

const UNIVERSAL_WILDCARD: &str = "*";
const INCORRECT_LIST_FILE: &str = "Incorrect item in listfile.\nCheck charset encoding and -scs switch.";
const TERMINAL_OUT_ERROR: &str = "I won't write compressed data to a terminal";
const SAME_TERMINAL_ERROR: &str = "I won't write data and program's messages to same stream";
const EMPTY_FILE_PATH: &str = "Empty file path";

fn string_to_u32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok()
}

/// The -slp switch of Parse1 (Z7_LARGE_PAGES, non-Windows: Get_LargePages_RiskLevel is 0).
fn parse_large_pages(s: &str) -> R<()> {
    let mut slp_risk: u32 = 1;
    let mut flags = 0u32;
    let mut cmd = 0u32;
    let mut page_size = 0usize;
    const FLAG_USE_HUGEPAGE: u32 = 1 << 0;
    const FLAG_NO_MADVISE: u32 = 1 << 2;
    const FLAG_NO_HUGEPAGE: u32 = 1 << 3;
    const FLAG_FAIL_STOP: u32 = 1 << 15;
    const FLAG_DIRECT_THRESHOLD: u32 = 1 << 17;
    let bits = usize::BITS;
    if s == "-" {
        slp_risk = 0;
    } else if !s.is_empty() {
        for (i, s2) in s.split(':').enumerate() {
            if s2.is_empty() {
                continue;
            }
            let lower = s2.to_ascii_lowercase();
            if i == 0 {
                if let Some(v) = string_to_u32(s2) {
                    slp_risk = v;
                    continue;
                }
            } else if let Some(rest) = lower.strip_prefix("ps") {
                if let Some(ps) = string_to_u32(rest).filter(|&v| v < bits) {
                    page_size = 1 << ps;
                    flags |= crate::sys::LARGE_PAGES_FLAG_DIRECT_PAGE_SIZE;
                    continue;
                }
            } else if let Some(rest) = lower.strip_prefix("min") {
                if string_to_u32(rest).is_some_and(|v| v < bits) {
                    flags |= FLAG_DIRECT_THRESHOLD;
                    continue;
                }
            } else if lower == "failstop" {
                flags |= FLAG_FAIL_STOP;
                continue;
            } else if lower == "nomadvise" {
                cmd = FLAG_NO_MADVISE;
                continue;
            } else if lower == "nohuge" {
                cmd = FLAG_NO_HUGEPAGE;
                continue;
            }
            return Err(ArcCmdLineError::new("Unsupported switch postfix for -slp", s));
        }
    }
    if slp_risk == 0 {
        cmd = crate::sys::LARGE_PAGES_FLAG_NO_PAGECODE;
    }
    if cmd == 0 {
        cmd = FLAG_USE_HUGEPAGE;
    }
    flags |= cmd;
    crate::sys::large_page_set(flags, page_size);
    Ok(())
}

fn get_recursed_type_from_index(index: Option<usize>) -> RecursedType {
    match index {
        Some(0) => RecursedType::WildcardOnlyRecursed,
        Some(1) => RecursedType::NonRecursed,
        _ => RecursedType::Recursed,
    }
}

const COMMANDS: &str = "audtexlbih";

fn parse_archive_command(s: &str) -> Option<ArcCommand> {
    let s = s.to_ascii_lowercase();
    if s.chars().count() == 1 {
        let c = s.chars().next().unwrap();
        if !c.is_ascii() {
            return None;
        }
        let idx = COMMANDS.find(c)?;
        let ct = [
            CommandType::Add,
            CommandType::Update,
            CommandType::Delete,
            CommandType::Test,
            CommandType::Extract,
            CommandType::ExtractFull,
            CommandType::List,
            CommandType::Benchmark,
            CommandType::Info,
            CommandType::Hash,
        ][idx];
        return Some(ArcCommand { command_type: ct });
    }
    if s == "rn" {
        return Some(ArcCommand { command_type: CommandType::Rename });
    }
    None
}

/// CNameOption.
#[derive(Debug, Clone, Copy)]
struct NameOption {
    include: bool,
    wildcard_matching: bool,
    mark_mode: MarkMode,
    recursed_type: RecursedType,
}

impl Default for NameOption {
    fn default() -> Self {
        NameOption { include: true, wildcard_matching: true, mark_mode: MarkMode::FileOrDir, recursed_type: RecursedType::NonRecursed }
    }
}

fn add_name_to_censor(censor: &mut Censor, nop: &NameOption, name: &str) {
    let recursed = match nop.recursed_type {
        RecursedType::WildcardOnlyRecursed => does_name_contain_wildcard(name),
        RecursedType::Recursed => true,
        RecursedType::NonRecursed => false,
    };
    let props = CensorPathProps { recursive: recursed, wildcard_matching: nop.wildcard_matching, mark_mode: nop.mark_mode };
    censor.add_pre_item(nop.include, name, props);
}

fn add_rename_pair(pairs: &mut Vec<RenamePair>, old: &str, new: &str, t: RecursedType, wildcard_matching: bool) -> R<()> {
    let mut pair = RenamePair::new(old, new);
    pair.recursed_type = t;
    pair.wildcard_parsing = wildcard_matching;
    if !pair.prepare() {
        let mut val = format!("{}\n{}\n", pair.old_name, pair.new_name);
        if t == RecursedType::Recursed {
            val.push_str("-r");
        } else if t == RecursedType::WildcardOnlyRecursed {
            val.push_str("-r0");
        }
        return Err(ArcCmdLineError::new("Unsupported rename command:", &val));
    }
    pairs.push(pair);
    Ok(())
}

fn add_to_censor_from_list_file(
    rename_pairs: Option<&mut Vec<RenamePair>>,
    censor: &mut Censor,
    nop: &NameOption,
    file_name: &str,
    code_page: u32,
) -> R<()> {
    let names = match read_names_from_list_file(Path::new(file_name), code_page) {
        Ok(n) => n,
        Err(ListFileError::Io(e)) => {
            let m = format!("The file operation error for listfile\n{}", crate::error_msg::io_error_text(&e));
            return Err(ArcCmdLineError::new(&m, file_name));
        }
        Err(_) => return Err(ArcCmdLineError::new(INCORRECT_LIST_FILE, file_name)),
    };
    if let Some(pairs) = rename_pairs {
        if names.len() % 2 != 0 {
            return Err(ArcCmdLineError::new(INCORRECT_LIST_FILE, file_name));
        }
        for ch in names.chunks(2) {
            add_rename_pair(pairs, &ch[0], &ch[1], nop.recursed_type, nop.wildcard_matching)?;
        }
    } else {
        for n in &names {
            add_name_to_censor(censor, nop, n);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn add_to_censor_from_non_switches_strings(
    mut rename_pairs: Option<&mut Vec<RenamePair>>,
    start_index: usize,
    censor: &mut Censor,
    non_switch_strings: &[String],
    stop_switch_index: Option<usize>,
    nop: &NameOption,
    there_are_switch_includes: bool,
    code_page: u32,
) -> R<()> {
    if (rename_pairs.is_some() || non_switch_strings.len() == start_index) && !there_are_switch_includes {
        add_name_to_censor(censor, &NameOption::default(), UNIVERSAL_WILDCARD);
    }
    let stop = stop_switch_index.unwrap_or(non_switch_strings.len());
    let mut old_index: Option<usize> = None;
    for i in start_index..non_switch_strings.len() {
        let s = &non_switch_strings[i];
        if s.is_empty() {
            return Err(ArcCmdLineError::new(EMPTY_FILE_PATH, ""));
        }
        if i < stop && s.starts_with('@') {
            add_to_censor_from_list_file(rename_pairs.as_deref_mut(), censor, nop, &s[1..], code_page)?;
        } else if let Some(pairs) = rename_pairs.as_deref_mut() {
            match old_index {
                None => old_index = Some(i),
                Some(o) => {
                    add_rename_pair(pairs, &non_switch_strings[o], s, RecursedType::NonRecursed, nop.wildcard_matching)?;
                    old_index = None;
                }
            }
        } else {
            add_name_to_censor(censor, nop, s);
        }
    }
    if let Some(o) = old_index {
        return Err(ArcCmdLineError::new("There is no second file name for rename pair:", &non_switch_strings[o]));
    }
    Ok(())
}

fn add_switch_wildcards_to_censor(censor: &mut Censor, strings: &[String], nop: &NameOption, code_page: u32) -> R<()> {
    for name in strings {
        let chars: Vec<char> = name.chars().collect();
        let at = |p: usize| chars.get(p).copied().unwrap_or('\0');
        if chars.len() < SOME_CLUDE_POST_STRING_MIN_SIZE {
            return Err(ArcCmdLineError::new("Too short switch", name));
        }
        if !nop.include {
            if name.eq_ignore_ascii_case("td") {
                censor.exclude_dir_items = true;
                continue;
            }
            if name.eq_ignore_ascii_case("tf") {
                censor.exclude_file_items = true;
                continue;
            }
        }
        let mut nop2 = *nop;
        let mut pos = 0usize;
        let (mut type_used, mut recursed_used, mut matching_used) = (false, false, false);
        let mut error = false;
        loop {
            let mut c = at(pos).to_ascii_lowercase();
            if c == 'r' {
                if recursed_used {
                    error = true;
                    break;
                }
                recursed_used = true;
                pos += 1;
                c = at(pos);
                let index = if c.is_ascii() && c != '\0' { RECURSED_POST_CHAR_SET.find(c) } else { None };
                nop2.recursed_type = get_recursed_type_from_index(index);
                if index.is_some() {
                    pos += 1;
                    continue;
                }
            }
            if c == 'w' {
                if matching_used {
                    error = true;
                    break;
                }
                matching_used = true;
                nop2.wildcard_matching = true;
                pos += 1;
                if at(pos) == '-' {
                    nop2.wildcard_matching = false;
                    pos += 1;
                }
            } else if c == 'm' {
                if type_used {
                    error = true;
                    break;
                }
                type_used = true;
                pos += 1;
                nop2.mark_mode = MarkMode::StrictFile;
                let c = at(pos);
                if c == '-' {
                    nop2.mark_mode = MarkMode::FileOrDir;
                    pos += 1;
                } else if c == '2' {
                    nop2.mark_mode = MarkMode::StrictFileIfWildcard;
                    pos += 1;
                }
            } else {
                break;
            }
        }
        if error {
            return Err(ArcCmdLineError::new("inorrect switch", name));
        }
        if chars.len() < pos + SOME_CLUDE_AFTER_RECURSED_POST_STRING_MIN_SIZE {
            return Err(ArcCmdLineError::new("Too short switch", name));
        }
        let tail: String = chars[pos + 1..].iter().collect();
        match chars[pos] {
            '!' => add_name_to_censor(censor, &nop2, &tail),
            '@' => add_to_censor_from_list_file(None, censor, &nop2, &tail, code_page)?,
            _ => return Err(ArcCmdLineError::new("Incorrect wildcard type marker", name)),
        }
    }
    Ok(())
}

const UPDATE_PAIR_STATE_ID_SET: &str = "pqrxyzw";
const UPDATE_PAIR_STATE_NOT_SUPPORTED_ACTIONS: [i32; 7] = [2, 2, 1, -1, -1, -1, -1];
const NUM_UPDATE_PAIR_ACTIONS: u32 = 4;

fn parse_update_command_string2(command: &str, action_set: &mut ActionSet) -> Option<String> {
    let chars: Vec<char> = command.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i].to_ascii_lowercase();
        let state_pos = if c.is_ascii() { UPDATE_PAIR_STATE_ID_SET.find(c) } else { None };
        let Some(state_pos) = state_pos else {
            return Some(chars[i..].iter().collect());
        };
        i += 1;
        if i >= chars.len() {
            return None;
        }
        let c = chars[i];
        if c < '0' || (c as u32) >= '0' as u32 + NUM_UPDATE_PAIR_ACTIONS {
            return None;
        }
        let action_pos = c as u32 - '0' as u32;
        action_set.state_actions[state_pos] =
            [PairAction::Ignore, PairAction::Copy, PairAction::Compress, PairAction::CompressAsAnti][action_pos as usize];
        if UPDATE_PAIR_STATE_NOT_SUPPORTED_ACTIONS[state_pos] == action_pos as i32 {
            return None;
        }
        i += 1;
    }
    Some(String::new())
}

fn parse_update_command_string(options: &mut UpdateOptions, strings: &[String], default_action_set: &ActionSet) -> R<()> {
    let err = |s: &str| ArcCmdLineError::new("incorrect update switch command", s);
    for s in strings {
        if s == "-" {
            if options.update_archive_itself {
                options.update_archive_itself = false;
                options.commands.remove(0);
            }
            continue;
        }
        let mut action_set = *default_action_set;
        let post = parse_update_command_string2(s, &mut action_set).ok_or_else(|| err(s))?;
        if post.is_empty() {
            if options.update_archive_itself {
                options.commands[0].action_set = action_set;
            }
        } else {
            let Some(path) = post.strip_prefix('!') else { return Err(err(s)) };
            if path.is_empty() {
                return Err(err(s));
            }
            options.commands.push(UpdateArchiveCommand {
                user_archive_path: path.to_string(),
                archive_path: Default::default(),
                action_set,
            });
        }
    }
    Ok(())
}

fn set_add_command_options(ct: CommandType, parser: &Parser, options: &mut UpdateOptions) -> R<()> {
    let default_action_set = match ct {
        CommandType::Add => ACTION_SET_ADD,
        CommandType::Delete => ACTION_SET_DELETE,
        _ => ACTION_SET_UPDATE,
    };
    options.update_archive_itself = true;
    options.commands.clear();
    options.commands.push(UpdateArchiveCommand {
        user_archive_path: String::new(),
        archive_path: Default::default(),
        action_set: default_action_set,
    });
    if parser[key::UPDATE].there_is {
        parse_update_command_string(options, &parser[key::UPDATE].post_strings, &default_action_set)?;
    }
    if parser[key::WORKING_DIR].there_is {
        let s = &parser[key::WORKING_DIR].post_strings[0];
        options.working_dir = if s.is_empty() {
            let mut t = std::env::temp_dir().to_string_lossy().into_owned();
            if !t.ends_with('/') {
                t.push('/');
            }
            t
        } else {
            s.clone()
        };
    }
    options.sfx_mode = parser[key::SFX].there_is;
    if options.sfx_mode {
        options.sfx_module = parser[key::SFX].post_strings[0].clone();
    }
    if parser[key::VOLUME].there_is {
        let sv = &parser[key::VOLUME].post_strings;
        for (i, s) in sv.iter().enumerate() {
            let size = parse_complex_size(s).ok_or_else(|| ArcCmdLineError::new("Incorrect volume size:", s))?;
            if i == sv.len() - 1 && size == 0 {
                return Err(ArcCmdLineError::new("zero size last volume is not allowed", ""));
            }
            options.volumes_sizes.push(size);
        }
    }
    Ok(())
}

fn set_method_options(parser: &Parser, properties: &mut Vec<Property>) {
    if parser[key::PROPERTY].there_is {
        for s in &parser[key::PROPERTY].post_strings {
            let (name, value) = match s.find('=') {
                Some(i) => (s[..i].to_string(), s[i + 1..].to_string()),
                None => (s.clone(), String::new()),
            };
            properties.push(Property { name, value });
        }
    }
}

fn find_charset(parser: &Parser, k: usize, byte_only: bool, default: i32) -> R<i32> {
    if !parser[k].there_is {
        return Ok(default);
    }
    let name = parser[k].post_strings.last().cloned().unwrap_or_default();
    if let Some(v) = string_to_u32(&name)
        && v < (1 << 16)
    {
        return Ok(v as i32);
    }
    let name = name.to_ascii_lowercase();
    let pairs: &[(&str, u32)] =
        &[("utf-8", CP_UTF8), ("win", CP_ACP), ("dos", CP_OEMCP), ("utf-16le", CP_UTF16LE), ("utf-16be", CP_UTF16BE)];
    let num = if byte_only { 3 } else { pairs.len() };
    for (n, cp) in &pairs[..num] {
        if name == *n {
            return Ok(*cp as i32);
        }
    }
    Err(ArcCmdLineError::new("Unsupported charset:", &name))
}

fn set_bool_pair(parser: &Parser, id: usize, bp: &mut BoolPair) {
    bp.def = parser[id].there_is;
    if bp.def {
        bp.val = !parser[id].with_minus;
    }
}

/// ParseSizeString (`-smemx`).
pub fn parse_size_string(s: &str) -> Option<u64> {
    let digits = s.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    let v: u64 = s[..digits].parse().ok()?;
    let rest = &s[digits..];
    if rest.is_empty() {
        return Some(v);
    }
    if rest.len() != 1 {
        return None;
    }
    let bits = match rest.as_bytes()[0].to_ascii_lowercase() {
        b'b' => 0,
        b'k' => 10,
        b'm' => 20,
        b'g' => 30,
        b't' => 40,
        _ => return None,
    };
    let v2 = v << bits;
    if v2 >> bits != v {
        return None;
    }
    Some(v2)
}

/// CArcCmdLineParser.
#[derive(Debug, Default)]
pub struct ArcCmdLineParser {
    pub parser: Parser,
    pub parse1_log: String,
}

impl ArcCmdLineParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse1: switches that affect the console (headers, streams, log level, case mode).
    pub fn parse1(&mut self, command_strings: &[String], options: &mut ArcCmdLineOptions) -> R<()> {
        self.parse1_log.clear();
        let parser = &mut self.parser;
        if !parser.parse_strings(SWITCH_FORMS, command_strings) {
            return Err(ArcCmdLineError::new(&parser.error_message, &parser.error_line));
        }
        options.is_in_terminal = std::io::stdin().is_terminal();
        options.is_std_out_terminal = std::io::stdout().is_terminal();
        options.is_std_err_terminal = std::io::stderr().is_terminal();
        options.help_mode = parser[key::HELP1].there_is || parser[key::HELP2].there_is || parser[key::HELP3].there_is;
        options.yes_to_all = parser[key::YES].there_is;
        options.std_in_mode = parser[key::STD_IN].there_is;
        options.std_out_mode = parser[key::STD_OUT].there_is;
        options.enable_headers = !parser[key::DISABLE_HEADERS].there_is;
        if parser[key::LIST_FIELDS].there_is {
            options.list_fields = parser[key::LIST_FIELDS].post_strings[0].clone();
        }
        if parser[key::LIST_PATH_SLASH].there_is {
            options.list_path_separator_slash = BoolPair { val: !parser[key::LIST_PATH_SLASH].with_minus, def: true };
        }
        if parser[key::LIST_TIMESTAMP_UTC].there_is {
            options.timestamp_show_utc = Some(!parser[key::LIST_TIMESTAMP_UTC].with_minus);
        }
        options.tech_mode = parser[key::TECH_MODE].there_is;
        options.show_time = parser[key::SHOW_TIME].there_is;
        if parser[key::DISABLE_PERCENTS].there_is {
            options.disable_percents = true;
        }
        if parser[key::DISABLE_PERCENTS].there_is || options.std_out_mode || !options.is_std_out_terminal {
            options.number_for_percents = OUT_STREAM_DISABLED;
        }
        if options.std_out_mode {
            options.number_for_out = OUT_STREAM_DISABLED;
        }
        let set_stream = |k: usize, res: &mut u32| {
            if parser[k].there_is {
                *res = parser[k].post_char_index.unwrap_or(0) as u32;
            }
        };
        set_stream(key::OUT_STREAM, &mut options.number_for_out);
        set_stream(key::ERR_STREAM, &mut options.number_for_errors);
        set_stream(key::PERCENT_STREAM, &mut options.number_for_percents);
        if parser[key::LOG_LEVEL].there_is {
            let s = &parser[key::LOG_LEVEL].post_strings[0];
            if s.is_empty() {
                options.log_level = 1;
            } else {
                options.log_level = string_to_u32(s).ok_or_else(|| ArcCmdLineError::new("Unsupported switch postfix -bb", s))?;
            }
        }
        if parser[key::CASE_SENSITIVE].there_is {
            options.case_sensitive = !parser[key::CASE_SENSITIVE].with_minus;
            crate::wildcard::set_case_sensitive(options.case_sensitive);
            options.case_sensitive_change = true;
        }
        if parser[key::LARGE_PAGES].there_is {
            parse_large_pages(&parser[key::LARGE_PAGES].post_strings[0])?;
        }
        if parser[key::AFFINITY].there_is {
            let s = &parser[key::AFFINITY].post_strings[0];
            if !s.is_empty() {
                if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(ArcCmdLineError::new("Unsupported switch postfix -stm", s));
                }
                self.parse1_log.push_str("Set process affinity mask: ");
                self.parse1_log.push_str(s);
                // CProcessAffinity::SetProcAffinity without Z7_AFFINITY_SUPPORTED (macOS):
                // errno = ENOSYS; return FALSE
                #[cfg(target_os = "macos")]
                {
                    const ENOSYS: i32 = 78;
                    self.parse1_log.push_str(" : ERROR : ");
                    self.parse1_log.push_str(&crate::error_msg::io_error_text(&std::io::Error::from_raw_os_error(ENOSYS)));
                }
                self.parse1_log.push('\n');
            }
        }
        Ok(())
    }

    /// Parse2: command, archive name, censor and per-command options.
    pub fn parse2(&mut self, options: &mut ArcCmdLineOptions) -> R<()> {
        let parser = &self.parser;
        let nss = &parser.non_switch_strings;
        if nss.is_empty() {
            return Err(ArcCmdLineError::new("The command must be specified", ""));
        }
        options.command = parse_archive_command(&nss[0]).ok_or_else(|| ArcCmdLineError::new("Unsupported command:", &nss[0]))?;
        if parser[key::HASH].there_is {
            options.hash_switch = true;
            options.hash_methods = parser[key::HASH].post_strings.clone();
        }
        if parser[key::HASH_DIR].there_is {
            options.hash_dir = parser[key::HASH_DIR].post_strings[0].clone();
            options.extract_options.hash_dir = options.hash_dir.clone();
        }
        if parser[key::EXTRACT_MEM_LIMIT].there_is {
            let s = &parser[key::EXTRACT_MEM_LIMIT].post_strings[0];
            parse_size_string(s).ok_or_else(|| ArcCmdLineError::new("Unsupported -smemx:", s))?;
        }
        if parser[key::ELIM_DUP].there_is {
            options.elim_dup_def = true;
            options.extract_options.elim_dup = !parser[key::ELIM_DUP].with_minus;
        }
        let mut censor_path_mode = CensorPathMode::RelatPath;
        if parser[key::FULL_PATH_MODE].there_is {
            censor_path_mode = CensorPathMode::AbsPath;
            let s = &parser[key::FULL_PATH_MODE].post_strings[0];
            if !s.is_empty() {
                if s == "2" {
                    censor_path_mode = CensorPathMode::FullPath;
                } else {
                    return Err(ArcCmdLineError::new("Unsupported -spf:", s));
                }
            }
        }
        let mut nop = NameOption::default();
        if parser[key::RECURSED].there_is {
            nop.recursed_type = get_recursed_type_from_index(parser[key::RECURSED].post_char_index);
        }
        if parser[key::DISABLE_WILDCARD_PARSING].there_is {
            nop.wildcard_matching = false;
        }
        if parser[key::USE_SLASH_MARK].there_is {
            let s = &parser[key::USE_SLASH_MARK].post_strings[0];
            nop.mark_mode = match s.as_str() {
                "" => MarkMode::StrictFile,
                "-" => MarkMode::FileOrDir,
                "2" => MarkMode::StrictFileIfWildcard,
                _ => return Err(ArcCmdLineError::new("Unsupported -spm:", s)),
            };
        }
        options.console_code_page = find_charset(parser, key::CONSOLE_CHAR_SET, true, -1)?;
        let code_page = find_charset(parser, key::LISTFILE_CHAR_SET, false, CP_UTF8 as i32)? as u32;

        let mut there_are_switch_includes = false;
        if parser[key::INCLUDE].there_is {
            there_are_switch_includes = true;
            nop.include = true;
            add_switch_wildcards_to_censor(&mut options.censor, &parser[key::INCLUDE].post_strings, &nop, code_page)?;
        }
        if parser[key::EXCLUDE].there_is {
            nop.include = false;
            add_switch_wildcards_to_censor(&mut options.censor, &parser[key::EXCLUDE].post_strings, &nop, code_page)?;
        }

        let mut cur = 1usize;
        let ct = options.command.command_type;
        let mut there_is_archive_name =
            !parser[key::NO_AR_NAME].there_is && ct != CommandType::Benchmark && ct != CommandType::Info && ct != CommandType::Hash;
        let is_extract_group = options.command.is_from_extract_group();
        let is_extract_or_list = is_extract_group || ct == CommandType::List;
        let is_rename = ct == CommandType::Rename;
        options.update_options.rename_mode = is_rename;
        if (is_extract_or_list || is_rename) && options.std_in_mode {
            there_is_archive_name = false;
        }
        if parser[key::ARC_NAME_MODE].there_is {
            options.update_options.arc_name_mode = match parser[key::ARC_NAME_MODE].post_char_index {
                Some(1) => ArcNameMode::Exact,
                Some(2) => ArcNameMode::Add,
                _ => ArcNameMode::Smart,
            };
        }
        if there_is_archive_name {
            if cur >= nss.len() {
                return Err(ArcCmdLineError::new("Cannot find archive name", ""));
            }
            options.archive_name = nss[cur].clone();
            cur += 1;
            if options.archive_name.is_empty() {
                return Err(ArcCmdLineError::new("Archive name cannot by empty", ""));
            }
        }
        nop.include = true;
        {
            let rp = if is_rename { Some(&mut options.update_options.rename_pairs) } else { None };
            add_to_censor_from_non_switches_strings(
                rp,
                cur,
                &mut options.censor,
                nss,
                parser.stop_switch_index,
                &nop,
                there_are_switch_includes,
                code_page,
            )?;
        }
        options.password_enabled = parser[key::PASSWORD].there_is;
        if options.password_enabled {
            options.password = parser[key::PASSWORD].post_strings[0].clone();
        }
        options.show_dialog = parser[key::SHOW_DIALOG].there_is;
        if parser[key::ARCHIVE_TYPE].there_is {
            options.arc_type = parser[key::ARCHIVE_TYPE].post_strings[0].clone();
        }
        options.excluded_arc_types = parser[key::EXCLUDED_ARC_TYPE].post_strings.clone();
        set_method_options(parser, &mut options.properties);
        if parser[key::NT_SECURITY].there_is {
            options.nt_security = BoolPair { val: true, def: true };
        }
        set_bool_pair(parser, key::ALT_STREAMS, &mut options.alt_streams);
        set_bool_pair(parser, key::HARD_LINKS, &mut options.hard_links);
        set_bool_pair(parser, key::SYM_LINKS, &mut options.sym_links);
        set_bool_pair(parser, key::STORE_OWNER_ID, &mut options.store_owner_id);
        set_bool_pair(parser, key::STORE_OWNER_NAME, &mut options.store_owner_name);

        let to_err = |e: String| ArcCmdLineError::new(&e, "");
        if is_extract_or_list {
            let eo = &mut options.extract_options;
            eo.exclude_dir_items = options.censor.exclude_dir_items;
            eo.exclude_file_items = options.censor.exclude_file_items;
            {
                let nt = &mut eo.nt;
                nt.alt_streams = if options.alt_streams.def { options.alt_streams.val } else { true };
                nt.hard_links = if options.hard_links.def { options.hard_links.val } else { true };
                nt.sym_links = if options.sym_links.def { options.sym_links.val } else { true };
                if parser[key::SYM_LINKS_ALLOW_DANGEROUS].there_is {
                    let s = &parser[key::SYM_LINKS_ALLOW_DANGEROUS].post_strings[0];
                    let mut v = 9;
                    if !s.is_empty() {
                        v = string_to_u32(s).ok_or_else(|| ArcCmdLineError::new("Unsupported switch postfix -snld", s))?;
                    }
                    nt.sym_links_dangerous_level = v;
                }
                nt.replace_colon_for_alt_stream = parser[key::REPLACE_COLON_FOR_ALT_STREAM].there_is;
                if parser[key::KEEP_BROKEN].there_is {
                    nt.keep_broken = !parser[key::KEEP_BROKEN].with_minus;
                }
            }
            if parser[key::ZONE_FILE].there_is {
                let s = &parser[key::ZONE_FILE].post_strings[0];
                if !s.is_empty() && s != "0" && s != "1" && s != "2" {
                    return Err(ArcCmdLineError::new("Unsupported -snz:", s));
                }
            }
            options.censor.add_paths_to_censor(CensorPathMode::AbsPath).map_err(to_err)?;
            options.censor.extend_exclude();
            if !options.censor.all_are_relative() {
                return Err(ArcCmdLineError::new("Cannot use absolute pathnames for this command", ""));
            }
            let arc_censor = &mut options.arc_censor;
            let mut nop_arc = NameOption { wildcard_matching: nop.wildcard_matching, mark_mode: nop.mark_mode, ..Default::default() };
            if parser[key::AR_INCLUDE].there_is {
                nop_arc.include = true;
                add_switch_wildcards_to_censor(arc_censor, &parser[key::AR_INCLUDE].post_strings, &nop_arc, code_page)?;
            }
            if parser[key::AR_EXCLUDE].there_is {
                nop_arc.include = false;
                add_switch_wildcards_to_censor(arc_censor, &parser[key::AR_EXCLUDE].post_strings, &nop_arc, code_page)?;
            }
            if there_is_archive_name {
                nop_arc.include = true;
                add_name_to_censor(arc_censor, &nop_arc, &options.archive_name);
            }
            arc_censor.add_paths_to_censor(CensorPathMode::RelatPath).map_err(to_err)?;
            arc_censor.extend_exclude();
            if options.std_in_mode {
                options.arc_name_for_std_in_mode = parser[key::STD_IN].post_strings[0].clone();
            }
            if is_extract_group {
                if options.std_out_mode
                    && (options.number_for_percents == OUT_STREAM_STDOUT
                        || (options.is_std_out_terminal
                            && options.is_std_err_terminal
                            && options.number_for_percents != OUT_STREAM_DISABLED))
                {
                    return Err(ArcCmdLineError::new(SAME_TERMINAL_ERROR, ""));
                }
                if parser[key::OUTPUT_DIR].there_is {
                    let mut d = parser[key::OUTPUT_DIR].post_strings[0].clone();
                    // NormalizeDirPathPrefix
                    if !d.is_empty() && !d.ends_with('/') {
                        d.push('/');
                    }
                    eo.output_dir = d;
                }
                if parser[key::OUT_DIR_MODE].there_is {
                    eo.out_dir_mode = match parser[key::OUT_DIR_MODE].post_char_index {
                        Some(0) => OutDirMode::Direct,
                        Some(1) => OutDirMode::AddArcName,
                        _ => OutDirMode::ReplaceAsterisk,
                    };
                }
                eo.overwrite_mode = OverwriteMode::Ask;
                if parser[key::OVERWRITE].there_is {
                    eo.overwrite_mode =
                        [OverwriteMode::Overwrite, OverwriteMode::Skip, OverwriteMode::Rename, OverwriteMode::RenameExisting]
                            [parser[key::OVERWRITE].post_char_index.unwrap_or(0)];
                    options.overwrite_mode_force = true;
                } else if options.yes_to_all {
                    eo.overwrite_mode = OverwriteMode::Overwrite;
                    options.overwrite_mode_force = true;
                }
            }
            eo.path_mode = options.command.get_path_mode();
            if censor_path_mode == CensorPathMode::AbsPath {
                eo.path_mode = PathMode::AbsPaths;
                options.path_mode_force = true;
            } else if censor_path_mode == CensorPathMode::FullPath {
                eo.path_mode = PathMode::FullPaths;
                options.path_mode_force = true;
            }
        } else if options.command.is_from_update_group() {
            if parser[key::AR_INCLUDE].there_is {
                return Err(ArcCmdLineError::new("-ai switch is not supported for this command", ""));
            }
            let uo = &mut options.update_options;
            set_add_command_options(ct, parser, uo)?;
            uo.method_props = options.properties.clone();
            if parser[key::STOP_AFTER_OPEN_ERROR].there_is {
                uo.stop_after_open_error = true;
            }
            uo.path_mode = censor_path_mode;
            uo.hard_links = options.hard_links.def && options.hard_links.val;
            uo.sym_links = options.sym_links.def && options.sym_links.val;
            uo.store_owner_id = options.store_owner_id.def && options.store_owner_id.val;
            uo.store_owner_name = options.store_owner_name.def && options.store_owner_name.val;
            let email = parser[key::EMAIL].there_is;
            uo.std_out_mode = options.std_out_mode;
            uo.std_in_mode = options.std_in_mode;
            uo.delete_after_compressing = parser[key::DELETE_AFTER_COMPRESSING].there_is;
            uo.set_arc_mtime = parser[key::SET_ARC_MTIME].there_is;
            if uo.std_out_mode && email {
                return Err(ArcCmdLineError::new("stdout mode and email mode cannot be combined", ""));
            }
            if uo.std_out_mode {
                if options.is_std_out_terminal {
                    return Err(ArcCmdLineError::new(TERMINAL_OUT_ERROR, ""));
                }
                if options.number_for_percents == OUT_STREAM_STDOUT
                    || options.number_for_out == OUT_STREAM_STDOUT
                    || options.number_for_errors == OUT_STREAM_STDOUT
                {
                    return Err(ArcCmdLineError::new(SAME_TERMINAL_ERROR, ""));
                }
            }
            if uo.std_in_mode {
                uo.std_in_file_name = parser[key::STD_IN].post_strings[0].clone();
            }
            if ct == CommandType::Rename && uo.commands.len() != 1 {
                return Err(ArcCmdLineError::new("Only one archive can be created with rename command", ""));
            }
            if options.password_enabled {
                uo.password = Some(options.password.clone());
            }
        } else if ct == CommandType::Benchmark {
            options.num_iterations = 1;
            options.num_iterations_defined = false;
            if cur < nss.len() {
                options.num_iterations =
                    string_to_u32(&nss[cur]).ok_or_else(|| ArcCmdLineError::new("Incorrect number of benchmark iterations", &nss[cur]))?;
                options.num_iterations_defined = true;
            }
        } else if ct == CommandType::Hash {
            options.censor.add_paths_to_censor(censor_path_mode).map_err(to_err)?;
            options.censor.extend_exclude();
            let ho = &mut options.hash_options;
            ho.path_mode = Some(censor_path_mode);
            ho.methods = options.hash_methods.clone();
            ho.std_in_mode = options.std_in_mode;
            ho.sym_links = options.sym_links.def && options.sym_links.val;
        }
        Ok(())
    }
}

/// Convenience: Parse1 + Parse2.
pub fn parse_command_line(args: &[String]) -> R<ArcCmdLineOptions> {
    let mut p = ArcCmdLineParser::new();
    let mut o = ArcCmdLineOptions::default();
    p.parse1(args, &mut o)?;
    p.parse2(&mut o)?;
    Ok(o)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &[&str]) -> Vec<String> {
        crate::wildcard::set_case_sensitive(true);
        s.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn extract_switches() {
        let _g = crate::test_lock();
        let o = parse_command_line(&args(&["x", "a.zip", "-oout", "-aos", "-r", "*.txt", "-x!b.txt", "-spe", "-snld", "-kb"])).unwrap();
        assert_eq!(o.command.command_type, CommandType::ExtractFull);
        assert_eq!(o.archive_name, "a.zip");
        assert_eq!(o.extract_options.output_dir, "out/");
        assert_eq!(o.extract_options.overwrite_mode, OverwriteMode::Skip);
        assert!(o.overwrite_mode_force);
        assert!(o.extract_options.elim_dup);
        assert_eq!(o.extract_options.nt.sym_links_dangerous_level, 9);
        assert!(o.extract_options.nt.keep_broken);
        assert_eq!(o.extract_options.path_mode, PathMode::FullPaths);
        assert!(o.censor.all_are_relative());
        let head = &o.censor.pairs[0].head;
        assert_eq!(head.include_items.len(), 1);
        assert!(head.include_items[0].recursive);
        assert_eq!(head.exclude_items.len(), 1);
        assert_eq!(o.arc_censor.pairs.len(), 1);
    }

    #[test]
    fn update_switches() {
        let _g = crate::test_lock();
        let o = parse_command_line(&args(&["u", "a.zip", "dir", "-up0q3!new.zip", "-mx=9", "-mmt4", "-v10m", "-v1k", "-sdel"])).unwrap();
        assert_eq!(o.command.command_type, CommandType::Update);
        let uo = &o.update_options;
        assert_eq!(uo.commands.len(), 2);
        assert_eq!(uo.commands[1].user_archive_path, "new.zip");
        assert_eq!(uo.commands[1].action_set.state_actions[0], PairAction::Ignore);
        assert_eq!(uo.commands[1].action_set.state_actions[1], PairAction::CompressAsAnti);
        assert_eq!(uo.volumes_sizes, vec![10 << 20, 1 << 10]);
        assert_eq!(o.properties.len(), 2);
        assert_eq!(o.properties[0].name, "x");
        assert_eq!(o.properties[0].value, "9");
        assert!(uo.delete_after_compressing);
        let e = parse_command_line(&args(&["a", "a.zip", "-up0q2"])).err().unwrap();
        assert_eq!(e.message, "incorrect update switch command");
        let e = parse_command_line(&args(&["rn", "a.zip", "x"])).err().unwrap();
        assert_eq!(e.message, "There is no second file name for rename pair:");
        let o = parse_command_line(&args(&["rn", "a.zip", "x", "y"])).unwrap();
        assert_eq!(o.update_options.rename_pairs.len(), 1);
    }

    #[test]
    fn errors() {
        let _g = crate::test_lock();
        assert_eq!(parse_command_line(&args(&[])).err().unwrap().message, "The command must be specified");
        assert_eq!(parse_command_line(&args(&["q"])).err().unwrap().message, "Unsupported command:");
        assert_eq!(parse_command_line(&args(&["x"])).err().unwrap().message, "Cannot find archive name");
        assert_eq!(parse_command_line(&args(&["x", "a", "-zz"])).err().unwrap().message, "Unknown switch:");
        assert_eq!(parse_command_line(&args(&["x", "a", "-x!"])).err().unwrap().message, "Too short switch:");
        assert_eq!(parse_command_line(&args(&["x", "a", "-xq1"])).err().unwrap().message, "Incorrect wildcard type marker");
        let o = parse_command_line(&args(&["b", "3", "-bb3"])).unwrap();
        assert_eq!(o.num_iterations, 3);
        assert_eq!(o.log_level, 3);
        assert_eq!(parse_size_string("4k"), Some(4096));
    }
}
