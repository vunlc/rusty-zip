//! Port of 7z2606-src/CPP/7zip/Archive/Nsis/NsisIn.cpp: the NSIS_SCRIPT decompiler (string
//! formatting helpers, the script output of ReadEntries, the script part of Parse and
//! AddUnreferencedStrings). Output goes to `InArchive::script` and is exposed by the handler as
//! the `[NSIS].nsi` item when the script decompiler is enabled.

use super::input::{
    BlockHeader, InArchive, K_CMD_SIZE, K_ERROR_STR, LicenseFile, NS_3_CODE_SHELL, NS_3_CODE_SKIP, NS_3_CODE_VAR, NsisType, Section, ew,
};

pub(crate) const CR_LF: &str = "\r\n";

const NS_CODE_SKIP: u32 = 252;
const NS_CODE_VAR: u32 = 253;
const NS_CODE_SHELL: u32 = 254;
const PARK_CODE_SKIP: u32 = 0xE000;
const PARK_CODE_VAR: u32 = 0xE001;
const PARK_CODE_SHELL: u32 = 0xE002;
const PARK_CODE_LANG: u32 = 0xE003;

#[inline]
fn decode_number_from_2_chars(c0: u32, c1: u32) -> u32 {
    (c0 & 0x7F) | ((c1 & 0x7F) << 7)
}

pub(crate) const CMD_REF_GOTO: u32 = 1 << 0;
pub(crate) const CMD_REF_CALL: u32 = 1 << 1;
pub(crate) const CMD_REF_PRE: u32 = 1 << 2;
pub(crate) const CMD_REF_SHOW: u32 = 1 << 3;
pub(crate) const CMD_REF_LEAVE: u32 = 1 << 4;
pub(crate) const CMD_REF_ON_FUNC: u32 = 1 << 5;
pub(crate) const CMD_REF_SECTION: u32 = 1 << 6;
pub(crate) const CMD_REF_INIT_PLUGIN_DIR: u32 = 1 << 7;
pub(crate) const CMD_REF_ON_FUNC_NUM_SHIFTS: u32 = 28;
pub(crate) const CMD_REF_PAGE_NUM_SHIFTS: u32 = 16;
pub(crate) const CMD_REF_PAGE_MASK: u32 = 0x0FFF_0000;
pub(crate) const CMD_REF_ON_FUNC_MASK: u32 = 0xF000_0000;

#[inline]
pub(crate) fn is_page_func(flag: u32) -> bool {
    flag & (CMD_REF_PRE | CMD_REF_SHOW | CMD_REF_LEAVE) != 0
}
#[inline]
pub(crate) fn is_func(flag: u32) -> bool {
    flag & (CMD_REF_CALL | CMD_REF_PRE | CMD_REF_SHOW | CMD_REF_LEAVE | CMD_REF_ON_FUNC) != 0
}
#[inline]
pub(crate) fn is_probably_end_of_func(flag: u32) -> bool {
    flag != 0 && flag != CMD_REF_GOTO
}

pub(crate) const K_ON_FUNC: [&str; 10] = [
    "Init",
    "InstSuccess",
    "InstFailed",
    "UserAbort",
    "GUIInit",
    "GUIEnd",
    "MouseOverSection",
    "VerifyInstDir",
    "SelChange",
    "RebootFailed",
];

pub(crate) const K_REBOOTOK: &str = " /REBOOTOK";
pub(crate) const WIN_MB_ABORTRETRYIGNORE: u32 = 2;
pub(crate) const WIN_MB_RETRYCANCEL: u32 = 5;
pub(crate) const WIN_MB_ICONSTOP: u32 = 1 << 4;
pub(crate) const WIN_IDCANCEL: u32 = 2;
pub(crate) const WIN_IDIGNORE: u32 = 5;

const K_MB_BUTTONS: [&str; 7] = ["OK", "OKCANCEL", "ABORTRETRYIGNORE", "YESNOCANCEL", "YESNO", "RETRYCANCEL", "CANCELTRYCONTINUE"];
const K_MB_ICONS: [Option<&str>; 5] = [None, Some("ICONSTOP"), Some("ICONQUESTION"), Some("ICONEXCLAMATION"), Some("ICONINFORMATION")];
const K_MB_FLAGS: [&str; 7] = ["HELP", "NOFOCUS", "SETFOREGROUND", "DEFAULT_DESKTOP_ONLY", "TOPMOST", "RIGHT", "RTLREADING"];
const K_BUTTON_IDS: [&str; 12] =
    ["0", "IDOK", "IDCANCEL", "IDABORT", "IDRETRY", "IDIGNORE", "IDYES", "IDNO", "IDCLOSE", "IDHELP", "IDTRYAGAIN", "IDCONTINUE"];

pub(crate) const G_WIN_ATTRIB: [Option<&str>; 17] = [
    Some("READONLY"),
    Some("HIDDEN"),
    Some("SYSTEM"),
    None,
    Some("DIRECTORY"),
    Some("ARCHIVE"),
    Some("DEVICE"),
    Some("NORMAL"),
    Some("TEMPORARY"),
    Some("SPARSE_FILE"),
    Some("REPARSE_POINT"),
    Some("COMPRESSED"),
    Some("OFFLINE"),
    Some("NOT_CONTENT_INDEXED"),
    Some("ENCRYPTED"),
    None,
    Some("VIRTUAL"),
];

pub(crate) const K_SHOW_WINDOW_COMMANDS: [&str; 12] = [
    "HIDE",
    "SHOWNORMAL",
    "SHOWMINIMIZED",
    "SHOWMAXIMIZED",
    "SHOWNOACTIVATE",
    "SHOW",
    "MINIMIZE",
    "SHOWMINNOACTIVE",
    "SHOWNA",
    "RESTORE",
    "SHOWDEFAULT",
    "FORCEMINIMIZE",
];

pub(crate) const K_EXEC_FLAGS_VARS_NAMES: [&str; 14] = [
    "AutoClose",
    "ShellVarContext",
    "Errors",
    "Abort",
    "RebootFlag",
    "reboot_called",
    "cur_insttype",
    "plugin_api_version",
    "Silent",
    "InstDirError",
    "rtl",
    "ErrorLevel",
    "RegView",
    "DetailsPrint",
];

// page flags
pub(crate) const PF_CANCEL_ENABLE: u32 = 4;
pub(crate) const PF_LICENSE_FORCE_SELECTION: u32 = 32;
pub(crate) const PF_LICENSE_NO_FORCE_SELECTION: u32 = 64;
pub(crate) const PF_PAGE_EX: u32 = 512;
pub(crate) const PF_DIR_NO_BTN_DISABLE: u32 = 1024;

pub(crate) const PWP_LICENSE: u32 = 0;
pub(crate) const PWP_SELCOM: u32 = 1;
pub(crate) const PWP_DIR: u32 = 2;
pub(crate) const PWP_INSTFILES: u32 = 3;
pub(crate) const PWP_UNINST: u32 = 4;
pub(crate) const PWP_COMPLETED: u32 = 5;
pub(crate) const PWP_CUSTOM: u32 = 6;

pub(crate) const K_PAGE_TYPES: [&str; 7] = ["license", "components", "directory", "instfiles", "uninstConfirm", "COMPLETED", "custom"];

pub(crate) const IDD_LICENSE_FSRB: u32 = 108;
pub(crate) const IDD_LICENSE_FSCB: u32 = 109;

pub(crate) const K_SECTION_VARS_NAMES: [&str; 6] = ["Text", "InstTypes", "Flags", "Code", "CodeSize", "Size"];

pub(crate) const SF_SELECTED: u32 = 1 << 0;
pub(crate) const SF_SECGRP: u32 = 1 << 1;
pub(crate) const SF_SECGRPEND: u32 = 1 << 2;
pub(crate) const SF_BOLD: u32 = 1 << 3;
pub(crate) const SF_RO: u32 = 1 << 4;
pub(crate) const SF_EXPAND: u32 = 1 << 5;

pub(crate) const K_PAGE_SIZE: u32 = 16 * 4;

pub(crate) const K_SET_OVERWRITE_MODES: [&str; 5] = ["on", "off", "try", "ifnewer", "ifdiff"];

pub(crate) const K_INIT_PLUGIN_DIR_COMMANDS: [u8; 14] = [13, 26, 31, 13, 19, 21, 11, 14, 25, 31, 1, 22, 4, 1];

pub(crate) const K_SECTION_SIZE_BASE: u32 = 6 * 4;

const K_NUM_ADDITIONAL_PARK_CMDS: u32 = 3;

/// k_CommandNames.
pub(crate) const K_COMMAND_NAMES: [Option<&str>; ew::NUM_CMDS as usize] = [
    Some("Invalid"),
    None,
    None,
    Some("Abort"),
    Some("Quit"),
    None,
    Some("DetailPrint"),
    Some("Sleep"),
    Some("BringToFront"),
    Some("SetDetailsView"),
    Some("SetFileAttributes"),
    None,
    Some("IfFileExists"),
    None,
    Some("If"),
    Some("Get"),
    Some("Rename"),
    Some("GetFullPathName"),
    Some("SearchPath"),
    Some("GetTempFileName"),
    None,
    Some("Delete"),
    Some("MessageBox"),
    Some("RMDir"),
    Some("StrLen"),
    None,
    Some("StrCmp"),
    None,
    None,
    Some("IntOp"),
    None,
    None,
    Some("FindWindow"),
    Some("SendMessage"),
    Some("IsWindow"),
    Some("GetDlgItem"),
    Some("SetCtlColors"),
    Some("SetBrandingImage"),
    Some("CreateFont"),
    None,
    Some("ExecShell"),
    Some("Exec"),
    Some("GetFileTime"),
    Some("GetDLLVersion"),
    None,
    Some("CreateShortCut"),
    Some("CopyFiles"),
    Some("Reboot"),
    None,
    Some("ReadINIStr"),
    Some("DeleteReg"),
    Some("WriteReg"),
    Some("ReadReg"),
    Some("EnumReg"),
    Some("FileClose"),
    Some("FileOpen"),
    Some("FileWrite"),
    Some("FileRead"),
    Some("FileSeek"),
    Some("FindClose"),
    Some("FindNext"),
    Some("FindFirst"),
    Some("WriteUninstaller"),
    Some("Section"),
    None,
    None,
    Some("GetFunctionAddress"),
    Some("LockWindow"),
    Some("FileWrite"),
    Some("FileRead"),
    Some("Log"),
    Some("FindProc"),
    Some("GetFontVersion"),
    Some("GetFontName"),
];

/// ConvertUInt32ToHex (upper case, no leading zeros).
pub(crate) fn hex_upper(v: u32) -> String {
    format!("{v:X}")
}

/// Add_Hex.
pub(crate) fn add_hex(s: &mut Vec<u8>, v: u32) {
    s.extend_from_slice(b"0x");
    s.extend_from_slice(hex_upper(v).as_bytes());
}

/// FlagsToString2.
pub(crate) fn flags_to_string2(s: &mut Vec<u8>, table: &[Option<&str>], mut flags: u32) {
    let mut filled = false;
    for (i, name) in table.iter().enumerate() {
        let f = 1u32 << i;
        if flags & f != 0
            && let Some(name) = name
        {
            if filled {
                s.push(b'|');
            }
            filled = true;
            s.extend_from_slice(name.as_bytes());
            flags &= !f;
        }
    }
    if flags != 0 {
        if filled {
            s.push(b'|');
        }
        add_hex(s, flags);
    }
}

/// DoesNeedQuotes.
fn does_need_quotes(s: &[u8]) -> bool {
    let c = s.first().copied().unwrap_or(0);
    if c == 0 || c == b'#' || c == b';' || (c == b'/' && s.get(1) == Some(&b'*')) {
        return true;
    }
    for &c in s {
        if c == 0 {
            return false;
        }
        if c == b' ' {
            return true;
        }
    }
    false
}

/// GetNumParams.
pub(crate) fn get_num_params(params: &[u32]) -> usize {
    let mut num = params.len();
    while num > 0 && params[num - 1] == 0 {
        num -= 1;
    }
    num
}

/// StringToUInt32 (ConvertStringToUInt32 / ConvertHexStringToUInt32 semantics, including
/// returning failure on overflow).
pub(crate) fn string_to_u32(s: &[u8]) -> Option<u32> {
    let s = match s.iter().position(|&c| c == 0) {
        Some(n) => &s[..n],
        None => s,
    };
    if s.len() >= 2 && s[0] == b'0' && (s[1] == b'x' || s[1] == b'X') {
        let mut res: u32 = 0;
        for &c in &s[2..] {
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return None,
            } as u32;
            if res & (0xF << 28) != 0 {
                return None;
            }
            res = (res << 4) | d;
        }
        Some(res)
    } else {
        let mut res: u32 = 0;
        for &c in s {
            if !c.is_ascii_digit() {
                return None;
            }
            let v = (c - b'0') as u32;
            if res > u32::MAX / 10 {
                return None;
            }
            res *= 10;
            if res > u32::MAX - v {
                return None;
            }
            res += v;
        }
        Some(res)
    }
}

/// CNsis_CtlColors.
#[derive(Default, Clone, Copy)]
pub(crate) struct CtlColors {
    pub text: u32,
    pub bkc: u32,
    pub lb_style: u32,
    pub bkb: u32,
    pub bkmode: i32,
    pub flags: i32,
    pub bkb_hi32: u32,
}

pub(crate) const K_CTL_COLORS32_SIZE: u32 = 24;
pub(crate) const K_CTL_COLORS64_SIZE: u32 = 28;

impl CtlColors {
    pub(crate) fn parse(p: &[u8], is64: bool) -> CtlColors {
        let g = |o: usize| u32::from_le_bytes([p[o], p[o + 1], p[o + 2], p[o + 3]]);
        let mut c = CtlColors { text: g(0), bkc: g(4), ..Default::default() };
        let mut o = 0;
        if is64 {
            c.bkb = g(8);
            c.bkb_hi32 = g(12);
            c.lb_style = g(16);
            o = 4;
        } else {
            c.lb_style = g(8);
            c.bkb = g(12);
        }
        c.bkmode = g(o + 16) as i32;
        c.flags = g(o + 20) as i32;
        c
    }
}

/// Per-ReadEntries state of the script decompiler.
#[derive(Default)]
pub(crate) struct ScriptState {
    pub labels: Vec<u32>,
    pub sections: Vec<Section>,
    pub cur_section_index: u32,
    pub section_is_open: bool,
    pub on_func_is_open: bool,
    pub overwrite_state: u32,
    pub allow_skip_files_state: i32,
    pub end_comment_index: u32,
    pub num_supported_commands: u32,
    pub init_plugins_dir_start: i32,
    pub init_plugins_dir_end: i32,
}

impl InArchive {
    // ---------- basic output helpers ----------

    #[inline]
    pub(crate) fn sc(&mut self, s: &str) {
        self.script.s(s);
    }
    #[inline]
    pub(crate) fn sc_b(&mut self, s: &[u8]) {
        self.script.add(s);
    }
    #[inline]
    pub(crate) fn sc_c(&mut self, c: u8) {
        self.script.push(c);
    }

    /// Add_UInt.
    pub(crate) fn add_uint(&mut self, v: u32) {
        self.script.s(&v.to_string());
    }
    /// Add_SignedInt.
    pub(crate) fn add_signed_int(&mut self, v: i32) {
        self.script.s(&v.to_string());
    }
    /// Add_Hex (to Script).
    pub(crate) fn add_hex_s(&mut self, v: u32) {
        let mut t = Vec::new();
        add_hex(&mut t, v);
        self.script.add(&t);
    }

    pub(crate) fn space(&mut self) {
        self.sc_c(b' ');
    }
    pub(crate) fn tab(&mut self) {
        self.sc("  ");
    }
    pub(crate) fn tab_c(&mut self, commented: bool) {
        self.sc(if commented { "    ; " } else { "  " });
    }
    pub(crate) fn big_space_comment(&mut self) {
        self.sc("    ; ");
    }
    pub(crate) fn small_space_comment(&mut self) {
        self.sc(" ; ");
    }
    pub(crate) fn add_comment_and_string(&mut self, s: &str) {
        self.sc("; ");
        self.sc(s);
    }
    pub(crate) fn add_error(&mut self, s: &str) {
        self.big_space_comment();
        self.sc("!!! ERROR: ");
        self.sc(s);
    }
    pub(crate) fn add_error_lf(&mut self, s: &str) {
        self.add_error(s);
        self.add_lf();
    }
    pub(crate) fn comment_open(&mut self) {
        self.add_string_lf("/*");
    }
    pub(crate) fn comment_close(&mut self) {
        self.add_string_lf("*/");
    }
    pub(crate) fn add_lf(&mut self) {
        self.sc(CR_LF);
    }
    pub(crate) fn add_quotes(&mut self) {
        self.sc("\"\"");
    }
    pub(crate) fn tab_string(&mut self, s: &str) {
        self.tab();
        self.sc(s);
    }
    pub(crate) fn add_string_lf(&mut self, s: &str) {
        self.sc(s);
        self.add_lf();
    }
    pub(crate) fn separator(&mut self) {
        self.add_lf();
        self.add_comment_and_string("--------------------");
        self.add_lf();
    }

    /// Add_Var.
    pub(crate) fn add_var(&mut self, index: u32) {
        let mut t = Vec::new();
        self.get_var(&mut t, index);
        self.script.add(&t);
    }
    pub(crate) fn add_param_var(&mut self, index: u32) {
        self.space();
        self.add_var(index);
    }
    pub(crate) fn add_param_uint(&mut self, v: u32) {
        self.space();
        self.add_uint(v);
    }
    /// Add_LangStr_Simple.
    pub(crate) fn add_lang_str_simple(&mut self, id: u32) {
        self.sc("LSTR_");
        self.add_uint(id);
    }

    /// AddLicense.
    pub(crate) fn add_license(&mut self, param: u32, lang_id: i32) {
        self.space();
        if param >= self.num_string_chars || param + 1 >= self.num_string_chars {
            self.sc(K_ERROR_STR);
            return;
        }
        self.str_used[param as usize] = 1;
        let start = self.str_off(param) as u32;
        let offset = start + if self.is_unicode { 2 } else { 1 };
        if let Some(lic) = self.license_files.iter().find(|l| l.offset == offset) {
            let name = lic.name.clone();
            self.sc_b(&name);
            return;
        }
        let mut file_name: Vec<u8> = b"[LICENSE]".to_vec();
        if lang_id >= 0 {
            file_name.extend_from_slice(b"\\license-");
            file_name.extend_from_slice((lang_id as u32).to_string().as_bytes());
        } else {
            self.num_root_licenses += 1;
            if self.num_root_licenses > 1 {
                file_name.push(b'-');
                file_name.extend_from_slice(self.num_root_licenses.to_string().as_bytes());
            }
        }
        let start = start as usize;
        let marker = if self.is_unicode { self.d16(start) } else { self.d8(start) };
        let is_rtf = marker == 2;
        file_name.extend_from_slice(if is_rtf { b".rtf" } else { b".txt" });
        self.sc_b(&file_name);

        let mut lic = LicenseFile { name: file_name, offset, ..Default::default() };
        if !self.is_unicode {
            lic.size = self.strlen_at(start + 1) as u32;
        } else {
            let sz = start + 2;
            let len = self.u16_strlen_at(sz);
            lic.size = (len * 2) as u32;
            if is_rtf {
                lic.text = (0..len)
                    .map(|i| {
                        let c = self.d16(sz + i * 2);
                        if c >= 256 { b'?' } else { c as u8 }
                    })
                    .collect();
                lic.size = len as u32;
                lic.offset = 0;
            }
        }
        self.license_files.push(lic);
    }

    // ---------- string decoding for the script ----------

    /// GetNsisString (ANSI, with script escapes).
    fn get_nsis_string(&mut self, res: &mut Vec<u8>, mut off: usize) {
        loop {
            let mut c = self.d8(off);
            off += 1;
            if c == 0 {
                return;
            }
            if self.nsis_type != NsisType::Nsis3 {
                if c >= NS_CODE_SKIP {
                    let c0 = self.d8(off);
                    off += 1;
                    if c0 == 0 {
                        return;
                    }
                    if c != NS_CODE_SKIP {
                        let c1 = self.d8(off);
                        off += 1;
                        if c1 == 0 {
                            return;
                        }
                        if c == NS_CODE_SHELL {
                            self.get_shell_string(res, c0, c1);
                        } else {
                            let n = decode_number_from_2_chars(c0, c1);
                            if c == NS_CODE_VAR {
                                self.get_var(res, n);
                            } else {
                                self.add_lang_str(res, n);
                            }
                        }
                        continue;
                    }
                    c = c0;
                }
            } else if c <= NS_3_CODE_SKIP {
                let c0 = self.d8(off);
                off += 1;
                if c0 == 0 {
                    return;
                }
                if c != NS_3_CODE_SKIP {
                    let c1 = self.d8(off);
                    off += 1;
                    if c1 == 0 {
                        return;
                    }
                    if c == NS_3_CODE_SHELL {
                        self.get_shell_string(res, c0, c1);
                    } else {
                        let n = decode_number_from_2_chars(c0, c1);
                        if c == NS_3_CODE_VAR {
                            self.get_var(res, n);
                        } else {
                            self.add_lang_str(res, n);
                        }
                    }
                    continue;
                }
                c = c0;
            }
            push_escaped(res, c);
        }
    }

    /// GetNsisString_Unicode (with script escapes, UTF-8 output).
    fn get_nsis_string_unicode(&mut self, res: &mut Vec<u8>, mut off: usize) {
        const K_UTF8_LIMITS: [u32; 5] = [0xC0, 0xE0, 0xF0, 0xF8, 0xFC];
        loop {
            let mut c = self.d16(off);
            off += 2;
            if c == 0 {
                break;
            }
            if self.is_park() {
                if (PARK_CODE_SKIP..=PARK_CODE_LANG).contains(&c) {
                    let mut n = self.d16(off);
                    off += 2;
                    if n == 0 {
                        break;
                    }
                    if c != PARK_CODE_SKIP {
                        if c == PARK_CODE_SHELL {
                            self.get_shell_string(res, n & 0xFF, n >> 8);
                        } else {
                            n &= 0x7FFF;
                            if c == PARK_CODE_VAR {
                                self.get_var(res, n);
                            } else {
                                self.add_lang_str(res, n);
                            }
                        }
                        continue;
                    }
                    c = n;
                }
            } else if c <= NS_3_CODE_SKIP {
                let mut n = self.d16(off);
                off += 2;
                if n == 0 {
                    break;
                }
                if c != NS_3_CODE_SKIP {
                    if c == NS_3_CODE_SHELL {
                        self.get_shell_string(res, n & 0xFF, n >> 8);
                    } else {
                        n = (n & 0x7F) | (((n >> 8) & 0x7F) << 7);
                        if c == NS_3_CODE_VAR {
                            self.get_var(res, n);
                        } else {
                            self.add_lang_str(res, n);
                        }
                    }
                    continue;
                }
                c = n;
            }
            if c < 0x80 {
                push_escaped(res, c);
                continue;
            }
            let value = c;
            let mut num_adds = 1;
            while num_adds < 5 {
                if value < (1u32 << (num_adds * 5 + 6)) {
                    break;
                }
                num_adds += 1;
            }
            res.push((K_UTF8_LIMITS[num_adds - 1] + (value >> (6 * num_adds))) as u8);
            loop {
                num_adds -= 1;
                res.push((0x80 + ((value >> (6 * num_adds)) & 0x3F)) as u8);
                if num_adds == 0 {
                    break;
                }
            }
        }
    }

    /// ReadString2.
    pub(crate) fn read_string2(&mut self, s: &mut Vec<u8>, pos: u32) {
        if (pos as i32) < 0 {
            self.add_lang_str(s, (-((pos as i32) + 1)) as u32);
            return;
        }
        if pos >= self.num_string_chars {
            s.extend_from_slice(K_ERROR_STR.as_bytes());
            return;
        }
        self.str_used[pos as usize] = 1;
        let off = self.str_off(pos);
        if self.is_unicode {
            self.get_nsis_string_unicode(s, off);
        } else {
            self.get_nsis_string(s, off);
        }
    }

    /// GetNumUsedVars.
    pub(crate) fn get_num_used_vars(&self) -> u32 {
        let mut num_used_vars = 0u32;
        let data = self.strings_pos as usize;
        let mut npi = 0usize;
        let mut i: u32 = 0;
        let upd = |n: u32, nv: &mut u32| {
            if *nv < n {
                *nv = n;
            }
        };
        while i < self.num_string_chars {
            let mut process = true;
            if npi < self.no_parse_string_indexes.len() && self.no_parse_string_indexes[npi] == i {
                process = false;
                npi += 1;
            }
            if self.is_unicode {
                let g16 = |i: u32| self.d16(data + i as usize * 2);
                if self.is_park() {
                    loop {
                        let c = g16(i);
                        i += 1;
                        if c == 0 {
                            break;
                        }
                        if (PARK_CODE_SKIP..=PARK_CODE_LANG).contains(&c) {
                            let n = g16(i);
                            i += 1;
                            if n == 0 {
                                break;
                            }
                            if process && c == PARK_CODE_VAR {
                                upd((n & 0x7FFF) + 1, &mut num_used_vars);
                            }
                        }
                    }
                } else {
                    loop {
                        let c = g16(i);
                        i += 1;
                        if c == 0 {
                            break;
                        }
                        if c > NS_3_CODE_SKIP {
                            continue;
                        }
                        let n = g16(i);
                        i += 1;
                        if n == 0 {
                            break;
                        }
                        if process && c == NS_3_CODE_VAR {
                            upd(((n & 0x7F) | (((n >> 8) & 0x7F) << 7)) + 1, &mut num_used_vars);
                        }
                    }
                }
            } else {
                let g8 = |i: u32| self.d8(data + i as usize);
                if self.nsis_type != NsisType::Nsis3 {
                    loop {
                        let c = g8(i);
                        i += 1;
                        if c == 0 {
                            break;
                        }
                        if c >= NS_CODE_SKIP {
                            let c0 = g8(i);
                            i += 1;
                            if c0 == 0 {
                                break;
                            }
                            if c == NS_CODE_SKIP {
                                continue;
                            }
                            let c1 = g8(i);
                            i += 1;
                            if c1 == 0 {
                                break;
                            }
                            if process && c == NS_CODE_VAR {
                                upd(decode_number_from_2_chars(c0, c1) + 1, &mut num_used_vars);
                            }
                        }
                    }
                } else {
                    loop {
                        let c = g8(i);
                        i += 1;
                        if c == 0 {
                            break;
                        }
                        if c > NS_3_CODE_SKIP {
                            continue;
                        }
                        let c0 = g8(i);
                        i += 1;
                        if c0 == 0 {
                            break;
                        }
                        if c == NS_3_CODE_SKIP {
                            continue;
                        }
                        let c1 = g8(i);
                        i += 1;
                        if c1 == 0 {
                            break;
                        }
                        if process && c == NS_3_CODE_VAR {
                            upd(decode_number_from_2_chars(c0, c1) + 1, &mut num_used_vars);
                        }
                    }
                }
            }
        }
        num_used_vars
    }

    // ---------- parameter helpers ----------

    /// AddRegRoot.
    pub(crate) fn add_reg_root(&mut self, val: u32) {
        self.space();
        let s = match val {
            0 => "SHCTX",
            0x8000_0000 => "HKCR",
            0x8000_0001 => "HKCU",
            0x8000_0002 => "HKLM",
            0x8000_0003 => "HKU",
            0x8000_0004 => "HKPD",
            0x8000_0005 => "HKCC",
            0x8000_0006 => "HKDD",
            0x8000_0050 => "HKPT",
            0x8000_0060 => "HKPN",
            _ => {
                self.add_hex_s(val);
                return;
            }
        };
        self.sc(s);
    }

    /// Add_QuStr.
    pub(crate) fn add_qu_str(&mut self, s: &[u8]) {
        let need = does_need_quotes(s);
        if need {
            self.sc_c(b'"');
        }
        self.sc_b(s);
        if need {
            self.sc_c(b'"');
        }
    }
    /// SpaceQuStr.
    pub(crate) fn space_qu_str(&mut self, s: &[u8]) {
        self.space();
        self.add_qu_str(s);
    }
    /// AddParam.
    pub(crate) fn add_param(&mut self, pos: u32) {
        let mut t = Vec::new();
        self.read_string2(&mut t, pos);
        self.space_qu_str(&t);
    }
    /// AddParams.
    pub(crate) fn add_params(&mut self, params: &[u32]) {
        for &p in params {
            self.add_param(p);
        }
    }
    /// AddOptionalParam.
    pub(crate) fn add_optional_param(&mut self, pos: u32) {
        if pos != 0 {
            self.add_param(pos);
        }
    }
    /// AddOptionalParams.
    pub(crate) fn add_optional_params(&mut self, params: &[u32]) {
        let n = get_num_params(params);
        self.add_params(&params[..n]);
    }

    /// Add_FuncName.
    pub(crate) fn add_func_name(&mut self, labels: &[u32], index: u32) {
        let mask = labels[index as usize];
        if mask & CMD_REF_ON_FUNC != 0 {
            self.sc(".on");
            self.sc(K_ON_FUNC.get((mask >> CMD_REF_ON_FUNC_NUM_SHIFTS) as usize).copied().unwrap_or(""));
        } else if mask & CMD_REF_INIT_PLUGIN_DIR != 0 {
            self.sc("Initialize_____Plugins");
        } else {
            self.sc("func_");
            self.add_uint(index);
        }
    }
    /// AddParam_Func.
    pub(crate) fn add_param_func(&mut self, labels: &[u32], index: u32) {
        self.space();
        if (index as i32) >= 0 {
            self.add_func_name(labels, index);
        } else {
            self.add_quotes();
        }
    }
    /// Add_LabelName.
    pub(crate) fn add_label_name(&mut self, index: u32) {
        self.sc("label_");
        self.add_uint(index);
    }
    /// Add_GotoVar.
    pub(crate) fn add_goto_var(&mut self, param: u32) {
        self.space();
        if (param as i32) < 0 {
            self.add_var((-((param as i32) + 1)) as u32);
        } else {
            self.add_label_name(param.wrapping_sub(1));
        }
    }
    /// Add_GotoVar1.
    pub(crate) fn add_goto_var1(&mut self, param: u32) {
        if param == 0 {
            self.sc(" 0");
        } else {
            self.add_goto_var(param);
        }
    }
    /// Add_GotoVars2.
    pub(crate) fn add_goto_vars2(&mut self, params: &[u32]) {
        self.add_goto_var1(params[0]);
        if params[1] != 0 {
            self.add_goto_var(params[1]);
        }
    }

    /// Add_ButtonID.
    pub(crate) fn add_button_id(&mut self, id: u32) {
        self.space();
        if let Some(s) = K_BUTTON_IDS.get(id as usize) {
            self.sc(s);
        } else {
            self.sc("Button_");
            self.add_uint(id);
        }
    }

    /// Add_Color2.
    pub(crate) fn add_color2(&mut self, v: u32) {
        let mut v = ((v & 0xFF) << 16) | (v & 0xFF00) | ((v >> 16) & 0xFF);
        let mut sz = [0u8; 6];
        for i in (0..6).rev() {
            let t = (v & 0xF) as u8;
            v >>= 4;
            sz[i] = if t < 10 { b'0' + t } else { b'A' + (t - 10) };
        }
        self.sc_b(&sz);
    }
    pub(crate) fn add_color_param(&mut self, v: u32) {
        self.space();
        self.add_color2(v);
    }
    pub(crate) fn add_color(&mut self, v: u32) {
        self.sc("0x");
        self.add_color2(v);
    }

    /// Add_ShowWindow_Cmd.
    pub(crate) fn add_show_window_cmd(&mut self, cmd: u32) {
        if let Some(s) = K_SHOW_WINDOW_COMMANDS.get(cmd as usize) {
            self.sc("SW_");
            self.sc(s);
        } else {
            self.add_uint(cmd);
        }
    }

    /// Add_TypeFromList.
    pub(crate) fn add_type_from_list(&mut self, table: &[&str], t: u32) {
        if let Some(s) = table.get(t as usize) {
            self.sc(s);
        } else {
            self.sc_c(b'_');
            self.add_uint(t);
        }
    }
    pub(crate) fn add_exec_flags(&mut self, t: u32) {
        self.add_type_from_list(&K_EXEC_FLAGS_VARS_NAMES, t);
    }
    pub(crate) fn add_sect_op(&mut self, t: u32) {
        self.add_type_from_list(&K_SECTION_VARS_NAMES, t);
    }

    /// AddPageOption1.
    pub(crate) fn add_page_option1(&mut self, param: u32, name: &str) {
        if param == 0 {
            return;
        }
        self.tab_string(name);
        self.add_param(param);
        self.new_line();
    }
    /// AddPageOption.
    pub(crate) fn add_page_option(&mut self, params: &[u32], name: &str) {
        let num = get_num_params(params);
        if num == 0 {
            return;
        }
        self.tab_string(name);
        self.add_params(&params[..num]);
        self.new_line();
    }

    /// PrintSectionBegin.
    pub(crate) fn print_section_begin(&mut self, sect: &Section, index: u32) -> bool {
        let mut name: Vec<u8> = Vec::new();
        if sect.flags & SF_BOLD != 0 {
            name.push(b'!');
        }
        let mut s2 = Vec::new();
        self.read_string2(&mut s2, sect.name);
        if !self.is_installer && !s2.eq_ignore_ascii_case(b"uninstall") {
            name.extend_from_slice(b"un.");
        }
        name.extend_from_slice(&s2);

        if sect.flags & SF_SECGRPEND != 0 {
            self.add_string_lf("SectionGroupEnd");
            return true;
        }
        if sect.flags & SF_SECGRP != 0 {
            self.sc("SectionGroup");
            if sect.flags & SF_EXPAND != 0 {
                self.sc(" /e");
            }
            self.space_qu_str(&name);
            self.sc("    ; Section");
            self.add_param_uint(index);
            self.new_line();
            return true;
        }
        self.sc("Section");
        if sect.flags & SF_SELECTED == 0 {
            self.sc(" /o");
        }
        if !name.is_empty() {
            self.space_qu_str(&name);
        }
        self.small_space_comment();
        self.sc("Section_");
        self.add_uint(index);
        self.new_line();

        if sect.size_kb != 0 {
            self.tab();
            self.add_comment_and_string("AddSize");
            self.add_param_uint(sect.size_kb);
            self.add_lf();
        }
        let need_section_in = (sect.name != 0 && sect.install_types != 0) || (sect.name == 0 && sect.install_types != 0xFFFF_FFFF);
        if need_section_in || sect.flags & SF_RO != 0 {
            self.tab_string("SectionIn");
            let mut inst_types = sect.install_types;
            for i in 0..32 {
                if inst_types & 1 != 0 {
                    self.add_param_uint(i + 1);
                }
                inst_types >>= 1;
            }
            if sect.flags & SF_RO != 0 {
                self.sc(" RO");
            }
            self.add_lf();
        }
        false
    }

    /// PrintSectionEnd.
    pub(crate) fn print_section_end(&mut self) {
        self.add_string_lf("SectionEnd");
        self.add_lf();
    }

    /// ClearLangComment.
    pub(crate) fn clear_lang_comment(&mut self) {
        self.lang_str_ids.clear();
    }

    /// PrintNumComment.
    pub(crate) fn print_num_comment(&mut self, name: &str, value: u32) {
        self.add_comment_and_string(name);
        self.sc(": ");
        self.add_uint(value);
        self.add_lf();
    }

    /// NewLine.
    pub(crate) fn new_line(&mut self) {
        if !self.lang_str_ids.is_empty() {
            self.big_space_comment();
            let mut i = 0;
            while i < self.lang_str_ids.len() && i < 20 {
                let lang_str = self.lang_str_ids[i];
                if lang_str >= self.num_lang_strings {
                    self.add_error("langStr");
                    break;
                }
                let param = self.d32(self.main_lang.unwrap_or(0) + lang_str as usize * 4);
                if param != 0 {
                    self.add_param(param);
                }
                i += 1;
            }
            self.clear_lang_comment();
        }
        self.add_lf();
    }

    /// MessageBox_MB_Part.
    pub(crate) fn message_box_mb_part(&mut self, param: u32) {
        {
            let v = param & 0xF;
            self.sc(" MB_");
            if let Some(s) = K_MB_BUTTONS.get(v as usize) {
                self.sc(s);
            } else {
                self.sc("Buttons_");
                self.add_uint(v);
            }
        }
        {
            let icon = (param >> 4) & 0x7;
            if icon != 0 {
                self.sc("|MB_");
                if let Some(Some(s)) = K_MB_ICONS.get(icon as usize) {
                    self.sc(s);
                } else {
                    self.sc("Icon_");
                    self.add_uint(icon);
                }
            }
        }
        if param & 0x80 != 0 {
            self.sc("|MB_USERICON");
        }
        {
            let def_button = (param >> 8) & 0xF;
            if def_button != 0 {
                self.sc("|MB_DEFBUTTON");
                self.add_uint(def_button + 1);
            }
        }
        {
            let modal = (param >> 12) & 0x3;
            match modal {
                1 => self.sc("|MB_SYSTEMMODAL"),
                2 => self.sc("|MB_TASKMODAL"),
                3 => self.sc("|0x3000"),
                _ => {}
            }
            let flags = param >> 14;
            for (i, f) in K_MB_FLAGS.iter().enumerate() {
                if flags & (1 << i) != 0 {
                    self.sc("|MB_");
                    self.sc(f);
                }
            }
        }
    }

    /// CompareCommands.
    pub(crate) fn compare_commands(&self, raw_cmds: usize, sequence: &[u8]) -> bool {
        sequence.iter().enumerate().all(|(k, &c)| self.get_cmd(self.d32(raw_cmds + k * K_CMD_SIZE)) == c as u32)
    }

    /// GetNumSupportedCommands.
    pub(crate) fn get_num_supported_commands(&self) -> u32 {
        let mut n = if self.is_park() { ew::NUM_CMDS } else { ew::NUM_CMDS - K_NUM_ADDITIONAL_PARK_CMDS };
        if !self.log_cmd_is_enabled {
            n -= 1;
        }
        if !self.is_unicode {
            n -= 2;
        }
        n
    }

    #[inline]
    pub(crate) fn cmd_param(&self, p: usize, index: usize) -> u32 {
        self.d32(p + 4 + index * 4)
    }
}

/// The escape part of GetNsisString / GetNsisString_Unicode for c < 0x80 (or any ANSI char).
#[inline]
fn push_escaped(res: &mut Vec<u8>, c: u32) {
    let e: &[u8] = match c {
        9 => b"$\\t",
        10 => b"$\\n",
        13 => b"$\\r",
        0x22 => b"$\\\"",
        0x24 => b"$$",
        _ => {
            res.push(c as u8);
            return;
        }
    };
    res.extend_from_slice(e);
}

#[allow(dead_code)]
fn _unused(_: &BlockHeader) {}
