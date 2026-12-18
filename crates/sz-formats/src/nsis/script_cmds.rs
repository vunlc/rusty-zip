//! Port of 7z2606-src/CPP/7zip/Archive/Nsis/NsisIn.cpp: the NSIS_SCRIPT parts of
//! CInArchive::ReadEntries (pages, sections, labels and the per-command decompiler switch) and
//! of CInArchive::Parse (script header and the UNREFERENCED STRINGS list).

use super::decode::Method;
use super::input::{
    BlockHeader, InArchive, K_CMD_SIZE, K_COMMAND_NUM_PARAMS, K_NUM_COMMAND_PARAMS, K_VAR_HWNDPARENT, K_VAR_HWNDPARENT_225, K_VAR_INSTDIR,
    K_VAR_PLUGINSDIR, Section, ew,
};
use super::script::*;
use sz_core::{Result, SzError};

// k_ExecFlags_*
const K_EXEC_FLAGS_AUTO_CLOSE: u32 = 0;
const K_EXEC_FLAGS_SHELL_VAR_CONTEXT: u32 = 1;
const K_EXEC_FLAGS_ERRORS: u32 = 2;
const K_EXEC_FLAGS_REBOOT_FLAG: u32 = 4;
const K_EXEC_FLAGS_SILENT: u32 = 8;
const K_EXEC_FLAGS_REG_VIEW: u32 = 12;
const K_EXEC_FLAGS_DETAILS_PRINT: u32 = 13;

const DEL_RECURSE: u32 = 2;
const DEL_REBOOT: u32 = 4;

const WIN_GENERIC_READ: u32 = 1 << 31;
const WIN_GENERIC_WRITE: u32 = 1 << 30;
const WIN_GENERIC_EXECUTE: u32 = 1 << 29;
const WIN_GENERIC_ALL: u32 = 1 << 28;
const WIN_CREATE_NEW: u32 = 1;
const WIN_CREATE_ALWAYS: u32 = 2;
const WIN_OPEN_EXISTING: u32 = 3;
const WIN_OPEN_ALWAYS: u32 = 4;
const WIN_TRUNCATE_EXISTING: u32 = 5;

const WIN_TRANSPARENT: i32 = 1;
const K_COLORS_FLAGS_TEXT: i32 = 1;
const K_COLORS_FLAGS_TEXT_SYS: i32 = 2;
const K_COLORS_FLAGS_BK: i32 = 4;
const K_COLORS_FLAGS_BK_SYS: i32 = 8;
const K_COLORS_FLAGS_BKB: i32 = 16;

const WIN_SW_HIDE: u32 = 0;
const WIN_SW_SHOWNORMAL: u32 = 1;
const WIN_SW_SHOWMINIMIZED: u32 = 2;
const WIN_SW_SHOWMINNOACTIVE: u32 = 7;
const WIN_SW_SHOWNA: u32 = 8;

// Flags for common_header.flags
const CH_FLAGS_PROGRESS_COLORED: u32 = 4;
const CH_FLAGS_SILENT: u32 = 8;
const CH_FLAGS_SILENT_LOG: u32 = 16;
const CH_FLAGS_AUTO_CLOSE: u32 = 32;
const CH_FLAGS_NO_ROOT_DIR: u32 = 128;
const CH_FLAGS_COMP_ONLY_ON_CUSTOM: u32 = 256;
const CH_FLAGS_NO_CUSTOM: u32 = 512;

const K_POST_STRINGS: [&str; 4] = ["install_directory_auto_append", "uninstchild", "uninstcmd", "wininit"];

const NSIS_MAX_INST_TYPES: u32 = 32;

fn add_to_unique_sorted(v: &mut Vec<u32>, x: u32) {
    if let Err(pos) = v.binary_search(&x) {
        v.insert(pos, x);
    }
}

impl InArchive {
    fn section_at(&self, off: usize) -> Section {
        Section {
            name: self.d32(off),
            install_types: self.d32(off + 4),
            flags: self.d32(off + 8),
            start_cmd_index: self.d32(off + 12),
            num_commands: self.d32(off + 16),
            size_kb: self.d32(off + 20),
        }
    }

    // ------------------------------------------------------------------
    // Parse(): header part of the script
    // ------------------------------------------------------------------

    /// The NSIS_SCRIPT block of CInArchive::Parse() that precedes ReadEntries().
    pub(crate) fn parse_script_header(
        &mut self,
        bh_entries: &BlockHeader,
        bh_lang_tables: &BlockHeader,
        bh_font: BlockHeader,
        bho_size: usize,
    ) -> Result<()> {
        {
            self.add_comment_and_string("NSIS script");
            if self.is_unicode {
                self.sc(" (UTF-8)");
            }
            self.space();
            let d = self.format_description();
            self.sc(&d);
            self.add_lf();
        }
        {
            self.add_comment_and_string(if self.is_installer { "Install" } else { "Uninstall" });
            self.add_lf();
        }

        self.add_lf();
        if self.is_64bit {
            self.add_string_lf("Target AMD64-Unicode");
        } else if self.is_unicode {
            self.add_string_lf("Unicode true");
        } else if self.is_nsis3_or_higher() {
            self.add_string_lf("Unicode false");
        }

        if self.method != Method::Copy {
            let m = match self.method {
                Method::Deflate => Some("zlib"),
                Method::BZip2 => Some("bzip2"),
                Method::Lzma => Some("lzma"),
                Method::Copy => None,
            };
            self.sc("SetCompressor");
            if self.is_solid {
                self.sc(" /SOLID");
            }
            if let Some(m) = m {
                self.space();
                self.sc(m);
            }
            self.add_lf();
        }
        if self.method == Method::Lzma {
            self.sc("SetCompressorDictSize");
            self.add_param_uint(self.dictionary_size >> 20);
            self.add_lf();
        }

        self.separator();
        self.print_num_comment("HEADER SIZE", self.first_header.header_size);
        if self.bh_pages.offset != 0 {
            self.print_num_comment("START HEADER SIZE", self.bh_pages.offset);
        }

        // `if (bhSections.Num > 0)` guards the division below, as in the original
        #[allow(clippy::manual_checked_ops)]
        if self.bh_sections.num > 0 {
            if bh_entries.offset < self.bh_sections.offset {
                return Err(super::input::exc());
            }
            self.section_size = (bh_entries.offset - self.bh_sections.offset) / self.bh_sections.num;
            if (self.bh_sections.offset as u64) + (self.bh_sections.num as u64) * (self.section_size as u64) != bh_entries.offset as u64 {
                return Err(super::input::exc());
            }
            if self.section_size < K_SECTION_SIZE_BASE {
                return Err(super::input::exc());
            }
            let mut max_string_len = self.section_size - K_SECTION_SIZE_BASE;
            if self.is_unicode {
                if max_string_len & 1 != 0 {
                    return Err(super::input::exc());
                }
                max_string_len >>= 1;
            }
            if max_string_len == 0 {
                self.print_num_comment("SECTION SIZE", self.section_size);
            } else {
                self.print_num_comment("MAX STRING LENGTH", max_string_len);
            }
        }

        self.print_num_comment("STRING CHARS", self.num_string_chars);

        if self.bh_ctl_colors.offset as usize > self.size {
            self.add_error_lf("Bad COLORS TABLE");
        }
        if self.bh_ctl_colors.num != 0 {
            self.print_num_comment("COLORS Num", self.bh_ctl_colors.num);
        }
        if bh_font.num != 0 {
            self.print_num_comment("FONTS Num", bh_font.num);
        }
        if self.bh_data.num != 0 {
            self.print_num_comment("DATA NUM", self.bh_data.num);
        }

        self.add_lf();
        self.add_string_lf("OutFile [NSIS].exe");
        self.add_string_lf("!include WinMessages.nsh");
        self.add_lf();

        self.str_used = vec![0u8; self.num_string_chars as usize];

        {
            let eh_flags = self.d32(0);
            let show_details = eh_flags & 3;
            if (1..=2).contains(&show_details) {
                self.sc(if self.is_installer { "ShowInstDetails" } else { "ShowUninstDetails" });
                self.sc(if show_details == 1 { " show" } else { " nevershow" });
                self.add_lf();
            }
            if eh_flags & CH_FLAGS_PROGRESS_COLORED != 0 {
                self.add_string_lf("InstProgressFlags colored");
            }
            if eh_flags & (CH_FLAGS_SILENT | CH_FLAGS_SILENT_LOG) != 0 {
                self.sc(if self.is_installer { "SilentInstall " } else { "SilentUnInstall " });
                self.sc(if eh_flags & CH_FLAGS_SILENT_LOG != 0 { "silentlog" } else { "silent" });
                self.add_lf();
            }
            if eh_flags & CH_FLAGS_AUTO_CLOSE != 0 {
                self.add_string_lf("AutoCloseWindow true");
            }
            if eh_flags & CH_FLAGS_NO_ROOT_DIR == 0 {
                self.add_string_lf("AllowRootDirInstall true");
            }
            if eh_flags & CH_FLAGS_NO_CUSTOM != 0 {
                self.add_string_lf("InstType /NOCUSTOM");
            }
            if eh_flags & CH_FLAGS_COMP_ONLY_ON_CUSTOM != 0 {
                self.add_string_lf("InstType /COMPONENTSONLYONCUSTOM");
            }
        }

        let mut license_lang_index: i32 = -1;
        {
            let mut pp = self.bh_pages.offset as usize;
            for _ in 0..self.bh_pages.num {
                let wnd_proc_id = self.d32(pp + 4);
                let param1 = self.d32(pp + 44 + 4);
                pp += K_PAGE_SIZE as usize;
                if wnd_proc_id != PWP_LICENSE || param1 == 0 {
                    continue;
                }
                if (param1 as i32) < 0 {
                    license_lang_index = -((param1 as i32) + 1);
                } else {
                    add_to_unique_sorted(&mut self.no_parse_string_indexes, param1);
                }
            }
        }

        let params_offset = {
            let mut num_bhs = 8;
            if bho_size == 8 && self.bh_pages.offset == 276 {
                num_bhs = 7;
            }
            4 + bho_size * num_bhs
        };

        let mut p2 = params_offset;

        {
            let root_key = self.d32(p2);
            let sub_key = self.d32(p2 + 4);
            let value = self.d32(p2 + 8);
            if (root_key != 0 && root_key != u32::MAX) || sub_key != 0 || value != 0 {
                self.sc("InstallDirRegKey");
                self.add_reg_root(root_key);
                self.add_param(sub_key);
                self.add_param(value);
                self.add_lf();
            }
        }

        {
            let bg_color1 = self.d32(p2 + 12);
            let bg_color2 = self.d32(p2 + 16);
            let bg_textcolor = self.d32(p2 + 20);
            if bg_color1 != u32::MAX || bg_color2 != u32::MAX || bg_textcolor != u32::MAX {
                self.sc("BGGradient");
                if bg_color1 != 0 || bg_color2 != 0xFF0000 || bg_textcolor != u32::MAX {
                    self.add_color_param(bg_color1);
                    self.add_color_param(bg_color2);
                    if bg_textcolor != u32::MAX {
                        self.add_color_param(bg_textcolor);
                    }
                }
                self.add_lf();
            }
        }

        {
            let lb_bg = self.d32(p2 + 24);
            let lb_fg = self.d32(p2 + 28);
            if (lb_bg != u32::MAX || lb_fg != u32::MAX) && (lb_bg != 0 || lb_fg != 0xFF00) {
                self.sc("InstallColors");
                self.add_color_param(lb_fg);
                self.add_color_param(lb_bg);
                self.add_lf();
            }
        }

        let license_bg = self.d32(p2 + 36);
        if license_bg != u32::MAX && license_bg != (-15i32) as u32 {
            self.sc("LicenseBkColor");
            if license_bg as i32 == -5 {
                self.sc(" /windows");
            } else {
                self.add_color_param(license_bg);
            }
            self.add_lf();
        }

        if bh_lang_tables.num > 0 {
            let langtable_size = self.d32(p2 + 32);
            if langtable_size == u32::MAX {
                return Err(SzError::Unsupported("NSIS: old lang table".into()));
            }
            if langtable_size >= 10 {
                if bh_lang_tables.num as u64 > (self.size as u64 - bh_lang_tables.offset as u64) / langtable_size as u64 {
                    return Err(super::input::exc());
                }
                let num_strings = (langtable_size - 10) / 4;
                self.num_lang_strings = num_strings;
                self.add_lf();
                self.separator();
                self.print_num_comment("LANG TABLES", bh_lang_tables.num);
                self.print_num_comment("LANG STRINGS", num_strings);
                self.add_lf();

                let table_base = bh_lang_tables.offset as usize;
                let lt = langtable_size as usize;

                if license_lang_index >= 0 && (license_lang_index as u32) < num_strings {
                    for i in 0..bh_lang_tables.num as usize {
                        let p = table_base + lt * i;
                        let lang_id = self.d16(p);
                        let val = self.d32(p + 10 + license_lang_index as usize * 4);
                        if val != 0 {
                            self.sc("LicenseLangString ");
                            self.add_lang_str_simple(license_lang_index as u32);
                            self.add_param_uint(lang_id);
                            self.add_license(val, lang_id as i32);
                            add_to_unique_sorted(&mut self.no_parse_string_indexes, val);
                            self.new_line();
                        }
                    }
                    self.add_lf();
                }

                let mut names = [0u32; 3];
                for i in 0..bh_lang_tables.num as usize {
                    let p = table_base + lt * i;
                    let lang_id = self.d16(p);
                    if i == 0 || lang_id == 1033 {
                        self.main_lang = Some(p + 10);
                    }
                    let mut k = 0usize;
                    while k < names.len() && (k as u32) < num_strings {
                        let v = self.d32(p + 10 + k * 4);
                        if v != 0 && (lang_id == 1033 || names[k] == 0) {
                            names[k] = v;
                        }
                        k += 1;
                    }
                }

                let name = names[2];
                if name != 0 {
                    self.sc("Name");
                    self.add_param(name);
                    self.new_line();
                    let mut t = std::mem::take(&mut self.name);
                    self.read_string2(&mut t, name);
                    self.name = t;
                }

                let branding_text = names[0];
                if branding_text != 0 {
                    self.sc("BrandingText");
                    self.add_param(branding_text);
                    self.new_line();
                    let mut t = std::mem::take(&mut self.branding_text);
                    self.read_string2(&mut t, branding_text);
                    self.branding_text = t;
                }

                for i in 0..bh_lang_tables.num as usize {
                    let p = table_base + lt * i;
                    let lang_id = self.d16(p);
                    self.add_lf();
                    self.add_comment_and_string("LANG:");
                    self.add_param_uint(lang_id);
                    self.add_lf();
                    for j in 0..num_strings {
                        let val = self.d32(p + 10 + j as usize * 4);
                        if val != 0 && j as i32 != license_lang_index {
                            self.sc("LangString ");
                            self.add_lang_str_simple(j);
                            self.add_param_uint(lang_id);
                            self.add_param(val);
                            self.add_lf();
                        }
                    }
                    self.add_lf();
                }
                self.clear_lang_comment();
            }
        }

        {
            let num_internal_vars = self.get_num_internal_vars();
            let num_used_vars = self.get_num_used_vars();
            if num_used_vars > num_internal_vars {
                self.separator();
                self.print_num_comment("VARIABLES", num_used_vars - num_internal_vars);
                self.add_lf();
                for i in num_internal_vars..num_used_vars {
                    self.sc("Var ");
                    let mut temp = Vec::new();
                    self.get_var2(&mut temp, i);
                    self.sc_b(&temp);
                    self.add_lf();
                }
                self.add_lf();
            }
        }

        self.on_func_offset = (params_offset + 40) as u32;
        self.num_on_func = K_ON_FUNC.len() as u32;
        if self.bh_pages.offset == 276 {
            self.num_on_func -= 1;
        }
        p2 += 40 + self.num_on_func as usize * 4;

        self.add_lf();

        for _ in 0..NSIS_MAX_INST_TYPES + 1 {
            let inst_type = self.d32(p2);
            p2 += 4;
            if inst_type != 0 {
                self.sc("InstType");
                let mut s2 = Vec::new();
                if !self.is_installer {
                    s2.extend_from_slice(b"un.");
                }
                self.read_string2(&mut s2, inst_type);
                self.space_qu_str(&s2);
                self.new_line();
            }
        }

        {
            let install_dir = self.d32(p2);
            p2 += 4;
            if install_dir != 0 {
                self.sc("InstallDir");
                self.add_param(install_dir);
                self.new_line();
            }
        }

        if self.bh_pages.offset >= 288 {
            for (i, post) in K_POST_STRINGS.iter().enumerate() {
                if i != 0 && self.bh_pages.offset < 300 {
                    break;
                }
                let param = self.d32(p2 + 4 * i);
                if param == 0 || param == u32::MAX {
                    continue;
                }
                self.add_comment_and_string(post);
                self.sc(" =");
                self.add_param(param);
                self.new_line();
            }
        }

        self.add_lf();
        Ok(())
    }

    /// The NSIS_SCRIPT block of CInArchive::Parse() that follows ReadEntries().
    pub(crate) fn add_unreferenced_strings(&mut self) {
        self.separator();
        self.add_comment_and_string("UNREFERENCED STRINGS:");
        self.add_lf();
        self.add_lf();
        self.comment_open();
        let mut i: u32 = 0;
        while i < self.num_string_chars {
            if self.str_used[i as usize] == 0 && i != 0 {
                self.add_uint(i);
                self.add_param(i);
                self.new_line();
            }
            let off = self.str_off(i);
            if self.is_unicode {
                i += self.u16_strlen_at(off) as u32;
            } else {
                i += self.strlen_at(off) as u32;
            }
            i += 1;
        }
        self.comment_close();
    }

    // ------------------------------------------------------------------
    // ReadEntries(): script parts
    // ------------------------------------------------------------------

    /// ReadEntries: labels, PAGES, SECTIONS, label marking and InitPluginsDir detection.
    pub(crate) fn script_entries_begin(&mut self, bh: &BlockHeader) -> ScriptState {
        let mut st = ScriptState::default();
        let mut labels = vec![0u32; bh.num as usize];

        for i in 0..self.num_on_func {
            let func = self.d32(self.on_func_offset as usize + 4 * i as usize);
            if func < bh.num {
                let l = &mut labels[func as usize];
                *l = (*l & !CMD_REF_ON_FUNC_MASK) | (CMD_REF_ON_FUNC | (i << CMD_REF_ON_FUNC_NUM_SHIFTS));
            }
        }

        if self.bh_pages.num != 0 {
            self.separator();
            self.print_num_comment("PAGES", self.bh_pages.num);
            let size = self.size as u64;
            let bp = self.bh_pages;
            if bp.num > (1 << 12) || bp.offset as u64 > size || bp.num as u64 * K_PAGE_SIZE as u64 > size - bp.offset as u64 {
                self.add_error_lf("Pages error");
            } else {
                self.add_lf();
                let mut p = bp.offset as usize;
                for page_index in 0..bp.num {
                    self.print_page(bh, &mut labels, p, page_index);
                    p += K_PAGE_SIZE as usize;
                }
            }
        }

        {
            self.separator();
            self.print_num_comment("SECTIONS", self.bh_sections.num);
            self.print_num_comment("COMMANDS", bh.num);
            self.add_lf();

            if self.bh_sections.num > (1 << 15) {
                self.add_error_lf("Sections error");
            } else if self.bh_sections.num != 0 {
                let mut p = self.bh_sections.offset as usize;
                for _ in 0..self.bh_sections.num {
                    let section = self.section_at(p);
                    if section.start_cmd_index < bh.num {
                        labels[section.start_cmd_index as usize] |= CMD_REF_SECTION;
                    }
                    st.sections.push(section);
                    p += self.section_size as usize;
                }
            }
        }

        let base = bh.offset as usize;
        for kkk in 0..bh.num {
            let p = base + kkk as usize * K_CMD_SIZE;
            let command_id = self.get_cmd(self.d32(p));
            let mut mask: u32 = match command_id {
                ew::NOP => 1 << 0,
                ew::IFFILEEXISTS => 3 << 1,
                ew::IFFLAG => 3,
                ew::MESSAGEBOX => 5 << 3,
                ew::STRCMP => 3 << 2,
                ew::INTCMP => 7 << 2,
                ew::ISWINDOW => 3 << 1,
                ew::CALL => {
                    if self.d32(p + 4 + 4) == 1 {
                        1 << 0
                    } else {
                        let param0 = self.d32(p + 4);
                        if (param0 as i32) > 0 {
                            // (the original code doesn't check the upper bound)
                            if let Some(l) = labels.get_mut(param0 as usize - 1) {
                                *l |= CMD_REF_CALL;
                            }
                        }
                        continue;
                    }
                }
                _ => continue,
            };
            let mut i = 0usize;
            while mask != 0 {
                if mask & 1 != 0 {
                    let param = self.d32(p + 4 + 4 * i);
                    if (param as i32) > 0 && (param as i32) <= (bh.num as i32) {
                        labels[param as usize - 1] |= CMD_REF_GOTO;
                    }
                }
                i += 1;
                mask >>= 1;
            }
        }

        st.init_plugins_dir_start = -1;
        st.init_plugins_dir_end = -1;
        let n_ipd = K_INIT_PLUGIN_DIR_COMMANDS.len() as u32;
        for kkk in 0..bh.num {
            let p = base + kkk as usize * K_CMD_SIZE;
            let flg = labels[kkk as usize];
            if is_func(flg) && bh.num - kkk >= n_ipd && self.compare_commands(p, &K_INIT_PLUGIN_DIR_COMMANDS) {
                st.init_plugins_dir_start = kkk as i32;
                st.init_plugins_dir_end = (kkk + n_ipd) as i32;
                labels[kkk as usize] |= CMD_REF_INIT_PLUGIN_DIR;
                break;
            }
        }

        st.cur_section_index = 0;
        st.section_is_open = false;
        st.on_func_is_open = false;
        st.overwrite_state = 0;
        st.allow_skip_files_state = -1;
        st.end_comment_index = 0;
        st.num_supported_commands = self.get_num_supported_commands();
        st.labels = labels;
        st
    }

    /// One iteration of the PAGES loop of ReadEntries.
    fn print_page(&mut self, bh: &BlockHeader, labels: &mut [u32], p: usize, page_index: u32) {
        let dlg_id = self.d32(p);
        let wnd_proc_id = self.d32(p + 4);
        let pre_func = self.d32(p + 8);
        let show_func = self.d32(p + 12);
        let leave_func = self.d32(p + 16);
        let flags = self.d32(p + 20);
        let caption = self.d32(p + 24);
        let next = self.d32(p + 32);
        let mut params = [0u32; 5];
        for (i, v) in params.iter_mut().enumerate() {
            *v = self.d32(p + 44 + 4 * i);
        }

        let mut set_func_ref = |x: u32, flag: u32| {
            if (x as i32) >= 0 && x < bh.num {
                let l = &mut labels[x as usize];
                *l = (*l & !CMD_REF_PAGE_MASK) | (flag | (page_index << CMD_REF_PAGE_NUM_SHIFTS));
            }
        };
        set_func_ref(pre_func, CMD_REF_PRE);
        set_func_ref(show_func, CMD_REF_SHOW);
        set_func_ref(leave_func, CMD_REF_LEAVE);

        if wnd_proc_id == PWP_COMPLETED {
            self.comment_open();
        }

        self.add_comment_and_string("Page ");
        self.add_uint(page_index);
        self.add_lf();

        if flags & PF_PAGE_EX != 0 {
            self.sc("PageEx ");
            if !self.is_installer {
                self.sc("un.");
            }
        } else {
            self.sc(if self.is_installer { "Page " } else { "UninstPage " });
        }

        if let Some(t) = K_PAGE_TYPES.get(wnd_proc_id as usize) {
            self.sc(t);
        } else {
            self.add_uint(wnd_proc_id);
        }

        let need_callbacks = (pre_func as i32) >= 0 || (show_func as i32) >= 0 || (leave_func as i32) >= 0;

        if flags & PF_PAGE_EX != 0 {
            self.add_lf();
            if need_callbacks {
                self.tab_string("PageCallbacks");
            }
        }

        if need_callbacks {
            self.add_param_func(labels, pre_func);
            if wnd_proc_id != PWP_CUSTOM {
                self.add_param_func(labels, show_func);
            }
            self.add_param_func(labels, leave_func);
        }

        if flags & PF_PAGE_EX == 0 {
            if flags & PF_CANCEL_ENABLE != 0 {
                self.sc(" /ENABLECANCEL");
            }
            self.add_lf();
        } else {
            self.add_lf();
            self.add_page_option1(caption, "Caption");
        }

        if wnd_proc_id == PWP_LICENSE {
            if flags & PF_LICENSE_NO_FORCE_SELECTION != 0 || flags & PF_LICENSE_FORCE_SELECTION != 0 {
                self.tab_string("LicenseForceSelection ");
                if flags & PF_LICENSE_NO_FORCE_SELECTION != 0 {
                    self.sc("off");
                } else {
                    if dlg_id == IDD_LICENSE_FSCB {
                        self.sc("checkbox");
                    } else if dlg_id == IDD_LICENSE_FSRB {
                        self.sc("radiobuttons");
                    } else {
                        self.add_uint(dlg_id);
                    }
                    self.add_optional_params(&params[2..4]);
                }
                self.new_line();
            }

            if params[0] != 0 || next != 0 {
                self.tab_string("LicenseText");
                self.add_param(params[0]);
                self.add_optional_param(next);
                self.new_line();
            }
            if params[1] != 0 {
                self.tab_string("LicenseData");
                if (params[1] as i32) < 0 {
                    self.add_param(params[1]);
                } else {
                    self.add_license(params[1], -1);
                }
                self.clear_lang_comment();
                self.new_line();
            }
        } else if wnd_proc_id == PWP_SELCOM {
            self.add_page_option(&params[..3], "ComponentsText");
        } else if wnd_proc_id == PWP_DIR {
            self.add_page_option(&params[..4], "DirText");
            if params[4] != 0 {
                self.tab_string("DirVar");
                self.add_param_var(params[4] - 1);
                self.add_lf();
            }
            if flags & PF_DIR_NO_BTN_DISABLE != 0 {
                self.tab_string("DirVerify leave");
                self.add_lf();
            }
        } else if wnd_proc_id == PWP_INSTFILES {
            self.add_page_option1(params[2], "CompletedText");
            self.add_page_option1(params[1], "DetailsButtonText");
        } else if wnd_proc_id == PWP_UNINST {
            if params[4] != 0 {
                self.tab_string("DirVar");
                self.add_param_var(params[4] - 1);
                self.add_lf();
            }
            self.add_page_option(&params[..2], "UninstallText");
        }

        if flags & PF_PAGE_EX != 0 {
            self.sc("PageExEnd");
            self.new_line();
        }
        if wnd_proc_id == PWP_COMPLETED {
            self.comment_close();
        }
        self.new_line();
    }

    /// ReadEntries: per-command prologue (sections, functions, labels, command name).
    /// Returns the (possibly remapped) command id.
    pub(crate) fn script_cmd_begin(
        &mut self,
        st: &mut ScriptState,
        _bh: &BlockHeader,
        kkk: u32,
        command_id: u32,
        num_skip_params: &mut usize,
        is_section_group: &mut bool,
    ) -> u32 {
        *is_section_group = false;
        let num_sections = st.sections.len() as u32;
        while st.cur_section_index < num_sections {
            let sect = st.sections[st.cur_section_index as usize];
            if st.section_is_open {
                if sect.start_cmd_index.wrapping_add(sect.num_commands).wrapping_add(1) != kkk {
                    break;
                }
                self.print_section_end();
                st.section_is_open = false;
                st.cur_section_index += 1;
                continue;
            }
            if sect.start_cmd_index != kkk {
                break;
            }
            if self.print_section_begin(&sect, st.cur_section_index) {
                *is_section_group = true;
                st.cur_section_index += 1;
            } else {
                st.section_is_open = true;
            }
        }

        let flg = st.labels[kkk as usize];
        if flg != 0 && flg != CMD_REF_SECTION {
            if is_func(flg) {
                if kkk as i32 == st.init_plugins_dir_start {
                    self.comment_open();
                }
                st.on_func_is_open = true;
                self.sc("Function ");
                self.add_func_name(&st.labels, kkk);
                if is_page_func(flg) {
                    self.big_space_comment();
                    self.sc("Page ");
                    self.add_uint((flg & CMD_REF_PAGE_MASK) >> CMD_REF_PAGE_NUM_SHIFTS);
                    if flg & CMD_REF_LEAVE != 0 {
                        self.sc(", Leave");
                    }
                    if flg & CMD_REF_PRE != 0 {
                        self.sc(", Pre");
                    }
                    if flg & CMD_REF_SHOW != 0 {
                        self.sc(", Show");
                    }
                }
                self.add_lf();
            }
            if flg & CMD_REF_GOTO != 0 {
                self.add_label_name(kkk);
                self.sc_c(b':');
                self.add_lf();
            }
        }

        if command_id != ew::RET {
            self.tab_c(kkk < st.end_comment_index);
        }

        let mut command_id = command_id;
        *num_skip_params = 0;
        if command_id < ew::NUM_CMDS && command_id < st.num_supported_commands {
            *num_skip_params = K_COMMAND_NUM_PARAMS[command_id as usize] as usize;
            if let Some(sz) = K_COMMAND_NAMES[command_id as usize] {
                self.sc(sz);
            }
        } else {
            self.sc("Command");
            self.add_uint(command_id);
            // We don't show wrong commands that use overlapped ids.
            if command_id < (1 << 12) {
                command_id += 1 << 12;
            }
        }
        command_id
    }

    /// EW_CREATEDIR script part.
    pub(crate) fn script_createdir(&mut self, params: &[u32; K_NUM_COMMAND_PARAMS]) -> Result<()> {
        if !self.script.is_error() {
            self.sc(if params[1] != 0 { "SetOutPath" } else { "CreateDirectory" });
            self.add_param(params[0]);
            if params[2] != 0 {
                self.small_space_comment();
                self.sc("CreateRestrictedDirectory");
            }
        }
        Ok(())
    }

    /// EW_ASSIGNVAR script part.
    pub(crate) fn script_assignvar(&mut self, kkk: u32, params: &[u32; K_NUM_COMMAND_PARAMS]) -> Result<()> {
        if params[2] == 0 && params[3] == 0 && params[4] == 0 && params[5] == 0 && params[1] != 0 && params[1] < self.num_string_chars {
            let sz = (kkk + 1).to_string();
            if self.is_direct_string_equal(params[1], &sz) {
                // we suppose that it's GetCurrentAddress command
                // but there is probability that it's StrCpy command
                self.sc("GetCurrentAddress");
                self.add_param_var(params[0]);
                self.small_space_comment();
            }
        }
        self.sc("StrCpy");
        self.add_param_var(params[0]);
        self.add_param(params[1]);
        self.add_optional_params(&params[2..4]);
        Ok(())
    }

    /// EW_EXTRACTFILE script part.
    pub(crate) fn script_extractfile(&mut self, st: &mut ScriptState, kkk: u32, params: &[u32; K_NUM_COMMAND_PARAMS]) -> Result<()> {
        {
            let overwrite = params[0] & 0x7;
            if overwrite != st.overwrite_state {
                self.sc("SetOverwrite ");
                self.add_type_from_list(&K_SET_OVERWRITE_MODES, overwrite);
                st.overwrite_state = overwrite;
                self.add_lf();
                self.tab_c(kkk < st.end_comment_index);
            }
        }
        {
            let nsis_mb = params[0] >> 3;
            if nsis_mb as i32 != st.allow_skip_files_state {
                let mb = nsis_mb & ((1 << 20) - 1);
                let b1 = nsis_mb >> 21;
                let b2 = nsis_mb >> 20;
                let mut asf = nsis_mb as i32;
                if mb == (WIN_MB_ABORTRETRYIGNORE | WIN_MB_ICONSTOP) && (b1 == WIN_IDIGNORE || b2 == WIN_IDIGNORE) {
                    asf = -1;
                } else if mb == (WIN_MB_RETRYCANCEL | WIN_MB_ICONSTOP) && (b1 == WIN_IDCANCEL || b2 == WIN_IDCANCEL) {
                    asf = -2;
                } else {
                    self.add_comment_and_string("AllowSkipFiles [Overwrite]: ");
                    self.message_box_mb_part(mb);
                    if b1 != 0 {
                        self.sc(" /SD");
                        self.add_button_id(b1);
                    }
                }
                if asf != st.allow_skip_files_state {
                    if asf < 0 {
                        self.sc("AllowSkipFiles ");
                        self.sc(if asf == -1 { "on" } else { "off" });
                    }
                    self.add_lf();
                    self.tab_c(kkk < st.end_comment_index);
                }
                st.allow_skip_files_state = nsis_mb as i32;
            }
        }
        self.sc("File");
        self.add_param(params[1]);
        Ok(())
    }

    /// EW_SETFILEATTRIBUTES script part.
    pub(crate) fn script_setfileattributes(&mut self, params: &[u32; K_NUM_COMMAND_PARAMS]) -> Result<()> {
        self.add_param(params[0]);
        self.space();
        let mut t = Vec::new();
        flags_to_string2(&mut t, &G_WIN_ATTRIB, params[1]);
        self.sc_b(&t);
        Ok(())
    }

    /// EW_WRITEUNINSTALLER script part (after the path check).
    pub(crate) fn script_writeuninstaller(&mut self, params: &[u32; K_NUM_COMMAND_PARAMS]) -> Result<()> {
        let mut alt_path_ok = true;
        let alt_param = params[3];
        if alt_param != 0 {
            alt_path_ok = false;
            let mut additional = 0u32;
            if self.get_var_index_finished(alt_param, b'\\', &mut additional) == K_VAR_INSTDIR as i32 {
                alt_path_ok = self.are_two_param_strings_equal(alt_param + additional, params[0]);
            }
        }
        self.add_param(params[0]);
        if params[3] != 0 {
            self.small_space_comment();
            self.add_param(params[3]);
        }
        if !alt_path_ok {
            self.add_error("alt path error");
        }
        Ok(())
    }

    /// EW_FOPEN script part.
    pub(crate) fn script_fopen(&mut self, params: &[u32; K_NUM_COMMAND_PARAMS]) -> Result<()> {
        let acc = params[1];
        let creat = params[2];
        self.add_param_var(params[0]);
        self.add_param(params[3]);
        if acc == 0 && creat == 0 {
            return Ok(());
        }
        let cc = if creat == WIN_OPEN_EXISTING && acc == WIN_GENERIC_READ {
            b'r'
        } else if creat == WIN_CREATE_ALWAYS && acc == WIN_GENERIC_WRITE {
            b'w'
        } else if creat == WIN_OPEN_ALWAYS && acc == (WIN_GENERIC_WRITE | WIN_GENERIC_READ) {
            b'a'
        } else {
            0
        };
        if cc != 0 {
            self.space();
            self.sc_c(cc);
            return Ok(());
        }
        if acc & WIN_GENERIC_READ != 0 {
            self.sc(" GENERIC_READ");
        }
        if acc & WIN_GENERIC_WRITE != 0 {
            self.sc(" GENERIC_WRITE");
        }
        if acc & WIN_GENERIC_EXECUTE != 0 {
            self.sc(" GENERIC_EXECUTE");
        }
        if acc & WIN_GENERIC_ALL != 0 {
            self.sc(" GENERIC_ALL");
        }
        let s2 = match creat {
            WIN_CREATE_NEW => Some("CREATE_NEW"),
            WIN_CREATE_ALWAYS => Some("CREATE_ALWAYS"),
            WIN_OPEN_EXISTING => Some("OPEN_EXISTING"),
            WIN_OPEN_ALWAYS => Some("OPEN_ALWAYS"),
            WIN_TRUNCATE_EXISTING => Some("TRUNCATE_EXISTING"),
            _ => None,
        };
        self.space();
        match s2 {
            Some(s) => self.sc(s),
            None => self.add_uint(creat),
        }
        Ok(())
    }

    /// ReadEntries: per-command epilogue ("Unknown Params" + NewLine).
    pub(crate) fn script_cmd_end(&mut self, params: &[u32; K_NUM_COMMAND_PARAMS], num_skip_params: usize) -> Result<()> {
        let num_params = get_num_params(params);
        if num_params > num_skip_params {
            self.sc(" ; !!!! Unknown Params: ");
            for &p in &params[..num_params] {
                self.add_param(p);
            }
            self.sc("   ;");
            for &v in &params[..num_params] {
                self.space();
                if v > 0xFFF0_0000 {
                    self.add_signed_int(v as i32);
                } else {
                    self.add_uint(v);
                }
            }
        }
        self.new_line();
        Ok(())
    }

    /// ReadEntries: closing of the sections after the commands loop.
    pub(crate) fn script_entries_end(&mut self, st: &mut ScriptState, kkk: u32) {
        let num_sections = st.sections.len() as u32;
        if st.section_is_open && st.cur_section_index < num_sections {
            let sect = st.sections[st.cur_section_index as usize];
            if sect.start_cmd_index.wrapping_add(sect.num_commands).wrapping_add(1) == kkk {
                self.print_section_end();
                st.section_is_open = false;
                st.cur_section_index += 1;
            }
        }
        while st.cur_section_index < num_sections {
            let sect = st.sections[st.cur_section_index as usize];
            if st.section_is_open {
                if sect.start_cmd_index.wrapping_add(sect.num_commands) != kkk {
                    self.add_error_lf("SECTION ERROR");
                }
                self.print_section_end();
                st.section_is_open = false;
                st.cur_section_index += 1;
            } else if self.print_section_begin(&sect, st.cur_section_index) {
                st.cur_section_index += 1;
            } else {
                st.section_is_open = true;
            }
        }
    }

    /// The script-only cases of the ReadEntries command switch (and its `default`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn script_command(
        &mut self,
        st: &mut ScriptState,
        bh: &BlockHeader,
        kkk: u32,
        p: usize,
        command_id: u32,
        params: &[u32; K_NUM_COMMAND_PARAMS],
        is_section_group: bool,
        num_skip_params: &mut usize,
    ) -> Result<()> {
        match command_id {
            ew::RET => {
                if st.on_func_is_open && (kkk == bh.num - 1 || is_probably_end_of_func(st.labels[kkk as usize + 1])) {
                    self.add_string_lf("FunctionEnd");
                    if kkk as i32 + 1 == st.init_plugins_dir_end {
                        self.comment_close();
                    }
                    self.add_lf();
                    st.on_func_is_open = false;
                    return Ok(());
                }
                if is_section_group {
                    return Ok(());
                }
                if st.section_is_open
                    && let Some(sect) = st.sections.get(st.cur_section_index as usize).copied()
                    && sect.start_cmd_index.wrapping_add(sect.num_commands) == kkk
                {
                    self.print_section_end();
                    st.section_is_open = false;
                    st.cur_section_index += 1;
                    return Ok(());
                }
                self.tab_string("Return");
                self.add_lf();
            }

            ew::NOP => {
                if params[0] == 0 {
                    self.sc("Nop");
                } else {
                    self.sc("Goto");
                    self.add_goto_var(params[0]);
                }
            }

            ew::ABORT => self.add_optional_param(params[0]),

            ew::CALL => self.script_call(st, bh, kkk, p, params),

            ew::UPDATETEXT | ew::SLEEP => self.add_param(params[0]),

            ew::CHDETAILSVIEW => {
                if params[0] == WIN_SW_SHOWNA && params[1] == WIN_SW_HIDE {
                    self.sc(" show");
                } else if params[1] == WIN_SW_SHOWNA && params[0] == WIN_SW_HIDE {
                    self.sc(" hide");
                } else {
                    for &v in &params[..2] {
                        self.space();
                        self.add_show_window_cmd(v);
                    }
                }
            }

            ew::IFFILEEXISTS => {
                self.add_param(params[0]);
                self.add_goto_vars2(&params[1..3]);
            }

            ew::SETFLAG => self.script_setflag(params),

            ew::IFFLAG => {
                self.add_exec_flags(params[2]);
                self.add_goto_vars2(&params[0..2]);
            }

            ew::GETFLAG => {
                self.add_exec_flags(params[1]);
                self.add_param_var(params[0]);
            }

            ew::RENAME => {
                if params[2] != 0 {
                    self.sc(K_REBOOTOK);
                }
                self.add_params(&params[..2]);
                if params[3] != 0 {
                    self.small_space_comment();
                    self.add_param(params[3]);
                }
            }

            ew::GETFULLPATHNAME => {
                if params[2] == 0 {
                    self.sc(" /SHORT");
                }
                self.add_param_var(params[1]);
                self.add_param(params[0]);
            }

            ew::SEARCHPATH | ew::STRLEN => {
                self.add_param_var(params[0]);
                self.add_param(params[1]);
            }

            ew::GETTEMPFILENAME => {
                self.add_param_var(params[0]);
                let mut temp = Vec::new();
                self.read_string2(&mut temp, params[1]);
                if temp != b"$TEMP" {
                    self.space_qu_str(&temp);
                }
            }

            ew::DELETEFILE => {
                if params[1] & DEL_REBOOT != 0 {
                    self.sc(K_REBOOTOK);
                }
                self.add_param(params[0]);
            }

            ew::MESSAGEBOX => {
                self.message_box_mb_part(params[0]);
                self.add_param(params[1]);
                let button_id = params[0] >> 21;
                if button_id != 0 {
                    self.sc(" /SD");
                    self.add_button_id(button_id);
                }
                let mut i = 2;
                while i < 6 {
                    if params[i] != 0 {
                        self.add_button_id(params[i]);
                        self.add_goto_var1(params[i + 1]);
                    }
                    i += 2;
                }
            }

            ew::RMDIR => {
                let flag = params[1];
                if flag & DEL_RECURSE != 0 {
                    self.sc(" /r");
                }
                if flag & DEL_REBOOT != 0 {
                    self.sc(K_REBOOTOK);
                }
                self.add_param(params[0]);
            }

            ew::STRCMP => {
                if params[4] != 0 {
                    self.sc_c(b'S');
                }
                self.add_params(&params[..2]);
                self.add_goto_vars2(&params[2..4]);
            }

            ew::READENVSTR => {
                self.sc(if params[2] != 0 { "ReadEnvStr" } else { "ExpandEnvStrings" });
                self.add_param_var(params[0]);
                let mut temp = Vec::new();
                self.read_string2(&mut temp, params[1]);
                if params[2] != 0 && temp.len() >= 2 && temp[0] == b'%' && *temp.last().unwrap() == b'%' {
                    temp.pop();
                    temp.remove(0);
                }
                self.space_qu_str(&temp);
            }

            ew::INTCMP => {
                self.sc("Int");
                let param5 = params[5];
                if param5 & 0x8000 != 0 {
                    self.sc("64");
                }
                self.sc("Cmp");
                let unsigned = if self.is_nsis3_or_higher() { param5 & 1 != 0 } else { param5 != 0 };
                if unsigned {
                    self.sc_c(b'U');
                }
                self.add_params(&params[..2]);
                self.add_goto_var1(params[2]);
                if params[3] != 0 || params[4] != 0 {
                    self.add_goto_vars2(&params[3..5]);
                }
            }

            ew::INTOP => {
                self.add_param_var(params[0]);
                const K_OPS: &[u8; 14] = b"+-*/|&^!|&%<>>";
                let op_index = params[3];
                let c = if op_index < 14 { K_OPS[op_index as usize] } else { b'?' };
                let c2 = if op_index < 8 || op_index == 10 { 0 } else { c };
                let num_ops = if op_index == 7 { 1 } else { 2 };
                self.add_param(params[1]);
                if num_ops == 2 && c == b'^' && self.is_direct_string_equal(params[2], "0xFFFFFFFF") {
                    self.sc(" ~    ;");
                }
                self.space();
                self.sc_c(c);
                if num_ops != 1 {
                    if op_index == 13 {
                        self.sc_c(c);
                    }
                    if c2 != 0 {
                        self.sc_c(c2);
                    }
                    self.add_param(params[2]);
                }
            }

            ew::INTFMT => {
                self.sc(if params[3] != 0 { "Int64Fmt" } else { "IntFmt" });
                self.add_param_var(params[0]);
                self.add_params(&params[1..3]);
            }

            ew::PUSHPOP => {
                if params[2] != 0 {
                    self.sc("Exch");
                    if params[2] != 1 {
                        self.add_param_uint(params[2]);
                    }
                } else if params[1] != 0 {
                    self.sc("Pop");
                    self.add_param_var(params[0]);
                } else {
                    let lab = |i: u32| st.labels.get(i as usize).copied().unwrap_or(0);
                    let no_labels = lab(kkk + 1) == 0 && lab(kkk + 2) == 0;
                    if no_labels
                        && self.d32(p + K_CMD_SIZE) == ew::PUSHPOP
                        && self.cmd_param(p + K_CMD_SIZE, 2) == 1
                        && self.d32(p + K_CMD_SIZE * 2) == ew::PUSHPOP
                        && self.cmd_param(p + K_CMD_SIZE * 2, 1) != 0
                        && self.is_var_str(params[0], self.cmd_param(p + K_CMD_SIZE * 2, 0))
                    {
                        self.sc("Exch");
                        self.add_param(params[0]);
                        self.new_line();
                        self.tab_c(true);
                        st.end_comment_index = kkk + 3;
                    }
                    self.sc("Push");
                    self.add_param(params[0]);
                }
            }

            ew::FINDWINDOW => {
                self.add_param_var(params[0]);
                self.add_param(params[1]);
                self.add_optional_params(&params[2..5]);
            }

            ew::SENDMESSAGE => {
                self.add_param(params[1]);
                let mut t = Vec::new();
                self.read_string2(&mut t, params[2]);
                let w = match string_to_u32(&t) {
                    Some(0x0C) => Some("SETTEXT"),
                    Some(0x10) => Some("CLOSE"),
                    Some(0x30) => Some("SETFONT"),
                    _ => None,
                };
                if let Some(w) = w {
                    self.sc(" ${WM_");
                    self.sc(w);
                    self.sc_c(b'}');
                } else {
                    self.space_qu_str(&t);
                }
                let mut spec = params[5];
                for i in 0..2 {
                    let mut s2 = Vec::new();
                    if spec & (1 << i) != 0 {
                        s2.extend_from_slice(b"STR:");
                    }
                    self.read_string2(&mut s2, params[3 + i]);
                    self.space_qu_str(&s2);
                }
                if (params[0] as i32) >= 0 {
                    self.add_param_var(params[0]);
                }
                spec >>= 2;
                if spec != 0 {
                    self.sc(" /TIMEOUT=");
                    self.add_uint(spec);
                }
            }

            ew::ISWINDOW => {
                self.add_param(params[0]);
                self.add_goto_vars2(&params[1..3]);
            }

            ew::GETDLGITEM => {
                self.add_param_var(params[0]);
                self.add_params(&params[1..3]);
            }

            ew::SETCTLCOLORS => {
                self.add_param(params[0]);
                let offset = params[1] as u64;
                let size = self.size as u64;
                let base = self.bh_ctl_colors.offset as u64;
                let csize = if self.is_64bit { K_CTL_COLORS64_SIZE } else { K_CTL_COLORS32_SIZE } as u64;
                if size < base || size - base < offset || size - base - offset < csize {
                    self.add_error("bad offset");
                    return Ok(());
                }
                let p2 = (base + offset) as usize;
                let colors = CtlColors::parse(&self.data[p2..], self.is_64bit);

                if colors.flags & K_COLORS_FLAGS_BK_SYS != 0 || colors.flags & K_COLORS_FLAGS_TEXT_SYS != 0 {
                    self.sc(" /BRANDING");
                }
                let mut bk: &str = "";
                let mut bkc = false;
                if colors.bkmode == WIN_TRANSPARENT {
                    bk = " transparent";
                } else if colors.flags & K_COLORS_FLAGS_BKB != 0
                    && colors.flags & K_COLORS_FLAGS_BK_SYS == 0
                    && colors.flags & K_COLORS_FLAGS_BK != 0
                {
                    bkc = true;
                }
                if colors.flags & K_COLORS_FLAGS_TEXT != 0 || !bk.is_empty() || bkc {
                    self.space();
                    if colors.flags & K_COLORS_FLAGS_TEXT_SYS != 0 || colors.flags & K_COLORS_FLAGS_TEXT == 0 {
                        self.add_quotes();
                    } else {
                        self.add_color(colors.text);
                    }
                }
                self.sc(bk);
                if bkc {
                    self.space();
                    self.add_color(colors.bkc);
                }
            }

            ew::SETBRANDINGIMAGE => {
                self.sc(" /IMGID=");
                self.add_uint(params[1]);
                if params[2] == 1 {
                    self.sc(" /RESIZETOFIT");
                }
                self.add_param(params[0]);
            }

            ew::CREATEFONT => {
                self.add_param_var(params[0]);
                self.add_param(params[1]);
                self.add_optional_params(&params[2..4]);
                if params[4] & 1 != 0 {
                    self.sc(" /ITALIC");
                }
                if params[4] & 2 != 0 {
                    self.sc(" /UNDERLINE");
                }
                if params[4] & 4 != 0 {
                    self.sc(" /STRIKE");
                }
            }

            ew::SHOWWINDOW => {
                let mut hw = Vec::new();
                let mut sw = Vec::new();
                self.read_string2(&mut hw, params[0]);
                self.read_string2(&mut sw, params[1]);
                if params[3] != 0 {
                    self.sc("EnableWindow");
                } else {
                    let mut val = 0u32;
                    let mut val_defined = false;
                    if let Some(v) = string_to_u32(&sw) {
                        val = v;
                        if let Some(name) = K_SHOW_WINDOW_COMMANDS.get(v as usize) {
                            sw.clear();
                            sw.extend_from_slice(b"${SW_");
                            sw.extend_from_slice(name.as_bytes());
                            sw.push(b'}');
                            val_defined = true;
                        }
                    }
                    let is_hwnd_parent = self.is_var_str(params[0], if self.is_nsis225 { K_VAR_HWNDPARENT_225 } else { K_VAR_HWNDPARENT });
                    if params[2] != 0 && val_defined && val == 0 && is_hwnd_parent {
                        self.sc("HideWindow");
                        return Ok(());
                    }
                    if val_defined
                        && val == 5
                        && is_hwnd_parent
                        && kkk + 1 < bh.num
                        && self.get_cmd(self.d32(p + K_CMD_SIZE)) == ew::BRINGTOFRONT
                    {
                        self.sc("  ; ");
                    }
                    self.sc("ShowWindow");
                }
                self.space_qu_str(&hw);
                self.space_qu_str(&sw);
            }

            ew::SHELLEXEC => {
                self.add_params(&params[..2]);
                if params[2] != 0 || params[3] != WIN_SW_SHOWNORMAL {
                    self.add_param(params[2]);
                    if params[3] != WIN_SW_SHOWNORMAL {
                        self.space();
                        self.add_show_window_cmd(params[3]);
                    }
                }
                if params[5] != 0 {
                    self.sc("    ;");
                    self.add_param(params[5]);
                }
            }

            ew::EXECUTE => {
                if params[2] != 0 {
                    self.sc("Wait");
                }
                self.add_param(params[0]);
                if params[2] != 0 && (params[1] as i32) >= 0 {
                    self.add_param_var(params[1]);
                }
            }

            ew::GETFILETIME | ew::GETDLLVERSION => {
                if command_id == ew::GETDLLVERSION && params[3] == 2 {
                    self.sc(" /ProductVersion");
                }
                self.add_param(params[2]);
                self.add_param_var(params[0]);
                self.add_param_var(params[1]);
            }

            ew::REGISTERDLL => {
                let mut func = Vec::new();
                self.read_string2(&mut func, params[1]);
                let mut print_func = true;
                if params[2] == 0 {
                    self.sc("CallInstDLL");
                    self.add_param(params[0]);
                    if params[3] == 1 {
                        self.sc(" /NOUNLOAD");
                    }
                } else {
                    if func == b"DllUnregisterServer" {
                        self.sc("UnRegDLL");
                        print_func = false;
                    } else {
                        self.sc("RegDLL");
                        if func == b"DllRegisterServer" {
                            print_func = false;
                        }
                    }
                    self.add_param(params[0]);
                }
                if print_func {
                    self.space_qu_str(&func);
                }
            }

            ew::CREATESHORTCUT => self.script_createshortcut(params),

            ew::COPYFILES => {
                if params[2] & 0x04 != 0 {
                    self.sc(" /SILENT");
                }
                if params[2] & 0x80 != 0 {
                    self.sc(" /FILESONLY");
                }
                self.add_params(&params[..2]);
                if params[3] != 0 {
                    self.sc("    ;");
                    self.add_param(params[3]);
                }
            }

            ew::REBOOT => {
                if params[0] != 0xbadf00d {
                    self.sc(" ; Corrupted ???");
                } else if kkk + 1 < bh.num && self.get_cmd(self.d32(p + K_CMD_SIZE)) == ew::QUIT {
                    st.end_comment_index = kkk + 2;
                }
            }

            ew::WRITEINI => {
                let mut num_always_params = 0usize;
                if params[0] == 0 {
                    self.sc("FlushINI");
                } else if params[4] != 0 {
                    self.sc("WriteINIStr");
                    num_always_params = 3;
                } else {
                    self.sc("DeleteINI");
                    self.sc(if params[1] == 0 { "Sec" } else { "Str" });
                    num_always_params = 1;
                }
                self.add_param(params[3]);
                self.add_params(&params[..num_always_params]);
                self.add_optional_params(&params[num_always_params..3]);
            }

            ew::READINISTR => {
                self.add_param_var(params[0]);
                self.add_param(params[3]);
                self.add_params(&params[1..3]);
            }

            ew::DELREG => {
                if params[4] == 0 {
                    self.sc("Value");
                } else {
                    self.sc("Key");
                    if params[4] & 2 != 0 {
                        self.sc(" /ifempty");
                    }
                }
                self.add_reg_root(params[1]);
                self.add_param(params[2]);
                self.add_optional_param(params[3]);
            }

            ew::WRITEREG => self.script_writereg(params),

            ew::READREGSTR => {
                self.sc(if params[4] == 1 { "DWORD" } else { "Str" });
                self.add_param_var(params[0]);
                self.add_reg_root(params[1]);
                self.add_params(&params[2..4]);
            }

            ew::REGENUM => {
                self.sc(if params[4] != 0 { "Key" } else { "Value" });
                self.add_param_var(params[0]);
                self.add_reg_root(params[1]);
                self.add_params(&params[2..4]);
            }

            ew::FCLOSE | ew::FINDCLOSE => self.add_param_var(params[0]),

            ew::FPUTS | ew::FPUTWS => {
                if command_id == ew::FPUTWS {
                    self.sc(if params[2] == 0 { "UTF16LE" } else { "Word" });
                } else if params[2] != 0 {
                    self.sc("Byte");
                }
                if params[2] == 0 && params[3] != 0 {
                    self.sc(" /BOM");
                }
                self.add_param_var(params[0]);
                self.add_param(params[1]);
            }

            ew::FGETS | ew::FGETWS => {
                // (the original code compares with EW_FPUTWS here, so this branch is never taken)
                if command_id == ew::FPUTWS {
                    self.sc(if params[3] == 0 { "UTF16LE" } else { "Word" });
                }
                if params[3] != 0 {
                    self.sc("Byte");
                }
                self.add_param_var(params[0]);
                self.add_param_var(params[1]);
                let mut max_len_str = Vec::new();
                self.read_string2(&mut max_len_str, params[2]);
                if let Some(max_len) = string_to_u32(&max_len_str) {
                    if max_len == 1 && params[3] != 0 {
                        return Ok(());
                    }
                    if max_len == 1023 && params[3] == 0 {
                        return Ok(());
                    }
                }
                self.space_qu_str(&max_len_str);
            }

            ew::FSEEK => {
                self.add_param_var(params[0]);
                self.add_param(params[2]);
                if params[3] == 1 {
                    self.sc(" CUR");
                }
                if params[3] == 2 {
                    self.sc(" END");
                }
                if (params[1] as i32) >= 0 {
                    if params[3] == 0 {
                        self.sc(" SET");
                    }
                    self.add_param_var(params[1]);
                }
            }

            ew::FINDNEXT => {
                self.add_param_var(params[1]);
                self.add_param_var(params[0]);
            }

            ew::FINDFIRST => {
                self.add_param_var(params[1]);
                self.add_param_var(params[0]);
                self.add_param(params[2]);
            }

            ew::LOG => {
                if params[0] != 0 {
                    self.sc("Set ");
                    self.sc(if params[1] == 0 { "off" } else { "on" });
                } else {
                    self.sc("Text");
                    self.add_param(params[1]);
                }
            }

            ew::SECTIONSET => {
                if (params[2] as i32) >= 0 {
                    self.sc("Get");
                    self.add_sect_op(params[2]);
                    self.add_param(params[0]);
                    self.add_param_var(params[1]);
                } else {
                    self.sc("Set");
                    let t = (-(params[2] as i32) - 1) as u32;
                    self.add_sect_op(t);
                    self.add_param(params[0]);
                    self.add_param(params[if t == 0 { 4 } else { 1 }]);
                }
            }

            ew::INSTTYPESET => {
                let (s2, num_qw_params) = if params[3] == 0 {
                    if params[2] == 0 { ("InstTypeGetText", 1) } else { ("InstTypeSetText", 2) }
                } else if params[2] == 0 {
                    ("GetCurInstType", 0)
                } else {
                    ("SetCurInstType", 1)
                };
                self.sc(s2);
                self.add_params(&params[..num_qw_params]);
                if params[2] == 0 {
                    self.add_param_var(params[1]);
                }
            }

            ew::GETOSINFO => {
                if self.is_nsis3_or_higher() {
                    if params[3] == 0 {
                        self.sc("GetKnownFolderPath");
                        self.add_param_var(params[1]);
                        self.add_param(params[2]);
                    } else if params[3] == 1 {
                        self.sc("ReadMemory");
                        self.add_param_var(params[1]);
                        self.add_param(params[2]);
                        self.add_param(params[4]);
                    } else {
                        self.sc("GetOsInfo");
                    }
                    return Ok(());
                }
                self.sc("GetLabelAddr");
            }

            ew::LOCKWINDOW => self.sc(if params[0] == 0 { " on" } else { " off" }),

            ew::FINDPROC => {
                self.add_param_var(params[0]);
                self.add_param(params[1]);
            }

            _ => {
                *num_skip_params = 0;
            }
        }
        Ok(())
    }

    /// EW_CALL case.
    fn script_call(&mut self, st: &mut ScriptState, bh: &BlockHeader, kkk: u32, p: usize, params: &[u32; K_NUM_COMMAND_PARAMS]) {
        if kkk + 1 < bh.num && self.get_cmd(self.d32(p + K_CMD_SIZE)) == ew::EXTRACTFILE {
            let par1 = self.cmd_param(p + K_CMD_SIZE, 1);
            let mut plugin_par = 0u32;
            if self.get_var_index_finished(par1, b'\\', &mut plugin_par) == K_VAR_PLUGINSDIR as i32 {
                plugin_par += par1;
                let command_id2 = self.get_cmd(self.d32(p + K_CMD_SIZE * 2));
                if command_id2 == ew::SETFLAG || command_id2 == ew::UPDATETEXT {
                    let mut i = kkk + 3;
                    while i < bh.num {
                        let p_cmd = p + K_CMD_SIZE * (i - kkk) as usize;
                        let command_id3 = self.get_cmd(self.d32(p_cmd));
                        if command_id3 != ew::PUSHPOP || self.cmd_param(p_cmd, 1) != 0 || self.cmd_param(p_cmd, 2) != 0 {
                            break;
                        }
                        i += 1;
                    }
                    if i < bh.num {
                        let p_cmd = p + K_CMD_SIZE * (i - kkk) as usize;
                        if self.get_cmd(self.d32(p_cmd)) == ew::REGISTERDLL
                            && self.are_two_param_strings_equal(self.cmd_param(p_cmd, 0), self.cmd_param(p + K_CMD_SIZE, 1))
                            && self.cmd_param(p_cmd, 2) == 0
                        {
                            let mut s2 = Vec::new();
                            self.read_string2(&mut s2, plugin_par);
                            let n = s2.len();
                            if n >= 4 && s2[n - 4..].eq_ignore_ascii_case(b".dll") {
                                s2.truncate(n - 4);
                            }
                            s2.extend_from_slice(b"::");
                            let mut func = Vec::new();
                            self.read_string2(&mut func, self.cmd_param(p_cmd, 1));
                            s2.extend_from_slice(&func);
                            self.add_qu_str(&s2);

                            if self.cmd_param(p_cmd, 3) == 1 {
                                self.sc(" /NOUNLOAD");
                            }
                            let mut j = i - 1;
                            while j >= kkk + 3 {
                                let p_cmd2 = p + K_CMD_SIZE * (j - kkk) as usize;
                                self.add_param(self.cmd_param(p_cmd2, 0));
                                j -= 1;
                            }
                            self.new_line();
                            self.tab_c(true);
                            st.end_comment_index = i + 1;
                        }
                    }
                }
            }
        }
        {
            let next_cmd = p + K_CMD_SIZE;
            let command_id2 = self.get_cmd(self.d32(next_cmd));
            if command_id2 == ew::SETFLAG
                && self.cmd_param(next_cmd, 0) == K_EXEC_FLAGS_DETAILS_PRINT
                && self.cmd_param(next_cmd, 2) != 0
                && (params[0] as i32) > 0
                && st.labels.get(params[0] as usize - 1).copied().unwrap_or(0) & CMD_REF_INIT_PLUGIN_DIR != 0
            {
                self.sc("InitPluginsDir");
                self.add_lf();
                self.tab_c(true);
                st.end_comment_index = kkk + 2;
            }
        }

        self.sc("Call ");
        if (params[0] as i32) < 0 {
            self.add_var((-((params[0] as i32) + 1)) as u32);
        } else if params[0] == 0 {
            self.sc_c(b'0');
        } else {
            let val = params[0] - 1;
            if params[1] == 1 {
                self.sc_c(b':');
                self.add_label_name(val);
            } else {
                self.add_func_name(&st.labels, val);
            }
        }
    }

    /// EW_SETFLAG case.
    fn script_setflag(&mut self, params: &[u32; K_NUM_COMMAND_PARAMS]) {
        let mut temp = Vec::new();
        self.read_string2(&mut temp, params[1]);
        if params[0] == K_EXEC_FLAGS_ERRORS && params[2] == 0 {
            self.sc(if temp.len() == 1 && temp[0] == b'0' { "ClearErrors" } else { "SetErrors" });
            return;
        }
        self.sc("Set");
        self.add_exec_flags(params[0]);

        if params[2] != 0 {
            self.sc(" lastused");
            if (params[3] as i32) < 0 {
                self.sc(" ; (special)");
            }
            return;
        }
        if let Some(v) = string_to_u32(&temp) {
            let s2 = match params[0] {
                K_EXEC_FLAGS_AUTO_CLOSE | K_EXEC_FLAGS_REBOOT_FLAG => match v {
                    0 => Some("false"),
                    1 => Some("true"),
                    _ => None,
                },
                K_EXEC_FLAGS_SHELL_VAR_CONTEXT => match v {
                    0 => Some("current"),
                    1 => Some("all"),
                    _ => None,
                },
                K_EXEC_FLAGS_SILENT => match v {
                    0 => Some("normal"),
                    1 => Some("silent"),
                    _ => None,
                },
                K_EXEC_FLAGS_REG_VIEW => match v {
                    0 => Some("32"),
                    256 => Some("64"),
                    _ => None,
                },
                K_EXEC_FLAGS_DETAILS_PRINT => match v {
                    0 => Some("both"),
                    2 => Some("textonly"),
                    4 => Some("listonly"),
                    6 => Some("none"),
                    _ => None,
                },
                _ => None,
            };
            if let Some(s2) = s2 {
                self.space();
                self.sc(s2);
                return;
            }
        }
        self.space_qu_str(&temp);
    }

    /// EW_CREATESHORTCUT case.
    fn script_createshortcut(&mut self, params: &[u32; K_NUM_COMMAND_PARAMS]) {
        // IsNsis3d0b3_OrHigher() is defined as 0 in the original code.
        let v3_0b3 = false;
        let mut num_params = 6usize;
        while num_params > 2 {
            if params[num_params - 1] != 0 {
                break;
            }
            num_params -= 1;
        }

        let spec = params[4];
        let sw_shift = if v3_0b3 { 12 } else { 8 };
        let sw_mask = if v3_0b3 { 0x7000 } else { 0x7F };
        if spec & 0x8000 != 0 {
            self.sc(" /NoWorkingDir");
        }

        self.add_params(&params[..num_params.min(4)]);
        if num_params <= 4 {
            return;
        }

        let icon = spec & if v3_0b3 { 0xFFF } else { 0xFF };
        self.space();
        if icon != 0 {
            self.add_uint(icon);
        } else {
            self.add_quotes();
        }

        if (spec >> sw_shift) == 0 && num_params < 6 {
            return;
        }
        let mut sw = (spec >> sw_shift) & sw_mask;
        self.space();
        if sw == WIN_SW_SHOWMINNOACTIVE {
            sw = WIN_SW_SHOWMINIMIZED;
        }
        if sw == 0 {
            self.add_quotes();
        } else {
            self.add_show_window_cmd(sw);
        }

        let mod_key = spec >> 24;
        let key = (spec >> 16) & 0xFF;

        if mod_key == 0 && key == 0 {
            if num_params < 6 {
                return;
            }
            self.space();
            self.add_quotes();
        } else {
            self.space();
            if mod_key & 1 != 0 {
                self.sc("SHIFT|");
            }
            if mod_key & 2 != 0 {
                self.sc("CONTROL|");
            }
            if mod_key & 4 != 0 {
                self.sc("ALT|");
            }
            if mod_key & 8 != 0 {
                self.sc("EXT|");
            }
            const K_MY_VK_F1: u32 = 0x70;
            if (K_MY_VK_F1..=K_MY_VK_F1 + 23).contains(&key) {
                self.sc_c(b'F');
                self.add_uint(key - K_MY_VK_F1 + 1);
            } else if (b'A' as u32..=b'Z' as u32).contains(&key) || (b'0' as u32..=b'9' as u32).contains(&key) {
                self.sc_c(key as u8);
            } else {
                self.sc("Char_");
                self.add_uint(key);
            }
        }
        self.add_optional_param(params[5]);
    }

    /// EW_WRITEREG case.
    fn script_writereg(&mut self, params: &[u32; K_NUM_COMMAND_PARAMS]) {
        let mut s2 = match params[4] {
            1 => Some("Str"),
            2 => Some("ExpandStr"),
            3 => Some("Bin"),
            4 => Some("DWORD"),
            _ => {
                self.sc_c(b'?');
                self.add_uint(params[4]);
                None
            }
        };
        if params[4] == 1 && params[5] == 2 {
            s2 = Some("ExpandStr");
        }
        if params[4] == 3 && params[5] == 7 {
            s2 = Some("MultiStr");
        }
        if let Some(s2) = s2 {
            self.sc(s2);
        }
        self.add_reg_root(params[0]);
        self.add_params(&params[1..3]);
        if params[4] != 3 {
            self.add_param(params[3]);
            return;
        }
        // Binary data.
        self.space();
        let offset = params[3];
        let ahs = self.after_header_size.min(self.after_header.len() as u32);
        let mut is_supported = false;
        if ahs >= 4 && self.bh_data.offset <= ahs - 4 && offset <= ahs - 4 - self.bh_data.offset {
            let p2 = (self.bh_data.offset + offset) as usize;
            let size = u32::from_le_bytes([
                self.after_header[p2],
                self.after_header[p2 + 1],
                self.after_header[p2 + 2],
                self.after_header[p2 + 3],
            ]);
            if size <= ahs - 4 - self.bh_data.offset - offset {
                let mut hex = Vec::with_capacity(size as usize * 2);
                for &b in &self.after_header[p2 + 4..p2 + 4 + size as usize] {
                    for t in [b >> 4, b & 15] {
                        hex.push(if t < 10 { b'0' + t } else { b'A' + (t - 10) });
                    }
                }
                self.sc_b(&hex);
                is_supported = true;
            }
        }
        if !is_supported {
            self.sc("data[");
            self.add_uint(offset);
            self.sc(" ... ]");
            self.sc("  ; !!! Unsupported");
        }
    }
}
