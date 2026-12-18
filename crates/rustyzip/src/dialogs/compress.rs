//! "Add to Archive" dialog. Port of 7z2606-src/CPP/7zip/UI/GUI/CompressDialog.rc /
//! CompressDialog.cpp (layout, OnOK validation, archive name handling on format change,
//! "..." browse) and CompressOptionsDialog.rc (COptionsDialog: NTFS / Time options).
//! The parameter logic itself lives in `compress_logic.rs`.

use std::path::{Path, PathBuf};

use egui::{Align2, Context, Id};

use super::{BXS, BXS_DOTS, BYS, DlgWin, M, MsgBox, client, enter_pressed, escape_pressed, show, value_text};
use crate::compress_logic::{self, ArcFormat, COMPRESS_PATH_MODES, CompressParams, SysInfo, UPDATE_MODES, VOLUME_SIZES};
use crate::ops::{CompressNtOptions, CompressPathMode, CompressRequest, EncryptionMethod, UpdateMode};
use crate::settings::CompressInfo;
use crate::widgets::{button, checkbox, checkbox_multiline, combo, combo_edit, dlu, group_box, label, text_edit};

const XC: f32 = 400.0;
const YC: f32 = 320.0;
const G_SIZE: f32 = 192.0;
const G_SPACE: f32 = 24.0;
const G1XS: f32 = 88.0;
const G0XS: f32 = G_SIZE - G1XS;
const G1X: f32 = M + G0XS;
const G3XS: f32 = 52.0;
const G2XS: f32 = G_SIZE - G3XS;
const G3X: f32 = M + G2XS;
const G4X: f32 = M + G_SIZE + G_SPACE;
const G4X2: f32 = G4X + M;
const G4XS: f32 = XC - G_SIZE - G_SPACE;
const G4XS2: f32 = G4XS - M - M;
const Y_OPT: f32 = 80.0;
const ARC_FOLDER_OFFS: f32 = 40.0;
const Y_PSW: f32 = Y_OPT + 64.0 + 8.0;

/// "Create SFX archive" is enabled only when the console SFX module (7zCon.sfx) is installed
/// next to the executable (RustyZip.app/Contents/MacOS/7zCon.sfx).
fn sfx_module_available() -> bool {
    crate::engine::sfx_module().is_some()
}

pub struct CompressDialog {
    pub win: DlgWin,
    pub sources: Vec<PathBuf>,
    pub base_dir: PathBuf,
    arc_dir: String,
    arc_name: String,
    history: Vec<String>,
    original_file_name: String,
    formats: Vec<String>,
    format_sel: usize,
    pub params: CompressParams,
    volumes: String,
    parameters: String,
    update_mode: usize,
    path_mode: usize,
    shared: bool,
    delete_after: bool,
    password1: String,
    password2: String,
    show_password: bool,
    encrypt_names: bool,
    nt: CompressNtOptions,
    options: Option<OptionsDialog>,
    msg: Option<MsgBox>,
}

fn update_mode_index(m: UpdateMode) -> usize {
    match m {
        UpdateMode::Add => 0,
        UpdateMode::Update => 1,
        UpdateMode::Fresh => 2,
        UpdateMode::Sync => 3,
    }
}

fn path_mode_index(m: CompressPathMode) -> usize {
    match m {
        CompressPathMode::Relative => 0,
        CompressPathMode::Full => 1,
        CompressPathMode::Absolute => 2,
    }
}

impl CompressDialog {
    pub fn new(
        sources: Vec<PathBuf>,
        base_dir: PathBuf,
        info: &CompressInfo,
        formats: Vec<String>,
        default_format: Option<&str>,
    ) -> CompressDialog {
        let (xs, ys) = client(XC, YC);
        let mut formats = formats;
        formats.sort_by_key(|a| a.to_lowercase());
        let wanted = default_format.unwrap_or(&info.arc_type).to_string();
        let format_sel =
            formats.iter().position(|f| f.eq_ignore_ascii_case(&wanted)).or_else(|| formats.iter().position(|f| f == "7z")).unwrap_or(0);
        let fmt = formats.get(format_sel).cloned().unwrap_or_else(|| "7z".into());
        let mut params = CompressParams::new(SysInfo::detect(), &fmt, info.formats.clone());
        // Level from the last session (m_RegistryInfo.Level) if the format has no own level.
        let _ = &mut params;
        let original_file_name = sources.first().and_then(|p| p.file_name()).map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        let name = compress_logic::create_archive_name(&sources);
        let arc_name = params.archive_name(&name, &original_file_name, true);
        let history: Vec<String> = info.arc_paths.clone();
        CompressDialog {
            win: DlgWin::new("compress", "Add to Archive", xs, ys),
            arc_dir: format!("{}/", base_dir.to_string_lossy().trim_end_matches('/')),
            sources,
            base_dir,
            arc_name,
            history,
            original_file_name,
            formats,
            format_sel,
            params,
            volumes: String::new(),
            parameters: String::new(),
            update_mode: update_mode_index(info.update_mode),
            path_mode: path_mode_index(info.path_mode),
            shared: info.compress_shared,
            delete_after: info.delete_after,
            password1: String::new(),
            password2: String::new(),
            show_password: info.show_password,
            encrypt_names: info.encrypt_headers,
            nt: info.nt.clone(),
            options: None,
            msg: None,
        }
    }

    fn final_archive_path(&self) -> PathBuf {
        let n = self.arc_name.trim();
        if n.starts_with('/') {
            PathBuf::from(n)
        } else if let Some(rest) = n.strip_prefix("~/") {
            dirs::home_dir().unwrap_or_default().join(rest)
        } else {
            Path::new(&self.arc_dir).join(n)
        }
    }

    fn change_format(&mut self, sel: usize) {
        if sel == self.format_sel {
            return;
        }
        let prev: ArcFormat = self.params.arc.clone();
        let prev_sfx = self.params.is_sfx();
        self.format_sel = sel;
        let name = self.formats[sel].clone();
        self.params.set_format(&name);
        self.arc_name = self.params.rename_for_format(&self.arc_name, &prev, prev_sfx, &self.original_file_name);
    }

    /// OnButtonSFX: SFX on -> the extension is replaced by kExeExt; off -> kExeExt is removed
    /// and the format's extension is added back (SetArchiveName2(false)).
    fn on_button_sfx(&mut self) {
        if self.params.is_sfx() {
            self.arc_name = compress_logic::sfx_file_name(&self.arc_name);
        } else {
            let name = compress_logic::strip_sfx_ext(&self.arc_name);
            let cur = self.params.arc.clone();
            self.arc_name = self.params.rename_for_format(&name, &cur, false, &self.original_file_name);
        }
    }

    /// A click on "Create SFX archive" (screenshot automation).
    pub fn click_sfx(&mut self, b: bool) {
        if sfx_module_available() && self.params.sfx_enabled() {
            self.params.on_sfx_changed(b);
            self.on_button_sfx();
        }
    }

    /// CheckSFXNameChange: a level / method change that disables SFX renames the archive.
    fn check_sfx_name_change(&mut self, prev_sfx: bool) {
        if prev_sfx != self.params.is_sfx() {
            let cur = self.params.arc.clone();
            self.arc_name = self.params.rename_for_format(&self.arc_name, &cur, prev_sfx, &self.original_file_name);
        }
    }

    /// OnOK: validation + request.
    fn on_ok(&mut self) -> Option<CompressRequest> {
        let p = &self.params;
        let is_zip = p.arc.name.eq_ignore_ascii_case("zip");
        let enc_spec = p.get_encryption_method_spec();
        if is_zip {
            if !self.password1.is_ascii() {
                self.msg = Some(MsgBox::error(
                    "RustyZip",
                    "Use only English letters, numbers and special characters (!, #, $, ...) for password.",
                ));
                return None;
            }
            if enc_spec.to_ascii_lowercase().starts_with("aes") && self.password1.len() > 99 {
                self.msg = Some(MsgBox::error("RustyZip", "Password is too long"));
                return None;
            }
        }
        if !self.show_password && self.password1 != self.password2 {
            self.msg = Some(MsgBox::error("RustyZip", "Passwords do not match"));
            return None;
        }
        let (mem, _) = p.memory_usage(p.get_num_threads2(), p.get_dict2());
        let limit = p.get_mem_use_bytes();
        if mem != u64::MAX && mem > limit {
            self.msg = Some(MsgBox::error(
                "RustyZip",
                &format!(
                    "The operation was blocked by RustyZip.\nThe operation can require big amount of RAM (memory):\n{} MB : Memory usage for Compressing\n{} MB : allowed memory usage limit",
                    mem.div_ceil(1 << 20),
                    limit >> 20
                ),
            ));
            return None;
        }
        let volumes = if self.volumes.trim().is_empty() {
            Vec::new()
        } else {
            match compress_logic::parse_volume_sizes(&self.volumes) {
                Some(v) if !v.is_empty() => v,
                _ => {
                    self.msg = Some(MsgBox::error("RustyZip", "Incorrect volume size"));
                    return None;
                }
            }
        };
        let name = self.arc_name.trim();
        if name.is_empty() || name.ends_with('/') {
            self.msg = Some(MsgBox::error("RustyZip", "Incorrect file name"));
            return None;
        }
        self.params.save_options_in_mem();
        let p = &self.params;
        let opt_i = |v: i64| if v < 0 { None } else { Some(v) };
        let method = p.get_method_spec();
        let encryption = match enc_spec.to_ascii_uppercase().as_str() {
            "" => EncryptionMethod::Default,
            s if s.starts_with("AES") => EncryptionMethod::Aes256,
            _ => EncryptionMethod::ZipCrypto,
        };
        let fi = p.static_format();
        Some(CompressRequest {
            sources: self.sources.clone(),
            base_dir: self.base_dir.clone(),
            archive_path: self.final_archive_path(),
            format: self.formats[self.format_sel].clone(),
            level: p.get_level2(),
            method: if method.is_empty() { None } else { Some(method) },
            dict_size: opt_i(p.get_dict_spec()).map(|v| v as u64),
            word_size: opt_i(p.get_order_spec()).map(|v| v as u32),
            solid_block_log: opt_i(p.get_block_size_spec()).map(|v| v as u32),
            threads: opt_i(p.get_num_threads_spec()).map(|v| v as u32),
            mem_use: {
                let s = p.get_mem_use_spec();
                if s.is_empty() { None } else { Some(s) }
            },
            volumes,
            parameters: self.parameters.trim().to_string(),
            update_mode: match self.update_mode {
                1 => UpdateMode::Update,
                2 => UpdateMode::Fresh,
                3 => UpdateMode::Sync,
                _ => UpdateMode::Add,
            },
            path_mode: match self.path_mode {
                1 => CompressPathMode::Full,
                2 => CompressPathMode::Absolute,
                _ => CompressPathMode::Relative,
            },
            create_sfx: sfx_module_available() && p.is_sfx(),
            compress_shared: self.shared,
            delete_after: self.delete_after,
            nt: self.nt.clone(),
            password: if fi.encrypt() { self.password1.clone() } else { String::new() },
            encryption,
            encrypt_names: fi.encrypt_file_names() && self.encrypt_names && !self.password1.is_empty(),
        })
    }

    /// Saves the dialog state into the registry info.
    pub fn save_info(&self, info: &mut CompressInfo, req: &CompressRequest) {
        info.arc_type = req.format.clone();
        crate::settings::push_history(&mut info.arc_paths, &req.archive_path.to_string_lossy(), 20);
        info.formats = self.params.formats.clone();
        info.level = req.level;
        info.show_password = self.show_password;
        info.encrypt_headers = self.encrypt_names;
        info.update_mode = req.update_mode;
        info.path_mode = req.path_mode;
        info.nt = self.nt.clone();
        info.compress_shared = self.shared;
        info.delete_after = self.delete_after;
    }

    /// Some(Some(req)) = OK, Some(None) = Cancel.
    pub fn show(&mut self, ctx: &Context, enabled: bool) -> Option<Option<CompressRequest>> {
        // nested message / options dialogs
        let mut nested_open = false;
        if let Some(m) = &mut self.msg {
            nested_open = true;
            if m.show(ctx, enabled).is_some() {
                self.msg = None;
            }
        }
        if let Some(o) = &mut self.options {
            nested_open = true;
            let arc = self.params.arc.clone();
            if let Some(r) = o.show(ctx, enabled, &arc) {
                if let Some(nt) = r {
                    self.nt = nt;
                }
                self.options = None;
            }
        }
        let (xs, ys) = client(XC, YC);
        let mut action: Option<Action> = None;
        let me = &mut *self;
        let mut win = me.win.clone();
        let out = show(ctx, &mut win, enabled && !nested_open, None, |ui, full| {
            let o = full.min;
            let p = &me.params;
            label(ui, dlu(o, M + ARC_FOLDER_OFFS, M, XC - ARC_FOLDER_OFFS, 8.0), &me.arc_dir.replace('&', "&&"), egui::Align::Min, true);
            label(ui, dlu(o, M, 12.0 + 8.0, ARC_FOLDER_OFFS, 8.0), "&Archive:", egui::Align::Min, true);
            let hist = me.history.clone();
            if let Some(i) = combo_edit(
                ui,
                dlu(o, M + ARC_FOLDER_OFFS, 18.0, XC - BXS_DOTS - 12.0 - ARC_FOLDER_OFFS, 14.0),
                Id::unique("arc_name"),
                &mut me.arc_name,
                &hist,
                true,
            ) {
                let _ = i;
            }
            if button(ui, dlu(o, xs - M - BXS_DOTS, 16.0, BXS_DOTS, BYS), "...", true, false).clicked() {
                action = Some(Action::Browse);
            }
            // left column
            label(ui, dlu(o, M, 41.0, G0XS, 8.0), "Archive &format:", egui::Align::Min, true);
            if let Some(i) = combo(ui, dlu(o, G1X, 39.0, G1XS, 14.0), Id::unique("fmt"), &me.formats, Some(me.format_sel), true) {
                action = Some(Action::Format(i));
            }
            let texts = |c: &compress_logic::Combo| c.items.iter().map(|x| x.0.clone()).collect::<Vec<_>>();
            label(ui, dlu(o, M, 62.0, G0XS, 8.0), "Compression &level:", egui::Align::Min, true);
            if let Some(i) = combo(ui, dlu(o, G1X, 60.0, G1XS, 14.0), Id::unique("lvl"), &texts(&p.level), p.level.sel, p.level.enabled()) {
                action = Some(Action::Level(i));
            }
            label(ui, dlu(o, M, 83.0, G0XS, 8.0), "Compression &method:", egui::Align::Min, true);
            if let Some(i) =
                combo(ui, dlu(o, G1X, 81.0, G1XS, 14.0), Id::unique("mth"), &texts(&p.method), p.method.sel, p.method.enabled())
            {
                action = Some(Action::Method(i));
            }
            label(ui, dlu(o, M, 104.0, G0XS, 8.0), "&Dictionary size:", egui::Align::Min, true);
            if let Some(i) = combo(
                ui,
                dlu(o, G1X, 102.0, G1XS, 14.0),
                Id::unique("dict"),
                &texts(&p.dictionary),
                p.dictionary.sel,
                p.dictionary.enabled(),
            ) {
                action = Some(Action::Dict(i));
            }
            label(ui, dlu(o, M, 125.0, G0XS, 8.0), if p.order_mode() { "&Model order:" } else { "&Word size:" }, egui::Align::Min, true);
            if let Some(i) =
                combo(ui, dlu(o, G1X, 123.0, G1XS, 14.0), Id::unique("order"), &texts(&p.order), p.order.sel, p.order.enabled())
            {
                action = Some(Action::Order(i));
            }
            label(ui, dlu(o, M, 146.0, G0XS, 8.0), "&Solid Block size:", egui::Align::Min, true);
            if let Some(i) =
                combo(ui, dlu(o, G1X, 144.0, G1XS, 14.0), Id::unique("solid"), &texts(&p.solid), p.solid.sel, p.solid.enabled())
            {
                action = Some(Action::Solid(i));
            }
            label(ui, dlu(o, M, 167.0, G0XS, 8.0), "Number of CPU &threads:", egui::Align::Min, true);
            if let Some(i) =
                combo(ui, dlu(o, G1X, 165.0, G1XS - 40.0, 14.0), Id::unique("thr"), &texts(&p.threads), p.threads.sel, p.threads.enabled())
            {
                action = Some(Action::Threads(i));
            }
            value_text(ui, dlu(o, G1X + G1XS - 40.0, 167.0, 40.0, 8.0), &p.hw_threads_text, Align2::RIGHT_CENTER);
            label(ui, dlu(o, M, 184.0, G2XS, 8.0), "Memory usage for Compressing:", egui::Align::Min, true);
            if let Some(i) =
                combo(ui, dlu(o, G3X, 188.0, G3XS, 14.0), Id::unique("mem"), &texts(&p.mem_use), p.mem_use.sel, p.mem_use.enabled())
            {
                action = Some(Action::MemUse(i));
            }
            let (comp_mem, de_mem) = p.memory_usage_texts();
            value_text(ui, dlu(o, M, 194.0, G2XS, 8.0), &comp_mem, Align2::LEFT_CENTER);
            label(ui, dlu(o, M, 208.0, G2XS, 8.0), "Memory usage for Decompressing:", egui::Align::Min, true);
            value_text(ui, dlu(o, G3X, 208.0, G3XS, 8.0), &de_mem, Align2::RIGHT_CENTER);
            label(ui, dlu(o, M, 225.0, G_SIZE, 8.0), "Split to &volumes, bytes:", egui::Align::Min, true);
            let vols: Vec<String> = VOLUME_SIZES.iter().map(|s| s.to_string()).collect();
            combo_edit(ui, dlu(o, M, 237.0, G_SIZE, 14.0), Id::unique("vol"), &mut me.volumes, &vols, true);
            label(ui, dlu(o, M, 256.0, G_SIZE, 8.0), "Parameters:", egui::Align::Min, true);
            text_edit(ui, dlu(o, M, 268.0, G_SIZE, 14.0), Id::unique("params"), &mut me.parameters, false, true);
            if button(ui, dlu(o, M, 292.0, BXS, BYS), "Options", true, false).clicked() {
                action = Some(Action::Options);
            }
            value_text(ui, dlu(o, M + BXS + M, 294.0, G_SIZE - BXS - M, 8.0), &p.options_string(&me.nt), Align2::LEFT_CENTER);

            // right column
            label(ui, dlu(o, G4X, 41.0, 80.0, 8.0), "&Update mode:", egui::Align::Min, true);
            let ums: Vec<String> = UPDATE_MODES.iter().map(|s| s.to_string()).collect();
            if let Some(i) = combo(ui, dlu(o, G4X + 84.0, 39.0, G4XS - 84.0, 14.0), Id::unique("upd"), &ums, Some(me.update_mode), true) {
                me.update_mode = i;
            }
            label(ui, dlu(o, G4X, 61.0, 80.0, 8.0), "Path mode:", egui::Align::Min, true);
            let pms: Vec<String> = COMPRESS_PATH_MODES.iter().map(|s| s.to_string()).collect();
            if let Some(i) = combo(ui, dlu(o, G4X + 84.0, 59.0, G4XS - 84.0, 14.0), Id::unique("pm"), &pms, Some(me.path_mode), true) {
                me.path_mode = i;
            }
            group_box(ui, dlu(o, G4X, Y_OPT, G4XS, 64.0), "Options", true);
            let mut sfx = p.is_sfx();
            if checkbox(
                ui,
                dlu(o, G4X2, Y_OPT + 14.0, G4XS2, 10.0),
                &mut sfx,
                "Create SF&X archive",
                sfx_module_available() && p.sfx_enabled(),
            )
            .changed()
            {
                action = Some(Action::Sfx(sfx));
            }
            checkbox(ui, dlu(o, G4X2, Y_OPT + 30.0, G4XS2, 10.0), &mut me.shared, "Compress shared files", true);
            checkbox(ui, dlu(o, G4X2, Y_OPT + 46.0, G4XS2, 10.0), &mut me.delete_after, "Delete files after compression", true);
            let fi = p.static_format();
            let enc = fi.encrypt();
            group_box(ui, dlu(o, G4X, Y_PSW, G4XS, 128.0), "Encryption", enc);
            label(ui, dlu(o, G4X2, Y_PSW + 14.0, G4XS2, 8.0), "Enter &password:", egui::Align::Min, enc);
            text_edit(ui, dlu(o, G4X2, Y_PSW + 26.0, G4XS2, 14.0), Id::unique("pw1"), &mut me.password1, !me.show_password, enc);
            if !me.show_password {
                label(ui, dlu(o, G4X2, Y_PSW + 46.0, G4XS2, 8.0), "Reenter password:", egui::Align::Min, enc);
                text_edit(ui, dlu(o, G4X2, Y_PSW + 58.0, G4XS2, 14.0), Id::unique("pw2"), &mut me.password2, true, enc);
            }
            checkbox(ui, dlu(o, G4X2, Y_PSW + 79.0, G4XS2, 10.0), &mut me.show_password, "Show Password", enc);
            label(ui, dlu(o, G4X2, Y_PSW + 95.0, 100.0, 8.0), "&Encryption method:", egui::Align::Min, enc);
            if let Some(i) = combo(
                ui,
                dlu(o, G4X2 + 100.0, Y_PSW + 93.0, G4XS2 - 100.0, 14.0),
                Id::unique("encm"),
                &texts(&p.encryption),
                p.encryption.sel,
                enc && p.encryption.enabled(),
            ) {
                action = Some(Action::Encryption(i));
            }
            checkbox(
                ui,
                dlu(o, G4X2, Y_PSW + 111.0, G4XS2, 10.0),
                &mut me.encrypt_names,
                "Encrypt file &names",
                enc && fi.encrypt_file_names(),
            );

            // buttons
            let bx1 = xs - M - BXS;
            let bx2 = bx1 - M - BXS;
            let bx3 = bx2 - M - BXS;
            let by = ys - M - BYS;
            if button(ui, dlu(o, bx3, by, BXS, BYS), "OK", true, true).clicked() || enter_pressed(ui) {
                action = Some(Action::Ok);
            }
            if button(ui, dlu(o, bx2, by, BXS, BYS), "Cancel", true, false).clicked() || escape_pressed(ui) {
                return Some(None);
            }
            button(ui, dlu(o, bx1, by, BXS, BYS), "Help", false, false);
            None
        });
        self.win = win;
        if let Some(a) = action {
            let prev_sfx = self.params.is_sfx();
            match a {
                Action::Format(i) => self.change_format(i),
                Action::Level(i) => {
                    self.params.on_level_changed(i);
                    self.check_sfx_name_change(prev_sfx);
                }
                Action::Method(i) => {
                    self.params.on_method_changed(i);
                    self.check_sfx_name_change(prev_sfx);
                }
                Action::Dict(i) => self.params.on_dictionary_changed(i),
                Action::Order(i) => self.params.order.sel = Some(i),
                Action::Solid(i) => self.params.solid.sel = Some(i),
                Action::Threads(i) => {
                    self.params.threads.sel = Some(i);
                }
                Action::MemUse(i) => self.params.on_mem_use_changed(i),
                Action::Encryption(i) => self.params.encryption.sel = Some(i),
                Action::Sfx(b) => {
                    self.params.on_sfx_changed(b);
                    self.on_button_sfx();
                }
                Action::Options => self.options = Some(OptionsDialog::new(self.nt.clone(), &self.params.arc)),
                Action::Browse => {
                    let dir = self.final_archive_path().parent().map(|p| p.to_path_buf()).unwrap_or_else(|| self.base_dir.clone());
                    let fname = self.final_archive_path().file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                    if let Some(p) = rfd::FileDialog::new().set_directory(dir).set_file_name(fname).save_file() {
                        self.arc_dir =
                            format!("{}/", p.parent().map(|d| d.to_string_lossy().into_owned()).unwrap_or_default().trim_end_matches('/'));
                        self.arc_name = p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                        if self.params.is_sfx() {
                            self.arc_name = compress_logic::sfx_file_name(&self.arc_name);
                        }
                    }
                }
                Action::Ok => {
                    if let Some(req) = self.on_ok() {
                        return Some(Some(req));
                    }
                }
            }
        }
        out
    }
}

enum Action {
    Format(usize),
    Level(usize),
    Method(usize),
    Dict(usize),
    Order(usize),
    Solid(usize),
    Threads(usize),
    MemUse(usize),
    Encryption(usize),
    Sfx(bool),
    Options,
    Browse,
    Ok,
}

// ---------------------------------------------------------------------------
// Options sub-dialog (COptionsDialog)
// ---------------------------------------------------------------------------

pub struct OptionsDialog {
    win: DlgWin,
    nt: CompressNtOptions,
    prec_set: bool,
    prec_sel: usize,
    m_set: bool,
    m_val: bool,
    c_set: bool,
    c_val: bool,
    a_set: bool,
    a_val: bool,
    z_set: bool,
    z_val: bool,
}

/// (precision flags, default precision) per format (Get_TimePrecFlags / Get_DefaultTimePrec).
fn time_precs(arc: &ArcFormat) -> (Vec<u32>, u32) {
    match arc.name.to_ascii_lowercase().as_str() {
        "7z" | "wim" => (vec![0], 0),
        "zip" => (vec![0, 1, 2], 0),
        "tar" => (vec![0, 1, 3], 1),
        "gzip" => (vec![1], 1),
        _ => (vec![], 0),
    }
}

fn prec_name(p: u32) -> String {
    match p {
        0 => "100 ns : Windows".into(),
        1 => "1 sec : Unix".into(),
        2 => "2 sec : DOS".into(),
        3 => "1 ns : Linux".into(),
        _ => p.to_string(),
    }
}

impl OptionsDialog {
    fn new(nt: CompressNtOptions, arc: &ArcFormat) -> OptionsDialog {
        let (xs, ys) = client(240.0, 232.0);
        let (precs, def) = time_precs(arc);
        let sel_prec = nt.time_prec.unwrap_or(def);
        OptionsDialog {
            win: DlgWin::new("compress_options", "Options", xs, ys),
            prec_set: nt.time_prec.is_some(),
            prec_sel: precs.iter().position(|&p| p == sel_prec).unwrap_or(0),
            m_set: nt.store_mtime.is_some(),
            m_val: nt.store_mtime.unwrap_or(true),
            c_set: nt.store_ctime.is_some(),
            c_val: nt.store_ctime.unwrap_or(false),
            a_set: nt.store_atime.is_some(),
            a_val: nt.store_atime.unwrap_or(false),
            z_set: nt.set_arc_mtime.is_some(),
            z_val: nt.set_arc_mtime.unwrap_or(false),
            nt,
        }
    }

    fn show(&mut self, ctx: &Context, enabled: bool, arc: &ArcFormat) -> Option<Option<CompressNtOptions>> {
        let (xs, ys) = client(240.0, 232.0);
        let (precs, _def) = time_precs(arc);
        let arc_name = arc.name.clone();
        let sym_ok = arc.sym_links;
        let hard_ok = arc.hard_links;
        let me = &mut *self;
        let mut win = me.win.clone();
        let r = show(ctx, &mut win, enabled, None, |ui, full| {
            let o = full.min;
            let nt_x = M + M;
            let nt_w = 240.0 - M - M;
            group_box(ui, dlu(o, M, M, 240.0, 72.0), "NTFS", true);
            checkbox(ui, dlu(o, nt_x, M + 12.0, nt_w, 10.0), &mut me.nt.store_symlinks, "Store symbolic links", sym_ok);
            checkbox(ui, dlu(o, nt_x, M + 26.0, nt_w, 10.0), &mut me.nt.store_hardlinks, "Store hard links", hard_ok);
            checkbox(ui, dlu(o, nt_x, M + 40.0, nt_w, 10.0), &mut me.nt.alt_streams, "Store alternate data streams", false);
            checkbox(ui, dlu(o, nt_x, M + 54.0, nt_w, 10.0), &mut me.nt.nt_security, "Store file security", false);
            let ty = M + 72.0 + 20.0;
            label(ui, dlu(o, M, ty - 14.0, 240.0, 8.0), &format!("Type: {arc_name}"), egui::Align::Min, true);
            group_box(ui, dlu(o, M, ty, 240.0, 112.0), "Time", true);
            let colon = 18.0;
            checkbox(ui, dlu(o, nt_x, ty + 14.0, colon, 10.0), &mut me.prec_set, ":", !precs.is_empty());
            label(ui, dlu(o, nt_x + colon, ty + 14.0, nt_w - 76.0 - colon, 8.0), "Timestamp precision:", egui::Align::Min, me.prec_set);
            let names: Vec<String> = precs.iter().map(|&p| prec_name(p)).collect();
            if let Some(i) = combo(
                ui,
                dlu(o, nt_x + nt_w - 76.0, ty + 12.0, 76.0, 14.0),
                Id::unique("prec"),
                &names,
                Some(me.prec_sel),
                me.prec_set && !names.is_empty(),
            ) {
                me.prec_sel = i;
            }
            checkbox(ui, dlu(o, nt_x, ty + 28.0, colon, 10.0), &mut me.m_set, ":", true);
            checkbox(ui, dlu(o, nt_x + colon, ty + 28.0, nt_w - colon, 10.0), &mut me.m_val, "Store modification time", me.m_set);
            checkbox(ui, dlu(o, nt_x, ty + 42.0, colon, 10.0), &mut me.c_set, ":", true);
            checkbox(ui, dlu(o, nt_x + colon, ty + 42.0, nt_w - colon, 10.0), &mut me.c_val, "Store creation time", me.c_set);
            checkbox(ui, dlu(o, nt_x, ty + 56.0, colon, 10.0), &mut me.a_set, ":", true);
            checkbox(ui, dlu(o, nt_x + colon, ty + 56.0, nt_w - colon, 10.0), &mut me.a_val, "Store last access time", me.a_set);
            checkbox(ui, dlu(o, nt_x, ty + 72.0, colon, 16.0), &mut me.z_set, ":", true);
            checkbox_multiline(
                ui,
                dlu(o, nt_x + colon, ty + 72.0, nt_w - colon, 16.0),
                &mut me.z_val,
                "Set archive time to latest file time",
                me.z_set,
            );
            checkbox_multiline(
                ui,
                dlu(o, nt_x, ty + 92.0, nt_w, 16.0),
                &mut me.nt.preserve_atime,
                "Do not change source files last access time",
                true,
            );
            let bx1 = xs - M - BXS;
            let bx2 = bx1 - M - BXS;
            let bx3 = bx2 - M - BXS;
            let by = ys - M - BYS;
            if button(ui, dlu(o, bx3, by, BXS, BYS), "OK", true, true).clicked() || enter_pressed(ui) {
                let mut nt = me.nt.clone();
                nt.time_prec = if me.prec_set { precs.get(me.prec_sel).copied() } else { None };
                nt.store_mtime = me.m_set.then_some(me.m_val);
                nt.store_ctime = me.c_set.then_some(me.c_val);
                nt.store_atime = me.a_set.then_some(me.a_val);
                nt.set_arc_mtime = me.z_set.then_some(me.z_val);
                return Some(Some(nt));
            }
            if button(ui, dlu(o, bx2, by, BXS, BYS), "Cancel", true, false).clicked() || escape_pressed(ui) {
                return Some(None);
            }
            button(ui, dlu(o, bx1, by, BXS, BYS), "Help", false, false);
            None
        });
        self.win = win;
        r
    }
}
