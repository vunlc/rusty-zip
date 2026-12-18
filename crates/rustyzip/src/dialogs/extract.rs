//! "Extract" dialog. Port of 7z2606-src/CPP/7zip/UI/GUI/ExtractDialog.rc / ExtractDialog.cpp
//! (destination path + history + "...", split destination name edit, path mode, eliminate
//! duplication of root folder, overwrite mode, password, restore file security).

use std::path::PathBuf;

use egui::{Context, Id};

use super::{BXS, BXS_DOTS, BYS, DlgWin, M, client, enter_pressed, escape_pressed, show};
use crate::ops::{ExtractPathMode, ExtractRequest, OverwriteMode};
use crate::settings::ExtractInfo;
use crate::widgets::{button, checkbox, combo, combo_edit, dlu, group_box, label, text_edit};

const XC: f32 = 336.0;
const YC: f32 = 168.0;
const G1XS: f32 = 160.0;
const G_SPACE: f32 = 20.0;
const G2X: f32 = M + G1XS + G_SPACE;
const G2X2: f32 = G2X + M;
const G2XS: f32 = XC - G1XS - G_SPACE;
const G2XS2: f32 = G2XS - M - M;

pub const PATH_MODES: [&str; 3] = ["Full pathnames", "No pathnames", "Absolute pathnames"];
pub const OVERWRITE_MODES: [&str; 5] =
    ["Ask before overwrite", "Overwrite without prompt", "Skip existing files", "Auto rename", "Auto rename existing files"];

pub struct ExtractDialog {
    pub win: DlgWin,
    pub archives: Vec<PathBuf>,
    path: String,
    history: Vec<String>,
    split_dest: bool,
    path_name: String,
    path_mode: usize,
    elim_dup: bool,
    overwrite: usize,
    password: String,
    show_password: bool,
    nt_security: bool,
}

fn path_mode_index(m: ExtractPathMode) -> usize {
    match m {
        ExtractPathMode::Full => 0,
        ExtractPathMode::No => 1,
        ExtractPathMode::Absolute => 2,
    }
}

fn overwrite_index(m: OverwriteMode) -> usize {
    match m {
        OverwriteMode::Ask => 0,
        OverwriteMode::Overwrite => 1,
        OverwriteMode::Skip => 2,
        OverwriteMode::RenameNew => 3,
        OverwriteMode::RenameExisting => 4,
    }
}

impl ExtractDialog {
    /// `dir_path`: proposed output folder ("dir/name/" or "dir/*/").
    pub fn new(archives: Vec<PathBuf>, dir_path: &str, info: &ExtractInfo) -> ExtractDialog {
        let (xs, ys) = client(XC, YC);
        // SplitPathToParts_Smart: the last component goes to the name edit.
        let (mut prefix, mut name) = (dir_path.to_string(), String::new());
        if info.split_dest {
            let t = dir_path.trim_end_matches('/');
            if let Some(p) = t.rfind('/') {
                prefix = t[..p + 1].to_string();
                name = t[p + 1..].to_string();
            }
        }
        ExtractDialog {
            win: DlgWin::new("extract", "Extract", xs, ys),
            archives,
            path: prefix,
            history: info.paths.clone(),
            split_dest: info.split_dest,
            path_name: name,
            path_mode: path_mode_index(info.path_mode),
            elim_dup: info.elim_dup,
            overwrite: overwrite_index(info.overwrite),
            password: String::new(),
            show_password: info.show_password,
            nt_security: info.nt_security,
        }
    }

    pub fn save_info(&self, info: &mut ExtractInfo, req: &ExtractRequest) {
        crate::settings::push_history(&mut info.paths, &self.path, 20);
        info.path_mode = req.path_mode;
        info.overwrite = req.overwrite;
        info.split_dest = self.split_dest;
        info.elim_dup = self.elim_dup;
        info.nt_security = self.nt_security;
        info.show_password = self.show_password;
    }

    fn on_ok(&self) -> ExtractRequest {
        let mut s = self.path.trim().to_string();
        if let Some(rest) = s.strip_prefix("~/") {
            s = format!("{}/{}", dirs::home_dir().unwrap_or_default().to_string_lossy(), rest);
        }
        if !s.ends_with('/') && !s.is_empty() {
            s.push('/');
        }
        if self.split_dest {
            s.push_str(self.path_name.trim());
            if !s.ends_with('/') {
                s.push('/');
            }
        }
        ExtractRequest {
            archives: self.archives.clone(),
            indices: None,
            output_dir: PathBuf::from(s),
            path_mode: match self.path_mode {
                1 => ExtractPathMode::No,
                2 => ExtractPathMode::Absolute,
                _ => ExtractPathMode::Full,
            },
            overwrite: match self.overwrite {
                1 => OverwriteMode::Overwrite,
                2 => OverwriteMode::Skip,
                3 => OverwriteMode::RenameNew,
                4 => OverwriteMode::RenameExisting,
                _ => OverwriteMode::Ask,
            },
            password: if self.password.is_empty() { None } else { Some(self.password.clone()) },
            elim_dup: self.elim_dup,
            nt_security: self.nt_security,
            keep_broken: false,
            test_mode: false,
        }
    }

    pub fn show(&mut self, ctx: &Context, enabled: bool) -> Option<Option<ExtractRequest>> {
        let (xs, ys) = client(XC, YC);
        let mut win = self.win.clone();
        let mut browse = false;
        let me = &mut *self;
        let r = show(ctx, &mut win, enabled, None, |ui, full| {
            let o = full.min;
            label(ui, dlu(o, M, M, XC, 8.0), "E&xtract to:", egui::Align::Min, true);
            let hist = me.history.clone();
            combo_edit(ui, dlu(o, M, M + 12.0, XC - BXS_DOTS - 12.0, 14.0), Id::unique("ex_path"), &mut me.path, &hist, true);
            if button(ui, dlu(o, xs - M - BXS_DOTS, M + 12.0 - 2.0, BXS_DOTS, BYS), "...", true, false).clicked() {
                browse = true;
            }
            checkbox(ui, dlu(o, M, M + 34.0, 12.0, 10.0), &mut me.split_dest, "", true);
            if me.split_dest {
                text_edit(ui, dlu(o, M + 14.0, M + 32.0, G1XS - 14.0, 14.0), Id::unique("ex_name"), &mut me.path_name, false, true);
            }
            label(ui, dlu(o, M, M + 52.0, G1XS, 8.0), "Path mode:", egui::Align::Min, true);
            let pm: Vec<String> = PATH_MODES.iter().map(|s| s.to_string()).collect();
            if let Some(i) = combo(ui, dlu(o, M, M + 64.0, G1XS, 14.0), Id::unique("ex_pm"), &pm, Some(me.path_mode), true) {
                me.path_mode = i;
            }
            checkbox(ui, dlu(o, M, M + 84.0, G1XS, 10.0), &mut me.elim_dup, "Eliminate duplication of root folder", true);
            label(ui, dlu(o, M, M + 104.0, G1XS, 8.0), "Overwrite mode:", egui::Align::Min, true);
            let om: Vec<String> = OVERWRITE_MODES.iter().map(|s| s.to_string()).collect();
            if let Some(i) = combo(ui, dlu(o, M, M + 116.0, G1XS, 14.0), Id::unique("ex_om"), &om, Some(me.overwrite), true) {
                me.overwrite = i;
            }
            group_box(ui, dlu(o, G2X, M + 36.0, G2XS, 56.0), "Password", true);
            text_edit(ui, dlu(o, G2X2, M + 50.0, G2XS2, 14.0), Id::unique("ex_pw"), &mut me.password, !me.show_password, true);
            checkbox(ui, dlu(o, G2X2, M + 72.0, G2XS2, 10.0), &mut me.show_password, "Show Password", true);
            checkbox(ui, dlu(o, G2X, M + 104.0, G2XS, 10.0), &mut me.nt_security, "Restore file security", false);
            let bx1 = xs - M - BXS;
            let bx2 = bx1 - M - BXS;
            let bx3 = bx2 - M - BXS;
            let by = ys - M - BYS;
            if button(ui, dlu(o, bx3, by, BXS, BYS), "OK", true, true).clicked() || enter_pressed(ui) {
                return Some(Some(me.on_ok()));
            }
            if button(ui, dlu(o, bx2, by, BXS, BYS), "Cancel", true, false).clicked() || escape_pressed(ui) {
                return Some(None);
            }
            button(ui, dlu(o, bx1, by, BXS, BYS), "Help", false, false);
            None
        });
        self.win = win;
        if browse
            && let Some(p) =
                rfd::FileDialog::new().set_title("Specify a location for extracted files.").set_directory(&self.path).pick_folder()
        {
            self.path = format!("{}/", p.to_string_lossy().trim_end_matches('/'));
        }
        r
    }
}
