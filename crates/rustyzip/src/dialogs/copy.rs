//! Copy / Move dialog. Port of 7z2606-src/CPP/7zip/UI/FileManager/CopyDialog.rc /
//! CopyDialog.cpp (title "Copy" / "Move", "Copy to:" label, path combo with history, "...",
//! info text listing the source). Also used for "Combine files" ("Combine to:").

use egui::{Context, Id};

use super::{BXS_DOTS, BYS, DlgWin, M, client, ok_cancel, show};
use crate::widgets::{button, combo_edit, dlu, label, label_raw};

pub struct CopyDialog {
    pub win: DlgWin,
    pub static_text: String,
    pub value: String,
    pub history: Vec<String>,
    pub info: String,
    focus_done: bool,
}

impl CopyDialog {
    pub fn new(title: &str, static_text: &str, value: &str, history: Vec<String>, info: &str) -> CopyDialog {
        let (xs, ys) = client(320.0, 144.0);
        CopyDialog {
            win: DlgWin::new("copy", title, xs, ys).resizable(egui::vec2(300.0, 200.0)),
            static_text: static_text.to_string(),
            value: value.to_string(),
            history,
            info: info.to_string(),
            focus_done: false,
        }
    }

    /// Some(Some(path)) = OK.
    pub fn show(&mut self, ctx: &Context, enabled: bool) -> Option<Option<String>> {
        let mut win = self.win.clone();
        let mut browse = false;
        let me = &mut *self;
        let r = show(ctx, &mut win, enabled, None, |ui, full| {
            let o = full.min;
            let xc = full.width() / crate::theme::DLU_X - 2.0 * M;
            let xs = xc + 2.0 * M;
            let ys = full.height() / crate::theme::DLU_Y;
            label(ui, dlu(o, M, M, xc, 8.0), &me.static_text, egui::Align::Min, true);
            let hist = me.history.clone();
            combo_edit(ui, dlu(o, M, 20.0, xc - BXS_DOTS - M, 14.0), Id::new("copy_path"), &mut me.value, &hist, true);
            if !me.focus_done {
                ui.ctx().memory_mut(|m| m.request_focus(Id::new("copy_path")));
                me.focus_done = true;
            }
            if button(ui, dlu(o, xs - M - BXS_DOTS, 18.0, BXS_DOTS, BYS), "...", true, false).clicked() {
                browse = true;
            }
            let by = ys - M - BYS;
            label_raw(ui, dlu(o, M, 40.0, xc, by - 40.0 - 1.0), &me.info, egui::Align::Min);
            match ok_cancel(ui, full, true) {
                Some(true) => Some(Some(me.value.trim().to_string())),
                Some(false) => Some(None),
                None => None,
            }
        });
        self.win = win;
        if browse {
            if let Some(p) = rfd::FileDialog::new().set_directory(&self.value).pick_folder() {
                self.value = format!("{}/", p.to_string_lossy().trim_end_matches('/'));
            }
        }
        r
    }
}
