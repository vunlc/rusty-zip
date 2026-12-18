//! "Split File" dialog. Port of 7z2606-src/CPP/7zip/UI/FileManager/SplitDialog.rc /
//! SplitDialog.cpp (destination folder, volume size combo with the SplitUtils presets,
//! "Incorrect volume size" validation).

use egui::{Context, Id};

use super::{BXS_DOTS, BYS, DlgWin, M, MsgBox, client, ok_cancel, show};
use crate::compress_logic::{VOLUME_SIZES, parse_volume_sizes};
use crate::widgets::{button, combo_edit, dlu, label};

pub struct SplitDialog {
    pub win: DlgWin,
    pub path: String,
    pub history: Vec<String>,
    volume: String,
    msg: Option<MsgBox>,
}

impl SplitDialog {
    pub fn new(path: &str, history: Vec<String>) -> SplitDialog {
        let (xs, ys) = client(288.0, 96.0);
        SplitDialog {
            win: DlgWin::new("split", "Split File", xs, ys).resizable(egui::vec2(300.0, 170.0)),
            path: path.to_string(),
            history,
            volume: String::new(),
            msg: None,
        }
    }

    /// Some(Some((dest_dir, volume sizes))) = OK.
    pub fn show(&mut self, ctx: &Context, enabled: bool) -> Option<Option<(String, Vec<u64>)>> {
        if let Some(m) = &mut self.msg
            && m.show(ctx, enabled).is_some()
        {
            self.msg = None;
        }
        let nested = self.msg.is_some();
        let mut win = self.win.clone();
        let mut browse = false;
        let mut ok = false;
        let me = &mut *self;
        let r = show(ctx, &mut win, enabled && !nested, None, |ui, full| {
            let o = full.min;
            let xc = full.width() / crate::theme::DLU_X - 2.0 * M;
            let xs = xc + 2.0 * M;
            label(ui, dlu(o, M, M, xc, 8.0), "&Split to:", egui::Align::Min, true);
            let hist = me.history.clone();
            combo_edit(ui, dlu(o, M, 20.0, xc - BXS_DOTS - M, 14.0), Id::unique("split_path"), &mut me.path, &hist, true);
            if button(ui, dlu(o, xs - M - BXS_DOTS, 18.0, BXS_DOTS, BYS), "...", true, false).clicked() {
                browse = true;
            }
            label(ui, dlu(o, M, 44.0, xc, 8.0), "Split to &volumes,  bytes:", egui::Align::Min, true);
            let vols: Vec<String> = VOLUME_SIZES.iter().map(|s| s.to_string()).collect();
            combo_edit(ui, dlu(o, M, 56.0, 96.0, 14.0), Id::unique("split_vol"), &mut me.volume, &vols, true);
            match ok_cancel(ui, full, true) {
                Some(true) => {
                    ok = true;
                    None
                }
                Some(false) => Some(None),
                None => None,
            }
        });
        self.win = win;
        if browse && let Some(p) = rfd::FileDialog::new().set_directory(&self.path).pick_folder() {
            self.path = format!("{}/", p.to_string_lossy().trim_end_matches('/'));
        }
        if ok {
            match parse_volume_sizes(&self.volume) {
                Some(v) if !v.is_empty() && v.iter().all(|&x| x > 0) => {
                    return Some(Some((self.path.trim().to_string(), v)));
                }
                _ => self.msg = Some(MsgBox::error("Split File", "Incorrect volume size")),
            }
        }
        r
    }
}
