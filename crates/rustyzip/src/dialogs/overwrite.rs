//! Port of 7z2606-src/CPP/7zip/UI/FileManager/OverwriteDialog.rc / OverwriteDialog.cpp
//! ("Confirm File Replace": existing / new file info with size and modification time;
//! Yes, Yes to All, Auto Rename, No, No to All, Cancel).

use egui::{Context, Rect, pos2, vec2};

use super::{BXS, BYS, DlgWin, M, client, escape_pressed, show};
use crate::format;
use crate::icons::{self, ShellIcon};
use crate::ops::{OverwriteAnswer, OverwriteFileInfo};
use crate::widgets::{button, dlu, label, label_raw};

pub struct OverwriteDialog {
    pub win: DlgWin,
    pub existing: OverwriteFileInfo,
    pub new: OverwriteFileInfo,
    /// ShowExtraButtons: "Yes to All", "No to All" and "Auto Rename" (hidden for VerCtrl).
    pub show_extra_buttons: bool,
    /// DefaultButton_is_NO: Enter answers "No".
    pub default_button_is_no: bool,
}

/// SetFileInfoControl text: "path\nN bytes : X KiB\nModified: date".
pub fn file_info_text(info: &OverwriteFileInfo) -> String {
    let mut s = String::new();
    let path = &info.path;
    // 7-Zip shows the directory and the name on separate lines when the path is long.
    let (dir, name) = match path.rfind('/') {
        Some(p) => (&path[..p + 1], &path[p + 1..]),
        None => ("", path.as_str()),
    };
    if !dir.is_empty() {
        s.push_str(&format::reduce_string(dir, 80));
        s.push('\n');
    }
    s.push_str(&format::reduce_string(name, 80));
    if let Some(size) = info.size {
        s.push('\n');
        s.push_str(&format::overwrite_size_string(size));
    }
    if let Some(t) = &info.mtime {
        s.push('\n');
        s.push_str("Modified: ");
        s.push_str(&format::time_to_string(t, format::TS_LEVEL_SEC));
    }
    s
}

impl OverwriteDialog {
    pub fn new(existing: OverwriteFileInfo, new: OverwriteFileInfo) -> OverwriteDialog {
        let (xs, ys) = client(340.0, 200.0);
        OverwriteDialog {
            win: DlgWin::new("overwrite", "Confirm File Replace", xs, ys),
            existing,
            new,
            show_extra_buttons: true,
            default_button_is_no: false,
        }
    }

    pub fn show(&mut self, ctx: &Context, enabled: bool) -> Option<OverwriteAnswer> {
        let Self { win, existing, new, show_extra_buttons, default_button_is_no } = self;
        let (extra, no_default) = (*show_extra_buttons, *default_button_is_no);
        let (xs, ys) = client(340.0, 200.0);
        show(ctx, win, enabled, OverwriteAnswer::Cancel, |ui, full| {
            let o = full.min;
            let icon_size = 24.0;
            let x = M + icon_size + M;
            let fx = 340.0 - icon_size - M;
            label(ui, dlu(o, M, 7.0, 340.0, 8.0), "Destination folder already contains processed file.", egui::Align::Min, true);
            label(ui, dlu(o, M, 28.0, 340.0, 8.0), "Would you like to replace the existing file", egui::Align::Min, true);
            let icon_rect = |y: f32| {
                let r = dlu(o, M, y, icon_size, icon_size);
                Rect::from_min_size(r.min, vec2(32.0, 32.0))
            };
            icons::paint_shell_icon(ui.painter(), icon_rect(44.0), ShellIcon::File);
            label_raw(ui, dlu(o, x, 44.0, fx, 50.0), &file_info_text(existing), egui::Align::Min);
            label(ui, dlu(o, M, 98.0, 340.0, 8.0), "with this one?", egui::Align::Min, true);
            icons::paint_shell_icon(ui.painter(), icon_rect(114.0), ShellIcon::File);
            label_raw(ui, dlu(o, x, 114.0, fx, 50.0), &file_info_text(new), egui::Align::Min);
            let big = 104.0;
            let bx1 = xs - M - big;
            let bx2 = bx1 - M - BXS;
            let bx3 = bx2 - M - BXS;
            let by1 = ys - M - BYS;
            let by2 = by1 - M - BYS;
            let mut res = None;
            if button(ui, dlu(o, bx3, by2, BXS, BYS), "&Yes", true, !no_default).clicked() {
                res = Some(OverwriteAnswer::Yes);
            }
            if extra && button(ui, dlu(o, bx2, by2, BXS, BYS), "Yes to &All", true, false).clicked() {
                res = Some(OverwriteAnswer::YesToAll);
            }
            if extra && button(ui, dlu(o, bx1, by2, big, BYS), "A&uto Rename", true, false).clicked() {
                res = Some(OverwriteAnswer::AutoRename);
            }
            if button(ui, dlu(o, bx3, by1, BXS, BYS), "&No", true, no_default).clicked() {
                res = Some(OverwriteAnswer::No);
            }
            if extra && button(ui, dlu(o, bx2, by1, BXS, BYS), "No to A&ll", true, false).clicked() {
                res = Some(OverwriteAnswer::NoToAll);
            }
            if button(ui, dlu(o, xs - M - BXS, by1, BXS, BYS), "&Cancel", true, false).clicked() {
                res = Some(OverwriteAnswer::Cancel);
            }
            if escape_pressed(ui) {
                res = Some(OverwriteAnswer::Cancel);
            }
            if super::enter_pressed(ui) {
                res = Some(if no_default { OverwriteAnswer::No } else { OverwriteAnswer::Yes });
            }
            let _ = pos2(0.0, 0.0);
            res
        })
    }
}
