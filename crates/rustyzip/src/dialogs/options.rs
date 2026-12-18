//! Tools > Options property sheet. Port of 7z2606-src/CPP/7zip/UI/FileManager/OptionsDialog.cpp
//! (pages Folders, Editor, Settings, Language) with FoldersPage2.rc, EditPage2.rc,
//! SettingsPage2.rc and LangPage.rc. The Windows-only parts are left out: the System page
//! (file associations), the 7-Zip page (Explorer context menu), "Show system menu", "Use
//! large memory pages" and Help.

use egui::{Align2, Context, Id, Rect, Sense, Stroke, StrokeKind, pos2, vec2};

use super::{BXS, BXS_DOTS, BYS, DlgWin, M, show};
use crate::settings::FmOptions;
use crate::theme::*;
use crate::widgets::{button, checkbox, dlu, label, radio, text_edit};

const PAGE_XC: f32 = 300.0;
const PAGE_YC: f32 = 280.0;
const PAGES: [&str; 4] = ["Folders", "Editor", "Settings", "Language"];
/// Index of the Settings page in `PAGES`.
pub const PAGE_SETTINGS: usize = 2;

pub struct OptionsDialog {
    pub win: DlgWin,
    pub opts: FmOptions,
    page: usize,
    mem_set: bool,
    mem_text: String,
}

impl OptionsDialog {
    pub fn new(opts: FmOptions, page: usize) -> OptionsDialog {
        let xs = PAGE_XC + 2.0 * M + 8.0;
        let ys = PAGE_YC + 2.0 * M + 14.0 + BYS + 12.0;
        OptionsDialog {
            win: DlgWin::new("options", "Options", xs, ys),
            mem_set: opts.mem_limit_gb.is_some(),
            mem_text: opts.mem_limit_gb.unwrap_or(4).to_string(),
            opts,
            page,
        }
    }

    fn result(&self) -> FmOptions {
        let mut o = self.opts.clone();
        o.mem_limit_gb = if self.mem_set { self.mem_text.trim().parse::<u32>().ok().filter(|v| *v > 0) } else { None };
        o
    }

    /// Some(Some(options)) = OK (or Apply then close), Some(None) = Cancel.
    pub fn show(&mut self, ctx: &Context, enabled: bool) -> Option<Option<FmOptions>> {
        let mut win = self.win.clone();
        let me = &mut *self;
        let r = show(ctx, &mut win, enabled, None, |ui, full| {
            let o = full.min;
            // Tab strip
            let tab_y = o.y + 7.0;
            let mut x = o.x + 7.0;
            let tab_h = 21.0;
            let page_rect =
                Rect::from_min_max(pos2(o.x + 7.0, tab_y + tab_h - 1.0), pos2(full.max.x - 7.0, full.max.y - 7.0 - BYS * DLU_Y - 10.0));
            ui.painter().rect_filled(page_rect, 0.0, WINDOW);
            ui.painter().rect_stroke(page_rect, 0.0, Stroke::new(1.0, BORDER), StrokeKind::Inside);
            for (i, t) in PAGES.iter().enumerate() {
                let w = ui.painter().layout_no_wrap(t.to_string(), font(), TEXT).size().x + 14.0;
                let sel = me.page == i;
                let r = if sel {
                    Rect::from_min_size(pos2(x - 2.0, tab_y - 2.0), vec2(w + 4.0, tab_h + 2.0))
                } else {
                    Rect::from_min_size(pos2(x, tab_y), vec2(w, tab_h - 1.0))
                };
                let resp = ui.interact(r, Id::unique(("opt_tab", i)), Sense::click());
                let fill = if sel {
                    WINDOW
                } else if resp.hovered() {
                    HOT_BG
                } else {
                    CHROME
                };
                ui.painter().rect_filled(r, 0.0, fill);
                ui.painter().rect_stroke(r, 0.0, Stroke::new(1.0, BORDER), StrokeKind::Inside);
                if sel {
                    ui.painter().hline((r.min.x + 1.0)..=(r.max.x - 1.0), r.max.y, Stroke::new(2.0, WINDOW));
                }
                ui.painter().text(r.center(), Align2::CENTER_CENTER, t, font(), TEXT);
                if resp.clicked() {
                    me.page = i;
                }
                x += w;
            }
            // Page content (page origin = page_rect.min, in dialog units with m margin)
            let po = page_rect.min;
            let xc = PAGE_XC;
            let xs = xc + 2.0 * M;
            match me.page {
                0 => {
                    label(ui, dlu(po, M, M, xc, 8.0), "&Working folder", egui::Align::Min, true);
                    let mode = me.opts.work_dir_mode;
                    if radio(ui, dlu(po, M, 20.0, xc, 10.0), mode == 0, "&System temp folder", true) {
                        me.opts.work_dir_mode = 0;
                    }
                    if radio(ui, dlu(po, M, 34.0, xc, 10.0), mode == 1, "&Current", true) {
                        me.opts.work_dir_mode = 1;
                    }
                    if radio(ui, dlu(po, M, 48.0, xc, 10.0), mode == 2, "Specified:", true) {
                        me.opts.work_dir_mode = 2;
                    }
                    let spec = me.opts.work_dir_mode == 2;
                    text_edit(
                        ui,
                        dlu(po, M + M, 62.0, xc - M - M - BXS_DOTS, 14.0),
                        Id::unique("work_path"),
                        &mut me.opts.work_dir_path,
                        false,
                        spec,
                    );
                    if button(ui, dlu(po, xs - M - BXS_DOTS, 61.0, BXS_DOTS, BYS), "...", spec, false).clicked()
                        && let Some(p) = rfd::FileDialog::new().set_title("Specify a location for temporary archive files.").pick_folder()
                    {
                        me.opts.work_dir_path = p.to_string_lossy().into_owned();
                    }
                    checkbox(ui, dlu(po, M, 86.0, xc, 10.0), &mut me.opts.work_dir_removable_only, "Use for removable drives only", true);
                }
                1 => {
                    let rows: [(&str, f32, u8); 3] = [("&View:", M, 0), ("&Editor:", M + 32.0, 1), ("&Diff:", M + 64.0, 2)];
                    for (t, y, k) in rows {
                        label(ui, dlu(po, M, y, xc, 8.0), t, egui::Align::Min, true);
                        let v = match k {
                            0 => &mut me.opts.viewer,
                            1 => &mut me.opts.editor,
                            _ => &mut me.opts.diff,
                        };
                        text_edit(ui, dlu(po, M, y + 12.0, xc - M - BXS_DOTS, 14.0), Id::unique(("edit_prog", k)), v, false, true);
                        if button(ui, dlu(po, xs - M - BXS_DOTS, y + 11.0, BXS_DOTS, BYS), "...", true, false).clicked()
                            && let Some(p) = rfd::FileDialog::new().set_directory("/Applications").pick_file()
                        {
                            *v = p.to_string_lossy().into_owned();
                        }
                    }
                }
                2 => {
                    let o2 = &mut me.opts;
                    checkbox(ui, dlu(po, M, 8.0, xc, 10.0), &mut o2.show_dots, "Show \"..\" item", true);
                    checkbox(ui, dlu(po, M, 22.0, xc, 10.0), &mut o2.show_real_file_icons, "Show real file &icons", true);
                    checkbox(ui, dlu(po, M, 36.0, xc, 10.0), &mut o2.full_row, "&Full row select", true);
                    checkbox(ui, dlu(po, M, 50.0, xc, 10.0), &mut o2.show_grid, "Show &grid lines", true);
                    checkbox(ui, dlu(po, M, 64.0, xc, 10.0), &mut o2.single_click, "&Single-click to open an item", true);
                    checkbox(ui, dlu(po, M, 78.0, xc, 10.0), &mut o2.alternative_selection, "&Alternative selection mode", true);
                    label(
                        ui,
                        dlu(po, M, 100.0, xc, 8.0),
                        "Maximum amount of RAM memory usage allowed to unpack archives:",
                        egui::Align::Min,
                        true,
                    );
                    checkbox(ui, dlu(po, M + 10.0, 113.0, 18.0, 10.0), &mut me.mem_set, ":", true);
                    text_edit(ui, dlu(po, M + 30.0, 112.0, 50.0, 14.0), Id::unique("mem_gb"), &mut me.mem_text, false, me.mem_set);
                    label(ui, dlu(po, M + 30.0 + 50.0 + 8.0, 114.0, 40.0, 8.0), "GB", egui::Align::Min, me.mem_set);
                }
                _ => {
                    label(ui, dlu(po, M, M, xc, 8.0), "Language:", egui::Align::Min, true);
                    let r = dlu(po, M, M + 12.0, 160.0, 14.0);
                    crate::widgets::combo(ui, r, Id::unique("lang"), &["English (English)".to_string()], Some(0), false);
                }
            }
            // Buttons: OK Cancel Apply (property sheet)
            let bw = BXS * DLU_X * 0.8;
            let bh = BYS * DLU_Y;
            let y = full.max.y - 7.0 - bh;
            let mut bx = full.max.x - 7.0 - 3.0 * bw - 2.0 * 6.0;
            let mut res = None;
            if button(ui, Rect::from_min_size(pos2(bx, y), vec2(bw, bh)), "OK", true, true).clicked() || super::enter_pressed(ui) {
                res = Some(Some(me.result()));
            }
            bx += bw + 6.0;
            if button(ui, Rect::from_min_size(pos2(bx, y), vec2(bw, bh)), "Cancel", true, false).clicked() || super::escape_pressed(ui) {
                res = Some(None);
            }
            bx += bw + 6.0;
            if button(ui, Rect::from_min_size(pos2(bx, y), vec2(bw, bh)), "&Apply", true, false).clicked() {
                APPLY.with(|a| a.set(true));
            }
            res
        });
        self.win = win;
        r
    }

    /// True once after the Apply button was pressed.
    pub fn take_apply(&self) -> Option<FmOptions> {
        if APPLY.with(|a| a.replace(false)) { Some(self.result()) } else { None }
    }
}

thread_local! {
    static APPLY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
