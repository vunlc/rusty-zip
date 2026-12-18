//! Name / value list dialog. Port of 7z2606-src/CPP/7zip/UI/FileManager/ListViewDialog.rc /
//! ListViewDialog.cpp (two-column report list without header, Ctrl+C copies, OK / Cancel).
//! Used for File > Properties (PanelMenu.cpp), the checksum results (HashGUI.cpp
//! ShowHashResults) and Folders History (one column; OK opens the selected folder).

use egui::{Align2, Context, Key, Rect, Sense, Stroke, pos2, vec2};

use super::{BYS, DlgWin, M, client, ok_cancel, show};
use crate::theme::*;
use crate::widgets::dlu;

pub struct ListViewDialog {
    pub win: DlgWin,
    pub rows: Vec<(String, String)>,
    /// Single column list (Folders History) where the selection is the result.
    pub select_mode: bool,
    pub selected: Option<usize>,
    pub name_width: f32,
}

impl ListViewDialog {
    pub fn new(title: &str, rows: Vec<(String, String)>) -> ListViewDialog {
        let (xs, ys) = client(480.0, 320.0);
        let mut d = ListViewDialog {
            win: DlgWin::new("listview", title, xs, ys).resizable(egui::vec2(300.0, 200.0)),
            rows,
            select_mode: false,
            selected: None,
            name_width: 160.0,
        };
        let mut w: f32 = 60.0;
        for (n, _) in &d.rows {
            w = w.max(n.chars().count() as f32 * 6.4 + 16.0);
        }
        d.name_width = w.min(300.0);
        d
    }

    pub fn history(title: &str, items: Vec<String>) -> ListViewDialog {
        let mut d = ListViewDialog::new(title, items.into_iter().map(|s| (s, String::new())).collect());
        d.select_mode = true;
        d.selected = if d.rows.is_empty() { None } else { Some(0) };
        d
    }

    /// Some(Some(selected index or 0)) = OK.
    pub fn show(&mut self, ctx: &Context, enabled: bool) -> Option<Option<usize>> {
        let mut win = self.win.clone();
        let me = &mut *self;
        let r = show(ctx, &mut win, enabled, None, |ui, full| {
            let o = full.min;
            let xc = full.width() / DLU_X - 2.0 * M;
            let ys = full.height() / DLU_Y;
            let list = dlu(o, M, M, xc, ys - BYS - 3.0 * M);
            super::white_box(ui, list);
            let mut activated = false;
            ui.scope_builder(egui::UiBuilder::new().max_rect(list.shrink(1.0)), |ui| {
                egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
                    ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
                    let w = ui.available_width();
                    for (i, (n, v)) in me.rows.iter().enumerate() {
                        let (r, resp) = ui.allocate_exact_size(vec2(w.max(me.name_width + 400.0), 18.0), Sense::click());
                        let sel = me.selected == Some(i);
                        if sel {
                            ui.painter().rect_filled(r, 0.0, SEL_BG);
                            ui.painter().rect_stroke(r, 0.0, Stroke::new(1.0, SEL_BORDER), egui::StrokeKind::Inside);
                        } else if resp.hovered() {
                            ui.painter().rect_filled(r, 0.0, HOT_BG);
                        }
                        ui.painter().text(pos2(r.min.x + 4.0, r.center().y), Align2::LEFT_CENTER, n, font(), TEXT);
                        if !me.select_mode {
                            ui.painter().text(pos2(r.min.x + me.name_width + 8.0, r.center().y), Align2::LEFT_CENTER, v, font(), TEXT);
                        }
                        if resp.clicked() {
                            me.selected = Some(i);
                        }
                        if resp.double_clicked() {
                            activated = true;
                        }
                    }
                });
            });
            let n = me.rows.len();
            ui.ctx().input(|i| {
                if n > 0 {
                    if i.key_pressed(Key::ArrowDown) {
                        me.selected = Some(me.selected.map(|s| (s + 1).min(n - 1)).unwrap_or(0));
                    }
                    if i.key_pressed(Key::ArrowUp) {
                        me.selected = Some(me.selected.map(|s| s.saturating_sub(1)).unwrap_or(0));
                    }
                }
            });
            // Ctrl+C / Cmd+C: copy "name: value" lines
            let copy = ui.ctx().input(|i| i.events.iter().any(|e| matches!(e, egui::Event::Copy)));
            if copy {
                let text: String = match me.selected {
                    Some(s) if me.select_mode => me.rows[s].0.clone(),
                    _ => me.rows.iter().map(|(n, v)| if v.is_empty() { format!("{n}\n") } else { format!("{n}: {v}\n") }).collect(),
                };
                ui.ctx().copy_text(text);
            }
            if activated {
                return Some(Some(me.selected.unwrap_or(0)));
            }
            let _ = Rect::NOTHING;
            match ok_cancel(ui, full, true) {
                Some(true) => Some(Some(me.selected.unwrap_or(0))),
                Some(false) => Some(None),
                None => None,
            }
        });
        self.win = win;
        r
    }
}
