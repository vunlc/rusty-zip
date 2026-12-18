//! Single-value input dialog. Port of 7z2606-src/CPP/7zip/UI/FileManager/ComboDialog.rc /
//! ComboDialog.cpp (used for Create Folder, Create File, Comment, Select / Deselect mask)
//! and of the multi-line comment editor.

use egui::{Context, Id};

use super::{DlgWin, M, client, show};
use crate::widgets::{combo_edit, dlu, label};

pub struct ComboDialog {
    pub win: DlgWin,
    pub static_text: String,
    pub value: String,
    pub history: Vec<String>,
    pub multiline: bool,
    focus_done: bool,
}

impl ComboDialog {
    pub fn new(title: &str, static_text: &str, value: &str) -> ComboDialog {
        let (xs, ys) = client(240.0, 64.0);
        ComboDialog {
            win: DlgWin::new("combo", title, xs, ys).resizable(egui::vec2(260.0, 120.0)),
            static_text: static_text.to_string(),
            value: value.to_string(),
            history: Vec::new(),
            multiline: false,
            focus_done: false,
        }
    }

    /// Comment editor (CommentDialog: multi-line edit).
    pub fn comment(title: &str, value: &str) -> ComboDialog {
        let mut d = ComboDialog::new(title, "&Comment:", value);
        let (xs, ys) = client(320.0, 160.0);
        d.win = DlgWin::new("comment", title, xs, ys).resizable(egui::vec2(300.0, 200.0));
        d.multiline = true;
        d
    }

    pub fn show(&mut self, ctx: &Context, enabled: bool) -> Option<Option<String>> {
        let mut win = self.win.clone();
        let me = &mut *self;
        let r = show(ctx, &mut win, enabled, None, |ui, full| {
            let o = full.min;
            let xc = full.width() / crate::theme::DLU_X - 2.0 * M;
            label(ui, dlu(o, M, M, xc, 8.0), &me.static_text, egui::Align::Min, true);
            let id = Id::new("combo_value");
            if me.multiline {
                let ys = full.height() / crate::theme::DLU_Y;
                let r = dlu(o, M, 20.0, xc, ys - 20.0 - 2.0 * M - super::BYS - 4.0);
                super::white_box(ui, r);
                ui.put(
                    r.shrink(2.0),
                    egui::TextEdit::multiline(&mut me.value).id(id).frame(egui::Frame::NONE).font(crate::theme::font()),
                );
            } else {
                let hist = me.history.clone();
                combo_edit(ui, dlu(o, M, 20.0, xc, 14.0), id, &mut me.value, &hist, true);
            }
            if !me.focus_done {
                ui.ctx().memory_mut(|m| m.request_focus(id));
                if let Some(mut st) = egui::TextEdit::load_state(ui.ctx(), id) {
                    let n = me.value.chars().count();
                    st.cursor.set_char_range(Some(egui::text::CCursorRange::two(egui::text::CCursor::new(0), egui::text::CCursor::new(n))));
                    st.store(ui.ctx(), id);
                    me.focus_done = true;
                }
            }
            match super::ok_cancel_ex(ui, full, true, !me.multiline) {
                Some(true) => Some(Some(me.value.clone())),
                Some(false) => Some(None),
                None => None,
            }
        });
        self.win = win;
        r
    }
}
