//! Diagnostic messages. Port of 7z2606-src/CPP/7zip/UI/FileManager/MessagesDialog.rc /
//! MessagesDialog.cpp (list with "#" and "Message" columns, Close button).

use egui::{Align2, Context, Stroke, pos2, vec2};

use super::{BXS, BYS, DlgWin, M, client, show};
use crate::theme::*;
use crate::widgets::{button, dlu};

pub struct MessagesDialog {
    pub win: DlgWin,
    pub messages: Vec<String>,
}

impl MessagesDialog {
    pub fn new(messages: Vec<String>) -> MessagesDialog {
        let (xs, ys) = client(440.0, 160.0);
        MessagesDialog { win: DlgWin::new("messages", "RustyZip: Diagnostic messages", xs, ys).resizable(egui::vec2(300.0, 150.0)), messages }
    }

    pub fn show(&mut self, ctx: &Context, enabled: bool) -> Option<()> {
        let mut win = self.win.clone();
        let msgs = &self.messages;
        let r = show(ctx, &mut win, enabled, (), |ui, full| {
            let o = full.min;
            let xc = full.width() / DLU_X - 2.0 * M;
            let ys = full.height() / DLU_Y;
            let list = dlu(o, M, M, xc, ys - BYS - 3.0 * M);
            super::white_box(ui, list);
            let hdr = egui::Rect::from_min_size(list.min + vec2(1.0, 1.0), vec2(list.width() - 2.0, 20.0));
            ui.painter().hline(hdr.x_range(), hdr.max.y, Stroke::new(1.0, HEADER_SEP));
            ui.painter().text(pos2(hdr.min.x + 6.0, hdr.center().y), Align2::LEFT_CENTER, "#", font(), TEXT);
            ui.painter().vline(hdr.min.x + 30.0, hdr.y_range(), Stroke::new(1.0, HEADER_SEP));
            ui.painter().text(pos2(hdr.min.x + 36.0, hdr.center().y), Align2::LEFT_CENTER, "Message", font(), TEXT);
            let body = egui::Rect::from_min_max(pos2(list.min.x + 1.0, hdr.max.y + 1.0), list.max - vec2(1.0, 1.0));
            ui.scope_builder(egui::UiBuilder::new().max_rect(body), |ui| {
                egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
                    for (i, m) in msgs.iter().enumerate() {
                        for (k, line) in m.lines().enumerate() {
                            let (r, _) = ui.allocate_exact_size(vec2(ui.available_width().max(600.0), 17.0), egui::Sense::hover());
                            if k == 0 {
                                ui.painter().text(pos2(r.min.x + 5.0, r.center().y), Align2::LEFT_CENTER, (i + 1).to_string(), font(), TEXT);
                            }
                            ui.painter().text(pos2(r.min.x + 35.0, r.center().y), Align2::LEFT_CENTER, line, font(), TEXT);
                        }
                    }
                });
            });
            let xs = xc + 2.0 * M;
            if button(ui, dlu(o, xs - M - BXS, ys - M - BYS, BXS, BYS), "&Close", true, true).clicked()
                || super::enter_pressed(ui)
                || super::escape_pressed(ui)
            {
                return Some(());
            }
            None
        });
        self.win = win;
        r
    }
}
