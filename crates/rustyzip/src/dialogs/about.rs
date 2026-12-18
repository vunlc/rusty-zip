//! About dialog. Port of 7z2606-src/CPP/7zip/UI/FileManager/AboutDialog.rc / AboutDialog.cpp
//! (logo icon, version, date, copyright, info text, "www.7-zip.org" and OK buttons).

use egui::{Context, Rect, pos2, vec2};

use super::{BXS, BYS, DlgWin, M, client, show};
use crate::icons::Icons;
use crate::widgets::{button, dlu, label};

pub struct AboutDialog {
    pub win: DlgWin,
}

impl AboutDialog {
    pub fn new() -> AboutDialog {
        let (xs, ys) = client(144.0, 144.0);
        AboutDialog { win: DlgWin::new("about", "About RustyZip", xs, ys) }
    }

    pub fn show(&mut self, ctx: &Context, enabled: bool, icons: &Icons) -> Option<()> {
        let (xs, ys) = client(144.0, 144.0);
        let logo = icons.logo.id();
        let mut win = self.win.clone();
        let r = show(ctx, &mut win, enabled, (), |ui, full| {
            let o = full.min;
            let lr = dlu(o, M, M, 32.0, 32.0);
            ui.painter().image(
                logo,
                Rect::from_min_size(lr.min, vec2(48.0, 48.0)),
                Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)),
                egui::Color32::WHITE,
            );
            label(ui, dlu(o, M, 54.0, 144.0, 8.0), &format!("RustyZip {}", env!("CARGO_PKG_VERSION")), egui::Align::Min, true);
            label(ui, dlu(o, M, 67.0, 144.0, 8.0), "based on 7-Zip 26.06 by Igor Pavlov", egui::Align::Min, true);
            label(ui, dlu(o, M, 80.0, 144.0, 8.0), "Copyright (c) 1999-2026 Igor Pavlov", egui::Align::Min, true);
            let by = ys - M - BYS;
            label(
                ui,
                dlu(o, M, 93.0, 144.0, by - 93.0 - 1.0),
                "RustyZip is free software (GNU LGPL; unRAR restriction; BSD 3-clause for some parts).",
                egui::Align::Min,
                true,
            );
            let bx1 = xs - M - BXS;
            let bx2 = bx1 - M - BXS;
            if button(ui, dlu(o, bx2, by, BXS, BYS), "www.7-zip.org", true, false).clicked() {
                let _ = std::process::Command::new("open").arg("https://www.7-zip.org/").spawn();
            }
            if button(ui, dlu(o, bx1, by, BXS, BYS), "OK", true, true).clicked() || super::enter_pressed(ui) || super::escape_pressed(ui) {
                return Some(());
            }
            None
        });
        self.win = win;
        r
    }
}
