//! Port of 7z2606-src/CPP/7zip/UI/FileManager/PasswordDialog.rc / PasswordDialog.cpp
//! ("Enter password", password edit, "Show password" check box, OK / Cancel).

use egui::{Context, Id};

use super::{DlgWin, M, client, ok_cancel, show};
use crate::widgets::{checkbox, dlu, label, text_edit};

pub struct PasswordDialog {
    pub win: DlgWin,
    pub password: String,
    pub show_password: bool,
    focus_done: bool,
}

impl PasswordDialog {
    pub fn new(show_password: bool) -> PasswordDialog {
        let (xs, ys) = client(200.0, 72.0);
        PasswordDialog { win: DlgWin::new("password", "Enter password", xs, ys), password: String::new(), show_password, focus_done: false }
    }

    /// Some(Some(password)) = OK, Some(None) = Cancel.
    pub fn show(&mut self, ctx: &Context, enabled: bool) -> Option<Option<String>> {
        let Self { win, password, show_password, focus_done } = self;
        show(ctx, win, enabled, None, |ui, full| {
            let o = full.min;
            label(ui, dlu(o, M, M, 200.0, 8.0), "&Enter password:", egui::Align::Min, true);
            let id = Id::unique("pwd_edit");
            let r = text_edit(ui, dlu(o, M, 20.0, 200.0, 14.0), id, password, !*show_password, true);
            if !*focus_done {
                r.request_focus();
                *focus_done = true;
            }
            checkbox(ui, dlu(o, M, 42.0, 200.0, 10.0), show_password, "&Show password", true);
            match ok_cancel(ui, full, true) {
                Some(true) => Some(Some(password.clone())),
                Some(false) => Some(None),
                None => None,
            }
        })
    }
}
