//! Modal dialogs. Port of the dialog framework used by 7-Zip
//! (7z2606-src/CPP/Windows/Control/Dialog.cpp: CModalDialog, DS_CENTER, IDOK / IDCANCEL,
//! Enter = default button, Escape = Cancel) and of 7z2606-src/CPP/7zip/GuiCommon.rc
//! (m = 8, bxs = 64, bys = 16, OK_CANCEL button positions).
//!
//! Each dialog is a real macOS window (egui immediate viewport) centred over the main
//! window; when the backend can't create windows it falls back to an in-window `egui::Window`.

pub mod about;
pub mod benchmark;
pub mod compress;
pub mod copy;
pub mod edit;
pub mod extract;
pub mod hash;
pub mod messages;
pub mod options;
pub mod overwrite;
pub mod password;
pub mod progress;
pub mod properties;
pub mod split;

use egui::{Align2, Color32, Context, Key, Pos2, Rect, Sense, Stroke, Ui, ViewportBuilder, ViewportCommand, ViewportId, pos2, vec2};

use crate::icons::{MsgIcon, paint_msg_icon};
use crate::theme::*;
use crate::widgets;

/// GuiCommon.rc constants (dialog units).
pub const M: f32 = 8.0;
pub const BXS: f32 = 64.0;
pub const BYS: f32 = 16.0;
pub const BXS_DOTS: f32 = 20.0;

/// A dialog window.
#[derive(Debug, Clone)]
pub struct DlgWin {
    pub id: ViewportId,
    pub title: String,
    /// Client size in points.
    pub size: egui::Vec2,
    pub resizable: bool,
    pos: Option<Pos2>,
    pub min_size: Option<egui::Vec2>,
}

impl DlgWin {
    /// `xs`, `ys`: client size in dialog units (as in the .rc file).
    pub fn new(key: &str, title: &str, xs: f32, ys: f32) -> DlgWin {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        DlgWin {
            id: ViewportId::from_hash_of((key, n)),
            title: title.to_string(),
            size: vec2(xs * DLU_X, ys * DLU_Y),
            resizable: false,
            pos: None,
            min_size: None,
        }
    }

    pub fn px(key: &str, title: &str, w: f32, h: f32) -> DlgWin {
        let mut d = DlgWin::new(key, title, 1.0, 1.0);
        d.size = vec2(w, h);
        d
    }

    pub fn resizable(mut self, min: egui::Vec2) -> DlgWin {
        self.resizable = true;
        self.min_size = Some(min);
        self
    }
}

/// Position of the main window (screen coordinates), set every frame by the app.
static PARENT_RECT: std::sync::Mutex<Option<Rect>> = std::sync::Mutex::new(None);

pub fn set_parent_rect(r: Option<Rect>) {
    *PARENT_RECT.lock().unwrap_or_else(|e| e.into_inner()) = r;
}

/// Shows a dialog window. `content` gets the client rect; it returns `Some(result)` to close.
/// Closing with the title bar button returns `on_close`. `enabled = false` greys the dialog
/// (another modal is on top of it).
pub fn show<R: Clone>(
    ctx: &Context,
    win: &mut DlgWin,
    enabled: bool,
    on_close: R,
    mut content: impl FnMut(&mut Ui, Rect) -> Option<R>,
) -> Option<R> {
    if win.pos.is_none() {
        let parent = *PARENT_RECT.lock().unwrap_or_else(|e| e.into_inner());
        win.pos = parent.map(|p| {
            let c = p.center();
            pos2((c.x - win.size.x / 2.0).max(p.min.x.min(0.0)), (c.y - win.size.y / 2.0 - 20.0).max(25.0))
        });
    }
    let mut builder = ViewportBuilder::default()
        .with_title(win.title.clone())
        .with_inner_size(win.size)
        .with_resizable(win.resizable)
        .with_minimize_button(false)
        .with_maximize_button(win.resizable)
        .with_close_button(true)
        .with_window_level(egui::WindowLevel::Normal);
    if let Some(p) = win.pos {
        builder = builder.with_position(p);
    }
    if let Some(m) = win.min_size {
        builder = builder.with_min_inner_size(m);
    }
    if let Some(icon) = crate::icons::app_icon_data_cached() {
        builder = builder.with_icon(icon);
    }
    let size = win.size;
    let resizable = win.resizable;
    let mut new_size = None;
    let out = ctx.show_viewport_immediate(win.id, builder, |ui, class| {
        let embedded = class == egui::ViewportClass::EmbeddedWindow;
        if ui.ctx().input(|i| i.viewport().close_requested()) {
            ui.ctx().send_viewport_cmd(ViewportCommand::CancelClose);
            return Some(on_close.clone());
        }
        let full = if embedded {
            let (r, _) = ui.allocate_exact_size(size, Sense::hover());
            r
        } else {
            let r = ui.ctx().content_rect();
            if resizable && (r.size() - size).length() > 0.5 {
                new_size = Some(r.size());
            }
            r
        };
        ui.painter().rect_filled(full, 0.0, CHROME);
        let mut ui2 = ui.new_child(egui::UiBuilder::new().max_rect(full).id_salt("dlg"));
        if !enabled {
            ui2.disable();
        }
        content(&mut ui2, full)
    });
    if let Some(s) = new_size {
        win.size = s;
    }
    out
}

/// Enter / Escape pressed in the current (dialog) viewport.
pub fn enter_pressed(ui: &Ui) -> bool {
    ui.ctx().input(|i| i.key_pressed(Key::Enter) && !i.modifiers.shift)
}

pub fn escape_pressed(ui: &Ui) -> bool {
    ui.ctx().input(|i| i.key_pressed(Key::Escape))
}

/// Standard OK / Cancel at bx2 / bx1 (OK_CANCEL macro). Returns Some(true/false).
pub fn ok_cancel(ui: &mut Ui, full: Rect, ok_enabled: bool) -> Option<bool> {
    ok_cancel_ex(ui, full, ok_enabled, true)
}

/// OK / Cancel; `allow_enter = false` for dialogs with a multi-line edit.
pub fn ok_cancel_ex(ui: &mut Ui, full: Rect, ok_enabled: bool, allow_enter: bool) -> Option<bool> {
    let o = full.min;
    let xs = full.width() / DLU_X;
    let ys = full.height() / DLU_Y;
    let bx1 = xs - M - BXS;
    let bx2 = bx1 - M - BXS;
    let by = ys - M - BYS;
    if widgets::button(ui, widgets::dlu(o, bx2, by, BXS, BYS), "OK", ok_enabled, true).clicked() {
        return Some(true);
    }
    if widgets::button(ui, widgets::dlu(o, bx1, by, BXS, BYS), "Cancel", true, false).clicked() {
        return Some(false);
    }
    if escape_pressed(ui) {
        return Some(false);
    }
    if ok_enabled && allow_enter && enter_pressed(ui) {
        return Some(true);
    }
    None
}

/// Converts an absolute size in dialog units to the client size of the window.
pub fn client(xc: f32, yc: f32) -> (f32, f32) {
    (xc + M + M, yc + M + M)
}

// ---------------------------------------------------------------------------
// Message box (MessageBoxW)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsgButtons {
    Ok,
    OkCancel,
    YesNo,
    YesNoCancel,
}

/// Windows message box: white area with icon + text, grey button bar.
#[derive(Debug, Clone)]
pub struct MsgBox {
    pub win: DlgWin,
    pub text: String,
    pub icon: Option<MsgIcon>,
    pub buttons: MsgButtons,
}

/// Result of a message box: "OK"/"Yes" = 0, "No" = 1, "Cancel" = 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsgResult {
    Ok,
    Yes,
    No,
    Cancel,
}

impl MsgBox {
    pub fn new(title: &str, text: &str, icon: Option<MsgIcon>, buttons: MsgButtons) -> MsgBox {
        // Size from the text (MessageBox wraps at ~ 2/3 of the screen; we use 480 px).
        let lines: Vec<&str> = text.lines().collect();
        let longest = lines.iter().map(|l| l.chars().count()).max().unwrap_or(10) as f32;
        let text_w = (longest * 6.2).clamp(180.0, 520.0);
        let wraps: f32 = lines.iter().map(|l| ((l.chars().count() as f32 * 6.2) / text_w).ceil().max(1.0)).sum();
        let icon_w = if icon.is_some() { 32.0 + 14.0 } else { 0.0 };
        let nbtn = match buttons {
            MsgButtons::Ok => 1.0,
            MsgButtons::OkCancel | MsgButtons::YesNo => 2.0,
            MsgButtons::YesNoCancel => 3.0,
        };
        let w = (text_w + icon_w + 60.0).max(nbtn * 96.0 + 30.0);
        let h = (wraps * 16.0).max(if icon.is_some() { 32.0 } else { 16.0 }) + 52.0 + 44.0;
        MsgBox { win: DlgWin::px("msgbox", title, w, h), text: text.to_string(), icon, buttons }
    }

    pub fn error(title: &str, text: &str) -> MsgBox {
        MsgBox::new(title, text, Some(MsgIcon::Error), MsgButtons::Ok)
    }

    pub fn info(title: &str, text: &str) -> MsgBox {
        MsgBox::new(title, text, Some(MsgIcon::Info), MsgButtons::Ok)
    }

    pub fn show(&mut self, ctx: &Context, enabled: bool) -> Option<MsgResult> {
        let text = self.text.clone();
        let icon = self.icon;
        let buttons = self.buttons;
        let cancel_result = match buttons {
            MsgButtons::Ok => MsgResult::Ok,
            MsgButtons::YesNo => MsgResult::No,
            _ => MsgResult::Cancel,
        };
        show(ctx, &mut self.win, enabled, cancel_result, |ui, full| {
            let bar_h = 42.0;
            let white = Rect::from_min_max(full.min, pos2(full.max.x, full.max.y - bar_h));
            ui.painter().rect_filled(white, 0.0, WINDOW);
            ui.painter().hline(full.x_range(), white.max.y, Stroke::new(1.0, Color32::from_rgb(0xDF, 0xDF, 0xDF)));
            let mut tx = full.min.x + 24.0;
            if let Some(ic) = icon {
                paint_msg_icon(ui.painter(), Rect::from_min_size(pos2(full.min.x + 24.0, full.min.y + 24.0), vec2(32.0, 32.0)), ic);
                tx += 32.0 + 12.0;
            }
            let galley = ui.painter().layout(text.clone(), font(), TEXT, full.max.x - tx - 20.0);
            let ty = if icon.is_some() && galley.size().y < 32.0 { full.min.y + 40.0 - galley.size().y / 2.0 } else { full.min.y + 26.0 };
            ui.painter().galley(pos2(tx, ty), galley, TEXT);
            let labels: &[(&str, MsgResult)] = match buttons {
                MsgButtons::Ok => &[("OK", MsgResult::Ok)],
                MsgButtons::OkCancel => &[("OK", MsgResult::Ok), ("Cancel", MsgResult::Cancel)],
                MsgButtons::YesNo => &[("&Yes", MsgResult::Yes), ("&No", MsgResult::No)],
                MsgButtons::YesNoCancel => &[("&Yes", MsgResult::Yes), ("&No", MsgResult::No), ("Cancel", MsgResult::Cancel)],
            };
            let bw = 88.0;
            let bh = 26.0;
            let mut x = full.max.x - 12.0 - labels.len() as f32 * (bw + 8.0) + 8.0;
            let y = full.max.y - bar_h + (bar_h - bh) / 2.0;
            let mut res = None;
            for (i, (l, r)) in labels.iter().enumerate() {
                if widgets::button(ui, Rect::from_min_size(pos2(x, y), vec2(bw, bh)), l, true, i == 0).clicked() {
                    res = Some(*r);
                }
                x += bw + 8.0;
            }
            if enter_pressed(ui) {
                res = Some(labels[0].1);
            }
            if escape_pressed(ui) && buttons != MsgButtons::YesNo {
                res = Some(cancel_result);
            }
            ui.ctx().input(|i| {
                if i.key_pressed(Key::Y) && matches!(buttons, MsgButtons::YesNo | MsgButtons::YesNoCancel) {
                    res = Some(MsgResult::Yes);
                }
                if i.key_pressed(Key::N) && matches!(buttons, MsgButtons::YesNo | MsgButtons::YesNoCancel) {
                    res = Some(MsgResult::No);
                }
            });
            res
        })
    }
}

/// Draws a text with a static label in dialog units (helper for many dialogs).
pub fn ltext(ui: &Ui, o: Pos2, x: f32, y: f32, w: f32, h: f32, text: &str) {
    widgets::label(ui, widgets::dlu(o, x, y, w, h), text, egui::Align::Min, ui.is_enabled());
}

/// Paints a white sunken area (used by property lists).
pub fn white_box(ui: &Ui, r: Rect) {
    ui.painter().rect_filled(r, 0.0, WINDOW);
    ui.painter().rect_stroke(r, 0.0, Stroke::new(1.0, EDIT_BORDER), egui::StrokeKind::Inside);
}

/// Text in a fixed position, no wrapping (SS_NOPREFIX values).
pub fn value_text(ui: &Ui, r: Rect, text: &str, align: Align2) {
    let pos = match align.x() {
        egui::Align::Min => pos2(r.min.x, r.center().y),
        egui::Align::Center => r.center(),
        egui::Align::Max => pos2(r.max.x, r.center().y),
    };
    ui.painter().with_clip_rect(r.expand(2.0)).text(pos, Align2([align.x(), egui::Align::Center]), text, font(), if ui.is_enabled() { TEXT } else { DISABLED_TEXT });
}
