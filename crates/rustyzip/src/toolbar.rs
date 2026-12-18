//! Main toolbar. Port of 7z2606-src/CPP/7zip/UI/FileManager/App.cpp (ReloadToolbars:
//! g_ArchiveButtons {Add, Extract, Test} and g_StandardButtons {Copy, Move, Delete, Info},
//! TBSTYLE_FLAT, large 48x36 / small 24x24 bitmaps, optional text labels below the images).

use egui::{Align2, Color32, Rect, Sense, Stroke, StrokeKind, Ui, pos2, vec2};

use crate::icons::Icons;
use crate::menu::Cmd;
use crate::settings::ToolbarOptions;
use crate::theme::*;

/// (bitmap index, label, command)
type ButtonInfo = (usize, &'static str, fn() -> Cmd);

const ARCHIVE_BUTTONS: [ButtonInfo; 3] = [(0, "Add", || Cmd::Add), (1, "Extract", || Cmd::Extract), (2, "Test", || Cmd::Test)];
const STANDARD_BUTTONS: [ButtonInfo; 4] = [
    (3, "Copy", || Cmd::CopyTo),
    (4, "Move", || Cmd::MoveTo),
    (5, "Delete", || Cmd::Delete { to_trash: true }),
    (6, "Info", || Cmd::Properties),
];

/// Height of the toolbar band for the options (0 if hidden).
pub fn height(opts: &ToolbarOptions) -> f32 {
    if !opts.show_archive && !opts.show_standard {
        return 0.0;
    }
    let img = if opts.large_buttons { 36.0 } else { 24.0 };
    let text = if opts.show_text { 15.0 } else { 0.0 };
    img + text + 10.0
}

/// Draws the toolbar in `rect`; returns the clicked command.
pub fn show(ui: &mut Ui, rect: Rect, opts: &ToolbarOptions, icons: &Icons, enabled: &dyn Fn(&Cmd) -> bool) -> Option<Cmd> {
    let mut out = None;
    let (img_w, img_h): (f32, f32) = if opts.large_buttons { (48.0, 36.0) } else { (24.0, 24.0) };
    let mut buttons: Vec<(usize, &str, Cmd)> = Vec::new();
    if opts.show_archive {
        buttons.extend(ARCHIVE_BUTTONS.iter().map(|(i, t, c)| (*i, *t, c())));
    }
    if opts.show_standard {
        buttons.extend(STANDARD_BUTTONS.iter().map(|(i, t, c)| (*i, *t, c())));
    }
    let btn_h = rect.height() - 4.0;
    let mut x = rect.min.x + 2.0;
    for (idx, label, cmd) in buttons {
        let text_w = if opts.show_text { ui.painter().layout_no_wrap(label.to_string(), font(), TEXT).size().x } else { 0.0 };
        let w = (img_w + 14.0).max(text_w + 14.0).max(if opts.show_text { 52.0 } else { 0.0 });
        let r = Rect::from_min_size(pos2(x, rect.min.y + 2.0), vec2(w, btn_h));
        x += w + 1.0;
        let en = enabled(&cmd);
        let resp = ui.interact(r, ui.scope_id().with(("tb", idx)), if en { Sense::click() } else { Sense::hover() });
        let p = ui.painter();
        if en && resp.is_pointer_button_down_on() {
            p.rect_filled(r, 0.0, TOOLBAR_PRESSED);
            p.rect_stroke(r, 0.0, Stroke::new(1.0, TOOLBAR_PRESSED_BORDER), StrokeKind::Inside);
        } else if en && resp.hovered() {
            p.rect_filled(r, 0.0, TOOLBAR_HOT);
            p.rect_stroke(r, 0.0, Stroke::new(1.0, TOOLBAR_HOT_BORDER), StrokeKind::Inside);
        }
        let tex = if opts.large_buttons { icons.toolbar_large.get(idx) } else { icons.toolbar_small.get(idx) };
        let img_rect = Rect::from_min_size(pos2(r.center().x - img_w / 2.0, r.min.y + 3.0), vec2(img_w, img_h));
        if let Some(t) = tex {
            let tint = if en { Color32::WHITE } else { Color32::from_white_alpha(90) };
            p.image(t.id(), img_rect, Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)), tint);
        }
        if opts.show_text {
            p.text(pos2(r.center().x, img_rect.max.y + 2.0), Align2::CENTER_TOP, label, font(), if en { TEXT } else { DISABLED_TEXT });
        }
        if resp.clicked() {
            out = Some(cmd);
        }
        if !opts.show_text {
            resp.on_hover_text(label);
        }
    }
    out
}
