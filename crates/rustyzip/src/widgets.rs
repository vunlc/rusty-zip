//! Windows common controls drawn with egui at absolute rectangles (dialog templates in the .rc
//! files position every control in dialog units): push buttons, check boxes, radio buttons,
//! static text, group boxes, edit controls, drop-down list combos (CBS_DROPDOWNLIST),
//! editable combos (CBS_DROPDOWN) and the smooth progress bar (msctls_progress32).

use egui::{Align2, Color32, Id, Pos2, Rect, Response, Sense, Stroke, StrokeKind, Ui, pos2, vec2};

use crate::theme::*;

/// Removes the '&' mnemonic markers ("&&" -> "&").
pub fn strip_amp(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '&' {
            if it.peek() == Some(&'&') {
                out.push('&');
                it.next();
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// Converts dialog units to a rect relative to `origin`.
pub fn dlu(origin: Pos2, x: f32, y: f32, w: f32, h: f32) -> Rect {
    Rect::from_min_size(pos2(origin.x + x * DLU_X, origin.y + y * DLU_Y), vec2(w * DLU_X, h * DLU_Y))
}

fn text_color(enabled: bool) -> Color32 {
    if enabled { TEXT } else { DISABLED_TEXT }
}

/// Push button (PUSHBUTTON / DEFPUSHBUTTON).
pub fn button(ui: &mut Ui, rect: Rect, text: &str, enabled: bool, is_default: bool) -> Response {
    let id = ui.scope_id().with(("btn", text, rect.min.x as i32, rect.min.y as i32));
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let resp = ui.interact(rect, id, sense);
    let p = ui.painter();
    let (bg, border) = if !enabled {
        (BUTTON_DISABLED_BG, BUTTON_DISABLED_BORDER)
    } else if resp.is_pointer_button_down_on() {
        (BUTTON_PRESSED_BG, BUTTON_PRESSED_BORDER)
    } else if resp.hovered() {
        (BUTTON_HOT_BG, BUTTON_HOT_BORDER)
    } else if is_default {
        (BUTTON_BG, FOCUS_BORDER)
    } else {
        (BUTTON_BG, BORDER)
    };
    p.rect_filled(rect, 0.0, bg);
    p.rect_stroke(rect, 0.0, Stroke::new(1.0, border), StrokeKind::Inside);
    if is_default && enabled && !resp.hovered() {
        p.rect_stroke(rect.shrink(1.0), 0.0, Stroke::new(1.0, FOCUS_BORDER), StrokeKind::Inside);
    }
    p.text(rect.center(), Align2::CENTER_CENTER, strip_amp(text), font(), text_color(enabled));
    resp
}

/// Auto check box (BS_AUTOCHECKBOX). Returns the response; `checked` is toggled on click.
pub fn checkbox(ui: &mut Ui, rect: Rect, checked: &mut bool, text: &str, enabled: bool) -> Response {
    let id = ui.scope_id().with(("chk", text, rect.min.x as i32, rect.min.y as i32));
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let mut resp = ui.interact(rect, id, sense);
    if resp.clicked() {
        *checked = !*checked;
        resp.mark_changed();
    }
    let p = ui.painter();
    let bsz = 13.0;
    let b = Rect::from_min_size(pos2(rect.min.x, rect.center().y - bsz / 2.0), vec2(bsz, bsz));
    let (bg, border) = if !enabled {
        (Color32::WHITE, Color32::from_rgb(0xCC, 0xCC, 0xCC))
    } else if resp.is_pointer_button_down_on() {
        (Color32::from_rgb(0xCC, 0xE4, 0xF7), Color32::from_rgb(0x00, 0x54, 0x99))
    } else if resp.hovered() {
        (Color32::WHITE, FOCUS_BORDER)
    } else {
        (Color32::WHITE, Color32::from_rgb(0x33, 0x33, 0x33))
    };
    p.rect_filled(b, 0.0, bg);
    p.rect_stroke(b, 0.0, Stroke::new(1.0, border), StrokeKind::Inside);
    if *checked {
        let c = if enabled { Color32::from_rgb(0x33, 0x33, 0x33) } else { Color32::from_rgb(0xCC, 0xCC, 0xCC) };
        let pts = [pos2(b.min.x + 3.0, b.center().y), pos2(b.min.x + 5.5, b.max.y - 3.5), pos2(b.max.x - 3.0, b.min.y + 3.5)];
        p.line_segment([pts[0], pts[1]], Stroke::new(1.6, c));
        p.line_segment([pts[1], pts[2]], Stroke::new(1.6, c));
    }
    if !text.is_empty() {
        p.text(pos2(b.max.x + 4.0, rect.center().y), Align2::LEFT_CENTER, strip_amp(text), font(), text_color(enabled));
    }
    resp
}

/// Two-line check box text (BS_MULTILINE).
pub fn checkbox_multiline(ui: &mut Ui, rect: Rect, checked: &mut bool, text: &str, enabled: bool) -> Response {
    let resp = checkbox(ui, Rect::from_min_size(rect.min, vec2(14.0, rect.height())), checked, "", enabled);
    let r2 = ui.interact(rect, resp.id.with("txt"), if enabled { Sense::click() } else { Sense::hover() });
    if r2.clicked() {
        *checked = !*checked;
    }
    let galley = ui.painter().layout(strip_amp(text), font(), text_color(enabled), rect.width() - 18.0);
    let y = rect.center().y - galley.size().y / 2.0;
    ui.painter().galley(pos2(rect.min.x + 17.0, y), galley, TEXT);
    resp.union(r2)
}

/// Auto radio button. Returns true if clicked.
pub fn radio(ui: &mut Ui, rect: Rect, selected: bool, text: &str, enabled: bool) -> bool {
    let id = ui.scope_id().with(("radio", text, rect.min.x as i32, rect.min.y as i32));
    let resp = ui.interact(rect, id, if enabled { Sense::click() } else { Sense::hover() });
    let p = ui.painter();
    let c = pos2(rect.min.x + 6.5, rect.center().y);
    let border = if !enabled {
        Color32::from_rgb(0xCC, 0xCC, 0xCC)
    } else if resp.hovered() {
        FOCUS_BORDER
    } else {
        Color32::from_rgb(0x33, 0x33, 0x33)
    };
    p.circle_filled(c, 6.0, Color32::WHITE);
    p.circle_stroke(c, 6.0, Stroke::new(1.0, border));
    if selected {
        p.circle_filled(c, 3.0, if enabled { Color32::from_rgb(0x33, 0x33, 0x33) } else { border });
    }
    p.text(pos2(rect.min.x + 17.0, rect.center().y), Align2::LEFT_CENTER, strip_amp(text), font(), text_color(enabled));
    resp.clicked()
}

/// Static text (LTEXT / RTEXT / CTEXT). Wraps inside the rect.
pub fn label(ui: &Ui, rect: Rect, text: &str, align: egui::Align, enabled: bool) {
    let text = strip_amp(text);
    let galley = ui.painter().layout(text, font(), text_color(enabled), rect.width().max(1.0));
    let x = match align {
        egui::Align::Min => rect.min.x,
        egui::Align::Center => rect.center().x - galley.size().x / 2.0,
        egui::Align::Max => rect.max.x - galley.size().x,
    };
    ui.painter().with_clip_rect(rect.expand2(vec2(0.0, 4.0))).galley(pos2(x, rect.min.y), galley, TEXT);
}

/// Static text without '&' processing and without wrapping (SS_NOPREFIX | SS_LEFTNOWORDWRAP).
pub fn label_raw(ui: &Ui, rect: Rect, text: &str, align: egui::Align) {
    let galley = ui.painter().layout_no_wrap(text.to_string(), font(), TEXT);
    let x = match align {
        egui::Align::Min => rect.min.x,
        egui::Align::Center => rect.center().x - galley.size().x / 2.0,
        egui::Align::Max => rect.max.x - galley.size().x,
    };
    ui.painter().with_clip_rect(rect.expand2(vec2(0.0, 4.0))).galley(pos2(x, rect.min.y), galley, TEXT);
}

/// GROUPBOX.
pub fn group_box(ui: &Ui, rect: Rect, title: &str, enabled: bool) {
    let p = ui.painter();
    let title = strip_amp(title);
    let galley = p.layout_no_wrap(title, font(), text_color(enabled));
    let top = rect.min.y + galley.size().y / 2.0;
    let r = Rect::from_min_max(pos2(rect.min.x, top), rect.max);
    p.rect_stroke(r, 0.0, Stroke::new(1.0, GROUP_BORDER), StrokeKind::Inside);
    let tx = rect.min.x + 8.0;
    p.rect_filled(Rect::from_min_size(pos2(tx - 2.0, rect.min.y), vec2(galley.size().x + 4.0, galley.size().y)), 0.0, CHROME);
    p.galley(pos2(tx, rect.min.y), galley, TEXT);
}

/// EDITTEXT. `password` shows bullets.
pub fn text_edit(ui: &mut Ui, rect: Rect, id: Id, text: &mut String, password: bool, enabled: bool) -> Response {
    let p = ui.painter().clone();
    p.rect_filled(rect, 0.0, if enabled { WINDOW } else { CHROME });
    let te = egui::TextEdit::singleline(text)
        .id(id)
        .password(password)
        .frame(egui::Frame::NONE.inner_margin(egui::Margin::symmetric(3, 0)))
        .align(egui::Align2::LEFT_CENTER)
        .text_color(text_color(enabled))
        .font(font());
    let resp = ui.add_enabled_ui(enabled, |ui| ui.put(rect, te)).inner;
    let border = if resp.has_focus() {
        FOCUS_BORDER
    } else if resp.hovered() && enabled {
        Color32::from_rgb(0x17, 0x17, 0x17)
    } else if enabled {
        EDIT_BORDER
    } else {
        Color32::from_rgb(0xCC, 0xCC, 0xCC)
    };
    p.rect_stroke(rect, 0.0, Stroke::new(1.0, border), StrokeKind::Inside);
    resp
}

/// Multi-line read-only edit (ES_MULTILINE | ES_READONLY) with scrollbars.
pub fn text_view(ui: &mut Ui, rect: Rect, id: Id, text: &str) {
    ui.painter().rect_filled(rect, 0.0, WINDOW);
    ui.painter().rect_stroke(rect, 0.0, Stroke::new(1.0, EDIT_BORDER), StrokeKind::Inside);
    let inner = rect.shrink(1.0);
    ui.scope_builder(egui::UiBuilder::new().max_rect(inner).id_salt(id), |ui| {
        egui::ScrollArea::both().id_salt(id).auto_shrink([false, false]).show(ui, |ui| {
            let mut s = text.to_string();
            ui.add(
                egui::TextEdit::multiline(&mut s)
                    .frame(egui::Frame::NONE)
                    .font(egui::FontId::monospace(FONT_SIZE - 0.5))
                    .desired_width(f32::INFINITY)
                    .interactive(true),
            );
        });
    });
}

fn paint_drop_arrow(p: &egui::Painter, r: Rect, enabled: bool) {
    let c = r.center();
    let col = if enabled { Color32::from_rgb(0x60, 0x60, 0x60) } else { DISABLED_TEXT };
    p.add(egui::Shape::convex_polygon(
        vec![pos2(c.x - 4.0, c.y - 2.0), pos2(c.x + 4.0, c.y - 2.0), pos2(c.x, c.y + 2.5)],
        col,
        Stroke::NONE,
    ));
}

/// Shows the drop-down list of a combo below `anchor`. Returns the chosen index.
fn combo_popup(_ui: &Ui, anchor: &Response, items: &[String], current: Option<usize>) -> Option<usize> {
    let mut chosen = None;
    let row_h = 17.0;
    egui::Popup::from_toggle_button_response(anchor)
        .width(anchor.rect.width())
        .gap(0.0)
        .frame(
            egui::Frame::new()
                .fill(WINDOW)
                .stroke(Stroke::new(1.0, Color32::from_rgb(0x64, 0x64, 0x64)))
                .inner_margin(egui::Margin::same(1)),
        )
        .show(|ui| {
            ui.set_min_width(anchor.rect.width() - 2.0);
            ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
            let max_h = (row_h * 30.0f32).min(row_h * items.len() as f32);
            egui::ScrollArea::vertical().max_height(max_h).auto_shrink([false, true]).show(ui, |ui| {
                for (i, it) in items.iter().enumerate() {
                    let (r, resp) = ui.allocate_exact_size(vec2(ui.available_width(), row_h), Sense::click());
                    let hot = resp.hovered();
                    let sel = current == Some(i);
                    if hot || (sel && !ui.rect_contains_pointer(ui.max_rect())) {
                        ui.painter().rect_filled(r, 0.0, Color32::from_rgb(0x00, 0x78, 0xD7));
                    }
                    let col = if hot || (sel && !ui.rect_contains_pointer(ui.max_rect())) { Color32::WHITE } else { TEXT };
                    ui.painter().text(pos2(r.min.x + 3.0, r.center().y), Align2::LEFT_CENTER, it, font(), col);
                    if sel && !hot {
                        // keep the current item visible when opening
                        if ui.ctx().input(|i| i.pointer.delta() == egui::Vec2::ZERO) {
                            // no-op: ScrollArea keeps position
                        }
                    }
                    if resp.clicked() {
                        chosen = Some(i);
                        ui.close();
                    }
                }
            });
        });
    chosen
}

/// Drop-down list combo box (CBS_DROPDOWNLIST). Returns Some(new index) when changed.
pub fn combo(ui: &mut Ui, rect: Rect, id: Id, items: &[String], sel: Option<usize>, enabled: bool) -> Option<usize> {
    let resp = ui.interact(rect, id, if enabled && !items.is_empty() { Sense::click() } else { Sense::hover() });
    let p = ui.painter();
    let open = egui::Popup::is_id_open(ui.ctx(), egui::Popup::default_response_id(&resp));
    let (bg, border) = if !enabled {
        (BUTTON_DISABLED_BG, BUTTON_DISABLED_BORDER)
    } else if open || resp.is_pointer_button_down_on() {
        (BUTTON_PRESSED_BG, BUTTON_PRESSED_BORDER)
    } else if resp.hovered() {
        (BUTTON_HOT_BG, BUTTON_HOT_BORDER)
    } else {
        (BUTTON_BG, BORDER)
    };
    p.rect_filled(rect, 0.0, bg);
    p.rect_stroke(rect, 0.0, Stroke::new(1.0, border), StrokeKind::Inside);
    let text = sel.and_then(|i| items.get(i)).map(|s| s.as_str()).unwrap_or("");
    let text_rect = Rect::from_min_max(rect.min, pos2(rect.max.x - 17.0, rect.max.y));
    p.with_clip_rect(text_rect).text(
        pos2(rect.min.x + 4.0, rect.center().y),
        Align2::LEFT_CENTER,
        text,
        font(),
        text_color(enabled),
    );
    paint_drop_arrow(p, Rect::from_min_max(pos2(rect.max.x - 17.0, rect.min.y), rect.max), enabled);
    if enabled && !items.is_empty() {
        if let Some(i) = combo_popup(ui, &resp, items, sel) {
            if Some(i) != sel {
                return Some(i);
            }
        }
    }
    None
}

/// Editable combo box (CBS_DROPDOWN): edit field + history list. Returns Some(index) when an
/// item of the list was picked (the text is already updated).
pub fn combo_edit(ui: &mut Ui, rect: Rect, id: Id, text: &mut String, items: &[String], enabled: bool) -> Option<usize> {
    let btn_w = 17.0;
    let edit_rect = Rect::from_min_max(rect.min, pos2(rect.max.x - btn_w, rect.max.y));
    let btn_rect = Rect::from_min_max(pos2(rect.max.x - btn_w, rect.min.y), rect.max);
    let p = ui.painter().clone();
    p.rect_filled(rect, 0.0, if enabled { WINDOW } else { CHROME });
    let te_resp = ui
        .add_enabled_ui(enabled, |ui| {
            ui.put(
                edit_rect,
                egui::TextEdit::singleline(text)
                    .id(id)
                    .frame(egui::Frame::NONE.inner_margin(egui::Margin::symmetric(3, 0)))
                    .align(egui::Align2::LEFT_CENTER)
                    .font(font()),
            )
        })
        .inner;
    let bresp = ui.interact(btn_rect, id.with("drop"), if enabled { Sense::click() } else { Sense::hover() });
    if bresp.hovered() || bresp.is_pointer_button_down_on() {
        p.rect_filled(btn_rect.shrink(1.0), 0.0, if bresp.is_pointer_button_down_on() { BUTTON_PRESSED_BG } else { BUTTON_HOT_BG });
    }
    paint_drop_arrow(&p, btn_rect, enabled);
    let focused = te_resp.has_focus();
    let border = if focused {
        FOCUS_BORDER
    } else if (te_resp.hovered() || bresp.hovered()) && enabled {
        Color32::from_rgb(0x17, 0x17, 0x17)
    } else if enabled {
        EDIT_BORDER
    } else {
        Color32::from_rgb(0xCC, 0xCC, 0xCC)
    };
    p.rect_stroke(rect, 0.0, Stroke::new(1.0, border), StrokeKind::Inside);
    // The popup is anchored at the whole combo.
    let mut anchor = bresp.clone();
    anchor.rect = rect;
    let cur = items.iter().position(|s| s == text);
    if !items.is_empty() {
        if let Some(i) = combo_popup(ui, &anchor, items, cur) {
            *text = items[i].clone();
            return Some(i);
        }
    }
    None
}

/// Smooth progress bar (PBS_SMOOTH | WS_BORDER).
pub fn progress_bar(ui: &Ui, rect: Rect, fraction: f32) {
    let p = ui.painter();
    p.rect_filled(rect, 0.0, PROGRESS_BG);
    let inner = rect.shrink(1.0);
    let w = inner.width() * fraction.clamp(0.0, 1.0);
    if w > 0.0 {
        p.rect_filled(Rect::from_min_size(inner.min, vec2(w, inner.height())), 0.0, PROGRESS_FILL);
    }
    p.rect_stroke(rect, 0.0, Stroke::new(1.0, PROGRESS_BORDER), StrokeKind::Inside);
}

/// Sunken white list frame (WS_BORDER list view) - returns the inner rect.
pub fn list_frame(ui: &Ui, rect: Rect) -> Rect {
    ui.painter().rect_filled(rect, 0.0, WINDOW);
    ui.painter().rect_stroke(rect, 0.0, Stroke::new(1.0, LIST_BORDER), StrokeKind::Inside);
    rect.shrink(1.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn amp() {
        assert_eq!(strip_amp("&Open"), "Open");
        assert_eq!(strip_amp("Tom && Jerry"), "Tom & Jerry");
        assert_eq!(strip_amp("E&xtract to:"), "Extract to:");
    }
}
