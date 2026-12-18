//! Panel status bar. Port of 7z2606-src/CPP/7zip/UI/FileManager/Panel.cpp (status bar with
//! parts {220, 320, 420, -1}) and PanelSelect.cpp / PanelItems.cpp (OnRefreshStatusBar:
//! "{0} object(s) selected", size of selection, size and modification time of the focused item).

use egui::{Align2, Rect, Stroke, Ui, pos2};
use sz_core::PropId;

use crate::format;
use crate::panel::Panel;
use crate::theme::*;

pub const HEIGHT: f32 = 22.0;

/// The 4 texts (OnRefreshStatusBar).
pub fn texts(panel: &Panel) -> [String; 4] {
    let sel = panel.selected_items();
    let total = panel.folder.num_items();
    let mut s0 = format::fmt1("{0} object(s) selected", &sel.len().to_string());
    if total > 0 {
        s0 = format!("{} / {}", sel.len(), total);
        s0 = format::fmt1("{0} object(s) selected", &s0);
    }
    let mut s1 = String::new();
    if !sel.is_empty() {
        let mut size = 0u64;
        for &i in &sel {
            size += panel.item_size(i);
        }
        s1 = format::size_to_string(size);
    }
    let (mut s2, mut s3) = (String::new(), String::new());
    if let Some(f) = panel.focused_item() {
        let is_dir = panel.folder.is_dir(f);
        if !is_dir || panel.dir_stats.contains_key(panel.item_name(f)) {
            s2 = format::size_to_string(panel.item_size(f));
        }
        let v = panel.item_prop(f, PropId::MTime);
        s3 = format::prop_to_display(PropId::MTime, &v, panel.timestamp_level);
    }
    [s0, s1, s2, s3]
}

/// Draws the status bar.
pub fn show(ui: &Ui, rect: Rect, panel: &Panel) {
    let p = ui.painter();
    p.rect_filled(rect, 0.0, CHROME);
    p.hline(rect.x_range(), rect.min.y + 0.5, Stroke::new(1.0, crate::theme::GROUP_BORDER));
    let t = texts(panel);
    let edges = [220.0, 320.0, 420.0, f32::INFINITY];
    let mut x0 = rect.min.x;
    for (i, e) in edges.iter().enumerate() {
        let x1 = (rect.min.x + e).min(rect.max.x);
        if x1 <= x0 {
            break;
        }
        let r = Rect::from_min_max(pos2(x0, rect.min.y + 2.0), pos2(x1, rect.max.y));
        if i < 3 {
            p.vline(x1 - 1.5, (r.min.y + 2.0)..=(r.max.y - 2.0), Stroke::new(1.0, crate::theme::BORDER));
        }
        p.with_clip_rect(r.shrink(1.0)).text(pos2(r.min.x + 4.0, r.center().y), Align2::LEFT_CENTER, &t[i], font(), TEXT);
        x0 = x1;
    }
    // size grip dots
    let g = rect.max - egui::vec2(4.0, 4.0);
    for k in 0..3 {
        for j in 0..=k {
            let c = pos2(g.x - (k - j) as f32 * 4.0, g.y - j as f32 * 4.0);
            p.circle_filled(c, 0.8, crate::theme::BORDER);
        }
    }
}
