//! The file list control. Port of the list view part of
//! 7z2606-src/CPP/7zip/UI/FileManager/Panel.cpp (CreateListView, LVS_REPORT / LVS_ICON /
//! LVS_SMALLICON / LVS_LIST styles), PanelListNotify.cpp (item text callbacks, column click,
//! label edit, activate, right click), PanelItems.cpp (column widths and alignment) and
//! PanelDrag.cpp (rubber band selection is the list view's own behaviour on Windows).
//!
//! The list view is drawn with egui: a header (Details mode) with sort arrows, resizable and
//! reorderable columns, and a virtualized body.

use egui::{Align2, Color32, CursorIcon, Id, Pos2, Rect, Response, Sense, Stroke, StrokeKind, Ui, pos2, vec2};
use sz_core::PropId;

use crate::folder::FolderKind;
use crate::format;
use crate::icons::{self, Icons, ShellIcon};
use crate::panel::Panel;
use crate::settings::ViewMode;
use crate::theme::*;

pub const HEADER_H: f32 = 22.0;
pub const ROW_H: f32 = 18.0;
const ICON_SMALL: f32 = 16.0;
const LARGE_CELL: egui::Vec2 = egui::Vec2::new(76.0, 72.0);
const SMALL_CELL_W: f32 = 180.0;
const LIST_COL_MAX: f32 = 280.0;

/// Per-panel list view state (geometry used for keyboard navigation and scrolling).
#[derive(Debug, Clone, Default)]
pub struct ListViewState {
    /// Rows that fit in the visible area (PgUp / PgDn).
    pub page_rows: usize,
    /// Items per line in Large / Small icons mode (Up / Down move by this).
    pub per_line: usize,
    /// Items per column in List mode (Left / Right move by this).
    pub per_column: usize,
    /// Rubber band start (content coordinates).
    band_start: Option<Pos2>,
    band_base: Vec<bool>,
    /// Column being dragged for reordering: (column index, grab x offset).
    col_drag: Option<(usize, f32)>,
    /// Last horizontal scroll offset (for the header).
    scroll_x: f32,
    /// Row under the pointer when the primary button went down on the list.
    press_row: Option<usize>,
    /// Folder row highlighted as the drop target (LVIS_DROPHILITED), set by the FM.
    pub drop_row: Option<usize>,
}

/// What happened in the list this frame.
#[derive(Default)]
pub struct ListOutput {
    /// The panel was clicked (becomes the focused panel).
    pub clicked: bool,
    /// Double-click / activation of a row.
    pub activated: Option<usize>,
    /// Response of the body for the context menu.
    pub body: Option<Response>,
    /// Response of the header for the columns menu.
    pub header: Option<Response>,
    /// Rename finished: (item, new name).
    pub rename_commit: Option<(usize, String)>,
    /// Selection or focus changed (update status bar / folder sizes).
    pub selection_changed: bool,
    /// The selected items are being dragged (LVN_BEGINDRAG).
    pub drag_started: bool,
    /// Row under the pointer (drop target lookup).
    pub hit_row: Option<usize>,
}

/// Icon kind for an item.
fn item_icon(panel: &Panel, item: usize) -> (ShellIcon, Option<usize>) {
    match panel.folder.kind() {
        FolderKind::Computer => return (ShellIcon::Drive, None),
        FolderKind::Other if panel.folder.path().is_empty() => {
            let n = panel.item_name(item);
            if n == crate::root_folder::COMPUTER_NAME {
                return (ShellIcon::Computer, None);
            }
            return (ShellIcon::Documents, None);
        }
        _ => {}
    }
    if panel.folder.is_dir(item) {
        return (ShellIcon::Folder, None);
    }
    (ShellIcon::File, icons::archive_icon_index(panel.item_name(item)))
}

fn paint_item_icon(ui: &Ui, icons: &mut Icons, panel: &Panel, row: usize, r: Rect) {
    let p = ui.painter();
    let Some(item) = panel.item_of_row(row) else {
        icons::paint_shell_icon(p, r, ShellIcon::Parent);
        return;
    };
    let (kind, arc) = item_icon(panel, item);
    if let Some(idx) = arc {
        let size = if r.width() > 20.0 { 32 } else { 16 };
        if let Some(t) = icons.archive(ui.ctx(), idx, size) {
            p.image(t.id(), r, Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)), Color32::WHITE);
            return;
        }
    }
    icons::paint_shell_icon(p, r, kind);
}

fn row_name(panel: &Panel, row: usize) -> String {
    match panel.item_of_row(row) {
        Some(i) => panel.item_name(i).to_string(),
        None => "..".to_string(),
    }
}

/// Draws the whole list view inside `rect`.
pub fn show(ui: &mut Ui, rect: Rect, panel: &mut Panel, icons: &mut Icons, focused: bool, full_row: bool, show_grid: bool) -> ListOutput {
    let mut out = ListOutput::default();
    let inner = crate::widgets::list_frame(ui, rect);
    let id = Id::unique(("listview", panel as *const Panel as usize));
    let mode = panel.view_mode;

    let body_rect =
        if mode == ViewMode::Details { Rect::from_min_max(pos2(inner.min.x, inner.min.y + HEADER_H), inner.max) } else { inner };

    // ---- body ----
    let visible_cols = panel.visible_columns();
    let total_w: f32 = visible_cols.iter().map(|&c| panel.columns[c].width).sum::<f32>().max(1.0);
    let n = panel.num_rows();
    let modifiers = ui.ctx().input(|i| i.modifiers);

    let mut body_ui = ui.new_child(egui::UiBuilder::new().max_rect(body_rect).id_salt(id.with("body")));
    body_ui.set_clip_rect(body_rect.intersect(ui.clip_rect()));
    let gen_id = id.with(panel.generation);
    let scroll = match mode {
        ViewMode::Details => egui::ScrollArea::both(),
        ViewMode::List => egui::ScrollArea::horizontal(),
        _ => egui::ScrollArea::vertical(),
    }
    .id_salt(gen_id)
    .auto_shrink([false, false]);

    // Geometry of cells in content coordinates.
    let avail_w = body_rect.width() - 16.0;
    let avail_h = body_rect.height() - 16.0;
    let font = font();
    let list_col_w = if mode == ViewMode::List {
        // width of the widest name (sampled) + icon
        let mut w: f32 = 60.0;
        let painter = ui.painter();
        for r in 0..n.min(2000) {
            let g = painter.layout_no_wrap(row_name(panel, r), font.clone(), TEXT);
            w = w.max(g.size().x);
        }
        (w + ICON_SMALL + 12.0).min(LIST_COL_MAX)
    } else {
        0.0
    };
    let (per_line, per_column) = match mode {
        ViewMode::LargeIcons => (((avail_w / LARGE_CELL.x).floor() as usize).max(1), 0),
        ViewMode::SmallIcons => (((avail_w / SMALL_CELL_W).floor() as usize).max(1), 0),
        ViewMode::List => (0, ((avail_h.max(ROW_H) / ROW_H).floor() as usize).max(1)),
        ViewMode::Details => (1, 0),
    };
    let cell_rect = |row: usize, origin: Pos2| -> Rect {
        match mode {
            ViewMode::Details => Rect::from_min_size(pos2(origin.x, origin.y + row as f32 * ROW_H), vec2(total_w, ROW_H)),
            ViewMode::LargeIcons => {
                let (cx, cy) = (row % per_line, row / per_line);
                Rect::from_min_size(origin + vec2(cx as f32 * LARGE_CELL.x, cy as f32 * LARGE_CELL.y), LARGE_CELL)
            }
            ViewMode::SmallIcons => {
                let (cx, cy) = (row % per_line, row / per_line);
                Rect::from_min_size(origin + vec2(cx as f32 * SMALL_CELL_W, cy as f32 * ROW_H), vec2(SMALL_CELL_W, ROW_H))
            }
            ViewMode::List => {
                let (cx, cy) = (row / per_column, row % per_column);
                Rect::from_min_size(origin + vec2(cx as f32 * list_col_w, cy as f32 * ROW_H), vec2(list_col_w, ROW_H))
            }
        }
    };
    let content_size = match mode {
        ViewMode::Details => vec2(total_w, n as f32 * ROW_H),
        ViewMode::LargeIcons => vec2(avail_w, n.div_ceil(per_line) as f32 * LARGE_CELL.y),
        ViewMode::SmallIcons => vec2(avail_w, n.div_ceil(per_line) as f32 * ROW_H),
        ViewMode::List => vec2(n.div_ceil(per_column) as f32 * list_col_w, avail_h),
    };

    let scroll_to = if panel.scroll_to_focused { panel.focused_row } else { None };
    panel.scroll_to_focused = false;
    let mut activated = None;
    let mut clicked_any = false;
    let mut selection_changed = false;
    let mut rename_commit = None;
    let mut drag_started = false;
    let mut hit_row_out = None;
    let drop_row = panel.lv.drop_row;

    let sa = scroll.show_viewport(&mut body_ui, |ui, viewport| {
        let (content_rect, bg_resp) = ui.allocate_exact_size(content_size.max(viewport.size()), Sense::click_and_drag());
        let origin = content_rect.min;
        let painter = ui.painter().clone();
        let vis = Rect::from_min_size(origin + viewport.min.to_vec2(), viewport.size());
        let row_range = |vis: Rect| -> std::ops::Range<usize> {
            match mode {
                ViewMode::Details => {
                    let a = ((vis.min.y - origin.y) / ROW_H).floor().max(0.0) as usize;
                    let b = ((vis.max.y - origin.y) / ROW_H).ceil().max(0.0) as usize + 1;
                    a.min(n)..b.min(n)
                }
                ViewMode::LargeIcons | ViewMode::SmallIcons => {
                    let h = if mode == ViewMode::LargeIcons { LARGE_CELL.y } else { ROW_H };
                    let a = ((vis.min.y - origin.y) / h).floor().max(0.0) as usize * per_line;
                    let b = (((vis.max.y - origin.y) / h).ceil().max(0.0) as usize + 1) * per_line;
                    a.min(n)..b.min(n)
                }
                ViewMode::List => {
                    let a = ((vis.min.x - origin.x) / list_col_w).floor().max(0.0) as usize * per_column;
                    let b = (((vis.max.x - origin.x) / list_col_w).ceil().max(0.0) as usize + 1) * per_column;
                    a.min(n)..b.min(n)
                }
            }
        };

        if let Some(r) = scroll_to
            && r < n
        {
            ui.scroll_to_rect(cell_rect(r, origin), None);
        }

        let sel_fill = if focused { SEL_BG } else { SEL_BG_INACTIVE };
        let sel_stroke = if focused { SEL_BORDER } else { SEL_BG_INACTIVE };
        let hover_pos = ui.ctx().pointer_hover_pos().filter(|p| vis.contains(*p) && ui.clip_rect().contains(*p));

        // Grid lines (LVS_EX_GRIDLINES)
        if show_grid && mode == ViewMode::Details {
            let mut x = origin.x;
            for &c in &visible_cols {
                x += panel.columns[c].width;
                painter.vline(x - 0.5, vis.y_range(), Stroke::new(1.0, Color32::from_rgb(0xF0, 0xF0, 0xF0)));
            }
            for r in row_range(vis) {
                let y = origin.y + (r + 1) as f32 * ROW_H - 0.5;
                painter.hline(origin.x..=origin.x + total_w, y, Stroke::new(1.0, Color32::from_rgb(0xF0, 0xF0, 0xF0)));
            }
        }

        let mut hit_row: Option<usize> = None;
        for row in row_range(vis) {
            let cell = cell_rect(row, origin);
            let drop_hl = drop_row == Some(row);
            let selected = panel.is_row_selected(row) || drop_hl;
            let is_focus = panel.focused_row == Some(row);
            let name = row_name(panel, row);
            // Hit area: name cell only in Details unless full row.
            let (icon_rect, label_rect, hit_rect) = match mode {
                ViewMode::Details => {
                    let name_w = visible_cols.first().map(|&c| panel.columns[c].width).unwrap_or(160.0);
                    let icon = Rect::from_min_size(pos2(cell.min.x + 4.0, cell.center().y - 8.0), vec2(16.0, 16.0));
                    let tw = painter.layout_no_wrap(name.clone(), font.clone(), TEXT).size().x;
                    let label = Rect::from_min_max(
                        pos2(icon.max.x + 2.0, cell.min.y),
                        pos2((icon.max.x + 6.0 + tw).min(cell.min.x + name_w - 1.0), cell.max.y),
                    );
                    let hit = if full_row { cell } else { Rect::from_min_max(cell.min, pos2(label.max.x, cell.max.y)) };
                    (icon, label, hit)
                }
                ViewMode::SmallIcons | ViewMode::List => {
                    let icon = Rect::from_min_size(pos2(cell.min.x + 2.0, cell.center().y - 8.0), vec2(16.0, 16.0));
                    let tw = painter.layout_no_wrap(name.clone(), font.clone(), TEXT).size().x;
                    let label = Rect::from_min_max(
                        pos2(icon.max.x + 2.0, cell.min.y),
                        pos2((icon.max.x + 6.0 + tw).min(cell.max.x - 4.0), cell.max.y),
                    );
                    (icon, label, Rect::from_min_max(cell.min, label.max))
                }
                ViewMode::LargeIcons => {
                    let icon = Rect::from_min_size(pos2(cell.center().x - 16.0, cell.min.y + 4.0), vec2(32.0, 32.0));
                    let label = Rect::from_min_max(pos2(cell.min.x + 2.0, icon.max.y + 2.0), pos2(cell.max.x - 2.0, cell.max.y - 2.0));
                    (icon, label, cell.shrink(2.0))
                }
            };
            let hovered = hover_pos.is_some_and(|p| hit_rect.contains(p));
            if hovered {
                hit_row = Some(row);
            }
            // Background
            let bg_rect = match mode {
                ViewMode::Details if full_row => cell,
                ViewMode::Details | ViewMode::SmallIcons | ViewMode::List => {
                    label_rect.expand2(vec2(1.0, 0.0)).union(icon_rect.expand(1.0))
                }
                ViewMode::LargeIcons => hit_rect,
            };
            if drop_hl {
                // LVIS_DROPHILITED: drawn as an active selection.
                painter.rect_filled(bg_rect, 0.0, SEL_BG);
                painter.rect_stroke(bg_rect, 0.0, Stroke::new(1.0, SEL_BORDER), StrokeKind::Inside);
            } else if selected {
                painter.rect_filled(bg_rect, 0.0, sel_fill);
                painter.rect_stroke(bg_rect, 0.0, Stroke::new(1.0, sel_stroke), StrokeKind::Inside);
            } else if hovered {
                painter.rect_filled(bg_rect, 0.0, HOT_BG);
            }
            if is_focus && focused {
                dotted_rect(&painter, bg_rect, if selected { SEL_BORDER } else { Color32::from_rgb(0x70, 0x70, 0x70) });
            }
            paint_item_icon(ui, icons, panel, row, icon_rect);
            let renaming = panel.rename.as_ref().is_some_and(|(it, _, _)| Some(*it) == panel.item_of_row(row));
            // Text
            if !renaming {
                match mode {
                    ViewMode::LargeIcons => {
                        let mut job = egui::text::LayoutJob::simple(name.clone(), font.clone(), TEXT, label_rect.width());
                        job.halign = egui::Align::Center;
                        job.wrap.max_rows = if selected { 4 } else { 2 };
                        job.wrap.break_anywhere = true;
                        let g = painter.layout_job(job);
                        painter.galley(pos2(label_rect.center().x, label_rect.min.y), g, TEXT);
                    }
                    _ => {
                        let clip = match mode {
                            ViewMode::Details => {
                                let name_w = visible_cols.first().map(|&c| panel.columns[c].width).unwrap_or(160.0);
                                Rect::from_min_max(cell.min, pos2(cell.min.x + name_w - 2.0, cell.max.y))
                            }
                            _ => cell,
                        };
                        let text = elide(&painter, &name, clip.max.x - label_rect.min.x - 4.0);
                        painter.with_clip_rect(clip.intersect(ui.clip_rect())).text(
                            pos2(label_rect.min.x + 2.0, cell.center().y),
                            Align2::LEFT_CENTER,
                            text,
                            font.clone(),
                            TEXT,
                        );
                    }
                }
            }
            // Other columns (Details)
            if mode == ViewMode::Details
                && let Some(item) = panel.item_of_row(row)
            {
                let mut x = cell.min.x;
                for (k, &c) in visible_cols.iter().enumerate() {
                    let col = &panel.columns[c];
                    let w = col.width;
                    if k > 0 && x < vis.max.x && x + w > vis.min.x {
                        let text = panel.cell_text(item, col.prop);
                        if !text.is_empty() {
                            let r = Rect::from_min_size(pos2(x, cell.min.y), vec2(w, ROW_H));
                            let right = format::is_right_aligned(Panel::col_format_prop(col.prop), &panel.item_col(item, col.prop));
                            let text = elide(&painter, &text, w - 12.0);
                            let (pos, align) = if right {
                                (pos2(r.max.x - 6.0, r.center().y), Align2::RIGHT_CENTER)
                            } else {
                                (pos2(r.min.x + 6.0, r.center().y), Align2::LEFT_CENTER)
                            };
                            painter.with_clip_rect(r.shrink2(vec2(2.0, 0.0)).intersect(ui.clip_rect())).text(
                                pos,
                                align,
                                text,
                                font.clone(),
                                TEXT,
                            );
                        }
                    }
                    x += w;
                }
            }
            // Inline rename editor (label edit)
            if renaming {
                let edit_rect = match mode {
                    ViewMode::LargeIcons => label_rect.with_max_y(label_rect.min.y + 18.0),
                    ViewMode::Details => {
                        let name_w = visible_cols.first().map(|&c| panel.columns[c].width).unwrap_or(160.0);
                        Rect::from_min_max(
                            pos2(label_rect.min.x, cell.min.y),
                            pos2((cell.min.x + name_w).max(label_rect.min.x + 120.0), cell.max.y),
                        )
                    }
                    _ => Rect::from_min_max(pos2(label_rect.min.x, cell.min.y), pos2(cell.max.x.max(label_rect.min.x + 150.0), cell.max.y)),
                };
                if let Some((item, text, focus_req)) = panel.rename.as_mut() {
                    let item = *item;
                    painter.rect_filled(edit_rect, 0.0, WINDOW);
                    let te_id = id.with("rename");
                    let resp = ui.put(
                        edit_rect,
                        egui::TextEdit::singleline(text)
                            .id(te_id)
                            .frame(egui::Frame::NONE.inner_margin(egui::Margin::symmetric(2, 0)))
                            .font(font.clone()),
                    );
                    painter.rect_stroke(edit_rect, 0.0, Stroke::new(1.0, TEXT), StrokeKind::Inside);
                    if *focus_req {
                        resp.request_focus();
                        // Select the name without extension (Windows behaviour).
                        if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), te_id) {
                            let stem = match text.rfind('.') {
                                Some(p) if p > 0 && !panel.folder.is_dir(item) => text[..p].chars().count(),
                                _ => text.chars().count(),
                            };
                            state.cursor.set_char_range(Some(egui::text::CCursorRange::two(
                                egui::text::CCursor::new(0),
                                egui::text::CCursor::new(stem),
                            )));
                            state.store(ui.ctx(), te_id);
                        }
                        *focus_req = false;
                    } else if resp.lost_focus() {
                        let esc = ui.ctx().input(|i| i.key_pressed(egui::Key::Escape));
                        if !esc {
                            rename_commit = Some((item, text.clone()));
                        }
                        panel.rename = None;
                    }
                }
            }
        }

        // ---- mouse ----
        let pointer = ui.ctx().input(|i| i.pointer.clone());
        hit_row_out = hit_row;
        if pointer.primary_pressed() && bg_resp.hovered() {
            panel_lv_mut(panel).press_row = hit_row;
        }
        // Drag of the selected items (CPanel::OnDrag); a press on an unselected row selects it.
        if bg_resp.drag_started_by(egui::PointerButton::Primary)
            && let Some(r) = panel.lv.press_row
            && panel.item_of_row(r).is_some()
        {
            if !panel.is_row_selected(r) {
                panel.select_only(r);
                selection_changed = true;
            }
            drag_started = true;
        }
        if bg_resp.clicked() || bg_resp.secondary_clicked() || bg_resp.double_clicked() || bg_resp.drag_started() {
            clicked_any = true;
        }
        if bg_resp.double_clicked() {
            if let Some(r) = hit_row {
                activated = Some(r);
            }
        } else if bg_resp.clicked() || (bg_resp.secondary_clicked()) {
            let secondary = bg_resp.secondary_clicked();
            match hit_row {
                Some(r) => {
                    if secondary {
                        if !panel.is_row_selected(r) {
                            panel.select_only(r);
                        } else {
                            panel.focused_row = Some(r);
                        }
                    } else if modifiers.shift {
                        panel.select_range_to(r, modifiers.command);
                    } else if modifiers.command {
                        let v = !panel.is_row_selected(r);
                        panel.set_row_selected(r, v);
                        panel.focused_row = Some(r);
                        panel.anchor_row = Some(r);
                    } else {
                        panel.select_only(r);
                    }
                    panel.scroll_to_focused = false;
                }
                None => {
                    if !modifiers.command && !modifiers.shift {
                        panel.clear_selection();
                    }
                }
            }
            selection_changed = true;
        }
        // Rubber band selection from empty space.
        let band_from_empty =
            if bg_resp.drag_started_by(egui::PointerButton::Primary) { panel.lv.press_row.is_none() } else { hit_row.is_none() };
        if bg_resp.drag_started()
            && band_from_empty
            && let Some(p) = pointer.press_origin()
        {
            panel.lv.band_start = Some(p - origin.to_vec2());
        }
        if let Some(start) = panel.lv.band_start {
            if pointer.primary_down() {
                if let Some(cur) = pointer.latest_pos() {
                    let a = start + origin.to_vec2();
                    let band = Rect::from_two_pos(a, cur);
                    painter.rect_filled(band, 0.0, Color32::from_rgba_unmultiplied(0x00, 0x66, 0xCC, 40));
                    painter.rect_stroke(band, 0.0, Stroke::new(1.0, Color32::from_rgb(0x00, 0x66, 0xCC)), StrokeKind::Inside);
                    if panel.lv.band_base.is_empty() {
                        let base = if modifiers.command { panel.selected.clone() } else { vec![false; panel.selected.len()] };
                        panel.lv.band_base = base;
                    }
                    let base = std::mem::take(&mut panel_lv_mut(panel).band_base);
                    for row in 0..n {
                        let c = cell_rect(row, origin);
                        let r = match mode {
                            ViewMode::Details => {
                                let name_w = visible_cols.first().map(|&c| panel.columns[c].width).unwrap_or(160.0);
                                Rect::from_min_max(c.min, pos2(c.min.x + name_w, c.max.y))
                            }
                            _ => c,
                        };
                        if let Some(item) = panel.item_of_row(row) {
                            let inside = r.intersects(band);
                            panel.selected[item] = if inside {
                                !base.get(item).copied().unwrap_or(false) || !modifiers.command
                            } else {
                                base.get(item).copied().unwrap_or(false)
                            };
                            if inside && !modifiers.command {
                                panel.selected[item] = true;
                            }
                        }
                    }
                    panel_lv_mut(panel).band_base = base;
                    selection_changed = true;
                    ui.ctx().request_repaint();
                }
            } else {
                let lv = panel_lv_mut(panel);
                lv.band_start = None;
                lv.band_base.clear();
            }
        }
        bg_resp
    });

    let scroll_x = sa.state.clamped_offset().x;
    let body_resp = sa.inner;
    {
        let lv = panel_lv_mut(panel);
        lv.scroll_x = scroll_x;
        lv.page_rows = ((body_rect.height() - 16.0) / ROW_H).floor().max(1.0) as usize;
        lv.per_line = per_line.max(1);
        lv.per_column = per_column.max(1);
    }
    if let Some(r) = activated {
        out.activated = Some(r);
    }

    // ---- header (Details) ----
    if mode == ViewMode::Details {
        let hdr = Rect::from_min_size(inner.min, vec2(inner.width(), HEADER_H));
        out.header = Some(header(ui, hdr, panel, scroll_x, id));
        if out.header.as_ref().is_some_and(|r| r.clicked() || r.secondary_clicked()) {
            clicked_any = true;
        }
    }

    out.clicked = clicked_any;
    out.selection_changed = selection_changed;
    out.rename_commit = rename_commit;
    out.drag_started = drag_started;
    out.hit_row = hit_row_out;
    out.body = Some(body_resp);
    out
}

fn panel_lv_mut(panel: &mut Panel) -> &mut ListViewState {
    &mut panel.lv
}

/// Draws the header, handles sort clicks, resize and reorder.
fn header(ui: &mut Ui, rect: Rect, panel: &mut Panel, scroll_x: f32, id: Id) -> Response {
    let painter = ui.painter().with_clip_rect(rect.intersect(ui.clip_rect()));
    painter.rect_filled(rect, 0.0, WINDOW);
    painter.hline(rect.x_range(), rect.max.y - 0.5, Stroke::new(1.0, HEADER_SEP));
    let hdr_resp = ui.interact(rect, id.with("hdr"), Sense::click());
    let visible = panel.visible_columns();
    let mut x = rect.min.x - scroll_x;
    let mut sort_click: Option<crate::folder::ColKey> = None;
    let mut resize: Option<(usize, f32)> = None;
    let mut col_rects = Vec::new();
    for &c in &visible {
        let col = panel.columns[c].clone();
        let r = Rect::from_min_size(pos2(x, rect.min.y), vec2(col.width, HEADER_H));
        col_rects.push((c, r));
        x += col.width;
    }
    let dragging_col = panel.lv.col_drag;
    for &(c, r) in &col_rects {
        let col = panel.columns[c].clone();
        let resp = ui.interact(r.intersect(rect), id.with(("col", c)), Sense::click_and_drag());
        // Resize grip
        let grip = Rect::from_min_max(pos2(r.max.x - 4.0, r.min.y), pos2(r.max.x + 4.0, r.max.y));
        let grip_resp = ui.interact(grip.intersect(rect), id.with(("grip", c)), Sense::drag());
        if grip_resp.hovered() || grip_resp.dragged() {
            ui.ctx().set_cursor_icon(CursorIcon::ResizeColumn);
        }
        if grip_resp.dragged() {
            resize = Some((c, (col.width + grip_resp.drag_delta().x).max(20.0)));
        }
        let hot = resp.hovered() && !grip_resp.hovered();
        let pressed = resp.is_pointer_button_down_on() && !grip_resp.dragged();
        if pressed {
            painter.rect_filled(r, 0.0, HEADER_PRESSED);
        } else if hot {
            painter.rect_filled(r, 0.0, HEADER_HOT);
            painter.rect_stroke(r, 0.0, Stroke::new(1.0, HEADER_HOT_BORDER), StrokeKind::Inside);
        }
        painter.vline(r.max.x - 0.5, r.y_range(), Stroke::new(1.0, HEADER_SEP));
        let label = panel.col_name(col.prop);
        let right = col.prop.std().is_some_and(|p| format::is_size_prop(p) || matches!(p, PropId::NumSubDirs | PropId::NumSubFiles));
        let tclip = r.shrink2(vec2(4.0, 0.0));
        if right {
            painter.with_clip_rect(tclip.intersect(rect)).text(
                pos2(r.max.x - 6.0, r.center().y + 1.0),
                Align2::RIGHT_CENTER,
                label,
                font(),
                TEXT,
            );
        } else {
            painter.with_clip_rect(tclip.intersect(rect)).text(
                pos2(r.min.x + 6.0, r.center().y + 1.0),
                Align2::LEFT_CENTER,
                label,
                font(),
                TEXT,
            );
        }
        if panel.sort == Some(col.prop) {
            // Windows 10 header: small chevron at the top center.
            let cx = r.center().x;
            let y = r.min.y + 3.5;
            let col_arrow = Color32::from_rgb(0x60, 0x60, 0x60);
            let pts = if panel.ascending {
                [pos2(cx - 4.0, y + 3.0), pos2(cx, y - 0.5), pos2(cx + 4.0, y + 3.0)]
            } else {
                [pos2(cx - 4.0, y - 0.5), pos2(cx, y + 3.0), pos2(cx + 4.0, y - 0.5)]
            };
            painter.line(pts.to_vec(), Stroke::new(1.0, col_arrow));
        }
        if resp.drag_started()
            && !grip_resp.dragged()
            && !grip_resp.hovered()
            && c != 0
            && let Some(p) = resp.interact_pointer_pos()
        {
            panel.lv.col_drag = Some((c, p.x - r.min.x));
        }
        if resp.clicked() && dragging_col.is_none() {
            sort_click = Some(col.prop);
        }
    }
    // Column reorder drag
    if let Some((c, grab)) = panel.lv.col_drag {
        let pointer = ui.ctx().input(|i| i.pointer.clone());
        if let Some(p) = pointer.latest_pos() {
            let w = panel.columns[c].width;
            let ghost = Rect::from_min_size(pos2(p.x - grab, rect.min.y), vec2(w, HEADER_H));
            painter.rect_filled(ghost, 0.0, Color32::from_rgba_unmultiplied(0x99, 0xD1, 0xFF, 120));
            painter.text(
                pos2(ghost.min.x + 6.0, ghost.center().y),
                Align2::LEFT_CENTER,
                panel.col_name(panel.columns[c].prop),
                font(),
                TEXT,
            );
            ui.ctx().request_repaint();
            if !pointer.primary_down() {
                // Drop: find target position by pointer x
                let mut target = None;
                for &(c2, r) in &col_rects {
                    if p.x < r.center().x {
                        target = Some(c2);
                        break;
                    }
                }
                let col = panel.columns.remove(c);
                let ins = match target {
                    Some(t) => {
                        let t = if t > c { t - 1 } else { t };
                        t.max(1)
                    }
                    None => panel.columns.len(),
                };
                panel.columns.insert(ins.min(panel.columns.len()), col);
                panel.lv.col_drag = None;
                panel.save_columns_into_settings_cache();
            }
        } else if !pointer.primary_down() {
            panel.lv.col_drag = None;
        }
    }
    if let Some((c, w)) = resize {
        panel.columns[c].width = w;
        panel.save_columns_into_settings_cache();
    }
    if let Some(p) = sort_click {
        panel.sort_by(Some(p));
        panel.save_columns_into_settings_cache();
    }
    hdr_resp
}

/// Dotted focus rectangle (DrawFocusRect).
fn dotted_rect(p: &egui::Painter, r: Rect, color: Color32) {
    let st = Stroke::new(1.0, color);
    let r = r.shrink(0.5);
    let mut x = r.min.x;
    while x < r.max.x {
        p.hline(x..=(x + 1.0).min(r.max.x), r.min.y, st);
        p.hline(x..=(x + 1.0).min(r.max.x), r.max.y, st);
        x += 2.0;
    }
    let mut y = r.min.y;
    while y < r.max.y {
        p.vline(r.min.x, y..=(y + 1.0).min(r.max.y), st);
        p.vline(r.max.x, y..=(y + 1.0).min(r.max.y), st);
        y += 2.0;
    }
}

/// Shortens `s` with "..." to fit `width` pixels (LVS end ellipsis).
pub fn elide(p: &egui::Painter, s: &str, width: f32) -> String {
    let f = font();
    let full = p.layout_no_wrap(s.to_string(), f.clone(), TEXT).size().x;
    if full <= width || width <= 0.0 {
        return s.to_string();
    }
    let chars: Vec<char> = s.chars().collect();
    let (mut lo, mut hi) = (0usize, chars.len());
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        let t: String = chars[..mid].iter().collect::<String>() + "...";
        if p.layout_no_wrap(t, f.clone(), TEXT).size().x <= width {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    chars[..lo].iter().collect::<String>() + "..."
}

/// Row reached by a navigation key (PanelKey.cpp / list view keyboard behaviour).
pub fn nav_target(panel: &Panel, key: egui::Key) -> Option<usize> {
    let n = panel.num_rows();
    if n == 0 {
        return None;
    }
    let cur = panel.focused_row.unwrap_or(0);
    let lv = &panel.lv;
    let mode = panel.view_mode;
    let (vert_step, horz_step) = match mode {
        ViewMode::Details => (1, 0),
        ViewMode::LargeIcons | ViewMode::SmallIcons => (lv.per_line.max(1), 1),
        ViewMode::List => (1, lv.per_column.max(1)),
    };
    let t = match key {
        egui::Key::ArrowUp => cur.saturating_sub(vert_step),
        egui::Key::ArrowDown => (cur + vert_step).min(n - 1),
        egui::Key::ArrowLeft if horz_step > 0 => cur.saturating_sub(horz_step),
        egui::Key::ArrowRight if horz_step > 0 => (cur + horz_step).min(n - 1),
        egui::Key::Home => 0,
        egui::Key::End => n - 1,
        egui::Key::PageUp => {
            cur.saturating_sub(lv.page_rows.max(1).saturating_sub(1).max(1) * if mode == ViewMode::Details { 1 } else { vert_step })
        }
        egui::Key::PageDown => {
            (cur + lv.page_rows.max(1).saturating_sub(1).max(1) * if mode == ViewMode::Details { 1 } else { vert_step }).min(n - 1)
        }
        _ => return None,
    };
    if panel.focused_row.is_none() { Some(0) } else { Some(t) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::Settings;

    #[test]
    fn navigation_keys() {
        let d = std::env::temp_dir().join(format!("rustyzip-lv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        for i in 0..30 {
            std::fs::write(d.join(format!("f{i:02}.txt")), b"x").unwrap();
        }
        let s = Settings::default();
        let mut p = Panel::new(&d.to_string_lossy(), &s, ViewMode::Details);
        p.lv.page_rows = 10;
        assert_eq!(nav_target(&p, egui::Key::End), Some(29));
        p.focused_row = Some(5);
        assert_eq!(nav_target(&p, egui::Key::PageDown), Some(14));
        assert_eq!(nav_target(&p, egui::Key::ArrowLeft), None);
        p.view_mode = ViewMode::LargeIcons;
        p.lv.per_line = 4;
        assert_eq!(nav_target(&p, egui::Key::ArrowDown), Some(9));
        assert_eq!(nav_target(&p, egui::Key::ArrowRight), Some(6));
        let _ = std::fs::remove_dir_all(&d);
    }
}
