//! Main menu and context menu. Port of 7z2606-src/CPP/7zip/UI/FileManager/resource.rc
//! (IDM_MENU), MyLoadMenu.cpp (OnMenuActivating: checked / disabled states, Favorites menu,
//! time popup, CFileMenu::Load rules) and PanelMenu.cpp (context menu = file menu items).

use egui::containers::menu::{MenuButton, MenuConfig, SubMenu};
use egui::{Align2, Color32, Response, Sense, Stroke, Ui, pos2, vec2};
use sz_core::PropId;

use crate::format;
use crate::ops::HashMethod;
use crate::settings::ViewMode;
use crate::theme::*;
use crate::ver_ctrl::VerCtrlCmd;
use crate::widgets::strip_amp;

/// Menu / toolbar / keyboard commands (IDM_* identifiers).
#[derive(Debug, Clone, PartialEq)]
pub enum Cmd {
    // File
    Open,
    OpenInside,
    OpenInsideOne,
    OpenInsideParser,
    OpenOutside,
    FileView,
    FileEdit,
    Rename,
    CopyTo,
    MoveTo,
    Delete {
        to_trash: bool,
    },
    Split,
    Combine,
    Properties,
    Comment,
    Hash(HashMethod),
    Diff,
    CreateFolder,
    CreateFile,
    Link,
    AltStreams,
    Exit,
    /// IDM_VER_EDIT .. IDM_VER_DIFF (hidden, VerCtrl.cpp).
    VerCtrl(VerCtrlCmd),
    // Edit
    SelectAll,
    DeselectAll,
    InvertSelection,
    Select,
    Deselect,
    SelectByType,
    DeselectByType,
    // View
    ViewMode(ViewMode),
    Arrange(usize),
    FlatView,
    TwoPanels,
    TimeLevel(i32),
    TimeUtc,
    ArchiveToolbar,
    StandardToolbar,
    LargeButtons,
    ButtonsText,
    OpenRoot,
    OpenParent,
    FoldersHistory,
    Refresh,
    AutoRefresh,
    // Favorites
    AddToFavorites(usize),
    OpenFavorite(usize),
    // Tools
    Options,
    Benchmark,
    /// IDM_BENCHMARK2: Benchmark(totalMode = true).
    Benchmark2,
    DeleteTempFiles,
    // Help
    HelpContents,
    About,
    // Toolbar
    Add,
    Extract,
    Test,
}

/// State needed to build the menus (OnMenuActivating).
pub struct MenuState<'a> {
    pub view_mode: ViewMode,
    pub sort: Option<crate::folder::ColKey>,
    pub flat_view: bool,
    pub two_panels: bool,
    pub archive_toolbar: bool,
    pub standard_toolbar: bool,
    pub large_buttons: bool,
    pub buttons_text: bool,
    pub auto_refresh: bool,
    pub timestamp_level: i32,
    pub favorites: &'a [String],
    pub file: FileMenuState,
}

/// Inputs of CFileMenu::Load.
#[derive(Debug, Clone, Default)]
pub struct FileMenuState {
    pub is_fs_folder: bool,
    pub num_items: usize,
    pub all_are_files: bool,
    pub read_only: bool,
    pub is_hash_folder: bool,
    pub alt_streams_supported: bool,
    pub diff_available: bool,
    /// The version control items for the selected file (CFileMenu::Load, g_Zvc_IDs); empty
    /// unless the Diff program and the 7vc folder are set.
    pub ver_ctrl: Vec<(VerCtrlCmd, &'static str)>,
}

const ITEM_H: f32 = 22.0;
const SEP_H: f32 = 7.0;
const GUTTER: f32 = 28.0;

#[derive(Clone, Copy, PartialEq)]
enum Check {
    None,
    Box(bool),
    Radio(bool),
}

/// Popup style for menus (MENU_BG frame, no rounding).
fn menu_config() -> MenuConfig {
    MenuConfig::new().style(|style: &mut egui::Style| {
        style.visuals.window_fill = MENU_BG;
        style.visuals.window_stroke = Stroke::new(1.0, MENU_BORDER);
        style.visuals.menu_corner_radius = egui::CornerRadius::ZERO;
        style.spacing.menu_margin = egui::Margin::same(2);
        style.spacing.item_spacing = vec2(0.0, 0.0);
        style.spacing.menu_spacing = 0.0;
        style.spacing.button_padding = vec2(0.0, 0.0);
    })
}

/// One menu item row: check gutter, text, right-aligned shortcut.
fn item_row(ui: &mut Ui, text: &str, shortcut: &str, enabled: bool, check: Check, submenu: bool) -> Response {
    let label = strip_amp(text);
    let tw = ui.painter().layout_no_wrap(label.clone(), font(), TEXT).size().x;
    let sw = if shortcut.is_empty() { 0.0 } else { ui.painter().layout_no_wrap(shortcut.to_string(), font(), TEXT).size().x + 30.0 };
    let need = GUTTER + tw + sw + 30.0;
    let (rect, resp) = ui.allocate_at_least(vec2(need.max(140.0), ITEM_H), if enabled { Sense::click() } else { Sense::hover() });
    let p = ui.painter();
    let hot = resp.hovered();
    if hot {
        let r = rect.shrink2(vec2(1.0, 0.0));
        p.rect_filled(r, 0.0, if enabled { MENU_HOT } else { Color32::from_rgb(0xE6, 0xE6, 0xE6) });
    }
    let col = if enabled { TEXT } else { DISABLED_TEXT };
    match check {
        Check::Box(true) => {
            let c = pos2(rect.min.x + GUTTER / 2.0, rect.center().y);
            p.line_segment([c + vec2(-4.0, 0.0), c + vec2(-1.5, 3.0)], Stroke::new(1.4, col));
            p.line_segment([c + vec2(-1.5, 3.0), c + vec2(4.0, -3.5)], Stroke::new(1.4, col));
        }
        Check::Radio(true) => {
            p.circle_filled(pos2(rect.min.x + GUTTER / 2.0, rect.center().y), 3.0, col);
        }
        _ => {}
    }
    p.text(pos2(rect.min.x + GUTTER + 4.0, rect.center().y), Align2::LEFT_CENTER, label, font(), col);
    if !shortcut.is_empty() {
        p.text(pos2(rect.max.x - 22.0, rect.center().y), Align2::RIGHT_CENTER, shortcut, font(), col);
    }
    if submenu {
        let c = pos2(rect.max.x - 10.0, rect.center().y);
        p.add(egui::Shape::convex_polygon(vec![c + vec2(-2.0, -4.0), c + vec2(2.0, 0.0), c + vec2(-2.0, 4.0)], col, Stroke::NONE));
    }
    resp
}

fn separator(ui: &mut Ui) {
    let (rect, _) = ui.allocate_at_least(vec2(40.0, SEP_H), Sense::hover());
    ui.painter().hline((rect.min.x + GUTTER)..=(rect.max.x - 2.0), rect.center().y, Stroke::new(1.0, MENU_SEP));
}

/// Menu item; returns true when chosen (and closes the menu).
fn mi(ui: &mut Ui, text: &str, enabled: bool) -> bool {
    mi_full(ui, text, enabled, Check::None)
}

fn mi_full(ui: &mut Ui, text: &str, enabled: bool, check: Check) -> bool {
    let (t, sc) = match text.split_once('\t') {
        Some((a, b)) => (a, b),
        None => (text, ""),
    };
    let r = item_row(ui, t, sc, enabled, check, false);
    if r.clicked() {
        ui.close();
        return true;
    }
    false
}

fn submenu<R>(ui: &mut Ui, text: &str, enabled: bool, content: impl FnOnce(&mut Ui) -> R) -> Option<R> {
    let resp = item_row(ui, text, "", enabled, Check::None, true);
    if !enabled {
        return None;
    }
    SubMenu::new().config(menu_config()).show(ui, &resp, content).map(|r| r.inner)
}

/// File menu items (also used as the context menu without "Exit").
pub fn file_menu_items(ui: &mut Ui, st: &FileMenuState, program_menu: bool, out: &mut Option<Cmd>) {
    let one_fs_file = st.is_fs_folder && st.num_items == 1 && st.all_are_files;
    let ro = st.read_only;
    let hash = st.is_hash_folder;
    let mut add = |ui: &mut Ui, text: &str, enabled: bool, cmd: Cmd| {
        if mi(ui, text, enabled) {
            *out = Some(cmd);
        }
    };
    add(ui, "&Open\tEnter", !hash, Cmd::Open);
    add(ui, "Open &Inside\tCtrl+PgDn", !hash, Cmd::OpenInside);
    add(ui, "Open Inside *", !hash, Cmd::OpenInsideOne);
    add(ui, "Open Inside #", !hash, Cmd::OpenInsideParser);
    add(ui, "Open O&utside\tShift+Enter", !hash, Cmd::OpenOutside);
    add(ui, "&View\tF3", !hash, Cmd::FileView);
    add(ui, "&Edit\tF4", !hash, Cmd::FileEdit);
    separator(ui);
    add(ui, "Rena&me\tF2", !ro, Cmd::Rename);
    add(ui, "&Copy To...\tF5", !hash, Cmd::CopyTo);
    add(ui, "&Move To...\tF6", !ro && !hash, Cmd::MoveTo);
    add(ui, "&Delete\tDel", !ro, Cmd::Delete { to_trash: true });
    separator(ui);
    add(ui, "&Split file...", one_fs_file, Cmd::Split);
    add(ui, "Com&bine files...", one_fs_file, Cmd::Combine);
    separator(ui);
    add(ui, "P&roperties\tAlt+Enter", true, Cmd::Properties);
    add(ui, "Comme&nt...\tCtrl+Z", !ro && !hash, Cmd::Comment);
    let mut chosen = None;
    submenu(ui, "CRC", true, |ui| {
        for m in HashMethod::MENU {
            if mi(ui, m.name(), true) {
                chosen = Some(Cmd::Hash(m));
            }
        }
    });
    if chosen.is_some() {
        *out = chosen;
    }
    if st.diff_available && mi(ui, "Di&ff", !hash) {
        *out = Some(Cmd::Diff);
    }
    separator(ui);
    if mi(ui, "Create Folder\tF7", !ro && !hash) {
        *out = Some(Cmd::CreateFolder);
    }
    if mi(ui, "Create File\tCtrl+N", !ro && !hash) {
        *out = Some(Cmd::CreateFile);
    }
    separator(ui);
    if mi(ui, "&Link...", st.num_items == 1 && !hash) {
        *out = Some(Cmd::Link);
    }
    if mi(ui, "&Alternate streams", st.alt_streams_supported) {
        *out = Some(Cmd::AltStreams);
    }
    if program_menu {
        separator(ui);
        if mi(ui, "E&xit\tAlt+F4", true) {
            *out = Some(Cmd::Exit);
        }
    }
    // CFileMenu::Load appends the version control items after the last item.
    for &(id, text) in &st.ver_ctrl {
        if mi(ui, text, true) {
            *out = Some(Cmd::VerCtrl(id));
        }
    }
}

/// The menu bar ("&File", "&Edit", "&View", "F&avorites", "&Tools", "&Help").
pub fn menu_bar(ui: &mut Ui, st: &MenuState) -> Option<Cmd> {
    let mut out: Option<Cmd> = None;
    let bar_style = |style: &mut egui::Style| {
        style.spacing.button_padding = vec2(7.0, 1.0);
        style.spacing.item_spacing = vec2(0.0, 0.0);
        let w = &mut style.visuals.widgets;
        w.inactive.weak_bg_fill = Color32::TRANSPARENT;
        w.inactive.bg_stroke = Stroke::NONE;
        w.hovered.weak_bg_fill = MENU_BAR_HOT;
        w.hovered.bg_stroke = Stroke::new(1.0, MENU_BAR_HOT_BORDER);
        w.open.weak_bg_fill = TOOLBAR_PRESSED;
        w.open.bg_stroke = Stroke::new(1.0, TOOLBAR_PRESSED_BORDER);
        w.active.weak_bg_fill = TOOLBAR_PRESSED;
        w.active.bg_stroke = Stroke::new(1.0, TOOLBAR_PRESSED_BORDER);
        for v in [&mut w.inactive, &mut w.hovered, &mut w.open, &mut w.active] {
            v.corner_radius = egui::CornerRadius::ZERO;
            v.fg_stroke = Stroke::new(1.0, TEXT);
            v.expansion = 0.0;
        }
        style.spacing.interact_size.y = 19.0;
    };
    egui::MenuBar::new().style(bar_style).config(menu_config()).ui(ui, |ui| {
        let top = |ui: &mut Ui, title: &str, content: &mut dyn FnMut(&mut Ui)| {
            let b = egui::Button::new(egui::RichText::new(strip_amp(title)).font(font()).color(TEXT)).min_size(vec2(0.0, 19.0));
            MenuButton::from_button(b).config(menu_config()).ui(ui, |ui| {
                ui.set_min_width(180.0);
                content(ui)
            });
        };
        top(ui, "&File", &mut |ui| file_menu_items(ui, &st.file, true, &mut out));
        top(ui, "&Edit", &mut |ui| {
            // MY_MFT_MENUBARBREAK: two columns
            ui.horizontal_top(|ui| {
                ui.vertical(|ui| {
                    ui.set_min_width(200.0);
                    if mi(ui, "Select &All\tShift+[Grey +]", true) {
                        out = Some(Cmd::SelectAll);
                    }
                    if mi(ui, "Deselect All\tShift+[Grey -]", true) {
                        out = Some(Cmd::DeselectAll);
                    }
                    if mi(ui, "&Invert Selection\tGrey *", true) {
                        out = Some(Cmd::InvertSelection);
                    }
                    if mi(ui, "Select...\tGrey +", true) {
                        out = Some(Cmd::Select);
                    }
                    if mi(ui, "Deselect...\tGrey -", true) {
                        out = Some(Cmd::Deselect);
                    }
                });
                let r = ui.min_rect();
                ui.painter().vline(r.max.x + 1.0, r.y_range(), Stroke::new(1.0, MENU_SEP));
                ui.add_space(3.0);
                ui.vertical(|ui| {
                    ui.set_min_width(200.0);
                    if mi(ui, "Select by Type\tAlt+[Grey+]", true) {
                        out = Some(Cmd::SelectByType);
                    }
                    if mi(ui, "Deselect by Type\tAlt+[Grey -]", true) {
                        out = Some(Cmd::DeselectByType);
                    }
                });
            });
        });
        top(ui, "&View", &mut |ui| {
            let modes = [
                ("Lar&ge Icons\tCtrl+1", ViewMode::LargeIcons),
                ("S&mall Icons\tCtrl+2", ViewMode::SmallIcons),
                ("&List\tCtrl+3", ViewMode::List),
                ("&Details\tCtrl+4", ViewMode::Details),
            ];
            for (t, m) in modes {
                if mi_full(ui, t, true, Check::Radio(st.view_mode == m)) {
                    out = Some(Cmd::ViewMode(m));
                }
            }
            separator(ui);
            let sort_idx = match st.sort.map(|k| k.std()) {
                Some(Some(PropId::Name)) => 0,
                Some(Some(PropId::Extension)) => 1,
                Some(Some(PropId::MTime)) => 2,
                Some(Some(PropId::Size)) => 3,
                None => 4,
                _ => 99,
            };
            for (i, t) in ["Name\tCtrl+F3", "Type\tCtrl+F4", "Date\tCtrl+F5", "Size\tCtrl+F6", "Unsorted\tCtrl+F7"].iter().enumerate() {
                if mi_full(ui, t, true, Check::Radio(sort_idx == i)) {
                    out = Some(Cmd::Arrange(i));
                }
            }
            separator(ui);
            if mi_full(ui, "Flat View", true, Check::Box(st.flat_view)) {
                out = Some(Cmd::FlatView);
            }
            if mi_full(ui, "&2 Panels\tF9", true, Check::Box(st.two_panels)) {
                out = Some(Cmd::TwoPanels);
            }
            // Time popup: title is the current date, items show the current time at each level.
            let now = sz_core::FileTime::from_system(std::time::SystemTime::now());
            let title = format::time_to_string(&now, format::TS_LEVEL_DAY);
            submenu(ui, &title, true, |ui| {
                for lvl in [format::TS_LEVEL_DAY, format::TS_LEVEL_MIN, format::TS_LEVEL_SEC, format::TS_LEVEL_NTFS, format::TS_LEVEL_NS] {
                    let s = format::time_to_string(&now, lvl);
                    if mi_full(ui, &s, true, Check::Radio(st.timestamp_level == lvl)) {
                        out = Some(Cmd::TimeLevel(lvl));
                    }
                }
                separator(ui);
                if mi_full(ui, "UTC", true, Check::Box(format::show_utc())) {
                    out = Some(Cmd::TimeUtc);
                }
            });
            submenu(ui, "Toolbars", true, |ui| {
                if mi_full(ui, "Archive Toolbar", true, Check::Box(st.archive_toolbar)) {
                    out = Some(Cmd::ArchiveToolbar);
                }
                if mi_full(ui, "Standard Toolbar", true, Check::Box(st.standard_toolbar)) {
                    out = Some(Cmd::StandardToolbar);
                }
                separator(ui);
                if mi_full(ui, "Large Buttons", true, Check::Box(st.large_buttons)) {
                    out = Some(Cmd::LargeButtons);
                }
                if mi_full(ui, "Show Buttons Text", true, Check::Box(st.buttons_text)) {
                    out = Some(Cmd::ButtonsText);
                }
            });
            if mi(ui, "Open Root Folder\t\\", true) {
                out = Some(Cmd::OpenRoot);
            }
            if mi(ui, "Up One Level\tBackspace", true) {
                out = Some(Cmd::OpenParent);
            }
            if mi(ui, "Folders History...\tAlt+F12", true) {
                out = Some(Cmd::FoldersHistory);
            }
            if mi(ui, "&Refresh\tCtrl+R", true) {
                out = Some(Cmd::Refresh);
            }
            if mi_full(ui, "Auto Refresh", true, Check::Box(st.auto_refresh)) {
                out = Some(Cmd::AutoRefresh);
            }
        });
        top(ui, "F&avorites", &mut |ui| {
            submenu(ui, "&Add folder to Favorites as", true, |ui| {
                for i in 0..10 {
                    if mi(ui, &format!("Bookmark {i}\tAlt+Shift+{i}"), true) {
                        out = Some(Cmd::AddToFavorites(i));
                    }
                }
            });
            separator(ui);
            for i in 0..10 {
                let path = st.favorites.get(i).map(|s| s.as_str()).unwrap_or("");
                let text = if path.is_empty() { "-".to_string() } else { shorten_favorite(path) };
                let text = format!("{}\tAlt+{i}", text.replace('&', "&&"));
                if mi(ui, &text, !path.is_empty()) {
                    out = Some(Cmd::OpenFavorite(i));
                }
            }
        });
        top(ui, "&Tools", &mut |ui| {
            if mi(ui, "&Options...", true) {
                out = Some(Cmd::Options);
            }
            separator(ui);
            if mi(ui, "&Benchmark", true) {
                out = Some(Cmd::Benchmark);
            }
            // IDM_BENCHMARK2 ("Benchmark 2"): shown only in "super mode" (Diff program set),
            // as CFileMenu::Load / MyChangeMenu treat it.
            if st.file.diff_available && mi(ui, "Benchmark 2", true) {
                out = Some(Cmd::Benchmark2);
            }
            separator(ui);
            if mi(ui, "Delete Temporary Files...", true) {
                out = Some(Cmd::DeleteTempFiles);
            }
        });
        top(ui, "&Help", &mut |ui| {
            if mi(ui, "&Contents...\tF1", true) {
                out = Some(Cmd::HelpContents);
            }
            separator(ui);
            if mi(ui, "&About RustyZip...", true) {
                out = Some(Cmd::About);
            }
        });
    });
    out
}

/// Context menu of the list header: list of columns with check marks (7-Zip shows the
/// "Columns" ListViewDialog via right-click on the header).
pub fn columns_menu(ui: &mut Ui, columns: &[(String, bool, bool)]) -> Option<usize> {
    let mut out = None;
    ui.set_min_width(160.0);
    for (i, (name, vis, is_name)) in columns.iter().enumerate() {
        if mi_full(ui, name, !*is_name, Check::Box(*vis)) {
            out = Some(i);
        }
    }
    out
}

/// Applies the menu popup style for context menus.
pub fn context_menu(resp: &Response, content: impl FnOnce(&mut Ui)) {
    let cfg = menu_config();
    egui::Popup::context_menu(resp)
        .style(|style: &mut egui::Style| {
            style.visuals.window_fill = MENU_BG;
            style.visuals.window_stroke = Stroke::new(1.0, MENU_BORDER);
            style.visuals.menu_corner_radius = egui::CornerRadius::ZERO;
            style.spacing.item_spacing = vec2(0.0, 0.0);
            style.spacing.menu_margin = egui::Margin::same(2);
        })
        .info(egui::UiStackInfo::new(egui::UiKind::Menu).with_tag_value(MenuConfig::MENU_CONFIG_TAG, cfg))
        .show(|ui| {
            ui.set_min_width(220.0);
            content(ui)
        });
}

/// Favorites menu text: paths longer than 100 characters keep the first 50 and the last 50
/// with " ... " between them (OnMenuActivating, k_MenuIndex_Bookmarks).
fn shorten_favorite(path: &str) -> String {
    const MAX: usize = 100;
    const FIRST: usize = MAX / 2;
    let chars: Vec<char> = path.chars().collect();
    if chars.len() <= MAX {
        return path.to_string();
    }
    let head: String = chars[..FIRST].iter().collect();
    let tail: String = chars[chars.len() - (MAX - FIRST)..].iter().collect();
    format!("{head} ... {tail}")
}

#[cfg(test)]
mod tests {
    #[test]
    fn favorite_text_is_shortened() {
        let long = "a".repeat(60) + &"b".repeat(60);
        let s = super::shorten_favorite(&long);
        assert_eq!(s, "a".repeat(50) + " ... " + &"b".repeat(50));
        assert_eq!(super::shorten_favorite("/x/y"), "/x/y");
    }
}
