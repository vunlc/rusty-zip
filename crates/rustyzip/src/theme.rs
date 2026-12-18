//! Windows-classic look (Windows 10 "Aero Lite"-like colors used by 7zFM on Windows 10):
//! #F0F0F0 dialog chrome, white list views, #CCE8FF / #99D1FF selection, 1 px #ADADAD borders,
//! square corners, no shadows. Fonts: Tahoma (MS Shell Dlg) from the macOS supplemental fonts
//! when available, else egui's default font.

use egui::{Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Shadow, Stroke, TextStyle, Visuals};

pub const CHROME: Color32 = Color32::from_rgb(0xF0, 0xF0, 0xF0);
pub const WINDOW: Color32 = Color32::WHITE;
pub const TEXT: Color32 = Color32::BLACK;
pub const GRAY_TEXT: Color32 = Color32::from_rgb(0x6D, 0x6D, 0x6D);
pub const DISABLED_TEXT: Color32 = Color32::from_rgb(0xA0, 0xA0, 0xA0);
pub const BORDER: Color32 = Color32::from_rgb(0xAD, 0xAD, 0xAD);
pub const LIST_BORDER: Color32 = Color32::from_rgb(0x82, 0x87, 0x90);
pub const EDIT_BORDER: Color32 = Color32::from_rgb(0x7A, 0x7A, 0x7A);
pub const FOCUS_BORDER: Color32 = Color32::from_rgb(0x00, 0x78, 0xD7);
pub const SEL_BG: Color32 = Color32::from_rgb(0xCC, 0xE8, 0xFF);
pub const SEL_BORDER: Color32 = Color32::from_rgb(0x99, 0xD1, 0xFF);
pub const SEL_BG_INACTIVE: Color32 = Color32::from_rgb(0xD9, 0xD9, 0xD9);
pub const HOT_BG: Color32 = Color32::from_rgb(0xE5, 0xF3, 0xFF);
pub const HEADER_SEP: Color32 = Color32::from_rgb(0xE5, 0xE5, 0xE5);
pub const HEADER_HOT: Color32 = Color32::from_rgb(0xD9, 0xEB, 0xF9);
pub const HEADER_HOT_BORDER: Color32 = Color32::from_rgb(0xBC, 0xDC, 0xF4);
pub const HEADER_PRESSED: Color32 = Color32::from_rgb(0xBC, 0xDC, 0xF4);
pub const BUTTON_BG: Color32 = Color32::from_rgb(0xE1, 0xE1, 0xE1);
pub const BUTTON_HOT_BG: Color32 = Color32::from_rgb(0xE5, 0xF1, 0xFB);
pub const BUTTON_HOT_BORDER: Color32 = Color32::from_rgb(0x00, 0x78, 0xD7);
pub const BUTTON_PRESSED_BG: Color32 = Color32::from_rgb(0xCC, 0xE4, 0xF7);
pub const BUTTON_PRESSED_BORDER: Color32 = Color32::from_rgb(0x00, 0x54, 0x99);
pub const BUTTON_DISABLED_BG: Color32 = Color32::from_rgb(0xCC, 0xCC, 0xCC);
pub const BUTTON_DISABLED_BORDER: Color32 = Color32::from_rgb(0xBF, 0xBF, 0xBF);
pub const MENU_BAR_BG: Color32 = Color32::WHITE;
pub const MENU_BAR_HOT: Color32 = Color32::from_rgb(0xE5, 0xF3, 0xFF);
pub const MENU_BAR_HOT_BORDER: Color32 = Color32::from_rgb(0xCC, 0xE8, 0xFF);
pub const MENU_BG: Color32 = Color32::from_rgb(0xF2, 0xF2, 0xF2);
pub const MENU_BORDER: Color32 = Color32::from_rgb(0xCC, 0xCC, 0xCC);
pub const MENU_HOT: Color32 = Color32::from_rgb(0x91, 0xC9, 0xF7);
pub const MENU_SEP: Color32 = Color32::from_rgb(0xD7, 0xD7, 0xD7);
pub const TOOLBAR_HOT: Color32 = Color32::from_rgb(0xE5, 0xF3, 0xFF);
pub const TOOLBAR_HOT_BORDER: Color32 = Color32::from_rgb(0xCC, 0xE8, 0xFF);
pub const TOOLBAR_PRESSED: Color32 = Color32::from_rgb(0xCC, 0xE8, 0xFF);
pub const TOOLBAR_PRESSED_BORDER: Color32 = Color32::from_rgb(0x99, 0xD1, 0xFF);
pub const PROGRESS_FILL: Color32 = Color32::from_rgb(0x06, 0xB0, 0x25);
pub const PROGRESS_BG: Color32 = Color32::from_rgb(0xE6, 0xE6, 0xE6);
pub const PROGRESS_BORDER: Color32 = Color32::from_rgb(0xBC, 0xBC, 0xBC);
pub const GROUP_BORDER: Color32 = Color32::from_rgb(0xDC, 0xDC, 0xDC);
pub const LINK: Color32 = Color32::from_rgb(0x00, 0x66, 0xCC);

/// Base font size (MS Shell Dlg 8 pt / Segoe UI 9 pt at 96 DPI).
pub const FONT_SIZE: f32 = 12.0;

/// Dialog units -> points (average char width 6 px, height 13 px for MS Shell Dlg 8).
pub const DLU_X: f32 = 1.5;
pub const DLU_Y: f32 = 1.625;

pub fn font() -> FontId {
    FontId::proportional(FONT_SIZE)
}

/// Loads Tahoma (the classic Windows UI font) when available.
fn install_fonts(ctx: &egui::Context) {
    let mut defs = FontDefinitions::default();
    let candidates = [
        "/System/Library/Fonts/Supplemental/Tahoma.ttf",
        "/Library/Fonts/Tahoma.ttf",
        "/System/Library/Fonts/Supplemental/Microsoft Sans Serif.ttf",
    ];
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            defs.font_data.insert("winui".to_owned(), std::sync::Arc::new(FontData::from_owned(bytes)));
            if let Some(f) = defs.families.get_mut(&FontFamily::Proportional) {
                f.insert(0, "winui".to_owned());
            }
            break;
        }
    }
    // Wide Unicode coverage for file names (CJK etc.) as a fallback.
    for path in ["/System/Library/Fonts/Supplemental/Arial Unicode.ttf", "/Library/Fonts/Arial Unicode.ttf"] {
        if let Ok(bytes) = std::fs::read(path) {
            defs.font_data.insert("unicode".to_owned(), std::sync::Arc::new(FontData::from_owned(bytes)));
            if let Some(f) = defs.families.get_mut(&FontFamily::Proportional) {
                f.push("unicode".to_owned());
            }
            break;
        }
    }
    ctx.set_fonts(defs);
}

/// Applies the Windows look to the context.
pub fn apply(ctx: &egui::Context) {
    install_fonts(ctx);
    ctx.set_theme(egui::Theme::Light);
    ctx.all_styles_mut(|style| {
        style.text_styles = [
            (TextStyle::Small, FontId::proportional(FONT_SIZE - 1.0)),
            (TextStyle::Body, FontId::proportional(FONT_SIZE)),
            (TextStyle::Button, FontId::proportional(FONT_SIZE)),
            (TextStyle::Heading, FontId::proportional(FONT_SIZE + 2.0)),
            (TextStyle::Monospace, FontId::monospace(FONT_SIZE)),
        ]
        .into();
        style.spacing.item_spacing = egui::vec2(6.0, 4.0);
        style.spacing.button_padding = egui::vec2(6.0, 2.0);
        style.spacing.interact_size = egui::vec2(20.0, 20.0);
        style.spacing.menu_margin = Margin::same(2);
        style.spacing.window_margin = Margin::same(0);
        style.spacing.scroll = egui::style::ScrollStyle::solid();
        style.spacing.scroll.bar_width = 14.0;
        style.spacing.scroll.handle_min_length = 16.0;
        style.spacing.scroll.bar_inner_margin = 0.0;
        style.spacing.scroll.bar_outer_margin = 0.0;
        style.interaction.selectable_labels = false;
        style.interaction.tooltip_delay = 0.6;
        style.animation_time = 0.0;
        let v = &mut style.visuals;
        *v = Visuals::light();
        v.window_fill = CHROME;
        v.panel_fill = CHROME;
        v.faint_bg_color = CHROME;
        v.extreme_bg_color = WINDOW;
        v.window_corner_radius = CornerRadius::ZERO;
        v.menu_corner_radius = CornerRadius::ZERO;
        v.window_shadow = Shadow::NONE;
        v.popup_shadow = Shadow { offset: [2, 2], blur: 4, spread: 0, color: Color32::from_black_alpha(40) };
        v.window_stroke = Stroke::new(1.0, MENU_BORDER);
        v.selection.bg_fill = Color32::from_rgb(0x00, 0x78, 0xD7);
        v.selection.stroke = Stroke::new(1.0, Color32::WHITE);
        v.hyperlink_color = LINK;
        v.text_cursor.stroke = Stroke::new(1.0, TEXT);
        v.indent_has_left_vline = false;
        v.button_frame = true;
        for w in [
            &mut v.widgets.noninteractive,
            &mut v.widgets.inactive,
            &mut v.widgets.hovered,
            &mut v.widgets.active,
            &mut v.widgets.open,
        ] {
            w.corner_radius = CornerRadius::ZERO;
            w.expansion = 0.0;
            w.fg_stroke = Stroke::new(1.0, TEXT);
        }
        v.widgets.noninteractive.bg_fill = CHROME;
        v.widgets.noninteractive.weak_bg_fill = CHROME;
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, GROUP_BORDER);
        v.widgets.inactive.bg_fill = BUTTON_BG;
        v.widgets.inactive.weak_bg_fill = BUTTON_BG;
        v.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER);
        v.widgets.hovered.bg_fill = BUTTON_HOT_BG;
        v.widgets.hovered.weak_bg_fill = BUTTON_HOT_BG;
        v.widgets.hovered.bg_stroke = Stroke::new(1.0, BUTTON_HOT_BORDER);
        v.widgets.active.bg_fill = BUTTON_PRESSED_BG;
        v.widgets.active.weak_bg_fill = BUTTON_PRESSED_BG;
        v.widgets.active.bg_stroke = Stroke::new(1.0, BUTTON_PRESSED_BORDER);
        v.widgets.open.bg_fill = BUTTON_PRESSED_BG;
        v.widgets.open.weak_bg_fill = BUTTON_PRESSED_BG;
        v.widgets.open.bg_stroke = Stroke::new(1.0, BUTTON_PRESSED_BORDER);
    });
}

/// Frame for popup menus (Windows 10 menu: light gray, 1 px border).
pub fn menu_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(MENU_BG)
        .stroke(Stroke::new(1.0, MENU_BORDER))
        .inner_margin(Margin::same(2))
        .shadow(Shadow { offset: [2, 2], blur: 4, spread: 0, color: Color32::from_black_alpha(50) })
}
