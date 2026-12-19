//! RustyZip File Manager entry point. Port of 7z2606-src/CPP/7zip/UI/FileManager/FM.cpp
//! (WinMain: command line `7zFM.exe [path]`, window placement restore, main window creation).

mod app;
mod arc_folder;
mod compress_logic;
mod dialogs;
mod drag_out;
mod engine;
mod folder;
mod format;
mod fs_folder;
mod fs_ops;
mod icons;
mod listview;
mod macos;
mod menu;
mod ops;
mod panel;
mod progress;
mod root_folder;
mod settings;
mod statusbar;
mod theme;
mod toolbar;
mod ver_ctrl;
mod widgets;

pub use folder::{ArchiveFolder, ArchiveOpener, Folder, set_archive_opener};
pub use ops::{ArchiveOps, OpUi, set_archive_ops};

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).filter(|a| !a.starts_with("-psn_")).collect();
    engine::install();
    macos::install_open_documents_handler();
    let settings = settings::Settings::load();
    let w = &settings.window;
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("RustyZip")
        .with_app_id("RustyZip")
        .with_inner_size([w.width.max(400.0), w.height.max(300.0)])
        .with_min_inner_size([300.0, 200.0])
        .with_drag_and_drop(true)
        .with_maximized(w.maximized);
    // Started by another instance: cascade from its window.
    let cascade = std::env::var(app::CASCADE_ENV).ok().and_then(|v| {
        let (x, y) = v.split_once(',')?;
        Some([x.trim().parse::<f32>().ok()? + 22.0, y.trim().parse::<f32>().ok()? + 22.0])
    });
    let has_pos = cascade.is_some() || (w.x >= 0.0 && w.y >= 0.0);
    if let Some(p) = cascade {
        viewport = viewport.with_position(p).with_maximized(false);
    } else if has_pos {
        viewport = viewport.with_position([w.x, w.y]);
    }
    if let Some(icon) = icons::app_icon_data() {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions { viewport, centered: !has_pos, ..Default::default() };
    eframe::run_native(
        "RustyZip",
        options,
        Box::new(move |cc| {
            macos::set_repaint_context(&cc.egui_ctx);
            macos::install_dock_menu();
            progress::set_context(&cc.egui_ctx);
            Ok(Box::new(app::App::new(&cc.egui_ctx, settings, args)))
        }),
    )
}
