//! Persistent settings. Port of 7z2606-src/CPP/7zip/UI/FileManager/ViewSettings.cpp
//! (window placement, panels, list mode, column info per folder type, folder history,
//! fast folders = Favorites, toolbars mask), RegistryUtils.cpp (Settings page options) and
//! UI/Common/ZipRegistry.cpp (last compress / extract options). Stored as JSON in
//! `~/Library/Application Support/RustyZip/settings.json` instead of the registry.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::compress_logic::FormatOptions;
use crate::ops::{CompressNtOptions, CompressPathMode, ExtractPathMode, OverwriteMode, UpdateMode};

/// One column (CColumnInfo).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ColumnInfo {
    /// kpid value.
    pub prop: u32,
    pub visible: bool,
    pub width: f32,
}

/// Columns of one folder type (CListViewInfo).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct ListViewInfo {
    /// Columns in display order.
    pub columns: Vec<ColumnInfo>,
    /// Sort column (kpid), None = unsorted.
    pub sort_prop: Option<u32>,
    pub ascending: bool,
}

/// List view modes (IDM_VIEW_LARGE_ICONS..IDM_VIEW_DETAILS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ViewMode {
    LargeIcons,
    SmallIcons,
    List,
    #[default]
    Details,
}

impl ViewMode {
    pub fn from_index(i: usize) -> ViewMode {
        match i {
            0 => ViewMode::LargeIcons,
            1 => ViewMode::SmallIcons,
            2 => ViewMode::List,
            _ => ViewMode::Details,
        }
    }
}

/// Window placement (kPositionValueName / CWindowInfo).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WindowInfo {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
    pub maximized: bool,
    pub num_panels: u32,
    pub current_panel: u32,
    /// Width of the left panel in 2-panel mode (fraction 0..1).
    pub split_pos: f32,
}

impl Default for WindowInfo {
    fn default() -> Self {
        WindowInfo { x: -1.0, y: -1.0, width: 900.0, height: 600.0, maximized: false, num_panels: 1, current_panel: 0, split_pos: 0.5 }
    }
}

/// Options of the "Settings" page (RegistryUtils.cpp).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FmOptions {
    pub show_dots: bool,
    pub show_real_file_icons: bool,
    pub full_row: bool,
    pub show_grid: bool,
    pub single_click: bool,
    pub alternative_selection: bool,
    pub show_system_menu: bool,
    pub large_pages: bool,
    /// "Maximum amount of RAM memory usage allowed to unpack archives" (GB), None = not set.
    pub mem_limit_gb: Option<u32>,
    /// Folders page: 0 = system temp, 1 = current, 2 = specified.
    pub work_dir_mode: u32,
    pub work_dir_path: String,
    pub work_dir_removable_only: bool,
    /// Editor page.
    pub viewer: String,
    pub editor: String,
    pub diff: String,
    /// The version control folder (registry value `7vc` of the File Manager,
    /// ReadReg_VerCtrlPath). Like 7-Zip it has no UI: set it in settings.json. Together with
    /// `diff` it shows the hidden "Ver ..." File menu commands (ver_ctrl.rs).
    pub ver_ctrl_path: String,
}

impl Default for FmOptions {
    fn default() -> Self {
        FmOptions {
            show_dots: false,
            show_real_file_icons: false,
            full_row: false,
            show_grid: false,
            single_click: false,
            alternative_selection: false,
            show_system_menu: false,
            large_pages: false,
            mem_limit_gb: None,
            work_dir_mode: 0,
            work_dir_path: String::new(),
            work_dir_removable_only: true,
            viewer: String::new(),
            editor: String::new(),
            diff: String::new(),
            ver_ctrl_path: String::new(),
        }
    }
}

/// Last options of the Add dialog (NCompression::CInfo).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CompressInfo {
    pub arc_type: String,
    pub arc_paths: Vec<String>,
    pub formats: Vec<FormatOptions>,
    pub level: u32,
    pub show_password: bool,
    pub encrypt_headers: bool,
    pub update_mode: UpdateMode,
    pub path_mode: CompressPathMode,
    pub nt: CompressNtOptions,
    pub compress_shared: bool,
    pub delete_after: bool,
}

impl Default for CompressInfo {
    fn default() -> Self {
        CompressInfo {
            arc_type: "7z".into(),
            arc_paths: Vec::new(),
            formats: Vec::new(),
            level: 5,
            show_password: false,
            encrypt_headers: false,
            update_mode: UpdateMode::Add,
            path_mode: CompressPathMode::Relative,
            nt: CompressNtOptions::default(),
            compress_shared: false,
            delete_after: false,
        }
    }
}

/// Last options of the Extract dialog (NExtract::CInfo).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExtractInfo {
    pub paths: Vec<String>,
    pub path_mode: ExtractPathMode,
    pub overwrite: OverwriteMode,
    pub split_dest: bool,
    pub elim_dup: bool,
    pub nt_security: bool,
    pub show_password: bool,
}

impl Default for ExtractInfo {
    fn default() -> Self {
        ExtractInfo {
            paths: Vec::new(),
            path_mode: ExtractPathMode::Full,
            overwrite: OverwriteMode::Ask,
            split_dest: true,
            elim_dup: false,
            nt_security: false,
            show_password: false,
        }
    }
}

/// Toolbar options (ReadToolbarsMask, default kDefaultToolbarMask = labels + standard + archive).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ToolbarOptions {
    pub show_archive: bool,
    pub show_standard: bool,
    pub large_buttons: bool,
    pub show_text: bool,
}

impl Default for ToolbarOptions {
    fn default() -> Self {
        ToolbarOptions { show_archive: true, show_standard: true, large_buttons: false, show_text: true }
    }
}

/// Everything persisted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub window: WindowInfo,
    /// Panel paths (kPanelPathValueName + index).
    pub panel_paths: Vec<String>,
    pub list_modes: Vec<ViewMode>,
    /// Flat view inside archives per panel (ReadFlatView / SaveFlatView: _flatModeForArc).
    pub flat_views: Vec<bool>,
    /// Column settings per folder type id.
    pub columns: BTreeMap<String, ListViewInfo>,
    pub toolbars: ToolbarOptions,
    /// Favorites (FolderShortcuts): 10 slots.
    pub favorites: Vec<String>,
    pub folder_history: Vec<String>,
    pub copy_history: Vec<String>,
    pub options: FmOptions,
    pub compress: CompressInfo,
    pub extract: ExtractInfo,
    pub timestamp_level: i32,
    pub auto_refresh: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            window: WindowInfo::default(),
            panel_paths: Vec::new(),
            list_modes: vec![ViewMode::Details, ViewMode::Details],
            flat_views: vec![false, false],
            columns: BTreeMap::new(),
            toolbars: ToolbarOptions::default(),
            favorites: vec![String::new(); 10],
            folder_history: Vec::new(),
            copy_history: Vec::new(),
            options: FmOptions::default(),
            compress: CompressInfo::default(),
            extract: ExtractInfo::default(),
            timestamp_level: crate::format::TS_LEVEL_MIN,
            auto_refresh: true,
        }
    }
}

/// kFolderHistory max size (CFastFolders / CFolderHistory: 100 items).
pub const MAX_FOLDER_HISTORY: usize = 100;

impl Settings {
    pub fn path() -> PathBuf {
        dirs::data_dir().unwrap_or_else(|| PathBuf::from(".")).join("RustyZip").join("settings.json")
    }

    pub fn load() -> Settings {
        Self::load_from(&Self::path())
    }

    pub fn load_from(path: &std::path::Path) -> Settings {
        let mut s: Settings = std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        s.favorites.resize(10, String::new());
        s
    }

    pub fn save(&self) {
        let _ = self.save_to(&Self::path());
    }

    pub fn save_to(&self, path: &std::path::Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let data = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, data)?;
        std::fs::rename(&tmp, path)
    }

    /// CFolderHistory::AddString: most recent first, no duplicates.
    pub fn add_folder_history(&mut self, path: &str) {
        if path.is_empty() {
            return;
        }
        self.folder_history.retain(|p| p != path);
        self.folder_history.insert(0, path.to_string());
        self.folder_history.truncate(MAX_FOLDER_HISTORY);
    }

    /// Copy-dialog path history (kCopyHistory, 20 items).
    pub fn add_copy_history(&mut self, path: &str) {
        self.copy_history.retain(|p| p != path);
        self.copy_history.insert(0, path.to_string());
        self.copy_history.truncate(20);
    }
}

/// Adds to a "most recent first" list with a limit (CompressDialog / ExtractDialog history).
pub fn push_history(list: &mut Vec<String>, item: &str, max: usize) {
    if item.is_empty() {
        return;
    }
    list.retain(|p| p != item);
    list.insert(0, item.to_string());
    list.truncate(max);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let mut s = Settings::default();
        s.window.width = 1234.0;
        s.favorites[3] = "/Users/test/".into();
        s.add_folder_history("/a/");
        s.add_folder_history("/b/");
        s.add_folder_history("/a/");
        assert_eq!(s.folder_history, vec!["/a/", "/b/"]);
        s.columns.insert(
            "FSFolder".into(),
            ListViewInfo { columns: vec![ColumnInfo { prop: 4, visible: true, width: 200.0 }], sort_prop: Some(7), ascending: false },
        );
        s.compress.formats.push(FormatOptions { format: "7z".into(), level: 9, ..Default::default() });
        let p = std::env::temp_dir().join(format!("rustyzip-settings-{}.json", std::process::id()));
        s.save_to(&p).unwrap();
        let t = Settings::load_from(&p);
        assert_eq!(s, t);
        let _ = std::fs::remove_file(&p);
        // Missing / corrupt file -> defaults.
        let d = Settings::load_from(std::path::Path::new("/nonexistent/x.json"));
        assert_eq!(d.favorites.len(), 10);
        assert!(d.toolbars.show_text && !d.toolbars.large_buttons);
    }
}
