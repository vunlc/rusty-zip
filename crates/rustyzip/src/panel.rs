//! One file panel. Port of 7z2606-src/CPP/7zip/UI/FileManager/Panel.cpp / Panel.h (folder,
//! parent folder links for archives, columns, list mode), PanelItems.cpp (InitColumns,
//! RefreshListCtrl with keeping the selection, GetItemSize), PanelSort.cpp (CompareItems:
//! folders first, sort column, name / prefix fallback, ascending toggling),
//! PanelSelect.cpp (select all / invert / by mask / by type), PanelFolderChange.cpp
//! (BindToPath, OpenParentFolder, OpenDrivesFolder, LoadFullPath) and PanelItemOpen.cpp
//! (OpenItem: folder / archive inside / outside).

use std::cmp::Ordering;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Instant;

use sz_core::{PropId, PropValue, SzError};

use crate::folder::{ColKey, DirStat, Folder, FolderKind, OpenJob};
use crate::format;
use crate::fs_folder::FsFolder;
use crate::root_folder::{COMPUTER_NAME, ComputerFolder, RootFolder};
use crate::settings::{ColumnInfo, ListViewInfo, Settings, ViewMode};

/// Display index of the ".." item (kParentIndex).
pub const PARENT_ROW: usize = usize::MAX;

/// A column (CPropColumn).
#[derive(Debug, Clone, PartialEq)]
pub struct Column {
    pub prop: ColKey,
    pub visible: bool,
    pub width: f32,
}

/// Link to the folder that contains an opened archive (CFolderLink).
pub struct ParentLink {
    pub folder: Box<dyn Folder>,
    /// Name of the archive item in `folder` (focused when returning).
    pub item_name: String,
    /// Path prefix shown in the address bar for the archive ("/dir/archive.zip/").
    pub path_prefix: String,
}

/// Result of activating an item.
pub enum OpenResult {
    /// Folder changed.
    Changed,
    /// Open the file with the default application.
    OpenOutside(PathBuf),
    /// The item is inside an archive; it must be extracted to a temp folder first.
    OpenOutsideFromArchive(usize),
    Error(String),
    Nothing,
}

/// Where an archive opened on a worker thread goes (the continuation of BindToPath /
/// OpenItem after CThreadArchiveOpen).
#[derive(Debug, Clone)]
pub enum OpenKind {
    /// BindToPath of `file` (+ folders `rest` inside the archive); `parent_dir` holds the file.
    Path { file: PathBuf, parent_dir: PathBuf, rest: Vec<String> },
    /// OpenItem of item `item` (`name`) of the current folder.
    Item { item: usize, name: String, prefix: String, inside_only: bool, generation: u64 },
}

/// An open waiting to be started as a progress job by the app.
pub struct PendingOpen {
    pub job: OpenJob,
    pub kind: OpenKind,
    pub title: String,
}

/// One panel.
pub struct Panel {
    pub folder: Box<dyn Folder>,
    pub parent_links: Vec<ParentLink>,
    pub columns: Vec<Column>,
    pub sort: Option<ColKey>,
    pub ascending: bool,
    /// Archive open to run on a worker thread (taken by the app each frame).
    pub pending_open: Option<PendingOpen>,
    /// Display order: item indices (PARENT_ROW for "..").
    pub rows: Vec<usize>,
    /// Selection by item index.
    pub selected: Vec<bool>,
    pub focused_row: Option<usize>,
    pub anchor_row: Option<usize>,
    pub view_mode: ViewMode,
    pub path_text: String,
    pub show_dots: bool,
    pub scroll_to_focused: bool,
    /// Folder sizes computed for selected directories (by name).
    pub dir_stats: HashMap<String, DirStat>,
    pending_stats: HashMap<String, mpsc::Receiver<DirStat>>,
    pub last_error: Option<String>,
    /// Inline rename editor: (item index, text, focus requested).
    pub rename: Option<(usize, String, bool)>,
    /// Incremental search (type-ahead).
    pub type_ahead: (String, Option<Instant>),
    /// Last modification time of the FS directory (auto refresh).
    pub dir_mtime: Option<std::time::SystemTime>,
    pub timestamp_level: i32,
    /// Generation counter, increased when the folder changes (resets scroll).
    pub generation: u64,
    /// Flat view for file-system folders (_flatModeForDisk).
    pub flat_disk: bool,
    /// Flat view inside archives (_flatModeForArc, saved in the settings).
    pub flat_arc: bool,
    /// List view geometry / interaction state.
    pub lv: crate::listview::ListViewState,
}

impl Panel {
    pub fn new(path: &str, settings: &Settings, view_mode: ViewMode) -> Panel {
        let mut p = Panel {
            folder: Box::new(RootFolder::new()),
            parent_links: Vec::new(),
            columns: Vec::new(),
            sort: Some(ColKey::Std(PropId::Name)),
            ascending: true,
            pending_open: None,
            rows: Vec::new(),
            selected: Vec::new(),
            focused_row: None,
            anchor_row: None,
            view_mode,
            path_text: String::new(),
            show_dots: settings.options.show_dots,
            scroll_to_focused: true,
            dir_stats: HashMap::new(),
            pending_stats: HashMap::new(),
            last_error: None,
            rename: None,
            type_ahead: (String::new(), None),
            dir_mtime: None,
            timestamp_level: settings.timestamp_level,
            generation: 0,
            flat_disk: false,
            flat_arc: false,
            lv: Default::default(),
        };
        let start = if path.is_empty() {
            dirs::home_dir().map(|h| h.to_string_lossy().into_owned()).unwrap_or_else(|| "/".into())
        } else {
            path.to_string()
        };
        if let Err(e) = p.bind_to_path(&start, settings) {
            p.last_error = Some(e);
            let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
            let _ = p.bind_to_path(&home.to_string_lossy(), settings);
        }
        p
    }

    // ---------- path ----------

    /// Full path shown in the address bar (LoadFullPath).
    pub fn current_path(&self) -> String {
        let mut s = String::new();
        if let Some(last) = self.parent_links.last() {
            s.push_str(&last.path_prefix);
        }
        s.push_str(&self.folder.path());
        s
    }

    /// Real FS directory of the panel, if any (GetFsPath).
    pub fn fs_dir(&self) -> Option<PathBuf> {
        self.folder.fs_path()
    }

    pub fn is_fs_folder(&self) -> bool {
        self.folder.kind() == FolderKind::FileSystem
    }

    pub fn is_archive_folder(&self) -> bool {
        self.folder.kind() == FolderKind::Archive || !self.parent_links.is_empty()
    }

    /// Archive file path when the panel shows an archive.
    /// Sets a new folder (SetNewFolder + RefreshListCtrl), focusing `focus_name` if given.
    pub fn set_folder(&mut self, folder: Box<dyn Folder>, focus_name: Option<&str>, settings: &Settings) {
        self.save_columns_into_settings_cache();
        self.folder = folder;
        self.apply_flat_mode();
        self.generation += 1;
        self.dir_stats.clear();
        self.pending_stats.clear();
        self.rename = None;
        self.init_columns(settings);
        self.rebuild(focus_name, &[]);
        self.path_text = self.current_path();
        self.update_dir_mtime();
    }

    /// The flat mode of the current place: _flatModeForArc inside archives, else
    /// _flatModeForDisk (CPanel::_flatMode).
    pub fn flat_mode(&self) -> bool {
        if self.parent_links.is_empty() { self.flat_disk } else { self.flat_arc }
    }

    /// IFolderSetFlatMode::SetFlatMode on the current folder (PanelItems.cpp RefreshListCtrl).
    fn apply_flat_mode(&mut self) {
        let flat = self.flat_mode();
        if self.folder.set_flat_mode(flat)
            && let Err(e) = self.folder.load_items()
        {
            self.last_error = Some(e.to_string());
        }
    }

    /// CPanel::ChangeFlatMode (View > Flat View).
    pub fn change_flat_mode(&mut self, settings: &Settings) {
        if self.parent_links.is_empty() {
            self.flat_disk = !self.flat_disk;
        } else {
            self.flat_arc = !self.flat_arc;
        }
        self.save_columns_into_settings_cache();
        let focus = self.focused_item().map(|i| self.item_name(i).to_string());
        self.apply_flat_mode();
        self.dir_stats.clear();
        self.init_columns(settings);
        self.rebuild(focus.as_deref(), &[]);
    }

    fn update_dir_mtime(&mut self) {
        self.dir_mtime = self.fs_dir().and_then(|d| std::fs::metadata(d).ok()).and_then(|m| m.modified().ok());
    }

    /// Auto refresh check (FS folders): returns true if the directory changed.
    pub fn dir_changed_on_disk(&self) -> bool {
        match self.fs_dir() {
            Some(d) => {
                let m = std::fs::metadata(d).ok().and_then(|m| m.modified().ok());
                m != self.dir_mtime
            }
            None => false,
        }
    }

    /// BindToPath: "" = root, "Computer/", a directory, or a path inside an archive file.
    pub fn bind_to_path(&mut self, path: &str, settings: &Settings) -> Result<(), String> {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            self.parent_links.clear();
            self.set_folder(Box::new(RootFolder::new()), None, settings);
            return Ok(());
        }
        if trimmed.trim_end_matches('/') == COMPUTER_NAME || trimmed == "\\" {
            let mut c = ComputerFolder::new();
            c.load_items().map_err(|e| e.to_string())?;
            self.parent_links.clear();
            self.set_folder(Box::new(c), None, settings);
            return Ok(());
        }
        let expanded = if let Some(rest) = trimmed.strip_prefix('~') {
            dirs::home_dir().map(|h| format!("{}{}", h.to_string_lossy(), rest)).unwrap_or_else(|| trimmed.to_string())
        } else {
            trimmed.to_string()
        };
        let p = PathBuf::from(&expanded);
        if p.is_dir() {
            let f = FsFolder::open(&p).map_err(|e| format!("{}\n{}", expanded, e))?;
            self.parent_links.clear();
            self.set_folder(Box::new(f), None, settings);
            return Ok(());
        }
        // Find the longest existing prefix; if it is a file, open it as an archive.
        let mut cur = PathBuf::from(if expanded.len() > 1 { expanded.trim_end_matches('/') } else { expanded.as_str() });
        let mut rest: Vec<String> = Vec::new();
        loop {
            if cur.exists() {
                break;
            }
            match (cur.file_name(), cur.parent()) {
                (Some(n), Some(par)) => {
                    rest.insert(0, n.to_string_lossy().into_owned());
                    cur = par.to_path_buf();
                }
                _ => {
                    return Err(format!("The system cannot find the path specified.\n{expanded}"));
                }
            }
        }
        if cur.is_dir() {
            // Directory exists, but not the remainder: open the directory, focus nothing.
            let f = FsFolder::open(&cur).map_err(|e| e.to_string())?;
            self.parent_links.clear();
            self.set_folder(Box::new(f), rest.first().map(|s| s.as_str()), settings);
            return Err(format!("The system cannot find the path specified.\n{expanded}"));
        }
        // A file: open as archive (on a worker thread when the opener supports it).
        let parent_dir = cur.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("/"));
        if let Some(job) = crate::folder::archive_open_job(&cur) {
            self.pending_open =
                Some(PendingOpen { job, kind: OpenKind::Path { file: cur.clone(), parent_dir, rest }, title: "Opening...".into() });
            return Ok(());
        }
        let r = crate::folder::try_open_archive(&cur).unwrap_or(Err(SzError::NotArchive));
        match self.finish_open(OpenKind::Path { file: cur.clone(), parent_dir, rest }, r, settings) {
            OpenResult::Error(e) => Err(e),
            _ => Ok(()),
        }
    }

    /// Applies the result of an archive open (synchronous, or a finished open job).
    pub fn finish_open(&mut self, kind: OpenKind, r: sz_core::Result<Box<dyn Folder>>, settings: &Settings) -> OpenResult {
        match kind {
            OpenKind::Path { file, parent_dir, rest } => {
                let file_name = file.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                match r {
                    Ok(arc) => {
                        let mut arc = arc;
                        for comp in &rest {
                            let idx = (0..arc.num_items()).find(|&i| arc.item_name(i) == comp && arc.is_dir(i));
                            match idx {
                                Some(i) => match arc.bind_to_folder(i) {
                                    Ok(f) => arc = f,
                                    Err(_) => break,
                                },
                                None => break,
                            }
                        }
                        let parent = match FsFolder::open(&parent_dir) {
                            Ok(p) => p,
                            Err(e) => return OpenResult::Error(e.to_string()),
                        };
                        self.parent_links.clear();
                        self.parent_links.push(ParentLink {
                            folder: Box::new(parent),
                            item_name: file_name,
                            path_prefix: format!("{}/", file.to_string_lossy()),
                        });
                        self.set_folder(arc, None, settings);
                        OpenResult::Changed
                    }
                    Err(SzError::NotArchive) => {
                        // Not an archive: show its folder with the file focused.
                        match FsFolder::open(&parent_dir) {
                            Ok(f) => {
                                self.parent_links.clear();
                                self.set_folder(Box::new(f), Some(&file_name), settings);
                                OpenResult::Changed
                            }
                            Err(e) => OpenResult::Error(e.to_string()),
                        }
                    }
                    Err(SzError::Aborted) => OpenResult::Nothing,
                    Err(e) => OpenResult::Error(format!("Cannot open file '{}' as archive\n{}", file.to_string_lossy(), e)),
                }
            }
            OpenKind::Item { item, name, prefix, inside_only, generation } => {
                if generation != self.generation {
                    return OpenResult::Nothing;
                }
                match r {
                    Ok(arc) => {
                        let old = std::mem::replace(&mut self.folder, Box::new(RootFolder::new()));
                        self.parent_links.push(ParentLink { folder: old, item_name: name, path_prefix: prefix });
                        // set_folder without saving the placeholder's columns
                        self.folder = arc;
                        self.apply_flat_mode();
                        self.generation += 1;
                        self.dir_stats.clear();
                        self.init_columns(settings);
                        self.rebuild(None, &[]);
                        self.path_text = self.current_path();
                        self.dir_mtime = None;
                        OpenResult::Changed
                    }
                    Err(SzError::Aborted) => OpenResult::Nothing,
                    Err(SzError::NotArchive) => {
                        if inside_only {
                            return OpenResult::Error(format!("Cannot open file '{}' as archive", name));
                        }
                        match self.folder.item_fs_path(item) {
                            Some(p) if self.folder.kind() == FolderKind::FileSystem => OpenResult::OpenOutside(p),
                            _ => OpenResult::OpenOutsideFromArchive(item),
                        }
                    }
                    Err(e) => OpenResult::Error(format!("Cannot open file '{}' as archive\n{}", name, e)),
                }
            }
        }
    }

    // ---------- columns ----------

    /// InitColumns: folder properties + saved ListViewInfo for this folder type.
    pub fn init_columns(&mut self, settings: &Settings) {
        let props = self.folder.columns();
        let is_fs = self.folder.kind() == FolderKind::FileSystem;
        let defaults: Vec<Column> = props
            .iter()
            .map(|&p| Column {
                prop: p,
                visible: match p {
                    ColKey::Std(p) => column_visible_default(p, is_fs),
                    ColKey::User(_) => true,
                },
                width: match p {
                    ColKey::Std(PropId::Name) => 160.0,
                    ColKey::Std(PropId::MTime | PropId::CTime | PropId::ATime) => 130.0,
                    _ => 100.0,
                },
            })
            .collect();
        let tid = self.folder.type_id();
        let mut cols: Vec<Column> = Vec::new();
        if let Some(info) = COLUMN_CACHE.with(|c| c.borrow().get(&tid).cloned()).or_else(|| settings.columns.get(&tid).cloned()) {
            for ci in &info.columns {
                if let Some(p) = ColKey::from_u32(ci.prop)
                    && props.contains(&p)
                    && !cols.iter().any(|c| c.prop == p)
                {
                    cols.push(Column { prop: p, visible: ci.visible || p == PropId::Name, width: ci.width.max(20.0) });
                }
            }
            self.sort = info.sort_prop.and_then(ColKey::from_u32);
            self.ascending = info.ascending;
        } else {
            self.sort = Some(ColKey::Std(PropId::Name));
            self.ascending = true;
        }
        for d in defaults {
            if !cols.iter().any(|c| c.prop == d.prop) {
                cols.push(d);
            }
        }
        // Name is always first (7-Zip keeps it at index 0).
        if let Some(pos) = cols.iter().position(|c| c.prop == PropId::Name) {
            let n = cols.remove(pos);
            cols.insert(0, n);
        }
        self.columns = cols;
    }

    pub fn list_view_info(&self) -> ListViewInfo {
        ListViewInfo {
            columns: self.columns.iter().map(|c| ColumnInfo { prop: c.prop.to_u32(), visible: c.visible, width: c.width }).collect(),
            sort_prop: self.sort.map(|p| p.to_u32()),
            ascending: self.ascending,
        }
    }

    /// Remembers column layout of the current folder type (SaveListViewInfo).
    pub fn save_columns_into_settings_cache(&self) {
        if self.columns.is_empty() {
            return;
        }
        let tid = self.folder.type_id();
        let info = self.list_view_info();
        COLUMN_CACHE.with(|c| {
            c.borrow_mut().insert(tid, info);
        });
    }

    pub fn visible_columns(&self) -> Vec<usize> {
        (0..self.columns.len()).filter(|&i| self.columns[i].visible).collect()
    }

    // ---------- items ----------

    pub fn num_rows(&self) -> usize {
        self.rows.len()
    }

    pub fn item_of_row(&self, row: usize) -> Option<usize> {
        self.rows.get(row).copied().filter(|&i| i != PARENT_ROW)
    }

    pub fn item_name(&self, item: usize) -> &str {
        self.folder.item_name(item)
    }

    /// Property value with folder statistics substituted for directories.
    pub fn item_prop(&self, item: usize, prop: PropId) -> PropValue {
        if self.folder.is_dir(item)
            && let Some(st) = self.dir_stats.get(self.folder.item_name(item))
        {
            match prop {
                PropId::Size => return PropValue::U64(st.size),
                PropId::NumSubDirs => return PropValue::U64(st.num_dirs),
                PropId::NumSubFiles => return PropValue::U64(st.num_files),
                _ => {}
            }
        }
        self.folder.item_prop(item, prop)
    }

    /// Value of a column.
    pub fn item_col(&self, item: usize, key: ColKey) -> PropValue {
        match key {
            ColKey::Std(p) => self.item_prop(item, p),
            ColKey::User(n) => self.folder.item_user_prop(item, n),
        }
    }

    /// Header text of a column.
    pub fn col_name(&self, key: ColKey) -> String {
        match key {
            ColKey::Std(p) => p.name().to_string(),
            ColKey::User(n) => self.folder.user_column_name(n),
        }
    }

    /// The property used to format a column (handler-defined ones as plain values).
    pub fn col_format_prop(key: ColKey) -> PropId {
        key.std().unwrap_or(PropId::Comment)
    }

    /// Text of a cell.
    pub fn cell_text(&self, item: usize, key: ColKey) -> String {
        if key == PropId::Name {
            return self.folder.item_name(item).to_string();
        }
        format::prop_to_display(Self::col_format_prop(key), &self.item_col(item, key), self.timestamp_level)
    }

    /// GetItemSize (status bar).
    pub fn item_size(&self, item: usize) -> u64 {
        if self.folder.is_dir(item) {
            return self.dir_stats.get(self.folder.item_name(item)).map(|s| s.size).unwrap_or(0);
        }
        self.folder.item_size(item).unwrap_or(0)
    }

    /// Reloads the items, keeping selection and focus by name (RefreshListCtrl_SaveFocused).
    pub fn refresh(&mut self) {
        let sel_names: Vec<String> = self.selected_items().iter().map(|&i| self.item_name(i).to_string()).collect();
        let focus_name = self.focused_item().map(|i| self.item_name(i).to_string());
        if let Err(e) = self.folder.load_items() {
            self.last_error = Some(e.to_string());
        }
        self.dir_stats.clear();
        let sel: Vec<&str> = sel_names.iter().map(|s| s.as_str()).collect();
        self.rebuild(focus_name.as_deref(), &sel);
        self.update_dir_mtime();
    }

    /// Rebuilds rows (sorted) and selection.
    pub fn rebuild(&mut self, focus_name: Option<&str>, select_names: &[&str]) {
        let n = self.folder.num_items();
        let mut rows: Vec<usize> = (0..n).collect();
        self.sort_rows(&mut rows);
        let has_parent = self.show_dots && (self.folder.bind_to_parent_cheap() || !self.parent_links.is_empty());
        if has_parent {
            rows.insert(0, PARENT_ROW);
        }
        self.rows = rows;
        self.selected = vec![false; n];
        for (i, s) in self.selected.iter_mut().enumerate() {
            if select_names.contains(&self.folder.item_name(i)) {
                *s = true;
            }
        }
        self.focused_row = None;
        if let Some(name) = focus_name {
            self.focused_row = self.rows.iter().position(|&i| i != PARENT_ROW && self.folder.item_name(i) == name);
        }
        if self.focused_row.is_none() && !self.rows.is_empty() {
            self.focused_row = Some(0);
        }
        self.anchor_row = self.focused_row;
        self.scroll_to_focused = true;
    }

    fn sort_rows(&self, rows: &mut [usize]) {
        let f = &*self.folder;
        let is_dir: Vec<bool> = (0..f.num_items()).map(|i| f.is_dir(i)).collect();
        let sort = self.sort;
        let asc = self.ascending;
        let keys: Option<Vec<PropValue>> = match sort {
            None | Some(ColKey::Std(PropId::Name)) | Some(ColKey::Std(PropId::Extension)) => None,
            Some(p) => Some((0..f.num_items()).map(|i| self.item_col(i, p)).collect()),
        };
        let cmp_names = |a: usize, b: usize| format::compare_file_names(f.item_name(a), f.item_name(b));
        rows.sort_by(|&a, &b| {
            // CompareItems: folders first regardless of direction.
            if is_dir[a] != is_dir[b] {
                return if is_dir[a] { Ordering::Less } else { Ordering::Greater };
            }
            let mut res = match sort {
                None => return a.cmp(&b),
                Some(ColKey::Std(PropId::Name)) => cmp_names(a, b),
                Some(ColKey::Std(PropId::Extension)) => {
                    format::compare_file_names(format::extension_of(f.item_name(a)), format::extension_of(f.item_name(b)))
                }
                Some(_) => {
                    let k = keys.as_ref().unwrap();
                    format::compare_props(&k[a], &k[b])
                }
            };
            if res == Ordering::Equal && sort != Some(ColKey::Std(PropId::Name)) {
                res = cmp_names(a, b);
            }
            if res == Ordering::Equal {
                res = a.cmp(&b);
            }
            if asc { res } else { res.reverse() }
        });
    }

    /// SortItemsWithPropID: same column toggles direction; size / time columns start descending.
    pub fn sort_by(&mut self, prop: Option<ColKey>) {
        match prop {
            None => {
                self.sort = None;
                self.ascending = true;
            }
            Some(p) if Some(p) == self.sort => self.ascending = !self.ascending,
            Some(p) => {
                self.sort = Some(p);
                self.ascending = !matches!(p.std(), Some(PropId::Size | PropId::PackSize | PropId::CTime | PropId::ATime | PropId::MTime));
            }
        }
        let focus = self.focused_item().map(|i| self.item_name(i).to_string());
        let sel: Vec<bool> = self.selected.clone();
        let n = self.folder.num_items();
        let mut rows: Vec<usize> = (0..n).collect();
        self.sort_rows(&mut rows);
        if self.rows.first() == Some(&PARENT_ROW) {
            rows.insert(0, PARENT_ROW);
        }
        self.rows = rows;
        self.selected = sel;
        if let Some(name) = focus {
            self.focused_row = self.rows.iter().position(|&i| i != PARENT_ROW && self.folder.item_name(i) == name);
        }
        self.scroll_to_focused = true;
    }

    /// Ctrl+F3..F7 / View > arrange: Name, Type (extension), Date, Size, Unsorted.
    pub fn arrange_by(&mut self, which: usize) {
        let p = match which {
            0 => Some(PropId::Name),
            1 => Some(PropId::Extension),
            2 => Some(PropId::MTime),
            3 => Some(PropId::Size),
            _ => None,
        }
        .map(ColKey::Std);
        // Arrange menu always sets (not toggles) unless same.
        self.sort_by(p);
    }

    // ---------- selection ----------

    pub fn focused_item(&self) -> Option<usize> {
        self.focused_row.and_then(|r| self.item_of_row(r))
    }

    pub fn selected_items(&self) -> Vec<usize> {
        self.rows.iter().copied().filter(|&i| i != PARENT_ROW && self.selected.get(i).copied().unwrap_or(false)).collect()
    }

    /// Get_ItemIndices_Operated: selected items, or the focused one if nothing is selected.
    pub fn operated_items(&self) -> Vec<usize> {
        let s = self.selected_items();
        if !s.is_empty() {
            return s;
        }
        self.focused_item().into_iter().collect()
    }

    pub fn is_row_selected(&self, row: usize) -> bool {
        match self.item_of_row(row) {
            Some(i) => self.selected.get(i).copied().unwrap_or(false),
            None => false,
        }
    }

    pub fn set_row_selected(&mut self, row: usize, v: bool) {
        if let Some(i) = self.item_of_row(row)
            && let Some(s) = self.selected.get_mut(i)
        {
            *s = v;
        }
    }

    pub fn clear_selection(&mut self) {
        self.selected.iter_mut().for_each(|s| *s = false);
    }

    pub fn select_all(&mut self, v: bool) {
        self.selected.iter_mut().for_each(|s| *s = v);
    }

    pub fn invert_selection(&mut self) {
        self.selected.iter_mut().for_each(|s| *s = !*s);
    }

    /// Selects only `row`, focusing it.
    pub fn select_only(&mut self, row: usize) {
        self.clear_selection();
        self.set_row_selected(row, true);
        self.focused_row = Some(row);
        self.anchor_row = Some(row);
        self.scroll_to_focused = true;
    }

    /// Selects the range anchor..=row.
    pub fn select_range_to(&mut self, row: usize, keep: bool) {
        let a = self.anchor_row.unwrap_or(row);
        if !keep {
            self.clear_selection();
        }
        let (lo, hi) = if a <= row { (a, row) } else { (row, a) };
        for r in lo..=hi {
            self.set_row_selected(r, true);
        }
        self.focused_row = Some(row);
        self.scroll_to_focused = true;
    }

    /// Select... / Deselect... with a wildcard mask (PanelSelect.cpp SelectSpec).
    pub fn select_by_mask(&mut self, mask: &str, select: bool) {
        for i in 0..self.selected.len() {
            if wildcard_match(mask, self.folder.item_name(i)) {
                self.selected[i] = select;
            }
        }
    }

    /// Select by Type (PanelSelect.cpp SelectByType): same extension as the focused item.
    pub fn select_by_type(&mut self, select: bool) {
        let Some(f) = self.focused_item() else { return };
        let is_dir = self.folder.is_dir(f);
        let name = self.folder.item_name(f).to_string();
        if is_dir {
            for i in 0..self.selected.len() {
                if self.folder.is_dir(i) {
                    self.selected[i] = select;
                }
            }
            return;
        }
        let ext = match name.rfind('.') {
            Some(p) => name[p..].to_lowercase(),
            None => String::new(),
        };
        for i in 0..self.selected.len() {
            if self.folder.is_dir(i) {
                continue;
            }
            let n = self.folder.item_name(i);
            let e = match n.rfind('.') {
                Some(p) => n[p..].to_lowercase(),
                None => String::new(),
            };
            if e == ext {
                self.selected[i] = select;
            }
        }
    }

    /// Moves the focus by `delta` rows (keyboard).
    pub fn move_focus(&mut self, new_row: usize, shift: bool, ctrl: bool) {
        if self.rows.is_empty() {
            return;
        }
        let row = new_row.min(self.rows.len() - 1);
        if shift {
            self.select_range_to(row, ctrl);
        } else if ctrl {
            self.focused_row = Some(row);
            self.anchor_row = Some(row);
        } else {
            self.select_only(row);
        }
        self.scroll_to_focused = true;
    }

    /// Type-ahead search: jumps to the next item whose name starts with the typed text.
    pub fn type_ahead(&mut self, text: &str) {
        let now = Instant::now();
        let reset = self.type_ahead.1.is_none_or(|t| now.duration_since(t).as_millis() > 1000);
        if reset {
            self.type_ahead.0.clear();
        }
        self.type_ahead.0.push_str(text);
        self.type_ahead.1 = Some(now);
        let prefix = self.type_ahead.0.to_lowercase();
        let start = if reset { self.focused_row.map(|r| r + 1).unwrap_or(0) } else { self.focused_row.unwrap_or(0) };
        let n = self.rows.len();
        for k in 0..n {
            let r = (start + k) % n;
            if let Some(i) = self.item_of_row(r)
                && self.folder.item_name(i).to_lowercase().starts_with(&prefix)
            {
                self.select_only(r);
                return;
            }
        }
    }

    // ---------- open ----------

    /// OpenParentFolder: returns false if already at the top.
    pub fn open_parent(&mut self, settings: &Settings) -> bool {
        let cur_name = folder_name_of_path(&self.folder.path());
        if let Some(parent) = self.folder.bind_to_parent() {
            let focus = cur_name;
            self.set_folder(parent, focus.as_deref(), settings);
            return true;
        }
        if let Some(mut link) = self.parent_links.pop() {
            let _ = link.folder.load_items();
            let name = link.item_name.clone();
            self.set_folder(link.folder, Some(&name), settings);
            return true;
        }
        false
    }

    /// OpenDrivesFolder ("\" key, "Open Root Folder").
    pub fn open_root(&mut self, settings: &Settings) {
        let mut c = ComputerFolder::new();
        let _ = c.load_items();
        self.parent_links.clear();
        self.set_folder(Box::new(c), None, settings);
    }

    /// Enter / double-click (OpenItem / OnNotifyActivateItems).
    pub fn open_row(&mut self, row: usize, settings: &Settings, inside_only: bool) -> OpenResult {
        if self.rows.get(row) == Some(&PARENT_ROW) {
            self.open_parent(settings);
            return OpenResult::Changed;
        }
        let Some(item) = self.item_of_row(row) else {
            return OpenResult::Nothing;
        };
        self.open_item(item, settings, inside_only)
    }

    pub fn open_item(&mut self, item: usize, settings: &Settings, inside_only: bool) -> OpenResult {
        if self.folder.is_dir(item) {
            return match self.folder.bind_to_folder(item) {
                Ok(f) => {
                    self.set_folder(f, None, settings);
                    OpenResult::Changed
                }
                Err(e) => OpenResult::Error(e.to_string()),
            };
        }
        let name = self.folder.item_name(item).to_string();
        let try_inside = inside_only || !do_item_always_start(&name);
        let prefix = match self.folder.item_fs_path(item) {
            Some(p) => format!("{}/", p.to_string_lossy()),
            None => format!("{}{}/", self.current_path(), name),
        };
        let kind = OpenKind::Item { item, name: name.clone(), prefix, inside_only, generation: self.generation };
        if try_inside && let Some(job) = self.folder.open_inside_job(item) {
            self.pending_open = Some(PendingOpen { job, kind, title: "Opening...".into() });
            return OpenResult::Nothing;
        }
        let r = match if try_inside { self.folder.open_inside(item) } else { None } {
            Some(r) => r,
            None => Err(SzError::NotArchive),
        };
        self.finish_open(kind, r, settings)
    }

    // ---------- folder sizes ----------

    /// Starts background folder size computation for selected directories (status bar).
    pub fn request_dir_stats(&mut self, ctx: &egui::Context) {
        let items = self.operated_items();
        for i in items {
            if !self.folder.is_dir(i) {
                continue;
            }
            let name = self.folder.item_name(i).to_string();
            if self.dir_stats.contains_key(&name) || self.pending_stats.contains_key(&name) {
                continue;
            }
            if let Some(job) = self.folder.dir_size_job(i) {
                let (tx, rx) = mpsc::channel();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let st = job();
                    let _ = tx.send(st);
                    ctx.request_repaint();
                });
                self.pending_stats.insert(name, rx);
            }
        }
    }

    /// Collects finished folder size computations.
    pub fn poll_dir_stats(&mut self) {
        let mut done = Vec::new();
        for (name, rx) in &self.pending_stats {
            if let Ok(st) = rx.try_recv() {
                done.push((name.clone(), st));
            }
        }
        for (name, st) in done {
            self.pending_stats.remove(&name);
            self.dir_stats.insert(name, st);
        }
    }

    /// Paths of operated items on disk (GetFilePaths).
    pub fn operated_fs_paths(&self) -> Vec<PathBuf> {
        self.operated_items().iter().filter_map(|&i| self.folder.item_fs_path(i)).collect()
    }
}

thread_local! {
    /// Column layouts changed during this session (merged into settings on save).
    pub static COLUMN_CACHE: std::cell::RefCell<std::collections::BTreeMap<String, ListViewInfo>> =
        const { std::cell::RefCell::new(std::collections::BTreeMap::new()) };
}

/// GetColumnVisible (PanelItems.cpp).
pub fn column_visible_default(p: PropId, is_fs: bool) -> bool {
    if is_fs {
        return !matches!(
            p,
            PropId::ATime | PropId::ChangeTime | PropId::Attrib | PropId::PackSize | PropId::INode | PropId::Links | PropId::NtReparse
        );
    }
    true
}

/// Last component of a folder path ("/a/b/" -> "b").
pub fn folder_name_of_path(p: &str) -> Option<String> {
    // "dir/file:" (alternate streams folder) -> "file"
    let t = p.trim_end_matches('/').trim_end_matches(':');
    if t.is_empty() {
        return None;
    }
    t.rsplit('/').next().map(|s| s.to_string())
}

/// Wildcard match with '*' and '?' (case-insensitive, like DoesWildcardMatchName).
pub fn wildcard_match(mask: &str, name: &str) -> bool {
    let m: Vec<char> = mask.to_lowercase().chars().collect();
    let n: Vec<char> = name.to_lowercase().chars().collect();
    fn rec(m: &[char], n: &[char]) -> bool {
        match m.first() {
            None => n.is_empty(),
            Some('*') => (0..=n.len()).any(|k| rec(&m[1..], &n[k..])),
            Some('?') => !n.is_empty() && rec(&m[1..], &n[1..]),
            Some(c) => n.first() == Some(c) && rec(&m[1..], &n[1..]),
        }
    }
    rec(&m, &n)
}

/// Cheap "has a parent" check used for the ".." item.
trait ParentCheck {
    fn bind_to_parent_cheap(&self) -> bool;
}

impl ParentCheck for dyn Folder + '_ {
    fn bind_to_parent_cheap(&self) -> bool {
        match self.kind() {
            FolderKind::FileSystem | FolderKind::Computer | FolderKind::Archive => true,
            FolderKind::Other => !self.path().is_empty(),
        }
    }
}

/// kStartExtensions of PanelItemOpen.cpp: files that Enter opens with the associated
/// application instead of trying to open them as archives.
const START_EXTENSIONS: &str = " exe bat ps1 com lnk chm msi doc dot xls ppt pps wps wpt wks xlr wdb vsd pub \
 docx docm dotx dotm xlsx xlsm xltx xltm xlsb xps xlam pptx pptm potx potm ppam ppsx ppsm vsdx xsn \
 mpp msg dwf flv swf epub odt ods wb3 pdf ps txt \
 xml xsd xsl xslt hxk hxc htm html xhtml xht mht mhtml htw asp aspx css cgi jsp shtml \
 h hpp hxx c cpp cxx m mm go swift awk sed hta js json php php3 php4 php5 phptml pl pm py pyo rb tcl ts vbs \
 asm mak clw csproj vcproj sln dsp dsw ";

/// DoItemAlwaysStart.
pub fn do_item_always_start(name: &str) -> bool {
    match name.rfind('.') {
        Some(d) if d + 1 < name.len() => {
            let ext = name[d + 1..].to_ascii_lowercase();
            START_EXTENSIONS.split_whitespace().any(|e| e == ext)
        }
        _ => false,
    }
}

/// Opens a file with the default application (Open Outside).
pub fn open_outside(path: &Path) -> Result<(), String> {
    std::process::Command::new("open").arg(path).spawn().map(|_| ()).map_err(|e| format!("Cannot start editor.\n{e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn wildcards() {
        assert!(wildcard_match("*.txt", "a.TXT"));
        assert!(wildcard_match("*", "x"));
        assert!(wildcard_match("a?c", "abc"));
        assert!(!wildcard_match("*.txt", "a.doc"));
    }

    #[test]
    fn panel_sorting_and_navigation() {
        let d = std::env::temp_dir().join(format!("rustyzip-panel-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("zdir")).unwrap();
        fs::create_dir_all(d.join("Adir")).unwrap();
        fs::write(d.join("b10.txt"), b"1").unwrap();
        fs::write(d.join("b2.txt"), b"1234567").unwrap();
        fs::write(d.join("A.txt"), b"12").unwrap();
        let settings = Settings::default();
        let mut p = Panel::new(&d.to_string_lossy(), &settings, ViewMode::Details);
        let names: Vec<&str> = (0..p.num_rows()).map(|r| p.item_name(p.item_of_row(r).unwrap())).collect();
        assert_eq!(names, vec!["Adir", "zdir", "A.txt", "b2.txt", "b10.txt"]);
        // Size: first click -> descending, folders still first
        p.sort_by(Some(ColKey::Std(PropId::Size)));
        let names: Vec<&str> = (0..p.num_rows()).map(|r| p.item_name(p.item_of_row(r).unwrap())).collect();
        assert_eq!(names, vec!["zdir", "Adir", "b2.txt", "A.txt", "b10.txt"]); // name fallback is reversed too (PanelSort.cpp)
        p.sort_by(Some(ColKey::Std(PropId::Size)));
        let names: Vec<&str> = (0..p.num_rows()).map(|r| p.item_name(p.item_of_row(r).unwrap())).collect();
        assert_eq!(names[2..], ["b10.txt", "A.txt", "b2.txt"]);
        p.sort_by(Some(ColKey::Std(PropId::Name)));
        // open folder and go back up focusing it
        let row = (0..p.num_rows()).find(|&r| p.item_name(p.item_of_row(r).unwrap()) == "zdir").unwrap();
        assert!(matches!(p.open_row(row, &settings, false), OpenResult::Changed));
        assert!(p.current_path().ends_with("/zdir/"));
        assert!(p.open_parent(&settings));
        assert_eq!(p.item_name(p.focused_item().unwrap()), "zdir");
        // selection helpers
        p.select_by_mask("*.txt", true);
        assert_eq!(p.selected_items().len(), 3);
        p.invert_selection();
        assert_eq!(p.selected_items().len(), 2);
        let _ = fs::remove_dir_all(&d);
    }
}
