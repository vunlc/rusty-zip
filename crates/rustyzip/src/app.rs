//! Main window. Port of 7z2606-src/CPP/7zip/UI/FileManager/FM.cpp (window, toolbar band,
//! panels, splitter, title), App.cpp / App.h (CApp: two panels, toolbar commands, OnCopy,
//! Add / Extract / Test, Split / Combine, hash, favorites), MyLoadMenu.cpp (ExecuteFileCommand
//! / OnMenuCommand), PanelKey.cpp (keyboard), PanelOperations.cpp (delete, rename,
//! create folder / file, comment), PanelCopy.cpp, PanelSplitFile.cpp, PanelMenu.cpp
//! (Properties) and Panel.cpp / PanelFolderChange.cpp (address combo, up-folder button).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use egui::{Align2, Color32, Context, Id, Key, Modifiers, Rect, Sense, Stroke, Ui, ViewportCommand, pos2, vec2};
use sz_core::{PropId, SzError};

use crate::dialogs::about::AboutDialog;
use crate::dialogs::benchmark::{Bench2Dialog, BenchmarkDialog};
use crate::dialogs::compress::CompressDialog;
use crate::dialogs::copy::CopyDialog;
use crate::dialogs::edit::ComboDialog;
use crate::dialogs::extract::ExtractDialog;
use crate::dialogs::options::OptionsDialog;
use crate::dialogs::progress::ProgressDialog;
use crate::dialogs::properties::ListViewDialog;
use crate::dialogs::split::SplitDialog;
use crate::dialogs::{self, MsgBox, MsgButtons, MsgResult};
use crate::folder::{CopyOptions, FolderKind};
use crate::format;
use crate::fs_ops;
use crate::icons::{self, Icons, MsgIcon};
use crate::listview;
use crate::menu::{self, Cmd, FileMenuState, MenuState};
use crate::ops::{self, HashMethod, OverwriteMode};
use crate::panel::{self, OpenResult, Panel};
use crate::progress::{Job, JobFollowUp, JobOutput};
use crate::settings::{Settings, ViewMode};
use crate::statusbar;
use crate::theme::*;
use crate::toolbar;
use crate::widgets;

#[path = "app_drag.rs"]
mod drag;

const ADDRESS_H: f32 = 26.0;
const SPLITTER_W: f32 = 4.0;

/// What a message box is for.
enum MsgPurpose {
    Info,
    Delete { panel: usize, items: Vec<usize>, to_trash: bool },
    Split { src: PathBuf, dest: PathBuf, volumes: Vec<u64> },
    CopyToArchive { panel: usize, sources: Vec<PathBuf>, is_move: bool },
}

enum CopyPurpose {
    CopyMove { panel: usize, items: Vec<usize>, is_move: bool },
    Combine { parts: Vec<PathBuf>, name: String },
}

enum ComboPurpose {
    CreateFolder { panel: usize },
    CreateFile { panel: usize },
    Select { panel: usize, select: bool },
}

enum ListPurpose {
    Info,
    FoldersHistory { panel: usize, items: Vec<String> },
}

/// What to do when a modal dialog closes (runs with the dialog still on the stack).
type ModalAction = Box<dyn FnOnce(&mut App, &Context)>;

enum Modal {
    Msg(MsgBox, MsgPurpose),
    Compress(Box<CompressDialog>),
    Extract(Box<ExtractDialog>),
    Copy(CopyDialog, CopyPurpose),
    Combo(ComboDialog, ComboPurpose),
    List(ListViewDialog, ListPurpose),
    Split(SplitDialog, PathBuf),
    About(AboutDialog),
    Options(OptionsDialog),
    Benchmark(Box<BenchmarkDialog>),
    Benchmark2(Box<Bench2Dialog>),
    Password(crate::dialogs::password::PasswordDialog, usize, OpenRetry),
    /// "Ver Revert" confirmation: (dialog, file, stored copy).
    VerRevert(Box<crate::dialogs::overwrite::OverwriteDialog>, PathBuf, Box<crate::ver_ctrl::FileDataInfo>),
}

/// What to retry after the password for an encrypted archive was entered.
#[derive(Debug, Clone)]
enum OpenRetry {
    Path(String),
    Item(usize),
}

pub struct App {
    pub settings: Settings,
    panels: Vec<Panel>,
    num_panels: usize,
    focused: usize,
    icons: Icons,
    modals: Vec<Modal>,
    jobs: Vec<ProgressDialog>,
    last_refresh_check: Instant,
    window_title: String,
    split_ratio: f32,
    temp_dirs: Vec<PathBuf>,
    /// Paths opened from the command line / Finder that still have to be processed.
    pending_open: Vec<PathBuf>,
    last_outer_rect: Option<Rect>,
    maximized: bool,
    /// Self-test screenshot mode (RUSTYZIP_SHOT=file.png, see `shot_step`).
    shot: Option<ShotState>,
    /// Drag of panel items in progress (app_drag.rs).
    drag: Option<drag::PanelDrag>,
    /// Archive drags whose file promises may still be asked for.
    promise_drags: Vec<drag::PromiseDrag>,
    next_drag_id: u64,
    /// Panel rectangles and rows under the pointer of the last frame (drop targets).
    panel_geom: [drag::PanelGeom; 2],
    /// NSView of the main window (native drags, pointer position during Finder drops).
    ns_view: usize,
    /// A native drag ended: release the egui pointer (AppKit consumed the mouse-up).
    release_pointer: bool,
    launch_time: Instant,
    /// Documents arriving from Finder now start new instances.
    launched: bool,
    /// New instances to start (`spawn_instance`): a path to open, or an empty window.
    spawn_queue: Vec<Option<PathBuf>>,
}

/// Screenshot automation used to verify the look without screen-recording permission:
/// RUSTYZIP_SHOT=out.png [RUSTYZIP_SHOT_CMD=add|extract|about|options|bench|copy|props|...]
/// [RUSTYZIP_SHOT_SELECT=name] [RUSTYZIP_SHOT_CLICK=x,y] [RUSTYZIP_SHOT_PANELS=2]
/// [RUSTYZIP_SHOT_CMD_FRAME=n] [RUSTYZIP_SHOT_TYPE=text, typed after the click, then Enter;
/// a trailing "\e" presses Escape instead; a leading "\a" selects all first]
/// [RUSTYZIP_SHOT_PATH2=dir: the other panel] [RUSTYZIP_SHOT_DRAG=x1,y1,x2,y2[,shift|cmd|hold]:
/// a primary-button drag from frame 20 to 32, released at frame 34 unless "hold"]
struct ShotState {
    path: PathBuf,
    cmd: String,
    select: String,
    click: Option<egui::Pos2>,
    drag: Option<(egui::Pos2, egui::Pos2, String)>,
    typed: String,
    frame: u32,
    done: Arc<std::sync::atomic::AtomicBool>,
}

/// Window position of the instance that started this one (`spawn_instance`): "x,y".
pub const CASCADE_ENV: &str = "RUSTYZIP_CASCADE_FROM";

/// Paths delivered by the macOS "open documents" Apple event (see main.rs).
pub static OPEN_REQUESTS: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

impl App {
    pub fn new(ctx: &Context, settings: Settings, args: Vec<String>) -> App {
        theme::apply(ctx);
        let icons = Icons::load(ctx);
        let mut panels = Vec::new();
        for i in 0..2 {
            let path = settings.panel_paths.get(i).cloned().unwrap_or_default();
            let mode = settings.list_modes.get(i).copied().unwrap_or(ViewMode::Details);
            let mut p = Panel::new(&path, &settings, mode);
            p.flat_arc = settings.flat_views.get(i).copied().unwrap_or(false);
            panels.push(p);
        }
        let num_panels = settings.window.num_panels.clamp(1, 2) as usize;
        let focused = (settings.window.current_panel as usize).min(num_panels - 1);
        let mut app = App {
            num_panels,
            focused,
            icons,
            modals: Vec::new(),
            jobs: Vec::new(),
            last_refresh_check: Instant::now(),
            window_title: String::new(),
            split_ratio: settings.window.split_pos.clamp(0.1, 0.9),
            temp_dirs: Vec::new(),
            pending_open: args.iter().map(PathBuf::from).collect(),
            last_outer_rect: None,
            maximized: settings.window.maximized,
            drag: None,
            promise_drags: Vec::new(),
            next_drag_id: 0,
            panel_geom: Default::default(),
            ns_view: 0,
            release_pointer: false,
            launch_time: Instant::now(),
            launched: false,
            spawn_queue: Vec::new(),
            shot: std::env::var("RUSTYZIP_SHOT").ok().map(|p| ShotState {
                path: PathBuf::from(p),
                cmd: std::env::var("RUSTYZIP_SHOT_CMD").unwrap_or_default(),
                select: std::env::var("RUSTYZIP_SHOT_SELECT").unwrap_or_default(),
                click: std::env::var("RUSTYZIP_SHOT_CLICK").ok().and_then(|c| {
                    let (a, b) = c.split_once(',')?;
                    Some(pos2(a.trim().parse().ok()?, b.trim().parse().ok()?))
                }),
                typed: std::env::var("RUSTYZIP_SHOT_TYPE").unwrap_or_default(),
                drag: std::env::var("RUSTYZIP_SHOT_DRAG").ok().and_then(|d| {
                    let v: Vec<&str> = d.split(',').collect();
                    let f = |i: usize| v.get(i).and_then(|x| x.trim().parse::<f32>().ok());
                    Some((egui::pos2(f(0)?, f(1)?), egui::pos2(f(2)?, f(3)?), v.get(4).unwrap_or(&"").to_string()))
                }),
                frame: 0,
                done: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            }),
            settings,
            panels,
        };
        for p in &mut app.panels {
            if let Some(e) = p.last_error.take() {
                app.modals.push(Modal::Msg(MsgBox::error("RustyZip", &e), MsgPurpose::Info));
            }
        }
        app
    }

    fn panel(&self) -> &Panel {
        &self.panels[self.focused]
    }

    fn msg_error(&mut self, text: &str) {
        self.modals.push(Modal::Msg(MsgBox::error("RustyZip", text), MsgPurpose::Info));
    }

    fn msg_info(&mut self, text: &str) {
        self.modals.push(Modal::Msg(MsgBox::info("RustyZip", text), MsgPurpose::Info));
    }

    // ------------------------------------------------------------------
    // Jobs
    // ------------------------------------------------------------------

    fn start_job(
        &mut self,
        ctx: &Context,
        title: &str,
        compressing: bool,
        follow_up: JobFollowUp,
        ok_message: Option<&str>,
        f: impl FnOnce(Arc<dyn ops::OpUi>) -> sz_core::Result<JobOutput> + Send + 'static,
    ) {
        let mut job = Job::spawn(ctx, title, compressing, follow_up, f);
        job.ok_message = ok_message.map(|s| s.to_string());
        let show_pw = self.settings.extract.show_password;
        self.jobs.push(ProgressDialog::new(job, show_pw));
    }

    /// Starts the archive opens requested by the panels as WaitMode progress jobs
    /// (CThreadArchiveOpen + CProgressDialog "Opening...").
    fn start_pending_opens(&mut self, ctx: &Context) {
        for pi in 0..self.panels.len() {
            let Some(po) = self.panels[pi].pending_open.take() else {
                continue;
            };
            let job = po.job;
            let follow = JobFollowUp::OpenArchive { panel: pi, kind: po.kind };
            let mut j = Job::spawn(ctx, &po.title, false, follow, move |ui| job(ui).map(JobOutput::Folder));
            j.wait_mode = true;
            j.auto_close = true;
            let show_pw = self.settings.extract.show_password;
            self.jobs.push(ProgressDialog::new(j, show_pw));
        }
    }

    /// Starts a WaitMode folder operation (CThreadFolderOperations: rename / create folder in
    /// an archive) that refocuses `name` when done.
    fn start_wait_job(&mut self, ctx: &Context, title: &str, pi: usize, name: String, job: crate::folder::FolderJob) {
        let mut j =
            Job::spawn(ctx, title, false, JobFollowUp::RefreshFocus { panel: pi, name }, move |ui| job(ui).map(|_| JobOutput::None));
        j.wait_mode = true;
        let show_pw = self.settings.extract.show_password;
        self.jobs.push(ProgressDialog::new(j, show_pw));
    }

    fn job_finished(&mut self, ctx: &Context, follow_up: JobFollowUp, result: sz_core::Result<JobOutput>) {
        if let JobFollowUp::OpenArchive { panel, kind } = follow_up {
            let r = match result {
                Ok(JobOutput::Folder(f)) => Ok(f as Box<dyn crate::folder::Folder>),
                Ok(_) => Err(SzError::NotArchive),
                Err(e) => Err(e),
            };
            let r = self.panels[panel].finish_open(kind, r, &self.settings);
            self.handle_open_result(ctx, panel, r);
            return;
        }
        if let JobFollowUp::DragPromises(tokens) = &follow_up {
            self.promises_done(tokens, result.as_ref().map(|_| ()).map_err(|e| e.to_string()));
        }
        let ok = result.is_ok();
        let follow_up = match follow_up {
            JobFollowUp::OpenPath(_) if !ok => JobFollowUp::Refresh,
            f => f,
        };
        match result {
            Ok(JobOutput::Hash(h)) => {
                self.modals.push(Modal::List(dialogs::hash::dialog(&h), ListPurpose::Info));
            }
            Ok(JobOutput::None) | Ok(JobOutput::Folder(_)) => {}
            Err(SzError::Aborted) => {}
            Err(_) => {}
        }
        match follow_up {
            JobFollowUp::OpenArchive { .. } => {}
            JobFollowUp::RefreshFocus { panel, name } => {
                self.refresh_all();
                let p = &mut self.panels[panel];
                if ok && (0..p.folder.num_items()).any(|i| p.item_name(i) == name) {
                    p.rebuild(Some(&name), &[&name]);
                }
            }
            JobFollowUp::Refresh | JobFollowUp::DragPromises(_) => self.refresh_all(),
            JobFollowUp::OpenPath(p) => {
                if let Err(e) = panel::open_outside(&p) {
                    self.msg_error(&e);
                }
                self.refresh_all();
            }
            JobFollowUp::Nothing => {}
        }
    }

    fn refresh_all(&mut self) {
        for p in &mut self.panels {
            p.refresh();
        }
    }

    // ------------------------------------------------------------------
    // Commands
    // ------------------------------------------------------------------

    fn other_panel(&self) -> Option<usize> {
        if self.num_panels == 2 { Some(1 - self.focused) } else { None }
    }

    fn file_menu_state(&self) -> FileMenuState {
        let p = self.panel();
        let items = p.operated_items();
        let ops = p.folder.operations();
        FileMenuState {
            is_fs_folder: p.is_fs_folder(),
            num_items: items.len(),
            all_are_files: items.iter().all(|&i| !p.folder.is_dir(i)),
            read_only: !ops.is_writable(),
            is_hash_folder: false,
            alt_streams_supported: {
                let op = p.operated_items();
                op.len() <= 1 && p.folder.alt_streams_supported(op.first().copied())
            },
            diff_available: !self.settings.options.diff.is_empty(),
            ver_ctrl: {
                // CFileMenu::Load: diff set (super mode), file system folder, one file.
                let o = &self.settings.options;
                if !o.diff.is_empty() && !o.ver_ctrl_path.is_empty() && p.is_fs_folder() && items.len() == 1 && !p.folder.is_dir(items[0]) {
                    crate::ver_ctrl::menu_items(&o.diff, &o.ver_ctrl_path, p.folder.item_fs_path(items[0]).as_deref())
                } else {
                    Vec::new()
                }
            },
        }
    }

    fn cmd_enabled(&self, cmd: &Cmd) -> bool {
        let p = self.panel();
        let ops = p.folder.operations();
        match cmd {
            Cmd::Add => p.is_fs_folder() || ops.copy_from,
            Cmd::Extract | Cmd::Test => p.is_fs_folder() || p.is_archive_folder(),
            Cmd::MoveTo | Cmd::Delete { .. } => ops.is_writable() || p.is_fs_folder(),
            _ => true,
        }
    }

    fn after_folder_change(&mut self, panel: usize) {
        let path = self.panels[panel].current_path();
        self.settings.add_folder_history(&path);
    }

    fn open_focused(&mut self, ctx: &Context, inside_only: bool) {
        let pi = self.focused;
        let Some(row) = self.panels[pi].focused_row else {
            return;
        };
        let r = self.panels[pi].open_row(row, &self.settings, inside_only);
        self.handle_open_result(ctx, pi, r);
    }

    fn handle_open_result(&mut self, ctx: &Context, pi: usize, r: OpenResult) {
        match r {
            OpenResult::Changed => self.after_folder_change(pi),
            OpenResult::OpenOutside(p) => {
                if let Err(e) = panel::open_outside(&p) {
                    self.msg_error(&e);
                }
            }
            OpenResult::OpenOutsideFromArchive(item) => self.open_archive_item_outside(ctx, pi, item, None),
            OpenResult::Error(e) => {
                let item = self.panels[pi].focused_item();
                match item {
                    Some(i) => self.open_error(pi, &e, OpenRetry::Item(i)),
                    None => self.msg_error(&e),
                }
            }
            OpenResult::Nothing => {}
        }
    }

    /// Shows an open error, or asks for the password of an archive with encrypted headers
    /// and retries the open (PanelItemOpen.cpp / FileFolderPluginOpen.cpp).
    fn open_error(&mut self, pi: usize, e: &str, retry: OpenRetry) {
        if e.contains(crate::arc_folder::NEED_PASSWORD) {
            let d = crate::dialogs::password::PasswordDialog::new(self.settings.extract.show_password);
            self.modals.push(Modal::Password(d, pi, retry));
        } else {
            self.msg_error(e);
        }
    }

    fn retry_open(&mut self, ctx: &Context, pi: usize, retry: OpenRetry, password: String) {
        crate::arc_folder::set_open_password(Some(password));
        match retry.clone() {
            OpenRetry::Path(path) => match self.panels[pi].bind_to_path(&path, &self.settings) {
                Ok(()) => self.after_folder_change(pi),
                Err(e) => self.open_error(pi, &e, retry),
            },
            OpenRetry::Item(item) => {
                let r = self.panels[pi].open_item(item, &self.settings, false);
                self.handle_open_result(ctx, pi, r);
            }
        }
        crate::arc_folder::set_open_password(None);
    }

    /// Extracts an archive item to a temp folder and opens it (PanelItemOpen.cpp OpenItemInArchive).
    fn open_archive_item_outside(&mut self, ctx: &Context, pi: usize, item: usize, program: Option<String>) {
        let temp = std::env::temp_dir().join(format!("RustyZip-{}-{}", std::process::id(), self.temp_dirs.len() + 1));
        if let Err(e) = std::fs::create_dir_all(&temp) {
            self.msg_error(&e.to_string());
            return;
        }
        self.temp_dirs.push(temp.clone());
        let name = self.panels[pi].item_name(item).to_string();
        let opts = CopyOptions { no_paths: true, overwrite: OverwriteMode::Overwrite, ..Default::default() };
        match self.panels[pi].folder.copy_to(&[item], &temp, opts) {
            Ok(job) => {
                let target = temp.join(&name);
                let follow = match program {
                    None => JobFollowUp::OpenPath(target),
                    Some(prog) => {
                        let _ = prog;
                        JobFollowUp::OpenPath(target)
                    }
                };
                self.start_job(ctx, "Extracting", false, follow, None, move |ui| job(ui).map(|_| JobOutput::None));
            }
            Err(e) => self.msg_error(&e.to_string()),
        }
    }

    fn view_or_edit(&mut self, ctx: &Context, edit: bool) {
        let pi = self.focused;
        let Some(item) = self.panels[pi].focused_item() else {
            return;
        };
        if self.panels[pi].folder.is_dir(item) {
            return;
        }
        let prog = if edit { self.settings.options.editor.clone() } else { self.settings.options.viewer.clone() };
        match self.panels[pi].folder.item_fs_path(item) {
            Some(path) if self.panels[pi].is_fs_folder() => {
                let r = if !prog.is_empty() {
                    std::process::Command::new("open").arg("-a").arg(&prog).arg(&path).spawn()
                } else if edit {
                    std::process::Command::new("open").arg("-t").arg(&path).spawn()
                } else {
                    std::process::Command::new("open").arg(&path).spawn()
                };
                if r.is_err() {
                    self.msg_error("Cannot start editor.");
                }
            }
            _ => self.open_archive_item_outside(ctx, pi, item, Some(prog)),
        }
    }

    fn start_rename(&mut self) {
        let p = &mut self.panels[self.focused];
        if !p.folder.operations().rename {
            return;
        }
        if let Some(item) = p.focused_item() {
            let name = p.item_name(item).to_string();
            p.rename = Some((item, name, true));
        }
    }

    fn finish_rename(&mut self, pi: usize, item: usize, new_name: String) {
        let p = &mut self.panels[pi];
        if new_name.is_empty() || new_name == p.item_name(item) {
            return;
        }
        match p.folder.rename_job(item, &new_name) {
            Some(Ok(job)) => {
                let ctx = crate::progress::context();
                self.start_wait_job(&ctx, "Renaming", pi, new_name, job);
                return;
            }
            Some(Err(e)) => {
                self.msg_error(&format!("Error Renaming File or Folder\n{}", e));
                return;
            }
            None => {}
        }
        let p = &mut self.panels[pi];
        match p.folder.rename(item, &new_name) {
            Ok(()) => {
                let _ = p.folder.load_items();
                p.rebuild(Some(&new_name), &[&new_name]);
            }
            Err(e) => {
                let msg = format!("Error Renaming File or Folder\n{}", e);
                self.msg_error(&msg);
            }
        }
    }

    fn copy_move(&mut self, is_move: bool) {
        let pi = self.focused;
        let p = &self.panels[pi];
        let items = p.operated_items();
        if items.is_empty() {
            return;
        }
        if is_move && !p.folder.operations().move_to && !p.is_fs_folder() {
            self.msg_error("Operation is not supported.");
            return;
        }
        let dest = match self.other_panel() {
            Some(o) => self.panels[o].current_path(),
            None => p.current_path(),
        };
        let mut info = String::new();
        let names: Vec<String> = items.iter().take(10).map(|&i| format!("{}{}", p.current_path(), p.item_name(i))).collect();
        info.push_str(&names.join("\n"));
        if items.len() > 10 {
            info.push_str("\n...");
        }
        let title = if is_move { "Move" } else { "Copy" };
        let st = if is_move { "Move to:" } else { "Copy to:" };
        let dlg = CopyDialog::new(title, st, &dest, self.settings.copy_history.clone(), &info);
        self.modals.push(Modal::Copy(dlg, CopyPurpose::CopyMove { panel: pi, items, is_move }));
    }

    fn do_copy_move(&mut self, ctx: &Context, pi: usize, items: Vec<usize>, is_move: bool, dest: String) {
        let dest_path = PathBuf::from(dest.trim_end_matches('/').to_string() + "/");
        // Destination is the other panel's archive folder: copy into the archive.
        if let Some(o) = self.other_panel() {
            let other = &self.panels[o];
            if other.is_archive_folder() && dest == other.current_path() {
                let sources: Vec<PathBuf> = items.iter().filter_map(|&i| self.panels[pi].folder.item_fs_path(i)).collect();
                if sources.is_empty() {
                    self.msg_error("Operation is not supported.");
                    return;
                }
                let m = MsgBox::new(
                    "Confirm File Copy",
                    "Are you sure you want to copy files to archive",
                    Some(MsgIcon::Question),
                    MsgButtons::YesNo,
                );
                self.modals.push(Modal::Msg(m, MsgPurpose::CopyToArchive { panel: o, sources, is_move }));
                return;
            }
        }
        let p = &self.panels[pi];
        // A single item with a destination that is not an existing folder: copy with rename.
        let raw = PathBuf::from(dest.trim());
        if p.is_fs_folder() {
            let sources: Vec<PathBuf> = items.iter().filter_map(|&i| p.folder.item_fs_path(i)).collect();
            let (dir, rename) = if sources.len() == 1 && !dest.ends_with('/') && !raw.is_dir() {
                (raw.parent().map(|d| d.to_path_buf()).unwrap_or_default(), Some(raw.clone()))
            } else {
                (dest_path.clone(), None)
            };
            self.start_job(ctx, if is_move { "Moving..." } else { "Copying..." }, false, JobFollowUp::Refresh, None, move |ui| {
                std::fs::create_dir_all(&dir)?;
                fs_ops::copy_items(&sources, &dir, is_move, rename.as_deref(), ui).map(|_| JobOutput::None)
            });
            return;
        }
        let password = p.folder.as_archive().and_then(|a| a.password());
        let opts = CopyOptions { is_move, password, overwrite: self.settings.extract.overwrite, ..Default::default() };
        match p.folder.copy_to(&items, &dest_path, opts) {
            Ok(job) => {
                let d2 = dest_path.clone();
                self.start_job(ctx, "Extracting", false, JobFollowUp::Refresh, None, move |ui| {
                    std::fs::create_dir_all(&d2)?;
                    job(ui).map(|_| JobOutput::None)
                })
            }
            Err(e) => self.msg_error(&e.to_string()),
        }
    }

    fn delete(&mut self, to_trash: bool) {
        let pi = self.focused;
        let p = &self.panels[pi];
        let items = p.operated_items();
        if items.is_empty() {
            return;
        }
        if !p.folder.operations().delete {
            self.msg_error("Operation is not supported.");
            return;
        }
        let in_fs = p.is_fs_folder();
        let to_trash = to_trash && in_fs;
        let (title, text) = if items.len() == 1 {
            let name = p.item_name(items[0]).to_string();
            if p.folder.is_dir(items[0]) {
                (
                    "Confirm Folder Delete",
                    if to_trash {
                        format!("Are you sure you want to move the folder '{name}' and all its contents to the Trash?")
                    } else {
                        format!("Are you sure you want to delete the folder '{name}' and all its contents?")
                    },
                )
            } else {
                (
                    "Confirm File Delete",
                    if to_trash {
                        format!("Are you sure you want to move '{name}' to the Trash?")
                    } else {
                        format!("Are you sure you want to delete '{name}'?")
                    },
                )
            }
        } else {
            (
                "Confirm Multiple File Delete",
                if to_trash {
                    format!("Are you sure you want to move these {} items to the Trash?", items.len())
                } else {
                    format!("Are you sure you want to delete these {} items?", items.len())
                },
            )
        };
        let icon = if to_trash { MsgIcon::Question } else { MsgIcon::Warning };
        let m = MsgBox::new(title, &text, Some(icon), MsgButtons::YesNoCancel);
        self.modals.push(Modal::Msg(m, MsgPurpose::Delete { panel: pi, items, to_trash }));
    }

    fn do_delete(&mut self, ctx: &Context, pi: usize, items: Vec<usize>, to_trash: bool) {
        match self.panels[pi].folder.delete(&items, to_trash) {
            Ok(job) => self.start_job(ctx, "Deleting...", false, JobFollowUp::Refresh, None, move |ui| job(ui).map(|_| JobOutput::None)),
            Err(e) => self.msg_error(&format!("Error Deleting File or Folder\n{e}")),
        }
    }

    /// CPanel::OpenAltStreams: binds to the alternate streams of the focused item (or of the
    /// folder itself).
    fn open_alt_streams(&mut self) {
        let pi = self.focused;
        let p = &mut self.panels[pi];
        let items = p.operated_items();
        if items.len() > 1 {
            return;
        }
        let index = items.first().copied();
        if !p.folder.alt_streams_supported(index) {
            self.msg_error("Operation is not supported.");
            return;
        }
        if let Some(f) = p.folder.bind_to_alt_streams(index) {
            p.set_folder(f, None, &self.settings);
            self.after_folder_change(pi);
        }
    }

    fn properties(&mut self) {
        let p = self.panel();
        let mut rows: Vec<(String, String)> = Vec::new();
        let items = p.operated_items();
        if items.len() == 1 {
            let i = items[0];
            rows.push(("Name".into(), p.item_name(i).to_string()));
            rows.push(("Path".into(), format!("{}{}", p.current_path(), p.item_name(i))));
            // In the folder's column order, handler-defined properties interleaved.
            for key in p.folder.columns() {
                if key == PropId::Name {
                    continue;
                }
                let v = p.item_col(i, key);
                if v.is_empty() {
                    continue;
                }
                let text = format::prop_to_full_string(panel::Panel::col_format_prop(key), &v);
                if text.is_empty() {
                    continue;
                }
                rows.push((p.col_name(key), text));
            }
            for (n, v) in p.folder.item_extra_props(i) {
                if !rows.iter().any(|r| r.0 == n) {
                    rows.push((n, v));
                }
            }
            if p.folder.is_dir(i)
                && let Some(st) = p.dir_stats.get(p.item_name(i))
                && !rows.iter().any(|r| r.0 == "Size")
            {
                rows.push(("Size".into(), format::size_to_string(st.size)));
            }
        } else if !items.is_empty() {
            let mut size = 0u64;
            let (mut files, mut dirs) = (0u64, 0u64);
            for &i in &items {
                size += p.item_size(i);
                if p.folder.is_dir(i) {
                    dirs += 1;
                } else {
                    files += 1;
                }
            }
            rows.push(("Path".into(), p.current_path()));
            if dirs > 0 {
                rows.push(("Folders".into(), dirs.to_string()));
            }
            rows.push(("Files".into(), files.to_string()));
            rows.push(("Size".into(), format::size_to_string(size)));
        }
        if let Some(a) = p.folder.as_archive() {
            rows.push(("".into(), "".into()));
            rows.push(("Path".into(), a.archive_path().to_string_lossy().into_owned()));
            rows.push(("Type".into(), a.archive_type()));
            rows.extend(a.archive_props_text());
        }
        for (n, v) in p.folder.folder_props() {
            rows.push((n, v));
        }
        if rows.is_empty() {
            return;
        }
        self.modals.push(Modal::List(ListViewDialog::new("Properties", rows), ListPurpose::Info));
    }

    fn add_to_archive(&mut self) {
        let p = self.panel();
        if !p.is_fs_folder() && p.folder.operations().copy_from {
            // Inside an archive: add files into the current archive folder (CopyFrom).
            let files = rfd::FileDialog::new().set_title("Add to Archive").pick_files();
            if let Some(files) = files
                && !files.is_empty()
            {
                let pi = self.focused;
                self.modals.push(Modal::Msg(
                    MsgBox::new(
                        "Confirm File Copy",
                        "Are you sure you want to copy files to archive",
                        Some(MsgIcon::Question),
                        MsgButtons::YesNo,
                    ),
                    MsgPurpose::CopyToArchive { panel: pi, sources: files, is_move: false },
                ));
            }
            return;
        }
        if !p.is_fs_folder() {
            self.msg_error("Operation is not supported.");
            return;
        }
        let sources = p.operated_fs_paths();
        if sources.is_empty() {
            self.msg_info("You must select one or more files");
            return;
        }
        let base = p.fs_dir().unwrap_or_default();
        self.open_compress_dialog(sources, base);
    }

    /// The "Add to Archive" dialog for `sources`, with the archive in `base` (CompressFiles).
    fn open_compress_dialog(&mut self, sources: Vec<PathBuf>, base: PathBuf) {
        let formats = ops::archive_ops()
            .map(|o| o.update_formats())
            .unwrap_or_else(|| ["7z", "bzip2", "gzip", "tar", "wim", "xz", "zip"].iter().map(|s| s.to_string()).collect());
        let d = CompressDialog::new(sources, base, &self.settings.compress, formats, None);
        self.modals.push(Modal::Compress(Box::new(d)));
    }

    fn extract(&mut self) {
        let p = self.panel();
        if p.is_archive_folder() {
            // Extract inside an archive = Copy To.
            self.copy_move(false);
            return;
        }
        if !p.is_fs_folder() {
            self.msg_error("Operation is not supported.");
            return;
        }
        let items = p.operated_items();
        let archives: Vec<PathBuf> = items.iter().filter(|&&i| !p.folder.is_dir(i)).filter_map(|&i| p.folder.item_fs_path(i)).collect();
        if archives.is_empty() {
            self.msg_info("You must select one or more files");
            return;
        }
        let mut out = p.current_path();
        if archives.len() == 1 {
            let name = archives[0].file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
            let stem = match name.rfind('.') {
                Some(d) if d > 0 => name[..d].to_string(),
                _ => name.clone(),
            };
            out.push_str(&stem);
        } else {
            out.push('*');
        }
        out.push('/');
        let d = ExtractDialog::new(archives, &out, &self.settings.extract);
        self.modals.push(Modal::Extract(Box::new(d)));
    }

    fn test(&mut self, ctx: &Context) {
        let pi = self.focused;
        let p = &self.panels[pi];
        if let Some(a) = p.folder.as_archive() {
            let items = p.selected_items();
            let r = if items.is_empty() { a.test(None) } else { a.test(Some(&items)) };
            match r {
                Ok(job) => self.start_job(ctx, "Testing", false, JobFollowUp::Nothing, Some("There are no errors"), move |ui| {
                    job(ui).map(|_| JobOutput::None)
                }),
                Err(e) => self.msg_error(&e.to_string()),
            }
            return;
        }
        let items = p.operated_items();
        let archives: Vec<PathBuf> = items.iter().filter(|&&i| !p.folder.is_dir(i)).filter_map(|&i| p.folder.item_fs_path(i)).collect();
        if archives.is_empty() {
            self.msg_info("You must select one or more files");
            return;
        }
        let Some(eng) = ops::archive_ops() else {
            self.msg_error(ops::NO_ENGINE_MESSAGE);
            return;
        };
        self.start_job(ctx, "Testing", false, JobFollowUp::Nothing, Some("There are no errors"), move |ui| {
            eng.test(archives, ui).map(|_| JobOutput::None)
        });
    }

    fn hash(&mut self, ctx: &Context, method: HashMethod) {
        let p = self.panel();
        if !p.is_fs_folder() {
            self.msg_error("Operation is not supported.");
            return;
        }
        let paths = p.operated_fs_paths();
        if paths.is_empty() {
            return;
        }
        let Some(eng) = ops::archive_ops() else {
            self.msg_error(ops::NO_ENGINE_MESSAGE);
            return;
        };
        self.start_job(ctx, "Checksum calculating", false, JobFollowUp::Nothing, None, move |ui| {
            eng.hash(paths, method, ui).map(JobOutput::Hash)
        });
    }

    fn split(&mut self) {
        let p = self.panel();
        let items = p.operated_items();
        if items.len() != 1 || p.folder.is_dir(items[0]) || !p.is_fs_folder() {
            self.msg_error("You must select one file");
            return;
        }
        let Some(src) = p.folder.item_fs_path(items[0]) else {
            return;
        };
        let dest = match self.other_panel() {
            Some(o) if self.panels[o].is_fs_folder() => self.panels[o].current_path(),
            _ => p.current_path(),
        };
        let d = SplitDialog::new(&dest, self.settings.copy_history.clone());
        self.modals.push(Modal::Split(d, src));
    }

    fn combine(&mut self) {
        let p = self.panel();
        let items = p.operated_items();
        if items.len() != 1 || p.folder.is_dir(items[0]) || !p.is_fs_folder() {
            self.msg_error("Select only first part of split file");
            return;
        }
        let Some(first) = p.folder.item_fs_path(items[0]) else {
            return;
        };
        match fs_ops::find_split_parts(&first) {
            Ok((parts, name)) => {
                let dest = match self.other_panel() {
                    Some(o) if self.panels[o].is_fs_folder() => self.panels[o].current_path(),
                    _ => p.current_path(),
                };
                let mut info = String::new();
                for part in parts.iter().take(10) {
                    info.push_str(&part.file_name().unwrap_or_default().to_string_lossy());
                    info.push('\n');
                }
                if parts.len() > 10 {
                    info.push_str("...\n");
                }
                let total: u64 = parts.iter().filter_map(|p| std::fs::metadata(p).ok()).map(|m| m.len()).sum();
                info.push_str(&format!("{} files, {} bytes", parts.len(), format::size_to_string(total)));
                let d = CopyDialog::new("Combine Files", "&Combine to:", &dest, self.settings.copy_history.clone(), &info);
                self.modals.push(Modal::Copy(d, CopyPurpose::Combine { parts, name }));
            }
            Err(e) => self.msg_error(e),
        }
    }

    fn create_item(&mut self, folder: bool) {
        let pi = self.focused;
        let p = &self.panels[pi];
        let ops = p.folder.operations();
        if (folder && !ops.create_folder) || (!folder && !ops.create_file) {
            self.msg_error("Operation is not supported.");
            return;
        }
        let (title, label, def) =
            if folder { ("Create Folder", "Folder name:", "New Folder") } else { ("Create File", "File Name:", "New File") };
        // Unique default name ("New Folder", "New Folder (2)", ...).
        let mut name = def.to_string();
        let exists = |n: &str| (0..p.folder.num_items()).any(|i| p.item_name(i).eq_ignore_ascii_case(n));
        let mut k = 2;
        while exists(&name) {
            name = format!("{def} ({k})");
            k += 1;
        }
        let d = ComboDialog::new(title, label, &name);
        let purpose = if folder { ComboPurpose::CreateFolder { panel: pi } } else { ComboPurpose::CreateFile { panel: pi } };
        self.modals.push(Modal::Combo(d, purpose));
    }

    fn set_view_mode(&mut self, m: ViewMode) {
        self.panels[self.focused].view_mode = m;
        self.panels[self.focused].scroll_to_focused = true;
    }

    fn toggle_two_panels(&mut self) {
        if self.num_panels == 2 {
            self.num_panels = 1;
            // 7-Zip hides the non-focused panel (CApp::SwitchOnOffOnePanel); only panel 0 is
            // drawn in one-panel mode, so move the focused one there.
            if self.focused == 1 {
                self.panels.swap(0, 1);
            }
            self.focused = 0;
        } else {
            self.num_panels = 2;
            // The new panel shows the same folder (7-Zip: the other panel keeps its path).
            if self.panels[1].current_path().is_empty() {
                let path = self.panels[0].current_path();
                let _ = self.panels[1].bind_to_path(&path, &self.settings);
            }
        }
    }

    fn open_favorite(&mut self, i: usize) {
        let path = self.settings.favorites.get(i).cloned().unwrap_or_default();
        if path.is_empty() {
            return;
        }
        let pi = self.focused;
        match self.panels[pi].bind_to_path(&path, &self.settings) {
            Ok(()) => self.after_folder_change(pi),
            Err(e) => self.open_error(pi, &e, OpenRetry::Path(path.clone())),
        }
    }

    /// CApp::DiffFiles (PanelItemOpen.cpp).
    fn diff_files(&mut self) {
        let p = self.panel();
        if !p.is_fs_folder() {
            self.msg_error("Operation is not supported.");
            return;
        }
        let sel = p.selected_items();
        let full = |p: &Panel, i: usize| p.folder.item_fs_path(i);
        let (path1, path2) = if sel.len() == 2 {
            (full(p, sel[0]), full(p, sel[1]))
        } else if sel.len() == 1
            && let Some(o) = self.other_panel()
        {
            let dest = &self.panels[o];
            let Some(dest_dir) = dest.fs_dir().filter(|_| dest.is_fs_folder()) else {
                self.msg_error("Operation is not supported.");
                return;
            };
            let sel2 = dest.selected_items();
            let path2 = if sel2.len() == 1 {
                full(dest, sel2[0])
            } else {
                // GetItemRelPath2: prefix + name in flat mode; only the name when this
                // panel is flat and the other one is not.
                let rel = if p.flat_mode() && !dest.flat_mode() {
                    p.item_name(sel[0]).to_string()
                } else {
                    format!("{}{}", p.folder.item_prefix(sel[0]), p.item_name(sel[0]))
                };
                Some(dest_dir.join(rel))
            };
            (full(p, sel[0]), path2)
        } else {
            return;
        };
        let (Some(path1), Some(path2)) = (path1, path2) else {
            return;
        };
        self.run_diff(&path1, &path2);
    }

    /// CApp::VerCtrl (VerCtrl.cpp).
    fn ver_ctrl(&mut self, cmd: crate::ver_ctrl::VerCtrlCmd) {
        use crate::ver_ctrl::Outcome;
        let p = self.panel();
        if !p.is_fs_folder() {
            self.msg_error("Operation is not supported.");
            return;
        }
        let sel = p.selected_items();
        if sel.len() != 1 {
            return;
        }
        let Some(path) = p.folder.item_fs_path(sel[0]) else { return };
        let pi = self.focused;
        match crate::ver_ctrl::ver_ctrl(cmd, &path, &self.settings.options.ver_ctrl_path) {
            Outcome::Done | Outcome::Nothing => {}
            Outcome::Error(e) => self.msg_error(&e),
            Outcome::ConfirmRevert { path, path2, old, new } => {
                let info = |p: &std::path::Path, f: &crate::ver_ctrl::FileDataInfo| ops::OverwriteFileInfo {
                    path: p.to_string_lossy().into_owned(),
                    size: Some(f.size()),
                    mtime: Some(sz_core::FileTime::from_system(f.mtime)),
                    is_fs_file: true,
                };
                let mut d = crate::dialogs::overwrite::OverwriteDialog::new(info(&path, &old), info(&path2, &new));
                d.show_extra_buttons = false;
                d.default_button_is_no = true;
                self.modals.push(Modal::VerRevert(Box::new(d), path, Box::new(new)));
            }
            Outcome::Diff { path2, path } => self.run_diff(&path2, &path),
        }
        self.panels[pi].refresh();
    }

    /// CApp::DiffFiles: runs the Diff program with two files.
    fn run_diff(&mut self, path1: &std::path::Path, path2: &std::path::Path) {
        let command = self.settings.options.diff.clone();
        if command.is_empty() {
            return;
        }
        if std::process::Command::new(&command).arg(path1).arg(path2).spawn().is_err() {
            self.msg_error("Cannot start editor.");
        }
    }

    fn delete_temp_files(&mut self) {
        let mut n = 0;
        if let Ok(rd) = std::fs::read_dir(std::env::temp_dir()) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.starts_with("RustyZip-") && !self.temp_dirs.contains(&e.path()) && std::fs::remove_dir_all(e.path()).is_ok() {
                    n += 1;
                }
            }
        }
        self.msg_info(&format!("Deleted temporary folders: {n}"));
    }

    pub fn exec(&mut self, ctx: &Context, cmd: Cmd) {
        let pi = self.focused;
        match cmd {
            Cmd::Open => self.open_focused(ctx, false),
            Cmd::OpenInside | Cmd::OpenInsideOne | Cmd::OpenInsideParser => self.open_focused(ctx, true),
            Cmd::OpenOutside => {
                if let Some(item) = self.panels[pi].focused_item() {
                    match self.panels[pi].folder.item_fs_path(item) {
                        Some(p) if self.panels[pi].is_fs_folder() => {
                            if let Err(e) = panel::open_outside(&p) {
                                self.msg_error(&e);
                            }
                        }
                        _ => self.open_archive_item_outside(ctx, pi, item, None),
                    }
                }
            }
            Cmd::FileView => self.view_or_edit(ctx, false),
            Cmd::FileEdit => self.view_or_edit(ctx, true),
            Cmd::Rename => self.start_rename(),
            Cmd::CopyTo => self.copy_move(false),
            Cmd::MoveTo => self.copy_move(true),
            // IDM_DELETE: Delete(!IsKeyDown(VK_SHIFT)) for the menu, toolbar and keyboard.
            Cmd::Delete { to_trash } => {
                let shift = ctx.input(|i| i.modifiers.shift);
                self.delete(to_trash && !shift)
            }
            Cmd::Split => self.split(),
            Cmd::Combine => self.combine(),
            Cmd::Properties => self.properties(),
            Cmd::Hash(m) => self.hash(ctx, m),
            Cmd::Diff => self.diff_files(),
            Cmd::VerCtrl(c) => self.ver_ctrl(c),
            Cmd::CreateFolder => self.create_item(true),
            Cmd::CreateFile => self.create_item(false),
            Cmd::AltStreams => self.open_alt_streams(),
            Cmd::Exit => ctx.send_viewport_cmd(ViewportCommand::Close),
            Cmd::SelectAll => self.panels[pi].select_all(true),
            Cmd::DeselectAll => self.panels[pi].select_all(false),
            Cmd::InvertSelection => self.panels[pi].invert_selection(),
            Cmd::Select | Cmd::Deselect => {
                let select = cmd == Cmd::Select;
                let d = ComboDialog::new(if select { "Select" } else { "Deselect" }, "Mask:", "*");
                self.modals.push(Modal::Combo(d, ComboPurpose::Select { panel: pi, select }));
            }
            Cmd::SelectByType => self.panels[pi].select_by_type(true),
            Cmd::DeselectByType => self.panels[pi].select_by_type(false),
            Cmd::ViewMode(m) => self.set_view_mode(m),
            Cmd::Arrange(i) => self.panels[pi].arrange_by(i),
            Cmd::FlatView => {
                let pi = self.focused;
                self.panels[pi].change_flat_mode(&self.settings);
            }
            Cmd::TwoPanels => self.toggle_two_panels(),
            Cmd::TimeLevel(l) => {
                self.settings.timestamp_level = l;
                for p in &mut self.panels {
                    p.timestamp_level = l;
                }
            }
            Cmd::TimeUtc => format::set_show_utc(!format::show_utc()),
            Cmd::ArchiveToolbar => self.settings.toolbars.show_archive ^= true,
            Cmd::StandardToolbar => self.settings.toolbars.show_standard ^= true,
            Cmd::LargeButtons => self.settings.toolbars.large_buttons ^= true,
            Cmd::ButtonsText => self.settings.toolbars.show_text ^= true,
            Cmd::OpenRoot => {
                self.panels[pi].open_root(&self.settings);
                self.after_folder_change(pi);
            }
            Cmd::OpenParent => {
                if self.panels[pi].open_parent(&self.settings) {
                    self.after_folder_change(pi);
                }
            }
            Cmd::FoldersHistory => {
                let items = self.settings.folder_history.clone();
                let d = ListViewDialog::history("Folders History", items.clone());
                self.modals.push(Modal::List(d, ListPurpose::FoldersHistory { panel: pi, items }));
            }
            Cmd::Refresh => self.panels[pi].refresh(),
            Cmd::AutoRefresh => self.settings.auto_refresh ^= true,
            Cmd::AddToFavorites(i) => {
                let path = self.panels[pi].current_path();
                if let Some(f) = self.settings.favorites.get_mut(i) {
                    *f = path;
                }
                self.settings.save();
            }
            Cmd::OpenFavorite(i) => self.open_favorite(i),
            Cmd::Options => {
                self.modals.push(Modal::Options(OptionsDialog::new(self.settings.options.clone(), crate::dialogs::options::PAGE_SETTINGS)))
            }
            Cmd::Benchmark => {
                if ops::archive_ops().is_none() {
                    self.msg_error(ops::NO_ENGINE_MESSAGE);
                    return;
                }
                let mut d = BenchmarkDialog::new();
                d.start(ctx);
                self.modals.push(Modal::Benchmark(Box::new(d)));
            }
            Cmd::Benchmark2 => self.modals.push(Modal::Benchmark2(Box::new(Bench2Dialog::new(ctx)))),
            Cmd::DeleteTempFiles => self.delete_temp_files(),
            Cmd::HelpContents => {
                let _ = std::process::Command::new("open").arg("https://www.7-zip.org/faq.html").spawn();
            }
            Cmd::About => self.modals.push(Modal::About(AboutDialog::new())),
            Cmd::Add => self.add_to_archive(),
            Cmd::Extract => self.extract(),
            Cmd::Test => self.test(ctx),
        }
    }

    // ------------------------------------------------------------------
    // Modal results
    // ------------------------------------------------------------------

    fn show_modals(&mut self, ctx: &Context) {
        let n = self.modals.len();
        if n == 0 {
            return;
        }
        // Lower dialogs are drawn disabled; only the top one is interactive.
        let mut result: Option<(usize, ModalAction)> = None;
        let mut applied: Option<crate::settings::FmOptions> = None;
        for idx in 0..n {
            let top = idx == n - 1;
            let modal = &mut self.modals[idx];
            let r: Option<ModalAction> = match modal {
                Modal::Msg(m, _) => m.show(ctx, top).map(|res| {
                    Box::new(move |app: &mut App, ctx: &Context| {
                        if let Some(Modal::Msg(_, purpose)) = app.take_modal_at_end() {
                            app.msg_done(ctx, purpose, res);
                        }
                    }) as ModalAction
                }),
                Modal::Password(d, _, _) => d.show(ctx, top).map(|res| {
                    Box::new(move |app: &mut App, ctx: &Context| {
                        if let Some(Modal::Password(d, pi, retry)) = app.take_modal_at_end() {
                            app.settings.extract.show_password = d.show_password;
                            if let Some(pw) = res {
                                app.retry_open(ctx, pi, retry, pw);
                            }
                        }
                    }) as ModalAction
                }),
                Modal::Compress(d) => d.show(ctx, top).map(|res| {
                    Box::new(move |app: &mut App, ctx: &Context| {
                        if let Some(Modal::Compress(d)) = app.take_modal_at_end()
                            && let Some(req) = res
                        {
                            d.save_info(&mut app.settings.compress, &req);
                            app.run_compress(ctx, req);
                        }
                    }) as ModalAction
                }),
                Modal::Extract(d) => d.show(ctx, top).map(|res| {
                    Box::new(move |app: &mut App, ctx: &Context| {
                        if let Some(Modal::Extract(d)) = app.take_modal_at_end()
                            && let Some(req) = res
                        {
                            d.save_info(&mut app.settings.extract, &req);
                            app.run_extract(ctx, req);
                        }
                    }) as ModalAction
                }),
                Modal::Copy(d, _) => d.show(ctx, top).map(|res| {
                    Box::new(move |app: &mut App, ctx: &Context| {
                        if let Some(Modal::Copy(_, purpose)) = app.take_modal_at_end()
                            && let Some(dest) = res
                        {
                            app.copy_done(ctx, purpose, dest);
                        }
                    }) as ModalAction
                }),
                Modal::Combo(d, _) => d.show(ctx, top).map(|res| {
                    Box::new(move |app: &mut App, _ctx: &Context| {
                        if let Some(Modal::Combo(_, purpose)) = app.take_modal_at_end()
                            && let Some(v) = res
                        {
                            app.combo_done(purpose, v);
                        }
                    }) as ModalAction
                }),
                Modal::List(d, _) => d.show(ctx, top).map(|res| {
                    Box::new(move |app: &mut App, _ctx: &Context| {
                        if let Some(Modal::List(_, purpose)) = app.take_modal_at_end()
                            && let (Some(sel), ListPurpose::FoldersHistory { panel, items }) = (res, purpose)
                            && let Some(path) = items.get(sel)
                        {
                            match app.panels[panel].bind_to_path(path, &app.settings) {
                                Ok(()) => app.after_folder_change(panel),
                                Err(e) => app.open_error(panel, &e, OpenRetry::Path(path.clone())),
                            }
                        }
                    }) as ModalAction
                }),
                Modal::Split(d, _) => d.show(ctx, top).map(|res| {
                    Box::new(move |app: &mut App, _ctx: &Context| {
                        if let Some(Modal::Split(_, src)) = app.take_modal_at_end()
                            && let Some((dest, volumes)) = res
                        {
                            app.split_confirm(src, dest, volumes);
                        }
                    }) as ModalAction
                }),
                Modal::About(d) => d.show(ctx, top, &self.icons).map(|_| {
                    Box::new(move |app: &mut App, _ctx: &Context| {
                        app.take_modal_at_end();
                    }) as ModalAction
                }),
                Modal::Options(d) => {
                    let r = d.show(ctx, top);
                    if let Some(o) = d.take_apply() {
                        applied = Some(o);
                    }
                    r.map(|res| {
                        Box::new(move |app: &mut App, _ctx: &Context| {
                            app.take_modal_at_end();
                            if let Some(o) = res {
                                app.settings.options = o;
                                app.apply_options();
                                app.settings.save();
                            }
                        }) as ModalAction
                    })
                }
                Modal::Benchmark(d) => d.show(ctx, top).map(|_| {
                    Box::new(move |app: &mut App, _ctx: &Context| {
                        app.take_modal_at_end();
                    }) as ModalAction
                }),
                Modal::Benchmark2(d) => d.show(ctx, top).map(|_| {
                    Box::new(move |app: &mut App, _ctx: &Context| {
                        app.take_modal_at_end();
                    }) as ModalAction
                }),
                Modal::VerRevert(d, _, _) => d.show(ctx, top).map(|answer| {
                    Box::new(move |app: &mut App, _ctx: &Context| {
                        if let Some(Modal::VerRevert(_, path, new)) = app.take_modal_at_end()
                            && answer == ops::OverwriteAnswer::Yes
                        {
                            if let Err(e) = crate::ver_ctrl::revert_write(&path, &new) {
                                app.msg_error(&e);
                            }
                            let pi = app.focused;
                            app.panels[pi].refresh();
                        }
                    }) as ModalAction
                }),
            };
            if let Some(f) = r
                && top
            {
                result = Some((idx, f));
            }
        }
        if let Some(o) = applied {
            self.settings.options = o;
            self.apply_options();
        }
        if let Some((_, f)) = result {
            f(self, ctx);
        }
    }

    fn take_modal_at_end(&mut self) -> Option<Modal> {
        self.modals.pop()
    }

    fn apply_options(&mut self) {
        let show_dots = self.settings.options.show_dots;
        for p in &mut self.panels {
            if p.show_dots != show_dots {
                p.show_dots = show_dots;
                p.refresh();
            }
        }
    }

    fn msg_done(&mut self, ctx: &Context, purpose: MsgPurpose, res: MsgResult) {
        match purpose {
            MsgPurpose::Info => {}
            MsgPurpose::Delete { panel, items, to_trash } => {
                if res == MsgResult::Yes {
                    self.do_delete(ctx, panel, items, to_trash);
                }
            }
            MsgPurpose::Split { src, dest, volumes } => {
                if res == MsgResult::Yes {
                    self.start_job(ctx, "Splitting...", false, JobFollowUp::Refresh, None, move |ui| {
                        std::fs::create_dir_all(&dest)?;
                        fs_ops::split_file(&src, &dest, &volumes, ui).map(|_| JobOutput::None)
                    });
                }
            }
            MsgPurpose::CopyToArchive { panel, sources, is_move } => {
                if res == MsgResult::Yes {
                    match self.panels[panel].folder.copy_from(&sources, is_move) {
                        Ok(job) => {
                            self.start_job(ctx, "Updating", true, JobFollowUp::Refresh, None, move |ui| job(ui).map(|_| JobOutput::None))
                        }
                        Err(e) => self.msg_error(&e.to_string()),
                    }
                }
            }
        }
    }

    fn copy_done(&mut self, ctx: &Context, purpose: CopyPurpose, dest: String) {
        match purpose {
            CopyPurpose::CopyMove { panel, items, is_move } => {
                self.settings.add_copy_history(&dest);
                self.do_copy_move(ctx, panel, items, is_move, dest)
            }
            CopyPurpose::Combine { parts, name } => {
                self.settings.add_copy_history(&dest);
                let dir = PathBuf::from(dest.trim());
                let target = if dir.is_dir() || dest.ends_with('/') { dir.join(&name) } else { dir };
                self.start_job(ctx, "Combining...", false, JobFollowUp::Refresh, None, move |ui| {
                    if let Some(d) = target.parent() {
                        std::fs::create_dir_all(d)?;
                    }
                    fs_ops::combine_files(&parts, &target, ui).map(|_| JobOutput::None)
                });
            }
        }
    }

    fn combo_done(&mut self, purpose: ComboPurpose, value: String) {
        match purpose {
            ComboPurpose::CreateFolder { panel } | ComboPurpose::CreateFile { panel } => {
                let folder = matches!(purpose, ComboPurpose::CreateFolder { .. });
                let name = value.trim().to_string();
                if name.is_empty() {
                    return;
                }
                if folder {
                    match self.panels[panel].folder.create_folder_job(&name) {
                        Some(Ok(job)) => {
                            let ctx = crate::progress::context();
                            self.start_wait_job(&ctx, "Create Folder", panel, name, job);
                            return;
                        }
                        Some(Err(e)) => {
                            self.msg_error(&format!("Error Creating Folder\n{e}"));
                            return;
                        }
                        None => {}
                    }
                }
                let p = &mut self.panels[panel];
                let r = if folder { p.folder.create_folder(&name) } else { p.folder.create_file(&name) };
                match r {
                    Ok(()) => {
                        let _ = p.folder.load_items();
                        let first = name.split('/').next().unwrap_or(&name).to_string();
                        p.rebuild(Some(&first), &[&first]);
                    }
                    Err(e) => {
                        let t = if folder { "Error Creating Folder" } else { "Error Creating File" };
                        self.msg_error(&format!("{t}\n{e}"));
                    }
                }
            }
            ComboPurpose::Select { panel, select } => self.panels[panel].select_by_mask(value.trim(), select),
        }
    }

    fn split_confirm(&mut self, src: PathBuf, dest: String, volumes: Vec<u64>) {
        let size = std::fs::metadata(&src).map(|m| m.len()).unwrap_or(0);
        if volumes.len() == 1 && volumes[0] >= size {
            self.msg_error("Volume size must be smaller than size of original file");
            return;
        }
        // Number of volumes (last size repeats).
        let mut n = 0u64;
        let mut left = size;
        let mut i = 0;
        while left > 0 {
            let v = volumes[i.min(volumes.len() - 1)];
            left = left.saturating_sub(v);
            n += 1;
            i += 1;
        }
        self.settings.add_copy_history(&dest);
        let text = format!("Are you sure you want to split file into {n} volumes?");
        let m = MsgBox::new("Confirm Splitting", &text, Some(MsgIcon::Question), MsgButtons::YesNoCancel);
        self.modals.push(Modal::Msg(m, MsgPurpose::Split { src, dest: PathBuf::from(dest.trim()), volumes }));
    }

    fn run_compress(&mut self, ctx: &Context, req: ops::CompressRequest) {
        let Some(eng) = ops::archive_ops() else {
            self.msg_error(ops::NO_ENGINE_MESSAGE);
            return;
        };
        self.start_job(ctx, "Compressing", true, JobFollowUp::Refresh, None, move |ui| eng.compress(req, ui).map(|_| JobOutput::None));
    }

    fn run_extract(&mut self, ctx: &Context, req: ops::ExtractRequest) {
        let Some(eng) = ops::archive_ops() else {
            self.msg_error(ops::NO_ENGINE_MESSAGE);
            return;
        };
        self.start_job(ctx, "Extracting", false, JobFollowUp::Refresh, None, move |ui| eng.extract(req, ui).map(|_| JobOutput::None));
    }

    // ------------------------------------------------------------------
    // Keyboard (PanelKey.cpp OnKeyDown)
    // ------------------------------------------------------------------

    fn handle_keys(&mut self, ctx: &Context) {
        if !self.modals.is_empty() || ctx.egui_wants_keyboard_input() {
            return;
        }
        let events = ctx.input(|i| i.events.clone());
        let mut cmds: Vec<Cmd> = Vec::new();
        for ev in events {
            match ev {
                egui::Event::Key { key, pressed: true, modifiers, .. } => {
                    if let Some(c) = self.key_command(key, modifiers) {
                        cmds.push(c);
                    }
                }
                egui::Event::Text(t) => {
                    let m = ctx.input(|i| i.modifiers);
                    if m.command || m.ctrl || m.alt {
                        continue;
                    }
                    match t.as_str() {
                        "+" => cmds.push(Cmd::Select),
                        "-" => cmds.push(Cmd::Deselect),
                        "*" => cmds.push(Cmd::InvertSelection),
                        "\\" => cmds.push(Cmd::OpenRoot),
                        " " => {
                            let p = &mut self.panels[self.focused];
                            if let Some(r) = p.focused_row {
                                let v = !p.is_row_selected(r);
                                p.set_row_selected(r, v);
                            }
                        }
                        s if !s.trim().is_empty() => self.panels[self.focused].type_ahead(s),
                        _ => {}
                    }
                }
                egui::Event::Copy => {}
                _ => {}
            }
        }
        for c in cmds {
            self.exec(ctx, c);
        }
    }

    fn key_command(&mut self, key: Key, m: Modifiers) -> Option<Cmd> {
        let ctrl = m.command || m.ctrl;
        let pi = self.focused;
        if let Some(t) = if !ctrl || matches!(key, Key::Home | Key::End) { listview::nav_target(&self.panels[pi], key) } else { None } {
            let p = &mut self.panels[pi];
            p.move_focus(t, m.shift, ctrl);
            return None;
        }
        let digit = match key {
            Key::Num0 => Some(0),
            Key::Num1 => Some(1),
            Key::Num2 => Some(2),
            Key::Num3 => Some(3),
            Key::Num4 => Some(4),
            Key::Num5 => Some(5),
            Key::Num6 => Some(6),
            Key::Num7 => Some(7),
            Key::Num8 => Some(8),
            Key::Num9 => Some(9),
            _ => None,
        };
        if let Some(d) = digit {
            if m.alt && m.shift {
                return Some(Cmd::AddToFavorites(d));
            }
            if m.alt {
                return Some(Cmd::OpenFavorite(d));
            }
            if ctrl && (1..=4).contains(&d) {
                return Some(Cmd::ViewMode(ViewMode::from_index(d - 1)));
            }
            return None;
        }
        Some(match key {
            Key::Enter if m.alt || (ctrl && !m.shift) => Cmd::Properties,
            Key::Enter if m.shift => Cmd::OpenOutside,
            Key::Enter => Cmd::Open,
            Key::Backspace if ctrl => Cmd::Delete { to_trash: !m.shift },
            Key::Backspace => Cmd::OpenParent,
            Key::ArrowUp if ctrl => Cmd::OpenParent,
            Key::ArrowDown if ctrl => Cmd::Open,
            Key::PageDown if ctrl => Cmd::OpenInside,
            Key::PageUp if ctrl => Cmd::OpenParent,
            Key::Delete => Cmd::Delete { to_trash: !m.shift },
            Key::F1 => Cmd::HelpContents,
            Key::F2 => Cmd::Rename,
            Key::F3 if ctrl => Cmd::Arrange(0),
            Key::F4 if ctrl => Cmd::Arrange(1),
            Key::F5 if ctrl => Cmd::Arrange(2),
            Key::F6 if ctrl => Cmd::Arrange(3),
            Key::F7 if ctrl => Cmd::Arrange(4),
            Key::F3 => Cmd::FileView,
            Key::F4 => Cmd::FileEdit,
            Key::F5 => Cmd::CopyTo,
            Key::F6 => Cmd::MoveTo,
            Key::F7 => Cmd::CreateFolder,
            Key::F9 => Cmd::TwoPanels,
            Key::F12 if m.alt => Cmd::FoldersHistory,
            Key::A if ctrl => Cmd::SelectAll,
            Key::R if ctrl => Cmd::Refresh,
            Key::N if ctrl => Cmd::CreateFile,
            Key::I if ctrl => Cmd::Properties,
            Key::Backslash if ctrl => Cmd::OpenRoot,
            Key::Plus | Key::Equals if m.shift && !ctrl => Cmd::SelectAll,
            Key::Minus if m.shift && !ctrl => Cmd::DeselectAll,
            Key::Plus | Key::Equals if m.alt => Cmd::SelectByType,
            Key::Minus if m.alt => Cmd::DeselectByType,
            Key::Insert => {
                let p = &mut self.panels[pi];
                if let Some(r) = p.focused_row {
                    let v = !p.is_row_selected(r);
                    p.set_row_selected(r, v);
                    if r + 1 < p.num_rows() {
                        p.focused_row = Some(r + 1);
                        p.scroll_to_focused = true;
                    }
                }
                return None;
            }
            Key::Tab if self.num_panels == 2 => {
                self.focused = 1 - self.focused;
                return None;
            }
            _ => return None,
        })
    }

    // ------------------------------------------------------------------
    // Drawing
    // ------------------------------------------------------------------

    fn address_bar(&mut self, ui: &mut Ui, rect: Rect, pi: usize) -> Option<Cmd> {
        let mut out = None;
        let p = ui.painter();
        p.rect_filled(rect, 0.0, CHROME);
        // Up one level button (the header toolbar of the panel).
        let up = Rect::from_min_size(pos2(rect.min.x + 2.0, rect.min.y + 2.0), vec2(24.0, rect.height() - 4.0));
        let resp = ui.interact(up, Id::unique(("up", pi)), Sense::click());
        if resp.hovered() {
            p.rect_filled(up, 0.0, TOOLBAR_HOT);
            p.rect_stroke(up, 0.0, Stroke::new(1.0, TOOLBAR_HOT_BORDER), egui::StrokeKind::Inside);
        }
        icons::paint_up_folder(ui.painter(), Rect::from_center_size(up.center(), vec2(16.0, 16.0)), true);
        if resp.clicked() {
            self.focused = pi;
            out = Some(Cmd::OpenParent);
        }
        let resp = resp.on_hover_text("Up One Level");
        let _ = resp;
        // Path combo (ComboBoxEx with the path hierarchy).
        let combo_rect = Rect::from_min_max(pos2(up.max.x + 3.0, rect.min.y + 2.0), pos2(rect.max.x - 2.0, rect.max.y - 2.0));
        let panel = &mut self.panels[pi];
        let mut items: Vec<String> = Vec::new();
        items.push(String::new());
        items.push(format!("{}/", crate::root_folder::COMPUTER_NAME));
        items.push(format!("{}/", crate::root_folder::documents_dir().to_string_lossy().trim_end_matches('/')));
        let cur = panel.current_path();
        let mut acc = String::new();
        for comp in cur.split('/').filter(|c| !c.is_empty()) {
            acc.push('/');
            acc.push_str(comp);
            items.push(format!("{acc}/"));
        }
        if cur.starts_with('/') {
            items.insert(3, "/".into());
        }
        let display: Vec<String> = items.iter().map(|s| if s.is_empty() { "Root".to_string() } else { s.clone() }).collect();
        let id = Id::unique(("path_combo", pi));
        let mut text = panel.path_text.clone();
        let (picked, te) = widgets::combo_edit_ex(ui, combo_rect, id, &mut text, &display, true);
        // CBENF_RETURN / CBENF_ESCAPE: the edit gives up focus on Enter and Escape, so they are
        // seen through `lost_focus`. The key is consumed so that the list does not also act on it
        // (Enter would open the focused item).
        let ended = te.lost_focus();
        let enter = ended && ui.ctx().input_mut(|i| i.consume_key(egui::Modifiers::NONE, Key::Enter));
        let esc = ended && ui.ctx().input_mut(|i| i.consume_key(egui::Modifiers::NONE, Key::Escape));
        panel.path_text = text.clone();
        if te.has_focus() || ended {
            self.focused = pi;
        }
        let typed = picked.is_none();
        let target = if let Some(i) = picked {
            Some(items[i].clone())
        } else if enter {
            Some(text.clone())
        } else {
            None
        };
        if esc {
            panel.path_text = panel.current_path();
        }
        if let Some(t) = target {
            ui.ctx().memory_mut(|m| m.surrender_focus(id));
            match panel.bind_to_path(&t, &self.settings) {
                Ok(()) => self.after_folder_change(pi),
                Err(e) => {
                    // OnNotifyComboBoxEnter returns FALSE: a typed path stays in the edit to be
                    // corrected; a picked one is replaced by the current folder.
                    self.panels[pi].path_text = if typed { t.clone() } else { self.panels[pi].current_path() };
                    self.open_error(pi, &e, OpenRetry::Path(t.clone()));
                }
            }
        }
        out
    }

    fn draw_panel(&mut self, ui: &mut Ui, rect: Rect, pi: usize, modal_open: bool) -> Option<Cmd> {
        let mut cmd = None;
        let addr = Rect::from_min_size(rect.min, vec2(rect.width(), ADDRESS_H));
        if let Some(c) = self.address_bar(ui, addr, pi) {
            cmd = Some(c);
        }
        let status = Rect::from_min_max(pos2(rect.min.x, rect.max.y - statusbar::HEIGHT), rect.max);
        let list = Rect::from_min_max(pos2(rect.min.x, addr.max.y), pos2(rect.max.x, status.min.y));
        let focused = self.focused == pi && !modal_open;
        let opts = self.settings.options.clone();
        let out = listview::show(ui, list, &mut self.panels[pi], &mut self.icons, focused, opts.full_row, opts.show_grid);
        if out.clicked {
            if self.focused != pi {
                self.focused = pi;
            }
            ui.ctx().memory_mut(|m| m.surrender_focus(Id::unique(("path_combo", pi))));
        }
        if out.selection_changed {
            self.panels[pi].request_dir_stats(ui.ctx());
        }
        if let Some(row) = out.activated {
            self.focused = pi;
            let r = self.panels[pi].open_row(row, &self.settings, false);
            self.handle_open_result(ui.ctx(), pi, r);
        } else if opts.single_click && out.clicked && out.selection_changed {
            // single-click mode opens on click
        }
        if let Some((item, name)) = out.rename_commit {
            self.finish_rename(pi, item, name);
        }
        self.panel_geom[pi] = drag::PanelGeom { rect, hit_row: out.hit_row };
        if out.drag_started && !modal_open && self.drag.is_none() {
            self.begin_panel_drag(pi);
        }
        // Context menus
        if let Some(body) = &out.body {
            let st = self.file_menu_state();
            let mut c = None;
            menu::context_menu(body, |ui| menu::file_menu_items(ui, &st, false, &mut c));
            if c.is_some() {
                cmd = c;
            }
        }
        if let Some(h) = &out.header {
            let pn = &self.panels[pi];
            let cols: Vec<(String, bool, bool)> =
                pn.columns.iter().map(|c| (pn.col_name(c.prop), c.visible, c.prop == PropId::Name)).collect();
            let mut toggled = None;
            menu::context_menu(h, |ui| toggled = menu::columns_menu(ui, &cols));
            if let Some(i) = toggled {
                let p = &mut self.panels[pi];
                p.columns[i].visible = !p.columns[i].visible;
                p.save_columns_into_settings_cache();
            }
        }
        self.panels[pi].poll_dir_stats();
        statusbar::show(ui, status, &self.panels[pi]);
        cmd
    }

    fn process_open_requests(&mut self) {
        // Documents opened from Finder after launch get their own instance (7zFM.exe per file).
        if !self.launched && self.launch_time.elapsed() > Duration::from_secs(2) {
            self.launched = true;
            crate::macos::mark_launched();
        }
        self.spawn_queue.extend(crate::macos::SPAWN_REQUESTS.lock().unwrap_or_else(|e| e.into_inner()).drain(..));
        let mut reqs: Vec<PathBuf> = std::mem::take(&mut self.pending_open);
        reqs.extend(OPEN_REQUESTS.lock().unwrap_or_else(|e| e.into_inner()).drain(..));
        // Several files at once: the first opens here, each other one in a new instance.
        if reqs.len() > 1 {
            self.spawn_queue.extend(reqs.split_off(1).into_iter().map(Some));
        }
        // New windows cascade from this one, so wait until its position is known.
        if !self.spawn_queue.is_empty() && (self.last_outer_rect.is_some() || self.launch_time.elapsed() > Duration::from_secs(1)) {
            for p in std::mem::take(&mut self.spawn_queue) {
                self.spawn_instance(p.as_deref());
            }
        }
        for p in reqs {
            let s = p.to_string_lossy().into_owned();
            let pi = self.focused;
            match self.panels[pi].bind_to_path(&s, &self.settings) {
                Ok(()) => self.after_folder_change(pi),
                Err(e) => self.open_error(pi, &e, OpenRetry::Path(s.clone())),
            }
        }
    }

    /// Starts another RustyZip process (a new 7zFM.exe), opening `path` if given. Its window is
    /// cascaded from this one.
    fn spawn_instance(&mut self, path: Option<&Path>) {
        use std::os::unix::process::CommandExt;
        let exe = match std::env::current_exe() {
            Ok(e) => e,
            Err(e) => return self.msg_error(&e.to_string()),
        };
        let mut c = std::process::Command::new(exe);
        if let Some(p) = path {
            c.arg(p);
        }
        // At launch the window position may not be known yet: use the saved one.
        let w = &self.settings.window;
        let pos = self.last_outer_rect.map(|r| r.min).or((w.x >= 0.0 && w.y >= 0.0).then(|| pos2(w.x, w.y)));
        if let Some(p) = pos {
            c.env(CASCADE_ENV, format!("{},{}", p.x, p.y));
        }
        // Its own process group: it outlives this instance and its terminal.
        c.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).process_group(0);
        if let Err(e) = c.spawn() {
            self.msg_error(&e.to_string());
        }
    }

    pub fn save_settings(&mut self) {
        if self.shot.is_some() {
            return;
        }
        let s = &mut self.settings;
        s.panel_paths = self.panels.iter().map(|p| p.current_path()).collect();
        s.list_modes = self.panels.iter().map(|p| p.view_mode).collect();
        s.flat_views = self.panels.iter().map(|p| p.flat_arc).collect();
        for p in &self.panels {
            p.save_columns_into_settings_cache();
        }
        panel::COLUMN_CACHE.with(|c| {
            for (k, v) in c.borrow().iter() {
                s.columns.insert(k.clone(), v.clone());
            }
        });
        s.window.num_panels = self.num_panels as u32;
        s.window.current_panel = self.focused as u32;
        s.window.split_pos = self.split_ratio;
        s.window.maximized = self.maximized;
        if let Some(r) = self.last_outer_rect
            && !self.maximized
        {
            s.window.x = r.min.x.max(0.0);
            s.window.y = r.min.y.max(0.0);
        }
        s.save();
    }

    fn top_window_id(&self) -> Option<egui::ViewportId> {
        if let Some(m) = self.modals.last() {
            return Some(match m {
                Modal::Msg(d, _) => d.win.id,
                Modal::Compress(d) => d.win.id,
                Modal::Extract(d) => d.win.id,
                Modal::Copy(d, _) => d.win.id,
                Modal::Combo(d, _) => d.win.id,
                Modal::List(d, _) => d.win.id,
                Modal::Split(d, _) => d.win.id,
                Modal::About(d) => d.win.id,
                Modal::Options(d) => d.win.id,
                Modal::Benchmark(d) => d.win.id,
                Modal::Benchmark2(d) => d.win.id,
                Modal::Password(d, _, _) => d.win.id,
                Modal::VerRevert(d, _, _) => d.win.id,
            });
        }
        self.jobs.iter().rev().find(|j| j.is_visible()).map(|j| j.win.id)
    }

    /// Screenshot automation step (see `ShotState`).
    fn shot_step(&mut self, ctx: &Context) {
        let Some(st) = &mut self.shot else { return };
        st.frame += 1;
        let frame = st.frame;
        ctx.request_repaint_after(Duration::from_millis(30));
        if st.done.load(std::sync::atomic::Ordering::SeqCst) {
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }
        if frame == 2 {
            // Occluded windows get no redraws on macOS: keep the automation window visible.
            ctx.send_viewport_cmd(ViewportCommand::WindowLevel(egui::WindowLevel::AlwaysOnTop));
        }
        // RUSTYZIP_SHOT_CMD_FRAME: run the command later (e.g. after an archive opened).
        let cmd_frame: u32 = std::env::var("RUSTYZIP_SHOT_CMD_FRAME").ok().and_then(|v| v.parse().ok()).unwrap_or(4);
        if frame == cmd_frame {
            if std::env::var("RUSTYZIP_SHOT_PANELS").as_deref() == Ok("2") {
                self.num_panels = 2;
            }
            if let Ok(p2) = std::env::var("RUSTYZIP_SHOT_PATH2") {
                let o = 1 - self.focused;
                let _ = self.panels[o].bind_to_path(&p2, &self.settings);
            }
            let st = self.shot.as_ref().unwrap();
            let sel = st.select.clone();
            let cmd = st.cmd.clone();
            if !sel.is_empty() {
                let p = &mut self.panels[self.focused];
                for name in sel.split(',') {
                    if let Some(r) = (0..p.num_rows()).find(|&r| p.item_of_row(r).is_some_and(|i| p.item_name(i) == name)) {
                        p.set_row_selected(r, true);
                        p.focused_row = Some(r);
                    }
                }
                p.request_dir_stats(ctx);
            }
            let c = match cmd.as_str() {
                "add" => Some(Cmd::Add),
                "extract" => Some(Cmd::Extract),
                "test" => Some(Cmd::Test),
                "about" => Some(Cmd::About),
                "options" => Some(Cmd::Options),
                "bench" => Some(Cmd::Benchmark),
                "bench2" => Some(Cmd::Benchmark2),
                "copy" => Some(Cmd::CopyTo),
                "props" => Some(Cmd::Properties),
                "delete" => Some(Cmd::Delete { to_trash: true }),
                "mkdir" => Some(Cmd::CreateFolder),
                "split" => Some(Cmd::Split),
                "flat" => Some(Cmd::FlatView),
                "history" => Some(Cmd::FoldersHistory),
                "large" => Some(Cmd::ViewMode(ViewMode::LargeIcons)),
                "small" => Some(Cmd::ViewMode(ViewMode::SmallIcons)),
                "list" => Some(Cmd::ViewMode(ViewMode::List)),
                "open" => Some(Cmd::Open),
                "crc" => Some(Cmd::Hash(HashMethod::Crc32)),
                "hashall" => Some(Cmd::Hash(HashMethod::All)),
                "addzip" | "add7z" => {
                    let p = self.panel();
                    let sources = p.operated_fs_paths();
                    let base = p.fs_dir().unwrap_or_default();
                    let fmt = if cmd == "addzip" { "zip" } else { "7z" };
                    let name = sources.first().and_then(|s| s.file_name()).map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                    let req = ops::CompressRequest {
                        archive_path: base.join(format!("{name}.{fmt}")),
                        sources,
                        base_dir: base,
                        format: fmt.into(),
                        level: 5,
                        password: std::env::var("RUSTYZIP_SHOT_PASSWORD").unwrap_or_default(),
                        ..Default::default()
                    };
                    self.run_compress(ctx, req);
                    None
                }
                // The Add dialog with "Create SFX archive" checked.
                "add_sfx" => {
                    self.exec(ctx, Cmd::Add);
                    if let Some(Modal::Compress(d)) = self.modals.last_mut() {
                        d.click_sfx(true);
                    }
                    None
                }
                // Compress the selection into a 7z SFX named RUSTYZIP_SHOT_ARG.
                "add_sfx_run" => {
                    let p = self.panel();
                    let sources = p.operated_fs_paths();
                    let base = p.fs_dir().unwrap_or_default();
                    let req = ops::CompressRequest {
                        archive_path: base.join(std::env::var("RUSTYZIP_SHOT_ARG").unwrap_or_else(|_| "setup".into())),
                        sources,
                        base_dir: base,
                        format: "7z".into(),
                        level: 5,
                        create_sfx: true,
                        password: std::env::var("RUSTYZIP_SHOT_PASSWORD").unwrap_or_default(),
                        ..Default::default()
                    };
                    self.run_compress(ctx, req);
                    None
                }
                "extract_run" => {
                    let p = self.panel();
                    let archives = p.operated_fs_paths();
                    let out = p.fs_dir().unwrap_or_default().join("*");
                    self.run_extract(ctx, ops::ExtractRequest { archives, output_dir: out, ..Default::default() });
                    None
                }
                // Add files (RUSTYZIP_SHOT_ARG, comma separated) into the opened archive folder.
                "addfiles" => {
                    let sources: Vec<PathBuf> = std::env::var("RUSTYZIP_SHOT_ARG")
                        .unwrap_or_default()
                        .split(',')
                        .filter(|s| !s.is_empty())
                        .map(PathBuf::from)
                        .collect();
                    let pi = self.focused;
                    self.msg_done(ctx, MsgPurpose::CopyToArchive { panel: pi, sources, is_move: false }, MsgResult::Yes);
                    None
                }
                // Rename the focused item to RUSTYZIP_SHOT_ARG.
                "rename_now" => {
                    let pi = self.focused;
                    let arg = std::env::var("RUSTYZIP_SHOT_ARG").unwrap_or_default();
                    if let Some(item) = self.panels[pi].focused_item() {
                        self.finish_rename(pi, item, arg);
                    }
                    None
                }
                // Create Folder RUSTYZIP_SHOT_ARG.
                "mkdir_now" => {
                    let pi = self.focused;
                    let arg = std::env::var("RUSTYZIP_SHOT_ARG").unwrap_or_default();
                    self.combo_done(ComboPurpose::CreateFolder { panel: pi }, arg);
                    None
                }
                // Act as a drop target that asks for the selected archive items as file
                // promises, at RUSTYZIP_SHOT_ARG/<name> ("<dir>,rename": at <dir>/renamed-<name>).
                "promise" => {
                    let arg = std::env::var("RUSTYZIP_SHOT_ARG").unwrap_or_default();
                    let (dir, rename) = match arg.strip_suffix(",rename") {
                        Some(d) => (d.to_string(), true),
                        None => (arg, false),
                    };
                    self.shot_promise(ctx, std::path::Path::new(&dir), rename);
                    None
                }
                "altstreams" => Some(Cmd::AltStreams),
                "delete_now" => {
                    let pi = self.focused;
                    let items = self.panels[pi].operated_items();
                    self.do_delete(ctx, pi, items, false);
                    None
                }
                "progress" => {
                    self.start_job(ctx, "Compressing", true, JobFollowUp::Nothing, None, |ui| {
                        ui.set_total(1 << 30);
                        ui.set_files(0, 1234);
                        ui.set_current_file("/Users/demo/Documents/Projects/big-file.iso");
                        let mut done = 0u64;
                        while !ui.is_cancelled() {
                            std::thread::sleep(Duration::from_millis(50));
                            done = (done + (7 << 20)).min(1 << 30);
                            ui.set_completed(done);
                            ui.set_ratio_info(done, done / 3);
                            ui.set_files(done >> 20, 1234);
                        }
                        Err(SzError::Aborted)
                    });
                    None
                }
                _ => None,
            };
            if let Some(c) = c {
                self.exec(ctx, c);
            }
        }
        // Auto-answer password prompts of running jobs (RUSTYZIP_SHOT_PASSWORD).
        if let Ok(pw) = std::env::var("RUSTYZIP_SHOT_PASSWORD") {
            if frame > 6
                && matches!(self.modals.last(), Some(Modal::Password(..)))
                && let Some(Modal::Password(_, pi, retry)) = self.modals.pop()
            {
                self.retry_open(ctx, pi, retry, pw.clone());
            }
            for j in &self.jobs {
                if matches!(j.job.shared.pending_request(), Some(crate::progress::UiRequest::Password)) {
                    j.job.shared.reply(crate::progress::UiReply::Password(Some(pw.clone())));
                }
            }
        }
        let shot_frame: u32 = std::env::var("RUSTYZIP_SHOT_FRAME").ok().and_then(|v| v.parse().ok()).unwrap_or(40);
        if frame == shot_frame {
            let st = self.shot.as_ref().unwrap();
            let path = st.path.clone();
            let done = st.done.clone();
            let ctx2 = ctx.clone();
            let target = if std::env::var("RUSTYZIP_SHOT_MAIN").is_ok() { None } else { self.top_window_id() };
            let cmd = ViewportCommand::Screenshot(egui::ScreenshotCallback::new(move |img: Arc<egui::ColorImage>| {
                let [w, h] = img.resolution();
                let mut buf = image::RgbaImage::new(w as u32, h as u32);
                for (i, px) in img.pixels().iter().enumerate() {
                    let [r, g, b, a] = px.to_srgba_unmultiplied();
                    buf.put_pixel((i % w) as u32, (i / w) as u32, image::Rgba([r, g, b, a]));
                }
                let _ = buf.save(&path);
                done.store(true, std::sync::atomic::Ordering::SeqCst);
                ctx2.request_repaint();
            }));
            match target {
                Some(id) => ctx.send_viewport_cmd_to(id, cmd),
                None => ctx.send_viewport_cmd(cmd),
            }
        }
    }

    pub fn cleanup(&mut self) {
        for d in &self.temp_dirs {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    /// One frame.
    pub fn frame(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        self.process_open_requests();
        self.shot_step(&ctx);
        let (outer, inner, maximized) = ctx.input(|i| (i.viewport().outer_rect, i.viewport().inner_rect, i.viewport().maximized));
        if let Some(o) = outer {
            self.last_outer_rect = Some(o);
        }
        if let Some(m) = maximized {
            self.maximized = m;
        }
        if let Some(r) = inner
            && !self.maximized
        {
            self.settings.window.width = r.width();
            self.settings.window.height = r.height();
        }
        dialogs::set_parent_rect(outer.or(inner));

        // Window title = current folder (7-Zip shows the path of the focused panel).
        let title = {
            let p = self.panels[self.focused].current_path();
            if p.is_empty() { "RustyZip".to_string() } else { p }
        };
        if title != self.window_title {
            ctx.send_viewport_cmd(ViewportCommand::Title(title.clone()));
            self.window_title = title;
        }

        // Auto refresh (polling the directory mtime; the Windows version uses change notifications).
        if self.settings.auto_refresh && self.last_refresh_check.elapsed() > Duration::from_millis(1500) {
            self.last_refresh_check = Instant::now();
            for i in 0..self.num_panels {
                if self.panels[i].dir_changed_on_disk() {
                    self.panels[i].refresh();
                }
            }
        }
        if self.settings.auto_refresh {
            ctx.request_repaint_after(Duration::from_millis(2000));
        }

        self.start_pending_opens(&ctx);
        // WaitMode operations (opening an archive, rename in an archive) block the window.
        let modal_open = !self.modals.is_empty() || self.jobs.iter().any(|j| j.job.wait_mode);
        let mut cmd: Option<Cmd> = None;
        let full = ui.max_rect();
        ui.painter().rect_filled(full, 0.0, CHROME);

        // Menu bar
        let menu_h = 21.0;
        let menu_rect = Rect::from_min_size(full.min, vec2(full.width(), menu_h));
        ui.painter().rect_filled(menu_rect, 0.0, MENU_BAR_BG);
        {
            let st = MenuState {
                view_mode: self.panel().view_mode,
                sort: self.panel().sort,
                flat_view: self.panel().flat_mode(),
                two_panels: self.num_panels == 2,
                archive_toolbar: self.settings.toolbars.show_archive,
                standard_toolbar: self.settings.toolbars.show_standard,
                large_buttons: self.settings.toolbars.large_buttons,
                buttons_text: self.settings.toolbars.show_text,
                auto_refresh: self.settings.auto_refresh,
                timestamp_level: self.settings.timestamp_level,
                favorites: &self.settings.favorites.clone(),
                file: self.file_menu_state(),
            };
            let mut mui = ui.new_child(egui::UiBuilder::new().max_rect(menu_rect).layout(egui::Layout::left_to_right(egui::Align::Center)));
            if modal_open {
                mui.disable();
            }
            if let Some(c) = menu::menu_bar(&mut mui, &st) {
                cmd = Some(c);
            }
        }
        // Toolbar
        let tb_h = toolbar::height(&self.settings.toolbars);
        let mut y = menu_rect.max.y;
        if tb_h > 0.0 {
            let tb_rect = Rect::from_min_size(pos2(full.min.x, y), vec2(full.width(), tb_h));
            ui.painter().hline(tb_rect.x_range(), tb_rect.min.y + 0.5, Stroke::new(1.0, Color32::from_rgb(0xE3, 0xE3, 0xE3)));
            let toolbar_opts = self.settings.toolbars;
            let me = &*self;
            let enabled = |c: &Cmd| me.cmd_enabled(c) && !modal_open;
            let mut tui = ui.new_child(egui::UiBuilder::new().max_rect(tb_rect));
            if let Some(c) = toolbar::show(&mut tui, tb_rect, &toolbar_opts, &me.icons, &enabled) {
                cmd = Some(c);
            }
            y = tb_rect.max.y;
            ui.painter().hline(full.x_range(), y - 0.5, Stroke::new(1.0, Color32::from_rgb(0xDA, 0xDA, 0xDA)));
        }
        // Panels
        let area = Rect::from_min_max(pos2(full.min.x, y), full.max);
        if self.num_panels == 2 {
            let split_x = area.min.x + (area.width() * self.split_ratio).round();
            let left = Rect::from_min_max(area.min, pos2(split_x - SPLITTER_W / 2.0, area.max.y));
            let right = Rect::from_min_max(pos2(split_x + SPLITTER_W / 2.0, area.min.y), area.max);
            let splitter = Rect::from_min_max(pos2(left.max.x, area.min.y), pos2(right.min.x, area.max.y));
            let sresp = ui.interact(splitter, Id::unique("splitter"), Sense::drag());
            if sresp.hovered() || sresp.dragged() {
                ctx.set_cursor_icon(egui::CursorIcon::ResizeHorizontal);
            }
            if sresp.dragged()
                && let Some(p) = ctx.pointer_latest_pos()
            {
                self.split_ratio = ((p.x - area.min.x) / area.width()).clamp(0.1, 0.9);
            }
            if let Some(c) = self.draw_panel(ui, left, 0, modal_open) {
                cmd = Some(c);
            }
            if let Some(c) = self.draw_panel(ui, right, 1, modal_open) {
                cmd = Some(c);
            }
        } else {
            self.focused = 0;
            if let Some(c) = self.draw_panel(ui, area, 0, modal_open) {
                cmd = Some(c);
            }
        }

        self.update_drag(&ctx, modal_open);

        // Block input to the main window while a modal dialog is open (modal dialog behaviour).
        if modal_open {
            let resp = egui::Area::new(Id::unique("modal_blocker"))
                .order(egui::Order::Foreground)
                .fixed_pos(full.min)
                .show(&ctx, |ui| {
                    let (_, r) = ui.allocate_exact_size(full.size(), Sense::click_and_drag());
                    r
                })
                .inner;
            if (resp.clicked() || resp.secondary_clicked())
                && let Some(Modal::Msg(m, _)) = self.modals.last()
            {
                ctx.send_viewport_cmd_to(m.win.id, ViewportCommand::Focus);
            }
        }

        self.handle_keys(&ctx);
        if let Some(c) = cmd
            && !modal_open
        {
            self.exec(&ctx, c);
        }

        // Dialogs and progress windows
        self.show_modals(&ctx);
        let mut finished = Vec::new();
        for (i, j) in self.jobs.iter_mut().enumerate() {
            if let Some(r) = j.show(&ctx, true) {
                finished.push((i, r));
            }
        }
        for (i, r) in finished.into_iter().rev() {
            let j = self.jobs.remove(i);
            let follow = j.job.follow_up.clone();
            self.job_finished(&ctx, follow, r);
        }
        let _ = Align2::LEFT_TOP;
        let _ = Path::new("");
        let _ = FolderKind::Other;
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, frame: &mut eframe::Frame) {
        use raw_window_handle::{HasWindowHandle, RawWindowHandle};
        if let Ok(h) = frame.window_handle()
            && let RawWindowHandle::AppKit(h) = h.as_raw()
        {
            self.ns_view = h.ns_view.as_ptr() as usize;
        }
        self.frame(ui);
        if ui.ctx().input(|i| i.viewport().close_requested()) {
            self.save_settings();
            self.cleanup();
        }
    }

    fn raw_input_hook(&mut self, ctx: &Context, raw: &mut egui::RawInput) {
        // Finder drops carry no position and winit sends no pointer moves during them; a native
        // drag session swallows the mouse-up. Fill in both from AppKit.
        let finder_drag = !raw.hovered_files.is_empty() || !raw.dropped_files.is_empty();
        if (finder_drag || self.release_pointer)
            && let Some((x, y)) = crate::drag_out::mouse_in_view(self.ns_view as *mut std::ffi::c_void)
        {
            let p = pos2(x, y) / ctx.zoom_factor();
            raw.events.push(egui::Event::PointerMoved(p));
            if self.release_pointer {
                raw.events.push(egui::Event::PointerButton {
                    pos: p,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: Default::default(),
                });
                raw.events.push(egui::Event::PointerGone);
            }
        }
        self.release_pointer = false;
        // Screenshot automation: synthetic drag.
        if let Some(st) = &self.shot
            && let Some((a, b, opt)) = &st.drag
        {
            let mods = match opt.as_str() {
                "shift" => egui::Modifiers::SHIFT,
                "cmd" => egui::Modifiers::COMMAND,
                _ => egui::Modifiers::NONE,
            };
            let button = |pos, pressed| egui::Event::PointerButton { pos, button: egui::PointerButton::Primary, pressed, modifiers: mods };
            match st.frame {
                18 => {
                    raw.events.push(egui::Event::ModifiersChanged(mods));
                    raw.events.push(egui::Event::PointerMoved(*a));
                }
                20 => raw.events.push(button(*a, true)),
                21..=32 => raw.events.push(egui::Event::PointerMoved(*a + (*b - *a) * ((st.frame - 20) as f32 / 12.0))),
                34 if opt != "hold" => raw.events.push(button(*b, false)),
                _ => {}
            }
        }
        // Screenshot automation: synthetic click.
        if let Some(st) = &self.shot
            && let Some(p) = st.click
        {
            if st.frame == 8 || st.frame == 9 {
                raw.events.push(egui::Event::PointerMoved(p));
                raw.events.push(egui::Event::PointerButton {
                    pos: p,
                    button: egui::PointerButton::Primary,
                    pressed: st.frame == 8,
                    modifiers: Default::default(),
                });
            } else if st.frame > 9 && st.frame < 30 {
                raw.events.push(egui::Event::PointerMoved(p + vec2(0.0, 30.0)));
            }
            // RUSTYZIP_SHOT_TYPE: keyboard input into whatever the click focused
            if !st.typed.is_empty() {
                let key = |key: Key, pressed: bool, modifiers: egui::Modifiers| egui::Event::Key {
                    key,
                    physical_key: None,
                    pressed,
                    repeat: false,
                    modifiers,
                };
                let (select_all, rest) = match st.typed.strip_prefix("\\a") {
                    Some(r) => (true, r),
                    None => (false, st.typed.as_str()),
                };
                let (text, end) = match rest.strip_suffix("\\e") {
                    Some(t) => (t, Key::Escape),
                    None => (rest, Key::Enter),
                };
                match st.frame {
                    11 if select_all => {
                        raw.events.push(key(Key::A, true, egui::Modifiers::COMMAND));
                        raw.events.push(key(Key::A, false, egui::Modifiers::COMMAND));
                    }
                    12 => raw.events.push(egui::Event::Text(text.to_string())),
                    14 => raw.events.push(key(end, true, egui::Modifiers::NONE)),
                    15 => raw.events.push(key(end, false, egui::Modifiers::NONE)),
                    _ => {}
                }
            }
        }
    }

    fn on_exit(&mut self) {
        for j in &mut self.jobs {
            j.job.cancel_and_wait(Duration::from_secs(5));
        }
        self.save_settings();
        self.cleanup();
        crate::engine::cleanup_temp_dirs();
    }

    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        Color32::from_rgb(0xF0, 0xF0, 0xF0).to_normalized_gamma_f32()
    }
}

use crate::theme;
