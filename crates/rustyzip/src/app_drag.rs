//! Drag and drop in the File Manager. Port of 7z2606-src/CPP/7zip/UI/FileManager/PanelDrag.cpp:
//!
//! - Panel to panel (CPanel::OnDrag + CDropTarget with a 7-Zip source): the source panel runs
//!   Copy To into the target panel's folder, or into the folder item under the cursor
//!   (m_DropHighlighted_SubFolderName, file system targets only). No Copy dialog is shown.
//!   Dropping on the source panel is not allowed. Into an archive the files are added after a
//!   confirmation (k_Copy_ToArc), always as COPY.
//! - COPY or MOVE (CDropTarget::GetEffect): MOVE only between file system folders; Shift forces
//!   MOVE, Command or Option forces COPY (Windows: Ctrl), else MOVE on the same volume and COPY
//!   across volumes.
//! - Out of the window (to Finder): see `drag_out`. Archive items are extracted into the folder
//!   Finder names when the drop happens.
//! - Files dropped from Finder (CDropTarget with a foreign source): onto an archive folder they
//!   are added to the archive after a confirmation; onto a file system folder (or outside the
//!   panels) the "Add to Archive" dialog opens for them, with the archive in the target folder
//!   (g_CreateArchive_for_Drag_from_Explorer, CPanel::CompressDropFiles).

use std::path::{Path, PathBuf};

use egui::{Context, Pos2, Rect, vec2};

use super::{App, JobOutput, Modal, MsgPurpose};
use crate::dialogs::{MsgBox, MsgButtons};
use crate::drag_out::{self, Payload, PromiseRequest};
use crate::folder::CopyOptions;
use crate::icons::MsgIcon;
use crate::progress::JobFollowUp;

/// A drag of panel items in progress.
pub(super) struct PanelDrag {
    src: usize,
    items: Vec<usize>,
    generation: u64,
    /// Id of the native AppKit session, once the pointer left the window.
    native: Option<u64>,
}

/// Archive items dragged out as file promises; kept until the drop target asks for them.
pub(super) struct PromiseDrag {
    drag_id: u64,
    panel: usize,
    generation: u64,
    items: Vec<usize>,
    names: Vec<String>,
}

/// Per-frame geometry of the panels (drop target lookup).
#[derive(Clone, Copy)]
pub(super) struct PanelGeom {
    pub rect: Rect,
    pub hit_row: Option<usize>,
}

impl Default for PanelGeom {
    fn default() -> Self {
        PanelGeom { rect: Rect::NOTHING, hit_row: None }
    }
}

/// Where a drop lands.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Target {
    panel: usize,
    /// Folder row under the cursor (file system targets).
    row: Option<usize>,
}

/// Get_Correct_FsFile_Name: a file name usable on disk.
fn fs_file_name(name: &str) -> String {
    let s = name.replace('/', "_");
    if s.is_empty() || s == "." || s == ".." { "_".to_string() } else { s }
}

fn same_volume(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(x), Ok(y)) => x.dev() == y.dev(),
        _ => false,
    }
}

impl App {
    /// LVN_BEGINDRAG from panel `pi` (CPanel::OnDrag).
    pub(super) fn begin_panel_drag(&mut self, pi: usize) {
        let p = &self.panels[pi];
        // DoesItSupportOperations
        if !p.is_fs_folder() && !p.is_archive_folder() {
            return;
        }
        let items = p.operated_items();
        if items.is_empty() {
            return;
        }
        self.drag = Some(PanelDrag { src: pi, items, generation: p.generation, native: None });
    }

    fn clear_drop_rows(&mut self) {
        for p in &mut self.panels {
            p.lv.drop_row = None;
        }
    }

    /// The panel / folder row under `pos` (CDropTarget::PositionCursor). `src` = source panel
    /// of a drag inside the window (no drop there).
    fn drop_target(&self, pos: Pos2, src: Option<usize>) -> Option<Target> {
        let t = (0..self.num_panels).find(|&i| self.panel_geom[i].rect.contains(pos))?;
        if Some(t) == src {
            return None;
        }
        let p = &self.panels[t];
        if p.is_fs_folder() {
            let row = self.panel_geom[t].hit_row.filter(|&r| p.item_of_row(r).is_some_and(|i| p.folder.is_dir(i)));
            return Some(Target { panel: t, row });
        }
        if p.is_archive_folder() && p.folder.operations().copy_from {
            return Some(Target { panel: t, row: None });
        }
        None
    }

    /// The folder a file system target stands for (CDropTarget::GetTargetPath).
    fn target_dir(&self, t: Target) -> Option<PathBuf> {
        let p = &self.panels[t.panel];
        let dir = p.fs_dir()?;
        Some(match t.row.and_then(|r| p.item_of_row(r)) {
            Some(i) => dir.join(p.item_name(i)),
            None => dir,
        })
    }

    /// COPY (false) or MOVE (true) for a drop from `src` on `t` (CDropTarget::GetEffect).
    fn drop_is_move(&self, src: usize, t: Target, m: egui::Modifiers) -> bool {
        if !self.panels[src].is_fs_folder() || !self.panels[t.panel].is_fs_folder() {
            return false;
        }
        if m.shift {
            return true;
        }
        if m.command || m.alt {
            return false;
        }
        match (self.panels[src].fs_dir(), self.target_dir(t)) {
            (Some(a), Some(b)) => same_volume(&a, &b),
            _ => false,
        }
    }

    /// Runs every frame after the panels are drawn.
    pub(super) fn update_drag(&mut self, ctx: &Context, modal_open: bool) {
        self.handle_finder_drops(ctx, modal_open);
        self.handle_promise_requests(ctx);
        let Some(d) = &self.drag else {
            return;
        };
        if let Some(id) = d.native {
            // The native session swallowed the mouse-up: wait for its end.
            if let Some((ended, moved)) = drag_out::take_ended()
                && ended == id
            {
                self.drag = None;
                self.release_pointer = true;
                if moved {
                    self.refresh_all();
                }
                ctx.request_repaint();
            }
            return;
        }
        let src = d.src;
        if modal_open || self.panels[src].generation != d.generation {
            self.drag = None;
            self.clear_drop_rows();
            return;
        }
        let (pos, down, esc, mods) =
            ctx.input(|i| (i.pointer.latest_pos(), i.pointer.primary_down(), i.key_pressed(egui::Key::Escape), i.modifiers));
        if esc {
            self.drag = None;
            self.clear_drop_rows();
            return;
        }
        let window = ctx.content_rect();
        if down && !pos.is_some_and(|p| window.contains(p)) {
            self.clear_drop_rows();
            self.start_native_drag();
            return;
        }
        let target = pos.and_then(|p| self.drop_target(p, Some(src)));
        if !down {
            let d = self.drag.take().expect("drag");
            self.clear_drop_rows();
            if let Some(t) = target {
                let is_move = self.drop_is_move(src, t, mods);
                self.drop_items(ctx, d.src, d.items, t, is_move);
            }
            return;
        }
        // Feedback: drop highlight, cursor and "Copy to" text (DROPDESCRIPTION).
        self.clear_drop_rows();
        let n = self.drag.as_ref().map_or(0, |d| d.items.len());
        let text = match target {
            Some(t) => {
                if let Some(r) = t.row {
                    self.panels[t.panel].lv.drop_row = Some(r);
                }
                let is_move = self.drop_is_move(src, t, mods);
                ctx.set_cursor_icon(if is_move { egui::CursorIcon::Default } else { egui::CursorIcon::Copy });
                let name = match self.target_dir(t) {
                    Some(d) => d.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| d.to_string_lossy().into_owned()),
                    None => self.panels[t.panel].current_path().trim_end_matches('/').rsplit('/').next().unwrap_or("").to_string(),
                };
                Some(format!("{} to {name}", if is_move { "Move" } else { "Copy" }))
            }
            None => {
                ctx.set_cursor_icon(egui::CursorIcon::NoDrop);
                None
            }
        };
        if let Some(p) = pos {
            let label = match text {
                Some(t) => format!("{n} item{}: {t}", if n == 1 { "" } else { "s" }),
                None => format!("{n} item{}", if n == 1 { "" } else { "s" }),
            };
            egui::Area::new(egui::Id::unique("drag_feedback"))
                .order(egui::Order::Tooltip)
                .fixed_pos(p + vec2(14.0, 18.0))
                .interactable(false)
                .show(ctx, |ui| {
                    egui::Frame::popup(ui.style()).show(ui, |ui| {
                        ui.add(egui::Label::new(egui::RichText::new(label).font(crate::theme::font())).extend());
                    });
                });
        }
    }

    /// The pointer left the window: hand the drag over to AppKit.
    fn start_native_drag(&mut self) {
        let Some(d) = &self.drag else { return };
        let p = &self.panels[d.src];
        self.next_drag_id += 1;
        let id = self.next_drag_id;
        let payload = if p.is_fs_folder() {
            Payload::Files(d.items.iter().filter_map(|&i| p.folder.item_fs_path(i)).collect())
        } else {
            Payload::Promises(d.items.iter().map(|&i| (fs_file_name(p.item_name(i)), p.folder.is_dir(i))).collect())
        };
        if !drag_out::start(self.ns_view as *mut std::ffi::c_void, id, &payload) {
            return; // the egui drag goes on
        }
        if let Payload::Promises(entries) = payload {
            self.promise_drags.retain(|pd| pd.drag_id + 3 > id);
            self.promise_drags.push(PromiseDrag {
                drag_id: id,
                panel: d.src,
                generation: d.generation,
                items: d.items.clone(),
                names: entries.into_iter().map(|(n, _)| n).collect(),
            });
        }
        if let Some(d) = &mut self.drag {
            d.native = Some(id);
        }
    }

    /// Drop of `items` of panel `src` on `t` (CDropTarget::Drop with a 7-Zip source).
    fn drop_items(&mut self, ctx: &Context, src: usize, items: Vec<usize>, t: Target, is_move: bool) {
        // OnDrag: moveIsAllowed = isFSFolder. Items dragged out of an archive are extracted,
        // never removed from it.
        let is_move = is_move && self.panels[src].is_fs_folder();
        if self.panels[t.panel].is_archive_folder() {
            let sources: Vec<PathBuf> = items.iter().filter_map(|&i| self.panels[src].folder.item_fs_path(i)).collect();
            if sources.is_empty() {
                self.msg_error("Operation is not supported.");
                return;
            }
            self.confirm_copy_to_archive(t.panel, sources);
            return;
        }
        let Some(dir) = self.target_dir(t) else { return };
        let dest = format!("{}/", dir.to_string_lossy().trim_end_matches('/'));
        self.do_copy_move(ctx, src, items, is_move, dest);
    }

    fn confirm_copy_to_archive(&mut self, panel: usize, sources: Vec<PathBuf>) {
        let m =
            MsgBox::new("Confirm File Copy", "Are you sure you want to copy files to archive", Some(MsgIcon::Question), MsgButtons::YesNo);
        self.modals.push(Modal::Msg(m, MsgPurpose::CopyToArchive { panel, sources, is_move: false }));
    }

    /// Files dragged in from Finder (or our own file drag coming back into the window).
    fn handle_finder_drops(&mut self, ctx: &Context, modal_open: bool) {
        let (hovering, dropped, pos) = ctx.input(|i| {
            (
                !i.raw.hovered_files.is_empty(),
                i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).filter(|p| !p.as_os_str().is_empty()).collect::<Vec<PathBuf>>(),
                i.pointer.latest_pos(),
            )
        });
        let own = self.drag.as_ref().filter(|d| d.native.is_some()).map(|d| (d.src, d.items.clone()));
        if !dropped.is_empty() {
            self.clear_drop_rows();
            if modal_open {
                return;
            }
            if let Some((src, items)) = own {
                // Our file drag left the window and came back: a drop between panels.
                if let Some(t) = pos.and_then(|p| self.drop_target(p, Some(src))) {
                    let m = ctx.input(|i| i.modifiers);
                    let is_move = self.drop_is_move(src, t, m);
                    self.drop_items(ctx, src, items, t, is_move);
                }
                return;
            }
            match pos.and_then(|p| self.drop_target(p, None)) {
                Some(t) if self.panels[t.panel].is_archive_folder() => {
                    self.focused = t.panel;
                    self.confirm_copy_to_archive(t.panel, dropped);
                }
                Some(t) => {
                    self.focused = t.panel;
                    let base = self.target_dir(t).unwrap_or_default();
                    self.open_compress_dialog(dropped, base);
                }
                None => {
                    // m_IsAppTarget: Add to Archive next to the focused folder, or next to the files.
                    let base =
                        self.panels[self.focused].fs_dir().or_else(|| dropped[0].parent().map(Path::to_path_buf)).unwrap_or_default();
                    self.open_compress_dialog(dropped, base);
                }
            }
            return;
        }
        if hovering && self.drag.is_none() {
            // Show the folder the files would go to; winit sends no pointer moves meanwhile.
            self.clear_drop_rows();
            if let Some(t) = pos.and_then(|p| self.drop_target(p, None))
                && let Some(r) = t.row
            {
                self.panels[t.panel].lv.drop_row = Some(r);
            }
            ctx.request_repaint_after(std::time::Duration::from_millis(50));
        } else if self.drag.is_none() && self.panels.iter().any(|p| p.lv.drop_row.is_some()) {
            self.clear_drop_rows();
        }
    }

    /// The drop target of an archive drag asks for the promised items: extract them there.
    fn handle_promise_requests(&mut self, ctx: &Context) {
        let reqs = drag_out::take_promise_requests();
        if !reqs.is_empty() {
            self.fulfil_promises(ctx, reqs);
        }
    }

    /// Screenshot automation: what a Finder drop of the selected archive items asks for.
    pub(super) fn shot_promise(&mut self, ctx: &Context, dir: &Path, rename: bool) {
        let pi = self.focused;
        let p = &self.panels[pi];
        let items = p.operated_items();
        let names: Vec<String> = items.iter().map(|&i| fs_file_name(p.item_name(i))).collect();
        self.next_drag_id += 1;
        let id = self.next_drag_id;
        let reqs = names
            .iter()
            .enumerate()
            .map(|(slot, n)| PromiseRequest {
                drag_id: id,
                slot,
                url: dir.join(if rename { format!("renamed-{n}") } else { n.clone() }),
                token: u64::MAX - slot as u64,
            })
            .collect();
        self.promise_drags.push(PromiseDrag { drag_id: id, panel: pi, generation: p.generation, items, names });
        self.fulfil_promises(ctx, reqs);
    }

    fn fulfil_promises(&mut self, ctx: &Context, reqs: Vec<PromiseRequest>) {
        let mut groups: Vec<(u64, Vec<PromiseRequest>)> = Vec::new();
        for r in reqs {
            match groups.iter_mut().find(|(id, _)| *id == r.drag_id) {
                Some((_, v)) => v.push(r),
                None => groups.push((r.drag_id, vec![r])),
            }
        }
        for (id, reqs) in groups {
            let tokens: Vec<u64> = reqs.iter().map(|r| r.token).collect();
            let fail = |app: &mut App, e: &str| {
                for &t in &tokens {
                    drag_out::complete_promise(t, Some(e));
                }
                app.msg_error(e);
            };
            let Some(pd) = self.promise_drags.iter().find(|pd| pd.drag_id == id) else {
                fail(self, "Operation is not supported.");
                continue;
            };
            let p = &self.panels[pd.panel];
            if p.generation != pd.generation {
                fail(self, "The folder was changed while dragging.");
                continue;
            }
            let password = p.folder.as_archive().and_then(|a| a.password());
            let opts = || CopyOptions { password: password.clone(), overwrite: self.settings.extract.overwrite, ..Default::default() };
            // Items whose destination keeps their name are extracted straight into the target
            // folder (one job per folder); a renamed one goes through a temp folder beside it.
            let mut direct: Vec<(PathBuf, Vec<usize>)> = Vec::new();
            let mut renamed: Vec<(usize, PathBuf)> = Vec::new();
            for r in &reqs {
                let (Some(&item), Some(name)) = (pd.items.get(r.slot), pd.names.get(r.slot)) else { continue };
                let dir = r.url.parent().map(Path::to_path_buf).unwrap_or_default();
                if r.url.file_name().is_some_and(|f| f.to_string_lossy() == *name) {
                    match direct.iter_mut().find(|(d, _)| *d == dir) {
                        Some((_, v)) => v.push(item),
                        None => direct.push((dir, vec![item])),
                    }
                } else {
                    renamed.push((item, r.url.clone()));
                }
            }
            let mut jobs = Vec::new();
            let mut error = None;
            for (dir, items) in &direct {
                match p.folder.copy_to(items, dir, opts()) {
                    Ok(j) => jobs.push((j, dir.clone(), None)),
                    Err(e) => error = Some(e.to_string()),
                }
            }
            for (item, url) in &renamed {
                let dir = url.parent().map(Path::to_path_buf).unwrap_or_default();
                let tmp = dir.join(format!(".rustyzip-drop-{}-{id}-{item}", std::process::id()));
                let name = fs_file_name(p.item_name(*item));
                match p.folder.copy_to(&[*item], &tmp, opts()) {
                    Ok(j) => jobs.push((j, tmp.clone(), Some((tmp.join(name), url.clone())))),
                    Err(e) => error = Some(e.to_string()),
                }
            }
            if let Some(e) = error {
                fail(self, &e);
                continue;
            }
            self.start_job(ctx, "Extracting", false, JobFollowUp::DragPromises(tokens), None, move |ui| {
                for (job, dir, rename) in jobs {
                    std::fs::create_dir_all(&dir)?;
                    let r = job(ui.clone());
                    if let Some((from, to)) = &rename {
                        if r.is_ok() {
                            std::fs::rename(from, to)?;
                        }
                        let _ = std::fs::remove_dir_all(&dir);
                    }
                    r?;
                }
                Ok(JobOutput::None)
            });
        }
    }

    /// The extraction for a file promise drop finished: tell the drop target.
    pub(super) fn promises_done(&mut self, tokens: &[u64], result: Result<(), String>) {
        for &t in tokens {
            drag_out::complete_promise(t, result.as_ref().err().map(String::as_str));
        }
    }
}
