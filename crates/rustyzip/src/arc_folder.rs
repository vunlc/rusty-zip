//! Port of 7z2606-src/CPP/7zip/UI/Agent/AgentProxy.cpp (CProxyArc: directory tree built from the
//! flat item paths of an archive, folder sizes / counts; CProxyArc2: alternate streams of the
//! handlers with GetParent), Agent.cpp (CAgentFolder: items, properties, columns with
//! kpidNumSubDirs / kpidNumSubFiles, BindToFolder / BindToParentFolder / BindToAltStreams,
//! Extract of a selection with "current paths"), ArchiveFolder.cpp / ArchiveFolderOut.cpp /
//! AgentOut.cpp (CopyTo, CopyFrom into the opened folder, Delete, Rename, CreateFolder), plus
//! the archive open path of UI/FileManager/FileFolderPluginOpen.cpp (CThreadArchiveOpen with
//! the "Opening..." progress) and PanelItemOpen.cpp (nested archives through the item stream,
//! or through a temporary file).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use sz_core::{PropId, PropSlot, PropValue, Result, SzError};
use sz_ui_common::open_archive::OpenType;
use sz_ui_common::update::UpdateArchiveCommand;
use sz_ui_common::update_action::ACTION_SET_ADD;
use sz_ui_common::{ArchiveLink, ExtractOptions, ExtractUi, OpenOptions, OpenUi, OutDirMode, PathMode, UpdateOptions};

use crate::engine::{self, Bridge, codecs};
use crate::folder::{ArchiveFolder, ArchiveOpener, ColKey, CopyOptions, Folder, FolderJob, FolderKind, FolderOps, OpenJob, SendFolder};
use crate::ops::{OpUi, OverwriteAnswer, OverwriteFileInfo};

/// Marker in an open error: the archive has encrypted headers and no password was given.
/// The GUI then asks for the password and retries with [`set_open_password`].
pub const NEED_PASSWORD: &str = "\u{1}need-password";

/// Text of ERROR_ALREADY_EXISTS (CAgentFolder::CreateFolder).
const ALREADY_EXISTS: &str = "Cannot create a file when that file already exists.";

static OPEN_PASSWORD: Mutex<Option<String>> = Mutex::new(None);

/// Password used by the next archive open (set by the GUI after the Password dialog).
pub fn set_open_password(p: Option<String>) {
    *OPEN_PASSWORD.lock().unwrap_or_else(|e| e.into_inner()) = p;
}

fn open_password() -> Option<String> {
    OPEN_PASSWORD.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn file_name_of(p: &Path) -> String {
    p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
}

// ----------------------------------------------------------------------------------------
// Callbacks
// ----------------------------------------------------------------------------------------

/// A progress UI without a window (synchronous calls and tests): no questions, errors kept.
#[derive(Default)]
pub struct NullUi {
    errors: Mutex<Vec<String>>,
}

impl NullUi {
    fn first_error(&self) -> Option<String> {
        lock(&self.errors).first().cloned()
    }
}

impl OpUi for NullUi {
    fn set_title(&self, _: &str) {}
    fn set_total(&self, _: u64) {}
    fn set_completed(&self, _: u64) {}
    fn set_files(&self, _: u64, _: u64) {}
    fn set_ratio_info(&self, _: u64, _: u64) {}
    fn set_current_file(&self, _: &str) {}
    fn set_status(&self, _: &str) {}
    fn ask_password(&self) -> Option<String> {
        None
    }
    fn ask_overwrite(&self, _: &OverwriteFileInfo, _: &OverwriteFileInfo) -> OverwriteAnswer {
        OverwriteAnswer::Yes
    }
    fn add_error_message(&self, msg: String) {
        lock(&self.errors).push(msg);
    }
    fn is_cancelled(&self) -> bool {
        false
    }
    fn wait_if_paused(&self) -> Result<()> {
        Ok(())
    }
    fn set_final_message(&self, _: String) {}
}

/// Runs a folder job without a window; returns the first reported error as the result.
fn run_sync(job: FolderJob) -> Result<()> {
    let ui = Arc::new(NullUi::default());
    let r = job(ui.clone());
    match (r, ui.first_error()) {
        (Ok(()), _) => Ok(()),
        (Err(SzError::Other(s)), Some(e)) if s.is_empty() => Err(SzError::Other(e)),
        (Err(e), _) => Err(e),
    }
}

/// COpenArchiveCallback: open progress (files / bytes), Cancel, and the password of archives
/// with encrypted headers. Also used for the temp extraction of nested archives.
struct OpenJobUi {
    ui: Arc<dyn OpUi>,
    password: Mutex<Option<String>>,
    asked: AtomicBool,
    /// Questions go to the user (false: a synchronous open that reports NEED_PASSWORD).
    interactive: bool,
    files_done: AtomicU64,
    files_total: AtomicU64,
}

impl OpenJobUi {
    fn new(ui: Arc<dyn OpUi>, password: Option<String>, interactive: bool) -> OpenJobUi {
        OpenJobUi {
            ui,
            password: Mutex::new(password),
            asked: AtomicBool::new(false),
            interactive,
            files_done: AtomicU64::new(0),
            files_total: AtomicU64::new(u64::MAX),
        }
    }

    fn password(&self) -> Option<String> {
        lock(&self.password).clone()
    }

    fn brk(&self) -> Result<()> {
        if self.ui.is_cancelled() {
            return Err(SzError::Aborted);
        }
        self.ui.wait_if_paused()
    }

    /// Maps an open failure to the FM behaviour (`NotArchive` = open the file outside).
    fn open_error(&self, e: SzError, link: &ArchiveLink, name: &str) -> SzError {
        if self.ui.is_cancelled() {
            return SzError::Aborted;
        }
        if self.asked.load(Ordering::SeqCst) || link.password_was_asked || matches!(e, SzError::WrongPassword) {
            if self.password().is_none() {
                return if self.interactive { SzError::Aborted } else { SzError::Other(NEED_PASSWORD.into()) };
            }
            if !matches!(e, SzError::Aborted) {
                return SzError::Other(format!("Cannot open encrypted archive '{name}'. Wrong password?"));
            }
        }
        if matches!(e, SzError::Aborted) {
            return SzError::Aborted;
        }
        match e {
            SzError::NotArchive => match link.non_open_error_info.error_format_index {
                Some(fi) => SzError::Other(format!("Cannot open the file as [{}] archive", codecs().format_name(Some(fi)))),
                None => SzError::NotArchive,
            },
            other => SzError::Other(engine::error_text(&other)),
        }
    }
}

impl OpenUi for OpenJobUi {
    fn open_check_break(&self) -> Result<()> {
        self.brk()
    }
    /// COpenArchiveCallback::Open_SetTotal: the files total (undefined without a count), the
    /// files progress mode when a count is given, and the bytes total when given.
    fn open_set_total(&self, files: Option<u64>, bytes: Option<u64>) -> Result<()> {
        self.brk()?;
        let total = files.unwrap_or(u64::MAX);
        self.files_total.store(total, Ordering::Relaxed);
        self.ui.set_files(self.files_done.load(Ordering::Relaxed), total);
        self.ui.set_files_progress_mode(files.is_some());
        if let Some(b) = bytes {
            self.ui.set_total(b);
        }
        Ok(())
    }
    /// COpenArchiveCallback::Open_SetCompleted.
    fn open_set_completed(&self, files: Option<u64>, bytes: Option<u64>) -> Result<()> {
        if let Some(f) = files {
            self.files_done.store(f, Ordering::Relaxed);
            self.ui.set_files(f, self.files_total.load(Ordering::Relaxed));
        }
        if let Some(b) = bytes {
            self.ui.set_completed(b);
        }
        self.brk()
    }
    fn open_password(&self) -> Result<String> {
        self.asked.store(true, Ordering::SeqCst);
        if let Some(p) = self.password() {
            return Ok(p);
        }
        if !self.interactive {
            return Err(SzError::Aborted);
        }
        match self.ui.ask_password() {
            Some(p) => {
                *lock(&self.password) = Some(p.clone());
                Ok(p)
            }
            None => Err(SzError::Aborted),
        }
    }
}

impl ExtractUi for OpenJobUi {
    fn set_total(&self, total: u64) -> Result<()> {
        // Extraction (of a nested archive to a temp folder) reports bytes.
        self.ui.set_files_progress_mode(false);
        self.ui.set_total(total);
        Ok(())
    }
    fn set_completed(&self, completed: u64) -> Result<()> {
        self.ui.set_completed(completed);
        self.brk()
    }
    fn check_break(&self) -> Result<()> {
        self.brk()
    }
    fn password(&self) -> Result<String> {
        self.password().ok_or(SzError::Aborted)
    }
}

// ----------------------------------------------------------------------------------------
// Proxy tree (AgentProxy.cpp)
// ----------------------------------------------------------------------------------------

#[derive(Debug, Default)]
pub struct TDir {
    pub name: String,
    pub parent: Option<usize>,
    /// Archive item of the folder itself, if the archive has one (otherwise "virtual").
    pub arc_index: Option<u32>,
    pub sub_dirs: Vec<usize>,
    pub files: Vec<usize>,
    pub size: u64,
    pub pack_size: u64,
    pub num_sub_dirs: u64,
    pub num_sub_files: u64,
    /// Folder of the alternate streams of this folder item (CProxyFile2::AltDirIndex).
    pub alt_dir: Option<usize>,
    /// This is a folder of alternate streams (CProxyArc2::IsAltDir).
    pub is_alt: bool,
    by_name: HashMap<String, usize>,
}

#[derive(Debug)]
pub struct TFile {
    pub name: String,
    pub arc_index: u32,
    /// Folder of the alternate streams of this file (CProxyFile2::AltDirIndex).
    pub alt_dir: Option<usize>,
}

#[derive(Debug, Clone, Copy)]
enum Node {
    Dir(usize),
    File(usize),
}

/// CProxyArc / CProxyArc2 + cached item properties.
pub struct ArcTree {
    pub dirs: Vec<TDir>,
    pub files: Vec<TFile>,
    /// Columns: Name, the handler's item properties in its order (handler-defined ones
    /// interleaved, without Path / IsDir), Folders, Files.
    pub columns: Vec<ColKey>,
    /// Standard properties cached per archive item.
    std_cols: Vec<PropId>,
    props: Vec<PropValue>,
    /// Handler-defined columns (names) and their values per archive item.
    user_names: Vec<&'static str>,
    uprops: Vec<PropValue>,
    /// The handler gives the item tree (GetParent): alternate streams are shown in their own
    /// folders (CProxyArc2).
    pub proxy2: bool,
    /// Alternate streams of the archive root (k_Proxy2_AltRootDirIndex).
    pub alt_root: Option<usize>,
}

impl ArcTree {
    fn build(link: &ArchiveLink, ui: Option<&dyn OpenUi>) -> Result<ArcTree> {
        let arc = link.top();
        let a = &arc.archive;
        let n = a.num_items();
        let mut columns: Vec<ColKey> = vec![ColKey::Std(PropId::Name)];
        let mut std_cols: Vec<PropId> = Vec::new();
        let mut user_names: Vec<&'static str> = Vec::new();
        for slot in a.item_prop_layout() {
            match slot {
                PropSlot::Std(p) => {
                    if matches!(p, PropId::Path | PropId::Name | PropId::IsDir | PropId::NumSubDirs | PropId::NumSubFiles)
                        || std_cols.contains(&p)
                    {
                        continue;
                    }
                    std_cols.push(p);
                    columns.push(ColKey::Std(p));
                }
                PropSlot::User(name) => {
                    if user_names.contains(&name) {
                        continue;
                    }
                    columns.push(ColKey::User(user_names.len() as u32));
                    user_names.push(name);
                }
            }
        }
        // Raw properties (IArchiveGetRawProps: NtSecure, Checksum, NtReparse...) follow the
        // handler's columns like in the FM (CPanel::InitColumns adds GetRawPropInfo items).
        for &p in a.raw_prop_ids() {
            if p != PropId::Name && !std_cols.contains(&p) {
                std_cols.push(p);
                columns.push(ColKey::Std(p));
            }
        }
        columns.push(ColKey::Std(PropId::NumSubDirs));
        columns.push(ColKey::Std(PropId::NumSubFiles));
        let num_std = std_cols.len();
        let num_user = user_names.len();
        let mut props = Vec::with_capacity(n as usize * num_std);
        let mut uprops = Vec::with_capacity(n as usize * num_user);
        let size_col = std_cols.iter().position(|&p| p == PropId::Size);
        let pack_col = std_cols.iter().position(|&p| p == PropId::PackSize);
        let proxy2 = (0..n.min(64)).any(|i| a.item_parent(i).is_some()) || (n > 64 && a.item_parent(n - 1).is_some());

        let mut t = ArcTree {
            dirs: vec![TDir::default()],
            files: Vec::new(),
            columns,
            std_cols,
            props: Vec::new(),
            user_names,
            uprops: Vec::new(),
            proxy2,
            alt_root: None,
        };
        let mut node_of: Vec<Option<Node>> = vec![None; n as usize];
        let mut alt_items: Vec<(u32, Option<u32>, String)> = Vec::new();
        let mut file_sizes: Vec<(usize, u64, u64)> = Vec::new();
        for i in 0..n {
            if (i & 0xFFF) == 0
                && let Some(ui) = ui
            {
                ui.open_check_break()?;
            }
            for &p in &t.std_cols {
                props.push(a.item_property(i, p).unwrap_or(PropValue::Empty));
            }
            if num_user > 0 {
                let u = a.user_item_props(i);
                for name in &t.user_names {
                    uprops.push(u.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone()).unwrap_or(PropValue::Empty));
                }
            }
            let item = arc.get_item(i, false)?;
            let mut parts: Vec<String> = item.path_parts.iter().filter(|s| !s.is_empty() && s.as_str() != ".").cloned().collect();
            if item.is_alt_stream {
                if proxy2 {
                    // CProxyArc2: the stream goes to the alt folder of its parent item.
                    let parent = a.item_parent(i).map(|(p, _)| p).filter(|&p| p < n);
                    let name = if item.alt_stream_name.is_empty() {
                        match a.item_property(i, PropId::Name) {
                            Ok(PropValue::Str(s)) => s.rsplit(':').next().unwrap_or(&s).to_string(),
                            _ => item.path.rsplit(':').next().unwrap_or("").to_string(),
                        }
                    } else {
                        item.alt_stream_name.clone()
                    };
                    alt_items.push((i, parent, name));
                    continue;
                }
                // CProxyArc: "file:stream" is an ordinary item.
                let last = parts.pop().unwrap_or_default();
                parts.push(format!("{last}:{}", item.alt_stream_name));
            }
            if parts.is_empty() {
                if item.is_dir {
                    continue;
                }
                let dn = arc.get_item_default_path(i).unwrap_or_default();
                parts.push(if dn.is_empty() { "[Content]".to_string() } else { dn });
            }
            let base = i as usize * num_std;
            if item.is_dir {
                let d = t.ensure_dir(&parts);
                t.dirs[d].arc_index = Some(i);
                node_of[i as usize] = Some(Node::Dir(d));
            } else {
                let last = parts.pop().unwrap_or_default();
                let d = t.ensure_dir(&parts);
                let fid = t.files.len();
                t.files.push(TFile { name: last, arc_index: i, alt_dir: None });
                t.dirs[d].files.push(fid);
                node_of[i as usize] = Some(Node::File(fid));
                let size = size_col.and_then(|c| props[base + c].as_u64()).unwrap_or(0);
                let pack = pack_col.and_then(|c| props[base + c].as_u64()).unwrap_or(0);
                file_sizes.push((d, size, pack));
            }
        }
        t.props = props;
        t.uprops = uprops;
        // CalculateSizes: parents are created before children, so a reverse pass accumulates.
        for (d, s, p) in file_sizes {
            t.dirs[d].size += s;
            t.dirs[d].pack_size += p;
        }
        for d in 0..t.dirs.len() {
            t.dirs[d].num_sub_dirs = t.dirs[d].sub_dirs.len() as u64;
            t.dirs[d].num_sub_files = t.dirs[d].files.len() as u64;
        }
        for d in (1..t.dirs.len()).rev() {
            let (s, p, nd, nf) = (t.dirs[d].size, t.dirs[d].pack_size, t.dirs[d].num_sub_dirs, t.dirs[d].num_sub_files);
            if let Some(par) = t.dirs[d].parent {
                let pd = &mut t.dirs[par];
                pd.size += s;
                pd.pack_size += p;
                pd.num_sub_dirs += nd;
                pd.num_sub_files += nf;
            }
        }
        // Alternate streams (CProxyArc2::Load, second loop): one folder per host item; streams
        // without a parent go to the alt folder of the root.
        if proxy2 {
            t.alt_root = Some(t.new_alt_dir(String::new(), Some(0)));
        }
        for (i, parent, name) in alt_items {
            let host = parent.and_then(|p| node_of[p as usize]);
            let ad = match host {
                None => t.alt_root.unwrap_or(0),
                Some(Node::Dir(d)) => match t.dirs[d].alt_dir {
                    Some(x) => x,
                    None => {
                        let x = t.new_alt_dir(t.dirs[d].name.clone(), t.dirs[d].parent);
                        t.dirs[d].alt_dir = Some(x);
                        x
                    }
                },
                Some(Node::File(f)) => match t.files[f].alt_dir {
                    Some(x) => x,
                    None => {
                        let owner = t.dir_of_file(f);
                        let x = t.new_alt_dir(t.files[f].name.clone(), owner);
                        t.files[f].alt_dir = Some(x);
                        x
                    }
                },
            };
            let fid = t.files.len();
            t.files.push(TFile { name, arc_index: i, alt_dir: None });
            t.dirs[ad].files.push(fid);
            let base = i as usize * num_std;
            t.dirs[ad].size += size_col.and_then(|c| t.props[base + c].as_u64()).unwrap_or(0);
            t.dirs[ad].pack_size += pack_col.and_then(|c| t.props[base + c].as_u64()).unwrap_or(0);
            t.dirs[ad].num_sub_files += 1;
        }
        Ok(t)
    }

    fn new_alt_dir(&mut self, host_name: String, parent: Option<usize>) -> usize {
        let d = self.dirs.len();
        self.dirs.push(TDir { name: host_name, parent, is_alt: true, ..Default::default() });
        d
    }

    fn dir_of_file(&self, f: usize) -> Option<usize> {
        self.dirs.iter().position(|d| !d.is_alt && d.files.contains(&f))
    }

    fn ensure_dir(&mut self, parts: &[String]) -> usize {
        let mut cur = 0;
        for p in parts {
            cur = match self.dirs[cur].by_name.get(p) {
                Some(&d) => d,
                None => {
                    let d = self.dirs.len();
                    self.dirs.push(TDir { name: p.clone(), parent: Some(cur), ..Default::default() });
                    self.dirs[cur].sub_dirs.push(d);
                    self.dirs[cur].by_name.insert(p.clone(), d);
                    d
                }
            };
        }
        cur
    }

    fn arc_prop(&self, arc_index: u32, prop: PropId) -> PropValue {
        let Some(c) = self.std_cols.iter().position(|&p| p == prop) else {
            return PropValue::Empty;
        };
        self.props.get(arc_index as usize * self.std_cols.len() + c).cloned().unwrap_or(PropValue::Empty)
    }

    fn user_prop(&self, arc_index: u32, n: u32) -> PropValue {
        if n as usize >= self.user_names.len() {
            return PropValue::Empty;
        }
        self.uprops.get(arc_index as usize * self.user_names.len() + n as usize).cloned().unwrap_or(PropValue::Empty)
    }

    /// Finds a folder by path parts; returns the deepest existing folder and its parts.
    fn find_dir(&self, parts: &[String]) -> (usize, Vec<String>) {
        let mut cur = 0;
        let mut found = Vec::new();
        for p in parts {
            match self.dirs[cur].by_name.get(p) {
                Some(&d) => {
                    cur = d;
                    found.push(p.clone());
                }
                None => break,
            }
        }
        (cur, found)
    }

    /// The alt folder of item `host` (a sub folder or a file) of folder `d`.
    fn find_alt_dir(&self, d: usize, host: &str) -> Option<usize> {
        if let Some(&sd) = self.dirs[d].by_name.get(host)
            && let Some(a) = self.dirs[sd].alt_dir
        {
            return Some(a);
        }
        self.dirs[d].files.iter().find(|&&f| self.files[f].name == host).and_then(|&f| self.files[f].alt_dir)
    }

    /// All archive items below folder `d` (and the folder item itself): GetRealIndices.
    fn collect_dir(&self, d: usize, out: &mut Vec<u32>) {
        if let Some(i) = self.dirs[d].arc_index {
            out.push(i);
        }
        for &f in &self.dirs[d].files {
            out.push(self.files[f].arc_index);
        }
        for &s in &self.dirs[d].sub_dirs {
            self.collect_dir(s, out);
        }
    }
}

// ----------------------------------------------------------------------------------------
// Shared archive state
// ----------------------------------------------------------------------------------------

/// The opened archive shared by all folders of one archive (CAgent).
pub struct ArcShared {
    link: Mutex<Option<ArchiveLink>>,
    tree: Mutex<Arc<ArcTree>>,
    /// Archive file on disk (for nested archives opened through a stream: the display path).
    file_path: PathBuf,
    format: String,
    writable: bool,
    password: Mutex<Option<String>>,
    /// The archive was changed on disk by an operation: reopen before the next use.
    dirty: AtomicBool,
}

impl ArcShared {
    fn new(
        link: ArchiveLink,
        file_path: PathBuf,
        password: Option<String>,
        nested: bool,
        ui: Option<&dyn OpenUi>,
    ) -> Result<Arc<ArcShared>> {
        let tree = ArcTree::build(&link, ui)?;
        let format = link.format_name().to_string();
        let fi = link.top().format_index;
        let writable = !nested
            && link.arcs.len() == 1
            && codecs().formats[fi].can_update
            && !link.top().is_read_only
            && std::fs::metadata(&file_path).map(|m| !m.permissions().readonly()).unwrap_or(false);
        let password = password.or_else(|| link.password.clone());
        Ok(Arc::new(ArcShared {
            link: Mutex::new(Some(link)),
            tree: Mutex::new(Arc::new(tree)),
            file_path,
            format,
            writable,
            password: Mutex::new(password),
            dirty: AtomicBool::new(false),
        }))
    }

    pub fn password(&self) -> Option<String> {
        lock(&self.password).clone()
    }

    fn remember_password(&self, p: Option<String>) {
        if let Some(p) = p {
            *lock(&self.password) = Some(p);
        }
    }

    fn tree(&self) -> Arc<ArcTree> {
        lock(&self.tree).clone()
    }

    /// Reopens the archive file after it was rewritten (CAgent::ReOpen).
    fn reopen(&self, guard: &mut Option<ArchiveLink>) -> Result<()> {
        if let Some(mut l) = guard.take() {
            l.close();
        }
        let pw = self.password();
        let ui = OpenJobUi::new(Arc::new(NullUi::default()), pw.clone(), false);
        let mut opts = OpenOptions::new(codecs().clone());
        opts.password = pw;
        let link = sz_ui_common::open_archive(&self.file_path, &opts, &ui)?;
        let tree = ArcTree::build(&link, None)?;
        *lock(&self.tree) = Arc::new(tree);
        *guard = Some(link);
        self.dirty.store(false, Ordering::SeqCst);
        Ok(())
    }

    /// Runs `f` with the opened link (reopening it first if needed).
    fn with_link<R>(&self, f: impl FnOnce(&mut ArchiveLink) -> Result<R>) -> Result<R> {
        let mut g = lock(&self.link);
        if g.is_none() || self.dirty.load(Ordering::SeqCst) {
            self.reopen(&mut g)?;
        }
        let link = g.as_mut().ok_or_else(|| SzError::Other("The archive is not open".into()))?;
        f(link)
    }

    /// The link was closed / the file replaced by an update.
    fn mark_changed(&self) {
        let mut g = lock(&self.link);
        if let Some(mut l) = g.take() {
            l.close();
        }
        self.dirty.store(true, Ordering::SeqCst);
    }
}

// ----------------------------------------------------------------------------------------
// Opening
// ----------------------------------------------------------------------------------------

/// Opens archive files for the file manager (FileFolderPluginOpen.cpp).
pub struct Opener;

impl ArchiveOpener for Opener {
    fn try_open(&self, path: &Path) -> Option<Result<Box<dyn Folder>>> {
        match std::fs::metadata(path) {
            Ok(m) if m.is_file() => {}
            _ => return None,
        }
        match open_file_job(path.to_path_buf(), false, false)(Arc::new(NullUi::default())) {
            Ok(f) => Some(Ok(f)),
            Err(SzError::NotArchive) => None,
            Err(e) => Some(Err(e)),
        }
    }

    fn open_job(&self, path: &Path) -> Option<OpenJob> {
        match std::fs::metadata(path) {
            Ok(m) if m.is_file() => {}
            _ => return None,
        }
        Some(open_file_job(path.to_path_buf(), false, true))
    }
}

/// CThreadArchiveOpen: opens `path` as an archive folder (root) on the job's thread.
/// `interactive` = questions (password) go to the job's UI; otherwise a missing password is
/// reported as [`NEED_PASSWORD`].
fn open_file_job(path: PathBuf, nested: bool, interactive: bool) -> OpenJob {
    let preset = open_password();
    Box::new(move |ui: Arc<dyn OpUi>| {
        let name = file_name_of(&path);
        ui.set_current_file(&path.to_string_lossy());
        let oui = OpenJobUi::new(ui, preset.clone(), interactive);
        open_path(&path, &name, nested, &oui)
    })
}

fn open_path(path: &Path, name: &str, nested: bool, oui: &OpenJobUi) -> Result<SendFolder> {
    let mut opts = OpenOptions::new(codecs().clone());
    opts.password = oui.password();
    let (link, r) = sz_ui_common::open_archive::open_archive_ex(&path.to_string_lossy(), &opts, oui);
    match r {
        Ok(()) => {
            let s = ArcShared::new(link, path.to_path_buf(), oui.password(), nested, Some(oui))?;
            Ok(Box::new(ArcFolder::root(s)))
        }
        Err(e) => Err(oui.open_error(e, &link, name)),
    }
}

// ----------------------------------------------------------------------------------------
// The folder
// ----------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Entry {
    Dir(usize),
    File(usize),
}

/// One folder of an opened archive (CAgentFolder).
pub struct ArcFolder {
    shared: Arc<ArcShared>,
    tree: Arc<ArcTree>,
    dir: usize,
    parts: Vec<String>,
    /// Alternate streams folder of item `alt` of the folder `parts` ("" = of the root).
    alt: Option<String>,
    entries: Vec<Entry>,
    /// CAgentFolder::_flatMode: `entries` lists the whole sub tree; `prefixes[i]` is the
    /// folder of entry i relative to this folder ("a/b/").
    flat: bool,
    prefixes: Vec<String>,
}

impl ArcFolder {
    fn root(shared: Arc<ArcShared>) -> ArcFolder {
        Self::at(shared, Vec::new(), None)
    }

    fn at(shared: Arc<ArcShared>, parts: Vec<String>, alt: Option<String>) -> ArcFolder {
        let tree = shared.tree();
        let mut f = ArcFolder { shared, tree, dir: 0, parts, alt, entries: Vec::new(), flat: false, prefixes: Vec::new() };
        f.resolve();
        f
    }

    fn resolve(&mut self) {
        let (d, found) = self.tree.find_dir(&self.parts);
        let complete = found.len() == self.parts.len();
        self.parts = found;
        self.dir = d;
        if let Some(host) = self.alt.clone() {
            let ad = if !complete {
                None
            } else if host.is_empty() {
                if self.parts.is_empty() { self.tree.alt_root } else { None }
            } else {
                self.tree.find_alt_dir(d, &host)
            };
            match ad {
                Some(a) => self.dir = a,
                None => self.alt = None,
            }
        }
        self.entries.clear();
        self.prefixes.clear();
        if self.flat && !self.is_alt() {
            // CAgentFolder::LoadFolder: each folder, then its sub tree, then the files.
            let tree = self.tree.clone();
            self.load_flat(&tree, self.dir, String::new());
        } else {
            let dir = &self.tree.dirs[self.dir];
            self.entries = dir.sub_dirs.iter().map(|&s| Entry::Dir(s)).chain(dir.files.iter().map(|&f| Entry::File(f))).collect();
        }
    }

    fn load_flat(&mut self, tree: &ArcTree, d: usize, prefix: String) {
        let dir = &tree.dirs[d];
        for &sd in &dir.sub_dirs {
            self.entries.push(Entry::Dir(sd));
            self.prefixes.push(prefix.clone());
            self.load_flat(tree, sd, format!("{prefix}{}/", tree.dirs[sd].name));
        }
        for &f in &dir.files {
            self.entries.push(Entry::File(f));
            self.prefixes.push(prefix.clone());
        }
    }

    /// Folder of entry `index` inside the archive: the folder path + the flat-mode prefix.
    fn entry_dir_path(&self, index: usize) -> String {
        format!("{}{}", self.prefix(), self.prefixes.get(index).map(|s| s.as_str()).unwrap_or(""))
    }

    fn is_alt(&self) -> bool {
        self.alt.is_some()
    }

    /// Archive indices of the given entries, folders expanded (GetRealIndices).
    fn real_indices(&self, indices: &[usize]) -> Vec<u32> {
        let mut out = Vec::new();
        for &i in indices {
            match self.entries.get(i) {
                Some(Entry::Dir(d)) => self.tree.collect_dir(*d, &mut out),
                Some(Entry::File(f)) => out.push(self.tree.files[*f].arc_index),
                None => {}
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Path of the folder inside the archive: "a/b/".
    fn prefix(&self) -> String {
        let mut s = String::new();
        for p in &self.parts {
            s.push_str(p);
            s.push('/');
        }
        s
    }

    fn arc_index_of(&self, index: usize) -> Option<u32> {
        match self.entries.get(index) {
            Some(Entry::File(f)) => Some(self.tree.files[*f].arc_index),
            Some(Entry::Dir(d)) => self.tree.dirs[*d].arc_index,
            None => None,
        }
    }

    fn not_supported() -> SzError {
        SzError::Unsupported("Operation is not supported.".into())
    }

    fn can_write(&self) -> bool {
        self.shared.writable && !self.is_alt()
    }

    /// PanelItemOpen.cpp OpenItemInArchive as an open job (see [`open_file_job`]).
    fn open_inside_fn(&self, index: usize, interactive: bool) -> Option<OpenJob> {
        let Entry::File(f) = *self.entries.get(index)? else {
            return None;
        };
        let file = &self.tree.files[f];
        let arc_index = file.arc_index;
        let name = file.name.clone();
        let shared = self.shared.clone();
        let display = PathBuf::from(format!(
            "{}/{}{}{}",
            self.shared.file_path.to_string_lossy(),
            self.path(),
            self.prefixes.get(index).map(|s| s.as_str()).unwrap_or(""),
            name
        ));
        let preset = open_password();
        Some(Box::new(move |ui: Arc<dyn OpUi>| {
            ui.set_current_file(&display.to_string_lossy());
            let oui = OpenJobUi::new(ui.clone(), preset.clone(), interactive);
            let mut opts = OpenOptions::new(codecs().clone());
            opts.password = preset.clone();
            let r = shared.with_link(|link| Ok(sz_ui_common::open_item_as_archive(link, arc_index, &opts, &oui)))?;
            match r {
                Ok(l) => {
                    let s = ArcShared::new(l, display.clone(), oui.password(), true, Some(&oui))?;
                    Ok(Box::new(ArcFolder::root(s)) as SendFolder)
                }
                Err(SzError::Unsupported(_)) => {
                    // No seekable item stream: extract the item to a temp folder (7-Zip GUI).
                    if codecs().find_format_for_archive_name(&name).is_none() {
                        return Err(SzError::NotArchive);
                    }
                    let tmp = engine::new_temp_dir()?;
                    let eo = ExtractOptions {
                        path_mode: PathMode::NoPaths,
                        overwrite_mode: sz_ui_common::OverwriteMode::Overwrite,
                        out_dir_mode: OutDirMode::Direct,
                        output_dir: format!("{}/", tmp.to_string_lossy()),
                        password: shared.password(),
                        ..Default::default()
                    };
                    let eui = OpenJobUi::new(ui.clone(), shared.password(), false);
                    shared.with_link(|link| sz_ui_common::extract_items(link, &[arc_index], &eo, &eui).map(|_| ()))?;
                    let local = tmp.join(&name);
                    let mut opened = open_path(&local, &name, true, &oui)?;
                    let _ = &mut opened;
                    Ok(opened)
                }
                Err(e) => {
                    let l = ArchiveLink::new(codecs().clone());
                    Err(oui.open_error(e, &l, &name))
                }
            }
        }))
    }
}

impl Folder for ArcFolder {
    fn load_items(&mut self) -> Result<()> {
        if self.shared.dirty.load(Ordering::SeqCst) {
            let mut g = lock(&self.shared.link);
            self.shared.reopen(&mut g)?;
        }
        self.tree = self.shared.tree();
        self.resolve();
        Ok(())
    }

    fn num_items(&self) -> usize {
        self.entries.len()
    }

    fn item_name(&self, index: usize) -> &str {
        match self.entries[index] {
            Entry::Dir(d) => &self.tree.dirs[d].name,
            Entry::File(f) => &self.tree.files[f].name,
        }
    }

    fn item_prop(&self, index: usize, prop: PropId) -> PropValue {
        match self.entries[index] {
            Entry::Dir(d) => {
                let dir = &self.tree.dirs[d];
                match prop {
                    PropId::Name => PropValue::Str(dir.name.clone()),
                    PropId::Prefix => PropValue::Str(self.prefixes.get(index).cloned().unwrap_or_default()),
                    PropId::IsDir => PropValue::Bool(true),
                    // In flat mode the contents are listed too, so a folder shows only
                    // its own archive item's sizes (CAgentFolder::GetProperty).
                    PropId::Size if !self.flat => PropValue::U64(dir.size),
                    PropId::PackSize if !self.flat => PropValue::U64(dir.pack_size),
                    PropId::NumSubDirs => PropValue::U64(dir.num_sub_dirs),
                    PropId::NumSubFiles => PropValue::U64(dir.num_sub_files),
                    _ => dir.arc_index.map(|i| self.tree.arc_prop(i, prop)).unwrap_or(PropValue::Empty),
                }
            }
            Entry::File(f) => {
                let file = &self.tree.files[f];
                match prop {
                    PropId::Name => PropValue::Str(file.name.clone()),
                    PropId::Prefix => PropValue::Str(self.prefixes.get(index).cloned().unwrap_or_default()),
                    PropId::IsDir => PropValue::Bool(false),
                    PropId::NumSubDirs | PropId::NumSubFiles => PropValue::Empty,
                    _ => self.tree.arc_prop(file.arc_index, prop),
                }
            }
        }
    }

    fn item_prop_ids(&self) -> Vec<PropId> {
        self.columns().iter().filter_map(|c| c.std()).collect()
    }

    fn columns(&self) -> Vec<ColKey> {
        let mut c = self.tree.columns.clone();
        // kProps of CAgentFolder: kpidPrefix only in flat mode.
        if self.flat && !self.is_alt() {
            c.push(ColKey::Std(PropId::Prefix));
        }
        c
    }

    fn set_flat_mode(&mut self, flat: bool) -> bool {
        let changed = self.flat != flat;
        self.flat = flat;
        changed
    }

    fn item_prefix(&self, index: usize) -> String {
        self.prefixes.get(index).cloned().unwrap_or_default()
    }

    fn user_column_name(&self, n: u32) -> String {
        self.tree.user_names.get(n as usize).map(|s| s.to_string()).unwrap_or_default()
    }

    fn item_user_prop(&self, index: usize, n: u32) -> PropValue {
        match self.arc_index_of(index) {
            Some(i) => self.tree.user_prop(i, n),
            None => PropValue::Empty,
        }
    }

    fn is_dir(&self, index: usize) -> bool {
        matches!(self.entries[index], Entry::Dir(_))
    }

    fn bind_to_folder(&self, index: usize) -> Result<Box<dyn Folder>> {
        match self.entries.get(index) {
            Some(Entry::Dir(d)) if !self.is_alt() => {
                let mut parts = self.parts.clone();
                if let Some(pre) = self.prefixes.get(index) {
                    parts.extend(pre.split('/').filter(|s| !s.is_empty()).map(|s| s.to_string()));
                }
                parts.push(self.tree.dirs[*d].name.clone());
                Ok(Box::new(ArcFolder::at(self.shared.clone(), parts, None)))
            }
            _ => Err(SzError::InvalidArg("not a folder".into())),
        }
    }

    fn bind_to_parent(&self) -> Option<Box<dyn Folder>> {
        if self.is_alt() {
            // The alt folder of "a/b/file" returns to "a/b/".
            return Some(Box::new(ArcFolder::at(self.shared.clone(), self.parts.clone(), None)));
        }
        if self.parts.is_empty() {
            return None;
        }
        let mut parts = self.parts.clone();
        parts.pop();
        Some(Box::new(ArcFolder::at(self.shared.clone(), parts, None)))
    }

    fn path(&self) -> String {
        match &self.alt {
            // CProxyArc2::GetDirPath_as_Prefix: "dir/file:" (":" for the root).
            Some(host) => format!("{}{}:", self.prefix(), host),
            None => self.prefix(),
        }
    }

    fn kind(&self) -> FolderKind {
        FolderKind::Archive
    }

    fn operations(&self) -> FolderOps {
        let w = self.can_write();
        FolderOps {
            copy_to: true,
            move_to: false,
            copy_from: w,
            delete: w,
            rename: w,
            create_folder: w,
            create_file: false,
            set_comment: false,
        }
    }

    fn copy_to(&self, indices: &[usize], dest_dir: &Path, opts: CopyOptions) -> Result<FolderJob> {
        let shared = self.shared.clone();
        let real = self.real_indices(indices);
        let remove_parts = self.parts.clone();
        let dest = dest_dir.to_string_lossy().into_owned();
        Ok(Box::new(move |ui: Arc<dyn OpUi>| {
            ui.set_title(if opts.test_mode { "Testing" } else { "Extracting" });
            let bridge = Bridge::new(ui.clone()).with_password(opts.password.clone().or_else(|| shared.password()));
            let eo = ExtractOptions {
                path_mode: if opts.no_paths { PathMode::NoPaths } else { PathMode::CurPaths },
                overwrite_mode: engine::eng_overwrite(opts.overwrite),
                out_dir_mode: OutDirMode::Direct,
                output_dir: if dest.ends_with('/') { dest.clone() } else { format!("{dest}/") },
                test_mode: opts.test_mode,
                remove_path_parts: if opts.no_paths { Vec::new() } else { remove_parts.clone() },
                ..Default::default()
            };
            let r = shared.with_link(|link| sz_ui_common::extract_items(link, &real, &eo, &bridge).map(|_| ()));
            shared.remember_password(bridge.known_password());
            bridge.finish(r)
        }))
    }

    fn copy_from(&self, sources: &[PathBuf], is_move: bool) -> Result<FolderJob> {
        if !self.can_write() {
            return Err(Self::not_supported());
        }
        let shared = self.shared.clone();
        // CAgent::DoOperation with the opened folder as _updatePathPrefix.
        let prefix = self.parts.join("/");
        let sources = sources.to_vec();
        Ok(Box::new(move |ui: Arc<dyn OpUi>| {
            ui.set_title("Updating");
            let bridge = Bridge::new(ui.clone()).with_password(shared.password());
            let fi = engine::format_index(&shared.format);
            let uo = UpdateOptions {
                commands: vec![UpdateArchiveCommand {
                    user_archive_path: String::new(),
                    archive_path: Default::default(),
                    action_set: ACTION_SET_ADD,
                }],
                method_type: fi.map(|i| OpenType { format_index: Some(i), ..Default::default() }),
                password: shared.password(),
                add_path_prefix: prefix.clone(),
                ..Default::default()
            };
            shared.mark_changed();
            let arc = shared.file_path.to_string_lossy().into_owned();
            let r = sz_ui_common::update(codecs(), &arc, &sources, &uo, &bridge);
            shared.remember_password(bridge.known_password());
            if r.is_ok() && is_move {
                for s in &sources {
                    let _ = if s.is_dir() { std::fs::remove_dir_all(s) } else { std::fs::remove_file(s) };
                }
            }
            bridge.finish(r).map(|_| ())
        }))
    }

    fn delete(&self, indices: &[usize], _to_trash: bool) -> Result<FolderJob> {
        if !self.can_write() {
            return Err(Self::not_supported());
        }
        let shared = self.shared.clone();
        let real = self.real_indices(indices);
        Ok(Box::new(move |ui: Arc<dyn OpUi>| {
            ui.set_title("Deleting");
            let bridge = Bridge::new(ui.clone()).with_password(shared.password());
            let r = shared.with_link(|link| sz_ui_common::delete_items(link, &real, &[], &bridge).map(|_| ()));
            shared.mark_changed();
            bridge.finish(r)
        }))
    }

    fn rename(&mut self, index: usize, new_name: &str) -> Result<()> {
        let job = self.rename_job(index, new_name).ok_or_else(Self::not_supported)??;
        run_sync(job)?;
        self.load_items()
    }

    fn rename_job(&self, index: usize, new_name: &str) -> Option<Result<FolderJob>> {
        if !self.can_write() {
            return Some(Err(Self::not_supported()));
        }
        if new_name.is_empty() || new_name.contains('/') {
            return Some(Err(SzError::InvalidArg("Invalid file name".into())));
        }
        let new_path = format!("{}{}", self.entry_dir_path(index), new_name);
        let shared = self.shared.clone();
        enum What {
            Item(u32),
            Prefix(String),
        }
        // CAgent::RenameItem: a folder renames every item below it (also folders that have
        // no item of their own).
        let what = match self.entries.get(index)? {
            Entry::File(f) => What::Item(self.tree.files[*f].arc_index),
            Entry::Dir(d) => What::Prefix(format!("{}{}", self.entry_dir_path(index), self.tree.dirs[*d].name)),
        };
        Some(Ok(Box::new(move |ui: Arc<dyn OpUi>| {
            ui.set_title("Renaming");
            let bridge = Bridge::new(ui.clone()).with_password(shared.password());
            let r = shared.with_link(|link| match &what {
                What::Item(i) => sz_ui_common::rename_item(link, *i, &new_path, &[], &bridge).map(|_| ()),
                What::Prefix(old) => sz_ui_common::rename_prefix(link, old, &new_path, &[], &bridge).map(|_| ()),
            });
            shared.mark_changed();
            bridge.finish(r)
        })))
    }

    fn create_folder(&mut self, name: &str) -> Result<()> {
        let job = self.create_folder_job(name).ok_or_else(Self::not_supported)??;
        run_sync(job)?;
        self.load_items()
    }

    fn create_folder_job(&self, name: &str) -> Option<Result<FolderJob>> {
        if !self.can_write() {
            return Some(Err(Self::not_supported()));
        }
        let name = name.trim_matches('/').to_string();
        if name.is_empty() {
            return Some(Err(SzError::InvalidArg("Invalid file name".into())));
        }
        // CAgentFolder::CreateFolder: FindSubDir -> ERROR_ALREADY_EXISTS.
        let first = name.split('/').next().unwrap_or(&name);
        let d = &self.tree.dirs[self.dir];
        if d.by_name.contains_key(first) && !name.contains('/') || d.files.iter().any(|&f| self.tree.files[f].name == first) {
            return Some(Err(SzError::Other(ALREADY_EXISTS.into())));
        }
        let path = format!("{}{}", self.prefix(), name);
        let shared = self.shared.clone();
        Some(Ok(Box::new(move |ui: Arc<dyn OpUi>| {
            ui.set_title("Create Folder");
            let bridge = Bridge::new(ui.clone()).with_password(shared.password());
            let r = shared.with_link(|link| sz_ui_common::create_folder(link, &path, &[], &bridge).map(|_| ()));
            shared.mark_changed();
            let r = match r {
                Err(SzError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(SzError::Other(ALREADY_EXISTS.into())),
                r => r,
            };
            bridge.finish(r)
        })))
    }

    fn open_inside(&self, index: usize) -> Option<Result<Box<dyn Folder>>> {
        let job = self.open_inside_fn(index, false)?;
        match job(Arc::new(NullUi::default())) {
            Ok(f) => Some(Ok(f)),
            Err(SzError::NotArchive) => None,
            Err(e) => Some(Err(e)),
        }
    }

    fn open_inside_job(&self, index: usize) -> Option<OpenJob> {
        self.open_inside_fn(index, true)
    }

    fn alt_streams_supported(&self, index: Option<usize>) -> bool {
        if !self.tree.proxy2 || self.is_alt() {
            return false;
        }
        match index {
            None => self.parts.is_empty() || self.tree.dirs[self.dir].alt_dir.is_some(),
            Some(i) => match self.entries.get(i) {
                Some(Entry::Dir(d)) => self.tree.dirs[*d].alt_dir.is_some(),
                Some(Entry::File(f)) => self.tree.files[*f].alt_dir.is_some(),
                None => false,
            },
        }
    }

    fn bind_to_alt_streams(&self, index: Option<usize>) -> Option<Box<dyn Folder>> {
        if !self.alt_streams_supported(index) {
            return None;
        }
        let (parts, host) = match index {
            None if self.parts.is_empty() => (Vec::new(), String::new()),
            None => {
                let mut p = self.parts.clone();
                let host = p.pop().unwrap_or_default();
                (p, host)
            }
            Some(i) => {
                let mut parts = self.parts.clone();
                parts.extend(self.item_prefix(i).split('/').filter(|s| !s.is_empty()).map(|s| s.to_string()));
                (parts, self.item_name(i).to_string())
            }
        };
        Some(Box::new(ArcFolder::at(self.shared.clone(), parts, Some(host))))
    }

    fn as_archive(&self) -> Option<&dyn ArchiveFolder> {
        Some(self)
    }

    fn item_extra_props(&self, index: usize) -> Vec<(String, String)> {
        let Some(i) = self.arc_index_of(index) else {
            return Vec::new();
        };
        let Ok(g) = self.shared.link.try_lock() else {
            return Vec::new();
        };
        let Some(link) = g.as_ref() else {
            return Vec::new();
        };
        user_props_text(link.top().archive.user_item_props(i))
    }
}

/// kpidUserDefined values as (name, text). Like AddPropertyString (PanelMenu.cpp), a value
/// whose text is empty (e.g. "BSD Flags" of an APFS file without flags) gets no row.
fn user_props_text(v: Vec<(&'static str, PropValue)>) -> Vec<(String, String)> {
    v.into_iter()
        .filter(|(_, val)| !val.is_empty())
        .map(|(n, val)| (n.to_string(), crate::format::prop_to_full_string(PropId::Comment, &val)))
        .filter(|(_, text)| !text.is_empty())
        .collect()
}

impl ArchiveFolder for ArcFolder {
    fn archive_path(&self) -> PathBuf {
        self.shared.file_path.clone()
    }

    fn archive_type(&self) -> String {
        self.shared.format.clone()
    }

    fn archive_props(&self) -> Vec<(PropId, PropValue)> {
        let Ok(g) = self.shared.link.try_lock() else {
            return Vec::new();
        };
        let Some(link) = g.as_ref() else {
            return Vec::new();
        };
        let arc = link.top();
        let mut v = Vec::new();
        for &p in arc.archive.archive_prop_ids() {
            if let Ok(val) = arc.archive.archive_property(p)
                && !val.is_empty()
            {
                v.push((p, val));
            }
        }
        if !v.iter().any(|(p, _)| *p == PropId::PhySize)
            && let Some(s) = arc.phy_size
        {
            v.push((PropId::PhySize, PropValue::U64(s)));
        }
        v
    }

    fn archive_props_text(&self) -> Vec<(String, String)> {
        let Ok(g) = self.shared.link.try_lock() else {
            return Vec::new();
        };
        let Some(link) = g.as_ref() else {
            return Vec::new();
        };
        let arc = link.top();
        let a = &arc.archive;
        let user = a.user_archive_props();
        let mut rows: Vec<(String, String)> = Vec::new();
        let mut has_phy = false;
        // GetArchivePropertyInfo order, handler-defined properties interleaved.
        for slot in a.archive_prop_layout() {
            let (name, prop, val) = match slot {
                PropSlot::Std(p) => (p.name().to_string(), p, a.archive_property(p).unwrap_or(PropValue::Empty)),
                PropSlot::User(n) => {
                    (n.to_string(), PropId::Comment, user.iter().find(|(k, _)| *k == n).map(|(_, v)| v.clone()).unwrap_or(PropValue::Empty))
                }
            };
            if val.is_empty() || rows.iter().any(|r| r.0 == name) {
                continue;
            }
            let text = crate::format::prop_to_full_string(prop, &val);
            if text.is_empty() {
                continue;
            }
            has_phy |= prop == PropId::PhySize;
            rows.push((name, text));
        }
        for (n, v) in user_props_text(user) {
            if !rows.iter().any(|r| r.0 == n) {
                rows.push((n, v));
            }
        }
        if !has_phy && let Some(s) = arc.phy_size {
            rows.push((PropId::PhySize.name().to_string(), s.to_string()));
        }
        rows
    }

    fn test(&self, indices: Option<&[usize]>) -> Result<FolderJob> {
        let shared = self.shared.clone();
        let real = indices.map(|ind| self.real_indices(ind));
        let name = file_name_of(&self.shared.file_path);
        Ok(Box::new(move |ui: Arc<dyn OpUi>| {
            ui.set_title(&format!("Testing {name}"));
            let bridge = Bridge::new(ui.clone()).with_password(shared.password());
            let eo = ExtractOptions { test_mode: true, out_dir_mode: OutDirMode::Direct, ..Default::default() };
            let r = shared.with_link(|link| {
                let all: Vec<u32>;
                let ind = match &real {
                    Some(v) => v.as_slice(),
                    None => {
                        all = (0..link.num_items()).collect();
                        &all
                    }
                };
                sz_ui_common::extract_items(link, ind, &eo, &bridge).map(|_| ())
            });
            shared.remember_password(bridge.known_password());
            bridge.finish(r)
        }))
    }

    fn password(&self) -> Option<String> {
        self.shared.password()
    }

    fn archive_extra_props(&self) -> Vec<(String, String)> {
        let Ok(g) = self.shared.link.try_lock() else {
            return Vec::new();
        };
        let Some(link) = g.as_ref() else {
            return Vec::new();
        };
        user_props_text(link.top().archive.user_archive_props())
    }
}

// Compile-time check: the archive state is shared with job threads.
const _: () = {
    const fn send_sync<T: Send + Sync>() {}
    const fn send<T: Send>() {}
    send_sync::<ArcShared>();
    send::<ArcFolder>();
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::{ArchiveOps, CompressRequest, ExtractRequest, OverwriteAnswer, OverwriteFileInfo};
    use std::sync::atomic::AtomicUsize;

    #[derive(Default)]
    struct TestUi {
        password: Option<String>,
        cancel_after: Option<u64>,
        completed_calls: AtomicUsize,
        errors: Mutex<Vec<String>>,
        asked: AtomicUsize,
    }
    impl OpUi for TestUi {
        fn set_title(&self, _: &str) {}
        fn set_total(&self, _: u64) {}
        fn set_completed(&self, _: u64) {
            self.completed_calls.fetch_add(1, Ordering::SeqCst);
        }
        fn set_files(&self, _: u64, _: u64) {}
        fn set_ratio_info(&self, _: u64, _: u64) {}
        fn set_current_file(&self, _: &str) {}
        fn set_status(&self, _: &str) {}
        fn ask_password(&self) -> Option<String> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            self.password.clone()
        }
        fn ask_overwrite(&self, _: &OverwriteFileInfo, _: &OverwriteFileInfo) -> OverwriteAnswer {
            OverwriteAnswer::Yes
        }
        fn add_error_message(&self, msg: String) {
            lock(&self.errors).push(msg);
        }
        fn is_cancelled(&self) -> bool {
            self.cancel_after.is_some_and(|n| self.completed_calls.load(Ordering::SeqCst) as u64 >= n)
        }
        fn wait_if_paused(&self) -> Result<()> {
            if self.is_cancelled() { Err(SzError::Aborted) } else { Ok(()) }
        }
        fn set_final_message(&self, _: String) {}
    }

    fn ui() -> Arc<TestUi> {
        Arc::new(TestUi::default())
    }

    fn make_tree(root: &Path, n: usize) -> PathBuf {
        let src = root.join("src");
        for i in 0..n {
            let d = src.join(format!("d{}", i % 10)).join(format!("e{}", i % 3));
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join(format!("f{i}.txt")), format!("file {i} {}", "x".repeat(i % 100))).unwrap();
        }
        src
    }

    fn open(path: &Path) -> Box<dyn Folder> {
        Opener.try_open(path).expect("archive").expect("open ok")
    }

    fn names(f: &dyn Folder) -> Vec<String> {
        let mut v: Vec<String> = (0..f.num_items()).map(|i| f.item_name(i).to_string()).collect();
        v.sort();
        v
    }

    fn compress(src: &Path, arc: &Path, format: &str, password: &str, encrypt_names: bool) {
        let req = CompressRequest {
            sources: vec![src.to_path_buf()],
            base_dir: src.parent().unwrap().to_path_buf(),
            archive_path: arc.to_path_buf(),
            format: format.into(),
            level: 1,
            password: password.into(),
            encrypt_names,
            ..Default::default()
        };
        let u = ui();
        engine::Engine.compress(req, u.clone()).unwrap();
        assert!(lock(&u.errors).is_empty(), "{:?}", lock(&u.errors));
    }

    #[test]
    fn zip_5k_files_browse_extract_test_delete_rename_add() {
        let t = tempfile::tempdir().unwrap();
        let src = make_tree(t.path(), 5000);
        let arc = t.path().join("a.zip");
        compress(&src, &arc, "zip", "", false);

        let mut root = open(&arc);
        assert_eq!(names(root.as_ref()), vec!["src"]);
        assert_eq!(root.item_prop(0, PropId::NumSubFiles).as_u64(), Some(5000));
        assert_eq!(root.item_prop(0, PropId::NumSubDirs).as_u64(), Some(40));
        let src_f = root.bind_to_folder(0).unwrap();
        assert_eq!(src_f.path(), "src/");
        assert_eq!(src_f.num_items(), 10);
        let d0i = (0..src_f.num_items()).find(|&i| src_f.item_name(i) == "d0").unwrap();
        let d0 = src_f.bind_to_folder(d0i).unwrap();
        assert_eq!(names(d0.as_ref()), vec!["e0", "e1", "e2"]);
        assert!(d0.bind_to_parent().unwrap().path() == "src/");
        assert!(root.bind_to_parent().is_none());
        assert!(src_f.item_prop_ids().contains(&PropId::Size));

        // Extract the "d0" folder from inside "src/": paths relative to the current folder.
        let out = t.path().join("out");
        let job = src_f.copy_to(&[d0i], &out, CopyOptions::default()).unwrap();
        let u = ui();
        job(u.clone()).unwrap();
        assert!(lock(&u.errors).is_empty());
        assert_eq!(std::fs::read_to_string(out.join("d0/e0/f0.txt")).unwrap(), "file 0 ");
        assert!(!out.join("src").exists());

        // Test the whole archive.
        let job = root.as_archive().unwrap().test(None).unwrap();
        job(ui()).unwrap();

        // Delete "src/d1".
        let d1i = (0..src_f.num_items()).find(|&i| src_f.item_name(i) == "d1").unwrap();
        let job = src_f.delete(&[d1i], false).unwrap();
        job(ui()).unwrap();
        root.load_items().unwrap();
        let mut src_f = root.bind_to_folder(0).unwrap();
        src_f.load_items().unwrap();
        assert_eq!(src_f.num_items(), 9);
        assert_eq!(root.item_prop(0, PropId::NumSubFiles).as_u64(), Some(4500));

        // Add a file into "src/d0/".
        let extra = t.path().join("extra.bin");
        std::fs::write(&extra, b"hello").unwrap();
        let d0i = (0..src_f.num_items()).find(|&i| src_f.item_name(i) == "d0").unwrap();
        let mut d0 = src_f.bind_to_folder(d0i).unwrap();
        let job = d0.copy_from(std::slice::from_ref(&extra), false).unwrap();
        let u = ui();
        job(u.clone()).unwrap();
        assert!(lock(&u.errors).is_empty(), "{:?}", lock(&u.errors));
        d0.load_items().unwrap();
        assert_eq!(names(d0.as_ref()), vec!["e0", "e1", "e2", "extra.bin"]);

        // Rename it.
        let xi = (0..d0.num_items()).find(|&i| d0.item_name(i) == "extra.bin").unwrap();
        d0.rename(xi, "renamed.bin").unwrap();
        assert_eq!(names(d0.as_ref()), vec!["e0", "e1", "e2", "renamed.bin"]);
        let root = open(&arc);
        assert_eq!(root.item_prop(0, PropId::NumSubFiles).as_u64(), Some(4501));

        // Rename a folder that has no item of its own (zip from the engine has folder items,
        // so use a virtual one created by adding into "src/new/x").
        let mut src_f = root.bind_to_folder(0).unwrap();
        let mut d0 = src_f.bind_to_folder((0..src_f.num_items()).find(|&i| src_f.item_name(i) == "d0").unwrap()).unwrap();
        d0.create_folder("made").unwrap();
        assert!(names(d0.as_ref()).contains(&"made".to_string()));
        match d0.create_folder("made") {
            Err(SzError::Other(s)) => assert!(s.contains("already exists"), "{s}"),
            other => panic!("expected already exists, got {:?}", other),
        }
        let d0i = (0..src_f.num_items()).find(|&i| src_f.item_name(i) == "d0").unwrap();
        src_f.rename(d0i, "d0x").unwrap();
        let n = names(src_f.as_ref());
        assert!(n.contains(&"d0x".to_string()) && !n.contains(&"d0".to_string()), "{n:?}");
        let i = (0..src_f.num_items()).find(|&i| src_f.item_name(i) == "d0x").unwrap();
        let d0x = src_f.bind_to_folder(i).unwrap();
        assert_eq!(names(d0x.as_ref()), vec!["e0", "e1", "e2", "made", "renamed.bin"]);
    }

    #[test]
    fn virtual_folder_rename_and_open_job() {
        let t = tempfile::tempdir().unwrap();
        let src = make_tree(t.path(), 30);
        let arc = t.path().join("v.tar");
        // tar without folder items: "a/b/f.txt" only (added into a prefix).
        let req = CompressRequest {
            sources: vec![src.join("d0/e0/f0.txt")],
            base_dir: src.join("d0/e0"),
            archive_path: t.path().join("seed.tar"),
            format: "tar".into(),
            ..Default::default()
        };
        engine::Engine.compress(req, ui()).unwrap();
        std::fs::rename(t.path().join("seed.tar"), &arc).unwrap();
        let root = open(&arc);
        let job = root.copy_from(&[src.join("d1")], false).unwrap();
        job(ui()).unwrap();
        let mut root = open(&arc);
        root.create_folder("zz/sub").unwrap();
        let zi = (0..root.num_items()).find(|&i| root.item_name(i) == "zz").unwrap();
        assert!(root.is_dir(zi));
        root.rename(zi, "yy").unwrap();
        let n = names(root.as_ref());
        assert_eq!(n, vec!["d1", "f0.txt", "yy"]);
        // The open job reports progress through the UI and gives the same folder.
        let job = Opener.open_job(&arc).unwrap();
        let f = job(ui()).unwrap();
        assert_eq!(names(&*f), vec!["d1", "f0.txt", "yy"]);
        // Not an archive -> NotArchive (opened outside by the FM).
        let txt = t.path().join("plain.txt");
        std::fs::write(&txt, b"hello").unwrap();
        assert!(matches!(Opener.open_job(&txt).unwrap()(ui()), Err(SzError::NotArchive)));
    }

    #[test]
    fn flat_mode_lists_all_items_with_prefix() {
        let t = tempfile::tempdir().unwrap();
        let src = make_tree(t.path(), 12);
        let arc = t.path().join("f.zip");
        compress(&src, &arc, "zip", "", false);
        let mut root = open(&arc);
        assert_eq!(names(root.as_ref()), vec!["src"]);
        assert!(!root.columns().contains(&ColKey::Std(PropId::Prefix)));
        assert!(root.set_flat_mode(true));
        root.load_items().unwrap();
        assert!(root.columns().contains(&ColKey::Std(PropId::Prefix)));
        // src + 10 d* + 30 e* folders (d0..d9 each with e0..e2 used: 12 files) + 12 files.
        let n = root.num_items();
        let files: Vec<usize> = (0..n).filter(|&i| !root.is_dir(i)).collect();
        assert_eq!(files.len(), 12);
        let f5 = (0..n).find(|&i| root.item_name(i) == "f5.txt").unwrap();
        assert_eq!(root.item_prefix(f5), "src/d5/e2/");
        assert_eq!(root.item_prop(f5, PropId::Prefix), PropValue::Str("src/d5/e2/".into()));
        // Each folder comes before its subtree.
        let si = (0..n).find(|&i| root.item_name(i) == "src").unwrap();
        assert_eq!(si, 0);
        assert_eq!(root.item_prefix(si), "");
        // Opening a flat folder item goes into its real path.
        let d5 = (0..n).find(|&i| root.item_name(i) == "d5").unwrap();
        let sub = root.bind_to_folder(d5).unwrap();
        assert_eq!(names(sub.as_ref()), vec!["e2"]);
        // Extracting a flat file item keeps the path relative to the current folder.
        let out = t.path().join("out");
        std::fs::create_dir_all(&out).unwrap();
        let job = root.copy_to(&[f5], &out, crate::folder::CopyOptions::default()).unwrap();
        job(ui()).unwrap();
        assert!(out.join("src/d5/e2/f5.txt").exists());
        // Deleting a flat item.
        root.delete(&[f5], false).unwrap()(ui()).unwrap();
        let mut root = open(&arc);
        root.set_flat_mode(true);
        root.load_items().unwrap();
        assert!((0..root.num_items()).all(|i| root.item_name(i) != "f5.txt"));
        assert_eq!((0..root.num_items()).filter(|&i| !root.is_dir(i)).count(), 11);
    }

    #[test]
    fn sevenz_with_encrypted_headers_needs_password() {
        let t = tempfile::tempdir().unwrap();
        let src = make_tree(t.path(), 20);
        let arc = t.path().join("p.7z");
        compress(&src, &arc, "7z", "secret", true);
        match Opener.try_open(&arc) {
            Some(Err(SzError::Other(s))) => assert!(s.contains(NEED_PASSWORD)),
            other => panic!("expected password request, got {:?}", other.map(|r| r.map(|_| ()))),
        }
        set_open_password(Some("wrong".into()));
        let r = Opener.try_open(&arc);
        set_open_password(None);
        match r {
            Some(Err(SzError::Other(s))) => assert!(s.contains("Wrong password"), "{s}"),
            other => panic!("expected wrong password, got {:?}", other.map(|r| r.map(|_| ()))),
        }
        set_open_password(Some("secret".into()));
        let root = Opener.try_open(&arc).unwrap().unwrap();
        set_open_password(None);
        assert_eq!(names(root.as_ref()), vec!["src"]);
        // Extraction reuses the password from opening.
        let out = t.path().join("o");
        let job = root.copy_to(&[0], &out, CopyOptions::default()).unwrap();
        let u = ui();
        job(u.clone()).unwrap();
        assert_eq!(u.asked.load(Ordering::SeqCst), 0);
        assert!(out.join("src/d0/e0/f0.txt").exists());
    }

    #[test]
    fn zip_wrong_password_and_cancel() {
        let t = tempfile::tempdir().unwrap();
        let src = make_tree(t.path(), 30);
        let arc = t.path().join("e.zip");
        compress(&src, &arc, "zip", "pw", false);
        let req = ExtractRequest { archives: vec![arc.clone()], output_dir: t.path().join("x"), ..Default::default() };
        let u = Arc::new(TestUi { password: Some("bad".into()), ..Default::default() });
        let _ = engine::Engine.extract(req.clone(), u.clone());
        let errs = lock(&u.errors).clone();
        eprintln!("wrong password errors: {errs:?}");
        assert!(!errs.is_empty() && errs.iter().any(|e| e.contains("Wrong password") || e.contains("encrypted")), "{errs:?}");
        // Cancel at the password prompt.
        let u = Arc::new(TestUi { password: None, ..Default::default() });
        let r = engine::Engine.extract(req.clone(), u.clone());
        assert!(matches!(r, Err(SzError::Aborted)), "{r:?}");
        // Good password.
        let u = Arc::new(TestUi { password: Some("pw".into()), ..Default::default() });
        engine::Engine.extract(req, u.clone()).unwrap();
        assert!(t.path().join("x/src/d0/e0/f0.txt").exists());
        // Cancel while compressing.
        let big = t.path().join("big.bin");
        std::fs::write(&big, vec![7u8; 8 << 20]).unwrap();
        let reqc = CompressRequest {
            sources: vec![big.clone()],
            base_dir: t.path().to_path_buf(),
            archive_path: t.path().join("c.7z"),
            format: "7z".into(),
            level: 5,
            ..Default::default()
        };
        let u = Arc::new(TestUi { cancel_after: Some(1), ..Default::default() });
        let r = engine::Engine.compress(reqc, u);
        assert!(matches!(r, Err(SzError::Aborted)), "{r:?}");
        assert!(!t.path().join("c.7z").exists());
    }

    #[test]
    fn tar_gz_nested_and_hash() {
        let t = tempfile::tempdir().unwrap();
        let src = make_tree(t.path(), 12);
        let tar = t.path().join("s.tar");
        compress(&src, &tar, "tar", "", false);
        let tgz = t.path().join("s.tar.gz");
        compress(&tar, &tgz, "gzip", "", false);
        // Opening .tar.gz shows the tar contents (recursive open like 7-Zip) or the .tar item.
        let root = open(&tgz);
        let n = names(root.as_ref());
        let root: Box<dyn Folder> = if n == vec!["s.tar".to_string()] { root.open_inside(0).unwrap().unwrap() } else { root };
        assert_eq!(names(root.as_ref()), vec!["src"]);
        let h = engine::Engine.hash(vec![src.clone()], crate::ops::HashMethod::Crc32, ui()).unwrap();
        assert_eq!(h.num_files, 12);
        assert_eq!(h.digests.len(), 1);
        assert_eq!(h.digests[0].method, "CRC32");
    }

    /// Properties rows (AddPropertyString): a handler-defined value whose text is empty, like
    /// APFS "BSD Flags" of an item without flags (`7zz l -slt` prints "BSD Flags = "), gets no row.
    #[test]
    fn user_props_without_text_have_no_row() {
        let rows = user_props_text(vec![
            ("BSD Flags", PropValue::Str(String::new())),
            ("Primary Name", PropValue::Str("a.txt".into())),
            ("Generation", PropValue::U32(2)),
            ("Read Size", PropValue::Empty),
        ]);
        assert_eq!(rows, vec![("Primary Name".to_string(), "a.txt".to_string()), ("Generation".to_string(), "2".to_string())]);
        let rows = user_props_text(vec![("BSD Flags", PropValue::Str("UF_HIDDEN".into()))]);
        assert_eq!(rows, vec![("BSD Flags".to_string(), "UF_HIDDEN".to_string())]);
    }

    /// HFS+ resource fork / extended attributes: CProxyArc2 alternate stream folders, and the
    /// handler-defined columns of APFS.
    #[test]
    fn dmg_alt_streams_and_user_columns() {
        let t = tempfile::tempdir().unwrap();
        let src = t.path().join("src");
        std::fs::create_dir_all(src.join("docs")).unwrap();
        let f = src.join("docs/withfork.txt");
        std::fs::write(&f, b"data fork").unwrap();
        std::fs::write(f.join("..namedfork/rsrc"), b"resource fork payload").unwrap();
        let mk = |fs: &str, name: &str| -> Option<PathBuf> {
            let out = t.path().join(name);
            let ok = std::process::Command::new("hdiutil")
                .args(["create", "-quiet", "-fs", fs, "-volname", "V", "-srcfolder"])
                .arg(&src)
                .args(["-format", "UDZO", "-ov"])
                .arg(&out)
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            ok.then_some(out)
        };
        let Some(hfs) = mk("HFS+", "h.dmg") else {
            eprintln!("hdiutil not available; skipped");
            return;
        };
        let root = open(&hfs);
        eprintln!("dmg root: {:?}", names(&*root));
        // dmg -> partition (hfs) -> volume folder -> docs
        let mut f = root;
        for _ in 0..4 {
            if let Some(i) = (0..f.num_items()).find(|&i| f.item_name(i) == "docs") {
                f = f.bind_to_folder(i).unwrap();
                break;
            }
            let i = (0..f.num_items())
                .find(|&i| f.is_dir(i) || f.item_name(i).ends_with(".hfs") || f.item_name(i).contains("Apple_HFS"))
                .unwrap_or(0);
            f = if f.is_dir(i) { f.bind_to_folder(i).unwrap() } else { f.open_inside(i).unwrap().unwrap() };
            eprintln!("  -> {} {:?}", f.path(), names(&*f));
        }
        let wi = (0..f.num_items()).find(|&i| f.item_name(i) == "withfork.txt").expect("withfork.txt");
        assert!(f.alt_streams_supported(Some(wi)), "no alt streams for withfork.txt");
        let alt = f.bind_to_alt_streams(Some(wi)).unwrap();
        eprintln!("alt folder {} {:?}", alt.path(), names(&*alt));
        assert!(alt.path().ends_with("withfork.txt:"), "{}", alt.path());
        assert!(alt.num_items() >= 1);
        let back = alt.bind_to_parent().unwrap();
        assert_eq!(back.path(), f.path());
        if let Some(apfs) = mk("APFS", "a.dmg") {
            let mut f = open(&apfs);
            for _ in 0..4 {
                let user: Vec<String> = f
                    .columns()
                    .iter()
                    .filter_map(|c| match c {
                        ColKey::User(n) => Some(f.user_column_name(*n)),
                        _ => None,
                    })
                    .collect();
                eprintln!("apfs {} {:?} user columns {:?}", f.path(), names(&*f), user);
                if !user.is_empty() {
                    break;
                }
                let Some(i) = (0..f.num_items()).find(|&i| !f.is_dir(i)).or(Some(0)) else {
                    break;
                };
                if f.num_items() == 0 {
                    break;
                }
                f = if f.is_dir(i) {
                    f.bind_to_folder(i).unwrap()
                } else {
                    match f.open_inside(i) {
                        Some(Ok(x)) => x,
                        _ => break,
                    }
                };
            }
        }
    }
}
