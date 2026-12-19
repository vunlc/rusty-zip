//! Worker-thread operations with a shared progress state. Port of the synchronisation part of
//! 7z2606-src/CPP/7zip/UI/FileManager/ProgressDialog2.cpp (CProgressSync: totals, completed,
//! files, in/out sizes, title file name, status, messages, pause / stop flags) plus the
//! blocking password / overwrite requests that 7-Zip's callbacks make from the worker thread.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use sz_core::{Result, SzError};

use crate::ops::{HashResult, OpUi, OverwriteAnswer, OverwriteFileInfo};

/// A question the worker waits for.
#[derive(Debug, Clone)]
pub enum UiRequest {
    Password,
    Overwrite(OverwriteFileInfo, OverwriteFileInfo),
}

#[derive(Debug, Clone)]
pub enum UiReply {
    Password(Option<String>),
    Overwrite(OverwriteAnswer),
}

/// Snapshot of the progress values (CProgressSync fields).
#[derive(Debug, Clone)]
pub struct ProgressData {
    pub title: String,
    pub total: u64,
    pub completed: u64,
    pub files_done: u64,
    pub files_total: u64,
    /// CProgressSync::_filesProgressMode.
    pub files_progress_mode: bool,
    pub in_size: u64,
    pub out_size: u64,
    pub current_file: String,
    pub status: String,
    pub errors: Vec<String>,
    pub final_message: Option<String>,
}

impl Default for ProgressData {
    fn default() -> Self {
        ProgressData {
            title: String::new(),
            total: u64::MAX,
            completed: 0,
            files_done: 0,
            files_total: u64::MAX,
            files_progress_mode: false,
            in_size: u64::MAX,
            out_size: u64::MAX,
            current_file: String::new(),
            status: String::new(),
            errors: Vec::new(),
            final_message: None,
        }
    }
}

/// Shared between the worker (as `OpUi`) and the progress dialog.
pub struct ProgressShared {
    ctx: egui::Context,
    data: Mutex<ProgressData>,
    cancelled: AtomicBool,
    paused: Mutex<bool>,
    pause_cv: Condvar,
    request: Mutex<(Option<UiRequest>, Option<UiReply>)>,
    reply_cv: Condvar,
    start: Instant,
    paused_total: Mutex<(Duration, Option<Instant>)>,
}

impl ProgressShared {
    pub fn new(ctx: egui::Context, title: &str) -> Arc<ProgressShared> {
        Arc::new(ProgressShared {
            ctx,
            data: Mutex::new(ProgressData { title: title.to_string(), ..Default::default() }),
            cancelled: AtomicBool::new(false),
            paused: Mutex::new(false),
            pause_cv: Condvar::new(),
            request: Mutex::new((None, None)),
            reply_cv: Condvar::new(),
            start: Instant::now(),
            paused_total: Mutex::new((Duration::ZERO, None)),
        })
    }

    pub fn snapshot(&self) -> ProgressData {
        self.data.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn with<R>(&self, f: impl FnOnce(&mut ProgressData) -> R) -> R {
        f(&mut self.data.lock().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.set_paused(false);
        self.reply_cv.notify_all();
    }

    pub fn set_paused(&self, p: bool) {
        let mut g = self.paused.lock().unwrap_or_else(|e| e.into_inner());
        if *g != p {
            let mut pt = self.paused_total.lock().unwrap_or_else(|e| e.into_inner());
            if p {
                pt.1 = Some(Instant::now());
            } else if let Some(s) = pt.1.take() {
                pt.0 += s.elapsed();
            }
        }
        *g = p;
        self.pause_cv.notify_all();
    }

    pub fn is_paused(&self) -> bool {
        *self.paused.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Elapsed time excluding paused intervals.
    pub fn elapsed(&self) -> Duration {
        let pt = self.paused_total.lock().unwrap_or_else(|e| e.into_inner());
        let mut paused = pt.0;
        if let Some(s) = pt.1 {
            paused += s.elapsed();
        }
        self.start.elapsed().saturating_sub(paused)
    }

    /// The pending request, if the worker is waiting for an answer.
    pub fn pending_request(&self) -> Option<UiRequest> {
        let g = self.request.lock().unwrap_or_else(|e| e.into_inner());
        if g.1.is_none() { g.0.clone() } else { None }
    }

    /// Answers the pending request.
    pub fn reply(&self, r: UiReply) {
        let mut g = self.request.lock().unwrap_or_else(|e| e.into_inner());
        g.1 = Some(r);
        self.reply_cv.notify_all();
    }

    fn ask(&self, req: UiRequest) -> Option<UiReply> {
        let mut g = self.request.lock().unwrap_or_else(|e| e.into_inner());
        *g = (Some(req), None);
        self.ctx.request_repaint();
        loop {
            if g.1.is_some() {
                let r = g.1.take();
                g.0 = None;
                return r;
            }
            if self.cancelled.load(Ordering::SeqCst) {
                g.0 = None;
                return None;
            }
            g = self.reply_cv.wait_timeout(g, Duration::from_millis(200)).unwrap_or_else(|e| e.into_inner()).0;
        }
    }
}

impl OpUi for ProgressShared {
    fn set_title(&self, title: &str) {
        self.with(|d| d.title = title.to_string());
    }
    fn set_total(&self, total: u64) {
        self.with(|d| d.total = total);
    }
    fn set_completed(&self, completed: u64) {
        self.with(|d| d.completed = completed);
    }
    fn set_files(&self, done: u64, total: u64) {
        self.with(|d| {
            d.files_done = done;
            d.files_total = total;
        });
    }
    fn set_files_progress_mode(&self, files_mode: bool) {
        self.with(|d| d.files_progress_mode = files_mode);
    }
    fn set_ratio_info(&self, in_size: u64, out_size: u64) {
        self.with(|d| {
            d.in_size = in_size;
            d.out_size = out_size;
        });
    }
    fn set_current_file(&self, name: &str) {
        self.with(|d| {
            if d.current_file != name {
                d.current_file = name.to_string();
            }
        });
    }
    fn set_status(&self, status: &str) {
        self.with(|d| d.status = status.to_string());
    }
    fn ask_password(&self) -> Option<String> {
        match self.ask(UiRequest::Password) {
            Some(UiReply::Password(p)) => p,
            _ => None,
        }
    }
    fn ask_overwrite(&self, existing: &OverwriteFileInfo, new: &OverwriteFileInfo) -> OverwriteAnswer {
        match self.ask(UiRequest::Overwrite(existing.clone(), new.clone())) {
            Some(UiReply::Overwrite(a)) => a,
            _ => OverwriteAnswer::Cancel,
        }
    }
    fn add_error_message(&self, msg: String) {
        self.with(|d| d.errors.push(msg));
        self.ctx.request_repaint();
    }
    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
    fn wait_if_paused(&self) -> Result<()> {
        let mut g = self.paused.lock().unwrap_or_else(|e| e.into_inner());
        while *g && !self.cancelled.load(Ordering::SeqCst) {
            g = self.pause_cv.wait_timeout(g, Duration::from_millis(200)).unwrap_or_else(|e| e.into_inner()).0;
        }
        if self.cancelled.load(Ordering::SeqCst) {
            return Err(SzError::Aborted);
        }
        Ok(())
    }
    fn set_final_message(&self, msg: String) {
        self.with(|d| d.final_message = Some(msg));
    }
}

/// What a finished job produced.
pub enum JobOutput {
    None,
    Hash(HashResult),
    /// An opened archive folder (open jobs).
    Folder(crate::folder::SendFolder),
}

static CONTEXT: std::sync::OnceLock<egui::Context> = std::sync::OnceLock::new();

/// Registers the UI context used by jobs started outside of a frame (panel opens).
pub fn set_context(ctx: &egui::Context) {
    let _ = CONTEXT.set(ctx.clone());
}

/// The registered UI context (a detached one in tests).
pub fn context() -> egui::Context {
    CONTEXT.get().cloned().unwrap_or_default()
}

/// CProgressDialog::WaitMode: the window appears only when the operation takes longer than
/// this (kCreateDelay), or when it asks a question.
pub const WAIT_MODE_DELAY: Duration = Duration::from_millis(500);

/// What to do after a job finished.
#[derive(Debug, Clone)]
pub enum JobFollowUp {
    /// Reload panels.
    Refresh,
    /// Open the extracted temp file with the default app (Open Outside of archive items).
    OpenPath(std::path::PathBuf),
    /// Delete the given source paths (Add with "Delete files after compression" is done by the
    /// engine; this is for FS move fallbacks).
    Nothing,
    /// An archive was opened for panel `panel` (see `Panel::finish_open`).
    OpenArchive { panel: usize, kind: crate::panel::OpenKind },
    /// Reload the panels and focus / select `name` in panel `panel` (rename, create folder).
    RefreshFocus { panel: usize, name: String },
    /// Archive items dragged out as file promises were extracted: complete these promises.
    DragPromises(Vec<u64>),
}

/// A running operation.
pub struct Job {
    pub shared: Arc<ProgressShared>,
    /// Compressing: ratio = out/in; else in/out (CProgressDialog::CompressingMode).
    pub compressing: bool,
    pub follow_up: JobFollowUp,
    handle: Option<JoinHandle<()>>,
    result: Arc<Mutex<Option<Result<JobOutput>>>>,
    /// Set when the user pressed "Background".
    pub background: bool,
    /// Message shown when nothing failed, e.g. "There are no errors" for Test.
    pub ok_message: Option<String>,
    /// CProgressDialog::WaitMode: no window for the first [`WAIT_MODE_DELAY`]; the main window
    /// is blocked meanwhile.
    pub wait_mode: bool,
    /// The dialog closes when the job ends and the caller reports errors itself (open).
    pub auto_close: bool,
}

impl Job {
    /// Spawns `f` on a worker thread.
    pub fn spawn(
        ctx: &egui::Context,
        title: &str,
        compressing: bool,
        follow_up: JobFollowUp,
        f: impl FnOnce(Arc<dyn OpUi>) -> Result<JobOutput> + Send + 'static,
    ) -> Job {
        let shared = ProgressShared::new(ctx.clone(), title);
        let result: Arc<Mutex<Option<Result<JobOutput>>>> = Arc::new(Mutex::new(None));
        let ui: Arc<dyn OpUi> = shared.clone();
        let res2 = result.clone();
        let ctx2 = ctx.clone();
        let handle = std::thread::Builder::new()
            .name("rustyzip-job".into())
            .spawn(move || {
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(ui)))
                    .unwrap_or_else(|_| Err(SzError::Other("Internal error (panic) in worker thread".into())));
                *res2.lock().unwrap_or_else(|e| e.into_inner()) = Some(r);
                ctx2.request_repaint();
            })
            .ok();
        Job { shared, compressing, follow_up, handle, result, background: false, ok_message: None, wait_mode: false, auto_close: false }
    }

    /// Cancels the operation and waits (up to `timeout`) for the worker to clean up
    /// (partial archives are deleted by the engine on abort).
    pub fn cancel_and_wait(&mut self, timeout: Duration) {
        self.shared.cancel();
        let start = Instant::now();
        while !self.is_finished() && start.elapsed() < timeout {
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.take_result();
    }

    pub fn is_finished(&self) -> bool {
        self.result.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    /// Takes the result once finished.
    pub fn take_result(&mut self) -> Option<Result<JobOutput>> {
        let r = self.result.lock().unwrap_or_else(|e| e.into_inner()).take();
        if r.is_some()
            && let Some(h) = self.handle.take()
        {
            let _ = h.join();
        }
        r
    }
}
