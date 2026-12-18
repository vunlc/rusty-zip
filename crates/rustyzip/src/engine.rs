//! Port of 7z2606-src/CPP/7zip/UI/GUI/UpdateGUI.cpp (SetOutProperties: Add dialog -> method
//! properties), UI/GUI/ExtractGUI.cpp, UI/GUI/HashGUI.cpp, UI/GUI/BenchmarkDialog.cpp (engine
//! side) and the GUI callbacks of UI/FileManager/ExtractCallback.cpp / UpdateCallback100.cpp
//! (progress, password, overwrite prompt and error messages): the glue between the RustyZip
//! file manager and the `sz-ui-common` engine.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use sz_core::{AskMode, OpResult, Result, SzError};
use sz_ui_common::bench::{BenchRes, LzmaBenchLine};
use sz_ui_common::open_archive::OpenType;
use sz_ui_common::set_properties::Property;
use sz_ui_common::ui::{ArcToDoStat, DirItemsStat, UpdateNotifyOp};
use sz_ui_common::update::UpdateArchiveCommand;
use sz_ui_common::update_action::{ACTION_SET_ADD, ACTION_SET_FRESH, ACTION_SET_SYNC, ACTION_SET_UPDATE};
use sz_ui_common::wildcard::CensorPathMode;
use sz_ui_common::{
    ArchiveLink, BenchOptions, Codecs, DirItemsUi, ExtractOptions, ExtractUi, HashUi, OpenUi, OutDirMode, OverwriteMode as EngOverwrite,
    PathMode, UpdateOptions, UpdateUi,
};

use crate::compress_logic::MemUse;
use crate::ops::{
    self, ArchiveOps, BenchProgress, BenchRequest, BenchRow, BenchUi as GuiBenchUi, CompressPathMode, CompressRequest, EncryptionMethod,
    ExtractPathMode, ExtractRequest, HashDigest, HashMethod, HashResult, OpUi, OverwriteAnswer, OverwriteFileInfo, OverwriteMode,
    UpdateMode,
};

/// The format / hasher registry (CCodecs), loaded once.
pub fn codecs() -> &'static Codecs {
    static C: OnceLock<Codecs> = OnceLock::new();
    C.get_or_init(Codecs::load)
}

/// kDefaultSfxModule (UpdateGUI.cpp): the console SFX module that is put before the archive by
/// "Create SFX archive". 7-Zip's GUI uses `7z.sfx` from its own folder; RustyZip ships the
/// console module of crates/sz-sfx as `RustyZip.app/Contents/MacOS/7zCon.sfx`.
pub const DEFAULT_SFX_MODULE: &str = "7zCon.sfx";

/// The SFX module next to the executable (GetModuleDirPrefix() + kDefaultSfxModule), or `None`
/// when it is not installed. A cargo build has it as `target/<profile>/7zCon` (cargo can't
/// name a binary `7zCon.sfx`), which is accepted too.
pub fn sfx_module() -> Option<&'static Path> {
    static M: OnceLock<Option<PathBuf>> = OnceLock::new();
    M.get_or_init(|| {
        let exe = std::env::current_exe().ok()?;
        let dir = exe.parent()?;
        [DEFAULT_SFX_MODULE, "7zCon"].iter().map(|n| dir.join(n)).find(|p| p.is_file())
    })
    .as_deref()
}

/// Index of a format by its name ("zip", "7z", ...).
pub fn format_index(name: &str) -> Option<usize> {
    codecs().formats.iter().position(|f| f.name.eq_ignore_ascii_case(name))
}

/// Extract result texts (ExtractCallback.cpp SetExtractErrorMessage, IDS_EXTRACT_MSG_*).
pub fn extract_error_message(r: OpResult, encrypted: bool) -> String {
    match r {
        OpResult::Ok => String::new(),
        OpResult::UnsupportedMethod => "Unsupported compression method".into(),
        OpResult::DataError if encrypted => "Data error in encrypted file. Wrong password?".into(),
        OpResult::DataError => "Data error".into(),
        OpResult::CrcError if encrypted => "CRC failed in encrypted file. Wrong password?".into(),
        OpResult::CrcError => "CRC failed".into(),
        OpResult::Unavailable => "Unavailable data".into(),
        OpResult::UnexpectedEnd => "Unexpected end of data".into(),
        OpResult::DataAfterEnd => "There are some data after the end of the payload data".into(),
        OpResult::IsNotArc => "Is not archive".into(),
        OpResult::HeadersError => "Headers Error".into(),
        OpResult::WrongPassword => "Wrong password".into(),
    }
}

/// Error text of an engine error as the 7-Zip GUI shows it.
pub fn error_text(e: &SzError) -> String {
    match e {
        SzError::Io(io) => sz_ui_common::error_msg::io_error_text(io),
        SzError::Other(s) => s.clone(),
        SzError::Unsupported(s) if !s.is_empty() => s.clone(),
        other => sz_ui_common::error_msg::sz_error_text(other),
    }
}

// ----------------------------------------------------------------------------------------
// Progress / prompt bridge
// ----------------------------------------------------------------------------------------

/// Implements every engine callback trait on top of the GUI's [`OpUi`] (progress dialog).
pub struct Bridge {
    ui: Arc<dyn OpUi>,
    /// Password known for reading (typed in the Extract dialog, or asked once).
    password: Mutex<Option<String>>,
    /// Password used to encrypt new data (Add dialog).
    enc_password: Option<String>,
    password_asked: AtomicBool,
    files_done: AtomicU64,
    files_total: AtomicU64,
    num_errors: AtomicU64,
    /// Path prefix shown before item names in error messages (archive name for extraction).
    cur_archive: Mutex<String>,
    /// Folder items announced by prepare_operation (not counted as files).
    dir_items: Mutex<std::collections::HashSet<String>>,
    /// CExtractCallbackImp::MultiArcMode: several archives are extracted / tested, so the
    /// open progress of each one is not shown (the bar shows the packed size of all archives).
    multi_arc_mode: bool,
    /// CExtractCallbackImp::_totalFiles_Defined / _totalBytes_Defined (Open_SetTotal).
    total_files_defined: AtomicBool,
    total_bytes_defined: AtomicBool,
}

impl Bridge {
    pub fn new(ui: Arc<dyn OpUi>) -> Bridge {
        Bridge {
            ui,
            password: Mutex::new(None),
            enc_password: None,
            password_asked: AtomicBool::new(false),
            files_done: AtomicU64::new(0),
            files_total: AtomicU64::new(u64::MAX),
            num_errors: AtomicU64::new(0),
            cur_archive: Mutex::new(String::new()),
            dir_items: Mutex::new(std::collections::HashSet::new()),
            multi_arc_mode: false,
            total_files_defined: AtomicBool::new(false),
            total_bytes_defined: AtomicBool::new(false),
        }
    }

    /// ExtractGUI / CompressCall2: `ecs->MultiArcMode = (arcPathsSorted.Size() > 1)`.
    pub fn with_multi_arc_mode(mut self, num_archives: usize) -> Bridge {
        self.multi_arc_mode = num_archives > 1;
        self
    }

    pub fn with_password(self, p: Option<String>) -> Bridge {
        *self.password.lock().unwrap_or_else(|e| e.into_inner()) = p.filter(|s| !s.is_empty());
        self
    }

    pub fn with_enc_password(mut self, p: Option<String>) -> Bridge {
        self.enc_password = p.filter(|s| !s.is_empty());
        self
    }

    pub fn num_errors(&self) -> u64 {
        self.num_errors.load(Ordering::SeqCst)
    }

    pub fn known_password(&self) -> Option<String> {
        self.password.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn brk(&self) -> Result<()> {
        self.ui.wait_if_paused()
    }

    fn error(&self, msg: String) {
        self.num_errors.fetch_add(1, Ordering::SeqCst);
        self.ui.add_error_message(msg);
    }

    fn file_done(&self) {
        let n = self.files_done.fetch_add(1, Ordering::SeqCst) + 1;
        self.ui.set_files(n, self.files_total.load(Ordering::SeqCst));
    }

    fn ask_password(&self) -> Result<String> {
        let mut g = self.password.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = &*g {
            return Ok(p.clone());
        }
        self.password_asked.store(true, Ordering::SeqCst);
        match self.ui.ask_password() {
            Some(p) => {
                *g = Some(p.clone());
                Ok(p)
            }
            None => Err(SzError::Aborted),
        }
    }

    fn item_msg(&self, msg: &str, path: &str) -> String {
        if path.is_empty() {
            return msg.to_string();
        }
        format!("{msg} : {path}")
    }

    /// Maps a fatal operation error to the result returned to the GUI: errors that were already
    /// listed in the progress dialog are not repeated.
    pub fn finish<T>(&self, r: Result<T>) -> Result<T> {
        match r {
            Err(SzError::Aborted) => Err(SzError::Aborted),
            Err(e) => {
                if self.ui.is_cancelled() {
                    return Err(SzError::Aborted);
                }
                if self.num_errors() == 0 {
                    self.error(error_text(&e));
                }
                Err(SzError::Other(String::new()))
            }
            ok => ok,
        }
    }
}

/// CExtractCallbackImp::Open_* (FileManager/ExtractCallback.cpp): the open progress of the
/// archive being extracted or tested, shown in the Extracting / Testing progress dialog.
impl OpenUi for Bridge {
    fn open_check_break(&self) -> Result<()> {
        self.brk()
    }
    /// Open_SetTotal: remembers which totals are defined; the bytes total becomes the range
    /// of the progress bar (Set_NumBytesTotal). The files total is not set (commented out in
    /// 7-Zip), so the "Files" field counts up without a total.
    fn open_set_total(&self, files: Option<u64>, bytes: Option<u64>) -> Result<()> {
        if !self.multi_arc_mode {
            self.total_files_defined.store(files.is_some(), Ordering::SeqCst);
            self.total_bytes_defined.store(bytes.is_some(), Ordering::SeqCst);
            if let Some(b) = bytes {
                self.ui.set_total(b);
            }
        }
        Ok(())
    }
    /// Open_SetCompleted: the number of items read so far (Set_NumFilesCur) and the bytes
    /// read so far. 7-Zip's `if (bytes) {}` branch is empty; RustyZip moves the bar with
    /// the bytes like the Opening dialog (COpenArchiveCallback::Open_SetCompleted) does.
    fn open_set_completed(&self, files: Option<u64>, bytes: Option<u64>) -> Result<()> {
        if !self.multi_arc_mode {
            if let Some(f) = files {
                self.ui.set_files(f, u64::MAX);
            }
            if let Some(b) = bytes
                && self.total_bytes_defined.load(Ordering::SeqCst)
            {
                self.ui.set_completed(b);
            }
        }
        self.brk()
    }
    /// Open_Finished: CheckStop.
    fn open_finished(&self) -> Result<()> {
        self.brk()
    }
    fn open_password(&self) -> Result<String> {
        self.ask_password()
    }
}

impl ExtractUi for Bridge {
    fn set_total(&self, total: u64) -> Result<()> {
        self.ui.set_total(total);
        Ok(())
    }
    fn set_completed(&self, completed: u64) -> Result<()> {
        self.ui.set_completed(completed);
        self.brk()
    }
    fn set_ratio_info(&self, in_size: u64, out_size: u64) -> Result<()> {
        self.ui.set_ratio_info(in_size, out_size);
        Ok(())
    }
    fn check_break(&self) -> Result<()> {
        self.brk()
    }
    fn before_open(&self, arc_path: &str, _test_mode: bool) -> Result<()> {
        *self.cur_archive.lock().unwrap_or_else(|e| e.into_inner()) = arc_path.to_string();
        self.ui.set_current_file(arc_path);
        self.ui.set_status("Opening...");
        Ok(())
    }
    fn open_result(&self, arc_path: &str, link: &ArchiveLink, result: std::result::Result<(), &SzError>) -> Result<()> {
        self.ui.set_status("");
        if let Err(e) = result {
            if matches!(e, SzError::Aborted) {
                return Ok(());
            }
            let msg = if link.password_was_asked || matches!(e, SzError::WrongPassword) {
                format!("Cannot open encrypted archive '{arc_path}'. Wrong password?")
            } else if matches!(e, SzError::NotArchive) {
                match link.non_open_error_info.error_format_index {
                    Some(fi) => format!("Cannot open the file as [{}] archive : {arc_path}", codecs().format_name(Some(fi))),
                    None => format!("Cannot open the file as archive : {arc_path}"),
                }
            } else {
                format!("{} : {arc_path}", error_text(e))
            };
            self.error(msg);
        } else if let Some(top) = link.arcs.last() {
            let ei = &top.error_info;
            if !ei.error_message.is_empty() {
                self.error(format!("{} : {arc_path}", ei.error_message));
            }
            for s in sz_ui_common::open_archive::error_flags_strings(ei.get_error_flags()) {
                self.error(format!("{s} : {arc_path}"));
            }
        }
        Ok(())
    }
    fn there_are_no_files(&self) -> Result<()> {
        self.ui.set_final_message("There are no files to extract".into());
        Ok(())
    }
    fn ask_overwrite(
        &self,
        existing: &sz_ui_common::OverwriteFileInfo,
        new: &sz_ui_common::OverwriteFileInfo,
    ) -> Result<sz_ui_common::OverwriteAnswer> {
        let a = OverwriteFileInfo { path: existing.path.clone(), size: existing.size, mtime: existing.mtime, is_fs_file: true };
        let b = OverwriteFileInfo { path: new.path.clone(), size: new.size, mtime: new.mtime, is_fs_file: false };
        Ok(match self.ui.ask_overwrite(&a, &b) {
            OverwriteAnswer::Yes => sz_ui_common::OverwriteAnswer::Yes,
            OverwriteAnswer::YesToAll => sz_ui_common::OverwriteAnswer::YesToAll,
            OverwriteAnswer::No => sz_ui_common::OverwriteAnswer::No,
            OverwriteAnswer::NoToAll => sz_ui_common::OverwriteAnswer::NoToAll,
            OverwriteAnswer::AutoRename => sz_ui_common::OverwriteAnswer::AutoRename,
            OverwriteAnswer::Cancel => return Err(SzError::Aborted),
        })
    }
    fn prepare_operation(&self, item_path: &str, is_dir: bool, _mode: AskMode, _position: Option<u64>) -> Result<()> {
        if is_dir {
            self.dir_items.lock().unwrap_or_else(|e| e.into_inner()).insert(item_path.to_string());
        }
        self.ui.set_current_file(item_path);
        Ok(())
    }
    fn message_error(&self, message: &str) -> Result<()> {
        self.error(message.to_string());
        Ok(())
    }
    fn set_operation_result(&self, item_path: &str, result: OpResult, encrypted: bool) -> Result<()> {
        if result != OpResult::Ok {
            self.error(self.item_msg(&extract_error_message(result, encrypted), item_path));
        }
        if !self.dir_items.lock().unwrap_or_else(|e| e.into_inner()).contains(item_path) {
            self.file_done();
        }
        self.brk()
    }
    fn password(&self) -> Result<String> {
        self.ask_password()
    }
}

impl DirItemsUi for Bridge {
    fn scan_error(&self, path: &str, error: &std::io::Error) -> Result<()> {
        self.error(format!("{} : {path}", sz_ui_common::error_msg::io_error_text(error)));
        Ok(())
    }
    fn scan_progress(&self, stat: &DirItemsStat, path: &str, _is_dir: bool) -> Result<()> {
        self.ui.set_files(stat.num_files, u64::MAX);
        self.ui.set_current_file(path);
        self.brk()
    }
}

impl UpdateUi for Bridge {
    fn set_total(&self, total: u64) -> Result<()> {
        self.ui.set_total(total);
        Ok(())
    }
    fn set_completed(&self, completed: u64) -> Result<()> {
        self.ui.set_completed(completed);
        self.brk()
    }
    fn set_ratio_info(&self, in_size: u64, out_size: u64) -> Result<()> {
        // ICompressProgressInfo::SetRatioInfo of the update (CUpdateCallbackGUI2):
        // "Processed" / "Compressed size" / ratio.
        self.ui.set_ratio_info(in_size, out_size);
        Ok(())
    }
    fn check_break(&self) -> Result<()> {
        self.brk()
    }
    fn set_num_items(&self, stat: &ArcToDoStat) -> Result<()> {
        let n = stat.new_data.num_files + stat.new_data.num_dirs;
        self.files_total.store(n, Ordering::SeqCst);
        self.files_done.store(0, Ordering::SeqCst);
        self.ui.set_files(0, n);
        Ok(())
    }
    fn start_scanning(&self) -> Result<()> {
        self.ui.set_status("Scanning...");
        Ok(())
    }
    fn finish_scanning(&self, _stat: &DirItemsStat) -> Result<()> {
        self.ui.set_status("");
        Ok(())
    }
    fn start_open_archive(&self, name: &str) -> Result<()> {
        self.ui.set_current_file(name);
        self.ui.set_status("Opening...");
        Ok(())
    }
    fn open_result(&self, arc_path: &str, link: &ArchiveLink, result: std::result::Result<(), &SzError>) -> Result<()> {
        self.ui.set_status("");
        if let Err(e) = result
            && !matches!(e, SzError::Aborted)
        {
            let msg = if link.password_was_asked {
                format!("Cannot open encrypted archive '{arc_path}'. Wrong password?")
            } else {
                format!("{} : {arc_path}", link.open_error_text())
            };
            self.error(msg);
        }
        Ok(())
    }
    fn start_archive(&self, _name: &str, updating: bool) -> Result<()> {
        self.ui.set_status(if updating { "Updating archive..." } else { "" });
        Ok(())
    }
    fn get_stream(&self, name: &str, _is_dir: bool, _is_anti: bool, _mode: UpdateNotifyOp) -> Result<()> {
        self.ui.set_current_file(name);
        self.brk()
    }
    fn open_file_error(&self, path: &str, error: &std::io::Error) -> Result<()> {
        self.error(format!("WARNING: {} : {path}", sz_ui_common::error_msg::io_error_text(error)));
        Ok(())
    }
    fn reading_file_error(&self, path: &str, error: &std::io::Error) -> Result<()> {
        self.error(format!("{} : {path}", sz_ui_common::error_msg::io_error_text(error)));
        Ok(())
    }
    fn set_operation_result(&self, _result: OpResult) -> Result<()> {
        self.file_done();
        Ok(())
    }
    fn report_extract_result(&self, result: OpResult, encrypted: bool, name: &str) -> Result<()> {
        if result != OpResult::Ok {
            self.error(self.item_msg(&extract_error_message(result, encrypted), name));
        }
        Ok(())
    }
    fn password_for_encryption(&self) -> Result<Option<String>> {
        Ok(self.enc_password.clone())
    }
    fn password(&self) -> Result<String> {
        self.ask_password()
    }
    fn deleting_after_archiving(&self, path: &str, _is_dir: bool) -> Result<()> {
        self.ui.set_status("Deleting files after compression...");
        self.ui.set_current_file(path);
        Ok(())
    }
    fn move_arc_start(&self, _src_temp: &str, dest: &str, size: u64, _update_mode: i32) -> Result<()> {
        self.ui.set_status("Moving...");
        self.ui.set_current_file(dest);
        self.ui.set_total(size);
        Ok(())
    }
    fn move_arc_progress(&self, _total: u64, current: u64) -> Result<()> {
        self.ui.set_completed(current);
        Ok(())
    }
}

impl HashUi for Bridge {
    fn start_scanning(&self) -> Result<()> {
        self.ui.set_status("Scanning...");
        Ok(())
    }
    fn finish_scanning(&self, _stat: &DirItemsStat) -> Result<()> {
        self.ui.set_status("");
        Ok(())
    }
    fn set_num_files(&self, num: u64) -> Result<()> {
        self.files_total.store(num, Ordering::SeqCst);
        self.ui.set_files(0, num);
        Ok(())
    }
    fn set_total(&self, size: u64) -> Result<()> {
        self.ui.set_total(size);
        Ok(())
    }
    fn set_completed(&self, completed: u64) -> Result<()> {
        self.ui.set_completed(completed);
        self.brk()
    }
    fn check_break(&self) -> Result<()> {
        self.brk()
    }
    fn get_stream(&self, name: &str, _is_folder: bool) -> Result<()> {
        self.ui.set_current_file(name);
        self.brk()
    }
    fn open_file_error(&self, path: &str, error: &std::io::Error) -> Result<()> {
        self.error(format!("{} : {path}", sz_ui_common::error_msg::io_error_text(error)));
        Ok(())
    }
    fn set_operation_result(&self, _file_size: u64, _hb: &sz_ui_common::HashBundle, _show_hash: bool) -> Result<()> {
        self.file_done();
        Ok(())
    }
}

// ----------------------------------------------------------------------------------------
// Add dialog -> UpdateOptions (UpdateGUI.cpp SetOutProperties)
// ----------------------------------------------------------------------------------------

fn is_order_method(method: Option<&str>) -> bool {
    method.is_some_and(|m| m.eq_ignore_ascii_case("PPMd"))
}

/// Builds the `-m` property list for a compress request (SetOutProperties + "Parameters").
pub fn method_props(req: &CompressRequest) -> Vec<Property> {
    let mut props = Vec::new();
    let is7z = req.format.eq_ignore_ascii_case("7z");
    let add = |props: &mut Vec<Property>, name: &str, value: String| props.push(Property { name: name.to_string(), value });
    add(&mut props, "x", req.level.to_string());
    let pre = if is7z { "0" } else { "" };
    if let Some(m) = &req.method {
        add(&mut props, if is7z { "0" } else { "m" }, m.clone());
    }
    let order_mode = is_order_method(req.method.as_deref());
    if let Some(d) = req.dict_size {
        add(&mut props, &format!("{pre}{}", if order_mode { "mem" } else { "d" }), format!("{d}b"));
    }
    if let Some(o) = req.word_size {
        add(&mut props, &format!("{pre}{}", if order_mode { "o" } else { "fb" }), o.to_string());
    }
    if !req.password.is_empty() {
        match (req.format.to_ascii_lowercase().as_str(), req.encryption) {
            ("zip", EncryptionMethod::Aes256) => add(&mut props, "em", "AES256".into()),
            ("zip", EncryptionMethod::ZipCrypto) => add(&mut props, "em", "ZipCrypto".into()),
            _ => {}
        }
    }
    if is7z {
        add(&mut props, "he", if req.encrypt_names { "on" } else { "off" }.into());
    }
    if let Some(s) = req.solid_block_log {
        let v = match s {
            0 => "off".to_string(),
            s if s >= 64 => "on".to_string(),
            s => format!("{}b", 1u64 << s),
        };
        add(&mut props, "s", v);
    }
    if let Some(t) = req.threads {
        add(&mut props, "mt", t.to_string());
    }
    if let Some(mu) = &req.mem_use {
        let m = MemUse::parse(mu);
        if m.is_defined {
            add(&mut props, "memuse", if m.is_percent { format!("{}%", m.val) } else { format!("{}b", m.val) });
        }
    }
    let bp = |b: Option<bool>| b.map(|v| if v { "on".to_string() } else { "off".to_string() });
    if let Some(v) = bp(req.nt.store_mtime) {
        add(&mut props, "tm", v);
    }
    if let Some(v) = bp(req.nt.store_ctime) {
        add(&mut props, "tc", v);
    }
    if let Some(v) = bp(req.nt.store_atime) {
        add(&mut props, "ta", v);
    }
    if let Some(p) = req.nt.time_prec {
        add(&mut props, "tp", p.to_string());
    }
    for s in req.parameters.split_whitespace() {
        let s = s.strip_prefix("-m").or_else(|| s.strip_prefix("-M")).unwrap_or(s);
        props.push(Property::parse(s));
    }
    props
}

/// Converts the Add dialog request to the engine's update options.
pub fn update_options(req: &CompressRequest) -> Result<UpdateOptions> {
    let fi = format_index(&req.format).ok_or_else(|| SzError::Unsupported(format!("Unsupported archive type: {}", req.format)))?;
    let mut uo = UpdateOptions::default();
    let action_set = match req.update_mode {
        UpdateMode::Add => ACTION_SET_ADD,
        UpdateMode::Update => ACTION_SET_UPDATE,
        UpdateMode::Fresh => ACTION_SET_FRESH,
        UpdateMode::Sync => ACTION_SET_SYNC,
    };
    uo.commands = vec![UpdateArchiveCommand { user_archive_path: String::new(), archive_path: Default::default(), action_set }];
    uo.method_type = Some(OpenType { format_index: Some(fi), ..Default::default() });
    uo.method_props = method_props(req);
    uo.path_mode = match req.path_mode {
        CompressPathMode::Relative => CensorPathMode::RelatPath,
        CompressPathMode::Full => CensorPathMode::FullPath,
        CompressPathMode::Absolute => CensorPathMode::AbsPath,
    };
    uo.volumes_sizes = req.volumes.clone();
    uo.delete_after_compressing = req.delete_after;
    uo.sym_links = req.nt.store_symlinks;
    uo.hard_links = req.nt.store_hardlinks;
    uo.set_arc_mtime = req.nt.set_arc_mtime.unwrap_or(false);
    // UpdateGUI.cpp: options.SfxMode = di.SFXMode; an empty SfxModule becomes
    // GetModuleDirPrefix() + kDefaultSfxModule. ArchivePath.BaseExtension = kSFXExtension is
    // done by SetArcPath (no extension on macOS).
    uo.sfx_mode = req.create_sfx;
    if uo.sfx_mode {
        let m = sfx_module().ok_or_else(|| SzError::Other(format!("cannot find specified SFX module\n{DEFAULT_SFX_MODULE}")))?;
        uo.sfx_module = m.to_string_lossy().into_owned();
    }
    if !req.password.is_empty() {
        uo.password = Some(req.password.clone());
    }
    Ok(uo)
}

/// macOS: an SFX archive is a program, so it gets the execute bits (rwx for whoever can read
/// it, within the umask). Windows needs no such step, so UpdateGUI.cpp has none.
fn make_executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(md) = std::fs::metadata(path) {
        let allowed = sz_ui_common::extract_callback::umask_mask(); // ~umask & 0777
        let mode = md.permissions().mode();
        let x = (mode & 0o444) >> 2;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode | (x & allowed)));
    }
}

/// Converts the Extract dialog modes.
pub fn eng_path_mode(m: ExtractPathMode) -> PathMode {
    match m {
        ExtractPathMode::Full => PathMode::FullPaths,
        ExtractPathMode::No => PathMode::NoPaths,
        ExtractPathMode::Absolute => PathMode::AbsPaths,
    }
}

pub fn eng_overwrite(m: OverwriteMode) -> EngOverwrite {
    match m {
        OverwriteMode::Ask => EngOverwrite::Ask,
        OverwriteMode::Overwrite => EngOverwrite::Overwrite,
        OverwriteMode::Skip => EngOverwrite::Skip,
        OverwriteMode::RenameNew => EngOverwrite::Rename,
        OverwriteMode::RenameExisting => EngOverwrite::RenameExisting,
    }
}

fn hash_method_names(m: HashMethod) -> Vec<String> {
    let n = match m {
        HashMethod::Crc32 => "CRC32",
        HashMethod::Crc64 => "CRC64",
        HashMethod::Xxh64 => "XXH64",
        HashMethod::Md5 => "MD5",
        HashMethod::Sha1 => "SHA1",
        HashMethod::Sha256 => "SHA256",
        HashMethod::Sha384 => "SHA384",
        HashMethod::Sha512 => "SHA512",
        HashMethod::Sha3_256 => "SHA3-256",
        HashMethod::Blake2sp => "BLAKE2sp",
        HashMethod::All => "*",
    };
    vec![n.to_string()]
}

// ----------------------------------------------------------------------------------------
// The engine
// ----------------------------------------------------------------------------------------

/// [`ArchiveOps`] implemented with `sz-ui-common`.
pub struct Engine;

impl ArchiveOps for Engine {
    fn update_formats(&self) -> Vec<String> {
        let mut v: Vec<String> = ["7z", "bzip2", "gzip", "tar", "wim", "xz", "zip"]
            .iter()
            .filter(|n| format_index(n).is_some_and(|i| codecs().formats[i].can_update))
            .map(|s| s.to_string())
            .collect();
        if v.is_empty() {
            v.push("zip".into());
        }
        v
    }

    fn compress(&self, req: CompressRequest, ui: Arc<dyn OpUi>) -> Result<()> {
        ui.set_title(&format!("Compressing {}", file_name(&req.archive_path)));
        let uo = update_options(&req)?;
        let bridge = Bridge::new(ui.clone()).with_password(Some(req.password.clone())).with_enc_password(Some(req.password.clone()));
        if let Some(dir) = req.archive_path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let arc = req.archive_path.to_string_lossy().into_owned();
        let r = sz_ui_common::update(codecs(), &arc, &req.sources, &uo, &bridge);
        if r.is_ok() && req.create_sfx {
            make_executable(&req.archive_path);
        }
        bridge.finish(r).map(|_| ())
    }

    fn extract(&self, req: ExtractRequest, ui: Arc<dyn OpUi>) -> Result<()> {
        if let Some(a) = req.archives.first() {
            ui.set_title(format!("Extracting {}", if req.archives.len() == 1 { file_name(a) } else { String::new() }).trim());
        }
        let bridge = Bridge::new(ui.clone()).with_password(req.password.clone()).with_multi_arc_mode(req.archives.len());
        let mut out = req.output_dir.to_string_lossy().into_owned();
        if !out.ends_with('/') {
            out.push('/');
        }
        let mut eo = ExtractOptions {
            elim_dup: req.elim_dup,
            path_mode: eng_path_mode(req.path_mode),
            overwrite_mode: eng_overwrite(req.overwrite),
            out_dir_mode: OutDirMode::ReplaceAsterisk,
            output_dir: out,
            test_mode: req.test_mode,
            password: req.password.clone().filter(|s| !s.is_empty()),
            ..Default::default()
        };
        eo.nt.keep_broken = req.keep_broken || eo.nt.keep_broken;
        let r = match &req.indices {
            Some(ind) if req.archives.len() == 1 => {
                let opts = sz_ui_common::OpenOptions::new(codecs().clone());
                match sz_ui_common::open_archive(&req.archives[0], &opts, &bridge) {
                    Ok(mut link) => sz_ui_common::extract_items(&mut link, ind, &eo, &bridge).map(|_| ()),
                    Err(e) => Err(e),
                }
            }
            _ => sz_ui_common::extract(codecs(), &eo, &req.archives, &bridge).map(|_| ()),
        };
        bridge.finish(r)
    }

    fn test(&self, archives: Vec<PathBuf>, ui: Arc<dyn OpUi>) -> Result<()> {
        if archives.len() == 1 {
            ui.set_title(&format!("Testing {}", file_name(&archives[0])));
        }
        let bridge = Bridge::new(ui.clone()).with_multi_arc_mode(archives.len());
        let r = sz_ui_common::test(codecs(), &archives, None, &bridge).map(|_| ());
        bridge.finish(r)
    }

    fn hash(&self, paths: Vec<PathBuf>, method: HashMethod, ui: Arc<dyn OpUi>) -> Result<HashResult> {
        let bridge = Bridge::new(ui.clone());
        let r = sz_ui_common::hash_files(codecs(), &paths, &hash_method_names(method), &bridge);
        let hb = bridge.finish(r)?;
        use sz_ui_common::hash_calc::{INDEX_DATA_SUM, INDEX_NAMES_SUM};
        let single = hb.num_files + hb.num_dirs == 1 && hb.num_dirs == 0;
        Ok(HashResult {
            num_files: hb.num_files,
            num_dirs: hb.num_dirs,
            total_size: hb.files_size,
            first_file_name: if single && !hb.first_file_name.is_empty() { Some(hb.first_file_name.clone()) } else { None },
            digests: hb
                .hashers
                .iter()
                .map(|h| HashDigest {
                    method: h.name.clone(),
                    data: h.digest_string(INDEX_DATA_SUM),
                    data_and_names: h.digest_string(INDEX_NAMES_SUM),
                })
                .collect(),
            num_errors: hb.num_errors + bridge.num_errors(),
        })
    }

    fn benchmark(&self, req: BenchRequest, ui: Arc<dyn GuiBenchUi>) -> Result<()> {
        // CThreadBenchmark::Process: one dictionary (the selected one) per pass,
        // NumPasses_Limit passes.
        let adapter = BenchAdapter { ui: ui.clone(), st: Mutex::new(BenchState::default()) };
        let opts = BenchOptions {
            num_threads: req.threads.max(1),
            dict_size: Some(req.dict_size),
            num_iterations: if req.passes == 0 { u32::MAX } else { req.passes },
            single_dict: true,
            ..Default::default()
        };
        sz_ui_common::lzma_benchmark(&opts, &adapter).map(|_| ())
    }
}

fn file_name(p: &Path) -> String {
    p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
}

// ----------------------------------------------------------------------------------------
// Benchmark (BenchmarkDialog.cpp: "Current" = last measured pass, "Resulting" = average)
// ----------------------------------------------------------------------------------------

#[derive(Default)]
struct BenchState {
    enc_sum: BenchRes,
    dec_sum: BenchRes,
    pass_enc: BenchRes,
    pass_dec: BenchRes,
    progress: BenchProgress,
    unpack_size: u64,
    pack_size: u64,
}

struct BenchAdapter {
    ui: Arc<dyn GuiBenchUi>,
    st: Mutex<BenchState>,
}

fn row_of(r: &BenchRes, size: u64) -> BenchRow {
    BenchRow { size, speed: r.speed, usage: r.usage_percent(), rpu: r.rpu_mips(), rating: r.rating_mips() }
}

impl BenchAdapter {
    /// A pass finished (sd.NumPasses_Finished++): "Passes: N /" and the per-pass log line.
    fn end_pass(&self, pass: u32) {
        let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
        let e = st.pass_enc.average();
        let d = st.pass_dec.average();
        let mut tot = e;
        tot.add(&d);
        let tot = BenchRes { speed: 0, usage: tot.usage / 2, rpu: tot.rpu / 2, rating: tot.rating / 2, num_iterations: 1 };
        let line = format!("{pass}: {:>6} {:>6} {:>6} MIPS", e.rating_mips(), d.rating_mips(), tot.rating_mips());
        st.progress.passes_done = pass;
        st.progress.log.push(line);
        st.pass_enc = BenchRes::default();
        st.pass_dec = BenchRes::default();
        let p = st.progress.clone();
        drop(st);
        self.ui.update(p);
    }

    fn publish(&self, st: &mut BenchState) {
        let e = st.enc_sum.average();
        let d = st.dec_sum.average();
        if st.enc_sum.num_iterations > 0 {
            st.progress.comp_result = Some(row_of(&e, st.unpack_size));
        }
        if st.dec_sum.num_iterations > 0 {
            st.progress.decomp_result = Some(row_of(&d, st.unpack_size));
            st.progress.total_usage = (e.usage_percent() + d.usage_percent()) / 2;
            st.progress.total_rpu = (e.rpu_mips() + d.rpu_mips()) / 2;
            st.progress.total_rating = (e.rating_mips() + d.rating_mips()) / 2;
        }
        self.ui.update(st.progress.clone());
    }
}

impl sz_ui_common::BenchUi for BenchAdapter {
    fn check_break(&self) -> Result<()> {
        if self.ui.is_cancelled() { Err(SzError::Aborted) } else { Ok(()) }
    }
    fn cpu_freq(&self, mhz: u64) -> Result<()> {
        let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
        if st.progress.log.is_empty() || !st.progress.log[0].starts_with("CPU Freq") {
            st.progress.log.insert(0, String::new());
        }
        st.progress.log[0] = format!("CPU Freq (MHz): {mhz}");
        drop(st);
        self.check_break()
    }
    fn lzma_encode_done(&self, _dict_log: u32, res: &BenchRes) -> Result<()> {
        let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
        let size = st.unpack_size;
        st.progress.comp_current = Some(row_of(res, size));
        let p = st.progress.clone();
        drop(st);
        self.ui.update(p);
        self.check_break()
    }
    fn lzma_line(&self, l: &LzmaBenchLine) -> Result<()> {
        let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
        st.unpack_size = l.unpack_size;
        st.pack_size = l.pack_size;
        st.enc_sum.add(&l.enc);
        st.dec_sum.add(&l.dec);
        st.pass_enc.add(&l.enc);
        st.pass_dec.add(&l.dec);
        st.progress.comp_current = Some(row_of(&l.enc, l.unpack_size));
        st.progress.decomp_current = Some(row_of(&l.dec, l.unpack_size));
        self.publish(&mut st);
        drop(st);
        self.check_break()
    }
    fn lzma_pass_done(&self, summary: &sz_ui_common::LzmaBenchSummary) -> Result<()> {
        self.end_pass(summary.num_passes);
        self.check_break()
    }
}

// ----------------------------------------------------------------------------------------
// Temp folders for nested archives (PanelItemOpen.cpp CTempFileInfo)
// ----------------------------------------------------------------------------------------

static TEMP_DIRS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// Creates a new temp folder "RustyZip-<pid>-n<k>" that is removed on exit.
pub fn new_temp_dir() -> Result<PathBuf> {
    let mut g = TEMP_DIRS.lock().unwrap_or_else(|e| e.into_inner());
    let d = std::env::temp_dir().join(format!("RustyZip-{}-n{}", std::process::id(), g.len() + 1));
    std::fs::create_dir_all(&d)?;
    g.push(d.clone());
    Ok(d)
}

/// Removes the temp folders created for nested archives.
pub fn cleanup_temp_dirs() {
    let g = TEMP_DIRS.lock().unwrap_or_else(|e| e.into_inner());
    for d in g.iter() {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// Registers the engine and the archive opener.
pub fn install() {
    ops::set_archive_ops(Arc::new(Engine));
    crate::folder::set_archive_opener(Arc::new(crate::arc_folder::Opener));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn props_7z_like_7zip() {
        let req = CompressRequest {
            format: "7z".into(),
            level: 9,
            method: Some("LZMA2".into()),
            dict_size: Some(64 << 20),
            word_size: Some(64),
            solid_block_log: Some(64),
            threads: Some(8),
            ..Default::default()
        };
        let p: Vec<String> = method_props(&req).iter().map(|p| format!("{}={}", p.name, p.value)).collect();
        assert_eq!(p, vec!["x=9", "0=LZMA2", "0d=67108864b", "0fb=64", "he=off", "s=on", "mt=8"]);
    }

    #[test]
    fn props_zip_aes() {
        let req = CompressRequest {
            format: "zip".into(),
            level: 5,
            method: Some("Deflate".into()),
            password: "x".into(),
            encryption: EncryptionMethod::Aes256,
            parameters: "-mfb=128".into(),
            ..Default::default()
        };
        let p: Vec<String> = method_props(&req).iter().map(|p| format!("{}={}", p.name, p.value)).collect();
        assert_eq!(p, vec!["x=5", "m=Deflate", "em=AES256", "fb=128"]);
    }

    /// target/<profile>/7zCon of this cargo build (the test runs from target/<profile>/deps).
    fn built_sfx_module() -> Option<PathBuf> {
        let exe = std::env::current_exe().ok()?;
        exe.ancestors().skip(1).take(6).map(|d| d.join("7zCon")).find(|p| p.is_file())
    }

    /// UpdateGUI with "Create SFX archive": the module is put before a 7z archive, the name
    /// has no extension, and the result extracts itself.
    #[test]
    fn create_sfx_archive_runs() {
        let Some(module) = built_sfx_module() else {
            eprintln!("7zCon module not built (cargo build -p sz-sfx); skipping");
            return;
        };
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("data");
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::write(src.join("a.txt"), b"hello sfx\n".repeat(1000)).unwrap();
        std::fs::write(src.join("sub/b.bin"), (0..50_000u32).map(|i| (i * 7 % 251) as u8).collect::<Vec<_>>()).unwrap();
        let req = CompressRequest {
            sources: vec![src.clone()],
            base_dir: d.path().to_path_buf(),
            // not "data": without an extension the default SFX name equals the folder name
            // ("There is a folder with the name of archive")
            archive_path: d.path().join("setup"),
            format: "7z".into(),
            level: 5,
            method: Some("LZMA2".into()),
            ..Default::default()
        };
        let mut uo = update_options(&req).unwrap();
        uo.sfx_mode = true;
        uo.sfx_module = module.to_string_lossy().into_owned();
        let arc = req.archive_path.to_string_lossy().into_owned();
        sz_ui_common::update(codecs(), &arc, &req.sources, &uo, &sz_ui_common::SilentUi).unwrap();
        make_executable(&req.archive_path);
        let out = d.path().join("out");
        let o = std::process::Command::new(&req.archive_path).arg(format!("-o{}", out.display())).arg("-y").output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stdout));
        assert_eq!(std::fs::read(out.join("data/a.txt")).unwrap(), std::fs::read(src.join("a.txt")).unwrap());
        assert_eq!(std::fs::read(out.join("data/sub/b.bin")).unwrap(), std::fs::read(src.join("sub/b.bin")).unwrap());
        // the stub is followed by the archive
        let m = std::fs::read(&module).unwrap();
        assert_eq!(&std::fs::read(&req.archive_path).unwrap()[..m.len()], &m[..]);
    }

    /// Records the progress calls of an operation.
    #[derive(Default)]
    struct RecUi {
        calls: Mutex<Vec<String>>,
    }
    impl RecUi {
        fn push(&self, s: String) {
            self.calls.lock().unwrap().push(s);
        }
    }
    impl OpUi for RecUi {
        fn set_title(&self, _: &str) {}
        fn set_total(&self, t: u64) {
            self.push(format!("total {t}"));
        }
        fn set_completed(&self, c: u64) {
            self.push(format!("completed {c}"));
        }
        fn set_files(&self, d: u64, t: u64) {
            self.push(format!("files {d}/{t}"));
        }
        fn set_ratio_info(&self, _: u64, _: u64) {}
        fn set_current_file(&self, _: &str) {}
        fn set_status(&self, s: &str) {
            self.push(format!("status {s}"));
        }
        fn ask_password(&self) -> Option<String> {
            None
        }
        fn ask_overwrite(&self, _: &OverwriteFileInfo, _: &OverwriteFileInfo) -> OverwriteAnswer {
            OverwriteAnswer::Yes
        }
        fn add_error_message(&self, msg: String) {
            self.push(format!("error {msg}"));
        }
        fn is_cancelled(&self) -> bool {
            false
        }
        fn wait_if_paused(&self) -> Result<()> {
            Ok(())
        }
        fn set_final_message(&self, _: String) {}
    }

    /// CExtractCallbackImp::Open_SetTotal / Open_SetCompleted: while a zip archive is opened
    /// for Test, the dialog gets the archive size as the bytes total and the item count read so
    /// far (the zip handler reports every 4096 central directory items); with several archives
    /// (MultiArcMode) the open progress is not shown.
    #[test]
    fn test_shows_open_progress() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("src");
        std::fs::create_dir_all(&src).unwrap();
        for i in 0..9000 {
            std::fs::write(src.join(format!("f{i:04}.txt")), format!("{i}")).unwrap();
        }
        let arc = d.path().join("many.zip");
        let req = CompressRequest {
            sources: vec![src.clone()],
            base_dir: d.path().to_path_buf(),
            archive_path: arc.clone(),
            format: "zip".into(),
            level: 0,
            ..Default::default()
        };
        Engine.compress(req, Arc::new(RecUi::default())).unwrap();
        let size = std::fs::metadata(&arc).unwrap().len();

        let ui = Arc::new(RecUi::default());
        Engine.test(vec![arc.clone()], ui.clone()).unwrap();
        let calls = ui.calls.lock().unwrap().clone();
        let opening = calls.iter().position(|c| c == "status Opening...").unwrap();
        let opened = calls.iter().position(|c| c == "status ").unwrap();
        let open_calls = &calls[opening..opened];
        assert!(open_calls.contains(&format!("total {size}")), "{open_calls:?}");
        let max_files =
            open_calls.iter().filter_map(|c| c.strip_prefix("files ")?.strip_suffix(&format!("/{}", u64::MAX))?.parse::<u64>().ok()).max();
        assert!(max_files.is_some_and(|n| n > 0), "{open_calls:?}");
        assert!(!calls.iter().any(|c| c.starts_with("error")), "{calls:?}");

        // two archives: no per-archive open progress
        let arc2 = d.path().join("copy.zip");
        std::fs::copy(&arc, &arc2).unwrap();
        let ui = Arc::new(RecUi::default());
        Engine.test(vec![arc, arc2], ui.clone()).unwrap();
        let calls = ui.calls.lock().unwrap().clone();
        assert!(!calls.contains(&format!("total {size}")), "{calls:?}");
    }

    #[test]
    fn formats_present() {
        for f in ["7z", "zip", "tar", "gzip", "bzip2", "xz", "wim"] {
            assert!(format_index(f).is_some(), "{f}");
        }
    }
}
