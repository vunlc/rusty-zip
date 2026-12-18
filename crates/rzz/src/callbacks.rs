//! Port of 7z2606-src/CPP/7zip/UI/Console/OpenCallbackConsole.cpp, ExtractCallbackConsole.cpp,
//! UpdateCallbackConsole.cpp and HashCon.cpp.
//!
//! The C++ classes guard their state with a global critical section (MT_LOCK); here each
//! callback object keeps its mutable state in a `Mutex` so it can be shared (`Sync`) with the
//! multi-threaded zip handler.

use crate::console::{
    G_STD_OUT, PercentPrinter, So, UserAnswer, check_break2, get_password, print_dir_items_stat, print_size_bytes_smart,
    scan_user_yes_no_all_quit,
};
use crate::list::{print_error_flags, print_open_archive_error, print_open_archive_props};
use std::sync::Mutex;
use sz_core::{AskMode, OpResult, Result, SzError};
use sz_ui_common::error_msg::{io_error_text, sz_error_text};
use sz_ui_common::hash_calc::{HashBundle, HasherState, INDEX_CURRENT, INDEX_DATA_SUM, INDEX_NAMES_SUM, INDEX_STREAMS_SUM};
use sz_ui_common::load_codecs::Codecs;
use sz_ui_common::open_archive::{Arc, ArchiveLink};
use sz_ui_common::prop_id_utils::{TIMESTAMP_PRINT_LEVEL_SEC, convert_utc_file_time_to_string2};
use sz_ui_common::ui::{
    ArcToDoStat, DirItemsStat, DirItemsUi, ExtractUi, FinishArchiveStat, HashUi, OpenUi, OverwriteAnswer, OverwriteFileInfo,
    UpdateNotifyOp, UpdateUi,
};

const ERROR_PREFIX: &str = "ERROR: ";

fn so_write(so: So, s: &str) {
    if let Some(so) = so {
        so.write_str(s);
    }
}

fn so_flush(so: So) {
    if let Some(so) = so {
        so.flush();
    }
}

/// Common percent-printer state (CCallbackConsoleBase / COpenCallbackConsole).
pub struct ConsoleBase {
    pub so: So,
    pub se: So,
    pub percent: Mutex<PercentPrinter>,
    #[allow(dead_code)]
    pub need_flush: bool,
}

impl ConsoleBase {
    pub fn new(so: So, se: So, percent_stream: So, disable_percents: bool, width: Option<usize>) -> Self {
        let mut p = PercentPrinter::default();
        p.so = percent_stream;
        p.disable_print = disable_percents;
        if let Some(w) = width {
            p.max_len = w.saturating_sub(1);
        }
        ConsoleBase { so, se, percent: Mutex::new(p), need_flush: true }
    }

    fn need_percents(p: &PercentPrinter) -> bool {
        p.so.is_some() && !p.disable_print
    }

    /// ClosePercents_for_so.
    fn close_percents_for_so(&self, p: &mut PercentPrinter) {
        if Self::need_percents(p) && std::ptr::eq(self.so.map_or(std::ptr::null(), |s| s as *const _), p.so.unwrap() as *const _) {
            p.close_print(false);
        }
    }

    /// ClosePercentsAndFlush / ClosePercents2.
    fn close_percents_and_flush(&self, p: &mut PercentPrinter) {
        if Self::need_percents(p) {
            p.close_print(true);
        }
        so_flush(self.so);
    }

    pub fn close_percents(&self) {
        let mut p = self.percent.lock().unwrap();
        if Self::need_percents(&p) {
            p.close_print(true);
        }
    }

    /// Before writing to stderr: flush stdout so the streams interleave in order.
    fn err(&self, s: &str) {
        G_STD_OUT.flush();
        so_write(self.se, s);
        so_flush(self.se);
    }
}

/// Error paths and codes (CErrorPathCodes).
#[derive(Default, Clone)]
pub struct ErrorPathCodes {
    pub paths: Vec<String>,
    pub codes: Vec<String>,
}

impl ErrorPathCodes {
    fn add(&mut self, path: &str, e: &std::io::Error) {
        self.paths.push(path.to_string());
        self.codes.push(io_error_text(e));
    }
}

// ---------------------------------------------------------------- open / extract

struct ExtractState {
    current_name: String,
    current_archive_path: String,
    need_write_archive_path: bool,
    there_is_error_in_current: bool,
    there_is_warning_in_current: bool,
    num_file_errors_in_current: u64,
    total_files_defined: bool,
    total_bytes: u64,
}

/// Counters read by `Main` after the extraction.
#[derive(Default, Clone, Copy)]
pub struct ExtractCounters {
    pub num_try_arcs: u64,
    pub num_ok_arcs: u64,
    pub num_cant_open_arcs: u64,
    pub num_arcs_with_error: u64,
    pub num_arcs_with_warnings: u64,
    pub num_open_arc_errors: u64,
    pub num_open_arc_warnings: u64,
    pub num_file_errors: u64,
}

/// CExtractCallbackConsole (+ COpenCallbackConsole). Also used alone as the open callback of
/// `l` (with `multi_arc_mode` irrelevant).
pub struct ExtractCallbackConsole<'a> {
    pub base: ConsoleBase,
    pub codecs: &'a Codecs,
    pub log_level: u32,
    pub percents_name_level: u32,
    pub multi_arc_mode: bool,
    pub password: Mutex<Option<String>>,
    state: Mutex<ExtractState>,
    pub counters: Mutex<ExtractCounters>,
}

impl<'a> ExtractCallbackConsole<'a> {
    pub fn new(codecs: &'a Codecs, base: ConsoleBase, password: Option<String>) -> Self {
        ExtractCallbackConsole {
            base,
            codecs,
            log_level: 0,
            percents_name_level: 1,
            multi_arc_mode: false,
            password: Mutex::new(password),
            state: Mutex::new(ExtractState {
                current_name: String::new(),
                current_archive_path: String::new(),
                need_write_archive_path: true,
                there_is_error_in_current: false,
                there_is_warning_in_current: false,
                num_file_errors_in_current: 0,
                total_files_defined: false,
                total_bytes: 0,
            }),
            counters: Mutex::new(ExtractCounters::default()),
        }
    }

    pub fn counters(&self) -> ExtractCounters {
        *self.counters.lock().unwrap()
    }

    pub fn close_percents(&self) {
        self.base.close_percents();
    }
}

/// SetExtractErrorMessage.
pub fn extract_error_message(op: OpResult, encrypted: bool) -> String {
    let s = match op {
        OpResult::UnsupportedMethod => "Unsupported Method",
        OpResult::CrcError => {
            if encrypted {
                "CRC Failed in encrypted file. Wrong password?"
            } else {
                "CRC Failed"
            }
        }
        OpResult::DataError => {
            if encrypted {
                "Data Error in encrypted file. Wrong password?"
            } else {
                "Data Error"
            }
        }
        OpResult::Unavailable => "Unavailable data",
        OpResult::UnexpectedEnd => "Unexpected end of data",
        OpResult::DataAfterEnd => "There are some data after the end of the payload data",
        OpResult::IsNotArc => "Is not archive",
        OpResult::HeadersError => "Headers Error",
        OpResult::WrongPassword => "Wrong password",
        OpResult::Ok => return format!("{ERROR_PREFIX}Error #0"),
    };
    format!("{ERROR_PREFIX}{s}")
}

fn print_file_info(out: &mut String, so: &crate::console::StdOutStream, fi: &OverwriteFileInfo) {
    out.push_str("  Path:     ");
    out.push_str(&so.normalize_path(&fi.path));
    out.push('\n');
    if let Some(sz) = fi.size {
        let mut s = String::new();
        print_size_bytes_smart(&mut s, sz);
        out.push_str(&format!("  Size:     {s}\n"));
    }
    if let Some(t) = fi.mtime {
        let s = convert_utc_file_time_to_string2(t.ticks, 0, TIMESTAMP_PRINT_LEVEL_SEC, 0);
        if !s.is_empty() {
            out.push_str(&format!("  Modified: {s}\n"));
        }
    }
}

/// Print_ErrorFormatIndex_Warning.
fn print_error_format_index_warning(out: &mut String, so: &crate::console::StdOutStream, codecs: &Codecs, arc: &Arc) {
    let er = &arc.error_info;
    out.push_str("WARNING:\n");
    out.push_str(&so.normalize_path(&arc.path));
    let efi = er.error_format_index.unwrap();
    if arc.format_index == efi {
        out.push_str("\nThe archive is open with offset");
    } else {
        out.push_str(&format!("\nCannot open the file as [{}] archive", codecs.formats[efi].name));
        out.push_str(&format!("\nThe file is open as [{}] archive", codecs.formats[arc.format_index].name));
    }
    out.push_str("\n\n");
}

/// Shared part of CExtractCallbackConsole::OpenResult and CUpdateCallbackConsole::OpenResult.
/// Returns (num_error_kinds, num_warning_kinds, error_format_warning).
fn print_open_result_errors(base: &ConsoleBase, codecs: &Codecs, link: &ArchiveLink, update_style: bool) -> (u64, u64, bool) {
    let (mut ne, mut nw, mut efw) = (0, 0, false);
    for (level, arc) in link.arcs.iter().enumerate() {
        let er = &arc.error_info;
        let error_flags = er.get_error_flags();
        if error_flags != 0 || !er.error_message.is_empty() {
            let mut s = String::from("\n");
            if let Some(se) = base.se {
                if level != 0 {
                    s.push_str(&se.normalize_path(&arc.path));
                    s.push('\n');
                }
                if error_flags != 0 {
                    print_error_flags(&mut s, "ERRORS:", error_flags);
                    ne += 1;
                }
                if !er.error_message.is_empty() {
                    s.push_str("ERRORS:\n");
                    s.push_str(&se.normalize(&er.error_message));
                    s.push('\n');
                    ne += 1;
                }
                s.push('\n');
                base.err(&s);
            } else {
                ne += (error_flags != 0) as u64 + (!er.error_message.is_empty()) as u64;
            }
        }
        let warning_flags = er.get_warning_flags();
        if warning_flags != 0 || !er.warning_message.is_empty() {
            if let Some(so) = base.so {
                let mut s = String::from("\n");
                if level != 0 {
                    s.push_str(&so.normalize_path(&arc.path));
                    if update_style {
                        s.push_str(&arc.path);
                    }
                    s.push('\n');
                }
                if warning_flags != 0 {
                    print_error_flags(&mut s, "WARNINGS:", warning_flags);
                }
                if !er.warning_message.is_empty() {
                    s.push_str("WARNINGS:\n");
                    s.push_str(&so.normalize(&er.warning_message));
                    s.push('\n');
                }
                s.push('\n');
                so.write_str(&s);
            }
            nw += (warning_flags != 0) as u64 + (!er.warning_message.is_empty()) as u64;
        }
        if er.error_format_index.is_some() {
            if let Some(so) = base.so {
                let mut s = String::new();
                print_error_format_index_warning(&mut s, so, codecs, arc);
                so.write_str(&s);
            }
            efw = true;
        }
    }
    (ne, nw, efw)
}

impl OpenUi for ExtractCallbackConsole<'_> {
    fn open_check_break(&self) -> Result<()> {
        check_break2()
    }
    fn open_set_total(&self, files: Option<u64>, bytes: Option<u64>) -> Result<()> {
        let mut p = self.base.percent.lock().unwrap();
        if !self.multi_arc_mode && ConsoleBase::need_percents(&p) {
            let mut st = self.state.lock().unwrap();
            match files {
                Some(f) => {
                    st.total_files_defined = true;
                    p.st.total = f;
                }
                None => st.total_files_defined = false,
            }
            match bytes {
                Some(b) => {
                    st.total_bytes = b;
                    if files.is_none() {
                        p.st.total = b;
                    }
                }
                None => {
                    if files.is_none() {
                        p.st.total = st.total_bytes;
                    }
                }
            }
        }
        check_break2()
    }
    fn open_set_completed(&self, files: Option<u64>, bytes: Option<u64>) -> Result<()> {
        let mut p = self.base.percent.lock().unwrap();
        if !self.multi_arc_mode && ConsoleBase::need_percents(&p) {
            let st = self.state.lock().unwrap();
            if let Some(f) = files {
                p.st.files = f;
                if st.total_files_defined {
                    p.st.completed = f;
                }
            }
            if let Some(b) = bytes
                && !st.total_files_defined
            {
                p.st.completed = b;
            }
            p.print();
        }
        check_break2()
    }
    fn open_finished(&self) -> Result<()> {
        self.base.close_percents();
        Ok(())
    }
    fn open_password(&self) -> Result<String> {
        check_break2()?;
        let mut pw = self.password.lock().unwrap();
        if pw.is_none() {
            self.base.close_percents();
            *pw = Some(get_password(self.base.so)?);
        }
        Ok(pw.clone().unwrap())
    }
}

impl ExtractCallbackConsole<'_> {
    /// CExtractCallbackConsole::PrepareOperation for one ask mode string / required log level.
    fn prepare_operation2(&self, name: &str, is_dir: bool, (s, required_level): (&str, u32), position: Option<u64>) -> Result<()> {
        self.state.lock().unwrap().current_name = name.to_string();
        let show2 = self.log_level >= required_level && self.base.so.is_some();
        let mut p = self.base.percent.lock().unwrap();
        if show2 {
            self.base.close_percents_for_so(&mut p);
            let so = self.base.so.unwrap();
            let mut t = so.normalize_path(name);
            if is_dir && !t.is_empty() && !t.ends_with('/') {
                t.push('/');
            }
            let mut line = format!("{s} {t}");
            if let Some(pos) = position {
                line.push_str(&format!(" <{pos}>"));
            }
            line.push('\n');
            so.write_str(&line);
            if ConsoleBase::need_percents(&p) {
                so.flush();
            }
        }
        if ConsoleBase::need_percents(&p) {
            if self.percents_name_level >= 1 {
                p.st.file_name.clear();
                p.st.command.clear();
                if self.percents_name_level > 1 || !show2 {
                    p.st.command = s.into();
                    p.st.file_name = name.into();
                }
            }
            p.print();
        }
        check_break2()
    }
}

impl ExtractUi for ExtractCallbackConsole<'_> {
    fn set_total(&self, total: u64) -> Result<()> {
        let mut p = self.base.percent.lock().unwrap();
        if ConsoleBase::need_percents(&p) {
            p.st.total = total;
            p.print();
        }
        check_break2()
    }
    fn set_completed(&self, completed: u64) -> Result<()> {
        let mut p = self.base.percent.lock().unwrap();
        if ConsoleBase::need_percents(&p) {
            p.st.completed = completed;
            p.print();
        }
        check_break2()
    }
    fn check_break(&self) -> Result<()> {
        check_break2()
    }
    fn before_open(&self, name: &str, test_mode: bool) -> Result<()> {
        {
            let mut st = self.state.lock().unwrap();
            st.current_archive_path = name.to_string();
            st.need_write_archive_path = true;
            st.there_is_error_in_current = false;
            st.there_is_warning_in_current = false;
            st.num_file_errors_in_current = 0;
        }
        check_break2()?;
        self.counters.lock().unwrap().num_try_arcs += 1;
        let mut p = self.base.percent.lock().unwrap();
        self.base.close_percents_for_so(&mut p);
        if let Some(so) = self.base.so {
            so.write_str(&format!(
                "\n{}{}\n",
                if test_mode { "Testing archive: " } else { "Extracting archive: " },
                so.normalize_path(name)
            ));
        }
        if ConsoleBase::need_percents(&p) {
            p.st.command = "Open".into();
        }
        Ok(())
    }
    fn open_result(&self, name: &str, link: &ArchiveLink, result: std::result::Result<(), &SzError>) -> Result<()> {
        {
            let mut st = self.state.lock().unwrap();
            st.current_archive_path = name.to_string();
            st.need_write_archive_path = true;
        }
        {
            let mut p = self.base.percent.lock().unwrap();
            if ConsoleBase::need_percents(&p) {
                p.close_print(true);
                p.st.files = 0;
                p.st.command.clear();
                p.st.file_name.clear();
            }
            self.base.close_percents_and_flush(&mut p);
        }
        let (ne, nw, efw) = print_open_result_errors(&self.base, self.codecs, link, false);
        {
            let mut c = self.counters.lock().unwrap();
            c.num_open_arc_errors += ne;
            c.num_open_arc_warnings += nw;
            let mut st = self.state.lock().unwrap();
            if ne != 0 {
                st.there_is_error_in_current = true;
            }
            if nw != 0 || efw {
                st.there_is_warning_in_current = true;
            }
        }
        match result {
            Ok(()) => {
                if let Some(so) = self.base.so {
                    let mut s = String::new();
                    print_open_archive_props(&mut s, so, self.codecs, link);
                    s.push('\n');
                    so.write_str(&s);
                }
            }
            Err(e) => {
                self.counters.lock().unwrap().num_cant_open_arcs += 1;
                so_flush(self.base.so);
                if let Some(se) = self.base.se {
                    let mut s = format!("{ERROR_PREFIX}{}\n", se.normalize_path(name));
                    print_open_archive_error(&mut s, se, self.codecs, link);
                    if !matches!(e, SzError::NotArchive) {
                        if matches!(e, SzError::OutOfMemory) {
                            s.push_str("Can't allocate required memory");
                        } else {
                            s.push_str(&sz_error_text(e));
                        }
                        s.push('\n');
                    }
                    self.base.err(&s);
                }
            }
        }
        check_break2()
    }
    fn there_are_no_files(&self) -> Result<()> {
        let mut p = self.base.percent.lock().unwrap();
        self.base.close_percents_for_so(&mut p);
        so_write(self.base.so, "\nNo files to process\n");
        check_break2()
    }
    fn extract_result(&self, result: std::result::Result<(), &SzError>) -> Result<()> {
        {
            let mut p = self.base.percent.lock().unwrap();
            if ConsoleBase::need_percents(&p) {
                p.close_print(true);
                p.st.command.clear();
                p.st.file_name.clear();
            }
        }
        so_flush(self.base.so);
        let st = self.state.lock().unwrap();
        let mut c = self.counters.lock().unwrap();
        match result {
            Ok(()) => {
                if st.num_file_errors_in_current == 0 && !st.there_is_error_in_current {
                    if st.there_is_warning_in_current {
                        c.num_arcs_with_warnings += 1;
                    } else {
                        c.num_ok_arcs += 1;
                    }
                    so_write(self.base.so, "Everything is Ok\n");
                } else {
                    c.num_arcs_with_error += 1;
                    let mut s = String::from("\n");
                    if st.num_file_errors_in_current != 0 {
                        s.push_str(&format!("Sub items Errors: {}\n", st.num_file_errors_in_current));
                    }
                    so_write(self.base.so, &s);
                }
            }
            Err(e) => {
                if matches!(e, SzError::Aborted) {
                    return Err(SzError::Aborted);
                }
                c.num_arcs_with_error += 1;
                let msg = if matches!(e, SzError::OutOfMemory) { "Can't allocate required memory!".to_string() } else { sz_error_text(e) };
                self.base.err(&format!("\n{ERROR_PREFIX}{msg}\n"));
            }
        }
        drop(c);
        drop(st);
        check_break2()
    }
    fn ask_overwrite(&self, existing: &OverwriteFileInfo, new: &OverwriteFileInfo) -> Result<OverwriteAnswer> {
        check_break2()?;
        let mut p = self.base.percent.lock().unwrap();
        self.base.close_percents_and_flush(&mut p);
        if let Some(so) = self.base.so {
            let mut s = String::from("\nWould you like to replace the existing file:\n");
            print_file_info(&mut s, so, existing);
            s.push_str("with the file from archive:\n");
            print_file_info(&mut s, so, new);
            so.write_str(&s);
        }
        let a = match scan_user_yes_no_all_quit(self.base.so) {
            UserAnswer::Quit | UserAnswer::Eof => return Err(SzError::Aborted),
            UserAnswer::No => OverwriteAnswer::No,
            UserAnswer::NoAll => OverwriteAnswer::NoToAll,
            UserAnswer::YesAll => OverwriteAnswer::YesToAll,
            UserAnswer::Yes => OverwriteAnswer::Yes,
            UserAnswer::AutoRenameAll => OverwriteAnswer::AutoRename,
            UserAnswer::Error => return Err(SzError::Other("E_FAIL".into())),
        };
        if let Some(so) = self.base.so {
            so.write_str("\n");
            so.flush();
        }
        check_break2()?;
        Ok(a)
    }
    fn prepare_read_external(&self, name: &str, is_dir: bool) -> Result<()> {
        self.prepare_operation2(name, is_dir, ("H", 0), None)
    }
    fn prepare_operation(&self, name: &str, is_dir: bool, mode: AskMode, position: Option<u64>) -> Result<()> {
        let sl = match mode {
            AskMode::Extract => ("-", 1),
            AskMode::Test => ("T", 1),
            AskMode::Skip => (".", 2),
        };
        self.prepare_operation2(name, is_dir, sl, position)
    }
    fn message_error(&self, message: &str) -> Result<()> {
        check_break2()?;
        self.state.lock().unwrap().num_file_errors_in_current += 1;
        self.counters.lock().unwrap().num_file_errors += 1;
        let mut p = self.base.percent.lock().unwrap();
        self.base.close_percents_and_flush(&mut p);
        self.base.err(&format!("{ERROR_PREFIX}{message}\n"));
        check_break2()
    }
    fn set_operation_result(&self, item_path: &str, result: OpResult, encrypted: bool) -> Result<()> {
        let mut p = self.base.percent.lock().unwrap();
        if result == OpResult::Ok {
            if ConsoleBase::need_percents(&p) {
                p.st.command.clear();
                p.st.file_name.clear();
                p.st.files += 1;
            }
        } else {
            self.state.lock().unwrap().num_file_errors_in_current += 1;
            self.counters.lock().unwrap().num_file_errors += 1;
            if let Some(se) = self.base.se {
                self.base.close_percents_and_flush(&mut p);
                let mut s = extract_error_message(result, encrypted);
                if !item_path.is_empty() {
                    s.push_str(" : ");
                    s.push_str(&se.normalize_path(item_path));
                }
                s.push('\n');
                self.base.err(&s);
            }
        }
        check_break2()
    }
    fn password(&self) -> Result<String> {
        self.open_password()
    }
}

/// CExtractScanConsole.
pub struct ExtractScanConsole {
    pub base: ConsoleBase,
}

impl ExtractScanConsole {
    pub fn start_scanning(&self) {
        let mut p = self.base.percent.lock().unwrap();
        if ConsoleBase::need_percents(&p) {
            p.st.command = "Scan".into();
        }
    }
    pub fn close_scanning(&self) {
        self.base.close_percents();
    }
    pub fn print_stat(&self, st: &DirItemsStat) {
        if let Some(so) = self.base.so {
            let mut s = String::new();
            print_dir_items_stat(&mut s, st);
            s.push('\n');
            so.write_str(&s);
        }
    }
}

impl DirItemsUi for ExtractScanConsole {
    fn scan_error(&self, path: &str, error: &std::io::Error) -> Result<()> {
        let mut p = self.base.percent.lock().unwrap();
        self.base.close_percents_and_flush(&mut p);
        if let Some(se) = self.base.se {
            self.base.err(&format!("\n{ERROR_PREFIX}{}\n{}\n\n", io_error_text(error), se.normalize_path(path)));
        }
        Err(SzError::Io(
            error
                .raw_os_error()
                .map(std::io::Error::from_raw_os_error)
                .unwrap_or_else(|| std::io::Error::new(error.kind(), error.to_string())),
        ))
    }
    fn scan_progress(&self, stat: &DirItemsStat, path: &str, _is_dir: bool) -> Result<()> {
        let mut p = self.base.percent.lock().unwrap();
        if ConsoleBase::need_percents(&p) {
            p.st.files = stat.num_dirs + stat.num_files;
            p.st.completed = stat.total_bytes();
            p.st.file_name = path.into();
            p.print();
        }
        check_break2()
    }
}

// ---------------------------------------------------------------- update

struct UpdateState {
    num_non_open_files: u64,
    delete_message_was_shown: bool,
    arc_moving_percents: u64,
    arc_moving_current: u64,
    arc_moving_total: u64,
    total_files_defined: bool,
    total_bytes: u64,
}

/// CUpdateCallbackConsole (+ CCallbackConsoleBase, COpenCallbackConsole).
pub struct UpdateCallbackConsole<'a> {
    pub base: ConsoleBase,
    pub codecs: &'a Codecs,
    pub log_level: u32,
    pub percents_name_level: u32,
    pub std_out_mode: bool,
    /// Password for encryption (`-p...`) or None.
    pub password: Mutex<Option<String>>,
    /// `-p` without a value: ask.
    pub ask_password: bool,
    /// Password to open the existing archive (open callback).
    pub open_password: Mutex<Option<String>>,
    pub scan_errors: Mutex<ErrorPathCodes>,
    pub failed_files: Mutex<ErrorPathCodes>,
    state: Mutex<UpdateState>,
}

impl<'a> UpdateCallbackConsole<'a> {
    pub fn new(codecs: &'a Codecs, base: ConsoleBase) -> Self {
        UpdateCallbackConsole {
            base,
            codecs,
            log_level: 0,
            percents_name_level: 1,
            std_out_mode: false,
            password: Mutex::new(None),
            ask_password: false,
            open_password: Mutex::new(None),
            scan_errors: Mutex::new(ErrorPathCodes::default()),
            failed_files: Mutex::new(ErrorPathCodes::default()),
            state: Mutex::new(UpdateState {
                num_non_open_files: 0,
                delete_message_was_shown: false,
                arc_moving_percents: 0,
                arc_moving_current: 0,
                arc_moving_total: 0,
                total_files_defined: false,
                total_bytes: 0,
            }),
        }
    }

    /// CommonError.
    fn common_error(&self, path: &str, e: &std::io::Error, is_warning: bool) {
        let mut p = self.base.percent.lock().unwrap();
        self.base.close_percents_and_flush(&mut p);
        if let Some(se) = self.base.se {
            self.base.err(&format!(
                "\n{}{}\n{}\n\n",
                if is_warning { "WARNING: " } else { ERROR_PREFIX },
                io_error_text(e),
                se.normalize_path(path)
            ));
        }
    }

    /// CCallbackConsoleBase::PrintProgress.
    fn print_progress(&self, name: &str, is_dir: bool, command: &str, show_in_log: bool) -> Result<()> {
        let mut p = self.base.percent.lock().unwrap();
        let show2 = show_in_log && self.base.so.is_some();
        if show2 {
            self.base.close_percents_for_so(&mut p);
            let so = self.base.so.unwrap();
            let mut t = name.to_string();
            if is_dir && !t.is_empty() && !t.ends_with('/') {
                t.push('/');
            }
            so.write_str(&format!("{command} {}\n", so.normalize_path(&t)));
            if ConsoleBase::need_percents(&p) {
                so.flush();
            }
        }
        if ConsoleBase::need_percents(&p) {
            if self.percents_name_level >= 1 {
                p.st.file_name.clear();
                p.st.command.clear();
                if self.percents_name_level > 1 || !show2 {
                    p.st.command = command.into();
                    p.st.file_name = name.into();
                }
            }
            p.print();
        }
        check_break2()
    }

    fn move_arc_update_status(&self) -> Result<()> {
        let mut p = self.base.percent.lock().unwrap();
        if ConsoleBase::need_percents(&p) {
            let st = self.state.lock().unwrap();
            let mut s = format!(" : {}%", st.arc_moving_percents);
            let total_defined = st.arc_moving_total != 0 && st.arc_moving_total != u64::MAX;
            if st.arc_moving_current != 0 || total_defined {
                s.push_str(&format!(" : {} MiB", st.arc_moving_current >> 20));
            }
            if total_defined {
                s.push_str(&format!(" / {} MiB", (st.arc_moving_total + ((1 << 20) - 1)) >> 20));
            }
            s.push_str(" : temporary archive moving ...");
            p.st.command = s;
            p.print();
        }
        check_break2()
    }

    pub fn close_percents2(&self) {
        let mut p = self.base.percent.lock().unwrap();
        self.base.close_percents_and_flush(&mut p);
    }
}

impl OpenUi for UpdateCallbackConsole<'_> {
    fn open_check_break(&self) -> Result<()> {
        check_break2()
    }
    fn open_set_total(&self, files: Option<u64>, bytes: Option<u64>) -> Result<()> {
        let mut p = self.base.percent.lock().unwrap();
        if ConsoleBase::need_percents(&p) {
            let mut st = self.state.lock().unwrap();
            match files {
                Some(f) => {
                    st.total_files_defined = true;
                    p.st.total = f;
                }
                None => st.total_files_defined = false,
            }
            if let Some(b) = bytes {
                st.total_bytes = b;
                if files.is_none() {
                    p.st.total = b;
                }
            } else if files.is_none() {
                p.st.total = st.total_bytes;
            }
        }
        check_break2()
    }
    fn open_set_completed(&self, files: Option<u64>, bytes: Option<u64>) -> Result<()> {
        let mut p = self.base.percent.lock().unwrap();
        if ConsoleBase::need_percents(&p) {
            let st = self.state.lock().unwrap();
            if let Some(f) = files {
                p.st.files = f;
                if st.total_files_defined {
                    p.st.completed = f;
                }
            }
            if let Some(b) = bytes
                && !st.total_files_defined
            {
                p.st.completed = b;
            }
            p.print();
        }
        check_break2()
    }
    fn open_finished(&self) -> Result<()> {
        self.base.close_percents();
        Ok(())
    }
    fn open_password(&self) -> Result<String> {
        check_break2()?;
        let mut pw = self.open_password.lock().unwrap();
        if pw.is_none() {
            self.base.close_percents();
            *pw = Some(get_password(self.base.so)?);
        }
        Ok(pw.clone().unwrap())
    }
}

impl DirItemsUi for UpdateCallbackConsole<'_> {
    fn scan_error(&self, path: &str, error: &std::io::Error) -> Result<()> {
        self.scan_errors.lock().unwrap().add(path, error);
        self.common_error(path, error, true);
        Ok(())
    }
    fn scan_progress(&self, stat: &DirItemsStat, path: &str, _is_dir: bool) -> Result<()> {
        let mut p = self.base.percent.lock().unwrap();
        if ConsoleBase::need_percents(&p) {
            p.st.files = stat.num_dirs + stat.num_files + stat.num_alt_streams;
            p.st.completed = stat.total_bytes();
            p.st.file_name = path.into();
            p.print();
        }
        check_break2()
    }
}

fn print_dir_items_stat2(s: &mut String, st: &DirItemsStat) {
    print_dir_items_stat(s, st);
}

fn stat_is_empty(st: &DirItemsStat) -> bool {
    st.num_dirs == 0 && st.num_files == 0 && st.num_alt_streams == 0
}

impl UpdateUi for UpdateCallbackConsole<'_> {
    fn set_total(&self, total: u64) -> Result<()> {
        let mut p = self.base.percent.lock().unwrap();
        if ConsoleBase::need_percents(&p) {
            p.st.total = total;
            p.print();
        }
        Ok(())
    }
    fn set_completed(&self, completed: u64) -> Result<()> {
        let mut p = self.base.percent.lock().unwrap();
        if ConsoleBase::need_percents(&p) {
            p.st.completed = completed;
            p.print();
        }
        check_break2()
    }
    /// CUpdateCallbackConsole::SetRatioInfo: the console shows no ratio, it only checks break.
    fn set_ratio_info(&self, _in_size: u64, _out_size: u64) -> Result<()> {
        check_break2()
    }
    fn check_break(&self) -> Result<()> {
        check_break2()
    }
    fn set_num_items(&self, stat: &ArcToDoStat) -> Result<()> {
        if let Some(so) = self.base.so {
            let mut p = self.base.percent.lock().unwrap();
            self.base.close_percents_for_so(&mut p);
            let mut s = String::new();
            let todo = |s: &mut String, st: &DirItemsStat, name: &str| {
                let mut t = String::new();
                print_dir_items_stat2(&mut t, st);
                s.push_str(&format!("{name}: {t}\n"));
            };
            if !stat_is_empty(&stat.delete_data) {
                s.push('\n');
                todo(&mut s, &stat.delete_data, "Delete data from archive");
            }
            if !stat_is_empty(&stat.old_data) {
                todo(&mut s, &stat.old_data, "Keep old data in archive");
            }
            todo(&mut s, &stat.new_data, "Add new data to archive");
            s.push('\n');
            so.write_str(&s);
        }
        Ok(())
    }
    fn start_scanning(&self) -> Result<()> {
        so_write(self.base.so, "Scanning the drive:\n");
        self.base.percent.lock().unwrap().st.command = "Scan ".into();
        Ok(())
    }
    fn finish_scanning(&self, stat: &DirItemsStat) -> Result<()> {
        let mut p = self.base.percent.lock().unwrap();
        if ConsoleBase::need_percents(&p) {
            p.close_print(true);
        }
        p.st.clear_cur_state();
        if let Some(so) = self.base.so {
            let mut s = String::new();
            print_dir_items_stat(&mut s, stat);
            s.push_str("\n\n");
            so.write_str(&s);
        }
        Ok(())
    }
    fn start_open_archive(&self, name: &str) -> Result<()> {
        if let Some(so) = self.base.so {
            so.write_str(&format!("Open archive: {}\n", so.normalize_path(name)));
        }
        Ok(())
    }
    fn open_result(&self, name: &str, link: &ArchiveLink, result: std::result::Result<(), &SzError>) -> Result<()> {
        self.close_percents2();
        print_open_result_errors(&self.base, self.codecs, link, true);
        match result {
            Ok(()) => {
                if let Some(so) = self.base.so {
                    let mut s = String::new();
                    print_open_archive_props(&mut s, so, self.codecs, link);
                    s.push('\n');
                    so.write_str(&s);
                }
            }
            Err(_) => {
                so_flush(self.base.so);
                if let Some(se) = self.base.se {
                    let mut s = format!("{ERROR_PREFIX}{}\n", se.normalize_path(name));
                    print_open_archive_error(&mut s, se, self.codecs, link);
                    self.base.err(&s);
                }
            }
        }
        Ok(())
    }
    fn start_archive(&self, name: &str, updating: bool) -> Result<()> {
        let mut p = self.base.percent.lock().unwrap();
        if ConsoleBase::need_percents(&p) {
            p.close_print(true);
        }
        p.st.clear_cur_state();
        self.state.lock().unwrap().num_non_open_files = 0;
        if let Some(so) = self.base.so {
            let n = if self.std_out_mode && name == "stdout" { "StdOut".to_string() } else { so.normalize_path(name) };
            so.write_str(&format!("{}{n}\n\n", if updating { "Updating archive: " } else { "Creating archive: " }));
        }
        Ok(())
    }
    fn finish_archive(&self, st: &FinishArchiveStat) -> Result<()> {
        let mut p = self.base.percent.lock().unwrap();
        self.base.close_percents_and_flush(&mut p);
        if let Some(so) = self.base.so {
            let nn = self.state.lock().unwrap().num_non_open_files;
            let mut s = format!("Files read from disk: {}\nArchive size: ", p.st.files.saturating_sub(nn));
            print_size_bytes_smart(&mut s, st.out_arc_file_size);
            s.push('\n');
            if st.is_multi_volume {
                s.push_str(&format!("Volumes: {}\n", st.num_volumes));
            }
            so.write_str(&format!("\n{s}"));
        }
        Ok(())
    }
    fn get_stream(&self, name: &str, is_dir: bool, is_anti: bool, mode: UpdateNotifyOp) -> Result<()> {
        if self.std_out_mode {
            return Ok(());
        }
        let name = if name.is_empty() { "[Content]" } else { name };
        let (s, level) = match mode {
            UpdateNotifyOp::Add | UpdateNotifyOp::Update => (
                if is_anti {
                    "Anti"
                } else if mode == UpdateNotifyOp::Add {
                    "+"
                } else {
                    "U"
                },
                1,
            ),
            UpdateNotifyOp::Analyze => ("A", 3),
            _ => ("Reading", 3),
        };
        self.print_progress(name, is_dir, s, self.log_level >= level)
    }
    fn open_file_error(&self, path: &str, error: &std::io::Error) -> Result<()> {
        self.failed_files.lock().unwrap().add(path, error);
        self.state.lock().unwrap().num_non_open_files += 1;
        self.common_error(path, error, true);
        Ok(())
    }
    fn reading_file_error(&self, path: &str, error: &std::io::Error) -> Result<()> {
        self.common_error(path, error, false);
        Err(SzError::Io(
            error
                .raw_os_error()
                .map(std::io::Error::from_raw_os_error)
                .unwrap_or_else(|| std::io::Error::new(error.kind(), error.to_string())),
        ))
    }
    fn set_operation_result(&self, _result: OpResult) -> Result<()> {
        self.base.percent.lock().unwrap().st.files += 1;
        Ok(())
    }
    fn report_extract_result(&self, result: OpResult, encrypted: bool, name: &str) -> Result<()> {
        if result != OpResult::Ok {
            self.close_percents2();
            if let Some(se) = self.base.se {
                self.base.err(&format!("{} : \n{}\n\n", extract_error_message(result, encrypted), se.normalize_path(name)));
            }
        }
        Ok(())
    }
    fn report_update_operation(&self, op: UpdateNotifyOp, name: &str, is_dir: bool) -> Result<()> {
        let (s, level) = match op {
            UpdateNotifyOp::Add => ("+", 1),
            UpdateNotifyOp::Update => ("U", 1),
            UpdateNotifyOp::Analyze => ("A", 3),
            UpdateNotifyOp::Replicate => ("=", 3),
            UpdateNotifyOp::Repack => ("R", 2),
            UpdateNotifyOp::Skip => (".", 2),
            UpdateNotifyOp::Delete => ("D", 3),
            UpdateNotifyOp::Header => ("Header creation", 100),
            UpdateNotifyOp::InFileChanged => ("Size of input file was changed:", 10),
            UpdateNotifyOp::HashRead => ("op9", 1),
        };
        self.print_progress(name, is_dir, s, self.log_level >= level)
    }
    fn password_for_encryption(&self) -> Result<Option<String>> {
        let mut pw = self.password.lock().unwrap();
        if pw.is_none() && self.ask_password {
            *pw = Some(get_password(self.base.so)?);
        }
        Ok(pw.clone())
    }
    fn password(&self) -> Result<String> {
        let mut pw = self.password.lock().unwrap();
        if pw.is_none() {
            *pw = Some(get_password(self.base.so)?);
        }
        Ok(pw.clone().unwrap())
    }
    fn show_delete_file(&self, name: &str, is_dir: bool) -> Result<()> {
        if self.std_out_mode {
            return Ok(());
        }
        if self.log_level > 7 {
            let name = if name.is_empty() { "[Content]" } else { name };
            return self.print_progress(name, is_dir, "D", true);
        }
        Ok(())
    }
    fn deleting_after_archiving(&self, path: &str, _is_dir: bool) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        let mut p = self.base.percent.lock().unwrap();
        if self.log_level > 0
            && let Some(so) = self.base.so
        {
            self.base.close_percents_for_so(&mut p);
            if !st.delete_message_was_shown {
                so.write_str("\n: Removing files after including to archive\n");
            }
            so.write_str(&format!("Removing {}\n", so.normalize_path(path)));
        }
        if !st.delete_message_was_shown {
            if ConsoleBase::need_percents(&p) {
                p.st.clear_cur_state();
            }
            st.delete_message_was_shown = true;
        } else {
            p.st.files += 1;
        }
        if ConsoleBase::need_percents(&p) {
            p.st.command = "Removing".into();
            p.st.file_name = path.into();
            p.print();
        }
        Ok(())
    }
    fn finish_deleting_after_archiving(&self) -> Result<()> {
        self.close_percents2();
        if self.state.lock().unwrap().delete_message_was_shown {
            so_write(self.base.so, "\n");
        }
        Ok(())
    }
    fn move_arc_start(&self, _src: &str, _dest: &str, size: u64, _update_mode: i32) -> Result<()> {
        {
            let mut st = self.state.lock().unwrap();
            st.arc_moving_total = size;
            st.arc_moving_current = 0;
            st.arc_moving_percents = 0;
        }
        self.move_arc_update_status()
    }
    fn move_arc_progress(&self, total: u64, current: u64) -> Result<()> {
        let percents = if total == 0 {
            0
        } else if total < (1u64 << 57) {
            current * 100 / total
        } else {
            current / (total / 100)
        };
        {
            let mut st = self.state.lock().unwrap();
            if percents == st.arc_moving_percents {
                return check_break2();
            }
            st.arc_moving_current = current;
            st.arc_moving_total = total;
            st.arc_moving_percents = percents;
        }
        self.move_arc_update_status()
    }
    fn move_arc_finish(&self) -> Result<()> {
        let mut p = self.base.percent.lock().unwrap();
        if ConsoleBase::need_percents(&p) {
            p.st.command.clear();
            p.print();
        }
        check_break2()
    }
}

// ---------------------------------------------------------------- hash

/// CHashCallbackConsole.
pub struct HashCallbackConsole {
    pub base: ConsoleBase,
    pub print_headers: bool,
    pub print_fields: String,
    pub print_name_in_percents: bool,
    pub scan_errors: Mutex<ErrorPathCodes>,
    pub failed_files: Mutex<ErrorPathCodes>,
    file_name: Mutex<String>,
}

const SIZE_FIELD_LEN: usize = 13;
const NAME_FIELD_LEN: usize = 12;
const HASH_COLUMN_WIDTH_MIN: usize = 4 * 2;

fn column_width(digest_size: usize) -> usize {
    (digest_size * 2).max(HASH_COLUMN_WIDTH_MIN)
}

fn add_space(s: &mut String) {
    if !s.is_empty() {
        s.push(' ');
    }
}

fn add_spaces_before_name(s: &mut String) {
    if !s.is_empty() {
        s.push_str("  ");
    }
}

impl HashCallbackConsole {
    pub fn new(base: ConsoleBase) -> Self {
        HashCallbackConsole {
            base,
            print_headers: false,
            print_fields: String::new(),
            print_name_in_percents: true,
            scan_errors: Mutex::new(ErrorPathCodes::default()),
            failed_files: Mutex::new(ErrorPathCodes::default()),
            file_name: Mutex::new(String::new()),
        }
    }

    fn fields(&self) -> String {
        if self.print_fields.is_empty() { "hsn".into() } else { self.print_fields.to_ascii_lowercase() }
    }

    fn separator_line(&self, hashers: &[HasherState]) -> String {
        let mut s = String::new();
        for c in self.fields().chars() {
            match c {
                'h' => {
                    for h in hashers {
                        add_space(&mut s);
                        s.extend(std::iter::repeat_n('-', column_width(h.digest_size)));
                    }
                }
                's' => {
                    add_space(&mut s);
                    s.extend(std::iter::repeat_n('-', SIZE_FIELD_LEN));
                }
                'n' => {
                    add_spaces_before_name(&mut s);
                    s.extend(std::iter::repeat_n('-', NAME_FIELD_LEN));
                }
                _ => {}
            }
        }
        s.push('\n');
        s
    }

    fn result_line(&self, file_size: u64, hashers: &[HasherState], digest_index: usize, show_hash: bool, path: &str) -> String {
        let mut s = String::new();
        for c in self.fields().chars() {
            match c {
                'h' => {
                    for h in hashers {
                        add_space(&mut s);
                        let d = if show_hash { h.digest_string(digest_index) } else { String::new() };
                        let w = column_width(h.digest_size);
                        s.push_str(&format!("{d:<w$}"));
                    }
                }
                's' => {
                    add_space(&mut s);
                    if show_hash {
                        s.push_str(&format!("{file_size:>SIZE_FIELD_LEN$}"));
                    } else {
                        s.extend(std::iter::repeat_n(' ', SIZE_FIELD_LEN));
                    }
                }
                'n' => {
                    add_spaces_before_name(&mut s);
                    s.push_str(path);
                }
                _ => {}
            }
        }
        s
    }

    pub fn close_percents2(&self) {
        let mut p = self.base.percent.lock().unwrap();
        self.base.close_percents_and_flush(&mut p);
    }
}

const DIGEST_TITLES: [&str; 4] = [" : ", " for data:              ", " for data and names:    ", " for streams and names: "];

fn print_sum(out: &mut String, h: &HasherState, digest_index: usize) {
    out.push_str(&h.name);
    let pad = 6usize.saturating_sub(h.name.chars().count());
    out.extend(std::iter::repeat_n(' ', pad));
    out.push_str(DIGEST_TITLES[digest_index]);
    out.push_str(&h.digest_string(digest_index));
    out.push('\n');
}

/// PrintHashStat.
pub fn print_hash_stat(out: &mut String, hb: &HashBundle) {
    for h in &hb.hashers {
        print_sum(out, h, INDEX_DATA_SUM);
        if hb.num_files != 1 || hb.num_dirs != 0 {
            print_sum(out, h, INDEX_NAMES_SUM);
        }
        if hb.num_alt_streams != 0 {
            print_sum(out, h, INDEX_STREAMS_SUM);
        }
        out.push('\n');
    }
}

impl DirItemsUi for HashCallbackConsole {
    fn scan_error(&self, path: &str, error: &std::io::Error) -> Result<()> {
        self.scan_errors.lock().unwrap().add(path, error);
        let mut p = self.base.percent.lock().unwrap();
        self.base.close_percents_and_flush(&mut p);
        if let Some(se) = self.base.se {
            self.base.err(&format!("\nWARNING: {}\n{}\n\n", io_error_text(error), se.normalize_path(path)));
        }
        Ok(())
    }
    fn scan_progress(&self, stat: &DirItemsStat, path: &str, is_dir: bool) -> Result<()> {
        let mut p = self.base.percent.lock().unwrap();
        if ConsoleBase::need_percents(&p) {
            p.st.files = stat.num_dirs + stat.num_files + stat.num_alt_streams;
            p.st.completed = stat.total_bytes();
            let mut n = path.to_string();
            if is_dir && !n.ends_with('/') {
                n.push('/');
            }
            p.st.file_name = n;
            p.print();
        }
        check_break2()
    }
}

impl HashUi for HashCallbackConsole {
    fn start_scanning(&self) -> Result<()> {
        if self.print_headers {
            so_write(self.base.so, "Scanning\n");
        }
        let mut p = self.base.percent.lock().unwrap();
        if ConsoleBase::need_percents(&p) {
            p.st.clear_cur_state();
            p.st.command = "Scan".into();
        }
        check_break2()
    }
    fn finish_scanning(&self, stat: &DirItemsStat) -> Result<()> {
        let mut p = self.base.percent.lock().unwrap();
        if ConsoleBase::need_percents(&p) {
            p.close_print(true);
            p.st.clear_cur_state();
        }
        if self.print_headers
            && let Some(so) = self.base.so
        {
            let mut s = String::new();
            print_dir_items_stat(&mut s, stat);
            s.push_str("\n\n");
            so.write_str(&s);
        }
        check_break2()
    }
    fn set_total(&self, size: u64) -> Result<()> {
        let mut p = self.base.percent.lock().unwrap();
        if ConsoleBase::need_percents(&p) {
            p.st.total = size;
            p.print();
        }
        check_break2()
    }
    fn set_completed(&self, completed: u64) -> Result<()> {
        let mut p = self.base.percent.lock().unwrap();
        if ConsoleBase::need_percents(&p) {
            p.st.completed = completed;
            p.print();
        }
        check_break2()
    }
    fn check_break(&self) -> Result<()> {
        check_break2()
    }
    fn before_first_file(&self, hb: &HashBundle) -> Result<()> {
        if self.print_headers
            && let Some(so) = self.base.so
        {
            let mut p = self.base.percent.lock().unwrap();
            self.base.close_percents_for_so(&mut p);
            let mut s = String::new();
            for c in self.fields().chars() {
                match c {
                    'h' => {
                        for h in &hb.hashers {
                            add_space(&mut s);
                            let w = column_width(h.digest_size);
                            s.push_str(&format!("{:<w$}", h.name));
                        }
                    }
                    's' => {
                        add_space(&mut s);
                        s.push_str(&format!("{:>SIZE_FIELD_LEN$}", "Size"));
                    }
                    'n' => {
                        add_spaces_before_name(&mut s);
                        s.push_str("Name");
                    }
                    _ => {}
                }
            }
            s.push('\n');
            s.push_str(&self.separator_line(&hb.hashers));
            so.write_str(&s);
        }
        check_break2()
    }
    fn get_stream(&self, name: &str, is_folder: bool) -> Result<()> {
        let mut n = name.to_string();
        if is_folder && !n.ends_with('/') {
            n.push('/');
        }
        *self.file_name.lock().unwrap() = n;
        let mut p = self.base.percent.lock().unwrap();
        if ConsoleBase::need_percents(&p) {
            if self.print_name_in_percents {
                p.st.file_name = name.into();
            }
            p.print();
        }
        check_break2()
    }
    fn open_file_error(&self, path: &str, error: &std::io::Error) -> Result<()> {
        self.failed_files.lock().unwrap().add(path, error);
        let mut p = self.base.percent.lock().unwrap();
        self.base.close_percents_and_flush(&mut p);
        if let Some(se) = self.base.se {
            self.base.err(&format!("\nWARNING: {}\n{}\n\n", io_error_text(error), se.normalize_path(path)));
        }
        Ok(())
    }
    fn set_operation_result(&self, file_size: u64, hb: &HashBundle, show_hash: bool) -> Result<()> {
        if let Some(so) = self.base.so {
            let name = self.file_name.lock().unwrap().clone();
            let s = if name.is_empty() { "[Content]".to_string() } else { so.normalize_path(&name) };
            let mut p = self.base.percent.lock().unwrap();
            self.base.close_percents_for_so(&mut p);
            let mut line = self.result_line(file_size, &hb.hashers, INDEX_CURRENT, show_hash, &s);
            line.push('\n');
            so.write_str(&line);
        }
        let mut p = self.base.percent.lock().unwrap();
        if ConsoleBase::need_percents(&p) {
            p.st.files += 1;
            p.print();
        }
        check_break2()
    }
    fn after_last_file(&self, hb: &HashBundle) -> Result<()> {
        self.close_percents2();
        if self.print_headers
            && let Some(so) = self.base.so
        {
            let mut s = self.separator_line(&hb.hashers);
            s.push_str(&self.result_line(hb.files_size, &hb.hashers, INDEX_DATA_SUM, true, ""));
            s.push_str("\n\n");
            if hb.num_files != 1 || hb.num_dirs != 0 {
                if hb.num_dirs != 0 {
                    s.push_str(&format!("Folders: {}\n", hb.num_dirs));
                }
                s.push_str(&format!("Files: {}\n", hb.num_files));
            }
            s.push_str(&format!("Size: {}\n", hb.files_size));
            if hb.num_alt_streams != 0 {
                s.push_str(&format!("Alternate streams: {}\n", hb.num_alt_streams));
                s.push_str(&format!("Alternate streams size: {}\n", hb.alt_streams_size));
            }
            s.push('\n');
            print_hash_stat(&mut s, hb);
            so.write_str(&s);
        }
        Ok(())
    }
}
