//! Port of 7z2606-src/CPP/7zip/UI/Console/OpenCallbackConsole.cpp and ExtractCallbackConsole.cpp
//! as built for SFXCon (Z7_SFX; LogLevel 0, one archive).
//!
//! The C++ classes guard their state with a global critical section (MT_LOCK); here the state
//! lives in `Mutex`es so the callback can be shared (`Sync`) with the extraction engine.

use crate::console::{
    G_STD_OUT, PercentPrinter, So, UserAnswer, check_break2, get_password, print_size_bytes_smart, scan_user_yes_no_all_quit,
};
use crate::list::{print_error_flags, print_open_archive_error, print_open_archive_props};
use std::sync::Mutex;
use sz_core::{AskMode, OpResult, Result, SzError};
use sz_ui_common::error_msg::sz_error_text;
use sz_ui_common::load_codecs::Codecs;
use sz_ui_common::open_archive::{Arc, ArchiveLink};
use sz_ui_common::prop_id_utils::{TIMESTAMP_PRINT_LEVEL_SEC, convert_utc_file_time_to_string2};
use sz_ui_common::ui::{ExtractUi, OpenUi, OverwriteAnswer, OverwriteFileInfo};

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

/// CCallbackConsoleBase: output streams and the percent printer.
pub struct ConsoleBase {
    pub so: So,
    pub se: So,
    pub percent: Mutex<PercentPrinter>,
}

impl ConsoleBase {
    /// Init(outStream, errorStream, percentStream, disablePercents).
    pub fn new(so: So, se: So, percent_stream: So, disable_percents: bool) -> Self {
        let mut p = PercentPrinter::default();
        p.so = percent_stream;
        p.disable_print = disable_percents;
        if let Some(w) = std::env::var("COLUMNS").ok().and_then(|v| v.parse::<usize>().ok()) {
            p.max_len = w.saturating_sub(1);
        }
        ConsoleBase { so, se, percent: Mutex::new(p) }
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

    /// ClosePercentsAndFlush.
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

struct ExtractState {
    need_write_archive_path: bool,
    there_is_error_in_current: bool,
    there_is_warning_in_current: bool,
    num_file_errors_in_current: u64,
    total_files_defined: bool,
    total_bytes: u64,
}

/// Counters read by Main2 after the extraction.
#[derive(Default, Clone, Copy)]
pub struct ExtractCounters {
    pub num_cant_open_arcs: u64,
    pub num_arcs_with_error: u64,
    pub num_open_arc_errors: u64,
    pub num_file_errors: u64,
}

/// CExtractCallbackConsole (+ COpenCallbackConsole).
pub struct ExtractCallbackConsole<'a> {
    pub base: ConsoleBase,
    pub codecs: &'a Codecs,
    /// PasswordIsDefined / Password (`-p`).
    pub password: Mutex<Option<String>>,
    state: Mutex<ExtractState>,
    counters: Mutex<ExtractCounters>,
}

impl<'a> ExtractCallbackConsole<'a> {
    pub fn new(codecs: &'a Codecs, base: ConsoleBase, password: Option<String>) -> Self {
        ExtractCallbackConsole {
            base,
            codecs,
            password: Mutex::new(password),
            state: Mutex::new(ExtractState {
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

    /// PrepareOperation for one ask mode string (LogLevel 0: nothing is printed for the item;
    /// the percent line shows the item name).
    fn prepare_operation2(&self, name: &str, command: &str) -> Result<()> {
        let mut p = self.base.percent.lock().unwrap();
        if ConsoleBase::need_percents(&p) {
            p.st.command = command.into();
            p.st.file_name = name.into();
            p.print();
        }
        check_break2()
    }
}

/// SetExtractErrorMessage.
fn extract_error_message(op: OpResult, encrypted: bool) -> String {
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

impl OpenUi for ExtractCallbackConsole<'_> {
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
        let mut pw = self.password.lock().unwrap();
        if pw.is_none() {
            self.base.close_percents();
            *pw = Some(get_password(self.base.so)?);
        }
        Ok(pw.clone().unwrap())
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
            st.need_write_archive_path = true;
            st.there_is_error_in_current = false;
            st.there_is_warning_in_current = false;
            st.num_file_errors_in_current = 0;
        }
        check_break2()?;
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
        self.state.lock().unwrap().need_write_archive_path = true;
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
        let (mut ne, mut nw, mut efw) = (0u64, 0u64, false);
        for (level, arc) in link.arcs.iter().enumerate() {
            let er = &arc.error_info;
            let error_flags = er.get_error_flags();
            if error_flags != 0 || !er.error_message.is_empty() {
                if let Some(se) = self.base.se {
                    let mut s = String::from("\n");
                    if level != 0 {
                        s.push_str(&se.normalize_path(&arc.path));
                        s.push('\n');
                    }
                    if error_flags != 0 {
                        print_error_flags(&mut s, "ERRORS:", error_flags);
                    }
                    if !er.error_message.is_empty() {
                        s.push_str("ERRORS:\n");
                        s.push_str(&se.normalize(&er.error_message));
                        s.push('\n');
                    }
                    s.push('\n');
                    self.base.err(&s);
                }
                ne += (error_flags != 0) as u64 + (!er.error_message.is_empty()) as u64;
            }
            let warning_flags = er.get_warning_flags();
            if warning_flags != 0 || !er.warning_message.is_empty() {
                if let Some(so) = self.base.so {
                    let mut s = String::from("\n");
                    if level != 0 {
                        s.push_str(&so.normalize_path(&arc.path));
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
                if let Some(so) = self.base.so {
                    let mut s = String::new();
                    print_error_format_index_warning(&mut s, so, self.codecs, arc);
                    so.write_str(&s);
                }
                efw = true;
            }
        }
        {
            let mut c = self.counters.lock().unwrap();
            c.num_open_arc_errors += ne;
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
                drop(c);
                drop(st);
                self.base.err(&format!("\n{ERROR_PREFIX}{msg}\n"));
            }
        }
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
    fn prepare_read_external(&self, name: &str, _is_dir: bool) -> Result<()> {
        self.prepare_operation2(name, "H")
    }
    fn prepare_operation(&self, name: &str, _is_dir: bool, mode: AskMode, _position: Option<u64>) -> Result<()> {
        let s = match mode {
            AskMode::Extract => "-",
            AskMode::Test => "T",
            AskMode::Skip => ".",
        };
        self.prepare_operation2(name, s)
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
