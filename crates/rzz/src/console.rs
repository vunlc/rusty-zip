//! Port of 7z2606-src/CPP/Common/StdOutStream.cpp, 7z2606-src/CPP/7zip/UI/Console/PercentPrinter.cpp,
//! UserInputUtils.cpp and ConsoleClose.cpp.
//!
//! ConsoleClose: SIGINT (Ctrl+C) and SIGTERM handlers count breaks (`signal()` via libc FFI,
//! as 7-Zip does). The long-running loops poll `test_break_signal()` and stop with
//! `Aborted` ("Break signaled", exit code 255); the archive being written is deleted. The
//! second signal does nothing more; the third (kBreakAbortThreshold) calls `exit(EXIT_FAILURE)`.

use std::io::{self, BufRead, Write};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use sz_ui_common::archive_cmdline::BoolPair;

static BREAK_COUNTER: AtomicU32 = AtomicU32::new(0);
/// kBreakAbortThreshold.
const BREAK_ABORT_THRESHOLD: u32 = 3;

const SIGINT: i32 = 2;
const SIGTERM: i32 = 15;
/// SIG_ERR = (void (*)(int))-1.
const SIG_ERR: usize = usize::MAX;

unsafe extern "C" {
    /// `sighandler_t signal(int, sighandler_t)`; handlers are passed as addresses.
    fn signal(sig: i32, handler: usize) -> usize;
    fn exit(code: i32) -> !;
}

/// HandlerRoutine: only an atomic increment (async-signal-safe), and `exit(EXIT_FAILURE)` on the
/// third signal like 7-Zip.
extern "C" fn handler_routine(_sig: i32) {
    if BREAK_COUNTER.fetch_add(1, Ordering::SeqCst) + 1 < BREAK_ABORT_THRESHOLD {
        return;
    }
    // SAFETY: 7-Zip calls exit(EXIT_FAILURE) from its handler at this point; the process ends.
    unsafe { exit(1) }
}

/// CCtrlHandlerSetter: installs the SIGINT / SIGTERM handlers; restores the previous ones on drop.
pub struct CtrlHandlerSetter {
    memo_sig_int: usize,
    memo_sig_term: usize,
}

impl CtrlHandlerSetter {
    pub fn new() -> Result<Self, &'static str> {
        let h = handler_routine as extern "C" fn(i32) as usize;
        // SAFETY: `h` is a valid `extern "C" fn(int)` that lives for the whole program; signal()
        // only swaps the disposition.
        let memo_sig_int = unsafe { signal(SIGINT, h) };
        if memo_sig_int == SIG_ERR {
            return Err("SetConsoleCtrlHandler fails (SIGINT)");
        }
        // SAFETY: as above.
        let memo_sig_term = unsafe { signal(SIGTERM, h) };
        if memo_sig_term == SIG_ERR {
            return Err("SetConsoleCtrlHandler fails (SIGTERM)");
        }
        Ok(CtrlHandlerSetter { memo_sig_int, memo_sig_term })
    }
}

impl Drop for CtrlHandlerSetter {
    fn drop(&mut self) {
        // SAFETY: restores the dispositions signal() returned in `new`.
        unsafe {
            signal(SIGINT, self.memo_sig_int);
            signal(SIGTERM, self.memo_sig_term);
        }
    }
}

/// NConsoleClose::TestBreakSignal.
pub fn test_break_signal() -> bool {
    BREAK_COUNTER.load(Ordering::Relaxed) != 0
}

pub fn check_break2() -> sz_core::Result<()> {
    if test_break_signal() { Err(sz_core::SzError::Aborted) } else { Ok(()) }
}

/// CStdOutStream (stdout is buffered and flushed explicitly; stderr is written through).
pub struct StdOutStream {
    is_err: bool,
    buf: Mutex<Vec<u8>>,
    pub is_terminal_mode: AtomicBool,
    slash_def: AtomicBool,
    slash_val: AtomicBool,
}

const BUF_LIMIT: usize = 1 << 16;

impl StdOutStream {
    const fn new(is_err: bool) -> Self {
        StdOutStream {
            is_err,
            buf: Mutex::new(Vec::new()),
            is_terminal_mode: AtomicBool::new(false),
            slash_def: AtomicBool::new(false),
            slash_val: AtomicBool::new(true),
        }
    }

    pub fn set_list_path_separator_slash(&self, bp: BoolPair) {
        self.slash_def.store(bp.def, Ordering::Relaxed);
        self.slash_val.store(bp.val, Ordering::Relaxed);
    }

    pub fn write_str(&self, s: &str) {
        self.write_bytes(s.as_bytes());
    }

    pub fn write_bytes(&self, b: &[u8]) {
        let mut g = self.buf.lock().unwrap();
        g.extend_from_slice(b);
        if self.is_err || g.len() >= BUF_LIMIT {
            Self::flush_buf(self.is_err, &mut g);
        }
    }

    fn flush_buf(is_err: bool, g: &mut Vec<u8>) {
        if g.is_empty() {
            return;
        }
        if is_err {
            let mut e = io::stderr().lock();
            let _ = e.write_all(g);
            let _ = e.flush();
        } else {
            let mut o = io::stdout().lock();
            let _ = o.write_all(g);
            let _ = o.flush();
        }
        g.clear();
    }

    pub fn flush(&self) {
        let mut g = self.buf.lock().unwrap();
        Self::flush_buf(self.is_err, &mut g);
    }

    /// Normalize_UString: replaces characters that are dangerous for a terminal.
    pub fn normalize(&self, s: &str) -> String {
        if self.is_terminal_mode.load(Ordering::Relaxed) {
            s.chars().map(|c| if is_dangerous_terminal_char(c) { '_' } else { c }).collect()
        } else {
            s.replace('\n', "_")
        }
    }

    /// Normalize_UString_Path.
    pub fn normalize_path(&self, s: &str) -> String {
        if self.slash_def.load(Ordering::Relaxed) && !self.slash_val.load(Ordering::Relaxed) {
            return self.normalize(&s.replace('/', "\\"));
        }
        self.normalize(s)
    }
}

fn is_dangerous_terminal_char(c: char) -> bool {
    let c = c as u32;
    if c < 0x20 {
        return true;
    }
    if c < 0x7F {
        return false;
    }
    if c < 0x9F + 1 {
        return true;
    }
    if c < 0x202A {
        return false;
    }
    if c < 0x202E + 1 {
        return true;
    }
    if c < 0x2066 {
        return false;
    }
    c < 0x2069 + 1
}

pub static G_STD_OUT: StdOutStream = StdOutStream::new(false);
pub static G_STD_ERR: StdOutStream = StdOutStream::new(true);

/// Output stream selection (`-bso`, `-bse`, `-bsp`): None = disabled.
pub type So = Option<&'static StdOutStream>;

pub fn stream_for(num: u32) -> So {
    match num {
        1 => Some(&G_STD_OUT),
        2 => Some(&G_STD_ERR),
        _ => None,
    }
}

/// Print_UInt64_and_String.
pub fn print_u64_and_string(s: &mut String, val: u64, name: &str) {
    s.push_str(&val.to_string());
    s.push(' ');
    s.push_str(name);
}

/// PrintSize_bytes_Smart.
pub fn print_size_bytes_smart(s: &mut String, val: u64) {
    print_u64_and_string(s, val, "bytes");
    if val == 0 {
        return;
    }
    let (num_bits, c) = if val >= (10u64 << 30) {
        (30, 'G')
    } else if val >= (10u64 << 20) {
        (20, 'M')
    } else {
        (10, 'K')
    };
    s.push_str(" (");
    print_u64_and_string(s, (val + (1u64 << num_bits) - 1) >> num_bits, &format!("{c}iB"));
    s.push(')');
}

/// Print_DirItemsStat.
pub fn print_dir_items_stat(s: &mut String, st: &sz_ui_common::ui::DirItemsStat) {
    if st.num_dirs != 0 {
        print_u64_and_string(s, st.num_dirs, if st.num_dirs == 1 { "folder" } else { "folders" });
        s.push_str(", ");
    }
    print_u64_and_string(s, st.num_files, if st.num_files == 1 { "file" } else { "files" });
    s.push_str(", ");
    print_size_bytes_smart(s, st.files_size);
    if st.num_alt_streams != 0 {
        s.push('\n');
        print_u64_and_string(s, st.num_alt_streams, "alternate streams");
        s.push_str(", ");
        print_size_bytes_smart(s, st.alt_streams_size);
    }
}

/// CPercentPrinterState.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PercentPrinterState {
    pub completed: u64,
    pub total: u64,
    pub files: u64,
    pub command: String,
    pub file_name: String,
}

impl PercentPrinterState {
    pub fn new() -> Self {
        PercentPrinterState { total: u64::MAX, ..Default::default() }
    }
    pub fn clear_cur_state(&mut self) {
        *self = Self::new();
    }
}

const PERCENTS_SIZE: usize = 4;

/// CPercentPrinter.
pub struct PercentPrinter {
    pub st: PercentPrinterState,
    pub so: So,
    pub disable_print: bool,
    pub need_flush: bool,
    pub max_len: usize,
    tick_step: u128,
    prev_tick: Option<std::time::Instant>,
    printed_string: String,
    printed_state: PercentPrinterState,
    printed_percents: String,
}

impl Default for PercentPrinter {
    fn default() -> Self {
        PercentPrinter {
            st: PercentPrinterState::new(),
            so: None,
            disable_print: false,
            need_flush: true,
            max_len: 80 - 1,
            tick_step: 200,
            prev_tick: None,
            printed_string: String::new(),
            printed_state: PercentPrinterState::new(),
            printed_percents: String::new(),
        }
    }
}

impl PercentPrinter {
    pub fn close_print(&mut self, need_flush: bool) {
        let Some(so) = self.so else { return };
        let num = self.printed_string.chars().count();
        if num != 0 {
            let mut t = String::with_capacity(num * 3);
            t.extend(std::iter::repeat_n('\u{8}', num));
            t.extend(std::iter::repeat_n(' ', num));
            t.extend(std::iter::repeat_n('\u{8}', num));
            so.write_str(&t);
        }
        if need_flush {
            so.flush();
        }
        self.printed_string.clear();
    }

    fn get_percents(&self) -> String {
        let st = &self.st;
        let (val, c) = if st.total == u64::MAX || (st.total == 0 && st.completed != 0) {
            (st.completed >> 20, 'M')
        } else if st.total != 0 {
            ((st.completed as u128 * 100 / st.total as u128) as u64, '%')
        } else {
            (0, '%')
        };
        let s = format!("{val}{c}");
        format!("{s:>PERCENTS_SIZE$}")
    }

    pub fn print(&mut self) {
        if self.disable_print {
            return;
        }
        let Some(so) = self.so else { return };
        let now = std::time::Instant::now();
        let mut only_percents_changed = false;
        if !self.printed_string.is_empty() {
            if let Some(prev) = self.prev_tick
                && now.duration_since(prev).as_millis() < self.tick_step
            {
                return;
            }
            let st = &self.st;
            let p = &self.printed_state;
            if p.command == st.command && p.file_name == st.file_name && p.files == st.files {
                if p.total == st.total && p.completed == st.completed {
                    return;
                }
                only_percents_changed = true;
            }
        }
        let mut s = self.get_percents();
        if only_percents_changed && s == self.printed_percents {
            return;
        }
        self.printed_percents = s.clone();
        if self.st.files != 0 {
            s.push(' ');
            s.push_str(&self.st.files.to_string());
        }
        if !self.st.command.is_empty() {
            s.push(' ');
            s.push_str(&self.st.command);
        }
        let s_len = s.chars().count();
        if !self.st.file_name.is_empty() && s_len < self.max_len {
            s.push(' ');
            let s_len = s_len + 1;
            let mut temp = so.normalize_path(&self.st.file_name);
            if s_len + temp.chars().count() > self.max_len {
                let name: Vec<char> = self.st.file_name.chars().collect();
                let mut len = name.len();
                loop {
                    if len == 0 {
                        break;
                    }
                    let delta = (len / 8).max(1);
                    len -= delta;
                    let mut t: Vec<char> = name.clone();
                    t.drain(len / 2..len / 2 + (name.len() - len));
                    let mid: Vec<char> = " . ".chars().collect();
                    t.splice(len / 2..len / 2, mid);
                    temp = so.normalize_path(&t.iter().collect::<String>());
                    if s_len + temp.chars().count() <= self.max_len {
                        break;
                    }
                }
                if len == 0 {
                    temp.clear();
                }
            }
            s.push_str(&temp);
        }
        if self.printed_string != s {
            self.close_print(false);
            so.write_str(&s);
            if self.need_flush {
                so.flush();
            }
            self.printed_string = s;
        }
        self.printed_state = self.st.clone();
        self.prev_tick = Some(now);
    }
}

/// NUserAnswerMode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserAnswer {
    Yes,
    No,
    YesAll,
    NoAll,
    AutoRenameAll,
    Quit,
    Eof,
    Error,
}

fn read_line() -> Option<(String, bool)> {
    let mut s = String::new();
    match io::stdin().lock().read_line(&mut s) {
        Ok(0) => Some((String::new(), true)),
        Ok(_) => {
            let eof = !s.ends_with('\n');
            while s.ends_with('\n') || s.ends_with('\r') {
                s.pop();
            }
            Some((s, eof))
        }
        Err(_) => None,
    }
}

/// ScanUserYesNoAllQuit.
pub fn scan_user_yes_no_all_quit(so: So) -> UserAnswer {
    if let Some(so) = so {
        so.write_str("? ");
    }
    loop {
        if let Some(so) = so {
            so.write_str("(Y)es / (N)o / (A)lways / (S)kip all / A(u)to rename all / (Q)uit? ");
            so.flush();
        }
        let Some((line, eof)) = read_line() else { return UserAnswer::Error };
        let t = line.trim();
        if t.is_empty() && eof {
            return UserAnswer::Eof;
        }
        if t.chars().count() == 1 {
            match t.chars().next().unwrap().to_ascii_lowercase() {
                'y' => return UserAnswer::Yes,
                'n' => return UserAnswer::No,
                'a' => return UserAnswer::YesAll,
                's' => return UserAnswer::NoAll,
                'u' => return UserAnswer::AutoRenameAll,
                'q' => return UserAnswer::Quit,
                _ => {}
            }
        }
    }
}

/// GetPassword_HRESULT. The password is echoed (posix build of 7-Zip does the same).
pub fn get_password(so: So) -> sz_core::Result<String> {
    if let Some(so) = so {
        so.write_str("\nEnter password:");
        so.flush();
    }
    G_STD_OUT.flush();
    let r = read_line();
    if let Some(so) = so {
        so.write_str("\n");
        so.flush();
    }
    match r {
        None => Err(sz_core::SzError::InvalidArg("password".into())),
        Some((p, eof)) => {
            if eof && p.is_empty() {
                return Err(sz_core::SzError::Aborted);
            }
            Ok(p)
        }
    }
}
