//! Port of 7z2606-src/CPP/Common/StdOutStream.cpp, 7z2606-src/CPP/7zip/UI/Console/PercentPrinter.cpp,
//! UserInputUtils.cpp and ConsoleClose.cpp, as linked into SFXCon (7zCon.sfx).
//!
//! ConsoleClose: Ctrl+C keeps the default behaviour (immediate termination), like `rzz`.

use std::io::{self, BufRead, Write};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

static BREAK_COUNTER: AtomicU32 = AtomicU32::new(0);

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
}

const BUF_LIMIT: usize = 1 << 16;

impl StdOutStream {
    const fn new(is_err: bool) -> Self {
        StdOutStream { is_err, buf: Mutex::new(Vec::new()) }
    }

    pub fn write_str(&self, s: &str) {
        let mut g = self.buf.lock().unwrap();
        g.extend_from_slice(s.as_bytes());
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

    /// Normalize_UString (non-terminal mode: only '\n' is replaced).
    pub fn normalize(&self, s: &str) -> String {
        s.replace('\n', "_")
    }

    /// Normalize_UString_Path.
    pub fn normalize_path(&self, s: &str) -> String {
        self.normalize(s)
    }
}

pub static G_STD_OUT: StdOutStream = StdOutStream::new(false);
pub static G_STD_ERR: StdOutStream = StdOutStream::new(true);

/// Output stream selection: None = disabled.
pub type So = Option<&'static StdOutStream>;

/// Print_UInt64_and_String.
fn print_u64_and_string(s: &mut String, val: u64, name: &str) {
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

/// GetPassword_HRESULT. The password is echoed (the posix build of 7-Zip does the same).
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
