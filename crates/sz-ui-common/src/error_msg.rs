//! Port of 7z2606-src/CPP/Windows/ErrorMsg.cpp (posix branch): error code to message text.

use std::io;
use sz_core::SzError;

/// MyFormatMessage for an OS error: "errno=2 : No such file or directory".
pub fn io_error_text(e: &io::Error) -> String {
    match e.raw_os_error() {
        Some(n) => {
            let s = io::Error::from_raw_os_error(n).to_string();
            let suffix = format!(" (os error {n})");
            let s = s.strip_suffix(&suffix).unwrap_or(&s).to_string();
            format!("errno={n} : {s}")
        }
        None => e.to_string(),
    }
}

/// MyFormatMessage for an HRESULT-like engine error.
pub fn sz_error_text(e: &SzError) -> String {
    match e {
        SzError::Io(io) => io_error_text(io),
        SzError::Unsupported(_) => "E_NOTIMPL : Not implemented".into(),
        SzError::Aborted => "E_ABORT : Operation aborted".into(),
        SzError::OutOfMemory => "E_OUTOFMEMORY : Can't allocate required memory".into(),
        SzError::InvalidArg(_) => "E_INVALIDARG : One or more arguments are invalid".into(),
        SzError::Other(s) if s == "E_FAIL" || s.is_empty() => "E_FAIL : Unspecified error".into(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn errno_text() {
        let e = io::Error::from_raw_os_error(2);
        assert_eq!(io_error_text(&e), "errno=2 : No such file or directory");
    }
}
