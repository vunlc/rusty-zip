//! Error and operation-result types (port of the HRESULT / NOperationResult conventions
//! from 7z2606-src/CPP/7zip/Archive/IArchive.h).

use std::fmt;
use std::io;

/// Errors raised by the engine. Mirrors the HRESULTs 7-Zip uses (S_FALSE = data error,
/// E_NOTIMPL = unsupported, E_ABORT = aborted, ...).
#[derive(Debug)]
pub enum SzError {
    /// Method / feature not supported (E_NOTIMPL, kUnsupportedMethod).
    Unsupported(String),
    /// Corrupt compressed data (S_FALSE / kDataError).
    Data(String),
    /// CRC or other checksum mismatch.
    Crc,
    /// Wrong password (detected by verifier or auth code).
    WrongPassword,
    /// Unexpected end of input data.
    UnexpectedEnd,
    /// Not an archive of the expected type (kIsNotArc).
    NotArchive,
    /// Archive header is damaged.
    Headers(String),
    /// User cancelled (E_ABORT).
    Aborted,
    /// Invalid argument / property (E_INVALIDARG).
    InvalidArg(String),
    /// Out of memory or memory limit exceeded (E_OUTOFMEMORY).
    OutOfMemory,
    /// IO failure.
    Io(io::Error),
    /// Anything else.
    Other(String),
}

pub type Result<T> = std::result::Result<T, SzError>;

impl fmt::Display for SzError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SzError::Unsupported(s) if s.is_empty() => f.write_str("Unsupported method"),
            SzError::Unsupported(s) => write!(f, "Unsupported: {s}"),
            SzError::Data(s) if s.is_empty() => f.write_str("Data error"),
            SzError::Data(s) => write!(f, "Data error: {s}"),
            SzError::Crc => f.write_str("CRC Failed"),
            SzError::WrongPassword => f.write_str("Wrong password"),
            SzError::UnexpectedEnd => f.write_str("Unexpected end of data"),
            SzError::NotArchive => f.write_str("Cannot open the file as archive"),
            SzError::Headers(s) => write!(f, "Headers Error {s}"),
            SzError::Aborted => f.write_str("Operation was cancelled"),
            SzError::InvalidArg(s) => write!(f, "Invalid argument: {s}"),
            SzError::OutOfMemory => f.write_str("Can't allocate required memory"),
            SzError::Io(e) => write!(f, "{e}"),
            SzError::Other(s) => f.write_str(s),
        }
    }
}

impl std::error::Error for SzError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            SzError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for SzError {
    fn from(e: io::Error) -> Self {
        // Allow errors to be tunnelled through io::Read/Write implementations.
        if e.kind() == io::ErrorKind::Other {
            if let Some(inner) = e.get_ref() {
                if let Some(t) = inner.downcast_ref::<TunnelError>() {
                    return t.to_sz();
                }
            }
        }
        if e.kind() == io::ErrorKind::UnexpectedEof {
            return SzError::UnexpectedEnd;
        }
        SzError::Io(e)
    }
}

impl From<SzError> for io::Error {
    fn from(e: SzError) -> Self {
        match e {
            SzError::Io(e) => e,
            other => io::Error::other(TunnelError::from_sz(&other)),
        }
    }
}

/// Carries an [`SzError`] through `std::io` traits without losing its kind.
#[derive(Debug, Clone)]
struct TunnelError {
    kind: u8,
    msg: String,
}

impl TunnelError {
    fn from_sz(e: &SzError) -> Self {
        let (kind, msg) = match e {
            SzError::Unsupported(s) => (0, s.clone()),
            SzError::Data(s) => (1, s.clone()),
            SzError::Crc => (2, String::new()),
            SzError::WrongPassword => (3, String::new()),
            SzError::UnexpectedEnd => (4, String::new()),
            SzError::NotArchive => (5, String::new()),
            SzError::Headers(s) => (6, s.clone()),
            SzError::Aborted => (7, String::new()),
            SzError::InvalidArg(s) => (8, s.clone()),
            SzError::OutOfMemory => (9, String::new()),
            SzError::Io(e) => (10, e.to_string()),
            SzError::Other(s) => (11, s.clone()),
        };
        TunnelError { kind, msg }
    }
    fn to_sz(&self) -> SzError {
        let m = self.msg.clone();
        match self.kind {
            0 => SzError::Unsupported(m),
            1 => SzError::Data(m),
            2 => SzError::Crc,
            3 => SzError::WrongPassword,
            4 => SzError::UnexpectedEnd,
            5 => SzError::NotArchive,
            6 => SzError::Headers(m),
            7 => SzError::Aborted,
            8 => SzError::InvalidArg(m),
            9 => SzError::OutOfMemory,
            10 => SzError::Io(io::Error::other(m)),
            _ => SzError::Other(m),
        }
    }
}

impl fmt::Display for TunnelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_sz())
    }
}
impl std::error::Error for TunnelError {}

/// Per-item extraction result (NArchive::NExtract::NOperationResult).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum OpResult {
    Ok = 0,
    UnsupportedMethod = 1,
    DataError = 2,
    CrcError = 3,
    Unavailable = 4,
    UnexpectedEnd = 5,
    DataAfterEnd = 6,
    IsNotArc = 7,
    HeadersError = 8,
    WrongPassword = 9,
}

impl OpResult {
    /// Maps an error raised while decoding an item to the item's result.
    /// Returns `None` for errors that must abort the whole operation (IO, abort).
    pub fn from_error(e: &SzError) -> Option<OpResult> {
        Some(match e {
            SzError::Unsupported(_) => OpResult::UnsupportedMethod,
            SzError::Data(_) => OpResult::DataError,
            SzError::Crc => OpResult::CrcError,
            SzError::WrongPassword => OpResult::WrongPassword,
            SzError::UnexpectedEnd => OpResult::UnexpectedEnd,
            SzError::NotArchive => OpResult::IsNotArc,
            SzError::Headers(_) => OpResult::HeadersError,
            _ => return None,
        })
    }

    /// Message text as 7-Zip shows it (resource strings IDS_EXTRACT_MSG_*).
    pub fn message(self, encrypted: bool) -> &'static str {
        match (self, encrypted) {
            (OpResult::Ok, _) => "",
            (OpResult::UnsupportedMethod, _) => "Unsupported compression method",
            (OpResult::DataError, false) => "Data error",
            (OpResult::DataError, true) => "Data error in encrypted file. Wrong password?",
            (OpResult::CrcError, false) => "CRC failed",
            (OpResult::CrcError, true) => "CRC failed in encrypted file. Wrong password?",
            (OpResult::Unavailable, _) => "Unavailable data",
            (OpResult::UnexpectedEnd, _) => "Unexpected end of data",
            (OpResult::DataAfterEnd, _) => "There are some data after the end of the payload data",
            (OpResult::IsNotArc, _) => "Is not archive",
            (OpResult::HeadersError, _) => "Headers Error",
            (OpResult::WrongPassword, _) => "Wrong password",
        }
    }
}

/// Archive-level error flags (kpv_ErrorFlags_*).
pub mod error_flags {
    pub const IS_NOT_ARC: u32 = 1 << 0;
    pub const HEADERS_ERROR: u32 = 1 << 1;
    pub const ENCRYPTED_HEADERS_ERROR: u32 = 1 << 2;
    pub const UNAVAILABLE_START: u32 = 1 << 3;
    pub const UNCONFIRMED_START: u32 = 1 << 4;
    pub const UNEXPECTED_END: u32 = 1 << 5;
    pub const DATA_AFTER_END: u32 = 1 << 6;
    pub const UNSUPPORTED_METHOD: u32 = 1 << 7;
    pub const UNSUPPORTED_FEATURE: u32 = 1 << 8;
    pub const DATA_ERROR: u32 = 1 << 9;
    pub const CRC_ERROR: u32 = 1 << 10;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tunnel_roundtrip() {
        let io: io::Error = SzError::WrongPassword.into();
        let back: SzError = io.into();
        assert!(matches!(back, SzError::WrongPassword));
        let io: io::Error = SzError::Data("x".into()).into();
        assert!(matches!(SzError::from(io), SzError::Data(m) if m == "x"));
    }
}
