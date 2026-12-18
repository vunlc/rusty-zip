//! Port of 7z2606-src/CPP/7zip/Archive/Rar/{RarHandler, Rar5Handler, RarHeader, RarItem,
//! RarVol} (RAR 1.5 - 4.x and RAR 5 archive handlers).
//!
//! Registration: [`arc_infos`] returns the "Rar" (id 3) and "Rar5" (id 0xCC) formats in 7-Zip's
//! order. The decoders live in the `sz-rar` crate; crypto comes from `sz-crypto`.
//!
//! Extraction follows 7-Zip (sequential, solid-aware). Archives without solid items are
//! extracted in parallel when `ExtractCallback::allow_parallel()` allows it: every worker has
//! its own decoders and reads the packed data through `InStream::read_at`.

pub mod handler;
pub mod header;
pub mod item;
pub mod rar5_handler;
pub mod rar5_item;
pub mod vol;

pub use handler::RarHandler;
pub use rar5_handler::Rar5Handler;

use std::io::{self, Read, Write};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use sz_core::registry::arc_flags;
use sz_core::{ArcInfo, CoderProgress, ExtractCallback, InStreamRef, Result, SzError};

/// `NArchive::NRar` signature (RarHeader.h kMarker).
pub const RAR4_MARKER: [u8; 7] = [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00];
/// `NArchive::NRar5` signature.
pub const RAR5_MARKER: [u8; 8] = [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0];

static RAR4_SIGS: &[&[u8]] = &[&RAR4_MARKER];
static RAR5_SIGS: &[&[u8]] = &[&RAR5_MARKER];

fn create_rar4() -> Box<dyn sz_core::InArchive> {
    Box::new(RarHandler::new())
}

fn create_rar5() -> Box<dyn sz_core::InArchive> {
    Box::new(Rar5Handler::new())
}

/// REGISTER_ARC_I("Rar", "rar r00", NULL, 3, kMarker, 0, NArcInfoFlags::kFindSignature, NULL).
pub fn rar_arc_info() -> ArcInfo {
    ArcInfo {
        name: "Rar",
        ext: "rar r00",
        add_ext: "",
        id: 3,
        signatures: RAR4_SIGS,
        signature_offset: 0,
        flags: arc_flags::FIND_SIGNATURE,
        time_flags: 0,
        create: create_rar4,
        can_update: false,
        is_arc: None,
    }
}

/// REGISTER_ARC_I("Rar5", "rar r00", NULL, 0xCC, kMarker, 0, NArcInfoFlags::kFindSignature, NULL).
pub fn rar5_arc_info() -> ArcInfo {
    ArcInfo {
        name: "Rar5",
        ext: "rar r00",
        add_ext: "",
        id: 0xCC,
        signatures: RAR5_SIGS,
        signature_offset: 0,
        flags: arc_flags::FIND_SIGNATURE,
        time_flags: 0,
        create: create_rar5,
        can_update: false,
        is_arc: None,
    }
}

/// Both RAR formats, in 7-Zip's registration order (Rar, Rar5).
pub fn arc_infos() -> Vec<ArcInfo> {
    vec![rar_arc_info(), rar5_arc_info()]
}

// ---------------------------------------------------------------------------------------------
// Shared helpers

/// `FlagsToString` (Windows/PropVariantUtils.cpp).
pub(crate) fn flags_to_string(names: &[&str], mut flags: u32) -> String {
    let mut s = String::new();
    for (i, name) in names.iter().enumerate() {
        let flag = 1u32 << i;
        if flags & flag != 0 && !name.is_empty() {
            add_opt_spaced(&mut s, name);
            flags &= !flag;
        }
    }
    if flags != 0 {
        if !s.is_empty() {
            s.push(' ');
        }
        s.push_str(&format!("0x{flags:X}"));
    }
    s
}

/// `AString::Add_OptSpaced`.
pub(crate) fn add_opt_spaced(s: &mut String, t: &str) {
    if !s.is_empty() {
        s.push(' ');
    }
    s.push_str(t);
}

/// Sequential reader over an `InStream` (stands in for the seekable `IInStream` position).
pub(crate) struct PosReader<'a> {
    pub stream: &'a InStreamRef,
    pub pos: u64,
}

impl Read for PosReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.stream.read_at(self.pos, buf)?;
        self.pos += n as u64;
        Ok(n)
    }
}

/// `ReadStream`: reads as much as possible; returns the number of bytes read.
pub(crate) fn read_stream(r: &mut dyn Read, buf: &mut [u8]) -> io::Result<usize> {
    sz_core::stream::read_full(r, buf)
}

/// `FindSignatureInStream`: searches `signature` starting at `start`; returns its offset
/// relative to `start` or `None` (S_FALSE).
pub(crate) fn find_signature_in_stream(stream: &InStreamRef, start: u64, signature: &[u8], limit: Option<u64>) -> Result<Option<u64>> {
    let sig_size = signature.len();
    let mut r = PosReader { stream, pos: start };
    let mut first = vec![0u8; sig_size];
    if read_stream(&mut r, &mut first)? != sig_size {
        return Ok(None);
    }
    if first == signature {
        return Ok(Some(0));
    }
    const K_BUFFER_SIZE: usize = 1 << 16;
    let mut buffer = vec![0u8; K_BUFFER_SIZE];
    let mut num_prev = sig_size - 1;
    buffer[..num_prev].copy_from_slice(&first[1..]);
    let mut res_pos = 1u64;
    loop {
        if let Some(l) = limit
            && res_pos > l
        {
            return Ok(None);
        }
        loop {
            let n = r.read(&mut buffer[num_prev..])?;
            num_prev += n;
            if n == 0 {
                return Ok(None);
            }
            if num_prev >= sig_size {
                break;
            }
        }
        let num_tests = num_prev - sig_size + 1;
        let b = signature[0];
        let mut pos = 0;
        while pos < num_tests {
            match buffer[pos..num_tests].iter().position(|&x| x == b) {
                None => break,
                Some(k) => pos += k,
            }
            if &buffer[pos..pos + sig_size] == signature {
                return Ok(Some(res_pos + pos as u64));
            }
            pos += 1;
        }
        res_pos += num_tests as u64;
        num_prev -= num_tests;
        buffer.copy_within(num_tests..num_tests + num_prev, 0);
    }
}

/// `ReadZeroTail`: `(are_there_non_zeros, num_zeros)` from `pos`.
pub(crate) fn read_zero_tail(stream: &InStreamRef, pos: u64, max_size: u64) -> Result<(bool, u64)> {
    let mut r = PosReader { stream, pos };
    crate::mbr::handler_cont::read_zero_tail(&mut r, max_size)
}

/// Password provider used during extraction: asks the callback once and caches the answer.
/// `Ok(None)` means the callback has no password support (no ICryptoGetTextPassword).
pub(crate) struct PasswordCache<'a> {
    cb: &'a dyn ExtractCallback,
    cached: Mutex<Option<Option<String>>>,
}

impl<'a> PasswordCache<'a> {
    pub fn new(cb: &'a dyn ExtractCallback) -> Self {
        PasswordCache { cb, cached: Mutex::new(None) }
    }
    pub fn get(&self) -> Result<Option<String>> {
        let mut g = self.cached.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = g.as_ref() {
            return Ok(p.clone());
        }
        let p = match self.cb.password() {
            Ok(p) => Some(p),
            Err(SzError::WrongPassword) => None,
            Err(e) => return Err(e),
        };
        *g = Some(p.clone());
        Ok(p)
    }
}

/// Password truncated to `kPasswordLen_MAX` (127) UTF-16 units, as UTF-16LE bytes.
pub(crate) fn password_utf16le(p: &str) -> Vec<u8> {
    let mut v = Vec::new();
    for (i, c) in p.encode_utf16().enumerate() {
        if i >= 127 {
            break;
        }
        v.extend_from_slice(&c.to_le_bytes());
    }
    v
}

/// Password truncated to 127 UTF-16 units, converted to UTF-8 (RAR5).
pub(crate) fn password_utf8(p: &str) -> Vec<u8> {
    let u: Vec<u16> = p.encode_utf16().take(127).collect();
    String::from_utf16_lossy(&u).into_bytes()
}

/// HRESULT classes of a failed decoding: S_FALSE (data error) or E_NOTIMPL (unsupported).
pub(crate) enum DecodeFail {
    False,
    NotImpl,
}

/// Maps a decoder error to S_FALSE / E_NOTIMPL; other errors (IO, abort) are returned as `Err`.
pub(crate) fn classify_decode_error(e: SzError) -> Result<DecodeFail> {
    match e {
        SzError::Data(_) | SzError::Crc | SzError::UnexpectedEnd | SzError::Headers(_) => Ok(DecodeFail::False),
        SzError::Unsupported(_) => Ok(DecodeFail::NotImpl),
        SzError::Io(ref ioe) if ioe.kind() == io::ErrorKind::InvalidData => Ok(DecodeFail::False),
        e => Err(e),
    }
}

/// Progress of one item, relative to `base` (serial) or as deltas (parallel workers).
pub(crate) struct ItemProgress<'a> {
    pub cb: &'a dyn ExtractCallback,
    pub parallel: bool,
    pub base: u64,
    pub reported: AtomicU64,
}

impl<'a> ItemProgress<'a> {
    pub fn new(cb: &'a dyn ExtractCallback, parallel: bool, base: u64) -> Self {
        ItemProgress { cb, parallel, base, reported: AtomicU64::new(0) }
    }
    /// Reports the rest of `size` in parallel mode (after the item is done).
    pub fn finish(&self, size: u64) -> Result<()> {
        if self.parallel {
            let rep = self.reported.swap(size, Ordering::Relaxed);
            if size > rep {
                self.cb.add_completed(size - rep)?;
            }
        }
        Ok(())
    }
}

impl CoderProgress for ItemProgress<'_> {
    fn progress(&self, _in_size: u64, out_size: u64) -> Result<()> {
        if self.parallel {
            let prev = self.reported.swap(out_size, Ordering::Relaxed);
            if out_size > prev {
                self.cb.add_completed(out_size - prev)?;
            }
            self.cb.check_break()
        } else {
            self.cb.set_completed(self.base.wrapping_add(out_size))
        }
    }
}

/// `CCopyCoder::Code` with an optional output size limit.
pub(crate) fn copy_coder(
    input: &mut dyn Read,
    output: &mut dyn Write,
    out_size: Option<u64>,
    progress: Option<&dyn CoderProgress>,
    buf: &mut Vec<u8>,
) -> Result<()> {
    const K_BUF_SIZE: usize = 1 << 17;
    if buf.len() < K_BUF_SIZE {
        buf.resize(K_BUF_SIZE, 0);
    }
    let mut total = 0u64;
    loop {
        let mut cur = K_BUF_SIZE;
        if let Some(s) = out_size {
            let rem = s - total;
            if rem == 0 {
                break;
            }
            if (cur as u64) > rem {
                cur = rem as usize;
            }
        }
        let n = loop {
            match input.read(&mut buf[..cur]) {
                Ok(n) => break n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        };
        if n == 0 {
            break;
        }
        output.write_all(&buf[..n])?;
        total += n as u64;
        if let Some(p) = progress {
            p.progress(total, total)?;
        }
    }
    Ok(())
}

/// Number of worker threads for parallel extraction of non-solid archives.
pub(crate) fn num_workers(num_items: usize) -> usize {
    (crate::common::sys::number_of_processors().max(1) as usize).min(num_items)
}
