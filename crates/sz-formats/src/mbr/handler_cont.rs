//! Port of 7z2606-src/CPP/7zip/Archive/HandlerCont.{h,cpp} and ReadZeroTail from
//! CPP/7zip/Archive/Common/FindSignature.cpp.
//!
//! Two base "classes" of 7-Zip are mapped to free functions + small structs here:
//!
//! * `CHandlerCont` (containers whose items are plain byte ranges of the archive: MBR, GPT, APM,
//!   LVM, LP, AVB, ...): [`cont_extract`] and [`cont_get_stream`] driven by a
//!   `GetItem_ExtractInfo` closure.
//! * `CHandlerImg` (single-item disk images that expose a virtual stream: VHD, VHDX, VDI, VMDK,
//!   QCOW, Sparse): the handler builds an [`InStream`] for the virtual disk; [`img_extract`] copies
//!   it out, and [`ImgStreamFlags`] carries the `_stream_unavailData / _stream_unsupportedMethod /
//!   _stream_dataError` flags that the virtual stream sets while reading. [`get_img_ext`] is
//!   `GetImgExt` (kpidExtension of the single item: "gpt", "mbr", "ext" or `None` = "img").

use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use sz_core::stream::SubInStream;
use sz_core::{AskMode, ExtractCallback, InStream, InStreamRef, IsArcResult, OpResult, Result, SzError};

/// Copy buffer size (CCopyCoder uses 1 << 17; a larger buffer is cheaper per syscall for images).
const COPY_BUF_SIZE: usize = 1 << 20;

/// `CHandlerCont::Extract`. `get_info(index)` is `GetItem_ExtractInfo`: returns
/// `(opRes, pos, size)`.
pub fn cont_extract(
    stream: &InStreamRef,
    num_items: u32,
    indices: Option<&[u32]>,
    test: bool,
    cb: &dyn ExtractCallback,
    get_info: &dyn Fn(u32) -> (OpResult, u64, u64),
) -> Result<()> {
    let all: Vec<u32>;
    let indices = match indices {
        Some(i) => i,
        None => {
            all = (0..num_items).collect();
            &all
        }
    };
    if indices.is_empty() {
        return Ok(());
    }
    let total: u64 = indices.iter().map(|&i| get_info(i).2).sum();
    cb.set_total(total);
    let mut buf = vec![0u8; COPY_BUF_SIZE];
    let mut in_size = 0u64;
    for &index in indices {
        cb.set_completed(in_size)?;
        let mode = if test { AskMode::Test } else { AskMode::Extract };
        let out = cb.get_stream(index, mode)?;
        let (mut op_res, pos, size) = get_info(index);
        if !test && out.is_none() {
            in_size += size;
            continue;
        }
        cb.prepare(index, mode)?;
        let mut out = out;
        if op_res == OpResult::Ok {
            let mut done = 0u64;
            let base = in_size;
            let r = copy_range(stream.as_ref(), pos, size, &mut buf, &mut out, &mut done, |d| cb.set_completed(base + d));
            match r {
                Ok(()) => {
                    if done != size {
                        op_res = if done < size { OpResult::UnexpectedEnd } else { OpResult::DataError };
                    }
                }
                Err(e) => match OpResult::from_error(&e) {
                    Some(r) => op_res = r,
                    None => return Err(e),
                },
            }
        }
        drop(out);
        in_size += size;
        cb.set_operation_result(index, op_res, false)?;
    }
    cb.set_completed(in_size)?;
    Ok(())
}

/// Copies `[pos, pos + size)` of `stream` to `out` (if any). Stops early at end of stream.
fn copy_range(
    stream: &dyn InStream,
    pos: u64,
    size: u64,
    buf: &mut [u8],
    out: &mut Option<Box<dyn std::io::Write + Send>>,
    done: &mut u64,
    mut progress: impl FnMut(u64) -> Result<()>,
) -> Result<()> {
    while *done < size {
        let n = (buf.len() as u64).min(size - *done) as usize;
        let got = stream.read_at(pos + *done, &mut buf[..n])?;
        if got == 0 {
            break;
        }
        if let Some(w) = out.as_mut() {
            w.write_all(&buf[..got])?;
        }
        *done += got as u64;
        progress(*done)?;
    }
    Ok(())
}

/// `CHandlerCont::GetStream`: a limited stream over `[pos, pos + size)`.
pub fn cont_get_stream(stream: &InStreamRef, info: (OpResult, u64, u64)) -> Result<Option<InStreamRef>> {
    let (res, pos, size) = info;
    if res != OpResult::Ok {
        return Ok(None);
    }
    Ok(Some(Arc::new(SubInStream::new(stream.clone(), pos, size))))
}

/// `CHandlerImg::_stream_*` flags, set by a virtual image stream during reads.
///
/// Convention (mirrors 7-Zip's `RINOK` in `CCopyCoder`): a virtual stream whose C++ `Read`
/// returns S_FALSE must return `Err(SzError::Data)` (the item then gets kDataError whatever the
/// flags say); when C++ `Read` returns S_OK with 0 bytes after setting a flag, return `Ok(0)`
/// with the flag set (the flag then decides the result). Shared between the
/// handler and the stream objects it hands out (`Arc`).
#[derive(Debug, Default)]
pub struct ImgStreamFlags {
    pub unavail_data: AtomicBool,
    pub unsupported_method: AtomicBool,
    pub data_error: AtomicBool,
    /// `Get_PackSizeProcessed` support: packed bytes consumed so far (for ratio progress).
    pub pack_size_processed: AtomicU64,
}

impl ImgStreamFlags {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
    /// ClearStreamVars.
    pub fn clear(&self) {
        self.unavail_data.store(false, Ordering::Relaxed);
        self.unsupported_method.store(false, Ordering::Relaxed);
        self.data_error.store(false, Ordering::Relaxed);
        self.pack_size_processed.store(0, Ordering::Relaxed);
    }
    pub fn set_unavail(&self) {
        self.unavail_data.store(true, Ordering::Relaxed);
    }
    pub fn set_unsupported(&self) {
        self.unsupported_method.store(true, Ordering::Relaxed);
    }
    pub fn set_data_error(&self) {
        self.data_error.store(true, Ordering::Relaxed);
    }
}

/// `CHandlerImg::Extract`. `img` is the result of the handler's `GetStream(0)`: `Ok(None)` is
/// S_FALSE (unsupported), `Err` with an item-level error maps to that result. `size` is `_size`.
pub fn img_extract(
    img: Result<Option<InStreamRef>>,
    size: u64,
    flags: &ImgStreamFlags,
    indices: Option<&[u32]>,
    test: bool,
    cb: &dyn ExtractCallback,
) -> Result<()> {
    if let Some(ind) = indices {
        if ind.is_empty() {
            return Ok(());
        }
        if ind.len() != 1 || ind[0] != 0 {
            return Err(SzError::InvalidArg("image archives have one item".into()));
        }
    }
    cb.set_total(size);
    let mode = if test { AskMode::Test } else { AskMode::Extract };
    let mut out = cb.get_stream(0, mode)?;
    if !test && out.is_none() {
        return Ok(());
    }
    cb.prepare(0, mode)?;
    flags.clear();
    let mut op_res = OpResult::DataError;
    match img {
        Ok(Some(s)) => {
            let mut buf = vec![0u8; COPY_BUF_SIZE];
            let mut done = 0u64;
            let r = copy_range(s.as_ref(), 0, size, &mut buf, &mut out, &mut done, |d| cb.set_completed(d));
            match r {
                Ok(()) => {
                    if done == size {
                        op_res = OpResult::Ok;
                    }
                    if flags.unavail_data.load(Ordering::Relaxed) {
                        op_res = OpResult::Unavailable;
                    } else if flags.unsupported_method.load(Ordering::Relaxed) {
                        op_res = OpResult::UnsupportedMethod;
                    } else if flags.data_error.load(Ordering::Relaxed) {
                        op_res = OpResult::DataError;
                    } else if done < size {
                        op_res = OpResult::UnexpectedEnd;
                    }
                }
                Err(e) => match OpResult::from_error(&e) {
                    // S_FALSE from Read -> kDataError (flags may refine it, as the C++ code checks
                    // hres first and only then the flags when hres == S_OK).
                    Some(r) => op_res = r,
                    None => return Err(e),
                },
            }
        }
        Ok(None) => op_res = OpResult::UnsupportedMethod,
        Err(e) => match OpResult::from_error(&e) {
            Some(OpResult::DataError) => op_res = OpResult::DataError,
            Some(r) => op_res = r,
            None => return Err(e),
        },
    }
    drop(out);
    cb.set_operation_result(0, op_res, false)
}

const GDP_SIGNATURE: [u8; 12] = *b"EFI PART\x00\x00\x01\x00";

/// `GetImgExt`: kpidExtension of the single item of an image handler.
pub fn get_img_ext(stream: &dyn InStream) -> Option<&'static str> {
    const HEADER_SIZE: usize = 2 << 12; // for 4 KB sector GPT
    let mut buf = vec![0u8; HEADER_SIZE];
    let processed = stream.read_full_at(0, &mut buf).ok()?;
    if processed >= HEADER_SIZE && buf[0x1FE] == 0x55 && buf[0x1FF] == 0xAA {
        let mut k = 1usize << 9;
        while k <= 1 << 12 {
            if buf[k..k + GDP_SIGNATURE.len()] == GDP_SIGNATURE {
                return Some("gpt");
            }
            k <<= 3;
        }
        return Some("mbr");
    }
    if crate::ext::is_arc_ext(&buf[..processed]) == IsArcResult::Yes {
        return Some("ext");
    }
    None
}

/// `ReadZeroTail`: returns `(are_there_non_zeros, num_zeros)`.
pub fn read_zero_tail(stream: &mut dyn Read, max_size: u64) -> Result<(bool, u64)> {
    let mut buf = [0u8; 1 << 11];
    let mut num_zeros = 0u64;
    loop {
        let size = loop {
            match stream.read(&mut buf) {
                Ok(n) => break n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        };
        if size == 0 {
            return Ok((false, num_zeros));
        }
        if let Some(i) = buf[..size].iter().position(|&b| b != 0) {
            return Ok((true, num_zeros + i as u64));
        }
        num_zeros += size as u64;
        if num_zeros > max_size {
            return Ok((false, num_zeros));
        }
    }
}

/// Helper for image handlers: a positional stream with interior state implemented by a closure-free
/// trait object. Image handlers implement this trait for their virtual disk reader and wrap it with
/// [`ImgStream`] to get an [`InStream`].
pub trait ImgRead: Send + Sync {
    /// Reads virtual disk bytes at `pos` (`pos < size`); may return fewer bytes than requested
    /// (but > 0 unless at end). Sets flags on soft errors like the C++ `Read` does.
    fn read_img(&self, pos: u64, buf: &mut [u8]) -> std::io::Result<usize>;
    /// Virtual disk size (`_size`).
    fn img_size(&self) -> u64;
}

/// Adapts an [`ImgRead`] to [`InStream`] (bounds reads to the virtual size).
pub struct ImgStream<T: ImgRead>(pub T);

impl<T: ImgRead> InStream for ImgStream<T> {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let size = self.0.img_size();
        if pos >= size || buf.is_empty() {
            return Ok(0);
        }
        let n = (buf.len() as u64).min(size - pos) as usize;
        self.0.read_img(pos, &mut buf[..n])
    }
    fn size(&self) -> std::io::Result<u64> {
        Ok(self.0.img_size())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sz_core::stream::MemInStream;

    #[test]
    fn zero_tail() {
        let d = [0u8, 0, 0, 5, 0];
        let (nz, n) = read_zero_tail(&mut &d[..], 100).unwrap();
        assert!(nz);
        assert_eq!(n, 3);
        let d = vec![0u8; 5000];
        let (nz, n) = read_zero_tail(&mut &d[..], 10000).unwrap();
        assert!(!nz);
        assert_eq!(n, 5000);
    }

    #[test]
    fn img_ext() {
        let mut d = vec![0u8; 8192];
        d[0x1FE] = 0x55;
        d[0x1FF] = 0xAA;
        let s = MemInStream::new(d.clone());
        assert_eq!(get_img_ext(&s), Some("mbr"));
        d[512..524].copy_from_slice(&GDP_SIGNATURE);
        let s = MemInStream::new(d);
        assert_eq!(get_img_ext(&s), Some("gpt"));
        assert_eq!(get_img_ext(&MemInStream::new(vec![0u8; 100])), None);
    }
}
