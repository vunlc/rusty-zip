//! Port of the extraction loop of 7z2606-src/CPP/7zip/Archive/HandlerCont.cpp
//! (CHandlerCont::Extract), also used for the identical "copy a byte range" loops of
//! ElfHandler.cpp and MachoHandler.cpp.

use sz_core::{AskMode, ExtractCallback, InStreamRef, OpResult, Result};

/// Where an item's data is (GetItem_ExtractInfo).
pub(crate) struct ExtractInfo {
    pub pos: u64,
    pub size: u64,
    pub result: OpResult,
}

/// Copies byte ranges of `stream` to the extract callback.
/// `short_result` is the result when the stream ends before `size` bytes were copied
/// (HandlerCont: kUnexpectedEnd; Elf/Macho handlers: kDataError).
pub(crate) fn extract_ranges(
    stream: &InStreamRef,
    indices: Option<&[u32]>,
    num_items: u32,
    test: bool,
    cb: &dyn ExtractCallback,
    info: &dyn Fn(u32) -> ExtractInfo,
    short_result: OpResult,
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
    let total: u64 = indices.iter().map(|&i| info(i).size).sum();
    cb.set_total(total);
    let stream_size = stream.size()?;
    let mut buf: Vec<u8> = Vec::new();
    let mut completed = 0u64;
    let ask = if test { AskMode::Test } else { AskMode::Extract };
    for &index in indices {
        cb.set_completed(completed)?;
        let inf = info(index);
        let mut out = cb.get_stream(index, ask)?;
        completed += inf.size;
        if !test && out.is_none() {
            continue;
        }
        cb.prepare(index, ask)?;
        let mut res = inf.result;
        if res == OpResult::Ok {
            let copied = match out.as_mut() {
                None => inf.size.min(stream_size.saturating_sub(inf.pos)),
                Some(w) => {
                    let mut pos = inf.pos;
                    let mut rem = inf.size;
                    let cap = (rem as usize).clamp(1, 1 << 20);
                    if buf.len() < cap {
                        buf.resize(cap, 0);
                    }
                    let mut done = 0u64;
                    while rem != 0 {
                        let want = (rem as usize).min(buf.len());
                        let n = stream.read_full_at(pos, &mut buf[..want])?;
                        if n == 0 {
                            break;
                        }
                        w.write_all(&buf[..n])?;
                        pos += n as u64;
                        rem -= n as u64;
                        done += n as u64;
                        cb.set_completed(completed - inf.size + done)?;
                        if n < want {
                            break;
                        }
                    }
                    w.flush()?;
                    done
                }
            };
            if copied != inf.size {
                res = short_result;
            }
        }
        drop(out);
        cb.set_operation_result(index, res, false)?;
    }
    cb.set_completed(completed)?;
    Ok(())
}
