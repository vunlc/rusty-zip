//! Port of 7z2606-src/CPP/7zip/Archive/Base64Handler.cpp.

use std::sync::Arc;

use sz_core::archive::{AskMode, ExtractCallback, InArchive, OpenCallback};
use sz_core::error::error_flags;
use sz_core::registry::{IsArcResult, arc_flags};
use sz_core::stream::MemInStream;
use sz_core::{ArcInfo, InStreamRef, OpResult, PropId, PropValue, Result, SzError};

/// k_Base64Table: 0..63 = digit, 64 = '=', 65 = space (9, 10, 13, 32, 0xA0), 66 = 0, 77 = other.
static BASE64_TABLE: [u8; 256] = [
    66, 77, 77, 77, 77, 77, 77, 77, 77, 65, 65, 77, 77, 65, 77, 77, //
    77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, //
    65, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 62, 77, 77, 77, 63, //
    52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 77, 77, 77, 64, 77, 77, //
    77, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, //
    15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 77, 77, 77, 77, 77, //
    77, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, //
    41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 77, 77, 77, 77, 77, //
    77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, //
    77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, //
    65, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, //
    77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, //
    77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, //
    77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, //
    77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, //
    77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, 77, //
];

const CODE_EQUALS: u32 = 64;
const CODE_SPACE: u32 = 65;
const CODE_ZERO: u32 = 66;

#[inline(always)]
fn code(c: u8) -> u32 {
    BASE64_TABLE[c as usize] as u32
}

/// IsArc_Base64.
pub fn is_arc_base64(p: &[u8]) -> IsArcResult {
    let mut num = 0usize;
    let mut first_space = 0usize;
    let mut i = 0usize;
    loop {
        if i == p.len() {
            return IsArcResult::NeedMoreInput;
        }
        let ch = p[i];
        let c = code(ch);
        i += 1;
        if c < 64 {
            num += 1;
            continue;
        }
        if c == CODE_SPACE {
            if ch == b' ' && first_space == 0 {
                first_space = num;
            }
            continue;
        }
        if c != CODE_EQUALS {
            return IsArcResult::No;
        }
        break;
    }
    // we don't expect space character in starting base64 line
    const NUM_EXPECTED_NON_SPACE_SYMS: usize = 20;
    if first_space != 0 && first_space < num && first_space < NUM_EXPECTED_NON_SPACE_SYMS {
        return IsArcResult::No;
    }
    num &= 3;
    if num <= 1 {
        return IsArcResult::No;
    }
    if num != 3 {
        if i == p.len() {
            return IsArcResult::NeedMoreInput;
        }
        let c = code(p[i]);
        i += 1;
        if c != CODE_EQUALS {
            return IsArcResult::No;
        }
    }
    loop {
        if i == p.len() {
            return IsArcResult::Yes;
        }
        let c = code(p[i]);
        i += 1;
        if c == CODE_SPACE {
            continue;
        }
        return IsArcResult::No;
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum Base64Res {
    #[default]
    MaybeFinished,
    Finished,
    NeedMoreInput,
    UnexpectedChar,
}

/// Base64ToBin (in place). Returns (result, src_end, dest_end).
fn base64_to_bin_in_place(buf: &mut [u8]) -> (Base64Res, usize, usize) {
    let size = buf.len();
    let mut src = 0usize;
    let mut dest = 0usize;
    let mut val: u32 = 1;
    let mut res = Base64Res::NeedMoreInput;
    loop {
        if src == size {
            if val == 1 {
                res = Base64Res::MaybeFinished;
            }
            break;
        }
        let mut c = code(buf[src]);
        src += 1;
        if c < 64 {
            val = (val << 6) | c;
            if val & (1 << 24) == 0 {
                continue;
            }
            debug_assert!(dest + 3 <= src);
            buf[dest + 2] = val as u8;
            val >>= 8;
            buf[dest + 1] = val as u8;
            buf[dest] = (val >> 8) as u8;
            dest += 3;
            val = 1;
            continue;
        }
        if c == CODE_SPACE {
            continue;
        }
        if c == CODE_EQUALS && val >= (1 << 12) {
            if val & (1 << 18) != 0 {
                res = Base64Res::Finished;
                break;
            }
            if src == size {
                break;
            }
            c = code(buf[src]);
            src += 1;
            if c == CODE_EQUALS {
                res = Base64Res::Finished;
                break;
            }
        }
        src -= 1;
        res = Base64Res::UnexpectedChar;
        break;
    }
    if val >= (1 << 12) {
        if val & (1 << 18) != 0 {
            buf[dest] = (val >> 10) as u8;
            dest += 1;
            val <<= 2;
        }
        buf[dest] = (val >> 4) as u8;
        dest += 1;
    }
    (res, src, dest)
}

/// Base64_SkipSpaces: index of the first non-space byte at or after `start`.
fn skip_spaces(buf: &[u8], mut start: usize) -> usize {
    while start < buf.len() && code(buf[start]) == CODE_SPACE {
        start += 1;
    }
    start
}

/// `Byte *Base64ToBin(Byte *dest, const char *src)` (used by DmgHandler.cpp): decodes a base64
/// string terminated by a 0 byte (or the end of `src`). Returns `None` on malformed input.
pub fn base64_to_bin_cstr(src: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(src.len() / 4 * 3 + 3);
    let at = |i: usize| -> u32 { code(src.get(i).copied().unwrap_or(0)) };
    let mut i = 0usize;
    let mut val: u32 = 1;
    loop {
        let c = at(i);
        i += 1;
        if c < 64 {
            val = (val << 6) | c;
            if val & (1 << 24) == 0 {
                continue;
            }
            out.extend_from_slice(&[(val >> 16) as u8, (val >> 8) as u8, val as u8]);
            val = 1;
            continue;
        }
        if c == CODE_SPACE {
            continue;
        }
        if c == CODE_EQUALS {
            break;
        }
        if c == CODE_ZERO && val == 1 {
            return Some(out);
        }
        return None;
    }
    if val < (1 << 12) {
        return None;
    }
    if val & (1 << 18) != 0 {
        out.push((val >> 10) as u8);
        val <<= 2;
    } else {
        let c = at(i);
        i += 1;
        if c != CODE_EQUALS {
            return None;
        }
    }
    out.push((val >> 4) as u8);
    loop {
        let c = at(i);
        i += 1;
        if c == CODE_SPACE {
            continue;
        }
        if c == CODE_ZERO {
            return Some(out);
        }
        return None;
    }
}

/// Base64 handler (read-only, opened by extension only).
#[derive(Default)]
pub struct Base64Handler {
    is_arc: bool,
    phy_size: u64,
    size: usize,
    sres: Base64Res,
    data: Vec<u8>,
}

const PROPS: &[PropId] = &[PropId::Size, PropId::PackSize];

impl Base64Handler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Decoded data (valid after a successful open).
    pub fn data(&self) -> &[u8] {
        &self.data[..self.size]
    }
}

impl InArchive for Base64Handler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        {
            const START_SIZE: usize = 1 << 12;
            let mut start = vec![0u8; START_SIZE];
            let size = stream.read_full_at(0, &mut start)?;
            if is_arc_base64(&start[..size]) == IsArcResult::No {
                return Err(SzError::NotArchive);
            }
        }
        self.is_arc = true;
        let pack_size64 = stream.size()?;
        if pack_size64 == 0 {
            return Err(SzError::NotArchive);
        }
        let mut cur_size: usize = (1usize << 16).min(pack_size64 as usize);
        const LOG_STEP: u32 = 4;
        loop {
            self.data.clear();
            self.data.resize(cur_size, 0);
            // ReadStream_OpenProgress
            let mut done = 0usize;
            while done < cur_size {
                let n = (cur_size - done).min(1 << 24);
                let r = stream.read_at(done as u64, &mut self.data[done..done + n])?;
                if r == 0 {
                    return Err(SzError::Other("E_FAIL".into()));
                }
                done += r;
                cb.open_set_completed(Some(1), Some(done as u64))?;
            }
            let (res, src_end, dest_end) = base64_to_bin_in_place(&mut self.data[..cur_size]);
            self.sres = res;
            self.size = dest_end;
            self.phy_size = src_end as u64;
            if res == Base64Res::UnexpectedChar {
                break;
            }
            if cur_size != src_end {
                if skip_spaces(&self.data[..cur_size], src_end) != cur_size {
                    break;
                }
                self.phy_size = cur_size as u64;
            }
            if cur_size as u64 == pack_size64 {
                break;
            }
            let mut cur64 = pack_size64;
            if (cur_size as u64) < (pack_size64 >> LOG_STEP) {
                cur64 = (cur_size as u64) << LOG_STEP;
            }
            cur_size = usize::try_from(cur64).map_err(|_| SzError::OutOfMemory)?;
        }
        if self.size == 0 {
            return Err(SzError::NotArchive);
        }
        self.data.truncate(self.size);
        Ok(())
    }

    fn close(&mut self) {
        self.is_arc = false;
        self.phy_size = 0;
        self.size = 0;
        self.sres = Base64Res::MaybeFinished;
        self.data = Vec::new();
    }

    fn num_items(&self) -> u32 {
        1
    }

    fn item_property(&self, _index: u32, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::Size => PropValue::U64(self.size as u64),
            PropId::PackSize => PropValue::U64(self.phy_size),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::PhySize if self.phy_size != 0 => PropValue::U64(self.phy_size),
            PropId::ErrorFlags => {
                let mut v = 0;
                if !self.is_arc {
                    v |= error_flags::IS_NOT_ARC;
                }
                if self.sres == Base64Res::NeedMoreInput {
                    v |= error_flags::UNEXPECTED_END;
                }
                if v != 0 { PropValue::U32(v) } else { PropValue::Empty }
            }
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        &[]
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        if let Some(ind) = indices {
            if ind.is_empty() {
                return Ok(());
            }
            if ind != [0] {
                return Err(SzError::InvalidArg("index".into()));
            }
        }
        cb.set_total(self.size as u64);
        let ask_mode = if test { AskMode::Test } else { AskMode::Extract };
        let out = cb.get_stream(0, ask_mode)?;
        if !test && out.is_none() {
            return Ok(());
        }
        cb.prepare(0, ask_mode)?;
        if let Some(mut w) = out {
            w.write_all(&self.data[..self.size])?;
            w.flush()?;
        }
        let op_res = match self.sres {
            Base64Res::NeedMoreInput => OpResult::UnexpectedEnd,
            Base64Res::UnexpectedChar => OpResult::DataError,
            _ => OpResult::Ok,
        };
        cb.set_operation_result(0, op_res, false)?;
        cb.set_completed(self.size as u64)
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        if index != 0 {
            return Err(SzError::InvalidArg("index".into()));
        }
        Ok(Some(Arc::new(MemInStream::new(self.data[..self.size].to_vec()))))
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(Base64Handler::new())
}

/// REGISTER_ARC_I_NO_SIG("Base64", "b64", NULL, 0xC5, 0,
///   NArcInfoFlags::kKeepName | kStartOpen | kByExtOnlyOpen, IsArc_Base64).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "Base64",
        ext: "b64",
        add_ext: "",
        id: 0xC5,
        signatures: &[],
        signature_offset: 0,
        flags: arc_flags::KEEP_NAME | arc_flags::START_OPEN | arc_flags::BY_EXT_ONLY_OPEN,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: Some(is_arc_base64),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_basic() {
        let mut b = b"aGVsbG8gd29ybGQ=\n".to_vec();
        let (r, src, dest) = base64_to_bin_in_place(&mut b);
        assert_eq!(r, Base64Res::Finished);
        assert_eq!(&b[..dest], b"hello world");
        assert_eq!(src, 16);
        let mut b = b"aGVsbG8h".to_vec();
        let (r, _, dest) = base64_to_bin_in_place(&mut b);
        assert_eq!(r, Base64Res::MaybeFinished);
        assert_eq!(&b[..dest], b"hello!");
        assert_eq!(base64_to_bin_cstr(b"aGk=\0").unwrap(), b"hi");
        assert_eq!(base64_to_bin_cstr(b"aGVsbG8h").unwrap(), b"hello!");
        assert!(base64_to_bin_cstr(b"aG#").is_none());
    }
}
