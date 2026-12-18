//! Port of 7z2606-src/CPP/7zip/Archive/IhexHandler.cpp (Intel HEX: each contiguous run of data
//! records is one item).

use std::sync::Arc;

use sz_core::archive::{AskMode, ExtractCallback, InArchive, OpenCallback};
use sz_core::error::error_flags;
use sz_core::registry::{IsArcResult, arc_flags};
use sz_core::stream::MemInStream;
use sz_core::{ArcInfo, InStreamRef, OpResult, PropId, PropValue, Result, SzError};

const TYPE_DATA: u32 = 0;
const TYPE_EOF: u32 = 1;
const TYPE_SEG: u32 = 2;
const TYPE_HIGH: u32 = 4;
const TYPE_MAX: u32 = 5;

/// Our limitation (out of specification): max number of line delimiters between records.
const NUM_SPACES_LIMIT: u32 = 16 + 1;

#[inline]
fn hex_digit(c: u8) -> Option<u32> {
    match c {
        b'0'..=b'9' => Some((c - b'0') as u32),
        b'A'..=b'F' => Some((c - b'A' + 10) as u32),
        b'a'..=b'f' => Some((c - b'a' + 10) as u32),
        _ => None,
    }
}

/// Parse: two hex digits, or -1.
#[inline]
fn parse(p: &[u8]) -> i32 {
    match (hex_digit(p[0]), hex_digit(p[1])) {
        (Some(a), Some(b)) => ((a << 4) | b) as i32,
        _ => -1,
    }
}

#[inline]
fn is_line_delimiter(c: u8) -> bool {
    c == 10 || c == 13
}

/// IsArc_Ihex.
pub fn is_arc_ihex(p: &[u8]) -> IsArcResult {
    if p.is_empty() {
        return IsArcResult::NeedMoreInput;
    }
    if p[0] != b':' {
        return IsArcResult::No;
    }
    let mut p = &p[1..];
    const NUM_LINES_TO_CHECK: u32 = 3;
    for _ in 0..NUM_LINES_TO_CHECK {
        if p.len() < 4 * 2 {
            return IsArcResult::NeedMoreInput;
        }
        let num = parse(p);
        if num < 0 {
            return IsArcResult::No;
        }
        let ty = parse(&p[6..]);
        if ty < 0 || ty as u32 > TYPE_MAX {
            return IsArcResult::No;
        }
        let num_chars = (num as usize + 5) * 2;
        let mut sum = 0u32;
        let mut i = 0;
        while i < num_chars {
            if i + 2 > p.len() {
                return IsArcResult::NeedMoreInput;
            }
            let v = parse(&p[i..]);
            if v < 0 {
                return IsArcResult::No;
            }
            sum += v as u32;
            i += 2;
        }
        if sum & 0xFF != 0 {
            return IsArcResult::No;
        }
        let ty = ty as u32;
        if ty == TYPE_DATA {
            if num == 0 {
                return IsArcResult::No;
            }
        } else {
            if ty == TYPE_EOF {
                return if num != 0 { IsArcResult::No } else { IsArcResult::Yes };
            }
            // As in 7-Zip: the address characters are compared with binary 0 (not '0'), so a
            // segment / linear-address record among the first lines rejects the file.
            if p[2] != 0 || p[3] != 0 || p[4] != 0 || p[5] != 0 {
                return IsArcResult::No;
            }
            if ty == TYPE_SEG || ty == TYPE_HIGH {
                if num != 2 {
                    return IsArcResult::No;
                }
            } else if num != 4 {
                return IsArcResult::No;
            }
        }
        p = &p[num_chars..];
        let mut num_spaces = NUM_SPACES_LIMIT;
        loop {
            if p.is_empty() {
                return IsArcResult::NeedMoreInput;
            }
            let b = p[0];
            p = &p[1..];
            if b == b':' {
                break;
            }
            num_spaces -= 1;
            if num_spaces == 0 || !is_line_delimiter(b) {
                return IsArcResult::No;
            }
        }
    }
    IsArcResult::Yes
}

struct Block {
    data: Vec<u8>,
    offset: u32,
}

/// Intel HEX handler (read-only).
#[derive(Default)]
pub struct IhexHandler {
    is_arc: bool,
    need_more_input: bool,
    data_error: bool,
    phy_size: u64,
    blocks: Vec<Block>,
}

const PROPS: &[PropId] = &[PropId::Path, PropId::Size, PropId::Va];

/// CInBuffer over the whole stream, read in 1 MiB chunks.
struct InBuf<'a> {
    stream: &'a InStreamRef,
    buf: Vec<u8>,
    pos: usize,
    lim: usize,
    file_pos: u64,
    processed_before: u64,
}

impl InBuf<'_> {
    fn processed(&self) -> u64 {
        self.processed_before + self.pos as u64
    }
    #[cold]
    fn refill(&mut self) -> Result<bool> {
        self.processed_before += self.lim as u64;
        self.pos = 0;
        self.lim = self.stream.read_full_at(self.file_pos, &mut self.buf)?;
        self.file_pos += self.lim as u64;
        Ok(self.lim != 0)
    }
    #[inline]
    fn read_byte(&mut self) -> Result<Option<u8>> {
        if self.pos == self.lim && !self.refill()? {
            return Ok(None);
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(Some(b))
    }
    /// ReadBytes: returns the number of bytes copied.
    fn read_bytes(&mut self, dest: &mut [u8]) -> Result<usize> {
        let mut done = 0;
        while done < dest.len() {
            if self.pos == self.lim && !self.refill()? {
                break;
            }
            let n = (self.lim - self.pos).min(dest.len() - done);
            dest[done..done + n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
            self.pos += n;
            done += n;
        }
        Ok(done)
    }
}

impl IhexHandler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Body of Open after the IsArc check. `Ok(true)` = S_OK, `Ok(false)` = S_FALSE.
    fn open2(&mut self, stream: &InStreamRef, cb: &dyn OpenCallback) -> Result<bool> {
        let mut s = InBuf { stream, buf: vec![0u8; 1 << 20], pos: 0, lim: 0, file_pos: 0, processed_before: 0 };
        match s.read_byte()? {
            None => {
                self.need_more_input = true;
                return Ok(false);
            }
            Some(b':') => {}
            Some(_) => {
                self.data_error = true;
                return Ok(false);
            }
        }
        let mut global_offset = 0u32;
        const PROGRESS_STEP: u64 = 1 << 24;
        let mut progress_next = PROGRESS_STEP;
        let mut temp = [0u8; (256 + 5) * 2];
        loop {
            if s.read_bytes(&mut temp[..2])? != 2 {
                self.need_more_input = true;
                return Ok(false);
            }
            let num = parse(&temp);
            if num < 0 {
                self.data_error = true;
                return Ok(false);
            }
            let num = num as usize;
            {
                let num_pairs = num + 4;
                let num_bytes = num_pairs * 2;
                if s.read_bytes(&mut temp[..num_bytes])? != num_bytes {
                    self.need_more_input = true;
                    return Ok(false);
                }
                let mut sum = num as u32;
                for i in 0..num_pairs {
                    let a = parse(&temp[i * 2..]);
                    if a < 0 {
                        self.data_error = true;
                        return Ok(false);
                    }
                    temp[i] = a as u8;
                    sum += a as u32;
                }
                if sum & 0xFF != 0 {
                    self.data_error = true;
                    return Ok(false);
                }
            }
            let ty = temp[2] as u32;
            if ty > TYPE_MAX {
                self.data_error = true;
                return Ok(false);
            }
            let a = u16::from_be_bytes([temp[0], temp[1]]) as u32;
            if ty == TYPE_DATA {
                if num == 0 {
                    self.data_error = true;
                    return Ok(false);
                }
                let offs = global_offset.wrapping_add(a);
                let append = match self.blocks.last() {
                    Some(b) => b.offset.wrapping_add(b.data.len() as u32) == offs,
                    None => false,
                };
                if !append {
                    self.blocks.push(Block { data: Vec::new(), offset: offs });
                }
                self.blocks.last_mut().unwrap().data.extend_from_slice(&temp[3..3 + num]);
            } else {
                if a != 0 {
                    self.data_error = true;
                    return Ok(false);
                }
                if ty == TYPE_EOF {
                    if num != 0 {
                        self.data_error = true;
                        return Ok(false);
                    }
                    self.phy_size = s.processed();
                    if let Some(b) = s.read_byte()? {
                        if b == 10 {
                            self.phy_size += 1;
                        } else if b == 13 {
                            self.phy_size += 1;
                            if s.read_byte()? == Some(10) {
                                self.phy_size += 1;
                            }
                        }
                    }
                    return Ok(true);
                }
                if ty == TYPE_SEG || ty == TYPE_HIGH {
                    if num != 2 {
                        self.data_error = true;
                        return Ok(false);
                    }
                    // (type == kType_Seg ? 4 : 16)
                    global_offset = (u16::from_be_bytes([temp[3], temp[4]]) as u32) << (1u32 << ty);
                } else if num != 4 {
                    self.data_error = true;
                    return Ok(false);
                }
            }
            let processed = s.processed();
            if processed >= progress_next {
                progress_next = processed + PROGRESS_STEP;
                cb.open_set_completed(Some(self.blocks.len() as u64), Some(processed))?;
            }
            let mut num_spaces = NUM_SPACES_LIMIT;
            loop {
                let Some(b) = s.read_byte()? else {
                    self.need_more_input = true;
                    return Ok(false);
                };
                if b == b':' {
                    break;
                }
                num_spaces -= 1;
                if num_spaces == 0 || !is_line_delimiter(b) {
                    self.data_error = true;
                    return Ok(false);
                }
            }
        }
    }
}

impl InArchive for IhexHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        const START_SIZE: usize = (2 + (256 + 5) + 2) * 2;
        let mut temp = [0u8; START_SIZE];
        let size = stream.read_full_at(0, &mut temp)?;
        match is_arc_ihex(&temp[..size]) {
            IsArcResult::No => return Err(SzError::NotArchive),
            IsArcResult::NeedMoreInput if size != START_SIZE => return Err(SzError::NotArchive),
            _ => {}
        }
        self.is_arc = true;
        if self.open2(&stream, cb)? { Ok(()) } else { Err(SzError::NotArchive) }
    }

    fn close(&mut self) {
        self.phy_size = 0;
        self.is_arc = false;
        self.need_more_input = false;
        self.data_error = false;
        self.blocks.clear();
    }

    fn num_items(&self) -> u32 {
        self.blocks.len() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let block = self.blocks.get(index as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
        Ok(match prop {
            PropId::Size => PropValue::U64(block.data.len() as u64),
            PropId::Va => PropValue::U32(block.offset),
            PropId::Path if self.blocks.len() != 1 => PropValue::Str(index.to_string()),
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
                if self.need_more_input {
                    v |= error_flags::UNEXPECTED_END;
                }
                if self.data_error {
                    v |= error_flags::DATA_ERROR;
                }
                PropValue::U32(v)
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
        let all: Vec<u32>;
        let indices: &[u32] = match indices {
            Some(i) => i,
            None => {
                all = (0..self.blocks.len() as u32).collect();
                &all
            }
        };
        if indices.is_empty() {
            return Ok(());
        }
        let mut total = 0u64;
        for &i in indices {
            total += self.blocks.get(i as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?.data.len() as u64;
        }
        cb.set_total(total);
        let mut done = 0u64;
        for &index in indices {
            cb.set_completed(done)?;
            let data = &self.blocks[index as usize].data;
            done += data.len() as u64;
            let ask_mode = if test { AskMode::Test } else { AskMode::Extract };
            let out = cb.get_stream(index, ask_mode)?;
            if !test && out.is_none() {
                continue;
            }
            cb.prepare(index, ask_mode)?;
            if let Some(mut w) = out {
                w.write_all(data)?;
                w.flush()?;
            }
            cb.set_operation_result(index, OpResult::Ok, false)?;
        }
        cb.set_completed(done)
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        let block = self.blocks.get(index as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
        Ok(Some(Arc::new(MemInStream::new(block.data.clone()))))
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(IhexHandler::new())
}

/// REGISTER_ARC_I_NO_SIG("IHex", "ihex", NULL, 0xCD, 0, NArcInfoFlags::kStartOpen, IsArc_Ihex).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "IHex",
        ext: "ihex",
        add_ext: "",
        id: 0xCD,
        signatures: &[],
        signature_offset: 0,
        flags: arc_flags::START_OPEN,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: Some(is_arc_ihex),
    }
}
