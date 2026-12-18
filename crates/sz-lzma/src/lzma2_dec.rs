//! Port of 7z2606-src/C/Lzma2Dec.c.
//!
//! LZMA2 chunk stream decoder on top of [`LzmaDec`](crate::lzma_dec::LzmaDec).

use crate::lzma_dec::{DecodeResult, FinishMode, LzmaDec, LzmaProps, LzmaStatus, SRes, LZMA_DIC_MIN};
use sz_core::{Result, SzError};

const LZMA2_CONTROL_COPY_RESET_DIC: u8 = 1;
const LZMA2_LCLP_MAX: u32 = 4;

/// Dictionary size encoded by the 1-byte LZMA2 property (prop must be <= 40).
pub fn lzma2_dic_size_from_prop(prop: u8) -> u32 {
    if prop == 40 { 0xFFFF_FFFF } else { (2 | (prop as u32 & 1)) << (prop as u32 / 2 + 11) }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Control,
    Unpack0,
    Unpack1,
    Pack0,
    Pack1,
    Prop,
    Data,
    DataCont,
    Finished,
    Error,
}

/// Result of [`Lzma2Dec::parse`] (ELzma2ParseStatus).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lzma2ParseStatus {
    /// One of the LZMA statuses (NotSpecified = error).
    Lzma(LzmaStatus),
    /// New independent block (dictionary reset): one byte (its control byte) was read.
    NewBlock,
    /// New chunk: only its header was read.
    NewChunk,
}

/// CLzma2Dec.
pub struct Lzma2Dec {
    state: State,
    control: u8,
    need_init_level: u8,
    is_extra_mode: bool,
    pub pack_size: u32,
    pub unpack_size: u32,
    pub decoder: LzmaDec,
}

impl Default for Lzma2Dec {
    fn default() -> Self {
        Self::new()
    }
}

/// Lzma2Dec_GetOldProps.
fn get_old_props(prop: u8) -> Result<LzmaProps> {
    if prop > 40 {
        return Err(SzError::Unsupported("LZMA2 dictionary property".into()));
    }
    let dic_size = lzma2_dic_size_from_prop(prop);
    Ok(LzmaProps { lc: LZMA2_LCLP_MAX as u8, lp: 0, pb: 0, dic_size: dic_size.max(LZMA_DIC_MIN) })
}

impl Lzma2Dec {
    pub fn new() -> Lzma2Dec {
        Lzma2Dec {
            state: State::Control,
            control: 0,
            need_init_level: 0xE0,
            is_extra_mode: false,
            pack_size: 0,
            unpack_size: 0,
            decoder: LzmaDec::new(),
        }
    }

    /// Lzma2Dec_AllocateProbs (caller supplies the dictionary).
    pub fn allocate_probs(&mut self, prop: u8) -> Result<()> {
        let p = get_old_props(prop)?;
        self.decoder.allocate_probs_from(p);
        Ok(())
    }

    /// Lzma2Dec_Allocate (probabilities + dictionary buffer).
    pub fn allocate(&mut self, prop: u8) -> Result<()> {
        let p = get_old_props(prop)?;
        self.decoder.allocate_from(p)
    }

    /// Lzma2Dec_Init.
    pub fn init(&mut self) {
        self.state = State::Control;
        self.need_init_level = 0xE0;
        self.is_extra_mode = false;
        self.unpack_size = 0;
        self.decoder.init();
    }

    #[inline]
    fn is_uncompressed(&self) -> bool {
        self.control & 0x80 == 0
    }

    /// Lzma2Dec_GetUnpackExtra.
    pub fn unpack_extra(&self) -> u32 {
        if self.is_extra_mode { self.unpack_size } else { 0 }
    }

    /// Lzma2Dec_UpdateState.
    fn update_state(&mut self, b: u8) -> State {
        match self.state {
            State::Control => {
                self.is_extra_mode = false;
                self.control = b;
                if b == 0 {
                    return State::Finished;
                }
                if self.is_uncompressed() {
                    if b == LZMA2_CONTROL_COPY_RESET_DIC {
                        self.need_init_level = 0xC0;
                    } else if b > 2 || self.need_init_level == 0xE0 {
                        return State::Error;
                    }
                } else {
                    if b < self.need_init_level {
                        return State::Error;
                    }
                    self.need_init_level = 0;
                    self.unpack_size = ((b & 0x1F) as u32) << 16;
                }
                State::Unpack0
            }
            State::Unpack0 => {
                self.unpack_size |= (b as u32) << 8;
                State::Unpack1
            }
            State::Unpack1 => {
                self.unpack_size |= b as u32;
                self.unpack_size += 1;
                if self.is_uncompressed() { State::Data } else { State::Pack0 }
            }
            State::Pack0 => {
                self.pack_size = (b as u32) << 8;
                State::Pack1
            }
            State::Pack1 => {
                self.pack_size |= b as u32;
                self.pack_size += 1;
                if self.control & 0x40 != 0 { State::Prop } else { State::Data }
            }
            State::Prop => {
                let mut b = b as u32;
                if b >= 9 * 5 * 5 {
                    return State::Error;
                }
                let lc = b % 9;
                b /= 9;
                self.decoder.prop.pb = (b / 5) as u8;
                let lp = b % 5;
                if lc + lp > LZMA2_LCLP_MAX {
                    return State::Error;
                }
                self.decoder.prop.lc = lc as u8;
                self.decoder.prop.lp = lp as u8;
                State::Data
            }
            _ => State::Error,
        }
    }

    /// Lzma2Dec_DecodeToDic.
    pub fn decode_to_dic(&mut self, dic_limit: usize, src: &[u8], finish_mode: FinishMode) -> DecodeResult {
        let in_size = src.len();
        let mut r = DecodeResult { consumed: 0, status: LzmaStatus::NotSpecified, res: SRes::Ok };
        while self.state != State::Error {
            if self.state == State::Finished {
                r.status = LzmaStatus::FinishedWithMark;
                return r;
            }
            let dic_pos = self.decoder.dic_pos;
            if dic_pos == dic_limit && finish_mode == FinishMode::Any {
                r.status = LzmaStatus::NotFinished;
                return r;
            }
            if self.state != State::Data && self.state != State::DataCont {
                if r.consumed == in_size {
                    r.status = LzmaStatus::NeedsMoreInput;
                    return r;
                }
                let b = src[r.consumed];
                r.consumed += 1;
                self.state = self.update_state(b);
                if dic_pos == dic_limit && self.state != State::Finished {
                    break;
                }
                continue;
            }

            let mut in_cur = in_size - r.consumed;
            let mut out_cur = dic_limit - dic_pos;
            let mut cur_finish = FinishMode::Any;
            if out_cur >= self.unpack_size as usize {
                out_cur = self.unpack_size as usize;
                cur_finish = FinishMode::End;
            }

            if self.is_uncompressed() {
                if in_cur == 0 {
                    r.status = LzmaStatus::NeedsMoreInput;
                    return r;
                }
                if self.state == State::Data {
                    let init_dic = self.control == LZMA2_CONTROL_COPY_RESET_DIC;
                    self.decoder.init_dic_and_state(init_dic, false);
                }
                if in_cur > out_cur {
                    in_cur = out_cur;
                }
                if in_cur == 0 {
                    break;
                }
                self.decoder.update_with_uncompressed(&src[r.consumed..r.consumed + in_cur]);
                r.consumed += in_cur;
                self.unpack_size -= in_cur as u32;
                self.state = if self.unpack_size == 0 { State::Control } else { State::DataCont };
            } else {
                if self.state == State::Data {
                    let init_dic = self.control >= 0xE0;
                    let init_state = self.control >= 0xA0;
                    self.decoder.init_dic_and_state(init_dic, init_state);
                    self.state = State::DataCont;
                }
                if in_cur > self.pack_size as usize {
                    in_cur = self.pack_size as usize;
                }
                let d = self.decoder.decode_to_dic(dic_pos + out_cur, &src[r.consumed..r.consumed + in_cur], cur_finish);
                let in_cur = d.consumed;
                r.consumed += in_cur;
                r.status = d.status;
                self.pack_size -= in_cur as u32;
                let out_cur = self.decoder.dic_pos - dic_pos;
                self.unpack_size -= out_cur as u32;
                if d.res != SRes::Ok {
                    break;
                }
                if d.status == LzmaStatus::NeedsMoreInput {
                    if self.pack_size == 0 {
                        break;
                    }
                    return r;
                }
                if in_cur == 0 && out_cur == 0 {
                    if d.status != LzmaStatus::MaybeFinishedWithoutMark || self.unpack_size != 0 || self.pack_size != 0 {
                        break;
                    }
                    self.state = State::Control;
                }
                r.status = LzmaStatus::NotSpecified;
            }
        }
        r.status = LzmaStatus::NotSpecified;
        r.res = SRes::Data;
        self.state = State::Error;
        r
    }

    /// Lzma2Dec_Parse: parses the stream up to the next independent block or chunk data without
    /// decoding LZMA data (only `decoder.dic_pos` is advanced). Returns (status, consumed).
    pub fn parse(&mut self, mut out_size: usize, src: &[u8], check_finish_block: bool) -> (Lzma2ParseStatus, usize) {
        let in_size = src.len();
        let mut consumed = 0usize;
        while self.state != State::Error {
            if self.state == State::Finished {
                return (Lzma2ParseStatus::Lzma(LzmaStatus::FinishedWithMark), consumed);
            }
            if out_size == 0 && !check_finish_block {
                return (Lzma2ParseStatus::Lzma(LzmaStatus::NotFinished), consumed);
            }
            if self.state != State::Data && self.state != State::DataCont {
                if consumed == in_size {
                    return (Lzma2ParseStatus::Lzma(LzmaStatus::NeedsMoreInput), consumed);
                }
                let b = src[consumed];
                consumed += 1;
                self.state = self.update_state(b);
                if self.state == State::Unpack0
                    && (self.control == LZMA2_CONTROL_COPY_RESET_DIC || self.control >= 0xE0)
                {
                    return (Lzma2ParseStatus::NewBlock, consumed);
                }
                if out_size == 0 && self.state != State::Finished {
                    return (Lzma2ParseStatus::Lzma(LzmaStatus::NotFinished), consumed);
                }
                if self.state == State::Data {
                    return (Lzma2ParseStatus::NewChunk, consumed);
                }
                continue;
            }
            if out_size == 0 {
                return (Lzma2ParseStatus::Lzma(LzmaStatus::NotFinished), consumed);
            }
            let mut in_cur = in_size - consumed;
            if self.is_uncompressed() {
                if in_cur == 0 {
                    return (Lzma2ParseStatus::Lzma(LzmaStatus::NeedsMoreInput), consumed);
                }
                if in_cur > self.unpack_size as usize {
                    in_cur = self.unpack_size as usize;
                }
                if in_cur > out_size {
                    in_cur = out_size;
                }
                self.decoder.dic_pos += in_cur;
                consumed += in_cur;
                out_size -= in_cur;
                self.unpack_size -= in_cur as u32;
                self.state = if self.unpack_size == 0 { State::Control } else { State::DataCont };
            } else {
                self.is_extra_mode = true;
                if in_cur == 0 {
                    if self.pack_size != 0 {
                        return (Lzma2ParseStatus::Lzma(LzmaStatus::NeedsMoreInput), consumed);
                    }
                } else if self.state == State::Data {
                    self.state = State::DataCont;
                    if src[consumed] != 0 {
                        // first byte of lzma chunk must be zero
                        consumed += 1;
                        self.pack_size -= 1;
                        break;
                    }
                }
                if in_cur > self.pack_size as usize {
                    in_cur = self.pack_size as usize;
                }
                consumed += in_cur;
                self.pack_size -= in_cur as u32;
                if self.pack_size == 0 {
                    let mut rem = out_size;
                    if rem > self.unpack_size as usize {
                        rem = self.unpack_size as usize;
                    }
                    self.decoder.dic_pos += rem;
                    self.unpack_size -= rem as u32;
                    out_size -= rem;
                    if self.unpack_size == 0 {
                        self.state = State::Control;
                    }
                }
            }
        }
        self.state = State::Error;
        (Lzma2ParseStatus::Lzma(LzmaStatus::NotSpecified), consumed)
    }

    /// Lzma2Dec_DecodeToBuf. Returns (dest bytes written, result).
    pub fn decode_to_buf(&mut self, dest: &mut [u8], src: &[u8], finish_mode: FinishMode) -> (usize, DecodeResult) {
        let mut out_size = dest.len();
        let mut written = 0usize;
        let mut src = src;
        let mut total = DecodeResult { consumed: 0, status: LzmaStatus::NotSpecified, res: SRes::Ok };
        loop {
            if self.decoder.dic_pos == self.decoder.dic_buf_size() {
                self.decoder.dic_pos = 0;
            }
            let dic_pos = self.decoder.dic_pos;
            let mut cur_finish = FinishMode::Any;
            let mut out_cur = self.decoder.dic_buf_size() - dic_pos;
            if out_cur >= out_size {
                out_cur = out_size;
                cur_finish = finish_mode;
            }
            let r = self.decode_to_dic(dic_pos + out_cur, src, cur_finish);
            src = &src[r.consumed..];
            total.consumed += r.consumed;
            total.status = r.status;
            total.res = r.res;
            let n = self.decoder.dic_pos - dic_pos;
            dest[written..written + n].copy_from_slice(&self.decoder.dic[dic_pos..dic_pos + n]);
            written += n;
            out_size -= n;
            if r.res != SRes::Ok || n == 0 || out_size == 0 {
                return (written, total);
            }
        }
    }
}
