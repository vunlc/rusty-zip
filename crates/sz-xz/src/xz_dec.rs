//! Port of 7z2606-src/C/XzDec.c: filter state coders (`CXzBcFilterState`, `CLzma2Dec_Spec`),
//! `CMixCoder`, the xz stream state machine `CXzUnpacker`, and `XzStatInfo_SetStat`.
//!
//! The stream-level drivers (`XzDecMt_Decode_ST` and the multi-threaded block decoder that
//! replaces `MtDec.c`) are in `crate::decoder`.

use sz_filters::bra86::X86_STATE_INIT;
use sz_filters::delta::{DELTA_STATE_SIZE, delta_decode, delta_encode};
use sz_filters::{BranchKind, branch_convert, x86_convert};
use sz_hash::Sha256;
use sz_lzma::lzma_dec::{FinishMode, LzmaStatus, SRes as LzmaSRes};
use sz_lzma::lzma2_dec::Lzma2Dec;

use crate::xz::*;

/// `ECoderStatus` (values are identical to ELzmaStatus of the LZMA2 decoder).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoderStatus {
    NotSpecified,
    FinishedWithMark,
    NotFinished,
    NeedsMoreInput,
    /// LZMA_STATUS_MAYBE_FINISHED_WITHOUT_MARK (can be passed through from the LZMA2 decoder)
    MaybeFinishedWithoutMark,
}

impl From<LzmaStatus> for CoderStatus {
    fn from(s: LzmaStatus) -> Self {
        match s {
            LzmaStatus::NotSpecified => CoderStatus::NotSpecified,
            LzmaStatus::FinishedWithMark => CoderStatus::FinishedWithMark,
            LzmaStatus::NotFinished => CoderStatus::NotFinished,
            LzmaStatus::NeedsMoreInput => CoderStatus::NeedsMoreInput,
            LzmaStatus::MaybeFinishedWithoutMark => CoderStatus::MaybeFinishedWithoutMark,
        }
    }
}

/// `ECoderFinishMode`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoderFinishMode {
    Any,
    End,
}

const XZ_CHECK_SIZE_MAX: usize = 64;
const CODER_BUF_SIZE: usize = 1 << 17;

// ---------- XzBcFilterState ----------

pub(crate) const BRA_BUF_SIZE: usize = 1 << 14;

/// `CXzBcFilterStateBase`
pub(crate) struct BcFilterStateBase {
    pub method_id: u32,
    pub delta: u32,
    pub ip: u32,
    pub x86_state: u32,
    pub delta_state: [u8; DELTA_STATE_SIZE],
    pub encode: bool,
}

fn branch_kind(id: u32) -> Option<BranchKind> {
    Some(match id as u64 {
        XZ_ID_PPC => BranchKind::Ppc,
        XZ_ID_IA64 => BranchKind::Ia64,
        XZ_ID_ARM => BranchKind::Arm,
        XZ_ID_ARMT => BranchKind::ArmT,
        XZ_ID_SPARC => BranchKind::Sparc,
        XZ_ID_ARM64 => BranchKind::Arm64,
        XZ_ID_RISCV => BranchKind::RiscV,
        _ => return None,
    })
}

impl BcFilterStateBase {
    /// `XzBcFilterStateBase_Filter_Dec` / `XzBcFilterStateBase_Filter_Enc`
    pub fn filter(&mut self, data: &mut [u8]) -> usize {
        let mut size = data.len();
        match self.method_id as u64 {
            XZ_ID_DELTA => {
                if self.encode {
                    delta_encode(&mut self.delta_state, self.delta as usize, data);
                } else {
                    delta_decode(&mut self.delta_state, self.delta as usize, data);
                }
            }
            XZ_ID_X86 => size = x86_convert(data, self.ip, &mut self.x86_state, self.encode),
            id => {
                if let Some(k) = branch_kind(id as u32) {
                    size = branch_convert(k, data, self.ip, self.encode);
                }
            }
        }
        self.ip = self.ip.wrapping_add(size as u32);
        size
    }
}

/// `CXzBcFilterState`
pub(crate) struct BcFilterState {
    buf_pos: usize,
    buf_conv: usize,
    buf_total: usize,
    buf: Vec<u8>,
    pub base: BcFilterStateBase,
}

impl BcFilterState {
    /// `Xz_StateCoder_Bc_SetFromMethod_Func`
    pub fn new(id: u64, encode: bool) -> Result<Self, XzError> {
        if !is_supported_filter_id(id) {
            return Err(XzError::Unsupported);
        }
        Ok(BcFilterState {
            buf_pos: 0,
            buf_conv: 0,
            buf_total: 0,
            buf: vec![0u8; BRA_BUF_SIZE],
            base: BcFilterStateBase {
                method_id: id as u32,
                delta: 0,
                ip: 0,
                x86_state: X86_STATE_INIT,
                delta_state: [0; DELTA_STATE_SIZE],
                encode,
            },
        })
    }

    /// `XzBcFilterState_SetProps`
    pub fn set_props(&mut self, props: &[u8]) -> SRes {
        let p = &mut self.base;
        p.ip = 0;
        if p.method_id as u64 == XZ_ID_DELTA {
            if props.len() != 1 {
                return Err(XzError::Unsupported);
            }
            p.delta = props[0] as u32 + 1;
        } else if props.len() == 4 {
            let v = u32::from_le_bytes(props.try_into().unwrap());
            match p.method_id as u64 {
                XZ_ID_PPC | XZ_ID_ARM | XZ_ID_SPARC | XZ_ID_ARM64 => {
                    if v & 3 != 0 {
                        return Err(XzError::Unsupported);
                    }
                }
                XZ_ID_ARMT | XZ_ID_RISCV => {
                    if v & 1 != 0 {
                        return Err(XzError::Unsupported);
                    }
                }
                XZ_ID_IA64 if v & 0xf != 0 => {
                    return Err(XzError::Unsupported);
                }
                _ => {}
            }
            p.ip = v;
        } else if !props.is_empty() {
            return Err(XzError::Unsupported);
        }
        Ok(())
    }

    /// `XzBcFilterState_Init`
    pub fn init(&mut self) {
        self.buf_pos = 0;
        self.buf_conv = 0;
        self.buf_total = 0;
        self.base.x86_state = X86_STATE_INIT;
        if self.base.method_id as u64 == XZ_ID_DELTA {
            self.base.delta_state = [0; DELTA_STATE_SIZE];
        }
    }

    /// `XzBcFilterState_Code2`: returns (dest_len, src_len, status).
    pub fn code2(&mut self, dest: &mut [u8], src: &[u8], src_was_finished: bool) -> (usize, usize, CoderStatus) {
        let mut dest_len = 0usize;
        let mut src_len = 0usize;
        let mut status = CoderStatus::NotFinished;
        while dest_len != dest.len() {
            {
                let mut size = self.buf_conv - self.buf_pos;
                if size != 0 {
                    size = size.min(dest.len() - dest_len);
                    dest[dest_len..dest_len + size].copy_from_slice(&self.buf[self.buf_pos..self.buf_pos + size]);
                    self.buf_pos += size;
                    dest_len += size;
                    continue;
                }
            }
            self.buf_total -= self.buf_pos;
            self.buf.copy_within(self.buf_pos..self.buf_pos + self.buf_total, 0);
            self.buf_pos = 0;
            self.buf_conv = 0;
            {
                let size = (BRA_BUF_SIZE - self.buf_total).min(src.len() - src_len);
                self.buf[self.buf_total..self.buf_total + size].copy_from_slice(&src[src_len..src_len + size]);
                src_len += size;
                self.buf_total += size;
            }
            if self.buf_total == 0 {
                break;
            }
            self.buf_conv = self.base.filter(&mut self.buf[..self.buf_total]);
            if self.buf_conv == 0 {
                if !src_was_finished {
                    break;
                }
                self.buf_conv = self.buf_total;
            }
        }
        if self.buf_total == self.buf_pos && src_len == src.len() && src_was_finished {
            status = CoderStatus::FinishedWithMark;
        }
        (dest_len, src_len, status)
    }
}

// ---------- Lzma2 ----------

/// `CLzma2Dec_Spec`
pub(crate) struct Lzma2State {
    pub decoder: Lzma2Dec,
    pub out_buf_mode: bool,
}

fn map_alloc_err(e: sz_core::SzError) -> XzError {
    match e {
        sz_core::SzError::OutOfMemory => XzError::Mem,
        _ => XzError::Unsupported,
    }
}

impl Lzma2State {
    /// `Lzma2State_SetProps`
    fn set_props(&mut self, props: &[u8]) -> SRes {
        if props.len() != 1 {
            return Err(XzError::Unsupported);
        }
        if self.out_buf_mode {
            self.decoder.allocate_probs(props[0]).map_err(map_alloc_err)
        } else {
            self.decoder.allocate(props[0]).map_err(map_alloc_err)
        }
    }

    /// `Lzma2State_Code2`. In out-buf mode `dest` is unused and data goes to `decoder.decoder.dic`.
    fn code2(&mut self, dest: &mut [u8], dest_len: usize, src: &[u8], finish_mode: CoderFinishMode) -> (usize, usize, CoderStatus, SRes) {
        let fm = if finish_mode == CoderFinishMode::Any { FinishMode::Any } else { FinishMode::End };
        let (out, r) = if self.out_buf_mode {
            let dic_pos = self.decoder.decoder.dic_pos;
            let r = self.decoder.decode_to_dic(dic_pos + dest_len, src, fm);
            (self.decoder.decoder.dic_pos - dic_pos, r)
        } else {
            self.decoder.decode_to_buf(&mut dest[..dest_len], src, fm)
        };
        let res = match r.res {
            LzmaSRes::Ok => Ok(()),
            LzmaSRes::Data => Err(XzError::Data),
            LzmaSRes::Fail => Err(XzError::Fail),
        };
        (out, r.consumed, r.status.into(), res)
    }
}

/// `IStateCoder`
pub(crate) enum StateCoder {
    Lzma2(Box<Lzma2State>),
    Bc(Box<BcFilterState>),
}

impl StateCoder {
    fn set_props(&mut self, props: &[u8]) -> SRes {
        match self {
            StateCoder::Lzma2(s) => s.set_props(props),
            StateCoder::Bc(s) => s.set_props(props),
        }
    }
    fn init(&mut self) {
        match self {
            StateCoder::Lzma2(s) => s.decoder.init(),
            StateCoder::Bc(s) => s.init(),
        }
    }
    fn code2(
        &mut self,
        dest: &mut [u8],
        dest_len: usize,
        src: &[u8],
        src_was_finished: bool,
        finish_mode: CoderFinishMode,
    ) -> (usize, usize, CoderStatus, SRes) {
        match self {
            StateCoder::Lzma2(s) => s.code2(dest, dest_len, src, finish_mode),
            StateCoder::Bc(s) => {
                let (d, sl, st) = s.code2(&mut dest[..dest_len], src, src_was_finished);
                (d, sl, st, Ok(()))
            }
        }
    }
    fn filter(&mut self, data: &mut [u8]) -> usize {
        match self {
            StateCoder::Lzma2(_) => data.len(),
            StateCoder::Bc(s) => s.base.filter(data),
        }
    }
}

const MIXCODER_NUM_FILTERS_MAX: usize = 4;

/// `CMixCoder`
pub(crate) struct MixCoder {
    bufs: Vec<Vec<u8>>,
    pub coders: Vec<StateCoder>,
    ids: [u64; MIXCODER_NUM_FILTERS_MAX],
    /// out-buf mode (the output buffer is the LZMA2 dictionary of `coders[0]`)
    out_buf: bool,
    /// is equal to lzmaDecoder.dicPos (in outBuf mode)
    out_written: usize,
    was_finished: bool,
    res: SRes,
    pub status: CoderStatus,
    finished: [bool; MIXCODER_NUM_FILTERS_MAX - 1],
    pos: [usize; MIXCODER_NUM_FILTERS_MAX - 1],
    size: [usize; MIXCODER_NUM_FILTERS_MAX - 1],
    results: [SRes; MIXCODER_NUM_FILTERS_MAX],
}

impl MixCoder {
    fn new() -> Self {
        MixCoder {
            bufs: Vec::new(),
            coders: Vec::new(),
            ids: [0; MIXCODER_NUM_FILTERS_MAX],
            out_buf: false,
            out_written: 0,
            was_finished: false,
            res: Ok(()),
            status: CoderStatus::NotSpecified,
            finished: [false; 3],
            pos: [0; 3],
            size: [0; 3],
            results: [Ok(()); MIXCODER_NUM_FILTERS_MAX],
        }
    }

    fn num_coders(&self) -> usize {
        self.coders.len()
    }

    /// `MixCoder_Init`
    fn init(&mut self) {
        self.size = [0; 3];
        self.pos = [0; 3];
        self.finished = [false; 3];
        for (i, c) in self.coders.iter_mut().enumerate() {
            c.init();
            self.results[i] = Ok(());
        }
        self.out_written = 0;
        self.was_finished = false;
        self.res = Ok(());
        self.status = CoderStatus::NotSpecified;
    }

    /// `MixCoder_SetFromMethod`
    fn set_from_method(&mut self, coder_index: usize, method_id: u64, out_buf: bool) -> Result<StateCoder, XzError> {
        self.ids[coder_index] = method_id;
        if method_id == XZ_ID_LZMA2 {
            return Ok(StateCoder::Lzma2(Box::new(Lzma2State { decoder: Lzma2Dec::new(), out_buf_mode: out_buf })));
        }
        if coder_index == 0 {
            return Err(XzError::Unsupported);
        }
        Ok(StateCoder::Bc(Box::new(BcFilterState::new(method_id, false)?)))
    }

    /// Output buffer of out-buf mode (the LZMA2 dictionary).
    pub fn out_buf_mut(&mut self) -> &mut Vec<u8> {
        match &mut self.coders[0] {
            StateCoder::Lzma2(s) => &mut s.decoder.decoder.dic,
            _ => unreachable!(),
        }
    }

    /// `MixCoder_Code`. If `dest_finish`, the unpack data block is finished at `dest_len_orig`
    /// position, and we can return data that were not processed by filter.
    /// Returns (dest_len, src_len, res).
    fn code(
        &mut self,
        dest: &mut [u8],
        dest_len_orig: usize,
        dest_finish: bool,
        src: &[u8],
        src_was_finished: bool,
        mut finish_mode: CoderFinishMode,
    ) -> (usize, usize, SRes) {
        let mut dest_len = 0usize;
        let mut src_len = 0usize;
        if self.was_finished {
            return (0, 0, self.res);
        }
        self.status = CoderStatus::NotFinished;

        if self.out_buf {
            let mut dest_len2 = dest_len_orig;
            if self.num_coders() != 1 {
                if dest_len2 < self.out_written {
                    return (0, 0, Err(XzError::Fail));
                }
                dest_len2 -= self.out_written;
            }
            let (d2, s2, st, res) = self.coders[0].code2(&mut [], dest_len2, src, src_was_finished, finish_mode);
            self.status = st;
            src_len = s2;
            self.res = res;
            self.out_written += d2;
            let was_finished = st == CoderStatus::FinishedWithMark;
            if res.is_err() || src_was_finished || was_finished {
                self.was_finished = true;
            }
            if self.num_coders() == 1 {
                dest_len = d2;
            } else if self.was_finished {
                let mut processed = self.out_written;
                let out_written = self.out_written;
                let (first, rest) = self.coders.split_at_mut(1);
                let buf = match &mut first[0] {
                    StateCoder::Lzma2(s) => &mut s.decoder.decoder.dic,
                    _ => unreachable!(),
                };
                for c in rest.iter_mut() {
                    processed = c.filter(&mut buf[..processed]);
                    if was_finished || (dest_finish && out_written == dest_len_orig) {
                        processed = out_written;
                    }
                }
                dest_len = processed;
            }
            return (dest_len, src_len, res);
        }

        let n = self.num_coders();
        if n != 1 {
            if self.bufs.is_empty() {
                self.bufs = (0..MIXCODER_NUM_FILTERS_MAX - 1).map(|_| vec![0u8; CODER_BUF_SIZE]).collect();
            }
            finish_mode = CoderFinishMode::Any;
        }

        loop {
            let mut processed = false;
            let mut all_finished = true;
            let mut res_main: SRes = Ok(());
            self.status = CoderStatus::NotFinished;

            for i in 0..n {
                if i != n - 1 && self.pos[i] != self.size[i] {
                    continue;
                }
                if let Err(e) = self.results[i] {
                    if res_main.is_ok() {
                        res_main = Err(e);
                    }
                    continue;
                }
                // split the intermediate buffers: input of coder i is bufs[i-1], output is bufs[i]
                let nb = self.bufs.len();
                let (lo, hi) = self.bufs.split_at_mut(i.min(nb));
                let (src2, src_finished2): (&[u8], bool) = if i == 0 {
                    (&src[src_len..], src_was_finished)
                } else {
                    let k = i - 1;
                    (&lo[k][self.pos[k]..self.size[k]], self.finished[k])
                };
                let (d2, s2, status2, res) = if i == n - 1 {
                    let dl = dest_len_orig - dest_len;
                    self.coders[i].code2(&mut dest[dest_len..], dl, src2, src_finished2, finish_mode)
                } else {
                    self.coders[i].code2(&mut hi[0][..], CODER_BUF_SIZE, src2, src_finished2, finish_mode)
                };
                if let Err(e) = res {
                    self.results[i] = Err(e);
                    if res_main.is_ok() {
                        res_main = Err(e);
                    }
                }
                let encoding_was_finished = status2 == CoderStatus::FinishedWithMark;
                if !encoding_was_finished {
                    all_finished = false;
                    if n == 1 && res.is_ok() {
                        self.status = status2;
                    }
                }
                if i == 0 {
                    src_len += s2;
                } else {
                    self.pos[i - 1] += s2;
                }
                if i == n - 1 {
                    dest_len += d2;
                } else {
                    self.size[i] = d2;
                    self.pos[i] = 0;
                    self.finished[i] = encoding_was_finished;
                }
                if d2 != 0 || s2 != 0 {
                    processed = true;
                }
            }
            if !processed {
                if all_finished {
                    self.status = CoderStatus::FinishedWithMark;
                }
                return (dest_len, src_len, res_main);
            }
        }
    }
}

/// `XzDecMix_Init`
fn xz_dec_mix_init(p: &mut MixCoder, block: &XzBlock, out_buf: Option<Vec<u8>>) -> SRes {
    let num_filters = block.num_filters();
    let out_buf_mode = out_buf.is_some();
    let mut need_re_init = true;
    if num_filters == p.num_coders() && p.out_buf == out_buf_mode {
        need_re_init = false;
        for i in 0..num_filters {
            if p.ids[i] != block.filters[num_filters - 1 - i].id {
                need_re_init = true;
                break;
            }
        }
    }
    p.out_buf = out_buf_mode;
    if need_re_init {
        p.coders.clear();
        for i in 0..num_filters {
            let c = p.set_from_method(i, block.filters[num_filters - 1 - i].id, out_buf_mode)?;
            p.coders.push(c);
        }
    } else if block.filters[num_filters - 1].id != XZ_ID_LZMA2 {
        // MixCoder_ResetFromMethod
        return Err(XzError::Unsupported);
    }
    if let Some(ob) = out_buf {
        match &mut p.coders[0] {
            StateCoder::Lzma2(s) => s.decoder.decoder.dic = ob,
            _ => return Err(XzError::Fail),
        }
    }
    for i in 0..num_filters {
        let f = &block.filters[num_filters - 1 - i];
        p.coders[i].set_props(f.props())?;
    }
    p.init();
    Ok(())
}

/// `EXzState`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XzState {
    StreamHeader,
    StreamIndex,
    StreamIndexCrc,
    StreamFooter,
    StreamPadding,
    BlockHeader,
    Block,
    BlockFooter,
}

/// Result of [`XzUnpacker::code`].
#[derive(Clone, Copy, Debug)]
pub struct XzCodeResult {
    pub dest_len: usize,
    pub src_len: usize,
    pub status: CoderStatus,
    pub res: SRes,
}

/// `CXzUnpacker`: the xz stream state machine.
pub struct XzUnpacker {
    pub state: XzState,
    pub pos: usize,
    align_pos: usize,
    index_pre_size: usize,
    pub stream_flags: XzStreamFlags,
    pub block_header_size: usize,
    pub pack_size: u64,
    pub unpack_size: u64,
    /// number of finished blocks in current stream
    pub num_blocks: u64,
    index_size: u64,
    index_pos: u64,
    pub pad_size: u64,
    pub num_started_streams: u64,
    pub num_finished_streams: u64,
    pub num_total_blocks: u64,
    crc: u32,
    pub(crate) decoder: MixCoder,
    pub block: XzBlock,
    check: XzCheck,
    sha: Sha256,
    pub parse_mode: bool,
    pub header_parsed_ok: bool,
    pub decode_to_stream_signature: bool,
    pub decode_only_one_block: bool,
    /// Extension: stop (like `decode_to_stream_signature`) at the signature of the second stream.
    pub single_stream: bool,
    /// out-buf mode: unpack the block into a caller-supplied buffer (`set_out_buf`)
    out_buf: Option<Vec<u8>>,
    out_buf_active: bool,
    /// the size of data in out buffer that were fully unpacked
    pub out_data_written: usize,
    sha_digest: [u8; 32],
    pub buf: Box<[u8; XZ_BLOCK_HEADER_SIZE_MAX]>,
    /// Extension: bit mask of the check types of all started streams.
    pub check_types_mask: u32,
    /// Extension: first block header seen (for "Method" display).
    pub first_block: Option<XzBlock>,
}

impl Default for XzUnpacker {
    fn default() -> Self {
        Self::new()
    }
}

impl XzUnpacker {
    /// `XzUnpacker_Construct`
    pub fn new() -> Self {
        let mut p = XzUnpacker {
            state: XzState::StreamHeader,
            pos: 0,
            align_pos: 0,
            index_pre_size: 0,
            stream_flags: 0,
            block_header_size: 0,
            pack_size: 0,
            unpack_size: 0,
            num_blocks: 0,
            index_size: 0,
            index_pos: 0,
            pad_size: 0,
            num_started_streams: 0,
            num_finished_streams: 0,
            num_total_blocks: 0,
            crc: 0,
            decoder: MixCoder::new(),
            block: XzBlock::default(),
            check: XzCheck::new(0),
            sha: Sha256::new(),
            parse_mode: false,
            header_parsed_ok: false,
            decode_to_stream_signature: false,
            decode_only_one_block: false,
            single_stream: false,
            out_buf: None,
            out_buf_active: false,
            out_data_written: 0,
            sha_digest: [0; 32],
            buf: Box::new([0; XZ_BLOCK_HEADER_SIZE_MAX]),
            check_types_mask: 0,
            first_block: None,
        };
        p.init();
        p
    }

    /// `XzUnpacker_Init`
    pub fn init(&mut self) {
        self.state = XzState::StreamHeader;
        self.pos = 0;
        self.num_started_streams = 0;
        self.num_finished_streams = 0;
        self.num_total_blocks = 0;
        self.pad_size = 0;
        self.decode_only_one_block = false;
        self.parse_mode = false;
        self.decode_to_stream_signature = false;
        self.out_data_written = 0;
        self.check_types_mask = 0;
        self.first_block = None;
    }

    /// `XzUnpacker_SetOutBuf`: the next block is unpacked into `buf` (its length is the limit).
    pub fn set_out_buf(&mut self, buf: Option<Vec<u8>>) {
        self.out_buf_active = buf.is_some();
        self.out_buf = buf;
    }

    /// Takes back the out buffer (after the block was decoded).
    pub fn take_out_buf(&mut self) -> Vec<u8> {
        if self.out_buf_active && self.out_buf.is_none() && !self.decoder.coders.is_empty() {
            self.out_buf_active = false;
            return std::mem::take(self.decoder.out_buf_mut());
        }
        self.out_buf_active = false;
        self.out_buf.take().unwrap_or_default()
    }

    /// `XzUnpacker_PrepareToRandomBlockDecoding`
    pub fn prepare_to_random_block_decoding(&mut self) {
        self.index_size = 0;
        self.num_blocks = 0;
        self.sha.reset();
        self.state = XzState::BlockHeader;
        self.pos = 0;
        self.decode_only_one_block = true;
    }

    /// `XzUnpacker_UpdateIndex`
    pub fn update_index(&mut self, pack_size: u64, unpack_size: u64) {
        let mut temp = [0u8; 32];
        let mut num = xz_write_var_int(&mut temp, pack_size);
        num += xz_write_var_int(&mut temp[num..], unpack_size);
        self.sha.update(&temp[..num]);
        self.index_size += num as u64;
        self.num_blocks += 1;
    }

    /// `XzUnpacker_GetPackSizeForIndex`
    pub fn pack_size_for_index(&self) -> u64 {
        self.pack_size + self.block_header_size as u64 + xz_flags_check_size(self.stream_flags) as u64
    }

    /// `XzUnpacker_IsBlockFinished`
    pub fn is_block_finished(&self) -> bool {
        self.state == XzState::BlockHeader && self.pos == 0
    }

    /// `XzUnpacker_IsStreamWasFinished`
    pub fn is_stream_was_finished(&self) -> bool {
        self.state == XzState::StreamPadding && (self.pad_size & 3) == 0
    }

    /// `XzUnpacker_GetExtraSize`
    pub fn extra_size(&self) -> u64 {
        match self.state {
            XzState::StreamPadding => self.pad_size,
            XzState::StreamHeader => self.pad_size + self.pos as u64,
            _ => 0,
        }
    }

    /// Initializes the block decoder after a header was parsed in `parse_mode`
    /// (the `XzDecMix_Init` call that parse mode skips).
    pub fn init_block_decoder(&mut self) -> SRes {
        let ob = self.out_buf.take();
        xz_dec_mix_init(&mut self.decoder, &self.block, ob)
    }

    /// `XzUnpacker_Code`. `dest == None` means out-buf mode (data goes to the buffer set with
    /// `set_out_buf`); `dest_limit` is the output size limit (`*destLen`).
    pub fn code(
        &mut self,
        mut dest: Option<&mut [u8]>,
        dest_limit: usize,
        src: &[u8],
        src_finished: bool,
        finish_mode: CoderFinishMode,
    ) -> XzCodeResult {
        let dest_len_orig = dest_limit;
        let src_len_orig = src.len();
        let mut r = XzCodeResult { dest_len: 0, src_len: 0, status: CoderStatus::NotSpecified, res: Ok(()) };
        macro_rules! ret {
            ($e:expr) => {{
                r.res = $e;
                return r;
            }};
        }

        loop {
            if self.state == XzState::Block {
                let mut dest_len2 = dest_len_orig - r.dest_len;
                let mut src_len2 = src_len_orig - r.src_len;
                let mut finish_mode2 = finish_mode;
                let mut src_finished2 = src_finished;
                let mut dest_finish = false;

                if self.block.pack_size != u64::MAX {
                    let rem = self.block.pack_size - self.pack_size;
                    if src_len2 as u64 >= rem {
                        src_finished2 = true;
                        src_len2 = rem as usize;
                    }
                    if rem == 0 && self.block.unpack_size == self.unpack_size {
                        ret!(Err(XzError::Data));
                    }
                }
                if self.block.unpack_size != u64::MAX {
                    let rem = self.block.unpack_size - self.unpack_size;
                    if dest_len2 as u64 >= rem {
                        dest_finish = true;
                        finish_mode2 = CoderFinishMode::End;
                        dest_len2 = rem as usize;
                    }
                }
                let s = &src[r.src_len..r.src_len + src_len2];
                let (d2, s2, res) = match dest.as_deref_mut() {
                    Some(d) if !self.out_buf_active => {
                        let out = &mut d[r.dest_len..];
                        let (d2, s2, res) = self.decoder.code(out, dest_len2, dest_finish, s, src_finished2, finish_mode2);
                        self.check.update(&out[..d2]);
                        (d2, s2, res)
                    }
                    _ => {
                        let (d2, s2, res) = self.decoder.code(&mut [], dest_len2, dest_finish, s, src_finished2, finish_mode2);
                        let w = self.out_data_written;
                        let ob = self.decoder.out_buf_mut();
                        self.check.update(&ob[w..w + d2]);
                        (d2, s2, res)
                    }
                };
                r.status = self.decoder.status;
                self.out_data_written += d2;
                r.src_len += s2;
                self.pack_size += s2 as u64;
                r.dest_len += d2;
                self.unpack_size += d2 as u64;
                if let Err(e) = res {
                    ret!(Err(e));
                }
                if r.status != CoderStatus::FinishedWithMark {
                    if self.block.pack_size == self.pack_size && r.status == CoderStatus::NeedsMoreInput {
                        r.status = CoderStatus::NotSpecified;
                        ret!(Err(XzError::Data));
                    }
                    return r;
                }
                {
                    self.update_index(self.pack_size_for_index(), self.unpack_size);
                    self.state = XzState::BlockFooter;
                    self.pos = 0;
                    self.align_pos = 0;
                    r.status = CoderStatus::NotSpecified;
                    if (self.block.pack_size != u64::MAX && self.block.pack_size != self.pack_size)
                        || (self.block.unpack_size != u64::MAX && self.block.unpack_size != self.unpack_size)
                    {
                        ret!(Err(XzError::Data));
                    }
                }
            }

            let mut src_rem = src_len_orig - r.src_len;
            if src_rem == 0 && self.state != XzState::BlockFooter {
                r.status = CoderStatus::NeedsMoreInput;
                return r;
            }
            let sp = r.src_len;

            match self.state {
                XzState::StreamHeader => {
                    if self.pos < XZ_STREAM_HEADER_SIZE {
                        if self.pos < XZ_SIG_SIZE && src[sp] != XZ_SIG[self.pos] {
                            ret!(Err(XzError::NoArchive));
                        }
                        if self.decode_to_stream_signature || (self.single_stream && self.num_finished_streams != 0) {
                            return r;
                        }
                        self.buf[self.pos] = src[sp];
                        self.pos += 1;
                        r.src_len += 1;
                    } else {
                        match xz_parse_header(&self.buf[..]) {
                            Ok(f) => self.stream_flags = f,
                            Err(e) => ret!(Err(e)),
                        }
                        self.check_types_mask |= 1 << xz_flags_check_type(self.stream_flags);
                        self.num_started_streams += 1;
                        self.index_size = 0;
                        self.num_blocks = 0;
                        self.sha.reset();
                        self.state = XzState::BlockHeader;
                        self.pos = 0;
                    }
                }
                XzState::BlockHeader => {
                    if self.pos == 0 {
                        self.buf[0] = src[sp];
                        self.pos = 1;
                        r.src_len += 1;
                        if self.buf[0] == 0 {
                            if self.decode_only_one_block {
                                ret!(Err(XzError::Data));
                            }
                            let nb = self.num_blocks;
                            self.index_pre_size = 1 + xz_write_var_int(&mut self.buf[1..], nb);
                            self.index_pos = self.index_pre_size as u64;
                            self.index_size += self.index_pre_size as u64;
                            self.sha_digest = self.sha.finalize_reset();
                            self.crc = sz_hash::crc32_update(0, &self.buf[..self.index_pre_size]);
                            self.state = XzState::StreamIndex;
                            continue;
                        }
                        self.block_header_size = ((self.buf[0] as usize) << 2) + 4;
                        continue;
                    }
                    if self.pos != self.block_header_size {
                        let cur = (self.block_header_size - self.pos).min(src_rem);
                        self.buf[self.pos..self.pos + cur].copy_from_slice(&src[sp..sp + cur]);
                        self.pos += cur;
                        r.src_len += cur;
                    } else {
                        match XzBlock::parse(&self.buf[..self.block_header_size]) {
                            Ok(b) => self.block = b,
                            Err(e) => ret!(Err(e)),
                        }
                        if !self.block.are_supported_filters() {
                            ret!(Err(XzError::Unsupported));
                        }
                        if self.first_block.is_none() {
                            self.first_block = Some(self.block);
                        }
                        self.num_total_blocks += 1;
                        self.state = XzState::Block;
                        self.pack_size = 0;
                        self.unpack_size = 0;
                        self.check.init(xz_flags_check_type(self.stream_flags));
                        if self.parse_mode {
                            self.header_parsed_ok = true;
                            return r;
                        }
                        if let Err(e) = self.init_block_decoder() {
                            ret!(Err(e));
                        }
                    }
                }
                XzState::BlockFooter => {
                    if ((self.pack_size as usize).wrapping_add(self.align_pos) & 3) != 0 {
                        if src_rem == 0 {
                            r.status = CoderStatus::NeedsMoreInput;
                            return r;
                        }
                        r.src_len += 1;
                        self.align_pos += 1;
                        if src[sp] != 0 {
                            ret!(Err(XzError::Crc));
                        }
                    } else {
                        let check_size = xz_flags_check_size(self.stream_flags);
                        let mut cur = check_size - self.pos;
                        if cur != 0 {
                            if src_rem == 0 {
                                r.status = CoderStatus::NeedsMoreInput;
                                return r;
                            }
                            cur = cur.min(src_rem);
                            self.buf[self.pos..self.pos + cur].copy_from_slice(&src[sp..sp + cur]);
                            self.pos += cur;
                            r.src_len += cur;
                            if check_size != self.pos {
                                continue;
                            }
                        }
                        {
                            let mut digest = [0u8; XZ_CHECK_SIZE_MAX];
                            self.state = XzState::BlockHeader;
                            self.pos = 0;
                            if self.check.finalize(&mut digest) != 0 && digest[..check_size] != self.buf[..check_size] {
                                ret!(Err(XzError::Crc));
                            }
                            if self.decode_only_one_block {
                                r.status = CoderStatus::FinishedWithMark;
                                return r;
                            }
                        }
                    }
                }
                XzState::StreamIndex => {
                    if self.pos < self.index_pre_size {
                        r.src_len += 1;
                        let b = self.buf[self.pos];
                        self.pos += 1;
                        if src[sp] != b {
                            ret!(Err(XzError::Crc));
                        }
                    } else if self.index_pos < self.index_size {
                        let cur = self.index_size - self.index_pos;
                        if src_rem as u64 > cur {
                            src_rem = cur as usize;
                        }
                        let d = &src[sp..sp + src_rem];
                        self.crc = sz_hash::crc32_update(self.crc, d);
                        self.sha.update(d);
                        r.src_len += src_rem;
                        self.index_pos += src_rem as u64;
                    } else if (self.index_pos & 3) != 0 {
                        let b = src[sp];
                        self.crc = sz_hash::crc32_update(self.crc, &[b]);
                        r.src_len += 1;
                        self.index_pos += 1;
                        self.index_size += 1;
                        if b != 0 {
                            ret!(Err(XzError::Crc));
                        }
                    } else {
                        self.state = XzState::StreamIndexCrc;
                        self.index_size += 4;
                        self.pos = 0;
                        let digest = self.sha.finalize_reset();
                        if digest != self.sha_digest {
                            ret!(Err(XzError::Crc));
                        }
                    }
                }
                XzState::StreamIndexCrc => {
                    if self.pos < 4 {
                        r.src_len += 1;
                        self.buf[self.pos] = src[sp];
                        self.pos += 1;
                    } else {
                        self.state = XzState::StreamFooter;
                        self.pos = 0;
                        if self.crc != u32::from_le_bytes(self.buf[..4].try_into().unwrap()) {
                            ret!(Err(XzError::Crc));
                        }
                    }
                }
                XzState::StreamFooter => {
                    let cur = (XZ_STREAM_FOOTER_SIZE - self.pos).min(src_rem);
                    self.buf[self.pos..self.pos + cur].copy_from_slice(&src[sp..sp + cur]);
                    self.pos += cur;
                    r.src_len += cur;
                    if self.pos == XZ_STREAM_FOOTER_SIZE {
                        self.state = XzState::StreamPadding;
                        self.num_finished_streams += 1;
                        self.pad_size = 0;
                        if !xz_check_footer(self.stream_flags, self.index_size, &self.buf[..XZ_STREAM_FOOTER_SIZE]) {
                            ret!(Err(XzError::Crc));
                        }
                    }
                }
                XzState::StreamPadding => {
                    if src[sp] != 0 {
                        if (self.pad_size & 3) != 0 {
                            ret!(Err(XzError::NoArchive));
                        }
                        self.pos = 0;
                        self.state = XzState::StreamHeader;
                    } else {
                        r.src_len += 1;
                        self.pad_size += 1;
                    }
                }
                XzState::Block => {}
            }
        }
    }
}

/// `CXzStatInfo`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XzStatInfo {
    pub unpack_size_defined: bool,
    pub num_streams_defined: bool,
    pub num_blocks_defined: bool,
    /// there are some additional data after good xz streams, and that data is not new xz stream.
    pub data_after_end: bool,
    /// Decoding was Truncated, we need only partial output data
    pub decoding_truncated: bool,
    /// pack size processed (excluding data after the end of xz stream, if it was not correct)
    pub in_size: u64,
    pub out_size: u64,
    pub num_streams: u64,
    pub num_blocks: u64,
    /// the error code of xz streams data decoding
    pub decode_res: SRes,
    /// Extension: bit mask (`1 << check_type`) of the check types of the decoded streams.
    pub check_types_mask: u32,
    /// Extension: the first block header (for "Method" display), if one was decoded.
    pub first_block: Option<XzBlock>,
    /// true if the multi-threaded decoder was used
    pub is_mt: bool,
}

impl Default for XzStatInfo {
    fn default() -> Self {
        XzStatInfo {
            unpack_size_defined: false,
            num_streams_defined: false,
            num_blocks_defined: false,
            data_after_end: false,
            decoding_truncated: false,
            in_size: 0,
            out_size: 0,
            num_streams: 0,
            num_blocks: 0,
            decode_res: Ok(()),
            check_types_mask: 0,
            first_block: None,
            is_mt: false,
        }
    }
}

impl XzStatInfo {
    /// Method string as XzHandler shows it after decoding: filters of the first block, then the
    /// check names (e.g. `"LZMA2:26 CRC64"`).
    pub fn method_string(&self) -> String {
        let mut s = self.first_block.map(|b| b.method_string()).unwrap_or_default();
        let c = check_mask_string(self.check_types_mask);
        if !c.is_empty() {
            if !s.is_empty() {
                s.push(' ');
            }
            s.push_str(&c);
        }
        s
    }
}

/// `XzStatInfo_SetStat`: transforms unpacker result and status to combined results.
pub fn xz_stat_info_set_stat(
    dec: &XzUnpacker,
    finish_mode: bool,
    in_processed: u64,
    mut res: SRes,
    status: CoderStatus,
    decoding_truncated: bool,
    stat: &mut XzStatInfo,
) {
    stat.decoding_truncated = decoding_truncated;
    stat.in_size = in_processed;
    stat.num_streams = dec.num_started_streams;
    stat.num_blocks = dec.num_total_blocks;
    stat.unpack_size_defined = true;
    stat.num_streams_defined = true;
    stat.num_blocks_defined = true;
    stat.check_types_mask |= dec.check_types_mask;
    if stat.first_block.is_none() {
        stat.first_block = dec.first_block;
    }
    let mut extra_size = dec.extra_size();
    match res {
        Ok(()) => {
            if status == CoderStatus::NeedsMoreInput {
                extra_size = 0;
                if !dec.is_stream_was_finished() {
                    res = Err(XzError::InputEof);
                }
            } else if !decoding_truncated || finish_mode {
                res = Err(XzError::Data);
            }
        }
        Err(XzError::NoArchive) => {
            // if there were good xz streams before error
            if in_processed != extra_size {
                stat.data_after_end = true;
                res = Ok(());
            }
        }
        _ => {}
    }
    if stat.decode_res.is_ok() {
        stat.decode_res = res;
    }
    stat.in_size -= extra_size;
}
