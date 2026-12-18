//! Port of 7z2606-src/C/Bcj2Enc.c, C/Bcj2.h (encoder part) and the CEncoder of
//! CPP/7zip/Compress/Bcj2Coder.cpp (including the ICompressGetSubStreamSize logic used in
//! solid 7z blocks).

use crate::bcj2_dec::{BCJ2_NUM_STREAMS, BCJ2_STREAM_CALL, BCJ2_STREAM_MAIN, BCJ2_STREAM_RC};
use crate::bcj2_scan::copy_until_marker;
use std::io::{ErrorKind, Read, Write};
use sz_core::codec::CoderProps;
use sz_core::{CoderProgress, CoderPropId, PropValue, Result, SzError};

const ENC_STATE_ORIG: u32 = BCJ2_NUM_STREAMS as u32;
const ENC_STATE_FINISHED: u32 = ENC_STATE_ORIG + 1;

const K_TOP_VALUE: u32 = 1 << 24;
const K_NUM_BIT_MODEL_TOTAL_BITS: u32 = 11;
const K_BIT_MODEL_TOTAL: u32 = 1 << K_NUM_BIT_MODEL_TOTAL_BITS;
const K_NUM_MOVE_BITS: u32 = 5;

/// BCJ2_ENC_FileSize_MAX
const FILE_SIZE_MAX: u64 = 0u64.wrapping_sub(2);
/// BCJ2_ENC_FileSizeField_UNLIMITED
const FILE_SIZE_FIELD_UNLIMITED: u64 = u64::MAX;
/// BCJ2_ENC_RELAT_LIMIT_DEFAULT
pub const BCJ2_ENC_RELAT_LIMIT_DEFAULT: u32 = 0x0f << 24;
/// BCJ2_ENC_RELAT_LIMIT_MAX
pub const BCJ2_ENC_RELAT_LIMIT_MAX: u32 = 1 << 31;

const NUM_SHIFT_BITS: u32 = 24;
const CONV_FLAG: u32 = 1 << 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FinishMode {
    Continue,
    EndBlock,
    EndStream,
}

#[inline(always)]
fn is_32bit_stream(s: u32) -> bool {
    s.wrapping_sub(BCJ2_STREAM_CALL) < 2
}

/// CBcj2Enc. Buffer pointers are indices: `bufs/lims` index the four output buffers passed to
/// `encode`, `src/src_lim` index the current source slice (the input buffer, or `temp`).
struct Bcj2Enc {
    bufs: [usize; BCJ2_NUM_STREAMS],
    lims: [usize; BCJ2_NUM_STREAMS],
    src: usize,
    src_lim: usize,
    state: u32,
    finish_mode: FinishMode,
    context: u8,
    flush_rem: u8,
    is_flush_state: bool,
    cache: u8,
    range: u32,
    low: u64,
    cache_size: u64,
    ip64: u64,
    file_ip64: u64,
    file_size64_minus1: u64,
    relat_limit: u32,
    temp_target: u32,
    temp_pos: usize,
    temp: [u8; 8],
    probs: [u16; 2 + 256],
}

impl Bcj2Enc {
    /// Bcj2Enc_Init
    fn new() -> Self {
        Bcj2Enc {
            bufs: [0; 4],
            lims: [0; 4],
            src: 0,
            src_lim: 0,
            state: ENC_STATE_ORIG,
            finish_mode: FinishMode::Continue,
            context: 0,
            flush_rem: 5,
            is_flush_state: false,
            cache: 0,
            range: 0xffff_ffff,
            low: 0,
            cache_size: 1,
            ip64: 0,
            file_ip64: 0,
            file_size64_minus1: FILE_SIZE_FIELD_UNLIMITED,
            relat_limit: BCJ2_ENC_RELAT_LIMIT_DEFAULT,
            temp_target: 0,
            temp_pos: 0,
            temp: [0; 8],
            probs: [(K_BIT_MODEL_TOTAL >> 1) as u16; 2 + 256],
        }
    }

    fn is_finished(&self) -> bool {
        self.flush_rem == 0
    }

    /// Bcj2_RangeEnc_ShiftLow. Returns true if the RC buffer is full.
    #[inline(always)]
    fn shift_low(&mut self, rc_out: &mut [u8]) -> bool {
        let low = self.low as u32;
        let high = (self.low >> 32) as u32;
        if low < 0xff00_0000 || high != 0 {
            let rc = BCJ2_STREAM_RC as usize;
            let mut buf = self.bufs[rc];
            loop {
                if buf == self.lims[rc] {
                    self.state = BCJ2_STREAM_RC;
                    self.bufs[rc] = buf;
                    return true;
                }
                rc_out[buf] = (self.cache as u32).wrapping_add(high) as u8;
                buf += 1;
                self.cache = 0xff;
                self.cache_size -= 1;
                if self.cache_size == 0 {
                    break;
                }
            }
            self.bufs[rc] = buf;
            self.cache = (low >> 24) as u8;
        }
        self.cache_size += 1;
        self.low = (low << 8) as u64;
        false
    }

    /// Bcj2Enc_Encode_2
    #[inline(never)]
    fn encode_2(&mut self, sb: &[u8], outs: &mut [Vec<u8>; 4]) {
        if !self.is_flush_state {
            let state = self.state;
            if is_32bit_stream(state) {
                let s = state as usize;
                let cur = self.bufs[s];
                if cur == self.lims[s] {
                    return;
                }
                outs[s][cur..cur + 4].copy_from_slice(&self.temp_target.to_be_bytes());
                self.bufs[s] = cur + 4;
            }
            self.state = ENC_STATE_ORIG;
            let mut src = self.src;
            let mut v: u32 = self.context as u32;

            loop {
                let mut ip: u64;
                if self.range < K_TOP_VALUE {
                    self.src = src;
                    self.context = v as u8;
                    if self.shift_low(&mut outs[BCJ2_STREAM_RC as usize]) {
                        return;
                    }
                    self.range <<= 8;
                    src = self.src;
                    v = self.context as u32;
                }
                {
                    let main_i = BCJ2_STREAM_MAIN as usize;
                    let mut dest = self.bufs[main_i];
                    let src_lim = {
                        let rem_src = self.src_lim - src;
                        let mut rem = self.lims[main_i] - dest;
                        if rem >= rem_src {
                            rem = rem_src;
                        }
                        src + rem
                    };
                    let main_out = &mut outs[main_i];
                    debug_assert!(src_lim <= sb.len());
                    debug_assert!(dest + (src_lim - src) <= main_out.len());

                    // ONE_ITER loop: copy bytes up to and including the first byte that
                    // completes a marker; src stays on the marker byte (or reaches src_lim).
                    let run = &sb[src..src_lim];
                    let n = run.len();
                    let prev = v as u8;
                    match copy_until_marker(prev, run, &mut main_out[dest..dest + n]) {
                        Some(i) => {
                            dest += i + 1;
                            let p = if i == 0 { prev } else { run[i - 1] };
                            v = ((p as u32) << NUM_SHIFT_BITS) | run[i] as u32;
                            src += i;
                        }
                        None => {
                            dest += n;
                            if n != 0 {
                                let p = if n == 1 { prev } else { run[n - 2] };
                                v = ((p as u32) << NUM_SHIFT_BITS) | run[n - 1] as u32;
                            }
                            src = src_lim;
                        }
                    }

                    ip = self.ip64 + (dest - self.bufs[main_i]) as u64;
                    self.bufs[main_i] = dest;
                    self.ip64 = ip;

                    if src == src_lim {
                        self.src = src;
                        self.context = v as u8;
                        if src != self.src_lim {
                            self.state = BCJ2_STREAM_MAIN;
                            return;
                        }
                        if self.finish_mode != FinishMode::EndStream {
                            return;
                        }
                        self.is_flush_state = true;
                        break;
                    }
                    src += 1;
                }
                // marker was found
                {
                    if self.src_lim - src >= 4 {
                        let relat =
                            u32::from_le_bytes([sb[src], sb[src + 1], sb[src + 2], sb[src + 3]]);
                        ip = ip.wrapping_sub(self.file_ip64);
                        if ip > ((v.wrapping_add(0x20) >> 5) & 1) as u64
                            && ((ip as i64)
                                .wrapping_add(4)
                                .wrapping_add(relat as i32 as i64)
                                as u64)
                                <= self.file_size64_minus1
                            && (relat.wrapping_add(self.relat_limit) >> 1) < self.relat_limit
                        {
                            v |= CONV_FLAG;
                        }
                    } else if self.finish_mode == FinishMode::Continue {
                        // (p->srcLim - src < 4): wait for more data
                        self.ip64 -= 1;
                        self.bufs[BCJ2_STREAM_MAIN as usize] -= 1;
                        src -= 1;
                        v >>= NUM_SHIFT_BITS;
                        self.src = src;
                        self.context = v as u8;
                        return;
                    }
                    {
                        let c = (v.wrapping_add(0x17) >> 6) & 1;
                        let idx = ((0u32.wrapping_sub(c) & ((v >> NUM_SHIFT_BITS) as u8 as u32))
                            + c
                            + ((v >> 5) & 1)) as usize;
                        let ttt = self.probs[idx] as u32;
                        let bound = (self.range >> K_NUM_BIT_MODEL_TOTAL_BITS) * ttt;
                        if (v & CONV_FLAG) == 0 {
                            self.range = bound;
                            self.probs[idx] =
                                (ttt + ((K_BIT_MODEL_TOTAL - ttt) >> K_NUM_MOVE_BITS)) as u16;
                            continue;
                        }
                        self.low += bound as u64;
                        self.range -= bound;
                        self.probs[idx] = (ttt - (ttt >> K_NUM_MOVE_BITS)) as u16;
                    }
                    {
                        let cj = ((v.wrapping_add(0x57) >> 6) & 1) + BCJ2_STREAM_CALL;
                        let mut ip = self.ip64;
                        v = u32::from_le_bytes([sb[src], sb[src + 1], sb[src + 2], sb[src + 3]]);
                        ip += 4;
                        self.ip64 = ip;
                        src += 4;
                        let absol = (ip as u32).wrapping_add(v);
                        let s = cj as usize;
                        let cur = self.bufs[s];
                        v >>= 24;
                        if cur == self.lims[s] {
                            self.state = cj;
                            self.temp_target = absol;
                            self.src = src;
                            self.context = v as u8;
                            return;
                        }
                        outs[s][cur..cur + 4].copy_from_slice(&absol.to_be_bytes());
                        self.bufs[s] = cur + 4;
                    }
                }
            }
        }

        while self.flush_rem != 0 {
            if self.shift_low(&mut outs[BCJ2_STREAM_RC as usize]) {
                return;
            }
            self.flush_rem -= 1;
        }
        self.state = ENC_STATE_FINISHED;
    }

    /// Bcj2Enc_Encode: wraps `encode_2` with the 4-byte look-ahead `temp` buffer.
    fn encode(&mut self, inbuf: &[u8], outs: &mut [Vec<u8>; 4]) {
        if self.temp_pos != 0 {
            let mut extra = 0usize;
            loop {
                let src = self.src;
                let src_lim = self.src_lim;
                let finish_mode = self.finish_mode;
                if src != src_lim {
                    self.finish_mode = FinishMode::Continue;
                }
                let temp = self.temp;
                self.src = 0;
                self.src_lim = self.temp_pos;
                self.encode_2(&temp[..], outs);
                let num = self.src;
                let temp_pos = self.temp_pos - num;
                self.temp_pos = temp_pos;
                for i in 0..temp_pos {
                    self.temp[i] = temp[i + num];
                }
                self.src = src;
                self.src_lim = src_lim;
                self.finish_mode = finish_mode;
                if self.state != ENC_STATE_ORIG {
                    if extra >= temp_pos {
                        extra = temp_pos;
                    }
                    self.src = src - extra;
                    self.temp_pos = temp_pos - extra;
                    return;
                }
                if src == src_lim {
                    return;
                }
                if extra >= temp_pos {
                    self.src = src - temp_pos;
                    self.temp_pos = 0;
                    break;
                }
                self.temp[temp_pos] = inbuf[src];
                self.temp_pos = temp_pos + 1;
                self.src = src + 1;
                extra += 1;
            }
        }

        self.encode_2(inbuf, outs);

        if self.state == ENC_STATE_ORIG {
            let src = self.src;
            let rem = self.src_lim - src;
            if rem != 0 {
                self.temp[..rem].copy_from_slice(&inbuf[src..src + rem]);
                self.src = self.src_lim;
                self.temp_pos = rem;
            }
        }
    }
}

/// Result of ICompressGetSubStreamSize::GetSubStreamSize.
enum SubStreamSize {
    /// S_OK
    Known(u64),
    /// S_FALSE: size not known (yet).
    Unknown,
    /// E_NOTIMPL: the input has no sub-stream information.
    #[allow(dead_code)]
    NotImpl,
}

/// Emulates 7-Zip's CFolderInStream (7zFolderInStream.cpp) when the sizes of the files of a
/// solid block are known: a `Read` never crosses a file boundary, and GetSubStreamSize
/// answers S_OK only for files that were opened already. This reproduces the exact BCJ2
/// conversion decisions of 7-Zip in solid archives.
struct FolderIn<'a> {
    inner: &'a mut dyn Read,
    sizes: Vec<u64>,
    /// Number of files closed (CFolderInStream::Sizes.Size()).
    closed: usize,
    /// Is file `closed` currently open?
    open: bool,
    pos: u64,
}

impl<'a> FolderIn<'a> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.open {
                let rem = self.sizes[self.closed] - self.pos;
                if rem != 0 && !buf.is_empty() {
                    let want = (rem.min(buf.len() as u64) as usize).min(1 << 20);
                    let n = read_retry(self.inner, &mut buf[..want])?;
                    if n != 0 {
                        self.pos += n as u64;
                        return Ok(n);
                    }
                    // input ended before the declared size: treat file as finished
                    self.sizes[self.closed] = self.pos;
                }
                if buf.is_empty() {
                    return Ok(0);
                }
                self.open = false;
                self.closed += 1;
                self.pos = 0;
            }
            if self.closed >= self.sizes.len() {
                // after the declared files: pass through anything else
                return read_retry(self.inner, buf);
            }
            self.open = true;
        }
    }

    fn sub_stream_size(&self, index: u64) -> SubStreamSize {
        let closed = self.closed as u64;
        if index > closed {
            return SubStreamSize::Unknown;
        }
        if index < closed {
            return SubStreamSize::Known(self.sizes[index as usize]);
        }
        if self.open {
            SubStreamSize::Known(self.sizes[self.closed])
        } else {
            SubStreamSize::Unknown
        }
    }
}

fn read_retry(r: &mut dyn Read, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match r.read(buf) {
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

/// BCJ2 encoder (NCompress::NBcj2::CEncoder): 1 input stream -> 4 output streams
/// (0 = MAIN, 1 = CALL, 2 = JUMP, 3 = RC).
pub struct Bcj2Encoder {
    relat_lim: u32,
    buf_sizes: [usize; BCJ2_NUM_STREAMS + 1],
    sub_stream_sizes: Option<Vec<u64>>,
    out_sizes: [u64; BCJ2_NUM_STREAMS],
}

impl Default for Bcj2Encoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Bcj2Encoder {
    pub fn new() -> Self {
        Bcj2Encoder {
            relat_lim: BCJ2_ENC_RELAT_LIMIT_DEFAULT,
            buf_sizes: [1 << 18; BCJ2_NUM_STREAMS + 1],
            sub_stream_sizes: None,
            out_sizes: [0; 4],
        }
    }

    /// CEncoder::SetCoderProperties: kDictionarySize sets the relative-offset limit
    /// (<= 1 << 31); kNumThreads / kLevel and ids >= kReduceSize are ignored.
    pub fn set_props(&mut self, props: &CoderProps) -> Result<()> {
        let mut relat_lim = BCJ2_ENC_RELAT_LIMIT_DEFAULT;
        for (id, val) in props {
            if (*id as u32) >= CoderPropId::ReduceSize as u32 {
                continue;
            }
            match id {
                CoderPropId::DictionarySize => {
                    let PropValue::U32(v) = val else {
                        return Err(SzError::InvalidArg("BCJ2 d prop type".into()));
                    };
                    relat_lim = *v;
                    if relat_lim > BCJ2_ENC_RELAT_LIMIT_MAX {
                        return Err(SzError::InvalidArg("BCJ2 relat limit".into()));
                    }
                }
                CoderPropId::NumThreads | CoderPropId::Level => continue,
                _ => return Err(SzError::InvalidArg(format!("BCJ2 prop {id:?}"))),
            }
        }
        self.relat_lim = relat_lim;
        Ok(())
    }

    /// Sizes of the files concatenated in the input (a solid 7z block), as 7-Zip's
    /// CFolderInStream reports them through ICompressGetSubStreamSize. With sizes, each file
    /// is converted with its own start address / size limit exactly like 7-Zip; `None`
    /// (default) treats the input as a single file of `in_size` bytes.
    pub fn set_sub_stream_sizes(&mut self, sizes: Option<Vec<u64>>) {
        self.sub_stream_sizes = sizes;
    }

    /// ICompressSetBufSize::SetInBufSize.
    pub fn set_in_buf_size(&mut self, size: usize) {
        self.buf_sizes[BCJ2_NUM_STREAMS] = size;
    }

    /// ICompressSetBufSize::SetOutBufSize.
    pub fn set_out_buf_size(&mut self, stream_index: usize, size: usize) {
        self.buf_sizes[stream_index] = size;
    }

    /// Sizes of the four output streams written by the last `encode`.
    pub fn out_sizes(&self) -> [u64; 4] {
        self.out_sizes
    }

    /// CEncoder::CodeReal.
    #[allow(clippy::too_many_arguments)]
    pub fn encode(
        &mut self,
        input: &mut dyn Read,
        main: &mut dyn Write,
        call: &mut dyn Write,
        jump: &mut dyn Write,
        rc: &mut dyn Write,
        in_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        let outs_w: [&mut dyn Write; 4] = [main, call, jump, rc];
        self.out_sizes = [0; 4];
        // CBaseCoder::Alloc
        let mut sizes = [0usize; 5];
        for i in 0..5 {
            sizes[i] = (self.buf_sizes[i] & !3).max(4);
        }
        let mut outs: [Vec<u8>; 4] = std::array::from_fn(|i| vec![0u8; sizes[i]]);
        let in_cap = sizes[BCJ2_NUM_STREAMS];
        let mut inbuf = vec![0u8; in_cap];

        let mut file_size_minus1 = FILE_SIZE_FIELD_UNLIMITED;
        if let Some(s) = in_size {
            if s <= FILE_SIZE_MAX {
                file_size_minus1 = s.wrapping_sub(1);
            }
        }

        let (mut folder, mut plain): (Option<FolderIn>, Option<&mut dyn Read>) =
            match self.sub_stream_sizes.clone() {
                Some(sizes) => (
                    Some(FolderIn {
                        inner: input,
                        sizes,
                        closed: 0,
                        open: false,
                        pos: 0,
                    }),
                    None,
                ),
                None => (None, Some(input)),
            };
        let mut have_sub_sizes = folder.is_some();

        let mut enc = Bcj2Enc::new();
        enc.src = 0;
        enc.src_lim = 0;
        for i in 0..4 {
            enc.bufs[i] = 0;
            enc.lims[i] = sizes[i];
        }
        enc.file_ip64 = 0;
        enc.file_size64_minus1 = file_size_minus1;
        enc.relat_limit = self.relat_lim;
        enc.finish_mode = FinishMode::Continue;

        let mut in_pos_without_temp: u64;
        let mut in_pos_with_temp: u64;
        let mut prev_progress = 0u64;
        let mut total_read = 0u64;
        let mut out_size_rc = 0u64;
        let mut sub_index = 0u64;
        let mut sub_start = 0u64;
        let mut sub_size = 0u64;
        // srcLim_Read as an index into inbuf
        let mut src_lim_read = 0usize;
        let mut read_finished = false;
        let mut is_accurate = false;
        let mut was_unknown_size = false;

        loop {
            if read_finished && enc.src_lim == src_lim_read {
                enc.finish_mode = FinishMode::EndStream;
            }

            enc.encode(&inbuf, &mut outs);

            in_pos_with_temp = total_read - (src_lim_read - enc.src) as u64;
            in_pos_without_temp = in_pos_with_temp - enc.temp_pos as u64;

            if enc.is_finished() {
                break;
            }

            if enc.state < BCJ2_NUM_STREAMS as u32 {
                let s = enc.state as usize;
                if enc.bufs[s] != enc.lims[s] {
                    return Err(SzError::Other("BCJ2 encoder: E_FAIL".into()));
                }
                let cur = enc.bufs[s];
                outs_w[s].write_all(&outs[s][..cur])?;
                self.out_sizes[s] += cur as u64;
                if s == BCJ2_STREAM_RC as usize {
                    out_size_rc += cur as u64;
                }
                enc.bufs[s] = 0;
                enc.lims[s] = sizes[s];
            } else {
                if enc.state != ENC_STATE_ORIG || enc.src != enc.src_lim {
                    return Err(SzError::Other("BCJ2 encoder: E_FAIL".into()));
                }
                if enc.finish_mode != FinishMode::Continue && enc.temp_pos != 0 {
                    return Err(SzError::Other("BCJ2 encoder: E_FAIL".into()));
                }

                if enc.src == src_lim_read {
                    if read_finished {
                        return Err(SzError::Other("BCJ2 encoder: E_FAIL".into()));
                    }
                    let n = match (&mut folder, &mut plain) {
                        (Some(f), _) => f.read(&mut inbuf)?,
                        (None, Some(r)) => read_retry(&mut **r, &mut inbuf)?,
                        (None, None) => 0,
                    };
                    if n == 0 {
                        read_finished = true;
                    }
                    total_read += n as u64;
                    enc.src = 0;
                    src_lim_read = n;
                }
                enc.src_lim = src_lim_read;

                if have_sub_sizes {
                    let f = folder.as_ref().unwrap();
                    enc.file_ip64 = 0;
                    enc.file_size64_minus1 = file_size_minus1;
                    loop {
                        let next_pos;
                        if is_accurate {
                            next_pos = sub_start + sub_size;
                        } else {
                            match f.sub_stream_size(sub_index) {
                                SubStreamSize::Known(s) => sub_size = s,
                                SubStreamSize::Unknown => {
                                    enc.finish_mode = FinishMode::Continue;
                                    was_unknown_size = true;
                                    break;
                                }
                                SubStreamSize::NotImpl => {
                                    enc.finish_mode = FinishMode::Continue;
                                    have_sub_sizes = false;
                                    break;
                                }
                            }
                            next_pos = sub_start.wrapping_add(sub_size);
                            if sub_size as i64 == -1 {
                                enc.finish_mode = FinishMode::Continue;
                                was_unknown_size = true;
                                break;
                            }
                            if next_pos < sub_start {
                                return Err(SzError::Other("BCJ2 encoder: E_FAIL".into()));
                            }
                            is_accurate =
                                next_pos < total_read || (next_pos <= total_read && read_finished);
                        }

                        if next_pos < in_pos_with_temp {
                            if was_unknown_size {
                                enc.finish_mode = FinishMode::Continue;
                                have_sub_sizes = false;
                                break;
                            }
                            return Err(SzError::Other("BCJ2 encoder: E_FAIL".into()));
                        }

                        if next_pos <= in_pos_with_temp && enc.finish_mode != FinishMode::Continue {
                            sub_start = next_pos;
                            sub_size = 0;
                            was_unknown_size = false;
                            sub_index += 1;
                            is_accurate = false;
                            continue;
                        }

                        enc.finish_mode = FinishMode::Continue;

                        if !was_unknown_size && sub_size <= FILE_SIZE_MAX {
                            enc.file_ip64 = (enc.ip64 as i64)
                                .wrapping_add(sub_start.wrapping_sub(in_pos_without_temp) as i64)
                                as u64;
                            enc.file_size64_minus1 = sub_size.wrapping_sub(1);
                        }

                        if is_accurate {
                            let rem = (total_read - next_pos) as usize;
                            if enc.src_lim - enc.src < rem {
                                return Err(SzError::Other("BCJ2 encoder: E_FAIL".into()));
                            }
                            enc.src_lim -= rem;
                            enc.finish_mode = FinishMode::EndBlock;
                        }
                        break;
                    }
                }
            }

            if let Some(p) = progress {
                if in_pos_without_temp - prev_progress >= 1 << 22 {
                    prev_progress = in_pos_without_temp;
                    let out2 = in_pos_without_temp
                        + out_size_rc
                        + enc.bufs[BCJ2_STREAM_RC as usize] as u64;
                    p.progress(in_pos_without_temp, out2)?;
                }
            }
        }

        for i in 0..4 {
            let cur = enc.bufs[i];
            outs_w[i].write_all(&outs[i][..cur])?;
            self.out_sizes[i] += cur as u64;
        }
        Ok(())
    }
}
