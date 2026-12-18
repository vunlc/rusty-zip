//! Port of 7z2606-src/C/Bcj2.c, C/Bcj2.h (decoder part) and the CDecoder of
//! CPP/7zip/Compress/Bcj2Coder.cpp.
//!
//! The C decoder works on four input buffers (`bufs[i]..lims[i]`) and one output buffer
//! (`dest..destLim`). Here the buffers are slices borrowed from the four `BufRead` inputs
//! (zero-copy), and positions are indices. The driver consumes from each reader exactly the
//! bytes the decoder used.

use crate::bcj2_scan::copy_until_marker;
use std::io::{BufRead, ErrorKind, Write};
use sz_core::{CoderProgress, Result, SzError};

pub const BCJ2_NUM_STREAMS: usize = 4;
pub const BCJ2_STREAM_MAIN: u32 = 0;
pub const BCJ2_STREAM_CALL: u32 = 1;
pub const BCJ2_STREAM_JUMP: u32 = 2;
pub const BCJ2_STREAM_RC: u32 = 3;

const DEC_STATE_ORIG_0: u32 = BCJ2_NUM_STREAMS as u32;
const DEC_STATE_ORIG_3: u32 = DEC_STATE_ORIG_0 + 3;
const DEC_STATE_ORIG: u32 = DEC_STATE_ORIG_0 + 4;
const DEC_STATE_ERROR: u32 = DEC_STATE_ORIG_0 + 5;

const K_TOP_VALUE: u32 = 1 << 24;
const K_NUM_BIT_MODEL_TOTAL_BITS: u32 = 11;
const K_BIT_MODEL_TOTAL: u32 = 1 << K_NUM_BIT_MODEL_TOTAL_BITS;
const K_NUM_MOVE_BITS: u32 = 5;

#[inline(always)]
fn is_32bit_stream(s: u32) -> bool {
    s.wrapping_sub(BCJ2_STREAM_CALL) < 2
}

/// CBcj2Dec (without the buffer pointers, which are passed to `decode`).
#[derive(Clone)]
pub(crate) struct Bcj2Dec {
    /// Read positions in the four input slices (`bufs[i]` in C).
    pub bufs: [usize; BCJ2_NUM_STREAMS],
    /// Limits in the four input slices (`lims[i]`).
    pub lims: [usize; BCJ2_NUM_STREAMS],
    pub dest: usize,
    pub dest_lim: usize,
    pub state: u32,
    pub ip: u32,
    pub temp: u32,
    pub range: u32,
    pub code: u32,
    pub probs: [u16; 2 + 256],
}

impl Bcj2Dec {
    /// Bcj2Dec_Init
    pub fn new() -> Self {
        Bcj2Dec {
            bufs: [0; 4],
            lims: [0; 4],
            dest: 0,
            dest_lim: 0,
            state: BCJ2_STREAM_RC,
            ip: 0,
            temp: 0,
            range: 0,
            code: 0,
            probs: [(K_BIT_MODEL_TOTAL >> 1) as u16; 2 + 256],
        }
    }

    /// Bcj2Dec_IsMaybeFinished_code
    pub fn is_maybe_finished_code(&self) -> bool {
        self.code == 0
    }

    /// Bcj2Dec_Decode. `src[i][bufs[i]..lims[i]]` are the inputs; output goes to
    /// `dest[self.dest..self.dest_lim]`. Returns `Err(())` for SZ_ERROR_DATA.
    pub fn decode(&mut self, src: [&[u8]; 4], dest: &mut [u8]) -> std::result::Result<(), ()> {
        debug_assert!(self.dest_lim <= dest.len());
        for i in 0..4 {
            debug_assert!(self.bufs[i] <= self.lims[i] && self.lims[i] <= src[i].len());
        }
        let mut v = self.temp;
        if self.range <= 5 {
            let mut code = self.code;
            self.state = DEC_STATE_ERROR;
            while self.range != 5 {
                if self.range == 1 && code != 0 {
                    return Err(());
                }
                let rc = BCJ2_STREAM_RC as usize;
                if self.bufs[rc] == self.lims[rc] {
                    self.state = BCJ2_STREAM_RC;
                    return Ok(());
                }
                code = (code << 8) | src[rc][self.bufs[rc]] as u32;
                self.bufs[rc] += 1;
                self.code = code;
                self.range += 1;
            }
            if code == 0xffff_ffff {
                return Err(());
            }
            self.range = 0xffff_ffff;
        }
        {
            let mut state = self.state;
            if is_32bit_stream(state) {
                let s = state as usize;
                let cur = self.bufs[s];
                if cur == self.lims[s] {
                    return Ok(());
                }
                self.bufs[s] = cur + 4;
                let ip = self.ip.wrapping_add(4);
                v = u32::from_be_bytes([
                    src[s][cur],
                    src[s][cur + 1],
                    src[s][cur + 2],
                    src[s][cur + 3],
                ])
                .wrapping_sub(ip);
                self.ip = ip;
                state = DEC_STATE_ORIG_0;
            }
            if state.wrapping_sub(DEC_STATE_ORIG_0) < 4 {
                let mut d = self.dest;
                loop {
                    if d == self.dest_lim {
                        self.state = state;
                        self.temp = v;
                        return Ok(());
                    }
                    dest[d] = v as u8;
                    d += 1;
                    self.dest = d;
                    state += 1;
                    if state == DEC_STATE_ORIG_3 + 1 {
                        break;
                    }
                    v >>= 8;
                }
            }
        }

        let main_src = src[BCJ2_STREAM_MAIN as usize];
        let main_lim = self.lims[BCJ2_STREAM_MAIN as usize];
        loop {
            if self.range < K_TOP_VALUE {
                let rc = BCJ2_STREAM_RC as usize;
                if self.bufs[rc] == self.lims[rc] {
                    self.state = BCJ2_STREAM_RC;
                    self.temp = v;
                    return Ok(());
                }
                self.range <<= 8;
                self.code = (self.code << 8) | src[rc][self.bufs[rc]] as u32;
                self.bufs[rc] += 1;
            }
            {
                let s = self.bufs[BCJ2_STREAM_MAIN as usize];
                let mut d = self.dest;
                // The ONE_ITER loops of Bcj2Dec_Decode: copy bytes up to and including the
                // first byte that completes a marker (e8/e9, or 0f 8x), tracking
                // v = (previous byte << 24) | current byte.
                let n = (main_lim - s).min(self.dest_lim - d);
                let run = &main_src[s..s + n];
                let prev = v as u8;
                match copy_until_marker(prev, run, &mut dest[d..d + n]) {
                    Some(i) => {
                        d += i + 1;
                        let p = if i == 0 { prev } else { run[i - 1] };
                        v = ((p as u32) << 24) | run[i] as u32;
                    }
                    None => {
                        if n != 0 {
                            let p = if n == 1 { prev } else { run[n - 2] };
                            v = ((p as u32) << 24) | run[n - 1] as u32;
                        }
                        let s = s + n;
                        self.bufs[BCJ2_STREAM_MAIN as usize] = s;
                        self.dest = d + n;
                        self.ip = self.ip.wrapping_add(n as u32);
                        self.state = if s == main_lim {
                            BCJ2_STREAM_MAIN
                        } else {
                            DEC_STATE_ORIG
                        };
                        self.temp = v;
                        return Ok(());
                    }
                }
                {
                    let num = d - self.dest;
                    self.dest = d;
                    self.bufs[BCJ2_STREAM_MAIN as usize] += num;
                    self.ip = self.ip.wrapping_add(num as u32);
                }
                {
                    let c = (v.wrapping_add(0x17) >> 6) & 1;
                    let idx = ((0u32.wrapping_sub(c) & ((v >> 24) as u8 as u32))
                        + c
                        + ((v >> 5) & 1)) as usize;
                    let ttt = self.probs[idx] as u32;
                    let bound = (self.range >> K_NUM_BIT_MODEL_TOTAL_BITS) * ttt;
                    if self.code < bound {
                        self.range = bound;
                        self.probs[idx] =
                            (ttt + ((K_BIT_MODEL_TOTAL - ttt) >> K_NUM_MOVE_BITS)) as u16;
                        continue;
                    }
                    self.range -= bound;
                    self.code -= bound;
                    self.probs[idx] = (ttt - (ttt >> K_NUM_MOVE_BITS)) as u16;
                }
            }
            {
                let cj = ((v.wrapping_add(0x57) >> 6) & 1) + BCJ2_STREAM_CALL;
                let s = cj as usize;
                let cur = self.bufs[s];
                if cur == self.lims[s] {
                    self.state = cj;
                    break;
                }
                let b = src[s];
                v = u32::from_be_bytes([b[cur], b[cur + 1], b[cur + 2], b[cur + 3]]);
                self.bufs[s] = cur + 4;
                let ip = self.ip.wrapping_add(4);
                v = v.wrapping_sub(ip);
                self.ip = ip;
                let d = self.dest;
                let rem = self.dest_lim - d;
                if rem < 4 {
                    for k in 0..rem {
                        dest[d + k] = v as u8;
                        v >>= 8;
                    }
                    self.temp = v;
                    self.dest = d + rem;
                    self.state = DEC_STATE_ORIG_0 + rem as u32;
                    break;
                }
                dest[d..d + 4].copy_from_slice(&v.to_le_bytes());
                v >>= 24;
                self.dest = d + 4;
            }
        }

        let rc = BCJ2_STREAM_RC as usize;
        if self.range < K_TOP_VALUE && self.bufs[rc] != self.lims[rc] {
            self.range <<= 8;
            self.code = (self.code << 8) | src[rc][self.bufs[rc]] as u32;
            self.bufs[rc] += 1;
        }
        Ok(())
    }
}

/// Holds 1..3 trailing bytes of a CALL/JUMP stream that straddle a `BufRead` buffer
/// boundary (C keeps them as `_extraSizes`).
#[derive(Default, Clone, Copy)]
struct Stash {
    buf: [u8; 4],
    len: usize,
}

/// BCJ2 decoder (NCompress::NBcj2::CDecoder): 4 input streams -> 1 output stream.
pub struct Bcj2Decoder {
    finish_mode: bool,
    out_buf_size: usize,
    dec: Bcj2Dec,
    processed: [u64; BCJ2_NUM_STREAMS],
    out_written: u64,
}

impl Default for Bcj2Decoder {
    fn default() -> Self {
        Self::new()
    }
}

fn fill<'a>(r: &'a mut dyn BufRead) -> std::io::Result<&'a [u8]> {
    // Work around the borrow checker's limitation with loops returning borrows.
    let mut tries = 0;
    loop {
        match r.fill_buf() {
            Ok(_) => break,
            Err(e) if e.kind() == ErrorKind::Interrupted && tries < 64 => tries += 1,
            Err(e) => return Err(e),
        }
    }
    r.fill_buf()
}

impl Bcj2Decoder {
    pub fn new() -> Self {
        Bcj2Decoder {
            finish_mode: false,
            out_buf_size: 1 << 18,
            dec: Bcj2Dec::new(),
            processed: [0; 4],
            out_written: 0,
        }
    }

    /// ICompressSetFinishMode: if set, `decode` checks that the streams ended correctly.
    pub fn set_finish_mode(&mut self, finish: bool) {
        self.finish_mode = finish;
    }

    /// ICompressSetBufSize::SetOutBufSize.
    pub fn set_out_buf_size(&mut self, size: usize) {
        self.out_buf_size = size.max(4);
    }

    /// Bytes consumed from input stream `index` (0 = MAIN, 1 = CALL, 2 = JUMP, 3 = RC) by the
    /// last `decode` (ICompressGetInStreamProcessedSize2).
    pub fn in_processed(&self, index: usize) -> u64 {
        self.processed[index]
    }

    /// Bytes written by the last `decode`.
    pub fn out_processed(&self) -> u64 {
        self.out_written
    }

    /// Decodes. `out_size`, if known, is the exact unpacked size (decoding stops there).
    /// With finish mode on, a stream that does not end cleanly is a data error.
    #[allow(clippy::too_many_arguments)]
    pub fn decode(
        &mut self,
        main: &mut dyn BufRead,
        call: &mut dyn BufRead,
        jump: &mut dyn BufRead,
        rc: &mut dyn BufRead,
        out: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        let mut readers: [&mut dyn BufRead; 4] = [main, call, jump, rc];
        self.dec = Bcj2Dec::new();
        self.processed = [0; 4];
        self.out_written = 0;
        let out_buf_size = self.out_buf_size;
        let mut obuf = vec![0u8; out_buf_size];
        let mut stash = [Stash::default(); 4];
        let mut prev_progress = 0u64;
        // dec.destLim = dec.dest = _bufs[BCJ2_NUM_STREAMS]
        self.dec.dest = 0;
        self.dec.dest_lim = 0;
        let mut crit_error: Option<SzError> = None;

        loop {
            // ReadInStream equivalent: move 1..3 trailing bytes of CALL/JUMP to the stash.
            for i in [1usize, 2] {
                if stash[i].len != 0 {
                    continue;
                }
                let n = fill(&mut *readers[i])?.len();
                if n > 0 && n < 4 {
                    loop {
                        let b = fill(&mut *readers[i])?;
                        if b.is_empty() {
                            break;
                        }
                        let k = b.len().min(4 - stash[i].len);
                        let st = &mut stash[i];
                        st.buf[st.len..st.len + k].copy_from_slice(&b[..k]);
                        st.len += k;
                        readers[i].consume(k);
                        if stash[i].len == 4 {
                            break;
                        }
                    }
                }
            }

            let state_before = self.dec.state;
            let res;
            let mut used = [0usize; 4];
            {
                let [r0, r1, r2, r3] = &mut readers;
                let s0: &[u8] = fill(&mut **r0)?;
                let s1: &[u8] = if stash[1].len != 0 {
                    &stash[1].buf[..stash[1].len]
                } else {
                    fill(&mut **r1)?
                };
                let s2: &[u8] = if stash[2].len != 0 {
                    &stash[2].buf[..stash[2].len]
                } else {
                    fill(&mut **r2)?
                };
                let s3: &[u8] = fill(&mut **r3)?;
                let srcs = [s0, s1, s2, s3];
                let lens = [s0.len(), s1.len() & !3, s2.len() & !3, s3.len()];

                // If the decoder is waiting for a stream that has no more data: end.
                if state_before < BCJ2_NUM_STREAMS as u32 && lens[state_before as usize] == 0 {
                    let s = state_before as usize;
                    if (s == 1 || s == 2) && stash[s].len != 0 {
                        // total < 4 at stream end: S_FALSE
                        crit_error = Some(SzError::Data("BCJ2: truncated CALL/JUMP stream".into()));
                    }
                    break;
                }
                self.dec.bufs = [0; 4];
                self.dec.lims = lens;
                res = self.dec.decode(srcs, &mut obuf);
                used.copy_from_slice(&self.dec.bufs);
            }
            for i in 0..4 {
                if used[i] == 0 {
                    continue;
                }
                if (i == 1 || i == 2) && stash[i].len != 0 {
                    debug_assert_eq!(used[i], 4);
                    stash[i].len = 0;
                    self.processed[i] += 4;
                } else {
                    readers[i].consume(used[i]);
                    self.processed[i] += used[i] as u64;
                }
            }
            if res.is_err() {
                // it's possible only at start (first 5 bytes in RC stream)
                crit_error = Some(SzError::Data("BCJ2: bad RC stream start".into()));
                break;
            }

            if self.dec.state >= BCJ2_NUM_STREAMS as u32 {
                let cur = self.dec.dest;
                if cur != 0 {
                    self.out_written += cur as u64;
                    out.write_all(&obuf[..cur])?;
                }
                let mut rem = out_buf_size as u64;
                if let Some(os) = out_size {
                    rem = rem.min(os - self.out_written);
                }
                self.dec.dest = 0;
                self.dec.dest_lim = rem as usize;
                if rem == 0 {
                    break;
                }
            }

            if let Some(p) = progress {
                let processed = self.out_written + self.dec.dest as u64;
                if processed - prev_progress >= 1 << 24 {
                    prev_progress = processed;
                    let in_size = processed + self.processed[3];
                    p.progress(in_size, processed)?;
                }
            }
        }

        let cur = self.dec.dest;
        if cur != 0 {
            self.out_written += cur as u64;
            out.write_all(&obuf[..cur])?;
            self.dec.dest = 0;
        }
        if let Some(e) = crit_error {
            return Err(e);
        }

        if self.finish_mode {
            if !self.dec.is_maybe_finished_code() {
                return Err(SzError::Data("BCJ2: range coder not finished".into()));
            }
            if self.dec.state != BCJ2_STREAM_MAIN && self.dec.state != DEC_STATE_ORIG {
                return Err(SzError::Data("BCJ2: stream not finished".into()));
            }
            if let Some(os) = out_size {
                if os != self.out_written {
                    return Err(SzError::Data("BCJ2: output size mismatch".into()));
                }
            }
        }
        Ok(())
    }
}
