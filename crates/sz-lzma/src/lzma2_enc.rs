//! Port of 7z2606-src/C/Lzma2Enc.c (and Lzma2Enc.h).
//!
//! LZMA2 = LZMA chunks (<= 2 MiB unpacked / 64 KiB packed) with control bytes, copy chunks for
//! incompressible data and optional block-level multithreading through [`crate::mtcoder`].

use crate::lzma_enc::{EncInput, EncRes, LzmaEnc, LzmaEncProps};
use crate::mtcoder::{self, BlockProgress, MtInput, MTCODER_THREADS_MAX};
use std::io::{self, Read, Write};
use sz_core::{CoderProgress, SzError};

pub const LZMA2_ENC_PROPS_BLOCK_SIZE_AUTO: u64 = 0;
pub const LZMA2_ENC_PROPS_BLOCK_SIZE_SOLID: u64 = u64::MAX;

const LZMA2_CONTROL_LZMA: u8 = 1 << 7;
const LZMA2_CONTROL_COPY_NO_RESET: u8 = 2;
const LZMA2_CONTROL_COPY_RESET_DIC: u8 = 1;
const LZMA2_CONTROL_EOF: u8 = 0;
const LZMA2_LCLP_MAX: i32 = 4;
const LZMA2_PACK_SIZE_MAX: u32 = 1 << 16;
const LZMA2_COPY_CHUNK_SIZE: u32 = LZMA2_PACK_SIZE_MAX;
const LZMA2_UNPACK_SIZE_MAX: u32 = 1 << 21;
const LZMA2_KEEP_WINDOW_SIZE: u32 = LZMA2_UNPACK_SIZE_MAX;
const LZMA2_CHUNK_SIZE_COMPRESSED_MAX: usize = (1 << 16) + 16;

/// `LZMA2_DIC_SIZE_FROM_PROP`.
#[inline]
pub fn lzma2_dic_size_from_prop(p: u32) -> u32 {
    (2 | (p & 1)) << (p / 2 + 11)
}

/// `CLzma2EncProps`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lzma2EncProps {
    pub lzma_props: LzmaEncProps,
    /// `LZMA2_ENC_PROPS_BLOCK_SIZE_AUTO` (0), `..._SOLID` (u64::MAX) or a size.
    pub block_size: u64,
    pub num_block_threads_reduced: i32,
    pub num_block_threads_max: i32,
    pub num_total_threads: i32,
    /// Thread groups are a Windows concept; stored but unused on macOS.
    pub num_thread_groups: u32,
}

impl Default for Lzma2EncProps {
    /// `Lzma2EncProps_Init`.
    fn default() -> Self {
        Lzma2EncProps {
            lzma_props: LzmaEncProps::default(),
            block_size: LZMA2_ENC_PROPS_BLOCK_SIZE_AUTO,
            num_block_threads_reduced: -1,
            num_block_threads_max: -1,
            num_total_threads: -1,
            num_thread_groups: 0,
        }
    }
}

impl Lzma2EncProps {
    /// `Lzma2EncProps_Normalize`.
    pub fn normalize(&mut self) {
        let t1n;
        {
            let mut lp = self.lzma_props;
            lp.normalize();
            t1n = lp.num_threads;
        }
        let mut t1 = self.lzma_props.num_threads;
        let mut t2 = self.num_block_threads_max;
        let mut t3 = self.num_total_threads;
        if t2 > MTCODER_THREADS_MAX as i32 {
            t2 = MTCODER_THREADS_MAX as i32;
        }
        if t3 <= 0 {
            if t2 <= 0 {
                t2 = 1;
            }
            t3 = t1n * t2;
        } else if t2 <= 0 {
            t2 = t3 / t1n;
            if t2 == 0 {
                t1 = 1;
                t2 = t3;
            }
            if t2 > MTCODER_THREADS_MAX as i32 {
                t2 = MTCODER_THREADS_MAX as i32;
            }
        } else if t1 <= 0 {
            t1 = t3 / t2;
            if t1 == 0 {
                t1 = 1;
            }
        } else {
            t3 = t1n * t2;
        }
        self.lzma_props.num_threads = t1;
        let mut t2r = t2;
        let file_size = self.lzma_props.reduce_size;
        if self.block_size != LZMA2_ENC_PROPS_BLOCK_SIZE_SOLID
            && self.block_size != LZMA2_ENC_PROPS_BLOCK_SIZE_AUTO
            && (self.block_size < file_size || file_size == u64::MAX)
        {
            self.lzma_props.reduce_size = self.block_size;
        }
        self.lzma_props.normalize();
        self.lzma_props.reduce_size = file_size;
        t1 = self.lzma_props.num_threads;

        if self.block_size == LZMA2_ENC_PROPS_BLOCK_SIZE_SOLID {
            t2r = 1;
            t2 = 1;
            t3 = t1;
        } else if self.block_size == LZMA2_ENC_PROPS_BLOCK_SIZE_AUTO && t2 <= 1 {
            // no block multi-threading -> SOLID block
            self.block_size = LZMA2_ENC_PROPS_BLOCK_SIZE_SOLID;
        } else {
            if self.block_size == LZMA2_ENC_PROPS_BLOCK_SIZE_AUTO {
                const K_MIN_SIZE: u64 = 1 << 20;
                const K_MAX_SIZE: u64 = 1 << 28;
                let dict_size = self.lzma_props.dict_size as u64;
                let mut bs = dict_size << 2;
                if bs < K_MIN_SIZE {
                    bs = K_MIN_SIZE;
                }
                if bs > K_MAX_SIZE {
                    bs = K_MAX_SIZE;
                }
                if bs < dict_size {
                    bs = dict_size;
                }
                bs += K_MIN_SIZE - 1;
                bs &= !(K_MIN_SIZE - 1);
                self.block_size = bs;
            }
            if t2 > 1 && file_size != u64::MAX {
                let mut num_blocks = file_size / self.block_size;
                if num_blocks * self.block_size != file_size {
                    num_blocks += 1;
                }
                if num_blocks < t2 as u64 {
                    t2r = num_blocks as i32;
                    if t2r == 0 {
                        t2r = 1;
                    }
                    t3 = t1 * t2r;
                }
            }
        }
        self.num_block_threads_max = t2;
        self.num_block_threads_reduced = t2r;
        self.num_total_threads = t3;
    }
}

/// `CLzma2EncInt`: one LZMA2 stream coder (one per block thread).
struct Lzma2EncInt {
    enc: Option<Box<LzmaEnc>>,
    props_are_set: bool,
    props_byte: u8,
    need_init_state: bool,
    need_init_prop: bool,
    src_pos: u64,
}

impl Lzma2EncInt {
    fn new() -> Self {
        Lzma2EncInt {
            enc: None,
            props_are_set: false,
            props_byte: 0,
            need_init_state: false,
            need_init_prop: false,
            src_pos: 0,
        }
    }

    /// `Lzma2EncInt_InitStream`.
    fn init_stream(&mut self, props: &Lzma2EncProps) -> Result<(), SzError> {
        if !self.props_are_set {
            let enc = self.enc.as_mut().unwrap();
            enc.set_props(&props.lzma_props)?;
            self.props_byte = enc.write_properties()[0];
            self.props_are_set = true;
        }
        Ok(())
    }

    /// `Lzma2EncInt_InitBlock`.
    fn init_block(&mut self) {
        self.src_pos = 0;
        self.need_init_state = true;
        self.need_init_prop = true;
    }

    /// `Lzma2EncInt_EncodeSubblock`. `out_buf.len()` is the pack size limit. With an output
    /// stream the chunk is written there; returns the number of bytes produced.
    fn encode_subblock(&mut self, out_buf: &mut [u8], mut out_stream: Option<&mut dyn Write>) -> Result<usize, SzError> {
        let pack_size_limit = out_buf.len();
        let mut pack_size_res = 0usize;
        let mut unpack_size = LZMA2_UNPACK_SIZE_MAX;
        let lz_header_size = 5 + usize::from(self.need_init_prop);
        if pack_size_limit < lz_header_size {
            return Err(output_eof());
        }
        let enc = self.enc.as_mut().unwrap();
        enc.save_state();
        let (res, pack_size, u) =
            enc.code_one_mem_block(self.need_init_state, &mut out_buf[lz_header_size..], LZMA2_PACK_SIZE_MAX, unpack_size);
        unpack_size = u;
        if unpack_size == 0 {
            return match res {
                EncRes::Ok => Ok(0),
                r => Err(enc.take_error(r)),
            };
        }
        if res == EncRes::OutputEof
            || (res == EncRes::Ok && (pack_size + 2 >= unpack_size as usize || pack_size > (1 << 16)))
        {
            let mut dest_pos = 0usize;
            while unpack_size != 0 {
                let u = unpack_size.min(LZMA2_COPY_CHUNK_SIZE);
                if pack_size_limit - dest_pos < u as usize + 3 {
                    return Err(output_eof());
                }
                out_buf[dest_pos] = if self.src_pos == 0 { LZMA2_CONTROL_COPY_RESET_DIC } else { LZMA2_CONTROL_COPY_NO_RESET };
                out_buf[dest_pos + 1] = ((u - 1) >> 8) as u8;
                out_buf[dest_pos + 2] = (u - 1) as u8;
                dest_pos += 3;
                // SAFETY: the `unpack_size` bytes just coded are still in the window right before
                // the current buffer position (LZMA2_KEEP_WINDOW_SIZE keeps them).
                let src = unsafe { std::slice::from_raw_parts(enc.get_cur_buf().sub(unpack_size as usize), u as usize) };
                out_buf[dest_pos..dest_pos + u as usize].copy_from_slice(src);
                unpack_size -= u;
                dest_pos += u as usize;
                self.src_pos += u as u64;
                if let Some(w) = out_stream.as_deref_mut() {
                    pack_size_res += dest_pos;
                    w.write_all(&out_buf[..dest_pos])?;
                    dest_pos = 0;
                } else {
                    pack_size_res = dest_pos;
                }
            }
            enc.restore_state();
            return Ok(pack_size_res);
        }
        if res != EncRes::Ok {
            return Err(enc.take_error(res));
        }
        {
            let mut dest_pos = 0usize;
            let u = unpack_size - 1;
            let pm = (pack_size - 1) as u32;
            let mode: u8 = if self.src_pos == 0 {
                3
            } else if self.need_init_state {
                if self.need_init_prop { 2 } else { 1 }
            } else {
                0
            };
            out_buf[0] = LZMA2_CONTROL_LZMA | (mode << 5) | ((u >> 16) & 0x1F) as u8;
            out_buf[1] = (u >> 8) as u8;
            out_buf[2] = u as u8;
            out_buf[3] = (pm >> 8) as u8;
            out_buf[4] = pm as u8;
            dest_pos += 5;
            if self.need_init_prop {
                out_buf[dest_pos] = self.props_byte;
                dest_pos += 1;
            }
            self.need_init_prop = false;
            self.need_init_state = false;
            dest_pos += pack_size;
            self.src_pos += unpack_size as u64;
            if let Some(w) = out_stream {
                w.write_all(&out_buf[..dest_pos])?;
            }
            Ok(dest_pos)
        }
    }
}

fn output_eof() -> SzError {
    SzError::Other("LZMA2 encoder: output buffer is full".into())
}

/// `CLimitedSeqInStream`.
struct LimitedReader<'a> {
    real: &'a mut dyn Read,
    limit: u64,
    processed: u64,
    finished: bool,
}

impl Read for LimitedReader<'_> {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        let mut size2 = data.len();
        if self.limit != u64::MAX {
            let rem = self.limit - self.processed;
            if size2 as u64 > rem {
                size2 = rem as usize;
            }
        }
        if size2 != 0 {
            let n = loop {
                match self.real.read(&mut data[..size2]) {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    r => break r?,
                }
            };
            size2 = n;
            self.finished = size2 == 0;
            self.processed += size2 as u64;
        }
        Ok(size2)
    }
}

enum Mt1Out<'a, 'b> {
    Stream(&'a mut dyn Write, &'b mut Vec<u8>),
    Buf(&'a mut Vec<u8>, usize),
}

enum Mt1In<'a> {
    Stream(&'a mut dyn Read),
    Mem(&'a [u8]),
}

/// The inner `for (;;)` of `Lzma2Enc_EncodeMt1`: codes chunks until the block is done.
fn subblocks(
    p: &mut Lzma2EncInt,
    out: &mut Mt1Out<'_, '_>,
    pack_total: &mut u64,
    unpack_total: u64,
    progress: &mut dyn FnMut(u64, u64) -> Result<(), SzError>,
) -> Result<(), SzError> {
    loop {
        let pack_size = match out {
            Mt1Out::Stream(w, temp) => p.encode_subblock(&mut temp[..], Some(&mut **w))?,
            Mt1Out::Buf(buf, lim) => {
                let start = *pack_total as usize;
                if buf.len() < *lim {
                    buf.resize(*lim, 0);
                }
                p.encode_subblock(&mut buf[start..*lim], None)?
            }
        };
        *pack_total += pack_size as u64;
        progress(unpack_total + p.src_pos, *pack_total)?;
        if pack_size == 0 {
            return Ok(());
        }
    }
}

/// `Lzma2Enc_EncodeMt1`.
fn encode_mt1(
    props: &Lzma2EncProps,
    expected_data_size: u64,
    p: &mut Lzma2EncInt,
    mut out: Mt1Out<'_, '_>,
    input: Mt1In<'_>,
    finished: bool,
    progress: &mut dyn FnMut(u64, u64) -> Result<(), SzError>,
) -> Result<(), SzError> {
    let mut unpack_total = 0u64;
    let mut pack_total = 0u64;
    if p.enc.is_none() {
        p.props_are_set = false;
        p.enc = Some(Box::new(LzmaEnc::new()));
    }
    if let Mt1Out::Stream(_, temp) = &mut out {
        if temp.len() != LZMA2_CHUNK_SIZE_COMPRESSED_MAX {
            temp.resize(LZMA2_CHUNK_SIZE_COMPRESSED_MAX, 0);
        }
    }
    p.init_stream(props)?;

    let (mut in_stream, in_data) = match input {
        Mt1In::Stream(r) => (Some(r), &[][..]),
        Mt1In::Mem(d) => (None, d),
    };

    loop {
        p.init_block();
        let processed: u64;
        let mut lim_finished = false;
        let res: Result<(), SzError>;
        if let Some(r) = in_stream.as_deref_mut() {
            let mut limited = LimitedReader { real: r, limit: props.block_size, processed: 0, finished: false };
            let lp: *mut LimitedReader<'_> = &mut limited;
            let mut expected = u64::MAX;
            if expected_data_size != u64::MAX && expected_data_size >= unpack_total {
                expected = expected_data_size - unpack_total;
            }
            if props.block_size != LZMA2_ENC_PROPS_BLOCK_SIZE_SOLID && expected > props.block_size {
                expected = props.block_size;
            }
            let enc = p.enc.as_mut().unwrap();
            enc.set_data_size(expected);
            // SAFETY: `limited` outlives the block; `finish()` below makes the encoder forget it
            // before it is read through `lp` again.
            res = match unsafe { enc.prepare_for_lzma2(EncInput::Stream(&mut *lp), LZMA2_KEEP_WINDOW_SIZE) } {
                Ok(()) => subblocks(p, &mut out, &mut pack_total, unpack_total, progress),
                Err(e) => Err(e),
            };
            p.enc.as_mut().unwrap().finish();
            // SAFETY: see above; the encoder no longer references `limited`.
            unsafe {
                processed = (*lp).processed;
                lim_finished = (*lp).finished;
            }
        } else {
            let mut in_size_cur = in_data.len() - unpack_total as usize;
            if props.block_size != LZMA2_ENC_PROPS_BLOCK_SIZE_SOLID && in_size_cur as u64 > props.block_size {
                in_size_cur = props.block_size as usize;
            }
            let src = &in_data[unpack_total as usize..unpack_total as usize + in_size_cur];
            // SAFETY: `in_data` outlives this block; `finish()` below releases it.
            res = match unsafe { p.enc.as_mut().unwrap().prepare_for_lzma2(EncInput::Mem(src), LZMA2_KEEP_WINDOW_SIZE) } {
                Ok(()) => subblocks(p, &mut out, &mut pack_total, unpack_total, progress),
                Err(e) => Err(e),
            };
            p.enc.as_mut().unwrap().finish();
            processed = in_size_cur as u64;
        }
        unpack_total += p.src_pos;
        res?;
        if p.src_pos != processed {
            return Err(SzError::Other("LZMA2 encoder: size mismatch".into()));
        }
        let done = if in_stream.is_some() { lim_finished } else { unpack_total == in_data.len() as u64 };
        if done {
            if finished {
                match &mut out {
                    Mt1Out::Buf(buf, lim) => {
                        let dest_pos = pack_total as usize;
                        if dest_pos >= *lim {
                            return Err(output_eof());
                        }
                        if buf.len() <= dest_pos {
                            buf.resize(dest_pos + 1, 0);
                        }
                        buf[dest_pos] = LZMA2_CONTROL_EOF;
                        buf.truncate(dest_pos + 1);
                    }
                    Mt1Out::Stream(w, _) => w.write_all(&[LZMA2_CONTROL_EOF])?,
                }
            } else if let Mt1Out::Buf(buf, _) = &mut out {
                buf.truncate(pack_total as usize);
            }
            return Ok(());
        }
    }
}

/// `CLzma2Enc`.
pub struct Lzma2Enc {
    props: Lzma2EncProps,
    expected_data_size: u64,
    temp_buf_lzma: Vec<u8>,
    coders: Vec<Lzma2EncInt>,
}

impl Default for Lzma2Enc {
    fn default() -> Self {
        Self::new()
    }
}

impl Lzma2Enc {
    /// `Lzma2Enc_Create`.
    pub fn new() -> Self {
        let mut props = Lzma2EncProps::default();
        props.normalize();
        Lzma2Enc { props, expected_data_size: u64::MAX, temp_buf_lzma: Vec::new(), coders: Vec::new() }
    }

    /// `Lzma2Enc_SetProps`.
    pub fn set_props(&mut self, props: &Lzma2EncProps) -> Result<(), SzError> {
        let mut lp = props.lzma_props;
        lp.normalize();
        if lp.lc + lp.lp > LZMA2_LCLP_MAX {
            return Err(SzError::InvalidArg("LZMA2: lc + lp > 4".into()));
        }
        self.props = *props;
        self.props.normalize();
        Ok(())
    }

    /// The normalized properties.
    pub fn props(&self) -> &Lzma2EncProps {
        &self.props
    }

    /// `Lzma2Enc_SetDataSize`.
    pub fn set_data_size(&mut self, expected_data_size: u64) {
        self.expected_data_size = expected_data_size;
    }

    /// `Lzma2Enc_WriteProperties`: the 1-byte dictionary property.
    pub fn write_properties(&self) -> u8 {
        let dic_size = self.props.lzma_props.get_dict_size();
        let mut i = 0u32;
        while i < 40 {
            if dic_size <= lzma2_dic_size_from_prop(i) {
                break;
            }
            i += 1;
        }
        i as u8
    }

    /// `Lzma2Enc_Encode2` with stream input and stream output.
    pub fn encode(
        &mut self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<(), SzError> {
        self.encode2(MtInput::Stream(input), output, progress)
    }

    /// `Lzma2Enc_Encode2` with in-memory input.
    pub fn encode_mem(&mut self, input: &[u8], output: &mut dyn Write, progress: Option<&dyn CoderProgress>) -> Result<(), SzError> {
        self.encode2(MtInput::Mem(input), output, progress)
    }

    fn encode2(&mut self, input: MtInput<'_>, output: &mut dyn Write, progress: Option<&dyn CoderProgress>) -> Result<(), SzError> {
        for c in self.coders.iter_mut() {
            c.props_are_set = false;
        }
        let props = self.props;
        let expected = self.expected_data_size;

        if props.num_block_threads_reduced > 1 {
            let block_size = props.block_size;
            if block_size > usize::MAX as u64 {
                return Err(SzError::InvalidArg("LZMA2 block size".into()));
            }
            let block_size = block_size as usize;
            let dest_block_size = block_size + (block_size >> 10) + 16;
            let num_threads = (props.num_block_threads_max as usize).min(MTCODER_THREADS_MAX);
            while self.coders.len() < num_threads {
                self.coders.push(Lzma2EncInt::new());
            }
            let code = |c: &mut Lzma2EncInt, src: &[u8], finished: bool, out: &mut Vec<u8>, bp: &mut BlockProgress<'_>| {
                if out.capacity() < dest_block_size {
                    out.reserve_exact(dest_block_size);
                }
                encode_mt1(&props, u64::MAX, c, Mt1Out::Buf(out, dest_block_size), Mt1In::Mem(src), finished, &mut |i, o| {
                    bp.progress(i, o)
                })
            };
            return mtcoder::mt_code(
                input,
                block_size,
                num_threads,
                &mut self.coders[..num_threads],
                code,
                |d| output.write_all(d).map_err(SzError::from),
                progress,
            );
        }

        if self.coders.is_empty() {
            self.coders.push(Lzma2EncInt::new());
        }
        let mut prog = |i: u64, o: u64| match progress {
            Some(p) => p.progress(i, o),
            None => Ok(()),
        };
        let mt1_in = match input {
            MtInput::Stream(r) => Mt1In::Stream(r),
            MtInput::Mem(d) => Mt1In::Mem(d),
        };
        encode_mt1(
            &props,
            expected,
            &mut self.coders[0],
            Mt1Out::Stream(output, &mut self.temp_buf_lzma),
            mt1_in,
            true,
            &mut prog,
        )
    }
}
