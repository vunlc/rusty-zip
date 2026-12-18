//! Port of 7z2606-src/C/XzEnc.c (and XzEnc.h): `CXzProps`, block / index / footer writers,
//! `Xz_CompressBlock` (LZMA2 with an optional BCJ / Delta pre-filter) and `XzEnc_Encode` with
//! block-level multithreading through `sz_lzma::mtcoder` (the port of MtCoder.c).

use std::io::{self, Read, Write};
use std::sync::Mutex;

use sz_core::{CoderProgress, Result, SzError};
use sz_lzma::lzma2_enc::{LZMA2_ENC_PROPS_BLOCK_SIZE_AUTO, LZMA2_ENC_PROPS_BLOCK_SIZE_SOLID, Lzma2Enc, Lzma2EncProps};
use sz_lzma::mtcoder::{self, BlockProgress, MTCODER_THREADS_MAX, MtInput};

use crate::xz::*;
use crate::xz_dec::{BcFilterState, CoderStatus};

pub const XZ_PROPS_BLOCK_SIZE_AUTO: u64 = LZMA2_ENC_PROPS_BLOCK_SIZE_AUTO;
pub const XZ_PROPS_BLOCK_SIZE_SOLID: u64 = LZMA2_ENC_PROPS_BLOCK_SIZE_SOLID;

const XZ_CHECK_SIZE_MAX: usize = 64;

/// `XZ_GET_PAD_SIZE`
#[inline]
fn xz_pad_size(data_size: u64) -> usize {
    ((4 - (data_size as u32 & 3)) & 3) as usize
}

/// `XZ_GET_MAX_BLOCK_PACK_SIZE`: max pack size for LZMA2 block + pad4 + check_size
#[inline]
fn xz_max_block_pack_size(unpack_size: u64) -> u64 {
    unpack_size + (unpack_size >> 10) + 16 + XZ_CHECK_SIZE_MAX as u64
}

/// `CXzFilterProps`
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XzFilterProps {
    /// 0: no filter; otherwise an xz filter id (`XZ_ID_Delta`, `XZ_ID_X86`, ...)
    pub id: u32,
    /// Delta distance (1..=256)
    pub delta: u32,
    /// start offset for branch converters (written only if `ip_defined`)
    pub ip: u32,
    pub ip_defined: bool,
}

/// `CXzProps`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XzProps {
    pub lzma2_props: Lzma2EncProps,
    pub filter_props: XzFilterProps,
    pub check_id: u32,
    /// 0: no groups
    pub num_thread_groups: u32,
    /// `XZ_PROPS_BLOCK_SIZE_AUTO`, `XZ_PROPS_BLOCK_SIZE_SOLID` or a size
    pub block_size: u64,
    pub num_block_threads_reduced: i32,
    pub num_block_threads_max: i32,
    pub num_total_threads: i32,
    pub force_write_sizes_in_header: bool,
    pub reduce_size: u64,
}

impl Default for XzProps {
    /// `XzProps_Init`
    fn default() -> Self {
        XzProps {
            lzma2_props: Lzma2EncProps::default(),
            filter_props: XzFilterProps::default(),
            check_id: XZ_CHECK_CRC32,
            num_thread_groups: 0,
            block_size: XZ_PROPS_BLOCK_SIZE_AUTO,
            num_block_threads_reduced: -1,
            num_block_threads_max: -1,
            num_total_threads: -1,
            force_write_sizes_in_header: false,
            reduce_size: u64::MAX,
        }
    }
}

impl XzProps {
    /// `XzEncProps_Normalize_Fixed`
    fn normalize_fixed(&mut self) {
        let t1n;
        {
            let mut tp = self.lzma2_props;
            if tp.num_total_threads <= 0 {
                tp.num_total_threads = self.num_total_threads;
            }
            tp.normalize();
            t1n = tp.num_total_threads;
        }
        let mut t1 = self.lzma2_props.num_total_threads;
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
        self.lzma2_props.num_total_threads = t1;
        let mut t2r = t2;
        let file_size = self.reduce_size;
        if self.block_size < file_size || file_size == u64::MAX {
            self.lzma2_props.lzma_props.reduce_size = self.block_size;
        }
        self.lzma2_props.normalize();
        t1 = self.lzma2_props.num_total_threads;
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
        self.num_block_threads_max = t2;
        self.num_block_threads_reduced = t2r;
        self.num_total_threads = t3;
    }

    /// `XzProps_Normalize`: we normalize only some of the `lzma2_props` properties;
    /// `Lzma2Enc::set_props` normalizes the rest later.
    pub fn normalize(&mut self) {
        if self.block_size == XZ_PROPS_BLOCK_SIZE_SOLID {
            self.lzma2_props.lzma_props.reduce_size = self.reduce_size;
            self.num_block_threads_reduced = 1;
            self.num_block_threads_max = 1;
            if self.lzma2_props.num_total_threads <= 0 {
                self.lzma2_props.num_total_threads = self.num_total_threads;
            }
            return;
        }
        if self.block_size == LZMA2_ENC_PROPS_BLOCK_SIZE_AUTO {
            self.lzma2_props.lzma_props.reduce_size = self.reduce_size;
            if self.lzma2_props.block_size == LZMA2_ENC_PROPS_BLOCK_SIZE_SOLID {
                self.block_size = XZ_PROPS_BLOCK_SIZE_SOLID;
                self.num_block_threads_reduced = 1;
                self.num_block_threads_max = 1;
                if self.lzma2_props.num_total_threads <= 0 {
                    self.lzma2_props.num_total_threads = self.num_total_threads;
                }
            } else {
                let mut tp = self.lzma2_props;
                if tp.num_total_threads <= 0 {
                    tp.num_total_threads = self.num_total_threads;
                }
                tp.normalize();
                self.block_size = tp.block_size; // fixed or solid
                self.num_block_threads_reduced = tp.num_block_threads_reduced;
                self.num_block_threads_max = tp.num_block_threads_max;
                let lzma2 = &mut self.lzma2_props;
                if lzma2.block_size == LZMA2_ENC_PROPS_BLOCK_SIZE_AUTO {
                    lzma2.block_size = tp.block_size; // fixed or solid
                }
                if lzma2.lzma_props.reduce_size > tp.block_size && tp.block_size != LZMA2_ENC_PROPS_BLOCK_SIZE_SOLID {
                    lzma2.lzma_props.reduce_size = tp.block_size;
                }
                lzma2.num_block_threads_reduced = 1;
                lzma2.num_block_threads_max = 1;
            }
        } else {
            self.lzma2_props.lzma_props.reduce_size = self.reduce_size;
            {
                let mut r = self.reduce_size;
                if r > self.block_size || r == u64::MAX {
                    r = self.block_size;
                }
                self.lzma2_props.lzma_props.reduce_size = r;
            }
            let lzma2 = &mut self.lzma2_props;
            if lzma2.block_size == LZMA2_ENC_PROPS_BLOCK_SIZE_AUTO {
                lzma2.block_size = LZMA2_ENC_PROPS_BLOCK_SIZE_SOLID;
            } else if lzma2.block_size > self.block_size && lzma2.block_size != LZMA2_ENC_PROPS_BLOCK_SIZE_SOLID {
                lzma2.block_size = self.block_size;
            }
            self.normalize_fixed();
        }
    }
}

/// `Xz_WriteHeader`
fn xz_write_header(f: XzStreamFlags, s: &mut dyn Write) -> io::Result<()> {
    let mut header = [0u8; XZ_STREAM_HEADER_SIZE];
    header[..XZ_SIG_SIZE].copy_from_slice(&XZ_SIG);
    header[XZ_SIG_SIZE] = (f >> 8) as u8;
    header[XZ_SIG_SIZE + 1] = (f & 0xFF) as u8;
    let crc = sz_hash::crc32_update(0, &header[XZ_SIG_SIZE..XZ_SIG_SIZE + XZ_STREAM_FLAGS_SIZE]);
    header[XZ_SIG_SIZE + XZ_STREAM_FLAGS_SIZE..].copy_from_slice(&crc.to_le_bytes());
    s.write_all(&header)
}

/// `XzBlock_WriteHeader`
fn xz_block_write_header(p: &XzBlock, s: &mut dyn Write) -> io::Result<usize> {
    let mut header = [0u8; XZ_BLOCK_HEADER_SIZE_MAX];
    let mut pos = 1;
    header[pos] = p.flags;
    pos += 1;
    if p.has_pack_size() {
        pos += xz_write_var_int(&mut header[pos..], p.pack_size);
    }
    if p.has_unpack_size() {
        pos += xz_write_var_int(&mut header[pos..], p.unpack_size);
    }
    for f in &p.filters[..p.num_filters()] {
        pos += xz_write_var_int(&mut header[pos..], f.id);
        pos += xz_write_var_int(&mut header[pos..], f.props_size as u64);
        header[pos..pos + f.props_size as usize].copy_from_slice(f.props());
        pos += f.props_size as usize;
    }
    while pos & 3 != 0 {
        header[pos] = 0;
        pos += 1;
    }
    header[0] = (pos >> 2) as u8;
    let crc = sz_hash::crc32_update(0, &header[..pos]);
    header[pos..pos + 4].copy_from_slice(&crc.to_le_bytes());
    s.write_all(&header[..pos + 4])?;
    Ok(pos + 4)
}

/// `CXzEncIndex`
#[derive(Default)]
struct XzEncIndex {
    num_blocks: u64,
    blocks: Vec<u8>,
}

impl XzEncIndex {
    /// `XzEncIndex_Init`
    fn init(&mut self) {
        self.num_blocks = 0;
        self.blocks.clear();
    }

    /// `XzEncIndex_PreAlloc`
    fn pre_alloc(&mut self, num_blocks: u64, unpack_size: u64, total_size: u64) {
        let mut buf = [0u8; 32];
        let mut pos2 = xz_write_var_int(&mut buf, total_size);
        pos2 += xz_write_var_int(&mut buf[pos2..], unpack_size);
        let pos = num_blocks.saturating_mul(pos2 as u64);
        if let Ok(n) = usize::try_from(pos) {
            let _ = self.blocks.try_reserve(n.min(1 << 24));
        }
    }

    /// `XzEncIndex_AddIndexRecord`
    fn add_index_record(&mut self, unpack_size: u64, total_size: u64) {
        let mut buf = [0u8; 32];
        let mut pos = xz_write_var_int(&mut buf, total_size);
        pos += xz_write_var_int(&mut buf[pos..], unpack_size);
        self.blocks.extend_from_slice(&buf[..pos]);
        self.num_blocks += 1;
    }

    /// `XzEncIndex_WriteFooter`
    fn write_footer(&self, flags: XzStreamFlags, s: &mut dyn Write) -> io::Result<()> {
        let mut buf = [0u8; 32];
        buf[0] = 0;
        let pos = 1 + xz_write_var_int(&mut buf[1..], self.num_blocks);
        let mut global_pos = pos as u64;
        let mut crc = sz_hash::crc32_update(0, &buf[..pos]);
        s.write_all(&buf[..pos])?;
        crc = sz_hash::crc32_update(crc, &self.blocks);
        s.write_all(&self.blocks)?;
        global_pos += self.blocks.len() as u64;
        let pad = xz_pad_size(global_pos);
        buf[1] = 0;
        buf[2] = 0;
        buf[3] = 0;
        global_pos += pad as u64;
        crc = sz_hash::crc32_update(crc, &buf[4 - pad..4]);
        buf[4..8].copy_from_slice(&crc.to_le_bytes());
        buf[12..16].copy_from_slice(&((global_pos >> 2) as u32).to_le_bytes());
        buf[16] = (flags >> 8) as u8;
        buf[17] = (flags & 0xFF) as u8;
        let crc2 = sz_hash::crc32_update(0, &buf[12..18]);
        buf[8..12].copy_from_slice(&crc2.to_le_bytes());
        buf[18] = XZ_FOOTER_SIG_0;
        buf[19] = XZ_FOOTER_SIG_1;
        s.write_all(&buf[4 - pad..20])
    }
}

/// `CSeqCheckInStream`
struct SeqCheckInStream<'a> {
    real_stream: Option<&'a mut dyn Read>,
    data: &'a [u8],
    limit: u64,
    processed: u64,
    real_stream_finished: bool,
    check: XzCheck,
}

impl Read for SeqCheckInStream<'_> {
    /// `SeqCheckInStream_Read`
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        let mut size2 = data.len();
        if self.limit != u64::MAX {
            let rem = self.limit - self.processed;
            if size2 as u64 > rem {
                size2 = rem as usize;
            }
        }
        if size2 != 0 {
            if let Some(r) = self.real_stream.as_deref_mut() {
                size2 = loop {
                    match r.read(&mut data[..size2]) {
                        Ok(n) => break n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                };
                self.real_stream_finished = size2 == 0;
            } else {
                let p = self.processed as usize;
                data[..size2].copy_from_slice(&self.data[p..p + size2]);
            }
            self.check.update(&data[..size2]);
            self.processed += size2 as u64;
        }
        Ok(size2)
    }
}

/// `CSeqSizeOutStream`
struct SeqSizeOutStream<'a> {
    real_stream: &'a mut dyn Write,
    processed: u64,
}

impl Write for SeqSizeOutStream<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = self.real_stream.write(data)?;
        self.processed += n as u64;
        Ok(n)
    }
    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.real_stream.write_all(data)?;
        self.processed += data.len() as u64;
        Ok(())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.real_stream.flush()
    }
}

/// `FILTER_BUF_SIZE`
const FILTER_BUF_SIZE: usize = 1 << 20;

/// `CSeqInFilter`
struct SeqInFilter {
    state_coder: Option<BcFilterState>,
    buf: Vec<u8>,
    cur_pos: usize,
    end_pos: usize,
    src_was_finished: bool,
}

impl SeqInFilter {
    fn new() -> Self {
        SeqInFilter { state_coder: None, buf: Vec::new(), cur_pos: 0, end_pos: 0, src_was_finished: false }
    }

    /// `SeqInFilter_Init`
    fn init(&mut self, props: &XzFilter) -> std::result::Result<(), XzError> {
        if self.buf.is_empty() {
            self.buf = vec![0u8; FILTER_BUF_SIZE];
        }
        self.cur_pos = 0;
        self.end_pos = 0;
        self.src_was_finished = false;
        let mut sc = BcFilterState::new(props.id, true)?;
        sc.set_props(props.props())?;
        sc.init();
        self.state_coder = Some(sc);
        Ok(())
    }

    /// `SeqInFilter_Read`
    fn read(&mut self, real_stream: &mut dyn Read, data: &mut [u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let sc = self.state_coder.as_mut().unwrap();
        loop {
            if !self.src_was_finished && self.cur_pos == self.end_pos {
                self.cur_pos = 0;
                self.end_pos = loop {
                    match real_stream.read(&mut self.buf[..FILTER_BUF_SIZE]) {
                        Ok(n) => break n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                };
                if self.end_pos == 0 {
                    self.src_was_finished = true;
                }
            }
            let (size, src_len, _status): (usize, usize, CoderStatus) =
                sc.code2(data, &self.buf[self.cur_pos..self.end_pos], self.src_was_finished);
            self.cur_pos += src_len;
            if size != 0 || src_len == 0 {
                return Ok(size);
            }
        }
    }
}

struct FilterReader<'a, 'b> {
    filter: &'a mut SeqInFilter,
    inner: &'a mut SeqCheckInStream<'b>,
}

impl Read for FilterReader<'_, '_> {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        self.filter.read(self.inner, data)
    }
}

/// `CLzma2WithFilters`
pub(crate) struct Lzma2WithFilters {
    lzma2: Lzma2Enc,
    filter: SeqInFilter,
    /// block data buffer of the multi-threaded coder (`outBufs[]`)
    out_data: Vec<u8>,
}

impl Lzma2WithFilters {
    fn new() -> Self {
        Lzma2WithFilters { lzma2: Lzma2Enc::new(), filter: SeqInFilter::new(), out_data: Vec::new() }
    }
}

/// `CXzEncBlockInfo`
#[derive(Clone, Copy, Debug, Default)]
struct XzEncBlockInfo {
    unpack_size: u64,
    total_size: u64,
    header_size: usize,
}

enum BlockInput<'a> {
    Stream(&'a mut dyn Read),
    Mem(&'a [u8]),
}

fn io_to_sz(e: io::Error) -> SzError {
    SzError::from(e)
}

/// `Xz_CompressBlock`.
///
/// * `out_stream`: `Some` => the header (without sizes) and the data are written to it.
/// * `None` => the data (with padding and check) are written to `out_data` and the header (with
///   pack and unpack sizes) to `out_header`.
///
/// Returns the block sizes and `inStreamFinished`.
#[allow(clippy::too_many_arguments)]
fn xz_compress_block(
    lzmaf: &mut Lzma2WithFilters,
    out_stream: Option<&mut dyn Write>,
    out_header: &mut Vec<u8>,
    out_data: &mut Vec<u8>,
    input: BlockInput<'_>,
    props: &XzProps,
    progress: Option<&dyn CoderProgress>,
) -> Result<(XzEncBlockInfo, bool)> {
    let fp = if props.filter_props.id == 0 { None } else { Some(&props.filter_props) };
    let mut block_sizes = XzEncBlockInfo::default();

    lzmaf.lzma2.set_props(&props.lzma2_props)?;

    let mut block = XzBlock { flags: (1 + fp.is_some() as u8) - 1, ..Default::default() };
    let mut filter_index = 0;
    let mut filter = XzFilter::default();
    if let Some(fp) = fp {
        let f = &mut block.filters[filter_index];
        filter_index += 1;
        f.id = fp.id as u64;
        f.props_size = 0;
        if fp.id as u64 == XZ_ID_DELTA {
            f.props[0] = (fp.delta.wrapping_sub(1)) as u8;
            f.props_size = 1;
        } else if fp.ip_defined {
            f.props[..4].copy_from_slice(&fp.ip.to_le_bytes());
            f.props_size = 4;
        }
        filter = *f;
    }
    {
        let f = &mut block.filters[filter_index];
        f.id = XZ_ID_LZMA2;
        f.props_size = 1;
        f.props[0] = lzmaf.lzma2.write_properties();
    }

    let use_out_stream = out_stream.is_some();
    let mut seq_size_out = SeqSizeOutStream {
        real_stream: match out_stream {
            Some(s) => s,
            None => out_data as &mut dyn Write,
        },
        processed: 0,
    };
    if use_out_stream {
        xz_block_write_header(&block, &mut seq_size_out).map_err(io_to_sz)?;
    }

    let (real_stream, data, limit, use_stream) = match input {
        BlockInput::Stream(r) => (Some(r), &[][..], props.block_size, true),
        BlockInput::Mem(d) => (None, d, d.len() as u64, fp.is_some()),
    };
    let in_is_stream = real_stream.is_some();
    let mut check_in =
        SeqCheckInStream { real_stream, data, limit, processed: 0, real_stream_finished: false, check: XzCheck::new(props.check_id) };
    if fp.is_some() {
        lzmaf.filter.init(&filter).map_err(SzError::from)?;
    }

    {
        if !use_stream {
            check_in.check.update(data);
            check_in.processed = data.len() as u64;
        }
        let res = if use_stream {
            if fp.is_some() {
                let mut fr = FilterReader { filter: &mut lzmaf.filter, inner: &mut check_in };
                lzmaf.lzma2.encode(&mut fr, &mut seq_size_out, progress)
            } else {
                lzmaf.lzma2.encode(&mut check_in, &mut seq_size_out, progress)
            }
        } else {
            lzmaf.lzma2.encode_mem(data, &mut seq_size_out, progress)
        };
        res?;
        block_sizes.unpack_size = check_in.processed;
    }

    {
        let mut buf = [0u8; 4 + XZ_CHECK_SIZE_MAX];
        let pad_size = xz_pad_size(seq_size_out.processed);
        let pack_size = seq_size_out.processed;
        let mut digest = [0u8; 64];
        check_in.check.finalize(&mut digest);
        buf[4..].copy_from_slice(&digest);
        let check_size = xz_flags_check_size(props.check_id as XzStreamFlags);
        seq_size_out.write_all(&buf[4 - pad_size..4 + check_size]).map_err(io_to_sz)?;
        block_sizes.total_size = seq_size_out.processed - pad_size as u64;
        if !use_out_stream {
            block.unpack_size = block_sizes.unpack_size;
            block.flags |= XZ_BF_UNPACK_SIZE;
            block.pack_size = pack_size;
            block.flags |= XZ_BF_PACK_SIZE;
            out_header.clear();
            let n = xz_block_write_header(&block, out_header).map_err(io_to_sz)?;
            block_sizes.header_size = n;
            block_sizes.total_size += n as u64;
        }
    }

    let in_stream_finished = if in_is_stream {
        check_in.real_stream_finished
    } else {
        if check_in.processed != data.len() as u64 {
            return Err(XzError::Fail.into());
        }
        false
    };
    Ok((block_sizes, in_stream_finished))
}

/// `CCompressProgress_XzEncOffset`
struct ProgressOffset<'a> {
    progress: &'a dyn CoderProgress,
    in_offset: u64,
    out_offset: u64,
}

impl CoderProgress for ProgressOffset<'_> {
    fn progress(&self, in_size: u64, out_size: u64) -> Result<()> {
        self.progress.progress(in_size + self.in_offset, out_size + self.out_offset)
    }
}

/// `CMtProgressThunk` as a `CoderProgress`.
struct BlockProgressThunk<'a, 'b>(Mutex<&'a mut BlockProgress<'b>>);

impl CoderProgress for BlockProgressThunk<'_, '_> {
    fn progress(&self, in_size: u64, out_size: u64) -> Result<()> {
        self.0.lock().unwrap().progress(in_size, out_size)
    }
}

/// `CXzEnc`
pub struct XzEnc {
    xz_props: XzProps,
    expected_data_size: u64,
    xz_index: XzEncIndex,
    lzmaf_items: Vec<Lzma2WithFilters>,
    out_header: Vec<u8>,
    out_data: Vec<u8>,
}

impl Default for XzEnc {
    fn default() -> Self {
        Self::new()
    }
}

/// Size of the per-block info prefix in the MT coder output (the C code keeps
/// `EncBlocks[outBufIndex]` next to `outBufs[outBufIndex]`; `mt_code` only passes bytes).
const MT_INFO_SIZE: usize = 16;

impl XzEnc {
    /// `XzEnc_Create`
    pub fn new() -> Self {
        let mut xz_props = XzProps::default();
        xz_props.normalize();
        XzEnc {
            xz_props,
            expected_data_size: u64::MAX,
            xz_index: XzEncIndex::default(),
            lzmaf_items: Vec::new(),
            out_header: Vec::new(),
            out_data: Vec::new(),
        }
    }

    /// `XzEnc_SetProps`
    pub fn set_props(&mut self, props: &XzProps) {
        self.xz_props = *props;
        self.xz_props.normalize();
    }

    /// The normalized properties.
    pub fn props(&self) -> &XzProps {
        &self.xz_props
    }

    /// `XzEnc_SetDataSize`
    pub fn set_data_size(&mut self, expected_data_size: u64) {
        self.expected_data_size = expected_data_size;
    }

    /// `XzEnc_Encode`
    pub fn encode(&mut self, out_stream: &mut dyn Write, in_stream: &mut dyn Read, progress: Option<&dyn CoderProgress>) -> Result<()> {
        let props = self.xz_props;
        self.xz_index.init();
        {
            let mut num_blocks = 1u64;
            let mut block_size = props.block_size;
            if block_size != XZ_PROPS_BLOCK_SIZE_SOLID && props.reduce_size != u64::MAX {
                num_blocks = props.reduce_size / block_size;
                if num_blocks * block_size != props.reduce_size {
                    num_blocks += 1;
                }
            } else {
                block_size = 1u64 << 62;
            }
            self.xz_index.pre_alloc(num_blocks, block_size, XZ_BLOCK_HEADER_SIZE_MAX as u64 + xz_max_block_pack_size(block_size));
        }
        xz_write_header(props.check_id as XzStreamFlags, out_stream).map_err(io_to_sz)?;

        if props.num_block_threads_reduced > 1 {
            if props.block_size == XZ_PROPS_BLOCK_SIZE_SOLID || props.block_size == XZ_PROPS_BLOCK_SIZE_AUTO {
                return Err(XzError::Fail.into());
            }
            let block_size = usize::try_from(props.block_size).map_err(|_| SzError::InvalidArg("xz block size".into()))?;
            let dest_block_size = XZ_BLOCK_HEADER_SIZE_MAX as u64 + xz_max_block_pack_size(block_size as u64);
            if dest_block_size < block_size as u64 {
                return Err(SzError::InvalidArg("xz block size".into()));
            }
            let num_threads = (props.num_block_threads_max as usize).clamp(1, MTCODER_THREADS_MAX);
            while self.lzmaf_items.len() < num_threads {
                self.lzmaf_items.push(Lzma2WithFilters::new());
            }
            let index = &mut self.xz_index;
            // XzEnc_MtCallback_Code
            let code =
                |c: &mut Lzma2WithFilters, src: &[u8], _finished: bool, out: &mut Vec<u8>, bp: &mut BlockProgress<'_>| -> Result<()> {
                    out.clear();
                    if src.is_empty() {
                        out.extend_from_slice(&[0u8; MT_INFO_SIZE]);
                        return Ok(());
                    }
                    let mut data = std::mem::take(&mut c.out_data);
                    data.clear();
                    let mut header = Vec::with_capacity(XZ_BLOCK_HEADER_SIZE_MAX);
                    let thunk = BlockProgressThunk(Mutex::new(bp));
                    let r = xz_compress_block(c, None, &mut header, &mut data, BlockInput::Mem(src), &props, Some(&thunk));
                    let (bi, _) = match r {
                        Ok(v) => v,
                        Err(e) => {
                            c.out_data = data;
                            return Err(e);
                        }
                    };
                    out.reserve(MT_INFO_SIZE + header.len() + data.len());
                    out.extend_from_slice(&bi.unpack_size.to_le_bytes());
                    out.extend_from_slice(&bi.total_size.to_le_bytes());
                    out.extend_from_slice(&header);
                    out.extend_from_slice(&data);
                    c.out_data = data;
                    Ok(())
                };
            // XzEnc_MtCallback_Write
            let write = |d: &[u8]| -> Result<()> {
                let unpack_size = u64::from_le_bytes(d[..8].try_into().unwrap());
                if unpack_size == 0 {
                    return Ok(());
                }
                let total_size = u64::from_le_bytes(d[8..16].try_into().unwrap());
                out_stream.write_all(&d[MT_INFO_SIZE..]).map_err(io_to_sz)?;
                index.add_index_record(unpack_size, total_size);
                Ok(())
            };
            mtcoder::mt_code(
                MtInput::Stream(in_stream),
                block_size,
                num_threads,
                &mut self.lzmaf_items[..num_threads],
                code,
                write,
                progress,
            )?;
        } else {
            if self.lzmaf_items.is_empty() {
                self.lzmaf_items.push(Lzma2WithFilters::new());
            }
            let mut in_offset = 0u64;
            let mut out_offset = 0u64;
            let mut write_start_sizes = false;
            if props.block_size != XZ_PROPS_BLOCK_SIZE_SOLID {
                write_start_sizes = props.force_write_sizes_in_header;
                if write_start_sizes {
                    let t = usize::try_from(props.block_size).map_err(|_| SzError::InvalidArg("xz block size".into()))?;
                    let t2 = xz_max_block_pack_size(t as u64);
                    if t2 < props.block_size {
                        return Err(SzError::InvalidArg("xz block size".into()));
                    }
                }
            }
            loop {
                let p2 = progress.map(|p| ProgressOffset { progress: p, in_offset, out_offset });
                let mut header = std::mem::take(&mut self.out_header);
                let mut data = std::mem::take(&mut self.out_data);
                data.clear();
                let r = xz_compress_block(
                    &mut self.lzmaf_items[0],
                    if write_start_sizes { None } else { Some(&mut *out_stream) },
                    &mut header,
                    &mut data,
                    BlockInput::Stream(&mut *in_stream),
                    &props,
                    p2.as_ref().map(|p| p as &dyn CoderProgress),
                );
                let (bs, in_stream_finished) = match r {
                    Ok(v) => v,
                    Err(e) => {
                        self.out_header = header;
                        self.out_data = data;
                        return Err(e);
                    }
                };
                let total_pack_full = bs.total_size + xz_pad_size(bs.total_size) as u64;
                if write_start_sizes {
                    out_stream.write_all(&header[..bs.header_size]).map_err(io_to_sz)?;
                    out_stream.write_all(&data[..(total_pack_full - bs.header_size as u64) as usize]).map_err(io_to_sz)?;
                }
                self.out_header = header;
                self.out_data = data;
                self.xz_index.add_index_record(bs.unpack_size, bs.total_size);
                in_offset += bs.unpack_size;
                out_offset += total_pack_full;
                if in_stream_finished {
                    break;
                }
            }
        }
        self.xz_index.write_footer(props.check_id as XzStreamFlags, out_stream).map_err(io_to_sz)
    }
}

/// `Xz_Encode`
pub fn xz_encode(
    out_stream: &mut dyn Write,
    in_stream: &mut dyn Read,
    props: &XzProps,
    progress: Option<&dyn CoderProgress>,
) -> Result<()> {
    let mut xz = XzEnc::new();
    xz.set_props(props);
    xz.encode(out_stream, in_stream, progress)
}

/// `Xz_EncodeEmpty`
pub fn xz_encode_empty(out_stream: &mut dyn Write) -> Result<()> {
    xz_write_header(0, out_stream).map_err(io_to_sz)?;
    XzEncIndex::default().write_footer(0, out_stream).map_err(io_to_sz)
}
