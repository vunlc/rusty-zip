//! Port of 7z2606-src/CPP/7zip/Archive/XzHandler.cpp (REGISTER_ARC_IO "xz"), read side.
//!
//! Open reads the stream header + first block header (methods) and then all stream indexes
//! backward (`Xzs_ReadBackward`) for sizes; Extract decodes with `sz_xz::XzDecoder`
//! (multithreaded block decoding when `mt` > 1). `item_stream()` is the random-access block
//! stream of 7-Zip (`CInStream`: whole blocks are decoded on demand into a cache) when the
//! index was read; otherwise the data are decoded into memory / a temp file.
//!
//! Update (IOutArchive) writes one xz stream with `sz_xz::XzEncoder` (LZMA2, optional filter,
//! block-parallel with `mt`).

use crate::common::handler_out::{MultiMethodProps, parse_size_string};
use crate::common::method_props::string_to_bool;
use crate::gz::stream_common::{ExtractProgress, PosReader, UpdateProgress, copy_stream, decode_for_open};
use crate::tar::item::add_opt_spaced;
use std::io::Write;
use std::sync::{Arc, Mutex};
use sz_core::error::error_flags;
use sz_core::registry::arc_flags;
use sz_core::stream::InStreamReader;
use sz_core::{
    ArcInfo, AskMode, CoderPropId, Encoder, ExtractCallback, InArchive, InStream, InStreamRef, OpResult, OpenCallback, OutArchive,
    Progress, PropId, PropValue, Result, SzError, UpdateCallback, UpdateItem, WriteSeek,
};
use sz_xz::xz::{
    XZ_ID_ARM, XZ_ID_ARM64, XZ_ID_ARMT, XZ_ID_DELTA, XZ_ID_IA64, XZ_ID_LZMA2, XZ_ID_PPC, XZ_ID_RISCV, XZ_ID_SPARC, XZ_ID_SUBBLOCK,
    XZ_ID_X86,
};
use sz_xz::xz::{XZ_SIG, XZ_STREAM_HEADER_SIZE, check_mask_string};
use sz_xz::xz_dec::XzCodeResult;
use sz_xz::xz_in::{XzBlockHeader, xz_block_read_header, xz_read_header, xzs_read_backward};
use sz_xz::{
    CoderFinishMode, XZ_PROPS_BLOCK_SIZE_AUTO, XZ_PROPS_BLOCK_SIZE_SOLID, XzBlock, XzDecoder, XzEncoder, XzError, XzStatInfo, XzUnpacker,
};

/// kProps.
pub const PROPS: [PropId; 3] = [PropId::Size, PropId::PackSize, PropId::Method];
/// kArcProps.
pub const ARC_PROPS: [PropId; 5] = [PropId::Method, PropId::NumStreams, PropId::NumBlocks, PropId::ClusterSize, PropId::Characts];

/// CBlockInfo.
#[derive(Debug, Clone, Copy, Default)]
struct BlockInfo {
    stream_flags: u16,
    pack_pos: u64,
    /// pure value from the Index record (no pad zeros)
    pack_size: u64,
    unpack_pos: u64,
}

/// NArchive::NXz::CHandler (read side).
#[derive(Default)]
pub struct XzHandler {
    stat_defined: bool,
    stat2_defined: bool,
    is_arc: bool,
    first_block_was_read: bool,
    /// `_stat2_decode_SRes` (None = SZ_OK)
    stat2_decode_sres: Option<XzError>,
    /// from backward parsing
    stat: XzStatInfo,
    /// from forward decoding
    stat2: XzStatInfo,
    methods_string: String,
    blocks: Arc<Vec<BlockInfo>>,
    max_blocks_size: u64,
    stream: Option<InStreamRef>,
    first_block: XzBlock,
    props: MultiMethodProps,
    filter_id: u32,
    num_solid_bytes: u64,
}

/// g_NamePairs.
const NAME_PAIRS: [(u64, &str); 11] = [
    (XZ_ID_SUBBLOCK, "SB"),
    (XZ_ID_DELTA, "Delta"),
    (XZ_ID_X86, "BCJ"),
    (XZ_ID_PPC, "PPC"),
    (XZ_ID_IA64, "IA64"),
    (XZ_ID_ARM, "ARM"),
    (XZ_ID_ARMT, "ARMT"),
    (XZ_ID_SPARC, "SPARC"),
    (XZ_ID_ARM64, "ARM64"),
    (XZ_ID_RISCV, "RISCV"),
    (XZ_ID_LZMA2, "LZMA2"),
];

fn sres_to_open(e: XzError) -> SzError {
    match e {
        XzError::Mem => SzError::OutOfMemory,
        _ => SzError::NotArchive,
    }
}

impl XzHandler {
    pub fn new() -> Self {
        XzHandler { num_solid_bytes: XZ_PROPS_BLOCK_SIZE_AUTO, ..Default::default() }
    }

    fn get_stat(&self) -> Option<&XzStatInfo> {
        if self.stat_defined {
            Some(&self.stat)
        } else if self.stat2_defined {
            Some(&self.stat2)
        } else {
            None
        }
    }

    /// Open2.
    fn open2(&mut self, stream: &InStreamRef, cb: &dyn OpenCallback) -> Result<()> {
        {
            let mut rd = InStreamReader::new(stream.clone());
            xz_read_header(&mut rd).map_err(sres_to_open)?;
            match xz_block_read_header(&mut rd) {
                Err(XzError::InputEof) => {
                    self.stat2_decode_sres = Some(XzError::InputEof);
                    return Ok(());
                }
                Err(XzError::Archive) => return Err(SzError::NotArchive),
                Err(XzError::Fail) => return Err(SzError::Other("read error".into())),
                Err(_) | Ok(XzBlockHeader::Index) => {}
                Ok(XzBlockHeader::Block { block, .. }) => {
                    self.first_block_was_read = true;
                    self.methods_string = block.method_string();
                    self.first_block = block;
                }
            }
        }
        self.stat.in_size = stream.size()?;
        cb.open_set_total(None, Some(self.stat.in_size));

        // Xzs_ReadBackward (any failure except Progress is ignored); COpenCallbackWrap reports
        // the bytes read backward as SetCompleted(NULL, &inSize).
        let open_wrap = OpenCallbackWrap { cb, res: std::sync::Mutex::new(None) };
        let read_res = xzs_read_backward(stream.as_ref(), Some(&open_wrap));
        if let Some(e) = open_wrap.res.lock().unwrap().take() {
            return Err(e);
        }
        if let Ok(xzs) = read_res {
            self.stat_defined = true;
            self.stat.out_size = xzs.unpack_size();
            self.stat.unpack_size_defined = true;
            self.stat.num_streams = xzs.streams.len() as u64;
            self.stat.num_streams_defined = true;
            self.stat.num_blocks = xzs.num_blocks();
            self.stat.num_blocks_defined = true;
            // AddCheckString
            let checks = check_mask_string(xzs.check_types_mask());
            if !checks.is_empty() {
                if !self.methods_string.is_empty() {
                    self.methods_string.push(' ');
                }
                self.methods_string.push_str(&checks);
            }
            // block table for GetStream (streams are stored last-first)
            let mut blocks = Vec::with_capacity(self.stat.num_blocks as usize + 1);
            let mut unpack_pos = 0u64;
            for st in xzs.streams.iter().rev() {
                let mut pack_pos = st.start_offset + XZ_STREAM_HEADER_SIZE as u64;
                for bs in &st.blocks {
                    let pack_size_aligned = bs.total_size + ((0u64.wrapping_sub(bs.total_size)) & 3);
                    if bs.unpack_size != 0 {
                        if blocks.len() as u64 >= self.stat.num_blocks {
                            return Err(SzError::Other("E_FAIL".into()));
                        }
                        blocks.push(BlockInfo { stream_flags: st.flags, pack_size: bs.total_size, pack_pos, unpack_pos });
                    }
                    pack_pos += pack_size_aligned;
                    unpack_pos += bs.unpack_size;
                    if self.max_blocks_size < bs.unpack_size {
                        self.max_blocks_size = bs.unpack_size;
                    }
                }
            }
            if self.stat.out_size != unpack_pos {
                return Err(SzError::Other("E_FAIL".into()));
            }
            blocks.push(BlockInfo { stream_flags: 0, pack_size: 0, pack_pos: 0, unpack_pos });
            self.blocks = Arc::new(blocks);
        }
        Ok(())
    }

    /// Decode + Get_Extract_OperationResult.
    fn decode_all(&mut self, out: &mut dyn Write, cb: &dyn Progress) -> Result<OpResult> {
        let stream = self.stream.clone().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
        let mut rd = PosReader::new(stream, 0, 1 << 20);
        let mut dec = XzDecoder::new();
        dec.set_num_threads(self.props.num_threads.max(1));
        if self.props.mem_usage_decompress != 0 {
            dec.set_mem_limit(self.props.mem_usage_decompress);
        }
        let lps = ExtractProgress { cb, in_base: 0, out_base: 0, in_size_is_main: true };
        let hres = dec.decode_stream(&mut rd, out, None, true, Some(&lps));
        match &hres {
            Err(SzError::Io(_) | SzError::Aborted) => return hres.map(|_| OpResult::Ok),
            Err(SzError::Other(_)) => return hres.map(|_| OpResult::Ok),
            _ => {}
        }
        let stat = *dec.stat();
        let sres = stat.decode_res;
        if !matches!(sres, Err(XzError::Mem) | Err(XzError::Unsupported)) {
            self.stat2_decode_sres = sres.err();
            self.stat2 = stat;
            self.stat2_defined = true;
        }
        if matches!(sres, Err(XzError::Mem)) {
            return Err(SzError::OutOfMemory);
        }
        let mut op = match sres {
            Err(XzError::NoArchive) => OpResult::IsNotArc,
            Err(XzError::InputEof) => OpResult::UnexpectedEnd,
            _ if stat.data_after_end => OpResult::DataAfterEnd,
            Err(XzError::Crc) => OpResult::CrcError,
            Err(XzError::Unsupported) => OpResult::UnsupportedMethod,
            Err(_) => OpResult::DataError,
            Ok(()) => OpResult::Ok,
        };
        if op == OpResult::Ok && hres.is_err() {
            op = OpResult::DataError;
        }
        Ok(op)
    }

    /// SetProperty.
    fn set_property(&mut self, name: &str, value: &PropValue) -> Result<()> {
        let name = name.to_ascii_lowercase();
        if name.is_empty() {
            return Err(SzError::InvalidArg("empty property name".into()));
        }
        if let Some(s) = name.strip_prefix('s') {
            if s.is_empty() {
                let solid = match value {
                    PropValue::Empty => Some(true),
                    PropValue::Bool(b) => Some(*b),
                    PropValue::Str(v) => string_to_bool(v),
                    _ => return Err(SzError::InvalidArg(name)),
                };
                if let Some(solid) = solid {
                    self.num_solid_bytes = if solid { XZ_PROPS_BLOCK_SIZE_SOLID } else { XZ_PROPS_BLOCK_SIZE_AUTO };
                    return Ok(());
                }
            }
            return match parse_size_string(s, value, 0) {
                Some(v) => {
                    self.num_solid_bytes = v;
                    Ok(())
                }
                None => Err(SzError::InvalidArg(name)),
            };
        }
        self.props.set_property(&name, value)
    }

    /// SetProperties.
    fn set_properties_impl(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.props.init();
        self.filter_id = 0;
        self.num_solid_bytes = XZ_PROPS_BLOCK_SIZE_AUTO;
        for (n, v) in props {
            self.set_property(n, v)?;
        }
        let fname = self.props.filter_method.method_name.clone();
        if !fname.is_empty() {
            match NAME_PAIRS.iter().find(|(_, n)| n.eq_ignore_ascii_case(&fname)) {
                Some((id, _)) => self.filter_id = *id as u32,
                None => return Err(SzError::InvalidArg(fname)),
            }
        }
        let n = self.props.get_num_empty_methods();
        self.props.methods.drain(..n);
        if self.props.methods.len() > 1 {
            return Err(SzError::InvalidArg("xz: only one method".into()));
        }
        if let Some(m) = self.props.methods.first_mut() {
            if m.method_name.is_empty() {
                m.method_name = "LZMA2".into();
            } else if !m.method_name.eq_ignore_ascii_case("LZMA2") && !m.method_name.eq_ignore_ascii_case("xz") {
                return Err(SzError::InvalidArg(m.method_name.clone()));
            }
        }
        Ok(())
    }

    /// UpdateItems, new data.
    fn encode_new(&self, out: &mut dyn WriteSeek, ui: &UpdateItem, cb: &dyn UpdateCallback) -> Result<()> {
        let mut data_size = ui.size;
        let mut encoder = XzEncoder::new();
        let p = &self.props;
        {
            let xz = &mut encoder.xz_props;
            xz.lzma2_props.lzma_props.level = p.get_level() as i32;
            xz.reduce_size = data_size;
        }
        let mut num_threads = p.num_threads.min(1024);
        if !p.num_threads_was_forced && p.num_threads >= 1 && p.mem_usage_was_set {
            let mut m = p.methods.first().cloned().unwrap_or_default();
            p.set_global_level_to(&mut m);
            if m.get_num_threads() < 0 {
                MultiMethodProps::set_method_threads_to_if_not_found(&mut m, num_threads);
            }
            let mut cs = self.num_solid_bytes;
            if cs != XZ_PROPS_BLOCK_SIZE_AUTO {
                m.add_prop_block_size2(cs);
            }
            cs = m.get_xz_block_size();
            if cs != XZ_PROPS_BLOCK_SIZE_AUTO && cs != XZ_PROPS_BLOCK_SIZE_SOLID {
                let lzma_threads = m.get_lzma_num_threads().max(1);
                let original = num_threads / lzma_threads;
                if original > 1 {
                    let mut n = original;
                    let lzma_mem = m.get_lzma_mem_usage(false);
                    while n > 1 {
                        let mut size = n as u64 * (lzma_mem + cs);
                        let mut chunks = n + n / 8 + 1;
                        if cs < 1 << 26 {
                            chunks += 1;
                        }
                        if cs < 1 << 24 {
                            chunks += 1;
                        }
                        if cs < 1 << 22 {
                            chunks += 1;
                        }
                        size += chunks as u64 * cs;
                        if size <= p.mem_usage_compress {
                            break;
                        }
                        n -= 1;
                    }
                    let n = n.max(1);
                    if n != original {
                        num_threads = n * lzma_threads;
                    }
                }
            }
        }
        {
            let xz = &mut encoder.xz_props;
            xz.num_total_threads = num_threads as i32;
            xz.block_size = self.num_solid_bytes;
            if self.num_solid_bytes == XZ_PROPS_BLOCK_SIZE_SOLID {
                xz.lzma2_props.block_size = XZ_PROPS_BLOCK_SIZE_SOLID;
            }
        }
        encoder.set_check_size(p.crc_size)?;
        {
            if self.filter_id as u64 == XZ_ID_DELTA {
                let mut delta_defined = false;
                for prop in &p.filter_method.props.props {
                    match (prop.id, &prop.value) {
                        (CoderPropId::DefaultProp, PropValue::U32(d)) => {
                            if !(1..=256).contains(d) {
                                return Err(SzError::InvalidArg("delta".into()));
                            }
                            encoder.xz_props.filter_props.delta = *d;
                            delta_defined = true;
                        }
                        _ => return Err(SzError::InvalidArg("delta".into())),
                    }
                }
                if !delta_defined {
                    return Err(SzError::InvalidArg("delta".into()));
                }
            }
            encoder.xz_props.filter_props.id = self.filter_id;
        }
        for m in &p.methods {
            for prop in &m.props.props {
                encoder.set_coder_prop(prop.id, &prop.value)?;
            }
        }
        let Some(mut file_in) = cb.get_stream(0)? else {
            return Err(SzError::Other("S_FALSE: can't open the input file".into()));
        };
        data_size = data_size.max(ui.size);
        cb.set_total(data_size);
        let lps = UpdateProgress { cb, in_base: 0, out_base: 0 };
        encoder.encode(file_in.as_mut(), out, Some(data_size), Some(&lps))?;
        out.flush()?;
        cb.set_operation_result(0, OpResult::Ok)
    }
}

/// DecodeBlock: decodes one whole block into `dest`. `Ok(false)` = S_FALSE.
fn decode_block(xzu: &mut XzUnpacker, stream: &dyn InStream, block: &BlockInfo, dest: &mut [u8]) -> std::io::Result<bool> {
    const IN_BUF_SIZE: usize = 1 << 16;
    let mut in_buf = vec![0u8; IN_BUF_SIZE];
    xzu.init();
    xzu.stream_flags = block.stream_flags;
    xzu.prepare_to_random_block_decoding();
    let pack_size = block.pack_size;
    let mut pack_rem = pack_size + ((0u64.wrapping_sub(pack_size)) & 3);
    let mut read_pos = block.pack_pos;
    let (mut in_size, mut in_pos, mut out_pos) = (0usize, 0usize, 0usize);
    let mut read_ok = true;
    loop {
        if in_pos == in_size && read_ok {
            in_pos = 0;
            in_size = 0;
            let rem = (IN_BUF_SIZE as u64).min(pack_rem) as usize;
            if rem != 0 {
                match stream.read_at(read_pos, &mut in_buf[..rem]) {
                    Ok(n) => {
                        in_size = n;
                        read_pos += n as u64;
                    }
                    Err(_) => read_ok = false,
                }
            }
        }
        let src = &in_buf[in_pos..in_size];
        let unpack_size = dest.len();
        let r: XzCodeResult = xzu.code(Some(&mut dest[out_pos..]), unpack_size - out_pos, src, src.is_empty(), CoderFinishMode::End);
        if let Err(e) = r.res {
            if e == XzError::Crc {
                return Ok(false);
            }
            return Err(std::io::Error::other(SzError::from(e).to_string()));
        }
        in_pos += r.src_len;
        out_pos += r.dest_len;
        pack_rem -= r.src_len as u64;
        let block_finished = xzu.is_block_finished();
        if (r.src_len == 0 && r.dest_len == 0) || block_finished {
            if pack_rem != 0 || !block_finished || unpack_size != out_pos {
                return Ok(false);
            }
            return Ok(xzu.pack_size_for_index() == pack_size);
        }
    }
}

struct BlockCache {
    start: u64,
    size: usize,
    data: Vec<u8>,
    xz: XzUnpacker,
}

/// CInStream: random access over the unpacked data, one block cached.
struct XzBlockStream {
    stream: InStreamRef,
    blocks: Arc<Vec<BlockInfo>>,
    size: u64,
    cache: Mutex<BlockCache>,
}

/// FindBlock.
fn find_block(blocks: &[BlockInfo], pos: u64) -> usize {
    let (mut left, mut right) = (0, blocks.len());
    loop {
        let mid = (left + right) / 2;
        if mid == left {
            return left;
        }
        if pos < blocks[mid].unpack_pos {
            right = mid;
        } else {
            left = mid;
        }
    }
}

impl InStream for XzBlockStream {
    fn read_at(&self, pos: u64, data: &mut [u8]) -> std::io::Result<usize> {
        if data.is_empty() || pos >= self.size {
            return Ok(0);
        }
        let size = (data.len() as u64).min(self.size - pos) as usize;
        let mut c = self.cache.lock().unwrap();
        if pos < c.start || pos >= c.start + c.size as u64 {
            let bi = find_block(&self.blocks, pos);
            let block = self.blocks[bi];
            let unpack_size = (self.blocks[bi + 1].unpack_pos - block.unpack_pos) as usize;
            if c.data.len() < unpack_size {
                return Err(std::io::Error::other("E_FAIL"));
            }
            c.size = 0;
            let c = &mut *c;
            if !decode_block(&mut c.xz, self.stream.as_ref(), &block, &mut c.data[..unpack_size])? {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "xz block data error"));
            }
            c.start = block.unpack_pos;
            c.size = unpack_size;
        }
        let offset = (pos - c.start) as usize;
        let n = size.min(c.size - offset);
        data[..n].copy_from_slice(&c.data[offset..offset + n]);
        Ok(n)
    }

    fn size(&self) -> std::io::Result<u64> {
        Ok(self.size)
    }
}

const MAX_BLOCK_SIZE_FOR_GET_STREAM: u64 = 1 << 40;

impl InArchive for XzHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        if let Err(e) = self.open2(&stream, cb) {
            self.close();
            return Err(e);
        }
        self.is_arc = true;
        self.stream = Some(stream);
        Ok(())
    }

    fn close(&mut self) {
        let props = std::mem::take(&mut self.props);
        let (filter_id, num_solid_bytes) = (self.filter_id, self.num_solid_bytes);
        *self = XzHandler { props, filter_id, num_solid_bytes, ..Default::default() };
    }

    fn num_items(&self) -> u32 {
        1
    }

    fn item_property(&self, _index: u32, prop: PropId) -> Result<PropValue> {
        let stat = self.get_stat();
        Ok(match prop {
            PropId::Size => match stat {
                Some(s) if s.unpack_size_defined => PropValue::U64(s.out_size),
                _ => PropValue::Empty,
            },
            PropId::PackSize => match stat {
                Some(s) => PropValue::U64(s.in_size),
                None => PropValue::Empty,
            },
            PropId::Method if !self.methods_string.is_empty() => PropValue::Str(self.methods_string.clone()),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        let stat = self.get_stat();
        Ok(match prop {
            PropId::PhySize => stat.map_or(PropValue::Empty, |s| PropValue::U64(s.in_size)),
            PropId::NumStreams => match stat {
                Some(s) if s.num_streams_defined => PropValue::U64(s.num_streams),
                _ => PropValue::Empty,
            },
            PropId::NumBlocks => match stat {
                Some(s) if s.num_blocks_defined => PropValue::U64(s.num_blocks),
                _ => PropValue::Empty,
            },
            PropId::UnpackSize => match stat {
                Some(s) if s.unpack_size_defined => PropValue::U64(s.out_size),
                _ => PropValue::Empty,
            },
            PropId::ClusterSize if self.stat_defined && self.stat.num_blocks_defined && stat.is_some_and(|s| s.num_blocks > 1) => {
                PropValue::U64(self.max_blocks_size)
            }
            PropId::Characts if self.first_block_was_read => {
                let mut s = String::new();
                if self.first_block.has_pack_size() {
                    add_opt_spaced(&mut s, "BlockPackSize");
                }
                if self.first_block.has_unpack_size() {
                    add_opt_spaced(&mut s, "BlockUnpackSize");
                }
                if s.is_empty() { PropValue::Empty } else { PropValue::Str(s) }
            }
            PropId::Method if !self.methods_string.is_empty() => PropValue::Str(self.methods_string.clone()),
            PropId::ErrorFlags => {
                let mut v = 0;
                let sres = self.stat2_decode_sres;
                if !self.is_arc {
                    v |= error_flags::IS_NOT_ARC;
                }
                match sres {
                    Some(XzError::InputEof) => v |= error_flags::UNEXPECTED_END,
                    Some(XzError::Archive) => v |= error_flags::HEADERS_ERROR,
                    Some(XzError::Unsupported) => v |= error_flags::UNSUPPORTED_METHOD,
                    Some(XzError::Data) => v |= error_flags::DATA_ERROR,
                    Some(XzError::Crc) => v |= error_flags::CRC_ERROR,
                    _ => {}
                }
                if self.stat2_defined && self.stat2.data_after_end {
                    v |= error_flags::DATA_AFTER_END;
                }
                if v != 0 { PropValue::U32(v) } else { PropValue::Empty }
            }
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        &PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        &ARC_PROPS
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
        if let Some(s) = self.get_stat() {
            cb.set_total(s.in_size);
        }
        cb.set_completed(0)?;
        let ask = if test { AskMode::Test } else { AskMode::Extract };
        let mut real_out = cb.get_stream(0, ask)?;
        if !test && real_out.is_none() {
            return Ok(());
        }
        cb.prepare(0, ask)?;
        let mut sink = std::io::sink();
        let out: &mut dyn Write = match real_out.as_mut() {
            Some(w) => w.as_mut(),
            None => &mut sink,
        };
        let res = self.decode_all(out, cb)?;
        drop(real_out);
        cb.set_operation_result(0, res, false)
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        self.item_stream_with(index, &sz_core::NoOpenCallback)
    }

    /// GetStream: random access by blocks when the index is known and blocks are small enough;
    /// otherwise (7-Zip: S_FALSE) the whole stream is decoded into memory / a temp file, with
    /// the bytes reported to `cb`.
    fn item_stream_with(&mut self, index: u32, cb: &dyn OpenCallback) -> Result<Option<InStreamRef>> {
        if index != 0 {
            return Err(SzError::InvalidArg("index".into()));
        }
        let Some(stream) = self.stream.clone() else { return Ok(None) };
        let mem = crate::common::sys::ram_size().unwrap_or((std::mem::size_of::<usize>() as u64) << 28);
        if self.stat.unpack_size_defined
            && self.max_blocks_size != 0
            && self.max_blocks_size <= MAX_BLOCK_SIZE_FOR_GET_STREAM
            && self.max_blocks_size <= mem / 4
            && self.blocks.len() >= 2
        {
            let data = vec![0u8; self.max_blocks_size as usize];
            return Ok(Some(Arc::new(XzBlockStream {
                stream,
                blocks: self.blocks.clone(),
                size: self.stat.out_size,
                cache: Mutex::new(BlockCache { start: 0, size: 0, data, xz: XzUnpacker::new() }),
            })));
        }
        let unpack = self.stat.unpack_size_defined.then_some(self.stat.out_size);
        let pack = Some(self.stat.in_size);
        let (r, s) = decode_for_open(cb, unpack, pack, |out, p| self.decode_all(out, p))?;
        if r == OpResult::IsNotArc {
            return Ok(None);
        }
        Ok(Some(s))
    }

    fn set_open_properties(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.set_properties_impl(props)
    }

    fn as_out(&mut self) -> Option<&mut dyn OutArchive> {
        Some(self)
    }
}

impl OutArchive for XzHandler {
    /// GET_FileTimeType_NotDefined_for_GetFileTimeType.
    fn file_time_type(&self) -> u32 {
        0
    }

    fn set_properties(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.set_properties_impl(props)
    }

    /// UpdateItems.
    fn update(&mut self, out: &mut dyn WriteSeek, items: &[UpdateItem], cb: &dyn UpdateCallback) -> Result<()> {
        if items.is_empty() {
            sz_xz::xz_enc::xz_encode_empty(out)?;
            return Ok(());
        }
        if items.len() != 1 {
            return Err(SzError::InvalidArg("xz stores exactly one file".into()));
        }
        let ui = &items[0];
        if ui.new_props && ui.is_dir {
            return Err(SzError::InvalidArg("xz can't store a folder".into()));
        }
        if ui.new_data {
            return self.encode_new(out, ui, cb);
        }
        if ui.index_in_archive != Some(0) {
            return Err(SzError::InvalidArg("index in archive".into()));
        }
        let Some(stream) = self.stream.clone() else { return Err(SzError::Unsupported(String::new())) };
        if let Some(s) = self.get_stat() {
            cb.set_total(s.in_size);
        }
        copy_stream(stream.as_ref(), 0, out, cb)?;
        out.flush()?;
        Ok(())
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(XzHandler::new())
}

const SIGNATURES: &[&[u8]] = &[&XZ_SIG];

/// REGISTER_ARC_IO("xz", "xz txz", "* .tar", 0xC, XZ_SIG, 0, kKeepName, 0, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "xz",
        ext: "xz txz",
        add_ext: "* .tar",
        id: 0xC,
        signatures: SIGNATURES,
        signature_offset: 0,
        flags: arc_flags::KEEP_NAME,
        time_flags: 0,
        create,
        can_update: true,
        is_arc: None,
    }
}

/// COpenCallbackWrap: forwards Xzs_ReadBackward progress to IArchiveOpenCallback::SetCompleted.
struct OpenCallbackWrap<'a> {
    cb: &'a dyn OpenCallback,
    res: std::sync::Mutex<Option<SzError>>,
}

impl sz_core::CoderProgress for OpenCallbackWrap<'_> {
    fn progress(&self, in_size: u64, _out_size: u64) -> Result<()> {
        self.cb.open_set_completed(None, Some(in_size)).inspect_err(|e| {
            *self.res.lock().unwrap() = Some(match e {
                SzError::Aborted => SzError::Aborted,
                e => SzError::Other(e.to_string()),
            });
        })
    }
}
