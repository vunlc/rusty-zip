//! Port of 7z2606-src/CPP/7zip/Archive/7z/7zEncode.{h,cpp}: CEncoder, which builds the
//! encoder bind info from a CCompressionMethodMode (adding 7zAES coders for every pack
//! stream when a password is set), runs the coder graph and fills the folder description.
//!
//! Execution model (replaces CMixerMT): the main encoder runs on the calling thread and pulls
//! its input through the filters in front of it (BCJ, Delta...). Filters behind an encoder
//! (7zAES) are applied in push mode on its output. Other encoders (the CALL / JUMP coders of a
//! BCJ2 folder) run in scoped threads fed through bounded pipes. Extra pack streams are kept
//! in CInOutTempBuffer (1 MiB memory blocks, then a temp file) and appended after the main pack
//! stream. Progress goes through CMtEncMultiProgress when the main coder's output isn't a pack
//! stream (BCJ2), so the reported pack size counts every pack stream.

use super::compression_mode::CompressionMethodMode;
use super::header::{K_AES, K_BCJ2, K_LZMA, K_LZMA2};
use super::item::{Bond, CoderInfo, Folder};
use super::mixer::{BindInfo, MixerBond, PipeWriter, combine_results, pipe};
use crate::common::in_out_temp_buffer::InOutTempBuffer;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{Scope, ScopedJoinHandle};
use sz_core::codec::{CoderProgress, CryptoFilter, FilterReader, FilterWriter};
use sz_core::{CoderPropId, Encoder, Filter, PropValue, Result, SzError};
use sz_crypto::SevenZAesEncoder;
use sz_filters::Bcj2Encoder;

enum EncNode {
    Filter(Box<dyn Filter>),
    Aes(Box<SevenZAesEncoder>),
    Encoder(Box<dyn Encoder>),
    Bcj2(Box<Bcj2Encoder>),
}

impl EncNode {
    fn is_filter(&self) -> bool {
        matches!(self, EncNode::Filter(_) | EncNode::Aes(_))
    }
    fn props(&self) -> Vec<u8> {
        match self {
            EncNode::Filter(f) => f.props(),
            EncNode::Aes(f) => f.props(),
            EncNode::Encoder(e) => e.props(),
            EncNode::Bcj2(_) => Vec::new(),
        }
    }
}

type Slot = Arc<Mutex<Option<EncNode>>>;

/// RustyZip extension, not in 7-Zip. With block multithreading, 7-Zip's automatic LZMA2 block
/// size (4 x dictionary, `Lzma2EncProps_Normalize`) leaves most block threads idle when the folder
/// is smaller than threads x block, which is the usual case for a solid folder of many small
/// files: 163 MB at -mx5 gives two blocks, so one core does nearly all the work. When no block
/// size was given (`-m0=LZMA2:c=`), shrink the block so each block thread gets one, but never
/// below the dictionary size: every block still has a full window and the dictionary written to
/// the header is unchanged. Single-threaded coding has no block threads and stays byte-identical
/// with 7zz; multithreaded output differs from 7zz only in where the blocks split.
fn split_lzma2_blocks_for_threads(props: &mut Vec<(CoderPropId, PropValue)>) -> Result<()> {
    use sz_lzma::encoder::set_lzma2_prop;
    use sz_lzma::lzma2_enc::{LZMA2_ENC_PROPS_BLOCK_SIZE_SOLID, Lzma2EncProps};
    if props.iter().any(|(id, _)| *id == CoderPropId::BlockSize) {
        return Ok(());
    }
    let mut p = Lzma2EncProps::default();
    for (id, v) in props.iter() {
        set_lzma2_prop(*id, v, &mut p)?;
    }
    let size = p.lzma_props.reduce_size;
    p.normalize();
    let block_threads = p.num_block_threads_max.max(1) as u64;
    if block_threads <= 1 || size == u64::MAX || p.block_size == LZMA2_ENC_PROPS_BLOCK_SIZE_SOLID {
        return Ok(());
    }
    const MB: u64 = 1 << 20;
    let floor = (p.lzma_props.dict_size as u64).max(MB);
    let block = size.div_ceil(block_threads).max(floor).next_multiple_of(MB);
    if block < p.block_size && block < size {
        props.push((CoderPropId::BlockSize, PropValue::U64(block)));
    }
    Ok(())
}

fn lock_err() -> SzError {
    SzError::Other("coder lock".into())
}

fn take(slot: &Slot) -> Result<EncNode> {
    slot.lock().map_err(|_| lock_err())?.take().ok_or_else(|| SzError::Other("coder busy".into()))
}

fn put(slot: &Slot, node: EncNode) {
    if let Ok(mut g) = slot.lock() {
        *g = Some(node);
    }
}

/// A filter node lent to a FilterReader / FilterWriter; returns to its slot when dropped.
struct Lent {
    node: Option<EncNode>,
    slot: Slot,
}

impl Drop for Lent {
    fn drop(&mut self) {
        if let Some(n) = self.node.take() {
            put(&self.slot, n);
        }
    }
}

impl Filter for Lent {
    fn filter(&mut self, data: &mut [u8]) -> usize {
        match self.node.as_mut() {
            Some(EncNode::Filter(f)) => f.filter(data),
            Some(EncNode::Aes(f)) => {
                // CAesCoder::Filter: a partial last block asks for a whole (zero padded) block.
                // sz-crypto returns 0 there, which would leave the tail unencrypted.
                let n = f.filter(data);
                if n == 0 && !data.is_empty() && data.len() < 16 { 16 } else { n }
            }
            _ => data.len(),
        }
    }
}

/// Output side of a coder stream.
trait OutW: Write + Send {
    fn finish(&mut self) -> io::Result<()>;
    fn fail(&mut self, _e: &SzError) {}
}

type BoxOut<'a> = Box<dyn OutW + 'a>;

struct MainOut<'a> {
    out: &'a mut (dyn Write + Send),
    count: Arc<AtomicU64>,
}

impl Write for MainOut<'_> {
    fn write(&mut self, d: &[u8]) -> io::Result<usize> {
        let n = self.out.write(d)?;
        self.count.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
    fn write_all(&mut self, d: &[u8]) -> io::Result<()> {
        self.out.write_all(d)?;
        self.count.fetch_add(d.len() as u64, Ordering::Relaxed);
        Ok(())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

impl OutW for MainOut<'_> {
    fn finish(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// CSequentialOutTempBufferImp2: CInOutTempBuffer + CMtEncMultiProgress::AddOutSize.
struct TempOut {
    buf: Arc<Mutex<InOutTempBuffer>>,
    count: Arc<AtomicU64>,
}

impl Write for TempOut {
    fn write(&mut self, d: &[u8]) -> io::Result<usize> {
        self.buf.lock().map_err(|_| io::Error::other("lock"))?.write_data(d)?;
        self.count.fetch_add(d.len() as u64, Ordering::Relaxed);
        Ok(d.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl OutW for TempOut {
    fn finish(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Counts the bytes passing a bond (GetBondStreamSize).
struct Counted<'a> {
    inner: BoxOut<'a>,
    count: Arc<AtomicU64>,
}

impl Write for Counted<'_> {
    fn write(&mut self, d: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(d)?;
        self.count.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl OutW for Counted<'_> {
    fn finish(&mut self) -> io::Result<()> {
        self.inner.finish()
    }
    fn fail(&mut self, e: &SzError) {
        self.inner.fail(e)
    }
}

struct PipeOut(PipeWriter);

impl Write for PipeOut {
    fn write(&mut self, d: &[u8]) -> io::Result<usize> {
        self.0.write(d)
    }
    fn write_all(&mut self, d: &[u8]) -> io::Result<()> {
        self.0.write_all(d)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl OutW for PipeOut {
    fn finish(&mut self) -> io::Result<()> {
        self.0.finish()
    }
    fn fail(&mut self, e: &SzError) {
        self.0.fail(e)
    }
}

/// Push-mode filter (CFilterCoder as output stream).
struct FilterOut<'a> {
    fw: Option<FilterWriter<BoxOut<'a>, Lent>>,
}

impl Write for FilterOut<'_> {
    fn write(&mut self, d: &[u8]) -> io::Result<usize> {
        match self.fw.as_mut() {
            Some(w) => w.write(d),
            None => Err(io::Error::other("filter finished")),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl OutW for FilterOut<'_> {
    fn finish(&mut self) -> io::Result<()> {
        match self.fw.take() {
            Some(w) => {
                let mut inner = w.finish()?;
                inner.finish()
            }
            None => Ok(()),
        }
    }
    fn fail(&mut self, e: &SzError) {
        if let Some(w) = self.fw.as_mut() {
            w.get_mut().fail(e);
        }
    }
}

fn finish_all(outs: &mut [BoxOut<'_>]) -> Result<()> {
    for o in outs.iter_mut() {
        o.finish()?;
    }
    Ok(())
}

fn fail_all(outs: &mut [BoxOut<'_>], e: &SzError) {
    for o in outs.iter_mut() {
        o.fail(e);
    }
}

fn run_encoder(
    node: &mut EncNode,
    input: &mut dyn Read,
    outs: &mut [BoxOut<'_>],
    in_size: Option<u64>,
    sub_sizes: &Option<Vec<u64>>,
    progress: Option<&dyn CoderProgress>,
) -> Result<()> {
    match node {
        EncNode::Encoder(e) => e.encode(input, &mut outs[0], in_size, progress),
        EncNode::Bcj2(b) => {
            let [o0, o1, o2, o3] = outs else { return Err(SzError::Other("BCJ2 streams".into())) };
            b.set_sub_stream_sizes(sub_sizes.clone());
            b.encode(input, o0, o1, o2, o3, in_size, progress)
        }
        _ => Err(SzError::Other("not an encoder".into())),
    }
}

/// Per-call graph context.
struct Ctx {
    bind: BindInfo,
    slots: Vec<Slot>,
    bond_counts: Vec<Arc<AtomicU64>>,
    temps: Vec<Arc<Mutex<InOutTempBuffer>>>,
    /// Bytes written to the temp buffers (CMtEncMultiProgress::OutSize part).
    temp_count: Arc<AtomicU64>,
    sub_sizes: Option<Vec<u64>>,
}

type Handles<'s> = Vec<ScopedJoinHandle<'s, Result<()>>>;

impl Ctx {
    fn is_filter(&self, c: usize) -> Result<bool> {
        let g = self.slots[c].lock().map_err(|_| lock_err())?;
        Ok(g.as_ref().map(|n| n.is_filter()).unwrap_or(false))
    }

    /// CMixerMT::SelectMainCoder(false): skips the filters in front of the first encoder.
    fn select_main_coder(&self, mut ci: usize) -> Result<usize> {
        loop {
            if self.bind.coders[ci] != 1 || !self.is_filter(ci)? {
                return Ok(ci);
            }
            let st = self.bind.coder_to_stream[ci];
            if self.bind.find_stream_in_pack_streams(st).is_some() {
                return Ok(ci);
            }
            let b = self.bind.find_bond_for_pack_stream(st).ok_or_else(|| SzError::Other("7z bind info".into()))?;
            ci = self.bind.bonds[b].unpack_index as usize;
        }
    }

    /// CMixer::Is_PackSize_Correct_for_Coder.
    fn is_pack_size_correct_for_coder(&self, c: usize) -> Result<bool> {
        let start = self.bind.coder_to_stream[c];
        for i in 0..self.bind.coders[c] {
            if !self.is_pack_size_correct_for_stream(start + i)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// CMixer::Is_PackSize_Correct_for_Stream.
    fn is_pack_size_correct_for_stream(&self, st: u32) -> Result<bool> {
        if self.bind.find_stream_in_pack_streams(st).is_some() {
            return Ok(true);
        }
        let b = self.bind.find_bond_for_pack_stream(st).ok_or_else(|| SzError::Other("7z bind info".into()))?;
        let next = self.bind.bonds[b].unpack_index as usize;
        if !self.is_filter(next)? {
            return Ok(false);
        }
        self.is_pack_size_correct_for_coder(next)
    }

    /// Writer for coder out-stream `stream`.
    fn out_stream<'s, 'a: 's>(
        &'s self,
        s: &'s Scope<'s, '_>,
        stream: u32,
        main: &mut Option<BoxOut<'a>>,
        handles: &mut Handles<'s>,
    ) -> Result<BoxOut<'a>>
    where
        's: 'a,
    {
        if let Some(b) = self.bind.find_bond_for_pack_stream(stream) {
            let inner = self.coder_input(s, self.bind.bonds[b].unpack_index as usize, main, handles)?;
            return Ok(Box::new(Counted { inner, count: self.bond_counts[b].clone() }));
        }
        let k = self.bind.find_stream_in_pack_streams(stream).ok_or_else(|| SzError::Other("7z bind info".into()))?;
        if k == 0 {
            return main.take().ok_or_else(|| SzError::Other("7z main stream".into()));
        }
        Ok(Box::new(TempOut { buf: self.temps[k].clone(), count: self.temp_count.clone() }))
    }

    /// Writer for the input of coder `c` (not the main coder path).
    fn coder_input<'s, 'a: 's>(
        &'s self,
        s: &'s Scope<'s, '_>,
        c: usize,
        main: &mut Option<BoxOut<'a>>,
        handles: &mut Handles<'s>,
    ) -> Result<BoxOut<'a>>
    where
        's: 'a,
    {
        let node = take(&self.slots[c])?;
        let first = self.bind.coder_to_stream[c];
        if node.is_filter() {
            let inner = match self.out_stream(s, first, main, handles) {
                Ok(w) => w,
                Err(e) => {
                    put(&self.slots[c], node);
                    return Err(e);
                }
            };
            let lent = Lent { node: Some(node), slot: self.slots[c].clone() };
            return Ok(Box::new(FilterOut { fw: Some(FilterWriter::new(inner, lent)) }));
        }
        let mut outs: Vec<BoxOut<'a>> = Vec::new();
        for j in 0..self.bind.coders[c] {
            match self.out_stream(s, first + j, main, handles) {
                Ok(w) => outs.push(w),
                Err(e) => {
                    put(&self.slots[c], node);
                    return Err(e);
                }
            }
        }
        let (w, r) = pipe();
        let slot = self.slots[c].clone();
        let sub_sizes = &self.sub_sizes;
        handles.push(s.spawn(move || {
            let mut node = node;
            let mut r = r;
            let mut outs = outs;
            let res = run_encoder(&mut node, &mut r, &mut outs, None, sub_sizes, None);
            let res = match res {
                Ok(()) => finish_all(&mut outs),
                Err(e) => {
                    fail_all(&mut outs, &e);
                    Err(e)
                }
            };
            drop(r);
            drop(outs);
            put(&slot, node);
            res
        }));
        Ok(Box::new(PipeOut(w)))
    }
}

/// CEncoder.
pub struct FolderEncoder {
    options: CompressionMethodMode,
    bind: BindInfo,
    src_in_to_dest_out: Vec<u32>,
    dest_out_to_src_in: Vec<u32>,
    src_out_to_dest_in: Vec<u32>,
    decompression_methods: Vec<u64>,
    constructed: bool,
    slots: Vec<Slot>,
    /// Coder properties set at creation (CreateMixerCoder), reused for every folder.
    coder_props: Vec<Vec<(CoderPropId, PropValue)>>,
    bond_sizes: Vec<u64>,
    /// Sizes of the files in the next folder (ICompressGetSubStreamSize for BCJ2).
    pub sub_stream_sizes: Option<Vec<u64>>,
}

impl FolderEncoder {
    pub fn new(options: &CompressionMethodMode) -> Result<Self> {
        if options.is_empty() {
            return Err(SzError::Other("7z encoder: no methods".into()));
        }
        Ok(FolderEncoder {
            options: options.clone(),
            bind: BindInfo::default(),
            src_in_to_dest_out: Vec::new(),
            dest_out_to_src_in: Vec::new(),
            src_out_to_dest_in: Vec::new(),
            decompression_methods: Vec::new(),
            constructed: false,
            slots: Vec::new(),
            coder_props: Vec::new(),
            bond_sizes: Vec::new(),
            sub_stream_sizes: None,
        })
    }

    /// InitBindConv.
    fn init_bind_conv(&mut self) {
        let mut num_in = self.bind.coders.len();
        self.src_in_to_dest_out = vec![0; num_in];
        self.dest_out_to_src_in = vec![0; num_in];
        let mut num_out = self.bind.num_bonds_and_pack_streams();
        self.src_out_to_dest_in = vec![0; num_out];
        let mut dest_in = 0u32;
        let mut dest_out = 0u32;
        let mut i = self.bind.coders.len();
        while i != 0 {
            i -= 1;
            let ns = self.bind.coders[i] as usize;
            num_in -= 1;
            num_out -= ns;
            self.src_in_to_dest_out[num_in] = dest_out;
            self.dest_out_to_src_in[dest_out as usize] = num_in as u32;
            dest_out += 1;
            for j in 0..ns {
                self.src_out_to_dest_in[num_out + j] = dest_in;
                dest_in += 1;
            }
        }
    }

    /// SetFolder.
    fn set_folder(&self, folder: &mut Folder) {
        let nb = self.bind.bonds.len();
        folder.bonds = (0..nb)
            .map(|i| {
                let mb = self.bind.bonds[nb - 1 - i];
                Bond {
                    pack_index: self.src_out_to_dest_in[mb.pack_index as usize],
                    unpack_index: self.src_in_to_dest_out[mb.unpack_index as usize],
                }
            })
            .collect();
        let nc = self.bind.coders.len();
        folder.coders = (0..nc)
            .map(|i| CoderInfo { method_id: self.decompression_methods[i], props: Vec::new(), num_streams: self.bind.coders[nc - 1 - i] })
            .collect();
        folder.pack_streams = self.bind.pack_streams.iter().map(|&p| self.src_out_to_dest_in[p as usize]).collect();
    }

    /// EncoderConstr.
    fn constr(&mut self) -> Result<()> {
        if self.constructed {
            return Ok(());
        }
        let inv = || SzError::InvalidArg("7z bonds".into());
        let opts = &mut self.options;
        let bind = &mut self.bind;
        if opts.methods.is_empty() {
            if !opts.password_is_defined || !opts.bonds.is_empty() {
                return Err(inv());
            }
            opts.methods.push(super::compression_mode::MethodFull::new(K_AES, 1));
            bind.coders.push(1);
            bind.pack_streams.push(0);
            bind.unpack_coder = 0;
        } else {
            let mut num_out = 0u32;
            let n = opts.methods.len();
            for i in 0..n {
                let ns = opts.methods[i].num_streams;
                if opts.bonds.is_empty() {
                    if i != n - 1 {
                        bind.bonds.push(MixerBond { pack_index: num_out, unpack_index: (i + 1) as u32 });
                    } else if ns != 0 {
                        bind.pack_streams.insert(0, num_out);
                    }
                    for j in 1..ns {
                        bind.pack_streams.push(num_out + j);
                    }
                }
                num_out += ns;
                bind.coders.push(ns);
            }
            if !opts.bonds.is_empty() {
                for b in &opts.bonds {
                    if b.in_coder as usize >= bind.coders.len()
                        || b.out_coder as usize >= bind.coders.len()
                        || b.out_stream >= bind.coders[b.out_coder as usize]
                    {
                        return Err(inv());
                    }
                    let pack_index = bind.stream_for_coder(b.out_coder as usize) + b.out_stream;
                    bind.bonds.push(MixerBond { pack_index, unpack_index: b.in_coder });
                }
                for i in 0..num_out {
                    if bind.find_bond_for_pack_stream(i).is_none() {
                        bind.pack_streams.push(i);
                    }
                }
            }
            if !bind.set_unpack_coder() || !bind.calc_maps_and_check() {
                return Err(inv());
            }
            if bind.pack_streams.len() != 1 {
                // move the pack stream of the main coder path to the front
                let mut ci = bind.unpack_coder;
                loop {
                    if bind.coders[ci] == 0 {
                        break;
                    }
                    let out_index = bind.coder_to_stream[ci];
                    if let Some(b) = bind.find_bond_for_pack_stream(out_index) {
                        ci = bind.bonds[b].unpack_index as usize;
                        continue;
                    }
                    if let Some(si) = bind.find_stream_in_pack_streams(out_index) {
                        let v = bind.pack_streams.remove(si);
                        bind.pack_streams.insert(0, v);
                    }
                    break;
                }
            }
            if opts.password_is_defined {
                let num_crypto = bind.pack_streams.len();
                let num_in = bind.coders.len();
                for i in 0..num_crypto {
                    bind.bonds.push(MixerBond { unpack_index: (num_in + i) as u32, pack_index: bind.pack_streams[i] });
                }
                bind.pack_streams.clear();
                for _ in 0..num_crypto {
                    opts.methods.push(super::compression_mode::MethodFull::new(K_AES, 1));
                    bind.coders.push(1);
                    bind.pack_streams.push(num_out);
                    num_out += 1;
                }
            }
        }
        self.decompression_methods = opts.methods.iter().rev().map(|m| m.id).collect();
        if bind.coders.len() > 16 || bind.num_bonds_and_pack_streams() > 16 {
            return Err(inv());
        }
        if !bind.calc_maps_and_check() {
            return Err(inv());
        }
        self.init_bind_conv();
        self.constructed = true;
        Ok(())
    }

    /// CreateMixerCoder.
    fn create_coders(&mut self, in_size_for_reduce: Option<u64>) -> Result<()> {
        self.slots.clear();
        self.coder_props.clear();
        let password = sz_core::util::string_to_utf16le(&self.options.password);
        for m in &self.options.methods {
            let mut props = m.props.coder_props(in_size_for_reduce);
            if m.set_num_threads && !props.iter().any(|(id, _)| *id == CoderPropId::NumThreads) {
                props.push((CoderPropId::NumThreads, PropValue::U32(m.num_threads)));
            }
            if m.id == K_LZMA2 {
                split_lzma2_blocks_for_threads(&mut props)?;
            }
            let node = if m.id == K_AES {
                let mut a = Box::new(SevenZAesEncoder::new());
                a.set_props(&props)?;
                a.set_password(&password);
                EncNode::Aes(a)
            } else if m.id == K_BCJ2 {
                if m.num_streams != 4 {
                    return Err(SzError::Other("BCJ2 streams".into()));
                }
                let mut b = Box::new(Bcj2Encoder::new());
                let p: Vec<_> = props.iter().filter(|(id, _)| *id != CoderPropId::NumThreads).cloned().collect();
                b.set_props(&p)?;
                EncNode::Bcj2(b)
            } else {
                match sz_codecs::create_coder(m.id, true) {
                    Some(sz_codecs::CreatedCoder::Encoder(mut e)) => {
                        if m.num_streams != 1 {
                            return Err(SzError::Other("7z num streams".into()));
                        }
                        e.set_props(&props)?;
                        EncNode::Encoder(e)
                    }
                    Some(sz_codecs::CreatedCoder::Filter(mut f)) => {
                        if m.num_streams != 1 {
                            return Err(SzError::Other("7z num streams".into()));
                        }
                        f.set_props(&props)?;
                        EncNode::Filter(f)
                    }
                    _ => return Err(sz_codecs::unsupported(m.id)),
                }
            };
            self.coder_props.push(props);
            self.slots.push(Arc::new(Mutex::new(Some(node))));
        }
        Ok(())
    }

    /// Encode1. `input` is the folder data; the main pack stream goes to `out` and the other
    /// pack streams are appended after it. Fills `folder` (coders, bonds, props).
    #[allow(clippy::too_many_arguments)]
    pub fn encode1(
        &mut self,
        input: &mut (dyn Read + Send),
        in_size_for_reduce: Option<u64>,
        expected_data_size: u64,
        folder: &mut Folder,
        out: &mut (dyn Write + Send),
        pack_sizes: &mut Vec<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        self.constr()?;
        if self.slots.is_empty() || self.slots.iter().any(|s| s.lock().map(|g| g.is_none()).unwrap_or(true)) {
            self.create_coders(in_size_for_reduce)?;
        }
        self.set_folder(folder);
        let n = self.bind.coders.len();
        // ResetInitVector / SetCoderPropertiesOpt(kExpectedDataSize) / filter init.
        for i in 0..n {
            let mut g = self.slots[i].lock().map_err(|_| lock_err())?;
            let node = g.as_mut().ok_or_else(|| SzError::Other("coder busy".into()))?;
            let id = self.options.methods[i].id;
            match node {
                EncNode::Aes(a) => {
                    a.reset_init_vector();
                    a.init()?;
                }
                EncNode::Filter(f) => f.init()?,
                EncNode::Encoder(e) => {
                    if id == K_LZMA || id == K_LZMA2 {
                        let mut p = self.coder_props[i].clone();
                        p.push((CoderPropId::ExpectedDataSize, PropValue::U64(expected_data_size)));
                        e.set_props(&p)?;
                    }
                }
                EncNode::Bcj2(_) => {}
            }
        }

        let num_pack = self.bind.pack_streams.len();
        let ctx = Ctx {
            bind: self.bind.clone(),
            slots: self.slots.clone(),
            bond_counts: (0..self.bind.bonds.len()).map(|_| Arc::new(AtomicU64::new(0))).collect(),
            temps: (0..num_pack).map(|_| Arc::new(Mutex::new(InOutTempBuffer::new()))).collect(),
            temp_count: Arc::new(AtomicU64::new(0)),
            sub_sizes: self.sub_stream_sizes.take(),
        };
        let main_count = Arc::new(AtomicU64::new(0));
        let main_coder = self.bind.unpack_coder;
        // SelectMainCoder(false) + Is_PackSize_Correct_for_Coder: useMtProgress.
        let mt_progress = match progress {
            Some(p) if !ctx.is_pack_size_correct_for_coder(ctx.select_main_coder(main_coder)?)? => {
                Some(MtEncMultiProgress { inner: p, main: main_count.clone(), temp: ctx.temp_count.clone() })
            }
            _ => None,
        };
        let progress: Option<&dyn CoderProgress> = match &mt_progress {
            Some(m) => Some(m),
            None => progress,
        };
        let res = {
            let out_ref: &mut (dyn Write + Send) = &mut *out;
            let main_count2 = main_count.clone();
            std::thread::scope(|s| {
                let mut handles: Handles<'_> = Vec::new();
                let mut main: Option<BoxOut<'_>> =
                    if num_pack != 0 { Some(Box::new(MainOut { out: out_ref, count: main_count2 })) } else { None };
                let r = run_main(&ctx, s, main_coder, input, &mut main, &mut handles, progress);
                drop(main);
                let mut results = vec![r];
                for h in handles {
                    results.push(h.join().unwrap_or_else(|_| Err(SzError::Other("coder thread panicked".into()))));
                }
                combine_results(results)
            })
        };
        if self.slots.iter().any(|s| s.lock().map(|g| g.is_none()).unwrap_or(true)) {
            self.slots.clear();
        }
        res?;
        if num_pack != 0 {
            pack_sizes.push(main_count.load(Ordering::Relaxed));
        }
        for t in ctx.temps.iter().take(num_pack).skip(1) {
            let mut iotb = t.lock().map_err(|_| lock_err())?;
            iotb.write_to_stream(out)?;
            pack_sizes.push(iotb.data_size());
        }
        self.bond_sizes = ctx.bond_counts.iter().map(|c| c.load(Ordering::Relaxed)).collect();
        // FillProps_from_Coder (after Code()).
        for i in 0..n {
            let g = self.slots.get(i).and_then(|s| s.lock().ok());
            if let Some(g) = g
                && let Some(node) = g.as_ref()
            {
                folder.coders[n - 1 - i].props = node.props();
            }
        }
        Ok(())
    }

    /// Encode_Post: unpack sizes of all coders of the folder (in folder order).
    pub fn encode_post(&self, unpack_size: u64, coder_unpack_sizes: &mut Vec<u64>) {
        for i in 0..self.bind.coders.len() {
            let src = self.dest_out_to_src_in[i];
            let size = match self.bind.find_bond_for_unpack_stream(src) {
                Some(b) => self.bond_sizes[b],
                None => unpack_size,
            };
            coder_unpack_sizes.push(size);
        }
    }
}

/// CMtEncMultiProgress: forwards the coder's in size with the bytes written to all pack streams
/// so far (main stream + temp buffers) as out size.
struct MtEncMultiProgress<'a> {
    inner: &'a dyn CoderProgress,
    main: Arc<AtomicU64>,
    temp: Arc<AtomicU64>,
}

impl CoderProgress for MtEncMultiProgress<'_> {
    fn progress(&self, in_size: u64, _out_size: u64) -> Result<()> {
        let out = self.main.load(Ordering::Relaxed) + self.temp.load(Ordering::Relaxed);
        self.inner.progress(in_size, out)
    }
}

/// Counts the bytes passing through a pull-mode bond.
struct CountReader<R: Read> {
    inner: R,
    count: Arc<AtomicU64>,
}

impl<R: Read> Read for CountReader<R> {
    fn read(&mut self, d: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(d)?;
        self.count.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

/// Runs the main path on the calling thread: input -> filters (pull) -> main encoder.
fn run_main<'s, 'a: 's>(
    ctx: &'s Ctx,
    s: &'s Scope<'s, '_>,
    main_coder: usize,
    input: &mut (dyn Read + Send),
    main: &mut Option<BoxOut<'a>>,
    handles: &mut Handles<'s>,
    progress: Option<&dyn CoderProgress>,
) -> Result<()>
where
    's: 'a,
{
    let is_filter = |c: usize| -> Result<bool> {
        let g = ctx.slots[c].lock().map_err(|_| lock_err())?;
        Ok(g.as_ref().map(|n| n.is_filter()).unwrap_or(false))
    };
    // Find the chain of filters in front of the first encoder.
    let mut chain = Vec::new();
    let mut chain_bonds = Vec::new();
    let mut cur = main_coder;
    let mut ends_at_pack = false;
    while is_filter(cur)? {
        chain.push(cur);
        let st = ctx.bind.coder_to_stream[cur];
        match ctx.bind.find_bond_for_pack_stream(st) {
            Some(b) => {
                chain_bonds.push(b);
                cur = ctx.bind.bonds[b].unpack_index as usize;
            }
            None => {
                ends_at_pack = true;
                break;
            }
        }
    }
    if ends_at_pack {
        // filters only (7zAES for headers): push everything through the filter writers.
        let mut w = ctx.coder_input(s, main_coder, main, handles)?;
        let mut buf = vec![0u8; 1 << 16];
        let mut total = 0u64;
        loop {
            let n = match input.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            w.write_all(&buf[..n])?;
            total += n as u64;
            if let Some(p) = progress {
                p.progress(total, 0)?;
            }
        }
        w.finish()?;
        return Ok(());
    }
    let enc = cur;
    let mut node = take(&ctx.slots[enc])?;
    let first = ctx.bind.coder_to_stream[enc];
    let mut outs: Vec<BoxOut<'a>> = Vec::new();
    let mut res: Result<()> = Ok(());
    for j in 0..ctx.bind.coders[enc] {
        match ctx.out_stream(s, first + j, main, handles) {
            Ok(w) => outs.push(w),
            Err(e) => {
                res = Err(e);
                break;
            }
        }
    }
    if res.is_ok() {
        // input -> F(main) -> ... -> F(last) -> encoder
        let mut reader: Box<dyn Read + Send + '_> = Box::new(input);
        let mut lents = Vec::new();
        for &c in &chain {
            match take(&ctx.slots[c]) {
                Ok(n) => lents.push(Lent { node: Some(n), slot: ctx.slots[c].clone() }),
                Err(e) => {
                    res = Err(e);
                    break;
                }
            }
        }
        if res.is_ok() {
            for (lent, &b) in lents.into_iter().zip(chain_bonds.iter()) {
                // the bond sizes are the coder unpack sizes written to the folder
                reader = Box::new(CountReader { inner: FilterReader::new(reader, lent), count: ctx.bond_counts[b].clone() });
            }
            res = run_encoder(&mut node, &mut reader, &mut outs, None, &ctx.sub_sizes, progress);
        }
        drop(reader);
    }
    match &res {
        Ok(()) => res = finish_all(&mut outs),
        Err(e) => fail_all(&mut outs, e),
    }
    drop(outs);
    put(&ctx.slots[enc], node);
    res
}
