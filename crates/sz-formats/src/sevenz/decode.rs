//! Port of 7z2606-src/CPP/7zip/Archive/7z/7zDecode.{h,cpp}: CDecoder, which builds the coder
//! graph of a folder (Convert_FolderInfo_to_BindInfo + CMixerST / CMixerMT) and decodes it.
//!
//! Execution model (replaces CMixerMT's one-thread-per-coder):
//! * the main (unpack) coder runs on the calling thread;
//! * if the main coder is a filter (BCJ, ARM64, Delta...), the chain of filters below it is
//!   applied in push mode on the output of the first real decoder, which also runs on the
//!   calling thread (no extra threads for the usual "BCJ + LZMA2" folders);
//! * filters fed by other streams are applied in pull mode (FilterReader, like CFilterCoder);
//! * every other decoder (e.g. the CALL / JUMP LZMA coders of a BCJ2 folder) runs in a scoped
//!   thread and is connected through a bounded pipe (CStreamBinder).
//!
//! Coder objects are kept between folders with the same bind info (`_bindInfoPrev`), so the
//! dictionaries / key caches of the decoders are reused.

use super::header::{K_BCJ2, K_BZIP2, K_LZMA2};
use super::input::CryptoVars;
use super::item::{Folder, Folders};
use super::mixer::{BindInfo, MixerBond, combine_results, pipe};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::sync::{Arc, Mutex};
use std::thread::{Scope, ScopedJoinHandle};
use sz_core::codec::{CoderProgress, CryptoFilter, FilterReader};
use sz_core::stream::{InStreamReader, InStreamRef};
use sz_core::{Decoder, Filter, Result, SzError};
use sz_filters::Bcj2Decoder;

/// Decoding parameters (the extra arguments of CDecoder::Decode).
#[derive(Clone, Copy)]
pub struct DecodeParams<'a> {
    /// ICryptoGetTextPassword. `None` = no password provider (E_NOTIMPL for encrypted folders).
    pub get_password: Option<&'a (dyn Fn() -> Result<String> + Sync)>,
    pub mt_mode: bool,
    pub num_threads: u32,
    /// Memory limit for decoders that support ICompressSetMemLimit.
    pub mem_usage: u64,
}

impl Default for DecodeParams<'_> {
    fn default() -> Self {
        DecodeParams { get_password: None, mt_mode: false, num_threads: 1, mem_usage: u64::MAX }
    }
}

enum Node {
    Filter(Box<dyn Filter>),
    Crypto(Box<dyn CryptoFilter>),
    Decoder(Box<dyn Decoder>),
    Bcj2(Box<Bcj2Decoder>),
}

impl Node {
    fn is_filter(&self) -> bool {
        matches!(self, Node::Filter(_) | Node::Crypto(_))
    }
}

type Slot = Arc<Mutex<Option<Node>>>;

fn take(slot: &Slot) -> Result<Node> {
    slot.lock().map_err(|_| SzError::Other("coder lock".into()))?.take().ok_or_else(|| SzError::Other("coder busy".into()))
}

fn put(slot: &Slot, node: Node) {
    if let Ok(mut g) = slot.lock() {
        *g = Some(node);
    }
}

/// A filter node lent to a FilterReader / push writer; goes back into its slot when dropped.
struct LentFilter {
    node: Option<Node>,
    slot: Slot,
}

impl LentFilter {
    fn f(&mut self) -> &mut dyn Filter {
        match self.node.as_mut() {
            Some(Node::Filter(f)) => f.as_mut(),
            Some(Node::Crypto(f)) => f.as_mut(),
            _ => unreachable!("not a filter node"),
        }
    }
}

impl Drop for LentFilter {
    fn drop(&mut self) {
        if let Some(n) = self.node.take() {
            put(&self.slot, n);
        }
    }
}

impl Filter for LentFilter {
    fn filter(&mut self, data: &mut [u8]) -> usize {
        self.f().filter(data)
    }
    fn buffer_size(&self) -> usize {
        match self.node.as_ref() {
            Some(Node::Filter(f)) => f.buffer_size(),
            Some(Node::Crypto(f)) => f.buffer_size(),
            _ => 1 << 17,
        }
    }
}

type BoxRead = Box<dyn BufRead + Send>;

const PACK_BUF: usize = 1 << 18;

/// Per-call graph context.
struct Ctx {
    stream: InStreamRef,
    bind: BindInfo,
    /// (absolute position, size) of the folder's pack streams.
    packs: Vec<(u64, u64)>,
    /// Unpack size of every coder.
    unpack_sizes: Vec<u64>,
    slots: Vec<Slot>,
}

/// Outcome of a coder run on a helper thread.
struct ThreadOut {
    result: Result<()>,
    data_after_end: bool,
}

/// Input of a coder: either a pack stream (index into `packs`) or another coder's output.
enum Src {
    Pack(usize),
    Coder(usize),
}

impl Ctx {
    fn src(&self, in_stream: u32) -> Result<Src> {
        if let Some(b) = self.bind.find_bond_for_pack_stream(in_stream) {
            return Ok(Src::Coder(self.bind.bonds[b].unpack_index as usize));
        }
        match self.bind.find_stream_in_pack_streams(in_stream) {
            Some(k) => Ok(Src::Pack(k)),
            None => Err(SzError::Unsupported("7z bind info".into())),
        }
    }

    fn pack_reader(&self, k: usize) -> BoxRead {
        let (pos, size) = self.packs[k];
        let cap = (size.min(PACK_BUF as u64) as usize).max(16);
        Box::new(BufReader::with_capacity(cap, InStreamReader::at(self.stream.clone(), pos).take(size)))
    }

    /// Reader for input stream `in_stream`; `Some(pack size)` when it is a pack stream.
    fn input<'s>(
        &self,
        s: &'s Scope<'s, '_>,
        in_stream: u32,
        handles: &mut Vec<ScopedJoinHandle<'s, ThreadOut>>,
    ) -> Result<(BoxRead, Option<u64>)> {
        match self.src(in_stream)? {
            Src::Pack(k) => Ok((self.pack_reader(k), Some(self.packs[k].1))),
            Src::Coder(c) => Ok((self.output(s, c, handles)?, None)),
        }
    }

    /// Reader of the output of coder `c` (not the main coder).
    fn output<'s>(&self, s: &'s Scope<'s, '_>, c: usize, handles: &mut Vec<ScopedJoinHandle<'s, ThreadOut>>) -> Result<BoxRead> {
        let node = take(&self.slots[c])?;
        let size = self.unpack_sizes[c];
        let first = self.bind.coder_to_stream[c];
        if node.is_filter() {
            let (inp, _) = match self.input(s, first, handles) {
                Ok(v) => v,
                Err(e) => {
                    put(&self.slots[c], node);
                    return Err(e);
                }
            };
            let lent = LentFilter { node: Some(node), slot: self.slots[c].clone() };
            let fr = FilterReader::new(inp, lent).take(size);
            return Ok(Box::new(BufReader::with_capacity(1 << 16, fr)));
        }
        let n_in = self.bind.coders[c];
        let mut inputs = Vec::with_capacity(n_in as usize);
        for i in 0..n_in {
            match self.input(s, first + i, handles) {
                Ok(v) => inputs.push(v),
                Err(e) => {
                    put(&self.slots[c], node);
                    return Err(e);
                }
            }
        }
        let (mut w, r) = pipe();
        let slot = self.slots[c].clone();
        handles.push(s.spawn(move || {
            let mut node = node;
            let mut inputs = inputs;
            let res = run_coder(&mut node, &mut inputs, &mut w, size, None);
            let out = match res {
                Ok(dae) => match w.finish() {
                    Ok(()) => ThreadOut { result: Ok(()), data_after_end: dae },
                    Err(e) => ThreadOut { result: Err(e.into()), data_after_end: false },
                },
                Err(e) => {
                    w.fail(&e);
                    ThreadOut { result: Err(e), data_after_end: false }
                }
            };
            drop(inputs);
            put(&slot, node);
            out
        }));
        Ok(Box::new(BufReader::with_capacity(1 << 16, r)))
    }
}

/// Runs a decoder / BCJ2 node. Returns whether input remained in a pack stream (dataAfterEnd).
fn run_coder(
    node: &mut Node,
    inputs: &mut [(BoxRead, Option<u64>)],
    out: &mut dyn Write,
    size: u64,
    progress: Option<&dyn CoderProgress>,
) -> Result<bool> {
    match node {
        Node::Decoder(d) => {
            let (r, pack) = &mut inputs[0];
            d.decode(r.as_mut(), out, Some(size), progress)?;
            Ok(matches!((pack, d.in_processed()), (Some(p), Some(n)) if n < *p))
        }
        Node::Bcj2(d) => {
            let [a, b, c, e] = inputs else { return Err(SzError::Unsupported("BCJ2 streams".into())) };
            d.decode(a.0.as_mut(), b.0.as_mut(), c.0.as_mut(), e.0.as_mut(), out, Some(size), progress)?;
            let mut dae = false;
            for (i, inp) in [&a.1, &b.1, &c.1, &e.1].into_iter().enumerate() {
                if let Some(p) = inp
                    && d.in_processed(i) < *p
                {
                    dae = true;
                }
            }
            Ok(dae)
        }
        _ => unreachable!(),
    }
}

/// Write side of a filter in push mode (CFilterCoder as an output stream), limited to the
/// coder's unpack size.
struct PushFilter<'a> {
    filter: LentFilter,
    inner: Box<dyn FinishWrite + 'a>,
    buf: Vec<u8>,
    cap: usize,
    remaining: u64,
}

trait FinishWrite: Write {
    fn finish(&mut self) -> io::Result<()>;
}

/// Terminal writer: limits the output to the main unpack size and counts it.
struct OutLimit<'a> {
    out: &'a mut dyn Write,
    remaining: u64,
}

impl Write for OutLimit<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = (data.len() as u64).min(self.remaining) as usize;
        if n > 0 {
            self.out.write_all(&data[..n])?;
            self.remaining -= n as u64;
        }
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

impl FinishWrite for OutLimit<'_> {
    fn finish(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

impl PushFilter<'_> {
    fn emit(&mut self, n: usize) -> io::Result<()> {
        let m = (n as u64).min(self.remaining) as usize;
        if m > 0 {
            self.inner.write_all(&self.buf[..m])?;
            self.remaining -= m as u64;
        }
        self.buf.drain(..n);
        Ok(())
    }
}

impl Write for PushFilter<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let room = self.cap - self.buf.len();
        let n = data.len().min(room);
        self.buf.extend_from_slice(&data[..n]);
        if self.buf.len() >= self.cap {
            let done = self.filter.filter(&mut self.buf);
            let done = if done == 0 || done > self.buf.len() { self.buf.len() } else { done };
            self.emit(done)?;
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl FinishWrite for PushFilter<'_> {
    fn finish(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            self.filter.filter(&mut self.buf);
            let n = self.buf.len();
            self.emit(n)?;
        }
        self.inner.finish()
    }
}

/// Write adapter that reports the written size as progress (for pull-only filter folders).
fn copy_out(r: &mut dyn Read, out: &mut dyn Write, progress: Option<&dyn CoderProgress>) -> Result<()> {
    let mut buf = vec![0u8; 1 << 16];
    let mut total = 0u64;
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        out.write_all(&buf[..n])?;
        total += n as u64;
        if let Some(p) = progress {
            p.progress(0, total)?;
        }
    }
}

/// CDecoder.
#[derive(Default)]
pub struct FolderDecoder {
    prev: Option<(Vec<u64>, BindInfo, bool, u32, u64)>,
    slots: Vec<Slot>,
}

/// Convert_FolderInfo_to_BindInfo.
fn bind_info(f: &Folder) -> BindInfo {
    BindInfo {
        coders: f.coders.iter().map(|c| c.num_streams).collect(),
        bonds: f.bonds.iter().map(|b| MixerBond { pack_index: b.pack_index, unpack_index: b.unpack_index }).collect(),
        pack_streams: f.pack_streams.clone(),
        unpack_coder: f.unpack_coder,
        coder_to_stream: Vec::new(),
        stream_to_coder: Vec::new(),
    }
}

fn not_impl(e: SzError) -> SzError {
    match e {
        SzError::InvalidArg(s) => SzError::Unsupported(s),
        e => e,
    }
}

impl FolderDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    fn create_nodes(&mut self, f: &Folder, params: &DecodeParams) -> Result<()> {
        self.slots.clear();
        let mut mt_used = false;
        for c in &f.coders {
            let id = c.method_id;
            if (id >> 8) == 0x403 {
                return Err(SzError::Unsupported("RAR codec in 7z".into()));
            }
            let node = if id == K_BCJ2 {
                if c.num_streams != 4 {
                    return Err(sz_codecs::unsupported(id));
                }
                Node::Bcj2(Box::new(Bcj2Decoder::new()))
            } else {
                if c.num_streams != 1 {
                    return Err(sz_codecs::unsupported(id));
                }
                if sz_codecs::is_crypto(id) {
                    Node::Crypto(sz_codecs::create_crypto_filter(id, false).ok_or_else(|| sz_codecs::unsupported(id))?)
                } else if !mt_used && (id == K_LZMA2 || id == K_BZIP2) {
                    mt_used = true;
                    let threads = if params.mt_mode { params.num_threads.max(1) } else { 1 };
                    let (d, _) = sz_codecs::create_decoder_mt(id, threads, params.mem_usage).ok_or_else(|| sz_codecs::unsupported(id))?;
                    Node::Decoder(d)
                } else {
                    match sz_codecs::create_coder(id, false) {
                        Some(sz_codecs::CreatedCoder::Decoder(d)) => Node::Decoder(d),
                        Some(sz_codecs::CreatedCoder::Filter(f)) => Node::Filter(f),
                        _ => return Err(sz_codecs::unsupported(id)),
                    }
                }
            };
            self.slots.push(Arc::new(Mutex::new(Some(node))));
        }
        Ok(())
    }

    /// CDecoder::Decode with an output stream (full unpack). `start_pos` is the position of
    /// the packed data (archive start + 32 + data offset). Returns `dataAfterEnd_Error`.
    #[allow(clippy::too_many_arguments)]
    pub fn decode(
        &mut self,
        stream: &InStreamRef,
        start_pos: u64,
        folders: &Folders,
        folder_index: usize,
        out: &mut dyn Write,
        progress: Option<&dyn CoderProgress>,
        params: &DecodeParams,
        crypto: &mut CryptoVars,
    ) -> Result<bool> {
        let folder = folders.parse_folder_ex(folder_index)?;
        if !folder.is_decoding_supported() {
            return Err(SzError::Unsupported("too many coders".into()));
        }
        let mut bind = bind_info(&folder);
        if !bind.calc_maps_and_check() {
            return Err(SzError::Unsupported("7z bind info".into()));
        }
        let ids: Vec<u64> = folder.coders.iter().map(|c| c.method_id).collect();
        let key = (ids, bind.clone(), params.mt_mode, params.num_threads, params.mem_usage);
        let reuse = self.prev.as_ref() == Some(&key) && self.slots.iter().all(|s| s.lock().map(|g| g.is_some()).unwrap_or(false));
        if !reuse {
            self.prev = None;
            self.create_nodes(&folder, params)?;
            self.prev = Some(key);
        }

        // ReInit2 + per-coder setup.
        let mut password_bytes: Option<Vec<u8>> = None;
        for (i, ci) in folder.coders.iter().enumerate() {
            let mut g = self.slots[i].lock().map_err(|_| SzError::Other("coder lock".into()))?;
            let node = g.as_mut().ok_or_else(|| SzError::Other("coder busy".into()))?;
            match node {
                Node::Decoder(d) => {
                    d.set_decoder_props(&ci.props).map_err(not_impl)?;
                    d.set_finish_mode(true);
                }
                Node::Bcj2(d) => {
                    if !ci.props.is_empty() {
                        return Err(sz_codecs::unsupported(ci.method_id));
                    }
                    d.set_finish_mode(true);
                }
                Node::Filter(f) => {
                    f.set_decoder_props(&ci.props).map_err(not_impl)?;
                    f.init()?;
                }
                Node::Crypto(f) => {
                    f.set_decoder_props(&ci.props).map_err(not_impl)?;
                    crypto.is_encrypted = true;
                    if password_bytes.is_none() {
                        if !crypto.password_is_defined {
                            let get = params.get_password.ok_or_else(|| SzError::Unsupported("no password".into()))?;
                            let pw = get()?;
                            crypto.password = pw;
                            crypto.password_is_defined = true;
                        }
                        password_bytes = Some(sz_core::util::string_to_utf16le(&crypto.password));
                    }
                    f.set_password(password_bytes.as_deref().unwrap_or(&[]));
                    f.init()?;
                }
            }
        }

        let fo_start = folders.fo_start_pack_stream_index[folder_index] as usize;
        let packs: Vec<(u64, u64)> = (0..folder.pack_streams.len())
            .map(|j| (start_pos + folders.pack_positions[fo_start + j], folders.stream_pack_size(fo_start + j)))
            .collect();
        let base = folders.fo_to_coder_unpack_sizes[folder_index] as usize;
        let unpack_sizes: Vec<u64> = (0..folder.coders.len()).map(|i| folders.coder_unpack_sizes[base + i]).collect();
        let main = bind.unpack_coder;
        let main_size = unpack_sizes[main];
        let ctx = Ctx { stream: stream.clone(), bind, packs, unpack_sizes, slots: self.slots.clone() };

        let (main_res, thread_outs) = std::thread::scope(|s| {
            let mut handles: Vec<ScopedJoinHandle<'_, ThreadOut>> = Vec::new();
            let r = run_main(&ctx, s, main, main_size, out, progress, &mut handles);
            let outs: Vec<ThreadOut> = handles
                .into_iter()
                .map(|h| {
                    h.join().unwrap_or(ThreadOut { result: Err(SzError::Other("coder thread panicked".into())), data_after_end: false })
                })
                .collect();
            (r, outs)
        });

        let mut data_after_end = false;
        let mut results = Vec::with_capacity(thread_outs.len() + 1);
        let main_ok = main_res.is_ok();
        match main_res {
            Ok(d) => {
                data_after_end |= d;
                results.push(Ok(()));
            }
            Err(e) => results.push(Err(e)),
        }
        for t in thread_outs {
            data_after_end |= t.data_after_end;
            results.push(t.result);
        }
        if self.slots.iter().any(|s| s.lock().map(|g| g.is_none()).unwrap_or(true)) {
            self.prev = None;
        }
        let r = combine_results(results);
        if main_ok && r.is_err() {
            // a helper coder failed after the main coder finished: data error in a side stream
        }
        r?;
        Ok(data_after_end)
    }
}

/// Runs the main coder (or the push chain ending at it) on the calling thread.
fn run_main<'s>(
    ctx: &Ctx,
    s: &'s Scope<'s, '_>,
    main: usize,
    main_size: u64,
    out: &mut dyn Write,
    progress: Option<&dyn CoderProgress>,
    handles: &mut Vec<ScopedJoinHandle<'s, ThreadOut>>,
) -> Result<bool> {
    let is_filter = |c: usize| -> Result<bool> {
        let g = ctx.slots[c].lock().map_err(|_| SzError::Other("coder lock".into()))?;
        Ok(g.as_ref().map(|n| n.is_filter()).unwrap_or(false))
    };
    // Walk down the chain of filters starting at the main coder.
    let mut chain = Vec::new();
    let mut cur = main;
    let mut decoder: Option<usize> = None;
    while is_filter(cur)? {
        chain.push(cur);
        match ctx.src(ctx.bind.coder_to_stream[cur])? {
            Src::Coder(d) => {
                if is_filter(d)? {
                    cur = d;
                } else {
                    decoder = Some(d);
                    break;
                }
            }
            Src::Pack(_) => break,
        }
    }
    if chain.is_empty() {
        decoder = Some(main);
    }
    let Some(d) = decoder else {
        // Only filters down to a pack stream: pull the main filter's output.
        let mut r = ctx.output(s, main, handles)?;
        let mut lim = OutLimit { out, remaining: main_size };
        copy_out(&mut r, &mut lim, progress)?;
        return Ok(false);
    };

    // Build the push writer: out <- F(main) <- ... <- F(last) <- decoder d.
    let mut writer: Box<dyn FinishWrite + '_> = Box::new(OutLimit { out, remaining: main_size });
    for &c in &chain {
        let node = take(&ctx.slots[c])?;
        let lent = LentFilter { node: Some(node), slot: ctx.slots[c].clone() };
        let cap = lent.buffer_size().max(1 << 16);
        writer = Box::new(PushFilter { filter: lent, inner: writer, buf: Vec::with_capacity(cap), cap, remaining: ctx.unpack_sizes[c] });
    }

    let mut node = take(&ctx.slots[d])?;
    let first = ctx.bind.coder_to_stream[d];
    let mut inputs = Vec::new();
    let mut res: Result<bool> = Ok(false);
    for i in 0..ctx.bind.coders[d] {
        match ctx.input(s, first + i, handles) {
            Ok(v) => inputs.push(v),
            Err(e) => {
                res = Err(e);
                break;
            }
        }
    }
    if res.is_ok() {
        res = run_coder(&mut node, &mut inputs, &mut writer, ctx.unpack_sizes[d], progress);
    }
    drop(inputs);
    put(&ctx.slots[d], node);
    let dae = res?;
    writer.finish()?;
    Ok(dae)
}
