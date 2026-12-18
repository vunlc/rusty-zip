//! Port of 7z2606-src/CPP/7zip/Archive/Zip/ZipUpdate.{h,cpp}: Update, Update2, Update2St,
//! UpdateItemOldData, SetFileHeader, SetItemInfoFromCompressingResult, AddAesExtra.
//!
//! Speed additions (not in 7-Zip):
//! * new items are compressed by N worker threads into memory / temp-file buffers and written
//!   in order by the calling thread (7-Zip does the same with its CMemBlocks, but here the
//!   number of buffered items is limited by a memory budget instead of one per thread);
//! * large Deflate items are compressed with the chunked parallel Deflate encoder when more than
//!   one thread is allowed;
//! * the local header of every item is written as 7-Zip's single-thread mode writes it (the
//!   Zip64 decision of the pre-compression header is kept), so the output doesn't depend on
//!   thread timing and is identical to `7zz -mmt=1` for the same input.

use super::add_common::{AddCommon, CompressingResult, CompressionMethodMode, Input, PackedData, Spill, set_pre_compression_result};
use super::crypto;
use super::header::{CENTRAL_HEADER_SIZE, LOCAL_HEADER_SIZE, method};
use super::input::ZipInArchive;
use super::item::{ExtraBlock, Item, WzAesExtra};
use super::out::{ItemOut, OutArchive};
use crate::common::OneMethodInfo;
use crate::common::crc::crc32_update;
use crate::common::progress_mt::MtCompressProgressMixer;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex};
use sz_core::codec::FilterWriter;
use sz_core::{CoderProgress, Filter, OpResult, Result, SzError, UpdateCallback, WriteSeek};

/// kHostOS / kMadeByHostOS (Unix on non-Windows builds).
const MADE_BY_HOST_OS: u8 = super::header::host_os::UNIX;
const EXTRACT_HOST_OS: u8 = 0;

/// CUpdateItem.
#[derive(Debug, Clone, Default)]
pub struct ZipUpdateItem {
    pub new_data: bool,
    pub new_props: bool,
    pub is_dir: bool,
    pub write_ntfs_time: bool,
    pub write_unix_time: bool,
    pub is_utf8: bool,
    pub size_was_set_from_stream: bool,
    pub index_in_arc: Option<u32>,
    pub index_in_client: usize,
    pub attrib: u32,
    pub time: u32,
    pub size: u64,
    pub name: Vec<u8>,
    pub name_utf: Vec<u8>,
    pub comment: Vec<u8>,
    pub ntfs_mtime: u64,
    pub ntfs_atime: u64,
    pub ntfs_ctime: u64,
}

/// AddAesExtra.
fn add_aes_extra(item: &mut Item, aes_key_mode: u8, m: u16) {
    let f = WzAesExtra { strength: aes_key_mode, method: m, ..WzAesExtra::default() };
    item.method = method::WZ_AES;
    item.crc = 0;
    let sb = f.to_sub_block();
    item.local_extra.sub_blocks.push(sb.clone());
    item.central_extra.sub_blocks.push(sb);
}

/// Copy_From_UpdateItem_To_ItemOut.
fn copy_from_update_item(ui: &ZipUpdateItem, item: &mut ItemOut) {
    item.item.name = ui.name.clone();
    item.name_utf = ui.name_utf.clone();
    item.item.comment = ui.comment.clone();
    item.item.set_utf8(ui.is_utf8);
    item.item.time = ui.time;
    item.ntfs_mtime = ui.ntfs_mtime;
    item.ntfs_atime = ui.ntfs_atime;
    item.ntfs_ctime = ui.ntfs_ctime;
    item.write_unix_time = ui.write_unix_time;
    item.write_ntfs_time = ui.write_ntfs_time;
}

/// SetFileHeader.
fn set_file_header(options: &CompressionMethodMode, ui: &ZipUpdateItem, use_descriptor: bool, item: &mut ItemOut) {
    item.item.size = ui.size;
    let is_dir = ui.is_dir;
    item.item.clear_flags();
    if ui.new_props {
        copy_from_update_item(ui, item);
        item.item.external_attrib = ui.attrib;
    }
    item.item.made_by_version.host_os = MADE_BY_HOST_OS;
    item.item.made_by_version.version = method::MADE_BY_PROGRAM_VERSION;
    item.item.extract_version.host_os = EXTRACT_HOST_OS;
    item.item.internal_attrib = 0;
    item.item.set_encrypted(!is_dir && options.password_defined());
    item.item.set_descriptor_mode(use_descriptor);
    item.item.local_extra.clear();
    item.item.central_extra.clear();
    if is_dir {
        item.item.extract_version.version = method::EXTRACT_VERSION_DIR;
        item.item.method = method::STORE;
        item.item.pack_size = 0;
        item.item.size = 0;
        item.item.crc = 0;
    } else if options.is_real_aes_mode() {
        let m = options.method_sequence.first().copied().unwrap_or(8) as u16;
        add_aes_extra(&mut item.item, options.aes_key_mode(), m);
    }
}

/// SetItemInfoFromCompressingResult.
fn set_item_info_from_compressing_result(r: &CompressingResult, is_aes_mode: bool, aes_key_mode: u8, item: &mut Item) {
    item.extract_version.version = r.extract_version;
    item.method = r.method;
    if r.method == method::LZMA && r.lzma_eos {
        item.flags |= super::header::flags::LZMA_EOS;
    }
    item.crc = r.crc;
    item.size = r.unpack_size;
    item.pack_size = r.pack_size;
    item.local_extra.clear();
    item.central_extra.clear();
    if is_aes_mode {
        add_aes_extra(item, aes_key_mode, r.method);
    }
}

/// `&mut dyn Filter` as a `Filter`.
struct FilterRef<'a>(&'a mut dyn Filter);
impl Filter for FilterRef<'_> {
    fn init(&mut self) -> Result<()> {
        self.0.init()
    }
    fn filter(&mut self, data: &mut [u8]) -> usize {
        self.0.filter(data)
    }
    fn buffer_size(&self) -> usize {
        self.0.buffer_size()
    }
}

/// Write adapter counting bytes.
struct CountWriter<'a> {
    inner: &'a mut dyn Write,
    count: u64,
}
impl Write for CountWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.count += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Encryption state for writing one item's data.
enum Crypt {
    None,
    Zip(Box<dyn Filter>),
    Aes(Box<dyn crypto::WzAesEnc>),
}

impl Crypt {
    /// Creates the encoder and writes its header to `out`. Returns the header size.
    fn start(options: &CompressionMethodMode, check16: u16, out: &mut dyn Write) -> Result<(Crypt, u64)> {
        let Some(pw) = &options.password else { return Ok((Crypt::None, 0)) };
        if options.is_aes_mode() {
            let (hdr, enc) = crypto::wz_aes_encoder(options.aes_key_mode(), pw)?;
            out.write_all(&hdr)?;
            Ok((Crypt::Aes(enc), hdr.len() as u64))
        } else {
            let (hdr, f) = crypto::zip_crypto_encoder(pw, check16)?;
            out.write_all(&hdr)?;
            Ok((Crypt::Zip(f), hdr.len() as u64))
        }
    }

    /// Writes data produced by `produce` through the filter.
    fn write_data(&mut self, out: &mut dyn Write, produce: &mut dyn FnMut(&mut dyn Write) -> Result<()>) -> Result<()> {
        match self {
            Crypt::None => produce(out),
            Crypt::Zip(f) => {
                let mut fw = FilterWriter::new(&mut *out, FilterRef(f.as_mut()));
                produce(&mut fw)?;
                fw.finish()?;
                Ok(())
            }
            Crypt::Aes(f) => {
                let mut fw = FilterWriter::new(&mut *out, FilterRef(f.as_mut() as &mut dyn Filter));
                produce(&mut fw)?;
                fw.finish()?;
                Ok(())
            }
        }
    }

    /// Writes the footer (WinZip AES MAC). Returns its size.
    fn finish(&mut self, out: &mut dyn Write) -> Result<u64> {
        if let Crypt::Aes(f) = self {
            let mac = f.mac();
            out.write_all(&mac)?;
            return Ok(mac.len() as u64);
        }
        Ok(0)
    }
}

// ---------------------------------------------------------------------------------------------

enum JobOutcome {
    Skipped,
    Done(PackedData),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Plan {
    /// Copied from the old archive / directory / handled inline.
    Other,
    /// Compressed by a worker: index into the job list.
    Job(usize),
    /// Streamed directly into the archive by the writer (large Store item).
    DirectStore,
    /// Large Deflate item: chunked parallel Deflate by the writer.
    DirectParallelDeflate,
}

struct SchedState {
    next_job: usize,
    written_jobs: usize,
    mem_in_use: usize,
    abort: bool,
    results: Vec<Option<Result<JobOutcome>>>,
}

struct Sched {
    state: Mutex<SchedState>,
    cv: Condvar,
    window: usize,
    budget: usize,
}

struct Ctx<'a> {
    options: &'a CompressionMethodMode,
    cb: &'a dyn UpdateCallback,
    update_items: &'a [ZipUpdateItem],
    out_seq_mode: bool,
    mem_cap: usize,
    small_limit: u64,
    completed: AtomicU64,
    /// mtCompressProgressMixer (MT) / lps with unpackSizeTotal, packSizeTotal (Update2St):
    /// archive-wide ratio of the compressed items, sent per coder block.
    ratio: MtCompressProgressMixer<'a>,
}

impl Ctx<'_> {
    fn add_progress(&self, delta: u64) -> Result<()> {
        let v = self.completed.fetch_add(delta, Ordering::Relaxed) + delta;
        self.cb.set_completed(v)
    }

    /// Compresses the data of update item `ui_index` (CThreadInfo::WaitAndCode / Update2St).
    fn run_job(&self, add: &mut AddCommon<'_>, ui_index: usize) -> Result<JobOutcome> {
        let ui = &self.update_items[ui_index];
        let client = ui.index_in_client;
        self.cb.report_item(client, &String::from_utf8_lossy(&ui.name));
        let Some(mut stream) = self.cb.get_stream(client)? else {
            self.add_progress(ui.size)?;
            self.cb.set_operation_result(client, OpResult::Ok)?;
            return Ok(JobOutcome::Skipped);
        };
        let descriptor_mode = self.out_seq_mode;
        let progress = |d: u64| self.add_progress(d);
        let ratio = self.ratio.item();
        let packed = if ui.size <= self.small_limit {
            let mut v = Vec::with_capacity(ui.size as usize + 1);
            stream.read_to_end(&mut v)?;
            drop(stream);
            add.compress(Input::Mem(v), ui.size, descriptor_mode, self.out_seq_mode, self.mem_cap, &progress, Some(&ratio))?
        } else {
            let mut reopen = || self.cb.get_stream(client);
            add.compress(
                Input::Stream(stream, &mut reopen),
                ui.size,
                descriptor_mode,
                self.out_seq_mode,
                self.mem_cap,
                &progress,
                Some(&ratio),
            )?
        };
        // CThreadInfo::WaitAndCode: Progress->SetRatioInfo(&UnpackSize, &PackSize)
        ratio.set(Some(packed.res.unpack_size), Some(packed.res.pack_size))?;
        self.cb.set_operation_result(client, OpResult::Ok)?;
        Ok(JobOutcome::Done(packed))
    }
}

/// Worker loop.
fn worker(ctx: &Ctx<'_>, sched: &Sched, jobs: &[usize]) {
    let mut add = AddCommon::new(ctx.options);
    loop {
        let j = {
            let mut st = sched.state.lock().unwrap();
            loop {
                if st.abort || st.next_job >= jobs.len() {
                    return;
                }
                let j = st.next_job;
                if j == st.written_jobs || (j < st.written_jobs + sched.window && st.mem_in_use < sched.budget) {
                    st.next_job += 1;
                    break j;
                }
                st = sched.cv.wait(st).unwrap();
            }
        };
        let r = ctx.run_job(&mut add, jobs[j]);
        let failed = r.is_err();
        let mut st = sched.state.lock().unwrap();
        if let Ok(JobOutcome::Done(p)) = &r {
            st.mem_in_use += p.data.mem_len();
        }
        st.results[j] = Some(r);
        if failed {
            st.abort = true;
        }
        sched.cv.notify_all();
    }
}

/// Main-thread side of the job queue.
struct JobSource<'s, 'a> {
    sched: Option<&'s Sched>,
    add: AddCommon<'a>,
}

impl JobSource<'_, '_> {
    fn take(&mut self, ctx: &Ctx<'_>, j: usize, ui_index: usize) -> Result<JobOutcome> {
        match self.sched {
            None => ctx.run_job(&mut self.add, ui_index),
            Some(s) => {
                let mut st = s.state.lock().unwrap();
                loop {
                    if let Some(r) = st.results[j].take() {
                        return r;
                    }
                    st = s.cv.wait(st).unwrap();
                }
            }
        }
    }
    fn done(&mut self, j: usize, mem: usize) {
        if let Some(s) = self.sched {
            let mut st = s.state.lock().unwrap();
            st.written_jobs = j + 1;
            st.mem_in_use -= mem.min(st.mem_in_use);
            s.cv.notify_all();
        }
    }
    fn abort(&mut self) {
        if let Some(s) = self.sched {
            let mut st = s.state.lock().unwrap();
            st.abort = true;
            s.cv.notify_all();
        }
    }
}

/// Writes one item whose data was compressed into a buffer: local header as 7-Zip's
/// single-thread mode leaves it (pre-compression Zip64 decision kept), data, descriptor.
fn write_packed_item(
    archive: &mut OutArchive<'_>,
    options: &CompressionMethodMode,
    out_seq_mode: bool,
    ui: &ZipUpdateItem,
    item: &mut ItemOut,
    packed: &mut PackedData,
) -> Result<()> {
    let pre = set_pre_compression_result(options, false, out_seq_mode, ui.size);
    set_file_header(options, ui, pre.descriptor_mode, item);
    set_item_info_from_compressing_result(&pre, options.is_real_aes_mode(), options.aes_key_mode(), &mut item.item);
    let res = &mut packed.res;
    if item.has_descriptor() != res.descriptor_mode {
        return Err(SzError::Other("descriptor mode mismatch".into()));
    }
    // Update2St writes the pre-compression header first and replaces it after compression
    // (keeping its Zip64 decision). The data is already compressed here, so the final header
    // is written directly with the same Zip64 decision: same bytes, no seek back.
    let descriptor = item.has_descriptor();
    if descriptor {
        archive.write_local_header(item, false)?;
    } else {
        let pre_zip64 = pre.pack_size >= 0xFFFF_FFFF || pre.unpack_size >= 0xFFFF_FFFF;
        let mut fin = *res;
        fin.pack_size = packed.data.len() + options.crypto_overhead();
        set_item_info_from_compressing_result(&fin, options.is_real_aes_mode(), options.aes_key_mode(), &mut item.item);
        archive.write_local_header_zip64(item, pre_zip64)?;
    }
    let check16 = if res.descriptor_mode { (ui.time & 0xFFFF) as u16 } else { (res.crc >> 16) as u16 };
    let data_len = packed.data.len();
    {
        let out = archive.data_stream()?;
        let mut cw = CountWriter { inner: out, count: 0 };
        let (mut crypt, _) = Crypt::start(options, check16, &mut cw)?;
        let data = &mut packed.data;
        crypt.write_data(&mut cw, &mut |w| {
            data.write_to(w)?;
            Ok(())
        })?;
        crypt.finish(&mut cw)?;
        let written = cw.count;
        if written != data_len + options.crypto_overhead() {
            return Err(SzError::Other("crypto overhead mismatch".into()));
        }
        res.pack_size = written;
    }
    archive.move_cur_pos(res.pack_size);
    set_item_info_from_compressing_result(res, options.is_real_aes_mode(), options.aes_key_mode(), &mut item.item);
    if descriptor {
        archive.write_local_header_replace(item)?;
    }
    Ok(())
}

/// Streams a large item straight into the archive (Update2St path): pre header, data, header
/// replacement. Used for Store items and for chunked parallel Deflate.
#[allow(clippy::too_many_arguments)]
fn write_direct_item(
    archive: &mut OutArchive<'_>,
    ctx: &Ctx<'_>,
    ui: &ZipUpdateItem,
    item: &mut ItemOut,
    parallel_deflate: Option<(sz_deflate::DeflateProps, usize)>,
) -> Result<bool> {
    let options = ctx.options;
    let client = ui.index_in_client;
    ctx.cb.report_item(client, &String::from_utf8_lossy(&ui.name));
    let Some(mut stream) = ctx.cb.get_stream(client)? else {
        ctx.add_progress(ui.size)?;
        ctx.cb.set_operation_result(client, OpResult::Ok)?;
        return Ok(false);
    };
    let out_seq_mode = ctx.out_seq_mode;
    let mut pre = set_pre_compression_result(options, false, out_seq_mode, ui.size);
    if parallel_deflate.is_some() {
        pre.method = method::DEFLATE;
        if pre.extract_version < method::EXTRACT_VERSION_DEFLATE {
            pre.extract_version = method::EXTRACT_VERSION_DEFLATE;
        }
    }
    if pre.method == method::STORE && pre.descriptor_mode {
        return Err(SzError::Unsupported("Store method with data descriptor".into()));
    }
    set_file_header(options, ui, pre.descriptor_mode, item);
    set_item_info_from_compressing_result(&pre, options.is_real_aes_mode(), options.aes_key_mode(), &mut item.item);
    archive.write_local_header(item, false)?;
    let check16 = (ui.time & 0xFFFF) as u16; // only descriptor mode uses ZipCrypto here
    let mut res = pre;
    let ratio = ctx.ratio.item();
    {
        let out = archive.data_stream()?;
        let mut cw = CountWriter { inner: out, count: 0 };
        let (mut crypt, _) = Crypt::start(options, check16, &mut cw)?;
        let mut crc = 0u32;
        let mut size = 0u64;
        let progress = |d: u64| ctx.add_progress(d);
        crypt.write_data(&mut cw, &mut |w| {
            match parallel_deflate {
                Some((props, threads)) => {
                    let p = ParallelProgress { f: &progress, last: AtomicU64::new(0), ratio: &ratio };
                    let r = sz_deflate::compress_parallel(&mut stream, w, &props, threads, 0, Some(&p))?;
                    let last = p.last.load(Ordering::Relaxed);
                    progress(r.in_size.saturating_sub(last))?;
                    crc = r.crc32;
                    size = r.in_size;
                }
                None => {
                    let mut buf = vec![0u8; 1 << 20];
                    loop {
                        let n = match stream.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => n,
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(e) => return Err(e.into()),
                        };
                        crc = crc32_update(crc, &buf[..n]);
                        size += n as u64;
                        w.write_all(&buf[..n])?;
                        progress(n as u64)?;
                        // copy coder: SetRatioInfo(size, size) per 1 MiB chunk
                        ratio.set(Some(size), Some(size))?;
                    }
                }
            }
            Ok(())
        })?;
        crypt.finish(&mut cw)?;
        res.crc = crc;
        res.unpack_size = size;
        res.pack_size = cw.count;
    }
    ratio.set(Some(res.unpack_size), Some(res.pack_size))?;
    archive.move_cur_pos(res.pack_size);
    drop(stream);
    ctx.cb.set_operation_result(client, OpResult::Ok)?;
    set_item_info_from_compressing_result(&res, options.is_real_aes_mode(), options.aes_key_mode(), &mut item.item);
    archive.write_local_header_replace(item)?;
    Ok(true)
}

struct ParallelProgress<'a, 'm, 'c> {
    f: &'a (dyn Fn(u64) -> Result<()> + Sync),
    last: AtomicU64,
    ratio: &'a crate::common::progress_mt::MtCompressProgress<'m, 'c>,
}
impl CoderProgress for ParallelProgress<'_, '_, '_> {
    fn progress(&self, in_size: u64, out_size: u64) -> Result<()> {
        self.ratio.set(Some(in_size), Some(out_size))?;
        let prev = self.last.swap(in_size, Ordering::Relaxed);
        if in_size > prev { (self.f)(in_size - prev) } else { Ok(()) }
    }
}

/// UpdateItemOldData.
fn update_item_old_data(
    archive: &mut OutArchive<'_>,
    in_archive: &ZipInArchive,
    item_ex: &Item,
    ui: &ZipUpdateItem,
    item: &mut ItemOut,
) -> Result<u64> {
    let range_size = if ui.new_props {
        if item.has_descriptor() {
            item.item.flags &= !super::header::flags::DESCRIPTOR_USED_MASK;
        }
        copy_from_update_item(ui, item);
        item.item.central_extra.remove_unknown_sub_blocks();
        item.item.local_extra.remove_unknown_sub_blocks();
        archive.write_local_header(item, false)?;
        item.get_pack_size_with_descriptor()
    } else {
        item.item.local_header_pos = archive.get_cur_pos();
        item_ex.get_local_full_size()
    };
    let Some((stream, pos)) = in_archive.item_stream_pos(item_ex, ui.new_props) else {
        return Err(SzError::Unsupported("item data is not available".into()));
    };
    let out = archive.data_stream()?;
    let mut buf = vec![0u8; (1usize << 20).min(range_size.max(1) as usize)];
    let mut done = 0u64;
    while done < range_size {
        let n = ((range_size - done) as usize).min(buf.len());
        stream.read_exact_at(pos + done, &mut buf[..n])?;
        out.write_all(&buf[..n])?;
        done += n as u64;
    }
    archive.move_cur_pos(range_size);
    Ok(range_size)
}

/// WriteDirHeader.
fn write_dir_header(archive: &mut OutArchive<'_>, options: &CompressionMethodMode, ui: &ZipUpdateItem, item: &mut ItemOut) -> Result<()> {
    set_file_header(options, ui, false, item);
    archive.write_local_header(item, false)
}

/// Update2 (+ Update2St / MT).
#[allow(clippy::too_many_arguments)]
fn update2(
    archive: &mut OutArchive<'_>,
    in_archive: Option<&ZipInArchive>,
    input_items: &[Item],
    update_items: &[ZipUpdateItem],
    options: &CompressionMethodMode,
    out_seq_mode: bool,
    comment: Option<&[u8]>,
    cb: &dyn UpdateCallback,
) -> Result<()> {
    let mut complexity = 0u64;
    let mut unknown_complexity = false;
    let mut num_files_to_compress = 0u64;
    let mut num_bytes_to_compress = 0u64;
    let mut item_exs: Vec<Option<Item>> = Vec::with_capacity(update_items.len());
    for ui in update_items {
        let mut ex = None;
        if !ui.new_props || !ui.new_data {
            let idx = ui.index_in_arc.ok_or_else(|| SzError::InvalidArg("missing index in archive".into()))?;
            let ia = in_archive.ok_or_else(|| SzError::InvalidArg("no input archive".into()))?;
            let mut it = input_items.get(idx as usize).cloned().ok_or_else(|| SzError::InvalidArg("index".into()))?;
            if ia.read_local_item_after_cd_item_full(&mut it).is_err() {
                return Err(SzError::Unsupported("can't read local header of the item to update".into()));
            }
            ex = Some(it);
        }
        if ui.new_data {
            if ui.size == u64::MAX {
                unknown_complexity = true;
            } else {
                complexity += ui.size;
            }
            num_bytes_to_compress += ui.size;
            num_files_to_compress += 1;
        } else {
            complexity += ex.as_ref().unwrap().get_local_full_size();
        }
        complexity += LOCAL_HEADER_SIZE as u64;
        complexity += CENTRAL_HEADER_SIZE as u64;
        item_exs.push(ex);
    }
    if let Some(c) = comment {
        complexity += c.len() as u64;
    }
    complexity += 1;
    if !unknown_complexity {
        cb.set_total(complexity);
    }

    let mut options2 = options.clone();
    if options2.base.multi.methods.is_empty() {
        options2.base.multi.methods.push(OneMethodInfo::default());
    }
    let main_method = options.method_sequence[0] as u16;
    {
        let level = options2.base.multi.clone();
        for m in options2.base.multi.methods.iter_mut() {
            level.set_global_level_to(m);
        }
    }
    if main_method == method::LZMA {
        options2.base.multi.methods[0].add_prop_end_marker_if_not_found(true);
    }

    // ---- thread count (Update2) ----
    let mut num_threads = options.base.multi.common.num_threads.max(1);
    let mut num_zip_threads_limit = num_threads;
    if (num_zip_threads_limit as u64) > num_files_to_compress {
        num_zip_threads_limit = num_files_to_compress as u32;
    }
    const MAX_THREADS: u32 = 128;
    if num_threads > MAX_THREADS {
        num_threads = MAX_THREADS;
    }
    let total_threads = num_threads;
    let mut mt_mode = num_threads > 1 && num_files_to_compress > 1;
    let common = &options.base.multi.common;
    if !mt_mode {
        for m in options2.base.multi.methods.iter_mut() {
            if m.find_prop(sz_core::CoderPropId::NumThreads).is_none() {
                m.add_prop_num_threads(num_threads);
            }
        }
    } else {
        let one = &mut options2.base.multi.methods[0];
        const MEM_PER_THREAD: u64 = 8 << 23;
        if main_method == method::BZIP2 {
            let (mut n, fixed) = one.get_bzip2_num_threads();
            if !fixed {
                let average_size = num_bytes_to_compress / num_files_to_compress.max(1);
                let block_size = one.get_bzip2_block_size().max(1) as u64;
                let average_blocks = average_size / block_size + 1;
                n = 64.min(average_blocks as u32).min(num_threads).max(1);
                one.add_prop_num_threads(n);
            }
            num_threads /= n.max(1);
        } else if main_method == method::XZ {
            let (mut n_xz, lzma_threads) = one.get_xz_num_threads();
            if n_xz < 0 {
                // numXzThreads is unknown
                let average_size = num_bytes_to_compress / num_files_to_compress.max(1);
                let block_size = one.get_xz_block_size();
                let mut average_blocks = 1u64;
                if block_size != u64::MAX {
                    average_blocks = average_size / block_size + 1;
                }
                let mut t = 256u32;
                if t as u64 > average_blocks {
                    t = average_blocks as u32;
                }
                t *= lzma_threads;
                if t > num_threads {
                    t = num_threads;
                }
                one.add_prop_num_threads(t);
                n_xz = t as i32;
            }
            num_threads /= (n_xz as u32).max(1);
        } else if main_method == method::DEFLATE || main_method == method::DEFLATE64 || main_method == method::PPMD {
            if num_threads > 1 && common.mem_usage_was_set && !common.num_threads_was_forced {
                let method_mem = if main_method == method::PPMD { one.get_ppmd_mem_size() } else { 4 << 20 };
                let n64 = common.mem_usage_compress / (MEM_PER_THREAD + method_mem);
                if n64 < num_threads as u64 {
                    num_threads = n64 as u32;
                }
            }
        } else if main_method == method::LZMA {
            let n = one.get_lzma_num_threads().max(1);
            num_threads /= n;
            if num_threads > 1 && common.mem_usage_was_set && !common.num_threads_was_forced {
                let n64 = common.mem_usage_compress / (MEM_PER_THREAD + one.get_lzma_mem_usage(true));
                if n64 < num_threads as u64 {
                    num_threads = n64 as u32;
                }
            }
        }
        // (7-Zip uses one thread for Store without password; we keep the workers to read
        // many small files in parallel.)
        if num_threads > num_zip_threads_limit {
            num_threads = num_zip_threads_limit;
        }
        if num_threads <= 1 {
            mt_mode = false;
            num_threads = 1;
        }
    }
    let workers = if mt_mode { num_threads as usize } else { 0 };

    // ---- plan ----
    let password_zip_crypto = options.password_defined() && !options.is_aes_mode();
    let parallel_deflate_ok =
        total_threads > 1 && main_method == method::DEFLATE && !password_zip_crypto && options.method_sequence.len() <= 2;
    let deflate_props = if parallel_deflate_ok {
        let mut e = sz_deflate::DeflateEncoder::new(false);
        let props = options2.base.multi.methods[0].coder_props(options.data_size_reduce);
        sz_core::Encoder::set_props(&mut e, &props)?;
        Some(*e.deflate_props())
    } else {
        None
    };
    const PARALLEL_DEFLATE_MIN: u64 = 4 << 20;

    let mem_avail = options.base.multi.common.mem_usage_compress.max(64 << 20);
    let budget = ((mem_avail / 2) as usize).min((256usize << 20).max(workers * (64 << 20)));
    let mem_cap = if workers > 0 { (budget / (2 * workers)).clamp(4 << 20, 256 << 20) } else { 64 << 20 };
    let small_limit = (mem_cap as u64).min(8 << 20);

    let mut plans = Vec::with_capacity(update_items.len());
    let mut jobs: Vec<usize> = Vec::new();
    for (i, ui) in update_items.iter().enumerate() {
        let p = if !ui.new_data || ui.is_dir {
            Plan::Other
        } else if main_method == method::STORE && !password_zip_crypto && ui.size > small_limit {
            Plan::DirectStore
        } else if deflate_props.is_some() && ui.size > PARALLEL_DEFLATE_MIN {
            Plan::DirectParallelDeflate
        } else {
            jobs.push(i);
            Plan::Job(jobs.len() - 1)
        };
        plans.push(p);
    }

    let ctx = Ctx {
        options: &options2,
        cb,
        update_items,
        out_seq_mode,
        mem_cap,
        small_limit,
        completed: AtomicU64::new(0),
        ratio: MtCompressProgressMixer::new(cb),
    };
    let sched = Sched {
        state: Mutex::new(SchedState {
            next_job: 0,
            written_jobs: 0,
            mem_in_use: 0,
            abort: false,
            results: (0..jobs.len()).map(|_| None).collect(),
        }),
        cv: Condvar::new(),
        window: 4096,
        budget,
    };
    let workers = workers.min(jobs.len());

    std::thread::scope(|s| -> Result<()> {
        for _ in 0..workers {
            let (ctx, sched, jobs) = (&ctx, &sched, &jobs);
            s.spawn(move || worker(ctx, sched, jobs));
        }
        let mut src = JobSource { sched: if workers > 0 { Some(&sched) } else { None }, add: AddCommon::new(&options2) };
        let r = write_items(archive, in_archive, &item_exs, update_items, &plans, &ctx, &mut src, deflate_props, total_threads, comment);
        if r.is_err() {
            src.abort();
        }
        r
    })
}

#[allow(clippy::too_many_arguments)]
fn write_items(
    archive: &mut OutArchive<'_>,
    in_archive: Option<&ZipInArchive>,
    item_exs: &[Option<Item>],
    update_items: &[ZipUpdateItem],
    plans: &[Plan],
    ctx: &Ctx<'_>,
    src: &mut JobSource<'_, '_>,
    deflate_props: Option<sz_deflate::DeflateProps>,
    total_threads: u32,
    comment: Option<&[u8]>,
) -> Result<()> {
    let options = ctx.options;
    let mut items: Vec<ItemOut> = Vec::with_capacity(update_items.len());
    for (i, ui) in update_items.iter().enumerate() {
        ctx.cb.check_break()?;
        let mut item = ItemOut::default();
        if let Some(ex) = &item_exs[i] {
            item.item = ex.clone();
        }
        if ui.new_data {
            if ui.is_dir {
                write_dir_header(archive, options, ui, &mut item)?;
            } else {
                match plans[i] {
                    Plan::Job(j) => match src.take(ctx, j, i)? {
                        JobOutcome::Skipped => {
                            src.done(j, 0);
                            continue;
                        }
                        JobOutcome::Done(mut packed) => {
                            let mem = packed.data.mem_len();
                            let r = write_packed_item(archive, options, ctx.out_seq_mode, ui, &mut item, &mut packed);
                            drop(packed);
                            src.done(j, mem);
                            r?;
                        }
                    },
                    Plan::DirectStore => {
                        if !write_direct_item(archive, ctx, ui, &mut item, None)? {
                            continue;
                        }
                    }
                    Plan::DirectParallelDeflate => {
                        let props = deflate_props.unwrap();
                        if !write_direct_item(archive, ctx, ui, &mut item, Some((props, total_threads as usize)))? {
                            continue;
                        }
                    }
                    Plan::Other => unreachable!(),
                }
            }
        } else {
            let ia = in_archive.ok_or_else(|| SzError::InvalidArg("no input archive".into()))?;
            let n = update_item_old_data(archive, ia, item_exs[i].as_ref().unwrap(), ui, &mut item)?;
            ctx.add_progress(n)?;
        }
        ctx.add_progress(LOCAL_HEADER_SIZE as u64)?;
        items.push(item);
    }
    // mtCompressProgressMixer.SetRatioInfo(0, NULL, NULL) / lps2->SetCur()
    ctx.ratio.set_cur()?;
    archive.write_central_dir(&items, comment)?;
    ctx.add_progress(CENTRAL_HEADER_SIZE as u64 * update_items.len() as u64 + 1)?;
    Ok(())
}

/// Update.
#[allow(clippy::too_many_arguments)]
pub fn update(
    input_items: &[Item],
    update_items: &[ZipUpdateItem],
    out: &mut dyn WriteSeek,
    in_archive: Option<&ZipInArchive>,
    remove_sfx: bool,
    options: &CompressionMethodMode,
    cb: &dyn UpdateCallback,
) -> Result<()> {
    let out_seq_mode = options.force_seq_out_mode;
    if let Some(ia) = in_archive
        && !ia.is_multi_vol
        && ia.arc_info.base > 0
        && !remove_sfx
    {
        let base = ia.get_base_stream().ok_or_else(|| SzError::Other("no base stream".into()))?.clone();
        copy_range(&*base, 0, ia.arc_info.base as u64, out)?;
    }
    let mut archive = OutArchive::create(out)?;
    if let Some(ia) = in_archive
        && !ia.is_multi_vol
        && (ia.arc_info.marker_pos2 as i64) > ia.arc_info.base
    {
        let base = ia.get_base_stream().ok_or_else(|| SzError::Other("no base stream".into()))?.clone();
        let emb = (ia.arc_info.marker_pos2 as i64 - ia.arc_info.base) as u64;
        let out = archive.data_stream()?;
        copy_range(&*base, ia.arc_info.base as u64, emb, out)?;
        archive.move_cur_pos(emb);
    }
    let comment = in_archive.map(|ia| ia.arc_info.comment.as_slice());
    update2(&mut archive, in_archive, input_items, update_items, options, out_seq_mode, comment, cb)
}

fn copy_range(src: &dyn sz_core::InStream, pos: u64, size: u64, out: &mut dyn Write) -> Result<()> {
    let mut buf = vec![0u8; 1 << 20];
    let mut done = 0u64;
    while done < size {
        let n = ((size - done) as usize).min(buf.len());
        src.read_exact_at(pos + done, &mut buf[..n])?;
        out.write_all(&buf[..n])?;
        done += n as u64;
    }
    Ok(())
}

#[allow(dead_code)]
fn _assert_types(_: &ExtraBlock, _: &Spill) {}
