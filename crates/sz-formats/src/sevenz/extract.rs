//! Port of 7z2606-src/CPP/7zip/Archive/7z/7zExtract.cpp: CFolderOutStream and
//! CHandler::Extract.
//!
//! Beyond 7-Zip: when the callback allows it, independent folders (solid blocks) are decoded
//! in parallel on a rayon pool sized by the thread count and the decoder memory limit.

use super::decode::{DecodeParams, FolderDecoder};
use super::header::{K_BZIP2, K_LZMA, K_LZMA2, K_PPMD};
use super::input::CryptoVars;
use super::item::{DbEx, NUM_NO_INDEX};
use crate::common::crc::crc32_update;
use std::io::{self, Write};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use sz_core::codec::CoderProgress;
use sz_core::stream::InStreamRef;
use sz_core::util::get_u32;
use sz_core::{AskMode, ExtractCallback, OpResult, Result, SzError};

/// CFolderOutStream.
pub(crate) struct FolderOutStream<'a> {
    db: &'a DbEx,
    cb: &'a dyn ExtractCallback,
    test_mode: bool,
    check_crc: bool,
    encrypted: bool,
    file_is_open: bool,
    calc_crc: bool,
    crc: u32,
    rem: u64,
    indexes: Option<&'a [u32]>,
    num_files: usize,
    file_index: u32,
    stream: Option<Box<dyn Write + Send>>,
    pub extra_write_was_cut: bool,
}

impl<'a> FolderOutStream<'a> {
    pub fn new(db: &'a DbEx, cb: &'a dyn ExtractCallback, test_mode: bool, check_crc: bool) -> Self {
        FolderOutStream {
            db,
            cb,
            test_mode,
            check_crc,
            encrypted: false,
            file_is_open: false,
            calc_crc: false,
            crc: 0,
            rem: 0,
            indexes: None,
            num_files: 0,
            file_index: 0,
            stream: None,
            extra_write_was_cut: false,
        }
    }

    pub fn init(&mut self, start_index: u32, indexes: Option<&'a [u32]>, num_files: usize, encrypted: bool) -> Result<()> {
        self.file_index = start_index;
        self.indexes = indexes;
        self.num_files = num_files;
        self.file_is_open = false;
        self.extra_write_was_cut = false;
        self.encrypted = encrypted;
        self.process_empty_files()
    }

    pub fn was_writing_finished(&self) -> bool {
        self.num_files == 0
    }

    fn open_file(&mut self, is_corrupted: bool) -> Result<()> {
        let fi = &self.db.files[self.file_index as usize];
        let next = match self.indexes {
            Some(ix) => ix[0],
            None => self.file_index,
        };
        let mut ask = if self.file_index == next { if self.test_mode { AskMode::Test } else { AskMode::Extract } } else { AskMode::Skip };
        let anti = self.db.is_item_anti(self.file_index as usize);
        if is_corrupted && ask == AskMode::Extract && !anti && !fi.is_dir {
            ask = AskMode::Test;
        }
        let stream = self.cb.get_stream(self.file_index, ask)?;
        self.crc = 0;
        self.calc_crc = self.check_crc && fi.crc_defined && !fi.is_dir;
        self.file_is_open = true;
        self.rem = fi.size;
        if ask == AskMode::Extract && stream.is_none() && !anti && !fi.is_dir {
            ask = AskMode::Skip;
        }
        self.stream = stream;
        self.cb.prepare(self.file_index, ask)
    }

    fn close_file_and_set_result(&mut self, res: OpResult) -> Result<()> {
        if let Some(mut s) = self.stream.take() {
            let r = s.flush();
            drop(s);
            r?;
        }
        self.file_is_open = false;
        match self.indexes {
            None => self.num_files -= 1,
            Some(ix) => {
                if ix[0] == self.file_index {
                    self.indexes = Some(&ix[1..]);
                    self.num_files -= 1;
                }
            }
        }
        let idx = self.file_index;
        self.file_index += 1;
        self.cb.set_operation_result(idx, res, self.encrypted)
    }

    fn close_file(&mut self) -> Result<()> {
        let fi = &self.db.files[self.file_index as usize];
        let ok = !self.calc_crc || fi.crc == self.crc;
        self.close_file_and_set_result(if ok { OpResult::Ok } else { OpResult::CrcError })
    }

    fn process_empty_files(&mut self) -> Result<()> {
        while self.num_files != 0 && self.db.files[self.file_index as usize].size == 0 {
            self.open_file(false)?;
            self.close_file()?;
        }
        Ok(())
    }

    /// FlushCorrupted.
    pub fn flush_corrupted(&mut self, res: OpResult) -> Result<()> {
        while self.num_files != 0 {
            if self.file_is_open {
                self.close_file_and_set_result(res)?;
            } else {
                self.open_file(true)?;
            }
        }
        Ok(())
    }

    fn write_impl(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            if self.file_is_open {
                let cur = (data.len() as u64).min(self.rem) as usize;
                let chunk = &data[..cur];
                let res = match self.stream.as_mut() {
                    Some(s) => s.write_all(chunk),
                    None => Ok(()),
                };
                if self.calc_crc {
                    self.crc = crc32_update(self.crc, chunk);
                }
                data = &data[cur..];
                self.rem -= cur as u64;
                if self.rem == 0 {
                    self.close_file()?;
                    self.process_empty_files()?;
                }
                res?;
                if cur == 0 {
                    break;
                }
                continue;
            }
            self.process_empty_files()?;
            if self.num_files == 0 {
                // k_My_HRESULT_WritingWasCut: the decoder produced more data than the files hold.
                self.extra_write_was_cut = true;
                return Ok(());
            }
            self.open_file(false)?;
        }
        Ok(())
    }
}

impl Write for FolderOutStream<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.write_impl(data).map_err(io::Error::from)?;
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Maps a folder decoding result to the op result for the remaining files, like
/// CHandler::Extract. `Err` = fatal error.
fn finish_folder(fos: &mut FolderOutStream, res: Result<bool>) -> Result<()> {
    match res {
        Ok(data_after_end) => {
            if data_after_end {
                let r = if fos.was_writing_finished() { OpResult::DataAfterEnd } else { OpResult::DataError };
                return fos.flush_corrupted(r);
            }
            fos.flush_corrupted(OpResult::DataError)
        }
        Err(e) => {
            let op = match &e {
                SzError::Unsupported(_) => OpResult::UnsupportedMethod,
                SzError::WrongPassword => OpResult::WrongPassword,
                SzError::Data(_) | SzError::Crc | SzError::UnexpectedEnd | SzError::Headers(_) => OpResult::DataError,
                _ => {
                    // fatal (IO, abort, out of memory...): 7-Zip's catch(...) path
                    let _ = fos.flush_corrupted(OpResult::DataError);
                    return Err(e);
                }
            };
            fos.flush_corrupted(op)
        }
    }
}

/// CLocalProgress for the sequential path: reports the absolute unpacked position.
struct SeqProgress<'a> {
    cb: &'a dyn ExtractCallback,
    base: u64,
}

impl CoderProgress for SeqProgress<'_> {
    fn progress(&self, _in_size: u64, out_size: u64) -> Result<()> {
        self.cb.set_completed(self.base + out_size)
    }
}

/// Progress for parallel jobs: adds deltas.
struct ParProgress<'a> {
    cb: &'a dyn ExtractCallback,
    last: AtomicU64,
    abort: &'a AtomicBool,
}

impl CoderProgress for ParProgress<'_> {
    fn progress(&self, _in_size: u64, out_size: u64) -> Result<()> {
        if self.abort.load(Ordering::Relaxed) {
            return Err(SzError::Aborted);
        }
        let prev = self.last.swap(out_size, Ordering::Relaxed);
        if out_size > prev {
            self.cb.add_completed(out_size - prev)?;
        }
        Ok(())
    }
}

/// One step of the extraction loop: a run of files of one folder (or empty files).
struct Job {
    folder: u32,
    start_file: u32,
    /// Range in `indices` (None in all-files mode).
    idx: Option<(usize, usize)>,
    num_files: usize,
    unpacked: u64,
}

/// Settings of CHandler used by Extract.
pub(crate) struct ExtractEnv<'a> {
    pub db: &'a DbEx,
    pub stream: &'a InStreamRef,
    pub num_threads: u32,
    pub mem_usage: u64,
    pub check_crc: bool,
}

/// Rough decoder memory need of a folder (dictionaries / model sizes).
fn folder_mem(db: &DbEx, folder: usize) -> u64 {
    let Ok(f) = db.folders.parse_folder_ex(folder) else { return 1 << 20 };
    let mut total = 1u64 << 20;
    for c in &f.coders {
        total += match c.method_id {
            K_LZMA if c.props.len() >= 5 => get_u32(&c.props, 1) as u64,
            K_LZMA2 if !c.props.is_empty() => {
                let p = c.props[0] as u32;
                if p >= 40 { 0xFFFF_FFFF } else { ((2 | (p & 1)) as u64) << (p / 2 + 11) }
            }
            K_PPMD if c.props.len() >= 5 => get_u32(&c.props, 1) as u64,
            K_BZIP2 => 10 << 20,
            _ => 1 << 20,
        };
    }
    total
}

pub(crate) fn extract(env: &ExtractEnv, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
    let db = env.db;
    let all = indices.is_none();
    let num_items = match indices {
        Some(ix) => ix.len(),
        None => db.files.len(),
    };
    if num_items == 0 {
        return Ok(());
    }
    let file_at = |i: usize| -> u32 {
        match indices {
            Some(ix) => ix[i],
            None => i as u32,
        }
    };
    for i in 0..num_items {
        if file_at(i) as usize >= db.files.len() {
            return Err(SzError::InvalidArg("item index".into()));
        }
    }

    // importantTotalUnpacked
    let mut total = 0u64;
    {
        let mut prev_folder = NUM_NO_INDEX;
        let mut next_file = 0u32;
        for i in 0..num_items {
            let fi = file_at(i);
            let folder = db.file_index_to_folder_index_map[fi as usize];
            if folder == NUM_NO_INDEX {
                continue;
            }
            if folder != prev_folder || fi < next_file {
                next_file = db.folder_start_file_index[folder as usize];
            }
            for index in next_file..=fi {
                total += db.files[index as usize].size;
            }
            next_file = fi + 1;
            prev_folder = folder;
        }
    }
    cb.set_total(total);

    // Split into jobs exactly like the extraction loop.
    let mut jobs = Vec::new();
    let mut i = 0usize;
    while i < num_items {
        let mut file_index = file_at(i);
        let folder = db.file_index_to_folder_index_map[file_index as usize];
        let mut num_solid = 1usize;
        let mut unpacked = 0u64;
        if folder != NUM_NO_INDEX {
            let mut next_file = file_index + 1;
            file_index = db.folder_start_file_index[folder as usize];
            let mut k = i + 1;
            while k < num_items {
                let f2 = file_at(k);
                if db.file_index_to_folder_index_map[f2 as usize] != folder || f2 < next_file {
                    break;
                }
                next_file = f2 + 1;
                k += 1;
            }
            num_solid = k - i;
            for k in file_index..next_file {
                unpacked += db.files[k as usize].size;
            }
        }
        jobs.push(Job {
            folder,
            start_file: file_index,
            idx: if all { None } else { Some((i, i + num_solid)) },
            num_files: num_solid,
            unpacked,
        });
        i += num_solid;
    }

    let num_threads = env.num_threads.max(1);
    let folder_jobs = jobs.iter().filter(|j| j.folder != NUM_NO_INDEX).count();
    let parallel = cb.allow_parallel() && num_threads > 1 && folder_jobs >= 2;
    let password_cache: Mutex<Option<String>> = Mutex::new(None);
    let get_password = || -> Result<String> {
        let mut g = password_cache.lock().map_err(|_| SzError::Other("lock".into()))?;
        if let Some(p) = g.as_ref() {
            return Ok(p.clone());
        }
        let p = cb.password()?;
        *g = Some(p.clone());
        Ok(p)
    };

    if !parallel {
        let params = DecodeParams { get_password: Some(&get_password), mt_mode: true, num_threads, mem_usage: env.mem_usage };
        let mut decoder = FolderDecoder::new();
        let mut done = 0u64;
        for job in &jobs {
            cb.set_completed(done)?;
            run_job(env, job, indices, test, cb, &mut decoder, &params, Some(&SeqProgress { cb, base: done }))?;
            done += job.unpacked;
        }
        cb.set_completed(done)?;
        return Ok(());
    }

    // Parallel folders.
    let max_mem = jobs.iter().filter(|j| j.folder != NUM_NO_INDEX).map(|j| folder_mem(db, j.folder as usize)).max().unwrap_or(1 << 20);
    let by_mem = (env.mem_usage / max_mem.max(1)).max(1);
    let workers = (num_threads as u64).min(by_mem).min(folder_jobs as u64).max(1) as usize;
    let dec_threads = (num_threads as usize / workers).max(1) as u32;
    let params = DecodeParams {
        get_password: Some(&get_password),
        mt_mode: dec_threads > 1,
        num_threads: dec_threads,
        mem_usage: env.mem_usage / workers as u64,
    };
    let abort = AtomicBool::new(false);
    let first_err: Mutex<Option<SzError>> = Mutex::new(None);
    let pool = rayon::ThreadPoolBuilder::new().num_threads(workers).build().map_err(|e| SzError::Other(e.to_string()))?;
    // Biggest folders first for better load balance.
    let mut order: Vec<usize> = (0..jobs.len()).collect();
    order.sort_by(|&a, &b| jobs[b].unpacked.cmp(&jobs[a].unpacked));
    pool.install(|| {
        use rayon::prelude::*;
        order.par_iter().for_each_init(FolderDecoder::new, |decoder, &ji| {
            if abort.load(Ordering::Relaxed) {
                return;
            }
            let job = &jobs[ji];
            let prog = ParProgress { cb, last: AtomicU64::new(0), abort: &abort };
            let r = run_job(env, job, indices, test, cb, decoder, &params, Some(&prog));
            if r.is_ok() {
                let last = prog.last.load(Ordering::Relaxed);
                if job.unpacked > last {
                    let _ = cb.add_completed(job.unpacked - last);
                }
            }
            if let Err(e) = r {
                abort.store(true, Ordering::Relaxed);
                if let Ok(mut g) = first_err.lock()
                    && (g.is_none() || matches!(g.as_ref(), Some(SzError::Aborted)))
                {
                    *g = Some(e);
                }
            }
        });
    });
    if let Some(e) = first_err.into_inner().ok().flatten() {
        return Err(e);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_job(
    env: &ExtractEnv,
    job: &Job,
    indices: Option<&[u32]>,
    test: bool,
    cb: &dyn ExtractCallback,
    decoder: &mut FolderDecoder,
    params: &DecodeParams,
    progress: Option<&dyn CoderProgress>,
) -> Result<()> {
    let db = env.db;
    let mut fos = FolderOutStream::new(db, cb, test, env.check_crc);
    let ix = job.idx.map(|(a, b)| &indices.unwrap()[a..b]);
    let encrypted =
        job.folder != NUM_NO_INDEX && db.folders.parse_folder_ex(job.folder as usize).map(|f| f.is_encrypted()).unwrap_or(false);
    fos.init(job.start_file, ix, job.num_files, encrypted)?;
    if fos.was_writing_finished() {
        return Ok(());
    }
    if job.folder == NUM_NO_INDEX {
        return Err(SzError::Other("7z: file without folder".into()));
    }
    let mut crypto = CryptoVars::default();
    let folder_size = db.folders.folder_unpack_size(job.folder as usize);
    let res = if job.unpacked < folder_size {
        // Partial unpack (fullUnpack = false): stop decoding after the last requested file.
        let mut cut = CutWriter { inner: &mut fos, rem: job.unpacked };
        let r = decoder.decode(
            env.stream,
            db.arc_info.data_start_position,
            &db.folders,
            job.folder as usize,
            &mut cut,
            progress,
            params,
            &mut crypto,
        );
        match r {
            Err(e) if super::mixer::is_cut(&e) => Ok(false),
            Ok(_) => Ok(false),
            r => r,
        }
    } else {
        decoder.decode(
            env.stream,
            db.arc_info.data_start_position,
            &db.folders,
            job.folder as usize,
            &mut fos,
            progress,
            params,
            &mut crypto,
        )
    };
    finish_folder(&mut fos, res)
}

/// Stops the decoder (WritingWasCut) once the needed prefix of a folder was written.
struct CutWriter<'a, 'b> {
    inner: &'a mut FolderOutStream<'b>,
    rem: u64,
}

impl Write for CutWriter<'_, '_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.rem == 0 {
            return Err(super::mixer::broken_pipe());
        }
        let n = (data.len() as u64).min(self.rem) as usize;
        self.inner.write_impl(&data[..n]).map_err(io::Error::from)?;
        self.rem -= n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
