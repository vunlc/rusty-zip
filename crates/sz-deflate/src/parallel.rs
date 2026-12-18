//! Parallel Deflate compression (new in RustyZip, not in 7-Zip): the pigz technique.
//!
//! The input is cut into chunks; each chunk is encoded independently by the 7-Zip Deflate
//! encoder (`encoder.rs`) with the previous 32 KiB of plaintext as history, and ends with an
//! empty stored block (sync flush) so that the chunk outputs concatenate into one standard
//! Deflate stream. CRC-32 of each chunk is computed by the same worker and combined in order.

use crate::encoder::{Coder, CoderCache, EncSettings};
use crate::props::DeflateProps;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::sync::mpsc;
use sz_core::{CoderProgress, Result, SzError};

/// Deflate history size (the dictionary a chunk may reference).
pub const DICT_SIZE: usize = 1 << 15;
/// Default chunk size for [`compress_parallel`].
pub const DEFAULT_CHUNK_SIZE: usize = 1 << 20;

/// Result of [`compress_parallel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParallelDeflateResult {
    pub in_size: u64,
    pub out_size: u64,
    /// CRC-32 of the input.
    pub crc32: u32,
}

thread_local! {
    /// Encoder buffers kept per worker thread between chunks.
    static CACHE: RefCell<Option<CoderCache>> = const { RefCell::new(None) };
}

/// Encodes `data` as Deflate blocks, using `dict` (the plaintext preceding `data`; only the
/// last 32 KiB are used) as match history. If `is_last`, the final block has BFINAL set;
/// otherwise the output ends with an empty stored block (byte aligned), so that outputs of
/// consecutive chunks can be concatenated.
pub fn compress_chunk(dict: &[u8], data: &[u8], is_last: bool, props: &DeflateProps) -> Vec<u8> {
    let dict = &dict[dict.len().saturating_sub(DICT_SIZE)..];
    let settings = EncSettings::from_props(props, false);
    let mut buf = Vec::with_capacity(dict.len() + data.len());
    buf.extend_from_slice(dict);
    buf.extend_from_slice(data);
    let cache = CACHE.with(|c| c.borrow_mut().take()).unwrap_or_default();
    let mut coder = Coder::new(&settings, false, None, Some(buf), cache).expect("deflate encoder allocation");
    coder.init_match_finder();
    coder.skip_history(dict.len() as u32);
    coder.code(is_last, |_, _| Ok(())).expect("in-memory deflate encoding cannot fail");
    let w = &mut coder.out;
    if !is_last {
        // sync flush: empty non-final stored block
        w.write_bits(0, 1);
        w.write_bits(0, 2);
        w.flush_byte();
        w.write_bytes(&[0x00, 0x00, 0xFF, 0xFF]);
    } else {
        w.flush_byte();
    }
    let out = std::mem::take(&mut w.out);
    let cache = coder.into_cache();
    CACHE.with(|c| *c.borrow_mut() = Some(cache));
    out
}

fn read_full(input: &mut dyn Read, n: usize) -> std::io::Result<Vec<u8>> {
    let mut v = vec![0u8; n];
    let mut got = 0;
    while got < n {
        match input.read(&mut v[got..]) {
            Ok(0) => break,
            Ok(k) => got += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    v.truncate(got);
    Ok(v)
}

struct ChunkOut {
    index: u64,
    data: Vec<u8>,
    crc: u32,
    len: u64,
}

/// Compresses `input` to a single raw Deflate stream on `threads` workers.
///
/// Reads chunks of `chunk_size` bytes (0 = [`DEFAULT_CHUNK_SIZE`]); at most about
/// `2 * threads` chunks are in flight, outputs are written in order. Returns sizes and the
/// CRC-32 of the input.
pub fn compress_parallel(
    input: &mut dyn Read,
    output: &mut dyn Write,
    props: &DeflateProps,
    threads: usize,
    chunk_size: usize,
    progress: Option<&dyn CoderProgress>,
) -> Result<ParallelDeflateResult> {
    let threads = threads.max(1);
    let chunk_size = if chunk_size == 0 { DEFAULT_CHUNK_SIZE } else { chunk_size };
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .thread_name(|i| format!("deflate-mt-{i}"))
        .build()
        .map_err(|e| SzError::Other(format!("thread pool: {e}")))?;
    let max_in_flight = (threads * 2).max(2) as u64;
    let props = *props;

    let (tx, rx) = mpsc::channel::<ChunkOut>();
    let mut reorder: BTreeMap<u64, ChunkOut> = BTreeMap::new();
    let mut next_submit: u64 = 0;
    let mut next_write: u64 = 0;
    let mut res = ParallelDeflateResult { in_size: 0, out_size: 0, crc32: 0 };

    let mut write_ready = |reorder: &mut BTreeMap<u64, ChunkOut>, next_write: &mut u64, res: &mut ParallelDeflateResult| -> Result<()> {
        while let Some(c) = reorder.remove(next_write) {
            output.write_all(&c.data)?;
            res.crc32 = sz_hash::crc32_combine(res.crc32, c.crc, c.len);
            res.in_size += c.len;
            res.out_size += c.data.len() as u64;
            *next_write += 1;
            if let Some(p) = progress {
                p.progress(res.in_size, res.out_size)?;
            }
        }
        Ok(())
    };

    let mut tail: Vec<u8> = Vec::new(); // last <= 32 KiB of plaintext submitted so far
    let mut cur = read_full(input, chunk_size)?;
    loop {
        let next = if cur.len() < chunk_size { Vec::new() } else { read_full(input, chunk_size)? };
        let is_last = next.is_empty();

        while next_submit - next_write >= max_in_flight {
            let c = rx.recv().map_err(|_| SzError::Other("deflate worker failed".into()))?;
            reorder.insert(c.index, c);
            write_ready(&mut reorder, &mut next_write, &mut res)?;
        }

        let dict = std::mem::take(&mut tail);
        // new tail = last 32 KiB of (dict ++ cur)
        if cur.len() >= DICT_SIZE {
            tail.extend_from_slice(&cur[cur.len() - DICT_SIZE..]);
        } else {
            let keep = (DICT_SIZE - cur.len()).min(dict.len());
            tail.extend_from_slice(&dict[dict.len() - keep..]);
            tail.extend_from_slice(&cur);
        }
        let index = next_submit;
        next_submit += 1;
        let tx = tx.clone();
        let data = std::mem::take(&mut cur);
        pool.spawn(move || {
            let out = compress_chunk(&dict, &data, is_last, &props);
            let crc = sz_hash::crc32_update(0, &data);
            let _ = tx.send(ChunkOut { index, data: out, crc, len: data.len() as u64 });
        });
        if is_last {
            break;
        }
        cur = next;
    }
    drop(tx);
    while next_write < next_submit {
        let c = rx.recv().map_err(|_| SzError::Other("deflate worker failed".into()))?;
        reorder.insert(c.index, c);
        write_ready(&mut reorder, &mut next_write, &mut res)?;
    }
    Ok(res)
}
