//! Port of 7z2606-src/CPP/7zip/Archive/NtfsHandler.cpp: CExtent, Lznt1Dec and CInStream (the
//! random-access stream over a non-resident data attribute: plain runs, sparse runs and LZNT1
//! compression units).
//!
//! The C++ stream keeps a seek position plus `_curRem`; here the stream is positional
//! (`read_at`), so each call recomputes the run that contains `pos` (same boundaries as the
//! sequential C++ code). The 2-entry decompressed-unit cache is kept behind a mutex.

use std::io;
use std::sync::Mutex;
use sz_core::util::get_u16;
use sz_core::{InStream, InStreamRef, SzError};

/// kEmptyExtent: extent without physical clusters (sparse / tail of a compressed unit).
pub const EMPTY_EXTENT: u64 = u64::MAX;

/// CExtent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub virt: u64,
    pub phy: u64,
}

impl Extent {
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.phy == EMPTY_EXTENT
    }
}

/// LZNT_CHUNK_SIZE.
pub const LZNT_CHUNK_SIZE: usize = 1 << 12;

/// Lznt1Dec. `dest` must have room for `dest_len` rounded up to a multiple of
/// `LZNT_CHUNK_SIZE`. Returns the number of decoded bytes (see the C++ comment: less than
/// `dest_len` means error / unavailable input; more than `dest_len` is normal).
pub fn lznt1_dec(dest: &mut [u8], dest_len: usize, src: &[u8]) -> usize {
    let mut dest_size = 0usize;
    let mut s = 0usize;
    let mut src_len = src.len();
    while dest_size < dest_len {
        // we check that last decoded chunk contained (LZNT_CHUNK_SIZE) bytes:
        if src_len < 2 || (dest_size & (LZNT_CHUNK_SIZE - 1)) != 0 {
            break;
        }
        let mut compr_size;
        {
            let v = get_u16(src, s) as usize;
            if v == 0 {
                break; // end_of_stream marker
            }
            // we support only (chunk_size_order == 3) and (chunk_size = 4096)
            if (v & 0x7000) != 0x3000 {
                return 0;
            }
            s += 2;
            src_len -= 2;
            compr_size = (v & 0xFFF) + 1;
            if src_len < compr_size {
                break; // unavailable data
            }
            src_len -= compr_size;
            if (v & 0x8000) == 0 {
                if compr_size != LZNT_CHUNK_SIZE {
                    break;
                }
                if dest.len() < dest_size + compr_size {
                    return dest_size;
                }
                dest[dest_size..dest_size + compr_size].copy_from_slice(&src[s..s + compr_size]);
                s += compr_size;
                dest_size += compr_size;
                continue;
            }
        }
        if dest.len() < dest_size + LZNT_CHUNK_SIZE {
            // caller contract violated (dest smaller than rounded-up size)
            return dest_size;
        }
        // we check that first LZ-symbol is LITERAL
        if compr_size > 1 && (src[s] & 1) != 0 {
            return 0;
        }
        let mut num_dist_bits = 4u32;
        let mut sb_offset = 0usize;
        loop {
            let mut mask = src[s] as u32 | 0x100;
            s += 1;
            compr_size -= 1;
            if compr_size == 0 {
                break; // by LZNT specification : it's allowed case
            }
            loop {
                if (mask & 1) == 0 {
                    if sb_offset >= LZNT_CHUNK_SIZE {
                        return 0;
                    }
                    sb_offset += 1;
                    dest[dest_size] = src[s];
                    dest_size += 1;
                    s += 1;
                    compr_size -= 1;
                } else {
                    if compr_size < 2 {
                        return 0;
                    }
                    compr_size -= 2;
                    let v = get_u16(src, s) as usize;
                    s += 2;
                    // sb_offset >= 1 here: the first symbol of a chunk is a literal.
                    while ((sb_offset.wrapping_sub(1)) >> num_dist_bits) != 0 && num_dist_bits < 16 {
                        num_dist_bits += 1;
                    }
                    let len = (v & (0xFFFF >> num_dist_bits)) + 3;
                    if sb_offset + len > LZNT_CHUNK_SIZE {
                        return 0;
                    }
                    let dist = v >> (16 - num_dist_bits);
                    if dist >= sb_offset {
                        return 0;
                    }
                    let offs = 1 + dist;
                    let from = dest_size - offs;
                    if offs >= len {
                        dest.copy_within(from..from + len, dest_size);
                    } else {
                        for k in 0..len {
                            dest[dest_size + k] = dest[from + k];
                        }
                    }
                    dest_size += len;
                    sb_offset += len;
                }
                mask >>= 1;
                if mask <= 1 || compr_size == 0 {
                    break;
                }
            }
            if compr_size == 0 {
                break;
            }
        }
    }
    dest_size
}

const EMPTY_TAG: u64 = u64::MAX;
/// kNumCacheChunksLog = 1.
const NUM_CACHE_CHUNKS: usize = 2;

struct Cache {
    tags: [u64; NUM_CACHE_CHUNKS],
    in_buf: Vec<u8>,
    out_buf: Vec<u8>,
}

/// CInStream: data of a non-resident attribute.
pub struct NtfsInStream {
    pub size: u64,
    pub initialized_size: u64,
    pub block_size_log: u32,
    /// 0 or 4.
    pub compression_unit: u32,
    pub extents: Vec<Extent>,
    pub stream: InStreamRef,
    pub in_use: bool,
    cache: Option<Mutex<Cache>>,
}

fn data_err(msg: &str) -> io::Error {
    SzError::Data(msg.into()).into()
}

impl NtfsInStream {
    /// Constructor + InitAndSeek.
    pub fn new(
        extents: Vec<Extent>,
        size: u64,
        initialized_size: u64,
        block_size_log: u32,
        compression_unit: u32,
        stream: InStreamRef,
        in_use: bool,
    ) -> Self {
        let cache = if compression_unit != 0 {
            let chunk_size_log = block_size_log + compression_unit;
            let cu_size = 1usize << chunk_size_log;
            Some(Mutex::new(Cache {
                tags: [EMPTY_TAG; NUM_CACHE_CHUNKS],
                in_buf: vec![0u8; cu_size],
                out_buf: vec![0u8; NUM_CACHE_CHUNKS << chunk_size_log],
            }))
        } else {
            None
        };
        NtfsInStream { size, initialized_size, block_size_log, compression_unit, extents, stream, in_use, cache }
    }

    #[inline]
    fn chunk_size_log(&self) -> u32 {
        self.block_size_log + self.compression_unit
    }

    /// Copies from the decompressed-unit cache if `pos` is cached. Returns bytes copied.
    fn try_cache(&self, c: &Cache, pos: u64, buf: &mut [u8]) -> Option<usize> {
        let log = self.chunk_size_log();
        let tag = pos >> log;
        let idx = (tag as usize) & (NUM_CACHE_CHUNKS - 1);
        if c.tags[idx] != tag {
            return None;
        }
        let chunk_size = 1usize << log;
        let offset = (pos as usize) & (chunk_size - 1);
        let cur = (chunk_size - offset).min(buf.len());
        let start = (idx << log) + offset;
        buf[..cur].copy_from_slice(&c.out_buf[start..start + cur]);
        Some(cur)
    }

    /// One `CInStream::Read` call at virtual position `pos` (`pos < initialized_size`,
    /// `buf` non-empty and already bounded).
    fn read_inner(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(c) = &self.cache {
            let g = c.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(n) = self.try_cache(&g, pos, buf) {
                return Ok(n);
            }
        }
        let bsl = self.block_size_log;
        let compr_unit_size = 1u64 << self.compression_unit;
        let virt_block = pos >> bsl;
        let virt_block2 = virt_block & !(compr_unit_size - 1);
        let ext = &self.extents;

        let mut left = 0usize;
        let mut right = ext.len();
        loop {
            let mid = (left + right) / 2;
            if mid == left {
                break;
            }
            if virt_block2 < ext[mid].virt {
                right = mid;
            } else {
                left = mid;
            }
        }

        let mut is_compressed = false;
        let virt_block2_end = virt_block2 + compr_unit_size;
        if self.compression_unit != 0 {
            for e in &ext[left..] {
                if e.virt >= virt_block2_end {
                    break;
                }
                if e.is_empty() {
                    is_compressed = true;
                    break;
                }
            }
        }

        let mut i = left;
        while i + 1 < ext.len() && ext[i + 1].virt <= virt_block {
            i += 1;
        }
        if i + 1 >= ext.len() {
            return Err(data_err("NTFS: position outside of extents"));
        }

        if !is_compressed {
            let e = ext[i];
            if e.is_empty() {
                return Err(data_err("NTFS: sparse extent in uncompressed stream"));
            }
            let phys = (e.phy << bsl) + pos - (e.virt << bsl);
            let mut next = ext[i + 1].virt;
            if next > virt_block2_end {
                next &= !(compr_unit_size - 1);
            }
            next <<= bsl;
            if next > self.size {
                next = self.size;
            }
            let cur_rem = next - pos;
            let n = (buf.len() as u64).min(cur_rem) as usize;
            return self.stream.read_at(phys, &mut buf[..n]);
        }

        let there_are_phy = ext[left..].iter().take_while(|e| e.virt < virt_block2_end).any(|e| !e.is_empty());
        if !there_are_phy {
            // sparse mode
            let cur_rem = (ext[i + 1].virt << bsl) - pos;
            let n = (buf.len() as u64).min(cur_rem) as usize;
            buf[..n].fill(0);
            return Ok(n);
        }

        let cache = self.cache.as_ref().expect("compressed stream has cache");
        let mut g = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = self.try_cache(&g, pos, buf) {
            return Ok(n);
        }
        let c = &mut *g;
        let mut offs = 0usize;
        let mut cur_virt = virt_block2;
        let mut k = left;
        while k < ext.len() {
            let e = ext[k];
            if e.is_empty() {
                break;
            }
            if e.virt >= virt_block2_end {
                return Err(data_err("NTFS: bad compressed unit"));
            }
            let phys = (e.phy + (cur_virt - e.virt)) << bsl;
            let mut num_chunks = ext[k + 1].virt - cur_virt;
            if cur_virt + num_chunks > virt_block2_end {
                num_chunks = virt_block2_end - cur_virt;
            }
            let compressed = (num_chunks as usize) << bsl;
            let dst = &mut c.in_buf[offs..offs + compressed];
            if self.stream.read_full_at(phys, dst)? != compressed {
                return Err(data_err("NTFS: unexpected end of compressed data"));
            }
            cur_virt += num_chunks;
            offs += compressed;
            k += 1;
        }

        let log = self.chunk_size_log();
        let dest_len_max = 1usize << log;
        let mut dest_len = dest_len_max;
        let rem = self.size - (virt_block2 << bsl);
        if (dest_len as u64) > rem {
            dest_len = rem as usize;
        }
        let tag = pos >> log;
        let idx = (tag as usize) & (NUM_CACHE_CHUNKS - 1);
        c.tags[idx] = tag;
        let dest = &mut c.out_buf[idx << log..(idx + 1) << log];
        let res = lznt1_dec(dest, dest_len, &c.in_buf[..offs]);
        if res < dest_len {
            dest[res..dest_len_max].fill(0);
            if self.in_use {
                // we don't want to return any partial decoded data
                c.tags[idx] = EMPTY_TAG;
                return Err(data_err("NTFS: LZNT1 data error"));
            }
        }
        Ok(self.try_cache(c, pos, buf).unwrap_or(0))
    }
}

impl InStream for NtfsInStream {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || pos >= self.size {
            return Ok(0);
        }
        let mut size = (buf.len() as u64).min(self.size - pos) as usize;
        if pos >= self.initialized_size {
            buf[..size].fill(0);
            return Ok(size);
        }
        size = (size as u64).min(self.initialized_size - pos) as usize;
        self.read_inner(pos, &mut buf[..size])
    }
    fn size(&self) -> io::Result<u64> {
        Ok(self.size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lznt1_literals_and_match() {
        // chunk: header (compressed, order 3), flag byte 0b0000_1000 -> 3 literals then a match
        let mut chunk = vec![0x00u8, b'a', b'b', b'c'];
        // match: dist = 2 (offs 3), len = 6 ; numDistBits for sbOffset 3: (2 >> 4) == 0 -> 4 bits
        // v = (dist << 12) | (len - 3)
        let v: u16 = (2 << 12) | 3;
        chunk[0] = 0b0000_1000;
        chunk.extend_from_slice(&v.to_le_bytes());
        let hdr: u16 = 0x8000 | 0x3000 | (chunk.len() as u16 - 1);
        let mut src = hdr.to_le_bytes().to_vec();
        src.extend_from_slice(&chunk);
        let mut dest = vec![0u8; 4096];
        let n = lznt1_dec(&mut dest, 9, &src);
        assert_eq!(n, 9);
        assert_eq!(&dest[..9], b"abcabcabc");
    }

    #[test]
    fn lznt1_uncompressed_chunk() {
        let data: Vec<u8> = (0..4096u32).map(|i| (i * 7) as u8).collect();
        let hdr: u16 = 0x3000 | 0xFFF;
        let mut src = hdr.to_le_bytes().to_vec();
        src.extend_from_slice(&data);
        let mut dest = vec![0u8; 8192];
        assert_eq!(lznt1_dec(&mut dest, 5000, &src), 4096);
        assert_eq!(&dest[..4096], &data[..]);
    }
}
