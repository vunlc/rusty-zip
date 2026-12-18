//! Port of the parts of 7z2606-src/C/LzFind.c (and LzHash.h) used by the Deflate encoder:
//! `CMatchFinder` with `numHashBytes = 3`, the `Bt3Zip` / `Hc3Zip` match finders and their
//! `Skip` functions, stream and direct-input modes, block moves and normalization.
//!
//! Private to sz-deflate: sz-lzfind did not yet provide the match finder when the encoder was
//! written. Behaviour (matches found, positions, limits) is identical to LzFind.c, which the
//! encoder byte-identity tests against reference 7zz rely on.

use std::io::Read;

const K_BLOCK_MOVE_ALIGN: usize = 1 << 7;
const K_BLOCK_SIZE_ALIGN: u32 = 1 << 16;
const K_BLOCK_SIZE_RESERVE_MIN: u32 = 1 << 24;
const K_EMPTY_HASH_VALUE: u32 = 0;
const K_MAX_VAL_FOR_NORMALIZE: u32 = 0;
const NUM_HASH_BYTES: u32 = 3;
/// HASH_ZIP_CALC produces 16-bit values; MatchFinder_GetHashMask gives 0xFFFF for
/// historySize <= 64 KiB with numHashBytes = 3 (and fixedHashSize = 0 since numHashBytes_Min = 3).
const HASH_SIZE: usize = 1 << 16;

static CRC: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut r = i as u32;
        let mut j = 0;
        while j < 8 {
            r = (r >> 1) ^ (0xEDB88320 & 0u32.wrapping_sub(r & 1));
            j += 1;
        }
        t[i] = r;
        i += 1;
    }
    t
};

/// The heap buffers of a [`MatchFinder`], kept between encoder runs (7-Zip keeps the
/// `CMatchFinder` allocation of a `CCoder` across `Code` calls: MatchFinder_Create reuses the
/// buffers when the sizes are unchanged).
#[derive(Default)]
pub struct MfBufs {
    buf: Vec<u8>,
    hash: Vec<u32>,
    son: Vec<u32>,
}

pub struct MatchFinder<'a> {
    /// bufBase (stream mode) or the whole input (direct mode).
    buf: Vec<u8>,
    /// `buffer - bufBase`
    buffer: usize,
    pos: u32,
    pos_limit: u32,
    stream_pos: u32,
    len_limit: u32,
    cyclic_buffer_pos: u32,
    cyclic_buffer_size: u32,
    stream_end_was_reached: bool,
    #[allow(dead_code)] // kept as in CMatchFinder; the encoder selects Bt3Zip/Hc3Zip itself
    pub bt_mode: bool,
    direct_input: bool,
    direct_input_rem: usize,
    match_max_len: u32,
    hash: Vec<u32>,
    son: Vec<u32>,
    pub cut_value: u32,
    stream: Option<&'a mut dyn Read>,
    block_size: u32,
    keep_size_before: u32,
    keep_size_after: u32,
    history_size: u32,
    pub result: Option<std::io::Error>,
}

#[inline(always)]
fn hash_zip(cur: &[u8]) -> usize {
    (((cur[2] as u32) | ((cur[0] as u32) << 8)) ^ CRC[cur[1] as usize]) as usize & 0xFFFF
}

impl<'a> MatchFinder<'a> {
    /// MatchFinder_Construct + MatchFinder_Create (stream mode when `stream` is Some,
    /// direct input over `direct` otherwise). Buffers of `reuse` are used when their sizes fit
    /// (their contents need no clearing: `init` clears the hash table, and the window and `son`
    /// entries are always written before they are read, as in LzFind.c).
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        stream: Option<&'a mut dyn Read>,
        direct: Option<Vec<u8>>,
        reuse: MfBufs,
        bt_mode: bool,
        history_size: u32,
        keep_add_buffer_before: u32,
        match_max_len: u32,
        keep_add_buffer_after: u32,
    ) -> Option<Self> {
        let keep_size_before = history_size + keep_add_buffer_before + 1;
        let mut kaa = keep_add_buffer_after + match_max_len;
        if kaa < NUM_HASH_BYTES {
            kaa = NUM_HASH_BYTES;
        }
        let keep_size_after = kaa;
        let direct_input = direct.is_some();
        let MfBufs { buf: old_buf, mut hash, mut son } = reuse;
        let (buf, block_size, direct_input_rem) = match direct {
            Some(v) => {
                let n = v.len();
                (v, 0, n)
            }
            None => {
                let bs = get_block_size(keep_size_before, keep_size_after, history_size);
                if bs == 0 {
                    return None;
                }
                let buf = if old_buf.len() == bs as usize { old_buf } else { vec![0u8; bs as usize] };
                (buf, bs, 0)
            }
        };
        let cyclic_buffer_size = history_size + 1;
        let num_sons = (cyclic_buffer_size as usize) << (bt_mode as usize);
        if hash.len() != HASH_SIZE {
            hash = vec![0u32; HASH_SIZE];
        }
        if son.len() != num_sons {
            son = vec![0u32; num_sons];
        }
        Some(MatchFinder {
            buf,
            buffer: 0,
            pos: 0,
            pos_limit: 0,
            stream_pos: 0,
            len_limit: 0,
            cyclic_buffer_pos: 0,
            cyclic_buffer_size,
            stream_end_was_reached: false,
            bt_mode,
            direct_input,
            direct_input_rem,
            match_max_len,
            hash,
            son,
            cut_value: 32,
            stream,
            block_size,
            keep_size_before,
            keep_size_after,
            history_size,
            result: None,
        })
    }

    /// Returns the buffers for reuse by a later `create` (the window only in stream mode).
    pub fn into_bufs(self) -> MfBufs {
        let buf = if self.direct_input { Vec::new() } else { self.buf };
        MfBufs { buf, hash: self.hash, son: self.son }
    }

    #[inline(always)]
    pub fn num_available_bytes(&self) -> u32 {
        self.stream_pos.wrapping_sub(self.pos)
    }

    /// Inline_MatchFinder_GetPointerToCurrentPos, as an index into `data()`.
    #[inline(always)]
    pub fn cur_index(&self) -> usize {
        self.buffer
    }

    #[inline(always)]
    pub fn data(&self) -> &[u8] {
        &self.buf
    }

    fn read_block(&mut self) {
        if self.stream_end_was_reached || self.result.is_some() {
            return;
        }
        if self.direct_input {
            let mut cur_size = 0xFFFF_FFFFu32 - self.num_available_bytes();
            if cur_size as usize > self.direct_input_rem {
                cur_size = self.direct_input_rem as u32;
            }
            self.stream_pos = self.stream_pos.wrapping_add(cur_size);
            self.direct_input_rem -= cur_size as usize;
            if self.direct_input_rem == 0 {
                self.stream_end_was_reached = true;
            }
            return;
        }
        loop {
            let dest = self.buffer + self.num_available_bytes() as usize;
            let size = self.block_size as usize - dest;
            if size == 0 {
                return;
            }
            let stream = self.stream.as_mut().expect("stream");
            let n = loop {
                match stream.read(&mut self.buf[dest..dest + size]) {
                    Ok(n) => break n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        self.result = Some(e);
                        return;
                    }
                }
            };
            if n == 0 {
                self.stream_end_was_reached = true;
                return;
            }
            self.stream_pos = self.stream_pos.wrapping_add(n as u32);
            if self.num_available_bytes() > self.keep_size_after {
                return;
            }
        }
    }

    fn move_block(&mut self) {
        let offset = self.buffer - self.keep_size_before as usize;
        let keep_before = (offset & (K_BLOCK_MOVE_ALIGN - 1)) + self.keep_size_before as usize;
        let src = offset & !(K_BLOCK_MOVE_ALIGN - 1);
        let n = keep_before + self.num_available_bytes() as usize;
        self.buf.copy_within(src..src + n, 0);
        self.buffer = keep_before;
    }

    fn need_move(&self) -> bool {
        if self.direct_input || self.stream_end_was_reached || self.result.is_some() {
            return false;
        }
        self.block_size as usize - self.buffer <= self.keep_size_after as usize
    }

    fn set_limits(&mut self) {
        let mut n = K_MAX_VAL_FOR_NORMALIZE.wrapping_sub(self.pos);
        if n == 0 {
            n = u32::MAX;
        }
        let k = self.cyclic_buffer_size - self.cyclic_buffer_pos;
        if k < n {
            n = k;
        }
        let mut k = self.num_available_bytes();
        {
            let ksa = self.keep_size_after;
            let mut mm = self.match_max_len;
            if k > ksa {
                k -= ksa;
            } else if k >= mm {
                k -= mm;
                k += 1;
            } else {
                mm = k;
                if k != 0 {
                    k = 1;
                }
            }
            self.len_limit = mm;
        }
        if k < n {
            n = k;
        }
        self.pos_limit = self.pos.wrapping_add(n);
    }

    /// MatchFinder_Init.
    pub fn init(&mut self) {
        self.hash.fill(K_EMPTY_HASH_VALUE);
        if !self.direct_input {
            self.buffer = 0;
        }
        self.pos = 1;
        self.stream_pos = 1;
        self.result = None;
        self.stream_end_was_reached = false;
        self.read_block();
        self.cyclic_buffer_pos = self.pos;
        self.set_limits();
    }

    #[cold]
    fn check_limits(&mut self) {
        if self.keep_size_after == self.num_available_bytes() {
            if self.need_move() {
                self.move_block();
            }
            self.read_block();
        }
        if self.pos == K_MAX_VAL_FOR_NORMALIZE && self.num_available_bytes() >= NUM_HASH_BYTES {
            let sub_value = self.pos.wrapping_sub(self.history_size).wrapping_sub(1);
            self.pos = self.pos.wrapping_sub(sub_value);
            self.stream_pos = self.stream_pos.wrapping_sub(sub_value);
            normalize3(sub_value, &mut self.hash);
            normalize3(sub_value, &mut self.son);
        }
        if self.cyclic_buffer_pos == self.cyclic_buffer_size {
            self.cyclic_buffer_pos = 0;
        }
        self.set_limits();
    }

    #[inline(always)]
    fn move_pos(&mut self) {
        self.cyclic_buffer_pos += 1;
        self.buffer += 1;
        self.pos = self.pos.wrapping_add(1);
        if self.pos == self.pos_limit {
            self.check_limits();
        }
    }

    /// Bt3Zip_MatchFinder_GetMatches. Writes (len, dist-1) pairs; returns the count of u32 written.
    pub fn bt3zip_get_matches(&mut self, distances: &mut [u32]) -> usize {
        let len_limit = self.len_limit;
        if len_limit < 3 {
            self.move_pos();
            return 0;
        }
        let cur = self.buffer;
        let hv = hash_zip(&self.buf[cur..cur + 3]);
        debug_assert!(hv < self.hash.len());
        let cur_match = self.hash[hv];
        self.hash[hv] = self.pos;
        // SAFETY: lenLimit >= 3 bytes are available after `cur` (MatchFinder_SetLimits) and the
        // window keeps `cyclicBufferSize` bytes of history before `cur`.
        let n = unsafe {
            get_matches_spec1(
                len_limit,
                cur_match,
                self.pos,
                &self.buf,
                cur,
                &mut self.son,
                self.cyclic_buffer_pos as usize,
                self.cyclic_buffer_size,
                self.cut_value,
                distances,
                2,
            )
        };
        self.move_pos();
        n
    }

    /// Hc3Zip_MatchFinder_GetMatches.
    pub fn hc3zip_get_matches(&mut self, distances: &mut [u32]) -> usize {
        let len_limit = self.len_limit;
        if len_limit < 3 {
            self.move_pos();
            return 0;
        }
        let cur = self.buffer;
        let hv = hash_zip(&self.buf[cur..cur + 3]);
        debug_assert!(hv < self.hash.len());
        let cur_match = self.hash[hv];
        self.hash[hv] = self.pos;
        // SAFETY: as for bt3zip_get_matches.
        let n = unsafe {
            hc_get_matches_spec(
                len_limit as usize,
                cur_match,
                self.pos,
                &self.buf,
                cur,
                &mut self.son,
                self.cyclic_buffer_pos as usize,
                self.cyclic_buffer_size,
                self.cut_value,
                distances,
                2,
            )
        };
        self.move_pos();
        n
    }

    /// Bt3Zip_MatchFinder_Skip.
    pub fn bt3zip_skip(&mut self, mut num: u32) {
        while num != 0 {
            let len_limit = self.len_limit;
            if len_limit < 3 {
                self.move_pos();
                num -= 1;
                continue;
            }
            let cur = self.buffer;
            let hv = hash_zip(&self.buf[cur..cur + 3]);
            debug_assert!(hv < self.hash.len());
            let cur_match = self.hash[hv];
            self.hash[hv] = self.pos;
            // SAFETY: as for bt3zip_get_matches.
            unsafe {
                skip_matches_spec(
                    len_limit,
                    cur_match,
                    self.pos,
                    &self.buf,
                    cur,
                    &mut self.son,
                    self.cyclic_buffer_pos as usize,
                    self.cyclic_buffer_size,
                    self.cut_value,
                )
            };
            self.move_pos();
            num -= 1;
        }
    }

    /// Hc3Zip_MatchFinder_Skip.
    pub fn hc3zip_skip(&mut self, mut num: u32) {
        while num != 0 {
            if self.len_limit < 3 {
                self.move_pos();
                num -= 1;
                continue;
            }
            let mut pos = self.pos;
            let mut num2 = num;
            {
                let rem = self.pos_limit.wrapping_sub(pos);
                if num2 >= rem {
                    num2 = rem;
                }
            }
            num -= num2;
            let cyc_pos = self.cyclic_buffer_pos as usize;
            self.cyclic_buffer_pos += num2;
            let mut cur = self.buffer;
            let mut s = cyc_pos;
            while num2 != 0 {
                let hv = hash_zip(&self.buf[cur..cur + 3]);
                debug_assert!(hv < self.hash.len());
                let cur_match = self.hash[hv];
                self.hash[hv] = pos;
                cur += 1;
                pos = pos.wrapping_add(1);
                self.son[s] = cur_match;
                s += 1;
                num2 -= 1;
            }
            self.buffer = cur;
            self.pos = pos;
            if pos == self.pos_limit {
                self.check_limits();
            }
        }
    }
}

fn get_block_size(keep_size_before: u32, keep_size_after: u32, history_size: u32) -> u32 {
    let mut block_size = keep_size_before.wrapping_add(keep_size_after);
    if keep_size_before < history_size || block_size < keep_size_before {
        return 0;
    }
    let k_block_size_max = 0u32.wrapping_sub(K_BLOCK_SIZE_ALIGN);
    let rem = k_block_size_max.wrapping_sub(block_size);
    let reserve =
        (block_size >> (if block_size < (1u32 << 30) { 1 } else { 2 })) + (1 << 12) + K_BLOCK_MOVE_ALIGN as u32 + K_BLOCK_SIZE_ALIGN;
    if block_size >= k_block_size_max || rem < K_BLOCK_SIZE_RESERVE_MIN {
        return 0;
    }
    if reserve >= rem {
        block_size = k_block_size_max;
    } else {
        block_size += reserve;
        block_size &= !(K_BLOCK_SIZE_ALIGN - 1);
    }
    block_size
}

/// MatchFinder_Normalize3 (saturating subtract).
fn normalize3(sub_value: u32, items: &mut [u32]) {
    for v in items.iter_mut() {
        *v = (*v).max(sub_value) - sub_value;
    }
}

/// Length of the common prefix of `a[start..]` and `b[start..]` (at most `lim`), as a safe
/// wrapper of [`match_len`].
#[inline]
pub fn common_len(data: &[u8], a: usize, b: usize, start: usize, lim: usize) -> usize {
    assert!(a.max(b) + lim <= data.len());
    // SAFETY: bounds checked by the assert above.
    unsafe { match_len(data.as_ptr(), a, b, start.min(lim), lim) }
}

/// Returns the first `i` in `start..lim` with `p[a + i] != p[b + i]`, or `lim`. Compares
/// 8 bytes at a time (the result equals the byte loop of LzFind.c).
///
/// # Safety
/// `a + lim` and `b + lim` must be <= the length of the buffer at `p`.
#[inline(always)]
unsafe fn match_len(p: *const u8, a: usize, b: usize, mut i: usize, lim: usize) -> usize {
    // SAFETY: every load below reads bytes at indexes < a + lim and < b + lim.
    unsafe {
        while i + 8 <= lim {
            let x = (p.add(a + i) as *const u64).read_unaligned();
            let y = (p.add(b + i) as *const u64).read_unaligned();
            let d = u64::from_le(x ^ y);
            if d != 0 {
                return i + (d.trailing_zeros() >> 3) as usize;
            }
            i += 8;
        }
        while i < lim {
            if *p.add(a + i) != *p.add(b + i) {
                return i;
            }
            i += 1;
        }
    }
    i
}

/// Hc_GetMatchesSpec.
#[allow(clippy::too_many_arguments)]
#[inline(always)]
#[allow(unsafe_op_in_unsafe_fn)]
/// # Safety
/// `cur + len_limit <= buf.len()`, match positions inside the kept history, `son` sized
/// `cyclic_buffer_size << bt_mode`, `d` long enough for all pairs (`2 * len_limit`).
unsafe fn hc_get_matches_spec(
    len_limit: usize,
    mut cur_match: u32,
    pos: u32,
    buf: &[u8],
    cur: usize,
    son: &mut [u32],
    cyclic_buffer_pos: usize,
    cyclic_buffer_size: u32,
    mut cut_value: u32,
    d: &mut [u32],
    mut max_len: usize,
) -> usize {
    let mut di = 0usize;
    let sp = son.as_mut_ptr();
    let lim = cur + len_limit;
    debug_assert!(lim <= buf.len());
    *sp.add(cyclic_buffer_pos) = cur_match;
    loop {
        if cur_match == 0 {
            break;
        }
        let delta = pos.wrapping_sub(cur_match);
        if delta >= cyclic_buffer_size {
            break;
        }
        let delta = delta as usize;
        let idx =
            cyclic_buffer_pos.wrapping_sub(delta).wrapping_add(if cyclic_buffer_pos < delta { cyclic_buffer_size as usize } else { 0 });
        cur_match = *sp.add(idx);
        debug_assert!(delta <= cur);
        // SAFETY: cur - delta >= 0 (match positions are inside the kept history) and all
        // indexes below are < lim <= buf.len().
        unsafe {
            let p = buf.as_ptr();
            if *p.add(cur + max_len) == *p.add(cur + max_len - delta) {
                let len = match_len(p, cur - delta, cur, 0, len_limit);
                debug_assert!(di + 2 <= d.len());
                if len == len_limit {
                    *d.get_unchecked_mut(di) = len as u32;
                    *d.get_unchecked_mut(di + 1) = (delta - 1) as u32;
                    return di + 2;
                }
                if max_len < len {
                    max_len = len;
                    *d.get_unchecked_mut(di) = len as u32;
                    *d.get_unchecked_mut(di + 1) = (delta - 1) as u32;
                    di += 2;
                }
            }
        }
        cut_value -= 1;
        if cut_value == 0 {
            break;
        }
    }
    di
}

/// GetMatchesSpec1 (binary tree).
#[allow(clippy::too_many_arguments)]
#[inline(always)]
#[allow(unsafe_op_in_unsafe_fn)]
/// # Safety
/// `cur + len_limit <= buf.len()`, match positions inside the kept history, `son` sized
/// `cyclic_buffer_size << bt_mode`, `d` long enough for all pairs (`2 * len_limit`).
unsafe fn get_matches_spec1(
    len_limit: u32,
    mut cur_match: u32,
    pos: u32,
    buf: &[u8],
    cur: usize,
    son: &mut [u32],
    cyclic_buffer_pos: usize,
    cyclic_buffer_size: u32,
    mut cut_value: u32,
    d: &mut [u32],
    mut max_len: u32,
) -> usize {
    let mut di = 0usize;
    let sp = son.as_mut_ptr();
    let mut ptr0 = (cyclic_buffer_pos << 1) + 1;
    let mut ptr1 = cyclic_buffer_pos << 1;
    let mut len0: usize = 0;
    let mut len1: usize = 0;
    let len_limit = len_limit as usize;
    debug_assert!(cur + len_limit <= buf.len());

    let cm_check = pos.saturating_sub(cyclic_buffer_size);

    if cm_check < cur_match {
        let p = buf.as_ptr();
        loop {
            let delta = pos.wrapping_sub(cur_match) as usize;
            let pair = (cyclic_buffer_pos.wrapping_sub(delta).wrapping_add(if cyclic_buffer_pos < delta {
                cyclic_buffer_size as usize
            } else {
                0
            })) << 1;
            debug_assert!(delta <= cur);
            let mut len = len0.min(len1);
            let pair0 = *sp.add(pair);
            // SAFETY: cur - delta >= 0 and all byte indexes are < cur + len_limit <= buf.len().
            unsafe {
                let pb = cur - delta;
                if *p.add(pb + len) == *p.add(cur + len) {
                    len = match_len(p, pb, cur, len + 1, len_limit);
                    if (max_len as usize) < len {
                        max_len = len as u32;
                        debug_assert!(di + 2 <= d.len());
                        *d.get_unchecked_mut(di) = len as u32;
                        *d.get_unchecked_mut(di + 1) = (delta - 1) as u32;
                        di += 2;
                        if len == len_limit {
                            *sp.add(ptr1) = pair0;
                            *sp.add(ptr0) = *sp.add(pair + 1);
                            return di;
                        }
                    }
                }
                if *p.add(pb + len) < *p.add(cur + len) {
                    *sp.add(ptr1) = cur_match;
                    cur_match = *sp.add(pair + 1);
                    ptr1 = pair + 1;
                    len1 = len;
                } else {
                    *sp.add(ptr0) = cur_match;
                    cur_match = *sp.add(pair);
                    ptr0 = pair;
                    len0 = len;
                }
            }
            cut_value -= 1;
            if cut_value == 0 || cm_check >= cur_match {
                break;
            }
        }
    }
    *sp.add(ptr0) = K_EMPTY_HASH_VALUE;
    *sp.add(ptr1) = K_EMPTY_HASH_VALUE;
    di
}

/// SkipMatchesSpec.
#[allow(clippy::too_many_arguments)]
#[inline(always)]
#[allow(unsafe_op_in_unsafe_fn)]
/// # Safety
/// `cur + len_limit <= buf.len()`, match positions inside the kept history, `son` sized
/// `cyclic_buffer_size << bt_mode`, `d` long enough for all pairs (`2 * len_limit`).
unsafe fn skip_matches_spec(
    len_limit: u32,
    mut cur_match: u32,
    pos: u32,
    buf: &[u8],
    cur: usize,
    son: &mut [u32],
    cyclic_buffer_pos: usize,
    cyclic_buffer_size: u32,
    mut cut_value: u32,
) {
    let sp = son.as_mut_ptr();
    let mut ptr0 = (cyclic_buffer_pos << 1) + 1;
    let mut ptr1 = cyclic_buffer_pos << 1;
    let mut len0: usize = 0;
    let mut len1: usize = 0;
    let len_limit = len_limit as usize;
    debug_assert!(cur + len_limit <= buf.len());
    let cm_check = pos.saturating_sub(cyclic_buffer_size);
    if cm_check < cur_match {
        let p = buf.as_ptr();
        loop {
            let delta = pos.wrapping_sub(cur_match) as usize;
            let pair = (cyclic_buffer_pos.wrapping_sub(delta).wrapping_add(if cyclic_buffer_pos < delta {
                cyclic_buffer_size as usize
            } else {
                0
            })) << 1;
            debug_assert!(delta <= cur);
            let mut len = len0.min(len1);
            // SAFETY: as in get_matches_spec1.
            unsafe {
                let pb = cur - delta;
                if *p.add(pb + len) == *p.add(cur + len) {
                    len = match_len(p, pb, cur, len + 1, len_limit);
                    if len == len_limit {
                        *sp.add(ptr1) = *sp.add(pair);
                        *sp.add(ptr0) = *sp.add(pair + 1);
                        return;
                    }
                }
                if *p.add(pb + len) < *p.add(cur + len) {
                    *sp.add(ptr1) = cur_match;
                    cur_match = *sp.add(pair + 1);
                    ptr1 = pair + 1;
                    len1 = len;
                } else {
                    *sp.add(ptr0) = cur_match;
                    cur_match = *sp.add(pair);
                    ptr0 = pair;
                    len0 = len;
                }
            }
            cut_value -= 1;
            if cut_value == 0 || cm_check >= cur_match {
                break;
            }
        }
    }
    *sp.add(ptr0) = K_EMPTY_HASH_VALUE;
    *sp.add(ptr1) = K_EMPTY_HASH_VALUE;
}
