//! Port of 7z2606-src/C/LzFind.c, LzFind.h, LzHash.h.
//!
//! Single-threaded match finder (CMatchFinder) with all the modes 7-Zip uses:
//! hash chains (hc4, hc5), binary trees (bt2, bt3, bt4, bt5) and the Deflate variants
//! (`bt3zip_*`, `hc3zip_*`).
//!
//! The window is a raw buffer (or the caller's memory in direct-input mode); the hot loops use
//! raw pointers exactly like the C code. All pointer arithmetic stays inside
//! `[buf_base, buf_base + block_size)` (stream mode) or inside the caller's direct-input buffer,
//! which is the invariant the C code relies on as well.

use crate::rawbuf::RawBuf;
use std::io::{self, Read};
use std::sync::Arc;
use sz_core::SzError;

pub type LzRef = u32;

pub const K_HASH2_SIZE: u32 = 1 << 10;
pub const K_HASH3_SIZE: u32 = 1 << 16;
pub const K_FIX3_HASH_SIZE: u32 = K_HASH2_SIZE;
pub const K_FIX4_HASH_SIZE: u32 = K_HASH2_SIZE + K_HASH3_SIZE;
pub const K_FIX5_HASH_SIZE: u32 = K_FIX4_HASH_SIZE;
pub const K_LZ_HASH_CRC_SHIFT_1: u32 = 5;
pub const K_LZ_HASH_CRC_SHIFT_2: u32 = 10;

const K_BLOCK_MOVE_ALIGN: usize = 1 << 7;
const K_BLOCK_SIZE_ALIGN: u32 = 1 << 16;
const K_BLOCK_SIZE_RESERVE_MIN: u32 = 1 << 24;
const K_EMPTY_HASH_VALUE: u32 = 0;
const K_MAX_VAL_FOR_NORMALIZE: u32 = 0;

/// Match-finder algorithm, selected from (`bt_mode`, `num_hash_bytes`) like
/// `MatchFinder_CreateVTable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MfKind {
    Hc4,
    Hc5,
    Bt2,
    Bt3,
    Bt4,
    Bt5,
}

/// Source used by `ReadBlock` (ISeqInStream).
pub(crate) enum InSource {
    None,
    /// Borrowed reader; lifetime managed by the caller of `set_stream` (see its contract).
    Stream(*mut (dyn Read + 'static)),
    /// Reader serviced by another thread (used by the multithreaded match finder when the
    /// caller's reader is not `Send`).
    Pump(Arc<crate::sync::Semaphore>),
}

/// Port of `CMatchFinder`.
pub struct MatchFinder {
    pub(crate) buffer: *const u8,
    pub(crate) pos: u32,
    pub(crate) pos_limit: u32,
    pub(crate) stream_pos: u32,
    pub(crate) len_limit: u32,
    pub(crate) cyclic_buffer_pos: u32,
    pub(crate) cyclic_buffer_size: u32,
    pub(crate) stream_end_was_reached: bool,
    /// Binary-tree mode (1) or hash-chain mode (0). Set before `create`.
    pub bt_mode: bool,
    /// Set by the LZMA encoder for big dictionaries (used by the MT hash functions).
    pub big_hash: bool,
    pub(crate) direct_input: bool,
    pub(crate) match_max_len: u32,
    pub(crate) hash: *mut LzRef,
    pub(crate) son: *mut LzRef,
    pub(crate) hash_mask: u32,
    /// Max number of tree/chain iterations per position (`cutValue`, default 32).
    pub cut_value: u32,
    pub(crate) buf_base: RawBuf<u8>,
    pub(crate) source: InSource,
    pub(crate) block_size: u32,
    pub(crate) keep_size_before: u32,
    pub(crate) keep_size_after: u32,
    /// Number of hashed bytes: 2..=5. Set before `create`.
    pub num_hash_bytes: u32,
    pub(crate) direct_input_rem: usize,
    pub(crate) history_size: u32,
    pub(crate) fixed_hash_size: u32,
    /// Minimal hash bytes for the fixed low hash tables (Deflate sets 3). Set before `create`.
    pub num_hash_bytes_min: u32,
    /// If non-zero: number of bits for the main hash table (`kHashBits` property).
    pub num_hash_out_bits: u32,
    pub(crate) result: Option<io::Error>,
    pub(crate) crc: [u32; 256],
    pub(crate) refs: RawBuf<LzRef>,
    /// Expected size of input data (u64::MAX = unknown); reduces hash table size for small inputs.
    pub expected_data_size: u64,
    pub(crate) kind: MfKind,
}

// SAFETY: raw pointers refer to memory owned by this struct (or to caller memory whose lifetime
// the caller guarantees per the `set_stream` / `set_direct_input` contracts).
unsafe impl Send for MatchFinder {}

impl Default for MatchFinder {
    fn default() -> Self {
        Self::new()
    }
}

#[inline(always)]
fn get_ui16(p: *const u8) -> u32 {
    // SAFETY: callers pass pointers with at least 2 readable bytes.
    unsafe { u16::from_le_bytes([*p, *p.add(1)]) as u32 }
}

impl MatchFinder {
    /// `MatchFinder_Construct`.
    pub fn new() -> Self {
        let mut crc = [0u32; 256];
        for (i, c) in crc.iter_mut().enumerate() {
            let mut r = i as u32;
            for _ in 0..8 {
                r = (r >> 1) ^ (0xEDB8_8320 & 0u32.wrapping_sub(r & 1));
            }
            *c = r;
        }
        MatchFinder {
            buffer: std::ptr::null(),
            pos: 0,
            pos_limit: 0,
            stream_pos: 0,
            len_limit: 0,
            cyclic_buffer_pos: 0,
            cyclic_buffer_size: 0,
            stream_end_was_reached: false,
            bt_mode: true,
            big_hash: false,
            direct_input: false,
            match_max_len: 0,
            hash: std::ptr::null_mut(),
            son: std::ptr::null_mut(),
            hash_mask: 0,
            cut_value: 32,
            buf_base: RawBuf::empty(),
            source: InSource::None,
            block_size: 0,
            keep_size_before: 0,
            keep_size_after: 0,
            num_hash_bytes: 4,
            direct_input_rem: 0,
            history_size: 0,
            fixed_hash_size: 0,
            num_hash_bytes_min: 2,
            num_hash_out_bits: 0,
            result: None,
            crc,
            refs: RawBuf::empty(),
            expected_data_size: u64::MAX,
            kind: MfKind::Bt4,
        }
    }

    /// CRC table used by the hash functions.
    pub fn crc_table(&self) -> &[u32; 256] {
        &self.crc
    }

    /// `MatchFinder_SET_STREAM`: subsequent reads come from `stream`.
    ///
    /// # Safety
    /// `stream` must stay valid (not moved, not otherwise borrowed) until `clear_stream` is called
    /// or another source is set; no method that may read (`init`, `get_matches`, `skip`,
    /// `get_num_available_bytes` of the MT finder ...) may be called after it dies.
    pub unsafe fn set_stream(&mut self, stream: &mut dyn Read) {
        let p: *mut (dyn Read + '_) = stream;
        // SAFETY: lifetime erased; the caller upholds the contract above.
        let p: *mut (dyn Read + 'static) = unsafe { std::mem::transmute(p) };
        self.source = InSource::Stream(p);
        self.direct_input = false;
    }

    pub(crate) fn set_pump(&mut self, pump: Arc<crate::sync::Semaphore>) {
        self.source = InSource::Pump(pump);
        self.direct_input = false;
    }

    /// Forgets the stream set by `set_stream`.
    pub fn clear_stream(&mut self) {
        self.source = InSource::None;
    }

    /// `MatchFinder_SET_DIRECT_INPUT_BUF`: the whole input is in memory at `data[..len]`.
    ///
    /// # Safety
    /// `data[..len]` must stay valid and unchanged while the match finder is used.
    /// Must be called before `create`.
    pub unsafe fn set_direct_input(&mut self, data: *const u8, len: usize) {
        self.source = InSource::None;
        self.direct_input = true;
        self.buffer = data;
        self.direct_input_rem = len;
    }

    /// Safe scoped form of [`set_stream`](Self::set_stream): `stream` is the input source while
    /// `f` runs (call `create` / `init` / `get_matches` ... inside) and is forgotten afterwards,
    /// also when `f` panics. The window contents stay valid (they are in the finder's own
    /// buffer), so the finder can be used again with another `with_stream` call.
    pub fn with_stream<T>(&mut self, stream: &mut dyn Read, f: impl FnOnce(&mut MatchFinder) -> T) -> T {
        struct Guard<'a>(&'a mut MatchFinder);
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                self.0.clear_stream();
            }
        }
        // SAFETY: the stream outlives the guard, which clears it before returning / unwinding.
        unsafe { self.set_stream(stream) };
        let g = Guard(self);
        f(&mut *g.0)
    }

    /// Safe scoped form of [`set_direct_input`](Self::set_direct_input): the whole input is
    /// `data` (no copying into the window). Call `create` and then `init` inside `f`. Because
    /// the window points into `data`, the finder is freed (`free`) when `f` returns or panics;
    /// call `create` again before reusing it.
    pub fn with_input_slice<T>(&mut self, data: &[u8], f: impl FnOnce(&mut MatchFinder) -> T) -> T {
        struct Guard<'a>(&'a mut MatchFinder);
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                let m = &mut *self.0;
                m.free();
                m.direct_input = false;
                m.direct_input_rem = 0;
                m.buffer = std::ptr::null();
                m.pos = 0;
                m.stream_pos = 0;
                m.source = InSource::None;
            }
        }
        // SAFETY: `data` outlives the guard, which detaches the finder from it on exit.
        unsafe { self.set_direct_input(data.as_ptr(), data.len()) };
        let g = Guard(self);
        f(&mut *g.0)
    }

    /// Whether the input is in direct (memory) mode.
    pub fn is_direct_input(&self) -> bool {
        self.direct_input
    }

    /// Read error from the input stream, if any (`p->result`).
    pub fn take_error(&mut self) -> Option<io::Error> {
        self.result.take()
    }
    pub fn has_error(&self) -> bool {
        self.result.is_some()
    }

    /// `Inline_MatchFinder_IsFinishedOK`.
    pub fn is_finished_ok(&self) -> bool {
        self.stream_end_was_reached && self.stream_pos == self.pos && (!self.direct_input || self.direct_input_rem == 0)
    }

    /// `Inline_MatchFinder_GetNumAvailableBytes`.
    #[inline(always)]
    pub fn get_num_available_bytes(&self) -> u32 {
        self.stream_pos.wrapping_sub(self.pos)
    }

    /// `Inline_MatchFinder_GetPointerToCurrentPos`. The window bytes before this pointer (up to
    /// `history_size + keep_add_buffer_before`) and the `get_num_available_bytes()` bytes after it
    /// are readable until the next call that moves the position.
    #[inline(always)]
    pub fn get_pointer_to_current_pos(&self) -> *const u8 {
        self.buffer
    }

    /// Byte at `rel` relative to the current position (`cur[rel]`).
    #[inline(always)]
    pub fn byte_at(&self, rel: isize) -> u8 {
        debug_assert!(rel < self.get_num_available_bytes() as isize);
        // SAFETY: valid window offsets per the contract of `get_pointer_to_current_pos`.
        unsafe { *self.buffer.offset(rel) }
    }

    /// Slice of the window starting `back` bytes before the current position and ending at the
    /// end of the available data.
    pub fn cur_slice(&self, back: usize) -> &[u8] {
        let avail = self.get_num_available_bytes() as usize;
        // SAFETY: `back` bytes of history are kept before the current position.
        unsafe { std::slice::from_raw_parts(self.buffer.sub(back), back + avail) }
    }

    /// Algorithm selected by `create` (vtable choice).
    pub fn kind(&self) -> MfKind {
        self.kind
    }
    pub fn history_size(&self) -> u32 {
        self.history_size
    }
    pub fn hash_mask(&self) -> u32 {
        self.hash_mask
    }
    pub fn match_max_len(&self) -> u32 {
        self.match_max_len
    }

    // ---------------- window ----------------

    #[inline(never)]
    pub(crate) fn read_block(&mut self) {
        if self.stream_end_was_reached || self.result.is_some() {
            return;
        }
        if self.direct_input {
            let mut cur_size = 0xFFFF_FFFFu32 - self.get_num_available_bytes();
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
            // SAFETY: buffer + avail <= buf_base + block_size (window invariant).
            let dest = unsafe { self.buffer.add(self.get_num_available_bytes() as usize) } as *mut u8;
            let end = unsafe { self.buf_base.as_mut_ptr().add(self.block_size as usize) };
            let size = end as usize - dest as usize;
            if size == 0 {
                return;
            }
            let r = match &self.source {
                InSource::None => Ok(0),
                InSource::Stream(s) => {
                    // SAFETY: dest..dest+size is inside our window buffer; stream validity is the
                    // `set_stream` contract.
                    let buf = unsafe { std::slice::from_raw_parts_mut(dest, size) };
                    let s = unsafe { &mut **s };
                    loop {
                        match s.read(buf) {
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            r => break r,
                        }
                    }
                }
                InSource::Pump(p) => p.pump_read(dest, size),
            };
            match r {
                Err(e) => {
                    self.result = Some(e);
                    return;
                }
                Ok(0) => {
                    self.stream_end_was_reached = true;
                    return;
                }
                Ok(n) => {
                    self.stream_pos = self.stream_pos.wrapping_add(n as u32);
                    if self.get_num_available_bytes() > self.keep_size_after {
                        return;
                    }
                }
            }
        }
    }

    /// `MatchFinder_MoveBlock`.
    #[inline(never)]
    pub fn move_block(&mut self) {
        let base = self.buf_base.as_mut_ptr();
        let offset = (self.buffer as usize - base as usize) - self.keep_size_before as usize;
        let keep_before = (offset & (K_BLOCK_MOVE_ALIGN - 1)) + self.keep_size_before as usize;
        // SAFETY: source and destination ranges are inside the window buffer.
        unsafe {
            self.buffer = base.add(keep_before);
            std::ptr::copy(base.add(offset & !(K_BLOCK_MOVE_ALIGN - 1)), base, keep_before + self.get_num_available_bytes() as usize);
        }
    }

    /// `MatchFinder_NeedMove`.
    pub fn need_move(&self) -> bool {
        if self.direct_input || self.stream_end_was_reached || self.result.is_some() {
            return false;
        }
        let end = self.buf_base.as_ptr() as usize + self.block_size as usize;
        (end - self.buffer as usize) <= self.keep_size_after as usize
    }

    /// `MatchFinder_ReadIfRequired`.
    pub fn read_if_required(&mut self) {
        if self.keep_size_after >= self.get_num_available_bytes() {
            self.read_block();
        }
    }

    fn get_block_size(&self, history_size: u32) -> u32 {
        let mut block_size = self.keep_size_before.wrapping_add(self.keep_size_after);
        if self.keep_size_before < history_size || block_size < self.keep_size_before {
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

    fn get_hash_mask2(&self, mut hs: u32) -> u32 {
        if self.num_hash_bytes == 2 {
            return (1 << 16) - 1;
        }
        hs = hs.saturating_sub(1);
        hs |= hs >> 1;
        hs |= hs >> 2;
        hs |= hs >> 4;
        hs |= hs >> 8;
        if hs >= (1 << 24) && self.num_hash_bytes == 3 {
            hs = (1 << 24) - 1;
        }
        hs |= (1 << 16) - 1;
        if self.num_hash_bytes >= 5 {
            hs |= (256 << K_LZ_HASH_CRC_SHIFT_2) - 1;
        }
        hs
    }

    fn get_hash_mask(&self, mut hs: u32) -> u32 {
        if self.num_hash_bytes == 2 {
            return (1 << 16) - 1;
        }
        hs = hs.saturating_sub(1);
        hs |= hs >> 1;
        hs |= hs >> 2;
        hs |= hs >> 4;
        hs |= hs >> 8;
        hs >>= 1;
        if hs >= (1 << 24) {
            if self.num_hash_bytes == 3 {
                hs = (1 << 24) - 1;
            } else {
                hs >>= 1;
            }
        }
        hs |= (1 << 16) - 1;
        if self.num_hash_bytes >= 5 {
            hs |= (256 << K_LZ_HASH_CRC_SHIFT_2) - 1;
        }
        hs
    }

    /// `MatchFinder_Create`. Allocates the window (stream mode) and hash/son tables.
    pub fn create(
        &mut self,
        history_size: u32,
        keep_add_buffer_before: u32,
        match_max_len: u32,
        keep_add_buffer_after: u32,
    ) -> Result<(), SzError> {
        if self.create_inner(history_size, keep_add_buffer_before, match_max_len, keep_add_buffer_after) {
            self.kind = self.select_kind();
            Ok(())
        } else {
            self.free();
            Err(SzError::OutOfMemory)
        }
    }

    fn select_kind(&self) -> MfKind {
        if !self.bt_mode {
            if self.num_hash_bytes <= 4 { MfKind::Hc4 } else { MfKind::Hc5 }
        } else {
            match self.num_hash_bytes {
                2 => MfKind::Bt2,
                3 => MfKind::Bt3,
                4 => MfKind::Bt4,
                _ => MfKind::Bt5,
            }
        }
    }

    fn create_inner(&mut self, history_size: u32, keep_add_buffer_before: u32, match_max_len: u32, mut keep_add_buffer_after: u32) -> bool {
        self.keep_size_before = history_size.wrapping_add(keep_add_buffer_before).wrapping_add(1);
        keep_add_buffer_after = keep_add_buffer_after.wrapping_add(match_max_len);
        if keep_add_buffer_after < self.num_hash_bytes {
            keep_add_buffer_after = self.num_hash_bytes;
        }
        self.keep_size_after = keep_add_buffer_after;

        if self.direct_input {
            self.block_size = 0;
        } else {
            let bs = self.get_block_size(history_size);
            if bs == 0 {
                return false;
            }
            if self.buf_base.is_empty() || self.block_size != bs {
                self.buf_base = RawBuf::empty();
                self.block_size = bs;
                match RawBuf::new_zeroed(bs as usize) {
                    Some(b) => self.buf_base = b,
                    None => return false,
                }
            }
        }

        let hash_size_sum: usize;
        {
            let hs: u32;
            let mut hs_cur: u32;
            if self.num_hash_out_bits != 0 {
                let mut num_bits = self.num_hash_out_bits;
                let nb_max = match self.num_hash_bytes {
                    2 => 16,
                    3 => 24,
                    _ => 32,
                };
                if num_bits >= nb_max {
                    num_bits = nb_max;
                }
                let mut h = if num_bits >= 32 { u32::MAX } else { (1u32 << num_bits) - 1 };
                h |= (1 << 16) - 1;
                if self.num_hash_bytes >= 5 {
                    h |= (256 << K_LZ_HASH_CRC_SHIFT_2) - 1;
                }
                let hs2 = self.get_hash_mask2(history_size);
                if h >= hs2 {
                    h = hs2;
                }
                hs = h;
                hs_cur = hs;
                if self.expected_data_size < history_size as u64 {
                    let hs2 = self.get_hash_mask2(self.expected_data_size as u32);
                    if hs_cur >= hs2 {
                        hs_cur = hs2;
                    }
                }
            } else {
                hs = self.get_hash_mask(history_size);
                hs_cur = hs;
                if self.expected_data_size < history_size as u64 {
                    hs_cur = self.get_hash_mask(self.expected_data_size as u32);
                    if hs_cur >= hs {
                        hs_cur = hs;
                    }
                }
            }
            self.hash_mask = hs_cur;
            let mut sum = hs as usize + 1;
            let mut fixed = 0u32;
            if self.num_hash_bytes > 2 && self.num_hash_bytes_min <= 2 {
                fixed += K_HASH2_SIZE;
            }
            if self.num_hash_bytes > 3 && self.num_hash_bytes_min <= 3 {
                fixed += K_HASH3_SIZE;
            }
            sum += fixed as usize;
            self.fixed_hash_size = fixed;
            hash_size_sum = sum;
        }

        self.match_max_len = match_max_len;
        {
            let new_cyclic_buffer_size = history_size.wrapping_add(1);
            self.history_size = history_size;
            self.cyclic_buffer_size = new_cyclic_buffer_size;
            let mut num_sons = new_cyclic_buffer_size as usize;
            if self.bt_mode {
                num_sons <<= 1;
            }
            let mut new_size = hash_size_sum + num_sons;
            new_size = (new_size + 0xF) & !0xF;
            if !self.refs.is_empty() && self.refs.len() >= new_size {
                // SAFETY: hash_size_sum < refs.len().
                self.hash = self.refs.as_mut_ptr();
                self.son = unsafe { self.hash.add(hash_size_sum) };
                return true;
            }
            self.refs = RawBuf::empty();
            match RawBuf::new_zeroed(new_size) {
                Some(r) => {
                    self.refs = r;
                    self.hash = self.refs.as_mut_ptr();
                    // SAFETY: hash_size_sum < new_size.
                    self.son = unsafe { self.hash.add(hash_size_sum) };
                    true
                }
                None => false,
            }
        }
    }

    /// `MatchFinder_Free`.
    pub fn free(&mut self) {
        self.refs = RawBuf::empty();
        self.hash = std::ptr::null_mut();
        self.son = std::ptr::null_mut();
        self.buf_base = RawBuf::empty();
    }

    fn set_limits(&mut self) {
        let mut n = K_MAX_VAL_FOR_NORMALIZE.wrapping_sub(self.pos);
        if n == 0 {
            n = u32::MAX;
        }
        let mut k = self.cyclic_buffer_size - self.cyclic_buffer_pos;
        if k < n {
            n = k;
        }
        k = self.get_num_available_bytes();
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

    /// `MatchFinder_Init_LowHash`.
    pub fn init_low_hash(&mut self) {
        // SAFETY: the hash table has fixed_hash_size + hash_mask + 1 entries.
        unsafe { std::ptr::write_bytes(self.hash, 0, self.fixed_hash_size as usize) };
    }

    /// `MatchFinder_Init_HighHash`.
    pub fn init_high_hash(&mut self) {
        // SAFETY: see init_low_hash.
        unsafe { std::ptr::write_bytes(self.hash.add(self.fixed_hash_size as usize), 0, self.hash_mask as usize + 1) };
    }

    /// `MatchFinder_Init_4`.
    pub fn init_4(&mut self) {
        if !self.direct_input {
            self.buffer = self.buf_base.as_ptr();
        }
        self.pos = 1;
        self.stream_pos = 1;
        self.result = None;
        self.stream_end_was_reached = false;
    }

    /// `MatchFinder_Init`: clears hash tables and reads the first block.
    pub fn init(&mut self) {
        self.init_high_hash();
        self.init_low_hash();
        self.init_4();
        self.read_block();
        self.cyclic_buffer_pos = self.pos;
        self.set_limits();
    }

    #[inline(never)]
    fn check_limits(&mut self) {
        if self.keep_size_after == self.get_num_available_bytes() {
            if self.need_move() {
                self.move_block();
            }
            self.read_block();
        }
        if self.pos == K_MAX_VAL_FOR_NORMALIZE && self.get_num_available_bytes() >= self.num_hash_bytes {
            let sub_value = self.pos.wrapping_sub(self.history_size).wrapping_sub(1);
            self.pos = self.pos.wrapping_sub(sub_value);
            self.stream_pos = self.stream_pos.wrapping_sub(sub_value);
            // SAFETY: table sizes as allocated in create().
            unsafe {
                let hs = std::slice::from_raw_parts_mut(self.hash, self.hash_mask as usize + 1 + self.fixed_hash_size as usize);
                normalize3(sub_value, hs);
                let mut n = self.cyclic_buffer_size as usize;
                if self.bt_mode {
                    n <<= 1;
                }
                normalize3(sub_value, std::slice::from_raw_parts_mut(self.son, n));
            }
        }
        if self.cyclic_buffer_pos == self.cyclic_buffer_size {
            self.cyclic_buffer_pos = 0;
        }
        self.set_limits();
    }

    #[inline(always)]
    fn move_pos(&mut self) {
        self.cyclic_buffer_pos += 1;
        // SAFETY: position advance stays within available data (pos < pos_limit guaranteed).
        self.buffer = unsafe { self.buffer.add(1) };
        let pos1 = self.pos.wrapping_add(1);
        self.pos = pos1;
        if pos1 == self.pos_limit {
            self.check_limits();
        }
    }

    #[inline(never)]
    fn move_pos_slow(&mut self) {
        self.move_pos();
    }

    // ---------------- hashes ----------------

    #[inline(always)]
    fn crc_at(&self, b: u8) -> u32 {
        // SAFETY: index < 256.
        unsafe { *self.crc.get_unchecked(b as usize) }
    }

    #[inline(always)]
    unsafe fn hash3(&self, cur: *const u8) -> (u32, u32) {
        unsafe {
            let temp = self.crc_at(*cur) ^ *cur.add(1) as u32;
            let h2 = temp & (K_HASH2_SIZE - 1);
            let hv = (temp ^ ((*cur.add(2) as u32) << 8)) & self.hash_mask;
            (h2, hv)
        }
    }

    #[inline(always)]
    unsafe fn hash4(&self, cur: *const u8) -> (u32, u32, u32) {
        unsafe {
            let mut temp = self.crc_at(*cur) ^ *cur.add(1) as u32;
            let h2 = temp & (K_HASH2_SIZE - 1);
            temp ^= (*cur.add(2) as u32) << 8;
            let h3 = temp & (K_HASH3_SIZE - 1);
            let hv = (temp ^ (self.crc_at(*cur.add(3)) << K_LZ_HASH_CRC_SHIFT_1)) & self.hash_mask;
            (h2, h3, hv)
        }
    }

    #[inline(always)]
    unsafe fn hash5(&self, cur: *const u8) -> (u32, u32, u32) {
        unsafe {
            let mut temp = self.crc_at(*cur) ^ *cur.add(1) as u32;
            let h2 = temp & (K_HASH2_SIZE - 1);
            temp ^= (*cur.add(2) as u32) << 8;
            let h3 = temp & (K_HASH3_SIZE - 1);
            temp ^= self.crc_at(*cur.add(3)) << K_LZ_HASH_CRC_SHIFT_1;
            let hv = (temp ^ (self.crc_at(*cur.add(4)) << K_LZ_HASH_CRC_SHIFT_2)) & self.hash_mask;
            (h2, h3, hv)
        }
    }

    #[inline(always)]
    unsafe fn hash_zip(&self, cur: *const u8) -> u32 {
        unsafe { ((*cur.add(2) as u32 | ((*cur as u32) << 8)) ^ self.crc_at(*cur.add(1))) & 0xFFFF }
    }

    // ---------------- generic footers ----------------

    #[inline(always)]
    unsafe fn bt_footer(&mut self, cur_match: u32, d: *mut u32, max_len: u32) -> *mut u32 {
        let d = unsafe {
            get_matches_spec1(
                self.len_limit,
                cur_match,
                self.pos,
                self.buffer,
                self.son,
                self.cyclic_buffer_pos as usize,
                self.cyclic_buffer_size,
                self.cut_value,
                d,
                max_len,
            )
        };
        self.move_pos();
        d
    }

    #[inline(always)]
    unsafe fn hc_footer(&mut self, cur_match: u32, d: *mut u32, max_len: u32) -> *mut u32 {
        let d = unsafe {
            hc_get_matches_spec(
                self.len_limit as usize,
                cur_match,
                self.pos,
                self.buffer,
                self.son,
                self.cyclic_buffer_pos as usize,
                self.cyclic_buffer_size,
                self.cut_value,
                d,
                max_len,
            )
        };
        self.move_pos();
        d
    }

    #[inline(always)]
    unsafe fn skip_spec(&mut self, cur_match: u32) {
        unsafe {
            skip_matches_spec(
                self.len_limit,
                cur_match,
                self.pos,
                self.buffer,
                self.son,
                self.cyclic_buffer_pos as usize,
                self.cyclic_buffer_size,
                self.cut_value,
            )
        }
    }

    #[inline(always)]
    fn mmm(&self, pos: u32) -> u32 {
        let m = self.cyclic_buffer_size;
        if pos < m { pos } else { m }
    }

    // ---------------- GetMatches ----------------

    /// `GetMatches` of the vtable. Writes (len, dist-1) pairs with increasing len to `distances`
    /// and returns the number of `u32` values written. `distances` must hold at least
    /// `2 * (match_max_len + 1)` values (more is never needed).
    #[inline]
    pub fn get_matches(&mut self, distances: &mut [u32]) -> usize {
        let d0 = distances.as_mut_ptr();
        // SAFETY: d0 has room for all pairs (one pair per strictly increasing length).
        let d = unsafe {
            match self.kind {
                MfKind::Bt4 => self.bt4_get_matches(d0),
                MfKind::Hc4 => self.hc4_get_matches(d0),
                MfKind::Bt5 => self.bt5_get_matches(d0),
                MfKind::Hc5 => self.hc5_get_matches(d0),
                MfKind::Bt3 => self.bt3_get_matches(d0),
                MfKind::Bt2 => self.bt2_get_matches(d0),
            }
        };
        let n = (d as usize - d0 as usize) / 4;
        debug_assert!(n <= distances.len());
        n
    }

    /// `Skip` of the vtable: advances `num` (>= 1) positions, updating hash structures.
    #[inline]
    pub fn skip(&mut self, num: u32) {
        debug_assert!(num != 0);
        match self.kind {
            MfKind::Bt4 => self.bt4_skip(num),
            MfKind::Hc4 => self.hc4_skip(num),
            MfKind::Bt5 => self.bt5_skip(num),
            MfKind::Hc5 => self.hc5_skip(num),
            MfKind::Bt3 => self.bt3_skip(num),
            MfKind::Bt2 => self.bt2_skip(num),
        }
    }

    unsafe fn bt2_get_matches(&mut self, d: *mut u32) -> *mut u32 {
        if self.len_limit < 2 {
            self.move_pos_slow();
            return d;
        }
        unsafe {
            let hv = get_ui16(self.buffer);
            let cur_match = *self.hash.add(hv as usize);
            *self.hash.add(hv as usize) = self.pos;
            self.bt_footer(cur_match, d, 1)
        }
    }

    /// `Bt3Zip_MatchFinder_GetMatches` (Deflate, binary tree, 3-byte zip hash).
    pub fn bt3zip_get_matches(&mut self, distances: &mut [u32]) -> usize {
        let d0 = distances.as_mut_ptr();
        if self.len_limit < 3 {
            self.move_pos_slow();
            return 0;
        }
        // SAFETY: lenLimit >= 3 so 3 bytes are readable; hash has 0x10000 entries.
        let d = unsafe {
            let hv = self.hash_zip(self.buffer);
            let cur_match = *self.hash.add(hv as usize);
            *self.hash.add(hv as usize) = self.pos;
            self.bt_footer(cur_match, d0, 2)
        };
        let n = (d as usize - d0 as usize) / 4;
        debug_assert!(n <= distances.len());
        n
    }

    /// `Hc3Zip_MatchFinder_GetMatches` (Deflate, hash chain, 3-byte zip hash).
    pub fn hc3zip_get_matches(&mut self, distances: &mut [u32]) -> usize {
        let d0 = distances.as_mut_ptr();
        if self.len_limit < 3 {
            self.move_pos_slow();
            return 0;
        }
        // SAFETY: as in bt3zip_get_matches.
        let d = unsafe {
            let hv = self.hash_zip(self.buffer);
            let cur_match = *self.hash.add(hv as usize);
            *self.hash.add(hv as usize) = self.pos;
            self.hc_footer(cur_match, d0, 2)
        };
        let n = (d as usize - d0 as usize) / 4;
        debug_assert!(n <= distances.len());
        n
    }

    #[inline(always)]
    unsafe fn update_max_len(cur: *const u8, d2: u32, max_len: u32, len_limit: u32) -> u32 {
        unsafe {
            let mut c = cur.add(max_len as usize);
            let lim = cur.add(len_limit as usize);
            while c != lim {
                if *c.sub(d2 as usize) != *c {
                    break;
                }
                c = c.add(1);
            }
            (c as usize - cur as usize) as u32
        }
    }

    unsafe fn bt3_get_matches(&mut self, mut d: *mut u32) -> *mut u32 {
        let len_limit = self.len_limit;
        if len_limit < 3 {
            self.move_pos_slow();
            return d;
        }
        unsafe {
            let cur = self.buffer;
            let (h2, hv) = self.hash3(cur);
            let hash = self.hash;
            let pos = self.pos;
            let d2 = pos.wrapping_sub(*hash.add(h2 as usize));
            let h3p = hash.add(K_FIX3_HASH_SIZE as usize + hv as usize);
            let cur_match = *h3p;
            *hash.add(h2 as usize) = pos;
            *h3p = pos;
            let mmm = self.mmm(pos);
            let mut max_len = 2u32;
            if d2 < mmm && *cur.sub(d2 as usize) == *cur {
                max_len = Self::update_max_len(cur, d2, max_len, len_limit);
                *d = max_len;
                *d.add(1) = d2 - 1;
                d = d.add(2);
                if max_len == len_limit {
                    self.skip_spec(cur_match);
                    self.move_pos();
                    return d;
                }
            }
            self.bt_footer(cur_match, d, max_len)
        }
    }

    /// Common part of Bt4/Hc4 (`d2`/`d3` probing). Returns (d, max_len, done) where `done`
    /// means a match of `len_limit` was found.
    #[inline(always)]
    unsafe fn probe_23_for4(cur: *const u8, mut d: *mut u32, mut d2: u32, d3: u32, mmm: u32, len_limit: u32) -> (*mut u32, u32, bool) {
        unsafe {
            let max_len = 3u32;
            #[allow(clippy::never_loop)]
            loop {
                if d2 < mmm && *cur.sub(d2 as usize) == *cur {
                    *d = 2;
                    *d.add(1) = d2 - 1;
                    d = d.add(2);
                    if *cur.sub(d2 as usize).add(2) == *cur.add(2) {
                    } else if d3 < mmm && *cur.sub(d3 as usize) == *cur {
                        d2 = d3;
                        *d.add(1) = d3 - 1;
                        d = d.add(2);
                    } else {
                        break;
                    }
                } else if d3 < mmm && *cur.sub(d3 as usize) == *cur {
                    d2 = d3;
                    *d.add(1) = d3 - 1;
                    d = d.add(2);
                } else {
                    break;
                }
                let ml = Self::update_max_len(cur, d2, max_len, len_limit);
                *d.sub(2) = ml;
                return (d, ml, ml == len_limit);
            }
            (d, max_len, false)
        }
    }

    #[inline(always)]
    unsafe fn probe_23_for5(cur: *const u8, mut d: *mut u32, mut d2: u32, d3: u32, mmm: u32, len_limit: u32) -> (*mut u32, u32, bool) {
        unsafe {
            let max_len = 4u32;
            #[allow(clippy::never_loop)]
            loop {
                if d2 < mmm && *cur.sub(d2 as usize) == *cur {
                    *d = 2;
                    *d.add(1) = d2 - 1;
                    d = d.add(2);
                    if *cur.sub(d2 as usize).add(2) == *cur.add(2) {
                    } else if d3 < mmm && *cur.sub(d3 as usize) == *cur {
                        *d.add(1) = d3 - 1;
                        d = d.add(2);
                        d2 = d3;
                    } else {
                        break;
                    }
                } else if d3 < mmm && *cur.sub(d3 as usize) == *cur {
                    *d.add(1) = d3 - 1;
                    d = d.add(2);
                    d2 = d3;
                } else {
                    break;
                }
                *d.sub(2) = 3;
                if *cur.sub(d2 as usize).add(3) != *cur.add(3) {
                    break;
                }
                let ml = Self::update_max_len(cur, d2, max_len, len_limit);
                *d.sub(2) = ml;
                return (d, ml, ml == len_limit);
            }
            (d, max_len, false)
        }
    }

    unsafe fn bt4_get_matches(&mut self, d: *mut u32) -> *mut u32 {
        let len_limit = self.len_limit;
        if len_limit < 4 {
            self.move_pos_slow();
            return d;
        }
        unsafe {
            let cur = self.buffer;
            let (h2, h3, hv) = self.hash4(cur);
            let hash = self.hash;
            let pos = self.pos;
            let d2 = pos.wrapping_sub(*hash.add(h2 as usize));
            let d3 = pos.wrapping_sub(*hash.add(K_FIX3_HASH_SIZE as usize + h3 as usize));
            let hvp = hash.add(K_FIX4_HASH_SIZE as usize + hv as usize);
            let cur_match = *hvp;
            *hash.add(h2 as usize) = pos;
            *hash.add(K_FIX3_HASH_SIZE as usize + h3 as usize) = pos;
            *hvp = pos;
            let mmm = self.mmm(pos);
            let (d, max_len, done) = Self::probe_23_for4(cur, d, d2, d3, mmm, len_limit);
            if done {
                self.skip_spec(cur_match);
                self.move_pos();
                return d;
            }
            self.bt_footer(cur_match, d, max_len)
        }
    }

    unsafe fn bt5_get_matches(&mut self, d: *mut u32) -> *mut u32 {
        let len_limit = self.len_limit;
        if len_limit < 5 {
            self.move_pos_slow();
            return d;
        }
        unsafe {
            let cur = self.buffer;
            let (h2, h3, hv) = self.hash5(cur);
            let hash = self.hash;
            let pos = self.pos;
            let d2 = pos.wrapping_sub(*hash.add(h2 as usize));
            let d3 = pos.wrapping_sub(*hash.add(K_FIX3_HASH_SIZE as usize + h3 as usize));
            let hvp = hash.add(K_FIX5_HASH_SIZE as usize + hv as usize);
            let cur_match = *hvp;
            *hash.add(h2 as usize) = pos;
            *hash.add(K_FIX3_HASH_SIZE as usize + h3 as usize) = pos;
            *hvp = pos;
            let mmm = self.mmm(pos);
            let (d, max_len, done) = Self::probe_23_for5(cur, d, d2, d3, mmm, len_limit);
            if done {
                self.skip_spec(cur_match);
                self.move_pos();
                return d;
            }
            self.bt_footer(cur_match, d, max_len)
        }
    }

    unsafe fn hc4_get_matches(&mut self, d: *mut u32) -> *mut u32 {
        let len_limit = self.len_limit;
        if len_limit < 4 {
            self.move_pos_slow();
            return d;
        }
        unsafe {
            let cur = self.buffer;
            let (h2, h3, hv) = self.hash4(cur);
            let hash = self.hash;
            let pos = self.pos;
            let d2 = pos.wrapping_sub(*hash.add(h2 as usize));
            let d3 = pos.wrapping_sub(*hash.add(K_FIX3_HASH_SIZE as usize + h3 as usize));
            let hvp = hash.add(K_FIX4_HASH_SIZE as usize + hv as usize);
            let cur_match = *hvp;
            *hash.add(h2 as usize) = pos;
            *hash.add(K_FIX3_HASH_SIZE as usize + h3 as usize) = pos;
            *hvp = pos;
            let mmm = self.mmm(pos);
            let (d, max_len, done) = Self::probe_23_for4(cur, d, d2, d3, mmm, len_limit);
            if done {
                *self.son.add(self.cyclic_buffer_pos as usize) = cur_match;
                self.move_pos();
                return d;
            }
            self.hc_footer(cur_match, d, max_len)
        }
    }

    unsafe fn hc5_get_matches(&mut self, d: *mut u32) -> *mut u32 {
        let len_limit = self.len_limit;
        if len_limit < 5 {
            self.move_pos_slow();
            return d;
        }
        unsafe {
            let cur = self.buffer;
            let (h2, h3, hv) = self.hash5(cur);
            let hash = self.hash;
            let pos = self.pos;
            let d2 = pos.wrapping_sub(*hash.add(h2 as usize));
            let d3 = pos.wrapping_sub(*hash.add(K_FIX3_HASH_SIZE as usize + h3 as usize));
            let hvp = hash.add(K_FIX5_HASH_SIZE as usize + hv as usize);
            let cur_match = *hvp;
            *hash.add(h2 as usize) = pos;
            *hash.add(K_FIX3_HASH_SIZE as usize + h3 as usize) = pos;
            *hvp = pos;
            let mmm = self.mmm(pos);
            let (d, max_len, done) = Self::probe_23_for5(cur, d, d2, d3, mmm, len_limit);
            if done {
                *self.son.add(self.cyclic_buffer_pos as usize) = cur_match;
                self.move_pos();
                return d;
            }
            self.hc_footer(cur_match, d, max_len)
        }
    }

    // ---------------- Skip ----------------

    fn bt2_skip(&mut self, mut num: u32) {
        loop {
            if self.len_limit < 2 {
                self.move_pos_slow();
            } else {
                // SAFETY: len_limit >= 2 bytes readable.
                unsafe {
                    let hv = get_ui16(self.buffer);
                    let cur_match = *self.hash.add(hv as usize);
                    *self.hash.add(hv as usize) = self.pos;
                    self.skip_spec(cur_match);
                }
                self.move_pos();
            }
            num -= 1;
            if num == 0 {
                break;
            }
        }
    }

    /// `Bt3Zip_MatchFinder_Skip`.
    pub fn bt3zip_skip(&mut self, mut num: u32) {
        loop {
            if self.len_limit < 3 {
                self.move_pos_slow();
            } else {
                // SAFETY: 3 bytes readable.
                unsafe {
                    let hv = self.hash_zip(self.buffer);
                    let cur_match = *self.hash.add(hv as usize);
                    *self.hash.add(hv as usize) = self.pos;
                    self.skip_spec(cur_match);
                }
                self.move_pos();
            }
            num -= 1;
            if num == 0 {
                break;
            }
        }
    }

    fn bt3_skip(&mut self, mut num: u32) {
        loop {
            if self.len_limit < 3 {
                self.move_pos_slow();
            } else {
                // SAFETY: 3 bytes readable; hash table sizes from create().
                unsafe {
                    let (h2, hv) = self.hash3(self.buffer);
                    let hash = self.hash;
                    let p = hash.add(K_FIX3_HASH_SIZE as usize + hv as usize);
                    let cur_match = *p;
                    *p = self.pos;
                    *hash.add(h2 as usize) = self.pos;
                    self.skip_spec(cur_match);
                }
                self.move_pos();
            }
            num -= 1;
            if num == 0 {
                break;
            }
        }
    }

    fn bt4_skip(&mut self, mut num: u32) {
        loop {
            if self.len_limit < 4 {
                self.move_pos_slow();
            } else {
                // SAFETY: 4 bytes readable.
                unsafe {
                    let (h2, h3, hv) = self.hash4(self.buffer);
                    let hash = self.hash;
                    let p = hash.add(K_FIX4_HASH_SIZE as usize + hv as usize);
                    let cur_match = *p;
                    let pos = self.pos;
                    *hash.add(h2 as usize) = pos;
                    *hash.add(K_FIX3_HASH_SIZE as usize + h3 as usize) = pos;
                    *p = pos;
                    self.skip_spec(cur_match);
                }
                self.move_pos();
            }
            num -= 1;
            if num == 0 {
                break;
            }
        }
    }

    fn bt5_skip(&mut self, mut num: u32) {
        loop {
            if self.len_limit < 5 {
                self.move_pos_slow();
            } else {
                // SAFETY: 5 bytes readable.
                unsafe {
                    let (h2, h3, hv) = self.hash5(self.buffer);
                    let hash = self.hash;
                    let p = hash.add(K_FIX5_HASH_SIZE as usize + hv as usize);
                    let cur_match = *p;
                    let pos = self.pos;
                    *hash.add(h2 as usize) = pos;
                    *hash.add(K_FIX3_HASH_SIZE as usize + h3 as usize) = pos;
                    *p = pos;
                    self.skip_spec(cur_match);
                }
                self.move_pos();
            }
            num -= 1;
            if num == 0 {
                break;
            }
        }
    }

    /// HC_SKIP_HEADER / HC_SKIP_FOOTER loop. `min_len` and the per-position hash update are
    /// supplied by the caller.
    #[inline(always)]
    fn hc_skip<F: Fn(&Self, *const u8, *mut u32, u32) -> u32>(&mut self, mut num: u32, min_len: u32, f: F) {
        loop {
            if self.len_limit < min_len {
                self.move_pos_slow();
                num -= 1;
                if num == 0 {
                    break;
                }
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
            let cyc_pos = self.cyclic_buffer_pos;
            // SAFETY: cyc_pos + num2 <= cyclic_buffer_size (pos_limit respects it); `num2`
            // positions of data with `len_limit >= min_len` are available.
            unsafe {
                let mut son = self.son.add(cyc_pos as usize);
                self.cyclic_buffer_pos = cyc_pos + num2;
                let mut cur = self.buffer;
                let hash = self.hash;
                loop {
                    let cur_match = f(self, cur, hash, pos);
                    cur = cur.add(1);
                    pos = pos.wrapping_add(1);
                    *son = cur_match;
                    son = son.add(1);
                    num2 -= 1;
                    if num2 == 0 {
                        break;
                    }
                }
                self.buffer = cur;
            }
            self.pos = pos;
            if pos == self.pos_limit {
                self.check_limits();
            }
            if num == 0 {
                break;
            }
        }
    }

    fn hc4_skip(&mut self, num: u32) {
        self.hc_skip(num, 4, |s, cur, hash, pos| unsafe {
            // SAFETY: 4 bytes readable at cur; indexes are masked to table sizes.
            let (h2, h3, hv) = s.hash4(cur);
            let p = hash.add(K_FIX4_HASH_SIZE as usize + hv as usize);
            let cm = *p;
            *hash.add(h2 as usize) = pos;
            *hash.add(K_FIX3_HASH_SIZE as usize + h3 as usize) = pos;
            *p = pos;
            cm
        });
    }

    fn hc5_skip(&mut self, num: u32) {
        self.hc_skip(num, 5, |s, cur, hash, pos| unsafe {
            // SAFETY: 5 bytes readable at cur.
            let (h2, h3, hv) = s.hash5(cur);
            let p = hash.add(K_FIX5_HASH_SIZE as usize + hv as usize);
            let cm = *p;
            *hash.add(h2 as usize) = pos;
            *hash.add(K_FIX3_HASH_SIZE as usize + h3 as usize) = pos;
            *p = pos;
            cm
        });
    }

    /// `Hc3Zip_MatchFinder_Skip`.
    pub fn hc3zip_skip(&mut self, num: u32) {
        self.hc_skip(num, 3, |s, cur, hash, pos| unsafe {
            // SAFETY: 3 bytes readable at cur.
            let hv = s.hash_zip(cur);
            let p = hash.add(hv as usize);
            let cm = *p;
            *p = pos;
            cm
        });
    }
}

/// `MatchFinder_Normalize3`: saturating subtract of `sub_value` from every item.
#[inline(never)]
pub fn normalize3(sub_value: u32, items: &mut [u32]) {
    // The compiler vectorizes this (NEON umax + sub), like LzFind_SaturSub_128.
    for v in items.iter_mut() {
        *v = (*v).max(sub_value) - sub_value;
    }
}

/// `Hc_GetMatchesSpec`. (lenLimit > maxLen)
///
/// # Safety
/// `cur[-cyclic_buffer_size .. len_limit]` readable; `son` has `cyclic_buffer_size` entries;
/// `d` has room for the output pairs.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub unsafe fn hc_get_matches_spec(
    len_limit: usize,
    mut cur_match: u32,
    pos: u32,
    cur: *const u8,
    son: *mut LzRef,
    cyclic_buffer_pos: usize,
    cyclic_buffer_size: u32,
    mut cut_value: u32,
    mut d: *mut u32,
    mut max_len: u32,
) -> *mut u32 {
    unsafe {
        let lim = cur.add(len_limit);
        *son.add(cyclic_buffer_pos) = cur_match;
        loop {
            if cur_match == 0 {
                break;
            }
            let delta = pos.wrapping_sub(cur_match);
            if delta >= cyclic_buffer_size {
                break;
            }
            let idx = cyclic_buffer_pos.wrapping_sub(delta as usize).wrapping_add(if cyclic_buffer_pos < delta as usize {
                cyclic_buffer_size as usize
            } else {
                0
            });
            cur_match = *son.add(idx);
            let diff = delta as usize;
            if *cur.add(max_len as usize) == *cur.add(max_len as usize).sub(diff) {
                let mut c = cur;
                while *c == *c.sub(diff) {
                    c = c.add(1);
                    if c == lim {
                        *d = (lim as usize - cur as usize) as u32;
                        *d.add(1) = delta - 1;
                        return d.add(2);
                    }
                }
                let len = (c as usize - cur as usize) as u32;
                if max_len < len {
                    max_len = len;
                    *d = len;
                    *d.add(1) = delta - 1;
                    d = d.add(2);
                }
            }
            cut_value = cut_value.wrapping_sub(1);
            if cut_value == 0 {
                break;
            }
        }
        d
    }
}

/// `GetMatchesSpec1` (binary tree search + insertion).
///
/// # Safety
/// As for `hc_get_matches_spec`; `son` has `2 * cyclic_buffer_size` entries.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub unsafe fn get_matches_spec1(
    len_limit: u32,
    mut cur_match: u32,
    pos: u32,
    cur: *const u8,
    son: *mut LzRef,
    cyclic_buffer_pos: usize,
    cyclic_buffer_size: u32,
    mut cut_value: u32,
    mut d: *mut u32,
    mut max_len: u32,
) -> *mut u32 {
    unsafe {
        let mut ptr0 = son.add((cyclic_buffer_pos << 1) + 1);
        let mut ptr1 = son.add(cyclic_buffer_pos << 1);
        let mut len0: usize = 0;
        let mut len1: usize = 0;
        let len_limit = len_limit as usize;
        let cm_check = pos.saturating_sub(cyclic_buffer_size);
        if cm_check < cur_match {
            loop {
                let delta = pos.wrapping_sub(cur_match);
                let pair = son.add(
                    (cyclic_buffer_pos.wrapping_sub(delta as usize).wrapping_add(if cyclic_buffer_pos < delta as usize {
                        cyclic_buffer_size as usize
                    } else {
                        0
                    })) << 1,
                );
                let pb = cur.sub(delta as usize);
                let mut len = if len0 < len1 { len0 } else { len1 };
                let pair0 = *pair;
                if *pb.add(len) == *cur.add(len) {
                    len += 1;
                    if len != len_limit && *pb.add(len) == *cur.add(len) {
                        loop {
                            len += 1;
                            if len == len_limit || *pb.add(len) != *cur.add(len) {
                                break;
                            }
                        }
                    }
                    if (max_len as usize) < len {
                        max_len = len as u32;
                        *d = len as u32;
                        *d.add(1) = delta - 1;
                        d = d.add(2);
                        if len == len_limit {
                            *ptr1 = pair0;
                            *ptr0 = *pair.add(1);
                            return d;
                        }
                    }
                }
                if *pb.add(len) < *cur.add(len) {
                    *ptr1 = cur_match;
                    cur_match = *pair.add(1);
                    ptr1 = pair.add(1);
                    len1 = len;
                } else {
                    *ptr0 = cur_match;
                    cur_match = *pair;
                    ptr0 = pair;
                    len0 = len;
                }
                cut_value = cut_value.wrapping_sub(1);
                if cut_value == 0 || cm_check >= cur_match {
                    break;
                }
            }
        }
        *ptr0 = K_EMPTY_HASH_VALUE;
        *ptr1 = K_EMPTY_HASH_VALUE;
        d
    }
}

/// `SkipMatchesSpec`.
///
/// # Safety
/// As for `get_matches_spec1`.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
unsafe fn skip_matches_spec(
    len_limit: u32,
    mut cur_match: u32,
    pos: u32,
    cur: *const u8,
    son: *mut LzRef,
    cyclic_buffer_pos: usize,
    cyclic_buffer_size: u32,
    mut cut_value: u32,
) {
    unsafe {
        let mut ptr0 = son.add((cyclic_buffer_pos << 1) + 1);
        let mut ptr1 = son.add(cyclic_buffer_pos << 1);
        let mut len0: usize = 0;
        let mut len1: usize = 0;
        let len_limit = len_limit as usize;
        let cm_check = pos.saturating_sub(cyclic_buffer_size);
        if cm_check < cur_match {
            loop {
                let delta = pos.wrapping_sub(cur_match);
                let pair = son.add(
                    (cyclic_buffer_pos.wrapping_sub(delta as usize).wrapping_add(if cyclic_buffer_pos < delta as usize {
                        cyclic_buffer_size as usize
                    } else {
                        0
                    })) << 1,
                );
                let pb = cur.sub(delta as usize);
                let mut len = if len0 < len1 { len0 } else { len1 };
                if *pb.add(len) == *cur.add(len) {
                    loop {
                        len += 1;
                        if len == len_limit || *pb.add(len) != *cur.add(len) {
                            break;
                        }
                    }
                    if len == len_limit {
                        *ptr1 = *pair;
                        *ptr0 = *pair.add(1);
                        return;
                    }
                }
                if *pb.add(len) < *cur.add(len) {
                    *ptr1 = cur_match;
                    cur_match = *pair.add(1);
                    ptr1 = pair.add(1);
                    len1 = len;
                } else {
                    *ptr0 = cur_match;
                    cur_match = *pair;
                    ptr0 = pair;
                    len0 = len;
                }
                cut_value = cut_value.wrapping_sub(1);
                if cut_value == 0 || cm_check >= cur_match {
                    break;
                }
            }
        }
        *ptr0 = K_EMPTY_HASH_VALUE;
        *ptr1 = K_EMPTY_HASH_VALUE;
    }
}
