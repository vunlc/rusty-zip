//! Port of 7z2606-src/C/LzFindMt.c and LzFindOpt.c (GetMatchesSpecN_2).
//!
//! Multithreaded match finder: a HASH thread computes hash heads for blocks of positions, a BT
//! thread runs the binary-tree search on them, and the LZ (caller) thread mixes in the short
//! 2/3-byte hash matches. The produced match stream is deterministic and identical to 7-Zip's
//! multithreaded match finder.
//!
//! Shared state lives in one heap block accessed through a raw pointer, exactly like the C code;
//! the synchronisation protocol (semaphores + the two buffer locks) is the original one:
//! * LZ-only fields are in `LzPart`, BT-only fields in `BtPart`, HASH-only in `mf`.
//! * `pointer_to_cur_pos` (LZ) and `bt_buffer` (BT) are also rewritten by the HASH thread in
//!   `MoveBlock`, which it does only while holding both `bt_sync.cs` and `hash_sync.cs`; the
//!   LZ / BT threads hold their lock whenever they use those pointers.
//!
//! Difference from C: the caller's `Read` is not `Send`, so the HASH thread does not read the
//! stream itself; it posts a request that the LZ thread services while it waits for (or fetches)
//! BT blocks (see `sync::Semaphore::pump_read`). Data and output are unchanged.

use crate::lzfind::{K_FIX3_HASH_SIZE, K_HASH2_SIZE, K_HASH3_SIZE, K_LZ_HASH_CRC_SHIFT_1, K_LZ_HASH_CRC_SHIFT_2};
use crate::lzfind::{LzRef, MatchFinder, normalize3};
use crate::rawbuf::RawBuf;
use crate::sync::{Event, RawLock, Semaphore};
use crate::MatchFinderApi;
use std::io::{self, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use sz_core::SzError;

const K_MT_HASH_BLOCK_SIZE: u32 = 1 << 17;
const K_MT_HASH_NUM_BLOCKS: u32 = 1 << 1;
const K_MT_BT_BLOCK_SIZE: u32 = 1 << 16;
const K_MT_BT_NUM_BLOCKS: u32 = 1 << 4;
const K_HASH_BUFFER_SIZE: usize = (K_MT_HASH_BLOCK_SIZE * K_MT_HASH_NUM_BLOCKS) as usize;
const K_BT_BUFFER_SIZE: usize = (K_MT_BT_BLOCK_SIZE * K_MT_BT_NUM_BLOCKS) as usize;
const K_MT_MAX_VAL_FOR_NORMALIZE: u32 = 0xFFFF_FFFF;
const K_EMPTY_HASH_VALUE: u32 = 0;

#[inline(always)]
fn hash_block_offset(i: u32) -> usize {
    ((i & (K_MT_HASH_NUM_BLOCKS - 1)) * K_MT_HASH_BLOCK_SIZE) as usize
}
#[inline(always)]
fn bt_block_offset(i: u32) -> usize {
    ((i & (K_MT_BT_NUM_BLOCKS - 1)) as usize) * K_MT_BT_BLOCK_SIZE as usize
}

struct MtSync {
    num_processed_blocks: u32,
    was_created: bool,
    need_start: bool,
    cs_was_entered: bool,
    exit: AtomicBool,
    stop_writing: AtomicBool,
    can_start: Event,
    was_stopped: Event,
    free_sem: Semaphore,
    filled_sem: Arc<Semaphore>,
    cs: RawLock,
}

impl MtSync {
    fn new() -> Self {
        MtSync {
            num_processed_blocks: 0,
            was_created: false,
            need_start: true,
            cs_was_entered: false,
            exit: AtomicBool::new(true),
            stop_writing: AtomicBool::new(false),
            can_start: Event::new(),
            was_stopped: Event::new(),
            free_sem: Semaphore::new(),
            filled_sem: Arc::new(Semaphore::new()),
            cs: RawLock::new(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Heads {
    H2,
    H3,
    H3b,
    H4,
    H4b,
    H5,
    H5b,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mix {
    None,
    M2,
    M3,
    M4,
}

/// LZ-thread fields.
struct LzPart {
    bt_buf: *mut u32,
    bt_buf_pos: *const u32,
    bt_buf_pos_limit: *const u32,
    lz_pos: u32,
    bt_num_avail_bytes: u32,
    hash: *mut u32,
    fixed_hash_size: u32,
    history_size: u32,
    crc: *const u32,
    mix: Mix,
    failure_lz_bt: bool,
    failure_buf: [u32; 1],
    /// Caller stream serviced for the HASH thread.
    stream: Option<*mut (dyn Read + 'static)>,
    read_error: Option<io::Error>,
}

/// BT-thread fields.
struct BtPart {
    hash_buf: *mut u32,
    hash_buf_pos: u32,
    hash_buf_pos_limit: u32,
    hash_num_avail: u32,
    failure_bt: bool,
    son: *mut LzRef,
    match_max_len: u32,
    num_hash_bytes: u32,
    pos: u32,
    cyclic_buffer_pos: u32,
    cyclic_buffer_size: u32,
    cut_value: u32,
}

struct MtShared {
    lz: LzPart,
    /// LZ: current position pointer (rewritten by HASH in MoveBlock under both locks).
    pointer_to_cur_pos: *const u8,
    bt_sync: MtSync,
    _pad: [u8; 128],
    bt: BtPart,
    /// BT: current position pointer (rewritten by HASH in MoveBlock under both locks).
    bt_buffer: *const u8,
    hash_sync: MtSync,
    heads: Heads,
    mf: MatchFinder,
    bufs: RawBuf<u32>,
}

#[derive(Clone, Copy)]
struct SendPtr(*mut MtShared);
// SAFETY: the pointee is shared under the LzFindMt synchronisation protocol (see module docs).
unsafe impl Send for SendPtr {}

/// Port of `CMatchFinderMt`.
pub struct MatchFinderMt {
    p: *mut MtShared,
    hash_thread: Option<JoinHandle<()>>,
    bt_thread: Option<JoinHandle<()>>,
}

// SAFETY: the LZ side may be moved between threads while the worker threads are stopped or
// running; all cross-thread access follows the protocol in the module docs.
unsafe impl Send for MatchFinderMt {}

// ---------------- MtSync ----------------

#[inline(never)]
unsafe fn mtsync_get_next_block(
    s: *mut MtSync,
    service: Option<(*mut (dyn Read + 'static), *mut Option<io::Error>)>,
) -> u32 {
    unsafe {
        let mut num_blocks = 0;
        if (*s).need_start {
            (*s).num_processed_blocks = 1;
            (*s).need_start = false;
            (*s).stop_writing.store(false, Ordering::SeqCst);
            (*s).exit.store(false, Ordering::SeqCst);
            (*s).was_stopped.reset();
            (*s).can_start.set();
        } else {
            (*s).cs.leave();
            (*s).cs_was_entered = false;
            num_blocks = (*s).num_processed_blocks;
            (*s).num_processed_blocks = num_blocks.wrapping_add(1);
            (*s).free_sem.release1();
        }
        match service {
            Some((stream, err)) => (*s).filled_sem.wait_servicing(Some(stream), &mut *err),
            None => (*s).filled_sem.wait(),
        }
        (*s).cs.enter();
        (*s).cs_was_entered = true;
        num_blocks
    }
}

#[inline(never)]
unsafe fn mtsync_stop_writing(s: *mut MtSync) {
    unsafe {
        if !(*s).was_created || (*s).need_start {
            return;
        }
        if (*s).cs_was_entered {
            (*s).cs.leave();
            (*s).cs_was_entered = false;
        }
        (*s).stop_writing.store(true, Ordering::SeqCst);
        (*s).free_sem.release1();
        (*s).was_stopped.wait();
        (*s).need_start = true;
    }
}

unsafe fn mtsync_init(s: *mut MtSync, num_blocks: u32) -> bool {
    unsafe {
        if !(*s).need_start || (*s).cs_was_entered {
            return false;
        }
        (*s).free_sem.reinit(num_blocks);
        (*s).filled_sem.reinit(0);
        true
    }
}

// ---------------- HASH THREAD ----------------

#[inline(always)]
unsafe fn get_ui16(p: *const u8) -> u32 {
    unsafe { u16::from_le_bytes([*p, *p.add(1)]) as u32 }
}
#[inline(always)]
unsafe fn get_ui24hi_from32(p: *const u8) -> u32 {
    unsafe { u32::from_le_bytes([*p, *p.add(1), *p.add(2), *p.add(3)]) >> 8 }
}

#[inline(always)]
unsafe fn heads_loop<F: Fn(*const u8) -> u32>(
    mut p: *const u8,
    mut pos: u32,
    hash: *mut u32,
    mut heads: *mut u32,
    num_heads: u32,
    f: F,
) {
    unsafe {
        for _ in 0..num_heads {
            let value = f(p) as usize;
            p = p.add(1);
            *heads = pos.wrapping_sub(*hash.add(value));
            heads = heads.add(1);
            *hash.add(value) = pos;
            pos = pos.wrapping_add(1);
        }
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn get_heads(
    kind: Heads,
    p: *const u8,
    pos: u32,
    hash: *mut u32,
    hash_mask: u32,
    heads: *mut u32,
    num_heads: u32,
    crc: &[u32; 256],
) {
    unsafe {
        match kind {
            Heads::H2 => heads_loop(p, pos, hash, heads, num_heads, |p| get_ui16(p)),
            Heads::H3 => heads_loop(p, pos, hash, heads, num_heads, |p| {
                (crc[*p as usize] ^ get_ui16(p.add(1))) & hash_mask
            }),
            Heads::H3b => heads_loop(p, pos, hash, heads, num_heads, |p| get_ui16(p) ^ ((*p.add(2) as u32) << 16)),
            Heads::H4 => {
                let mut crc0 = [0u32; 256];
                let mut crc1 = [0u32; 256];
                for i in 0..256 {
                    let v = crc[i];
                    crc0[i] = v & hash_mask;
                    crc1[i] = (v << K_LZ_HASH_CRC_SHIFT_1) & hash_mask;
                }
                heads_loop(p, pos, hash, heads, num_heads, |p| {
                    crc0[*p as usize] ^ crc1[*p.add(3) as usize] ^ get_ui16(p.add(1))
                })
            }
            Heads::H4b => {
                let mut crc0 = [0u32; 256];
                for i in 0..256 {
                    crc0[i] = crc[i] & hash_mask;
                }
                heads_loop(p, pos, hash, heads, num_heads, |p| crc0[*p as usize] ^ get_ui24hi_from32(p))
            }
            Heads::H5 => {
                let mut crc0 = [0u32; 256];
                let mut crc1 = [0u32; 256];
                let mut crc2 = [0u32; 256];
                for i in 0..256 {
                    let v = crc[i];
                    crc0[i] = v & hash_mask;
                    crc1[i] = (v << K_LZ_HASH_CRC_SHIFT_1) & hash_mask;
                    crc2[i] = (v << K_LZ_HASH_CRC_SHIFT_2) & hash_mask;
                }
                heads_loop(p, pos, hash, heads, num_heads, |p| {
                    crc0[*p as usize] ^ crc1[*p.add(3) as usize] ^ crc2[*p.add(4) as usize] ^ get_ui16(p.add(1))
                })
            }
            Heads::H5b => {
                let mut crc0 = [0u32; 256];
                let mut crc1 = [0u32; 256];
                for i in 0..256 {
                    let v = crc[i];
                    crc0[i] = v & hash_mask;
                    crc1[i] = (v << K_LZ_HASH_CRC_SHIFT_1) & hash_mask;
                }
                heads_loop(p, pos, hash, heads, num_heads, |p| {
                    crc0[*p as usize] ^ crc1[*p.add(4) as usize] ^ get_ui24hi_from32(p)
                })
            }
        }
    }
}

unsafe fn hash_thread_func(mt: *mut MtShared) {
    unsafe {
        let p = &raw mut (*mt).hash_sync;
        loop {
            let mut block_index = 0u32;
            (*p).can_start.wait();
            if (*p).exit.load(Ordering::SeqCst) {
                return;
            }
            (*mt).mf.init_high_hash();
            loop {
                {
                    let mf = &raw mut (*mt).mf;
                    if (*mf).need_move() {
                        (*mt).bt_sync.cs.enter();
                        (*mt).hash_sync.cs.enter();
                        {
                            let before = (*mf).buffer;
                            (*mf).move_block();
                            let offset = before as usize - (*mf).buffer as usize;
                            (*mt).pointer_to_cur_pos = (*mt).pointer_to_cur_pos.wrapping_sub(offset);
                            (*mt).bt_buffer = (*mt).bt_buffer.wrapping_sub(offset);
                        }
                        (*mt).hash_sync.cs.leave();
                        (*mt).bt_sync.cs.leave();
                        continue;
                    }

                    (*p).free_sem.wait();
                    if (*p).exit.load(Ordering::SeqCst) {
                        return;
                    }
                    if (*p).stop_writing.load(Ordering::SeqCst) {
                        break;
                    }

                    (*mf).read_if_required();
                    {
                        let heads = (*mt).bt.hash_buf.add(hash_block_offset(block_index));
                        block_index = block_index.wrapping_add(1);
                        let mut num = (*mf).get_num_available_bytes();
                        *heads = 2;
                        *heads.add(1) = num;
                        if num >= (*mf).num_hash_bytes {
                            num = num - (*mf).num_hash_bytes + 1;
                            if num > K_MT_HASH_BLOCK_SIZE - 2 {
                                num = K_MT_HASH_BLOCK_SIZE - 2;
                            }
                            if (*mf).pos > K_MT_MAX_VAL_FOR_NORMALIZE - num {
                                let sub_value =
                                    (*mf).pos.wrapping_sub((*mf).history_size).wrapping_sub(1);
                                (*mf).pos = (*mf).pos.wrapping_sub(sub_value);
                                (*mf).stream_pos = (*mf).stream_pos.wrapping_sub(sub_value);
                                normalize3(
                                    sub_value,
                                    std::slice::from_raw_parts_mut(
                                        (*mf).hash.add((*mf).fixed_hash_size as usize),
                                        (*mf).hash_mask as usize + 1,
                                    ),
                                );
                            }
                            *heads = 2 + num;
                            get_heads(
                                (*mt).heads,
                                (*mf).buffer,
                                (*mf).pos,
                                (*mf).hash.add((*mf).fixed_hash_size as usize),
                                (*mf).hash_mask,
                                heads.add(2),
                                num,
                                &(*mf).crc,
                            );
                        }
                        (*mf).pos = (*mf).pos.wrapping_add(num);
                        (*mf).buffer = (*mf).buffer.wrapping_add(num as usize);
                    }
                }
                (*p).filled_sem.release1();
            }
            (*p).was_stopped.set();
        }
    }
}

// ---------------- BT THREAD ----------------

/// `GetMatchesSpecN_2` from LzFindOpt.c.
///
/// # Safety
/// Pointers per the BT-thread invariants: `cur[-cbs .. lenLimit]` readable, `son` has
/// `2 * cbs` entries, `d .. limit + 3 + 2*maxLen` writable, `hash .. size` readable.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
unsafe fn get_matches_spec_n2(
    mut len_limit: *const u8,
    mut pos: usize,
    mut cur: *const u8,
    son: *mut LzRef,
    cut_value0: u32,
    mut d: *mut u32,
    max_len0: usize,
    mut hash: *const u32,
    limit: *const u32,
    size: *const u32,
    mut cbp: usize,
    cyclic_buffer_size: u32,
    pos_res: &mut u32,
) -> *mut u32 {
    unsafe {
        loop {
            if hash == size {
                break;
            }
            let mut delta = *hash;
            hash = hash.add(1);
            if delta == 0 {
                return std::ptr::null_mut();
            }
            len_limit = len_limit.add(1);

            let mut cbs = cyclic_buffer_size;
            if (pos as u32) < cbs {
                if delta > pos as u32 {
                    return std::ptr::null_mut();
                }
                cbs = pos as u32;
            }

            if delta >= cbs {
                let ptr1 = son.add(cbp << 1);
                *d = 0;
                d = d.add(1);
                *ptr1 = K_EMPTY_HASH_VALUE;
                *ptr1.add(1) = K_EMPTY_HASH_VALUE;
            } else {
                d = d.add(1);
                let distances = d;
                let mut ptr0 = son.add((cbp << 1) + 1);
                let mut ptr1 = son.add(cbp << 1);
                let mut cut_value = cut_value0;
                let mut len0 = cur;
                let mut len1 = cur;
                let mut max_len = cur.add(max_len0);
                loop {
                    let pair = son.add(
                        ((cbp as isize - delta as isize
                            + (if cbp < delta as usize { cbs } else { 0 }) as isize) as usize)
                            << 1,
                    );
                    let diff = -(delta as isize);
                    let mut len = if len0 < len1 { len0 } else { len1 };
                    let pair0 = *pair;
                    if *len.offset(diff) == *len {
                        len = len.add(1);
                        if len != len_limit && *len.offset(diff) == *len {
                            loop {
                                len = len.add(1);
                                if len == len_limit || *len.offset(diff) != *len {
                                    break;
                                }
                            }
                        }
                        if max_len < len {
                            max_len = len;
                            *d = (len as usize - cur as usize) as u32;
                            *d.add(1) = delta - 1;
                            d = d.add(2);
                            if len == len_limit {
                                let pair1 = *pair.add(1);
                                *ptr1 = pair0;
                                *ptr0 = pair1;
                                *distances.sub(1) = ((d as usize - distances as usize) / 4) as u32;
                                // USE_LONG_MATCH_OPT
                                if hash == size
                                    || *hash != delta
                                    || *len_limit.offset(diff) != *len_limit
                                    || d as *const u32 >= limit
                                {
                                    break;
                                }
                                loop {
                                    *d = 2;
                                    *d.add(1) = (len_limit as usize - cur as usize) as u32;
                                    *d.add(2) = delta - 1;
                                    d = d.add(3);
                                    cur = cur.add(1);
                                    len_limit = len_limit.add(1);
                                    cbp += 1;
                                    {
                                        let dest = son.add(cbp << 1);
                                        let src = dest.offset(
                                            (diff + (if cbp < delta as usize { cbs } else { 0 }) as isize) << 1,
                                        );
                                        let p0 = *src;
                                        let p1 = *src.add(1);
                                        *dest = p0;
                                        *dest.add(1) = p1;
                                    }
                                    pos += 1;
                                    hash = hash.add(1);
                                    if hash == size
                                        || *hash != delta
                                        || *len_limit.offset(diff) != *len_limit
                                        || d as *const u32 >= limit
                                    {
                                        break;
                                    }
                                }
                                break;
                            }
                        }
                    }
                    {
                        let cur_match = (pos as u32).wrapping_sub(delta);
                        if *len.offset(diff) < *len {
                            delta = *pair.add(1);
                            *ptr1 = cur_match;
                            ptr1 = pair.add(1);
                            len1 = len;
                            if delta >= cur_match {
                                return std::ptr::null_mut();
                            }
                        } else {
                            delta = *pair;
                            *ptr0 = cur_match;
                            ptr0 = pair;
                            len0 = len;
                            if delta >= cur_match {
                                return std::ptr::null_mut();
                            }
                        }
                        delta = (pos as u32).wrapping_sub(delta);
                        cut_value -= 1;
                        if cut_value == 0 || delta >= cbs {
                            *ptr0 = K_EMPTY_HASH_VALUE;
                            *ptr1 = K_EMPTY_HASH_VALUE;
                            *distances.sub(1) = ((d as usize - distances as usize) / 4) as u32;
                            break;
                        }
                    }
                }
            }
            pos += 1;
            cbp += 1;
            cur = cur.add(1);
            if d as *const u32 >= limit {
                break;
            }
        }
        *pos_res = pos as u32;
        d
    }
}

unsafe fn bt_get_matches(mt: *mut MtShared, mut d: *mut u32) {
    unsafe {
        let mut num_processed: u32 = 0;
        let mut cur_pos: u32 = 2;
        let limit = K_MT_BT_BLOCK_SIZE - (*mt).bt.match_max_len * 2;
        *d.add(1) = (*mt).bt.hash_num_avail;
        if (*mt).bt.failure_bt {
            *d = 0;
            return;
        }
        while cur_pos < limit {
            if (*mt).bt.hash_buf_pos == (*mt).bt.hash_buf_pos_limit {
                let avail;
                {
                    let bi = mtsync_get_next_block(&raw mut (*mt).hash_sync, None);
                    let k = hash_block_offset(bi);
                    let h = (*mt).bt.hash_buf.add(k);
                    avail = *h.add(1);
                    (*mt).bt.hash_buf_pos_limit = k as u32 + *h;
                    (*mt).bt.hash_num_avail = avail;
                    (*mt).bt.hash_buf_pos = k as u32 + 2;
                }
                {
                    let mut avail_sum = num_processed.wrapping_add(avail);
                    if avail_sum < num_processed {
                        avail_sum = u32::MAX;
                    }
                    *d.add(1) = avail_sum;
                }
                if avail >= (*mt).bt.num_hash_bytes {
                    continue;
                }
                (*mt).bt.hash_num_avail = 0;
                *d = cur_pos + avail;
                d = d.add(cur_pos as usize);
                for _ in 0..avail {
                    *d = 0;
                    d = d.add(1);
                }
                return;
            }
            {
                let bt = &raw mut (*mt).bt;
                let mut size = (*bt).hash_buf_pos_limit - (*bt).hash_buf_pos;
                let mut pos = (*bt).pos;
                let mut cyclic_buffer_pos = (*bt).cyclic_buffer_pos;
                let mut len_limit = (*bt).match_max_len;
                if len_limit >= (*bt).hash_num_avail {
                    len_limit = (*bt).hash_num_avail;
                }
                {
                    let mut size2 = (*bt).hash_num_avail - len_limit + 1;
                    if size2 < size {
                        size = size2;
                    }
                    size2 = (*bt).cyclic_buffer_size - cyclic_buffer_pos;
                    if size2 < size {
                        size = size2;
                    }
                }
                if pos > K_MT_MAX_VAL_FOR_NORMALIZE - size {
                    let sub_value = pos - (*bt).cyclic_buffer_size;
                    pos -= sub_value;
                    (*bt).pos = pos;
                    normalize3(
                        sub_value,
                        std::slice::from_raw_parts_mut((*bt).son, (*bt).cyclic_buffer_size as usize * 2),
                    );
                }
                {
                    let mut pos_res = pos;
                    let buffer = (*mt).bt_buffer;
                    let hb = (*bt).hash_buf.add((*bt).hash_buf_pos as usize);
                    let d_end = get_matches_spec_n2(
                        buffer.add(len_limit as usize).wrapping_sub(1),
                        pos as usize,
                        buffer,
                        (*bt).son,
                        (*bt).cut_value,
                        d.add(cur_pos as usize),
                        ((*bt).num_hash_bytes - 1) as usize,
                        hb,
                        d.add(limit as usize),
                        hb.add(size as usize),
                        cyclic_buffer_pos as usize,
                        (*bt).cyclic_buffer_size,
                        &mut pos_res,
                    );
                    if d_end.is_null() {
                        (*bt).failure_bt = true;
                        *d = 0;
                        return;
                    }
                    cur_pos = ((d_end as usize - d as usize) / 4) as u32;
                    let processed = pos_res.wrapping_sub(pos);
                    pos = pos_res;
                    (*bt).hash_buf_pos += processed;
                    cyclic_buffer_pos += processed;
                    (*mt).bt_buffer = buffer.add(processed as usize);
                }
                {
                    let processed = pos.wrapping_sub((*bt).pos);
                    num_processed = num_processed.wrapping_add(processed);
                    (*bt).hash_num_avail -= processed;
                    (*bt).pos = pos;
                }
                if cyclic_buffer_pos == (*bt).cyclic_buffer_size {
                    cyclic_buffer_pos = 0;
                }
                (*bt).cyclic_buffer_pos = cyclic_buffer_pos;
            }
        }
        *d = cur_pos;
    }
}

unsafe fn bt_fill_block(mt: *mut MtShared, global_block_index: u32) {
    unsafe {
        let sync = &raw mut (*mt).hash_sync;
        if !(*sync).need_start {
            (*sync).cs.enter();
            (*sync).cs_was_entered = true;
        }
        bt_get_matches(mt, (*mt).lz.bt_buf.add(bt_block_offset(global_block_index)));
        (*sync).cs.leave();
        (*sync).cs_was_entered = false;
    }
}

unsafe fn bt_thread_func(mt: *mut MtShared) {
    unsafe {
        let p = &raw mut (*mt).bt_sync;
        loop {
            let mut block_index = 0u32;
            (*p).can_start.wait();
            loop {
                if (*p).exit.load(Ordering::SeqCst) {
                    return;
                }
                (*p).free_sem.wait();
                if (*p).stop_writing.load(Ordering::SeqCst) {
                    break;
                }
                bt_fill_block(mt, block_index);
                block_index = block_index.wrapping_add(1);
                (*p).filled_sem.release1();
            }
            mtsync_stop_writing(&raw mut (*mt).hash_sync);
            (*p).was_stopped.set();
        }
    }
}

// ---------------- LZ side ----------------

impl MatchFinderMt {
    /// `MatchFinderMt_Construct`. `mf` carries the settings (`bt_mode` must be set, plus
    /// `num_hash_bytes`, `cut_value`, `big_hash`, `expected_data_size`, direct input if used).
    pub fn new(mf: MatchFinder) -> Self {
        let sh = Box::new(MtShared {
            lz: LzPart {
                bt_buf: std::ptr::null_mut(),
                bt_buf_pos: std::ptr::null(),
                bt_buf_pos_limit: std::ptr::null(),
                lz_pos: 0,
                bt_num_avail_bytes: 0,
                hash: std::ptr::null_mut(),
                fixed_hash_size: 0,
                history_size: 0,
                crc: std::ptr::null(),
                mix: Mix::None,
                failure_lz_bt: false,
                failure_buf: [0],
                stream: None,
                read_error: None,
            },
            pointer_to_cur_pos: std::ptr::null(),
            bt_sync: MtSync::new(),
            _pad: [0; 128],
            bt: BtPart {
                hash_buf: std::ptr::null_mut(),
                hash_buf_pos: 0,
                hash_buf_pos_limit: 0,
                hash_num_avail: 0,
                failure_bt: false,
                son: std::ptr::null_mut(),
                match_max_len: 0,
                num_hash_bytes: 0,
                pos: 0,
                cyclic_buffer_pos: 0,
                cyclic_buffer_size: 0,
                cut_value: 0,
            },
            bt_buffer: std::ptr::null(),
            hash_sync: MtSync::new(),
            heads: Heads::H4,
            mf,
            bufs: RawBuf::empty(),
        });
        MatchFinderMt { p: Box::into_raw(sh), hash_thread: None, bt_thread: None }
    }

    /// Settings of the inner single-threaded match finder (only while threads are stopped).
    pub fn mf(&self) -> &MatchFinder {
        // SAFETY: threads don't run between release_stream() and init().
        unsafe { &(*self.p).mf }
    }
    /// Mutable access to the inner match finder (only while threads are stopped, i.e. before
    /// `init` or after `release_stream`).
    pub fn mf_mut(&mut self) -> &mut MatchFinder {
        // SAFETY: see mf().
        unsafe { &mut (*self.p).mf }
    }

    /// `MatchFinderMt_Create`.
    pub fn create(
        &mut self,
        history_size: u32,
        mut keep_add_buffer_before: u32,
        match_max_len: u32,
        mut keep_add_buffer_after: u32,
    ) -> Result<(), SzError> {
        let p = self.p;
        // SAFETY: threads are stopped (need_start) while creating.
        unsafe {
            self.release_stream();
            (*p).lz.history_size = history_size;
            if K_MT_BT_BLOCK_SIZE <= match_max_len * 4 {
                return Err(SzError::InvalidArg("matchMaxLen".into()));
            }
            if (*p).bufs.is_empty() {
                (*p).bufs =
                    RawBuf::new_zeroed(K_HASH_BUFFER_SIZE + K_BT_BUFFER_SIZE).ok_or(SzError::OutOfMemory)?;
                (*p).bt.hash_buf = (*p).bufs.as_mut_ptr();
                (*p).lz.bt_buf = (*p).bt.hash_buf.add(K_HASH_BUFFER_SIZE);
            }
            keep_add_buffer_before += (K_HASH_BUFFER_SIZE + K_BT_BUFFER_SIZE) as u32;
            keep_add_buffer_after += K_MT_HASH_BLOCK_SIZE;
            (*p).mf.create(history_size, keep_add_buffer_before, match_max_len, keep_add_buffer_after)?;
            if (*p).mf.direct_input {
                (*p).mf.clear_stream();
            } else {
                (*p).mf.set_pump((*p).bt_sync.filled_sem.clone());
            }
            if !(*p).hash_sync.was_created {
                let sp = SendPtr(p);
                self.hash_thread = Some(
                    std::thread::Builder::new()
                        .name("lzfind-hash".into())
                        .spawn(move || {
                            let sp = sp;
                            hash_thread_func(sp.0)
                        })
                        .map_err(|e| SzError::Other(e.to_string()))?,
                );
                (*p).hash_sync.was_created = true;
                (*p).hash_sync.need_start = true;
            }
            if !(*p).bt_sync.was_created {
                let sp = SendPtr(p);
                self.bt_thread = Some(
                    std::thread::Builder::new()
                        .name("lzfind-bt".into())
                        .spawn(move || {
                            let sp = sp;
                            bt_thread_func(sp.0)
                        })
                        .map_err(|e| SzError::Other(e.to_string()))?,
                );
                (*p).bt_sync.was_created = true;
                (*p).bt_sync.need_start = true;
            }
        }
        Ok(())
    }

    /// Input stream (serviced on the caller thread for the HASH thread).
    ///
    /// # Safety
    /// Same contract as [`MatchFinder::set_stream`]: `stream` must stay valid until
    /// `release_stream` has been called.
    pub unsafe fn set_stream(&mut self, stream: &mut dyn Read) {
        let s: *mut (dyn Read + '_) = stream;
        // SAFETY: lifetime erased; caller contract.
        let s: *mut (dyn Read + 'static) = unsafe { std::mem::transmute(s) };
        unsafe {
            (*self.p).lz.stream = Some(s);
            if !(*self.p).mf.direct_input {
                (*self.p).mf.set_pump((*self.p).bt_sync.filled_sem.clone());
            }
        }
    }

    /// `MatchFinderMt_ReleaseStream`: stops the worker threads (required at the end of each
    /// stream, before reusing or dropping the stream).
    pub fn release_stream(&mut self) {
        // SAFETY: LZ-thread call; protocol as in C.
        unsafe {
            let p = self.p;
            if (*p).bt_sync.was_created && !(*p).bt_sync.need_start {
                // unblock a HASH thread waiting for a pump read before stopping
                (*p).bt_sync.filled_sem.pump_close();
            }
            mtsync_stop_writing(&raw mut (*p).bt_sync);
            (*p).lz.stream = None;
        }
    }

    /// `failure_LZ_BT` (internal data failure detected in BT thread).
    pub fn failure(&self) -> bool {
        // SAFETY: LZ-thread field.
        unsafe { (*self.p).lz.failure_lz_bt }
    }

    /// Read error from the input stream, if any.
    pub fn take_error(&mut self) -> Option<io::Error> {
        // SAFETY: LZ-thread field.
        unsafe { (*self.p).lz.read_error.take() }
    }
    pub fn has_error(&self) -> bool {
        // SAFETY: LZ-thread field.
        unsafe { (*self.p).lz.read_error.is_some() }
    }

    /// `MatchFinderMt_InitMt` + `MatchFinderMt_Init` (+ `CreateVTable` selection).
    fn init_impl(&mut self) {
        self.release_stream_keep();
        let p = self.p;
        // SAFETY: threads are stopped here.
        unsafe {
            let ok1 = mtsync_init(&raw mut (*p).hash_sync, K_MT_HASH_NUM_BLOCKS);
            let ok2 = mtsync_init(&raw mut (*p).bt_sync, K_MT_BT_NUM_BLOCKS);
            debug_assert!(ok1 && ok2);
            let mf = &mut (*p).mf;
            // vtable selection (MatchFinderMt_CreateVTable)
            let (heads, mix) = match mf.num_hash_bytes {
                2 => (Heads::H2, Mix::None),
                3 => (if mf.big_hash { Heads::H3b } else { Heads::H3 }, Mix::M2),
                4 => (if mf.big_hash { Heads::H4b } else { Heads::H4 }, Mix::M3),
                _ => (if mf.big_hash { Heads::H5b } else { Heads::H5 }, Mix::M4),
            };
            (*p).heads = heads;
            let lz = &mut (*p).lz;
            lz.mix = mix;
            lz.bt_buf_pos = std::ptr::null();
            lz.bt_buf_pos_limit = std::ptr::null();
            (*p).bt.hash_buf_pos = 0;
            (*p).bt.hash_buf_pos_limit = 0;
            (*p).bt.hash_num_avail = 0;
            (*p).bt.failure_bt = false;

            mf.init_4();
            mf.init_low_hash();

            (*p).pointer_to_cur_pos = mf.buffer;
            lz.bt_num_avail_bytes = 0;
            lz.failure_lz_bt = false;
            lz.lz_pos = 1;
            lz.hash = mf.hash;
            lz.fixed_hash_size = mf.fixed_hash_size;
            lz.crc = mf.crc.as_ptr();
            lz.read_error = None;

            let bt = &mut (*p).bt;
            bt.son = mf.son;
            bt.match_max_len = mf.match_max_len;
            bt.num_hash_bytes = mf.num_hash_bytes;
            bt.pos = mf.pos;
            bt.cyclic_buffer_pos = bt.pos;
            bt.cyclic_buffer_size = mf.cyclic_buffer_size;
            (*p).bt_buffer = mf.buffer;
            bt.cut_value = mf.cut_value;
        }
    }

    fn release_stream_keep(&mut self) {
        // like release_stream but keeps the stream pointer
        // SAFETY: LZ-thread call.
        unsafe {
            let p = self.p;
            if (*p).bt_sync.was_created && !(*p).bt_sync.need_start {
                (*p).bt_sync.filled_sem.pump_close();
            }
            mtsync_stop_writing(&raw mut (*p).bt_sync);
        }
    }

    #[inline(never)]
    unsafe fn get_next_block_bt(&mut self) -> u32 {
        let p = self.p;
        unsafe {
            if (*p).lz.failure_lz_bt {
                (*p).lz.bt_buf_pos = (*p).lz.failure_buf.as_ptr();
            } else {
                let service = (*p)
                    .lz
                    .stream
                    .map(|s| (s, &raw mut (*p).lz.read_error));
                if let Some((s, e)) = service {
                    (*p).bt_sync.filled_sem.service(s, &mut *e);
                }
                let bi = mtsync_get_next_block(&raw mut (*p).bt_sync, service);
                let bt = (*p).lz.bt_buf.add(bt_block_offset(bi));
                let lz = &mut (*p).lz;
                let num_items = *bt;
                lz.bt_buf_pos_limit = bt.add(num_items as usize);
                lz.bt_num_avail_bytes = *bt.add(1);
                lz.bt_buf_pos = bt.add(2);
                if !(2..=K_MT_BT_BLOCK_SIZE).contains(&num_items) {
                    lz.failure_buf[0] = 0;
                    lz.bt_buf_pos = lz.failure_buf.as_ptr();
                    lz.bt_buf_pos_limit = lz.failure_buf.as_ptr().add(1);
                    lz.failure_lz_bt = true;
                }
                if lz.lz_pos >= K_MT_MAX_VAL_FOR_NORMALIZE - K_MT_BT_BLOCK_SIZE {
                    let sub_value = lz.lz_pos.wrapping_sub(lz.history_size).wrapping_sub(1);
                    lz.lz_pos -= sub_value;
                    normalize3(sub_value, std::slice::from_raw_parts_mut(lz.hash, lz.fixed_hash_size as usize));
                }
            }
            (*p).lz.bt_num_avail_bytes
        }
    }

    #[inline(always)]
    unsafe fn mix_matches(&mut self, match_min_pos: u32, mut d: *mut u32) -> *mut u32 {
        let p = self.p;
        unsafe {
            let lz = &mut (*p).lz;
            let hash = lz.hash;
            let cur = (*p).pointer_to_cur_pos;
            let m = lz.lz_pos;
            let crc = lz.crc;
            let off = |c: u32| (c as isize).wrapping_sub(m as isize);
            match lz.mix {
                Mix::None => d,
                Mix::M2 => {
                    let h2 = (*crc.add(*cur as usize) ^ *cur.add(1) as u32) & (K_HASH2_SIZE - 1);
                    let c2 = *hash.add(h2 as usize);
                    *hash.add(h2 as usize) = m;
                    if c2 >= match_min_pos && *cur.offset(off(c2)) == *cur {
                        *d = 2;
                        *d.add(1) = m - c2 - 1;
                        d = d.add(2);
                    }
                    d
                }
                Mix::M3 | Mix::M4 => {
                    let temp = *crc.add(*cur as usize) ^ *cur.add(1) as u32;
                    let h2 = temp & (K_HASH2_SIZE - 1);
                    let h3 = (temp ^ ((*cur.add(2) as u32) << 8)) & (K_HASH3_SIZE - 1);
                    let c2 = *hash.add(h2 as usize);
                    let c3 = *hash.add(K_FIX3_HASH_SIZE as usize + h3 as usize);
                    *hash.add(h2 as usize) = m;
                    *hash.add(K_FIX3_HASH_SIZE as usize + h3 as usize) = m;
                    if lz.mix == Mix::M3 {
                        if c2 >= match_min_pos && *cur.offset(off(c2)) == *cur {
                            *d.add(1) = m - c2 - 1;
                            if *cur.offset(off(c2) + 2) == *cur.add(2) {
                                *d = 3;
                                return d.add(2);
                            }
                            *d = 2;
                            d = d.add(2);
                        }
                        if c3 >= match_min_pos && *cur.offset(off(c3)) == *cur {
                            *d = 3;
                            *d.add(1) = m - c3 - 1;
                            d = d.add(2);
                        }
                        d
                    } else {
                        if c2 >= match_min_pos && *cur.offset(off(c2)) == *cur {
                            *d.add(1) = m - c2 - 1;
                            if *cur.offset(off(c2) + 2) == *cur.add(2) {
                                if *cur.offset(off(c2) + 3) == *cur.add(3) {
                                    *d = 4;
                                    return d.add(2);
                                }
                                *d = 3;
                                d = d.add(2);
                                return d;
                            }
                            *d = 2;
                            d = d.add(2);
                        }
                        if c3 >= match_min_pos && *cur.offset(off(c3)) == *cur {
                            *d.add(1) = m - c3 - 1;
                            if *cur.offset(off(c3) + 3) == *cur.add(3) {
                                *d = 4;
                                return d.add(2);
                            }
                            *d = 3;
                            d = d.add(2);
                        }
                        d
                    }
                }
            }
        }
    }

    #[inline(always)]
    unsafe fn get_next_block_if_required(&mut self) {
        unsafe {
            if (*self.p).lz.bt_buf_pos == (*self.p).lz.bt_buf_pos_limit {
                self.get_next_block_bt();
            }
        }
    }

    #[inline(always)]
    fn increase_lz_pos(&mut self) {
        // SAFETY: LZ-thread fields; the position stays inside the window.
        unsafe {
            (*self.p).lz.lz_pos = (*self.p).lz.lz_pos.wrapping_add(1);
            (*self.p).pointer_to_cur_pos = (*self.p).pointer_to_cur_pos.add(1);
        }
    }
}

impl MatchFinderApi for MatchFinderMt {
    fn init(&mut self) {
        self.init_impl();
    }

    #[inline(always)]
    fn get_num_available_bytes(&mut self) -> u32 {
        // SAFETY: LZ-thread fields.
        unsafe {
            if (*self.p).lz.bt_buf_pos != (*self.p).lz.bt_buf_pos_limit {
                return (*self.p).lz.bt_num_avail_bytes;
            }
            self.get_next_block_bt()
        }
    }

    #[inline(always)]
    fn get_pointer_to_current_pos(&self) -> *const u8 {
        // SAFETY: LZ-thread field.
        unsafe { (*self.p).pointer_to_cur_pos }
    }

    fn get_matches(&mut self, distances: &mut [u32]) -> usize {
        let d0 = distances.as_mut_ptr();
        let p = self.p;
        // SAFETY: get_num_available_bytes() was called before (API contract), so bt_buf_pos
        // points to a valid record of the current BT block.
        let d = unsafe {
            let mut d = d0;
            let mut bt = (*p).lz.bt_buf_pos;
            let mut len = *bt;
            bt = bt.add(1);
            let avail = (*p).lz.bt_num_avail_bytes.wrapping_sub(1);
            (*p).lz.bt_num_avail_bytes = avail;
            (*p).lz.bt_buf_pos = bt.add(len as usize);
            if (*p).lz.mix == Mix::None {
                // MatchFinderMt2_GetMatches
                std::ptr::copy_nonoverlapping(bt, d, len as usize);
                d = d.add(len as usize);
            } else if len == 0 {
                if avail >= (5 - 1) - 1 {
                    let mut m = (*p).lz.lz_pos;
                    let hs = (*p).lz.history_size;
                    if m > hs {
                        m -= hs;
                    } else {
                        m = 1;
                    }
                    d = self.mix_matches(m, d);
                }
            } else {
                d = self.mix_matches((*p).lz.lz_pos.wrapping_sub(*bt.add(1)), d);
                loop {
                    *d = *bt;
                    *d.add(1) = *bt.add(1);
                    bt = bt.add(2);
                    d = d.add(2);
                    len -= 2;
                    if len == 0 {
                        break;
                    }
                }
            }
            d
        };
        self.increase_lz_pos();
        let n = (d as usize - d0 as usize) / 4;
        debug_assert!(n <= distances.len());
        n
    }

    fn skip(&mut self, mut num: u32) {
        let p = self.p;
        // SAFETY: LZ-thread fields; blocks fetched when exhausted.
        unsafe {
            let mix = (*p).lz.mix;
            loop {
                self.get_next_block_if_required();
                let a = (*p).lz.bt_num_avail_bytes;
                (*p).lz.bt_num_avail_bytes = a.wrapping_sub(1);
                match mix {
                    Mix::None => {}
                    Mix::M2 => {
                        if a >= 2 {
                            let cur = (*p).pointer_to_cur_pos;
                            let crc = (*p).lz.crc;
                            let h2 = (*crc.add(*cur as usize) ^ *cur.add(1) as u32) & (K_HASH2_SIZE - 1);
                            *(*p).lz.hash.add(h2 as usize) = (*p).lz.lz_pos;
                        }
                    }
                    Mix::M3 | Mix::M4 => {
                        if a >= 3 {
                            let cur = (*p).pointer_to_cur_pos;
                            let crc = (*p).lz.crc;
                            let temp = *crc.add(*cur as usize) ^ *cur.add(1) as u32;
                            let h2 = temp & (K_HASH2_SIZE - 1);
                            let h3 = (temp ^ ((*cur.add(2) as u32) << 8)) & (K_HASH3_SIZE - 1);
                            let hash = (*p).lz.hash;
                            *hash.add(K_FIX3_HASH_SIZE as usize + h3 as usize) = (*p).lz.lz_pos;
                            *hash.add(h2 as usize) = (*p).lz.lz_pos;
                        }
                    }
                }
                self.increase_lz_pos();
                let bp = (*p).lz.bt_buf_pos;
                (*p).lz.bt_buf_pos = bp.add(*bp as usize + 1);
                num -= 1;
                if num == 0 {
                    break;
                }
            }
        }
    }
}

impl Drop for MatchFinderMt {
    fn drop(&mut self) {
        // MatchFinderMt_Destruct
        self.release_stream();
        let p = self.p;
        // SAFETY: protocol of MtSync_Destruct; threads are joined before freeing.
        unsafe {
            for (s, h) in [
                (&raw mut (*p).bt_sync, self.bt_thread.take()),
                (&raw mut (*p).hash_sync, self.hash_thread.take()),
            ] {
                if (*s).was_created {
                    mtsync_stop_writing(s);
                    (*s).exit.store(true, Ordering::SeqCst);
                    (*s).can_start.set();
                    if let Some(h) = h {
                        let _ = h.join();
                    }
                    (*s).was_created = false;
                }
            }
            drop(Box::from_raw(p));
        }
    }
}
