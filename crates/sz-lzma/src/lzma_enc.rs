//! Port of 7z2606-src/C/LzmaEnc.c (and LzmaEnc.h).
//!
//! The encoder core (`LzmaEnc`) with the optimal parser (`GetOptimum`), the fast parser
//! (`GetOptimumFast`), price tables and the range encoder. The match finder is either the
//! single-threaded `sz_lzfind::MatchFinder` or the multithreaded `sz_lzfind::MatchFinderMt`
//! (used when `num_threads > 1`, normal mode and binary-tree match finder, like 7-Zip).
//! The parsing code is generic over the match finder so both variants are statically dispatched.

use std::io::{self, Read, Write};
use sz_core::SzError;
use sz_lzfind::{MatchFinder, MatchFinderApi, MatchFinderMt};

pub const LZMA_PROPS_SIZE: usize = 5;

const K_LZMA_MAX_HISTORY_SIZE: u32 = 15 << 28;
const K_TOP_VALUE: u32 = 1 << 24;
const K_NUM_BIT_MODEL_TOTAL_BITS: u32 = 11;
const K_BIT_MODEL_TOTAL: u32 = 1 << K_NUM_BIT_MODEL_TOTAL_BITS;
const K_NUM_MOVE_BITS: u32 = 5;
const K_PROB_INIT_VALUE: u16 = (K_BIT_MODEL_TOTAL >> 1) as u16;
const K_NUM_MOVE_REDUCING_BITS: u32 = 4;
const K_NUM_BIT_PRICE_SHIFT_BITS: u32 = 4;
const REP_LEN_COUNT: i32 = 64;

const LZMA_NUM_REPS: usize = 4;
const K_NUM_OPTS: usize = 1 << 11;
const K_PACK_RESERVE: usize = K_NUM_OPTS * 8;
const K_NUM_LEN_TO_POS_STATES: usize = 4;
const K_NUM_POS_SLOT_BITS: u32 = 6;
const K_DIC_LOG_SIZE_MAX: u32 = 32;
const K_DIST_TABLE_SIZE_MAX: usize = (K_DIC_LOG_SIZE_MAX * 2) as usize;
const K_NUM_ALIGN_BITS: u32 = 4;
const K_ALIGN_TABLE_SIZE: usize = 1 << K_NUM_ALIGN_BITS;
const K_ALIGN_MASK: u32 = (K_ALIGN_TABLE_SIZE - 1) as u32;
const K_START_POS_MODEL_INDEX: u32 = 4;
const K_END_POS_MODEL_INDEX: u32 = 14;
const K_NUM_FULL_DISTANCES: usize = 1 << (K_END_POS_MODEL_INDEX >> 1);

const LZMA_PB_MAX: u32 = 4;
const LZMA_LC_MAX: u32 = 8;
const LZMA_LP_MAX: u32 = 4;
const LZMA_NUM_PB_STATES_MAX: usize = 1 << LZMA_PB_MAX;

const K_LEN_NUM_LOW_BITS: u32 = 3;
const K_LEN_NUM_LOW_SYMBOLS: usize = 1 << K_LEN_NUM_LOW_BITS;
const K_LEN_NUM_HIGH_BITS: u32 = 8;
const K_LEN_NUM_HIGH_SYMBOLS: usize = 1 << K_LEN_NUM_HIGH_BITS;
const K_LEN_NUM_SYMBOLS_TOTAL: usize = K_LEN_NUM_LOW_SYMBOLS * 2 + K_LEN_NUM_HIGH_SYMBOLS;

pub const LZMA_MATCH_LEN_MIN: u32 = 2;
pub const LZMA_MATCH_LEN_MAX: u32 = LZMA_MATCH_LEN_MIN + K_LEN_NUM_SYMBOLS_TOTAL as u32 - 1;

const K_NUM_STATES: usize = 12;

const K_STATE_START: u32 = 0;
const K_STATE_LIT_AFTER_MATCH: u32 = 4;
const K_STATE_LIT_AFTER_REP: u32 = 5;
const K_STATE_MATCH_AFTER_LIT: u32 = 7;
const K_STATE_REP_AFTER_LIT: u32 = 8;

const K_LITERAL_NEXT_STATES: [u8; K_NUM_STATES] = [0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 4, 5];
const K_MATCH_NEXT_STATES: [u8; K_NUM_STATES] = [7, 7, 7, 7, 7, 7, 7, 10, 10, 10, 10, 10];
const K_REP_NEXT_STATES: [u8; K_NUM_STATES] = [8, 8, 8, 8, 8, 8, 8, 11, 11, 11, 11, 11];
const K_SHORT_REP_NEXT_STATES: [u8; K_NUM_STATES] = [9, 9, 9, 9, 9, 9, 9, 11, 11, 11, 11, 11];

const K_INFINITY_PRICE: u32 = 1 << 30;
const RC_BUF_SIZE: usize = 1 << 16;
const MARK_LIT: u32 = u32::MAX;
const K_BIG_HASH_DIC_LIMIT: u32 = 1 << 24;

#[inline(always)]
fn is_lit_state(s: u32) -> bool {
    s < 7
}
#[inline(always)]
fn get_len_to_pos_state2(len: u32) -> usize {
    if len < K_NUM_LEN_TO_POS_STATES as u32 - 1 { len as usize } else { K_NUM_LEN_TO_POS_STATES - 1 }
}
#[inline(always)]
fn get_len_to_pos_state(len: u32) -> usize {
    if len < K_NUM_LEN_TO_POS_STATES as u32 + 1 { (len - 2) as usize } else { K_NUM_LEN_TO_POS_STATES - 1 }
}

/// BSR2_RET (LZMA_LOG_BSR variant). Result is only meaningful for `pos >= 2`.
#[inline(always)]
fn get_pos_slot2(pos: u32) -> u32 {
    let zz = 30u32.wrapping_sub(pos.leading_zeros());
    zz.wrapping_add(zz).wrapping_add(pos.wrapping_shr(zz))
}
#[inline(always)]
fn get_pos_slot(pos: u32) -> u32 {
    if pos < 2 { pos } else { get_pos_slot2(pos) }
}

/// Encoder properties (CLzmaEncProps). `-1` / `0` mean "default", resolved by `normalize`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LzmaEncProps {
    pub level: i32,
    pub dict_size: u32,
    pub lc: i32,
    pub lp: i32,
    pub pb: i32,
    pub algo: i32,
    pub fb: i32,
    pub bt_mode: i32,
    pub num_hash_bytes: i32,
    pub num_hash_out_bits: u32,
    pub mc: u32,
    pub write_end_mark: bool,
    pub num_threads: i32,
    pub reduce_size: u64,
}

impl Default for LzmaEncProps {
    /// `LzmaEncProps_Init`.
    fn default() -> Self {
        LzmaEncProps {
            level: 5,
            dict_size: 0,
            lc: -1,
            lp: -1,
            pb: -1,
            algo: -1,
            fb: -1,
            bt_mode: -1,
            num_hash_bytes: -1,
            num_hash_out_bits: 0,
            mc: 0,
            write_end_mark: false,
            num_threads: -1,
            reduce_size: u64::MAX,
        }
    }
}

impl LzmaEncProps {
    /// `LzmaEncProps_Normalize`.
    pub fn normalize(&mut self) {
        let mut level = self.level;
        if level < 0 {
            level = 5;
        }
        self.level = level;
        if self.dict_size == 0 {
            let l = level as u32;
            // sizeof(size_t) == 8
            self.dict_size = if l <= 4 {
                1 << (l * 2 + 16)
            } else if l <= 8 {
                1 << (l + 20)
            } else {
                1 << 28
            };
        }
        if self.dict_size as u64 > self.reduce_size {
            let mut v = self.reduce_size as u32;
            const K_REDUCE_MIN: u32 = 1 << 12;
            if v < K_REDUCE_MIN {
                v = K_REDUCE_MIN;
            }
            if self.dict_size > v {
                self.dict_size = v;
            }
        }
        if self.lc < 0 {
            self.lc = 3;
        }
        if self.lp < 0 {
            self.lp = 0;
        }
        if self.pb < 0 {
            self.pb = 2;
        }
        if self.algo < 0 {
            self.algo = if (level as u32) < 5 { 0 } else { 1 };
        }
        if self.fb < 0 {
            self.fb = if (level as u32) < 7 { 32 } else { 64 };
        }
        if self.bt_mode < 0 {
            self.bt_mode = if self.algo == 0 { 0 } else { 1 };
        }
        if self.num_hash_bytes < 0 {
            self.num_hash_bytes = if self.bt_mode != 0 { 4 } else { 5 };
        }
        if self.mc == 0 {
            self.mc = (16 + ((self.fb as u32) >> 1)) >> (if self.bt_mode != 0 { 0 } else { 1 });
        }
        if self.num_threads < 0 {
            self.num_threads = if self.bt_mode != 0 && self.algo != 0 { 2 } else { 1 };
        }
    }

    /// `LzmaEncProps_GetDictSize`.
    pub fn get_dict_size(&self) -> u32 {
        let mut p = *self;
        p.normalize();
        p.dict_size
    }
}

// ---------------- range encoder ----------------

enum OutSink {
    None,
    Stream(*mut (dyn Write + 'static)),
    Mem { ptr: *mut u8, rem: usize, overflow: bool },
}

struct RangeEnc {
    range: u32,
    cache: u32,
    low: u64,
    cache_size: u64,
    buf: Box<[u8]>,
    pos: usize,
    processed: u64,
    res_ok: bool,
    sink: OutSink,
    write_err: Option<io::Error>,
}

impl RangeEnc {
    fn new() -> Self {
        RangeEnc {
            range: 0xFFFF_FFFF,
            cache: 0,
            low: 0,
            cache_size: 0,
            buf: vec![0u8; RC_BUF_SIZE].into_boxed_slice(),
            pos: 0,
            processed: 0,
            res_ok: true,
            sink: OutSink::None,
            write_err: None,
        }
    }

    fn init(&mut self) {
        self.range = 0xFFFF_FFFF;
        self.cache = 0;
        self.low = 0;
        self.cache_size = 0;
        self.pos = 0;
        self.processed = 0;
        self.res_ok = true;
    }

    #[inline(always)]
    fn get_processed(&self) -> u64 {
        self.processed + self.pos as u64 + self.cache_size
    }

    #[inline(never)]
    fn flush_stream(&mut self) {
        let num = self.pos;
        if self.res_ok {
            let data = &self.buf[..num];
            let ok = match &mut self.sink {
                OutSink::None => false,
                OutSink::Stream(w) => {
                    // SAFETY: stream pointer valid during encode (set by the caller scope).
                    let w = unsafe { &mut **w };
                    match w.write_all(data) {
                        Ok(()) => true,
                        Err(e) => {
                            self.write_err = Some(e);
                            false
                        }
                    }
                }
                OutSink::Mem { ptr, rem, overflow } => {
                    let mut size = num;
                    if *rem < size {
                        size = *rem;
                        *overflow = true;
                    }
                    if size != 0 {
                        // SAFETY: ptr has `rem` writable bytes (CodeOneMemBlock contract).
                        unsafe {
                            std::ptr::copy_nonoverlapping(data.as_ptr(), *ptr, size);
                            *ptr = ptr.add(size);
                        }
                        *rem -= size;
                    }
                    size == num
                }
            };
            if !ok {
                self.res_ok = false;
            }
        }
        self.processed += num as u64;
        self.pos = 0;
    }

    #[inline(never)]
    fn shift_low(&mut self) {
        let low = self.low as u32;
        let mut high = (self.low >> 32) as u32;
        self.low = (low << 8) as u64;
        if low < 0xFF00_0000 || high != 0 {
            {
                // SAFETY: pos < RC_BUF_SIZE always (flushed when it reaches the end).
                unsafe { *self.buf.get_unchecked_mut(self.pos) = self.cache.wrapping_add(high) as u8 };
                self.pos += 1;
                self.cache = low >> 24;
                if self.pos == RC_BUF_SIZE {
                    self.flush_stream();
                }
                if self.cache_size == 0 {
                    return;
                }
            }
            high = high.wrapping_add(0xFF);
            loop {
                unsafe { *self.buf.get_unchecked_mut(self.pos) = high as u8 };
                self.pos += 1;
                if self.pos == RC_BUF_SIZE {
                    self.flush_stream();
                }
                self.cache_size -= 1;
                if self.cache_size == 0 {
                    return;
                }
            }
        }
        self.cache_size += 1;
    }

    fn flush_data(&mut self) {
        for _ in 0..5 {
            self.shift_low();
        }
    }
}

macro_rules! rc_norm {
    ($rc:expr, $range:ident) => {
        if $range < K_TOP_VALUE {
            $range <<= 8;
            $rc.shift_low();
        }
    };
}

/// RC_BIT (branchless variant).
#[inline(always)]
fn rc_bit(rc: &mut RangeEnc, range: &mut u32, prob: &mut u16, bit: u32) {
    let mut ttt = *prob as u32;
    let new_bound = (*range >> K_NUM_BIT_MODEL_TOTAL_BITS) * ttt;
    let mut mask = 0u32.wrapping_sub(bit);
    *range &= mask;
    mask &= new_bound;
    *range = range.wrapping_sub(mask);
    rc.low = rc.low.wrapping_add(mask as u64);
    mask = bit.wrapping_sub(1);
    *range = range.wrapping_add(new_bound & mask);
    mask &= K_BIT_MODEL_TOTAL - ((1 << K_NUM_MOVE_BITS) - 1);
    mask = mask.wrapping_add((1 << K_NUM_MOVE_BITS) - 1);
    ttt = ttt.wrapping_add(((mask.wrapping_sub(ttt)) as i32 >> K_NUM_MOVE_BITS) as u32);
    *prob = ttt as u16;
    let mut r = *range;
    rc_norm!(rc, r);
    *range = r;
}

#[inline(always)]
fn rc_bit_0(rc: &mut RangeEnc, range: &mut u32, prob: &mut u16) {
    let ttt = *prob as u32;
    let new_bound = (*range >> K_NUM_BIT_MODEL_TOTAL_BITS) * ttt;
    *range = new_bound;
    *prob = (ttt + ((K_BIT_MODEL_TOTAL - ttt) >> K_NUM_MOVE_BITS)) as u16;
    let mut r = *range;
    rc_norm!(rc, r);
    *range = r;
}

#[inline(always)]
fn rc_bit_1(rc: &mut RangeEnc, range: &mut u32, prob: &mut u16) {
    let ttt = *prob as u32;
    let new_bound = (*range >> K_NUM_BIT_MODEL_TOTAL_BITS) * ttt;
    *range -= new_bound;
    rc.low = rc.low.wrapping_add(new_bound as u64);
    *prob = (ttt - (ttt >> K_NUM_MOVE_BITS)) as u16;
    let mut r = *range;
    rc_norm!(rc, r);
    *range = r;
}

/// RC_BIT_0_BASE / RC_BIT_1_BASE (without normalisation).
#[inline(always)]
fn rc_bit_0_base(range: &mut u32, prob: &mut u16) {
    let ttt = *prob as u32;
    let new_bound = (*range >> K_NUM_BIT_MODEL_TOTAL_BITS) * ttt;
    *range = new_bound;
    *prob = (ttt + ((K_BIT_MODEL_TOTAL - ttt) >> K_NUM_MOVE_BITS)) as u16;
}
#[inline(always)]
fn rc_bit_1_base(rc: &mut RangeEnc, range: &mut u32, prob: &mut u16) {
    let ttt = *prob as u32;
    let new_bound = (*range >> K_NUM_BIT_MODEL_TOTAL_BITS) * ttt;
    *range -= new_bound;
    rc.low = rc.low.wrapping_add(new_bound as u64);
    *prob = (ttt - (ttt >> K_NUM_MOVE_BITS)) as u16;
}

fn lit_enc_encode(rc: &mut RangeEnc, probs: &mut [u16], mut sym: u32) {
    let mut range = rc.range;
    sym |= 0x100;
    loop {
        let idx = (sym >> 8) as usize;
        let bit = (sym >> 7) & 1;
        sym <<= 1;
        // SAFETY: idx < 0x100 and probs has 0x300 entries.
        let prob = unsafe { probs.get_unchecked_mut(idx) };
        rc_bit(rc, &mut range, prob, bit);
        if sym >= 0x10000 {
            break;
        }
    }
    rc.range = range;
}

fn lit_enc_encode_matched(rc: &mut RangeEnc, probs: &mut [u16], mut sym: u32, mut match_byte: u32) {
    let mut range = rc.range;
    let mut offs = 0x100u32;
    sym |= 0x100;
    loop {
        match_byte <<= 1;
        let idx = (offs + (match_byte & offs) + (sym >> 8)) as usize;
        let bit = (sym >> 7) & 1;
        sym <<= 1;
        offs &= !(match_byte ^ sym);
        // SAFETY: idx < 0x300.
        let prob = unsafe { probs.get_unchecked_mut(idx) };
        rc_bit(rc, &mut range, prob, bit);
        if sym >= 0x10000 {
            break;
        }
    }
    rc.range = range;
}

fn init_price_tables(prob_prices: &mut [u32; 128]) {
    for i in 0..(K_BIT_MODEL_TOTAL >> K_NUM_MOVE_REDUCING_BITS) {
        let k_cycles_bits = K_NUM_BIT_PRICE_SHIFT_BITS;
        let mut w = (i << K_NUM_MOVE_REDUCING_BITS) + (1 << (K_NUM_MOVE_REDUCING_BITS - 1));
        let mut bit_count = 0u32;
        for _ in 0..k_cycles_bits {
            w = w * w;
            bit_count <<= 1;
            while w >= (1 << 16) {
                w >>= 1;
                bit_count += 1;
            }
        }
        prob_prices[i as usize] = (K_NUM_BIT_MODEL_TOTAL_BITS << k_cycles_bits) - 15 - bit_count;
    }
}

#[inline(always)]
fn price(pp: &[u32; 128], prob: u32, bit: u32) -> u32 {
    // SAFETY: index < 128 (prob < 2048).
    unsafe { *pp.get_unchecked(((prob ^ (0u32.wrapping_sub(bit) & (K_BIT_MODEL_TOTAL - 1))) >> K_NUM_MOVE_REDUCING_BITS) as usize) }
}
#[inline(always)]
fn price_0(pp: &[u32; 128], prob: u32) -> u32 {
    unsafe { *pp.get_unchecked((prob >> K_NUM_MOVE_REDUCING_BITS) as usize) }
}
#[inline(always)]
fn price_1(pp: &[u32; 128], prob: u32) -> u32 {
    unsafe { *pp.get_unchecked(((prob ^ (K_BIT_MODEL_TOTAL - 1)) >> K_NUM_MOVE_REDUCING_BITS) as usize) }
}

#[inline(always)]
fn lit_enc_get_price(probs: &[u16], mut sym: u32, pp: &[u32; 128]) -> u32 {
    let mut p = 0;
    sym |= 0x100;
    loop {
        let bit = sym & 1;
        sym >>= 1;
        // SAFETY: sym < 0x100.
        p += price(pp, unsafe { *probs.get_unchecked(sym as usize) } as u32, bit);
        if sym < 2 {
            break;
        }
    }
    p
}

#[inline(always)]
fn lit_enc_matched_get_price(probs: &[u16], mut sym: u32, mut match_byte: u32, pp: &[u32; 128]) -> u32 {
    let mut p = 0;
    let mut offs = 0x100u32;
    sym |= 0x100;
    loop {
        match_byte <<= 1;
        let idx = (offs + (match_byte & offs) + (sym >> 8)) as usize;
        // SAFETY: idx < 0x300.
        p += price(pp, unsafe { *probs.get_unchecked(idx) } as u32, (sym >> 7) & 1);
        sym <<= 1;
        offs &= !(match_byte ^ sym);
        if sym >= 0x10000 {
            break;
        }
    }
    p
}

fn rc_tree_reverse_encode(rc: &mut RangeEnc, probs: &mut [u16], mut num_bits: u32, mut sym: u32) {
    let mut range = rc.range;
    let mut m = 1usize;
    loop {
        let bit = sym & 1;
        sym >>= 1;
        rc_bit(rc, &mut range, &mut probs[m], bit);
        m = (m << 1) | bit as usize;
        num_bits -= 1;
        if num_bits == 0 {
            break;
        }
    }
    rc.range = range;
}

#[derive(Clone)]
struct LenEnc {
    low: [u16; LZMA_NUM_PB_STATES_MAX << (K_LEN_NUM_LOW_BITS + 1)],
    high: [u16; K_LEN_NUM_HIGH_SYMBOLS],
}

impl LenEnc {
    fn new() -> Self {
        LenEnc {
            low: [K_PROB_INIT_VALUE; LZMA_NUM_PB_STATES_MAX << (K_LEN_NUM_LOW_BITS + 1)],
            high: [K_PROB_INIT_VALUE; K_LEN_NUM_HIGH_SYMBOLS],
        }
    }
    fn init(&mut self) {
        self.low.fill(K_PROB_INIT_VALUE);
        self.high.fill(K_PROB_INIT_VALUE);
    }

    fn encode(&mut self, rc: &mut RangeEnc, mut sym: u32, pos_state: u32) {
        let mut range = rc.range;
        let mut base = 0usize;
        if sym >= K_LEN_NUM_LOW_SYMBOLS as u32 {
            rc_bit_1(rc, &mut range, &mut self.low[0]);
            base = K_LEN_NUM_LOW_SYMBOLS;
            if sym >= (K_LEN_NUM_LOW_SYMBOLS * 2) as u32 {
                rc_bit_1(rc, &mut range, &mut self.low[base]);
                rc.range = range;
                lit_enc_encode(rc, &mut self.high, sym - (K_LEN_NUM_LOW_SYMBOLS * 2) as u32);
                return;
            }
            sym -= K_LEN_NUM_LOW_SYMBOLS as u32;
        }
        rc_bit_0(rc, &mut range, &mut self.low[base]);
        let probs = base + ((pos_state as usize) << (1 + K_LEN_NUM_LOW_BITS));
        let mut bit = sym >> 2;
        rc_bit(rc, &mut range, &mut self.low[probs + 1], bit);
        let mut m = (1 << 1) + bit as usize;
        bit = (sym >> 1) & 1;
        rc_bit(rc, &mut range, &mut self.low[probs + m], bit);
        m = (m << 1) + bit as usize;
        bit = sym & 1;
        rc_bit(rc, &mut range, &mut self.low[probs + m], bit);
        rc.range = range;
    }
}

struct LenPriceEnc {
    table_size: u32,
    prices: [[u32; K_LEN_NUM_SYMBOLS_TOTAL]; LZMA_NUM_PB_STATES_MAX],
}

impl LenPriceEnc {
    fn new() -> Self {
        LenPriceEnc { table_size: 0, prices: [[0; K_LEN_NUM_SYMBOLS_TOTAL]; LZMA_NUM_PB_STATES_MAX] }
    }

    #[inline(always)]
    fn get(&self, pos_state: u32, len: u32) -> u32 {
        // SAFETY: pos_state < 16 and 2 <= len <= 273.
        unsafe { *self.prices.get_unchecked(pos_state as usize).get_unchecked((len - LZMA_MATCH_LEN_MIN) as usize) }
    }

    fn set_prices_3(probs: &[u16], start_price: u32, prices: &mut [u32], pp: &[u32; 128]) {
        let mut i = 0usize;
        while i < 8 {
            let mut p = start_price;
            p += price(pp, probs[1] as u32, (i >> 2) as u32);
            p += price(pp, probs[2 + (i >> 2)] as u32, ((i >> 1) & 1) as u32);
            let prob = probs[4 + (i >> 1)] as u32;
            prices[i] = p + price_0(pp, prob);
            prices[i + 1] = p + price_1(pp, prob);
            i += 2;
        }
    }

    #[inline(never)]
    fn update_tables(&mut self, num_pos_states: u32, enc: &LenEnc, pp: &[u32; 128]) {
        let mut b;
        {
            let prob = enc.low[0] as u32;
            b = price_1(pp, prob);
            let a = price_0(pp, prob);
            let c = b + price_0(pp, enc.low[K_LEN_NUM_LOW_SYMBOLS] as u32);
            for (pos_state, prices) in self.prices.iter_mut().enumerate().take(num_pos_states as usize) {
                let pos_state2 = pos_state << (1 + K_LEN_NUM_LOW_BITS);
                let probs = &enc.low[pos_state2..];
                Self::set_prices_3(probs, a, &mut prices[..], pp);
                Self::set_prices_3(&probs[K_LEN_NUM_LOW_SYMBOLS..], c, &mut prices[K_LEN_NUM_LOW_SYMBOLS..], pp);
            }
        }
        {
            let mut i = self.table_size as usize;
            if i > K_LEN_NUM_LOW_SYMBOLS * 2 {
                let probs = &enc.high;
                i -= K_LEN_NUM_LOW_SYMBOLS * 2 - 1;
                i >>= 1;
                b += price_1(pp, enc.low[K_LEN_NUM_LOW_SYMBOLS] as u32);
                let prices = &mut self.prices[0][K_LEN_NUM_LOW_SYMBOLS * 2..];
                loop {
                    i -= 1;
                    let mut sym = i + (1 << (K_LEN_NUM_HIGH_BITS - 1));
                    let mut p = b;
                    loop {
                        let bit = (sym & 1) as u32;
                        sym >>= 1;
                        p += price(pp, probs[sym] as u32, bit);
                        if sym < 2 {
                            break;
                        }
                    }
                    let prob = probs[i + (1 << (K_LEN_NUM_HIGH_BITS - 1))] as u32;
                    prices[i * 2] = p + price_0(pp, prob);
                    prices[i * 2 + 1] = p + price_1(pp, prob);
                    if i == 0 {
                        break;
                    }
                }
                let num = self.table_size as usize - K_LEN_NUM_LOW_SYMBOLS * 2;
                let (first, rest) = self.prices.split_at_mut(1);
                for ps in rest.iter_mut().take(num_pos_states as usize - 1) {
                    ps[K_LEN_NUM_LOW_SYMBOLS * 2..K_LEN_NUM_LOW_SYMBOLS * 2 + num]
                        .copy_from_slice(&first[0][K_LEN_NUM_LOW_SYMBOLS * 2..K_LEN_NUM_LOW_SYMBOLS * 2 + num]);
                }
            }
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Optimal {
    price: u32,
    state: u16,
    extra: u16,
    len: u32,
    dist: u32,
    reps: [u32; LZMA_NUM_REPS],
}

/// Probability model + coder state (the part saved by `LzmaEnc_SaveState`).
#[derive(Clone)]
struct ProbModel {
    state: u32,
    reps: [u32; LZMA_NUM_REPS],
    pos_align_encoder: [u16; 1 << K_NUM_ALIGN_BITS],
    is_rep: [u16; K_NUM_STATES],
    is_rep_g0: [u16; K_NUM_STATES],
    is_rep_g1: [u16; K_NUM_STATES],
    is_rep_g2: [u16; K_NUM_STATES],
    is_match: [[u16; LZMA_NUM_PB_STATES_MAX]; K_NUM_STATES],
    is_rep0_long: [[u16; LZMA_NUM_PB_STATES_MAX]; K_NUM_STATES],
    pos_slot_encoder: [[u16; 1 << K_NUM_POS_SLOT_BITS]; K_NUM_LEN_TO_POS_STATES],
    pos_encoders: [u16; K_NUM_FULL_DISTANCES],
    len_probs: LenEnc,
    rep_len_probs: LenEnc,
}

impl ProbModel {
    fn new() -> Self {
        ProbModel {
            state: 0,
            reps: [1; 4],
            pos_align_encoder: [K_PROB_INIT_VALUE; 16],
            is_rep: [K_PROB_INIT_VALUE; K_NUM_STATES],
            is_rep_g0: [K_PROB_INIT_VALUE; K_NUM_STATES],
            is_rep_g1: [K_PROB_INIT_VALUE; K_NUM_STATES],
            is_rep_g2: [K_PROB_INIT_VALUE; K_NUM_STATES],
            is_match: [[K_PROB_INIT_VALUE; LZMA_NUM_PB_STATES_MAX]; K_NUM_STATES],
            is_rep0_long: [[K_PROB_INIT_VALUE; LZMA_NUM_PB_STATES_MAX]; K_NUM_STATES],
            pos_slot_encoder: [[K_PROB_INIT_VALUE; 64]; K_NUM_LEN_TO_POS_STATES],
            pos_encoders: [K_PROB_INIT_VALUE; K_NUM_FULL_DISTANCES],
            len_probs: LenEnc::new(),
            rep_len_probs: LenEnc::new(),
        }
    }
}

/// Result codes of the C encoder (SRes subset).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncRes {
    Ok,
    Write,
    Read,
    OutputEof,
    Progress,
    Internal,
    Fail,
    Mem,
    Param,
}

/// The parser/coder state (everything of CLzmaEnc except the match finder).
struct Core {
    opt_cur: u32,
    opt_end: u32,
    longest_match_len: u32,
    num_pairs: u32,
    num_avail: u32,
    num_fast_bytes: u32,
    additional_offset: u32,
    lp_mask: u32,
    pb_mask: u32,
    lit_probs: Vec<u16>,
    rc: RangeEnc,
    back_res: u32,
    lc: u32,
    lp: u32,
    pb: u32,
    lclp: u32,
    fast_mode: bool,
    write_end_mark: bool,
    finished: bool,
    multi_thread: bool,
    need_init: bool,
    now_pos64: u64,
    match_price_count: u32,
    rep_len_enc_counter: i32,
    dist_table_size: u32,
    dict_size: u32,
    result: EncRes,
    mt_mode: bool,
    prob_prices: [u32; 128],
    matches: [u32; (LZMA_MATCH_LEN_MAX * 2 + 2) as usize],
    align_prices: [u32; K_ALIGN_TABLE_SIZE],
    pos_slot_prices: [[u32; K_DIST_TABLE_SIZE_MAX]; K_NUM_LEN_TO_POS_STATES],
    distances_prices: [[u32; K_NUM_FULL_DISTANCES]; K_NUM_LEN_TO_POS_STATES],
    pm: ProbModel,
    len_enc: LenPriceEnc,
    rep_len_enc: LenPriceEnc,
    opt: Vec<Optimal>,
    save: ProbModel,
    save_lit_probs: Vec<u16>,
}

// Created once per encoder; boxing the big variant would add an indirection to every
// match-finder call in the hot loop.
#[allow(clippy::large_enum_variant)]
enum Mf {
    St(MatchFinder),
    Mt(MatchFinderMt),
    /// Transient state while switching.
    None,
}

/// Port of `CLzmaEnc`.
pub struct LzmaEnc {
    c: Box<Core>,
    mf: Mf,
    /// Settings for the match finder (MFB fields that LzmaEnc_SetProps sets).
    mf_bt_mode: bool,
    mf_num_hash_bytes: u32,
    mf_num_hash_out_bits: u32,
    mf_cut_value: u32,
    mf_expected_data_size: u64,
    /// Read error captured from the input stream.
    read_err: Option<io::Error>,
}

#[inline(always)]
unsafe fn rd(p: *const u8, i: isize) -> u8 {
    // SAFETY: caller guarantees the window offset is valid.
    unsafe { *p.offset(i) }
}

impl Core {
    #[inline(always)]
    fn lit_probs_index(&self, pos: u32, prev_byte: u32) -> usize {
        3 * ((((pos << 8).wrapping_add(prev_byte)) & self.lp_mask) << self.lc) as usize
    }

    #[inline(always)]
    fn get_price_short_rep(&self, state: usize, pos_state: usize) -> u32 {
        price_0(&self.prob_prices, self.pm.is_rep_g0[state] as u32)
            + price_0(&self.prob_prices, self.pm.is_rep0_long[state][pos_state] as u32)
    }

    #[inline(always)]
    fn get_price_rep_0(&self, state: usize, pos_state: usize) -> u32 {
        let pp = &self.prob_prices;
        price_1(pp, self.pm.is_match[state][pos_state] as u32)
            + price_1(pp, self.pm.is_rep0_long[state][pos_state] as u32)
            + price_1(pp, self.pm.is_rep[state] as u32)
            + price_0(pp, self.pm.is_rep_g0[state] as u32)
    }

    #[inline(always)]
    fn get_price_pure_rep(&self, rep_index: u32, state: usize, pos_state: usize) -> u32 {
        let pp = &self.prob_prices;
        let mut prob = self.pm.is_rep_g0[state] as u32;
        if rep_index == 0 {
            price_0(pp, prob) + price_1(pp, self.pm.is_rep0_long[state][pos_state] as u32)
        } else {
            let mut p = price_1(pp, prob);
            prob = self.pm.is_rep_g1[state] as u32;
            if rep_index == 1 {
                p += price_0(pp, prob);
            } else {
                p += price_1(pp, prob);
                p += price(pp, self.pm.is_rep_g2[state] as u32, rep_index - 2);
            }
            p
        }
    }

    fn backward(&mut self, mut cur: u32) -> u32 {
        let mut wr = cur + 1;
        self.opt_end = wr;
        loop {
            let mut dist = self.opt[cur as usize].dist;
            let mut len = self.opt[cur as usize].len;
            let extra = self.opt[cur as usize].extra as u32;
            cur -= len;
            if extra != 0 {
                wr -= 1;
                self.opt[wr as usize].len = len;
                cur -= extra;
                len = extra;
                if extra == 1 {
                    self.opt[wr as usize].dist = dist;
                    dist = MARK_LIT;
                } else {
                    self.opt[wr as usize].dist = 0;
                    len -= 1;
                    wr -= 1;
                    self.opt[wr as usize].dist = MARK_LIT;
                    self.opt[wr as usize].len = 1;
                }
            }
            if cur == 0 {
                self.back_res = dist;
                self.opt_cur = wr;
                return len;
            }
            wr -= 1;
            self.opt[wr as usize].dist = dist;
            self.opt[wr as usize].len = len;
        }
    }

    #[inline(always)]
    fn move_pos<M: MatchFinderApi>(&mut self, mf: &mut M, num: u32) {
        self.additional_offset += num;
        mf.skip(num);
    }

    #[inline(always)]
    fn read_match_distances<M: MatchFinderApi>(&mut self, mf: &mut M) -> (u32, u32) {
        self.additional_offset += 1;
        self.num_avail = mf.get_num_available_bytes();
        let num_pairs = mf.get_matches(&mut self.matches) as u32;
        if num_pairs == 0 {
            return (0, 0);
        }
        let len = self.matches[num_pairs as usize - 2];
        if len != self.num_fast_bytes {
            return (len, num_pairs);
        }
        let mut num_avail = self.num_avail;
        if num_avail > LZMA_MATCH_LEN_MAX {
            num_avail = LZMA_MATCH_LEN_MAX;
        }
        // SAFETY: p1 + numAvail is within the available window data.
        unsafe {
            let p1 = mf.get_pointer_to_current_pos().sub(1);
            let mut p2 = p1.add(len as usize);
            let dif = -1isize - self.matches[num_pairs as usize - 1] as isize;
            let lim = p1.add(num_avail as usize);
            while p2 != lim && *p2 == *p2.offset(dif) {
                p2 = p2.add(1);
            }
            ((p2 as usize - p1 as usize) as u32, num_pairs)
        }
    }

    #[inline(never)]
    fn get_optimum<M: MatchFinderApi>(&mut self, mf: &mut M, mut position: u32) -> u32 {
        let mut reps = [0u32; LZMA_NUM_REPS];
        let mut rep_lens = [0u32; LZMA_NUM_REPS];
        let mut last: u32;
        let mut cur: u32;
        let pp = self.prob_prices;

        {
            self.opt_cur = 0;
            self.opt_end = 0;
            let (main_len, num_pairs) = if self.additional_offset == 0 {
                let (l, n) = self.read_match_distances(mf);
                (l, n)
            } else {
                (self.longest_match_len, self.num_pairs)
            };
            let mut num_avail = self.num_avail;
            if num_avail < 2 {
                self.back_res = MARK_LIT;
                return 1;
            }
            if num_avail > LZMA_MATCH_LEN_MAX {
                num_avail = LZMA_MATCH_LEN_MAX;
            }
            // SAFETY: window offsets as in C (reps < dictionary, numAvail bytes ahead).
            let data = unsafe { mf.get_pointer_to_current_pos().sub(1) };
            let mut rep_max_index = 0usize;
            for i in 0..LZMA_NUM_REPS {
                reps[i] = self.pm.reps[i];
                let d2 = -(reps[i] as isize);
                unsafe {
                    if rd(data, 0) != rd(data, d2) || rd(data, 1) != rd(data, d2 + 1) {
                        rep_lens[i] = 0;
                        continue;
                    }
                    let mut len = 2u32;
                    while len < num_avail && rd(data, len as isize) == rd(data, d2 + len as isize) {
                        len += 1;
                    }
                    rep_lens[i] = len;
                    if len > rep_lens[rep_max_index] {
                        rep_max_index = i;
                    }
                    if len == LZMA_MATCH_LEN_MAX {
                        break;
                    }
                }
            }
            if rep_lens[rep_max_index] >= self.num_fast_bytes {
                self.back_res = rep_max_index as u32;
                let len = rep_lens[rep_max_index];
                self.move_pos(mf, len - 1);
                return len;
            }
            if main_len >= self.num_fast_bytes {
                self.back_res = self.matches[num_pairs as usize - 1] + LZMA_NUM_REPS as u32;
                self.move_pos(mf, main_len - 1);
                return main_len;
            }
            let cur_byte = unsafe { rd(data, 0) } as u32;
            let match_byte = unsafe { rd(data, -(reps[0] as isize)) } as u32;
            last = rep_lens[rep_max_index];
            if last <= main_len {
                last = main_len;
            }
            if last < 2 && cur_byte != match_byte {
                self.back_res = MARK_LIT;
                return 1;
            }
            let state = self.pm.state as usize;
            self.opt[0].state = state as u16;
            let pos_state = (position & self.pb_mask) as usize;
            {
                let li = self.lit_probs_index(position, unsafe { rd(data, -1) } as u32);
                let probs = &self.lit_probs[li..li + 0x300];
                self.opt[1].price = price_0(&pp, self.pm.is_match[state][pos_state] as u32)
                    + if !is_lit_state(state as u32) {
                        lit_enc_matched_get_price(probs, cur_byte, match_byte, &pp)
                    } else {
                        lit_enc_get_price(probs, cur_byte, &pp)
                    };
            }
            self.opt[1].dist = MARK_LIT;
            self.opt[1].extra = 0;

            let match_price = price_1(&pp, self.pm.is_match[state][pos_state] as u32);
            let rep_match_price = match_price + price_1(&pp, self.pm.is_rep[state] as u32);

            if match_byte == cur_byte && rep_lens[0] == 0 {
                let short_rep_price = rep_match_price + self.get_price_short_rep(state, pos_state);
                if short_rep_price < self.opt[1].price {
                    self.opt[1].price = short_rep_price;
                    self.opt[1].dist = 0;
                    self.opt[1].extra = 0;
                }
                if last < 2 {
                    self.back_res = self.opt[1].dist;
                    return 1;
                }
            }
            self.opt[1].len = 1;
            self.opt[0].reps = reps;

            // ---------- REP ----------
            for (i, &rep_len0) in rep_lens.iter().enumerate() {
                let mut rep_len = rep_len0;
                if rep_len < 2 {
                    continue;
                }
                let p = rep_match_price + self.get_price_pure_rep(i as u32, state, pos_state);
                loop {
                    let price2 = p + self.rep_len_enc.get(pos_state as u32, rep_len);
                    let opt = &mut self.opt[rep_len as usize];
                    if price2 < opt.price {
                        opt.price = price2;
                        opt.len = rep_len;
                        opt.dist = i as u32;
                        opt.extra = 0;
                    }
                    rep_len -= 1;
                    if rep_len < 2 {
                        break;
                    }
                }
            }

            // ---------- MATCH ----------
            {
                let mut len = rep_lens[0] + 1;
                if len <= main_len {
                    let mut offs = 0usize;
                    let normal_match_price = match_price + price_0(&pp, self.pm.is_rep[state] as u32);
                    if len < 2 {
                        len = 2;
                    } else {
                        while len > self.matches[offs] {
                            offs += 2;
                        }
                    }
                    loop {
                        let dist = self.matches[offs + 1];
                        let mut p = normal_match_price + self.len_enc.get(pos_state as u32, len);
                        let len_to_pos_state = get_len_to_pos_state(len);
                        if (dist as usize) < K_NUM_FULL_DISTANCES {
                            p += self.distances_prices[len_to_pos_state][dist as usize & (K_NUM_FULL_DISTANCES - 1)];
                        } else {
                            let slot = get_pos_slot2(dist);
                            p += self.align_prices[(dist & K_ALIGN_MASK) as usize];
                            p += self.pos_slot_prices[len_to_pos_state][slot as usize];
                        }
                        let opt = &mut self.opt[len as usize];
                        if p < opt.price {
                            opt.price = p;
                            opt.len = len;
                            opt.dist = dist + LZMA_NUM_REPS as u32;
                            opt.extra = 0;
                        }
                        if len == self.matches[offs] {
                            offs += 2;
                            if offs == num_pairs as usize {
                                break;
                            }
                        }
                        len += 1;
                    }
                }
            }
            cur = 0;
        }

        // ---------- Optimal Parsing ----------
        loop {
            cur += 1;
            if cur == last {
                break;
            }
            if cur as usize >= K_NUM_OPTS - 64 {
                let mut p = self.opt[cur as usize].price;
                let mut best = cur;
                for j in cur + 1..=last {
                    let price2 = self.opt[j as usize].price;
                    if p >= price2 {
                        p = price2;
                        best = j;
                    }
                }
                let delta = best - cur;
                if delta != 0 {
                    self.move_pos(mf, delta);
                }
                cur = best;
                break;
            }

            let (mut new_len, mut num_pairs) = self.read_match_distances(mf);
            if new_len >= self.num_fast_bytes {
                self.num_pairs = num_pairs;
                self.longest_match_len = new_len;
                break;
            }

            position = position.wrapping_add(1);
            let cur_opt = self.opt[cur as usize];
            let mut prev = cur - cur_opt.len;
            let state: u32;
            if cur_opt.len == 1 {
                let s = self.opt[prev as usize].state as usize;
                state = if cur_opt.dist == 0 { K_SHORT_REP_NEXT_STATES[s] as u32 } else { K_LITERAL_NEXT_STATES[s] as u32 };
            } else {
                let dist = cur_opt.dist;

                let st = if cur_opt.extra != 0 {
                    prev -= cur_opt.extra as u32;
                    if cur_opt.extra == 1 {
                        if (dist as usize) < LZMA_NUM_REPS { K_STATE_REP_AFTER_LIT } else { K_STATE_MATCH_AFTER_LIT }
                    } else {
                        K_STATE_REP_AFTER_LIT
                    }
                } else {
                    let s = self.opt[prev as usize].state as usize;
                    if (dist as usize) < LZMA_NUM_REPS { K_REP_NEXT_STATES[s] as u32 } else { K_MATCH_NEXT_STATES[s] as u32 }
                };
                state = st;
                let prev_opt = &self.opt[prev as usize];
                let mut b0 = prev_opt.reps[0];
                if (dist as usize) < LZMA_NUM_REPS {
                    if dist == 0 {
                        reps[0] = b0;
                        reps[1] = prev_opt.reps[1];
                        reps[2] = prev_opt.reps[2];
                        reps[3] = prev_opt.reps[3];
                    } else {
                        reps[1] = b0;
                        b0 = prev_opt.reps[1];
                        if dist == 1 {
                            reps[0] = b0;
                            reps[2] = prev_opt.reps[2];
                            reps[3] = prev_opt.reps[3];
                        } else {
                            reps[2] = b0;
                            reps[0] = prev_opt.reps[dist as usize];
                            reps[3] = prev_opt.reps[dist as usize ^ 1];
                        }
                    }
                } else {
                    reps[0] = dist - LZMA_NUM_REPS as u32 + 1;
                    reps[1] = b0;
                    reps[2] = prev_opt.reps[1];
                    reps[3] = prev_opt.reps[2];
                }
            }
            {
                let co = &mut self.opt[cur as usize];
                co.state = state as u16;
                co.reps = reps;
            }

            // SAFETY: window offsets as in C.
            let data = unsafe { mf.get_pointer_to_current_pos().sub(1) };
            let cur_byte = unsafe { rd(data, 0) } as u32;
            let match_byte = unsafe { rd(data, -(reps[0] as isize)) } as u32;
            let pos_state = (position & self.pb_mask) as usize;
            let st = state as usize;

            let match_price;
            let mut lit_price;
            {
                let cur_price = cur_opt.price;
                let prob = self.pm.is_match[st][pos_state] as u32;
                match_price = cur_price + price_1(&pp, prob);
                lit_price = cur_price + price_0(&pp, prob);
            }

            let next = cur as usize + 1;
            let mut next_is_lit = false;

            if (self.opt[next].price < K_INFINITY_PRICE && match_byte == cur_byte) || lit_price > self.opt[next].price {
                lit_price = 0;
            } else {
                let li = self.lit_probs_index(position, unsafe { rd(data, -1) } as u32);
                let probs = &self.lit_probs[li..li + 0x300];
                lit_price += if !is_lit_state(state) {
                    lit_enc_matched_get_price(probs, cur_byte, match_byte, &pp)
                } else {
                    lit_enc_get_price(probs, cur_byte, &pp)
                };
                if lit_price < self.opt[next].price {
                    let n = &mut self.opt[next];
                    n.price = lit_price;
                    n.len = 1;
                    n.dist = MARK_LIT;
                    n.extra = 0;
                    next_is_lit = true;
                }
            }

            let rep_match_price = match_price + price_1(&pp, self.pm.is_rep[st] as u32);

            let mut num_avail_full = self.num_avail;
            {
                let temp = (K_NUM_OPTS - 1) as u32 - cur;
                if num_avail_full > temp {
                    num_avail_full = temp;
                }
            }

            // ---------- SHORT_REP ----------
            if is_lit_state(state)
                && match_byte == cur_byte
                && rep_match_price < self.opt[next].price
                && (self.opt[next].len < 2 || self.opt[next].dist != 0)
            {
                let short_rep_price = rep_match_price + self.get_price_short_rep(st, pos_state);
                if short_rep_price < self.opt[next].price {
                    let n = &mut self.opt[next];
                    n.price = short_rep_price;
                    n.len = 1;
                    n.dist = 0;
                    n.extra = 0;
                    next_is_lit = false;
                }
            }

            if num_avail_full < 2 {
                continue;
            }
            let num_avail = if num_avail_full <= self.num_fast_bytes { num_avail_full } else { self.num_fast_bytes };

            // ---------- LIT : REP_0 ----------
            if !next_is_lit && lit_price != 0 && match_byte != cur_byte && num_avail_full > 2 {
                let d2 = -(reps[0] as isize);
                unsafe {
                    if rd(data, 1) == rd(data, d2 + 1) && rd(data, 2) == rd(data, d2 + 2) {
                        let mut limit = self.num_fast_bytes + 1;
                        if limit > num_avail_full {
                            limit = num_avail_full;
                        }
                        let mut len = 3u32;
                        while len < limit && rd(data, len as isize) == rd(data, d2 + len as isize) {
                            len += 1;
                        }
                        let state2 = K_LITERAL_NEXT_STATES[st] as usize;
                        let pos_state2 = (position.wrapping_add(1) & self.pb_mask) as usize;
                        let p = lit_price + self.get_price_rep_0(state2, pos_state2);
                        let offset = cur + len;
                        if last < offset {
                            last = offset;
                        }
                        len -= 1;
                        let price2 = p + self.rep_len_enc.get(pos_state2 as u32, len);
                        let opt = &mut self.opt[offset as usize];
                        if price2 < opt.price {
                            opt.price = price2;
                            opt.len = len;
                            opt.dist = 0;
                            opt.extra = 1;
                        }
                    }
                }
            }

            let mut start_len = 2u32;
            {
                // ---------- REP ----------
                for (rep_index, &rep) in reps.iter().enumerate() {
                    let d2 = -(rep as isize);
                    unsafe {
                        if rd(data, 0) != rd(data, d2) || rd(data, 1) != rd(data, d2 + 1) {
                            continue;
                        }
                    }
                    let mut len = 2u32;
                    unsafe {
                        while len < num_avail && rd(data, len as isize) == rd(data, d2 + len as isize) {
                            len += 1;
                        }
                    }
                    {
                        let offset = cur + len;
                        if last < offset {
                            last = offset;
                        }
                    }
                    let mut p;
                    {
                        let mut len2 = len;
                        p = rep_match_price + self.get_price_pure_rep(rep_index as u32, st, pos_state);
                        loop {
                            let price2 = p + self.rep_len_enc.get(pos_state as u32, len2);
                            let opt = &mut self.opt[(cur + len2) as usize];
                            if price2 < opt.price {
                                opt.price = price2;
                                opt.len = len2;
                                opt.dist = rep_index as u32;
                                opt.extra = 0;
                            }
                            len2 -= 1;
                            if len2 < 2 {
                                break;
                            }
                        }
                    }
                    if rep_index == 0 {
                        start_len = len + 1;
                    }
                    {
                        // ---------- REP : LIT : REP_0 ----------
                        let mut len2 = len + 1;
                        let mut limit = len2 + self.num_fast_bytes;
                        if limit > num_avail_full {
                            limit = num_avail_full;
                        }
                        len2 += 2;
                        unsafe {
                            if len2 <= limit
                                && rd(data, len2 as isize - 2) == rd(data, d2 + len2 as isize - 2)
                                && rd(data, len2 as isize - 1) == rd(data, d2 + len2 as isize - 1)
                            {
                                let mut state2 = K_REP_NEXT_STATES[st] as usize;
                                let mut pos_state2 = (position.wrapping_add(len) & self.pb_mask) as usize;
                                let li = self.lit_probs_index(position.wrapping_add(len), rd(data, len as isize - 1) as u32);
                                p += self.rep_len_enc.get(pos_state as u32, len)
                                    + price_0(&pp, self.pm.is_match[state2][pos_state2] as u32)
                                    + lit_enc_matched_get_price(
                                        &self.lit_probs[li..li + 0x300],
                                        rd(data, len as isize) as u32,
                                        rd(data, d2 + len as isize) as u32,
                                        &pp,
                                    );
                                state2 = K_STATE_LIT_AFTER_REP as usize;
                                pos_state2 = (pos_state2 + 1) & self.pb_mask as usize;
                                p += self.get_price_rep_0(state2, pos_state2);
                                while len2 < limit && rd(data, len2 as isize) == rd(data, d2 + len2 as isize) {
                                    len2 += 1;
                                }
                                len2 -= len;
                                {
                                    let offset = cur + len + len2;
                                    if last < offset {
                                        last = offset;
                                    }
                                    len2 -= 1;
                                    let price2 = p + self.rep_len_enc.get(pos_state2 as u32, len2);
                                    let opt = &mut self.opt[offset as usize];
                                    if price2 < opt.price {
                                        opt.price = price2;
                                        opt.len = len2;
                                        opt.extra = (len + 1) as u16;
                                        opt.dist = rep_index as u32;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // ---------- MATCH ----------
            if new_len > num_avail {
                new_len = num_avail;
                num_pairs = 0;
                while new_len > self.matches[num_pairs as usize] {
                    num_pairs += 2;
                }
                self.matches[num_pairs as usize] = new_len;
                num_pairs += 2;
            }

            if new_len >= start_len {
                let normal_match_price = match_price + price_0(&pp, self.pm.is_rep[st] as u32);
                {
                    let offset = cur + new_len;
                    if last < offset {
                        last = offset;
                    }
                }
                let mut offs = 0usize;
                while start_len > self.matches[offs] {
                    offs += 2;
                }
                let mut dist = self.matches[offs + 1];
                let mut pos_slot = get_pos_slot2(dist);
                let mut len = start_len;
                loop {
                    let mut p = normal_match_price + self.len_enc.get(pos_state as u32, len);
                    {
                        let len_norm = get_len_to_pos_state2(len - 2);
                        if (dist as usize) < K_NUM_FULL_DISTANCES {
                            p += self.distances_prices[len_norm][dist as usize & (K_NUM_FULL_DISTANCES - 1)];
                        } else {
                            p += self.pos_slot_prices[len_norm][pos_slot as usize] + self.align_prices[(dist & K_ALIGN_MASK) as usize];
                        }
                        let opt = &mut self.opt[(cur + len) as usize];
                        if p < opt.price {
                            opt.price = p;
                            opt.len = len;
                            opt.dist = dist + LZMA_NUM_REPS as u32;
                            opt.extra = 0;
                        }
                    }
                    if len == self.matches[offs] {
                        // MATCH : LIT : REP_0
                        let d2 = -(dist as isize) - 1;
                        let mut len2 = len + 1;
                        let mut limit = len2 + self.num_fast_bytes;
                        if limit > num_avail_full {
                            limit = num_avail_full;
                        }
                        len2 += 2;
                        unsafe {
                            if len2 <= limit
                                && rd(data, len2 as isize - 2) == rd(data, d2 + len2 as isize - 2)
                                && rd(data, len2 as isize - 1) == rd(data, d2 + len2 as isize - 1)
                            {
                                while len2 < limit && rd(data, len2 as isize) == rd(data, d2 + len2 as isize) {
                                    len2 += 1;
                                }
                                len2 -= len;
                                let mut state2 = K_MATCH_NEXT_STATES[st] as usize;
                                let mut pos_state2 = (position.wrapping_add(len) & self.pb_mask) as usize;
                                p += price_0(&pp, self.pm.is_match[state2][pos_state2] as u32);
                                let li = self.lit_probs_index(position.wrapping_add(len), rd(data, len as isize - 1) as u32);
                                p += lit_enc_matched_get_price(
                                    &self.lit_probs[li..li + 0x300],
                                    rd(data, len as isize) as u32,
                                    rd(data, d2 + len as isize) as u32,
                                    &pp,
                                );
                                state2 = K_STATE_LIT_AFTER_MATCH as usize;
                                pos_state2 = (pos_state2 + 1) & self.pb_mask as usize;
                                p += self.get_price_rep_0(state2, pos_state2);
                                let offset = cur + len + len2;
                                if last < offset {
                                    last = offset;
                                }
                                len2 -= 1;
                                let price2 = p + self.rep_len_enc.get(pos_state2 as u32, len2);
                                let opt = &mut self.opt[offset as usize];
                                if price2 < opt.price {
                                    opt.price = price2;
                                    opt.len = len2;
                                    opt.extra = (len + 1) as u16;
                                    opt.dist = dist + LZMA_NUM_REPS as u32;
                                }
                            }
                        }
                        offs += 2;
                        if offs == num_pairs as usize {
                            break;
                        }
                        dist = self.matches[offs + 1];
                        pos_slot = get_pos_slot2(dist);
                    }
                    len += 1;
                }
            }
        }

        loop {
            self.opt[last as usize].price = K_INFINITY_PRICE;
            last -= 1;
            if last == 0 {
                break;
            }
        }
        self.backward(cur)
    }

    #[inline(always)]
    fn change_pair(small_dist: u32, big_dist: u32) -> bool {
        (big_dist >> 7) > small_dist
    }

    #[inline(never)]
    fn get_optimum_fast<M: MatchFinderApi>(&mut self, mf: &mut M) -> u32 {
        let mut main_len;
        let mut num_pairs;
        if self.additional_offset == 0 {
            let (l, n) = self.read_match_distances(mf);
            main_len = l;
            num_pairs = n;
        } else {
            main_len = self.longest_match_len;
            num_pairs = self.num_pairs;
        }
        let mut num_avail = self.num_avail;
        self.back_res = MARK_LIT;
        if num_avail < 2 {
            return 1;
        }
        if num_avail > LZMA_MATCH_LEN_MAX {
            num_avail = LZMA_MATCH_LEN_MAX;
        }
        // SAFETY: window offsets as in C.
        let mut data = unsafe { mf.get_pointer_to_current_pos().sub(1) };
        let mut rep_len = 0u32;
        let mut rep_index = 0u32;
        for i in 0..LZMA_NUM_REPS {
            let d2 = -(self.pm.reps[i] as isize);
            unsafe {
                if rd(data, 0) != rd(data, d2) || rd(data, 1) != rd(data, d2 + 1) {
                    continue;
                }
                let mut len = 2u32;
                while len < num_avail && rd(data, len as isize) == rd(data, d2 + len as isize) {
                    len += 1;
                }
                if len >= self.num_fast_bytes {
                    self.back_res = i as u32;
                    self.move_pos(mf, len - 1);
                    return len;
                }
                if len > rep_len {
                    rep_index = i as u32;
                    rep_len = len;
                }
            }
        }
        if main_len >= self.num_fast_bytes {
            self.back_res = self.matches[num_pairs as usize - 1] + LZMA_NUM_REPS as u32;
            self.move_pos(mf, main_len - 1);
            return main_len;
        }
        let mut main_dist = 0u32;
        if main_len >= 2 {
            main_dist = self.matches[num_pairs as usize - 1];
            while num_pairs > 2 {
                if main_len != self.matches[num_pairs as usize - 4] + 1 {
                    break;
                }
                let dist2 = self.matches[num_pairs as usize - 3];
                if !Self::change_pair(dist2, main_dist) {
                    break;
                }
                num_pairs -= 2;
                main_len -= 1;
                main_dist = dist2;
            }
            if main_len == 2 && main_dist >= 0x80 {
                main_len = 1;
            }
        }
        if rep_len >= 2
            && (rep_len + 1 >= main_len
                || (rep_len + 2 >= main_len && main_dist >= (1 << 9))
                || (rep_len + 3 >= main_len && main_dist >= (1 << 15)))
        {
            self.back_res = rep_index;
            self.move_pos(mf, rep_len - 1);
            return rep_len;
        }
        if main_len < 2 || num_avail <= 2 {
            return 1;
        }
        {
            let (len1, np) = self.read_match_distances(mf);
            self.num_pairs = np;
            self.longest_match_len = len1;
            if len1 >= 2 {
                let new_dist = self.matches[np as usize - 1];
                if (len1 >= main_len && new_dist < main_dist)
                    || (len1 == main_len + 1 && !Self::change_pair(main_dist, new_dist))
                    || (len1 > main_len + 1)
                    || (len1 + 1 >= main_len && main_len >= 3 && Self::change_pair(new_dist, main_dist))
                {
                    return 1;
                }
            }
        }
        data = unsafe { mf.get_pointer_to_current_pos().sub(1) };
        for &rep in &self.pm.reps {
            let d2 = -(rep as isize);
            unsafe {
                if rd(data, 0) != rd(data, d2) || rd(data, 1) != rd(data, d2 + 1) {
                    continue;
                }
                let limit = main_len - 1;
                let mut len = 2u32;
                loop {
                    if len >= limit {
                        return 1;
                    }
                    if rd(data, len as isize) != rd(data, d2 + len as isize) {
                        break;
                    }
                    len += 1;
                }
            }
        }
        self.back_res = main_dist + LZMA_NUM_REPS as u32;
        if main_len != 2 {
            self.move_pos(mf, main_len - 2);
        }
        main_len
    }

    fn write_end_marker(&mut self, pos_state: u32) {
        let mut range = self.rc.range;
        let st = self.pm.state as usize;
        rc_bit_1(&mut self.rc, &mut range, &mut self.pm.is_match[st][pos_state as usize]);
        rc_bit_0(&mut self.rc, &mut range, &mut self.pm.is_rep[st]);
        self.pm.state = K_MATCH_NEXT_STATES[st] as u32;
        self.rc.range = range;
        self.pm.len_probs.encode(&mut self.rc, 0, pos_state);
        range = self.rc.range;
        {
            let probs = &mut self.pm.pos_slot_encoder[0];
            let mut m = 1usize;
            loop {
                rc_bit_1(&mut self.rc, &mut range, &mut probs[m]);
                m = (m << 1) + 1;
                if m >= (1 << K_NUM_POS_SLOT_BITS) {
                    break;
                }
            }
        }
        {
            let mut num_bits = 30 - K_NUM_ALIGN_BITS;
            loop {
                range >>= 1;
                self.rc.low = self.rc.low.wrapping_add(range as u64);
                rc_norm!(self.rc, range);
                num_bits -= 1;
                if num_bits == 0 {
                    break;
                }
            }
        }
        {
            let probs = &mut self.pm.pos_align_encoder;
            let mut m = 1usize;
            loop {
                rc_bit_1(&mut self.rc, &mut range, &mut probs[m]);
                m = (m << 1) + 1;
                if m >= K_ALIGN_TABLE_SIZE {
                    break;
                }
            }
        }
        self.rc.range = range;
    }

    #[inline(never)]
    fn fill_align_prices(&mut self) {
        let pp = &self.prob_prices;
        let probs = &self.pm.pos_align_encoder;
        for i in 0..K_ALIGN_TABLE_SIZE / 2 {
            let mut p = 0u32;
            let mut sym = i as u32;
            let mut m = 1usize;
            let mut bit;
            bit = sym & 1;
            sym >>= 1;
            p += price(pp, probs[m] as u32, bit);
            m = (m << 1) + bit as usize;
            bit = sym & 1;
            sym >>= 1;
            p += price(pp, probs[m] as u32, bit);
            m = (m << 1) + bit as usize;
            bit = sym & 1;
            p += price(pp, probs[m] as u32, bit);
            m = (m << 1) + bit as usize;
            let prob = probs[m] as u32;
            self.align_prices[i] = p + price_0(pp, prob);
            self.align_prices[i + 8] = p + price_1(pp, prob);
        }
    }

    #[inline(never)]
    fn fill_distances_prices(&mut self) {
        let mut temp_prices = [0u32; K_NUM_FULL_DISTANCES];
        let pp = &self.prob_prices;
        self.match_price_count = 0;
        for i in (K_START_POS_MODEL_INDEX / 2)..(K_NUM_FULL_DISTANCES as u32 / 2) {
            let pos_slot = get_pos_slot2(i);
            let mut footer_bits = (pos_slot >> 1) - 1;
            let mut base = (2 | (pos_slot & 1)) << footer_bits;
            let probs = &self.pm.pos_encoders[(base as usize * 2)..];
            let mut p = 0u32;
            let mut m = 1usize;
            let mut sym = i;
            let offset = 1u32 << footer_bits;
            base += i;
            if footer_bits != 0 {
                loop {
                    let bit = sym & 1;
                    sym >>= 1;
                    p += price(pp, probs[m] as u32, bit);
                    m = (m << 1) + bit as usize;
                    footer_bits -= 1;
                    if footer_bits == 0 {
                        break;
                    }
                }
            }
            let prob = probs[m] as u32;
            temp_prices[base as usize] = p + price_0(pp, prob);
            temp_prices[(base + offset) as usize] = p + price_1(pp, prob);
        }

        for lps in 0..K_NUM_LEN_TO_POS_STATES {
            let dist_table_size2 = ((self.dist_table_size + 1) >> 1) as usize;
            let pos_slot_prices = &mut self.pos_slot_prices[lps];
            let probs = &self.pm.pos_slot_encoder[lps];
            for slot in 0..dist_table_size2 {
                let mut sym = slot + (1 << (K_NUM_POS_SLOT_BITS - 1));
                let mut bit;
                let mut p;
                bit = (sym & 1) as u32;
                sym >>= 1;
                p = price(pp, probs[sym] as u32, bit);
                for _ in 0..4 {
                    bit = (sym & 1) as u32;
                    sym >>= 1;
                    p += price(pp, probs[sym] as u32, bit);
                }
                let prob = probs[slot + (1 << (K_NUM_POS_SLOT_BITS - 1))] as u32;
                pos_slot_prices[slot * 2] = p + price_0(pp, prob);
                pos_slot_prices[slot * 2 + 1] = p + price_1(pp, prob);
            }
            {
                let mut delta = ((K_END_POS_MODEL_INDEX / 2 - 1) - K_NUM_ALIGN_BITS) << K_NUM_BIT_PRICE_SHIFT_BITS;
                for slot in (K_END_POS_MODEL_INDEX / 2) as usize..dist_table_size2 {
                    pos_slot_prices[slot * 2] += delta;
                    pos_slot_prices[slot * 2 + 1] += delta;
                    delta += 1 << K_NUM_BIT_PRICE_SHIFT_BITS;
                }
            }
            {
                let dp = &mut self.distances_prices[lps];
                dp[0] = pos_slot_prices[0];
                dp[1] = pos_slot_prices[1];
                dp[2] = pos_slot_prices[2];
                dp[3] = pos_slot_prices[3];
                let mut i = 4usize;
                while i < K_NUM_FULL_DISTANCES {
                    let slot_price = pos_slot_prices[get_pos_slot2(i as u32) as usize];
                    dp[i] = slot_price + temp_prices[i];
                    dp[i + 1] = slot_price + temp_prices[i + 1];
                    i += 2;
                }
            }
        }
    }

    fn init(&mut self) {
        self.pm.state = 0;
        self.pm.reps = [1; 4];
        self.rc.init();
        self.pm.pos_align_encoder.fill(K_PROB_INIT_VALUE);
        for i in 0..K_NUM_STATES {
            self.pm.is_match[i].fill(K_PROB_INIT_VALUE);
            self.pm.is_rep0_long[i].fill(K_PROB_INIT_VALUE);
            self.pm.is_rep[i] = K_PROB_INIT_VALUE;
            self.pm.is_rep_g0[i] = K_PROB_INIT_VALUE;
            self.pm.is_rep_g1[i] = K_PROB_INIT_VALUE;
            self.pm.is_rep_g2[i] = K_PROB_INIT_VALUE;
        }
        for e in &mut self.pm.pos_slot_encoder {
            e.fill(K_PROB_INIT_VALUE);
        }
        self.pm.pos_encoders.fill(K_PROB_INIT_VALUE);
        {
            let num = 0x300usize << (self.lp + self.lc);
            self.lit_probs[..num].fill(K_PROB_INIT_VALUE);
        }
        self.pm.len_probs.init();
        self.pm.rep_len_probs.init();
        self.opt_end = 0;
        self.opt_cur = 0;
        for o in self.opt.iter_mut() {
            o.price = K_INFINITY_PRICE;
        }
        self.additional_offset = 0;
        self.pb_mask = (1 << self.pb) - 1;
        self.lp_mask = (0x100u32 << self.lp) - (0x100u32 >> self.lc);
    }

    fn init_prices(&mut self) {
        if !self.fast_mode {
            self.fill_distances_prices();
            self.fill_align_prices();
        }
        self.len_enc.table_size = self.num_fast_bytes + 1 - LZMA_MATCH_LEN_MIN;
        self.rep_len_enc.table_size = self.num_fast_bytes + 1 - LZMA_MATCH_LEN_MIN;
        self.rep_len_enc_counter = REP_LEN_COUNT;
        let nps = 1u32 << self.pb;
        self.len_enc.update_tables(nps, &self.pm.len_probs, &self.prob_prices);
        self.rep_len_enc.update_tables(nps, &self.pm.rep_len_probs, &self.prob_prices);
    }

    fn save_state(&mut self) {
        self.save.clone_from(&self.pm);
        let n = 0x300usize << self.lclp;
        self.save_lit_probs[..n].copy_from_slice(&self.lit_probs[..n]);
    }

    fn restore_state(&mut self) {
        self.pm.clone_from(&self.save);
        let n = 0x300usize << self.lclp;
        self.lit_probs[..n].copy_from_slice(&self.save_lit_probs[..n]);
    }

    fn check_errors(&mut self, mf_failure: bool, read_error: bool) -> EncRes {
        if self.result != EncRes::Ok {
            return self.result;
        }
        if !self.rc.res_ok {
            self.result = EncRes::Write;
        }
        if self.mt_mode && mf_failure {
            self.result = EncRes::Internal;
        }
        if read_error {
            self.result = EncRes::Read;
        }
        if self.result != EncRes::Ok {
            self.finished = true;
        }
        self.result
    }

    fn flush(&mut self, now_pos: u32, mf_failure: bool, read_error: bool) -> EncRes {
        self.finished = true;
        if self.write_end_mark {
            self.write_end_marker(now_pos & self.pb_mask);
        }
        self.rc.flush_data();
        self.rc.flush_stream();
        self.check_errors(mf_failure, read_error)
    }

    /// `LzmaEnc_CodeOneBlock`.
    #[inline(never)]
    fn code_one_block<M: MatchFinderApi>(
        &mut self,
        mf: &mut M,
        max_pack_size: u32,
        max_unpack_size: u32,
        errs: &dyn Fn(&M) -> (bool, bool),
    ) -> EncRes {
        if self.need_init {
            mf.init();
            self.need_init = false;
        }
        if self.finished {
            return self.result;
        }
        {
            let (f, r) = errs(mf);
            let res = self.check_errors(f, r);
            if res != EncRes::Ok {
                return res;
            }
        }

        let mut now_pos32 = self.now_pos64 as u32;
        let start_pos32 = now_pos32;

        if self.now_pos64 == 0 {
            if mf.get_num_available_bytes() == 0 {
                let (f, r) = errs(mf);
                return self.flush(now_pos32, f, r);
            }
            self.read_match_distances(mf);
            let mut range = self.rc.range;
            rc_bit_0(&mut self.rc, &mut range, &mut self.pm.is_match[K_STATE_START as usize][0]);
            self.rc.range = range;
            // SAFETY: the first byte is in the window.
            let cur_byte = unsafe { rd(mf.get_pointer_to_current_pos(), -(self.additional_offset as isize)) };
            lit_enc_encode(&mut self.rc, &mut self.lit_probs[..0x300], cur_byte as u32);
            self.additional_offset -= 1;
            now_pos32 += 1;
        }

        if mf.get_num_available_bytes() != 0 {
            loop {
                let len;
                if self.fast_mode {
                    len = self.get_optimum_fast(mf);
                } else {
                    let oci = self.opt_cur;
                    if self.opt_end == oci {
                        len = self.get_optimum(mf, now_pos32);
                    } else {
                        let opt = &self.opt[oci as usize];
                        len = opt.len;
                        self.back_res = opt.dist;
                        self.opt_cur = oci + 1;
                    }
                }

                let pos_state = now_pos32 & self.pb_mask;
                let mut range = self.rc.range;
                let st = self.pm.state as usize;
                let mut dist = self.back_res;

                if dist == MARK_LIT {
                    rc_bit_0(&mut self.rc, &mut range, &mut self.pm.is_match[st][pos_state as usize]);
                    self.rc.range = range;
                    // SAFETY: window offsets as in C.
                    let data = unsafe { mf.get_pointer_to_current_pos().sub(self.additional_offset as usize) };
                    let li = self.lit_probs_index(now_pos32, unsafe { rd(data, -1) } as u32);
                    let cur_byte = unsafe { rd(data, 0) } as u32;
                    let state = self.pm.state;
                    self.pm.state = K_LITERAL_NEXT_STATES[state as usize] as u32;
                    let probs = &mut self.lit_probs[li..li + 0x300];
                    if is_lit_state(state) {
                        lit_enc_encode(&mut self.rc, probs, cur_byte);
                    } else {
                        let mb = unsafe { rd(data, -(self.pm.reps[0] as isize)) } as u32;
                        lit_enc_encode_matched(&mut self.rc, probs, cur_byte, mb);
                    }
                } else {
                    rc_bit_1(&mut self.rc, &mut range, &mut self.pm.is_match[st][pos_state as usize]);
                    if (dist as usize) < LZMA_NUM_REPS {
                        rc_bit_1(&mut self.rc, &mut range, &mut self.pm.is_rep[st]);
                        if dist == 0 {
                            rc_bit_0(&mut self.rc, &mut range, &mut self.pm.is_rep_g0[st]);
                            if len != 1 {
                                rc_bit_1_base(&mut self.rc, &mut range, &mut self.pm.is_rep0_long[st][pos_state as usize]);
                            } else {
                                rc_bit_0_base(&mut range, &mut self.pm.is_rep0_long[st][pos_state as usize]);
                                self.pm.state = K_SHORT_REP_NEXT_STATES[st] as u32;
                            }
                        } else {
                            rc_bit_1(&mut self.rc, &mut range, &mut self.pm.is_rep_g0[st]);
                            if dist == 1 {
                                rc_bit_0_base(&mut range, &mut self.pm.is_rep_g1[st]);
                                dist = self.pm.reps[1];
                            } else {
                                rc_bit_1(&mut self.rc, &mut range, &mut self.pm.is_rep_g1[st]);
                                if dist == 2 {
                                    rc_bit_0_base(&mut range, &mut self.pm.is_rep_g2[st]);
                                    dist = self.pm.reps[2];
                                } else {
                                    rc_bit_1_base(&mut self.rc, &mut range, &mut self.pm.is_rep_g2[st]);
                                    dist = self.pm.reps[3];
                                    self.pm.reps[3] = self.pm.reps[2];
                                }
                                self.pm.reps[2] = self.pm.reps[1];
                            }
                            self.pm.reps[1] = self.pm.reps[0];
                            self.pm.reps[0] = dist;
                        }
                        rc_norm!(self.rc, range);
                        self.rc.range = range;
                        if len != 1 {
                            self.pm.rep_len_probs.encode(&mut self.rc, len - LZMA_MATCH_LEN_MIN, pos_state);
                            self.rep_len_enc_counter -= 1;
                            self.pm.state = K_REP_NEXT_STATES[self.pm.state as usize] as u32;
                        }
                    } else {
                        rc_bit_0(&mut self.rc, &mut range, &mut self.pm.is_rep[st]);
                        self.rc.range = range;
                        self.pm.state = K_MATCH_NEXT_STATES[st] as u32;
                        self.pm.len_probs.encode(&mut self.rc, len - LZMA_MATCH_LEN_MIN, pos_state);
                        dist -= LZMA_NUM_REPS as u32;
                        self.pm.reps[3] = self.pm.reps[2];
                        self.pm.reps[2] = self.pm.reps[1];
                        self.pm.reps[1] = self.pm.reps[0];
                        self.pm.reps[0] = dist + 1;
                        self.match_price_count += 1;
                        let pos_slot = get_pos_slot(dist);
                        {
                            let mut sym = pos_slot + (1 << K_NUM_POS_SLOT_BITS);
                            range = self.rc.range;
                            let probs = &mut self.pm.pos_slot_encoder[get_len_to_pos_state(len)];
                            loop {
                                let idx = (sym >> K_NUM_POS_SLOT_BITS) as usize;
                                let bit = (sym >> (K_NUM_POS_SLOT_BITS - 1)) & 1;
                                sym <<= 1;
                                rc_bit(&mut self.rc, &mut range, &mut probs[idx], bit);
                                if sym >= (1 << (K_NUM_POS_SLOT_BITS * 2)) {
                                    break;
                                }
                            }
                            self.rc.range = range;
                        }
                        if dist >= K_START_POS_MODEL_INDEX {
                            let footer_bits = (pos_slot >> 1) - 1;
                            if (dist as usize) < K_NUM_FULL_DISTANCES {
                                let base = ((2 | (pos_slot & 1)) << footer_bits) as usize;
                                rc_tree_reverse_encode(&mut self.rc, &mut self.pm.pos_encoders[base..], footer_bits, dist);
                            } else {
                                let mut pos2 = (dist | 0xF) << (32 - footer_bits);
                                range = self.rc.range;
                                loop {
                                    range >>= 1;
                                    self.rc.low = self.rc.low.wrapping_add((range & 0u32.wrapping_sub(pos2 >> 31)) as u64);
                                    pos2 = pos2.wrapping_add(pos2);
                                    rc_norm!(self.rc, range);
                                    if pos2 == 0xF000_0000 {
                                        break;
                                    }
                                }
                                {
                                    let pa = &mut self.pm.pos_align_encoder;
                                    let mut m = 1usize;
                                    let mut bit;
                                    bit = dist & 1;
                                    dist >>= 1;
                                    rc_bit(&mut self.rc, &mut range, &mut pa[m], bit);
                                    m = (m << 1) + bit as usize;
                                    bit = dist & 1;
                                    dist >>= 1;
                                    rc_bit(&mut self.rc, &mut range, &mut pa[m], bit);
                                    m = (m << 1) + bit as usize;
                                    bit = dist & 1;
                                    dist >>= 1;
                                    rc_bit(&mut self.rc, &mut range, &mut pa[m], bit);
                                    m = (m << 1) + bit as usize;
                                    bit = dist & 1;
                                    rc_bit(&mut self.rc, &mut range, &mut pa[m], bit);
                                    self.rc.range = range;
                                }
                            }
                        }
                    }
                }

                now_pos32 = now_pos32.wrapping_add(len);
                self.additional_offset -= len;

                if self.additional_offset == 0 {
                    if !self.fast_mode {
                        if self.match_price_count >= 64 {
                            self.fill_align_prices();
                            self.fill_distances_prices();
                            self.len_enc.update_tables(1 << self.pb, &self.pm.len_probs, &self.prob_prices);
                        }
                        if self.rep_len_enc_counter <= 0 {
                            self.rep_len_enc_counter = REP_LEN_COUNT;
                            self.rep_len_enc.update_tables(1 << self.pb, &self.pm.rep_len_probs, &self.prob_prices);
                        }
                    }
                    if mf.get_num_available_bytes() == 0 {
                        break;
                    }
                    let processed = now_pos32.wrapping_sub(start_pos32);
                    if max_pack_size != 0 {
                        if processed as usize + K_NUM_OPTS + 300 >= max_unpack_size as usize
                            || self.rc.get_processed() as usize + K_PACK_RESERVE >= max_pack_size as usize
                        {
                            break;
                        }
                    } else if processed >= (1 << 17) {
                        self.now_pos64 += now_pos32.wrapping_sub(start_pos32) as u64;
                        let (f, r) = errs(mf);
                        return self.check_errors(f, r);
                    }
                }
            }
        }
        self.now_pos64 += now_pos32.wrapping_sub(start_pos32) as u64;
        let (f, r) = errs(mf);
        self.flush(now_pos32, f, r)
    }
}

/// Input for `prepare`.
pub enum EncInput<'a> {
    /// Stream input (`LzmaEnc_Prepare` / `LzmaEnc_PrepareForLzma2`).
    Stream(&'a mut dyn Read),
    /// In-memory input (`LzmaEnc_MemPrepare`).
    Mem(&'a [u8]),
}

// SAFETY: the raw stream / output pointers inside are only set for the duration of one
// encode call made on the owning thread (they are cleared by `finish()` / at the end of the
// encode functions); the match finder types are themselves `Send`.
unsafe impl Send for LzmaEnc {}

impl Default for LzmaEnc {
    fn default() -> Self {
        Self::new()
    }
}

impl LzmaEnc {
    /// `LzmaEnc_Create` (+ `LzmaEnc_Construct`): default props.
    pub fn new() -> Self {
        let mut prob_prices = [0u32; 128];
        init_price_tables(&mut prob_prices);
        let c = Box::new(Core {
            opt_cur: 0,
            opt_end: 0,
            longest_match_len: 0,
            num_pairs: 0,
            num_avail: 0,
            num_fast_bytes: 0,
            additional_offset: 0,
            lp_mask: 0,
            pb_mask: 0,
            lit_probs: Vec::new(),
            rc: RangeEnc::new(),
            back_res: 0,
            lc: 0,
            lp: 0,
            pb: 0,
            lclp: u32::MAX,
            fast_mode: false,
            write_end_mark: false,
            finished: false,
            multi_thread: false,
            need_init: false,
            now_pos64: 0,
            match_price_count: 0,
            rep_len_enc_counter: 0,
            dist_table_size: 0,
            dict_size: 0,
            result: EncRes::Ok,
            mt_mode: false,
            prob_prices,
            matches: [0; (LZMA_MATCH_LEN_MAX * 2 + 2) as usize],
            align_prices: [0; K_ALIGN_TABLE_SIZE],
            pos_slot_prices: [[0; K_DIST_TABLE_SIZE_MAX]; K_NUM_LEN_TO_POS_STATES],
            distances_prices: [[0; K_NUM_FULL_DISTANCES]; K_NUM_LEN_TO_POS_STATES],
            pm: ProbModel::new(),
            len_enc: LenPriceEnc::new(),
            rep_len_enc: LenPriceEnc::new(),
            opt: vec![Optimal::default(); K_NUM_OPTS],
            save: ProbModel::new(),
            save_lit_probs: Vec::new(),
        });
        let mut e = LzmaEnc {
            c,
            mf: Mf::St(MatchFinder::new()),
            mf_bt_mode: true,
            mf_num_hash_bytes: 4,
            mf_num_hash_out_bits: 0,
            mf_cut_value: 32,
            mf_expected_data_size: u64::MAX,
            read_err: None,
        };
        e.set_props(&LzmaEncProps::default()).expect("default props");
        e
    }

    /// `LzmaEnc_SetProps`.
    pub fn set_props(&mut self, props2: &LzmaEncProps) -> Result<(), SzError> {
        let mut props = *props2;
        props.normalize();
        if props.lc as u32 > LZMA_LC_MAX || props.lp as u32 > LZMA_LP_MAX || props.pb as u32 > LZMA_PB_MAX {
            return Err(SzError::InvalidArg("lc/lp/pb".into()));
        }
        if props.dict_size > K_LZMA_MAX_HISTORY_SIZE {
            props.dict_size = K_LZMA_MAX_HISTORY_SIZE;
        }
        let c = &mut self.c;
        c.dict_size = props.dict_size;
        {
            c.num_fast_bytes = (props.fb as u32).clamp(5, LZMA_MATCH_LEN_MAX);
        }
        c.lc = props.lc as u32;
        c.lp = props.lp as u32;
        c.pb = props.pb as u32;
        c.fast_mode = props.algo == 0;
        self.mf_bt_mode = props.bt_mode != 0;
        {
            let mut num_hash_bytes = 4u32;
            if props.bt_mode != 0 {
                if props.num_hash_bytes < 2 {
                    num_hash_bytes = 2;
                } else if props.num_hash_bytes < 4 {
                    num_hash_bytes = props.num_hash_bytes as u32;
                }
            }
            if props.num_hash_bytes >= 5 {
                num_hash_bytes = 5;
            }
            self.mf_num_hash_bytes = num_hash_bytes;
            self.mf_num_hash_out_bits = props.num_hash_out_bits;
        }
        self.mf_cut_value = props.mc;
        c.write_end_mark = props.write_end_mark;
        c.multi_thread = props.num_threads > 1;
        Ok(())
    }

    /// `LzmaEnc_SetDataSize`.
    pub fn set_data_size(&mut self, expected_data_size: u64) {
        self.mf_expected_data_size = expected_data_size;
    }

    /// The expected data size set by [`set_data_size`](Self::set_data_size) (`u64::MAX` if unknown).
    pub fn data_size(&self) -> u64 {
        self.mf_expected_data_size
    }

    /// `LzmaEnc_WriteProperties`.
    pub fn write_properties(&self) -> [u8; LZMA_PROPS_SIZE] {
        let c = &self.c;
        let dict_size = c.dict_size;
        let mut props = [0u8; 5];
        props[0] = ((c.pb * 5 + c.lp) * 9 + c.lc) as u8;

        let v: u32 = if dict_size >= (1 << 21) {
            let k_dict_mask = (1u32 << 20) - 1;
            let mut w = dict_size.wrapping_add(k_dict_mask) & !k_dict_mask;
            if w < dict_size {
                w = dict_size;
            }
            w
        } else {
            let mut i = 11 * 2;
            let mut w;
            loop {
                w = (2 + (i & 1)) << (i >> 1);
                i += 1;
                if w >= dict_size {
                    break;
                }
            }
            w
        };
        props[1..5].copy_from_slice(&v.to_le_bytes());
        props
    }

    /// `LzmaEnc_IsWriteEndMark`.
    pub fn is_write_end_mark(&self) -> bool {
        self.c.write_end_mark
    }
    pub fn set_write_end_mark(&mut self, v: bool) {
        self.c.write_end_mark = v;
    }
    pub fn dict_size(&self) -> u32 {
        self.c.dict_size
    }

    fn mfb_settings(&self, mf: &mut MatchFinder) {
        mf.bt_mode = self.mf_bt_mode;
        mf.num_hash_bytes = self.mf_num_hash_bytes;
        mf.num_hash_out_bits = self.mf_num_hash_out_bits;
        mf.cut_value = self.mf_cut_value;
        mf.expected_data_size = self.mf_expected_data_size;
    }

    /// `LzmaEnc_Alloc` + `LzmaEnc_Init` + `LzmaEnc_InitPrices` for the given input.
    fn alloc_and_init(&mut self, keep_window_size: u32, input: EncInput<'_>) -> Result<(), SzError> {
        {
            let c = &mut self.c;
            let mut i = K_END_POS_MODEL_INDEX / 2;
            while i < K_DIC_LOG_SIZE_MAX {
                if c.dict_size <= (1u32 << i) {
                    break;
                }
                i += 1;
            }
            c.dist_table_size = i * 2;
            c.finished = false;
            c.result = EncRes::Ok;
            c.now_pos64 = 0;
            c.need_init = true;
        }
        self.read_err = None;
        self.alloc(keep_window_size, input)?;
        self.c.init();
        self.c.init_prices();
        Ok(())
    }

    fn alloc(&mut self, keep_window_size: u32, input: EncInput<'_>) -> Result<(), SzError> {
        let mut before_size = K_NUM_OPTS as u32;
        let c = &mut self.c;
        c.mt_mode = c.multi_thread && !c.fast_mode && self.mf_bt_mode;
        {
            let lclp = c.lc + c.lp;
            if c.lit_probs.is_empty() || c.save_lit_probs.is_empty() || c.lclp != lclp {
                c.lit_probs = vec![0u16; 0x300usize << lclp];
                c.save_lit_probs = vec![0u16; 0x300usize << lclp];
                c.lclp = lclp;
            }
        }
        let mut dict_size = c.dict_size;
        if dict_size == (2u32 << 30) || dict_size == (3u32 << 30) {
            dict_size -= 1;
        }
        if before_size.wrapping_add(dict_size) < keep_window_size {
            before_size = keep_window_size - dict_size;
        }
        let big_hash_st = c.dict_size > K_BIG_HASH_DIC_LIMIT;
        let mt_mode = c.mt_mode;
        let num_fast_bytes = c.num_fast_bytes;

        // Get (or build) the right match-finder object.
        let mut st_mf = match std::mem::replace(&mut self.mf, Mf::None) {
            Mf::St(m) if !mt_mode => Some(m),
            Mf::Mt(m) if mt_mode => {
                self.mf = Mf::Mt(m);
                None
            }
            _ => Some(MatchFinder::new()),
        };
        if let Some(m) = st_mf.as_mut() {
            self.mfb_settings(m);
            m.big_hash = big_hash_st;
        }
        if mt_mode {
            let mut mt = match st_mf.take() {
                Some(m) => MatchFinderMt::new(m),
                None => match std::mem::replace(&mut self.mf, Mf::None) {
                    Mf::Mt(m) => m,
                    _ => unreachable!(),
                },
            };
            mt.release_stream();
            {
                let s = (self.mf_bt_mode, self.mf_num_hash_bytes, self.mf_num_hash_out_bits, self.mf_cut_value, self.mf_expected_data_size);
                let m = mt.mf_mut();
                m.bt_mode = s.0;
                m.num_hash_bytes = s.1;
                m.num_hash_out_bits = s.2;
                m.cut_value = s.3;
                m.expected_data_size = s.4;
                m.big_hash = big_hash_st;
                match &input {
                    // SAFETY: the memory lives until encoding finishes (caller contract of
                    // the encode functions, which hold the borrow).
                    EncInput::Mem(d) => unsafe { m.set_direct_input(d.as_ptr(), d.len()) },
                    EncInput::Stream(_) => {
                        // A memory encode before this one left the finder in direct-input mode
                        // (LzmaEnc_MemPrepare sets directInput; the C stream path never clears
                        // it, as 7-Zip does not mix both on one encoder object). Switch back to
                        // stream mode (MatchFinder_SET_STREAM clears directInput); the real
                        // stream is attached by `mt.set_stream` below.
                        let mut none = std::io::empty();
                        // SAFETY: the reader is forgotten by `clear_stream` right away.
                        unsafe { m.set_stream(&mut none) };
                        m.clear_stream();
                    }
                }
            }
            mt.create(dict_size, before_size, num_fast_bytes, LZMA_MATCH_LEN_MAX + 1)?;
            {
                let hm = mt.mf().hash_mask();
                mt.mf_mut().big_hash = hm >= 0xFF_FFFF;
            }
            if let EncInput::Stream(s) = input {
                // SAFETY: the stream outlives the encode call; release_stream() is called
                // before it returns (see `finish`).
                unsafe { mt.set_stream(s) };
            }
            self.mf = Mf::Mt(mt);
        } else {
            let mut m = st_mf.unwrap();
            match input {
                EncInput::Mem(d) => unsafe { m.set_direct_input(d.as_ptr(), d.len()) },
                EncInput::Stream(s) => unsafe { m.set_stream(s) },
            }
            let r = m.create(dict_size, before_size, num_fast_bytes, LZMA_MATCH_LEN_MAX + 1);
            self.mf = Mf::St(m);
            r?;
        }
        Ok(())
    }

    /// `LzmaEnc_PrepareForLzma2` (stream) / `LzmaEnc_MemPrepare` (memory).
    ///
    /// # Safety
    /// The input (stream or memory) must stay valid until `finish()` is called.
    pub unsafe fn prepare_for_lzma2(&mut self, input: EncInput<'_>, keep_window_size: u32) -> Result<(), SzError> {
        if let EncInput::Mem(d) = &input {
            self.set_data_size(d.len() as u64);
        }
        self.alloc_and_init(keep_window_size, input)
    }

    /// `LzmaEnc_Finish`: stops match-finder threads and forgets the input.
    pub fn finish(&mut self) {
        match &mut self.mf {
            Mf::Mt(m) => {
                if let Some(e) = m.take_error() {
                    self.read_err.get_or_insert(e);
                }
                m.release_stream();
            }
            Mf::St(m) => {
                if let Some(e) = m.take_error() {
                    self.read_err.get_or_insert(e);
                }
                m.clear_stream();
            }
            Mf::None => {}
        }
    }

    fn run_block(&mut self, max_pack_size: u32, max_unpack_size: u32) -> EncRes {
        match &mut self.mf {
            Mf::St(m) => self.c.code_one_block(m, max_pack_size, max_unpack_size, &|m: &MatchFinder| (false, m.has_error())),
            Mf::Mt(m) => self.c.code_one_block(m, max_pack_size, max_unpack_size, &|m: &MatchFinderMt| (m.failure(), m.has_error())),
            Mf::None => EncRes::Fail,
        }
    }

    /// `LzmaEnc_SaveState`.
    pub fn save_state(&mut self) {
        self.c.save_state();
    }
    /// `LzmaEnc_RestoreState`.
    pub fn restore_state(&mut self) {
        self.c.restore_state();
    }

    /// `LzmaEnc_GetCurBuf`: pointer to the first not yet encoded byte of the window.
    pub fn get_cur_buf(&self) -> *const u8 {
        let p = match &self.mf {
            Mf::St(m) => m.get_pointer_to_current_pos(),
            Mf::Mt(m) => MatchFinderApi::get_pointer_to_current_pos(m),
            Mf::None => std::ptr::null(),
        };
        p.wrapping_sub(self.c.additional_offset as usize)
    }

    /// `LzmaEnc_CodeOneMemBlock`. Writes at most `dest.len()` bytes; returns
    /// (result, bytes written, unpack size).
    pub fn code_one_mem_block(&mut self, re_init: bool, dest: &mut [u8], desired_pack_size: u32, unpack_size: u32) -> (EncRes, usize, u32) {
        let c = &mut self.c;
        c.write_end_mark = false;
        c.finished = false;
        c.result = EncRes::Ok;
        if re_init {
            c.init();
        }
        c.init_prices();
        c.rc.init();
        c.rc.sink = OutSink::Mem { ptr: dest.as_mut_ptr(), rem: dest.len(), overflow: false };
        let now_pos64 = c.now_pos64;
        let res = self.run_block(desired_pack_size, unpack_size);
        let c = &mut self.c;
        let unpacked = (c.now_pos64 - now_pos64) as u32;
        let (rem, overflow) = match c.rc.sink {
            OutSink::Mem { rem, overflow, .. } => (rem, overflow),
            _ => (0, false),
        };
        c.rc.sink = OutSink::None;
        let written = dest.len() - rem;
        if overflow {
            return (EncRes::OutputEof, written, unpacked);
        }
        (res, written, unpacked)
    }

    /// `LzmaEnc_Encode2` driving loop over a prepared encoder.
    fn encode2(&mut self, progress: Option<&dyn sz_core::CoderProgress>) -> Result<(), SzError> {
        let mut res: Result<(), SzError> = Ok(());
        loop {
            let r = self.run_block(0, 0);
            if r != EncRes::Ok {
                res = Err(self.take_error(r));
                break;
            }
            if self.c.finished {
                break;
            }
            if let Some(p) = progress
                && let Err(e) = p.progress(self.c.now_pos64, self.c.rc.get_processed())
            {
                res = Err(e);
                break;
            }
        }
        self.finish();
        if let Err(SzError::Other(_)) | Err(SzError::Io(_)) = &res {
            // prefer the real IO errors captured on either side
        }
        res
    }

    /// Converts a non-OK result into an error, taking the captured IO error if any.
    pub fn take_error(&mut self, r: EncRes) -> SzError {
        match r {
            EncRes::Ok => SzError::Other("ok".into()),
            EncRes::Write => match self.c.rc.write_err.take() {
                Some(e) => SzError::from(e),
                None => SzError::Io(io::Error::new(io::ErrorKind::WriteZero, "write error")),
            },
            EncRes::Read => {
                self.finish_errors();
                match self.read_err.take() {
                    Some(e) => SzError::from(e),
                    None => SzError::Io(io::Error::other("read error")),
                }
            }
            EncRes::OutputEof => SzError::Other("output buffer overflow".into()),
            EncRes::Progress => SzError::Aborted,
            EncRes::Internal => SzError::Other("internal error in match finder".into()),
            EncRes::Fail => SzError::Other("encoder failure".into()),
            EncRes::Mem => SzError::OutOfMemory,
            EncRes::Param => SzError::InvalidArg("lzma".into()),
        }
    }

    fn finish_errors(&mut self) {
        match &mut self.mf {
            Mf::Mt(m) => {
                if let Some(e) = m.take_error() {
                    self.read_err.get_or_insert(e);
                }
            }
            Mf::St(m) => {
                if let Some(e) = m.take_error() {
                    self.read_err.get_or_insert(e);
                }
            }
            Mf::None => {}
        }
    }

    /// `LzmaEnc_Encode`: encodes `input` to `output` (raw LZMA stream, no header).
    /// Returns the number of input bytes processed.
    pub fn encode(
        &mut self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        progress: Option<&dyn sz_core::CoderProgress>,
    ) -> Result<u64, SzError> {
        let mut counting = CountingReader { inner: input, count: 0 };
        let out_ptr: *mut (dyn Write + '_) = output;
        // SAFETY: lifetime erased; the sink is cleared before this function returns.
        let out_ptr: *mut (dyn Write + 'static) = unsafe { std::mem::transmute(out_ptr) };
        self.c.rc.sink = OutSink::Stream(out_ptr);
        self.c.rc.write_err = None;
        let r = (|| {
            self.alloc_and_init(0, EncInput::Stream(&mut counting))?;
            self.encode2(progress)
        })();
        self.finish();
        self.c.rc.sink = OutSink::None;
        r.map(|_| counting.count)
    }

    /// `LzmaEnc_MemEncode`: encodes an in-memory buffer (raw stream, no header).
    pub fn mem_encode(
        &mut self,
        src: &[u8],
        output: &mut dyn Write,
        write_end_mark: bool,
        progress: Option<&dyn sz_core::CoderProgress>,
    ) -> Result<(), SzError> {
        self.c.write_end_mark = write_end_mark;
        let out_ptr: *mut (dyn Write + '_) = output;
        // SAFETY: lifetime erased; cleared before return.
        let out_ptr: *mut (dyn Write + 'static) = unsafe { std::mem::transmute(out_ptr) };
        self.c.rc.sink = OutSink::Stream(out_ptr);
        self.c.rc.write_err = None;
        let r = (|| {
            self.set_data_size(src.len() as u64);
            self.alloc_and_init(0, EncInput::Mem(src))?;
            self.encode2(progress)?;
            if self.c.now_pos64 != src.len() as u64 {
                return Err(SzError::Other("LZMA encoder: size mismatch".into()));
            }
            Ok(())
        })();
        self.finish();
        self.c.rc.sink = OutSink::None;
        r
    }
}

struct CountingReader<'a> {
    inner: &'a mut dyn Read,
    count: u64,
}

impl Read for CountingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.count += n as u64;
        Ok(n)
    }
}

/// One-call interface (`LzmaEncode`): returns (props, raw stream).
pub fn lzma_encode(src: &[u8], props: &LzmaEncProps, write_end_mark: bool) -> Result<([u8; 5], Vec<u8>), SzError> {
    let mut e = LzmaEnc::new();
    e.set_props(props)?;
    let p = e.write_properties();
    let mut out = Vec::with_capacity(src.len() / 2 + 64);
    e.mem_encode(src, &mut out, write_end_mark, None)?;
    Ok((p, out))
}
