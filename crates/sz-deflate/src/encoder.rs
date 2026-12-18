//! Port of 7z2606-src/CPP/7zip/Compress/DeflateEncoder.cpp, DeflateEncoder.h
//! (CEncProps lives in `props.rs`, the port of Archive/DeflateProps.*).
//!
//! The block-splitting / optimal-parsing logic is a line-by-line port, so that the output is
//! byte-identical to 7-Zip's for the same properties (single-threaded).

use crate::bitwriter::BitWriter;
use crate::consts::*;
use crate::lz_private::{MatchFinder, MfBufs};
use crate::props::DeflateProps;
use std::io::{Read, Write};
use sz_core::codec::CoderProps;
use sz_core::{CoderProgress, CoderPropId, Encoder, PropValue, Result, SzError};
use sz_lzfind::huffman_generate;

const MAX_HUF_LEN_12: u32 = 12;

const K_CODE_VALUE_LEN_IS_LITERAL_FLAG: u16 = 1 << 15;

const K_NUM_DIV_PASSES_MAX: u32 = 10;
const K_NUM_TABLES: usize = 1 << K_NUM_DIV_PASSES_MAX;

const K_FIXED_HUFFMAN_CODE_BLOCK_SIZE_MAX: u32 = 1 << 8;
const K_DIVIDE_CODE_BLOCK_SIZE_MIN: u32 = 1 << 7;
const K_DIVIDE_BLOCK_SIZE_MIN: u32 = 1 << 6;

const K_MAX_UNCOMPRESSED_BLOCK_SIZE: u32 = (1 << 16) - 1;
const K_MATCH_ARRAY_SIZE: u32 = K_MAX_UNCOMPRESSED_BLOCK_SIZE * 10;
const K_MATCH_ARRAY_LIMIT: u32 = K_MATCH_ARRAY_SIZE - K_MATCH_MAX_LEN * 4 * 2;

pub(crate) const K_NUM_OPTS_BASE: u32 = 1 << 12;
pub(crate) const K_NUM_OPTS: u32 = K_NUM_OPTS_BASE + K_MATCH_MAX_LEN;

const K_BLOCK_UNCOMPRESSED_SIZE_THRESHOLD: u32 = K_MAX_UNCOMPRESSED_BLOCK_SIZE - K_MATCH_MAX_LEN - K_NUM_OPTS;

const K_MAX_LEVEL_BIT_LENGTH: u32 = 7;

const K_NO_LITERAL_STAT_PRICE: u8 = 11;
const K_NO_LEN_STAT_PRICE: u8 = 11;
const K_NO_POS_STAT_PRICE: u8 = 6;

const K_NUM_LOG_BITS: u32 = 9;

static G_LEN_SLOTS: [u8; K_NUM_LEN_SYMBOLS_MAX] = {
    let mut t = [0u8; K_NUM_LEN_SYMBOLS_MAX];
    let mut i = 0;
    while i < K_NUM_LEN_SLOTS {
        let mut c = K_LEN_START32[i] as usize;
        let j = 1usize << K_LEN_DIRECT_BITS32[i];
        let mut k = 0;
        while k < j {
            t[c] = i as u8;
            k += 1;
            c += 1;
        }
        i += 1;
    }
    t
};

static G_FAST_POS: [u8; 1 << K_NUM_LOG_BITS] = {
    let mut t = [0u8; 1 << K_NUM_LOG_BITS];
    let k_fast_slots = K_NUM_LOG_BITS as usize * 2;
    let mut c = 0;
    let mut slot = 0;
    while slot < k_fast_slots {
        let k = 1usize << K_DIST_DIRECT_BITS[slot];
        let mut j = 0;
        while j < k {
            t[c] = slot as u8;
            j += 1;
            c += 1;
        }
        slot += 1;
    }
    t
};

#[inline(always)]
fn get_pos_slot(pos: u32) -> usize {
    let zz = (K_NUM_LOG_BITS - 1) & (((1u32 << K_NUM_LOG_BITS) - 1).wrapping_sub(pos) >> (31 - 3));
    G_FAST_POS[(pos >> zz) as usize] as usize + (zz as usize * 2)
}

#[derive(Clone, Copy, Default)]
struct CodeValue {
    len: u16,
    pos: u16,
}

#[derive(Clone, Copy, Default)]
struct Optimal {
    price: u32,
    pos_prev: u16,
    back_prev: u16,
}

#[derive(Clone, Copy, Default)]
struct Tables {
    levels: Levels,
    use_sub_blocks: bool,
    store_mode: bool,
    static_mode: bool,
    block_size_res: u32,
    m_pos: u32,
}

impl Tables {
    fn init_structures(&mut self) {
        let l = &mut self.levels.lit_len_levels;
        l[..256].fill(8);
        l[256] = 13;
        l[257..].fill(5);
        self.levels.dist_levels = [5; K_FIXED_DIST_TABLE_SIZE];
    }
}

/// Settings derived from props (CCoder::SetProps).
#[derive(Clone, Copy, Debug)]
pub(crate) struct EncSettings {
    pub match_finder_cycles: u32,
    pub num_fast_bytes: u32,
    pub fast_mode: bool,
    pub bt_mode: bool,
    pub num_passes: u32,
    pub num_div_passes: u32,
}

impl EncSettings {
    pub fn from_props(props: &DeflateProps, deflate64: bool) -> Self {
        let p = props.normalized();
        let match_max_len = if deflate64 { K_MATCH_MAX_LEN64 } else { K_MATCH_MAX_LEN32 };
        let mut fb = p.fb as u32;
        if fb < K_MATCH_MIN_LEN {
            fb = K_MATCH_MIN_LEN;
        }
        if fb > match_max_len {
            fb = match_max_len;
        }
        let mut num_div_passes = p.num_passes;
        if num_div_passes == 0 {
            num_div_passes = 1;
        }
        let num_passes;
        if num_div_passes == 1 {
            num_passes = 1;
        } else if num_div_passes <= K_NUM_DIV_PASSES_MAX {
            num_passes = 2;
        } else {
            num_passes = 2 + (num_div_passes - K_NUM_DIV_PASSES_MAX);
            num_div_passes = K_NUM_DIV_PASSES_MAX;
        }
        EncSettings {
            match_finder_cycles: p.mc,
            num_fast_bytes: fb,
            fast_mode: p.algo == 0,
            bt_mode: p.bt_mode != 0,
            num_passes,
            num_div_passes,
        }
    }
}

/// Heap buffers of a [`Coder`] kept between encoding runs (7-Zip's `CCoder::Create` allocates
/// `m_Values`, `m_Tables`, the match arrays and the match finder once per coder object).
#[derive(Default)]
pub(crate) struct CoderCache {
    mf: MfBufs,
    values: Vec<CodeValue>,
    match_buf: Vec<u16>,
    distance_tmp: Vec<u32>,
    tables: Vec<Tables>,
    optimum: Vec<Optimal>,
    out: Vec<u8>,
}

const DISTANCE_TMP_LEN: usize = K_MATCH_MAX_LEN as usize * 2 + 3;

/// Returns `v` resized to `n` items (reallocated as `fill` items only if its length differs;
/// the contents of a reused buffer are always written before being read).
fn reuse_vec<T: Clone>(mut v: Vec<T>, n: usize, fill: T) -> Vec<T> {
    if v.len() != n {
        v.clear();
        v.resize(n, fill);
    }
    v
}

/// One encoding run (CCoder state between Create() and the end of CodeReal()).
pub(crate) struct Coder<'a> {
    mf: MatchFinder<'a>,
    pub out: BitWriter,

    values: Vec<CodeValue>,
    match_buf: Vec<u16>,
    md: usize,
    num_fast_bytes: u32,
    fast_mode: bool,
    bt_mode: bool,

    m_pos: u32,
    num_passes: u32,
    num_div_passes: u32,
    check_static: bool,
    is_multi_pass: bool,
    value_block_size: u32,

    num_len_combinations: u32,
    match_max_len: u32,
    len_start: &'static [u8; K_FIXED_LEN_TABLE_SIZE],
    len_direct_bits: &'static [u8; K_FIXED_LEN_TABLE_SIZE],

    level_levels: [u8; K_LEVEL_TABLE_SIZE],
    num_lit_len_levels: usize,
    num_dist_levels: usize,
    num_level_codes: u32,
    value_index: u32,

    second_pass: bool,
    additional_offset: u32,

    optimum_end_index: u32,
    optimum_current_index: u32,

    literal_prices: [u8; 256],
    len_prices: [u8; K_NUM_LEN_SYMBOLS_MAX],
    pos_prices: [u8; K_DIST_TABLE_SIZE64],

    new_levels: Levels,
    main_freqs: [u32; K_FIXED_MAIN_TABLE_SIZE],
    dist_freqs: [u32; K_DIST_TABLE_SIZE64],
    main_codes: [u32; K_FIXED_MAIN_TABLE_SIZE],
    dist_codes: [u32; K_DIST_TABLE_SIZE64],
    level_codes: [u32; K_LEVEL_TABLE_SIZE],
    level_lens: [u8; K_LEVEL_TABLE_SIZE],

    distance_tmp: Vec<u32>,
    block_size_res: u32,
    tables: Vec<Tables>,
    optimum: Vec<Optimal>,
}

impl<'a> Coder<'a> {
    /// CCoder::Create + the start of CodeReal. `input` is a stream, or `direct` holds the whole
    /// input in memory (`dict_len` leading bytes are history only). The buffers of `cache` are
    /// reused (see [`Coder::into_cache`]).
    pub fn new(
        settings: &EncSettings,
        deflate64: bool,
        input: Option<&'a mut dyn Read>,
        direct: Option<Vec<u8>>,
        cache: CoderCache,
    ) -> Result<Self> {
        let CoderCache { mf: mf_bufs, values, match_buf, distance_tmp, tables, optimum, mut out } = cache;
        let s = settings;
        let check_static = s.num_passes != 1 || s.num_div_passes != 1;
        let is_multi_pass = check_static || (s.num_passes != 1 || s.num_div_passes != 1);
        let match_max_len = if deflate64 { K_MATCH_MAX_LEN64 } else { K_MATCH_MAX_LEN32 };
        let mut mf = MatchFinder::create(
            input,
            direct,
            mf_bufs,
            s.bt_mode,
            if deflate64 { K_HISTORY_SIZE64 } else { K_HISTORY_SIZE32 },
            K_NUM_OPTS + K_MAX_UNCOMPRESSED_BLOCK_SIZE,
            s.num_fast_bytes,
            match_max_len - s.num_fast_bytes,
        )
        .ok_or(SzError::OutOfMemory)?;
        if s.match_finder_cycles != 0 {
            mf.cut_value = s.match_finder_cycles;
        }
        let match_buf_len = if is_multi_pass { K_MATCH_ARRAY_SIZE as usize } else { (K_MATCH_MAX_LEN as usize + 2) * 2 };
        out.clear();
        if out.capacity() < 1 << 16 {
            out.reserve(1 << 16);
        }
        Ok(Coder {
            mf,
            out: BitWriter::from_vec(out),
            values: reuse_vec(values, K_MAX_UNCOMPRESSED_BLOCK_SIZE as usize, CodeValue::default()),
            match_buf: reuse_vec(match_buf, match_buf_len, 0u16),
            md: 0,
            num_fast_bytes: s.num_fast_bytes,
            fast_mode: s.fast_mode,
            bt_mode: s.bt_mode,
            m_pos: 0,
            num_passes: s.num_passes,
            num_div_passes: s.num_div_passes,
            check_static,
            is_multi_pass,
            value_block_size: (7 << 10) + (1 << 12) * s.num_div_passes,
            num_len_combinations: if deflate64 { K_NUM_LEN_SYMBOLS64 } else { K_NUM_LEN_SYMBOLS32 },
            match_max_len,
            len_start: if deflate64 { &K_LEN_START64 } else { &K_LEN_START32 },
            len_direct_bits: if deflate64 { &K_LEN_DIRECT_BITS64 } else { &K_LEN_DIRECT_BITS32 },
            level_levels: [0; K_LEVEL_TABLE_SIZE],
            num_lit_len_levels: 0,
            num_dist_levels: 0,
            num_level_codes: 0,
            value_index: 0,
            second_pass: false,
            additional_offset: 0,
            optimum_end_index: 0,
            optimum_current_index: 0,
            literal_prices: [0; 256],
            len_prices: [0; K_NUM_LEN_SYMBOLS_MAX],
            pos_prices: [0; K_DIST_TABLE_SIZE64],
            new_levels: Levels::default(),
            main_freqs: [0; K_FIXED_MAIN_TABLE_SIZE],
            dist_freqs: [0; K_DIST_TABLE_SIZE64],
            main_codes: [0; K_FIXED_MAIN_TABLE_SIZE],
            dist_codes: [0; K_DIST_TABLE_SIZE64],
            level_codes: [0; K_LEVEL_TABLE_SIZE],
            level_lens: [0; K_LEVEL_TABLE_SIZE],
            distance_tmp: reuse_vec(distance_tmp, DISTANCE_TMP_LEN, 0u32),
            block_size_res: 0,
            tables: reuse_vec(tables, K_NUM_TABLES, Tables::default()),
            optimum: reuse_vec(optimum, K_NUM_OPTS as usize, Optimal::default()),
        })
    }

    /// Ends the run and returns its buffers for the next [`Coder::new`] (`out` is cleared then).
    pub fn into_cache(self) -> CoderCache {
        CoderCache {
            mf: self.mf.into_bufs(),
            values: self.values,
            match_buf: self.match_buf,
            distance_tmp: self.distance_tmp,
            tables: self.tables,
            optimum: self.optimum,
            out: self.out.out,
        }
    }

    #[inline(always)]
    fn cur_byte(&self, back: u32) -> u8 {
        // *(Inline_MatchFinder_GetPointerToCurrentPos(&_lzInWindow) - back)
        self.mf.data()[self.mf.cur_index() - back as usize]
    }

    #[inline(never)]
    fn get_matches(&mut self) {
        if self.is_multi_pass {
            self.md = self.m_pos as usize;
            if self.second_pass {
                self.m_pos += self.match_buf[self.md] as u32 + 1;
                return;
            }
        }
        let distance_tmp = &mut *self.distance_tmp;
        let num_pairs = if self.bt_mode { self.mf.bt3zip_get_matches(distance_tmp) } else { self.mf.hc3zip_get_matches(distance_tmp) };
        let md = self.md;
        self.match_buf[md] = num_pairs as u16;
        if num_pairs != 0 {
            let mut i = 0;
            while i < num_pairs {
                self.match_buf[md + 1 + i] = distance_tmp[i] as u16;
                self.match_buf[md + 2 + i] = distance_tmp[i + 1] as u16;
                i += 2;
            }
            let mut len = distance_tmp[num_pairs - 2];
            if len == self.num_fast_bytes && self.num_fast_bytes != self.match_max_len {
                let mut num_avail = self.mf.num_available_bytes() + 1;
                let pby = self.mf.cur_index() - 1;
                let pby2 = pby - (distance_tmp[num_pairs - 1] as usize + 1);
                if num_avail > self.match_max_len {
                    num_avail = self.match_max_len;
                }
                if len < num_avail {
                    len = crate::lz_private::common_len(self.mf.data(), pby2, pby, len as usize, num_avail as usize) as u32;
                }
                self.match_buf[md + 1 + num_pairs - 2] = len as u16;
            }
        }
        if self.is_multi_pass {
            self.m_pos += num_pairs as u32 + 1;
        }
        if !self.second_pass {
            self.additional_offset += 1;
        }
    }

    fn move_pos(&mut self, num: u32) {
        if !self.second_pass && num > 0 {
            if self.bt_mode {
                self.mf.bt3zip_skip(num);
            } else {
                self.mf.hc3zip_skip(num);
            }
            self.additional_offset += num;
        }
    }

    #[inline(never)]
    fn backward(&mut self, back_res: &mut u32, mut cur: u32) -> u32 {
        self.optimum_end_index = cur;
        let mut pos_mem = self.optimum[cur as usize].pos_prev as u32;
        let mut back_mem = self.optimum[cur as usize].back_prev;
        loop {
            let pos_prev = pos_mem;
            let back_cur = back_mem;
            back_mem = self.optimum[pos_prev as usize].back_prev;
            pos_mem = self.optimum[pos_prev as usize].pos_prev as u32;
            self.optimum[pos_prev as usize].back_prev = back_cur;
            self.optimum[pos_prev as usize].pos_prev = cur as u16;
            cur = pos_prev;
            if cur == 0 {
                break;
            }
        }
        *back_res = self.optimum[0].back_prev as u32;
        self.optimum_current_index = self.optimum[0].pos_prev as u32;
        self.optimum_current_index
    }

    #[inline(never)]
    fn get_optimal(&mut self, back_res: &mut u32) -> u32 {
        // Index invariants (as in the C code): `cur < K_NUM_OPTS_BASE` inside the loop and match
        // lengths are <= K_MATCH_MAX_LEN, so every optimum index is < K_NUM_OPTS; the match
        // record at `md` (count + pairs) lies inside `match_buf` (see get_matches); position
        // slots are < K_DIST_TABLE_SIZE64 and length indexes < K_NUM_LEN_SYMBOLS_MAX.
        macro_rules! opt {
            ($i:expr) => {{
                let i = $i as usize;
                debug_assert!(i < self.optimum.len());
                // SAFETY: see the index invariants above.
                unsafe { self.optimum.get_unchecked_mut(i) }
            }};
        }
        macro_rules! mb {
            ($i:expr) => {{
                let i = $i;
                debug_assert!(i < self.match_buf.len());
                // SAFETY: see the index invariants above.
                unsafe { *self.match_buf.get_unchecked(i) }
            }};
        }
        macro_rules! len_price {
            ($i:expr) => {{
                let i = $i as usize;
                debug_assert!(i < self.len_prices.len());
                // SAFETY: see the index invariants above.
                unsafe { *self.len_prices.get_unchecked(i) as u32 }
            }};
        }
        macro_rules! pos_price {
            ($d:expr) => {{
                let i = get_pos_slot($d);
                debug_assert!(i < self.pos_prices.len());
                // SAFETY: see the index invariants above.
                unsafe { *self.pos_prices.get_unchecked(i) as u32 }
            }};
        }

        if self.optimum_end_index != self.optimum_current_index {
            let oci = self.optimum_current_index;
            let o = *opt!(oci);
            let len = o.pos_prev as u32 - oci;
            *back_res = o.back_prev as u32;
            self.optimum_current_index = o.pos_prev as u32;
            return len;
        }
        self.optimum_current_index = 0;
        self.optimum_end_index = 0;

        self.get_matches();

        let mut len_end;
        {
            let md = self.md;
            let num_distance_pairs = mb!(md) as usize;
            if num_distance_pairs == 0 {
                return 1;
            }
            let mds = md + 1;
            len_end = mb!(mds + num_distance_pairs - 2) as u32;
            if len_end > self.num_fast_bytes {
                *back_res = mb!(mds + num_distance_pairs - 1) as u32;
                self.move_pos(len_end - 1);
                return len_end;
            }
            let lit = self.cur_byte(self.additional_offset);
            let lit_price = self.literal_prices[lit as usize] as u32;
            {
                let o = opt!(1);
                o.price = lit_price;
                o.pos_prev = 0;
            }
            {
                let o = opt!(2);
                o.price = K_IFINITY_PRICE;
                o.pos_prev = 1;
            }

            let mut offs = 0usize;
            for i in K_MATCH_MIN_LEN..=len_end {
                let distance = mb!(mds + offs + 1) as u32;
                let price = len_price!(i - K_MATCH_MIN_LEN) + pos_price!(distance);
                let o = opt!(i);
                o.pos_prev = 0;
                o.back_prev = distance as u16;
                o.price = price;
                if i == mb!(mds + offs) as u32 {
                    offs += 2;
                }
            }
        }

        let mut cur: u32 = 0;
        loop {
            cur += 1;
            if cur == len_end || cur == K_NUM_OPTS_BASE || self.m_pos >= K_MATCH_ARRAY_LIMIT {
                return self.backward(back_res, cur);
            }
            self.get_matches();
            let md = self.md;
            let mds = md + 1;
            let num_distance_pairs = mb!(md) as usize;
            let mut new_len = 0u32;
            if num_distance_pairs != 0 {
                new_len = mb!(mds + num_distance_pairs - 2) as u32;
                if new_len > self.num_fast_bytes {
                    let len = self.backward(back_res, cur);
                    let back = mb!(mds + num_distance_pairs - 1);
                    self.optimum_end_index = cur + new_len;
                    let end = self.optimum_end_index as u16;
                    let o = opt!(cur);
                    o.back_prev = back;
                    o.pos_prev = end;
                    self.move_pos(new_len - 1);
                    return len;
                }
            }
            let mut cur_price = opt!(cur).price;
            {
                let lit = self.cur_byte(self.additional_offset.wrapping_sub(cur));
                let cur_and1_price = cur_price + self.literal_prices[lit as usize] as u32;
                let o = opt!(cur + 1);
                if cur_and1_price < o.price {
                    o.price = cur_and1_price;
                    o.pos_prev = cur as u16;
                }
            }
            if num_distance_pairs == 0 {
                continue;
            }
            while len_end < cur + new_len {
                len_end += 1;
                opt!(len_end).price = K_IFINITY_PRICE;
            }
            let mut offs = 0usize;
            let mut distance = mb!(mds + offs + 1) as u32;
            cur_price += pos_price!(distance);
            let mut len_test = K_MATCH_MIN_LEN;
            loop {
                let cur_and_len_price = cur_price + len_price!(len_test - K_MATCH_MIN_LEN);
                let o = opt!(cur + len_test);
                if cur_and_len_price < o.price {
                    o.price = cur_and_len_price;
                    o.pos_prev = cur as u16;
                    o.back_prev = distance as u16;
                }
                if len_test == mb!(mds + offs) as u32 {
                    offs += 2;
                    if offs == num_distance_pairs {
                        break;
                    }
                    cur_price -= pos_price!(distance);
                    distance = mb!(mds + offs + 1) as u32;
                    cur_price += pos_price!(distance);
                }
                len_test += 1;
            }
        }
    }

    fn get_optimal_fast(&mut self, back_res: &mut u32) -> u32 {
        self.get_matches();
        let md = self.md;
        let num_distance_pairs = self.match_buf[md] as usize;
        if num_distance_pairs == 0 {
            return 1;
        }
        let len_main = self.match_buf[md + num_distance_pairs - 1] as u32;
        *back_res = self.match_buf[md + num_distance_pairs] as u32;
        self.move_pos(len_main - 1);
        len_main
    }

    #[allow(unused_assignments)] // `count--` mirrors the C code
    fn level_table_dummy(levels: &[u8], num_levels: usize, freqs: &mut [u32; K_LEVEL_TABLE_SIZE]) {
        let mut prev_len: u32 = 0xFF;
        let mut next_len: u32 = levels[0] as u32;
        let mut count: u32 = 0;
        let mut max_count: u32 = 7;
        let mut min_count: u32 = 4;
        if next_len == 0 {
            max_count = 138;
            min_count = 3;
        }
        for n in 0..num_levels {
            let cur_len = next_len;
            next_len = if n < num_levels - 1 { levels[n + 1] as u32 } else { 0xFF };
            count += 1;
            if count < max_count && cur_len == next_len {
                continue;
            }
            if count < min_count {
                freqs[cur_len as usize] += count;
            } else if cur_len != 0 {
                if cur_len != prev_len {
                    freqs[cur_len as usize] += 1;
                    count -= 1;
                }
                freqs[K_TABLE_LEVEL_REP_NUMBER] += 1;
            } else if count <= 10 {
                freqs[K_TABLE_LEVEL0_NUMBER] += 1;
            } else {
                freqs[K_TABLE_LEVEL0_NUMBER2] += 1;
            }
            count = 0;
            prev_len = cur_len;
            if next_len == 0 {
                max_count = 138;
                min_count = 3;
            } else if cur_len == next_len {
                max_count = 6;
                min_count = 3;
            } else {
                max_count = 7;
                min_count = 4;
            }
        }
    }

    fn level_table_code(&mut self, use_dist: bool, num_levels: usize) {
        let levels: &[u8] = if use_dist { &self.new_levels.dist_levels[..] } else { &self.new_levels.lit_len_levels[..] };
        let lens = &self.level_lens;
        let codes = &self.level_codes;
        let out = &mut self.out;
        let mut prev_len: u32 = 0xFF;
        let mut next_len: u32 = levels[0] as u32;
        let mut count: u32 = 0;
        let mut max_count: u32 = 7;
        let mut min_count: u32 = 4;
        if next_len == 0 {
            max_count = 138;
            min_count = 3;
        }
        macro_rules! write_hf {
            ($i:expr) => {
                out.write_bits(codes[$i], lens[$i] as u32)
            };
        }
        for n in 0..num_levels {
            let cur_len = next_len;
            next_len = if n < num_levels - 1 { levels[n + 1] as u32 } else { 0xFF };
            count += 1;
            if count < max_count && cur_len == next_len {
                continue;
            }
            if count < min_count {
                for _ in 0..count {
                    write_hf!(cur_len as usize);
                }
            } else if cur_len != 0 {
                if cur_len != prev_len {
                    write_hf!(cur_len as usize);
                    count -= 1;
                }
                write_hf!(K_TABLE_LEVEL_REP_NUMBER);
                out.write_bits(count - 3, 2);
            } else if count <= 10 {
                write_hf!(K_TABLE_LEVEL0_NUMBER);
                out.write_bits(count - 3, 3);
            } else {
                write_hf!(K_TABLE_LEVEL0_NUMBER2);
                out.write_bits(count - 11, 7);
            }
            count = 0;
            prev_len = cur_len;
            if next_len == 0 {
                max_count = 138;
                min_count = 3;
            } else if cur_len == next_len {
                max_count = 6;
                min_count = 3;
            } else {
                max_count = 7;
                min_count = 4;
            }
        }
    }

    fn make_tables(&mut self, max_huff_len: u32) {
        huffman_generate(&self.main_freqs, &mut self.main_codes, &mut self.new_levels.lit_len_levels, max_huff_len);
        huffman_generate(&self.dist_freqs, &mut self.dist_codes, &mut self.new_levels.dist_levels, max_huff_len);
    }

    fn get_lz_block_price(&self) -> u32 {
        huffman_get_price_spec(&self.main_freqs, &self.new_levels.lit_len_levels, &self.len_direct_bits[..], K_SYMBOL_MATCH)
            + huffman_get_price_spec(&self.dist_freqs, &self.new_levels.dist_levels, &K_DIST_DIRECT_BITS, 0)
    }

    #[inline(never)]
    fn try_block(&mut self) {
        self.main_freqs = [0; K_FIXED_MAIN_TABLE_SIZE];
        self.dist_freqs = [0; K_DIST_TABLE_SIZE64];

        self.value_index = 0;
        let block_size = self.block_size_res;
        self.block_size_res = 0;
        loop {
            if self.optimum_current_index == self.optimum_end_index
                && (self.m_pos >= K_MATCH_ARRAY_LIMIT
                    || self.block_size_res >= block_size
                    || (!self.second_pass && (self.mf.num_available_bytes() == 0 || self.value_index >= self.value_block_size)))
            {
                break;
            }
            let mut pos = 0u32;
            let len = if self.fast_mode { self.get_optimal_fast(&mut pos) } else { self.get_optimal(&mut pos) };
            let vi = self.value_index as usize;
            self.value_index += 1;
            if len >= K_MATCH_MIN_LEN {
                let new_len = len - K_MATCH_MIN_LEN;
                self.values[vi] = CodeValue { len: new_len as u16, pos: pos as u16 };
                self.main_freqs[K_SYMBOL_MATCH + G_LEN_SLOTS[new_len as usize] as usize] += 1;
                self.dist_freqs[get_pos_slot(pos)] += 1;
            } else {
                let b = self.cur_byte(self.additional_offset);
                self.main_freqs[b as usize] += 1;
                self.values[vi] = CodeValue { len: K_CODE_VALUE_LEN_IS_LITERAL_FLAG, pos: b as u16 };
            }
            self.additional_offset -= len;
            self.block_size_res += len;
        }
        self.main_freqs[K_SYMBOL_END_OF_BLOCK] += 1;
        self.additional_offset += self.block_size_res;
        self.second_pass = true;
    }

    fn set_prices(&mut self, levels: &Levels) {
        if self.fast_mode {
            return;
        }
        for i in 0..256 {
            let price = levels.lit_len_levels[i];
            self.literal_prices[i] = if price != 0 { price } else { K_NO_LITERAL_STAT_PRICE };
        }
        for i in 0..self.num_len_combinations as usize {
            let slot = G_LEN_SLOTS[i] as usize;
            let price = levels.lit_len_levels[K_SYMBOL_MATCH + slot];
            self.len_prices[i] = (if price != 0 { price } else { K_NO_LEN_STAT_PRICE }) + self.len_direct_bits[slot];
        }
        for i in 0..K_DIST_TABLE_SIZE64 {
            let price = levels.dist_levels[i];
            self.pos_prices[i] = (if price != 0 { price } else { K_NO_POS_STAT_PRICE }) + K_DIST_DIRECT_BITS[i];
        }
    }

    #[inline(never)]
    fn write_block(&mut self) {
        huffman_reverse_bits(&mut self.main_codes, &self.new_levels.lit_len_levels);
        huffman_reverse_bits(&mut self.dist_codes, &self.new_levels.dist_levels);
        let main_codes = &self.main_codes;
        let main_lens = &self.new_levels.lit_len_levels;
        let dist_codes = &self.dist_codes;
        let dist_lens = &self.new_levels.dist_levels;
        let len_start = self.len_start;
        let len_direct_bits = self.len_direct_bits;
        let out = &mut self.out;
        for v in &self.values[..self.value_index as usize] {
            let len = v.len as u32;
            let dist = v.pos as u32;
            if v.len == K_CODE_VALUE_LEN_IS_LITERAL_FLAG {
                out.write_bits(main_codes[dist as usize], main_lens[dist as usize] as u32);
            } else {
                let len_slot = G_LEN_SLOTS[len as usize] as usize;
                let sym = K_SYMBOL_MATCH + len_slot;
                out.write_bits(main_codes[sym], main_lens[sym] as u32);
                out.write_bits(len - len_start[len_slot] as u32, len_direct_bits[len_slot] as u32);
                let pos_slot = get_pos_slot(dist);
                out.write_bits(dist_codes[pos_slot], dist_lens[pos_slot] as u32);
                out.write_bits(dist - K_DIST_START[pos_slot], K_DIST_DIRECT_BITS[pos_slot] as u32);
            }
        }
        out.write_bits(main_codes[K_SYMBOL_END_OF_BLOCK], main_lens[K_SYMBOL_END_OF_BLOCK] as u32);
    }

    fn write_store_block(&mut self, mut block_size: u32, mut additional_offset: u32, final_block: bool) {
        loop {
            let cur_block_size = if block_size < (1 << 16) { block_size } else { (1 << 16) - 1 };
            block_size -= cur_block_size;
            self.out.write_bits(if final_block && block_size == 0 { K_FINAL_BLOCK } else { K_NOT_FINAL_BLOCK }, K_FINAL_BLOCK_FIELD_SIZE);
            self.out.write_bits(K_BLOCK_STORED, K_BLOCK_TYPE_FIELD_SIZE);
            self.out.flush_byte();
            self.out.write_bits(cur_block_size & 0xFFFF, K_STORED_BLOCK_LENGTH_FIELD_SIZE);
            self.out.write_bits(!cur_block_size & 0xFFFF, K_STORED_BLOCK_LENGTH_FIELD_SIZE);
            let start = self.mf.cur_index() - additional_offset as usize;
            let data = &self.mf.data()[start..start + cur_block_size as usize];
            self.out.write_bytes(data);
            additional_offset -= cur_block_size;
            if block_size == 0 {
                break;
            }
        }
    }

    #[inline(never)]
    fn try_dyn_block(&mut self, table_index: usize, num_passes: u32) -> u32 {
        self.block_size_res = self.tables[table_index].block_size_res;
        let pos_temp = self.tables[table_index].m_pos;
        let lv = self.tables[table_index].levels;
        self.set_prices(&lv);

        for _ in 0..num_passes {
            self.m_pos = pos_temp;
            self.try_block();
            let num_huff_bits = if self.value_index > 18000 {
                MAX_HUF_LEN_12
            } else if self.value_index > 7000 {
                11
            } else if self.value_index > 2000 {
                10
            } else {
                9
            };
            self.make_tables(num_huff_bits);
            let nl = self.new_levels;
            self.set_prices(&nl);
        }

        self.tables[table_index].levels = self.new_levels;

        self.num_lit_len_levels = K_MAIN_TABLE_SIZE;
        while self.num_lit_len_levels > K_NUM_LIT_LEN_CODES_MIN && self.new_levels.lit_len_levels[self.num_lit_len_levels - 1] == 0 {
            self.num_lit_len_levels -= 1;
        }

        self.num_dist_levels = K_DIST_TABLE_SIZE64;
        while self.num_dist_levels > K_NUM_DIST_CODES_MIN && self.new_levels.dist_levels[self.num_dist_levels - 1] == 0 {
            self.num_dist_levels -= 1;
        }

        let mut level_freqs = [0u32; K_LEVEL_TABLE_SIZE];
        Self::level_table_dummy(&self.new_levels.lit_len_levels, self.num_lit_len_levels, &mut level_freqs);
        Self::level_table_dummy(&self.new_levels.dist_levels, self.num_dist_levels, &mut level_freqs);

        huffman_generate(&level_freqs, &mut self.level_codes, &mut self.level_lens, K_MAX_LEVEL_BIT_LENGTH);

        self.num_level_codes = K_NUM_LEVEL_CODES_MIN as u32;
        for i in 0..K_LEVEL_TABLE_SIZE {
            let level = self.level_lens[K_CODE_LENGTH_ALPHABET_ORDER[i] as usize];
            if level > 0 && i as u32 >= self.num_level_codes {
                self.num_level_codes = i as u32 + 1;
            }
            self.level_levels[i] = level;
        }

        self.get_lz_block_price()
            + huffman_get_price_spec(&level_freqs, &self.level_lens, &K_LEVEL_DIRECT_BITS, K_TABLE_DIRECT_LEVELS)
            + K_NUM_LEN_CODES_FIELD_SIZE
            + K_NUM_DIST_CODES_FIELD_SIZE
            + K_NUM_LEVEL_CODES_FIELD_SIZE
            + self.num_level_codes * K_LEVEL_FIELD_SIZE
            + K_FINAL_BLOCK_FIELD_SIZE
            + K_BLOCK_TYPE_FIELD_SIZE
    }

    #[inline(never)]
    fn try_fixed_block(&mut self, table_index: usize) -> u32 {
        self.block_size_res = self.tables[table_index].block_size_res;
        self.m_pos = self.tables[table_index].m_pos;
        self.new_levels.set_fixed_levels();
        let nl = self.new_levels;
        self.set_prices(&nl);
        self.try_block();
        K_FINAL_BLOCK_FIELD_SIZE + K_BLOCK_TYPE_FIELD_SIZE + self.get_lz_block_price()
    }

    fn get_block_price(&mut self, table_index: usize, num_div_passes: u32) -> u32 {
        self.tables[table_index].static_mode = false;
        let mut price = self.try_dyn_block(table_index, self.num_passes);
        self.tables[table_index].block_size_res = self.block_size_res;
        let num_values = self.value_index;
        let pos_temp = self.m_pos;
        let additional_offset_end = self.additional_offset;

        if self.check_static && self.value_index <= K_FIXED_HUFFMAN_CODE_BLOCK_SIZE_MAX {
            let fixed_price = self.try_fixed_block(table_index);
            let sm = fixed_price < price;
            self.tables[table_index].static_mode = sm;
            if sm {
                price = fixed_price;
            }
        }

        let store_price = get_store_price(self.block_size_res, 0);
        let sm = store_price <= price;
        self.tables[table_index].store_mode = sm;
        if sm {
            price = store_price;
        }

        self.tables[table_index].use_sub_blocks = false;

        if num_div_passes > 1 && num_values >= K_DIVIDE_CODE_BLOCK_SIZE_MIN {
            let t_levels = self.tables[table_index].levels;
            let t_bsr = self.tables[table_index].block_size_res;
            let t_mpos = self.tables[table_index].m_pos;
            let i0 = table_index << 1;
            self.tables[i0].levels = t_levels;
            self.tables[i0].block_size_res = t_bsr >> 1;
            self.tables[i0].m_pos = t_mpos;
            let mut sub_price = self.get_block_price(i0, num_div_passes - 1);

            let t0_bsr = self.tables[i0].block_size_res;
            let block_size2 = t_bsr - t0_bsr;
            if t0_bsr >= K_DIVIDE_BLOCK_SIZE_MIN && block_size2 >= K_DIVIDE_BLOCK_SIZE_MIN {
                let i1 = (table_index << 1) + 1;
                self.tables[i1].levels = t_levels;
                self.tables[i1].block_size_res = block_size2;
                self.tables[i1].m_pos = self.m_pos;
                self.additional_offset -= t0_bsr;
                sub_price += self.get_block_price(i1, num_div_passes - 1);
                let usb = sub_price < price;
                self.tables[table_index].use_sub_blocks = usb;
                if usb {
                    price = sub_price;
                }
            }
        }

        self.additional_offset = additional_offset_end;
        self.m_pos = pos_temp;
        price
    }

    fn code_block(&mut self, table_index: usize, final_block: bool) {
        let t = self.tables[table_index];
        if t.use_sub_blocks {
            self.code_block(table_index << 1, false);
            self.code_block((table_index << 1) + 1, final_block);
        } else {
            if t.store_mode {
                self.write_store_block(t.block_size_res, self.additional_offset, final_block);
            } else {
                self.out.write_bits(if final_block { K_FINAL_BLOCK } else { K_NOT_FINAL_BLOCK }, K_FINAL_BLOCK_FIELD_SIZE);
                if t.static_mode {
                    self.out.write_bits(K_BLOCK_FIXED_HUFFMAN, K_BLOCK_TYPE_FIELD_SIZE);
                    self.try_fixed_block(table_index);
                    const K_MAX_STATIC_HUFF_LEN: u32 = 9;
                    for i in 0..K_FIXED_MAIN_TABLE_SIZE {
                        self.main_freqs[i] = 1u32 << (K_MAX_STATIC_HUFF_LEN - self.new_levels.lit_len_levels[i] as u32);
                    }
                    for i in 0..K_FIXED_DIST_TABLE_SIZE {
                        self.dist_freqs[i] = 1u32 << (K_MAX_STATIC_HUFF_LEN - self.new_levels.dist_levels[i] as u32);
                    }
                    self.make_tables(K_MAX_STATIC_HUFF_LEN);
                } else {
                    if self.num_div_passes > 1 || self.check_static {
                        self.try_dyn_block(table_index, 1);
                    }
                    self.out.write_bits(K_BLOCK_DYNAMIC_HUFFMAN, K_BLOCK_TYPE_FIELD_SIZE);
                    self.out.write_bits((self.num_lit_len_levels - K_NUM_LIT_LEN_CODES_MIN) as u32, K_NUM_LEN_CODES_FIELD_SIZE);
                    self.out.write_bits((self.num_dist_levels - K_NUM_DIST_CODES_MIN) as u32, K_NUM_DIST_CODES_FIELD_SIZE);
                    self.out.write_bits(self.num_level_codes - K_NUM_LEVEL_CODES_MIN as u32, K_NUM_LEVEL_CODES_FIELD_SIZE);
                    for i in 0..self.num_level_codes as usize {
                        self.out.write_bits(self.level_levels[i] as u32, K_LEVEL_FIELD_SIZE);
                    }
                    huffman_reverse_bits(&mut self.level_codes, &self.level_lens);
                    let (nl, nd) = (self.num_lit_len_levels, self.num_dist_levels);
                    self.level_table_code(false, nl);
                    self.level_table_code(true, nd);
                }
                self.write_block();
            }
            self.additional_offset -= t.block_size_res;
        }
    }

    /// The main loop of CodeReal. `final_ok` = whether the last block may carry BFINAL
    /// (false for non-final parallel chunks). Calls `on_block(in_pos, out)` after each block.
    pub fn code(&mut self, final_ok: bool, mut on_block: impl FnMut(u64, &mut BitWriter) -> Result<()>) -> Result<u64> {
        let mut now_pos: u64 = 0;
        self.optimum_end_index = 0;
        self.optimum_current_index = 0;
        self.tables[1].m_pos = 0;
        self.tables[1].init_structures();
        self.additional_offset = 0;
        loop {
            self.tables[1].block_size_res = K_BLOCK_UNCOMPRESSED_SIZE_THRESHOLD;
            self.second_pass = false;
            self.get_block_price(1, self.num_div_passes);
            let fin = final_ok && self.mf.num_available_bytes() == 0;
            self.code_block(1, fin);
            now_pos += self.tables[1].block_size_res as u64;
            on_block(now_pos, &mut self.out)?;
            if self.mf.num_available_bytes() == 0 {
                break;
            }
        }
        Ok(now_pos)
    }

    pub fn init_match_finder(&mut self) {
        self.mf.init();
    }

    /// Feeds `n` bytes of history (preset dictionary) to the match finder without coding them.
    pub fn skip_history(&mut self, n: u32) {
        if n == 0 {
            return;
        }
        if self.bt_mode {
            self.mf.bt3zip_skip(n);
        } else {
            self.mf.hc3zip_skip(n);
        }
    }

    pub fn take_read_error(&mut self) -> Option<std::io::Error> {
        self.mf.result.take()
    }
}

const K_IFINITY_PRICE: u32 = 0xFFFFFFF;

fn huffman_get_price(freqs: &[u32], lens: &[u8], num: usize) -> u32 {
    let mut price = 0u32;
    for i in 0..num {
        price = price.wrapping_add((lens[i] as u32).wrapping_mul(freqs[i]));
    }
    price
}

fn huffman_get_price_spec(freqs: &[u32], lens: &[u8], extra_bits: &[u8], extra_base: usize) -> u32 {
    let num = lens.len().min(freqs.len());
    huffman_get_price(freqs, lens, num).wrapping_add(huffman_get_price(&freqs[extra_base..], extra_bits, num - extra_base))
}

/// Huffman_ReverseBits (supports code lengths <= 12).
fn huffman_reverse_bits(codes: &mut [u32], lens: &[u8]) {
    for (c, &l) in codes.iter_mut().zip(lens.iter()) {
        let mut x = *c;
        x = ((x & 0x555) << 2) + (x & 0xAAA);
        x = ((x & (0x333 << 1)) << 4) | (x & (0xCCC << 1));
        x = ((x & (0xF0F << 3)) << 8) | (x & (0x0F0 << 3));
        *c = (((x & (0xFF << 7)) << 16) | x) >> (l as u32 ^ 31);
    }
}

fn get_store_price(mut block_size: u32, mut bit_position: u32) -> u32 {
    let mut price = 0u32;
    loop {
        let next_bit_position = (bit_position + K_FINAL_BLOCK_FIELD_SIZE + K_BLOCK_TYPE_FIELD_SIZE) & 7;
        let num_bits_for_align = if next_bit_position > 0 { 8 - next_bit_position } else { 0 };
        let cur_block_size = if block_size < (1 << 16) { block_size } else { (1 << 16) - 1 };
        price += K_FINAL_BLOCK_FIELD_SIZE + K_BLOCK_TYPE_FIELD_SIZE + num_bits_for_align + (2 + 2) * 8 + cur_block_size * 8;
        bit_position = 0;
        block_size -= cur_block_size;
        if block_size == 0 {
            break;
        }
    }
    price
}

/// Deflate / Deflate64 encoder (NCompress::NDeflate::NEncoder::CCOMCoder / CCOMCoder64).
pub struct DeflateEncoder {
    deflate64: bool,
    props: DeflateProps,
    /// Buffers kept between `encode` calls (the zip handler encodes every entry with one
    /// encoder object, as 7-Zip's CAddCommon does).
    cache: Option<CoderCache>,
}

impl DeflateEncoder {
    pub fn new(deflate64: bool) -> Self {
        DeflateEncoder { deflate64, props: DeflateProps::default(), cache: None }
    }

    /// Sets the properties directly (alternative to `set_props`).
    pub fn set_deflate_props(&mut self, props: &DeflateProps) {
        self.props = *props;
    }

    pub fn deflate_props(&self) -> &DeflateProps {
        &self.props
    }

    pub fn is_deflate64(&self) -> bool {
        self.deflate64
    }
}

/// Writes the complete bytes of `w.out` to `output` once they exceed `threshold`.
fn drain(w: &mut BitWriter, output: &mut dyn Write, threshold: usize) -> std::io::Result<u64> {
    if w.out.len() >= threshold {
        let n = w.out.len() as u64;
        output.write_all(&w.out)?;
        w.out.clear();
        return Ok(n);
    }
    Ok(0)
}

impl Encoder for DeflateEncoder {
    /// CCoder::BaseSetEncoderProperties2.
    fn set_props(&mut self, props: &CoderProps) -> Result<()> {
        let mut p = DeflateProps::default();
        for (id, v) in props {
            if (*id as u32) >= CoderPropId::ReduceSize as u32 {
                continue;
            }
            let v = match v {
                PropValue::U32(v) => *v,
                _ => return Err(SzError::InvalidArg(format!("deflate property {id:?} must be U32"))),
            };
            match id {
                CoderPropId::NumPasses => p.num_passes = v,
                CoderPropId::NumFastBytes => p.fb = v as i32,
                CoderPropId::MatchFinderCycles => p.mc = v,
                CoderPropId::Algorithm => p.algo = v as i32,
                CoderPropId::Level => p.level = v as i32,
                CoderPropId::NumThreads => {}
                _ => return Err(SzError::InvalidArg(format!("unsupported deflate property {id:?}"))),
            }
        }
        self.props = p;
        Ok(())
    }

    fn encode(
        &mut self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        _in_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        let settings = EncSettings::from_props(&self.props, self.deflate64);
        let cache = self.cache.take().unwrap_or_default();
        let mut coder = Coder::new(&settings, self.deflate64, Some(input), None, cache)?;
        coder.init_match_finder();
        let mut written: u64 = 0;
        let res = coder.code(true, |now_pos, w| {
            written += drain(w, output, 1 << 16)?;
            if let Some(p) = progress {
                p.progress(now_pos, written + w.processed_size())?;
            }
            Ok(())
        });
        if let Some(e) = coder.take_read_error() {
            return Err(e.into());
        }
        res?;
        coder.out.flush_byte();
        let r = output.write_all(&coder.out.out);
        self.cache = Some(coder.into_cache());
        r?;
        Ok(())
    }
}
