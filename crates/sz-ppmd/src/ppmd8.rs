//! Port of 7z2606-src/C/Ppmd8.c, C/Ppmd8.h -- Ppmd8 (PPMdI rev.1) model and sub-allocator.
//! Based on PPMd var.I (2002): Dmitry Shkarin : Public domain.
//! `PPMD8_FREEZE_SUPPORT` is not defined in 7-Zip, so the FREEZE restore method is not ported.
//!
//! Record layout in [`Arena`]:
//!
//! ```text
//! CPpmd_State     (6 bytes): Symbol u8 @0, Freq u8 @1, Successor u32 @2
//! CPpmd8_Context (12 bytes): NumStats u8 @0, Flags u8 @1, SummFreq u16 @2 | OneState @2,
//!                            Stats u32 @4, Suffix u32 @8
//! CPpmd8_Node    (12 bytes): Stamp u32 @0, Next u32 @4, NU u32 @8
//! ```

use crate::common::*;

pub const PPMD8_MIN_ORDER: u32 = 2;
pub const PPMD8_MAX_ORDER: u32 = 16;

pub const PPMD8_RESTORE_METHOD_RESTART: u32 = 0;
pub const PPMD8_RESTORE_METHOD_CUT_OFF: u32 = 1;
pub const PPMD8_RESTORE_METHOD_UNSUPPPORTED: u32 = 2;

/// Decoder result: end of payload marker.
pub const PPMD8_SYM_END: i32 = -1;
/// Decoder result: data error.
pub const PPMD8_SYM_ERROR: i32 = -2;

/// Index of `DummySee` in [`Ppmd8::see`] (after the 24 x 32 table).
pub(crate) const DUMMY_SEE8: usize = 24 * 32;

const EMPTY_NODE: u32 = 0xFFFF_FFFF;

const FLAG_RESCALED: u32 = 1 << 2;
const FLAG_PREV_HIGH: u32 = 1 << 4;

#[inline(always)]
fn hi_bits_prepare(sym: u32) -> u32 {
    sym + 0xC0
}
#[inline(always)]
fn hi_bits_convert3(flags: u32) -> u32 {
    (flags >> (8 - 3)) & (1 << 3)
}
#[inline(always)]
fn hi_bits_convert4(flags: u32) -> u32 {
    (flags >> (8 - 4)) & (1 << 4)
}
#[inline(always)]
fn hi_bits_flag3(sym: u32) -> u32 {
    hi_bits_convert3(hi_bits_prepare(sym))
}
#[inline(always)]
fn hi_bits_flag4(sym: u32) -> u32 {
    hi_bits_convert4(hi_bits_prepare(sym))
}

/// The PPMdI model (CPpmd8). Range coder state is kept outside (see [`crate::RangeDec8`],
/// [`crate::RangeEnc8`]).
pub struct Ppmd8 {
    pub(crate) min_context: u32,
    pub(crate) max_context: u32,
    pub(crate) found_state: u32,
    pub(crate) order_fall: u32,
    pub(crate) init_esc: u32,
    pub(crate) prev_success: u32,
    pub(crate) max_order: u32,
    pub(crate) restore_method: u32,
    pub(crate) run_length: i32,
    pub(crate) init_rl: i32,

    pub(crate) size: u32,
    pub(crate) glue_count: u32,
    pub(crate) align_offset: u32,
    pub(crate) lo_unit: u32,
    pub(crate) hi_unit: u32,
    pub(crate) text: u32,
    pub(crate) units_start: u32,

    pub(crate) indx2units: [u8; PPMD_NUM_INDEXES + 2],
    pub(crate) units2indx: [u8; 128],
    pub(crate) free_list: [u32; PPMD_NUM_INDEXES],
    pub(crate) stamps: [u32; PPMD_NUM_INDEXES],
    pub(crate) ns2bsindx: [u8; 256],
    pub(crate) ns2indx: [u8; 260],
    pub(crate) exp_escape: [u8; 16],
    /// See[24][32] followed by DummySee at [`DUMMY_SEE8`].
    pub(crate) see: [See; 24 * 32 + 1],
    pub(crate) bin_summ: [[u16; 64]; 25],

    pub(crate) mem: Arena,
}

impl Default for Ppmd8 {
    fn default() -> Self {
        Self::new()
    }
}

impl Ppmd8 {
    /// Ppmd8_Construct (no memory allocated yet).
    pub fn new() -> Self {
        let (indx2units, units2indx) = build_unit_tables();
        let mut ns2indx = [0u8; 260];
        let mut i = 0usize;
        while i < 5 {
            ns2indx[i] = i as u8;
            i += 1;
        }
        let (mut m, mut k) = (i as u32, 1u32);
        while i < 260 {
            ns2indx[i] = m as u8;
            k -= 1;
            if k == 0 {
                m += 1;
                k = m - 4;
            }
            i += 1;
        }
        Ppmd8 {
            min_context: 0,
            max_context: 0,
            found_state: 0,
            order_fall: 0,
            init_esc: 0,
            prev_success: 0,
            max_order: 0,
            restore_method: 0,
            run_length: 0,
            init_rl: 0,
            size: 0,
            glue_count: 0,
            align_offset: 0,
            lo_unit: 0,
            hi_unit: 0,
            text: 0,
            units_start: 0,
            indx2units,
            units2indx,
            free_list: [0; PPMD_NUM_INDEXES],
            stamps: [0; PPMD_NUM_INDEXES],
            ns2bsindx: build_ns2bsindx(),
            ns2indx,
            exp_escape: K_EXP_ESCAPE,
            see: [See::default(); 24 * 32 + 1],
            bin_summ: [[0; 64]; 25],
            mem: Arena::empty(),
        }
    }

    /// Ppmd8_Alloc: (re)allocates the memory block if its size changed. Returns `false` when out
    /// of memory.
    pub fn alloc(&mut self, size: u32) -> bool {
        if self.mem.len() == 0 || self.size != size {
            self.free();
            let align_offset = 4u32.wrapping_sub(size) & 3;
            match Arena::alloc(align_offset as usize + size as usize) {
                Some(a) => self.mem = a,
                None => return false,
            }
            self.align_offset = align_offset;
            self.size = size;
        }
        true
    }

    /// Ppmd8_Free
    pub fn free(&mut self) {
        self.mem = Arena::empty();
        self.size = 0;
    }

    /// Ppmd8_WasAllocated
    pub fn was_allocated(&self) -> bool {
        self.mem.len() != 0
    }

    /// Size of the allocated model memory (CPpmd8::Size).
    pub fn mem_size(&self) -> u32 {
        self.size
    }

    /// Ppmd8_Init
    pub fn init(&mut self, max_order: u32, restore_method: u32) {
        self.max_order = max_order;
        self.restore_method = restore_method;
        self.restart_model();
    }

    // ----- helpers -----
    #[inline(always)]
    fn u2b(nu: u32) -> u32 {
        nu * UNIT_SIZE
    }
    #[inline(always)]
    fn u2i(&self, nu: u32) -> u32 {
        self.units2indx[nu as usize - 1] as u32
    }
    #[inline(always)]
    fn i2u(&self, indx: u32) -> u32 {
        self.indx2units[indx as usize] as u32
    }

    #[inline(always)]
    pub(crate) fn num_stats(&self, c: u32) -> u32 {
        self.mem.r8(c) as u32
    }
    #[inline(always)]
    pub(crate) fn set_num_stats(&mut self, c: u32, v: u32) {
        self.mem.w8(c, v as u8)
    }
    #[inline(always)]
    pub(crate) fn flags(&self, c: u32) -> u32 {
        self.mem.r8(c + 1) as u32
    }
    #[inline(always)]
    pub(crate) fn set_flags(&mut self, c: u32, v: u32) {
        self.mem.w8(c + 1, v as u8)
    }
    #[inline(always)]
    pub(crate) fn summ_freq(&self, c: u32) -> u32 {
        self.mem.r16(c + 2) as u32
    }
    #[inline(always)]
    pub(crate) fn set_summ_freq(&mut self, c: u32, v: u32) {
        self.mem.w16(c + 2, v as u16)
    }
    #[inline(always)]
    pub(crate) fn stats(&self, c: u32) -> u32 {
        self.mem.r32(c + 4)
    }
    #[inline(always)]
    pub(crate) fn set_stats(&mut self, c: u32, v: u32) {
        self.mem.w32(c + 4, v)
    }
    #[inline(always)]
    pub(crate) fn suffix(&self, c: u32) -> u32 {
        self.mem.r32(c + 8)
    }
    #[inline(always)]
    pub(crate) fn set_suffix(&mut self, c: u32, v: u32) {
        self.mem.w32(c + 8, v)
    }
    /// Ppmd8Context_OneState
    #[inline(always)]
    pub(crate) fn one_state(c: u32) -> u32 {
        c + 2
    }

    // ---------- Internal Memory Allocator ----------

    #[inline(always)]
    fn insert_node(&mut self, node: u32, indx: u32) {
        self.mem.w32(node, EMPTY_NODE);
        self.mem.w32(node + 4, self.free_list[indx as usize]);
        self.mem.w32(node + 8, self.i2u(indx));
        self.free_list[indx as usize] = node;
        self.stamps[indx as usize] = self.stamps[indx as usize].wrapping_add(1);
    }

    #[inline(always)]
    fn remove_node(&mut self, indx: u32) -> u32 {
        let node = self.free_list[indx as usize];
        self.free_list[indx as usize] = self.mem.r32(node + 4);
        self.stamps[indx as usize] = self.stamps[indx as usize].wrapping_sub(1);
        node
    }

    fn split_block(&mut self, ptr: u32, old_indx: u32, new_indx: u32) {
        let nu = self.i2u(old_indx) - self.i2u(new_indx);
        let ptr = ptr + Self::u2b(self.i2u(new_indx));
        let mut i = self.u2i(nu);
        if self.i2u(i) != nu {
            i -= 1;
            let k = self.i2u(i);
            self.insert_node(ptr + Self::u2b(k), nu - k - 1);
        }
        self.insert_node(ptr, i);
    }

    fn glue_free_blocks(&mut self) {
        let mut n: u32 = 0;

        self.glue_count = 1 << 13;
        self.stamps = [0; PPMD_NUM_INDEXES];

        // we set guard NODE at LoUnit
        if self.lo_unit != self.hi_unit {
            self.mem.w32(self.lo_unit, 0);
        }

        {
            // Glue free blocks. `prev` = 0 means the local `n`, else the node whose Next we link.
            let mut prev: u32 = 0;
            for i in 0..PPMD_NUM_INDEXES {
                let mut next = self.free_list[i];
                self.free_list[i] = 0;
                while next != 0 {
                    let node = next;
                    let mut nu = self.mem.r32(node + 8);
                    if prev == 0 {
                        n = next;
                    } else {
                        self.mem.w32(prev + 4, next);
                    }
                    next = self.mem.r32(node + 4);
                    if nu != 0 {
                        prev = node;
                        loop {
                            let node2 = node + nu * UNIT_SIZE;
                            if self.mem.r32(node2) != EMPTY_NODE {
                                break;
                            }
                            nu += self.mem.r32(node2 + 8);
                            self.mem.w32(node2 + 8, 0);
                            self.mem.w32(node + 8, nu);
                        }
                    }
                }
            }
            if prev == 0 {
                n = 0;
            } else {
                self.mem.w32(prev + 4, 0);
            }
        }

        // Fill lists of free blocks
        while n != 0 {
            let mut node = n;
            let mut nu = self.mem.r32(node + 8);
            n = self.mem.r32(node + 4);
            if nu == 0 {
                continue;
            }
            while nu > 128 {
                self.insert_node(node, PPMD_NUM_INDEXES as u32 - 1);
                nu -= 128;
                node += 128 * UNIT_SIZE;
            }
            let mut i = self.u2i(nu);
            if self.i2u(i) != nu {
                i -= 1;
                let k = self.i2u(i);
                self.insert_node(node + k * UNIT_SIZE, nu - k - 1);
            }
            self.insert_node(node, i);
        }
    }

    #[inline(never)]
    fn alloc_units_rare(&mut self, indx: u32) -> u32 {
        if self.glue_count == 0 {
            self.glue_free_blocks();
            if self.free_list[indx as usize] != 0 {
                return self.remove_node(indx);
            }
        }
        let mut i = indx;
        loop {
            i += 1;
            if i == PPMD_NUM_INDEXES as u32 {
                let num_bytes = Self::u2b(self.i2u(indx));
                let us = self.units_start;
                self.glue_count = self.glue_count.wrapping_sub(1);
                return if us - self.text > num_bytes {
                    self.units_start = us - num_bytes;
                    self.units_start
                } else {
                    0
                };
            }
            if self.free_list[i as usize] != 0 {
                break;
            }
        }
        let block = self.remove_node(i);
        self.split_block(block, i, indx);
        block
    }

    #[inline(always)]
    fn alloc_units(&mut self, indx: u32) -> u32 {
        if self.free_list[indx as usize] != 0 {
            return self.remove_node(indx);
        }
        let num_bytes = Self::u2b(self.i2u(indx));
        let lo = self.lo_unit;
        if self.hi_unit - lo >= num_bytes {
            self.lo_unit = lo + num_bytes;
            return lo;
        }
        self.alloc_units_rare(indx)
    }

    fn shrink_units(&mut self, old_ptr: u32, old_nu: u32, new_nu: u32) -> u32 {
        let i0 = self.u2i(old_nu);
        let i1 = self.u2i(new_nu);
        if i0 == i1 {
            return old_ptr;
        }
        if self.free_list[i1 as usize] != 0 {
            let ptr = self.remove_node(i1);
            self.mem.copy(ptr, old_ptr, new_nu * UNIT_SIZE);
            self.insert_node(old_ptr, i0);
            return ptr;
        }
        self.split_block(old_ptr, i0, i1);
        old_ptr
    }

    fn free_units(&mut self, ptr: u32, nu: u32) {
        let i = self.u2i(nu);
        self.insert_node(ptr, i);
    }

    fn special_free_unit(&mut self, ptr: u32) {
        if ptr != self.units_start {
            self.insert_node(ptr, 0);
        } else {
            self.units_start += UNIT_SIZE;
        }
    }

    fn expand_text_area(&mut self) {
        let mut count = [0u32; PPMD_NUM_INDEXES];

        if self.lo_unit != self.hi_unit {
            self.mem.w32(self.lo_unit, 0);
        }

        {
            let mut node = self.units_start;
            while self.mem.r32(node) == EMPTY_NODE {
                let nu = self.mem.r32(node + 8);
                self.mem.w32(node, 0);
                count[self.u2i(nu) as usize] += 1;
                node += nu * UNIT_SIZE;
            }
            self.units_start = node;
        }

        for i in 0..PPMD_NUM_INDEXES {
            let mut cnt = count[i];
            if cnt == 0 {
                continue;
            }
            // `prev` = 0 means FreeList[i], else the node whose Next we link.
            let mut prev: u32 = 0;
            let mut n = self.free_list[i];
            self.stamps[i] = self.stamps[i].wrapping_sub(cnt);
            loop {
                let node = n;
                n = self.mem.r32(node + 4);
                if self.mem.r32(node) != 0 {
                    prev = node;
                    continue;
                }
                if prev == 0 {
                    self.free_list[i] = n;
                } else {
                    self.mem.w32(prev + 4, n);
                }
                cnt -= 1;
                if cnt == 0 {
                    break;
                }
            }
        }
    }

    #[inline(never)]
    fn restart_model(&mut self) {
        self.free_list = [0; PPMD_NUM_INDEXES];
        self.stamps = [0; PPMD_NUM_INDEXES];
        self.text = self.align_offset;
        self.hi_unit = self.text + self.size;
        self.lo_unit = self.hi_unit - self.size / 8 / UNIT_SIZE * 7 * UNIT_SIZE;
        self.units_start = self.lo_unit;
        self.glue_count = 0;

        self.order_fall = self.max_order;
        self.init_rl = -(self.max_order.min(12) as i32) - 1;
        self.run_length = self.init_rl;
        self.prev_success = 0;

        {
            self.hi_unit -= UNIT_SIZE;
            let mc = self.hi_unit;
            let mut s = self.lo_unit;

            self.lo_unit += Self::u2b(256 / 2);
            self.max_context = mc;
            self.min_context = mc;
            self.found_state = s;
            self.set_flags(mc, 0);
            self.set_num_stats(mc, 256 - 1);
            self.set_summ_freq(mc, 256 + 1);
            self.set_stats(mc, s);
            self.set_suffix(mc, 0);

            for i in 0..256u32 {
                self.mem.w8(s, i as u8);
                self.mem.w8(s + 1, 1);
                self.mem.set_successor(s, 0);
                s += 6;
            }
        }

        let mut i = 0usize;
        for m in 0..25usize {
            while self.ns2indx[i] as usize == m {
                i += 1;
            }
            for k in 0..8usize {
                let val = (PPMD_BIN_SCALE - K_INIT_BIN_ESC[k] as u32 / (i as u32 + 1)) as u16;
                let mut r = 0;
                while r < 64 {
                    self.bin_summ[m][k + r] = val;
                    r += 8;
                }
            }
        }

        let mut i = 0usize;
        for m in 0..24usize {
            while self.ns2indx[i + 3] as usize == m + 3 {
                i += 1;
            }
            let summ = ((2 * i as u32 + 5) << (PPMD_PERIOD_BITS - 4)) as u16;
            for k in 0..32usize {
                self.see[m * 32 + k] = See { summ, shift: (PPMD_PERIOD_BITS - 4) as u8, count: 7 };
            }
        }

        self.see[DUMMY_SEE8] = See { summ: 0, shift: PPMD_PERIOD_BITS as u8, count: 64 };
    }

    /// Refresh() is called when we remove some symbols (successors) in context.
    /// It increases Escape_Freq for sum of all removed symbols.
    fn refresh(&mut self, ctx: u32, old_nu: u32, scale: u32) {
        let mut i = self.num_stats(ctx);
        let st = self.stats(ctx);
        let mut s = self.shrink_units(st, old_nu, (i + 2) >> 1);
        self.set_stats(ctx, s);

        let scale = scale | (self.summ_freq(ctx) >= (1 << 15)) as u32;

        let mut flags = hi_bits_prepare(self.mem.sym(s) as u32);
        let mut esc_freq;
        let mut sum_freq;
        {
            let mut freq = self.mem.freq(s) as u32;
            esc_freq = self.summ_freq(ctx).wrapping_sub(freq);
            freq = (freq + scale) >> scale;
            sum_freq = freq;
            self.mem.set_freq(s, freq as u8);
        }

        loop {
            s += 6;
            let mut freq = self.mem.freq(s) as u32;
            esc_freq = esc_freq.wrapping_sub(freq);
            freq = (freq + scale) >> scale;
            sum_freq += freq;
            self.mem.set_freq(s, freq as u8);
            flags |= hi_bits_prepare(self.mem.sym(s) as u32);
            i -= 1;
            if i == 0 {
                break;
            }
        }

        self.set_summ_freq(ctx, sum_freq.wrapping_add(esc_freq.wrapping_add(scale) >> scale));
        let f = self.flags(ctx);
        self.set_flags(ctx, (f & (FLAG_PREV_HIGH + FLAG_RESCALED * scale)) + hi_bits_convert3(flags));
    }

    /// CutOff() reduces contexts (see Ppmd8.c).
    fn cut_off(&mut self, ctx: u32, order: u32) -> u32 {
        let mut ns = self.num_stats(ctx) as i32;

        if ns == 0 {
            let s = Self::one_state(ctx);
            let mut successor = self.mem.successor(s);
            if successor >= self.units_start {
                if order < self.max_order {
                    successor = self.cut_off(successor, order + 1);
                } else {
                    successor = 0;
                }
                self.mem.set_successor(s, successor);
                if successor != 0 || order <= 9 {
                    // O_BOUND
                    return ctx;
                }
            }
            self.special_free_unit(ctx);
            return 0;
        }

        let nu = (ns as u32 + 2) >> 1;
        let mut stats;
        {
            let indx = self.u2i(nu);
            stats = self.stats(ctx);

            if stats.wrapping_sub(self.units_start) <= (1 << 14) && self.stats(ctx) <= self.free_list[indx as usize] {
                let ptr = self.remove_node(indx);
                self.set_stats(ctx, ptr);
                self.mem.copy(ptr, stats, nu * UNIT_SIZE);
                if stats != self.units_start {
                    self.insert_node(stats, indx);
                } else {
                    self.units_start += Self::u2b(self.i2u(indx));
                }
                stats = ptr;
            }
        }

        {
            let mut s = stats + ns as u32 * 6;
            loop {
                let successor = self.mem.successor(s);
                if successor < self.units_start {
                    let s2 = stats + ns as u32 * 6;
                    ns -= 1;
                    if order != 0 {
                        if s != s2 {
                            let st = self.mem.read_state(s2);
                            self.mem.write_state(s, st);
                        }
                    } else {
                        self.mem.swap_states(s, s2);
                        self.mem.set_successor(s2, 0);
                    }
                } else if order < self.max_order {
                    let r = self.cut_off(successor, order + 1);
                    self.mem.set_successor(s, r);
                } else {
                    self.mem.set_successor(s, 0);
                }
                if s == stats {
                    break;
                }
                s -= 6;
            }
        }

        if ns != self.num_stats(ctx) as i32 && order != 0 {
            if ns < 0 {
                self.free_units(stats, nu);
                self.special_free_unit(ctx);
                return 0;
            }
            self.set_num_stats(ctx, ns as u32);
            if ns == 0 {
                let sym = self.mem.sym(stats);
                let f = self.flags(ctx);
                self.set_flags(ctx, (f & FLAG_PREV_HIGH) + hi_bits_flag3(sym as u32));
                let os = Self::one_state(ctx);
                self.mem.w8(os, sym);
                self.mem.w8(os + 1, ((self.mem.freq(stats) as u32 + 11) >> 3) as u8);
                self.mem.w32(ctx + 4, self.mem.successor(stats));
                self.free_units(stats, nu);
            } else {
                let scale = (self.summ_freq(ctx) > 16 * ns as u32) as u32;
                self.refresh(ctx, nu, scale);
            }
        }

        ctx
    }

    fn get_used_memory(&self) -> u32 {
        let mut v = 0u32;
        for i in 0..PPMD_NUM_INDEXES {
            v = v.wrapping_add(self.stamps[i].wrapping_mul(self.i2u(i as u32)));
        }
        self.size
            .wrapping_sub(self.hi_unit - self.lo_unit)
            .wrapping_sub(self.units_start - self.text)
            .wrapping_sub(Self::u2b(v))
    }

    fn restore_model(&mut self, ctx_error: u32) {
        self.text = self.align_offset; // RESET_TEXT(0)

        // We remove last symbol from each of contexts [p->MaxContext ... ctxError) contexts
        let mut c = self.max_context;
        while c != ctx_error {
            let ns = self.num_stats(c).wrapping_sub(1) & 0xFF;
            self.set_num_stats(c, ns);
            if ns == 0 {
                let s = self.stats(c);
                let f = self.flags(c);
                self.set_flags(c, (f & FLAG_PREV_HIGH) + hi_bits_flag3(self.mem.sym(s) as u32));
                let os = Self::one_state(c);
                self.mem.w8(os, self.mem.sym(s));
                self.mem.w8(os + 1, ((self.mem.freq(s) as u32 + 11) >> 3) as u8);
                self.mem.w32(c + 4, self.mem.successor(s));
                self.special_free_unit(s);
            } else {
                self.refresh(c, (ns + 3) >> 1, 0);
            }
            c = self.suffix(c);
        }

        // increase Escape Freq for context [ctxError ... p->MinContext)
        while c != self.min_context {
            if self.num_stats(c) == 0 {
                let os = Self::one_state(c);
                let f = self.mem.freq(os) as u32;
                self.mem.set_freq(os, ((f + 1) >> 1) as u8);
            } else {
                let sf = (self.summ_freq(c) + 4) & 0xFFFF;
                self.set_summ_freq(c, sf);
                if sf > 128 + 4 * self.num_stats(c) {
                    let ns = self.num_stats(c);
                    self.refresh(c, (ns + 2) >> 1, 1);
                }
            }
            c = self.suffix(c);
        }

        if self.restore_method == PPMD8_RESTORE_METHOD_RESTART || self.get_used_memory() < (self.size >> 1) {
            self.restart_model();
        } else {
            while self.suffix(self.max_context) != 0 {
                self.max_context = self.suffix(self.max_context);
            }
            loop {
                self.cut_off(self.max_context, 0);
                self.expand_text_area();
                if self.get_used_memory() <= 3 * (self.size >> 2) {
                    break;
                }
            }
            self.glue_count = 0;
            self.order_fall = self.max_order;
        }
        self.min_context = self.max_context;
    }

    /// Ppmd8_CreateSuccessors. `s1` = 0 means NULL. Returns 0 (NULL) when out of memory.
    #[inline(never)]
    fn create_successors(&mut self, skip: bool, mut s1: u32, mut c: u32) -> u32 {
        let mut up_branch = self.mem.successor(self.found_state);
        let mut num_ps = 0usize;
        let mut ps = [0u32; PPMD8_MAX_ORDER as usize + 1];

        if !skip {
            ps[num_ps] = self.found_state;
            num_ps += 1;
        }

        while self.suffix(c) != 0 {
            c = self.suffix(c);
            let s;
            if s1 != 0 {
                s = s1;
                s1 = 0;
            } else if self.num_stats(c) != 0 {
                let sym = self.mem.sym(self.found_state);
                let mut t = self.stats(c);
                while self.mem.sym(t) != sym {
                    t += 6;
                }
                let f = self.mem.freq(t) as u32;
                if f < MAX_FREQ - 9 {
                    self.mem.set_freq(t, (f + 1) as u8);
                    let sf = self.summ_freq(c);
                    self.set_summ_freq(c, sf + 1);
                }
                s = t;
            } else {
                let temp = (self.num_stats(self.suffix(c)) == 0) as u32;
                s = Self::one_state(c);
                let f = self.mem.freq(s) as u32;
                self.mem.set_freq(s, (f + (temp & (f < 24) as u32)) as u8);
            }
            let successor = self.mem.successor(s);
            if successor != up_branch {
                c = successor;
                if num_ps == 0 {
                    return c;
                }
                break;
            }
            ps[num_ps] = s;
            num_ps += 1;
        }

        let new_sym = self.mem.r8(up_branch);
        up_branch += 1;
        let flags =
            hi_bits_flag4(self.mem.sym(self.found_state) as u32) + hi_bits_flag3(new_sym as u32);

        let new_freq: u8 = if self.num_stats(c) == 0 {
            self.mem.freq(Self::one_state(c))
        } else {
            let mut s = self.stats(c);
            while self.mem.sym(s) != new_sym {
                s += 6;
            }
            let cf = self.mem.freq(s) as u32 - 1;
            let s0 = self.summ_freq(c).wrapping_sub(self.num_stats(c)).wrapping_sub(cf);
            (1 + if 2 * cf <= s0 { (5 * cf > s0) as u32 } else { (cf + 2 * s0 - 3) / s0 }) as u8
        };

        loop {
            let c1;
            if self.hi_unit != self.lo_unit {
                self.hi_unit -= UNIT_SIZE;
                c1 = self.hi_unit;
            } else if self.free_list[0] != 0 {
                c1 = self.remove_node(0);
            } else {
                c1 = self.alloc_units_rare(0);
                if c1 == 0 {
                    return 0;
                }
            }
            self.set_flags(c1, flags);
            self.set_num_stats(c1, 0);
            let os = Self::one_state(c1);
            self.mem.w8(os, new_sym);
            self.mem.w8(os + 1, new_freq);
            self.mem.set_successor(os, up_branch);
            self.set_suffix(c1, c);
            num_ps -= 1;
            self.mem.set_successor(ps[num_ps], c1);
            c = c1;
            if num_ps == 0 {
                break;
            }
        }
        c
    }

    fn reduce_order(&mut self, mut s1: u32, mut c: u32) -> u32 {
        let mut s: u32;
        let c1 = c;
        let up_branch = self.text;

        self.mem.set_successor(self.found_state, up_branch);
        self.order_fall += 1;

        loop {
            if s1 != 0 {
                c = self.suffix(c);
                s = s1;
                s1 = 0;
            } else {
                if self.suffix(c) == 0 {
                    return c;
                }
                c = self.suffix(c);
                if self.num_stats(c) != 0 {
                    s = self.stats(c);
                    let sym = self.mem.sym(self.found_state);
                    if self.mem.sym(s) != sym {
                        loop {
                            s += 6;
                            if self.mem.sym(s) == sym {
                                break;
                            }
                        }
                    }
                    let f = self.mem.freq(s) as u32;
                    if f < MAX_FREQ - 9 {
                        self.mem.set_freq(s, (f + 2) as u8);
                        let sf = self.summ_freq(c);
                        self.set_summ_freq(c, sf + 2);
                    }
                } else {
                    s = Self::one_state(c);
                    let f = self.mem.freq(s) as u32;
                    self.mem.set_freq(s, (f + (f < 32) as u32) as u8);
                }
            }
            if self.mem.successor(s) != 0 {
                break;
            }
            self.mem.set_successor(s, up_branch);
            self.order_fall += 1;
        }

        if self.mem.successor(s) <= up_branch {
            let s2 = self.found_state;
            self.found_state = s;
            let successor = self.create_successors(false, 0, c);
            self.mem.set_successor(s, successor);
            self.found_state = s2;
        }

        let successor = self.mem.successor(s);
        if self.order_fall == 1 && c1 == self.max_context {
            self.mem.set_successor(self.found_state, successor);
            self.text -= 1;
        }
        successor
    }

    /// Ppmd8_UpdateModel
    #[inline(never)]
    pub(crate) fn update_model(&mut self) {
        let mut max_successor;
        let mut min_successor = self.mem.successor(self.found_state);
        let f_freq = self.mem.freq(self.found_state) as u32;
        let f_symbol = self.mem.sym(self.found_state);
        let mut c;
        {
            let mut s = 0u32;
            if f_freq < MAX_FREQ / 4 && self.suffix(self.min_context) != 0 {
                // Update Freqs in Suffix Context
                c = self.suffix(self.min_context);
                if self.num_stats(c) == 0 {
                    s = Self::one_state(c);
                    let f = self.mem.freq(s);
                    if f < 32 {
                        self.mem.set_freq(s, f + 1);
                    }
                } else {
                    let sym = self.mem.sym(self.found_state);
                    s = self.stats(c);
                    if self.mem.sym(s) != sym {
                        loop {
                            s += 6;
                            if self.mem.sym(s) == sym {
                                break;
                            }
                        }
                        if self.mem.freq(s) >= self.mem.freq(s - 6) {
                            self.mem.swap_states(s, s - 6);
                            s -= 6;
                        }
                    }
                    let f = self.mem.freq(s) as u32;
                    if f < MAX_FREQ - 9 {
                        self.mem.set_freq(s, (f + 2) as u8);
                        let sf = self.summ_freq(c);
                        self.set_summ_freq(c, sf + 2);
                    }
                }
            }

            c = self.max_context;
            if self.order_fall == 0 && min_successor != 0 {
                let cs = self.create_successors(true, s, self.min_context);
                if cs == 0 {
                    self.mem.set_successor(self.found_state, 0);
                    self.restore_model(c);
                    return;
                }
                self.mem.set_successor(self.found_state, cs);
                self.min_context = cs;
                self.max_context = cs;
                return;
            }

            {
                let text = self.text;
                self.mem.w8(text, self.mem.sym(self.found_state));
                let text = text + 1;
                self.text = text;
                if text >= self.units_start {
                    self.restore_model(c);
                    return;
                }
                max_successor = text;
            }

            if min_successor == 0 {
                let cs = self.reduce_order(s, self.min_context);
                if cs == 0 {
                    self.restore_model(c);
                    return;
                }
                min_successor = cs;
            } else if min_successor < self.units_start {
                let cs = self.create_successors(false, s, self.min_context);
                if cs == 0 {
                    self.restore_model(c);
                    return;
                }
                min_successor = cs;
            }

            self.order_fall -= 1;
            if self.order_fall == 0 {
                max_successor = min_successor;
                self.text -= (self.max_context != self.min_context) as u32;
            }
        }

        let flag = hi_bits_flag3(f_symbol as u32);
        let ns = self.num_stats(self.min_context);
        let s0 = self.summ_freq(self.min_context).wrapping_sub(ns).wrapping_sub(f_freq);

        while c != self.min_context {
            let ns1 = self.num_stats(c);
            let mut sum: u32;
            if ns1 != 0 {
                if (ns1 & 1) != 0 {
                    // Expand for one UNIT
                    let old_nu = (ns1 + 1) >> 1;
                    let i = self.u2i(old_nu);
                    if i != self.u2i(old_nu + 1) {
                        let ptr = self.alloc_units(i + 1);
                        if ptr == 0 {
                            self.restore_model(c);
                            return;
                        }
                        let old_ptr = self.stats(c);
                        self.mem.copy(ptr, old_ptr, old_nu * UNIT_SIZE);
                        self.insert_node(old_ptr, i);
                        self.set_stats(c, ptr);
                    }
                }
                sum = self.summ_freq(c);
                // max increase of Escape_Freq is 1 here.
                sum += (3 * ns1 + 1 < ns) as u32;
            } else {
                let s = self.alloc_units(0);
                if s == 0 {
                    self.restore_model(c);
                    return;
                }
                let os = Self::one_state(c);
                let mut freq = self.mem.freq(os) as u32;
                self.mem.w8(s, self.mem.sym(os));
                self.mem.w32(s + 2, self.mem.r32(c + 4));
                self.set_stats(c, s);
                if freq < MAX_FREQ / 4 - 1 {
                    freq <<= 1;
                } else {
                    freq = MAX_FREQ - 4;
                }
                self.mem.set_freq(s, freq as u8);
                sum = freq + self.init_esc + (ns > 2) as u32; // Ppmd8 (> 2)
            }

            {
                let s = self.stats(c) + (ns1 + 1) * 6;
                let mut cf = 2 * (sum + 6) * f_freq;
                let sf = s0.wrapping_add(sum);
                self.mem.w8(s, f_symbol);
                self.set_num_stats(c, ns1 + 1);
                self.mem.set_successor(s, max_successor);
                let fl = self.flags(c);
                self.set_flags(c, fl | flag);
                if cf < 6 * sf {
                    cf = 1 + (cf > sf) as u32 + (cf >= 4 * sf) as u32;
                    sum += 4;
                } else {
                    cf = 4 + (cf > 9 * sf) as u32 + (cf > 12 * sf) as u32 + (cf > 15 * sf) as u32;
                    sum += cf;
                }
                self.set_summ_freq(c, sum);
                self.mem.set_freq(s, cf as u8);
            }
            c = self.suffix(c);
        }
        self.max_context = min_successor;
        self.min_context = min_successor;
    }

    #[inline(never)]
    fn rescale(&mut self) {
        let mc = self.min_context;
        let stats = self.stats(mc);
        let mut s = self.found_state;

        // Sort the list by Freq
        if s != stats {
            let tmp = self.mem.read_state(s);
            self.mem.copy(stats + 6, stats, s - stats);
            self.mem.write_state(stats, tmp);
            s = stats;
        }

        let mut sum_freq = self.mem.freq(s) as u32;
        let mut esc_freq = self.summ_freq(mc).wrapping_sub(sum_freq);

        let adder = (self.order_fall != 0) as u32;

        sum_freq = (sum_freq + 4 + adder) >> 1;
        let mut i = self.num_stats(mc);
        self.mem.set_freq(s, sum_freq as u8);

        loop {
            s += 6;
            let mut freq = self.mem.freq(s) as u32;
            esc_freq = esc_freq.wrapping_sub(freq);
            freq = (freq + adder) >> 1;
            sum_freq += freq;
            self.mem.set_freq(s, freq as u8);
            if freq > self.mem.freq(s - 6) as u32 {
                let tmp = self.mem.read_state(s);
                let mut s1 = s;
                loop {
                    let prev = self.mem.read_state(s1 - 6);
                    self.mem.write_state(s1, prev);
                    s1 -= 6;
                    if s1 == stats || freq <= self.mem.freq(s1 - 6) as u32 {
                        break;
                    }
                }
                self.mem.write_state(s1, tmp);
            }
            i -= 1;
            if i == 0 {
                break;
            }
        }

        if self.mem.freq(s) == 0 {
            // Remove all items with Freq == 0
            let mut i = 0u32;
            loop {
                i += 1;
                s -= 6;
                if self.mem.freq(s) != 0 {
                    break;
                }
            }
            esc_freq = esc_freq.wrapping_add(i);
            let num_stats = self.num_stats(mc);
            let num_stats_new = num_stats - i;
            self.set_num_stats(mc, num_stats_new);
            let n0 = (num_stats + 2) >> 1;

            if num_stats_new == 0 {
                let mut freq = (2 * self.mem.freq(stats) as u32 + esc_freq - 1) / esc_freq;
                if freq > MAX_FREQ / 3 {
                    freq = MAX_FREQ / 3;
                }
                let f = self.flags(mc);
                self.set_flags(mc, (f & FLAG_PREV_HIGH) + hi_bits_flag3(self.mem.sym(stats) as u32));
                let s = Self::one_state(mc);
                let st = self.mem.read_state(stats);
                self.mem.write_state(s, st);
                self.mem.set_freq(s, freq as u8);
                self.found_state = s;
                let idx = self.u2i(n0);
                self.insert_node(stats, idx);
                return;
            }

            let n1 = (num_stats_new + 2) >> 1;
            if n0 != n1 {
                let p = self.shrink_units(stats, n0, n1);
                self.set_stats(mc, p);
            }
        }

        self.set_summ_freq(mc, sum_freq.wrapping_add(esc_freq).wrapping_sub(esc_freq >> 1));
        let f = self.flags(mc);
        self.set_flags(mc, f | FLAG_RESCALED);
        self.found_state = self.stats(mc);
    }

    /// Ppmd8_MakeEscFreq: returns (index into `see`, escape frequency).
    #[inline(always)]
    pub(crate) fn make_esc_freq(&mut self, num_masked1: u32) -> (usize, u32) {
        let mc = self.min_context;
        let num_stats = self.num_stats(mc);
        if num_stats != 0xFF {
            let idx = (self.ns2indx[num_stats as usize + 2] as usize - 3) * 32
                + (self.summ_freq(mc) > 11 * (num_stats + 1)) as usize
                + 2 * ((2 * num_stats) < self.num_stats(self.suffix(mc)) + num_masked1) as usize
                + self.flags(mc) as usize;
            let see = &mut self.see[idx];
            let summ = see.summ as u32;
            let r = summ >> see.shift;
            see.summ = (summ - r) as u16;
            (idx, r + (r == 0) as u32)
        } else {
            (DUMMY_SEE8, 1)
        }
    }

    #[inline(always)]
    fn next_context(&mut self) {
        let c = self.mem.successor(self.found_state);
        if self.order_fall == 0 && c >= self.units_start {
            self.max_context = c;
            self.min_context = c;
        } else {
            self.update_model();
        }
    }

    /// Ppmd8_Update1
    #[inline(always)]
    pub(crate) fn update1(&mut self) {
        let mut s = self.found_state;
        let mc = self.min_context;
        let freq = self.mem.freq(s) as u32 + 4;
        let sf = self.summ_freq(mc);
        self.set_summ_freq(mc, sf + 4);
        self.mem.set_freq(s, freq as u8);
        if freq > self.mem.freq(s - 6) as u32 {
            self.mem.swap_states(s, s - 6);
            s -= 6;
            self.found_state = s;
            if freq > MAX_FREQ {
                self.rescale();
            }
        }
        self.next_context();
    }

    /// Ppmd8_Update1_0
    #[inline(always)]
    pub(crate) fn update1_0(&mut self) {
        let s = self.found_state;
        let mc = self.min_context;
        let mut freq = self.mem.freq(s) as u32;
        let summ_freq = self.summ_freq(mc);
        self.prev_success = (2 * freq >= summ_freq) as u32; // Ppmd8 (>=)
        self.run_length += self.prev_success as i32;
        self.set_summ_freq(mc, summ_freq + 4);
        freq += 4;
        self.mem.set_freq(s, freq as u8);
        if freq > MAX_FREQ {
            self.rescale();
        }
        self.next_context();
    }

    /// Ppmd8_Update2
    #[inline(always)]
    pub(crate) fn update2(&mut self) {
        let s = self.found_state;
        let mc = self.min_context;
        let freq = self.mem.freq(s) as u32 + 4;
        self.run_length = self.init_rl;
        let sf = self.summ_freq(mc);
        self.set_summ_freq(mc, sf + 4);
        self.mem.set_freq(s, freq as u8);
        if freq > MAX_FREQ {
            self.rescale();
        }
        self.update_model();
    }

    /// Ppmd8_UpdateBin (inlined in the coders): binary context hit.
    #[inline(always)]
    pub(crate) fn update_bin(&mut self, s: u32) {
        let freq = self.mem.freq(s) as u32;
        let c = self.mem.successor(s);
        self.found_state = s;
        self.prev_success = 1;
        self.run_length += 1;
        self.mem.set_freq(s, (freq + (freq < 196) as u32) as u8); // Ppmd8 (196)
        if self.order_fall == 0 && c >= self.units_start {
            self.max_context = c;
            self.min_context = c;
        } else {
            self.update_model();
        }
    }

    /// Ppmd8_GetBinSumm: (row, column) of the BinSumm cell for the current binary context.
    #[inline(always)]
    pub(crate) fn bin_summ_index(&self) -> (usize, usize) {
        let mc = self.min_context;
        let os = Self::one_state(mc);
        let row = self.ns2indx[self.mem.freq(os) as usize - 1] as usize;
        let col = self.prev_success as usize
            + ((self.run_length >> 26) & 0x20) as usize
            + self.ns2bsindx[self.num_stats(self.suffix(mc)) as usize] as usize
            + self.flags(mc) as usize;
        (row, col)
    }
}
