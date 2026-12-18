//! Port of 7z2606-src/C/Ppmd7.c, C/Ppmd7.h -- Ppmd7 (PPMdH) model and sub-allocator.
//! Based on PPMd var.H (2001): Dmitry Shkarin : Public domain.
//!
//! Records live in [`Arena`] at the same byte offsets as in 7-Zip (non-`PPMD_32BIT` layout):
//!
//! ```text
//! CPpmd_State     (6 bytes): Symbol u8 @0, Freq u8 @1, Successor u32 @2
//! CPpmd7_Context (12 bytes): NumStats u16 @0, SummFreq u16 @2 | OneState @2 (6 bytes),
//!                            Stats u32 @4, Suffix u32 @8
//! free node      (12 bytes): Stamp u16 @0, NU u16 @2, Next u32 @4 (NextRef u32 @0 in lists)
//! ```

use crate::common::*;

pub const PPMD7_MIN_ORDER: u32 = 2;
pub const PPMD7_MAX_ORDER: u32 = 64;
pub const PPMD7_MIN_MEM_SIZE: u32 = 1 << 11;
pub const PPMD7_MAX_MEM_SIZE: u32 = 0xFFFF_FFFF - 12 * 3;

/// Decoder result: end of payload marker.
pub const PPMD7_SYM_END: i32 = -1;
/// Decoder result: data error.
pub const PPMD7_SYM_ERROR: i32 = -2;

/// Index of `DummySee` in [`Ppmd7::see`] (after the 25 x 16 table).
pub(crate) const DUMMY_SEE7: usize = 25 * 16;

const EMPTY_NODE: u16 = 0;

/// PPMD7_HiBitsFlag_3
#[inline(always)]
pub(crate) fn hi_bits_flag3(sym: u32) -> u32 {
    ((sym + 0xC0) >> (8 - 3)) & (1 << 3)
}
/// PPMD7_HiBitsFlag_4
#[inline(always)]
pub(crate) fn hi_bits_flag4(sym: u32) -> u32 {
    ((sym + 0xC0) >> (8 - 4)) & (1 << 4)
}

/// The PPMdH model (CPpmd7). Range coder state is kept outside (see [`crate::RangeDec7`],
/// [`crate::RangeEnc7z`]) so the same model serves the 7z and the RAR/original (7a) flavours.
pub struct Ppmd7 {
    pub(crate) min_context: u32,
    pub(crate) max_context: u32,
    pub(crate) found_state: u32,
    pub(crate) order_fall: u32,
    pub(crate) init_esc: u32,
    pub(crate) prev_success: u32,
    pub(crate) max_order: u32,
    pub(crate) hi_bits_flag: u32,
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
    pub(crate) ns2bsindx: [u8; 256],
    pub(crate) ns2indx: [u8; 256],
    pub(crate) exp_escape: [u8; 16],
    /// See[25][16] followed by DummySee at [`DUMMY_SEE7`].
    pub(crate) see: [See; 25 * 16 + 1],
    pub(crate) bin_summ: [[u16; 64]; 128],

    pub(crate) mem: Arena,
}

impl Default for Ppmd7 {
    fn default() -> Self {
        Self::new()
    }
}

impl Ppmd7 {
    /// Ppmd7_Construct (no memory allocated yet).
    pub fn new() -> Self {
        let (indx2units, units2indx) = build_unit_tables();
        let mut ns2indx = [0u8; 256];
        let mut i = 0usize;
        while i < 3 {
            ns2indx[i] = i as u8;
            i += 1;
        }
        let (mut m, mut k) = (i as u32, 1u32);
        while i < 256 {
            ns2indx[i] = m as u8;
            k -= 1;
            if k == 0 {
                m += 1;
                k = m - 2;
            }
            i += 1;
        }
        Ppmd7 {
            min_context: 0,
            max_context: 0,
            found_state: 0,
            order_fall: 0,
            init_esc: 0,
            prev_success: 0,
            max_order: 0,
            hi_bits_flag: 0,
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
            ns2bsindx: build_ns2bsindx(),
            ns2indx,
            exp_escape: K_EXP_ESCAPE,
            see: [See::default(); 25 * 16 + 1],
            bin_summ: [[0; 64]; 128],
            mem: Arena::empty(),
        }
    }

    /// Ppmd7_Alloc: (re)allocates the memory block if its size changed. Returns `false` when out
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

    /// Ppmd7_Free
    pub fn free(&mut self) {
        self.mem = Arena::empty();
        self.size = 0;
    }

    /// Ppmd7_WasAllocated
    pub fn was_allocated(&self) -> bool {
        self.mem.len() != 0
    }

    /// Size of the allocated model memory (CPpmd7::Size).
    pub fn mem_size(&self) -> u32 {
        self.size
    }

    /// Ppmd7_Init: resets the model to its start state with the given maximum order.
    pub fn init(&mut self, max_order: u32) {
        self.max_order = max_order;
        self.restart_model();
    }

    // ----- helpers (macros of Ppmd7.c) -----
    #[inline(always)]
    pub(crate) fn u2b(nu: u32) -> u32 {
        nu * UNIT_SIZE
    }
    #[inline(always)]
    pub(crate) fn u2i(&self, nu: u32) -> u32 {
        self.units2indx[nu as usize - 1] as u32
    }
    #[inline(always)]
    pub(crate) fn i2u(&self, indx: u32) -> u32 {
        self.indx2units[indx as usize] as u32
    }

    // CPpmd7_Context fields
    #[inline(always)]
    pub(crate) fn num_stats(&self, c: u32) -> u32 {
        self.mem.r16(c) as u32
    }
    #[inline(always)]
    pub(crate) fn set_num_stats(&mut self, c: u32, v: u32) {
        self.mem.w16(c, v as u16)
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
    /// Ppmd7Context_OneState
    #[inline(always)]
    pub(crate) fn one_state(c: u32) -> u32 {
        c + 2
    }

    // ---------- Internal Memory Allocator ----------

    #[inline(always)]
    fn insert_node(&mut self, node: u32, indx: u32) {
        self.mem.w32(node, self.free_list[indx as usize]);
        self.free_list[indx as usize] = node;
    }

    #[inline(always)]
    fn remove_node(&mut self, indx: u32) -> u32 {
        let node = self.free_list[indx as usize];
        self.free_list[indx as usize] = self.mem.r32(node);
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
        // Free nodes: Stamp u16 @0 (0 = free), NU u16 @2, Next u32 @4.
        let mut n: u32 = 0;
        self.glue_count = 255;

        // we set guard NODE at LoUnit
        if self.lo_unit != self.hi_unit {
            self.mem.w16(self.lo_unit, 1);
        }

        // Create list of free blocks.
        for i in 0..PPMD_NUM_INDEXES {
            let nu = self.indx2units[i] as u16;
            let mut next = self.free_list[i];
            self.free_list[i] = 0;
            while next != 0 {
                let un = next;
                let tmp = next;
                next = self.mem.r32(un);
                self.mem.w16(un, EMPTY_NODE);
                self.mem.w16(un + 2, nu);
                self.mem.w32(un + 4, n);
                n = tmp;
            }
        }

        let mut head = n;
        // Glue free blocks. `prev` = 0 means the local `head`, else the node whose Next we link.
        {
            let mut prev: u32 = 0;
            while n != 0 {
                let node = n;
                let mut nu = self.mem.r16(node + 2) as u32;
                n = self.mem.r32(node + 4);
                if nu == 0 {
                    if prev == 0 {
                        head = n;
                    } else {
                        self.mem.w32(prev + 4, n);
                    }
                    continue;
                }
                prev = node;
                loop {
                    let node2 = node + nu * UNIT_SIZE;
                    nu += self.mem.r16(node2 + 2) as u32;
                    if self.mem.r16(node2) != EMPTY_NODE || nu >= 0x10000 {
                        break;
                    }
                    self.mem.w16(node + 2, nu as u16);
                    self.mem.w16(node2 + 2, 0);
                }
            }
        }

        // Fill lists of free blocks
        n = head;
        while n != 0 {
            let mut node = n;
            let mut nu = self.mem.r16(node + 2) as u32;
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

    #[inline(never)]
    fn restart_model(&mut self) {
        self.free_list = [0; PPMD_NUM_INDEXES];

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

            self.set_num_stats(mc, 256);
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

        for i in 0..128usize {
            for k in 0..8usize {
                let val = (PPMD_BIN_SCALE - K_INIT_BIN_ESC[k] as u32 / (i as u32 + 2)) as u16;
                let mut m = 0;
                while m < 64 {
                    self.bin_summ[i][k + m] = val;
                    m += 8;
                }
            }
        }

        for i in 0..25usize {
            let summ = ((5 * i as u32 + 10) << (PPMD_PERIOD_BITS - 4)) as u16;
            for k in 0..16usize {
                self.see[i * 16 + k] = See { summ, shift: (PPMD_PERIOD_BITS - 4) as u8, count: 4 };
            }
        }

        self.see[DUMMY_SEE7] = See { summ: 0, shift: PPMD_PERIOD_BITS as u8, count: 64 };
    }

    /// Ppmd7_CreateSuccessors. Returns 0 (NULL) when out of memory.
    #[inline(never)]
    fn create_successors(&mut self) -> u32 {
        let mut c = self.min_context;
        let mut up_branch = self.mem.successor(self.found_state);
        let mut num_ps = 0usize;
        let mut ps = [0u32; PPMD7_MAX_ORDER as usize];

        if self.order_fall != 0 {
            ps[num_ps] = self.found_state;
            num_ps += 1;
        }

        while self.suffix(c) != 0 {
            c = self.suffix(c);
            let mut s;
            if self.num_stats(c) != 1 {
                let sym = self.mem.sym(self.found_state);
                s = self.stats(c);
                while self.mem.sym(s) != sym {
                    s += 6;
                }
            } else {
                s = Self::one_state(c);
            }
            let successor = self.mem.successor(s);
            if successor != up_branch {
                // (c) is real record Context here,
                c = successor;
                if num_ps == 0 {
                    // (c) is real record MAX Order Context here,
                    return c;
                }
                break;
            }
            ps[num_ps] = s;
            num_ps += 1;
        }

        let new_sym = self.mem.r8(up_branch);
        up_branch += 1;

        let new_freq: u8 = if self.num_stats(c) == 1 {
            self.mem.freq(Self::one_state(c))
        } else {
            let mut s = self.stats(c);
            while self.mem.sym(s) != new_sym {
                s += 6;
            }
            let cf = self.mem.freq(s) as u32 - 1;
            let s0 = self.summ_freq(c).wrapping_sub(self.num_stats(c)).wrapping_sub(cf);
            (1 + if 2 * cf <= s0 {
                (5 * cf > s0) as u32
            } else {
                (2 * cf + s0 - 1) / (2 * s0) + 1
            }) as u8
        };

        // Create new single-symbol contexts from low order to high order in loop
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
            self.set_num_stats(c1, 1);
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

    /// Ppmd7_UpdateModel
    #[inline(never)]
    pub(crate) fn update_model(&mut self) {
        let fs = self.found_state;
        if (self.mem.freq(fs) as u32) < MAX_FREQ / 4 && self.suffix(self.min_context) != 0 {
            // Update Freqs in Suffix Context
            let c = self.suffix(self.min_context);
            if self.num_stats(c) == 1 {
                let s = Self::one_state(c);
                let f = self.mem.freq(s);
                if f < 32 {
                    self.mem.set_freq(s, f + 1);
                }
            } else {
                let mut s = self.stats(c);
                let sym = self.mem.sym(fs);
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

        if self.order_fall == 0 {
            // MAX ORDER context: (FoundState->Successor) is RAW-Successor.
            let cs = self.create_successors();
            self.min_context = cs;
            self.max_context = cs;
            if cs == 0 {
                self.restart_model();
                return;
            }
            self.mem.set_successor(self.found_state, cs);
            return;
        }

        // NON-MAX ORDER context
        let mut max_successor;
        {
            let text = self.text;
            self.mem.w8(text, self.mem.sym(self.found_state));
            let text = text + 1;
            self.text = text;
            if text >= self.units_start {
                self.restart_model();
                return;
            }
            max_successor = text;
        }

        let mut min_successor = self.mem.successor(self.found_state);

        if min_successor != 0 {
            // there is Successor for FoundState in MinContext.
            if min_successor <= max_successor {
                // minSuccessor is RAW-Successor. So we will create real contexts records:
                let cs = self.create_successors();
                if cs == 0 {
                    self.restart_model();
                    return;
                }
                min_successor = cs;
            }
            // minSuccessor now is real Context pointer that points to existing (Order+1) context
            self.order_fall -= 1;
            if self.order_fall == 0 {
                max_successor = min_successor;
                self.text -= (self.max_context != self.min_context) as u32;
            }
        } else {
            // FoundState has NULL-Successor here (root 0-order context).
            self.mem.set_successor(self.found_state, max_successor);
            min_successor = self.min_context;
        }

        let mc = self.min_context;
        let mut c = self.max_context;

        self.max_context = min_successor;
        self.min_context = min_successor;

        if c == mc {
            return;
        }

        // s0 : is pure Escape Freq
        let ns = self.num_stats(mc);
        let s0 = self.summ_freq(mc).wrapping_sub(ns).wrapping_sub(self.mem.freq(self.found_state) as u32 - 1);

        loop {
            let ns1 = self.num_stats(c);
            let mut sum: u32;
            if ns1 != 1 {
                if (ns1 & 1) == 0 {
                    // Expand for one UNIT
                    let old_nu = ns1 >> 1;
                    let i = self.u2i(old_nu);
                    if i != self.u2i(old_nu + 1) {
                        let ptr = self.alloc_units(i + 1);
                        if ptr == 0 {
                            self.restart_model();
                            return;
                        }
                        let old_ptr = self.stats(c);
                        self.mem.copy(ptr, old_ptr, old_nu * UNIT_SIZE);
                        self.insert_node(old_ptr, i);
                        self.set_stats(c, ptr);
                    }
                }
                sum = self.summ_freq(c);
                // max increase of Escape_Freq is 3 here.
                sum += ((2 * ns1 < ns) as u32) + 2 * (((4 * ns1 <= ns) as u32) & ((sum <= 8 * ns1) as u32));
            } else {
                // instead of One-symbol context we create 2-symbol context
                let s = self.alloc_units(0);
                if s == 0 {
                    self.restart_model();
                    return;
                }
                let os = Self::one_state(c);
                let mut freq = self.mem.freq(os) as u32;
                // s = *ONE_STATE(c): Symbol, then Successor from Union4 (bytes 4..8 of c)
                self.mem.w8(s, self.mem.sym(os));
                self.mem.w32(s + 2, self.mem.r32(c + 4));
                self.set_stats(c, s);
                if freq < MAX_FREQ / 4 - 1 {
                    freq <<= 1;
                } else {
                    freq = MAX_FREQ - 4;
                }
                self.mem.set_freq(s, freq as u8);
                sum = freq + self.init_esc + (ns > 3) as u32;
            }

            {
                let s = self.stats(c) + ns1 * 6;
                let mut cf = 2 * (sum + 6) * self.mem.freq(self.found_state) as u32;
                let sf = s0.wrapping_add(sum);
                self.mem.w8(s, self.mem.sym(self.found_state));
                self.set_num_stats(c, ns1 + 1);
                self.mem.set_successor(s, max_successor);

                if cf < 6 * sf {
                    cf = 1 + (cf > sf) as u32 + (cf >= 4 * sf) as u32;
                    sum += 3;
                } else {
                    cf = 4 + (cf >= 9 * sf) as u32 + (cf >= 12 * sf) as u32 + (cf >= 15 * sf) as u32;
                    sum += cf;
                }

                self.set_summ_freq(c, sum);
                self.mem.set_freq(s, cf as u8);
            }
            c = self.suffix(c);
            if c == mc {
                break;
            }
        }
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
        let mut i = self.num_stats(mc) - 1;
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
            let n0 = (num_stats + 1) >> 1;

            if num_stats_new == 1 {
                // Create Single-Symbol context
                let mut freq = self.mem.freq(stats) as u32;
                loop {
                    esc_freq >>= 1;
                    freq = (freq + 1) >> 1;
                    if esc_freq <= 1 {
                        break;
                    }
                }
                let s = Self::one_state(mc);
                let st = self.mem.read_state(stats);
                self.mem.write_state(s, st);
                self.mem.set_freq(s, freq as u8);
                self.found_state = s;
                let idx = self.u2i(n0);
                self.insert_node(stats, idx);
                return;
            }

            let n1 = (num_stats_new + 1) >> 1;
            if n0 != n1 {
                let i0 = self.u2i(n0);
                let i1 = self.u2i(n1);
                if i0 != i1 {
                    if self.free_list[i1 as usize] != 0 {
                        let ptr = self.remove_node(i1);
                        self.set_stats(mc, ptr);
                        self.mem.copy(ptr, stats, n1 * UNIT_SIZE);
                        self.insert_node(stats, i0);
                    } else {
                        self.split_block(stats, i0, i1);
                    }
                }
            }
        }
        self.set_summ_freq(mc, sum_freq.wrapping_add(esc_freq).wrapping_sub(esc_freq >> 1));
        self.found_state = self.stats(mc);
    }

    /// Ppmd7_MakeEscFreq: returns (index into `see`, escape frequency).
    #[inline(always)]
    pub(crate) fn make_esc_freq(&mut self, num_masked: u32) -> (usize, u32) {
        let mc = self.min_context;
        let num_stats = self.num_stats(mc);
        if num_stats != 256 {
            let non_masked = num_stats - num_masked;
            let idx = self.ns2indx[non_masked as usize - 1] as usize * 16
                + (non_masked < self.num_stats(self.suffix(mc)).wrapping_sub(num_stats)) as usize
                + 2 * (self.summ_freq(mc) < 11 * num_stats) as usize
                + 4 * (num_masked > non_masked) as usize
                + self.hi_bits_flag as usize;
            let see = &mut self.see[idx];
            let summ = see.summ as u32;
            let r = summ >> see.shift;
            see.summ = (summ - r) as u16;
            (idx, r + (r == 0) as u32)
        } else {
            (DUMMY_SEE7, 1)
        }
    }

    #[inline(always)]
    pub(crate) fn next_context(&mut self) {
        let c = self.mem.successor(self.found_state);
        if self.order_fall == 0 && c > self.text {
            self.max_context = c;
            self.min_context = c;
        } else {
            self.update_model();
        }
    }

    /// Ppmd7_Update1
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

    /// Ppmd7_Update1_0
    #[inline(always)]
    pub(crate) fn update1_0(&mut self) {
        let s = self.found_state;
        let mc = self.min_context;
        let mut freq = self.mem.freq(s) as u32;
        let summ_freq = self.summ_freq(mc);
        self.prev_success = (2 * freq > summ_freq) as u32;
        self.run_length += self.prev_success as i32;
        self.set_summ_freq(mc, summ_freq + 4);
        freq += 4;
        self.mem.set_freq(s, freq as u8);
        if freq > MAX_FREQ {
            self.rescale();
        }
        self.next_context();
    }

    /// Ppmd7_Update2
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

    /// Ppmd7_UpdateBin (inlined in the coders): binary context hit.
    #[inline(always)]
    pub(crate) fn update_bin(&mut self, s: u32) {
        let freq = self.mem.freq(s) as u32;
        let c = self.mem.successor(s);
        self.found_state = s;
        self.prev_success = 1;
        self.run_length += 1;
        self.mem.set_freq(s, (freq + (freq < 128) as u32) as u8);
        if self.order_fall == 0 && c > self.text {
            self.max_context = c;
            self.min_context = c;
        } else {
            self.update_model();
        }
    }

    /// Ppmd7_GetBinSumm: returns (row, column) of the BinSumm cell for the current binary
    /// context; also sets HiBitsFlag.
    #[inline(always)]
    pub(crate) fn bin_summ_index(&mut self) -> (usize, usize) {
        let mc = self.min_context;
        let os = Self::one_state(mc);
        self.hi_bits_flag = hi_bits_flag3(self.mem.sym(self.found_state) as u32);
        let row = self.mem.freq(os) as usize - 1;
        let col = self.prev_success as usize
            + ((self.run_length >> 26) & 0x20) as usize
            + self.ns2bsindx[self.num_stats(self.suffix(mc)) as usize - 1] as usize
            + hi_bits_flag4(self.mem.sym(os) as u32) as usize
            + self.hi_bits_flag as usize;
        (row, col)
    }
}
