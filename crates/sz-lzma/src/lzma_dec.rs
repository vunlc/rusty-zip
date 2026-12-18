//! Port of 7z2606-src/C/LzmaDec.c (with the structure of the hot loop following
//! 7z2606-src/Asm/arm64/LzmaDecOpt.S: branchless literal / tree bit decoding).
//!
//! `LzmaDec` is the "dictionary interface" decoder (`LzmaDec_DecodeToDic`): it decodes into its
//! own dictionary buffer (`dic`), which the caller drains. The probability array layout and all
//! state transitions are identical to the C code.

use sz_core::{Result, SzError};

/// Size of the LZMA properties header (LZMA_PROPS_SIZE).
pub const LZMA_PROPS_SIZE: usize = 5;
/// Number of input bytes required for the worst-case symbol (LZMA_REQUIRED_INPUT_MAX).
pub const LZMA_REQUIRED_INPUT_MAX: usize = 20;
/// Minimal dictionary size (LZMA_DIC_MIN).
pub const LZMA_DIC_MIN: u32 = 1 << 12;

const K_TOP_VALUE: u32 = 1 << 24;
const K_NUM_BIT_MODEL_TOTAL_BITS: u32 = 11;
const K_BIT_MODEL_TOTAL: u32 = 1 << K_NUM_BIT_MODEL_TOTAL_BITS;
const K_NUM_MOVE_BITS: u32 = 5;
/// kBitModelOffset from LzmaDecOpt.S: (prob - offset) >> 5 (arithmetic) gives the bit-0 update.
const K_BIT_MODEL_OFFSET: u32 = K_BIT_MODEL_TOTAL - (1 << K_NUM_MOVE_BITS) + 1;
const RC_INIT_SIZE: usize = 5;

const K_NUM_POS_BITS_MAX: usize = 4;
const K_NUM_POS_STATES_MAX: usize = 1 << K_NUM_POS_BITS_MAX;
const K_LEN_NUM_LOW_BITS: usize = 3;
const K_LEN_NUM_LOW_SYMBOLS: usize = 1 << K_LEN_NUM_LOW_BITS;
const K_LEN_NUM_HIGH_BITS: usize = 8;
const K_LEN_NUM_HIGH_SYMBOLS: usize = 1 << K_LEN_NUM_HIGH_BITS;
const LEN_LOW: usize = 0;
const LEN_HIGH: usize = LEN_LOW + 2 * (K_NUM_POS_STATES_MAX << K_LEN_NUM_LOW_BITS);
const K_NUM_LEN_PROBS: usize = LEN_HIGH + K_LEN_NUM_HIGH_SYMBOLS;
const LEN_CHOICE: usize = LEN_LOW;
const LEN_CHOICE2: usize = LEN_LOW + (1 << K_LEN_NUM_LOW_BITS);

const K_NUM_STATES: u32 = 12;
const K_NUM_STATES2: usize = 16;
const K_NUM_LIT_STATES: u32 = 7;
const K_START_POS_MODEL_INDEX: u32 = 4;
const K_END_POS_MODEL_INDEX: u32 = 14;
const K_NUM_FULL_DISTANCES: usize = 1 << (K_END_POS_MODEL_INDEX >> 1);
const K_NUM_POS_SLOT_BITS: u32 = 6;
const K_NUM_LEN_TO_POS_STATES: u32 = 4;
const K_NUM_ALIGN_BITS: u32 = 4;
const K_ALIGN_TABLE_SIZE: usize = 1 << K_NUM_ALIGN_BITS;
const K_MATCH_MIN_LEN: u32 = 2;
const K_MATCH_SPEC_LEN_START: u32 = K_MATCH_MIN_LEN + (K_LEN_NUM_LOW_SYMBOLS * 2 + K_LEN_NUM_HIGH_SYMBOLS) as u32;
const K_MATCH_SPEC_LEN_ERROR_DATA: u32 = 1 << 9;
const K_MATCH_SPEC_LEN_ERROR_FAIL: u32 = K_MATCH_SPEC_LEN_ERROR_DATA - 1;

// Probability array layout (absolute indices; C uses probs_1664 = probs + 1664).
const SPEC_POS: usize = 0;
const IS_REP0_LONG: usize = SPEC_POS + K_NUM_FULL_DISTANCES;
const REP_LEN_CODER: usize = IS_REP0_LONG + (K_NUM_STATES2 << K_NUM_POS_BITS_MAX);
const LEN_CODER: usize = REP_LEN_CODER + K_NUM_LEN_PROBS;
const IS_MATCH: usize = LEN_CODER + K_NUM_LEN_PROBS;
const ALIGN: usize = IS_MATCH + (K_NUM_STATES2 << K_NUM_POS_BITS_MAX);
const IS_REP: usize = ALIGN + K_ALIGN_TABLE_SIZE;
const IS_REP_G0: usize = IS_REP + K_NUM_STATES as usize;
const IS_REP_G1: usize = IS_REP_G0 + K_NUM_STATES as usize;
const IS_REP_G2: usize = IS_REP_G1 + K_NUM_STATES as usize;
const POS_SLOT: usize = IS_REP_G2 + K_NUM_STATES as usize;
const LITERAL: usize = POS_SLOT + ((K_NUM_LEN_TO_POS_STATES as usize) << K_NUM_POS_SLOT_BITS);
const NUM_BASE_PROBS: usize = LITERAL;
const _: () = assert!(ALIGN == 1664 && NUM_BASE_PROBS == 1984);
const LZMA_LIT_SIZE: usize = 0x300;
const PROBS_PAD: usize = 0x400;

const K_BAD_REP_CODE: u32 = 0xC000_0000 - 0x400;

/// LZMA properties (CLzmaProps).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LzmaProps {
    pub lc: u8,
    pub lp: u8,
    pub pb: u8,
    pub dic_size: u32,
}

impl LzmaProps {
    /// LzmaProps_Decode. Errors with `Unsupported` for bad properties (SZ_ERROR_UNSUPPORTED).
    pub fn decode(data: &[u8]) -> Result<LzmaProps> {
        if data.len() < LZMA_PROPS_SIZE {
            return Err(SzError::Unsupported("LZMA properties".into()));
        }
        let mut dic_size = u32::from_le_bytes([data[1], data[2], data[3], data[4]]);
        if dic_size < LZMA_DIC_MIN {
            dic_size = LZMA_DIC_MIN;
        }
        let mut d = data[0];
        if d >= 9 * 5 * 5 {
            return Err(SzError::Unsupported("LZMA properties".into()));
        }
        let lc = d % 9;
        d /= 9;
        Ok(LzmaProps { lc, lp: d % 5, pb: d / 5, dic_size })
    }

    /// LzmaProps_GetNumProbs.
    pub fn num_probs(&self) -> usize {
        NUM_BASE_PROBS + (LZMA_LIT_SIZE << (self.lc + self.lp))
    }
}

/// ELzmaFinishMode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinishMode {
    /// LZMA_FINISH_ANY: finish at any point.
    Any,
    /// LZMA_FINISH_END: block must be finished at the end.
    End,
}

/// ELzmaStatus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LzmaStatus {
    NotSpecified,
    FinishedWithMark,
    NotFinished,
    NeedsMoreInput,
    MaybeFinishedWithoutMark,
}

/// SRes values the dictionary-interface functions can return.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SRes {
    Ok,
    /// SZ_ERROR_DATA
    Data,
    /// SZ_ERROR_FAIL (internal failure)
    Fail,
}

/// Result of [`LzmaDec::decode_to_dic`]: bytes of `src` consumed, status and result code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeResult {
    pub consumed: usize,
    pub status: LzmaStatus,
    pub res: SRes,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dummy {
    InputEof,
    Lit,
    Match,
    Rep,
}

/// CLzmaDec.
pub struct LzmaDec {
    pub prop: LzmaProps,
    probs: Vec<u16>,
    /// Dictionary buffer (`dic`, `dicBufSize == dic.len()`).
    pub dic: Vec<u8>,
    pub dic_pos: usize,
    range: u32,
    code: u32,
    pub processed_pos: u32,
    pub check_dic_size: u32,
    reps: [u32; 4],
    state: u32,
    remain_len: u32,
    temp_buf_size: usize,
    temp_buf: [u8; LZMA_REQUIRED_INPUT_MAX],
}

impl Default for LzmaDec {
    fn default() -> Self {
        Self::new()
    }
}

impl LzmaDec {
    /// LzmaDec_CONSTRUCT.
    pub fn new() -> LzmaDec {
        LzmaDec {
            prop: LzmaProps::default(),
            probs: Vec::new(),
            dic: Vec::new(),
            dic_pos: 0,
            range: 0,
            code: 0,
            processed_pos: 0,
            check_dic_size: 0,
            reps: [1; 4],
            state: 0,
            remain_len: K_MATCH_SPEC_LEN_START + 2,
            temp_buf_size: 0,
            temp_buf: [0; LZMA_REQUIRED_INPUT_MAX],
        }
    }

    /// Size of the dictionary buffer (`dicBufSize`).
    #[inline]
    pub fn dic_buf_size(&self) -> usize {
        self.dic.len()
    }

    fn allocate_probs2(&mut self, p: &LzmaProps) {
        // PROBS_PAD extra entries: the hot loop preloads candidate probabilities of the next
        // tree level, which for the last literal context may lie past the model.
        let n = p.num_probs() + PROBS_PAD;
        if self.probs.len() != n {
            self.probs = vec![0u16; n];
        }
    }

    /// LzmaDec_AllocateProbs: sets properties and allocates probabilities only (the caller
    /// provides the dictionary with [`LzmaDec::set_dic`]).
    pub fn allocate_probs(&mut self, props: &[u8]) -> Result<()> {
        let p = LzmaProps::decode(props)?;
        self.allocate_probs2(&p);
        self.prop = p;
        Ok(())
    }

    /// Like `allocate_probs`, from already-decoded properties.
    pub fn allocate_probs_from(&mut self, p: LzmaProps) {
        self.allocate_probs2(&p);
        self.prop = p;
    }

    /// LzmaDec_Allocate: sets properties, allocates probabilities and the dictionary buffer.
    pub fn allocate(&mut self, props: &[u8]) -> Result<()> {
        let p = LzmaProps::decode(props)?;
        self.allocate_from(p)
    }

    /// LzmaDec_Allocate from already-decoded properties.
    pub fn allocate_from(&mut self, p: LzmaProps) -> Result<()> {
        self.allocate_probs2(&p);
        let dict_size = p.dic_size as usize;
        let mask: usize = if dict_size >= 1 << 30 {
            (1 << 22) - 1
        } else if dict_size >= 1 << 22 {
            (1 << 20) - 1
        } else {
            (1 << 12) - 1
        };
        let mut dic_buf_size = (dict_size + mask) & !mask;
        if dic_buf_size < dict_size {
            dic_buf_size = dict_size;
        }
        if self.dic.len() != dic_buf_size {
            self.dic = Vec::new();
            let mut v = Vec::new();
            v.try_reserve_exact(dic_buf_size).map_err(|_| SzError::OutOfMemory)?;
            v.resize(dic_buf_size, 0);
            self.dic = v;
        }
        self.prop = p;
        Ok(())
    }

    /// Replaces the dictionary buffer (for callers that use `allocate_probs`).
    pub fn set_dic(&mut self, dic: Vec<u8>) {
        self.dic = dic;
    }

    /// Takes the dictionary buffer out of the decoder.
    pub fn take_dic(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.dic)
    }

    /// LzmaDec_InitDicAndState.
    pub fn init_dic_and_state(&mut self, init_dic: bool, init_state: bool) {
        self.remain_len = K_MATCH_SPEC_LEN_START + 1;
        self.temp_buf_size = 0;
        if init_dic {
            self.processed_pos = 0;
            self.check_dic_size = 0;
            self.remain_len = K_MATCH_SPEC_LEN_START + 2;
        }
        if init_state {
            self.remain_len = K_MATCH_SPEC_LEN_START + 2;
        }
    }

    /// LzmaDec_Init.
    pub fn init(&mut self) {
        self.dic_pos = 0;
        self.init_dic_and_state(true, true);
    }

    /// LzmaDec_UpdateWithUncompressed (used by LZMA2 for stored chunks).
    pub fn update_with_uncompressed(&mut self, src: &[u8]) {
        let size = src.len();
        self.dic[self.dic_pos..self.dic_pos + size].copy_from_slice(src);
        self.dic_pos += size;
        if self.check_dic_size == 0 && self.prop.dic_size.wrapping_sub(self.processed_pos) as usize <= size {
            self.check_dic_size = self.prop.dic_size;
        }
        self.processed_pos = self.processed_pos.wrapping_add(size as u32);
    }

    /// LZMA_DECODE_REAL (LzmaDec_DecodeReal_3).
    ///
    /// # Safety
    /// `buf..buf_limit + LZMA_REQUIRED_INPUT_MAX` must be readable (bufLimit contract of the C
    /// code), `self.dic_pos < limit <= self.dic.len()`, and the range coder must be initialized
    /// (`remain_len == 0`) with probabilities allocated for `self.prop`.
    #[inline(never)]
    unsafe fn decode_real(&mut self, limit: usize, mut buf: *const u8, buf_limit: *const u8) -> (*const u8, bool) {
        // SAFETY: see the function contract; every raw access below is debug_assert!-checked.
        unsafe {
            debug_assert!(limit <= self.dic.len());
            debug_assert!(self.probs.len() >= self.prop.num_probs());
            let probs: *mut u16 = self.probs.as_mut_ptr();
            let mut state = self.state;
            let [mut rep0, mut rep1, mut rep2, mut rep3] = self.reps;
            let pb_mask: u32 = (1u32 << self.prop.pb) - 1;
            let lc = self.prop.lc as u32;
            let lp_mask: u32 = (0x100u32 << self.prop.lp) - (0x100u32 >> lc);

            let dic: *mut u8 = self.dic.as_mut_ptr();
            let dic_buf_size = self.dic.len();
            let mut dic_pos = self.dic_pos;

            let mut processed_pos = self.processed_pos;
            let check_dic_size = self.check_dic_size;
            let mut len: u32 = 0;
            // last byte written to the dictionary (literal context); kept in a register
            let mut prev_byte: u32 = if processed_pos != 0 || check_dic_size != 0 {
                let prev_pos = if dic_pos == 0 { dic_buf_size } else { dic_pos } - 1;
                debug_assert!(prev_pos < dic_buf_size);
                *dic.add(prev_pos) as u32
            } else {
                0
            };

            let mut range = self.range;
            let mut code = self.code;

            // SAFETY (all macros below): `buf` stays within the bufLimit contract documented above,
            // probability indices are bounded by the LZMA model layout (< num_probs), and dictionary
            // indices are < dic_buf_size (checked by debug_assert!s at each access site).
            macro_rules! normalize {
                () => {
                    if range < K_TOP_VALUE {
                        range <<= 8;
                        code = (code << 8) | (*buf) as u32;
                        buf = buf.add(1);
                    }
                };
            }
            macro_rules! prob_at {
                ($i:expr) => {{
                    let i: usize = $i;
                    debug_assert!(i < self.probs.len());
                    probs.add(i)
                }};
            }
            // IF_BIT_0 / UPDATE_0 / UPDATE_1, branchy (for state-machine decisions).
            macro_rules! if_bit0 {
                ($p:expr, $zero:block, $one:block) => {{
                    let p: *mut u16 = $p;
                    let ttt = *p as u32;
                    normalize!();
                    let bound = (range >> K_NUM_BIT_MODEL_TOTAL_BITS) * ttt;
                    if code < bound {
                        range = bound;
                        *p = (ttt + ((K_BIT_MODEL_TOTAL - ttt) >> K_NUM_MOVE_BITS)) as u16;
                        $zero
                    } else {
                        range -= bound;
                        code -= bound;
                        *p = (ttt - (ttt >> K_NUM_MOVE_BITS)) as u16;
                        $one
                    }
                }};
            }
            // Branchless bit decode (LzmaDecOpt.S CMOV style). Returns the bit (0/1).
            macro_rules! bit_cmov {
                ($p:expr) => {{
                    let p: *mut u16 = $p;
                    let ttt = *p as u32;
                    normalize!();
                    let bound = (range >> K_NUM_BIT_MODEL_TOTAL_BITS) * ttt;
                    let bit = (code >= bound) as u32;
                    let t = if bit != 0 { ttt } else { ttt.wrapping_sub(K_BIT_MODEL_OFFSET) };
                    range = if bit != 0 { range - bound } else { bound };
                    code = if bit != 0 { code - bound } else { code };
                    *p = (ttt as i32 - ((t as i32) >> K_NUM_MOVE_BITS)) as u16;
                    bit
                }};
            }

            // Tree decode of `$n` bits starting at symbol `$i` (== 1), preloading both children
            // probabilities before the bit is known (LzmaDecOpt.S BIT_1_R), which breaks the
            // load -> compare -> load dependency chain. Child loads of the last level read
            // in-bounds entries of the probs array that are not used.
            macro_rules! tree_decode_pl {
                ($base:expr, $i:ident, $n:expr) => {{
                    let base: usize = $base;
                    debug_assert!(base + (2usize << $n) <= self.probs.len());
                    let mut ttt = *prob_at!(base + $i as usize) as u32;
                    for _ in 0..$n {
                        normalize!();
                        let bound = (range >> K_NUM_BIT_MODEL_TOTAL_BITS) * ttt;
                        // Both children are loaded before the bit is known and selected with a
                        // conditional move (volatile keeps LLVM from turning the two loads into one
                        // load from a selected address, which would put the load latency back on
                        // the critical path).
                        let c0 = std::ptr::read_volatile(probs.add(base + 2 * $i as usize)) as u32;
                        let c1 = std::ptr::read_volatile(probs.add(base + 2 * $i as usize + 1)) as u32;
                        let bit = (code >= bound) as u32;
                        let t = if bit != 0 { ttt } else { ttt.wrapping_sub(K_BIT_MODEL_OFFSET) };
                        range = if bit != 0 { range - bound } else { bound };
                        code = if bit != 0 { code - bound } else { code };
                        *probs.add(base + $i as usize) = (ttt as i32 - ((t as i32) >> K_NUM_MOVE_BITS)) as u16;
                        $i = $i + $i + bit;
                        ttt = if bit != 0 { c1 } else { c0 };
                    }
                }};
            }

            loop {
                let pos_state = ((processed_pos & pb_mask) << 4) as usize;
                let prob = prob_at!(IS_MATCH + pos_state + state as usize);
                let ttt = *prob as u32;
                normalize!();
                let bound = (range >> K_NUM_BIT_MODEL_TOTAL_BITS) * ttt;
                if code < bound {
                    range = bound;
                    *prob = (ttt + ((K_BIT_MODEL_TOTAL - ttt) >> K_NUM_MOVE_BITS)) as u16;
                    // ---- literal ----
                    // prev_byte is 0 at the very start (processed_pos == 0 && check_dic_size == 0),
                    // which gives the same context as the C code's skipped addition.
                    let lit = LITERAL + 3 * ((((processed_pos << 8) + prev_byte) & lp_mask) << lc) as usize;
                    processed_pos = processed_pos.wrapping_add(1);
                    let mut symbol: u32 = 1;
                    if state < K_NUM_LIT_STATES {
                        state -= if state < 4 { state } else { 3 };
                        tree_decode_pl!(lit, symbol, 8);
                    } else {
                        let mpos = dic_pos.wrapping_sub(rep0 as usize).wrapping_add(if dic_pos < rep0 as usize { dic_buf_size } else { 0 });
                        debug_assert!(mpos < dic_buf_size);
                        let mut match_byte = *dic.add(mpos) as u32;
                        let mut offs: u32 = 0x100;
                        state -= if state < 10 { 3 } else { 6 };
                        // MATCHED_LITER_DEC x8. Both candidate probabilities of the next step are
                        // loaded before the bit is known (LzmaDecOpt.S LITM); indices stay below
                        // lit + 0x400 (< probs.len() thanks to PROBS_PAD).
                        match_byte += match_byte;
                        let mut bitv = offs;
                        let mut o = offs & match_byte;
                        let mut cur = lit + (o + bitv + symbol) as usize;
                        let mut ttt = *prob_at!(cur) as u32;
                        for _ in 0..8 {
                            normalize!();
                            let bound = (range >> K_NUM_BIT_MODEL_TOTAL_BITS) * ttt;
                            let mbn = match_byte + match_byte;
                            let off0 = o ^ bitv;
                            let off1 = o;
                            let idx0 = lit + ((off0 & mbn) + off0 + symbol + symbol) as usize;
                            let idx1 = lit + ((off1 & mbn) + off1 + symbol + symbol + 1) as usize;
                            debug_assert!(idx0 < self.probs.len() && idx1 < self.probs.len());
                            let c0 = std::ptr::read_volatile(probs.add(idx0)) as u32;
                            let c1 = std::ptr::read_volatile(probs.add(idx1)) as u32;
                            let b = (code >= bound) as u32;
                            let t = if b != 0 { ttt } else { ttt.wrapping_sub(K_BIT_MODEL_OFFSET) };
                            range = if b != 0 { range - bound } else { bound };
                            code = if b != 0 { code - bound } else { code };
                            *probs.add(cur) = (ttt as i32 - ((t as i32) >> K_NUM_MOVE_BITS)) as u16;
                            symbol = symbol + symbol + b;
                            offs = if b != 0 { off1 } else { off0 };
                            cur = if b != 0 { idx1 } else { idx0 };
                            ttt = if b != 0 { c1 } else { c0 };
                            match_byte = mbn;
                            bitv = offs;
                            o = offs & match_byte;
                        }
                        let _ = (bitv, o, cur);
                    }
                    debug_assert!(dic_pos < dic_buf_size);
                    *dic.add(dic_pos) = symbol as u8;
                    prev_byte = symbol & 0xFF;
                    dic_pos += 1;
                    if dic_pos < limit && buf < buf_limit {
                        continue;
                    }
                    break;
                }

                range -= bound;
                code -= bound;
                *prob = (ttt - (ttt >> K_NUM_MOVE_BITS)) as u16;

                let len_probs: usize;
                let mut go_copy = true;
                if_bit0!(
                    prob_at!(IS_REP + state as usize),
                    {
                        state += K_NUM_STATES;
                        len_probs = LEN_CODER;
                    },
                    {
                        if_bit0!(
                            prob_at!(IS_REP_G0 + state as usize),
                            {
                                let mut short = false;
                                if_bit0!(
                                    prob_at!(IS_REP0_LONG + pos_state + state as usize),
                                    {
                                        let mpos = dic_pos.wrapping_sub(rep0 as usize).wrapping_add(if dic_pos < rep0 as usize {
                                            dic_buf_size
                                        } else {
                                            0
                                        });
                                        debug_assert!(mpos < dic_buf_size && dic_pos < dic_buf_size);
                                        let b = *dic.add(mpos);
                                        *dic.add(dic_pos) = b;
                                        prev_byte = b as u32;
                                        dic_pos += 1;
                                        processed_pos = processed_pos.wrapping_add(1);
                                        state = if state < K_NUM_LIT_STATES { 9 } else { 11 };
                                        short = true;
                                    },
                                    {}
                                );
                                if short {
                                    if dic_pos < limit && buf < buf_limit {
                                        continue;
                                    }
                                    break;
                                }
                            },
                            {
                                let distance;
                                if_bit0!(
                                    prob_at!(IS_REP_G1 + state as usize),
                                    {
                                        distance = rep1;
                                    },
                                    {
                                        if_bit0!(
                                            prob_at!(IS_REP_G2 + state as usize),
                                            {
                                                distance = rep2;
                                            },
                                            {
                                                distance = rep3;
                                                rep3 = rep2;
                                            }
                                        );
                                        rep2 = rep1;
                                    }
                                );
                                rep1 = rep0;
                                rep0 = distance;
                            }
                        );
                        state = if state < K_NUM_LIT_STATES { 8 } else { 11 };
                        len_probs = REP_LEN_CODER;
                    }
                );

                // ---- length ----
                if_bit0!(
                    prob_at!(len_probs + LEN_CHOICE),
                    {
                        let base = len_probs + LEN_LOW + pos_state;
                        len = 1;
                        tree_decode_pl!(base, len, 3);
                        len -= 8;
                    },
                    {
                        if_bit0!(
                            prob_at!(len_probs + LEN_CHOICE2),
                            {
                                let base = len_probs + LEN_LOW + pos_state + (1 << K_LEN_NUM_LOW_BITS);
                                len = 1;
                                tree_decode_pl!(base, len, 3);
                            },
                            {
                                let base = len_probs + LEN_HIGH;
                                len = 1;
                                tree_decode_pl!(base, len, 8);
                                len -= 0x100;
                                len += (K_LEN_NUM_LOW_SYMBOLS * 2) as u32;
                            }
                        );
                    }
                );

                if state >= K_NUM_STATES {
                    // ---- distance ----
                    let base = POS_SLOT
                        + ((if len < K_NUM_LEN_TO_POS_STATES { len } else { K_NUM_LEN_TO_POS_STATES - 1 }) << K_NUM_POS_SLOT_BITS) as usize;
                    let mut distance: u32 = 1;
                    tree_decode_pl!(base, distance, 6);
                    distance -= 0x40;
                    if distance >= K_START_POS_MODEL_INDEX {
                        let pos_slot = distance;
                        let mut num_direct_bits = (distance >> 1) - 1;
                        distance = 2 | (distance & 1);
                        if pos_slot < K_END_POS_MODEL_INDEX {
                            distance <<= num_direct_bits;
                            let mut m: u32 = 1;
                            distance += 1;
                            loop {
                                // REV_BIT_VAR(prob, distance, m)
                                let b = bit_cmov!(prob_at!(SPEC_POS + distance as usize));
                                if b == 0 {
                                    distance += m;
                                    m += m;
                                } else {
                                    m += m;
                                    distance += m;
                                }
                                num_direct_bits -= 1;
                                if num_direct_bits == 0 {
                                    break;
                                }
                            }
                            distance -= m;
                        } else {
                            num_direct_bits -= K_NUM_ALIGN_BITS;
                            loop {
                                normalize!();
                                range >>= 1;
                                code = code.wrapping_sub(range);
                                let t = 0u32.wrapping_sub(code >> 31);
                                distance = (distance << 1).wrapping_add(t.wrapping_add(1));
                                code = code.wrapping_add(range & t);
                                num_direct_bits -= 1;
                                if num_direct_bits == 0 {
                                    break;
                                }
                            }
                            distance <<= K_NUM_ALIGN_BITS;
                            let mut i: u32 = 1;
                            // REV_BIT_CONST(prob, i, 1/2/4), REV_BIT_LAST(prob, i, 8)
                            let b = bit_cmov!(prob_at!(ALIGN + i as usize));
                            i += if b == 0 { 1 } else { 2 };
                            let b = bit_cmov!(prob_at!(ALIGN + i as usize));
                            i += if b == 0 { 2 } else { 4 };
                            let b = bit_cmov!(prob_at!(ALIGN + i as usize));
                            i += if b == 0 { 4 } else { 8 };
                            let b = bit_cmov!(prob_at!(ALIGN + i as usize));
                            if b == 0 {
                                i -= 8;
                            }
                            distance |= i;
                            if distance == 0xFFFF_FFFF {
                                len = K_MATCH_SPEC_LEN_START;
                                state -= K_NUM_STATES;
                                go_copy = false;
                            }
                        }
                    }
                    if !go_copy {
                        break;
                    }
                    rep3 = rep2;
                    rep2 = rep1;
                    rep1 = rep0;
                    rep0 = distance.wrapping_add(1);
                    state = if state < K_NUM_STATES + K_NUM_LIT_STATES { K_NUM_LIT_STATES } else { K_NUM_LIT_STATES + 3 };
                    if distance >= (if check_dic_size == 0 { processed_pos } else { check_dic_size }) {
                        len += K_MATCH_SPEC_LEN_ERROR_DATA + K_MATCH_MIN_LEN;
                        break;
                    }
                }

                len += K_MATCH_MIN_LEN;

                let rem = limit - dic_pos;
                if rem == 0 {
                    break;
                }
                let mut cur_len = if rem < len as usize { rem as u32 } else { len };
                let mut pos = dic_pos.wrapping_sub(rep0 as usize).wrapping_add(if dic_pos < rep0 as usize { dic_buf_size } else { 0 });
                debug_assert!(pos < dic_buf_size);
                processed_pos = processed_pos.wrapping_add(cur_len);
                len -= cur_len;
                if cur_len as usize <= dic_buf_size - pos {
                    let dest = dic.add(dic_pos);
                    let src = dic.add(pos);
                    let n = cur_len as usize;
                    debug_assert!(dic_pos + n <= dic_buf_size);
                    dic_pos += n;
                    copy_match(dest, src, n);
                } else {
                    loop {
                        *dic.add(dic_pos) = *dic.add(pos);
                        dic_pos += 1;
                        pos += 1;
                        if pos == dic_buf_size {
                            pos = 0;
                        }
                        cur_len -= 1;
                        if cur_len == 0 {
                            break;
                        }
                    }
                }
                debug_assert!(dic_pos >= 1);
                prev_byte = *dic.add(dic_pos - 1) as u32;
                if dic_pos < limit && buf < buf_limit {
                    continue;
                }
                break;
            }

            normalize!();

            self.range = range;
            self.code = code;
            self.remain_len = len;
            self.dic_pos = dic_pos;
            self.processed_pos = processed_pos;
            self.reps = [rep0, rep1, rep2, rep3];
            self.state = state;
            (buf, len < K_MATCH_SPEC_LEN_ERROR_DATA)
        }
    }

    /// LzmaDec_WriteRem.
    fn write_rem(&mut self, limit: usize) {
        let mut len = self.remain_len as usize;
        if len == 0 {
            return;
        }
        let mut dic_pos = self.dic_pos;
        let rem = limit - dic_pos;
        if rem < len {
            len = rem;
            if len == 0 {
                return;
            }
        }
        if self.check_dic_size == 0 && self.prop.dic_size.wrapping_sub(self.processed_pos) as usize <= len {
            self.check_dic_size = self.prop.dic_size;
        }
        self.processed_pos = self.processed_pos.wrapping_add(len as u32);
        self.remain_len -= len as u32;
        let rep0 = self.reps[0] as usize;
        let dic_buf_size = self.dic.len();
        let dic = &mut self.dic;
        loop {
            let src = dic_pos.wrapping_sub(rep0).wrapping_add(if dic_pos < rep0 { dic_buf_size } else { 0 });
            dic[dic_pos] = dic[src];
            dic_pos += 1;
            len -= 1;
            if len == 0 {
                break;
            }
        }
        self.dic_pos = dic_pos;
    }

    /// LzmaDec_DecodeReal2.
    unsafe fn decode_real2(&mut self, mut limit: usize, buf: *const u8, buf_limit: *const u8) -> (*const u8, bool) {
        if self.check_dic_size == 0 {
            let rem = self.prop.dic_size.wrapping_sub(self.processed_pos) as usize;
            if limit - self.dic_pos > rem {
                limit = self.dic_pos + rem;
            }
        }
        // SAFETY: forwarded contract of decode_real.
        let r = unsafe { self.decode_real(limit, buf, buf_limit) };
        if self.check_dic_size == 0 && self.processed_pos >= self.prop.dic_size {
            self.check_dic_size = self.prop.dic_size;
        }
        r
    }

    /// LzmaDec_TryDummy: decodes one symbol without changing state. Returns (kind, bytes used).
    #[allow(unused_assignments)]
    fn try_dummy(&self, buf: &[u8]) -> (Dummy, usize) {
        let mut range = self.range;
        let mut code = self.code;
        let probs = &self.probs[..];
        let mut state = self.state as usize;
        let mut bp = 0usize;
        let res;

        macro_rules! normalize_check {
            () => {
                if range < K_TOP_VALUE {
                    if bp >= buf.len() {
                        return (Dummy::InputEof, bp);
                    }
                    range <<= 8;
                    code = (code << 8) | buf[bp] as u32;
                    bp += 1;
                }
            };
        }
        macro_rules! get_bit {
            ($i:expr) => {{
                let ttt = probs[$i] as u32;
                normalize_check!();
                let bound = (range >> K_NUM_BIT_MODEL_TOTAL_BITS) * ttt;
                if code < bound {
                    range = bound;
                    0u32
                } else {
                    range -= bound;
                    code -= bound;
                    1u32
                }
            }};
        }
        macro_rules! tree_decode {
            ($base:expr, $limit:expr) => {{
                let mut i: u32 = 1;
                loop {
                    i = i + i + get_bit!($base + i as usize);
                    if i >= $limit {
                        break;
                    }
                }
                i - $limit
            }};
        }

        let pb_mask = (1u32 << self.prop.pb) - 1;
        let pos_state = ((self.processed_pos & pb_mask) << 4) as usize;
        'outer: {
            if get_bit!(IS_MATCH + pos_state + state) == 0 {
                let mut prob = LITERAL;
                if self.check_dic_size != 0 || self.processed_pos != 0 {
                    let prev_pos = if self.dic_pos == 0 { self.dic.len() } else { self.dic_pos } - 1;
                    prob += LZMA_LIT_SIZE
                        * ((((self.processed_pos & ((1u32 << self.prop.lp) - 1)) << self.prop.lc) as usize)
                            + ((self.dic[prev_pos] as usize) >> (8 - self.prop.lc)));
                }
                if state < K_NUM_LIT_STATES as usize {
                    let mut symbol: u32 = 1;
                    while symbol < 0x100 {
                        symbol = symbol + symbol + get_bit!(prob + symbol as usize);
                    }
                } else {
                    let rep0 = self.reps[0] as usize;
                    let mpos = self.dic_pos.wrapping_sub(rep0).wrapping_add(if self.dic_pos < rep0 { self.dic.len() } else { 0 });
                    let mut match_byte = self.dic[mpos] as u32;
                    let mut offs: u32 = 0x100;
                    let mut symbol: u32 = 1;
                    while symbol < 0x100 {
                        match_byte += match_byte;
                        let bit = offs;
                        offs &= match_byte;
                        let b = get_bit!(prob + (offs + bit + symbol) as usize);
                        symbol = symbol + symbol + b;
                        if b == 0 {
                            offs ^= bit;
                        }
                    }
                }
                res = Dummy::Lit;
            } else {
                let len_base;
                if get_bit!(IS_REP + state) == 0 {
                    state = 0;
                    len_base = LEN_CODER;
                    res = Dummy::Match;
                } else {
                    res = Dummy::Rep;
                    if get_bit!(IS_REP_G0 + state) == 0 {
                        if get_bit!(IS_REP0_LONG + pos_state + state) == 0 {
                            break 'outer;
                        }
                    } else if get_bit!(IS_REP_G1 + state) != 0 {
                        get_bit!(IS_REP_G2 + state);
                    }
                    state = K_NUM_STATES as usize;
                    len_base = REP_LEN_CODER;
                }

                let len = if get_bit!(len_base + LEN_CHOICE) == 0 {
                    tree_decode!(len_base + LEN_LOW + pos_state, 1 << K_LEN_NUM_LOW_BITS)
                } else if get_bit!(len_base + LEN_CHOICE2) == 0 {
                    tree_decode!(len_base + LEN_LOW + pos_state + (1 << K_LEN_NUM_LOW_BITS), 1 << K_LEN_NUM_LOW_BITS)
                        + K_LEN_NUM_LOW_SYMBOLS as u32
                } else {
                    tree_decode!(len_base + LEN_HIGH, 1 << K_LEN_NUM_HIGH_BITS) + (K_LEN_NUM_LOW_SYMBOLS * 2) as u32
                };
                if state < 4 {
                    let base = POS_SLOT
                        + ((if len < K_NUM_LEN_TO_POS_STATES - 1 { len } else { K_NUM_LEN_TO_POS_STATES - 1 }) << K_NUM_POS_SLOT_BITS)
                            as usize;
                    let pos_slot = tree_decode!(base, 1 << K_NUM_POS_SLOT_BITS);
                    if pos_slot >= K_START_POS_MODEL_INDEX {
                        let mut num_direct_bits = (pos_slot >> 1) - 1;
                        let prob;
                        if pos_slot < K_END_POS_MODEL_INDEX {
                            prob = SPEC_POS + ((2 | (pos_slot & 1)) << num_direct_bits) as usize;
                        } else {
                            num_direct_bits -= K_NUM_ALIGN_BITS;
                            loop {
                                normalize_check!();
                                range >>= 1;
                                code = code.wrapping_sub(range & ((code.wrapping_sub(range) >> 31).wrapping_sub(1)));
                                num_direct_bits -= 1;
                                if num_direct_bits == 0 {
                                    break;
                                }
                            }
                            prob = ALIGN;
                            num_direct_bits = K_NUM_ALIGN_BITS;
                        }
                        let mut i: u32 = 1;
                        let mut m: u32 = 1;
                        loop {
                            if get_bit!(prob + i as usize) == 0 {
                                i += m;
                                m += m;
                            } else {
                                m += m;
                                i += m;
                            }
                            num_direct_bits -= 1;
                            if num_direct_bits == 0 {
                                break;
                            }
                        }
                    }
                }
            }
        }
        normalize_check!();
        (res, bp)
    }

    /// LzmaDec_DecodeToDic.
    ///
    /// Decodes into `self.dic[self.dic_pos..dic_limit]` from `src`.
    pub fn decode_to_dic(&mut self, dic_limit: usize, src: &[u8], finish_mode: FinishMode) -> DecodeResult {
        assert!(dic_limit <= self.dic.len());
        let mut r = DecodeResult { consumed: 0, status: LzmaStatus::NotSpecified, res: SRes::Ok };
        let mut src = src;

        macro_rules! ret_err {
            ($e:expr) => {{
                r.res = $e;
                return r;
            }};
        }

        if self.remain_len > K_MATCH_SPEC_LEN_START {
            if self.remain_len > K_MATCH_SPEC_LEN_START + 2 {
                ret_err!(if self.remain_len == K_MATCH_SPEC_LEN_ERROR_FAIL { SRes::Fail } else { SRes::Data });
            }
            while !src.is_empty() && self.temp_buf_size < RC_INIT_SIZE {
                self.temp_buf[self.temp_buf_size] = src[0];
                self.temp_buf_size += 1;
                src = &src[1..];
                r.consumed += 1;
            }
            if self.temp_buf_size != 0 && self.temp_buf[0] != 0 {
                ret_err!(SRes::Data);
            }
            if self.temp_buf_size < RC_INIT_SIZE {
                r.status = LzmaStatus::NeedsMoreInput;
                return r;
            }
            self.code = u32::from_be_bytes([self.temp_buf[1], self.temp_buf[2], self.temp_buf[3], self.temp_buf[4]]);
            if self.check_dic_size == 0 && self.processed_pos == 0 && self.code >= K_BAD_REP_CODE {
                ret_err!(SRes::Data);
            }
            self.range = 0xFFFF_FFFF;
            self.temp_buf_size = 0;
            if self.remain_len > K_MATCH_SPEC_LEN_START + 1 {
                let n = self.prop.num_probs();
                self.probs[..n].fill((K_BIT_MODEL_TOTAL >> 1) as u16);
                self.reps = [1; 4];
                self.state = 0;
            }
            self.remain_len = 0;
        }

        loop {
            if self.remain_len == K_MATCH_SPEC_LEN_START {
                if self.code != 0 {
                    ret_err!(SRes::Data);
                }
                r.status = LzmaStatus::FinishedWithMark;
                return r;
            }

            self.write_rem(dic_limit);

            let mut check_end_mark_now = false;
            if self.dic_pos >= dic_limit {
                if self.remain_len == 0 && self.code == 0 {
                    r.status = LzmaStatus::MaybeFinishedWithoutMark;
                    return r;
                }
                if finish_mode == FinishMode::Any {
                    r.status = LzmaStatus::NotFinished;
                    return r;
                }
                if self.remain_len != 0 {
                    r.status = LzmaStatus::NotFinished;
                    ret_err!(SRes::Data);
                }
                check_end_mark_now = true;
            }

            if self.temp_buf_size == 0 {
                let in_size = src.len();
                let mut dummy_processed: Option<usize> = None;
                if in_size < LZMA_REQUIRED_INPUT_MAX || check_end_mark_now {
                    let (dummy_res, used) = self.try_dummy(src);
                    if dummy_res == Dummy::InputEof {
                        if in_size >= LZMA_REQUIRED_INPUT_MAX {
                            break;
                        }
                        r.consumed += in_size;
                        self.temp_buf_size = in_size;
                        self.temp_buf[..in_size].copy_from_slice(src);
                        r.status = LzmaStatus::NeedsMoreInput;
                        return r;
                    }
                    if used > LZMA_REQUIRED_INPUT_MAX {
                        break;
                    }
                    if check_end_mark_now && dummy_res != Dummy::Match {
                        r.consumed += used;
                        self.temp_buf_size = used;
                        self.temp_buf[..used].copy_from_slice(&src[..used]);
                        r.status = LzmaStatus::NotFinished;
                        ret_err!(SRes::Data);
                    }
                    dummy_processed = Some(used);
                    // decode exactly one symbol; it fits in `used <= in_size` bytes, but
                    // decode_real may read up to LZMA_REQUIRED_INPUT_MAX past bufLimit only when
                    // `buf < bufLimit`, which is false here, so it reads only that symbol's bytes.
                    // Use a padded local copy to make every read provably in bounds.
                    let mut tmp = [0u8; 2 * LZMA_REQUIRED_INPUT_MAX];
                    let n = in_size.min(LZMA_REQUIRED_INPUT_MAX);
                    tmp[..n].copy_from_slice(&src[..n]);
                    let base = tmp.as_ptr();
                    // SAFETY: tmp has LZMA_REQUIRED_INPUT_MAX readable bytes beyond buf_limit (= base).
                    let (end, ok) = unsafe { self.decode_real2(dic_limit, base, base) };
                    let processed = end as usize - base as usize;
                    if Some(processed) != dummy_processed {
                        break;
                    }
                    src = &src[processed..];
                    r.consumed += processed;
                    if !ok {
                        self.remain_len = K_MATCH_SPEC_LEN_ERROR_DATA;
                        ret_err!(SRes::Data);
                    }
                    continue;
                }
                let buf_limit_off = in_size - LZMA_REQUIRED_INPUT_MAX;
                let base = src.as_ptr();
                // SAFETY: base + buf_limit_off + LZMA_REQUIRED_INPUT_MAX == base + in_size: the
                // decoder never reads bufLimit[LZMA_REQUIRED_INPUT_MAX] (see LzmaDec.c).
                let (end, ok) = unsafe { self.decode_real2(dic_limit, base, base.add(buf_limit_off)) };
                let processed = end as usize - base as usize;
                if processed > in_size {
                    break;
                }
                let _ = dummy_processed;
                src = &src[processed..];
                r.consumed += processed;
                if !ok {
                    self.remain_len = K_MATCH_SPEC_LEN_ERROR_DATA;
                    ret_err!(SRes::Data);
                }
                continue;
            }

            // we have some data in temp_buf
            let mut rem = self.temp_buf_size;
            let mut ahead = 0usize;
            let mut dummy_processed: Option<usize> = None;
            while rem < LZMA_REQUIRED_INPUT_MAX && ahead < src.len() {
                self.temp_buf[rem] = src[ahead];
                rem += 1;
                ahead += 1;
            }
            if rem < LZMA_REQUIRED_INPUT_MAX || check_end_mark_now {
                let tb = self.temp_buf;
                let (dummy_res, used) = self.try_dummy(&tb[..rem]);
                if dummy_res == Dummy::InputEof {
                    if rem >= LZMA_REQUIRED_INPUT_MAX {
                        break;
                    }
                    self.temp_buf_size = rem;
                    r.consumed += ahead;
                    r.status = LzmaStatus::NeedsMoreInput;
                    return r;
                }
                if used < self.temp_buf_size {
                    break;
                }
                if check_end_mark_now && dummy_res != Dummy::Match {
                    r.consumed += used - self.temp_buf_size;
                    self.temp_buf_size = used;
                    r.status = LzmaStatus::NotFinished;
                    ret_err!(SRes::Data);
                }
                dummy_processed = Some(used);
            }
            let mut tmp = [0u8; 2 * LZMA_REQUIRED_INPUT_MAX];
            tmp[..LZMA_REQUIRED_INPUT_MAX].copy_from_slice(&self.temp_buf);
            let base = tmp.as_ptr();
            // SAFETY: tmp is 2*LZMA_REQUIRED_INPUT_MAX bytes; bufLimit == base (one symbol).
            let (end, ok) = unsafe { self.decode_real2(dic_limit, base, base) };
            let mut processed = end as usize - base as usize;
            let rem0 = self.temp_buf_size;
            match dummy_processed {
                None => {
                    if processed > LZMA_REQUIRED_INPUT_MAX || processed < rem0 {
                        break;
                    }
                }
                Some(d) => {
                    if d != processed {
                        break;
                    }
                }
            }
            processed -= rem0;
            src = &src[processed..];
            r.consumed += processed;
            self.temp_buf_size = 0;
            if !ok {
                self.remain_len = K_MATCH_SPEC_LEN_ERROR_DATA;
                ret_err!(SRes::Data);
            }
        }

        self.remain_len = K_MATCH_SPEC_LEN_ERROR_FAIL;
        r.res = SRes::Fail;
        r
    }

    /// LzmaDec_DecodeToBuf: decodes into `dest`, using the internal dictionary as a ring buffer.
    /// Returns (dest bytes written, src bytes consumed, status, res).
    pub fn decode_to_buf(&mut self, dest: &mut [u8], src: &[u8], finish_mode: FinishMode) -> (usize, DecodeResult) {
        let mut out_size = dest.len();
        let mut written = 0usize;
        let mut src = src;
        let mut total = DecodeResult { consumed: 0, status: LzmaStatus::NotSpecified, res: SRes::Ok };
        loop {
            if self.dic_pos == self.dic.len() {
                self.dic_pos = 0;
            }
            let dic_pos = self.dic_pos;
            let (out_cur, cur_finish) =
                if out_size > self.dic.len() - dic_pos { (self.dic.len(), FinishMode::Any) } else { (dic_pos + out_size, finish_mode) };
            let r = self.decode_to_dic(out_cur, src, cur_finish);
            src = &src[r.consumed..];
            total.consumed += r.consumed;
            total.status = r.status;
            total.res = r.res;
            let n = self.dic_pos - dic_pos;
            dest[written..written + n].copy_from_slice(&self.dic[dic_pos..dic_pos + n]);
            written += n;
            out_size -= n;
            if r.res != SRes::Ok || n == 0 || out_size == 0 {
                return (written, total);
            }
        }
    }
}

/// Copies an LZ match of `n` bytes from `src` to `dest` inside the dictionary buffer with the
/// semantics of a byte-wise forward copy (the C loop `do *dest = dest[src]; while (++dest != lim)`).
///
/// # Safety
/// `src..src+n` and `dest..dest+n` must be valid ranges of the same buffer.
#[inline(always)]
unsafe fn copy_match(dest: *mut u8, src: *const u8, n: usize) {
    unsafe {
        if (src as usize) > (dest as usize) {
            // ring wrap: reads are always ahead of writes, memmove semantics
            if n >= 32 {
                std::ptr::copy(src, dest, n);
            } else {
                for i in 0..n {
                    *dest.add(i) = *src.add(i);
                }
            }
            return;
        }
        let dist = dest as usize - src as usize;
        if dist >= 8 {
            if n >= 64 && dist >= n {
                std::ptr::copy_nonoverlapping(src, dest, n);
                return;
            }
            if n >= 8 {
                // each 8-byte chunk's source lies entirely before its destination (dist >= 8),
                // so it was already written; the last chunk may overlap the previous one.
                let mut i = 0;
                while i + 8 <= n {
                    let v = std::ptr::read_unaligned(src.add(i) as *const u64);
                    std::ptr::write_unaligned(dest.add(i) as *mut u64, v);
                    i += 8;
                }
                if i < n {
                    let v = std::ptr::read_unaligned(src.add(n - 8) as *const u64);
                    std::ptr::write_unaligned(dest.add(n - 8) as *mut u64, v);
                }
                return;
            }
        } else if dist == 1 {
            std::ptr::write_bytes(dest, *src, n);
            return;
        }
        for i in 0..n {
            *dest.add(i) = *src.add(i);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn props_decode() {
        let p = LzmaProps::decode(&[0x5D, 0, 0, 0x10, 0]).unwrap();
        assert_eq!((p.lc, p.lp, p.pb, p.dic_size), (3, 0, 2, 1 << 20));
        assert!(LzmaProps::decode(&[225, 0, 0, 0, 0]).is_err());
        assert_eq!(LzmaProps::decode(&[0, 1, 0, 0, 0]).unwrap().dic_size, LZMA_DIC_MIN);
    }
}
