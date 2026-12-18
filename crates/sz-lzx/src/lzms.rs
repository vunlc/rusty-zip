//! Port of 7z2606-src/CPP/7zip/Compress/LzmsDecoder.{h,cpp}: LZMS decoder (WIM/ESD solid
//! resources). The original is "based on LZMS description from wimlib code".

use crate::huffman::{BuildMode, HuffmanDecoder};
use sz_core::{Result, SzError};
use sz_lzfind::huffman_generate;

const NUM_LIT_SYMS: usize = 256;
const NUM_LEN_SYMS: usize = 54;
const NUM_POS_SYMS: usize = 799;
const NUM_POWER_SYMS: usize = 8;

const NUM_PROB_BITS: u32 = 6;
const PROB_LIMIT: u32 = 1 << NUM_PROB_BITS;
const INITIAL_PROB: u32 = 48;
const INITIAL_HIST: u64 = 0x5555_5555;

const NUM_REPS: usize = 3;

const NUM_MAIN_PROBS: u32 = 16;
const NUM_MATCH_PROBS: u32 = 32;
const NUM_REP_PROBS: u32 = 64;

const NUM_HUFFMAN_BITS: u32 = 15;

/// Bytes of padding before the copied input (the backward bit reader may peek up to 5 bytes
/// before its position, which is only rejected by the following limit check).
const FRONT_PAD: usize = 8;
/// Bytes of padding after the input (the range decoder may read ahead before a limit check).
const BACK_PAD: usize = 32;

const POS_RUNS: [u8; 31] = [
    8, 0, 9, 7, 10, 15, 15, 20, 20, 30, 33, 40, 42, 45, 60, 73, 80, 85, 95, 105, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
];

const LEN_DIRECT_BITS: [u8; NUM_LEN_SYMS] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2,
    3, 3, 3, 3, 4, 4, 4, 4, 4, 5, 5, 6, 7, 8, 9, 10, 16, 30,
];

const fn make_pos_direct_bits() -> [u8; NUM_POS_SYMS] {
    let mut r = [0u8; NUM_POS_SYMS];
    let mut sum = 0;
    let mut i = 0;
    while i < POS_RUNS.len() {
        let t = POS_RUNS[i] as usize;
        let mut y = 0;
        while y < t {
            r[sum + y] = i as u8;
            y += 1;
        }
        sum += t;
        i += 1;
    }
    r
}

const POS_DIRECT_BITS: [u8; NUM_POS_SYMS] = make_pos_direct_bits();

const fn make_pos_bases() -> [u32; NUM_POS_SYMS] {
    let mut r = [0u32; NUM_POS_SYMS];
    let mut sum: u32 = 1;
    let mut i = 0;
    while i < NUM_POS_SYMS {
        r[i] = sum;
        sum = sum.wrapping_add(1u32 << POS_DIRECT_BITS[i]);
        i += 1;
    }
    r
}

const POS_BASES: [u32; NUM_POS_SYMS] = make_pos_bases();

const fn make_len_bases() -> [u32; NUM_LEN_SYMS] {
    let mut r = [0u32; NUM_LEN_SYMS];
    let mut sum: u32 = 1;
    let mut i = 0;
    while i < NUM_LEN_SYMS {
        r[i] = sum;
        sum += 1u32 << LEN_DIRECT_BITS[i];
        i += 1;
    }
    r
}

const LEN_BASES: [u32; NUM_LEN_SYMS] = make_len_bases();

fn get_num_pos_slots(size: usize) -> usize {
    if size < 2 {
        return 0;
    }
    let size = size - 1;
    if size as u64 >= POS_BASES[NUM_POS_SYMS - 1] as u64 {
        return NUM_POS_SYMS;
    }
    let mut left = 0usize;
    let mut right = NUM_POS_SYMS;
    loop {
        let m = (left + right) / 2;
        if left == m {
            return m + 1;
        }
        if size as u64 >= POS_BASES[m] as u64 {
            left = m;
        } else {
            right = m;
        }
    }
}

/// CHuffDecoder<m_NumSyms, m_RebuildFreq, numTableBits>: adaptive Huffman decoder.
struct HuffDec<const TB: u32> {
    dec: HuffmanDecoder<NUM_HUFFMAN_BITS, TB>,
    rebuild_freq: u32,
    rebuild_rem: u32,
    num_syms: usize,
    freqs: Vec<u32>,
    vals: Vec<u32>,
    levels: Vec<u8>,
}

impl<const TB: u32> HuffDec<TB> {
    fn new(max_syms: usize, rebuild_freq: u32) -> Self {
        HuffDec {
            dec: HuffmanDecoder::new(max_syms),
            rebuild_freq,
            rebuild_rem: rebuild_freq,
            num_syms: max_syms,
            freqs: vec![0; max_syms],
            vals: vec![0; max_syms],
            levels: vec![0; max_syms],
        }
    }

    fn generate(&mut self) {
        let n = self.num_syms;
        huffman_generate(&self.freqs[..n], &mut self.vals[..n], &mut self.levels[..n], NUM_HUFFMAN_BITS);
        for l in &mut self.levels[n..] {
            *l = 0;
        }
        self.dec.build(&self.levels, BuildMode::Full);
    }

    fn rebuild(&mut self) {
        self.generate();
        self.rebuild_rem = self.rebuild_freq;
        for f in &mut self.freqs[..self.num_syms] {
            *f = (*f >> 1) + 1;
        }
    }

    fn init(&mut self, num_syms: usize) {
        self.rebuild_rem = self.rebuild_freq;
        self.num_syms = num_syms;
        for f in &mut self.freqs[..num_syms] {
            *f = 1;
        }
        self.generate();
    }

    /// HUFF_DEC: DecodeFull + frequency update + periodic rebuild.
    #[inline(always)]
    fn decode(&mut self, bs: &mut BitDecoder, data: &[u8]) -> usize {
        let (sym, nb) = self.dec.decode(bs.value_in_high32(data));
        bs.move_pos(nb);
        let sym = sym as usize;
        // A full tree never yields an invalid code; guard against index errors anyway.
        if let Some(f) = self.freqs.get_mut(sym) {
            *f += 1;
        }
        self.rebuild_rem -= 1;
        if self.rebuild_rem == 0 {
            self.rebuild();
        }
        sym
    }
}

#[derive(Clone, Copy)]
struct ProbEntry {
    prob: u32,
    hist: u64,
}

impl ProbEntry {
    const INIT: ProbEntry = ProbEntry { prob: INITIAL_PROB, hist: INITIAL_HIST };

    #[inline(always)]
    fn get_prob(&self) -> u32 {
        let p = self.prob;
        if p == 0 {
            1
        } else if p == PROB_LIMIT {
            PROB_LIMIT - 1
        } else {
            p
        }
    }

    #[inline(always)]
    fn update(&mut self, bit: u32) {
        self.prob = self.prob.wrapping_add(((self.hist >> (PROB_LIMIT - 1)) as i32 - bit as i32) as u32);
        self.hist = (self.hist << 1) | bit as u64;
    }
}

/// CRangeDecoder (reads forward 16-bit little-endian words).
struct RangeDecoder {
    range: u32,
    code: u32,
    cur: usize,
}

#[inline(always)]
fn get_u16(data: &[u8], i: usize) -> u32 {
    u16::from_le_bytes([data[i], data[i + 1]]) as u32
}

impl RangeDecoder {
    #[inline(always)]
    fn normalize(&mut self, data: &[u8]) {
        if self.range <= 0xFFFF {
            self.range <<= 16;
            self.code <<= 16;
            self.code |= get_u16(data, self.cur);
            self.cur += 2;
        }
    }

    #[inline(always)]
    fn decode(&mut self, data: &[u8], state: &mut u32, num_states: u32, probs: &mut [ProbEntry]) -> u32 {
        let st = *state;
        let entry = &mut probs[st as usize];
        let st = (st << 1) & (num_states - 1);
        let prob = entry.get_prob();
        self.normalize(data);
        let bound = (self.range >> NUM_PROB_BITS) * prob;
        if self.code < bound {
            self.range = bound;
            *state = st;
            entry.update(0);
            0
        } else {
            self.range -= bound;
            self.code -= bound;
            *state = st | 1;
            entry.update(1);
            1
        }
    }
}

/// CBitDecoder: reads 16-bit words backward from the end of the input.
struct BitDecoder {
    /// Index of `_buf` (one past the next unread byte).
    buf: usize,
    bit_pos: u32,
}

#[inline(always)]
fn get_u32(data: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]])
}

impl BitDecoder {
    #[inline(always)]
    fn value_in_high32(&self, data: &[u8]) -> u32 {
        get_u32(data, self.buf - 4) << self.bit_pos
    }

    #[inline(always)]
    fn move_pos(&mut self, num_bits: u32) {
        self.bit_pos += num_bits;
        self.buf -= (self.bit_pos >> 3) as usize;
        self.bit_pos &= 7;
    }

    #[inline(always)]
    fn read_bits32(&mut self, data: &[u8], num_bits: u32) -> u32 {
        let mask = ((1u64 << num_bits) - 1) as u32;
        let nb = num_bits + self.bit_pos;
        let buf = self.buf;
        let mut v = get_u32(data, buf - 4);
        if nb > 32 {
            v <<= nb - 32;
            v |= (data[buf - 5] as u32) >> (40 - nb);
        } else if nb == 0 {
            v = 0;
        } else {
            v >>= 32 - nb;
        }
        self.buf = buf - (nb >> 3) as usize;
        self.bit_pos = nb & 7;
        v & mask
    }
}

const X86_WINDOW_SIZE: i32 = 65535;
const X86_TRANS_OFFSET: i32 = 1023;
const X86_HISTORY_SIZE: usize = 1 << 16;

const fn make_is_code() -> [bool; 256] {
    let mut t = [false; 256];
    t[0x48] = true;
    t[0x4C] = true;
    t[0xE8] = true;
    t[0xE9] = true;
    t[0xF0] = true;
    t[0xFF] = true;
    t
}
static IS_CODE: [bool; 256] = make_is_code();

fn x86_filter(data: &mut [u8], size: usize, history: &mut [i32]) {
    if size <= 17 {
        return;
    }
    for h in history.iter_mut() {
        *h = -X86_WINDOW_SIZE - 1;
    }
    let size = size - 16;
    const SAVE: usize = 6;
    let saved_byte = data[size + SAVE];
    data[size + SAVE] = 0xE8;
    let mut last_x86_pos: i32 = -X86_TRANS_OFFSET - 1;

    // first byte is ignored
    let mut i: usize = 0;
    loop {
        let mut p = i;
        loop {
            p += 1;
            if IS_CODE[data[p] as usize] {
                break;
            }
            p += 1;
            if IS_CODE[data[p] as usize] {
                break;
            }
        }
        i = p;
        if i >= size {
            break;
        }
        let mut max_trans_offset = X86_TRANS_OFFSET;
        let b = data[p];
        let code_len: usize;
        if b & 0x80 == 0 {
            // REX (0x48 or 0x4c)
            let b2 = (data[p + 2] as u32).wrapping_sub(5); // [RIP + disp32]
            if b2 & 7 != 0 {
                continue;
            }
            if data[p + 1] != 0x8d {
                // LEA
                if data[p + 1] != 0x8b || b != 0x48 || (b2 & 0xf7) != 0 {
                    continue;
                }
                // MOV RAX / RCX, [RIP + disp32]
            }
            code_len = 3;
        } else if b == 0xE8 {
            // CALL
            code_len = 1;
            max_trans_offset /= 2;
        } else if b == 0xE9 {
            // JUMP
            i += 4;
            continue;
        } else if b == 0xF0 {
            if data[p + 1] != 0x83 || data[p + 2] != 0x05 {
                continue;
            }
            // LOCK ADD [RIP + disp32], imm8
            code_len = 3;
        } else {
            // b == 0xFF
            if data[p + 1] != 0x15 {
                continue;
            }
            // CALL [RIP + disp32]
            code_len = 2;
        }
        let ii = i as i32;
        let target_idx;
        {
            let p2 = p + code_len;
            let mut n = get_u32(data, p2);
            if ii.wrapping_sub(last_x86_pos) <= max_trans_offset {
                n = (n as i32).wrapping_sub(ii) as u32;
                data[p2..p2 + 4].copy_from_slice(&n.to_le_bytes());
            }
            target_idx = ((i as u32).wrapping_add(n) & 0xFFFF) as usize;
        }
        i += code_len + 4 - 1;
        let ii = i as i32;
        if ii.wrapping_sub(history[target_idx]) <= X86_WINDOW_SIZE {
            last_x86_pos = ii;
        }
        history[target_idx] = ii;
    }
    data[size + SAVE] = saved_byte;
}

/// NCompress::NLzms::CDecoder.
pub struct LzmsDecoder {
    pos: usize,
    reps: [u32; NUM_REPS + 1],
    delta_reps: [u64; NUM_REPS + 1],
    main_state: u32,
    match_state: u32,
    lz_rep_states: [u32; NUM_REPS],
    delta_rep_states: [u32; NUM_REPS],
    main_probs: [ProbEntry; NUM_MAIN_PROBS as usize],
    match_probs: [ProbEntry; NUM_MATCH_PROBS as usize],
    lz_rep_probs: [[ProbEntry; NUM_REP_PROBS as usize]; NUM_REPS],
    delta_rep_probs: [[ProbEntry; NUM_REP_PROBS as usize]; NUM_REPS],
    lit_decoder: HuffDec<9>,
    pos_decoder: HuffDec<9>,
    len_decoder: HuffDec<8>,
    power_decoder: HuffDec<6>,
    delta_decoder: HuffDec<9>,
    x86_history: Vec<i32>,
    in_buf: Vec<u8>,
}

impl Default for LzmsDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl LzmsDecoder {
    pub fn new() -> Self {
        LzmsDecoder {
            pos: 0,
            reps: [0; NUM_REPS + 1],
            delta_reps: [0; NUM_REPS + 1],
            main_state: 0,
            match_state: 0,
            lz_rep_states: [0; NUM_REPS],
            delta_rep_states: [0; NUM_REPS],
            main_probs: [ProbEntry::INIT; NUM_MAIN_PROBS as usize],
            match_probs: [ProbEntry::INIT; NUM_MATCH_PROBS as usize],
            lz_rep_probs: [[ProbEntry::INIT; NUM_REP_PROBS as usize]; NUM_REPS],
            delta_rep_probs: [[ProbEntry::INIT; NUM_REP_PROBS as usize]; NUM_REPS],
            lit_decoder: HuffDec::new(NUM_LIT_SYMS, 1024),
            pos_decoder: HuffDec::new(NUM_POS_SYMS, 1024),
            len_decoder: HuffDec::new(NUM_LEN_SYMS, 512),
            power_decoder: HuffDec::new(NUM_POWER_SYMS, 512),
            delta_decoder: HuffDec::new(NUM_POS_SYMS, 1024),
            x86_history: Vec::new(),
            in_buf: Vec::new(),
        }
    }

    /// GetUnpackSize(): number of bytes written by the last `code` call.
    pub fn unpack_size(&self) -> usize {
        self.pos
    }

    /// Code(in, inSize, out, outSize): decodes one LZMS chunk of exactly `out.len()` bytes.
    /// The x86 filter is applied to the produced bytes even on error (like the original).
    pub fn code(&mut self, input: &[u8], out: &mut [u8]) -> Result<()> {
        if self.x86_history.is_empty() {
            self.x86_history = vec![0; X86_HISTORY_SIZE];
        }
        let mut in_buf = std::mem::take(&mut self.in_buf);
        in_buf.clear();
        in_buf.resize(FRONT_PAD, 0);
        in_buf.extend_from_slice(input);
        in_buf.resize(FRONT_PAD + input.len() + BACK_PAD, 0);
        let ok = self.code_real(&in_buf, input.len(), out);
        self.in_buf = in_buf;
        let pos = self.pos;
        x86_filter(out, pos, &mut self.x86_history);
        if ok {
            Ok(())
        } else {
            Err(SzError::Data(String::new()))
        }
    }

    fn code_real(&mut self, data: &[u8], in_size: usize, win: &mut [u8]) -> bool {
        let out_size = win.len();
        self.pos = 0;
        if in_size < 8 || (in_size & 1) != 0 {
            return false;
        }
        let mut rc = RangeDecoder {
            range: 0xFFFF_FFFF,
            code: (get_u16(data, FRONT_PAD) << 16) | get_u16(data, FRONT_PAD + 2),
            cur: FRONT_PAD + 4,
        };
        if rc.code >= rc.range {
            return false;
        }
        let mut bs = BitDecoder { buf: FRONT_PAD + in_size, bit_pos: 0 };

        for (i, r) in self.reps.iter_mut().enumerate() {
            *r = i as u32 + 1;
        }
        for (i, r) in self.delta_reps.iter_mut().enumerate() {
            *r = i as u64 + 1;
        }
        self.main_state = 0;
        self.match_state = 0;
        self.main_probs = [ProbEntry::INIT; NUM_MAIN_PROBS as usize];
        self.match_probs = [ProbEntry::INIT; NUM_MATCH_PROBS as usize];
        self.lz_rep_states = [0; NUM_REPS];
        self.lz_rep_probs = [[ProbEntry::INIT; NUM_REP_PROBS as usize]; NUM_REPS];
        self.delta_rep_states = [0; NUM_REPS];
        self.delta_rep_probs = [[ProbEntry::INIT; NUM_REP_PROBS as usize]; NUM_REPS];
        self.lit_decoder.init(NUM_LIT_SYMS);
        self.len_decoder.init(NUM_LEN_SYMS);
        self.power_decoder.init(NUM_POWER_SYMS);
        let num_pos_syms = get_num_pos_slots(out_size).max(2);
        self.pos_decoder.init(num_pos_syms);
        self.delta_decoder.init(num_pos_syms);

        macro_rules! limit_check {
            () => {
                if bs.buf < rc.cur {
                    return false;
                }
            };
        }
        macro_rules! read_bits_check {
            ($n:expr) => {
                if bs.buf < rc.cur {
                    return false;
                }
                if bs.buf - rc.cur < ($n as usize >> 3) {
                    return false;
                }
            };
        }

        let mut prev_type = 0u32;
        let mut pos = 0usize;

        while pos < out_size {
            if rc.decode(data, &mut self.main_state, NUM_MAIN_PROBS, &mut self.main_probs) == 0 {
                let number = self.lit_decoder.decode(&mut bs, data);
                limit_check!();
                win[pos] = number as u8;
                pos += 1;
                self.pos = pos;
                prev_type = 0;
            } else if rc.decode(data, &mut self.match_state, NUM_MATCH_PROBS, &mut self.match_probs) == 0 {
                let distance: u32;
                let reps = &mut self.reps;
                if rc.decode(data, &mut self.lz_rep_states[0], NUM_REP_PROBS, &mut self.lz_rep_probs[0]) == 0 {
                    let number = self.pos_decoder.decode(&mut bs, data);
                    limit_check!();
                    let ndb = POS_DIRECT_BITS[number] as u32;
                    let mut d = POS_BASES[number];
                    read_bits_check!(ndb);
                    d = d.wrapping_add(bs.read_bits32(data, ndb));
                    reps[3] = reps[2];
                    reps[2] = reps[1];
                    reps[1] = reps[0];
                    reps[0] = d;
                    distance = d;
                } else {
                    let k = if rc.decode(data, &mut self.lz_rep_states[1], NUM_REP_PROBS, &mut self.lz_rep_probs[1]) == 0 {
                        0
                    } else if rc.decode(data, &mut self.lz_rep_states[2], NUM_REP_PROBS, &mut self.lz_rep_probs[2])
                        == 0
                    {
                        1
                    } else {
                        2
                    };
                    let k = if prev_type != 1 { k } else { k + 1 };
                    // move reps[k] to the front
                    let d = reps[k];
                    let mut j = k;
                    while j > 0 {
                        reps[j] = reps[j - 1];
                        j -= 1;
                    }
                    reps[0] = d;
                    distance = d;
                }

                let len_slot = self.len_decoder.decode(&mut bs, data);
                limit_check!();
                let mut len = LEN_BASES[len_slot];
                {
                    let ndb = LEN_DIRECT_BITS[len_slot] as u32;
                    read_bits_check!(ndb);
                    len = len.wrapping_add(bs.read_bits32(data, ndb));
                }
                let len = len as usize;
                if len > out_size - pos {
                    return false;
                }
                let distance = distance as usize;
                if distance > pos {
                    return false;
                }
                lz_copy(win, pos, distance, len);
                pos += len;
                self.pos = pos;
                prev_type = 1;
            } else {
                let power: u32;
                let distance32: u32;
                let dreps = &mut self.delta_reps;
                if rc.decode(data, &mut self.delta_rep_states[0], NUM_REP_PROBS, &mut self.delta_rep_probs[0]) == 0 {
                    power = self.power_decoder.decode(&mut bs, data) as u32;
                    limit_check!();
                    let number = self.delta_decoder.decode(&mut bs, data);
                    limit_check!();
                    let ndb = POS_DIRECT_BITS[number] as u32;
                    let mut d = POS_BASES[number];
                    read_bits_check!(ndb);
                    d = d.wrapping_add(bs.read_bits32(data, ndb));
                    distance32 = d;
                    let distance = ((power as u64) << 32) | d as u64;
                    dreps[3] = dreps[2];
                    dreps[2] = dreps[1];
                    dreps[1] = dreps[0];
                    dreps[0] = distance;
                } else {
                    let k = if rc.decode(data, &mut self.delta_rep_states[1], NUM_REP_PROBS, &mut self.delta_rep_probs[1])
                        == 0
                    {
                        0
                    } else if rc.decode(
                        data,
                        &mut self.delta_rep_states[2],
                        NUM_REP_PROBS,
                        &mut self.delta_rep_probs[2],
                    ) == 0
                    {
                        1
                    } else {
                        2
                    };
                    let k = if prev_type != 2 { k } else { k + 1 };
                    let d = dreps[k];
                    let mut j = k;
                    while j > 0 {
                        dreps[j] = dreps[j - 1];
                        j -= 1;
                    }
                    dreps[0] = d;
                    distance32 = dreps[0] as u32;
                    power = (dreps[0] >> 32) as u32;
                }

                let dist = distance32.wrapping_shl(power);
                let len_slot = self.len_decoder.decode(&mut bs, data);
                limit_check!();
                let mut len = LEN_BASES[len_slot];
                {
                    let ndb = LEN_DIRECT_BITS[len_slot] as u32;
                    read_bits_check!(ndb);
                    len = len.wrapping_add(bs.read_bits32(data, ndb));
                }
                let len = len as usize;
                if len > out_size - pos {
                    return false;
                }
                if power >= usize::BITS {
                    return false;
                }
                let span = 1usize << power;
                if dist as u64 + span as u64 > pos as u64 {
                    return false;
                }
                let dist = dist as usize;
                let dest = pos - span;
                let src = dest - dist;
                for k in 0..len {
                    win[dest + span + k] =
                        win[dest + k].wrapping_add(win[src + span + k]).wrapping_sub(win[src + k]);
                }
                pos += len;
                self.pos = pos;
                prev_type = 2;
            }
        }

        rc.normalize(data);
        if rc.code != 0 {
            return false;
        }
        if rc.cur > bs.buf || (rc.cur == bs.buf && bs.bit_pos != 0) {
            return false;
        }
        true
    }
}

/// Byte-serial LZ copy semantics (`do *dest++ = *src++; while (--len)`), done in blocks.
#[inline(always)]
fn lz_copy(win: &mut [u8], pos: usize, distance: usize, len: usize) {
    if distance >= len {
        win.copy_within(pos - distance..pos - distance + len, pos);
    } else if distance == 1 {
        let b = win[pos - 1];
        win[pos..pos + len].fill(b);
    } else {
        let mut d = pos;
        let end = pos + len;
        while d < end {
            let n = (end - d).min(distance);
            win.copy_within(d - distance..d - distance + n, d);
            d += n;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables() {
        assert_eq!(POS_DIRECT_BITS[0], 0);
        assert_eq!(POS_DIRECT_BITS[8], 2);
        assert_eq!(POS_DIRECT_BITS[NUM_POS_SYMS - 1], 30);
        assert_eq!(POS_BASES[0], 1);
        assert_eq!(LEN_BASES[0], 1);
        assert_eq!(get_num_pos_slots(0), 0);
        assert_eq!(get_num_pos_slots(2), 1);
        assert_eq!(get_num_pos_slots(10), 9);
    }

    #[test]
    fn rejects_short() {
        let mut d = LzmsDecoder::new();
        let mut out = [0u8; 16];
        assert!(d.code(&[0u8; 6], &mut out).is_err());
    }
}
