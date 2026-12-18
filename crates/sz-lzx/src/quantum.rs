//! Port of 7z2606-src/CPP/7zip/Compress/QuantumDecoder.{h,cpp}.
//!
//! Quantum (CAB method 2): adaptive arithmetic coding with LZ77. Decodes one CAB data block
//! (<= 32 KiB) per call; the window is shared across blocks of a folder ("solid").

use sz_core::{Result, SzError};

const NUM_LIT_SELECTOR_BITS: u32 = 2;
const NUM_LIT_SELECTORS: usize = 1 << NUM_LIT_SELECTOR_BITS;
const NUM_LIT_SYMBOLS: u32 = 1 << (8 - NUM_LIT_SELECTOR_BITS);
const NUM_MATCH_SELECTORS: usize = 3;
const NUM_SELECTORS: u32 = (NUM_LIT_SELECTORS + NUM_MATCH_SELECTORS) as u32;
const NUM_SYMBOLS_MAX: usize = NUM_LIT_SYMBOLS as usize; // 64

const NUM_LEN_SYMBOLS: u32 = 27;
const MATCH_MIN_LEN: u32 = 3;
const NUM_SIMPLE_LEN_SLOTS: u32 = 6;
const UPDATE_STEP: u32 = 8;
const FREQ_SUM_MAX: u32 = 3800;
const REORDER_COUNT_START: u32 = 4;
const REORDER_COUNT: u32 = 50;

/// Input over-read zone (ReadBits reads 4 bytes at the current position).
const IN_PAD: usize = 32;

/// CRangeDecoder.
struct RangeDecoder<'a> {
    code: u32,
    range: u32,
    low: u32,
    bit_offset: u32,
    buf: usize,
    buf_lim: usize,
    data: &'a [u8],
}

impl<'a> RangeDecoder<'a> {
    fn new(data: &'a [u8], in_size: usize) -> Self {
        RangeDecoder {
            code: ((data[0] as u32) << 8) | data[1] as u32,
            range: 1 << 16,
            low: 0,
            bit_offset: 0,
            buf: 2,
            buf_lim: in_size,
            data,
        }
    }

    #[inline(always)]
    fn was_extra_read(&self) -> bool {
        self.buf > self.buf_lim
    }

    /// numBits > 0
    #[inline(always)]
    fn read_bits(&mut self, num_bits: u32) -> u32 {
        let b = self.buf;
        let res = u32::from_be_bytes(self.data[b..b + 4].try_into().unwrap()) << self.bit_offset;
        let bo = self.bit_offset + num_bits;
        self.buf = b + (bo >> 3) as usize;
        self.bit_offset = bo & 7;
        res >> (32 - num_bits)
    }

    fn finish(&self) -> bool {
        let bo = self.bit_offset;
        let mut b = self.buf;
        if (self.data[b] << bo) != 0 {
            return false;
        }
        b += 1;
        if bo > 8 - 2 {
            if self.data[b] != 0 {
                return false;
            }
            b += 1;
        }
        b == self.buf_lim
    }

    #[inline(always)]
    fn get_threshold(&self, total: u32) -> u32 {
        (self.code.wrapping_add(1).wrapping_mul(total).wrapping_sub(1)) / self.range
    }

    #[inline(always)]
    fn decode(&mut self, start: u32, end: u32, total: u32) {
        let mut hi = self.low.wrapping_add(end.wrapping_mul(self.range) / total);
        hi = 0u32.wrapping_sub(hi);
        let mut lo = start.wrapping_mul(self.range) / total;
        self.code = self.code.wrapping_sub(lo);
        lo = lo.wrapping_add(self.low);
        let mut num_bits = 0u32;
        lo ^= hi;
        while lo & (1 << 15) != 0 {
            lo <<= 1;
            hi <<= 1;
            num_bits += 1;
        }
        lo ^= hi;
        let mut an = lo & hi;
        while an & (1 << 14) != 0 {
            an <<= 1;
            lo <<= 1;
            hi <<= 1;
            num_bits += 1;
        }
        self.low = lo;
        self.range = 0u32.wrapping_sub(hi).wrapping_sub(lo);
        if num_bits != 0 {
            self.code = (self.code << num_bits).wrapping_add(self.read_bits(num_bits));
        }
    }
}

/// CModelDecoder.
#[derive(Clone)]
struct ModelDecoder {
    num_items: u32,
    reorder_count: u32,
    vals: [u8; NUM_SYMBOLS_MAX],
    freqs: [u16; NUM_SYMBOLS_MAX + 1],
}

impl Default for ModelDecoder {
    fn default() -> Self {
        ModelDecoder { num_items: 0, reorder_count: 0, vals: [0; NUM_SYMBOLS_MAX], freqs: [0; NUM_SYMBOLS_MAX + 1] }
    }
}

impl ModelDecoder {
    fn init(&mut self, num_items: u32, start_val: u32) {
        self.num_items = num_items;
        self.reorder_count = REORDER_COUNT_START;
        self.freqs[num_items as usize] = 0;
        for i in 0..num_items as usize {
            self.freqs[i] = num_items as u16;
            self.vals[i] = (start_val + i as u32) as u8;
        }
    }

    #[inline(never)]
    fn decode(&mut self, rc: &mut RangeDecoder) -> u32 {
        let n = self.num_items as usize;
        if self.freqs[0] as u32 > FREQ_SUM_MAX {
            self.reorder_count -= 1;
            if self.reorder_count == 0 {
                self.reorder_count = REORDER_COUNT;
                {
                    let mut next = 0u32;
                    for i in (0..n).rev() {
                        let freq = self.freqs[i] as u32;
                        self.freqs[i] = ((freq.wrapping_sub(next).wrapping_add(1)) >> 1) as u16;
                        next = freq;
                    }
                }
                {
                    for i in 0..n - 1 {
                        let mut freq = self.freqs[i];
                        for k in (i + 1)..n {
                            if freq < self.freqs[k] {
                                let freq2 = self.freqs[k];
                                self.freqs[k] = freq;
                                self.freqs[i] = freq2;
                                freq = freq2;
                                self.vals.swap(i, k);
                            }
                        }
                    }
                }
                let mut freq = 0u32;
                for i in (0..n).rev() {
                    freq += self.freqs[i] as u32;
                    self.freqs[i] = freq as u16;
                }
            } else {
                let mut next = 1u32;
                for i in (0..n).rev() {
                    let mut freq = (self.freqs[i] >> 1) as u32;
                    if freq < next {
                        freq = next;
                    }
                    self.freqs[i] = freq as u16;
                    next = freq + 1;
                }
            }
        }
        let freq0 = self.freqs[0] as u32;
        let threshold = rc.get_threshold(freq0);
        let mut k = 0usize;
        let mut freq = freq0;
        loop {
            self.freqs[k] = (freq + UPDATE_STEP) as u16;
            k += 1;
            freq = self.freqs[k] as u32;
            if freq <= threshold {
                break;
            }
        }
        let res = self.vals[k - 1] as u32;
        rc.decode(freq, self.freqs[k - 1] as u32 - UPDATE_STEP, freq0);
        res
    }
}

/// CDecoder (NCompress::NQuantum).
pub struct QuantumDecoder {
    win_size: u32,
    win_pos: u32,
    over_win: bool,
    win: Vec<u8>,
    selector: ModelDecoder,
    literals: [ModelDecoder; NUM_LIT_SELECTORS],
    pos_slot: [ModelDecoder; NUM_MATCH_SELECTORS],
    len_slot: ModelDecoder,
    in_buf: Vec<u8>,
}

impl Default for QuantumDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl QuantumDecoder {
    pub fn new() -> Self {
        QuantumDecoder {
            win_size: 0,
            win_pos: 0,
            over_win: false,
            win: Vec::new(),
            selector: ModelDecoder::default(),
            literals: Default::default(),
            pos_slot: Default::default(),
            len_slot: ModelDecoder::default(),
            in_buf: Vec::new(),
        }
    }

    /// SetParams_and_Init.
    pub fn set_params_and_init(&mut self, num_dict_bits: u32) -> Result<()> {
        self.win_pos = 0;
        self.over_win = false;
        if !(10..=21).contains(&num_dict_bits) {
            return Err(SzError::InvalidArg(format!("Quantum dictionary bits {num_dict_bits}")));
        }
        self.win_size = 1 << num_dict_bits.max(15);
        if self.win.len() < self.win_size as usize {
            self.win = vec![0u8; self.win_size as usize];
        }
        self.selector.init(NUM_SELECTORS, 0);
        for (i, m) in self.literals.iter_mut().enumerate() {
            m.init(NUM_LIT_SYMBOLS, i as u32 * NUM_LIT_SYMBOLS);
        }
        let num_items = num_dict_bits << 1;
        for (i, m) in self.pos_slot.iter_mut().enumerate() {
            let num = (0x2a2418u32 >> (i << 3)) & 0xFF; // 24, 36, 42
            m.init(num.min(num_items), 0);
        }
        self.len_slot.init(NUM_LEN_SYMBOLS, MATCH_MIN_LEN + NUM_MATCH_SELECTORS as u32 - 1);
        Ok(())
    }

    /// The last `n` bytes written (GetDataPtr() - n).
    pub fn last_output(&self, n: usize) -> &[u8] {
        let p = self.win_pos as usize;
        &self.win[p - n..p]
    }

    /// CodeChunk_32KB_ExceedRead_Solid: `out_size <= 32 KiB`.
    pub fn code_chunk(&mut self, input: &[u8], out_size: u32) -> Result<()> {
        let err = || SzError::Data(String::new());
        if input.len() < 2 {
            return Err(err());
        }
        let mut in_buf = std::mem::take(&mut self.in_buf);
        in_buf.clear();
        in_buf.extend_from_slice(input);
        in_buf.resize(input.len() + IN_PAD, 0xFF);
        let r = self.code_chunk2(&in_buf, input.len(), out_size);
        self.in_buf = in_buf;
        if r { Ok(()) } else { Err(err()) }
    }

    fn code_chunk2(&mut self, data: &[u8], in_size: usize, mut out_size: u32) -> bool {
        let mut rc = RangeDecoder::new(data, in_size);
        let win_size = self.win_size;
        let mut pos;
        {
            let mut win_pos = self.win_pos;
            if win_pos == win_size {
                win_pos = 0;
                self.win_pos = 0;
                self.over_win = true;
            }
            if out_size > win_size - win_pos {
                return false;
            }
            pos = win_pos as usize;
        }
        let win = &mut self.win[..win_size as usize];

        while out_size != 0 {
            if rc.was_extra_read() {
                return false;
            }
            let selector = self.selector.decode(&mut rc);
            if (selector as usize) < NUM_LIT_SELECTORS {
                win[pos] = self.literals[selector as usize].decode(&mut rc) as u8;
                pos += 1;
                out_size -= 1;
            } else {
                let mut len = selector - NUM_LIT_SELECTORS as u32 + MATCH_MIN_LEN;
                if selector == (NUM_LIT_SELECTORS + NUM_MATCH_SELECTORS - 1) as u32 {
                    len = self.len_slot.decode(&mut rc);
                    if len >= NUM_SIMPLE_LEN_SLOTS + MATCH_MIN_LEN + NUM_MATCH_SELECTORS as u32 - 1 {
                        len -= NUM_SIMPLE_LEN_SLOTS - 4 + MATCH_MIN_LEN + NUM_MATCH_SELECTORS as u32 - 1;
                        let num_direct_bits = len >> 2;
                        len = ((4 | (len & 3)) << num_direct_bits) - (4 << 1)
                            + NUM_SIMPLE_LEN_SLOTS
                            + MATCH_MIN_LEN
                            + NUM_MATCH_SELECTORS as u32
                            - 1;
                        if num_direct_bits < 6 {
                            len += rc.read_bits(num_direct_bits);
                        }
                    }
                }
                let mut dist = self.pos_slot[selector as usize - NUM_LIT_SELECTORS].decode(&mut rc);
                if dist >= 4 {
                    let num_direct_bits = (dist - 2) >> 1;
                    dist = ((2 | (dist & 1)) << num_direct_bits) + rc.read_bits(num_direct_bits);
                }
                let new_out = out_size.wrapping_sub(len);
                if (new_out as i32) < 0 {
                    return false;
                }
                out_size = new_out;
                let mut src_pos = pos as isize - dist as isize - 1;
                let mut len = len as usize;
                if src_pos < 0 {
                    if !self.over_win {
                        return false;
                    }
                    let mut rem = (-src_pos) as usize;
                    src_pos += win_size as isize;
                    if src_pos < 0 {
                        return false; // not reachable with valid parameters (dist < window size)
                    }
                    if rem < len {
                        let mut s = src_pos as usize;
                        len -= rem;
                        while rem != 0 {
                            win[pos] = win[s];
                            pos += 1;
                            s += 1;
                            rem -= 1;
                        }
                        src_pos = 0;
                    }
                }
                let mut s = src_pos as usize;
                while len != 0 {
                    win[pos] = win[s];
                    pos += 1;
                    s += 1;
                    len -= 1;
                }
            }
        }
        self.win_pos = pos as u32;
        rc.finish()
    }
}
