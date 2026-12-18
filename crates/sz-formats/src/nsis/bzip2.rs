//! Port of the NSIS variant of the BZip2 decoder: `CNsisDecoder` plus the parts of `CBase`
//! (ReadBlock2, DecodeBlock1, CSpecState::Decode) it uses, from
//! 7z2606-src/CPP/7zip/Compress/BZip2Decoder.{h,cpp}.
//!
//! The NSIS variant has no stream header, block signatures are one byte (0x31), the stream end
//! marker is one byte (0x17), blocks have no CRC and no randomization bit.
//!
//! The decoder is pull-based (`std::io::Read`), like 7-Zip's `ISequentialInStream` interface of
//! the decoder that the NSIS handler reads from.

use std::io::{self, BufRead, Read};
use sz_core::SzError;

const K_FIN_SIG0: u32 = 0x17;
const K_BLOCK_SIG0: u32 = 0x31;
const K_NUM_ORIG_BITS: u32 = 24;
const K_NUM_TABLES_BITS: u32 = 3;
const K_NUM_TABLES_MIN: u32 = 2;
const K_NUM_TABLES_MAX: u32 = 6;
const K_NUM_LEVELS_BITS: u32 = 5;
const K_MAX_HUFFMAN_LEN: u32 = 20;
const K_MAX_ALPHA_SIZE: usize = 258;
const K_GROUP_SIZE: u32 = 50;
const K_BLOCK_SIZE_STEP: u32 = 100_000;
const K_BLOCK_SIZE_MAX: u32 = 9 * K_BLOCK_SIZE_STEP;
const K_NUM_SELECTORS_BITS: u32 = 15;
const K_NUM_SELECTORS_MAX: u32 = 2 + K_BLOCK_SIZE_MAX / K_GROUP_SIZE;
const K_RLE_MODE_REP_SIZE: i32 = 4;
const K_NUM_TABLE_BITS: u32 = 9;

fn data_err() -> io::Error {
    SzError::Data(String::new()).into()
}

/// MSB-first bit reader over a `BufRead` (CBitDecoder with ReadInput()).
struct BitReader<R: BufRead> {
    inner: R,
    value: u32,
    num_bits: u32,
    in_processed: u64,
    input_finished: bool,
}

impl<R: BufRead> BitReader<R> {
    #[inline]
    fn next_byte(&mut self) -> io::Result<Option<u8>> {
        if self.input_finished {
            return Ok(None);
        }
        let buf = self.inner.fill_buf()?;
        if buf.is_empty() {
            self.input_finished = true;
            return Ok(None);
        }
        let b = buf[0];
        self.inner.consume(1);
        self.in_processed += 1;
        Ok(Some(b))
    }

    /// Ensures at least `n` bits are buffered; `false` if the input ended first.
    #[inline]
    fn need(&mut self, n: u32) -> io::Result<bool> {
        while self.num_bits < n {
            match self.next_byte()? {
                Some(b) => {
                    self.value |= (b as u32) << (24 - self.num_bits);
                    self.num_bits += 8;
                }
                None => return Ok(false),
            }
        }
        Ok(true)
    }

    /// READ_BITS: returns `Err(UnexpectedEnd)`-like error (NeedMoreInput -> S_FALSE) at input end.
    #[inline]
    fn read_bits(&mut self, n: u32) -> io::Result<u32> {
        if !self.need(n)? {
            return Err(data_err());
        }
        let r = self.value >> (32 - n);
        self.value <<= n;
        self.num_bits -= n;
        Ok(r)
    }

    /// Fills up to `K_MAX_HUFFMAN_LEN` bits if input is available (UPDATE_VAL x3).
    #[inline]
    fn fill_for_huff(&mut self) -> io::Result<()> {
        while self.num_bits < K_MAX_HUFFMAN_LEN {
            match self.next_byte()? {
                Some(b) => {
                    self.value |= (b as u32) << (24 - self.num_bits);
                    self.num_bits += 8;
                }
                None => break,
            }
        }
        Ok(())
    }
}

/// NHuffman::CDecoder<20, 258, 9> with partial (incomplete code allowed) build mode.
struct Huffman {
    /// limits[len]: left-aligned (20-bit) exclusive upper bound of codes of length `len`.
    limits: [u32; K_MAX_HUFFMAN_LEN as usize + 2],
    poses: [u32; K_MAX_HUFFMAN_LEN as usize + 1],
    first: [u32; K_MAX_HUFFMAN_LEN as usize + 1],
    syms: [u16; K_MAX_ALPHA_SIZE],
    /// fast table: (len << 9 | sym) or 0 when the code is longer than 9 bits / not present.
    table: Vec<u16>,
    table_len: Vec<u8>,
}

impl Huffman {
    fn new() -> Self {
        Huffman {
            limits: [0; K_MAX_HUFFMAN_LEN as usize + 2],
            poses: [0; K_MAX_HUFFMAN_LEN as usize + 1],
            first: [0; K_MAX_HUFFMAN_LEN as usize + 1],
            syms: [0; K_MAX_ALPHA_SIZE],
            table: vec![0; 1 << K_NUM_TABLE_BITS],
            table_len: vec![0; 1 << K_NUM_TABLE_BITS],
        }
    }

    /// Build (k_BuildMode_Partial): fails only on over-subscribed codes.
    fn build(&mut self, lens: &[u8; K_MAX_ALPHA_SIZE]) -> bool {
        let mut counts = [0u32; K_MAX_HUFFMAN_LEN as usize + 1];
        for &l in lens.iter() {
            counts[l as usize] += 1;
        }
        counts[0] = 0;
        let kmax = K_MAX_HUFFMAN_LEN;
        let mut start_pos = 0u32; // left-aligned in kmax bits
        let mut sum = 0u32;
        for len in 1..=kmax as usize {
            let cnt = counts[len];
            self.first[len] = start_pos >> (kmax - len as u32);
            start_pos += cnt << (kmax - len as u32);
            if start_pos > (1 << kmax) {
                return false;
            }
            self.limits[len] = start_pos;
            self.poses[len] = sum;
            sum += cnt;
        }
        self.limits[kmax as usize + 1] = 1 << kmax;
        let mut idx = self.poses;
        for (sym, &l) in lens.iter().enumerate() {
            if l != 0 {
                let li = l as usize;
                self.syms[idx[li] as usize] = sym as u16;
                idx[li] += 1;
            }
        }
        for v in self.table.iter_mut() {
            *v = 0;
        }
        for v in self.table_len.iter_mut() {
            *v = 0;
        }
        for len in 1..=K_NUM_TABLE_BITS as usize {
            let cnt = counts[len];
            for k in 0..cnt {
                let code = self.first[len] + k;
                let sym = self.syms[(self.poses[len] + k) as usize];
                let shift = K_NUM_TABLE_BITS - len as u32;
                let base = (code << shift) as usize;
                for j in 0..(1usize << shift) {
                    self.table[base + j] = sym;
                    self.table_len[base + j] = len as u8;
                }
            }
        }
        true
    }

    /// Decodes a symbol from the high bits of `val` (left-aligned). Returns (sym, len) or None
    /// for a code that is not in the (partial) table.
    #[inline]
    fn decode(&self, val: u32) -> Option<(u32, u32)> {
        let t = (val >> (32 - K_NUM_TABLE_BITS)) as usize;
        let l = self.table_len[t];
        if l != 0 {
            return Some((self.table[t] as u32, l as u32));
        }
        let v20 = val >> (32 - K_MAX_HUFFMAN_LEN);
        let mut len = K_NUM_TABLE_BITS as usize + 1;
        while len <= K_MAX_HUFFMAN_LEN as usize {
            if v20 < self.limits[len] {
                break;
            }
            len += 1;
        }
        if len > K_MAX_HUFFMAN_LEN as usize {
            return None;
        }
        let code = v20 >> (K_MAX_HUFFMAN_LEN - len as u32);
        let off = code.checked_sub(self.first[len])?;
        let idx = self.poses[len] + off;
        if idx as usize >= K_MAX_ALPHA_SIZE {
            return None;
        }
        Some((self.syms[idx as usize] as u32, len as u32))
    }
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum State {
    StreamSignature,
    BlockSignature,
    BlockStart,
    StreamFinished,
}

/// CNsisDecoder: reads decompressed bytes of an NSIS-bzip2 stream.
pub struct NsisBzip2Decoder<R: BufRead> {
    br: BitReader<R>,
    state: State,
    block_finished: bool,
    error: bool,
    /// counters[0..256] + tt[blockSizeMax + 1]
    counters: Vec<u32>,
    huffs: Vec<Huffman>,
    selectors: Vec<u8>,
    block_size_max: u32,
    // CSpecState
    t_pos: u32,
    prev_byte: u32,
    reps: i32,
    spec_block_size: u32,
}

impl<R: BufRead> NsisBzip2Decoder<R> {
    /// SetInStream + SetOutStreamSize(NULL).
    pub fn new(inner: R) -> Self {
        NsisBzip2Decoder {
            br: BitReader { inner, value: 0, num_bits: 0, in_processed: 0, input_finished: false },
            state: State::StreamSignature,
            block_finished: true,
            error: false,
            counters: Vec::new(),
            huffs: (0..K_NUM_TABLES_MAX).map(|_| Huffman::new()).collect(),
            selectors: vec![0; (K_NUM_SELECTORS_MAX + 8) as usize],
            block_size_max: 0,
            t_pos: 0,
            prev_byte: 0,
            reps: 0,
            spec_block_size: 0,
        }
    }

    /// GetInputProcessedSize (bytes taken from the input).
    #[allow(dead_code)]
    pub fn input_processed(&self) -> u64 {
        self.br.in_processed
    }

    /// CBase::ReadBlock2 with randMode == 0 (whole block, pulling input as needed).
    fn read_block(&mut self) -> io::Result<(u32, u32)> {
        let br = &mut self.br;
        let orig_ptr = br.read_bits(K_NUM_ORIG_BITS)?;
        if orig_ptr >= self.block_size_max {
            return Err(data_err());
        }
        let in_use16 = br.read_bits(16)?;
        let mut mtf: Vec<u8> = Vec::with_capacity(256);
        for i in 0..256u32 {
            if in_use16 & (0x8000 >> (i >> 4)) != 0 && br.read_bits(1)? != 0 {
                mtf.push(i as u8);
            }
        }
        let num_in_use = mtf.len() as u32;
        if num_in_use == 0 {
            return Err(data_err());
        }
        let num_tables = br.read_bits(K_NUM_TABLES_BITS)?;
        if !(K_NUM_TABLES_MIN..=K_NUM_TABLES_MAX).contains(&num_tables) {
            return Err(data_err());
        }
        let mut num_selectors = br.read_bits(K_NUM_SELECTORS_BITS)?;
        if num_selectors == 0 {
            return Err(data_err());
        }
        {
            let mut state2: u32 = 0x543210;
            for state3 in 0..num_selectors {
                let mut state4 = 0u32;
                loop {
                    if br.read_bits(1)? == 0 {
                        break;
                    }
                    state4 += 1;
                    if state4 >= num_tables {
                        return Err(data_err());
                    }
                }
                let tmp = (state2 >> (4 * state4)) & 0xF;
                let mask = (1u32 << ((state4 + 1) * 4)).wrapping_sub(1);
                state2 = ((state2 << 4) & mask) | (state2 & !mask) | tmp;
                if state3 < K_NUM_SELECTORS_MAX {
                    self.selectors[state3 as usize] = tmp as u8;
                }
            }
            if num_selectors > K_NUM_SELECTORS_MAX {
                num_selectors = K_NUM_SELECTORS_MAX;
            }
        }
        let alpha_size = (num_in_use + 2) as usize;
        let mut lens = [0u8; K_MAX_ALPHA_SIZE];
        for huff in self.huffs.iter_mut().take(num_tables as usize) {
            let mut len = br.read_bits(K_NUM_LEVELS_BITS)?;
            for l in lens.iter_mut().take(alpha_size) {
                loop {
                    if !(1..=K_MAX_HUFFMAN_LEN).contains(&len) {
                        return Err(data_err());
                    }
                    if br.read_bits(1)? == 0 {
                        break;
                    }
                    let b = br.read_bits(1)?;
                    len += 1;
                    len -= b << 1;
                }
                *l = len as u8;
            }
            for l in lens.iter_mut().skip(alpha_size) {
                *l = 0;
            }
            if !huff.build(&lens) {
                return Err(data_err());
            }
        }

        let need = 256 + K_BLOCK_SIZE_MAX as usize + 1;
        if self.counters.len() < need {
            self.counters = vec![0u32; need];
        }
        let counters = &mut self.counters;
        for c in counters[..256].iter_mut() {
            *c = 0;
        }
        let block_size_max = self.block_size_max;
        let mut group_index = 0u32;
        let mut group_size = K_GROUP_SIZE;
        let mut run_power = 0u32;
        let mut run_counter = 0u32;
        let mut block_size = 0u32;
        let mut huf = &self.huffs[self.selectors[0] as usize];
        loop {
            if group_size == 0 {
                group_index += 1;
                if group_index >= num_selectors {
                    return Err(data_err());
                }
                huf = &self.huffs[self.selectors[group_index as usize] as usize];
                group_size = K_GROUP_SIZE;
            }
            br.fill_for_huff()?;
            let (sym, len) = match huf.decode(br.value) {
                Some(v) => v,
                None => return Err(data_err()),
            };
            if br.num_bits < len {
                // not enough input for the whole code: NeedMoreInput at input end
                return Err(data_err());
            }
            br.value <<= len;
            br.num_bits -= len;
            group_size -= 1;

            if sym < 2 {
                run_counter += (sym + 1) << run_power;
                run_power += 1;
                if block_size_max - block_size < run_counter {
                    return Err(data_err());
                }
                continue;
            }
            if run_counter != 0 {
                let b = mtf[0] as u32;
                counters[b as usize] += run_counter;
                run_power = 0;
                let start = 256 + block_size as usize;
                let end = start + run_counter as usize;
                for v in counters[start..end].iter_mut() {
                    *v = b;
                }
                block_size += run_counter;
                run_counter = 0;
            }
            let s = sym - 1;
            if s < num_in_use {
                if block_size >= block_size_max {
                    return Err(data_err());
                }
                let si = s as usize;
                let prev = mtf[si];
                mtf.copy_within(0..si, 1);
                mtf[0] = prev;
                counters[256 + block_size as usize] = prev as u32;
                block_size += 1;
                counters[prev as usize] += 1;
                continue;
            }
            if s != num_in_use {
                return Err(data_err());
            }
            break;
        }
        counters[256 + block_size as usize] = 0;
        if orig_ptr >= block_size {
            return Err(data_err());
        }
        Ok((block_size, orig_ptr))
    }

    /// DecodeBlock1 + CSpecState::Init (randMode = 0).
    fn start_block(&mut self, block_size: u32, orig_ptr: u32) {
        let counters = &mut self.counters;
        let mut sum = 0u32;
        for c in counters[..256].iter_mut() {
            let v = *c;
            *c = sum;
            sum += v;
        }
        let (cnt, tt) = counters.split_at_mut(256);
        let mut c = (tt[0] & 0xFF) as usize;
        for i in 0..block_size {
            let c1 = c;
            let pos = cnt[c] as usize;
            c = (tt[i as usize + 1] & 0xFF) as usize;
            cnt[c1] = pos as u32 + 1;
            tt[pos] |= i << 8;
        }
        self.t_pos = tt[(tt[orig_ptr as usize] >> 8) as usize];
        self.prev_byte = self.t_pos & 0xFF;
        self.reps = 0;
        self.spec_block_size = block_size;
    }

    fn spec_finished(&self) -> bool {
        self.reps <= 0 && self.spec_block_size == 0
    }

    /// CSpecState::Decode (randMode = 0, CRC not needed for NSIS).
    fn spec_decode(&mut self, data: &mut [u8]) -> usize {
        let lim = data.len();
        if lim == 0 {
            return 0;
        }
        let mut n = 0usize;
        let mut prev_byte = self.prev_byte;
        let mut reps = self.reps;
        while reps > 0 {
            reps -= 1;
            data[n] = prev_byte as u8;
            n += 1;
            if n == lim {
                break;
            }
        }
        let tt = &self.counters[256..];
        let mut t_pos = self.t_pos;
        let mut block_size = self.spec_block_size;
        if n != lim && block_size != 0 {
            loop {
                let b = t_pos & 0xFF;
                t_pos = tt[(t_pos >> 8) as usize];
                block_size -= 1;
                if reps != -K_RLE_MODE_REP_SIZE {
                    if b != prev_byte {
                        reps = 0;
                    }
                    reps -= 1;
                    prev_byte = b;
                    data[n] = b as u8;
                    n += 1;
                    if n == lim || block_size == 0 {
                        break;
                    }
                    continue;
                }
                reps = b as i32;
                while reps != 0 {
                    reps -= 1;
                    data[n] = prev_byte as u8;
                    n += 1;
                    if n == lim {
                        break;
                    }
                }
                if n == lim || block_size == 0 {
                    break;
                }
            }
        }
        if block_size == 1 && reps == -K_RLE_MODE_REP_SIZE {
            let b = t_pos & 0xFF;
            t_pos = tt[(t_pos >> 8) as usize];
            block_size -= 1;
            reps = b as i32;
        }
        self.t_pos = t_pos;
        self.prev_byte = prev_byte;
        self.reps = reps;
        self.spec_block_size = block_size;
        n
    }

    fn read_impl(&mut self, data: &mut [u8]) -> io::Result<usize> {
        if self.error {
            return Err(data_err());
        }
        if self.state == State::StreamFinished {
            return Ok(0);
        }
        if self.state == State::StreamSignature {
            self.block_size_max = 9 * K_BLOCK_SIZE_STEP;
            self.state = State::BlockSignature;
        }
        let mut done = 0usize;
        loop {
            if self.block_finished && self.state == State::BlockSignature {
                // Base.ReadByte(b)
                if !self.br.need(8)? {
                    return Err(data_err());
                }
                let b = self.br.read_bits(8)?;
                if b == K_FIN_SIG0 {
                    self.state = State::StreamFinished;
                    return Ok(done);
                }
                if b != K_BLOCK_SIG0 {
                    return Err(data_err());
                }
                self.state = State::BlockStart;
            }
            if done == data.len() {
                return Ok(done);
            }
            if self.block_finished {
                let (bs, op) = self.read_block()?;
                self.state = State::BlockSignature;
                self.start_block(bs, op);
                self.block_finished = false;
            }
            let n = self.spec_decode(&mut data[done..]);
            done += n;
            if self.spec_finished() {
                self.block_finished = true;
            }
        }
    }
}

impl<R: BufRead> Read for NsisBzip2Decoder<R> {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        let r = self.read_impl(data);
        if r.is_err() {
            self.error = true;
        }
        r
    }
}

/// Converts a standard bzip2 stream (one block, as produced by any bzip2 encoder for inputs
/// below the block size) into the NSIS bzip2 variant. Used by tests to build fixtures.
#[doc(hidden)]
pub fn standard_to_nsis_single_block(bz: &[u8]) -> Option<Vec<u8>> {
    let total_bits = bz.len() * 8;
    let bit = |i: usize| -> u32 { ((bz[i >> 3] >> (7 - (i & 7))) & 1) as u32 };
    let bits_at = |start: usize, n: usize| -> u64 { (0..n).fold(0u64, |a, k| (a << 1) | bit(start + k) as u64) };
    if bz.len() < 14 || &bz[..3] != b"BZh" {
        return None;
    }
    let mut end_magic = None;
    for pad in 0..8 {
        if total_bits < 80 + pad + 32 {
            break;
        }
        let s = total_bits - pad - 80;
        if bits_at(s, 48) == 0x1772_4538_5090 {
            end_magic = Some(s);
            break;
        }
    }
    let end = end_magic?;
    if bits_at(32, 48) != 0x3141_5926_5359 {
        return None;
    }
    let body_start = 32 + 48 + 32 + 1;
    let mut out_bits: Vec<u32> = Vec::new();
    for k in (0..8).rev() {
        out_bits.push((K_BLOCK_SIG0 >> k) & 1);
    }
    for i in body_start..end {
        out_bits.push(bit(i));
    }
    for k in (0..8).rev() {
        out_bits.push((K_FIN_SIG0 >> k) & 1);
    }
    let mut out = vec![0u8; out_bits.len().div_ceil(8)];
    for (i, b) in out_bits.iter().enumerate() {
        out[i >> 3] |= (*b as u8) << (7 - (i & 7));
    }
    Some(out)
}
