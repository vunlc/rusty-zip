//! Port of 7z2606-src/CPP/7zip/Compress/BZip2Encoder.{h,cpp} (+ BitmEncoder.h, Mtf8.h's
//! CMtf8Encoder logic).
//!
//! Multithreading follows 7-Zip: input is split into RLE blocks in order, each block is
//! encoded independently (`EncodeBlock3`) and the results are written in block order, so the
//! output does not depend on the number of threads.

use std::io::{self, Read, Write};
use std::sync::mpsc;

use sz_core::codec::CoderProps;
use sz_core::{CoderProgress, CoderPropId, Encoder, PropValue, Result, SzError};
use sz_lzfind::huffman_generate;

use crate::bwt_sort::{block_sort, block_sort_buf_size};
use crate::consts::*;

const HUFFMAN_LEN: u32 = 16;
const K_BUFFER_SIZE: usize = 1 << 17;
const K_NUM_HUFF_PASSES: u32 = 4;
/// Maximum number of passes (kNumPassesMax).
pub const K_NUM_PASSES_MAX: u32 = 10;
const K_NUM_THREADS_MAX: u32 = 64;

const ALPHA: usize = K_MAX_ALPHA_SIZE;
const BLOCK_MAX: usize = K_BLOCK_SIZE_MAX as usize;

// ---------------------------------------------------------------- input buffer

/// CInBuffer (encoder input side).
struct InBuffer<'a> {
    src: &'a mut dyn Read,
    buf: Box<[u8]>,
    pos: usize,
    lim: usize,
    processed: u64,
    was_finished: bool,
}

impl<'a> InBuffer<'a> {
    fn new(src: &'a mut dyn Read) -> Self {
        InBuffer { src, buf: vec![0u8; K_BUFFER_SIZE].into_boxed_slice(), pos: 0, lim: 0, processed: 0, was_finished: false }
    }
    fn processed_size(&self) -> u64 {
        self.processed + self.pos as u64
    }
    fn read_block(&mut self) -> io::Result<bool> {
        if self.was_finished {
            return Ok(false);
        }
        self.processed += self.pos as u64;
        self.pos = 0;
        self.lim = 0;
        loop {
            match self.src.read(&mut self.buf) {
                Ok(n) => {
                    self.lim = n;
                    self.was_finished = n == 0;
                    return Ok(n != 0);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
    fn read_byte(&mut self) -> io::Result<Option<u8>> {
        if self.pos == self.lim && !self.read_block()? {
            return Ok(None);
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(Some(b))
    }
    fn lookahead(&mut self) -> io::Result<&[u8]> {
        if self.pos == self.lim {
            self.read_block()?;
        }
        Ok(&self.buf[self.pos..self.lim])
    }
    fn skip(&mut self, n: usize) {
        self.pos += n;
    }
}

// ---------------------------------------------------------------- output bit encoder

/// CBitmEncoder<COutBuffer>.
struct BitmEncoder<'a> {
    out: &'a mut dyn Write,
    buf: Vec<u8>,
    processed: u64,
    bit_pos: u32,
    cur_byte: u32,
}

impl<'a> BitmEncoder<'a> {
    fn new(out: &'a mut dyn Write) -> Self {
        BitmEncoder { out, buf: Vec::with_capacity(K_BUFFER_SIZE), processed: 0, bit_pos: 8, cur_byte: 0 }
    }
    fn processed_size(&self) -> u64 {
        self.processed + self.buf.len() as u64 + ((8 - self.bit_pos + 7) >> 3) as u64
    }
    #[inline]
    fn put(&mut self, b: u8) -> io::Result<()> {
        self.buf.push(b);
        if self.buf.len() >= K_BUFFER_SIZE {
            self.flush_buf()?;
        }
        Ok(())
    }
    fn flush_buf(&mut self) -> io::Result<()> {
        self.out.write_all(&self.buf)?;
        self.processed += self.buf.len() as u64;
        self.buf.clear();
        Ok(())
    }
    fn flush(&mut self) -> io::Result<()> {
        if self.bit_pos < 8 {
            self.put(self.cur_byte as u8)?;
            self.bit_pos = 8;
            self.cur_byte = 0;
        }
        self.flush_buf()?;
        self.out.flush()
    }
    fn write_bits(&mut self, mut value: u32, mut num_bits: u32) -> io::Result<()> {
        loop {
            let bp = self.bit_pos;
            let cur = self.cur_byte;
            if num_bits < bp {
                let bp = bp - num_bits;
                self.cur_byte = cur | (value << bp);
                self.bit_pos = bp;
                return Ok(());
            }
            num_bits -= bp;
            let hi = value >> num_bits;
            value -= hi << num_bits;
            self.put((cur | hi) as u8)?;
            self.bit_pos = 8;
            self.cur_byte = 0;
            if num_bits == 0 {
                return Ok(());
            }
        }
    }
    fn write_byte(&mut self, b: u32) -> io::Result<()> {
        let bp = self.bit_pos;
        let a = self.cur_byte | (b >> (8 - bp));
        self.cur_byte = b << bp;
        self.put(a as u8)
    }
    fn write_bytes(&mut self, data: &[u8]) -> io::Result<()> {
        let bp = self.bit_pos;
        if bp == 8 {
            if self.buf.len() + data.len() > K_BUFFER_SIZE {
                self.flush_buf()?;
                if data.len() >= K_BUFFER_SIZE {
                    self.out.write_all(data)?;
                    self.processed += data.len() as u64;
                    return Ok(());
                }
            }
            self.buf.extend_from_slice(data);
            return Ok(());
        }
        let mut c = self.cur_byte;
        let bp_rev = 8 - bp;
        for &b in data {
            let b = b as u32;
            self.put((c | (b >> bp_rev)) as u8)?;
            c = b << bp;
        }
        self.cur_byte = c;
        Ok(())
    }
}

// ---------------------------------------------------------------- temp bit encoder

/// CMsbfEncoderTemp: MSB-first bit writer into the per-thread temp buffer.
struct MsbfTemp {
    buf: Vec<u8>,
    pos: usize,
    bit_pos: u32,
    cur_byte: u32,
}

impl MsbfTemp {
    fn init(&mut self) {
        self.bit_pos = 8;
        self.cur_byte = 0;
        self.pos = 0;
    }
    #[inline]
    fn write_bits(&mut self, mut value: u32, mut num_bits: u32) {
        loop {
            let bp = self.bit_pos;
            let cur = self.cur_byte;
            if num_bits < bp {
                let bp = bp - num_bits;
                self.cur_byte = cur | (value << bp);
                self.bit_pos = bp;
                return;
            }
            num_bits -= bp;
            let hi = value >> num_bits;
            value -= hi << num_bits;
            self.buf[self.pos] = (cur | hi) as u8;
            self.pos += 1;
            self.bit_pos = 8;
            self.cur_byte = 0;
            if num_bits == 0 {
                return;
            }
        }
    }
    #[inline]
    fn write_bit(&mut self, value: u32) {
        let bp = self.bit_pos - 1;
        let cur = self.cur_byte | (value << bp);
        self.cur_byte = cur;
        self.bit_pos = bp;
        if bp == 0 {
            self.buf[self.pos] = cur as u8;
            self.pos += 1;
            self.cur_byte = 0;
            self.bit_pos = 8;
        }
    }
    fn byte_pos(&self) -> usize {
        self.pos
    }
    fn get_pos(&self) -> u32 {
        (self.pos as u32) * 8 + 8 - self.bit_pos
    }
    fn non_flushed_byte_bits(&self) -> u32 {
        self.cur_byte >> self.bit_pos
    }
    fn set_pos(&mut self, bit_pos: u32) {
        self.pos = (bit_pos >> 3) as usize;
        self.bit_pos = 8 - (bit_pos & 7);
    }
    fn set_cur_state(&mut self, bit_pos: u32, cur_byte: u32) {
        self.bit_pos = 8 - bit_pos;
        self.cur_byte = cur_byte;
    }
}

// ---------------------------------------------------------------- per-thread state

/// CThreadInfo: encodes one RLE block.
struct ThreadInfo {
    out: MsbfTemp,
    mtf_array: Vec<u8>,
    block_sorter_index: Vec<u32>,
    optimize_num_tables: bool,
    num_passes: u32,

    lens: [[u8; ALPHA]; K_NUM_TABLES_MAX as usize],
    freqs: [[u32; ALPHA]; K_NUM_TABLES_MAX as usize],
    codes: [[u32; ALPHA]; K_NUM_TABLES_MAX as usize],
    selectors: Vec<u8>,
    crcs: Vec<u32>,
}

impl ThreadInfo {
    fn new(num_passes: u32) -> Box<Self> {
        Box::new(ThreadInfo {
            out: MsbfTemp {
                buf: vec![0u8; BLOCK_MAX * 2 + BLOCK_MAX / 10 + (20 << 10)],
                pos: 0,
                bit_pos: 8,
                cur_byte: 0,
            },
            mtf_array: vec![0u8; BLOCK_MAX * 2 + 2],
            block_sorter_index: vec![0u32; block_sort_buf_size(BLOCK_MAX)],
            optimize_num_tables: num_passes > 1,
            num_passes,
            lens: [[0; ALPHA]; K_NUM_TABLES_MAX as usize],
            freqs: [[0; ALPHA]; K_NUM_TABLES_MAX as usize],
            codes: [[0; ALPHA]; K_NUM_TABLES_MAX as usize],
            selectors: vec![0u8; K_NUM_SELECTORS_MAX as usize],
            crcs: Vec::with_capacity(1 << K_NUM_PASSES_MAX),
        })
    }

    /// EncodeBlock: BWT, MTF/RLE2, Huffman tables and symbols. `block.len() > 0`.
    fn encode_block(&mut self, block: &[u8]) {
        let block_size = block.len();
        {
            let orig_ptr = block_sort(&mut self.block_sorter_index, block);
            self.block_sorter_index[orig_ptr as usize] = block_size as u32;
            // + 1 for additional high bit flag (Randomised = false)
            self.out.write_bits(orig_ptr, K_NUM_ORIG_BITS + 1);
        }
        let mut mtf_buf = [0u8; 256];
        let num_in_use: usize;
        {
            let mut in_use = [false; 256];
            let mut in_use16 = [false; 16];
            for &b in block {
                in_use[b as usize] = true;
            }
            let mut n = 0;
            for i in 0..256 {
                if in_use[i] {
                    in_use16[i >> 4] = true;
                    mtf_buf[n] = i as u8;
                    n += 1;
                }
            }
            num_in_use = n;
            for &f in &in_use16 {
                self.out.write_bit(f as u32);
            }
            for i in 0..256 {
                if in_use16[i >> 4] {
                    self.out.write_bit(in_use[i] as u32);
                }
            }
        }
        let alpha_size = num_in_use + 2;

        let mut symbol_counts = [0u32; ALPHA];
        symbol_counts[alpha_size - 1] = 1;

        let mtfs = &mut self.mtf_array;
        let mut mp = 0usize;
        {
            let bs_index = &self.block_sorter_index[..block_size];
            let mut rle_start = 0usize; // bsIndex_rle
            for (k, &idx) in bs_index.iter().enumerate() {
                // block pointer is (original_block - 1)
                let v = block[idx as usize - 1];
                let a = mtf_buf[0];
                if v != a {
                    let mut rle_size = (k + 1 - rle_start) as u32 - 1;
                    rle_start = k + 1;
                    while rle_size != 0 {
                        rle_size -= 1;
                        let sym = (rle_size & 1) as usize;
                        mtfs[mp] = sym as u8;
                        mp += 1;
                        symbol_counts[sym] += 1;
                        rle_size >>= 1;
                    }
                    // move to front
                    let mut p = 1usize;
                    while mtf_buf[p] != v {
                        p += 1;
                    }
                    mtf_buf.copy_within(0..p, 1);
                    mtf_buf[0] = v;
                    let mut pos1 = p + 1; // = real_pos + 1
                    symbol_counts[pos1] += 1;
                    if pos1 >= 0xff {
                        mtfs[mp] = 0xff;
                        mp += 1;
                        pos1 += 1; // we need only low byte
                    }
                    mtfs[mp] = pos1 as u8;
                    mp += 1;
                }
            }
            let mut rle_size = (block_size - rle_start) as u32;
            while rle_size != 0 {
                rle_size -= 1;
                let sym = (rle_size & 1) as usize;
                mtfs[mp] = sym as u8;
                mp += 1;
                symbol_counts[sym] += 1;
                rle_size >>= 1;
            }
            let mut d = alpha_size - 1;
            if alpha_size >= 256 {
                mtfs[mp] = 0xff;
                mp += 1;
                d = alpha_size; // (-256)
            }
            mtfs[mp] = d as u8;
            mp += 1;
        }
        let mtf_lim = mp;

        let num_symbols: u32 = symbol_counts.iter().sum();

        let mut best_num_tables = K_NUM_TABLES_MIN;
        let mut best_price: u32 = 0xFFFF_FFFF;
        let start_pos = self.out.get_pos();
        let start_cur_byte = self.out.cur_byte;
        let mut nt = K_NUM_TABLES_MIN;
        while nt <= K_NUM_TABLES_MAX + 1 {
            let num_tables: u32;
            if self.optimize_num_tables {
                self.out.set_pos(start_pos);
                self.out.set_cur_state(start_pos & 7, start_cur_byte);
                num_tables = if nt <= K_NUM_TABLES_MAX { nt } else { best_num_tables };
            } else {
                num_tables = if num_symbols < 200 {
                    2
                } else if num_symbols < 600 {
                    3
                } else if num_symbols < 1200 {
                    4
                } else if num_symbols < 2400 {
                    5
                } else {
                    6
                };
            }
            let nt_us = num_tables as usize;

            self.out.write_bits(num_tables, K_NUM_TABLES_BITS);
            let num_selectors = (num_symbols + K_GROUP_SIZE - 1) / K_GROUP_SIZE;
            self.out.write_bits(num_selectors, K_NUM_SELECTORS_BITS);

            {
                let mut rem_freq = num_symbols;
                let mut gs = 0usize;
                let mut t = num_tables;
                loop {
                    let t_freq = rem_freq / t;
                    let mut ge = gs;
                    let mut a_freq = 0u32;
                    while a_freq < t_freq {
                        a_freq += symbol_counts[ge];
                        ge += 1;
                    }
                    if ge > gs + 1 && t != num_tables && t != 1 && ((num_tables - t) & 1) == 1 {
                        ge -= 1;
                        a_freq -= symbol_counts[ge];
                    }
                    let lens = &mut self.lens[t as usize - 1];
                    for (i, l) in lens.iter_mut().enumerate().take(alpha_size) {
                        *l = if i >= gs && i < ge { 0 } else { 1 };
                    }
                    gs = ge;
                    rem_freq -= a_freq;
                    t -= 1;
                    if t == 0 {
                        break;
                    }
                }
            }

            for _pass in 0..K_NUM_HUFF_PASSES {
                for f in self.freqs.iter_mut().take(nt_us) {
                    f.fill(0);
                }
                {
                    let mtfs = &self.mtf_array[..mtf_lim];
                    let mut m = 0usize;
                    let mut g = 0usize;
                    let mut symbols = [0u16; K_GROUP_SIZE as usize];
                    loop {
                        let mut i = 0usize;
                        loop {
                            let mut symbol = mtfs[m] as u32;
                            m += 1;
                            if symbol >= 0xFF {
                                symbol += mtfs[m] as u32;
                                m += 1;
                            }
                            symbols[i] = symbol as u16;
                            i += 1;
                            if i >= K_GROUP_SIZE as usize || m >= mtf_lim {
                                break;
                            }
                        }
                        let mut best_price2 = 0xFFFF_FFFFu32;
                        for t in 0..nt_us {
                            let lens = &self.lens[t];
                            let mut price = 0u32;
                            for &s in &symbols[..i] {
                                price += lens[s as usize] as u32;
                            }
                            if price < best_price2 {
                                self.selectors[g] = t as u8;
                                best_price2 = price;
                            }
                        }
                        let freqs = &mut self.freqs[self.selectors[g] as usize];
                        g += 1;
                        for &s in &symbols[..i] {
                            freqs[s as usize] += 1;
                        }
                        if m >= mtf_lim {
                            break;
                        }
                    }
                }
                for t in 0..nt_us {
                    let freqs = &mut self.freqs[t];
                    for f in freqs.iter_mut().take(alpha_size) {
                        if *f == 0 {
                            *f = 1;
                        }
                    }
                    huffman_generate(&self.freqs[t][..], &mut self.codes[t], &mut self.lens[t], HUFFMAN_LEN);
                }
            }

            {
                let mut mtf_sel = [0u8; K_NUM_TABLES_MAX as usize];
                for (t, s) in mtf_sel.iter_mut().enumerate().take(nt_us) {
                    *s = t as u8;
                }
                let mut prev = 0u8;
                for k in 0..num_selectors as usize {
                    let sel = self.selectors[k];
                    if prev != sel {
                        let mut c = 1usize;
                        loop {
                            self.out.write_bit(1);
                            let next = mtf_sel[c];
                            mtf_sel[c] = prev;
                            c += 1;
                            prev = next;
                            if next == sel {
                                break;
                            }
                        }
                    }
                    self.out.write_bit(0);
                }
            }
            for t in 0..nt_us {
                let lens = &self.lens[t];
                let mut len = lens[0] as u32;
                self.out.write_bits(len, K_NUM_LEVELS_BITS);
                for &l in &lens[..alpha_size] {
                    let level = l as u32;
                    while len != level {
                        self.out.write_bit(1);
                        if len < level {
                            len += 1;
                            self.out.write_bit(0);
                        } else {
                            len -= 1;
                            self.out.write_bit(1);
                        }
                    }
                    self.out.write_bit(0);
                }
            }
            {
                let mtfs = &self.mtf_array[..mtf_lim];
                let mut group_size = 1u32;
                let mut sel_i = 0usize;
                let mut t = 0usize;
                let mut m = 0usize;
                while m < mtf_lim {
                    let mut symbol = mtfs[m] as usize;
                    m += 1;
                    if symbol >= 0xFF {
                        symbol += mtfs[m] as usize;
                        m += 1;
                    }
                    group_size -= 1;
                    if group_size == 0 {
                        group_size = K_GROUP_SIZE;
                        t = self.selectors[sel_i] as usize;
                        sel_i += 1;
                    }
                    self.out.write_bits(self.codes[t][symbol], self.lens[t][symbol] as u32);
                }
            }

            if !self.optimize_num_tables {
                break;
            }
            let price = self.out.get_pos() - start_pos;
            if price <= best_price {
                if nt == K_NUM_TABLES_MAX {
                    break;
                }
                best_price = price;
                best_num_tables = nt;
            }
            nt += 1;
        }
    }

    /// EncodeBlockWithHeaders: block signature, block CRC and the block. Returns the CRC.
    fn encode_block_with_headers(&mut self, block: &[u8]) -> u32 {
        for &b in &K_BLOCK_SIG {
            self.out.write_bits(b as u32, 8);
        }
        let mut crc = BZip2Crc::new();
        let lim = block.len();
        let mut i = 0usize;
        let mut b = block[i] as u32;
        i += 1;
        crc.update_byte(b);
        'outer: loop {
            let prev = b;
            for _ in 0..3 {
                if i >= lim {
                    break 'outer;
                }
                b = block[i] as u32;
                i += 1;
                crc.update_byte(b);
                if prev != b {
                    continue 'outer;
                }
            }
            if i >= lim {
                break;
            }
            b = block[i] as u32;
            i += 1;
            for _ in 0..b {
                crc.update_byte(prev);
            }
            if i >= lim {
                break;
            }
            b = block[i] as u32;
            i += 1;
            crc.update_byte(b);
        }
        let crc_res = crc.digest();
        for sh in [24, 16, 8, 0] {
            self.out.write_bits((crc_res >> sh) & 0xFF, 8);
        }
        self.encode_block(block);
        crc_res
    }

    /// EncodeBlock2: optionally tries splitting the block in two (recursively) and keeps the
    /// smaller encoding.
    fn encode_block2(&mut self, block: &[u8], num_passes: u32) {
        let block_size = block.len();
        let num_crcs = self.crcs.len();
        let start_byte_pos = self.out.byte_pos();
        let start_pos = self.out.get_pos();
        let start_cur_byte = self.out.cur_byte;
        let mut end_cur_byte = 0u32;
        let mut end_pos = 0u32; // 0 means no additional passes
        if num_passes > 1 && block_size >= (1 << 10) {
            let mut bs0 = block_size / 2;
            while bs0 < block_size && (block[bs0] == block[bs0 - 1] || block[bs0 - 1] == block[bs0 - 2]) {
                bs0 += 1;
            }
            if bs0 < block_size {
                self.encode_block2(&block[..bs0], num_passes - 1);
                self.encode_block2(&block[bs0..], num_passes - 1);
                end_pos = self.out.get_pos();
                end_cur_byte = self.out.cur_byte;
                // we prepare next byte as identical byte to starting byte for main encoding attempt:
                if end_pos & 7 != 0 {
                    self.out.write_bits(0, 8 - (end_pos & 7));
                }
                self.out.set_cur_state(start_pos & 7, start_cur_byte);
            }
        }

        let start_byte_pos2 = self.out.byte_pos();
        let start_pos2 = self.out.get_pos();
        let crc_val = self.encode_block_with_headers(block);

        if end_pos != 0 {
            let size2 = self.out.get_pos() - start_pos2;
            if size2 >= end_pos - start_pos {
                self.out.set_pos(end_pos);
                self.out.set_cur_state(end_pos & 7, end_cur_byte);
                return;
            }
            let num_bytes = self.out.byte_pos() - start_byte_pos2;
            self.out.buf.copy_within(start_byte_pos2..start_byte_pos2 + num_bytes, start_byte_pos);
            self.out.set_pos(start_pos + size2);
            // the sub-block CRCs are dropped: only this block's CRC is kept
            self.crcs.truncate(num_crcs);
        }
        self.crcs.push(crc_val);
    }

    /// EncodeBlock3 (the part that runs on the worker): encodes `block` into the temp buffer.
    /// Returns (size in bits, bits of the last partial byte).
    fn encode_block3(&mut self, block: &[u8]) -> (u32, u32) {
        self.out.init();
        self.crcs.clear();
        let np = self.num_passes;
        self.encode_block2(block, np);
        (self.out.get_pos(), self.out.non_flushed_byte_bits())
    }
}

// ---------------------------------------------------------------- RLE (stage 1)

/// CRleEncoder::Encode. Returns the number of source bytes consumed.
#[inline(never)]
fn rle_encode(src: &[u8], dest: &mut [u8], dest_pos: &mut usize, dest_lim: usize, prev: &mut u8, num_reps: &mut u32) -> usize {
    let mut s = 0usize;
    let mut d = *dest_pos;
    let mut p = *prev;
    let mut n = *num_reps;
    while d < dest_lim {
        if s == src.len() {
            break;
        }
        let b = src[s];
        s += 1;
        if b != p {
            if n >= K_RLE_MODE_REP_SIZE {
                dest[d] = (n - K_RLE_MODE_REP_SIZE) as u8;
                d += 1;
            }
            dest[d] = b;
            d += 1;
            n = 1;
            p = b;
            continue;
        }
        n += 1;
        if n <= K_RLE_MODE_REP_SIZE {
            dest[d] = b;
            d += 1;
        } else if n == K_RLE_MODE_REP_SIZE + 255 {
            dest[d] = (n - K_RLE_MODE_REP_SIZE) as u8;
            d += 1;
            n = 0;
        }
    }
    *dest_pos = d;
    *prev = p;
    *num_reps = n;
    s
}

// ---------------------------------------------------------------- encoder

#[derive(Clone, Copy)]
struct EncProps {
    block_size_mult: u32,
    num_passes: u32,
}

impl EncProps {
    fn unset() -> Self {
        EncProps { block_size_mult: u32::MAX, num_passes: u32::MAX }
    }
    /// CEncProps::Normalize.
    fn normalize(&mut self, level: i32) {
        let level = if level < 0 { 5 } else { level.min(9) };
        if self.num_passes == u32::MAX {
            self.num_passes = if level >= 9 {
                7
            } else if level >= 7 {
                2
            } else {
                1
            };
        }
        self.num_passes = self.num_passes.clamp(1, K_NUM_PASSES_MAX);
        if self.block_size_mult == u32::MAX {
            self.block_size_mult = if level >= 5 {
                9
            } else if level >= 1 {
                level as u32 * 2 - 1
            } else {
                1
            };
        }
        self.block_size_mult = self.block_size_mult.clamp(K_BLOCK_SIZE_MULT_MIN, K_BLOCK_SIZE_MULT_MAX);
    }
}

/// BZip2 encoder (`NCompress::NBZip2::CEncoder`).
///
/// Properties (`set_props`): `Level` (0..9, default 5), `DictionarySize` (block size in bytes;
/// block size multiplier = value / 100000, clamped to 1..9), `NumPasses` (1..10), `NumThreads`
/// (1..64). Defaults as `CEncProps::Normalize`: level 5 → 1 pass, 900k blocks; level 7..8 → 2
/// passes; level 9 → 7 passes; level 1..4 → (2*level-1)*100k blocks. Output is identical for
/// any number of threads.
pub struct BZip2Encoder {
    props: EncProps,
    num_threads: u32,
    num_blocks: u64,
}

impl Default for BZip2Encoder {
    fn default() -> Self {
        Self::new()
    }
}

struct EncJob {
    block: Vec<u8>,
    result: mpsc::SyncSender<EncDone>,
}

struct EncDone {
    block: Vec<u8>,
    data: Vec<u8>,
    bits: u32,
    last_bits: u32,
    crcs: Vec<u32>,
}

impl BZip2Encoder {
    pub fn new() -> Self {
        let mut props = EncProps::unset();
        props.normalize(-1);
        BZip2Encoder { props, num_threads: 1, num_blocks: 0 }
    }

    /// ICompressSetCoderMt::SetNumberOfThreads (clamped to 1..64).
    pub fn set_num_threads(&mut self, n: u32) {
        self.num_threads = n.clamp(1, K_NUM_THREADS_MAX);
    }

    /// Number of RLE blocks read by the last `encode` (`NumBlocks`).
    pub fn num_blocks(&self) -> u64 {
        self.num_blocks
    }

    /// Block size multiplier in use (1..9).
    pub fn block_size_mult(&self) -> u32 {
        self.props.block_size_mult
    }

    /// Number of passes in use (1..10).
    pub fn num_passes(&self) -> u32 {
        self.props.num_passes
    }

    /// ReadRleBlock: fills `buffer` with the next RLE block. Returns its size (0 at the end).
    fn read_rle_block(&mut self, inp: &mut InBuffer, buffer: &mut [u8]) -> io::Result<usize> {
        let mut i = 0usize;
        if let Some(first) = inp.read_byte()? {
            self.num_blocks += 1;
            let block_size = (self.props.block_size_mult * K_BLOCK_SIZE_STEP - 1) as usize; // -1 for RLE
            let mut prev = first;
            let mut num_reps = 1u32;
            buffer[i] = prev;
            i += 1;
            while i < block_size {
                let look = inp.lookahead()?;
                if look.is_empty() {
                    break;
                }
                let used = rle_encode(look, buffer, &mut i, block_size, &mut prev, &mut num_reps);
                inp.skip(used);
            }
            let n = num_reps as i32 - K_RLE_MODE_REP_SIZE as i32;
            if n >= 0 {
                buffer[i] = n as u8;
                i += 1;
            }
        }
        Ok(i)
    }

    fn write_block_result(
        out: &mut BitmEncoder,
        combined: &mut CombinedCrc,
        crcs: &[u32],
        data: &[u8],
        bits: u32,
        last_bits: u32,
    ) -> io::Result<()> {
        for &c in crcs {
            combined.update(c);
        }
        out.write_bytes(&data[..(bits >> 3) as usize])?;
        let rem = bits & 7;
        if rem != 0 {
            out.write_bits(last_bits, rem)?;
        }
        Ok(())
    }

    fn code_real(
        &mut self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        self.num_blocks = 0;
        let mut inp = InBuffer::new(input);
        let mut out = BitmEncoder::new(output);
        let mut combined = CombinedCrc(0);

        out.write_byte(K_AR_SIG0 as u32)?;
        out.write_byte(K_AR_SIG1 as u32)?;
        out.write_byte(K_AR_SIG2 as u32)?;
        out.write_byte((K_AR_SIG3 as u32) + self.props.block_size_mult)?;

        if self.num_threads > 1 {
            self.code_mt(&mut inp, &mut out, &mut combined, progress)?;
        } else {
            let mut ti = ThreadInfo::new(self.props.num_passes);
            let mut block = vec![0u8; BLOCK_MAX];
            loop {
                let bs = self.read_rle_block(&mut inp, &mut block)?;
                if bs == 0 {
                    break;
                }
                let (bits, last_bits) = ti.encode_block3(&block[..bs]);
                Self::write_block_result(&mut out, &mut combined, &ti.crcs, &ti.out.buf, bits, last_bits)?;
                if let Some(p) = progress {
                    p.progress(inp.processed_size(), out.processed_size())?;
                }
            }
        }

        for &b in &K_FIN_SIG {
            out.write_byte(b as u32)?;
        }
        for sh in [24, 16, 8, 0] {
            out.write_byte((combined.0 >> sh) & 0xFF)?;
        }
        out.flush()?;
        Ok(())
    }

    fn code_mt(
        &mut self,
        inp: &mut InBuffer,
        out: &mut BitmEncoder,
        combined: &mut CombinedCrc,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        let num_workers = self.num_threads as usize;
        let num_passes = self.props.num_passes;
        std::thread::scope(|scope| -> Result<()> {
            let (job_tx, job_rx) = mpsc::channel::<EncJob>();
            let job_rx = std::sync::Arc::new(std::sync::Mutex::new(job_rx));
            let mut spawned = 0usize;
            let mut queue: std::collections::VecDeque<(mpsc::Receiver<EncDone>, u64)> = Default::default();
            let mut free_blocks: Vec<Vec<u8>> = Vec::new();
            let mut free_data: Vec<Vec<u8>> = Vec::new();

            let mut finish_one = |queue: &mut std::collections::VecDeque<(mpsc::Receiver<EncDone>, u64)>,
                                  free_blocks: &mut Vec<Vec<u8>>,
                                  free_data: &mut Vec<Vec<u8>>,
                                  out: &mut BitmEncoder|
             -> Result<()> {
                let (rx, unpack_size) = queue.pop_front().unwrap();
                let done = rx.recv().map_err(|_| SzError::Other("bzip2 encoder thread failed".into()))?;
                Self::write_block_result(out, combined, &done.crcs, &done.data, done.bits, done.last_bits)?;
                free_blocks.push(done.block);
                free_data.push(done.data);
                if let Some(p) = progress {
                    p.progress(unpack_size, out.processed_size())?;
                }
                Ok(())
            };

            loop {
                let mut block = free_blocks.pop().unwrap_or_else(|| vec![0u8; BLOCK_MAX]);
                let bs = self.read_rle_block(inp, &mut block)?;
                if bs == 0 {
                    break;
                }
                block.truncate(bs);
                if spawned < num_workers && spawned <= queue.len() {
                    let rx = job_rx.clone();
                    scope.spawn(move || {
                        let mut ti = ThreadInfo::new(num_passes);
                        loop {
                            let job = {
                                let g = rx.lock().unwrap();
                                g.recv()
                            };
                            let Ok(job) = job else { break };
                            let (bits, last_bits) = ti.encode_block3(&job.block);
                            let n = ((bits + 7) >> 3) as usize;
                            let data = ti.out.buf[..n].to_vec();
                            let crcs = ti.crcs.clone();
                            let mut block = job.block;
                            block.resize(BLOCK_MAX, 0);
                            let _ = job.result.send(EncDone { block, data, bits, last_bits, crcs });
                        }
                    });
                    spawned += 1;
                }
                let (tx, rx) = mpsc::sync_channel(1);
                job_tx
                    .send(EncJob { block, result: tx })
                    .map_err(|_| SzError::Other("bzip2 encoder thread failed".into()))?;
                queue.push_back((rx, inp.processed_size()));
                while queue.len() > num_workers {
                    finish_one(&mut queue, &mut free_blocks, &mut free_data, out)?;
                }
            }
            while !queue.is_empty() {
                finish_one(&mut queue, &mut free_blocks, &mut free_data, out)?;
            }
            drop(job_tx);
            Ok(())
        })
    }
}

impl Encoder for BZip2Encoder {
    /// ICompressSetCoderProperties. Like 7-Zip, every call starts from default properties
    /// (only the thread count persists).
    fn set_props(&mut self, props: &CoderProps) -> Result<()> {
        let mut level: i32 = -1;
        let mut p = EncProps::unset();
        for &(id, ref v) in props.iter() {
            match id {
                CoderPropId::Affinity | CoderPropId::NumThreadGroups => continue,
                _ => {}
            }
            if (id as u32) >= CoderPropId::ReduceSize as u32 {
                continue;
            }
            let PropValue::U32(v) = *v else {
                return Err(SzError::InvalidArg(format!("{id:?}")));
            };
            match id {
                CoderPropId::NumPasses => p.num_passes = v,
                CoderPropId::DictionarySize => p.block_size_mult = v / K_BLOCK_SIZE_STEP,
                CoderPropId::Level => level = v as i32,
                CoderPropId::NumThreads => self.set_num_threads(v),
                _ => return Err(SzError::InvalidArg(format!("{id:?}"))),
            }
        }
        p.normalize(level);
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
        self.code_real(input, output, progress)
    }
}
