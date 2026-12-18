//! Port of 7z2606-src/CPP/7zip/Compress/LzfseDecoder.{h,cpp}
//! (LZFSE / LZVN decoder; original code: Apple "LZFSE compression library", BSD 3-clause,
//! adapted by Igor Pavlov).
//!
//! Two entry points:
//! * [`LzfseDecoder`] implements [`sz_core::Decoder`] (streaming, `bvx*` block container, or raw
//!   LZVN when created with [`LzfseDecoder::new_lzvn`]).
//! * [`LzfseDecoder::decode_slice`] / [`lzvn_decode_slice`]: fast in-memory variants used by
//!   the DMG / HFS / APFS handlers whose chunks are already in memory.

use std::io::{BufRead, Write};
use sz_core::{CoderProgress, Decoder, Result, SzError};

const SIGNATURE_LZFSE_V1: u8 = 0x31; // '1'
const SIGNATURE_LZFSE_V2: u8 = 0x32; // '2'

/// kLzfseDictSize: size of the decoder's output window (max match distance).
const DICT_SIZE: u64 = 1 << 18;

const MATCHES_PER_BLOCK: u32 = 10000;
const LITERALS_PER_BLOCK: u32 = 4 * MATCHES_PER_BLOCK;

const NUM_L_SYMBOLS: usize = 20;
const NUM_M_SYMBOLS: usize = 20;
const NUM_D_SYMBOLS: usize = 64;
const NUM_LIT_SYMBOLS: usize = 256;
const NUM_SYMBOLS: usize = NUM_L_SYMBOLS + NUM_M_SYMBOLS + NUM_D_SYMBOLS + NUM_LIT_SYMBOLS;

const NUM_L_STATES: usize = 1 << 6;
const NUM_M_STATES: usize = 1 << 6;
const NUM_D_STATES: usize = 1 << 8;
const NUM_LIT_STATES: usize = 1 << 10;

const K_L_EXTRA: [u8; NUM_L_SYMBOLS] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8];
const K_M_EXTRA: [u8; NUM_M_SYMBOLS] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11];
const K_D_EXTRA: [u8; NUM_D_SYMBOLS] = [
    0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7, 8, 8, 8, 8,
    9, 9, 9, 9, 10, 10, 10, 10, 11, 11, 11, 11, 12, 12, 12, 12, 13, 13, 13, 13, 14, 14, 14, 14, 15, 15, 15, 15,
];

fn data_err() -> SzError {
    SzError::Data(String::new())
}

#[inline]
fn get_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}
#[inline]
fn get_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

// ---------- output window ----------

/// Output history. `buf[base..]` holds the most recent output of the current stream (at least
/// `min(total, DICT_SIZE)` bytes). Port of the CLzOutWindow usage (CopyBlock distance checks).
struct Window<'a> {
    buf: &'a mut Vec<u8>,
    base: usize,
    /// Stream bytes produced, including those already dropped from `buf`.
    total: u64,
}

impl Window<'_> {
    #[inline]
    fn put_bytes(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
        self.total += data.len() as u64;
    }

    /// CopyBlock(dist - 1, len): `dist` >= 1.
    #[inline]
    fn copy_match(&mut self, dist: u32, len: usize) -> bool {
        let d = dist as u64;
        if d > self.total || d > DICT_SIZE {
            return false;
        }
        let d = dist as usize;
        let start = self.buf.len();
        debug_assert!(start - self.base >= d);
        self.buf.reserve(len + 16);
        // SAFETY: capacity >= start + len + 16; the source range starts at start - d >= base
        // (checked above: the window keeps at least min(total, DICT_SIZE) bytes); every byte read
        // has been written before (src < dst, chunks never read past dst when d >= chunk size).
        unsafe {
            let p = self.buf.as_mut_ptr();
            let mut dst = p.add(start);
            let end = dst.add(len);
            let mut src = dst.sub(d) as *const u8;
            if d >= 16 {
                while dst < end {
                    std::ptr::copy_nonoverlapping(src, dst, 16);
                    src = src.add(16);
                    dst = dst.add(16);
                }
            } else if d >= 8 {
                while dst < end {
                    std::ptr::copy_nonoverlapping(src, dst, 8);
                    src = src.add(8);
                    dst = dst.add(8);
                }
            } else {
                while dst < end {
                    *dst = *src;
                    src = src.add(1);
                    dst = dst.add(1);
                }
            }
            self.buf.set_len(start + len);
        }
        self.total += len as u64;
        true
    }
}

// ---------- LZVN ----------

/// Port of CDecoder::DecodeLzvn on an in-memory block. `src` holds the `pack_size` bytes of
/// the block (it may be shorter if the input ended early). `lzvn_mode`: junk after the
/// 8-byte end marker is allowed (HFS decmpfs).
fn decode_lzvn(win: &mut Window, src: &[u8], mut unpack_size: u32, lzvn_mode: bool) -> Result<()> {
    let n = src.len();
    let mut pos = 0usize;
    let mut d: u32 = 0;
    loop {
        if pos >= n {
            return Err(data_err());
        }
        let b = src[pos];
        pos += 1;
        let mut m: u32;
        let l: u32;
        if b >= 0xE0 {
            m = (b & 0xF) as u32;
            if m == 0 {
                if pos >= n {
                    return Err(data_err());
                }
                m = src[pos] as u32 + 16;
                pos += 1;
            }
            if b & 0x10 == 0 {
                l = m;
                m = 0;
            } else {
                l = 0;
            }
        } else if (b & 0xF0) == 0x70 || (b & 0xF0) == 0xD0 {
            return Err(data_err());
        } else {
            if (b & 0xE0) == 0xA0 {
                // medium - 101LLMMM DDDDDDMM DDDDDDDD <LITERALS>
                if n - pos < 2 {
                    return Err(data_err());
                }
                let b1 = src[pos] as u32;
                let b2 = src[pos + 1] as u32;
                pos += 2;
                l = (b as u32 >> 3) & 3;
                m = ((b as u32 & 7) << 2) + (b1 & 3);
                d = (b1 >> 2) + (b2 << 6);
            } else {
                l = b as u32 >> 6;
                m = (b as u32 >> 3) & 7;
                if b & 7 == 6 {
                    // REP - LLMMM110 <LITERALS>
                    if l == 0 {
                        if m == 0 {
                            break; // EOS
                        }
                        if m <= 2 {
                            continue; // NOP
                        }
                        return Err(data_err());
                    }
                } else {
                    if pos >= n {
                        return Err(data_err());
                    }
                    let b1 = src[pos] as u32;
                    pos += 1;
                    let mut dd = b as u32 & 7;
                    if dd == 7 {
                        if pos >= n {
                            return Err(data_err());
                        }
                        dd = src[pos] as u32;
                        pos += 1;
                    }
                    d = (dd << 8) + b1;
                }
            }
            m += 3;
        }
        if l != 0 {
            let avail = (n - pos).min(unpack_size as usize);
            let cur = (l as usize).min(avail);
            win.put_bytes(&src[pos..pos + cur]);
            pos += cur;
            unpack_size -= cur as u32;
            if cur != l as usize {
                return Err(data_err());
            }
        }
        if m != 0 {
            if unpack_size == 0 || d == 0 {
                return Err(data_err());
            }
            let cur = m.min(unpack_size);
            if !win.copy_match(d, cur as usize) {
                return Err(data_err());
            }
            unpack_size -= cur;
            if cur != m {
                return Err(data_err());
            }
        }
    }
    if unpack_size != 0 {
        return Err(data_err());
    }
    // LZVN encoder writes 7 additional zero bytes
    if n - pos < 7 {
        return Err(data_err());
    }
    if src[pos..pos + 7].iter().any(|&b| b != 0) {
        return Err(data_err());
    }
    pos += 7;
    if pos != n && !lzvn_mode {
        // Lzvn block that is used in HFS can contain junk data after payload data.
        return Err(data_err());
    }
    Ok(())
}

// ---------- LZFSE ----------

#[inline]
fn count_zero_bits(val: u32, mut mask: u32) -> u32 {
    let mut i = 0;
    loop {
        if val & mask != 0 {
            return i;
        }
        i += 1;
        mask >>= 1;
    }
}

fn init_lit_table(freqs: &[u16], table: &mut [u32; NUM_LIT_STATES]) {
    let mut t = 0usize;
    for (i, &f) in freqs.iter().enumerate().take(NUM_LIT_SYMBOLS) {
        let f = f as u32;
        if f == 0 {
            continue;
        }
        let mut k = count_zero_bits(f, NUM_LIT_STATES as u32);
        let j0 = ((NUM_LIT_STATES as u32 * 2) >> k) - f;
        let mut e: u32 = ((i as u32) << 8) + k;
        k += 16;
        let mut dv = e.wrapping_add(f << k).wrapping_sub((NUM_LIT_STATES as u32) << 16);
        let mut step: u32 = 1u32.wrapping_shl(k);
        let mut j = 0;
        loop {
            table[t] = dv;
            t += 1;
            dv = dv.wrapping_add(step);
            j += 1;
            if j >= j0 {
                break;
            }
        }
        e = e.wrapping_sub(1);
        step >>= 1;
        for _ in j0..f {
            table[t] = e;
            t += 1;
            e = e.wrapping_add(step);
        }
    }
}

#[derive(Clone, Copy, Default)]
struct ExtraEntry {
    total_bits: u8,
    extra_bits: u8,
    delta: u16,
    vbase: u32,
}

fn init_extra_table(num_states: u32, freqs: &[u16], vbits: &[u8], table: &mut [ExtraEntry]) {
    let mut vbase: u32 = 0;
    let mut t = 0usize;
    for (i, &f) in freqs.iter().enumerate() {
        let mut f = f as u32;
        let extra = vbits[i] as u32;
        if f != 0 {
            let mut k = count_zero_bits(f, num_states);
            let j0 = ((2 * num_states) >> k) - f;
            let mut j = 0;
            loop {
                table[t] = ExtraEntry {
                    total_bits: (k + extra) as u8,
                    extra_bits: extra as u8,
                    delta: (((f + j) << k).wrapping_sub(num_states)) as u16,
                    vbase,
                };
                t += 1;
                j += 1;
                if j >= j0 {
                    break;
                }
            }
            f -= j0;
            k = k.wrapping_sub(1);
            for j in 0..f {
                table[t] = ExtraEntry {
                    total_bits: (k.wrapping_add(extra)) as u8,
                    extra_bits: extra as u8,
                    delta: (j.wrapping_shl(k)) as u16,
                    vbase,
                };
                t += 1;
            }
        }
        vbase += 1u32 << extra;
    }
}

#[inline(always)]
fn mask31(x: u32, n: u32) -> u32 {
    x & ((1u32 << n) - 1)
}

/// Backward bit reader over `buf` (which starts with `PAD` zero bytes before the payload).
struct BitIn<'a> {
    buf: &'a [u8],
    pos: usize,
    accum: u32,
    num_bits: u32,
}

const PAD: usize = 16;
const BUF_CHECK: usize = PAD - 4;

impl<'a> BitIn<'a> {
    /// FseInStream_Init. `n` in [-7, 0].
    fn new(buf: &'a [u8], n: i32) -> Option<Self> {
        let mut pos = buf.len() - 4;
        let mut accum = get_u32(buf, pos);
        let num_bits;
        if n != 0 {
            num_bits = (n + 32) as u32;
            if (accum >> num_bits) != 0 {
                return None;
            }
        } else {
            pos += 1;
            accum >>= 8;
            num_bits = 24;
        }
        Some(BitIn { buf, pos, accum, num_bits })
    }

    #[inline(always)]
    fn flush(&mut self) -> bool {
        let nbits = (31 - self.num_bits) & !7u32;
        if nbits != 0 {
            let back = (nbits >> 3) as usize;
            if self.pos < BUF_CHECK + back {
                return false;
            }
            self.pos -= back;
            let v = get_u32(self.buf, self.pos);
            self.accum = (self.accum << nbits) | mask31(v, nbits);
            self.num_bits += nbits;
        }
        true
    }

    #[inline(always)]
    fn pull(&mut self, n: u32) -> u32 {
        debug_assert!(n <= self.num_bits);
        self.num_bits -= n;
        let v = self.accum >> self.num_bits;
        self.accum = mask31(self.accum, self.num_bits);
        v
    }

    #[inline(always)]
    fn decode_extra(&mut self, state: &mut u32, table: &[ExtraEntry]) -> u32 {
        let e = table[*state as usize & (table.len() - 1)];
        let v = self.pull(e.total_bits as u32);
        let eb = e.extra_bits as u32;
        *state = e.delta as u32 + (v >> eb);
        e.vbase + mask31(v, eb)
    }
}

/// Scratch buffers kept across blocks.
#[derive(Default)]
struct Scratch {
    literals: Vec<u8>,
    buffer: Vec<u8>,
}

/// Simple sequential input with a counter (CInBuffer).
trait ByteSource {
    /// Reads up to `buf.len()` bytes; returns count read (ReadBytes).
    fn read_bytes(&mut self, buf: &mut [u8]) -> Result<usize>;
    /// Bytes consumed so far (GetProcessedSize).
    fn processed(&self) -> u64;
}

struct SliceSource<'a> {
    data: &'a [u8],
    pos: usize,
}
impl ByteSource for SliceSource<'_> {
    #[inline]
    fn read_bytes(&mut self, buf: &mut [u8]) -> Result<usize> {
        let n = buf.len().min(self.data.len() - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
    fn processed(&self) -> u64 {
        self.pos as u64
    }
}

struct ReadSource<'a> {
    input: &'a mut dyn BufRead,
    processed: u64,
}
impl ByteSource for ReadSource<'_> {
    fn read_bytes(&mut self, buf: &mut [u8]) -> Result<usize> {
        let mut done = 0;
        while done < buf.len() {
            let avail = match self.input.fill_buf() {
                Ok(a) => a,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            if avail.is_empty() {
                break;
            }
            let n = avail.len().min(buf.len() - done);
            buf[done..done + n].copy_from_slice(&avail[..n]);
            self.input.consume(n);
            done += n;
        }
        self.processed += done as u64;
        Ok(done)
    }
    fn processed(&self) -> u64 {
        self.processed
    }
}

/// Port of CDecoder::DecodeLzfse.
fn decode_lzfse_block(
    win: &mut Window,
    src: &mut dyn ByteSource,
    scratch: &mut Scratch,
    mut unpack_size: u32,
    version: u8,
) -> Result<()> {
    if version == SIGNATURE_LZFSE_V1 {
        // 7-Zip: "we need examples to test LZFSE-V1 code"
        return Err(SzError::Unsupported("LZFSE-V1".into()));
    }
    let mut temp = [0u8; 24];
    if src.read_bytes(&mut temp)? != 24 {
        return Err(data_err());
    }
    let v = get_u64(&temp, 0);
    let num_literals = (v & 0xFFFFF) as u32;
    let lit_payload_size = ((v >> 20) & 0xFFFFF) as u32;
    let num_matches_total = ((v >> 40) & 0xFFFFF) as u32;
    let literal_bits = ((v >> 60) & 0xF) as i32 - 7;
    if literal_bits > 0 {
        return Err(data_err());
    }
    let v = get_u64(&temp, 8);
    let mut lit_state = [
        (v & 0x3FF) as u32,
        ((v >> 10) & 0x3FF) as u32,
        ((v >> 20) & 0x3FF) as u32,
        ((v >> 30) & 0x3FF) as u32,
    ];
    let lmd_payload_size = ((v >> 40) & 0xFFFFF) as u32;
    let lmd_bits = ((v >> 60) & 0xF) as i32 - 7;
    if lmd_bits > 0 {
        return Err(data_err());
    }
    let v32 = get_u32(&temp, 20);
    let mut l_state = v32 & 0x3FF;
    let mut m_state = (v32 >> 10) & 0x3FF;
    let mut d_state = (v32 >> 20) & 0xFFF;
    let mut header_size = get_u32(&temp, 16);
    const PRE: u32 = 8;
    if header_size <= PRE + 24 {
        return Err(data_err());
    }
    header_size -= PRE + 24;

    // ---- frequency tables ----
    let mut freqs = [0u16; NUM_SYMBOLS];
    {
        const NUM_BITS_TABLE: [u8; 32] =
            [2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14, 2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14];
        const VALUE_TABLE: [u8; 32] =
            [0, 2, 1, 4, 0, 3, 1, 8, 0, 2, 1, 5, 0, 3, 1, 24, 0, 2, 1, 6, 0, 3, 1, 8, 0, 2, 1, 7, 0, 3, 1, 24];
        // read the whole header at once (sizes are bounded: header_size <= 2^32, but valid
        // headers are < 1 KiB; read lazily in chunks to avoid huge allocations)
        let mut hdr = vec![0u8; (header_size as usize).min(4096)];
        let mut hdr_len = 0usize;
        let mut hdr_pos = 0usize;
        let mut accum: u32 = 0;
        let mut num_bits: u32 = 0;
        for f_out in freqs.iter_mut() {
            while num_bits <= 14 && header_size != 0 {
                if hdr_pos == hdr_len {
                    let want = (header_size as usize).min(hdr.len());
                    hdr_len = src.read_bytes(&mut hdr[..want])?;
                    hdr_pos = 0;
                    if hdr_len == 0 {
                        return Err(data_err());
                    }
                }
                accum |= (hdr[hdr_pos] as u32) << num_bits;
                hdr_pos += 1;
                num_bits += 8;
                header_size -= 1;
            }
            let b = (accum & 31) as usize;
            let n = NUM_BITS_TABLE[b] as u32;
            if num_bits < n {
                return Err(data_err());
            }
            num_bits -= n;
            let mut f = VALUE_TABLE[b] as u32;
            if n >= 8 {
                f += (accum >> 4) & (0x3ff >> (14 - n));
            }
            accum >>= n;
            *f_out = f as u16;
        }
        if num_bits >= 8 || header_size != 0 {
            return Err(data_err());
        }
    }

    if num_literals > LITERALS_PER_BLOCK
        || (num_literals & 3) != 0
        || num_matches_total > MATCHES_PER_BLOCK
        || lit_state.iter().any(|&s| s as usize >= NUM_LIT_STATES)
        || l_state as usize >= NUM_L_STATES
        || m_state as usize >= NUM_M_STATES
        || d_state as usize >= NUM_D_STATES
    {
        return Err(data_err());
    }
    let (freqs_l, rest) = freqs.split_at(NUM_L_SYMBOLS);
    let (freqs_m, rest) = rest.split_at(NUM_M_SYMBOLS);
    let (freqs_d, freqs_lit) = rest.split_at(NUM_D_SYMBOLS);
    let sum = |f: &[u16]| f.iter().map(|&x| x as u32).sum::<u32>();
    if sum(freqs_l) != NUM_L_STATES as u32
        || sum(freqs_m) != NUM_M_STATES as u32
        || sum(freqs_d) != NUM_D_STATES as u32
        || sum(freqs_lit) != NUM_LIT_STATES as u32
    {
        return Err(data_err());
    }

    // ---- literals ----
    scratch.literals.clear();
    scratch.literals.resize(LITERALS_PER_BLOCK as usize + 16, 0);
    {
        let buf = &mut scratch.buffer;
        buf.clear();
        buf.resize(PAD + lit_payload_size as usize, 0);
        if src.read_bytes(&mut buf[PAD..])? != lit_payload_size as usize {
            return Err(data_err());
        }
        let mut lit_decoder = [0u32; NUM_LIT_STATES];
        init_lit_table(freqs_lit, &mut lit_decoder);
        let mut inb = BitIn::new(buf, literal_bits).ok_or_else(data_err)?;
        let lits = &mut scratch.literals[..num_literals as usize];
        for chunk in lits.chunks_exact_mut(4) {
            if !inb.flush() {
                return Err(data_err());
            }
            for k in 0..2 {
                let e = lit_decoder[lit_state[k] as usize & (NUM_LIT_STATES - 1)];
                lit_state[k] = (e >> 16) + inb.pull(e & 0xff);
                chunk[k] = (e >> 8) as u8;
            }
            if !inb.flush() {
                return Err(data_err());
            }
            for k in 2..4 {
                let e = lit_decoder[lit_state[k] as usize & (NUM_LIT_STATES - 1)];
                lit_state[k] = (e >> 16) + inb.pull(e & 0xff);
                chunk[k] = (e >> 8) as u8;
            }
        }
        if (PAD as i64 - inb.pos as i64) * 8 != inb.num_bits as i64 {
            return Err(data_err());
        }
    }

    // ---- LMD ----
    let buf = &mut scratch.buffer;
    buf.clear();
    buf.resize(PAD + lmd_payload_size as usize, 0);
    if src.read_bytes(&mut buf[PAD..])? != lmd_payload_size as usize {
        return Err(data_err());
    }
    let mut l_dec = [ExtraEntry::default(); NUM_L_STATES];
    let mut m_dec = [ExtraEntry::default(); NUM_M_STATES];
    let mut d_dec = [ExtraEntry::default(); NUM_D_STATES];
    init_extra_table(NUM_L_STATES as u32, freqs_l, &K_L_EXTRA, &mut l_dec);
    init_extra_table(NUM_M_STATES as u32, freqs_m, &K_M_EXTRA, &mut m_dec);
    init_extra_table(NUM_D_STATES as u32, freqs_d, &K_D_EXTRA, &mut d_dec);
    let mut inb = BitIn::new(buf, lmd_bits).ok_or_else(data_err)?;

    let lits = &scratch.literals[..num_literals as usize];
    let mut lit_pos = 0usize;
    let mut d: u32 = 0;
    win.buf.reserve(unpack_size as usize);
    for _ in 0..num_matches_total {
        if !inb.flush() {
            return Err(data_err());
        }
        let l = inb.decode_extra(&mut l_state, &l_dec);
        if !inb.flush() {
            return Err(data_err());
        }
        let m = inb.decode_extra(&mut m_state, &m_dec);
        if !inb.flush() {
            return Err(data_err());
        }
        let new_d = inb.decode_extra(&mut d_state, &d_dec);
        if new_d != 0 {
            d = new_d;
        }
        if l != 0 {
            if l as usize > lits.len() - lit_pos {
                return Err(data_err());
            }
            let cur = l.min(unpack_size);
            win.put_bytes(&lits[lit_pos..lit_pos + cur as usize]);
            unpack_size -= cur;
            lit_pos += cur as usize;
            if cur != l {
                return Err(data_err());
            }
        }
        if m != 0 {
            if unpack_size == 0 || d == 0 {
                return Err(data_err());
            }
            let cur = m.min(unpack_size);
            if !win.copy_match(d, cur as usize) {
                return Err(data_err());
            }
            unpack_size -= cur;
            if cur != m {
                return Err(data_err());
            }
        }
    }
    if unpack_size != 0 {
        return Err(data_err());
    }
    // LZFSE encoder writes 8 additional zero bytes before LMD payload
    if (inb.pos as i64 - PAD as i64) * 8 + inb.num_bits as i64 != 64 {
        return Err(data_err());
    }
    if get_u64(buf, PAD) != 0 {
        return Err(data_err());
    }
    Ok(())
}

/// LZFSE (bvx container) / LZVN decoder. Port of NCompress::NLzfse::CDecoder.
#[derive(Default)]
pub struct LzfseDecoder {
    /// Raw LZVN stream mode (HFS decmpfs); requires input and output sizes.
    pub lzvn_mode: bool,
    in_size: Option<u64>,
    in_processed: u64,
    scratch: Scratch,
    window: Vec<u8>,
    pack_buf: Vec<u8>,
}

impl LzfseDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Decoder for a raw LZVN stream (`LzvnMode = true`).
    pub fn new_lzvn() -> Self {
        LzfseDecoder { lzvn_mode: true, ..Self::default() }
    }

    /// Size of the compressed input (inSize of ICompressCoder::Code). Required in LZVN mode;
    /// in LZFSE mode it is checked against the bytes consumed.
    pub fn set_in_size(&mut self, size: Option<u64>) {
        self.in_size = size;
    }

    /// Decodes a whole in-memory stream (`src` is all of the input, i.e. inSize = src.len())
    /// and appends the output to `out`. Earlier contents of `out` are not used as history.
    pub fn decode_slice(&mut self, src: &[u8], out: &mut Vec<u8>, out_size: Option<u64>) -> Result<()> {
        let base = out.len();
        let mut win = Window { buf: out, base, total: 0 };
        let mut source = SliceSource { data: src, pos: 0 };
        if self.lzvn_mode {
            let unpack = out_size.ok_or_else(|| SzError::Unsupported(String::new()))?;
            if unpack > i32::MAX as u32 as u64 || src.len() as u64 > i32::MAX as u32 as u64 {
                return Err(data_err());
            }
            win.buf.reserve(unpack as usize);
            decode_lzvn(&mut win, src, unpack as u32, true)?;
            self.in_processed = src.len() as u64;
            return Ok(());
        }
        let mut pack_buf = std::mem::take(&mut self.pack_buf);
        let r = run_blocks(&mut win, &mut source, &mut self.scratch, &mut pack_buf, out_size, &mut |_, _| Ok(()));
        self.pack_buf = pack_buf;
        r?;
        self.in_processed = source.pos as u64;
        if source.pos != src.len() {
            return Err(data_err());
        }
        if let Some(s) = out_size {
            if win.total != s {
                return Err(data_err());
            }
        }
        Ok(())
    }
}

/// Decodes a raw LZVN stream from memory (HFS / APFS decmpfs chunk), appending exactly
/// `unpack_size` bytes to `out`. Junk after the end marker is allowed (LzvnMode).
pub fn lzvn_decode_slice(src: &[u8], out: &mut Vec<u8>, unpack_size: usize) -> Result<()> {
    LzfseDecoder::new_lzvn().decode_slice(src, out, Some(unpack_size as u64))
}

/// Decodes a `bvx` LZFSE container from memory, appending the output to `out`.
pub fn lzfse_decode_slice(src: &[u8], out: &mut Vec<u8>, out_size: Option<u64>) -> Result<()> {
    LzfseDecoder::new().decode_slice(src, out, out_size)
}

/// The block loop of CDecoder::CodeReal. `on_block(pack_pos, out_total)` is called before each
/// block header (progress / flushing).
fn run_blocks(
    win: &mut Window,
    src: &mut dyn ByteSource,
    scratch: &mut Scratch,
    pack_buf: &mut Vec<u8>,
    out_size: Option<u64>,
    on_block: &mut dyn FnMut(&mut Window, &mut dyn ByteSource) -> Result<()>,
) -> Result<()> {
    loop {
        on_block(win, src)?;
        let mut h = [0u8; 4];
        if src.read_bytes(&mut h)? != 4 {
            return Err(data_err());
        }
        let v = u32::from_le_bytes(h);
        if (v & 0xFF_FFFF) != 0x78_7662 {
            // "bvx"
            return Err(data_err());
        }
        let v = (v >> 24) as u8;
        if v == 0x24 {
            // '$', end of stream
            return Ok(());
        }
        if src.read_bytes(&mut h)? != 4 {
            return Err(data_err());
        }
        let mut unpack_size = u32::from_le_bytes(h);
        let mut cur = unpack_size;
        if let Some(os) = out_size {
            let rem = os.wrapping_sub(win.total);
            if cur as u64 > rem {
                cur = rem as u32;
            }
        }
        unpack_size -= cur;
        match v {
            SIGNATURE_LZFSE_V1 | SIGNATURE_LZFSE_V2 => decode_lzfse_block(win, src, scratch, cur, v)?,
            0x6E => {
                // 'n'
                if src.read_bytes(&mut h)? != 4 {
                    return Err(data_err());
                }
                let pack_size = u32::from_le_bytes(h) as usize;
                // read the block in bounded steps so a corrupt size can't force a huge allocation
                pack_buf.clear();
                let mut rem = pack_size;
                while rem != 0 {
                    let step = rem.min(1 << 20);
                    let old = pack_buf.len();
                    pack_buf.resize(old + step, 0);
                    let got = src.read_bytes(&mut pack_buf[old..])?;
                    pack_buf.truncate(old + got);
                    rem -= got;
                    if got != step {
                        break;
                    }
                }
                win.buf.reserve(cur as usize);
                decode_lzvn(win, pack_buf, cur, false)?;
            }
            0x2D => {
                // '-' uncompressed
                let start = win.buf.len();
                win.buf.resize(start + cur as usize, 0);
                let got = src.read_bytes(&mut win.buf[start..])?;
                win.buf.truncate(start + got);
                win.total += got as u64;
                if got != cur as usize {
                    return Err(data_err());
                }
            }
            _ => return Err(SzError::Unsupported(String::new())),
        }
        if unpack_size != 0 {
            return Err(data_err());
        }
    }
}

/// Flush threshold of the streaming decoder's window.
const FLUSH_SIZE: usize = 4 << 20;

impl Decoder for LzfseDecoder {
    fn decode(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        let mut source = ReadSource { input, processed: 0 };
        let mut wbuf = std::mem::take(&mut self.window);
        wbuf.clear();
        let mut win = Window { buf: &mut wbuf, base: 0, total: 0 };
        let mut flushed = 0usize;
        let res: Result<()>;
        if self.lzvn_mode {
            match (out_size, self.in_size) {
                (Some(unpack), Some(pack)) => {
                    if unpack > i32::MAX as u32 as u64 || pack > i32::MAX as u32 as u64 {
                        res = Err(data_err());
                    } else {
                        let mut pb = std::mem::take(&mut self.pack_buf);
                        pb.clear();
                        pb.resize(pack as usize, 0);
                        let got = source.read_bytes(&mut pb);
                        res = got.and_then(|got| {
                            pb.truncate(got);
                            win.buf.reserve(unpack as usize);
                            decode_lzvn(&mut win, &pb, unpack as u32, true)
                        });
                        self.pack_buf = pb;
                    }
                }
                _ => res = Err(SzError::Unsupported(String::new())),
            }
        } else {
            let mut prev_out = 0u64;
            let mut prev_in = 0u64;
            let mut pack_buf = std::mem::take(&mut self.pack_buf);
            let mut io_err: Option<SzError> = None;
            let r = {
                let out = &mut *output;
                let mut on_block = |w: &mut Window, s: &mut dyn ByteSource| -> Result<()> {
                    if let Some(p) = progress {
                        let pos = w.total;
                        let pack = s.processed();
                        if pos - prev_out >= (1 << 22) || pack - prev_in >= (1 << 22) {
                            p.progress(pack, pos)?;
                            prev_in = pack;
                            prev_out = pos;
                        }
                    }
                    if w.buf.len() - flushed >= FLUSH_SIZE {
                        if let Err(e) = out.write_all(&w.buf[flushed..]) {
                            io_err = Some(e.into());
                            return Err(SzError::Other(String::new()));
                        }
                        let keep = DICT_SIZE as usize;
                        let drop_n = w.buf.len() - keep;
                        w.buf.drain(..drop_n);
                        flushed = keep;
                    }
                    Ok(())
                };
                run_blocks(&mut win, &mut source, &mut self.scratch, &mut pack_buf, out_size, &mut on_block)
            };
            self.pack_buf = pack_buf;
            res = match (r, io_err) {
                (_, Some(e)) => Err(e),
                (r, None) => r,
            };
        }
        // flush (CCoderReleaser flushes even on errors)
        let total = win.total;
        let w = output.write_all(&wbuf[flushed..]);
        self.window = wbuf;
        self.in_processed = source.processed;
        res?;
        w?;
        if (!self.lzvn_mode && self.in_size.is_some_and(|s| s != self.in_processed))
            || out_size.is_some_and(|s| s != total)
        {
            return Err(data_err());
        }
        Ok(())
    }

    fn in_processed(&self) -> Option<u64> {
        Some(self.in_processed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "bvx-" uncompressed block + "bvx$".
    fn raw_block(data: &[u8]) -> Vec<u8> {
        let mut v = b"bvx-".to_vec();
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(data);
        v.extend_from_slice(b"bvx$");
        v
    }

    #[test]
    fn uncompressed_block() {
        let data = b"hello world".to_vec();
        let enc = raw_block(&data);
        let mut out = Vec::new();
        lzfse_decode_slice(&enc, &mut out, None).unwrap();
        assert_eq!(out, data);
        let mut d = LzfseDecoder::new();
        let mut o2 = Vec::new();
        d.decode(&mut &enc[..], &mut o2, Some(data.len() as u64), None).unwrap();
        assert_eq!(o2, data);
    }

    #[test]
    fn lzvn_simple() {
        // small literal "abcd" (0xE4), match L=0 M=3+... using small form: LLMMMDDD DDDDDDDD
        // L=0, M=5 (M-3=2 -> MMM=010), D=4: byte = 00 010 000 = 0x10, next = 4
        let mut s = vec![0xE4, b'a', b'b', b'c', b'd', 0x10, 0x04];
        s.extend_from_slice(&[0x06, 0, 0, 0, 0, 0, 0, 0]);
        let mut out = Vec::new();
        let mut d = LzfseDecoder::new_lzvn();
        d.decode_slice(&s, &mut out, Some(9)).unwrap();
        assert_eq!(out, b"abcdabcda");
        // bvxn container
        let mut c = b"bvxn".to_vec();
        c.extend_from_slice(&9u32.to_le_bytes());
        c.extend_from_slice(&(s.len() as u32).to_le_bytes());
        c.extend_from_slice(&s);
        c.extend_from_slice(b"bvx$");
        let mut out = Vec::new();
        lzfse_decode_slice(&c, &mut out, Some(9)).unwrap();
        assert_eq!(out, b"abcdabcda");
    }

    #[test]
    fn bad_distance() {
        let mut s = vec![0xE1, b'a', 0x10, 0x04];
        s.extend_from_slice(&[0x06, 0, 0, 0, 0, 0, 0, 0]);
        let mut out = Vec::new();
        assert!(LzfseDecoder::new_lzvn().decode_slice(&s, &mut out, Some(6)).is_err());
    }
}
