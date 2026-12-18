//! XPRESS Huffman decoder: round trips through a test encoder (literals, short / long matches,
//! all offset classes, long-length escapes) and a differential check of results on corrupted
//! input against a plain, bounds-checked transcription of XpressDecoder.cpp.

use sz_lzx::xpress::{ADDITIONAL_OUTPUT_BUF_SIZE, decode_with_exceed_write};
use sz_testutil::{DataKind, Rng, gen_data};

const NUM_SYMS: usize = 512;

// ------------------------------------------------------------------ test encoder

fn canonical(lens: &[u8]) -> Vec<u32> {
    let mut bl = [0u32; 17];
    for &l in lens {
        bl[l as usize] += 1;
    }
    bl[0] = 0;
    let mut next = [0u32; 17];
    let mut code = 0u32;
    for b in 1..=16 {
        code = (code + bl[b - 1]) << 1;
        next[b] = code;
    }
    lens.iter()
        .map(|&l| {
            if l == 0 {
                0
            } else {
                let c = next[l as usize];
                next[l as usize] += 1;
                c
            }
        })
        .collect()
}

enum Tok {
    Lit(u8),
    Match(u32, u32), // len, offset
}

/// Greedy hash-chain LZ77 parse (offsets up to the chunk size, lengths up to 65535).
#[allow(clippy::needless_range_loop)]
fn lz_parse(data: &[u8]) -> Vec<Tok> {
    let mut toks = Vec::new();
    let mut head = vec![u32::MAX; 1 << 12];
    let mut prev = vec![u32::MAX; data.len()];
    let h = |i: usize| (((data[i] as u32) << 16 | (data[i + 1] as u32) << 8 | data[i + 2] as u32).wrapping_mul(2654435761) >> 20) as usize;
    let mut i = 0;
    while i < data.len() {
        let mut best = (0usize, 0usize);
        if i + 3 <= data.len() {
            let hv = h(i);
            let mut c = head[hv];
            let mut n = 0;
            while c != u32::MAX && n < 16 {
                let cp = c as usize;
                let mut l = 0;
                while i + l < data.len() && data[cp + l] == data[i + l] && l < 65535 {
                    l += 1;
                }
                if l > best.0 {
                    best = (l, i - cp);
                }
                c = prev[cp];
                n += 1;
            }
            prev[i] = head[hv];
            head[hv] = i as u32;
        }
        if best.0 >= 3 {
            for j in i + 1..(i + best.0).min(data.len().saturating_sub(2)) {
                let hv = h(j);
                prev[j] = head[hv];
                head[hv] = j as u32;
            }
            toks.push(Tok::Match(best.0 as u32, best.1 as u32));
            i += best.0;
        } else {
            toks.push(Tok::Lit(data[i]));
            i += 1;
        }
    }
    toks
}

fn sym_of(t: &Tok) -> usize {
    match *t {
        Tok::Lit(b) => b as usize,
        Tok::Match(len, off) => 256 + (((31 - off.leading_zeros()) as usize) << 4) + (len - 3).min(15) as usize,
    }
}

/// Encodes one XPRESS Huffman chunk, placing bit-stream words and length bytes exactly where
/// the decoder reads them.
fn encode(data: &[u8]) -> Vec<u8> {
    let toks = lz_parse(data);
    let mut freqs = vec![0u32; NUM_SYMS];
    for t in &toks {
        freqs[sym_of(t)] += 1;
    }
    freqs[256] += 1;
    let mut p = vec![0u32; NUM_SYMS];
    let mut lens = vec![0u8; NUM_SYMS];
    sz_lzfind::huffman_generate(&freqs, &mut p, &mut lens, 15);
    if lens.iter().filter(|&&l| l != 0).count() < 2 {
        lens.fill(0);
        lens[0] = 1;
        lens[256] = 1;
    }
    let codes = canonical(&lens);
    let mut out: Vec<u8> = (0..256).map(|i| lens[2 * i] | (lens[2 * i + 1] << 4)).collect();
    let mut bits: Vec<u8> = Vec::new();
    let mut wpos: Vec<usize> = vec![0, 2];
    let mut inp = 4usize;
    let mut bit_pos = 0u32;
    let mut extra: Vec<(usize, u8)> = Vec::new();
    let put = |bits: &mut Vec<u8>, wpos: &mut Vec<usize>, inp: &mut usize, bit_pos: &mut u32, v: u32, n: u32| {
        for i in (0..n).rev() {
            bits.push(((v >> i) & 1) as u8);
        }
        *bit_pos += n;
        if *bit_pos > 16 {
            *bit_pos -= 16;
            wpos.push(*inp);
            *inp += 2;
        }
    };
    for t in &toks {
        let s = sym_of(t);
        put(&mut bits, &mut wpos, &mut inp, &mut bit_pos, codes[s], lens[s] as u32);
        if let Tok::Match(len, off) = *t {
            let l = len - 3;
            if l >= 15 {
                if l - 15 < 255 {
                    extra.push((inp, (l - 15) as u8));
                    inp += 1;
                } else {
                    extra.extend_from_slice(&[(inp, 0xFF), (inp + 1, l as u8), (inp + 2, (l >> 8) as u8)]);
                    inp += 3;
                }
            }
            let db = 31 - off.leading_zeros();
            if db != 0 {
                put(&mut bits, &mut wpos, &mut inp, &mut bit_pos, off - (1 << db), db);
            }
        }
    }
    put(&mut bits, &mut wpos, &mut inp, &mut bit_pos, codes[256], lens[256] as u32);
    let mut body = vec![0u8; inp];
    for (j, &wp) in wpos.iter().enumerate() {
        let mut w = 0u16;
        for k in 0..16 {
            w = (w << 1) | bits.get(j * 16 + k).copied().unwrap_or(0) as u16;
        }
        body[wp..wp + 2].copy_from_slice(&w.to_le_bytes());
    }
    for (pos, b) in extra {
        body[pos] = b;
    }
    out.extend_from_slice(&body);
    out
}

// ------------------------------------------------------------------ reference decoder

/// Canonical Huffman decode by brute force: (symbol, length) of the code at the top of `v`.
fn ref_decode_sym(codes: &[(u32, u32)], v: u32) -> Option<(u32, u32)> {
    for len in 1..=15u32 {
        let c = v >> (32 - len);
        if let Some(sym) = codes.iter().position(|&(code, l)| l == len && code == c) {
            return Some((sym as u32, len));
        }
    }
    None
}

/// Straight transcription of `Decode_WithExceedWrite` with checked indexing; `None` = S_FALSE.
fn ref_decode(input: &[u8], out_size: usize) -> Option<Vec<u8>> {
    if input.len() < NUM_SYMS / 2 + 4 {
        return None;
    }
    let mut lens = vec![0u8; NUM_SYMS];
    for i in 0..NUM_SYMS / 2 {
        lens[2 * i] = input[i] & 0xF;
        lens[2 * i + 1] = input[i] >> 4;
    }
    // Build(k_BuildMode_Full): the code must be complete
    let kraft: u64 = lens.iter().filter(|&&l| l != 0).map(|&l| 1u64 << (15 - l)).sum();
    if kraft != 1 << 15 {
        return None;
    }
    let cs = canonical(&lens);
    let codes: Vec<(u32, u32)> = cs.iter().zip(&lens).map(|(&c, &l)| (c, l as u32)).collect();
    let lim = input.len() - 1;
    let mut inp = NUM_SYMS / 2;
    let g16 = |i: usize| u16::from_le_bytes([input[i], input[i + 1]]) as u32;
    let mut value = (g16(inp) << 16) | g16(inp + 2);
    inp += 4;
    let mut bit_pos = 0u32;
    let mut out: Vec<u8> = Vec::with_capacity(out_size);
    macro_rules! norm {
        () => {
            if bit_pos > 16 {
                if inp >= lim {
                    return None;
                }
                bit_pos -= 16;
                value |= g16(inp) << bit_pos;
                inp += 2;
            }
        };
    }
    loop {
        let (sym, nb) = ref_decode_sym(&codes, value)?;
        bit_pos += nb;
        value <<= nb;
        norm!();
        if out.len() >= out_size {
            return (sym == 256 && value == 0 && inp == lim + 1).then_some(out);
        }
        if sym < 256 {
            out.push(sym as u8);
            continue;
        }
        let dist_bits = (sym & 0xFF) >> 4;
        let mut len = sym & 15;
        if len == 15 {
            if inp > lim {
                return None;
            }
            len = input[inp] as u32;
            inp += 1;
            if len == 0xFF {
                if inp >= lim {
                    return None;
                }
                len = g16(inp);
                inp += 2;
            } else {
                len += 15;
            }
        }
        let len = len as usize + 3;
        if len > out_size - out.len() {
            return None;
        }
        let d = if dist_bits == 0 {
            1
        } else {
            let d = (value >> (32 - dist_bits)) + (1 << dist_bits);
            bit_pos += dist_bits;
            value <<= dist_bits;
            norm!();
            d as usize
        };
        if d > out.len() {
            return None;
        }
        for _ in 0..len {
            out.push(out[out.len() - d]);
        }
    }
}

fn decode(input: &[u8], out_size: usize) -> Option<Vec<u8>> {
    let mut out = vec![0u8; out_size + ADDITIONAL_OUTPUT_BUF_SIZE];
    decode_with_exceed_write(input, &mut out, out_size).ok()?;
    out.truncate(out_size);
    Some(out)
}

fn samples() -> Vec<Vec<u8>> {
    let mut v = vec![
        gen_data(DataKind::Text, 1 << 15, 1),
        gen_data(DataKind::Mixed, 1 << 15, 2),
        gen_data(DataKind::Binary, 1 << 15, 3),
        gen_data(DataKind::Random, 20_000, 4),
        vec![7u8; 1 << 15],
        b"ab".repeat(9000),
        b"abc".repeat(7000),
        b"abcdefg".repeat(4000),
        b"0123456789abcdefXYZ".repeat(1500),
        vec![1, 2],
        b"x".to_vec(),
    ];
    // runs with long-length escapes (len - 3 >= 15 + 255) at many offsets
    let mut r = Rng::new(9);
    let mut s = Vec::new();
    while s.len() < 1 << 15 {
        let n = 1 + r.below(40) as usize;
        let start = s.len();
        s.extend((0..n).map(|_| r.below(256) as u8));
        let rep = r.below(700) as usize;
        for i in 0..rep {
            s.push(s[start + i % n]);
        }
    }
    s.truncate(1 << 15);
    v.push(s);
    // geometric byte distribution: code lengths up to 15 bits (long-code path)
    let mut r = Rng::new(10);
    v.push((0..1 << 15).map(|_| (r.next_u64() as u32 | 1 << 30).trailing_zeros() as u8 * 7).collect());
    v
}

#[test]
fn round_trip() {
    for (i, data) in samples().iter().enumerate() {
        let enc = encode(data);
        assert_eq!(ref_decode(&enc, data.len()).as_deref(), Some(&data[..]), "ref sample {i}");
        assert_eq!(decode(&enc, data.len()).as_deref(), Some(&data[..]), "sample {i}");
        // reusable decoder
        let mut d = sz_lzx::XpressDecoder::new();
        let mut out = vec![0u8; data.len() + ADDITIONAL_OUTPUT_BUF_SIZE];
        for _ in 0..2 {
            d.decode(&enc, &mut out, data.len()).unwrap();
            assert!(out[..data.len()] == data[..]);
        }
    }
}

/// Corrupted / truncated / extended input and wrong output sizes: same result as the reference.
#[test]
fn matches_reference_on_bad_input() {
    let mut r = Rng::new(42);
    for (i, data) in samples().iter().enumerate().take(9) {
        let enc = encode(data);
        let n = data.len();
        let mut cases: Vec<(Vec<u8>, usize)> = vec![
            (enc[..enc.len() - 1].to_vec(), n),
            (enc[..enc.len() / 2].to_vec(), n),
            ([&enc[..], &[0, 0]].concat(), n),
            (enc.clone(), n - 1),
            (enc.clone(), n + 1),
        ];
        for _ in 0..40 {
            let mut g = enc.clone();
            let p = 256 + r.below((g.len() - 256) as u64) as usize;
            g[p] ^= 1 << r.below(8);
            cases.push((g, n));
        }
        for (k, (inp, size)) in cases.iter().enumerate() {
            assert_eq!(decode(inp, *size), ref_decode(inp, *size), "sample {i} case {k}");
        }
    }
}
