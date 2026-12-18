//! Test helpers: CRC32, a minimal zip writer, LSB/MSB-first bit writers and test-only encoders
//! for Shrink and Implode (7-Zip cannot create these methods).

#![allow(dead_code)]

use std::collections::HashMap;

pub fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, t) in table.iter_mut().enumerate() {
        let mut r = i as u32;
        for _ in 0..8 {
            r = if r & 1 != 0 { (r >> 1) ^ 0xEDB8_8320 } else { r >> 1 };
        }
        *t = r;
    }
    let mut c = !0u32;
    for &b in data {
        c = table[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    !c
}

/// Builds a zip archive with a single stored entry using `method` and general purpose `flags`.
pub fn make_zip(name: &str, method: u16, flags: u16, packed: &[u8], original: &[u8]) -> Vec<u8> {
    let crc = crc32(original);
    let mut z = Vec::new();
    let put16 = |z: &mut Vec<u8>, v: u16| z.extend_from_slice(&v.to_le_bytes());
    let put32 = |z: &mut Vec<u8>, v: u32| z.extend_from_slice(&v.to_le_bytes());
    // local header
    put32(&mut z, 0x0403_4b50);
    put16(&mut z, 10);
    put16(&mut z, flags);
    put16(&mut z, method);
    put16(&mut z, 0);
    put16(&mut z, 0x21);
    put32(&mut z, crc);
    put32(&mut z, packed.len() as u32);
    put32(&mut z, original.len() as u32);
    put16(&mut z, name.len() as u16);
    put16(&mut z, 0);
    z.extend_from_slice(name.as_bytes());
    z.extend_from_slice(packed);
    let cd_start = z.len();
    put32(&mut z, 0x0201_4b50);
    put16(&mut z, 10);
    put16(&mut z, 10);
    put16(&mut z, flags);
    put16(&mut z, method);
    put16(&mut z, 0);
    put16(&mut z, 0x21);
    put32(&mut z, crc);
    put32(&mut z, packed.len() as u32);
    put32(&mut z, original.len() as u32);
    put16(&mut z, name.len() as u16);
    put16(&mut z, 0);
    put16(&mut z, 0);
    put16(&mut z, 0);
    put16(&mut z, 0);
    put32(&mut z, 0);
    put32(&mut z, 0);
    z.extend_from_slice(name.as_bytes());
    let cd_size = z.len() - cd_start;
    put32(&mut z, 0x0605_4b50);
    put16(&mut z, 0);
    put16(&mut z, 0);
    put16(&mut z, 1);
    put16(&mut z, 1);
    put32(&mut z, cd_size as u32);
    put32(&mut z, cd_start as u32);
    put16(&mut z, 0);
    z
}

/// Extracts the single entry of `archive` with reference 7zz (`e -so`). `None` if 7zz is absent.
pub fn extract_with_7zz(archive: &[u8], ext: &str, tag: &str) -> Option<(bool, Vec<u8>)> {
    let exe = sz_testutil::reference_7zz()?;
    let dir = std::env::temp_dir().join(format!("sz-implode-test-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("a.{ext}"));
    std::fs::write(&path, archive).unwrap();
    let out = std::process::Command::new(exe).arg("e").arg("-so").arg(&path).output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    Some((out.status.success(), out.stdout))
}

/// LSB-first bit writer (zip / deflate order).
#[derive(Default)]
pub struct BitWriterL {
    pub out: Vec<u8>,
    cur: u32,
    n: u32,
}

impl BitWriterL {
    pub fn write(&mut self, v: u32, bits: u32) {
        for i in 0..bits {
            self.cur |= ((v >> i) & 1) << self.n;
            self.n += 1;
            if self.n == 8 {
                self.out.push(self.cur as u8);
                self.cur = 0;
                self.n = 0;
            }
        }
    }
    /// Writes `code` of `len` bits, most significant bit first.
    pub fn write_msb_first(&mut self, code: u32, len: u32) {
        for i in (0..len).rev() {
            self.write((code >> i) & 1, 1);
        }
    }
    pub fn finish(mut self) -> Vec<u8> {
        if self.n > 0 {
            self.out.push(self.cur as u8);
        }
        self.out
    }
}

/// MSB-first bit writer.
#[derive(Default)]
pub struct BitWriterM {
    pub out: Vec<u8>,
    cur: u32,
    n: u32,
}

impl BitWriterM {
    pub fn write(&mut self, v: u32, bits: u32) {
        for i in (0..bits).rev() {
            self.cur = (self.cur << 1) | ((v >> i) & 1);
            self.n += 1;
            if self.n == 8 {
                self.out.push(self.cur as u8);
                self.cur = 0;
                self.n = 0;
            }
        }
    }
    pub fn finish(mut self) -> Vec<u8> {
        if self.n > 0 {
            self.out.push((self.cur << (8 - self.n)) as u8);
        }
        self.out
    }
}

// ---------------------------------------------------------------- Shrink (LZW) test encoder

const SHRINK_ITEMS: usize = 8192;
const EMPTY: u16 = 256;

/// Shrink encoder mirroring the decoder's node allocation (including partial clearing).
/// `clear_every`: also force a partial clear every N codes (0 = only when the table is full).
pub fn shrink_encode(data: &[u8], clear_every: usize) -> Vec<u8> {
    let mut w = BitWriterL::default();
    let mut parents = vec![EMPTY; SHRINK_ITEMS];
    let mut valid = vec![false; SHRINK_ITEMS]; // node usable by the encoder
    let mut map: HashMap<(u16, u8), u16> = HashMap::new();
    let mut key_of: Vec<Option<(u16, u8)>> = vec![None; SHRINK_ITEMS];
    let mut num_bits = 9u32;
    let mut head = 256usize;
    let mut last: Option<u16> = None;
    let mut pos = 0usize;
    let mut codes_emitted = 0usize;

    let emit = |w: &mut BitWriterL, num_bits: &mut u32, code: u32| {
        while code >= (1 << *num_bits) {
            w.write(256, *num_bits);
            w.write(1, *num_bits);
            *num_bits += 1;
        }
        w.write(code, *num_bits);
    };

    while pos < data.len() {
        if let Some(l) = last {
            let free_slot = |parents: &Vec<u16>, head: usize| -> Option<usize> {
                let mut h = head;
                while h < SHRINK_ITEMS {
                    h += 1;
                    if parents[h - 1] == EMPTY {
                        return Some(h);
                    }
                }
                None
            };
            let force = clear_every != 0 && codes_emitted % clear_every == 0;
            if free_slot(&parents, head).is_none() || force {
                // partial clear: 256, 2
                emit(&mut w, &mut num_bits, 256);
                w.write(2, num_bits);
                let mut is_parent = vec![false; SHRINK_ITEMS];
                for i in 257..SHRINK_ITEMS {
                    is_parent[parents[i] as usize] = true;
                }
                for i in 257..SHRINK_ITEMS {
                    if !is_parent[i] {
                        parents[i] = EMPTY;
                        valid[i] = false;
                        if let Some(k) = key_of[i].take() {
                            map.remove(&k);
                        }
                    }
                }
                head = 257;
            }
            let (code, len) = longest(&map, data, pos);
            head = free_slot(&parents, head).expect("no free node after clear");
            // decoder: parents[head-1] = lastSym; suffix = first char of current word
            let slot = head - 1;
            if let Some(k) = key_of[slot].take() {
                map.remove(&k);
            }
            parents[slot] = l;
            valid[slot] = false;
            let parent_ok = (l as usize) < 256 || valid[l as usize];
            if parent_ok && slot != l as usize {
                let key = (l, data[pos]);
                if let std::collections::hash_map::Entry::Vacant(e) = map.entry(key) {
                    e.insert(slot as u16);
                    key_of[slot] = Some(key);
                    valid[slot] = true;
                }
            }
            emit(&mut w, &mut num_bits, code as u32);
            last = Some(code);
            pos += len;
        } else {
            head = 257; // first symbol: decoder sets parents[256] = 256, head = 257
            parents[256] = 256;
            let (code, len) = longest(&map, data, pos);
            emit(&mut w, &mut num_bits, code as u32);
            last = Some(code);
            pos += len;
        }
        codes_emitted += 1;
    }
    w.finish()
}

fn longest(map: &HashMap<(u16, u8), u16>, data: &[u8], pos: usize) -> (u16, usize) {
    let mut code = data[pos] as u16;
    let mut len = 1;
    while pos + len < data.len() {
        match map.get(&(code, data[pos + len])) {
            Some(&c) => {
                code = c;
                len += 1;
            }
            None => break,
        }
    }
    (code, len)
}

// ---------------------------------------------------------------- Implode test encoder

/// Kraft-complete code lengths: start with all lengths `base` (2^base == n) and apply random
/// (l, l, l) -> (l-1, l+1, l+1) transforms.
pub fn random_lengths(n: usize, base: u8, rounds: usize, seed: u64) -> Vec<u8> {
    let mut lens = vec![base; n];
    let mut rng = sz_testutil::Rng::new(seed);
    for _ in 0..rounds {
        let l = 2 + rng.below(13) as u8;
        let idx: Vec<usize> = (0..n).filter(|&i| lens[i] == l).collect();
        if idx.len() < 3 || l + 1 > 16 {
            continue;
        }
        let a = idx[rng.below(idx.len() as u64) as usize];
        let mut b = idx[rng.below(idx.len() as u64) as usize];
        while b == a {
            b = idx[rng.below(idx.len() as u64) as usize];
        }
        let mut c = idx[rng.below(idx.len() as u64) as usize];
        while c == a || c == b {
            c = idx[rng.below(idx.len() as u64) as usize];
        }
        lens[a] = l - 1;
        lens[b] = l + 1;
        lens[c] = l + 1;
    }
    lens
}

/// Codes as the 7-Zip implode decoder assigns them (see CHuffmanDecoder::Build).
pub fn implode_codes(lens: &[u8]) -> Vec<u32> {
    let mut counts = [0u32; 17];
    for &l in lens {
        counts[l as usize] += 1;
    }
    let mut limits = [0u32; 17];
    let mut poses = [0u32; 17];
    let mut start = 1u32 << 16;
    let mut sum = 0;
    for i in 1..=16 {
        start -= counts[i] << (16 - i);
        limits[i] = start;
        poses[i] = sum;
        sum += counts[i];
        counts[i] = sum;
    }
    assert_eq!(start, 0);
    let mut position = vec![0u32; lens.len()];
    for (i, &l) in lens.iter().enumerate() {
        counts[l as usize] -= 1;
        position[i] = counts[l as usize];
    }
    lens.iter()
        .enumerate()
        .map(|(i, &l)| {
            let l = l as usize;
            (limits[l] >> (16 - l)) + (position[i] - poses[l])
        })
        .collect()
}

fn write_tree(out: &mut Vec<u8>, lens: &[u8]) {
    let mut recs = Vec::new();
    let mut i = 0;
    while i < lens.len() {
        let mut rep = 1;
        while i + rep < lens.len() && lens[i + rep] == lens[i] && rep < 16 {
            rep += 1;
        }
        recs.push((((rep - 1) as u8) << 4) | (lens[i] - 1));
        i += rep;
    }
    out.push((recs.len() - 1) as u8);
    out.extend_from_slice(&recs);
}

/// Implode encoder: greedy matching, trees from `random_lengths`.
/// `flags`: bit 1 = 8K dictionary, bit 2 = literal tree. `zero_prefix_match`: emit a match that
/// reaches before the start of the data if the data starts with zeros.
pub fn implode_encode(data: &[u8], flags: u16, seed: u64, zero_prefix_match: bool) -> Vec<u8> {
    let big = flags & 2 != 0;
    let lits_on = flags & 4 != 0;
    let dist_bits = if big { 7 } else { 6 };
    let window = 64usize << dist_bits;
    let min_len = if lits_on { 3 } else { 2 };
    let max_len = min_len + 63 + 255;

    let lit_lens = random_lengths(256, 8, 300, seed);
    let len_lens = random_lengths(64, 6, 80, seed + 1);
    let dist_lens = random_lengths(64, 6, 80, seed + 2);
    let lit_codes = implode_codes(&lit_lens);
    let len_codes = implode_codes(&len_lens);
    let dist_codes = implode_codes(&dist_lens);

    let mut out = Vec::new();
    if lits_on {
        write_tree(&mut out, &lit_lens);
    }
    write_tree(&mut out, &len_lens);
    write_tree(&mut out, &dist_lens);
    let mut w = BitWriterL { out, cur: 0, n: 0 };

    let emit_match = |w: &mut BitWriterL, dist: usize, len: usize| {
        // dist here = (distance - 1)
        w.write(0, 1);
        w.write((dist as u32) & ((1 << dist_bits) - 1), dist_bits);
        let hi = dist >> dist_bits;
        w.write_msb_first(dist_codes[hi], dist_lens[hi] as u32);
        let l = len - min_len;
        if l >= 63 {
            w.write_msb_first(len_codes[63], len_lens[63] as u32);
            w.write((l - 63) as u32, 8);
        } else {
            w.write_msb_first(len_codes[l], len_lens[l] as u32);
        }
    };

    let mut head: HashMap<[u8; 3], Vec<usize>> = HashMap::new();
    let mut pos = 0usize;
    if zero_prefix_match {
        let z = data.iter().take_while(|&&b| b == 0).count().min(max_len);
        if z >= min_len {
            emit_match(&mut w, 100, z);
            pos = z;
        }
    }
    while pos < data.len() {
        let mut best_len = 0;
        let mut best_dist = 0;
        if pos + 3 <= data.len() {
            let key = [data[pos], data[pos + 1], data[pos + 2]];
            if let Some(cands) = head.get(&key) {
                for &c in cands.iter().rev().take(16) {
                    if pos - c > window {
                        break;
                    }
                    let mut l = 0;
                    while pos + l < data.len() && l < max_len && data[c + l] == data[pos + l] {
                        l += 1;
                    }
                    if l > best_len {
                        best_len = l;
                        best_dist = pos - c - 1;
                    }
                }
            }
        }
        let step = if best_len >= min_len.max(3) {
            emit_match(&mut w, best_dist, best_len);
            best_len
        } else {
            w.write(1, 1);
            let b = data[pos] as usize;
            if lits_on {
                w.write_msb_first(lit_codes[b], lit_lens[b] as u32);
            } else {
                w.write(b as u32, 8);
            }
            1
        };
        for p in pos..pos + step {
            if p + 3 <= data.len() {
                head.entry([data[p], data[p + 1], data[p + 2]]).or_default().push(p);
            }
        }
        pos += step;
    }
    w.finish()
}

// ---------------------------------------------------------------- LZH / ARJ test encoders

/// Huffman code lengths (max 16) for `freqs`; symbols with freq 0 get length 0.
/// Requires at least 2 used symbols. The result is a complete prefix code.
pub fn huff_lengths(freqs: &[u32], max_len: u8) -> Vec<u8> {
    let mut f: Vec<u64> = freqs.iter().map(|&x| x as u64).collect();
    loop {
        let used: Vec<usize> = (0..f.len()).filter(|&i| f[i] > 0).collect();
        assert!(used.len() >= 2);
        // simple O(n^2) Huffman
        let mut nodes: Vec<(u64, Vec<usize>)> = used.iter().map(|&i| (f[i], vec![i])).collect();
        let mut lens = vec![0u8; f.len()];
        while nodes.len() > 1 {
            nodes.sort_by(|a, b| b.0.cmp(&a.0));
            let a = nodes.pop().unwrap();
            let b = nodes.pop().unwrap();
            let mut syms = a.1;
            syms.extend(b.1);
            for &s in &syms {
                lens[s] += 1;
            }
            nodes.push((a.0 + b.0, syms));
        }
        if lens.iter().all(|&l| l <= max_len) {
            return lens;
        }
        for x in f.iter_mut() {
            if *x > 0 {
                *x = (*x + 1) / 2;
            }
        }
    }
}

/// Canonical MSB-first codes (deflate style) for `lens`.
pub fn canonical_codes(lens: &[u8]) -> Vec<u32> {
    let mut count = [0u32; 33];
    for &l in lens {
        count[l as usize] += 1;
    }
    count[0] = 0;
    let mut next = [0u32; 33];
    let mut code = 0u32;
    for b in 1..33 {
        code = (code + count[b - 1]) << 1;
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

#[derive(Clone, Copy)]
pub enum Tok {
    Lit(u8),
    /// (len, dist - 1)
    Match(u32, u32),
}

/// Greedy LZ77 tokenizer.
pub fn lz_tokens(data: &[u8], window: usize, min_len: usize, max_len: usize, max_dist_m1: usize) -> Vec<Tok> {
    let mut head: HashMap<[u8; 3], Vec<usize>> = HashMap::new();
    let mut toks = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let mut best = (0usize, 0usize);
        if pos + 3 <= data.len() {
            if let Some(c) = head.get(&[data[pos], data[pos + 1], data[pos + 2]]) {
                for &cand in c.iter().rev().take(24) {
                    if pos - cand > window || pos - cand - 1 > max_dist_m1 {
                        break;
                    }
                    let mut l = 0;
                    while pos + l < data.len() && l < max_len && data[cand + l] == data[pos + l] {
                        l += 1;
                    }
                    if l > best.0 {
                        best = (l, pos - cand - 1);
                    }
                }
            }
        }
        let step = if best.0 >= min_len {
            toks.push(Tok::Match(best.0 as u32, best.1 as u32));
            best.0
        } else {
            toks.push(Tok::Lit(data[pos]));
            1
        };
        for p in pos..pos + step {
            if p + 3 <= data.len() {
                head.entry([data[p], data[p + 1], data[p + 2]]).or_default().push(p);
            }
        }
        pos += step;
    }
    toks
}

fn write_pt_len(w: &mut BitWriterM, c: u8) {
    if c < 7 {
        w.write(c as u32, 3);
    } else {
        w.write(7, 3);
        for _ in 7..c {
            w.write(1, 1);
        }
        w.write(0, 1);
    }
}

/// Writes a T or P table (ReadTP format). `lens` with trailing zeros trimmed by the caller.
fn write_tp(w: &mut BitWriterM, lens: &[u8], num_bits: u32, spec: i32) {
    let used = lens.iter().filter(|&&l| l > 0).count();
    if used < 2 {
        let s = lens.iter().position(|&l| l > 0).unwrap_or(0);
        w.write(0, num_bits);
        w.write(s as u32, num_bits);
        return;
    }
    let n = lens.iter().rposition(|&l| l > 0).unwrap() + 1;
    w.write(n as u32, num_bits);
    let mut i = 0;
    while i < n {
        write_pt_len(w, lens[i]);
        i += 1;
        if i as i32 == spec {
            let mut k = 0;
            while k < 3 && i + k < n && lens[i + k] == 0 {
                k += 1;
            }
            w.write(k as u32, 2);
            i += k;
        }
    }
}

const LZH_NC: usize = 510;
const LZH_NT: usize = 19;

/// LZH -lh4-..-lh7- encoder (also ARJ methods 1..3 with dict 26624).
/// `block_tokens`: max tokens per block (tests multiple blocks).
pub fn lzh_encode(data: &[u8], dict_size: usize, block_tokens: usize) -> Vec<u8> {
    let pbit = if dict_size <= (1 << 14) { 4 } else { 5 };
    let np = {
        let mut b = 0;
        while (1usize << b) < dict_size {
            b += 1;
        }
        b + 1
    };
    let toks = lz_tokens(data, dict_size, 3, 256, dict_size - 1);
    let mut w = BitWriterM::default();
    for blk in toks.chunks(block_tokens.max(1)) {
        w.write(blk.len() as u32, 16);
        let mut cf = vec![0u32; LZH_NC];
        let mut pf = vec![0u32; np];
        let pclass = |d: u32| -> usize { if d == 0 { 0 } else { 32 - d.leading_zeros() as usize } };
        for t in blk {
            match *t {
                Tok::Lit(b) => cf[b as usize] += 1,
                Tok::Match(l, d) => {
                    cf[256 + l as usize - 3] += 1;
                    pf[pclass(d)] += 1;
                }
            }
        }
        let c_used = cf.iter().filter(|&&f| f > 0).count();
        let c_lens = if c_used >= 2 { huff_lengths(&cf, 16) } else { vec![0u8; LZH_NC] };
        // T symbols for C lens
        let mut tsyms: Vec<(u8, u32, u32)> = Vec::new(); // (sym, extra, extra_bits)
        if c_used >= 2 {
            let n = c_lens.iter().rposition(|&l| l > 0).unwrap() + 1;
            let mut i = 0;
            while i < n {
                if c_lens[i] == 0 {
                    let mut run = 0;
                    while i + run < n && c_lens[i + run] == 0 {
                        run += 1;
                    }
                    let mut r = run;
                    while r > 0 {
                        if r >= 20 {
                            let k = r.min(531);
                            tsyms.push((2, (k - 20) as u32, 9));
                            r -= k;
                        } else if r >= 3 {
                            let k = r.min(18);
                            tsyms.push((1, (k - 3) as u32, 4));
                            r -= k;
                        } else {
                            tsyms.push((0, 0, 0));
                            r -= 1;
                        }
                    }
                    i += run;
                } else {
                    tsyms.push((c_lens[i] + 2, 0, 0));
                    i += 1;
                }
            }
            let mut tf = vec![0u32; LZH_NT];
            for &(s, _, _) in &tsyms {
                tf[s as usize] += 1;
            }
            let t_used = tf.iter().filter(|&&f| f > 0).count();
            let t_lens = if t_used >= 2 { huff_lengths(&tf, 16) } else { tf.iter().map(|&f| (f > 0) as u8).collect() };
            write_tp(&mut w, &t_lens, 5, 3);
            let t_codes = canonical_codes(&t_lens);
            w.write(n as u32, 9);
            for &(s, e, eb) in &tsyms {
                if t_used >= 2 {
                    w.write(t_codes[s as usize], t_lens[s as usize] as u32);
                }
                if eb > 0 {
                    w.write(e, eb);
                }
            }
        } else {
            // special forms: T table single symbol, C table single symbol
            w.write(0, 5);
            w.write(0, 5);
            let s = cf.iter().position(|&f| f > 0).unwrap();
            w.write(0, 9);
            w.write(s as u32, 9);
        }
        let p_used = pf.iter().filter(|&&f| f > 0).count();
        let p_lens = if p_used >= 2 { huff_lengths(&pf, 16) } else { pf.iter().map(|&f| (f > 0) as u8).collect() };
        write_tp(&mut w, &p_lens, pbit, -1);
        let c_codes = canonical_codes(&c_lens);
        let p_codes = canonical_codes(&p_lens);
        for t in blk {
            let (csym, m) = match *t {
                Tok::Lit(b) => (b as usize, None),
                Tok::Match(l, d) => (256 + l as usize - 3, Some(d)),
            };
            if c_used >= 2 {
                w.write(c_codes[csym], c_lens[csym] as u32);
            }
            if let Some(d) = m {
                let p = pclass(d);
                if p_used >= 2 {
                    w.write(p_codes[p], p_lens[p] as u32);
                }
                if p > 1 {
                    w.write(d - (1 << (p - 1)), (p - 1) as u32);
                }
            }
        }
    }
    w.finish()
}

/// ARJ method 4 encoder.
pub fn arj4_encode(data: &[u8]) -> Vec<u8> {
    let toks = lz_tokens(data, 1 << 15, 3, 256, 15871);
    let mut w = BitWriterM::default();
    for t in toks {
        match t {
            Tok::Lit(b) => {
                w.write(0, 1);
                w.write(b as u32, 8);
            }
            Tok::Match(len, d) => {
                // length: w ones (+ terminating zero if w < 7) then w bits
                let mut wl = 1;
                while wl < 7 && len >= (1 << (wl + 1)) + 1 {
                    wl += 1;
                }
                let base = (1u32 << wl) + 1;
                for _ in 0..wl {
                    w.write(1, 1);
                }
                if wl != 7 {
                    w.write(0, 1);
                }
                w.write(len - base, wl);
                // distance
                let mut wd = 9;
                while wd < 13 && d >= (1 << (wd + 1)) - 512 {
                    wd += 1;
                }
                let dbase = (1u32 << wd) - 512;
                for _ in 9..wd {
                    w.write(1, 1);
                }
                if wd != 13 {
                    w.write(0, 1);
                }
                w.write(d - dbase, wd);
            }
        }
    }
    w.finish()
}

pub fn crc16_lzh(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &b in data {
        crc ^= b as u16;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xA001 } else { crc >> 1 };
        }
    }
    crc
}

/// Level-0 LZH archive with one item.
pub fn make_lzh(method: &str, packed: &[u8], original: &[u8]) -> Vec<u8> {
    let name = b"f.bin";
    let mut h = Vec::new();
    h.extend_from_slice(method.as_bytes());
    h.extend_from_slice(&(packed.len() as u32).to_le_bytes());
    h.extend_from_slice(&(original.len() as u32).to_le_bytes());
    h.extend_from_slice(&0x5021_0000u32.to_le_bytes());
    h.push(0x20);
    h.push(0);
    h.push(name.len() as u8);
    h.extend_from_slice(name);
    h.extend_from_slice(&crc16_lzh(original).to_le_bytes());
    let sum = h.iter().fold(0u8, |a, &b| a.wrapping_add(b));
    let mut out = vec![h.len() as u8, sum];
    out.extend_from_slice(&h);
    out.extend_from_slice(packed);
    out.push(0);
    out
}

fn arj_block(out: &mut Vec<u8>, block: &[u8]) {
    out.extend_from_slice(&[0x60, 0xEA]);
    out.extend_from_slice(&(block.len() as u16).to_le_bytes());
    out.extend_from_slice(block);
    out.extend_from_slice(&crc32(block).to_le_bytes());
    out.extend_from_slice(&[0, 0]); // no extended headers
}

/// ARJ archive with one item compressed with `method` (1..4).
pub fn make_arj(method: u8, packed: &[u8], original: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut main = vec![0u8; 30];
    main[0] = 30;
    main[1] = 11;
    main[2] = 1;
    main[3] = 2; // unix
    main[6] = 2; // archive header
    main.extend_from_slice(b"a.arj\0\0");
    arj_block(&mut out, &main);
    let mut fh = vec![0u8; 30];
    fh[0] = 30;
    fh[1] = 11;
    fh[2] = 1;
    fh[3] = 2;
    fh[5] = method;
    fh[6] = 0; // binary
    fh[8..12].copy_from_slice(&0x5021_0000u32.to_le_bytes());
    fh[12..16].copy_from_slice(&(packed.len() as u32).to_le_bytes());
    fh[16..20].copy_from_slice(&(original.len() as u32).to_le_bytes());
    fh[20..24].copy_from_slice(&crc32(original).to_le_bytes());
    fh[26..28].copy_from_slice(&0o644u16.to_le_bytes());
    fh.extend_from_slice(b"f.bin\0\0");
    arj_block(&mut out, &fh);
    out.extend_from_slice(packed);
    out.extend_from_slice(&[0x60, 0xEA, 0, 0]);
    out
}
