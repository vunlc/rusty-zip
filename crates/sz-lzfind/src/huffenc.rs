//! Port of 7z2606-src/C/HuffEnc.c (Huffman_Generate).
//!
//! Uses the portable (non-"hi half") variant of the C code: the parent / level field is stored
//! in bits `NUM_BITS..` of each entry. Both C variants produce identical output because only the
//! low `NUM_BITS` bits (symbol index) and the parent field are ever read back.

use crate::sort::heap_sort;

/// Maximum code length supported (Z7_HUFFMAN_LEN_MAX).
pub const HUFFMAN_LEN_MAX: u32 = 16;
/// Maximum allowed sum of frequencies (Z7_HUFFMAN_FREQS_SUM_MAX).
pub const HUFFMAN_FREQS_SUM_MAX: u32 = (1 << 22) - 1;

const K_MAX_LEN: usize = HUFFMAN_LEN_MAX as usize;
const NUM_BITS: u32 = 10;
const MASK: u32 = (1 << NUM_BITS) - 1;
const FREQ_MASK: u32 = !MASK;
const NUM_COUNTERS: usize = 104 * 2;

#[inline(always)]
fn ctr_index(freq: u32) -> usize {
    if freq >= (NUM_COUNTERS - 1) as u32 { NUM_COUNTERS - 1 } else { freq as usize }
}

/// Builds a length-limited Huffman code (port of `Huffman_Generate`).
///
/// * `freqs.len()` is the number of symbols (`2..=1024`), sum of freqs `<= HUFFMAN_FREQS_SUM_MAX`.
/// * `p.len() >= freqs.len()`: on return `p[i]` is the code of symbol `i`.
/// * `lens.len() >= freqs.len()`: on return `lens[i]` is the code length of symbol `i` (0 = unused).
/// * `1 <= max_len <= 16`.
///
/// Output is bit-identical to the C function (including entries for unused symbols).
pub fn huffman_generate(freqs: &[u32], p: &mut [u32], lens: &mut [u8], max_len: u32) {
    let num_symbols = freqs.len();
    assert!(num_symbols >= 1 && num_symbols <= (1 << NUM_BITS));
    assert!(p.len() >= num_symbols && lens.len() >= num_symbols);
    assert!((1..=HUFFMAN_LEN_MAX).contains(&max_len));
    let max_len = max_len as usize;

    let mut counters = [0u32; NUM_COUNTERS];
    let num: usize;
    {
        lens[..num_symbols].fill(0);
        for &f in freqs.iter().rev() {
            counters[ctr_index(f)] += 1;
        }
        let mut n = counters[1];
        counters[1] = 0;
        let mut i = 2;
        while i != NUM_COUNTERS {
            let c0 = counters[i];
            let c1 = counters[i + 1];
            counters[i] = n;
            n += c0;
            counters[i + 1] = n;
            n += c1;
            i += 2;
        }
        counters[0] = n; // freq==0 symbols go to the end of p
        for (i, &f) in freqs.iter().enumerate() {
            let c = &mut counters[ctr_index(f)];
            p[*c as usize] = (i as u32) | (f << NUM_BITS);
            *c += 1;
        }
        let s = counters[NUM_COUNTERS - 2] as usize;
        let e = counters[NUM_COUNTERS - 1] as usize;
        heap_sort(&mut p[s..e]);
        num = n as usize;
    }

    if num <= 2 {
        let mut min_code = 0usize;
        let mut max_code = 1usize;
        if num != 0 {
            max_code = (p[num - 1] & MASK) as usize;
            if num == 2 {
                min_code = (p[0] & MASK) as usize;
                if min_code > max_code {
                    std::mem::swap(&mut min_code, &mut max_code);
                }
            } else if max_code == 0 {
                max_code += 1;
            }
        }
        p[min_code] = 0;
        p[max_code] = 1;
        lens[min_code] = 1;
        lens[max_code] = 1;
        return;
    }

    // lenCounters: in C it aliases the start of `counters`; indices never exceed ~2*log2(1024)+2.
    let mut len_counters = [0u32; 40];
    len_counters[1] = 2; // root node has 2 child leaves at level 1

    {
        // num > 2: the tree has (num - 1) internal nodes; p[num - 2] is the root.
        let mut b: usize;
        let mut n: usize;
        {
            let mut fb = (p[1] & FREQ_MASK).wrapping_add(p[0]);
            let mut f = p[2] & FREQ_MASK;
            let mut pi = 2usize;
            let mut e = 0usize;
            let mut e_hi: u32 = 0;
            n = num;
            b = 0;
            loop {
                let mut sum: u32;
                e += 1;
                e_hi = e_hi.wrapping_add(1 << NUM_BITS);

                // first child
                if fb < f {
                    sum = fb & FREQ_MASK;
                    p[b] = (fb & MASK) | e_hi;
                    b += 1;
                    fb = p[b];
                    if b == e {
                        pi += 1;
                        if pi == n {
                            break;
                        }
                        sum = sum.wrapping_add(f);
                        fb &= MASK;
                        fb |= sum;
                        p[e] = fb;
                        f = p[pi] & FREQ_MASK;
                        continue;
                    }
                } else {
                    pi += 1;
                    if pi == n {
                        p[b] = (fb & MASK) | e_hi;
                        b += 1;
                        break;
                    }
                    sum = f;
                    f = p[pi] & FREQ_MASK;
                }

                // second child
                if fb < f {
                    sum = sum.wrapping_add(fb);
                    sum &= FREQ_MASK;
                    p[b] = (fb & MASK) | e_hi;
                    b += 1;
                    p[e] = (p[e] & MASK) | sum;
                    fb = p[b];
                } else {
                    pi += 1;
                    if pi == n {
                        break;
                    }
                    sum = sum.wrapping_add(f);
                    f = p[pi] & FREQ_MASK;
                    p[e] = (p[e] & MASK) | sum;
                }
            }
        }

        {
            n -= 2;
            p[n] &= MASK; // root node: level 0
            if n != b {
                let mut p1 = n;
                loop {
                    let len = (p[p1] >> NUM_BITS) as usize + 1;
                    p1 -= 1;
                    len_counters[len] -= 2;
                    len_counters[len + 1] += 4;
                    n -= 2;
                    p[n] = (p[n] & MASK) | ((len as u32) << NUM_BITS);
                    p[n + 1] = (p[n + 1] & MASK) | ((len as u32) << NUM_BITS);
                    if n == b {
                        break;
                    }
                }
            }
        }

        if b != 0 {
            loop {
                b -= 1;
                let parent = (p[b] >> NUM_BITS) as usize;
                let mut len = (p[parent] >> NUM_BITS) as usize + 1;
                p[b] = (p[b] & MASK) | ((len as u32) << NUM_BITS);
                if len >= max_len {
                    len = max_len - 1;
                    while len_counters[len] == 0 {
                        len -= 1;
                    }
                }
                len_counters[len] -= 1;
                len_counters[len + 1] += 2;
                if b == 0 {
                    break;
                }
            }
        }
    }

    {
        let mut p2 = 0usize;
        let mut len = max_len;
        loop {
            let k = len_counters[len];
            for _ in 0..k {
                lens[(p[p2] & MASK) as usize] = len as u8;
                p2 += 1;
            }
            len -= 1;
            if len == 0 {
                break;
            }
        }
        let mut codes = [0u32; K_MAX_LEN + 1];
        let mut code = 0u32;
        for len in 0..K_MAX_LEN {
            code = (code.wrapping_add(len_counters[len])) << 1;
            codes[len + 1] = code;
        }
        for i in 0..num_symbols {
            let l = lens[i] as usize;
            let c = codes[l];
            p[i] = c;
            codes[l] = c.wrapping_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(freqs: &[u32], max_len: u32) -> (Vec<u32>, Vec<u8>) {
        let mut p = vec![0u32; freqs.len()];
        let mut lens = vec![0u8; freqs.len()];
        huffman_generate(freqs, &mut p, &mut lens, max_len);
        let used: Vec<usize> = (0..freqs.len()).filter(|&i| lens[i] != 0).collect();
        let nz = freqs.iter().filter(|&&f| f != 0).count();
        if nz >= 2 {
            for i in 0..freqs.len() {
                assert_eq!(freqs[i] != 0, lens[i] != 0, "symbol {i}");
            }
            // Kraft equality
            let kraft: u64 = used.iter().map(|&i| 1u64 << (32 - lens[i] as u32)).sum();
            assert_eq!(kraft, 1u64 << 32, "kraft {freqs:?}");
        }
        for &i in &used {
            assert!(lens[i] as u32 <= max_len);
        }
        // prefix-free canonical codes
        for &i in &used {
            for &j in &used {
                if i != j && lens[i] <= lens[j] {
                    let shift = lens[j] - lens[i];
                    assert_ne!(p[j] >> shift, p[i], "prefix {i} {j}");
                }
            }
            assert!(p[i] < (1 << lens[i]));
        }
        (p, lens)
    }

    #[test]
    fn hand_checked() {
        // classic example
        let (p, l) = check(&[5, 9, 12, 13, 16, 45], 16);
        assert_eq!(l, vec![4, 4, 3, 3, 3, 1]);
        // canonical: len1: sym5=0; len3: syms2,3,4 = 100,101,110; len4: 0,1 = 1110,1111
        assert_eq!(p, vec![0b1110, 0b1111, 0b100, 0b101, 0b110, 0]);

        let (p, l) = check(&[1, 1, 1, 1], 16);
        assert_eq!(l, vec![2, 2, 2, 2]);
        assert_eq!(p, vec![0, 1, 2, 3]);

        let (_, l) = check(&[0, 7, 0, 0], 16);
        assert_eq!(l, vec![1, 1, 0, 0]);
        let (_, l) = check(&[7, 0, 0, 0], 16);
        assert_eq!(l, vec![1, 1, 0, 0]);
        let (_, l) = check(&[0, 0, 3, 9], 16);
        assert_eq!(l, vec![0, 0, 1, 1]);

        // fibonacci forces long codes: limited to max_len
        let fib: Vec<u32> = {
            let mut v = vec![1u32, 1];
            while v.len() < 20 {
                let n = v[v.len() - 1] + v[v.len() - 2];
                v.push(n);
            }
            v
        };
        let (_, l) = check(&fib, 7);
        assert!(l.iter().all(|&x| x <= 7));
        let (_, l) = check(&fib, 16);
        assert_eq!(*l.iter().max().unwrap(), 16);
    }

    #[test]
    fn random_properties() {
        let mut seed = 0xdead_beef_u64;
        let mut rnd = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for iter in 0..3000 {
            let n = 2 + (rnd() % 400) as usize;
            let n = if iter % 10 == 0 { 286 } else { n };
            let maxv = [2u64, 10, 300, 5000, 1 << 13][iter % 5];
            let freqs: Vec<u32> = (0..n)
                .map(|_| if rnd() % 3 == 0 { 0 } else { (rnd() % maxv) as u32 })
                .collect();
            for ml in [7u32, 9, 15, 16] {
                let need = (freqs.iter().filter(|&&f| f != 0).count() as f64).log2().ceil() as u32;
                if need > ml {
                    continue;
                }
                check(&freqs, ml);
            }
        }
    }
}
