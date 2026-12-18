//! Port of 7z2606-src/C/Sort.c (HeapSort).
//!
//! `heap_sort64` is the same algorithm applied to `u64` keys (older 7-Zip versions shipped a
//! `HeapSort64`; 26.06 no longer has it, but it is kept for callers that sort 64-bit keys).
//! Sorting integer keys is fully determined by the key order, so the output is identical to the
//! C version for any input.

macro_rules! heap_sort_down {
    ($p:ident, $k:ident, $size:expr, $temp:expr) => {{
        let size = $size;
        let temp = $temp;
        loop {
            let mut s = $k * 2;
            if s >= size {
                if s == size {
                    let n0 = $p[s];
                    $p[$k] = n0;
                    if temp < n0 {
                        $k = s;
                    }
                }
                break;
            }
            let mut n0 = $p[$k * 2];
            let n1 = $p[$k * 2 + 1];
            s += (n0 < n1) as usize;
            // GET_MAX_VAL (cmov variant used on ARM64)
            if n0 < n1 {
                n0 = n1;
            }
            if temp >= n0 {
                break;
            }
            $p[$k] = n0;
            $k = s;
        }
        $p[$k] = temp;
    }};
}

macro_rules! impl_heap_sort {
    ($name:ident, $t:ty) => {
        /// Sorts `p` in ascending order (port of `HeapSort` from C/Sort.c).
        pub fn $name(p: &mut [$t]) {
            let mut size = p.len();
            if size < 2 {
                return;
            }
            if size == 2 {
                let a0 = p[0];
                let a1 = p[1];
                let k = (a1 < a0) as usize;
                p[k] = a0;
                p[k ^ 1] = a1;
                return;
            }
            {
                // stage-1 : O(n)
                size -= 1;
                let mut i = size / 2;
                loop {
                    let temp = p[i];
                    let mut k = i;
                    heap_sort_down!(p, k, size, temp);
                    i -= 1;
                    if i == 0 {
                        break;
                    }
                }
                let temp = p[0];
                let a1 = p[1];
                if temp < a1 {
                    let mut k = 1usize;
                    p[0] = a1;
                    heap_sort_down!(p, k, size, temp);
                }
            }
            if size < 3 {
                let a0 = p[0];
                p[0] = p[2];
                p[2] = a0;
                return;
            }
            if size != 3 {
                // stage-2
                loop {
                    let temp = p[size];
                    let mut k = if p[2] < p[3] { 3 } else { 2 };
                    p[size] = p[0];
                    size -= 1;
                    p[0] = p[1];
                    p[1] = p[k];
                    heap_sort_down!(p, k, size, temp);
                    if size == 3 {
                        break;
                    }
                }
            }
            {
                let a2 = p[2];
                let a3 = p[3];
                let k = (a2 < a3) as usize;
                p[2] = p[1];
                p[3] = p[0];
                p[k] = a3;
                p[k ^ 1] = a2;
            }
        }
    };
}

impl_heap_sort!(heap_sort, u32);
impl_heap_sort!(heap_sort64, u64);

#[cfg(test)]
mod tests {
    use super::*;

    fn rng(seed: &mut u64) -> u64 {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *seed
    }

    #[test]
    fn sorts_all_sizes() {
        let mut seed = 0x1234_5678_9abc_def1u64;
        for n in 0..300usize {
            for modulo in [3u64, 1000, u32::MAX as u64] {
                let v: Vec<u32> = (0..n).map(|_| (rng(&mut seed) % modulo) as u32).collect();
                let mut a = v.clone();
                heap_sort(&mut a);
                let mut b = v.clone();
                b.sort_unstable();
                assert_eq!(a, b, "n={n}");
                let v64: Vec<u64> = (0..n).map(|_| rng(&mut seed) % (modulo << 20)).collect();
                let mut a = v64.clone();
                heap_sort64(&mut a);
                let mut b = v64;
                b.sort_unstable();
                assert_eq!(a, b);
            }
        }
    }
}
