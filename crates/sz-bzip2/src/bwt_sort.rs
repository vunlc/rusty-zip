//! Port of 7z2606-src/C/BwtSort.c (BWT block sorting, without BLOCK_SORT_EXTERNAL_FLAGS and
//! without BLOCK_SORT_USE_HEAP_SORT, as 7-Zip is built).
//!
//! The order of equal rotations (periodic blocks) decides the stored origPtr, so the algorithm
//! is ported exactly. `HeapSort` from Sort.c is replaced by `sort_unstable`: the keys it sorts
//! are `(group << NumRefBits) | index`, all distinct, so any correct sort gives the same order.

const K_NUM_HASH_BYTES: usize = 2;
const K_NUM_HASH_VALUES: usize = 1 << (K_NUM_HASH_BYTES * 8);
const K_NUM_REF_BITS_MAX: u32 = 12;
const BS_TEMP_SIZE: usize = K_NUM_HASH_VALUES;

const K_NUM_BITS_MAX: u32 = 20;
const K_INDEX_MASK: u32 = (1 << K_NUM_BITS_MAX) - 1;
const K_NUM_EXTRA_BITS: u32 = 32 - K_NUM_BITS_MAX;
const K_NUM_EXTRA0_BITS: u32 = K_NUM_EXTRA_BITS - 2;
const K_NUM_EXTRA0_MASK: u32 = (1 << K_NUM_EXTRA0_BITS) - 1;

/// BLOCK_SORT_BUF_SIZE(blockSize): size of the `indices` work buffer.
pub const fn block_sort_buf_size(block_size: usize) -> usize {
    block_size * 2 + (1 << 16)
}

#[inline(always)]
fn set_finished_group_size(p: &mut [u32], i: usize, size: usize) {
    p[i] |= (((size as u32).wrapping_sub(1)) & K_NUM_EXTRA0_MASK) << K_NUM_BITS_MAX;
    if size > (1 << K_NUM_EXTRA0_BITS) {
        p[i] |= 0x4000_0000;
        p[i + 1] |= ((size as u32 - 1) >> K_NUM_EXTRA0_BITS) << K_NUM_BITS_MAX;
    }
}

#[inline(always)]
fn set_group_size(p: &mut [u32], i: usize, size: usize) {
    let size = size - 1;
    if size == 0 {
        return;
    }
    p[i] |= 0x8000_0000 | (((size as u32) & K_NUM_EXTRA0_MASK) << K_NUM_BITS_MAX);
    if size >= (1 << K_NUM_EXTRA0_BITS) {
        p[i] |= 0x4000_0000;
        p[i + 1] |= ((size as u32) >> K_NUM_EXTRA0_BITS) << K_NUM_BITS_MAX;
    }
}

/// Recursive range sort of one group (SortGroup). Returns 1 if there are unsorted groups.
#[allow(clippy::too_many_arguments)]
fn sort_group(
    ind: &mut [u32],
    block_size: usize,
    num_sorted_bytes: usize,
    group_offset: usize,
    group_size: usize,
    num_ref_bits: u32,
    left: usize,
    range: usize,
) -> u32 {
    if group_size <= 1 {
        return 0;
    }
    let gb = block_size + BS_TEMP_SIZE; // Groups base
    let ind2 = group_offset;
    let sp_of = |ind: &[u32], k: usize| -> usize {
        let mut sp = ind[k] as usize + num_sorted_bytes;
        if sp >= block_size {
            sp -= block_size;
        }
        sp
    };

    if group_size <= (1usize << num_ref_bits) && group_size <= range {
        let tb = block_size; // temp base
        {
            let sp = sp_of(ind, ind2);
            let g_prev = ind[gb + sp];
            ind[tb] = g_prev << num_ref_bits;
            let mut g_res = 0u32;
            for j in 1..group_size {
                let sp = sp_of(ind, ind2 + j);
                let g = ind[gb + sp];
                ind[tb + j] = (g << num_ref_bits) | j as u32;
                g_res |= g_prev ^ g;
            }
            if g_res == 0 {
                set_group_size(ind, ind2, group_size);
                return 1;
            }
        }

        ind[tb..tb + group_size].sort_unstable();
        let mask = (1u32 << num_ref_bits) - 1;
        let mut there_are_groups = 0u32;
        let mut group = group_offset;
        let mut cg = ind[tb] >> num_ref_bits;
        ind[tb] = ind[ind2 + (ind[tb] & mask) as usize];
        let mut prev_group_start = 0usize;
        let mut j = 1usize;
        while j < group_size {
            let val = ind[tb + j];
            let cg_cur = val >> num_ref_bits;
            if cg_cur != cg {
                cg = cg_cur;
                group = group_offset + j;
                set_group_size(ind, tb + prev_group_start, j - prev_group_start);
                prev_group_start = j;
            } else {
                there_are_groups = 1;
            }
            let idx = ind[ind2 + (val & mask) as usize];
            ind[tb + j] = idx;
            ind[gb + idx as usize] = group as u32;
            j += 1;
        }
        set_group_size(ind, tb + prev_group_start, j - prev_group_start);
        ind.copy_within(tb..tb + group_size, ind2);
        return there_are_groups;
    }

    // Check that all strings are in one group (cannot sort)
    {
        let sp = sp_of(ind, ind2);
        let group = ind[gb + sp];
        let mut j = 1;
        while j < group_size {
            let sp = sp_of(ind, ind2 + j);
            if ind[gb + sp] != group {
                break;
            }
            j += 1;
        }
        if j == group_size {
            set_group_size(ind, ind2, group_size);
            return 1;
        }
    }

    // ---------- Range Sort ----------
    let mut left = left;
    let mut range = range;
    let mut i: usize;
    let mut mid: usize;
    loop {
        if range <= 1 {
            set_group_size(ind, ind2, group_size);
            return 1;
        }
        mid = left + ((range + 1) >> 1);
        let mut j = group_size;
        i = 0;
        loop {
            let sp = sp_of(ind, ind2 + i);
            if ind[gb + sp] as usize >= mid {
                j -= 1;
                while j > i {
                    let sp = sp_of(ind, ind2 + j);
                    if (ind[gb + sp] as usize) < mid {
                        ind.swap(ind2 + i, ind2 + j);
                        break;
                    }
                    j -= 1;
                }
                if i >= j {
                    break;
                }
            }
            i += 1;
            if i >= j {
                break;
            }
        }
        if i == 0 {
            range -= mid - left;
            left = mid;
        } else if i == group_size {
            range = mid - left;
        } else {
            break;
        }
    }

    for j in i..group_size {
        let idx = ind[ind2 + j] as usize;
        ind[gb + idx] = (group_offset + i) as u32;
    }

    let res = sort_group(ind, block_size, num_sorted_bytes, group_offset, i, num_ref_bits, left, mid - left);
    res | sort_group(
        ind,
        block_size,
        num_sorted_bytes,
        group_offset + i,
        group_size - i,
        num_ref_bits,
        mid,
        range - (mid - left),
    )
}

/// BlockSort: sorts the rotations of `data` (`data.len() > 0`, `<= 1 << 20`).
/// `indices.len() >= block_sort_buf_size(data.len())`. On return `indices[0..len]` holds the
/// sorted rotation start positions. Returns the position of rotation 0 (origPtr).
pub fn block_sort(indices: &mut [u32], data: &[u8]) -> u32 {
    let block_size = data.len();
    debug_assert!(block_size > 0 && block_size <= (1 << K_NUM_BITS_MAX));
    let ind = &mut indices[..block_sort_buf_size(block_size)];
    let cb = block_size; // counters base
    let gb = block_size + BS_TEMP_SIZE; // Groups base

    // Radix-Sort for 2 bytes
    ind[cb..cb + K_NUM_HASH_VALUES].fill(0);
    {
        let counters = &mut ind[cb..cb + K_NUM_HASH_VALUES];
        let mut a = data[block_size - 1] as usize;
        for &b in data {
            let b = b as usize;
            counters[(a << 8) | b] += 1;
            a = b;
        }
        let mut sum = 0u32;
        for c in counters.iter_mut() {
            let gs = *c;
            *c = sum;
            sum += gs;
        }
    }

    {
        let (lo, hi) = ind.split_at_mut(gb);
        let counters = &lo[cb..cb + K_NUM_HASH_VALUES];
        let groups = &mut hi[..block_size];
        for i in 0..block_size - 1 {
            groups[i] = counters[((data[i] as usize) << 8) | data[i + 1] as usize];
        }
        groups[block_size - 1] = counters[((data[block_size - 1] as usize) << 8) | data[0] as usize];
    }

    {
        let (idx, rest) = ind.split_at_mut(cb);
        let counters = &mut rest[..K_NUM_HASH_VALUES];
        for i in 0..block_size {
            let next = if i + 1 < block_size { data[i + 1] } else { data[0] };
            let a = ((data[i] as usize) << 8) | next as usize;
            let c = counters[a];
            idx[c as usize] = i as u32;
            counters[a] = c + 1;
        }
    }

    {
        let mut prev = 0u32;
        for i in 0..K_NUM_HASH_VALUES {
            let ci = ind[cb + i];
            let prev_group_size = ci - prev;
            if prev_group_size == 0 {
                continue;
            }
            set_group_size(ind, prev as usize, prev_group_size as usize);
            prev = ci;
        }
    }

    let mut num_ref_bits: u32 = 0;
    while ((block_size - 1) >> num_ref_bits) != 0 {
        num_ref_bits += 1;
    }
    num_ref_bits = 32 - num_ref_bits;
    if num_ref_bits > K_NUM_REF_BITS_MAX {
        num_ref_bits = K_NUM_REF_BITS_MAX;
    }

    let mut num_sorted_bytes = K_NUM_HASH_BYTES;
    loop {
        let mut finished_group_size = 0usize;
        let mut new_limit = 0usize;
        let mut i = 0usize;
        while i < block_size {
            let mut group_size = ((ind[i] & !0xC000_0000) >> K_NUM_BITS_MAX) as usize;
            {
                let finished_group = (ind[i] & 0x8000_0000) == 0;
                if ind[i] & 0x4000_0000 != 0 {
                    group_size += ((ind[i + 1] >> K_NUM_BITS_MAX) << K_NUM_EXTRA0_BITS) as usize;
                    ind[i + 1] &= K_INDEX_MASK;
                }
                ind[i] &= K_INDEX_MASK;
                group_size += 1;
                if finished_group || group_size == 1 {
                    ind[i - finished_group_size] &= K_INDEX_MASK;
                    if finished_group_size > 1 {
                        ind[i - finished_group_size + 1] &= K_INDEX_MASK;
                    }
                    let new_group_size = group_size + finished_group_size;
                    set_finished_group_size(ind, i - finished_group_size, new_group_size);
                    finished_group_size = new_group_size;
                    i += group_size;
                    continue;
                }
                finished_group_size = 0;
            }

            if num_sorted_bytes >= block_size {
                for j in 0..group_size {
                    let t = i + j;
                    let idx = ind[t] as usize;
                    ind[gb + idx] = t as u32;
                }
            } else if sort_group(ind, block_size, num_sorted_bytes, i, group_size, num_ref_bits, 0, block_size) != 0
            {
                new_limit = i + group_size;
            }
            i += group_size;
        }
        if new_limit == 0 {
            break;
        }
        num_sorted_bytes <<= 1;
    }

    let mut i = 0usize;
    while i < block_size {
        let mut group_size = ((ind[i] & !0xC000_0000) >> K_NUM_BITS_MAX) as usize;
        if ind[i] & 0x4000_0000 != 0 {
            group_size += ((ind[i + 1] >> K_NUM_BITS_MAX) << K_NUM_EXTRA0_BITS) as usize;
            ind[i + 1] &= K_INDEX_MASK;
        }
        ind[i] &= K_INDEX_MASK;
        group_size += 1;
        i += group_size;
    }
    ind[gb]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn naive(data: &[u8]) -> Vec<u32> {
        let n = data.len();
        let mut v: Vec<u32> = (0..n as u32).collect();
        v.sort_by(|&a, &b| {
            for k in 0..n {
                let x = data[(a as usize + k) % n];
                let y = data[(b as usize + k) % n];
                if x != y {
                    return x.cmp(&y);
                }
            }
            std::cmp::Ordering::Equal
        });
        v
    }

    #[test]
    fn matches_naive_bwt() {
        let mut rng = sz_testutil::Rng::new(3);
        for n in [1usize, 2, 3, 5, 17, 100, 1000, 5000] {
            for alpha in [1u64, 2, 4, 256] {
                let data: Vec<u8> = (0..n).map(|_| rng.below(alpha) as u8).collect();
                let mut ind = vec![0u32; block_sort_buf_size(n)];
                let orig = block_sort(&mut ind, &data);
                let nv = naive(&data);
                // last column must match; orig_ptr must point to a rotation equal to rotation 0
                let bwt = |v: &[u32]| -> Vec<u8> { v.iter().map(|&i| data[(i as usize + n - 1) % n]).collect() };
                assert_eq!(bwt(&ind[..n]), bwt(&nv), "n={n} alpha={alpha}");
                let r0: Vec<u8> = (0..n).map(|k| data[k % n]).collect();
                let ro: Vec<u8> = (0..n).map(|k| data[(ind[orig as usize] as usize + k) % n]).collect();
                assert_eq!(r0, ro);
                assert_eq!(ind[orig as usize], 0);
            }
        }
    }
}
