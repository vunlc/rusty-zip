//! Port of 7z2606-src/C/Bra86.c (x86 BCJ converter, z7_BranchConvSt_X86_{Enc,Dec}).
//!
//! The C function is written with `goto`s; the labels map to the Rust control flow as follows:
//! `start` = top of the `'start` loop (`continue 'start` after `mask |= 4` is the C `continue`
//! of the `for (;; mask |= 4)` loop), `main_loop` / `a3` = the inner `loop`, `fin` / `fin_p` =
//! the `return`s. Byte positions are indices; `BR_PC_GET` is `pc + p` (pc pre-adjusted by +4).

/// Initial value of the x86 converter state (Z7_BRANCH_CONV_ST_X86_STATE_INIT_VAL).
pub const X86_STATE_INIT: u32 = 0;

/// BR86_NEED_CONV_FOR_MS_BYTE
#[inline(always)]
fn need_conv_ms_byte(b: u32) -> bool {
    (b.wrapping_add(1) & 0xfe) == 0
}

#[inline(always)]
fn conv<const ENC: bool>(v: u32, c: u32) -> u32 {
    if ENC {
        v.wrapping_add(c)
    } else {
        v.wrapping_sub(c)
    }
}

#[inline(always)]
fn ld32(d: &[u8], i: usize) -> u32 {
    debug_assert!(i + 4 <= d.len());
    // SAFETY: every call site guarantees `i + 4 <= d.len()` (positions are bounded by
    // `lim + 3 + 1 == size` as in the C code; see the comments at each use).
    unsafe { u32::from_le_bytes(*(d.as_ptr().add(i) as *const [u8; 4])) }
}

#[inline(always)]
fn st32(d: &mut [u8], i: usize, v: u32) {
    d[i..i + 4].copy_from_slice(&v.to_le_bytes());
}

/// x86 BCJ conversion of `data` starting at virtual address `pc`. `state` carries the
/// "previous e8/e9 bytes" mask between calls. Returns the number of processed bytes.
#[inline(always)]
fn conv_x86<const ENC: bool>(data: &mut [u8], pc: u32, state: &mut u32) -> usize {
    let size = data.len();
    if size < 5 {
        return 0;
    }
    let lim = size - 4;
    let mut mask: u32 = *state;
    // BR_CONV_USE_OPT_PC_PTR: offsets are relative to the next instruction (+4 after operand).
    let pc = pc.wrapping_add(4);
    let mut p = 0usize;

    'start: loop {
        // start:
        if p >= lim {
            *state = mask;
            return p;
        }
        let mut goto_a3;
        {
            // p < lim, so p + 4 <= size - 1 < size: ld32 is in bounds.
            let v = ld32(data, p) ^ 0xe8e8_e8e8;
            p += 4;
            let back;
            if (v & 0xfe) == 0 {
                back = 3;
            } else {
                mask >>= 1;
                if (v & (0xfe << 8)) == 0 {
                    back = 2;
                } else {
                    mask >>= 1;
                    if (v & (0xfe << 16)) == 0 {
                        back = 1;
                    } else {
                        mask = 0;
                        back = 0;
                    }
                }
            }
            if back == 0 {
                goto_a3 = (v & (0xfe << 24)) == 0;
            } else {
                // m0 / m1 / m2
                p -= back;
                if mask == 0 {
                    goto_a3 = true;
                } else {
                    if p > lim {
                        // fin_p
                        *state = mask;
                        return p - 1;
                    }
                    if mask > 4 || mask == 3 {
                        mask >>= 1;
                        mask |= 4;
                        continue 'start;
                    }
                    mask >>= 1;
                    if need_conv_ms_byte(data[p + mask as usize] as u32) {
                        mask |= 4;
                        continue 'start;
                    }
                    // p <= lim: p + 4 <= size.
                    let mut v = ld32(data, p);
                    v = v.wrapping_add(1 << 24);
                    if (v & 0xfe00_0000) != 0 {
                        mask |= 4;
                        continue 'start;
                    }
                    let c = pc.wrapping_add(p as u32);
                    v = conv::<ENC>(v, c);
                    mask <<= 3;
                    if need_conv_ms_byte(v >> mask) {
                        v ^= (0x100u32 << mask).wrapping_sub(1);
                        v = conv::<ENC>(v, c);
                    }
                    mask = 0;
                    v &= (1 << 25) - 1;
                    v = v.wrapping_sub(1 << 24);
                    st32(data, p, v);
                    p += 4;
                    goto_a3 = false;
                }
            }
        }

        loop {
            if !goto_a3 {
                // main_loop:
                if p >= lim {
                    *state = mask;
                    return p;
                }
                loop {
                    // p < lim here: ld32 in bounds.
                    let v = ld32(data, p) ^ 0xe8e8_e8e8;
                    p += 4;
                    if (v & 0xfe) == 0 {
                        p -= 3;
                        break;
                    }
                    if (v & (0xfe << 8)) == 0 {
                        p -= 2;
                        break;
                    }
                    if (v & (0xfe << 16)) == 0 {
                        p -= 1;
                        break;
                    }
                    if (v & (0xfe << 24)) == 0 {
                        break;
                    }
                    if p >= lim {
                        *state = mask;
                        return p;
                    }
                }
            }
            goto_a3 = false;
            // a3:
            if p > lim {
                *state = mask;
                return p - 1;
            }
            // p <= lim: p + 4 <= size.
            let mut v = ld32(data, p);
            v = v.wrapping_add(1 << 24);
            if (v & 0xfe00_0000) != 0 {
                mask |= 4;
                continue 'start;
            }
            let c = pc.wrapping_add(p as u32);
            v = conv::<ENC>(v, c);
            v &= (1 << 25) - 1;
            v = v.wrapping_sub(1 << 24);
            st32(data, p, v);
            p += 4;
        }
    }
}

/// z7_BranchConvSt_X86_Enc
#[inline(never)]
pub fn x86_enc(data: &mut [u8], pc: u32, state: &mut u32) -> usize {
    conv_x86::<true>(data, pc, state)
}

/// z7_BranchConvSt_X86_Dec
#[inline(never)]
pub fn x86_dec(data: &mut [u8], pc: u32, state: &mut u32) -> usize {
    conv_x86::<false>(data, pc, state)
}
