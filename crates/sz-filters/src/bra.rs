//! Port of 7z2606-src/C/Bra.c, C/Bra.h, C/BraIA64.c (branch converters for RISC code).
//!
//! Every converter works in place on `data`, starting at virtual program counter `pc`, and
//! returns the number of bytes that were processed (see the comment block in Bra.h: the caller
//! continues from that position, adding it to `pc`). The `ENC` const parameter selects the
//! encoding (relative -> absolute) or decoding (absolute -> relative) direction, like the
//! `encoding` argument of the `Z7_BRANCH_FUNC_MAIN` functions.
//!
//! Index arithmetic replaces the C pointer arithmetic (`BR_PC_INIT` / `BR_PC_GET` with
//! `BR_CONV_USE_OPT_PC_PTR`): `BR_PC_GET` is `pc + p` where `p` is the byte index.

#[inline(always)]
fn get_le32(d: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]])
}
#[inline(always)]
fn set_le32(d: &mut [u8], i: usize, v: u32) {
    d[i..i + 4].copy_from_slice(&v.to_le_bytes());
}
#[inline(always)]
fn get_be32(d: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]])
}
#[inline(always)]
fn set_be32(d: &mut [u8], i: usize, v: u32) {
    d[i..i + 4].copy_from_slice(&v.to_be_bytes());
}
#[inline(always)]
fn get_le16(d: &[u8], i: usize) -> u32 {
    u16::from_le_bytes([d[i], d[i + 1]]) as u32
}
#[inline(always)]
fn set_le16(d: &mut [u8], i: usize, v: u16) {
    d[i..i + 2].copy_from_slice(&v.to_le_bytes());
}

/// BR_CONVERT_VAL
#[inline(always)]
fn conv<const ENC: bool>(v: u32, c: u32) -> u32 {
    if ENC {
        v.wrapping_add(c)
    } else {
        v.wrapping_sub(c)
    }
}

/// z7_BranchConv_ARM64_{Enc,Dec}: BL and ADRP instructions.
pub fn arm64<const ENC: bool>(data: &mut [u8], pc: u32) -> usize {
    const FLAG: u32 = 1 << (24 - 4);
    const MASK: u32 = (1u32 << 24) - (FLAG << 1);
    let size = data.len() & !3;
    // `pc -= 4` because (p) points to the next instruction when BR_PC_GET is evaluated.
    let pc = pc.wrapping_sub(4);
    let mut p = 0usize;
    for chunk in data[..size].chunks_exact_mut(4) {
        p += 4;
        let mut v = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        if (v.wrapping_sub(0x9400_0000) & 0xfc00_0000) == 0 {
            let c = pc.wrapping_add(p as u32) >> 2;
            v = conv::<ENC>(v, c);
            v &= 0x03ff_ffff;
            v |= 0x9400_0000;
            chunk.copy_from_slice(&v.to_le_bytes());
            continue;
        }
        v = v.wrapping_sub(0x9000_0000);
        if (v & 0x9f00_0000) == 0 {
            v = v.wrapping_add(FLAG);
            if v & MASK != 0 {
                continue;
            }
            let mut z = (v & 0xffff_ffe0) | (v >> 26);
            let c = (pc.wrapping_add(p as u32) >> (12 - 3)) & !7u32;
            z = conv::<ENC>(z, c);
            v &= 0x1f;
            v |= 0x9000_0000;
            v |= z << 26;
            v |= 0x00ff_ffe0 & ((z & ((FLAG << 1) - 1)).wrapping_sub(FLAG));
            chunk.copy_from_slice(&v.to_le_bytes());
        }
    }
    size
}

/// z7_BranchConv_ARM_{Enc,Dec}: BL instructions (little-endian ARM).
pub fn arm<const ENC: bool>(data: &mut [u8], pc: u32) -> usize {
    let size = data.len() & !3;
    // ARM: branch offset is relative to +2 instructions; (p) points to next instruction.
    let pc = pc.wrapping_add(8 - 4);
    let mut p = 0usize;
    for chunk in data[..size].chunks_exact_mut(4) {
        p += 4;
        if chunk[3] == 0xeb {
            let mut v = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let c = pc.wrapping_add(p as u32) >> 2;
            v = conv::<ENC>(v, c);
            v &= 0x00ff_ffff;
            v |= 0xeb00_0000;
            chunk.copy_from_slice(&v.to_le_bytes());
        }
    }
    size
}

/// z7_BranchConv_PPC_{Enc,Dec}: big-endian PowerPC "bl".
pub fn ppc<const ENC: bool>(data: &mut [u8], pc: u32) -> usize {
    let size = data.len() & !3;
    let pc = pc.wrapping_sub(4);
    let mut p = 0usize;
    for chunk in data[..size].chunks_exact_mut(4) {
        p += 4;
        let mut v = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        if (v.wrapping_sub(0x4800_0001) & 0xfc00_0003) == 0 {
            let c = pc.wrapping_add(p as u32);
            v = conv::<ENC>(v, c);
            v &= 0x03ff_ffff;
            v |= 0x4800_0000;
            chunk.copy_from_slice(&v.to_be_bytes());
        }
    }
    size
}

/// z7_BranchConv_SPARC_{Enc,Dec}: big-endian SPARC "call" (non-rotate variant of Bra.c).
pub fn sparc<const ENC: bool>(data: &mut [u8], pc: u32) -> usize {
    const FLAG: u32 = 1 << 22;
    let size = data.len() & !3;
    let pc = pc.wrapping_sub(4);
    let mut p = 0usize;
    for chunk in data[..size].chunks_exact_mut(4) {
        p += 4;
        let mut v = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        v = v.wrapping_add(5u32 << 29);
        v ^= 7u32 << 29;
        v = v.wrapping_add(FLAG);
        if (v & 0u32.wrapping_sub(FLAG << 1)) == 0 {
            v <<= 2;
            let c = pc.wrapping_add(p as u32);
            v = conv::<ENC>(v, c);
            v &= (FLAG << 3) - 1;
            v = v.wrapping_sub(FLAG << 2);
            v >>= 2;
            v |= 1u32 << 30;
            chunk.copy_from_slice(&v.to_be_bytes());
        }
    }
    size
}

/// z7_BranchConv_ARMT_{Enc,Dec}: Thumb BL pairs.
pub fn armt<const ENC: bool>(data: &mut [u8], pc: u32) -> usize {
    let mut size = data.len() & !1;
    if size <= 2 {
        return 0;
    }
    size -= 2;
    let lim = size;
    let mut p = 0usize;
    // pc += 4 - 4
    loop {
        let mut b1 = data[p + 1] as u32;
        loop {
            if p >= lim {
                return p;
            }
            let b3 = data[p + 3] as u32;
            p += 2;
            if (b3 & (b1 ^ 8)) >= 0xf8 {
                break;
            }
            if p >= lim {
                return p;
            }
            b1 = data[p + 3] as u32;
            p += 2;
            if (b1 & (b3 ^ 8)) >= 0xf8 {
                break;
            }
        }
        let mut v = (get_le16(data, p - 2) << 11) | (get_le16(data, p) & 0x7ff);
        p += 2;
        let c = pc.wrapping_add(p as u32) >> 1;
        v = conv::<ENC>(v, c);
        set_le16(data, p - 4, (((v >> 11) & 0x7ff) | 0xf000) as u16);
        set_le16(data, p - 2, (v | 0xf800) as u16);
        if p >= lim {
            break;
        }
    }
    p
}

/// z7_BranchConv_IA64_{Enc,Dec}: Itanium bundles.
pub fn ia64<const ENC: bool>(data: &mut [u8], pc: u32) -> usize {
    let size = data.len() & !15;
    let lim = size;
    let mut pc = pc.wrapping_sub(1 << 4);
    pc >>= 4 - 1;
    let mut p = 0usize;
    loop {
        let mut m: u32;
        loop {
            if p == lim {
                return p;
            }
            m = 0x334b_0000u32 >> (data[p] & 0x1e);
            p += 16;
            pc = pc.wrapping_add(1 << 1);
            m &= 3;
            if m != 0 {
                break;
            }
        }
        // p += m * 5 - 20 (negative value is expected here)
        p = p + (m as usize) * 5 - 20;
        loop {
            let t = get_le16(data, p);
            let mut z = get_le32(data, p + 1) >> m;
            p += 5;
            if ((t >> m) & (0x70 << 1)) == 0
                && (z.wrapping_sub(0x500_0000 << 1) & (0xf00_0000 << 1)) == 0
            {
                let mut v = ((0x8f_ffffu32 << 1) | 1) & z;
                z ^= v;
                if ENC {
                    pc &= (0x1f_ffff << 1) | 1;
                    v = v.wrapping_add(pc);
                } else {
                    pc |= !((0x1f_ffffu32 << 1) | 1);
                    v = v.wrapping_sub(pc);
                }
                v &= !(0x60_0000u32 << 1);
                v = v.wrapping_add(0x70_0000 << 1);
                v &= (0x8f_ffff << 1) | 1;
                z |= v;
                z <<= m;
                set_le32(data, p + 1 - 5, z);
            }
            m += 1;
            m &= 3;
            if m == 0 {
                break;
            }
        }
    }
}

const RISCV_INSTR_SIZE: usize = 2;
const RISCV_STEP_1: usize = 4 + RISCV_INSTR_SIZE;
const RISCV_STEP_2: usize = 4;
const RISCV_REG_VAL: u32 = 2 << 7;
const RISCV_CMD_VAL: u32 = 3;
const RISCV_DELTA_7F: u32 = 0x7f;

#[inline(always)]
fn riscv_check_1(v: u32, b: u32) -> bool {
    ((b.wrapping_sub(RISCV_CMD_VAL) ^ (v << 8)) & (0xf8000 + RISCV_CMD_VAL)) == 0
}
#[inline(always)]
fn riscv_check_2(v: u32, r: u32) -> bool {
    (v.wrapping_sub((RISCV_CMD_VAL << 12) | RISCV_REG_VAL | 8) << 18) < (r & 0x1d)
}

/// RISCV_SCAN_LOOP: returns `Some(a)` with `p` at a JAL/AUIPC candidate, `None` when done.
#[inline(always)]
fn riscv_scan(data: &[u8], p: &mut usize, lim: usize) -> Option<u32> {
    loop {
        if *p >= lim {
            return None;
        }
        let a = (get_le16(data, *p) ^ 0x10).wrapping_add(1);
        if (a & 0x77) == 0 {
            return Some(a);
        }
        let a = (get_le16(data, *p + RISCV_INSTR_SIZE) ^ 0x10).wrapping_add(1);
        *p += RISCV_INSTR_SIZE * 2;
        if (a & 0x77) == 0 {
            *p -= RISCV_INSTR_SIZE;
            if *p >= lim {
                return None;
            }
            return Some(a);
        }
    }
}

/// z7_BranchConv_RISCV_Enc.
pub fn riscv_enc(data: &mut [u8], pc: u32) -> usize {
    let mut size = data.len() & !(RISCV_INSTR_SIZE - 1);
    if size <= 6 {
        return 0;
    }
    size -= 6;
    let lim = size;
    let mut p = 0usize;
    loop {
        let Some(scan) = riscv_scan(data, &mut p, lim) else {
            return p;
        };
        let mut v = scan;
        let mut a = get_le32(data, p);
        if (v & 8) == 0 {
            // JAL
            if (v.wrapping_sub(0x100) & 0xd80) != 0 {
                p += RISCV_INSTR_SIZE;
                continue;
            }
            v = ((a & (1u32 << 31)) >> 11)
                | ((a & (0x3ff << 21)) >> 20)
                | ((a & (1 << 20)) >> 9)
                | (a & (0xff << 12));
            v = v.wrapping_add(pc.wrapping_add(p as u32));
            data[p + 1] = (((v >> 13) & 0xf0) | ((a >> 8) & 0xf)) as u8;
            data[p + 2] = (v >> 9) as u8;
            data[p + 3] = (v >> 1) as u8;
            p += 4;
            continue;
        }
        // AUIPC
        if (v & 0xe80) != 0 {
            // (not x0) and (not x2)
            let b = get_le32(data, p + 4);
            if riscv_check_1(v, b) {
                let temp = (b << 12) | (0x17 + RISCV_REG_VAL);
                set_le32(data, p, temp);
                a &= 0xffff_f000;
                a = a.wrapping_add(((b as i32) >> 20) as u32);
                a = a.wrapping_add(pc.wrapping_add(p as u32));
                set_be32(data, p + 4, a);
                p += 8;
            } else {
                p += RISCV_STEP_1;
            }
        } else {
            let mut r = a >> 27;
            if riscv_check_2(v, r) {
                v = get_le32(data, p + 4);
                r = (r << 7).wrapping_add(0x17).wrapping_add(v & 0xffff_f000);
                a = (a >> 12) | (v << 20);
                set_le32(data, p, r);
                set_le32(data, p + 4, a);
                p += 8;
            } else {
                p += RISCV_STEP_2;
            }
        }
    }
}

/// z7_BranchConv_RISCV_Dec.
pub fn riscv_dec(data: &mut [u8], pc: u32) -> usize {
    let mut size = data.len() & !(RISCV_INSTR_SIZE - 1);
    if size <= 6 {
        return 0;
    }
    size -= 6;
    let lim = size;
    let mut p = 0usize;
    loop {
        let Some(scan) = riscv_scan(data, &mut p, lim) else {
            return p;
        };
        let mut a = scan;
        if (a & 8) == 0 {
            // JAL
            a = a.wrapping_sub(0x100 - RISCV_DELTA_7F);
            if (a & 0xd80) != 0 {
                p += RISCV_INSTR_SIZE;
                continue;
            }
            let a_old = (a.wrapping_add(0xef - RISCV_DELTA_7F)) & 0xfff;
            let mut v =
                ((data[p + 3] as u32) << 1) | ((data[p + 2] as u32) << 9) | ((a & 0xf000) << 5);
            v = v.wrapping_sub(pc.wrapping_add(p as u32));
            a = a_old
                | ((v << 11) & (1u32 << 31))
                | ((v << 20) & (0x3ff << 21))
                | ((v << 9) & (1 << 20))
                | (v & (0xff << 12));
            set_le32(data, p, a);
            p += 4;
            continue;
        }
        // AUIPC
        let mut v = a;
        a = get_le32(data, p);
        if (v & 0xe80) == 0 {
            // x0/x2
            let r = a >> 27;
            if riscv_check_2(v, r) {
                let mut b = get_be32(data, p + 4);
                v = a >> 12;
                b = b.wrapping_sub(pc.wrapping_add(p as u32));
                a = (r << 7).wrapping_add(0x17);
                a = a.wrapping_add(b.wrapping_add(0x800) & 0xffff_f000);
                v |= b << 20;
                set_le32(data, p, a);
                set_le32(data, p + 4, v);
                p += 8;
            } else {
                p += RISCV_STEP_2;
            }
        } else {
            let b = get_le32(data, p + 4);
            if !riscv_check_1(v, b) {
                p += RISCV_STEP_1;
            } else {
                v = (a & 0xffff_f000) | (b >> 20);
                a = (b << 12) | (0x17 + RISCV_REG_VAL);
                set_le32(data, p, a);
                set_le32(data, p + 4, v);
                p += 8;
            }
        }
    }
}
