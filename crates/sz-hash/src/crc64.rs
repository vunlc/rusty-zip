//! Port of 7z2606-src/C/XzCrc64.c, 7z2606-src/C/XzCrc64Opt.c (CRC-64/XZ, ECMA-182 reflected
//! polynomial 0xC96C5795D7870F42), 12-table slicing variant (`XzCrc64UpdateT12`).

/// `CRC64_INIT_VAL`.
pub const CRC64_INIT_VAL: u64 = 0xFFFF_FFFF_FFFF_FFFF;
const K_CRC64_POLY: u64 = 0xC96C_5795_D787_0F42;
const NUM_TABLES: usize = 12;

const fn gen_table() -> [u64; 256 * NUM_TABLES] {
    let mut t = [0u64; 256 * NUM_TABLES];
    let mut i = 0;
    while i < 256 {
        let mut r = i as u64;
        let mut j = 0;
        while j < 8 {
            r = (r >> 1) ^ (K_CRC64_POLY & 0u64.wrapping_sub(r & 1));
            j += 1;
        }
        t[i] = r;
        i += 1;
    }
    i = 0;
    while i < 256 * (NUM_TABLES - 1) {
        let r0 = t[i];
        t[i + 256] = t[(r0 & 0xFF) as usize] ^ (r0 >> 8);
        i += 1;
    }
    t
}

/// `g_Crc64Table`.
pub static CRC64_TABLE: [u64; 256 * NUM_TABLES] = gen_table();

#[inline(always)]
fn update_byte(crc: u64, b: u8) -> u64 {
    CRC64_TABLE[((crc ^ b as u64) & 0xFF) as usize] ^ (crc >> 8)
}

#[inline(always)]
fn q32(n: usize, d: u32) -> u64 {
    let t: &[u64; 256 * NUM_TABLES] = &CRC64_TABLE;
    // balanced XOR tree (shorter dependency chain than a linear one)
    (t[(n * 4 + 3) * 0x100 + (d & 0xFF) as usize] ^ t[(n * 4 + 2) * 0x100 + ((d >> 8) & 0xFF) as usize])
        ^ (t[(n * 4 + 1) * 0x100 + ((d >> 16) & 0xFF) as usize] ^ t[(n * 4) * 0x100 + (d >> 24) as usize])
}

#[inline(always)]
fn rd32(p: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([p[i], p[i + 1], p[i + 2], p[i + 3]])
}

/// 7-Zip's `Crc64Update` (raw register; start with [`CRC64_INIT_VAL`], finish with `^ CRC64_INIT_VAL`).
pub fn crc64_update_raw(mut v: u64, data: &[u8]) -> u64 {
    let mut chunks = data.chunks_exact(NUM_TABLES);
    for p in &mut chunks {
        let p: &[u8; NUM_TABLES] = p.try_into().unwrap();
        let v0 = (v as u32) ^ rd32(p, 0);
        let v1 = ((v >> 32) as u32) ^ rd32(p, 4);
        let w = rd32(p, 8);
        v = q32(0, w) ^ (q32(2, v0) ^ q32(1, v1));
    }
    for &b in chunks.remainder() {
        v = update_byte(v, b);
    }
    v
}

/// CRC-64/XZ update with zlib-like semantics: `crc` is a finished CRC (0 for empty input).
#[inline]
pub fn crc64_update(crc: u64, data: &[u8]) -> u64 {
    crc64_update_raw(crc ^ CRC64_INIT_VAL, data) ^ CRC64_INIT_VAL
}

/// `Crc64Calc`.
#[inline]
pub fn crc64_calc(data: &[u8]) -> u64 {
    crc64_update(0, data)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn check_value() {
        assert_eq!(crc64_update(0, b"123456789"), 0x995D_C9BB_DF19_39FA);
        let d: Vec<u8> = (0..5000u32).map(|i| (i * 7 + (i >> 3)) as u8).collect();
        let mut slow = CRC64_INIT_VAL;
        for &b in &d {
            slow = update_byte(slow, b);
        }
        assert_eq!(crc64_update(0, &d), slow ^ CRC64_INIT_VAL);
        assert_eq!(crc64_update(crc64_update(0, &d[..1234]), &d[1234..]), crc64_update(0, &d));
    }
}
