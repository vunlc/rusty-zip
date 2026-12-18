//! Port of 7z2606-src/CPP/7zip/Compress/BZip2Crc.cpp, BZip2Crc.h (big-endian CRC-32,
//! polynomial 0x04C11DB7, as used by bzip2) and CPP/Common/CksumReg.cpp (POSIX `cksum`).

const K_BZIP2_CRC_POLY: u32 = 0x04c1_1db7; // AUTODIN II, Ethernet, & FDDI

const fn gen_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut r = (i as u32) << 24;
        let mut j = 0;
        while j < 8 {
            r = (r << 1) ^ (K_BZIP2_CRC_POLY & 0u32.wrapping_sub(r >> 31));
            j += 1;
        }
        t[i] = r;
        i += 1;
    }
    t
}

/// `CBZip2Crc::Table`.
pub static BZIP2_CRC_TABLE: [u32; 256] = gen_table();

/// `CBZip2Crc`.
#[derive(Clone, Copy, Debug)]
pub struct BZip2Crc {
    value: u32,
}

impl Default for BZip2Crc {
    fn default() -> Self {
        Self::new()
    }
}

impl BZip2Crc {
    /// `CBZip2Crc()` with the default init value 0xFFFFFFFF.
    pub fn new() -> Self {
        BZip2Crc { value: 0xFFFF_FFFF }
    }
    /// `CBZip2Crc(initVal)`.
    pub fn with_init(init_val: u32) -> Self {
        BZip2Crc { value: init_val }
    }
    /// `Init(initVal)`.
    pub fn init(&mut self, init_val: u32) {
        self.value = init_val;
    }
    /// `UpdateByte`.
    #[inline(always)]
    pub fn update_byte(&mut self, b: u8) {
        self.value = BZIP2_CRC_TABLE[((self.value >> 24) ^ b as u32) as usize] ^ (self.value << 8);
    }
    /// Updates with a slice (byte loop, as the bzip2 coder does).
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        let mut v = self.value;
        for &b in data {
            v = BZIP2_CRC_TABLE[((v >> 24) ^ b as u32) as usize] ^ (v << 8);
        }
        self.value = v;
    }
    /// `GetDigest`.
    #[inline]
    pub fn digest(&self) -> u32 {
        self.value ^ 0xFFFF_FFFF
    }
    /// Raw register value.
    pub fn value(&self) -> u32 {
        self.value
    }
}

/// `CBZip2CombinedCrc`.
#[derive(Clone, Copy, Debug, Default)]
pub struct BZip2CombinedCrc {
    value: u32,
}

impl BZip2CombinedCrc {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn init(&mut self) {
        self.value = 0;
    }
    #[inline]
    pub fn update(&mut self, v: u32) {
        self.value = self.value.rotate_left(1) ^ v;
    }
    pub fn digest(&self) -> u32 {
        self.value
    }
}

/// POSIX `cksum` (CKSUM hasher of CksumReg.cpp: BZip2 CRC with init 0 plus the length bytes).
#[derive(Clone, Copy, Debug, Default)]
pub struct Cksum {
    crc: u32,
    size: u64,
}

impl Cksum {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn update(&mut self, data: &[u8]) {
        self.size += data.len() as u64;
        let mut c = BZip2Crc::with_init(self.crc);
        c.update(data);
        self.crc = c.value;
    }
    pub fn digest(&self) -> u32 {
        let mut c = BZip2Crc::with_init(self.crc);
        let mut size = self.size;
        while size != 0 {
            c.update_byte(size as u8);
            size >>= 8;
        }
        c.digest()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn vectors() {
        // CRC-32/BZIP2 check value
        let mut c = BZip2Crc::new();
        c.update(b"123456789");
        assert_eq!(c.digest(), 0xFC89_1918);
        // POSIX cksum check value
        let mut k = Cksum::new();
        k.update(b"123456789");
        assert_eq!(k.digest(), 0x377A_6011);
    }
}
