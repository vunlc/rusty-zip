//! Port of 7z2606-src/CPP/7zip/Crypto/Rar20Crypto.cpp, Rar20Crypto.h (RAR 2.0 block cipher,
//! decoding only).

use sz_core::codec::{CryptoFilter, Filter};
use sz_hash::crc32::CRC_TABLE;

const K_NUM_ROUNDS: usize = 32;
const K_BLOCK_SIZE: usize = 16;

static G_INIT_SUBST_TABLE: [u8; 256] = [
    215, 19, 149, 35, 73, 197, 192, 205, 249, 28, 16, 119, 48, 221, 2, 42, 232, 1, 177, 233, 14, 88, 219, 25, 223,
    195, 244, 90, 87, 239, 153, 137, 255, 199, 147, 70, 92, 66, 246, 13, 216, 40, 62, 29, 217, 230, 86, 6, 71, 24,
    171, 196, 101, 113, 218, 123, 93, 91, 163, 178, 202, 67, 44, 235, 107, 250, 75, 234, 49, 167, 125, 211, 83,
    114, 157, 144, 32, 193, 143, 36, 158, 124, 247, 187, 89, 214, 141, 47, 121, 228, 61, 130, 213, 194, 174, 251,
    97, 110, 54, 229, 115, 57, 152, 94, 105, 243, 212, 55, 209, 245, 63, 11, 164, 200, 31, 156, 81, 176, 227, 21,
    76, 99, 139, 188, 127, 17, 248, 51, 207, 120, 189, 210, 8, 226, 41, 72, 183, 203, 135, 165, 166, 60, 98, 7,
    122, 38, 155, 170, 69, 172, 252, 238, 39, 134, 59, 128, 236, 27, 240, 80, 131, 3, 85, 206, 145, 79, 154, 142,
    159, 220, 201, 133, 74, 64, 20, 129, 224, 185, 138, 103, 173, 182, 43, 34, 254, 82, 198, 151, 231, 180, 58, 10,
    118, 26, 102, 12, 50, 132, 22, 191, 136, 111, 162, 179, 45, 4, 148, 108, 161, 56, 78, 126, 242, 222, 15, 175,
    146, 23, 33, 241, 181, 190, 77, 225, 0, 46, 169, 186, 68, 95, 237, 65, 53, 208, 253, 168, 9, 18, 100, 52, 116,
    184, 160, 96, 109, 37, 30, 106, 140, 104, 150, 5, 204, 117, 112, 84,
];

/// `NCrypto::NRar2::CData` + `CDecoder`.
#[derive(Clone)]
pub struct Rar20Decoder {
    subst_table: [u8; 256],
    keys: [u32; 4],
}

impl Default for Rar20Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Rar20Decoder {
    pub fn new() -> Self {
        Rar20Decoder { subst_table: G_INIT_SUBST_TABLE, keys: [0; 4] }
    }

    #[inline(always)]
    fn subst_long(&self, t: u32) -> u32 {
        let s = &self.subst_table;
        s[(t & 255) as usize] as u32
            | ((s[((t >> 8) & 255) as usize] as u32) << 8)
            | ((s[((t >> 16) & 255) as usize] as u32) << 16)
            | ((s[(t >> 24) as usize] as u32) << 24)
    }

    fn update_keys(&mut self, data: &[u8; 16]) {
        for i in (0..16).step_by(4) {
            for j in 0..4 {
                self.keys[j] ^= CRC_TABLE[data[i + j] as usize];
            }
        }
    }

    /// `CData::CryptBlock`.
    fn crypt_block(&mut self, buf: &mut [u8; 16], encrypt: bool) {
        let g = |o: usize| u32::from_le_bytes(buf[o..o + 4].try_into().unwrap());
        let mut a = g(0) ^ self.keys[0];
        let mut b = g(4) ^ self.keys[1];
        let mut c = g(8) ^ self.keys[2];
        let mut d = g(12) ^ self.keys[3];
        let in_buf = *buf;
        for i in 0..K_NUM_ROUNDS {
            let key = self.keys[(if encrypt { i } else { K_NUM_ROUNDS - 1 - i }) & 3];
            let ta = a ^ self.subst_long((c.wrapping_add(d.rotate_left(11))) ^ key);
            let tb = b ^ self.subst_long((d ^ c.rotate_left(17)).wrapping_add(key));
            a = c;
            c = ta;
            b = d;
            d = tb;
        }
        buf[0..4].copy_from_slice(&(c ^ self.keys[0]).to_le_bytes());
        buf[4..8].copy_from_slice(&(d ^ self.keys[1]).to_le_bytes());
        buf[8..12].copy_from_slice(&(a ^ self.keys[2]).to_le_bytes());
        buf[12..16].copy_from_slice(&(b ^ self.keys[3]).to_le_bytes());
        let upd = if encrypt { *buf } else { in_buf };
        self.update_keys(&upd);
    }

    pub fn encrypt_block(&mut self, buf: &mut [u8; 16]) {
        self.crypt_block(buf, true)
    }

    pub fn decrypt_block(&mut self, buf: &mut [u8; 16]) {
        self.crypt_block(buf, false)
    }

    /// `CData::SetPassword`.
    pub fn set_password_bytes(&mut self, data: &[u8]) {
        self.keys = [0xD3A3B879, 0x3F6D12F7, 0x7515A235, 0xA4E7F123];
        let mut psw = [0u8; 128];
        let mut size = data.len();
        if size != 0 {
            if size >= psw.len() {
                size = psw.len() - 1;
            }
            psw[..size].copy_from_slice(&data[..size]);
        }
        self.subst_table = G_INIT_SUBST_TABLE;
        for j in 0..256usize {
            let mut i = 0;
            while i < size {
                let mut n1 = CRC_TABLE[(psw[i] as usize).wrapping_sub(j) & 0xFF] as u8 as usize;
                let n2 = CRC_TABLE[(psw[i + 1] as usize + j) & 0xFF] as u8 as usize;
                let mut k = 1usize;
                while (n1 & 0xFF) != n2 {
                    self.subst_table.swap(n1 & 0xFF, (n1 + i + k) & 0xFF);
                    n1 += 1;
                    k += 1;
                }
                i += 2;
            }
        }
        let mut i = 0;
        while i < size {
            let mut blk: [u8; 16] = psw[i..i + 16].try_into().unwrap();
            self.encrypt_block(&mut blk);
            psw[i..i + 16].copy_from_slice(&blk);
            i += 16;
        }
        psw.fill(0);
    }
}

impl Filter for Rar20Decoder {
    /// `CDecoder::Filter`: whole 16-byte blocks only (returns 0 if fewer than 16 bytes).
    fn filter(&mut self, data: &mut [u8]) -> usize {
        if data.len() < K_BLOCK_SIZE {
            return 0;
        }
        let n = data.len() & !(K_BLOCK_SIZE - 1);
        for blk in data[..n].chunks_exact_mut(K_BLOCK_SIZE) {
            let b: &mut [u8; 16] = blk.try_into().unwrap();
            self.decrypt_block(b);
        }
        n
    }
}

impl CryptoFilter for Rar20Decoder {
    fn set_password(&mut self, password: &[u8]) {
        self.set_password_bytes(password);
    }
}

impl Drop for Rar20Decoder {
    fn drop(&mut self) {
        self.subst_table = [0; 256];
        self.keys = [0; 4];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip() {
        let mut e = Rar20Decoder::new();
        e.set_password(b"test");
        let mut d = Rar20Decoder::new();
        d.set_password(b"test");
        let data: Vec<u8> = (0..64u8).collect();
        let mut ct = data.clone();
        for blk in ct.chunks_exact_mut(16) {
            e.encrypt_block(blk.try_into().unwrap());
        }
        assert_ne!(ct, data);
        assert_eq!(d.filter(&mut ct), 64);
        assert_eq!(ct, data);
    }
}
