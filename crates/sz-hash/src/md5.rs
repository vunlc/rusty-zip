//! Port of 7z2606-src/C/Md5.c, Md5.h.

pub const MD5_BLOCK_SIZE: usize = 64;
pub const MD5_DIGEST_SIZE: usize = 16;

macro_rules! f1 {
    ($x:expr, $y:expr, $z:expr) => {
        $z ^ ($x & ($y ^ $z))
    };
}
macro_rules! f2 {
    ($x:expr, $y:expr, $z:expr) => {
        f1!($z, $x, $y)
    };
}
macro_rules! f3 {
    ($x:expr, $y:expr, $z:expr) => {
        $x ^ $y ^ $z
    };
}
macro_rules! f4 {
    ($x:expr, $y:expr, $z:expr) => {
        $y ^ ($x | !$z)
    };
}

macro_rules! r1 {
    ($d:ident, $i:expr, $f:ident, $start:expr, $step:expr, $w:ident, $x:ident, $y:ident, $z:ident, $s:expr, $k:expr) => {
        $w = $w.wrapping_add($d[($start + $step * ($i)) % 16]).wrapping_add($k);
        $w = $w.wrapping_add($f!($x, $y, $z));
        $w = $w.rotate_left($s).wrapping_add($x);
    };
}

macro_rules! r4 {
    ($d:ident, $a:ident,$b:ident,$c:ident,$dd:ident, $i4:expr, $f:ident, $start:expr, $step:expr,
     $s0:expr,$s1:expr,$s2:expr,$s3:expr, $k0:expr,$k1:expr,$k2:expr,$k3:expr) => {
        r1!($d, $i4 * 4, $f, $start, $step, $a, $b, $c, $dd, $s0, $k0);
        r1!($d, $i4 * 4 + 1, $f, $start, $step, $dd, $a, $b, $c, $s1, $k1);
        r1!($d, $i4 * 4 + 2, $f, $start, $step, $c, $dd, $a, $b, $s2, $k2);
        r1!($d, $i4 * 4 + 3, $f, $start, $step, $b, $c, $dd, $a, $s3, $k3);
    };
}

macro_rules! r16 {
    ($d:ident, $a:ident,$b:ident,$c:ident,$dd:ident, $f:ident, $start:expr, $step:expr, $s0:expr,$s1:expr,$s2:expr,$s3:expr,
     $k00:expr,$k01:expr,$k02:expr,$k03:expr, $k10:expr,$k11:expr,$k12:expr,$k13:expr,
     $k20:expr,$k21:expr,$k22:expr,$k23:expr, $k30:expr,$k31:expr,$k32:expr,$k33:expr) => {
        r4!($d, $a, $b, $c, $dd, 0, $f, $start, $step, $s0, $s1, $s2, $s3, $k00, $k01, $k02, $k03);
        r4!($d, $a, $b, $c, $dd, 1, $f, $start, $step, $s0, $s1, $s2, $s3, $k10, $k11, $k12, $k13);
        r4!($d, $a, $b, $c, $dd, 2, $f, $start, $step, $s0, $s1, $s2, $s3, $k20, $k21, $k22, $k23);
        r4!($d, $a, $b, $c, $dd, 3, $f, $start, $step, $s0, $s1, $s2, $s3, $k30, $k31, $k32, $k33);
    };
}

/// `Md5_UpdateBlocks`.
fn md5_update_blocks(state: &mut [u32; 4], data: &[u8]) {
    let [mut a, mut b, mut c, mut d] = *state;
    for block in data.as_chunks::<MD5_BLOCK_SIZE>().0 {
        let mut x = [0u32; 16];
        for (i, w) in x.iter_mut().enumerate() {
            *w = u32::from_le_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        r16!(
            x,
            a,
            b,
            c,
            d,
            f1,
            0,
            1,
            7,
            12,
            17,
            22,
            0xd76aa478u32,
            0xe8c7b756u32,
            0x242070dbu32,
            0xc1bdceeeu32,
            0xf57c0fafu32,
            0x4787c62au32,
            0xa8304613u32,
            0xfd469501u32,
            0x698098d8u32,
            0x8b44f7afu32,
            0xffff5bb1u32,
            0x895cd7beu32,
            0x6b901122u32,
            0xfd987193u32,
            0xa679438eu32,
            0x49b40821u32
        );
        r16!(
            x,
            a,
            b,
            c,
            d,
            f2,
            1,
            5,
            5,
            9,
            14,
            20,
            0xf61e2562u32,
            0xc040b340u32,
            0x265e5a51u32,
            0xe9b6c7aau32,
            0xd62f105du32,
            0x02441453u32,
            0xd8a1e681u32,
            0xe7d3fbc8u32,
            0x21e1cde6u32,
            0xc33707d6u32,
            0xf4d50d87u32,
            0x455a14edu32,
            0xa9e3e905u32,
            0xfcefa3f8u32,
            0x676f02d9u32,
            0x8d2a4c8au32
        );
        r16!(
            x,
            a,
            b,
            c,
            d,
            f3,
            5,
            3,
            4,
            11,
            16,
            23,
            0xfffa3942u32,
            0x8771f681u32,
            0x6d9d6122u32,
            0xfde5380cu32,
            0xa4beea44u32,
            0x4bdecfa9u32,
            0xf6bb4b60u32,
            0xbebfbc70u32,
            0x289b7ec6u32,
            0xeaa127fau32,
            0xd4ef3085u32,
            0x04881d05u32,
            0xd9d4d039u32,
            0xe6db99e5u32,
            0x1fa27cf8u32,
            0xc4ac5665u32
        );
        r16!(
            x,
            a,
            b,
            c,
            d,
            f4,
            0,
            7,
            6,
            10,
            15,
            21,
            0xf4292244u32,
            0x432aff97u32,
            0xab9423a7u32,
            0xfc93a039u32,
            0x655b59c3u32,
            0x8f0ccc92u32,
            0xffeff47du32,
            0x85845dd1u32,
            0x6fa87e4fu32,
            0xfe2ce6e0u32,
            0xa3014314u32,
            0x4e0811a1u32,
            0xf7537e82u32,
            0xbd3af235u32,
            0x2ad7d2bbu32,
            0xeb86d391u32
        );
        a = a.wrapping_add(state[0]);
        b = b.wrapping_add(state[1]);
        c = c.wrapping_add(state[2]);
        d = d.wrapping_add(state[3]);
        *state = [a, b, c, d];
    }
}

/// `CMd5`.
#[derive(Clone, Debug)]
pub struct Md5 {
    count: u64,
    state: [u32; 4],
    buffer: [u8; MD5_BLOCK_SIZE],
}

impl Default for Md5 {
    fn default() -> Self {
        Self::new()
    }
}

impl Md5 {
    /// `Md5_Init`.
    pub fn new() -> Self {
        Md5 { count: 0, state: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476], buffer: [0; MD5_BLOCK_SIZE] }
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// `Md5_Update`.
    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let pos = (self.count as usize) & (MD5_BLOCK_SIZE - 1);
        let num = MD5_BLOCK_SIZE - pos;
        self.count += data.len() as u64;
        if num > data.len() {
            self.buffer[pos..pos + data.len()].copy_from_slice(data);
            return;
        }
        if pos != 0 {
            self.buffer[pos..].copy_from_slice(&data[..num]);
            data = &data[num..];
            let b = self.buffer;
            md5_update_blocks(&mut self.state, &b);
        }
        let full = data.len() & !(MD5_BLOCK_SIZE - 1);
        if full != 0 {
            md5_update_blocks(&mut self.state, &data[..full]);
        }
        let rest = &data[full..];
        self.buffer[..rest.len()].copy_from_slice(rest);
    }

    /// `Md5_Final` (the context is re-initialized afterwards, as in 7-Zip).
    pub fn finalize_reset(&mut self) -> [u8; MD5_DIGEST_SIZE] {
        let mut pos = (self.count as usize) & (MD5_BLOCK_SIZE - 1);
        self.buffer[pos] = 0x80;
        pos += 1;
        if pos > MD5_BLOCK_SIZE - 8 {
            self.buffer[pos..].fill(0);
            let b = self.buffer;
            md5_update_blocks(&mut self.state, &b);
            pos = 0;
        }
        self.buffer[pos..MD5_BLOCK_SIZE - 8].fill(0);
        let num_bits = self.count << 3;
        self.buffer[MD5_BLOCK_SIZE - 8..].copy_from_slice(&num_bits.to_le_bytes());
        let b = self.buffer;
        md5_update_blocks(&mut self.state, &b);
        let mut digest = [0u8; MD5_DIGEST_SIZE];
        for i in 0..4 {
            digest[i * 4..i * 4 + 4].copy_from_slice(&self.state[i].to_le_bytes());
        }
        self.reset();
        digest
    }

    pub fn finalize(mut self) -> [u8; MD5_DIGEST_SIZE] {
        self.finalize_reset()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(d: &[u8]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }
    fn md5(d: &[u8]) -> String {
        let mut m = Md5::new();
        m.update(d);
        hex(&m.finalize())
    }
    #[test]
    fn rfc1321() {
        assert_eq!(md5(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5(b"a"), "0cc175b9c0f1b6a831c399e269772661");
        assert_eq!(md5(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(md5(b"message digest"), "f96b697d7cb7938d525a2f31aaf161d0");
        assert_eq!(
            md5(b"12345678901234567890123456789012345678901234567890123456789012345678901234567890"),
            "57edf4a22be3c955ac49da2e2107b67a"
        );
    }
}
