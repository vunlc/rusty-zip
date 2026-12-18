//! Port of 7z2606-src/C/Sha3.c, Sha3.h (Keccak-f[1600], SHA-3 and SHAKE).

pub const SHA3_NUM_STATE_WORDS: usize = 25;
pub const SHA3_256_DIGEST_SIZE: usize = 32;

/// `SHA3_BLOCK_SIZE_FROM_DIGEST_SIZE`.
pub const fn sha3_block_size_from_digest_size(digest_size: usize) -> usize {
    SHA3_NUM_STATE_WORDS * 8 - digest_size * 2
}

static SHA3_K_ARRAY: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

macro_rules! ce {
    ($e:ident, $o:expr, $c0:expr, $c1:expr, $c2:expr, $c3:expr, $c4:expr) => {{
        let (c0, c1, c2, c3, c4) = ($c0, $c1, $c2, $c3, $c4);
        $e[$o] = c0 ^ (!c1 & c2);
        $e[$o + 1] = c1 ^ (!c2 & c3);
        $e[$o + 2] = c2 ^ (!c3 & c4);
        $e[$o + 3] = c3 ^ (!c4 & c0);
        $e[$o + 4] = c4 ^ (!c0 & c1);
    }};
}

/// One Keccak round from `a` into `e` (the CK/CE macro sequence of Sha3.c).
/// Lane `aRC` of 7-Zip (row R in 5..9, column C) is `a[(R-5)*5 + C]` here.
macro_rules! keccak_round {
    ($a:ident, $e:ident, $rc:expr) => {{
        let c0 = $a[0] ^ $a[5] ^ $a[10] ^ $a[15] ^ $a[20];
        let c1 = $a[1] ^ $a[6] ^ $a[11] ^ $a[16] ^ $a[21];
        let c2 = $a[2] ^ $a[7] ^ $a[12] ^ $a[17] ^ $a[22];
        let c3 = $a[3] ^ $a[8] ^ $a[13] ^ $a[18] ^ $a[23];
        let c4 = $a[4] ^ $a[9] ^ $a[14] ^ $a[19] ^ $a[24];
        // D5
        let d0 = c4 ^ c1.rotate_left(1);
        let d1 = c0 ^ c2.rotate_left(1);
        let d2 = c1 ^ c3.rotate_left(1);
        let d3 = c2 ^ c4.rotate_left(1);
        let d4 = c3 ^ c0.rotate_left(1);
        // CK(a50,d0, a61,d1,44, a72,d2,43, a83,d3,21, a94,d4,14) -> e5x
        {
            let c0 = $a[0] ^ d0;
            let c1 = ($a[6] ^ d1).rotate_left(44);
            let c2 = ($a[12] ^ d2).rotate_left(43);
            let c3 = ($a[18] ^ d3).rotate_left(21);
            let c4 = ($a[24] ^ d4).rotate_left(14);
            $e[0] = c0 ^ (!c1 & c2) ^ $rc;
            $e[1] = c1 ^ (!c2 & c3);
            $e[2] = c2 ^ (!c3 & c4);
            $e[3] = c3 ^ (!c4 & c0);
            $e[4] = c4 ^ (!c0 & c1);
        }
        // CE(a53,d3,28, a64,d4,20, a70,d0,3, a81,d1,45, a92,d2,61) -> e6x
        ce!(
            $e,
            5,
            ($a[3] ^ d3).rotate_left(28),
            ($a[9] ^ d4).rotate_left(20),
            ($a[10] ^ d0).rotate_left(3),
            ($a[16] ^ d1).rotate_left(45),
            ($a[22] ^ d2).rotate_left(61)
        );
        // CE(a51,d1,1, a62,d2,6, a73,d3,25, a84,d4,8, a90,d0,18) -> e7x
        ce!(
            $e,
            10,
            ($a[1] ^ d1).rotate_left(1),
            ($a[7] ^ d2).rotate_left(6),
            ($a[13] ^ d3).rotate_left(25),
            ($a[19] ^ d4).rotate_left(8),
            ($a[20] ^ d0).rotate_left(18)
        );
        // CE(a54,d4,27, a60,d0,36, a71,d1,10, a82,d2,15, a93,d3,56) -> e8x
        ce!(
            $e,
            15,
            ($a[4] ^ d4).rotate_left(27),
            ($a[5] ^ d0).rotate_left(36),
            ($a[11] ^ d1).rotate_left(10),
            ($a[17] ^ d2).rotate_left(15),
            ($a[23] ^ d3).rotate_left(56)
        );
        // CE(a52,d2,62, a63,d3,55, a74,d4,39, a80,d0,41, a91,d1,2) -> e9x
        ce!(
            $e,
            20,
            ($a[2] ^ d2).rotate_left(62),
            ($a[8] ^ d3).rotate_left(55),
            ($a[14] ^ d4).rotate_left(39),
            ($a[15] ^ d0).rotate_left(41),
            ($a[21] ^ d1).rotate_left(2)
        );
    }};
}

/// `Sha3_UpdateBlocks`: absorbs `data.len() / block_size` blocks (numBlocks != 0).
fn sha3_update_blocks(state: &mut [u64; 25], data: &[u8], block_size: usize) {
    let mut a = *state;
    let mut e = [0u64; 25];
    for block in data.chunks_exact(block_size) {
        for (i, lane) in block.as_chunks::<8>().0.iter().enumerate() {
            a[i] ^= u64::from_le_bytes(*lane);
        }
        let mut round = 0;
        while round < 24 {
            keccak_round!(a, e, SHA3_K_ARRAY[round]);
            keccak_round!(e, a, SHA3_K_ARRAY[round + 1]);
            round += 2;
        }
    }
    *state = a;
}

/// `CSha3`.
#[derive(Clone, Debug)]
pub struct Sha3 {
    count: usize,
    block_size: usize,
    state: [u64; 25],
    buffer: [u8; SHA3_NUM_STATE_WORDS * 8],
}

impl Sha3 {
    /// `Sha3_SET_blockSize` + `Sha3_Init`.
    pub fn new(block_size: usize) -> Self {
        assert!(block_size.is_multiple_of(8) && block_size > 0 && block_size <= SHA3_NUM_STATE_WORDS * 8);
        Sha3 { count: 0, block_size, state: [0; 25], buffer: [0; SHA3_NUM_STATE_WORDS * 8] }
    }

    /// SHA3-256 context.
    pub fn new_sha3_256() -> Self {
        Self::new(sha3_block_size_from_digest_size(SHA3_256_DIGEST_SIZE))
    }

    /// `Sha3_Init`.
    pub fn reset(&mut self) {
        self.count = 0;
        self.state = [0; 25];
    }

    /// `Sha3_Update`.
    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let bs = self.block_size;
        let pos = self.count;
        let num = bs - pos;
        if num > data.len() {
            self.buffer[pos..pos + data.len()].copy_from_slice(data);
            self.count = pos + data.len();
            return;
        }
        if pos != 0 {
            self.buffer[pos..bs].copy_from_slice(&data[..num]);
            data = &data[num..];
            let b = self.buffer;
            sha3_update_blocks(&mut self.state, &b[..bs], bs);
        }
        if data.len() >= bs {
            let full = data.len() / bs * bs;
            sha3_update_blocks(&mut self.state, &data[..full], bs);
            data = &data[full..];
        }
        self.count = data.len();
        self.buffer[..data.len()].copy_from_slice(data);
    }

    /// `Sha3_Final(p, digest, digestSize, shake)`; `digest.len() % 4 == 0`,
    /// `digest.len() <= block_size` (re-initializes the state).
    pub fn final_into(&mut self, digest: &mut [u8], shake: bool) {
        let bs = self.block_size;
        self.buffer[self.count..bs].fill(0);
        self.buffer[self.count] = if shake { 0x1f } else { 0x06 };
        self.buffer[bs - 1] ^= 0x80;
        let b = self.buffer;
        sha3_update_blocks(&mut self.state, &b[..bs], bs);
        let n = digest.len();
        for i in 0..n / 8 {
            digest[i * 8..i * 8 + 8].copy_from_slice(&self.state[i].to_le_bytes());
        }
        if n & 4 != 0 {
            let w = n / 8;
            digest[w * 8..w * 8 + 4].copy_from_slice(&(self.state[w] as u32).to_le_bytes());
        }
        self.reset();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(d: &[u8]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }
    fn sha3_256(d: &[u8]) -> String {
        let mut s = Sha3::new_sha3_256();
        s.update(d);
        let mut out = [0u8; 32];
        s.final_into(&mut out, false);
        hex(&out)
    }
    #[test]
    fn vectors() {
        assert_eq!(sha3_256(b""), "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
        assert_eq!(sha3_256(b"abc"), "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
        assert_eq!(sha3_256(b"123456789"), "87cd084d190e436f147322b90e7384f6a8e0676c99d21ef519ea718e51d45f9c");
        assert_eq!(sha3_256(&vec![b'a'; 1_000_000]), "5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1");
        let d: Vec<u8> = (0..1000u32).map(|i| i as u8).collect();
        let mut s = Sha3::new_sha3_256();
        for c in d.chunks(13) {
            s.update(c);
        }
        let mut out = [0u8; 32];
        s.final_into(&mut out, false);
        assert_eq!(hex(&out), sha3_256(&d));
    }
}
