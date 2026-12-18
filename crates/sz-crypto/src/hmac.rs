//! Port of 7z2606-src/CPP/7zip/Crypto/HmacSha1.cpp, HmacSha1.h, HmacSha256.cpp, HmacSha256.h.

use sz_hash::sha1::{SHA1_BLOCK_SIZE, SHA1_DIGEST_SIZE};
use sz_hash::sha256::{SHA256_BLOCK_SIZE, SHA256_DIGEST_SIZE};
use sz_hash::{Sha1, Sha256};

/// `NCrypto::NSha1::CHmac`.
#[derive(Clone, Debug)]
pub struct HmacSha1 {
    sha: Sha1,
    sha2: Sha1,
}

impl HmacSha1 {
    /// Creates a context keyed with `key` (`SetKey`).
    pub fn new(key: &[u8]) -> Self {
        let mut h = HmacSha1 { sha: Sha1::new(), sha2: Sha1::new() };
        h.set_key(key);
        h
    }

    /// `CHmac::SetKey`.
    pub fn set_key(&mut self, key: &[u8]) {
        let mut temp = [0u8; SHA1_BLOCK_SIZE];
        if key.len() > SHA1_BLOCK_SIZE {
            self.sha.reset();
            self.sha.update(key);
            temp[..SHA1_DIGEST_SIZE].copy_from_slice(&self.sha.finalize_reset());
        } else {
            temp[..key.len()].copy_from_slice(key);
        }
        for b in temp.iter_mut() {
            *b ^= 0x36;
        }
        self.sha.reset();
        self.sha.update(&temp);
        for b in temp.iter_mut() {
            *b ^= 0x36 ^ 0x5C;
        }
        self.sha2.reset();
        self.sha2.update(&temp);
        temp.fill(0);
    }

    /// `CHmac::Update`.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.sha.update(data);
    }

    /// `CHmac::Final` (the context must be re-keyed or cloned from a keyed copy to be reused).
    pub fn finalize(&mut self) -> [u8; SHA1_DIGEST_SIZE] {
        let inner = self.sha.finalize_reset();
        self.sha2.update(&inner);
        self.sha2.finalize_reset()
    }

    /// `CHmac::GetLoopXorDigest1`: PBKDF2 inner loop. On entry `mac` holds U1; the function
    /// computes U2..U(n+1) (`num_iterations` more HMACs, each over the previous U) and returns
    /// U1 ^ U2 ^ ... in `mac`. `self` must be a freshly keyed context (no data absorbed).
    pub fn get_loop_xor_digest1(&self, mac: &mut [u8; SHA1_DIGEST_SIZE], num_iterations: u32) {
        let mut block = [0u8; SHA1_BLOCK_SIZE];
        let mut block2 = [0u8; SHA1_BLOCK_SIZE];
        self.sha.prepare_block(&mut block, SHA1_DIGEST_SIZE);
        self.sha2.prepare_block(&mut block2, SHA1_DIGEST_SIZE);
        block[..SHA1_DIGEST_SIZE].copy_from_slice(mac);
        let mut acc = *mac;
        for _ in 0..num_iterations {
            let inner = self.sha.get_block_digest(&block);
            block2[..SHA1_DIGEST_SIZE].copy_from_slice(&inner);
            let outer = self.sha2.get_block_digest(&block2);
            block[..SHA1_DIGEST_SIZE].copy_from_slice(&outer);
            for (a, o) in acc.iter_mut().zip(outer.iter()) {
                *a ^= o;
            }
        }
        *mac = acc;
    }
}

/// One-shot HMAC-SHA1.
pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; SHA1_DIGEST_SIZE] {
    let mut h = HmacSha1::new(key);
    h.update(data);
    h.finalize()
}

/// `NCrypto::NSha256::CHmac`.
#[derive(Clone, Debug)]
pub struct HmacSha256 {
    sha: Sha256,
    sha2: Sha256,
}

impl HmacSha256 {
    pub fn new(key: &[u8]) -> Self {
        let mut h = HmacSha256 { sha: Sha256::new(), sha2: Sha256::new() };
        h.set_key(key);
        h
    }

    /// `CHmac::SetKey`.
    pub fn set_key(&mut self, key: &[u8]) {
        let mut temp = [0u8; SHA256_BLOCK_SIZE];
        if key.len() > SHA256_BLOCK_SIZE {
            self.sha.reset();
            self.sha.update(key);
            temp[..SHA256_DIGEST_SIZE].copy_from_slice(&self.sha.finalize_reset());
        } else {
            temp[..key.len()].copy_from_slice(key);
        }
        for b in temp.iter_mut() {
            *b ^= 0x36;
        }
        self.sha.reset();
        self.sha.update(&temp);
        for b in temp.iter_mut() {
            *b ^= 0x36 ^ 0x5C;
        }
        self.sha2.reset();
        self.sha2.update(&temp);
        temp.fill(0);
    }

    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.sha.update(data);
    }

    /// `CHmac::Final`.
    pub fn finalize(&mut self) -> [u8; SHA256_DIGEST_SIZE] {
        let inner = self.sha.finalize_reset();
        self.sha2.update(&inner);
        self.sha2.finalize_reset()
    }
}

/// One-shot HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; SHA256_DIGEST_SIZE] {
    let mut h = HmacSha256::new(key);
    h.update(data);
    h.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(d: &[u8]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }
    #[test]
    fn rfc2202_sha1() {
        assert_eq!(hex(&hmac_sha1(&[0x0b; 20], b"Hi There")), "b617318655057264e28bc0b6fb378c8ef146be00");
        assert_eq!(hex(&hmac_sha1(b"Jefe", b"what do ya want for nothing?")), "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
        assert_eq!(
            hex(&hmac_sha1(&[0xaa; 80], b"Test Using Larger Than Block-Size Key - Hash Key First")),
            "aa4ae5e15272d00e95705637ce8a3b55ed402112"
        );
    }
    #[test]
    fn rfc4231_sha256() {
        assert_eq!(
            hex(&hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex(&hmac_sha256(&[0xaa; 20], &[0xdd; 50])),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );
        assert_eq!(
            hex(&hmac_sha256(&[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First")),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        assert_eq!(
            hex(&hmac_sha256(
                &[0xaa; 131],
                b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."
            )),
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
        );
    }
}
