//! Port of 7z2606-src/CPP/7zip/Crypto/Pbkdf2HmacSha1.cpp, Pbkdf2HmacSha1.h.

use crate::hmac::HmacSha1;
use sz_hash::sha1::SHA1_DIGEST_SIZE;

/// `NCrypto::NSha1::Pbkdf2Hmac`: PBKDF2-HMAC-SHA1 (RFC 2898) filling `out`.
/// `iterations` must be >= 1.
pub fn pbkdf2_hmac_sha1(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    let base = HmacSha1::new(password);
    let mut i: u32 = 1;
    let mut key = out;
    while !key.is_empty() {
        let mut ctx = base.clone();
        ctx.update(salt);
        ctx.update(&i.to_be_bytes());
        let mut u = ctx.finalize();
        base.get_loop_xor_digest1(&mut u, iterations.saturating_sub(1));
        let cur = key.len().min(SHA1_DIGEST_SIZE);
        key[..cur].copy_from_slice(&u[..cur]);
        key = &mut key[cur..];
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(d: &[u8]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }
    fn p(pw: &[u8], salt: &[u8], it: u32, len: usize) -> String {
        let mut out = vec![0u8; len];
        pbkdf2_hmac_sha1(pw, salt, it, &mut out);
        hex(&out)
    }
    #[test]
    fn rfc6070() {
        assert_eq!(p(b"password", b"salt", 1, 20), "0c60c80f961f0e71f3a9b524af6012062fe037a6");
        assert_eq!(p(b"password", b"salt", 2, 20), "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957");
        assert_eq!(p(b"password", b"salt", 4096, 20), "4b007901b765489abead49d926f721d065a429c1");
        assert_eq!(
            p(b"passwordPASSWORDpassword", b"saltSALTsaltSALTsaltSALTsaltSALTsalt", 4096, 25),
            "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038"
        );
        assert_eq!(p(b"pass\0word", b"sa\0lt", 4096, 16), "56fa6aa75548099dcc37d7f03425e0c3");
    }
}
