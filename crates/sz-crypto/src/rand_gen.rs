//! Port of 7z2606-src/CPP/7zip/Crypto/RandGen.cpp, RandGen.h (`CRandomGenerator`).
//!
//! Seeded once from the process id, parent process id, 32 bytes of `/dev/urandom` and the
//! clock, stirred through SHA-256 (100 iterations of 100 rounds when urandom is available,
//! 1000 otherwise), then each output block is SHA-256(salt || SHA-256-chained state).

use std::io::Read;
use std::sync::Mutex;
use sz_hash::Sha256;
use sz_hash::sha256::SHA256_DIGEST_SIZE;

struct State {
    buff: [u8; SHA256_DIGEST_SIZE],
    need_init: bool,
}

static G_RANDOM_GENERATOR: Mutex<State> = Mutex::new(State { buff: [0; SHA256_DIGEST_SIZE], need_init: true });

/// Global random generator (`g_RandomGenerator` / `MY_RAND_GEN`).
pub struct RandGen;

impl RandGen {
    /// `CRandomGenerator::Generate`: fills `data` with random bytes.
    pub fn fill(data: &mut [u8]) {
        let mut st = G_RANDOM_GENERATOR.lock().unwrap_or_else(|e| e.into_inner());
        if st.need_init {
            init(&mut st);
        }
        let mut pos = 0;
        while pos < data.len() {
            let mut hash = Sha256::new();
            hash.update(&st.buff);
            st.buff = hash.finalize_reset();
            hash.update(&0xF672ABD1u32.to_le_bytes());
            hash.update(&st.buff);
            let buff = hash.finalize_reset();
            let n = (data.len() - pos).min(SHA256_DIGEST_SIZE);
            data[pos..pos + n].copy_from_slice(&buff[..n]);
            pos += n;
        }
    }

    /// Convenience: `n` random bytes.
    pub fn bytes(n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        Self::fill(&mut v);
        v
    }
}

/// `CRandomGenerator::Init`.
fn init(st: &mut State) {
    let mut hash = Sha256::new();
    let mut num_iterations = 1000u32;
    const K_NUM_ITERATIONS_SMALL: u32 = 100;
    const K_BUF_SIZE: usize = 32;
    hash.update(&(std::process::id() as i32).to_le_bytes());
    #[cfg(unix)]
    hash.update(&(std::os::unix::process::parent_id() as i32).to_le_bytes());
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let mut buf = [0u8; K_BUF_SIZE];
        let mut got = 0;
        while got < K_BUF_SIZE {
            match f.read(&mut buf[got..]) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    hash.update(&buf[got..got + n]);
                    got += n;
                }
            }
        }
        if got == K_BUF_SIZE {
            num_iterations = K_NUM_ITERATIONS_SMALL;
        }
    }
    loop {
        if let Ok(t) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            hash.update(&(t.as_secs() as i64).to_le_bytes()); // tv_sec
            hash.update(&(t.subsec_micros() as i32).to_le_bytes()); // tv_usec
            hash.update(&(t.as_secs() as i64).to_le_bytes()); // time(NULL)
        }
        for _ in 0..100 {
            st.buff = hash.finalize_reset();
            hash.update(&st.buff);
        }
        num_iterations -= 1;
        if num_iterations == 0 {
            break;
        }
    }
    st.buff = hash.finalize_reset();
    st.need_init = false;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn produces_distinct_output() {
        let a = RandGen::bytes(100);
        let b = RandGen::bytes(100);
        assert_ne!(a, b);
        assert!(a.iter().any(|&x| x != 0));
        let mut z = [0u8; 0];
        RandGen::fill(&mut z);
    }
}
