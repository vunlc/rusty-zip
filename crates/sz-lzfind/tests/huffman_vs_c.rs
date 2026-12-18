//! Differential test: `huffman_generate` vs the original C `Huffman_Generate`
//! (compiled from 7z2606-src/C with the system `cc`, test-only; skipped if `cc` is missing).

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn build_ref() -> Option<PathBuf> {
    let root = sz_testutil::workspace_root();
    let c = root.join("7z2606-src/C");
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("huff_ref");
    let st = Command::new("cc")
        .args(["-O2", "-o"])
        .arg(&out)
        .arg(root.join("crates/sz-lzfind/tests/c/huff_ref.c"))
        .arg(c.join("HuffEnc.c"))
        .arg(c.join("Sort.c"))
        .arg("-I")
        .arg(&c)
        .status()
        .ok()?;
    st.success().then_some(out)
}

#[test]
fn huffman_matches_c() {
    let Some(exe) = build_ref() else {
        eprintln!("cc not available; skipping");
        return;
    };
    let mut rng = sz_testutil::Rng::new(77);
    let mut input = Vec::new();
    let mut cases = Vec::new();
    for iter in 0..20000usize {
        let n = match iter % 7 {
            0 => 286,
            1 => 30,
            2 => 19,
            3 => 258,
            _ => 2 + rng.below(1023) as usize,
        };
        let maxv = [2u64, 10, 300, 5000, 1 << 13, 1 << 16][iter % 6];
        let zero_ratio = rng.below(4);
        let mut freqs: Vec<u32> = (0..n)
            .map(|_| if rng.below(4) < zero_ratio { 0 } else { rng.below(maxv) as u32 })
            .collect();
        if iter % 13 == 0 {
            // geometric frequencies -> deep trees -> exercises length limiting
            let mut f = 1u32;
            for x in freqs.iter_mut().take(22) {
                *x = f;
                f = f * 2 - (f > 4) as u32;
            }
        }
        let sum: u64 = freqs.iter().map(|&f| f as u64).sum();
        if sum > (1 << 22) - 1 {
            continue;
        }
        let max_len = [7u32, 9, 13, 15, 16, 20][iter % 6].min(16);
        let nz = freqs.iter().filter(|&&f| f != 0).count().max(1);
        if (nz as f64).log2().ceil() as u32 > max_len {
            continue;
        }
        input.extend_from_slice(&(n as u32).to_le_bytes());
        input.extend_from_slice(&max_len.to_le_bytes());
        for f in &freqs {
            input.extend_from_slice(&f.to_le_bytes());
        }
        cases.push((freqs, max_len));
    }
    let mut child = Command::new(exe).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(&input).unwrap());
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap();
    let mut pos = 0;
    for (freqs, max_len) in &cases {
        let n = freqs.len();
        let mut p = vec![0u32; n];
        let mut lens = vec![0u8; n];
        sz_lzfind::huffman_generate(freqs, &mut p, &mut lens, *max_len);
        let cp: Vec<u32> =
            out.stdout[pos..pos + 4 * n].chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
        pos += 4 * n;
        let cl = &out.stdout[pos..pos + n];
        pos += n;
        assert_eq!(&lens[..], cl, "lens differ for {freqs:?} max_len={max_len}");
        assert_eq!(p, cp, "codes differ for {freqs:?}");
    }
    assert_eq!(pos, out.stdout.len());
}
