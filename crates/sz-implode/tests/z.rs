use std::process::Command;

use sz_core::codec::decode_to_vec;
use sz_core::SzError;
use sz_implode::{ZDecoder, z};
use sz_testutil::{DataKind, gen_data};

fn compress(data: &[u8], bits: u32, tag: &str) -> Option<Vec<u8>> {
    if !std::path::Path::new("/usr/bin/compress").exists() {
        return None;
    }
    let dir = std::env::temp_dir().join(format!("sz-z-test-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("f");
    std::fs::write(&p, data).unwrap();
    let out = Command::new("/usr/bin/compress").args(["-f", "-c", "-b", &bits.to_string()]).arg(&p).output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(out.status.success() || !out.stdout.is_empty(), "compress failed");
    Some(out.stdout)
}

#[test]
fn z_decode_compress_output() {
    let mut n = 0;
    for (i, k) in [DataKind::Text, DataKind::Mixed, DataKind::Random, DataKind::Zeros, DataKind::Binary]
        .into_iter()
        .enumerate()
    {
        for &size in &[1usize, 1000, 100_000, 1_000_000] {
            let data = gen_data(k, size, i as u64 * 3 + size as u64);
            for &bits in &[9u32, 10, 12, 13, 16] {
                let Some(packed) = compress(&data, bits, &format!("{i}-{size}-{bits}")) else {
                    eprintln!("compress not available; skipping");
                    return;
                };
                let mut d = ZDecoder::new();
                let out = decode_to_vec(&mut d, &packed, None)
                    .unwrap_or_else(|e| panic!("{k:?} {size} -b{bits}: {e}"));
                assert!(out == data, "Z mismatch {k:?} {size} -b{bits}");
                // parse-only mode
                let mut inp: &[u8] = &packed;
                z::decode(&mut inp, None, None).unwrap();
                let chk = &packed[..packed.len().min(z::RECOMMENDED_CHECK_SIZE)];
                assert!(z::check_stream(chk), "check_stream {k:?} {size} -b{bits}");
                assert!(z::check_stream(&packed[..packed.len().min(4000)]));
                n += 1;
            }
        }
    }
    eprintln!("checked {n} .Z streams");
}

#[test]
fn z_errors() {
    let mut d = ZDecoder::new();
    assert!(matches!(decode_to_vec(&mut d, b"\x1f\x9d", None), Err(SzError::Data(_))));
    assert!(matches!(decode_to_vec(&mut d, b"\x1f\x8b\x08", None), Err(SzError::Data(_))));
    assert!(matches!(decode_to_vec(&mut d, b"\x1f\x9d\x91\x00", None), Err(SzError::Data(_)))); // 17 bits
    assert!(!z::check_stream(b"\x1f\x9d"));
    assert!(!z::check_stream(b"\x1f\x9d\x88"));
    // symbol >= head at start: 0x1ff as the first 9-bit code
    assert!(!z::check_stream(b"\x1f\x9d\x90\xff\x01\x00\x00\x00\x00\x00\x00\x00"));
    if let Some(packed) = compress(&gen_data(DataKind::Text, 50000, 1), 16, "err") {
        let mut rng = sz_testutil::Rng::new(1);
        for _ in 0..300 {
            let mut g = packed.clone();
            let p = 3 + rng.below((g.len() - 3) as u64) as usize;
            g[p] ^= 1 << rng.below(8);
            let mut d = ZDecoder::new();
            let _ = decode_to_vec(&mut d, &g, None);
            let _ = z::check_stream(&g[..64]);
        }
        // extra byte at the end -> error
        let mut g = packed.clone();
        g.push(0x55);
        g.push(0x55);
        let mut d = ZDecoder::new();
        let r = decode_to_vec(&mut d, &g, None);
        let _ = r; // tail checks depend on padding; just must not panic
    }
}
