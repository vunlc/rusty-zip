//! Differential tests: streams produced by macOS `compression_tool -a lzfse` (Apple's LZFSE
//! encoder, which emits bvx2 / bvxn / bvx- blocks) must decode to the original data.

use std::path::Path;
use std::process::Command;
use sz_core::Decoder;
use sz_lzfse::{lzfse_decode_slice, LzfseDecoder};
use sz_testutil::{gen_data, small_corpus, DataKind};

fn encode(data: &[u8], dir: &Path, name: &str) -> Option<Vec<u8>> {
    if !Path::new("/usr/bin/compression_tool").exists() {
        eprintln!("note: compression_tool missing, skipping");
        return None;
    }
    let i = dir.join(format!("{name}.in"));
    let o = dir.join(format!("{name}.lzfse"));
    std::fs::write(&i, data).unwrap();
    let st = Command::new("/usr/bin/compression_tool")
        .args(["-encode", "-a", "lzfse", "-i"])
        .arg(&i)
        .arg("-o")
        .arg(&o)
        .status()
        .unwrap();
    assert!(st.success());
    Some(std::fs::read(&o).unwrap())
}

#[test]
fn corpus_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    for (name, data) in small_corpus() {
        let Some(enc) = encode(&data, dir.path(), &name) else { return };
        let mut out = Vec::new();
        lzfse_decode_slice(&enc, &mut out, Some(data.len() as u64)).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(out == data, "{name}: slice decode mismatch");
        // streaming decoder, size unknown
        let mut d = LzfseDecoder::new();
        let mut o2 = Vec::new();
        d.decode(&mut &enc[..], &mut o2, None, None).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(o2 == data, "{name}: stream decode mismatch");
        assert_eq!(d.in_processed(), Some(enc.len() as u64));
        // truncated input must fail
        if enc.len() > 16 {
            let mut o3 = Vec::new();
            assert!(lzfse_decode_slice(&enc[..enc.len() - 5], &mut o3, None).is_err(), "{name}");
        }
    }
}

#[test]
fn large_stream_and_speed() {
    let dir = tempfile::tempdir().unwrap();
    let mut data = gen_data(DataKind::Mixed, 24 << 20, 99);
    data.extend(gen_data(DataKind::Text, 8 << 20, 5));
    let Some(enc) = encode(&data, dir.path(), "big") else { return };
    let t = std::time::Instant::now();
    let mut out = Vec::with_capacity(data.len());
    lzfse_decode_slice(&enc, &mut out, None).unwrap();
    let el = t.elapsed();
    assert!(out == data);
    eprintln!("lzfse slice decode: {:.0} MB/s", data.len() as f64 / el.as_secs_f64() / 1e6);
    let t = std::time::Instant::now();
    let mut sink = sz_core::stream::CountingWriter::new(std::io::sink());
    LzfseDecoder::new().decode(&mut &enc[..], &mut sink, Some(data.len() as u64), None).unwrap();
    eprintln!("lzfse stream decode: {:.0} MB/s", data.len() as f64 / t.elapsed().as_secs_f64() / 1e6);
    assert_eq!(sink.count, data.len() as u64);
}
