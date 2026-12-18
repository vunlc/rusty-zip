//! Differential tests for the xz decoder: .xz files produced by `reference/7zz a -txz` and by the
//! `xz` CLI (when installed) are decoded by `XzDecoder` (single- and multi-threaded) and compared
//! with the original data.

use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use sz_core::stream::MemInStream;
use sz_core::{Decoder, SzError};
use sz_testutil::{DataKind, Rng, gen_data, reference_7zz, try_7zz};
use sz_xz::xz::{XZ_CHECK_CRC32, XZ_CHECK_CRC64, XZ_CHECK_NO, XZ_CHECK_SHA256};
use sz_xz::{XzDecoder, parse_xz_index};

pub fn xz_bin() -> Option<PathBuf> {
    ["/opt/homebrew/bin/xz", "/usr/local/bin/xz", "/usr/bin/xz"].iter().map(PathBuf::from).find(|p| p.exists())
}

/// Compresses with the xz CLI through stdin.
fn xz_cli(data: &[u8], args: &[&str]) -> Option<Vec<u8>> {
    let bin = xz_bin()?;
    let mut child =
        Command::new(bin).args(args).args(["-c", "-q"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    let mut stdin = child.stdin.take().unwrap();
    let d = data.to_vec();
    let t = std::thread::spawn(move || {
        let _ = stdin.write_all(&d);
    });
    let mut out = Vec::new();
    child.stdout.take().unwrap().read_to_end(&mut out).unwrap();
    t.join().unwrap();
    assert!(child.wait().unwrap().success());
    Some(out)
}

/// Compresses with `7zz a -txz`.
fn xz_7zz(dir: &Path, data: &[u8], args: &[&str]) -> Option<Vec<u8>> {
    reference_7zz()?;
    let inp = dir.join("in.bin");
    let out = dir.join("out.xz");
    std::fs::write(&inp, data).unwrap();
    let _ = std::fs::remove_file(&out);
    let mut a = vec!["a", "-txz", "-y", "-bso0", "-bsp0", out.to_str().unwrap(), inp.to_str().unwrap()];
    a.extend_from_slice(args);
    let (ok, msg) = try_7zz(&a, None);
    assert!(ok, "7zz {args:?} failed: {msg}");
    Some(std::fs::read(&out).unwrap())
}

fn decode(xz: &[u8], threads: u32) -> (sz_core::Result<()>, Vec<u8>, XzDecoder) {
    let mut d = XzDecoder::new();
    d.set_num_threads(threads);
    d.set_finish_mode(true);
    let mut out = Vec::new();
    let r = d.decode(&mut &xz[..], &mut out, None, None);
    (r, out, d)
}

fn check(xz: &[u8], data: &[u8], what: &str) {
    for threads in [1, 4] {
        let (r, out, d) = decode(xz, threads);
        assert!(r.is_ok(), "{what} threads={threads}: {r:?}");
        assert!(out == data, "{what} threads={threads}: output differs ({} vs {})", out.len(), data.len());
        assert_eq!(d.stat().in_size, xz.len() as u64, "{what}: in_size");
        assert_eq!(d.in_processed(), Some(xz.len() as u64));
        // small reader buffers
        let mut d2 = XzDecoder::new();
        d2.set_num_threads(threads);
        let mut out2 = Vec::new();
        let mut rd = BufReader::with_capacity(97, xz);
        d2.decode(&mut rd, &mut out2, Some(data.len() as u64), None).unwrap();
        assert!(out2 == data, "{what}: small buffers");
    }
    // index agrees with the content
    let info = parse_xz_index(&MemInStream::new(xz.to_vec())).unwrap();
    assert_eq!(info.unpack_size(), data.len() as u64, "{what}: index unpack size");
}

fn tmp() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

fn mixed(len: usize, seed: u64) -> Vec<u8> {
    gen_data(DataKind::Mixed, len, seed)
}

#[test]
fn levels_7zz() {
    let dir = tmp();
    let data = mixed(3 << 20, 1);
    for lvl in ["-mx=0", "-mx=1", "-mx=5", "-mx=9"] {
        let Some(xz) = xz_7zz(dir.path(), &data, &[lvl, "-mmt=1"]) else {
            eprintln!("7zz not found; skipping");
            return;
        };
        check(&xz, &data, lvl);
    }
    for kind in [DataKind::Zeros, DataKind::Random, DataKind::Text, DataKind::Binary] {
        let d = gen_data(kind, 700_000, 3);
        let xz = xz_7zz(dir.path(), &d, &["-mx=5", "-mmt=1"]).unwrap();
        check(&xz, &d, "kind");
    }
    // empty input
    let xz = xz_7zz(dir.path(), &[], &[]).unwrap();
    check(&xz, &[], "empty");
}

#[test]
fn filters_7zz() {
    let dir = tmp();
    let data = gen_data(DataKind::Binary, 1 << 20, 7);
    for f in ["-mf=BCJ", "-mf=ARM64", "-mf=Delta:4", "-mf=ARM", "-mf=ARMT", "-mf=PPC", "-mf=SPARC", "-mf=IA64", "-mf=RISCV"] {
        let Some(xz) = xz_7zz(dir.path(), &data, &[f, "-mmt=1"]) else {
            eprintln!("7zz not found; skipping");
            return;
        };
        check(&xz, &data, f);
        // filter + multi-block
        let xz = xz_7zz(dir.path(), &data, &[f, "-mx=1", "-mmt=4", "-ms=256k"]).unwrap_or(xz);
        check(&xz, &data, f);
    }
}

#[test]
fn multi_block_mt_7zz() {
    let dir = tmp();
    let data = mixed(9 << 20, 11);
    let Some(xz) = xz_7zz(dir.path(), &data, &["-mx=1", "-mmt=4"]) else {
        eprintln!("7zz not found; skipping");
        return;
    };
    let (r, out, d) = decode(&xz, 4);
    r.unwrap();
    assert!(out == data);
    let st = d.stat();
    assert!(st.num_blocks > 1, "expected several blocks, got {}", st.num_blocks);
    assert!(st.is_mt);
    assert_eq!(st.num_streams, 1);
    let info = parse_xz_index(&MemInStream::new(xz.clone())).unwrap();
    assert_eq!(st.check_types_mask, info.check_types_mask());
    check(&xz, &data, "mt");
    assert_eq!(info.num_blocks(), st.num_blocks);
    // output size limit in the middle of the blocks: MT decoder must behave like ST one
    for threads in [1, 4] {
        let mut dd = XzDecoder::new();
        dd.set_num_threads(threads);
        let mut out = Vec::new();
        let r = dd.decode(&mut &xz[..], &mut out, Some(3_000_000), None);
        assert!(r.is_ok(), "{r:?}");
        assert!(dd.stat().decoding_truncated);
        assert_eq!(out.len(), 3_000_000);
        assert!(out[..] == data[..3_000_000]);
        // in finish mode the same limit is a data error
        dd.set_finish_mode(true);
        let r = dd.decode(&mut &xz[..], &mut Vec::new(), Some(3_000_000), None);
        assert!(matches!(r, Err(SzError::Data(_))), "{r:?}");
    }
}

#[test]
fn xz_cli_checks_and_streams() {
    let data = mixed(2 << 20, 5);
    let Some(_) = xz_bin() else {
        eprintln!("xz not found; skipping");
        return;
    };
    for (c, t) in [("none", XZ_CHECK_NO), ("crc32", XZ_CHECK_CRC32), ("crc64", XZ_CHECK_CRC64), ("sha256", XZ_CHECK_SHA256)] {
        let xz = xz_cli(&data, &["-6", "-C", c]).unwrap();
        check(&xz, &data, c);
        let (_, _, d) = decode(&xz, 1);
        assert_eq!(d.stat().check_types_mask, 1 << t);
        assert!(d.stat().method_string().starts_with("LZMA2:"), "{}", d.stat().method_string());
    }
    // threaded xz: sizes stored in block headers
    let xz = xz_cli(&data, &["-1", "-T4", "--block-size=300000"]).unwrap();
    check(&xz, &data, "xz -T4");
    let (_, _, d) = decode(&xz, 4);
    assert!(d.stat().num_blocks >= 7);
    // single-threaded xz with several blocks (no sizes in headers)
    let xz = xz_cli(&data, &["-1", "-T1", "--block-size=300000"]).unwrap();
    check(&xz, &data, "xz -T1 blocks");
    // filters
    for f in [&["--x86", "--lzma2=preset=6"][..], &["--delta=dist=4", "--lzma2"], &["--arm64", "--lzma2"], &["--riscv", "--lzma2"]] {
        if let Some(xz) = xz_cli(&data, f) {
            check(&xz, &data, &format!("{f:?}"));
        }
    }
    // concatenated streams with stream padding
    let a = xz_cli(&data[..1_000_000], &["-3"]).unwrap();
    let b = xz_cli(&data[1_000_000..], &["-3", "-C", "sha256"]).unwrap();
    let mut cat = a.clone();
    cat.extend_from_slice(&[0u8; 8]);
    cat.extend_from_slice(&b);
    cat.extend_from_slice(&[0u8; 4]);
    check(&cat, &data, "concat");
    let (_, _, d) = decode(&cat, 1);
    assert_eq!(d.stat().num_streams, 2);
    assert_eq!(d.stat().check_types_mask, (1 << XZ_CHECK_CRC64) | (1 << XZ_CHECK_SHA256));
    let info = parse_xz_index(&MemInStream::new(cat.clone())).unwrap();
    assert_eq!(info.streams.len(), 2);
    assert_eq!(info.streams[1].start_offset, a.len() as u64 + 8);
    // single-stream mode stops after the first stream (and its padding)
    let mut d = XzDecoder::new();
    d.set_concatenated(false);
    let mut out = Vec::new();
    let mut rd: &[u8] = &cat;
    d.decode(&mut rd, &mut out, None, None).unwrap();
    assert!(out[..] == data[..1_000_000]);
    assert_eq!(d.in_processed(), Some(a.len() as u64 + 8));
    assert_eq!(rd.len(), b.len() + 4);
    // stream padding that is not a multiple of 4: as in 7-Zip, the following stream is treated
    // as data after the end of the payload
    let mut bad = a.clone();
    bad.extend_from_slice(&[0u8; 3]);
    bad.extend_from_slice(&b);
    let (r, out, d) = decode(&bad, 1);
    r.unwrap();
    assert!(out[..] == data[..1_000_000]);
    assert!(d.stat().data_after_end);
    assert_eq!(d.stat().in_size, a.len() as u64);
}

#[test]
fn trailing_data_and_limits() {
    let dir = tmp();
    let data = mixed(500_000, 9);
    let Some(xz) = xz_7zz(dir.path(), &data, &[]) else {
        eprintln!("7zz not found; skipping");
        return;
    };
    // garbage after the stream: OK, data_after_end set, in_processed excludes it
    let mut g = xz.clone();
    g.extend_from_slice(b"garbage!");
    for threads in [1, 3] {
        let (r, out, d) = decode(&g, threads);
        r.unwrap();
        assert!(out == data);
        assert!(d.stat().data_after_end);
        assert_eq!(d.stat().in_size, xz.len() as u64);
    }
    // finish mode with wrong out size
    let mut d = XzDecoder::new();
    d.set_finish_mode(true);
    let r = d.decode(&mut &xz[..], &mut Vec::new(), Some(data.len() as u64 + 1), None);
    assert!(matches!(r, Err(SzError::Data(_))), "{r:?}");
    // not xz
    let r = decode(b"not an xz stream at all", 1).0;
    assert!(matches!(r, Err(SzError::NotArchive)), "{r:?}");
    let r = decode(b"", 1).0;
    assert!(r.is_err());
}

#[test]
fn corrupted_streams() {
    let dir = tmp();
    let data = mixed(4 << 20, 21);
    let Some(xz) = xz_7zz(dir.path(), &data, &["-mx=1", "-mmt=4"]) else {
        eprintln!("7zz not found; skipping");
        return;
    };
    for threads in [1, 4] {
        // truncated
        for cut in [5, 20, xz.len() / 2, xz.len() - 1] {
            let (r, _, _) = decode(&xz[..cut], threads);
            assert!(matches!(r, Err(SzError::UnexpectedEnd)), "cut {cut} threads {threads}: {r:?}");
        }
        // bad check (last bytes of the last block: just before the index)
        let info = parse_xz_index(&MemInStream::new(xz.clone())).unwrap();
        let blocks = &info.streams[0].blocks;
        let mut pos = 12u64;
        for b in blocks {
            pos += (b.total_size + 3) & !3;
        }
        let mut bad = xz.clone();
        bad[pos as usize - 1] ^= 1;
        let (r, _, _) = decode(&bad, threads);
        assert!(matches!(r, Err(SzError::Crc)), "check threads {threads}: {r:?}");
        // corrupted payload of the second block
        let mut bad = xz.clone();
        let p2 = 12 + ((blocks[0].total_size + 3) & !3) as usize + 200;
        bad[p2] ^= 0x55;
        let (r, out, _) = decode(&bad, threads);
        assert!(matches!(r, Err(SzError::Data(_)) | Err(SzError::Crc)), "payload threads {threads}: {r:?}");
        assert!(out.len() as u64 >= blocks[0].unpack_size, "first block must be written");
        assert!(out[..blocks[0].unpack_size as usize] == data[..blocks[0].unpack_size as usize]);
        // index CRC
        let mut bad = xz.clone();
        let n = bad.len();
        bad[n - 13] ^= 0x10;
        assert!(decode(&bad, threads).0.is_err());
    }
    // random corruption must never panic
    let mut rng = Rng::new(5);
    let small = xz_7zz(dir.path(), &mixed(200_000, 2), &["-mx=1", "-mf=BCJ"]).unwrap();
    for i in 0..300 {
        let mut bad = small.clone();
        for _ in 0..1 + (i % 4) {
            let p = rng.below(bad.len() as u64) as usize;
            bad[p] ^= 1 << rng.below(8);
        }
        let _ = decode(&bad, 1 + (i % 2) as u32 * 3);
    }
}

#[test]
fn matches_reference_7zz() {
    // decode a file with our decoder and with `7zz x`; outputs must be identical
    let dir = tmp();
    let Some(z) = reference_7zz() else {
        eprintln!("7zz not found; skipping");
        return;
    };
    let _ = z;
    let data = mixed(1 << 20, 99);
    let src: Option<Vec<u8>> = xz_cli(&data, &["-9e"]).or_else(|| xz_7zz(dir.path(), &data, &["-mx=9"]));
    let xz = src.unwrap();
    let f = dir.path().join("t.xz");
    std::fs::write(&f, &xz).unwrap();
    let outdir = dir.path().join("x");
    let (ok, msg) = try_7zz(&["x", "-y", "-bso0", f.to_str().unwrap(), &format!("-o{}", outdir.display())], None);
    assert!(ok, "{msg}");
    let theirs = std::fs::read(outdir.join("t")).unwrap();
    let (r, ours, _) = decode(&xz, 2);
    r.unwrap();
    assert!(ours == theirs);
}
