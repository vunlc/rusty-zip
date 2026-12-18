//! Differential tests: zstd frames produced by the `zstd` CLI (if installed) and hand-crafted
//! frames, decoded by `ZstdDecoder` and compared with the original data / `reference/7zz`.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use sz_core::{Decoder, SzError};
use sz_testutil::{gen_data, reference_7zz, small_corpus, DataKind};
use sz_zstd::ZstdDecoder;

fn zstd_bin() -> Option<PathBuf> {
    for p in ["/opt/homebrew/bin/zstd", "/usr/local/bin/zstd", "/usr/bin/zstd"] {
        if Path::new(p).exists() {
            return Some(PathBuf::from(p));
        }
    }
    None
}

/// Compresses `data` with the zstd CLI through stdin (=> no content size unless given).
fn zstd_compress(data: &[u8], args: &[&str]) -> Option<Vec<u8>> {
    let bin = zstd_bin()?;
    let mut child = Command::new(bin)
        .args(args)
        .args(["-c", "-q"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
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

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("sz-zstd-test-{}-{}", name, std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Compresses a file with the CLI (content size is stored).
fn zstd_compress_file(data: &[u8], args: &[&str], tag: &str) -> Option<Vec<u8>> {
    let bin = zstd_bin()?;
    let d = tmpdir(tag);
    let inp = d.join("in.bin");
    std::fs::write(&inp, data).unwrap();
    let out = d.join("in.bin.zst");
    let st = Command::new(bin).args(args).arg("-q").arg("-f").arg(&inp).arg("-o").arg(&out).status().unwrap();
    assert!(st.success());
    let r = std::fs::read(&out).unwrap();
    let _ = std::fs::remove_dir_all(&d);
    Some(r)
}

fn decode_with(input: &[u8], buf_size: usize, out_size: Option<u64>, finish: bool) -> Result<Vec<u8>, SzError> {
    let mut dec = ZstdDecoder::new();
    dec.set_finish_mode(finish);
    let mut r = BufReader::with_capacity(buf_size, input);
    let mut out = Vec::new();
    dec.decode(&mut r, &mut out, out_size, None)?;
    Ok(out)
}

fn decode(input: &[u8]) -> Vec<u8> {
    decode_with(input, 1 << 19, None, true).expect("decode")
}

/// A reader that hands out at most `n` bytes per `fill_buf` (stress for state machine).
struct Trickle<'a> {
    data: &'a [u8],
    n: usize,
}
impl Read for Trickle<'_> {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let k = b.len().min(self.n).min(self.data.len());
        b[..k].copy_from_slice(&self.data[..k]);
        self.data = &self.data[k..];
        Ok(k)
    }
}
impl BufRead for Trickle<'_> {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        let k = self.n.min(self.data.len());
        Ok(&self.data[..k])
    }
    fn consume(&mut self, amt: usize) {
        self.data = &self.data[amt..];
    }
}

#[test]
fn corpus_cli_levels() {
    if zstd_bin().is_none() {
        eprintln!("zstd CLI not found; skipping");
        return;
    }
    for (name, data) in small_corpus() {
        for lvl in ["-1", "-3", "-9", "-19"] {
            if lvl == "-19" && data.len() > 400_000 {
                continue;
            }
            let c = zstd_compress(&data, &[lvl]).unwrap();
            let d = decode(&c);
            assert!(d == data, "{name} {lvl}: mismatch (len {} vs {})", d.len(), data.len());
            let c2 = zstd_compress_file(&data, &[lvl, "--no-check"], &format!("{name}{lvl}")).unwrap();
            assert_eq!(decode(&c2), data, "{name} {lvl} file mode");
        }
    }
}

#[test]
fn small_reader_buffers() {
    if zstd_bin().is_none() {
        return;
    }
    let data = gen_data(DataKind::Mixed, 700_000, 5);
    let c = zstd_compress(&data, &["-5"]).unwrap();
    for bs in [1usize, 7, 64, 1000, 8192, 200_000] {
        assert_eq!(decode_with(&c, bs, None, true).unwrap(), data, "bufsize {bs}");
    }
    for n in [1usize, 3, 17, 4096] {
        let mut t = Trickle { data: &c, n };
        let mut dec = ZstdDecoder::new();
        dec.set_finish_mode(true);
        let mut out = Vec::new();
        dec.decode(&mut t, &mut out, Some(data.len() as u64), None).unwrap();
        assert_eq!(out, data, "trickle {n}");
        assert_eq!(dec.in_processed_size(), c.len() as u64);
    }
}

#[test]
fn windows_and_long_mode() {
    if zstd_bin().is_none() {
        return;
    }
    // data with long-distance repeats so the cyclic window gets exercised
    let base = gen_data(DataKind::Mixed, 3_000_000, 11);
    let mut data = base.clone();
    data.extend_from_slice(&base[100_000..2_500_000]);
    data.extend(gen_data(DataKind::Text, 1_000_000, 12));
    data.extend_from_slice(&base[..1_000_000]);
    for args in [
        vec!["-3"],
        vec!["-1", "--zstd=wlog=10"],
        vec!["-3", "--zstd=wlog=17"],
        vec!["-3", "--zstd=wlog=20"],
        vec!["--long=27", "-5"],
        vec!["-6", "-T4"],
        vec!["--ultra", "-20", "--zstd=wlog=23"],
        vec!["--fast=5"],
    ] {
        let c = zstd_compress(&data, &args).unwrap();
        assert!(decode(&c) == data, "args {args:?}");
        let c = zstd_compress_file(&data, &args, "win").unwrap();
        assert!(decode(&c) == data, "file args {args:?}");
    }
}

#[test]
fn multi_frame_and_skippable() {
    let Some(_) = zstd_bin() else { return };
    let a = gen_data(DataKind::Text, 50_000, 1);
    let b = gen_data(DataKind::Random, 30_000, 2);
    let mut c = zstd_compress(&a, &["-3"]).unwrap();
    // skippable frame
    c.extend_from_slice(&0x184d_2a53u32.to_le_bytes());
    c.extend_from_slice(&5u32.to_le_bytes());
    c.extend_from_slice(b"hello");
    // empty skippable frame
    c.extend_from_slice(&0x184d_2a50u32.to_le_bytes());
    c.extend_from_slice(&0u32.to_le_bytes());
    c.extend(zstd_compress(&b, &["-1", "--no-check"]).unwrap());
    c.extend(zstd_compress(&[], &["-1"]).unwrap());
    let mut dec = ZstdDecoder::new();
    dec.set_finish_mode(true);
    let mut out = Vec::new();
    dec.decode(&mut &c[..], &mut out, None, None).unwrap();
    let mut exp = a.clone();
    exp.extend_from_slice(&b);
    assert_eq!(out, exp);
    let info = *dec.info();
    assert_eq!(info.num_data_frames, 3);
    assert_eq!(info.num_skip_frames, 2);
    assert_eq!(info.skip_frames_size, 5);
    assert_eq!(dec.in_processed_size(), c.len() as u64);
}

/// Hand-made frames: raw / RLE / empty blocks, single-segment, content-size variants.
#[test]
fn crafted_frames() {
    fn frame(desc: u8, header_rest: &[u8], blocks: &[(u8, bool, Vec<u8>, u32)], checksum: Option<u32>) -> Vec<u8> {
        let mut v = 0xfd2f_b528u32.to_le_bytes().to_vec();
        v.push(desc);
        v.extend_from_slice(header_rest);
        for (typ, last, payload, size) in blocks {
            let h = (*last as u32) | ((*typ as u32) << 1) | (size << 3);
            v.extend_from_slice(&h.to_le_bytes()[..3]);
            v.extend_from_slice(payload);
        }
        if let Some(c) = checksum {
            v.extend_from_slice(&c.to_le_bytes());
        }
        v
    }
    let xxh = |d: &[u8]| {
        let mut h = sz_hash::Xxh64::new();
        h.update(d);
        h.digest() as u32
    };
    // single segment, 1-byte FCS: raw "abc" + RLE 'x'*5 + empty raw last
    let exp: Vec<u8> = b"abcxxxxx".to_vec();
    let f = frame(
        0x20 | 0x04,
        &[8],
        &[(0, false, b"abc".to_vec(), 3), (1, false, b"x".to_vec(), 5), (0, true, vec![], 0)],
        Some(xxh(&exp)),
    );
    assert_eq!(decode(&f), exp);
    // window descriptor, no FCS, no checksum
    let big: Vec<u8> = (0..100_000u32).map(|i| (i * 7 % 251) as u8).collect();
    let f = frame(0x00, &[0x30], &[(0, false, big[..60_000].to_vec(), 60_000), (0, true, big[60_000..].to_vec(), 40_000)], None);
    assert_eq!(decode(&f), big);
    // 2-byte FCS (value + 256)
    let d300 = vec![7u8; 300];
    let f = frame(0x40, &[0x30, 44, 0], &[(1, true, vec![7], 300)], None);
    assert_eq!(decode(&f), d300);

    // bad checksum
    let f = frame(0x20 | 0x04, &[3], &[(0, true, b"abc".to_vec(), 3)], Some(xxh(b"abd")));
    assert!(matches!(decode_with(&f, 4096, None, true), Err(SzError::Crc)));
    let mut dec = ZstdDecoder::new();
    dec.set_disable_hash(true);
    let mut out = Vec::new();
    dec.decode(&mut &f[..], &mut out, None, None).unwrap();
    // content size mismatch
    let f = frame(0x20, &[4], &[(0, true, b"abc".to_vec(), 3)], None);
    assert!(decode_with(&f, 4096, None, true).is_err());
    // reserved block type
    let f = frame(0x20, &[3], &[(3, true, b"abc".to_vec(), 3)], None);
    assert!(decode_with(&f, 4096, None, true).is_err());
    // dictionary id => unsupported
    let f = frame(0x21, &[5, 3], &[(0, true, b"abc".to_vec(), 3)], None);
    assert!(matches!(decode_with(&f, 4096, None, true), Err(SzError::Unsupported(_))));
    // not zstd
    assert!(matches!(decode_with(b"hello world", 4096, None, true), Err(SzError::NotArchive)));
    assert!(matches!(decode_with(b"", 4096, None, true), Err(SzError::NotArchive)));
    // truncated
    let f = frame(0x20, &[3], &[(0, true, b"abc".to_vec(), 3)], None);
    assert!(matches!(decode_with(&f[..f.len() - 1], 4096, None, true), Err(SzError::UnexpectedEnd)));
    assert!(decode_with(&f[..f.len() - 1], 4096, None, false).is_ok());
    // trailing junk: < 4 bytes => ok with extra_size; >= 4 bytes => data error
    let mut g = f.clone();
    g.extend_from_slice(b"zz");
    let mut dec = ZstdDecoder::new();
    let mut out = Vec::new();
    dec.decode(&mut &g[..], &mut out, None, None).unwrap();
    assert_eq!(dec.res_info().extra_size, 2);
    assert_eq!(dec.in_processed_size(), f.len() as u64);
    g.extend_from_slice(b"zzzz");
    let mut dec = ZstdDecoder::new();
    let mut out = Vec::new();
    assert!(dec.decode(&mut &g[..], &mut out, None, None).is_err());
    assert_eq!(out, b"abc");
    assert_eq!(dec.res_info().extra_size, 4);
}

#[test]
fn corrupted_streams_do_not_crash() {
    let Some(_) = zstd_bin() else { return };
    let data = gen_data(DataKind::Mixed, 400_000, 77);
    let c = zstd_compress(&data, &["-7"]).unwrap();
    let mut rng = sz_testutil::Rng::new(99);
    let mut errors = 0;
    for i in 0..600 {
        let mut x = c.clone();
        let nflip = 1 + (i % 4);
        for _ in 0..nflip {
            let p = 12 + rng.below((x.len() - 12) as u64) as usize;
            x[p] ^= 1 << rng.below(8);
        }
        if i % 5 == 0 {
            x.truncate(rng.below(x.len() as u64) as usize);
        }
        match decode_with(&x, 1 << 16, None, true) {
            Ok(d) => assert_eq!(d.len(), data.len()),
            Err(_) => errors += 1,
        }
    }
    assert!(errors > 500, "errors {errors}");
}

#[test]
fn out_size_limits() {
    let Some(_) = zstd_bin() else { return };
    let data = gen_data(DataKind::Text, 500_000, 3);
    let c = zstd_compress(&data, &["-3"]).unwrap();
    assert_eq!(decode_with(&c, 1 << 16, Some(data.len() as u64), true).unwrap(), data);
    // smaller out_size: output truncated, finish mode => error
    let r = decode_with(&c, 1 << 16, Some(1000), false).unwrap();
    assert_eq!(r, &data[..1000]);
    assert!(decode_with(&c, 1 << 16, Some(1000), true).is_err());
}

#[test]
fn matches_reference_7zz() {
    let (Some(z7), Some(_)) = (reference_7zz(), zstd_bin()) else {
        eprintln!("7zz or zstd missing; skipping");
        return;
    };
    let d = tmpdir("ref");
    let data = gen_data(DataKind::Mixed, 2_000_000, 21);
    let c = zstd_compress(&data, &["-4"]).unwrap();
    std::fs::write(d.join("a.zst"), &c).unwrap();
    let st = Command::new(z7)
        .args(["x", "-y", "-so", "a.zst"])
        .current_dir(&d)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .unwrap();
    assert!(st.status.success());
    assert_eq!(st.stdout, data);
    assert_eq!(decode(&c), st.stdout);
    let _ = std::fs::remove_dir_all(&d);
}
