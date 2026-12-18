//! Encoder tests: byte identity with reference 7zz, round trips, 7zz can decode our output.

mod common;

use common::*;
use sz_core::codec::{decode_to_vec, encode_to_vec};
use sz_core::{CoderPropId, Encoder, PropValue};
use sz_deflate::{DeflateDecoder, DeflateEncoder};

fn encode(d64: bool, level: u32, data: &[u8]) -> Vec<u8> {
    let mut enc = DeflateEncoder::new(d64);
    enc.set_props(&[(CoderPropId::Level, PropValue::U32(level))]).unwrap();
    encode_to_vec(&mut enc, data).unwrap()
}

#[test]
fn byte_identity_with_7zz() {
    if sz_testutil::reference_7zz().is_none() {
        eprintln!("reference 7zz missing; skipping");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let corpus = sz_testutil::small_corpus();
    let mut checked = 0;
    for (method, d64) in [("Deflate", false), ("Deflate64", true)] {
        for level in [1u32, 3, 5, 7, 9] {
            for (name, data) in &corpus {
                // keep runtime reasonable: big inputs only for some levels
                if data.len() > 400_000 && !(level == 5 || (level == 9 && !d64) || (level == 1 && d64)) {
                    continue;
                }
                let e = zip_with_7zz(dir.path(), data, method, level);
                if e.method == 0 {
                    continue;
                }
                let ours = encode(d64, level, data);
                if ours != e.packed {
                    let first = ours.iter().zip(e.packed.iter()).position(|(a, b)| a != b);
                    panic!(
                        "{method} -mx{level} {name}: output differs (ours {} bytes, 7zz {} bytes, first diff at {:?})",
                        ours.len(),
                        e.packed.len(),
                        first
                    );
                }
                checked += 1;
            }
        }
    }
    eprintln!("byte-identical streams: {checked}");
    assert!(checked > 50);
}

#[test]
fn roundtrip_corpus() {
    for d64 in [false, true] {
        for level in [0u32, 1, 5, 9] {
            for (name, data) in sz_testutil::small_corpus() {
                if data.len() > 400_000 && level == 9 {
                    continue;
                }
                let packed = encode(d64, level, &data);
                let mut dec = DeflateDecoder::new(d64);
                let out = decode_to_vec(&mut dec, &packed, Some(data.len() as u64)).unwrap();
                assert!(out == data, "d64={d64} level={level} {name}");
            }
        }
    }
}

#[test]
fn empty_input_is_stored_final_block() {
    let packed = encode(false, 5, &[]);
    assert_eq!(packed, [0x01, 0x00, 0x00, 0xFF, 0xFF]);
}

/// A reader returning tiny pieces: the match finder's ReadBlock loop must give the same output.
struct Trickle<'a>(&'a [u8], usize);
impl std::io::Read for Trickle<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.1 = (self.1 * 31 + 7) % 1013;
        let n = (1 + self.1).min(buf.len()).min(self.0.len());
        buf[..n].copy_from_slice(&self.0[..n]);
        self.0 = &self.0[n..];
        Ok(n)
    }
}

#[test]
fn stream_input_pieces_same_output() {
    let data = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 700_000, 8);
    for (d64, level) in [(false, 1u32), (false, 7), (true, 5)] {
        let whole = encode(d64, level, &data);
        let mut enc = DeflateEncoder::new(d64);
        enc.set_props(&[(CoderPropId::Level, PropValue::U32(level))]).unwrap();
        let mut out = Vec::new();
        enc.encode(&mut Trickle(&data, 0), &mut out, None, None).unwrap();
        assert!(out == whole, "d64={d64} level={level}");
    }
}

#[test]
fn props_normalize_matches_7zip() {
    use sz_deflate::DeflateProps;
    let n = |l: u32| DeflateProps::with_level(l).normalized();
    let p = n(1);
    assert_eq!((p.algo, p.fb, p.bt_mode, p.mc, p.num_passes), (0, 32, 0, 32, 1));
    let p = n(5);
    assert_eq!((p.algo, p.fb, p.bt_mode, p.mc, p.num_passes), (1, 32, 1, 32, 1));
    let p = n(7);
    assert_eq!((p.algo, p.fb, p.bt_mode, p.mc, p.num_passes), (1, 64, 1, 48, 3));
    let p = n(9);
    assert_eq!((p.algo, p.fb, p.bt_mode, p.mc, p.num_passes), (1, 128, 1, 80, 10));
    let p = DeflateProps::default().normalized();
    assert_eq!(p.level, 5);
    // explicit properties override the level defaults
    let mut enc = DeflateEncoder::new(false);
    enc.set_props(&[
        (CoderPropId::Level, PropValue::U32(9)),
        (CoderPropId::NumFastBytes, PropValue::U32(258)),
        (CoderPropId::NumPasses, PropValue::U32(1)),
        (CoderPropId::Algorithm, PropValue::U32(0)),
        (CoderPropId::MatchFinderCycles, PropValue::U32(5)),
    ])
    .unwrap();
    let p = enc.deflate_props().normalized();
    assert_eq!((p.level, p.algo, p.fb, p.bt_mode, p.mc, p.num_passes), (9, 0, 258, 0, 5, 1));
    assert!(enc.set_props(&[(CoderPropId::DictionarySize, PropValue::U32(1))]).is_err());
    assert!(enc.set_props(&[(CoderPropId::Level, PropValue::Str("x".into()))]).is_err());
    let data = sz_testutil::gen_data(sz_testutil::DataKind::Text, 100_000, 2);
    let packed = encode_to_vec(&mut enc, &data).unwrap();
    let back = decode_to_vec(&mut DeflateDecoder::new(false), &packed, None).unwrap();
    assert!(back == data);
}

#[test]
fn explicit_props_identity_with_7zz() {
    if sz_testutil::reference_7zz().is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let data = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 300_000, 31);
    let f = dir.path().join("f.bin");
    std::fs::write(&f, &data).unwrap();
    for (args, props) in [
        (vec!["-mfb=100", "-mpass=2"], vec![(CoderPropId::NumFastBytes, 100u32), (CoderPropId::NumPasses, 2)]),
        (vec!["-mx=5", "-mfb=258"], vec![(CoderPropId::Level, 5), (CoderPropId::NumFastBytes, 258)]),
        (vec!["-mx=9", "-mmc=10"], vec![(CoderPropId::Level, 9), (CoderPropId::MatchFinderCycles, 10)]),
        (vec!["-mx=3", "-ma=1"], vec![(CoderPropId::Level, 3), (CoderPropId::Algorithm, 1)]),
    ] {
        let _ = std::fs::remove_file(dir.path().join("x.zip"));
        let mut a = vec!["a", "-tzip", "-mm=Deflate", "-mmt=1", "-bso0", "x.zip", "f.bin"];
        a.extend(args.iter());
        sz_testutil::run_7zz(&a, Some(dir.path()));
        let e = parse_single_entry_zip(&std::fs::read(dir.path().join("x.zip")).unwrap());
        let mut enc = DeflateEncoder::new(false);
        let p: Vec<_> = props.iter().map(|&(id, v)| (id, PropValue::U32(v))).collect();
        enc.set_props(&p).unwrap();
        let ours = encode_to_vec(&mut enc, &data).unwrap();
        assert!(ours == e.packed, "{args:?}");
    }
}

/// One encoder object used for many inputs (as the zip handler does per entry), with property
/// changes in between: every output equals that of a fresh encoder.
#[test]
fn reused_encoder_same_output_as_fresh() {
    let corpus = sz_testutil::small_corpus();
    for d64 in [false, true] {
        let mut enc = DeflateEncoder::new(d64);
        for level in [5u32, 9, 1, 7, 5, 3] {
            enc.set_props(&[(CoderPropId::Level, PropValue::U32(level))]).unwrap();
            for (name, data) in corpus.iter().filter(|(_, d)| d.len() <= 300_000) {
                let ours = encode_to_vec(&mut enc, data).unwrap();
                assert!(ours == encode(d64, level, data), "d64={d64} level={level} {name}");
            }
        }
    }
}

/// A multi-entry zip made by 7zz (one encoder for all entries, -mmt=1): each entry is
/// byte-identical to ours when encoded with one reused encoder.
#[test]
fn multi_entry_zip_identity_with_7zz() {
    if sz_testutil::reference_7zz().is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for i in 0..40u64 {
        let kind = [sz_testutil::DataKind::Text, sz_testutil::DataKind::Mixed, sz_testutil::DataKind::Binary][i as usize % 3];
        let len = [0usize, 1, 100, 4096, 20_000, 70_000][i as usize % 6] + i as usize * 37;
        files.push((format!("f{i:02}.bin"), sz_testutil::gen_data(kind, len, 100 + i)));
    }
    for (n, d) in &files {
        std::fs::write(dir.path().join(n), d).unwrap();
    }
    for level in [1u32, 5, 9] {
        let _ = std::fs::remove_file(dir.path().join("m.zip"));
        let mx = format!("-mx={level}");
        sz_testutil::run_7zz(&["a", "-tzip", "-mm=Deflate", &mx, "-mmt=1", "-bso0", "m.zip", "f*.bin"], Some(dir.path()));
        let zip = std::fs::read(dir.path().join("m.zip")).unwrap();
        let mut enc = DeflateEncoder::new(false);
        enc.set_props(&[(CoderPropId::Level, PropValue::U32(level))]).unwrap();
        let u16_at = |o: usize| u16::from_le_bytes([zip[o], zip[o + 1]]) as usize;
        let u32_at = |o: usize| u32::from_le_bytes([zip[o], zip[o + 1], zip[o + 2], zip[o + 3]]) as usize;
        let mut off = 0;
        let mut checked = 0;
        while off + 30 <= zip.len() && u32_at(off) == 0x04034b50 {
            assert_eq!(u16_at(off + 6) & 8, 0);
            let name = String::from_utf8(zip[off + 30..off + 30 + u16_at(off + 26)].to_vec()).unwrap();
            let start = off + 30 + u16_at(off + 26) + u16_at(off + 28);
            let packed = &zip[start..start + u32_at(off + 18)];
            if u16_at(off + 8) == 8 {
                let data = &files.iter().find(|(n, _)| *n == name).unwrap().1;
                let ours = encode_to_vec(&mut enc, data).unwrap();
                assert!(ours == packed, "level {level} {name}");
                checked += 1;
            }
            off = start + packed.len();
        }
        assert!(checked > 30, "level {level}: {checked}");
    }
}
