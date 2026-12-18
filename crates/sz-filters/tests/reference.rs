//! Differential tests against reference/7zz: our encoders must produce byte-identical
//! streams, and our decoders must invert 7zz's output.

mod common;

use common::*;
use std::io::{Read, Write};
use sz_core::codec::{FilterReader, FilterWriter};
use sz_core::{CoderPropId, Filter, PropValue};
use sz_filters::*;

fn have_7zz() -> bool {
    if sz_testutil::reference_7zz().is_none() {
        eprintln!("reference 7zz missing: skipping");
        return false;
    }
    true
}

fn encode_with<F: Filter>(f: F, data: &[u8]) -> Vec<u8> {
    let mut w = FilterWriter::new(Vec::new(), f);
    // uneven write sizes to exercise the unfiltered-tail handling
    let mut pos = 0;
    let mut step = 1;
    while pos < data.len() {
        let n = (data.len() - pos).min(step * 7919 % 300_000 + 1);
        w.write_all(&data[pos..pos + n]).unwrap();
        pos += n;
        step += 1;
    }
    w.finish().unwrap()
}

fn decode_with<F: Filter>(f: F, data: &[u8]) -> Vec<u8> {
    let mut r = FilterReader::new(data, f);
    let mut out = Vec::new();
    r.read_to_end(&mut out).unwrap();
    out
}

/// Creates an archive with `-m0=Copy -mf=<mf>` and checks encoder identity and decoding.
fn check_filter(mf: &str, method_id: &[u8], mut make: impl FnMut(bool) -> Box<dyn Filter>) {
    if !have_7zz() {
        return;
    }
    let dir = scratch_dir(&format!("f-{}", mf.replace([':', '='], "_")));
    let data = corpus(11);
    std::fs::write(dir.join("f.bin"), &data).unwrap();
    let arc = make_7z(&dir, &["-m0=Copy", &format!("-mf={mf}")], &["f.bin"]);
    let info = parse(&arc);
    let base = info.coder_in_base(method_id);
    // filter coder's input is bound to Copy's output
    let packed = info.stream_for_in(&arc, base);
    let props = info.coder_props(method_id);
    assert_eq!(packed.len(), data.len());
    let changed = packed.iter().zip(&data).filter(|(a, b)| a != b).count();
    eprintln!(
        "{mf}: {} bytes, {changed} changed by 7zz's filter",
        data.len()
    );
    assert!(
        changed > 0,
        "{mf}: filter changed nothing; test data is not exercising it"
    );

    struct BoxF(Box<dyn Filter>);
    impl Filter for BoxF {
        fn init(&mut self) -> sz_core::Result<()> {
            self.0.init()
        }
        fn filter(&mut self, d: &mut [u8]) -> usize {
            self.0.filter(d)
        }
        fn buffer_size(&self) -> usize {
            self.0.buffer_size()
        }
    }

    // encoder identity
    let enc = make(true);
    assert_eq!(enc.props(), props, "{mf}: props differ");
    let ours = encode_with(BoxF(enc), &data);
    assert_eq!(ours.len(), packed.len());
    if let Some(i) = ours.iter().zip(packed).position(|(a, b)| a != b) {
        panic!("{mf}: encoder output differs from 7zz at byte {i}");
    }
    // decode 7zz output
    let mut dec = make(false);
    dec.set_decoder_props(&props).unwrap();
    dec.init().unwrap();
    let back = decode_with(BoxF(dec), packed);
    assert!(back == data, "{mf}: decoding 7zz output failed");
    let _ = std::fs::remove_dir_all(&dir);
}

fn branch(kind: BranchKind) -> impl FnMut(bool) -> Box<dyn Filter> {
    move |enc| Box::new(BranchFilter::new(kind, enc)) as Box<dyn Filter>
}

#[test]
fn ref_bcj_x86() {
    check_filter("BCJ", &[3, 3, 1, 3], branch(BranchKind::X86));
}
#[test]
fn ref_ppc() {
    check_filter("PPC", &[3, 3, 2, 5], branch(BranchKind::Ppc));
}
#[test]
fn ref_ia64() {
    check_filter("IA64", &[3, 3, 4, 1], branch(BranchKind::Ia64));
}
#[test]
fn ref_arm() {
    check_filter("ARM", &[3, 3, 5, 1], branch(BranchKind::Arm));
}
#[test]
fn ref_armt() {
    check_filter("ARMT", &[3, 3, 7, 1], branch(BranchKind::ArmT));
}
#[test]
fn ref_sparc() {
    check_filter("SPARC", &[3, 3, 8, 5], branch(BranchKind::Sparc));
}
#[test]
fn ref_arm64() {
    check_filter("ARM64", &[0xa], branch(BranchKind::Arm64));
}
#[test]
fn ref_riscv() {
    check_filter("RISCV", &[0xb], branch(BranchKind::RiscV));
}
#[test]
fn ref_arm64_offset() {
    check_filter("ARM64:4096", &[0xa], |enc| {
        let mut f = BranchFilter::new(BranchKind::Arm64, enc);
        if enc {
            f.set_props(&[(CoderPropId::DefaultProp, PropValue::U32(4096))])
                .unwrap();
        }
        Box::new(f)
    });
}
#[test]
fn ref_riscv_offset() {
    check_filter("RISCV:1026", &[0xb], |enc| {
        let mut f = BranchFilter::new(BranchKind::RiscV, enc);
        if enc {
            f.set_props(&[(CoderPropId::BranchOffset, PropValue::U32(1026))])
                .unwrap();
        }
        Box::new(f)
    });
}
#[test]
fn ref_delta() {
    for d in [1u32, 2, 4, 7, 256] {
        let mf = if d == 1 {
            "Delta".to_string()
        } else {
            format!("Delta:{d}")
        };
        check_filter(&mf, &[3], |enc| {
            let mut f = DeltaFilter::new(enc);
            if enc {
                f.set_props(&[(CoderPropId::DefaultProp, PropValue::U32(d))])
                    .unwrap();
            }
            Box::new(f)
        });
    }
}
#[test]
fn ref_swap() {
    check_filter("SWAP2", &[2, 3, 2], |_| Box::new(ByteSwap::new(2)));
    check_filter("SWAP4", &[2, 3, 4], |_| Box::new(ByteSwap::new(4)));
}

#[test]
fn ref_copy() {
    if !have_7zz() {
        return;
    }
    let dir = scratch_dir("copy");
    let data = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 300_001, 5);
    std::fs::write(dir.join("f.bin"), &data).unwrap();
    let arc = make_7z(&dir, &["-m0=Copy"], &["f.bin"]);
    let info = parse(&arc);
    let packed = info.stream_for_in(&arc, 0);
    let mut c = CopyCoder::new();
    let out = sz_core::codec::encode_to_vec(&mut c, &data).unwrap();
    assert_eq!(out, packed);
    let mut input = [packed, b"trailing".as_slice()].concat();
    let mut rd = &input[..];
    let mut back = Vec::new();
    sz_core::Decoder::decode(&mut c, &mut rd, &mut back, Some(data.len() as u64), None).unwrap();
    assert_eq!(back, data);
    assert_eq!(rd, b"trailing", "Copy decoder must consume only its bytes");
    input.clear();
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------- BCJ2

struct Bcj2Out {
    s: [Vec<u8>; 4],
}

fn bcj2_encode(data: &[u8], sub: Option<Vec<u64>>, relat: Option<u32>) -> Bcj2Out {
    let mut e = Bcj2Encoder::new();
    if let Some(r) = relat {
        e.set_props(&[(CoderPropId::DictionarySize, PropValue::U32(r))])
            .unwrap();
    }
    e.set_sub_stream_sizes(sub);
    let (mut m, mut c, mut j, mut r) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut input = data;
    e.encode(
        &mut input,
        &mut m,
        &mut c,
        &mut j,
        &mut r,
        Some(data.len() as u64),
        None,
    )
    .unwrap();
    assert_eq!(
        e.out_sizes(),
        [
            m.len() as u64,
            c.len() as u64,
            j.len() as u64,
            r.len() as u64
        ]
    );
    Bcj2Out { s: [m, c, j, r] }
}

fn bcj2_decode(s: [&[u8]; 4], out_size: u64) -> Vec<u8> {
    let mut d = Bcj2Decoder::new();
    d.set_finish_mode(true);
    let mut out = Vec::new();
    let [mut a, mut b, mut c, mut e] = s;
    d.decode(
        &mut a,
        &mut b,
        &mut c,
        &mut e,
        &mut out,
        Some(out_size),
        None,
    )
    .unwrap();
    for (i, st) in s.iter().enumerate() {
        assert_eq!(
            d.in_processed(i),
            st.len() as u64,
            "stream {i} not fully consumed"
        );
    }
    out
}

fn check_bcj2(tag: &str, args: &[&str], files: &[(&str, Vec<u8>)], relat: Option<u32>) {
    if !have_7zz() {
        return;
    }
    let dir = scratch_dir(tag);
    for (n, d) in files {
        std::fs::write(dir.join(n), d).unwrap();
    }
    let names: Vec<&str> = files.iter().map(|f| f.0).collect();
    let arc = make_7z(&dir, args, &names);
    let info = parse(&arc);
    let base = info.coder_in_base(&[3, 3, 1, 0x1b]);
    let streams: [&[u8]; 4] = std::array::from_fn(|i| info.stream_for_in(&arc, base + i));
    // solid order
    let order = listing(&dir);
    let mut data = Vec::new();
    let mut sizes = Vec::new();
    for (n, s) in &order {
        let f = files.iter().find(|f| f.0 == n).unwrap();
        assert_eq!(f.1.len() as u64, *s);
        data.extend_from_slice(&f.1);
        sizes.push(*s);
    }
    eprintln!(
        "{tag}: {} bytes in {} files -> main {} call {} jump {} rc {}",
        data.len(),
        sizes.len(),
        streams[0].len(),
        streams[1].len(),
        streams[2].len(),
        streams[3].len()
    );
    assert!(streams[1].len() > 0 && streams[2].len() > 0);
    // decode 7zz output
    let back = bcj2_decode(streams, data.len() as u64);
    assert!(back == data, "{tag}: decoding 7zz BCJ2 output failed");
    // encoder identity
    let ours = bcj2_encode(&data, Some(sizes.clone()), relat);
    for i in 0..4 {
        assert_eq!(
            ours.s[i].len(),
            streams[i].len(),
            "{tag}: stream {i} size differs"
        );
        assert!(ours.s[i] == streams[i], "{tag}: stream {i} differs");
    }
    if sizes.len() == 1 {
        // a single file needs no sub-stream info
        let plain = bcj2_encode(&data, None, relat);
        for i in 0..4 {
            assert!(
                plain.s[i] == streams[i],
                "{tag}: stream {i} differs (no sub sizes)"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ref_bcj2_single() {
    check_bcj2("bcj2-1", &["-m0=BCJ2"], &[("f.bin", corpus(21))], None);
}

#[test]
fn ref_bcj2_with_copy_coders() {
    check_bcj2(
        "bcj2-copy",
        &[
            "-m0=BCJ2", "-m1=Copy", "-m2=Copy", "-m3=Copy", "-mb0s0:1", "-mb0s1:2", "-mb0s2:3",
        ],
        &[("f.bin", corpus(22))],
        None,
    );
}

#[test]
fn ref_bcj2_relat_limit() {
    check_bcj2(
        "bcj2-d",
        &["-m0=BCJ2:d=1m"],
        &[("f.bin", corpus(23))],
        Some(1 << 20),
    );
}

#[test]
fn ref_bcj2_solid_multi_file() {
    use sz_testutil::{DataKind, gen_data};
    let mut files = vec![
        ("a.bin", gen_data(DataKind::Binary, 70_001, 1)),
        ("b.exe", gen_data(DataKind::Binary, 3, 2)),
        ("c.dll", gen_data(DataKind::Binary, 300_000, 3)),
        ("d.txt", gen_data(DataKind::Text, 50_000, 4)),
        ("e.bin", gen_data(DataKind::Binary, 1 << 18, 5)),
        ("f.bin", gen_data(DataKind::Binary, (1 << 18) + 1, 6)),
    ];
    if let Ok(d) = std::fs::read("/usr/lib/dyld") {
        files.push(("g.dylib", d[..d.len().min(1_500_000)].to_vec()));
    }
    // a file ending in a marker followed by one starting with an offset
    let mut h = gen_data(DataKind::Binary, 1000, 7);
    h.push(0xe8);
    files.push(("h.bin", h));
    files.push(("i.bin", vec![0x10, 0, 0, 0, 0x0f, 0x80, 1, 2, 3, 4, 5]));
    check_bcj2("bcj2-solid", &["-m0=BCJ2", "-ms=on"], &files, None);
}

// ------------------------------------------------------- big-binary encoding identity

#[test]
fn ref_bcj_x86_large_real_binary() {
    if !have_7zz() {
        return;
    }
    // A few large x86_64/arm64 universal binaries from the system.
    let mut data = Vec::new();
    for p in ["/usr/bin/vim", "/usr/bin/sqlite3", "/usr/bin/dig"] {
        if let Ok(d) = std::fs::read(p) {
            data.extend(d);
        }
    }
    if data.is_empty() {
        return;
    }
    for (mf, kind, id) in [
        ("BCJ", BranchKind::X86, vec![3u8, 3, 1, 3]),
        ("ARM64", BranchKind::Arm64, vec![0xa]),
    ] {
        let dir = scratch_dir(&format!("big-{mf}"));
        std::fs::write(dir.join("f.bin"), &data).unwrap();
        let arc = make_7z(&dir, &["-m0=Copy", &format!("-mf={mf}")], &["f.bin"]);
        let info = parse(&arc);
        let packed = info.stream_for_in(&arc, info.coder_in_base(&id));
        let mut buf = data.clone();
        let mut f = BranchFilter::new(kind, true);
        let n = f.filter(&mut buf);
        assert!(n + 8 >= buf.len());
        assert!(buf == packed, "{mf}: large binary differs");
        let mut d = BranchFilter::new(kind, false);
        let mut back = packed.to_vec();
        d.filter(&mut back);
        assert!(back == data);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
