//! Throughput of the RAR decoders (through the handlers, `test` mode) compared with
//! `7zz t` on the same fixtures. Prints MB/s; in release builds fails only when we are much
//! slower than 7zz.

mod rar_common;

use rar_common::*;
use std::time::{Duration, Instant};
use sz_core::{InArchive, OpResult, PropId, PropValue};
use sz_formats::rar::{Rar5Handler, RarHandler};

fn create_rar() -> Box<dyn InArchive> {
    Box::new(RarHandler::new())
}
fn create_rar5() -> Box<dyn InArchive> {
    Box::new(Rar5Handler::new())
}

fn best_of<F: FnMut()>(n: usize, mut f: F) -> Duration {
    let mut best = Duration::MAX;
    for _ in 0..n {
        let t = Instant::now();
        f();
        best = best.min(t.elapsed());
    }
    best
}

#[test]
fn rar_decode_speed_vs_7zz() {
    if !have_7zz() {
        return;
    }
    let exe = sz_testutil::reference_7zz().unwrap();
    // process start-up + open cost of 7zz, measured on a tiny archive
    let tiny = fixture("rar5_stored.rar");
    let startup = best_of(5, || {
        std::process::Command::new(&exe).args(["t", tiny.to_str().unwrap()]).output().unwrap();
    });
    let cases: [(&str, Create, &str); 8] = [
        ("rar_ppmd_lzss_conversion.rar", create_rar, "RAR3 PPMd+LZ"),
        ("rar_multi_lzss_blocks.rar", create_rar, "RAR3 LZ"),
        ("rar_filter.rar", create_rar, "RAR3 LZ+VM filters"),
        ("rar_compress_best.rar", create_rar, "RAR3 best"),
        ("rar15-comment.rar", create_rar, "RAR1.5"),
        ("rar2-unix-owner.rar", create_rar, "RAR2"),
        ("rar5_multiarchive.part01.rar", create_rar5, "RAR5 volumes"),
        ("rar3-seektest.sfx", create_rar, "RAR3 sfx"),
    ];
    let mut worst = 0f64;
    for (name, create, what) in cases {
        let path = fixture(name);
        let mut h = open_with(create, &path, Some(PASSWORD)).unwrap();
        let size: u64 = (0..h.num_items())
            .filter_map(|i| match h.item_property(i, PropId::Size).unwrap() {
                PropValue::U64(s) => Some(s),
                _ => None,
            })
            .sum();
        let mut ok = true;
        let ours = best_of(5, || {
            let (_, r) = run_extract(h.as_mut(), true, true, Some(PASSWORD));
            ok &= r.values().all(|x| x.0 == OpResult::Ok);
        });
        assert!(ok, "{name}: test failed");
        let theirs = best_of(5, || {
            let o = std::process::Command::new(&exe).args(["t", "-ppassword", path.to_str().unwrap()]).output().unwrap();
            assert!(o.status.success());
        });
        let theirs_net = theirs.saturating_sub(startup).max(Duration::from_micros(100));
        let mbs = |d: Duration| size as f64 / 1e6 / d.as_secs_f64().max(1e-9);
        let ratio = ours.as_secs_f64() / theirs_net.as_secs_f64();
        eprintln!(
            "{what:22} {name:32} {:>10} B  ours {:>8.2} ms {:>9.1} MB/s | 7zz t {:>8.2} ms (net {:>8.2} ms) {:>9.1} MB/s | ratio {:.2}",
            size,
            ours.as_secs_f64() * 1e3,
            mbs(ours),
            theirs.as_secs_f64() * 1e3,
            theirs_net.as_secs_f64() * 1e3,
            mbs(theirs_net),
            ratio
        );
        if theirs_net > Duration::from_millis(5) {
            worst = worst.max(ratio);
        }
    }
    eprintln!("worst ratio (cases with > 5 ms of 7zz work): {worst:.2}");
    if !cfg!(debug_assertions) {
        assert!(worst < 2.5, "RAR decoding is much slower than 7zz ({worst:.2}x)");
    }
}
