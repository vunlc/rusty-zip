//! The safe scoped input APIs (`with_stream`, `with_input_slice`) give the same match stream
//! as the raw `set_stream` path, for the Deflate configuration (Bt3Zip / Hc3Zip).

use std::io::Read;
use sz_lzfind::MatchFinder;
use sz_testutil::{DataKind, gen_data};

struct Chunky<'a>(&'a [u8], usize);
impl Read for Chunky<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.1 = self.1.wrapping_mul(1103515245).wrapping_add(12345);
        let k = ((self.1 >> 16) % 7000 + 1).min(buf.len()).min(self.0.len());
        buf[..k].copy_from_slice(&self.0[..k]);
        self.0 = &self.0[k..];
        Ok(k)
    }
}

fn zip_mf(bt: bool) -> MatchFinder {
    let mut mf = MatchFinder::new();
    mf.bt_mode = bt;
    mf.num_hash_bytes = 3;
    mf.num_hash_bytes_min = 3;
    mf.cut_value = 24;
    mf
}

/// Drives the finder like the Deflate encoder: get matches, skip len-1 after a long match.
fn drive(mf: &mut MatchFinder, bt: bool) -> Vec<u32> {
    mf.create(1 << 15, 1 << 12, 258, 258 + 1).unwrap();
    mf.init();
    let mut out = Vec::new();
    let mut d = vec![0u32; 2 * 259];
    loop {
        let avail = mf.get_num_available_bytes();
        if avail == 0 {
            break;
        }
        let n = if bt { mf.bt3zip_get_matches(&mut d) } else { mf.hc3zip_get_matches(&mut d) };
        out.push(u32::MAX);
        out.extend_from_slice(&d[..n]);
        if n >= 2 && d[n - 2] >= 8 {
            let k = (d[n - 2] - 1).min(mf.get_num_available_bytes());
            if bt { mf.bt3zip_skip(k) } else { mf.hc3zip_skip(k) }
        }
    }
    assert!(mf.take_error().is_none());
    out
}

#[test]
fn scoped_apis_match_raw_api() {
    let data = gen_data(DataKind::Mixed, 400_000, 11);
    for bt in [true, false] {
        let mut raw = zip_mf(bt);
        let mut src: &[u8] = &data;
        // SAFETY: `src` outlives all uses below; cleared afterwards.
        unsafe { raw.set_stream(&mut src) };
        let expect = drive(&mut raw, bt);
        raw.clear_stream();

        let mut mf = zip_mf(bt);
        let got = mf.with_stream(&mut Chunky(&data, 5), |m| drive(m, bt));
        assert_eq!(got, expect, "with_stream bt={bt}");
        // reuse with a second stream
        let got2 = mf.with_stream(&mut &data[..], |m| drive(m, bt));
        assert_eq!(got2, expect, "with_stream reuse bt={bt}");

        let mut mf = zip_mf(bt);
        let got = mf.with_input_slice(&data, |m| drive(m, bt));
        assert_eq!(got, expect, "with_input_slice bt={bt}");
    }
}

#[test]
fn mt_with_stream_matches_raw() {
    use sz_lzfind::{MatchFinderApi, MatchFinderMt};
    let data = gen_data(DataKind::Text, 300_000, 4);
    let run = |scoped: bool| {
        let mut base = MatchFinder::new();
        base.num_hash_bytes = 4;
        let mut mt = MatchFinderMt::new(base);
        mt.create(1 << 16, 4096, 64, 274).unwrap();
        let body = |m: &mut MatchFinderMt| {
            m.init();
            let mut out = Vec::new();
            let mut d = vec![0u32; 2 * 274];
            while m.get_num_available_bytes() != 0 {
                let n = m.get_matches(&mut d);
                out.extend_from_slice(&d[..n]);
                out.push(u32::MAX);
            }
            out
        };
        if scoped {
            mt.with_stream(&mut Chunky(&data, 3), body)
        } else {
            let mut src: &[u8] = &data;
            // SAFETY: released below before `src` dies.
            unsafe { mt.set_stream(&mut src) };
            let r = body(&mut mt);
            mt.release_stream();
            r
        }
    };
    assert_eq!(run(true), run(false));
}
