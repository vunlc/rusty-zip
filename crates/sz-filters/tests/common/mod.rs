//! Minimal 7z header parsing for differential tests: finds the packed streams of the first
//! folder of an archive created with `-mhc=off` and maps BCJ2 streams to them.
#![allow(dead_code)]

use std::path::Path;

pub struct Coder {
    pub id: Vec<u8>,
    pub num_in: usize,
    pub num_out: usize,
    pub props: Vec<u8>,
}

pub struct Folder {
    pub coders: Vec<Coder>,
    /// (in_index, out_index)
    pub bind_pairs: Vec<(usize, usize)>,
    /// in-stream indices that are packed streams, in pack order
    pub packed: Vec<usize>,
}

pub struct ArcInfo {
    pub pack_streams: Vec<(usize, usize)>, // (offset, size) in archive bytes
    pub folder: Folder,
}

struct R<'a> {
    d: &'a [u8],
    p: usize,
}

impl R<'_> {
    fn byte(&mut self) -> u8 {
        let b = self.d[self.p];
        self.p += 1;
        b
    }
    fn num(&mut self) -> u64 {
        let first = self.byte();
        let mut mask = 0x80u8;
        let mut value = 0u64;
        for i in 0..8 {
            if first & mask == 0 {
                let high = (first & (mask.wrapping_sub(1))) as u64;
                value += high << (8 * i);
                return value;
            }
            value |= (self.byte() as u64) << (8 * i);
            mask >>= 1;
        }
        value
    }
}

pub fn parse(arc: &[u8]) -> ArcInfo {
    assert_eq!(&arc[..6], b"7z\xBC\xAF\x27\x1C");
    let next_off = u64::from_le_bytes(arc[12..20].try_into().unwrap()) as usize;
    let next_size = u64::from_le_bytes(arc[20..28].try_into().unwrap()) as usize;
    let hdr = &arc[32 + next_off..32 + next_off + next_size];
    let mut r = R { d: hdr, p: 0 };
    assert_eq!(r.byte(), 0x01, "expected plain kHeader (use -mhc=off)");
    assert_eq!(r.byte(), 0x04, "expected MainStreamsInfo");
    assert_eq!(r.byte(), 0x06, "expected PackInfo");
    let pack_pos = r.num() as usize;
    let n = r.num() as usize;
    assert_eq!(r.byte(), 0x09);
    let mut sizes = Vec::new();
    for _ in 0..n {
        sizes.push(r.num() as usize);
    }
    let mut b = r.byte();
    if b == 0x0A {
        panic!("pack CRCs not supported");
    }
    assert_eq!(b, 0);
    let mut pack_streams = Vec::new();
    let mut off = 32 + pack_pos;
    for s in sizes {
        pack_streams.push((off, s));
        off += s;
    }
    assert_eq!(r.byte(), 0x07, "expected UnpackInfo");
    assert_eq!(r.byte(), 0x0B);
    let nf = r.num();
    assert!(nf >= 1);
    assert_eq!(r.byte(), 0);
    let nc = r.num() as usize;
    let mut coders = Vec::new();
    let (mut tin, mut tout) = (0, 0);
    for _ in 0..nc {
        b = r.byte();
        let id_size = (b & 0xf) as usize;
        let id = hdr[r.p..r.p + id_size].to_vec();
        r.p += id_size;
        let (ni, no) = if b & 0x10 != 0 {
            (r.num() as usize, r.num() as usize)
        } else {
            (1, 1)
        };
        let mut props = Vec::new();
        if b & 0x20 != 0 {
            let ps = r.num() as usize;
            props = hdr[r.p..r.p + ps].to_vec();
            r.p += ps;
        }
        tin += ni;
        tout += no;
        coders.push(Coder {
            id,
            num_in: ni,
            num_out: no,
            props,
        });
    }
    let nbp = tout - 1;
    let mut bind_pairs = Vec::new();
    for _ in 0..nbp {
        bind_pairs.push((r.num() as usize, r.num() as usize));
    }
    let npacked = tin - nbp;
    let mut packed = Vec::new();
    if npacked == 1 {
        for i in 0..tin {
            if !bind_pairs.iter().any(|bp| bp.0 == i) {
                packed.push(i);
                break;
            }
        }
    } else {
        for _ in 0..npacked {
            packed.push(r.num() as usize);
        }
    }
    ArcInfo {
        pack_streams,
        folder: Folder {
            coders,
            bind_pairs,
            packed,
        },
    }
}

impl ArcInfo {
    /// Bytes of pack stream that feeds in-stream `in_index`, following Copy coders.
    pub fn stream_for_in<'a>(&self, arc: &'a [u8], in_index: usize) -> &'a [u8] {
        if let Some(k) = self.folder.packed.iter().position(|&x| x == in_index) {
            let (o, s) = self.pack_streams[k];
            return &arc[o..o + s];
        }
        let (_, out_idx) = *self
            .folder
            .bind_pairs
            .iter()
            .find(|bp| bp.0 == in_index)
            .expect("bound");
        // find the coder owning out_idx (must be Copy, 1 in / 1 out)
        let (mut bi, mut bo) = (0, 0);
        for c in &self.folder.coders {
            if out_idx >= bo && out_idx < bo + c.num_out {
                assert_eq!(c.id, vec![0u8], "only Copy coders can be followed");
                return self.stream_for_in(arc, bi);
            }
            bi += c.num_in;
            bo += c.num_out;
        }
        panic!("out stream not found")
    }

    /// First in-stream index of the coder with method id `id`.
    pub fn coder_in_base(&self, id: &[u8]) -> usize {
        let mut bi = 0;
        for c in &self.folder.coders {
            if c.id == id {
                return bi;
            }
            bi += c.num_in;
        }
        panic!("coder {id:x?} not found")
    }

    pub fn coder_props(&self, id: &[u8]) -> Vec<u8> {
        self.folder
            .coders
            .iter()
            .find(|c| c.id == id)
            .map(|c| c.props.clone())
            .unwrap_or_default()
    }
}

/// Runs reference 7zz to create `<dir>/a.7z` from `files` (relative names in `dir`) and
/// returns the archive bytes.
pub fn make_7z(dir: &Path, args: &[&str], files: &[&str]) -> Vec<u8> {
    let arc = dir.join("a.7z");
    let _ = std::fs::remove_file(&arc);
    let mut a = vec![
        "a",
        "-t7z",
        "-mhc=off",
        "-mmt=1",
        "-bd",
        "-y",
        arc.to_str().unwrap(),
    ];
    a.extend_from_slice(args);
    a.extend_from_slice(files);
    sz_testutil::run_7zz(&a, Some(dir));
    std::fs::read(&arc).unwrap()
}

/// Order of items in the archive (= order of data in a solid block) as (name, size).
pub fn listing(dir: &Path) -> Vec<(String, u64)> {
    let out = sz_testutil::run_7zz(&["l", "-slt", "a.7z"], Some(dir));
    let mut v = Vec::new();
    let mut name = None;
    for line in out.lines() {
        if let Some(p) = line.strip_prefix("Path = ") {
            name = Some(p.to_string());
        } else if let Some(s) = line.strip_prefix("Size = ") {
            if let Some(n) = name.take() {
                v.push((n, s.trim().parse().unwrap()));
            }
        }
    }
    v
}

pub fn scratch_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("sz-filters-test-{}-{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Test corpus: synthetic x86/ARM64-like data, random data, and a real universal binary
/// (x86_64 + arm64e) when available, plus an odd tail.
pub fn corpus(seed: u64) -> Vec<u8> {
    use sz_testutil::{DataKind, gen_data};
    let mut v = gen_data(DataKind::Binary, 700_000, seed);
    v.extend(gen_data(DataKind::Random, 150_000, seed + 1));
    v.extend(gen_data(DataKind::Mixed, 150_000, seed + 2));
    if let Ok(d) = std::fs::read("/usr/lib/dyld") {
        v.extend_from_slice(&d[..d.len().min(3_000_000)]);
    }
    v.extend_from_slice(&[0xe8, 0x01, 0x02]);
    v
}
