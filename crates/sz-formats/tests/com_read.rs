//! Compound File (OLE / COM structured storage) handler tests. Fixtures are written by a small
//! test-only CFB writer (v3 / 512-byte sectors and v4 / 4096-byte sectors, mini stream,
//! DIFAT, nested storages, MSI-encoded names) and compared with reference/7zz.

mod misc_common;

use misc_common::*;
use sz_core::{OpResult, PropId, PropValue};
use sz_formats::com;

const FREE: u32 = 0xFFFF_FFFF;
const EOC: u32 = 0xFFFF_FFFE;
const FATSECT: u32 = 0xFFFF_FFFD;
const DIFSECT: u32 = 0xFFFF_FFFC;
const NODID: u32 = 0xFFFF_FFFF;

/// A node of the storage tree.
enum Node {
    Storage { name: Vec<u16>, children: Vec<Node>, time: u64 },
    Stream { name: Vec<u16>, data: Vec<u8>, time: u64 },
}

fn u16s(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

const MSI_CHARS: &[u8; 64] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._";

/// Encodes a stream name the way msi.dll does (two chars of the 64-char table per code unit).
fn msi_name(s: &str, table_prefix: bool) -> Vec<u16> {
    let idx = |c: u8| MSI_CHARS.iter().position(|&x| x == c).unwrap() as u16;
    let b = s.as_bytes();
    let mut out = Vec::new();
    if table_prefix {
        out.push(0x4840);
    }
    let mut i = 0;
    while i < b.len() {
        if i + 1 < b.len() {
            out.push(0x3800 + idx(b[i]) + (idx(b[i + 1]) << 6));
            i += 2;
        } else {
            out.push(0x3800 + idx(b[i]) + (64 << 6));
            i += 1;
        }
    }
    out
}

struct Entry {
    name: Vec<u16>,
    type_: u8,
    left: u32,
    right: u32,
    child: u32,
    sid: u32,
    size: u64,
    time: u64,
    data: Vec<u8>,
}

fn flatten(nodes: &[Node], entries: &mut Vec<Entry>) -> u32 {
    // builds a balanced binary tree over `nodes` (in order), returns the root DID
    fn build(nodes: &[Node], entries: &mut Vec<Entry>) -> u32 {
        if nodes.is_empty() {
            return NODID;
        }
        let mid = nodes.len() / 2;
        let did = entries.len() as u32;
        let (name, type_, time, data) = match &nodes[mid] {
            Node::Storage { name, time, .. } => (name.clone(), 1u8, *time, Vec::new()),
            Node::Stream { name, data, time } => (name.clone(), 2u8, *time, data.clone()),
        };
        entries.push(Entry { name, type_, left: NODID, right: NODID, child: NODID, sid: EOC, size: 0, time, data });
        let left = build(&nodes[..mid], entries);
        let right = build(&nodes[mid + 1..], entries);
        let child = if let Node::Storage { children, .. } = &nodes[mid] { build(children, entries) } else { NODID };
        let e = &mut entries[did as usize];
        e.left = left;
        e.right = right;
        e.child = child;
        did
    }
    build(nodes, entries)
}

/// Writes a compound file. `bits` = 9 (v3) or 12 (v4). `extra_dir_entries` adds unused entries.
fn write_cfb(bits: u32, root_children: Vec<Node>, extra_dir_entries: usize) -> Vec<u8> {
    let ss = 1usize << bits;
    let per = ss / 4;
    let mut entries = vec![Entry {
        name: u16s("Root Entry"),
        type_: 5,
        left: NODID,
        right: NODID,
        child: NODID,
        sid: EOC,
        size: 0,
        time: 0,
        data: Vec::new(),
    }];
    let child = flatten(&root_children, &mut entries);
    entries[0].child = child;

    // mini stream
    let mut mini = Vec::new();
    let mut minifat: Vec<u32> = Vec::new();
    for e in entries.iter_mut().skip(1) {
        if e.type_ != 2 {
            continue;
        }
        e.size = e.data.len() as u64;
        if e.data.is_empty() || e.data.len() >= 4096 {
            continue;
        }
        let first = (mini.len() / 64) as u32;
        let n = e.data.len().div_ceil(64);
        for k in 0..n {
            minifat.push(if k + 1 == n { EOC } else { first + k as u32 + 1 });
        }
        e.sid = first;
        mini.extend_from_slice(&e.data);
        while mini.len() % 64 != 0 {
            mini.push(0);
        }
    }
    let n_dir = (entries.len() + extra_dir_entries).div_ceil(ss / 128);
    let n_minifat = (minifat.len() * 4).div_ceil(ss);
    let n_mini = mini.len().div_ceil(ss);
    let n_big: usize = entries.iter().filter(|e| e.type_ == 2 && e.data.len() >= 4096).map(|e| e.data.len().div_ceil(ss)).sum();
    let n_other = n_dir + n_minifat + n_mini + n_big;
    let (mut f, mut d) = (1usize, 0usize);
    loop {
        let nd = if f > 109 { (f - 109).div_ceil(per - 1) } else { 0 };
        if f * per >= n_other + f + nd {
            d = nd;
            break;
        }
        f += 1;
        let _ = d;
    }
    let total = f + d + n_other;
    let mut fat = vec![FREE; f * per];
    let mut sectors = vec![vec![0u8; ss]; total];
    for e in fat.iter_mut().take(f) {
        *e = FATSECT;
    }
    for e in fat.iter_mut().skip(f).take(d) {
        *e = DIFSECT;
    }
    let mut next = f + d;
    let mut alloc_chain = |count: usize, fat: &mut Vec<u32>| -> u32 {
        if count == 0 {
            return EOC;
        }
        let start = next;
        for k in 0..count {
            fat[start + k] = if k + 1 == count { EOC } else { (start + k + 1) as u32 };
        }
        next += count;
        start as u32
    };
    let dir_start = alloc_chain(n_dir, &mut fat);
    let minifat_start = alloc_chain(n_minifat, &mut fat);
    let mini_start = alloc_chain(n_mini, &mut fat);
    let write_bytes = |sectors: &mut Vec<Vec<u8>>, start: u32, data: &[u8]| {
        for (k, chunk) in data.chunks(ss).enumerate() {
            sectors[start as usize + k][..chunk.len()].copy_from_slice(chunk);
        }
    };
    write_bytes(&mut sectors, mini_start, &mini);
    let mf: Vec<u8> =
        minifat.iter().flat_map(|x| x.to_le_bytes()).chain(std::iter::repeat_n(0xFF, n_minifat * ss)).take(n_minifat * ss).collect();
    write_bytes(&mut sectors, minifat_start, &mf);
    entries[0].sid = mini_start;
    entries[0].size = mini.len() as u64;
    for e in entries.iter_mut().skip(1) {
        if e.type_ == 2 && e.data.len() >= 4096 {
            let n = e.data.len().div_ceil(ss);
            let s = alloc_chain(n, &mut fat);
            e.sid = s;
            let data = std::mem::take(&mut e.data);
            write_bytes(&mut sectors, s, &data);
            e.data = data;
        }
    }
    // directory
    let mut dir = Vec::new();
    for e in &entries {
        let mut b = [0u8; 128];
        for (k, u) in e.name.iter().enumerate() {
            b[2 * k..2 * k + 2].copy_from_slice(&u.to_le_bytes());
        }
        b[64..66].copy_from_slice(&((e.name.len() as u16 + 1) * 2).to_le_bytes());
        b[66] = e.type_;
        b[67] = 1;
        b[68..72].copy_from_slice(&e.left.to_le_bytes());
        b[72..76].copy_from_slice(&e.right.to_le_bytes());
        b[76..80].copy_from_slice(&e.child.to_le_bytes());
        b[100..108].copy_from_slice(&e.time.to_le_bytes());
        b[108..116].copy_from_slice(&(e.time + 10_000_000).to_le_bytes());
        if e.time == 0 {
            b[100..116].fill(0);
        }
        b[116..120].copy_from_slice(&(if e.type_ == 1 { 0 } else { e.sid }).to_le_bytes());
        b[120..128].copy_from_slice(&e.size.to_le_bytes());
        dir.extend_from_slice(&b);
    }
    while dir.len() < n_dir * ss {
        let mut b = [0u8; 128];
        b[68..80].fill(0xFF);
        dir.extend_from_slice(&b);
    }
    write_bytes(&mut sectors, dir_start, &dir);
    // FAT sectors
    let fb: Vec<u8> = fat.iter().flat_map(|x| x.to_le_bytes()).collect();
    write_bytes(&mut sectors, 0, &fb);
    // header + DIFAT
    let mut h = vec![0u8; 512];
    h[..8].copy_from_slice(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
    h[0x18] = 0x3e;
    h[0x1a] = if bits == 9 { 3 } else { 4 };
    h[0x1c..0x1e].copy_from_slice(&0xfffeu16.to_le_bytes());
    h[0x1e] = bits as u8;
    h[0x20] = 6;
    let put = |h: &mut Vec<u8>, off: usize, v: u32| h[off..off + 4].copy_from_slice(&v.to_le_bytes());
    put(&mut h, 0x28, if bits == 9 { 0 } else { n_dir as u32 });
    put(&mut h, 0x2c, f as u32);
    put(&mut h, 0x30, dir_start);
    put(&mut h, 0x38, 4096);
    put(&mut h, 0x3c, minifat_start);
    put(&mut h, 0x40, n_minifat as u32);
    put(&mut h, 0x44, if d > 0 { f as u32 } else { EOC });
    put(&mut h, 0x48, d as u32);
    for k in 0..109 {
        put(&mut h, 0x4c + 4 * k, if k < f { k as u32 } else { FREE });
    }
    let mut rest = (109..f).collect::<Vec<_>>().into_iter();
    for di in 0..d {
        let s = &mut sectors[f + di];
        for k in 0..per - 1 {
            let v = rest.next().map(|x| x as u32).unwrap_or(FREE);
            s[4 * k..4 * k + 4].copy_from_slice(&v.to_le_bytes());
        }
        let nxt = if di + 1 < d { (f + di + 1) as u32 } else { EOC };
        s[ss - 4..].copy_from_slice(&nxt.to_le_bytes());
    }
    h.resize(ss, 0);
    for s in sectors {
        h.extend_from_slice(&s);
    }
    h
}

const T0: u64 = 133_000_000_000_000_000; // 2022-06-18

fn stream(name: &str, data: Vec<u8>, time: u64) -> Node {
    Node::Stream { name: u16s(name), data, time }
}

fn doc_tree() -> Vec<Node> {
    vec![
        stream("\u{5}SummaryInformation", text_bytes(300, 1), 0),
        stream("WordDocument", rand_bytes(9000, 2), 0),
        stream("1Table", text_bytes(4095, 3), 0),
        stream("Data", rand_bytes(4096, 4), 0),
        stream("Empty", Vec::new(), 0),
        Node::Storage {
            name: u16s("ObjectPool"),
            time: T0,
            children: vec![
                Node::Storage {
                    name: u16s("_1234"),
                    time: T0 + 12_345_678,
                    children: vec![
                        stream("\u{1}Ole", rand_bytes(20, 5), 0),
                        stream("a/b", rand_bytes(64, 6), 0),
                        stream("Contents", text_bytes(70_000, 7), T0),
                    ],
                },
                Node::Storage { name: u16s("EmptyDir"), time: 0, children: vec![] },
            ],
        },
        stream("\u{5}DocumentSummaryInformation", rand_bytes(65, 8), 0),
    ]
}

fn msi_tree() -> Vec<Node> {
    vec![
        Node::Stream { name: msi_name("_Tables", true), data: rand_bytes(30, 1), time: 0 },
        Node::Stream { name: msi_name("_StringPool", true), data: text_bytes(500, 2), time: 0 },
        Node::Stream { name: msi_name("File", true), data: rand_bytes(130, 3), time: 0 },
        Node::Stream { name: msi_name("data1.cab", false), data: rand_bytes(20_000, 4), time: 0 },
        stream("\u{5}SummaryInformation", text_bytes(400, 5), 0),
    ]
}

fn check_7zz(data: &[u8], name: &str) {
    if !have_7zz() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path(), name, data);
    let mut h = open_file(Box::new(com::ComHandler::new()), &path).unwrap();
    assert_listing_eq(h.as_ref(), &path, Some("Compound"), &[]);
    assert_extract_eq(h.as_mut(), &path, Some("Compound"), &dir.path().join("out"));
}

#[test]
fn com_v3_doc_matches_7zz() {
    let f = write_cfb(9, doc_tree(), 3);
    let h = open_mem(Box::new(com::ComHandler::new()), f.clone(), None).unwrap();
    assert_eq!(h.archive_property(PropId::Extension).unwrap(), PropValue::Str("doc".into()));
    assert_eq!(h.archive_property(PropId::ClusterSize).unwrap(), PropValue::U32(512));
    assert_eq!(h.archive_property(PropId::PhySize).unwrap(), PropValue::U64(f.len() as u64));
    let paths: Vec<String> = (0..h.num_items()).map(|i| item_path(h.as_ref(), i)).collect();
    assert!(paths.contains(&"ObjectPool/_1234/a_b".to_string()), "{paths:?}");
    assert!(paths.contains(&"[5]SummaryInformation".to_string()), "{paths:?}");
    check_7zz(&f, "test.doc");
}

#[test]
fn com_v4_matches_7zz() {
    let mut tree = doc_tree();
    tree.push(stream("Workbook", rand_bytes(5000, 9), T0));
    tree.remove(1); // no WordDocument -> xls
    let f = write_cfb(12, tree, 40);
    let h = open_mem(Box::new(com::ComHandler::new()), f.clone(), None).unwrap();
    assert_eq!(h.archive_property(PropId::Extension).unwrap(), PropValue::Str("xls".into()));
    assert_eq!(h.archive_property(PropId::ClusterSize).unwrap(), PropValue::U32(4096));
    check_7zz(&f, "test.xls");
}

#[test]
fn com_msi_matches_7zz() {
    let f = write_cfb(9, msi_tree(), 0);
    let h = open_mem(Box::new(com::ComHandler::new()), f.clone(), None).unwrap();
    assert_eq!(h.archive_property(PropId::Extension).unwrap(), PropValue::Str("msi".into()));
    assert_eq!(h.archive_property(PropId::IsNotArcType).unwrap(), PropValue::Empty);
    let paths: Vec<String> = (0..h.num_items()).map(|i| item_path(h.as_ref(), i)).collect();
    let cab = paths.iter().position(|p| p == "data1.cab").expect("cab");
    assert!(paths.contains(&"!_Tables".to_string()), "{paths:?}");
    assert_eq!(h.archive_property(PropId::MainSubfile).unwrap(), PropValue::U32(cab as u32));
    check_7zz(&f, "test.msi");
}

#[test]
fn com_difat_matches_7zz() {
    // > 109 FAT sectors (512-byte sectors) needs DIFAT sectors
    let tree = vec![stream("Big", rand_bytes(7_400_000, 11), T0), stream("small", rand_bytes(100, 12), 0)];
    let f = write_cfb(9, tree, 0);
    assert!(u32::from_le_bytes(f[0x48..0x4c].try_into().unwrap()) >= 1);
    let mut h = open_mem(Box::new(com::ComHandler::new()), f.clone(), None).unwrap();
    let (_, r) = extract(h.as_mut(), None, true);
    assert!(all_ok(&r));
    let s = h.item_stream(0).unwrap().unwrap();
    assert_eq!(s.size().unwrap(), 7_400_000);
    check_7zz(&f, "big.compound");
}

#[test]
fn com_errors() {
    let f = write_cfb(9, doc_tree(), 0);
    // broken signature / version
    let mut g = f.clone();
    g[0x1a] = 5;
    assert!(open_mem(Box::new(com::ComHandler::new()), g, None).is_err());
    // cycle in the tree: root child points to itself through right link
    let mut g = f.clone();
    let dir_start = u32::from_le_bytes(g[0x30..0x34].try_into().unwrap()) as usize;
    let off = (dir_start + 1) * 512 + 128; // entry 1
    g[off + 72..off + 76].copy_from_slice(&1u32.to_le_bytes());
    assert!(open_mem(Box::new(com::ComHandler::new()), g, None).is_err());
    // truncated file: big stream data missing -> data error at extraction
    let tree = vec![stream("Big", rand_bytes(20_000, 1), 0)];
    let f = write_cfb(9, tree, 0);
    let mut h = open_mem(Box::new(com::ComHandler::new()), f[..f.len() - 1000].to_vec(), None).unwrap();
    let (_, r) = extract(h.as_mut(), None, true);
    assert_eq!(r[&0], OpResult::DataError);
}

/// Optional check on real files: `SZ_REAL_COM=/path/a.msi:/path/b.xls cargo test ...`.
#[test]
fn com_real_files_env() {
    let Ok(list) = std::env::var("SZ_REAL_COM") else { return };
    if !have_7zz() {
        return;
    }
    for p in list.split(':').filter(|s| !s.is_empty()) {
        let path = std::path::Path::new(p);
        let mut h = open_file(Box::new(com::ComHandler::new()), path).unwrap();
        assert_listing_eq(h.as_ref(), path, Some("Compound"), &["Tail Size"]);
        let dir = tempfile::tempdir().unwrap();
        assert_extract_eq(h.as_mut(), path, Some("Compound"), dir.path());
        eprintln!("ok: {p} ({} items)", h.num_items());
    }
}

/// Throughput check vs 7zz (run with `--release -- --ignored --nocapture`).
#[test]
#[ignore]
fn com_bench_vs_7zz() {
    if !have_7zz() {
        return;
    }
    let tree = vec![
        stream("Big", rand_bytes(256 << 20, 1), T0),
        Node::Storage {
            name: u16s("Many"),
            time: 0,
            children: (0..2000).map(|i| stream(&format!("s{i:05}"), rand_bytes(3000, i), 0)).collect(),
        },
    ];
    let f = write_cfb(12, tree, 0);
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path(), "bench.compound", &f);
    drop(f);
    let t = std::time::Instant::now();
    let (ok, _) = run_7zz_utc(&["t", "-tCompound", path.to_str().unwrap()]);
    assert!(ok);
    let t7 = t.elapsed();
    let t = std::time::Instant::now();
    let mut h = open_file(Box::new(com::ComHandler::new()), &path).unwrap();
    let (_, r) = extract(h.as_mut(), None, true);
    assert!(all_ok(&r));
    let tr = t.elapsed();
    let t = std::time::Instant::now();
    let (d, r) = extract_all(h.as_mut());
    assert!(all_ok(&r));
    let tx = t.elapsed();
    eprintln!("compound 256 MiB + 2000 small: 7zz t {t7:?}, ours t {tr:?}, ours x-to-memory {tx:?} ({} items)", d.len());
}
