//! SquashFS LZMA variants built at test time by a minimal test-only SquashFS 4.0 writer:
//!  * method 2 (LZMA, 13-byte per-block header: props + unpacked size), and
//!  * "LZMA Spec": header says ZLIB, blocks are raw LZMA streams without properties (7-Zip's
//!    `_needCheckLzma` path).
//!
//! Block data is compressed with the `xz` command line tool (tests skip if it's missing).
//! reference/7zz is the oracle.

mod img_common;

use img_common::*;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use sz_core::{InArchive, PropId, PropValue};
use sz_formats::squashfs;

fn create() -> Box<dyn InArchive> {
    (squashfs::arc_info().create)()
}

fn xz(args: &[&str], data: &[u8]) -> Option<Vec<u8>> {
    let mut child = Command::new("xz").args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    let mut stdin = child.stdin.take()?;
    let input = data.to_vec();
    let t = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let out = child.wait_with_output().ok()?;
    t.join().ok()?;
    out.status.success().then_some(out.stdout)
}

fn have_xz() -> bool {
    xz(&["--format=raw", "--lzma1=dict=4KiB", "-c"], b"x").is_some()
}

/// LZMA method 2 block: 5 props + u64 unpacked size + LZMA data (end marker present).
fn lzma_block(data: &[u8]) -> Vec<u8> {
    let mut v = xz(&["--format=lzma", "--lzma1=dict=64KiB", "-c"], data).unwrap();
    v[5..13].copy_from_slice(&(data.len() as u64).to_le_bytes());
    v
}

/// Raw LZMA (lc3 lp0 pb2 = props 0x5D) without header, dictionary <= block size.
fn lzma_spec_block(data: &[u8]) -> Vec<u8> {
    xz(&["--format=raw", "--lzma1=dict=4KiB,lc=3,lp=0,pb=2", "-c"], data).unwrap()
}

enum Entry {
    File(&'static str, Vec<u8>),
    Link(&'static str, &'static str),
    Dir(&'static str, Vec<Entry>),
}

const BLOCK_LOG: u32 = 12;
const BLOCK_SIZE: usize = 1 << BLOCK_LOG;
const MTIME: u32 = 1_680_674_828;

struct Builder<'a> {
    out: Vec<u8>,
    compress: &'a dyn Fn(&[u8]) -> Vec<u8>,
    inodes: Vec<u8>,
    dirs: Vec<u8>,
    num_inodes: u32,
}

impl Builder<'_> {
    /// Writes file data blocks; returns (start, block size words).
    fn write_data(&mut self, data: &[u8]) -> (u32, Vec<u32>) {
        let start = self.out.len() as u32;
        let mut sizes = Vec::new();
        for chunk in data.chunks(BLOCK_SIZE) {
            let c = (self.compress)(chunk);
            if c.len() < chunk.len() {
                sizes.push(c.len() as u32);
                self.out.extend_from_slice(&c);
            } else {
                sizes.push(chunk.len() as u32 | (1 << 24));
                self.out.extend_from_slice(chunk);
            }
        }
        (start, sizes)
    }

    fn inode_header(&mut self, typ: u16, mode: u16) -> u32 {
        let off = self.inodes.len() as u32;
        self.num_inodes += 1;
        let ino = self.num_inodes;
        let v = &mut self.inodes;
        v.extend_from_slice(&typ.to_le_bytes());
        v.extend_from_slice(&mode.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes()); // uid idx
        v.extend_from_slice(&0u16.to_le_bytes()); // gid idx
        v.extend_from_slice(&MTIME.to_le_bytes());
        v.extend_from_slice(&ino.to_le_bytes());
        off
    }

    /// Adds `entries` (recursively) and the directory itself; returns its inode offset.
    fn add_dir(&mut self, entries: &[Entry]) -> u32 {
        // children first (their inode offsets are needed by the listing)
        let mut kids: Vec<(String, u16, u32)> = Vec::new();
        for e in entries {
            match e {
                Entry::File(name, data) => {
                    let (start, sizes) = self.write_data(data);
                    let off = self.inode_header(2, 0o644);
                    let v = &mut self.inodes;
                    v.extend_from_slice(&start.to_le_bytes());
                    v.extend_from_slice(&u32::MAX.to_le_bytes()); // no fragment
                    v.extend_from_slice(&0u32.to_le_bytes());
                    v.extend_from_slice(&(data.len() as u32).to_le_bytes());
                    for s in sizes {
                        v.extend_from_slice(&s.to_le_bytes());
                    }
                    kids.push((name.to_string(), 2, off));
                }
                Entry::Link(name, target) => {
                    let off = self.inode_header(3, 0o777);
                    let v = &mut self.inodes;
                    v.extend_from_slice(&1u32.to_le_bytes());
                    v.extend_from_slice(&(target.len() as u32).to_le_bytes());
                    v.extend_from_slice(target.as_bytes());
                    kids.push((name.to_string(), 3, off));
                }
                Entry::Dir(name, sub) => {
                    let off = self.add_dir(sub);
                    kids.push((name.to_string(), 1, off));
                }
            }
        }
        // directory listing (single header, all inodes in metablock 0)
        let listing_off = self.dirs.len() as u32;
        if !kids.is_empty() {
            let d = &mut self.dirs;
            d.extend_from_slice(&(kids.len() as u32 - 1).to_le_bytes());
            d.extend_from_slice(&0u32.to_le_bytes()); // inode metablock start
            d.extend_from_slice(&1u32.to_le_bytes()); // base inode number
            for (name, typ, off) in &kids {
                d.extend_from_slice(&(*off as u16).to_le_bytes());
                d.extend_from_slice(&0i16.to_le_bytes());
                d.extend_from_slice(&typ.to_le_bytes());
                d.extend_from_slice(&(name.len() as u16 - 1).to_le_bytes());
                d.extend_from_slice(name.as_bytes());
            }
        }
        let listing_size = self.dirs.len() as u32 - listing_off;
        let off = self.inode_header(1, 0o755);
        let v = &mut self.inodes;
        v.extend_from_slice(&0u32.to_le_bytes()); // dir metablock start
        v.extend_from_slice(&2u32.to_le_bytes()); // nlink
        v.extend_from_slice(&((listing_size + 3) as u16).to_le_bytes());
        v.extend_from_slice(&(listing_off as u16).to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes()); // parent
        off
    }

    fn write_metablock(&mut self, data: &[u8]) -> u64 {
        assert!(data.len() <= 8192);
        let pos = self.out.len() as u64;
        let c = (self.compress)(data);
        if c.len() < data.len() {
            self.out.extend_from_slice(&(c.len() as u16).to_le_bytes());
            self.out.extend_from_slice(&c);
        } else {
            self.out.extend_from_slice(&(data.len() as u16 | 0x8000).to_le_bytes());
            self.out.extend_from_slice(data);
        }
        pos
    }
}

/// Builds a SquashFS 4.0 image with header method `method`.
fn build(method: u16, compress: &dyn Fn(&[u8]) -> Vec<u8>, root: &[Entry]) -> Vec<u8> {
    let mut b = Builder { out: vec![0u8; 96], compress, inodes: Vec::new(), dirs: Vec::new(), num_inodes: 0 };
    let root_off = b.add_dir(root);
    let inodes = std::mem::take(&mut b.inodes);
    let dirs = std::mem::take(&mut b.dirs);
    let inode_table = b.write_metablock(&inodes);
    let dir_table = b.write_metablock(&dirs);
    let frag_table = b.out.len() as u64; // end of the directory table (no fragments)
    let ids_block = b.write_metablock(&0u32.to_le_bytes());
    let id_table = b.out.len() as u64;
    b.out.extend_from_slice(&ids_block.to_le_bytes());
    let bytes_used = b.out.len() as u64;
    let mut sb = Vec::with_capacity(96);
    sb.extend_from_slice(b"hsqs");
    sb.extend_from_slice(&b.num_inodes.to_le_bytes());
    sb.extend_from_slice(&MTIME.to_le_bytes());
    sb.extend_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
    sb.extend_from_slice(&0u32.to_le_bytes()); // fragments
    sb.extend_from_slice(&method.to_le_bytes());
    sb.extend_from_slice(&(BLOCK_LOG as u16).to_le_bytes());
    sb.extend_from_slice(&(1u16 << 4).to_le_bytes()); // NO_FRAGMENTS
    sb.extend_from_slice(&1u16.to_le_bytes()); // id count
    sb.extend_from_slice(&4u16.to_le_bytes());
    sb.extend_from_slice(&0u16.to_le_bytes());
    sb.extend_from_slice(&(root_off as u64).to_le_bytes());
    sb.extend_from_slice(&bytes_used.to_le_bytes());
    sb.extend_from_slice(&id_table.to_le_bytes());
    sb.extend_from_slice(&u64::MAX.to_le_bytes()); // xattr
    sb.extend_from_slice(&inode_table.to_le_bytes());
    sb.extend_from_slice(&dir_table.to_le_bytes());
    sb.extend_from_slice(&frag_table.to_le_bytes());
    sb.extend_from_slice(&u64::MAX.to_le_bytes()); // export
    b.out[..96].copy_from_slice(&sb);
    let pad = (4096 - b.out.len() % 4096) % 4096;
    b.out.resize(b.out.len() + pad, 0);
    b.out
}

fn tree() -> Vec<Entry> {
    let text = sz_testutil::gen_data(sz_testutil::DataKind::Text, 20_000, 3);
    let rnd = sz_testutil::gen_data(sz_testutil::DataKind::Random, 5_000, 4);
    let mixed = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 9_000, 5);
    vec![
        Entry::File("a.txt", text),
        Entry::File("empty", Vec::new()),
        Entry::Link("link", "a.txt"),
        Entry::Dir("sub", vec![Entry::File("r.bin", rnd), Entry::File("m.bin", mixed)]),
    ]
}

fn check(name: &str, method: u16, compress: &dyn Fn(&[u8]) -> Vec<u8>, expect_method: &str) {
    let dir = scratch("sqfs-lzma");
    let img = build(method, compress, &tree());
    let path = dir.path().join(name);
    std::fs::write(&path, &img).unwrap();
    let mut h = open_path(create, &path).unwrap();
    assert_eq!(h.archive_property(PropId::Method).unwrap(), PropValue::Str(expect_method.into()));
    assert_eq!(h.num_items(), 6);
    let r = test_all(&mut *h);
    assert!(all_ok(&r), "{r:?}");
    if have_7zz() {
        compare_listing(&*h, &path, "SquashFS", &[]);
        compare_extract(&mut *h, &path, "SquashFS");
    }
    check_contents(&mut *h, &path);
}

fn check_contents(h: &mut dyn InArchive, arc: &Path) {
    let (data, _) = extract(h, None);
    let t = tree();
    let mut want = std::collections::BTreeMap::new();
    fn walk(prefix: &str, es: &[Entry], want: &mut std::collections::BTreeMap<String, Vec<u8>>) {
        for e in es {
            match e {
                Entry::File(n, d) => {
                    want.insert(format!("{prefix}{n}"), d.clone());
                }
                Entry::Link(n, t) => {
                    want.insert(format!("{prefix}{n}"), t.as_bytes().to_vec());
                }
                Entry::Dir(n, sub) => walk(&format!("{prefix}{n}/"), sub, want),
            }
        }
    }
    walk("", &t, &mut want);
    for i in 0..h.num_items() {
        if is_dir(h, i) {
            continue;
        }
        let p = ui_path(h, i, arc);
        assert_eq!(Some(&data[&i]), want.get(&p), "{p}");
    }
}

#[test]
fn lzma_method() {
    if !have_xz() {
        eprintln!("note: xz not found, skipping");
        return;
    }
    check("lzma.squashfs", 2, &lzma_block, "LZMA");
}

#[test]
fn lzma_spec_without_props() {
    if !have_xz() {
        eprintln!("note: xz not found, skipping");
        return;
    }
    check("lzma_spec.squashfs", 1, &lzma_spec_block, "LZMA Spec");
}

#[test]
fn builder_zlib_sanity() {
    let zlib = |d: &[u8]| {
        let mut e = sz_deflate::ZlibEncoder::new();
        sz_core::codec::encode_to_vec(&mut e, d).unwrap()
    };
    check("zlib.squashfs", 1, &zlib, "ZLIB");
}
