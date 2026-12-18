//! Shared helpers for the WIM tests: source trees for `reference/7zz a -twim`, and test-only
//! rewriters that turn a stored WIM into an XPRESS / LZX compressed WIM (literal-only XPRESS
//! Huffman encoder, LZX "uncompressed block" encoder) or into a 2-part split (.swm) set.
//! No WIM samples with compression are bundled (wimlib could not be used), so 7zz decoding
//! these synthetic archives is what validates the encoders.
#![allow(dead_code)]

use std::path::Path;
use sz_core::util::{get_u32, set_u32};
use sz_formats::wim::input::{HASH_SIZE, Header, Resource, STREAM_INFO_SIZE, StreamInfo, header_flags, resource_flags};

/// Writes `data` to `root/rel`, creating parent directories.
pub fn put(root: &Path, rel: &str, data: &[u8]) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, data).unwrap();
}

/// Bytes with values < 15 (fit the 4-bit literal code of the test XPRESS encoder) and no 0xE8.
pub fn nibble_data(len: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2654435761).wrapping_add(1);
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x % 15) as u8
        })
        .collect()
}

pub fn random_data(len: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2654435761).wrapping_add(7);
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 8) as u8
        })
        .collect()
}

pub struct Parsed {
    pub header: Header,
    pub streams: Vec<StreamInfo>,
}

pub fn parse_wim(src: &[u8]) -> Parsed {
    let mut header = Header::default();
    let mut phy = 0;
    assert!(header.parse(src, &mut phy), "bad header");
    let r = header.offset_resource;
    assert_eq!(r.flags & resource_flags::COMPRESSED, 0);
    let t = &src[r.offset as usize..(r.offset + r.pack_size) as usize];
    let mut streams = Vec::new();
    for e in t.chunks(STREAM_INFO_SIZE) {
        let mut s = StreamInfo::default();
        s.resource.parse(e);
        s.part_number = u16::from_le_bytes([e[24], e[25]]);
        s.ref_count = get_u32(e, 26);
        s.hash.copy_from_slice(&e[30..30 + HASH_SIZE]);
        streams.push(s);
    }
    Parsed { header, streams }
}

fn table_bytes(streams: &[StreamInfo]) -> Vec<u8> {
    let mut t = vec![0u8; streams.len() * STREAM_INFO_SIZE];
    for (i, s) in streams.iter().enumerate() {
        s.write_to(&mut t[i * STREAM_INFO_SIZE..]);
    }
    t
}

/// MSB-first bit writer over 16-bit little-endian words (XPRESS / LZX bit streams).
struct Bits {
    words: Vec<u16>,
    cur: u32,
    n: u32,
    total: u64,
}

impl Bits {
    fn new() -> Self {
        Bits { words: Vec::new(), cur: 0, n: 0, total: 0 }
    }
    fn put(&mut self, v: u32, nb: u32) {
        for i in (0..nb).rev() {
            self.cur = (self.cur << 1) | ((v >> i) & 1);
            self.n += 1;
            self.total += 1;
            if self.n == 16 {
                self.words.push(self.cur as u16);
                self.cur = 0;
                self.n = 0;
            }
        }
    }
    /// Pads with zero bits to `num_words` words.
    fn finish(mut self, num_words: usize) -> Vec<u8> {
        if self.n != 0 {
            let n = self.n;
            self.put(0, 16 - n);
        }
        while self.words.len() < num_words {
            self.words.push(0);
        }
        self.words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }
}

/// Literal-only XPRESS Huffman chunk (MS-XCA): symbols 0..14 get 4-bit codes, 15 and the
/// end symbol 256 get 5-bit codes. Returns None if the data has bytes > 15.
pub fn xpress_encode(data: &[u8]) -> Option<Vec<u8>> {
    if data.iter().any(|&b| b > 15) {
        return None;
    }
    let mut lens = [0u8; 512];
    for l in lens.iter_mut().take(15) {
        *l = 4;
    }
    lens[15] = 5;
    lens[256] = 5;
    // canonical codes
    let code = |sym: usize| -> (u32, u32) {
        if sym < 15 {
            (sym as u32, 4)
        } else if sym == 15 {
            (0b11110, 5)
        } else {
            (0b11111, 5)
        }
    };
    let mut out = vec![0u8; 256];
    for i in 0..256 {
        out[i] = lens[2 * i] | (lens[2 * i + 1] << 4);
    }
    let mut bits = Bits::new();
    for &b in data {
        let (c, n) = code(b as usize);
        bits.put(c, n);
    }
    let (c, n) = code(256);
    bits.put(c, n);
    let c_total = bits.total;
    let w = std::cmp::max(2, c_total.div_ceil(16) as usize + 1);
    out.extend_from_slice(&bits.finish(w));
    Some(out)
}

/// LZX (WIM mode) chunk made of one "uncompressed" block. None if the data contains 0xE8
/// (the decoder applies the x86 E8 filter in WIM mode).
pub fn lzx_encode_uncompressed(data: &[u8]) -> Option<Vec<u8>> {
    if data.contains(&0xE8) {
        return None;
    }
    let mut bits = Bits::new();
    bits.put(3, 3);
    if data.len() == 1 << 15 {
        bits.put(1, 1);
    } else {
        bits.put(0, 1);
        bits.put(data.len() as u32, 16);
    }
    // pad to the next 16-bit boundary (the header is never 16-bit aligned here)
    let mut out = bits.finish(0);
    for _ in 0..3 {
        out.extend_from_slice(&1u32.to_le_bytes());
    }
    out.extend_from_slice(data);
    if data.len() & 1 != 0 {
        out.push(0);
    }
    Some(out)
}

/// Literal-only LZMS chunk encoder: range coder (16-bit words, forward) for the "literal"
/// decisions + adaptive literal Huffman code (bits written backward from the end), mirroring
/// the model of LzmsDecoder.cpp (probability history, rebuild every 1024 symbols).
pub fn lzms_encode_literals(data: &[u8]) -> Option<Vec<u8>> {
    // the decoder's x86 filter would change bytes after these opcodes
    if data.iter().any(|b| matches!(b, 0x48 | 0x4C | 0xE8 | 0xE9 | 0xF0 | 0xFF)) {
        return None;
    }
    // range encoder
    let mut words: Vec<u16> = Vec::new();
    let mut low: u64 = 0;
    let mut range: u32 = 0xFFFF_FFFF;
    let shift = |words: &mut Vec<u16>, low: &mut u64| {
        if *low >= 1 << 32 {
            // carry into the already written words
            let mut i = words.len();
            loop {
                i -= 1;
                let (v, c) = words[i].overflowing_add(1);
                words[i] = v;
                if !c {
                    break;
                }
            }
            *low -= 1 << 32;
        }
        words.push((*low >> 16) as u16);
        *low = (*low & 0xFFFF) << 16;
    };
    // probability entry (6-bit, 64-bit history) of the main "is literal" decision
    let mut probs = [(48u32, 0x5555_5555u64); 16];
    let mut state = 0usize;
    // adaptive literal Huffman model
    let mut freqs = vec![1u32; 256];
    let mut lens = vec![0u8; 256];
    let mut codes = vec![0u32; 256];
    let build_codes = |freqs: &[u32], lens: &mut [u8], codes: &mut [u32]| {
        let mut p = vec![0u32; 256];
        sz_lzfind::huffman_generate(freqs, &mut p, lens, 15);
        // canonical codes (by length, then symbol)
        let mut bl_count = [0u32; 17];
        for &l in lens.iter() {
            bl_count[l as usize] += 1;
        }
        bl_count[0] = 0;
        let mut next = [0u32; 17];
        let mut code = 0u32;
        for b in 1..=16 {
            code = (code + bl_count[b - 1]) << 1;
            next[b] = code;
        }
        for (s, &l) in lens.iter().enumerate() {
            if l != 0 {
                codes[s] = next[l as usize];
                next[l as usize] += 1;
            }
        }
    };
    build_codes(&freqs, &mut lens, &mut codes);
    let mut rebuild_rem = 1024;
    let mut bits = Bits::new();
    for &b in data {
        // encode bit 0 (literal)
        if range <= 0xFFFF {
            range <<= 16;
            shift(&mut words, &mut low);
        }
        let (prob_raw, hist) = probs[state];
        let prob = if prob_raw == 0 {
            1
        } else if prob_raw == 64 {
            63
        } else {
            prob_raw
        };
        let bound = (range >> 6) * prob;
        range = bound;
        probs[state] = (prob_raw.wrapping_add(((hist >> 63) as i32) as u32), hist << 1);
        state = (state << 1) & 15;
        // literal symbol
        bits.put(codes[b as usize], lens[b as usize] as u32);
        freqs[b as usize] += 1;
        rebuild_rem -= 1;
        if rebuild_rem == 0 {
            build_codes(&freqs, &mut lens, &mut codes);
            rebuild_rem = 1024;
            for f in freqs.iter_mut() {
                *f = (*f >> 1) + 1;
            }
        }
    }
    // final normalization + flush so that the decoder ends with code == 0
    if range <= 0xFFFF {
        shift(&mut words, &mut low);
    }
    shift(&mut words, &mut low);
    shift(&mut words, &mut low);
    let mut out: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let hb = bits.finish(0);
    // Huffman words are read backward: first word last
    for w in hb.chunks(2).rev() {
        out.extend_from_slice(w);
    }
    // the decoder needs at least 8 bytes
    if out.len() < 8 {
        return None;
    }
    Some(out)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Method {
    Xpress,
    Lzx,
    Lzms,
}

/// Compresses a resource with 32 KiB chunks. Chunks that the test encoder can't handle (or that
/// would not fit) are stored raw (inSize == outSize), like real WIM writers do.
fn compress_resource(data: &[u8], method: Method) -> Vec<u8> {
    const CHUNK: usize = 1 << 15;
    let chunks: Vec<&[u8]> = data.chunks(CHUNK).collect();
    let mut packed: Vec<Vec<u8>> = Vec::new();
    for c in &chunks {
        let enc = match method {
            Method::Xpress => xpress_encode(c),
            Method::Lzx => lzx_encode_uncompressed(c),
            Method::Lzms => lzms_encode_literals(c),
        };
        match enc {
            Some(e) if e.len() < CHUNK && e.len() != c.len() => packed.push(e),
            _ => packed.push(c.to_vec()),
        }
    }
    assert!(data.len() < 1 << 32);
    let mut out = Vec::new();
    let mut off = 0u32;
    for p in &packed[..packed.len() - 1] {
        off += p.len() as u32;
        out.extend_from_slice(&off.to_le_bytes());
    }
    for p in &packed {
        out.extend_from_slice(p);
    }
    out
}

/// Rewrites a stored WIM (as made by `7zz a -twim`) as a compressed WIM.
pub fn compress_wim(src: &[u8], method: Method) -> Vec<u8> {
    let Parsed { mut header, mut streams } = parse_wim(src);
    let mut out = vec![0u8; 0xD0];
    for s in streams.iter_mut() {
        let r = s.resource;
        let data = &src[r.offset as usize..(r.offset + r.pack_size) as usize];
        let mut nr = r;
        nr.offset = out.len() as u64;
        if !data.is_empty() {
            let c = compress_resource(data, method);
            nr.pack_size = c.len() as u64;
            nr.flags |= resource_flags::COMPRESSED;
            out.extend_from_slice(&c);
        }
        s.resource = nr;
    }
    let x = header.xml_resource;
    header.xml_resource.offset = out.len() as u64;
    out.extend_from_slice(&src[x.offset as usize..(x.offset + x.pack_size) as usize]);
    let t = table_bytes(&streams);
    header.offset_resource.offset = out.len() as u64;
    out.extend_from_slice(&t);
    header.flags |= header_flags::COMPRESSION
        | match method {
            Method::Xpress => header_flags::XPRESS,
            Method::Lzx => header_flags::LZX,
            Method::Lzms => header_flags::LZMS,
        };
    header.chunk_size = 1 << 15;
    out[..0xD0].copy_from_slice(&header.to_bytes());
    out
}

/// Splits a stored WIM into a 2-part .swm set: part 1 has the metadata, part 2 the file data.
pub fn split_wim(src: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let Parsed { header, streams } = parse_wim(src);
    let x = header.xml_resource;
    let xml = &src[x.offset as usize..(x.offset + x.pack_size) as usize];
    let mut parts = Vec::new();
    let mut all = streams.clone();
    for part in 1..=2u16 {
        let mut h = header.clone();
        h.part_number = part;
        h.num_parts = 2;
        h.flags |= header_flags::SPANNED;
        let mut out = vec![0u8; 0xD0];
        for (i, s) in streams.iter().enumerate() {
            let want = if s.resource.is_metadata() { 1 } else { 2 };
            if want != part {
                continue;
            }
            let r = s.resource;
            all[i].resource.offset = out.len() as u64;
            all[i].part_number = part;
            out.extend_from_slice(&src[r.offset as usize..(r.offset + r.pack_size) as usize]);
        }
        h.xml_resource.offset = out.len() as u64;
        out.extend_from_slice(xml);
        let own: Vec<StreamInfo> = all.iter().filter(|s| s.part_number == part).cloned().collect();
        let t = table_bytes(if part == 1 { &all } else { &own });
        h.offset_resource = Resource {
            offset: out.len() as u64,
            pack_size: t.len() as u64,
            unpack_size: t.len() as u64,
            flags: resource_flags::METADATA,
            ..Default::default()
        };
        out.extend_from_slice(&t);
        parts.push((h, out));
    }
    // part 1's table must list the part-2 offsets: rebuild it now that they are known
    let (h1, mut p1) = parts.remove(0);
    let (h2, mut p2) = parts.remove(0);
    let t = table_bytes(&all);
    let toff = h1.offset_resource.offset as usize;
    p1[toff..toff + t.len()].copy_from_slice(&t);
    p1[..0xD0].copy_from_slice(&h1.to_bytes());
    p2[..0xD0].copy_from_slice(&h2.to_bytes());
    (p1, p2)
}

/// Replaces the CREATIONTIME / LASTMODIFICATIONTIME values and the GUID so that two WIMs made
/// at different times can be compared byte by byte. Returns the normalized copy.
pub fn mask_wim(src: &[u8]) -> Vec<u8> {
    let mut v = src.to_vec();
    v[0x18..0x28].fill(0);
    let mut h = Header::default();
    let mut phy = 0;
    assert!(h.parse(src, &mut phy));
    let x = h.xml_resource;
    let xs = x.offset as usize;
    let xe = (x.offset + x.pack_size) as usize;
    let units: Vec<u16> = v[xs..xe].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let mut s = String::from_utf16(&units).unwrap();
    for tag in ["HIGHPART", "LOWPART"] {
        let open = format!("<{tag}>0x");
        let mut pos = 0;
        while let Some(p) = s[pos..].find(&open) {
            let b = pos + p + open.len();
            s.replace_range(b..b + 8, "XXXXXXXX");
            pos = b + 8;
        }
    }
    let masked: Vec<u8> = s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    v[xs..xe].copy_from_slice(&masked);
    v
}

pub fn set_u32_at(v: &mut [u8], off: usize, x: u32) {
    set_u32(v, off, x);
}

/// Rewrites a stored WIM as a solid (ESD-like, version 0xE00) WIM: all file data goes into one
/// solid LZMS resource made of 32 KiB chunks (literal-only encoder, raw chunks when needed);
/// the file streams become "solid small" references into it.
pub fn solidify_wim(src: &[u8]) -> Vec<u8> {
    let Parsed { mut header, streams } = parse_wim(src);
    let data_streams: Vec<&StreamInfo> = streams.iter().filter(|s| !s.resource.is_metadata()).collect();
    let mut solid = Vec::new();
    let mut small = Vec::new();
    for s in &data_streams {
        let r = s.resource;
        let mut e = (*s).clone();
        e.resource = Resource {
            offset: solid.len() as u64,
            pack_size: r.unpack_size,
            unpack_size: 0,
            flags: resource_flags::SOLID,
            ..Default::default()
        };
        solid.extend_from_slice(&src[r.offset as usize..(r.offset + r.pack_size) as usize]);
        small.push(e);
    }
    const CHUNK: usize = 1 << 15;
    let mut res = Vec::new();
    res.extend_from_slice(&(solid.len() as u64).to_le_bytes());
    res.extend_from_slice(&(CHUNK as u32).to_le_bytes());
    res.extend_from_slice(&3u32.to_le_bytes()); // LZMS
    let chunks: Vec<Vec<u8>> = solid
        .chunks(CHUNK)
        .map(|c| match lzms_encode_literals(c) {
            Some(e) if e.len() < CHUNK && e.len() != c.len() => e,
            _ => c.to_vec(),
        })
        .collect();
    for c in &chunks {
        res.extend_from_slice(&(c.len() as u32).to_le_bytes());
    }
    for c in &chunks {
        res.extend_from_slice(c);
    }
    let mut out = vec![0u8; 0xD0];
    let big = StreamInfo {
        resource: Resource {
            offset: out.len() as u64,
            pack_size: res.len() as u64,
            unpack_size: 1 << 32,
            flags: resource_flags::SOLID,
            ..Default::default()
        },
        part_number: 1,
        ref_count: 1,
        id: 0,
        hash: [0; HASH_SIZE],
    };
    out.extend_from_slice(&res);
    let mut table = vec![big];
    table.extend(small);
    for s in streams.iter().filter(|s| s.resource.is_metadata()) {
        let r = s.resource;
        let mut e = s.clone();
        e.resource.offset = out.len() as u64;
        out.extend_from_slice(&src[r.offset as usize..(r.offset + r.pack_size) as usize]);
        table.push(e);
    }
    let x = header.xml_resource;
    header.xml_resource.offset = out.len() as u64;
    out.extend_from_slice(&src[x.offset as usize..(x.offset + x.pack_size) as usize]);
    let t = table_bytes(&table);
    header.offset_resource.offset = out.len() as u64;
    header.offset_resource.pack_size = t.len() as u64;
    header.offset_resource.unpack_size = t.len() as u64;
    out.extend_from_slice(&t);
    header.version = 0xE00;
    out[..0xD0].copy_from_slice(&header.to_bytes());
    out
}

/// The handler's property layouts (kArcProps / kProps order) list exactly the standard ids of
/// `archive_prop_ids` / `item_prop_ids`, in order, and every user-defined property the handler
/// reports (for the archive and for item `item`) has a slot. Returns the user slot names
/// (archive, item).
pub fn check_prop_layouts(h: &dyn sz_core::InArchive, item: Option<u32>) -> (Vec<&'static str>, Vec<&'static str>) {
    use sz_core::PropSlot;
    fn split(l: &[PropSlot]) -> (Vec<sz_core::PropId>, Vec<&'static str>) {
        let std = l.iter().filter_map(|s| if let PropSlot::Std(p) = s { Some(*p) } else { None }).collect();
        let user = l.iter().filter_map(|s| if let PropSlot::User(n) = s { Some(*n) } else { None }).collect();
        (std, user)
    }
    let (std_a, user_a) = split(&h.archive_prop_layout());
    assert_eq!(std_a, h.archive_prop_ids(), "archive layout vs archive_prop_ids");
    for (n, _) in h.user_archive_props() {
        assert!(user_a.contains(&n), "archive user prop {n} has no slot in {user_a:?}");
    }
    let (std_i, user_i) = split(&h.item_prop_layout());
    assert_eq!(std_i, h.item_prop_ids(), "item layout vs item_prop_ids");
    if let Some(i) = item {
        for (n, _) in h.user_item_props(i) {
            assert!(user_i.contains(&n), "item user prop {n} has no slot in {user_i:?}");
        }
    }
    (user_a, user_i)
}
