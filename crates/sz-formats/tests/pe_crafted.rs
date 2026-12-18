//! PE / TE / COFF handler tests on images crafted in test code: PE32 and PE32+ executables with
//! a resource tree (icon + group icon, bitmap, string table, version info, manifest, named
//! types / ids, several languages), debug directory (incl. a REPRO entry), certificate,
//! relocations, gaps between sections and an overlay; a TE image; a COFF object with a symbol
//! table. Every image is compared with `reference/7zz` (`l -slt`, `x`, `t`).

mod misc_common;
mod pe_common;

use misc_common::*;
use pe_common::*;
use sz_core::{OpResult, PropId, PropValue};
use sz_formats::pe::{PeHandler, TeHandler};

// ------------------------------------------------------------------ little helpers

fn put16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}
fn align(v: usize, a: usize) -> usize {
    v.div_ceil(a) * a
}
fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()
}
fn utf16z(s: &str) -> Vec<u8> {
    let mut v = utf16(s);
    v.extend_from_slice(&[0, 0]);
    v
}
fn pad4(v: &mut Vec<u8>) {
    while !v.len().is_multiple_of(4) {
        v.push(0);
    }
}

// ------------------------------------------------------------------ resources

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum ResId {
    // names sort before ids, as the directory requires
    Name(String),
    Id(u32),
}

struct Res {
    ty: ResId,
    name: ResId,
    lang: u32,
    data: Vec<u8>,
}

/// Builds a resource section image for virtual address `va`; returns the bytes (unpadded).
fn build_rsrc(va: u32, res: &[Res]) -> Vec<u8> {
    use std::collections::BTreeMap;
    let mut tree: BTreeMap<ResId, BTreeMap<ResId, BTreeMap<u32, usize>>> = BTreeMap::new();
    for (i, r) in res.iter().enumerate() {
        tree.entry(r.ty.clone()).or_default().entry(r.name.clone()).or_default().insert(r.lang, i);
    }
    // layout: root, type tables, name tables, data entries, strings, data
    let table_size = |n: usize| 16 + 8 * n;
    let mut off = table_size(tree.len());
    let mut type_off = Vec::new();
    for names in tree.values() {
        type_off.push(off);
        off += table_size(names.len());
    }
    let mut name_off = Vec::new();
    for names in tree.values() {
        for langs in names.values() {
            name_off.push(off);
            off += table_size(langs.len());
        }
    }
    let data_entries_off = off;
    off += 16 * res.len();
    // strings
    let mut strings: Vec<u8> = Vec::new();
    let mut string_off: BTreeMap<String, usize> = BTreeMap::new();
    let strings_base = off;
    let mut add_name = |id: &ResId, strings: &mut Vec<u8>| {
        if let ResId::Name(s) = id
            && !string_off.contains_key(s)
        {
            string_off.insert(s.clone(), strings_base + strings.len());
            strings.extend_from_slice(&(s.encode_utf16().count() as u16).to_le_bytes());
            strings.extend_from_slice(&utf16(s));
        }
    };
    for (ty, names) in &tree {
        add_name(ty, &mut strings);
        for n in names.keys() {
            add_name(n, &mut strings);
        }
    }
    off += strings.len();
    off = align(off, 4);
    let mut data_off = vec![0usize; res.len()];
    for (i, r) in res.iter().enumerate() {
        data_off[i] = off;
        off = align(off + r.data.len(), 4);
    }
    let mut out = vec![0u8; off];
    let id_field = |id: &ResId| -> u32 {
        match id {
            ResId::Id(v) => *v,
            ResId::Name(s) => 0x8000_0000 | string_off[s] as u32,
        }
    };
    let write_table = |out: &mut Vec<u8>, at: usize, entries: &[(u32, u32)], num_named: usize| {
        put16(out, at + 12, num_named as u16);
        put16(out, at + 14, (entries.len() - num_named) as u16);
        for (k, (id, o)) in entries.iter().enumerate() {
            put32(out, at + 16 + k * 8, *id);
            put32(out, at + 16 + k * 8 + 4, *o);
        }
    };
    let named = |ids: &mut dyn Iterator<Item = &ResId>| ids.filter(|i| matches!(i, ResId::Name(_))).count();
    let root: Vec<(u32, u32)> = tree.keys().enumerate().map(|(i, t)| (id_field(t), 0x8000_0000 | type_off[i] as u32)).collect();
    write_table(&mut out, 0, &root, named(&mut tree.keys()));
    let mut ni = 0;
    let mut de = 0;
    for (ti, names) in tree.values().enumerate() {
        let mut ent = Vec::new();
        for (n, _) in names.iter().enumerate().map(|(k, (n, l))| ((k, n), l)) {
            ent.push((id_field(n.1), 0x8000_0000 | name_off[ni + n.0] as u32));
        }
        write_table(&mut out, type_off[ti], &ent, named(&mut names.keys()));
        for langs in names.values() {
            let mut lent = Vec::new();
            for (&lang, &ri) in langs {
                let e = data_entries_off + 16 * de;
                de += 1;
                put32(&mut out, e, va + data_off[ri] as u32);
                put32(&mut out, e + 4, res[ri].data.len() as u32);
                put32(&mut out, e + 8, 1252);
                lent.push((lang, e as u32));
            }
            write_table(&mut out, name_off[ni], &lent, 0);
            ni += 1;
        }
    }
    out[strings_base..strings_base + strings.len()].copy_from_slice(&strings);
    for (i, r) in res.iter().enumerate() {
        out[data_off[i]..data_off[i] + r.data.len()].copy_from_slice(&r.data);
    }
    out
}

fn bitmap_info(w: u32, h: i32, bpp: u16, size_image: u32) -> Vec<u8> {
    let mut b = vec![0u8; 40];
    put32(&mut b, 0, 40);
    put32(&mut b, 4, w);
    put32(&mut b, 8, h as u32);
    put16(&mut b, 12, 1);
    put16(&mut b, 14, bpp);
    put32(&mut b, 20, size_image);
    b
}

fn icon_res() -> Vec<u8> {
    // 16x16 4bpp: header + 16-color palette + XOR (8 bytes/row) + AND (4 bytes/row)
    let mut d = bitmap_info(16, 32, 4, 0);
    d.extend((0..64).map(|i| (i * 7) as u8));
    d.extend((0..128).map(|i| (i * 3) as u8));
    d.extend(std::iter::repeat_n(0u8, 64));
    d
}

fn group_icon_res() -> Vec<u8> {
    let mut d = vec![0u8; 6 + 14];
    put16(&mut d, 2, 1);
    put16(&mut d, 4, 1);
    d[6] = 16;
    d[7] = 16;
    d[8] = 16;
    put16(&mut d, 6 + 4, 1);
    put16(&mut d, 6 + 6, 4);
    put32(&mut d, 6 + 8, icon_res().len() as u32);
    put16(&mut d, 6 + 12, 1);
    d
}

fn bitmap_res() -> Vec<u8> {
    // 8x8 24bpp, SizeImage = 0 (computed by the handler)
    let mut d = bitmap_info(8, 8, 24, 0);
    d.extend((0..8 * 24).map(|i| (i * 5) as u8));
    d
}

fn string_table_res(strs: &[(usize, &str)]) -> Vec<u8> {
    let mut d = Vec::new();
    for i in 0..16 {
        match strs.iter().find(|(k, _)| *k == i) {
            Some((_, s)) => {
                d.extend_from_slice(&(s.encode_utf16().count() as u16).to_le_bytes());
                d.extend_from_slice(&utf16(s));
            }
            None => d.extend_from_slice(&[0, 0]),
        }
    }
    d
}

/// One VS_VERSIONINFO-style block.
fn ver_block(key: &str, text: bool, value: &[u8], value_len: u16, children: &[Vec<u8>]) -> Vec<u8> {
    let mut b = vec![0u8; 6];
    put16(&mut b, 2, value_len);
    put16(&mut b, 4, text as u16);
    b.extend_from_slice(&utf16z(key));
    pad4(&mut b);
    b.extend_from_slice(value);
    for c in children {
        pad4(&mut b);
        b.extend_from_slice(c);
    }
    let len = b.len() as u16;
    put16(&mut b, 0, len);
    b
}

fn version_res(desc: &str, file_ver: (u16, u16, u16, u16), orig_name: &str) -> Vec<u8> {
    let mut ffi = vec![0u8; 52];
    put32(&mut ffi, 0, 0xFEEF04BD);
    put32(&mut ffi, 4, 0x10000);
    put32(&mut ffi, 8, ((file_ver.0 as u32) << 16) | file_ver.1 as u32);
    put32(&mut ffi, 12, ((file_ver.2 as u32) << 16) | file_ver.3 as u32);
    put32(&mut ffi, 16, 0x0002_0000);
    put32(&mut ffi, 20, 0x0000_0003);
    put32(&mut ffi, 24, 0x3F);
    put32(&mut ffi, 28, 0x2 | 0x100); // PRERELEASE + unknown bit
    put32(&mut ffi, 32, 0x40004);
    put32(&mut ffi, 36, 1);
    let s = |k: &str, v: &str| {
        let vb = utf16z(v);
        ver_block(k, true, &vb, (vb.len() / 2) as u16, &[])
    };
    let strings = vec![
        s("CompanyName", "Rusty Test Corp"),
        s("FileDescription", desc),
        s("FileVersion", &format!("{}.{}.{}.{}", file_ver.0, file_ver.1, file_ver.2, file_ver.3)),
        s("InternalName", "crafted"),
        s("OriginalFilename", orig_name),
        s("ProductName", "RustyZip fixtures"),
        ver_block("Comments", true, &[], 0, &[]),
    ];
    let table = ver_block("040904B0", true, &[], 0, &strings);
    let sfi = ver_block("StringFileInfo", true, &[], 0, &[table]);
    let mut tr = Vec::new();
    tr.extend_from_slice(&0x0409u16.to_le_bytes());
    tr.extend_from_slice(&1200u16.to_le_bytes());
    tr.extend_from_slice(&0x0419u16.to_le_bytes());
    tr.extend_from_slice(&1251u16.to_le_bytes());
    let trans = ver_block("Translation", false, &tr, tr.len() as u16, &[]);
    let vfi = ver_block("VarFileInfo", true, &[], 0, &[trans]);
    ver_block("VS_VERSION_INFO", false, &ffi, 52, &[sfi, vfi])
}

// ------------------------------------------------------------------ PE image

struct PeOpts {
    is64: bool,
    multi_lang: bool,
    repro: bool,
    good_checksum: bool,
    overlay: usize,
}

const FILE_ALIGN: usize = 0x200;
const SECT_ALIGN: u32 = 0x1000;

fn build_pe(o: &PeOpts) -> Vec<u8> {
    let pe_off = 0x80usize;
    let opt_size: usize = if o.is64 { 240 } else { 224 };
    let num_sections = 5usize; // .text .rdata .rsrc .reloc "a/b\c"
    let headers_size = align(pe_off + 24 + opt_size + num_sections * 40, FILE_ALIGN);

    // section contents
    let text: Vec<u8> = rand_bytes(0x900, 1);
    let rdata_va = 0x2000u32;
    let mut rdata = text_bytes(0x300, 2);
    // debug directory at rdata+0x100: 2 entries (CODEVIEW pointing outside sections, REPRO / zero)
    let debug_off_in_rdata = 0x100usize;
    let num_debug = 2;

    let rsrc_va = 0x3000u32;
    let lang = 1033;
    let mut res = vec![
        Res { ty: ResId::Id(3), name: ResId::Id(1), lang, data: icon_res() },
        Res { ty: ResId::Id(14), name: ResId::Name("MAINICON".into()), lang, data: group_icon_res() },
        Res { ty: ResId::Id(2), name: ResId::Id(100), lang, data: bitmap_res() },
        Res { ty: ResId::Id(6), name: ResId::Id(1), lang, data: string_table_res(&[(0, "Hello"), (3, "line1\nline2"), (15, "last")]) },
        Res { ty: ResId::Id(6), name: ResId::Id(7), lang, data: string_table_res(&[(2, "ninety-eight")]) },
        Res { ty: ResId::Id(16), name: ResId::Id(1), lang, data: version_res("Crafted test image", (1, 2, 3, 4), "crafted.exe") },
        Res { ty: ResId::Id(24), name: ResId::Id(1), lang, data: b"<assembly/>\r\n".to_vec() },
        Res { ty: ResId::Name("MYTYPE".into()), name: ResId::Id(5), lang, data: rand_bytes(77, 3) },
        Res { ty: ResId::Id(10), name: ResId::Name("\"QUOTED\"".into()), lang, data: rand_bytes(3000, 4) },
        Res { ty: ResId::Id(10), name: ResId::Name("\"\"".into()), lang, data: rand_bytes(10, 5) },
        Res { ty: ResId::Id(200), name: ResId::Id(9), lang, data: rand_bytes(500, 6) },
    ];
    if o.multi_lang {
        res.push(Res { ty: ResId::Id(6), name: ResId::Id(1), lang: 1049, data: string_table_res(&[(1, "Привет")]) });
        res.push(Res { ty: ResId::Id(16), name: ResId::Id(1), lang: 0, data: version_res("Neutral", (9, 8, 7, 6), "neutral.dll") });
        res.push(Res { ty: ResId::Id(10), name: ResId::Id(42), lang: 0, data: rand_bytes(1 << 12, 7) });
    }
    let mut rsrc = build_rsrc(rsrc_va, &res);
    let rsrc_vsize = rsrc.len() as u32;
    // PSize bigger than the aligned VSize, with non-zero data at the end => ".rsrc_1"
    rsrc.resize(align(rsrc.len(), FILE_ALIGN) + 0x400, 0);
    let n = rsrc.len();
    rsrc[n - 0x100..].copy_from_slice(&rand_bytes(0x100, 8));

    let reloc_va = 0x6000u32;
    let reloc = rand_bytes(0x40, 9);
    let odd_va = 0x7000u32;
    let odd = text_bytes(0x123, 10);

    // file layout
    let text_pa = headers_size;
    let rdata_pa = text_pa + align(text.len(), FILE_ALIGN);
    let rsrc_pa = rdata_pa + align(rdata.len(), FILE_ALIGN);
    // gap of 0x200 bytes => "[0]" item
    let reloc_pa = rsrc_pa + rsrc.len() + 0x200;
    let odd_pa = reloc_pa + align(reloc.len(), FILE_ALIGN);
    let sections_end = odd_pa + align(odd.len(), FILE_ALIGN);
    // debug data after the sections, certificate after it, then the overlay
    let debug_data = rand_bytes(0x50, 11);
    let debug_pa = sections_end;
    let cert_pa = align(debug_pa + debug_data.len(), 8);
    let mut cert = vec![0u8; 0x40];
    put32(&mut cert, 0, 0x40);
    put16(&mut cert, 4, 0x200);
    put16(&mut cert, 6, 2);
    let total = cert_pa + cert.len();

    // debug directory entries
    {
        let d = debug_off_in_rdata;
        put32(&mut rdata, d, 0); // flags
        put32(&mut rdata, d + 4, 0x6000_0000);
        put32(&mut rdata, d + 12, 2); // CODEVIEW
        put32(&mut rdata, d + 16, debug_data.len() as u32);
        put32(&mut rdata, d + 20, 0);
        put32(&mut rdata, d + 24, debug_pa as u32);
        let d = d + 28;
        put32(&mut rdata, d + 4, 0x5000_0000);
        put32(&mut rdata, d + 12, if o.repro { 0x10 } else { 13 });
        put32(&mut rdata, d + 16, 0x20);
        put32(&mut rdata, d + 24, (rdata_pa + 0x200) as u32);
    }

    let mut f = vec![0u8; total];
    f[0] = b'M';
    f[1] = b'Z';
    put16(&mut f, 2, 0x90);
    put32(&mut f, 0x3C, pe_off as u32);
    f[0x40..0x40 + 39].copy_from_slice(b"This program cannot be run in DOS mode.");
    f[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    let c = pe_off + 4;
    put16(&mut f, c, if o.is64 { 0x8664 } else { 0x14C });
    put16(&mut f, c + 2, num_sections as u16);
    put32(&mut f, c + 4, if o.repro { 0xDEADBEEF } else { 1_700_000_000 });
    put16(&mut f, c + 16, opt_size as u16);
    put16(&mut f, c + 18, if o.is64 { 0x0022 } else { 0x0102 | 0x2000 | 0x40 });
    let p = c + 20;
    put16(&mut f, p, if o.is64 { 0x20B } else { 0x10B });
    f[p + 2] = 14;
    f[p + 3] = 29;
    put32(&mut f, p + 4, 0x1000);
    put32(&mut f, p + 8, 0x3000);
    put32(&mut f, p + 12, 0x10);
    put32(&mut f, p + 16, 0x1000);
    put32(&mut f, p + 20, 0x1000);
    if o.is64 {
        put64(&mut f, p + 24, 0x1_4000_0000);
    } else {
        put32(&mut f, p + 24, 0x2000);
        put32(&mut f, p + 28, 0x40_0000);
    }
    put32(&mut f, p + 32, SECT_ALIGN);
    put32(&mut f, p + 36, FILE_ALIGN as u32);
    put16(&mut f, p + 40, 6);
    put16(&mut f, p + 42, 1);
    put16(&mut f, p + 44, 3);
    put16(&mut f, p + 46, 14);
    put16(&mut f, p + 48, 6);
    put16(&mut f, p + 50, 0);
    put32(&mut f, p + 56, 0x8000);
    put32(&mut f, p + 60, headers_size as u32);
    put16(&mut f, p + 68, if o.is64 { 3 } else { 2 });
    put16(&mut f, p + 70, if o.is64 { 0x8160 } else { 0x0540 | 0x1 });

    let dirs = if o.is64 {
        put64(&mut f, p + 72, 0x10_0000);
        put64(&mut f, p + 80, 0x1000);
        put64(&mut f, p + 88, 0x10_0000);
        put64(&mut f, p + 96, 0x1000);
        put32(&mut f, p + 108, 16);
        p + 112
    } else {
        put32(&mut f, p + 72, 0x10_0000);
        put32(&mut f, p + 76, 0x1000);
        put32(&mut f, p + 80, 0x10_0000);
        put32(&mut f, p + 84, 0x1000);
        put32(&mut f, p + 92, 16);
        p + 96
    };
    let set_dir = |f: &mut Vec<u8>, i: usize, va: u32, size: u32| {
        put32(f, dirs + i * 8, va);
        put32(f, dirs + i * 8 + 4, size);
    };
    set_dir(&mut f, 2, rsrc_va, rsrc_vsize);
    set_dir(&mut f, 4, cert_pa as u32, cert.len() as u32);
    set_dir(&mut f, 5, reloc_va, 0x30);
    set_dir(&mut f, 6, rdata_va + debug_off_in_rdata as u32, 28 * num_debug);
    set_dir(&mut f, 12, rdata_va, 0x40);

    let st = p + opt_size;
    let add_section = |f: &mut Vec<u8>, i: usize, name: &[u8], vsize: u32, va: u32, psize: usize, pa: usize, flags: u32| {
        let s = st + i * 40;
        f[s..s + name.len()].copy_from_slice(name);
        put32(f, s + 8, vsize);
        put32(f, s + 12, va);
        put32(f, s + 16, psize as u32);
        put32(f, s + 20, pa as u32);
        put32(f, s + 36, flags);
    };
    add_section(&mut f, 0, b".text", text.len() as u32, 0x1000, align(text.len(), FILE_ALIGN), text_pa, 0x6050_0020);
    add_section(&mut f, 1, b".rdata", rdata.len() as u32, rdata_va, align(rdata.len(), FILE_ALIGN), rdata_pa, 0x4000_0040);
    add_section(&mut f, 2, b".rsrc", rsrc_vsize, rsrc_va, rsrc.len(), rsrc_pa, 0x4000_0040);
    add_section(&mut f, 3, b".reloc", reloc.len() as u32, reloc_va, align(reloc.len(), FILE_ALIGN), reloc_pa, 0x4200_0040);
    add_section(&mut f, 4, b"a/b\\c", 0, odd_va, align(odd.len(), FILE_ALIGN), odd_pa, 0xC000_0040 | 0x8);

    f[text_pa..text_pa + text.len()].copy_from_slice(&text);
    f[rdata_pa..rdata_pa + rdata.len()].copy_from_slice(&rdata);
    f[rsrc_pa..rsrc_pa + rsrc.len()].copy_from_slice(&rsrc);
    f[reloc_pa - 0x200..reloc_pa].copy_from_slice(&text_bytes(0x200, 12)); // gap content
    f[reloc_pa..reloc_pa + reloc.len()].copy_from_slice(&reloc);
    f[odd_pa..odd_pa + odd.len()].copy_from_slice(&odd);
    f[debug_pa..debug_pa + debug_data.len()].copy_from_slice(&debug_data);
    f[cert_pa..cert_pa + cert.len()].copy_from_slice(&cert);

    // checksum over the image (the overlay isn't included, as the handler computes it over
    // its physical size)
    let cs_off = p + 64;
    let sum = pe_checksum(&f, cs_off);
    put32(&mut f, cs_off, if o.good_checksum { sum } else { sum ^ 0x55 });

    f.extend_from_slice(&rand_bytes(o.overlay, 13));
    f
}

/// The standard PE checksum.
fn pe_checksum(f: &[u8], cs_off: usize) -> u32 {
    let mut sum: u64 = 0;
    for (i, c) in f.chunks(2).enumerate() {
        if i * 2 == cs_off || i * 2 == cs_off + 2 {
            continue;
        }
        let v = c[0] as u64 | (*c.get(1).unwrap_or(&0) as u64) << 8;
        sum += v;
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum = (sum & 0xFFFF) + (sum >> 16);
    (sum as u32).wrapping_add(f.len() as u32)
}

// ------------------------------------------------------------------ TE and COFF images

fn build_te() -> Vec<u8> {
    let stripped: u16 = 0x1E8;
    let n = 3usize;
    let hdr = 40 + n * 40;
    let mut f = vec![0u8; hdr];
    f[0] = b'V';
    f[1] = b'Z';
    put16(&mut f, 2, 0xAA64);
    f[4] = n as u8;
    f[5] = 11; // EFI Boot
    put16(&mut f, 6, stripped);
    put32(&mut f, 8, 0x1000);
    put32(&mut f, 12, 0x1000);
    put64(&mut f, 16, 0);
    put32(&mut f, 24, 0x4000);
    put32(&mut f, 28, 0x20);
    let datas = [rand_bytes(0x300, 21), text_bytes(0x180, 22), rand_bytes(0x40, 23)];
    let mut pa_file = align(hdr, 0x20);
    let names: [&[u8]; 3] = [b".text", b".data", b".reloc12"];
    let mut body = Vec::new();
    for (i, d) in datas.iter().enumerate() {
        let s = 40 + i * 40;
        f[s..s + names[i].len()].copy_from_slice(names[i]);
        put32(&mut f, s + 8, if i == 1 { 0x100 } else { d.len() as u32 + 0x10 });
        put32(&mut f, s + 12, 0x1000 * (i as u32 + 1));
        put32(&mut f, s + 16, d.len() as u32);
        put32(&mut f, s + 20, (pa_file - 40 + stripped as usize) as u32);
        put32(&mut f, s + 36, [0x6000_0020u32, 0xC000_0040, 0x4200_0040][i]);
        body.push((pa_file, d.clone()));
        pa_file = align(pa_file + d.len(), 0x20);
    }
    f.resize(pa_file, 0);
    for (pa, d) in body {
        f[pa..pa + d.len()].copy_from_slice(&d);
    }
    f
}

fn build_coff() -> Vec<u8> {
    let n = 3usize;
    let hdr = 20 + n * 40;
    let mut f = vec![0u8; hdr];
    put16(&mut f, 0, 0x8664);
    put16(&mut f, 2, n as u16);
    put32(&mut f, 4, 1_650_000_000);
    put16(&mut f, 16, 0);
    put16(&mut f, 18, 0);
    let datas = [rand_bytes(0x123, 31), text_bytes(0x77, 32), Vec::new()];
    let names: [&[u8]; 3] = [b".text$mn", b".data", b".bss"];
    let flags = [0x6050_0020u32, 0xC030_0040, 0xC030_0080];
    let mut pos = hdr;
    let mut body = Vec::new();
    for (i, d) in datas.iter().enumerate() {
        let s = 20 + i * 40;
        f[s..s + names[i].len()].copy_from_slice(names[i]);
        put32(&mut f, s + 16, if i == 2 { 0x40 } else { d.len() as u32 });
        put32(&mut f, s + 20, if i == 2 { 0 } else { pos as u32 });
        put32(&mut f, s + 36, flags[i]);
        if i != 2 {
            body.push((pos, d.clone()));
            pos += d.len();
        }
    }
    let sym_pos = pos;
    let num_syms = 4u32;
    put32(&mut f, 8, sym_pos as u32);
    put32(&mut f, 12, num_syms);
    f.resize(sym_pos, 0);
    for (p, d) in body {
        f[p..p + d.len()].copy_from_slice(&d);
    }
    let mut syms = vec![0u8; 18 * num_syms as usize];
    syms[..5].copy_from_slice(b"main\0");
    syms[18 * 3..18 * 3 + 5].copy_from_slice(b".text");
    f.extend_from_slice(&syms);
    let strtab = b"\x10\0\0\0long_symbol\0";
    f.extend_from_slice(strtab);
    f
}

// ------------------------------------------------------------------ tests

fn variants() -> Vec<(&'static str, PeOpts)> {
    vec![
        ("pe32_multi.exe", PeOpts { is64: false, multi_lang: true, repro: false, good_checksum: true, overlay: 0 }),
        ("pe32p_one.exe", PeOpts { is64: true, multi_lang: false, repro: true, good_checksum: false, overlay: 0 }),
        ("pe32_overlay.exe", PeOpts { is64: false, multi_lang: false, repro: false, good_checksum: true, overlay: 5000 }),
    ]
}

#[test]
fn crafted_pe_matches_7zz() {
    if !have_7zz() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for (name, o) in variants() {
        let path = write_fixture(dir.path(), name, &build_pe(&o));
        check_pe_file_against_7zz(&path, "PE");
        // 7zz t
        let (ok, log) = run_7zz_utc(&["t", "-tPE", path.to_str().unwrap()]);
        assert!(ok || o.overlay != 0, "7zz t {name}:\n{log}");
    }
}

#[test]
fn crafted_pe_contents() {
    let o = PeOpts { is64: false, multi_lang: true, repro: false, good_checksum: true, overlay: 0 };
    let data = build_pe(&o);
    let mut h = open_mem(Box::new(PeHandler::new()), data, None).unwrap();
    let names: Vec<String> = (0..h.num_items()).map(|i| item_path(h.as_ref(), i)).collect();
    for want in [
        ".text",
        ".rsrc/1033/ICON/1.ico",
        ".rsrc/1033/GROUP_ICON/MAINICON",
        ".rsrc/1033/BITMAP/100.bmp",
        ".rsrc/1033/string.txt",
        ".rsrc/1049/string.txt",
        ".rsrc/1033/version.txt",
        ".rsrc/0/version.txt",
        ".rsrc/1033/MYTYPE/5",
        ".rsrc/1033/RCDATA/QUOTED",
        ".rsrc/1033/RCDATA/[]",
        ".rsrc/1033/200/9",
        ".rsrc_1",
        "a_b_c",
        ".debug0",
        "CERTIFICATE",
        "[0]",
    ] {
        assert!(names.iter().any(|n| n == want), "missing {want} in {names:?}");
    }
    let (d, r) = extract_all(h.as_mut());
    assert!(all_ok(&r));
    let idx = |n: &str| names.iter().position(|x| x == n).unwrap() as u32;
    let st = String::from_utf16(&d[&idx(".rsrc/1033/string.txt")].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
        .unwrap();
    assert_eq!(st, "0\tHello\r\n3\tline1\\nline2\r\n15\tlast\r\n98\tninety-eight\r\n");
    let bmp = &d[&idx(".rsrc/1033/BITMAP/100.bmp")];
    assert_eq!(&bmp[..2], b"BM");
    assert_eq!(u32::from_le_bytes(bmp[2..6].try_into().unwrap()) as usize, bmp.len());
    let ico = &d[&idx(".rsrc/1033/ICON/1.ico")];
    assert_eq!(&ico[..6], &[0, 0, 1, 0, 1, 0]);
    // the language-neutral version resource is parsed first (resources are sorted by language),
    // so its OriginalFilename wins -- as in 7zz (checked by crafted_pe_matches_7zz)
    assert_eq!(h.archive_property(PropId::Name).unwrap(), PropValue::Str("neutral.dll".into()));
    assert!(matches!(h.archive_property(PropId::Warning).unwrap(), PropValue::Empty));
    // user-defined archive props through the trait, in kArcProps order (no "Repro Hash": not repro)
    let user: Vec<&str> = h.user_archive_props().iter().map(|(n, _)| *n).collect();
    assert_eq!(user, PE_USER_NAMES[1..]);
    let (user_slots, _) = check_prop_layouts(h.as_ref(), Some(0));
    assert_eq!(user_slots, PE_USER_NAMES);
    // tests pass too
    let (_, r) = extract(h.as_mut(), None, true);
    assert!(r.values().all(|&v| v == OpResult::Ok));
    // nested stream
    let s = h.item_stream(idx(".rsrc/1033/version.txt")).unwrap().unwrap();
    assert_eq!(s.size().unwrap() as usize, d[&idx(".rsrc/1033/version.txt")].len());
}

#[test]
fn checksum_warning_and_tail_rules() {
    let o = PeOpts { is64: true, multi_lang: false, repro: true, good_checksum: false, overlay: 100 };
    let data = build_pe(&o);
    // tail not allowed => not an archive
    assert!(open_mem(Box::new(PeHandler::new()), data.clone(), None).is_err());
    let mut h = PeHandler::new();
    h.set_allow_tail(true);
    let h = open_mem(Box::new(h), data, None).unwrap();
    assert_eq!(h.archive_property(PropId::Warning).unwrap(), PropValue::Str("Checksum error".into()));
    assert!(matches!(h.archive_property(PropId::CTime).unwrap(), PropValue::Empty)); // repro
}

#[test]
fn crafted_te_and_coff_match_7zz() {
    if !have_7zz() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let te = write_fixture(dir.path(), "image.te", &build_te());
    check_pe_file_against_7zz(&te, "TE");
    let coff = write_fixture(dir.path(), "module.obj", &build_coff());
    check_pe_file_against_7zz(&coff, "COFF");
}

#[test]
fn te_basic() {
    let h = open_mem(Box::new(TeHandler::new()), build_te(), None).unwrap();
    assert_eq!(h.num_items(), 3);
    assert_eq!(item_path(h.as_ref(), 2), ".reloc12");
    assert_eq!(h.archive_property(PropId::Cpu).unwrap(), PropValue::Str("ARM64".into()));
    let user: Vec<&str> = h.user_archive_props().iter().map(|(n, _)| *n).collect();
    assert_eq!(user, ["Subsystem"]);
    assert_eq!(check_prop_layouts(h.as_ref(), None).0, ["Subsystem"]);
    let mut t = TeHandler::new();
    t.set_allow_tail(false);
    let mut d = build_te();
    d.push(0);
    assert!(open_mem(Box::new(t), d, None).is_err());
}

#[test]
fn is_arc_checks() {
    use sz_core::IsArcResult;
    use sz_formats::pe::{is_arc_coff, is_arc_pe, is_arc_te};
    let pe = build_pe(&variants()[0].1);
    assert_eq!(is_arc_pe(&pe), IsArcResult::Yes);
    assert_eq!(is_arc_pe(&pe[..0x40]), IsArcResult::NeedMoreInput);
    assert_eq!(is_arc_pe(b"ZM"), IsArcResult::No);
    assert_eq!(is_arc_te(&build_te()), IsArcResult::Yes);
    assert_eq!(is_arc_coff(&build_coff()), IsArcResult::Yes);
    assert_eq!(is_arc_coff(&[0u8; 20]), IsArcResult::No);
    let infos = sz_formats::pe::arc_infos();
    assert_eq!(infos.iter().map(|i| i.name).collect::<Vec<_>>(), ["PE", "COFF", "TE"]);
}

#[path = "names_common/mod.rs"]
mod names;

/// Section names with invalid UTF-8 (PE and TE): MultiByteToUnicodeString gives U+EF00 + byte,
/// as with 7zz, in the listing and in the extracted names.
#[test]
fn invalid_utf8_section_names() {
    let patch = |f: &mut Vec<u8>, lim: usize, from: &[u8], to: &[u8]| {
        let i = f[..lim].windows(from.len()).position(|w| w == from).unwrap_or_else(|| panic!("{from:?}"));
        f[i..i + to.len()].copy_from_slice(to);
    };
    let dir = tempfile::tempdir().unwrap();

    let (_, o) = variants().into_iter().find(|(_, o)| !o.good_checksum).unwrap();
    let mut pe = build_pe(&o);
    patch(&mut pe, 0x400, b"a/b\\c", b"a/\xE9\xFF\\");
    let p = dir.path().join("names.exe");
    std::fs::write(&p, &pe).unwrap();
    let h = names::open(Box::new(PeHandler::new()), &p);
    names::check_against_7zz(h.as_ref(), &p, "PE", &["a_\u{EFE9}\u{EFFF}_"]);

    let mut te = build_te();
    patch(&mut te, 0x100, b".data", b".d\xE9t\xC3");
    let p = dir.path().join("names.te");
    std::fs::write(&p, &te).unwrap();
    let h = names::open(Box::new(TeHandler::new()), &p);
    names::check_against_7zz(h.as_ref(), &p, "TE", &[".d\u{EFE9}t\u{EFC3}"]);
}
