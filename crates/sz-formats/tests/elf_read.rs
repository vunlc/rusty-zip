//! ELF handler tests on hand-built ELF32 / ELF64, little / big endian images, compared with
//! `reference/7zz`.

mod misc_common;

use misc_common::*;
use std::path::Path;
use sz_core::{InArchive, OpResult, PropId, PropValue};
use sz_formats::elf::ElfHandler;

struct W {
    be: bool,
    m64: bool,
    b: Vec<u8>,
}

impl W {
    fn u16(&mut self, v: u16) {
        self.b.extend_from_slice(&if self.be { v.to_be_bytes() } else { v.to_le_bytes() });
    }
    fn u32(&mut self, v: u32) {
        self.b.extend_from_slice(&if self.be { v.to_be_bytes() } else { v.to_le_bytes() });
    }
    fn u64(&mut self, v: u64) {
        self.b.extend_from_slice(&if self.be { v.to_be_bytes() } else { v.to_le_bytes() });
    }
    /// Natural word (32 or 64 bits).
    fn word(&mut self, v: u64) {
        if self.m64 { self.u64(v) } else { self.u32(v as u32) }
    }
    fn align(&mut self, a: usize) {
        while !self.b.len().is_multiple_of(a) {
            self.b.push(0);
        }
    }
}

struct Opts {
    m64: bool,
    be: bool,
    machine: u16,
    flags: u32,
    os: u8,
    etype: u16,
    sections: bool,
    segments: bool,
    tail: usize,
}

impl Default for Opts {
    fn default() -> Self {
        Opts { m64: true, be: false, machine: 62, flags: 0, os: 0, etype: 2, sections: true, segments: true, tail: 0 }
    }
}

struct Sect {
    name: &'static str,
    typ: u32,
    flags: u64,
    data: Vec<u8>,
    nobits_size: u64,
    link: u32,
    info: u32,
    entsize: u64,
}

fn build_elf(o: &Opts) -> Vec<u8> {
    let hsize = if o.m64 { 0x40 } else { 0x34 };
    let phent = if o.m64 { 0x38 } else { 0x20 };
    let shent = if o.m64 { 0x40 } else { 0x28 };
    let base_va: u64 = 0x400000;
    let sym_ent: u64 = if o.m64 { 24 } else { 16 };

    let mut sects = vec![
        Sect { name: "", typ: 0, flags: 0, data: vec![], nobits_size: 0, link: 0, info: 0, entsize: 0 },
        Sect { name: ".text", typ: 1, flags: 6, data: rand_bytes(100, 1), nobits_size: 0, link: 0, info: 0, entsize: 0 },
        Sect { name: ".rodata", typ: 1, flags: 0x32, data: text_bytes(77, 2), nobits_size: 0, link: 0, info: 0, entsize: 1 },
        Sect { name: ".data", typ: 1, flags: 3, data: rand_bytes(40, 3), nobits_size: 0, link: 0, info: 0, entsize: 0 },
        Sect { name: ".bss", typ: 8, flags: 3, data: vec![], nobits_size: 4096, link: 0, info: 0, entsize: 0 },
        Sect { name: ".symtab", typ: 2, flags: 0, data: vec![0; 3 * sym_ent as usize], nobits_size: 0, link: 6, info: 1, entsize: sym_ent },
        Sect { name: ".strtab", typ: 3, flags: 0, data: b"\0main\0foo\0".to_vec(), nobits_size: 0, link: 0, info: 0, entsize: 0 },
        Sect { name: ".rela.text", typ: 4, flags: 0x40, data: vec![1; 48], nobits_size: 0, link: 5, info: 1, entsize: 24 },
        Sect { name: ".note.weird", typ: 0x6ffffff6, flags: 0x1000_0002, data: vec![2; 8], nobits_size: 0, link: 99, info: 0, entsize: 0 },
        Sect { name: ".shstrtab", typ: 3, flags: 0, data: vec![], nobits_size: 0, link: 0, info: 0, entsize: 0 },
    ];
    // section names
    let mut shstr = vec![0u8];
    let mut name_offs = Vec::new();
    for s in &sects {
        if s.name.is_empty() {
            name_offs.push(0u32);
        } else {
            name_offs.push(shstr.len() as u32);
            shstr.extend_from_slice(s.name.as_bytes());
            shstr.push(0);
        }
    }
    let n = sects.len();
    sects[n - 1].data = shstr;

    let num_ph: u16 = if o.segments { 4 } else { 0 };
    let ph_off = if o.segments { hsize as u64 } else { 0 };
    // data layout
    let mut pos = hsize as u64 + num_ph as u64 * phent as u64;
    let mut offs = Vec::new();
    for s in &sects {
        pos = pos.div_ceil(8) * 8;
        offs.push(if s.typ == 0 { 0 } else { pos });
        pos += s.data.len() as u64;
    }
    let sh_off = if o.sections { pos.div_ceil(8) * 8 } else { 0 };
    let num_sh: u16 = if o.sections { n as u16 } else { 0 };

    let mut w = W { be: o.be, m64: o.m64, b: Vec::new() };
    w.b.extend_from_slice(&[0x7F, b'E', b'L', b'F', if o.m64 { 2 } else { 1 }, if o.be { 2 } else { 1 }, 1, o.os]);
    w.b.extend_from_slice(&[0; 8]);
    w.u16(o.etype);
    w.u16(o.machine);
    w.u32(1);
    w.word(base_va + 0x100); // entry
    w.word(ph_off);
    w.word(sh_off);
    w.u32(o.flags);
    w.u16(hsize);
    w.u16(if o.segments { phent } else { 0 });
    w.u16(num_ph);
    w.u16(if o.sections { shent } else { 0 });
    w.u16(num_sh);
    w.u16(if o.sections { (n - 1) as u16 } else { 0 });
    assert_eq!(w.b.len(), hsize as usize);

    if o.segments {
        let text_end = offs[3];
        let data_end = offs[3] + sects[3].data.len() as u64;
        // (type, flags, offset, va, filesz, memsz, align)
        let phs: [(u32, u32, u64, u64, u64, u64, u64); 4] = [
            (6, 4, ph_off, base_va + ph_off, num_ph as u64 * phent as u64, num_ph as u64 * phent as u64, 8),
            (1, 5, 0, base_va, text_end, text_end, 0x1000),
            (1, 6, offs[3], base_va + 0x1000 + offs[3], data_end - offs[3], data_end - offs[3] + 4096, 0x1000),
            (0x6474e551, 6, 0, 0, 0, 0, 16),
        ];
        for (t, f, off, va, fsz, msz, al) in phs {
            w.u32(t);
            if o.m64 {
                w.u32(f);
                w.u64(off);
                w.u64(va);
                w.u64(va);
                w.u64(fsz);
                w.u64(msz);
                w.u64(al);
            } else {
                w.u32(off as u32);
                w.u32(va as u32);
                w.u32(va as u32);
                w.u32(fsz as u32);
                w.u32(msz as u32);
                w.u32(f);
                w.u32(al as u32);
            }
        }
    }
    for (s, &off) in sects.iter().zip(&offs) {
        if s.typ == 0 {
            continue;
        }
        w.align(8);
        assert_eq!(w.b.len() as u64, off);
        w.b.extend_from_slice(&s.data);
    }
    if o.sections {
        w.align(8);
        for (i, s) in sects.iter().enumerate() {
            let size = if s.typ == 8 { s.nobits_size } else { s.data.len() as u64 };
            let va = if s.flags & 2 != 0 { base_va + 0x1000 + offs[i] } else { 0 };
            w.u32(name_offs[i]);
            w.u32(s.typ);
            w.word(s.flags);
            w.word(va);
            w.word(offs[i]);
            w.word(size);
            w.u32(s.link);
            w.u32(s.info);
            w.word(if s.typ == 0 { 0 } else { 8 });
            w.word(s.entsize);
        }
    }
    w.b.extend(std::iter::repeat_n(0xAAu8, o.tail));
    w.b
}

const USER: &[&str] = &["Entry Size", "Link Section", "Info Section"];

fn check_against_7zz(data: &[u8], name: &str) {
    let tmp = tempfile::tempdir().unwrap();
    let p = write_fixture(tmp.path(), name, data);
    let mut h = open_file(Box::new(ElfHandler::new()), &p).unwrap();
    assert_listing_eq_ml(h.as_ref(), &p, Some("ELF"), USER);
    // user-defined props
    let r = ref_listing(&p, Some("ELF"));
    let eh = ElfHandler::new();
    drop(eh);
    for (i, item) in r.items.iter().enumerate() {
        let theirs: Vec<(String, String)> = item.iter().filter(|(n, _)| USER.contains(&n.as_str())).cloned().collect();
        let ours = user_props_of(&p, i as u32);
        assert_eq!(ours, theirs, "user props of item {i}");
    }
    assert_extract_eq(h.as_mut(), &p, Some("ELF"), &tmp.path().join("x"));
    let (_, res) = extract(h.as_mut(), None, true);
    assert!(all_ok(&res));
}

fn user_props_of(p: &Path, i: u32) -> Vec<(String, String)> {
    let mut h = ElfHandler::new();
    let s: sz_core::InStreamRef = std::sync::Arc::new(sz_core::stream::FileInStream::open(p).unwrap());
    h.open(s, None, &sz_core::NoOpenCallback).unwrap();
    h.user_item_props(i).into_iter().map(|(n, v)| (n.to_string(), prop_to_string(&v, PropId::NoProperty))).collect()
}

#[test]
fn elf_variants_match_7zz() {
    if !have_7zz() {
        return;
    }
    let cases: Vec<(&str, Opts)> = vec![
        ("le64.elf", Opts::default()),
        ("be64.elf", Opts { be: true, machine: 21, ..Default::default() }),
        ("le32.elf", Opts { m64: false, machine: 3, os: 3, etype: 3, ..Default::default() }),
        ("be32.elf", Opts { m64: false, be: true, machine: 8, flags: 0x7000_1007, ..Default::default() }),
        ("arm.elf", Opts { m64: false, machine: 40, flags: 0x0500_0402, os: 97, ..Default::default() }),
        ("riscv.elf", Opts { machine: 243, flags: 0x15, os: 255, etype: 1, ..Default::default() }),
        ("unk.elf", Opts { machine: 0x1234, flags: 0xABC, os: 77, etype: 9, ..Default::default() }),
        ("segs.elf", Opts { sections: false, ..Default::default() }),
        ("segs32be.elf", Opts { sections: false, m64: false, be: true, ..Default::default() }),
        ("nosegs.elf", Opts { segments: false, etype: 1, ..Default::default() }),
        ("tail.elf", Opts { tail: 300, ..Default::default() }),
    ];
    for (name, o) in &cases {
        let d = build_elf(o);
        check_against_7zz(&d, name);
    }
}

#[test]
fn elf_structure() {
    let d = build_elf(&Opts::default());
    let h = open_mem(Box::new(ElfHandler::new()), d.clone(), None).unwrap();
    assert_eq!(h.num_items(), 10);
    assert_eq!(item_path(h.as_ref(), 0), "NULL");
    assert_eq!(item_path(h.as_ref(), 1), ".text");
    assert_eq!(h.item_property(4, PropId::Size).unwrap(), PropValue::U64(0)); // .bss
    assert_eq!(h.archive_property(PropId::Cpu).unwrap(), PropValue::Str("AMD64".into()));
    // user-defined item columns through the trait, in kProps order
    let user: Vec<&str> = h.user_item_props(1).iter().map(|(n, _)| *n).collect();
    assert_eq!(user, ["Entry Size", "Link Section", "Info Section"]);
    assert!(h.user_archive_props().is_empty());
    assert_eq!(check_prop_layouts(h.as_ref(), Some(1)).1, ["Entry Size", "Link Section", "Info Section"]);

    let segs = open_mem(Box::new(ElfHandler::new()), build_elf(&Opts { sections: false, ..Default::default() }), None).unwrap();
    // PT_PHDR is hidden
    assert_eq!(segs.num_items(), 3);
    assert_eq!(item_path(segs.as_ref(), 0), "0");

    // tail rejected when AllowTail(false)
    let mut e = ElfHandler::new();
    e.set_allow_tail(false);
    assert!(open_mem(Box::new(e), build_elf(&Opts { tail: 10, ..Default::default() }), None).is_err());
    let mut e = ElfHandler::new();
    e.set_allow_tail(false);
    assert!(open_mem(Box::new(e), d.clone(), None).is_ok());
}

#[test]
fn elf_truncated_segment_is_data_error() {
    let d = build_elf(&Opts { sections: false, ..Default::default() });
    let h = open_mem(Box::new(ElfHandler::new()), d.clone(), None).unwrap();
    let off = h.item_property(1, PropId::Offset).unwrap().as_u64().unwrap() as usize;
    let mut h = open_mem(Box::new(ElfHandler::new()), d[..off + 20].to_vec(), None).unwrap();
    let (data, res) = extract_all(h.as_mut());
    assert_eq!(res[&0], OpResult::Ok);
    assert_eq!(res[&1], OpResult::DataError);
    assert_eq!(data[&1].len(), 20);
    let (_, res) = extract(h.as_mut(), None, true);
    assert_eq!(res[&1], OpResult::DataError);
}

#[test]
fn elf_rejects_bad_headers() {
    let mut d = build_elf(&Opts::default());
    d[6] = 2; // version
    assert!(open_mem(Box::new(ElfHandler::new()), d, None).is_err());
    let mut d = build_elf(&Opts::default());
    d[4] = 3; // class
    assert!(open_mem(Box::new(ElfHandler::new()), d, None).is_err());
    assert!(open_mem(Box::new(ElfHandler::new()), b"\x7fELF".to_vec(), None).is_err());
}

/// Like `assert_listing_eq`, but trims the trailing '\n' of multi-line values (7zz's multi-line
/// printer drops the last empty line).
pub fn assert_listing_eq_ml(h: &dyn InArchive, path: &Path, arc_type: Option<&str>, ignore: &[&str]) {
    let norm = |f: Fields| -> Fields {
        f.into_iter()
            .filter(|(n, _)| !ignore.contains(&n.as_str()))
            .map(|(n, v)| if v.contains('\n') { (n, v.trim_end_matches('\n').to_string()) } else { (n, v) })
            .collect()
    };
    let r = ref_listing(path, arc_type);
    let ref_arc: Fields = norm(r.arc.clone())
        .into_iter()
        .filter(|(n, _)| n != "Path" && n != "Type" && n != "Tail Size" && !n.starts_with("ERROR") && !n.starts_with("WARNING"))
        .collect();
    assert_eq!(norm(our_arc_props(h)), ref_arc, "archive props differ; 7zz output:\n{}", r.raw);
    let ours: Vec<Fields> = our_items(h).into_iter().map(norm).collect();
    let refs: Vec<Fields> = r.items.into_iter().map(norm).collect();
    assert_eq!(ours.len(), refs.len(), "item count differs; 7zz output:\n{}", r.raw);
    for (i, (a, b)) in ours.iter().zip(refs.iter()).enumerate() {
        assert_eq!(a, b, "item {i} differs; 7zz output:\n{}", r.raw);
    }
}
