//! Tests of the NSIS handler (port of 7z2606-src/CPP/7zip/Archive/Nsis): synthetic installers
//! built in this file (solid / non-solid, Copy / Deflate / BZip2 / LZMA, BCJ filter, ANSI /
//! Unicode strings, PE stub with patched uninstaller, license page) are listed and extracted and
//! compared with `reference/7zz`. 7-Zip builds don't define NSIS_SCRIPT, so the script
//! decompiler (`NsisHandler::with_script`, `[NSIS].nsi`) is checked on its own.
//!
//! Set `SZ_REAL_NSIS=/path/a.exe:/path/b.exe` to also compare real installers.

mod misc_common;

use misc_common::*;
use std::collections::HashMap;
use std::path::Path;
use sz_core::{InArchive, OpResult, PropId, PropValue};
use sz_formats::nsis::{NsisHandler, arc_info};

const SIG: [u8; 16] = [0xEF, 0xBE, 0xAD, 0xDE, b'N', b'u', b'l', b'l', b's', b'o', b'f', b't', b'I', b'n', b's', b't'];

fn create() -> Box<dyn InArchive> {
    Box::new(NsisHandler::new())
}

fn create_script() -> Box<dyn InArchive> {
    Box::new(NsisHandler::with_script())
}

// ------------------------------------------------------------------ string table

const VARS: &[(&str, u32)] = &[
    ("CMDLINE", 20),
    ("INSTDIR", 21),
    ("OUTDIR", 22),
    ("EXEDIR", 23),
    ("LANGUAGE", 24),
    ("TEMP", 25),
    ("PLUGINSDIR", 26),
    ("EXEPATH", 27),
    ("EXEFILE", 28),
    ("HWNDPARENT", 29),
];

/// NSIS 3 string table (ANSI or UTF-16LE) with `$VAR` references encoded as NS_3_CODE_VAR.
struct Strings {
    unicode: bool,
    /// NSIS 2 ANSI codes (NS_CODE_VAR = 253) instead of NSIS 3 ones.
    nsis2: bool,
    buf: Vec<u8>,
    map: HashMap<Vec<u8>, u32>,
}

impl Strings {
    fn new(unicode: bool) -> Self {
        let mut s = Strings { unicode, nsis2: false, buf: Vec::new(), map: HashMap::new() };
        s.push_unit(0); // string 0 is ""
        s
    }
    fn pos(&self) -> u32 {
        if self.unicode { self.buf.len() as u32 / 2 } else { self.buf.len() as u32 }
    }
    fn push_unit(&mut self, c: u32) {
        if self.unicode {
            self.buf.extend_from_slice(&(c as u16).to_le_bytes());
        } else {
            self.buf.push(c as u8);
        }
    }
    fn push_var(&mut self, v: u32) {
        if self.unicode {
            self.push_unit(3);
            self.push_unit(0x8080 | (v & 0x7F) | ((v >> 7) << 8));
        } else {
            self.push_unit(if self.nsis2 { 253 } else { 3 });
            self.push_unit(0x80 | (v & 0x7F));
            self.push_unit(0x80 | (v >> 7));
        }
    }
    /// Raw string (no `$` parsing), e.g. license data with its marker char.
    fn add_raw(&mut self, units: &[u32]) -> u32 {
        let p = self.pos();
        for &c in units {
            self.push_unit(c);
        }
        self.push_unit(0);
        p
    }
    fn add(&mut self, s: &str) -> u32 {
        let key = s.as_bytes().to_vec();
        if let Some(&p) = self.map.get(&key) {
            return p;
        }
        let p = self.pos();
        let chars: Vec<char> = s.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            if c == '$' {
                let rest: String = chars[i + 1..].iter().collect();
                if let Some(r) = rest.strip_prefix('$') {
                    let _ = r;
                    self.push_unit('$' as u32);
                    i += 2;
                    continue;
                }
                if let Some(&(name, v)) = VARS.iter().find(|(n, _)| rest.starts_with(n)) {
                    self.push_var(v);
                    i += 1 + name.len();
                    continue;
                }
                let b: Vec<char> = rest.chars().take(2).collect();
                if b.len() == 2 && b[0] == 'R' && b[1].is_ascii_digit() {
                    self.push_var(10 + b[1].to_digit(10).unwrap());
                    i += 3;
                    continue;
                }
                if !b.is_empty() && b[0].is_ascii_digit() {
                    self.push_var(b[0].to_digit(10).unwrap());
                    i += 2;
                    continue;
                }
            }
            if self.unicode {
                let mut tmp = [0u16; 2];
                for u in c.encode_utf16(&mut tmp) {
                    self.push_unit(*u as u32);
                }
            } else {
                let mut tmp = [0u8; 4];
                for b in c.encode_utf8(&mut tmp).bytes() {
                    self.push_unit(b as u32);
                }
            }
            i += 1;
        }
        self.push_unit(0);
        self.map.insert(key, p);
        p
    }
}

// ------------------------------------------------------------------ installer builder

mod ew {
    pub const RET: u32 = 1;
    pub const NOP: u32 = 2;
    pub const CALL: u32 = 5;
    pub const UPDATETEXT: u32 = 6;
    pub const SETFILEATTRIBUTES: u32 = 10;
    pub const CREATEDIR: u32 = 11;
    pub const SETFLAG: u32 = 13;
    pub const EXTRACTFILE: u32 = 20;
    pub const DELETEFILE: u32 = 21;
    pub const MESSAGEBOX: u32 = 22;
    pub const ASSIGNVAR: u32 = 25;
    pub const STRCMP: u32 = 26;
    pub const INTOP: u32 = 29;
    pub const PUSHPOP: u32 = 31;
    pub const WRITEREG: u32 = 51;
    pub const FCLOSE: u32 = 54;
    pub const FOPEN: u32 = 55;
    pub const WRITEUNINSTALLER: u32 = 62;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Comp {
    Copy,
    Deflate,
    BZip2,
    Lzma,
}

#[derive(Clone, Debug)]
struct Opts {
    unicode: bool,
    solid: bool,
    comp: Comp,
    /// LZMA: write the BCJ filter flag byte (Some(use_filter)).
    filter: Option<bool>,
    pe_stub: bool,
    crc: bool,
    uninstall_flag: bool,
    with_uninstaller: bool,
    file_sizes: [usize; 3],
    /// Number of random (script-only) commands added to the section, and their seed.
    random_cmds: usize,
    seed: u64,
    /// NSIS 2 (ANSI) strings; Deflate then uses NSIS-style stored blocks.
    nsis2: bool,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            unicode: true,
            solid: true,
            comp: Comp::Lzma,
            filter: None,
            pe_stub: false,
            crc: true,
            uninstall_flag: false,
            with_uninstaller: true,
            file_sizes: [3000, 20000, 700],
            random_cmds: 0,
            seed: 0,
            nsis2: false,
        }
    }
}

struct Built {
    bytes: Vec<u8>,
    /// (reduced path, data) of the real files.
    files: Vec<(String, Vec<u8>)>,
}

fn u32s(v: &mut Vec<u8>, x: &[u32]) {
    for &a in x {
        v.extend_from_slice(&a.to_le_bytes());
    }
}

fn neg(lang_id: u32) -> u32 {
    (-(lang_id as i32) - 1) as u32
}

fn pe_stub() -> Vec<u8> {
    let mut s = vec![0u8; 512];
    s[0] = b'M';
    s[1] = b'Z';
    s[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    s[0x80..0x84].copy_from_slice(b"PE\0\0");
    s[0x84..0x86].copy_from_slice(&0x14Cu16.to_le_bytes());
    s[0x84 + 16..0x84 + 18].copy_from_slice(&0xE0u16.to_le_bytes());
    for (i, b) in s.iter_mut().enumerate().skip(0x200 - 64) {
        *b = i as u8;
    }
    s
}

fn deflate_raw(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut enc = sz_deflate::DeflateEncoder::new(false);
    sz_core::Encoder::encode(&mut enc, &mut &data[..], &mut out, Some(data.len() as u64), None).unwrap();
    out
}

fn lzma_raw(data: &[u8], filter: Option<bool>) -> Vec<u8> {
    let props = sz_lzma::lzma_enc::LzmaEncProps { dict_size: 1 << 20, level: 5, ..Default::default() };
    let (p, d) = sz_lzma::lzma_enc::lzma_encode(data, &props, true).unwrap();
    let mut out = Vec::new();
    if let Some(f) = filter {
        out.push(f as u8);
    }
    out.extend_from_slice(&p);
    out.extend_from_slice(&d);
    out
}

fn bzip2_nsis(data: &[u8]) -> Vec<u8> {
    assert!(data.len() < 800_000);
    let mut out = Vec::new();
    let mut enc = sz_bzip2::BZip2Encoder::new();
    sz_core::Encoder::encode(&mut enc, &mut &data[..], &mut out, Some(data.len() as u64), None).unwrap();
    sz_formats::nsis::standard_to_nsis_single_block(&out).expect("bzip2 conversion")
}

/// Deflate stream of stored blocks as NSIS 2 writes them (no NLEN field).
fn deflate_stored_nsis(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let chunks: Vec<&[u8]> = if data.is_empty() { vec![data] } else { data.chunks(40000).collect() };
    for (i, c) in chunks.iter().enumerate() {
        out.push((i + 1 == chunks.len()) as u8); // BFINAL, BTYPE = 00, then byte alignment
        out.extend_from_slice(&(c.len() as u16).to_le_bytes());
        out.extend_from_slice(c);
    }
    out
}

fn compress(o: &Opts, data: &[u8]) -> Vec<u8> {
    let (c, filter) = (o.comp, o.filter);
    match c {
        Comp::Copy => data.to_vec(),
        Comp::Deflate if o.nsis2 => deflate_stored_nsis(data),
        Comp::Deflate => deflate_raw(data),
        Comp::BZip2 => bzip2_nsis(data),
        Comp::Lzma => lzma_raw(data, filter),
    }
}

fn bcj_encode(data: &mut [u8]) {
    use sz_core::codec::Filter;
    let mut f = sz_filters::BranchFilter::new(sz_filters::BranchKind::X86, true);
    f.init().unwrap();
    f.filter(data);
}

/// k_Commands[].NumParams (NsisIn.cpp).
const NUM_PARAMS: [u32; 74] = [
    0, 0, 1, 1, 0, 2, 6, 1, 0, 2, 2, 3, 3, 4, 4, 2, 4, 3, 2, 2, 6, 2, 6, 2, 2, 4, 5, 3, 6, 4, 4, 6, 5, 6, 3, 3, 2, 4, 5, 4, 6, 3, 3, 4, 6,
    6, 4, 1, 5, 4, 5, 6, 5, 5, 1, 4, 3, 4, 4, 1, 2, 3, 4, 5, 4, 6, 2, 1, 4, 4, 2, 2, 2, 2,
];

/// Random script-only commands: every command id of the main layout except the ones that
/// create items (File, FileOpen, WriteUninstaller) or make the layout detection switch
/// (reserved opcode, unsupported ids), with parameters chosen among string offsets, language
/// string references, variables, small numbers and command indices.
fn random_cmds(o: &Opts, strs: &[u32], first_index: u32) -> Vec<[u32; 7]> {
    let r = rand_bytes(o.random_cmds * 64 + 64, o.seed);
    let mut k = 0usize;
    let mut next = || {
        k += 1;
        r[k % r.len()] as u32
    };
    let mut out = Vec::new();
    let max_id = if o.unicode { 70 } else { 68 };
    while out.len() < o.random_cmds {
        let id = next() % max_id;
        if matches!(id, ew::EXTRACTFILE | ew::FOPEN | ew::WRITEUNINSTALLER | 66) {
            continue;
        }
        let mut c = [id, 0, 0, 0, 0, 0, 0];
        let np = NUM_PARAMS[id as usize];
        for i in 0..np as usize {
            c[1 + i] = match next() % 9 {
                0 => 0,
                1 => next() % 8,
                2 | 3 => strs[(next() as usize) % strs.len()],
                4 => neg(next() % 4),
                5 => next() % 32,
                6 => 1 + next() % (first_index + out.len() as u32 + 1),
                7 => u32::MAX - next() % 3,
                _ => 0x8000_0000 + next() % 7,
            };
        }
        out.push(c);
    }
    out
}

/// Builds a complete installer.
fn build(o: &Opts) -> Built {
    let mut st = Strings::new(o.unicode);
    st.nsis2 = o.nsis2;
    assert!(!(o.nsis2 && o.unicode));
    // a string starting with a variable right after a terminator: NSIS-3 detection
    let s_instdir = st.add("$INSTDIR");
    let s_sub = st.add("$INSTDIR\\sub");
    let s_name = st.add("Test App");
    let s_brand = st.add("Nullsoft Install System v3.08");
    let s_caption = st.add("Test App Setup");
    let s_lic_text = st.add("Please read the license");
    let s_readme = st.add("readme.txt");
    let s_data = st.add("data.bin");
    let s_notes = st.add("notes.txt");
    let s_empty = st.add("$INSTDIR\\empty.log");
    let s_done = st.add("Done: $INSTDIR");
    let s_regkey = st.add("Software\\TestApp");
    let s_regval = st.add("InstallDir");
    let s_hello = st.add("hello world");
    let s_v2 = st.add("$2");
    let s_five = st.add("5");
    let s_msg = st.add("Installed \"$INSTDIR\" ok");
    let s_unin = st.add("uninst.exe");
    let s_unin_alt = st.add("$INSTDIR\\uninst.exe");
    let s_push = st.add("$R1 pushed");
    let s_old = st.add("$TEMP\\old.tmp");
    let s_unused = st.add("never referenced");
    let lic_units: Vec<u32> = std::iter::once(1u32).chain("Licence: do what you want.\r\n".chars().map(|c| c as u32)).collect();
    let s_license = st.add_raw(&lic_units);
    let _ = (s_unused, s_caption);
    let str_pool = [
        s_instdir, s_sub, s_name, s_brand, s_caption, s_lic_text, s_readme, s_data, s_notes, s_empty, s_done, s_regkey, s_regval, s_hello,
        s_v2, s_five, s_msg, s_unin, s_unin_alt, s_push, s_old,
    ];
    // keep the table end aligned like real files (zero terminated)
    let strings = st.buf.clone();

    // ---- files
    let files_data = [
        text_bytes(o.file_sizes[0], 1),
        {
            let mut d = rand_bytes(o.file_sizes[1] / 2, 2);
            d.extend(text_bytes(o.file_sizes[1] - o.file_sizes[1] / 2, 3));
            d
        },
        text_bytes(o.file_sizes[2], 4),
    ];
    // uninstaller: patch for the stub + "uninstaller data"
    let unin_patch: Vec<u8> = {
        let mut p = Vec::new();
        u32s(&mut p, &[4, 0x40]);
        p.extend_from_slice(b"UNIN");
        u32s(&mut p, &[0]);
        p
    };
    let unin_data = text_bytes(1500, 9);

    // blobs (data blocks after the header): (uncompressed bytes)
    let mut blobs: Vec<Vec<u8>> = files_data.to_vec();
    if o.with_uninstaller {
        blobs.push(unin_patch.clone());
        blobs.push(unin_data.clone());
    }
    let mut blob_pos = Vec::new();
    {
        // positions: solid -> in the uncompressed stream after the header;
        // non-solid -> in the stored blocks (4-byte size + compressed data)
        let mut pos = 0u32;
        for b in &blobs {
            blob_pos.push(pos);
            let len = if o.solid { b.len() } else { compress(o, b).len() };
            pos += 4 + len as u32;
        }
    }

    // ---- commands
    let mt_low = 0x1234_5600u32;
    let mt_high = 0x01D9_8000u32;
    let ex_flags = (0x12u32 | (5 << 21)) << 3; // MB_ABORTRETRYIGNORE|MB_ICONSTOP, /SD IDIGNORE
    let mut cmds: Vec<[u32; 7]> = vec![
        [ew::CREATEDIR, s_instdir, 1, 0, 0, 0, 0],
        [ew::EXTRACTFILE, ex_flags, s_readme, blob_pos[0], mt_low, mt_high, neg(3)],
        [ew::SETFILEATTRIBUTES, s_readme, 1 | 0x20, 0, 0, 0, 0],
        [ew::EXTRACTFILE, ex_flags | 1, s_data, blob_pos[1], mt_low + 1000, mt_high, neg(3)],
        [ew::CREATEDIR, s_sub, 0, 0, 0, 0, 0],
        [ew::CREATEDIR, s_sub, 1, 0, 0, 0, 0],
        [ew::EXTRACTFILE, ex_flags, s_notes, blob_pos[2], 0, 0, neg(3)],
        [ew::FOPEN, 0, 1 << 30, 2, s_empty, 0, 0],
        [ew::FCLOSE, 0, 0, 0, 0, 0, 0],
        [ew::UPDATETEXT, s_done, 0, 0, 0, 0, 0],
        [ew::WRITEREG, 0x8000_0002, s_regkey, s_regval, s_instdir, 1, 0],
        [ew::ASSIGNVAR, 1, s_hello, 0, 0, 0, 0],
        [ew::INTOP, 2, s_v2, s_five, 0, 0, 0],
        [ew::STRCMP, s_v2, s_five, 0, 16, 0, 0], // StrCmp $2 5 0 label_15
        [ew::MESSAGEBOX, 0x40, s_msg, 0, 0, 0, 0],
        [ew::DELETEFILE, s_old, 4, 0, 0, 0, 0],
        [ew::SETFLAG, 2, s_five, 0, 0, 0, 0],
    ];
    if o.with_uninstaller {
        // (random commands go before the uninstaller command)
        cmds.extend(random_cmds(o, &str_pool, cmds.len() as u32));
        cmds.push([ew::WRITEUNINSTALLER, s_unin, blob_pos[3], unin_patch.len() as u32, s_unin_alt, 0, 0]);
    } else {
        cmds.extend(random_cmds(o, &str_pool, cmds.len() as u32));
        cmds.push([ew::NOP, 0, 0, 0, 0, 0, 0]);
    }
    let sect_ret = cmds.len() as u32;
    cmds.push([ew::RET, 0, 0, 0, 0, 0, 0]);
    let on_init = cmds.len() as u32;
    cmds.push([ew::PUSHPOP, s_push, 0, 0, 0, 0, 0]);
    cmds.push([ew::PUSHPOP, 3, 1, 0, 0, 0, 0]);
    cmds.push([ew::CALL, sect_ret + 5 + 1, 0, 0, 0, 0, 0]); // Call the function at sect_ret + 5
    cmds.push([ew::RET, 0, 0, 0, 0, 0, 0]);
    cmds.push([ew::NOP, 0, 0, 0, 0, 0, 0]);
    cmds.push([ew::RET, 0, 0, 0, 0, 0, 0]);

    // ---- header
    let unicode = o.unicode;
    let section_size = 24 + if unicode { 2048 } else { 1024 };
    let num_pages = 3u32;
    let num_sections = 1u32;
    let lang_num_strings = 4u32;
    let langtable_size = 10 + 4 * lang_num_strings;

    let off_pages = 300u32;
    let off_sections = off_pages + 64 * num_pages;
    let off_entries = off_sections + section_size * num_sections;
    let off_strings = off_entries + 28 * cmds.len() as u32;
    let off_lang = off_strings + strings.len() as u32;
    let off_ctl = off_lang + langtable_size;
    let header_size = off_ctl;

    let mut h: Vec<u8> = Vec::new();
    u32s(&mut h, &[0]); // common header flags
    u32s(
        &mut h,
        &[
            off_pages,
            num_pages,
            off_sections,
            num_sections,
            off_entries,
            cmds.len() as u32,
            off_strings,
            0,
            off_lang,
            1,
            off_ctl,
            0,
            off_ctl,
            0,
            0,
            0,
        ],
    );
    // install_reg_rootkey, subkey, value
    u32s(&mut h, &[0, 0, 0]);
    // bg_color1, bg_color2, bg_textcolor
    u32s(&mut h, &[u32::MAX, u32::MAX, u32::MAX]);
    // lb_bg, lb_fg, langtable_size, license_bg
    u32s(&mut h, &[u32::MAX, u32::MAX, langtable_size, u32::MAX]);
    // on functions (10)
    let mut on_funcs = [u32::MAX; 10];
    on_funcs[0] = on_init;
    u32s(&mut h, &on_funcs);
    // install types (33)
    let mut inst_types = [0u32; 33];
    inst_types[0] = s_name;
    u32s(&mut h, &inst_types);
    // install_directory
    u32s(&mut h, &[s_instdir]);
    // post strings
    u32s(&mut h, &[0, 0, 0, 0]);
    assert_eq!(h.len() as u32, off_pages);

    // pages: license, directory, instfiles
    let page = |wnd: u32, flags: u32, params: [u32; 5]| -> Vec<u8> {
        let mut p = Vec::new();
        u32s(&mut p, &[if wnd == 0 { 102 } else { 103 }, wnd, u32::MAX, u32::MAX, u32::MAX, flags, 0, 0, 0, 0, 0]);
        u32s(&mut p, &params);
        p
    };
    h.extend(page(0, 0, [neg(3), s_license, 0, 0, 0]));
    h.extend(page(2, 4, [0, 0, 0, 0, 0]));
    h.extend(page(3, 0, [0, 0, 0, 0, 0]));
    assert_eq!(h.len() as u32, off_sections);

    // section: name, install_types, flags, code, code_size, size_kb, name[]
    {
        let mut s = Vec::new();
        u32s(&mut s, &[s_name, 1, 1, 0, sect_ret, 120]);
        s.resize(section_size as usize, 0);
        h.extend(s);
    }
    assert_eq!(h.len() as u32, off_entries);
    for c in &cmds {
        u32s(&mut h, c);
    }
    h.extend_from_slice(&strings);
    // lang table
    h.extend_from_slice(&1033u16.to_le_bytes());
    u32s(&mut h, &[0, 0]);
    u32s(&mut h, &[s_brand, s_caption, s_name, s_lic_text]);
    assert_eq!(h.len() as u32, header_size);

    // ---- data section
    let mut body: Vec<u8> = Vec::new();
    if o.solid {
        let mut raw = Vec::new();
        u32s(&mut raw, &[header_size]);
        raw.extend_from_slice(&h);
        for b in &blobs {
            u32s(&mut raw, &[b.len() as u32]);
            raw.extend_from_slice(b);
        }
        if o.filter == Some(true) {
            bcj_encode(&mut raw);
        }
        body.extend(compress(o, &raw));
    } else {
        if o.comp == Comp::Copy {
            u32s(&mut body, &[header_size]);
            body.extend_from_slice(&h);
        } else {
            let mut hh = h.clone();
            if o.filter == Some(true) {
                bcj_encode(&mut hh);
            }
            let c = compress(o, &hh);
            u32s(&mut body, &[c.len() as u32 | 0x8000_0000]);
            body.extend(c);
        }
        for b in &blobs {
            if o.comp == Comp::Copy {
                u32s(&mut body, &[b.len() as u32]);
                body.extend_from_slice(b);
            } else {
                let mut bb = b.clone();
                if o.filter == Some(true) {
                    bcj_encode(&mut bb);
                }
                let c = compress(o, &bb);
                u32s(&mut body, &[c.len() as u32 | 0x8000_0000]);
                body.extend(c);
            }
        }
    }

    let mut flags = 0u32;
    if !o.crc {
        flags |= 4;
    }
    if o.uninstall_flag {
        flags |= 1;
    }
    let arc_size = 28 + body.len() as u32 + if o.crc { 4 } else { 0 };
    let mut nsis = Vec::new();
    u32s(&mut nsis, &[flags]);
    nsis.extend_from_slice(&SIG);
    u32s(&mut nsis, &[header_size, arc_size]);
    nsis.extend(body);
    if o.crc {
        let crc = sz_hash::crc32_update(0, &nsis);
        u32s(&mut nsis, &[crc]);
    }

    let mut bytes = Vec::new();
    if o.pe_stub {
        bytes.extend(pe_stub());
    }
    bytes.extend(nsis);

    let mut files = vec![
        ("readme.txt".to_string(), files_data[0].clone()),
        ("data.bin".to_string(), files_data[1].clone()),
        ("sub/notes.txt".to_string(), files_data[2].clone()),
        ("empty.log".to_string(), Vec::new()),
    ];
    if o.with_uninstaller {
        let mut u = Vec::new();
        if o.pe_stub {
            let mut stub = pe_stub();
            stub[0x40..0x44].copy_from_slice(b"UNIN");
            u.extend(stub);
            u.extend_from_slice(&unin_data);
            files.push(("uninst.exe".to_string(), u));
        } else {
            files.push(("uninst.exe.nsis".to_string(), unin_data.clone()));
        }
    }
    Built { bytes, files }
}

// ------------------------------------------------------------------ checks

fn find_item(h: &dyn InArchive, path: &str) -> Option<u32> {
    (0..h.num_items()).find(|&i| item_path(h, i) == path)
}

/// Checks our own results: every known file extracts with the expected bytes; with the script
/// decompiler, [NSIS].nsi and the license file exist too.
fn check_self(b: &Built, name: &str, script: bool) -> Box<dyn InArchive> {
    let h = if script { create_script() } else { create() };
    let mut h = open_mem(h, b.bytes.clone(), Some(name)).unwrap_or_else(|e| panic!("{name}: open: {e:?}"));
    let (data, res) = extract_all(&mut *h);
    assert!(all_ok(&res), "{name}: {res:?}");
    for (p, d) in &b.files {
        let i = find_item(&*h, p).unwrap_or_else(|| {
            let names: Vec<String> = (0..h.num_items()).map(|i| item_path(&*h, i)).collect();
            panic!("{name}: no item {p}; items: {names:?}")
        });
        assert!(data[&i] == *d, "{name}: data of {p} differs ({} vs {} bytes)", data[&i].len(), d.len());
    }
    if script {
        assert_eq!(h.num_items() as usize, b.files.len() + 2);
        let si = find_item(&*h, "[NSIS].nsi").expect("[NSIS].nsi");
        let text = String::from_utf8_lossy(&data[&si]).into_owned();
        assert!(text.contains("OutFile [NSIS].exe"), "{text}");
        assert!(text.ends_with("*/\r\n"), "{text}");
        let li = find_item(&*h, "[LICENSE].txt").expect("[LICENSE].txt");
        assert!(!data[&li].is_empty());
    } else {
        assert_eq!(h.num_items() as usize, b.files.len());
    }
    // testing must give the same results
    let (_, res2) = extract(&mut *h, None, true);
    assert!(all_ok(&res2), "{name}: test: {res2:?}");
    h
}

fn compare_with_7zz(b: &Built, name: &str) {
    check_self(b, name, true);
    let h = check_self(b, name, false);
    if !have_7zz() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = write_fixture(dir.path(), name, &b.bytes);
    assert_listing_eq(&*h, &path, Some("Nsis"), &[]);
    let out = dir.path().join("out");
    let mut h = open_file(create(), &path).unwrap();
    assert_extract_eq(&mut *h, &path, Some("Nsis"), &out);
}

#[test]
fn solid_lzma_unicode_pe_stub() {
    let o = Opts { pe_stub: true, ..Default::default() };
    compare_with_7zz(&build(&o), "solid_lzma.exe");
}

#[test]
fn solid_lzma_bcj_filter() {
    let o = Opts { filter: Some(true), file_sizes: [5000, 60000, 100], ..Default::default() };
    compare_with_7zz(&build(&o), "solid_lzma_bcj.nsis");
    let o = Opts { filter: Some(false), unicode: false, ..Default::default() };
    compare_with_7zz(&build(&o), "solid_lzma_flag0.nsis");
}

#[test]
fn solid_deflate_ansi() {
    let o = Opts { unicode: false, comp: Comp::Deflate, crc: false, ..Default::default() };
    compare_with_7zz(&build(&o), "solid_deflate.nsis");
}

#[test]
fn nsis2_deflate_stored_blocks() {
    // NSIS 2 writes stored Deflate blocks without NLEN: needs DeflateDecoder::set_nsis_mode
    for solid in [true, false] {
        let o = Opts { unicode: false, nsis2: true, comp: Comp::Deflate, solid, ..Default::default() };
        compare_with_7zz(&build(&o), &format!("nsis2_deflate_{solid}.nsis"));
    }
    let o = Opts { unicode: false, nsis2: true, comp: Comp::Lzma, pe_stub: true, ..Default::default() };
    compare_with_7zz(&build(&o), "nsis2_lzma.exe");
}

#[test]
fn solid_bzip2() {
    let o = Opts { comp: Comp::BZip2, pe_stub: true, ..Default::default() };
    compare_with_7zz(&build(&o), "solid_bzip2.exe");
}

#[test]
fn non_solid_methods() {
    for (comp, unicode, stub) in
        [(Comp::Lzma, true, true), (Comp::Deflate, false, false), (Comp::BZip2, true, false), (Comp::Copy, false, true)]
    {
        let o = Opts { solid: false, comp, unicode, pe_stub: stub, ..Default::default() };
        let name = format!("nonsolid_{comp:?}_{unicode}.{}", if stub { "exe" } else { "nsis" });
        compare_with_7zz(&build(&o), &name);
    }
}

#[test]
fn non_solid_lzma_bcj() {
    let o = Opts { solid: false, comp: Comp::Lzma, filter: Some(true), ..Default::default() };
    compare_with_7zz(&build(&o), "nonsolid_lzma_bcj.nsis");
}

#[test]
fn uninstaller_flag_no_uninst_item() {
    let o = Opts { uninstall_flag: true, with_uninstaller: false, ..Default::default() };
    compare_with_7zz(&build(&o), "uninst_flag.nsis");
}

#[test]
fn script_decompiler() {
    // the decompiled script is compared byte for byte by compare_with_7zz (assert_extract_eq);
    // here we check a few constructs explicitly.
    let b = build(&Opts { pe_stub: true, ..Default::default() });
    let mut h = open_mem(create_script(), b.bytes.clone(), None).unwrap();
    let si = find_item(&*h, "[NSIS].nsi").unwrap();
    let (data, _) = extract(&mut *h, Some(&[si]), false);
    let s = String::from_utf8_lossy(&data[&si]).into_owned();
    for needle in [
        "; NSIS script (UTF-8) NSIS-3 Unicode",
        "SetCompressor /SOLID lzma",
        "Name \"Test App\"",
        "BrandingText \"Nullsoft Install System v3.08\"",
        "Function .onInit",
        "SetOutPath $INSTDIR",
        "File readme.txt",
        "SetFileAttributes readme.txt READONLY|ARCHIVE",
        "WriteRegStr HKLM Software\\TestApp InstallDir $INSTDIR",
        "WriteUninstaller uninst.exe",
        "UNREFERENCED STRINGS",
        "never referenced",
        "LicenseData [LICENSE].txt",
    ] {
        assert!(s.contains(needle), "missing {needle:?} in script:\n{s}");
    }
    assert_eq!(h.archive_property(PropId::Name).unwrap(), PropValue::Str("Test App.exe".into()));
    assert!(find_item(&*h, "[LICENSE].txt").is_some());
}

#[test]
fn truncated_and_corrupt() {
    let b = build(&Opts::default());
    // truncated: still opens (headers are complete), the files at the end fail
    let cut = b.bytes.len() - 3000;
    let h = open_mem(create(), b.bytes[..cut].to_vec(), None);
    if let Ok(mut h) = h {
        let ef = h.archive_property(PropId::ErrorFlags).unwrap().as_u32().unwrap();
        assert!(ef & sz_core::error::error_flags::UNEXPECTED_END != 0);
        let (_, res) = extract_all(&mut *h);
        assert!(res.values().any(|r| *r != OpResult::Ok));
    }
    // garbage
    assert!(open_mem(create(), rand_bytes(5000, 7), None).is_err());
    // corrupt compressed data: must not panic
    let mut bad = b.bytes.clone();
    for i in (600..bad.len()).step_by(97) {
        bad[i] ^= 0x5A;
    }
    if let Ok(mut h) = open_mem(create(), bad, None) {
        let _ = extract_all(&mut *h);
    }
}

#[test]
fn arc_info_registration() {
    let a = arc_info();
    assert_eq!(a.name, "Nsis");
    assert_eq!(a.ext, "nsis");
    assert_eq!(a.id, 9);
    assert_eq!(a.signature_offset, 4);
    assert_eq!(a.signatures, &[&SIG[..]]);
}

#[test]
fn real_installers() {
    let Ok(list) = std::env::var("SZ_REAL_NSIS") else {
        eprintln!("note: SZ_REAL_NSIS not set, skipping real installer comparison");
        return;
    };
    if !have_7zz() {
        return;
    }
    for p in list.split(':').filter(|s| !s.is_empty()) {
        let path = Path::new(p);
        let h = open_file(create(), path).unwrap_or_else(|e| panic!("{p}: {e:?}"));
        assert_listing_eq(&*h, path, Some("Nsis"), &[]);
        let dir = tempfile::tempdir().unwrap();
        let mut h = open_file(create(), path).unwrap();
        assert_extract_eq(&mut *h, path, Some("Nsis"), dir.path());
        let mb = std::fs::metadata(path).unwrap().len();
        bench_vs_7zz(&format!("nsis {p}"), create, path, mb);
    }
}

/// Differential test of the script decompiler: needs a 7zz built with `#define NSIS_SCRIPT`
/// (NsisIn.h), given by `SZ_NSIS_SCRIPT_7ZZ=/path/to/7zz`. Every item (including `[NSIS].nsi`
/// and `[LICENSE]...` files) must be extracted identically.
#[test]
fn script_vs_7zz_with_nsis_script() {
    let Ok(bin) = std::env::var("SZ_NSIS_SCRIPT_7ZZ") else {
        eprintln!("note: SZ_NSIS_SCRIPT_7ZZ not set, skipping script decompiler comparison");
        return;
    };
    let mut fixtures: Vec<(String, Vec<u8>)> = Vec::new();
    let variants = [
        ("s_lzma_u_stub.exe", Opts { pe_stub: true, ..Default::default() }),
        ("s_lzma_bcj.nsis", Opts { filter: Some(true), ..Default::default() }),
        ("s_deflate_a.nsis", Opts { unicode: false, comp: Comp::Deflate, crc: false, ..Default::default() }),
        ("s_bzip2_u.exe", Opts { comp: Comp::BZip2, pe_stub: true, ..Default::default() }),
        ("n_lzma_u.exe", Opts { solid: false, pe_stub: true, ..Default::default() }),
        ("n_copy_a.nsis", Opts { solid: false, comp: Comp::Copy, unicode: false, ..Default::default() }),
        ("uninst_a.nsis", Opts { uninstall_flag: true, with_uninstaller: false, unicode: false, ..Default::default() }),
    ];
    let mut variants = variants.to_vec();
    for (i, solid) in [true, false].into_iter().enumerate() {
        let o =
            Opts { unicode: false, nsis2: true, comp: Comp::Deflate, solid, random_cmds: 200, seed: 100 + i as u64, ..Default::default() };
        variants.push((if solid { "nsis2_s.nsis" } else { "nsis2_n.nsis" }, o));
    }
    for seed in 1..=24u64 {
        let unicode = seed % 2 == 0;
        let name = format!("random_{seed}_{}.nsis", if unicode { "u" } else { "a" });
        let o = Opts { unicode, random_cmds: 300, seed, solid: seed % 3 != 0, ..Default::default() };
        variants.push((Box::leak(name.into_boxed_str()), o));
    }
    for (n, o) in variants {
        fixtures.push((n.to_string(), build(&o).bytes));
    }
    if let Ok(list) = std::env::var("SZ_REAL_NSIS") {
        for p in list.split(':').filter(|s| !s.is_empty()) {
            fixtures.push((p.to_string(), std::fs::read(p).unwrap()));
        }
    }
    let dir = tempfile::tempdir().unwrap();
    for (n, bytes) in &fixtures {
        let path = if Path::new(n).is_absolute() { Path::new(n).to_path_buf() } else { write_fixture(dir.path(), n, bytes) };
        let out = dir.path().join(format!("out_{}", n.replace('/', "_")));
        let o = std::process::Command::new(&bin)
            .args(["x", "-y", "-tNsis", &format!("-o{}", out.display()), path.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(o.status.success(), "{n}: {}", String::from_utf8_lossy(&o.stdout));
        let mut h = open_mem(create_script(), bytes.clone(), None).unwrap();
        let (data, res) = extract_all(&mut *h);
        assert!(all_ok(&res), "{n}: {res:?}");
        let mut count = 0;
        for i in 0..h.num_items() {
            let p = item_path(&*h, i);
            let theirs = std::fs::read(out.join(&p)).unwrap_or_else(|e| panic!("{n}: {p}: {e}"));
            let ours = &data[&i];
            if ours != &theirs {
                if p.ends_with(".nsi") {
                    let a = String::from_utf8_lossy(ours);
                    let b = String::from_utf8_lossy(&theirs);
                    for (k, (la, lb)) in a.lines().zip(b.lines()).enumerate() {
                        assert_eq!(la, lb, "{n}: [NSIS].nsi line {k} differs");
                    }
                }
                panic!("{n}: {p} differs ({} vs {} bytes)", ours.len(), theirs.len());
            }
            count += 1;
        }
        let total = walk_count(&out);
        assert_eq!(count, total, "{n}: 7zz extracted {total} files, we have {count} items");
        let script = std::fs::read(out.join("[NSIS].nsi")).unwrap();
        assert!(script.len() > 1000, "{n}: script too short");
        eprintln!("{n}: {count} items identical, [NSIS].nsi {} bytes", script.len());
        if let Ok(d) = std::env::var("SZ_NSIS_DUMP_DIR") {
            std::fs::write(Path::new(&d).join(format!("{}.nsi", n.replace('/', "_"))), &script).unwrap();
        }
    }
}

fn walk_count(p: &Path) -> usize {
    let mut n = 0;
    for e in std::fs::read_dir(p).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_dir() {
            n += walk_count(&e.path());
        } else {
            n += 1;
        }
    }
    n
}

#[test]
#[ignore = "benchmark: cargo test --release --test nsis_read -- --ignored --nocapture"]
fn bench_nsis() {
    let dir = tempfile::tempdir().unwrap();
    let sizes = [16 << 20, 32 << 20, 8 << 20];
    let total: u64 = sizes.iter().map(|&s| s as u64).sum();
    for (label, o) in [
        ("nsis solid lzma 56MiB", Opts { file_sizes: sizes, ..Default::default() }),
        ("nsis solid lzma+bcj 56MiB", Opts { file_sizes: sizes, filter: Some(true), ..Default::default() }),
        ("nsis non-solid deflate 56MiB", Opts { file_sizes: sizes, solid: false, comp: Comp::Deflate, ..Default::default() }),
        ("nsis solid bzip2 0.75MiB", Opts { file_sizes: [300_000, 300_000, 150_000], comp: Comp::BZip2, ..Default::default() }),
    ] {
        let b = build(&o);
        let p = write_fixture(dir.path(), "bench.nsis", &b.bytes);
        let out: u64 = if o.comp == Comp::BZip2 { 750_000 } else { total };
        bench_vs_7zz(label, create, &p, out);
    }
}
