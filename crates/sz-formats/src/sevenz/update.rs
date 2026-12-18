//! Port of 7z2606-src/CPP/7zip/Archive/7z/7zUpdate.{h,cpp} (+ 7zFolderInStream.{h,cpp}):
//! building a new archive from new files and the folders of the opened archive (copied as is,
//! or repacked when some of their files are deleted / replaced).

use super::compression_mode::{Bond2, CompressionMethodMode, MethodFull};
use super::decode::{DecodeParams, FolderDecoder};
use super::encode::FolderEncoder;
use super::header::*;
use super::input::CryptoVars;
use super::item::{DbEx, FileItem, Folder};
use super::mixer::{is_cut, pipe};
use super::out::{ArchiveDatabaseOut, FileItem2, HeaderOptions, OutArchive, SendWrite};
use crate::common::crc::crc32_update;
use std::cmp::Ordering;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use sz_core::codec::CoderProgress;
use sz_core::stream::{InStreamRef, WriteSeek};
use sz_core::util::get_u32;
use sz_core::{CoderPropId, OpResult, Result, SzError, UpdateCallback};

/// CUpdateItem.
#[derive(Debug, Clone, Default)]
pub struct UpdItem {
    pub index_in_archive: Option<usize>,
    pub index_in_client: usize,
    pub ctime: u64,
    pub atime: u64,
    pub mtime: u64,
    pub size: u64,
    pub name: String,
    pub attrib: u32,
    pub new_data: bool,
    pub new_props: bool,
    pub is_anti: bool,
    pub is_dir: bool,
    pub attrib_defined: bool,
    pub ctime_defined: bool,
    pub atime_defined: bool,
    pub mtime_defined: bool,
}

impl UpdItem {
    pub fn has_stream(&self) -> bool {
        !self.is_dir && !self.is_anti && self.size != 0
    }
}

/// CUpdateOptions.
pub struct UpdateOptions<'a> {
    pub method: &'a CompressionMethodMode,
    pub header_method: Option<&'a CompressionMethodMode>,
    pub use_filters: bool,
    pub max_filter: bool,
    pub analysis_level: i32,
    pub num_solid_files: u64,
    pub num_solid_bytes: u64,
    pub solid_extension: bool,
    pub use_type_sorting: bool,
    pub remove_sfx_block: bool,
    pub multi_thread_mixer: bool,
    pub need_ctime: bool,
    pub need_atime: bool,
    pub need_mtime: bool,
    pub need_attrib: bool,
    pub header_options: HeaderOptions,
    /// Sorted.
    pub disabled_filter_ids: Vec<u64>,
    /// Password to decode encrypted folders that must be repacked (from the opened archive).
    pub old_password: Option<String>,
}

// ---------------------------------------------------------------------------------------------
// File analysis (CFilterMode, Parse_EXE / ELF / MACH / WAV).

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct FilterMode {
    id: u64,
    /// Required file size alignment, or the delta for k_Delta.
    delta: u32,
    /// For ARM64 / RISCV.
    offset: u32,
}

impl FilterMode {
    fn set_delta(&mut self) {
        self.delta = match self.id {
            K_IA64 => 16,
            K_ARM64 | K_ARM | K_PPC | K_SPARC => 4,
            K_ARMT | K_RISCV => 2,
            K_BCJ | K_BCJ2 => 1,
            _ => 0,
        };
    }
}

fn u16le(p: &[u8], o: usize) -> u32 {
    u16::from_le_bytes([p[o], p[o + 1]]) as u32
}

fn parse_exe(buf: &[u8]) -> Option<u64> {
    let size = buf.len();
    if size < 512 || u16le(buf, 0) != 0x5A4D {
        return None;
    }
    let pe_offset = get_u32(buf, 0x3C) as usize;
    if pe_offset >= 0x1000 || pe_offset + 512 > size || (pe_offset & 7) != 0 {
        return None;
    }
    let mut p = pe_offset;
    if get_u32(buf, p) != 0x0000_4550 {
        return None;
    }
    p += 4;
    let machine = u16le(buf, p);
    let mut filter_id = match machine {
        0x014C | 0x8664 => K_BCJ,
        0xAA64 => K_ARM64,
        0x01C0 | 0x01C2 => K_ARM,
        0x01C4 => K_ARMT,
        0x5032 | 0x5064 => K_RISCV,
        0x0200 => K_IA64,
        _ => return None,
    };
    let num_sections = u16le(buf, p + 2);
    let opt_header_size = u16le(buf, p + 16) as usize;
    if opt_header_size > (1 << 10) {
        return None;
    }
    p += 20;
    match u16le(buf, p) {
        0x10B | 0x20B => {}
        _ => return None,
    }
    if p + opt_header_size <= size {
        p += opt_header_size;
        if num_sections <= 64 && machine == 0x8664 {
            for _ in 0..num_sections {
                if p + 40 > size {
                    break;
                }
                if &buf[p..p + 8] == b".a64xrm\0" {
                    filter_id = K_ARM64;
                    break;
                }
                p += 40;
            }
        }
    }
    Some(filter_id)
}

fn parse_elf(buf: &[u8]) -> Option<u64> {
    if buf.len() < 512 || buf[6] != 1 {
        return None;
    }
    if get_u32(buf, 0) != 0x464C_457F {
        return None;
    }
    match buf[4] {
        1 | 2 => {}
        _ => return None,
    }
    let be = match buf[5] {
        1 => false,
        2 => true,
        _ => return None,
    };
    let m = if be { u16::from_be_bytes([buf[0x12], buf[0x13]]) } else { u16::from_le_bytes([buf[0x12], buf[0x13]]) };
    Some(match m {
        3 | 6 | 62 => K_BCJ,
        2 | 18 | 43 => K_SPARC,
        20 | 21 => {
            if !be {
                return None;
            }
            K_PPC
        }
        40 => {
            if be {
                return None;
            }
            K_ARM
        }
        183 => {
            if be {
                return None;
            }
            K_ARM64
        }
        243 => {
            if be {
                return None;
            }
            K_RISCV
        }
        _ => return None,
    })
}

fn parse_mach(buf: &[u8]) -> Option<u64> {
    if buf.len() < 512 {
        return None;
    }
    let be = match get_u32(buf, 0) {
        0xCEFA_EDFE | 0xCFFA_EDFE => true,
        0xFEED_FACE | 0xFEED_FACF => false,
        _ => return None,
    };
    let g32 = |o: usize| -> u32 { if be { u32::from_be_bytes(buf[o..o + 4].try_into().unwrap()) } else { get_u32(buf, o) } };
    const ABI64: u32 = 1 << 24;
    let id = match g32(4) {
        7 | 0x0100_0007 => K_BCJ,
        12 => {
            if be {
                return None;
            }
            K_ARM
        }
        14 => {
            if !be {
                return None;
            }
            K_SPARC
        }
        18 | 0x0100_0012 => {
            if !be {
                return None;
            }
            K_PPC
        }
        x if x == (ABI64 | 12) => {
            if be {
                return None;
            }
            K_ARM64
        }
        _ => return None,
    };
    let num_commands = g32(0x10);
    let commands_size = g32(0x14);
    if commands_size > (1 << 24) || num_commands > (1 << 18) {
        return None;
    }
    Some(id)
}

fn parse_wav(buf: &[u8]) -> Option<FilterMode> {
    let size = buf.len();
    if size < 0x2C {
        return None;
    }
    if get_u32(buf, 0) != 0x4646_4952 || get_u32(buf, 8) != 0x4556_4157 || get_u32(buf, 0xC) != 0x2074_6D66 {
        return None;
    }
    let mut sub = get_u32(buf, 0x10);
    if !(0x10..=0x12).contains(&sub) || u16le(buf, 0x14) != 1 {
        return None;
    }
    let num_channels = u16le(buf, 0x16);
    let bits = u16le(buf, 0x22);
    if bits & 7 != 0 {
        return None;
    }
    let delta = num_channels * (bits >> 3);
    if delta == 0 || delta > 256 {
        return None;
    }
    let mut pos = 0x14 + sub as usize;
    for _ in 0..10 {
        if pos + 8 > size {
            return None;
        }
        sub = get_u32(buf, pos + 4);
        if get_u32(buf, pos) == 0x6174_6164 {
            return Some(FilterMode { id: K_DELTA, delta, offset: 0 });
        }
        if sub > (1 << 16) {
            return None;
        }
        pos += sub as usize + 8;
    }
    None
}

/// ParseFile.
fn parse_file(buf: &[u8]) -> Option<FilterMode> {
    if let Some(id) = parse_exe(buf).or_else(|| parse_elf(buf)).or_else(|| parse_mach(buf)) {
        return Some(FilterMode { id, delta: 0, offset: 0 });
    }
    parse_wav(buf)
}

/// CFilterMode2.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct FilterMode2 {
    m: FilterMode,
    encrypted: bool,
    group_index: usize,
}

impl FilterMode2 {
    fn same(&self, o: &FilterMode2) -> bool {
        self.m == o.m && self.encrypted == o.encrypted
    }
    fn compare(&self, o: &FilterMode2) -> Ordering {
        self.encrypted
            .cmp(&o.encrypted)
            .then(self.m.id.cmp(&o.m.id))
            .then(self.m.delta.cmp(&o.m.delta))
            .then(self.m.offset.cmp(&o.m.offset))
    }
}

fn get_group(filters: &mut Vec<FilterMode2>, m: FilterMode2) -> usize {
    if let Some(i) = filters.iter().position(|x| x.same(&m)) {
        return i;
    }
    filters.push(m);
    filters.len() - 1
}

fn is_86_filter(m: u64) -> bool {
    m == K_BCJ || m == K_BCJ2
}

fn is_exe_filter(m: u64) -> bool {
    matches!(m, K_ARM64 | K_RISCV | K_BCJ | K_BCJ2 | K_ARM | K_ARMT | K_PPC | K_SPARC | K_IA64)
}

/// Get_FilterGroup_for_Folder.
fn filter_group_for_folder(filters: &mut Vec<FilterMode2>, f: &Folder, extract_filter: bool) -> usize {
    let mut m = FilterMode2 { encrypted: f.is_encrypted(), ..Default::default() };
    if extract_filter {
        let coder = &f.coders[f.unpack_coder];
        if coder.method_id == K_DELTA {
            if coder.props.len() == 1 {
                m.m.delta = coder.props[0] as u32 + 1;
                m.m.id = K_DELTA;
            }
        } else if is_exe_filter(coder.method_id) {
            m.m.id = coder.method_id;
            if m.m.id == K_BCJ2 {
                m.m.id = K_BCJ;
            }
            m.m.set_delta();
            if (m.m.id == K_ARM64 || m.m.id == K_RISCV) && coder.props.len() == 4 {
                m.m.offset = get_u32(&coder.props, 0);
            }
        }
    }
    get_group(filters, m)
}

// ---------------------------------------------------------------------------------------------
// Sorting.

/// CompareFileNames (case-sensitive build: MyStringCompare_Path, path separator sorts first).
pub fn compare_file_names(a: &str, b: &str) -> Ordering {
    let mut i1 = a.chars();
    let mut i2 = b.chars();
    loop {
        let c1 = i1.next();
        let c2 = i2.next();
        match (c1, c2) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) => {
                if x != y {
                    let x = if x == '/' { 0 } else { x as u32 };
                    let y = if y == '/' { 0 } else { y as u32 };
                    return x.cmp(&y);
                }
            }
        }
    }
}

/// CompareEmptyItems.
fn compare_empty_items(u1: &UpdItem, u2: &UpdItem) -> Ordering {
    if u1.is_anti != u2.is_anti {
        return if u1.is_anti { Ordering::Greater } else { Ordering::Less };
    }
    if u1.is_dir != u2.is_dir {
        if u1.is_dir {
            return if u1.is_anti { Ordering::Greater } else { Ordering::Less };
        }
        return if u2.is_anti { Ordering::Less } else { Ordering::Greater };
    }
    let n = compare_file_names(&u1.name, &u2.name);
    if u1.is_dir && u1.is_anti { n.reverse() } else { n }
}

const G_EXTS: &str = concat!(
    " 7z xz lzma ace arc arj bz tbz bz2 tbz2 cab deb gz tgz ha lha lzh lzo lzx pak rar rpm sit zoo",
    " zip jar ear war msi",
    " 3gp avi mov mpeg mpg mpe wmv",
    " aac ape fla flac la mp3 m4a mp4 ofr ogg pac ra rm rka shn swa tta wv wma wav",
    " swf",
    " chm hxi hxs",
    " gif jpeg jpg jp2 png tiff  bmp ico psd psp",
    " awg ps eps cgm dxf svg vrml wmf emf ai md",
    " cad dwg pps key sxi",
    " max 3ds",
    " iso bin nrg mdf img pdi tar cpio xpi",
    " vfd vhd vud vmc vsv",
    " vmdk dsk nvram vmem vmsd vmsn vmss vmtm",
    " inl inc idl acf asa",
    " h hpp hxx c cpp cxx m mm go swift",
    " rc java cs rs pas bas vb cls ctl frm dlg def",
    " f77 f f90 f95",
    " asm s",
    " sql manifest dep",
    " mak clw csproj vcproj sln dsp dsw",
    " class",
    " bat cmd bash sh",
    " xml xsd xsl xslt hxk hxc htm html xhtml xht mht mhtml htw asp aspx css cgi jsp shtml",
    " awk sed hta js json php php3 php4 php5 phptml pl pm py pyo rb tcl ts vbs",
    " text txt tex ans asc srt reg ini doc docx mcw dot rtf hlp xls xlr xlt xlw ppt pdf",
    " sxc sxd sxi sxg sxw stc sti stw stm odt ott odg otg odp otp ods ots odf",
    " abw afp cwk lwp wpd wps wpt wrf wri",
    " abf afm bdf fon mgf otf pcf pfa snf ttf",
    " dbf mdb nsf ntf wdb db fdb gdb",
    " exe dll ocx vbx sfx sys tlb awx com obj lib out o so",
    " pdb pch idb ncb opt"
);

/// GetExtIndex: 1-based position of `ext` in g_Exts (count of words + 1 if not found).
fn ext_index(ext: &str) -> usize {
    let mut idx = 1;
    for w in G_EXTS.split(' ').filter(|w| !w.is_empty()) {
        if w == ext {
            return idx;
        }
        idx += 1;
    }
    idx
}

/// CRefItem.
struct RefItem {
    index: usize,
    extension_pos: usize,
    name_pos: usize,
    extension_index: usize,
}

fn name_tail(name: &str, char_pos: usize) -> &str {
    match name.char_indices().nth(char_pos) {
        Some((b, _)) => &name[b..],
        None => "",
    }
}

impl RefItem {
    fn new(index: usize, ui: &UpdItem, sort_by_type: bool) -> Self {
        let mut r = RefItem { index, extension_pos: 0, name_pos: 0, extension_index: 0 };
        if sort_by_type {
            let chars: Vec<char> = ui.name.chars().collect();
            let slash = chars.iter().rposition(|&c| c == '/').map(|p| p as isize).unwrap_or(-1);
            let dot = chars.iter().rposition(|&c| c == '.').map(|p| p as isize).unwrap_or(-1);
            r.name_pos = (slash + 1) as usize;
            if dot <= slash {
                r.extension_pos = chars.len();
            } else {
                r.extension_pos = (dot + 1) as usize;
                if r.extension_pos != chars.len() {
                    let mut s = String::new();
                    let mut ok = true;
                    for &c in &chars[r.extension_pos..] {
                        if (c as u32) >= 0x80 {
                            ok = false;
                            break;
                        }
                        s.push(c.to_ascii_lowercase());
                    }
                    if ok {
                        r.extension_index = ext_index(&s);
                    }
                }
            }
        }
        r
    }
}

/// CompareUpdateItems.
fn compare_update_items(a1: &RefItem, a2: &RefItem, items: &[UpdItem], sort_by_type: bool) -> Ordering {
    let u1 = &items[a1.index];
    let u2 = &items[a2.index];
    if u1.is_dir != u2.is_dir {
        return if u1.is_dir { Ordering::Greater } else { Ordering::Less };
    }
    if u1.is_dir {
        if u1.is_anti != u2.is_anti {
            return if u1.is_anti { Ordering::Greater } else { Ordering::Less };
        }
        return compare_file_names(&u1.name, &u2.name).reverse();
    }
    if sort_by_type {
        let c = a1.extension_index.cmp(&a2.extension_index);
        if c != Ordering::Equal {
            return c;
        }
        let c = compare_file_names(name_tail(&u1.name, a1.extension_pos), name_tail(&u2.name, a2.extension_pos));
        if c != Ordering::Equal {
            return c;
        }
        let c = compare_file_names(name_tail(&u1.name, a1.name_pos), name_tail(&u2.name, a2.name_pos));
        if c != Ordering::Equal {
            return c;
        }
        if !u1.mtime_defined && u2.mtime_defined {
            return Ordering::Greater;
        }
        if u1.mtime_defined && !u2.mtime_defined {
            return Ordering::Less;
        }
        if u1.mtime_defined && u2.mtime_defined {
            let c = u1.mtime.cmp(&u2.mtime);
            if c != Ordering::Equal {
                return c;
            }
        }
        let c = u1.size.cmp(&u2.size);
        if c != Ordering::Equal {
            return c;
        }
    }
    compare_file_names(&u1.name, &u2.name)
        .then(u1.index_in_client.cmp(&u2.index_in_client))
        .then(u1.index_in_archive.map(|x| x as i64).unwrap_or(-1).cmp(&u2.index_in_archive.map(|x| x as i64).unwrap_or(-1)))
}

// ---------------------------------------------------------------------------------------------
// Analysis (CAnalysis).

const EXE_EXTS: &[&str] = &["dll", "exe", "ocx", "sfx", "sys"];
const EXE_UNIX_EXTS: &[&str] = &["so", "dylib"];

/// IsExt_ExeUnix_NumericAllowed: "x.so", "x.so.1.2", "x.dylib".
fn is_ext_exe_unix_numeric_allowed(path: &str) -> bool {
    let chars: Vec<char> = path.chars().collect();
    let mut pos = chars.len();
    let mut dot_pos = pos;
    loop {
        if pos == 0 {
            return false;
        }
        pos -= 1;
        let c = chars[pos];
        if c == '/' {
            return false;
        }
        if c == '.' {
            let num = dot_pos - pos - 1;
            if num < 1 {
                return false;
            }
            let cur: String = chars[pos + 1..dot_pos].iter().collect();
            for e in EXE_UNIX_EXTS {
                if num == e.len() && cur.eq_ignore_ascii_case(e) {
                    return true;
                }
            }
            if !cur.chars().all(|c| c.is_ascii_digit()) {
                return false;
            }
            dot_pos = pos;
        }
    }
}

struct Analysis<'a> {
    cb: Option<&'a dyn UpdateCallback>,
    parse_wav: bool,
    parse_exe: bool,
    parse_exe_unix: bool,
    parse_no_ext: bool,
    parse_all: bool,
}

const ANALYSIS_BUF_SIZE: usize = 1 << 14;

impl Analysis<'_> {
    /// GetFilterGroup.
    fn filter_mode(&self, index: usize, ui: &UpdItem) -> Result<FilterMode> {
        let mut fm = FilterMode::default();
        let chars: Vec<char> = ui.name.chars().collect();
        let slash = chars.iter().rposition(|&c| c == '/').map(|p| p as isize).unwrap_or(-1);
        let dot = chars.iter().rposition(|&c| c == '.').map(|p| p as isize).unwrap_or(-1);
        let mut need_read = self.parse_all;
        let mut probably_same_isa = false;
        if !need_read || self.cb.is_none() {
            let ext: Option<String> = if dot > slash { Some(chars[(dot + 1) as usize..].iter().collect()) } else { None };
            if ui.attrib & 0x8000 != 0 {
                let st_mode = ui.attrib >> 16;
                if st_mode & 0o111 != 0 && (st_mode & 0o170000) == 0o100000 && ui.size >= (1 << 11) {
                    probably_same_isa = true;
                    need_read = true;
                }
            }
            if !need_read {
                match &ext {
                    None => need_read = self.parse_no_ext,
                    Some(ext) => {
                        let is_unix_ext = self.parse_exe_unix && is_ext_exe_unix_numeric_allowed(&ui.name);
                        if is_unix_ext {
                            need_read = true;
                            probably_same_isa = true;
                        } else if EXE_EXTS.iter().any(|e| ext.eq_ignore_ascii_case(e)) {
                            need_read = self.parse_exe;
                        } else if ext.eq_ignore_ascii_case("wav") {
                            need_read = self.parse_wav;
                        }
                    }
                }
            }
        }
        if need_read {
            let mut parsed: Option<FilterMode> = None;
            if let Some(cb) = self.cb {
                if let Some(mut s) = cb.get_stream(index)? {
                    let mut buf = vec![0u8; ANALYSIS_BUF_SIZE];
                    let mut n = 0;
                    let mut ok = true;
                    while n < buf.len() {
                        match s.read(&mut buf[n..]) {
                            Ok(0) => break,
                            Ok(k) => n += k,
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                            Err(_) => {
                                ok = false;
                                break;
                            }
                        }
                    }
                    if ok {
                        parsed = parse_file(&buf[..n]);
                    }
                }
            } else if probably_same_isa {
                parsed = Some(FilterMode { id: if cfg!(target_arch = "aarch64") { K_ARM64 } else { K_BCJ }, delta: 0, offset: 0 });
            }
            if let Some(mut m) = parsed {
                let mut ok = true;
                if m.id != K_DELTA && m.delta == 0 {
                    m.set_delta();
                    if m.delta > 1 && !ui.size.is_multiple_of(m.delta as u64) {
                        ok = false;
                    }
                }
                if ok {
                    fm = m;
                }
            }
        }
        Ok(fm)
    }
}

// ---------------------------------------------------------------------------------------------
// Methods for filter groups.

fn add_bond_for_filter(mode: &mut CompressionMethodMode) -> Result<()> {
    for c in 1..mode.methods.len() as u32 {
        if !mode.is_there_bond_to_coder(c) {
            mode.bonds.push(Bond2 { out_coder: 0, out_stream: 0, in_coder: c });
            return Ok(());
        }
    }
    Err(SzError::InvalidArg("7z bonds".into()))
}

fn add_bcj2_methods(mode: &mut CompressionMethodMode) -> Result<()> {
    let mut m = MethodFull::new(K_LZMA, 1);
    m.props.add_prop32(CoderPropId::DictionarySize, 1 << 20);
    m.props.add_prop32(CoderPropId::NumFastBytes, 128);
    m.props.add_prop32(CoderPropId::NumThreads, 1);
    m.props.add_prop32(CoderPropId::LitPosBits, 2);
    m.props.add_prop32(CoderPropId::LitContextBits, 0);
    let method_index = mode.methods.len() as u32;
    if mode.bonds.is_empty() {
        let mut i = 1;
        while i + 1 < mode.methods.len() as u32 {
            mode.bonds.push(Bond2 { out_coder: i, out_stream: 0, in_coder: i + 1 });
            i += 1;
        }
    }
    mode.methods.push(m.clone());
    mode.methods.push(m);
    add_bond_for_filter(mode)?;
    mode.bonds.push(Bond2 { out_coder: 0, in_coder: method_index, out_stream: 1 });
    mode.bonds.push(Bond2 { out_coder: 0, in_coder: method_index + 1, out_stream: 2 });
    Ok(())
}

fn are_lzma_model_props_defined(m: &MethodFull) -> bool {
    m.props.find_prop(CoderPropId::PosStateBits).is_some()
        || m.props.find_prop(CoderPropId::LitContextBits).is_some()
        || m.props.find_prop(CoderPropId::LitPosBits).is_some()
}

/// MakeExeMethod.
fn make_exe_method(mode: &mut CompressionMethodMode, fm: &FilterMode, bcj2_allowed: bool, disabled: &[u64]) -> Result<()> {
    if mode.filter_was_inserted {
        let m = &mode.methods[0];
        if m.id == K_BCJ2 {
            return add_bcj2_methods(mode);
        }
        if !m.is_simple_coder() {
            return Err(SzError::Unsupported("filter".into()));
        }
        if mode.bonds.is_empty() {
            return Ok(());
        }
        return add_bond_for_filter(mode);
    }
    if fm.id == 0 {
        return Ok(());
    }

    let use_bcj2 = bcj2_allowed && is_86_filter(fm.id) && !disabled.contains(&K_BCJ2);
    let next_coder: usize = if !use_bcj2 && disabled.contains(&fm.id) {
        let mut nc = 0;
        if !mode.bonds.is_empty() {
            let mut c = 0;
            loop {
                if c == mode.methods.len() {
                    return Ok(());
                }
                if !mode.is_there_bond_to_coder(c as u32) {
                    nc = c;
                    break;
                }
                c += 1;
            }
        }
        nc
    } else {
        for b in mode.bonds.iter_mut() {
            b.in_coder += 1;
            b.out_coder += 1;
        }
        if use_bcj2 {
            mode.methods.insert(0, MethodFull::new(K_BCJ2, 4));
            return add_bcj2_methods(mode);
        }
        let mut m = MethodFull::new(fm.id, 1);
        if fm.id == K_DELTA {
            m.props.add_prop32(CoderPropId::DefaultProp, fm.delta);
        } else if fm.id == K_ARM64 || fm.id == K_RISCV {
            m.props.add_prop32(CoderPropId::DefaultProp, fm.offset);
        }
        mode.methods.insert(0, m);
        let mut nc = 1;
        if !mode.bonds.is_empty() {
            add_bond_for_filter(mode)?;
            nc = mode.bonds.last().unwrap().in_coder as usize;
        }
        nc
    };
    if next_coder >= mode.methods.len() {
        return Ok(());
    }
    let delta = fm.delta;
    let align_bits: i32 = if delta == 0 || delta > 16 {
        -1
    } else if delta & 15 == 0 {
        4
    } else if delta & 7 == 0 {
        3
    } else if delta & 3 == 0 {
        2
    } else if delta & 1 == 0 {
        1
    } else {
        -1
    };
    if align_bits <= 0 {
        return Ok(());
    }
    let next = &mut mode.methods[next_coder];
    if (next.id == K_LZMA || next.id == K_LZMA2) && !are_lzma_model_props_defined(next) {
        if align_bits > 2 || fm.id == K_DELTA {
            next.props.add_prop32(CoderPropId::PosStateBits, align_bits as u32);
        }
        let lc = if align_bits < 3 { (3 - align_bits) as u32 } else { 0 };
        next.props.add_prop32(CoderPropId::LitContextBits, lc);
        next.props.add_prop32(CoderPropId::LitPosBits, align_bits as u32);
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------

fn update_item_to_file_item2(ui: &UpdItem) -> FileItem2 {
    FileItem2 {
        attrib: ui.attrib,
        attrib_defined: ui.attrib_defined,
        ctime: ui.ctime,
        ctime_defined: ui.ctime_defined,
        atime: ui.atime,
        atime_defined: ui.atime_defined,
        mtime: ui.mtime,
        mtime_defined: ui.mtime_defined,
        is_anti: ui.is_anti,
        start_pos: 0,
        start_pos_defined: false,
    }
}

fn update_item_to_file_item(ui: &UpdItem) -> (FileItem, FileItem2) {
    let f = FileItem { size: ui.size, is_dir: ui.is_dir, has_stream: ui.has_stream(), crc: 0, crc_defined: false };
    (f, update_item_to_file_item2(ui))
}

/// GetFile.
fn get_file(db: &DbEx, index: usize) -> (FileItem, FileItem2) {
    let f = db.files[index];
    let c = db.ctime.get_item(index);
    let a = db.atime.get_item(index);
    let m = db.mtime.get_item(index);
    let s = db.start_pos.get_item(index);
    let at = db.attrib.get_item(index);
    let f2 = FileItem2 {
        ctime: c.unwrap_or(0),
        ctime_defined: c.is_some(),
        atime: a.unwrap_or(0),
        atime_defined: a.is_some(),
        mtime: m.unwrap_or(0),
        mtime_defined: m.is_some(),
        start_pos: s.unwrap_or(0),
        start_pos_defined: s.is_some(),
        attrib: at.unwrap_or(0),
        attrib_defined: at.is_some(),
        is_anti: db.is_item_anti(index),
    };
    (f, f2)
}

/// CLocalProgress (Init(updateCallback, inSizeIsMain = true)): SetRatioInfo forwards the
/// archive-wide sizes (InSize / OutSize + the coder's sizes) to the callback's ratio info and
/// reports `in + ProgressOffset` as completed.
struct LocalProgress<'a> {
    cb: &'a dyn UpdateCallback,
    progress_offset: AtomicU64,
    in_size: AtomicU64,
    out_size: AtomicU64,
}

impl<'a> LocalProgress<'a> {
    fn new(cb: &'a dyn UpdateCallback) -> Self {
        LocalProgress { cb, progress_offset: AtomicU64::new(0), in_size: AtomicU64::new(0), out_size: AtomicU64::new(0) }
    }
    fn add_offset(&self, v: u64) {
        self.progress_offset.fetch_add(v, AtomicOrdering::Relaxed);
    }
    fn add_in(&self, v: u64) {
        self.in_size.fetch_add(v, AtomicOrdering::Relaxed);
    }
    fn add_out(&self, v: u64) {
        self.out_size.fetch_add(v, AtomicOrdering::Relaxed);
    }
    /// SetCur: SetRatioInfo(NULL, NULL).
    fn set_cur(&self) -> Result<()> {
        self.progress(0, 0)
    }
}

impl CoderProgress for LocalProgress<'_> {
    fn progress(&self, in_size: u64, out_size: u64) -> Result<()> {
        let in2 = self.in_size.load(AtomicOrdering::Relaxed) + in_size;
        let out2 = self.out_size.load(AtomicOrdering::Relaxed) + out_size;
        self.cb.set_ratio_info(in2, out2)?;
        self.cb.set_completed(in2 + self.progress_offset.load(AtomicOrdering::Relaxed))
    }
}

/// CFolderInStream: concatenates the new files of a folder, computing sizes and CRCs.
struct FolderInStream<'a> {
    cb: &'a dyn UpdateCallback,
    items: &'a [UpdItem],
    indexes: &'a [usize],
    stream: Option<Box<dyn Read + Send>>,
    pos: u64,
    crc: u32,
    total: u64,
    processed: Vec<bool>,
    sizes: Vec<u64>,
    crcs: Vec<u32>,
}

impl<'a> FolderInStream<'a> {
    fn new(cb: &'a dyn UpdateCallback, items: &'a [UpdItem], indexes: &'a [usize]) -> Self {
        FolderInStream {
            cb,
            items,
            indexes,
            stream: None,
            pos: 0,
            crc: 0,
            total: 0,
            processed: Vec::new(),
            sizes: Vec::new(),
            crcs: Vec::new(),
        }
    }

    fn was_finished(&self) -> bool {
        self.processed.len() == self.indexes.len()
    }

    fn add_file_info(&mut self, is_processed: bool) -> Result<()> {
        self.processed.push(is_processed);
        self.sizes.push(self.pos);
        self.crcs.push(self.crc);
        self.pos = 0;
        self.crc = 0;
        let idx = self.indexes[self.processed.len() - 1];
        self.cb.set_operation_result(self.items[idx].index_in_client, OpResult::Ok)
    }

    fn open_stream(&mut self) -> Result<()> {
        while self.processed.len() < self.indexes.len() {
            let idx = self.indexes[self.processed.len()];
            let ui = &self.items[idx];
            self.cb.report_item(ui.index_in_client, &ui.name);
            let s = self.cb.get_stream(ui.index_in_client)?;
            if s.is_some() {
                self.stream = s;
                return Ok(());
            }
            self.add_file_info(false)?;
        }
        Ok(())
    }

    fn read_impl(&mut self, data: &mut [u8]) -> Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        loop {
            if let Some(s) = self.stream.as_mut() {
                let cur = data.len().min(1 << 20);
                let n = loop {
                    match s.read(&mut data[..cur]) {
                        Ok(n) => break n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e.into()),
                    }
                };
                if n != 0 {
                    self.crc = crc32_update(self.crc, &data[..n]);
                    self.pos += n as u64;
                    self.total += n as u64;
                    return Ok(n);
                }
                self.stream = None;
                self.add_file_info(true)?;
            }
            if self.processed.len() >= self.indexes.len() {
                return Ok(0);
            }
            self.open_stream()?;
        }
    }
}

impl Read for FolderInStream<'_> {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        self.read_impl(data).map_err(io::Error::from)
    }
}

/// CFolderOutStream2 (repack): passes through the data of the files that are kept and checks
/// the CRCs of all files of the folder.
struct RepackOut<'a, W: Write> {
    db: &'a DbEx,
    out: W,
    statuses: &'a [bool],
    start_index: usize,
    current: usize,
    file_is_open: bool,
    need_write: bool,
    calc_crc: bool,
    crc: u32,
    rem: u64,
}

impl<W: Write> RepackOut<'_, W> {
    fn open_file(&mut self) {
        let fi = &self.db.files[self.start_index + self.current];
        self.need_write = self.statuses[self.current];
        self.crc = 0;
        self.calc_crc = fi.crc_defined && !fi.is_dir;
        self.file_is_open = true;
        self.rem = fi.size;
    }
    fn close_file(&mut self) -> Result<()> {
        let fi = &self.db.files[self.start_index + self.current];
        self.file_is_open = false;
        self.current += 1;
        if !self.calc_crc || fi.crc == self.crc { Ok(()) } else { Err(SzError::Crc) }
    }
    fn process_empty_files(&mut self) -> Result<()> {
        while self.current < self.statuses.len() && self.db.files[self.start_index + self.current].size == 0 {
            self.open_file();
            self.close_file()?;
        }
        Ok(())
    }
    fn write_impl(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            if self.file_is_open {
                let cur = (data.len() as u64).min(self.rem) as usize;
                if self.need_write {
                    self.out.write_all(&data[..cur])?;
                }
                if self.calc_crc {
                    self.crc = crc32_update(self.crc, &data[..cur]);
                }
                data = &data[cur..];
                self.rem -= cur as u64;
                if self.rem == 0 {
                    self.close_file()?;
                    self.process_empty_files()?;
                }
                continue;
            }
            self.process_empty_files()?;
            if self.current == self.statuses.len() {
                return Err(SzError::Data("7z repack: extra data".into()));
            }
            self.open_file();
        }
        Ok(())
    }
}

impl<W: Write> Write for RepackOut<'_, W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.write_impl(data).map_err(io::Error::from)?;
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Counts the bytes read (CRepackInStreamWithSizes).
struct CountRead<R: Read> {
    inner: R,
    size: u64,
}

impl<R: Read> Read for CountRead<R> {
    fn read(&mut self, d: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(d)?;
        self.size += n as u64;
        Ok(n)
    }
}

fn copy_range(in_stream: &InStreamRef, out: &mut dyn WriteSeek, mut pos: u64, size: u64, lps: &LocalProgress) -> Result<()> {
    let mut buf = vec![0u8; 1 << 20];
    let mut done = 0u64;
    while done < size {
        let n = ((size - done) as usize).min(buf.len());
        in_stream.read_exact_at(pos, &mut buf[..n])?;
        out.write_all(&buf[..n])?;
        pos += n as u64;
        done += n as u64;
        // CCopyCoder: SetRatioInfo(&TotalSize, &TotalSize)
        lps.progress(done, done)?;
    }
    Ok(())
}

struct FolderRepack {
    folder_index: usize,
    num_copy_files: u32,
}

#[derive(Default)]
struct SolidGroup {
    indices: Vec<usize>,
    folder_refs: Vec<FolderRepack>,
}

/// Update.
pub fn update(
    in_stream: Option<&InStreamRef>,
    db: Option<&DbEx>,
    update_items: &[UpdItem],
    out: &mut dyn WriteSeek,
    cb: &dyn UpdateCallback,
    options: &UpdateOptions,
) -> Result<()> {
    let num_solid_files = options.num_solid_files.max(1);
    let lps = LocalProgress::new(cb);

    // SFX block
    if let (Some(db), Some(ins)) = (db, in_stream)
        && !options.remove_sfx_block
        && db.arc_info.start_position != 0
    {
        copy_range(ins, out, 0, db.arc_info.start_position, &lps)?;
    }

    let mut file_index_to_update_index: Vec<i64> = Vec::new();
    let mut complexity = 0u64;
    let mut in_size_for_reduce2 = 0u64;
    let mut need_encrypted_repack = false;
    let mut filters: Vec<FilterMode2> = Vec::new();
    let mut groups: Vec<SolidGroup> = Vec::new();

    let mut use_filters = options.use_filters;
    if use_filters && options.method.methods.iter().any(|m| is_filter_method(m.id)) {
        use_filters = false;
    }

    if let Some(db) = db {
        file_index_to_update_index = vec![-1; db.files.len()];
        for (i, ui) in update_items.iter().enumerate() {
            if let Some(idx) = ui.index_in_archive {
                file_index_to_update_index[idx] = i as i64;
            }
        }
        for i in 0..db.folders.num_folders as usize {
            let mut index_in_folder = 0u32;
            let mut num_copy_items = 0u32;
            let num_unpack_streams = db.folders.num_unpack_streams_vector[i];
            let mut repack_size = 0u64;
            let mut fi = db.folder_start_file_index[i] as usize;
            while index_in_folder < num_unpack_streams {
                if fi >= db.files.len() {
                    return Err(SzError::Other("7z: bad folder".into()));
                }
                let file = &db.files[fi];
                if file.has_stream {
                    index_in_folder += 1;
                    let ui = file_index_to_update_index[fi];
                    if ui >= 0 && !update_items[ui as usize].new_data {
                        num_copy_items += 1;
                        repack_size += file.size;
                    }
                }
                fi += 1;
            }
            if num_copy_items == 0 {
                continue;
            }
            let f = db.folders.parse_folder_ex(i)?;
            let is_encrypted = f.is_encrypted();
            let need_copy = num_copy_items == num_unpack_streams;
            let extract_filter = use_filters || need_copy;
            let gi = filter_group_for_folder(&mut filters, &f, extract_filter);
            while gi >= groups.len() {
                groups.push(SolidGroup::default());
            }
            groups[gi].folder_refs.push(FolderRepack { folder_index: i, num_copy_files: num_copy_items });
            if need_copy {
                complexity += db.folder_full_pack_size(i);
            } else {
                complexity += repack_size;
                in_size_for_reduce2 = in_size_for_reduce2.max(repack_size);
                if is_encrypted {
                    need_encrypted_repack = true;
                }
            }
        }
    }

    let mut in_size_for_reduce = 0u64;
    {
        let is_solid = num_solid_files > 1 && options.num_solid_bytes != 0;
        for ui in update_items {
            if ui.new_data {
                complexity += ui.size;
                if is_solid {
                    in_size_for_reduce += ui.size;
                } else if in_size_for_reduce < ui.size {
                    in_size_for_reduce = ui.size;
                }
            }
        }
    }
    cb.set_total(complexity);
    if in_size_for_reduce < in_size_for_reduce2 {
        in_size_for_reduce = in_size_for_reduce2;
    }

    {
        let mut analysis =
            Analysis { cb: None, parse_wav: false, parse_exe: false, parse_exe_unix: false, parse_no_ext: false, parse_all: false };
        let level = if options.analysis_level < 0 { 5 } else { options.analysis_level };
        if level != 0 {
            analysis.cb = Some(cb);
            analysis.parse_wav = true;
            if level >= 5 {
                analysis.parse_exe = true;
                analysis.parse_exe_unix = true;
                if level >= 7 {
                    analysis.parse_no_ext = true;
                    if level >= 9 {
                        analysis.parse_all = true;
                    }
                }
            }
        }
        for (i, ui) in update_items.iter().enumerate() {
            if !ui.new_data || !ui.has_stream() {
                continue;
            }
            let mut fm = FilterMode2::default();
            if use_filters {
                fm.m = analysis.filter_mode(ui.index_in_client, ui)?;
            }
            fm.encrypted = options.method.password_is_defined;
            let gi = get_group(&mut filters, fm);
            while gi >= groups.len() {
                groups.push(SolidGroup::default());
            }
            groups[gi].indices.push(i);
        }
    }

    let mut repack_password: Option<String> = None;
    if need_encrypted_repack {
        repack_password = if options.method.password_is_defined {
            Some(options.method.password.clone())
        } else {
            options.old_password.clone().or_else(|| cb.password())
        };
    }

    let mut archive = OutArchive::create_and_write_start_prefix(out)?;
    let mut new_db = ArchiveDatabaseOut::default();

    // ---------- dirs and empty files ----------
    {
        let mut empty_refs: Vec<usize> = Vec::new();
        for (i, ui) in update_items.iter().enumerate() {
            if ui.new_data {
                if ui.has_stream() {
                    continue;
                }
            } else if let Some(idx) = ui.index_in_archive
                && db.map(|d| d.files[idx].has_stream).unwrap_or(false)
            {
                continue;
            }
            empty_refs.push(i);
        }
        empty_refs.sort_by(|&a, &b| compare_empty_items(&update_items[a], &update_items[b]));
        for &i in &empty_refs {
            let ui = &update_items[i];
            let (mut file, file2, name) = if ui.new_props {
                let (f, f2) = update_item_to_file_item(ui);
                (f, f2, ui.name.clone())
            } else {
                let db = db.ok_or_else(|| SzError::Other("7z: no archive".into()))?;
                let idx = ui.index_in_archive.ok_or_else(|| SzError::Other("7z: no index".into()))?;
                let (f, f2) = get_file(db, idx);
                (f, f2, db.get_path(idx))
            };
            if ui.new_props {
                file.crc_defined = false;
            }
            new_db.add_file(file, &file2, name);
        }
    }

    for (i, f) in filters.iter_mut().enumerate() {
        f.group_index = i;
    }
    filters.sort_by(|a, b| a.compare(b));

    let mut decoder = FolderDecoder::new();

    for filter_mode in &filters {
        let mut method = options.method.clone();
        make_exe_method(&mut method, &filter_mode.m, options.max_filter && options.multi_thread_mixer, &options.disabled_filter_ids)?;
        if filter_mode.encrypted {
            if !method.password_is_defined {
                if let Some(p) = &repack_password {
                    method.password = p.clone();
                }
                method.password_is_defined = true;
            }
        } else {
            method.password_is_defined = false;
            method.password.clear();
        }
        let mut encoder = FolderEncoder::new(&method)?;
        let group = &groups[filter_mode.group_index];

        for rep in &group.folder_refs {
            let db = db.unwrap();
            let in_stream = in_stream.unwrap();
            let folder_index = rep.folder_index;
            let num_unpack_streams = db.folders.num_unpack_streams_vector[folder_index];
            if rep.num_copy_files == num_unpack_streams {
                // copy the packed folder as is
                let pack_size = db.folder_full_pack_size(folder_index);
                copy_range(in_stream, out, db.folder_stream_pos(folder_index, 0), pack_size, &lps)?;
                lps.add_offset(pack_size);
                let new_index = new_db.folders.len();
                let mut folder = db.folders.parse_folder_ex(folder_index)?;
                folder.unpack_coder = 0;
                if db.folders.folder_crcs.valid_and_defined(folder_index) {
                    new_db.folder_unpack_crcs.set_item(new_index, true, db.folders.folder_crcs.vals[folder_index]);
                }
                let start = db.folders.fo_start_pack_stream_index[folder_index] as usize;
                for j in 0..folder.pack_streams.len() {
                    new_db.pack_sizes.push(db.folders.stream_pack_size(start + j));
                }
                let a = db.folders.fo_to_coder_unpack_sizes[folder_index] as usize;
                let b = db.folders.fo_to_coder_unpack_sizes[folder_index + 1] as usize;
                new_db.coder_unpack_sizes.extend_from_slice(&db.folders.coder_unpack_sizes[a..b]);
                new_db.folders.push(folder);
            } else {
                // repack
                let mut statuses: Vec<bool> = Vec::new();
                let mut index_in_folder = 0u32;
                let mut size_to_encode = 0u64;
                let start_index = db.folder_start_file_index[folder_index] as usize;
                let mut fi = start_index;
                let mut sub_sizes = Vec::new();
                while index_in_folder < num_unpack_streams {
                    let mut need_extract = false;
                    let file = &db.files[fi];
                    if file.has_stream {
                        index_in_folder += 1;
                        let u = file_index_to_update_index[fi];
                        if u >= 0 && !update_items[u as usize].new_data {
                            need_extract = true;
                        }
                    }
                    statuses.push(need_extract);
                    sub_sizes.push(if need_extract && file.has_stream { file.size } else { 0 });
                    if need_extract {
                        size_to_encode += file.size;
                    }
                    fi += 1;
                }
                let mut folder = Folder::default();
                let pw = repack_password.clone();
                let get_pw = move || -> Result<String> { pw.clone().ok_or(SzError::WrongPassword) };
                let params = DecodeParams { get_password: Some(&get_pw), mt_mode: false, num_threads: 1, mem_usage: u64::MAX };
                let (pwrite, pread) = pipe();
                encoder.sub_stream_sizes = Some(sub_sizes);
                let start_pack_index = new_db.pack_sizes.len();
                let enc_progress = &lps;
                let (dec_res, enc_res, cur_unpack_size) = std::thread::scope(|s| {
                    let statuses = &statuses;
                    let decoder = &mut decoder;
                    let params = &params;
                    let h = s.spawn(move || {
                        let mut pwrite = pwrite;
                        let mut crypto = CryptoVars::default();
                        let r = {
                            let mut ro = RepackOut {
                                db,
                                out: &mut pwrite,
                                statuses,
                                start_index,
                                current: 0,
                                file_is_open: false,
                                need_write: false,
                                calc_crc: false,
                                crc: 0,
                                rem: 0,
                            };
                            match ro.process_empty_files() {
                                Ok(()) => decoder
                                    .decode(
                                        in_stream,
                                        db.arc_info.data_start_position,
                                        &db.folders,
                                        folder_index,
                                        &mut ro,
                                        None,
                                        params,
                                        &mut crypto,
                                    )
                                    .and_then(|dae| {
                                        if dae {
                                            Err(SzError::Data("data after end".into()))
                                        } else if ro.current != ro.statuses.len() {
                                            Err(SzError::Data("7z repack: unexpected end".into()))
                                        } else {
                                            Ok(())
                                        }
                                    }),
                                Err(e) => Err(e),
                            }
                        };
                        match &r {
                            Ok(()) => {
                                let _ = pwrite.finish();
                            }
                            Err(e) => pwrite.fail(e),
                        }
                        r
                    });
                    let mut input = CountRead { inner: pread, size: 0 };
                    let mut sink = SendWrite(&mut *out);
                    let er = encoder.encode1(
                        &mut input,
                        Some(in_size_for_reduce),
                        size_to_encode,
                        &mut folder,
                        &mut sink,
                        &mut new_db.pack_sizes,
                        Some(enc_progress),
                    );
                    let size = input.size;
                    drop(input);
                    let dr = h.join().unwrap_or_else(|_| Err(SzError::Other("decoder thread panicked".into())));
                    (dr, er, size)
                });
                if let Err(e) = dec_res
                    && !is_cut(&e)
                {
                    return Err(match e {
                        SzError::Crc | SzError::Data(_) | SzError::UnexpectedEnd => {
                            SzError::Data(format!("7z repack of block {folder_index}: {e}"))
                        }
                        e => e,
                    });
                }
                enc_res?;
                if cur_unpack_size != size_to_encode {
                    return Err(SzError::Other("7z repack: size mismatch".into()));
                }
                encoder.encode_post(cur_unpack_size, &mut new_db.coder_unpack_sizes);
                new_db.folders.push(folder);
                lps.add_out(new_db.pack_sizes[start_pack_index..].iter().sum());
                lps.add_in(cur_unpack_size);
            }
            new_db.num_unpack_streams_vector.push(rep.num_copy_files);
            let mut index_in_folder = 0u32;
            let mut fi = db.folder_start_file_index[folder_index] as usize;
            while index_in_folder < num_unpack_streams {
                if db.files[fi].has_stream {
                    index_in_folder += 1;
                    let u = file_index_to_update_index[fi];
                    if u >= 0 {
                        let ui = &update_items[u as usize];
                        if !ui.new_data {
                            let (mut file, mut file2) = get_file(db, fi);
                            let name = if ui.new_props {
                                file2 = FileItem2 {
                                    start_pos: file2.start_pos,
                                    start_pos_defined: file2.start_pos_defined,
                                    ..update_item_to_file_item2(ui)
                                };
                                file.is_dir = ui.is_dir;
                                ui.name.clone()
                            } else {
                                db.get_path(fi)
                            };
                            new_db.add_file(file, &file2, name);
                        }
                    }
                }
                fi += 1;
            }
        }

        // ---------- new files ----------
        let num_files = group.indices.len();
        if num_files == 0 {
            continue;
        }
        let sort_by_type = options.use_type_sorting;
        let mut refs: Vec<RefItem> = group.indices.iter().map(|&i| RefItem::new(i, &update_items[i], sort_by_type)).collect();
        refs.sort_by(|a, b| compare_update_items(a, b, update_items, sort_by_type));
        let indices: Vec<usize> = refs.iter().map(|r| r.index).collect();

        let mut i = 0usize;
        while i < num_files {
            let mut total_size = 0u64;
            let mut num_sub = 0usize;
            let mut prev_ext: Option<String> = None;
            while i + num_sub < num_files && (num_sub as u64) < num_solid_files {
                let ui = &update_items[indices[i + num_sub]];
                total_size += ui.size;
                if total_size > options.num_solid_bytes {
                    break;
                }
                if options.solid_extension {
                    let chars: Vec<char> = ui.name.chars().collect();
                    let slash = chars.iter().rposition(|&c| c == '/').map(|p| p as isize).unwrap_or(-1);
                    let dot = chars.iter().rposition(|&c| c == '.').map(|p| p as isize).unwrap_or(-1);
                    let ext: String = if dot <= slash { String::new() } else { chars[(dot + 1) as usize..].iter().collect() };
                    match &prev_ext {
                        None => prev_ext = Some(ext),
                        Some(p) => {
                            if p.to_lowercase() != ext.to_lowercase() {
                                break;
                            }
                        }
                    }
                }
                num_sub += 1;
            }
            if num_sub < 1 {
                num_sub = 1;
            }
            lps.set_cur()?;
            let sub = &indices[i..i + num_sub];
            let mut ins = FolderInStream::new(cb, update_items, sub);
            let mut folder = Folder::default();
            encoder.sub_stream_sizes = Some(sub.iter().map(|&k| update_items[k].size).collect());
            let start_pack_index = new_db.pack_sizes.len();
            {
                let mut sink = SendWrite(&mut *out);
                encoder.encode1(
                    &mut ins,
                    Some(in_size_for_reduce),
                    total_size,
                    &mut folder,
                    &mut sink,
                    &mut new_db.pack_sizes,
                    Some(&lps),
                )?;
            }
            if !ins.was_finished() {
                return Err(SzError::Other("7z: input stream was not finished".into()));
            }
            let cur_folder_unpack_size = ins.total;
            encoder.encode_post(cur_folder_unpack_size, &mut new_db.coder_unpack_sizes);
            lps.add_out(new_db.pack_sizes[start_pack_index..].iter().sum());
            let mut num_unpack_streams = 0u32;
            let mut skipped = 0u64;
            let mut proc_size = 0u64;
            for (k, &ix) in sub.iter().enumerate() {
                let ui = &update_items[ix];
                let (mut file, file2, name) = if ui.new_props {
                    let (f, f2) = update_item_to_file_item(ui);
                    (f, f2, ui.name.clone())
                } else {
                    let db = db.ok_or_else(|| SzError::Other("7z: no archive".into()))?;
                    let idx = ui.index_in_archive.ok_or_else(|| SzError::Other("7z: no index".into()))?;
                    let (f, f2) = get_file(db, idx);
                    (f, f2, db.get_path(idx))
                };
                if file2.is_anti || file.is_dir {
                    return Err(SzError::Other("7z: bad item".into()));
                }
                if !ins.processed[k] {
                    skipped += ui.size;
                    continue;
                }
                file.crc = ins.crcs[k];
                file.size = ins.sizes[k];
                proc_size += file.size;
                if file.size != 0 {
                    file.crc_defined = true;
                    file.has_stream = true;
                    num_unpack_streams += 1;
                } else {
                    file.crc_defined = false;
                    file.has_stream = false;
                }
                new_db.add_file(file, &file2, name);
            }
            if proc_size != cur_folder_unpack_size {
                return Err(SzError::Other("7z: size mismatch".into()));
            }
            lps.add_in(proc_size);
            new_db.folders.push(folder);
            new_db.num_unpack_streams_vector.push(num_unpack_streams);
            i += num_sub;
            if skipped != 0 && complexity >= skipped {
                complexity -= skipped;
                cb.set_total(complexity);
            }
        }
    }
    lps.set_cur()?;

    // Files whose stream was skipped stay in the folder count only when processed; a folder
    // can end up with 0 streams (all files missing): 7-Zip keeps it like that too.
    let num_folders = new_db.folders.len();
    if new_db.num_unpack_streams_vector.len() != num_folders || new_db.folder_unpack_crcs.defs.len() > num_folders {
        return Err(SzError::Other("7z: inconsistent folders".into()));
    }
    new_db.folder_unpack_crcs.if_non_empty_fill_residue_with_false(num_folders);
    archive.write_database(out, &new_db, options.header_method, &options.header_options)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_order() {
        assert_eq!(compare_file_names("B.txt", "a.txt"), Ordering::Less);
        assert_eq!(compare_file_names("a/b", "a.b"), Ordering::Less);
        assert_eq!(compare_file_names("a", "a/b"), Ordering::Less);
    }

    #[test]
    fn ext_table() {
        assert_eq!(ext_index("7z"), 1);
        assert_eq!(ext_index("xz"), 2);
        assert!(ext_index("txt") > ext_index("cpp"));
        assert!(ext_index("zzzunknown") > ext_index("opt"));
    }

    #[test]
    fn unix_exe_ext() {
        assert!(is_ext_exe_unix_numeric_allowed("lib/libz.so"));
        assert!(is_ext_exe_unix_numeric_allowed("libz.so.1.2"));
        assert!(is_ext_exe_unix_numeric_allowed("x.dylib"));
        assert!(!is_ext_exe_unix_numeric_allowed("x.txt"));
        assert!(!is_ext_exe_unix_numeric_allowed("x.so.a"));
    }
}
