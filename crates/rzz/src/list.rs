//! Port of 7z2606-src/CPP/7zip/UI/Console/List.cpp
//!
//! Port of ConvertNtSecureToString / ConvertNtReparseToString (UI/Common/PropIDUtils.cpp) and
//! CReparseAttr::Parse / GetPath (Windows/FileLink.cpp), used for the raw properties.
//!
//! Property order comes from `InArchive::archive_prop_layout` / `item_prop_layout`
//! (GetArchivePropertyInfo / GetPropertyInfo); user-defined values (`kpidUserDefined + n`) are
//! looked up by name in `user_archive_props` / `user_item_props`. Raw properties
//! (IArchiveGetRawProps) are `raw_prop_ids`, appended to the `-slt` item fields.

use crate::console::{G_STD_OUT, So, StdOutStream};
use std::cmp::Ordering;
use sz_core::{FileTime, PropId, PropSlot, PropValue, SzError};
use sz_ui_common::load_codecs::Codecs;
use sz_ui_common::open_archive::{ArcErrorInfo, ArchiveLink, OpenOptions, OpenType, error_flags_strings};
use sz_ui_common::prop_id_utils::{
    TIMESTAMP_FLAGS_DISABLE_Z, TIMESTAMP_PRINT_LEVEL_NTFS, TIMESTAMP_PRINT_LEVEL_SEC, convert_property_to_short_string2,
    convert_property_to_string2, convert_raw_prop_to_string, convert_utc_file_time_to_string2, get_attrib_string, normalize_time,
    time_num_digits,
};
use sz_ui_common::set_properties::Property;
use sz_ui_common::ui::OpenUi;
use sz_ui_common::wildcard::{CensorNode, split_path_to_parts};

/// kPropIdToName.
pub fn prop_id_name(p: PropId) -> String {
    match p as u32 {
        0 => "0".into(),
        1 => "1".into(),
        2 => "2".into(),
        _ => p.name().to_string(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Adj {
    Left,
    Center,
    Right,
}

/// What a field shows: a standard property, a user-defined one (kpidUserDefined + n, by name)
/// or a raw property (CFieldInfo::IsRawProp).
#[derive(Clone, Copy, PartialEq, Eq)]
enum FieldKind {
    Std,
    User(&'static str),
    Raw,
}

struct FieldInfo {
    prop: PropId,
    kind: FieldKind,
    name: String,
    title_adj: Adj,
    text_adj: Adj,
    prefix_spaces: usize,
    width: usize,
}

const STANDARD_FIELDS: [(PropId, &str, Adj, Adj, usize, usize); 5] = [
    (PropId::MTime, "   Date      Time", Adj::Left, Adj::Left, 0, 19),
    (PropId::Attrib, "Attr", Adj::Right, Adj::Center, 1, 5),
    (PropId::Size, "Size", Adj::Right, Adj::Right, 1, 12),
    (PropId::PackSize, "Compressed", Adj::Right, Adj::Right, 1, 12),
    (PropId::Path, "Name", Adj::Left, Adj::Left, 2, 24),
];

fn adjust(out: &mut String, adj: Adj, width: usize, s: &str) {
    let len = s.chars().count();
    let mut num_spaces = 0;
    if width > len {
        num_spaces = width - len;
        let left = match adj {
            Adj::Center => num_spaces / 2,
            Adj::Right => num_spaces,
            Adj::Left => 0,
        };
        out.extend(std::iter::repeat_n(' ', left));
        num_spaces -= left;
    }
    out.push_str(s);
    out.extend(std::iter::repeat_n(' ', num_spaces));
}

#[derive(Clone, Copy, Default)]
struct U64Def {
    val: u64,
    def: bool,
}

impl U64Def {
    fn add(&mut self, v: u64) {
        self.val += v;
        self.def = true;
    }
    fn add_def(&mut self, v: &U64Def) {
        if v.def {
            self.add(v.val);
        }
    }
}

/// CListFileTimeDef (CArcTime).
#[derive(Clone, Copy, Default)]
struct TimeDef {
    ft: Option<FileTime>,
}

fn compare_arc_time(a: &FileTime, b: &FileTime) -> Ordering {
    a.ticks.cmp(&b.ticks).then(a.ns100.cmp(&b.ns100))
}

impl TimeDef {
    fn update(&mut self, t: &TimeDef) {
        if let Some(tf) = t.ft {
            match self.ft {
                Some(cur) if compare_arc_time(&cur, &tf) != Ordering::Less => {}
                _ => self.ft = Some(tf),
            }
        }
    }
}

#[derive(Clone, Copy, Default)]
struct ListStat {
    size: U64Def,
    pack_size: U64Def,
    mtime: TimeDef,
    num_files: u64,
}

impl ListStat {
    fn update(&mut self, st: &ListStat) {
        self.size.add_def(&st.size);
        self.pack_size.add_def(&st.pack_size);
        self.mtime.update(&st.mtime);
        self.num_files += st.num_files;
    }
    fn set_size_def_if_no_files(&mut self) {
        if self.num_files == 0 {
            self.size.def = true;
        }
    }
}

#[derive(Clone, Copy, Default)]
struct ListStat2 {
    main_files: ListStat,
    alt_streams: ListStat,
    num_dirs: u64,
}

impl ListStat2 {
    fn update(&mut self, st: &ListStat2) {
        self.main_files.update(&st.main_files);
        self.alt_streams.update(&st.alt_streams);
        self.num_dirs += st.num_dirs;
    }
    fn num_streams(&self) -> u64 {
        self.main_files.num_files + self.alt_streams.num_files
    }
}

/// PrintTime (List.cpp).
fn print_time(t: &TimeDef, show_ns: bool) -> String {
    let Some(ft) = t.ft else { return String::new() };
    if ft.ticks == 0 && ft.ns100 == 0 {
        return String::new();
    }
    let mut prec = TIMESTAMP_PRINT_LEVEL_SEC;
    let mut flags = 0;
    if show_ns {
        prec = TIMESTAMP_PRINT_LEVEL_NTFS;
        if ft.prec != 0 {
            prec = time_num_digits(ft.prec);
        }
    } else {
        flags = TIMESTAMP_FLAGS_DISABLE_Z;
    }
    convert_utc_file_time_to_string2(ft.ticks, ft.ns100 as u32, prec, flags)
}

fn is_prop_id_for_path_string(p: PropId) -> bool {
    matches!(p, PropId::Path | PropId::SymLink | PropId::HardLink | PropId::CopyLink)
}

/// CFieldPrinter.
#[derive(Default)]
struct FieldPrinter {
    fields: Vec<FieldInfo>,
    lines_string: String,
    tech_mode: bool,
    file_path: String,
    is_dir: bool,
}

impl FieldPrinter {
    fn init_standard(&mut self) {
        self.fields.clear();
        self.lines_string.clear();
        for (prop, name, ta, xa, ps, w) in STANDARD_FIELDS {
            self.fields.push(FieldInfo {
                prop,
                kind: FieldKind::Std,
                name: name.into(),
                title_adj: ta,
                text_adj: xa,
                prefix_spaces: ps,
                width: w,
            });
            self.lines_string.extend(std::iter::repeat_n(' ', ps));
            self.lines_string.extend(std::iter::repeat_n('-', w));
        }
    }

    /// AddProp.
    fn add_prop(&mut self, prop: PropId, kind: FieldKind) {
        let name = match kind {
            FieldKind::User(n) => n.to_string(),
            _ => prop_id_name(prop),
        };
        self.fields.push(FieldInfo {
            prop,
            kind,
            name: format!("{name} = "),
            title_adj: Adj::Left,
            text_adj: Adj::Left,
            prefix_spaces: 0,
            width: 0,
        });
    }

    /// Clear + AddMainProps (GetPropertyInfo order) + AddRawProps.
    fn add_main_and_raw_props(&mut self, layout: &[PropSlot], raw: &[PropId]) {
        self.fields.clear();
        self.lines_string.clear();
        for slot in layout {
            match *slot {
                PropSlot::Std(p) => self.add_prop(p, FieldKind::Std),
                PropSlot::User(n) => self.add_prop(PropId::NoProperty, FieldKind::User(n)),
            }
        }
        for &p in raw {
            self.add_prop(p, FieldKind::Raw);
        }
    }

    fn print_title(&self, out: &mut String) {
        for f in &self.fields {
            out.extend(std::iter::repeat_n(' ', f.prefix_spaces));
            adjust(out, f.title_adj, if f.prop == PropId::Path { 0 } else { f.width }, &f.name);
        }
    }

    fn print_item_info(&self, out: &mut String, so: &StdOutStream, link: &ArchiveLink, index: u32, st: &ListStat) {
        let arc = link.top();
        let tech = self.tech_mode;
        let mut temp = String::new();
        let user_vals =
            if self.fields.iter().any(|f| matches!(f.kind, FieldKind::User(_))) { arc.archive.user_item_props(index) } else { Vec::new() };
        for f in &self.fields {
            if !tech {
                temp.extend(std::iter::repeat_n(' ', f.prefix_spaces));
            }
            if tech {
                out.push_str(&f.name);
            }
            if f.prop == PropId::Path {
                if !tech {
                    out.push_str(&temp);
                }
                out.push_str(&so.normalize_path(&self.file_path));
                if tech {
                    out.push('\n');
                }
                continue;
            }
            let width = f.width;
            if f.kind == FieldKind::Raw {
                // tech mode only (AddRawProps is called for -slt)
                if let Ok(PropValue::Bytes(data)) = arc.archive.item_property(index, f.prop) {
                    out.push_str(&convert_raw_prop_to_string(f.prop, &data));
                }
                out.push('\n');
                continue;
            }
            let prop = match f.kind {
                FieldKind::User(name) => user_value(&user_vals, name),
                _ => match f.prop {
                    PropId::Size => {
                        if st.size.def {
                            PropValue::U64(st.size.val)
                        } else {
                            PropValue::Empty
                        }
                    }
                    PropId::PackSize => {
                        if st.pack_size.def {
                            PropValue::U64(st.pack_size.val)
                        } else {
                            PropValue::Empty
                        }
                    }
                    PropId::MTime => match st.mtime.ft {
                        Some(t) => PropValue::Time(t),
                        None => PropValue::Empty,
                    },
                    p => arc.archive.item_property(index, p).unwrap_or(PropValue::Empty),
                },
            };
            if f.prop == PropId::Attrib && matches!(prop, PropValue::Empty | PropValue::U32(_)) {
                let wa = if let PropValue::U32(v) = prop { v } else { 0 };
                let s = get_attrib_string(wa, self.is_dir, tech);
                if tech {
                    out.push_str(&s);
                } else {
                    temp.push_str(&s);
                }
            } else if prop.is_empty() {
                if !tech {
                    temp.extend(std::iter::repeat_n(' ', width));
                }
            } else if let PropValue::Time(t) = prop {
                let s = print_time(&TimeDef { ft: Some(normalize_time(t)) }, tech);
                if tech {
                    out.push_str(&s);
                } else {
                    let len = s.chars().count();
                    temp.push_str(&s);
                    if len < width {
                        temp.extend(std::iter::repeat_n(' ', width - len));
                    }
                }
            } else if let PropValue::Bytes(data) = &prop {
                // raw property (IArchiveGetRawProps, e.g. kpidChecksum of hash archives)
                let s = if data.len() > 64 { format!("data:{}", data.len()) } else { sz_ui_common::prop_id_utils::data_to_hex_lower(data) };
                if tech {
                    out.push_str(&s);
                } else {
                    adjust(&mut temp, f.text_adj, width, &s);
                }
            } else if let PropValue::Str(s) = &prop {
                let s = if is_prop_id_for_path_string(f.prop) { so.normalize_path(s) } else { so.normalize(s) };
                if tech {
                    out.push_str(&s);
                } else {
                    // PrintUString writes directly (after the pending fixed-width text).
                    out.push_str(&temp);
                    temp.clear();
                    adjust(out, f.text_adj, width, &s);
                }
            } else {
                let s = convert_property_to_short_string2(&prop, f.prop, 0);
                if tech {
                    out.push_str(&s);
                } else {
                    adjust(&mut temp, f.text_adj, width, &s);
                }
            }
            if tech {
                out.push('\n');
            }
        }
        out.push('\n');
    }

    fn print_sum(&self, out: &mut String, st: &ListStat, num_dirs: u64, name: &str) {
        for f in &self.fields {
            out.extend(std::iter::repeat_n(' ', f.prefix_spaces));
            match f.prop {
                PropId::Size => adjust(out, f.text_adj, f.width, &if st.size.def { st.size.val.to_string() } else { String::new() }),
                PropId::PackSize => {
                    adjust(out, f.text_adj, f.width, &if st.pack_size.def { st.pack_size.val.to_string() } else { String::new() })
                }
                PropId::MTime => adjust(out, f.text_adj, f.width, &print_time(&st.mtime, false)),
                PropId::Path => {
                    let mut s = format!("{} {}", st.num_files, name);
                    if num_dirs != 0 {
                        s.push_str(&format!(", {num_dirs} folders"));
                    }
                    adjust(out, f.text_adj, 0, &s);
                }
                _ => adjust(out, f.text_adj, f.width, ""),
            }
        }
        out.push('\n');
    }

    fn print_sum2(&self, out: &mut String, st2: &ListStat2) {
        self.print_sum(out, &st2.main_files, st2.num_dirs, "files");
        if st2.alt_streams.num_files != 0 {
            self.print_sum(out, &st2.alt_streams, 0, "alternate streams");
            let mut st = st2.main_files;
            st.update(&st2.alt_streams);
            self.print_sum(out, &st, 0, "streams");
        }
    }
}

/// Value of the user-defined property `name` (GetProperty(kpidUserDefined + n)).
fn user_value(vals: &[(&'static str, PropValue)], name: &str) -> PropValue {
    vals.iter().find(|(n, _)| *n == name).map(|(_, v)| v.clone()).unwrap_or_default()
}

/// UString_Replace_CRLF_to_LF + PrintPropVal_MultiLine.
fn print_prop_val_multi_line(out: &mut String, so: &StdOutStream, val: &str) {
    if val.contains('\n') {
        out.push_str("\n{\n");
        let s = val.replace("\r\n", "\n");
        let mut rest = s.as_str();
        loop {
            if rest.is_empty() {
                break;
            }
            match rest.find('\n') {
                Some(n) => {
                    out.push_str(&so.normalize(&rest[..n]));
                    out.push('\n');
                    rest = &rest[n + 1..];
                }
                None => {
                    out.push_str(&so.normalize(rest));
                    out.push('\n');
                    break;
                }
            }
        }
        out.push('}');
    } else {
        out.push_str(&so.normalize(val));
    }
    out.push('\n');
}

/// PrintPropPair.
pub fn print_prop_pair(out: &mut String, so: &StdOutStream, name: &str, val: &str, multi_line: bool, is_path: bool) {
    out.push_str(name);
    out.push_str(" = ");
    if multi_line {
        print_prop_val_multi_line(out, so, val);
        return;
    }
    out.push_str(&if is_path { so.normalize_path(val) } else { so.normalize(val) });
    out.push('\n');
}

/// PrintPropertyPair2.
fn print_property_pair2(out: &mut String, so: &StdOutStream, prop: PropId, v: &PropValue) {
    let s = convert_property_to_string2(v, prop, 9);
    if !s.is_empty() {
        out.push_str(&prop_id_name(prop));
        out.push_str(" = ");
        print_prop_val_multi_line(out, so, &s);
    }
}

/// PrintPropertyPair2 for a user-defined property (`kpidUserDefined + n`, named by
/// GetArchivePropertyInfo / GetPropertyInfo).
fn print_user_property_pair2(out: &mut String, so: &StdOutStream, name: &str, v: &PropValue) {
    let s = convert_property_to_string2(v, PropId::NoProperty, 9);
    if !s.is_empty() {
        out.push_str(name);
        out.push_str(" = ");
        print_prop_val_multi_line(out, so, &s);
    }
}

/// PrintArcTypeError.
fn print_arc_type_error(out: &mut String, type_name: &str, is_warning: bool) {
    out.push_str(&format!("Open {}: Cannot open the file as [{}] archive\n", if is_warning { "WARNING" } else { "ERROR" }, type_name));
}

/// GetOpenArcErrorMessage.
pub fn get_open_arc_error_message(flags: u32) -> String {
    error_flags_strings(flags).join("\n")
}

/// PrintErrorFlags.
pub fn print_error_flags(out: &mut String, s: &str, flags: u32) {
    if flags == 0 {
        return;
    }
    out.push_str(s);
    out.push('\n');
    out.push_str(&get_open_arc_error_message(flags));
    out.push('\n');
}

/// ErrorInfo_Print.
fn error_info_print(out: &mut String, so: &StdOutStream, er: &ArcErrorInfo) {
    print_error_flags(out, "ERRORS:", er.get_error_flags());
    if !er.error_message.is_empty() {
        print_prop_pair(out, so, "ERROR", &er.error_message, true, false);
    }
    print_error_flags(out, "WARNINGS:", er.get_warning_flags());
    if !er.warning_message.is_empty() {
        print_prop_pair(out, so, "WARNING", &er.warning_message, true, false);
    }
}

/// Print_OpenArchive_Props.
pub fn print_open_archive_props(out: &mut String, so: &StdOutStream, codecs: &Codecs, link: &ArchiveLink) {
    for (r, arc) in link.arcs.iter().enumerate() {
        let er = &arc.error_info;
        out.push_str("--\n");
        print_prop_pair(out, so, "Path", &arc.path, false, true);
        if let Some(efi) = er.error_format_index {
            if efi == arc.format_index {
                out.push_str("Warning: The archive is open with offset\n");
            } else {
                print_arc_type_error(out, codecs.formats[efi].name, true);
            }
        }
        print_prop_pair(out, so, "Type", codecs.formats[arc.format_index].name, false, false);
        error_info_print(out, so, er);
        let offset = arc.global_offset();
        if offset != 0 {
            out.push_str(&format!("{} = {}\n", prop_id_name(PropId::Offset), offset));
        }
        let a = arc.archive.as_ref();
        print_property_pair2(out, so, PropId::PhySize, &a.archive_property(PropId::PhySize).unwrap_or(PropValue::Empty));
        if er.tail_size != 0 {
            out.push_str(&format!("{} = {}\n", prop_id_name(PropId::TailSize), er.tail_size));
        }
        let layout = a.archive_prop_layout();
        let user = if layout.iter().any(|s| matches!(s, PropSlot::User(_))) { a.user_archive_props() } else { Vec::new() };
        for slot in layout {
            match slot {
                PropSlot::Std(p) => print_property_pair2(out, so, p, &a.archive_property(p).unwrap_or(PropValue::Empty)),
                PropSlot::User(name) => print_user_property_pair2(out, so, name, &user_value(&user, name)),
            }
        }
        if r != link.arcs.len() - 1 {
            out.push_str("----\n");
            let main_index = link.arcs[r + 1].subfile_index.unwrap_or(0);
            let layout = a.item_prop_layout();
            let user = if layout.iter().any(|s| matches!(s, PropSlot::User(_))) { a.user_item_props(main_index) } else { Vec::new() };
            for slot in layout {
                match slot {
                    PropSlot::Std(p) => print_property_pair2(out, so, p, &a.item_property(main_index, p).unwrap_or(PropValue::Empty)),
                    PropSlot::User(name) => print_user_property_pair2(out, so, name, &user_value(&user, name)),
                }
            }
        }
    }
}

/// Print_OpenArchive_Error.
pub fn print_open_archive_error(out: &mut String, so: &StdOutStream, codecs: &Codecs, link: &ArchiveLink) {
    if link.password_was_asked {
        out.push_str("Cannot open encrypted archive. Wrong password?");
    } else if let Some(efi) = link.non_open_error_info.error_format_index {
        out.push_str(&so.normalize_path(&link.non_open_arc_path));
        out.push('\n');
        print_arc_type_error(out, codecs.formats[efi].name, false);
    } else {
        out.push_str("Cannot open the file as archive");
    }
    out.push_str("\n\n");
    error_info_print(out, so, &link.non_open_error_info);
}

/// CListOptions.
#[derive(Default, Clone, Copy)]
pub struct ListOptions {
    pub exclude_dir_items: bool,
    pub exclude_file_items: bool,
    #[allow(dead_code)]
    pub disable_percents: bool,
}

pub struct ListParams<'a> {
    pub codecs: &'a Codecs,
    pub types: &'a [OpenType],
    pub excluded_formats: &'a [usize],
    pub std_in_mode: bool,
    pub process_alt_streams: bool,
    pub show_alt_streams: bool,
    pub wildcard_censor: &'a CensorNode,
    pub enable_headers: bool,
    pub tech_mode: bool,
    pub password: Option<String>,
    pub props: &'a [Property],
    pub err: So,
}

fn find_file_name_in_sorted_vector(names: &[String], name: &str) -> Option<usize> {
    names.binary_search_by(|m| sz_ui_common::wildcard::compare_file_names(m, name)).ok()
}

/// ListArchives. Returns (numErrors, numWarnings) or the last error when the only error was
/// a system error.
pub fn list_archives(
    lo: &ListOptions,
    p: &ListParams,
    arc_paths: &[String],
    arc_paths_full: &[String],
    ui: &dyn OpenUi,
) -> Result<(u64, u64), SzError> {
    let so = &G_STD_OUT;
    let all_files_are_allowed = p.wildcard_censor.are_all_allowed();
    let mut num_errors = 0u64;
    let mut num_warnings = 0u64;
    let mut fp = FieldPrinter::default();
    if !p.tech_mode {
        fp.init_standard();
    }
    let mut stat2_total = ListStat2::default();
    let mut skip_arcs = vec![false; arc_paths.len()];
    let mut num_volumes = 0u64;
    let mut num_arcs = 0u64;
    let mut total_arc_sizes = 0u64;
    let mut last_error: Option<SzError> = None;
    let mut out = String::new();

    for arc_index in 0..arc_paths.len() {
        if skip_arcs[arc_index] {
            continue;
        }
        let arc_path = &arc_paths[arc_index];
        let mut arc_pack_size = 0u64;
        if !p.std_in_mode {
            match std::fs::metadata(arc_path) {
                Err(e) => {
                    let e = if e.raw_os_error().is_some() { e } else { std::io::Error::from_raw_os_error(2) };
                    so.flush();
                    if let Some(se) = p.err {
                        se.write_str(&format!(
                            "\nERROR: {}\n{}\n\n",
                            sz_ui_common::error_msg::io_error_text(&e),
                            se.normalize_path(arc_path)
                        ));
                    }
                    last_error = Some(SzError::Io(e));
                    num_errors += 1;
                    continue;
                }
                Ok(md) if md.is_dir() => {
                    so.flush();
                    if let Some(se) = p.err {
                        se.write_str(&format!("\nERROR: {} is not a file\n\n", se.normalize_path(arc_path)));
                    }
                    num_errors += 1;
                    continue;
                }
                Ok(md) => {
                    arc_pack_size = md.len();
                    total_arc_sizes += arc_pack_size;
                }
            }
        }
        let mut op = OpenOptions::new(p.codecs.clone());
        op.props = p.props.to_vec();
        op.types = p.types.to_vec();
        op.excluded_formats = p.excluded_formats.to_vec();
        op.std_in_mode = p.std_in_mode;
        op.password = p.password.clone();
        if p.enable_headers {
            so.write_str(&format!("\nListing archive: {}\n\n", so.normalize_path(arc_path)));
        }
        let mut link = ArchiveLink::new(p.codecs.clone());
        let result = link.open(arc_path, &op, ui);
        if let Err(e) = result {
            if matches!(e, SzError::Aborted) {
                return Err(e);
            }
            let is_s_false = matches!(e, SzError::NotArchive);
            so.flush();
            if let Some(se) = p.err {
                let mut s = format!("\nERROR: {} : ", se.normalize_path(arc_path));
                if is_s_false {
                    print_open_archive_error(&mut s, se, p.codecs, &link);
                } else {
                    s.push_str("opening : ");
                    if matches!(e, SzError::OutOfMemory) {
                        s.push_str("Can't allocate required memory");
                    } else {
                        s.push_str(&sz_ui_common::error_msg::sz_error_text(&e));
                    }
                }
                s.push('\n');
                se.write_str(&s);
            }
            if !is_s_false {
                last_error = Some(e);
            }
            num_errors += 1;
            continue;
        }
        for arc in &link.arcs {
            let er = &arc.error_info;
            if !er.warning_message.is_empty() {
                num_warnings += 1;
            }
            if er.are_there_warnings() {
                num_warnings += 1;
            }
            if er.error_format_index.is_some() {
                num_warnings += 1;
            }
            if er.are_there_errors() {
                num_errors += 1;
            }
            if !er.error_message.is_empty() {
                num_errors += 1;
            }
        }
        num_arcs += 1;
        num_volumes += 1;
        if !p.std_in_mode {
            num_volumes += link.volume_paths.len() as u64;
            total_arc_sizes += link.volumes_size;
            for v in &link.volume_paths {
                if let Some(index) = find_file_name_in_sorted_vector(arc_paths_full, v)
                    && index > arc_index
                    && index < skip_arcs.len()
                {
                    skip_arcs[index] = true;
                }
            }
        }
        if p.enable_headers {
            print_open_archive_props(&mut out, so, p.codecs, &link);
            out.push('\n');
            if p.tech_mode {
                out.push_str("----------\n");
            }
        }
        if p.enable_headers && !p.tech_mode {
            fp.print_title(&mut out);
            out.push('\n');
            out.push_str(&fp.lines_string);
            out.push('\n');
        }
        so.write_str(&out);
        out.clear();
        fp.tech_mode = p.tech_mode;
        let arc = link.top();
        if p.tech_mode {
            fp.add_main_and_raw_props(&arc.archive.item_prop_layout(), arc.archive.raw_prop_ids());
        }
        let mut stat2 = ListStat2::default();
        let num_items = arc.archive.num_items();
        for i in 0..num_items {
            if crate::console::test_break_signal() {
                return Err(SzError::Aborted);
            }
            match arc.get_item_path2(i) {
                Ok(pth) => fp.file_path = pth,
                Err(SzError::InvalidArg(_)) if p.std_in_mode => break,
                Err(e) => return Err(e),
            }
            if arc.ask_aux && arc.is_item_aux(i)? {
                continue;
            }
            let mut is_alt_stream = false;
            if arc.ask_alt_stream {
                is_alt_stream = arc.is_item_alt_stream(i)?;
                if is_alt_stream && !p.process_alt_streams {
                    continue;
                }
            }
            fp.is_dir = arc.is_item_dir(i)?;
            if if fp.is_dir { lo.exclude_dir_items } else { lo.exclude_file_items } {
                continue;
            }
            if !all_files_are_allowed {
                if is_alt_stream {
                    let item = arc.get_item(i, false)?;
                    if !sz_ui_common::extract_callback::censor_node_check_path(p.wildcard_censor, &item) {
                        continue;
                    }
                } else {
                    let parts = split_path_to_parts(&fp.file_path);
                    match p.wildcard_censor.check_path_vect(&parts, !fp.is_dir) {
                        Some(true) => {}
                        _ => continue,
                    }
                }
            }
            let mut st = ListStat::default();
            let a = arc.archive.as_ref();
            if let Some(v) = a.item_property(i, PropId::Size)?.as_u64() {
                st.size = U64Def { val: v, def: true };
            }
            if let Some(v) = a.item_property(i, PropId::PackSize)?.as_u64() {
                st.pack_size = U64Def { val: v, def: true };
            }
            match a.item_property(i, PropId::MTime)? {
                PropValue::Time(t) => st.mtime.ft = Some(normalize_time(t)),
                PropValue::Empty => {}
                _ => return Err(SzError::Other("E_FAIL".into())),
            }
            if fp.is_dir {
                stat2.num_dirs += 1;
            } else {
                st.num_files = 1;
            }
            if is_alt_stream {
                stat2.alt_streams.update(&st);
            } else {
                stat2.main_files.update(&st);
            }
            if is_alt_stream && !p.show_alt_streams {
                continue;
            }
            fp.print_item_info(&mut out, so, &link, i, &st);
            if out.len() > (1 << 15) {
                so.write_str(&out);
                out.clear();
            }
        }
        let num_streams = stat2.num_streams();
        if !p.std_in_mode && !stat2.main_files.pack_size.def && !stat2.alt_streams.pack_size.def {
            if !link.volume_paths.is_empty() {
                arc_pack_size += link.volumes_size;
            }
            stat2.main_files.pack_size.add(if num_streams == 0 { 0 } else { arc_pack_size });
        }
        stat2.main_files.set_size_def_if_no_files();
        stat2.alt_streams.set_size_def_if_no_files();
        if p.enable_headers && !p.tech_mode {
            out.push_str(&fp.lines_string);
            out.push('\n');
            fp.print_sum2(&mut out, &stat2);
        }
        if p.enable_headers
            && let Some(efi) = link.non_open_error_info.error_format_index
        {
            out.push_str("----------\n");
            print_prop_pair(&mut out, so, "Path", &link.non_open_arc_path, false, true);
            print_arc_type_error(&mut out, p.codecs.formats[efi].name, false);
        }
        stat2_total.update(&stat2);
        so.write_str(&out);
        out.clear();
        so.flush();
    }
    if p.enable_headers && !p.tech_mode && (arc_paths.len() > 1 || num_volumes > 1) {
        out.push('\n');
        out.push_str(&fp.lines_string);
        out.push('\n');
        fp.print_sum2(&mut out, &stat2_total);
        out.push('\n');
        out.push_str(&format!("Archives: {num_arcs}\nVolumes: {num_volumes}\nTotal archives size: {total_arc_sizes}\n"));
        so.write_str(&out);
    }
    if num_errors == 1
        && let Some(e) = last_error
    {
        return Err(e);
    }
    Ok((num_errors, num_warnings))
}
