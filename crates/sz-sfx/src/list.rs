//! Port of 7z2606-src/CPP/7zip/UI/Console/List.cpp as built for SFXCon (Z7_SFX): the standard
//! (non-technical) listing, Print_OpenArchive_Props and Print_OpenArchive_Error.
//!
//! SfxCon.cpp keeps the `l` command's ListArchives call commented out (it throws E_NOTIMPL);
//! RustyZip's SFX enables it with the arguments of that commented-out call (enableHeaders,
//! no techMode, one archive).

use crate::console::{G_STD_OUT, So, StdOutStream, test_break_signal};
use std::cmp::Ordering;
use sz_core::{FileTime, PropId, PropSlot, PropValue, SzError};
use sz_ui_common::load_codecs::Codecs;
use sz_ui_common::open_archive::{ArcErrorInfo, ArchiveLink, OpenOptions, error_flags_strings};
use sz_ui_common::prop_id_utils::{
    TIMESTAMP_FLAGS_DISABLE_Z, TIMESTAMP_PRINT_LEVEL_SEC, convert_property_to_short_string2, convert_property_to_string2,
    convert_utc_file_time_to_string2, get_attrib_string, normalize_time,
};
use sz_ui_common::ui::OpenUi;
use sz_ui_common::wildcard::{CensorNode, split_path_to_parts};

/// kPropIdToName.
fn prop_id_name(p: PropId) -> String {
    p.name().to_string()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Adj {
    Left,
    Center,
    Right,
}

struct FieldInfo {
    prop: PropId,
    name: &'static str,
    title_adj: Adj,
    text_adj: Adj,
    prefix_spaces: usize,
    width: usize,
}

const STANDARD_FIELDS: [FieldInfo; 5] = [
    FieldInfo { prop: PropId::MTime, name: "   Date      Time", title_adj: Adj::Left, text_adj: Adj::Left, prefix_spaces: 0, width: 19 },
    FieldInfo { prop: PropId::Attrib, name: "Attr", title_adj: Adj::Right, text_adj: Adj::Center, prefix_spaces: 1, width: 5 },
    FieldInfo { prop: PropId::Size, name: "Size", title_adj: Adj::Right, text_adj: Adj::Right, prefix_spaces: 1, width: 12 },
    FieldInfo { prop: PropId::PackSize, name: "Compressed", title_adj: Adj::Right, text_adj: Adj::Right, prefix_spaces: 1, width: 12 },
    FieldInfo { prop: PropId::Path, name: "Name", title_adj: Adj::Left, text_adj: Adj::Left, prefix_spaces: 2, width: 24 },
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

fn compare_arc_time(a: &FileTime, b: &FileTime) -> Ordering {
    a.ticks.cmp(&b.ticks).then(a.ns100.cmp(&b.ns100))
}

/// CListStat.
#[derive(Clone, Copy, Default)]
struct ListStat {
    size: U64Def,
    pack_size: U64Def,
    mtime: Option<FileTime>,
    num_files: u64,
}

impl ListStat {
    fn update(&mut self, st: &ListStat) {
        self.size.add_def(&st.size);
        self.pack_size.add_def(&st.pack_size);
        if let Some(tf) = st.mtime {
            match self.mtime {
                Some(cur) if compare_arc_time(&cur, &tf) != Ordering::Less => {}
                _ => self.mtime = Some(tf),
            }
        }
        self.num_files += st.num_files;
    }
    fn set_size_def_if_no_files(&mut self) {
        if self.num_files == 0 {
            self.size.def = true;
        }
    }
}

/// CListStat2.
#[derive(Clone, Copy, Default)]
struct ListStat2 {
    main_files: ListStat,
    alt_streams: ListStat,
    num_dirs: u64,
}

/// PrintTime (List.cpp), non-technical mode.
fn print_time(t: Option<FileTime>) -> String {
    let Some(ft) = t else { return String::new() };
    if ft.ticks == 0 && ft.ns100 == 0 {
        return String::new();
    }
    convert_utc_file_time_to_string2(ft.ticks, ft.ns100 as u32, TIMESTAMP_PRINT_LEVEL_SEC, TIMESTAMP_FLAGS_DISABLE_Z)
}

fn lines_string() -> String {
    let mut s = String::new();
    for f in &STANDARD_FIELDS {
        s.extend(std::iter::repeat_n(' ', f.prefix_spaces));
        s.extend(std::iter::repeat_n('-', f.width));
    }
    s
}

fn print_title(out: &mut String) {
    for f in &STANDARD_FIELDS {
        out.extend(std::iter::repeat_n(' ', f.prefix_spaces));
        adjust(out, f.title_adj, if f.prop == PropId::Path { 0 } else { f.width }, f.name);
    }
}

/// CFieldPrinter::PrintItemInfo (non-technical mode).
fn print_item_info(out: &mut String, so: &StdOutStream, link: &ArchiveLink, index: u32, path: &str, is_dir: bool, st: &ListStat) {
    let arc = link.top();
    let mut temp = String::new();
    for f in &STANDARD_FIELDS {
        temp.extend(std::iter::repeat_n(' ', f.prefix_spaces));
        let width = f.width;
        let prop = match f.prop {
            PropId::Path => {
                out.push_str(&temp);
                temp.clear();
                out.push_str(&so.normalize_path(path));
                continue;
            }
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
            PropId::MTime => match st.mtime {
                Some(t) => PropValue::Time(t),
                None => PropValue::Empty,
            },
            p => arc.archive.item_property(index, p).unwrap_or(PropValue::Empty),
        };
        if f.prop == PropId::Attrib && matches!(prop, PropValue::Empty | PropValue::U32(_)) {
            let wa = if let PropValue::U32(v) = prop { v } else { 0 };
            temp.push_str(&get_attrib_string(wa, is_dir, false));
        } else if prop.is_empty() {
            temp.extend(std::iter::repeat_n(' ', width));
        } else if let PropValue::Time(t) = prop {
            let s = print_time(Some(normalize_time(t)));
            let len = s.chars().count();
            temp.push_str(&s);
            if len < width {
                temp.extend(std::iter::repeat_n(' ', width - len));
            }
        } else {
            let s = convert_property_to_short_string2(&prop, f.prop, 0);
            adjust(&mut temp, f.text_adj, width, &s);
        }
    }
    out.push('\n');
}

/// CFieldPrinter::PrintSum.
fn print_sum(out: &mut String, st: &ListStat, num_dirs: u64, name: &str) {
    for f in &STANDARD_FIELDS {
        out.extend(std::iter::repeat_n(' ', f.prefix_spaces));
        match f.prop {
            PropId::Size => adjust(out, f.text_adj, f.width, &if st.size.def { st.size.val.to_string() } else { String::new() }),
            PropId::PackSize => {
                adjust(out, f.text_adj, f.width, &if st.pack_size.def { st.pack_size.val.to_string() } else { String::new() })
            }
            PropId::MTime => adjust(out, f.text_adj, f.width, &print_time(st.mtime)),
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

fn print_sum2(out: &mut String, st2: &ListStat2) {
    print_sum(out, &st2.main_files, st2.num_dirs, "files");
    if st2.alt_streams.num_files != 0 {
        print_sum(out, &st2.alt_streams, 0, "alternate streams");
        let mut st = st2.main_files;
        st.update(&st2.alt_streams);
        print_sum(out, &st, 0, "streams");
    }
}

/// UString_Replace_CRLF_to_LF + PrintPropVal_MultiLine.
fn print_prop_val_multi_line(out: &mut String, so: &StdOutStream, val: &str) {
    if val.contains('\n') {
        out.push_str("\n{\n");
        for line in val.replace("\r\n", "\n").split_terminator('\n') {
            out.push_str(&so.normalize(line));
            out.push('\n');
        }
        out.push('}');
    } else {
        out.push_str(&so.normalize(val));
    }
    out.push('\n');
}

/// PrintPropPair.
fn print_prop_pair(out: &mut String, so: &StdOutStream, name: &str, val: &str, multi_line: bool, is_path: bool) {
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
fn print_property_pair2(out: &mut String, so: &StdOutStream, name: &str, prop: PropId, v: &PropValue) {
    let s = convert_property_to_string2(v, prop, 9);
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

/// PrintErrorFlags.
pub fn print_error_flags(out: &mut String, s: &str, flags: u32) {
    if flags == 0 {
        return;
    }
    out.push_str(s);
    out.push('\n');
    out.push_str(&error_flags_strings(flags).join("\n"));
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

fn user_value(vals: &[(&'static str, PropValue)], name: &str) -> PropValue {
    vals.iter().find(|(n, _)| *n == name).map(|(_, v)| v.clone()).unwrap_or_default()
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
        let phy = a.archive_property(PropId::PhySize).unwrap_or(PropValue::Empty);
        print_property_pair2(out, so, &prop_id_name(PropId::PhySize), PropId::PhySize, &phy);
        if er.tail_size != 0 {
            out.push_str(&format!("{} = {}\n", prop_id_name(PropId::TailSize), er.tail_size));
        }
        let layout = a.archive_prop_layout();
        let user = if layout.iter().any(|s| matches!(s, PropSlot::User(_))) { a.user_archive_props() } else { Vec::new() };
        for slot in layout {
            match slot {
                PropSlot::Std(p) => print_property_pair2(out, so, &prop_id_name(p), p, &a.archive_property(p).unwrap_or(PropValue::Empty)),
                PropSlot::User(name) => print_property_pair2(out, so, name, PropId::NoProperty, &user_value(&user, name)),
            }
        }
        if r != link.arcs.len() - 1 {
            out.push_str("----\n");
            let main_index = link.arcs[r + 1].subfile_index.unwrap_or(0);
            for slot in a.item_prop_layout() {
                if let PropSlot::Std(p) = slot {
                    print_property_pair2(out, so, &prop_id_name(p), p, &a.item_property(main_index, p).unwrap_or(PropValue::Empty));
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

/// ListArchives for one archive (the SFX itself), with enableHeaders = true and
/// techMode = false. Returns (numErrors, numWarnings), or the system error when it was the
/// only error.
pub fn list_archive(
    codecs: &Codecs,
    arc_path: &str,
    wildcard_censor: &CensorNode,
    password: Option<String>,
    err: So,
    ui: &dyn OpenUi,
) -> Result<(u64, u64), SzError> {
    let so = &G_STD_OUT;
    let all_files_are_allowed = wildcard_censor.are_all_allowed();
    let mut num_errors = 0u64;
    let mut num_warnings = 0u64;
    let lines = lines_string();
    let mut out = String::new();

    let mut arc_pack_size = match std::fs::metadata(arc_path) {
        Ok(md) if !md.is_dir() => md.len(),
        Ok(_) => {
            so.flush();
            if let Some(se) = err {
                se.write_str(&format!("\nERROR: {} is not a file\n\n", se.normalize_path(arc_path)));
            }
            return Ok((1, 0));
        }
        Err(e) => {
            so.flush();
            if let Some(se) = err {
                se.write_str(&format!("\nERROR: {}\n{}\n\n", sz_ui_common::error_msg::io_error_text(&e), se.normalize_path(arc_path)));
            }
            return Err(SzError::Io(e));
        }
    };
    let mut op = OpenOptions::new(codecs.clone());
    op.password = password;
    so.write_str(&format!("\nListing archive: {}\n\n", so.normalize_path(arc_path)));
    let mut link = ArchiveLink::new(codecs.clone());
    if let Err(e) = link.open(arc_path, &op, ui) {
        if matches!(e, SzError::Aborted) {
            return Err(e);
        }
        let is_s_false = matches!(e, SzError::NotArchive);
        so.flush();
        if let Some(se) = err {
            let mut s = format!("\nERROR: {} : ", se.normalize_path(arc_path));
            if is_s_false {
                print_open_archive_error(&mut s, se, codecs, &link);
            } else {
                s.push_str("opening : ");
                s.push_str(&sz_ui_common::error_msg::sz_error_text(&e));
            }
            s.push('\n');
            se.write_str(&s);
        }
        if !is_s_false {
            return Err(e);
        }
        return Ok((1, 0));
    }
    for arc in &link.arcs {
        let er = &arc.error_info;
        num_warnings += (!er.warning_message.is_empty()) as u64 + er.are_there_warnings() as u64 + er.error_format_index.is_some() as u64;
        num_errors += er.are_there_errors() as u64 + (!er.error_message.is_empty()) as u64;
    }
    print_open_archive_props(&mut out, so, codecs, &link);
    out.push('\n');
    print_title(&mut out);
    out.push('\n');
    out.push_str(&lines);
    out.push('\n');
    so.write_str(&out);
    out.clear();

    let arc = link.top();
    let mut stat2 = ListStat2::default();
    for i in 0..arc.archive.num_items() {
        if test_break_signal() {
            return Err(SzError::Aborted);
        }
        let path = arc.get_item_path2(i)?;
        if arc.ask_aux && arc.is_item_aux(i)? {
            continue;
        }
        let is_alt_stream = arc.ask_alt_stream && arc.is_item_alt_stream(i)?;
        let is_dir = arc.is_item_dir(i)?;
        if !all_files_are_allowed {
            if is_alt_stream {
                let item = arc.get_item(i, false)?;
                if !sz_ui_common::extract_callback::censor_node_check_path(wildcard_censor, &item) {
                    continue;
                }
            } else if wildcard_censor.check_path_vect(&split_path_to_parts(&path), !is_dir) != Some(true) {
                continue;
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
            PropValue::Time(t) => st.mtime = Some(normalize_time(t)),
            PropValue::Empty => {}
            _ => return Err(SzError::Other("E_FAIL".into())),
        }
        if is_dir {
            stat2.num_dirs += 1;
        } else {
            st.num_files = 1;
        }
        if is_alt_stream {
            // showAltStreams = false
            stat2.alt_streams.update(&st);
            continue;
        }
        stat2.main_files.update(&st);
        print_item_info(&mut out, so, &link, i, &path, is_dir, &st);
        if out.len() > (1 << 15) {
            so.write_str(&out);
            out.clear();
        }
    }
    let num_streams = stat2.main_files.num_files + stat2.alt_streams.num_files;
    if !stat2.main_files.pack_size.def && !stat2.alt_streams.pack_size.def {
        if !link.volume_paths.is_empty() {
            arc_pack_size += link.volumes_size;
        }
        stat2.main_files.pack_size.add(if num_streams == 0 { 0 } else { arc_pack_size });
    }
    stat2.main_files.set_size_def_if_no_files();
    stat2.alt_streams.set_size_def_if_no_files();
    out.push_str(&lines);
    out.push('\n');
    print_sum2(&mut out, &stat2);
    if let Some(efi) = link.non_open_error_info.error_format_index {
        out.push_str("----------\n");
        print_prop_pair(&mut out, so, "Path", &link.non_open_arc_path, false, true);
        print_arc_type_error(&mut out, codecs.formats[efi].name, false);
    }
    so.write_str(&out);
    so.flush();
    Ok((num_errors, num_warnings))
}
