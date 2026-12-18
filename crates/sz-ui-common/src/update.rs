//! Port of 7z2606-src/CPP/7zip/UI/Common/Update.cpp (UpdateArchive, Compress, CArchivePath,
//! CRenamePair, EnumerateInArchiveItems) with the multi-volume writer of
//! CPP/7zip/Common/MultiOutStream.cpp (simplified: all volumes stay open until the end).
//!
//! The new archive is written to a temp file next to the archive (or in `-w` dir) and renamed
//! over the old one at the end; on error the temp / partial file is deleted.

use crate::enum_dir_items::{DirItems, EnumOptions, FileInfo};
use crate::error_msg::io_error_text;
use crate::load_codecs::Codecs;
use crate::open_archive::{ArchiveLink, OpenOptions, OpenType};
use crate::set_properties::{Property, convert_properties};
use crate::temp_files::TempFiles;
use crate::ui::{ArcToDoStat, FinishArchiveStat, UpdateUi};
use crate::update_action::{ACTION_SET_ADD, ActionSet, NUM_PAIR_STATES, PairAction};
use crate::update_callback::{ArchiveUpdateCallback, build_update_items};
use crate::update_pair::{ArcItem, get_update_pair_info_list};
use crate::update_produce::{UpdatePair2, update_produce};
use crate::wildcard::{
    Censor, CensorPathMode, case_sensitive, char_upper, compare_file_names, does_name_contain_wildcard, extract_file_name_from_path,
    split_path_to_parts_2,
};
use std::fs;
use std::io::{self, Seek, SeekFrom, Write};
use std::sync::atomic::AtomicBool;
use sz_core::{FileTime, InArchive, OutArchive, Result, SzError, WriteSeek};

const UPDATE_IS_NOT_SUPPORTED: &str = "update operations are not supported for this archive";
const UPDATE_IS_NOT_SUPPORTED_MULTI_VOL: &str = "Updating for multivolume archives is not implemented";
const DEFAULT_ARC_TYPE: &str = "7z";
const DEFAULT_ARC_EXT: &str = "7z";
/// RustyZip has no 7z encoder yet: when "7z" is not registered, archives without a known
/// extension / -t are created as zip.
const FALLBACK_ARC_TYPE: &str = "zip";

/// EArcNameMode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ArcNameMode {
    #[default]
    Smart,
    Exact,
    Add,
}

/// CArchivePath.
#[derive(Debug, Clone, Default)]
pub struct ArchivePath {
    pub original_path: String,
    pub prefix: String,
    pub name: String,
    pub base_extension: String,
    pub vol_extension: String,
    pub temp: bool,
    pub temp_prefix: String,
    pub temp_postfix: String,
}

impl ArchivePath {
    /// ParseFromPath.
    pub fn parse_from_path(&mut self, path: &str, mode: ArcNameMode) {
        self.original_path = path.to_string();
        let (p, n) = split_path_to_parts_2(path);
        self.prefix = p;
        self.name = n;
        if mode == ArcNameMode::Add {
            return;
        }
        if mode != ArcNameMode::Exact {
            let Some(dot) = self.name.rfind('.') else { return };
            if dot == self.name.len() - 1 {
                self.name.pop();
            } else {
                let ext = self.name[dot + 1..].to_string();
                if self.base_extension.eq_ignore_ascii_case(&ext) {
                    self.base_extension = ext;
                    self.name.truncate(dot);
                    return;
                }
            }
        }
        self.base_extension.clear();
    }

    pub fn get_path_without_ext(&self) -> String {
        format!("{}{}", self.prefix, self.name)
    }

    pub fn get_final_path(&self) -> String {
        let mut p = self.get_path_without_ext();
        if !self.base_extension.is_empty() {
            p.push('.');
            p.push_str(&self.base_extension);
        }
        p
    }

    pub fn get_final_vol_path(&self) -> String {
        let mut p = self.get_path_without_ext();
        if !self.base_extension.is_empty() {
            p.push('.');
            p.push_str(&self.vol_extension);
        }
        p
    }

    pub fn get_temp_path(&self) -> String {
        let mut p = format!("{}{}", self.temp_prefix, self.name);
        if !self.base_extension.is_empty() {
            p.push('.');
            p.push_str(&self.base_extension);
        }
        p.push_str(".tmp");
        p.push_str(&self.temp_postfix);
        p
    }
}

/// CUpdateArchiveCommand.
#[derive(Debug, Clone)]
pub struct UpdateArchiveCommand {
    pub user_archive_path: String,
    pub archive_path: ArchivePath,
    pub action_set: ActionSet,
}

/// NRecursedType.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RecursedType {
    Recursed,
    WildcardOnlyRecursed,
    #[default]
    NonRecursed,
}

/// CRenamePair.
#[derive(Debug, Clone)]
pub struct RenamePair {
    pub old_name: String,
    pub new_name: String,
    pub wildcard_parsing: bool,
    pub recursed_type: RecursedType,
}

impl RenamePair {
    pub fn new(old_name: &str, new_name: &str) -> Self {
        RenamePair {
            old_name: old_name.to_string(),
            new_name: new_name.to_string(),
            wildcard_parsing: true,
            recursed_type: RecursedType::NonRecursed,
        }
    }

    pub fn prepare(&self) -> bool {
        if self.recursed_type != RecursedType::NonRecursed {
            return false;
        }
        if !self.wildcard_parsing {
            return true;
        }
        !does_name_contain_wildcard(&self.old_name)
    }

    /// GetNewPath.
    pub fn get_new_path(&self, is_folder: bool, src: &str) -> Option<String> {
        let o: Vec<char> = self.old_name.chars().collect();
        let s: Vec<char> = src.chars().collect();
        let mut num = 0;
        loop {
            let (c1, c2) = (o.get(num).copied(), s.get(num).copied());
            let (Some(c1), Some(c2)) = (c1, c2) else { break };
            if c1 == c2 || (!case_sensitive() && char_upper(c1) == char_upper(c2)) || (c1 == '/' && c2 == '/') {
                num += 1;
                continue;
            }
            break;
        }
        if num == o.len() {
            if num < s.len() && s[num] != '/' && num != 0 && s[num - 1] != '/' {
                return None;
            }
        } else if !is_folder || num != s.len() || o[num] != '/' || num + 1 != o.len() {
            return None;
        }
        let rest: String = s[num..].iter().collect();
        Some(format!("{}{}", self.new_name, rest))
    }
}

/// CUpdateOptions.
#[derive(Clone)]
pub struct UpdateOptions {
    pub update_archive_itself: bool,
    pub sfx_mode: bool,
    pub sfx_module: String,
    pub stop_after_open_error: bool,
    pub std_in_mode: bool,
    pub std_in_file_name: String,
    pub std_out_mode: bool,
    /// `-sdel`
    pub delete_after_compressing: bool,
    /// `-stl`
    pub set_arc_mtime: bool,
    pub rename_mode: bool,
    /// `-snl`
    pub sym_links: bool,
    /// `-snh`
    pub hard_links: bool,
    pub store_owner_id: bool,
    pub store_owner_name: bool,
    pub arc_name_mode: ArcNameMode,
    pub path_mode: CensorPathMode,
    /// MethodMode.Type (format index) and `-m` properties.
    pub method_type: Option<OpenType>,
    pub method_props: Vec<Property>,
    pub commands: Vec<UpdateArchiveCommand>,
    pub archive_path: ArchivePath,
    pub working_dir: String,
    pub rename_pairs: Vec<RenamePair>,
    pub volumes_sizes: Vec<u64>,
    /// Password to open the existing archive (`-p`).
    pub password: Option<String>,
    /// AddPathPrefix (commented out in Update.h; CAgent::DoOperation passes the opened
    /// folder as `_updatePathPrefix` to EnumerateItems2): path inside the archive that is put
    /// before the names of the added files, e.g. `"docs/2024"`. Empty = archive root.
    pub add_path_prefix: String,
}

impl Default for UpdateOptions {
    fn default() -> Self {
        UpdateOptions {
            update_archive_itself: true,
            sfx_mode: false,
            sfx_module: String::new(),
            stop_after_open_error: false,
            std_in_mode: false,
            std_in_file_name: String::new(),
            std_out_mode: false,
            delete_after_compressing: false,
            set_arc_mtime: false,
            rename_mode: false,
            sym_links: false,
            hard_links: false,
            store_owner_id: false,
            store_owner_name: false,
            arc_name_mode: ArcNameMode::Smart,
            path_mode: CensorPathMode::RelatPath,
            method_type: None,
            method_props: Vec::new(),
            commands: Vec::new(),
            archive_path: ArchivePath::default(),
            working_dir: String::new(),
            rename_pairs: Vec::new(),
            volumes_sizes: Vec::new(),
            password: None,
            add_path_prefix: String::new(),
        }
    }
}

impl UpdateOptions {
    pub fn set_action_command_add(&mut self) {
        self.commands = vec![UpdateArchiveCommand {
            user_archive_path: String::new(),
            archive_path: ArchivePath::default(),
            action_set: ACTION_SET_ADD,
        }];
    }

    fn format_index(&self) -> Option<usize> {
        self.method_type.as_ref().and_then(|t| t.format_index)
    }

    /// InitFormatIndex.
    pub fn init_format_index(&mut self, codecs: &Codecs, types: &[OpenType], arc_path: &str) -> bool {
        if types.len() > 1 {
            return false;
        }
        if let Some(t) = types.first() {
            self.method_type = Some(t.clone());
        }
        if self.format_index().is_none() {
            self.method_type = None;
            if self.arc_name_mode != ArcNameMode::Add
                && let Some(fi) = codecs.find_format_for_archive_name(arc_path)
            {
                self.method_type = Some(OpenType { format_index: Some(fi), ..Default::default() });
            }
        }
        true
    }

    /// SetArcPath.
    pub fn set_arc_path(&mut self, codecs: &Codecs, arc_path: &str) -> bool {
        let type_ext = match self.format_index() {
            None => DEFAULT_ARC_EXT.to_string(),
            Some(fi) => {
                let ai = codecs.formats[fi];
                if !ai.can_update {
                    return false;
                }
                ai.default_ext().to_string()
            }
        };
        let ext = if self.sfx_mode { String::new() } else { type_ext.clone() };
        self.archive_path.base_extension = ext.clone();
        self.archive_path.vol_extension = type_ext.clone();
        let mode = self.arc_name_mode;
        self.archive_path.parse_from_path(arc_path, mode);
        for uc in &mut self.commands {
            uc.archive_path.base_extension = ext.clone();
            uc.archive_path.vol_extension = type_ext.clone();
            let u = uc.user_archive_path.clone();
            uc.archive_path.parse_from_path(&u, mode);
        }
        true
    }
}

/// CUpdateErrorInfo.
#[derive(Debug, Default)]
pub struct UpdateErrorInfo {
    pub system_error: Option<io::ErrorKind>,
    pub system_error_text: String,
    pub message: String,
    pub file_names: Vec<String>,
}

impl UpdateErrorInfo {
    pub fn there_is_error(&self) -> bool {
        self.system_error.is_some() || !self.message.is_empty() || !self.file_names.is_empty()
    }
    fn set_from_error(&mut self, message: &str, file: &str, e: io::Error) -> SzError {
        self.message = message.to_string();
        self.file_names.push(file.to_string());
        self.system_error = Some(e.kind());
        self.system_error_text = io_error_text(&e);
        SzError::Io(e)
    }
}

/// Totals reported to the caller (GUI).
#[derive(Debug, Default, Clone, Copy)]
pub struct UpdateStats {
    pub todo: ArcToDoStat,
    pub finish: FinishArchiveStat,
    pub open_errors: u64,
    pub scan_errors: u64,
}

/// Writer over numbered volumes `name.001`, `name.002`... (CMultiOutStream, simplified).
pub struct MultiVolWriter {
    prefix: String,
    sizes: Vec<u64>,
    files: Vec<fs::File>,
    names: Vec<String>,
    pos: u64,
    len: u64,
    keep: bool,
}

impl MultiVolWriter {
    pub fn new(prefix: String, sizes: Vec<u64>) -> Self {
        MultiVolWriter { prefix, sizes, files: Vec::new(), names: Vec::new(), pos: 0, len: 0, keep: false }
    }
    fn vol_size(&self, i: usize) -> u64 {
        self.sizes[i.min(self.sizes.len() - 1)].max(1)
    }
    fn locate(&self, pos: u64) -> (usize, u64) {
        let mut start = 0u64;
        let mut i = 0usize;
        loop {
            let s = self.vol_size(i);
            if pos < start + s {
                return (i, pos - start);
            }
            start += s;
            i += 1;
        }
    }
    fn open_vol(&mut self, i: usize) -> io::Result<()> {
        while self.files.len() <= i {
            let n = self.files.len() + 1;
            let name = format!("{}{:03}", self.prefix, n);
            let f = fs::OpenOptions::new().read(true).write(true).create_new(true).open(&name)?;
            self.names.push(name);
            self.files.push(f);
        }
        Ok(())
    }
    pub fn num_volumes(&self) -> u32 {
        self.files.len() as u32
    }
    pub fn size(&self) -> u64 {
        self.len
    }
    pub fn volume_names(&self) -> &[String] {
        &self.names
    }
    /// Keeps the files (disables deletion on drop).
    pub fn disable_deletion(&mut self) {
        self.keep = true;
    }
    pub fn flush_all(&mut self) -> io::Result<()> {
        for f in &mut self.files {
            f.flush()?;
        }
        Ok(())
    }
}

impl Write for MultiVolWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let (i, off) = self.locate(self.pos);
        self.open_vol(i)?;
        let room = (self.vol_size(i) - off) as usize;
        let n = room.min(buf.len());
        let f = &mut self.files[i];
        f.seek(SeekFrom::Start(off))?;
        f.write_all(&buf[..n])?;
        self.pos += n as u64;
        self.len = self.len.max(self.pos);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.flush_all()
    }
}

impl Seek for MultiVolWriter {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let p = match pos {
            SeekFrom::Start(p) => p as i128,
            SeekFrom::Current(d) => self.pos as i128 + d as i128,
            SeekFrom::End(d) => self.len as i128 + d as i128,
        };
        if p < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "negative seek"));
        }
        self.pos = p as u64;
        Ok(self.pos)
    }
}

impl Drop for MultiVolWriter {
    fn drop(&mut self) {
        if !self.keep {
            for n in &self.names {
                let _ = fs::remove_file(n);
            }
        }
    }
}

/// CTailOutStream: the handler sees offset 0 at `offset` of the real stream (stub / SFX kept).
struct OffsetWriter<'a> {
    inner: &'a mut dyn WriteSeek,
    offset: u64,
}

impl Write for OffsetWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl Seek for OffsetWriter<'_> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let r = match pos {
            SeekFrom::Start(p) => self.inner.seek(SeekFrom::Start(p + self.offset))?,
            other => self.inner.seek(other)?,
        };
        Ok(r.saturating_sub(self.offset))
    }
}

/// kDefaultSfxModule of the console (Main.cpp): the module used by `-sfx` without a name.
pub const DEFAULT_SFX_MODULE: &str = "7zCon.sfx";
/// The Cargo binary name of the console SFX module (crates/sz-sfx).
const CARGO_SFX_MODULE: &str = "7zCon";

/// Censor_CheckPath (prefixes of the pairs are ignored).
fn censor_check_path(censor: &Censor, item: &crate::open_archive::ReadArcItem) -> bool {
    let mut found = false;
    for pair in &censor.pairs {
        if let Some(include) = pair.head.check_path_vect(&item.path_parts, !item.main_is_dir) {
            if !include {
                return false;
            }
            found = true;
        }
    }
    found
}

/// EnumerateInArchiveItems.
pub fn enumerate_in_archive_items(censor: &Censor, arc: &crate::open_archive::Arc) -> Result<Vec<ArcItem>> {
    enumerate_in_archive_items_prefixed(censor, arc, "")
}

/// EnumerateInArchiveItems with AddPathPrefix (`"a/b/"`): the new files are matched by the
/// censor relative to the prefix, so only items below the prefix can be censored.
fn enumerate_in_archive_items_prefixed(censor: &Censor, arc: &crate::open_archive::Arc, add_path_prefix: &str) -> Result<Vec<ArcItem>> {
    let n = arc.archive.num_items();
    let all = censor.pairs.len() == 1 && censor.pairs[0].head.are_all_allowed();
    let prefix_parts: Vec<&str> = add_path_prefix.split('/').filter(|s| !s.is_empty()).collect();
    let mut v = Vec::with_capacity(n as usize);
    for i in 0..n {
        let item = arc.get_item(i, false)?;
        let censored = if prefix_parts.is_empty() {
            all || censor_check_path(censor, &item)
        } else {
            let k = prefix_parts.len();
            item.path_parts.len() > k
                && item.path_parts[..k].iter().zip(&prefix_parts).all(|(a, b)| compare_file_names(a, b) == std::cmp::Ordering::Equal)
                && (all || {
                    let mut rel = item.clone();
                    rel.path_parts.drain(..k);
                    censor_check_path(censor, &rel)
                })
        };
        v.push(ArcItem {
            size: arc.get_item_size(i)?,
            name: item.path.clone(),
            mtime: arc.get_item_mtime(i)?,
            is_dir: item.is_dir,
            is_alt_stream: item.is_alt_stream,
            censored,
            index_in_server: i,
        });
    }
    Ok(v)
}

/// Output of one archive: plain file, multi-volume or stdout.
enum OutTarget {
    File(io::BufWriter<fs::File>),
    Vol(MultiVolWriter),
    StdOut(StdOutSeek),
}

/// stdout as a (non-seekable) WriteSeek: only position queries are allowed.
struct StdOutSeek {
    pos: u64,
}
impl Write for StdOutSeek {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = io::stdout().lock().write(buf)?;
        self.pos += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        io::stdout().lock().flush()
    }
}
impl Seek for StdOutSeek {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        match pos {
            SeekFrom::Current(0) => Ok(self.pos),
            SeekFrom::Start(p) if p == self.pos => Ok(self.pos),
            _ => Err(io::Error::new(io::ErrorKind::Unsupported, "stdout is not seekable")),
        }
    }
}

struct CompressCtx<'a> {
    codecs: &'a Codecs,
    options: &'a UpdateOptions,
    is_updating_itself: bool,
    dir_items: &'a DirItems,
    arc_items: &'a [ArcItem],
    ui: &'a dyn UpdateUi,
}

/// Compress: writes one archive.
#[allow(clippy::too_many_arguments)] // mirrors Compress() in Update.cpp
fn compress(
    ctx: &CompressCtx,
    action_set: &ActionSet,
    link: Option<&mut ArchiveLink>,
    archive_path: &mut ArchivePath,
    processed: Option<&mut Vec<bool>>,
    temp_files: &mut TempFiles,
    vol_writers: &mut Vec<MultiVolWriter>,
    error_info: &mut UpdateErrorInfo,
    stats: &mut UpdateStats,
) -> Result<FinishArchiveStat> {
    let options = ctx.options;
    let codecs = ctx.codecs;
    let mut format_index = options.format_index();
    let mut new_archive: Option<Box<dyn InArchive>> = None;
    let mut link = link;
    if let Some(l) = link.as_deref() {
        format_index = Some(l.top().format_index);
    } else {
        let fi = format_index.ok_or_else(|| SzError::Unsupported("format".into()))?;
        new_archive = Some(if codecs.formats[fi].name == crate::hash_handler::HASH_ARC_INFO.name {
            // IArchiveGetRootProps: kpidArcFileName = ExtractFileNameFromPath(archivePath.GetFinalPath())
            let mut h = crate::hash_handler::HashHandler::new();
            h.set_root_arc_file_name(Some(archive_file_name(&archive_path.get_final_path()).to_string()));
            Box::new(h)
        } else {
            (codecs.formats[fi].create)()
        });
    }
    let format_index = format_index.unwrap();
    let ai = codecs.formats[format_index];

    // ---------- pairs ----------
    let mut pairs2: Vec<UpdatePair2> = Vec::new();
    let mut new_names: Vec<String> = Vec::new();
    let mut stat2 = ArcToDoStat::default();
    let file_time_type;
    {
        let out: &mut dyn OutArchive = match (&mut link, &mut new_archive) {
            (Some(l), _) => l.archive_mut().as_out().ok_or_else(|| SzError::Unsupported(UPDATE_IS_NOT_SUPPORTED.into()))?,
            (None, Some(a)) => a.as_out().ok_or_else(|| SzError::Unsupported(UPDATE_IS_NOT_SUPPORTED.into()))?,
            _ => unreachable!(),
        };
        out.set_properties(&convert_properties(&options.method_props))?;
        let mut ftt = out.file_time_type();
        if ai.name.eq_ignore_ascii_case("xz") || ai.name.eq_ignore_ascii_case("bzip2") {
            ftt = 0;
        }
        file_time_type = ftt;
    }
    if options.delete_after_compressing && ai.has_flag(sz_core::registry::arc_flags::HASH_HANDLER) {
        return Err(SzError::Unsupported(String::new()));
    }

    if options.rename_mode || !options.rename_pairs.is_empty() {
        let arc = link.as_deref().map(|l| l.top());
        for (i, a) in ctx.arc_items.iter().enumerate() {
            let mut dest = None;
            if a.censored {
                for rp in &options.rename_pairs {
                    if let Some(d) = rp.get_new_path(a.is_dir, &a.name) {
                        dest = Some(d);
                        break;
                    }
                }
            }
            let mut up2 = UpdatePair2::no_change_arc_item(i);
            if let Some(d) = dest {
                up2.new_props = true;
                if let Some(arc) = arc {
                    up2.is_anti = arc.is_item_anti(a.index_in_server)?;
                }
                up2.new_name_index = Some(new_names.len());
                new_names.push(d);
            }
            pairs2.push(up2);
        }
    } else {
        let pairs = get_update_pair_info_list(ctx.dir_items, ctx.arc_items, file_time_type).map_err(|m| {
            error_info.message = m.clone();
            SzError::Other(m)
        })?;
        let mut del_err: Result<()> = Ok(());
        let arc_items = ctx.arc_items;
        let ui = ctx.ui;
        let is_updating = ctx.is_updating_itself;
        let del = &mut stat2.delete_data;
        pairs2 = update_produce(&pairs, action_set, |a| {
            if !is_updating {
                return;
            }
            let ai = &arc_items[a];
            if ai.is_dir {
                del.num_dirs += 1;
            } else {
                del.num_files += 1;
                del.files_size += ai.size.unwrap_or(0);
            }
            if del_err.is_ok() {
                del_err = ui.show_delete_file(&ai.name, ai.is_dir);
            }
        })
        .map_err(SzError::Other)?;
        del_err?;
    }

    for up in &pairs2 {
        if up.new_data && !up.use_arc_props {
            if let Some(d) = up.dir_index {
                let di = &ctx.dir_items.items[d];
                let st = &mut stat2.new_data;
                if di.is_dir() {
                    if !up.is_anti {
                        st.num_dirs += 1;
                    }
                } else if !up.is_anti {
                    st.num_files += 1;
                    st.files_size += di.size;
                }
            }
        } else if let Some(a) = up.arc_index {
            let st = if up.new_data { &mut stat2.new_data } else { &mut stat2.old_data };
            let ai = &ctx.arc_items[a];
            if ai.is_dir {
                if !up.is_anti {
                    st.num_dirs += 1;
                }
            } else if !up.is_anti {
                st.num_files += 1;
                st.files_size += ai.size.unwrap_or(0);
            }
        }
    }
    ctx.ui.set_num_items(&stat2)?;
    stats.todo = stat2;

    let items = build_update_items(
        &pairs2,
        ctx.dir_items,
        ctx.arc_items,
        link.as_deref().map(|l| l.top()),
        &new_names,
        options.sym_links,
        options.store_owner_id,
        options.hard_links,
    )?;

    // ---------- output stream ----------
    if !options.std_out_mode {
        let final_path = archive_path.get_final_path();
        let dir = match final_path.rfind('/') {
            Some(p) => &final_path[..=p],
            None => "",
        };
        if !dir.is_empty() {
            let _ = fs::create_dir_all(dir);
        }
    }
    let mut out_target = if options.volumes_sizes.is_empty() {
        if options.std_out_mode {
            OutTarget::StdOut(StdOutSeek { pos: 0 })
        } else {
            let mut real_path = String::new();
            let mut file = None;
            let mut last_err = None;
            for i in 0..(1u32 << 16) {
                if archive_path.temp {
                    if i > 0 {
                        archive_path.temp_postfix = i.to_string();
                    }
                    real_path = archive_path.get_temp_path();
                } else {
                    real_path = archive_path.get_final_path();
                }
                match fs::OpenOptions::new().read(true).write(true).create_new(true).open(&real_path) {
                    Ok(f) => {
                        temp_files.paths.push(real_path.clone());
                        file = Some(f);
                        break;
                    }
                    Err(e) => {
                        let exists = e.kind() == io::ErrorKind::AlreadyExists;
                        last_err = Some(e);
                        if !exists || !archive_path.temp {
                            break;
                        }
                    }
                }
            }
            match file {
                Some(f) => OutTarget::File(io::BufWriter::with_capacity(1 << 20, f)),
                None => {
                    let e = last_err.unwrap_or_else(|| io::Error::other("cannot open file"));
                    return Err(error_info.set_from_error("cannot open file", &real_path, e));
                }
            }
        }
    } else {
        if options.std_out_mode {
            return Err(SzError::Other("E_FAIL".into()));
        }
        if link.as_deref().is_some_and(|l| l.top().global_offset() > 0) {
            return Err(SzError::Unsupported(String::new()));
        }
        let prefix = format!("{}.", archive_path.get_final_vol_path());
        OutTarget::Vol(MultiVolWriter::new(prefix, options.volumes_sizes.clone()))
    };

    let out: &mut dyn WriteSeek = match &mut out_target {
        OutTarget::File(f) => f,
        OutTarget::Vol(v) => v,
        OutTarget::StdOut(s) => s,
    };

    if options.sfx_mode {
        let mut sfx =
            fs::File::open(&options.sfx_module).map_err(|e| error_info.set_from_error("cannot open SFX module", &options.sfx_module, e))?;
        io::copy(&mut sfx, out)?;
    }

    let arc_stream_offset = link.as_deref().map(|l| l.top().arc_stream_offset).unwrap_or(0);
    let mut use_offset = false;
    if !options.sfx_mode && arc_stream_offset != 0 {
        let l = link.as_deref().unwrap();
        if let Some(s) = &l.top().in_stream {
            let _ = s;
        }
        // copy the stub (data before the archive) from the original file
        let mut f = fs::File::open(&l.top().file_path)?;
        let mut lim = io::Read::take(&mut f, arc_stream_offset);
        io::copy(&mut lim, out)?;
        use_offset = !options.std_out_mode;
    }

    // mtime for -stl
    let mut ft: Option<FileTime> = None;
    for p in &pairs2 {
        let t = if let (Some(d), true) = (p.dir_index, p.new_props || p.is_same_time) {
            Some(ctx.dir_items.items[d].mtime)
        } else if let (true, Some(a)) = (p.use_arc_props, p.arc_index) {
            ctx.arc_items[a].mtime
        } else {
            None
        };
        if let Some(t) = t
            && ft.is_none_or(|f| (f.ticks, f.ns100) < (t.ticks, t.ns100))
        {
            ft = Some(t);
        }
    }

    // password for encryption (asked once before the handler runs)
    let password = ctx.ui.password_for_encryption()?;

    let mut cb = ArchiveUpdateCallback::new(ctx.ui, &pairs2, &items, ctx.dir_items);
    cb.std_in_mode = options.std_in_mode;
    cb.stop_after_open_error = options.stop_after_open_error;
    cb.password = password;
    if processed.is_some() {
        cb.processed = Some((0..ctx.dir_items.items.len()).map(|_| AtomicBool::new(false)).collect());
    }

    {
        let out_arc: &mut dyn OutArchive = match (&mut link, &mut new_archive) {
            (Some(l), _) => l.archive_mut().as_out().unwrap(),
            (None, Some(a)) => a.as_out().unwrap(),
            _ => unreachable!(),
        };
        let r = if use_offset {
            let mut ow = OffsetWriter { inner: out, offset: arc_stream_offset };
            out_arc.update(&mut ow, &items, &cb)
        } else {
            out_arc.update(out, &items, &cb)
        };
        r?;
    }
    stats.open_errors += cb.open_errors.load(std::sync::atomic::Ordering::Relaxed);

    let mut st = FinishArchiveStat::default();
    match &mut out_target {
        OutTarget::File(f) => {
            f.flush()?;
            let file = f.get_ref();
            st.out_arc_file_size = file.metadata()?.len();
            if options.set_arc_mtime
                && let Some(t) = ft
            {
                let _ = file.set_times(fs::FileTimes::new().set_modified(t.to_system()));
            }
        }
        OutTarget::Vol(v) => {
            v.flush_all()?;
            st.out_arc_file_size = v.size();
            st.num_volumes = v.num_volumes();
            st.is_multi_volume = true;
        }
        OutTarget::StdOut(s) => {
            s.flush()?;
            st.out_arc_file_size = s.pos;
        }
    }
    if let OutTarget::Vol(v) = out_target {
        vol_writers.push(v);
    }

    if let Some(processed) = processed {
        for (d, p) in processed.iter_mut().enumerate() {
            if cb.is_processed(d) {
                *p = true;
            }
        }
        for up in &pairs2 {
            if up.new_data
                && let Some(d) = up.dir_index
            {
                let di = &ctx.dir_items.items[d];
                if di.reparse_data.is_some() || (!di.is_dir() && di.size == 0) {
                    processed[d] = true;
                }
            }
        }
    }
    Ok(st)
}

/// UpdateArchive: `a`, `u`, `d`, `rn` (and GUI add / update). `censor` holds the file rules
/// (pre-items are converted with `options.path_mode`).
#[allow(clippy::too_many_arguments)]
pub fn update_archive(
    codecs: &Codecs,
    types: &[OpenType],
    cmd_arc_path: &str,
    censor: &mut Censor,
    options: &mut UpdateOptions,
    error_info: &mut UpdateErrorInfo,
    ui: &dyn UpdateUi,
    need_set_path: bool,
) -> Result<UpdateStats> {
    let mut stats = UpdateStats::default();
    if types.len() > 1 {
        return Err(SzError::Unsupported(String::new()));
    }
    let rename_mode = !options.rename_pairs.is_empty();
    if rename_mode && options.commands.len() != 1 {
        return Err(SzError::Other("E_FAIL".into()));
    }
    if options.delete_after_compressing {
        if options.commands.len() != 1 {
            return Err(SzError::Unsupported(String::new()));
        }
        let a = &options.commands[0].action_set;
        if (2..NUM_PAIR_STATES).any(|i| a.state_actions[i] != PairAction::Compress) {
            return Err(SzError::Unsupported(String::new()));
        }
    }
    censor.add_paths_to_censor(options.path_mode).map_err(SzError::InvalidArg)?;
    censor.extend_exclude();

    if options.sfx_mode {
        options.method_props.push(Property { name: "rsfx".into(), value: String::new() });
        if options.sfx_module.is_empty() {
            error_info.message = "SFX file is not specified".into();
            return Err(SzError::Other("E_FAIL".into()));
        }
        let mut found = false;
        if !options.sfx_module.contains('/') {
            // NDLL::GetModuleDirPrefix(): the folder of the running program
            if let Some(dir) = std::env::current_exe().ok().and_then(|p| p.parent().map(std::path::Path::to_path_buf)) {
                let full = dir.join(&options.sfx_module);
                if fs::metadata(&full).is_ok() {
                    options.sfx_module = full.to_string_lossy().into_owned();
                    found = true;
                } else if options.sfx_module == DEFAULT_SFX_MODULE {
                    // RustyZip: Cargo builds the console SFX module as "7zCon" (no dot allowed
                    // in a binary name); the app bundle has it as "7zCon.sfx"
                    let alt = dir.join(CARGO_SFX_MODULE);
                    if fs::metadata(&alt).is_ok() {
                        options.sfx_module = alt.to_string_lossy().into_owned();
                        found = true;
                    }
                }
            }
        }
        if !found && let Err(e) = fs::metadata(&options.sfx_module) {
            let m = options.sfx_module.clone();
            return Err(error_info.set_from_error("cannot find specified SFX module", &m, e));
        }
    }

    if need_set_path && (!options.init_format_index(codecs, types, cmd_arc_path) || !options.set_arc_path(codecs, cmd_arc_path)) {
        return Err(SzError::Unsupported(String::new()));
    }

    let mut arc_path = options.archive_path.get_final_path();
    if !options.volumes_sizes.is_empty() {
        arc_path = format!("{}.001", options.archive_path.get_final_vol_path());
    }

    let mut link: Option<ArchiveLink> = None;
    let mut arc_mtime = None;
    if cmd_arc_path.is_empty() {
        if options.format_index().is_none() {
            return Err(SzError::Other("type of archive is not specified".into()));
        }
    } else {
        match fs::metadata(&arc_path) {
            Err(_) => {
                if rename_mode {
                    return Err(SzError::Other("can't find archive".into()));
                }
                if options.format_index().is_none() && !options.set_arc_path(codecs, cmd_arc_path) {
                    return Err(SzError::Unsupported(String::new()));
                }
            }
            Ok(md) => {
                if md.is_dir() {
                    let e = io::Error::from_raw_os_error(21);
                    return Err(error_info.set_from_error("There is a folder with the name of archive", &arc_path, e));
                }
                if !options.std_out_mode && options.update_archive_itself && md.permissions().readonly() {
                    let e = io::Error::from_raw_os_error(13);
                    return Err(error_info.set_from_error("The file is read-only", &arc_path, e));
                }
                if !options.volumes_sizes.is_empty() {
                    error_info.file_names.push(arc_path.clone());
                    error_info.message = UPDATE_IS_NOT_SUPPORTED_MULTI_VOL.into();
                    return Err(SzError::Unsupported(String::new()));
                }
                let mut op = OpenOptions::new(codecs.clone());
                if let Some(t) = &options.method_type
                    && t.format_index.is_some()
                {
                    op.types = vec![t.clone()];
                }
                op.props = options.method_props.clone();
                op.password = options.password.clone();
                ui.start_open_archive(&arc_path)?;
                let mut l = ArchiveLink::new(codecs.clone());
                let result = l.open(&arc_path, &op, ui);
                if let Err(SzError::Aborted) = result {
                    return Err(SzError::Aborted);
                }
                ui.open_result(&arc_path, &l, result.as_ref().map(|_| ()))?;
                result?;
                if l.volume_paths.len() > 1 {
                    error_info.message = UPDATE_IS_NOT_SUPPORTED_MULTI_VOL.into();
                    return Err(SzError::Unsupported(String::new()));
                }
                arc_mtime = md.modified().ok().map(FileTime::from_system);
                l.top_mut().mtime = arc_mtime;
                if l.top().error_info.there_is_tail {
                    error_info.message = "There is some data block after the end of the archive".into();
                    return Err(SzError::Unsupported(String::new()));
                }
                if options.format_index().is_none() {
                    options.method_type = Some(OpenType { format_index: Some(l.top().format_index), ..Default::default() });
                    if !options.set_arc_path(codecs, cmd_arc_path) {
                        return Err(SzError::Unsupported(String::new()));
                    }
                }
                link = Some(l);
            }
        }
    }
    let _ = arc_mtime;

    if options.format_index().is_none() {
        let fi = codecs
            .find_format_for_archive_type(DEFAULT_ARC_TYPE)
            .or_else(|| codecs.find_format_for_archive_type(FALLBACK_ARC_TYPE))
            .ok_or_else(|| SzError::Unsupported(String::new()))?;
        options.method_type = Some(OpenType { format_index: Some(fi), ..Default::default() });
    }

    let there_is_in_archive = link.as_ref().is_some_and(|l| l.is_open);
    if !there_is_in_archive && rename_mode {
        return Err(SzError::Other("E_FAIL".into()));
    }

    let mut dir_items = DirItems::new();
    if options.std_in_mode {
        dir_items.add_std_in();
        dir_items.items[0].fi.name = options.std_in_file_name.clone();
    } else {
        let need_scanning = !rename_mode && options.commands.iter().any(|c| c.action_set.need_scanning());
        if need_scanning {
            ui.start_scanning()?;
            let eo = EnumOptions {
                sym_links: options.sym_links,
                exclude_dir_items: censor.exclude_dir_items,
                exclude_file_items: censor.exclude_file_items,
                store_owner_name: options.store_owner_name,
            };
            let add_path_prefix = normalize_archive_dir_prefix(&options.add_path_prefix);
            if let Err(e) = dir_items.enumerate_items(censor, options.path_mode, &add_path_prefix, &eo, ui) {
                if !matches!(e, SzError::Aborted) {
                    error_info.message = "Scanning error".into();
                }
                return Err(e);
            }
            ui.finish_scanning(&dir_items.stat)?;
            stats.scan_errors = dir_items.stat.num_errors;
        }
    }

    let mut temp_files = TempFiles::new();
    let mut create_temp_file = false;
    if !options.std_out_mode && options.update_archive_itself {
        let ap = options.archive_path.clone();
        if options.commands.is_empty() {
            options.set_action_command_add();
        }
        options.commands[0].archive_path = ap;
        if (there_is_in_archive || !options.working_dir.is_empty()) && options.volumes_sizes.is_empty() {
            create_temp_file = true;
            let ap = &mut options.commands[0].archive_path;
            ap.temp = true;
            ap.temp_prefix = if !options.working_dir.is_empty() { options.working_dir.clone() } else { ap.prefix.clone() };
            if !ap.temp_prefix.is_empty() && !ap.temp_prefix.ends_with('/') {
                ap.temp_prefix.push('/');
            }
        }
    }

    if options.delete_after_compressing {
        for c in &options.commands {
            let path = c.archive_path.get_final_path();
            for i in 0..dir_items.items.len() {
                if dir_items.get_phy_path(i) == path {
                    return Err(SzError::Other(format!("It is not allowed to include archive to itself\n{path}")));
                }
            }
        }
    }

    for (ci, c) in options.commands.iter().enumerate() {
        if !options.std_out_mode && (ci > 0 || !create_temp_file) {
            let path = c.archive_path.get_final_path();
            if fs::symlink_metadata(&path).is_ok() {
                error_info.system_error = Some(io::ErrorKind::AlreadyExists);
                error_info.system_error_text = io_error_text(&io::Error::from_raw_os_error(17));
                error_info.message = "The file already exists".into();
                error_info.file_names.push(path);
                return Err(SzError::Io(io::Error::from_raw_os_error(17)));
            }
        }
    }

    let arc_items = match &link {
        Some(l) if there_is_in_archive => {
            enumerate_in_archive_items_prefixed(censor, l.top(), &normalize_archive_dir_prefix(&options.add_path_prefix))?
        }
        _ => Vec::new(),
    };

    let mut processed: Option<Vec<bool>> = if options.delete_after_compressing { Some(vec![false; dir_items.items.len()]) } else { None };
    let mut vol_writers: Vec<MultiVolWriter> = Vec::new();

    let opts_snapshot = options.clone();
    for ci in 0..options.commands.len() {
        let (name, is_updating) = if options.std_out_mode {
            ("stdout".to_string(), there_is_in_archive)
        } else {
            (options.commands[ci].archive_path.get_final_path(), ci == 0 && options.update_archive_itself && there_is_in_archive)
        };
        ui.start_archive(&name, is_updating)?;
        let ctx = CompressCtx {
            codecs,
            options: &opts_snapshot,
            is_updating_itself: is_updating,
            dir_items: &dir_items,
            arc_items: &arc_items,
            ui,
        };
        let action_set = options.commands[ci].action_set;
        let mut ap = options.commands[ci].archive_path.clone();
        let st = compress(
            &ctx,
            &action_set,
            if there_is_in_archive { link.as_mut() } else { None },
            &mut ap,
            processed.as_mut(),
            &mut temp_files,
            &mut vol_writers,
            error_info,
            &mut stats,
        )?;
        options.commands[ci].archive_path = ap;
        stats.finish = st;
        ui.finish_archive(&st)?;
    }

    if let Some(mut l) = link.take() {
        l.close();
    }
    for v in &mut vol_writers {
        v.disable_deletion();
    }
    drop(vol_writers);
    temp_files.need_delete_files = false;

    if create_temp_file {
        let ap = &options.commands[0].archive_path;
        let temp_path = ap.get_temp_path();
        if there_is_in_archive && let Err(e) = fs::remove_file(&arc_path) {
            temp_files.need_delete_files = false;
            return Err(error_info.set_from_error("cannot delete the file", &arc_path, e));
        }
        let total = fs::metadata(&temp_path).map(|m| m.len()).unwrap_or(0);
        ui.move_arc_start(&temp_path, &arc_path, total, if there_is_in_archive { 1 } else { 0 })?;
        let mv = fs::rename(&temp_path, &arc_path).or_else(|_| {
            fs::copy(&temp_path, &arc_path)?;
            fs::remove_file(&temp_path)
        });
        if let Err(e) = mv {
            error_info.file_names.push(temp_path.clone());
            error_info.file_names.push(arc_path.clone());
            error_info.message = "cannot move the file".into();
            error_info.system_error = Some(e.kind());
            error_info.system_error_text = io_error_text(&e);
            return Err(SzError::Io(e));
        }
        ui.move_arc_progress(total, total)?;
        ui.move_arc_finish()?;
    }

    if let Some(processed) = processed {
        let mut dirs: Vec<(usize, String)> = Vec::new();
        for i in 0..dir_items.items.len() {
            let di = &dir_items.items[i];
            let phy = dir_items.get_phy_path(i);
            if di.is_dir() {
                dirs.push((phy.bytes().filter(|&b| b == b'/').count(), phy));
            } else if processed[i]
                && let Ok(fi) = FileInfo::find(&phy, !options.sym_links)
            {
                let same_size = if options.sym_links && di.reparse_data.is_some() { fi.is_posix_link() } else { fi.size == di.size };
                if same_size && fi.mtime == di.mtime && fi.ctime == di.ctime {
                    ui.deleting_after_archiving(&phy, false)?;
                    let _ = fs::remove_file(&phy);
                }
            }
        }
        dirs.sort_by_key(|d| std::cmp::Reverse(d.0));
        for (_, p) in dirs {
            if fs::metadata(&p).map(|m| m.is_dir()).unwrap_or(false) {
                ui.deleting_after_archiving(&p, true)?;
                let _ = fs::remove_dir(&p);
            }
        }
        ui.finish_deleting_after_archiving()?;
    }
    Ok(stats)
}

/// GUI API: adds / updates `files` (full paths) in `arc_path` with `action_set`
/// (`ACTION_SET_ADD`, `ACTION_SET_UPDATE`, `ACTION_SET_FRESH`, `ACTION_SET_SYNC`). Item names
/// are relative to each file's parent folder, like 7-Zip's "Add to archive".
pub fn update(
    codecs: &Codecs,
    arc_path: &str,
    files: &[std::path::PathBuf],
    options: &UpdateOptions,
    ui: &dyn UpdateUi,
) -> Result<UpdateStats> {
    let mut opts = options.clone();
    if opts.commands.is_empty() {
        opts.set_action_command_add();
    }
    let mut censor = Censor::default();
    for f in files {
        let s = std::path::absolute(f).unwrap_or_else(|_| f.clone()).to_string_lossy().into_owned();
        censor.add_pre_item(
            true,
            &s,
            crate::wildcard::CensorPathProps { recursive: false, wildcard_matching: false, ..Default::default() },
        );
    }
    let types: Vec<OpenType> = opts.method_type.clone().into_iter().collect();
    let mut ei = UpdateErrorInfo::default();
    update_archive(codecs, &types, arc_path, &mut censor, &mut opts, &mut ei, ui, true).map_err(|e| attach_error_info(e, &ei))
}

fn attach_error_info(e: SzError, ei: &UpdateErrorInfo) -> SzError {
    if ei.message.is_empty() {
        return e;
    }
    let mut s = ei.message.clone();
    for f in &ei.file_names {
        s.push('\n');
        s.push_str(f);
    }
    if !ei.system_error_text.is_empty() {
        s.push('\n');
        s.push_str(&ei.system_error_text);
    }
    SzError::Other(s)
}

/// Rewrites the archive in `link` with the given item list (Agent "DeleteItems" /
/// "RenameItem" style). `keep(i)` = keep item `i`, `rename(i, path) -> new path`.
/// `new_items`: disk-less items appended after the archive items (CAgent::CreateFolder).
fn rewrite_archive(
    link: &mut ArchiveLink,
    method_props: &[Property],
    ui: &dyn UpdateUi,
    new_items: Option<DirItems>,
    mut select: impl FnMut(u32, &str) -> Option<Option<String>>,
) -> Result<UpdateStats> {
    let arc_path = link.top().file_path.clone();
    if arc_path.is_empty() || link.arcs.len() != 1 {
        return Err(SzError::Unsupported(UPDATE_IS_NOT_SUPPORTED.into()));
    }
    let n = link.num_items();
    let mut pairs = Vec::new();
    let mut new_names = Vec::new();
    let mut arc_items = Vec::new();
    let mut deleted = crate::ui::DirItemsStat::default();
    for i in 0..n {
        let path = link.top().get_item_path(i)?;
        let is_dir = link.top().is_item_dir(i)?;
        match select(i, &path) {
            None => {
                if is_dir {
                    deleted.num_dirs += 1;
                } else {
                    deleted.num_files += 1;
                    deleted.files_size += link.top().get_item_size(i)?.unwrap_or(0);
                }
                ui.show_delete_file(&path, is_dir)?;
            }
            Some(new_name) => {
                let mut up = UpdatePair2::no_change_arc_item(arc_items.len());
                if let Some(nn) = new_name {
                    up.new_props = true;
                    up.new_name_index = Some(new_names.len());
                    new_names.push(nn);
                }
                pairs.push(up);
            }
        }
        arc_items.push(ArcItem { name: path, is_dir, index_in_server: i, censored: true, ..Default::default() });
    }
    let dir_items = new_items.unwrap_or_default();
    for d in 0..dir_items.items.len() {
        // up2.NewData = up2.NewProps = true; up2.UseArcProps = false; up2.DirIndex = d
        pairs.push(UpdatePair2 { new_data: true, new_props: true, use_arc_props: false, dir_index: Some(d), ..Default::default() });
    }
    let items = build_update_items(&pairs, &dir_items, &arc_items, Some(link.top()), &new_names, false, false, false)?;
    let todo = ArcToDoStat { delete_data: deleted, ..Default::default() };
    ui.set_num_items(&todo)?;
    let (dir, name) = split_path_to_parts_2(&arc_path);
    let mut temp_files = TempFiles::new();
    let mut temp_path = String::new();
    let mut file = None;
    for i in 0..(1u32 << 16) {
        temp_path = format!("{dir}{name}.tmp{}", if i == 0 { String::new() } else { i.to_string() });
        match fs::OpenOptions::new().read(true).write(true).create_new(true).open(&temp_path) {
            Ok(f) => {
                file = Some(f);
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(SzError::Io(e)),
        }
    }
    let f = file.ok_or_else(|| SzError::Other("cannot create temp file".into()))?;
    temp_files.paths.push(temp_path.clone());
    ui.start_archive(&arc_path, true)?;
    let mut w = io::BufWriter::with_capacity(1 << 20, f);
    {
        let cb = ArchiveUpdateCallback::new(ui, &pairs, &items, &dir_items);
        let out = link.archive_mut().as_out().ok_or_else(|| SzError::Unsupported(UPDATE_IS_NOT_SUPPORTED.into()))?;
        out.set_properties(&convert_properties(method_props))?;
        // AgentOut: ArcFileName = ExtractFileNameFromPath(arc.Path): the hash handler was opened
        // with that name
        out.update(&mut w, &items, &cb)?;
    }
    w.flush()?;
    let size = w.get_ref().metadata()?.len();
    drop(w);
    let st = FinishArchiveStat { out_arc_file_size: size, ..Default::default() };
    ui.finish_archive(&st)?;
    link.close();
    fs::remove_file(&arc_path)?;
    ui.move_arc_start(&temp_path, &arc_path, size, 1)?;
    fs::rename(&temp_path, &arc_path)?;
    temp_files.need_delete_files = false;
    ui.move_arc_finish()?;
    Ok(UpdateStats { todo, finish: st, ..Default::default() })
}

/// GUI API: deletes items `indices` of the opened archive (a folder index deletes the folder
/// item only; pass the children too to delete a whole folder, like the 7-Zip FM does).
/// The link is closed afterwards; reopen the archive to continue browsing.
pub fn delete_items(link: &mut ArchiveLink, indices: &[u32], method_props: &[Property], ui: &dyn UpdateUi) -> Result<UpdateStats> {
    let mut sorted = indices.to_vec();
    sorted.sort_unstable();
    rewrite_archive(link, method_props, ui, None, |i, _| if sorted.binary_search(&i).is_ok() { None } else { Some(None) })
}

/// GUI API: renames item `index` to `new_name` (a full path inside the archive). When the item
/// is a folder, every item below it is moved too.
pub fn rename_item(
    link: &mut ArchiveLink,
    index: u32,
    new_name: &str,
    method_props: &[Property],
    ui: &dyn UpdateUi,
) -> Result<UpdateStats> {
    let old = link.top().get_item_path(index)?;
    let is_dir = link.top().is_item_dir(index)?;
    let rp = RenamePair::new(&old, new_name);
    rewrite_archive(link, method_props, ui, None, |i, path| {
        if i == index {
            return Some(Some(new_name.to_string()));
        }
        if is_dir {
            let prefix = format!("{old}/");
            if let Some(rest) = path.strip_prefix(&prefix) {
                return Some(Some(format!("{new_name}/{rest}")));
            }
        }
        let _ = &rp;
        Some(None)
    })
}

/// GUI API (CAgent::RenameItem for a folder): renames every item whose path is `old_path` or
/// lies below it (`old_path/...`) to `new_path` + the rest of its path. Works for folders that
/// have no item of their own (only implied by the paths of their children). Paths are full
/// paths inside the archive; leading / trailing slashes are ignored. Fails with
/// `InvalidArg` (E_INVALIDARG) when no item is under `old_path`.
pub fn rename_prefix(
    link: &mut ArchiveLink,
    old_path: &str,
    new_path: &str,
    method_props: &[Property],
    ui: &dyn UpdateUi,
) -> Result<UpdateStats> {
    let old = old_path.trim_matches('/').to_string();
    let new = new_path.trim_matches('/').to_string();
    if old.is_empty() || new.is_empty() {
        return Err(SzError::InvalidArg("empty path".into()));
    }
    let old_prefix = format!("{old}/");
    let mut found = false;
    for i in 0..link.num_items() {
        let p = link.top().get_item_path(i)?;
        if p == old || p.starts_with(&old_prefix) {
            found = true;
            break;
        }
    }
    if !found {
        return Err(SzError::InvalidArg(format!("no items under {old}")));
    }
    rewrite_archive(link, method_props, ui, None, |_, path| {
        // newNames.Add(newItemPath + oldFullPath.Ptr(oldItemPath.Len()))
        if path == old {
            Some(Some(new.clone()))
        } else if let Some(rest) = path.strip_prefix(&old_prefix) {
            Some(Some(format!("{new}/{rest}")))
        } else {
            Some(None)
        }
    })
}

/// GUI API (CAgent::CreateFolder): adds an empty folder item `folder_path` (full path inside
/// the archive, e.g. `"docs/new folder"`) with the current time; the other items are kept.
/// Unlike the Agent, an existing item with the same path is refused (`AlreadyExists`).
pub fn create_folder(link: &mut ArchiveLink, folder_path: &str, method_props: &[Property], ui: &dyn UpdateUi) -> Result<UpdateStats> {
    let name = folder_path.trim_matches('/').to_string();
    if name.is_empty() {
        return Err(SzError::InvalidArg("empty folder name".into()));
    }
    for i in 0..link.num_items() {
        if link.top().get_item_path(i)?.trim_end_matches('/') == name {
            return Err(SzError::Io(io::Error::new(io::ErrorKind::AlreadyExists, format!("{name} already exists"))));
        }
    }
    // CDirItem di; di.SetAsDir() (mode = S_IFDIR | 0777); CTime = ATime = MTime = now
    let now = FileTime::from_system(std::time::SystemTime::now());
    let mode = 0o040000 | 0o777;
    let fi = FileInfo {
        name,
        mode,
        attrib: crate::enum_dir_items::win_attrib_posix_from_posix_mode(mode),
        ctime: now,
        atime: now,
        mtime: now,
        ..Default::default()
    };
    let mut dir_items = DirItems::new();
    dir_items.add_dir_file_info(-1, -1, fi);
    rewrite_archive(link, method_props, ui, Some(dir_items), |_, _| Some(None))
}

/// `"a/b"`, `"/a/b/"` -> `"a/b/"`; `""` -> `""` (the archive root).
fn normalize_archive_dir_prefix(p: &str) -> String {
    let t = p.trim_matches('/');
    if t.is_empty() { String::new() } else { format!("{t}/") }
}

/// Archive name -> file name used in messages.
pub fn archive_file_name(path: &str) -> &str {
    extract_file_name_from_path(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn archive_path() {
        let mut ap = ArchivePath { base_extension: "zip".into(), vol_extension: "zip".into(), ..Default::default() };
        ap.parse_from_path("dir/a.zip", ArcNameMode::Smart);
        assert_eq!(ap.prefix, "dir/");
        assert_eq!(ap.name, "a");
        assert_eq!(ap.get_final_path(), "dir/a.zip");
        ap.temp = true;
        ap.temp_prefix = "dir/".into();
        assert_eq!(ap.get_temp_path(), "dir/a.zip.tmp");
        let mut ap = ArchivePath { base_extension: "zip".into(), vol_extension: "zip".into(), ..Default::default() };
        ap.parse_from_path("a.tar", ArcNameMode::Smart);
        assert_eq!(ap.get_final_path(), "a.tar");
        let mut ap = ArchivePath { base_extension: "zip".into(), vol_extension: "zip".into(), ..Default::default() };
        ap.parse_from_path("dir/a", ArcNameMode::Smart);
        assert_eq!(ap.get_final_path(), "dir/a.zip");
        let mut ap = ArchivePath { base_extension: "zip".into(), ..Default::default() };
        ap.parse_from_path("a.tar", ArcNameMode::Exact);
        assert_eq!(ap.get_final_path(), "a.tar");
    }
    #[test]
    fn rename_pair() {
        let rp = RenamePair::new("a/b", "x");
        assert_eq!(rp.get_new_path(false, "a/b"), Some("x".into()));
        assert_eq!(rp.get_new_path(false, "a/b/c"), Some("x/c".into()));
        assert_eq!(rp.get_new_path(false, "a/bc"), None);
        let rp = RenamePair::new("d/", "e/");
        assert_eq!(rp.get_new_path(true, "d"), Some("e/".into()));
    }
    #[test]
    fn multivol() {
        let d = tempfile::tempdir().unwrap();
        let prefix = format!("{}/v.zip.", d.path().display());
        let mut w = MultiVolWriter::new(prefix.clone(), vec![10]);
        w.write_all(&[1u8; 25]).unwrap();
        w.seek(SeekFrom::Start(12)).unwrap();
        w.write_all(&[2u8; 2]).unwrap();
        w.flush_all().unwrap();
        assert_eq!(w.num_volumes(), 3);
        w.disable_deletion();
        drop(w);
        assert_eq!(fs::read(format!("{prefix}002")).unwrap(), vec![1, 1, 2, 2, 1, 1, 1, 1, 1, 1]);
        assert_eq!(fs::read(format!("{prefix}003")).unwrap().len(), 5);
    }
    #[test]
    fn action_states() {
        use crate::update_action::PairState;
        assert_eq!(ACTION_SET_ADD.action(PairState::OnlyOnDisk), PairAction::Compress);
    }
}
