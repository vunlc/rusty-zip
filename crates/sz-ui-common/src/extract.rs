//! Port of 7z2606-src/CPP/7zip/UI/Common/Extract.cpp (Extract, DecompressArchive) and
//! ExtractMode.h.
//!
//! Public entry points used by `rzz x/e/t` and the GUI: [`extract`] (archives by path),
//! [`extract_items`] (selected items of an opened archive) and [`test`].

use crate::extract_callback::{
    ArchiveExtractCallback, ExtractCallbackParams, ExtractNtOptions, OverwriteMode, PathMode, censor_node_check_path, read_pre_items,
};
use crate::extracting_file_path::get_correct_fs_file_name;
use crate::hash_calc::HashBundle;
use crate::load_codecs::Codecs;
use crate::open_archive::{ArchiveLink, OpenOptions, OpenType};
use crate::set_properties::Property;
use crate::ui::ExtractUi;
use crate::wildcard::{CensorNode, compare_file_names, is_path1_prefixed_by_path2, split_path_to_parts_smart};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use sz_core::registry::arc_flags;
use sz_core::{FileTime, PropId, Result, SzError};

/// NExtractOutDirMode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutDirMode {
    /// Output to `output_dir` as is.
    Direct,
    /// `output_dir` + archive name (GUI "Extract to <name>/").
    AddArcName,
    /// '*' in `output_dir` is replaced by the archive name (`-o` default).
    #[default]
    ReplaceAsterisk,
}

/// CExtractOptions.
#[derive(Clone)]
pub struct ExtractOptions {
    /// `-spe`: eliminate duplication of root folder.
    pub elim_dup: bool,
    pub exclude_dir_items: bool,
    pub exclude_file_items: bool,
    pub path_mode: PathMode,
    pub overwrite_mode: OverwriteMode,
    pub out_dir_mode: OutDirMode,
    pub nt: ExtractNtOptions,
    /// Output folder (with or without trailing '/'; empty = current folder).
    pub output_dir: String,
    pub std_in_mode: bool,
    pub std_out_mode: bool,
    pub yes_to_all: bool,
    pub test_mode: bool,
    /// `-m` open properties (e.g. `cp=866`).
    pub properties: Vec<Property>,
    /// `-t` type chain and `-stx` excluded formats.
    pub types: Vec<OpenType>,
    pub excluded_formats: Vec<usize>,
    /// `-p`.
    pub password: Option<String>,
    /// `-scrc`: hash methods to compute while extracting / testing (empty = none).
    pub hash_methods: Vec<String>,
    /// Path prefix removed from items (GUI: extracting from a sub folder, "current paths").
    pub remove_path_parts: Vec<String>,
    /// `-shd`: folder of the files listed in a hash archive (default: the archive's folder).
    pub hash_dir: String,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        ExtractOptions {
            elim_dup: false,
            exclude_dir_items: false,
            exclude_file_items: false,
            path_mode: PathMode::FullPaths,
            overwrite_mode: OverwriteMode::Ask,
            out_dir_mode: OutDirMode::ReplaceAsterisk,
            nt: ExtractNtOptions::default(),
            output_dir: String::new(),
            std_in_mode: false,
            std_out_mode: false,
            yes_to_all: false,
            test_mode: false,
            properties: Vec::new(),
            types: Vec::new(),
            excluded_formats: Vec::new(),
            password: None,
            hash_methods: Vec::new(),
            remove_path_parts: Vec::new(),
            hash_dir: String::new(),
        }
    }
}

/// CDecompressStat.
#[derive(Debug, Default, Clone, Copy)]
pub struct ExtractStats {
    pub num_archives: u64,
    pub unpack_size: u64,
    pub alt_streams_unpack_size: u64,
    pub pack_size: u64,
    pub num_folders: u64,
    pub num_files: u64,
    pub num_alt_streams: u64,
    /// Archives that could not be opened.
    pub num_open_errors: u64,
}

struct DecompressCtx<'a> {
    codecs: &'a Codecs,
    options: &'a ExtractOptions,
    wildcard_censor: &'a CensorNode,
    ui: &'a dyn ExtractUi,
    overwrite: &'a Mutex<OverwriteMode>,
    hash: Option<&'a Mutex<HashBundle>>,
    multi: bool,
    multi_total: u64,
    pack_before: u64,
}

fn normalize_dir_prefix(mut s: String) -> String {
    if !s.is_empty() && !s.ends_with('/') {
        s.push('/');
    }
    s
}

/// DecompressArchive. `indices` = explicit item list (GUI selection) or None (censor).
fn decompress_archive(
    ctx: &DecompressCtx,
    link: &mut ArchiveLink,
    pack_size: u64,
    indices: Option<&[u32]>,
    error_message: &mut String,
    totals: &mut ExtractStats,
) -> Result<()> {
    let options = ctx.options;
    let mut out_dir = options.output_dir.clone();
    {
        let arc = link.top();
        if options.out_dir_mode != OutDirMode::Direct {
            let mut replace_name = arc.default_name.clone();
            if link.arcs.len() > 1 {
                let arc0 = &link.arcs[0];
                if ctx.codecs.formats[arc0.format_index].name.eq_ignore_ascii_case("pe") {
                    replace_name = arc0.default_name.clone();
                }
            }
            let corrected = get_correct_fs_file_name(&replace_name);
            if options.out_dir_mode == OutDirMode::AddArcName {
                out_dir = normalize_dir_prefix(out_dir);
                out_dir.push_str(&corrected);
                out_dir = normalize_dir_prefix(out_dir);
            } else {
                out_dir = out_dir.replace('*', &corrected);
            }
        }
    }

    let mut elim_is_possible = false;
    let mut elim_prefix = String::new();
    if options.elim_dup && options.path_mode != PathMode::AbsPaths {
        let (_dir_prefix, mut name) = split_path_to_parts_smart(&out_dir);
        if name.ends_with('/') {
            name.pop();
        }
        if !name.is_empty() {
            elim_prefix = name;
            elim_is_possible = true;
        }
    }

    let all_files_allowed = ctx.wildcard_censor.are_all_allowed();
    let mut real_indices: Vec<u32> = Vec::new();
    if !options.std_in_mode {
        let arc = link.top();
        let candidates: Vec<u32> = match indices {
            Some(l) => {
                let mut v = l.to_vec();
                v.sort_unstable();
                v.dedup();
                v
            }
            None => (0..arc.archive.num_items()).collect(),
        };
        for i in candidates {
            let need_item = elim_is_possible || !all_files_allowed || options.exclude_dir_items || options.exclude_file_items;
            let item = if need_item {
                let it = arc.get_item(i, false)?;
                if if it.is_dir { options.exclude_dir_items } else { options.exclude_file_items } {
                    continue;
                }
                Some(it)
            } else {
                None
            };
            if !options.nt.alt_streams && arc.ask_alt_stream && arc.is_item_alt_stream(i)? {
                continue;
            }
            if elim_is_possible {
                let it = item.as_ref().unwrap();
                let s = &it.main_path;
                if !is_path1_prefixed_by_path2(s, &elim_prefix) {
                    elim_is_possible = false;
                } else {
                    match s[elim_prefix.len()..].chars().next() {
                        None => {
                            if !it.main_is_dir {
                                elim_is_possible = false;
                            }
                        }
                        Some(c) if c != '/' => elim_is_possible = false,
                        _ => {}
                    }
                }
            }
            if indices.is_none() && !all_files_allowed && !censor_node_check_path(ctx.wildcard_censor, item.as_ref().unwrap()) {
                continue;
            }
            if arc.ask_aux && arc.is_item_aux(i)? {
                continue;
            }
            real_indices.push(i);
        }
        if real_indices.is_empty() {
            ctx.ui.there_are_no_files()?;
            return ctx.ui.extract_result(Ok(()));
        }
    }

    let mut remove_path_parts = options.remove_path_parts.clone();
    if elim_is_possible {
        remove_path_parts.push(elim_prefix.clone());
    }

    if out_dir.is_empty() {
        out_dir = "./".into();
    } else if let Err(e) = std::fs::create_dir_all(&out_dir) {
        // CreateComplexDir(outDir): also in test and stdout modes, like 7-Zip
        *error_message = format!("Cannot create output directory : {} : {}", crate::error_msg::io_error_text(&e), out_dir);
        return Err(SzError::Io(e));
    }

    let calc_crc = ctx.hash.is_some();
    let pre_items = {
        let arc = link.top();
        if options.std_in_mode { read_pre_items(arc, None)? } else { read_pre_items(arc, Some(&real_indices))? }
    };
    let password = options.password.clone().or_else(|| link.password.clone());
    // DirPathPrefix_for_HashFiles: -shd, or the folder of the hash archive
    let hash_dir_prefix = if ctx.codecs.formats[link.top().format_index].has_flag(arc_flags::HASH_HANDLER) {
        let mut d = options.hash_dir.clone();
        if d.is_empty() {
            let p = &link.top().file_path;
            let full = std::path::absolute(p).unwrap_or_else(|_| std::path::PathBuf::from(p));
            d = full.parent().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
        }
        Some(normalize_dir_prefix(d))
    } else {
        None
    };
    let params = ExtractCallbackParams {
        nt: options.nt.clone(),
        wildcard_censor: if options.std_in_mode { Some(ctx.wildcard_censor) } else { None },
        std_out_mode: options.std_out_mode,
        test_mode: options.test_mode,
        dir_path: out_dir.clone(),
        remove_path_parts,
        pack_size,
        path_mode: options.path_mode,
        multi_archives: ctx.multi,
        keep_and_replace_empty_dir_prefixes: false,
        elim_prefix_mode: elim_is_possible,
        hash_methods: ctx.hash,
        password,
        pack_processed_before: ctx.pack_before,
        multi_total: ctx.multi_total,
        hash_dir_prefix,
    };
    let test = options.test_mode && !calc_crc;
    let ecs = ArchiveExtractCallback::new(ctx.ui, link.top(), pre_items, params, ctx.overwrite);
    if !options.std_in_mode && !options.test_mode && options.nt.hard_links {
        ecs.prepare_hard_links(Some(&real_indices));
    }
    let result = {
        let archive = link.archive_mut();
        let _ = sz_core::Progress::set_completed(&ecs, 0);
        if options.std_in_mode { archive.extract(None, test, &ecs) } else { archive.extract(Some(&real_indices), test, &ecs) }
    };
    let res2 = ecs.finish();
    let c = ecs.counters();
    totals.num_folders += c.num_folders;
    totals.num_files += c.num_files;
    totals.unpack_size += c.unpack_size;
    totals.num_alt_streams += c.num_alt_streams;
    totals.alt_streams_unpack_size += c.alt_streams_unpack_size;
    if link.password.is_none() {
        link.password = ecs.password_used();
    }
    drop(ecs);
    let result = result.and(res2);
    ctx.ui.extract_result(result.as_ref().map(|_| ()))?;
    result
}

/// Find_FileName_InSortedVector.
fn find_file_name_in_sorted_vector(names: &[String], name: &str) -> Option<usize> {
    names.binary_search_by(|m| compare_file_names(m, name)).ok()
}

/// Extract: opens and extracts / tests each archive of `arc_paths`.
/// `arc_paths_full` must be sorted by `compare_file_names` (used to skip volumes that were
/// already used as part of a multi-volume archive).
#[allow(clippy::too_many_arguments)]
pub fn extract_archives(
    codecs: &Codecs,
    arc_paths: &[String],
    arc_paths_full: &[String],
    wildcard_censor: &CensorNode,
    options: &ExtractOptions,
    ui: &dyn ExtractUi,
    error_message: &mut String,
) -> Result<ExtractStats> {
    let mut st = ExtractStats::default();
    let num_arcs = if options.std_in_mode { 1 } else { arc_paths.len() };
    let mut arc_sizes = Vec::with_capacity(num_arcs);
    let mut total_pack_size = 0u64;
    for p in arc_paths.iter().take(num_arcs) {
        let mut size = 0;
        if !options.std_in_mode {
            match std::fs::metadata(p) {
                Ok(md) => {
                    if md.is_dir() {
                        *error_message = format!("The item is a directory : E_FAIL : Unspecified error : {p}");
                        return Err(SzError::Other("E_FAIL".into()));
                    }
                    size = md.len();
                }
                Err(e) => {
                    *error_message = format!("Cannot find archive file : {} : {p}", crate::error_msg::io_error_text(&e));
                    return Err(SzError::Io(e));
                }
            }
        }
        arc_sizes.push(size);
        total_pack_size += size;
    }
    let mut skip_arcs = vec![false; num_arcs];
    let multi = num_arcs > 1;
    if multi {
        ui.set_total(total_pack_size)?;
    }
    let overwrite = Mutex::new(if options.yes_to_all && options.overwrite_mode == OverwriteMode::Ask {
        OverwriteMode::Overwrite
    } else {
        options.overwrite_mode
    });
    let hash = if options.hash_methods.is_empty() { None } else { Some(Mutex::new(HashBundle::new(codecs, &options.hash_methods)?)) };
    let mut total_pack_processed = 0u64;
    // LocalProgressSpec->InSize: pack size of the archives that were decompressed
    let mut pack_stat = 0u64;
    let mut there_are_not_open_arcs = false;
    let mut password = options.password.clone();
    for i in 0..num_arcs {
        if skip_arcs[i] {
            continue;
        }
        let arc_path = if options.std_in_mode { arc_paths.first().cloned().unwrap_or_default() } else { arc_paths[i].clone() };
        let mut arc_file_mtime = None;
        if !options.std_in_mode {
            match std::fs::metadata(&arc_path) {
                Ok(md) if !md.is_dir() => arc_file_mtime = md.modified().ok().map(FileTime::from_system),
                Ok(_) => {
                    *error_message = format!("Cannot find archive file : E_FAIL : {arc_path}");
                    return Err(SzError::Other("E_FAIL".into()));
                }
                Err(e) => {
                    *error_message = format!("Cannot find archive file : {} : {arc_path}", crate::error_msg::io_error_text(&e));
                    return Err(SzError::Io(e));
                }
            }
        }
        ui.before_open(&arc_path, options.test_mode)?;
        let mut op = OpenOptions::new(codecs.clone());
        op.props = options.properties.clone();
        op.types = options.types.clone();
        op.excluded_formats = options.excluded_formats.clone();
        op.std_in_mode = options.std_in_mode;
        op.password = password.clone();
        let mut link = ArchiveLink::new(codecs.clone());
        let result = link.open(&arc_path, &op, ui);
        if let Err(SzError::Aborted) = result {
            return Err(SzError::Aborted);
        }
        ui.open_result(&arc_path, &link, result.as_ref().map(|_| ()))?;
        if result.is_err() {
            there_are_not_open_arcs = true;
            st.num_open_errors += 1;
            if !options.std_in_mode {
                total_pack_processed += arc_sizes[i];
            }
            continue;
        }
        if link.password.is_some() {
            password = link.password.clone();
        }
        if codecs.formats[link.top().format_index].has_flag(arc_flags::HASH_HANDLER) && !options.test_mode {
            // Real extracting is possible, but the user could think that a hash archive
            // contains real files, so 7-Zip blocks it (v23: without breaking the process).
            ui.open_result(&arc_path, &link, Err(&SzError::Unsupported("E_NOTIMPL".into())))?;
            there_are_not_open_arcs = true;
            if !options.std_in_mode {
                total_pack_processed += arc_sizes[i];
            }
            continue;
        }
        if !options.std_in_mode && !link.volume_paths.is_empty() {
            let mut correction = link.volumes_size as i64;
            for v in &link.volume_paths {
                if let Some(index) = find_file_name_in_sorted_vector(arc_paths_full, v)
                    && index > i
                    && index < num_arcs
                {
                    skip_arcs[index] = true;
                    correction -= arc_sizes[index] as i64;
                }
            }
            if correction != 0 {
                total_pack_size = (total_pack_size as i64 + correction).max(0) as u64;
                ui.set_total(total_pack_size)?;
            }
        }
        link.top_mut().mtime = if options.std_in_mode { None } else { arc_file_mtime };
        let fi_size = arc_sizes.get(i).copied().unwrap_or(0);
        let ctx = DecompressCtx {
            codecs,
            options,
            wildcard_censor,
            ui,
            overwrite: &overwrite,
            hash: hash.as_ref(),
            multi,
            multi_total: total_pack_size,
            pack_before: total_pack_processed,
        };
        let mut pack_processed = fi_size + link.volumes_size;
        let r = decompress_archive(&ctx, &mut link, pack_processed, None, error_message, &mut st);
        if options.std_in_mode {
            pack_processed = link.archive().archive_property(PropId::PhySize).ok().and_then(|v| v.as_u64()).unwrap_or(0);
        }
        link.close();
        total_pack_processed += pack_processed;
        pack_stat += pack_processed;
        if let Err(e) = r {
            if matches!(e, SzError::Aborted) || !error_message.is_empty() {
                return Err(e);
            }
            // the error was reported by extract_result; continue with the next archive
            if !matches!(e, SzError::Io(_)) {
                continue;
            }
            return Err(e);
        }
        if !error_message.is_empty() {
            return Err(SzError::Other("E_FAIL".into()));
        }
    }
    if multi || there_are_not_open_arcs {
        ui.set_total(total_pack_size)?;
        ui.set_completed(total_pack_processed)?;
    }
    st.num_archives = arc_paths.len() as u64;
    st.pack_size = pack_stat;
    if let Some(h) = hash {
        *HASH_RESULT.lock().unwrap() = Some(h.into_inner().unwrap());
    }
    Ok(st)
}

static HASH_RESULT: Mutex<Option<HashBundle>> = Mutex::new(None);

/// The hash bundle of the last `extract_archives` call that had `hash_methods` (`-scrc`).
pub fn take_last_hash_bundle() -> Option<HashBundle> {
    HASH_RESULT.lock().unwrap().take()
}

/// GUI API: extracts (or tests, with `options.test_mode`) whole archives.
pub fn extract(codecs: &Codecs, options: &ExtractOptions, archives: &[PathBuf], ui: &dyn ExtractUi) -> Result<ExtractStats> {
    let paths: Vec<String> = archives.iter().map(|p| p.to_string_lossy().into_owned()).collect();
    let mut full: Vec<String> =
        archives.iter().map(|p| std::path::absolute(p).unwrap_or_else(|_| p.clone()).to_string_lossy().into_owned()).collect();
    full.sort_by(|a, b| compare_file_names(a, b));
    let mut censor = CensorNode::default();
    censor.add_wildcard();
    let mut msg = String::new();
    extract_archives(codecs, &paths, &full, &censor, options, ui, &mut msg)
        .map_err(|e| if msg.is_empty() { e } else { SzError::Other(msg) })
}

/// GUI API: tests whole archives.
pub fn test(codecs: &Codecs, archives: &[PathBuf], password: Option<String>, ui: &dyn ExtractUi) -> Result<ExtractStats> {
    let options = ExtractOptions { test_mode: true, password, ..Default::default() };
    extract(codecs, &options, archives, ui)
}

/// GUI API: extracts the items `indices` of an opened archive (selection in the file
/// manager). `options.output_dir` is used as is (`OutDirMode::Direct` behaviour unless set).
pub fn extract_items(link: &mut ArchiveLink, indices: &[u32], options: &ExtractOptions, ui: &dyn ExtractUi) -> Result<ExtractStats> {
    let codecs = link.codecs.clone();
    let overwrite = Mutex::new(if options.yes_to_all && options.overwrite_mode == OverwriteMode::Ask {
        OverwriteMode::Overwrite
    } else {
        options.overwrite_mode
    });
    let hash = if options.hash_methods.is_empty() { None } else { Some(Mutex::new(HashBundle::new(&codecs, &options.hash_methods)?)) };
    let mut censor = CensorNode::default();
    censor.add_wildcard();
    let pack_size = std::fs::metadata(&link.top().file_path).map(|m| m.len()).unwrap_or(0);
    if link.top().mtime.is_none() {
        let fp = link.top().file_path.clone();
        crate::open_archive::set_arc_mtime_from_file(link.top_mut(), Path::new(&fp));
    }
    let ctx = DecompressCtx {
        codecs: &codecs,
        options,
        wildcard_censor: &censor,
        ui,
        overwrite: &overwrite,
        hash: hash.as_ref(),
        multi: false,
        multi_total: 0,
        pack_before: 0,
    };
    let mut st = ExtractStats { num_archives: 1, pack_size, ..Default::default() };
    let mut msg = String::new();
    decompress_archive(&ctx, link, pack_size, Some(indices), &mut msg, &mut st)
        .map_err(|e| if msg.is_empty() { e } else { SzError::Other(msg) })?;
    Ok(st)
}
