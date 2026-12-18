//! Port of 7z2606-src/CPP/7zip/UI/Common/UpdateCallback.cpp (CArchiveUpdateCallback).
//!
//! With the sz-core interface the item properties (GetUpdateItemInfo / GetProperty) are
//! computed up front into `UpdateItem`s by [`build_update_items`]; the callback only opens the
//! input streams, forwards progress / results to the UI, and remembers which files were
//! processed (for `-sdel`).

use crate::enum_dir_items::DirItems;
use crate::open_archive::Arc;
use crate::ui::{UpdateNotifyOp, UpdateUi};
use crate::update_pair::ArcItem;
use crate::update_produce::UpdatePair2;
use std::io::Read;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use sz_core::{OpResult, Progress, PropId, PropValue, Result, SzError, UpdateCallback, UpdateItem};

const EMFILE: i32 = 24;

/// Builds the item list for `OutArchive::update` (GetUpdateItemInfo + GetProperty).
///
/// `store_owner_id` is `-snoi` (kpidUserId / kpidGroupId); owner names (`-snon`) come from
/// `dir_items` when it was scanned with `store_owner_name`. `store_hard_links` is `-snh`: the
/// second and later items with the same (st_dev, st_ino) get `hard_link` = the path of the first
/// one (7-Zip decides this in GetStream, in the order the handler opens the files, which is the
/// item order).
#[allow(clippy::too_many_arguments)]
pub fn build_update_items(
    pairs: &[UpdatePair2],
    dir_items: &DirItems,
    arc_items: &[ArcItem],
    arc: Option<&Arc>,
    new_names: &[String],
    store_sym_links: bool,
    store_owner_id: bool,
    store_hard_links: bool,
) -> Result<Vec<UpdateItem>> {
    let mut v = Vec::with_capacity(pairs.len());
    // _map of CArchiveUpdateCallback: (VolID, FileID) -> first dir item with that file.
    let mut hard_map: std::collections::HashMap<(u64, u64), usize> = std::collections::HashMap::new();
    for up in pairs {
        let index_in_archive = up.arc_index.map(|a| arc_items[a].index_in_server);
        let mut it = UpdateItem { new_data: up.new_data, new_props: up.new_props, index_in_archive, ..Default::default() };
        let from_arc = up.use_arc_props && up.exist_in_archive() && arc.is_some();
        if up.is_anti {
            it.is_anti = true;
            it.size = 0;
            if let (Some(a), Some(arc)) = (index_in_archive, arc) {
                it.name = arc.get_item_path(a)?;
                it.is_dir = arc.is_item_dir(a)?;
            } else if let Some(d) = up.dir_index {
                it.name = dir_items.get_log_path(d);
                it.is_dir = dir_items.items[d].is_dir();
            }
        } else if from_arc {
            let arc = arc.unwrap();
            let a = index_in_archive.unwrap();
            let ar = arc.archive.as_ref();
            it.name = match up.new_name_index {
                Some(n) => new_names[n].clone(),
                None => arc.get_item_path(a)?,
            };
            it.is_dir = arc.is_item_dir(a)?;
            it.size = ar.item_property(a, PropId::Size)?.as_u64().unwrap_or(0);
            it.attrib = ar.item_property(a, PropId::Attrib)?.as_u32().unwrap_or(0);
            it.mtime = ar.item_property(a, PropId::MTime)?.as_time();
            it.ctime = ar.item_property(a, PropId::CTime)?.as_time();
            it.atime = ar.item_property(a, PropId::ATime)?.as_time();
            it.posix_attrib = ar.item_property(a, PropId::PosixAttrib)?.as_u32();
            if let PropValue::Str(s) = ar.item_property(a, PropId::SymLink)? {
                it.symlink = Some(s);
            }
            if let PropValue::Str(s) = ar.item_property(a, PropId::Comment)? {
                it.comment = Some(s);
            }
            if let PropValue::Str(s) = ar.item_property(a, PropId::User)? {
                it.user = Some(s);
            }
            if let PropValue::Str(s) = ar.item_property(a, PropId::Group)? {
                it.group = Some(s);
            }
            it.user_id = prop_u32(ar.item_property(a, PropId::UserId)?);
            it.group_id = prop_u32(ar.item_property(a, PropId::GroupId)?);
            it.dev_major = prop_u32(ar.item_property(a, PropId::DeviceMajor)?);
            it.dev_minor = prop_u32(ar.item_property(a, PropId::DeviceMinor)?);
            if up.new_data
                && let PropValue::Str(s) = ar.item_property(a, PropId::HardLink)?
            {
                it.hard_link = Some(s);
            }
        } else if let Some(d) = up.dir_index {
            let di = &dir_items.items[d];
            it.name = match up.new_name_index {
                Some(n) => new_names[n].clone(),
                None => dir_items.get_log_path(d),
            };
            it.is_dir = di.is_dir();
            it.size = if di.is_dir() { 0 } else { di.size };
            it.ctime = Some(di.ctime);
            it.atime = Some(di.atime);
            it.mtime = Some(di.mtime);
            it.attrib = di.attrib;
            it.posix_attrib = Some(di.mode);
            if store_sym_links && let Some(rd) = &di.reparse_data {
                if let Ok(s) = std::str::from_utf8(rd)
                    && !s.is_empty()
                {
                    it.symlink = Some(s.to_string());
                }
                it.size = rd.len() as u64;
            }
            if let Some((major, minor)) = di.device_numbers() {
                it.dev_major = Some(major);
                it.dev_minor = Some(minor);
            }
            if store_owner_id {
                it.user_id = Some(di.uid);
                it.group_id = Some(di.gid);
            }
            it.user = dir_items.owner_name(d).map(str::to_string);
            it.group = dir_items.owner_group(d).map(str::to_string);
            // GetStream + GetProps2: files opened as files (not dirs, not stored symlinks)
            if store_hard_links && up.new_data && !di.is_dir() && di.reparse_data.is_none() && di.nlink > 1 {
                match hard_map.entry((di.dev, di.ino)) {
                    std::collections::hash_map::Entry::Occupied(e) => it.hard_link = Some(dir_items.get_log_path(*e.get())),
                    std::collections::hash_map::Entry::Vacant(e) => {
                        e.insert(d);
                    }
                }
            }
        }
        v.push(it);
    }
    Ok(v)
}

/// A VT_UI4 property value.
fn prop_u32(v: PropValue) -> Option<u32> {
    match v {
        PropValue::U32(x) => Some(x),
        _ => None,
    }
}

/// CArchiveUpdateCallback.
pub struct ArchiveUpdateCallback<'a> {
    pub ui: &'a dyn UpdateUi,
    pub pairs: &'a [UpdatePair2],
    pub items: &'a [UpdateItem],
    pub dir_items: &'a DirItems,
    pub std_in_mode: bool,
    pub stop_after_open_error: bool,
    pub password: Option<String>,
    /// ProcessedItemsStatuses (`-sdel`), indexed by dir item.
    pub processed: Option<Vec<AtomicBool>>,
    completed: AtomicU64,
    pub open_errors: AtomicU64,
}

impl<'a> ArchiveUpdateCallback<'a> {
    pub fn new(ui: &'a dyn UpdateUi, pairs: &'a [UpdatePair2], items: &'a [UpdateItem], dir_items: &'a DirItems) -> Self {
        ArchiveUpdateCallback {
            ui,
            pairs,
            items,
            dir_items,
            std_in_mode: false,
            stop_after_open_error: false,
            password: None,
            processed: None,
            completed: AtomicU64::new(0),
            open_errors: AtomicU64::new(0),
        }
    }

    fn update_processed_item_status(&self, dir_index: usize) {
        if let Some(p) = &self.processed {
            p[dir_index].store(true, Ordering::Relaxed);
        }
    }

    pub fn is_processed(&self, dir_index: usize) -> bool {
        self.processed.as_ref().is_some_and(|p| p[dir_index].load(Ordering::Relaxed))
    }

    /// GetStream2.
    fn get_stream2(&self, index: usize, mode: UpdateNotifyOp) -> Result<Option<Box<dyn Read + Send>>> {
        let up = &self.pairs[index];
        if !up.new_data {
            return Err(SzError::Other("E_FAIL".into()));
        }
        self.ui.check_break()?;
        let it = &self.items[index];
        let is_dir = it.is_dir;
        if up.is_anti {
            self.ui.get_stream(&it.name, is_dir, true, mode)?;
            if !is_dir {
                return Ok(Some(Box::new(std::io::empty())));
            }
            return Ok(None);
        }
        let d = up.dir_index.ok_or_else(|| SzError::Other("E_FAIL".into()))?;
        self.ui.get_stream(&self.dir_items.get_log_path(d), is_dir, false, mode)?;
        if is_dir {
            return Ok(None);
        }
        if self.std_in_mode {
            if mode != UpdateNotifyOp::Add && mode != UpdateNotifyOp::Update {
                return Ok(None);
            }
            return Ok(Some(Box::new(std::io::stdin())));
        }
        let di = &self.dir_items.items[d];
        if let Some(rd) = &di.reparse_data {
            self.update_processed_item_status(d);
            return Ok(Some(Box::new(std::io::Cursor::new(rd.clone()))));
        }
        let path = self.dir_items.get_phy_path(d);
        match std::fs::File::open(&path) {
            Ok(f) => {
                self.update_processed_item_status(d);
                Ok(Some(Box::new(f)))
            }
            Err(e) => {
                self.open_errors.fetch_add(1, Ordering::Relaxed);
                self.ui.open_file_error(&path, &e)?;
                if self.stop_after_open_error || e.raw_os_error() == Some(EMFILE) {
                    return Err(SzError::Io(e));
                }
                Ok(None)
            }
        }
    }
}

impl Progress for ArchiveUpdateCallback<'_> {
    fn set_total(&self, total: u64) {
        let _ = self.ui.set_total(total);
    }
    fn set_completed(&self, completed: u64) -> Result<()> {
        self.completed.store(completed, Ordering::Relaxed);
        self.ui.set_completed(completed)
    }
    fn add_completed(&self, delta: u64) -> Result<()> {
        let v = self.completed.fetch_add(delta, Ordering::Relaxed) + delta;
        self.ui.set_completed(v)
    }
    fn check_break(&self) -> Result<()> {
        self.ui.check_break()
    }
    /// CArchiveUpdateCallback::SetRatioInfo -> Callback->SetRatioInfo
    fn set_ratio_info(&self, in_size: u64, out_size: u64) -> Result<()> {
        self.ui.set_ratio_info(in_size, out_size)
    }
}

impl UpdateCallback for ArchiveUpdateCallback<'_> {
    fn get_stream(&self, item: usize) -> Result<Option<Box<dyn Read + Send>>> {
        let mode = if self.pairs[item].arc_index.is_none() { UpdateNotifyOp::Add } else { UpdateNotifyOp::Update };
        self.get_stream2(item, mode)
    }

    fn set_operation_result(&self, _item: usize, result: OpResult) -> Result<()> {
        self.ui.set_operation_result(result)
    }

    fn password(&self) -> Option<String> {
        self.password.clone()
    }

    fn report_item(&self, item: usize, name: &str) {
        let up = &self.pairs[item];
        let op = if !up.new_data {
            UpdateNotifyOp::Replicate
        } else if up.arc_index.is_none() {
            UpdateNotifyOp::Add
        } else {
            UpdateNotifyOp::Update
        };
        let _ = self.ui.report_update_operation(op, name, self.items[item].is_dir);
    }
}
