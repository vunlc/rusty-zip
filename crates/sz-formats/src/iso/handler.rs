//! Port of 7z2606-src/CPP/7zip/Archive/Iso/IsoHandler.{h,cpp}.

use super::extents::{available, copy_range, paths_unique, run_extract, ExtentsInStream, SeekExtent};
use super::input::{InArchive as IsoIn, BLOCK_SIZE};
use super::item::PX_MODE;
use std::sync::Arc;
use sz_core::error::error_flags;
use sz_core::stream::SubInStream;
use sz_core::{
    AskMode, ExtractCallback, InArchive, InStreamRef, OpResult, OpenCallback, PropId, PropValue, Result, SzError,
};

const PROPS: &[PropId] =
    &[PropId::Path, PropId::IsDir, PropId::Size, PropId::PackSize, PropId::MTime, PropId::PosixAttrib, PropId::SymLink];

const ARC_PROPS: &[PropId] = &[PropId::Comment, PropId::CTime, PropId::MTime];

/// NArchive::NIso::CHandler.
#[derive(Default)]
pub struct IsoHandler {
    archive: IsoIn,
    stream: Option<InStreamRef>,
}

impl IsoHandler {
    pub fn new() -> Self {
        Self::default()
    }

    fn num_refs(&self) -> u32 {
        self.archive.refs.len() as u32
    }

    fn item_path(&self, index: u32) -> String {
        let a = &self.archive;
        if index >= self.num_refs() {
            let bi = (index - self.num_refs()) as usize;
            let mut s = String::from("[BOOT]/");
            if a.boot_entries.len() != 1 {
                s.push_str(&(bi + 1).to_string());
                s.push('-');
            }
            s.push_str(&a.boot_entries[bi].get_name());
            return s;
        }
        let r = &a.refs[index as usize];
        let it = a.ref_item_index(r);
        let mut s = if a.is_joliet() {
            a.get_path_u(it)
        } else {
            // MultiByteToUnicodeString(..., CP_OEMCP)
            String::from_utf8_lossy(&a.get_path(it, a.is_susp, a.susp_skip_size)).into_owned()
        };
        if s.len() >= 2 && s.ends_with(";1") {
            s.truncate(s.len() - 2);
        }
        if s.ends_with('.') {
            s.pop();
        }
        // ReplaceToOsSlashes_Remove_TailSlash
        if s.ends_with('/') {
            s.pop();
        }
        s
    }

    fn item_size(&self, index: u32) -> u64 {
        if index < self.num_refs() {
            let r = &self.archive.refs[index as usize];
            if self.archive.ref_item(r).is_dir() { 0 } else { r.total_size }
        } else {
            self.archive.get_boot_item_size((index - self.num_refs()) as usize)
        }
    }

    fn extract_one(&self, index: u32, test: bool, cb: &dyn ExtractCallback, base: u64, buf: &mut Vec<u8>) -> Result<()> {
        let a = &self.archive;
        let stream = self.stream.as_ref().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
        let ask_mode = if test { AskMode::Test } else { AskMode::Extract };
        let mut out = cb.get_stream(index, ask_mode)?;
        let mut op_res = OpResult::Ok;
        let stream_size = stream.size()?;
        if index < self.num_refs() {
            let r = a.refs[index as usize];
            if a.ref_item(&r).is_dir() {
                cb.prepare(index, ask_mode)?;
                drop(out);
                return cb.set_operation_result(index, OpResult::Ok, false);
            }
            if !test && out.is_none() {
                return Ok(());
            }
            cb.prepare(index, ask_mode)?;
            let mut offset = 0u64;
            for e in 0..r.num_extents {
                let item2 = a.ref_extent(&r, e);
                if item2.size == 0 {
                    continue;
                }
                let pos = item2.extent_location as u64 * BLOCK_SIZE as u64;
                let size = item2.size as u64;
                let done = match out.as_deref_mut() {
                    Some(w) => {
                        let start = base + offset;
                        copy_range(stream.as_ref(), pos, size, Some(w), buf, &mut |d| cb.set_completed(start + d))?
                    }
                    None => available(stream_size, pos, size),
                };
                if done != size {
                    op_res = OpResult::DataError;
                    break;
                }
                offset += size;
            }
        } else {
            let bi = (index - self.num_refs()) as usize;
            let be = &a.boot_entries[bi];
            let size = a.get_boot_item_size(bi);
            if !test && out.is_none() {
                return Ok(());
            }
            cb.prepare(index, ask_mode)?;
            let pos = be.load_rba as u64 * BLOCK_SIZE as u64;
            let done = match out.as_deref_mut() {
                Some(w) => copy_range(stream.as_ref(), pos, size, Some(w), buf, &mut |d| cb.set_completed(base + d))?,
                None => available(stream_size, pos, size),
            };
            if done != size {
                op_res = OpResult::DataError;
            }
        }
        drop(out);
        cb.set_operation_result(index, op_res, false)
    }
}

fn add_string(s: &mut String, name: &str, p: &[u8]) {
    let mut i = p.iter().position(|&c| c == 0).unwrap_or(p.len());
    while i > 0 && p[i - 1] == b' ' {
        i -= 1;
    }
    if i != 0 {
        s.push_str(name);
        s.push_str(": ");
        s.push_str(&String::from_utf8_lossy(&p[..i]));
        s.push('\n');
    }
}

fn add_prop_size64(s: &mut String, name: &str, v: u64) {
    s.push_str(name);
    s.push_str(": ");
    s.push_str(&v.to_string());
    s.push('\n');
}

fn add_error_message(s: &mut String, m: &str) {
    if !s.is_empty() {
        s.push_str(". ");
    }
    s.push_str(m);
}

impl InArchive for IsoHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        self.archive.open(stream.clone(), Some(cb))?;
        self.stream = Some(stream);
        Ok(())
    }

    fn close(&mut self) {
        self.archive.clear();
        self.stream = None;
    }

    fn num_items(&self) -> u32 {
        (self.archive.refs.len() + self.archive.boot_entries.len()) as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        if index >= self.num_items() {
            return Err(SzError::InvalidArg("index".into()));
        }
        let a = &self.archive;
        if index >= self.num_refs() {
            return Ok(match prop {
                PropId::Path => PropValue::Str(self.item_path(index)),
                PropId::IsDir => PropValue::Bool(false),
                PropId::Size | PropId::PackSize => PropValue::U64(self.item_size(index)),
                _ => PropValue::Empty,
            });
        }
        let r = &a.refs[index as usize];
        let item = a.ref_item(r);
        Ok(match prop {
            PropId::Path => PropValue::Str(self.item_path(index)),
            PropId::SymLink => {
                if a.is_susp {
                    if let Some(mode) = item.get_px(a.susp_skip_size, PX_MODE) {
                        if mode & 0o170000 == 0o120000 {
                            if let Some(l) = item.get_sym_link(a.susp_skip_size) {
                                return Ok(PropValue::Str(String::from_utf8_lossy(&l).into_owned()));
                            }
                        }
                    }
                }
                PropValue::Empty
            }
            PropId::PosixAttrib => {
                if a.is_susp {
                    if let Some(v) = item.get_px(a.susp_skip_size, PX_MODE) {
                        return Ok(PropValue::U32(v));
                    }
                }
                PropValue::Empty
            }
            PropId::IsDir => PropValue::Bool(item.is_dir()),
            PropId::Size | PropId::PackSize => {
                if item.is_dir() {
                    PropValue::Empty
                } else {
                    PropValue::U64(r.total_size)
                }
            }
            PropId::MTime => item.date_time.get_file_time().into(),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        let a = &self.archive;
        if self.stream.is_some() {
            let vol = &a.vol_descs[a.main_vol_desc_index];
            match prop {
                PropId::Comment => {
                    let mut s = String::new();
                    add_string(&mut s, "System", &vol.system_id);
                    add_string(&mut s, "Volume", &vol.volume_id);
                    add_string(&mut s, "VolumeSet", &vol.volume_set_id);
                    add_string(&mut s, "Publisher", &vol.publisher_id);
                    add_string(&mut s, "Preparer", &vol.data_preparer_id);
                    add_string(&mut s, "Application", &vol.application_id);
                    add_string(&mut s, "Copyright", &vol.copyright_file_id);
                    add_string(&mut s, "Abstract", &vol.abstract_file_id);
                    add_string(&mut s, "Bib", &vol.bib_file_id);
                    add_prop_size64(&mut s, "VolumeSpaceSize", vol.get_volume_space_size_in_bytes());
                    add_prop_size64(&mut s, "VolumeSetSize", vol.volume_set_size as u64);
                    add_prop_size64(&mut s, "VolumeSequenceNumber", vol.volume_sequence_number as u64);
                    return Ok(PropValue::Str(s));
                }
                PropId::CTime => return Ok(vol.c_time.get_file_time().into()),
                PropId::MTime => return Ok(vol.m_time.get_file_time().into()),
                _ => {}
            }
        }
        Ok(match prop {
            PropId::PhySize => PropValue::U64(a.phy_size),
            PropId::ErrorFlags => {
                let mut v = 0u32;
                if !a.is_arc {
                    v |= error_flags::IS_NOT_ARC;
                }
                if a.unexpected_end {
                    v |= error_flags::UNEXPECTED_END;
                }
                if a.headers_error {
                    v |= error_flags::HEADERS_ERROR;
                }
                PropValue::U32(v)
            }
            PropId::Error => {
                let mut s = String::new();
                if a.incorrect_big_endian {
                    add_error_message(&mut s, "Incorrect big-endian headers");
                }
                if a.self_linked_dirs {
                    add_error_message(&mut s, "Self-linked directory");
                }
                if a.too_deep_dirs {
                    add_error_message(&mut s, "Too deep directory levels");
                }
                if a.too_big_metadata {
                    add_error_message(&mut s, "Too big headers");
                }
                if s.is_empty() { PropValue::Empty } else { PropValue::Str(s) }
            }
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        ARC_PROPS
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let all: Vec<u32>;
        let indices: &[u32] = match indices {
            Some(i) => i,
            None => {
                // allFilesMode: numItems = Refs.Size() (boot images only by explicit index)
                all = (0..self.num_refs()).collect();
                &all
            }
        };
        if indices.is_empty() {
            return Ok(());
        }
        if indices.iter().any(|&i| i >= self.num_items()) {
            return Err(SzError::InvalidArg("index".into()));
        }
        let unique = paths_unique(indices.iter().map(|&i| self.item_path(i)));
        let this = &*self;
        run_extract(indices, cb, unique, &|i| this.item_size(i), &|i, cb, base, buf| {
            this.extract_one(i, test, cb, base, buf)
        })
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        let a = &self.archive;
        let stream = match &self.stream {
            Some(s) => s.clone(),
            None => return Ok(None),
        };
        if index >= self.num_items() {
            return Err(SzError::InvalidArg("index".into()));
        }
        let (block_index, size) = if index < self.num_refs() {
            let r = a.refs[index as usize];
            let item = a.ref_item(&r);
            if item.is_dir() {
                return Ok(None);
            }
            if r.num_extents > 1 {
                let mut extents = Vec::new();
                let mut virt = 0u64;
                for e in 0..r.num_extents {
                    let item2 = a.ref_extent(&r, e);
                    if item2.size == 0 {
                        continue;
                    }
                    extents.push(SeekExtent { phy: item2.extent_location as u64 * BLOCK_SIZE as u64, virt });
                    virt += item2.size as u64;
                }
                if virt != r.total_size {
                    return Ok(None);
                }
                extents.push(SeekExtent { phy: 0, virt });
                return Ok(Some(Arc::new(ExtentsInStream::new(stream, extents))));
            }
            (item.extent_location, item.size as u64)
        } else {
            let bi = (index - self.num_refs()) as usize;
            (a.boot_entries[bi].load_rba, a.get_boot_item_size(bi))
        };
        Ok(Some(Arc::new(SubInStream::new(stream, block_index as u64 * BLOCK_SIZE as u64, size))))
    }
}
