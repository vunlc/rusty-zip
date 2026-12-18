//! Port of 7z2606-src/CPP/7zip/Archive/Udf/UdfHandler.{h,cpp}.

use super::input::{InArchive as UdfIn, Item, UdfTime};
use crate::iso::extents::{ExtentsInStream, SeekExtent, copy_range, paths_unique, run_extract, seconds_since_1601};
use std::sync::Arc;
use sz_core::error::error_flags;
use sz_core::stream::MemInStream;
use sz_core::time::{FileTime, prec};
use sz_core::{AskMode, ExtractCallback, InArchive, InStreamRef, OpResult, OpenCallback, PropId, PropValue, Result, SzError};

/// UdfTimeToFileTime.
fn udf_time_to_file_time(t: &UdfTime) -> PropValue {
    let d = &t.data;
    let Some(mut num_secs) = seconds_since_1601(t.get_year(), d[4] as u32, d[5] as u32, d[6] as u32, d[7] as u32, d[8] as u32) else {
        return PropValue::Empty;
    };
    if t.is_local() {
        num_secs = (num_secs as i64 - (t.get_minutes_offset() as i64) * 60) as u64;
    }
    let (m0, m1, m2) = (d[9] as u64, d[10] as u64, d[11] as u64);
    let mut num_digits = 0u8;
    let mut v = num_secs.wrapping_mul(10_000_000);
    if m0 < 100 && m1 < 100 && m2 < 100 {
        v += m0 * 100_000 + m1 * 1000 + m2 * 10;
        num_digits = 6;
    }
    PropValue::Time(FileTime::with_prec(v, prec::BASE + num_digits))
}

const PROPS: &[PropId] = &[
    PropId::Path,
    PropId::IsDir,
    PropId::Size,
    PropId::PackSize,
    PropId::MTime,
    PropId::ATime,
    PropId::CTime,
    PropId::ChangeTime,
    PropId::Links,
];

const ARC_PROPS: &[PropId] = &[PropId::UnpackVer, PropId::ClusterSize, PropId::SectorSize, PropId::CTime, PropId::MTime, PropId::Comment];

/// CRef2.
#[derive(Debug, Clone, Copy)]
struct Ref2 {
    vol: usize,
    fs: usize,
    r: usize,
}

/// NArchive::NUdf::CHandler.
#[derive(Default)]
pub struct UdfHandler {
    refs2: Vec<Ref2>,
    in_stream: Option<InStreamRef>,
    archive: UdfIn,
}

/// Result of GetStream: E_NOTIMPL / S_FALSE / stream.
enum ItemStream {
    NotImpl,
    False,
    Inline(Vec<u8>),
    Extents(ExtentsInStream),
}

impl UdfHandler {
    pub fn new() -> Self {
        Self::default()
    }

    fn item(&self, index: u32) -> &Item {
        let r2 = self.refs2[index as usize];
        let r = &self.archive.log_vols[r2.vol].file_sets[r2.fs].refs[r2.r];
        let file = &self.archive.files[r.file_index as usize];
        &self.archive.items[file.item_index as usize]
    }

    fn item_path(&self, index: u32) -> String {
        let r2 = self.refs2[index as usize];
        let a = &self.archive;
        a.get_item_path(r2.vol, r2.fs, r2.r, a.log_vols.len() > 1, a.log_vols[r2.vol].file_sets.len() > 1)
    }

    fn unpack_size(&self, index: u32) -> u64 {
        let item = self.item(index);
        if item.is_dir() { 0 } else { item.size }
    }

    /// CHandler::GetStream.
    fn get_stream(&self, index: u32) -> ItemStream {
        let r2 = self.refs2[index as usize];
        let item = self.item(index);
        let a = &self.archive;
        let mut size = item.size;
        if !item.is_rec_and_alloc() || !item.check_chunk_sizes() || !a.check_item_extents(r2.vol, item) {
            return ItemStream::NotImpl;
        }
        if item.is_inline {
            return ItemStream::Inline(item.inline_data.clone());
        }
        let Some(stream) = self.in_stream.clone() else { return ItemStream::False };
        let mut extents = Vec::with_capacity(item.extents.len() + 1);
        let mut virt = 0u64;
        for e in &item.extents {
            let len = e.get_len();
            if len == 0 {
                continue;
            }
            if size < len as u64 {
                return ItemStream::False;
            }
            extents.push(SeekExtent { phy: a.block_offset(r2.vol, e.partition_ref, e.pos), virt });
            virt += len as u64;
            size -= len as u64;
        }
        if size != 0 {
            return ItemStream::False;
        }
        extents.push(SeekExtent { phy: 0, virt });
        ItemStream::Extents(ExtentsInStream::new(stream, extents))
    }

    fn extract_one(&self, index: u32, test: bool, cb: &dyn ExtractCallback, base: u64, buf: &mut Vec<u8>) -> Result<()> {
        let ask_mode = if test { AskMode::Test } else { AskMode::Extract };
        let mut out = cb.get_stream(index, ask_mode)?;
        let item = self.item(index);
        if item.is_dir() {
            cb.prepare(index, ask_mode)?;
            drop(out);
            return cb.set_operation_result(index, OpResult::Ok, false);
        }
        if !test && out.is_none() {
            return Ok(());
        }
        cb.prepare(index, ask_mode)?;
        let size = item.size;
        let op_res = match self.get_stream(index) {
            ItemStream::NotImpl => OpResult::UnsupportedMethod,
            ItemStream::False => OpResult::DataError,
            ItemStream::Inline(d) => {
                let done = match out.as_deref_mut() {
                    Some(w) => {
                        let n = (d.len() as u64).min(size) as usize;
                        w.write_all(&d[..n])?;
                        cb.set_completed(base + n as u64)?;
                        n as u64
                    }
                    None => (d.len() as u64).min(size),
                };
                if done == size { OpResult::Ok } else { OpResult::DataError }
            }
            ItemStream::Extents(es) => {
                let done = match out.as_deref_mut() {
                    Some(w) => copy_range(&es, 0, size, Some(w), buf, &mut |d| cb.set_completed(base + d))?,
                    // test mode: only the end of the image can make data unavailable
                    None => es.readable_prefix()?.min(size),
                };
                if done == size { OpResult::Ok } else { OpResult::DataError }
            }
        };
        drop(out);
        cb.set_operation_result(index, op_res, false)
    }
}

impl InArchive for UdfHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        self.archive.open(stream.clone(), Some(cb))?;
        let show_vol_name = self.archive.log_vols.len() > 1;
        for (vi, vol) in self.archive.log_vols.iter().enumerate() {
            let show_fs_name = vol.file_sets.len() > 1;
            for (fsi, fs) in vol.file_sets.iter().enumerate() {
                let start = if show_vol_name || show_fs_name { 0 } else { 1 };
                for i in start..fs.refs.len() {
                    self.refs2.push(Ref2 { vol: vi, fs: fsi, r: i });
                }
            }
        }
        self.in_stream = Some(stream);
        Ok(())
    }

    fn close(&mut self) {
        self.in_stream = None;
        self.archive.clear();
        self.refs2.clear();
    }

    fn num_items(&self) -> u32 {
        self.refs2.len() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        if index >= self.num_items() {
            return Err(SzError::InvalidArg("index".into()));
        }
        let r2 = self.refs2[index as usize];
        let vol = &self.archive.log_vols[r2.vol];
        let item = self.item(index);
        Ok(match prop {
            PropId::Path => PropValue::Str(self.item_path(index)),
            PropId::IsDir => PropValue::Bool(item.is_dir()),
            PropId::Size => {
                if item.is_dir() {
                    PropValue::Empty
                } else {
                    PropValue::U64(item.size)
                }
            }
            PropId::PackSize => {
                if item.is_dir() {
                    PropValue::Empty
                } else {
                    PropValue::U64(item.num_log_block_recorded.wrapping_mul(vol.block_size as u64))
                }
            }
            PropId::MTime => udf_time_to_file_time(&item.m_time),
            PropId::ATime => udf_time_to_file_time(&item.a_time),
            PropId::CTime => {
                if item.is_extended {
                    udf_time_to_file_time(&item.create_time)
                } else {
                    PropValue::Empty
                }
            }
            PropId::ChangeTime => udf_time_to_file_time(&item.attrib_time),
            PropId::Links => PropValue::U32(item.file_link_count as u32),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        let a = &self.archive;
        Ok(match prop {
            PropId::PhySize => PropValue::U64(a.phy_size),
            PropId::UnpackVer => {
                if a.log_vols.len() == 1 {
                    let mut s = String::new();
                    a.log_vols[0].domain_id.add_udf_version_to(&mut s);
                    if s.is_empty() { PropValue::Empty } else { PropValue::Str(s) }
                } else {
                    PropValue::Empty
                }
            }
            PropId::Comment => {
                let c = a.get_comment();
                if c.is_empty() { PropValue::Empty } else { PropValue::Str(c) }
            }
            PropId::ClusterSize => {
                if let Some(v0) = a.log_vols.first() {
                    if a.log_vols.iter().all(|v| v.block_size == v0.block_size) { PropValue::U32(v0.block_size) } else { PropValue::Empty }
                } else {
                    PropValue::Empty
                }
            }
            PropId::SectorSize => PropValue::U32(1u32 << a.sec_log_size),
            PropId::CTime => {
                if a.log_vols.len() == 1 && !a.log_vols[0].file_sets.is_empty() {
                    udf_time_to_file_time(&a.log_vols[0].file_sets[0].recording_time)
                } else {
                    PropValue::Empty
                }
            }
            PropId::MTime => {
                if a.prime_vols.len() == 1 {
                    udf_time_to_file_time(&a.prime_vols[0].recording_time)
                } else {
                    PropValue::Empty
                }
            }
            PropId::ErrorFlags => {
                let mut v = 0u32;
                if !a.is_arc {
                    v |= error_flags::IS_NOT_ARC;
                }
                if a.unsupported {
                    v |= error_flags::UNSUPPORTED_FEATURE;
                }
                if a.unexpected_end {
                    v |= error_flags::UNEXPECTED_END;
                }
                if a.no_end_anchor {
                    v |= error_flags::HEADERS_ERROR;
                }
                PropValue::U32(v)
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
                all = (0..self.num_items()).collect();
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
        run_extract(indices, cb, unique, &|i| this.unpack_size(i), &|i, cb, base, buf| this.extract_one(i, test, cb, base, buf))
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        if index >= self.num_items() {
            return Err(SzError::InvalidArg("index".into()));
        }
        if self.item(index).is_dir() {
            return Ok(None);
        }
        Ok(match self.get_stream(index) {
            ItemStream::Inline(d) => Some(Arc::new(MemInStream::new(d))),
            ItemStream::Extents(es) => Some(Arc::new(es)),
            ItemStream::NotImpl => return Err(SzError::Unsupported(String::new())),
            ItemStream::False => None,
        })
    }
}
