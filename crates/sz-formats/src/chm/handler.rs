//! Port of 7z2606-src/CPP/7zip/Archive/Chm/ChmHandler.{h,cpp}.

use super::input::{BLOCK_SIZE, FilesDatabase, InArchive as ChmInArchive};
use crate::cab::item::utf8_to_unicode_escaped;
use crate::common::item_name_utils::replace_to_os_slashes_remove_tail_slash;
use std::io::Write;
use sz_core::error::error_flags;
use sz_core::{AskMode, ExtractCallback, InArchive, InStreamRef, OpResult, OpenCallback, PropId, PropValue, Result, SzError};
use sz_lzx::LzxDecoder;

pub const PROPS: [PropId; 4] = [PropId::Path, PropId::Size, PropId::Method, PropId::Block];

/// kpv_ErrorFlags_UnsupportedFeature
const ERROR_FLAGS_UNSUPPORTED_FEATURE: u32 = 1 << 8;

fn e_fail() -> SzError {
    SzError::Other("E_FAIL".into())
}

/// NArchive::NChm::CHandler (`help2` selects the Hxs variant).
pub struct ChmHandler {
    db: FilesDatabase,
    stream: Option<InStreamRef>,
    help2: bool,
    error_flags: u32,
}

impl ChmHandler {
    pub fn new(help2: bool) -> Self {
        ChmHandler { db: FilesDatabase { low_level: true, ..Default::default() }, stream: None, help2, error_flags: 0 }
    }

    fn num_items_impl(&self) -> usize {
        if self.db.new_format {
            1
        } else if self.db.low_level {
            self.db.items.len()
        } else {
            self.db.indices.len()
        }
    }

    /// CopyCoder over [pos, pos + size): returns the number of bytes copied.
    fn copy(&self, pos: u64, size: u64, out: Option<&mut Box<dyn Write + Send>>) -> Result<u64> {
        let stream = self.stream.as_ref().ok_or_else(e_fail)?;
        let mut buf = vec![0u8; size.min(1 << 20) as usize];
        let mut done = 0u64;
        let mut out = out;
        while done < size {
            let n = ((size - done) as usize).min(buf.len());
            let got = stream.read_at(pos + done, &mut buf[..n])?;
            if got == 0 {
                break;
            }
            if let Some(w) = out.as_mut() {
                w.write_all(&buf[..got])?;
            }
            done += got as u64;
        }
        Ok(done)
    }

    fn extract_low_level(&self, indices: &[u32], test_mode: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let db = &self.db;
        let mut total_size = 0u64;
        if db.new_format {
            total_size = db.new_format_string.len() as u64;
        } else {
            for &i in indices {
                total_size += db.items[i as usize].size;
            }
        }
        cb.set_total(total_size);
        let mut current_total_size = 0u64;
        for &index in indices {
            let mut current_item_size = 0u64;
            cb.set_completed(current_total_size)?;
            let ask_mode = if test_mode { AskMode::Test } else { AskMode::Extract };
            let mut real_out = cb.get_stream(index, ask_mode)?;
            if db.new_format {
                if index != 0 {
                    return Err(e_fail());
                }
                if !test_mode && real_out.is_none() {
                    continue;
                }
                if !test_mode {
                    real_out.as_mut().unwrap().write_all(&db.new_format_string)?;
                }
                drop(real_out);
                cb.set_operation_result(index, OpResult::Ok, false)?;
                continue;
            }
            let item = &db.items[index as usize];
            current_item_size = current_item_size.max(item.size);
            if !test_mode && real_out.is_none() {
                current_total_size += current_item_size;
                continue;
            }
            cb.prepare(index, ask_mode)?;
            if item.section != 0 {
                drop(real_out);
                cb.set_operation_result(index, OpResult::UnsupportedMethod, false)?;
                current_total_size += current_item_size;
                continue;
            }
            if test_mode {
                cb.set_operation_result(index, OpResult::Ok, false)?;
                current_total_size += current_item_size;
                continue;
            }
            let copied = self.copy(db.content_offset.wrapping_add(item.offset), item.size, real_out.as_mut())?;
            drop(real_out);
            cb.set_operation_result(index, if copied == item.size { OpResult::Ok } else { OpResult::DataError }, false)?;
            current_total_size += current_item_size;
        }
        Ok(())
    }

    fn extract_impl(&self, indices: Option<&[u32]>, test_mode: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let db = &self.db;
        let all: Vec<u32>;
        let indices: &[u32] = match indices {
            Some(i) => i,
            None => {
                all = (0..self.num_items_impl() as u32).collect();
                &all
            }
        };
        let num_items = indices.len();
        if num_items == 0 {
            return Ok(());
        }
        for &i in indices {
            if i as usize >= self.num_items_impl() {
                return Err(SzError::InvalidArg("index".into()));
            }
        }
        if db.low_level {
            return self.extract_low_level(indices, test_mode, cb);
        }

        let mut current_total_size = 0u64;
        let mut last_folder_index = u64::MAX;
        for &index in indices {
            let item = &db.items[db.indices[index as usize] as usize];
            let section_index = item.section;
            if item.is_dir() || item.size == 0 {
                continue;
            }
            if section_index == 0 {
                current_total_size += item.size;
                continue;
            }
            if section_index >= db.sections.len() as u64 {
                continue;
            }
            let section = &db.sections[section_index as usize];
            if section.is_lzx() {
                let lzx_info = &section.methods[0].lzx_info;
                let mut folder_index = db.get_folder(index);
                if last_folder_index == folder_index {
                    folder_index = folder_index.wrapping_add(1);
                }
                last_folder_index = db.get_last_folder(index);
                while folder_index <= last_folder_index {
                    current_total_size += lzx_info.get_folder_size();
                    folder_index += 1;
                }
            }
        }
        cb.set_total(current_total_size);

        let mut lzx_decoder: Option<Box<LzxDecoder>> = None;
        let mut out = ChmFolderOutStream::new(db, cb, test_mode);
        current_total_size = 0;
        let mut extract_statuses: Vec<bool> = Vec::new();
        let mut pack_buf: Vec<u8> = Vec::new();
        let stream = self.stream.as_ref().ok_or_else(e_fail)?;

        let mut i = 0usize;
        loop {
            cb.set_completed(current_total_size)?;
            if i >= num_items {
                break;
            }
            let mut index = indices[i];
            i += 1;
            let item = &db.items[db.indices[index as usize] as usize];
            let section_index = item.section;
            let ask_mode = if test_mode { AskMode::Test } else { AskMode::Extract };
            if item.is_dir() {
                let real_out = cb.get_stream(index, ask_mode)?;
                cb.prepare(index, ask_mode)?;
                drop(real_out);
                cb.set_operation_result(index, OpResult::Ok, false)?;
                continue;
            }

            if item.size == 0 || section_index == 0 {
                let mut real_out = cb.get_stream(index, ask_mode)?;
                if !test_mode && real_out.is_none() {
                    continue;
                }
                cb.prepare(index, ask_mode)?;
                let mut op_res = OpResult::Ok;
                if !test_mode && item.size != 0 {
                    let copied = self.copy(db.content_offset.wrapping_add(item.offset), item.size, real_out.as_mut())?;
                    if copied != item.size {
                        op_res = OpResult::DataError;
                    }
                }
                drop(real_out);
                cb.set_operation_result(index, op_res, false)?;
                current_total_size += item.size;
                continue;
            }

            if section_index >= db.sections.len() as u64 {
                // we must report error here;
                let real_out = cb.get_stream(index, ask_mode)?;
                if !test_mode && real_out.is_none() {
                    continue;
                }
                cb.prepare(index, ask_mode)?;
                drop(real_out);
                cb.set_operation_result(index, OpResult::HeadersError, false)?;
                continue;
            }

            let section = &db.sections[section_index as usize];
            if !section.is_lzx() {
                let real_out = cb.get_stream(index, ask_mode)?;
                if !test_mode && real_out.is_none() {
                    continue;
                }
                cb.prepare(index, ask_mode)?;
                drop(real_out);
                cb.set_operation_result(index, OpResult::UnsupportedMethod, false)?;
                continue;
            }

            let lzx_info = &section.methods[0].lzx_info;
            out.init();
            let lzx = lzx_decoder.get_or_insert_with(|| Box::new(LzxDecoder::new()));
            let mut folder_index = db.get_folder(index);
            let compressed_pos = db.content_offset.wrapping_add(section.offset);
            lzx.set_dict_bits_and_alloc(lzx_info.get_num_dict_bits())?;

            let mut last_item = item;
            extract_statuses.clear();
            extract_statuses.push(true);

            loop {
                cb.set_completed(current_total_size)?;
                let start_pos = lzx_info.get_folder_pos(folder_index);
                let mut finish_pos = last_item.offset.wrapping_add(last_item.size);
                let limit_folder_index = lzx_info.get_folder(finish_pos);
                last_folder_index = db.get_last_folder(index);
                let folder_size = lzx_info.get_folder_size();
                let mut unpack_size = folder_size;

                out.start_index = if extract_statuses.is_empty() { index + 1 } else { index };

                if limit_folder_index == folder_index {
                    while i < num_items {
                        let next_index = indices[i];
                        let next_item = &db.items[db.indices[next_index as usize] as usize];
                        if next_item.section != section_index {
                            break;
                        }
                        let next_folder_index = db.get_folder(next_index);
                        if next_folder_index != folder_index {
                            break;
                        }
                        index += 1;
                        while index < next_index {
                            extract_statuses.push(false);
                            index += 1;
                        }
                        extract_statuses.push(true);
                        index = next_index;
                        last_item = next_item;
                        if next_item.size != 0 {
                            finish_pos = next_item.offset.wrapping_add(next_item.size);
                        }
                        last_folder_index = db.get_last_folder(index);
                        i += 1;
                    }
                }

                unpack_size = finish_pos.wrapping_sub(start_pos).min(unpack_size);
                out.folder_size = folder_size;
                out.pos_in_folder = 0;
                out.pos_in_section = start_pos;
                out.extract_statuses = std::mem::take(&mut extract_statuses);
                out.num_files = out.extract_statuses.len() as u32;
                out.current_index = 0;

                // try { ... } catch (...) { FlushCorrupted(unPackSize) }
                let mut corrupted = false;
                {
                    let start_block = lzx_info.get_block_index_from_folder_index(folder_index);
                    let rt = &lzx_info.reset_table;
                    let num_blocks = rt.get_num_blocks(unpack_size) as u32;
                    for b in 0..num_blocks {
                        let completed_size = current_total_size + out.pos_in_section - start_pos;
                        cb.set_completed(completed_size)?;
                        let b_cur = start_block + b as u64;
                        if b_cur >= rt.reset_offsets.len() as u64 {
                            return Err(e_fail());
                        }
                        let offset = rt.reset_offsets[b_cur as usize];
                        let compressed_size = rt.get_compressed_size_of_block(b_cur).unwrap_or(0);
                        lzx.set_keep_history(b > 0);
                        let mut ok = false;
                        if compressed_size <= 1 << 30 {
                            let n = compressed_size as usize;
                            if pack_buf.len() < n {
                                pack_buf.resize(n, 0);
                            }
                            let got = stream.read_full_at(compressed_pos.wrapping_add(offset), &mut pack_buf[..n])?;
                            if got == n {
                                lzx.set_keep_history_for_next(true);
                                match lzx.code(&pack_buf[..n], BLOCK_SIZE) {
                                    Ok(()) => {
                                        out.write_all(lzx.unpack_data())?;
                                        ok = true;
                                    }
                                    Err(SzError::Data(_)) | Err(SzError::UnexpectedEnd) => {}
                                    Err(e) => return Err(e),
                                }
                            }
                        }
                        if !ok {
                            corrupted = true;
                            break;
                        }
                    }
                }
                if corrupted {
                    out.flush_corrupted(unpack_size)?;
                }
                extract_statuses = std::mem::take(&mut out.extract_statuses);

                current_total_size += folder_size;
                if folder_index == last_folder_index {
                    break;
                }
                extract_statuses.clear();
                folder_index = folder_index.wrapping_add(1);
            }
        }
        Ok(())
    }
}

/// CChmFolderOutStream.
struct ChmFolderOutStream<'a> {
    test_mode: bool,
    is_ok: bool,
    file_is_open: bool,
    db: &'a FilesDatabase,
    cb: &'a dyn ExtractCallback,
    real_out: Option<Box<dyn Write + Send>>,
    open_index: u32,
    remain_file_size: u64,
    folder_size: u64,
    pos_in_folder: u64,
    pos_in_section: u64,
    extract_statuses: Vec<bool>,
    start_index: u32,
    current_index: u32,
    num_files: u32,
}

impl<'a> ChmFolderOutStream<'a> {
    fn new(db: &'a FilesDatabase, cb: &'a dyn ExtractCallback, test_mode: bool) -> Self {
        ChmFolderOutStream {
            test_mode,
            is_ok: true,
            file_is_open: false,
            db,
            cb,
            real_out: None,
            open_index: 0,
            remain_file_size: 0,
            folder_size: 0,
            pos_in_folder: 0,
            pos_in_section: 0,
            extract_statuses: Vec::new(),
            start_index: 0,
            current_index: 0,
            num_files: 0,
        }
    }

    fn init(&mut self) {
        self.current_index = 0;
        self.file_is_open = false;
    }

    fn open_file(&mut self) -> Result<()> {
        let mut ask_mode = if self.extract_statuses[self.current_index as usize] {
            if self.test_mode { AskMode::Test } else { AskMode::Extract }
        } else {
            AskMode::Skip
        };
        self.real_out = None;
        let idx = self.start_index + self.current_index;
        self.open_index = idx;
        self.real_out = self.cb.get_stream(idx, ask_mode)?;
        if self.real_out.is_none() && !self.test_mode {
            ask_mode = AskMode::Skip;
        }
        self.cb.prepare(idx, ask_mode)
    }

    fn write_empty_files(&mut self) -> Result<()> {
        if self.file_is_open {
            return Ok(());
        }
        while self.current_index < self.num_files {
            let file_size = self.db.get_file_size(self.start_index + self.current_index);
            if file_size != 0 {
                return Ok(());
            }
            let result = self.open_file();
            self.real_out = None;
            result?;
            self.cb.set_operation_result(self.open_index, OpResult::Ok, false)?;
            self.current_index += 1;
        }
        Ok(())
    }

    /// Write2 (WritePart).
    fn write2(&mut self, mut data: &[u8], is_ok: bool) -> Result<usize> {
        let mut size = data.len() as u32;
        let mut real_processed = 0u32;
        while size != 0 {
            if self.file_is_open {
                let num_bytes_to_write = self.remain_file_size.min(size as u64) as u32;
                let mut res: Result<()> = Ok(());
                if num_bytes_to_write > 0 {
                    if !is_ok {
                        self.is_ok = false;
                    }
                    if let Some(w) = self.real_out.as_mut() {
                        res = w.write_all(&data[..num_bytes_to_write as usize]).map_err(SzError::from);
                    }
                }
                real_processed += num_bytes_to_write;
                data = &data[num_bytes_to_write as usize..];
                size -= num_bytes_to_write;
                self.remain_file_size -= num_bytes_to_write as u64;
                self.pos_in_section += num_bytes_to_write as u64;
                self.pos_in_folder += num_bytes_to_write as u64;
                res?;
                if self.remain_file_size == 0 {
                    self.real_out = None;
                    self.cb.set_operation_result(self.open_index, if self.is_ok { OpResult::Ok } else { OpResult::DataError }, false)?;
                    self.file_is_open = false;
                }
                if real_processed > 0 {
                    break; // with this break this function works as write part
                }
            } else {
                if self.current_index >= self.num_files {
                    real_processed += size;
                    return Ok(real_processed as usize);
                }
                let full_index = self.start_index + self.current_index;
                self.remain_file_size = self.db.get_file_size(full_index);
                let file_offset = self.db.get_file_offset(full_index);
                if file_offset < self.pos_in_section {
                    return Err(e_fail());
                }
                if file_offset > self.pos_in_section {
                    let num_bytes_to_write = (file_offset - self.pos_in_section).min(size as u64) as u32;
                    real_processed += num_bytes_to_write;
                    data = &data[num_bytes_to_write as usize..];
                    size -= num_bytes_to_write;
                    self.pos_in_section += num_bytes_to_write as u64;
                    self.pos_in_folder += num_bytes_to_write as u64;
                }
                if file_offset == self.pos_in_section {
                    self.open_file()?;
                    self.file_is_open = true;
                    self.current_index += 1;
                    self.is_ok = true;
                }
            }
        }
        self.write_empty_files()?;
        Ok(real_processed as usize)
    }

    fn write_all(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            let n = self.write2(data, true)?;
            if n == 0 {
                return Err(e_fail());
            }
            data = &data[n..];
        }
        Ok(())
    }

    fn flush_corrupted(&mut self, mut max_size: u64) -> Result<()> {
        const BUFFER_SIZE: usize = 1 << 10;
        let buffer = [0u8; BUFFER_SIZE];
        if max_size > self.folder_size {
            max_size = self.folder_size;
        }
        while self.pos_in_folder < max_size {
            let size = (max_size - self.pos_in_folder).min(BUFFER_SIZE as u64) as usize;
            let n = self.write2(&buffer[..size], false)?;
            if n == 0 {
                return Ok(());
            }
        }
        Ok(())
    }
}

impl InArchive for ChmHandler {
    fn open(&mut self, stream: InStreamRef, max_check_start: Option<u64>, _cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        let mut archive = ChmInArchive::new(self.help2);
        let res = archive.open(&stream, max_check_start, &mut self.db);
        if !archive.is_arc {
            self.error_flags |= error_flags::IS_NOT_ARC;
        }
        if archive.headers_error {
            self.error_flags |= error_flags::HEADERS_ERROR;
        }
        if archive.unexpected_end {
            self.error_flags |= error_flags::UNEXPECTED_END;
        }
        if archive.unsupported_feature {
            self.error_flags |= ERROR_FLAGS_UNSUPPORTED_FEATURE;
        }
        match res {
            Ok(true) => {
                self.stream = Some(stream);
                Ok(())
            }
            Ok(false) => {
                self.db.clear();
                Err(SzError::NotArchive)
            }
            Err(e) => {
                self.db.clear();
                Err(e)
            }
        }
    }

    fn close(&mut self) {
        self.error_flags = 0;
        self.db.clear();
        self.stream = None;
    }

    fn num_items(&self) -> u32 {
        self.num_items_impl() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        if index as usize >= self.num_items_impl() {
            return Err(SzError::InvalidArg("index".into()));
        }
        let db = &self.db;
        if db.new_format {
            return Ok(match prop {
                PropId::Size => PropValue::U64(db.new_format_string.len() as u64),
                _ => PropValue::Empty,
            });
        }
        let entry_index = if db.low_level { index as usize } else { db.indices[index as usize] as usize };
        let item = &db.items[entry_index];
        Ok(match prop {
            PropId::Path => {
                let mut us = utf8_to_unicode_escaped(&item.name);
                if !db.low_level && us.chars().count() > 1 && us.starts_with('/') {
                    us.remove(0);
                }
                replace_to_os_slashes_remove_tail_slash(&mut us, false);
                PropValue::Str(us)
            }
            PropId::IsDir => PropValue::Bool(item.is_dir()),
            PropId::Size => PropValue::U64(item.size),
            PropId::Method => {
                if item.is_dir() {
                    PropValue::Empty
                } else if item.section == 0 {
                    PropValue::Str("Copy".into())
                } else if item.section < db.sections.len() as u64 {
                    PropValue::Str(db.sections[item.section as usize].get_method_name())
                } else {
                    PropValue::Empty
                }
            }
            PropId::Block => {
                if db.low_level {
                    PropValue::U64(item.section)
                } else if item.section != 0 && item.section < db.sections.len() as u64 {
                    PropValue::U64(db.get_folder(index))
                } else {
                    PropValue::Empty
                }
            }
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::Offset => PropValue::U64(self.db.start_position),
            PropId::PhySize => PropValue::U64(self.db.phy_size),
            PropId::ErrorFlags => PropValue::U32(self.error_flags),
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        &PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        &[]
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        self.extract_impl(indices, test, cb)
    }
}
