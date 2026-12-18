//! Port of 7z2606-src/CPP/7zip/Archive/Cab/CabHandler.{h,cpp}.

use super::block_in_stream::BlockPackData;
use super::header::method;
use super::input::{DatabaseEx, InArchive as CabInArchive, MvDatabaseEx};
use super::item::{utf8_to_unicode_escaped, NUM_METHODS_MAX};
use crate::common::item_name_utils::win_path_to_os_path;
use std::io::Write;
use sz_core::error::error_flags;
use sz_core::{
    AskMode, Decoder, ExtractCallback, FileTime, InArchive, InStreamRef, OpResult, OpenCallback, PropId, PropValue,
    Result, SzError,
};
use sz_deflate::DeflateDecoder;
use sz_lzx::{LzxDecoder, QuantumDecoder};

pub const PROPS: [PropId; 6] =
    [PropId::Path, PropId::Size, PropId::MTime, PropId::Attrib, PropId::Method, PropId::Block];

pub const ARC_PROPS: [PropId; 6] = [
    PropId::TotalPhySize,
    PropId::Method,
    PropId::NumBlocks,
    PropId::NumVolumes,
    PropId::VolumeIndex,
    PropId::Id,
];

const METHODS: [&str; 4] = ["None", "MSZip", "Quantum", "LZX"];

fn set_method_name(method: u32, param: u32) -> String {
    if (method as usize) < METHODS.len() {
        let mut s = METHODS[method as usize].to_string();
        if method < method::QUANTUM as u32 {
            return s;
        }
        s.push(':');
        s.push_str(&param.to_string());
        return s;
    }
    method.to_string()
}

fn e_fail() -> SzError {
    SzError::Other("E_FAIL".into())
}

/// NArchive::NCab::CHandler.
#[derive(Default)]
pub struct CabHandler {
    db: MvDatabaseEx,
    error_message: String,
    is_arc: bool,
    error_in_headers: bool,
    unexpected_end: bool,
    phy_size: u64,
    offset: u64,
}

impl CabHandler {
    pub fn new() -> Self {
        Self::default()
    }

    fn open_impl(&mut self, in_stream: InStreamRef, cb: &dyn OpenCallback) -> Result<bool> {
        let mut archive = CabInArchive::default();
        let mut next_stream = Some(in_stream);
        let mut prev_checked = false;
        let mut start_vol_name: Option<String>;
        let mut start_vol_name_was_requested = false;
        let mut num_items: u64 = 0;
        let mut num_temp_volumes: usize = 0;
        let volumes = &mut self.db.volumes;

        while let Some(stream) = next_stream.take() {
            let mut db = DatabaseEx::new(stream);
            let mut res = archive.open(&mut db)?;
            self.error_in_headers |= archive.header_error;
            self.error_in_headers |= archive.error_in_names;
            self.unexpected_end |= archive.unexpected_end;

            if res && !volumes.is_empty() {
                let last_arc = &volumes.last().unwrap().arc_info;
                let cab_number = db.arc_info.cabinet_number;
                if last_arc.set_id != db.arc_info.set_id {
                    res = false;
                } else if prev_checked {
                    if cab_number != last_arc.cabinet_number.wrapping_add(1) {
                        res = false;
                    }
                } else if cab_number >= last_arc.cabinet_number {
                    res = false;
                } else if num_temp_volumes != 0 {
                    let prev_arc = &volumes[num_temp_volumes - 1].arc_info;
                    if cab_number != prev_arc.cabinet_number.wrapping_add(1) {
                        res = false;
                    }
                }
            }

            if archive.is_arc || res {
                self.is_arc = true;
                if volumes.is_empty() {
                    self.offset = db.start_position;
                    self.phy_size = db.arc_info.size as u64;
                }
            }

            if res {
                num_items += db.items.len() as u64;
                let at = if prev_checked { volumes.len() } else { num_temp_volumes };
                volumes.insert(at, db);
                if !prev_checked && volumes.len() > 1 {
                    num_temp_volumes += 1;
                    if volumes[num_temp_volumes - 1].arc_info.cabinet_number.wrapping_add(1)
                        == volumes[num_temp_volumes].arc_info.cabinet_number
                    {
                        num_temp_volumes = 0;
                    }
                }
            } else {
                if volumes.is_empty() {
                    return Ok(false);
                }
                if prev_checked {
                    break;
                }
                prev_checked = true;
                if num_temp_volumes != 0 {
                    volumes.drain(..num_temp_volumes);
                    num_temp_volumes = 0;
                }
            }

            cb.set_completed(num_items)?;

            loop {
                let mut other_arc: Option<Vec<u8>> = None;
                if !prev_checked {
                    if num_temp_volumes == 0 {
                        let ai = &volumes[0].arc_info;
                        if ai.is_there_prev() {
                            other_arc = Some(ai.prev_arc.file_name.clone());
                        } else {
                            prev_checked = true;
                        }
                    } else {
                        let ai = &volumes[num_temp_volumes - 1].arc_info;
                        if ai.is_there_next() {
                            other_arc = Some(ai.next_arc.file_name.clone());
                        } else {
                            prev_checked = true;
                            volumes.drain(..num_temp_volumes);
                            num_temp_volumes = 0;
                        }
                    }
                }
                if other_arc.is_none() {
                    let ai = &volumes.last().unwrap().arc_info;
                    if ai.is_there_next() {
                        other_arc = Some(ai.next_arc.file_name.clone());
                    }
                }
                let Some(other_arc) = other_arc else { break };
                let full_name = utf8_to_unicode_escaped(&other_arc);

                if !start_vol_name_was_requested {
                    // some "bad" cab example can contain the link to itself.
                    start_vol_name_was_requested = true;
                    start_vol_name = cb.archive_name().map(|n| {
                        // kpidName of the volume callback is the file name without the directory
                        match n.rfind('/') {
                            Some(p) => n[p + 1..].to_string(),
                            None => n,
                        }
                    });
                    if start_vol_name.as_deref() == Some(full_name.as_str()) {
                        break;
                    }
                }

                if let Some(s) = cb.volume_stream(&full_name) {
                    next_stream = Some(s);
                    break;
                }
                if !self.error_message.is_empty() {
                    self.error_message.push('\n');
                }
                self.error_message.push_str("Can't open volume: ");
                self.error_message.push_str(&full_name);
                if prev_checked {
                    break;
                }
                prev_checked = true;
                if num_temp_volumes != 0 {
                    volumes.drain(..num_temp_volumes);
                    num_temp_volumes = 0;
                }
            }
        }

        if num_temp_volumes != 0 {
            volumes.drain(..num_temp_volumes);
        }
        if volumes.is_empty() {
            return Ok(false);
        }
        Ok(self.db.fill_sort_shrink_and_check())
    }

    fn extract_impl(&self, indices: Option<&[u32]>, test_mode: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let db = &self.db;
        let all: Vec<u32>;
        let indices: &[u32] = match indices {
            Some(i) => i,
            None => {
                all = (0..db.items.len() as u32).collect();
                &all
            }
        };
        let num_items = indices.len();
        if num_items == 0 {
            return Ok(());
        }
        for &i in indices {
            if i as usize >= db.items.len() {
                return Err(SzError::InvalidArg("index".into()));
            }
        }
        let mut total_unpacked: u64 = 0;
        {
            let mut last_folder = -2i32;
            let mut last_folder_size = 0u64;
            for &index in indices {
                let mvi = &db.items[index as usize];
                let item = db.item(mvi);
                let folder_index = db.get_global_folder_index(mvi);
                if folder_index != last_folder {
                    total_unpacked += last_folder_size;
                }
                last_folder = folder_index;
                last_folder_size = item.get_end_offset();
            }
            total_unpacked += last_folder_size;
        }
        cb.set_total(total_unpacked);

        let mut deflate_decoder: Option<DeflateDecoder> = None;
        let mut lzx_decoder: Option<Box<LzxDecoder>> = None;
        let mut quantum_decoder: Option<Box<QuantumDecoder>> = None;
        let mut block_pack_data = BlockPackData::new();
        let mut extract_statuses: Vec<bool> = Vec::new();
        let mut deflate_out: Vec<u8> = Vec::with_capacity(1 << 15);

        total_unpacked = 0;
        let mut total_packed: u64 = 0;
        let mut lps_out: u64;
        let mut lps_in: u64;
        let mut i = 0usize;
        loop {
            lps_out = total_unpacked;
            lps_in = total_packed;
            cb.set_completed(lps_out)?;
            if i >= num_items {
                break;
            }
            let index = indices[i];
            i += 1;
            let mvi = db.items[index as usize];
            let vdb = &db.volumes[mvi.volume_index as usize];
            let item = &vdb.items[mvi.item_index as usize];
            let folder_index = db.get_global_folder_index(&mvi);

            if folder_index < 0 {
                // If we need previous archive
                let ask_mode = if test_mode { AskMode::Test } else { AskMode::Extract };
                {
                    let _real_out = cb.get_stream(index, ask_mode)?;
                    cb.prepare(index, ask_mode)?;
                }
                cb.set_operation_result(index, OpResult::Unavailable, false)?;
                continue;
            }
            if folder_index as usize >= db.folder_start_file_index.len() {
                return Err(e_fail());
            }
            let start_index2 = db.folder_start_file_index[folder_index as usize];
            let mut start_index = start_index2;
            extract_statuses.clear();
            while start_index < index {
                extract_statuses.push(false);
                start_index += 1;
            }
            extract_statuses.push(true);
            start_index += 1;
            let mut cur_unpack = item.get_end_offset();

            while i < num_items {
                let index_next = indices[i];
                let mvi2 = &db.items[index_next as usize];
                let item2 = db.item(mvi2);
                let new_folder_index = db.get_global_folder_index(mvi2);
                if new_folder_index != folder_index {
                    break;
                }
                while start_index < index_next {
                    extract_statuses.push(false);
                    start_index += 1;
                }
                extract_statuses.push(true);
                start_index += 1;
                cur_unpack = item2.get_end_offset();
                i += 1;
            }

            let folder_index2 = item.get_folder_index(vdb.folders.len());
            if folder_index2 >= vdb.folders.len() {
                return Err(e_fail());
            }
            let folder = vdb.folders[folder_index2];

            let mut out = FolderOutStream::new(db, &extract_statuses, start_index2, cur_unpack, cb, test_mode);

            let mut unsupported = false;
            match folder.get_method() {
                method::NONE => {}
                method::MS_ZIP => {
                    deflate_decoder.get_or_insert_with(|| DeflateDecoder::new(false));
                }
                method::LZX => {
                    let d = lzx_decoder.get_or_insert_with(|| Box::new(LzxDecoder::new()));
                    match d.set_dict_bits_and_alloc(folder.method_minor as u32) {
                        Ok(()) => {}
                        Err(SzError::InvalidArg(_)) | Err(SzError::Unsupported(_)) => unsupported = true,
                        Err(e) => return Err(e),
                    }
                }
                method::QUANTUM => {
                    let d = quantum_decoder.get_or_insert_with(|| Box::new(QuantumDecoder::new()));
                    match d.set_params_and_init(folder.method_minor as u32) {
                        Ok(()) => {}
                        Err(SzError::InvalidArg(_)) | Err(SzError::Unsupported(_)) => unsupported = true,
                        Err(e) => return Err(e),
                    }
                }
                _ => unsupported = true,
            }

            if unsupported {
                out.unsupported()?;
            } else {
                let mut vol_index = mvi.volume_index as usize;
                let mut loc_folder_index = folder_index2;
                let mut keep_history = false;
                let mut keep_input_buffer = false;
                let mut there_was_not_aligned_chunk = false;
                let mut ok = true; // res == S_OK
                let mut bl: u32 = 0;
                let mut in_pos: u64 = 0;

                while out.need_more_write() {
                    if vol_index >= db.volumes.len() {
                        ok = false;
                        break;
                    }
                    let db2 = &db.volumes[vol_index];
                    if loc_folder_index >= db2.folders.len() {
                        ok = false;
                        break;
                    }
                    let folder2 = db2.folders[loc_folder_index];
                    if bl == 0 {
                        in_pos = db2.start_position + folder2.data_start as u64;
                    }
                    if bl >= folder2.num_data_blocks as u32 {
                        // Some big CAB archives from MS contain more than 0xFFFF CFDATA blocks in
                        // a folder. 15.00: we ignore such error, if archive is not multi-volume.
                        bl = u32::MAX;
                        if db.volumes.len() > 1 {
                            vol_index += 1;
                            loc_folder_index = 0;
                            bl = 0;
                            continue;
                        }
                    } else {
                        bl += 1;
                    }

                    if !keep_input_buffer {
                        block_pack_data.init_for_new_block();
                    }
                    let Some((pack_size, unpack_size)) = block_pack_data.read(
                        db2.stream.as_ref(),
                        &mut in_pos,
                        db2.arc_info.get_data_block_reserve_size(),
                    )?
                    else {
                        ok = false;
                        break;
                    };
                    // if folder is Continued_To_Next volume, then (unpackSize == 0) in last chunk
                    // of volume, but (packSize != 0)
                    keep_input_buffer = unpack_size == 0;
                    if keep_input_buffer {
                        continue;
                    }

                    let total_unpacked2 = total_unpacked + out.get_pos_in_folder();
                    total_packed += pack_size as u64;
                    if total_unpacked2 - lps_out >= (1 << 26) || total_packed - lps_in >= (1 << 24) {
                        lps_out = total_unpacked2;
                        lps_in = total_packed;
                        cb.set_completed(lps_out)?;
                    }

                    const BLOCK_SIZE_MAX: u32 = 1 << 15;
                    if unpack_size != BLOCK_SIZE_MAX {
                        if unpack_size > BLOCK_SIZE_MAX || there_was_not_aligned_chunk {
                            ok = false;
                            break;
                        }
                        there_was_not_aligned_chunk = true;
                    }

                    let pack_data = block_pack_data.data();
                    let pack_size_chunk = pack_data.len() as u32;

                    let res: Result<bool> = if !folder2.is_method_equal_to(&folder) {
                        Ok(false)
                    } else {
                        match folder.get_method() {
                            method::NONE => {
                                if unpack_size != pack_size_chunk {
                                    Ok(false)
                                } else {
                                    out.write_all(Some(pack_data)).map(|_| true)
                                }
                            }
                            method::MS_ZIP => {
                                // v24.00: we check 2-bytes MSZIP signature only when block was
                                // constructed from all volumes.
                                if unpack_size > (1 << 15) + 12
                                    || pack_size_chunk < 2
                                    || u16::from_le_bytes([pack_data[0], pack_data[1]]) != 0x4b43
                                {
                                    Ok(false)
                                } else {
                                    let d = deflate_decoder.as_mut().unwrap();
                                    let input = &pack_data[2..];
                                    d.set_keep_history(keep_history);
                                    d.set_need_finish_input(true);
                                    deflate_out.clear();
                                    let mut rd: &[u8] = input;
                                    let r = d.decode(&mut rd, &mut deflate_out, Some(unpack_size as u64), None);
                                    let w = out.write_all(Some(&deflate_out));
                                    match r {
                                        Ok(()) => {
                                            w?;
                                            Ok(d.is_finished()
                                                && d.is_final_block()
                                                && d.in_processed() == Some(input.len() as u64))
                                        }
                                        Err(SzError::Data(_)) | Err(SzError::UnexpectedEnd) => {
                                            w?;
                                            Ok(false)
                                        }
                                        Err(e) => Err(e),
                                    }
                                }
                            }
                            method::LZX => {
                                let d = lzx_decoder.as_mut().unwrap();
                                d.set_keep_history(keep_history);
                                d.set_keep_history_for_next(true);
                                match d.code(pack_data, unpack_size) {
                                    Ok(()) => out.write_all(Some(d.unpack_data())).map(|_| true),
                                    Err(SzError::Data(_)) | Err(SzError::UnexpectedEnd) => Ok(false),
                                    Err(e) => Err(e),
                                }
                            }
                            method::QUANTUM => {
                                let d = quantum_decoder.as_mut().unwrap();
                                match d.code_chunk(pack_data, unpack_size) {
                                    Ok(()) => {
                                        let num = unpack_size as usize;
                                        out.write_all(Some(d.last_output(num))).map(|_| true)
                                    }
                                    Err(SzError::Data(_)) | Err(SzError::UnexpectedEnd) => Ok(false),
                                    Err(e) => Err(e),
                                }
                            }
                            _ => Ok(false),
                        }
                    };
                    if !res? {
                        ok = false;
                        break;
                    }
                    keep_history = true;
                }

                if ok {
                    out.write_empty_files()?;
                }
                if !ok || out.need_more_write() {
                    out.flush_corrupted()?;
                }
            }
            total_unpacked += cur_unpack;
        }
        Ok(())
    }
}

/// CFolderOutStream: distributes the unpacked data of one folder to its items.
struct FolderOutStream<'a> {
    test_mode: bool,
    temp_buf_mode: bool,
    is_ok: bool,
    file_is_open: bool,
    db: &'a MvDatabaseEx,
    extract_statuses: &'a [bool],
    temp_buf: Vec<u8>,
    temp_buf_written: usize,
    num_identical_files: u32,
    start_index: u32,
    current_index: u32,
    /// index of the item whose result is reported by the next `close_file`
    open_index: u32,
    remain_file_size: u32,
    folder_size: u64,
    pos_in_folder: u64,
    cb: &'a dyn ExtractCallback,
    real_out: Option<Box<dyn Write + Send>>,
}

impl<'a> FolderOutStream<'a> {
    fn new(
        db: &'a MvDatabaseEx,
        extract_statuses: &'a [bool],
        start_index: u32,
        folder_size: u64,
        cb: &'a dyn ExtractCallback,
        test_mode: bool,
    ) -> Self {
        FolderOutStream {
            test_mode,
            temp_buf_mode: false,
            is_ok: true,
            file_is_open: false,
            db,
            extract_statuses,
            temp_buf: Vec::new(),
            temp_buf_written: 0,
            num_identical_files: 0,
            start_index,
            current_index: 0,
            open_index: 0,
            remain_file_size: 0,
            folder_size,
            pos_in_folder: 0,
            cb,
            real_out: None,
        }
    }

    fn need_more_write(&self) -> bool {
        self.folder_size > self.pos_in_folder
    }
    fn get_remain(&self) -> u64 {
        self.folder_size - self.pos_in_folder
    }
    fn get_pos_in_folder(&self) -> u64 {
        self.pos_in_folder
    }

    fn item_at(&self, cur: u32) -> &'a super::item::Item {
        let db = self.db;
        db.item(&db.items[(self.start_index + cur) as usize])
    }

    fn close_file_with_res_op(&mut self, res: OpResult) -> Result<()> {
        self.real_out = None;
        self.file_is_open = false;
        self.num_identical_files = self.num_identical_files.wrapping_sub(1);
        self.cb.set_operation_result(self.open_index, res, false)
    }

    fn close_file(&mut self) -> Result<()> {
        self.close_file_with_res_op(if self.is_ok { OpResult::Ok } else { OpResult::DataError })
    }

    fn open_file(&mut self) -> Result<()> {
        if self.num_identical_files == 0 {
            let item = self.item_at(self.current_index);
            let mut num_extract_items = 0u32;
            let mut cur_index = self.current_index;
            while (cur_index as usize) < self.extract_statuses.len() {
                let item2 = self.item_at(cur_index);
                if item.offset != item2.offset || item.size != item2.size || item.size == 0 {
                    break;
                }
                if !self.test_mode && self.extract_statuses[cur_index as usize] {
                    num_extract_items += 1;
                }
                cur_index += 1;
            }
            self.num_identical_files = cur_index - self.current_index;
            if self.num_identical_files == 0 {
                self.num_identical_files = 1;
            }
            self.temp_buf_mode = false;
            if num_extract_items > 1 {
                if self.temp_buf.len() < item.size as usize {
                    self.temp_buf = vec![0u8; item.size as usize];
                }
                self.temp_buf_mode = true;
                self.temp_buf_written = 0;
            } else if num_extract_items == 1 {
                while self.num_identical_files != 0 && !self.extract_statuses[self.current_index as usize] {
                    let idx = self.start_index + self.current_index;
                    let stream = self.cb.get_stream(idx, AskMode::Skip)?;
                    if stream.is_some() {
                        return Err(e_fail());
                    }
                    self.cb.prepare(idx, AskMode::Skip)?;
                    self.open_index = idx;
                    self.current_index += 1;
                    self.file_is_open = true;
                    let _ = self.close_file();
                }
            }
        }

        let mut ask_mode = if self.extract_statuses[self.current_index as usize] {
            if self.test_mode {
                AskMode::Test
            } else {
                AskMode::Extract
            }
        } else {
            AskMode::Skip
        };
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
        while (self.current_index as usize) < self.extract_statuses.len() {
            let item = self.item_at(self.current_index);
            if item.size != 0 {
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

    /// WriteStream(): writes all of `data` (or `size` "missing" bytes when `data` is None).
    fn write_all(&mut self, data: Option<&[u8]>) -> Result<()> {
        let mut data = data.unwrap_or(&[]);
        while !data.is_empty() {
            let n = self.write(Some(data), data.len())?;
            if n == 0 {
                return Err(e_fail());
            }
            data = &data[n..];
        }
        Ok(())
    }

    /// Write(): `data == None` means Error_Data for solid folder flushing.
    fn write(&mut self, mut data: Option<&[u8]>, size: usize) -> Result<usize> {
        let mut size = size as u32;
        let mut real_processed: u32 = 0;
        while size != 0 {
            if self.file_is_open {
                let mut num_bytes_to_write = self.remain_file_size.min(size);
                let mut res: Result<()> = Ok(());
                if num_bytes_to_write != 0 {
                    if data.is_none() {
                        self.is_ok = false;
                    }
                    if let Some(w) = self.real_out.as_mut() {
                        // 18.01: we don't want ZEROs instead of missing data
                        if let Some(d) = data {
                            res = w.write_all(&d[..num_bytes_to_write as usize]).map_err(SzError::from);
                        }
                    }
                    if self.temp_buf_mode {
                        if let Some(d) = data {
                            let n = num_bytes_to_write as usize;
                            self.temp_buf[self.temp_buf_written..self.temp_buf_written + n].copy_from_slice(&d[..n]);
                            self.temp_buf_written += n;
                        }
                    }
                }
                if res.is_err() {
                    num_bytes_to_write = 0;
                }
                real_processed += num_bytes_to_write;
                if let Some(d) = data {
                    data = Some(&d[num_bytes_to_write as usize..]);
                }
                size -= num_bytes_to_write;
                self.remain_file_size -= num_bytes_to_write;
                self.pos_in_folder += num_bytes_to_write as u64;
                res?;

                if self.remain_file_size == 0 {
                    self.close_file()?;
                    while self.num_identical_files != 0 {
                        let mut result = self.open_file();
                        self.file_is_open = true;
                        self.current_index += 1;
                        if result.is_ok() && self.temp_buf_mode {
                            if let Some(w) = self.real_out.as_mut() {
                                result = w.write_all(&self.temp_buf[..self.temp_buf_written]).map_err(SzError::from);
                            }
                        }
                        self.close_file()?;
                        result?;
                    }
                    self.temp_buf_mode = false;
                }
                if real_processed > 0 {
                    break; // with this break this function works as Write-Part
                }
            } else {
                if self.current_index as usize >= self.extract_statuses.len() {
                    // we ignore extra data;
                    real_processed += size;
                    self.pos_in_folder += size as u64;
                    return Ok(real_processed as usize);
                }
                let item = self.item_at(self.current_index);
                self.remain_file_size = item.size;
                let file_offset = item.offset as u64;
                if file_offset < self.pos_in_folder {
                    return Err(e_fail());
                }
                if file_offset > self.pos_in_folder {
                    let num_bytes_to_write = ((file_offset - self.pos_in_folder) as u32).min(size);
                    real_processed += num_bytes_to_write;
                    if let Some(d) = data {
                        data = Some(&d[num_bytes_to_write as usize..]);
                    }
                    size -= num_bytes_to_write;
                    self.pos_in_folder += num_bytes_to_write as u64;
                }
                if file_offset == self.pos_in_folder {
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

    fn flush_corrupted(&mut self) -> Result<()> {
        if !self.need_more_write() {
            // IArchiveExtractCallbackMessage2::ReportExtractResult(kBlockIndex, ..., kDataError):
            // not available in sz-core; the items of the folder were already reported.
            return Ok(());
        }
        loop {
            if !self.need_more_write() {
                return Ok(());
            }
            let remain = self.get_remain();
            let size = (1u64 << 20).min(remain) as usize;
            self.write(None, size)?;
        }
    }

    fn unsupported(&mut self) -> Result<()> {
        while (self.current_index as usize) < self.extract_statuses.len() {
            self.open_file()?;
            self.real_out = None;
            self.cb.set_operation_result(self.open_index, OpResult::UnsupportedMethod, false)?;
            self.current_index += 1;
        }
        Ok(())
    }
}

impl InArchive for CabHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        match self.open_impl(stream, cb) {
            Ok(true) => Ok(()),
            Ok(false) => {
                self.close();
                Err(SzError::NotArchive)
            }
            Err(e) => {
                self.close();
                Err(e)
            }
        }
    }

    fn close(&mut self) {
        self.error_message.clear();
        self.is_arc = false;
        self.error_in_headers = false;
        self.unexpected_end = false;
        self.phy_size = 0;
        self.offset = 0;
        self.db.clear();
    }

    fn num_items(&self) -> u32 {
        self.db.items.len() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let mvi = self.db.items.get(index as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
        let db = &self.db.volumes[mvi.volume_index as usize];
        let item = &db.items[mvi.item_index as usize];
        Ok(match prop {
            PropId::Path => {
                // both the UTF-8 and the CP_ACP case are UTF-8 based on POSIX 7-Zip
                let name = utf8_to_unicode_escaped(&item.name);
                PropValue::Str(win_path_to_os_path(&name))
            }
            PropId::Size => PropValue::U32(item.size),
            PropId::Attrib => PropValue::U32(item.get_win_attrib()),
            PropId::MTime => match FileTime::from_dos(item.time) {
                Some(t) => PropValue::Time(t),
                None => PropValue::Empty,
            },
            PropId::Method => {
                let real_folder_index = item.get_folder_index(db.folders.len());
                if real_folder_index < db.folders.len() {
                    let folder = &db.folders[real_folder_index];
                    PropValue::Str(set_method_name(folder.get_method() as u32, folder.method_minor as u32))
                } else {
                    PropValue::Empty
                }
            }
            PropId::Block => PropValue::I64(self.db.get_global_folder_index(mvi) as i64),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        let db = &self.db;
        Ok(match prop {
            PropId::Method => {
                let mut mask = 0u32;
                let mut params = [0u32; 2];
                for v in &db.volumes {
                    for folder in &v.folders {
                        let m = folder.get_method() as u32;
                        mask |= 1 << m;
                        if m == method::LZX as u32 || m == method::QUANTUM as u32 {
                            let di = (m & 1) as usize;
                            if params[di] < folder.method_minor as u32 {
                                params[di] = folder.method_minor as u32;
                            }
                        }
                    }
                }
                let mut s = String::new();
                for i in 0..NUM_METHODS_MAX as u32 {
                    if mask & (1 << i) == 0 {
                        continue;
                    }
                    if !s.is_empty() {
                        s.push(' ');
                    }
                    s.push_str(&set_method_name(i, params[(i & 1) as usize]));
                }
                PropValue::Str(s)
            }
            PropId::NumBlocks => PropValue::U32(db.folder_start_file_index.len() as u32),
            PropId::TotalPhySize => {
                if db.volumes.len() > 1 {
                    PropValue::U64(db.volumes.iter().map(|v| v.arc_info.size as u64).sum())
                } else {
                    PropValue::Empty
                }
            }
            PropId::NumVolumes => PropValue::U32(db.volumes.len() as u32),
            PropId::VolumeIndex => match db.volumes.first() {
                Some(v) => PropValue::U32(v.arc_info.cabinet_number),
                None => PropValue::Empty,
            },
            PropId::Id => match db.volumes.first() {
                Some(v) => PropValue::U32(v.arc_info.set_id),
                None => PropValue::Empty,
            },
            PropId::Offset => PropValue::U64(self.offset),
            PropId::PhySize => PropValue::U64(self.phy_size),
            PropId::ErrorFlags => {
                let mut v = 0u32;
                if !self.is_arc {
                    v |= error_flags::IS_NOT_ARC;
                }
                if self.error_in_headers {
                    v |= error_flags::HEADERS_ERROR;
                }
                if self.unexpected_end {
                    v |= error_flags::UNEXPECTED_END;
                }
                PropValue::U32(v)
            }
            PropId::Error => {
                if self.error_message.is_empty() {
                    PropValue::Empty
                } else {
                    PropValue::Str(self.error_message.clone())
                }
            }
            PropId::Name => {
                if db.volumes.len() == 1 {
                    let ai = &db.volumes[0].arc_info;
                    if ai.set_id != 0 {
                        PropValue::Str(format!("{}_{}.cab", ai.set_id, ai.cabinet_number + 1))
                    } else {
                        PropValue::Empty
                    }
                } else {
                    PropValue::Empty
                }
            }
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        &PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        &ARC_PROPS
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        self.extract_impl(indices, test, cb)
    }
}
