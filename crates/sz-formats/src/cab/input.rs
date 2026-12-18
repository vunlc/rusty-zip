//! Port of 7z2606-src/CPP/7zip/Archive/Cab/CabIn.{h,cpp}.

use super::header::{arc_flags, MARKER, MARKER_SIZE};
use super::item::{Folder, Item};
use std::cmp::Ordering;
use sz_core::util::{get_u16, get_u32};
use sz_core::{InStreamRef, Result, SzError};

#[derive(Debug, Clone, Default)]
pub struct OtherArc {
    pub file_name: Vec<u8>,
}

/// CInArcInfo.
#[derive(Debug, Clone, Default)]
pub struct InArcInfo {
    /// number of CFFOLDER entries in this cabinet
    pub num_folders: u32,
    /// number of CFFILE entries in this cabinet
    pub num_files: u32,
    /// cabinet file option indicators
    pub flags: u32,
    /// must be the same for all cabinets in a set
    pub set_id: u32,
    /// number of this cabinet file in a set
    pub cabinet_number: u32,
    pub per_cabinet_area_size: u16,
    pub per_folder_area_size: u8,
    pub per_data_block_area_size: u8,
    /// prev link can skip some volumes !!!
    pub prev_arc: OtherArc,
    pub next_arc: OtherArc,
    /// size of this cabinet file in bytes
    pub size: u32,
    /// offset of the first CFFILE entry
    pub file_headers_offset: u32,
}

impl InArcInfo {
    pub fn reserve_block_present(&self) -> bool {
        self.flags & arc_flags::RESERVE_PRESENT != 0
    }
    pub fn is_there_prev(&self) -> bool {
        self.flags & arc_flags::PREV_CABINET != 0
    }
    pub fn is_there_next(&self) -> bool {
        self.flags & arc_flags::NEXT_CABINET != 0
    }
    pub fn get_data_block_reserve_size(&self) -> u8 {
        self.per_data_block_area_size
    }

    pub fn parse(&mut self, p: &[u8]) -> bool {
        if get_u32(p, 0x0C) | get_u32(p, 0x14) != 0 {
            return false;
        }
        if get_u16(p, 0x18) != 0x103 {
            // VersionMajor/VersionMinor
            return false;
        }
        self.flags = get_u16(p, 0x1E) as u32;
        if self.flags > 7 {
            return false;
        }
        self.size = get_u32(p, 8);
        if self.size < 36 {
            return false;
        }
        self.file_headers_offset = get_u32(p, 0x10);
        if self.file_headers_offset > self.size {
            return false;
        }
        self.num_folders = get_u16(p, 0x1A) as u32;
        self.num_files = get_u16(p, 0x1C) as u32;
        true
    }
}

/// CDatabaseEx (CDatabase + stream + StartGlobalFolderIndex).
#[derive(Clone)]
pub struct DatabaseEx {
    pub folders: Vec<Folder>,
    pub items: Vec<Item>,
    pub start_position: u64,
    pub arc_info: InArcInfo,
    pub stream: InStreamRef,
    /// == -1, if there are links to a previous volume that is missing or contains an error
    pub start_global_folder_index: i32,
}

impl DatabaseEx {
    pub fn new(stream: InStreamRef) -> Self {
        DatabaseEx {
            folders: Vec::new(),
            items: Vec::new(),
            start_position: 0,
            arc_info: InArcInfo::default(),
            stream,
            start_global_folder_index: -1,
        }
    }

    pub fn is_there_prev_folder(&self) -> bool {
        self.items.iter().any(|i| i.continued_from_prev())
    }
}

#[derive(Debug, Clone, Copy)]
pub struct MvItem {
    pub volume_index: u32,
    pub item_index: u32,
}

/// CMvDatabaseEx.
#[derive(Default)]
pub struct MvDatabaseEx {
    pub volumes: Vec<DatabaseEx>,
    pub items: Vec<MvItem>,
    /// GlobalFolderIndex to Items[] index
    pub folder_start_file_index: Vec<u32>,
}

impl MvDatabaseEx {
    pub fn clear(&mut self) {
        self.volumes.clear();
        self.items.clear();
        self.folder_start_file_index.clear();
    }

    pub fn item(&self, mvi: &MvItem) -> &Item {
        &self.volumes[mvi.volume_index as usize].items[mvi.item_index as usize]
    }

    /// out: -1 is possible, if `mvi` refers to a previous volume that is missing or contains an error.
    pub fn get_global_folder_index(&self, mvi: &MvItem) -> i32 {
        let db = &self.volumes[mvi.volume_index as usize];
        db.start_global_folder_index
            .wrapping_add(db.items[mvi.item_index as usize].get_folder_index(db.folders.len()) as i32)
    }

    fn compare_mv_items(&self, p1: &MvItem, p2: &MvItem) -> Ordering {
        let item1 = self.item(p1);
        let item2 = self.item(p2);
        let f1 = self.get_global_folder_index(p1);
        let f2 = self.get_global_folder_index(p2);
        f1.cmp(&f2)
            .then(item1.offset.cmp(&item2.offset))
            .then(item1.size.cmp(&item2.size))
            .then(p1.volume_index.cmp(&p2.volume_index))
            .then(p1.item_index.cmp(&p2.item_index))
    }

    fn are_items_equal(&self, i1: usize, i2: usize) -> bool {
        let p1 = &self.items[i1];
        let p2 = &self.items[i2];
        let item1 = self.item(p1);
        let item2 = self.item(p2);
        self.get_global_folder_index(p1) == self.get_global_folder_index(p2)
            && item1.offset == item2.offset
            && item1.size == item2.size
            && item1.name == item2.name
    }

    pub fn fill_sort_shrink_and_check(&mut self) -> bool {
        self.items.clear();
        self.folder_start_file_index.clear();
        let mut offset: i32 = 0;
        for v in 0..self.volumes.len() {
            let db = &mut self.volumes[v];
            if db.is_there_prev_folder() {
                offset -= 1;
            }
            db.start_global_folder_index = offset;
            offset = offset.wrapping_add(db.folders.len() as i32);
            if offset < -1 {
                // overflow
                return false;
            }
            for i in 0..db.items.len() {
                self.items.push(MvItem { volume_index: v as u32, item_index: i as u32 });
            }
        }

        if self.items.len() > 1 {
            let mut items = std::mem::take(&mut self.items);
            items.sort_by(|a, b| self.compare_mv_items(a, b));
            self.items = items;
            let mut j = 1;
            for i in 1..self.items.len() {
                if !self.are_items_equal(i, i - 1) {
                    self.items[j] = self.items[i];
                    j += 1;
                }
            }
            self.items.truncate(j);
        }

        for i in 0..self.items.len() {
            let folder_index = self.get_global_folder_index(&self.items[i]);
            while folder_index >= self.folder_start_file_index.len() as i32 {
                self.folder_start_file_index.push(i as u32);
            }
        }

        for v in 1..self.volumes.len() {
            let db1 = &self.volumes[v];
            if db1.is_there_prev_folder() {
                let db0 = &self.volumes[v - 1];
                let (Some(f0), Some(f1)) = (db0.folders.last(), db1.folders.first()) else {
                    return false;
                };
                if !f0.is_method_equal_to(f1) {
                    return false;
                }
            }
        }

        let mut prev_offs = 0u32;
        let mut prev_size = 0u32;
        let mut prev_folder = -2i32;
        for mvi in &self.items {
            let folder_index = self.get_global_folder_index(mvi);
            if folder_index >= self.folder_start_file_index.len() as i32 {
                return false;
            }
            let item = self.item(mvi);
            if folder_index != prev_folder {
                prev_folder = folder_index;
            } else if (item.offset as u64) < prev_offs as u64 + prev_size as u64
                && (item.offset != prev_offs || item.size != prev_size)
            {
                return false;
            }
            prev_offs = item.offset;
            prev_size = item.size;
        }
        true
    }
}

const NAME_SIZE_LIMIT: usize = 1 << 13;
const BUF_SIZE: usize = 1 << 15;

/// Positional reader standing in for CInBufferBase over a CLimitedSequentialInStream.
struct HeaderReader {
    stream: InStreamRef,
    /// absolute position of the next byte
    pos: u64,
    /// limit (end of the cabinet as declared in the header)
    lim: u64,
    buf: Vec<u8>,
    buf_pos: usize,
    buf_len: usize,
}

struct UnexpectedEnd;

impl HeaderReader {
    fn fill(&mut self) -> std::result::Result<bool, SzError> {
        let rem = self.lim.saturating_sub(self.pos);
        if rem == 0 {
            return Ok(false);
        }
        let n = (rem as usize).min(BUF_SIZE);
        if self.buf.len() < n {
            self.buf.resize(n, 0);
        }
        let got = self.stream.read_full_at(self.pos, &mut self.buf[..n])?;
        self.buf_pos = 0;
        self.buf_len = got;
        Ok(got != 0)
    }

    fn read_byte(&mut self) -> std::result::Result<std::result::Result<u8, UnexpectedEnd>, SzError> {
        if self.buf_pos == self.buf_len && !self.fill()? {
            return Ok(Err(UnexpectedEnd));
        }
        let b = self.buf[self.buf_pos];
        self.buf_pos += 1;
        self.pos += 1;
        Ok(Ok(b))
    }

    fn read(&mut self, out: &mut [u8]) -> std::result::Result<std::result::Result<(), UnexpectedEnd>, SzError> {
        for o in out.iter_mut() {
            match self.read_byte()? {
                Ok(b) => *o = b,
                Err(e) => return Ok(Err(e)),
            }
        }
        Ok(Ok(()))
    }

    fn skip(&mut self, n: usize) -> std::result::Result<std::result::Result<(), UnexpectedEnd>, SzError> {
        for _ in 0..n {
            if let Err(e) = self.read_byte()? {
                return Ok(Err(e));
            }
        }
        Ok(Ok(()))
    }

    fn seek(&mut self, pos: u64) {
        self.pos = pos;
        self.buf_pos = 0;
        self.buf_len = 0;
    }
}

/// CInArchive.
#[derive(Default)]
pub struct InArchive {
    pub is_arc: bool,
    pub error_in_names: bool,
    pub unexpected_end: bool,
    pub header_error: bool,
}

/// Result of `InArchive::open`: `Ok(true)` = S_OK, `Ok(false)` = S_FALSE.
macro_rules! tryue {
    ($self:ident, $e:expr) => {
        match $e? {
            Ok(v) => v,
            Err(UnexpectedEnd) => {
                $self.unexpected_end = true;
                return Ok(false);
            }
        }
    };
}

impl InArchive {
    fn read_name(
        &mut self,
        r: &mut HeaderReader,
        index: Option<u32>,
    ) -> std::result::Result<std::result::Result<Option<Vec<u8>>, UnexpectedEnd>, SzError> {
        let mut s = Vec::new();
        let mut i = 0usize;
        while i < NAME_SIZE_LIMIT {
            let b = match r.read_byte()? {
                Ok(b) => b,
                Err(e) => return Ok(Err(e)),
            };
            if b == 0 {
                return Ok(Ok(Some(s)));
            }
            s.push(b);
            i += 1;
        }
        self.error_in_names = true;
        let mut name = b"[LONG_PATH_FILE]".to_vec();
        if let Some(index) = index {
            name.push(b'-');
            name.extend_from_slice(index.to_string().as_bytes());
        }
        loop {
            let b = match r.read_byte()? {
                Ok(b) => b,
                Err(e) => return Ok(Err(e)),
            };
            if b == 0 {
                return Ok(Ok(Some(name)));
            }
            i += 1;
            if i >= (1 << 15) {
                return Ok(Ok(None));
            }
        }
    }

    fn read_other_arc(
        &mut self,
        r: &mut HeaderReader,
        oa: &mut OtherArc,
    ) -> std::result::Result<std::result::Result<bool, UnexpectedEnd>, SzError> {
        match self.read_name(r, None)? {
            Err(e) => return Ok(Err(e)),
            Ok(None) => return Ok(Ok(false)),
            Ok(Some(n)) => oa.file_name = n,
        }
        Ok(self.read_name(r, None)?.map(|n| n.is_some()))
    }

    /// Open(): `Ok(true)` = S_OK, `Ok(false)` = S_FALSE.
    pub fn open(&mut self, db: &mut DatabaseEx) -> Result<bool> {
        self.is_arc = false;
        self.error_in_names = false;
        self.unexpected_end = false;
        self.header_error = false;
        db.folders.clear();
        db.items.clear();
        db.arc_info = InArcInfo::default();
        db.start_position = 0;

        const MAIN_HEADER_SIZE: usize = 32;
        let mut header = [0u8; MAIN_HEADER_SIZE];
        let n = db.stream.read_full_at(0, &mut header)?;
        if n != MAIN_HEADER_SIZE {
            return Ok(false);
        }
        let ai = &mut db.arc_info;
        if !(header[..MARKER_SIZE] == MARKER && ai.parse(&header)) {
            return Ok(false);
        }
        self.is_arc = true;
        let mut r = HeaderReader {
            stream: db.stream.clone(),
            pos: MAIN_HEADER_SIZE as u64,
            lim: ai.size as u64,
            buf: Vec::new(),
            buf_pos: 0,
            buf_len: 0,
        };

        let mut p = [0u8; 16];
        let next_size = 4 + if ai.reserve_block_present() { 4 } else { 0 };
        tryue!(self, r.read(&mut p[..next_size]));
        let ai = &mut db.arc_info;
        ai.set_id = get_u16(&p, 0) as u32;
        ai.cabinet_number = get_u16(&p, 2) as u32;
        if ai.reserve_block_present() {
            ai.per_cabinet_area_size = get_u16(&p, 4);
            ai.per_folder_area_size = p[6];
            ai.per_data_block_area_size = p[7];
            let n = ai.per_cabinet_area_size as usize;
            tryue!(self, r.skip(n));
        }
        if db.arc_info.is_there_prev() {
            let mut oa = OtherArc::default();
            let ok = tryue!(self, self.read_other_arc(&mut r, &mut oa));
            db.arc_info.prev_arc = oa;
            if !ok {
                // `return false` in an HRESULT function: S_OK with no folders / items.
                return Ok(true);
            }
        }
        if db.arc_info.is_there_next() {
            let mut oa = OtherArc::default();
            let ok = tryue!(self, self.read_other_arc(&mut r, &mut oa));
            db.arc_info.next_arc = oa;
            if !ok {
                return Ok(true);
            }
        }

        let num_folders = db.arc_info.num_folders;
        db.folders.reserve(num_folders as usize);
        for _ in 0..num_folders {
            tryue!(self, r.read(&mut p[..8]));
            db.folders.push(Folder {
                data_start: get_u32(&p, 0),
                num_data_blocks: get_u16(&p, 4),
                method_major: p[6],
                method_minor: p[7],
            });
            let n = db.arc_info.per_folder_area_size as usize;
            tryue!(self, r.skip(n));
        }

        {
            let proc_size = r.pos;
            let fho = db.arc_info.file_headers_offset as u64;
            if proc_size != fho {
                if proc_size > fho {
                    return Ok(false);
                }
                r.seek(db.start_position + fho);
            }
        }

        let num_files = db.arc_info.num_files;
        db.items.reserve(num_files as usize);
        for _ in 0..num_files {
            tryue!(self, r.read(&mut p[..16]));
            let pure_date = get_u16(&p, 10) as u32;
            let pure_time = get_u16(&p, 12) as u32;
            let mut item = Item {
                name: Vec::new(),
                size: get_u32(&p, 0),
                offset: get_u32(&p, 4),
                folder_index: get_u16(&p, 8),
                time: (pure_date << 16) | pure_time,
                attributes: get_u16(&p, 14),
            };
            let idx = db.items.len() as u32;
            match tryue!(self, self.read_name(&mut r, Some(idx))) {
                Some(n) => item.name = n,
                None => return Ok(false),
            }
            let num_folders = db.folders.len();
            let bad = num_folders == 0 || item.get_folder_index(num_folders) >= num_folders;
            db.items.push(item);
            if bad {
                self.header_error = true;
                return Ok(false);
            }
        }
        Ok(true)
    }
}
