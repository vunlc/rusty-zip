//! Port of 7z2606-src/CPP/7zip/Archive/Iso/IsoIn.{h,cpp}.

use super::extents::seconds_since_1601;
use super::item::*;
use sz_core::time::{prec, FileTime};
use sz_core::{InStreamRef, OpenCallback, Result, SzError};

pub const BLOCK_SIZE: u32 = 1 << 11;
const NUM_LEVELS_MAX: u32 = 256;

/// Exceptions of CInArchive (CUnexpectedEndException, CHeaderErrorException,
/// CEndianErrorException, CSystemException) and S_FALSE returns.
#[derive(Debug)]
pub enum InErr {
    Sys(SzError),
    UnexpectedEnd,
    Header,
    Endian,
    /// S_FALSE
    False,
}

impl From<SzError> for InErr {
    fn from(e: SzError) -> Self {
        InErr::Sys(e)
    }
}
impl From<std::io::Error> for InErr {
    fn from(e: std::io::Error) -> Self {
        InErr::Sys(e.into())
    }
}

type R<T> = std::result::Result<T, InErr>;

/// CDir: a directory record in the tree arena (`parent` / `sub_items` are arena indexes).
#[derive(Debug, Clone, Default)]
pub struct Dir {
    pub rec: DirRecord,
    pub parent: Option<usize>,
    pub sub_items: Vec<usize>,
}

/// CDateTime (volume descriptor time).
#[derive(Debug, Clone, Copy, Default)]
pub struct DateTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub hundredths: u8,
    pub gmt_offset: i8,
}

impl DateTime {
    pub fn not_specified(&self) -> bool {
        self.year == 0
            && self.month == 0
            && self.day == 0
            && self.hour == 0
            && self.minute == 0
            && self.second == 0
            && self.gmt_offset == 0
    }
    pub fn get_file_time(&self) -> Option<FileTime> {
        let v = seconds_since_1601(
            self.year as u32,
            self.month as u32,
            self.day as u32,
            self.hour as u32,
            self.minute as u32,
            self.second as u32,
        )?;
        let v = (v as i64 - (self.gmt_offset as i64) * 15 * 60) as u64;
        let mut v = v.wrapping_mul(10_000_000);
        if self.hundredths < 100 {
            v += self.hundredths as u64 * 100_000;
        }
        Some(FileTime::with_prec(v, prec::BASE + 2))
    }
}

/// CBootInitialEntry.
#[derive(Debug, Clone, Default)]
pub struct BootInitialEntry {
    pub bootable: bool,
    pub boot_media_type: u8,
    pub load_segment: u16,
    pub system_type: u8,
    pub sector_count: u16,
    pub load_rba: u32,
    pub vendor_spec: [u8; 20],
}

const MEDIA_TYPES: [&str; 5] = ["NoEmul", "1.2M", "1.44M", "2.88M", "HardDisk"];

impl BootInitialEntry {
    pub fn get_size(&self) -> u32 {
        self.sector_count as u32 * 512
    }

    pub fn parse(p: &[u8]) -> (Self, bool) {
        let mut e = BootInitialEntry {
            bootable: p[0] == boot_entry_id::INITIAL_ENTRY_BOOTABLE,
            boot_media_type: p[1],
            load_segment: u16::from_le_bytes([p[2], p[3]]),
            system_type: p[4],
            sector_count: u16::from_le_bytes([p[6], p[7]]),
            load_rba: u32::from_le_bytes(p[8..12].try_into().unwrap()),
            vendor_spec: [0; 20],
        };
        e.vendor_spec.copy_from_slice(&p[12..32]);
        let ok = p[5] == 0
            && (p[0] == boot_entry_id::INITIAL_ENTRY_BOOTABLE || p[0] == boot_entry_id::INITIAL_ENTRY_NOT_BOOTABLE);
        (e, ok)
    }

    pub fn get_name(&self) -> String {
        let mut s = String::from(if self.bootable { "Boot" } else { "NotBoot" });
        s.push('-');
        match MEDIA_TYPES.get(self.boot_media_type as usize) {
            Some(m) => s.push_str(m),
            None => s.push_str(&self.boot_media_type.to_string()),
        }
        if self.vendor_spec[0] == 1 {
            // "Language and Version Information (IBM)"
            if self.vendor_spec[1..].iter().all(|&c| c <= 0x7F) {
                s.push('-');
                for &c in &self.vendor_spec[1..] {
                    if c == 0 {
                        break;
                    }
                    let c = if c == b'\\' || c == b'/' { b'_' } else { c };
                    s.push(c as char);
                }
            }
        }
        s.push_str(".img");
        s
    }
}

/// CVolumeDescriptor.
#[derive(Debug, Clone)]
pub struct VolumeDescriptor {
    pub vol_flags: u8,
    pub system_id: [u8; 32],
    pub volume_id: [u8; 32],
    pub volume_space_size: u32,
    pub escape_sequence: [u8; 32],
    pub volume_set_size: u16,
    pub volume_sequence_number: u16,
    pub logical_block_size: u16,
    pub path_table_size: u32,
    pub l_path_table_location: u32,
    pub l_optional_path_table_location: u32,
    pub m_path_table_location: u32,
    pub m_optional_path_table_location: u32,
    pub root_dir_record: DirRecord,
    pub volume_set_id: [u8; 128],
    pub publisher_id: [u8; 128],
    pub data_preparer_id: [u8; 128],
    pub application_id: [u8; 128],
    pub copyright_file_id: [u8; 37],
    pub abstract_file_id: [u8; 37],
    pub bib_file_id: [u8; 37],
    pub c_time: DateTime,
    pub m_time: DateTime,
    pub expiration_time: DateTime,
    pub effective_time: DateTime,
    pub application_use: [u8; 512],
}

impl Default for VolumeDescriptor {
    fn default() -> Self {
        VolumeDescriptor {
            vol_flags: 0,
            system_id: [0; 32],
            volume_id: [0; 32],
            volume_space_size: 0,
            escape_sequence: [0; 32],
            volume_set_size: 0,
            volume_sequence_number: 0,
            logical_block_size: 0,
            path_table_size: 0,
            l_path_table_location: 0,
            l_optional_path_table_location: 0,
            m_path_table_location: 0,
            m_optional_path_table_location: 0,
            root_dir_record: DirRecord::default(),
            volume_set_id: [0; 128],
            publisher_id: [0; 128],
            data_preparer_id: [0; 128],
            application_id: [0; 128],
            copyright_file_id: [0; 37],
            abstract_file_id: [0; 37],
            bib_file_id: [0; 37],
            c_time: DateTime::default(),
            m_time: DateTime::default(),
            expiration_time: DateTime::default(),
            effective_time: DateTime::default(),
            application_use: [0; 512],
        }
    }
}

impl VolumeDescriptor {
    pub fn is_joliet(&self) -> bool {
        if self.vol_flags & 1 != 0 {
            return false;
        }
        let b = self.escape_sequence[2];
        self.escape_sequence[0] == 0x25 && self.escape_sequence[1] == 0x2F && (b == 0x40 || b == 0x43 || b == 0x45)
    }
    pub fn get_volume_space_size_in_bytes(&self) -> u64 {
        self.volume_space_size as u64 * self.logical_block_size as u64
    }
}

/// CRef.
#[derive(Debug, Clone, Copy)]
pub struct Ref {
    /// Arena index of the parent directory.
    pub dir: usize,
    /// Index in the parent's `sub_items`.
    pub index: u32,
    pub num_extents: u32,
    pub total_size: u64,
}

/// CInArchive.
pub struct InArchive {
    position: u64,
    buffer_pos: usize,
    buffer: Vec<u8>,
    stream: Option<InStreamRef>,

    pub file_size: u64,
    pub phy_size: u64,

    pub refs: Vec<Ref>,
    pub vol_descs: Vec<VolumeDescriptor>,
    pub main_vol_desc_index: usize,
    pub boot_entries: Vec<BootInitialEntry>,

    boot_is_defined: bool,
    pub is_arc: bool,
    pub unexpected_end: bool,
    pub headers_error: bool,
    pub incorrect_big_endian: bool,
    pub too_deep_dirs: bool,
    pub too_big_metadata: bool,
    pub self_linked_dirs: bool,
    pub is_susp: bool,
    pub susp_skip_size: u32,

    expand_boot_entries_index: Option<usize>,
    uniq_start_locations: Vec<u32>,

    /// Directory arena; index 0 is the root.
    pub dirs: Vec<Dir>,
    num_files: u64,
    processed_bytes: u64,
    processed_bytes_prev: u64,

    boot_system_id: [u8; 32],
    boot_system_use: Vec<u8>,
}

impl Default for InArchive {
    fn default() -> Self {
        InArchive {
            position: 0,
            buffer_pos: 0,
            buffer: vec![0; BLOCK_SIZE as usize],
            stream: None,
            file_size: 0,
            phy_size: 0,
            refs: Vec::new(),
            vol_descs: Vec::new(),
            main_vol_desc_index: 0,
            boot_entries: Vec::new(),
            boot_is_defined: false,
            is_arc: false,
            unexpected_end: false,
            headers_error: false,
            incorrect_big_endian: false,
            too_deep_dirs: false,
            too_big_metadata: false,
            self_linked_dirs: false,
            is_susp: false,
            susp_skip_size: 0,
            expand_boot_entries_index: None,
            uniq_start_locations: Vec::new(),
            dirs: Vec::new(),
            num_files: 0,
            processed_bytes: 0,
            processed_bytes_prev: 0,
            boot_system_id: [0; 32],
            boot_system_use: Vec::new(),
        }
    }
}

impl InArchive {
    pub fn clear(&mut self) {
        self.is_arc = false;
        self.unexpected_end = false;
        self.headers_error = false;
        self.incorrect_big_endian = false;
        self.too_deep_dirs = false;
        self.too_big_metadata = false;
        self.self_linked_dirs = false;
        self.uniq_start_locations.clear();
        self.refs.clear();
        self.dirs.clear();
        self.vol_descs.clear();
        self.boot_is_defined = false;
        self.boot_entries.clear();
        self.susp_skip_size = 0;
        self.is_susp = false;
        self.expand_boot_entries_index = None;
        self.main_vol_desc_index = 0;
        self.stream = None;
    }

    pub fn is_joliet(&self) -> bool {
        self.vol_descs[self.main_vol_desc_index].is_joliet()
    }

    fn update_phy_size(&mut self, block_index: u32, size: u64) {
        let aligned = (size + BLOCK_SIZE as u64 - 1) & !(BLOCK_SIZE as u64 - 1);
        let end = block_index as u64 * BLOCK_SIZE as u64 + aligned;
        if self.phy_size < end {
            self.phy_size = end;
        }
    }

    // ---- byte reader ----

    fn read_byte(&mut self) -> R<u8> {
        if self.buffer_pos >= BLOCK_SIZE as usize {
            self.buffer_pos = 0;
        }
        if self.buffer_pos == 0 {
            let stream = self.stream.as_ref().unwrap();
            let processed = stream.read_full_at(self.position, &mut self.buffer)?;
            if processed != BLOCK_SIZE as usize {
                return Err(InErr::UnexpectedEnd);
            }
            self.processed_bytes += processed as u64;
            let end = self.position + processed as u64;
            if self.phy_size < end {
                self.phy_size = end;
            }
        }
        let b = self.buffer[self.buffer_pos];
        self.buffer_pos += 1;
        self.position += 1;
        Ok(b)
    }

    fn read_bytes(&mut self, data: &mut [u8]) -> R<()> {
        let mut done = 0;
        while done < data.len() {
            if self.buffer_pos == 0 || self.buffer_pos >= BLOCK_SIZE as usize {
                data[done] = self.read_byte()?;
                done += 1;
                continue;
            }
            let n = (data.len() - done).min(BLOCK_SIZE as usize - self.buffer_pos);
            data[done..done + n].copy_from_slice(&self.buffer[self.buffer_pos..self.buffer_pos + n]);
            self.buffer_pos += n;
            self.position += n as u64;
            done += n;
        }
        Ok(())
    }

    fn read_vec(&mut self, n: usize) -> R<Vec<u8>> {
        let mut v = vec![0u8; n];
        self.read_bytes(&mut v)?;
        Ok(v)
    }

    fn skip(&mut self, size: usize) -> R<()> {
        for _ in 0..size {
            self.read_byte()?;
        }
        Ok(())
    }

    fn skip_zeros(&mut self, size: usize) -> R<()> {
        for _ in 0..size {
            if self.read_byte()? != 0 {
                return Err(InErr::Header);
            }
        }
        Ok(())
    }

    fn read_u16(&mut self) -> R<u16> {
        let mut b = [0u8; 4];
        self.read_bytes(&mut b)?;
        let mut val = 0u32;
        for i in 0..2 {
            if b[i] != b[3 - i] {
                self.incorrect_big_endian = true;
            }
            val |= (b[i] as u32) << (8 * i);
        }
        Ok(val as u16)
    }

    fn read_u32_le(&mut self) -> R<u32> {
        let mut b = [0u8; 4];
        self.read_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn read_u32_be(&mut self) -> R<u32> {
        let mut b = [0u8; 4];
        self.read_bytes(&mut b)?;
        Ok(u32::from_be_bytes(b))
    }

    fn read_u32(&mut self) -> R<u32> {
        let mut b = [0u8; 8];
        self.read_bytes(&mut b)?;
        let mut val = 0u32;
        for i in 0..4 {
            if b[i] != b[7 - i] {
                return Err(InErr::Endian);
            }
            val |= (b[i] as u32) << (8 * i);
        }
        Ok(val)
    }

    fn read_digits(&mut self, num_digits: u32) -> R<u32> {
        let mut res = 0u32;
        let mut mode = 0;
        for _ in 0..num_digits {
            let b = self.read_byte()?;
            if mode == 2 {
                continue;
            }
            let d = (b as u32).wrapping_sub(b'0' as u32);
            if d > 9 {
                if b != 0 && b != b' ' {
                    return Err(InErr::Header);
                }
                if mode == 1 {
                    mode = 2;
                }
            } else {
                mode = 1;
                res = res.wrapping_mul(10).wrapping_add(d);
            }
        }
        Ok(res)
    }

    fn read_date_time(&mut self) -> R<DateTime> {
        Ok(DateTime {
            year: self.read_digits(4)? as u16,
            month: self.read_digits(2)? as u8,
            day: self.read_digits(2)? as u8,
            hour: self.read_digits(2)? as u8,
            minute: self.read_digits(2)? as u8,
            second: self.read_digits(2)? as u8,
            hundredths: self.read_digits(2)? as u8,
            gmt_offset: self.read_byte()? as i8,
        })
    }

    fn read_recording_date_time(&mut self) -> R<RecordingDateTime> {
        let mut b = [0u8; 7];
        self.read_bytes(&mut b)?;
        Ok(RecordingDateTime {
            year: b[0],
            month: b[1],
            day: b[2],
            hour: b[3],
            minute: b[4],
            second: b[5],
            gmt_offset: b[6] as i8,
        })
    }

    fn read_dir_record(&mut self, len: u32, is_joliet_descriptor: bool) -> R<DirRecord> {
        let mut r = DirRecord { extended_attribute_record_len: self.read_byte()?, ..Default::default() };
        if r.extended_attribute_record_len != 0 {
            return Err(InErr::Header);
        }
        r.extent_location = self.read_u32()?;
        r.size = self.read_u32()?;
        r.date_time = self.read_recording_date_time()?;
        r.file_flags = self.read_byte()?;
        r.file_unit_size = self.read_byte()?;
        r.interleave_gap_size = self.read_byte()?;
        r.vol_sequence_number = self.read_u16()?;
        let mut id_len = self.read_byte()? as u32;
        if is_joliet_descriptor && id_len == 2 {
            id_len = 0;
        }
        r.file_id = self.read_vec(id_len as usize)?;
        id_len += 33;
        let pad = id_len & 1;
        self.skip(pad as usize)?; // it's bug in some cd's. Must be zeros
        id_len += pad;
        if len < id_len {
            return Err(InErr::Header);
        }
        r.system_use = self.read_vec((len - id_len) as usize)?;
        Ok(r)
    }

    fn read_volume_descriptor(&mut self) -> R<VolumeDescriptor> {
        let mut d = VolumeDescriptor { vol_flags: self.read_byte()?, ..Default::default() };
        self.read_bytes(&mut d.system_id)?;
        self.read_bytes(&mut d.volume_id)?;
        self.skip_zeros(8)?;
        d.volume_space_size = self.read_u32()?;
        self.read_bytes(&mut d.escape_sequence)?;
        d.volume_set_size = self.read_u16()?;
        d.volume_sequence_number = self.read_u16()?;
        d.logical_block_size = self.read_u16()?;
        d.path_table_size = self.read_u32()?;
        d.l_path_table_location = self.read_u32_le()?;
        d.l_optional_path_table_location = self.read_u32_le()?;
        d.m_path_table_location = self.read_u32_be()?;
        d.m_optional_path_table_location = self.read_u32_be()?;
        {
            self.read_byte()?; // len: ignored, 34 is used
            let is_j = d.is_joliet();
            d.root_dir_record = self.read_dir_record(34, is_j)?;
        }
        self.read_bytes(&mut d.volume_set_id)?;
        self.read_bytes(&mut d.publisher_id)?;
        self.read_bytes(&mut d.data_preparer_id)?;
        self.read_bytes(&mut d.application_id)?;
        self.read_bytes(&mut d.copyright_file_id)?;
        self.read_bytes(&mut d.abstract_file_id)?;
        self.read_bytes(&mut d.bib_file_id)?;
        d.c_time = self.read_date_time()?;
        d.m_time = self.read_date_time()?;
        d.expiration_time = self.read_date_time()?;
        d.effective_time = self.read_date_time()?;
        let _file_structure_version = self.read_byte()?;
        self.skip_zeros(1)?;
        self.read_bytes(&mut d.application_use)?;
        self.skip(653)?;
        Ok(d)
    }

    fn seek_to_block(&mut self, block_index: u32) {
        self.position = block_index as u64 * self.vol_descs[self.main_vol_desc_index].logical_block_size as u64;
        self.buffer_pos = 0;
    }

    fn read_dir(&mut self, d: usize, level: u32, cb: Option<&dyn OpenCallback>) -> R<()> {
        if !self.dirs[d].rec.is_dir() {
            return Ok(());
        }
        if level > NUM_LEVELS_MAX {
            self.too_deep_dirs = true;
            return Ok(());
        }
        let loc = self.dirs[d].rec.extent_location;
        if self.uniq_start_locations.contains(&loc) {
            self.self_linked_dirs = true;
            return Ok(());
        }
        self.uniq_start_locations.push(loc);

        self.seek_to_block(loc);
        let start_pos = self.position;
        let dir_size = self.dirs[d].rec.size as u64;
        let mut first_item = true;
        loop {
            if let Some(cb) = cb {
                if self.processed_bytes - self.processed_bytes_prev >= (1 << 24) {
                    self.processed_bytes_prev = self.processed_bytes;
                    cb.set_completed(self.processed_bytes)?;
                }
            }
            if self.processed_bytes > self.file_size + (1 << 24) {
                self.too_big_metadata = true;
                return Err(InErr::False);
            }
            let record_pos = self.position;
            let pos_in_dir = record_pos - start_pos;
            if dir_size < pos_in_dir {
                return Err(InErr::Sys(SzError::Other("E_FAIL".into())));
            }
            let rem = dir_size - pos_in_dir;
            if rem == 0 {
                break;
            }
            let len = self.read_byte()? as u32;
            if len == 0 {
                while self.position & (BLOCK_SIZE as u64 - 1) != 0 {
                    if self.position - start_pos >= dir_size {
                        break;
                    }
                    if self.read_byte()? != 0 {
                        self.headers_error = true;
                        return Err(InErr::False);
                    }
                }
                continue;
            }
            if len as u64 > rem || ((record_pos as u32 & (BLOCK_SIZE - 1)) + len) > BLOCK_SIZE {
                self.headers_error = true;
                return Err(InErr::False);
            }
            let sub = self.read_dir_record(len, false)?;
            if first_item && level == 0 {
                match sub.check_susp() {
                    Some(s) => {
                        self.is_susp = true;
                        self.susp_skip_size = s;
                    }
                    None => self.is_susp = false,
                }
            }
            if !sub.is_system_item() {
                if self.num_files >= (1u64 << 30) {
                    self.too_big_metadata = true;
                    return Err(InErr::False);
                }
                let idx = self.dirs.len();
                self.dirs.push(Dir { rec: sub, parent: None, sub_items: Vec::new() });
                self.dirs[d].sub_items.push(idx);
                self.num_files += 1;
            }
            first_item = false;
        }
        for i in 0..self.dirs[d].sub_items.len() {
            let sub = self.dirs[d].sub_items[i];
            self.read_dir(sub, level + 1, cb)?;
        }
        self.uniq_start_locations.pop();
        Ok(())
    }

    fn create_refs(&mut self, d: usize) {
        // iterative DFS in the same (pre-)order as the recursive original
        let mut stack: Vec<(usize, usize)> = vec![(d, 0)];
        while let Some(&mut (dir, ref mut i)) = stack.last_mut() {
            if !self.dirs[dir].rec.is_dir() || *i >= self.dirs[dir].sub_items.len() {
                stack.pop();
                continue;
            }
            let start = *i;
            let sub = self.dirs[dir].sub_items[start];
            self.dirs[sub].parent = Some(dir);
            let mut r = Ref { dir, index: start as u32, num_extents: 1, total_size: self.dirs[sub].rec.size as u64 };
            let mut k = start + 1;
            if self.dirs[sub].rec.is_non_final_extent() {
                loop {
                    if k == self.dirs[dir].sub_items.len() {
                        self.headers_error = true;
                        break;
                    }
                    let next = self.dirs[dir].sub_items[k];
                    if !self.dirs[sub].rec.are_multi_part_equal_with(&self.dirs[next].rec) {
                        break;
                    }
                    k += 1;
                    r.num_extents += 1;
                    r.total_size += self.dirs[next].rec.size as u64;
                    if !self.dirs[next].rec.is_non_final_extent() {
                        break;
                    }
                }
            }
            *i = k;
            self.refs.push(r);
            stack.push((sub, 0));
        }
    }

    fn read_boot_info(&mut self) -> R<()> {
        if !self.boot_is_defined {
            return Ok(());
        }
        self.headers_error = true;
        if &self.boot_system_id != EL_TORITO_SPEC {
            return Ok(());
        }
        let block_index = u32::from_le_bytes(self.boot_system_use[0..4].try_into().unwrap());
        self.seek_to_block(block_index);
        let mut buf = [0u8; 32];
        self.read_bytes(&mut buf)?;
        if buf[0] != boot_entry_id::VALIDATION_ENTRY || buf[2] != 0 || buf[3] != 0 || buf[30] != 0x55 || buf[31] != 0xAA {
            return Ok(());
        }
        {
            let mut sum = 0u32;
            for i in (0..32).step_by(2) {
                sum += u16::from_le_bytes([buf[i], buf[i + 1]]) as u32;
            }
            if sum & 0xFFFF != 0 {
                return Ok(());
            }
        }
        self.read_bytes(&mut buf)?;
        {
            let (e, ok) = BootInitialEntry::parse(&buf);
            if !ok {
                return Ok(());
            }
            self.boot_entries.push(e);
        }
        let mut error = false;
        loop {
            self.read_bytes(&mut buf)?;
            let header_indicator = buf[0];
            if header_indicator != boot_entry_id::MORE_HEADERS && header_indicator != boot_entry_id::FINAL_HEADER {
                break;
            }
            let num_entries = u16::from_le_bytes([buf[2], buf[3]]);
            for _ in 0..num_entries {
                self.read_bytes(&mut buf)?;
                let (e, ok) = BootInitialEntry::parse(&buf);
                if !ok {
                    error = true;
                    break;
                }
                if e.boot_media_type & (1 << 5) != 0 {
                    // Section entry extension
                    let mut j = 0;
                    loop {
                        self.read_bytes(&mut buf)?;
                        if j > 32 || buf[0] != boot_entry_id::EXTENSION_INDICATOR {
                            error = true;
                            break;
                        }
                        if buf[1] & (1 << 5) == 0 {
                            break;
                        }
                        j += 1;
                    }
                }
                self.boot_entries.push(e);
            }
            if header_indicator != boot_entry_id::MORE_HEADERS {
                break;
            }
        }
        self.headers_error = error;
        Ok(())
    }

    fn open2(&mut self, cb: Option<&dyn OpenCallback>) -> R<()> {
        self.position = 0;
        let stream = self.stream.clone().unwrap();
        self.file_size = stream.size()?;
        if self.file_size < START_POS as u64 {
            return Err(InErr::False);
        }
        self.position = START_POS as u64;
        self.phy_size = self.position;
        self.buffer_pos = 0;

        loop {
            let mut sig = [0u8; 7];
            self.read_bytes(&mut sig)?;
            let ver = sig[6];
            if &sig[1..6] != b"CD001" {
                return Err(InErr::False);
            }
            if ver > 2 {
                return Err(InErr::False);
            }
            if sig[0] == vol_desc_type::TERMINATOR {
                break;
            }
            match sig[0] {
                vol_desc_type::BOOT_RECORD => {
                    self.boot_is_defined = true;
                    let mut id = [0u8; 32];
                    self.read_bytes(&mut id)?;
                    self.boot_system_id = id;
                    self.skip(32)?; // BootId
                    self.boot_system_use = self.read_vec(1977)?;
                }
                vol_desc_type::PRIMARY_VOL | vol_desc_type::SUPPLEMENTARY_VOL => {
                    let mut vd = self.read_volume_descriptor()?;
                    if sig[0] == vol_desc_type::PRIMARY_VOL {
                        // some burners write "Joliet" Escape Sequence to primary volume
                        vd.escape_sequence = [0; 32];
                    }
                    self.vol_descs.push(vd);
                }
                _ => {}
            }
        }
        if self.vol_descs.is_empty() {
            return Err(InErr::False);
        }
        let mut idx = self.vol_descs.len() - 1;
        while idx > 0 {
            if self.vol_descs[idx].is_joliet() {
                break;
            }
            idx -= 1;
        }
        self.main_vol_desc_index = idx;
        if self.vol_descs[idx].logical_block_size as u32 != BLOCK_SIZE {
            return Err(InErr::False);
        }
        for i in 0..self.vol_descs.len() {
            let s = self.vol_descs[i].get_volume_space_size_in_bytes();
            self.update_phy_size(0, s);
        }
        self.is_arc = true;

        self.dirs.clear();
        self.dirs.push(Dir { rec: self.vol_descs[idx].root_dir_record.clone(), parent: None, sub_items: Vec::new() });
        self.read_dir(0, 0, cb)?;
        self.create_refs(0);
        self.read_boot_info()?;

        for ri in 0..self.refs.len() {
            let r = self.refs[ri];
            for j in 0..r.num_extents {
                let it = self.dirs[r.dir].sub_items[(r.index + j) as usize];
                let rec = &self.dirs[it].rec;
                if !rec.is_dir() && rec.size != 0 {
                    let (loc, size) = (rec.extent_location, rec.size as u64);
                    self.update_phy_size(loc, size);
                }
            }
        }

        // find boot item for expand (UEFI Specification : 13.3.2.1. ISO-9660 and El Torito)
        self.expand_boot_entries_index = None;
        for (i, be) in self.boot_entries.iter().enumerate() {
            if be.sector_count <= 1 && be.boot_media_type == boot_media_type::NO_EMULATION {
                match self.expand_boot_entries_index {
                    None => self.expand_boot_entries_index = Some(i),
                    Some(k) if be.load_rba >= self.boot_entries[k].load_rba => self.expand_boot_entries_index = Some(i),
                    _ => {}
                }
            }
        }
        for i in 0..self.boot_entries.len() {
            let rba = self.boot_entries[i].load_rba;
            let size = self.get_boot_item_size(i);
            self.update_phy_size(rba, size);
        }

        if self.phy_size < self.file_size {
            let rem = self.file_size - self.phy_size;
            const REM_MAX: u64 = 1 << 21;
            if rem <= REM_MAX {
                // ReadZeroTail
                let mut buf = vec![0u8; 1 << 11];
                let mut pos = self.phy_size;
                let mut num_zeros = 0u64;
                let mut non_zeros = false;
                loop {
                    let n = stream.read_at(pos, &mut buf)?;
                    if n == 0 {
                        break;
                    }
                    if let Some(i) = buf[..n].iter().position(|&b| b != 0) {
                        non_zeros = true;
                        num_zeros += i as u64;
                        break;
                    }
                    num_zeros += n as u64;
                    pos += n as u64;
                    if num_zeros > REM_MAX {
                        break;
                    }
                }
                if !non_zeros {
                    self.phy_size += num_zeros;
                }
            }
        }
        Ok(())
    }

    /// CInArchive::Open. On failure the error flags stay set for `archive_property`.
    pub fn open(&mut self, stream: InStreamRef, cb: Option<&dyn OpenCallback>) -> Result<()> {
        self.clear();
        self.stream = Some(stream);
        self.num_files = 0;
        self.processed_bytes = 0;
        self.processed_bytes_prev = 0;
        let r = self.open2(cb);
        self.uniq_start_locations.clear();
        match r {
            Ok(()) => Ok(()),
            Err(InErr::Sys(e)) => Err(e),
            Err(InErr::UnexpectedEnd) => {
                self.unexpected_end = true;
                Err(SzError::NotArchive)
            }
            Err(InErr::Header) => {
                self.headers_error = true;
                Err(SzError::NotArchive)
            }
            Err(InErr::Endian) => {
                self.incorrect_big_endian = true;
                Err(SzError::NotArchive)
            }
            Err(InErr::False) => Err(SzError::NotArchive),
        }
    }

    pub fn get_boot_item_size(&self, index: usize) -> u64 {
        let be = &self.boot_entries[index];
        let mut size = be.get_size() as u64;
        match be.boot_media_type {
            boot_media_type::FLOPPY_1D2 => size = 1200 << 10,
            boot_media_type::FLOPPY_1D44 => size = 1440 << 10,
            boot_media_type::FLOPPY_2D88 => size = 2880 << 10,
            _ => {}
        }
        let start_pos = be.load_rba as u64 * BLOCK_SIZE as u64;
        if start_pos < self.file_size {
            let rem = self.file_size - start_pos;
            if self.expand_boot_entries_index == Some(index) || rem < size {
                size = rem;
            }
        }
        size
    }

    /// The record of `r` (first extent).
    pub fn ref_item(&self, r: &Ref) -> &DirRecord {
        &self.dirs[self.dirs[r.dir].sub_items[r.index as usize]].rec
    }

    /// Extent `e` of a multi-extent ref.
    pub fn ref_extent(&self, r: &Ref, e: u32) -> &DirRecord {
        &self.dirs[self.dirs[r.dir].sub_items[(r.index + e) as usize]].rec
    }

    /// CDir::GetPath (bytes, `/`-separated).
    pub fn get_path(&self, item: usize, check_susp: bool, skip_size: u32) -> Vec<u8> {
        let mut parts: Vec<&[u8]> = Vec::new();
        let mut cur = item;
        loop {
            parts.push(self.dirs[cur].rec.get_name_cur(check_susp, skip_size));
            match self.dirs[cur].parent {
                Some(p) if self.dirs[p].parent.is_some() => cur = p,
                _ => break,
            }
        }
        let mut s = Vec::new();
        for (i, p) in parts.iter().rev().enumerate() {
            if i != 0 {
                s.push(b'/');
            }
            s.extend_from_slice(p);
        }
        s
    }

    /// CDir::GetPathU (Joliet UCS-2 BE names).
    pub fn get_path_u(&self, item: usize) -> String {
        let mut parts: Vec<Vec<u16>> = Vec::new();
        let mut cur = item;
        loop {
            let fid = &self.dirs[cur].rec.file_id;
            let mut units = Vec::with_capacity(fid.len() / 2);
            for c in fid.chunks_exact(2) {
                if c[0] == 0 && c[1] == 0 {
                    break;
                }
                units.push(((c[0] as u16) << 8) | c[1] as u16);
            }
            parts.push(units);
            match self.dirs[cur].parent {
                Some(p) if self.dirs[p].parent.is_some() => cur = p,
                _ => break,
            }
        }
        let mut all: Vec<u16> = Vec::new();
        for (i, p) in parts.iter().rev().enumerate() {
            if i != 0 {
                all.push(b'/' as u16);
            }
            all.extend_from_slice(p);
        }
        char::decode_utf16(all.iter().copied()).map(|r| r.unwrap_or('\u{FFFD}')).collect()
    }

    /// Arena index of the first record of ref `r`.
    pub fn ref_item_index(&self, r: &Ref) -> usize {
        self.dirs[r.dir].sub_items[r.index as usize]
    }
}

/// Unused helper kept to mirror NVolDescType::kVolParttition naming.
#[allow(dead_code)]
const _VOL_PART: u8 = vol_desc_type::VOL_PARTITION;
#[allow(dead_code)]
const _VER: u8 = VERSION;
