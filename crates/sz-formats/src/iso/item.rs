//! Port of 7z2606-src/CPP/7zip/Archive/Iso/IsoItem.h and IsoHeader.{h,cpp}.

use super::extents::seconds_since_1601;
use sz_core::time::{prec, FileTime};

// ---- IsoHeader.h ----

pub mod vol_desc_type {
    pub const BOOT_RECORD: u8 = 0;
    pub const PRIMARY_VOL: u8 = 1;
    pub const SUPPLEMENTARY_VOL: u8 = 2;
    pub const VOL_PARTITION: u8 = 3;
    pub const TERMINATOR: u8 = 255;
}

pub const VERSION: u8 = 1;

pub mod file_flags {
    pub const DIRECTORY: u8 = 1 << 1;
    pub const NON_FINAL_EXTENT: u8 = 1 << 7;
}

/// kElToritoSpec (32 bytes compared).
pub const EL_TORITO_SPEC: &[u8; 32] = b"EL TORITO SPECIFICATION\0\0\0\0\0\0\0\0\0";

pub const START_POS: u32 = 0x8000;

pub mod boot_entry_id {
    pub const VALIDATION_ENTRY: u8 = 1;
    pub const INITIAL_ENTRY_NOT_BOOTABLE: u8 = 0;
    pub const INITIAL_ENTRY_BOOTABLE: u8 = 0x88;
    pub const MORE_HEADERS: u8 = 0x90;
    pub const FINAL_HEADER: u8 = 0x91;
    pub const EXTENSION_INDICATOR: u8 = 0x44;
}

pub mod boot_media_type {
    pub const NO_EMULATION: u8 = 0;
    pub const FLOPPY_1D2: u8 = 1;
    pub const FLOPPY_1D44: u8 = 2;
    pub const FLOPPY_2D88: u8 = 3;
    pub const HARD_DISK: u8 = 4;
}

// ---- IsoItem.h ----

/// CRecordingDateTime.
#[derive(Debug, Clone, Copy, Default)]
pub struct RecordingDateTime {
    pub year: u8,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    /// 15-minute intervals from GMT.
    pub gmt_offset: i8,
}

impl RecordingDateTime {
    pub fn get_file_time(&self) -> Option<FileTime> {
        let v = seconds_since_1601(
            self.year as u32 + 1900,
            self.month as u32,
            self.day as u32,
            self.hour as u32,
            self.minute as u32,
            self.second as u32,
        )?;
        let v = (v as i64 - (self.gmt_offset as i64) * 15 * 60) as u64;
        Some(FileTime::with_prec(v.wrapping_mul(10_000_000), prec::BASE))
    }
}

/// EPx: indexes of PX (POSIX attributes) fields.
pub const PX_MODE: u32 = 0;
pub const PX_LINKS: u32 = 1;
pub const PX_USER: u32 = 2;
pub const PX_GROUP: u32 = 3;
pub const PX_SERIAL_NUMBER: u32 = 4;

/// CDirRecord.
#[derive(Debug, Clone, Default)]
pub struct DirRecord {
    pub extent_location: u32,
    pub size: u32,
    pub date_time: RecordingDateTime,
    pub file_flags: u8,
    pub file_unit_size: u8,
    pub interleave_gap_size: u8,
    pub extended_attribute_record_len: u8,
    pub vol_sequence_number: u16,
    pub file_id: Vec<u8>,
    pub system_use: Vec<u8>,
}

impl DirRecord {
    pub fn are_multi_part_equal_with(&self, a: &DirRecord) -> bool {
        self.file_id == a.file_id && ((self.file_flags ^ a.file_flags) & !file_flags::NON_FINAL_EXTENT) == 0
    }
    pub fn is_dir(&self) -> bool {
        self.file_flags & file_flags::DIRECTORY != 0
    }
    pub fn is_non_final_extent(&self) -> bool {
        self.file_flags & file_flags::NON_FINAL_EXTENT != 0
    }
    pub fn is_system_item(&self) -> bool {
        self.file_id.len() == 1 && self.file_id[0] < 2
    }

    /// FindSuspRecord: returns the record payload (after the 4-byte header).
    pub fn find_susp_record(&self, skip_size: u32, id0: u8, id1: u8) -> Option<&[u8]> {
        let skip = skip_size as usize;
        if self.system_use.len() < skip {
            return None;
        }
        let mut p = &self.system_use[skip..];
        while p.len() >= 5 {
            let len = p[2] as usize;
            if len < 3 || len > p.len() {
                return None;
            }
            if p[0] == id0 && p[1] == id1 && p[3] == 1 {
                if len < 4 {
                    return None;
                }
                return Some(&p[4..len]);
            }
            p = &p[len..];
        }
        None
    }

    /// GetNameCur: the name bytes (RR `NM` if present, else the file id), cut at the first 0.
    pub fn get_name_cur(&self, check_susp: bool, skip_size: u32) -> &[u8] {
        let mut res: Option<&[u8]> = None;
        if check_susp {
            if let Some(r) = self.find_susp_record(skip_size, b'N', b'M') {
                if !r.is_empty() {
                    res = Some(&r[1..]);
                }
            }
        }
        let res = res.unwrap_or(&self.file_id);
        let n = res.iter().position(|&c| c == 0).unwrap_or(res.len());
        &res[..n]
    }

    /// GetSymLink (Rock Ridge SL record).
    pub fn get_sym_link(&self, skip_size: u32) -> Option<Vec<u8>> {
        let mut link = Vec::new();
        let p = self.find_susp_record(skip_size, b'S', b'L')?;
        if p.is_empty() || p[0] != 0 {
            return None;
        }
        let mut p = &p[1..];
        while !p.is_empty() {
            if p.len() < 2 {
                return None;
            }
            let flags = p[0];
            let cl = p[1] as usize;
            p = &p[2..];
            if cl > p.len() {
                return None;
            }
            let mut need_slash = false;
            if flags & (1 << 1) != 0 {
                link.extend_from_slice(b"./");
            } else if flags & (1 << 2) != 0 {
                link.extend_from_slice(b"../");
            } else if flags & (1 << 3) != 0 {
                link.push(b'/');
            } else {
                need_slash = true;
            }
            for &c in &p[..cl] {
                if c == 0 {
                    break;
                }
                link.push(c);
            }
            p = &p[cl..];
            if p.is_empty() {
                break;
            }
            if need_slash {
                link.push(b'/');
            }
        }
        Some(link)
    }

    fn get_le32_be32(p: &[u8]) -> Option<u32> {
        let v1 = u32::from_le_bytes(p[0..4].try_into().unwrap());
        let v2 = u32::from_be_bytes(p[4..8].try_into().unwrap());
        (v1 == v2).then_some(v1)
    }

    /// GetPx.
    pub fn get_px(&self, skip_size: u32, px_type: u32) -> Option<u32> {
        let p = self.find_susp_record(skip_size, b'P', b'X')?;
        let off = (px_type * 8) as usize;
        if p.len() < off + 8 {
            return None;
        }
        Self::get_le32_be32(&p[off..])
    }

    fn check_susp_at(p: &[u8]) -> Option<u32> {
        if p[0] == b'S' && p[1] == b'P' && p[2] == 0x7 && p[3] == 0x1 && p[4] == 0xBE && p[5] == 0xEF {
            Some(p[6] as u32)
        } else {
            None
        }
    }

    /// CheckSusp: returns the SUSP skip size if the SP record is present.
    pub fn check_susp(&self) -> Option<u32> {
        const MIN_LEN: usize = 7;
        let p = &self.system_use;
        if p.len() < MIN_LEN {
            return None;
        }
        if let Some(s) = Self::check_susp_at(p) {
            return Some(s);
        }
        const OFFSET2: usize = 14;
        if p.len() < OFFSET2 + MIN_LEN {
            return None;
        }
        Self::check_susp_at(&p[OFFSET2..])
    }
}
