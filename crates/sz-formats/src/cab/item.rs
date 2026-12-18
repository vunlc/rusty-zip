//! Port of 7z2606-src/CPP/7zip/Archive/Cab/CabItem.h.

use super::header::{folder_index, FILE_NAME_IS_UTF8_MASK};

pub const NUM_METHODS_MAX: usize = 16;

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;

#[derive(Debug, Clone, Copy, Default)]
pub struct Folder {
    /// offset of the first CFDATA block in this folder
    pub data_start: u32,
    /// number of CFDATA blocks in this folder
    pub num_data_blocks: u16,
    pub method_major: u8,
    pub method_minor: u8,
}

impl Folder {
    pub fn is_method_equal_to(&self, f: &Folder) -> bool {
        self.method_major == f.method_major && self.method_minor == f.method_minor
    }
    pub fn get_method(&self) -> u8 {
        self.method_major & 0xF
    }
}

#[derive(Debug, Clone, Default)]
pub struct Item {
    pub name: Vec<u8>,
    pub offset: u32,
    pub size: u32,
    pub time: u32,
    pub folder_index: u16,
    pub attributes: u16,
}

impl Item {
    pub fn get_end_offset(&self) -> u64 {
        self.offset as u64 + self.size as u64
    }
    /// v26.03: all items are shown as files; FILE_ATTRIBUTE_DIRECTORY is masked out.
    pub fn get_win_attrib(&self) -> u32 {
        self.attributes as u32 & !(FILE_NAME_IS_UTF8_MASK as u32 | FILE_ATTRIBUTE_DIRECTORY)
    }
    pub fn is_name_utf(&self) -> bool {
        self.attributes & FILE_NAME_IS_UTF8_MASK != 0
    }
    pub fn continued_from_prev(&self) -> bool {
        self.folder_index == folder_index::CONTINUED_FROM_PREV
            || self.folder_index == folder_index::CONTINUED_PREV_AND_NEXT
    }
    /// in: `num_folders > 0` is expected.
    pub fn get_folder_index(&self, num_folders: usize) -> usize {
        match self.folder_index {
            folder_index::CONTINUED_FROM_PREV | folder_index::CONTINUED_PREV_AND_NEXT => 0,
            folder_index::CONTINUED_TO_NEXT => num_folders.wrapping_sub(1),
            fi => fi as usize,
        }
    }
}

/// UTF-8 to Unicode the way 7-Zip does it on POSIX systems (ConvertUTF8ToUnicode and
/// MultiByteToUnicodeString(CP_ACP) with a UTF-8 locale): bytes that are not part of a valid
/// UTF-8 sequence are mapped to the escape points U+EF00 + byte.
pub fn utf8_to_unicode_escaped(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len());
    for chunk in b.utf8_chunks() {
        s.push_str(chunk.valid());
        for &c in chunk.invalid() {
            s.push(char::from_u32(0xEF00 + c as u32).unwrap_or('\u{FFFD}'));
        }
    }
    s
}
