//! Port of 7z2606-src/CPP/7zip/Archive/Rar/RarItem.h and the `CItem` methods of
//! RarHandler.cpp (RAR 1.5 - 4.x file items).

use super::header::file;

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;

/// `CRarTime`.
#[derive(Debug, Clone, Copy, Default)]
pub struct RarTime {
    pub dos_time: u32,
    pub low_second: u8,
    pub sub_time: [u8; 3],
}

/// `CItem`.
#[derive(Debug, Clone, Default)]
pub struct Item {
    pub size: u64,
    pub pack_size: u64,

    pub ctime: RarTime,
    pub atime: RarTime,
    pub mtime: RarTime,

    pub file_crc: u32,
    pub attrib: u32,

    pub flags: u16,
    pub host_os: u8,
    pub unpack_version: u8,
    pub method: u8,

    pub ctime_defined: bool,
    pub atime_defined: bool,

    /// Raw (OEM / UTF-8) name bytes.
    pub name: Vec<u8>,
    /// Decoded unicode name (UTF-16 units).
    pub unicode_name: Vec<u16>,

    pub salt: [u8; 8],

    pub position: u64,
    pub main_part_size: u32,
    pub comment_size: u16,
    pub align_size: u16,
}

/// `MY_LIN_S_ISDIR`.
fn lin_s_isdir(a: u32) -> bool {
    (a & 0o170000) == 0o040000
}

impl Item {
    pub fn is_size_defined(&self) -> bool {
        self.size != u64::MAX
    }
    pub fn is_encrypted(&self) -> bool {
        self.flags & file::ENCRYPTED != 0
    }
    pub fn is_solid(&self) -> bool {
        self.flags & file::SOLID != 0
    }
    pub fn is_commented(&self) -> bool {
        self.flags & file::COMMENT != 0
    }
    pub fn is_split_before(&self) -> bool {
        self.flags & file::SPLIT_BEFORE != 0
    }
    pub fn is_split_after(&self) -> bool {
        self.flags & file::SPLIT_AFTER != 0
    }
    pub fn has_salt(&self) -> bool {
        self.flags & file::SALT != 0
    }
    pub fn has_ext_time(&self) -> bool {
        self.flags & file::EXT_TIME != 0
    }
    pub fn has_unicode_name(&self) -> bool {
        self.flags & file::UNICODE_NAME != 0
    }
    pub fn is_old_version(&self) -> bool {
        self.flags & file::OLD_VERSION != 0
    }
    pub fn get_dict_size(&self) -> u32 {
        (self.flags as u32 >> file::DICT_BIT_START) & file::DICT_MASK
    }

    /// `CItem::IsDir`.
    pub fn is_dir(&self) -> bool {
        if self.get_dict_size() == file::DICT_DIRECTORY_VALUE {
            return true;
        }
        match self.host_os {
            file::HOST_MSDOS | file::HOST_OS2 | file::HOST_WIN32 => {
                if self.attrib & FILE_ATTRIBUTE_DIRECTORY != 0 {
                    return true;
                }
            }
            file::HOST_UNIX | file::HOST_BEOS if lin_s_isdir(self.attrib) => {
                return true;
            }
            _ => {}
        }
        false
    }

    /// `CItem::IgnoreItem`.
    pub fn ignore_item(&self) -> bool {
        match self.host_os {
            file::HOST_MSDOS | file::HOST_OS2 | file::HOST_WIN32 => self.attrib & file::LABEL_FILE_ATTRIBUTE != 0,
            _ => false,
        }
    }

    /// `CItem::GetWinAttrib`.
    pub fn get_win_attrib(&self) -> u32 {
        let mut a = match self.host_os {
            file::HOST_MSDOS | file::HOST_OS2 | file::HOST_WIN32 => self.attrib,
            file::HOST_UNIX | file::HOST_BEOS => (self.attrib << 16) | 0x8000,
            _ => 0,
        };
        if self.is_dir() {
            a |= FILE_ATTRIBUTE_DIRECTORY;
        }
        a
    }

    /// `CItem::GetName`: MultiByteToUnicodeString(Name, CP_OEMCP), which is ConvertUTF8ToUnicode
    /// on macOS (invalid bytes become U+EF00 + byte).
    pub fn get_name(&self) -> String {
        if self.has_unicode_name() && !self.unicode_name.is_empty() {
            return String::from_utf16_lossy(&self.unicode_name);
        }
        crate::common::utf_convert::utf8_to_unicode(&self.name)
    }

    pub fn get_full_size(&self) -> u64 {
        self.main_part_size as u64 + self.comment_size as u64 + self.align_size as u64 + self.pack_size
    }
    pub fn get_comment_position(&self) -> u64 {
        self.position + self.main_part_size as u64
    }
    pub fn get_data_position(&self) -> u64 {
        self.get_comment_position() + self.comment_size as u64 + self.align_size as u64
    }
}
