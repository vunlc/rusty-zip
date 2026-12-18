//! Port of 7z2606-src/CPP/7zip/Archive/Tar/TarHeader.{h,cpp} and TarItem.h.

/// NFileHeader constants.
pub mod header {
    pub const RECORD_SIZE: usize = 512;
    pub const NAME_SIZE: usize = 100;
    pub const USER_NAME_SIZE: usize = 32;
    pub const GROUP_NAME_SIZE: usize = 32;
    pub const PREFIX_SIZE: usize = 155;
    pub const USTAR_MAGIC_OFFSET: u32 = 257;

    /// NLinkFlag.
    pub mod link_flag {
        pub const OLD_NORMAL: u8 = 0;
        pub const NORMAL: u8 = b'0';
        pub const HARD_LINK: u8 = b'1';
        pub const SYM_LINK: u8 = b'2';
        pub const CHARACTER: u8 = b'3';
        pub const BLOCK: u8 = b'4';
        pub const DIRECTORY: u8 = b'5';
        pub const FIFO: u8 = b'6';
        pub const CONTIGUOUS: u8 = b'7';
        pub const GNU_LONG_LINK: u8 = b'K';
        pub const GNU_LONG_NAME: u8 = b'L';
        pub const SPARSE: u8 = b'S';
        pub const LABEL: u8 = b'V';
        pub const PAX: u8 = b'x';
        pub const PAX_2: u8 = b'X';
        pub const GLOBAL: u8 = b'g';
        pub const DUMP_DIR: u8 = b'D';
    }

    pub const LONG_LINK: &[u8] = b"././@LongLink";
    pub const LONG_LINK2: &[u8] = b"@LongLink";

    /// NMagic.
    pub const POSIX_USTAR_00: [u8; 8] = *b"ustar\x0000";
    pub const GNU_USTAR: [u8; 8] = *b"ustar  \x00";
}

use header::link_flag as lf;

/// MyLinux.h st_mode constants.
pub mod lin {
    pub const S_IFMT: u32 = 0o170000;
    pub const S_IFSOCK: u32 = 0o140000;
    pub const S_IFLNK: u32 = 0o120000;
    pub const S_IFREG: u32 = 0o100000;
    pub const S_IFBLK: u32 = 0o060000;
    pub const S_IFDIR: u32 = 0o040000;
    pub const S_IFCHR: u32 = 0o020000;
    pub const S_IFIFO: u32 = 0o010000;
    pub const S_IRWXU: u32 = 0o700;
    pub const S_IRWXG: u32 = 0o070;
    pub const S_IRWXO: u32 = 0o007;

    pub fn is_chr(m: u32) -> bool {
        m & S_IFMT == S_IFCHR
    }
    pub fn is_blk(m: u32) -> bool {
        m & S_IFMT == S_IFBLK
    }
    pub fn is_fifo(m: u32) -> bool {
        m & S_IFMT == S_IFIFO
    }
    pub fn is_dir(m: u32) -> bool {
        m & S_IFMT == S_IFDIR
    }
    pub fn is_lnk(m: u32) -> bool {
        m & S_IFMT == S_IFLNK
    }
}

/// CSparseBlock.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SparseBlock {
    pub offset: u64,
    pub size: u64,
}

/// EPaxTimeRemoveZeroMode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaxTimeRemoveZeroMode {
    DontRemoveZero,
    RemoveZeroIfPureSecondOnly,
    RemoveZeroAlways,
}

/// CTimeOptions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeOptions {
    pub remove_zero_mode: PaxTimeRemoveZeroMode,
    pub num_digits_max: u32,
}

impl Default for TimeOptions {
    fn default() -> Self {
        TimeOptions { remove_zero_mode: PaxTimeRemoveZeroMode::RemoveZeroIfPureSecondOnly, num_digits_max: 0 }
    }
}

/// CPaxTime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaxTime {
    /// -1 means undefined.
    pub num_digits: i32,
    /// Smaller than 1G. Even if (sec < 0), larger ns means newer.
    pub ns: u32,
    pub sec: i64,
}

impl Default for PaxTime {
    fn default() -> Self {
        PaxTime { num_digits: -1, ns: 0, sec: 0 }
    }
}

impl PaxTime {
    pub fn get_sec(&self) -> i64 {
        if self.num_digits != -1 { self.sec } else { 0 }
    }
    pub fn is_defined(&self) -> bool {
        self.num_digits != -1
    }
    pub fn clear(&mut self) {
        *self = PaxTime::default();
    }
}

/// CPaxTimes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PaxTimes {
    pub mtime: PaxTime,
    pub atime: PaxTime,
    pub ctime: PaxTime,
}

impl PaxTimes {
    pub fn clear(&mut self) {
        *self = PaxTimes::default();
    }
}

/// CItem.
#[derive(Debug, Clone, Default)]
pub struct Item {
    pub pack_size: u64,
    pub size: u64,
    pub mtime: i64,

    pub link_flag: u8,
    pub device_major_defined: bool,
    pub device_minor_defined: bool,

    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub device_major: u32,
    pub device_minor: u32,

    pub name: Vec<u8>,
    pub link_name: Vec<u8>,
    pub user: Vec<u8>,
    pub group: Vec<u8>,

    pub magic: [u8; 8],

    pub pax_times: PaxTimes,

    pub sparse_blocks: Vec<SparseBlock>,
}

impl Item {
    pub fn set_magic_posix(&mut self, posix_mode: bool) {
        self.magic = if posix_mode { header::POSIX_USTAR_00 } else { header::GNU_USTAR };
    }

    pub fn is_sym_link(&self) -> bool {
        self.link_flag == lf::SYM_LINK && self.size == 0
    }
    pub fn is_hard_link(&self) -> bool {
        self.link_flag == lf::HARD_LINK
    }
    pub fn is_sparse(&self) -> bool {
        self.link_flag == lf::SPARSE
    }

    pub fn get_unpack_size(&self) -> u64 {
        if self.is_sym_link() { self.link_name.len() as u64 } else { self.size }
    }

    pub fn is_pax_extended_header(&self) -> bool {
        matches!(self.link_flag, lf::PAX | lf::PAX_2 | lf::GLOBAL)
    }

    pub fn get_combined_mode(&self) -> u32 {
        (self.mode & !lin::S_IFMT) | self.get_file_type_mode_from_link_flag()
    }

    pub fn set_link_flag_for_file(&mut self, mode: u32) {
        self.link_flag = if lin::is_chr(mode) {
            lf::CHARACTER
        } else if lin::is_blk(mode) {
            lf::BLOCK
        } else if lin::is_fifo(mode) {
            lf::FIFO
        } else {
            lf::NORMAL
        };
    }

    pub fn get_file_type_mode_from_link_flag(&self) -> u32 {
        match self.link_flag {
            lf::SYM_LINK => return lin::S_IFLNK,
            lf::BLOCK => return lin::S_IFBLK,
            lf::CHARACTER => return lin::S_IFCHR,
            lf::FIFO => return lin::S_IFIFO,
            _ => {}
        }
        if self.is_dir() { lin::S_IFDIR } else { lin::S_IFREG }
    }

    pub fn is_dir(&self) -> bool {
        match self.link_flag {
            lf::DIRECTORY | lf::DUMP_DIR => true,
            // GNU TAR uses last character as directory marker
            lf::OLD_NORMAL | lf::NORMAL | lf::SYM_LINK => self.name.last() == Some(&b'/'),
            _ => false,
        }
    }

    pub fn is_magic_ustar_5chars(&self) -> bool {
        self.magic[..5] == header::GNU_USTAR[..5]
    }
    pub fn is_magic_posix_ustar_00(&self) -> bool {
        self.magic == header::POSIX_USTAR_00
    }
    pub fn is_magic_gnu(&self) -> bool {
        self.magic == header::GNU_USTAR
    }

    pub fn get_pack_size_aligned(&self) -> u64 {
        self.pack_size.wrapping_add(0x1FF) & !0x1FFu64
    }

    /// That Header Warning is possible if (Size != 0) for dir item.
    pub fn is_there_warning(&self) -> bool {
        self.pack_size < self.size && self.link_flag == lf::DIRECTORY
    }
}

/// CUtf8Check (Common/UTFConvert.h).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Utf8Check {
    pub non_utf: bool,
    pub zero_char: bool,
    pub single_surrogate: bool,
    pub escape: bool,
    pub truncated: bool,
    pub max_high_point: u32,
}

impl Utf8Check {
    pub fn update(&mut self, c: &Utf8Check) {
        self.non_utf |= c.non_utf;
        self.zero_char |= c.zero_char;
        self.single_surrogate |= c.single_surrogate;
        self.escape |= c.escape;
        self.truncated |= c.truncated;
        self.max_high_point = self.max_high_point.max(c.max_high_point);
    }

    pub fn print_status(&self) -> String {
        let mut s = String::new();
        if self.non_utf {
            add_opt_spaced(&mut s, "non-UTF8");
        }
        if self.zero_char {
            add_opt_spaced(&mut s, "ZeroChar");
        }
        if self.single_surrogate {
            add_opt_spaced(&mut s, "SingleSurrogate");
        }
        if self.escape {
            add_opt_spaced(&mut s, "Escape");
        }
        if self.truncated {
            add_opt_spaced(&mut s, "Truncated");
        }
        if self.max_high_point != 0 {
            add_opt_spaced(&mut s, "MaxUnicode=");
            s.push_str(&self.max_high_point.to_string());
        }
        s
    }

    pub fn is_ok(&self, allow_reduced: bool) -> bool {
        if self.non_utf || self.single_surrogate || self.zero_char {
            return false;
        }
        if self.max_high_point >= 0x110000 {
            return false;
        }
        if self.truncated && !allow_reduced {
            return false;
        }
        true
    }

    /// Check_Buf: checks the full buffer (doesn't stop on zero char).
    pub fn check_buf(&mut self, src: &[u8]) {
        *self = Utf8Check::default();
        let mut i = 0;
        let size = src.len();
        while i < size {
            let c = src[i];
            i += 1;
            if c == 0 {
                self.zero_char = true;
                continue;
            }
            if c < 0x80 {
                continue;
            }
            if c < 0xC0 + 2 {
                self.non_utf = true;
                continue;
            }
            let start = |n: u32| 0x100u32 - (1u32 << (7 - n));
            let cc = c as u32;
            let mut val = cc;
            let mut num_bytes: u32;
            if cc < start(2) {
                num_bytes = 1;
                val -= start(1);
            } else if cc < start(3) {
                num_bytes = 2;
                val -= start(2);
            } else if cc < start(4) {
                num_bytes = 3;
                val -= start(3);
            } else if cc < start(5) {
                num_bytes = 4;
                val -= start(4);
            } else if cc < start(6) {
                num_bytes = 5;
                val -= start(5);
            } else {
                self.non_utf = true;
                continue;
            }
            let rem = size - i;
            let mut pos = 0usize;
            loop {
                if pos == rem {
                    break;
                }
                let c2 = (src[i + pos] as u32).wrapping_sub(0x80);
                if c2 >= 0x40 {
                    break;
                }
                val = (val << 6) | c2;
                if pos == 0 && val < ((1u32 << 7) >> num_bytes) {
                    break;
                }
                pos += 1;
                num_bytes -= 1;
                if num_bytes == 0 {
                    break;
                }
            }
            if num_bytes != 0 {
                if pos == rem {
                    self.truncated = true;
                } else {
                    self.non_utf = true;
                    continue;
                }
            }
            // IS_ESCAPE_POINT(val, 0): UTF_ESCAPE_BASE 0xef00
            if val & 0xFFFF_FF80 == 0xEF00 + 0x80 {
                self.escape = true;
            }
            if self.max_high_point < val {
                self.max_high_point = val;
            }
            if val & 0xFFFF_F800 == 0xD800 {
                self.single_surrogate = true;
            }
            i += pos;
        }
    }
}

/// AString::Add_OptSpaced.
pub fn add_opt_spaced(s: &mut String, add: &str) {
    if !s.is_empty() {
        s.push(' ');
    }
    s.push_str(add);
}

/// CEncodingCharacts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodingCharacts {
    pub is_ascii: bool,
    pub utf_check: Utf8Check,
}

impl Default for EncodingCharacts {
    fn default() -> Self {
        EncodingCharacts { is_ascii: true, utf_check: Utf8Check::default() }
    }
}

impl EncodingCharacts {
    pub fn clear(&mut self) {
        *self = EncodingCharacts::default();
    }

    pub fn update(&mut self, ec: &EncodingCharacts) {
        if !ec.is_ascii {
            self.is_ascii = false;
        }
        self.utf_check.update(&ec.utf_check);
    }

    pub fn check(&mut self, s: &[u8]) {
        self.is_ascii = s.is_ascii();
        if !self.is_ascii {
            self.utf_check.check_buf(s);
        }
    }

    pub fn get_characts_string(&self) -> String {
        let mut s = String::new();
        if self.is_ascii {
            s.push_str("ASCII");
        } else {
            add_opt_spaced(&mut s, if self.utf_check.is_ok(false) { "UTF8" } else { "UTF8-ERROR" });
            let s2 = self.utf_check.print_status();
            // Add_Space_if_NotEmpty + s2
            s.push(' ');
            s.push_str(&s2);
        }
        s
    }
}

/// CPaxExtra.
#[derive(Debug, Clone, Default)]
pub struct PaxExtra {
    pub record_path: Vec<u8>,
    pub raw_lines: Vec<u8>,
}

impl PaxExtra {
    pub fn clear(&mut self) {
        self.record_path.clear();
        self.raw_lines.clear();
    }

    pub fn print_to_string(&self, s: &mut Vec<u8>) {
        if !self.record_path.is_empty() {
            s.extend_from_slice(&self.record_path);
            s.push(b'\n');
        }
        if !self.raw_lines.is_empty() {
            s.extend_from_slice(&self.raw_lines);
        }
    }
}

/// CItemEx.
#[derive(Debug, Clone, Default)]
pub struct ItemEx {
    pub item: Item,

    pub header_error: bool,
    pub method_error: bool,

    pub is_signed_checksum: bool,
    pub prefix_was_used: bool,

    pub pax_error: bool,
    pub pax_overflow: bool,
    pub pax_path_was_used: bool,
    pub pax_link_was_used: bool,
    pub pax_size_was_used: bool,

    pub mtime_is_bin: bool,
    pub pack_size_is_bin: bool,
    pub size_is_bin: bool,

    pub long_name_was_used: bool,
    pub long_name_was_used_2: bool,

    pub long_link_was_used: bool,
    pub long_link_was_used_2: bool,

    pub header_pos: u64,
    pub header_size: u64,

    pub num_pax_records: u64,
    pub pax_extra: PaxExtra,
    pub schily_fflags: Vec<u8>,

    pub encoding_characts: EncodingCharacts,
}

impl std::ops::Deref for ItemEx {
    type Target = Item;
    fn deref(&self) -> &Item {
        &self.item
    }
}

impl std::ops::DerefMut for ItemEx {
    fn deref_mut(&mut self) -> &mut Item {
        &mut self.item
    }
}

impl ItemEx {
    pub fn get_data_pos(&self) -> u64 {
        self.header_pos + self.header_size
    }
    pub fn get_full_size_aligned(&self) -> u64 {
        self.header_size + self.get_pack_size_aligned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn utf8_check() {
        let mut c = Utf8Check::default();
        c.check_buf("añ€😀".as_bytes());
        assert!(c.is_ok(false));
        assert_eq!(c.max_high_point, 0x1F600);
        c.check_buf(&[b'a', 0xFF, b'b']);
        assert!(c.non_utf);
        c.check_buf(&[0xE2, 0x82]);
        assert!(c.truncated);
        let mut e = EncodingCharacts::default();
        e.check(b"abc");
        assert_eq!(e.get_characts_string(), "ASCII");
        e.check("ñ".as_bytes());
        assert_eq!(e.get_characts_string(), "UTF8 MaxUnicode=241");
    }
}
