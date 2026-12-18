//! Port of 7z2606-src/CPP/7zip/Archive/Rar/Rar5Handler.h and the item / record parsing parts
//! of Rar5Handler.cpp (`ReadVarInt`, `CLinkInfo`, `CCryptoInfo`, `CItem::FindExtra`,
//! `CItem::PrintInfo`, `CInArcInfo::ParseExtra`).

use super::add_opt_spaced;

pub mod header_flags {
    pub const EXTRA: u64 = 1 << 0;
    pub const DATA: u64 = 1 << 1;
    pub const PREV_VOL: u32 = 1 << 3;
    pub const NEXT_VOL: u32 = 1 << 4;
}

pub mod header_type {
    pub const ARC: u64 = 1;
    pub const FILE: u64 = 2;
    pub const SERVICE: u64 = 3;
    pub const ARC_ENCRYPT: u64 = 4;
    pub const END_OF_ARC: u64 = 5;
}

pub mod arc_flags {
    pub const VOL: u64 = 1 << 0;
    pub const VOL_NUMBER: u64 = 1 << 1;
    pub const SOLID: u64 = 1 << 2;
}

pub const ARC_EXTRA_RECORD_TYPE_LOCATOR: u64 = 1;
pub const ARC_EXTRA_RECORD_TYPE_METADATA: u64 = 2;

pub mod locator_flags {
    pub const QUICK_OPEN: u64 = 1 << 0;
    pub const RECOVERY: u64 = 1 << 1;
}

pub mod metadata_flags {
    pub const ARC_NAME: u64 = 1 << 0;
    pub const CTIME: u64 = 1 << 1;
    pub const UNIX_TIME: u64 = 1 << 2;
    pub const NANO_SEC: u64 = 1 << 3;
}

pub mod file_flags {
    pub const IS_DIR: u32 = 1 << 0;
    pub const UNIX_TIME: u32 = 1 << 1;
    pub const CRC32: u32 = 1 << 2;
    pub const UNKNOWN_SIZE: u32 = 1 << 3;
}

pub mod method_flags {
    pub const SOLID: u32 = 1 << 6;
    pub const RAR5_COMPAT: u32 = 1 << 20;
}

pub const ARC_END_FLAGS_MORE_VOLS: u64 = 1;

pub const HOST_WINDOWS: u64 = 0;
pub const HOST_UNIX: u64 = 1;

pub mod extra_id {
    pub const CRYPTO: u64 = 1;
    pub const HASH: u64 = 2;
    pub const TIME: u64 = 3;
    pub const VERSION: u64 = 4;
    pub const LINK: u64 = 5;
    pub const UNIX_OWNER: u64 = 6;
    pub const SUBDATA: u64 = 7;
}

pub const CRYPTO_ALGO_AES: u64 = 0;

pub mod crypto_flags {
    pub const PSW_CHECK: u64 = 1 << 0;
    pub const USE_MAC: u64 = 1 << 1;
}

pub const HASH_ID_BLAKE2SP: u8 = 0;
pub const BLAKE2S_DIGEST_SIZE: usize = 32;

pub mod time_record {
    pub const INDEX_MTIME: u32 = 0;
    pub const INDEX_CTIME: u32 = 1;
    pub const INDEX_ATIME: u32 = 2;
    pub const UNIX_TIME: u64 = 1 << 0;
    pub const MTIME: u64 = 1 << 1;
    pub const CTIME: u64 = 1 << 2;
    pub const ATIME: u64 = 1 << 3;
    pub const UNIX_NS: u64 = 1 << 4;
}

pub mod link_type {
    pub const UNIX_SYM_LINK: u64 = 1;
    pub const WIN_SYM_LINK: u64 = 2;
    pub const WIN_JUNCTION: u64 = 3;
    pub const HARD_LINK: u64 = 4;
    pub const FILE_COPY: u64 = 5;
}

pub const LINK_FLAGS_TARGET_IS_DIR: u64 = 1 << 0;

static EXTRA_TYPES: [&str; 8] = ["0", "Crypto", "Hash", "Time", "Version", "Link", "UnixOwner", "Subdata"];
static LINK_TYPES: [&str; 6] = ["0", "UnixSymLink", "WinSymLink", "WinJunction", "HardLink", "FileCopy"];
static EXTRA_TIME_FLAGS: [char; 5] = ['u', 'M', 'C', 'A', 'n'];

/// `ReadVarInt` (strict: an unterminated number is an error). Returns `(bytes used, value)`;
/// 0 bytes means error.
pub fn read_var_int(p: &[u8]) -> (usize, u64) {
    let max = p.len().min(10);
    let mut val = 0u64;
    let mut i = 0;
    while i < max {
        let b = p[i];
        val |= ((b & 0x7F) as u64) << (7 * i);
        i += 1;
        if b & 0x80 == 0 {
            return (i, val);
        }
    }
    (0, 0)
}

/// Cursor for the `PARSE_VAR_INT` macro.
pub struct Parser<'a> {
    pub p: &'a [u8],
}

impl<'a> Parser<'a> {
    pub fn var(&mut self) -> Option<u64> {
        let (n, v) = read_var_int(self.p);
        if n == 0 {
            return None;
        }
        self.p = &self.p[n..];
        Some(v)
    }
}

/// `CLinkInfo`.
#[derive(Debug, Clone, Copy, Default)]
pub struct LinkInfo {
    pub link_type: u64,
    pub flags: u64,
    pub name_offset: usize,
    pub name_len: usize,
}

impl LinkInfo {
    pub fn parse(p0: &[u8]) -> Option<LinkInfo> {
        let mut ps = Parser { p: p0 };
        let link_type = ps.var()?;
        let flags = ps.var()?;
        let len = ps.var()?;
        if ps.p.len() as u64 != len {
            return None;
        }
        Some(LinkInfo { link_type, flags, name_len: len as usize, name_offset: p0.len() - ps.p.len() })
    }
}

/// `CCryptoInfo`.
#[derive(Debug, Clone, Copy, Default)]
pub struct CryptoInfo {
    pub algo: u64,
    pub flags: u64,
    pub cnt: u8,
}

impl CryptoInfo {
    pub fn use_mac(&self) -> bool {
        self.flags & crypto_flags::USE_MAC != 0
    }
    pub fn is_there_check(&self) -> bool {
        self.flags & crypto_flags::PSW_CHECK != 0
    }
    /// `CCryptoInfo::Parse`: fills what it can, returns whether the record is valid.
    pub fn parse(&mut self, p: &[u8]) -> bool {
        self.algo = 0;
        self.flags = 0;
        self.cnt = 0;
        let mut ps = Parser { p };
        let Some(a) = ps.var() else { return false };
        self.algo = a;
        let Some(f) = ps.var() else { return false };
        self.flags = f;
        if !ps.p.is_empty() {
            self.cnt = ps.p[0];
        }
        ps.p.len() == 1 + 16 + 16 + if self.is_there_check() { 12 } else { 0 }
    }
}

/// `CItem`.
#[derive(Debug, Clone)]
pub struct Item {
    pub common_flags: u32,
    pub flags: u32,
    pub record_type: u8,
    pub version_defined: bool,
    pub acl: i32,
    /// UTF-8 name bytes.
    pub name: Vec<u8>,
    pub vol_index: u32,
    pub next_item: i32,
    pub unix_mtime: u32,
    pub crc: u32,
    pub attrib: u32,
    pub method: u32,
    pub extra: Vec<u8>,
    pub size: u64,
    pub pack_size: u64,
    pub host_os: u64,
    pub data_pos: u64,
    pub version: u64,
}

impl Default for Item {
    fn default() -> Self {
        Item {
            common_flags: 0,
            flags: 0,
            record_type: 0,
            version_defined: false,
            acl: -1,
            name: Vec::new(),
            vol_index: 0,
            next_item: -1,
            unix_mtime: 0,
            crc: 0,
            attrib: 0,
            method: 0,
            extra: Vec::new(),
            size: 0,
            pack_size: 0,
            host_os: 0,
            data_pos: 0,
            version: 0,
        }
    }
}

/// `MY_LIN_S_ISLNK`.
pub fn lin_s_islnk(a: u32) -> bool {
    (a & 0o170000) == 0o120000
}

impl Item {
    /// `CItem::Clear`.
    pub fn clear(&mut self) {
        self.vol_index = 0;
        self.next_item = -1;
        self.version_defined = false;
        self.version = 0;
        self.name.clear();
        self.extra.clear();
        self.acl = -1;
    }

    pub fn is_split_before(&self) -> bool {
        self.common_flags & header_flags::PREV_VOL != 0
    }
    pub fn is_split_after(&self) -> bool {
        self.common_flags & header_flags::NEXT_VOL != 0
    }
    pub fn is_split(&self) -> bool {
        self.common_flags & (header_flags::PREV_VOL | header_flags::NEXT_VOL) != 0
    }
    pub fn is_dir(&self) -> bool {
        self.flags & file_flags::IS_DIR != 0
    }
    pub fn has_unix_mtime(&self) -> bool {
        self.flags & file_flags::UNIX_TIME != 0
    }
    pub fn has_crc(&self) -> bool {
        self.flags & file_flags::CRC32 != 0
    }
    pub fn is_unknown_size(&self) -> bool {
        self.flags & file_flags::UNKNOWN_SIZE != 0
    }
    pub fn is_next_for_item(&self, prev: &Item) -> bool {
        !self.is_dir() && !prev.is_dir() && self.is_split_before() && prev.is_split_after() && self.name == prev.name
    }
    pub fn is_solid(&self) -> bool {
        self.method & method_flags::SOLID != 0
    }
    pub fn is_rar5_compat(&self) -> bool {
        self.method & method_flags::RAR5_COMPAT != 0
    }
    pub fn get_rar5_compat_bit(&self) -> u32 {
        (self.method >> 20) & 1
    }
    pub fn get_algo_version_raw_bits(&self) -> u32 {
        self.method & 0x3F
    }
    pub fn get_algo_version_huff_rev(&self) -> u32 {
        let mut w = self.method & 0x3F;
        if w == 1 && self.is_rar5_compat() {
            w = 0;
        }
        w
    }
    pub fn get_method(&self) -> u32 {
        (self.method >> 7) & 0x7
    }
    pub fn get_dict_size_main(&self) -> u32 {
        (self.method >> 10) & if self.get_algo_version_raw_bits() == 0 { 0xf } else { 0x1f }
    }
    pub fn get_dict_size_frac(&self) -> u32 {
        if self.get_algo_version_raw_bits() == 0 {
            return 0;
        }
        (self.method >> 15) & 0x1f
    }
    pub fn get_dict_size64(&self) -> u64 {
        let algo = self.get_algo_version_raw_bits();
        if algo <= 1 {
            let mut w = 32u64;
            if algo == 1 {
                w += self.get_dict_size_frac() as u64;
            }
            return w << (12 + self.get_dict_size_main());
        }
        0
    }
    pub fn is_service(&self) -> bool {
        self.record_type as u64 == header_type::SERVICE
    }
    pub fn is_stm(&self) -> bool {
        self.is_service() && self.name == b"STM"
    }
    pub fn is_cmt(&self) -> bool {
        self.is_service() && self.name == b"CMT"
    }
    pub fn is_acl(&self) -> bool {
        self.is_service() && self.name == b"ACL"
    }

    /// `CItem::FindExtra`: returns `(offset, record data size)`.
    pub fn find_extra(&self, extra_id: u64) -> Option<(usize, usize)> {
        let extra = &self.extra;
        let mut offset = 0usize;
        loop {
            let mut rem = extra.len() - offset;
            if rem == 0 {
                return None;
            }
            {
                let (num, size) = read_var_int(&extra[offset..offset + rem]);
                if num == 0 {
                    return None;
                }
                offset += num;
                rem -= num;
                if size > rem as u64 {
                    return None;
                }
                rem = size as usize;
            }
            {
                let (num, id) = read_var_int(&extra[offset..offset + rem]);
                if num == 0 {
                    return None;
                }
                offset += num;
                rem -= num;
                // RAR 5.21- stored (size-1) for the Subdata record of service headers.
                if id == extra_id::SUBDATA && self.record_type as u64 == header_type::SERVICE && rem + 1 == extra.len() - offset {
                    rem += 1;
                }
                if id == extra_id {
                    return Some((offset, rem));
                }
                offset += rem;
            }
        }
    }

    /// `CItem::PrintInfo`.
    pub fn print_info(&self, s: &mut String) {
        let extra = &self.extra;
        let mut offset = 0usize;
        loop {
            let mut rem = extra.len() - offset;
            if rem == 0 {
                return;
            }
            {
                let (num, size) = read_var_int(&extra[offset..offset + rem]);
                if num == 0 {
                    return;
                }
                offset += num;
                rem -= num;
                if size > rem as u64 {
                    break;
                }
                rem = size as usize;
            }
            let id;
            {
                let (num, v) = read_var_int(&extra[offset..offset + rem]);
                if num == 0 {
                    break;
                }
                id = v;
                offset += num;
                rem -= num;
            }
            if id == extra_id::SUBDATA && self.record_type as u64 == header_type::SERVICE && rem + 1 == extra.len() - offset {
                rem += 1;
            }
            if !s.is_empty() {
                s.push(' ');
            }
            print_type(s, &EXTRA_TYPES, id);
            if id == extra_id::TIME {
                let (num, mut flags) = read_var_int(&extra[offset..offset + rem]);
                if num != 0 {
                    s.push(':');
                    for (i, c) in EXTRA_TIME_FLAGS.iter().enumerate() {
                        if flags & (1u64 << i) != 0 {
                            s.push(*c);
                        }
                    }
                    flags &= !((1u64 << EXTRA_TIME_FLAGS.len()) - 1);
                    if flags != 0 {
                        s.push('_');
                        s.push_str(&format!("0x{flags:X}"));
                    }
                }
            } else if id == extra_id::LINK
                && let Some(li) = LinkInfo::parse(&extra[offset..offset + rem])
            {
                s.push(':');
                print_type(s, &LINK_TYPES, li.link_type);
                let mut flags = li.flags;
                if flags != 0 {
                    s.push(':');
                    if flags & LINK_FLAGS_TARGET_IS_DIR != 0 {
                        s.push('D');
                        flags &= !LINK_FLAGS_TARGET_IS_DIR;
                    }
                    if flags != 0 {
                        s.push('_');
                        s.push_str(&format!("0x{flags:X}"));
                    }
                }
            }
            offset += rem;
        }
        add_opt_spaced(s, "ERROR");
    }

    pub fn is_encrypted(&self) -> bool {
        self.find_extra(extra_id::CRYPTO).is_some()
    }

    /// `FindExtra_Blake`: offset of the 32-byte BLAKE2sp digest.
    pub fn find_extra_blake(&self) -> Option<usize> {
        let (offset, size) = self.find_extra(extra_id::HASH)?;
        if size == BLAKE2S_DIGEST_SIZE + 1 && self.extra[offset] == HASH_ID_BLAKE2SP {
            return Some(offset + 1);
        }
        None
    }

    /// `FindExtra_Version`.
    pub fn find_extra_version(&self) -> Option<u64> {
        let (offset, size) = self.find_extra(extra_id::VERSION)?;
        let mut ps = Parser { p: &self.extra[offset..offset + size] };
        let _flags = ps.var()?;
        let version = ps.var()?;
        if ps.p.is_empty() { Some(version) } else { None }
    }

    /// `FindExtra_Link` (name offset is relative to `extra`).
    pub fn find_extra_link(&self) -> Option<LinkInfo> {
        let (offset, size) = self.find_extra(extra_id::LINK)?;
        let mut li = LinkInfo::parse(&self.extra[offset..offset + size])?;
        li.name_offset += offset;
        Some(li)
    }

    pub fn is_copy_link(&self) -> bool {
        matches!(self.find_extra_link(), Some(l) if l.link_type == link_type::FILE_COPY)
    }
    pub fn is_hard_link(&self) -> bool {
        matches!(self.find_extra_link(), Some(l) if l.link_type == link_type::HARD_LINK)
    }
    pub fn is_copy_link_or_hard_link(&self) -> bool {
        matches!(self.find_extra_link(), Some(l) if l.link_type == link_type::FILE_COPY || l.link_type == link_type::HARD_LINK)
    }
    pub fn need_use_as_copy_link(&self) -> bool {
        self.pack_size == 0 && self.is_copy_link()
    }
    pub fn need_use_as_hard_link(&self) -> bool {
        self.pack_size == 0 && self.is_hard_link()
    }
    pub fn need_use_as_copy_link_or_hard_link(&self) -> bool {
        self.pack_size == 0 && self.is_copy_link_or_hard_link()
    }

    /// `CItem::Link_to_Prop`.
    pub fn link_to_prop(&self, lt: u64) -> Option<String> {
        let link = self.find_extra_link()?;
        let mut is_windows = self.host_os == HOST_WINDOWS;
        if link.link_type != lt {
            if lt != link_type::UNIX_SYM_LINK {
                return None;
            }
            match link.link_type {
                link_type::UNIX_SYM_LINK => is_windows = false,
                link_type::WIN_SYM_LINK | link_type::WIN_JUNCTION => is_windows = true,
                _ => return None,
            }
        }
        let raw = &self.extra[link.name_offset..link.name_offset + link.name_len];
        // SetFrom_CalcLen: stops at the first zero byte
        let raw = &raw[..raw.iter().position(|&b| b == 0).unwrap_or(raw.len())];
        let mut s = crate::common::utf_convert::utf8_to_unicode(raw);
        // v25.00: Windows slashes are converted to Linux slashes
        if is_windows {
            s = s.replace('\\', "/");
        }
        Some(s)
    }

    /// `GetAltStreamName`.
    pub fn get_alt_stream_name(&self) -> Option<Vec<u8>> {
        let (offset, size) = self.find_extra(extra_id::SUBDATA)?;
        let raw = &self.extra[offset..offset + size];
        Some(raw[..raw.iter().position(|&b| b == 0).unwrap_or(raw.len())].to_vec())
    }

    /// `CItem::GetWinAttrib`.
    pub fn get_win_attrib(&self) -> u32 {
        let mut a = match self.host_os {
            HOST_WINDOWS => self.attrib,
            HOST_UNIX => (self.attrib << 16) | 0x8000,
            _ => 0,
        };
        if self.is_dir() {
            a |= 0x10;
        }
        a
    }

    pub fn get_data_position(&self) -> u64 {
        self.data_pos
    }
}

/// `PrintType`.
fn print_type(s: &mut String, table: &[&str], val: u64) {
    if val < table.len() as u64 {
        s.push_str(table[val as usize]);
    } else {
        s.push_str(&val.to_string());
    }
}

/// `CInArcInfo::CLocator`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Locator {
    pub flags: u64,
    pub quick_open: u64,
    pub recovery: u64,
}

impl Locator {
    pub fn is_quick_open(&self) -> bool {
        self.flags & locator_flags::QUICK_OPEN != 0
    }
    pub fn is_recovery(&self) -> bool {
        self.flags & locator_flags::RECOVERY != 0
    }
    fn parse(&mut self, p: &[u8]) -> bool {
        self.flags = 0;
        self.quick_open = 0;
        self.recovery = 0;
        let mut ps = Parser { p };
        let Some(f) = ps.var() else { return false };
        self.flags = f;
        if self.is_quick_open() {
            let Some(v) = ps.var() else { return false };
            self.quick_open = v;
        }
        if self.is_recovery() {
            let Some(v) = ps.var() else { return false };
            self.recovery = v;
        }
        true
    }
}

/// `CInArcInfo::CMetadata`.
#[derive(Debug, Clone, Default)]
pub struct Metadata {
    pub flags: u64,
    pub ctime: u64,
    pub arc_name: Vec<u8>,
}

impl Metadata {
    fn parse(&mut self, p: &[u8]) -> bool {
        let mut ps = Parser { p };
        let Some(f) = ps.var() else { return false };
        self.flags = f;
        if self.flags & metadata_flags::ARC_NAME != 0 {
            let Some(name_len) = ps.var() else { return false };
            if name_len > ps.p.len() as u64 {
                return false;
            }
            let raw = &ps.p[..name_len as usize];
            self.arc_name = raw[..raw.iter().position(|&b| b == 0).unwrap_or(raw.len())].to_vec();
            ps.p = &ps.p[name_len as usize..];
        }
        if self.flags & metadata_flags::CTIME != 0 {
            if self.flags & metadata_flags::UNIX_TIME != 0 && self.flags & metadata_flags::NANO_SEC == 0 {
                if ps.p.len() < 4 {
                    return false;
                }
                self.ctime = u32::from_le_bytes(ps.p[..4].try_into().unwrap()) as u64;
            } else {
                if ps.p.len() < 8 {
                    return false;
                }
                self.ctime = u64::from_le_bytes(ps.p[..8].try_into().unwrap());
            }
        }
        true
    }
}

/// `CInArcInfo`.
#[derive(Debug, Clone, Default)]
pub struct InArcInfo {
    pub flags: u64,
    pub vol_number: u64,
    pub start_pos: u64,
    pub end_pos: u64,
    pub end_flags: u64,
    pub end_of_archive_was_read: bool,
    pub is_encrypted: bool,
    pub locator_defined: bool,
    pub locator_error: bool,
    pub metadata_defined: bool,
    pub metadata_error: bool,
    pub unknown_extra_record: bool,
    pub extra_error: bool,
    pub unsupported_feature: bool,
    pub locator: Locator,
    pub metadata: Metadata,
}

impl InArcInfo {
    /// `CInArcInfo::ParseExtra`.
    pub fn parse_extra(&mut self, mut p: &[u8]) -> bool {
        loop {
            if p.is_empty() {
                return true;
            }
            let (n, rec_size) = read_var_int(p);
            if n == 0 {
                return false;
            }
            p = &p[n..];
            if rec_size > p.len() as u64 {
                return false;
            }
            let mut rec_size = rec_size as usize;
            let (n, id) = read_var_int(&p[..rec_size]);
            if n == 0 {
                return false;
            }
            p = &p[n..];
            rec_size -= n;
            let rec = &p[..rec_size];
            if id == ARC_EXTRA_RECORD_TYPE_METADATA {
                self.metadata_defined = true;
                if !self.metadata.parse(rec) {
                    self.metadata_error = true;
                }
            } else if id == ARC_EXTRA_RECORD_TYPE_LOCATOR {
                self.locator_defined = true;
                if !self.locator.parse(rec) {
                    self.locator_error = true;
                }
            } else {
                self.unknown_extra_record = true;
            }
            p = &p[rec_size..];
        }
    }

    pub fn get_phy_size(&self) -> u64 {
        self.end_pos.wrapping_sub(self.start_pos)
    }
    pub fn are_more_volumes(&self) -> bool {
        self.end_flags & ARC_END_FLAGS_MORE_VOLS != 0
    }
    pub fn is_volume(&self) -> bool {
        self.flags & arc_flags::VOL != 0
    }
    pub fn is_solid(&self) -> bool {
        self.flags & arc_flags::SOLID != 0
    }
    pub fn is_vol_number_defined(&self) -> bool {
        self.flags & arc_flags::VOL_NUMBER != 0
    }
    pub fn get_vol_index(&self) -> u64 {
        if self.is_vol_number_defined() { self.vol_number } else { 0 }
    }
}
