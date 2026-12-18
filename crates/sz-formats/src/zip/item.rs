//! Port of 7z2606-src/CPP/7zip/Archive/Zip/ZipItem.{h,cpp} (CExtraSubBlock, CExtraBlock,
//! CWzAesExtra, CStrongCryptoExtra, CLocalItem, CItem) and CItemEx from ZipIn.h.

use super::header::{
    DATA_DESCRIPTOR_SIZE32, DATA_DESCRIPTOR_SIZE64, amiga_attrib, extra_id, flags, host_os, method, ntfs_extra, unix_extra, unix_time,
};
use crate::common::crc::crc32;
use crate::common::item_name_utils;
use sz_core::util::{codepage_to_string, get_u16, get_u32};

pub const CP_OEMCP: u32 = 1;
pub const CP_ACP: u32 = 0;
pub const CP_UTF8: u32 = 65001;
/// Code pages used for CP_OEMCP / CP_ACP (US-English Windows defaults).
pub const OEM_CODE_PAGE: u32 = 437;
pub const ANSI_CODE_PAGE: u32 = 1252;

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const MY_LIN_S_IFMT: u32 = 0o170000;
const MY_LIN_S_IFDIR: u32 = 0o040000;

/// CVersion.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Version {
    pub version: u8,
    pub host_os: u8,
}

/// CExtraSubBlock.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtraSubBlock {
    pub id: u32,
    pub data: Vec<u8>,
}

const EXTRA_TYPES: &[(u32, &str)] = &[
    (extra_id::ZIP64, "Zip64"),
    (extra_id::NTFS, "NTFS"),
    (extra_id::UNIX0, "UNIX"),
    (extra_id::STRONG_ENCRYPT, "StrongCrypto"),
    (extra_id::UNIX_TIME, "UT"),
    (extra_id::UNIX1, "UX"),
    (extra_id::UNIX2, "Ux"),
    (extra_id::UNIX_N, "ux"),
    (extra_id::IZ_UNICODE_COMMENT, "uc"),
    (extra_id::IZ_UNICODE_NAME, "up"),
    (extra_id::IZ_NT_SECURITY_DESCRIPTOR, "SD"),
    (extra_id::WZ_AES, "WzAES"),
    (extra_id::APK_ALIGN, "ApkAlign"),
];

/// AString::Add_OptSpaced.
pub(crate) fn add_opt_spaced(s: &mut String, add: &str) {
    if !s.is_empty() {
        s.push(' ');
    }
    s.push_str(add);
}

impl ExtraSubBlock {
    /// PrintInfo.
    pub fn print_info(&self, s: &mut String) {
        for &(id, name) in EXTRA_TYPES {
            if id == self.id {
                s.push_str(name);
                if self.id == extra_id::UNIX_TIME && !self.data.is_empty() {
                    s.push(':');
                    let f = self.data[0];
                    if f & 1 != 0 {
                        s.push('M');
                    }
                    if f & 2 != 0 {
                        s.push('A');
                    }
                    if f & 4 != 0 {
                        s.push('C');
                    }
                    let size = self.data.len() as u32 - 1;
                    if size.is_multiple_of(4) {
                        s.push(':');
                        s.push_str(&(size / 4).to_string());
                    }
                }
                return;
            }
        }
        s.push_str(&format!("0x{:X}", self.id));
    }

    /// ExtractNtfsTime: FILETIME at `index` (0 = mtime, 1 = atime, 2 = ctime).
    pub fn extract_ntfs_time(&self, index: usize) -> Option<u64> {
        if self.id != extra_id::NTFS || self.data.len() < 32 {
            return None;
        }
        let mut p = 4usize;
        let mut size = self.data.len() - 4;
        while size > 4 {
            let tag = get_u16(&self.data, p);
            let mut attr_size = get_u16(&self.data, p + 2) as usize;
            p += 4;
            size -= 4;
            if attr_size > size {
                attr_size = size;
            }
            if tag == ntfs_extra::TAG_TIME && attr_size >= 24 {
                let q = p + 8 * index;
                let lo = get_u32(&self.data, q) as u64;
                let hi = get_u32(&self.data, q + 4) as u64;
                return Some(lo | (hi << 32));
            }
            p += attr_size;
            size -= attr_size;
        }
        None
    }

    /// Extract_UnixTime ("UT" extra).
    pub fn extract_unix_time(&self, is_central: bool, index: usize) -> Option<u32> {
        if self.id != extra_id::UNIX_TIME || self.data.len() < 5 {
            return None;
        }
        let f = self.data[0];
        let mut p = 1usize;
        let mut size = self.data.len() - 1;
        if is_central {
            if index != unix_time::MTIME || f & (1 << unix_time::MTIME) == 0 || size < 4 {
                return None;
            }
            return Some(get_u32(&self.data, p));
        }
        for i in 0..3 {
            if f & (1 << i) != 0 {
                if size < 4 {
                    return None;
                }
                if index == i {
                    return Some(get_u32(&self.data, p));
                }
                p += 4;
                size -= 4;
            }
        }
        None
    }

    /// Extract_Unix01_Time (Info-ZIP's abandoned "Unix1" / PKWARE "UNIX").
    pub fn extract_unix01_time(&self, index: usize) -> Option<u32> {
        let offset = index * 4;
        if self.data.len() < offset + 4 {
            return None;
        }
        if self.id != extra_id::UNIX0 && self.id != extra_id::UNIX1 {
            return None;
        }
        Some(get_u32(&self.data, offset))
    }

    /// CheckIzUnicode: Info-ZIP unicode path/comment extra matches `s`.
    pub fn check_iz_unicode(&self, s: &[u8]) -> bool {
        let size = self.data.len();
        if size < 1 + 4 {
            return false;
        }
        let p = &self.data;
        if p[0] > 1 {
            return false;
        }
        if crc32(s) != get_u32(p, 1) {
            return false;
        }
        let rest = &p[5..];
        if rest.contains(&0) {
            return false;
        }
        std::str::from_utf8(rest).is_ok()
    }
}

/// k_WzAesExtra_Size.
pub const WZ_AES_EXTRA_SIZE: usize = 7;

/// CWzAesExtra.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WzAesExtra {
    /// 1: AE-1, 2: AE-2.
    pub vendor_version: u16,
    /// 1: 128-bit, 2: 192-bit, 3: 256-bit.
    pub strength: u8,
    pub method: u16,
}

impl Default for WzAesExtra {
    fn default() -> Self {
        WzAesExtra { vendor_version: 2, strength: 3, method: 0 }
    }
}

impl WzAesExtra {
    pub fn need_crc(&self) -> bool {
        self.vendor_version == 1
    }

    pub fn parse_from_sub_block(sb: &ExtraSubBlock) -> Option<WzAesExtra> {
        if sb.id != extra_id::WZ_AES || sb.data.len() < WZ_AES_EXTRA_SIZE {
            return None;
        }
        let p = &sb.data;
        if p[2] != b'A' || p[3] != b'E' {
            return None;
        }
        Some(WzAesExtra { vendor_version: get_u16(p, 0), strength: p[4], method: get_u16(p, 5) })
    }

    pub fn to_sub_block(&self) -> ExtraSubBlock {
        let v = self.vendor_version;
        let m = self.method;
        ExtraSubBlock { id: extra_id::WZ_AES, data: vec![v as u8, (v >> 8) as u8, b'A', b'E', self.strength, m as u8, (m >> 8) as u8] }
    }
}

pub mod strong_alg_id {
    pub const DES: u16 = 0x6601;
    pub const RC2_OLD: u16 = 0x6602;
    pub const DES3_168: u16 = 0x6603;
    pub const DES3_112: u16 = 0x6609;
    pub const AES128: u16 = 0x660E;
    pub const AES192: u16 = 0x660F;
    pub const AES256: u16 = 0x6610;
    pub const RC2: u16 = 0x6702;
    pub const BLOWFISH: u16 = 0x6720;
    pub const TWOFISH: u16 = 0x6721;
    pub const RC4: u16 = 0x6801;
}

/// CStrongCryptoExtra.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StrongCryptoExtra {
    pub format: u16,
    pub alg_id: u16,
    pub bit_len: u16,
    pub flags: u16,
}

impl StrongCryptoExtra {
    /// Returns the parsed fields and whether Format == 2 (7-Zip's success condition).
    pub fn parse_from_sub_block(sb: &ExtraSubBlock) -> Option<(StrongCryptoExtra, bool)> {
        if sb.id != extra_id::STRONG_ENCRYPT || sb.data.len() < 8 {
            return None;
        }
        let p = &sb.data;
        let e = StrongCryptoExtra { format: get_u16(p, 0), alg_id: get_u16(p, 2), bit_len: get_u16(p, 4), flags: get_u16(p, 6) };
        Some((e, e.format == 2))
    }

    pub fn certificate_is_used(&self) -> bool {
        self.flags > 0x0001
    }
}

/// CExtraBlock.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtraBlock {
    pub sub_blocks: Vec<ExtraSubBlock>,
    pub error: bool,
    pub minor_error: bool,
    pub is_zip64: bool,
    pub is_zip64_error: bool,
}

impl ExtraBlock {
    /// Clear (keeps error flags like 7-Zip).
    pub fn clear(&mut self) {
        self.sub_blocks.clear();
        self.is_zip64 = false;
    }

    pub fn get_size(&self) -> usize {
        self.sub_blocks.iter().map(|s| s.data.len() + 4).sum()
    }

    pub fn get_wz_aes(&self) -> Option<WzAesExtra> {
        self.sub_blocks.iter().find_map(WzAesExtra::parse_from_sub_block)
    }

    pub fn has_wz_aes(&self) -> bool {
        self.get_wz_aes().is_some()
    }

    /// GetStrongCrypto: (fields, success). Like 7-Zip, the fields of the last parsed block are
    /// returned even when Format != 2.
    pub fn get_strong_crypto(&self) -> (StrongCryptoExtra, bool) {
        let mut last = StrongCryptoExtra::default();
        for sb in &self.sub_blocks {
            if let Some((e, ok)) = StrongCryptoExtra::parse_from_sub_block(sb) {
                last = e;
                if ok {
                    return (e, true);
                }
            }
        }
        (last, false)
    }

    /// GetNtfsTime.
    pub fn get_ntfs_time(&self, index: usize) -> Option<u64> {
        let sb = self.sub_blocks.iter().find(|s| s.id == extra_id::NTFS)?;
        sb.extract_ntfs_time(index)
    }

    /// GetUnixTime.
    pub fn get_unix_time(&self, is_central: bool, index: usize) -> Option<u32> {
        if let Some(sb) = self.sub_blocks.iter().find(|s| s.id == extra_id::UNIX_TIME) {
            return sb.extract_unix_time(is_central, index);
        }
        let index = match index {
            unix_time::MTIME => unix_extra::MTIME,
            unix_time::ATIME => unix_extra::ATIME,
            _ => return None,
        };
        let sb = self.sub_blocks.iter().find(|s| s.id == extra_id::UNIX0 || s.id == extra_id::UNIX1)?;
        sb.extract_unix01_time(index)
    }

    /// PrintInfo.
    pub fn print_info(&self, s: &mut String) {
        if self.error {
            add_opt_spaced(s, "Extra_ERROR");
        }
        if self.minor_error {
            add_opt_spaced(s, "Minor_Extra_ERROR");
        }
        if self.is_zip64 || self.is_zip64_error {
            add_opt_spaced(s, "Zip64");
            if self.is_zip64_error {
                s.push_str("_ERROR");
            }
        }
        for sb in &self.sub_blocks {
            if !s.is_empty() {
                s.push(' ');
            }
            sb.print_info(s);
        }
    }

    /// RemoveUnknownSubBlocks: keeps only StrongEncrypt and WzAES.
    pub fn remove_unknown_sub_blocks(&mut self) {
        self.sub_blocks.retain(|s| s.id == extra_id::STRONG_ENCRYPT || s.id == extra_id::WZ_AES);
    }
}

/// CLocalItem + CItem + CItemEx.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Item {
    // ---- CLocalItem ----
    pub flags: u16,
    pub method: u16,
    pub extract_version: Version,
    pub size: u64,
    pub pack_size: u64,
    pub time: u32,
    pub crc: u32,
    pub disk: u32,
    /// Raw name bytes (AString).
    pub name: Vec<u8>,
    pub local_extra: ExtraBlock,
    // ---- CItem ----
    pub made_by_version: Version,
    pub internal_attrib: u16,
    pub external_attrib: u32,
    pub local_header_pos: u64,
    pub central_extra: ExtraBlock,
    pub comment: Vec<u8>,
    pub from_local: bool,
    pub from_central: bool,
    // ---- CItemEx ----
    /// Including name and extra.
    pub local_full_header_size: u32,
    pub descriptor_was_read: bool,
}

impl Item {
    pub fn get_descriptor_size(&self) -> usize {
        if self.local_extra.is_zip64 { DATA_DESCRIPTOR_SIZE64 } else { DATA_DESCRIPTOR_SIZE32 }
    }

    pub fn get_pack_size_with_descriptor(&self) -> u64 {
        self.pack_size + if self.has_descriptor() { self.get_descriptor_size() as u64 } else { 0 }
    }

    pub fn is_utf8(&self) -> bool {
        self.flags & flags::UTF8 != 0
    }
    pub fn is_encrypted(&self) -> bool {
        self.flags & flags::ENCRYPTED != 0
    }
    pub fn is_strong_encrypted(&self) -> bool {
        self.is_encrypted() && self.flags & flags::STRONG_ENCRYPTED != 0
    }
    pub fn is_aes_encrypted(&self) -> bool {
        self.is_encrypted() && (self.is_strong_encrypted() || self.method == method::WZ_AES)
    }
    pub fn is_lzma_eos(&self) -> bool {
        self.flags & flags::LZMA_EOS != 0
    }
    pub fn has_descriptor(&self) -> bool {
        self.flags & flags::DESCRIPTOR_USED_MASK != 0
    }
    pub fn get_deflate_level(&self) -> u32 {
        ((self.flags >> 1) & 3) as u32
    }

    fn set_flag(&mut self, mask: u16, enable: bool) {
        if enable {
            self.flags |= mask;
        } else {
            self.flags &= !mask;
        }
    }
    pub fn clear_flags(&mut self) {
        self.flags = 0;
    }
    pub fn set_encrypted(&mut self, v: bool) {
        self.set_flag(flags::ENCRYPTED, v);
    }
    pub fn set_utf8(&mut self, v: bool) {
        self.set_flag(flags::UTF8, v);
    }
    pub fn set_descriptor_mode(&mut self, v: bool) {
        self.set_flag(flags::DESCRIPTOR_USED_MASK, v);
    }

    // ---- CItemEx ----
    pub fn get_local_full_size(&self) -> u64 {
        self.local_full_header_size as u64 + self.get_pack_size_with_descriptor()
    }
    pub fn get_data_position(&self) -> u64 {
        self.local_header_pos + self.local_full_header_size as u64
    }
    pub fn is_bad_descriptor(&self) -> bool {
        !self.from_central && self.from_local && self.has_descriptor() && !self.descriptor_was_read
    }

    // ---- CItem ----
    pub fn get_main_extra(&self) -> &ExtraBlock {
        if self.from_central { &self.central_extra } else { &self.local_extra }
    }

    /// 18.06: 0 instead of ExtractVersion.HostOS for local item.
    pub fn get_host_os(&self) -> u8 {
        if self.from_central { self.made_by_version.host_os } else { 0 }
    }

    pub fn is_made_by_unix(&self) -> bool {
        self.from_central && self.made_by_version.host_os == host_os::UNIX
    }

    /// CItem::GetCodePage.
    pub fn get_code_page(&self) -> u32 {
        if self.is_utf8() {
            return CP_UTF8;
        }
        if !self.from_central {
            return CP_OEMCP;
        }
        let h = self.made_by_version.host_os;
        if h == host_os::FAT || h == host_os::NTFS || h == host_os::UNIX { CP_OEMCP } else { CP_ACP }
    }

    pub fn is_there_crc(&self) -> bool {
        if self.method == method::WZ_AES
            && let Some(aes) = self.get_main_extra().get_wz_aes()
        {
            return aes.need_crc();
        }
        self.crc != 0 || !self.is_dir()
    }

    /// CItem::IsDir.
    pub fn is_dir(&self) -> bool {
        if item_name_utils::has_tail_slash(&self.name) {
            return true;
        }
        let h = self.get_host_os();
        if self.size == 0
            && self.pack_size == 0
            && self.name.last() == Some(&b'\\')
            && matches!(h, host_os::FAT | host_os::NTFS | host_os::HPFS | host_os::VFAT)
        {
            return true;
        }
        if !self.from_central {
            return false;
        }
        let high = (self.external_attrib >> 16) & 0xFFFF;
        match h {
            host_os::AMIGA => (high & amiga_attrib::IFMT) == amiga_attrib::IFDIR,
            host_os::FAT | host_os::NTFS | host_os::HPFS | host_os::VFAT => self.external_attrib & FILE_ATTRIBUTE_DIRECTORY != 0,
            host_os::UNIX => (high & MY_LIN_S_IFMT) == MY_LIN_S_IFDIR,
            _ => false,
        }
    }

    /// CItem::GetWinAttrib.
    pub fn get_win_attrib(&self) -> u32 {
        let mut a = 0;
        match self.get_host_os() {
            host_os::FAT | host_os::NTFS => {
                if self.from_central {
                    a = self.external_attrib;
                }
            }
            host_os::UNIX if self.from_central => {
                a = self.external_attrib & 0xFFFF_0000;
                a |= 0x8000; // posix mode marker
            }
            _ => {}
        }
        if self.is_dir() {
            a |= FILE_ATTRIBUTE_DIRECTORY;
        }
        a
    }

    /// CItem::GetPosixAttrib: `Some` only if the posix field is present.
    pub fn get_posix_attrib(&self) -> Option<u32> {
        if self.from_central && self.get_host_os() == host_os::UNIX {
            let a = self.external_attrib >> 16;
            return (a != 0).then_some(a);
        }
        None
    }

    /// CItem::GetUnicodeString. `use_specified_code_page` / `code_page` come from the `cp`
    /// property.
    ///
    /// Without a specified code page, 7-Zip for Windows decodes non-UTF-8 names with the OEM /
    /// ANSI code page (or UTF-8 for Unix hosts) while 7-Zip for macOS always uses UTF-8. We do
    /// both: a name that is valid UTF-8 is decoded as UTF-8, otherwise the Windows code page
    /// rule applies (CP437 for FAT/NTFS/Unix hosts, CP1252 otherwise).
    pub fn get_unicode_string(&self, s: &[u8], is_comment: bool, use_specified_code_page: bool, code_page: u32) -> String {
        let mut is_utf8 = self.is_utf8();
        if !is_utf8 {
            let id = if is_comment { extra_id::IZ_UNICODE_COMMENT } else { extra_id::IZ_UNICODE_NAME };
            if let Some(sb) = self.get_main_extra().sub_blocks.iter().find(|sb| sb.id == id)
                && sb.check_iz_unicode(s)
                && let Ok(u) = std::str::from_utf8(&sb.data[5..])
            {
                return u.to_string();
            }
            if use_specified_code_page {
                is_utf8 = code_page == CP_UTF8;
            } else if s.is_ascii() || std::str::from_utf8(s).is_ok() {
                is_utf8 = true;
            }
        }
        if is_utf8 {
            // ConvertUTF8ToUnicode: invalid bytes become U+EF00 + byte
            return crate::common::utf_convert::utf8_to_unicode(s);
        }
        let cp = if use_specified_code_page { code_page } else { self.get_code_page() };
        codepage_to_string(s, real_code_page(cp))
    }
}

/// MultiByteToUnicodeString(s, CP_ACP / CP_OEMCP) for archive-level strings. 7-Zip for macOS
/// converts these with ConvertUTF8ToUnicode (invalid bytes become U+EF00 + byte; checked
/// against 7zz for the archive comment); other code pages use the code page table.
pub fn bytes_to_unicode(s: &[u8], cp: u32) -> String {
    if cp == CP_ACP || cp == CP_OEMCP || cp == CP_UTF8 {
        return crate::common::utf_convert::utf8_to_unicode(s);
    }
    codepage_to_string(s, real_code_page(cp))
}

/// Maps CP_OEMCP / CP_ACP to concrete code pages.
pub fn real_code_page(cp: u32) -> u32 {
    match cp {
        CP_OEMCP => OEM_CODE_PAGE,
        CP_ACP => ANSI_CODE_PAGE,
        2 => OEM_CODE_PAGE, // CP_MACCP: approximate
        c => c,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wzaes_roundtrip() {
        let e = WzAesExtra { vendor_version: 2, strength: 3, method: 8 };
        let sb = e.to_sub_block();
        assert_eq!(WzAesExtra::parse_from_sub_block(&sb), Some(e));
        let mut b = ExtraBlock::default();
        b.sub_blocks.push(sb);
        assert_eq!(b.get_size(), 11);
        let mut s = String::new();
        b.print_info(&mut s);
        assert_eq!(s, "WzAES");
    }

    #[test]
    fn ntfs_time() {
        let mut data = vec![0u8; 4];
        data.extend_from_slice(&1u16.to_le_bytes());
        data.extend_from_slice(&24u16.to_le_bytes());
        data.extend_from_slice(&111u64.to_le_bytes());
        data.extend_from_slice(&222u64.to_le_bytes());
        data.extend_from_slice(&333u64.to_le_bytes());
        let sb = ExtraSubBlock { id: extra_id::NTFS, data };
        assert_eq!(sb.extract_ntfs_time(0), Some(111));
        assert_eq!(sb.extract_ntfs_time(2), Some(333));
    }

    #[test]
    fn names() {
        let mut it = Item { name: vec![0x80, b'a'], from_central: true, ..Default::default() };
        it.made_by_version.host_os = host_os::FAT;
        assert_eq!(it.get_unicode_string(&it.name.clone(), false, false, 0), "Ça");
        let n = "é".as_bytes().to_vec();
        assert_eq!(it.get_unicode_string(&n, false, false, 0), "é");
        assert_eq!(it.get_unicode_string(&n, false, true, 437), "├⌐");
    }
}
