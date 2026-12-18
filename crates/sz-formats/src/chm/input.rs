//! Port of 7z2606-src/CPP/7zip/Archive/Chm/ChmIn.{h,cpp}.

use sz_core::{InStreamRef, Result, SzError};

const SIGNATURE_ITSP: u32 = 0x5053_5449;
const SIGNATURE_PMGL: u32 = 0x4C47_4D50;
const SIGNATURE_LZXC: u32 = 0x4358_5A4C;
const SIGNATURE_IFCM: u32 = 0x4D43_4649;
const SIGNATURE_AOLL: u32 = 0x4C4C_4F41;
const SIGNATURE_CAOL: u32 = 0x4C4F_4143;
const SIGNATURE_ITSF: u32 = 0x4653_5449;
const SIGNATURE_ITOL: u32 = 0x4C4F_5449;
const SIGNATURE_ITLS: u32 = 0x534C_5449;

const CHM_LZX_GUID: [u8; 16] = [0x40, 0x89, 0xC2, 0x7F, 0x31, 0x9D, 0xD0, 0x11, 0x9B, 0x27, 0x00, 0xA0, 0xC9, 0x1E, 0x9C, 0x7C];
const HELP2_LZX_GUID: [u8; 16] = [0xC6, 0x07, 0x90, 0x0A, 0x76, 0x40, 0xD3, 0x11, 0x87, 0x89, 0x00, 0x00, 0xF8, 0x10, 0x57, 0x54];
const DES_GUID: [u8; 16] = [0xA2, 0xE4, 0xF6, 0x67, 0xBF, 0x60, 0xD3, 0x11, 0x85, 0x40, 0x00, 0xC0, 0x4F, 0x58, 0xC3, 0xCF];

pub const BLOCK_SIZE: u32 = 1 << 15;

#[derive(Debug, Clone, Default)]
pub struct Item {
    pub section: u64,
    pub offset: u64,
    pub size: u64,
    pub name: Vec<u8>,
}

impl Item {
    pub fn is_format_related_item(&self) -> bool {
        self.name.len() >= 2 && self.name[0] == b':' && self.name[1] == b':'
    }
    pub fn is_user_item(&self) -> bool {
        self.name.len() >= 2 && self.name[0] == b'/'
    }
    pub fn is_dir(&self) -> bool {
        self.name.last() == Some(&b'/')
    }
}

/// CResetTable.
#[derive(Debug, Clone, Default)]
pub struct ResetTable {
    pub uncompressed_size: u64,
    pub compressed_size: u64,
    pub reset_offsets: Vec<u64>,
}

impl ResetTable {
    pub fn get_compressed_size_of_blocks(&self, block_index: u64, num_blocks: u32) -> Option<u64> {
        if block_index >= self.reset_offsets.len() as u64 {
            return None;
        }
        let start_pos = self.reset_offsets[block_index as usize];
        Some(if block_index + num_blocks as u64 >= self.reset_offsets.len() as u64 {
            self.compressed_size.wrapping_sub(start_pos)
        } else {
            self.reset_offsets[(block_index + num_blocks as u64) as usize].wrapping_sub(start_pos)
        })
    }
    pub fn get_compressed_size_of_block(&self, block_index: u64) -> Option<u64> {
        self.get_compressed_size_of_blocks(block_index, 1)
    }
    pub fn get_num_blocks(&self, size: u64) -> u64 {
        size.div_ceil(BLOCK_SIZE as u64)
    }
}

/// CLzxInfo.
#[derive(Debug, Clone, Default)]
pub struct LzxInfo {
    pub version: u32,
    pub reset_interval_bits: u32,
    pub window_size_bits: u32,
    pub cache_size: u32,
    pub reset_table: ResetTable,
}

impl LzxInfo {
    pub fn get_num_dict_bits(&self) -> u32 {
        if self.version == 2 || self.version == 3 { 15 + self.window_size_bits } else { 0 }
    }
    pub fn get_folder_size(&self) -> u64 {
        (BLOCK_SIZE as u64) << self.reset_interval_bits
    }
    pub fn get_folder(&self, offset: u64) -> u64 {
        offset / self.get_folder_size()
    }
    pub fn get_folder_pos(&self, folder_index: u64) -> u64 {
        folder_index.wrapping_mul(self.get_folder_size())
    }
    pub fn get_block_index_from_folder_index(&self, folder_index: u64) -> u64 {
        folder_index << self.reset_interval_bits
    }
}

/// CMethodInfo.
#[derive(Debug, Clone, Default)]
pub struct MethodInfo {
    pub guid: [u8; 16],
    pub lzx_info: LzxInfo,
}

impl MethodInfo {
    pub fn is_lzx(&self) -> bool {
        self.guid == CHM_LZX_GUID || self.guid == HELP2_LZX_GUID
    }
    pub fn is_des(&self) -> bool {
        self.guid == DES_GUID
    }
    /// RawLeGuidToString_Braced.
    pub fn get_guid_string(&self) -> String {
        const POS: [usize; 16] = [6, 4, 2, 0, 11, 9, 16, 14, 19, 21, 24, 26, 28, 30, 32, 34];
        let mut s = [b'-'; 36];
        for (i, &p) in POS.iter().enumerate() {
            let v = self.guid[i];
            s[p] = b"0123456789ABCDEF"[(v >> 4) as usize];
            s[p + 1] = b"0123456789ABCDEF"[(v & 15) as usize];
        }
        format!("{{{}}}", std::str::from_utf8(&s).unwrap())
    }
    pub fn get_name(&self) -> String {
        if self.is_lzx() {
            format!("LZX:{}", self.lzx_info.get_num_dict_bits())
        } else if self.is_des() {
            "DES".into()
        } else {
            self.get_guid_string()
        }
    }
}

/// CSectionInfo.
#[derive(Debug, Clone, Default)]
pub struct SectionInfo {
    pub offset: u64,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub name: Vec<u8>,
    pub methods: Vec<MethodInfo>,
}

impl SectionInfo {
    pub fn is_lzx(&self) -> bool {
        self.methods.len() == 1 && self.methods[0].is_lzx()
    }
    pub fn get_method_name(&self) -> String {
        let mut s = String::new();
        if !self.is_lzx() {
            s.push_str(&crate::cab::item::utf8_to_unicode_escaped(&self.name));
            s.push_str(": ");
        }
        for (i, m) in self.methods.iter().enumerate() {
            if i != 0 {
                s.push(' ');
            }
            s.push_str(&m.get_name());
        }
        s
    }
}

/// CFilesDatabase (with CDatabase).
#[derive(Debug, Clone, Default)]
pub struct FilesDatabase {
    pub items: Vec<Item>,
    pub start_position: u64,
    pub content_offset: u64,
    pub new_format_string: Vec<u8>,
    pub help2_format: bool,
    pub new_format: bool,
    pub phy_size: u64,
    pub indices: Vec<u32>,
    pub sections: Vec<SectionInfo>,
    pub low_level: bool,
}

impl FilesDatabase {
    fn update_phy_size(&mut self, v: u64) {
        if self.phy_size < v {
            self.phy_size = v;
        }
    }
    pub fn find_item(&self, name: &[u8]) -> Option<usize> {
        self.items.iter().position(|i| i.name == name)
    }
    pub fn get_file_size(&self, file_index: u32) -> u64 {
        self.items[self.indices[file_index as usize] as usize].size
    }
    pub fn get_file_offset(&self, file_index: u32) -> u64 {
        self.items[self.indices[file_index as usize] as usize].offset
    }
    pub fn get_folder(&self, file_index: u32) -> u64 {
        let item = &self.items[self.indices[file_index as usize] as usize];
        if item.section < self.sections.len() as u64 {
            let section = &self.sections[item.section as usize];
            if section.is_lzx() {
                return section.methods[0].lzx_info.get_folder(item.offset);
            }
        }
        0
    }
    pub fn get_last_folder(&self, file_index: u32) -> u64 {
        let item = &self.items[self.indices[file_index as usize] as usize];
        if item.section < self.sections.len() as u64 {
            let section = &self.sections[item.section as usize];
            if section.is_lzx() {
                return section.methods[0].lzx_info.get_folder((item.offset.wrapping_add(item.size)).wrapping_sub(1));
            }
        }
        0
    }
    pub fn high_level_clear(&mut self) {
        self.low_level = true;
        self.indices.clear();
        self.sections.clear();
    }
    pub fn clear(&mut self) {
        self.new_format = false;
        self.new_format_string.clear();
        self.help2_format = false;
        self.items.clear();
        self.start_position = 0;
        self.phy_size = 0;
        self.high_level_clear();
    }
    fn set_indices(&mut self) {
        for (i, item) in self.items.iter().enumerate() {
            if item.is_user_item() && item.name.len() != 1 {
                self.indices.push(i as u32);
            }
        }
    }
    fn sort(&mut self) {
        let items = &self.items;
        self.indices.sort_by(|&p1, &p2| {
            let item1 = &items[p1 as usize];
            let item2 = &items[p2 as usize];
            let is_dir1 = item1.is_dir();
            let is_dir2 = item2.is_dir();
            use std::cmp::Ordering;
            if is_dir1 && !is_dir2 {
                return Ordering::Less;
            }
            if is_dir2 {
                if !is_dir1 {
                    return Ordering::Greater;
                }
            } else {
                let c = item1.section.cmp(&item2.section).then(item1.offset.cmp(&item2.offset)).then(item1.size.cmp(&item2.size));
                if c != Ordering::Equal {
                    return c;
                }
            }
            p1.cmp(&p2)
        });
    }
    fn check(&self) -> bool {
        let mut max_pos = 0u64;
        let mut prev_section = 0u64;
        for &i in &self.indices {
            let item = &self.items[i as usize];
            if item.section == 0 || item.is_dir() {
                continue;
            }
            if item.section != prev_section {
                prev_section = item.section;
                max_pos = 0;
                continue;
            }
            if item.offset < max_pos {
                return false;
            }
            max_pos = item.offset.wrapping_add(item.size);
            if max_pos < item.offset {
                return false;
            }
        }
        true
    }
    fn check_section_refs(&self) -> bool {
        for &i in &self.indices {
            let item = &self.items[i as usize];
            if item.section == 0 || item.is_dir() {
                continue;
            }
            if item.section >= self.sections.len() as u64 {
                return false;
            }
        }
        true
    }
}

/// Exceptions / HRESULTs of the reader.
enum E {
    /// S_FALSE
    False,
    /// CEnexpectedEndException
    UnexpectedEnd,
    /// CHeaderErrorException
    HeaderError,
    Sz(SzError),
}

impl From<SzError> for E {
    fn from(e: SzError) -> Self {
        E::Sz(e)
    }
}
impl From<std::io::Error> for E {
    fn from(e: std::io::Error) -> Self {
        E::Sz(SzError::Io(e))
    }
}

type R<T> = std::result::Result<T, E>;

/// CInBuffer over a (limited) region of the input stream.
struct InBuffer {
    stream: InStreamRef,
    /// absolute position of the region start (GetProcessedSize() is relative to it)
    start: u64,
    /// absolute position of the next byte
    pos: u64,
    /// absolute end of the region
    end: u64,
    buf: Vec<u8>,
    buf_start: u64,
    buf_len: usize,
}

impl InBuffer {
    fn new(stream: InStreamRef) -> Self {
        InBuffer { stream, start: 0, pos: 0, end: u64::MAX, buf: vec![0; 1 << 14], buf_start: 0, buf_len: 0 }
    }

    fn set_region(&mut self, pos: u64, size: u64) {
        self.start = pos;
        self.pos = pos;
        self.end = pos.saturating_add(size);
        self.buf_len = 0;
        self.buf_start = pos;
    }

    fn processed(&self) -> u64 {
        self.pos - self.start
    }

    #[inline]
    fn try_read_byte(&mut self) -> R<Option<u8>> {
        if self.pos >= self.end {
            return Ok(None);
        }
        let off = self.pos.wrapping_sub(self.buf_start);
        if self.pos < self.buf_start || off >= self.buf_len as u64 {
            let n = ((self.end - self.pos).min(self.buf.len() as u64)) as usize;
            let got = self.stream.read_full_at(self.pos, &mut self.buf[..n])?;
            self.buf_start = self.pos;
            self.buf_len = got;
            if got == 0 {
                return Ok(None);
            }
        }
        let b = self.buf[(self.pos - self.buf_start) as usize];
        self.pos += 1;
        Ok(Some(b))
    }

    fn read_byte(&mut self) -> R<u8> {
        self.try_read_byte()?.ok_or(E::UnexpectedEnd)
    }

    fn read_bytes(&mut self, out: &mut [u8]) -> R<()> {
        for o in out.iter_mut() {
            *o = self.read_byte()?;
        }
        Ok(())
    }

    fn skip(&mut self, n: u64) -> R<()> {
        // Skip() reads through the stream; it fails if the region / stream ends first
        let avail_region = self.end - self.pos;
        if n > avail_region {
            self.pos = self.end;
            return Err(E::UnexpectedEnd);
        }
        let size = self.stream.size()?;
        if self.pos.saturating_add(n) > size {
            self.pos = self.end;
            return Err(E::UnexpectedEnd);
        }
        self.pos += n;
        Ok(())
    }

    fn read_u16(&mut self) -> R<u16> {
        let b0 = self.read_byte()?;
        let b1 = self.read_byte()?;
        Ok(u16::from_le_bytes([b0, b1]))
    }
    fn read_u32(&mut self) -> R<u32> {
        let mut p = [0u8; 4];
        self.read_bytes(&mut p)?;
        Ok(u32::from_le_bytes(p))
    }
    fn read_u64(&mut self) -> R<u64> {
        let mut p = [0u8; 8];
        self.read_bytes(&mut p)?;
        Ok(u64::from_le_bytes(p))
    }
    fn read_enc_int(&mut self) -> R<u64> {
        let mut val = 0u64;
        for _ in 0..9 {
            let b = self.read_byte()? as u64;
            val |= b & 0x7F;
            if b < 0x80 {
                return Ok(val);
            }
            val <<= 7;
        }
        Err(E::HeaderError)
    }
    fn read_guid(&mut self) -> R<[u8; 16]> {
        let mut g = [0u8; 16];
        self.read_bytes(&mut g)?;
        Ok(g)
    }
    fn read_string(&mut self, size: usize) -> R<Vec<u8>> {
        let mut s = vec![0u8; size];
        self.read_bytes(&mut s)?;
        // ReleaseBuf_CalcLen: the string ends at the first zero byte
        if let Some(z) = s.iter().position(|&c| c == 0) {
            s.truncate(z);
        }
        Ok(s)
    }
    fn read_ustring(&mut self, mut size: u32) -> R<String> {
        let mut s: Vec<u16> = Vec::new();
        while size != 0 {
            size -= 1;
            let c = self.read_u16()?;
            if c == 0 {
                self.skip(2 * size as u64)?;
                break;
            }
            s.push(c);
        }
        Ok(String::from_utf16_lossy(&s))
    }
}

/// CInArchive.
pub struct InArchive {
    help2: bool,
    chunk_size: u64,
    pub is_arc: bool,
    pub headers_error: bool,
    pub unexpected_end: bool,
    pub unsupported_feature: bool,
}

fn print_byte(b: u8, s: &mut Vec<u8>) {
    s.push(b"0123456789ABCDEF"[(b >> 4) as usize]);
    s.push(b"0123456789abcdef"[(b & 15) as usize]);
}

const DATA_SPACE: &str = "::DataSpace/";

impl InArchive {
    pub fn new(help2: bool) -> Self {
        InArchive { help2, chunk_size: 0, is_arc: false, headers_error: false, unexpected_end: false, unsupported_feature: false }
    }

    fn read_chunk(&mut self, ib: &mut InBuffer, pos: u64, size: u64) {
        ib.set_region(pos, size);
    }

    fn read_dir_entry(&mut self, ib: &mut InBuffer, db: &mut FilesDatabase) -> R<()> {
        let name_len = ib.read_enc_int()?;
        if name_len == 0 || name_len > (1 << 13) {
            return Err(E::False);
        }
        let name = ib.read_string(name_len as usize)?;
        let section = ib.read_enc_int()?;
        let offset = ib.read_enc_int()?;
        let size = ib.read_enc_int()?;
        db.items.push(Item { section, offset, size, name });
        Ok(())
    }

    fn open_chm(&mut self, ib: &mut InBuffer, db: &mut FilesDatabase) -> R<()> {
        let header_size = ib.read_u32()?;
        if header_size != 0x60 {
            return Err(E::False);
        }
        db.phy_size = header_size as u64;
        let unknown1 = ib.read_u32()?;
        if unknown1 != 0 && unknown1 != 1 {
            // it's 0 in one .sll file
            return Err(E::False);
        }
        self.is_arc = true;
        ib.read_u32()?; // timeStamp
        ib.read_u32()?; // lang
        ib.read_guid()?; // {7C01FD10-7BAA-11D0-9E0C-00A0-C922-E6EC}
        ib.read_guid()?; // {7C01FD11-7BAA-11D0-9E0C-00A0-C922-E6EC}
        let mut section_offsets = [0u64; 2];
        let mut section_sizes = [0u64; 2];
        for i in 0..2 {
            section_offsets[i] = ib.read_u64()?;
            section_sizes[i] = ib.read_u64()?;
            let end = section_offsets[i].wrapping_add(section_sizes[i]);
            db.update_phy_size(end);
        }
        db.content_offset = ib.read_u64()?;

        // Section 0
        self.read_chunk(ib, section_offsets[0], section_sizes[0]);
        if section_sizes[0] < 0x18 {
            return Err(E::False);
        }
        if ib.read_u32()? != 0x01FE {
            return Err(E::False);
        }
        ib.read_u32()?; // unknown: 0
        let file_size = ib.read_u64()?;
        db.update_phy_size(file_size);
        ib.read_u32()?; // unknown: 0
        ib.read_u32()?; // unknown: 0

        // Section 1: The Directory Listing
        self.read_chunk(ib, section_offsets[1], section_sizes[1]);
        if ib.read_u32()? != SIGNATURE_ITSP {
            return Err(E::False);
        }
        if ib.read_u32()? != 1 {
            // version
            return Err(E::False);
        }
        ib.read_u32()?; // dirHeaderSize
        ib.read_u32()?; // 0x0A (unknown)
        let dir_chunk_size = ib.read_u32()?; // $1000
        if dir_chunk_size < 32 {
            return Err(E::False);
        }
        ib.read_u32()?; // density
        ib.read_u32()?; // depth
        ib.read_u32()?; // chunkNumber
        ib.read_u32()?; // firstPmglChunkNumber
        ib.read_u32()?; // lastPmglChunkNumber
        ib.read_u32()?; // -1 (unknown)
        let num_dir_chunks = ib.read_u32()?; // Number of directory chunks (total)
        ib.read_u32()?; // windowsLangId
        ib.read_guid()?; // {5D02926A-212E-11D0-9DF9-00A0C922E6EC}
        ib.read_u32()?; // 0x54 (This is the length again)
        ib.read_u32()?; // -1 (unknown)
        ib.read_u32()?; // -1 (unknown)
        ib.read_u32()?; // -1 (unknown)

        for _ in 0..num_dir_chunks {
            let chunk_pos = ib.processed();
            if ib.read_u32()? == SIGNATURE_PMGL {
                // The quickref area is written backwards from the end of the chunk.
                let quickref_length = ib.read_u32()?;
                if quickref_length > dir_chunk_size || quickref_length < 2 {
                    return Err(E::False);
                }
                ib.read_u32()?; // Always 0
                ib.read_u32()?; // previous listing chunk
                ib.read_u32()?; // next listing chunk
                let mut num_items = 0u32;
                loop {
                    let offset = ib.processed() - chunk_pos;
                    let offset_limit = (dir_chunk_size - quickref_length) as u64;
                    if offset > offset_limit {
                        return Err(E::False);
                    }
                    if offset == offset_limit {
                        break;
                    }
                    self.read_dir_entry(ib, db)?;
                    num_items += 1;
                }
                ib.skip((quickref_length - 2) as u64)?;
                let rrr = ib.read_u16()? as u32;
                if rrr != num_items {
                    // Lazarus 9-26-2 chm contains 0 here.
                    if rrr != 0 {
                        return Err(E::False);
                    }
                }
            } else {
                ib.skip((dir_chunk_size - 4) as u64)?;
            }
        }
        Ok(())
    }

    fn open_help2(&mut self, ib: &mut InBuffer, db: &mut FilesDatabase) -> R<()> {
        if ib.read_u32()? != 1 {
            return Err(E::False);
        }
        if ib.read_u32()? != 0x28 {
            // Location of header section table
            return Err(E::False);
        }
        let num_header_sections = ib.read_u32()?;
        const NUM_HEADER_SECTIONS_MAX: usize = 5;
        if num_header_sections as usize != NUM_HEADER_SECTIONS_MAX {
            return Err(E::False);
        }
        self.is_arc = true;
        ib.read_u32()?; // Len of post-header table
        ib.read_guid()?; // {0A9007C1-4076-11D3-8789-0000F8105754}

        let mut section_offsets = [0u64; NUM_HEADER_SECTIONS_MAX];
        let mut section_sizes = [0u64; NUM_HEADER_SECTIONS_MAX];
        for i in 0..NUM_HEADER_SECTIONS_MAX {
            section_offsets[i] = ib.read_u64()?;
            section_sizes[i] = ib.read_u64()?;
            let end = section_offsets[i].wrapping_add(section_sizes[i]);
            db.update_phy_size(end);
        }

        // Post-Header
        ib.read_u32()?; // 2
        ib.read_u32()?; // 0x98: offset to CAOL from beginning of post-header)
        // ----- Directory information
        ib.read_u64()?;
        ib.read_u64()?;
        ib.read_u64()?;
        ib.read_u64()?;
        ib.read_u32()?;
        ib.read_u32()?;
        ib.read_u32()?;
        ib.read_u32()?;
        ib.read_u64()?;
        let mut num_dir_entries = ib.read_u64()?; // Number of directory entries
        // ----- Directory Index Information
        ib.read_u64()?;
        ib.read_u64()?;
        ib.read_u64()?;
        ib.read_u64()?;
        ib.read_u32()?;
        ib.read_u32()?;
        ib.read_u32()?;
        ib.read_u32()?;
        ib.read_u64()?;
        ib.read_u64()?;
        ib.read_u32()?;
        ib.read_u32()?;
        ib.read_u64()?;
        if ib.read_u32()? != SIGNATURE_CAOL {
            return Err(E::False);
        }
        if ib.read_u32()? != 2 {
            return Err(E::False);
        }
        let caol_length = ib.read_u32()?;
        if caol_length >= 0x2C {
            ib.read_u16()?;
            ib.read_u16()?;
            ib.read_u32()?;
            ib.read_u32()?;
            ib.read_u32()?;
            ib.read_u32()?;
            ib.read_u32()?;
            ib.read_u32()?;
            ib.read_u32()?;
            if caol_length == 0x2C {
                db.content_offset = 0;
                db.new_format = true;
            } else if caol_length == 0x50 {
                ib.read_u32()?;
                if ib.read_u32()? != SIGNATURE_ITSF {
                    return Err(E::False);
                }
                if ib.read_u32()? != 4 {
                    return Err(E::False);
                }
                if ib.read_u32()? != 0x20 {
                    return Err(E::False);
                }
                let unknown = ib.read_u32()?;
                if unknown != 0 && unknown != 1 {
                    return Err(E::False);
                }
                db.content_offset = db.start_position.wrapping_add(ib.read_u64()?);
                ib.read_u32()?; // timeStamp
                ib.read_u32()?; // lang
            } else {
                return Err(E::False);
            }
        }

        // Section 0
        self.read_chunk(ib, db.start_position.wrapping_add(section_offsets[0]), section_sizes[0]);
        if section_sizes[0] < 0x18 {
            return Err(E::False);
        }
        if ib.read_u32()? != 0x01FE {
            return Err(E::False);
        }
        ib.read_u32()?;
        let file_size = ib.read_u64()?;
        db.update_phy_size(file_size);
        ib.read_u32()?;
        ib.read_u32()?;

        // Section 1: The Directory Listing
        self.read_chunk(ib, db.start_position.wrapping_add(section_offsets[1]), section_sizes[1]);
        if ib.read_u32()? != SIGNATURE_IFCM {
            return Err(E::False);
        }
        if ib.read_u32()? != 1 {
            return Err(E::False);
        }
        let dir_chunk_size = ib.read_u32()?;
        if dir_chunk_size < 64 {
            return Err(E::False);
        }
        ib.read_u32()?;
        ib.read_u32()?;
        ib.read_u32()?;
        let num_dir_chunks = ib.read_u32()?;
        ib.read_u32()?;

        for _ in 0..num_dir_chunks {
            let chunk_pos = ib.processed();
            if ib.read_u32()? == SIGNATURE_AOLL {
                let quickref_length = ib.read_u32()?;
                if quickref_length > dir_chunk_size || quickref_length < 2 {
                    return Err(E::False);
                }
                ib.read_u64()?;
                ib.read_u64()?;
                ib.read_u64()?;
                ib.read_u64()?;
                ib.read_u32()?;
                ib.read_u32()?;
                let mut num_items = 0u64;
                loop {
                    let offset = ib.processed() - chunk_pos;
                    let offset_limit = (dir_chunk_size - quickref_length) as u64;
                    if offset > offset_limit {
                        return Err(E::False);
                    }
                    if offset == offset_limit {
                        break;
                    }
                    if db.new_format {
                        let name_len = ib.read_u16()? as u32;
                        if name_len == 0 {
                            return Err(E::False);
                        }
                        let name = ib.read_ustring(name_len)?;
                        let mut s = name.into_bytes();
                        {
                            let b = ib.read_byte()?;
                            s.push(b' ');
                            print_byte(b, &mut s);
                        }
                        s.push(b' ');
                        let mut len = ib.read_enc_int()?;
                        if len > 1 << 29 {
                            return Err(E::False);
                        }
                        while len != 0 {
                            let b = ib.read_byte()?;
                            print_byte(b, &mut s);
                            len -= 1;
                        }
                        db.new_format_string.extend_from_slice(&s);
                        db.new_format_string.extend_from_slice(b"\r\n");
                    } else {
                        self.read_dir_entry(ib, db)?;
                    }
                    num_items += 1;
                }
                ib.skip((quickref_length - 2) as u64)?;
                if ib.read_u16()? as u64 != num_items {
                    return Err(E::False);
                }
                if num_items > num_dir_entries {
                    return Err(E::False);
                }
                num_dir_entries -= num_items;
            } else {
                ib.skip((dir_chunk_size - 4) as u64)?;
            }
        }
        if num_dir_entries == 0 { Ok(()) } else { Err(E::False) }
    }

    fn decompress_stream(&mut self, ib: &mut InBuffer, db: &FilesDatabase, name: &[u8]) -> R<()> {
        let Some(index) = db.find_item(name) else {
            return Err(E::False);
        };
        let item = &db.items[index];
        self.chunk_size = item.size;
        self.read_chunk(ib, db.content_offset.wrapping_add(item.offset), item.size);
        Ok(())
    }

    fn open_high_level(&mut self, ib: &mut InBuffer, db: &mut FilesDatabase) -> R<()> {
        {
            // The NameList file
            self.decompress_stream(ib, db, format!("{DATA_SPACE}NameList").as_bytes())?;
            ib.read_u16()?; // length
            let num_sections = ib.read_u16()?;
            for _ in 0..num_sections {
                let name_len = ib.read_u16()? as u32;
                let name = ib.read_ustring(name_len)?;
                if ib.read_u16()? != 0 {
                    return Err(E::False);
                }
                db.sections.push(SectionInfo { name: name.into_bytes(), ..Default::default() });
            }
        }

        for si in 1..db.sections.len() {
            let mut section_prefix = format!("{DATA_SPACE}Storage/").into_bytes();
            section_prefix.extend_from_slice(&db.sections[si].name);
            section_prefix.push(b'/');
            let with = |suffix: &str| {
                let mut v = section_prefix.clone();
                v.extend_from_slice(suffix.as_bytes());
                v
            };
            {
                // Content
                let Some(index) = db.find_item(&with("Content")) else {
                    return Err(E::False);
                };
                let (o, s) = (db.items[index].offset, db.items[index].size);
                db.sections[si].offset = o;
                db.sections[si].compressed_size = s;
            }
            let transform_prefix = with("Transform/");
            let tp = |suffix: &str| {
                let mut v = transform_prefix.clone();
                v.extend_from_slice(suffix.as_bytes());
                v
            };
            if db.help2_format {
                // Transform List
                self.decompress_stream(ib, db, &tp("List"))?;
                if self.chunk_size & 0xF != 0 {
                    return Err(E::False);
                }
                let num_guids = self.chunk_size / 0x10;
                if num_guids < 1 {
                    return Err(E::False);
                }
                for _ in 0..num_guids {
                    let guid = ib.read_guid()?;
                    db.sections[si].methods.push(MethodInfo { guid, ..Default::default() });
                }
            } else {
                db.sections[si].methods.push(MethodInfo { guid: CHM_LZX_GUID, ..Default::default() });
            }

            {
                // Control Data
                self.decompress_stream(ib, db, &with("ControlData"))?;
                for mi in 0..db.sections[si].methods.len() {
                    let mut num_dwords = ib.read_u32()?;
                    let method = &mut db.sections[si].methods[mi];
                    if method.is_lzx() {
                        if num_dwords < 5 {
                            return Err(E::False);
                        }
                        if ib.read_u32()? != SIGNATURE_LZXC {
                            return Err(E::False);
                        }
                        let li = &mut method.lzx_info;
                        li.version = ib.read_u32()?;
                        if li.version != 2 && li.version != 3 {
                            return Err(E::False);
                        }
                        {
                            let n = get_log(ib.read_u32()?);
                            if !(0..=16).contains(&n) {
                                return Err(E::False);
                            }
                            li.reset_interval_bits = n as u32;
                        }
                        {
                            let n = get_log(ib.read_u32()?);
                            if !(0..=16).contains(&n) {
                                return Err(E::False);
                            }
                            li.window_size_bits = n as u32;
                        }
                        li.cache_size = ib.read_u32()?;
                        num_dwords -= 5;
                        while num_dwords != 0 {
                            ib.read_u32()?;
                            num_dwords -= 1;
                        }
                    } else {
                        if num_dwords > 1 << 27 {
                            return Err(E::False);
                        }
                        ib.skip(num_dwords as u64 * 4)?;
                    }
                }
            }

            {
                // SpanInfo
                self.decompress_stream(ib, db, &with("SpanInfo"))?;
                db.sections[si].uncompressed_size = ib.read_u64()?;
            }

            // read ResetTable for LZX
            for mi in 0..db.sections[si].methods.len() {
                if !db.sections[si].methods[mi].is_lzx() {
                    continue;
                }
                let guid_str = db.sections[si].methods[mi].get_guid_string();
                self.decompress_stream(ib, db, &tp(&format!("{guid_str}/InstanceData/ResetTable")))?;
                let chunk_size = self.chunk_size;
                let uncompressed_size = db.sections[si].uncompressed_size;
                let rt = &mut db.sections[si].methods[mi].lzx_info.reset_table;
                if chunk_size < 4 {
                    if chunk_size != 0 {
                        return Err(E::False);
                    }
                    // ResetTable is empty in .chw files
                    if uncompressed_size != 0 {
                        return Err(E::False);
                    }
                    rt.uncompressed_size = 0;
                    rt.compressed_size = 0;
                } else {
                    let ver = ib.read_u32()?;
                    if ver != 2 && ver != 3 {
                        return Err(E::False);
                    }
                    let num_entries = ib.read_u32()?;
                    const ENTRY_SIZE: u64 = 8;
                    if ib.read_u32()? as u64 != ENTRY_SIZE {
                        return Err(E::False);
                    }
                    const RT_HEADER_SIZE: u64 = 4 * 4 + 8 * 3;
                    if ib.read_u32()? as u64 != RT_HEADER_SIZE {
                        return Err(E::False);
                    }
                    if RT_HEADER_SIZE + ENTRY_SIZE * num_entries as u64 != chunk_size {
                        return Err(E::False);
                    }
                    rt.uncompressed_size = ib.read_u64()?;
                    rt.compressed_size = ib.read_u64()?;
                    let block_size = ib.read_u64()?;
                    if block_size != BLOCK_SIZE as u64 {
                        return Err(E::False);
                    }
                    let num_blocks = rt.uncompressed_size.wrapping_add(BLOCK_SIZE as u64 + 1) / BLOCK_SIZE as u64;
                    if num_entries as u64 != num_blocks && num_entries as u64 != num_blocks.wrapping_add(1) {
                        return Err(E::False);
                    }
                    rt.reset_offsets.clear();
                    rt.reset_offsets.reserve(num_entries as usize);
                    for i in 0..num_entries as usize {
                        let v = ib.read_u64()?;
                        if i != 0 && v < rt.reset_offsets[i - 1] {
                            return Err(E::False);
                        }
                        rt.reset_offsets.push(v);
                    }
                    if num_entries != 0 && rt.reset_offsets[0] != 0 {
                        return Err(E::False);
                    }
                    if num_entries as u64 == num_blocks.wrapping_add(1) {
                        // Lazarus 9-26-2 chm contains additional entty
                        if *rt.reset_offsets.last().unwrap() != rt.compressed_size {
                            return Err(E::False);
                        }
                    }
                }
            }
        }
        db.set_indices();
        db.sort();
        if db.check() { Ok(()) } else { Err(E::False) }
    }

    fn open2(&mut self, stream: &InStreamRef, search_limit: Option<u64>, db: &mut FilesDatabase) -> R<()> {
        self.is_arc = false;
        self.headers_error = false;
        self.unexpected_end = false;
        self.unsupported_feature = false;
        db.clear();
        db.help2_format = self.help2;
        const CHM_VERSION: u32 = 3;
        db.start_position = 0;
        let mut ib = InBuffer::new(stream.clone());
        ib.set_region(0, u64::MAX);

        if self.help2 {
            const SIGNATURE_SIZE: u64 = 8;
            let signature = ((SIGNATURE_ITLS as u64) << 32) | SIGNATURE_ITOL as u64;
            let mut limit: u64 = 1 << 18;
            if let Some(l) = search_limit {
                limit = limit.min(l);
            }
            let mut val = 0u64;
            loop {
                let Some(b) = ib.try_read_byte()? else {
                    return Err(E::False);
                };
                val >>= 8;
                val |= (b as u64) << ((SIGNATURE_SIZE - 1) * 8);
                if ib.processed() >= SIGNATURE_SIZE {
                    if val == signature {
                        break;
                    }
                    if ib.processed() > limit {
                        return Err(E::False);
                    }
                }
            }
            db.start_position += ib.processed() - SIGNATURE_SIZE;
            self.open_help2(&mut ib, db)?;
            if db.new_format {
                return Ok(());
            }
        } else {
            if ib.read_u32()? != SIGNATURE_ITSF {
                return Err(E::False);
            }
            if ib.read_u32()? != CHM_VERSION {
                return Err(E::False);
            }
            self.open_chm(&mut ib, db)?;
        }

        match self.open_high_level(&mut ib, db) {
            Ok(()) => {
                if !db.check_section_refs() {
                    self.headers_error = true;
                }
                db.low_level = false;
            }
            Err(E::False) => {
                self.unsupported_feature = true;
                db.high_level_clear();
            }
            Err(E::UnexpectedEnd) => {
                db.high_level_clear();
                self.unexpected_end = true;
            }
            Err(E::HeaderError) => {
                db.high_level_clear();
                self.headers_error = true;
            }
            Err(e) => {
                db.high_level_clear();
                return Err(e);
            }
        }
        Ok(())
    }

    /// Open(): `Ok(true)` = S_OK, `Ok(false)` = S_FALSE.
    pub fn open(&mut self, stream: &InStreamRef, search_limit: Option<u64>, db: &mut FilesDatabase) -> Result<bool> {
        match self.open2(stream, search_limit, db) {
            Ok(()) => Ok(true),
            Err(E::False) => Ok(false),
            Err(E::UnexpectedEnd) => {
                self.unexpected_end = true;
                Ok(false)
            }
            Err(E::HeaderError) => {
                self.headers_error = true;
                Ok(false)
            }
            Err(E::Sz(e)) => Err(e),
        }
    }
}

fn get_log(num: u32) -> i32 {
    for i in 0..32 {
        if 1u32 << i == num {
            return i;
        }
    }
    -1
}
