//! Port of 7z2606-src/CPP/7zip/Archive/Zip/ZipOut.{h,cpp}: COutArchive and CItemOut.

use super::header::{
    extra_id, method, ntfs_extra, signature, unix_time, DATA_DESCRIPTOR_SIZE32, DATA_DESCRIPTOR_SIZE64,
    ECD64_MAIN_SIZE,
};
use super::item::{ExtraBlock, Item};
use crate::common::crc::crc32;
use std::io::SeekFrom;
use sz_core::time::UNIX_EPOCH_TICKS;
use sz_core::{Result, SzError, WriteSeek};

/// CItemOut.
#[derive(Debug, Clone, Default)]
pub struct ItemOut {
    pub item: Item,
    pub ntfs_mtime: u64,
    pub ntfs_atime: u64,
    pub ntfs_ctime: u64,
    pub write_ntfs_time: bool,
    pub write_unix_time: bool,
    /// For Info-Zip (kIzUnicodeName) extra.
    pub name_utf: Vec<u8>,
}

impl ItemOut {
    pub fn get_utf_name_extra_size(&self) -> usize {
        if self.name_utf.is_empty() { 0 } else { 4 + 5 + self.name_utf.len() }
    }
}

impl std::ops::Deref for ItemOut {
    type Target = Item;
    fn deref(&self) -> &Item {
        &self.item
    }
}
impl std::ops::DerefMut for ItemOut {
    fn deref_mut(&mut self) -> &mut Item {
        &mut self.item
    }
}

const NTFS_EXTRA_SIZE: usize = 4 + 2 + 2 + (3 * 8);
const UNIX_TIME_EXTRA_SIZE: usize = 1 + 4;

fn does_need_zip64(v: u64) -> bool {
    v >= 0xFFFF_FFFF
}

fn fail(what: &str) -> SzError {
    SzError::Other(format!("zip writer: {what}"))
}

/// FileTime_To_UnixTime (32-bit, clamped like 7-Zip).
fn filetime_to_unix32(ft: u64) -> u32 {
    if ft < UNIX_EPOCH_TICKS {
        return 0;
    }
    let v = (ft - UNIX_EPOCH_TICKS) / 10_000_000;
    if v > 0xFFFF_FFFF { 0xFFFF_FFFF } else { v as u32 }
}

/// COutArchive. Writes through a buffer to a seekable stream; positions are relative to the
/// stream position at `create`.
pub struct OutArchive<'a> {
    stream: &'a mut dyn WriteSeek,
    buf: Vec<u8>,
    base: u64,
    cur_pos: u64,
    local_header_pos: u64,
    local_file_header_size: u32,
    extra_size: u32,
    is_zip64: bool,
}

impl<'a> OutArchive<'a> {
    /// Create.
    pub fn create(stream: &'a mut dyn WriteSeek) -> Result<Self> {
        let base = stream.stream_position()?;
        Ok(OutArchive {
            stream,
            buf: Vec::with_capacity(1 << 16),
            base,
            cur_pos: 0,
            local_header_pos: 0,
            local_file_header_size: 0,
            extra_size: 0,
            is_zip64: false,
        })
    }

    pub fn get_cur_pos(&self) -> u64 {
        self.cur_pos
    }

    pub fn move_cur_pos(&mut self, distance: u64) {
        self.cur_pos += distance;
    }

    /// Writes the buffered bytes (m_OutBuffer.FlushWithCheck).
    pub fn flush(&mut self) -> Result<()> {
        if !self.buf.is_empty() {
            self.stream.write_all(&self.buf)?;
            self.buf.clear();
        }
        Ok(())
    }

    fn seek_to_cur_pos(&mut self) -> Result<()> {
        self.flush()?;
        self.stream.seek(SeekFrom::Start(self.base + self.cur_pos))?;
        Ok(())
    }

    /// The underlying stream for copying data at the current position (CreateStreamForCopying).
    /// The caller must call `move_cur_pos` with the number of bytes written.
    pub fn data_stream(&mut self) -> Result<&mut dyn WriteSeek> {
        self.flush()?;
        Ok(&mut *self.stream)
    }

    fn write_bytes(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
        self.cur_pos += data.len() as u64;
        if self.buf.len() >= (1 << 16) {
            // flushed lazily by callers via flush(); keep the buffer bounded
        }
    }
    fn write8(&mut self, b: u8) {
        self.write_bytes(&[b]);
    }
    fn write16(&mut self, v: u16) {
        self.write_bytes(&v.to_le_bytes());
    }
    fn write32(&mut self, v: u32) {
        self.write_bytes(&v.to_le_bytes());
    }
    fn write64(&mut self, v: u64) {
        self.write_bytes(&v.to_le_bytes());
    }
    fn write_const_pair_16_16(&mut self, a: u32, b: u32) {
        self.write32(a | (b << 16));
    }
    fn write_32_val_spec(&mut self, v: u64, is_zip64: bool) {
        self.write32(if is_zip64 { 0xFFFF_FFFF } else { v as u32 });
    }

    fn write_extra(&mut self, extra: &ExtraBlock) {
        for sb in &extra.sub_blocks {
            self.write16(sb.id as u16);
            self.write16(sb.data.len() as u16);
            let n = (sb.data.len() as u16) as usize;
            self.write_bytes(&sb.data[..n]);
        }
    }

    fn write_common_item_info(&mut self, item: &Item, is_zip64: bool) {
        let mut ver = item.extract_version.version;
        if is_zip64 && ver < method::EXTRACT_VERSION_ZIP64 {
            ver = method::EXTRACT_VERSION_ZIP64;
        }
        self.write8(ver);
        self.write8(item.extract_version.host_os);
        self.write16(item.flags);
        self.write16(item.method);
        self.write32(item.time);
    }

    fn write_utf_name(&mut self, item: &ItemOut) {
        if item.name_utf.is_empty() {
            return;
        }
        self.write16(extra_id::IZ_UNICODE_NAME as u16);
        self.write16((5 + item.name_utf.len()) as u16);
        self.write8(1);
        self.write32(crc32(&item.name));
        let n = (item.name_utf.len() as u16) as usize;
        let utf = item.name_utf[..n].to_vec();
        self.write_bytes(&utf);
    }

    fn write_time_extra(&mut self, item: &ItemOut, write_ntfs: bool) {
        if write_ntfs {
            self.write_const_pair_16_16(extra_id::NTFS, NTFS_EXTRA_SIZE as u32);
            self.write32(0); // reserved
            self.write_const_pair_16_16(ntfs_extra::TAG_TIME as u32, 8 * 3);
            self.write64(item.ntfs_mtime);
            self.write64(item.ntfs_atime);
            self.write64(item.ntfs_ctime);
        }
        if item.write_unix_time {
            self.write_const_pair_16_16(extra_id::UNIX_TIME, UNIX_TIME_EXTRA_SIZE as u32);
            self.write8(1u8 << unix_time::MTIME);
            self.write32(filetime_to_unix32(item.ntfs_mtime));
        }
    }

    /// WriteLocalHeader.
    pub fn write_local_header(&mut self, item: &mut ItemOut, need_check: bool) -> Result<()> {
        self.write_local_header_impl(item, need_check, false)
    }

    /// WriteLocalHeader with Zip64 forced on when `force_zip64` (the decision a pre-compression
    /// header made, see WriteLocalHeader_Replace).
    pub fn write_local_header_zip64(&mut self, item: &mut ItemOut, force_zip64: bool) -> Result<()> {
        self.write_local_header_impl(item, false, force_zip64)
    }

    fn write_local_header_impl(&mut self, item: &mut ItemOut, need_check: bool, force_zip64: bool) -> Result<()> {
        self.local_header_pos = self.cur_pos;
        item.local_header_pos = self.cur_pos;
        let mut is_zip64 = does_need_zip64(item.pack_size) || does_need_zip64(item.size) || force_zip64;
        if need_check && self.is_zip64 {
            is_zip64 = true;
        }
        let write_ntfs = false; // 7-Zip doesn't write NTFS timestamps to local headers
        let local_extra_size = (if is_zip64 { 4 + 8 + 8 } else { 0 })
            + (if write_ntfs { 4 + NTFS_EXTRA_SIZE } else { 0 })
            + (if item.write_unix_time { 4 + UNIX_TIME_EXTRA_SIZE } else { 0 })
            + item.get_utf_name_extra_size()
            + item.local_extra.get_size();
        if local_extra_size > 0xFFFF {
            return Err(fail("local extra too big"));
        }
        let local_extra_size = local_extra_size as u32;
        if need_check && self.extra_size != local_extra_size {
            return Err(fail("local extra size changed"));
        }
        self.is_zip64 = is_zip64;
        self.extra_size = local_extra_size;
        item.local_extra.is_zip64 = is_zip64;

        self.write32(signature::LOCAL_FILE_HEADER);
        self.write_common_item_info(&item.item, is_zip64);
        self.write32(if item.has_descriptor() { 0 } else { item.crc });
        let (mut pack_size, mut size) = (item.pack_size, item.size);
        if item.has_descriptor() {
            pack_size = 0;
            size = 0;
        }
        self.write_32_val_spec(pack_size, is_zip64);
        self.write_32_val_spec(size, is_zip64);
        self.write16(item.name.len() as u16);
        self.write16(local_extra_size as u16);
        let name = item.name.clone();
        self.write_bytes(&name[..(name.len() as u16) as usize]);
        if is_zip64 {
            self.write_const_pair_16_16(extra_id::ZIP64, 8 + 8);
            self.write64(size);
            self.write64(pack_size);
        }
        self.write_time_extra(item, write_ntfs);
        self.write_utf_name(item);
        let le = item.local_extra.clone();
        self.write_extra(&le);
        let local_file_header_size = (self.cur_pos - self.local_header_pos) as u32;
        if need_check && self.local_file_header_size != local_file_header_size {
            return Err(fail("local header size changed"));
        }
        self.local_file_header_size = local_file_header_size;
        self.flush()
    }

    /// Size of the last written local header.
    pub fn last_local_header_size(&self) -> u32 {
        self.local_file_header_size
    }

    /// WriteLocalHeader_Replace: after the data was written behind the last local header.
    pub fn write_local_header_replace(&mut self, item: &mut ItemOut) -> Result<()> {
        self.cur_pos = self.local_header_pos + self.local_file_header_size as u64 + item.pack_size;
        if item.has_descriptor() {
            self.seek_to_cur_pos()?;
            self.write_descriptor(item);
            return self.flush();
        }
        let next_pos = self.cur_pos;
        self.cur_pos = self.local_header_pos;
        self.seek_to_cur_pos()?;
        self.write_local_header(item, true)?;
        self.cur_pos = next_pos;
        self.seek_to_cur_pos()
    }

    /// WriteDescriptor.
    pub fn write_descriptor(&mut self, item: &ItemOut) {
        let mut buf = [0u8; DATA_DESCRIPTOR_SIZE64];
        buf[0..4].copy_from_slice(&signature::DATA_DESCRIPTOR.to_le_bytes());
        buf[4..8].copy_from_slice(&item.crc.to_le_bytes());
        let size = if self.is_zip64 {
            buf[8..16].copy_from_slice(&item.pack_size.to_le_bytes());
            buf[16..24].copy_from_slice(&item.size.to_le_bytes());
            DATA_DESCRIPTOR_SIZE64
        } else {
            buf[8..12].copy_from_slice(&(item.pack_size as u32).to_le_bytes());
            buf[12..16].copy_from_slice(&(item.size as u32).to_le_bytes());
            DATA_DESCRIPTOR_SIZE32
        };
        self.write_bytes(&buf[..size]);
    }

    fn write_central_header(&mut self, item: &ItemOut) -> Result<()> {
        let is_unpack64 = does_need_zip64(item.size);
        let is_pack64 = does_need_zip64(item.pack_size);
        let is_position64 = does_need_zip64(item.local_header_pos);
        let is_zip64 = is_pack64 || is_unpack64 || is_position64;
        self.write32(signature::CENTRAL_FILE_HEADER);
        self.write8(item.made_by_version.version);
        self.write8(item.made_by_version.host_os);
        self.write_common_item_info(&item.item, is_zip64);
        self.write32(item.crc);
        self.write_32_val_spec(item.pack_size, is_pack64);
        self.write_32_val_spec(item.size, is_unpack64);
        self.write16(item.name.len() as u16);
        let zip64_extra_size =
            (if is_unpack64 { 8 } else { 0 }) + (if is_pack64 { 8 } else { 0 }) + (if is_position64 { 8 } else { 0 });
        let write_ntfs = item.write_ntfs_time;
        let central_extra_size = (if is_zip64 { 4 + zip64_extra_size } else { 0 })
            + (if write_ntfs { 4 + NTFS_EXTRA_SIZE } else { 0 })
            + (if item.write_unix_time { 4 + UNIX_TIME_EXTRA_SIZE } else { 0 })
            + item.get_utf_name_extra_size()
            + item.central_extra.get_size();
        if central_extra_size > 0xFFFF {
            return Err(fail("central extra too big"));
        }
        self.write16(central_extra_size as u16);
        let comment_size = item.comment.len() as u16;
        self.write16(comment_size);
        self.write16(0); // DiskNumberStart
        self.write16(item.internal_attrib);
        self.write32(item.external_attrib);
        self.write_32_val_spec(item.local_header_pos, is_position64);
        self.write_bytes(&item.name);
        if is_zip64 {
            self.write16(extra_id::ZIP64 as u16);
            self.write16(zip64_extra_size as u16);
            if is_unpack64 {
                self.write64(item.size);
            }
            if is_pack64 {
                self.write64(item.pack_size);
            }
            if is_position64 {
                self.write64(item.local_header_pos);
            }
        }
        self.write_time_extra(item, write_ntfs);
        self.write_utf_name(item);
        self.write_extra(&item.central_extra);
        if comment_size != 0 {
            self.write_bytes(&item.comment[..comment_size as usize]);
        }
        if self.buf.len() >= (1 << 16) {
            self.flush()?;
        }
        Ok(())
    }

    /// WriteCentralDir.
    pub fn write_central_dir(&mut self, items: &[ItemOut], comment: Option<&[u8]>) -> Result<()> {
        self.seek_to_cur_pos()?;
        let cd_offset = self.cur_pos;
        for item in items {
            self.write_central_header(item)?;
        }
        let cd64_end_offset = self.cur_pos;
        let cd_size = cd64_end_offset - cd_offset;
        let cd_offset64 = does_need_zip64(cd_offset);
        let cd_size64 = does_need_zip64(cd_size);
        let need_items_64 = items.len() >= 0xFFFF;
        let items16 = if need_items_64 { 0xFFFF } else { items.len() as u16 };
        let is_zip64 = cd_offset64 || cd_size64 || need_items_64;
        if is_zip64 {
            self.write32(signature::ECD64);
            self.write64(ECD64_MAIN_SIZE as u64);
            self.write_const_pair_16_16(45, 45);
            self.write32(0);
            self.write32(0);
            self.write64(items.len() as u64);
            self.write64(items.len() as u64);
            self.write64(cd_size);
            self.write64(cd_offset);
            self.write32(signature::ECD64_LOCATOR);
            self.write32(0);
            self.write64(cd64_end_offset);
            self.write32(1);
        }
        self.write32(signature::ECD);
        self.write_const_pair_16_16(0, 0);
        self.write16(items16);
        self.write16(items16);
        self.write_32_val_spec(cd_size, cd_size64);
        self.write_32_val_spec(cd_offset, cd_offset64);
        let comment = comment.unwrap_or(&[]);
        let comment_size = comment.len() as u16;
        self.write16(comment_size);
        if comment_size != 0 {
            self.write_bytes(&comment[..comment_size as usize]);
        }
        self.flush()?;
        self.stream.flush()?;
        Ok(())
    }
}
