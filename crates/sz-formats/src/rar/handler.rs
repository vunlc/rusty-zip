//! Port of 7z2606-src/CPP/7zip/Archive/Rar/RarHandler.cpp, RarHandler.h (RAR 1.5 - 4.x).

use std::io::{BufReader, Read, Write};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use sz_core::archive::{AskMode, ExtractCallback, InArchive, OpenCallback};
use sz_core::codec::Filter;
use sz_core::error::error_flags;
use sz_core::time::{TICKS_PER_SEC, local_offset_secs, prec};
use sz_core::{Decoder, FileTime, InStreamRef, OpResult, PropId, PropValue, Result, SzError};
use sz_crypto::{Rar3AesDecoder, Rar20Decoder};
use sz_hash::crc32_update;
use sz_rar::{Rar1Decoder, Rar2Decoder, Rar3Decoder};

use super::header::{Block, MARKER_SIZE, archive as narc, block, block_type, file};
use super::item::{Item, RarTime};
use super::vol::VolumeName;
use super::{
    DecodeFail, ItemProgress, PasswordCache, PosReader, RAR4_MARKER, classify_decode_error, copy_coder, find_signature_in_stream,
    flags_to_string, num_workers, password_utf16le, read_stream, read_zero_tail,
};
use crate::common::item_name_utils::win_path_to_os_path;

const K_PASSWORD_LEN_MAX: usize = 127;

static HOST_OS: [&str; 6] = ["MS DOS", "OS/2", "Win32", "Unix", "Mac OS", "BeOS"];

static K_FLAGS: [&str; 10] =
    ["Volume", "Comment", "Lock", "Solid", "NewVolName", "Authenticity", "Recovery", "BlockEncryption", "FirstVolume", "EncryptVer"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ErrorType {
    Ok,
    Corrupted,
    UnexpectedEnd,
    DecryptionError,
}

#[inline]
fn get16(p: &[u8]) -> u16 {
    u16::from_le_bytes([p[0], p[1]])
}

#[inline]
fn get32(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}

/// `CInArcInfo`.
#[derive(Debug, Clone, Default)]
pub struct InArcInfo {
    pub flags: u32,
    pub encrypt_version: u8,
    pub start_pos: u64,
    pub end_pos: u64,
    pub file_size: u64,
    pub end_flags: u32,
    pub vol_number: u32,
    pub data_crc: u32,
    pub end_of_archive_was_read: bool,
}

impl InArcInfo {
    pub fn get_phy_size(&self) -> u64 {
        self.end_pos.wrapping_sub(self.start_pos)
    }
    pub fn extra_zero_tail_is_possible(&self) -> bool {
        self.is_volume() && self.is_recovery() && self.end_of_archive_was_read
    }
    pub fn is_volume(&self) -> bool {
        self.flags & narc::VOLUME != 0
    }
    pub fn is_commented(&self) -> bool {
        self.flags & narc::COMMENT != 0
    }
    pub fn is_solid(&self) -> bool {
        self.flags & narc::SOLID != 0
    }
    pub fn have_new_volume_name(&self) -> bool {
        self.flags & narc::NEW_VOL_NAME != 0
    }
    pub fn is_recovery(&self) -> bool {
        self.flags & narc::RECOVERY != 0
    }
    pub fn is_encrypted(&self) -> bool {
        self.flags & narc::BLOCK_ENCRYPTION != 0
    }
    pub fn is_first_volume(&self) -> bool {
        self.flags & narc::FIRST_VOLUME != 0
    }
    pub fn are_more_volumes(&self) -> bool {
        self.end_flags & narc::END_OF_ARC_FLAGS_NEXT_VOL != 0
    }
    pub fn is_vol_number_defined(&self) -> bool {
        self.end_flags & narc::END_OF_ARC_FLAGS_VOL_NUMBER != 0
    }
    pub fn is_data_crc_defined(&self) -> bool {
        self.end_flags & narc::END_OF_ARC_FLAGS_DATA_CRC != 0
    }
}

/// `CheckHeaderCrc`.
fn check_header_crc(header: &[u8], header_size: usize) -> bool {
    get16(header) == (crc32_update(0, &header[2..header_size]) & 0xFFFF) as u16
}

/// `DecodeUnicodeFileName`.
fn decode_unicode_file_name(name: &[u8], enc_name: &[u8], unicode_name: &mut [u16], max_dec_size: usize) -> usize {
    let enc_size = enc_name.len();
    let mut enc_pos = 0usize;
    let mut dec_pos = 0usize;
    let mut flag_bits = 0u32;
    let mut flags = 0u8;
    if enc_pos >= enc_size {
        return 0;
    }
    let high_bits = (enc_name[enc_pos] as u32) << 8;
    enc_pos += 1;
    while enc_pos < enc_size && dec_pos < max_dec_size {
        if flag_bits == 0 {
            flags = enc_name[enc_pos];
            enc_pos += 1;
            flag_bits = 8;
        }
        if enc_pos >= enc_size {
            break;
        }
        let mut len = enc_name[enc_pos] as u32;
        enc_pos += 1;
        flag_bits -= 2;
        let mode = (flags >> flag_bits) & 3;
        if mode != 3 {
            if mode == 1 {
                len += high_bits;
            } else if mode == 2 {
                if enc_pos >= enc_size {
                    break;
                }
                len += (enc_name[enc_pos] as u32) << 8;
                enc_pos += 1;
            }
            unicode_name[dec_pos] = len as u16;
            dec_pos += 1;
        } else if len & 0x80 != 0 {
            if enc_pos >= enc_size {
                break;
            }
            let correction = enc_name[enc_pos];
            enc_pos += 1;
            len = (len & 0x7f) + 2;
            while len > 0 && dec_pos < max_dec_size {
                unicode_name[dec_pos] = ((name[dec_pos].wrapping_add(correction) as u32) + high_bits) as u16;
                len -= 1;
                dec_pos += 1;
            }
        } else {
            len += 2;
            while len > 0 && dec_pos < max_dec_size {
                unicode_name[dec_pos] = name[dec_pos] as u16;
                len -= 1;
                dec_pos += 1;
            }
        }
    }
    if dec_pos < max_dec_size { dec_pos } else { max_dec_size - 1 }
}

/// `ReadTime`: returns the number of bytes used or `None`.
fn read_time(p: &[u8], mask: u8, t: &mut RarTime) -> Option<usize> {
    t.low_second = if mask & 4 != 0 { 1 } else { 0 };
    let num_digits = (mask & 3) as usize;
    t.sub_time = [0; 3];
    if num_digits > p.len() {
        return None;
    }
    for i in 0..num_digits {
        t.sub_time[3 - num_digits + i] = p[i];
    }
    Some(num_digits)
}

/// `CInArchive` (RarHandler.cpp).
struct InArc {
    stream: Option<InStreamRef>,
    /// Current position of the `IInStream`.
    read_pos: u64,
    comment: Vec<u8>,
    file_header_data: Vec<u8>,
    block: Block,
    rar_aes: Option<Rar3AesDecoder>,
    decrypted: Vec<u8>,
    decrypted_size: usize,
    crypto_mode: bool,
    crypto_pos: u32,
    /// `m_Position`.
    position: u64,
    arc_info: InArcInfo,
    header_error_warning: bool,
}

impl InArc {
    fn new() -> Self {
        InArc {
            stream: None,
            read_pos: 0,
            comment: Vec::new(),
            file_header_data: vec![0; 7],
            block: Block::default(),
            rar_aes: None,
            decrypted: Vec::new(),
            decrypted_size: 0,
            crypto_mode: false,
            crypto_pos: 0,
            position: 0,
            arc_info: InArcInfo::default(),
            header_error_warning: false,
        }
    }

    fn stream(&self) -> &InStreamRef {
        self.stream.as_ref().expect("stream")
    }

    fn read_raw(&mut self, buf: &mut [u8]) -> Result<usize> {
        let s = self.stream.as_ref().expect("stream");
        let mut r = PosReader { stream: s, pos: self.read_pos };
        let n = read_stream(&mut r, buf)?;
        self.read_pos = r.pos;
        Ok(n)
    }

    fn finish_crypto_block(&mut self) {
        if self.crypto_mode {
            while self.crypto_pos & 0xF != 0 {
                self.crypto_pos += 1;
                self.position += 1;
            }
        }
    }

    /// `CInArchive::Open`. `Err(NotArchive)` is S_FALSE.
    fn open(&mut self, stream: InStreamRef, search_header_size_limit: Option<u64>) -> Result<()> {
        self.header_error_warning = false;
        self.crypto_mode = false;
        let start = 0u64;
        self.arc_info.file_size = stream.size()?;
        self.position = start;
        self.stream = Some(stream);
        self.read_pos = start;

        let mut arc_start_pos = start;
        {
            let mut marker = [0u8; MARKER_SIZE];
            if self.read_raw(&mut marker)? != MARKER_SIZE {
                return Err(SzError::NotArchive);
            }
            if marker == RAR4_MARKER {
                self.position += MARKER_SIZE as u64;
            } else {
                if search_header_size_limit == Some(0) {
                    return Err(SzError::NotArchive);
                }
                match find_signature_in_stream(self.stream(), start, &RAR4_MARKER, search_header_size_limit)? {
                    Some(p) => arc_start_pos = p,
                    None => return Err(SzError::NotArchive),
                }
                self.position = arc_start_pos + MARKER_SIZE as u64;
                self.read_pos = self.position;
            }
        }
        let mut buf = [0u8; narc::ARCHIVE_HEADER_SIZE + 1];
        if self.read_raw(&mut buf[..narc::ARCHIVE_HEADER_SIZE])? != narc::ARCHIVE_HEADER_SIZE {
            return Err(SzError::NotArchive);
        }
        self.position += narc::ARCHIVE_HEADER_SIZE as u64;

        let block_size = get16(&buf[5..]) as usize;
        self.arc_info.encrypt_version = 0;
        self.arc_info.flags = get16(&buf[3..]) as u32;
        let header_size = narc::ARCHIVE_HEADER_SIZE;
        if block_size < header_size || buf[2] != block_type::ARCHIVE_HEADER || !check_header_crc(&buf, header_size) {
            return Err(SzError::NotArchive);
        }
        let comment_size = block_size - header_size;
        let mut comment = vec![0u8; comment_size];
        if self.read_raw(&mut comment)? != comment_size {
            return Err(SzError::NotArchive);
        }
        self.comment = comment;
        self.position += comment_size as u64;
        self.arc_info.start_pos = arc_start_pos;
        Ok(())
    }

    /// `ReadBytesSpec`.
    fn read_bytes_spec(&mut self, data: &mut [u8]) -> Result<usize> {
        if self.crypto_mode {
            let mut i = 0;
            while i < data.len() && (self.crypto_pos as usize) < self.decrypted_size {
                data[i] = self.decrypted[self.crypto_pos as usize];
                self.crypto_pos += 1;
                i += 1;
            }
            return Ok(i);
        }
        self.read_raw(data)
    }

    /// `ReadBytesAndTestSize` (IO errors count as failures, as in 7-Zip).
    fn read_bytes_and_test_size(&mut self, from: usize, to: usize) -> bool {
        let mut tmp = std::mem::take(&mut self.file_header_data);
        let r = self.read_bytes_spec(&mut tmp[from..to]);
        self.file_header_data = tmp;
        matches!(r, Ok(n) if n == to - from)
    }

    fn ensure_header_buf(&mut self, size: usize) {
        if self.file_header_data.len() < size {
            self.file_header_data.resize(size, 0);
        }
    }

    /// `ReadName`.
    fn read_name(p: &[u8], name_size: usize, item: &mut Item) {
        item.unicode_name.clear();
        if name_size > 0 {
            let mut i = 0;
            while i < name_size && p[i] != 0 {
                i += 1;
            }
            item.name = p[..i].to_vec();
            if item.has_unicode_name() {
                if i < name_size {
                    i += 1;
                    let max = name_size.min(0x400);
                    let mut buf = vec![0u16; max];
                    let len = decode_unicode_file_name(p, &p[i..name_size], &mut buf, max);
                    buf.truncate(len);
                    item.unicode_name = buf;
                } else {
                    // ConvertUTF8ToUnicode never fails (invalid bytes become escapes)
                    item.unicode_name =
                        crate::common::utf_convert::utf8_to_utf16(&item.name, crate::common::utf_convert::UTF8_TO_UNICODE_FLAGS);
                }
            }
        } else {
            item.name.clear();
        }
    }

    /// `ReadHeaderReal`: parses the file header after the 7-byte block header.
    fn read_header_real(&mut self, head_size: usize, item: &mut Item) -> bool {
        let data = std::mem::take(&mut self.file_header_data);
        let ok = self.read_header_real_impl(&data[7..head_size], item);
        self.file_header_data = data;
        ok
    }

    fn read_header_real_impl(&mut self, p0: &[u8], item: &mut Item) -> bool {
        // CItem::Clear
        item.ctime_defined = false;
        item.atime_defined = false;
        item.name.clear();
        item.unicode_name.clear();
        item.flags = self.block.flags;

        const K_FILE_HEADER_SIZE: usize = 25;
        let mut p = p0;
        if p.len() < K_FILE_HEADER_SIZE {
            return false;
        }
        item.pack_size = get32(p) as u64;
        item.size = get32(&p[4..]) as u64;
        item.host_os = p[8];
        item.file_crc = get32(&p[9..]);
        item.mtime.dos_time = get32(&p[13..]);
        item.unpack_version = p[17];
        item.method = p[18];
        let name_size = get16(&p[19..]) as usize;
        item.attrib = get32(&p[21..]);
        item.mtime.low_second = 0;
        item.mtime.sub_time = [0; 3];

        p = &p[K_FILE_HEADER_SIZE..];
        if item.flags & file::SIZE_64_BITS != 0 {
            if p.len() < 8 {
                return false;
            }
            item.pack_size |= (get32(p) as u64) << 32;
            if item.pack_size >= 1u64 << 63 {
                return false;
            }
            item.size |= (get32(&p[4..]) as u64) << 32;
            p = &p[8..];
        }
        if name_size > p.len() {
            return false;
        }
        Self::read_name(p, name_size, item);
        p = &p[name_size..];

        if item.has_salt() {
            if p.len() < 8 {
                return false;
            }
            item.salt.copy_from_slice(&p[..8]);
            p = &p[8..];
        }

        // some rar archives have HasExtTime flag without field.
        if p.len() >= 2 && item.has_ext_time() {
            let a_mask = p[0] >> 4;
            let b = p[1];
            p = &p[2..];
            let m_mask = b >> 4;
            let c_mask = b & 0xF;
            if m_mask & 8 != 0 {
                match read_time(p, m_mask, &mut item.mtime) {
                    Some(n) => p = &p[n..],
                    None => return false,
                }
            }
            for (mask, which) in [(c_mask, 0), (a_mask, 1)] {
                let def = mask & 8 != 0;
                let t = if which == 0 {
                    item.ctime_defined = def;
                    &mut item.ctime
                } else {
                    item.atime_defined = def;
                    &mut item.atime
                };
                if def {
                    if p.len() < 4 {
                        return false;
                    }
                    t.dos_time = get32(p);
                    p = &p[4..];
                    match read_time(p, mask, t) {
                        Some(n) => p = &p[n..],
                        None => return false,
                    }
                }
            }
        }

        let file_header_with_name_size = 7 + (p0.len() - p.len());
        item.position = self.position;
        item.main_part_size = file_header_with_name_size as u32;
        item.comment_size = (self.block.head_size as usize).wrapping_sub(file_header_with_name_size) as u16;
        item.align_size = if self.crypto_mode { (16 - (self.block.head_size & 0xF)) & 0xF } else { 0 };
        self.position += self.block.head_size as u64;
        true
    }

    /// `GetNextItem`: returns `(filled, error)`.
    fn get_next_item(&mut self, item: &mut Item, password: &dyn Fn() -> Result<Option<String>>) -> Result<(bool, ErrorType)> {
        let mut error = ErrorType::Ok;
        loop {
            self.read_pos = self.position;
            self.arc_info.end_pos = self.position;
            if !self.crypto_mode && (self.arc_info.flags & narc::BLOCK_HEADERS_ARE_ENCRYPTED) != 0 {
                self.crypto_mode = false;
                let Some(pw) = password()? else {
                    return Ok((false, ErrorType::DecryptionError));
                };
                let mut salt = [0u8; 8];
                if self.read_raw(&mut salt)? != 8 {
                    return Err(SzError::NotArchive);
                }
                self.position += 8;
                let aes = self.rar_aes.get_or_insert_with(Rar3AesDecoder::new);
                aes.set_decoder_props(&salt)?;
                aes.set_password_bytes(&password_utf16le(&pw));
                const K_DECRYPTED_BUFFER_SIZE: usize = 1 << 12;
                if self.decrypted.is_empty() {
                    self.decrypted = vec![0u8; K_DECRYPTED_BUFFER_SIZE];
                }
                self.rar_aes.as_mut().unwrap().init()?;
                let mut tmp = std::mem::take(&mut self.decrypted);
                let n = self.read_raw(&mut tmp[..K_DECRYPTED_BUFFER_SIZE])?;
                self.decrypted_size = self.rar_aes.as_mut().unwrap().filter(&mut tmp[..n]);
                self.decrypted = tmp;
                self.crypto_mode = true;
                self.crypto_pos = 0;
            }

            self.ensure_header_buf(7);
            let mut hdr = [0u8; 7];
            let processed = self.read_bytes_spec(&mut hdr)?;
            if processed != 7 {
                if processed != 0 {
                    error = ErrorType::UnexpectedEnd;
                }
                self.arc_info.end_pos = self.position + processed as u64;
                return Ok((false, error));
            }
            self.file_header_data[..7].copy_from_slice(&hdr);
            let mut processed = processed;

            self.block = Block { crc: get16(&hdr), block_type: hdr[2], flags: get16(&hdr[3..]), head_size: get16(&hdr[5..]) };
            let head_size = self.block.head_size as usize;

            if head_size < 7 {
                return Ok((false, ErrorType::Corrupted));
            }

            if self.block.block_type < block_type::FILE_HEADER || self.block.block_type > block_type::END_OF_ARCHIVE {
                let e = if self.crypto_mode { ErrorType::DecryptionError } else { ErrorType::Corrupted };
                return Ok((false, e));
            }

            if self.block.block_type == block_type::END_OF_ARCHIVE {
                let mut footer_error = false;
                let flags = self.block.flags as u32;
                let mut expect_head_len = 7;
                if flags & narc::END_OF_ARC_FLAGS_DATA_CRC != 0 {
                    expect_head_len += 4;
                }
                if flags & narc::END_OF_ARC_FLAGS_VOL_NUMBER != 0 {
                    expect_head_len += 2;
                }
                if flags & narc::END_OF_ARC_FLAGS_REV_SPACE != 0 {
                    expect_head_len += 7;
                }
                // rar 5.0 beta 1 writes incorrect RevSpace and headSize
                if head_size < expect_head_len {
                    self.header_error_warning = true;
                }
                if head_size > 7 {
                    if head_size > (1 << 8) {
                        footer_error = true;
                    } else {
                        self.ensure_header_buf(head_size);
                        if self.read_bytes_and_test_size(7, head_size) {
                            processed += head_size - 7;
                        } else {
                            if !self.crypto_mode {
                                return Ok((false, ErrorType::UnexpectedEnd));
                            }
                            footer_error = true;
                        }
                    }
                }
                if footer_error || !check_header_crc(&self.file_header_data, head_size) {
                    error = if self.crypto_mode { ErrorType::DecryptionError } else { ErrorType::Corrupted };
                } else {
                    self.arc_info.end_flags = flags;
                    let mut offset = 7;
                    if flags & narc::END_OF_ARC_FLAGS_DATA_CRC != 0 {
                        if processed < offset + 4 {
                            error = ErrorType::Corrupted;
                        } else {
                            self.arc_info.data_crc = get32(&self.file_header_data[offset..]);
                        }
                        offset += 4;
                    }
                    if flags & narc::END_OF_ARC_FLAGS_VOL_NUMBER != 0 {
                        if processed < offset + 2 {
                            error = ErrorType::Corrupted;
                        } else {
                            self.arc_info.vol_number = get16(&self.file_header_data[offset..]) as u32;
                        }
                    }
                    self.arc_info.end_of_archive_was_read = true;
                }
                self.position += processed as u64;
                self.finish_crypto_block();
                self.arc_info.end_pos = self.position;
                return Ok((false, error));
            }

            if self.block.block_type == block_type::FILE_HEADER {
                self.ensure_header_buf(head_size);
                if !self.read_bytes_and_test_size(7, head_size) {
                    return Ok((false, ErrorType::UnexpectedEnd));
                }
                let mut filled = false;
                let ok_item = self.read_header_real(head_size, item);
                if ok_item {
                    if !check_header_crc(&self.file_header_data, head_size - item.comment_size as usize) {
                        return Ok((false, ErrorType::Corrupted));
                    }
                    filled = true;
                }
                self.finish_crypto_block();
                self.crypto_mode = false;
                // Move Position to compressed Data;
                self.read_pos = self.position;
                self.position = self.position.wrapping_add(item.pack_size); // points to next header
                return Ok((filled, error));
            }

            if self.crypto_mode && head_size > (1 << 10) {
                return Ok((false, ErrorType::DecryptionError));
            }

            if self.block.flags & block::LONG_BLOCK != 0 {
                self.ensure_header_buf(7 + 4);
                if !self.read_bytes_and_test_size(7, 11) {
                    return Ok((false, ErrorType::UnexpectedEnd));
                }
                let data_size = get32(&self.file_header_data[7..]);
                self.position += data_size as u64;
                if self.crypto_mode && data_size > (1 << 27) {
                    return Ok((false, ErrorType::DecryptionError));
                }
                self.crypto_pos = head_size as u32;
            } else {
                self.crypto_pos = 0;
            }

            {
                let new_pos = self.position + head_size as u64;
                if new_pos > self.arc_info.file_size {
                    return Ok((false, ErrorType::UnexpectedEnd));
                }
            }
            self.position += head_size as u64;
            self.finish_crypto_block();
            self.crypto_mode = false;
        }
    }
}

/// `CArc`.
#[derive(Clone)]
struct ArcVol {
    stream: InStreamRef,
    phy_size: u64,
}

/// `CRefItem`.
#[derive(Debug, Clone, Copy)]
struct RefItem {
    volume_index: u32,
    item_index: u32,
    num_items: u32,
}

static K_PROPS: [PropId; 18] = [
    PropId::Path,
    PropId::IsDir,
    PropId::Size,
    PropId::PackSize,
    PropId::MTime,
    PropId::CTime,
    PropId::ATime,
    PropId::Attrib,
    PropId::Encrypted,
    PropId::Solid,
    PropId::Commented,
    PropId::SplitBefore,
    PropId::SplitAfter,
    PropId::Crc,
    PropId::HostOS,
    PropId::Method,
    PropId::UnpackVer,
    PropId::VolumeIndex,
];

static K_ARC_PROPS: [PropId; 7] =
    [PropId::TotalPhySize, PropId::Characts, PropId::Solid, PropId::NumBlocks, PropId::IsVolume, PropId::VolumeIndex, PropId::NumVolumes];

/// `GetSecondsSince1601`.
fn get_seconds_since_1601(year: u32, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> Option<u64> {
    if !(1601..10000).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    let num_years = year - 1601;
    let mut num_days = num_years * 365 + num_years / 4 - num_years / 100 + num_years / 400;
    let mut ms = [31u32, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) {
        ms[1] = 29;
    }
    for m in ms.iter().take((month - 1) as usize) {
        num_days += m;
    }
    num_days += day - 1;
    Some(((num_days as u64 * 24 + hour as u64) * 60 + min as u64) * 60 + sec as u64)
}

/// `RarTimeToProp` (`DosTime_To_FileTime` + sub-second fields, then `LocalFileTimeToFileTime`
/// with the current time-zone bias, as 7-Zip does on POSIX systems).
fn rar_time_to_prop(t: &RarTime) -> PropValue {
    let d = t.dos_time;
    let Some(secs) =
        get_seconds_since_1601(1980 + (d >> 25), (d >> 21) & 0xF, (d >> 16) & 0x1F, (d >> 11) & 0x1F, (d >> 5) & 0x3F, (d & 0x1F) * 2)
    else {
        return PropValue::Empty;
    };
    let mut v = secs * TICKS_PER_SEC;
    v += t.low_second as u64 * TICKS_PER_SEC;
    v += ((t.sub_time[2] as u64) << 16) + ((t.sub_time[1] as u64) << 8) + t.sub_time[0] as u64;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let bias = -local_offset_secs(now);
    let utc = (v as i64).wrapping_add(bias.wrapping_mul(TICKS_PER_SEC as i64)) as u64;
    PropValue::Time(FileTime::with_prec(utc, prec::HUNDRED_NS))
}

/// RAR 1.5 - 4.x handler (`NArchive::NRar::CHandler`).
pub struct RarHandler {
    is_arc: bool,
    ref_items: Vec<RefItem>,
    items: Vec<Item>,
    arcs: Vec<ArcVol>,
    arc_info: InArcInfo,
    error_flags: u32,
    warning_flags: u32,
    missing_vol_name: String,
    comment: Vec<u8>,
}

impl Default for RarHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl RarHandler {
    pub fn new() -> Self {
        RarHandler {
            is_arc: false,
            ref_items: Vec::new(),
            items: Vec::new(),
            arcs: Vec::new(),
            arc_info: InArcInfo::default(),
            error_flags: 0,
            warning_flags: 0,
            missing_vol_name: String::new(),
            comment: Vec::new(),
        }
    }

    /// Raw archive comment bytes of the first volume (not exposed as a property by 7-Zip).
    pub fn raw_comment(&self) -> &[u8] {
        &self.comment
    }

    fn get_pack_size(&self, ref_index: usize) -> u64 {
        let r = &self.ref_items[ref_index];
        (0..r.num_items).map(|i| self.items[(r.item_index + i) as usize].pack_size).sum()
    }

    /// `CHandler::IsSolid`.
    fn is_solid(&self, ref_index: usize) -> bool {
        let item = &self.items[self.ref_items[ref_index].item_index as usize];
        if item.unpack_version < 20 {
            if self.arc_info.is_solid() {
                return ref_index > 0;
            }
            return false;
        }
        item.is_solid()
    }

    fn last_item(&self, r: &RefItem) -> &Item {
        &self.items[(r.item_index + r.num_items - 1) as usize]
    }

    fn open2(&mut self, stream: InStreamRef, max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        let mut seq_name = VolumeName::new();
        let mut total_bytes = 0u64;
        let mut cur_bytes = 0u64;
        let mut next_vol_is_required = false;
        let password = || -> Result<Option<String>> {
            match cb.password() {
                Ok(p) => Ok(Some(p)),
                Err(SzError::WrongPassword) => Ok(None),
                Err(e) => Err(e),
            }
        };
        let mut archive = InArc::new();
        let mut item = Item::default();

        loop {
            let in_stream: InStreamRef = if self.arcs.is_empty() {
                stream.clone()
            } else {
                if self.arcs.len() == 1 {
                    if !self.arc_info.is_volume() {
                        break;
                    }
                    let Some(base_name) = cb.archive_name() else { break };
                    if !seq_name.init_name(&base_name, self.arc_info.have_new_volume_name()) {
                        break;
                    }
                }
                let vol_name = seq_name.get_next_name();
                match cb.volume_stream(&vol_name) {
                    Some(s) => s,
                    None => {
                        if next_vol_is_required {
                            self.missing_vol_name = vol_name;
                        }
                        break;
                    }
                }
            };

            let end_pos = in_stream.size()?;
            total_bytes += end_pos;
            cb.open_set_total(None, Some(total_bytes));

            archive.open(in_stream.clone(), max_check_start)?;
            if self.arcs.is_empty() {
                self.comment = archive.comment.clone();
            }
            self.is_arc = true;

            loop {
                if archive.position > end_pos {
                    self.error_flags |= error_flags::UNEXPECTED_END;
                    break;
                }
                let result = archive.get_next_item(&mut item, &password);
                let (filled, error) = result?;
                match error {
                    ErrorType::UnexpectedEnd => self.error_flags |= error_flags::UNEXPECTED_END,
                    ErrorType::Corrupted => self.error_flags |= error_flags::HEADERS_ERROR,
                    ErrorType::DecryptionError => self.error_flags |= error_flags::ENCRYPTED_HEADERS_ERROR,
                    ErrorType::Ok => {}
                }
                if !filled {
                    if error == ErrorType::DecryptionError && self.items.is_empty() {
                        return Err(SzError::NotArchive);
                    }
                    if archive.arc_info.extra_zero_tail_is_possible() {
                        // RAR adds up to 18 zero bytes at the end of volumes with a recovery
                        // record; skip them to prevent the phySize warning.
                        const MAX_SIZE: u64 = 1 << 12;
                        let (non_zeros, num_zeros) = read_zero_tail(&in_stream, archive.arc_info.end_pos, MAX_SIZE)?;
                        if !non_zeros && num_zeros != 0 && num_zeros <= MAX_SIZE {
                            archive.arc_info.end_pos += num_zeros;
                        }
                    }
                    break;
                }

                if item.ignore_item() {
                    continue;
                }

                let mut need_add = true;
                if item.is_split_before()
                    && let Some(r) = self.ref_items.last_mut()
                {
                    r.num_items += 1;
                    need_add = false;
                }
                if need_add {
                    self.ref_items.push(RefItem {
                        item_index: self.items.len() as u32,
                        num_items: 1,
                        volume_index: self.arcs.len() as u32,
                    });
                }
                self.items.push(item.clone());

                if self.items.len().is_multiple_of(100) {
                    cb.open_set_completed(Some(self.items.len() as u64), Some(cur_bytes + item.position))?;
                }
            }

            if archive.header_error_warning {
                self.warning_flags |= error_flags::HEADERS_ERROR;
            }
            if self.arcs.is_empty() {
                self.arc_info = archive.arc_info.clone();
            }
            cur_bytes += end_pos;
            self.arcs.push(ArcVol { stream: in_stream, phy_size: archive.arc_info.get_phy_size() });

            next_vol_is_required = false;
            if !archive.arc_info.is_volume() {
                break;
            }
            if archive.arc_info.end_of_archive_was_read {
                if !archive.arc_info.are_more_volumes() {
                    break;
                }
                next_vol_is_required = true;
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // Extract

    /// Body of the extract loop for one item, from `GetStream` to `SetOperationResult`.
    /// Returns the unpacked size (for progress).
    #[allow(clippy::too_many_arguments)]
    fn extract_one(
        &self,
        w: &mut Worker,
        index: usize,
        mut ask_mode: AskMode,
        test: bool,
        must_be_processed_anywhere: bool,
        cb: &dyn ExtractCallback,
        passwords: &PasswordCache<'_>,
        progress: &ItemProgress<'_>,
    ) -> Result<Option<u64>> {
        let ref_item = self.ref_items[index];
        let item = &self.items[ref_item.item_index as usize];
        let real_out = cb.get_stream(index as u32, ask_mode)?;

        if !self.is_solid(index) {
            w.solid_start = true;
        }
        if item.is_dir() {
            cb.prepare(index as u32, ask_mode)?;
            drop(real_out);
            cb.set_operation_result(index as u32, OpResult::Ok, item.is_encrypted())?;
            return Ok(None);
        }
        if !must_be_processed_anywhere && !test && real_out.is_none() {
            return Ok(None);
        }
        if real_out.is_none() && !test {
            ask_mode = AskMode::Skip;
        }
        cb.prepare(index as u32, ask_mode)?;
        let (op, size) = self.decode_item(w, index, real_out, passwords, progress)?;
        cb.set_operation_result(index as u32, op, item.is_encrypted())?;
        Ok(size)
    }

    /// The decoding part of `CHandler::Extract` for one item.
    fn decode_item(
        &self,
        w: &mut Worker,
        index: usize,
        mut real_out: Option<Box<dyn Write + Send>>,
        passwords: &PasswordCache<'_>,
        progress: &ItemProgress<'_>,
    ) -> Result<(OpResult, Option<u64>)> {
        let ref_item = self.ref_items[index];
        let item = &self.items[ref_item.item_index as usize];
        let last_item = self.last_item(&ref_item);
        let out_size = if last_item.is_size_defined() { Some(last_item.size) } else { None };
        let pack_size = self.get_pack_size(index);

        // crypto
        let mut crypto_kind = 0u8; // 0 none, 2 = Rar20, 3 = Rar3 AES
        if item.is_encrypted() {
            if item.unpack_version >= 29 {
                let d = w.rar3_crypto.get_or_insert_with(Rar3AesDecoder::new);
                d.set_decoder_props(if item.has_salt() { &item.salt } else { &[] })?;
                crypto_kind = 3;
            } else if item.unpack_version >= 20 {
                w.rar20_crypto.get_or_insert_with(Rar20Decoder::new);
                crypto_kind = 2;
            } else {
                return Ok((OpResult::UnsupportedMethod, None));
            }
            let Some(password) = passwords.get()? else {
                return Ok((OpResult::UnsupportedMethod, None));
            };
            if crypto_kind == 3 {
                let d = w.rar3_crypto.as_mut().unwrap();
                d.set_password_bytes(&password_utf16le(&password));
                d.init()?;
            } else {
                // UnicodeStringToMultiByte2(CP_OEMCP): UTF-8 on POSIX systems
                let u: Vec<u16> = password.encode_utf16().take(K_PASSWORD_LEN_MAX).collect();
                let oem = String::from_utf16_lossy(&u).into_bytes();
                let d = w.rar20_crypto.as_mut().unwrap();
                d.set_password_bytes(&oem);
                d.init()?;
            }
        }

        // coder selection
        let method_slot: Option<usize> = match item.method {
            b'0' => None,
            b'1'..=b'5' => {
                let m = match w.methods.iter().position(|(v, _)| *v == item.unpack_version) {
                    Some(m) => m,
                    None => {
                        let coder = if item.unpack_version <= 40 {
                            Some(if item.unpack_version < 20 {
                                LzDec::V1(Box::new(Rar1Decoder::new()))
                            } else if item.unpack_version < 29 {
                                LzDec::V2(Box::new(Rar2Decoder::new()))
                            } else {
                                LzDec::V3(Box::new(Rar3Decoder::new()))
                            })
                        } else {
                            None
                        };
                        let Some(coder) = coder else {
                            return Ok((OpResult::UnsupportedMethod, None));
                        };
                        w.methods.push((item.unpack_version, coder));
                        w.methods.len() - 1
                    }
                };
                let mut is_solid = if self.is_solid(index) || item.is_split_before() { 1u8 } else { 0 };
                if w.solid_start {
                    is_solid = 0;
                    w.solid_start = false;
                }
                w.methods[m].1.as_decoder().set_decoder_props(&[is_solid])?;
                Some(m)
            }
            _ => return Ok((OpResult::UnsupportedMethod, None)),
        };

        let mut vols = VolsReader::new(&self.arcs, &self.items, ref_item);
        let mut out = CrcOut { inner: real_out.as_deref_mut(), crc: 0, size: 0 };
        let result = {
            let Worker { methods, rar3_crypto, rar20_crypto, copy_buf, .. } = w;
            let mut filter_holder;
            let input: &mut dyn Read = match crypto_kind {
                3 => {
                    filter_holder = sz_core::codec::FilterReader::new(&mut vols, CryptoRef::V3(rar3_crypto.as_mut().unwrap()));
                    &mut filter_holder
                }
                2 => {
                    filter_holder = sz_core::codec::FilterReader::new(&mut vols, CryptoRef::V2(rar20_crypto.as_mut().unwrap()));
                    &mut filter_holder
                }
                _ => &mut vols,
            };
            match method_slot {
                None => copy_coder(input, &mut out, out_size, Some(progress), copy_buf),
                Some(m) => {
                    let mut br = BufReader::with_capacity(1 << 12, input);
                    let dec = &mut methods[m].1;
                    if let LzDec::V2(d) = dec {
                        d.set_pack_size(Some(pack_size));
                    }
                    dec.as_decoder().decode(&mut br, &mut out, out_size, Some(progress))
                }
            }
        };
        let unpacked = out.size;
        let crc = out.crc;
        if let Some(o) = real_out.as_mut() {
            o.flush()?;
        }
        drop(real_out);

        let mut op = if vols.crc_is_ok && crc == last_item.file_crc { OpResult::Ok } else { OpResult::CrcError };
        if let Err(e) = result {
            op = match classify_decode_error(e)? {
                DecodeFail::False => OpResult::DataError,
                DecodeFail::NotImpl => OpResult::UnsupportedMethod,
            };
        }
        Ok((op, if out_size.is_none() { Some(unpacked) } else { None }))
    }

    fn extract_impl(&self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let all: Vec<u32>;
        let indices: &[u32] = match indices {
            Some(i) => i,
            None => {
                all = (0..self.ref_items.len() as u32).collect();
                &all
            }
        };
        if indices.is_empty() {
            return Ok(());
        }
        for &i in indices {
            if i as usize >= self.ref_items.len() {
                return Err(SzError::InvalidArg("index".into()));
            }
        }
        let mut last_index = 0usize;
        let mut important_indexes: Vec<usize> = Vec::new();
        let mut extract_statuses: Vec<bool> = Vec::new();
        let mut important_total_unpacked = 0u64;
        let mut is_there_undefined_size = false;

        for &index in indices {
            let index = index as usize;
            {
                let last = self.last_item(&self.ref_items[index]);
                if !last.is_size_defined() {
                    is_there_undefined_size = true;
                }
            }
            // the last non-solid item in last_index..=index
            if let Some(j) = (last_index..=index).rev().find(|&j| !self.is_solid(j)) {
                last_index = j;
            }
            for j in last_index..=index {
                let last = self.last_item(&self.ref_items[j]);
                if last.is_size_defined() {
                    important_total_unpacked = important_total_unpacked.wrapping_add(last.size);
                } else {
                    is_there_undefined_size = true;
                }
                important_indexes.push(j);
                extract_statuses.push(j == index);
            }
            last_index = index + 1;
        }

        if important_total_unpacked != 0 || !is_there_undefined_size {
            cb.set_total(important_total_unpacked);
        }

        let passwords = PasswordCache::new(cb);

        // Non-solid sets: items are independent, so they can be decoded in parallel.
        let any_solid = important_indexes.iter().any(|&i| self.is_solid(i));
        let workers = num_workers(important_indexes.len());
        if !any_solid && workers > 1 && cb.allow_parallel() {
            return self.extract_parallel(&important_indexes, test, cb, &passwords, workers);
        }

        let mut w = Worker::new();
        let mut current_unpacked = 0u64;
        for i in 0..important_indexes.len() {
            cb.set_completed(current_unpacked)?;
            let ask_mode = if extract_statuses[i] { if test { AskMode::Test } else { AskMode::Extract } } else { AskMode::Skip };
            let index = important_indexes[i];
            let ref_item = self.ref_items[index];
            let item = &self.items[ref_item.item_index as usize];
            let last = self.last_item(&ref_item);
            let mut cur_unpack = if last.is_size_defined() { last.size } else { 0 };
            if item.ignore_item() {
                current_unpacked = current_unpacked.wrapping_add(cur_unpack);
                continue;
            }
            let must = i + 1 < important_indexes.len() && self.is_solid(important_indexes[i + 1]);
            let progress = ItemProgress::new(cb, false, current_unpacked);
            if let Some(s) = self.extract_one(&mut w, index, ask_mode, test, must, cb, &passwords, &progress)? {
                cur_unpack = s;
            }
            current_unpacked = current_unpacked.wrapping_add(cur_unpack);
        }
        cb.set_completed(current_unpacked)?;
        Ok(())
    }

    fn extract_parallel(
        &self,
        indexes: &[usize],
        test: bool,
        cb: &dyn ExtractCallback,
        passwords: &PasswordCache<'_>,
        workers: usize,
    ) -> Result<()> {
        let next = AtomicUsize::new(0);
        let abort = AtomicBool::new(false);
        let first_error: Mutex<Option<SzError>> = Mutex::new(None);
        let ask = if test { AskMode::Test } else { AskMode::Extract };
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    let mut w = Worker::new();
                    loop {
                        if abort.load(Ordering::Relaxed) {
                            return;
                        }
                        let k = next.fetch_add(1, Ordering::Relaxed);
                        if k >= indexes.len() {
                            return;
                        }
                        let index = indexes[k];
                        let last = self.last_item(&self.ref_items[index]);
                        let size = if last.is_size_defined() { last.size } else { 0 };
                        let progress = ItemProgress::new(cb, true, 0);
                        let r = self
                            .extract_one(&mut w, index, ask, test, false, cb, passwords, &progress)
                            .and_then(|s| progress.finish(s.unwrap_or(size)));
                        if let Err(e) = r {
                            abort.store(true, Ordering::Relaxed);
                            let mut fe = first_error.lock().unwrap_or_else(|e| e.into_inner());
                            if fe.is_none() {
                                *fe = Some(e);
                            }
                            return;
                        }
                    }
                });
            }
        });
        match first_error.into_inner().unwrap_or_else(|e| e.into_inner()) {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

/// Per-thread decoding state (`methodItems`, crypto decoders, `solidStart`).
struct Worker {
    methods: Vec<(u8, LzDec)>,
    rar3_crypto: Option<Rar3AesDecoder>,
    rar20_crypto: Option<Rar20Decoder>,
    copy_buf: Vec<u8>,
    solid_start: bool,
}

impl Worker {
    fn new() -> Self {
        Worker { methods: Vec::new(), rar3_crypto: None, rar20_crypto: None, copy_buf: Vec::new(), solid_start: true }
    }
}

/// `CMethodItem::Coder`.
enum LzDec {
    V1(Box<Rar1Decoder>),
    V2(Box<Rar2Decoder>),
    V3(Box<Rar3Decoder>),
}

impl LzDec {
    fn as_decoder(&mut self) -> &mut dyn Decoder {
        match self {
            LzDec::V1(d) => d.as_mut(),
            LzDec::V2(d) => d.as_mut(),
            LzDec::V3(d) => d.as_mut(),
        }
    }
}

/// The crypto filter of `CFilterCoder` (borrowed from the worker so its key cache survives).
enum CryptoRef<'a> {
    V3(&'a mut Rar3AesDecoder),
    V2(&'a mut Rar20Decoder),
}

impl Filter for CryptoRef<'_> {
    fn filter(&mut self, data: &mut [u8]) -> usize {
        match self {
            CryptoRef::V3(d) => d.filter(data),
            CryptoRef::V2(d) => d.filter(data),
        }
    }
}

/// `COutStreamWithCRC`.
struct CrcOut<'a, 'b> {
    inner: Option<&'a mut (dyn Write + Send + 'b)>,
    crc: u32,
    size: u64,
}

impl Write for CrcOut<'_, '_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Some(w) = self.inner.as_mut() {
            w.write_all(buf)?;
        }
        self.crc = crc32_update(self.crc, buf);
        self.size += buf.len() as u64;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `CVolsInStream`: the packed data of an item and its continuation parts in later volumes;
/// checks the CRC of every split part.
struct VolsReader<'a> {
    arcs: &'a [ArcVol],
    items: &'a [Item],
    ref_item: RefItem,
    cur_index: u32,
    active: bool,
    pos: u64,
    rem: u64,
    calc_crc: bool,
    crc: u32,
    crc_is_ok: bool,
}

impl<'a> VolsReader<'a> {
    fn new(arcs: &'a [ArcVol], items: &'a [Item], ref_item: RefItem) -> Self {
        VolsReader { arcs, items, ref_item, cur_index: 0, active: false, pos: 0, rem: 0, calc_crc: false, crc: 0, crc_is_ok: true }
    }
}

impl Read for VolsReader<'_> {
    fn read(&mut self, data: &mut [u8]) -> std::io::Result<usize> {
        let mut size = data.len();
        let mut done = 0usize;
        while size != 0 {
            if !self.active {
                if self.cur_index >= self.ref_item.num_items {
                    break;
                }
                let item = &self.items[(self.ref_item.item_index + self.cur_index) as usize];
                let vol_index = (self.ref_item.volume_index + self.cur_index) as usize;
                if vol_index >= self.arcs.len() {
                    return Ok(done);
                }
                self.pos = item.get_data_position();
                self.active = true;
                self.calc_crc = self.crc_is_ok && item.is_split_after();
                self.crc = 0;
                self.rem = item.pack_size;
            }
            let mut cur = size;
            if cur as u64 > self.rem {
                cur = self.rem as usize;
            }
            let num = cur;
            let vol_index = (self.ref_item.volume_index + self.cur_index) as usize;
            let res = self.arcs[vol_index].stream.read_at(self.pos, &mut data[done..done + cur]);
            let cur = match &res {
                Ok(n) => *n,
                Err(_) => 0,
            };
            if self.calc_crc {
                self.crc = crc32_update(self.crc, &data[done..done + cur]);
            }
            self.pos += cur as u64;
            done += cur;
            size -= cur;
            self.rem -= cur as u64;
            if self.rem == 0 {
                let item = &self.items[(self.ref_item.item_index + self.cur_index) as usize];
                self.cur_index += 1;
                if self.calc_crc && self.crc != item.file_crc {
                    self.crc_is_ok = false;
                }
                self.active = false;
            }
            res?;
            if done != 0 {
                return Ok(done);
            }
            if cur == 0 && num != 0 {
                return Ok(done);
            }
        }
        Ok(done)
    }
}

impl InArchive for RarHandler {
    fn open(&mut self, stream: InStreamRef, max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        self.open2(stream, max_check_start, cb)
    }

    fn close(&mut self) {
        self.missing_vol_name.clear();
        self.error_flags = 0;
        self.warning_flags = 0;
        self.is_arc = false;
        self.ref_items.clear();
        self.items.clear();
        self.arcs.clear();
        self.comment.clear();
        self.arc_info = InArcInfo::default();
    }

    fn num_items(&self) -> u32 {
        self.ref_items.len() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let index = index as usize;
        let ref_item = *self.ref_items.get(index).ok_or_else(|| SzError::InvalidArg("index".into()))?;
        let item = &self.items[ref_item.item_index as usize];
        let last_item = self.last_item(&ref_item);
        Ok(match prop {
            PropId::Path => PropValue::Str(win_path_to_os_path(&item.get_name())),
            PropId::IsDir => PropValue::Bool(item.is_dir()),
            PropId::Size => {
                if last_item.is_size_defined() {
                    PropValue::U64(last_item.size)
                } else {
                    PropValue::Empty
                }
            }
            PropId::PackSize => PropValue::U64(self.get_pack_size(index)),
            PropId::MTime => rar_time_to_prop(&item.mtime),
            PropId::CTime => {
                if item.ctime_defined {
                    rar_time_to_prop(&item.ctime)
                } else {
                    PropValue::Empty
                }
            }
            PropId::ATime => {
                if item.atime_defined {
                    rar_time_to_prop(&item.atime)
                } else {
                    PropValue::Empty
                }
            }
            PropId::Attrib => PropValue::U32(item.get_win_attrib()),
            PropId::Encrypted => PropValue::Bool(item.is_encrypted()),
            PropId::Solid => PropValue::Bool(self.is_solid(index)),
            PropId::Commented => PropValue::Bool(item.is_commented()),
            PropId::SplitBefore => PropValue::Bool(item.is_split_before()),
            PropId::SplitAfter => PropValue::Bool(last_item.is_split_after()),
            PropId::VolumeIndex => {
                if self.arc_info.is_vol_number_defined() {
                    PropValue::U32(self.arc_info.vol_number.wrapping_add(ref_item.volume_index))
                } else {
                    PropValue::Empty
                }
            }
            PropId::Crc => PropValue::U32(if last_item.is_split_after() { item.file_crc } else { last_item.file_crc }),
            PropId::UnpackVer => PropValue::U32(item.unpack_version as u32),
            PropId::Method => {
                let m = item.method;
                let s = if !(b'0'..=b'5').contains(&m) {
                    m.to_string()
                } else {
                    let mut s = format!("m{}", m as char);
                    if !item.is_dir() {
                        s.push_str(&format!(":{}", 16 + item.get_dict_size()));
                    }
                    s
                };
                PropValue::Str(s)
            }
            PropId::HostOS => {
                let h = item.host_os as usize;
                PropValue::Str(if h < HOST_OS.len() { HOST_OS[h].to_string() } else { h.to_string() })
            }
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        let ai = &self.arc_info;
        Ok(match prop {
            PropId::VolumeIndex => {
                if ai.is_vol_number_defined() {
                    PropValue::U32(ai.vol_number)
                } else {
                    PropValue::Empty
                }
            }
            PropId::Solid => PropValue::Bool(ai.is_solid()),
            PropId::Characts => {
                let mut s = flags_to_string(&K_FLAGS, ai.flags);
                if ai.is_data_crc_defined() {
                    if !s.is_empty() {
                        s.push(' ');
                    }
                    s.push_str("VolCRC");
                }
                PropValue::Str(s)
            }
            PropId::IsVolume => PropValue::Bool(ai.is_volume()),
            PropId::NumVolumes => PropValue::U32(self.arcs.len() as u32),
            PropId::Offset => {
                if self.arcs.len() == 1 && ai.start_pos != 0 {
                    PropValue::U64(ai.start_pos)
                } else {
                    PropValue::Empty
                }
            }
            PropId::TotalPhySize => {
                if self.arcs.len() > 1 {
                    PropValue::U64(self.arcs.iter().map(|a| a.phy_size).sum())
                } else {
                    PropValue::Empty
                }
            }
            PropId::PhySize => {
                if !self.arcs.is_empty() {
                    PropValue::U64(ai.get_phy_size())
                } else {
                    PropValue::Empty
                }
            }
            PropId::NumBlocks => PropValue::U32((0..self.ref_items.len()).filter(|&i| !self.is_solid(i)).count() as u32),
            PropId::Error => {
                if !self.missing_vol_name.is_empty() {
                    PropValue::Str(format!("Missing volume : {}", self.missing_vol_name))
                } else {
                    PropValue::Empty
                }
            }
            PropId::ErrorFlags => {
                let mut v = self.error_flags;
                if !self.is_arc {
                    v |= error_flags::IS_NOT_ARC;
                }
                PropValue::U32(v)
            }
            PropId::WarningFlags => {
                if self.warning_flags != 0 {
                    PropValue::U32(self.warning_flags)
                } else {
                    PropValue::Empty
                }
            }
            PropId::Extension => {
                if self.arcs.len() == 1 && ai.is_vol_number_defined() {
                    let v = ai.vol_number + 1;
                    PropValue::Str(format!("part{}{}.rar", if v < 10 { "0" } else { "" }, v))
                } else {
                    PropValue::Empty
                }
            }
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        &K_PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        &K_ARC_PROPS
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        self.extract_impl(indices, test, cb)
    }
}
