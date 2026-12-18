//! Port of 7z2606-src/CPP/7zip/Archive/7z/7zOut.{h,cpp}: COutArchive (header writer) and
//! CArchiveDatabaseOut.

use super::compression_mode::CompressionMethodMode;
use super::encode::FolderEncoder;
use super::header::{MAJOR_VERSION, SIGNATURE, SIGNATURE_SIZE, nid};
use super::item::{FileItem, Folder, UInt32DefVector, UInt64DefVector};
use crate::common::crc::{crc32, crc32_update};
use std::io::{SeekFrom, Write};
use sz_core::stream::WriteSeek;
use sz_core::{Result, SzError};

/// CHeaderOptions.
#[derive(Debug, Clone, Copy)]
pub struct HeaderOptions {
    pub compress_main_header: bool,
}

impl Default for HeaderOptions {
    fn default() -> Self {
        HeaderOptions { compress_main_header: true }
    }
}

/// CFileItem2.
#[derive(Debug, Clone, Copy, Default)]
pub struct FileItem2 {
    pub ctime: u64,
    pub atime: u64,
    pub mtime: u64,
    pub start_pos: u64,
    pub attrib: u32,
    pub ctime_defined: bool,
    pub atime_defined: bool,
    pub mtime_defined: bool,
    pub start_pos_defined: bool,
    pub attrib_defined: bool,
    pub is_anti: bool,
}

/// CArchiveDatabaseOut (+ COutFolders).
#[derive(Debug, Clone, Default)]
pub struct ArchiveDatabaseOut {
    pub folder_unpack_crcs: UInt32DefVector,
    pub num_unpack_streams_vector: Vec<u32>,
    pub coder_unpack_sizes: Vec<u64>,
    pub pack_sizes: Vec<u64>,
    pub pack_crcs: UInt32DefVector,
    pub folders: Vec<Folder>,
    pub files: Vec<FileItem>,
    pub names: Vec<String>,
    pub ctime: UInt64DefVector,
    pub atime: UInt64DefVector,
    pub mtime: UInt64DefVector,
    pub start_pos: UInt64DefVector,
    pub attrib: UInt32DefVector,
    pub is_anti: Vec<bool>,
}

impl ArchiveDatabaseOut {
    pub fn is_empty(&self) -> bool {
        self.pack_sizes.is_empty() && self.num_unpack_streams_vector.is_empty() && self.folders.is_empty() && self.files.is_empty()
    }

    pub fn check_num_files(&self) -> bool {
        let size = self.files.len();
        self.ctime.check_size(size)
            && self.atime.check_size(size)
            && self.mtime.check_size(size)
            && self.start_pos.check_size(size)
            && self.attrib.check_size(size)
            && (size == self.is_anti.len() || self.is_anti.is_empty())
    }

    pub fn is_item_anti(&self, index: usize) -> bool {
        index < self.is_anti.len() && self.is_anti[index]
    }

    fn set_item_anti(&mut self, index: usize, is_anti: bool) {
        while index >= self.is_anti.len() {
            self.is_anti.push(false);
        }
        self.is_anti[index] = is_anti;
    }

    /// AddFile.
    pub fn add_file(&mut self, file: FileItem, file2: &FileItem2, name: String) {
        let index = self.files.len();
        self.ctime.set_item(index, file2.ctime_defined, file2.ctime);
        self.atime.set_item(index, file2.atime_defined, file2.atime);
        self.mtime.set_item(index, file2.mtime_defined, file2.mtime);
        self.start_pos.set_item(index, file2.start_pos_defined, file2.start_pos);
        self.attrib.set_item(index, file2.attrib_defined, file2.attrib);
        self.set_item_anti(index, file2.is_anti);
        self.names.push(name);
        self.files.push(file);
    }
}

fn bool_count(v: &[bool]) -> usize {
    v.iter().filter(|&&b| b).count()
}

fn big_number_size(value: u64) -> usize {
    let mut i = 1;
    while i < 9 {
        if value < (1u64 << (i * 7)) {
            break;
        }
        i += 1;
    }
    i
}

/// Header byte writer (COutArchive's WriteByte / WriteNumber... into a buffer).
struct HeaderWriter {
    buf: Vec<u8>,
    use_align: bool,
}

impl HeaderWriter {
    fn pos(&self) -> usize {
        self.buf.len()
    }
    fn byte(&mut self, b: u8) {
        self.buf.push(b);
    }
    fn bytes(&mut self, d: &[u8]) {
        self.buf.extend_from_slice(d);
    }

    /// WriteNumber.
    fn number(&mut self, mut value: u64) {
        let mut first = 0u8;
        let mut mask = 0x80u8;
        let mut i = 0;
        while i < 8 {
            if value < (1u64 << (7 * (i + 1))) {
                first |= (value >> (8 * i)) as u8;
                break;
            }
            first |= mask;
            mask >>= 1;
            i += 1;
        }
        self.byte(first);
        while i > 0 {
            self.byte(value as u8);
            value >>= 8;
            i -= 1;
        }
    }

    /// WriteFolder.
    fn folder(&mut self, f: &Folder) {
        self.number(f.coders.len() as u64);
        for c in &f.coders {
            let mut id = c.method_id;
            let mut id_size = 1usize;
            while id_size < 8 {
                if (id >> (8 * id_size)) == 0 {
                    break;
                }
                id_size += 1;
            }
            let mut temp = [0u8; 16];
            let mut t = id_size;
            while t != 0 {
                temp[t] = (id & 0xFF) as u8;
                id >>= 8;
                t -= 1;
            }
            let is_complex = c.num_streams != 1;
            let mut b = id_size as u8;
            if is_complex {
                b |= 0x10;
            }
            if !c.props.is_empty() {
                b |= 0x20;
            }
            temp[0] = b;
            self.bytes(&temp[..id_size + 1]);
            if is_complex {
                self.number(c.num_streams as u64);
                self.number(1);
            }
            if c.props.is_empty() {
                continue;
            }
            self.number(c.props.len() as u64);
            self.bytes(&c.props);
        }
        for b in &f.bonds {
            self.number(b.pack_index as u64);
            self.number(b.unpack_index as u64);
        }
        if f.pack_streams.len() > 1 {
            for &p in &f.pack_streams {
                self.number(p as u64);
            }
        }
    }

    /// Write_BoolVector.
    fn bool_vector(&mut self, v: &[bool]) {
        let mut b = 0u8;
        let mut mask = 0x80u8;
        for &x in v {
            if x {
                b |= mask;
            }
            mask >>= 1;
            if mask == 0 {
                self.byte(b);
                mask = 0x80;
                b = 0;
            }
        }
        if mask != 0x80 {
            self.byte(b);
        }
    }

    fn prop_bool_vector(&mut self, id: u64, v: &[bool]) {
        self.byte(id as u8);
        self.number(v.len().div_ceil(8) as u64);
        self.bool_vector(v);
    }

    fn bool_vector_num_defined(&mut self, v: &[bool], num_defined: usize) {
        if num_defined == v.len() {
            self.byte(1);
        } else {
            self.byte(0);
            self.bool_vector(v);
        }
    }

    fn u32_def_vector_num_defined(&mut self, v: &UInt32DefVector) {
        for (i, &d) in v.defs.iter().enumerate() {
            if d {
                self.bytes(&v.vals[i].to_le_bytes());
            }
        }
    }

    fn hash_digests(&mut self, digests: &UInt32DefVector) {
        let n = bool_count(&digests.defs);
        if n == 0 {
            return;
        }
        self.byte(nid::CRC as u8);
        self.bool_vector_num_defined(&digests.defs, n);
        self.u32_def_vector_num_defined(digests);
    }

    fn pack_info(&mut self, data_offset: u64, pack_sizes: &[u64], pack_crcs: &UInt32DefVector) {
        if pack_sizes.is_empty() {
            return;
        }
        self.byte(nid::PACK_INFO as u8);
        self.number(data_offset);
        self.number(pack_sizes.len() as u64);
        self.byte(nid::SIZE as u8);
        for &s in pack_sizes {
            self.number(s);
        }
        self.hash_digests(pack_crcs);
        self.byte(nid::END as u8);
    }

    fn unpack_info(&mut self, folders: &[Folder], coder_unpack_sizes: &[u64], folder_unpack_crcs: &UInt32DefVector) {
        if folders.is_empty() {
            return;
        }
        self.byte(nid::UNPACK_INFO as u8);
        self.byte(nid::FOLDER as u8);
        self.number(folders.len() as u64);
        self.byte(0);
        for f in folders {
            self.folder(f);
        }
        self.byte(nid::CODERS_UNPACK_SIZE as u8);
        for &s in coder_unpack_sizes {
            self.number(s);
        }
        self.hash_digests(folder_unpack_crcs);
        self.byte(nid::END as u8);
    }

    fn sub_streams_info(&mut self, db: &ArchiveDatabaseOut, unpack_sizes: &[u64], digests: &UInt32DefVector) {
        let nus = &db.num_unpack_streams_vector;
        self.byte(nid::SUB_STREAMS_INFO as u8);
        if nus.iter().any(|&n| n != 1) {
            self.byte(nid::NUM_UNPACK_STREAM as u8);
            for &n in nus {
                self.number(n as u64);
            }
        }
        if nus.iter().any(|&n| n > 1) {
            self.byte(nid::SIZE as u8);
            let mut index = 0usize;
            for &num in nus {
                for j in 0..num {
                    if j + 1 != num {
                        self.number(unpack_sizes[index]);
                    }
                    index += 1;
                }
            }
        }
        let mut digests2 = UInt32DefVector::default();
        let mut di = 0usize;
        for (i, &num) in nus.iter().enumerate().take(db.folders.len()) {
            if num == 1 && db.folder_unpack_crcs.valid_and_defined(i) {
                di += 1;
            } else {
                for _ in 0..num {
                    digests2.defs.push(digests.defs[di]);
                    digests2.vals.push(digests.vals[di]);
                    di += 1;
                }
            }
        }
        self.hash_digests(&digests2);
        self.byte(nid::END as u8);
    }

    /// SkipToAligned.
    fn skip_to_aligned(&mut self, pos: usize, align_shifts: u32) {
        if !self.use_align {
            return;
        }
        let align = 1usize << align_shifts;
        let pos = (pos + self.pos()) & (align - 1);
        if pos == 0 {
            return;
        }
        let mut skip = align - pos;
        if skip < 2 {
            skip += align;
        }
        skip -= 2;
        self.byte(nid::DUMMY as u8);
        self.byte(skip as u8);
        for _ in 0..skip {
            self.byte(0);
        }
    }

    fn aligned_bools(&mut self, v: &[bool], num_defined: usize, typ: u64, item_size_shifts: u32) {
        let bv_size = if num_defined == v.len() { 0 } else { v.len().div_ceil(8) };
        let data_size = ((num_defined as u64) << item_size_shifts) + bv_size as u64 + 2;
        self.skip_to_aligned(3 + bv_size + big_number_size(data_size), item_size_shifts);
        self.byte(typ as u8);
        self.number(data_size);
        self.bool_vector_num_defined(v, num_defined);
        self.byte(0);
    }

    fn u64_def_vector_type(&mut self, v: &UInt64DefVector, typ: u64) {
        let n = bool_count(&v.defs);
        if n == 0 {
            return;
        }
        self.aligned_bools(&v.defs, n, typ, 3);
        for (i, &d) in v.defs.iter().enumerate() {
            if d {
                self.bytes(&v.vals[i].to_le_bytes());
            }
        }
    }

    /// WriteHeader. Returns headerOffset (sum of pack sizes).
    fn header(&mut self, db: &ArchiveDatabaseOut) -> u64 {
        self.use_align = true;
        let header_offset: u64 = db.pack_sizes.iter().sum();
        self.byte(nid::HEADER as u8);
        if !db.folders.is_empty() {
            self.byte(nid::MAIN_STREAMS_INFO as u8);
            self.pack_info(0, &db.pack_sizes, &db.pack_crcs);
            self.unpack_info(&db.folders, &db.coder_unpack_sizes, &db.folder_unpack_crcs);
            let mut unpack_sizes = Vec::new();
            let mut digests = UInt32DefVector::default();
            for f in &db.files {
                if !f.has_stream {
                    continue;
                }
                unpack_sizes.push(f.size);
                digests.defs.push(f.crc_defined);
                digests.vals.push(f.crc);
            }
            self.sub_streams_info(db, &unpack_sizes, &digests);
            self.byte(nid::END as u8);
        }
        if db.files.is_empty() {
            self.byte(nid::END as u8);
            return header_offset;
        }
        self.byte(nid::FILES_INFO as u8);
        self.number(db.files.len() as u64);
        {
            let empty_stream: Vec<bool> = db.files.iter().map(|f| !f.has_stream).collect();
            let num_empty = bool_count(&empty_stream);
            if num_empty != 0 {
                self.prop_bool_vector(nid::EMPTY_STREAM, &empty_stream);
                let mut empty_file = Vec::with_capacity(num_empty);
                let mut anti = Vec::with_capacity(num_empty);
                let mut there_are_empty_files = false;
                let mut there_are_anti = false;
                for (i, f) in db.files.iter().enumerate() {
                    if f.has_stream {
                        continue;
                    }
                    empty_file.push(!f.is_dir);
                    if !f.is_dir {
                        there_are_empty_files = true;
                    }
                    let a = db.is_item_anti(i);
                    anti.push(a);
                    if a {
                        there_are_anti = true;
                    }
                }
                if there_are_empty_files {
                    self.prop_bool_vector(nid::EMPTY_FILE, &empty_file);
                }
                if there_are_anti {
                    self.prop_bool_vector(nid::ANTI, &anti);
                }
            }
        }
        {
            let names16: Vec<Vec<u16>> = db.names.iter().map(|n| n.encode_utf16().collect()).collect();
            let mut names_size: usize = names16.iter().map(|n| n.len()).sum();
            if names_size != 0 {
                names_size += db.files.len();
                names_size *= 2;
                names_size += 1;
                self.skip_to_aligned(2 + big_number_size(names_size as u64), 4);
                self.byte(nid::NAME as u8);
                self.number(names_size as u64);
                self.byte(0);
                for n in &names16 {
                    for &c in n {
                        self.bytes(&c.to_le_bytes());
                    }
                    self.bytes(&[0, 0]);
                }
            }
        }
        self.u64_def_vector_type(&db.ctime, nid::CTIME);
        self.u64_def_vector_type(&db.atime, nid::ATIME);
        self.u64_def_vector_type(&db.mtime, nid::MTIME);
        self.u64_def_vector_type(&db.start_pos, nid::START_POS);
        {
            let n = bool_count(&db.attrib.defs);
            if n != 0 {
                self.aligned_bools(&db.attrib.defs, n, nid::WIN_ATTRIB, 2);
                self.u32_def_vector_num_defined(&db.attrib);
            }
        }
        self.byte(nid::END as u8);
        self.byte(nid::END as u8);
        header_offset
    }
}

fn fill_signature(buf: &mut [u8]) {
    buf[..SIGNATURE_SIZE].copy_from_slice(&SIGNATURE);
    buf[SIGNATURE_SIZE] = MAJOR_VERSION;
    buf[SIGNATURE_SIZE + 1] = 4;
}

/// COutArchive.
pub struct OutArchive {
    signature_header_pos: u64,
}

impl OutArchive {
    /// Create_and_WriteStartPrefix: writes the signature with an empty start header.
    pub fn create_and_write_start_prefix(out: &mut dyn WriteSeek) -> Result<Self> {
        let pos = out.stream_position()?;
        let mut buf = [0u8; 32];
        fill_signature(&mut buf);
        out.write_all(&buf)?;
        Ok(OutArchive { signature_header_pos: pos })
    }

    fn write_start_header(&self, out: &mut dyn WriteSeek, next_offset: u64, next_size: u64, next_crc: u32) -> Result<()> {
        let mut buf = [0u8; 32];
        fill_signature(&mut buf);
        buf[12..20].copy_from_slice(&next_offset.to_le_bytes());
        buf[20..28].copy_from_slice(&next_size.to_le_bytes());
        buf[28..32].copy_from_slice(&next_crc.to_le_bytes());
        let crc = crc32(&buf[12..32]);
        buf[8..12].copy_from_slice(&crc.to_le_bytes());
        out.write_all(&buf)?;
        Ok(())
    }

    /// WriteDatabase. `out` must be positioned at the end of the packed data.
    pub fn write_database(
        &mut self,
        out: &mut dyn WriteSeek,
        db: &ArchiveDatabaseOut,
        options: Option<&CompressionMethodMode>,
        header_options: &HeaderOptions,
    ) -> Result<()> {
        if !db.check_num_files() {
            return Err(SzError::Other("7z: inconsistent database".into()));
        }
        let (mut next_offset, mut next_size, mut next_crc) = (0u64, 0u64, 0u32);
        if !db.is_empty() {
            let options = options.filter(|o| !o.is_empty());
            let encode_headers = options.map(|o| o.password_is_defined || header_options.compress_main_header).unwrap_or(false);
            let mut hw = HeaderWriter { buf: Vec::new(), use_align: false };
            next_offset = hw.header(db);
            let header_bytes = if encode_headers {
                let opts = options.unwrap();
                let enc_mode = if header_options.compress_main_header {
                    opts.clone()
                } else {
                    CompressionMethodMode {
                        password_is_defined: opts.password_is_defined,
                        password: opts.password.clone(),
                        multi_thread_mixer: opts.multi_thread_mixer,
                        ..Default::default()
                    }
                };
                let mut encoder = FolderEncoder::new(&enc_mode)?;
                let data = std::mem::take(&mut hw.buf);
                let mut folder = Folder::default();
                let mut pack_sizes = Vec::new();
                let mut folder_crcs = UInt32DefVector::default();
                folder_crcs.defs.push(true);
                folder_crcs.vals.push(crc32(&data));
                let size = data.len() as u64;
                {
                    let mut input: &[u8] = &data;
                    let mut sink = SendWrite(&mut *out);
                    encoder.encode1(&mut input, Some(size), size, &mut folder, &mut sink, &mut pack_sizes, None)?;
                }
                let mut coder_unpack_sizes = Vec::new();
                encoder.encode_post(size, &mut coder_unpack_sizes);
                let mut w = HeaderWriter { buf: Vec::new(), use_align: false };
                w.number(nid::ENCODED_HEADER);
                w.pack_info(next_offset, &pack_sizes, &UInt32DefVector::default());
                w.unpack_info(std::slice::from_ref(&folder), &coder_unpack_sizes, &folder_crcs);
                w.byte(nid::END as u8);
                next_offset += pack_sizes.iter().sum::<u64>();
                w.buf
            } else {
                hw.buf
            };
            out.write_all(&header_bytes)?;
            next_crc = crc32_update(0, &header_bytes);
            next_size = header_bytes.len() as u64;
        }
        let end = out.stream_position()?;
        out.seek(SeekFrom::Start(self.signature_header_pos))?;
        self.write_start_header(out, next_offset, next_size, next_crc)?;
        out.seek(SeekFrom::Start(end))?;
        Ok(())
    }
}

/// `&mut dyn WriteSeek` as `Write + Send`.
pub(crate) struct SendWrite<'a>(pub &'a mut dyn WriteSeek);

impl Write for SendWrite<'_> {
    fn write(&mut self, d: &[u8]) -> std::io::Result<usize> {
        self.0.write(d)
    }
    fn write_all(&mut self, d: &[u8]) -> std::io::Result<()> {
        self.0.write_all(d)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}
