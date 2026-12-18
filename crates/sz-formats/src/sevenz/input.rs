//! Port of 7z2606-src/CPP/7zip/Archive/7z/7zIn.{h,cpp}: signature search and header
//! (database) reading, including packed / encrypted headers.

use super::decode::{DecodeParams, FolderDecoder};
use super::header::{nid, HEADER_SIZE, K_LZMA, K_LZMA2, MAJOR_VERSION};
use super::item::*;
use crate::common::crc::crc32;
use std::rc::Rc;
use sz_core::stream::InStreamRef;
use sz_core::util::{get_u32, get_u64};
use sz_core::{Result, SzError};

const K_SCAN_NUM_CODERS_MAX: u32 = 64;
const K_SCAN_NUM_CODERS_STREAMS_IN_FOLDER_MAX: u32 = 64;
const K_NUM_BUF_LEVELS_MAX: usize = 4;

/// Exceptions of the header parser.
#[derive(Debug)]
pub(crate) enum HdrErr {
    /// CInArchiveException (ThrowIncorrect / ThrowEndOfData).
    Incorrect,
    /// CUnsupportedFeatureException.
    Unsupported,
    /// HRESULT error from decoding packed headers, IO, password callback...
    Other(SzError),
}

impl From<SzError> for HdrErr {
    fn from(e: SzError) -> Self {
        HdrErr::Other(e)
    }
}

type HResult<T> = std::result::Result<T, HdrErr>;

/// CInByte2.
#[derive(Clone)]
pub(crate) struct InByte2 {
    buf: Rc<[u8]>,
    start: usize,
    size: usize,
    pub pos: usize,
}

impl InByte2 {
    pub fn new(buf: Rc<[u8]>, start: usize, size: usize) -> Self {
        InByte2 { buf, start, size, pos: 0 }
    }
    pub fn from_slice(data: &[u8]) -> Self {
        let len = data.len();
        InByte2 { buf: Rc::from(data), start: 0, size: len, pos: 0 }
    }
    pub fn rem(&self) -> usize {
        self.size - self.pos
    }
    fn ptr(&self) -> &[u8] {
        &self.buf[self.start + self.pos..self.start + self.size]
    }
    pub fn read_byte(&mut self) -> HResult<u8> {
        if self.pos >= self.size {
            return Err(HdrErr::Incorrect);
        }
        let b = self.buf[self.start + self.pos];
        self.pos += 1;
        Ok(b)
    }
    pub fn read_bytes(&mut self, size: usize) -> HResult<&[u8]> {
        if size > self.size - self.pos {
            return Err(HdrErr::Incorrect);
        }
        let s = self.start + self.pos;
        self.pos += size;
        Ok(&self.buf[s..s + size])
    }
    pub fn skip_data_no_check(&mut self, size: u64) {
        self.pos += size as usize;
    }
    pub fn skip_data(&mut self, size: u64) -> HResult<()> {
        if size > (self.size - self.pos) as u64 {
            return Err(HdrErr::Incorrect);
        }
        self.pos += size as usize;
        Ok(())
    }
    pub fn skip_data_num(&mut self) -> HResult<()> {
        let n = self.read_number()?;
        self.skip_data(n)
    }
    pub fn read_number(&mut self) -> HResult<u64> {
        let (v, processed) = read_number_spec(self.ptr());
        if processed == 0 {
            return Err(HdrErr::Incorrect);
        }
        self.pos += processed;
        Ok(v)
    }
    pub fn read_num(&mut self) -> HResult<CNum> {
        let v = self.read_number()?;
        if v > NUM_MAX as u64 {
            return Err(HdrErr::Unsupported);
        }
        Ok(v as CNum)
    }
    pub fn read_u32(&mut self) -> HResult<u32> {
        if self.pos + 4 > self.size {
            return Err(HdrErr::Incorrect);
        }
        let v = get_u32(&self.buf, self.start + self.pos);
        self.pos += 4;
        Ok(v)
    }
    pub fn read_u64(&mut self) -> HResult<u64> {
        if self.pos + 8 > self.size {
            return Err(HdrErr::Incorrect);
        }
        let v = get_u64(&self.buf, self.start + self.pos);
        self.pos += 8;
        Ok(v)
    }

    /// ParseFolder.
    pub fn parse_folder(&mut self, folder: &mut Folder) -> HResult<()> {
        let num_coders = self.read_num()?;
        if num_coders == 0 || num_coders > K_SCAN_NUM_CODERS_MAX {
            return Err(HdrErr::Unsupported);
        }
        folder.coders.clear();
        let mut num_in_streams = 0u32;
        for _ in 0..num_coders {
            let main_byte = self.read_byte()?;
            if main_byte & 0xC0 != 0 {
                return Err(HdrErr::Unsupported);
            }
            let id_size = (main_byte & 0xF) as usize;
            if id_size > 8 || id_size > self.rem() {
                return Err(HdrErr::Unsupported);
            }
            let mut id = 0u64;
            for &b in &self.ptr()[..id_size] {
                id = (id << 8) | b as u64;
            }
            self.skip_data_no_check(id_size as u64);
            let num_streams = if main_byte & 0x10 != 0 {
                let n = self.read_num()?;
                self.read_num()?;
                n
            } else {
                1
            };
            let props = if main_byte & 0x20 != 0 {
                let props_size = self.read_num()? as usize;
                self.read_bytes(props_size)?.to_vec()
            } else {
                Vec::new()
            };
            num_in_streams = num_in_streams.wrapping_add(num_streams);
            folder.coders.push(CoderInfo { method_id: id, props, num_streams });
        }
        let num_bonds = num_coders - 1;
        folder.bonds.clear();
        for _ in 0..num_bonds {
            let pack_index = self.read_num()?;
            let unpack_index = self.read_num()?;
            folder.bonds.push(Bond { pack_index, unpack_index });
        }
        if num_in_streams < num_bonds {
            return Err(HdrErr::Unsupported);
        }
        let num_pack_streams = num_in_streams - num_bonds;
        folder.pack_streams.clear();
        if num_pack_streams == 1 {
            let mut found = false;
            for i in 0..num_in_streams {
                if folder.find_bond_for_pack_stream(i).is_none() {
                    folder.pack_streams.push(i);
                    found = true;
                    break;
                }
            }
            if !found {
                return Err(HdrErr::Unsupported);
            }
        } else {
            for _ in 0..num_pack_streams {
                let v = self.read_num()?;
                folder.pack_streams.push(v);
            }
        }
        Ok(())
    }
}

/// ReadNumberSpec: returns (value, processed); processed == 0 means not enough data.
pub(crate) fn read_number_spec(p: &[u8]) -> (u64, usize) {
    if p.is_empty() {
        return (0, 0);
    }
    let b = p[0] as u32;
    if b & 0x80 == 0 {
        return (b as u64, 1);
    }
    if p.len() < 2 {
        return (0, 0);
    }
    let mut value = p[1] as u64;
    for i in 1..8usize {
        let mask = 0x80u32 >> i;
        if b & mask == 0 {
            let high = (b & (mask - 1)) as u64;
            value |= high << (i * 8);
            return (value, i + 1);
        }
        if p.len() < i + 2 {
            return (0, 0);
        }
        value |= (p[i + 1] as u64) << (i * 8);
    }
    (value, 9)
}

impl Folders {
    /// ParseFolderInfo (+ ParseFolderEx).
    pub fn parse_folder_ex(&self, folder_index: usize) -> Result<Folder> {
        let data = self.folder_coders_data(folder_index);
        let mut inb = InByte2::from_slice(data);
        let mut f = Folder::default();
        match inb.parse_folder(&mut f) {
            Ok(()) if inb.rem() == 0 => {}
            _ => return Err(SzError::Headers("folder".into())),
        }
        f.unpack_coder = self.fo_to_main_unpack_size_index[folder_index] as usize;
        Ok(f)
    }
}

/// Password state shared with the handler (Z7_7Z_DECODER_CRYPRO_VARS).
#[derive(Default)]
pub struct CryptoVars {
    pub is_encrypted: bool,
    pub password_is_defined: bool,
    pub password: String,
}

/// CInArchive.
pub struct InArchive {
    stream: Option<InStreamRef>,
    bufs: Vec<InByte2>,
    there_is_header_error: bool,
    arhive_begin_stream_position: u64,
    file_end_position: u64,
    range_limit: u64,
    header: [u8; HEADER_SIZE],
    headers_size: u64,
}

fn is_signature(p: &[u8]) -> bool {
    p[..6] == super::header::SIGNATURE
}

fn test_start_crc(p: &[u8]) -> bool {
    crc32(&p[12..32]) == get_u32(p, 8)
}

/// TestSignature2 (FORMAT_7Z_RECOVERY variant).
fn test_signature2(p: &[u8]) -> bool {
    if !is_signature(p) {
        return false;
    }
    if test_start_crc(p) {
        return true;
    }
    if p[8..HEADER_SIZE].iter().any(|&b| b != 0) {
        return false;
    }
    p[6] != 0 || p[7] != 0
}

/// Quick check used by format detection (IsArc_7z).
pub fn is_arc_7z(p: &[u8]) -> sz_core::IsArcResult {
    use sz_core::IsArcResult;
    let n = p.len().min(6);
    if p[..n] != super::header::SIGNATURE[..n] {
        return IsArcResult::No;
    }
    if p.len() < 6 {
        return IsArcResult::NeedMoreInput;
    }
    IsArcResult::Yes
}

impl Default for InArchive {
    fn default() -> Self {
        Self::new()
    }
}

impl InArchive {
    pub fn new() -> Self {
        InArchive {
            stream: None,
            bufs: Vec::new(),
            there_is_header_error: false,
            arhive_begin_stream_position: 0,
            file_end_position: 0,
            range_limit: 0,
            header: [0; HEADER_SIZE],
            headers_size: 0,
        }
    }

    /// FindAndReadSignature. Returns Ok(false) for "not archive" (S_FALSE).
    fn find_and_read_signature(&mut self, stream: &InStreamRef, search_limit: Option<u64>) -> Result<bool> {
        let start = self.arhive_begin_stream_position;
        if stream.read_full_at(start, &mut self.header)? != HEADER_SIZE {
            return Ok(false);
        }
        if test_signature2(&self.header) {
            return Ok(true);
        }
        if search_limit == Some(0) {
            return Ok(false);
        }
        const BUF_SIZE: usize = (1 << 15) + HEADER_SIZE;
        let mut buf = vec![0u8; BUF_SIZE + HEADER_SIZE];
        buf[..HEADER_SIZE].copy_from_slice(&self.header);
        let mut offset = 0u64;
        let mut read_pos = start + HEADER_SIZE as u64;
        loop {
            let mut read_size = if offset == 0 { BUF_SIZE - HEADER_SIZE - HEADER_SIZE } else { BUF_SIZE - HEADER_SIZE };
            if let Some(limit) = search_limit {
                let rem = limit.saturating_sub(offset);
                if (read_size as u64) > rem {
                    read_size = rem as usize;
                }
                if read_size == 0 {
                    return Ok(false);
                }
            }
            let processed = stream.read_at(read_pos, &mut buf[HEADER_SIZE..HEADER_SIZE + read_size])?;
            if processed == 0 {
                return Ok(false);
            }
            read_pos += processed as u64;
            // buf[0] was tested before; search from buf[1] up to (not including) buf[processed + 1].
            // The area after the data holds stale bytes, so a candidate must fit inside the data.
            let filled = HEADER_SIZE + processed;
            for pos in 1..processed + 1 {
                if buf[pos] == b'7' && pos + HEADER_SIZE <= filled && is_signature(&buf[pos..]) {
                    if test_start_crc(&buf[pos..pos + HEADER_SIZE]) {
                        self.header.copy_from_slice(&buf[pos..pos + HEADER_SIZE]);
                        self.arhive_begin_stream_position += offset + pos as u64;
                        return Ok(true);
                    }
                }
            }
            offset += processed as u64;
            buf.copy_within(processed..processed + HEADER_SIZE, 0);
        }
    }

    /// Open: Ok(false) means "is not archive" (S_FALSE).
    pub fn open(&mut self, stream: InStreamRef, search_limit: Option<u64>) -> Result<bool> {
        self.headers_size = 0;
        self.close();
        self.arhive_begin_stream_position = 0;
        self.file_end_position = stream.size()?;
        if !self.find_and_read_signature(&stream, search_limit)? {
            return Ok(false);
        }
        self.stream = Some(stream);
        Ok(true)
    }

    pub fn close(&mut self) {
        self.bufs.clear();
        self.stream = None;
        self.there_is_header_error = false;
    }

    // ---- byte stream stack (CStreamSwitch) ----

    fn back(&mut self) -> &mut InByte2 {
        self.bufs.last_mut().expect("byte stream")
    }

    fn add_byte_stream(&mut self, b: InByte2) -> HResult<()> {
        if self.bufs.len() == K_NUM_BUF_LEVELS_MAX {
            return Err(HdrErr::Incorrect);
        }
        self.bufs.push(b);
        Ok(())
    }

    /// CStreamSwitch::Remove.
    fn remove_switch(&mut self, need_update_pos: bool) {
        if self.back().rem() != 0 {
            self.there_is_header_error = true;
        }
        let child = self.bufs.pop().unwrap();
        if need_update_pos {
            if let Some(parent) = self.bufs.last_mut() {
                parent.pos += child.pos;
            }
        }
    }

    /// CStreamSwitch::Set(archive, dataVector): returns true if a switch was pushed.
    fn switch_to_data_vector(&mut self, data_vector: Option<&[Rc<[u8]>]>) -> HResult<bool> {
        let external = self.read_byte()?;
        if external != 0 {
            let Some(dv) = data_vector else { return Err(HdrErr::Incorrect) };
            let data_index = self.read_num()? as usize;
            if data_index >= dv.len() {
                return Err(HdrErr::Incorrect);
            }
            let b = dv[data_index].clone();
            let len = b.len();
            self.add_byte_stream(InByte2::new(b, 0, len))?;
            return Ok(true);
        }
        Ok(false)
    }

    fn read_byte(&mut self) -> HResult<u8> {
        self.back().read_byte()
    }
    fn read_number(&mut self) -> HResult<u64> {
        self.back().read_number()
    }
    fn read_num(&mut self) -> HResult<CNum> {
        self.back().read_num()
    }
    fn read_id(&mut self) -> HResult<u64> {
        self.back().read_number()
    }
    fn read_u32(&mut self) -> HResult<u32> {
        self.back().read_u32()
    }
    fn read_u64(&mut self) -> HResult<u64> {
        self.back().read_u64()
    }
    fn skip_data(&mut self) -> HResult<()> {
        self.back().skip_data_num()
    }

    fn wait_id(&mut self, id: u64) -> HResult<()> {
        loop {
            let t = self.read_id()?;
            if t == id {
                return Ok(());
            }
            if t == nid::END {
                return Err(HdrErr::Incorrect);
            }
            self.skip_data()?;
        }
    }

    fn read_u32_vector(&mut self, v: &mut UInt32DefVector) -> HResult<()> {
        let n = v.defs.len();
        v.vals = vec![0; n];
        for i in 0..n {
            if v.defs[i] {
                v.vals[i] = self.read_u32()?;
            }
        }
        Ok(())
    }

    fn read_archive_properties(&mut self) -> HResult<()> {
        loop {
            if self.read_id()? == nid::END {
                break;
            }
            self.skip_data()?;
        }
        Ok(())
    }

    fn read_hash_digests(&mut self, num_items: usize, crcs: &mut UInt32DefVector) -> HResult<()> {
        crcs.defs = self.read_bool_vector2(num_items)?;
        self.read_u32_vector(crcs)
    }

    fn read_pack_info(&mut self, f: &mut Folders) -> HResult<()> {
        let num_pack_streams = self.read_num()?;
        self.wait_id(nid::SIZE)?;
        f.pack_positions = Vec::with_capacity(num_pack_streams as usize + 1);
        f.num_pack_streams = num_pack_streams;
        let mut sum = 0u64;
        f.pack_positions.push(0);
        for _ in 0..num_pack_streams {
            let pack_size = self.read_number()?;
            sum = sum.wrapping_add(pack_size);
            if sum < pack_size {
                return Err(HdrErr::Incorrect);
            }
            f.pack_positions.push(sum);
        }
        loop {
            let t = self.read_id()?;
            if t == nid::END {
                return Ok(());
            }
            if t == nid::CRC {
                let mut pack_crcs = UInt32DefVector::default();
                self.read_hash_digests(num_pack_streams as usize, &mut pack_crcs)?;
                continue;
            }
            self.skip_data()?;
        }
    }

    fn read_unpack_info(&mut self, data_vector: Option<&[Rc<[u8]>]>, folders: &mut Folders) -> HResult<()> {
        self.wait_id(nid::FOLDER)?;
        let num_folders = self.read_num()?;
        let mut num_coders_out_streams: CNum = 0;
        {
            let switched = self.switch_to_data_vector(data_vector)?;
            let start_pos = self.back().pos;
            let nf = num_folders as usize;
            folders.num_folders = num_folders;
            folders.fo_start_pack_stream_index = vec![0; nf + 1];
            folders.fo_to_main_unpack_size_index = vec![0; nf];
            folders.fo_coders_data_offset = vec![0; nf + 1];
            folders.fo_to_coder_unpack_sizes = vec![0; nf + 1];
            let mut stream_used: Vec<bool> = Vec::new();
            let mut coder_used: Vec<bool> = Vec::new();
            let mut pack_stream_index: CNum = 0;
            let mut fo = 0usize;
            while fo < nf {
                let index_of_main_stream: u32;
                let num_pack_streams;
                folders.fo_coders_data_offset[fo] = self.back().pos - start_pos;
                let mut num_in_streams: CNum = 0;
                let num_coders = self.back().read_num()?;
                if num_coders == 0 || num_coders > K_SCAN_NUM_CODERS_MAX {
                    return Err(HdrErr::Unsupported);
                }
                for _ in 0..num_coders {
                    let inb = self.back();
                    let main_byte = inb.read_byte()?;
                    if main_byte & 0xC0 != 0 {
                        return Err(HdrErr::Unsupported);
                    }
                    let id_size = (main_byte & 0xF) as usize;
                    if id_size > 8 {
                        return Err(HdrErr::Unsupported);
                    }
                    if id_size > inb.rem() {
                        return Err(HdrErr::Incorrect);
                    }
                    let mut id = 0u64;
                    for &b in &inb.ptr()[..id_size] {
                        id = (id << 8) | b as u64;
                    }
                    inb.skip_data_no_check(id_size as u64);
                    if folders.parsed_methods.ids.len() < 128 {
                        if let Err(p) = folders.parsed_methods.ids.binary_search(&id) {
                            folders.parsed_methods.ids.insert(p, id);
                        }
                    }
                    let mut coder_in_streams: CNum = 1;
                    let inb = self.back();
                    if main_byte & 0x10 != 0 {
                        coder_in_streams = inb.read_num()?;
                        if coder_in_streams > K_SCAN_NUM_CODERS_STREAMS_IN_FOLDER_MAX {
                            return Err(HdrErr::Unsupported);
                        }
                        if inb.read_num()? != 1 {
                            return Err(HdrErr::Unsupported);
                        }
                    }
                    num_in_streams += coder_in_streams;
                    if num_in_streams > K_SCAN_NUM_CODERS_STREAMS_IN_FOLDER_MAX {
                        return Err(HdrErr::Unsupported);
                    }
                    if main_byte & 0x20 != 0 {
                        let props_size = inb.read_num()? as usize;
                        if props_size > inb.rem() {
                            return Err(HdrErr::Incorrect);
                        }
                        let p = inb.ptr();
                        if id == K_LZMA2 && props_size == 1 {
                            let v = p[0];
                            if folders.parsed_methods.lzma2_prop < v {
                                folders.parsed_methods.lzma2_prop = v;
                            }
                        } else if id == K_LZMA && props_size == 5 {
                            let dic = get_u32(p, 1);
                            if folders.parsed_methods.lzma_dic < dic {
                                folders.parsed_methods.lzma_dic = dic;
                            }
                        }
                        inb.skip_data_no_check(props_size as u64);
                    }
                }
                if num_coders == 1 && num_in_streams == 1 {
                    index_of_main_stream = 0;
                    num_pack_streams = 1;
                } else {
                    let num_bonds = num_coders - 1;
                    if num_in_streams < num_bonds {
                        return Err(HdrErr::Unsupported);
                    }
                    stream_used.clear();
                    stream_used.resize(num_in_streams as usize, false);
                    coder_used.clear();
                    coder_used.resize(num_coders as usize, false);
                    for _ in 0..num_bonds {
                        let index = self.read_num()? as usize;
                        if index >= num_in_streams as usize || stream_used[index] {
                            return Err(HdrErr::Unsupported);
                        }
                        stream_used[index] = true;
                        let index = self.read_num()? as usize;
                        if index >= num_coders as usize || coder_used[index] {
                            return Err(HdrErr::Unsupported);
                        }
                        coder_used[index] = true;
                    }
                    num_pack_streams = num_in_streams - num_bonds;
                    if num_pack_streams != 1 {
                        for _ in 0..num_pack_streams {
                            let index = self.back().read_num()? as usize;
                            if index >= num_in_streams as usize || stream_used[index] {
                                return Err(HdrErr::Unsupported);
                            }
                            stream_used[index] = true;
                        }
                    }
                    let mut i = 0usize;
                    loop {
                        if !coder_used[i] {
                            break;
                        }
                        i += 1;
                        if i == num_coders as usize {
                            return Err(HdrErr::Unsupported);
                        }
                    }
                    index_of_main_stream = i as u32;
                }
                folders.fo_to_coder_unpack_sizes[fo] = num_coders_out_streams;
                num_coders_out_streams = num_coders_out_streams.wrapping_add(num_coders);
                if num_coders_out_streams < num_coders {
                    return Err(HdrErr::Unsupported);
                }
                folders.fo_start_pack_stream_index[fo] = pack_stream_index;
                if num_pack_streams > folders.num_pack_streams.wrapping_sub(pack_stream_index) {
                    return Err(HdrErr::Incorrect);
                }
                pack_stream_index += num_pack_streams;
                folders.fo_to_main_unpack_size_index[fo] = index_of_main_stream as u8;
                fo += 1;
            }
            let data_size = self.back().pos - start_pos;
            folders.fo_to_coder_unpack_sizes[fo] = num_coders_out_streams;
            folders.fo_start_pack_stream_index[fo] = pack_stream_index;
            folders.fo_coders_data_offset[fo] = data_size;
            {
                let b = self.back();
                let s = b.start + start_pos;
                folders.coders_data = b.buf[s..s + data_size].to_vec();
            }
            if switched {
                self.remove_switch(false);
            }
        }

        self.wait_id(nid::CODERS_UNPACK_SIZE)?;
        folders.coder_unpack_sizes = Vec::with_capacity(num_coders_out_streams as usize);
        for _ in 0..num_coders_out_streams {
            let v = self.read_number()?;
            folders.coder_unpack_sizes.push(v);
        }
        loop {
            let t = self.read_id()?;
            if t == nid::END {
                return Ok(());
            }
            if t == nid::CRC {
                if !folders.folder_crcs.defs.is_empty() {
                    return Err(HdrErr::Incorrect);
                }
                let mut crcs = UInt32DefVector::default();
                self.read_hash_digests(num_folders as usize, &mut crcs)?;
                folders.folder_crcs = crcs;
                continue;
            }
            self.skip_data()?;
        }
    }

    fn read_sub_streams_info(
        &mut self,
        folders: &mut Folders,
        unpack_sizes: &mut Vec<u64>,
        digests: &mut UInt32DefVector,
    ) -> HResult<()> {
        let nf = folders.num_folders as usize;
        folders.num_unpack_streams_vector = vec![0; nf];
        let mut filled = false;
        let mut t;
        let mut num_unpack_streams: CNum = folders.num_folders;
        loop {
            t = self.read_id()?;
            if t == nid::NUM_UNPACK_STREAM {
                if filled {
                    return Err(HdrErr::Incorrect);
                }
                filled = true;
                num_unpack_streams = 0;
                for i in 0..nf {
                    let num = self.read_num()?;
                    folders.num_unpack_streams_vector[i] = num;
                    num_unpack_streams = num_unpack_streams.wrapping_add(num);
                    if num_unpack_streams < num {
                        return Err(HdrErr::Unsupported);
                    }
                }
                continue;
            }
            if t == nid::CRC || t == nid::SIZE || t == nid::END {
                break;
            }
            self.skip_data()?;
        }
        if !filled {
            for v in folders.num_unpack_streams_vector.iter_mut() {
                *v = 1;
            }
        }
        unpack_sizes.clear();
        let total = num_unpack_streams as usize;
        if t == nid::SIZE {
            for i in 0..nf {
                let num_substreams = folders.num_unpack_streams_vector[i];
                if num_substreams == 0 {
                    continue;
                }
                let mut sum = 0u64;
                for _ in 1..num_substreams {
                    if unpack_sizes.len() >= total {
                        return Err(HdrErr::Incorrect);
                    }
                    let size = self.read_number()?;
                    unpack_sizes.push(size);
                    sum = sum.wrapping_add(size);
                    if sum < size {
                        return Err(HdrErr::Incorrect);
                    }
                }
                if unpack_sizes.len() >= total {
                    return Err(HdrErr::Incorrect);
                }
                let fus = folders.folder_unpack_size(i);
                if fus < sum {
                    return Err(HdrErr::Incorrect);
                }
                unpack_sizes.push(fus - sum);
            }
            t = self.read_id()?;
        } else {
            for i in 0..nf {
                let val = folders.num_unpack_streams_vector[i];
                if val > 1 {
                    return Err(HdrErr::Incorrect);
                }
                if val == 1 {
                    if unpack_sizes.len() >= total {
                        return Err(HdrErr::Incorrect);
                    }
                    unpack_sizes.push(folders.folder_unpack_size(i));
                }
            }
        }
        if unpack_sizes.len() != total {
            return Err(HdrErr::Incorrect);
        }
        let mut num_digests = 0usize;
        for i in 0..nf {
            let ns = folders.num_unpack_streams_vector[i];
            if ns != 1 || !folders.folder_crcs.valid_and_defined(i) {
                num_digests += ns as usize;
            }
        }
        loop {
            if t == nid::END {
                break;
            }
            if t == nid::CRC {
                if !digests.defs.is_empty() {
                    return Err(HdrErr::Incorrect);
                }
                let digests2 = self.read_bool_vector2(num_digests)?;
                digests.clear_and_set_size(unpack_sizes.len());
                let mut k = 0usize;
                let mut k2 = 0usize;
                for i in 0..nf {
                    let ns = folders.num_unpack_streams_vector[i];
                    if ns == 1 && folders.folder_crcs.valid_and_defined(i) {
                        digests.defs[k] = true;
                        digests.vals[k] = folders.folder_crcs.vals[i];
                        k += 1;
                    } else {
                        for _ in 0..ns {
                            let defined = digests2[k2];
                            k2 += 1;
                            digests.defs[k] = defined;
                            digests.vals[k] = if defined { self.read_u32()? } else { 0 };
                            k += 1;
                        }
                    }
                }
            } else {
                self.skip_data()?;
            }
            t = self.read_id()?;
        }
        if digests.defs.len() != unpack_sizes.len() {
            digests.clear_and_set_size(unpack_sizes.len());
            let mut k = 0usize;
            for i in 0..nf {
                let ns = folders.num_unpack_streams_vector[i];
                if ns == 1 && folders.folder_crcs.valid_and_defined(i) {
                    digests.defs[k] = true;
                    digests.vals[k] = folders.folder_crcs.vals[i];
                    k += 1;
                } else {
                    for _ in 0..ns {
                        digests.defs[k] = false;
                        digests.vals[k] = 0;
                        k += 1;
                    }
                }
            }
        }
        Ok(())
    }

    fn read_streams_info(
        &mut self,
        data_vector: Option<&[Rc<[u8]>]>,
        data_offset: &mut u64,
        folders: &mut Folders,
        unpack_sizes: &mut Vec<u64>,
        digests: &mut UInt32DefVector,
    ) -> HResult<()> {
        let mut t = self.read_id()?;
        if t == nid::PACK_INFO {
            *data_offset = self.read_number()?;
            if *data_offset > self.range_limit {
                return Err(HdrErr::Incorrect);
            }
            self.read_pack_info(folders)?;
            if folders.pack_positions[folders.num_pack_streams as usize] > self.range_limit - *data_offset {
                return Err(HdrErr::Incorrect);
            }
            t = self.read_id()?;
        }
        if t == nid::UNPACK_INFO {
            self.read_unpack_info(data_vector, folders)?;
            t = self.read_id()?;
        }
        if folders.num_folders != 0 && folders.pack_positions.is_empty() {
            folders.pack_positions = vec![0];
        }
        if t == nid::SUB_STREAMS_INFO {
            self.read_sub_streams_info(folders, unpack_sizes, digests)?;
            t = self.read_id()?;
        } else {
            let nf = folders.num_folders as usize;
            folders.num_unpack_streams_vector = vec![1; nf];
            unpack_sizes.clear();
            for i in 0..nf {
                unpack_sizes.push(folders.folder_unpack_size(i));
            }
        }
        if t != nid::END {
            return Err(HdrErr::Incorrect);
        }
        Ok(())
    }

    fn read_bool_vector(&mut self, num_items: usize) -> HResult<Vec<bool>> {
        let mut v = vec![false; num_items];
        let mut b = 0u8;
        let mut mask = 0u8;
        for item in v.iter_mut() {
            if mask == 0 {
                b = self.read_byte()?;
                mask = 0x80;
            }
            *item = b & mask != 0;
            mask >>= 1;
        }
        Ok(v)
    }

    fn read_bool_vector2(&mut self, num_items: usize) -> HResult<Vec<bool>> {
        let all_are_defined = self.read_byte()?;
        if all_are_defined == 0 {
            return self.read_bool_vector(num_items);
        }
        Ok(vec![true; num_items])
    }

    fn read_u64_def_vector(&mut self, data_vector: &[Rc<[u8]>], v: &mut UInt64DefVector, num_items: usize) -> HResult<()> {
        v.defs = self.read_bool_vector2(num_items)?;
        let switched = self.switch_to_data_vector(Some(data_vector))?;
        v.vals = vec![0; num_items];
        for i in 0..num_items {
            if v.defs[i] {
                v.vals[i] = self.read_u64()?;
            }
        }
        if switched {
            self.remove_switch(false);
        }
        Ok(())
    }

    /// ReadAndDecodePackedStreams.
    fn read_and_decode_packed_streams(
        &mut self,
        base_offset: u64,
        data_offset: &mut u64,
        data_vector: &mut Vec<Rc<[u8]>>,
        params: &DecodeParams,
        crypto: &mut CryptoVars,
    ) -> HResult<()> {
        let mut folders = Folders::default();
        let mut unpack_sizes = Vec::new();
        let mut digests = UInt32DefVector::default();
        self.read_streams_info(None, data_offset, &mut folders, &mut unpack_sizes, &mut digests)?;
        let stream = self.stream.clone().expect("stream");
        for i in 0..folders.num_folders as usize {
            let unpack_size64 = folders.folder_unpack_size(i);
            let unpack_size = usize::try_from(unpack_size64).map_err(|_| HdrErr::Unsupported)?;
            if unpack_size64 > (1u64 << 40) {
                return Err(HdrErr::Unsupported);
            }
            let mut data: Vec<u8> = Vec::with_capacity(unpack_size.min(1 << 28));
            let mut dec = FolderDecoder::new();
            let mut out = BoundedVecWriter { buf: &mut data, limit: unpack_size };
            let res = dec.decode(&stream, base_offset + *data_offset, &folders, i, &mut out, None, params, crypto);
            let data_after_end = res?;
            if data_after_end {
                self.there_is_header_error = true;
            }
            if data.len() != unpack_size {
                return Err(HdrErr::Incorrect);
            }
            if folders.folder_crcs.valid_and_defined(i) && crc32(&data) != folders.folder_crcs.vals[i] {
                return Err(HdrErr::Incorrect);
            }
            data_vector.push(Rc::from(data));
        }
        if !folders.pack_positions.is_empty() {
            self.headers_size += folders.pack_positions[folders.num_pack_streams as usize];
        }
        Ok(())
    }

    /// ReadHeader.
    fn read_header(&mut self, db: &mut DbEx, params: &DecodeParams, crypto: &mut CryptoVars) -> HResult<()> {
        let mut t = self.read_id()?;
        if t == nid::ARCHIVE_PROPERTIES {
            self.read_archive_properties()?;
            t = self.read_id()?;
        }
        let mut data_vector: Vec<Rc<[u8]>> = Vec::new();
        if t == nid::ADDITIONAL_STREAMS_INFO {
            let mut dsp2 = db.arc_info.data_start_position2;
            self.read_and_decode_packed_streams(db.arc_info.start_position_after_header, &mut dsp2, &mut data_vector, params, crypto)?;
            db.arc_info.data_start_position2 = dsp2 + db.arc_info.start_position_after_header;
            t = self.read_id()?;
        }
        let mut unpack_sizes: Vec<u64> = Vec::new();
        let mut digests = UInt32DefVector::default();
        if t == nid::MAIN_STREAMS_INFO {
            let mut dsp = db.arc_info.data_start_position;
            let mut folders = std::mem::take(&mut db.db.folders);
            let r = self.read_streams_info(Some(&data_vector), &mut dsp, &mut folders, &mut unpack_sizes, &mut digests);
            db.db.folders = folders;
            r?;
            db.arc_info.data_start_position = dsp + db.arc_info.start_position_after_header;
            t = self.read_id()?;
        }

        if t == nid::FILES_INFO {
            let num_files = self.read_num()? as usize;
            db.arc_info.file_info_pop_ids.push(nid::SIZE);
            db.arc_info.file_info_pop_ids.push(nid::PACK_INFO);
            if num_files > 0 && !digests.defs.is_empty() {
                db.arc_info.file_info_pop_ids.push(nid::CRC);
            }
            let mut empty_stream_vector: Vec<bool> = Vec::new();
            let mut empty_file_vector: Vec<bool> = Vec::new();
            let mut anti_file_vector: Vec<bool> = Vec::new();
            let mut num_empty_streams = 0usize;

            loop {
                let type2 = self.read_id()?;
                if type2 == nid::END {
                    break;
                }
                let size = self.read_number()?;
                if size > self.back().rem() as u64 {
                    return Err(HdrErr::Incorrect);
                }
                // switchProp.Set(this, ptr, size, needUpdatePos = true)
                {
                    let b = self.back();
                    let sub = InByte2::new(b.buf.clone(), b.start + b.pos, size as usize);
                    self.add_byte_stream(sub)?;
                }
                let mut add_prop_id_to_list = true;
                let mut is_known_type = true;
                if type2 > (1u64 << 30) {
                    is_known_type = false;
                } else {
                    match type2 {
                        nid::NAME => {
                            let switched = self.switch_to_data_vector(Some(&data_vector))?;
                            let rem = self.back().rem();
                            let names = self.back().read_bytes(rem)?.to_vec();
                            let mut offsets = Vec::with_capacity(num_files + 1);
                            let mut pos = 0usize;
                            for _ in 0..num_files {
                                let cur_rem = (rem - pos) / 2;
                                let mut j = 0usize;
                                while j < cur_rem && (names[pos + j * 2] != 0 || names[pos + j * 2 + 1] != 0) {
                                    j += 1;
                                }
                                if j == cur_rem {
                                    return Err(HdrErr::Incorrect);
                                }
                                offsets.push(pos / 2);
                                pos += j * 2 + 2;
                            }
                            offsets.push(pos / 2);
                            if pos != rem {
                                self.there_is_header_error = true;
                            }
                            db.db.names_buf = names;
                            db.db.name_offsets = offsets;
                            if switched {
                                self.remove_switch(false);
                            }
                        }
                        nid::WIN_ATTRIB => {
                            let mut a = UInt32DefVector { defs: self.read_bool_vector2(num_files)?, vals: Vec::new() };
                            let switched = self.switch_to_data_vector(Some(&data_vector))?;
                            self.read_u32_vector(&mut a)?;
                            if switched {
                                self.remove_switch(false);
                            }
                            db.db.attrib = a;
                        }
                        nid::EMPTY_STREAM => {
                            empty_stream_vector = self.read_bool_vector(num_files)?;
                            num_empty_streams = empty_stream_vector.iter().filter(|&&b| b).count();
                            empty_file_vector.clear();
                            anti_file_vector.clear();
                        }
                        nid::EMPTY_FILE => empty_file_vector = self.read_bool_vector(num_empty_streams)?,
                        nid::ANTI => anti_file_vector = self.read_bool_vector(num_empty_streams)?,
                        nid::START_POS | nid::CTIME | nid::ATIME | nid::MTIME => {
                            let mut v = UInt64DefVector::default();
                            self.read_u64_def_vector(&data_vector, &mut v, num_files)?;
                            match type2 {
                                nid::START_POS => db.db.start_pos = v,
                                nid::CTIME => db.db.ctime = v,
                                nid::ATIME => db.db.atime = v,
                                _ => db.db.mtime = v,
                            }
                        }
                        nid::DUMMY => {
                            for _ in 0..size {
                                if self.read_byte()? != 0 {
                                    self.there_is_header_error = true;
                                }
                            }
                            add_prop_id_to_list = false;
                        }
                        _ => {
                            add_prop_id_to_list = false;
                            is_known_type = false;
                        }
                    }
                }
                if is_known_type {
                    if add_prop_id_to_list {
                        db.arc_info.file_info_pop_ids.push(type2);
                    }
                } else {
                    db.unsupported_feature_warning = true;
                    let b = self.back();
                    b.pos = b.size;
                }
                // SkipData worked incorrectly in some versions before v4.59 (7zVer <= 0.02)
                if self.back().rem() != 0 {
                    return Err(HdrErr::Incorrect);
                }
                self.remove_switch(true);
            }

            t = self.read_id()?; // Read (NID::kEnd) end of headers

            if num_files - num_empty_streams != unpack_sizes.len() {
                return Err(HdrErr::Unsupported);
            }
            let mut empty_file_index = 0usize;
            let mut size_index = 0usize;
            let num_anti_items = anti_file_vector.iter().filter(|&&b| b).count();
            if num_anti_items != 0 {
                db.db.is_anti = vec![false; num_files];
            }
            let item = |v: &Vec<bool>, i: usize| i < v.len() && v[i];
            db.db.files = Vec::with_capacity(num_files);
            for i in 0..num_files {
                let mut file = FileItem::default();
                let is_anti;
                if !item(&empty_stream_vector, i) {
                    file.has_stream = true;
                    file.is_dir = false;
                    is_anti = false;
                    file.size = unpack_sizes[size_index];
                    file.crc_defined = digests.valid_and_defined(size_index);
                    if file.crc_defined {
                        file.crc = digests.vals[size_index];
                    }
                    size_index += 1;
                } else {
                    file.has_stream = false;
                    file.is_dir = !item(&empty_file_vector, empty_file_index);
                    is_anti = item(&anti_file_vector, empty_file_index);
                    empty_file_index += 1;
                    file.size = 0;
                    file.crc_defined = false;
                }
                if num_anti_items != 0 {
                    db.db.is_anti[i] = is_anti;
                }
                db.db.files.push(file);
            }
        }

        db.fill_links().map_err(|_| HdrErr::Incorrect)?;

        if t != nid::END || self.back().rem() != 0 {
            db.unsupported_feature_warning = true;
        }
        Ok(())
    }

    /// ReadDatabase2. Ok(false) = S_FALSE.
    fn read_database2(&mut self, db: &mut DbEx, params: &DecodeParams, crypto: &mut CryptoVars) -> HResult<bool> {
        db.clear();
        db.arc_info.start_position = self.arhive_begin_stream_position;
        db.arc_info.version_major = self.header[6];
        db.arc_info.version_minor = self.header[7];
        if db.arc_info.version_major != MAJOR_VERSION {
            return Ok(false);
        }
        let mut next_header_offset = get_u64(&self.header, 12);
        let mut next_header_size = get_u64(&self.header, 20);
        let mut next_header_crc = get_u32(&self.header, 28);
        let stream = self.stream.clone().expect("stream");

        let crc_from_arc = get_u32(&self.header, 8);
        if crc_from_arc == 0 && next_header_offset == 0 && next_header_size == 0 && next_header_crc == 0 {
            // FORMAT_7Z_RECOVERY
            let cur = self.arhive_begin_stream_position + HEADER_SIZE as u64;
            let file_size = self.file_end_position;
            let rem = file_size.saturating_sub(cur);
            const CHECK: u64 = 512;
            let check_size = rem.min(CHECK) as usize;
            if check_size < 3 {
                return Ok(false);
            }
            let mut buf = vec![0u8; check_size];
            stream.read_exact_at(file_size - check_size as u64, &mut buf).map_err(SzError::from)?;
            if buf[check_size - 1] != 0 {
                return Ok(false);
            }
            let mut i = check_size - 2;
            loop {
                let b0 = buf[i] as u64;
                let b1 = buf[i + 1] as u64;
                if (b0 == nid::ENCODED_HEADER && b1 == nid::PACK_INFO) || (b0 == nid::HEADER && b1 == nid::MAIN_STREAMS_INFO) {
                    break;
                }
                if i == 0 {
                    return Ok(false);
                }
                i -= 1;
            }
            next_header_size = (check_size - i) as u64;
            next_header_offset = rem - next_header_size;
            next_header_crc = crc32(&buf[i..]);
            db.start_header_was_recovered = true;
        }

        db.arc_info.start_position_after_header = self.arhive_begin_stream_position + HEADER_SIZE as u64;
        db.phy_size = HEADER_SIZE as u64;
        db.is_arc = false;
        if next_header_offset >= (1u64 << 62) || next_header_size > (1u64 << 48) {
            return Ok(false);
        }
        self.headers_size = HEADER_SIZE as u64;
        if next_header_size == 0 {
            if next_header_offset != 0 || next_header_crc != 0 {
                return Ok(false);
            }
            db.is_arc = true;
            db.headers_size = self.headers_size;
            return Ok(true);
        }
        if !db.start_header_was_recovered {
            db.is_arc = true;
        }
        self.headers_size += next_header_size;
        self.range_limit = next_header_offset;
        db.phy_size = HEADER_SIZE as u64 + next_header_offset + next_header_size;
        if self.file_end_position.saturating_sub(db.arc_info.start_position_after_header) < next_header_offset + next_header_size {
            db.unexpected_end = true;
            return Ok(false);
        }
        let size = usize::try_from(next_header_size).map_err(|_| HdrErr::Other(SzError::OutOfMemory))?;
        let mut buffer2 = vec![0u8; size];
        stream
            .read_exact_at(db.arc_info.start_position_after_header + next_header_offset, &mut buffer2)
            .map_err(SzError::from)?;
        if crc32(&buffer2) != next_header_crc {
            return Err(HdrErr::Incorrect);
        }
        if !db.start_header_was_recovered {
            db.phy_size_was_confirmed = true;
        }
        let len = buffer2.len();
        self.add_byte_stream(InByte2::new(Rc::from(buffer2), 0, len))?;
        let mut data_vector: Vec<Rc<[u8]>> = Vec::new();
        let t = self.read_id()?;
        if t != nid::HEADER {
            if t != nid::ENCODED_HEADER {
                return Err(HdrErr::Incorrect);
            }
            let mut dsp2 = db.arc_info.data_start_position2;
            self.read_and_decode_packed_streams(db.arc_info.start_position_after_header, &mut dsp2, &mut data_vector, params, crypto)?;
            db.arc_info.data_start_position2 = dsp2;
            if data_vector.is_empty() {
                return Ok(true);
            }
            if data_vector.len() > 1 {
                return Err(HdrErr::Incorrect);
            }
            self.remove_switch(false);
            let d = data_vector[0].clone();
            let len = d.len();
            self.add_byte_stream(InByte2::new(d, 0, len))?;
            if self.read_id()? != nid::HEADER {
                return Err(HdrErr::Incorrect);
            }
        }
        db.is_arc = true;
        db.headers_size = self.headers_size;
        self.read_header(db, params, crypto)?;
        Ok(true)
    }

    /// ReadDatabase. Ok(false) = S_FALSE (with flags in `db`).
    pub fn read_database(&mut self, db: &mut DbEx, params: &DecodeParams, crypto: &mut CryptoVars) -> Result<bool> {
        let r = self.read_database2(db, params, crypto);
        if self.there_is_header_error {
            db.there_is_header_error = true;
        }
        match r {
            Ok(v) => Ok(v),
            Err(HdrErr::Unsupported) => {
                db.unsupported_feature_error = true;
                Ok(false)
            }
            Err(HdrErr::Incorrect) => {
                db.there_is_header_error = true;
                Ok(false)
            }
            Err(HdrErr::Other(SzError::Unsupported(_))) => {
                // E_NOTIMPL -> ThrowUnsupported
                db.unsupported_feature_error = true;
                Ok(false)
            }
            Err(HdrErr::Other(e)) => Err(e),
        }
    }
}

/// Writer into a Vec that refuses data beyond `limit` (CBufPtrSeqOutStream).
struct BoundedVecWriter<'a> {
    buf: &'a mut Vec<u8>,
    limit: usize,
}

impl std::io::Write for BoundedVecWriter<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let rem = self.limit - self.buf.len();
        let n = data.len().min(rem);
        self.buf.extend_from_slice(&data[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn numbers() {
        assert_eq!(read_number_spec(&[0x7F]), (0x7F, 1));
        assert_eq!(read_number_spec(&[0x80, 0x80]), (0x80, 2));
        assert_eq!(read_number_spec(&[0xC0, 0x00, 0x40]), (0x4000, 3));
        assert_eq!(read_number_spec(&[0xFF, 1, 2, 3, 4, 5, 6, 7, 8]), (0x0807060504030201, 9));
        assert_eq!(read_number_spec(&[0x80]), (0, 0));
    }
}
