//! Port of 7z2606-src/CPP/7zip/Archive/7z/7zItem.h and the database structures of 7zIn.h
//! (CFolders, CDatabase, CInArchiveInfo, CDbEx).

use super::header::K_AES;

/// CNum.
pub type CNum = u32;
pub const NUM_MAX: CNum = 0x7FFF_FFFF;
pub const NUM_NO_INDEX: CNum = 0xFFFF_FFFF;

/// CCoderInfo.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CoderInfo {
    pub method_id: u64,
    pub props: Vec<u8>,
    pub num_streams: u32,
}

impl CoderInfo {
    pub fn is_simple_coder(&self) -> bool {
        self.num_streams == 1
    }
}

/// CBond.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Bond {
    pub pack_index: u32,
    pub unpack_index: u32,
}

/// CFolder (+ CFolderEx::UnpackCoder).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Folder {
    pub coders: Vec<CoderInfo>,
    pub bonds: Vec<Bond>,
    pub pack_streams: Vec<u32>,
    /// CFolderEx::UnpackCoder (valid after `Folders::parse_folder_ex`).
    pub unpack_coder: usize,
}

impl Folder {
    pub fn is_decoding_supported(&self) -> bool {
        self.coders.len() <= 32
    }
    pub fn find_in_pack_streams(&self, pack_stream: u32) -> Option<usize> {
        self.pack_streams.iter().position(|&p| p == pack_stream)
    }
    pub fn find_bond_for_pack_stream(&self, pack_stream: u32) -> Option<usize> {
        self.bonds.iter().position(|b| b.pack_index == pack_stream)
    }
    pub fn find_bond_for_unpack_stream(&self, unpack: u32) -> Option<usize> {
        self.bonds.iter().position(|b| b.unpack_index == unpack)
    }
    pub fn is_encrypted(&self) -> bool {
        self.coders.iter().any(|c| c.method_id == K_AES)
    }
}

/// CUInt32DefVector.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UInt32DefVector {
    pub defs: Vec<bool>,
    pub vals: Vec<u32>,
}

impl UInt32DefVector {
    pub fn clear_and_set_size(&mut self, n: usize) {
        self.defs = vec![false; n];
        self.vals = vec![0; n];
    }
    pub fn clear(&mut self) {
        self.defs.clear();
        self.vals.clear();
    }
    pub fn get_item(&self, index: usize) -> Option<u32> {
        if index < self.defs.len() && self.defs[index] { Some(self.vals[index]) } else { None }
    }
    pub fn valid_and_defined(&self, i: usize) -> bool {
        i < self.defs.len() && self.defs[i]
    }
    pub fn check_size(&self, size: usize) -> bool {
        self.defs.len() == size || self.defs.is_empty()
    }
    /// SetItem.
    pub fn set_item(&mut self, index: usize, defined: bool, value: u32) {
        while index >= self.defs.len() {
            self.defs.push(false);
        }
        self.defs[index] = defined;
        if !defined {
            return;
        }
        while index >= self.vals.len() {
            self.vals.push(0);
        }
        self.vals[index] = value;
    }
    /// if_NonEmpty_FillResidue_with_false.
    pub fn if_non_empty_fill_residue_with_false(&mut self, num_items: usize) {
        if !self.defs.is_empty() && self.defs.len() < num_items {
            self.set_item(num_items - 1, false, 0);
        }
    }
}

/// CUInt64DefVector.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UInt64DefVector {
    pub defs: Vec<bool>,
    pub vals: Vec<u64>,
}

impl UInt64DefVector {
    pub fn clear(&mut self) {
        self.defs.clear();
        self.vals.clear();
    }
    pub fn get_item(&self, index: usize) -> Option<u64> {
        if index < self.defs.len() && self.defs[index] { Some(self.vals[index]) } else { None }
    }
    pub fn check_size(&self, size: usize) -> bool {
        self.defs.len() == size || self.defs.is_empty()
    }
    /// SetItem.
    pub fn set_item(&mut self, index: usize, defined: bool, value: u64) {
        while index >= self.defs.len() {
            self.defs.push(false);
        }
        self.defs[index] = defined;
        if !defined {
            return;
        }
        while index >= self.vals.len() {
            self.vals.push(0);
        }
        self.vals[index] = value;
    }
}

/// CFileItem.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FileItem {
    pub size: u64,
    pub crc: u32,
    /// There is a stream in some folder (it can be an empty stream).
    pub has_stream: bool,
    pub is_dir: bool,
    pub crc_defined: bool,
}

/// CParsedMethods.
#[derive(Debug, Clone, Default)]
pub struct ParsedMethods {
    pub lzma2_prop: u8,
    pub lzma_dic: u32,
    /// Sorted unique method ids (at most 128).
    pub ids: Vec<u64>,
}

/// CFolders.
#[derive(Debug, Clone, Default)]
pub struct Folders {
    pub num_pack_streams: CNum,
    pub num_folders: CNum,
    /// NumPackStreams + 1 (empty if there is no PackInfo and no folders).
    pub pack_positions: Vec<u64>,
    /// NumFolders.
    pub folder_crcs: UInt32DefVector,
    /// NumFolders.
    pub num_unpack_streams_vector: Vec<CNum>,
    /// Including unpack sizes of bond coders.
    pub coder_unpack_sizes: Vec<u64>,
    /// NumFolders + 1.
    pub fo_to_coder_unpack_sizes: Vec<CNum>,
    /// NumFolders + 1.
    pub fo_start_pack_stream_index: Vec<CNum>,
    /// NumFolders.
    pub fo_to_main_unpack_size_index: Vec<u8>,
    /// NumFolders + 1.
    pub fo_coders_data_offset: Vec<usize>,
    pub coders_data: Vec<u8>,
    pub parsed_methods: ParsedMethods,
}

impl Folders {
    pub fn num_folder_unpack_sizes(&self, folder_index: usize) -> usize {
        (self.fo_to_coder_unpack_sizes[folder_index + 1] - self.fo_to_coder_unpack_sizes[folder_index]) as usize
    }
    pub fn folder_unpack_size(&self, folder_index: usize) -> u64 {
        self.coder_unpack_sizes[self.fo_to_coder_unpack_sizes[folder_index] as usize
            + self.fo_to_main_unpack_size_index[folder_index] as usize]
    }
    pub fn stream_pack_size(&self, index: usize) -> u64 {
        self.pack_positions[index + 1] - self.pack_positions[index]
    }
    /// Raw coder description bytes of a folder.
    pub fn folder_coders_data(&self, folder_index: usize) -> &[u8] {
        &self.coders_data[self.fo_coders_data_offset[folder_index]..self.fo_coders_data_offset[folder_index + 1]]
    }
}

/// CDatabase.
#[derive(Debug, Clone, Default)]
pub struct Database {
    pub folders: Folders,
    pub files: Vec<FileItem>,
    pub ctime: UInt64DefVector,
    pub atime: UInt64DefVector,
    pub mtime: UInt64DefVector,
    pub start_pos: UInt64DefVector,
    pub attrib: UInt32DefVector,
    pub is_anti: Vec<bool>,
    /// UTF-16LE names, each zero-terminated.
    pub names_buf: Vec<u8>,
    /// numFiles + 1 offsets of UTF-16 symbols (empty when there are no names).
    pub name_offsets: Vec<usize>,
}

impl Database {
    pub fn is_solid(&self) -> bool {
        self.folders.num_unpack_streams_vector.iter().take(self.folders.num_folders as usize).any(|&n| n > 1)
    }
    pub fn is_item_anti(&self, index: usize) -> bool {
        index < self.is_anti.len() && self.is_anti[index]
    }
    /// GetPath: the stored name (`/` separators as stored).
    pub fn get_path(&self, index: usize) -> String {
        if self.name_offsets.is_empty() || self.names_buf.is_empty() {
            return String::new();
        }
        let offset = self.name_offsets[index];
        let size = self.name_offsets[index + 1] - offset;
        if size >= (1 << 28) || size == 0 {
            return String::new();
        }
        let p = &self.names_buf[offset * 2..(offset + size - 1) * 2];
        sz_core::util::utf16le_to_string(p)
    }
    /// Raw UTF-16LE name (with terminating zero) as GetRawProp(kpidPath).
    pub fn raw_path(&self, index: usize) -> Option<&[u8]> {
        if self.name_offsets.is_empty() || self.names_buf.is_empty() {
            return None;
        }
        let offset = self.name_offsets[index];
        let size = (self.name_offsets[index + 1] - offset) * 2;
        Some(&self.names_buf[offset * 2..offset * 2 + size])
    }
}

/// CInArchiveInfo.
#[derive(Debug, Clone, Default)]
pub struct InArchiveInfo {
    pub version_major: u8,
    pub version_minor: u8,
    pub start_position: u64,
    pub start_position_after_header: u64,
    pub data_start_position: u64,
    pub data_start_position2: u64,
    pub file_info_pop_ids: Vec<u64>,
}

/// CDbEx.
#[derive(Debug, Clone, Default)]
pub struct DbEx {
    pub db: Database,
    pub arc_info: InArchiveInfo,
    pub folder_start_file_index: Vec<CNum>,
    pub file_index_to_folder_index_map: Vec<CNum>,
    pub headers_size: u64,
    pub phy_size: u64,
    pub is_arc: bool,
    pub phy_size_was_confirmed: bool,
    pub there_is_header_error: bool,
    pub unexpected_end: bool,
    pub start_header_was_recovered: bool,
    pub unsupported_feature_warning: bool,
    pub unsupported_feature_error: bool,
}

impl std::ops::Deref for DbEx {
    type Target = Database;
    fn deref(&self) -> &Database {
        &self.db
    }
}
impl std::ops::DerefMut for DbEx {
    fn deref_mut(&mut self) -> &mut Database {
        &mut self.db
    }
}

impl DbEx {
    pub fn clear(&mut self) {
        *self = DbEx::default();
    }

    pub fn can_update(&self) -> bool {
        !(self.there_is_header_error
            || self.unexpected_end
            || self.start_header_was_recovered
            || self.unsupported_feature_error)
    }

    pub fn folder_stream_pos(&self, folder_index: usize, index_in_folder: usize) -> u64 {
        self.arc_info.data_start_position
            + self.folders.pack_positions
                [self.folders.fo_start_pack_stream_index[folder_index] as usize + index_in_folder]
    }

    pub fn folder_full_pack_size(&self, folder_index: usize) -> u64 {
        let f = &self.folders;
        f.pack_positions[f.fo_start_pack_stream_index[folder_index + 1] as usize]
            - f.pack_positions[f.fo_start_pack_stream_index[folder_index] as usize]
    }

    pub fn folder_pack_stream_size(&self, folder_index: usize, stream_index: usize) -> u64 {
        let i = self.folders.fo_start_pack_stream_index[folder_index] as usize + stream_index;
        self.folders.pack_positions[i + 1] - self.folders.pack_positions[i]
    }

    /// FillLinks. Returns `Err(())` for ThrowIncorrect.
    pub fn fill_links(&mut self) -> Result<(), ()> {
        let num_folders = self.folders.num_folders as usize;
        let n_files = self.db.files.len();
        self.folder_start_file_index = vec![0; num_folders];
        self.file_index_to_folder_index_map = vec![0; n_files];
        let mut folder_index = 0usize;
        let mut index_in_folder: CNum = 0;
        let mut i = 0usize;
        while i < n_files {
            let empty_stream = !self.db.files[i].has_stream;
            if index_in_folder == 0 {
                if empty_stream {
                    self.file_index_to_folder_index_map[i] = NUM_NO_INDEX;
                    i += 1;
                    continue;
                }
                loop {
                    if folder_index >= num_folders {
                        return Err(());
                    }
                    self.folder_start_file_index[folder_index] = i as CNum;
                    if self.folders.num_unpack_streams_vector[folder_index] != 0 {
                        break;
                    }
                    folder_index += 1;
                }
            }
            self.file_index_to_folder_index_map[i] = folder_index as CNum;
            if !empty_stream {
                index_in_folder += 1;
                if index_in_folder >= self.folders.num_unpack_streams_vector[folder_index] {
                    folder_index += 1;
                    index_in_folder = 0;
                }
            }
            i += 1;
        }
        if index_in_folder != 0 {
            folder_index += 1;
            self.there_is_header_error = true;
        }
        while folder_index < num_folders {
            self.folder_start_file_index[folder_index] = i as CNum;
            if self.folders.num_unpack_streams_vector[folder_index] != 0 {
                self.there_is_header_error = true;
            }
            folder_index += 1;
        }
        Ok(())
    }
}
