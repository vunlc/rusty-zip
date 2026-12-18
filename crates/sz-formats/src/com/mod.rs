//! Port of 7z2606-src/CPP/7zip/Archive/ComHandler.cpp: OLE / COM structured storage
//! ("Compound File Binary": .msi .msp .msm .doc .xls .ppt .aaf), including MSI stream name
//! decoding.

use std::io::Write;
use std::sync::Arc;

use sz_core::stream::MemInStream;
use sz_core::{
    ArcInfo, AskMode, ExtractCallback, FileTime, InArchive, InStream, InStreamRef, OpResult, OpenCallback, PropId, PropValue, Result,
    SzError,
};

use crate::common::item_name_utils::normalize_slashes_in_file_name_for_os_path;

const K_LONG_PATH_LEVEL_LIMIT: u32 = 256;

const K_SIGNATURE: [u8; 8] = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];

/// encoded "[!]MsiPatchSequence" name in "msp" file
const K_SEQUENCE_MSP: [u8; 20] =
    [0x40, 0x48, 0x96, 0x45, 0x6c, 0x3e, 0xe4, 0x45, 0xe6, 0x42, 0x16, 0x42, 0x37, 0x41, 0x27, 0x41, 0x37, 0x41, 0, 0];

/// encoded "MergeModule.CABinet" name in "msm" file
const K_SEQUENCE_MSM: [u8; 22] =
    [0x16, 0x42, 0xb5, 0x42, 0xa8, 0x3d, 0xf2, 0x41, 0xf8, 0x43, 0xa8, 0x47, 0x8c, 0x3a, 0x0b, 0x43, 0x31, 0x42, 0x37, 0x48, 0, 0];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum ArcType {
    #[default]
    Common,
    Msi,
    Msp,
    Msm,
    Doc,
    Ppt,
    Xls,
    Aaf,
}

const K_EXTENSIONS: [&str; 8] = ["compound", "msi", "msp", "msm", "doc", "ppt", "xls", "aaf"];

mod fat_id {
    pub const FREE: u32 = 0xffffffff;
    pub const END_OF_CHAIN: u32 = 0xfffffffe;
    pub const FAT_SECTOR: u32 = 0xfffffffd;
    pub const DIF_SECT: u32 = 0xfffffffc;
    pub const MAX_VALUE: u32 = 0xfffffffa;
}

mod item_type {
    pub const EMPTY: u8 = 0;
    pub const STORAGE: u8 = 1;
    pub const STREAM: u8 = 2;
    pub const ROOT_STORAGE: u8 = 5;
}

const K_MINI_SECTOR_SIZE_BITS: u32 = 6;
const K_LONG_STREAM_MIN_SIZE: u32 = 1 << 12;

const K_MSI_NUM_BITS: u32 = 6;
const K_MSI_NUM_CHARS: u32 = 1 << K_MSI_NUM_BITS;
const K_MSI_CHAR_MASK: u32 = K_MSI_NUM_CHARS - 1;
const K_MSI_UNICODE_RANGE: u32 = K_MSI_NUM_CHARS * (K_MSI_NUM_CHARS + 1);
const K_MSI_START_UNICODE_CHAR: u32 = 0x3800;
const K_MSI_SPEC_UNICODE_CHAR: u32 = K_MSI_START_UNICODE_CHAR + K_MSI_UNICODE_RANGE;

#[inline]
fn is_large_stream(size: u64) -> bool {
    size >= K_LONG_STREAM_MIN_SIZE as u64
}

const K_NAME_SIZE_MAX: usize = 64;
const K_ITEM_LEVEL_UNUSED: u32 = u32::MAX;

#[inline]
fn get16(p: &[u8]) -> u32 {
    u16::from_le_bytes([p[0], p[1]]) as u32
}
#[inline]
fn get32(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}

/// CItem (directory entry).
#[derive(Debug, Clone)]
struct Item {
    name: [u8; K_NAME_SIZE_MAX],
    ctime: u64,
    mtime: u64,
    size: u64,
    left_did: u32,
    right_did: u32,
    son_did: u32,
    sid: u32,
    type_: u8,
    level: u32,
}

impl Item {
    fn is_empty_type(&self) -> bool {
        self.type_ == item_type::EMPTY
    }
    fn is_dir(&self) -> bool {
        self.type_ == item_type::STORAGE || self.type_ == item_type::ROOT_STORAGE
    }
    fn is_storage(&self) -> bool {
        self.type_ == item_type::STORAGE
    }
    fn are_msi_chars(&self) -> bool {
        let mut i = 0;
        while i < K_NAME_SIZE_MAX {
            let c = get16(&self.name[i..]);
            if c == 0 {
                break;
            }
            if c.wrapping_sub(K_MSI_START_UNICODE_CHAR) <= K_MSI_UNICODE_RANGE {
                return true;
            }
            i += 2;
        }
        false
    }

    fn parse(p: &[u8], mode64bit: bool) -> Option<Item> {
        let mut name = [0u8; K_NAME_SIZE_MAX];
        name.copy_from_slice(&p[..K_NAME_SIZE_MAX]);
        let mut i = 0;
        while i < K_NAME_SIZE_MAX {
            if get16(&p[i..]) == 0 {
                break;
            }
            i += 2;
        }
        let type_ = p[66];
        // DOC: names are limited to 32 UTF-16 code points, including the terminating null character.
        if type_ != item_type::EMPTY && (i == K_NAME_SIZE_MAX || i as u32 + 2 != get16(&p[64..])) {
            return None;
        }
        if p[67] >= 2 {
            // Color: 0 (red) or 1 (black)
            return None;
        }
        let mut size = get32(&p[120..]) as u64;
        // MS DOC: it is recommended that parsers ignore the most significant 32 bits of this
        // field in version 3 compound files
        if mode64bit {
            size |= (get32(&p[124..]) as u64) << 32;
        }
        Some(Item {
            name,
            left_did: get32(&p[68..]),
            right_did: get32(&p[72..]),
            son_did: get32(&p[76..]),
            ctime: get32(&p[100..]) as u64 | ((get32(&p[104..]) as u64) << 32),
            mtime: get32(&p[108..]) as u64 | ((get32(&p[112..]) as u64) << 32),
            sid: get32(&p[116..]),
            size,
            type_,
            level: K_ITEM_LEVEL_UNUSED,
        })
    }
}

const K_REF_PARENT_ROOT: u32 = 0xffffffff;

/// CRef.
#[derive(Debug, Clone, Copy)]
struct Ref {
    parent: u32,
    did: u32,
}

/// CDatabase.
#[derive(Default)]
struct Database {
    refs: Vec<Ref>,
    items: Vec<Item>,
    fat: Vec<u32>,
    mat: Vec<u32>,
    mini_sids: Vec<u32>,

    fat_size: u32,
    mat_size: u32,
    num_sectors_in_mini_stream: u32,

    sector_size_bits: u32,

    main_subfile: i32,
    type_: ArcType,

    is_arc: bool,
    headers_error: bool,

    phy_size: u64,
    phy_size_unaligned: u64,

    callback_cur: u32,
}

const K_NO_DID: u32 = 0xffffffff;

/// "S_FALSE" (not a valid compound file).
fn s_false() -> SzError {
    SzError::NotArchive
}

/// "E_FAIL".
fn e_fail() -> SzError {
    SzError::Headers("E_FAIL".into())
}

const K_MSI_CHARS: &[u8; 64] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._";
const K_MSI_SPEC_CHAR_REPLACE: u16 = b'!' as u16;

fn are_equal_names(raw_name: &[u8], ascii_name: &str) -> bool {
    let a = ascii_name.as_bytes();
    let mut k = 0;
    loop {
        if 2 * k + 1 >= raw_name.len() {
            return false;
        }
        let c = get16(&raw_name[2 * k..]);
        let c2 = a.get(k).copied().unwrap_or(0) as u32;
        if c != c2 {
            return false;
        }
        if c2 == 0 {
            return true;
        }
        k += 1;
    }
}

/// MsiName_To_FileName (output as UTF-16 code units).
fn msi_name_to_file_name(p: &[u8]) -> String {
    let mut res: Vec<u16> = Vec::with_capacity(32);
    let mut i = 0;
    while i < K_NAME_SIZE_MAX {
        let mut c = get16(&p[i..]);
        i += 2;
        if c == 0 {
            break;
        }
        if c <= K_MSI_SPEC_UNICODE_CHAR {
            if c < K_MSI_START_UNICODE_CHAR {
                if c < 0x20 {
                    res.push(b'[' as u16);
                    res.extend(c.to_string().encode_utf16());
                    c = b']' as u32;
                }
            } else {
                c -= K_MSI_START_UNICODE_CHAR;
                let c1 = c >> K_MSI_NUM_BITS;
                if c1 <= K_MSI_NUM_CHARS {
                    res.push(K_MSI_CHARS[(c & K_MSI_CHAR_MASK) as usize] as u16);
                    if c1 == K_MSI_NUM_CHARS {
                        continue;
                    }
                    c = K_MSI_CHARS[c1 as usize] as u32;
                } else {
                    c = K_MSI_SPEC_CHAR_REPLACE as u32;
                }
            }
        }
        res.push(c as u16);
    }
    char::decode_utf16(res.iter().copied()).map(|r| r.unwrap_or('\u{FFFD}')).collect()
}

impl Database {
    fn clear(&mut self) {
        *self = Database { main_subfile: -1, ..Default::default() };
    }

    fn get_item_pack_size(&self, size: u64) -> u64 {
        let bits = if is_large_stream(size) { self.sector_size_bits } else { K_MINI_SECTOR_SIZE_BITS };
        let mask = (1u64 << bits) - 1;
        (size + mask) & !mask
    }

    fn read_sector(&mut self, stream: &InStreamRef, buf: &mut [u8], sid: u32, cb: &dyn OpenCallback) -> Result<()> {
        let sb = self.sector_size_bits;
        stream.read_exact_at(((sid as u64) + 1) << sb, buf).map_err(|e| match e.kind() {
            std::io::ErrorKind::UnexpectedEof => s_false(),
            _ => SzError::Io(e),
        })?;
        self.callback_cur = self.callback_cur.wrapping_add(1);
        if self.callback_cur & 0xfff == 0 {
            let processed = (self.callback_cur as u64) << sb;
            cb.open_set_completed(Some(self.items.len() as u64), Some(processed))?;
        }
        Ok(())
    }

    fn read_ids(&mut self, stream: &InStreamRef, buf: &mut [u8], sid: u32, dest: &mut [u32], cb: &dyn OpenCallback) -> Result<()> {
        self.read_sector(stream, buf, sid, cb)?;
        for (d, c) in dest.iter_mut().zip(buf.as_chunks::<4>().0) {
            *d = u32::from_le_bytes(*c);
        }
        Ok(())
    }

    fn add_nodes(&mut self) -> Result<()> {
        let mut index = self.items[0].son_did; // Items[0] is root item
        if index == K_NO_DID {
            return Ok(());
        }
        let n = self.items.len();
        if index == 0 || index as usize >= n {
            return Err(s_false());
        }
        let mut item_parents = vec![0u32; n];
        let mut states = vec![0u8; n];

        const K_EXIT_PARENT: u32 = 0;
        const K_START_LEVEL: u32 = 1;
        // we don't show "Root Entry" dir
        states[0] = 3;

        let mut level = K_START_LEVEL;
        let mut state: u32 = 0;
        let mut parent = K_EXIT_PARENT;
        let mut ref_parent = K_REF_PARENT_ROOT;

        loop {
            if state >= 3 {
                // we return to parent node
                if state != 3 {
                    return Err(e_fail());
                }
                index = parent;
                if index == K_EXIT_PARENT {
                    break;
                }
                if index as usize >= n {
                    return Err(e_fail());
                }
                parent = item_parents[index as usize];
                state = states[index as usize] as u32;
                if state == 0 {
                    return Err(e_fail());
                }
                if state == 2 {
                    // we return to parent Dir node
                    if ref_parent as usize >= self.refs.len() {
                        return Err(e_fail());
                    }
                    ref_parent = self.refs[ref_parent as usize].parent;
                    level = level.wrapping_sub(1);
                }
                continue;
            }

            if index as usize >= n {
                return Err(s_false());
            }
            let item = &mut self.items[index as usize];
            if item.is_empty_type() {
                return Err(s_false());
            }
            item.level = level;
            state += 1;
            states[index as usize] = state as u8;

            let new_index;
            if state != 2 {
                new_index = if state < 2 { item.left_did } else { item.right_did };
            } else {
                let is_dir = item.is_dir();
                let son = item.son_did;
                self.refs.push(Ref { parent: ref_parent, did: index });
                let ref_index = (self.refs.len() - 1) as u32;
                if !is_dir {
                    continue;
                }
                new_index = son;
                if new_index != K_NO_DID {
                    level += 1;
                    ref_parent = ref_index;
                }
            }

            if new_index != K_NO_DID {
                item_parents[index as usize] = parent;
                state = 0;
                parent = index;
                index = new_index;
                if index as usize >= n || states[index as usize] != 0 {
                    return Err(s_false());
                }
            }
        }

        if level != K_START_LEVEL || ref_parent != K_REF_PARENT_ROOT {
            return Err(e_fail());
        }
        // we check that all non-empty items were processed correctly
        for (i, item) in self.items.iter().enumerate() {
            let st = states[i];
            if item.is_empty_type() {
                if st != 0 {
                    return Err(e_fail());
                }
            } else if st == 3 {
                continue;
            } else if st != 0 {
                return Err(e_fail());
            } else {
                return Err(s_false()); // there is unused directory item
            }
        }
        Ok(())
    }

    fn get_item_path(&self, mut index: u32) -> String {
        let mut s = String::new();
        let mut level = 0;
        while index != K_REF_PARENT_ROOT {
            let r = &self.refs[index as usize];
            let item = &self.items[r.did as usize];
            if !s.is_empty() {
                s.insert(0, '/');
            }
            let mut name = msi_name_to_file_name(&item.name);
            normalize_slashes_in_file_name_for_os_path(&mut name);
            if name.is_empty() {
                name = "[]".to_string();
            }
            s.insert_str(0, &name);
            index = r.parent;
            if item.level >= K_LONG_PATH_LEVEL_LIMIT && level != 0 {
                s.insert_str(0, "[LONG_PATH]/");
                break;
            }
            level = 1;
        }
        s
    }

    fn check_item(&mut self, index: usize) -> Result<()> {
        let item = &self.items[index];
        if item.is_empty_type() || item.is_storage() {
            return Ok(());
        }
        let mut size = item.size;
        let is_large = index == 0 || is_large_stream(size);
        if !is_large {
            let cluster_size = 1u64 << K_MINI_SECTOR_SIZE_BITS;
            let num_clusters = (size + cluster_size - 1) >> K_MINI_SECTOR_SIZE_BITS;
            if num_clusters > self.mat_size as u64 {
                return Err(s_false());
            }
            let mut sid = item.sid;
            if size != 0 {
                loop {
                    if sid >= self.mat_size {
                        return Err(s_false());
                    }
                    let sub_bits = self.sector_size_bits - K_MINI_SECTOR_SIZE_BITS;
                    let fid = sid >> sub_bits;
                    if fid >= self.num_sectors_in_mini_stream {
                        return Err(s_false());
                    }
                    sid = self.mat[sid as usize];
                    if size <= cluster_size {
                        break;
                    }
                    size -= cluster_size;
                }
            }
            if sid != fat_id::END_OF_CHAIN {
                return Err(s_false());
            }
        } else {
            let bs_log = self.sector_size_bits;
            let cluster_size = 1u64 << bs_log;
            let num_clusters = (size + cluster_size - 1) >> bs_log;
            if num_clusters > self.fat_size as u64 {
                return Err(s_false());
            }
            let mut sid = item.sid;
            if size != 0 {
                loop {
                    if sid >= self.fat_size {
                        return Err(s_false());
                    }
                    let sid_prev = sid;
                    sid = self.fat[sid as usize];
                    if size <= cluster_size {
                        let phy_size = (((sid_prev as u64) + 1) << bs_log) + size;
                        if self.phy_size_unaligned < phy_size {
                            self.phy_size_unaligned = phy_size;
                        }
                        break;
                    }
                    size -= cluster_size;
                }
            }
            if sid != fat_id::END_OF_CHAIN {
                return Err(s_false());
            }
        }
        Ok(())
    }

    fn open(&mut self, stream: &InStreamRef, cb: &dyn OpenCallback) -> Result<()> {
        const K_HEADER_SIZE: usize = 512;
        let mut p = [0u8; K_HEADER_SIZE];
        stream.read_exact_at(0, &mut p).map_err(|_| s_false())?;
        let p32 = |i: usize| get32(&p[i * 4..]);
        if p[..8] != K_SIGNATURE {
            return Err(s_false());
        }
        if p32(4) == 0x342b0e06 {
            // simplified AAF signature check
            self.type_ = ArcType::Aaf;
        }
        if get16(&p[0x18..]) != 0x3e {
            return Err(s_false());
        }
        let ver = get16(&p[0x1a..]);
        if !(3..=4).contains(&ver) {
            return Err(s_false());
        }
        if get16(&p[0x1c..]) != 0xfffe {
            return Err(s_false());
        }
        let sector_size_bits = get16(&p[0x1e..]);
        if sector_size_bits != ver * 3 {
            return Err(s_false());
        }
        self.sector_size_bits = sector_size_bits;
        if get16(&p[0x20..]) != K_MINI_SECTOR_SIZE_BITS {
            return Err(s_false());
        }

        self.is_arc = true;
        self.headers_error = true;

        let mode64bit = sector_size_bits >= 12;
        if get16(&p[0x22..]) != 0 || p32(9) != 0 {
            return Err(s_false());
        }

        let num_dir_sectors = p32(10);
        if ver != 3 + (num_dir_sectors != 0) as u32 {
            return Err(s_false());
        }
        if num_dir_sectors > ((1u32 << (32 - 2)) >> (sector_size_bits - (7 + 2))) {
            return Err(s_false());
        }

        let num_sectors_for_fat = p32(11);
        if sector_size_bits == 9 && num_sectors_for_fat >= (1u32 << (31 - (9 + 9 - 2))) {
            return Err(s_false());
        }

        if p32(14) != K_LONG_STREAM_MIN_SIZE {
            return Err(s_false());
        }

        let ssb2 = sector_size_bits - 2;
        let num_sids_in_sec = 1u32 << ssb2;
        let num_fat_items = num_sectors_for_fat.wrapping_shl(ssb2);
        if num_fat_items == 0 || (num_fat_items >> ssb2) != num_sectors_for_fat {
            return Err(s_false());
        }

        let sect_size = 1usize << sector_size_bits;
        let mut sect = vec![0u8; sect_size];
        let mut used = vec![0u8; num_fat_items as usize];
        const K_USED_CHAIN_TO: u8 = 1;
        const K_USED_FAT: u8 = 2;
        const K_USED_DIFAT: u8 = 3;

        let file_size = stream.size()?;

        {
            // ========== READ FAT ==========
            let num_sectors_for_bat = p32(18);
            let ssb2_m1 = ssb2 - 1;
            if num_sectors_for_bat > ((1u32 << 30) >> ssb2_m1 >> ssb2_m1) {
                return Err(s_false());
            }
            const K_NUM_HEADER_BAT_ITEMS: usize = 109;
            let num_bat_items = K_NUM_HEADER_BAT_ITEMS + ((num_sectors_for_bat as usize) << ssb2);
            let mut bat = vec![0u32; num_bat_items];
            for (i, b) in bat.iter_mut().enumerate().take(K_NUM_HEADER_BAT_ITEMS) {
                *b = p32(19 + i);
            }
            let mut i = K_NUM_HEADER_BAT_ITEMS;
            {
                let mut sid = p32(17);
                for _ in 0..num_sectors_for_bat {
                    if sid >= num_fat_items || used[sid as usize] != 0 {
                        return Err(s_false());
                    }
                    used[sid as usize] = K_USED_DIFAT;
                    let end = i + num_sids_in_sec as usize;
                    self.read_ids(stream, &mut sect, sid, &mut bat[i..end], cb)?;
                    i += num_sids_in_sec as usize - 1;
                    sid = bat[i];
                }
                if sid != fat_id::END_OF_CHAIN && sid != fat_id::FREE {
                    return Err(s_false());
                }
            }
            let num_bat_items = i;
            if num_sectors_for_fat as usize > num_bat_items {
                return Err(s_false());
            }
            for &b in &bat[num_sectors_for_fat as usize..num_bat_items] {
                if b != fat_id::FREE {
                    return Err(s_false());
                }
            }

            let mut fat = vec![0u32; num_fat_items as usize];
            for (i, &sector_index) in bat.iter().enumerate().take(num_sectors_for_fat as usize) {
                if sector_index >= num_fat_items {
                    return Err(s_false());
                }
                if used[sector_index as usize] != 0 {
                    return Err(s_false());
                }
                used[sector_index as usize] = K_USED_FAT;
                let start = i << ssb2;
                self.read_ids(stream, &mut sect, sector_index, &mut fat[start..start + num_sids_in_sec as usize], cb)?;
            }

            for k in 0..num_fat_items as usize {
                let sid = fat[k];
                if sid > fat_id::MAX_VALUE {
                    if sid == fat_id::DIF_SECT && used[k] != K_USED_DIFAT {
                        return Err(s_false());
                    }
                    continue;
                }
                if sid >= num_fat_items || used[sid as usize] != 0 {
                    return Err(s_false()); // strict error check
                }
                used[sid as usize] = K_USED_CHAIN_TO;
            }
            for &b in &bat[..num_sectors_for_fat as usize] {
                if fat[b as usize] != fat_id::FAT_SECTOR {
                    return Err(s_false());
                }
            }
            self.fat = fat;
            self.fat_size = num_fat_items;
        }

        {
            let mut i = num_fat_items as usize;
            while i != 0 {
                if self.fat[i - 1] != fat_id::FREE {
                    break;
                }
                i -= 1;
            }
            self.phy_size = ((i as u64) + 1) << sector_size_bits;
        }

        let num_mat_items;
        {
            // ========== READ MAT ==========
            let num_sectors_for_mat = p32(16);
            num_mat_items = num_sectors_for_mat.wrapping_shl(ssb2);
            if (num_mat_items >> ssb2) != num_sectors_for_mat {
                return Err(s_false());
            }
            let mut mat = vec![0u32; num_mat_items as usize];
            let mut sid = p32(15);
            if num_mat_items != 0 {
                if sid >= num_fat_items || used[sid as usize] != 0 {
                    return Err(s_false());
                }
                used[sid as usize] = K_USED_CHAIN_TO;
            }
            let mut i = 0u32;
            while i < num_mat_items {
                if sid >= num_fat_items {
                    return Err(s_false());
                }
                let start = i as usize;
                self.read_ids(stream, &mut sect, sid, &mut mat[start..start + num_sids_in_sec as usize], cb)?;
                sid = self.fat[sid as usize];
                i += num_sids_in_sec;
            }
            if sid != fat_id::END_OF_CHAIN {
                return Err(s_false());
            }
            self.mat = mat;
        }

        {
            // ========== READ DIR ITEMS ==========
            let mut sid = p32(12);
            let mut num_dir_sectors_processed = 0u32;
            if sid >= num_fat_items || used[sid as usize] != 0 {
                return Err(s_false());
            }
            used[sid as usize] = K_USED_CHAIN_TO;
            loop {
                if sid >= num_fat_items {
                    return Err(s_false());
                }
                if num_dir_sectors != 0 && num_dir_sectors_processed >= num_dir_sectors {
                    return Err(s_false());
                }
                num_dir_sectors_processed += 1;
                self.read_sector(stream, &mut sect, sid, cb)?;
                let mut i = 0;
                while i < sect_size {
                    let item = Item::parse(&sect[i..i + 128], mode64bit).ok_or_else(s_false)?;
                    i += 1 << 7;
                    if ((item.size >> 32) as u32) as usize >= sect_size {
                        return Err(s_false());
                    }
                    if self.items.is_empty() {
                        if item.type_ != item_type::ROOT_STORAGE
                            || item.left_did != K_NO_DID
                            || item.right_did != K_NO_DID
                            || item.son_did == 0
                        {
                            return Err(s_false());
                        }
                        if item.sid != fat_id::END_OF_CHAIN {
                            if item.sid >= num_fat_items || used[item.sid as usize] != 0 {
                                return Err(s_false());
                            }
                            used[item.sid as usize] = K_USED_CHAIN_TO;
                        }
                    } else if item.is_storage() {
                        // some old compound archives don't comply specification for (Size) and
                        // (Sid) fields for kStorage items: we ignore these errors.
                    } else if item.is_empty_type() {
                        if (item.sid != 0 && item.sid != fat_id::FREE && item.sid != fat_id::END_OF_CHAIN)
                            || (item.left_did != K_NO_DID && item.left_did != 0)
                            || (item.right_did != K_NO_DID && item.right_did != 0)
                            || (item.son_did != K_NO_DID && item.son_did != 0)
                        {
                            return Err(s_false());
                        }
                    } else {
                        if item.type_ != item_type::STREAM {
                            return Err(s_false());
                        }
                        if item.son_did != K_NO_DID {
                            return Err(s_false());
                        }
                        if item.size == 0 {
                            if item.sid != fat_id::END_OF_CHAIN {
                                return Err(s_false());
                            }
                        } else if is_large_stream(item.size) {
                            if item.sid >= num_fat_items || used[item.sid as usize] != 0 {
                                return Err(s_false());
                            }
                            used[item.sid as usize] = K_USED_CHAIN_TO;
                        }
                    }
                    self.items.push(item);
                }
                sid = self.fat[sid as usize];
                if sid == fat_id::END_OF_CHAIN {
                    break;
                }
            }
        }

        {
            // root stream contains all data that stored with mini Sectors
            let root_size = self.items[0].size;
            let root_sid = self.items[0].sid;
            let num_sat_sects64 = (root_size + sect_size as u64 - 1) >> sector_size_bits;
            if num_sat_sects64 > fat_id::MAX_VALUE as u64 + 1 {
                return Err(s_false());
            }
            let num_sectors_in_mini_stream = num_sat_sects64 as u32;
            let mat_size64 = (root_size + (1 << K_MINI_SECTOR_SIZE_BITS) - 1) >> K_MINI_SECTOR_SIZE_BITS;
            if mat_size64 > num_mat_items as u64 {
                return Err(s_false());
            }
            self.mat_size = mat_size64 as u32;
            let mut mini_sids = Vec::with_capacity(num_sectors_in_mini_stream as usize);
            let mut sid = root_sid;
            let mut i = 0u32;
            loop {
                if sid == fat_id::END_OF_CHAIN {
                    if i != num_sectors_in_mini_stream {
                        return Err(s_false());
                    }
                    break;
                }
                if i >= num_sectors_in_mini_stream {
                    return Err(s_false());
                }
                if sid >= num_fat_items {
                    return Err(s_false());
                }
                mini_sids.push(sid);
                sid = self.fat[sid as usize];
                i += 1;
            }
            self.mini_sids = mini_sids;
            self.num_sectors_in_mini_stream = num_sectors_in_mini_stream;
        }

        {
            let lock_sector = (0x7fffffffu32 >> sector_size_bits) - 1;
            if lock_sector < num_fat_items {
                if used[lock_sector as usize] != 0 {
                    return Err(s_false());
                }
                let f = self.fat[lock_sector as usize];
                if f == fat_id::END_OF_CHAIN {
                    used[lock_sector as usize] = K_USED_CHAIN_TO;
                } else if f != fat_id::FREE {
                    return Err(s_false());
                }
            }
            for i in 0..num_fat_items as usize {
                let mut f = self.fat[i];
                let u = !(used[i] as u32);
                if f < fat_id::MAX_VALUE + 1 {
                    f = fat_id::END_OF_CHAIN;
                }
                if f != u {
                    return Err(s_false());
                }
            }
        }

        for t in 0..self.items.len() {
            self.check_item(t)?;
        }

        self.add_nodes()?;

        {
            let ss = sect_size as u64;
            if file_size < self.phy_size
                && file_size > self.phy_size - ss
                && file_size >= self.phy_size_unaligned
                && self.phy_size_unaligned > self.phy_size - ss
            {
                self.phy_size = self.phy_size_unaligned;
            }
        }

        let mut is_msi = false;
        for r in &self.refs {
            let item = &self.items[r.did as usize];
            if item.is_dir() {
                continue;
            }
            if item.are_msi_chars() {
                is_msi = true;
                break;
            }
        }

        if is_msi {
            let mut num_cabs = 0;
            for (i, r) in self.refs.iter().enumerate() {
                let item = &self.items[r.did as usize];
                if item.is_dir() {
                    continue;
                }
                let name = msi_name_to_file_name(&item.name);
                let u: Vec<u16> = name.encode_utf16().collect();
                let ends_ci = |suffix: &str| {
                    let sl = suffix.len();
                    u.len() >= sl
                        && u[u.len() - sl..].iter().zip(suffix.bytes()).all(|(&a, b)| a < 0x80 && (a as u8).eq_ignore_ascii_case(&b))
                };
                if ends_ci(".cab") || ends_ci("exe") {
                    num_cabs += 1;
                    if num_cabs > 1 {
                        self.main_subfile = -1;
                        break;
                    }
                    self.main_subfile = i as i32;
                }
            }
        }

        if is_msi {
            self.type_ = ArcType::Msi;
        }
        if self.type_ != ArcType::Aaf {
            for r in &self.refs {
                let item = &self.items[r.did as usize];
                if item.is_dir() {
                    continue;
                }
                let name = &item.name;
                if is_msi {
                    if name[..K_SEQUENCE_MSP.len()] == K_SEQUENCE_MSP {
                        self.type_ = ArcType::Msp;
                        break;
                    }
                    if name[..K_SEQUENCE_MSM.len()] == K_SEQUENCE_MSM {
                        self.type_ = ArcType::Msm;
                        break;
                    }
                } else {
                    if are_equal_names(name, "WordDocument") {
                        self.type_ = ArcType::Doc;
                        break;
                    }
                    if are_equal_names(name, "PowerPoint Document") {
                        self.type_ = ArcType::Ppt;
                        break;
                    }
                    if are_equal_names(name, "Workbook") {
                        self.type_ = ArcType::Xls;
                        break;
                    }
                }
            }
        }

        self.headers_error = false;
        Ok(())
    }

    fn is_not_arc_type(&self) -> bool {
        self.type_ != ArcType::Msi && self.type_ != ArcType::Msp && self.type_ != ArcType::Msm
    }
}

/// CClusterInStream: a stream stored in a chain of big sectors.
struct ClusterInStream {
    stream: InStreamRef,
    block_size_log: u32,
    size: u64,
    /// physical cluster numbers (sid + 1)
    vector: Vec<u32>,
}

impl InStream for ClusterInStream {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if pos >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let bs = 1u64 << self.block_size_log;
        let block = (pos >> self.block_size_log) as usize;
        let offset = pos & (bs - 1);
        let mut len = (bs - offset).min(self.size - pos);
        // merge physically consecutive clusters into one read
        let mut b = block;
        while (len as usize) < buf.len() && b + 1 < self.vector.len() && self.vector[b + 1] == self.vector[b].wrapping_add(1) {
            b += 1;
            len = (len + bs).min(self.size - pos);
        }
        let n = (buf.len() as u64).min(len) as usize;
        let phy = ((self.vector[block] as u64) << self.block_size_log) + offset;
        self.stream.read_at(phy, &mut buf[..n])
    }
    fn size(&self) -> std::io::Result<u64> {
        Ok(self.size)
    }
}

/// NArchive::NCom::CHandler.
pub struct ComHandler {
    stream: Option<InStreamRef>,
    db: Database,
}

impl Default for ComHandler {
    fn default() -> Self {
        let mut db = Database::default();
        db.clear();
        ComHandler { stream: None, db }
    }
}

const K_PROPS: &[PropId] = &[PropId::Path, PropId::Size, PropId::PackSize, PropId::CTime, PropId::MTime];
const K_ARC_PROPS: &[PropId] = &[PropId::Extension, PropId::ClusterSize];

/// Result of GetStream for a stream item (`DataError` = S_FALSE).
enum ItemStream {
    Ok(InStreamRef),
    DataError,
}

impl ComHandler {
    pub fn new() -> Self {
        Self::default()
    }

    fn get_stream(&self, index: u32) -> Result<Option<ItemStream>> {
        let db = &self.db;
        let item_index = db.refs[index as usize].did;
        let item = &db.items[item_index as usize];
        if item.is_dir() {
            return Ok(None);
        }
        let stream = self.stream.as_ref().ok_or_else(e_fail)?;
        let is_large = item_index == 0 || is_large_stream(item.size);
        if !is_large {
            let mut size = item.size as u32 as usize;
            let mut buf = vec![0u8; size];
            let mut sid = item.sid;
            let mut dest = 0usize;
            while size != 0 {
                if sid >= db.mat_size {
                    return Ok(Some(ItemStream::DataError));
                }
                let sub_bits = db.sector_size_bits - K_MINI_SECTOR_SIZE_BITS;
                let fid = sid >> sub_bits;
                if fid >= db.num_sectors_in_mini_stream {
                    return Ok(Some(ItemStream::DataError));
                }
                let temp = ((sid & ((1u32 << sub_bits) - 1)) << K_MINI_SECTOR_SIZE_BITS) as u64;
                let offset = (((db.mini_sids[fid as usize] as u64) + 1) << db.sector_size_bits) + temp;
                let read_size = (1usize << K_MINI_SECTOR_SIZE_BITS).min(size);
                match stream.read_exact_at(offset, &mut buf[dest..dest + read_size]) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        return Ok(Some(ItemStream::DataError));
                    }
                    Err(e) => return Err(e.into()),
                }
                dest += read_size;
                sid = db.mat[sid as usize];
                size -= read_size;
            }
            if sid != fat_id::END_OF_CHAIN {
                return Ok(Some(ItemStream::DataError));
            }
            return Ok(Some(ItemStream::Ok(Arc::new(MemInStream::new(buf)))));
        }

        let bs_log = db.sector_size_bits;
        let cluster_size = 1u64 << bs_log;
        let num_clusters64 = (item.size + cluster_size - 1) >> bs_log;
        if num_clusters64 > db.fat_size as u64 {
            return Ok(Some(ItemStream::DataError));
        }
        let mut vector = Vec::with_capacity(num_clusters64 as usize);
        let mut sid = item.sid;
        let mut size = item.size;
        if size != 0 {
            loop {
                if sid >= db.fat_size {
                    return Ok(Some(ItemStream::DataError));
                }
                vector.push(sid + 1);
                sid = db.fat[sid as usize];
                if size <= cluster_size {
                    break;
                }
                size -= cluster_size;
            }
        }
        if sid != fat_id::END_OF_CHAIN {
            return Ok(Some(ItemStream::DataError));
        }
        Ok(Some(ItemStream::Ok(Arc::new(ClusterInStream { stream: stream.clone(), block_size_log: bs_log, size: item.size, vector }))))
    }
}

impl InArchive for ComHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        match self.db.open(&stream, cb) {
            Ok(()) => {
                self.stream = Some(stream);
                Ok(())
            }
            Err(e) => {
                // As in 7-Zip, the database keeps IsArc / HeadersError after a failed open, so
                // kpidErrorFlags can report "Headers Error" for a damaged compound file.
                let (is_arc, headers_error) = (self.db.is_arc, self.db.headers_error);
                self.close();
                self.db.is_arc = is_arc;
                self.db.headers_error = headers_error;
                Err(match e {
                    SzError::Headers(_) => SzError::NotArchive,
                    e => e,
                })
            }
        }
    }

    fn close(&mut self) {
        self.db.clear();
        self.stream = None;
    }

    fn num_items(&self) -> u32 {
        self.db.refs.len() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let r = self.db.refs.get(index as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
        let item = &self.db.items[r.did as usize];
        Ok(match prop {
            PropId::Path => PropValue::Str(self.db.get_item_path(index)),
            PropId::IsDir => PropValue::Bool(item.is_dir()),
            PropId::CTime => PropValue::Time(FileTime::new(item.ctime)),
            PropId::MTime => PropValue::Time(FileTime::new(item.mtime)),
            PropId::PackSize if !item.is_dir() => PropValue::U64(self.db.get_item_pack_size(item.size)),
            PropId::Size if !item.is_dir() => PropValue::U64(item.size),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        let db = &self.db;
        Ok(match prop {
            PropId::Extension => PropValue::Str(K_EXTENSIONS[db.type_ as usize].to_string()),
            PropId::PhySize => PropValue::U64(db.phy_size),
            PropId::ClusterSize => PropValue::U32(1u32 << db.sector_size_bits),
            PropId::MainSubfile if db.main_subfile >= 0 => PropValue::U32(db.main_subfile as u32),
            PropId::IsNotArcType if db.is_not_arc_type() => PropValue::Bool(true),
            PropId::ErrorFlags => {
                let mut v = 0;
                if !db.is_arc {
                    v |= sz_core::error::error_flags::IS_NOT_ARC;
                }
                if db.headers_error {
                    v |= sz_core::error::error_flags::HEADERS_ERROR;
                }
                PropValue::U32(v)
            }
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        K_PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        K_ARC_PROPS
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let all: Vec<u32>;
        let indices = match indices {
            Some(i) => i,
            None => {
                all = (0..self.db.refs.len() as u32).collect();
                &all
            }
        };
        if indices.is_empty() {
            return Ok(());
        }
        let mut total = 0u64;
        for &i in indices {
            let r = self.db.refs.get(i as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
            let item = &self.db.items[r.did as usize];
            if !item.is_dir() {
                total += item.size;
            }
        }
        cb.set_total(total);

        let ask_mode = if test { AskMode::Test } else { AskMode::Extract };
        let mut total_size = 0u64;
        let mut buf = vec![0u8; 1 << 17];
        for &index in indices {
            cb.set_completed(total_size)?;
            let item = &self.db.items[self.db.refs[index as usize].did as usize];
            let item_size = item.size;
            let mut out = cb.get_stream(index, ask_mode)?;
            if item.is_dir() {
                cb.prepare(index, ask_mode)?;
                drop(out);
                cb.set_operation_result(index, OpResult::Ok, false)?;
                continue;
            }
            let base = total_size;
            total_size += item_size;
            if !test && out.is_none() {
                continue;
            }
            cb.prepare(index, ask_mode)?;
            let mut res = OpResult::DataError;
            if let Some(ItemStream::Ok(s)) = self.get_stream(index)? {
                // CCopyCoderBase::Code without size limit
                let mut pos = 0u64;
                loop {
                    let n = s.read_at(pos, &mut buf)?;
                    if n == 0 {
                        break;
                    }
                    if let Some(w) = out.as_mut() {
                        w.write_all(&buf[..n])?;
                    }
                    pos += n as u64;
                    cb.set_completed(base + pos)?;
                }
                if pos == item_size {
                    res = OpResult::Ok;
                }
            }
            if let Some(w) = out.as_mut() {
                w.flush()?;
            }
            drop(out);
            cb.set_operation_result(index, res, false)?;
        }
        cb.set_completed(total_size)?;
        Ok(())
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        if index as usize >= self.db.refs.len() {
            return Err(SzError::InvalidArg("index".into()));
        }
        match self.get_stream(index)? {
            Some(ItemStream::Ok(s)) => Ok(Some(s)),
            Some(ItemStream::DataError) => Err(SzError::Data(String::new())),
            None => Ok(None),
        }
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(ComHandler::new())
}

/// REGISTER_ARC_I("Compound", "msi msp msm doc xls ppt aaf", NULL, 0xe5, kSignature, 0, 0, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "Compound",
        ext: "msi msp msm doc xls ppt aaf",
        add_ext: "",
        id: 0xe5,
        signatures: &[&K_SIGNATURE],
        signature_offset: 0,
        flags: 0,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(s: &str) -> [u8; 64] {
        let mut b = [0u8; 64];
        for (i, u) in s.encode_utf16().enumerate() {
            b[2 * i..2 * i + 2].copy_from_slice(&u.to_le_bytes());
        }
        b
    }

    #[test]
    fn msi_names() {
        let mut b = [0u8; 64];
        b[..K_SEQUENCE_MSM.len()].copy_from_slice(&K_SEQUENCE_MSM);
        assert_eq!(msi_name_to_file_name(&b), "MergeModule.CABinet");
        let mut b = [0u8; 64];
        b[..K_SEQUENCE_MSP.len()].copy_from_slice(&K_SEQUENCE_MSP);
        assert_eq!(msi_name_to_file_name(&b), "!MsiPatchMetadata"); // 7-Zip comment says "[!]MsiPatchSequence"
        assert_eq!(msi_name_to_file_name(&enc("\u{5}SummaryInformation")), "[5]SummaryInformation");
        assert!(are_equal_names(&enc("Workbook"), "Workbook"));
        assert!(!are_equal_names(&enc("Workbook2"), "Workbook"));
    }
}
