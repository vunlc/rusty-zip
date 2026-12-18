//! Port of 7z2606-src/CPP/7zip/Archive/HfsHandler.cpp (CDatabase, CHandler).

use super::decmpfs::{methods_mask_to_prop, CompressHeader, DecmpfsDecoder};
use std::sync::Arc;
use sz_core::error::error_flags;
use sz_core::registry::IsArcResult;
use sz_core::stream::{InStream, InStreamReader};
use sz_core::time::{local_offset_secs, prec};
use sz_core::{
    AskMode, ExtractCallback, FileTime, InArchive, InStreamRef, OpResult, OpenCallback, PropId, PropValue, Result,
    SzError,
};

#[inline]
fn get16(p: &[u8], off: usize) -> u32 {
    u16::from_be_bytes([p[off], p[off + 1]]) as u32
}
#[inline]
fn get32(p: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(p[off..off + 4].try_into().unwrap())
}
#[inline]
fn get64(p: &[u8], off: usize) -> u64 {
    u64::from_be_bytes(p[off..off + 8].try_into().unwrap())
}
#[inline]
fn get_ui16(p: &[u8], off: usize) -> u32 {
    u16::from_le_bytes([p[off], p[off + 1]]) as u32
}
#[inline]
fn get_ui32(p: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(p[off..off + 4].try_into().unwrap())
}

/// kResFileName.
const RES_FILE_NAME: &str = "rsrc";

#[derive(Clone, Copy, Debug, Default)]
struct Extent {
    pos: u32,
    num_blocks: u32,
}

#[derive(Clone, Debug, Default)]
struct IdExtents {
    id: u32,
    start_block: u32,
    extents: Vec<Extent>,
}

#[derive(Clone, Debug, Default)]
struct Fork {
    size: u64,
    num_blocks: u32,
    extents: Vec<Extent>,
}

const NUM_FIXED_EXTENTS: usize = 8;
const FORK_REC_SIZE: usize = 16 + NUM_FIXED_EXTENTS * 8;

impl Fork {
    fn parse(&mut self, p: &[u8]) {
        self.extents.clear();
        self.size = get64(p, 0);
        self.num_blocks = get32(p, 12);
        for i in 0..NUM_FIXED_EXTENTS {
            let o = 16 + i * 8;
            let e = Extent { pos: get32(p, o), num_blocks: get32(p, o + 4) };
            if e.num_blocks != 0 {
                self.extents.push(e);
            }
        }
    }
    fn is_empty(&self) -> bool {
        self.size == 0 && self.num_blocks == 0 && self.extents.is_empty()
    }
    fn calc_num_blocks_from_extents(&self) -> u32 {
        self.extents.iter().fold(0u32, |a, e| a.wrapping_add(e.num_blocks))
    }
    fn check_num_blocks(&self) -> bool {
        let mut num = self.num_blocks;
        for e in &self.extents {
            if num < e.num_blocks {
                return false;
            }
            num -= e.num_blocks;
        }
        num == 0
    }
    fn check_size_with_num_blocks(&self, block_size_log: u32) -> bool {
        self.size <= (self.num_blocks as u64) << block_size_log
    }
    fn is_ok(&self, block_size_log: u32) -> bool {
        self.check_num_blocks() && self.check_size_with_num_blocks(block_size_log)
    }
    fn upgrade(&mut self, items: &[IdExtents], id: u32) -> bool {
        let Some(index) = find_in_id_extents(items, id) else { return true };
        let item = &items[index];
        if self.calc_num_blocks_from_extents() != item.start_block {
            return false;
        }
        self.extents.extend_from_slice(&item.extents);
        true
    }
    fn upgrade_and_test(&mut self, items: &[IdExtents], id: u32, block_size_log: u32) -> bool {
        if !self.upgrade(items, id) {
            return false;
        }
        self.is_ok(block_size_log)
    }
}

/// Find_in_IdExtents (binary search; the overflow-extents B-tree is ordered by id).
fn find_in_id_extents(items: &[IdExtents], id: u32) -> Option<usize> {
    let (mut left, mut right) = (0usize, items.len());
    while left != right {
        let mid = (left + right) / 2;
        let v = items[mid].id;
        if id == v {
            return Some(mid);
        }
        if id < v {
            right = mid;
        } else {
            left = mid + 1;
        }
    }
    None
}

#[derive(Clone, Copy, Debug, Default)]
struct VolHeader {
    block_size_log: u32,
    num_files: u32,
    num_folders: u32,
    num_blocks: u32,
    num_free_blocks: u32,
    is_hfsx_ver5: bool,
    ctime: u32,
    mtime: u32,
}

impl VolHeader {
    fn phy_size(&self) -> u64 {
        (self.num_blocks as u64) << self.block_size_log
    }
    fn free_size(&self) -> u64 {
        (self.num_free_blocks as u64) << self.block_size_log
    }
}

/// HfsTimeToFileTime.
fn hfs_time_to_ticks(t: u32) -> u64 {
    (3600u64 * 24 * (365 * 303 + 24 * 3) + t as u64) * 10_000_000
}

fn hfs_time_to_prop(t: u32) -> PropValue {
    if t == 0 {
        return PropValue::Empty;
    }
    PropValue::Time(FileTime::with_prec(hfs_time_to_ticks(t), prec::BASE))
}

const RECORD_TYPE_FOLDER: u16 = 1;
const RECORD_TYPE_FILE: u16 = 2;

#[derive(Clone, Debug, Default)]
struct Item {
    name: String,
    parent_id: u32,
    typ: u16,
    file_mode: u16,
    id: u32,
    ctime: u32,
    mtime: u32,
    attr_mtime: u32,
    atime: u32,
    data_fork: Fork,
    resource_fork: Fork,
    decmpfs_attr_index: Option<usize>,
    compress_header: CompressHeader,
}

impl Item {
    fn is_dir(&self) -> bool {
        self.typ == RECORD_TYPE_FOLDER
    }
}

#[derive(Clone, Debug, Default)]
struct Attr {
    id: u32,
    fork_defined: bool,
    data: Vec<u8>,
    fork: Fork,
    name: String,
}

impl Attr {
    fn size(&self) -> u64 {
        if self.fork_defined { self.fork.size } else { self.data.len() as u64 }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AttrRef {
    Item,
    Resource,
    Attr(usize),
}

#[derive(Clone, Copy, Debug)]
struct Ref {
    item_index: usize,
    attr: AttrRef,
    parent: i32,
}

impl Ref {
    fn is_resource(&self) -> bool {
        self.attr == AttrRef::Resource
    }
    fn is_alt_stream(&self) -> bool {
        self.attr != AttrRef::Item
    }
    fn is_item(&self) -> bool {
        self.attr == AttrRef::Item
    }
}

const HFS_ID_CATALOG_FILE: u32 = 4;
const HFS_ID_ATTRIBUTES_FILE: u32 = 8;

/// Internal S_FALSE.
enum OpenErr {
    False,
    Fatal(SzError),
}
impl From<SzError> for OpenErr {
    fn from(e: SzError) -> Self {
        OpenErr::Fatal(e)
    }
}
impl From<std::io::Error> for OpenErr {
    fn from(e: std::io::Error) -> Self {
        match e.kind() {
            std::io::ErrorKind::UnexpectedEof => OpenErr::False,
            _ => OpenErr::Fatal(e.into()),
        }
    }
}
type OResult<T> = std::result::Result<T, OpenErr>;

const NODE_DESCRIPTOR_SIZE: usize = 14;

struct NodeDescriptor {
    f_link: u32,
    kind: u8,
    num_records: usize,
}

impl NodeDescriptor {
    fn parse(p: &[u8], node_size_log: u32) -> Option<Self> {
        let f_link = get32(p, 0);
        let kind = p[8];
        let num_records = get16(p, 10) as usize;
        let node_size = 1usize << node_size_log;
        if NODE_DESCRIPTOR_SIZE + (num_records + 1) * 2 > node_size {
            return None;
        }
        let limit = node_size - (num_records + 1) * 2;
        let mut q = node_size - 2;
        for _ in 0..num_records {
            let offs = get16(p, q) as usize;
            q -= 2;
            let offs_next = get16(p, q) as usize;
            if offs < NODE_DESCRIPTOR_SIZE || offs >= offs_next || offs_next > limit {
                return None;
            }
        }
        Some(NodeDescriptor { f_link, kind, num_records })
    }
}

struct HeaderRec {
    first_leaf_node: u32,
    node_size_log: u32,
    total_nodes: u32,
}

impl HeaderRec {
    fn parse2(buf: &[u8]) -> OResult<Self> {
        if buf.len() < NODE_DESCRIPTOR_SIZE + 0x2A + 16 * 4 {
            return Err(OpenErr::False);
        }
        let p = &buf[NODE_DESCRIPTOR_SIZE..];
        let first_leaf_node = get32(p, 0xA);
        let node_size = get16(p, 0x12);
        let mut i = 9u32;
        while (1u32 << i) != node_size {
            if i == 16 {
                return Err(OpenErr::False);
            }
            i += 1;
        }
        let total_nodes = get32(p, 0x16);
        if ((buf.len() as u64) >> i) < total_nodes as u64 {
            return Err(OpenErr::False);
        }
        Ok(HeaderRec { first_leaf_node, node_size_log: i, total_nodes })
    }
}

const NODE_TYPE_LEAF: u8 = 0xFF;
const EXTENT_FORK_TYPE_DATA: u8 = 0;
const EXTENT_FORK_TYPE_RESOURCE: u8 = 0xFF;

const ATTR_RECORD_TYPE_INLINE: u32 = 0x10;
const ATTR_RECORD_TYPE_FORK: u32 = 0x20;

pub(crate) const HEADER_PAD_SIZE: usize = 1 << 10;
const MAIN_HEADER_SIZE: usize = 512;
const HFS_HEADER_SIZE: usize = HEADER_PAD_SIZE + MAIN_HEADER_SIZE;

const SIG_LE16_HFS_BD: u32 = b'B' as u32 + ((b'D' as u32) << 8);
const SIG_LE16_HPLUS: u32 = b'H' as u32 + ((b'+' as u32) << 8);
const SIG_LE32_HFSP_VER4: u32 = b'H' as u32 + ((b'+' as u32) << 8) + (4 << 24);
const SIG_LE32_HFSX_VER5: u32 = b'H' as u32 + ((b'X' as u32) << 8) + (5 << 24);

/// IsArc_HFS.
pub fn is_arc_hfs(p: &[u8]) -> IsArcResult {
    if p.len() < HFS_HEADER_SIZE {
        return IsArcResult::NeedMoreInput;
    }
    let p = &p[HEADER_PAD_SIZE..];
    let sig = get_ui32(p, 0);
    if sig != SIG_LE32_HFSP_VER4
        && sig != SIG_LE32_HFSX_VER5
        && ((sig & 0xFFFF) != SIG_LE16_HFS_BD || get_ui16(p, 0x7c) != SIG_LE16_HPLUS)
    {
        return IsArcResult::No;
    }
    IsArcResult::Yes
}

/// LoadName: UTF-16BE name up to the first NUL.
fn load_name(data: &[u8], len: usize) -> String {
    let units = (0..len).map(|i| get16(data, i * 2) as u16).take_while(|&c| c != 0);
    char::decode_utf16(units).map(|r| r.unwrap_or('\u{FFFD}')).collect()
}

fn is_name_equal_to(data: &[u8], name: &str) -> bool {
    name.bytes().enumerate().all(|(i, c)| get16(data, i * 2) == c as u32)
}

/// CDatabase.
#[derive(Default)]
struct Database {
    refs: Vec<Ref>,
    items: Vec<Item>,
    attrs: Vec<Attr>,
    header: VolHeader,
    headers_error: bool,
    unsupported_feature: bool,
    there_are_alt_streams: bool,
    methods_mask: u32,
    spec_offset: u64,
    phy_size2: u64,
    arc_file_size: u64,
}

fn find_item_index(items: &[(u32, usize)], id: u32) -> i32 {
    let (mut left, mut right) = (0usize, items.len());
    while left != right {
        let mid = (left + right) / 2;
        let v = items[mid].0;
        if id == v {
            return items[mid].1 as i32;
        }
        if id < v {
            right = mid;
        } else {
            left = mid + 1;
        }
    }
    -1
}

impl Database {
    fn clear(&mut self) {
        *self = Database::default();
    }

    fn unpack_size_of_ref(&self, r: &Ref) -> u64 {
        if let AttrRef::Attr(a) = r.attr {
            return self.attrs[a].size();
        }
        let item = &self.items[r.item_index];
        if r.is_resource() {
            return item.resource_fork.size;
        }
        if item.is_dir() {
            0
        } else if item.compress_header.is_correct {
            item.compress_header.unpack_size
        } else {
            item.data_fork.size
        }
    }

    fn ref_name(&self, r: &Ref) -> &str {
        match r.attr {
            AttrRef::Resource => RES_FILE_NAME,
            AttrRef::Attr(a) => &self.attrs[a].name,
            AttrRef::Item => &self.items[r.item_index].name,
        }
    }

    /// GetItemPath.
    fn item_path(&self, index: usize) -> String {
        const NUM_LEVELS_MAX: usize = 1 << 10;
        let mut comps: Vec<(&str, char)> = Vec::new();
        let mut cur = index;
        for _ in 0..NUM_LEVELS_MAX {
            let r = &self.refs[cur];
            let delim = if r.is_item() { '/' } else { ':' };
            comps.push((self.ref_name(r), delim));
            if r.parent < 0 {
                break;
            }
            cur = r.parent as usize;
        }
        let mut s = String::new();
        for (k, (name, _)) in comps.iter().enumerate().rev() {
            if k + 1 != comps.len() {
                s.push(comps[k].1);
            }
            // 18.06
            s.extend(name.chars().map(|c| if c == '/' { '_' } else { c }));
        }
        s
    }

    /// ReadFile: reads all blocks of the fork.
    fn read_file(&self, fork: &Fork, stream: &dyn InStream) -> OResult<Vec<u8>> {
        let h = &self.header;
        if fork.num_blocks >= h.num_blocks {
            return Err(OpenErr::False);
        }
        if (self.arc_file_size.wrapping_sub(self.spec_offset) >> h.block_size_log) + 1 < fork.num_blocks as u64 {
            return Err(OpenErr::False);
        }
        let total = (fork.num_blocks as usize) << h.block_size_log;
        let mut buf = vec![0u8; total];
        let mut cur_block: u32 = 0;
        for e in &fork.extents {
            if cur_block >= fork.num_blocks {
                return Err(OpenErr::False);
            }
            if e.pos > h.num_blocks || e.num_blocks > fork.num_blocks - cur_block || e.num_blocks > h.num_blocks - e.pos {
                return Err(OpenErr::False);
            }
            let start = (cur_block as usize) << h.block_size_log;
            let len = (e.num_blocks as usize) << h.block_size_log;
            stream.read_exact_at(self.spec_offset + ((e.pos as u64) << h.block_size_log), &mut buf[start..start + len])?;
            cur_block += e.num_blocks;
        }
        Ok(buf)
    }

    /// LoadExtentFile.
    fn load_extent_file(&self, fork: &Fork, stream: &dyn InStream, overflow: &mut [Vec<IdExtents>; 2]) -> OResult<()> {
        if fork.num_blocks == 0 {
            return Ok(());
        }
        let buf = self.read_file(fork, stream)?;
        let hr = HeaderRec::parse2(&buf)?;
        let mut node = hr.first_leaf_node;
        if node == 0 {
            return Ok(());
        }
        if hr.total_nodes == 0 {
            return Err(OpenErr::False);
        }
        let mut used = vec![false; hr.total_nodes as usize];
        let node_size = 1usize << hr.node_size_log;
        while node != 0 {
            if node >= hr.total_nodes || used[node as usize] {
                return Err(OpenErr::False);
            }
            used[node as usize] = true;
            let node_offset = (node as usize) << hr.node_size_log;
            let np = &buf[node_offset..node_offset + node_size];
            let desc = NodeDescriptor::parse(np, hr.node_size_log).ok_or(OpenErr::False)?;
            if desc.kind != NODE_TYPE_LEAF {
                return Err(OpenErr::False);
            }
            let mut end_block: u32 = 0;
            for i in 0..desc.num_records {
                let rp = node_size - i * 2;
                let offs = get16(np, rp - 2) as usize;
                let rec_size = get16(np, rp - 4) as usize - offs;
                const KEY_LEN: usize = 10;
                if rec_size != 2 + KEY_LEN + NUM_FIXED_EXTENTS * 8 {
                    return Err(OpenErr::False);
                }
                let r = &np[offs..];
                if get16(r, 0) as usize != KEY_LEN {
                    return Err(OpenErr::False);
                }
                let fork_type = r[2];
                let fork_type_index = match fork_type {
                    EXTENT_FORK_TYPE_DATA => 0,
                    EXTENT_FORK_TYPE_RESOURCE => 1,
                    _ => continue,
                };
                let ov = &mut overflow[fork_type_index];
                let id = get32(r, 4);
                let start_block = get32(r, 8);
                let r = &r[2 + KEY_LEN..];
                let mut need_new = true;
                if let Some(e) = ov.last() {
                    if e.id == id {
                        if end_block != start_block {
                            return Err(OpenErr::False);
                        }
                        need_new = false;
                    }
                }
                if need_new {
                    ov.push(IdExtents { id, start_block, extents: Vec::new() });
                    end_block = start_block;
                }
                let e = ov.last_mut().unwrap();
                for k in 0..NUM_FIXED_EXTENTS {
                    let ee = Extent { pos: get32(r, k * 8), num_blocks: get32(r, k * 8 + 4) };
                    if ee.num_blocks != 0 {
                        e.extents.push(ee);
                        end_block = end_block.wrapping_add(ee.num_blocks);
                    }
                }
            }
            node = desc.f_link;
        }
        Ok(())
    }

    /// LoadAttrs.
    fn load_attrs(&mut self, fork: &Fork, stream: &dyn InStream, cb: &dyn OpenCallback) -> OResult<()> {
        if fork.num_blocks == 0 {
            return Ok(());
        }
        let buf = self.read_file(fork, stream)?;
        let hr = HeaderRec::parse2(&buf)?;
        let mut node = hr.first_leaf_node;
        if node == 0 {
            return Ok(());
        }
        if hr.total_nodes == 0 {
            return Err(OpenErr::False);
        }
        let mut used = vec![false; hr.total_nodes as usize];
        let node_size = 1usize << hr.node_size_log;
        while node != 0 {
            if node >= hr.total_nodes || used[node as usize] {
                return Err(OpenErr::False);
            }
            used[node as usize] = true;
            let node_offset = (node as usize) << hr.node_size_log;
            let np = &buf[node_offset..node_offset + node_size];
            let desc = NodeDescriptor::parse(np, hr.node_size_log).ok_or(OpenErr::False)?;
            if desc.kind != NODE_TYPE_LEAF {
                return Err(OpenErr::False);
            }
            for i in 0..desc.num_records {
                let rp = node_size - i * 2;
                let offs = get16(np, rp - 2) as usize;
                let mut rec_size = get16(np, rp - 4) as usize - offs;
                const HEAD_SIZE: usize = 14;
                if rec_size < HEAD_SIZE {
                    return Err(OpenErr::False);
                }
                let mut r = &np[offs..offs + rec_size];
                let key_len = get16(r, 0) as usize;
                let file_id = get32(r, 4);
                let start_block = get32(r, 8);
                if start_block != 0 {
                    // that case is still unsupported
                    self.unsupported_feature = true;
                    continue;
                }
                let name_len = get16(r, 12) as usize;
                if key_len + 2 > rec_size || key_len != HEAD_SIZE - 2 + name_len * 2 {
                    return Err(OpenErr::False);
                }
                r = &r[HEAD_SIZE..];
                rec_size -= HEAD_SIZE;
                let name = &r[..name_len * 2];
                r = &r[name_len * 2..];
                rec_size -= name_len * 2;
                if rec_size < 4 {
                    return Err(OpenErr::False);
                }
                let record_type = get32(r, 0);
                if (self.attrs.len() & 0xFFF) == 0 {
                    cb.set_completed(0)?;
                }
                if self.attrs.len() >= (1usize << 31) {
                    return Err(OpenErr::False);
                }
                let mut attr = Attr { id: file_id, name: load_name(name, name_len), ..Default::default() };
                if record_type == ATTR_RECORD_TYPE_FORK {
                    if rec_size != 8 + FORK_REC_SIZE {
                        return Err(OpenErr::False);
                    }
                    if get32(r, 4) != 0 {
                        return Err(OpenErr::False);
                    }
                    attr.fork.parse(&r[8..]);
                    attr.fork_defined = true;
                    self.attrs.push(attr);
                    continue;
                } else if record_type != ATTR_RECORD_TYPE_INLINE {
                    self.unsupported_feature = true;
                    self.attrs.push(attr);
                    continue;
                }
                const RECORD_HEADER_SIZE: usize = 16;
                if rec_size < RECORD_HEADER_SIZE {
                    return Err(OpenErr::False);
                }
                if get32(r, 4) != 0 || get32(r, 8) != 0 {
                    return Err(OpenErr::False);
                }
                let data_size = get32(r, 12) as usize;
                r = &r[RECORD_HEADER_SIZE..];
                rec_size -= RECORD_HEADER_SIZE;
                if rec_size < data_size {
                    return Err(OpenErr::False);
                }
                attr.data = r[..data_size].to_vec();
                self.attrs.push(attr);
            }
            node = desc.f_link;
        }
        Ok(())
    }

    /// Parse_decmpgfs.
    fn parse_decmpfs(&mut self, attr_index: usize, item_index: usize, skip: &mut bool) -> bool {
        *skip = false;
        let item = &mut self.items[item_index];
        if item.compress_header.is_correct || !item.data_fork.is_empty() {
            return false;
        }
        item.compress_header.parse(&self.attrs[attr_index].data);
        if item.compress_header.is_correct {
            item.decmpfs_attr_index = Some(attr_index);
            *skip = true;
            if item.compress_header.method < 32 {
                self.methods_mask |= 1u32 << item.compress_header.method;
            }
        }
        true
    }

    /// LoadCatalog.
    fn load_catalog(
        &mut self,
        fork: &Fork,
        overflow: &[Vec<IdExtents>; 2],
        stream: &dyn InStream,
        cb: &dyn OpenCallback,
    ) -> OResult<()> {
        let buf = self.read_file(fork, stream)?;
        let hr = HeaderRec::parse2(&buf)?;
        let mut id_to_index: Vec<(u32, usize)> = Vec::new();
        const BASIC_REC_SIZE: usize = 0x58;
        const MIN_REC_SIZE: usize = BASIC_REC_SIZE + 10;
        let reserve = (self.header.num_folders as usize) + 1 + self.header.num_files as usize;
        if (reserve as u64) * (MIN_REC_SIZE as u64) < buf.len() as u64 {
            self.items.reserve(reserve);
            self.refs.reserve(reserve);
            id_to_index.reserve(reserve);
        }
        let mut used = vec![false; hr.total_nodes as usize];
        let node_size = 1usize << hr.node_size_log;
        let bsl = self.header.block_size_log;
        let mut node = hr.first_leaf_node;
        let mut num_files: u32 = 0;
        let mut num_folders: u32 = 0;
        while node != 0 {
            if node >= hr.total_nodes || used[node as usize] {
                return Err(OpenErr::False);
            }
            used[node as usize] = true;
            let node_offset = (node as usize) << hr.node_size_log;
            let np = &buf[node_offset..node_offset + node_size];
            let desc = NodeDescriptor::parse(np, hr.node_size_log).ok_or(OpenErr::False)?;
            if desc.kind != NODE_TYPE_LEAF {
                return Err(OpenErr::False);
            }
            for i in 0..desc.num_records {
                let rp = node_size - i * 2;
                let offs = get16(np, rp - 2) as usize;
                let mut rec_size = get16(np, rp - 4) as usize - offs;
                if rec_size < 6 {
                    return Err(OpenErr::False);
                }
                let rec = &np[offs..offs + rec_size];
                let mut key_len = get16(rec, 0) as usize;
                let parent_id = get32(rec, 2);
                if key_len < 6 || (key_len & 1) != 0 || key_len + 2 > rec_size {
                    return Err(OpenErr::False);
                }
                let mut pos = 6usize;
                rec_size -= 6;
                key_len -= 6;
                let name_len = get16(rec, pos) as usize;
                if name_len * 2 != key_len {
                    return Err(OpenErr::False);
                }
                pos += 2;
                rec_size -= 2;
                let name_pos = pos;
                pos += name_len * 2;
                rec_size -= name_len * 2;
                if rec_size < 2 {
                    return Err(OpenErr::False);
                }
                let r = &rec[pos..];
                let typ = get16(r, 0) as u16;
                if typ != RECORD_TYPE_FOLDER && typ != RECORD_TYPE_FILE {
                    continue;
                }
                if rec_size < BASIC_REC_SIZE {
                    return Err(OpenErr::False);
                }
                let mut item = Item { parent_id, typ, id: get32(r, 8), ..Default::default() };
                {
                    let name = &rec[name_pos..];
                    item.name = load_name(name, name_len);
                    if item.name.chars().count() <= 1 {
                        if item.name.is_empty()
                            && name_len == 21
                            && get_ui32(name, 0) == 0
                            && get_ui32(name, 4) == 0
                            && is_name_equal_to(&name[8..], "HFS+ Private Data")
                        {
                            // it's folder for "Hard Links" files
                            item.name = "[HFS+ Private Data]".to_string();
                        }
                        // Some dmg files have ' ' folder item.
                        if item.name.is_empty() || item.name.starts_with(' ') {
                            item.name = "[]".to_string();
                        }
                    }
                }
                item.ctime = get32(r, 0xC);
                item.mtime = get32(r, 0x10);
                item.attr_mtime = get32(r, 0x14);
                item.atime = get32(r, 0x18);
                item.file_mode = get16(r, 0x2A) as u16;
                id_to_index.push((item.id, self.items.len()));

                rec_size -= BASIC_REC_SIZE;
                let r = &r[BASIC_REC_SIZE..];
                if item.is_dir() {
                    num_folders += 1;
                    if rec_size != 0 {
                        return Err(OpenErr::False);
                    }
                } else {
                    num_files += 1;
                    if rec_size != FORK_REC_SIZE * 2 {
                        return Err(OpenErr::False);
                    }
                    item.data_fork.parse(r);
                    if !item.data_fork.upgrade_and_test(&overflow[0], item.id, bsl) {
                        self.headers_error = true;
                    }
                    item.resource_fork.parse(&r[FORK_REC_SIZE..]);
                    if !item.resource_fork.is_empty()
                        && !item.resource_fork.upgrade_and_test(&overflow[1], item.id, bsl)
                    {
                        self.headers_error = true;
                    }
                }
                self.items.push(item);
                if (self.items.len() & 0xFFF) == 0 {
                    cb.set_completed(self.items.len() as u64)?;
                }
            }
            node = desc.f_link;
        }

        if self.header.num_files != num_files || self.header.num_folders.wrapping_add(1) != num_folders {
            self.headers_error = true;
        }

        id_to_index.sort_unstable();
        if id_to_index.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err(OpenErr::False);
        }

        let mut skip_attr = vec![false; self.attrs.len()];
        for i in 0..self.attrs.len() {
            let item_index = find_item_index(&id_to_index, self.attrs[i].id);
            if item_index < 0 {
                self.headers_error = true;
                continue;
            }
            if self.attrs[i].name == "com.apple.decmpfs" {
                let mut skip = false;
                if !self.parse_decmpfs(i, item_index as usize, &mut skip) {
                    self.headers_error = true;
                }
                skip_attr[i] = skip;
            }
        }

        id_to_index.clear();
        id_to_index.reserve(self.items.len());
        for (i, item) in self.items.iter().enumerate() {
            id_to_index.push((item.id, self.refs.len()));
            self.refs.push(Ref { item_index: i, attr: AttrRef::Item, parent: -1 });
            // HFS_SHOW_ALT_STREAMS
            if item.resource_fork.is_empty() {
                continue;
            }
            if item.compress_header.is_supported && item.compress_header.is_method_resource() {
                continue;
            }
            self.there_are_alt_streams = true;
            let parent = (self.refs.len() - 1) as i32;
            self.refs.push(Ref { item_index: i, attr: AttrRef::Resource, parent });
        }
        id_to_index.sort_unstable();

        for i in 0..self.refs.len() {
            let r = self.refs[i];
            if r.is_resource() {
                continue;
            }
            let item = &self.items[r.item_index];
            let mut parent = find_item_index(&id_to_index, item.parent_id);
            if parent >= 0 && !self.items[self.refs[parent as usize].item_index].is_dir() {
                parent = -1;
                self.headers_error = true;
            }
            self.refs[i].parent = parent;
        }

        for (i, attr) in self.attrs.iter().enumerate() {
            if skip_attr[i] {
                continue;
            }
            let ref_index = find_item_index(&id_to_index, attr.id);
            if ref_index < 0 {
                self.headers_error = true;
                continue;
            }
            self.there_are_alt_streams = true;
            let item_index = self.refs[ref_index as usize].item_index;
            self.refs.push(Ref { item_index, attr: AttrRef::Attr(i), parent: ref_index });
        }
        Ok(())
    }

    /// Open2.
    fn open2(&mut self, stream: &dyn InStream, cb: &dyn OpenCallback) -> OResult<()> {
        self.clear();
        let mut buf = [0u8; HFS_HEADER_SIZE];
        stream.read_exact_at(0, &mut buf)?;

        if get_ui16(&buf, HEADER_PAD_SIZE) == SIG_LE16_HFS_BD {
            // old HFS MDB with embedded HFS+ volume
            let sig = get_ui16(&buf, 0);
            if sig != b'L' as u32 + ((b'K' as u32) << 8) && sig != 0 {
                return Err(OpenErr::False);
            }
            let p = &buf[HEADER_PAD_SIZE..];
            if get_ui16(p, 0x7c) != SIG_LE16_HPLUS {
                return Err(OpenErr::False);
            }
            let block_size = get32(p, 0x14);
            if block_size == 0 || (block_size & 0x1ff) != 0 {
                return Err(OpenErr::False);
            }
            let num_blocks = get16(p, 0x12);
            let sector_of_first_block = get16(p, 0x1c);
            let start_block = get16(p, 0x7c + 2);
            let block_count = get16(p, 0x7c + 4);
            self.spec_offset = (sector_of_first_block << 9) as u64;
            self.phy_size2 = self.spec_offset + num_blocks as u64 * block_size as u64;
            self.spec_offset += start_block as u64 * block_size as u64;
            let phy = self.spec_offset + block_count as u64 * block_size as u64;
            if self.phy_size2 < phy {
                self.phy_size2 = phy;
            }
            let tail = (1u64 << 10).max(block_size as u64);
            self.arc_file_size = stream.size()?;
            if self.arc_file_size > self.phy_size2 && self.arc_file_size - self.phy_size2 <= tail {
                self.phy_size2 = self.arc_file_size;
            }
            stream.read_exact_at(self.spec_offset, &mut buf)?;
        }

        let p = &buf[HEADER_PAD_SIZE..];
        let mut h = VolHeader::default();
        {
            let sig = get_ui32(p, 0);
            if sig != SIG_LE32_HFSP_VER4 {
                if sig != SIG_LE32_HFSX_VER5 {
                    return Err(OpenErr::False);
                }
                h.is_hfsx_ver5 = true;
            }
        }
        {
            let block_size = get32(p, 0x28);
            let mut i = 9u32;
            while (1u32 << i) != block_size {
                if i == 31 {
                    return Err(OpenErr::False);
                }
                i += 1;
            }
            h.block_size_log = i;
        }
        if buf[..HEADER_PAD_SIZE].iter().any(|&b| b != 0) {
            return Err(OpenErr::False);
        }
        h.ctime = get32(p, 0x10);
        h.mtime = get32(p, 0x14);
        h.num_files = get32(p, 0x20);
        h.num_folders = get32(p, 0x24);
        if h.num_folders > (1 << 29) || h.num_files > (1 << 30) {
            return Err(OpenErr::False);
        }
        self.arc_file_size = stream.size()?;
        cb.set_total(h.num_files as u64 + h.num_folders as u64 + 1);
        h.num_blocks = get32(p, 0x2C);
        h.num_free_blocks = get32(p, 0x30);
        self.header = h;

        let mut extents_fork = Fork::default();
        let mut catalog_fork = Fork::default();
        let mut attr_fork = Fork::default();
        extents_fork.parse(&p[0x70 + 0x50..]);
        catalog_fork.parse(&p[0x70 + 0x50 * 2..]);
        attr_fork.parse(&p[0x70 + 0x50 * 3..]);

        let mut overflow: [Vec<IdExtents>; 2] = [Vec::new(), Vec::new()];
        if !extents_fork.is_ok(h.block_size_log) {
            self.headers_error = true;
        } else {
            match self.load_extent_file(&extents_fork, stream, &mut overflow) {
                Ok(()) => {}
                Err(OpenErr::False) => self.headers_error = true,
                Err(e) => return Err(e),
            }
        }

        if !catalog_fork.upgrade_and_test(&overflow[0], HFS_ID_CATALOG_FILE, h.block_size_log) {
            return Err(OpenErr::False);
        }
        if !attr_fork.upgrade_and_test(&overflow[0], HFS_ID_ATTRIBUTES_FILE, h.block_size_log) {
            self.headers_error = true;
        } else if attr_fork.size != 0 {
            self.load_attrs(&attr_fork, stream, cb)?;
        }
        self.load_catalog(&catalog_fork, &overflow, stream, cb)?;
        Ok(())
    }
}

/// Random-access stream over a fork's extents (CExtentsStream).
struct ExtentsInStream {
    stream: InStreamRef,
    /// (virtual start, physical start); the last entry's virt is the total size.
    extents: Vec<(u64, u64)>,
}

impl InStream for ExtentsInStream {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let size = self.extents.last().map_or(0, |e| e.0);
        if pos >= size || buf.is_empty() {
            return Ok(0);
        }
        let i = match self.extents.binary_search_by(|e| e.0.cmp(&pos)) {
            Ok(i) => i,
            Err(i) => i - 1,
        };
        let (virt, phy) = self.extents[i];
        let end = self.extents[i + 1].0;
        let n = (buf.len() as u64).min(end - pos) as usize;
        self.stream.read_at(phy + (pos - virt), &mut buf[..n])
    }
    fn size(&self) -> std::io::Result<u64> {
        Ok(self.extents.last().map_or(0, |e| e.0))
    }
}

/// NArchive::NHfs::CHandler.
#[derive(Default)]
pub struct HfsHandler {
    db: Database,
    stream: Option<InStreamRef>,
}

const PROPS: &[PropId] = &[
    PropId::Path,
    PropId::IsDir,
    PropId::Size,
    PropId::PackSize,
    PropId::CTime,
    PropId::MTime,
    PropId::ATime,
    PropId::ChangeTime,
    PropId::PosixAttrib,
    PropId::IsAltStream,
    PropId::Method,
];

const ARC_PROPS: &[PropId] =
    &[PropId::Method, PropId::Characts, PropId::ClusterSize, PropId::FreeSpace, PropId::CTime, PropId::MTime];

/// Read buffer for extraction (the original uses 64 KiB; bigger sequential reads are faster
/// and give identical results).
const EXTRACT_BUF_SIZE: usize = 1 << 20;

impl HfsHandler {
    pub fn new() -> Self {
        Self::default()
    }

    /// GetForkStream.
    fn fork_stream(&self, fork: &Fork) -> Option<InStreamRef> {
        let db = &self.db;
        let bsl = db.header.block_size_log;
        if !fork.is_ok(bsl) {
            return None;
        }
        let stream = self.stream.clone()?;
        let mut rem = fork.size;
        let mut virt = 0u64;
        let mut extents = Vec::with_capacity(fork.extents.len() + 1);
        let n = fork.extents.len();
        for (i, e) in fork.extents.iter().enumerate() {
            if e.num_blocks == 0 {
                continue;
            }
            let mut cur = (e.num_blocks as u64) << bsl;
            if cur > rem {
                cur = rem;
                if i != n - 1 {
                    return None;
                }
            }
            if cur == 0 {
                continue;
            }
            extents.push((virt, db.spec_offset + ((e.pos as u64) << bsl)));
            virt += cur;
            rem -= cur;
        }
        if rem != 0 {
            return None;
        }
        extents.push((virt, 0));
        Some(Arc::new(ExtentsInStream { stream, extents }))
    }

    /// Reads a fork's extents (the `fork` branch of CHandler::Extract). Returns opRes.
    fn extract_fork(
        &self,
        fork: &Fork,
        out: &mut Option<Box<dyn std::io::Write + Send>>,
        buf: &mut Vec<u8>,
        base: u64,
        cb: &dyn ExtractCallback,
    ) -> Result<OpResult> {
        let db = &self.db;
        let bsl = db.header.block_size_log;
        if !fork.is_ok(bsl) {
            return Ok(OpResult::DataError);
        }
        let stream = self.stream.as_ref().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
        let mut op_res = OpResult::Ok;
        let mut pos: u64 = 0;
        let mut extent_index = 0;
        while extent_index < fork.extents.len() {
            if op_res != OpResult::Ok {
                break;
            }
            if fork.size == pos {
                break;
            }
            let e = fork.extents[extent_index];
            let mut phy = db.spec_offset + ((e.pos as u64) << bsl);
            let mut extent_rem = (e.num_blocks as u64) << bsl;
            while extent_rem != 0 {
                let rem = fork.size - pos;
                if rem == 0 {
                    // Here we check that there are no extra (empty) blocks in last extent.
                    if extent_rem >= (1u64 << bsl) {
                        op_res = OpResult::DataError;
                    }
                    break;
                }
                let cur = (EXTRACT_BUF_SIZE as u64).min(rem).min(extent_rem) as usize;
                if buf.len() < cur {
                    buf.resize(cur, 0);
                }
                let got = stream.read_full_at(phy, &mut buf[..cur])?;
                if got == 0 {
                    op_res = OpResult::DataError;
                    break;
                }
                if let Some(w) = out.as_mut() {
                    w.write_all(&buf[..got])?;
                }
                pos += got as u64;
                phy += got as u64;
                extent_rem -= got as u64;
                cb.set_completed(base + pos)?;
            }
            extent_index += 1;
        }
        if extent_index != fork.extents.len() || fork.size != pos {
            op_res = OpResult::DataError;
        }
        Ok(op_res)
    }
}

impl InArchive for HfsHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        match self.db.open2(stream.as_ref(), cb) {
            Ok(()) => {}
            Err(OpenErr::False) => {
                self.close();
                return Err(SzError::NotArchive);
            }
            Err(OpenErr::Fatal(e)) => {
                self.close();
                return Err(e);
            }
        }
        self.stream = Some(stream);
        Ok(())
    }

    fn close(&mut self) {
        self.stream = None;
        self.db.clear();
    }

    fn num_items(&self) -> u32 {
        self.db.refs.len() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let db = &self.db;
        let r = db.refs.get(index as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
        let item = &db.items[r.item_index];
        let bsl = db.header.block_size_log;
        Ok(match prop {
            PropId::Path => PropValue::Str(db.item_path(index as usize)),
            PropId::Name => PropValue::Str(db.ref_name(r).to_string()),
            PropId::PackSize => {
                let size = if let AttrRef::Attr(a) = r.attr {
                    db.attrs[a].size()
                } else if r.is_resource() {
                    (item.resource_fork.num_blocks as u64) << bsl
                } else if item.is_dir() {
                    return Ok(PropValue::Empty);
                } else if item.compress_header.is_correct {
                    if item.compress_header.is_method_resource() {
                        (item.resource_fork.num_blocks as u64) << bsl
                    } else if let Some(a) = item.decmpfs_attr_index {
                        (db.attrs[a].data.len() as u64).wrapping_sub(item.compress_header.data_pos as u64)
                    } else {
                        0
                    }
                } else {
                    (item.data_fork.num_blocks as u64) << bsl
                };
                PropValue::U64(size)
            }
            PropId::Size => {
                let size = if let AttrRef::Attr(a) = r.attr {
                    db.attrs[a].size()
                } else if r.is_resource() {
                    item.resource_fork.size
                } else if item.is_dir() {
                    return Ok(PropValue::Empty);
                } else if item.compress_header.is_correct {
                    item.compress_header.unpack_size
                } else {
                    item.data_fork.size
                };
                PropValue::U64(size)
            }
            PropId::IsDir => PropValue::Bool(r.is_item() && item.is_dir()),
            PropId::IsAltStream => PropValue::Bool(r.is_alt_stream()),
            PropId::CTime => hfs_time_to_prop(item.ctime),
            PropId::MTime => hfs_time_to_prop(item.mtime),
            PropId::ATime => hfs_time_to_prop(item.atime),
            PropId::ChangeTime => hfs_time_to_prop(item.attr_mtime),
            PropId::PosixAttrib => {
                if r.is_item() {
                    PropValue::U32(item.file_mode as u32)
                } else {
                    PropValue::Empty
                }
            }
            PropId::Method => {
                if r.is_item() {
                    item.compress_header.method_to_prop()
                } else {
                    PropValue::Empty
                }
            }
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        let db = &self.db;
        let h = &db.header;
        Ok(match prop {
            PropId::Extension => PropValue::Str(if h.is_hfsx_ver5 { "hfsx" } else { "hfs" }.into()),
            PropId::Method => PropValue::Str(if h.is_hfsx_ver5 { "HFSX" } else { "HFS+" }.into()),
            PropId::Characts => methods_mask_to_prop(db.methods_mask),
            PropId::PhySize => PropValue::U64((db.spec_offset + h.phy_size()).max(db.phy_size2)),
            PropId::ClusterSize => PropValue::U32(1u32 << h.block_size_log),
            PropId::FreeSpace => PropValue::U64(h.free_size()),
            PropId::MTime => hfs_time_to_prop(h.mtime),
            PropId::CTime => {
                if h.ctime != 0 {
                    // LocalFileTimeToFileTime (non-Windows MyWindows.cpp: bias of the current time)
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    let bias = -local_offset_secs(now);
                    let v = (hfs_time_to_ticks(h.ctime) as i64).wrapping_add(bias * 10_000_000) as u64;
                    PropValue::Time(FileTime::with_prec(v, prec::BASE))
                } else {
                    PropValue::Empty
                }
            }
            PropId::IsTree => PropValue::Bool(true),
            PropId::ErrorFlags => {
                let mut flags = 0;
                if db.headers_error {
                    flags |= error_flags::HEADERS_ERROR;
                }
                if db.unsupported_feature {
                    flags |= error_flags::UNSUPPORTED_FEATURE;
                }
                if flags != 0 { PropValue::U32(flags) } else { PropValue::Empty }
            }
            PropId::IsAltStream => PropValue::Bool(db.there_are_alt_streams),
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        ARC_PROPS
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let all: Vec<u32>;
        let indices: &[u32] = match indices {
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
            total = total.wrapping_add(self.db.unpack_size_of_ref(r));
        }
        cb.set_total(total);

        let mut buf: Vec<u8> = Vec::new();
        // there are hfs without adler in zlib.
        let mut decoder = DecmpfsDecoder::new(true);
        let mut current_total = 0u64;
        let mut current_item_size = 0u64;
        let mut i = 0usize;
        loop {
            current_total = current_total.wrapping_add(current_item_size);
            cb.set_completed(current_total)?;
            if i >= indices.len() {
                break;
            }
            let index = indices[i];
            i += 1;
            let r = self.db.refs[index as usize];
            let item = &self.db.items[r.item_index];
            current_item_size = self.db.unpack_size_of_ref(&r);
            let ask_mode = if test { AskMode::Test } else { AskMode::Extract };
            let mut out = cb.get_stream(index, ask_mode)?;
            if r.is_item() && item.is_dir() {
                cb.prepare(index, ask_mode)?;
                drop(out);
                cb.set_operation_result(index, OpResult::Ok, false)?;
                continue;
            }
            if !test && out.is_none() {
                continue;
            }
            cb.prepare(index, ask_mode)?;
            let mut op_res = OpResult::DataError;
            let mut fork: Option<&Fork> = None;
            if let AttrRef::Attr(a) = r.attr {
                let attr = &self.db.attrs[a];
                if attr.fork_defined && attr.data.is_empty() {
                    fork = Some(&attr.fork);
                } else {
                    op_res = OpResult::Ok;
                    if let Some(w) = out.as_mut() {
                        w.write_all(&attr.data)?;
                    }
                }
            } else if r.is_resource() {
                fork = Some(&item.resource_fork);
            } else if item.compress_header.is_supported {
                let mut fork_stream: Option<InStreamRef> = None;
                let mut fork_size = 0u64;
                let mut decmpfs_data: Option<&[u8]> = None;
                if item.compress_header.is_method_resource() {
                    fork_size = item.resource_fork.size;
                    fork_stream = self.fork_stream(&item.resource_fork);
                } else if let Some(a) = item.decmpfs_attr_index {
                    decmpfs_data = Some(&self.db.attrs[a].data);
                }
                if fork_stream.is_some() || decmpfs_data.is_some() {
                    let mut reader = fork_stream.map(|s| std::io::BufReader::with_capacity(1 << 17, InStreamReader::new(s)));
                    let fork_read: Option<&mut dyn std::io::Read> = reader.as_mut().map(|r| r as &mut dyn std::io::Read);
                    let w: Option<&mut dyn std::io::Write> = out.as_mut().map(|w| w as &mut dyn std::io::Write);
                    op_res = decoder.extract(
                        fork_read,
                        w,
                        fork_size,
                        &item.compress_header,
                        decmpfs_data,
                        current_total,
                        cb,
                    )?;
                }
            } else if item.compress_header.is_correct {
                op_res = OpResult::UnsupportedMethod;
            } else {
                fork = Some(&item.data_fork);
            }
            if let Some(f) = fork {
                op_res = self.extract_fork(f, &mut out, &mut buf, current_total, cb)?;
            }
            drop(out);
            cb.set_operation_result(index, op_res, false)?;
        }
        Ok(())
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        let db = &self.db;
        let Some(r) = db.refs.get(index as usize) else { return Ok(None) };
        let fork = if let AttrRef::Attr(a) = r.attr {
            let attr = &db.attrs[a];
            if !attr.fork_defined || !attr.data.is_empty() {
                return Ok(None);
            }
            &attr.fork
        } else {
            let item = &db.items[r.item_index];
            if r.is_resource() {
                &item.resource_fork
            } else if item.is_dir() || item.compress_header.is_correct {
                return Ok(None);
            } else {
                &item.data_fork
            }
        };
        Ok(self.fork_stream(fork))
    }
}
