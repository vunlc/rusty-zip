//! Port of 7z2606-src/CPP/7zip/Archive/ExtHandler.cpp (ext2 / ext3 / ext4 reader).
//!
//! Inodes are read from every block group, directories are parsed linearly (htree index blocks
//! look like empty dirents, as in 7-Zip), file data is read through extents (ext4) or the classic
//! direct / indirect block map (ext2/3). Small files with no blocks keep their data inline in
//! `i_block` (fast symlinks, inline data). Unreferenced inodes are shown under `[SYS]` /
//! `[UNKNOWN]` folders.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use sz_core::stream::MemInStream;
use sz_core::time::prec;
use sz_core::util::{get_u16, get_u32, get_u64};
use sz_core::{
    AskMode, ExtractCallback, FileTime, InArchive, InStream, InStreamRef, IsArcResult, OpResult, OpenCallback, PropId, PropSlot, PropValue,
    Result, SzError,
};

// ---------------------------------------------------------------------------------------------
// CRC-16 (LzhCrc16Update, poly 0xA001) for GDT checksums.

const fn make_crc16_table() -> [u16; 256] {
    let mut t = [0u16; 256];
    let mut i = 0;
    while i < 256 {
        let mut r = i as u32;
        let mut j = 0;
        while j < 8 {
            r = (r >> 1) ^ (0xA001 & 0u32.wrapping_sub(r & 1));
            j += 1;
        }
        t[i] = r as u16;
        i += 1;
    }
    t
}
static CRC16_TABLE: [u16; 256] = make_crc16_table();

fn crc16_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc = CRC16_TABLE[((crc ^ b as u32) & 0xFF) as usize] as u32 ^ (crc >> 8);
    }
    crc
}

const CRC16_INIT_VAL: u32 = 0xFFFF;

// ---------------------------------------------------------------------------------------------
// Constants and name tables.

const EXT4_GOOD_OLD_INODE_SIZE: u16 = 128;
const EXT_NODE_SIZE_MIN: u16 = 128;

const K_INODE_ROOT: u32 = 2;
const K_INODE_RESIZE: u32 = 7;
const K_INODE_GOOD_OLD_FIRST: u32 = 11;

const SYS_INODE_NAMES: [&str; 11] =
    ["0", "Bad", "Root", "UserQuota", "GroupQuota", "BootLoader", "Undelete", "Resize", "Journal", "Exclude", "Replica"];

const HOST_OS: [&str; 5] = ["Linux", "Hurd", "Masix", "FreeBSD", "Lites"];

const FEATURE_COMPAT_FLAGS: [Option<&str>; 10] = [
    Some("DIR_PREALLOC"),
    Some("IMAGIC_INODES"),
    Some("HAS_JOURNAL"),
    Some("EXT_ATTR"),
    Some("RESIZE_INODE"),
    Some("DIR_INDEX"),
    Some("LAZY_BG"),
    None,
    None,
    Some("SPARSE_SUPER2"),
];

const EXT4_FEATURE_INCOMPAT_FILETYPE: u32 = 1 << 1;
const EXT4_FEATURE_INCOMPAT_64BIT: u32 = 1 << 7;

const FEATURE_INCOMPAT_FLAGS: [Option<&str>; 17] = [
    Some("COMPRESSION"),
    Some("FILETYPE"),
    Some("RECOVER"),
    Some("JOURNAL_DEV"),
    Some("META_BG"),
    None,
    Some("EXTENTS"),
    Some("64BIT"),
    Some("MMP"),
    Some("FLEX_BG"),
    Some("EA_INODE"),
    None,
    Some("DIRDATA"),
    Some("BG_USE_META_CSUM"),
    Some("LARGEDIR"),
    Some("INLINE_DATA"),
    Some("ENCRYPT"),
];

const RO_COMPAT_GDT_CSUM: u32 = 1 << 4;
const RO_COMPAT_METADATA_CSUM: u32 = 1 << 10;

const FEATURE_RO_COMPAT_FLAGS: [Option<&str>; 13] = [
    Some("SPARSE_SUPER"),
    Some("LARGE_FILE"),
    Some("BTREE_DIR"),
    Some("HUGE_FILE"),
    Some("GDT_CSUM"),
    Some("DIR_NLINK"),
    Some("EXTRA_ISIZE"),
    Some("HAS_SNAPSHOT"),
    Some("QUOTA"),
    Some("BIGALLOC"),
    Some("METADATA_CSUM"),
    Some("REPLICA"),
    Some("READONLY"),
];

const NODE_FLAGS_HUGE: u32 = 1 << 18;
const NODE_FLAGS_EXTENTS: u32 = 1 << 19;

const NODE_FLAGS: [Option<&str>; 29] = [
    Some("SECRM"),
    Some("UNRM"),
    Some("COMPR"),
    Some("SYNC"),
    Some("IMMUTABLE"),
    Some("APPEND"),
    Some("NODUMP"),
    Some("NOATIME"),
    Some("DIRTY"),
    Some("COMPRBLK"),
    Some("NOCOMPR"),
    Some("ENCRYPT"),
    Some("INDEX"),
    Some("IMAGIC"),
    Some("JOURNAL_DATA"),
    Some("NOTAIL"),
    Some("DIRSYNC"),
    Some("TOPDIR"),
    Some("HUGE_FILE"),
    Some("EXTENTS"),
    None,
    Some("EA_INODE"),
    Some("EOFBLOCKS"),
    None,
    None,
    None,
    None,
    None,
    Some("INLINE_DATA"),
];

// MyLinux.h
const S_IFMT: u16 = 0o170000;
const S_IFSOCK: u16 = 0o140000;
const S_IFLNK: u16 = 0o120000;
const S_IFREG: u16 = 0o100000;
const S_IFBLK: u16 = 0o060000;
const S_IFDIR: u16 = 0o040000;
const S_IFCHR: u16 = 0o020000;
const S_IFIFO: u16 = 0o010000;

const TYPE_TO_MODE: [u16; 8] = [0, S_IFREG, S_IFDIR, S_IFCHR, S_IFBLK, S_IFIFO, S_IFSOCK, S_IFLNK];

/// FlagsToString(names[], num, flags).
fn flags_to_string(names: &[Option<&str>], mut flags: u32) -> String {
    let mut s = String::new();
    for (i, name) in names.iter().enumerate() {
        let flag = 1u32 << i;
        if flags & flag != 0
            && let Some(n) = name.filter(|n| !n.is_empty())
        {
            if !s.is_empty() {
                s.push(' ');
            }
            s.push_str(n);
            flags &= !flag;
        }
    }
    if flags != 0 {
        if !s.is_empty() {
            s.push(' ');
        }
        s.push_str(&format!("0x{flags:X}"));
    }
    s
}

/// TypeToProp.
fn type_to_string(table: &[&str], v: u32) -> String {
    table.get(v as usize).map(|s| s.to_string()).unwrap_or_else(|| v.to_string())
}

// ---------------------------------------------------------------------------------------------
// Super block.

const EXT4_GOOD_OLD_REV: u32 = 0;

#[derive(Debug, Clone, Default)]
struct Header {
    block_bits: u32,
    num_inodes: u32,
    num_blocks: u64,
    num_free_blocks: u64,
    num_free_inodes: u32,
    blocks_per_group: u32,
    inodes_per_group: u32,
    mount_time: u32,
    write_time: u32,
    last_check_time: u32,
    creator_os: u32,
    rev_level: u32,
    first_inode: u32,
    inode_size: u16,
    block_group_nr: u16,
    feature_compat: u32,
    feature_incompat: u32,
    feature_ro_compat: u32,
    uuid: [u8; 16],
    vol_name: [u8; 16],
    last_mount: Vec<u8>,
    gd_size: u16,
    ctime: u32,
    written_kb: u64,
}

impl Header {
    fn get_num_groups(&self) -> u64 {
        self.num_blocks.div_ceil(self.blocks_per_group as u64)
    }
    fn get_num_groups2(&self) -> u64 {
        (self.num_inodes as u64).div_ceil(self.inodes_per_group as u64)
    }
    fn is_there_file_type(&self) -> bool {
        self.feature_incompat & EXT4_FEATURE_INCOMPAT_FILETYPE != 0
    }
    fn is_64bit(&self) -> bool {
        self.feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT != 0
    }
    fn use_gdt_checksum(&self) -> bool {
        self.feature_ro_compat & RO_COMPAT_GDT_CSUM != 0
    }
    fn use_metadata_checksum(&self) -> bool {
        self.feature_ro_compat & RO_COMPAT_METADATA_CSUM != 0
    }
    fn get_phy_size(&self) -> u64 {
        self.num_blocks << self.block_bits
    }

    /// CHeader::Parse (`p` = 1024 bytes of the super block).
    fn parse(p: &[u8]) -> Option<Header> {
        if p.len() < 0x180 || get_u16(p, 0x38) != 0xEF53 {
            return None;
        }
        let mut h = Header::default();
        let block_bits = get_u32(p, 0x18);
        let cluster_bits = get_u32(p, 0x1C);
        if cluster_bits != 0 && block_bits != cluster_bits {
            return None;
        }
        if block_bits > 16 - 10 {
            return None;
        }
        h.block_bits = block_bits + 10;
        h.num_inodes = get_u32(p, 0x00);
        h.num_blocks = get_u32(p, 0x04) as u64;
        h.num_free_blocks = get_u32(p, 0x0C) as u64;
        h.num_free_inodes = get_u32(p, 0x10);
        if h.num_inodes < 2 || h.num_inodes <= h.num_free_inodes {
            return None;
        }
        let first_data_block = get_u32(p, 0x14);
        if first_data_block != if h.block_bits == 10 { 1 } else { 0 } {
            return None;
        }
        h.blocks_per_group = get_u32(p, 0x20);
        let clusters_per_group = get_u32(p, 0x24);
        if h.blocks_per_group != clusters_per_group || h.blocks_per_group == 0 {
            return None;
        }
        h.inodes_per_group = get_u32(p, 0x28);
        if h.inodes_per_group < 1 || h.inodes_per_group > h.num_inodes {
            return None;
        }
        h.mount_time = get_u32(p, 0x2C);
        h.write_time = get_u32(p, 0x30);
        h.last_check_time = get_u32(p, 0x40);
        h.creator_os = get_u32(p, 0x48);
        h.rev_level = get_u32(p, 0x4C);
        h.first_inode = K_INODE_GOOD_OLD_FIRST;
        h.inode_size = EXT4_GOOD_OLD_INODE_SIZE;
        if h.rev_level != EXT4_GOOD_OLD_REV {
            h.first_inode = get_u32(p, 0x54);
            h.inode_size = get_u16(p, 0x58);
            if h.first_inode < K_INODE_GOOD_OLD_FIRST {
                return None;
            }
            if h.inode_size as u32 > (1u32 << h.block_bits) || h.inode_size < EXT_NODE_SIZE_MIN || !h.inode_size.is_power_of_two() {
                return None;
            }
        }
        h.block_group_nr = get_u16(p, 0x5A);
        h.feature_compat = get_u32(p, 0x5C);
        h.feature_incompat = get_u32(p, 0x60);
        h.feature_ro_compat = get_u32(p, 0x64);
        h.uuid.copy_from_slice(&p[0x68..0x78]);
        h.vol_name.copy_from_slice(&p[0x78..0x88]);
        h.last_mount = p[0x88..0xC8].to_vec();
        h.gd_size = get_u16(p, 0xFE);
        h.ctime = get_u32(p, 0x108);
        if h.is_64bit() {
            h.num_blocks |= (get_u32(p, 0x150) as u64) << 32;
            h.num_free_blocks |= (get_u32(p, 0x158) as u64) << 32;
        }
        if h.num_blocks >= 1u64 << (63 - h.block_bits) {
            return None;
        }
        h.written_kb = get_u64(p, 0x178);
        if h.num_blocks < 1 || h.num_free_blocks > h.num_blocks {
            return None;
        }
        if h.get_num_groups() != h.get_num_groups2() {
            return None;
        }
        Some(h)
    }
}

/// CGroupDescriptor (only the fields the reader uses are kept).
#[derive(Debug, Clone, Copy, Default)]
struct GroupDescriptor {
    inode_bitmap: u64,
    inode_table: u64,
    num_free_inodes: u32,
    checksum: u16,
}

impl GroupDescriptor {
    fn parse(p: &[u8], size: usize) -> Self {
        let mut gd = GroupDescriptor {
            inode_bitmap: get_u32(p, 0x04) as u64,
            inode_table: get_u32(p, 0x08) as u64,
            num_free_inodes: get_u16(p, 0x0E) as u32,
            checksum: get_u16(p, 0x1E),
        };
        if size >= 64 {
            gd.inode_bitmap |= (get_u32(p, 0x24) as u64) << 32;
            gd.inode_table |= (get_u32(p, 0x28) as u64) << 32;
            gd.num_free_inodes |= (get_u16(p, 0x2E) as u32) << 16;
        }
        gd
    }
}

const NODE_BLOCK_FIELD_SIZE: usize = 60;

/// CExtentTreeHeader.
struct ExtentTreeHeader {
    num_entries: u16,
    depth: u16,
}

impl ExtentTreeHeader {
    fn parse(p: &[u8]) -> Option<Self> {
        if get_u16(p, 0) != 0xF30A {
            return None;
        }
        Some(ExtentTreeHeader { num_entries: get_u16(p, 2), depth: get_u16(p, 6) })
    }
}

/// CExtent.
#[derive(Debug, Clone, Copy)]
struct Extent {
    virt_block: u32,
    len: u16,
    is_inited: bool,
    phy_start: u64,
}

impl Extent {
    fn virt_end(&self) -> u32 {
        self.virt_block.wrapping_add(self.len as u32)
    }
    fn is_len_ok(&self) -> bool {
        self.virt_block.wrapping_add(self.len as u32) >= self.virt_block
    }
    fn parse(p: &[u8]) -> Self {
        let mut len = get_u16(p, 4);
        let mut is_inited = true;
        if len as u32 > 0x8000 {
            is_inited = false;
            len -= 0x8000;
        }
        Extent { virt_block: get_u32(p, 0), len, is_inited, phy_start: get_u32(p, 8) as u64 | ((get_u16(p, 6) as u64) << 32) }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct ExtTime {
    val: u32,
    extra: u32,
}

#[derive(Debug, Clone)]
struct Node {
    parent_node: i32,
    item_index: i32,
    sym_link_index: i32,
    dir_index: i32,
    mode: u16,
    uid: u32,
    gid: u32,
    num_links_calced: u32,
    file_size: u64,
    mtime: ExtTime,
    atime: ExtTime,
    ctime: ExtTime,
    change_time: ExtTime,
    num_blocks: u64,
    num_links: u32,
    flags: u32,
    block: [u8; NODE_BLOCK_FIELD_SIZE],
}

impl Node {
    fn is_flags_huge(&self) -> bool {
        self.flags & NODE_FLAGS_HUGE != 0
    }
    fn is_flags_extents(&self) -> bool {
        self.flags & NODE_FLAGS_EXTENTS != 0
    }
    fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }
    fn is_regular(&self) -> bool {
        self.mode & S_IFMT == S_IFREG
    }
    fn is_link(&self) -> bool {
        self.mode & S_IFMT == S_IFLNK
    }

    /// CNode::Parse.
    fn parse(p: &[u8], h: &Header) -> Option<Node> {
        let mut n = Node {
            parent_node: -1,
            item_index: -1,
            sym_link_index: -1,
            dir_index: -1,
            mode: get_u16(p, 0x00),
            uid: get_u16(p, 0x02) as u32,
            gid: get_u16(p, 0x18) as u32,
            num_links_calced: 0,
            file_size: get_u32(p, 0x04) as u64,
            mtime: ExtTime { val: get_u32(p, 0x10), extra: 0 },
            atime: ExtTime { val: get_u32(p, 0x08), extra: 0 },
            ctime: ExtTime::default(),
            change_time: ExtTime { val: get_u32(p, 0x0C), extra: 0 },
            num_blocks: get_u32(p, 0x1C) as u64,
            num_links: get_u16(p, 0x1A) as u32,
            flags: get_u32(p, 0x20),
            block: [0; NODE_BLOCK_FIELD_SIZE],
        };
        n.block.copy_from_slice(&p[0x28..0x28 + NODE_BLOCK_FIELD_SIZE]);
        let high_size = get_u32(p, 0x6C);
        if n.is_regular() {
            n.file_size |= (high_size as u64) << 32;
        }
        n.num_blocks |= (get_u16(p, 0x74) as u64) << 32;
        n.uid |= (get_u16(p, 0x74 + 4) as u32) << 16;
        n.gid |= (get_u16(p, 0x74 + 6) as u32) << 16;
        if h.inode_size > 128 {
            let extra_isize = get_u16(p, 0x80);
            if 128 + extra_isize as u32 > h.inode_size as u32 {
                return None;
            }
            if extra_isize >= 0x1C {
                n.change_time.extra = get_u32(p, 0x84);
                n.mtime.extra = get_u32(p, 0x88);
                n.atime.extra = get_u32(p, 0x8C);
                n.ctime.val = get_u32(p, 0x90);
                n.ctime.extra = get_u32(p, 0x94);
            }
        }
        Some(n)
    }
}

#[derive(Debug, Clone, Default)]
struct Item {
    node: u32,
    parent_node: i32,
    sym_link_item_index: i32,
    ty: u8,
    name: Vec<u8>,
}

const NUM_TREE_LEVELS_MAX: u16 = 6;
const NUM_DIRECT_NODE_BLOCKS: usize = 12;

/// S_FALSE inside the reader.
fn s_false() -> SzError {
    SzError::Data(String::new())
}

/// Errors that 7-Zip reports as S_FALSE (corrupt / short data) rather than hard failures.
fn is_false(e: &SzError) -> bool {
    matches!(e, SzError::Data(_) | SzError::UnexpectedEnd | SzError::NotArchive | SzError::Headers(_))
}

// ---------------------------------------------------------------------------------------------
// Node data streams (CClusterInStream2, CExtInStream, inline buffer).

/// CClusterInStream2: block map.
struct ClusterStream {
    stream: InStreamRef,
    block_bits: u32,
    size: u64,
    vector: Vec<u32>,
}

impl InStream for ClusterStream {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if pos >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let size = (buf.len() as u64).min(self.size - pos) as usize;
        let block_size = 1u64 << self.block_bits;
        let virt_block = (pos >> self.block_bits) as usize;
        let offset_in_block = pos & (block_size - 1);
        let phy_block = self.vector[virt_block];
        if phy_block == 0 {
            let cur = ((block_size - offset_in_block) as usize).min(size);
            buf[..cur].fill(0);
            return Ok(cur);
        }
        // Merge physically contiguous blocks (7-Zip merges up to 64; any run is fine here).
        let mut rem = block_size - offset_in_block;
        let mut i = 1usize;
        while (rem as usize) < size && virt_block + i < self.vector.len() && phy_block.wrapping_add(i as u32) == self.vector[virt_block + i]
        {
            rem += block_size;
            i += 1;
        }
        let n = (rem as usize).min(size);
        let phy = ((phy_block as u64) << self.block_bits) + offset_in_block;
        self.stream.read_at(phy, &mut buf[..n])
    }
    fn size(&self) -> std::io::Result<u64> {
        Ok(self.size)
    }
}

/// CExtInStream: extent list (sorted, contiguous in virtual block space).
struct ExtStream {
    stream: InStreamRef,
    block_bits: u32,
    size: u64,
    extents: Vec<Extent>,
}

impl InStream for ExtStream {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if pos >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let mut size = (buf.len() as u64).min(self.size - pos) as usize;
        let block_index = (pos >> self.block_bits) as u32;
        let mut left = 0usize;
        let mut right = self.extents.len();
        loop {
            let mid = (left + right) / 2;
            if mid == left {
                break;
            }
            if block_index < self.extents[mid].virt_block {
                right = mid;
            } else {
                left = mid;
            }
        }
        // E_FAIL in 7-Zip: reported here as a data error.
        let bad = || std::io::Error::from(s_false());
        let extent = self.extents.get(left).ok_or_else(bad)?;
        if block_index < extent.virt_block {
            return Err(bad());
        }
        let bo = block_index - extent.virt_block;
        if bo >= extent.len as u32 {
            return Err(bad());
        }
        let offset = pos & ((1u64 << self.block_bits) - 1);
        let rem_blocks = extent.len as u32 - bo;
        let rem_bytes = ((rem_blocks as u64) << self.block_bits) - offset;
        if size as u64 > rem_bytes {
            size = rem_bytes as usize;
        }
        if !extent.is_inited {
            buf[..size].fill(0);
            return Ok(size);
        }
        let phy = ((extent.phy_start + bo as u64) << self.block_bits) + offset;
        self.stream.read_at(phy, &mut buf[..size])
    }
    fn size(&self) -> std::io::Result<u64> {
        Ok(self.size)
    }
}

fn add_skip_extents(extents: &mut Vec<Extent>, mut virt_block: u32, mut num_blocks: u32) {
    while num_blocks != 0 {
        let len = num_blocks.min(1 << 15);
        extents.push(Extent { virt_block, len: len as u16, is_inited: false, phy_start: 0 });
        virt_block = virt_block.wrapping_add(len);
        num_blocks -= len;
    }
}

fn update_extents(extents: &mut Vec<Extent>, block: u32) -> bool {
    let Some(prev) = extents.last() else {
        if block != 0 {
            add_skip_extents(extents, 0, block);
        }
        return true;
    };
    if block < prev.virt_block {
        return false;
    }
    let prev_end = prev.virt_end();
    if block == prev_end {
        return true;
    }
    // (7-Zip computes block - prevEnd in UInt32; an overlapping extent wraps it.)
    add_skip_extents(extents, prev_end, block.wrapping_sub(prev_end));
    true
}

// ---------------------------------------------------------------------------------------------
// Handler.

/// Ext2/3/4 handler (NArchive::NExt::CHandler).
pub struct ExtHandler {
    items: Vec<Item>,
    /// iNode -> index in `nodes` (-1 if not filled).
    refs: Vec<i32>,
    nodes: Vec<Node>,
    dirs: Vec<Vec<u32>>,
    sym_links: Vec<Vec<u8>>,
    aux_items: Vec<&'static str>,
    aux_sys_index: i32,
    aux_unknown_index: i32,
    stream: Option<InStreamRef>,
    phy_size: u64,
    is_arc: bool,
    headers_error: bool,
    headers_warning: bool,
    links_error: bool,
    is_utf: bool,
    h: Header,
    total_read: u64,
    total_read_prev: u64,
}

impl Default for ExtHandler {
    fn default() -> Self {
        Self::new()
    }
}

const ITEM_PROPS: &[PropId] = &[
    PropId::Path,
    PropId::IsDir,
    PropId::Size,
    PropId::PackSize,
    PropId::PosixAttrib,
    PropId::MTime,
    PropId::CTime,
    PropId::ATime,
    PropId::INode,
    PropId::Links,
    PropId::SymLink,
    PropId::Characts,
    PropId::UserId,
    PropId::GroupId,
];

/// kArcProps in 7-Zip's order, with the user-defined (kpidUserDefined + n) entries.
const ARC_LAYOUT: &[PropSlot] = &[
    PropSlot::Std(PropId::HeadersSize),
    PropSlot::Std(PropId::ClusterSize),
    PropSlot::Std(PropId::FreeSpace),
    PropSlot::Std(PropId::MTime),
    PropSlot::Std(PropId::CTime),
    PropSlot::User("Mount Time"),
    PropSlot::User("Last Check Time"),
    PropSlot::Std(PropId::HostOS),
    PropSlot::User("Revision"),
    PropSlot::User("inode Size"),
    PropSlot::Std(PropId::CodePage),
    PropSlot::Std(PropId::VolumeName),
    PropSlot::User("Last Mounted"),
    PropSlot::Std(PropId::Id),
    PropSlot::Std(PropId::Characts),
    PropSlot::User("Incompatible Features"),
    PropSlot::User("Readonly-compatible Features"),
    PropSlot::User("Written KiB"),
];

/// kArcProps without the handler-defined ids (kpidUserDefined+n), which `PropId` can't express;
/// those are available from [`ExtHandler::extra_archive_props`].
const ARC_PROPS: &[PropId] = &[
    PropId::HeadersSize,
    PropId::ClusterSize,
    PropId::FreeSpace,
    PropId::MTime,
    PropId::CTime,
    PropId::HostOS,
    PropId::CodePage,
    PropId::VolumeName,
    PropId::Id,
    PropId::Characts,
];

/// `if (!isUTF || !ConvertUTF8ToUnicode(a, u)) MultiByteToUnicodeString2(u, a);`
/// ConvertUTF8ToUnicode always succeeds, and on macOS MultiByteToUnicodeString2 is
/// ConvertUTF8ToUnicode too (g_ForceToUTF8): invalid bytes become U+EF00 + byte either way.
fn bytes_to_string(_is_utf: bool, b: &[u8]) -> String {
    crate::common::utf_convert::utf8_to_unicode(b)
}

/// StringToProp: string up to the first NUL in a fixed field.
fn fixed_str(is_utf: bool, b: &[u8]) -> String {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    bytes_to_string(is_utf, &b[..n])
}

fn unix_time_prop(v: u32) -> PropValue {
    if v != 0 { PropValue::Time(FileTime::from_unix_secs(v as i64)) } else { PropValue::Empty }
}

/// ExtTimeToProp.
fn ext_time_prop(t: ExtTime) -> PropValue {
    if t.val == 0 && t.extra == 0 {
        return PropValue::Empty;
    }
    let v = t.val as i32 as i64 + (((t.extra & 3) as i64) << 32);
    let mut ft64 = ((11_644_473_600i64 + v) as u64).wrapping_mul(10_000_000);
    let ns = t.extra >> 2;
    let mut low100ns = 0u8;
    if ns < 1_000_000_000 {
        ft64 = ft64.wrapping_add((ns / 100) as u64);
        low100ns = (ns % 100) as u8;
    }
    PropValue::Time(FileTime { ticks: ft64, prec: prec::NS, ns100: low100ns })
}

impl ExtHandler {
    pub fn new() -> Self {
        ExtHandler {
            items: Vec::new(),
            refs: Vec::new(),
            nodes: Vec::new(),
            dirs: Vec::new(),
            sym_links: Vec::new(),
            aux_items: Vec::new(),
            aux_sys_index: -1,
            aux_unknown_index: -1,
            stream: None,
            phy_size: 0,
            is_arc: false,
            headers_error: false,
            headers_warning: false,
            links_error: false,
            is_utf: true,
            h: Header::default(),
            total_read: 0,
            total_read_prev: 0,
        }
    }

    fn clear_refs(&mut self) {
        self.stream = None;
        self.items.clear();
        self.nodes.clear();
        self.refs.clear();
        self.aux_items.clear();
        self.sym_links.clear();
        self.dirs.clear();
        self.aux_sys_index = -1;
        self.aux_unknown_index = -1;
    }

    fn check_progress(&mut self, cb: &dyn OpenCallback) -> Result<()> {
        if self.total_read - self.total_read_prev >= 1 << 20 {
            self.total_read_prev = self.total_read;
            cb.open_set_completed(Some(self.items.len() as u64), Some(self.total_read))?;
        }
        Ok(())
    }

    fn get_parent_aux(&self, item: &Item) -> i32 {
        if item.node < self.h.first_inode && self.aux_sys_index >= 0 {
            return self.aux_sys_index;
        }
        self.aux_unknown_index
    }

    fn seek_and_read(&mut self, stream: &InStreamRef, block: u64, data: &mut [u8]) -> Result<()> {
        if block == 0 || block >= self.h.num_blocks {
            return Err(s_false());
        }
        let bs = 1u64 << self.h.block_bits;
        if (data.len() as u64).div_ceil(bs) > self.h.num_blocks - block {
            return Err(s_false());
        }
        self.total_read += data.len() as u64;
        stream.read_exact_at(block << self.h.block_bits, data)?;
        Ok(())
    }

    /// CHandler::ParseDir.
    fn parse_dir(&mut self, mut p: &[u8], i_node_dir: u32) -> Result<()> {
        let mut is_there_self_link = false;
        let dir_node_index = self.refs[i_node_dir as usize] as usize;
        self.nodes[dir_node_index].dir_index = self.dirs.len() as i32;
        let mut dir: Vec<u32> = Vec::new();
        let mut parent_node: i32 = -1;
        let has_file_type = self.h.is_there_file_type();

        let r = (|| -> Result<()> {
            loop {
                if p.is_empty() {
                    break;
                }
                if p.len() < 8 {
                    return Err(s_false());
                }
                let i_node = get_u32(p, 0);
                let rec_len = get_u16(p, 4) as usize;
                let name_len = p[6] as usize;
                let ty = p[7];
                if rec_len > p.len() || name_len + 8 > rec_len {
                    return Err(s_false());
                }
                if i_node as usize >= self.refs.len() {
                    return Err(s_false());
                }
                let mut item = Item { parent_node: i_node_dir as i32, node: i_node, sym_link_item_index: -1, ..Default::default() };
                if has_file_type {
                    item.ty = ty;
                } else if ty != 0 {
                    return Err(s_false());
                }
                let raw_name = &p[8..8 + name_len];
                p = &p[rec_len..];
                // SetFrom_CalcLen: the name ends at the first NUL; it must be the whole name.
                if raw_name.contains(&0) {
                    return Err(s_false());
                }
                item.name = raw_name.to_vec();

                if i_node == 0 {
                    continue;
                }
                let node_index = self.refs[i_node as usize];
                if node_index < 0 {
                    return Err(s_false());
                }
                let node_index = node_index as usize;
                if has_file_type && ty != 0 {
                    if ty as usize >= TYPE_TO_MODE.len() {
                        return Err(s_false());
                    }
                    if TYPE_TO_MODE[ty as usize] != self.nodes[node_index].mode & S_IFMT {
                        return Err(s_false());
                    }
                }
                self.nodes[node_index].num_links_calced += 1;

                if item.name == b"." {
                    if is_there_self_link {
                        return Err(s_false());
                    }
                    is_there_self_link = true;
                    if i_node != i_node_dir {
                        return Err(s_false());
                    }
                    continue;
                }
                if item.name == b".." {
                    if parent_node >= 0 {
                        return Err(s_false());
                    }
                    if !self.nodes[node_index].is_dir() {
                        return Err(s_false());
                    }
                    if i_node == i_node_dir && i_node != K_INODE_ROOT {
                        return Err(s_false());
                    }
                    parent_node = i_node as i32;
                    let nd = &mut self.nodes[dir_node_index];
                    if nd.parent_node < 0 {
                        nd.parent_node = i_node as i32;
                    } else if nd.parent_node as u32 != i_node {
                        return Err(s_false());
                    }
                    continue;
                }
                if i_node == i_node_dir {
                    return Err(s_false());
                }
                if parent_node < 0 {
                    return Err(s_false());
                }
                let node = &mut self.nodes[node_index];
                if node.is_dir() {
                    if node.parent_node < 0 {
                        node.parent_node = i_node_dir as i32;
                    } else if node.parent_node as u32 != i_node_dir {
                        return Err(s_false());
                    }
                    let item_index = self.items.len() as u32;
                    dir.push(item_index);
                    node.item_index = item_index as i32;
                }
                self.items.push(item);
            }
            if parent_node < 0 || !is_there_self_link {
                return Err(s_false());
            }
            Ok(())
        })();
        self.dirs.push(dir);
        r
    }

    /// CHandler::FindTargetItem_for_SymLink.
    fn find_target_item_for_sym_link(&self, mut i_node: u32, path: &[u8]) -> i32 {
        if path.is_empty() {
            return -1;
        }
        let mut pos = 0usize;
        if path[0] == b'/' {
            i_node = K_INODE_ROOT;
            if i_node as usize >= self.refs.len() {
                return -1;
            }
            pos = 1;
        }
        while pos != path.len() {
            let node = &self.nodes[self.refs[i_node as usize] as usize];
            let s: &[u8] = match path[pos..].iter().position(|&c| c == b'/') {
                None => {
                    let s = &path[pos..];
                    pos = path.len();
                    s
                }
                Some(k) => {
                    let s = &path[pos..pos + k];
                    pos += k + 1;
                    s
                }
            };
            if s == b"." {
                continue;
            }
            if s == b".." {
                if node.parent_node < 0 || i_node == K_INODE_ROOT {
                    return -1;
                }
                i_node = node.parent_node as u32;
                continue;
            }
            if node.dir_index < 0 {
                return -1;
            }
            let dir = &self.dirs[node.dir_index as usize];
            let (mut left, mut right) = (0usize, dir.len());
            loop {
                if left == right {
                    return -1;
                }
                let mid = (left + right) / 2;
                let item = &self.items[dir[mid] as usize];
                match s.cmp(&item.name[..]) {
                    std::cmp::Ordering::Equal => {
                        i_node = item.node;
                        break;
                    }
                    std::cmp::Ordering::Less => right = mid,
                    std::cmp::Ordering::Greater => left = mid + 1,
                }
            }
        }
        self.nodes[self.refs[i_node as usize] as usize].item_index
    }

    /// CHandler::ExtractNode.
    fn extract_node(&mut self, stream: &InStreamRef, node_index: usize) -> Result<Vec<u8>> {
        let size = self.nodes[node_index].file_size;
        if size > usize::MAX as u64 {
            return Err(s_false());
        }
        let s = ExtStreamBuilder { h: &self.h }.get_stream_node(stream, &self.nodes[node_index])?.ok_or_else(s_false)?;
        let mut data = vec![0u8; size as usize];
        self.total_read += size;
        s.read_exact_at(0, &mut data)?;
        Ok(data)
    }

    /// CHandler::Open2.
    fn open2(&mut self, stream: &InStreamRef, cb: &dyn OpenCallback) -> Result<()> {
        const K_HEADER_SIZE: usize = 2 * 1024;
        const K_HEADER_DATA_OFFSET: usize = 1024;
        {
            let mut buf = [0u8; K_HEADER_SIZE];
            stream.read_exact_at(0, &mut buf)?;
            self.h = Header::parse(&buf[K_HEADER_DATA_OFFSET..]).ok_or_else(s_false)?;
            if self.h.block_group_nr != 0 {
                return Err(s_false());
            }
        }
        let num_groups64 = self.h.get_num_groups();
        if num_groups64 > 1u64 << 31 {
            return Err(s_false());
        }
        let num_groups = num_groups64 as usize;
        let mut gd_bits = 5;
        if self.h.is_64bit() {
            if self.h.gd_size != 64 {
                return Err(s_false());
            }
            gd_bits = 6;
        }
        self.is_arc = true;
        self.phy_size = self.h.get_phy_size();
        cb.open_set_total(None, Some(self.phy_size));
        let file_size = stream.size()?;

        // ---------- Read groups ----------
        let mut groups = Vec::with_capacity(num_groups);
        {
            let gd_buf_size = num_groups.checked_shl(gd_bits).ok_or_else(s_false)?;
            if gd_buf_size >> gd_bits != num_groups {
                return Err(s_false());
            }
            let mut gd_buf = vec![0u8; gd_buf_size];
            self.seek_and_read(stream, if self.h.block_bits <= 10 { 2 } else { 1 }, &mut gd_buf)?;
            let gd_size = 1usize << gd_bits;
            for (i, p) in gd_buf.chunks_exact(gd_size).enumerate() {
                let gd = GroupDescriptor::parse(p, gd_size);
                if self.h.use_metadata_checksum() {
                    // use CRC32c (not checked by 7-Zip)
                } else if self.h.use_gdt_checksum() {
                    let mut crc = crc16_update(CRC16_INIT_VAL, &self.h.uuid);
                    crc = crc16_update(crc, &(i as u32).to_le_bytes());
                    crc = crc16_update(crc, &p[..32 - 2]);
                    if gd_size != 32 {
                        crc = crc16_update(crc, &p[32..gd_size]);
                    }
                    if crc != gd.checksum as u32 {
                        return Err(s_false());
                    }
                }
                groups.push(gd);
            }
        }

        // ---------- Read nodes ----------
        {
            if self.h.num_inodes < self.h.num_free_inodes {
                return Err(s_false());
            }
            let num_nodes = self.h.inodes_per_group.min(self.h.num_inodes) as usize;
            let inode_size = self.h.inode_size as usize;
            let nodes_data_size = num_nodes.checked_mul(inode_size).ok_or_else(s_false)?;
            if nodes_data_size as u64 > file_size && num_nodes > 1 << 24 {
                return Err(s_false());
            }
            let block_size = 1usize << self.h.block_bits;
            if num_nodes > block_size * 8 {
                return Err(s_false());
            }
            let num_reserve = (self.h.num_inodes - self.h.num_free_inodes + 1) as usize;
            self.nodes.reserve(num_reserve);
            self.refs.reserve(num_reserve);

            let mut nodes_data = vec![0u8; nodes_data_size];
            let mut nodes_map = vec![0u8; block_size];
            let mut global_node_index: u32 = 0;
            let mut num_empty_in_maps: u32 = 0;
            for gd in &groups {
                if global_node_index >= self.h.num_inodes {
                    break;
                }
                self.seek_and_read(stream, gd.inode_bitmap, &mut nodes_map)?;
                self.seek_and_read(stream, gd.inode_table, &mut nodes_data)?;
                let mut num_empty_in_map: u32 = 0;
                let mut n = 0usize;
                while n < num_nodes && global_node_index < self.h.num_inodes {
                    if nodes_map[n >> 3] & (1 << (n & 7)) == 0 {
                        num_empty_in_map += 1;
                        n += 1;
                        global_node_index += 1;
                        continue;
                    }
                    let p = &nodes_data[n * inode_size..(n + 1) * inode_size];
                    if p.iter().all(|&b| b == 0) {
                        if global_node_index + 1 >= self.h.first_inode {
                            self.headers_error = true;
                        }
                        n += 1;
                        global_node_index += 1;
                        continue;
                    }
                    let node = Node::parse(p, &self.h).ok_or_else(s_false)?;
                    while self.refs.len() < global_node_index as usize + 1 {
                        self.refs.push(-1);
                    }
                    self.refs.push(self.nodes.len() as i32);
                    self.nodes.push(node);
                    n += 1;
                    global_node_index += 1;
                }
                num_empty_in_maps += num_empty_in_map;
                if num_empty_in_map != gd.num_free_inodes {
                    self.headers_warning = true;
                }
            }
            if num_empty_in_maps != self.h.num_free_inodes {
                self.headers_warning = true;
            }
            if self.refs.len() <= K_INODE_ROOT as usize {
                return Err(s_false());
            }
        }

        self.stream = Some(stream.clone());

        // ---------- Read Dirs ----------
        for i in 0..self.refs.len() {
            let node_index = self.refs[i];
            if node_index < 0 || !self.nodes[node_index as usize].is_dir() {
                continue;
            }
            let data = self.extract_node(stream, node_index as usize)?;
            if data.is_empty() {
                return Err(s_false());
            }
            self.parse_dir(&data, i as u32)?;
            self.check_progress(cb)?;
        }
        {
            let r = self.refs[K_INODE_ROOT as usize];
            if r < 0 || self.nodes[r as usize].parent_node != K_INODE_ROOT as i32 {
                return Err(s_false());
            }
        }

        // ---------- Check NumLinks and unreferenced dir nodes ----------
        for i in 0..self.refs.len() {
            let ni = self.refs[i];
            if ni < 0 {
                continue;
            }
            let node = &self.nodes[ni as usize];
            if node.num_links != node.num_links_calced && (node.num_links != 1 || node.num_links_calced != 0) {
                self.links_error = true;
            }
            if !node.is_dir() {
                continue;
            }
            if node.parent_node < 0 && i as u32 >= self.h.first_inode {
                return Err(s_false());
            }
        }

        // ---------- Check that there is no loops in parents list ----------
        {
            let num_nodes = self.refs.len();
            let mut used_by_node = vec![-1i64; num_nodes];
            for i in 0..num_nodes {
                {
                    let ni = self.refs[i];
                    if ni < 0 {
                        continue;
                    }
                    if self.nodes[ni as usize].parent_node < 0 || i as u32 == K_INODE_ROOT {
                        continue;
                    }
                }
                let mut c = i;
                loop {
                    let ni = self.refs[c];
                    if ni < 0 {
                        return Err(s_false());
                    }
                    let node = &self.nodes[ni as usize];
                    if used_by_node[c] != -1 {
                        if used_by_node[c] as usize == i {
                            return Err(s_false());
                        }
                        break;
                    }
                    used_by_node[c] = i as i64;
                    if node.parent_node < 0 || node.parent_node as u32 == K_INODE_ROOT {
                        break;
                    }
                    if node.parent_node as usize == i {
                        return Err(s_false());
                    }
                    c = node.parent_node as usize;
                    if c >= num_nodes {
                        return Err(s_false());
                    }
                }
            }
        }

        // ---------- Fill SymLinks data ----------
        {
            for i in 0..self.refs.len() {
                let ni = self.refs[i];
                if ni < 0 {
                    continue;
                }
                let ni = ni as usize;
                if !self.nodes[ni].is_link() || self.nodes[ni].file_size > 1 << 14 {
                    continue;
                }
                match self.extract_node(stream, ni) {
                    Ok(data) if !data.is_empty() => {
                        if !data.contains(&0) {
                            self.nodes[ni].sym_link_index = self.sym_links.len() as i32;
                            self.sym_links.push(data);
                        }
                        self.check_progress(cb)?;
                    }
                    Ok(_) => {}
                    Err(e) if is_false(&e) => {}
                    Err(e) => return Err(e),
                }
            }
            let mut dirs = std::mem::take(&mut self.dirs);
            for d in &mut dirs {
                d.sort_by(|&a, &b| self.items[a as usize].name.cmp(&self.items[b as usize].name));
            }
            self.dirs = dirs;
            let mut complex = 0u32;
            let mut prev = 0u32;
            for i in 0..self.items.len() {
                let item = &self.items[i];
                let sym = self.nodes[self.refs[item.node as usize] as usize].sym_link_index;
                if sym >= 0 && item.parent_node >= 0 {
                    let t = self.find_target_item_for_sym_link(item.parent_node as u32, &self.sym_links[sym as usize]);
                    self.items[i].sym_link_item_index = t;
                    complex += 1;
                    if complex - prev >= 1 << 10 {
                        prev = complex;
                        cb.open_set_completed(Some(self.items.len() as u64), Some(self.total_read))?;
                    }
                }
            }
        }

        // ---------- Add items and aux folders for unreferenced files ----------
        {
            let mut use_sys = false;
            let mut use_unknown = false;
            for i in 0..self.refs.len() {
                let ni = self.refs[i];
                if ni < 0 {
                    continue;
                }
                let node = &self.nodes[ni as usize];
                if node.num_links_calced != 0 {
                    continue;
                }
                let i32_ = i as u32;
                if i32_ == K_INODE_RESIZE || node.file_size == 0 {
                    continue;
                }
                let mut item = Item { node: i32_, parent_node: -1, sym_link_item_index: -1, ..Default::default() };
                if i32_ < self.h.first_inode {
                    if (i32_ as usize) < SYS_INODE_NAMES.len() {
                        item.name = SYS_INODE_NAMES[i].as_bytes().to_vec();
                    }
                    use_sys = true;
                } else {
                    use_unknown = true;
                }
                if item.name.is_empty() {
                    item.name = i32_.to_string().into_bytes();
                }
                self.items.push(item);
            }
            if use_sys {
                self.aux_sys_index = self.aux_items.len() as i32;
                self.aux_items.push("[SYS]");
            }
            if use_unknown {
                self.aux_unknown_index = self.aux_items.len() as i32;
                self.aux_items.push("[UNKNOWN]");
            }
        }
        Ok(())
    }

    /// CHandler::GetPath (raw bytes).
    fn get_path(&self, mut index: usize) -> Vec<u8> {
        if index >= self.items.len() {
            return self.aux_items[index - self.items.len()].as_bytes().to_vec();
        }
        let mut s: Vec<u8> = Vec::new();
        loop {
            let item = &self.items[index];
            if !s.is_empty() {
                s.insert(0, b'/');
            }
            let name: Vec<u8> = item.name.iter().map(|&c| if c == b'/' { b'_' } else { c }).collect();
            s.splice(0..0, name);
            if item.parent_node == K_INODE_ROOT as i32 {
                return s;
            }
            if item.parent_node < 0 {
                let aux = self.get_parent_aux(item);
                if aux < 0 {
                    break;
                }
                s.insert(0, b'/');
                s.splice(0..0, self.aux_items[aux as usize].bytes());
                return s;
            }
            let node = &self.nodes[self.refs[item.parent_node as usize] as usize];
            if node.item_index < 0 {
                return s;
            }
            index = node.item_index as usize;
            if s.len() > 1 << 16 {
                s.splice(0..0, b"[LONG]/".iter().copied());
                return s;
            }
        }
        s
    }

    /// CHandler::GetPackSize.
    fn get_pack_size(&self, index: usize) -> Option<u64> {
        let item = self.items.get(index)?;
        let node = &self.nodes[self.refs[item.node as usize] as usize];
        Some(node.num_blocks << if node.is_flags_huge() { self.h.block_bits } else { 9 })
    }

    fn node_of(&self, index: usize) -> &Node {
        &self.nodes[self.refs[self.items[index].node as usize] as usize]
    }

    /// Archive properties with handler-defined ids (kpidUserDefined + n in 7-Zip), as
    /// (display name, value) pairs in kArcProps order: "Mount Time", "Last Check Time",
    /// "Revision", "inode Size", "Last Mounted", "Incompatible Features",
    /// "Readonly-compatible Features", "Written KiB".
    pub fn extra_archive_props(&self) -> Vec<(&'static str, PropValue)> {
        let h = &self.h;
        vec![
            ("Mount Time", unix_time_prop(h.mount_time)),
            ("Last Check Time", unix_time_prop(h.last_check_time)),
            ("Revision", PropValue::U32(h.rev_level)),
            ("inode Size", PropValue::U32(h.inode_size as u32)),
            ("Last Mounted", PropValue::Str(fixed_str(self.is_utf, &h.last_mount))),
            ("Incompatible Features", PropValue::Str(flags_to_string(&FEATURE_INCOMPAT_FLAGS, h.feature_incompat))),
            ("Readonly-compatible Features", PropValue::Str(flags_to_string(&FEATURE_RO_COMPAT_FLAGS, h.feature_ro_compat))),
            ("Written KiB", if h.written_kb != 0 { PropValue::U64(h.written_kb) } else { PropValue::Empty }),
        ]
    }

    /// GetParent: index of the parent folder item, if any (kDir parent type).
    pub fn parent(&self, index: u32) -> Option<u32> {
        let item = self.items.get(index as usize)?;
        if item.parent_node < 0 {
            let aux = self.get_parent_aux(item);
            return (aux >= 0).then_some(self.items.len() as u32 + aux as u32);
        }
        let ii = self.nodes[self.refs[item.parent_node as usize] as usize].item_index;
        (ii >= 0).then_some(ii as u32)
    }

    /// Item stream for a file item (`None` for folders, aux items and unsupported layouts).
    fn item_stream_inner(&self, index: u32) -> Result<Option<InStreamRef>> {
        if index as usize >= self.items.len() {
            return Ok(None);
        }
        let Some(stream) = self.stream.clone() else { return Ok(None) };
        let ni = self.refs[self.items[index as usize].node as usize] as usize;
        ExtStreamBuilder { h: &self.h }.get_stream_node(&stream, &self.nodes[ni])
    }

    fn extract_one(
        &self,
        index: u32,
        test: bool,
        cb: &dyn ExtractCallback,
        buf: &mut Vec<u8>,
        progress: &dyn Fn(u64) -> Result<()>,
    ) -> Result<()> {
        let mode = if test { AskMode::Test } else { AskMode::Extract };
        let mut out = cb.get_stream(index, mode)?;
        let idx = index as usize;
        if idx >= self.items.len() || self.node_of(idx).is_dir() {
            cb.prepare(index, mode)?;
            drop(out);
            return cb.set_operation_result(index, OpResult::Ok, false);
        }
        if !test && out.is_none() {
            return Ok(());
        }
        cb.prepare(index, mode)?;
        let unpack_size = self.node_of(idx).file_size;
        let mut op_res = OpResult::DataError;
        match self.item_stream_inner(index) {
            Ok(None) => op_res = OpResult::UnsupportedMethod,
            Err(e) if is_false(&e) => op_res = OpResult::UnsupportedMethod,
            Err(e) => return Err(e),
            Ok(Some(s)) => {
                if buf.is_empty() {
                    buf.resize(1 << 20, 0);
                }
                let mut done = 0u64;
                let r: Result<()> = (|| {
                    loop {
                        let n = s.read_at(done, buf)?;
                        if n == 0 {
                            return Ok(());
                        }
                        if let Some(w) = out.as_mut() {
                            w.write_all(&buf[..n])?;
                        }
                        done += n as u64;
                        progress(done)?;
                    }
                })();
                match r {
                    Ok(()) => {
                        if done == unpack_size {
                            op_res = OpResult::Ok;
                        }
                    }
                    Err(e) if is_false(&e) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        drop(out);
        cb.set_operation_result(index, op_res, false)
    }
}

/// CHandler::GetStream_Node / FillExtents / FillFileBlocks (read-only, usable from several
/// threads).
struct ExtStreamBuilder<'a> {
    h: &'a Header,
}

impl ExtStreamBuilder<'_> {
    fn read_block(&self, stream: &InStreamRef, block: u64, data: &mut [u8]) -> Result<()> {
        if block == 0 || block >= self.h.num_blocks {
            return Err(s_false());
        }
        let bs = 1u64 << self.h.block_bits;
        if (data.len() as u64).div_ceil(bs) > self.h.num_blocks - block {
            return Err(s_false());
        }
        stream.read_exact_at(block << self.h.block_bits, data)?;
        Ok(())
    }

    fn fill_file_blocks2(&self, stream: &InStreamRef, block: u32, level: u32, num_blocks: usize, blocks: &mut Vec<u32>) -> Result<()> {
        let block_size = 1usize << self.h.block_bits;
        let mut temp = vec![0u8; block_size];
        self.read_block(stream, block as u64, &mut temp)?;
        for i in 0..block_size >> 2 {
            if blocks.len() == num_blocks {
                break;
            }
            let val = get_u32(&temp, 4 * i);
            if val as u64 >= self.h.num_blocks {
                return Err(s_false());
            }
            if level != 0 {
                if val == 0 {
                    return Err(s_false());
                }
                self.fill_file_blocks2(stream, val, level - 1, num_blocks, blocks)?;
                continue;
            }
            blocks.push(val);
        }
        Ok(())
    }

    fn fill_file_blocks(&self, stream: &InStreamRef, p: &[u8], num_blocks: usize) -> Result<Vec<u32>> {
        let mut blocks = Vec::with_capacity(num_blocks);
        for i in 0..NUM_DIRECT_NODE_BLOCKS {
            if i == num_blocks {
                return Ok(blocks);
            }
            let val = get_u32(p, 4 * i);
            if val as u64 >= self.h.num_blocks {
                return Err(s_false());
            }
            blocks.push(val);
        }
        for level in 0..3u32 {
            if blocks.len() == num_blocks {
                break;
            }
            let val = get_u32(p, 4 * (NUM_DIRECT_NODE_BLOCKS + level as usize));
            if val as u64 >= self.h.num_blocks || val == 0 {
                return Err(s_false());
            }
            self.fill_file_blocks2(stream, val, level, num_blocks, &mut blocks)?;
        }
        Ok(blocks)
    }

    fn fill_extents(&self, stream: &InStreamRef, p: &[u8], extents: &mut Vec<Extent>, parent_depth: i32) -> Result<()> {
        let eth = ExtentTreeHeader::parse(p).ok_or_else(s_false)?;
        if parent_depth >= 0 && eth.depth as i32 != parent_depth - 1 {
            return Err(s_false());
        }
        if 12 + 12 * eth.num_entries as usize > p.len() || eth.depth >= NUM_TREE_LEVELS_MAX {
            return Err(s_false());
        }
        if eth.depth == 0 {
            for i in 0..eth.num_entries as usize {
                let e = Extent::parse(&p[12 + i * 12..]);
                if e.phy_start == 0
                    || e.phy_start > self.h.num_blocks
                    || e.phy_start + e.len as u64 > self.h.num_blocks
                    || !e.is_len_ok()
                    || !update_extents(extents, e.virt_block)
                {
                    return Err(s_false());
                }
                extents.push(e);
            }
            return Ok(());
        }
        let mut temp = vec![0u8; 1usize << self.h.block_bits];
        for i in 0..eth.num_entries as usize {
            let q = &p[12 + i * 12..];
            let virt_block = get_u32(q, 0);
            let phy_leaf = get_u32(q, 4) as u64 | ((get_u16(q, 8) as u64) << 32);
            if phy_leaf == 0 || phy_leaf >= self.h.num_blocks || !update_extents(extents, virt_block) {
                return Err(s_false());
            }
            self.read_block(stream, phy_leaf, &mut temp)?;
            self.fill_extents(stream, &temp, extents, eth.depth as i32)?;
        }
        Ok(())
    }

    fn get_stream_node(&self, stream: &InStreamRef, node: &Node) -> Result<Option<InStreamRef>> {
        let r = (|| -> Result<InStreamRef> {
            if !node.is_flags_extents() && node.num_blocks == 0 && node.file_size < NODE_BLOCK_FIELD_SIZE as u64 {
                return Ok(Arc::new(MemInStream::new(node.block[..node.file_size as usize].to_vec())));
            }
            if node.file_size >= 1u64 << 63 {
                return Err(s_false());
            }
            let bb = self.h.block_bits;
            let num_blocks64 = (node.file_size + ((1u64 << bb) - 1)) >> bb;
            if num_blocks64 > u32::MAX as u64 {
                return Err(s_false());
            }
            if node.is_flags_extents() {
                let mut extents = Vec::new();
                self.fill_extents(stream, &node.block, &mut extents, -1)?;
                let end = extents.last().map(|e| e.virt_end()).unwrap_or(0);
                if (end as u64) < num_blocks64 {
                    add_skip_extents(&mut extents, end, (num_blocks64 - end as u64) as u32);
                }
                Ok(Arc::new(ExtStream { stream: stream.clone(), block_bits: bb, size: node.file_size, extents }))
            } else {
                let spec_bits = if node.is_flags_huge() { 0 } else { bb - 9 };
                if node.num_blocks & ((1u64 << spec_bits) - 1) != 0 {
                    return Err(s_false());
                }
                let vector = self.fill_file_blocks(stream, &node.block, num_blocks64 as usize)?;
                Ok(Arc::new(ClusterStream { stream: stream.clone(), block_bits: bb, size: node.file_size, vector }))
            }
        })();
        match r {
            Ok(s) => Ok(Some(s)),
            Err(e) if is_false(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

impl InArchive for ExtHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        match self.open2(&stream, cb) {
            Ok(()) => {
                self.stream = Some(stream);
                Ok(())
            }
            Err(e) => {
                self.clear_refs();
                if is_false(&e) { Err(SzError::NotArchive) } else { Err(e) }
            }
        }
    }

    fn close(&mut self) {
        self.total_read = 0;
        self.total_read_prev = 0;
        self.phy_size = 0;
        self.is_arc = false;
        self.headers_error = false;
        self.headers_warning = false;
        self.links_error = false;
        self.is_utf = true;
        self.clear_refs();
    }

    fn num_items(&self) -> u32 {
        (self.items.len() + self.aux_items.len()) as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let idx = index as usize;
        if idx >= self.items.len() {
            if idx >= self.items.len() + self.aux_items.len() {
                return Ok(PropValue::Empty);
            }
            return Ok(match prop {
                PropId::Path | PropId::Name => PropValue::Str(self.aux_items[idx - self.items.len()].to_string()),
                PropId::IsDir => PropValue::Bool(true),
                _ => PropValue::Empty,
            });
        }
        let item = &self.items[idx];
        let node = self.node_of(idx);
        let is_dir = node.is_dir();
        Ok(match prop {
            PropId::Path => PropValue::Str(bytes_to_string(self.is_utf, &self.get_path(idx))),
            PropId::Name => PropValue::Str(bytes_to_string(self.is_utf, &item.name)),
            PropId::IsDir => {
                let mut d = is_dir;
                if item.sym_link_item_index >= 0 {
                    d = self.node_of(item.sym_link_item_index as usize).is_dir();
                }
                PropValue::Bool(d)
            }
            PropId::Size if !is_dir => PropValue::U64(node.file_size),
            PropId::PackSize if !is_dir => self.get_pack_size(idx).map(PropValue::U64).unwrap_or_default(),
            PropId::PosixAttrib => PropValue::U32(node.mode as u32),
            PropId::MTime => ext_time_prop(node.mtime),
            PropId::CTime => ext_time_prop(node.ctime),
            PropId::ATime => ext_time_prop(node.atime),
            PropId::ChangeTime => ext_time_prop(node.change_time),
            PropId::UserId => PropValue::U32(node.uid),
            PropId::GroupId => PropValue::U32(node.gid),
            PropId::Links => PropValue::U32(node.num_links),
            PropId::INode => PropValue::U32(item.node),
            PropId::StreamId if !is_dir => PropValue::U32(item.node),
            PropId::Characts => PropValue::Str(flags_to_string(&NODE_FLAGS, node.flags)),
            PropId::SymLink if node.sym_link_index >= 0 => {
                PropValue::Str(bytes_to_string(self.is_utf, &self.sym_links[node.sym_link_index as usize]))
            }
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        let h = &self.h;
        Ok(match prop {
            PropId::IsTree => PropValue::Bool(true),
            PropId::INode => PropValue::Bool(true),
            PropId::ClusterSize => PropValue::U32(1u32 << h.block_bits),
            PropId::FreeSpace => PropValue::U64(h.num_free_blocks << h.block_bits),
            PropId::CTime => unix_time_prop(h.ctime),
            PropId::MTime => unix_time_prop(h.write_time),
            PropId::HostOS => PropValue::Str(type_to_string(&HOST_OS, h.creator_os)),
            PropId::Id => {
                if h.uuid.iter().any(|&b| b != 0) {
                    PropValue::Str(h.uuid.iter().map(|b| format!("{b:02x}")).collect())
                } else {
                    PropValue::Empty
                }
            }
            PropId::CodePage if self.is_utf => PropValue::Str("UTF-8".into()),
            PropId::ShortComment | PropId::VolumeName => PropValue::Str(fixed_str(self.is_utf, &h.vol_name)),
            PropId::Characts => PropValue::Str(flags_to_string(&FEATURE_COMPAT_FLAGS, h.feature_compat)),
            PropId::PhySize => PropValue::U64(self.phy_size),
            PropId::ErrorFlags => {
                use sz_core::error::error_flags::*;
                let mut v = 0;
                if !self.is_arc {
                    v |= IS_NOT_ARC;
                }
                if self.links_error || self.headers_error {
                    v |= HEADERS_ERROR;
                }
                if self.stream.is_none() && v == 0 && self.is_arc {
                    v = HEADERS_ERROR;
                }
                if v != 0 { PropValue::U32(v) } else { PropValue::Empty }
            }
            PropId::WarningFlags => {
                if self.headers_warning {
                    PropValue::U32(sz_core::error::error_flags::HEADERS_ERROR)
                } else {
                    PropValue::Empty
                }
            }
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        ITEM_PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        ARC_PROPS
    }

    fn user_archive_props(&self) -> Vec<(&'static str, PropValue)> {
        self.extra_archive_props()
    }

    fn archive_prop_layout(&self) -> Vec<PropSlot> {
        ARC_LAYOUT.to_vec()
    }

    fn item_parent(&self, index: u32) -> Option<(u32, bool)> {
        self.parent(index).map(|p| (p, false))
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let all: Vec<u32>;
        let indices: &[u32] = match indices {
            Some(i) => i,
            None => {
                all = (0..self.num_items()).collect();
                &all
            }
        };
        if indices.is_empty() {
            return Ok(());
        }
        let mut total = 0u64;
        for &i in indices {
            if (i as usize) < self.items.len() {
                let n = self.node_of(i as usize);
                if !n.is_dir() {
                    total += n.file_size;
                }
            }
        }
        cb.set_total(total);

        let workers = (sz_core_threads()).min(indices.len());
        if workers > 1 && cb.allow_parallel() {
            return self.extract_parallel(indices, test, cb, workers);
        }
        let mut buf = Vec::new();
        let mut completed = 0u64;
        for &index in indices {
            cb.set_completed(completed)?;
            let base = completed;
            self.extract_one(index, test, cb, &mut buf, &|d| cb.set_completed(base + d))?;
            if (index as usize) < self.items.len() {
                let n = self.node_of(index as usize);
                if !n.is_dir() {
                    completed += n.file_size;
                }
            }
        }
        cb.set_completed(completed)?;
        Ok(())
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        if index as usize >= self.items.len() || self.node_of(index as usize).is_dir() {
            return Ok(None);
        }
        self.item_stream_inner(index)
    }
}

fn sz_core_threads() -> usize {
    crate::common::sys::number_of_processors() as usize
}

impl ExtHandler {
    /// Parallel variant of the extract loop: items are independent byte ranges of the image, so
    /// workers read them with positional reads concurrently (an extension over 7-Zip, which
    /// extracts sequentially).
    fn extract_parallel(&self, indices: &[u32], test: bool, cb: &dyn ExtractCallback, workers: usize) -> Result<()> {
        let next = AtomicUsize::new(0);
        let abort = AtomicBool::new(false);
        let first_error: Mutex<Option<SzError>> = Mutex::new(None);
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    let mut buf = Vec::new();
                    loop {
                        if abort.load(Ordering::Relaxed) {
                            return;
                        }
                        let k = next.fetch_add(1, Ordering::Relaxed);
                        if k >= indices.len() {
                            return;
                        }
                        let index = indices[k];
                        let reported = std::sync::atomic::AtomicU64::new(0);
                        let progress = |d: u64| {
                            let prev = reported.swap(d, Ordering::Relaxed);
                            if d > prev {
                                cb.add_completed(d - prev)?;
                            }
                            cb.check_break()
                        };
                        let r = self.extract_one(index, test, cb, &mut buf, &progress).and_then(|_| {
                            let size = if (index as usize) < self.items.len() && !self.node_of(index as usize).is_dir() {
                                self.node_of(index as usize).file_size
                            } else {
                                0
                            };
                            cb.add_completed(size.saturating_sub(reported.load(Ordering::Relaxed)))
                        });
                        if let Err(e) = r {
                            abort.store(true, Ordering::Relaxed);
                            let mut fe = first_error.lock().unwrap();
                            if fe.is_none() {
                                *fe = Some(e);
                            }
                            return;
                        }
                    }
                });
            }
        });
        match first_error.into_inner().unwrap() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

const K_HEADER_SIZE: usize = 2 * 1024;
const K_HEADER_DATA_OFFSET: usize = 1024;

/// IsArc_Ext_PhySize: returns the check result and the physical size (`NumBlocks << BlockBits`).
pub fn is_arc_ext_phy_size(p: &[u8]) -> (IsArcResult, u64) {
    if p.len() < K_HEADER_SIZE {
        return (IsArcResult::NeedMoreInput, 0);
    }
    match Header::parse(&p[K_HEADER_DATA_OFFSET..]) {
        Some(h) => (IsArcResult::Yes, h.get_phy_size()),
        None => (IsArcResult::No, 0),
    }
}

/// IsArc_Ext.
pub fn is_arc_ext(p: &[u8]) -> IsArcResult {
    is_arc_ext_phy_size(p).0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc16_known() {
        // CRC-16/ARC-style table with init 0xFFFF (CRC-16/MODBUS): "123456789" -> 0x4B37.
        assert_eq!(crc16_update(0xFFFF, b"123456789"), 0x4B37);
    }

    #[test]
    fn flags_strings() {
        assert_eq!(flags_to_string(&NODE_FLAGS, 0), "");
        assert_eq!(flags_to_string(&NODE_FLAGS, NODE_FLAGS_EXTENTS), "EXTENTS");
        assert_eq!(flags_to_string(&FEATURE_COMPAT_FLAGS, 0x1000 | 4), "HAS_JOURNAL 0x1000");
        assert_eq!(type_to_string(&HOST_OS, 9), "9");
    }

    #[test]
    fn ext_times() {
        let t = ext_time_prop(ExtTime { val: 1, extra: 5 << 2 }).as_time().unwrap();
        assert_eq!(t.to_unix(), (1, 5));
        assert!(ext_time_prop(ExtTime::default()).is_empty());
        // epoch bits extend past 2038
        let t = ext_time_prop(ExtTime { val: 0, extra: 1 }).as_time().unwrap();
        assert_eq!(t.to_unix().0, 1i64 << 32);
    }

    #[test]
    fn skip_extents() {
        let mut v = Vec::new();
        assert!(update_extents(&mut v, 70000));
        assert_eq!(v.len(), 3);
        assert_eq!(v.last().unwrap().virt_end(), 70000);
        assert!(!v[0].is_inited);
    }

    #[test]
    fn not_ext() {
        assert_eq!(is_arc_ext(&[0u8; 100]), IsArcResult::NeedMoreInput);
        assert_eq!(is_arc_ext(&[0u8; 4096]), IsArcResult::No);
    }
}
