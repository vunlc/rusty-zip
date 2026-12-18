//! Port of 7z2606-src/CPP/7zip/Archive/ApfsHandler.cpp (APFS container / volume reader,
//! APFS_SHOW_ALT_STREAMS enabled as in 7-Zip) plus the CExtentsStream of
//! CPP/7zip/Common/LimitedStreams.cpp.

use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use sz_core::error::error_flags;
use sz_core::stream::{InStreamReader, MemInStream};
use sz_core::time::{local_offset_secs, prec, TICKS_PER_SEC, UNIX_EPOCH_TICKS};
use sz_core::util::{get_u16, get_u32, get_u64};
use sz_core::{
    AskMode, ExtractCallback, FileTime, InArchive, InStream, InStreamRef, IsArcResult, OpResult, OpenCallback,
    Progress, PropId, PropValue, Result, SzError,
};

use crate::common::item_name_utils::normalize_slashes_in_file_name_for_os_path;
use crate::hfs::decmpfs::{methods_mask_to_prop, CompressHeader, DecmpfsDecoder};

const VI_MINUS1: u32 = u32::MAX;

#[inline]
fn is_vi_def(x: u32) -> bool {
    x != VI_MINUS1
}

/// S_FALSE inside the open code: the container can't be opened.
fn sfalse<T>() -> Result<T> {
    Err(SzError::NotArchive)
}

const OBJECT_TYPE_NX_SUPERBLOCK: u32 = 0x1;
const OBJECT_TYPE_BTREE: u32 = 0x2;
const OBJECT_TYPE_BTREE_NODE: u32 = 0x3;
const OBJECT_TYPE_OMAP: u32 = 0xb;
const OBJECT_TYPE_FS: u32 = 0xd;
const OBJECT_TYPE_FSTREE: u32 = 0xe;
const OBJECT_TYPE_INTEGRITY_META: u32 = 0x1e;
const OBJECT_TYPE_FEXT_TREE: u32 = 0x1f;
const OBJ_PHYSICAL: u32 = 0x4000_0000;
const OBJECT_TYPE_MASK: u32 = 0x0000_ffff;

const NX_MAX_FILE_SYSTEMS: u32 = 100;

const APFS_INCOMPAT_CASE_INSENSITIVE: u64 = 1 << 0;
const APFS_INCOMPAT_NORMALIZATION_INSENSITIVE: u64 = 1 << 3;
const APFS_INCOMPAT_SEALED_VOLUME: u64 = 1 << 5;

const G_APFS_INCOMPAT_FLAGS: &[&str] = &[
    "CASE_INSENSITIVE",
    "DATALESS_SNAPS",
    "ENC_ROLLED",
    "NORMALIZATION_INSENSITIVE",
    "INCOMPLETE_RESTORE",
    "SEALED_VOLUME",
];

const K_SIGNATURE_OFFSET: usize = 32;
const K_APFS_HEADER_SIZE: usize = 1 << 12;
const OID_NX_SUPERBLOCK: u64 = 1;

/// Fletcher64 (size must be 4 bytes aligned).
fn fletcher64(data: &[u8]) -> u64 {
    const MAX32: u64 = 0xffff_ffff;
    let mut a: u64 = 0;
    let mut b: u64 = 0;
    for c in data.chunks_exact(4) {
        a += u32::from_le_bytes([c[0], c[1], c[2], c[3]]) as u64;
        b += a;
    }
    a %= MAX32;
    b %= MAX32;
    b = (MAX32 - ((a + b) % MAX32)) as u32 as u64;
    a = (MAX32 - ((a + b) % MAX32)) as u32 as u64;
    (a << 32) | b
}

fn check_fletcher64(p: &[u8]) -> bool {
    fletcher64(&p[8..]) == get_u64(p, 0)
}

fn get_log_size(size: u32) -> u32 {
    for k in 0..32 {
        if (1u32 << k) == size {
            return k;
        }
    }
    32
}

/// obj_phys_t
#[derive(Clone, Copy, Default)]
struct Phys {
    oid: u64,
    #[allow(dead_code)]
    xid: u64,
    type_: u32,
    subtype: u32,
}

impl Phys {
    fn parse(p: &[u8]) -> Self {
        Phys { oid: get_u64(p, 8), xid: get_u64(p, 0x10), type_: get_u32(p, 0x18), subtype: get_u32(p, 0x1C) }
    }
    fn get_type(&self) -> u32 {
        self.type_ & OBJECT_TYPE_MASK
    }
}

#[derive(Clone, Copy, Default)]
struct Uuid([u8; 16]);

impl Uuid {
    fn hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// nx_superblock_t (the fields 7-Zip uses).
#[derive(Clone, Default)]
struct SuperBlock {
    block_size: u32,
    block_size_log: u32,
    block_count: u64,
    uuid: Uuid,
    omap_oid: u64,
    max_file_systems: u32,
    fs_oid: Vec<u64>,
}

impl SuperBlock {
    fn parse(p: &[u8]) -> Option<SuperBlock> {
        let o = Phys::parse(p);
        if o.oid != OID_NX_SUPERBLOCK || o.get_type() != OBJECT_TYPE_NX_SUPERBLOCK || o.subtype != 0 {
            return None;
        }
        if &p[K_SIGNATURE_OFFSET..K_SIGNATURE_OFFSET + 4] != b"NXSB" {
            return None;
        }
        if !check_fletcher64(&p[..K_APFS_HEADER_SIZE]) {
            return None;
        }
        let block_size = get_u32(p, 0x24);
        let log = get_log_size(block_size);
        // don't change it. Some code requires (block_size <= 16)
        if !(12..=16).contains(&log) {
            return None;
        }
        let block_count = get_u64(p, 0x28);
        const ARC_SIZE_MAX: u64 = 1 << 62;
        if block_count > (ARC_SIZE_MAX >> log) {
            return None;
        }
        let mut uuid = Uuid::default();
        uuid.0.copy_from_slice(&p[0x48..0x58]);
        let max_file_systems = get_u32(p, 0xb4);
        if max_file_systems > NX_MAX_FILE_SYSTEMS {
            return None;
        }
        // CSuperBlock2
        let fs_oid = (0..NX_MAX_FILE_SYSTEMS as usize).map(|i| get_u64(p, 0xb8 + i * 8)).collect();
        Some(SuperBlock {
            block_size,
            block_size_log: log,
            block_count,
            uuid,
            omap_oid: get_u64(p, 0xa0),
            max_file_systems,
            fs_oid,
        })
    }
}

const APFS_HASH_SHA256: u32 = 1;
const APFS_HASH_MAX: u32 = 4;
const APFS_HASH_MAX_SIZE: usize = 64;
const G_HASH_TYPES: &[Option<&str>] = &[None, Some("SHA256"), Some("SHA512_256"), Some("SHA384"), Some("SHA512")];

fn get_hash_size(hash_type: u32) -> u32 {
    if !(APFS_HASH_SHA256..=APFS_HASH_MAX).contains(&hash_type) {
        return 0;
    }
    if hash_type == APFS_HASH_SHA256 {
        return 32;
    }
    hash_type * 16
}

/// integrity_meta_phys_t
#[derive(Clone)]
struct IntegrityMeta {
    im_flags: u32,
    im_hash_type: u32,
    hash_size: u32,
    hash: [u8; APFS_HASH_MAX_SIZE],
}

impl Default for IntegrityMeta {
    fn default() -> Self {
        IntegrityMeta { im_flags: 0, im_hash_type: 0, hash_size: 0, hash: [0; APFS_HASH_MAX_SIZE] }
    }
}

impl IntegrityMeta {
    fn is_sha256(&self) -> bool {
        self.im_hash_type == APFS_HASH_SHA256
    }
    fn parse(&mut self, p: &[u8], oid: u64) -> bool {
        if !check_fletcher64(p) {
            return false;
        }
        let o = Phys::parse(p);
        if o.get_type() != OBJECT_TYPE_INTEGRITY_META || o.oid != oid {
            return false;
        }
        self.im_flags = get_u32(p, 0x24);
        self.im_hash_type = get_u32(p, 0x28);
        let root_hash_offset = get_u32(p, 0x2C) as usize;
        let hash_size = get_hash_size(self.im_hash_type);
        self.hash_size = hash_size;
        if root_hash_offset >= p.len() || p.len() - root_hash_offset < hash_size as usize {
            return false;
        }
        self.hash[..hash_size as usize].copy_from_slice(&p[root_hash_offset..root_hash_offset + hash_size as usize]);
        true
    }
}

/// omap_phys_t: returns tree_oid.
fn parse_omap_phys(p: &[u8], oid: u64) -> Option<u64> {
    if !check_fletcher64(p) {
        return None;
    }
    let o = Phys::parse(p);
    if o.get_type() != OBJECT_TYPE_OMAP || o.oid != oid {
        return None;
    }
    Some(get_u64(p, 0x30))
}

const BTNODE_ROOT: u16 = 1 << 0;
const BTNODE_LEAF: u16 = 1 << 1;
const BTNODE_FIXED_KV_SIZE: u16 = 1 << 2;
const BTNODE_HASHED: u16 = 1 << 3;
const BTNODE_NOHEADER: u16 = 1 << 4;

const K_TOC_OFFSET: usize = 0x38;
const K_OBJ_PHYS_SIZE: usize = 0x20;

/// btree_node_phys
struct BTreeNodePhys {
    ophys: Phys,
    flags: u16,
    level: u16,
    nkeys: u32,
    ts_off: u16,
    ts_len: u16,
}

impl BTreeNodePhys {
    fn parse(p: &[u8], no_header: bool) -> Option<Self> {
        let flags = get_u16(p, 0x20);
        let mut n = BTreeNodePhys {
            ophys: Phys::default(),
            flags,
            level: get_u16(p, 0x22),
            nkeys: get_u32(p, 0x24),
            ts_off: get_u16(p, 0x28),
            ts_len: get_u16(p, 0x2A),
        };
        if no_header {
            if p[..K_OBJ_PHYS_SIZE].iter().any(|&b| b != 0) {
                return None;
            }
        } else {
            if !check_fletcher64(p) {
                return None;
            }
            n.ophys = Phys::parse(p);
        }
        if ((flags & BTNODE_NOHEADER) != 0) != no_header {
            return None;
        }
        Some(n)
    }
    fn is_fixed_kv_size(&self) -> bool {
        self.flags & BTNODE_FIXED_KV_SIZE != 0
    }
    fn is_hashed(&self) -> bool {
        self.flags & BTNODE_HASHED != 0
    }
}

const BTREE_EPHEMERAL: u32 = 1 << 3;
const BTREE_PHYSICAL: u32 = 1 << 4;
const BTREE_NOHEADER: u32 = 1 << 8;
const K_BTREE_INFO_SIZE: usize = 0x28;

/// btree_info
#[derive(Clone, Copy, Default)]
struct BTreeInfo {
    flags: u32,
    key_size: u32,
    val_size: u32,
    key_count: u64,
    node_count: u64,
}

impl BTreeInfo {
    fn parse(p: &[u8]) -> Self {
        BTreeInfo {
            flags: get_u32(p, 0),
            key_size: get_u32(p, 8),
            val_size: get_u32(p, 12),
            key_count: get_u64(p, 0x18),
            node_count: get_u64(p, 0x20),
        }
    }
    fn is_ephemeral(&self) -> bool {
        self.flags & BTREE_EPHEMERAL != 0
    }
    fn is_physical(&self) -> bool {
        self.flags & BTREE_PHYSICAL != 0
    }
    fn is_noheader(&self) -> bool {
        self.flags & BTREE_NOHEADER != 0
    }
}

const APFS_MODIFIED_NAMELEN: usize = 32;
const SIZEOF_APFS_MODIFIED_BY: usize = APFS_MODIFIED_NAMELEN + 16;
const APFS_MAX_HIST: usize = 8;
const APFS_VOLNAME_LEN: usize = 256;

#[derive(Clone, Copy, Default)]
struct ModifiedBy {
    id: [u8; APFS_MODIFIED_NAMELEN],
    timestamp: u64,
    last_xid: u64,
}

impl ModifiedBy {
    fn parse(p: &[u8]) -> Self {
        let mut id = [0u8; APFS_MODIFIED_NAMELEN];
        id.copy_from_slice(&p[..APFS_MODIFIED_NAMELEN]);
        ModifiedBy {
            id,
            timestamp: get_u64(p, APFS_MODIFIED_NAMELEN),
            last_xid: get_u64(p, APFS_MODIFIED_NAMELEN + 8),
        }
    }
}

/// apfs_superblock_t (CApfs).
#[derive(Clone)]
struct Apfs {
    fs_index: u32,
    incompatible_features: u64,
    unmount_time: u64,
    fs_alloc_count: u64,
    omap_oid: u64,
    root_tree_oid: u64,
    num_files: u64,
    num_directories: u64,
    num_symlinks: u64,
    num_other_fsobjects: u64,
    num_snapshots: u64,
    total_blocks_alloced: u64,
    total_blocks_freed: u64,
    vol_uuid: Uuid,
    #[allow(dead_code)]
    last_mod_time: u64,
    formatted_by: ModifiedBy,
    modified_by: [ModifiedBy; APFS_MAX_HIST],
    volname: Vec<u8>,
    integrity_meta_oid: u64,
    fext_tree_oid: u64,
    fext_tree_type: u32,
}

impl Apfs {
    fn get_total_items(&self) -> u64 {
        self.num_files
            .wrapping_add(self.num_directories)
            .wrapping_add(self.num_symlinks)
            .wrapping_add(self.num_other_fsobjects)
    }
    fn is_hashed_name(&self) -> bool {
        self.incompatible_features & (APFS_INCOMPAT_CASE_INSENSITIVE | APFS_INCOMPAT_NORMALIZATION_INSENSITIVE) != 0
    }

    fn parse(p: &[u8]) -> Option<Apfs> {
        let o = Phys::parse(p);
        if get_u32(p, 32) != 0x4253_5041 {
            // "APSB"
            return None;
        }
        if o.get_type() != OBJECT_TYPE_FS {
            return None;
        }
        if !check_fletcher64(p) {
            return None;
        }
        let mut uuid = Uuid::default();
        uuid.0.copy_from_slice(&p[0xf0..0x100]);
        let mut q = 0x110;
        let formatted_by = ModifiedBy::parse(&p[q..]);
        q += SIZEOF_APFS_MODIFIED_BY;
        let mut modified_by = [ModifiedBy::default(); APFS_MAX_HIST];
        for m in modified_by.iter_mut() {
            *m = ModifiedBy::parse(&p[q..]);
            q += SIZEOF_APFS_MODIFIED_BY;
        }
        let volname = p[q..q + APFS_VOLNAME_LEN].to_vec();
        q += APFS_VOLNAME_LEN;
        Some(Apfs {
            fs_index: get_u32(p, 0x24),
            incompatible_features: get_u64(p, 0x38),
            unmount_time: get_u64(p, 0x40),
            fs_alloc_count: get_u64(p, 0x58),
            omap_oid: get_u64(p, 0x80),
            root_tree_oid: get_u64(p, 0x88),
            num_files: get_u64(p, 0xb8),
            num_directories: get_u64(p, 0xc0),
            num_symlinks: get_u64(p, 0xc8),
            num_other_fsobjects: get_u64(p, 0xd0),
            num_snapshots: get_u64(p, 0xd8),
            total_blocks_alloced: get_u64(p, 0xe0),
            total_blocks_freed: get_u64(p, 0xe8),
            vol_uuid: uuid,
            last_mod_time: get_u64(p, 0x100),
            formatted_by,
            modified_by,
            volname,
            integrity_meta_oid: get_u64(p, q + 0x40),
            fext_tree_oid: get_u64(p, q + 0x48),
            fext_tree_type: get_u32(p, q + 0x50),
        })
    }
}

const OBJ_ID_MASK: u64 = 0x0fff_ffff_ffff_ffff;
const OBJ_TYPE_SHIFT: u32 = 60;

const APFS_TYPE_SNAP_METADATA: u32 = 1;
const APFS_TYPE_INODE: u32 = 3;
const APFS_TYPE_XATTR: u32 = 4;
const APFS_TYPE_SIBLING_LINK: u32 = 5;
const APFS_TYPE_DSTREAM_ID: u32 = 6;
const APFS_TYPE_FILE_EXTENT: u32 = 8;
const APFS_TYPE_DIR_REC: u32 = 9;
const APFS_TYPE_SIBLING_MAP: u32 = 12;
const APFS_TYPE_FILE_INFO: u32 = 13;

const J_DREC_LEN_MASK: u32 = 0x0000_03ff;
const K_SIZEOF_J_DREC_VAL: usize = 0x12;

const MY_LIN_DT_UNKNOWN: u16 = 0;
const MY_LIN_DT_DIR: u16 = 4;
const MY_LIN_S_IFMT: u32 = 0o170000;
const MY_LIN_S_IFDIR: u32 = 0o040000;
const MY_LIN_S_IFLNK: u32 = 0o120000;
const MY_LIN_S_IFREG: u32 = 0o100000;

/// j_drec_val
#[derive(Clone, Copy, Default)]
struct DrecVal {
    file_id: u64,
    date_added: u64,
    flags: u16,
}

impl DrecVal {
    fn parse(p: &[u8]) -> Self {
        DrecVal { file_id: get_u64(p, 0), date_added: get_u64(p, 8), flags: get_u16(p, 0x10) }
    }
    fn is_flags_unknown(&self) -> bool {
        self.flags == MY_LIN_DT_UNKNOWN
    }
    fn is_flags_dir(&self) -> bool {
        self.flags == MY_LIN_DT_DIR
    }
}

/// CItem: a directory record.
#[derive(Clone)]
struct Item {
    parent_id: u64,
    name: Vec<u8>,
    val: DrecVal,
    parent_item_index: u32,
    ref_index: u32,
}

const ROOT_DIR_INO_NUM: u64 = 2;
const PRIV_DIR_INO_NUM: u64 = 3;

const INODE_HAS_UNCOMPRESSED_SIZE: u64 = 0x0004_0000;

const G_INODE_FLAGS: &[&str] = &[
    "IS_APFS_PRIVATE",
    "MAINTAIN_DIR_STATS",
    "DIR_STATS_ORIGIN",
    "PROT_CLASS_EXPLICIT",
    "WAS_CLONED",
    "FLAG_UNUSED",
    "HAS_SECURITY_EA",
    "BEING_TRUNCATED",
    "HAS_FINDER_INFO",
    "IS_SPARSE",
    "WAS_EVER_CLONED",
    "ACTIVE_FILE_TRIMMED",
    "PINNED_TO_MAIN",
    "PINNED_TO_TIER2",
    "HAS_RSRC_FORK",
    "NO_RSRC_FORK",
    "ALLOCATION_SPILLEDOVER",
    "FAST_PROMOTE",
    "HAS_UNCOMPRESSED_SIZE",
    "IS_PURGEABLE",
    "WANTS_TO_BE_PURGEABLE",
    "IS_SYNC_ROOT",
    "SNAPSHOT_COW_EXEMPTION",
];

const G_INODE_BSD_FLAGS: &[&str] = &[
    "UF_NODUMP",
    "UF_IMMUTABLE",
    "UF_APPEND",
    "UF_OPAQUE",
    "UF_NOUNLINK",
    "UF_COMPRESSED",
    "UF_TRACKED",
    "UF_DATAVAULT",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "UF_HIDDEN",
    "SF_ARCHIVE",
    "SF_IMMUTABLE",
    "SF_APPEND",
    "SF_RESTRICTED",
    "SF_NOUNLINK",
    "SF_SNAPSHOT",
];

const INO_EXT_TYPE_NAME: u8 = 4;
const INO_EXT_TYPE_DSTREAM: u8 = 8;

const K_SIZEOF_J_DSTREAM: usize = 8 * 5;

/// j_dstream
#[derive(Clone, Copy, Default)]
struct DStream {
    size: u64,
    alloced_size: u64,
    #[allow(dead_code)]
    default_crypto_id: u64,
    total_bytes_written: u64,
    total_bytes_read: u64,
}

impl DStream {
    fn parse(p: &[u8]) -> Self {
        DStream {
            size: get_u64(p, 0),
            alloced_size: get_u64(p, 8),
            default_crypto_id: get_u64(p, 0x10),
            total_bytes_written: get_u64(p, 0x18),
            total_bytes_read: get_u64(p, 0x20),
        }
    }
}

const K_SIZEOF_J_FILE_EXTENT_VAL: usize = 8 * 3;
const J_FILE_EXTENT_LEN_MASK: u64 = 0x00ff_ffff_ffff_ffff;

#[derive(Clone, Copy, Default)]
struct Extent {
    logical_offset: u64,
    len_and_flags: u64,
    phys_block_num: u64,
}

impl Extent {
    fn get_end_offset(&self) -> u64 {
        self.logical_offset.wrapping_add(self.len_and_flags & J_FILE_EXTENT_LEN_MASK)
    }
}

const XATTR_DATA_STREAM: u32 = 1 << 0;
const XATTR_DATA_EMBEDDED: u32 = 1 << 1;

/// CAttr: extended attribute.
#[derive(Clone, Default)]
struct Attr {
    name: Vec<u8>,
    flags: u32,
    dstream_defined: bool,
    need_show: bool,
    data: Vec<u8>,
    dstream: DStream,
    id: u64,
}

impl Attr {
    fn is_dstream_ok_for_sym_link(&self) -> bool {
        self.dstream_defined && self.dstream.size <= (1 << 12) && self.dstream.size != 0
    }
    fn get_size(&self) -> u64 {
        if self.dstream_defined { self.dstream.size } else { self.data.len() as u64 }
    }
    fn clear(&mut self) {
        self.dstream_defined = false;
        self.need_show = true;
        self.data = Vec::new();
        self.name.clear();
    }
    fn is_stream(&self) -> bool {
        self.flags & XATTR_DATA_STREAM != 0
    }
    fn is_embedded(&self) -> bool {
        self.flags & XATTR_DATA_EMBEDDED != 0
    }
}

/// CNode: j_inode_val_t plus collected records.
#[derive(Clone)]
struct Node {
    item_index: u32,
    num_calced_links: u32,
    parent_id: u64,
    private_id: u64,
    create_time: u64,
    mod_time: u64,
    change_time: u64,
    access_time: u64,
    internal_flags: u64,
    /// nchildren (directories) / nlink (other inodes).
    nlink: u32,
    write_generation_counter: u32,
    bsd_flags: u32,
    owner: u32,
    group: u32,
    mode: u16,
    uncompressed_size: u64,
    dstream: DStream,
    primary_name: Vec<u8>,
    dstream_defined: bool,
    refcnt_defined: bool,
    #[allow(dead_code)]
    refcnt: u32,
    extents: Vec<Extent>,
    attrs: Vec<Attr>,
    sym_link_index: u32,
    decmpfs_index: u32,
    resource_index: u32,
    compress_header: CompressHeader,
}

const K_SIZEOF_J_INODE_VAL: usize = 0x5c;

impl Node {
    fn parse(p: &[u8]) -> Self {
        Node {
            item_index: VI_MINUS1,
            num_calced_links: 0,
            parent_id: get_u64(p, 0),
            private_id: get_u64(p, 8),
            create_time: get_u64(p, 0x10),
            mod_time: get_u64(p, 0x18),
            change_time: get_u64(p, 0x20),
            access_time: get_u64(p, 0x28),
            internal_flags: get_u64(p, 0x30),
            nlink: get_u32(p, 0x38),
            write_generation_counter: get_u32(p, 0x40),
            bsd_flags: get_u32(p, 0x44),
            owner: get_u32(p, 0x48),
            group: get_u32(p, 0x4c),
            mode: get_u16(p, 0x50),
            uncompressed_size: get_u64(p, 0x54),
            dstream: DStream::default(),
            primary_name: Vec::new(),
            dstream_defined: false,
            refcnt_defined: false,
            refcnt: 0,
            extents: Vec::new(),
            attrs: Vec::new(),
            sym_link_index: VI_MINUS1,
            decmpfs_index: VI_MINUS1,
            resource_index: VI_MINUS1,
            compress_header: CompressHeader::default(),
        }
    }
    fn is_dir(&self) -> bool {
        (self.mode as u32 & MY_LIN_S_IFMT) == MY_LIN_S_IFDIR
    }
    fn is_sym_link(&self) -> bool {
        (self.mode as u32 & MY_LIN_S_IFMT) == MY_LIN_S_IFLNK
    }
    fn has_uncompressed_size(&self) -> bool {
        self.internal_flags & INODE_HAS_UNCOMPRESSED_SIZE != 0
    }
    fn get_type_from_mode(&self) -> u16 {
        self.mode >> 12
    }

    fn get_size(&self, mut attr_index: u32) -> Option<u64> {
        if !is_vi_def(attr_index) {
            if self.dstream_defined {
                return Some(self.dstream.size);
            }
            if self.has_uncompressed_size() {
                return Some(self.uncompressed_size);
            }
            if !self.is_sym_link() {
                return None;
            }
            attr_index = self.sym_link_index;
            if !is_vi_def(attr_index) {
                return None;
            }
        }
        let attr = &self.attrs[attr_index as usize];
        Some(if attr.dstream_defined { attr.dstream.size } else { attr.data.len() as u64 })
    }

    fn get_pack_size(&self, mut attr_index: u32) -> Option<u64> {
        if !is_vi_def(attr_index) {
            if self.dstream_defined {
                return Some(self.dstream.alloced_size);
            }
            if self.is_sym_link() {
                attr_index = self.sym_link_index;
            } else {
                if !self.compress_header.is_correct || !self.compress_header.is_supported {
                    return None;
                }
                let attr = &self.attrs[self.decmpfs_index as usize];
                if !self.compress_header.is_method_resource() {
                    return Some((attr.data.len() as u64).wrapping_sub(self.compress_header.data_pos as u64));
                }
                attr_index = self.resource_index;
            }
            if !is_vi_def(attr_index) {
                return None;
            }
        }
        let attr = &self.attrs[attr_index as usize];
        Some(if attr.dstream_defined { attr.dstream.alloced_size } else { attr.data.len() as u64 })
    }
}

/// CRef
#[derive(Clone, Copy)]
struct Ref {
    item_index: u32,
    node_index: u32,
    parent_ref_index: u32,
    attr_index: u32,
}

impl Ref {
    fn is_alt_stream(&self) -> bool {
        is_vi_def(self.attr_index)
    }
}

#[derive(Clone, Copy)]
struct Ref2 {
    vol_index: u32,
    ref_index: u32,
}

#[derive(Clone)]
struct HashChunk {
    lba: u64,
    hashed_len: u32,
    hash: [u8; APFS_HASH_MAX_SIZE],
}

/// CVol
struct Vol {
    nodes: Vec<Node>,
    node_ids: Vec<u64>,
    items: Vec<Item>,
    refs: Vec<Ref>,
    small_nodes: Vec<Vec<Extent>>,
    small_node_ids: Vec<u64>,
    fext_nodes: Vec<Vec<Extent>>,
    fext_node_ids: Vec<u64>,
    hash_vectors: Vec<Vec<HashChunk>>,
    hash_ids: Vec<u64>,
    start_ref2_index: u32,
    root_ref2_index: u32,
    apfs: Apfs,
    integrity: IntegrityMeta,
    node_not_found: bool,
    there_are_unlinked_nodes: bool,
    wrong_inode_link: bool,
    unsupported_feature: bool,
    unsupported_method: bool,
    num_items_in_private_dir: u32,
    num_alt_streams: u32,
    root_name: String,
}

fn find_in_sorted(v: &[u64], id: u64) -> Option<usize> {
    v.binary_search(&id).ok()
}

/// SetFrom_CalcLen: bytes up to the first NUL (at most `len`).
fn calc_len_str(p: &[u8]) -> &[u8] {
    match p.iter().position(|&b| b == 0) {
        Some(n) => &p[..n],
        None => p,
    }
}

fn utf8_to_unicode(s: &[u8]) -> String {
    String::from_utf8_lossy(s).into_owned()
}

/// Utf8Name_to_InterName
fn utf8_name_to_inter_name(s: &[u8]) -> String {
    let mut u = utf8_to_unicode(s);
    normalize_slashes_in_file_name_for_os_path(&mut u);
    u
}

/// FlagsToString
fn flags_to_string(names: &[&str], flags: u32) -> String {
    let mut s = String::new();
    let mut flags = flags;
    for (i, name) in names.iter().enumerate() {
        let flag = 1u32 << i;
        if flags & flag != 0 && !name.is_empty() {
            if !s.is_empty() {
                s.push(' ');
            }
            s.push_str(name);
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

/// ApfsTimeToFileTime: (FILETIME, ns100).
fn apfs_time_to_file_time(t: u64) -> (u64, u32) {
    let s = t / 1_000_000_000;
    let ns = (t % 1_000_000_000) as u32;
    let v = ((s as i64 as i128 + 11_644_473_600i128) * TICKS_PER_SEC as i128) as u64;
    (v.wrapping_add((ns / 100) as u64), ns % 100)
}

/// ApfsTimeToProp
fn apfs_time_to_prop(t: u64) -> PropValue {
    if t == 0 {
        return PropValue::Empty;
    }
    let (ft, ns100) = apfs_time_to_file_time(t);
    PropValue::Time(FileTime { ticks: ft, prec: prec::NS, ns100: ns100 as u8 })
}

/// ConvertUtcFileTimeToString2(.., kTimestampPrintLevel_NS) in local time (7-Zip's posix
/// FileTimeToLocalFileTime uses the current bias).
fn time_to_string_ns(ft: u64, ns100: u32) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let ft = (ft as i64).wrapping_add(local_offset_secs(now) * TICKS_PER_SEC as i64) as u64;
    if ft >> 63 != 0 {
        return String::new();
    }
    let secs = (ft / TICKS_PER_SEC) as i64 - (UNIX_EPOCH_TICKS / TICKS_PER_SEC) as i64;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (y, mo, d) = sz_core::time::civil_from_days(days);
    format!(
        "{y:04}-{mo:02}-{d:02} {:02}:{:02}:{:02}.{:07}{}{}",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60,
        ft % TICKS_PER_SEC,
        ns100 / 10,
        ns100 % 10
    )
}

fn add_comment_name(s: &mut String, name: &str) {
    s.push_str(name);
    s.push_str(": ");
}

fn add_comment_u64(s: &mut String, name: &str, v: u64) {
    add_comment_name(s, name);
    s.push_str(&v.to_string());
    s.push('\n');
}

fn add_comment_time(s: &mut String, name: &str, v: u64) {
    add_comment_name(s, name);
    let (ft, ns100) = apfs_time_to_file_time(v);
    s.push_str(&time_to_string_ns(ft, ns100));
    s.push('\n');
}

fn add_comment_modified_by(s: &mut String, name: &str, v: &ModifiedBy) {
    add_comment_name(s, name);
    // AString -> UString conversion of single bytes
    s.extend(calc_len_str(&v.id).iter().map(|&b| b as char));
    s.push('\n');
    s.push_str("  ");
    add_comment_time(s, "timestamp", v.timestamp);
    s.push_str("  ");
    add_comment_u64(s, "last_xid", v.last_xid);
}

fn vol_internal_name(apfs: &Apfs) -> String {
    utf8_to_unicode(calc_len_str(&apfs.volname))
}

impl Vol {
    fn new(apfs: Apfs) -> Self {
        Vol {
            nodes: Vec::new(),
            node_ids: Vec::new(),
            items: Vec::new(),
            refs: Vec::new(),
            small_nodes: Vec::new(),
            small_node_ids: Vec::new(),
            fext_nodes: Vec::new(),
            fext_node_ids: Vec::new(),
            hash_vectors: Vec::new(),
            hash_ids: Vec::new(),
            start_ref2_index: 0,
            root_ref2_index: VI_MINUS1,
            apfs,
            integrity: IntegrityMeta::default(),
            node_not_found: false,
            there_are_unlinked_nodes: false,
            wrong_inode_link: false,
            unsupported_feature: false,
            unsupported_method: false,
            num_items_in_private_dir: 0,
            num_alt_streams: 0,
            root_name: String::new(),
        }
    }

    fn there_are_errors(&self) -> bool {
        self.node_not_found || self.there_are_unlinked_nodes || self.wrong_inode_link
    }

    fn add_comment(&self, s: &mut String) {
        let apfs = &self.apfs;
        add_comment_u64(s, "fs_index", apfs.fs_index as u64);
        add_comment_name(s, "volume_name");
        s.push_str(&vol_internal_name(apfs));
        s.push('\n');
        add_comment_name(s, "vol_uuid");
        s.push_str(&apfs.vol_uuid.hex());
        s.push('\n');
        add_comment_name(s, "incompatible_features");
        s.push_str(&flags_to_string(G_APFS_INCOMPAT_FLAGS, apfs.incompatible_features as u32));
        s.push('\n');
        if apfs.integrity_meta_oid != 0 {
            add_comment_name(s, "im_flags");
            s.push_str(&self.integrity.im_flags.to_string());
            s.push('\n');
            add_comment_name(s, "im_hash_type");
            match G_HASH_TYPES.get(self.integrity.im_hash_type as usize).copied().flatten() {
                Some(p) => s.push_str(p),
                None => s.push_str(&self.integrity.im_hash_type.to_string()),
            }
            s.push('\n');
        }
        add_comment_u64(s, "fs_alloc_count", apfs.fs_alloc_count);
        add_comment_u64(s, "num_files", apfs.num_files);
        add_comment_u64(s, "num_directories", apfs.num_directories);
        add_comment_u64(s, "num_symlinks", apfs.num_symlinks);
        add_comment_u64(s, "num_other_fsobjects", apfs.num_other_fsobjects);
        add_comment_u64(s, "Num_Attr_Streams", self.num_alt_streams as u64);
        add_comment_u64(s, "num_snapshots", apfs.num_snapshots);
        add_comment_u64(s, "total_blocks_alloced", apfs.total_blocks_alloced);
        add_comment_u64(s, "total_blocks_freed", apfs.total_blocks_freed);
        add_comment_time(s, "unmounted", apfs.unmount_time);
        add_comment_time(s, "last_modified", apfs.last_mod_time);
        add_comment_modified_by(s, "formatted_by", &apfs.formatted_by);
        for (i, v) in apfs.modified_by.iter().enumerate() {
            if v.last_xid == 0 && v.timestamp == 0 && v.id[0] == 0 {
                continue;
            }
            add_comment_modified_by(s, &format!("modified_by[{i}]"), v);
        }
    }

    /// CVol::FillRefs
    fn fill_refs(&mut self) -> Result<()> {
        self.refs.reserve(self.items.len());
        for i in 0..self.items.len() {
            let id = self.items[i].val.file_id;
            if id == ROOT_DIR_INO_NUM {
                continue;
            }
            if id == PRIV_DIR_INO_NUM && self.num_items_in_private_dir == 0 {
                continue;
            }
            let mut r = Ref { item_index: i as u32, node_index: VI_MINUS1, parent_ref_index: VI_MINUS1, attr_index: VI_MINUS1 };
            let index = find_in_sorted(&self.node_ids, id);
            r.node_index = index.map(|x| x as u32).unwrap_or(VI_MINUS1);
            let item_ref_index = self.refs.len() as u32;
            self.items[i].ref_index = item_ref_index;
            self.refs.push(r);
            let Some(index) = index else {
                self.node_not_found = true;
                continue;
            };
            let item_flags = self.items[i].val;
            let inode = &mut self.nodes[index];
            if !item_flags.is_flags_unknown() && inode.get_type_from_mode() != item_flags.flags {
                self.refs.last_mut().unwrap().node_index = VI_MINUS1;
                self.wrong_inode_link = true;
                continue;
            }
            let is_dir = inode.is_dir();
            if is_dir {
                if is_vi_def(inode.item_index) {
                    // hard links to dirs are not supported
                    self.refs.last_mut().unwrap().node_index = VI_MINUS1;
                    self.wrong_inode_link = true;
                    continue;
                }
                inode.item_index = i as u32;
            }
            inode.num_calced_links += 1;

            // APFS_SHOW_ALT_STREAMS: alt streams only for files
            if !is_dir {
                let num_attrs = inode.attrs.len();
                if num_attrs != 0 {
                    r.parent_ref_index = item_ref_index;
                    for k in 0..num_attrs {
                        let attr = &inode.attrs[k];
                        if !attr.need_show {
                            continue;
                        }
                        if k as u32 == inode.sym_link_index {
                            continue;
                        }
                        r.attr_index = k as u32;
                        self.num_alt_streams += 1;
                        self.refs.push(r);
                    }
                }
            }
        }

        // fill ghost nodes
        for i in 0..self.nodes.len() {
            if self.nodes[i].num_calced_links != 0 {
                continue;
            }
            let id = self.node_ids[i];
            if id == ROOT_DIR_INO_NUM || id == PRIV_DIR_INO_NUM {
                continue;
            }
            self.there_are_unlinked_nodes = true;
            self.refs.push(Ref {
                item_index: VI_MINUS1,
                node_index: i as u32,
                parent_ref_index: VI_MINUS1,
                attr_index: VI_MINUS1,
            });
        }

        // fill Items[*].ParentItemIndex and Refs[*].ParentRefIndex
        let mut prev_id: u64 = u64::MAX;
        let mut prev_parent_item_index = VI_MINUS1;
        for i in 0..self.items.len() {
            let id = self.items[i].parent_id;
            if id != prev_id {
                prev_id = id;
                prev_parent_item_index = VI_MINUS1;
                match find_in_sorted(&self.node_ids, id) {
                    None => continue,
                    Some(index) => prev_parent_item_index = self.nodes[index].item_index,
                }
            }
            if !is_vi_def(prev_parent_item_index) {
                continue;
            }
            self.items[i].parent_item_index = prev_parent_item_index;
            let ref_index = self.items[i].ref_index;
            if !is_vi_def(ref_index) {
                continue;
            }
            self.refs[ref_index as usize].parent_ref_index = self.items[prev_parent_item_index as usize].ref_index;
        }

        // check for loops
        let num_items = self.items.len();
        let mut arr = vec![0u32; num_items];
        let mut i = 0usize;
        while i < num_items {
            let mut k = i;
            i += 1;
            loop {
                let a = arr[k];
                if a != 0 {
                    if a as usize == i {
                        return sfalse();
                    }
                    break;
                }
                arr[k] = i as u32;
                let p = self.items[k].parent_item_index;
                if !is_vi_def(p) {
                    break;
                }
                k = p as usize;
            }
        }
        Ok(())
    }
}

/// CKeyValPair
struct KeyValPair {
    key: Vec<u8>,
    val: Vec<u8>,
}

/// omap_val
#[derive(Clone, Copy, Default)]
struct OmapVal {
    flags: u32,
    size: u32,
    paddr: u64,
}

const OMAP_VAL_NOHEADER: u32 = 1 << 3;

impl OmapVal {
    fn is_flag_no_header(&self) -> bool {
        self.flags & OMAP_VAL_NOHEADER != 0
    }
}

/// CObjectMap
#[derive(Default)]
struct ObjectMap {
    keys: Vec<u64>,
    vals: Vec<OmapVal>,
}

impl ObjectMap {
    fn parse(&mut self, pairs: &[KeyValPair]) -> bool {
        let mut prev_oid = 0u64;
        for pair in pairs {
            if pair.key.len() != 16 || pair.val.len() != 16 {
                return false;
            }
            let oid = get_u64(&pair.key, 0);
            let val = OmapVal { flags: get_u32(&pair.val, 0), size: get_u32(&pair.val, 4), paddr: get_u64(&pair.val, 8) };
            if oid <= prev_oid {
                return false;
            }
            prev_oid = oid;
            self.keys.push(oid);
            self.vals.push(val);
        }
        true
    }
    fn find_key(&self, id: u64) -> Option<usize> {
        find_in_sorted(&self.keys, id)
    }
}

/// CMap
struct Map {
    pairs: Vec<KeyValPair>,
    omap: ObjectMap,
    bti: BTreeInfo,
    num_nodes: u64,
    subtype: u32,
    is_physical: bool,
}

impl Map {
    fn new(subtype: u32, is_physical: bool) -> Self {
        Map { pairs: Vec::new(), omap: ObjectMap::default(), bti: BTreeInfo::default(), num_nodes: 0, subtype, is_physical }
    }
    fn check_at_finish(&self) -> bool {
        self.num_nodes == self.bti.node_count && self.pairs.len() as u64 == self.bti.key_count
    }
}

/// Volume data needed while reading hashed B-trees.
#[derive(Clone, Copy)]
struct VolCtx {
    hash_type: u32,
    hash_size: u32,
    root_tree_oid: u64,
}

fn check_hash(hash_algo: u32, data: &[u8], digest: &[u8]) -> bool {
    if hash_algo == APFS_HASH_SHA256 {
        return sz_hash::Sha256::sha256_digest(data)[..] == digest[..32];
    }
    true
}

trait ShaExt {
    fn sha256_digest(data: &[u8]) -> [u8; 32];
}
impl ShaExt for sz_hash::Sha256 {
    fn sha256_digest(data: &[u8]) -> [u8; 32] {
        let mut h = sz_hash::Sha256::new();
        h.update(data);
        h.finalize()
    }
}

/// One piece of an extents stream (CSeekExtent). `phy == u64::MAX` means zero fill.
#[derive(Clone, Copy)]
struct SeekExtent {
    virt: u64,
    phy: u64,
}

/// Port of CExtentsStream: a virtual stream mapped onto physical ranges of the container.
pub(crate) struct ExtentsStream {
    stream: InStreamRef,
    /// Last element is a sentinel whose `virt` is the stream size.
    extents: Vec<SeekExtent>,
}

impl InStream for ExtentsStream {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let total = self.extents.last().map(|e| e.virt).unwrap_or(0);
        if pos >= total || buf.is_empty() {
            return Ok(0);
        }
        // binary search: last extent with virt <= pos
        let mut left = 0usize;
        let mut right = self.extents.len() - 1;
        loop {
            let mid = (left + right) / 2;
            if mid == left {
                break;
            }
            if pos < self.extents[mid].virt {
                right = mid;
            } else {
                left = mid;
            }
        }
        let rem = self.extents[left + 1].virt - pos;
        let n = (buf.len() as u64).min(rem) as usize;
        let e = self.extents[left];
        if e.phy == u64::MAX {
            buf[..n].fill(0);
            return Ok(n);
        }
        self.stream.read_at(e.phy + (pos - e.virt), &mut buf[..n])
    }
    fn size(&self) -> std::io::Result<u64> {
        Ok(self.extents.last().map(|e| e.virt).unwrap_or(0))
    }
}

/// Extra (user-defined, kpidUserDefined + n) item properties of the APFS handler.
/// `sz_core::PropId` has no user-defined ids; these are available through
/// [`ApfsHandler::extra_item_property`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApfsExtraProp {
    /// "Written Size" (kpidBytesWritten)
    BytesWritten,
    /// "Read Size" (kpidBytesRead)
    BytesRead,
    /// "Primary Name" (kpidPrimeName)
    PrimeName,
    /// "Parent iNode" (kpidParentINode)
    ParentINode,
    /// "Added Time" (kpidAddTime)
    AddTime,
    /// "Generation" (kpidGeneration)
    Generation,
    /// "BSD Flags" (kpidBsdFlags)
    BsdFlags,
}

impl ApfsExtraProp {
    /// Column name as listed by 7-Zip.
    pub fn name(self) -> &'static str {
        match self {
            ApfsExtraProp::BytesWritten => "Written Size",
            ApfsExtraProp::BytesRead => "Read Size",
            ApfsExtraProp::PrimeName => "Primary Name",
            ApfsExtraProp::ParentINode => "Parent iNode",
            ApfsExtraProp::AddTime => "Added Time",
            ApfsExtraProp::Generation => "Generation",
            ApfsExtraProp::BsdFlags => "BSD Flags",
        }
    }
    /// Position-ordered list of the kProps entries that are user defined (with the PropId
    /// they follow in kProps), for column layout.
    pub const ALL: [ApfsExtraProp; 7] = [
        ApfsExtraProp::AddTime,
        ApfsExtraProp::ParentINode,
        ApfsExtraProp::PrimeName,
        ApfsExtraProp::Generation,
        ApfsExtraProp::BytesWritten,
        ApfsExtraProp::BytesRead,
        ApfsExtraProp::BsdFlags,
    ];
}

/// kProps (standard ids only; the user-defined ones are in [`ApfsExtraProp`]).
const ITEM_PROPS: &[PropId] = &[
    PropId::Path,
    PropId::Size,
    PropId::PackSize,
    PropId::PosixAttrib,
    PropId::MTime,
    PropId::CTime,
    PropId::ATime,
    PropId::ChangeTime,
    PropId::Method,
    PropId::INode,
    PropId::Links,
    PropId::SymLink,
    PropId::UserId,
    PropId::GroupId,
    PropId::Characts,
    PropId::IsAltStream,
];

/// kArcProps
const ARC_PROPS: &[PropId] = &[
    PropId::Name,
    PropId::Characts,
    PropId::Id,
    PropId::ClusterSize,
    PropId::CTime,
    PropId::MTime,
    PropId::Comment,
];

/// IsArc_APFS
pub fn is_arc_apfs(p: &[u8]) -> IsArcResult {
    if p.len() < K_APFS_HEADER_SIZE {
        return IsArcResult::NeedMoreInput;
    }
    if SuperBlock::parse(p).is_none() {
        return IsArcResult::No;
    }
    IsArcResult::Yes
}

/// Open-time state (CDatabase members used only by Open).
struct OpenState<'a> {
    stream: InStreamRef,
    cb: &'a dyn OpenCallback,
    progress_cur: u64,
    progress_prev: u64,
    num_files_total: u64,
}

/// APFS handler (CHandler + CDatabase).
pub struct ApfsHandler {
    refs2: Vec<Ref2>,
    vols: Vec<Vol>,
    headers_error: bool,
    there_are_alt_streams: bool,
    unsupported_feature: bool,
    unsupported_method: bool,
    sb: SuperBlock,
    methods_mask: u32,
    stream: Option<InStreamRef>,
}

impl Default for ApfsHandler {
    fn default() -> Self {
        Self::new()
    }
}

/// Result of resolving an item's data (CHandler::GetStream).
enum ItemData {
    Stream(InStreamRef),
    None,
}

impl ApfsHandler {
    pub fn new() -> Self {
        ApfsHandler {
            refs2: Vec::new(),
            vols: Vec::new(),
            headers_error: false,
            there_are_alt_streams: false,
            unsupported_feature: false,
            unsupported_method: false,
            sb: SuperBlock::default(),
            methods_mask: 0,
            stream: None,
        }
    }

    fn clear(&mut self) {
        self.headers_error = false;
        self.there_are_alt_streams = false;
        self.unsupported_feature = false;
        self.unsupported_method = false;
        self.methods_mask = 0;
        self.vols.clear();
        self.refs2.clear();
    }

    // ------------------------------------------------------------------ open

    /// SeekReadBlock_FALSE
    fn seek_read_block(&self, st: &mut OpenState, oid: u64, data: &mut [u8]) -> Result<()> {
        if st.progress_cur - st.progress_prev >= (1 << 22) {
            st.cb.set_completed(st.progress_cur)?;
            st.cb.check_break()?;
            st.progress_prev = st.progress_cur;
        }
        st.progress_cur += self.sb.block_size as u64;
        if oid == 0 || oid >= self.sb.block_count {
            return sfalse();
        }
        let n = st.stream.read_full_at(oid << self.sb.block_size_log, data)?;
        if n != data.len() {
            return sfalse();
        }
        Ok(())
    }

    /// CDatabase::ReadMap
    #[allow(clippy::too_many_arguments)]
    fn read_map(
        &self,
        st: &mut OpenState,
        oid: u64,
        no_header: bool,
        vol: Option<VolCtx>,
        hash: Option<&[u8]>,
        map: &mut Map,
        recurse_level: u32,
    ) -> Result<()> {
        if recurse_level > (1 << 10) {
            return sfalse();
        }
        let block_size = self.sb.block_size as usize;
        let mut buf = vec![0u8; block_size];
        self.seek_read_block(st, oid, &mut buf)?;

        if let (Some(h), Some(v)) = (hash, vol) {
            if !check_hash(v.hash_type, &buf, h) {
                return sfalse();
            }
        }
        let Some(bt) = BTreeNodePhys::parse(&buf, no_header) else { return sfalse() };
        map.num_nodes += 1;

        if !no_header && bt.ophys.subtype != map.subtype {
            return sfalse();
        }
        let mut end_limit = block_size;
        if recurse_level == 0 {
            if !no_header && bt.ophys.get_type() != OBJECT_TYPE_BTREE {
                return sfalse();
            }
            if bt.flags & BTNODE_ROOT == 0 {
                return sfalse();
            }
            end_limit -= K_BTREE_INFO_SIZE;
            map.bti = BTreeInfo::parse(&buf[end_limit..]);
            let bti = map.bti;
            if bti.key_size as usize >= block_size {
                return sfalse();
            }
            if bti.is_ephemeral() && bti.is_physical() {
                return sfalse();
            }
            if bti.is_physical() != map.is_physical || bti.is_noheader() != no_header {
                return sfalse();
            }
            const NUM_ITEMS_MAX: u64 = (1u64 << 31) - 1;
            if bti.node_count > NUM_ITEMS_MAX || bti.key_count > NUM_ITEMS_MAX {
                return sfalse();
            }
        } else {
            if !no_header && bt.ophys.get_type() != OBJECT_TYPE_BTREE_NODE {
                return sfalse();
            }
            if bt.flags & BTNODE_ROOT != 0 {
                return sfalse();
            }
            if map.num_nodes > map.bti.node_count || map.pairs.len() as u64 > map.bti.key_count {
                return sfalse();
            }
        }

        let is_leaf = bt.flags & BTNODE_LEAF != 0;
        if is_leaf != (bt.level == 0) {
            return sfalse();
        }
        // table_space.CheckOverLimit(endLimit - k_Toc_offset)
        let limit = end_limit - K_TOC_OFFSET;
        if !((bt.ts_off as usize) < limit && (bt.ts_len as usize) <= limit - bt.ts_off as usize) {
            return sfalse();
        }
        let table_end = K_TOC_OFFSET + bt.ts_off as usize + bt.ts_len as usize;
        let key_val_range = end_limit - table_end;
        let toc_entry_size = if bt.is_fixed_kv_size() { 4 } else { 8 };
        if (bt.ts_len as usize / toc_entry_size) < bt.nkeys as usize {
            return sfalse();
        }
        let key_base = K_TOC_OFFSET + bt.ts_len as usize;

        for i in 0..bt.nkeys as usize {
            let p = K_TOC_OFFSET + bt.ts_off as usize + i * toc_entry_size;
            if bt.is_fixed_kv_size() {
                let ak = get_u16(&buf, p) as usize;
                let av = get_u16(&buf, p + 2) as usize;
                let key_size = map.bti.key_size as usize;
                if ak + key_size > key_val_range || av > key_val_range {
                    return sfalse();
                }
                let key = buf[key_base + ak..key_base + ak + key_size].to_vec();
                let vpos = end_limit - av;
                if is_leaf {
                    let val_size = map.bti.val_size as usize;
                    if av < val_size {
                        return sfalse();
                    }
                    let val = buf[vpos..vpos + val_size].to_vec();
                    map.pairs.push(KeyValPair { key, val });
                    continue;
                }
                if av < 8 {
                    return sfalse();
                }
                let oid_next = get_u64(&buf, vpos);
                if map.bti.is_physical() {
                    self.read_map(st, oid_next, no_header, vol, None, map, recurse_level + 1)?;
                    continue;
                }
                return sfalse();
            } else {
                let k_off = get_u16(&buf, p) as usize;
                let k_len = get_u16(&buf, p + 2) as usize;
                let v_off = get_u16(&buf, p + 4) as usize;
                let v_len = get_u16(&buf, p + 6) as usize;
                if !(k_off < key_val_range && k_len <= key_val_range - k_off) || v_off > key_val_range || v_len > v_off {
                    return sfalse();
                }
                let key = buf[key_base + k_off..key_base + k_off + k_len].to_vec();
                let vpos = end_limit - v_off;
                if is_leaf {
                    let val = buf[vpos..vpos + v_len].to_vec();
                    map.pairs.push(KeyValPair { key, val });
                    continue;
                }
                if v_len < 8 {
                    return sfalse();
                }
                let mut hash_new: Option<Vec<u8>> = None;
                let mut oid_next = get_u64(&buf, vpos);
                if bt.is_hashed() {
                    let Some(v) = vol else { return sfalse() };
                    if v_len != 8 + v.hash_size as usize {
                        return sfalse();
                    }
                    hash_new = Some(buf[vpos + 8..vpos + v_len].to_vec());
                    oid_next = oid_next.wrapping_add(v.root_tree_oid);
                } else if v_len != 8 {
                    return sfalse();
                }
                if map.bti.is_physical() {
                    return sfalse();
                }
                let Some(index) = map.omap.find_key(oid_next) else { return sfalse() };
                let ov = map.omap.vals[index];
                if ov.size as usize != block_size {
                    return sfalse();
                }
                self.read_map(st, ov.paddr, ov.is_flag_no_header(), vol, hash_new.as_deref(), map, recurse_level + 1)?;
            }
        }
        if recurse_level == 0 && !map.check_at_finish() {
            return sfalse();
        }
        Ok(())
    }

    /// CDatabase::ReadObjectMap
    fn read_object_map(&self, st: &mut OpenState, oid: u64, vol: Option<VolCtx>, omap: &mut ObjectMap) -> Result<()> {
        let mut buf = vec![0u8; self.sb.block_size as usize];
        self.seek_read_block(st, oid, &mut buf)?;
        let Some(tree_oid) = parse_omap_phys(&buf, oid) else { return sfalse() };
        let mut map = Map::new(OBJECT_TYPE_OMAP, true);
        self.read_map(st, tree_oid, false, vol, None, &mut map, 0)?;
        if !omap.parse(&map.pairs) {
            return sfalse();
        }
        Ok(())
    }

    /// CDatabase::Open2
    fn open2(&mut self, st: &mut OpenState) -> Result<()> {
        self.clear();
        let mut hdr = vec![0u8; K_APFS_HEADER_SIZE];
        if st.stream.read_full_at(0, &mut hdr)? != K_APFS_HEADER_SIZE {
            return sfalse();
        }
        let Some(sb) = SuperBlock::parse(&hdr) else { return sfalse() };
        self.sb = sb;
        {
            let mut omap = ObjectMap::default();
            self.read_object_map(st, self.sb.omap_oid, None, &mut omap)?;
            let mut num_refs: u32 = 0;
            for i in 0..self.sb.max_file_systems as usize {
                let oid = self.sb.fs_oid[i];
                if oid == 0 {
                    continue;
                }
                self.open_volume(st, &omap, oid)?;
                let a = self.vols.last().unwrap().refs.len() as u32;
                num_refs = num_refs.checked_add(a).ok_or(SzError::NotArchive)?;
            }
        }
        let need_volume_prefix = self.vols.len() > 1;
        let total: usize = self.vols.iter().map(|v| v.refs.len()).sum::<usize>() + self.vols.len();
        self.refs2.reserve(total);
        for i in 0..self.vols.len() {
            let mut ref2 = Ref2 { vol_index: i as u32, ref_index: VI_MINUS1 };
            if need_volume_prefix {
                self.vols[i].root_name = format!("Volume{}", 1 + i as u32);
                self.vols[i].root_ref2_index = self.refs2.len() as u32;
                ref2.ref_index = VI_MINUS1;
                self.refs2.push(ref2);
            }
            self.vols[i].start_ref2_index = self.refs2.len() as u32;
            for k in 0..self.vols[i].refs.len() {
                ref2.ref_index = k as u32;
                self.refs2.push(ref2);
            }
        }
        Ok(())
    }

    fn report_open_progress(st: &mut OpenState, vol: &Vol) -> Result<()> {
        let num_files = st.num_files_total + (vol.items.len() + vol.nodes.len()) as u64 / 2;
        let _ = num_files;
        st.cb.set_completed(st.progress_cur)?;
        st.cb.check_break()
    }

    /// CDatabase::OpenVolume
    fn open_volume(&mut self, st: &mut OpenState, omap: &ObjectMap, fs_oid: u64) -> Result<()> {
        let block_size = self.sb.block_size as usize;
        let mut buf = vec![0u8; block_size];
        {
            let Some(index) = omap.find_key(fs_oid) else { return sfalse() };
            let ov = omap.vals[index];
            if ov.size as usize != block_size {
                return sfalse();
            }
            self.seek_read_block(st, ov.paddr, &mut buf)?;
        }
        let Some(apfs) = Apfs::parse(&buf) else { return sfalse() };
        let mut vol = Vol::new(apfs);

        if vol.apfs.fext_tree_oid != 0 {
            let apfs = &vol.apfs;
            if apfs.incompatible_features & APFS_INCOMPAT_SEALED_VOLUME == 0
                || apfs.fext_tree_type & OBJ_PHYSICAL == 0
                || apfs.fext_tree_type & OBJECT_TYPE_MASK != OBJECT_TYPE_BTREE
            {
                return sfalse();
            }
            let mut map2 = Map::new(OBJECT_TYPE_FEXT_TREE, true);
            let ctx = VolCtx {
                hash_type: vol.integrity.im_hash_type,
                hash_size: vol.integrity.hash_size,
                root_tree_oid: vol.apfs.root_tree_oid,
            };
            self.read_map(st, vol.apfs.fext_tree_oid, false, Some(ctx), None, &mut map2, 0)?;
            let mut prev_id = 1u64;
            for (i, pair) in map2.pairs.iter().enumerate() {
                if (i & 0xffff) == 1 {
                    Self::report_open_progress(st, &vol)?;
                }
                if pair.key.len() != 16 {
                    return sfalse();
                }
                let id = get_u64(&pair.key, 0);
                if id < prev_id {
                    return sfalse();
                }
                prev_id = id;
                if pair.val.len() != 16 {
                    return sfalse();
                }
                let ext = Extent {
                    logical_offset: get_u64(&pair.key, 8),
                    len_and_flags: get_u64(&pair.val, 0),
                    phys_block_num: get_u64(&pair.val, 8),
                };
                if vol.fext_node_ids.last() != Some(&id) {
                    vol.fext_node_ids.push(id);
                    vol.fext_nodes.push(Vec::new());
                }
                let extents = vol.fext_nodes.last_mut().unwrap();
                if let Some(last) = extents.last() {
                    if ext.logical_offset != last.get_end_offset() {
                        return sfalse();
                    }
                }
                extents.push(ext);
            }
        }

        let mut map = Map::new(0, true);
        let ctx0 = VolCtx { hash_type: 0, hash_size: 0, root_tree_oid: vol.apfs.root_tree_oid };
        // the result is ignored in 7-Zip
        let _ = self.read_object_map(st, vol.apfs.omap_oid, Some(ctx0), &mut map.omap);

        let mut hash_for_root: Option<Vec<u8>> = None;
        if vol.apfs.integrity_meta_oid != 0 {
            if vol.apfs.incompatible_features & APFS_INCOMPAT_SEALED_VOLUME == 0 {
                return sfalse();
            }
            let Some(index) = map.omap.find_key(vol.apfs.integrity_meta_oid) else { return sfalse() };
            let ov = map.omap.vals[index];
            if ov.size as usize != block_size {
                return sfalse();
            }
            self.seek_read_block(st, ov.paddr, &mut buf)?;
            let oid = vol.apfs.integrity_meta_oid;
            if !vol.integrity.parse(&buf, oid) {
                return sfalse();
            }
            if vol.integrity.im_hash_type != 0 {
                hash_for_root = Some(vol.integrity.hash[..vol.integrity.hash_size as usize].to_vec());
            }
        }

        {
            let Some(index) = map.omap.find_key(vol.apfs.root_tree_oid) else { return sfalse() };
            let ov = map.omap.vals[index];
            if ov.size as usize != block_size {
                return sfalse();
            }
            map.subtype = OBJECT_TYPE_FSTREE;
            map.is_physical = false;
            let ctx = VolCtx {
                hash_type: vol.integrity.im_hash_type,
                hash_size: vol.integrity.hash_size,
                root_tree_oid: vol.apfs.root_tree_oid,
            };
            self.read_map(st, ov.paddr, ov.is_flag_no_header(), Some(ctx), hash_for_root.as_deref(), &mut map, 0)?;
        }

        let need_parse_attr = self.parse_fs_records(st, &mut vol, &map.pairs)?;

        if need_parse_attr {
            self.parse_attr_streams(st, &mut vol)?;
        }

        let res = vol.fill_refs();
        if vol.there_are_errors() {
            self.headers_error = true;
        }
        if vol.unsupported_feature {
            self.unsupported_feature = true;
        }
        if vol.unsupported_method {
            self.unsupported_method = true;
        }
        if vol.num_alt_streams != 0 {
            self.there_are_alt_streams = true;
        }
        self.vols.push(vol);
        res
    }

    /// The record loop of CDatabase::OpenVolume. Returns `needParseAttr`.
    fn parse_fs_records(&mut self, st: &mut OpenState, vol: &mut Vol, pairs: &[KeyValPair]) -> Result<bool> {
        let mut need_parse_attr = false;
        let is_hashed = vol.apfs.is_hashed_name();
        let mut prev_id = 1u64;
        {
            let num_apfs_items = vol.apfs.get_total_items().wrapping_add(2);
            let reserve = num_apfs_items.wrapping_add(16);
            if reserve < pairs.len() as u64 {
                vol.items.reserve(reserve as usize);
                vol.nodes.reserve(reserve as usize);
                vol.node_ids.reserve(reserve as usize);
            }
            st.cb.set_total(st.num_files_total.wrapping_add(num_apfs_items));
        }

        let mut attr = Attr::default();
        for (i, pair) in pairs.iter().enumerate() {
            if (i & 0xffff) == 1 {
                Self::report_open_progress(st, vol)?;
            }
            if pair.key.len() < 8 {
                return sfalse();
            }
            let p = &pair.key[..];
            let jkey = get_u64(p, 0);
            let type_ = (jkey >> OBJ_TYPE_SHIFT) as u32;
            let id = jkey & OBJ_ID_MASK;
            if id < prev_id {
                return sfalse();
            }
            prev_id = id;

            if type_ == APFS_TYPE_INODE {
                if pair.key.len() != 8 || pair.val.len() < K_SIZEOF_J_INODE_VAL {
                    return sfalse();
                }
                let mut inode = Node::parse(&pair.val);
                if inode.private_id != id {
                    self.unsupported_feature = true;
                }
                let extra_size = pair.val.len() - K_SIZEOF_J_INODE_VAL;
                if extra_size != 0 {
                    if extra_size < 4 {
                        return sfalse();
                    }
                    let p2 = &pair.val[K_SIZEOF_J_INODE_VAL..];
                    let xf_num_exts = get_u16(p2, 0) as usize;
                    let xf_used_data = get_u16(p2, 2) as usize;
                    let mut offset = 4 + xf_num_exts * 4;
                    if offset + xf_used_data != extra_size {
                        return sfalse();
                    }
                    for k in 0..xf_num_exts {
                        let p3 = &p2[4 + k * 4..];
                        let x_type = p3[0];
                        let x_size = get_u16(p3, 2) as usize;
                        let x_size_ceil = (x_size + 7) & !7;
                        if offset + x_size_ceil > extra_size {
                            return sfalse();
                        }
                        let p4 = &p2[offset..offset + x_size];
                        if x_type == INO_EXT_TYPE_NAME {
                            if x_size < 2 {
                                return sfalse();
                            }
                            inode.primary_name = calc_len_str(p4).to_vec();
                            if inode.primary_name.len() != x_size - 1 {
                                self.headers_error = true;
                            }
                        } else if x_type == INO_EXT_TYPE_DSTREAM {
                            if x_size != K_SIZEOF_J_DSTREAM || inode.dstream_defined {
                                return sfalse();
                            }
                            inode.dstream = DStream::parse(p4);
                            inode.dstream_defined = true;
                        }
                        offset += x_size_ceil;
                    }
                    if offset != extra_size {
                        return sfalse();
                    }
                }
                if let Some(&last) = vol.node_ids.last() {
                    if id <= last {
                        return sfalse();
                    }
                }
                vol.nodes.push(inode);
                vol.node_ids.push(id);
                continue;
            }

            if type_ == APFS_TYPE_XATTR {
                let name_offset = 8 + 2;
                if pair.key.len() < name_offset + 1 {
                    return sfalse();
                }
                let len = get_u16(p, 8) as usize;
                if name_offset + len != pair.key.len() {
                    return sfalse();
                }
                attr.clear();
                attr.name = calc_len_str(&p[name_offset..name_offset + len]).to_vec();
                if len == 0 || attr.name.len() != len - 1 {
                    return sfalse();
                }
                const K_SIZEOF_J_XATTR_VAL: usize = 4;
                if pair.val.len() < K_SIZEOF_J_XATTR_VAL {
                    return sfalse();
                }
                attr.flags = get_u16(&pair.val, 0) as u32;
                let xdata_len = get_u16(&pair.val, 2) as usize;
                let p4 = &pair.val[4..];
                if K_SIZEOF_J_XATTR_VAL + xdata_len != pair.val.len() {
                    return sfalse();
                }
                if attr.is_embedded() {
                    attr.data = p4[..xdata_len].to_vec();
                } else if attr.is_stream() {
                    if K_SIZEOF_J_XATTR_VAL + 8 + K_SIZEOF_J_DSTREAM != pair.val.len() {
                        return sfalse();
                    }
                    attr.id = get_u64(p4, 0);
                    attr.dstream = DStream::parse(&p4[8..]);
                    attr.dstream_defined = true;
                }
                if vol.node_ids.last() != Some(&id) {
                    return sfalse();
                }
                let inode = vol.nodes.last_mut().unwrap();
                let n = inode.attrs.len() as u32;
                match &attr.name[..] {
                    b"com.apple.fs.symlink" => {
                        inode.sym_link_index = n;
                        if attr.is_dstream_ok_for_sym_link() {
                            need_parse_attr = true;
                        }
                    }
                    b"com.apple.decmpfs" => {
                        inode.decmpfs_index = n;
                        need_parse_attr = true;
                    }
                    b"com.apple.ResourceFork" => inode.resource_index = n,
                    _ => {}
                }
                inode.attrs.push(attr.clone());
                continue;
            }

            if type_ == APFS_TYPE_DSTREAM_ID {
                if pair.key.len() != 8 || pair.val.len() != 4 {
                    return sfalse();
                }
                let refcnt = get_u32(&pair.val, 0);
                if vol.node_ids.last() != Some(&id) {
                    return sfalse();
                }
                let inode = vol.nodes.last_mut().unwrap();
                if inode.refcnt_defined {
                    return sfalse();
                }
                inode.refcnt = refcnt;
                inode.refcnt_defined = true;
                continue;
            }

            if type_ == APFS_TYPE_FILE_EXTENT {
                if pair.key.len() != 16 || pair.val.len() != K_SIZEOF_J_FILE_EXTENT_VAL {
                    return sfalse();
                }
                let ext = Extent {
                    logical_offset: get_u64(p, 8),
                    len_and_flags: get_u64(&pair.val, 0),
                    phys_block_num: get_u64(&pair.val, 8),
                };
                if vol.node_ids.is_empty() {
                    return sfalse();
                }
                if vol.node_ids.last() != Some(&id) {
                    // extents for attributes
                    if vol.small_node_ids.last() != Some(&id) {
                        vol.small_node_ids.push(id);
                        vol.small_nodes.push(Vec::new());
                    }
                    vol.small_nodes.last_mut().unwrap().push(ext);
                    continue;
                }
                vol.nodes.last_mut().unwrap().extents.push(ext);
                continue;
            }

            if type_ == APFS_TYPE_DIR_REC {
                let (len, name_offset) = if is_hashed {
                    let name_offset = 8 + 4;
                    if pair.key.len() < name_offset + 1 {
                        return sfalse();
                    }
                    ((get_u32(p, 8) & J_DREC_LEN_MASK) as usize, name_offset)
                } else {
                    let name_offset = 8 + 2;
                    if pair.key.len() < name_offset + 1 {
                        return sfalse();
                    }
                    (get_u16(p, 8) as usize, name_offset)
                };
                if name_offset + len != pair.key.len() {
                    return sfalse();
                }
                let name = calc_len_str(&p[name_offset..name_offset + len]).to_vec();
                if len == 0 || name.len() != len - 1 {
                    return sfalse();
                }
                if pair.val.len() < K_SIZEOF_J_DREC_VAL {
                    return sfalse();
                }
                vol.items.push(Item {
                    parent_id: id,
                    name,
                    val: DrecVal::parse(&pair.val),
                    parent_item_index: VI_MINUS1,
                    ref_index: VI_MINUS1,
                });
                if id == PRIV_DIR_INO_NUM {
                    vol.num_items_in_private_dir += 1;
                }
                continue;
            }

            if type_ == APFS_TYPE_FILE_INFO {
                if pair.key.len() != 16 {
                    return sfalse();
                }
                let info_and_lba = get_u64(p, 8);
                let info_type = (info_and_lba >> 56) as u32;
                let lba = info_and_lba & 0x00ff_ffff_ffff_ffff;
                if info_type != 1 {
                    // APFS_FILE_INFO_DATA_HASH
                    return sfalse();
                }
                let hs = vol.integrity.hash_size as usize;
                if pair.val.len() != 3 + hs {
                    return sfalse();
                }
                if pair.val[2] as usize != hs {
                    return sfalse();
                }
                let hashed_len = get_u16(&pair.val, 0) as u32;
                if hashed_len == 0 {
                    return sfalse();
                }
                let mut hash = [0u8; APFS_HASH_MAX_SIZE];
                hash[..hs].copy_from_slice(&pair.val[3..3 + hs]);
                if vol.hash_ids.last() != Some(&id) {
                    vol.hash_vectors.push(Vec::new());
                    vol.hash_ids.push(id);
                }
                let hashes = vol.hash_vectors.last_mut().unwrap();
                if let Some(b) = hashes.last() {
                    if lba != b.lba.wrapping_add((b.hashed_len as u64) << self.sb.block_size_log) {
                        return sfalse();
                    }
                }
                hashes.push(HashChunk { lba, hashed_len, hash });
                continue;
            }

            if type_ == APFS_TYPE_SNAP_METADATA && pair.key.len() != 8 {
                return sfalse();
                // (7-Zip falls through to the sibling checks and then marks UnsupportedFeature)
            }

            if type_ == APFS_TYPE_SIBLING_LINK {
                if pair.key.len() != 16 || pair.val.len() < 10 + 1 {
                    return sfalse();
                }
                continue;
            }

            if type_ == APFS_TYPE_SIBLING_MAP {
                if pair.key.len() != 8 || pair.val.len() != 8 {
                    return sfalse();
                }
                continue;
            }

            self.unsupported_feature = true;
        }
        st.num_files_total += vol.items.len() as u64;
        Ok(need_parse_attr)
    }

    /// The `needParseAttr` part of CDatabase::OpenVolume.
    fn parse_attr_streams(&mut self, st: &mut OpenState, vol: &mut Vol) -> Result<()> {
        for ni in 0..vol.nodes.len() {
            for a in 0..vol.nodes[ni].attrs.len() {
                let node = &vol.nodes[ni];
                let attr = &node.attrs[a];
                if !attr.data.is_empty() || !attr.dstream_defined {
                    continue;
                }
                if a as u32 == node.sym_link_index {
                    if !attr.is_dstream_ok_for_sym_link() {
                        continue;
                    }
                } else if a as u32 != node.decmpfs_index {
                    continue;
                }
                if attr.dstream.size > (1 << 16) {
                    continue;
                }
                let size = attr.dstream.size as usize;
                if let Some(s) = self.get_attr_stream_dstream(&st.stream, vol, attr) {
                    let mut buf2 = vec![0u8; size];
                    if let Ok(n) = s.read_full_at(0, &mut buf2) {
                        if n == size {
                            vol.nodes[ni].attrs[a].data = buf2;
                        }
                    }
                    st.progress_cur += size as u64;
                    if st.progress_cur - st.progress_prev >= (1 << 22) {
                        st.cb.set_completed(st.progress_cur)?;
                        st.cb.check_break()?;
                        st.progress_prev = st.progress_cur;
                    }
                }
            }

            let node = &mut vol.nodes[ni];
            if node.has_uncompressed_size() && is_vi_def(node.decmpfs_index) {
                let di = node.decmpfs_index as usize;
                let mut ch = CompressHeader::default();
                ch.parse(&node.attrs[di].data);
                node.compress_header = ch;
                if ch.is_correct && ch.method < 32 {
                    self.methods_mask |= 1u32 << ch.method;
                }
                if ch.is_correct && ch.is_supported && ch.unpack_size == node.uncompressed_size {
                    node.attrs[di].need_show = false;
                    if ch.is_method_resource() && is_vi_def(node.resource_index) {
                        let ri = node.resource_index as usize;
                        node.attrs[ri].need_show = false;
                    }
                } else {
                    vol.unsupported_method = true;
                }
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------ streams

    /// CDatabase::GetStream2
    fn get_stream2(&self, stream: &InStreamRef, extents: &[Extent], mut rem: u64) -> Option<InStreamRef> {
        let mut out = Vec::with_capacity(extents.len() + 1);
        let mut virt = 0u64;
        for (i, e) in extents.iter().enumerate() {
            if virt != e.logical_offset {
                return None;
            }
            let len = e.len_and_flags & J_FILE_EXTENT_LEN_MASK;
            if len == 0 || rem == 0 {
                return None;
            }
            let cur = len.min(rem);
            out.push(SeekExtent { virt, phy: e.phys_block_num.wrapping_shl(self.sb.block_size_log) });
            virt += cur;
            rem -= cur;
            if rem == 0 && i != extents.len() - 1 {
                return None;
            }
        }
        if rem != 0 {
            return None;
        }
        out.push(SeekExtent { virt, phy: 0 });
        Some(Arc::new(ExtentsStream { stream: stream.clone(), extents: out }))
    }

    fn attr_extents<'a>(vol: &'a Vol, attr: &Attr) -> Option<&'a [Extent]> {
        if let Some(i) = find_in_sorted(&vol.small_node_ids, attr.id) {
            return Some(&vol.small_nodes[i]);
        }
        find_in_sorted(&vol.fext_node_ids, attr.id).map(|i| &vol.fext_nodes[i][..])
    }

    /// CDatabase::GetAttrStream_dstream
    fn get_attr_stream_dstream(&self, stream: &InStreamRef, vol: &Vol, attr: &Attr) -> Option<InStreamRef> {
        let extents = Self::attr_extents(vol, attr)?;
        self.get_stream2(stream, extents, attr.dstream.size)
    }

    /// CDatabase::GetAttrStream
    fn get_attr_stream(&self, stream: &InStreamRef, vol: &Vol, attr: &Attr) -> Option<InStreamRef> {
        if !attr.dstream_defined {
            return Some(Arc::new(MemInStream::new(attr.data.clone())));
        }
        self.get_attr_stream_dstream(stream, vol, attr)
    }

    /// CHandler::GetStream
    fn get_stream_impl(&self, index: u32) -> ItemData {
        let Some(stream) = self.stream.as_ref() else { return ItemData::None };
        let ref2 = self.refs2[index as usize];
        let vol = &self.vols[ref2.vol_index as usize];
        if !is_vi_def(ref2.ref_index) {
            return ItemData::None;
        }
        let r = vol.refs[ref2.ref_index as usize];
        if !is_vi_def(r.node_index) {
            return ItemData::None;
        }
        let inode = &vol.nodes[r.node_index as usize];
        let mut attr_index = r.attr_index;
        if !is_vi_def(attr_index) && !inode.dstream_defined && inode.is_sym_link() {
            attr_index = inode.sym_link_index;
            if !is_vi_def(attr_index) {
                return ItemData::None;
            }
        }
        let extents: &[Extent];
        let rem;
        if is_vi_def(attr_index) {
            let attr = &inode.attrs[attr_index as usize];
            if !attr.dstream_defined {
                return ItemData::Stream(Arc::new(MemInStream::new(attr.data.clone())));
            }
            match Self::attr_extents(vol, attr) {
                Some(e) => extents = e,
                None => return ItemData::None,
            }
            rem = attr.dstream.size;
        } else {
            if is_vi_def(r.item_index) && vol.items[r.item_index as usize].val.is_flags_dir() {
                return ItemData::None;
            }
            if inode.is_dir() {
                return ItemData::None;
            }
            let mut ext: &[Extent] = &inode.extents;
            if inode.dstream_defined {
                rem = inode.dstream.size;
                if inode.extents.is_empty() {
                    if let Some(fi) = find_in_sorted(&vol.fext_node_ids, vol.node_ids[r.node_index as usize]) {
                        ext = &vol.fext_nodes[fi];
                    }
                }
            } else {
                rem = 0;
            }
            extents = ext;
        }
        match self.get_stream2(stream, extents, rem) {
            Some(s) => ItemData::Stream(s),
            None => ItemData::None,
        }
    }

    /// CDatabase::GetSize
    fn get_size(&self, index: u32) -> u64 {
        let ref2 = self.refs2[index as usize];
        let vol = &self.vols[ref2.vol_index as usize];
        if !is_vi_def(ref2.ref_index) {
            return 0;
        }
        let r = vol.refs[ref2.ref_index as usize];
        if !is_vi_def(r.node_index) {
            return 0;
        }
        vol.nodes[r.node_index as usize].get_size(r.attr_index).unwrap_or(0)
    }

    /// CHandler::FindHashIndex_for_Item
    fn find_hash_index_for_item(&self, index: u32) -> Option<usize> {
        let ref2 = self.refs2[index as usize];
        let vol = &self.vols[ref2.vol_index as usize];
        if !is_vi_def(ref2.ref_index) {
            return None;
        }
        let r = vol.refs[ref2.ref_index as usize];
        if !is_vi_def(r.node_index) {
            return None;
        }
        let inode = &vol.nodes[r.node_index as usize];
        let mut attr_index = r.attr_index;
        if !is_vi_def(attr_index) && !inode.dstream_defined && inode.is_sym_link() {
            attr_index = inode.sym_link_index;
            if !is_vi_def(attr_index) {
                return None;
            }
        }
        if is_vi_def(attr_index) {
            return None;
        }
        if !inode.dstream_defined {
            return None;
        }
        find_in_sorted(&vol.hash_ids, vol.node_ids[r.node_index as usize])
    }

    // ------------------------------------------------------------------ props

    fn add_node_name(s: &mut String, inode: &Node, id: u64) {
        s.push_str("node");
        s.push_str(&id.to_string());
        if !inode.primary_name.is_empty() {
            s.push('.');
            s.push_str(&utf8_name_to_inter_name(&inode.primary_name));
        }
    }

    /// CDatabase::GetItemPath
    fn get_item_path(&self, index: u32, inode: Option<&Node>) -> String {
        const NUM_LEVELS_MAX: u32 = 1 << 10;
        const LEN_MAX: usize = 1 << 12;
        let ref2 = self.refs2[index as usize];
        let vol = &self.vols[ref2.vol_index as usize];
        let mut s = String::new();
        if is_vi_def(ref2.ref_index) {
            let r = vol.refs[ref2.ref_index as usize];
            let mut cur = r.item_index;
            if !is_vi_def(cur) {
                if let Some(n) = inode {
                    Self::add_node_name(&mut s, n, vol.node_ids[r.node_index as usize]);
                }
            } else {
                let mut i = 0u32;
                loop {
                    if i >= NUM_LEVELS_MAX || s.encode_utf16().count() > LEN_MAX {
                        s.insert_str(0, "[LONG_PATH]");
                        break;
                    }
                    let item = &vol.items[cur as usize];
                    s.insert_str(0, &utf8_name_to_inter_name(&item.name));
                    cur = item.parent_item_index;
                    if !is_vi_def(cur) {
                        break;
                    }
                    s.insert(0, '/');
                    i += 1;
                }
            }
            if is_vi_def(r.attr_index) {
                if let Some(n) = inode {
                    s.push(':');
                    s.push_str(&utf8_name_to_inter_name(&n.attrs[r.attr_index as usize].name));
                }
            }
        }
        if !vol.root_name.is_empty() {
            if is_vi_def(ref2.ref_index) {
                s.insert(0, '/');
            }
            s.insert_str(0, &vol.root_name);
        }
        s
    }

    fn ref_parts(&self, index: u32) -> Option<(&Vol, Ref, Option<&Item>, Option<&Node>)> {
        let ref2 = self.refs2.get(index as usize)?;
        let vol = &self.vols[ref2.vol_index as usize];
        if !is_vi_def(ref2.ref_index) {
            return None;
        }
        let r = vol.refs[ref2.ref_index as usize];
        let item = if is_vi_def(r.item_index) { Some(&vol.items[r.item_index as usize]) } else { None };
        let inode = if is_vi_def(r.node_index) { Some(&vol.nodes[r.node_index as usize]) } else { None };
        Some((vol, r, item, inode))
    }

    /// The user-defined item properties of 7-Zip's APFS handler (kpidUserDefined + n).
    pub fn extra_item_property(&self, index: u32, prop: ApfsExtraProp) -> PropValue {
        let Some((_vol, r, item, inode)) = self.ref_parts(index) else { return PropValue::Empty };
        let alt = r.is_alt_stream();
        match prop {
            ApfsExtraProp::PrimeName => match inode {
                Some(n) if !alt && !n.primary_name.is_empty() => PropValue::Str(utf8_to_unicode(&n.primary_name)),
                _ => PropValue::Empty,
            },
            ApfsExtraProp::AddTime => item.map(|it| apfs_time_to_prop(it.val.date_added)).unwrap_or_default(),
            ApfsExtraProp::BytesWritten => match inode {
                Some(n) if !alt && n.dstream_defined => PropValue::U64(n.dstream.total_bytes_written),
                _ => PropValue::Empty,
            },
            ApfsExtraProp::BytesRead => match inode {
                Some(n) if !alt && n.dstream_defined => PropValue::U64(n.dstream.total_bytes_read),
                _ => PropValue::Empty,
            },
            ApfsExtraProp::BsdFlags => match inode {
                Some(n) if !alt => PropValue::Str(flags_to_string(G_INODE_BSD_FLAGS, n.bsd_flags)),
                _ => PropValue::Empty,
            },
            ApfsExtraProp::Generation => match inode {
                Some(n) => PropValue::U32(n.write_generation_counter),
                None => PropValue::Empty,
            },
            ApfsExtraProp::ParentINode => match inode {
                Some(n) if !alt => PropValue::U32(n.parent_id as u32),
                _ => PropValue::Empty,
            },
        }
    }

    /// GetParent of IArchiveGetRawProps: (parent index or None, is_alt_stream parent type).
    pub fn parent(&self, index: u32) -> (Option<u32>, bool) {
        let ref2 = self.refs2[index as usize];
        let vol = &self.vols[ref2.vol_index as usize];
        let mut alt = false;
        let mut parent = None;
        if is_vi_def(ref2.ref_index) {
            let r = vol.refs[ref2.ref_index as usize];
            alt = r.is_alt_stream();
            if is_vi_def(r.parent_ref_index) {
                parent = Some(r.parent_ref_index + vol.start_ref2_index);
            } else if index != vol.root_ref2_index && is_vi_def(vol.root_ref2_index) {
                parent = Some(vol.root_ref2_index);
            }
        }
        (parent, alt)
    }

    // ------------------------------------------------------------------ extract

    fn is_dir_ref(vol: &Vol, r: &Ref) -> bool {
        if is_vi_def(r.node_index) {
            vol.nodes[r.node_index as usize].is_dir()
        } else if is_vi_def(r.item_index) {
            !r.is_alt_stream() && vol.items[r.item_index as usize].val.is_flags_dir()
        } else {
            false
        }
    }

    /// One iteration of CHandler::Extract's loop. `progress_start`: completed bytes before item.
    fn extract_one(
        &self,
        index: u32,
        test: bool,
        cb: &dyn ExtractCallback,
        decoder: &mut DecmpfsDecoder,
        buf: &mut Vec<u8>,
        progress_start: u64,
    ) -> Result<()> {
        let ref2 = self.refs2[index as usize];
        let vol = &self.vols[ref2.vol_index as usize];
        let current_item_size = self.get_size(index);
        let ask_mode = if test { AskMode::Test } else { AskMode::Extract };
        let mut real_out = cb.get_stream(index, ask_mode)?;
        if !is_vi_def(ref2.ref_index) {
            cb.prepare(index, ask_mode)?;
            drop(real_out);
            return cb.set_operation_result(index, OpResult::Ok, false);
        }
        let r = vol.refs[ref2.ref_index as usize];
        if Self::is_dir_ref(vol, &r) {
            cb.prepare(index, ask_mode)?;
            drop(real_out);
            return cb.set_operation_result(index, OpResult::Ok, false);
        }
        if !test && real_out.is_none() {
            return Ok(());
        }
        cb.prepare(index, ask_mode)?;
        let mut op_res = OpResult::DataError;

        if is_vi_def(r.node_index) {
            let inode = &vol.nodes[r.node_index as usize];
            if !r.is_alt_stream()
                && !inode.dstream_defined
                && inode.extents.is_empty()
                && inode.has_uncompressed_size()
                && inode.uncompressed_size == inode.compress_header.unpack_size
            {
                if inode.compress_header.is_supported {
                    let stream = self.stream.as_ref().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
                    let mut fork: Option<InStreamRef> = None;
                    let mut fork_size = 0u64;
                    let mut decmpfs_data: Option<&[u8]> = None;
                    if inode.compress_header.is_method_resource() {
                        if is_vi_def(inode.resource_index) {
                            let attr = &inode.attrs[inode.resource_index as usize];
                            fork_size = attr.get_size();
                            fork = self.get_attr_stream(stream, vol, attr);
                        }
                    } else {
                        decmpfs_data = Some(&inode.attrs[inode.decmpfs_index as usize].data);
                    }
                    if fork.is_some() || decmpfs_data.is_some() {
                        let mut reader = fork.map(|s| std::io::BufReader::with_capacity(1 << 16, InStreamReader::new(s)));
                        let res = decoder.extract(
                            reader.as_mut().map(|r| r as &mut dyn std::io::Read),
                            real_out.as_mut().map(|w| w.as_mut() as &mut dyn Write),
                            fork_size,
                            &inode.compress_header,
                            decmpfs_data,
                            progress_start,
                            cb,
                        );
                        match res {
                            Ok(r) => op_res = r,
                            Err(e) => match OpResult::from_error(&e) {
                                Some(r) => op_res = r,
                                None => return Err(e),
                            },
                        }
                    }
                } else {
                    op_res = OpResult::UnsupportedMethod;
                }
            } else if let ItemData::Stream(in_stream) = self.get_stream_impl(index) {
                let mut hasher: Option<HashChecker> = None;
                if vol.integrity.is_sha256() {
                    if let Some(hi) = self.find_hash_index_for_item(index) {
                        hasher = Some(HashChecker::new(&vol.hash_vectors[hi], self.sb.block_size_log));
                    }
                }
                let total = Self::copy_stream(&*in_stream, real_out.as_mut(), hasher.as_mut(), buf, cb, progress_start)?;
                op_res = OpResult::DataError;
                if total == current_item_size {
                    op_res = OpResult::Ok;
                    if let Some(h) = hasher.as_mut() {
                        if !h.final_check() {
                            op_res = OpResult::CrcError;
                        }
                    }
                } else if total < current_item_size {
                    op_res = OpResult::UnexpectedEnd;
                }
            }
        }
        drop(real_out);
        cb.set_operation_result(index, op_res, false)
    }

    /// CCopyCoder over an extents stream: large sequential reads.
    fn copy_stream(
        s: &dyn InStream,
        mut out: Option<&mut Box<dyn Write + Send>>,
        mut hasher: Option<&mut HashChecker>,
        buf: &mut Vec<u8>,
        cb: &dyn ExtractCallback,
        progress_start: u64,
    ) -> Result<u64> {
        let size = s.size()?;
        let cap = (size as usize).clamp(1, 1 << 20);
        if buf.len() < cap {
            buf.resize(cap, 0);
        }
        let mut pos = 0u64;
        let mut last_report = 0u64;
        loop {
            let n = s.read_at(pos, &mut buf[..cap])?;
            if n == 0 {
                break;
            }
            if let Some(w) = out.as_mut() {
                w.write_all(&buf[..n])?;
            }
            if let Some(h) = hasher.as_mut() {
                h.update(&buf[..n]);
            }
            pos += n as u64;
            if pos - last_report >= (1 << 20) {
                cb.set_completed(progress_start + pos)?;
                last_report = pos;
            }
        }
        Ok(pos)
    }

    fn extract_impl(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let all: Vec<u32>;
        let indices: &[u32] = match indices {
            Some(i) => i,
            None => {
                all = (0..self.refs2.len() as u32).collect();
                &all
            }
        };
        if indices.is_empty() {
            return Ok(());
        }
        if indices.iter().any(|&i| i as usize >= self.refs2.len()) {
            return Err(SzError::InvalidArg("index".into()));
        }
        let total: u64 = indices.iter().map(|&i| self.get_size(i)).fold(0u64, |a, b| a.wrapping_add(b));
        cb.set_total(total);

        let threads = crate::common::sys::number_of_processors().min(8) as usize;
        if threads > 1 && indices.len() > 1 && cb.allow_parallel() {
            return self.extract_parallel(indices, test, cb, threads.min(indices.len()));
        }

        // We don't know if zlib without Adler is allowed in APFS. But zlib without Adler is
        // allowed in HFS. So here we allow apfs/zlib without Adler:
        let mut decoder = DecmpfsDecoder::new(true);
        let mut buf = Vec::new();
        let mut completed = 0u64;
        for &index in indices {
            cb.set_completed(completed)?;
            self.extract_one(index, test, cb, &mut decoder, &mut buf, completed)?;
            completed += self.get_size(index);
        }
        cb.set_completed(completed)
    }

    fn extract_parallel(&self, indices: &[u32], test: bool, cb: &dyn ExtractCallback, workers: usize) -> Result<()> {
        // alt streams are attached to their files by the caller: write them after the files
        let (alts, normal): (Vec<u32>, Vec<u32>) = indices.iter().partition(|&&i| self.is_alt_index(i));
        let next = AtomicUsize::new(0);
        let abort = AtomicBool::new(false);
        let first_error: Mutex<Option<SzError>> = Mutex::new(None);
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    let mut buf = Vec::new();
                    let mut decoder = DecmpfsDecoder::new(true);
                    let pcb = ParallelCb { cb, reported: std::cell::Cell::new(0) };
                    loop {
                        if abort.load(Ordering::Relaxed) {
                            return;
                        }
                        let k = next.fetch_add(1, Ordering::Relaxed);
                        if k >= normal.len() {
                            return;
                        }
                        let index = normal[k];
                        pcb.reported.set(0);
                        let size = self.get_size(index);
                        let r = self
                            .extract_one(index, test, &pcb, &mut decoder, &mut buf, 0)
                            .and_then(|_| cb.add_completed(size.saturating_sub(pcb.reported.get())));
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
        if let Some(e) = first_error.into_inner().unwrap() {
            return Err(e);
        }
        let mut buf = Vec::new();
        let mut decoder = DecmpfsDecoder::new(true);
        for &index in &alts {
            let pcb = ParallelCb { cb, reported: std::cell::Cell::new(0) };
            self.extract_one(index, test, &pcb, &mut decoder, &mut buf, 0)?;
            cb.add_completed(self.get_size(index).saturating_sub(pcb.reported.get()))?;
        }
        Ok(())
    }

    fn is_alt_index(&self, index: u32) -> bool {
        let ref2 = self.refs2[index as usize];
        is_vi_def(ref2.ref_index) && self.vols[ref2.vol_index as usize].refs[ref2.ref_index as usize].is_alt_stream()
    }
}

/// COutStreamWithHash (hash verification part).
struct HashChecker<'a> {
    hashes: &'a [HashChunk],
    block_size_log: u32,
    chunk_index: usize,
    offset_in_chunk: u32,
    hash_error: bool,
    sha: sz_hash::Sha256,
}

impl<'a> HashChecker<'a> {
    fn new(hashes: &'a [HashChunk], block_size_log: u32) -> Self {
        HashChecker { hashes, block_size_log, chunk_index: 0, offset_in_chunk: 0, hash_error: false, sha: sz_hash::Sha256::new() }
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.hash_error {
                break;
            }
            if self.chunk_index >= self.hashes.len() {
                self.hash_error = true;
                break;
            }
            if self.offset_in_chunk == 0 {
                self.sha.reset();
            }
            let chunk = &self.hashes[self.chunk_index];
            let chunk_size = chunk.hashed_len << self.block_size_log;
            let rem = chunk_size - self.offset_in_chunk;
            let cur = (data.len() as u32).min(rem) as usize;
            self.sha.update(&data[..cur]);
            data = &data[cur..];
            self.offset_in_chunk += cur as u32;
            if chunk_size == self.offset_in_chunk {
                if self.sha.finalize_reset()[..] != chunk.hash[..32] {
                    self.hash_error = true;
                }
                self.offset_in_chunk = 0;
                self.chunk_index += 1;
            }
        }
    }

    fn final_check(&mut self) -> bool {
        if self.hash_error {
            return false;
        }
        if self.offset_in_chunk != 0 {
            let chunk = &self.hashes[self.chunk_index];
            let chunk_size = chunk.hashed_len << self.block_size_log;
            let rem = (chunk_size - self.offset_in_chunk) as usize;
            let zeros = vec![0u8; rem];
            self.sha.update(&zeros);
            if self.sha.finalize_reset()[..] != chunk.hash[..32] {
                self.hash_error = true;
            }
            self.offset_in_chunk = 0;
            self.chunk_index += 1;
        }
        if self.chunk_index != self.hashes.len() {
            self.hash_error = true;
        }
        !self.hash_error
    }
}

/// Adapts per-item `set_completed(base + n)` calls to `add_completed` deltas for workers.
struct ParallelCb<'a> {
    cb: &'a dyn ExtractCallback,
    reported: std::cell::Cell<u64>,
}

// SAFETY: a ParallelCb is used by exactly one worker thread; `Sync` is only required by the
// `Progress` supertrait bound and the Cell is never shared between threads.
unsafe impl Sync for ParallelCb<'_> {}

impl Progress for ParallelCb<'_> {
    fn set_total(&self, _total: u64) {}
    fn set_completed(&self, completed: u64) -> Result<()> {
        let prev = self.reported.replace(completed);
        if completed > prev {
            self.cb.add_completed(completed - prev)?;
        }
        self.cb.check_break()
    }
    fn add_completed(&self, delta: u64) -> Result<()> {
        self.cb.add_completed(delta)
    }
    fn check_break(&self) -> Result<()> {
        self.cb.check_break()
    }
}

impl ExtractCallback for ParallelCb<'_> {
    fn get_stream(&self, index: u32, mode: AskMode) -> Result<Option<Box<dyn Write + Send>>> {
        self.cb.get_stream(index, mode)
    }
    fn prepare(&self, index: u32, mode: AskMode) -> Result<()> {
        self.cb.prepare(index, mode)
    }
    fn set_operation_result(&self, index: u32, result: OpResult, encrypted: bool) -> Result<()> {
        self.cb.set_operation_result(index, result, encrypted)
    }
    fn password(&self) -> Result<String> {
        self.cb.password()
    }
    fn allow_parallel(&self) -> bool {
        false
    }
}

impl InArchive for ApfsHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        let mut st = OpenState { stream: stream.clone(), cb, progress_cur: 0, progress_prev: 0, num_files_total: 0 };
        let r = self.open2(&mut st);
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
        if let Some(e) = first_error.into_inner().unwrap() {
            return Err(e);
        }
        let mut buf = Vec::new();
        let mut decoder = DecmpfsDecoder::new(true);
        for &index in &alts {
            let pcb = ParallelCb { cb, reported: std::cell::Cell::new(0) };
            self.extract_one(index, test, &pcb, &mut decoder, &mut buf, 0)?;
            cb.add_completed(self.get_size(index).saturating_sub(pcb.reported.get()))?;
        }
        Ok(())
    }

    fn is_alt_index(&self, index: u32) -> bool {
        let ref2 = self.refs2[index as usize];
        is_vi_def(ref2.ref_index) && self.vols[ref2.vol_index as usize].refs[ref2.ref_index as usize].is_alt_stream()
    }
}

/// COutStreamWithHash (hash verification part).
struct HashChecker<'a> {
    hashes: &'a [HashChunk],
    block_size_log: u32,
    chunk_index: usize,
    offset_in_chunk: u32,
    hash_error: bool,
    sha: sz_hash::Sha256,
}

impl<'a> HashChecker<'a> {
    fn new(hashes: &'a [HashChunk], block_size_log: u32) -> Self {
        HashChecker { hashes, block_size_log, chunk_index: 0, offset_in_chunk: 0, hash_error: false, sha: sz_hash::Sha256::new() }
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.hash_error {
                break;
            }
            if self.chunk_index >= self.hashes.len() {
                self.hash_error = true;
                break;
            }
            if self.offset_in_chunk == 0 {
                self.sha.reset();
            }
            let chunk = &self.hashes[self.chunk_index];
            let chunk_size = chunk.hashed_len << self.block_size_log;
            let rem = chunk_size - self.offset_in_chunk;
            let cur = (data.len() as u32).min(rem) as usize;
            self.sha.update(&data[..cur]);
            data = &data[cur..];
            self.offset_in_chunk += cur as u32;
            if chunk_size == self.offset_in_chunk {
                if self.sha.finalize_reset()[..] != chunk.hash[..32] {
                    self.hash_error = true;
                }
                self.offset_in_chunk = 0;
                self.chunk_index += 1;
            }
        }
    }

    fn final_check(&mut self) -> bool {
        if self.hash_error {
            return false;
        }
        if self.offset_in_chunk != 0 {
            let chunk = &self.hashes[self.chunk_index];
            let chunk_size = chunk.hashed_len << self.block_size_log;
            let rem = (chunk_size - self.offset_in_chunk) as usize;
            let zeros = vec![0u8; rem];
            self.sha.update(&zeros);
            if self.sha.finalize_reset()[..] != chunk.hash[..32] {
                self.hash_error = true;
            }
            self.offset_in_chunk = 0;
            self.chunk_index += 1;
        }
        if self.chunk_index != self.hashes.len() {
            self.hash_error = true;
        }
        !self.hash_error
    }
}

/// Adapts per-item `set_completed(base + n)` calls to `add_completed` deltas for workers.
struct ParallelCb<'a> {
    cb: &'a dyn ExtractCallback,
    reported: std::cell::Cell<u64>,
}

// SAFETY: a ParallelCb is used by exactly one worker thread; `Sync` is only required by the
// `Progress` supertrait bound and the Cell is never shared between threads.
unsafe impl Sync for ParallelCb<'_> {}

impl Progress for ParallelCb<'_> {
    fn set_total(&self, _total: u64) {}
    fn set_completed(&self, completed: u64) -> Result<()> {
        let prev = self.reported.replace(completed);
        if completed > prev {
            self.cb.add_completed(completed - prev)?;
        }
        self.cb.check_break()
    }
    fn add_completed(&self, delta: u64) -> Result<()> {
        self.cb.add_completed(delta)
    }
    fn check_break(&self) -> Result<()> {
        self.cb.check_break()
    }
}

impl ExtractCallback for ParallelCb<'_> {
    fn get_stream(&self, index: u32, mode: AskMode) -> Result<Option<Box<dyn Write + Send>>> {
        self.cb.get_stream(index, mode)
    }
    fn prepare(&self, index: u32, mode: AskMode) -> Result<()> {
        self.cb.prepare(index, mode)
    }
    fn set_operation_result(&self, index: u32, result: OpResult, encrypted: bool) -> Result<()> {
        self.cb.set_operation_result(index, result, encrypted)
    }
    fn password(&self) -> Result<String> {
        self.cb.password()
    }
    fn allow_parallel(&self) -> bool {
        false
    }
}

impl InArchive for ApfsHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        let mut st = OpenState { stream: &*stream, cb, progress_cur: 0, progress_prev: 0, num_files_total: 0 };
        let owned = stream.clone();
        let r = OPEN_STREAM.with(|c| {
            *c.borrow_mut() = Some(owned);
            let r = self.open2(&mut st);
            *c.borrow_mut() = None;
            r
        });
        if let Err(e) = r {
            self.clear();
            return Err(e);
        }
        self.stream = Some(stream);
        Ok(())
    }

    fn close(&mut self) {
        self.stream = None;
        self.clear();
    }

    fn num_items(&self) -> u32 {
        self.refs2.len() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let ref2 = *self.refs2.get(index as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
        let vol = &self.vols[ref2.vol_index as usize];
        if !is_vi_def(ref2.ref_index) {
            return Ok(match prop {
                PropId::Name | PropId::Path => PropValue::Str(self.get_item_path(index, None)),
                PropId::IsDir => PropValue::Bool(true),
                _ => PropValue::Empty,
            });
        }
        let r = vol.refs[ref2.ref_index as usize];
        let item = if is_vi_def(r.item_index) { Some(&vol.items[r.item_index as usize]) } else { None };
        let inode = if is_vi_def(r.node_index) { Some(&vol.nodes[r.node_index as usize]) } else { None };
        let alt = r.is_alt_stream();
        Ok(match prop {
            PropId::Path => PropValue::Str(self.get_item_path(index, inode)),
            PropId::Name => {
                if alt {
                    match inode {
                        Some(n) => PropValue::Str(utf8_to_unicode(&n.attrs[r.attr_index as usize].name)),
                        None => PropValue::Str(String::new()),
                    }
                } else if let Some(it) = item {
                    PropValue::Str(utf8_to_unicode(&it.name))
                } else if let Some(n) = inode {
                    let mut s = String::new();
                    Self::add_node_name(&mut s, n, vol.node_ids[r.node_index as usize]);
                    PropValue::Str(s)
                } else {
                    PropValue::Empty
                }
            }
            PropId::SymLink => {
                let mut v = PropValue::Empty;
                if let Some(n) = inode {
                    if !alt && n.is_sym_link() && is_vi_def(n.sym_link_index) {
                        let b = &n.attrs[n.sym_link_index as usize].data;
                        if !b.is_empty() {
                            let s = calc_len_str(b);
                            if s.len() == b.len() - 1 {
                                v = PropValue::Str(utf8_to_unicode(s));
                            }
                        }
                    }
                }
                v
            }
            PropId::Size => match inode {
                Some(n) => match n.get_size(r.attr_index) {
                    Some(sz) => PropValue::U64(sz),
                    None if !n.is_dir() => PropValue::U64(0),
                    None => PropValue::Empty,
                },
                None => PropValue::Empty,
            },
            PropId::PackSize => match inode {
                Some(n) => match n.get_pack_size(r.attr_index) {
                    Some(sz) => PropValue::U64(sz),
                    None if !n.is_dir() => PropValue::U64(0),
                    None => PropValue::Empty,
                },
                None => PropValue::Empty,
            },
            PropId::Method => {
                let mut v = PropValue::Empty;
                if let Some(n) = inode {
                    if !alt {
                        if n.compress_header.is_correct {
                            v = n.compress_header.method_to_prop();
                        } else if is_vi_def(n.decmpfs_index) {
                            v = PropValue::Str("decmpfs".into());
                        } else if !n.is_dir() && !n.dstream_defined && n.is_sym_link() && is_vi_def(n.sym_link_index) {
                            v = PropValue::Str("symlink".into());
                        }
                    }
                }
                v
            }
            PropId::IsDir => {
                let mut is_dir = false;
                if !alt {
                    if let Some(n) = inode {
                        is_dir = n.is_dir();
                    } else if let Some(it) = item {
                        is_dir = it.val.is_flags_dir();
                    }
                }
                PropValue::Bool(is_dir)
            }
            PropId::PosixAttrib => {
                if let Some(n) = inode {
                    let mut mode = n.mode as u32;
                    if alt {
                        mode &= 0o666;
                        mode |= MY_LIN_S_IFREG;
                    }
                    PropValue::U32(mode)
                } else if let Some(it) = item.filter(|it| !it.val.is_flags_unknown()) {
                    PropValue::U32((it.val.flags as u32) << 12)
                } else {
                    PropValue::Empty
                }
            }
            PropId::CTime => inode.map(|n| apfs_time_to_prop(n.create_time)).unwrap_or_default(),
            PropId::MTime => inode.map(|n| apfs_time_to_prop(n.mod_time)).unwrap_or_default(),
            PropId::ATime => inode.map(|n| apfs_time_to_prop(n.access_time)).unwrap_or_default(),
            PropId::ChangeTime => inode.map(|n| apfs_time_to_prop(n.change_time)).unwrap_or_default(),
            PropId::IsAltStream => PropValue::Bool(alt),
            PropId::Characts => match inode {
                Some(n) if !alt => PropValue::Str(flags_to_string(G_INODE_FLAGS, n.internal_flags as u32)),
                _ => PropValue::Empty,
            },
            PropId::UserId => inode.map(|n| PropValue::U32(n.owner)).unwrap_or_default(),
            PropId::GroupId => inode.map(|n| PropValue::U32(n.group)).unwrap_or_default(),
            PropId::Links => match inode {
                Some(n) if !alt && !n.is_dir() => PropValue::U32(n.nlink),
                _ => PropValue::Empty,
            },
            PropId::INode => {
                if !alt && is_vi_def(r.node_index) {
                    PropValue::U32(vol.node_ids[r.node_index as usize] as u32)
                } else {
                    PropValue::Empty
                }
            }
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        let apfs = if self.vols.len() == 1 { Some(&self.vols[0].apfs) } else { None };
        Ok(match prop {
            PropId::PhySize => PropValue::U64(self.sb.block_count << self.sb.block_size_log),
            PropId::ClusterSize => PropValue::U32(self.sb.block_size),
            PropId::Characts => methods_mask_to_prop(self.methods_mask),
            PropId::MTime => apfs.map(|a| apfs_time_to_prop(a.modified_by[0].timestamp)).unwrap_or_default(),
            PropId::CTime => apfs.map(|a| apfs_time_to_prop(a.formatted_by.timestamp)).unwrap_or_default(),
            PropId::IsTree => PropValue::Bool(true),
            PropId::ErrorFlags => {
                if self.headers_error {
                    PropValue::U32(error_flags::HEADERS_ERROR)
                } else {
                    PropValue::Empty
                }
            }
            PropId::WarningFlags => {
                let mut f = 0;
                if self.unsupported_feature {
                    f |= error_flags::UNSUPPORTED_FEATURE;
                }
                if self.unsupported_method {
                    f |= error_flags::UNSUPPORTED_METHOD;
                }
                if f != 0 { PropValue::U32(f) } else { PropValue::Empty }
            }
            PropId::Name => match apfs {
                Some(a) => PropValue::Str(format!("{}.apfs", vol_internal_name(a))),
                None => PropValue::Empty,
            },
            PropId::Id => PropValue::Str(self.sb.uuid.hex()),
            PropId::Comment => {
                let mut s = String::new();
                add_comment_u64(&mut s, "block_size", self.sb.block_size as u64);
                for (i, v) in self.vols.iter().enumerate() {
                    if self.vols.len() > 1 {
                        if i != 0 {
                            s.push_str("----");
                            s.push('\n');
                        }
                        add_comment_u64(&mut s, "Volume", i as u64 + 1);
                    }
                    v.add_comment(&mut s);
                }
                PropValue::Str(s)
            }
            PropId::IsAltStream => PropValue::Bool(self.there_are_alt_streams),
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        ITEM_PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        ARC_PROPS
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        self.extract_impl(indices, test, cb)
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        if index as usize >= self.refs2.len() {
            return Err(SzError::InvalidArg("index".into()));
        }
        // 7-Zip returns an empty stream for decmpfs-compressed files (they have no data
        // extents); return None instead so callers fall back to extraction.
        if let Some((_vol, r, _item, Some(inode))) = self.ref_parts(index) {
            if !r.is_alt_stream() && !inode.dstream_defined && inode.extents.is_empty() && inode.has_uncompressed_size() {
                return Ok(None);
            }
        }
        Ok(match self.get_stream_impl(index) {
            ItemData::Stream(s) => Some(s),
            ItemData::None => None,
        })
    }
}

