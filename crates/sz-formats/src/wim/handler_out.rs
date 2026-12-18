//! Port of 7z2606-src/CPP/7zip/Archive/Wim/WimHandlerOut.cpp (+ CPP/7zip/Common/UniqBlocks.cpp):
//! WIM creation / update. Like the original, data streams are stored uncompressed and
//! de-duplicated by SHA-1.

use super::handler::{NUM_IMAGES_MAX_UPDATE, WimHandler};
use super::input::*;
use super::xml::{XmlItem, XmlProp};
use std::cmp::Ordering;
use std::io::{Read, SeekFrom};
use sz_core::util::{get_u32, set_u16, set_u32, set_u64};
use sz_core::{FileTime, OpResult, OutArchive, PropId, PropValue, Result, SzError, UpdateCallback, UpdateItem, WriteSeek};
use sz_hash::Sha1;

const NUM_SUB_VECTORS: usize = 1 << 12;

/// CSortedIndex + AddUniqHash.
struct SortedIndex {
    vectors: Vec<Vec<u32>>,
}

impl SortedIndex {
    fn new() -> Self {
        SortedIndex { vectors: vec![Vec::new(); NUM_SUB_VECTORS] }
    }

    fn add_uniq_hash(&mut self, streams: &[StreamInfo], h: &[u8; HASH_SIZE], stream_index_for_insert: i32) -> i32 {
        let sorted = &mut self.vectors[(get_u32(h, 0) as usize) & (NUM_SUB_VECTORS - 1)];
        let mut left = 0usize;
        let mut right = sorted.len();
        while left != right {
            let mid = (left + right) / 2;
            let index = sorted[mid];
            match compare_hashes(h, &streams[index as usize].hash) {
                Ordering::Less => right = mid,
                Ordering::Equal => return index as i32,
                Ordering::Greater => left = mid + 1,
            }
        }
        if stream_index_for_insert != -1 {
            sorted.insert(left, stream_index_for_insert as u32);
        }
        -1
    }
}

/// CUniqBlocks.
#[derive(Default)]
struct UniqBlocks {
    bufs: Vec<Vec<u8>>,
    sorted: Vec<u32>,
}

impl UniqBlocks {
    fn add_uniq(&mut self, data: &[u8]) -> u32 {
        let mut left = 0usize;
        let mut right = self.sorted.len();
        while left != right {
            let mid = (left + right) / 2;
            let index = self.sorted[mid];
            let buf = &self.bufs[index as usize];
            let size_mid = buf.len();
            if data.len() < size_mid {
                right = mid;
            } else if data.len() > size_mid {
                left = mid + 1;
            } else {
                if data.is_empty() {
                    return index;
                }
                match data.cmp(buf.as_slice()) {
                    Ordering::Equal => return index,
                    Ordering::Less => right = mid,
                    Ordering::Greater => left = mid + 1,
                }
            }
        }
        let index = self.bufs.len() as u32;
        self.sorted.insert(left, index);
        self.bufs.push(data.to_vec());
        index
    }

    fn get_total_size_in_bytes(&self) -> u64 {
        self.bufs.iter().map(|b| b.len() as u64).sum()
    }
}

#[derive(Clone, Default)]
struct AltStream {
    update_index: i32,
    hash_index: i32,
    size: u64,
    name: String,
    skip: bool,
}

#[derive(Clone)]
struct MetaItem {
    update_index: i32,
    hash_index: i32,
    size: u64,
    ctime: u64,
    atime: u64,
    mtime: u64,
    file_id: u64,
    // used by the hard-link list (IStreamGetProps2), which sz-core update streams don't provide
    #[allow(dead_code)]
    vol_id: u64,
    name: String,
    short_name: String,
    attrib: u32,
    security_id: i32,
    is_dir: bool,
    skip: bool,
    num_skip_alt_streams: usize,
    alt_streams: Vec<AltStream>,
    reparse: Vec<u8>,
}

impl Default for MetaItem {
    fn default() -> Self {
        MetaItem {
            update_index: -1,
            hash_index: -1,
            size: 0,
            ctime: 0,
            atime: 0,
            mtime: 0,
            file_id: 0,
            vol_id: 0,
            name: String::new(),
            short_name: String::new(),
            attrib: 0,
            security_id: -1,
            is_dir: false,
            skip: false,
            num_skip_alt_streams: 0,
            alt_streams: Vec::new(),
            reparse: Vec::new(),
        }
    }
}

impl MetaItem {
    fn get_num_alt_streams(&self) -> usize {
        self.alt_streams.len() - self.num_skip_alt_streams
    }
}

#[derive(Clone, Copy)]
struct CUpdateItem {
    callback_index: usize,
    meta_index: i32,
    alt_stream_index: i32,
    in_arc_index: i32,
}

#[derive(Clone)]
struct Dir {
    meta_index: i32,
    dirs: Vec<Dir>,
    files: Vec<u32>,
}

impl Dir {
    fn new() -> Self {
        Dir { meta_index: -1, dirs: Vec::new(), files: Vec::new() }
    }

    fn get_num_dirs(&self) -> u64 {
        self.dirs.len() as u64 + self.dirs.iter().map(|d| d.get_num_dirs()).sum::<u64>()
    }

    fn get_num_files(&self) -> u64 {
        self.files.len() as u64 + self.dirs.iter().map(|d| d.get_num_files()).sum::<u64>()
    }

    fn get_total_size(&self, meta_items: &[MetaItem]) -> u64 {
        let mut sum = 0u64;
        for &f in &self.files {
            sum += meta_items[f as usize].size;
        }
        for d in &self.dirs {
            sum += d.get_total_size(meta_items);
        }
        sum
    }

    /// FindDir (CompareFileNames is case sensitive on POSIX).
    fn find_dir(&self, items: &[MetaItem], name: &str) -> (bool, usize) {
        let mut left = 0usize;
        let mut right = self.dirs.len();
        while left != right {
            let mid = (left + right) / 2;
            match compare_file_names(name, &items[self.dirs[mid].meta_index as usize].name) {
                Ordering::Equal => return (true, mid),
                Ordering::Less => right = mid,
                Ordering::Greater => left = mid + 1,
            }
        }
        (false, left)
    }
}

/// CompareFileNames: MyStringCompare_Path (g_CaseSensitive == true on POSIX).
/// CLocalProgress (`lps->Init(callback, true)`) for copied data: `lps->InSize = lps->OutSize =
/// complexity; lps->SetCur()`, and the copy coder reports in == out per 1 MiB chunk.
fn lps_set_cur(cb: &dyn UpdateCallback, v: u64) -> Result<()> {
    cb.set_ratio_info(v, v)?;
    cb.set_completed(v)
}

fn compare_file_names(a: &str, b: &str) -> Ordering {
    // 0 < PATH_SEPARATOR < 1
    let key = |c: char| -> u64 {
        match c {
            '/' => 1,
            c => ((c as u64) << 1) + 1,
        }
    };
    a.chars().map(key).cmp(b.chars().map(key))
}

/// Name as written by 7-Zip on POSIX: one UTF-16 unit per wchar_t (truncated to 16 bits).
fn name_units(s: &str) -> Vec<u16> {
    s.chars().map(|c| c as u32 as u16).collect()
}

fn aligned8(v: usize) -> usize {
    (v + 7) & !7
}

fn get_short_name_buf_size(len: usize) -> usize {
    if len == 0 { 0 } else { len + 2 }
}

fn get_alt_name_buf_size(len: usize) -> usize {
    len + 2
}

fn get_alt_stream_record_size(name_len: usize) -> usize {
    aligned8(0x26 + name_len)
}

fn write_item_dummy(item: &MetaItem) -> usize {
    if item.skip {
        return 0;
    }
    let mut total_len;
    {
        let file_name_len = item.name.chars().count() * 2;
        let file_name_len2 = if file_name_len == 0 { 0 } else { file_name_len + 2 };
        let short_name_len = item.short_name.chars().count() * 2;
        let short_name_len2 = get_short_name_buf_size(short_name_len);
        total_len = aligned8(file_name_len2 + short_name_len2 + DIR_RECORD_SIZE);
    }
    if item.get_num_alt_streams() != 0 {
        if !item.is_dir {
            total_len += get_alt_stream_record_size(0);
        }
        for ss in &item.alt_streams {
            if ss.skip {
                continue;
            }
            let file_name_len = ss.name.chars().count() * 2;
            total_len += get_alt_stream_record_size(get_alt_name_buf_size(file_name_len));
        }
    }
    total_len
}

fn write_item(streams: &[StreamInfo], item: &MetaItem, p: &mut [u8]) -> usize {
    if item.skip {
        return 0;
    }
    let mut total_len;
    {
        let name = name_units(&item.name);
        let short_name = name_units(&item.short_name);
        let file_name_len = name.len() * 2;
        let file_name_len2 = if file_name_len == 0 { 0 } else { file_name_len + 2 };
        let short_name_len = short_name.len() * 2;
        let short_name_len2 = get_short_name_buf_size(short_name_len);
        total_len = aligned8(file_name_len2 + short_name_len2 + DIR_RECORD_SIZE);
        p[..total_len].fill(0);
        set_u64(p, 0, total_len as u64);
        set_u16(p, 0x62, short_name_len as u16);
        set_u16(p, 0x64, file_name_len as u16);
        let mut dest = DIR_RECORD_SIZE;
        // fileNameLen2 / 2 units: the name plus the terminating zero (already zero)
        for &c in &name {
            set_u16(p, dest, c);
            dest += 2;
        }
        if file_name_len2 != 0 {
            dest += 2;
        }
        for &c in &short_name {
            set_u16(p, dest, c);
            dest += 2;
        }
    }
    set_u64(p, 8, item.attrib as u64);
    set_u32(p, 0xC, item.security_id as u32);
    set_u64(p, 0x28, item.ctime);
    set_u64(p, 0x30, item.atime);
    set_u64(p, 0x38, item.mtime);
    if !item.reparse.is_empty() {
        let tag = get_u32(&item.reparse, 0);
        set_u32(p, 0x58, tag);
    } else if item.file_id != 0 {
        set_u64(p, 0x58, item.file_id);
    }
    if item.get_num_alt_streams() == 0 {
        if item.hash_index >= 0 {
            p[0x40..0x40 + HASH_SIZE].copy_from_slice(&streams[item.hash_index as usize].hash);
        }
    } else {
        set_u16(p, 0x60, (item.get_num_alt_streams() + if item.is_dir { 0 } else { 1 }) as u16);
        let mut pos = total_len;
        if !item.is_dir {
            let cur_len = get_alt_stream_record_size(0);
            p[pos..pos + cur_len].fill(0);
            set_u64(p, pos, cur_len as u64);
            if item.hash_index >= 0 {
                p[pos + 0x10..pos + 0x10 + HASH_SIZE].copy_from_slice(&streams[item.hash_index as usize].hash);
            }
            total_len += cur_len;
            pos += cur_len;
        }
        for ss in &item.alt_streams {
            if ss.skip {
                continue;
            }
            let name = name_units(&ss.name);
            let file_name_len = name.len() * 2;
            let cur_len = get_alt_stream_record_size(get_alt_name_buf_size(file_name_len));
            p[pos..pos + cur_len].fill(0);
            set_u64(p, pos, cur_len as u64);
            if ss.hash_index >= 0 {
                p[pos + 0x10..pos + 0x10 + HASH_SIZE].copy_from_slice(&streams[ss.hash_index as usize].hash);
            }
            set_u16(p, pos + 0x24, file_name_len as u16);
            for (i, &c) in name.iter().enumerate() {
                set_u16(p, pos + 0x26 + i * 2, c);
            }
            total_len += cur_len;
            pos += cur_len;
        }
    }
    total_len
}

/// CDb.
struct Db {
    meta_items: Vec<MetaItem>,
    update_items: Vec<CUpdateItem>,
    update_indexes: Vec<u32>,
}

impl Db {
    fn write_tree_dummy(&self, tree: &Dir) -> usize {
        let mut pos = 0usize;
        for &f in &tree.files {
            pos += write_item_dummy(&self.meta_items[f as usize]);
        }
        for sub_dir in &tree.dirs {
            let meta_item = &self.meta_items[sub_dir.meta_index as usize];
            pos += write_item_dummy(meta_item);
            if meta_item.reparse.is_empty() || !sub_dir.files.is_empty() || !sub_dir.dirs.is_empty() {
                pos += self.write_tree_dummy(sub_dir);
            }
        }
        pos + 8
    }

    fn write_tree(&self, hashes: &[StreamInfo], tree: &Dir, dest: &mut [u8], mut pos: usize) -> usize {
        for &f in &tree.files {
            pos += write_item(hashes, &self.meta_items[f as usize], &mut dest[pos..]);
        }
        let mut pos_start = pos;
        for d in &tree.dirs {
            pos += write_item_dummy(&self.meta_items[d.meta_index as usize]);
        }
        set_u64(dest, pos, 0);
        pos += 8;
        for sub_dir in &tree.dirs {
            let meta_item = &self.meta_items[sub_dir.meta_index as usize];
            let len = write_item(hashes, meta_item, &mut dest[pos_start..]);
            if meta_item.reparse.is_empty() || !sub_dir.files.is_empty() || !sub_dir.dirs.is_empty() {
                set_u64(dest, pos_start + 0x10, pos as u64);
                pos = self.write_tree(hashes, sub_dir, dest, pos);
            }
            pos_start += len;
        }
        pos
    }

    fn write_order_list(&mut self, tree: &Dir) {
        if tree.meta_index >= 0 {
            let mi = &self.meta_items[tree.meta_index as usize];
            if mi.update_index >= 0 {
                self.update_indexes.push(mi.update_index as u32);
            }
            for ss in &mi.alt_streams {
                self.update_indexes.push(ss.update_index as u32);
            }
        }
        for &f in &tree.files {
            let mi = &self.meta_items[f as usize];
            self.update_indexes.push(mi.update_index as u32);
            for ss in &mi.alt_streams {
                self.update_indexes.push(ss.update_index as u32);
            }
        }
        for d in &tree.dirs {
            self.write_order_list(d);
        }
    }
}

fn add_tag_to_string(s: &mut String, name: &str, value: &str) {
    s.push('<');
    s.push_str(name);
    s.push('>');
    s.push_str(value);
    s.push_str("</");
    s.push_str(name);
    s.push('>');
}

fn add_unique_tag<'a>(parent: &'a mut XmlItem, name: &str) -> &'a mut XmlItem {
    match parent.find_sub_tag(name) {
        None => {
            parent.sub_items.push(XmlItem { is_tag: true, name: name.to_string(), ..Default::default() });
            parent.sub_items.last_mut().unwrap()
        }
        Some(index) => {
            let sub = &mut parent.sub_items[index];
            sub.sub_items.clear();
            sub
        }
    }
}

fn add_tag_u64(parent: &mut XmlItem, name: &str, value: u64) {
    let item = add_unique_tag(parent, name);
    item.sub_items.push(XmlItem { is_tag: false, name: value.to_string(), ..Default::default() });
}

fn add_tag_hex(name: &str, value: u32) -> XmlItem {
    XmlItem {
        is_tag: true,
        name: name.to_string(),
        props: Vec::new(),
        sub_items: vec![XmlItem { is_tag: false, name: format!("0x{value:08X}"), ..Default::default() }],
    }
}

fn add_tag_time(parent: &mut XmlItem, name: &str, ft: u64) {
    let item = add_unique_tag(parent, name);
    item.sub_items.push(add_tag_hex("HIGHPART", (ft >> 32) as u32));
    item.sub_items.push(add_tag_hex("LOWPART", ft as u32));
}

fn add_tag_string_if_empty(parent: &mut XmlItem, name: &str, value: &str) {
    if parent.find_sub_tag(name).is_some() {
        return;
    }
    parent.sub_items.push(XmlItem {
        is_tag: true,
        name: name.to_string(),
        props: Vec::new(),
        sub_items: vec![XmlItem { is_tag: false, name: value.to_string(), ..Default::default() }],
    });
}

/// AddTrees.
fn add_trees(trees: &mut Vec<Dir>, meta_items: &mut Vec<MetaItem>, ri: &MetaItem, cur_tree_index: i32) {
    while cur_tree_index >= trees.len() as i32 {
        let mut t = Dir::new();
        let mut root = Dir::new();
        root.meta_index = meta_items.len() as i32;
        meta_items.push(ri.clone());
        t.dirs.push(root);
        trees.push(t);
    }
}

fn dir_at<'a>(trees: &'a mut [Dir], image_index: usize, path: &[usize]) -> &'a mut Dir {
    let mut d = &mut trees[image_index].dirs[0];
    for &i in path {
        d = &mut d.dirs[i];
    }
    d
}

fn ft_ticks(v: &PropValue) -> Result<u64> {
    match v {
        PropValue::Time(t) => Ok(t.ticks),
        PropValue::Empty => Ok(0),
        _ => Err(SzError::InvalidArg("time".into())),
    }
}

fn is_letter_char(c: char) -> bool {
    c.is_ascii_alphabetic()
}

/// Streams with at most this many bytes are hashed in memory before writing (the original
/// hashes seekable input streams in a first pass; sz-core update streams are sequential).
const MEM_DEDUP_LIMIT: usize = 64 << 20;

/// Root folder properties provided by the update caller (IArchiveGetRootProps of the
/// update callback: attributes / times of the folder that contains the added items).
#[derive(Debug, Clone, Default)]
pub struct WimRootProps {
    pub attrib: Option<u32>,
    pub ctime: Option<FileTime>,
    pub atime: Option<FileTime>,
    pub mtime: Option<FileTime>,
    pub nt_secure: Option<Vec<u8>>,
}

impl WimHandler {
    /// GetOutProperty for a new item (arcIndex == -1).
    fn callback_prop(item: &UpdateItem, prop: PropId) -> PropValue {
        match prop {
            PropId::Path => PropValue::Str(item.name.clone()),
            PropId::IsDir => PropValue::Bool(item.is_dir),
            PropId::IsAltStream => PropValue::Empty,
            PropId::Size => PropValue::U64(item.size),
            PropId::Attrib => PropValue::U32(item.attrib),
            PropId::CTime => item.ctime.map(PropValue::Time).unwrap_or(PropValue::Empty),
            PropId::ATime => item.atime.map(PropValue::Time).unwrap_or(PropValue::Empty),
            PropId::MTime => item.mtime.map(PropValue::Time).unwrap_or(PropValue::Empty),
            _ => PropValue::Empty,
        }
    }

    fn get_out_property(&self, items: &[UpdateItem], i: usize, arc_index: i32, prop: PropId) -> Result<PropValue> {
        if arc_index != -1 {
            return self.item_property_internal(arc_index as u32, prop);
        }
        Ok(Self::callback_prop(&items[i], prop))
    }

    fn item_property_internal(&self, index: u32, prop: PropId) -> Result<PropValue> {
        sz_core::InArchive::item_property(self, index, prop)
    }

    /// UpdateItems with explicit root folder properties.
    pub fn update_with_root(
        &mut self,
        out: &mut dyn WriteSeek,
        items: &[UpdateItem],
        cb: &dyn UpdateCallback,
        root: &WimRootProps,
    ) -> Result<()> {
        if !self.is_update_supported() {
            return Err(SzError::Unsupported("WIM: update is not supported for this archive".into()));
        }
        let is_update = !self.volumes.is_empty();
        let mut default_image_index = self.default_image_number - 1;
        let show_image_number;
        if is_update {
            show_image_number = self.show_image_number;
            if !show_image_number {
                default_image_index = self.db.index_of_user_image;
            }
        } else {
            show_image_number = self.set_use_show_image_number && self.set_show_image_number;
            if !show_image_number {
                default_image_index = 0;
            }
        }
        if default_image_index >= NUM_IMAGES_MAX_UPDATE {
            return Err(SzError::Unsupported("WIM: image index".into()));
        }

        let mut db = Db { meta_items: Vec::new(), update_items: Vec::new(), update_indexes: Vec::new() };
        let mut trees: Vec<Dir> = Vec::new();
        let ft_cur = FileTime::from_system(std::time::SystemTime::now()).ticks;
        let ri = MetaItem { attrib: FILE_ATTRIBUTE_DIRECTORY, is_dir: true, ..Default::default() };

        let num_db_images = self.db.images.len();
        let mut is_changed_image = vec![false; num_db_images];
        let num_items = items.len();
        let index_in_archive = |it: &UpdateItem| it.index_in_archive.unwrap_or(u32::MAX);
        {
            let mut num_unchanged_items_in_image = vec![0usize; num_db_images];
            for it in items {
                let idx = index_in_archive(it) as usize;
                if !it.new_props {
                    if idx >= self.db.sorted_items.len() {
                        continue;
                    }
                    let item = &self.db.items[self.db.sorted_items[idx] as usize];
                    if item.image_index >= 0 {
                        if !it.new_data {
                            num_unchanged_items_in_image[item.image_index as usize] += 1;
                        } else {
                            is_changed_image[item.image_index as usize] = true;
                        }
                    }
                } else if !show_image_number {
                    if default_image_index >= 0 && (default_image_index as usize) < is_changed_image.len() {
                        is_changed_image[default_image_index as usize] = true;
                    }
                } else {
                    let (val, end) = parse_image_number(&it.name)?;
                    let c = it.name[end..].chars().next();
                    if !matches!(c, None | Some(':') | Some('/')) {
                        return Err(SzError::InvalidArg("WIM: path must start with image number".into()));
                    }
                    let image_index = val as usize - 1;
                    if image_index < num_db_images {
                        is_changed_image[image_index] = true;
                    }
                    if self.default_image_number > 0 && val != self.default_image_number as u64 {
                        return Err(SzError::InvalidArg("WIM: image number".into()));
                    }
                }
            }
            for i in 0..num_db_images {
                if !is_changed_image[i] {
                    is_changed_image[i] = self.db.get_num_user_items_in_image(i) != num_unchanged_items_in_image[i];
                }
            }
        }
        if default_image_index >= 0 {
            for (i, c) in is_changed_image.iter_mut().enumerate() {
                if i as i32 != default_image_index {
                    *c = false;
                }
            }
        }

        let mut secure_blocks: Vec<UniqBlocks> = Vec::new();
        // getRootProps is always available (the update callback implements it in 7-Zip)
        if !show_image_number
            && (default_image_index >= is_changed_image.len() as i32
                || default_image_index < 0
                || is_changed_image[default_image_index as usize])
        {
            let mut root_item = ri.clone();
            {
                let mut data: Option<Vec<u8>> = root.nt_secure.clone().filter(|d| !d.is_empty());
                if data.is_none() && is_update {
                    data = self.root_security().map(|d| d.to_vec()).filter(|d| !d.is_empty());
                }
                if let Some(data) = data {
                    while default_image_index >= secure_blocks.len() as i32 {
                        secure_blocks.push(UniqBlocks::default());
                    }
                    root_item.security_id = secure_blocks[default_image_index as usize].add_uniq(&data) as i32;
                }
            }
            let get_root_time = |cbv: Option<FileTime>, prop: PropId| -> Result<u64> {
                if let Some(t) = cbv {
                    return Ok(t.ticks);
                }
                if is_update && let PropValue::Time(t) = self.root_property(prop) {
                    return Ok(t.ticks);
                }
                Ok(0)
            };
            if self.time_options.write_ctime.val {
                root_item.ctime = get_root_time(root.ctime, PropId::CTime)?;
            }
            if self.time_options.write_atime.val {
                root_item.atime = get_root_time(root.atime, PropId::ATime)?;
            }
            if self.time_options.write_mtime.val {
                root_item.mtime = get_root_time(root.mtime, PropId::MTime)?;
            }
            {
                let mut attrib = root.attrib;
                if attrib.is_none()
                    && is_update
                    && let PropValue::U32(a) = self.root_property(PropId::Attrib)
                {
                    attrib = Some(a);
                }
                if let Some(a) = attrib {
                    root_item.attrib = a;
                }
                root_item.attrib |= FILE_ATTRIBUTE_DIRECTORY;
            }
            add_trees(&mut trees, &mut db.meta_items, &ri, default_image_index);
            let mi = trees[default_image_index as usize].dirs[0].meta_index as usize;
            db.meta_items[mi] = root_item;
        }

        for i in 0..num_items {
            let it = &items[i];
            let mut ui = CUpdateItem { callback_index: i, meta_index: -1, alt_stream_index: -1, in_arc_index: -1 };
            let idx = index_in_archive(it);
            if !it.new_data || !it.new_props {
                if idx as usize >= self.db.sorted_items.len() {
                    continue;
                }
                let item = &self.db.items[self.db.sorted_items[idx as usize] as usize];
                if item.image_index >= 0 {
                    if !is_changed_image[item.image_index as usize] {
                        if !it.new_data && !it.new_props {
                            continue;
                        }
                        return Err(SzError::Other("E_FAIL".into()));
                    }
                } else {
                    if !it.new_props {
                        continue;
                    }
                    if item.stream_index >= 0 && self.db.data_streams[item.stream_index as usize].resource.is_solid_big() {
                        return Err(SzError::Unsupported("WIM: solid".into()));
                    }
                }
                if !it.new_data {
                    ui.in_arc_index = idx as i32;
                }
            }
            let arc_index: i32 = if it.new_props { -1 } else { idx as i32 };

            let is_dir = match self.get_out_property(items, i, arc_index, PropId::IsDir)? {
                PropValue::Bool(b) => b,
                PropValue::Empty => false,
                _ => return Err(SzError::InvalidArg("IsDir".into())),
            };
            let is_alt_stream = match self.get_out_property(items, i, arc_index, PropId::IsAltStream)? {
                PropValue::Bool(b) => b,
                PropValue::Empty => false,
                _ => return Err(SzError::InvalidArg("IsAltStream".into())),
            };
            if is_dir && is_alt_stream {
                return Err(SzError::InvalidArg("dir alt stream".into()));
            }
            let mut size = 0u64;
            let mut i_node = 0u64;
            if !is_dir {
                if !it.new_data
                    && let PropValue::U64(v) = self.item_property_internal(idx, PropId::INode)?
                {
                    i_node = v;
                }
                let prop =
                    if it.new_data { Self::callback_prop(it, PropId::Size) } else { self.item_property_internal(idx, PropId::Size)? };
                match prop {
                    PropValue::U64(v) => size = v,
                    PropValue::Empty => {}
                    _ => return Err(SzError::InvalidArg("Size".into())),
                }
            }
            let path_prop = self.get_out_property(items, i, arc_index, PropId::Path)?;
            let PropValue::Str(path_s) = path_prop else { return Err(SzError::InvalidArg("Path".into())) };
            let mut path: &str = &path_s;

            let mut cur_path: Vec<usize> = Vec::new();
            let mut is_root_image_dir = false;
            let mut file_name = String::new();
            let image_index: i32;
            if !show_image_number {
                image_index = default_image_index;
                add_trees(&mut trees, &mut db.meta_items, &ri, image_index);
            } else {
                let (val, end) = parse_image_number(path)?;
                image_index = val as i32 - 1;
                if (image_index as usize) < is_changed_image.len() && !is_changed_image[image_index as usize] {
                    return Err(SzError::Other("E_FAIL".into()));
                }
                add_trees(&mut trees, &mut db.meta_items, &ri, image_index);
                let root_meta = trees[image_index as usize].dirs[0].meta_index;
                let rest = &path[end..];
                match rest.chars().next() {
                    None => {
                        if !is_dir || is_alt_stream {
                            return Err(SzError::InvalidArg("image root".into()));
                        }
                        ui.meta_index = root_meta;
                        is_root_image_dir = true;
                    }
                    Some(':') => {
                        if is_dir || !is_alt_stream {
                            return Err(SzError::InvalidArg("alt stream".into()));
                        }
                        ui.meta_index = root_meta;
                        let ss = AltStream {
                            size,
                            name: rest[1..].to_string(),
                            update_index: db.update_items.len() as i32,
                            hash_index: -1,
                            skip: false,
                        };
                        let mi = &mut db.meta_items[ui.meta_index as usize];
                        mi.alt_streams.push(ss);
                        ui.alt_stream_index = mi.alt_streams.len() as i32 - 1;
                    }
                    Some('/') => {
                        path = &rest[1..];
                        if path.is_empty() {
                            return Err(SzError::InvalidArg("empty path".into()));
                        }
                    }
                    _ => return Err(SzError::InvalidArg("path".into())),
                }
            }
            let image_u = image_index as usize;

            if ui.meta_index < 0 {
                for c in path.chars() {
                    if c == '/' {
                        let cur = dir_at(&mut trees, image_u, &cur_path);
                        let (found, index_of_dir) = cur.find_dir(&db.meta_items, &file_name);
                        if !found {
                            let mut dir = Dir::new();
                            dir.meta_index = db.meta_items.len() as i32;
                            let mut m = ri.clone();
                            m.name = file_name.clone();
                            db.meta_items.push(m);
                            cur.dirs.insert(index_of_dir, dir);
                        }
                        cur_path.push(index_of_dir);
                        file_name.clear();
                    } else {
                        file_name.push(c);
                    }
                }
                if is_alt_stream {
                    let chars: Vec<char> = file_name.chars().collect();
                    let Some(mut colon_pos) = chars.iter().position(|&c| c == ':') else {
                        return Err(SzError::InvalidArg("alt stream name".into()));
                    };
                    if colon_pos == 1 && chars.get(2) == Some(&':') && is_letter_char(chars[0]) {
                        colon_pos = 2;
                    }
                    let main_name: String = chars[..colon_pos].iter().collect();
                    let cur = dir_at(&mut trees, image_u, &cur_path);
                    if main_name.is_empty() {
                        ui.meta_index = cur.meta_index;
                    } else {
                        let (found, index_of_dir) = cur.find_dir(&db.meta_items, &main_name);
                        if found {
                            ui.meta_index = cur.dirs[index_of_dir].meta_index;
                        } else {
                            for &meta_index in cur.files.iter().rev() {
                                if compare_file_names(&main_name, &db.meta_items[meta_index as usize].name) == Ordering::Equal {
                                    ui.meta_index = meta_index as i32;
                                    break;
                                }
                            }
                        }
                    }
                    if ui.meta_index >= 0 {
                        let ss = AltStream {
                            size,
                            name: chars[colon_pos + 1..].iter().collect(),
                            update_index: db.update_items.len() as i32,
                            hash_index: -1,
                            skip: false,
                        };
                        let mi = &mut db.meta_items[ui.meta_index as usize];
                        mi.alt_streams.push(ss);
                        ui.alt_stream_index = mi.alt_streams.len() as i32 - 1;
                    }
                }
            }

            if ui.meta_index < 0 || is_root_image_dir {
                if !is_root_image_dir {
                    ui.meta_index = db.meta_items.len() as i32;
                    db.meta_items.push(MetaItem::default());
                }
                let mut mi = db.meta_items[ui.meta_index as usize].clone();
                mi.size = size;
                mi.is_dir = is_dir;
                mi.name = file_name.clone();
                mi.update_index = db.update_items.len() as i32;
                match self.get_out_property(items, i, arc_index, PropId::Attrib)? {
                    PropValue::Empty => mi.attrib = 0,
                    PropValue::U32(a) => mi.attrib = a,
                    _ => return Err(SzError::InvalidArg("Attrib".into())),
                }
                if is_dir {
                    mi.attrib |= FILE_ATTRIBUTE_DIRECTORY;
                }
                if arc_index != -1 || self.time_options.write_ctime.val {
                    mi.ctime = ft_ticks(&self.get_out_property(items, i, arc_index, PropId::CTime)?)?;
                }
                if arc_index != -1 || self.time_options.write_atime.val {
                    mi.atime = ft_ticks(&self.get_out_property(items, i, arc_index, PropId::ATime)?)?;
                }
                if arc_index != -1 || self.time_options.write_mtime.val {
                    mi.mtime = ft_ticks(&self.get_out_property(items, i, arc_index, PropId::MTime)?)?;
                }
                match self.get_out_property(items, i, arc_index, PropId::ShortName)? {
                    PropValue::Str(s) => mi.short_name = s,
                    PropValue::Empty => {}
                    _ => return Err(SzError::InvalidArg("ShortName".into())),
                }
                while image_index >= secure_blocks.len() as i32 {
                    secure_blocks.push(UniqBlocks::default());
                }
                // new items: the sz-core update callback has no raw properties (NT security,
                // reparse data), like 7-Zip's callback without -sni / on POSIX.
                if !is_alt_stream && arc_index >= 0 {
                    if let Some(data) = self.raw_property(arc_index as u32, PropId::NtSecure)
                        && !data.is_empty()
                    {
                        mi.security_id = secure_blocks[image_u].add_uniq(&data) as i32;
                    }
                    if let Some(data) = self.raw_property(arc_index as u32, PropId::NtReparse)
                        && !data.is_empty()
                    {
                        mi.reparse = data;
                    }
                }
                db.meta_items[ui.meta_index as usize] = mi;
                if !is_root_image_dir {
                    let cur = dir_at(&mut trees, image_u, &cur_path);
                    if is_dir {
                        let (found, index_of_dir) = cur.find_dir(&db.meta_items, &file_name);
                        if found {
                            cur.dirs[index_of_dir].meta_index = ui.meta_index;
                        } else {
                            let mut d = Dir::new();
                            d.meta_index = ui.meta_index;
                            cur.dirs.insert(index_of_dir, d);
                        }
                    } else {
                        cur.files.push(ui.meta_index as u32);
                    }
                }
            }
            if i_node != 0 && ui.meta_index >= 0 && ui.alt_stream_index < 0 {
                db.meta_items[ui.meta_index as usize].file_id = i_node;
            }
            db.update_items.push(ui);
        }

        let mut num_new_images = trees.len();
        for (i, &c) in is_changed_image.iter().enumerate().skip(num_new_images) {
            if !c {
                num_new_images = i + 1;
            }
        }
        add_trees(&mut trees, &mut db.meta_items, &ri, num_new_images as i32 - 1);
        for (i, tree) in trees.iter().enumerate() {
            if i >= is_changed_image.len() || is_changed_image[i] {
                db.write_order_list(tree);
            }
        }

        let mut complexity = 0u64;
        let num_data_streams = self.db.data_streams.len();
        let mut streams_refs = vec![0u32; num_data_streams];
        for i in 0..num_db_images {
            if is_changed_image[i] {
                continue;
            }
            complexity += self.db.meta_streams[i].resource.pack_size;
            let image = &self.db.images[i];
            for item in &self.db.items[image.start_item..image.start_item + image.num_items] {
                if item.stream_index >= 0 {
                    streams_refs[item.stream_index as usize] += 1;
                }
            }
        }
        for &ux in &db.update_indexes {
            let ui = &db.update_items[ux as usize];
            if ui.in_arc_index >= 0 {
                if ui.in_arc_index as usize >= self.db.sorted_items.len() {
                    continue;
                }
                let item = &self.db.items[self.db.sorted_items[ui.in_arc_index as usize] as usize];
                if item.stream_index >= 0 {
                    streams_refs[item.stream_index as usize] += 1;
                }
            } else {
                let mi = &db.meta_items[ui.meta_index as usize];
                complexity += if ui.alt_stream_index < 0 { mi.size } else { mi.alt_streams[ui.alt_stream_index as usize].size };
            }
        }
        for i in 0..num_data_streams {
            if self.db.data_streams[i].resource.is_solid_big() {
                streams_refs[i] = 0;
            }
        }
        for i in 0..num_data_streams {
            if streams_refs[i] != 0 {
                let rs = &self.db.data_streams[i].resource;
                if rs.is_solid_small() {
                    streams_refs[self.db.solids[rs.solid_index as usize].stream_index] = 1;
                }
            }
        }
        for i in 0..num_data_streams {
            if streams_refs[i] != 0 {
                let rs = &self.db.data_streams[i].resource;
                if !rs.is_solid_small() {
                    complexity += rs.pack_size;
                }
            }
        }
        cb.set_total(complexity);
        complexity = 0;

        let mut header = Header::default();
        header.set_default_fields(false);
        if is_update {
            let src = &self.volumes[1].header;
            header.flags = src.flags;
            header.version = src.version;
            header.chunk_size = src.chunk_size;
            header.chunk_size_bits = src.chunk_size_bits;
        }
        out.seek(SeekFrom::Start(0))?;
        out.write_all(&header.to_bytes())?;
        let mut cur_pos = HEADER_SIZE_MAX as u64;

        let mut streams: Vec<StreamInfo> = Vec::new();
        let mut sorted_hashes = SortedIndex::new();
        let mut solid_run_offset = 0u64;
        let mut cur_solid_size = 0u64;
        let mut copy_buf = vec![0u8; 1 << 20];

        let copy_from_volume =
            |out: &mut dyn WriteSeek, copy_buf: &mut [u8], base: u64, part: usize, offset: u64, size: u64| -> Result<()> {
                let stream = self.volumes.get(part).and_then(|v| v.stream.as_ref()).ok_or_else(|| SzError::Other("E_FAIL".into()))?;
                let mut done = 0u64;
                while done < size {
                    let cur = (size - done).min(copy_buf.len() as u64) as usize;
                    let n = stream.read_full_at(offset + done, &mut copy_buf[..cur])?;
                    if n == 0 {
                        return Err(SzError::Other("E_FAIL".into()));
                    }
                    out.write_all(&copy_buf[..n])?;
                    done += n as u64;
                    lps_set_cur(cb, base + done)?;
                }
                Ok(())
            };

        for i in 0..num_data_streams {
            let si_old = &self.db.data_streams[i];
            let rs = si_old.resource;
            let num_refs = streams_refs[i];
            if num_refs == 0 {
                if !rs.is_solid_small() {
                    continue;
                }
                if streams_refs[self.db.solids[rs.solid_index as usize].stream_index] == 0 {
                    continue;
                }
            }
            lps_set_cur(cb, complexity)?;
            let stream_index = streams.len() as i32;
            let mut s = StreamInfo { resource: rs, part_number: 1, ref_count: num_refs, id: 0, hash: si_old.hash };
            if rs.is_solid() {
                let ss = &self.db.solids[rs.solid_index as usize];
                if rs.is_solid_small() {
                    let old_offset = ss.solid_offset;
                    if rs.offset < old_offset {
                        return Err(SzError::Other("E_FAIL".into()));
                    }
                    s.resource.offset = solid_run_offset + (rs.offset - old_offset);
                } else {
                    solid_run_offset += cur_solid_size;
                    cur_solid_size = ss.unpack_size;
                }
            } else {
                solid_run_offset = 0;
                cur_solid_size = 0;
            }
            if (!rs.is_solid() || rs.is_solid_small()) && sorted_hashes.add_uniq_hash(&streams, &si_old.hash, stream_index) != -1 {
                return Err(SzError::Other("E_FAIL".into()));
            }
            if !rs.is_solid() || rs.is_solid_big() {
                copy_from_volume(out, &mut copy_buf, complexity, si_old.part_number as usize, rs.offset, rs.pack_size)?;
                s.resource.offset = cur_pos;
                cur_pos += rs.pack_size;
                complexity += rs.pack_size;
            }
            streams.push(s);
        }

        for k in 0..db.update_indexes.len() {
            lps_set_cur(cb, complexity)?;
            let ui = db.update_items[db.update_indexes[k] as usize];
            let mi_index = ui.meta_index as usize;
            let mut size;
            {
                let mi = &db.meta_items[mi_index];
                if ui.alt_stream_index >= 0 {
                    if mi.skip {
                        continue;
                    }
                    size = mi.alt_streams[ui.alt_stream_index as usize].size;
                } else {
                    size = mi.size;
                    if mi.is_dir && mi.reparse.is_empty() {
                        continue;
                    }
                }
            }
            if ui.in_arc_index >= 0 {
                if ui.in_arc_index as usize >= self.db.sorted_items.len() {
                    return Err(SzError::Other("E_FAIL".into()));
                }
                let item = &self.db.items[self.db.sorted_items[ui.in_arc_index as usize] as usize];
                if item.stream_index < 0 {
                    if size == 0 {
                        continue;
                    }
                    return Err(SzError::Other("E_FAIL".into()));
                }
                let si_old = &self.db.data_streams[item.stream_index as usize];
                let index = sorted_hashes.add_uniq_hash(&streams, &si_old.hash, -1);
                if index == -1 {
                    return Err(SzError::Other("E_FAIL".into()));
                }
                let mi = &mut db.meta_items[mi_index];
                if ui.alt_stream_index < 0 {
                    mi.hash_index = index;
                } else {
                    mi.alt_streams[ui.alt_stream_index as usize].hash_index = index;
                }
                continue;
            }

            let file_in_stream = if db.meta_items[mi_index].is_dir && ui.alt_stream_index < 0 {
                // directories with reparse data: the original asks the callback; sz-core
                // callbacks only return streams for files
                None
            } else {
                cb.get_stream(ui.callback_index)?
            };
            let is_dir_item = db.meta_items[mi_index].is_dir;
            match file_in_stream {
                None if !is_dir_item => {
                    // S_FALSE: the file can't be opened, skip it
                    let mi = &mut db.meta_items[mi_index];
                    if ui.alt_stream_index >= 0 {
                        mi.num_skip_alt_streams += 1;
                        mi.alt_streams[ui.alt_stream_index as usize].skip = true;
                    } else {
                        mi.skip = true;
                    }
                }
                file_in_stream => {
                    let reparse = db.meta_items[mi_index].reparse.clone();
                    if ui.alt_stream_index < 0 && !reparse.is_empty() {
                        if reparse.len() < 8 {
                            return Err(SzError::Other("E_FAIL".into()));
                        }
                        let data = &reparse[8..];
                        let mut sha = Sha1::new();
                        sha.update(data);
                        let hash = sha.finalize();
                        let mut index = sorted_hashes.add_uniq_hash(&streams, &hash, streams.len() as i32);
                        if index != -1 {
                            streams[index as usize].ref_count += 1;
                        } else {
                            index = streams.len() as i32;
                            out.write_all(data)?;
                            let mut s = StreamInfo { part_number: 1, ref_count: 1, hash, ..Default::default() };
                            s.resource.pack_size = data.len() as u64;
                            s.resource.offset = cur_pos;
                            s.resource.unpack_size = data.len() as u64;
                            s.resource.flags = 0;
                            cur_pos += data.len() as u64;
                            streams.push(s);
                        }
                        db.meta_items[mi_index].hash_index = index;
                    } else if let Some(mut input) = file_in_stream {
                        let (written, hash) = write_data_stream(
                            out,
                            &mut *input,
                            &mut copy_buf,
                            &mut |n| lps_set_cur(cb, complexity + n),
                            &streams,
                            &mut sorted_hashes,
                        )?;
                        size = written.size;
                        if size != 0 {
                            let index = match written.dup_index {
                                Some(index) => {
                                    streams[index as usize].ref_count += 1;
                                    if written.was_written {
                                        // the original seeks back and truncates (SetSize)
                                        out.seek(SeekFrom::Start(cur_pos))?;
                                    }
                                    index
                                }
                                None => {
                                    let index = streams.len() as i32;
                                    sorted_hashes.add_uniq_hash(&streams, &hash, index);
                                    let mut s = StreamInfo { part_number: 1, ref_count: 1, hash, ..Default::default() };
                                    s.resource.pack_size = size;
                                    s.resource.offset = cur_pos;
                                    s.resource.unpack_size = size;
                                    s.resource.flags = 0;
                                    cur_pos += size;
                                    streams.push(s);
                                    index
                                }
                            };
                            let mi = &mut db.meta_items[mi_index];
                            if ui.alt_stream_index < 0 {
                                mi.hash_index = index;
                            } else {
                                mi.alt_streams[ui.alt_stream_index as usize].hash_index = index;
                            }
                        }
                    }
                }
            }
            complexity += size;
            cb.set_operation_result(ui.callback_index, OpResult::Ok)?;
        }

        while secure_blocks.len() < num_new_images {
            secure_blocks.push(UniqBlocks::default());
        }

        for i in 0..num_new_images {
            lps_set_cur(cb, complexity)?;
            if i < is_changed_image.len() && !is_changed_image[i] {
                let mut s = self.db.meta_streams[i].clone();
                copy_from_volume(out, &mut copy_buf, complexity, 1, s.resource.offset, s.resource.pack_size)?;
                s.resource.offset = cur_pos;
                s.part_number = 1;
                s.ref_count = 1;
                if self.boot_index != 0 && self.boot_index == i as u32 + 1 {
                    header.metadata_resource = s.resource;
                    header.boot_index = self.boot_index;
                }
                complexity += s.resource.pack_size;
                cur_pos += s.resource.pack_size;
                streams.push(s);
                continue;
            }
            let tree = &trees[i];
            let sec = &secure_blocks[i];
            const SECURITY_SIZE: usize = 8;
            let mut pos = SECURITY_SIZE + sec.get_total_size_in_bytes() as usize + sec.bufs.len() * 8;
            pos = aligned8(pos);
            if pos as u32 as usize != pos {
                return Err(SzError::InvalidArg("security".into()));
            }
            pos += db.write_tree_dummy(tree);
            let meta_size = pos;
            let mut meta = vec![0u8; pos];
            set_u32(&mut meta, 4, sec.bufs.len() as u32);
            pos = SECURITY_SIZE;
            for b in &sec.bufs {
                set_u64(&mut meta, pos, b.len() as u64);
                pos += 8;
            }
            for b in &sec.bufs {
                meta[pos..pos + b.len()].copy_from_slice(b);
                pos += b.len();
            }
            while pos & 7 != 0 {
                meta[pos] = 0;
                pos += 1;
            }
            set_u32(&mut meta, 0, pos as u32);
            pos = db.write_tree(&streams, tree, &mut meta, pos);
            if pos != meta_size {
                return Err(SzError::Other("E_FAIL".into()));
            }
            let mut sha = Sha1::new();
            sha.update(&meta[..pos]);
            let mut s = StreamInfo { part_number: 1, ref_count: 1, hash: sha.finalize(), ..Default::default() };
            s.resource.pack_size = pos as u64;
            s.resource.offset = cur_pos;
            s.resource.unpack_size = pos as u64;
            s.resource.flags = resource_flags::METADATA;
            if self.boot_index != 0 && self.boot_index == i as u32 + 1 {
                header.metadata_resource = s.resource;
                header.boot_index = self.boot_index;
            }
            streams.push(s);
            out.write_all(&meta[..pos])?;
            cur_pos += pos as u64;
        }

        header.offset_resource.unpack_size = streams.len() as u64 * STREAM_INFO_SIZE as u64;
        header.offset_resource.pack_size = header.offset_resource.unpack_size;
        header.offset_resource.offset = cur_pos;
        header.offset_resource.flags = resource_flags::METADATA;
        {
            let mut table = vec![0u8; streams.len() * STREAM_INFO_SIZE];
            for (k, s) in streams.iter().enumerate() {
                s.write_to(&mut table[k * STREAM_INFO_SIZE..]);
            }
            out.write_all(&table)?;
            cur_pos += table.len() as u64;
        }

        let mut xml = String::from("<WIM>");
        add_tag_to_string(&mut xml, "TOTALBYTES", &cur_pos.to_string());
        for (i, tree) in trees.iter().enumerate() {
            let mut item = XmlItem::default();
            if self.xmls.len() == 1 {
                let old = &self.xmls[0];
                if i < old.images.len() {
                    item = old.xml.root.sub_items[old.images[i].item_index_in_xml as usize].clone();
                }
            }
            if i >= is_changed_image.len() || is_changed_image[i] {
                let temp = (i + 1).to_string();
                if item.name.is_empty() {
                    item.name = "IMAGE".into();
                    item.is_tag = true;
                    item.props.push(XmlProp { name: "INDEX".into(), value: temp.clone() });
                }
                add_tag_string_if_empty(&mut item, "NAME", &temp);
                add_tag_u64(&mut item, "DIRCOUNT", tree.get_num_dirs() - 1);
                add_tag_u64(&mut item, "FILECOUNT", tree.get_num_files());
                add_tag_u64(&mut item, "TOTALBYTES", tree.get_total_size(&db.meta_items));
                add_tag_time(&mut item, "CREATIONTIME", ft_cur);
                add_tag_time(&mut item, "LASTMODIFICATIONTIME", ft_cur);
            }
            item.append_to(&mut xml);
        }
        xml.push_str("</WIM>");
        let xml_size;
        {
            let units = name_units(&xml);
            xml_size = (units.len() + 1) * 2;
            let mut buf = Vec::with_capacity(xml_size);
            buf.extend_from_slice(&0xFEFFu16.to_le_bytes());
            for u in units {
                buf.extend_from_slice(&u.to_le_bytes());
            }
            out.write_all(&buf)?;
        }
        header.xml_resource.unpack_size = xml_size as u64;
        header.xml_resource.pack_size = xml_size as u64;
        header.xml_resource.offset = cur_pos;
        header.xml_resource.flags = resource_flags::METADATA;
        header.num_images = trees.len() as u32;
        out.seek(SeekFrom::Start(0))?;
        out.write_all(&header.to_bytes())?;
        out.flush()?;
        Ok(())
    }
}

/// Parses the leading image number of a path (ConvertStringToUInt64 + range check).
fn parse_image_number(path: &str) -> Result<(u64, usize)> {
    let n = path.bytes().take_while(|c| c.is_ascii_digit()).count();
    if n == 0 {
        return Err(SzError::InvalidArg("WIM: path must start with image number".into()));
    }
    let val: u64 = path[..n].parse().unwrap_or(u64::MAX);
    if val == 0 || val > NUM_IMAGES_MAX_UPDATE as u64 {
        return Err(SzError::InvalidArg("WIM: image number".into()));
    }
    Ok((val, n))
}

struct Written {
    size: u64,
    dup_index: Option<i32>,
    was_written: bool,
}

/// Copies one data stream, computing its SHA-1. Small streams are buffered in memory so
/// that duplicates are never written (like the 2-pass mode of the original for seekable
/// streams); large streams are written while hashing and rolled back if duplicated.
fn write_data_stream(
    out: &mut dyn WriteSeek,
    input: &mut dyn Read,
    copy_buf: &mut [u8],
    progress: &mut dyn FnMut(u64) -> Result<()>,
    streams: &[StreamInfo],
    sorted_hashes: &mut SortedIndex,
) -> Result<(Written, [u8; HASH_SIZE])> {
    let mut sha = Sha1::new();
    let mut mem: Vec<u8> = Vec::new();
    let mut total = 0u64;
    let mut spilled = false;
    loop {
        let n = match input.read(copy_buf) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        if n == 0 {
            break;
        }
        sha.update(&copy_buf[..n]);
        total += n as u64;
        if !spilled && mem.len() + n <= MEM_DEDUP_LIMIT {
            mem.extend_from_slice(&copy_buf[..n]);
        } else {
            if !spilled {
                out.write_all(&mem)?;
                mem = Vec::new();
                spilled = true;
            }
            out.write_all(&copy_buf[..n])?;
        }
        progress(total)?;
    }
    let hash = sha.finalize();
    if total == 0 {
        return Ok((Written { size: 0, dup_index: None, was_written: false }, hash));
    }
    let index = sorted_hashes.add_uniq_hash(streams, &hash, -1);
    if index != -1 {
        return Ok((Written { size: total, dup_index: Some(index), was_written: spilled }, hash));
    }
    if !spilled {
        out.write_all(&mem)?;
    }
    Ok((Written { size: total, dup_index: None, was_written: true }, hash))
}

impl OutArchive for WimHandler {
    fn file_time_type(&self) -> u32 {
        // NFileTimeType::kWindows
        0
    }

    fn set_properties(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.set_properties_impl(props)
    }

    fn update(&mut self, out: &mut dyn WriteSeek, items: &[UpdateItem], cb: &dyn UpdateCallback) -> Result<()> {
        self.update_with_root(out, items, cb, &WimRootProps::default())
    }
}
