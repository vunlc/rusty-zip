//! Port of 7z2606-src/CPP/7zip/Archive/XarHandler.cpp (XAR_SHOW_RAW is defined there, so the
//! decoded TOC is listed as the extra item `[TOC].xml`).
//!
//! As in 7-Zip, file data methods are: copy ("octet-stream" / none), zlib ("x-gzip" is zlib),
//! bzip2. Others (lzma, xz) are reported as unsupported methods.

use std::io::Write;
use std::sync::Arc;

use sz_core::error::error_flags;
use sz_core::stream::{MemInStream, SubInStream};
use sz_core::{
    AskMode, Decoder, ExtractCallback, FileTime, InArchive, InStream, InStreamRef, OpResult, OpenCallback, PropId, PropValue, Result,
    SzError,
};

use super::xml::{Xml, XmlItem, xml_decode_string};
use crate::iso::extents::{paths_unique, run_extract, seconds_since_1601};

#[inline]
fn get16(p: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([p[o], p[o + 1]])
}
#[inline]
fn get32(p: &[u8], o: usize) -> u32 {
    u32::from_be_bytes(p[o..o + 4].try_into().unwrap())
}
#[inline]
fn get64(p: &[u8], o: usize) -> u64 {
    u64::from_be_bytes(p[o..o + 8].try_into().unwrap())
}

const K_XML_SIZE_MAX: u64 = (1 << 30) - (1 << 14);
const K_XML_PACK_SIZE_MAX: u64 = K_XML_SIZE_MAX;

const XAR_CKSUM_NONE: i32 = 0;
const XAR_CKSUM_SHA1: i32 = 1;
const XAR_CKSUM_MD5: i32 = 2;
const XAR_CKSUM_SHA256: i32 = 3;
const XAR_CKSUM_SHA512: i32 = 4;

const K_CHECKSUM_NAMES: [&str; 5] = ["NONE", "SHA1", "MD5", "SHA256", "SHA512"];

fn get_hash_size(algo: i32) -> usize {
    if algo <= XAR_CKSUM_NONE || algo > XAR_CKSUM_SHA512 {
        return 0;
    }
    if algo == XAR_CKSUM_SHA1 {
        return 20;
    }
    (16usize >> XAR_CKSUM_MD5) << algo
}

const METHOD_NAME_ZLIB: &[u8] = b"zlib";

fn find_checksum_id_for_name(style: &[u8]) -> i32 {
    K_CHECKSUM_NAMES.iter().position(|n| style.eq_ignore_ascii_case(n.as_bytes())).map(|i| i as i32).unwrap_or(-1)
}

#[derive(Clone, Debug)]
struct CheckSum {
    algo_number: i32,
    error: bool,
    data: Vec<u8>,
    style: Vec<u8>,
}

impl Default for CheckSum {
    fn default() -> Self {
        CheckSum { algo_number: -1, error: false, data: Vec::new(), style: Vec::new() }
    }
}

fn add_opt_spaced(s: &mut Vec<u8>, a: &[u8]) {
    if !s.is_empty() {
        s.push(b' ');
    }
    s.extend_from_slice(a);
}

impl CheckSum {
    fn add_name_to_string(&self, s: &mut Vec<u8>) {
        if self.style.is_empty() {
            add_opt_spaced(s, b"NO-CHECKSUM");
        } else {
            add_opt_spaced(s, &self.style);
            if self.error {
                s.extend_from_slice(b"-ERROR");
            }
        }
    }
}

#[derive(Clone, Debug, Default)]
struct File {
    is_dir: bool,
    is_sym_link: bool,
    has_data: bool,
    mode_defined: bool,
    inode_defined: bool,
    user_id_defined: bool,
    group_id_defined: bool,
    id_defined: bool,
    parent: i32,
    mode: u32,
    size: u64,
    pack_size: u64,
    offset: u64,
    mtime: u64,
    ctime: u64,
    atime: u64,
    inode: u64,
    user_id: u64,
    group_id: u64,
    name: Vec<u8>,
    method: Vec<u8>,
    user: Vec<u8>,
    group: Vec<u8>,
    ty: Vec<u8>,
    link: Vec<u8>,
    id: u64,
    extracted_checksum: CheckSum,
    archived_checksum: CheckSum,
}

impl File {
    fn is_copy_method(&self) -> bool {
        self.method.is_empty() || self.method == b"octet-stream"
    }
    fn update_total_pack_size(&self, total: &mut u64) {
        let t = self.offset.wrapping_add(self.pack_size);
        if t >= self.offset && *total < t {
            *total = t;
        }
    }
}

/// ConvertStringToUInt64: (value, index of the first non-digit); overflow gives (0, 0).
fn conv_u64(s: &[u8]) -> (u64, usize) {
    let mut res: u64 = 0;
    for (i, &c) in s.iter().enumerate() {
        let v = c.wrapping_sub(b'0');
        if v > 9 {
            return (res, i);
        }
        match res.checked_mul(10).and_then(|r| r.checked_add(v as u64)) {
            Some(r) => res = r,
            None => return (0, 0),
        }
    }
    (res, s.len())
}

/// ConvertStringToUInt32 (same contract as `conv_u64`).
fn conv_u32(s: &[u8]) -> (u32, usize) {
    let mut res: u32 = 0;
    for (i, &c) in s.iter().enumerate() {
        let v = c.wrapping_sub(b'0');
        if v > 9 {
            return (res, i);
        }
        match res.checked_mul(10).and_then(|r| r.checked_add(v as u32)) {
            Some(r) => res = r,
            None => return (0, 0),
        }
    }
    (res, s.len())
}

/// ConvertOctStringToUInt32.
fn conv_oct_u32(s: &[u8]) -> (u32, usize) {
    let mut res: u32 = 0;
    for (i, &c) in s.iter().enumerate() {
        let v = c.wrapping_sub(b'0');
        if v > 7 {
            return (res, i);
        }
        if res & (7 << 29) != 0 {
            return (0, 0);
        }
        res = (res << 3) | v as u32;
    }
    (res, s.len())
}

fn parse_u64(item: &XmlItem, name: &str) -> Option<u64> {
    let s = item.get_sub_string_for_tag(name);
    if s.is_empty() {
        return None;
    }
    let (v, end) = conv_u64(&s);
    (end == s.len()).then_some(v)
}

fn parse_time(item: &XmlItem, name: &str) -> u64 {
    let s = item.get_sub_string_for_tag(name);
    if s.len() < 20 {
        return 0;
    }
    if s[4] != b'-' || s[7] != b'-' || s[10] != b'T' || s[13] != b':' || s[16] != b':' || s[19] != b'Z' {
        return 0;
    }
    let mut p = 0usize;
    let mut nums = [0u32; 6];
    for (k, &n) in [4usize, 2, 2, 2, 2, 2].iter().enumerate() {
        let (v, end) = conv_u32(&s[p..]);
        if end != n {
            return 0;
        }
        nums[k] = v;
        p += n + 1;
    }
    match seconds_since_1601(nums[0], nums[1], nums[2], nums[3], nums[4], nums[5]) {
        Some(secs) => secs * 10_000_000,
        None => 0,
    }
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'A'..=b'F' => Some(c - b'A' + 10),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

fn parse_checksum(item: &XmlItem, name: &str, cs: &mut CheckSum) {
    let Some(check_item) = item.find_sub_tag_ptr(name) else { return };
    cs.style = check_item.get_prop_val("style");
    let s = check_item.get_sub_string();
    if s.len() & 1 == 0 && s.len() <= 2 << 7 {
        let size = s.len() / 2;
        let mut temp = Vec::with_capacity(size);
        for pair in s.as_chunks::<2>().0 {
            match (hex_val(pair[0]), hex_val(pair[1])) {
                (Some(a), Some(b)) => temp.push((a << 4) | b),
                _ => break,
            }
        }
        if temp.len() == size {
            cs.data = temp;
            let index = find_checksum_id_for_name(&cs.style);
            if index >= 0 && cs.data.len() == get_hash_size(index) {
                cs.algo_number = index;
                return;
            }
        }
    }
    cs.error = true;
}

fn add_item(item: &XmlItem, files: &mut Vec<File>, mut parent: i32, level: u32) -> bool {
    if !item.is_tag {
        return true;
    }
    if level >= 1024 {
        return false;
    }
    if item.name == b"file" {
        let mut file = File { parent, ..Default::default() };
        parent = files.len() as i32;
        {
            let id = item.get_prop_val("id");
            let (v, end) = conv_u64(&id);
            file.id = v;
            if end == id.len() {
                file.id_defined = true;
            }
        }
        file.name = xml_decode_string(&item.get_sub_string_for_tag("name"));
        if let Some(type_item) = item.find_sub_tag_ptr("type") {
            file.ty = type_item.get_sub_string();
            if file.ty == b"directory" {
                file.is_dir = true;
            } else if file.ty == b"symlink" {
                file.is_sym_link = true;
            }
        }
        if let Some(link_item) = item.find_sub_tag_ptr("link") {
            file.link = xml_decode_string(&link_item.get_sub_string());
        }
        if let Some(data_item) = item.find_sub_tag_ptr("data")
            && !file.is_dir
        {
            file.has_data = true;
            let (Some(size), Some(length), Some(offset)) =
                (parse_u64(data_item, "size"), parse_u64(data_item, "length"), parse_u64(data_item, "offset"))
            else {
                return false;
            };
            file.size = size;
            file.pack_size = length;
            file.offset = offset;
            parse_checksum(data_item, "extracted-checksum", &mut file.extracted_checksum);
            parse_checksum(data_item, "archived-checksum", &mut file.archived_checksum);
            if let Some(enc) = data_item.find_sub_tag_ptr("encoding") {
                let mut s = enc.get_prop_val("style");
                if !s.is_empty() {
                    if let Some(r) = s.strip_prefix(b"application/") {
                        let mut r = r.to_vec();
                        if let Some(r2) = r.strip_prefix(b"x-") {
                            r = r2.to_vec();
                            if r == b"gzip" {
                                r = METHOD_NAME_ZLIB.to_vec();
                            }
                        }
                        s = r;
                    }
                    file.method = s;
                }
            }
        }
        if let Some(v) = parse_u64(item, "inode") {
            file.inode = v;
            file.inode_defined = true;
        }
        if let Some(v) = parse_u64(item, "uid") {
            file.user_id = v;
            file.user_id_defined = true;
        }
        if let Some(v) = parse_u64(item, "gid") {
            file.group_id = v;
            file.group_id_defined = true;
        }
        file.mtime = parse_time(item, "mtime");
        file.ctime = parse_time(item, "ctime");
        file.atime = parse_time(item, "atime");
        {
            let s = item.get_sub_string_for_tag("mode");
            if s.first() == Some(&b'0') {
                let (v, end) = conv_oct_u32(&s);
                file.mode = v;
                file.mode_defined = end == s.len();
            }
        }
        file.user = item.get_sub_string_for_tag("user");
        file.group = item.get_sub_string_for_tag("group");
        files.push(file);
    }
    for sub in &item.sub_items {
        if !add_item(sub, files, parent, level + 1) {
            return false;
        }
    }
    true
}

/// Incremental hash of one of the xar checksum algorithms (SHA1 / SHA256 / SHA512; others are
/// not checked, as in 7-Zip).
enum Hash {
    None,
    Sha1(Box<sz_hash::Sha1>),
    Sha256(Box<sz_hash::Sha256>),
    Sha512(Box<sz_hash::Sha512>),
}

impl Hash {
    fn new(algo: i32) -> Self {
        match algo {
            XAR_CKSUM_SHA1 => Hash::Sha1(Box::default()),
            XAR_CKSUM_SHA256 => Hash::Sha256(Box::default()),
            XAR_CKSUM_SHA512 => Hash::Sha512(Box::default()),
            _ => Hash::None,
        }
    }
    fn update(&mut self, d: &[u8]) {
        match self {
            Hash::None => {}
            Hash::Sha1(h) => h.update(d),
            Hash::Sha256(h) => h.update(d),
            Hash::Sha512(h) => h.update(d),
        }
    }
    /// CheckHash: `true` if no hash is computed or it matches.
    fn check(self, digest: &[u8]) -> bool {
        match self {
            Hash::None => true,
            Hash::Sha1(h) => digest.len() >= 20 && h.finalize()[..] == digest[..20],
            Hash::Sha256(h) => digest.len() >= 32 && h.finalize()[..] == digest[..32],
            Hash::Sha512(h) => digest.len() >= 64 && h.finalize()[..] == digest[..64],
        }
    }
}

const ITEM_PROPS: &[PropId] = &[
    PropId::Path,
    PropId::Size,
    PropId::PackSize,
    PropId::MTime,
    PropId::CTime,
    PropId::ATime,
    PropId::PosixAttrib,
    PropId::Type,
    PropId::User,
    PropId::Group,
    PropId::UserId,
    PropId::GroupId,
    PropId::INode,
    PropId::SymLink,
    PropId::Method,
    PropId::Id,
    PropId::Offset,
];

const ARC_PROPS: &[PropId] = &[PropId::SubType, PropId::Method, PropId::CTime];

const MY_LIN_S_IFMT: u32 = 0o170000;
const MY_LIN_S_IFLNK: u32 = 0o120000;
const MY_LIN_S_IFDIR: u32 = 0o040000;
const MY_LIN_S_IFREG: u32 = 0o100000;

#[derive(Default)]
pub struct XarHandler {
    is_pkg: bool,
    toc_crc_error: bool,
    files: Vec<File>,
    stream: Option<InStreamRef>,
    data_start_pos: u64,
    phy_size: u64,
    xml_buf: Arc<[u8]>,
    creation_time: Vec<u8>,
    check_sum_algo: u32,
    main_subfile: i32,
}

/// Utf8StringToProp: ConvertUTF8ToUnicode (invalid bytes become U+EF00 + byte).
fn utf8_prop(s: &[u8]) -> PropValue {
    if s.is_empty() { PropValue::Empty } else { PropValue::Str(crate::common::utf_convert::utf8_to_unicode(s)) }
}

fn time_prop(t: u64) -> PropValue {
    if t != 0 { PropValue::Time(FileTime::new(t)) } else { PropValue::Empty }
}

impl XarHandler {
    pub fn new() -> Self {
        XarHandler { main_subfile: -1, xml_buf: Arc::from(Vec::new()), ..Default::default() }
    }

    fn open2(&mut self, stream: &dyn InStream) -> Result<()> {
        const K_HEADER_SIZE: usize = 28;
        let mut buf = [0u8; K_HEADER_SIZE];
        if stream.read_full_at(0, &mut buf)? != K_HEADER_SIZE {
            return Err(SzError::NotArchive);
        }
        let header_size = get16(&buf, 4) as u64;
        const K_HEADER_SIZE_MAX: u64 = 64;
        if get32(&buf, 0) != 0x7861_7221 || header_size < K_HEADER_SIZE as u64 || header_size > K_HEADER_SIZE_MAX || get16(&buf, 6) > 1 {
            return Err(SzError::NotArchive);
        }
        self.check_sum_algo = get32(&buf, 24);
        let pack_size = get64(&buf, 8);
        let unpack_size = get64(&buf, 16);
        if pack_size >= K_XML_PACK_SIZE_MAX || unpack_size >= K_XML_SIZE_MAX {
            return Err(SzError::NotArchive);
        }
        self.data_start_pos = header_size + pack_size;
        self.phy_size = self.data_start_pos;

        // read the packed TOC (hashed as the zlib decoder reads it: the whole pack area)
        let mut pack = vec![0u8; pack_size as usize];
        let got = stream.read_full_at(header_size, &mut pack)?;
        pack.truncate(got);
        let algo = self.check_sum_algo as i32;
        let mut hash = Hash::new(algo);
        hash.update(&pack);
        let mut xml_buf = Vec::with_capacity(unpack_size as usize);
        {
            let mut z = sz_deflate::ZlibDecoder::new();
            let mut inp = &pack[..];
            match z.decode(&mut inp, &mut xml_buf, Some(unpack_size), None) {
                Ok(()) => {}
                Err(e) if OpResult::from_error(&e).is_some() => return Err(SzError::NotArchive),
                Err(e) => return Err(e),
            }
            xml_buf.truncate(unpack_size as usize);
            if xml_buf.len() as u64 != unpack_size {
                return Err(SzError::NotArchive);
            }
        }
        if xml_buf.contains(&0) {
            return Err(SzError::NotArchive);
        }
        let mut xml = Xml::default();
        if !xml.parse(&xml_buf) {
            return Err(SzError::NotArchive);
        }
        if !xml.root.is_tagged("xar") || xml.root.sub_items.len() != 1 {
            return Err(SzError::NotArchive);
        }
        let toc = &xml.root.sub_items[0];
        if !toc.is_tagged("toc") {
            return Err(SzError::NotArchive);
        }
        self.creation_time = toc.get_sub_string_for_tag("creation-time");
        {
            let offset = 0u64;
            let hash_size = get_hash_size(algo);
            if hash_size != 0 {
                let mut digest = vec![0u8; hash_size];
                if stream.read_full_at(self.data_start_pos + offset, &mut digest)? != hash_size {
                    return Err(SzError::NotArchive);
                }
                if !hash.check(&digest) {
                    self.toc_crc_error = true;
                }
            }
        }
        let mut files = Vec::new();
        if !add_item(toc, &mut files, -1, 0) {
            return Err(SzError::NotArchive);
        }
        let mut total_pack_size = 0u64;
        let mut num_main_files = 0;
        for (i, f) in files.iter().enumerate() {
            f.update_total_pack_size(&mut total_pack_size);
            if f.parent == -1 {
                if f.name == b"Payload" || f.name == b"Content" {
                    self.main_subfile = i as i32;
                    num_main_files += 1;
                } else if f.name == b"PackageInfo" {
                    self.is_pkg = true;
                }
            }
        }
        if num_main_files > 1 {
            self.main_subfile = -1;
        }
        const K_PHY_SIZE_LIM: u64 = 1 << 62;
        self.phy_size =
            if total_pack_size > K_PHY_SIZE_LIM - self.data_start_pos { K_PHY_SIZE_LIM } else { self.data_start_pos + total_pack_size };
        self.files = files;
        self.xml_buf = Arc::from(xml_buf);
        Ok(())
    }

    fn item_path(&self, index: usize) -> Vec<u8> {
        let mut path: Vec<u8> = Vec::new();
        let mut cur = index;
        let mut guard = 0;
        loop {
            let f = &self.files[cur];
            if !path.is_empty() {
                path.insert(0, b'/');
            }
            let name: Vec<u8> = if f.name.is_empty() { format!("[{cur}]").into_bytes() } else { f.name.clone() };
            path.splice(0..0, name);
            if f.parent < 0 {
                break;
            }
            cur = f.parent as usize;
            guard += 1;
            if guard > self.files.len() {
                break;
            }
        }
        path
    }

    /// The body of CHandler::Extract for one index.
    fn extract_one(&self, index: u32, test: bool, cb: &dyn ExtractCallback, base: u64, buf: &mut Vec<u8>) -> Result<()> {
        let ask = if test { AskMode::Test } else { AskMode::Extract };
        let mut real_out = cb.get_stream(index, ask)?;
        let i = index as usize;
        if i < self.files.len() && self.files[i].is_dir {
            cb.prepare(index, ask)?;
            drop(real_out);
            return cb.set_operation_result(index, OpResult::Ok, false);
        }
        if !test && real_out.is_none() {
            return Ok(());
        }
        cb.prepare(index, ask)?;
        let mut op_res = OpResult::Ok;
        if i >= self.files.len() {
            if let Some(w) = real_out.as_mut() {
                w.write_all(&self.xml_buf)?;
            }
            drop(real_out);
            return cb.set_operation_result(index, op_res, false);
        }
        let item = &self.files[i];
        if !item.has_data {
            drop(real_out);
            return cb.set_operation_result(index, op_res, false);
        }
        let stream = self.stream.as_ref().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
        let checksum_method = item.extracted_checksum.algo_number;
        let mut out_hash = Hash::new(checksum_method);
        let mut in_hash = Hash::new(item.archived_checksum.algo_number);
        // CLimitedSequentialOutStream(item.Size)
        let mut rem = item.size;
        let mut out_err: Option<std::io::Error> = None;
        let mut sink = |data: &[u8], rem: &mut u64, out_hash: &mut Hash| -> std::io::Result<()> {
            let n = (data.len() as u64).min(*rem) as usize;
            if n < data.len() && *rem == 0 {
                return Err(std::io::Error::other("E_FAIL"));
            }
            if let Some(w) = real_out.as_mut() {
                w.write_all(&data[..n])?;
            }
            out_hash.update(&data[..n]);
            *rem -= n as u64;
            Ok(())
        };
        let pos = self.data_start_pos.wrapping_add(item.offset);
        let res: Result<()>;
        enum Coder {
            Copy,
            Zlib,
            Bzip2,
        }
        let coder = if item.is_copy_method() {
            if item.pack_size == item.size {
                Some(Coder::Copy)
            } else {
                op_res = OpResult::UnsupportedMethod;
                None
            }
        } else if item.method == METHOD_NAME_ZLIB {
            Some(Coder::Zlib)
        } else if item.method == b"bzip2" {
            Some(Coder::Bzip2)
        } else {
            op_res = OpResult::UnsupportedMethod;
            None
        };
        match coder {
            None => res = Ok(()),
            Some(Coder::Copy) => {
                if buf.len() < (1 << 20) {
                    buf.resize(1 << 20, 0);
                }
                let mut p = pos;
                let mut left = item.pack_size;
                let mut r = Ok(());
                while left != 0 {
                    let want = (left as usize).min(buf.len());
                    let n = stream.read_full_at(p, &mut buf[..want])?;
                    if n == 0 {
                        break;
                    }
                    in_hash.update(&buf[..n]);
                    if let Err(e) = sink(&buf[..n], &mut rem, &mut out_hash) {
                        r = Err(SzError::from(e));
                        break;
                    }
                    p += n as u64;
                    left -= n as u64;
                    cb.set_completed(base + (item.size - rem))?;
                    if n < want {
                        break;
                    }
                }
                res = r;
            }
            Some(c) => {
                // packed input (hashed as read), decoded into the limited / hashed output
                let mut reader = HashReader { stream: stream.as_ref(), pos, left: item.pack_size, hash: &mut in_hash };
                let mut w = SinkWriter { f: &mut sink, rem: &mut rem, hash: &mut out_hash, err: &mut out_err };
                let mut br = std::io::BufReader::with_capacity(1 << 20, &mut reader);
                res = match c {
                    Coder::Zlib => sz_deflate::ZlibDecoder::new().decode(&mut br, &mut w, Some(item.size), None),
                    _ => {
                        let mut d = sz_bzip2::BZip2Decoder::new();
                        d.set_finish_mode(true);
                        d.decode(&mut br, &mut w, Some(item.size), None)
                    }
                };
                // the decoder's read-ahead is hashed too (like 7-Zip's CInBuffer reads)
                drop(br);
            }
        }
        cb.set_completed(base + (item.size - rem))?;
        let finished_ok = rem == 0;
        if let Err(e) = res {
            if let Some(io) = out_err.take() {
                if !finished_ok {
                    op_res = OpResult::DataError;
                } else {
                    return Err(io.into());
                }
            } else if matches!(e, SzError::Aborted) {
                return Err(e);
            } else if !finished_ok {
                op_res = OpResult::DataError;
            } else if OpResult::from_error(&e).is_none() {
                return Err(e);
            }
            if op_res == OpResult::Ok {
                op_res = OpResult::DataError;
            }
        }
        if op_res == OpResult::Ok {
            if finished_ok {
                if matches!(checksum_method, XAR_CKSUM_SHA1 | XAR_CKSUM_SHA256 | XAR_CKSUM_SHA512)
                    && !out_hash.check(&item.extracted_checksum.data)
                {
                    op_res = OpResult::CrcError;
                }
                if op_res == OpResult::Ok && !in_hash.check(&item.archived_checksum.data) {
                    op_res = OpResult::CrcError;
                }
            } else {
                op_res = OpResult::DataError;
            }
        }
        drop(real_out);
        cb.set_operation_result(index, op_res, false)
    }
}

/// Limited input stream that hashes everything read (CLimitedSequentialInStream over
/// CInStreamWithSha*). Reads large runs positionally.
struct HashReader<'a> {
    stream: &'a dyn InStream,
    pos: u64,
    left: u64,
    hash: &'a mut Hash,
}

impl std::io::Read for HashReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 || out.is_empty() {
            return Ok(0);
        }
        let want = (out.len() as u64).min(self.left) as usize;
        let n = self.stream.read_at(self.pos, &mut out[..want])?;
        self.hash.update(&out[..n]);
        self.pos += n as u64;
        self.left -= n as u64;
        Ok(n)
    }
}

type SinkFn<'a> = dyn FnMut(&[u8], &mut u64, &mut Hash) -> std::io::Result<()> + 'a;

struct SinkWriter<'a, 'b> {
    f: &'a mut SinkFn<'b>,
    rem: &'a mut u64,
    hash: &'a mut Hash,
    err: &'a mut Option<std::io::Error>,
}

impl Write for SinkWriter<'_, '_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        match (self.f)(data, self.rem, self.hash) {
            Ok(()) => Ok(data.len()),
            Err(e) => {
                let kind = e.kind();
                let msg = e.to_string();
                *self.err = Some(e);
                Err(std::io::Error::new(kind, msg))
            }
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl InArchive for XarHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, _cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        self.open2(stream.as_ref()).inspect_err(|_| self.close())?;
        self.stream = Some(stream);
        Ok(())
    }

    fn close(&mut self) {
        *self = XarHandler::new();
    }

    fn num_items(&self) -> u32 {
        if self.stream.is_none() { 0 } else { self.files.len() as u32 + 1 }
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let i = index as usize;
        if i >= self.files.len() {
            if i > self.files.len() {
                return Err(SzError::InvalidArg("index".into()));
            }
            return Ok(match prop {
                PropId::Name | PropId::Path => PropValue::Str("[TOC].xml".into()),
                PropId::Size | PropId::PackSize => PropValue::U64(self.xml_buf.len() as u64),
                _ => PropValue::Empty,
            });
        }
        let item = &self.files[i];
        Ok(match prop {
            PropId::Path => utf8_prop(&self.item_path(i)),
            PropId::Name => {
                if item.name.is_empty() {
                    PropValue::Str(format!("[{index}]"))
                } else {
                    utf8_prop(&item.name)
                }
            }
            PropId::IsDir => PropValue::Bool(item.is_dir),
            PropId::Size if item.has_data && !item.is_dir => PropValue::U64(item.size),
            PropId::PackSize if item.has_data && !item.is_dir => PropValue::U64(item.pack_size),
            PropId::Method if item.has_data => {
                let mut s = item.method.clone();
                item.extracted_checksum.add_name_to_string(&mut s);
                item.archived_checksum.add_name_to_string(&mut s);
                utf8_prop(&s)
            }
            PropId::MTime => time_prop(item.mtime),
            PropId::CTime => time_prop(item.ctime),
            PropId::ATime => time_prop(item.atime),
            PropId::PosixAttrib if item.mode_defined => {
                let mut mode = item.mode;
                if mode & MY_LIN_S_IFMT == 0 {
                    mode |= if item.is_sym_link {
                        MY_LIN_S_IFLNK
                    } else if item.is_dir {
                        MY_LIN_S_IFDIR
                    } else {
                        MY_LIN_S_IFREG
                    };
                }
                PropValue::U32(mode)
            }
            PropId::Type => utf8_prop(&item.ty),
            PropId::User => utf8_prop(&item.user),
            PropId::Group => utf8_prop(&item.group),
            PropId::SymLink if item.is_sym_link => utf8_prop(&item.link),
            PropId::UserId if item.user_id_defined => PropValue::U64(item.user_id),
            PropId::GroupId if item.group_id_defined => PropValue::U64(item.group_id),
            PropId::INode if item.inode_defined => PropValue::U64(item.inode),
            PropId::Id if item.id_defined => PropValue::U64(item.id),
            PropId::Offset if item.has_data => PropValue::U64(self.data_start_pos.wrapping_add(item.offset)),
            // raw property kpidChecksum (GetRawProp): the extracted-checksum bytes
            PropId::Checksum if !item.extracted_checksum.data.is_empty() => PropValue::Bytes(item.extracted_checksum.data.clone()),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::PhySize => PropValue::U64(self.phy_size),
            PropId::MainSubfile if self.main_subfile >= 0 => PropValue::U32(self.main_subfile as u32),
            PropId::SubType if self.is_pkg => PropValue::Str("pkg".into()),
            PropId::Extension => PropValue::Str(if self.is_pkg { "pkg" } else { "xar" }.into()),
            PropId::CTime if !self.creation_time.is_empty() => utf8_prop(&self.creation_time),
            PropId::Method => {
                let s = match K_CHECKSUM_NAMES.get(self.check_sum_algo as usize) {
                    Some(n) => n.to_string(),
                    None => format!("Checksum{}", self.check_sum_algo),
                };
                PropValue::Str(s)
            }
            PropId::WarningFlags => PropValue::U32(if self.toc_crc_error { error_flags::CRC_ERROR } else { 0 }),
            PropId::INode => PropValue::Bool(true),
            PropId::IsTree => PropValue::Bool(true),
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        ITEM_PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        ARC_PROPS
    }

    fn item_parent(&self, index: u32) -> Option<(u32, bool)> {
        let f = self.files.get(index as usize)?;
        u32::try_from(f.parent).ok().map(|p| (p, false))
    }

    /// kRawProps.
    fn raw_prop_ids(&self) -> &[PropId] {
        &[PropId::Checksum]
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let n = self.num_items();
        let all: Vec<u32>;
        let indices: &[u32] = match indices {
            Some(i) => i,
            None => {
                all = (0..n).collect();
                &all
            }
        };
        if let Some(&bad) = indices.iter().find(|&&i| i >= n) {
            return Err(SzError::InvalidArg(format!("index {bad}")));
        }
        let unique = paths_unique(indices.iter().map(|&i| {
            if (i as usize) < self.files.len() {
                crate::common::utf_convert::utf8_to_unicode(&self.item_path(i as usize))
            } else {
                "[TOC].xml".to_string()
            }
        }));
        let this = &*self;
        let sizes = |i: u32| {
            if (i as usize) < this.files.len() { this.files[i as usize].size } else { this.xml_buf.len() as u64 }
        };
        let one = |i: u32, cb: &dyn ExtractCallback, base: u64, buf: &mut Vec<u8>| this.extract_one(i, test, cb, base, buf);
        run_extract(indices, cb, unique, &sizes, &one)
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        let i = index as usize;
        if i == self.files.len() {
            return Ok(Some(Arc::new(MemInStream::new(self.xml_buf.clone()))));
        }
        let Some(item) = self.files.get(i) else { return Ok(None) };
        let Some(stream) = self.stream.clone() else { return Ok(None) };
        if item.has_data && item.is_copy_method() && item.pack_size == item.size {
            return Ok(Some(Arc::new(SubInStream::new(stream, self.data_start_pos + item.offset, item.size))));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn numbers() {
        assert_eq!(conv_u64(b"123"), (123, 3));
        assert_eq!(conv_u64(b"12x"), (12, 2));
        assert_eq!(conv_u64(b"99999999999999999999"), (0, 0));
        assert_eq!(conv_oct_u32(b"0755"), (0o755, 4));
        assert_eq!(get_hash_size(XAR_CKSUM_SHA512), 64);
        assert_eq!(get_hash_size(XAR_CKSUM_SHA256), 32);
        assert_eq!(get_hash_size(XAR_CKSUM_MD5), 16);
        assert_eq!(get_hash_size(XAR_CKSUM_SHA1), 20);
    }
}
