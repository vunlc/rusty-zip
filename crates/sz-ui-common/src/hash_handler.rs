//! Port of 7z2606-src/CPP/7zip/UI/Common/HashCalc.cpp, namespace NHash (CHandler: the "Hash"
//! archive handler) and Codecs_AddHashArcHandler. It opens checksum files (.sha256, .md5,
//! .sfv-like "hash  name" lists, BSD tag lines, cksum output, PGP-signed lists) as archives:
//! listing shows the files, testing ("extracting") reads the listed files from disk and verifies
//! their hashes, and update writes a new checksum file.
//!
//! The on-disk files are read through [`ExtractCallback::external_file`] (7-Zip's
//! IArchiveGetDiskProperty::GetDiskProperty(kpidSize) and
//! IArchiveUpdateCallbackFile::GetStream2(kHashRead) of CArchiveExtractCallback).
//! IArchiveGetRootProps::GetRootProp(kpidArcFileName) of the update callback is
//! [`HashHandler::set_root_arc_file_name`], which the update code calls on the handler.

use std::io::{self, Read, Write};

use sz_core::registry::arc_flags;
use sz_core::{
    ArcInfo, ExtractCallback, InArchive, InStreamRef, OpResult, OpenCallback, OutArchive, PropId, PropValue, Result, SzError,
    UpdateCallback, UpdateItem, WriteSeek,
};

use crate::hash_calc::{HashBundle, INDEX_CURRENT, hash_hex_to_string};
use crate::load_codecs::Codecs;

// ---------------------------------------------------------------------------------------
// registration (Codecs_AddHashArcHandler)
// ---------------------------------------------------------------------------------------

/// The "Hash" format. 7-Zip adds it after the other formats (it is the last line of `7z i`).
pub static HASH_ARC_INFO: ArcInfo = ArcInfo {
    name: "Hash",
    // ubuntu uses "SHA256SUMS" file
    ext: "sha256 sha512 sha384 sha224 sha512-224 sha512-256 sha3-224 sha3-256 sha3-384 sha3-512 \
          sha1 sha2 sha3 sha md5 blake2s blake2b blake2sp xxh64 crc32 crc64 cksum asc",
    add_ext: "",
    id: 0,
    signatures: &[],
    signature_offset: 0,
    flags: arc_flags::KEEP_NAME | arc_flags::START_OPEN | arc_flags::BY_EXT_ONLY_OPEN | arc_flags::HASH_HANDLER,
    time_flags: 0,
    create: || Box::new(HashHandler::new()),
    can_update: true,
    is_arc: None,
};

// ---------------------------------------------------------------------------------------
// CHashOptionsLocal
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default)]
struct BoolPair {
    val: bool,
    def: bool,
}

impl BoolPair {
    fn set_val_as_defined(&mut self, v: bool) {
        self.val = v;
        self.def = true;
    }
}

/// CHashOptionsLocal: `-mflags=` letters z (zero), t (tag), d (dirs), h (only hash).
#[derive(Debug, Clone, Copy, Default)]
struct HashOptionsLocal {
    zero: BoolPair,
    tag: BoolPair,
    dirs: BoolPair,
    only_hash: BoolPair,
}

impl HashOptionsLocal {
    fn parse_flag_char_option(&mut self, c: char, val: bool) -> bool {
        match c.to_ascii_lowercase() {
            'z' => self.zero.set_val_as_defined(val),
            't' => self.tag.set_val_as_defined(val),
            'd' => self.dirs.set_val_as_defined(val),
            'h' => self.only_hash.set_val_as_defined(val),
            _ => return false,
        }
        true
    }

    fn parse_string(&mut self, s: &str) -> bool {
        let c: Vec<char> = s.chars().collect();
        let mut i = 0;
        while i < c.len() {
            let ch = c[i];
            i += 1;
            let mut val = true;
            if i < c.len() && c[i] == '-' {
                val = false;
                i += 1;
            }
            if !self.parse_flag_char_option(ch, val) {
                return false;
            }
        }
        true
    }
}

// ---------------------------------------------------------------------------------------
// CHashPair
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct HashPair {
    hash: Vec<u8>,
    mode: u8,
    is_bsd: bool,
    escape: bool,
    method: String,
    /// Name bytes (UTF-8 in 7-Zip's files).
    name: Vec<u8>,
    full_line: Vec<u8>,
    hash_string: String,
    size_from_arc: Option<u64>,
    size_from_disk: Option<u64>,
}

fn is_white(c: u8) -> bool {
    c == b' ' || c == b'\t'
}

fn at(s: &[u8], i: usize) -> u8 {
    s.get(i).copied().unwrap_or(0)
}

/// FindNonHexChar.
fn find_non_hex(s: &[u8], mut i: usize) -> usize {
    while i < s.len() && s[i].is_ascii_hexdigit() {
        i += 1;
    }
    i
}

fn hex_val(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => c - b'A' + 10,
    }
}

/// CSum_Name_OriginalToEscape.
fn name_original_to_escape(src: &[u8]) -> Vec<u8> {
    let mut d = Vec::with_capacity(src.len());
    for &c in src {
        if c == b'\n' {
            d.extend_from_slice(b"\\n");
        } else {
            if c == b'\\' {
                d.push(b'\\');
            }
            d.push(c);
        }
    }
    d
}

/// CSum_Name_EscapeToOriginal: returns (name, isOK).
fn name_escape_to_original(s: &[u8]) -> (Vec<u8>, bool) {
    let mut ok = true;
    let mut d = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let mut c = s[i];
        i += 1;
        if c == 0 {
            break;
        }
        if c == b'\\' {
            match at(s, i) {
                b'n' => {
                    c = b'\n';
                    i += 1;
                }
                b'\\' => {
                    i += 1;
                }
                _ => ok = false, // original md5sum returns NULL for such bad strings
            }
        }
        d.push(c);
    }
    (d, ok)
}

impl HashPair {
    fn is_dir(&self) -> bool {
        if self.name.last() != Some(&b'/') {
            return false;
        }
        // here we expect that Dir items contain only zeros or no Hash
        self.hash.iter().all(|&b| b == 0)
    }

    fn is_supported_mode(&self) -> bool {
        self.mode != b'U' && self.mode != b'^'
    }

    fn path_string(&self) -> String {
        // ConvertUTF8ToUnicode: the path stays empty for invalid UTF-8
        String::from_utf8(self.name.clone()).unwrap_or_default()
    }

    /// ParseCksum: "crc size name" (POSIX cksum output).
    fn parse_cksum(&mut self, s: &[u8]) -> bool {
        let (crc, end) = parse_decimal(s, 0);
        let Some(crc) = crc.and_then(|v| u32::try_from(v).ok()) else { return false };
        if at(s, end) != b' ' {
            return false;
        }
        let (size, end2) = parse_decimal(s, end + 1);
        let Some(size) = size else { return false };
        if at(s, end2) != b' ' {
            return false;
        }
        self.name = s[end2 + 1..].to_vec();
        self.hash = crc.to_be_bytes().to_vec();
        self.size_from_arc = Some(size);
        true
    }

    /// CHashPair::Parse: md5sum / shasum lines ("hash  name", "hash *name") and BSD tag lines
    /// ("SHA256 (name) = hash").
    fn parse(&mut self, s: &[u8]) -> bool {
        let mut i = 0;
        while is_white(at(s, i)) {
            i += 1;
        }
        let mut escape = false;
        if at(s, i) == b'\\' {
            i += 1;
            escape = true;
        }
        self.escape = escape;

        if find_non_hex(s, i) - i < 4 {
            // BSD-style checksum line
            let mut s2 = i;
            while s2 < s.len() {
                let c = s[s2];
                if c == b' ' || c == b'(' {
                    break;
                }
                s2 += 1;
            }
            self.method = String::from_utf8_lossy(&s[i..s2]).into_owned();
            i = s2;
            self.is_bsd = true;
            if at(s, i) == b' ' {
                i += 1;
            }
            if at(s, i) != b'(' {
                return false;
            }
            i += 1;
            let Some(close) = s[i..].iter().rposition(|&c| c == b')') else { return false };
            let s2 = i + close;
            self.name = s[i..s2].to_vec();
            i = s2 + 1;
            while is_white(at(s, i)) {
                i += 1;
            }
            if at(s, i) != b'=' {
                return false;
            }
            i += 1;
            while is_white(at(s, i)) {
                i += 1;
            }
        }

        {
            let num_chars = (find_non_hex(s, i) - i) & !1;
            self.hash = s[i..i + num_chars].chunks(2).map(|p| (hex_val(p[0]) << 4) | hex_val(p[1])).collect();
            self.hash_string = String::from_utf8_lossy(&s[i..i + num_chars]).into_owned();
            i += num_chars;
        }

        if self.is_bsd {
            if i != s.len() {
                return false;
            }
            if escape {
                let (n, ok) = name_escape_to_original(&self.name);
                self.name = n;
                return ok;
            }
            return true;
        }

        if i >= s.len() {
            return true;
        }
        if s[i] != b' ' {
            return false;
        }
        i += 1;
        let c = at(s, i);
        if c != b' ' && c != b'*' && c != b'U' /* shasum Universal */ && c != b'^'
        /* shasum 0/1 */
        {
            return false;
        }
        self.mode = c;
        i += 1;
        if escape {
            let (n, ok) = name_escape_to_original(&s[i..]);
            self.name = n;
            return ok;
        }
        self.name = s[i..].to_vec();
        true
    }
}

/// ConvertStringToUInt64: decimal digits; None on overflow or when there are no digits.
fn parse_decimal(s: &[u8], mut i: usize) -> (Option<u64>, usize) {
    let start = i;
    let mut v: u64 = 0;
    while i < s.len() && s[i].is_ascii_digit() {
        match v.checked_mul(10).and_then(|x| x.checked_add((s[i] - b'0') as u64)) {
            Some(x) => v = x,
            None => return (None, start),
        }
        i += 1;
    }
    (Some(v), i)
}

const CSUM_METHOD_NAMES: &[&str] = &[
    "sha256",
    "sha224",
    "sha512-224",
    "sha512-256",
    "sha384",
    "sha512",
    "sha3-224",
    "sha3-256",
    "sha3-384",
    "sha3-512",
    "sha1",
    "sha2",
    "sha3",
    "sha",
    "md5",
    "blake2s",
    "blake2b",
    "blake2sp",
    "xxh64",
    "crc32",
    "crc64",
    "cksum",
];

/// GetMethod_from_FileName: (is known method, method). Handles "x.sha256", "x.sha256.txt",
/// "SHA256SUMS", "md5sum".
fn get_method_from_file_name(name: &str) -> (bool, String) {
    let mut s = name.to_string();
    let mut method = String::new();
    if let Some(dot) = s.rfind('.') {
        method = s[dot + 1..].to_string();
        if method.eq_ignore_ascii_case("txt") || method.eq_ignore_ascii_case("asc") {
            method.clear();
            if let Some(dot2) = s.find('.') {
                s.truncate(dot2);
            }
        }
    }
    if method.is_empty() {
        // we support file names with "sum" and "sums" postfixes: "sha256sum", "sha256sums"
        let lower = s.to_ascii_lowercase();
        let size = if s.len() > 4 && lower.ends_with("sums") {
            4
        } else if s.len() > 3 && lower.ends_with("sum") {
            3
        } else {
            return (false, method);
        };
        method = s[..s.len() - size].to_string();
    }
    let known = CSUM_METHOD_NAMES.iter().any(|m| method.eq_ignore_ascii_case(m));
    (known, method)
}

/// GetLine: one line ending at LF, CR LF (in CR-LF mode) or NUL (always; the only separator
/// in zero mode).
fn get_line(buf: &[u8], zero_mode: bool, cr_lf_mode: bool, pos_cur: &mut usize) -> Vec<u8> {
    let mut pos = *pos_cur;
    let mut num = 0;
    while pos < buf.len() {
        let b = buf[pos];
        if b == 0 {
            num = 1;
            break;
        }
        if zero_mode {
            pos += 1;
            continue;
        }
        if b == 0x0a {
            num = 1;
            break;
        }
        if cr_lf_mode && b == 0x0d {
            if pos + 1 >= buf.len() {
                num = 1;
                break;
            }
            if buf[pos + 1] == 0x0a {
                num = 2;
                break;
            }
        }
        pos += 1;
    }
    let s = buf[*pos_cur..pos].to_vec();
    *pos_cur = pos + num;
    s
}

/// Is_CR_LF_Data: every LF is preceded by CR (and there is at least one CR LF).
fn is_cr_lf_data(buf: &[u8]) -> bool {
    let mut is_cr_lf = false;
    let mut i = 0;
    while i < buf.len() {
        match buf[i] {
            0x0a => return false,
            0x0d => {
                if i == buf.len() - 1 || buf[i + 1] != 0x0a {
                    return false;
                }
                is_cr_lf = true;
                i += 2;
            }
            _ => i += 1,
        }
    }
    is_cr_lf
}

/// CheckDigests: digests of up to 8 bytes (CRC32 / CRC64 / XXH64) are written big-endian in
/// the text but stored little-endian by the hashers.
fn check_digests(a: &[u8], b: &[u8]) -> bool {
    let size = a.len();
    if size <= 8 { (0..size).all(|i| a[i] == b[size - 1 - i]) } else { a == &b[..size] }
}

fn hash_codecs() -> Codecs {
    Codecs::new(Vec::new(), sz_hash::all_hashes().iter().collect())
}

/// FindHashMethod.
fn find_hash_method(name: &str) -> bool {
    sz_hash::all_hashes().iter().any(|h| h.name.eq_ignore_ascii_case(name))
}

/// AddDefaultMethod: picks the hash method from a file-name method ("sha256", "sha", "sha2",
/// "sha3", "sha512" family) and / or the digest size.
fn add_default_method(methods: &mut Vec<String>, name: Option<&str>, mut size: usize) {
    let mut name: Option<String> = name.map(str::to_string);
    let mut sha_version: i32 = -1;
    if let Some(n) = name.clone() {
        if n.eq_ignore_ascii_case("sha") {
            sha_version = 0;
            if size == 0 {
                size = 32;
            }
        } else if n.eq_ignore_ascii_case("sha1") {
            sha_version = 1;
            if size == 0 {
                size = 20;
            }
        } else if n.eq_ignore_ascii_case("sha2") {
            sha_version = 2;
            if size == 0 {
                size = 32;
            }
        } else if n.eq_ignore_ascii_case("sha3") {
            match size {
                0 | 32 => name = Some("sha3-256".into()),
                28 => name = Some("sha3-224".into()),
                48 => name = Some("sha3-384".into()),
                64 => name = Some("sha3-512".into()),
                _ => {}
            }
        } else if n.eq_ignore_ascii_case("sha512") {
            // we allow any sha512 derived hash inside .sha512 file:
            match size {
                48 => name = Some("sha384".into()),
                32 => name = Some("sha512-256".into()),
                28 => name = Some("sha512-224".into()),
                _ => {}
            }
        }
        if sha_version >= 0 {
            name = None;
        }
    }
    let m: Option<String> = match name {
        Some(n) => Some(n),
        None => match size {
            64 => Some("sha512".into()),
            48 => Some("sha384".into()),
            32 => Some("sha256".into()),
            28 => Some("sha224".into()),
            20 => Some("sha1".into()),
            16 if sha_version < 0 => Some("md5".into()),
            8 if sha_version < 0 => Some("crc64".into()),
            4 if sha_version < 0 => Some("crc32".into()),
            _ => None,
        },
    };
    if let Some(m) = m
        && find_hash_method(&m)
    {
        methods.push(m);
    }
}

/// Convert_TagName_to_MethodName: "SHA512/256" -> "SHA512-256".
fn tag_name_to_method_name(m: &str) -> String {
    m.replace('/', "-")
}

/// Convert_MethodName_to_TagName: "SHA512-256" -> "SHA512/256".
fn method_name_to_tag_name(m: &str) -> String {
    if m.len() >= 8 && m[..8].eq_ignore_ascii_case("SHA512-2") {
        let mut s = m.to_string();
        s.replace_range(6..7, "/");
        return s;
    }
    m.to_string()
}

/// AddHashResultLine: the digests of all hashers, each padded to its column width.
fn hash_result_line(hb: &HashBundle) -> String {
    let mut out = String::new();
    for (i, h) in hb.hashers.iter().enumerate() {
        let mut s = hash_hex_to_string(Some(&h.digests[INDEX_CURRENT][..h.digest_size]), h.digest_size);
        let width = (h.digest_size * 2).max(8);
        while s.len() < width {
            s.push(' ');
        }
        if i != 0 {
            out.push(' ');
        }
        out.push_str(&s);
    }
    out
}

fn add_lf(out: &mut Vec<u8>, o: &HashOptionsLocal) {
    out.push(if o.zero.val { 0 } else { b'\n' });
}

/// WriteLine (with explicit method name and hash string).
fn write_line(out: &mut Vec<u8>, o: &HashOptionsLocal, path: &str, is_dir: bool, method_name: &str, hashes: &str) {
    if o.only_hash.val {
        out.extend_from_slice(hashes.as_bytes());
        add_lf(out, o);
        return;
    }
    let utf8 = path.as_bytes();
    let mut esc = name_original_to_escape(utf8);
    if !o.zero.val && esc != utf8 {
        // Original md5sum writes escape in that case.
        out.push(b'\\');
    }
    if is_dir && !esc.is_empty() && esc.last() != Some(&b'/') {
        esc.push(b'/');
    }
    if o.tag.val {
        if !method_name.is_empty() {
            out.extend_from_slice(method_name.as_bytes());
            out.push(b' ');
        }
        out.push(b'(');
        out.extend_from_slice(&esc);
        out.extend_from_slice(b") = ");
    }
    out.extend_from_slice(hashes.as_bytes());
    if !o.tag.val {
        out.push(b' ');
        out.push(b' '); // isBin ? '*' : ' '
        out.extend_from_slice(&esc);
    }
    add_lf(out, o);
}

/// WriteLine (from a hash bundle).
fn write_line_hb(out: &mut Vec<u8>, o: &HashOptionsLocal, path: &str, is_dir: bool, hb: &HashBundle) {
    let method_name = hb.hashers.first().map(|h| method_name_to_tag_name(&h.name)).unwrap_or_default();
    let hashes = hash_result_line(hb);
    write_line(out, o, path, is_dir, &method_name, &hashes);
}

// ---------------------------------------------------------------------------------------
// CHandler
// ---------------------------------------------------------------------------------------

const ARC_PROPS: &[PropId] = &[PropId::Characts];
const ITEM_PROPS: &[PropId] = &[PropId::Path, PropId::Size, PropId::PackSize, PropId::Method];
/// kRawProps.
const RAW_PROPS: &[PropId] = &[PropId::Checksum];

/// NHash::CHandler.
pub struct HashHandler {
    is_arc: bool,
    support_windows_backslash: bool,
    crc_size_was_set: bool,
    is_cksum_mode: bool,
    is_pgp_method: bool,
    is_zero_mode: bool,
    are_there_tags: bool,
    are_there_dirs: bool,
    is_known_method_in_file_name: bool,
    hash_size: Option<usize>,
    crc_size: u32,
    phy_size: u64,
    pairs: Vec<HashPair>,
    methods: Vec<String>,
    method_from_file_name: String,
    pgp_method: String,
    method_for_extraction: String,
    options: HashOptionsLocal,
    /// IArchiveGetRootProps::GetRootProp(kpidArcFileName) of the update callback.
    root_arc_file_name: Option<String>,
}

impl Default for HashHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl HashHandler {
    pub fn new() -> Self {
        let mut h = HashHandler {
            is_arc: false,
            support_windows_backslash: true,
            crc_size_was_set: false,
            is_cksum_mode: false,
            is_pgp_method: false,
            is_zero_mode: false,
            are_there_tags: false,
            are_there_dirs: false,
            is_known_method_in_file_name: false,
            hash_size: None,
            crc_size: 4,
            phy_size: 0,
            pairs: Vec::new(),
            methods: Vec::new(),
            method_from_file_name: String::new(),
            pgp_method: String::new(),
            method_for_extraction: String::new(),
            options: HashOptionsLocal::default(),
            root_arc_file_name: None,
        };
        h.clear_vars();
        h.init_props();
        h
    }

    /// The name of the archive being written (CArchiveUpdateCallback::ArcFileName, given to
    /// UpdateItems by IArchiveGetRootProps::GetRootProp(kpidArcFileName)): the default hash
    /// method comes from its extension. An opened archive keeps the name it was opened with
    /// (OpenCallback::archive_name), which is the archive being updated.
    pub fn set_root_arc_file_name(&mut self, name: Option<String>) {
        self.root_arc_file_name = name;
    }

    fn clear_vars(&mut self) {
        self.phy_size = 0;
        self.is_arc = false;
        self.is_cksum_mode = false;
        self.is_pgp_method = false;
        self.is_zero_mode = false;
        self.are_there_tags = false;
        self.are_there_dirs = false;
        self.is_known_method_in_file_name = false;
        self.hash_size = None;
    }

    fn init_props(&mut self) {
        self.support_windows_backslash = true;
        self.crc_size_was_set = false;
        self.crc_size = 4;
        self.methods.clear();
        self.options = HashOptionsLocal::default();
    }

    fn can_update(&self) -> bool {
        !(!self.is_arc || self.is_pgp_method || self.is_cksum_mode)
    }

    /// CHandler::SetProperty.
    fn set_property(&mut self, name: &str, value: &PropValue) -> Result<()> {
        let name = name.to_ascii_lowercase();
        let invalid = || SzError::InvalidArg(name.clone());
        if name.is_empty() {
            return Err(invalid());
        }
        if name == "m" {
            // "hm" hash method
            let PropValue::Str(s) = value else { return Err(invalid()) };
            self.methods.push(s.clone());
            return Ok(());
        }
        if name == "flags" {
            let PropValue::Str(s) = value else { return Err(invalid()) };
            if !self.options.parse_string(s) {
                return Err(invalid());
            }
            return Ok(());
        }
        if name == "backslash" {
            self.support_windows_backslash = match value {
                PropValue::Empty => true,
                PropValue::Bool(b) => *b,
                PropValue::Str(s) if s == "+" || s.eq_ignore_ascii_case("on") => true,
                PropValue::Str(s) if s == "-" || s.eq_ignore_ascii_case("off") => false,
                _ => return Err(invalid()),
            };
            return Ok(());
        }
        if let Some(rest) = name.strip_prefix("crc") {
            self.crc_size = 4;
            self.crc_size_was_set = true;
            // ParsePropToUInt32(name, value, _crcSize)
            if !rest.is_empty() {
                if !matches!(value, PropValue::Empty) {
                    return Err(invalid());
                }
                self.crc_size = rest.parse().map_err(|_| invalid())?;
                return Ok(());
            }
            match value {
                PropValue::Empty => {}
                PropValue::U32(v) => self.crc_size = *v,
                PropValue::U64(v) => self.crc_size = u32::try_from(*v).map_err(|_| invalid())?,
                PropValue::Str(s) => self.crc_size = s.parse().map_err(|_| invalid())?,
                _ => return Err(invalid()),
            }
            return Ok(());
        }
        // common properties
        if name.starts_with("mt") || name.starts_with("memuse") {
            return Ok(());
        }
        Err(invalid())
    }

    /// ISetProperties::SetProperties.
    fn set_properties_impl(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.init_props();
        for (n, v) in props {
            self.set_property(n, v)?;
        }
        Ok(())
    }

    fn characts(&self) -> String {
        let mut s = String::new();
        let add = |s: &mut String, t: &str| {
            if !s.is_empty() {
                s.push(' ');
            }
            s.push_str(t);
        };
        if let Some(hs) = self.hash_size {
            add(&mut s, &format!("{}-bit", hs * 8));
        }
        if self.is_pgp_method {
            add(&mut s, "PGP");
            if !self.pgp_method.is_empty() {
                s.push(':');
                s.push_str(&self.pgp_method);
            }
        }
        if self.is_zero_mode {
            add(&mut s, "ZERO");
        }
        if self.are_there_tags {
            add(&mut s, "TAG");
        }
        if self.are_there_dirs {
            add(&mut s, "DIRS");
        }
        if !self.method_from_file_name.is_empty() {
            add(&mut s, "filename_method:");
            s.push_str(&self.method_from_file_name);
            if !self.is_known_method_in_file_name {
                s.push_str(":UNKNOWN");
            }
        }
        if let Some(m) = self.methods.first() {
            add(&mut s, "cmd_method:");
            s.push_str(m);
        }
        s
    }

    /// The bundle used to verify one item (Extract: hb_Glob / hb_Loc). `Err(())` means the
    /// item's method is unknown (E_NOTIMPL).
    fn item_bundle(
        &self,
        hp: &HashPair,
        global: &Option<HashBundle>,
        codecs: &Codecs,
    ) -> Result<std::result::Result<Option<HashBundle>, ()>> {
        if !hp.method.is_empty() {
            let name = tag_name_to_method_name(&hp.method);
            if find_hash_method(&name) {
                return Ok(Ok(Some(HashBundle::new(codecs, &[name])?)));
            }
            return Ok(Err(()));
        }
        if global.is_none() {
            let mut loc = Vec::new();
            let m = if self.method_for_extraction.is_empty() { None } else { Some(self.method_for_extraction.as_str()) };
            add_default_method(&mut loc, m, hp.hash.len());
            if !loc.is_empty() {
                return Ok(Ok(Some(HashBundle::new(codecs, &loc)?)));
            }
            return Ok(Ok(None));
        }
        Ok(Ok(global.clone()))
    }
}

impl InArchive for HashHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        // ReadStream_to_Buf
        let len = stream.size()?;
        if len == 0 || len >= 1 << 31 {
            return Err(SzError::NotArchive);
        }
        let mut buf = vec![0u8; len as usize];
        let n = stream.read_full_at(0, &mut buf)?;
        if n != buf.len() {
            return Err(SzError::Other("E_FAIL".into()));
        }
        // ReadStream_to_Buf: openCallback->SetCompleted(&files (0), &pos)
        cb.open_set_completed(Some(0), Some(len))?;

        let zero_mode = buf.contains(&0);
        self.is_zero_mode = zero_mode;
        let cr_lf_mode = !zero_mode && is_cr_lf_data(&buf);

        self.root_arc_file_name = cb.archive_name();
        if let Some(name) = cb.archive_name() {
            let (known, m) = get_method_from_file_name(&name);
            self.is_known_method_in_file_name = known;
            self.method_from_file_name = m;
        }
        if let Some(m) = self.methods.first() {
            self.method_for_extraction = m.clone();
        }
        if self.method_for_extraction.is_empty() {
            self.method_for_extraction = self.method_from_file_name.clone();
        }
        let cksum_mode = self.method_for_extraction.eq_ignore_ascii_case("cksum");
        self.is_cksum_mode = cksum_mode;

        let mut pos = 0;
        let mut minus_mode = false;
        let mut num_lines = 0;
        let mut pairs = Vec::new();
        while pos < buf.len() {
            let s = get_line(&buf, zero_mode, cr_lf_mode, &mut pos);
            num_lines += 1;
            if s.is_empty() {
                continue;
            }
            if s.len() >= 2 && &s[..2] == b"; " {
                if num_lines != 1 {
                    return Err(SzError::NotArchive);
                }
                // comment line of FileVerifier++
                continue;
            }
            if s.starts_with(b"-----") {
                if minus_mode {
                    break; // end of pgp mode
                }
                minus_mode = true;
                if s.len() >= 29 && s[..29].eq_ignore_ascii_case(b"-----BEGIN PGP SIGNED MESSAGE") {
                    if self.is_pgp_method {
                        return Err(SzError::NotArchive);
                    }
                    let s = get_line(&buf, zero_mode, cr_lf_mode, &mut pos);
                    const K_START: &[u8] = b"Hash: ";
                    if s.len() < K_START.len() || !s[..K_START.len()].eq_ignore_ascii_case(K_START) {
                        return Err(SzError::NotArchive);
                    }
                    self.pgp_method = String::from_utf8_lossy(&s[K_START.len()..]).into_owned();
                    self.is_pgp_method = true;
                }
                continue;
            }
            let mut pair = HashPair { full_line: s.clone(), ..Default::default() };
            let ok = if cksum_mode { pair.parse_cksum(&s) } else { pair.parse(&s) };
            if !ok {
                return Err(SzError::NotArchive);
            }
            pairs.push(pair);
        }

        let mut hash_size = 0;
        let mut mismatch = false;
        for (i, hp) in pairs.iter().enumerate() {
            if i == 0 {
                hash_size = hp.hash.len();
            } else if hash_size != hp.hash.len() {
                mismatch = true;
            }
            if hp.is_bsd {
                self.are_there_tags = true;
            }
            if !self.are_there_dirs && hp.is_dir() {
                self.are_there_dirs = true;
            }
        }
        if !mismatch && hash_size != 0 {
            self.hash_size = Some(hash_size);
        }
        self.pairs = pairs;
        self.phy_size = buf.len() as u64;
        self.is_arc = true;
        Ok(())
    }

    fn close(&mut self) {
        self.clear_vars();
        self.method_from_file_name.clear();
        self.method_for_extraction.clear();
        self.pgp_method.clear();
        self.pairs.clear();
    }

    fn num_items(&self) -> u32 {
        self.pairs.len() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let hp = &self.pairs[index as usize];
        Ok(match prop {
            PropId::IsDir => PropValue::Bool(hp.is_dir()),
            PropId::Path => {
                let mut path = hp.path_string();
                if self.support_windows_backslash && !hp.escape && !path.contains("\\\\") {
                    path = path.replace('\\', "/");
                }
                // ReplaceToOsSlashes_Remove_TailSlash
                if path.ends_with('/') {
                    path.pop();
                }
                PropValue::Str(path)
            }
            // client needs processed size of last file
            PropId::Size => match hp.size_from_disk.or(hp.size_from_arc) {
                Some(v) => PropValue::U64(v),
                None => PropValue::Empty,
            },
            PropId::PackSize => PropValue::U64(hp.hash.len() as u64),
            PropId::Method if !hp.method.is_empty() => PropValue::Str(hp.method.clone()),
            // GetRawProp(kpidChecksum)
            PropId::Checksum if !hp.hash.is_empty() => PropValue::Bytes(hp.hash.clone()),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::PhySize if self.phy_size != 0 => PropValue::U64(self.phy_size),
            PropId::Characts => PropValue::Str(self.characts()),
            PropId::ReadOnly if self.is_arc && !self.can_update() => PropValue::Bool(true),
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        ITEM_PROPS
    }

    fn raw_prop_ids(&self) -> &[PropId] {
        RAW_PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        ARC_PROPS
    }

    fn set_open_properties(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.set_properties_impl(props)
    }

    fn as_out(&mut self) -> Option<&mut dyn OutArchive> {
        Some(self)
    }

    /// CHandler::Extract: reads each listed file from disk (GetStream2) and verifies it.
    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let all: Vec<u32>;
        let indices = match indices {
            Some(l) => l,
            None => {
                all = (0..self.pairs.len() as u32).collect();
                &all
            }
        };
        if indices.is_empty() {
            return Ok(());
        }
        let codecs = hash_codecs();
        let mut global: Option<HashBundle> = None;
        if !self.pgp_method.is_empty() && find_hash_method(&self.pgp_method) {
            global = Some(HashBundle::new(&codecs, std::slice::from_ref(&self.pgp_method))?);
        }

        // IArchiveUpdateCallbackFile is required (E_NOTIMPL); IArchiveGetDiskProperty: total
        // size of the files on disk
        let mut total = 0u64;
        for &index in indices {
            if self.pairs[index as usize].is_dir() {
                continue;
            }
            if let (Some(size), _) = cb.external_file(index, false)? {
                total += size;
            }
        }
        cb.set_total(total);

        const BUF_SIZE: usize = 1 << 15;
        let mut buf = vec![0u8; BUF_SIZE];
        let mut out_total = 0u64;
        for &index in indices {
            cb.set_completed(out_total)?;
            let hp = self.pairs[index as usize].clone();
            let path = hp.path_string();
            let is_dir = hp.is_dir();
            let mut in_stream: Option<Box<dyn Read + Send>> = None;
            if !is_dir {
                match cb.external_file(index, true)?.1 {
                    Some(f) => in_stream = Some(f),
                    None => continue, // we have shown error in GetStream2()
                }
            }
            let ask = if test { sz_core::AskMode::Test } else { sz_core::AskMode::Extract };
            let mut out = cb.get_stream(index, ask)?;
            // PrepareOperation(kReadExternal): the callback knows it extracts a hash archive
            cb.prepare(index, ask)?;

            let bundle = self.item_bundle(&hp, &global, &codecs)?;
            let (mut hb, set_methods_ok) = match bundle {
                Ok(b) => (b, true),
                Err(()) => (None, false),
            };
            let mut ih = hb.as_ref().map(|h| h.new_item_hasher());
            let mut file_size = 0u64;
            if let Some(mut f) = in_stream {
                loop {
                    cb.check_break()?;
                    let n = match f.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(SzError::Io(e)),
                    };
                    if let Some(ih) = ih.as_mut() {
                        ih.update(&buf[..n]);
                    }
                    if let Some(o) = out.as_mut() {
                        o.write_all(&buf[..n])?;
                    }
                    file_size += n as u64;
                }
                self.pairs[index as usize].size_from_disk = Some(file_size);
            }
            drop(out);
            out_total += file_size;
            if let (Some(h), Some(i)) = (hb.as_mut(), ih) {
                h.final_item(i, is_dir, false, &path);
            }

            let mut op = OpResult::UnsupportedMethod;
            if hp.is_supported_mode()
                && set_methods_ok
                && let Some(hs) = hb.as_ref().and_then(|h| h.hashers.first())
                && hs.digest_size == hp.hash.len()
            {
                op = OpResult::CrcError;
                if check_digests(&hp.hash, &hs.digests[INDEX_CURRENT]) && hp.size_from_arc.is_none_or(|s| s == file_size) {
                    op = OpResult::Ok;
                }
            }
            cb.set_operation_result(index, op, false)?;
        }
        cb.set_completed(out_total)?;
        Ok(())
    }
}

impl OutArchive for HashHandler {
    fn file_time_type(&self) -> u32 {
        1 // NFileTimeType::kUnix
    }

    fn set_properties(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.set_properties_impl(props)
    }

    /// CHandler::UpdateItems: writes a new checksum file.
    fn update(&mut self, out: &mut dyn WriteSeek, items: &[UpdateItem], cb: &dyn UpdateCallback) -> Result<()> {
        if self.is_arc && !self.can_update() {
            return Err(SzError::Unsupported("hash archive can't be updated".into()));
        }
        let complexity: u64 = items.iter().filter(|u| u.new_data).map(|u| u.size).sum();
        if complexity != 0 {
            cb.set_total(complexity);
        }

        let mut methods: Vec<String> = Vec::new();
        if !self.methods.is_empty() {
            methods = self.methods.clone();
        } else if let Some(arc_name) = self.root_arc_file_name.clone() {
            let (_known, method) = get_method_from_file_name(&arc_name);
            if !method.is_empty() {
                add_default_method(&mut methods, Some(&method), if self.crc_size_was_set { self.crc_size as usize } else { 0 });
                if methods.is_empty() {
                    return Err(SzError::Unsupported(format!("hash method {method}")));
                }
            }
        }
        if methods.is_empty() && self.crc_size_was_set {
            add_default_method(&mut methods, None, self.crc_size as usize);
        }
        let codecs = hash_codecs();
        let mut hb = HashBundle::new(&codecs, &methods)?;

        let mut o = self.options;
        if self.is_arc {
            if !o.zero.def && self.is_zero_mode {
                o.zero.val = true;
            }
            if !o.tag.def && self.are_there_tags {
                o.tag.val = true;
            }
            if !o.dirs.def && self.are_there_dirs {
                o.dirs.val = true;
            }
        }
        if o.only_hash.val && items.len() != 1 {
            o.only_hash.val = false;
        }

        const BUF_SIZE: usize = 1 << 15;
        let mut buf = vec![0u8; BUF_SIZE];
        let mut text: Vec<u8> = Vec::new();
        let mut done = 0u64;
        for (i, ui) in items.iter().enumerate() {
            cb.set_completed(done)?;
            if ui.new_data {
                cb.report_item(i, &ui.name);
                let stream = cb.get_stream(i)?;
                let mut ih = hb.new_item_hasher();
                let mut file_size = 0u64;
                if let (Some(mut s), false) = (stream, ui.is_dir) {
                    loop {
                        cb.check_break()?;
                        let n = match s.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => n,
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(e) => return Err(SzError::Io(e)),
                        };
                        ih.update(&buf[..n]);
                        file_size += n as u64;
                    }
                }
                hb.final_item(ih, ui.is_dir, false, &ui.name);
                if o.dirs.val || !ui.is_dir {
                    write_line_hb(&mut text, &o, &ui.name, ui.is_dir, &hb);
                }
                done += file_size;
                cb.set_operation_result(i, OpResult::Ok)?;
            } else {
                // old data
                let idx = ui.index_in_archive.ok_or_else(|| SzError::InvalidArg("index_in_archive".into()))?;
                let exist = self.pairs.get(idx as usize).ok_or_else(|| SzError::InvalidArg("index_in_archive".into()))?;
                if ui.new_props {
                    write_line(&mut text, &o, &ui.name, ui.is_dir, &exist.method, &exist.hash_string);
                } else {
                    text.extend_from_slice(&exist.full_line);
                    add_lf(&mut text, &o);
                }
            }
        }
        cb.set_completed(done)?;
        out.write_all(&text)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// An extract callback that serves the external files from memory (no file system,
    /// no side channel): GetDiskProperty / GetStream2 through `external_file`.
    struct MemFiles {
        files: Vec<Option<Vec<u8>>>,
        log: Mutex<Vec<String>>,
    }
    impl sz_core::Progress for MemFiles {
        fn set_total(&self, total: u64) {
            self.log.lock().unwrap().push(format!("total {total}"));
        }
    }
    impl ExtractCallback for MemFiles {
        fn get_stream(&self, _index: u32, _mode: sz_core::AskMode) -> Result<Option<Box<dyn Write + Send>>> {
            Ok(None)
        }
        fn set_operation_result(&self, index: u32, result: OpResult, _encrypted: bool) -> Result<()> {
            self.log.lock().unwrap().push(format!("{index} {result:?}"));
            Ok(())
        }
        fn external_file(&self, index: u32, open: bool) -> Result<sz_core::ExternalFile> {
            let f = self.files[index as usize].clone();
            if !open {
                return Ok((f.map(|d| d.len() as u64), None));
            }
            match f {
                Some(d) => Ok((Some(d.len() as u64), Some(Box::new(io::Cursor::new(d))))),
                None => {
                    self.log.lock().unwrap().push(format!("{index} cannot open"));
                    Ok((None, None))
                }
            }
        }
    }

    struct NameCb(&'static str);
    impl sz_core::Progress for NameCb {}
    impl OpenCallback for NameCb {
        fn archive_name(&self) -> Option<String> {
            Some(self.0.to_string())
        }
    }

    #[test]
    fn extract_reads_external_files_through_the_callback() {
        // crc32 of "abc" = 352441c2; "x" is changed on disk; "gone" can't be opened
        let text = "352441c2  a\n352441c2  x\n352441c2  gone\n";
        let mut h = HashHandler::new();
        h.open(std::sync::Arc::new(sz_core::stream::MemInStream::new(text.as_bytes().to_vec())), None, &NameCb("s.crc32")).unwrap();
        assert_eq!(h.num_items(), 3);
        let cb = MemFiles { files: vec![Some(b"abc".to_vec()), Some(b"abd".to_vec()), None], log: Mutex::new(Vec::new()) };
        h.extract(None, true, &cb).unwrap();
        assert_eq!(*cb.log.lock().unwrap(), ["total 6", "0 Ok", "1 CrcError", "2 cannot open"]);
        // kpidSize: the size read from disk
        assert_eq!(h.item_property(0, PropId::Size).unwrap(), PropValue::U64(3));
        // a callback without external files: E_NOTIMPL
        struct NoFiles;
        impl sz_core::Progress for NoFiles {}
        impl ExtractCallback for NoFiles {
            fn get_stream(&self, _: u32, _: sz_core::AskMode) -> Result<Option<Box<dyn Write + Send>>> {
                Ok(None)
            }
            fn set_operation_result(&self, _: u32, _: OpResult, _: bool) -> Result<()> {
                Ok(())
            }
        }
        assert!(matches!(h.extract(None, true, &NoFiles), Err(SzError::Unsupported(_))));
    }

    #[test]
    fn update_method_comes_from_root_arc_file_name() {
        struct Files;
        impl sz_core::Progress for Files {}
        impl UpdateCallback for Files {
            fn get_stream(&self, _item: usize) -> Result<Option<Box<dyn Read + Send>>> {
                Ok(Some(Box::new(io::Cursor::new(b"abc".to_vec()))))
            }
        }
        let items = [UpdateItem { new_data: true, new_props: true, name: "a".into(), size: 3, ..Default::default() }];
        let run = |name: Option<&str>| {
            let mut h = HashHandler::new();
            h.set_root_arc_file_name(name.map(str::to_string));
            let mut out = io::Cursor::new(Vec::new());
            h.update(&mut out, &items, &Files).unwrap();
            String::from_utf8(out.into_inner()).unwrap()
        };
        assert_eq!(run(Some("x.md5")), "900150983cd24fb0d6963f7d28e17f72  a\n");
        assert_eq!(run(Some("x.crc32")), "352441C2  a\n");
    }

    fn parse(line: &str) -> Option<HashPair> {
        let mut p = HashPair::default();
        p.parse(line.as_bytes()).then_some(p)
    }

    #[test]
    fn parse_lines() {
        let p = parse("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824  a.txt").unwrap();
        assert_eq!(p.name, b"a.txt");
        assert_eq!(p.hash.len(), 32);
        assert_eq!(p.mode, b' ');
        let p = parse("d41d8cd98f00b204e9800998ecf8427e *bin/x").unwrap();
        assert_eq!((p.mode, p.name.as_slice()), (b'*', &b"bin/x"[..]));
        let p = parse("SHA256 (dir/a b.txt) = 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824").unwrap();
        assert!(p.is_bsd);
        assert_eq!(p.method, "SHA256");
        assert_eq!(p.name, b"dir/a b.txt");
        let p = parse("\\d41d8cd98f00b204e9800998ecf8427e  a\\nb\\\\c").unwrap();
        assert_eq!(p.name, b"a\nb\\c");
        assert!(parse("zz  a").is_none() || parse("zz  a").unwrap().is_bsd);
        assert!(parse("CBF43926 x").is_none());
        let mut c = HashPair::default();
        assert!(c.parse_cksum(b"3632233996 9 abc"));
        assert_eq!(c.hash, 3632233996u32.to_be_bytes());
        assert_eq!(c.size_from_arc, Some(9));
    }

    #[test]
    fn method_from_file_name() {
        assert_eq!(get_method_from_file_name("x.sha256"), (true, "sha256".into()));
        assert_eq!(get_method_from_file_name("SHA256SUMS"), (true, "SHA256".into()));
        assert_eq!(get_method_from_file_name("md5sum"), (true, "md5".into()));
        assert_eq!(get_method_from_file_name("a.sha1.txt"), (false, "".into()));
        assert_eq!(get_method_from_file_name("sha256sums.txt"), (true, "sha256".into()));
        assert_eq!(get_method_from_file_name("x.foo"), (false, "foo".into()));
        assert_eq!(get_method_from_file_name("plain"), (false, "".into()));
    }

    #[test]
    fn default_methods() {
        let mut m = Vec::new();
        add_default_method(&mut m, Some("sha"), 0);
        assert_eq!(m, ["sha256"]);
        let mut m = Vec::new();
        add_default_method(&mut m, None, 4);
        assert_eq!(m, ["crc32"]);
        let mut m = Vec::new();
        add_default_method(&mut m, Some("sha2"), 16);
        assert!(m.is_empty());
        assert_eq!(method_name_to_tag_name("SHA512-256"), "SHA512/256");
        assert_eq!(tag_name_to_method_name("SHA512/256"), "SHA512-256");
    }

    #[test]
    fn lines_and_escapes() {
        let mut pos = 0;
        let b = b"a\r\nb\r\n";
        assert!(is_cr_lf_data(b));
        assert_eq!(get_line(b, false, true, &mut pos), b"a");
        assert_eq!(get_line(b, false, true, &mut pos), b"b");
        assert_eq!(pos, b.len());
        assert_eq!(name_original_to_escape(b"a\nb\\"), b"a\\nb\\\\");
        let mut out = Vec::new();
        let o = HashOptionsLocal::default();
        write_line(&mut out, &o, "a\nb", false, "", "00ff");
        assert_eq!(out, b"\\00ff  a\\nb\n");
        assert!(check_digests(&[0xCB, 0xF4, 0x39, 0x26], &[0x26, 0x39, 0xF4, 0xCB]));
    }
}
