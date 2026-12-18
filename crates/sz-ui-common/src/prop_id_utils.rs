//! Port of 7z2606-src/CPP/7zip/UI/Common/PropIDUtils.cpp and the time / short-string formatting
//! of CPP/Windows/PropVariantConv.cpp (used by `l`, `l -slt` and the GUI columns).

use std::sync::atomic::{AtomicBool, Ordering};
use sz_core::time::{TICKS_PER_SEC, local_offset_secs, prec};
use sz_core::{FileTime, PropId, PropValue};

pub const TIMESTAMP_PRINT_LEVEL_DAY: i32 = -3;
pub const TIMESTAMP_PRINT_LEVEL_MIN: i32 = -1;
pub const TIMESTAMP_PRINT_LEVEL_SEC: i32 = 0;
pub const TIMESTAMP_PRINT_LEVEL_NTFS: i32 = 7;
pub const TIMESTAMP_PRINT_LEVEL_NS: i32 = 9;

pub const TIMESTAMP_FLAGS_FORCE_UTC: u32 = 1 << 0;
pub const TIMESTAMP_FLAGS_FORCE_LOCAL: u32 = 1 << 1;
pub const TIMESTAMP_FLAGS_DISABLE_Z: u32 = 1 << 4;

/// g_Timestamp_Show_UTC (`-slt` UTC switch in 7-Zip is `-sltu`... here: `set_timestamp_show_utc`).
static SHOW_UTC: AtomicBool = AtomicBool::new(false);

pub fn set_timestamp_show_utc(v: bool) {
    SHOW_UTC.store(v, Ordering::Relaxed);
}

fn now_unix() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// FileTimeToLocalFileTime of 7-Zip's posix layer: uses the *current* UTC bias.
pub fn file_time_to_local(ticks: u64) -> u64 {
    let bias = local_offset_secs(now_unix());
    (ticks as i64).wrapping_add(bias * TICKS_PER_SEC as i64) as u64
}

/// ConvertUtcFileTimeToString2.
pub fn convert_utc_file_time_to_string2(ticks: u64, ns100: u32, level: i32, flags: u32) -> String {
    let show_utc = if flags & TIMESTAMP_FLAGS_FORCE_UTC != 0 {
        true
    } else if flags & TIMESTAMP_FLAGS_FORCE_LOCAL != 0 {
        false
    } else {
        SHOW_UTC.load(Ordering::Relaxed)
    };
    let ft = if show_utc { ticks } else { file_time_to_local(ticks) };
    if ft >> 63 != 0 {
        return String::new();
    }
    let secs = (ft / TICKS_PER_SEC) as i64 - 11_644_473_600;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (y, mo, d) = sz_core::time::civil_from_days(days);
    let mut s = String::with_capacity(40);
    s.push_str(&format!("{y:04}-{mo:02}-{d:02}"));
    if level > TIMESTAMP_PRINT_LEVEL_DAY {
        s.push_str(&format!(" {:02}:{:02}", rem / 3600, (rem % 3600) / 60));
        if level >= TIMESTAMP_PRINT_LEVEL_SEC {
            s.push_str(&format!(":{:02}", rem % 60));
            if level > TIMESTAMP_PRINT_LEVEL_SEC {
                s.push('.');
                let frac = format!("{:07}", ft % TICKS_PER_SEC);
                let n = (level as usize).min(7);
                s.push_str(&frac[..n]);
                if level > TIMESTAMP_PRINT_LEVEL_NTFS {
                    s.push((b'0' + (ns100 / 10) as u8) as char);
                    if level >= TIMESTAMP_PRINT_LEVEL_NTFS + 2 {
                        s.push((b'0' + (ns100 % 10) as u8) as char);
                    }
                }
            }
        }
    }
    if show_utc && flags & TIMESTAMP_FLAGS_DISABLE_Z == 0 {
        s.push('Z');
    }
    s
}

const WIN_ATTRIB_CHARS: &[u8; 30] = b"RHS8DAdNTsLCOIEVvX.PU.M......B";
const POSIX_TYPES: &[u8; 16] = b"0pc3d5b7-9lBsDEF";

/// ConvertPosixAttribToString.
pub fn convert_posix_attrib_to_string(a: u32) -> String {
    let mut s: Vec<u8> = Vec::with_capacity(20);
    s.push(POSIX_TYPES[((a >> 12) & 0xF) as usize]);
    let mut mask = 1u32 << 8;
    while mask != 0 {
        s.push(if a & mask != 0 { b'r' } else { b'-' });
        mask >>= 1;
        s.push(if a & mask != 0 { b'w' } else { b'-' });
        mask >>= 1;
        s.push(if a & mask != 0 { b'x' } else { b'-' });
        mask >>= 1;
    }
    let n = s.len();
    if a & 0x800 != 0 {
        s[n - 7] = if a & (1 << 6) != 0 { b's' } else { b'S' };
    }
    if a & 0x400 != 0 {
        s[n - 4] = if a & (1 << 3) != 0 { b's' } else { b'S' };
    }
    if a & 0x200 != 0 {
        s[n - 1] = if a & 1 != 0 { b't' } else { b'T' };
    }
    let mut out = String::from_utf8(s).unwrap();
    let hi = a & !0xFFFF;
    if hi != 0 {
        out.push_str(&format!(" {hi:08X}"));
    }
    out
}

/// ConvertWinAttribToString.
pub fn convert_win_attrib_to_string(mut wa: u32) -> String {
    let is_posix = wa & 0x8000 != 0;
    let mut posix = 0;
    if is_posix {
        posix = wa >> 16;
        if wa & 0xF000_0000 != 0 {
            wa &= 0x3FFF;
        }
    }
    let mut s = String::new();
    for (i, &c) in WIN_ATTRIB_CHARS.iter().enumerate() {
        let flag = 1u32 << i;
        if wa & flag != 0 && c != b'.' {
            wa &= !flag;
            s.push(c as char);
        }
    }
    if wa != 0 {
        s.push_str(&format!(" {wa:08X}"));
    }
    if is_posix {
        s.push(' ');
        s.push_str(&convert_posix_attrib_to_string(posix));
    }
    s
}

/// GetAttribString from List.cpp: 5-char "DRHSA" form, or full form in tech mode.
pub fn get_attrib_string(mut wa: u32, is_dir: bool, all_attribs: bool) -> String {
    use sz_core::prop::attrib::*;
    if is_dir {
        wa |= DIRECTORY;
    }
    if all_attribs {
        return convert_win_attrib_to_string(wa);
    }
    let f = |bit: u32, c: char| if wa & bit != 0 { c } else { '.' };
    [f(DIRECTORY, 'D'), f(READONLY, 'R'), f(HIDDEN, 'H'), f(SYSTEM, 'S'), f(ARCHIVE, 'A')].iter().collect()
}

/// Number of fraction digits a timestamp should be printed with (CArcTime::GetNumDigits).
pub fn time_num_digits(p: u8) -> i32 {
    match p {
        prec::UNIX | prec::DOS => 0,
        prec::HIGH_PREC => 9,
        prec::DEFAULT => 7,
        _ => (p as i32 - prec::BASE as i32).max(0),
    }
}

/// Normalizes a FileTime as CArcTime::Set_From_Prop does (unknown precision -> 0).
pub fn normalize_time(t: FileTime) -> FileTime {
    let mut t = t;
    if t.prec == 0 || t.prec > prec::NS || t.ns100 >= 100 {
        t.prec = 0;
        t.ns100 = 0;
    }
    t
}

/// ConvertPropVariantToShortString.
pub fn convert_prop_variant_to_short_string(v: &PropValue) -> String {
    match v {
        PropValue::Empty => String::new(),
        PropValue::Str(_) => "?".into(),
        PropValue::U32(x) => x.to_string(),
        PropValue::U64(x) => x.to_string(),
        PropValue::I64(x) => x.to_string(),
        PropValue::Time(t) => convert_utc_file_time_to_string2(t.ticks, 0, 0, 0),
        PropValue::Bool(b) => {
            if *b {
                "+".into()
            } else {
                "-".into()
            }
        }
        PropValue::Bytes(_) => "?:65".into(),
    }
}

/// ConvertPropertyToShortString2.
pub fn convert_property_to_short_string2(v: &PropValue, prop: PropId, mut level: i32) -> String {
    if let PropValue::Time(t) = v {
        let mut ns100 = 0u32;
        let mut num_digits = TIMESTAMP_PRINT_LEVEL_NTFS;
        let p = t.prec;
        if p != 0 && p <= prec::NS && t.ns100 < 100 {
            ns100 = t.ns100 as u32;
            if p == prec::UNIX || p == prec::DOS {
                num_digits = 0;
            } else if p == prec::HIGH_PREC {
                num_digits = 9;
            } else {
                num_digits = p as i32 - prec::BASE as i32;
                if num_digits < TIMESTAMP_PRINT_LEVEL_SEC {
                    num_digits = TIMESTAMP_PRINT_LEVEL_NTFS;
                }
            }
        }
        if t.ticks == 0 && ns100 == 0 {
            return String::new();
        }
        if level > num_digits {
            level = num_digits;
        }
        return convert_utc_file_time_to_string2(t.ticks, ns100, level, 0);
    }
    match (prop, v) {
        (PropId::Crc, PropValue::U32(x)) => return format!("{x:08X}"),
        (PropId::Attrib, PropValue::U32(x)) => return convert_win_attrib_to_string(*x),
        (PropId::PosixAttrib, PropValue::U32(x)) => return convert_posix_attrib_to_string(*x),
        (PropId::INode, PropValue::U64(x)) => return format!("{}-{}", x >> 48, x & ((1u64 << 48) - 1)),
        (PropId::Va, PropValue::U32(x)) => return format!("0x{x:X}"),
        (PropId::Va, PropValue::U64(x)) => return format!("0x{x:X}"),
        _ => {}
    }
    convert_prop_variant_to_short_string(v)
}

/// ConvertPropertyToString2.
pub fn convert_property_to_string2(v: &PropValue, prop: PropId, level: i32) -> String {
    match v {
        PropValue::Str(s) => s.clone(),
        _ => convert_property_to_short_string2(v, prop, level),
    }
}

/// Lower-case hex of raw data (ConvertDataToHex_Lower), used for byte properties.
pub fn data_to_hex_lower(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

// ---- Raw properties: ConvertNtSecureToString / ConvertNtReparseToString (PropIDUtils.cpp) ----

/// PrintItemInfo for a raw property with data (`dataSize != 0`): NT security and reparse data
/// are decoded, anything else is lower-case hex (or `data:<size>` above 64 bytes).
pub fn convert_raw_prop_to_string(prop: PropId, data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    if prop == PropId::NtSecure {
        return convert_nt_secure_to_string(data);
    }
    if prop == PropId::NtReparse
        && let Some(s) = convert_nt_reparse_to_string(data)
    {
        return s;
    }
    if data.len() > 64 { format!("data:{}", data.len()) } else { data_to_hex_lower(data) }
}

fn get16(p: &[u8], o: usize) -> u32 {
    u16::from_le_bytes([p[o], p[o + 1]]) as u32
}
fn get32(p: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([p[o], p[o + 1], p[o + 2], p[o + 3]])
}

const SID_NAMES: [&str; 22] = [
    "0",
    "Dialup",
    "Network",
    "Batch",
    "Interactive",
    "Logon",
    "Service",
    "Anonymous",
    "Proxy",
    "EnterpriseDC",
    "Self",
    "AuthenticatedUsers",
    "RestrictedCode",
    "TerminalServer",
    "RemoteInteractiveLogon",
    "ThisOrganization",
    "16",
    "IUserIIS",
    "LocalSystem",
    "LocalService",
    "NetworkService",
    "Domains",
];

const SID_32_NAMES: [(u32, &str); 22] = [
    (544, "Administrators"),
    (545, "Users"),
    (546, "Guests"),
    (547, "PowerUsers"),
    (548, "AccountOperators"),
    (549, "ServerOperators"),
    (550, "PrintOperators"),
    (551, "BackupOperators"),
    (552, "Replicators"),
    (553, "Backup Operators"),
    (554, "PreWindows2000CompatibleAccess"),
    (555, "RemoteDesktopUsers"),
    (556, "NetworkConfigurationOperators"),
    (557, "IncomingForestTrustBuilders"),
    (558, "PerformanceMonitorUsers"),
    (559, "PerformanceLogUsers"),
    (560, "WindowsAuthorizationAccessGroup"),
    (561, "TerminalServerLicenseServers"),
    (562, "DistributedCOMUsers"),
    (569, "CryptographicOperators"),
    (573, "EventLogReaders"),
    (574, "CertificateServiceDCOMAccess"),
];

const SID_21_NAMES: [(u32, &str); 15] = [
    (500, "Administrator"),
    (501, "Guest"),
    (502, "KRBTGT"),
    (512, "DomainAdmins"),
    (513, "DomainUsers"),
    (515, "DomainComputers"),
    (516, "DomainControllers"),
    (517, "CertPublishers"),
    (518, "SchemaAdmins"),
    (519, "EnterpriseAdmins"),
    (520, "GroupPolicyCreatorOwners"),
    (553, "RASandIASServers"),
    (553, "RASandIASServers"),
    (571, "AllowedRODCPasswordReplicationGroup"),
    (572, "DeniedRODCPasswordReplicationGroup"),
];

const SERVICES_TO_NAME: [([u32; 5], &str); 1] = [([0x38FB_89B5, 0xCBC2_8419, 0x6D23_6C5C, 0x6E77_0057, 0x8764_02C0], "TrustedInstaller")];

fn find_pair(pairs: &[(u32, &'static str)], id: u32) -> Option<&'static str> {
    pairs.iter().find(|(n, _)| *n == id).map(|(_, s)| *s)
}

/// ParseSid (`p` = the SID, `lim` bytes available).
fn parse_sid(s: &mut String, p: &[u8]) {
    let lim = p.len();
    if lim < 8 {
        s.push_str("ERROR");
        return;
    }
    if p[0] != 1 {
        s.push_str("UNSUPPORTED");
        return;
    }
    let num = p[1] as usize;
    if 8 + num * 4 > lim {
        s.push_str("ERROR");
        return;
    }
    let authority = u32::from_be_bytes([p[4], p[5], p[6], p[7]]);
    if p[2] == 0 && p[3] == 0 && authority == 5 && num >= 1 {
        let v0 = get32(p, 8);
        if let Some(n) = SID_NAMES.get(v0 as usize) {
            s.push_str(n);
            return;
        }
        if v0 == 32
            && num == 2
            && let Some(n) = find_pair(&SID_32_NAMES, get32(p, 12))
        {
            s.push_str(n);
            return;
        }
        if v0 == 21
            && num == 5
            && let Some(n) = find_pair(&SID_21_NAMES, get32(p, 8 + 4 * 4))
        {
            s.push_str(n);
            return;
        }
        if v0 == 80 && num == 6 {
            for (ids, n) in SERVICES_TO_NAME {
                if (0..5).all(|j| ids[j] == get32(p, 8 + 4 + j * 4)) {
                    s.push_str(n);
                    return;
                }
            }
        }
    }
    s.push_str("S-1-");
    if p[2] == 0 && p[3] == 0 {
        s.push_str(&authority.to_string());
    } else {
        s.push_str("0x");
        for &b in &p[2..8] {
            s.push_str(&format!("{b:02X}"));
        }
    }
    for i in 0..num {
        s.push('-');
        s.push_str(&get32(p, 8 + i * 4).to_string());
    }
}

/// ParseOwner.
fn parse_owner(s: &mut String, p: &[u8], pos: u32) {
    if pos as usize > p.len() {
        s.push_str("ERROR");
        return;
    }
    parse_sid(s, &p[pos as usize..]);
}

/// ParseAcl.
fn parse_acl(s: &mut String, p: &[u8], str_name: &str, flags: u32, offset: usize) {
    let control = get16(p, 2);
    if flags & control == 0 {
        return;
    }
    let pos = get32(p, offset) as usize;
    s.push(' ');
    s.push_str(str_name);
    if pos >= p.len() {
        return;
    }
    let p = &p[pos..];
    if p.len() < 8 || get16(p, 0) != 2 {
        return;
    }
    s.push_str(&get32(p, 4).to_string());
}

const MY_SE_DACL_PRESENT: u32 = 0x0004;
const MY_SE_SACL_PRESENT: u32 = 0x0010;

/// ConvertNtSecureToString.
pub fn convert_nt_secure_to_string(data: &[u8]) -> String {
    let mut s = String::new();
    let size = data.len();
    if !(20..=(1 << 18)).contains(&size) {
        s.push_str("ERROR");
        return s;
    }
    if get16(data, 0) != 1 {
        s.push_str("UNSUPPORTED");
        return s;
    }
    parse_owner(&mut s, data, get32(data, 4));
    s.push(' ');
    parse_owner(&mut s, data, get32(data, 8));
    parse_acl(&mut s, data, "s:", MY_SE_SACL_PRESENT, 12);
    parse_acl(&mut s, data, "d:", MY_SE_DACL_PRESENT, 16);
    s.push(' ');
    s.push_str(&size.to_string());
    s
}

const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
const IO_REPARSE_TAG_LX_SYMLINK: u32 = 0xA000_001D;
const LX_SYMLINK_VERSION_2: u32 = 2;

const REPARSE_TAGS: [(u32, &str); 25] = [
    (0xA000_0003, "MOUNT_POINT"),
    (0xC000_0004, "HSM"),
    (0x8000_0005, "DRIVE_EXTENDER"),
    (0x8000_0006, "HSM2"),
    (0x8000_0007, "SIS"),
    (0x8000_0008, "WIM"),
    (0x8000_0009, "CSV"),
    (0x8000_000A, "DFS"),
    (0x8000_000B, "FILTER_MANAGER"),
    (0xA000_000C, "SYMLINK"),
    (0xA000_0010, "IIS_CACHE"),
    (0x8000_0012, "DFSR"),
    (0x8000_0013, "DEDUP"),
    (0xC000_0014, "APPXSTRM"),
    (0x8000_0014, "NFS"),
    (0x8000_0015, "FILE_PLACEHOLDER"),
    (0x8000_0016, "DFM"),
    (0x8000_0017, "WOF"),
    (0x8000_0018, "WCI"),
    (0x8000_001B, "APPEXECLINK"),
    (0xA000_001D, "LX_SYMLINK"),
    (0x8000_0023, "AF_UNIX"),
    (0x8000_0024, "LX_FIFO"),
    (0x8000_0025, "LX_CHR"),
    (0x8000_0026, "LX_BLK"),
];

/// CReparseAttr (the fields ConvertNtReparseToString uses).
struct ReparseAttr {
    tag: u32,
    flags: u32,
    minor_error: bool,
    subs_name: Vec<u16>,
    print_name: Vec<u16>,
    wsl_name: Vec<u8>,
}

/// GetString: UTF-16LE up to `len` chars or the first NUL.
fn reparse_get_string(p: &[u8], len: usize) -> Vec<u16> {
    (0..len).map(|i| get16(p, i * 2) as u16).take_while(|&c| c != 0).collect()
}

impl ReparseAttr {
    /// CReparseAttr::Parse.
    fn parse(p: &[u8]) -> Option<ReparseAttr> {
        if p.len() < 8 {
            return None;
        }
        let tag = get32(p, 0);
        let mut a = ReparseAttr {
            tag,
            flags: 0,
            minor_error: get16(p, 6) != 0,
            subs_name: Vec::new(),
            print_name: Vec::new(),
            wsl_name: Vec::new(),
        };
        let mut len = get16(p, 4) as usize;
        let mut p = &p[8..];
        if len != p.len() {
            return None;
        }
        if tag != IO_REPARSE_TAG_MOUNT_POINT && tag != IO_REPARSE_TAG_SYMLINK && tag != IO_REPARSE_TAG_LX_SYMLINK {
            return None;
        }
        if tag == IO_REPARSE_TAG_LX_SYMLINK {
            if len < 4 || get32(p, 0) != LX_SYMLINK_VERSION_2 {
                return None;
            }
            let name = &p[4..len];
            let n = name.iter().position(|&c| c == 0).unwrap_or(name.len());
            a.wsl_name = name[..n].to_vec();
            a.minor_error = n != name.len();
            return Some(a);
        }
        if len < 8 {
            return None;
        }
        let sub_offs = get16(p, 0) as usize;
        let sub_len = get16(p, 2) as usize;
        let print_offs = get16(p, 4) as usize;
        let print_len = get16(p, 6) as usize;
        len -= 8;
        p = &p[8..];
        if tag == IO_REPARSE_TAG_SYMLINK {
            if len < 4 {
                return None;
            }
            a.flags = get32(p, 0);
            len -= 4;
            p = &p[4..];
        }
        if sub_offs & 1 != 0 || sub_offs > len || len - sub_offs < sub_len {
            return None;
        }
        if print_offs & 1 != 0 || print_offs > len || len - print_offs < print_len {
            return None;
        }
        a.subs_name = reparse_get_string(&p[sub_offs..], sub_len >> 1);
        a.print_name = reparse_get_string(&p[print_offs..], print_len >> 1);
        Some(a)
    }

    fn is_sym_link_wsl(&self) -> bool {
        self.tag == IO_REPARSE_TAG_LX_SYMLINK
    }

    /// CReparseAttr::GetPath (non-Windows build: only '/' is a path separator for IsDrivePath).
    fn get_path(&self) -> Vec<u16> {
        if self.is_sym_link_wsl() {
            // ConvertUTF8ToUnicode (invalid bytes are escaped as 7-Zip does)
            #[cfg(feature = "registry")]
            return sz_formats::common::utf_convert::utf8_to_unicode(&self.wsl_name).encode_utf16().collect();
            #[cfg(not(feature = "registry"))]
            return String::from_utf8_lossy(&self.wsl_name).encode_utf16().collect();
        }
        let mut s = self.subs_name.clone();
        let link_prefix: Vec<u16> = "\\??\\".encode_utf16().collect();
        if s.starts_with(&link_prefix) {
            let unc: Vec<u16> = "\\??\\UNC\\".encode_utf16().collect();
            let is_unc = s.len() >= unc.len() && s[..unc.len()].iter().zip(&unc).all(|(&a, &b)| char_lower_ascii(a) == char_lower_ascii(b));
            if is_unc {
                s.drain(..6);
                s[0] = b'\\' as u16;
            } else {
                s[1] = b'\\' as u16;
                let rest = &s[4..];
                let is_letter = |c: u16| ((c | 0x20).wrapping_sub(b'a' as u16)) <= (b'z' - b'a') as u16;
                if rest.len() >= 3 && is_letter(rest[0]) && rest[1] == b':' as u16 && rest[2] == b'/' as u16 {
                    s.drain(..4);
                }
            }
        }
        s
    }

    /// CReparseAttr::IsOkNamePair.
    fn is_ok_name_pair(&self) -> bool {
        let link_prefix: Vec<u16> = "\\??\\".encode_utf16().collect();
        if self.subs_name.starts_with(&link_prefix) && self.print_name == self.get_path() {
            return true;
        }
        self.subs_name == self.print_name
    }
}

/// A link parsed from kpidNtReparse data (CLinkInfo::Parse_from_WindowsReparseData).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReparseLink {
    /// GetPath(), with the Windows separators converted to '/'.
    pub path: String,
    /// IO_REPARSE_TAG_LX_SYMLINK (k_LinkType_WSL).
    pub is_wsl: bool,
    /// IO_REPARSE_TAG_MOUNT_POINT (k_LinkType_Junction).
    pub is_junction: bool,
    /// WSL: the name does not start with '/'; Windows: Flags == Z7_WIN_SYMLINK_FLAG_RELATIVE.
    pub is_relative: bool,
}

/// CLinkInfo::Parse_from_WindowsReparseData (the link part): `None` if the data is not a
/// mount point / symlink / WSL symlink reparse point.
pub fn parse_reparse_link(data: &[u8]) -> Option<ReparseLink> {
    let a = ReparseAttr::parse(data)?;
    let path = String::from_utf16_lossy(&a.get_path());
    if a.is_sym_link_wsl() {
        let is_relative = a.wsl_name.first() != Some(&b'/');
        return Some(ReparseLink { path, is_wsl: true, is_junction: false, is_relative });
    }
    const SYMLINK_FLAG_RELATIVE: u32 = 1;
    Some(ReparseLink {
        path: path.replace('\\', "/"),
        is_wsl: false,
        is_junction: a.tag == IO_REPARSE_TAG_MOUNT_POINT,
        is_relative: a.flags == SYMLINK_FLAG_RELATIVE,
    })
}

fn char_lower_ascii(c: u16) -> u16 {
    if (b'A' as u16..=b'Z' as u16).contains(&c) { c + 0x20 } else { c }
}

/// ConvertNtReparseToString.
pub fn convert_nt_reparse_to_string(data: &[u8]) -> Option<String> {
    let mut s = String::new();
    if let Some(attr) = ReparseAttr::parse(data) {
        if attr.is_sym_link_wsl() {
            s.push_str("WSL: ");
            s.push_str(&String::from_utf16_lossy(&attr.get_path()));
        } else {
            if attr.tag != IO_REPARSE_TAG_SYMLINK {
                s.push_str("Junction: ");
            }
            s.push_str(&String::from_utf16_lossy(&attr.get_path()));
            if s.is_empty() {
                s.push_str("Link: ");
            }
            if !attr.is_ok_name_pair() {
                s.push_str(" : ");
                s.push_str(&String::from_utf16_lossy(&attr.print_name));
            }
        }
        if attr.minor_error {
            s.push_str(" : MINOR_ERROR");
        }
        return Some(s);
    }
    if data.len() < 8 {
        return None;
    }
    let tag = get32(data, 0);
    let len = get16(data, 4) as usize;
    if len + 8 > data.len() || get16(data, 6) != 0 {
        return None;
    }
    match find_pair(&REPARSE_TAGS, tag) {
        Some(n) => s.push_str(n),
        None => s.push_str(&format!("REPARSE:{tag:08X}")),
    }
    s.push(':');
    s.push_str(&len.to_string());
    if len != 0 {
        s.push(' ');
        for (i, b) in data[8..8 + len].iter().enumerate() {
            if i >= 16 {
                s.push_str("...");
                break;
            }
            s.push_str(&format!("{b:02X}"));
        }
    }
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn attribs() {
        assert_eq!(convert_win_attrib_to_string(0x41ED_8010), "D drwxr-xr-x");
        assert_eq!(convert_win_attrib_to_string(0x81A4_8000), " -rw-r--r--");
        assert_eq!(convert_win_attrib_to_string(0x20), "A");
        assert_eq!(convert_posix_attrib_to_string(0o104755), "-rwsr-xr-x");
        assert_eq!(get_attrib_string(0x20, false, false), "....A");
        assert_eq!(get_attrib_string(0, true, false), "D....");
    }
    #[test]
    fn time_utc() {
        // 2026-12-18 09:32:51.6297163 UTC
        let t = FileTime::from_unix(1_797_586_371, 629_716_300);
        assert_eq!(
            convert_utc_file_time_to_string2(t.ticks, 0, 7, TIMESTAMP_FLAGS_FORCE_UTC | TIMESTAMP_FLAGS_DISABLE_Z),
            "2026-12-18 09:32:51.6297163"
        );
        assert_eq!(convert_utc_file_time_to_string2(t.ticks, 0, 0, TIMESTAMP_FLAGS_FORCE_UTC), "2026-12-18 09:32:51Z");
        assert_eq!(
            convert_utc_file_time_to_string2(t.ticks, 5, 9, TIMESTAMP_FLAGS_FORCE_UTC | TIMESTAMP_FLAGS_DISABLE_Z),
            "2026-12-18 09:32:51.629716305"
        );
    }
    #[test]
    fn short() {
        assert_eq!(convert_property_to_short_string2(&PropValue::U32(0x363A3020), PropId::Crc, 9), "363A3020");
        assert_eq!(convert_property_to_short_string2(&PropValue::Bool(false), PropId::Encrypted, 9), "-");
        assert_eq!(convert_property_to_short_string2(&PropValue::U64(34), PropId::Offset, 9), "34");
    }
}
