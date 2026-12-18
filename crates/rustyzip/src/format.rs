//! Port of 7z2606-src/CPP/7zip/UI/FileManager/PanelListNotify.cpp (ConvertSizeToString, IsSizeProp),
//! PanelSort.cpp (CompareFileNames_ForFolderList), UI/Common/PropIDUtils.cpp
//! (ConvertWinAttribToString, ConvertPosixAttribToString, ConvertPropertyToShortString2),
//! ProgressDialog2.cpp (GetTimeString, ConvertSizeToString) and OverwriteDialog.cpp (AddSizeValue).

use std::cmp::Ordering;
use sz_core::{FileTime, PropId, PropValue};

/// Timestamp print levels (kTimestampPrintLevel_*).
pub const TS_LEVEL_DAY: i32 = -3;
pub const TS_LEVEL_MIN: i32 = -2;
pub const TS_LEVEL_SEC: i32 = -1;
pub const TS_LEVEL_NTFS: i32 = 7;
pub const TS_LEVEL_NS: i32 = 9;

/// FM list size format: digits grouped by 3 with spaces ("1 234 567").
pub fn size_to_string(v: u64) -> String {
    sz_core::util::format_grouped(v)
}

/// PanelListNotify.cpp IsSizeProp.
pub fn is_size_prop(p: PropId) -> bool {
    use PropId::*;
    matches!(
        p,
        Size | PackSize
            | NumSubDirs
            | NumSubFiles
            | Offset
            | Links
            | NumBlocks
            | NumVolumes
            | PhySize
            | HeadersSize
            | TotalSize
            | FreeSpace
            | ClusterSize
            | NumErrors
            | NumStreams
            | NumAltStreams
            | AltStreamsSize
            | VirtualSize
            | UnpackSize
            | TotalPhySize
            | TailSize
            | EmbeddedStubSize
    )
}

/// Is the column right-aligned (GetColumnAlign in PanelItems.cpp: numbers right, times left).
pub fn is_right_aligned(p: PropId, sample: &PropValue) -> bool {
    match p {
        PropId::CTime | PropId::ATime | PropId::MTime | PropId::ChangeTime => false,
        _ => is_size_prop(p) || matches!(sample, PropValue::U32(_) | PropValue::U64(_) | PropValue::I64(_)),
    }
}

/// g_Timestamp_Show_UTC (PropVariantConv.cpp): View > time popup > "UTC". Not persisted.
static SHOW_UTC: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn show_utc() -> bool {
    SHOW_UTC.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn set_show_utc(v: bool) {
    SHOW_UTC.store(v, std::sync::atomic::Ordering::Relaxed);
}

/// ConvertUtcFileTimeToString2 at the given level: local time, or UTC with a 'Z' suffix
/// when "UTC" is checked.
pub fn time_to_string(t: &FileTime, level: i32) -> String {
    let utc = show_utc();
    let (y, mo, d, h, mi, s) = if utc { t.to_utc_parts() } else { t.to_local_parts() };
    let mut out = format!("{y:04}-{mo:02}-{d:02}");
    if level != TS_LEVEL_DAY {
        out.push_str(&format!(" {h:02}:{mi:02}"));
    }
    if level > TS_LEVEL_MIN {
        out.push_str(&format!(":{s:02}"));
    }
    if level > 0 {
        let frac = (t.ticks % sz_core::time::TICKS_PER_SEC) * 100 + t.ns100 as u64;
        let digits = format!("{frac:09}");
        out.push('.');
        out.push_str(&digits[..(level as usize).min(9)]);
    }
    if utc {
        out.push('Z');
    }
    out
}

/// ConvertPropertyToShortString2 for time props: clamps the level by the value's precision.
pub fn prop_time_to_string(t: &FileTime, level: i32) -> String {
    if t.ticks == 0 && t.ns100 == 0 {
        return String::new();
    }
    use sz_core::time::prec;
    let mut num_digits = TS_LEVEL_NTFS;
    let p = t.prec;
    if p != 0 && p <= prec::NS {
        if p == prec::UNIX || p == prec::DOS {
            num_digits = 0;
        } else if p == prec::HIGH_PREC {
            num_digits = 9;
        } else if p >= prec::BASE {
            num_digits = p as i32 - prec::BASE as i32;
            if num_digits < TS_LEVEL_SEC {
                num_digits = TS_LEVEL_NTFS;
            }
        }
    }
    let level = level.min(num_digits);
    time_to_string(t, level)
}

const WIN_ATTRIB_CHARS: &[u8; 30] = b"RHS8DAdNTsLCOIEVvX.PU.M......B";
const POSIX_TYPES: &[u8; 16] = b"0pc3d5b7-9lBsDEF";

/// ConvertPosixAttribToString.
pub fn posix_attrib_to_string(a: u32) -> String {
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
    let mut out = String::from_utf8(s).unwrap_or_default();
    let hi = a & !0xFFFF;
    if hi != 0 {
        out.push_str(&format!(" {hi:08X}"));
    }
    out
}

/// ConvertWinAttribToString.
pub fn win_attrib_to_string(wa: u32) -> String {
    let mut wa = wa;
    let is_posix = wa & 0x8000 != 0;
    let mut posix = 0;
    if is_posix {
        posix = wa >> 16;
        if wa & 0xF000_0000 != 0 {
            wa &= 0x3FFF;
        }
    }
    let mut s = String::new();
    for i in 0..30u32 {
        let flag = 1u32 << i;
        if wa & flag != 0 {
            let c = WIN_ATTRIB_CHARS[i as usize];
            if c != b'.' {
                wa &= !flag;
                s.push(c as char);
            }
        }
    }
    if wa != 0 {
        s.push_str(&format!(" {wa:08X}"));
    }
    if is_posix {
        s.push(' ');
        s.push_str(&posix_attrib_to_string(posix));
    }
    s
}

/// Text of a property value for the list view (CPanel::SetItemText logic).
pub fn prop_to_display(p: PropId, v: &PropValue, ts_level: i32) -> String {
    match v {
        PropValue::Empty => String::new(),
        PropValue::U32(_) | PropValue::U64(_) if is_size_prop(p) => size_to_string(v.as_u64().unwrap_or(0)),
        PropValue::Str(s) => s.replace(['\n', '\r'], " "),
        PropValue::Time(t) => prop_time_to_string(t, ts_level),
        PropValue::U32(x) => match p {
            PropId::Crc => format!("{x:08X}"),
            PropId::Attrib => win_attrib_to_string(*x),
            PropId::PosixAttrib => posix_attrib_to_string(*x),
            _ => x.to_string(),
        },
        PropValue::U64(x) => match p {
            PropId::INode => format!("{}-{}", x >> 48, x & ((1u64 << 48) - 1)),
            PropId::Va => format!("0x{x:X}"),
            _ => x.to_string(),
        },
        PropValue::I64(x) => x.to_string(),
        PropValue::Bool(b) => if *b { "+" } else { "-" }.to_string(),
        // Raw properties (IArchiveGetRawProps): hex / "data:N", NT security and reparse decoded
        // (PropIDUtils.cpp ConvertRawProp...).
        PropValue::Bytes(b) => sz_ui_common::prop_id_utils::convert_raw_prop_to_string(p, b).replace(['\n', '\r'], " "),
    }
}

/// Text for a property in the Properties dialog (ConvertPropertyToString2: full precision times).
pub fn prop_to_full_string(p: PropId, v: &PropValue) -> String {
    match v {
        PropValue::Time(t) => prop_time_to_string(t, TS_LEVEL_NS),
        PropValue::Bytes(b) => sz_ui_common::prop_id_utils::convert_raw_prop_to_string(p, b),
        PropValue::U32(_) | PropValue::U64(_) if is_size_prop(p) => {
            // Properties dialog prints plain numbers.
            v.as_u64().unwrap_or(0).to_string()
        }
        _ => prop_to_display(p, v, TS_LEVEL_NS),
    }
}

/// Upper-cases one char like MyCharUpper (simple case mapping).
#[inline]
fn char_upper(c: char) -> char {
    if c.is_ascii() { c.to_ascii_uppercase() } else { c.to_uppercase().next().unwrap_or(c) }
}

/// CompareFileNames_ForFolderList: case-insensitive, digit runs compared numerically.
pub fn compare_file_names(a: &str, b: &str) -> Ordering {
    let s1: Vec<char> = a.chars().collect();
    let s2: Vec<char> = b.chars().collect();
    let (mut i, mut j) = (0usize, 0usize);
    let at = |v: &Vec<char>, k: usize| -> char { if k < v.len() { v[k] } else { '\0' } };
    loop {
        let mut c1 = at(&s1, i);
        let mut c2 = at(&s2, j);
        if c1.is_ascii_digit() && c2.is_ascii_digit() {
            while at(&s1, i) == '0' {
                i += 1;
            }
            while at(&s2, j) == '0' {
                j += 1;
            }
            let mut len1 = 0;
            let mut len2 = 0;
            while at(&s1, i + len1).is_ascii_digit() {
                len1 += 1;
            }
            while at(&s2, j + len2).is_ascii_digit() {
                len2 += 1;
            }
            if len1 != len2 {
                return len1.cmp(&len2);
            }
            while len1 > 0 {
                let (d1, d2) = (at(&s1, i), at(&s2, j));
                if d1 != d2 {
                    return d1.cmp(&d2);
                }
                i += 1;
                j += 1;
                len1 -= 1;
            }
            c1 = at(&s1, i);
            c2 = at(&s2, j);
        }
        i += 1;
        j += 1;
        if c1 != c2 {
            let u1 = char_upper(c1);
            let u2 = char_upper(c2);
            if u1 != u2 {
                return u1.cmp(&u2);
            }
        }
        if c1 == '\0' {
            return Ordering::Equal;
        }
    }
}

/// Extension part (from last dot) for kpidExtension sorting (GetExtensionPtr).
pub fn extension_of(name: &str) -> &str {
    match name.rfind('.') {
        Some(p) => &name[p..],
        None => "",
    }
}

/// PropVariant comparison used for non-name columns (prop1.Compare(prop2) / MyStringCompareNoCase).
pub fn compare_props(a: &PropValue, b: &PropValue) -> Ordering {
    fn rank(v: &PropValue) -> u8 {
        match v {
            PropValue::Empty => 0,
            PropValue::Bool(_) => 1,
            PropValue::U32(_) => 2,
            PropValue::U64(_) => 3,
            PropValue::I64(_) => 4,
            PropValue::Time(_) => 5,
            PropValue::Str(_) => 6,
            PropValue::Bytes(_) => 7,
        }
    }
    match (a, b) {
        (PropValue::Bool(x), PropValue::Bool(y)) => x.cmp(y),
        (PropValue::U32(x), PropValue::U32(y)) => x.cmp(y),
        (PropValue::U64(x), PropValue::U64(y)) => x.cmp(y),
        (PropValue::I64(x), PropValue::I64(y)) => x.cmp(y),
        (PropValue::Time(x), PropValue::Time(y)) => (x.ticks, x.ns100).cmp(&(y.ticks, y.ns100)),
        (PropValue::Str(x), PropValue::Str(y)) => {
            let xl = x.to_lowercase();
            let yl = y.to_lowercase();
            xl.cmp(&yl)
        }
        (PropValue::Bytes(x), PropValue::Bytes(y)) => x.cmp(y),
        _ => rank(a).cmp(&rank(b)),
    }
}

/// ProgressDialog2.cpp GetTimeString: "HH:MM:SS".
pub fn time_span_string(secs: u64) -> String {
    let hours = secs / 3600;
    let rem = secs - hours * 3600;
    let (m, s) = (rem / 60, rem % 60);
    format!("{hours:02}:{m:02}:{s:02}")
}

/// ProgressDialog2.cpp ConvertSizeToString: "123 MB" style with thresholds of 100000 units.
pub fn progress_size_string(v: u64) -> String {
    let (v, c) = if v >= (100000u64 << 20) {
        (v >> 30, Some('G'))
    } else if v >= (100000u64 << 10) {
        (v >> 20, Some('M'))
    } else if v >= 100000 {
        (v >> 10, Some('K'))
    } else {
        (v, None)
    };
    match c {
        Some(c) => format!("{v} {c}B"),
        None => v.to_string(),
    }
}

/// ProgressDialog2.cpp speed formatting.
pub fn speed_string(bytes_per_sec: u64) -> String {
    let v = bytes_per_sec;
    if v >= (10000u64 << 10) {
        format!("{} MB/s", v >> 20)
    } else if v >= 10000 {
        format!("{} KB/s", v >> 10)
    } else {
        format!("{v} B/s")
    }
}

/// OverwriteDialog.cpp AddSizeValue: "1234 bytes : 1 KiB".
pub fn overwrite_size_string(value: u64) -> String {
    let mut s = format!("{value} bytes");
    if value >= 1 << 10 {
        let (v, c) = if value >= (10u64 << 30) {
            (value >> 30, 'G')
        } else if value >= (10 << 20) {
            (value >> 20, 'M')
        } else {
            (value >> 10, 'K')
        };
        s.push_str(&format!(" : {v} {c}iB"));
    }
    s
}

/// Reduces a long string in the middle with "..." (ReduceString in ProgressDialog2.cpp).
pub fn reduce_string(s: &str, size: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= size || size < 4 {
        return s.to_string();
    }
    let keep = size - 3;
    let left = keep / 2;
    let right = keep - left;
    let mut out: String = chars[..left].iter().collect();
    out.push_str("...");
    out.extend(chars[chars.len() - right..].iter());
    out
}

/// MyFormatNew: replaces "{0}" with the argument.
pub fn fmt1(template: &str, arg: &str) -> String {
    template.replace("{0}", arg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(size_to_string(0), "0");
        assert_eq!(size_to_string(12), "12");
        assert_eq!(size_to_string(123), "123");
        assert_eq!(size_to_string(1234), "1 234");
        assert_eq!(size_to_string(1234567890), "1 234 567 890");
        assert_eq!(progress_size_string(99999), "99999");
        assert_eq!(progress_size_string(100000), "97 KB");
        assert_eq!(progress_size_string(200 << 20), "200 MB");
        assert_eq!(speed_string(5000), "5000 B/s");
        assert_eq!(speed_string(50 << 20), "50 MB/s");
        assert_eq!(overwrite_size_string(100), "100 bytes");
        assert_eq!(overwrite_size_string(2048), "2048 bytes : 2 KiB");
    }

    #[test]
    fn times() {
        assert_eq!(time_span_string(0), "00:00:00");
        assert_eq!(time_span_string(3725), "01:02:05");
        let t = FileTime::from_unix(1_700_000_000, 0);
        let s = time_to_string(&t, TS_LEVEL_MIN);
        assert_eq!(s.len(), "YYYY-MM-DD HH:MM".len());
        assert_eq!(&s[4..5], "-");
        assert_eq!(&s[10..11], " ");
        assert_eq!(&s[13..14], ":");
        let s2 = time_to_string(&t, TS_LEVEL_SEC);
        assert!(s2.starts_with(&s));
        assert_eq!(s2.len(), 19);
        assert_eq!(time_to_string(&t, TS_LEVEL_DAY).len(), 10);
        let empty = FileTime::new(0);
        assert_eq!(prop_time_to_string(&empty, TS_LEVEL_MIN), "");
    }

    #[test]
    fn name_compare() {
        use Ordering::*;
        assert_eq!(compare_file_names("abc", "ABC"), Equal);
        assert_eq!(compare_file_names("a", "B"), Less);
        assert_eq!(compare_file_names("file2", "file10"), Less);
        assert_eq!(compare_file_names("file010", "file9"), Greater);
        assert_eq!(compare_file_names("file", "file1"), Less);
        assert_eq!(compare_file_names("Zeta", "alpha"), Greater);
        let mut v = vec!["b10", "B2", "a", "b1"];
        v.sort_by(|a, b| compare_file_names(a, b));
        assert_eq!(v, vec!["a", "b1", "B2", "b10"]);
    }

    #[test]
    fn attribs() {
        assert_eq!(posix_attrib_to_string(0o100644), "-rw-r--r--");
        assert_eq!(posix_attrib_to_string(0o040755), "drwxr-xr-x");
        assert_eq!(posix_attrib_to_string(0o104755), "-rwsr-xr-x");
        assert_eq!(win_attrib_to_string(0x20), "A");
        assert_eq!(win_attrib_to_string(0x10 | 0x8000 | (0o040755 << 16)), "D drwxr-xr-x");
        assert_eq!(win_attrib_to_string(0x01 | 0x02), "RH");
    }

    #[test]
    fn reduce() {
        assert_eq!(reduce_string("abcdef", 10), "abcdef");
        assert_eq!(reduce_string("abcdefghijkl", 9), "abc...jkl");
    }

    #[test]
    fn prop_display() {
        assert_eq!(prop_to_display(PropId::Size, &PropValue::U64(1234567), TS_LEVEL_MIN), "1 234 567");
        assert_eq!(prop_to_display(PropId::Crc, &PropValue::U32(0xABCDEF), TS_LEVEL_MIN), "00ABCDEF");
        assert_eq!(prop_to_display(PropId::Encrypted, &PropValue::Bool(true), TS_LEVEL_MIN), "+");
        assert_eq!(prop_to_display(PropId::Method, &PropValue::Str("LZMA2:24".into()), TS_LEVEL_MIN), "LZMA2:24");
    }
}
