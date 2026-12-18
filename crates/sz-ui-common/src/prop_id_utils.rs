//! Port of 7z2606-src/CPP/7zip/UI/Common/PropIDUtils.cpp and the time / short-string formatting
//! of CPP/Windows/PropVariantConv.cpp (used by `l`, `l -slt` and the GUI columns).

use std::sync::atomic::{AtomicBool, Ordering};
use sz_core::time::{local_offset_secs, prec, TICKS_PER_SEC};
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
                if level >= TIMESTAMP_PRINT_LEVEL_NTFS + 1 {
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
        PropValue::Bool(b) => if *b { "+".into() } else { "-".into() },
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
        assert_eq!(convert_utc_file_time_to_string2(t.ticks, 5, 9, TIMESTAMP_FLAGS_FORCE_UTC | TIMESTAMP_FLAGS_DISABLE_Z), "2026-12-18 09:32:51.629716305");
    }
    #[test]
    fn short() {
        assert_eq!(convert_property_to_short_string2(&PropValue::U32(0x363A3020), PropId::Crc, 9), "363A3020");
        assert_eq!(convert_property_to_short_string2(&PropValue::Bool(false), PropId::Encrypted, 9), "-");
        assert_eq!(convert_property_to_short_string2(&PropValue::U64(34), PropId::Offset, 9), "34");
    }
}
