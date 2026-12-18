//! FILETIME handling. Port of the relevant parts of 7z2606-src/CPP/Windows/TimeUtils.cpp.

/// 100-ns intervals between 1601-01-01 and 1970-01-01.
pub const UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
pub const TICKS_PER_SEC: u64 = 10_000_000;

/// Time precision codes (k_PropVar_TimePrec_*).
pub mod prec {
    pub const DEFAULT: u8 = 0;
    pub const UNIX: u8 = 1;
    pub const DOS: u8 = 2;
    pub const HIGH_PREC: u8 = 3;
    pub const BASE: u8 = 16; // BASE + n => 10^-n seconds
    pub const NS: u8 = BASE + 9;
    pub const US: u8 = BASE + 6;
    pub const HUNDRED_NS: u8 = BASE + 7;
}

/// Windows FILETIME (100ns ticks since 1601-01-01 UTC) plus precision and extra
/// nanoseconds (0..99) for formats storing ns precision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, PartialOrd, Ord, Hash)]
pub struct FileTime {
    pub ticks: u64,
    pub prec: u8,
    pub ns100: u8,
}

impl FileTime {
    pub const fn new(ticks: u64) -> Self {
        FileTime { ticks, prec: 0, ns100: 0 }
    }
    pub const fn with_prec(ticks: u64, prec: u8) -> Self {
        FileTime { ticks, prec, ns100: 0 }
    }

    pub fn from_unix(secs: i64, nanos: u32) -> Self {
        let t = (secs as i128) * TICKS_PER_SEC as i128 + UNIX_EPOCH_TICKS as i128 + (nanos / 100) as i128;
        FileTime {
            ticks: t.clamp(0, u64::MAX as i128) as u64,
            prec: prec::NS,
            ns100: (nanos % 100) as u8,
        }
    }

    pub fn from_unix_secs(secs: i64) -> Self {
        let mut t = Self::from_unix(secs, 0);
        t.prec = prec::UNIX;
        t
    }

    /// Returns (seconds since unix epoch, nanoseconds).
    pub fn to_unix(&self) -> (i64, u32) {
        let rel = self.ticks as i128 - UNIX_EPOCH_TICKS as i128;
        let secs = rel.div_euclid(TICKS_PER_SEC as i128) as i64;
        let rem = rel.rem_euclid(TICKS_PER_SEC as i128) as u32;
        (secs, rem * 100 + self.ns100 as u32)
    }

    pub fn from_system(t: std::time::SystemTime) -> Self {
        match t.duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => Self::from_unix(d.as_secs() as i64, d.subsec_nanos()),
            Err(e) => {
                let d = e.duration();
                let mut secs = -(d.as_secs() as i64);
                let mut ns = d.subsec_nanos();
                if ns > 0 {
                    secs -= 1;
                    ns = 1_000_000_000 - ns;
                }
                Self::from_unix(secs, ns)
            }
        }
    }

    pub fn to_system(&self) -> std::time::SystemTime {
        let (s, ns) = self.to_unix();
        if s >= 0 {
            std::time::UNIX_EPOCH + std::time::Duration::new(s as u64, ns)
        } else {
            std::time::UNIX_EPOCH - std::time::Duration::from_secs((-s) as u64)
                + std::time::Duration::from_nanos(ns as u64)
        }
    }

    /// DOS date/time (local time in the archive's view; 7-Zip treats it as local time).
    pub fn from_dos(dos: u32) -> Option<Self> {
        let sec = ((dos & 0x1F) * 2) as i64;
        let min = ((dos >> 5) & 0x3F) as i64;
        let hour = ((dos >> 11) & 0x1F) as i64;
        let day = ((dos >> 16) & 0x1F) as i64;
        let mon = ((dos >> 21) & 0xF) as i64;
        let year = ((dos >> 25) & 0x7F) as i64 + 1980;
        if day == 0 || mon == 0 || mon > 12 || hour > 23 || min > 59 || sec > 59 {
            return None;
        }
        let days = days_from_civil(year, mon, day);
        let local_secs = days * 86400 + hour * 3600 + min * 60 + sec;
        let utc = local_secs - local_offset_secs(local_secs);
        let mut t = FileTime::from_unix(utc, 0);
        t.prec = prec::DOS;
        Some(t)
    }

    /// Converts to DOS time (local). Rounds up odd seconds like 7-Zip (FileTime_To_DosTime).
    pub fn to_dos(&self) -> u32 {
        let (utc, _ns) = self.to_unix();
        // 7-Zip (non-Windows FileTime_To_DosTime) adds (2s - 1 tick), floors to seconds and
        // stores sec/2: equivalent to decomposing floor_secs + 1.
        let local = utc + local_offset_secs(utc) + 1;
        let days = local.div_euclid(86400);
        let rem = local.rem_euclid(86400);
        let (y, m, d) = civil_from_days(days);
        if y < 1980 {
            return (1 << 21) | (1 << 16);
        }
        if y > 2107 {
            return 0xFF9F_BF7D;
        }
        let hour = rem / 3600;
        let min = (rem % 3600) / 60;
        let sec = rem % 60;
        (((y - 1980) as u32) << 25)
            | ((m as u32) << 21)
            | ((d as u32) << 16)
            | ((hour as u32) << 11)
            | ((min as u32) << 5)
            | ((sec / 2) as u32)
    }

    /// (year, month, day, hour, min, sec) in UTC.
    pub fn to_utc_parts(&self) -> (i64, u32, u32, u32, u32, u32) {
        let (s, _) = self.to_unix();
        parts(s)
    }

    /// (year, month, day, hour, min, sec) in local time.
    pub fn to_local_parts(&self) -> (i64, u32, u32, u32, u32, u32) {
        let (s, _) = self.to_unix();
        parts(s + local_offset_secs(s))
    }

    /// Formats like 7-Zip: `YYYY-MM-DD HH:MM:SS` (+ fraction digits depending on precision).
    pub fn format_local(&self, frac_digits: u32) -> String {
        let (y, mo, d, h, mi, s) = self.to_local_parts();
        let mut out = format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}");
        if frac_digits > 0 {
            let frac = (self.ticks % TICKS_PER_SEC) * 100 + self.ns100 as u64; // in ns
            let digits = format!("{frac:09}");
            out.push('.');
            out.push_str(&digits[..frac_digits.min(9) as usize]);
        }
        out
    }
}

fn parts(s: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = s.div_euclid(86400);
    let rem = s.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    (y, m as u32, d as u32, (rem / 3600) as u32, ((rem % 3600) / 60) as u32, (rem % 60) as u32)
}

/// Howard Hinnant's days_from_civil.
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Local timezone offset (seconds east of UTC) at the given unix time.
pub fn local_offset_secs(unix: i64) -> i64 {
    #[cfg(unix)]
    {
        #[repr(C)]
        struct Tm {
            tm_sec: i32,
            tm_min: i32,
            tm_hour: i32,
            tm_mday: i32,
            tm_mon: i32,
            tm_year: i32,
            tm_wday: i32,
            tm_yday: i32,
            tm_isdst: i32,
            tm_gmtoff: std::ffi::c_long,
            tm_zone: *const std::ffi::c_char,
        }
        unsafe extern "C" {
            fn localtime_r(t: *const i64, tm: *mut Tm) -> *mut Tm;
        }
        let t = unix;
        let mut tm = std::mem::MaybeUninit::<Tm>::zeroed();
        // SAFETY: localtime_r writes into the provided struct; layout matches macOS/glibc struct tm.
        let r = unsafe { localtime_r(&t, tm.as_mut_ptr()) };
        if r.is_null() {
            return 0;
        }
        // SAFETY: localtime_r succeeded and initialized tm.
        unsafe { tm.assume_init().tm_gmtoff as i64 }
    }
    #[cfg(not(unix))]
    {
        let _ = unix;
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unix_epoch() {
        assert_eq!(FileTime::from_unix(0, 0).ticks, 116444736000000000);
        assert_eq!(FileTime::from_unix(1, 500).to_unix(), (1, 500));
        assert_eq!(FileTime::from_unix(-5, 0).to_unix(), (-5, 0));
    }
    #[test]
    fn civil() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(civil_from_days(days_from_civil(2026, 12, 18)), (2026, 12, 18));
    }
    #[test]
    fn dos_roundtrip() {
        let dos = (46u32 << 25) | (12 << 21) | (18 << 16) | (13 << 11) | (45 << 5) | 10;
        let t = FileTime::from_dos(dos).unwrap();
        assert_eq!(t.to_dos(), dos);
    }
}
