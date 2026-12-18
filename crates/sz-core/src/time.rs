//! FILETIME handling. Port of the relevant parts of 7z2606-src/CPP/Windows/TimeUtils.cpp and of
//! the non-Windows FileTimeToLocalFileTime / LocalFileTimeToFileTime of
//! 7z2606-src/CPP/Common/MyWindows.cpp (TIME_GetBias: the UTC offset of the *current* time,
//! applied to every date).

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
        FileTime { ticks: t.clamp(0, u64::MAX as i128) as u64, prec: prec::NS, ns100: (nanos % 100) as u8 }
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
            std::time::UNIX_EPOCH - std::time::Duration::from_secs((-s) as u64) + std::time::Duration::from_nanos(ns as u64)
        }
    }

    /// PropVariant_SetFrom_DosTime: DosTime_To_FileTime (non-Windows: GetSecondsSince1601, a
    /// "local" FILETIME) + LocalFileTimeToFileTime (adds TIME_GetBias, the bias of the current
    /// time, as 7-Zip does on macOS / Linux).
    pub fn from_dos(dos: u32) -> Option<Self> {
        let sec = ((dos & 0x1F) * 2) as i64;
        let min = ((dos >> 5) & 0x3F) as i64;
        let hour = ((dos >> 11) & 0x1F) as i64;
        let day = ((dos >> 16) & 0x1F) as i64;
        let mon = ((dos >> 21) & 0xF) as i64;
        let year = ((dos >> 25) & 0x7F) as i64 + 1980;
        // GetSecondsSince1601 checks (a day past the month's end is accepted and rolls over)
        if day == 0 || mon == 0 || mon > 12 || hour > 23 || min > 59 || sec > 59 {
            return None;
        }
        let days = days_from_civil(year, mon, 1) + (day - 1);
        let local_secs = days * 86400 + hour * 3600 + min * 60 + sec;
        let local_ticks = (local_secs + (UNIX_EPOCH_TICKS / TICKS_PER_SEC) as i64) * TICKS_PER_SEC as i64;
        let utc_ticks = local_ticks + time_get_bias() * TICKS_PER_SEC as i64;
        Some(FileTime::with_prec(utc_ticks as u64, prec::DOS))
    }

    /// UtcFileTime_To_LocalDosTime: FileTimeToLocalFileTime (subtracts TIME_GetBias) +
    /// FileTime_To_DosTime (non-Windows: rounds odd seconds up).
    pub fn to_dos(&self) -> u32 {
        const K_DELTA: u64 = 1 << 41;
        const K_HIGH_DOS_TIME: u32 = 0xFF9F_BF7D;
        const K_LOW_DOS_TIME: u32 = 0x21_0000;
        let u1 = self.ticks;
        let mut loc = u1;
        if u1 >= K_DELTA {
            let u2 = (u1 as i64).wrapping_sub(time_get_bias() * TICKS_PER_SEC as i64) as u64;
            // if FileTimeToLocalFileTime() overflows, the UTC time is used
            if u1.abs_diff(u2) <= K_DELTA {
                loc = u2;
            }
        }
        // FileTime_To_DosTime: v64 += 2s - 1 tick; v64 /= 1s; then sec / 2
        let secs =
            ((loc as u128 + (TICKS_PER_SEC * 2 - 1) as u128) / TICKS_PER_SEC as u128) as i64 - (UNIX_EPOCH_TICKS / TICKS_PER_SEC) as i64;
        let days = secs.div_euclid(86400);
        let rem = secs.rem_euclid(86400);
        let (y, m, d) = civil_from_days(days);
        if y < 1980 {
            return K_LOW_DOS_TIME;
        }
        if y - 1980 >= 128 {
            return K_HIGH_DOS_TIME;
        }
        let hour = rem / 3600;
        let min = (rem % 3600) / 60;
        let sec = rem % 60;
        (((y - 1980) as u32) << 25)
            | ((m as u32) << 21)
            | ((d as u32) << 16)
            | ((hour as u32) << 11)
            | ((min as u32) << 5)
            | ((sec as u32) >> 1)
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

#[cfg(unix)]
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

#[cfg(unix)]
unsafe extern "C" {
    fn localtime_r(t: *const i64, tm: *mut Tm) -> *mut Tm;
    fn gmtime_r(t: *const i64, tm: *mut Tm) -> *mut Tm;
    fn mktime(tm: *mut Tm) -> i64;
}

/// TIME_GetBias (MyWindows.cpp, non-Windows): `mktime(gmtime(now))` with the local DST flag
/// of now, minus now. Seconds to add to a local FILETIME to get UTC (-28800 for UTC+8).
pub fn time_get_bias() -> i64 {
    #[cfg(unix)]
    {
        let utc = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        let mut lt = std::mem::MaybeUninit::<Tm>::zeroed();
        let mut gt = std::mem::MaybeUninit::<Tm>::zeroed();
        // SAFETY: localtime_r / gmtime_r write into the provided structs (layout of macOS /
        // glibc struct tm); they are read only after a non-NULL return.
        unsafe {
            if localtime_r(&utc, lt.as_mut_ptr()).is_null() || gmtime_r(&utc, gt.as_mut_ptr()).is_null() {
                return 0;
            }
            let mut g = gt.assume_init();
            // use local daylight, not that of Greenwich
            g.tm_isdst = lt.assume_init_ref().tm_isdst;
            let t = mktime(&mut g);
            if t == -1 {
                return 0;
            }
            (t - utc) as i32 as i64
        }
    }
    #[cfg(not(unix))]
    {
        0
    }
}

/// Local timezone offset (seconds east of UTC) at the given unix time.
pub fn local_offset_secs(unix: i64) -> i64 {
    #[cfg(unix)]
    {
        let t = unix;
        let mut tm = std::mem::MaybeUninit::<Tm>::zeroed();
        // SAFETY: localtime_r writes into the provided struct; layout matches macOS/glibc struct tm.
        let r = unsafe { localtime_r(&t, tm.as_mut_ptr()) };
        if r.is_null() {
            return 0;
        }
        // SAFETY: localtime_r succeeded and initialized tm.
        unsafe { tm.assume_init().tm_gmtoff }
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
        // 1980-01-01 00:00:00, the first DOS date
        let first = (1u32 << 21) | (1 << 16);
        assert_eq!(FileTime::from_dos(first).unwrap().to_dos(), first);
    }

    /// 7-Zip on macOS / Linux converts every DOS date with the *current* UTC offset
    /// (TIME_GetBias), not the historical one (e.g. Asia/Singapore was UTC+7:30 in 1980).
    #[test]
    fn dos_uses_current_bias() {
        let bias = time_get_bias();
        assert_eq!(bias, -local_offset_secs(FileTime::from_system(std::time::SystemTime::now()).to_unix().0));
        // 1980-01-01 00:00:00 local
        let first = (1u32 << 21) | (1 << 16);
        let t = FileTime::from_dos(first).unwrap();
        assert_eq!(t.to_unix().0, days_from_civil(1980, 1, 1) * 86400 + bias);
        assert_eq!(t.prec, prec::DOS);
        // 2107-12-31 23:59:58 local
        let last = (127u32 << 25) | (12 << 21) | (31 << 16) | (23 << 11) | (59 << 5) | 29;
        let t = FileTime::from_dos(last).unwrap();
        assert_eq!(t.to_unix().0, days_from_civil(2107, 12, 31) * 86400 + 86398 + bias);
        assert_eq!(t.to_dos(), last);
        // Feb 31 rolls over like GetSecondsSince1601
        let feb31 = (20u32 << 25) | (2 << 21) | (31 << 16);
        assert_eq!(FileTime::from_dos(feb31).unwrap().to_unix().0, days_from_civil(2000, 3, 2) * 86400 + bias);
        // odd seconds round up; dates before 1980 clamp
        let odd = FileTime::from_unix(days_from_civil(2000, 1, 1) * 86400 + 1 + bias, 0);
        assert_eq!(odd.to_dos() & 0x1F, 1);
        assert_eq!(FileTime::from_unix(0, 0).to_dos(), 0x21_0000);
    }

    /// With a zone whose offset changed (Asia/Singapore: +7:30 until 1982, +8 now), a 1980
    /// date is shifted by today's offset. Runs a child process with TZ set.
    #[test]
    #[cfg(unix)]
    fn dos_bias_in_changed_zone() {
        if std::env::var("SZ_TIME_CHILD").is_ok() {
            let first = (1u32 << 21) | (1 << 16);
            let t = FileTime::from_dos(first).unwrap();
            // 1980-01-01 00:00 at UTC+8 = 1979-12-31 16:00 UTC
            assert_eq!(t.to_unix().0, days_from_civil(1979, 12, 31) * 86400 + 16 * 3600);
            assert_eq!(t.to_dos(), first);
            return;
        }
        let exe = std::env::current_exe().unwrap();
        let out = std::process::Command::new(exe)
            .args(["--exact", "time::tests::dos_bias_in_changed_zone", "--nocapture"])
            .env("SZ_TIME_CHILD", "1")
            .env("TZ", "Asia/Singapore")
            .output()
            .unwrap();
        let so = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success() && so.contains("1 passed"), "{so}");
    }
}
