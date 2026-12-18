//! Port of the POSIX calls 7-Zip makes from 7z2606-src/CPP/Windows/FileDir.cpp
//! (SetLinkFileTime -> utimensat(AT_SYMLINK_NOFOLLOW)), CPP/7zip/UI/Common/Bench.cpp
//! (CUserTime: times() + sysconf(_SC_CLK_TCK) for the CPU usage, plus getrusage), and
//! CPP/Windows/{SystemInfo.cpp, System.cpp} (uname, sysctlbyname for the RAM size, page size and
//! CPU name). `std` has no wrappers for them, so they are declared here with `extern "C"`.

use std::ffi::{CStr, CString, c_char, c_int, c_long, c_void};
use sz_core::FileTime;

#[repr(C)]
#[derive(Clone, Copy)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: c_long,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Timeval {
    tv_sec: i64,
    // suseconds_t: int on macOS, long on Linux
    #[cfg(target_os = "macos")]
    tv_usec: i32,
    #[cfg(not(target_os = "macos"))]
    tv_usec: c_long,
}

/// struct rusage: the two timevals followed by 14 longs.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Rusage {
    ru_utime: Timeval,
    ru_stime: Timeval,
    ru_rest: [c_long; 14],
}

#[cfg(target_os = "macos")]
mod consts {
    pub const AT_FDCWD: i32 = -2;
    pub const AT_SYMLINK_NOFOLLOW: i32 = 0x0020;
    pub const UTIME_OMIT: i64 = -2;
}
#[cfg(not(target_os = "macos"))]
mod consts {
    pub const AT_FDCWD: i32 = -100;
    pub const AT_SYMLINK_NOFOLLOW: i32 = 0x100;
    pub const UTIME_OMIT: i64 = (1 << 30) - 2;
}

const RUSAGE_SELF: c_int = 0;

/// struct tms (clock_t = unsigned long on macOS and Linux).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Tms {
    tms_utime: std::ffi::c_ulong,
    tms_stime: std::ffi::c_ulong,
    tms_cutime: std::ffi::c_ulong,
    tms_cstime: std::ffi::c_ulong,
}

#[cfg(target_os = "macos")]
const SC_CLK_TCK: c_int = 3;
#[cfg(not(target_os = "macos"))]
const SC_CLK_TCK: c_int = 2;

/// struct utsname.
#[cfg(target_os = "macos")]
const UTS_LEN: usize = 256;
#[cfg(not(target_os = "macos"))]
const UTS_LEN: usize = 65;
#[cfg(target_os = "macos")]
const UTS_FIELDS: usize = 5;
#[cfg(not(target_os = "macos"))]
const UTS_FIELDS: usize = 6;

#[repr(C)]
struct Utsname {
    f: [[c_char; UTS_LEN]; UTS_FIELDS],
}

unsafe extern "C" {
    fn utimensat(dirfd: c_int, path: *const c_char, times: *const Timespec, flags: c_int) -> c_int;
    fn getrusage(who: c_int, usage: *mut Rusage) -> c_int;
    fn times(buf: *mut Tms) -> std::ffi::c_ulong;
    fn sysconf(name: c_int) -> c_long;
    fn uname(buf: *mut Utsname) -> c_int;
    #[cfg(target_os = "macos")]
    fn sysctlbyname(name: *const c_char, oldp: *mut c_void, oldlenp: *mut usize, newp: *mut c_void, newlen: usize) -> c_int;
}

/// FiTime_To_timespec: undefined times keep their old value (UTIME_OMIT).
fn to_timespec(t: Option<FileTime>) -> (Timespec, bool) {
    match t {
        Some(t) => {
            let (secs, nanos) = t.to_unix();
            (Timespec { tv_sec: secs, tv_nsec: nanos as c_long }, true)
        }
        None => (Timespec { tv_sec: 0, tv_nsec: consts::UTIME_OMIT as c_long }, false),
    }
}

/// SetFileTime_Base(path, ..., flags).
fn set_file_time_base(path: &str, atime: Option<FileTime>, mtime: Option<FileTime>, flags: c_int) -> bool {
    let (a, da) = to_timespec(atime);
    let (m, dm) = to_timespec(mtime);
    if !da && !dm {
        return true;
    }
    let Ok(c) = CString::new(path) else { return false };
    let times = [a, m];
    // SAFETY: `c` is a NUL-terminated path that outlives the call; `times` points to the two
    // timespec values utimensat reads; no memory is written.
    unsafe { utimensat(consts::AT_FDCWD, c.as_ptr(), times.as_ptr(), flags) == 0 }
}

/// NDir::SetLinkFileTime: sets atime/mtime of `path` itself, not of the file a symbolic link
/// points to (utimensat with AT_SYMLINK_NOFOLLOW).
pub fn set_link_file_time(path: &str, atime: Option<FileTime>, mtime: Option<FileTime>) -> bool {
    set_file_time_base(path, atime, mtime, consts::AT_SYMLINK_NOFOLLOW)
}

/// NDir::SetDirTime: like `set_link_file_time` but follows symbolic links.
pub fn set_dir_time(path: &str, atime: Option<FileTime>, mtime: Option<FileTime>) -> bool {
    set_file_time_base(path, atime, mtime, 0)
}

/// getrusage(RUSAGE_SELF): user + system CPU time of the process in microseconds
/// (Bench.cpp GetUserTime with `USE_POSIX_TIME2`). `None` when the call fails.
pub fn process_cpu_time_us() -> Option<u64> {
    let mut ru = Rusage::default();
    // SAFETY: `ru` is a properly sized and aligned `struct rusage` that getrusage fills.
    let r = unsafe { getrusage(RUSAGE_SELF, &mut ru) };
    if r != 0 {
        return None;
    }
    let tv = |t: Timeval| t.tv_sec as u64 * 1_000_000 + t.tv_usec as u64;
    Some(tv(ru.ru_utime) + tv(ru.ru_stime))
}

/// CUserTime::Update: user + system time of the process in clock ticks (times()).
#[allow(clippy::useless_conversion)] // clock_t / c_ulong is 32-bit on some targets
pub fn process_user_ticks() -> u64 {
    let mut t = Tms::default();
    // SAFETY: `t` is a properly sized and aligned `struct tms` that times() fills.
    unsafe { times(&mut t) };
    u64::from(t.tms_utime).wrapping_add(u64::from(t.tms_stime))
}

/// GetUserFreq: sysconf(_SC_CLK_TCK), the unit of [`process_user_ticks`].
pub fn user_freq() -> u64 {
    // SAFETY: sysconf only reads a configuration value.
    let v = unsafe { sysconf(SC_CLK_TCK) };
    if v > 0 { v as u64 } else { 100 }
}

/// uname(): (sysname, release, version, machine).
pub fn uname_fields() -> Option<(String, String, String, String)> {
    let mut u = Utsname { f: [[0; UTS_LEN]; UTS_FIELDS] };
    // SAFETY: `u` has the layout of `struct utsname` for this OS; uname fills it with
    // NUL-terminated strings.
    if unsafe { uname(&mut u) } != 0 {
        return None;
    }
    let field = |i: usize| {
        let b: Vec<u8> = u.f[i].iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
        String::from_utf8_lossy(&b).into_owned()
    };
    Some((field(0), field(2), field(3), field(4)))
}

/// sysctlbyname returning raw bytes.
#[cfg(target_os = "macos")]
fn sysctl_bytes(name: &str) -> Option<Vec<u8>> {
    let c = CString::new(name).ok()?;
    let mut len = 0usize;
    // SAFETY: `c` is NUL-terminated; a NULL `oldp` asks only for the size, written to `len`.
    let r = unsafe { sysctlbyname(c.as_ptr(), std::ptr::null_mut(), &mut len, std::ptr::null_mut(), 0) };
    if r != 0 || len == 0 {
        return None;
    }
    let mut buf = vec![0u8; len];
    // SAFETY: `buf` has room for `len` bytes, the size sysctlbyname reports in `len`.
    let r = unsafe { sysctlbyname(c.as_ptr(), buf.as_mut_ptr().cast(), &mut len, std::ptr::null_mut(), 0) };
    if r != 0 {
        return None;
    }
    buf.truncate(len);
    Some(buf)
}

/// sysctlbyname for a string value (e.g. "machdep.cpu.brand_string").
pub fn sysctl_string(name: &str) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let b = sysctl_bytes(name)?;
        let s = CStr::from_bytes_until_nul(&b)
            .map(|c| c.to_string_lossy().into_owned())
            .unwrap_or_else(|_| String::from_utf8_lossy(&b).into_owned());
        Some(s)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = name;
        None
    }
}

/// sysctlbyname for an integer value (e.g. "hw.memsize", "hw.pagesize").
pub fn sysctl_u64(name: &str) -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        let b = sysctl_bytes(name)?;
        match b.len() {
            8 => Some(u64::from_ne_bytes(b[..8].try_into().ok()?)),
            4 => Some(u32::from_ne_bytes(b[..4].try_into().ok()?) as u64),
            _ => None,
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = name;
        None
    }
}

// ---------------------------------------------------------------------------------------
// large pages (C/Alloc.c z7_LargePage_Set, g_LargePageSize)
// ---------------------------------------------------------------------------------------

/// Z7_LARGE_PAGES_FLAG_NO_PAGECODE.
pub const LARGE_PAGES_FLAG_NO_PAGECODE: u32 = 1 << 1;
/// Z7_LARGE_PAGES_FLAG_DIRECT_PAGE_SIZE.
pub const LARGE_PAGES_FLAG_DIRECT_PAGE_SIZE: u32 = 1 << 16;

/// LARGE_PAGE_SIZE_DEFAULT: 2 MiB where madvise(MADV_HUGEPAGE) exists (Linux), 0 on macOS
/// (no MADV_HUGEPAGE, so Z7_USE_BIG_ALLOC_MADVISE is not defined).
#[cfg(target_os = "linux")]
const LARGE_PAGE_SIZE_DEFAULT: usize = 1 << 21;
#[cfg(not(target_os = "linux"))]
const LARGE_PAGE_SIZE_DEFAULT: usize = 0;

static LARGE_PAGE_SIZE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(LARGE_PAGE_SIZE_DEFAULT);

/// z7_LargePage_Set (non-Windows branch): sets g_LargePageSize. RustyZip's allocations use
/// the Rust allocator, so the value only shows in the benchmark's "(LP)" marks, as with 7zz
/// on macOS, where the allocator ignores it.
pub fn large_page_set(flags: u32, page_size: usize) {
    let v = if flags & LARGE_PAGES_FLAG_NO_PAGECODE != 0 {
        0
    } else if flags & LARGE_PAGES_FLAG_DIRECT_PAGE_SIZE == 0 {
        LARGE_PAGE_SIZE_DEFAULT
    } else {
        page_size
    };
    LARGE_PAGE_SIZE.store(v, std::sync::atomic::Ordering::Relaxed);
}

/// g_LargePageSize.
pub fn large_page_size() -> usize {
    LARGE_PAGE_SIZE.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_time_is_set_on_the_link_itself() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("t");
        std::fs::write(&target, b"x").unwrap();
        let link = d.path().join("l");
        std::os::unix::fs::symlink("t", &link).unwrap();
        let t = FileTime::from_unix(1_000_000_000, 0);
        assert!(set_link_file_time(link.to_str().unwrap(), None, Some(t)));
        let lm = std::fs::symlink_metadata(&link).unwrap().modified().unwrap();
        assert_eq!(FileTime::from_system(lm).to_unix().0, 1_000_000_000);
        let tm = std::fs::metadata(&target).unwrap().modified().unwrap();
        assert_ne!(FileTime::from_system(tm).to_unix().0, 1_000_000_000);
    }

    #[test]
    fn rusage_and_sysctl() {
        let a = process_cpu_time_us().unwrap();
        let mut x = 0u64;
        for i in 0..20_000_000u64 {
            x = x.wrapping_mul(31).wrapping_add(i);
        }
        std::hint::black_box(x);
        assert!(process_cpu_time_us().unwrap() >= a);
        #[cfg(target_os = "macos")]
        {
            assert!(sysctl_u64("hw.memsize").unwrap() > 1 << 30);
            assert!(!sysctl_string("machdep.cpu.brand_string").unwrap().is_empty());
        }
    }
}
