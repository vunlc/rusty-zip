//! Port of the parts of 7z2606-src/CPP/Windows/System.cpp used by handlers:
//! GetNumberOfProcessors and GetRamSize.

/// NSystem::GetNumberOfProcessors().
pub fn number_of_processors() -> u32 {
    std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(1)
}

/// NSystem::GetRamSize(): physical memory size, or `None` if it can't be determined.
pub fn ram_size() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn sysctlbyname(
                name: *const std::ffi::c_char,
                oldp: *mut std::ffi::c_void,
                oldlenp: *mut usize,
                newp: *mut std::ffi::c_void,
                newlen: usize,
            ) -> i32;
        }
        let mut val: u64 = 0;
        let mut len = std::mem::size_of::<u64>();
        // SAFETY: name is NUL terminated; oldp points to a u64 of `len` bytes.
        let r = unsafe {
            sysctlbyname(
                c"hw.memsize".as_ptr(),
                (&mut val as *mut u64).cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if r == 0 && val != 0 { Some(val) } else { None }
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}
