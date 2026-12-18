//! Zero-initialised heap buffer with stable address (replacement for ISzAlloc_Alloc of big
//! blocks). Uses `alloc_zeroed`, which maps fresh pages lazily for large sizes, so allocating a
//! big window/hash table costs no more than C `malloc`.

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::ptr::NonNull;

pub struct RawBuf<T: Copy> {
    ptr: NonNull<T>,
    len: usize,
}

// SAFETY: plain owned memory of Copy items.
unsafe impl<T: Copy + Send> Send for RawBuf<T> {}
unsafe impl<T: Copy + Sync> Sync for RawBuf<T> {}

impl<T: Copy> RawBuf<T> {
    pub const fn empty() -> Self {
        RawBuf { ptr: NonNull::dangling(), len: 0 }
    }

    /// Allocates `len` zeroed items; `None` if out of memory (or `len == 0`).
    pub fn new_zeroed(len: usize) -> Option<Self> {
        if len == 0 {
            return None;
        }
        let layout = Layout::array::<T>(len).ok()?;
        let layout = layout.align_to(64).ok()?;
        // SAFETY: non-zero size layout.
        let p = unsafe { alloc_zeroed(layout) } as *mut T;
        NonNull::new(p).map(|ptr| RawBuf { ptr, len })
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        self.len
    }
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    #[inline(always)]
    pub fn as_ptr(&self) -> *const T {
        self.ptr.as_ptr()
    }
    /// Raw mutable pointer (interior: callers synchronise access themselves).
    #[inline(always)]
    pub fn as_mut_ptr(&self) -> *mut T {
        self.ptr.as_ptr()
    }
}

impl<T: Copy> Drop for RawBuf<T> {
    fn drop(&mut self) {
        if self.len != 0 {
            let layout = Layout::array::<T>(self.len).unwrap().align_to(64).unwrap();
            // SAFETY: allocated in new_zeroed with the same layout.
            unsafe { dealloc(self.ptr.as_ptr() as *mut u8, layout) };
        }
    }
}
