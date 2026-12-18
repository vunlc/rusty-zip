//! Port of 7z2606-src/C/SwapBytes.c and CPP/7zip/Compress/ByteSwap.cpp.
//!
//! SwapBytes.c has SSE2/SSSE3/AVX2/NEON paths; the portable loops below are written so that
//! LLVM vectorizes them (byte-reversal of fixed-width lanes becomes `rev16`/`rev32` + NEON on
//! aarch64 and `pshufb` on x86_64), which matches the hand-written SIMD in throughput.

use sz_core::Filter;

/// z7_SwapBytes2: swaps the bytes of each 16-bit item of `data` (length must be even).
pub fn swap_bytes2(data: &mut [u8]) {
    debug_assert!(data.len().is_multiple_of(2));
    for c in data.as_chunks_mut::<2>().0 {
        c.swap(0, 1);
    }
}

/// z7_SwapBytes4: reverses the bytes of each 32-bit item of `data` (length multiple of 4).
pub fn swap_bytes4(data: &mut [u8]) {
    debug_assert!(data.len().is_multiple_of(4));
    for c in data.as_chunks_mut::<4>().0 {
        let v = u32::from_ne_bytes([c[0], c[1], c[2], c[3]]).swap_bytes();
        c.copy_from_slice(&v.to_ne_bytes());
    }
}

/// CByteSwap2 / CByteSwap4 (methods "Swap2" 0x20302 and "Swap4" 0x20304). The same object
/// encodes and decodes.
pub struct ByteSwap {
    width: usize,
}

impl ByteSwap {
    /// `width` must be 2 or 4.
    pub fn new(width: usize) -> Self {
        assert!(width == 2 || width == 4, "ByteSwap width must be 2 or 4");
        ByteSwap { width }
    }
    pub fn width(&self) -> usize {
        self.width
    }
}

impl Filter for ByteSwap {
    fn filter(&mut self, data: &mut [u8]) -> usize {
        let size = data.len() & !(self.width - 1);
        if self.width == 2 {
            swap_bytes2(&mut data[..size]);
        } else {
            swap_bytes4(&mut data[..size]);
        }
        size
    }
}
