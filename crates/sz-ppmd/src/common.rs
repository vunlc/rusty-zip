//! Port of 7z2606-src/C/Ppmd.h (PPMd common definitions), plus the byte-stream wrappers that
//! replace IByteIn / IByteOut and CByteInBufWrap / CByteOutBufWrap (CPP/7zip/Common/CWrappers.*).
//!
//! The C code keeps all model records inside one big memory block and links them with 32-bit
//! offsets ("refs") from the block base (the non-`PPMD_32BIT` build). [`Arena`] is that block:
//! a zero-initialised byte buffer accessed with unaligned little-endian loads/stores at `u32`
//! offsets, so the byte layout (and therefore the allocator behaviour and the compressed output)
//! is identical to 7-Zip's.

use std::io::{self, BufRead};

pub const PPMD_INT_BITS: u32 = 7;
pub const PPMD_PERIOD_BITS: u32 = 7;
pub const PPMD_BIN_SCALE: u32 = 1 << (PPMD_INT_BITS + PPMD_PERIOD_BITS);

pub const PPMD_N1: usize = 4;
pub const PPMD_N2: usize = 4;
pub const PPMD_N3: usize = 4;
pub const PPMD_N4: usize = (128 + 3 - PPMD_N1 - 2 * PPMD_N2 - 3 * PPMD_N3) / 4;
pub const PPMD_NUM_INDEXES: usize = PPMD_N1 + PPMD_N2 + PPMD_N3 + PPMD_N4;

/// Size of one allocation unit (a context record or two states).
pub(crate) const UNIT_SIZE: u32 = 12;
pub(crate) const MAX_FREQ: u32 = 124;

pub(crate) const K_EXP_ESCAPE: [u8; 16] = [25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2];
pub(crate) const K_INIT_BIN_ESC: [u16; 8] = [0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051];

/// PPMD_GET_MEAN(prob)
#[inline(always)]
pub(crate) fn get_mean(prob: u32) -> u32 {
    (prob + (1 << (PPMD_PERIOD_BITS - 2))) >> PPMD_PERIOD_BITS
}

/// SEE-context for PPM-contexts with masked symbols (CPpmd_See).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct See {
    /// Freq
    pub summ: u16,
    /// Speed of Freq change; low Shift is for fast change
    pub shift: u8,
    /// Count to next change of Shift
    pub count: u8,
}

impl See {
    /// Ppmd_See_UPDATE
    #[inline(always)]
    pub(crate) fn update(&mut self) {
        if (self.shift as u32) < PPMD_PERIOD_BITS {
            self.count = self.count.wrapping_sub(1);
            if self.count == 0 {
                self.summ = self.summ.wrapping_shl(1);
                self.count = (3u32 << self.shift) as u8;
                self.shift += 1;
            }
        }
    }
}

/// Units2Indx / Indx2Units tables shared by Ppmd7 and Ppmd8 (from *_Construct).
pub(crate) fn build_unit_tables() -> ([u8; PPMD_NUM_INDEXES + 2], [u8; 128]) {
    let mut indx2units = [0u8; PPMD_NUM_INDEXES + 2];
    let mut units2indx = [0u8; 128];
    let mut k = 0usize;
    for i in 0..PPMD_NUM_INDEXES {
        let mut step = if i >= 12 { 4 } else { (i >> 2) + 1 };
        loop {
            units2indx[k] = i as u8;
            k += 1;
            step -= 1;
            if step == 0 {
                break;
            }
        }
        indx2units[i] = k as u8;
    }
    (indx2units, units2indx)
}

/// NS2BSIndx table shared by Ppmd7 and Ppmd8.
pub(crate) fn build_ns2bsindx() -> [u8; 256] {
    let mut t = [0u8; 256];
    t[0] = 0 << 1;
    t[1] = 1 << 1;
    t[2..11].fill(2 << 1);
    t[11..].fill(3 << 1);
    t
}

// ---------------------------------------------------------------------------------------------
// Memory block
// ---------------------------------------------------------------------------------------------

/// The PPMd memory block (`Base` .. `Base + AlignOffset + Size`) addressed by `u32` refs.
///
/// Every record access of the model goes through these accessors. The model only ever produces
/// offsets inside the block: refs are created by the sub-allocator from `[Text, HiUnit)` and the
/// model logic is input-independent in the sense that any decoded symbol sequence is a sequence the
/// encoder could have seen. Debug builds check every access against the block bounds.
pub(crate) struct Arena {
    buf: Box<[u8]>,
}

impl Arena {
    pub(crate) fn empty() -> Self {
        Arena { buf: Box::new([]) }
    }

    /// Allocates a zeroed block of `len` bytes; `None` if the allocation fails.
    pub(crate) fn alloc(len: usize) -> Option<Self> {
        if len == 0 {
            return Some(Self::empty());
        }
        let layout = std::alloc::Layout::array::<u8>(len).ok()?;
        // SAFETY: layout has non-zero size. `alloc_zeroed` returns either null or a pointer to
        // `len` zeroed bytes with alignment 1, which is exactly what a `Box<[u8]>` of that length
        // owns and later frees with the same layout.
        unsafe {
            let p = std::alloc::alloc_zeroed(layout);
            if p.is_null() {
                return None;
            }
            let slice = std::ptr::slice_from_raw_parts_mut(p, len);
            Some(Arena { buf: Box::from_raw(slice) })
        }
    }

    #[inline(always)]
    pub(crate) fn len(&self) -> usize {
        self.buf.len()
    }

    #[inline(always)]
    pub(crate) fn r8(&self, o: u32) -> u8 {
        let o = o as usize;
        debug_assert!(o < self.buf.len(), "ppmd arena r8 out of bounds: {o}");
        // SAFETY: model refs always point inside the block (see type docs); checked in debug.
        unsafe { *self.buf.as_ptr().add(o) }
    }

    #[inline(always)]
    pub(crate) fn w8(&mut self, o: u32, v: u8) {
        let o = o as usize;
        debug_assert!(o < self.buf.len(), "ppmd arena w8 out of bounds: {o}");
        // SAFETY: as in `r8`.
        unsafe { *self.buf.as_mut_ptr().add(o) = v }
    }

    #[inline(always)]
    pub(crate) fn r16(&self, o: u32) -> u16 {
        let o = o as usize;
        debug_assert!(o + 2 <= self.buf.len(), "ppmd arena r16 out of bounds: {o}");
        // SAFETY: as in `r8`; the record field lies inside the block. Unaligned read.
        u16::from_le(unsafe { std::ptr::read_unaligned(self.buf.as_ptr().add(o) as *const u16) })
    }

    #[inline(always)]
    pub(crate) fn w16(&mut self, o: u32, v: u16) {
        let o = o as usize;
        debug_assert!(o + 2 <= self.buf.len(), "ppmd arena w16 out of bounds: {o}");
        // SAFETY: as in `r16`.
        unsafe { std::ptr::write_unaligned(self.buf.as_mut_ptr().add(o) as *mut u16, v.to_le()) }
    }

    #[inline(always)]
    pub(crate) fn r32(&self, o: u32) -> u32 {
        let o = o as usize;
        debug_assert!(o + 4 <= self.buf.len(), "ppmd arena r32 out of bounds: {o}");
        // SAFETY: as in `r16`.
        u32::from_le(unsafe { std::ptr::read_unaligned(self.buf.as_ptr().add(o) as *const u32) })
    }

    #[inline(always)]
    pub(crate) fn w32(&mut self, o: u32, v: u32) {
        let o = o as usize;
        debug_assert!(o + 4 <= self.buf.len(), "ppmd arena w32 out of bounds: {o}");
        // SAFETY: as in `r16`.
        unsafe { std::ptr::write_unaligned(self.buf.as_mut_ptr().add(o) as *mut u32, v.to_le()) }
    }

    /// Reads a whole 6-byte CPpmd_State.
    #[inline(always)]
    pub(crate) fn read_state(&self, o: u32) -> [u8; 6] {
        let o = o as usize;
        debug_assert!(o + 6 <= self.buf.len(), "ppmd arena state read out of bounds: {o}");
        // SAFETY: as in `r16`; a state record is 6 bytes inside the block.
        unsafe { std::ptr::read_unaligned(self.buf.as_ptr().add(o) as *const [u8; 6]) }
    }

    #[inline(always)]
    pub(crate) fn write_state(&mut self, o: u32, v: [u8; 6]) {
        let o = o as usize;
        debug_assert!(o + 6 <= self.buf.len(), "ppmd arena state write out of bounds: {o}");
        // SAFETY: as in `read_state`.
        unsafe { std::ptr::write_unaligned(self.buf.as_mut_ptr().add(o) as *mut [u8; 6], v) }
    }

    /// memmove of `n` bytes inside the block.
    #[inline(always)]
    pub(crate) fn copy(&mut self, dst: u32, src: u32, n: u32) {
        let (d, s, n) = (dst as usize, src as usize, n as usize);
        debug_assert!(d + n <= self.buf.len() && s + n <= self.buf.len(), "ppmd arena copy out of bounds");
        // SAFETY: both ranges lie inside the block (checked in debug); `copy` allows overlap.
        unsafe {
            let p = self.buf.as_mut_ptr();
            std::ptr::copy(p.add(s), p.add(d), n);
        }
    }

    // ----- CPpmd_State fields -----
    #[inline(always)]
    pub(crate) fn sym(&self, s: u32) -> u8 {
        self.r8(s)
    }
    #[inline(always)]
    pub(crate) fn freq(&self, s: u32) -> u8 {
        self.r8(s + 1)
    }
    #[inline(always)]
    pub(crate) fn set_freq(&mut self, s: u32, v: u8) {
        self.w8(s + 1, v)
    }
    /// Ppmd_GET_SUCCESSOR
    #[inline(always)]
    pub(crate) fn successor(&self, s: u32) -> u32 {
        self.r32(s + 2)
    }
    /// Ppmd_SET_SUCCESSOR
    #[inline(always)]
    pub(crate) fn set_successor(&mut self, s: u32, v: u32) {
        self.w32(s + 2, v)
    }
    #[inline(always)]
    pub(crate) fn swap_states(&mut self, a: u32, b: u32) {
        let ta = self.read_state(a);
        let tb = self.read_state(b);
        self.write_state(a, tb);
        self.write_state(b, ta);
    }
}

// ---------------------------------------------------------------------------------------------
// Byte streams (IByteIn / IByteOut)
// ---------------------------------------------------------------------------------------------

/// Byte source for the range decoders (IByteIn). At end of input it must return 0 and remember
/// the condition (like CByteInBufWrap::Extra); the caller checks that after decoding.
pub trait ByteIn {
    fn read_byte(&mut self) -> u8;
}

/// Byte sink for the range encoders (IByteOut).
pub trait ByteOut {
    fn write_byte(&mut self, b: u8);
}

impl ByteOut for Vec<u8> {
    #[inline(always)]
    fn write_byte(&mut self, b: u8) {
        self.push(b);
    }
}

/// [`ByteIn`] over an in-memory slice; reads past the end return 0 and set `extra`.
#[derive(Debug)]
pub struct SliceIn<'a> {
    pub data: &'a [u8],
    pub pos: usize,
    pub extra: bool,
}

impl<'a> SliceIn<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        SliceIn { data, pos: 0, extra: false }
    }
}

impl ByteIn for SliceIn<'_> {
    #[inline(always)]
    fn read_byte(&mut self) -> u8 {
        if let Some(&b) = self.data.get(self.pos) {
            self.pos += 1;
            b
        } else {
            self.extra = true;
            0
        }
    }
}

/// [`ByteIn`] over a `BufRead` that consumes exactly the bytes it hands out (replaces
/// CByteInBufWrap, which over-reads into its own buffer). Dropping it commits the consumption.
pub struct BufReadIn<'a> {
    src: &'a mut dyn BufRead,
    /// Window into `src`'s internal buffer, as returned by the last `fill_buf`.
    start: *const u8,
    cur: *const u8,
    lim: *const u8,
    /// Bytes consumed from `src` before the current window.
    consumed: u64,
    /// Input ended (or failed) and a 0 byte was returned (CByteInBufWrap::Extra).
    pub extra: bool,
    /// First IO error seen (CByteInBufWrap::Res).
    pub err: Option<io::Error>,
}

impl<'a> BufReadIn<'a> {
    pub fn new(src: &'a mut dyn BufRead) -> Self {
        let p = std::ptr::null();
        BufReadIn { src, start: p, cur: p, lim: p, consumed: 0, extra: false, err: None }
    }

    /// Bytes handed out so far (CByteInBufWrap::GetProcessed).
    pub fn processed(&self) -> u64 {
        self.consumed + (self.cur as usize - self.start as usize) as u64
    }

    fn commit(&mut self) {
        let n = self.cur as usize - self.start as usize;
        if n != 0 {
            self.src.consume(n);
            self.consumed += n as u64;
        }
        self.start = self.cur;
    }

    #[cold]
    #[inline(never)]
    fn read_from_new_block(&mut self) -> u8 {
        self.commit();
        let null = std::ptr::null();
        self.start = null;
        self.cur = null;
        self.lim = null;
        if !self.extra && self.err.is_none() {
            loop {
                match self.src.fill_buf() {
                    Ok(buf) if !buf.is_empty() => {
                        let r = buf.as_ptr_range();
                        self.start = r.start;
                        self.lim = r.end;
                        // SAFETY: the window is non-empty, so `start` points to a readable byte.
                        let b = unsafe { *r.start };
                        // SAFETY: start + 1 <= end of the same slice.
                        self.cur = unsafe { r.start.add(1) };
                        return b;
                    }
                    Ok(_) => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        self.err = Some(e);
                        break;
                    }
                }
            }
        }
        self.extra = true;
        0
    }
}

impl ByteIn for BufReadIn<'_> {
    #[inline(always)]
    fn read_byte(&mut self) -> u8 {
        if self.cur != self.lim {
            // SAFETY: [cur, lim) is a sub-range of the slice returned by the last `fill_buf` on
            // `src`. `src` is exclusively borrowed by `self` and no method of it is called until
            // the next `commit`, so the buffer is neither moved nor modified meanwhile.
            unsafe {
                let b = *self.cur;
                self.cur = self.cur.add(1);
                b
            }
        } else {
            self.read_from_new_block()
        }
    }
}

impl Drop for BufReadIn<'_> {
    fn drop(&mut self) {
        self.commit();
    }
}

/// Converts an `io::Error` stored by [`BufReadIn`] into an engine error.
pub(crate) fn io_err(e: io::Error) -> sz_core::SzError {
    sz_core::SzError::from(e)
}
