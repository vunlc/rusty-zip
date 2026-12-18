//! Port of 7z2606-src/C/{LzFind.c, LzFindMt.c, LzFindOpt.c, LzHash.h, HuffEnc.c, Sort.c}.
//!
//! Match finders for the LZ encoders (LZMA, LZMA2, Deflate) plus the Huffman code generator
//! and heap sort shared by the Deflate / BZip2 encoders.

pub mod huffenc;
pub mod lzfind;
pub mod lzfindmt;
pub(crate) mod rawbuf;
pub mod sort;
pub mod sync;

pub use huffenc::huffman_generate;
pub use lzfind::{MatchFinder, MfKind};
pub use lzfindmt::MatchFinderMt;
pub use sort::{heap_sort, heap_sort64};

/// The IMatchFinder2 vtable as a trait, implemented by [`MatchFinder`] and the multithreaded
/// match finder. LZ encoders are generic over it.
pub trait MatchFinderApi {
    /// `Init`: resets state and (for the single-threaded finder) reads the first block.
    fn init(&mut self);
    /// `GetNumAvailableBytes`.
    fn get_num_available_bytes(&mut self) -> u32;
    /// `GetPointerToCurrentPos`.
    fn get_pointer_to_current_pos(&self) -> *const u8;
    /// `GetMatches`: returns the number of u32 written (pairs len, dist-1).
    fn get_matches(&mut self, distances: &mut [u32]) -> usize;
    /// `Skip`.
    fn skip(&mut self, num: u32);
}

impl MatchFinderApi for MatchFinder {
    #[inline]
    fn init(&mut self) {
        MatchFinder::init(self)
    }
    #[inline(always)]
    fn get_num_available_bytes(&mut self) -> u32 {
        MatchFinder::get_num_available_bytes(self)
    }
    #[inline(always)]
    fn get_pointer_to_current_pos(&self) -> *const u8 {
        MatchFinder::get_pointer_to_current_pos(self)
    }
    #[inline(always)]
    fn get_matches(&mut self, distances: &mut [u32]) -> usize {
        MatchFinder::get_matches(self, distances)
    }
    #[inline(always)]
    fn skip(&mut self, num: u32) {
        MatchFinder::skip(self, num)
    }
}
