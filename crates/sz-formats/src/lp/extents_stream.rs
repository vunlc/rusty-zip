//! Port of CExtentsStream / CSeekExtent from 7z2606-src/CPP/7zip/Common/LimitedStreams.{h,cpp}:
//! a virtual stream assembled from extents of another stream, with zero-filled holes.

use std::io;
use sz_core::{InStream, InStreamRef};

/// CSeekExtent. `phy == None` is `SetAs_ZeroFill()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeekExtent {
    pub virt: u64,
    pub phy: Option<u64>,
}

/// CExtentsStream. `extents` must be sorted by `virt`; the last entry marks the end (its `virt`
/// is the total size).
pub struct ExtentsStream {
    pub stream: InStreamRef,
    pub extents: Vec<SeekExtent>,
}

impl ExtentsStream {
    pub fn new(stream: InStreamRef, extents: Vec<SeekExtent>) -> Self {
        debug_assert!(!extents.is_empty());
        ExtentsStream { stream, extents }
    }
}

impl InStream for ExtentsStream {
    fn read_at(&self, virt: u64, data: &mut [u8]) -> io::Result<usize> {
        let ext = &self.extents;
        let Some(last) = ext.last() else { return Ok(0) };
        if virt >= last.virt || data.is_empty() {
            return Ok(0);
        }
        let mut left = 0usize;
        let mut right = ext.len() - 1;
        loop {
            let mid = (left + right) / 2;
            if mid == left {
                break;
            }
            if virt < ext[mid].virt {
                right = mid;
            } else {
                left = mid;
            }
        }
        let rem = ext[left + 1].virt - virt;
        let size = (data.len() as u64).min(rem) as usize;
        let e = ext[left];
        match e.phy {
            None => {
                data[..size].fill(0);
                Ok(size)
            }
            Some(p) => {
                let phy = p + (virt - e.virt);
                self.stream.read_at(phy, &mut data[..size])
            }
        }
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.extents.last().map_or(0, |e| e.virt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use sz_core::stream::MemInStream;

    #[test]
    fn extents() {
        let base: InStreamRef = Arc::new(MemInStream::new((0u8..100).collect::<Vec<_>>()));
        let s = ExtentsStream::new(
            base,
            vec![
                SeekExtent { virt: 0, phy: Some(10) },
                SeekExtent { virt: 5, phy: None },
                SeekExtent { virt: 8, phy: Some(50) },
                SeekExtent { virt: 10, phy: Some(0) },
            ],
        );
        let mut b = [0xFFu8; 12];
        let n = s.read_full_at(0, &mut b).unwrap();
        assert_eq!(n, 10);
        assert_eq!(&b[..10], &[10, 11, 12, 13, 14, 0, 0, 0, 50, 51]);
    }
}
