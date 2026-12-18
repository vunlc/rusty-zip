//! Port of 7z2606-src/CPP/7zip/Common/ProgressMt.{h,cpp} (CMtCompressProgressMixer,
//! CMtCompressProgress): ratio info of several concurrent coders summed into archive-wide
//! totals and sent to `Progress::set_ratio_info` (the update callback's ICompressProgressInfo).
//!
//! 7-Zip keeps one slot per thread and calls `Reinit(index)` when a thread starts an item;
//! here every item gets its own [`MtCompressProgress`] slot, which is the same thing.

use std::sync::Mutex;
use sz_core::{CoderProgress, Progress, Result};

/// CMtCompressProgressMixer.
pub struct MtCompressProgressMixer<'a> {
    progress: &'a dyn Progress,
    /// (TotalInSize, TotalOutSize)
    totals: Mutex<(u64, u64)>,
}

impl<'a> MtCompressProgressMixer<'a> {
    /// Init(numItems, progress)
    pub fn new(progress: &'a dyn Progress) -> Self {
        MtCompressProgressMixer { progress, totals: Mutex::new((0, 0)) }
    }

    /// A fresh per-item slot (Reinit(index)).
    pub fn item(&self) -> MtCompressProgress<'_, 'a> {
        MtCompressProgress { mixer: self, sizes: Mutex::new((0, 0)) }
    }

    /// SetRatioInfo(index, NULL, NULL): resends the current totals.
    pub fn set_cur(&self) -> Result<()> {
        let t = self.totals.lock().unwrap();
        self.progress.set_ratio_info(t.0, t.1)
    }

    /// Current (TotalInSize, TotalOutSize).
    pub fn totals(&self) -> (u64, u64) {
        *self.totals.lock().unwrap()
    }
}

/// CMtCompressProgress: one coder's cumulative (inSize, outSize) for the current item.
pub struct MtCompressProgress<'m, 'a> {
    mixer: &'m MtCompressProgressMixer<'a>,
    /// (InSizes[index], OutSizes[index])
    sizes: Mutex<(u64, u64)>,
}

impl MtCompressProgress<'_, '_> {
    /// CMtCompressProgressMixer::SetRatioInfo(index, inSize, outSize). Values may go down
    /// (a second compression method restarts the item): the difference wraps like the
    /// original's unsigned arithmetic, so the totals stay exact.
    pub fn set(&self, in_size: Option<u64>, out_size: Option<u64>) -> Result<()> {
        let mut s = self.sizes.lock().unwrap();
        let mut t = self.mixer.totals.lock().unwrap();
        if let Some(i) = in_size {
            t.0 = t.0.wrapping_add(i.wrapping_sub(s.0));
            s.0 = i;
        }
        if let Some(o) = out_size {
            t.1 = t.1.wrapping_add(o.wrapping_sub(s.1));
            s.1 = o;
        }
        let (ti, to) = *t;
        drop(t);
        drop(s);
        self.mixer.progress.set_ratio_info(ti, to)
    }
}

impl CoderProgress for MtCompressProgress<'_, '_> {
    fn progress(&self, in_size: u64, out_size: u64) -> Result<()> {
        self.set(Some(in_size), Some(out_size))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Rec(Mutex<Vec<(u64, u64)>>);
    impl Progress for Rec {
        fn set_ratio_info(&self, i: u64, o: u64) -> Result<()> {
            self.0.lock().unwrap().push((i, o));
            Ok(())
        }
    }

    #[test]
    fn sums_items_and_restarts() {
        let r = Rec(Mutex::new(Vec::new()));
        let m = MtCompressProgressMixer::new(&r);
        let a = m.item();
        let b = m.item();
        a.progress(100, 40).unwrap();
        b.progress(50, 10).unwrap();
        a.progress(200, 70).unwrap();
        // b restarts with another method (smaller values)
        b.progress(20, 5).unwrap();
        b.set(Some(50), Some(12)).unwrap();
        assert_eq!(m.totals(), (250, 82));
        m.set_cur().unwrap();
        assert_eq!(r.0.lock().unwrap().last(), Some(&(250, 82)));
    }
}
