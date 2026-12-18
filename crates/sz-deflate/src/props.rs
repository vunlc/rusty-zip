//! Port of 7z2606-src/CPP/7zip/Archive/DeflateProps.cpp, DeflateProps.h (empty in 26.06: the
//! property logic moved into DeflateEncoder) and of `CEncProps` / `CEncProps::Normalize()` from
//! CPP/7zip/Compress/DeflateEncoder.h, DeflateEncoder.cpp.

use sz_core::{CoderPropId, PropValue};

/// Deflate encoder properties (CEncProps). Negative / sentinel values mean "derive from level".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeflateProps {
    /// -1 = default (5).
    pub level: i32,
    /// 0 = fast (greedy), 1 = optimal parsing; -1 = from level (level < 5 ? 0 : 1).
    pub algo: i32,
    /// Fast bytes; -1 = from level (level < 7 ? 32 : level < 9 ? 64 : 128).
    pub fb: i32,
    /// Binary-tree match finder (1) or hash chain (0); -1 = (algo == 0 ? 0 : 1).
    pub bt_mode: i32,
    /// Match finder cycles; 0 = 16 + fb / 2.
    pub mc: u32,
    /// Passes; u32::MAX = from level (level < 7 ? 1 : level < 9 ? 3 : 10).
    pub num_passes: u32,
}

impl Default for DeflateProps {
    fn default() -> Self {
        DeflateProps { level: -1, algo: -1, fb: -1, bt_mode: -1, mc: 0, num_passes: u32::MAX }
    }
}

impl DeflateProps {
    /// Props for a compression level (0..=9), everything else default.
    pub fn with_level(level: u32) -> Self {
        DeflateProps { level: level as i32, ..Default::default() }
    }

    /// CEncProps::Normalize().
    pub fn normalize(&mut self) {
        let mut level = self.level;
        if level < 0 {
            level = 5;
        }
        self.level = level;
        if self.algo < 0 {
            self.algo = if level < 5 { 0 } else { 1 };
        }
        if self.fb < 0 {
            self.fb = if level < 7 {
                32
            } else if level < 9 {
                64
            } else {
                128
            };
        }
        if self.bt_mode < 0 {
            self.bt_mode = if self.algo == 0 { 0 } else { 1 };
        }
        if self.mc == 0 {
            self.mc = 16 + ((self.fb as u32) >> 1);
        }
        if self.num_passes == u32::MAX {
            self.num_passes = if level < 7 {
                1
            } else if level < 9 {
                3
            } else {
                10
            };
        }
    }

    pub fn normalized(&self) -> Self {
        let mut p = *self;
        p.normalize();
        p
    }

    /// Applies one coder property as `CCoder::BaseSetEncoderProperties2` does.
    /// Returns `false` for unsupported ids.
    pub fn set_prop(&mut self, id: CoderPropId, v: &PropValue) -> bool {
        let Some(v) = v.as_u32() else { return false };
        match id {
            CoderPropId::NumPasses => self.num_passes = v,
            CoderPropId::NumFastBytes => self.fb = v as i32,
            CoderPropId::MatchFinderCycles => self.mc = v,
            CoderPropId::Algorithm => self.algo = v as i32,
            CoderPropId::Level => self.level = v as i32,
            CoderPropId::NumThreads => {}
            _ => return false,
        }
        true
    }
}
