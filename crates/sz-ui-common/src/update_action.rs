//! Port of 7z2606-src/CPP/7zip/UI/Common/UpdateAction.{h,cpp}.

/// NPairState.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairState {
    NotMasked = 0,
    OnlyInArchive,
    OnlyOnDisk,
    NewInArchive,
    OldInArchive,
    SameFiles,
    UnknowNewerFiles,
}

pub const NUM_PAIR_STATES: usize = 7;

/// NPairAction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairAction {
    Ignore = 0,
    Copy,
    Compress,
    CompressAsAnti,
}

/// CActionSet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionSet {
    pub state_actions: [PairAction; NUM_PAIR_STATES],
}

use PairAction::*;

pub const ACTION_SET_ADD: ActionSet = ActionSet { state_actions: [Copy, Copy, Compress, Compress, Compress, Compress, Compress] };
pub const ACTION_SET_UPDATE: ActionSet = ActionSet { state_actions: [Copy, Copy, Compress, Copy, Compress, Copy, Compress] };
pub const ACTION_SET_FRESH: ActionSet = ActionSet { state_actions: [Copy, Copy, Ignore, Copy, Compress, Copy, Compress] };
pub const ACTION_SET_SYNC: ActionSet = ActionSet { state_actions: [Copy, Ignore, Compress, Copy, Compress, Copy, Compress] };
pub const ACTION_SET_DELETE: ActionSet = ActionSet { state_actions: [Copy, Ignore, Ignore, Ignore, Ignore, Ignore, Ignore] };

impl ActionSet {
    pub fn action(&self, s: PairState) -> PairAction {
        self.state_actions[s as usize]
    }

    /// NeedScanning.
    pub fn need_scanning(&self) -> bool {
        if self.state_actions.iter().any(|&a| a == Compress) {
            return true;
        }
        self.state_actions[1..].iter().any(|&a| a != Ignore)
    }
}
