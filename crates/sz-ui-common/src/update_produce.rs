//! Port of 7z2606-src/CPP/7zip/UI/Common/UpdateProduce.{h,cpp}.

use crate::update_action::{ActionSet, PairAction, PairState};
use crate::update_pair::UpdatePair;

const UPDATE_ACTION_SET_COLLISION: &str = "Internal collision in update action set";

/// CUpdatePair2: one item of the new archive.
#[derive(Debug, Clone, Copy, Default)]
pub struct UpdatePair2 {
    pub new_data: bool,
    pub new_props: bool,
    /// If (use_arc_props && new_props), only some properties change (rename).
    pub use_arc_props: bool,
    pub is_anti: bool,
    pub dir_index: Option<usize>,
    pub arc_index: Option<usize>,
    pub new_name_index: Option<usize>,
    pub is_main_rename_item: bool,
    pub is_same_time: bool,
}

impl UpdatePair2 {
    pub fn no_change_arc_item(arc_index: usize) -> Self {
        UpdatePair2 { use_arc_props: true, arc_index: Some(arc_index), ..Default::default() }
    }
    pub fn exist_on_disk(&self) -> bool {
        self.dir_index.is_some()
    }
    pub fn exist_in_archive(&self) -> bool {
        self.arc_index.is_some()
    }
}

/// UpdateProduce. `show_delete_file(arc_index)` is called for deleted archive items.
pub fn update_produce(
    pairs: &[UpdatePair],
    action_set: &ActionSet,
    mut show_delete_file: impl FnMut(usize),
) -> Result<Vec<UpdatePair2>, String> {
    let mut chain = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let mut up2 = UpdatePair2 {
            dir_index: pair.dir_index,
            arc_index: pair.arc_index,
            new_data: true,
            new_props: true,
            use_arc_props: false,
            ..Default::default()
        };
        match action_set.action(pair.state) {
            PairAction::Ignore => {
                if let Some(a) = pair.arc_index {
                    show_delete_file(a);
                }
                continue;
            }
            PairAction::Copy => {
                if pair.state == PairState::OnlyOnDisk {
                    return Err(UPDATE_ACTION_SET_COLLISION.into());
                }
                if pair.state == PairState::OnlyInArchive {
                    if let Some(h) = pair.host_index {
                        if pairs[h].dir_index.is_some() {
                            continue;
                        }
                    }
                }
                up2.new_data = false;
                up2.new_props = false;
                up2.use_arc_props = true;
            }
            PairAction::Compress => {
                if pair.state == PairState::OnlyInArchive || pair.state == PairState::NotMasked {
                    return Err(UPDATE_ACTION_SET_COLLISION.into());
                }
            }
            PairAction::CompressAsAnti => {
                up2.is_anti = true;
                up2.use_arc_props = pair.arc_index.is_some();
            }
        }
        up2.is_same_time = pair.state == PairState::SameFiles;
        chain.push(up2);
    }
    Ok(chain)
}
