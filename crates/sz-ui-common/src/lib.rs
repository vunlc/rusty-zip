//! RustyZip UI common layer: port of 7z2606-src/CPP/7zip/UI/Common (archive open / extract /
//! update / list helpers, command line parsing) and CPP/Common/{Wildcard, ListFileUtils,
//! CommandLineParser}.cpp. Shared by the `rzz` console and the `rustyzip` GUI.

pub mod archive_cmdline;
pub mod bench;
pub mod cmdline_parser;
pub mod default_name;
pub mod enum_dir_items;
pub mod error_msg;
pub mod extract;
pub mod extract_callback;
pub mod extracting_file_path;
pub mod hash_calc;
pub mod list_file;
pub mod load_codecs;
pub mod open_archive;
pub mod prop_id_utils;
pub mod set_properties;
pub mod temp_files;
pub mod ui;
pub mod update;
pub mod update_action;
pub mod update_callback;
pub mod update_pair;
pub mod update_produce;
pub mod wildcard;
pub mod work_dir;

pub use extract::{extract, extract_items, test, ExtractOptions, ExtractStats, OutDirMode};
pub use extract_callback::{OverwriteMode, PathMode};
pub use hash_calc::{hash_files, HashBundle};
pub use load_codecs::Codecs;
pub use open_archive::{open_archive, ArchiveLink, OpenOptions};
pub use ui::{DirItemsUi, ExtractUi, HashUi, OpenUi, OverwriteAnswer, OverwriteFileInfo, SilentUi, UpdateUi};
pub use update::{delete_items, rename_item, update, UpdateOptions, UpdateStats};

/// Serializes tests that change process-global state (current dir, case sensitivity).
#[cfg(test)]
pub(crate) fn test_lock() -> std::sync::MutexGuard<'static, ()> {
    static L: std::sync::Mutex<()> = std::sync::Mutex::new(());
    L.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod mock_tests;
