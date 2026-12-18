//! Archive format handlers. Port of 7z2606-src/CPP/7zip/Archive/**.
//!
//! Each format lives in its own module and exposes `pub fn arc_info() -> ArcInfo`.
//! `all_formats()` lists them in the same order as 7-Zip's registration (affects
//! open-by-signature priority).

use std::sync::OnceLock;
use sz_core::ArcInfo;

pub mod apfs;
pub mod apm;
pub mod ar;
pub mod arj;
pub mod avb;
pub mod base64;
pub mod bz2;
pub mod cab;
pub mod chm;
pub mod com;
pub mod common;
pub mod cpio;
pub mod cramfs;
pub mod dmg;
pub mod elf;
pub mod ext;
pub mod fat;
pub mod flv;
pub mod gpt;
pub mod gz;
pub mod hfs;
pub mod ihex;
pub mod iso;
pub mod lp;
pub mod lvm;
pub mod lzh;
pub mod lzma;
pub mod macho;
pub mod mbr;
pub mod mslz;
pub mod mub;
pub mod nsis;
pub mod ntfs;
pub mod pe;
pub mod ppmd_arc;
pub mod qcow;
pub mod rar;
pub mod rpm;
pub mod sevenz;
pub mod sparse;
pub mod split;
pub mod squashfs;
pub mod swf;
pub mod tar;
pub mod udf;
pub mod uefi;
pub mod vdi;
pub mod vhd;
pub mod vhdx;
pub mod vmdk;
pub mod wim;
pub mod xar;
pub mod xz;
pub mod z;
pub mod zip;
pub mod zstd;

/// All registered formats.
pub fn all_formats() -> &'static [ArcInfo] {
    static FORMATS: OnceLock<Vec<ArcInfo>> = OnceLock::new();
    FORMATS.get_or_init(|| vec![zip::arc_info()])
}

/// Finds a format by `-t` name (case-insensitive).
pub fn find_format(name: &str) -> Option<&'static ArcInfo> {
    all_formats().iter().find(|f| f.name.eq_ignore_ascii_case(name))
}

/// Formats whose extension list contains `ext` (case-insensitive).
pub fn formats_for_ext(ext: &str) -> Vec<&'static ArcInfo> {
    all_formats().iter().filter(|f| f.extensions().any(|e| e.eq_ignore_ascii_case(ext))).collect()
}
