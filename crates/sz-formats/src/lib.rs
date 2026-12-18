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
    FORMATS.get_or_init(|| {
        // Order follows `7zz i` (docs/7zz-formats.md): it decides signature-detection priority.
        // AVB and LVM are not in the reference 7zz build (commented out in Arc_gcc.mak); they go last.
        let mut v = vec![
            sevenz::arc_info(),
            apfs::arc_info(),
            apm::arc_info(),
            ar::arc_info(),
            arj::arc_info(),
            base64::arc_info(),
            pe::coff_arc_info(),
            cab::arc_info(),
            chm::arc_info(),
            com::arc_info(),
            cpio::arc_info(),
            cramfs::arc_info(),
            dmg::arc_info(),
            elf::arc_info(),
            ext::arc_info(),
            fat::arc_info(),
            flv::arc_info(),
            gpt::arc_info(),
            hfs::arc_info(),
            chm::hxs_arc_info(),
            ihex::arc_info(),
            iso::arc_info(),
            lp::arc_info(),
            lzh::arc_info(),
            mbr::arc_info(),
            macho::arc_info(),
            mslz::arc_info(),
            mub::arc_info(),
            ntfs::arc_info(),
        ];
        v.push(nsis::arc_info());
        v.push(pe::pe_arc_info());
        v.push(ppmd_arc::arc_info());
        v.push(qcow::arc_info());
        v.extend(rar::arc_infos());
        v.push(rpm::arc_info());
        v.push(swf::arc_info_swf());
        v.push(swf::arc_info_swfc());
        v.push(sparse::arc_info());
        v.push(split::arc_info());
        v.push(squashfs::arc_info());
        v.push(pe::te_arc_info());
        v.extend(uefi::arc_infos());
        v.push(udf::arc_info());
        v.push(vdi::arc_info());
        v.push(vhd::arc_info());
        v.push(vhdx::arc_info());
        v.push(vmdk::arc_info());
        v.push(xar::arc_info());
        v.push(z::arc_info());
        v.push(bz2::arc_info());
        v.push(gz::arc_info());
        v.extend(lzma::arc_infos());
        v.push(tar::arc_info());
        v.push(wim::arc_info());
        v.push(xz::arc_info());
        v.push(zip::arc_info());
        v.push(zstd::arc_info());
        v.push(avb::arc_info());
        v.push(lvm::arc_info());
        v
    })
}

/// Finds a format by `-t` name (case-insensitive).
pub fn find_format(name: &str) -> Option<&'static ArcInfo> {
    all_formats().iter().find(|f| f.name.eq_ignore_ascii_case(name))
}

/// Formats whose extension list contains `ext` (case-insensitive).
pub fn formats_for_ext(ext: &str) -> Vec<&'static ArcInfo> {
    all_formats().iter().filter(|f| f.extensions().any(|e| e.eq_ignore_ascii_case(ext))).collect()
}
