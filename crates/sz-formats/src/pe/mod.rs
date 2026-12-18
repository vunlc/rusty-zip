//! Port of 7z2606-src/CPP/7zip/Archive/PeHandler.cpp: the PE, COFF and TE handlers.
//!
//! Registration order in the original file: PE (`REGISTER_ARC_I`), COFF
//! (`REGISTER_ARC_I_CLS_NO_SIG`), TE (`REGISTER_ARC_I`).

pub mod handler;
pub(crate) mod res;
pub mod te;

pub use handler::{ArcPropEntry, KPID_USER_DEFINED, PE_ARC_PROPS, PeHandler, calc_checksum, is_arc_coff, is_arc_pe, user_prop};
pub use te::{TE_ARC_PROPS, TE_USER_PROP_SUB_SYSTEM, TeHandler, is_arc_te};

use sz_core::registry::arc_flags;
use sz_core::{ArcInfo, InArchive};

/// 7-Zip's OpenArchive calls `IArchiveAllowTail::AllowTail(true)` for every kPreArc format
/// before `Open`, so the registered constructors create handlers with the tail allowed.
fn create_pe() -> Box<dyn InArchive> {
    let mut h = PeHandler::new();
    h.set_allow_tail(true);
    Box::new(h)
}

fn create_coff() -> Box<dyn InArchive> {
    Box::new(PeHandler::new_coff())
}

fn create_te() -> Box<dyn InArchive> {
    let mut h = TeHandler::new();
    h.set_allow_tail(true);
    Box::new(h)
}

/// REGISTER_ARC_I("PE", "exe dll sys", NULL, 0xDD, "MZ", 0, kPreArc, IsArc_Pe).
pub fn pe_arc_info() -> ArcInfo {
    ArcInfo {
        name: "PE",
        ext: "exe dll sys",
        add_ext: "",
        id: 0xDD,
        signatures: &[b"MZ"],
        signature_offset: 0,
        flags: arc_flags::PRE_ARC,
        time_flags: 0,
        create: create_pe,
        can_update: false,
        is_arc: Some(is_arc_pe),
    }
}

/// REGISTER_ARC_I_CLS_NO_SIG(CHandler(true), "COFF", "obj", NULL, 0xC6, 0, kStartOpen, IsArc_Coff).
pub fn coff_arc_info() -> ArcInfo {
    ArcInfo {
        name: "COFF",
        ext: "obj",
        add_ext: "",
        id: 0xC6,
        signatures: &[],
        signature_offset: 0,
        flags: arc_flags::START_OPEN,
        time_flags: 0,
        create: create_coff,
        can_update: false,
        is_arc: Some(is_arc_coff),
    }
}

/// REGISTER_ARC_I("TE", "te", NULL, 0xCF, "VZ", 0, kPreArc, IsArc_Te).
pub fn te_arc_info() -> ArcInfo {
    ArcInfo {
        name: "TE",
        ext: "te",
        add_ext: "",
        id: 0xCF,
        signatures: &[b"VZ"],
        signature_offset: 0,
        flags: arc_flags::PRE_ARC,
        time_flags: 0,
        create: create_te,
        can_update: false,
        is_arc: Some(is_arc_te),
    }
}

/// All formats of this module, in 7-Zip's registration order: PE, COFF, TE.
pub fn arc_infos() -> Vec<ArcInfo> {
    vec![pe_arc_info(), coff_arc_info(), te_arc_info()]
}
