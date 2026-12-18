//! RustyZip filters: branch converters (BCJ x86, PPC, IA64, ARM, ARMT, ARM64, RISCV, SPARC),
//! BCJ2, Delta, byte swap and the Copy coder.
//!
//! Port of 7z2606-src/C/{Bra.c, Bra.h, Bra86.c, BraIA64.c, Bcj2.c, Bcj2.h, Bcj2Enc.c, Delta.c,
//! Delta.h, SwapBytes.c} and CPP/7zip/Compress/{BcjCoder.cpp, Bcj2Coder.cpp, BranchMisc.cpp,
//! BranchRegister.cpp, Bcj2Register.cpp, BcjRegister.cpp, DeltaFilter.cpp, ByteSwap.cpp,
//! CopyCoder.cpp, CopyRegister.cpp}.

pub mod bcj2_dec;
pub mod bcj2_enc;
mod bcj2_scan;
pub mod bra;
pub mod bra86;
pub mod branch;
pub mod copy;
pub mod delta;
pub mod swap;

pub use bcj2_dec::Bcj2Decoder;
pub use bcj2_enc::Bcj2Encoder;
pub use branch::{BranchFilter, BranchKind, branch_convert, x86_convert};
pub use copy::CopyCoder;
pub use delta::DeltaFilter;
pub use swap::ByteSwap;

use sz_core::registry::{CodecInfo, CoderFactory};
use sz_core::{Decoder, Encoder, Filter};

/// Method ids (see the *Register.cpp files).
pub mod method_id {
    pub const COPY: u64 = 0;
    pub const DELTA: u64 = 3;
    pub const BCJ: u64 = 0x0303_0103;
    pub const BCJ2: u64 = 0x0303_011B;
    pub const PPC: u64 = 0x0303_0205;
    pub const IA64: u64 = 0x0303_0401;
    pub const ARM: u64 = 0x0303_0501;
    pub const ARMT: u64 = 0x0303_0701;
    pub const SPARC: u64 = 0x0303_0805;
    pub const ARM64: u64 = 0xa;
    pub const RISCV: u64 = 0xb;
    pub const SWAP2: u64 = 0x0002_0302;
    pub const SWAP4: u64 = 0x0002_0304;
}

macro_rules! branch_factories {
    ($($kind:ident => $dec:ident, $enc:ident;)*) => {
        $(
            fn $dec() -> Box<dyn Filter> { Box::new(BranchFilter::new(BranchKind::$kind, false)) }
            fn $enc() -> Box<dyn Filter> { Box::new(BranchFilter::new(BranchKind::$kind, true)) }
        )*
    };
}

branch_factories! {
    X86 => x86_dec, x86_enc;
    Ppc => ppc_dec, ppc_enc;
    Ia64 => ia64_dec, ia64_enc;
    Arm => arm_dec, arm_enc;
    ArmT => armt_dec, armt_enc;
    Arm64 => arm64_dec, arm64_enc;
    RiscV => riscv_dec, riscv_enc;
    Sparc => sparc_dec, sparc_enc;
}

fn delta_dec() -> Box<dyn Filter> {
    Box::new(DeltaFilter::new(false))
}
fn delta_enc() -> Box<dyn Filter> {
    Box::new(DeltaFilter::new(true))
}
fn swap2() -> Box<dyn Filter> {
    Box::new(ByteSwap::new(2))
}
fn swap4() -> Box<dyn Filter> {
    Box::new(ByteSwap::new(4))
}
fn copy_dec() -> Box<dyn Decoder> {
    Box::new(CopyCoder::new())
}
fn copy_enc() -> Box<dyn Encoder> {
    Box::new(CopyCoder::new())
}

fn filter(
    id: u64,
    name: &'static str,
    dec: fn() -> Box<dyn Filter>,
    enc: fn() -> Box<dyn Filter>,
) -> CodecInfo {
    CodecInfo {
        id,
        name,
        num_streams: 1,
        factory: CoderFactory::Filter {
            decoder: Some(dec),
            encoder: Some(enc),
        },
    }
}

/// Codec registrations of this crate, with 7-Zip's method ids and names.
///
/// BCJ2 has 4 coder streams and does not fit the single-stream `Decoder`/`Encoder` traits:
/// its entry has `num_streams == 4` and no factories; the 7z handler instantiates
/// [`Bcj2Decoder`] / [`Bcj2Encoder`] directly.
pub fn all_codecs() -> Vec<CodecInfo> {
    vec![
        CodecInfo {
            id: method_id::COPY,
            name: "Copy",
            num_streams: 1,
            factory: CoderFactory::Coder {
                decoder: Some(copy_dec),
                encoder: Some(copy_enc),
            },
        },
        filter(method_id::DELTA, "Delta", delta_dec, delta_enc),
        filter(method_id::BCJ, "BCJ", x86_dec, x86_enc),
        CodecInfo {
            id: method_id::BCJ2,
            name: "BCJ2",
            num_streams: 4,
            factory: CoderFactory::Coder {
                decoder: None,
                encoder: None,
            },
        },
        filter(method_id::PPC, "PPC", ppc_dec, ppc_enc),
        filter(method_id::IA64, "IA64", ia64_dec, ia64_enc),
        filter(method_id::ARM, "ARM", arm_dec, arm_enc),
        filter(method_id::ARMT, "ARMT", armt_dec, armt_enc),
        filter(method_id::SPARC, "SPARC", sparc_dec, sparc_enc),
        filter(method_id::ARM64, "ARM64", arm64_dec, arm64_enc),
        filter(method_id::RISCV, "RISCV", riscv_dec, riscv_enc),
        filter(method_id::SWAP2, "Swap2", swap2, swap2),
        filter(method_id::SWAP4, "Swap4", swap4, swap4),
    ]
}
