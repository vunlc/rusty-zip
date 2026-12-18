//! Port of 7z2606-src/CPP/7zip/Compress/BranchMisc.cpp, BranchMisc.h, BcjCoder.cpp, BcjCoder.h:
//! the ICompressFilter wrappers around the C/Bra.c and C/Bra86.c converters.

use crate::{bra, bra86};
use sz_core::codec::CoderProps;
use sz_core::{CoderPropId, Filter, PropValue, Result, SzError};

/// The branch-converter families of 7-Zip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BranchKind {
    /// "BCJ" (x86), 0x03030103.
    X86,
    /// "PPC" (big-endian PowerPC), 0x03030205.
    Ppc,
    /// "IA64" (Itanium), 0x03030401.
    Ia64,
    /// "ARM" (little-endian), 0x03030501.
    Arm,
    /// "ARMT" (Thumb), 0x03030701.
    ArmT,
    /// "ARM64", 0xa.
    Arm64,
    /// "RISCV", 0xb.
    RiscV,
    /// "SPARC", 0x03030805.
    Sparc,
}

impl BranchKind {
    pub const ALL: [BranchKind; 8] = [
        BranchKind::X86,
        BranchKind::Ppc,
        BranchKind::Ia64,
        BranchKind::Arm,
        BranchKind::ArmT,
        BranchKind::Arm64,
        BranchKind::RiscV,
        BranchKind::Sparc,
    ];

    /// 7z method id (BcjRegister.cpp / BranchRegister.cpp).
    pub fn method_id(self) -> u64 {
        match self {
            BranchKind::X86 => 0x0303_0103,
            BranchKind::Ppc => 0x0303_0000 + 0x205,
            BranchKind::Ia64 => 0x0303_0000 + 0x401,
            BranchKind::Arm => 0x0303_0000 + 0x501,
            BranchKind::ArmT => 0x0303_0000 + 0x701,
            BranchKind::Arm64 => 0xa,
            BranchKind::RiscV => 0xb,
            BranchKind::Sparc => 0x0303_0000 + 0x805,
        }
    }

    /// 7-Zip method name.
    pub fn name(self) -> &'static str {
        match self {
            BranchKind::X86 => "BCJ",
            BranchKind::Ppc => "PPC",
            BranchKind::Ia64 => "IA64",
            BranchKind::Arm => "ARM",
            BranchKind::ArmT => "ARMT",
            BranchKind::Arm64 => "ARM64",
            BranchKind::RiscV => "RISCV",
            BranchKind::Sparc => "SPARC",
        }
    }

    pub fn from_method_id(id: u64) -> Option<BranchKind> {
        BranchKind::ALL.into_iter().find(|k| k.method_id() == id)
    }

    pub fn from_name(name: &str) -> Option<BranchKind> {
        BranchKind::ALL
            .into_iter()
            .find(|k| k.name().eq_ignore_ascii_case(name))
    }

    /// Alignment mask for the start-offset property (only ARM64 and RISCV have that property:
    /// NBranch::CEncoder / CDecoder); `None` for the property-less NBranch::CCoder kinds.
    pub fn offset_alignment_mask(self) -> Option<u32> {
        match self {
            BranchKind::Arm64 => Some(3),
            BranchKind::RiscV => Some(1),
            _ => None,
        }
    }
}

/// Converts `data` in place with a RISC converter (all kinds except `X86`, which needs a
/// state: see [`x86_convert`]). Returns the number of processed bytes.
pub fn branch_convert(kind: BranchKind, data: &mut [u8], pc: u32, encode: bool) -> usize {
    match (kind, encode) {
        (BranchKind::Ppc, true) => bra::ppc::<true>(data, pc),
        (BranchKind::Ppc, false) => bra::ppc::<false>(data, pc),
        (BranchKind::Ia64, true) => bra::ia64::<true>(data, pc),
        (BranchKind::Ia64, false) => bra::ia64::<false>(data, pc),
        (BranchKind::Arm, true) => bra::arm::<true>(data, pc),
        (BranchKind::Arm, false) => bra::arm::<false>(data, pc),
        (BranchKind::ArmT, true) => bra::armt::<true>(data, pc),
        (BranchKind::ArmT, false) => bra::armt::<false>(data, pc),
        (BranchKind::Arm64, true) => bra::arm64::<true>(data, pc),
        (BranchKind::Arm64, false) => bra::arm64::<false>(data, pc),
        (BranchKind::RiscV, true) => bra::riscv_enc(data, pc),
        (BranchKind::RiscV, false) => bra::riscv_dec(data, pc),
        (BranchKind::Sparc, true) => bra::sparc::<true>(data, pc),
        (BranchKind::Sparc, false) => bra::sparc::<false>(data, pc),
        (BranchKind::X86, enc) => {
            let mut state = bra86::X86_STATE_INIT;
            x86_convert(data, pc, &mut state, enc)
        }
    }
}

/// x86 BCJ conversion (z7_BranchConvSt_X86_Enc/_Dec). `state` starts at 0.
pub fn x86_convert(data: &mut [u8], pc: u32, state: &mut u32, encode: bool) -> usize {
    if encode {
        bra86::x86_enc(data, pc, state)
    } else {
        bra86::x86_dec(data, pc, state)
    }
}

/// A branch filter (encoder or decoder) for one [`BranchKind`]. Port of NBcj::CCoder2 (x86),
/// NBranch::CCoder (PPC, IA64, ARM, ARMT, SPARC) and NBranch::CEncoder/CDecoder (ARM64, RISCV).
pub struct BranchFilter {
    kind: BranchKind,
    encode: bool,
    pc: u32,
    pc_init: u32,
    state: u32,
}

impl BranchFilter {
    pub fn new(kind: BranchKind, encode: bool) -> Self {
        BranchFilter {
            kind,
            encode,
            pc: 0,
            pc_init: 0,
            state: bra86::X86_STATE_INIT,
        }
    }
    pub fn kind(&self) -> BranchKind {
        self.kind
    }
    pub fn is_encoder(&self) -> bool {
        self.encode
    }
    /// Start offset (pc) used after `init` (ARM64/RISCV property; 0 for the others).
    pub fn start_offset(&self) -> u32 {
        self.pc_init
    }
}

impl Filter for BranchFilter {
    fn init(&mut self) -> Result<()> {
        self.pc = self.pc_init;
        self.state = bra86::X86_STATE_INIT;
        Ok(())
    }

    #[inline]
    fn filter(&mut self, data: &mut [u8]) -> usize {
        let processed = if self.kind == BranchKind::X86 {
            x86_convert(data, self.pc, &mut self.state, self.encode)
        } else {
            branch_convert(self.kind, data, self.pc, self.encode)
        };
        self.pc = self.pc.wrapping_add(processed as u32);
        processed
    }

    /// CDecoder::SetDecoderProperties2 (ARM64/RISCV): empty or a 4-byte LE start offset.
    /// Other kinds have no ICompressSetDecoderProperties2, so 7-Zip rejects non-empty props
    /// with E_NOTIMPL.
    fn set_decoder_props(&mut self, props: &[u8]) -> Result<()> {
        match self.kind.offset_alignment_mask() {
            Some(align) => {
                let mut val = 0u32;
                if !props.is_empty() {
                    if props.len() != 4 {
                        return Err(SzError::Unsupported(format!(
                            "{} props size",
                            self.kind.name()
                        )));
                    }
                    val = u32::from_le_bytes([props[0], props[1], props[2], props[3]]);
                    if val & align != 0 {
                        return Err(SzError::Unsupported(format!(
                            "{} start offset alignment",
                            self.kind.name()
                        )));
                    }
                }
                self.pc_init = val;
                self.pc = val;
                Ok(())
            }
            None if props.is_empty() => Ok(()),
            None => Err(SzError::Unsupported(format!(
                "{} has no properties",
                self.kind.name()
            ))),
        }
    }

    /// CEncoder::SetCoderProperties (ARM64/RISCV): kDefaultProp / kBranchOffset (u32).
    /// Other kinds have no ICompressSetCoderProperties; properties are ignored.
    fn set_props(&mut self, props: &CoderProps) -> Result<()> {
        let Some(align) = self.kind.offset_alignment_mask() else {
            return Ok(());
        };
        let mut pc = 0u32;
        for (id, val) in props {
            if matches!(id, CoderPropId::DefaultProp | CoderPropId::BranchOffset) {
                let PropValue::U32(v) = val else {
                    return Err(SzError::InvalidArg("branch offset type".into()));
                };
                pc = *v;
                if pc & align != 0 {
                    return Err(SzError::InvalidArg("branch offset alignment".into()));
                }
            }
        }
        self.pc_init = pc;
        self.pc = pc;
        Ok(())
    }

    /// CEncoder::WriteCoderProperties: 4-byte LE offset if non-zero, else nothing.
    fn props(&self) -> Vec<u8> {
        if self.kind.offset_alignment_mask().is_some() && self.pc_init != 0 {
            self.pc_init.to_le_bytes().to_vec()
        } else {
            Vec::new()
        }
    }
}
