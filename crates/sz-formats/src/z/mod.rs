//! Port of 7z2606-src/CPP/7zip/Archive/ZHandler.cpp (REGISTER_ARC_I "Z", read only).
//!
//! `item_stream()` decodes into memory / a temp file (see `gz::stream_common::SpillBuffer`).

use crate::gz::stream_common::{ExtractProgress, PosReader, decode_for_open};
use std::io::Write;
use sz_core::{
    ArcInfo, AskMode, ExtractCallback, InArchive, InStreamRef, IsArcResult, OpResult, OpenCallback, OutArchive, PropId, PropValue, Result,
    SzError,
};
use sz_implode::z::{RECOMMENDED_CHECK_SIZE, check_stream};

/// kProps.
pub const PROPS: [PropId; 1] = [PropId::PackSize];

/// IsArc_Z.
pub fn is_arc_z(p: &[u8]) -> IsArcResult {
    if p.len() < 3 {
        return IsArcResult::NeedMoreInput;
    }
    let p = &p[..p.len().min(RECOMMENDED_CHECK_SIZE)];
    if !check_stream(p) {
        return IsArcResult::No;
    }
    IsArcResult::Yes
}

/// NArchive::NZ::CHandler.
#[derive(Default)]
pub struct ZHandler {
    stream: Option<InStreamRef>,
    pack_size: u64,
}

impl ZHandler {
    pub fn new() -> Self {
        Self::default()
    }

    fn decode(&self, out: Option<&mut dyn Write>, progress: &dyn sz_core::Progress) -> Result<OpResult> {
        let stream = self.stream.clone().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
        let mut rd = PosReader::new(stream, 0, 1 << 16);
        let lps = ExtractProgress { cb: progress, in_base: 0, out_base: 0, in_size_is_main: true };
        match sz_implode::z::decode(&mut rd, out, Some(&lps)) {
            Ok(()) => Ok(OpResult::Ok),
            Err(SzError::Data(_)) => Ok(OpResult::DataError),
            Err(e) => Err(e),
        }
    }
}

impl InArchive for ZHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, _cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        let mut buf = [0u8; RECOMMENDED_CHECK_SIZE];
        let mut size = 0;
        while size < buf.len() {
            let n = stream.read_at(size as u64, &mut buf[size..])?;
            if n == 0 {
                break;
            }
            size += n;
        }
        if !check_stream(&buf[..size]) {
            return Err(SzError::NotArchive);
        }
        self.pack_size = stream.size()?;
        self.stream = Some(stream);
        Ok(())
    }

    fn close(&mut self) {
        self.pack_size = 0;
        self.stream = None;
    }

    fn num_items(&self) -> u32 {
        1
    }

    fn item_property(&self, _index: u32, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::PackSize => PropValue::U64(self.pack_size),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::PhySizeCantBeDetected => PropValue::Bool(true),
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        &PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        &[]
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        if let Some(ind) = indices {
            if ind.is_empty() {
                return Ok(());
            }
            if ind != [0] {
                return Err(SzError::InvalidArg("index".into()));
            }
        }
        cb.set_total(self.pack_size);
        let ask = if test { AskMode::Test } else { AskMode::Extract };
        let mut real_out = cb.get_stream(0, ask)?;
        if !test && real_out.is_none() {
            return Ok(());
        }
        cb.prepare(0, ask)?;
        let res = self.decode(real_out.as_mut().map(|w| w.as_mut() as &mut dyn Write), cb)?;
        drop(real_out);
        cb.set_operation_result(0, res, false)
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        self.item_stream_with(index, &sz_core::NoOpenCallback)
    }

    /// Decodes the whole stream into memory / a temp file, reporting the bytes to `cb`.
    fn item_stream_with(&mut self, index: u32, cb: &dyn OpenCallback) -> Result<Option<InStreamRef>> {
        if index != 0 || self.stream.is_none() {
            return Ok(None);
        }
        let (_, s) = decode_for_open(cb, None, Some(self.pack_size), |out, p| self.decode(Some(out), p))?;
        Ok(Some(s))
    }

    fn as_out(&mut self) -> Option<&mut dyn OutArchive> {
        None
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(ZHandler::new())
}

const SIGNATURES: &[&[u8]] = &[&[0x1F, 0x9D]];

/// REGISTER_ARC_I("Z", "z taz", "* .tar", 5, k_Signature, 0, 0, IsArc_Z).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "Z",
        ext: "z taz",
        add_ext: "* .tar",
        id: 5,
        signatures: SIGNATURES,
        signature_offset: 0,
        flags: 0,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: Some(is_arc_z),
    }
}
