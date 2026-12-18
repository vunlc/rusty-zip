//! Port of 7z2606-src/CPP/7zip/Archive/Bz2Handler.cpp (REGISTER_ARC_IO "bzip2").
//!
//! Reads concatenated bzip2 streams (`DecodeAllStreams`), multithreaded when `mt` > 1; writes
//! one stream with `sz_bzip2::BZip2Encoder` (multithreaded, byte-identical to 7-Zip).
//! `item_stream()` decodes into memory / a temp file (see `gz::stream_common::SpillBuffer`).

use crate::common::handler_out::SingleMethodProps;
use crate::gz::stream_common::{CountWriter, ExtractProgress, PosReader, UpdateProgress, copy_stream, decode_for_open};
use std::io::Write;
use sz_bzip2::{BZip2Decoder, BZip2Encoder, is_block_sig, is_end_sig};
use sz_core::error::error_flags;
use sz_core::registry::arc_flags;
use sz_core::{
    ArcInfo, AskMode, CoderPropId, Decoder, Encoder, ExtractCallback, InArchive, InStreamRef, IsArcResult, OpResult, OpenCallback,
    OutArchive, Progress, PropId, PropValue, Result, SzError, UpdateCallback, UpdateItem, WriteSeek,
};

/// kProps.
pub const PROPS: [PropId; 2] = [PropId::Size, PropId::PackSize];
/// kArcProps.
pub const ARC_PROPS: [PropId; 2] = [PropId::NumStreams, PropId::NumBlocks];

const SIGNATURE_CHECK_SIZE: usize = 10;

/// IsArc_BZip2.
pub fn is_arc_bzip2(p: &[u8]) -> IsArcResult {
    if p.len() < SIGNATURE_CHECK_SIZE {
        return IsArcResult::NeedMoreInput;
    }
    if p[0] != b'B' || p[1] != b'Z' || p[2] != b'h' || p[3] < b'1' || p[3] > b'9' {
        return IsArcResult::No;
    }
    if is_block_sig(&p[4..]) || is_end_sig(&p[4..]) {
        return IsArcResult::Yes;
    }
    IsArcResult::No
}

/// NArchive::NBz2::CHandler.
#[derive(Default)]
pub struct Bz2Handler {
    stream: Option<InStreamRef>,
    is_arc: bool,
    data_after_end: bool,
    need_more_input: bool,
    pack_size_defined: bool,
    unpack_size_defined: bool,
    num_streams_defined: bool,
    num_blocks_defined: bool,
    pack_size: u64,
    unpack_size: u64,
    num_streams: u64,
    num_blocks: u64,
    props: SingleMethodProps,
}

impl Bz2Handler {
    pub fn new() -> Self {
        Self::default()
    }

    /// The body of Extract after GetStream / PrepareOperation.
    fn decode_all(&mut self, out: Option<&mut (dyn Write + Send)>, cb: &dyn Progress) -> Result<OpResult> {
        let stream = self.stream.clone().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
        let mut rd = PosReader::new(stream, 0, 1 << 20);
        let mut out = CountWriter { inner: out, size: 0 };
        let mut dec = BZip2Decoder::new();
        dec.set_num_threads(self.props.common.num_threads.max(1));
        dec.set_finish_mode(true);
        dec.set_decode_all_streams(true);
        self.data_after_end = false;
        self.need_more_input = false;

        let progress = ExtractProgress { cb, in_base: 0, out_base: 0, in_size_is_main: true };
        let mut s_false = match dec.decode(&mut rd, &mut out, None, Some(&progress)) {
            Ok(()) => false,
            Err(SzError::Crc | SzError::UnexpectedEnd | SzError::Data(_)) => true,
            Err(e) => return Err(e),
        };
        out.flush()?;

        if dec.num_streams() == 0 {
            self.is_arc = false;
            s_false = true;
        } else {
            let in_processed = dec.input_processed_size();
            let mut pack_size = in_processed;
            if dec.need_more_input() {
                self.need_more_input = true;
            }
            if !dec.is_bz() {
                pack_size = dec.finished_pack_size();
                if pack_size != in_processed {
                    self.data_after_end = true;
                }
            }
            self.pack_size = pack_size;
            self.unpack_size = dec.out_processed_size();
            self.num_streams = dec.num_streams();
            self.num_blocks = dec.num_blocks();
            self.pack_size_defined = true;
            self.unpack_size_defined = true;
            self.num_streams_defined = true;
            self.num_blocks_defined = true;
        }

        Ok(if !self.is_arc {
            OpResult::IsNotArc
        } else if self.need_more_input {
            OpResult::UnexpectedEnd
        } else if dec.crc_error() {
            OpResult::CrcError
        } else if self.data_after_end {
            OpResult::DataAfterEnd
        } else if s_false || dec.minor_error() {
            OpResult::DataError
        } else {
            OpResult::Ok
        })
    }
}

impl InArchive for Bz2Handler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, _cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        let mut buf = [0u8; SIGNATURE_CHECK_SIZE];
        // ReadStream_FALSE
        if stream.size()? < SIGNATURE_CHECK_SIZE as u64 {
            return Err(SzError::NotArchive);
        }
        stream.read_exact_at(0, &mut buf)?;
        if is_arc_bzip2(&buf) == IsArcResult::No {
            return Err(SzError::NotArchive);
        }
        self.is_arc = true;
        self.stream = Some(stream);
        Ok(())
    }

    fn close(&mut self) {
        self.is_arc = false;
        self.data_after_end = false;
        self.need_more_input = false;
        self.pack_size_defined = false;
        self.unpack_size_defined = false;
        self.num_streams_defined = false;
        self.num_blocks_defined = false;
        self.pack_size = 0;
        self.stream = None;
    }

    fn num_items(&self) -> u32 {
        1
    }

    fn item_property(&self, _index: u32, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::PackSize if self.pack_size_defined => PropValue::U64(self.pack_size),
            PropId::Size if self.unpack_size_defined => PropValue::U64(self.unpack_size),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::PhySize if self.pack_size_defined => PropValue::U64(self.pack_size),
            PropId::UnpackSize if self.unpack_size_defined => PropValue::U64(self.unpack_size),
            PropId::NumStreams if self.num_streams_defined => PropValue::U64(self.num_streams),
            PropId::NumBlocks if self.num_blocks_defined => PropValue::U64(self.num_blocks),
            PropId::ErrorFlags => {
                let mut v = 0;
                if !self.is_arc {
                    v |= error_flags::IS_NOT_ARC;
                }
                if self.need_more_input {
                    v |= error_flags::UNEXPECTED_END;
                }
                if self.data_after_end {
                    v |= error_flags::DATA_AFTER_END;
                }
                PropValue::U32(v)
            }
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        &PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        &ARC_PROPS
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
        if self.pack_size_defined {
            cb.set_total(self.pack_size);
        }
        let ask = if test { AskMode::Test } else { AskMode::Extract };
        let mut real_out = cb.get_stream(0, ask)?;
        if !test && real_out.is_none() {
            return Ok(());
        }
        cb.prepare(0, ask)?;
        let res = self.decode_all(real_out.as_mut().map(|w| w.as_mut() as &mut (dyn Write + Send)), cb)?;
        drop(real_out);
        cb.set_operation_result(0, res, false)
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        self.item_stream_with(index, &sz_core::NoOpenCallback)
    }

    /// Decodes the whole stream into memory / a temp file, reporting the bytes to `cb`.
    fn item_stream_with(&mut self, index: u32, cb: &dyn OpenCallback) -> Result<Option<InStreamRef>> {
        let Some(stream) = self.stream.clone() else { return Ok(None) };
        if index != 0 {
            return Ok(None);
        }
        let unpack = self.unpack_size_defined.then_some(self.unpack_size);
        let pack = if self.pack_size_defined { Some(self.pack_size) } else { stream.size().ok() };
        let (r, s) = decode_for_open(cb, unpack, pack, |out, p| self.decode_all(Some(out), p))?;
        if r == OpResult::IsNotArc {
            return Ok(None);
        }
        Ok(Some(s))
    }

    fn set_open_properties(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.props.set_properties(props)
    }

    fn as_out(&mut self) -> Option<&mut dyn OutArchive> {
        Some(self)
    }
}

impl OutArchive for Bz2Handler {
    /// GET_FileTimeType_NotDefined_for_GetFileTimeType.
    fn file_time_type(&self) -> u32 {
        0
    }

    fn set_properties(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.props.set_properties(props)
    }

    fn update(&mut self, out: &mut dyn WriteSeek, items: &[UpdateItem], cb: &dyn UpdateCallback) -> Result<()> {
        if items.len() != 1 {
            return Err(SzError::InvalidArg("bzip2 stores exactly one file".into()));
        }
        let ui = &items[0];
        if ui.new_props && ui.is_dir {
            return Err(SzError::InvalidArg("bzip2 can't store a folder".into()));
        }
        if ui.new_data {
            // UpdateArchive
            let Some(mut file_in) = cb.get_stream(0)? else {
                return Err(SzError::Other("S_FALSE: can't open the input file".into()));
            };
            cb.set_total(ui.size);
            let mut props = self.props.coder_props();
            props.push((CoderPropId::NumThreads, PropValue::U32(self.props.common.num_threads.max(1))));
            let mut enc = BZip2Encoder::new();
            enc.set_props(&props)?;
            let progress = UpdateProgress { cb, in_base: 0, out_base: 0 };
            enc.encode(file_in.as_mut(), out, Some(ui.size), Some(&progress))?;
            out.flush()?;
            return cb.set_operation_result(0, OpResult::Ok);
        }
        if ui.index_in_archive != Some(0) {
            return Err(SzError::InvalidArg("index in archive".into()));
        }
        let Some(stream) = self.stream.clone() else { return Err(SzError::Unsupported(String::new())) };
        copy_stream(stream.as_ref(), 0, out, cb)?;
        out.flush()?;
        Ok(())
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(Bz2Handler::new())
}

const SIGNATURES: &[&[u8]] = &[b"BZh"];

/// REGISTER_ARC_IO("bzip2", "bz2 bzip2 tbz2 tbz", "* * .tar .tar", 2, ..., kKeepName, 0, IsArc_BZip2).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "bzip2",
        ext: "bz2 bzip2 tbz2 tbz",
        add_ext: "* * .tar .tar",
        id: 2,
        signatures: SIGNATURES,
        signature_offset: 0,
        flags: arc_flags::KEEP_NAME,
        time_flags: 0,
        create,
        can_update: true,
        is_arc: Some(is_arc_bzip2),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn is_arc() {
        let mut v = b"BZh9".to_vec();
        assert_eq!(is_arc_bzip2(&v), IsArcResult::NeedMoreInput);
        v.extend_from_slice(&[0x31, 0x41, 0x59, 0x26, 0x53, 0x59]);
        assert_eq!(is_arc_bzip2(&v), IsArcResult::Yes);
        v[3] = b'0';
        assert_eq!(is_arc_bzip2(&v), IsArcResult::No);
        let e = [b'B', b'Z', b'h', b'1', 0x17, 0x72, 0x45, 0x38, 0x50, 0x90];
        assert_eq!(is_arc_bzip2(&e), IsArcResult::Yes);
    }
}
