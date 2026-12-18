//! Port of 7z2606-src/CPP/7zip/Archive/ZstdHandler.cpp (REGISTER_ARC_IO "zstd", read only as
//! in the 7-Zip build without Z7_USE_ZSTD_COMPRESSION).
//!
//! Open parses the first frame header (all frames / blocks with the `parse` property); Extract
//! decodes with `sz_zstd::ZstdDecoder`. `item_stream()` decodes into memory / a temp file
//! (see `gz::stream_common::SpillBuffer`).

use crate::common::method_props::{parse_prop_to_u32, prop_to_bool};
use crate::gz::stream_common::{CountWriter, ExtractProgress, PosReader, decode_for_open};
use crate::tar::item::add_opt_spaced;
use std::io::Write;
use sz_core::error::error_flags;
use sz_core::registry::arc_flags;
use sz_core::{
    ArcInfo, AskMode, Decoder, ExtractCallback, InArchive, InStream, InStreamRef, OpResult, OpenCallback, OutArchive, Progress, PropId,
    PropValue, Result, SzError,
};
use sz_zstd::{ZstdDecInfo, ZstdDecoder, ZstdError};

const DESCRIPTOR_FLAG_CHECKSUM: u8 = 1 << 2;
const DESCRIPTOR_FLAG_RESERVED: u8 = 1 << 3;
const DESCRIPTOR_FLAG_UNUSED: u8 = 1 << 4;
const DESCRIPTOR_FLAG_SINGLE: u8 = 1 << 5;

fn descriptor_is_content_size_defined(d: u8) -> bool {
    d & 0xE0 != 0
}

/// CFrameHeader.
#[derive(Default, Clone, Copy)]
struct FrameHeader {
    descriptor: u8,
    window_descriptor: u8,
    dictionary_id: u32,
    content_size: u64,
}

impl FrameHeader {
    fn is_reserved(&self) -> bool {
        self.descriptor & DESCRIPTOR_FLAG_RESERVED != 0
    }
    fn is_checksum(&self) -> bool {
        self.descriptor & DESCRIPTOR_FLAG_CHECKSUM != 0
    }
    fn is_single_segment(&self) -> bool {
        self.descriptor & DESCRIPTOR_FLAG_SINGLE != 0
    }
    fn is_content_size_defined(&self) -> bool {
        descriptor_is_content_size_defined(self.descriptor)
    }
    /// Parse: returns the number of header bytes used, or None.
    fn parse(&mut self, p: &[u8]) -> Option<usize> {
        let mut size = p.len() as isize;
        if size < 2 {
            return None;
        }
        let mut i = 0;
        self.descriptor = p[i];
        i += 1;
        size -= 1;
        let mut w = 0;
        if !self.is_single_segment() {
            w = p[i];
            i += 1;
            size -= 1;
        }
        self.window_descriptor = w;
        // the original reads 4 / 8 bytes through GetUi32 / GetUi64 (buffer is padded)
        let get = |at: usize, n: usize| -> u64 {
            let mut b = [0u8; 8];
            let avail = p.len().saturating_sub(at).min(n);
            b[..avail].copy_from_slice(&p[at..at + avail]);
            u64::from_le_bytes(b)
        };
        let mut n = (self.descriptor & 3) as usize;
        let mut d = 0u32;
        if n != 0 {
            n = 1 << (n - 1);
            size -= n as isize;
            if size < 0 {
                return None;
            }
            d = get(i, n) as u32;
            i += n;
        }
        self.dictionary_id = d;
        let mut n = (self.descriptor >> 5) as usize;
        let mut v = 0u64;
        if n != 0 {
            n >>= 1;
            if n == 1 {
                v = 256;
            }
            n = 1 << n;
            size -= n as isize;
            if size < 0 {
                return None;
            }
            v += get(i, n);
            i += n;
        }
        self.content_size = v;
        Some(i)
    }
}

const SIGNATURE: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
const DATA_FRAME_SIGNATURE32: u32 = 0xFD2F_B528;
const SKIP_FRAME_SIGNATURE: u32 = 0x184D_2A50;
const SKIP_FRAME_SIGNATURE_MASK: u32 = 0xFFFF_FFF0;
const BUF_SIZE: usize = 1 << 9;
const ZSTD_FRAMEHEADERSIZE_MAX: usize = 4 + 14;
const BLOCK_TYPE_RLE: u32 = 1;
const BLOCK_TYPE_RESERVED: u32 = 3;

/// CStreamBuffer.
struct StreamBuffer<'a> {
    pos: usize,
    lim: usize,
    stream: &'a dyn InStream,
    stream_offset: u64,
    buf: [u8; BUF_SIZE + 8],
}

impl StreamBuffer<'_> {
    fn avail(&self) -> usize {
        self.lim - self.pos
    }
    fn ptr(&self) -> &[u8] {
        &self.buf[self.pos..self.lim]
    }
    fn cur_offset(&self) -> u64 {
        self.stream_offset - self.avail() as u64
    }
    fn skip_in_buf(&mut self, n: usize) {
        self.pos += n;
    }
    fn skip(&mut self, mut size: u64) {
        let mut rem = self.lim - self.pos;
        if rem != 0 {
            if rem as u64 > size {
                rem = size as usize;
            }
            self.pos += rem;
            size -= rem as u64;
            if self.pos != self.lim {
                return;
            }
        }
        if size == 0 {
            return;
        }
        self.stream_offset += size;
    }
    fn read(&mut self, mut num: usize) -> Result<()> {
        if self.lim - self.pos >= num {
            return Ok(());
        }
        if self.pos != 0 {
            self.lim -= self.pos;
            self.buf.copy_within(self.pos..self.pos + self.lim, 0);
            self.pos = 0;
        }
        let mut processed = BUF_SIZE - (self.stream_offset as usize & (BUF_SIZE - 1));
        let avail = BUF_SIZE - self.lim;
        num -= self.lim;
        if avail < processed || processed < num {
            processed = avail;
        }
        let mut got = 0;
        while got < processed {
            let n = self.stream.read_at(self.stream_offset + got as u64, &mut self.buf[self.lim + got..self.lim + processed])?;
            if n == 0 {
                break;
            }
            got += n;
        }
        self.stream_offset += got as u64;
        self.lim += got;
        // keep the GetUi32/GetUi64 overread of the original deterministic
        self.buf[self.lim..self.lim + 8.min(BUF_SIZE + 8 - self.lim)].fill(0);
        Ok(())
    }
}

/// NArchive::NZstd::CHandler.
#[derive(Default)]
pub struct ZstdHandler {
    is_arc: bool,
    unsupported_block: bool,
    was_parsed: bool,
    phy_size_decoded_defined: bool,
    unpack_size_defined: bool,
    decoded_info_defined: bool,
    parse_mode: bool,
    disable_hash: bool,
    phy_size: u64,
    phy_size_decoded: u64,
    unpack_size: u64,
    parsed_info: ZstdDecInfo,
    decoded_info: ZstdDecInfo,
    stream: Option<InStreamRef>,
}

/// kProps.
pub const PROPS: [PropId; 2] = [PropId::Size, PropId::PackSize];
/// kArcProps.
pub const ARC_PROPS: [PropId; 4] = [PropId::NumStreams, PropId::NumBlocks, PropId::Method, PropId::Crc];

fn add_u64(s: &mut String, name: &str, v: u64) {
    add_opt_spaced(s, name);
    s.push(':');
    s.push_str(&v.to_string());
}

fn print_size(s: &mut String, mut w: u64) {
    let mut c = None;
    if w & ((1 << 30) - 1) == 0 {
        c = Some('G');
        w >>= 30;
    } else if w & ((1 << 20) - 1) == 0 {
        c = Some('M');
        w >>= 20;
    } else if w & ((1 << 10) - 1) == 0 {
        c = Some('K');
        w >>= 10;
    }
    s.push_str(&w.to_string());
    if let Some(c) = c {
        s.push(c);
        s.push_str("iB");
    }
}

impl ZstdHandler {
    pub fn new() -> Self {
        Self::default()
    }

    fn info(&self) -> &ZstdDecInfo {
        if self.was_parsed || !self.decoded_info_defined { &self.parsed_info } else { &self.decoded_info }
    }

    fn method(&self) -> String {
        let p = self.info();
        let is_decoded = !(self.was_parsed || !self.decoded_info_defined);
        let mut s = String::new();
        add_opt_spaced(
            &mut s,
            if is_decoded {
                "decoded:"
            } else if self.was_parsed {
                "parsed:"
            } else {
                "header-open-only:"
            },
        );
        if p.dictionary_id != 0 {
            if p.are_dictionary_id_different {
                add_opt_spaced(&mut s, "different-dictionary-IDs");
            }
            add_opt_spaced(&mut s, "dictionary-ID:");
            s.push_str(&p.dictionary_id.to_string());
        }
        if p.descriptor_or & DESCRIPTOR_FLAG_CHECKSUM != 0 {
            add_opt_spaced(&mut s, "XXH64");
        }
        if p.descriptor_not_or & DESCRIPTOR_FLAG_CHECKSUM != 0 {
            add_opt_spaced(&mut s, "NO-XXH64");
        }
        if p.descriptor_or & DESCRIPTOR_FLAG_UNUSED != 0 {
            add_opt_spaced(&mut s, "unused_bit");
        }
        if p.descriptor_or & DESCRIPTOR_FLAG_SINGLE != 0 {
            add_opt_spaced(&mut s, "single-segments");
        }
        if p.descriptor_not_or & DESCRIPTOR_FLAG_SINGLE != 0 {
            add_opt_spaced(&mut s, "wnd-desc-log-MAX:");
            let e = (p.window_descriptor_max >> 3) as u32;
            s.push_str(&(e + 10).to_string());
            let m = p.window_descriptor_max & 7;
            if m != 0 {
                s.push('.');
                s.push_str(&m.to_string());
            }
        }
        if descriptor_is_content_size_defined(p.descriptor_or) || p.descriptor_not_or & DESCRIPTOR_FLAG_SINGLE != 0 {
            add_opt_spaced(&mut s, "wnd-MAX:");
            print_size(&mut s, p.window_size_max);
            if p.window_size_max != p.window_size_allocate_max {
                add_opt_spaced(&mut s, "wnd-use-MAX:");
                print_size(&mut s, p.window_size_allocate_max);
            }
        }
        if p.num_data_frames != 1 {
            add_u64(&mut s, "data-frames", p.num_data_frames);
        }
        if p.num_skip_frames != 0 {
            add_u64(&mut s, "skip-frames", p.num_skip_frames);
            add_u64(&mut s, "skip-frames-size-total", p.skip_frames_size);
        }
        if p.are_content_size_unknown {
            add_opt_spaced(&mut s, "unknown-content-size");
        }
        if descriptor_is_content_size_defined(p.descriptor_or) {
            add_u64(&mut s, "content-size-frame-max", p.content_size_max);
            add_u64(&mut s, "content-size-total", p.content_size_total);
        }
        s
    }

    /// Open: the frame / block walk. `Err(NotArchive)` = S_FALSE.
    fn open_impl(&mut self, stream: &InStreamRef, cb: &dyn OpenCallback) -> Result<()> {
        let mut p = ZstdDecInfo::default();
        let mut sb = StreamBuffer { pos: 0, lim: 0, stream: stream.as_ref(), stream_offset: 0, buf: [0; BUF_SIZE + 8] };
        loop {
            sb.read(ZSTD_FRAMEHEADERSIZE_MAX)?;
            if sb.avail() < 4 {
                break;
            }
            if p.num_frames() & 0xFFF == 2 {
                cb.open_set_completed(None, Some(sb.cur_offset()))?;
            }
            let v = u32::from_le_bytes(sb.ptr()[..4].try_into().unwrap());
            if v != DATA_FRAME_SIGNATURE32 {
                if v & SKIP_FRAME_SIGNATURE_MASK != SKIP_FRAME_SIGNATURE {
                    break;
                }
                self.phy_size = sb.cur_offset() + 8;
                p.num_skip_frames += 1;
                sb.skip_in_buf(4);
                if sb.avail() < 4 {
                    break;
                }
                let size = u32::from_le_bytes(sb.ptr()[..4].try_into().unwrap());
                p.skip_frames_size += size as u64;
                sb.skip_in_buf(4);
                self.phy_size = sb.cur_offset() + size as u64;
                sb.skip(size as u64);
                continue;
            }
            p.num_data_frames += 1;
            sb.skip_in_buf(4);
            let mut fh = FrameHeader::default();
            {
                let Some(used) = fh.parse(sb.ptr()) else {
                    self.phy_size = sb.stream_offset + 1;
                    break;
                };
                if fh.is_reserved() {
                    if p.num_frames() == 1 {
                        return Err(SzError::NotArchive);
                    }
                    break;
                }
                sb.skip_in_buf(used);
            }
            p.descriptor_or |= fh.descriptor;
            p.descriptor_not_or |= !fh.descriptor;
            if fh.dictionary_id != 0 {
                if p.dictionary_id == 0 {
                    p.dictionary_id = fh.dictionary_id;
                } else if p.dictionary_id != fh.dictionary_id {
                    p.are_dictionary_id_different = true;
                }
            }
            let mut block_size_allowed_max: u32 = 1 << 17;
            {
                let mut win_size = fh.content_size;
                let mut win_size_for_allocate = fh.content_size;
                if !fh.is_single_segment() {
                    if p.window_descriptor_max < fh.window_descriptor {
                        p.window_descriptor_max = fh.window_descriptor;
                    }
                    let e = (fh.window_descriptor >> 3) as u32;
                    let m = (fh.window_descriptor & 7) as u64;
                    win_size = (8 + m) << (e + 10 - 3);
                    if !fh.is_content_size_defined() || fh.dictionary_id != 0 || win_size_for_allocate > win_size {
                        win_size_for_allocate = win_size;
                    }
                }
                if block_size_allowed_max as u64 > win_size {
                    block_size_allowed_max = win_size as u32;
                }
                if p.window_size_max < win_size {
                    p.window_size_max = win_size;
                }
                if p.window_size_allocate_max < win_size_for_allocate {
                    p.window_size_allocate_max = win_size_for_allocate;
                }
            }
            if fh.is_content_size_defined() {
                p.content_size_total += fh.content_size;
                if p.content_size_max < fh.content_size {
                    p.content_size_max = fh.content_size;
                }
            } else {
                p.are_content_size_unknown = true;
            }
            p.checksum_defined = false;

            if !self.parse_mode && p.num_frames() == 1 {
                break;
            }
            self.was_parsed = true;
            let mut blocks_were_parsed = false;
            loop {
                if p.num_blocks & 0xFFF == 2 {
                    cb.open_set_completed(None, Some(sb.cur_offset()))?;
                }
                self.phy_size = sb.cur_offset() + 3;
                sb.read(3)?;
                if sb.avail() < 3 {
                    break;
                }
                let pos = sb.pos;
                sb.pos = pos + 3;
                let b = sb.buf[pos] as u32 | (sb.buf[pos + 1] as u32) << 8 | (sb.buf[pos + 2] as u32) << 16;
                p.num_blocks += 1;
                let block_type = (b >> 1) & 3;
                let mut size = b >> 3;
                if size > block_size_allowed_max || block_type == BLOCK_TYPE_RESERVED {
                    self.unsupported_block = true;
                    if p.num_frames() == 1 && p.num_blocks == 1 {
                        return Err(SzError::NotArchive);
                    }
                    break;
                }
                if block_type == BLOCK_TYPE_RLE {
                    size = 1;
                }
                self.phy_size = sb.cur_offset() + size as u64;
                sb.skip(size as u64);
                if b & 1 != 0 {
                    blocks_were_parsed = true;
                    break;
                }
            }
            if !blocks_were_parsed {
                break;
            }
            if fh.is_checksum() {
                self.phy_size = sb.cur_offset() + 4;
                sb.read(4)?;
                if sb.avail() < 4 {
                    break;
                }
                p.checksum_defined = true;
                p.checksum = u32::from_le_bytes(sb.ptr()[..4].try_into().unwrap());
                sb.skip_in_buf(4);
            }
        }
        self.parsed_info = p;
        if self.parsed_info.num_frames() == 0 {
            return Err(SzError::NotArchive);
        }
        Ok(())
    }

    /// The Extract body after PrepareOperation.
    fn decode_all(&mut self, out: Option<&mut (dyn Write + Send)>, cb: &dyn Progress) -> Result<OpResult> {
        let stream = self.stream.clone().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
        let mut rd = PosReader::new(stream, 0, 1 << 19);
        let mut out = CountWriter { inner: out, size: 0 };
        let mut dec = ZstdDecoder::new();
        dec.set_finish_mode(true);
        dec.set_disable_hash(self.disable_hash);
        let lps = ExtractProgress { cb, in_base: 0, out_base: 0, in_size_is_main: true };
        let r = dec.decode(&mut rd, &mut out, None, Some(&lps));
        out.flush()?;
        let out_size = out.size;
        let hres_ok = match r {
            Ok(()) => true,
            Err(SzError::OutOfMemory) => return Err(SzError::OutOfMemory),
            Err(SzError::Unsupported(_)) => return Ok(OpResult::UnsupportedMethod),
            Err(SzError::Data(_) | SzError::Crc | SzError::UnexpectedEnd | SzError::NotArchive) => false,
            Err(e) => return Err(e),
        };
        self.decoded_info_defined = true;
        self.decoded_info = *dec.info();
        self.phy_size_decoded = dec.in_processed_size();
        self.phy_size_decoded_defined = true;
        self.unpack_size_defined = true;
        self.unpack_size = out_size;
        let res = dec.res_info();
        Ok(match res.decode_res {
            Err(ZstdError::Crc) => OpResult::CrcError,
            Err(ZstdError::NoArchive) => {
                self.is_arc = false;
                OpResult::IsNotArc
            }
            Err(ZstdError::InputEof) => OpResult::UnexpectedEnd,
            ref d => {
                let mut op = OpResult::DataError;
                if hres_ok && d.is_ok() {
                    op = OpResult::Ok;
                }
                if res.extra_size != 0 {
                    op = OpResult::DataAfterEnd;
                }
                op
            }
        })
    }

    fn set_properties_impl(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.disable_hash = false;
        self.parse_mode = false;
        for (name, value) in props {
            if name == "parse" {
                self.parse_mode = prop_to_bool(value)?;
                continue;
            }
            if name.len() >= 3 && name[..3].eq_ignore_ascii_case("crc") {
                let mut crc_size = 4;
                parse_prop_to_u32(&name[3..], value, &mut crc_size)?;
                match crc_size {
                    0 => self.disable_hash = true,
                    4 => self.disable_hash = false,
                    _ => return Err(SzError::InvalidArg(name.clone())),
                }
                continue;
            }
            // without Z7_USE_ZSTD_COMPRESSION other properties are ignored
        }
        Ok(())
    }
}

impl InArchive for ZstdHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        if let Err(e) = self.open_impl(&stream, cb) {
            self.close();
            return Err(e);
        }
        self.is_arc = true;
        self.stream = Some(stream);
        Ok(())
    }

    fn close(&mut self) {
        let (parse_mode, disable_hash) = (self.parse_mode, self.disable_hash);
        *self = ZstdHandler { parse_mode, disable_hash, ..ZstdHandler::default() };
    }

    fn num_items(&self) -> u32 {
        1
    }

    fn item_property(&self, _index: u32, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::PackSize if self.was_parsed => PropValue::U64(self.phy_size),
            PropId::PackSize if self.phy_size_decoded_defined => PropValue::U64(self.phy_size_decoded),
            PropId::Size if self.was_parsed && !self.parsed_info.are_content_size_unknown => {
                PropValue::U64(self.parsed_info.content_size_total)
            }
            PropId::Size if self.unpack_size_defined => PropValue::U64(self.unpack_size),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        let p = self.info();
        let have = self.was_parsed || self.decoded_info_defined;
        Ok(match prop {
            PropId::PhySize if self.was_parsed => PropValue::U64(self.phy_size),
            PropId::PhySize if self.phy_size_decoded_defined => PropValue::U64(self.phy_size_decoded),
            PropId::UnpackSize if self.unpack_size_defined => PropValue::U64(self.unpack_size),
            PropId::NumStreams if have => PropValue::U64(p.num_data_frames),
            PropId::NumBlocks if have => PropValue::U64(p.num_blocks),
            PropId::Crc if p.checksum_defined && p.num_data_frames == 1 => PropValue::U32(p.checksum),
            PropId::Method => PropValue::Str(self.method()),
            PropId::ErrorFlags => {
                let mut v = 0;
                if !self.is_arc {
                    v |= error_flags::IS_NOT_ARC;
                }
                if self.unsupported_block {
                    v |= error_flags::UNSUPPORTED_METHOD;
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
        if self.was_parsed {
            cb.set_total(self.phy_size);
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
        let unpack = sz_core::archive::prop_u64(self, 0, PropId::Size);
        let pack = stream.size().ok();
        let (r, s) = decode_for_open(cb, unpack, pack, |out, p| self.decode_all(Some(out), p))?;
        if r == OpResult::IsNotArc {
            return Ok(None);
        }
        Ok(Some(s))
    }

    fn set_open_properties(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.set_properties_impl(props)
    }

    fn as_out(&mut self) -> Option<&mut dyn OutArchive> {
        None
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(ZstdHandler::new())
}

const SIGNATURES: &[&[u8]] = &[&SIGNATURE];

/// REGISTER_ARC_IO("zstd", "zst tzst", "* .tar", 0xe, k_Signature, 0, kKeepName, 0, NULL)
/// (no IOutArchive in this build: `can_update` false).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "zstd",
        ext: "zst tzst",
        add_ext: "* .tar",
        id: 0xE,
        signatures: SIGNATURES,
        signature_offset: 0,
        flags: arc_flags::KEEP_NAME,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frame_header() {
        let mut fh = FrameHeader::default();
        // single segment (no window descriptor), FCS flag 1 => 1-byte content size
        assert_eq!(fh.parse(&[0x20, 5]), Some(2));
        assert!(fh.is_single_segment());
        assert_eq!(fh.content_size, 5);
        // window descriptor present, 2-byte content size (+256)
        assert_eq!(fh.parse(&[0x40, 0x58, 0x10, 0x00, 0, 0]), Some(4));
        assert_eq!(fh.content_size, 256 + 0x10);
        assert_eq!(fh.window_descriptor, 0x58);
        let mut s = String::new();
        print_size(&mut s, 8 << 20);
        assert_eq!(s, "8MiB");
    }
}
