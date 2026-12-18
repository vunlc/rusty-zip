//! Port of 7z2606-src/CPP/7zip/Archive/SwfHandler.cpp: two formats,
//! - `SWFc` (NSwfc): a zlib (`CWS`) or LZMA (`ZWS`) compressed Flash file whose single item is
//!   the uncompressed `FWS` file;
//! - `SWF` (NSwf): an uncompressed Flash file listed as its tags (`<index>.<type>`).
//!
//! The optional `Z7_SWF_UPDATE` code (disabled in 7-Zip builds) is not ported.

use std::io::{BufReader, Write};

use sz_core::stream::{InStreamReader, LimitedReader};
use sz_core::{
    ArcInfo, AskMode, Decoder, ExtractCallback, InArchive, InStreamRef, IsArcResult, OpResult, OpenCallback, PropId,
    PropValue, Result, SzError,
};

const K_FILE_SIZE_MAX: u32 = 1 << 29;

const K_HEADER_BASE_SIZE: usize = 8;
const K_HEADER_LZMA_SIZE: usize = 17;

const SWF_UNCOMPRESSED: u8 = b'F';
const SWF_COMPRESSED_ZLIB: u8 = b'C';
const SWF_COMPRESSED_LZMA: u8 = b'Z';

const K_VER_LIM: u8 = 64;

#[inline]
fn get_ui32(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}

/// NSwfc::IsArc_Swf.
pub fn is_arc_swf(p: &[u8]) -> IsArcResult {
    if p.len() < K_HEADER_BASE_SIZE {
        return IsArcResult::NeedMoreInput;
    }
    if p[0] != SWF_UNCOMPRESSED || p[1] != b'W' || p[2] != b'S' || p[3] >= K_VER_LIM {
        return IsArcResult::No;
    }
    if get_ui32(&p[4..]) > K_FILE_SIZE_MAX {
        return IsArcResult::No;
    }
    IsArcResult::Yes
}

/// NSwfc::IsArc_Swfc.
pub fn is_arc_swfc(p: &[u8]) -> IsArcResult {
    if p.len() < K_HEADER_BASE_SIZE + 2 + 1 {
        return IsArcResult::NeedMoreInput;
    }
    if (p[0] != SWF_COMPRESSED_ZLIB && p[0] != SWF_COMPRESSED_LZMA) || p[1] != b'W' || p[2] != b'S' || p[3] >= K_VER_LIM
    {
        return IsArcResult::No;
    }
    if get_ui32(&p[4..]) > K_FILE_SIZE_MAX {
        return IsArcResult::No;
    }
    if p[0] == SWF_COMPRESSED_ZLIB {
        if !sz_deflate::zlib::is_zlib_3bytes(&p[8..]) {
            return IsArcResult::No;
        }
    } else {
        if p.len() < K_HEADER_LZMA_SIZE + 2 {
            return IsArcResult::NeedMoreInput;
        }
        if p[K_HEADER_LZMA_SIZE] != 0 || (p[K_HEADER_LZMA_SIZE + 1] & 0x80) != 0 {
            return IsArcResult::No;
        }
        let lzma_pack_size = get_ui32(&p[8..]);
        let lzma_prop = p[12] as u32;
        let lzma_dic_size = get_ui32(&p[13..]);
        if lzma_prop > 5 * 5 * 9 || lzma_dic_size > (1 << 28) || lzma_pack_size < 5 || lzma_pack_size > (1 << 28) {
            return IsArcResult::No;
        }
    }
    IsArcResult::Yes
}

/// NSwfc::CItem.
#[derive(Debug, Clone, Copy, Default)]
struct Item {
    buf: [u8; K_HEADER_LZMA_SIZE],
    header_size: usize,
}

impl Item {
    fn get_size(&self) -> u32 {
        get_ui32(&self.buf[4..])
    }
    fn get_lzma_pack_size(&self) -> u32 {
        get_ui32(&self.buf[8..])
    }
    fn get_lzma_dic_size(&self) -> u32 {
        get_ui32(&self.buf[13..])
    }
    fn is_swf(&self) -> bool {
        self.buf[1] == b'W' && self.buf[2] == b'S' && self.buf[3] < K_VER_LIM
    }
    fn is_uncompressed(&self) -> bool {
        self.buf[0] == SWF_UNCOMPRESSED
    }
    fn is_zlib(&self) -> bool {
        self.buf[0] == SWF_COMPRESSED_ZLIB
    }
    fn is_lzma(&self) -> bool {
        self.buf[0] == SWF_COMPRESSED_LZMA
    }
    fn make_uncompressed(&mut self) {
        self.buf[0] = SWF_UNCOMPRESSED;
        self.header_size = K_HEADER_BASE_SIZE;
    }
    fn read_header(&mut self, stream: &InStreamRef) -> Result<()> {
        self.header_size = K_HEADER_BASE_SIZE;
        stream.read_exact_at(0, &mut self.buf[..K_HEADER_BASE_SIZE]).map_err(|_| SzError::NotArchive)
    }
}

// ============================================================================ SWFc

/// NArchive::NSwfc::CHandler.
#[derive(Default)]
pub struct SwfcHandler {
    item: Item,
    pack_size: u64,
    pack_size_defined: bool,
    stream: Option<InStreamRef>,
}

const SWFC_PROPS: &[PropId] = &[PropId::Size, PropId::PackSize, PropId::Method];

/// DicSizeToString.
fn dic_size_to_string(mut val: u32) -> String {
    let mut c: Option<char> = None;
    let mut found = false;
    for i in 0..32 {
        if (1u32 << i) == val {
            val = i;
            found = true;
            break;
        }
    }
    if !found {
        c = Some('b');
        if val & ((1 << 20) - 1) == 0 {
            val >>= 20;
            c = Some('m');
        } else if val & ((1 << 10) - 1) == 0 {
            val >>= 10;
            c = Some('k');
        }
    }
    let mut s = val.to_string();
    if let Some(c) = c {
        s.push(c);
    }
    s
}

/// CDummyOutStream: counts bytes, forwards them if there is a real stream.
struct DummyOut {
    inner: Option<Box<dyn Write + Send>>,
    size: u64,
}

impl Write for DummyOut {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = match &mut self.inner {
            Some(w) => w.write(buf)?,
            None => buf.len(),
        };
        self.size += n as u64;
        Ok(n)
    }
    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        if let Some(w) = &mut self.inner {
            w.write_all(buf)?;
        }
        self.size += buf.len() as u64;
        Ok(())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match &mut self.inner {
            Some(w) => w.flush(),
            None => Ok(()),
        }
    }
}

struct LocalProgress<'a> {
    cb: &'a dyn ExtractCallback,
    out_base: u64,
}
impl sz_core::CoderProgress for LocalProgress<'_> {
    fn progress(&self, _in_size: u64, out_size: u64) -> Result<()> {
        self.cb.set_completed(self.out_base + out_size)
    }
}

impl SwfcHandler {
    pub fn new() -> Self {
        Self::default()
    }

    fn open_seq(&mut self, stream: &InStreamRef) -> Result<()> {
        self.item.read_header(stream)?;
        if !self.item.is_swf() {
            return Err(SzError::NotArchive);
        }
        if self.item.is_lzma() {
            stream
                .read_exact_at(K_HEADER_BASE_SIZE as u64, &mut self.item.buf[K_HEADER_BASE_SIZE..K_HEADER_LZMA_SIZE])
                .map_err(|_| SzError::NotArchive)?;
            self.item.header_size = K_HEADER_LZMA_SIZE;
            self.pack_size = self.item.get_lzma_pack_size() as u64;
            self.pack_size_defined = true;
        } else if !self.item.is_zlib() {
            return Err(SzError::NotArchive);
        }
        if (self.item.get_size() as usize) < self.item.header_size {
            return Err(SzError::NotArchive);
        }
        Ok(())
    }
}

impl InArchive for SwfcHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, _cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        if let Err(e) = self.open_seq(&stream) {
            self.close();
            return Err(e);
        }
        self.stream = Some(stream);
        Ok(())
    }

    fn close(&mut self) {
        self.pack_size = 0;
        self.pack_size_defined = false;
        self.stream = None;
    }

    fn num_items(&self) -> u32 {
        1
    }

    fn item_property(&self, _index: u32, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::Size => PropValue::U64(self.item.get_size() as u64),
            PropId::PackSize if self.pack_size_defined => {
                PropValue::U64(self.item.header_size as u64 + self.pack_size)
            }
            PropId::Method => PropValue::Str(if self.item.is_zlib() {
                "zlib".to_string()
            } else {
                format!("LZMA:{}", dic_size_to_string(self.item.get_lzma_dic_size()))
            }),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::PhySize if self.pack_size_defined => {
                PropValue::U64(self.item.header_size as u64 + self.pack_size)
            }
            PropId::IsNotArcType => PropValue::Bool(true),
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        SWFC_PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        &[]
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        if let Some(ind) = indices {
            if ind.is_empty() {
                return Ok(());
            }
            if ind.len() != 1 || ind[0] != 0 {
                return Err(SzError::InvalidArg("index".into()));
            }
        }
        let stream = self.stream.clone().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
        cb.set_total(self.item.get_size() as u64);
        let ask_mode = if test { AskMode::Test } else { AskMode::Extract };
        let real_out = cb.get_stream(0, ask_mode)?;
        if !test && real_out.is_none() {
            return Ok(());
        }
        cb.prepare(0, ask_mode)?;

        let op_res;
        let released;
        {
            let mut out = DummyOut { inner: real_out, size: 0 };
            cb.set_completed(0)?;

            let mut item = self.item;
            item.make_uncompressed();
            let unpack_size = self.item.get_size() as u64 - 8;
            let reader = InStreamReader::at(stream.clone(), self.item.header_size as u64);

            out.write_all(&item.buf[..item.header_size])?;
            let progress = LocalProgress { cb, out_base: 0 };
            let result;
            let mut zlib_in = 0u64;
            if self.item.is_zlib() {
                let mut dec = sz_deflate::ZlibDecoder::new();
                let mut br = BufReader::with_capacity(1 << 16, reader);
                result = dec.decode(&mut br, &mut out, Some(unpack_size), Some(&progress));
                zlib_in = dec.in_processed().unwrap_or(0);
            } else {
                // Some .swf files with lzma contain additional 8 bytes at the end in uncompressed
                // stream. We don't decompress these additional 8 bytes.
                let limited = LimitedReader::new(reader, self.item.get_lzma_pack_size() as u64);
                let mut br = BufReader::with_capacity(1 << 16, limited);
                let mut dec = sz_lzma::LzmaDecoder::new();
                let mut props = [0u8; 5];
                props.copy_from_slice(&self.item.buf[12..17]);
                let mut dic_size = self.item.get_lzma_dic_size();
                if dic_size > unpack_size as u32 {
                    dic_size = unpack_size as u32;
                    props[1..5].copy_from_slice(&dic_size.to_le_bytes());
                }
                result = match dec.set_decoder_props(&props) {
                    Ok(()) => dec.decode(&mut br, &mut out, Some(unpack_size), Some(&progress)),
                    Err(e) => Err(e),
                };
            }
            let mut res = OpResult::DataError;
            match result {
                Ok(()) => {
                    if item.get_size() as u64 == out.size {
                        if self.item.is_zlib() {
                            self.pack_size_defined = true;
                            self.pack_size = zlib_in;
                        }
                        res = OpResult::Ok;
                    }
                }
                Err(e) => {
                    if OpResult::from_error(&e).is_none() {
                        return Err(e);
                    }
                }
            }
            out.flush()?;
            op_res = res;
            released = out.inner.take();
        }
        drop(released);
        cb.set_operation_result(0, op_res, false)
    }
}

fn create_swfc() -> Box<dyn InArchive> {
    Box::new(SwfcHandler::new())
}

const SWFC_SIGNATURES: &[&[u8]] = &[b"CWS", b"ZWS"];

/// REGISTER_ARC_I("SWFc", "swf", "~.swf", 0xD8, k_Signature, 0, kMultiSignature, IsArc_Swfc).
pub fn arc_info_swfc() -> ArcInfo {
    ArcInfo {
        name: "SWFc",
        ext: "swf",
        add_ext: "~.swf",
        id: 0xD8,
        signatures: SWFC_SIGNATURES,
        signature_offset: 0,
        flags: sz_core::registry::arc_flags::MULTI_SIGNATURE,
        time_flags: 0,
        create: create_swfc,
        can_update: false,
        is_arc: Some(is_arc_swfc),
    }
}

// ============================================================================ SWF

const K_NUM_TAGS_MAX: usize = 1 << 23;

/// CTag: the tag data is kept as a position in the archive stream.
#[derive(Debug, Clone, Copy)]
struct Tag {
    type_: u32,
    pos: u64,
    size: u32,
}

/// NArchive::NSwf::CHandler.
#[derive(Default)]
pub struct SwfHandler {
    tags: Vec<Tag>,
    item: Item,
    phy_size: u64,
    stream: Option<InStreamRef>,
}

const SWF_PROPS: &[PropId] = &[PropId::Path, PropId::Size, PropId::Comment];

const TAG_DESC: [Option<&str>; 92] = [
    Some("End"),
    Some("ShowFrame"),
    Some("DefineShape"),
    None,
    Some("PlaceObject"),
    Some("RemoveObject"),
    Some("DefineBits"),
    Some("DefineButton"),
    Some("JPEGTables"),
    Some("SetBackgroundColor"),
    Some("DefineFont"),
    Some("DefineText"),
    Some("DoAction"),
    Some("DefineFontInfo"),
    Some("DefineSound"),
    Some("StartSound"),
    None,
    Some("DefineButtonSound"),
    Some("SoundStreamHead"),
    Some("SoundStreamBlock"),
    Some("DefineBitsLossless"),
    Some("DefineBitsJPEG2"),
    Some("DefineShape2"),
    Some("DefineButtonCxform"),
    Some("Protect"),
    None,
    Some("PlaceObject2"),
    None,
    Some("RemoveObject2"),
    None,
    None,
    None,
    Some("DefineShape3"),
    Some("DefineText2"),
    Some("DefineButton2"),
    Some("DefineBitsJPEG3"),
    Some("DefineBitsLossless2"),
    Some("DefineEditText"),
    None,
    Some("DefineSprite"),
    None,
    Some("41"),
    None,
    Some("FrameLabel"),
    None,
    Some("SoundStreamHead2"),
    Some("DefineMorphShape"),
    None,
    Some("DefineFont2"),
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    Some("ExportAssets"),
    Some("ImportAssets"),
    Some("EnableDebugger"),
    Some("DoInitAction"),
    Some("DefineVideoStream"),
    Some("VideoFrame"),
    Some("DefineFontInfo2"),
    None,
    Some("EnableDebugger2"),
    Some("ScriptLimits"),
    Some("SetTabIndex"),
    None,
    None,
    Some("FileAttributes"),
    Some("PlaceObject3"),
    Some("ImportAssets2"),
    None,
    Some("DefineFontAlignZones"),
    Some("CSMTextSettings"),
    Some("DefineFont3"),
    Some("SymbolClass"),
    Some("Metadata"),
    Some("DefineScalingGrid"),
    None,
    None,
    None,
    Some("DoABC"),
    Some("DefineShape4"),
    Some("DefineMorphShape2"),
    None,
    Some("DefineSceneAndFrameLabelData"),
    Some("DefineBinaryData"),
    Some("DefineFontName"),
    Some("StartSound2"),
    Some("DefineBitsJPEG4"),
    Some("DefineFont4"),
];

/// CInBuffer over an InStream (with CInBuffer's end-of-stream semantics: `ReadByte()` returns
/// 0xFF past the end and counts an extra byte; the checked readers fail).
struct InBuffer<'a> {
    stream: &'a InStreamRef,
    /// file position of buf[0]
    buf_pos: u64,
    buf: Vec<u8>,
    len: usize,
    cur: usize,
    num_extra_bytes: u64,
}

impl<'a> InBuffer<'a> {
    fn new(stream: &'a InStreamRef, pos: u64) -> Self {
        InBuffer { stream, buf_pos: pos, buf: vec![0; 1 << 20], len: 0, cur: 0, num_extra_bytes: 0 }
    }
    fn fill(&mut self) -> Result<bool> {
        self.buf_pos += self.len as u64;
        self.cur = 0;
        self.len = self.stream.read_full_at(self.buf_pos, &mut self.buf)?;
        Ok(self.len != 0)
    }
    /// ReadByte(Byte &b).
    #[inline]
    fn read_byte_checked(&mut self) -> Result<Option<u8>> {
        if self.cur == self.len && !self.fill()? {
            return Ok(None);
        }
        let b = self.buf[self.cur];
        self.cur += 1;
        Ok(Some(b))
    }
    /// Byte ReadByte().
    fn read_byte(&mut self) -> Result<u8> {
        match self.read_byte_checked()? {
            Some(b) => Ok(b),
            None => {
                self.num_extra_bytes += 1;
                Ok(0xFF)
            }
        }
    }
    /// Position of the next byte in the file.
    fn file_pos(&self) -> u64 {
        self.buf_pos + self.cur as u64
    }
    /// ReadBytes for tag data: skips `n` bytes, returns how many exist.
    fn skip(&mut self, n: u64) -> Result<u64> {
        let in_buf = ((self.len - self.cur) as u64).min(n);
        self.cur += in_buf as usize;
        let rest = n - in_buf;
        if rest == 0 {
            return Ok(n);
        }
        let size = self.stream.size()?;
        let pos = self.file_pos();
        let avail = size.saturating_sub(pos).min(rest);
        // restart buffering at the new position
        self.buf_pos = pos + avail;
        self.len = 0;
        self.cur = 0;
        Ok(in_buf + avail)
    }
}

/// Signals a CInBuffer read failure ("throw 1").
struct Thrown;

fn read16(s: &mut InBuffer<'_>) -> Result<std::result::Result<u32, Thrown>> {
    let mut res = 0u32;
    for i in 0..2 {
        match s.read_byte_checked()? {
            Some(b) => res |= (b as u32) << (i * 8),
            None => return Ok(Err(Thrown)),
        }
    }
    Ok(Ok(res))
}

fn read32(s: &mut InBuffer<'_>) -> Result<std::result::Result<u32, Thrown>> {
    let mut res = 0u32;
    for i in 0..4 {
        match s.read_byte_checked()? {
            Some(b) => res |= (b as u32) << (i * 8),
            None => return Ok(Err(Thrown)),
        }
    }
    Ok(Ok(res))
}

/// CBitReader.
struct BitReader {
    num_bits: u32,
    val: u8,
}

impl BitReader {
    fn read_bits(&mut self, s: &mut InBuffer<'_>, mut num_bits: u32) -> Result<u32> {
        let mut res = 0u32;
        while num_bits > 0 {
            if self.num_bits == 0 {
                self.val = s.read_byte()?;
                self.num_bits = 8;
            }
            if num_bits <= self.num_bits {
                res <<= num_bits;
                self.num_bits -= num_bits;
                res |= (self.val >> self.num_bits) as u32;
                self.val &= ((1u32 << self.num_bits) - 1) as u8;
                break;
            } else {
                res <<= self.num_bits;
                res |= self.val as u32;
                num_bits -= self.num_bits;
                self.num_bits = 0;
            }
        }
        Ok(res)
    }
}

macro_rules! try_read {
    ($e:expr) => {
        match $e? {
            Ok(v) => v,
            Err(Thrown) => return Err(SzError::NotArchive),
        }
    };
}

impl SwfHandler {
    pub fn new() -> Self {
        Self::default()
    }

    fn open_seq3(&mut self, stream: &InStreamRef, cb: &dyn OpenCallback) -> Result<()> {
        self.item.read_header(stream)?;
        if !self.item.is_swf() || !self.item.is_uncompressed() {
            return Err(SzError::NotArchive);
        }
        let uncompressed_size = self.item.get_size();
        if uncompressed_size > K_FILE_SIZE_MAX {
            return Err(SzError::NotArchive);
        }
        let base = K_HEADER_BASE_SIZE as u64;
        let mut s = InBuffer::new(stream, base);
        let processed = |s: &InBuffer<'_>| s.file_pos() - base + s.num_extra_bytes;
        {
            let mut br = BitReader { num_bits: 0, val: 0 };
            let num_bits = br.read_bits(&mut s, 5)?;
            for _ in 0..4 {
                br.read_bits(&mut s, num_bits)?;
            }
        }
        try_read!(read16(&mut s)); // frameDelay
        try_read!(read16(&mut s)); // numFrames

        self.tags.clear();
        let mut offset_prev = 0u64;
        loop {
            let pair = try_read!(read16(&mut s));
            let type_ = pair >> 6;
            let mut length = pair & 0x3F;
            if length == 0x3F {
                length = try_read!(read32(&mut s));
            }
            if type_ == 0 {
                break;
            }
            let offset = processed(&s) + base + length as u64;
            if offset > uncompressed_size as u64 || self.tags.len() >= K_NUM_TAGS_MAX {
                return Err(SzError::NotArchive);
            }
            let pos = s.file_pos();
            if s.num_extra_bytes != 0 {
                return Err(SzError::NotArchive);
            }
            if s.skip(length as u64)? != length as u64 {
                return Err(SzError::NotArchive);
            }
            self.tags.push(Tag { type_, pos, size: length });
            if offset >= offset_prev + (1 << 20) {
                cb.set_completed(offset)?;
                offset_prev = offset;
            }
        }
        self.phy_size = processed(&s) + base;
        if self.phy_size != uncompressed_size as u64 {
            // do we need to support files extracted from SFW-LZMA with additional 8 bytes?
            return Err(SzError::NotArchive);
        }
        Ok(())
    }
}

impl InArchive for SwfHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        match self.open_seq3(&stream, cb) {
            Ok(()) => {
                self.stream = Some(stream);
                Ok(())
            }
            Err(e) => {
                self.tags.clear();
                Err(match e {
                    SzError::Aborted => SzError::Aborted,
                    SzError::Io(e) => SzError::Io(e),
                    _ => SzError::NotArchive,
                })
            }
        }
    }

    fn close(&mut self) {
        self.phy_size = 0;
        self.tags.clear();
        self.stream = None;
    }

    fn num_items(&self) -> u32 {
        self.tags.len() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let tag = self.tags.get(index as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
        Ok(match prop {
            PropId::Path => PropValue::Str(format!("{}.{}", index, tag.type_)),
            PropId::Size | PropId::PackSize => PropValue::U64(tag.size as u64),
            PropId::Comment => {
                // TYPE_TO_PROP
                let d = TAG_DESC.get(tag.type_ as usize).copied().flatten();
                PropValue::Str(match d {
                    Some(d) => d.to_string(),
                    None => tag.type_.to_string(),
                })
            }
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::PhySize => PropValue::U64(self.phy_size),
            PropId::IsNotArcType => PropValue::Bool(true),
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        SWF_PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        &[]
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let all: Vec<u32>;
        let indices = match indices {
            Some(i) => i,
            None => {
                all = (0..self.tags.len() as u32).collect();
                &all
            }
        };
        if indices.is_empty() {
            return Ok(());
        }
        let mut total = 0u64;
        for &i in indices {
            total += self.tags.get(i as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?.size as u64;
        }
        cb.set_total(total);
        let stream = self.stream.clone().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
        let ask_mode = if test { AskMode::Test } else { AskMode::Extract };
        let mut completed = 0u64;
        let mut buf = Vec::new();
        for &index in indices {
            cb.set_completed(completed)?;
            let tag = self.tags[index as usize];
            completed += tag.size as u64;
            let mut out = cb.get_stream(index, ask_mode)?;
            if !test && out.is_none() {
                continue;
            }
            cb.prepare(index, ask_mode)?;
            if let Some(w) = out.as_mut() {
                buf.resize(tag.size as usize, 0);
                stream.read_exact_at(tag.pos, &mut buf)?;
                w.write_all(&buf)?;
                w.flush()?;
            }
            drop(out);
            cb.set_operation_result(index, OpResult::Ok, false)?;
        }
        cb.set_completed(completed)?;
        Ok(())
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        let tag = self.tags.get(index as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
        let Some(stream) = &self.stream else { return Ok(None) };
        Ok(Some(std::sync::Arc::new(sz_core::stream::SubInStream::new(stream.clone(), tag.pos, tag.size as u64))))
    }
}

fn create_swf() -> Box<dyn InArchive> {
    Box::new(SwfHandler::new())
}

const SWF_SIGNATURE: &[u8] = b"FWS";

/// REGISTER_ARC_I("SWF", "swf", NULL, 0xD7, k_Signature, 0, kKeepName, IsArc_Swf).
pub fn arc_info_swf() -> ArcInfo {
    ArcInfo {
        name: "SWF",
        ext: "swf",
        add_ext: "",
        id: 0xD7,
        signatures: &[SWF_SIGNATURE],
        signature_offset: 0,
        flags: sz_core::registry::arc_flags::KEEP_NAME,
        time_flags: 0,
        create: create_swf,
        can_update: false,
        is_arc: Some(is_arc_swf),
    }
}

/// Both formats in SwfHandler.cpp registration order: SWFc (NSwfc) first, then SWF (NSwf).
pub fn arc_infos() -> Vec<ArcInfo> {
    vec![arc_info_swfc(), arc_info_swf()]
}

/// Default for callers expecting one `arc_info()` per module: the uncompressed SWF format.
pub fn arc_info() -> ArcInfo {
    arc_info_swf()
}

