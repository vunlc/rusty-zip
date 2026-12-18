//! Port of 7z2606-src/CPP/7zip/Archive/FlvHandler.cpp: splits an FLV file into its audio and
//! video streams (each item is either a re-wrapped `.flv` or, when there is only one stream,
//! the raw codec payload).

use std::io::Write;
use std::sync::Arc;

use sz_core::stream::MemInStream;
use sz_core::{
    ArcInfo, AskMode, ExtractCallback, InArchive, InStreamRef, OpResult, OpenCallback, PropId, PropValue, Result,
    SzError,
};

// static const UInt32 kFileSizeMax = (UInt32)1 << 30;
const K_NUM_CHUNKS_MAX: u32 = 1 << 23;
const K_TAG_HEADER_SIZE: usize = 11;
const K_HEADER_SIZE: usize = 13;

const K_FLAG_VIDEO: u8 = 1;
const K_FLAG_AUDIO: u8 = 4;

const K_TYPE_AUDIO: u8 = 8;
const K_TYPE_VIDEO: u8 = 9;
const K_TYPE_META: u8 = 18;
const K_NUM_TYPES: usize = 19;

/// CItem2.
#[derive(Debug, Clone)]
struct Item2 {
    type_: u8,
    sub_type: u8,
    props: u8,
    same_sub_types: bool,
    num_chunks: u32,
    size: usize,
    buf: Arc<[u8]>,
}

impl Item2 {
    fn is_audio(&self) -> bool {
        self.type_ == K_TYPE_AUDIO
    }
}

const K_PROPS: &[PropId] = &[PropId::Size, PropId::NumBlocks, PropId::Comment];

const AUDIO_TYPES: [&str; 16] = [
    "pcm",
    "adpcm",
    "mp3",
    "pcm_le",
    "nellymoser16",
    "nellymoser8",
    "nellymoser",
    "g711a",
    "g711m",
    "audio9",
    "aac",
    "speex",
    "audio12",
    "audio13",
    "mp3",
    "audio15",
];

const VIDEO_TYPES: [&str; 16] = [
    "video0", "jpeg", "h263", "screen", "vp6", "vp6alpha", "screen2", "avc", "video8", "video9", "video10", "video11",
    "video12", "video13", "video14", "video15",
];

const RATES: [&str; 4] = ["5.5 kHz", "11 kHz", "22 kHz", "44 kHz"];

/// NArchive::NFlv::CHandler.
#[derive(Default)]
pub struct FlvHandler {
    items2: Vec<Item2>,
    is_raw: bool,
    phy_size: u64,
    opened: bool,
}

#[inline]
fn get_be24(p: &[u8]) -> u32 {
    ((p[0] as u32) << 16) | ((p[1] as u32) << 8) | p[2] as u32
}
#[inline]
fn get_be32(p: &[u8]) -> u32 {
    u32::from_be_bytes([p[0], p[1], p[2], p[3]])
}

/// Sequential buffered reader over an `InStream` (CInBuffer with ReadBytes semantics).
struct InBuf<'a> {
    stream: &'a InStreamRef,
    pos: u64,
    buf: Vec<u8>,
    start: usize,
    end: usize,
}

impl<'a> InBuf<'a> {
    fn new(stream: &'a InStreamRef, pos: u64, cap: usize) -> Self {
        InBuf { stream, pos, buf: vec![0; cap], start: 0, end: 0 }
    }
    /// ReadBytes: returns the number of bytes copied (less than requested at EOF).
    fn read_bytes(&mut self, out: &mut [u8]) -> Result<usize> {
        let mut done = 0;
        while done < out.len() {
            if self.start == self.end {
                let n = self.stream.read_at(self.pos, &mut self.buf)?;
                if n == 0 {
                    break;
                }
                self.pos += n as u64;
                self.start = 0;
                self.end = n;
            }
            let n = (self.end - self.start).min(out.len() - done);
            out[done..done + n].copy_from_slice(&self.buf[self.start..self.start + n]);
            self.start += n;
            done += n;
        }
        Ok(done)
    }
}

impl FlvHandler {
    pub fn new() -> Self {
        Self::default()
    }

    fn open2(&mut self, stream: &InStreamRef, cb: &dyn OpenCallback) -> Result<()> {
        let mut header = [0u8; K_HEADER_SIZE];
        stream.read_exact_at(0, &mut header).map_err(|_| SzError::NotArchive)?;
        if header[0] != b'F' || header[1] != b'L' || header[2] != b'V' || header[3] != 1 || (header[4] & 0xFA) != 0 {
            return Err(SzError::NotArchive);
        }
        let mut offset = get_be32(&header[5..]) as u64;
        if offset != 9 || get_be32(&header[9..]) != 0 {
            return Err(SzError::NotArchive);
        }
        offset = K_HEADER_SIZE as u64;

        let mut in_buf = InBuf::new(stream, offset, 1 << 15);
        // items: (type, data)
        let mut items: Vec<(u8, Vec<u8>)> = Vec::new();
        let mut lasts = [-1i32; K_NUM_TYPES];

        self.phy_size = offset;
        loop {
            let mut buf = [0u8; K_TAG_HEADER_SIZE];
            if in_buf.read_bytes(&mut buf)? != K_TAG_HEADER_SIZE {
                break;
            }
            let type_ = buf[0];
            let size = get_be24(&buf[1..]) as usize;
            if size < 1 {
                break;
            }
            if get_be24(&buf[8..]) != 0 {
                // streamID
                break;
            }
            let cur_size = K_TAG_HEADER_SIZE + size + 4;
            let mut data = vec![0u8; cur_size];
            data[..K_TAG_HEADER_SIZE].copy_from_slice(&buf);
            if in_buf.read_bytes(&mut data[K_TAG_HEADER_SIZE..K_TAG_HEADER_SIZE + size])? != size {
                break;
            }
            if in_buf.read_bytes(&mut data[K_TAG_HEADER_SIZE + size..])? != 4 {
                break;
            }
            if get_be32(&data[K_TAG_HEADER_SIZE + size..]) as usize != K_TAG_HEADER_SIZE + size {
                break;
            }
            offset += cur_size as u64;

            if type_ == K_TYPE_META {
                // _metadata = item.Buf;
            } else {
                if type_ != K_TYPE_AUDIO && type_ != K_TYPE_VIDEO {
                    break;
                }
                if items.len() as u32 >= K_NUM_CHUNKS_MAX {
                    return Err(SzError::NotArchive);
                }
                let first_byte = data[K_TAG_HEADER_SIZE];
                let (sub_type, props) = if type_ == K_TYPE_AUDIO {
                    (first_byte >> 4, first_byte & 0xF)
                } else {
                    (first_byte & 0xF, first_byte >> 4)
                };
                let last = lasts[type_ as usize];
                if last < 0 {
                    self.items2.push(Item2 {
                        type_,
                        sub_type,
                        props,
                        same_sub_types: true,
                        num_chunks: 1,
                        size: cur_size,
                        buf: Arc::from(Vec::new()),
                    });
                    lasts[type_ as usize] = (self.items2.len() - 1) as i32;
                } else {
                    let item2 = &mut self.items2[last as usize];
                    if sub_type != item2.sub_type {
                        item2.same_sub_types = false;
                    }
                    item2.size += cur_size;
                    item2.num_chunks += 1;
                }
                items.push((type_, data));
            }
            self.phy_size = offset;
            if items.len() & 0xFF == 0 {
                cb.set_completed(offset)?;
            }
        }
        if items.is_empty() {
            return Err(SzError::NotArchive);
        }

        self.is_raw = self.items2.len() == 1;
        let mut bufs: Vec<Vec<u8>> = Vec::with_capacity(self.items2.len());
        for item2 in &mut self.items2 {
            if self.is_raw {
                if !item2.same_sub_types {
                    return Err(SzError::NotArchive);
                }
                bufs.push(Vec::with_capacity(item2.size - (K_TAG_HEADER_SIZE + 4 + 1) * item2.num_chunks as usize));
                item2.size = 0;
            } else {
                let mut b = Vec::with_capacity(K_HEADER_SIZE + item2.size);
                b.extend_from_slice(&header);
                b[4] = if item2.is_audio() { K_FLAG_AUDIO } else { K_FLAG_VIDEO };
                bufs.push(b);
                item2.size = K_HEADER_SIZE;
            }
        }

        for (type_, data) in &items {
            let idx = lasts[*type_ as usize] as usize;
            let src: &[u8] = if self.is_raw { &data[K_TAG_HEADER_SIZE + 1..data.len() - 4] } else { data };
            if !src.is_empty() {
                bufs[idx].extend_from_slice(src);
                self.items2[idx].size += src.len();
            }
        }
        for (item2, b) in self.items2.iter_mut().zip(bufs) {
            item2.buf = Arc::from(b);
        }
        Ok(())
    }

    fn get_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let item = self.items2.get(index as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
        let type_name = if item.is_audio() {
            AUDIO_TYPES[item.sub_type as usize]
        } else {
            VIDEO_TYPES[item.sub_type as usize]
        };
        Ok(match prop {
            PropId::Extension => PropValue::Str(
                if self.is_raw {
                    type_name
                } else if item.is_audio() {
                    "audio.flv"
                } else {
                    "video.flv"
                }
                .to_string(),
            ),
            PropId::Size | PropId::PackSize => PropValue::U64(item.size as u64),
            PropId::NumBlocks => PropValue::U32(item.num_chunks),
            PropId::Comment => {
                let mut s = type_name.to_string();
                if item.is_audio() {
                    s.push(' ');
                    s.push_str(RATES[((item.props >> 2) & 3) as usize]);
                    s.push_str(if item.props & 2 != 0 { " 16-bit" } else { " 8-bit" });
                    s.push_str(if item.props & 1 != 0 { " stereo" } else { " mono" });
                }
                PropValue::Str(s)
            }
            _ => PropValue::Empty,
        })
    }
}

impl InArchive for FlvHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        match self.open2(&stream, cb) {
            Ok(()) => {
                self.opened = true;
                Ok(())
            }
            Err(SzError::Aborted) => {
                self.close();
                Err(SzError::Aborted)
            }
            Err(_) => {
                self.close();
                Err(SzError::NotArchive)
            }
        }
    }

    fn close(&mut self) {
        self.phy_size = 0;
        self.items2.clear();
        self.opened = false;
    }

    fn num_items(&self) -> u32 {
        self.items2.len() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        self.get_property(index, prop)
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::PhySize => PropValue::U64(self.phy_size),
            PropId::IsNotArcType => PropValue::Bool(true),
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        K_PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        &[]
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let all: Vec<u32>;
        let indices = match indices {
            Some(i) => i,
            None => {
                all = (0..self.items2.len() as u32).collect();
                &all
            }
        };
        if indices.is_empty() {
            return Ok(());
        }
        let mut total = 0u64;
        for &i in indices {
            total += self.items2.get(i as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?.size as u64;
        }
        cb.set_total(total);
        let mut completed = 0u64;
        let ask_mode = if test { AskMode::Test } else { AskMode::Extract };
        for &index in indices {
            cb.set_completed(completed)?;
            let item = &self.items2[index as usize];
            let mut out = cb.get_stream(index, ask_mode)?;
            completed += item.size as u64;
            if !test && out.is_none() {
                continue;
            }
            cb.prepare(index, ask_mode)?;
            if let Some(w) = out.as_mut() {
                w.write_all(&item.buf)?;
                w.flush()?;
            }
            drop(out);
            cb.set_operation_result(index, OpResult::Ok, false)?;
        }
        cb.set_completed(completed)?;
        Ok(())
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        let item = self.items2.get(index as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
        Ok(Some(Arc::new(MemInStream::new(item.buf.clone()))))
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(FlvHandler::new())
}

const SIGNATURE: &[u8] = &[b'F', b'L', b'V', 1];

/// REGISTER_ARC_I("FLV", "flv", NULL, 0xD6, k_Signature, 0, 0, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "FLV",
        ext: "flv",
        add_ext: "",
        id: 0xD6,
        signatures: &[SIGNATURE],
        signature_offset: 0,
        flags: 0,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: None,
    }
}
