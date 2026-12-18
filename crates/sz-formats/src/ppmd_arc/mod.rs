//! Port of 7z2606-src/CPP/7zip/Archive/PpmdHandler.cpp (.pmd files of Dmitry Shkarin's PPMd
//! var.H (version 7, `Ppmd7a` range coder) and var.I rev.1 (version 8, `Ppmd8`)).

use std::io::{BufReader, Write};

use sz_core::archive::{AskMode, ExtractCallback, InArchive, OpenCallback};
use sz_core::stream::InStreamReader;
use sz_core::util::{get_u16, get_u32};
use sz_core::{ArcInfo, FileTime, InStreamRef, OpResult, PropId, PropValue, Result, SzError};
use sz_ppmd::{BufReadIn, PPMD7_MIN_ORDER, PPMD8_MIN_ORDER, PPMD8_RESTORE_METHOD_UNSUPPPORTED, Ppmd7, Ppmd8, RangeDec7, RangeDec8};

use crate::arj::{dos_time_to_file_time, multi_byte_to_unicode};

const BUF_SIZE: usize = 1 << 20;
const NEW_HEADER_VER: u32 = 8;
const HEADER_SIZE: usize = 16;
const SIGNATURE: u32 = 0x84AC_AF8F;

#[derive(Default, Clone)]
struct Item {
    attrib: u32,
    time: u32,
    name: Vec<u8>,
    order: u32,
    mem_in_mb: u32,
    ver: u32,
    restor: u32,
}

impl Item {
    fn is_supported(&self) -> bool {
        (self.ver == 7 && self.order >= PPMD7_MIN_ORDER)
            || (self.ver == 8 && self.order >= PPMD8_MIN_ORDER && self.restor < PPMD8_RESTORE_METHOD_UNSUPPPORTED)
    }

    /// ReadHeader. Returns the header size or `None` (S_FALSE).
    fn read_header(&mut self, s: &InStreamRef) -> Result<Option<u32>> {
        let mut h = [0u8; HEADER_SIZE];
        if s.read_full_at(0, &mut h)? != HEADER_SIZE {
            return Ok(None);
        }
        if get_u32(&h, 0) != SIGNATURE {
            return Ok(None);
        }
        self.attrib = get_u32(&h, 4);
        self.time = get_u32(&h, 12);
        let info = get_u16(&h, 8) as u32;
        self.order = (info & 0xF) + 1;
        self.mem_in_mb = ((info >> 4) & 0xFF) + 1;
        self.ver = info >> 12;
        if !(6..=11).contains(&self.ver) {
            return Ok(None);
        }
        let mut name_len = get_u16(&h, 10) as usize;
        self.restor = (name_len >> 14) as u32;
        if self.restor > 2 {
            return Ok(None);
        }
        if self.ver >= NEW_HEADER_VER {
            name_len &= 0x3FFF;
        }
        if name_len > 1 << 9 {
            return Ok(None);
        }
        let mut name = vec![0u8; name_len];
        let n = s.read_full_at(HEADER_SIZE as u64, &mut name)?;
        // ReleaseBuf_CalcLen: the name ends at the first zero
        let len = name[..n].iter().position(|&c| c == 0).unwrap_or(n);
        name.truncate(len);
        self.name = name;
        if n != name_len {
            return Ok(None);
        }
        Ok(Some((HEADER_SIZE + name_len) as u32))
    }
}

/// PPMd (.pmd) handler (read-only).
#[derive(Default)]
pub struct PpmdHandler {
    item: Item,
    header_size: u32,
    pack_size_defined: bool,
    pack_size: u64,
    stream: Option<InStreamRef>,
}

const PROPS: &[PropId] = &[PropId::Path, PropId::MTime, PropId::Attrib, PropId::Method];
const ARC_PROPS: &[PropId] = &[PropId::Method];

impl PpmdHandler {
    pub fn new() -> Self {
        Self::default()
    }

    /// GetVersion: e.g. "PPMdH:o6:mem16m", "PPMdI:o8:mem40m:r1".
    fn version(&self) -> PropValue {
        let it = &self.item;
        let mut s = format!("PPMd{}:o{}:mem{}m", (b'A' + it.ver as u8) as char, it.order, it.mem_in_mb);
        if it.ver >= NEW_HEADER_VER && it.restor != 0 {
            s.push_str(&format!(":r{}", it.restor));
        }
        PropValue::Str(s)
    }

    /// Decodes the payload. Returns the operation result.
    fn decode(&mut self, out: &mut Option<Box<dyn Write + Send>>, cb: &dyn ExtractCallback) -> Result<OpResult> {
        let stream = self.stream.clone().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
        if !self.item.is_supported() {
            return Ok(OpResult::UnsupportedMethod);
        }
        let mut reader = BufReader::with_capacity(1 << 20, InStreamReader::at(stream, self.header_size as u64));
        let mut inp = BufReadIn::new(&mut reader);
        let mut out_buf = vec![0u8; BUF_SIZE];
        let mem = self.item.mem_in_mb << 20;

        enum Model {
            V7(Box<Ppmd7>, RangeDec7),
            V8(Box<Ppmd8>, RangeDec8),
        }
        let mut model = if self.item.ver == 7 {
            let mut p = Box::new(Ppmd7::new());
            if !p.alloc(mem) {
                return Err(SzError::OutOfMemory);
            }
            p.init(self.item.order);
            Model::V7(p, RangeDec7::new())
        } else {
            let mut p = Box::new(Ppmd8::new());
            if !p.alloc(mem) {
                return Err(SzError::OutOfMemory);
            }
            p.init(self.item.order, self.item.restor);
            Model::V8(p, RangeDec8::new())
        };

        let mut op_res = OpResult::DataError;
        let init_ok = match &mut model {
            Model::V7(_, rc) => rc.init_7a(&mut inp),
            Model::V8(_, rc) => rc.init(&mut inp),
        };
        let mut out_size = 0u64;
        if init_ok && !inp.extra && inp.err.is_none() {
            loop {
                self.pack_size = inp.processed();
                cb.set_completed(out_size)?;
                let mut i = 0usize;
                let mut sym = 0i32;
                match &mut model {
                    Model::V7(p, rc) => {
                        while i < BUF_SIZE {
                            sym = p.decode_symbol_7a(rc, &mut inp);
                            if inp.extra || sym < 0 {
                                break;
                            }
                            out_buf[i] = sym as u8;
                            i += 1;
                        }
                    }
                    Model::V8(p, rc) => {
                        while i < BUF_SIZE {
                            sym = p.decode_symbol(rc, &mut inp);
                            if inp.extra || sym < 0 {
                                break;
                            }
                            out_buf[i] = sym as u8;
                            i += 1;
                        }
                    }
                }
                out_size += i as u64;
                self.pack_size = self.header_size as u64 + inp.processed();
                self.pack_size_defined = true;
                if let Some(w) = out.as_mut() {
                    w.write_all(&out_buf[..i])?;
                }
                if inp.extra {
                    op_res = OpResult::UnexpectedEnd;
                    break;
                }
                if sym < 0 {
                    let finished_ok = match &model {
                        Model::V7(_, rc) => rc.is_finished_ok(),
                        Model::V8(_, rc) => rc.is_finished_ok(),
                    };
                    if sym == -1 && finished_ok {
                        op_res = OpResult::Ok;
                    }
                    break;
                }
            }
        }
        if let Some(e) = inp.err.take() {
            return Err(e.into());
        }
        Ok(op_res)
    }
}

impl InArchive for PpmdHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, _cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        match self.item.read_header(&stream)? {
            Some(hs) => {
                self.header_size = hs;
                self.stream = Some(stream);
                Ok(())
            }
            None => {
                self.close();
                Err(SzError::NotArchive)
            }
        }
    }

    fn close(&mut self) {
        self.header_size = 0;
        self.pack_size = 0;
        self.pack_size_defined = false;
        self.stream = None;
    }

    fn num_items(&self) -> u32 {
        1
    }

    fn item_property(&self, _index: u32, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::Path => PropValue::Str(multi_byte_to_unicode(&self.item.name)),
            // DosTime_To_FileTime without local-time conversion ("time can be in Unix format ???")
            PropId::MTime => match dos_time_to_file_time(self.item.time) {
                Some(t) => PropValue::Time(FileTime::new(t)),
                None => PropValue::Empty,
            },
            PropId::Attrib => PropValue::U32(self.item.attrib),
            PropId::PackSize if self.pack_size_defined => PropValue::U64(self.pack_size),
            PropId::Method => self.version(),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::PhySize if self.pack_size_defined => PropValue::U64(self.pack_size),
            PropId::Method => self.version(),
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        ARC_PROPS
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
        cb.set_completed(0)?;
        let ask_mode = if test { AskMode::Test } else { AskMode::Extract };
        let mut out = cb.get_stream(0, ask_mode)?;
        if !test && out.is_none() {
            return Ok(());
        }
        cb.prepare(0, ask_mode)?;
        let op_res = self.decode(&mut out, cb)?;
        if let Some(w) = out.as_mut() {
            w.flush()?;
        }
        drop(out);
        cb.set_operation_result(0, op_res, false)
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(PpmdHandler::new())
}

/// REGISTER_ARC_I("Ppmd", "pmd", NULL, 0xD, k_Signature, 0, 0, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "Ppmd",
        ext: "pmd",
        add_ext: "",
        id: 0xD,
        signatures: &[&[0x8F, 0xAF, 0xAC, 0x84]],
        signature_offset: 0,
        flags: 0,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: None,
    }
}
