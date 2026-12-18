//! Port of 7z2606-src/CPP/7zip/Archive/PeHandler.cpp (namespace NTe): Terse Executable (TE)
//! images used by UEFI firmware.

use super::handler::{
    ArcPropEntry, KPID_USER_DEFINED, MACHINE_PAIRS, NAME_SIZE, SECT_FLAGS, SECTION_SIZE, SUB_SYSTEMS, flags_to_string, pair_to_string,
    read_exact_false, section_name, type_to_string,
};
use std::sync::Arc;
use sz_core::stream::SubInStream;
use sz_core::util::{get_u16, get_u32};
use sz_core::{
    AskMode, ExtractCallback, InArchive, InStreamRef, IsArcResult, OpResult, OpenCallback, PropId, PropSlot, PropValue, Result, SzError,
};

const HEADER_SIZE: u32 = 40;
const NUM_SECTION_MAX: u32 = 32;

/// `kpidSubSystem = kpidUserDefined` of the TE handler.
pub const TE_USER_PROP_SUB_SYSTEM: u32 = KPID_USER_DEFINED;

/// kArcProps of the TE handler.
pub const TE_ARC_PROPS: &[ArcPropEntry] =
    &[ArcPropEntry::Std(PropId::Cpu), ArcPropEntry::User { id: TE_USER_PROP_SUB_SYSTEM, name: "Subsystem" }];

const STD_ARC_PROPS: &[PropId] = &[PropId::Cpu];

const ITEM_PROPS: &[PropId] =
    &[PropId::Path, PropId::Size, PropId::PackSize, PropId::VirtualSize, PropId::Characts, PropId::Offset, PropId::Va];

#[derive(Default, Clone, Copy)]
struct DataDir {
    #[allow(dead_code)]
    va: u32,
    size: u32,
}

/// NTe::CHeader.
#[derive(Default, Clone, Copy)]
struct Header {
    machine: u16,
    num_sections: u8,
    sub_system: u8,
    stripped_size: u16,
    #[allow(dead_code)]
    data_dir: [DataDir; 2],
}

impl Header {
    fn convert_pa(&self, pa: &mut u32) -> bool {
        if *pa < self.stripped_size as u32 {
            return false;
        }
        *pa = *pa - self.stripped_size as u32 + HEADER_SIZE;
        true
    }

    fn parse(p: &[u8]) -> Option<Self> {
        let num_sections = p[4];
        if num_sections as u32 > NUM_SECTION_MAX {
            return None;
        }
        let mut h = Header {
            machine: get_u16(p, 2),
            num_sections,
            sub_system: p[5],
            stripped_size: get_u16(p, 6),
            data_dir: [DataDir::default(); 2],
        };
        for (i, slot) in h.data_dir.iter_mut().enumerate() {
            let dd = DataDir { va: get_u32(p, 24 + i * 8), size: get_u32(p, 28 + i * 8) };
            if dd.size >= (1 << 28) {
                return None;
            }
            *slot = dd;
        }
        let machine_ok = MACHINE_PAIRS.iter().any(|&(v, _)| v == h.machine as u32);
        let subsys_ok = SUB_SYSTEMS.get(h.sub_system as usize).copied().flatten().is_some();
        (machine_ok && subsys_ok).then_some(h)
    }
}

/// IsArc_Te.
pub fn is_arc_te(p: &[u8]) -> IsArcResult {
    if p.len() < 2 {
        return IsArcResult::NeedMoreInput;
    }
    if p[0] != b'V' || p[1] != b'Z' {
        return IsArcResult::No;
    }
    if p.len() < HEADER_SIZE as usize {
        return IsArcResult::NeedMoreInput;
    }
    if Header::parse(p).is_none() {
        return IsArcResult::No;
    }
    IsArcResult::Yes
}

#[derive(Clone)]
struct Section {
    name: [u8; NAME_SIZE],
    extract_size: u32,
    v_size: u32,
    va: u32,
    p_size: u32,
    pa: u32,
    flags: u32,
}

impl Section {
    fn parse(p: &[u8]) -> Self {
        let mut name = [0u8; NAME_SIZE];
        name.copy_from_slice(&p[..NAME_SIZE]);
        let v_size = get_u32(p, 8);
        let p_size = get_u32(p, 16);
        Section {
            name,
            v_size,
            va: get_u32(p, 12),
            p_size,
            pa: get_u32(p, 20),
            flags: get_u32(p, 36),
            extract_size: if v_size != 0 && v_size < p_size { v_size } else { p_size },
        }
    }
    fn check(&self) -> bool {
        self.pa <= (1 << 30) && self.p_size <= (1 << 30)
    }
    fn update_total_size(&self, total: &mut u32) {
        let t = self.pa.wrapping_add(self.p_size);
        if *total < t {
            *total = t;
        }
    }
}

/// NTe::CHandler.
pub struct TeHandler {
    items: Vec<Section>,
    stream: Option<InStreamRef>,
    total_size: u32,
    allow_tail: bool,
    h: Header,
}

impl Default for TeHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl TeHandler {
    pub fn new() -> Self {
        TeHandler { items: Vec::new(), stream: None, total_size: 0, allow_tail: false, h: Header::default() }
    }

    /// IArchiveAllowTail::AllowTail (7-Zip's open code sets it for kPreArc formats).
    pub fn set_allow_tail(&mut self, allow: bool) {
        self.allow_tail = allow;
    }

    pub fn archive_prop_table(&self) -> &'static [ArcPropEntry] {
        TE_ARC_PROPS
    }

    pub fn user_archive_property(&self, id: u32) -> PropValue {
        if id == TE_USER_PROP_SUB_SYSTEM { PropValue::Str(type_to_string(SUB_SYSTEMS, self.h.sub_system as u32)) } else { PropValue::Empty }
    }

    /// Non-empty user-defined archive properties in kArcProps order.
    pub fn user_archive_props(&self) -> Vec<(&'static str, PropValue)> {
        let v = self.user_archive_property(TE_USER_PROP_SUB_SYSTEM);
        if v.is_empty() { Vec::new() } else { vec![("Subsystem", v)] }
    }

    fn open2(&mut self, stream: &InStreamRef) -> Result<bool> {
        let mut h = [0u8; HEADER_SIZE as usize];
        if read_exact_false(stream, 0, &mut h)?.is_none() {
            return Ok(false);
        }
        if h[0] != b'V' || h[1] != b'Z' {
            return Ok(false);
        }
        let Some(hd) = Header::parse(&h) else { return Ok(false) };
        self.h = hd;
        let mut header_size = SECTION_SIZE * self.h.num_sections as u32;
        let mut buf = vec![0u8; header_size as usize];
        if read_exact_false(stream, HEADER_SIZE as u64, &mut buf)?.is_none() {
            return Ok(false);
        }
        header_size += HEADER_SIZE;
        self.total_size = header_size;
        self.items.clear();
        for i in 0..self.h.num_sections as usize {
            let mut sect = Section::parse(&buf[i * SECTION_SIZE as usize..]);
            if !self.h.convert_pa(&mut sect.pa) {
                return Ok(false);
            }
            if sect.pa < header_size {
                return Ok(false);
            }
            if !sect.check() {
                return Ok(false);
            }
            sect.update_total_size(&mut self.total_size);
            self.items.push(sect);
        }
        Ok(!(!self.allow_tail && stream.size()? > self.total_size as u64))
    }

    fn close_impl(&mut self) {
        self.total_size = 0;
        self.stream = None;
        self.items.clear();
    }
}

impl InArchive for TeHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, _cb: &dyn OpenCallback) -> Result<()> {
        self.close_impl();
        match self.open2(&stream) {
            Ok(true) => {
                self.stream = Some(stream);
                Ok(())
            }
            // the original returns S_FALSE for any error here
            _ => {
                self.close_impl();
                Err(SzError::NotArchive)
            }
        }
    }

    fn close(&mut self) {
        self.close_impl();
    }

    fn num_items(&self) -> u32 {
        self.items.len() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let item = self.items.get(index as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
        Ok(match prop {
            PropId::Path => PropValue::Str(crate::common::utf_convert::utf8_to_unicode(&section_name(&item.name))),
            PropId::Size => PropValue::U64(item.extract_size as u64),
            PropId::PackSize => PropValue::U64(item.p_size as u64),
            PropId::VirtualSize => PropValue::U64(item.v_size as u64),
            PropId::Offset => PropValue::U32(item.pa),
            PropId::Va => PropValue::U32(item.va),
            PropId::Characts => PropValue::Str(flags_to_string(SECT_FLAGS, item.flags)),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::PhySize => PropValue::U32(self.total_size),
            PropId::Cpu => PropValue::Str(pair_to_string(MACHINE_PAIRS, self.h.machine as u32)),
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        ITEM_PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        STD_ARC_PROPS
    }

    fn user_archive_props(&self) -> Vec<(&'static str, PropValue)> {
        TeHandler::user_archive_props(self)
    }

    fn archive_prop_layout(&self) -> Vec<PropSlot> {
        vec![PropSlot::Std(PropId::Cpu), PropSlot::User("Subsystem")]
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let all: Vec<u32>;
        let indices: &[u32] = match indices {
            Some(i) => i,
            None => {
                all = (0..self.items.len() as u32).collect();
                &all
            }
        };
        if indices.is_empty() {
            return Ok(());
        }
        let mut total = 0u64;
        for &i in indices {
            total += self.items.get(i as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?.extract_size as u64;
        }
        cb.set_total(total);
        let stream = self.stream.clone().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
        let ask_mode = if test { AskMode::Test } else { AskMode::Extract };
        let mut buf = vec![0u8; 1 << 16];
        let mut completed = 0u64;
        for &index in indices {
            cb.set_completed(completed)?;
            let item = &self.items[index as usize];
            let mut out = cb.get_stream(index, ask_mode)?;
            let size = item.extract_size as u64;
            completed += size;
            if !test && out.is_none() {
                continue;
            }
            cb.prepare(index, ask_mode)?;
            let mut pos = item.pa as u64;
            let mut copied = 0u64;
            while copied < size {
                let want = ((size - copied) as usize).min(buf.len());
                let n = stream.read_full_at(pos, &mut buf[..want])?;
                if n == 0 {
                    break;
                }
                if let Some(w) = out.as_mut() {
                    w.write_all(&buf[..n])?;
                }
                pos += n as u64;
                copied += n as u64;
                if n < want {
                    break;
                }
            }
            if let Some(w) = out.as_mut() {
                w.flush()?;
            }
            drop(out);
            let res = if copied == size {
                OpResult::Ok
            } else if copied < size {
                OpResult::UnexpectedEnd
            } else {
                OpResult::DataError
            };
            cb.set_operation_result(index, res, false)?;
        }
        cb.set_completed(completed)?;
        Ok(())
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        let item = self.items.get(index as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
        let Some(stream) = self.stream.clone() else { return Ok(None) };
        Ok(Some(Arc::new(SubInStream::new(stream, item.pa as u64, item.extract_size as u64))))
    }
}
