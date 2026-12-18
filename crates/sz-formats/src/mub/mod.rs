//! Port of 7z2606-src/CPP/7zip/Archive/MubHandler.cpp: Mach-O universal ("fat") binaries.

pub(crate) mod cont;

use cont::{ExtractInfo, extract_ranges};
use std::sync::Arc;
use sz_core::registry::arc_flags;
use sz_core::stream::SubInStream;
use sz_core::{ArcInfo, ExtractCallback, InArchive, InStreamRef, OpResult, OpenCallback, PropId, PropValue, Result, SzError};

#[derive(Default, Clone, Copy)]
struct Item {
    type_: u32,
    sub_type: u32,
    offset: u32,
    size: u32,
    align: u32,
}

impl Item {
    fn type_string(&self) -> String {
        crate::macho::get_cpu_name(self.type_, self.sub_type).replace('.', "_")
    }
}

const K_NUM_FILES_MAX: usize = 8;

const ARC_PROPS: &[PropId] = &[PropId::BigEndian];
const ITEM_PROPS: &[PropId] = &[PropId::Path, PropId::Size, PropId::Offset, PropId::ClusterSize];

/// Mub handler (NArchive::NMub::CHandler).
#[derive(Default)]
pub struct MubHandler {
    stream: Option<InStreamRef>,
    phy_size: u64,
    num_items: u32,
    big_endian: bool,
    arc_name: String,
    items: [Item; K_NUM_FILES_MAX],
}

impl MubHandler {
    pub fn new() -> Self {
        Self::default()
    }
}

impl InArchive for MubHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        const PRE: usize = 2;
        const REC: usize = 5;
        let before = |n: usize| PRE + n * REC;
        self.close();
        let mut raw = [0u8; (2 + K_NUM_FILES_MAX * 5) * 4];
        let processed2 = stream.read_full_at(0, &mut raw)?;
        let processed = processed2 / 4;
        if processed < PRE {
            return Err(SzError::NotArchive);
        }
        let be = match &raw[..4] {
            [0xCA, 0xFE, 0xBA, 0xBE] => true,
            [0xB9, 0xFA, 0xF1, 0x0E] => false,
            _ => return Err(SzError::NotArchive),
        };
        self.big_endian = be;
        let w = |i: usize| {
            let a = [raw[i * 4], raw[i * 4 + 1], raw[i * 4 + 2], raw[i * 4 + 3]];
            if be { u32::from_be_bytes(a) } else { u32::from_le_bytes(a) }
        };
        let num = w(1) as usize;
        if num == 0 || num > K_NUM_FILES_MAX || processed < before(num) {
            return Err(SzError::NotArchive);
        }
        let mut end_pos_max = (PRE * 4) as u64;
        for (i, slot) in self.items.iter_mut().enumerate().take(num) {
            let p = PRE + i * REC;
            let sb = Item { type_: w(p), sub_type: w(p + 1), offset: w(p + 2), size: w(p + 3), align: w(p + 4) };
            if sb.align >= 32
                || (sb.offset as usize) < before(num) * 4
                || sb.type_ & ((1 << 24) - (1 << 8)) != 0
                || sb.sub_type & ((1 << 16) - (1 << 10)) != 0
            {
                return Err(SzError::NotArchive);
            }
            let end = sb.offset as u64 + sb.size as u64;
            if end_pos_max < end {
                end_pos_max = end;
            }
            *slot = sb;
        }
        self.num_items = num as u32;
        self.phy_size = end_pos_max;
        self.stream = Some(stream);
        if let Some(name) = cb.archive_name() {
            let mut n = name;
            let len = n.chars().count();
            if len > 4 {
                let tail: String = n.chars().skip(len - 4).collect();
                if tail.eq_ignore_ascii_case(".mub") {
                    n = n.chars().take(len - 4).collect();
                }
            }
            self.arc_name = n;
        }
        Ok(())
    }

    fn close(&mut self) {
        self.stream = None;
        self.arc_name.clear();
        self.num_items = 0;
        self.phy_size = 0;
    }

    fn num_items(&self) -> u32 {
        self.num_items
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        if index >= self.num_items {
            return Err(SzError::InvalidArg("index".into()));
        }
        let item = &self.items[index as usize];
        Ok(match prop {
            PropId::Path if !self.arc_name.is_empty() => PropValue::Str(format!("{}.{}", self.arc_name, item.type_string())),
            PropId::Extension if self.arc_name.is_empty() => PropValue::Str(item.type_string()),
            PropId::Size | PropId::PackSize => PropValue::U64(item.size as u64),
            PropId::Offset => PropValue::U64(item.offset as u64),
            PropId::ClusterSize => PropValue::U32(1u32 << item.align),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::BigEndian => PropValue::Bool(self.big_endian),
            PropId::PhySize => PropValue::U64(self.phy_size),
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        ITEM_PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        ARC_PROPS
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let Some(stream) = self.stream.clone() else { return Ok(()) };
        let info = |index: u32| {
            let it = &self.items[index as usize];
            ExtractInfo { pos: it.offset as u64, size: it.size as u64, result: OpResult::Ok }
        };
        extract_ranges(&stream, indices, self.num_items, test, cb, &info, OpResult::UnexpectedEnd)
    }

    /// CHandlerCont::GetStream.
    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        let Some(stream) = &self.stream else { return Ok(None) };
        if index >= self.num_items {
            return Ok(None);
        }
        let it = &self.items[index as usize];
        Ok(Some(Arc::new(SubInStream::new(stream.clone(), it.offset as u64, it.size as u64))))
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(MubHandler::new())
}

const SIGNATURES: &[&[u8]] = &[&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0], &[0xB9, 0xFA, 0xF1, 0x0E]];

/// REGISTER_ARC_I("Mub", "mub", NULL, 0xE2, k_Signature, 0, kMultiSignature | kPreArc, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "Mub",
        ext: "mub",
        add_ext: "",
        id: 0xE2,
        signatures: SIGNATURES,
        signature_offset: 0,
        flags: arc_flags::MULTI_SIGNATURE | arc_flags::PRE_ARC,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: None,
    }
}
