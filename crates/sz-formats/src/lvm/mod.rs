//! Port of 7z2606-src/CPP/7zip/Archive/LvmHandler.cpp (Linux LVM2 physical volume). A
//! `CHandlerCont`-style handler: items are the logical volumes (only single-segment,
//! single-stripe "linear" volumes are extractable, as in 7-Zip), the physical volumes, and the
//! volume group text metadata ("meta.txt").
//!
//! Note: the reference build (Bundles/Format7zF/Arc_gcc.mak) has LvmHandler commented out, so
//! `reference/7zz` does not know this format.

use crate::mbr::handler_cont::{cont_extract, cont_get_stream};
use sz_core::error::error_flags;
use sz_core::util::{get_u32, get_u64};
use sz_core::{
    ArcInfo, ExtractCallback, FileTime, InArchive, InStreamRef, OpResult, OpenCallback, PropId, PropValue, Result,
    SzError,
};

/// k_Signature ("LABELONE", at sector 1).
pub const SIGNATURE: [u8; 8] = *b"LABELONE";
const SIGNATURE2: [u8; 8] = *b"LVM2 001";
const FMTT_MAGIC: [u8; 16] = *b" LVM2 x[5A%r0N*>";
const SECTOR_SIZE: usize = 512;
const LVM_CRC_INIT_VAL: u32 = 0xf597a6cf;
const ID_LEN: usize = 32;

/// LvmCrcCalc: raw CrcUpdate (no pre/post inversion) starting at LVM_CRC_INIT_VAL.
pub fn lvm_crc(data: &[u8]) -> u32 {
    sz_hash::crc32_update(LVM_CRC_INIT_VAL ^ 0xFFFF_FFFF, data) ^ 0xFFFF_FFFF
}

// ---------------------------------------------------------------------------------------------
// Config text parser (CConfig / CConfigItem).

#[derive(Debug, Clone, Default)]
struct PropVal {
    is_number: bool,
    string: Vec<u8>,
    number: u64,
}

#[derive(Debug, Clone, Default)]
struct ConfigProp {
    name: Vec<u8>,
    is_vector: bool,
    val: PropVal,
    vector: Vec<PropVal>,
}

#[derive(Debug, Clone, Default)]
struct ConfigItem {
    name: Vec<u8>,
    props: Vec<ConfigProp>,
    items: Vec<ConfigItem>,
}

fn is_space(c: u8) -> bool {
    c == b' ' || c == b'\t' || c == 0x0D || c == 0x0A
}

/// Byte at `i` or 0 (the C code works on a NUL-terminated string).
#[inline]
fn at(s: &[u8], i: usize) -> u8 {
    s.get(i).copied().unwrap_or(0)
}

fn skip_spaces(s: &[u8], mut i: usize) -> usize {
    loop {
        let c = at(s, i);
        if c == 0 {
            return i;
        }
        if !is_space(c) {
            if c != b'#' {
                return i;
            }
            i += 1;
            loop {
                let c2 = at(s, i);
                if c2 == 0 {
                    return i;
                }
                if c2 == b'\n' {
                    break;
                }
                i += 1;
            }
        }
        i += 1;
    }
}

/// ConvertStringToUInt64: returns (value, end). Overflow returns 0 (end stays at start).
fn convert_string_to_u64(s: &[u8], mut i: usize) -> (u64, usize) {
    let start = i;
    let mut res = 0u64;
    loop {
        let c = at(s, i);
        let v = c.wrapping_sub(b'0') as u32;
        if v > 9 {
            return (res, i);
        }
        if res > u64::MAX / 10 {
            return (0, start);
        }
        res *= 10;
        if res > u64::MAX - v as u64 {
            return (0, start);
        }
        res += v as u64;
        i += 1;
    }
}

fn fill_prop(s: &[u8], i: usize, val: &mut PropVal) -> Option<usize> {
    let mut i = skip_spaces(s, i);
    let c = at(s, i);
    if c == 0 {
        return None;
    }
    if c == b'"' {
        i += 1;
        val.is_number = false;
        val.string.clear();
        loop {
            let c2 = at(s, i);
            if c2 == 0 {
                return None;
            }
            i += 1;
            if c2 == b'"' {
                break;
            }
            val.string.push(c2);
        }
    } else {
        val.is_number = true;
        let (n, end) = convert_string_to_u64(s, i);
        val.number = n;
        if end == i {
            return None;
        }
        i = end;
    }
    Some(skip_spaces(s, i))
}

impl ConfigItem {
    fn parse_item(&mut self, s: &[u8], mut i: usize, num_allowed_levels: i32) -> Option<usize> {
        if num_allowed_levels < 0 {
            return None;
        }
        loop {
            i = skip_spaces(s, i);
            let beg = i;
            loop {
                let c = at(s, i);
                if c == 0 || c == b'}' {
                    if i != beg {
                        return None;
                    }
                    return Some(i);
                }
                if is_space(c) || c == b'=' || c == b'{' {
                    break;
                }
                i += 1;
            }
            if i == beg {
                return None;
            }
            let name = s[beg..i].to_vec();
            i = skip_spaces(s, i);
            let c = at(s, i);
            if c == 0 || c == b'}' {
                return None;
            }
            if c == b'{' {
                i += 1;
                let mut item = ConfigItem { name, ..Default::default() };
                i = item.parse_item(s, i, num_allowed_levels - 1)?;
                self.items.push(item);
                if at(s, i) != b'}' {
                    return None;
                }
                i += 1;
                continue;
            }
            if c != b'=' {
                continue;
            }
            i += 1;
            i = skip_spaces(s, i);
            if at(s, i) == 0 {
                return None;
            }
            let mut prop = ConfigProp { name, ..Default::default() };
            if at(s, i) == b'[' {
                i += 1;
                prop.is_vector = true;
                loop {
                    i = skip_spaces(s, i);
                    let c = at(s, i);
                    if c == 0 {
                        self.props.push(prop);
                        return None;
                    }
                    if c == b']' {
                        i += 1;
                        break;
                    }
                    let mut val = PropVal::default();
                    i = match fill_prop(s, i, &mut val) {
                        Some(x) => x,
                        None => return None,
                    };
                    prop.vector.push(val);
                    i = skip_spaces(s, i);
                    if at(s, i) == b',' {
                        i += 1;
                        continue;
                    }
                    if at(s, i) != b']' {
                        return None;
                    }
                    i += 1;
                    break;
                }
            } else {
                prop.is_vector = false;
                i = fill_prop(s, i, &mut prop.val)?;
            }
            self.props.push(prop);
        }
    }

    fn find_prop(&self, name: &str) -> Option<&ConfigProp> {
        self.props.iter().find(|p| p.name == name.as_bytes())
    }

    fn get_number(&self, name: &str) -> Option<u64> {
        let p = self.find_prop(name)?;
        if p.is_vector || !p.val.is_number {
            return None;
        }
        Some(p.val.number)
    }

    fn get_string(&self, name: &str) -> Option<Vec<u8>> {
        let p = self.find_prop(name)?;
        if p.is_vector || p.val.is_number {
            return None;
        }
        Some(p.val.string.clone())
    }

    fn find_sub_item(&self, tag: &str) -> Option<&ConfigItem> {
        self.items.iter().find(|i| i.name == tag.as_bytes())
    }
}

/// CConfig::Parse.
fn parse_config(s: &[u8]) -> Option<ConfigItem> {
    let mut root = ConfigItem::default();
    let i = root.parse_item(s, 0, 10)?;
    let i = skip_spaces(s, i);
    if at(s, i) == 0 { Some(root) } else { None }
}

// ---------------------------------------------------------------------------------------------

struct PhyVol {
    name: Vec<u8>,
    pe_start: u64,
    pe_count: u64,
}

struct Stripe {
    name: Vec<u8>,
    extent_offset: u64,
}

struct Segment {
    start_extent: u64,
    extent_count: u64,
    stripes: Vec<Stripe>,
}

impl Segment {
    fn is_pos_size_ok(&self) -> bool {
        self.start_extent < 1 << 63 && self.extent_count < 1 << 63
    }
    fn end_extent(&self) -> u64 {
        self.start_extent.wrapping_add(self.extent_count)
    }
    fn parse(si: &ConfigItem) -> Option<Segment> {
        let start_extent = si.get_number("start_extent")?;
        let extent_count = si.get_number("extent_count")?;
        let stripe_count = si.get_number("stripe_count")?;
        let _type = si.get_string("type")?;
        let prop = si.find_prop("stripes")?;
        if !prop.is_vector {
            return None;
        }
        if stripe_count > 1 << 20 {
            return None;
        }
        let n = stripe_count as usize;
        if prop.vector.len() != n * 2 {
            return None;
        }
        let mut stripes = Vec::with_capacity(n);
        for i in 0..n {
            let v0 = &prop.vector[i * 2];
            let v1 = &prop.vector[i * 2 + 1];
            if v0.is_number || !v1.is_number {
                return None;
            }
            stripes.push(Stripe { name: v0.string.clone(), extent_offset: v1.number });
        }
        Some(Segment { start_extent, extent_count, stripes })
    }
}

struct LogVol {
    is_supported: bool,
    name: Vec<u8>,
    segments: Vec<Segment>,
}

impl LogVol {
    fn parse(ci: &ConfigItem) -> LogVol {
        let mut lv = LogVol { is_supported: false, name: ci.name.clone(), segments: Vec::new() };
        let Some(segment_count) = ci.get_number("segment_count") else { return lv };
        if ci.items.len() as u64 != segment_count {
            return lv;
        }
        for (seg_index, si) in ci.items.iter().enumerate() {
            if si.name != format!("segment{}", seg_index + 1).as_bytes() {
                return lv;
            }
            match Segment::parse(si) {
                Some(s) => lv.segments.push(s),
                None => return lv,
            }
        }
        lv.is_supported = true;
        lv
    }

    fn num_extents(&self) -> Option<u64> {
        if self.segments.is_empty() {
            return Some(0);
        }
        for s in &self.segments[1..] {
            if !s.is_pos_size_ok() {
                return None;
            }
        }
        for i in 1..self.segments.len() {
            if self.segments[i - 1].end_extent() != self.segments[i].start_extent {
                return None;
            }
        }
        Some(self.segments.last().unwrap().end_extent())
    }
}

struct Item {
    pos: u64,
    size: u64,
    name: Vec<u8>,
    is_supported: bool,
}

/// The LVM handler (NArchive::NLvm::CHandler).
#[derive(Default)]
pub struct LvmHandler {
    stream: Option<InStreamRef>,
    items: Vec<Item>,
    id: Vec<u8>,
    extent_size_bits: Option<u32>,
    c_time: u64,
    is_arc: bool,
    phy_size: u64,
    cfg_pos: u64,
    cfg_size: u64,
}

const PROPS: &[PropId] =
    &[PropId::Path, PropId::Size, PropId::FileSystem, PropId::Characts, PropId::Offset, PropId::Id];
const ARC_PROPS: &[PropId] = &[PropId::Id, PropId::CTime, PropId::ClusterSize];

fn get_log(num: u64) -> Option<u32> {
    (0..64).find(|&i| (1u64 << i) == num)
}

fn bytes_to_string(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

impl LvmHandler {
    pub fn new() -> Self {
        Self::default()
    }

    fn open2(&mut self, stream: &InStreamRef) -> Result<()> {
        let bad = || SzError::NotArchive;
        let mut sectors = [0u8; SECTOR_SIZE * 2];
        stream.read_exact_at(0, &mut sectors).map_err(|_| bad())?;
        let buf = &sectors[SECTOR_SIZE..];
        if buf[..8] != SIGNATURE {
            return Err(bad());
        }
        if get_u64(buf, 8) != 1 {
            return Err(bad());
        }
        if get_u32(buf, 16) != lvm_crc(&buf[20..SECTOR_SIZE]) {
            return Err(bad());
        }
        let offset_to_cont = get_u32(buf, 20) as usize;
        if buf[24..32] != SIGNATURE2 {
            return Err(bad());
        }
        if offset_to_cont != 32 {
            return Err(bad());
        }
        let p = buf;
        let mut pos = offset_to_cont + ID_LEN;
        let device_size_xl = get_u64(p, pos);
        pos += 8;
        self.phy_size = device_size_xl;
        self.is_arc = true;
        loop {
            if pos > SECTOR_SIZE - 16 {
                return Err(bad());
            }
            let offset = get_u64(p, pos);
            let size = get_u64(p, pos + 8);
            pos += 16;
            if offset == 0 && size == 0 {
                break;
            }
        }
        if pos > SECTOR_SIZE - 16 {
            return Err(bad());
        }
        let offset = get_u64(p, pos);
        let size = get_u64(p, pos + 8);
        if offset == 0 && size == 0 {
            return Err(bad());
        }
        let size_t = usize::try_from(size).map_err(|_| bad())?;
        if size_t < SECTOR_SIZE {
            return Err(bad());
        }
        // Only the first sector of the metadata area (mda_header) is used; the C++ code reads
        // the whole area. We read the header sector (the rest is read via raw_locn below).
        if stream.size()? < offset.saturating_add(size) {
            return Err(bad());
        }
        let mut meta = vec![0u8; SECTOR_SIZE];
        stream.read_exact_at(offset, &mut meta).map_err(|_| bad())?;
        if get_u32(&meta, 0) != lvm_crc(&meta[4..SECTOR_SIZE]) {
            return Err(bad());
        }
        // mda_header::Parse
        if meta[4..20] != FMTT_MAGIC {
            return Err(bad());
        }
        if get_u32(&meta, 0x14) != 1 {
            return Err(bad());
        }
        let mut raw_locns: Vec<(u64, u64, u32)> = Vec::new();
        let mut lp = 0x28usize;
        loop {
            if lp + 0x18 > SECTOR_SIZE {
                return Err(bad());
            }
            let l_off = get_u64(&meta, lp);
            let l_size = get_u64(&meta, lp + 8);
            let l_cs = get_u32(&meta, lp + 0x10);
            if l_off == 0 && l_size == 0 {
                break;
            }
            lp += 0x18;
            raw_locns.push((l_off, l_size, l_cs));
        }
        if raw_locns.len() != 1 {
            return Err(bad());
        }
        let (l_off, l_size, l_cs) = raw_locns[0];
        if l_size > 1 << 24 {
            return Err(bad());
        }
        let vg_size = l_size as usize;
        if vg_size == 0 {
            return Err(bad());
        }
        let mut vg_buf = vec![0u8; vg_size];
        self.cfg_pos = offset.wrapping_add(l_off);
        self.cfg_size = vg_size as u64;
        stream.read_exact_at(self.cfg_pos, &mut vg_buf).map_err(|_| bad())?;
        if l_cs != lvm_crc(&vg_buf) {
            return Err(bad());
        }
        // SetFrom_CalcLen: up to the first NUL.
        let text_len = vg_buf.iter().position(|&b| b == 0).unwrap_or(vg_size);
        self.cfg_size = text_len as u64;
        let root = parse_config(&vg_buf[..text_len]).ok_or_else(bad)?;

        if root.items.len() != 1 {
            return Err(bad());
        }
        let vol_group = &root.items[0];
        if vol_group.name != b"VolGroup00" {
            return Err(bad());
        }
        self.id = vol_group.get_string("id").unwrap_or_default();
        self.c_time = root.get_number("creation_time").unwrap_or(0);
        let extent_size = vol_group.get_number("extent_size").ok_or_else(bad)?;
        let bits = get_log(extent_size).ok_or_else(bad)?;
        if bits > 62 - 9 {
            return Err(bad());
        }
        self.extent_size_bits = Some(bits);

        let mut phy_vols = Vec::new();
        {
            let pvs = vol_group.find_sub_item("physical_volumes").ok_or_else(bad)?;
            for ci in &pvs.items {
                let pe_start = ci.get_number("pe_start");
                let pe_count = ci.get_number("pe_count");
                match (pe_start, pe_count) {
                    (Some(pe_start), Some(pe_count)) => {
                        phy_vols.push(PhyVol { name: ci.name.clone(), pe_start, pe_count })
                    }
                    _ => return Err(bad()),
                }
            }
        }
        let mut log_vols = Vec::new();
        {
            let lvs = vol_group.find_sub_item("logical_volumes").ok_or_else(bad)?;
            for ci in &lvs.items {
                log_vols.push(LogVol::parse(ci));
            }
        }
        for lv in &mut log_vols {
            let mut item = Item { pos: 0, size: 0, name: lv.name.clone(), is_supported: false };
            if lv.is_supported {
                let n = lv.num_extents();
                lv.is_supported = n.is_some();
                if let Some(num_extents) = n {
                    lv.is_supported = false;
                    item.size = num_extents.wrapping_shl(bits + 9);
                    if lv.segments.len() == 1 && lv.segments[0].stripes.len() == 1 {
                        let stripe = &lv.segments[0].stripes[0];
                        if let Some(pv) = phy_vols.iter().find(|pv| pv.name == stripe.name) {
                            item.pos = pv.pe_start.wrapping_add(stripe.extent_offset.wrapping_shl(bits)).wrapping_shl(9);
                            lv.is_supported = true;
                            item.is_supported = true;
                        }
                    }
                }
            }
            self.items.push(item);
        }
        for pv in &phy_vols {
            if pv.pe_start > 1u64 << (62 - 9) {
                return Err(bad());
            }
            if pv.pe_count > 1u64 << (62 - 9 - bits) {
                return Err(bad());
            }
            self.items.push(Item {
                pos: pv.pe_start << 9,
                size: pv.pe_count << (bits + 9),
                name: pv.name.clone(),
                is_supported: true,
            });
        }
        Ok(())
    }

    /// GetItem_ExtractInfo.
    fn extract_info(&self, index: u32) -> (OpResult, u64, u64) {
        match self.items.get(index as usize) {
            None => (OpResult::Ok, self.cfg_pos, self.cfg_size),
            Some(item) if !item.is_supported => (OpResult::UnsupportedMethod, 0, 0),
            Some(item) => (OpResult::Ok, item.pos, item.size),
        }
    }
}

impl InArchive for LvmHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, _cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        if let Err(e) = self.open2(&stream) {
            self.close();
            return Err(e);
        }
        self.stream = Some(stream);
        Ok(())
    }

    fn close(&mut self) {
        *self = Self::default();
    }

    fn num_items(&self) -> u32 {
        self.items.len() as u32 + if self.cfg_size == 0 { 0 } else { 1 }
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        Ok(match self.items.get(index as usize) {
            None => match prop {
                PropId::Path => PropValue::Str("meta.txt".into()),
                PropId::Size | PropId::PackSize => PropValue::U64(self.cfg_size),
                _ => PropValue::Empty,
            },
            Some(item) => match prop {
                PropId::Path => PropValue::Str(format!("{}.img", bytes_to_string(&item.name))),
                PropId::Size | PropId::PackSize => PropValue::U64(item.size),
                PropId::Offset => PropValue::U64(item.pos),
                _ => PropValue::Empty,
            },
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::PhySize if self.phy_size != 0 => PropValue::U64(self.phy_size),
            PropId::Id => PropValue::Str(bytes_to_string(&self.id)),
            PropId::ClusterSize => match self.extent_size_bits {
                Some(b) => PropValue::U64(1u64 << (b + 9)),
                None => PropValue::Empty,
            },
            PropId::CTime if self.c_time != 0 => {
                // UnixTime64_To_FileTime (no precision marker: plain FILETIME).
                let t = self.c_time as i64;
                const UNIX_OFFSET: i64 = 11_644_473_600;
                let ticks = if t > i64::MAX / 10_000_000 - UNIX_OFFSET {
                    u64::MAX
                } else {
                    ((t + UNIX_OFFSET) as u64).wrapping_mul(10_000_000)
                };
                PropValue::Time(FileTime::new(ticks))
            }
            PropId::ErrorFlags => {
                let mut v = 0;
                if !self.is_arc {
                    v |= error_flags::IS_NOT_ARC;
                }
                if v == 0 && self.stream.is_none() {
                    v |= error_flags::UNSUPPORTED_METHOD;
                }
                if v != 0 { PropValue::U32(v) } else { PropValue::Empty }
            }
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
        let Some(stream) = self.stream.clone() else { return Ok(()) };
        cont_extract(&stream, self.num_items(), indices, test, cb, &|i| self.extract_info(i))
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        let Some(stream) = &self.stream else { return Ok(None) };
        if index >= self.num_items() {
            return Ok(None);
        }
        cont_get_stream(stream, self.extract_info(index))
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(LvmHandler::new())
}

const SIGNATURES: &[&[u8]] = &[&SIGNATURE];

/// REGISTER_ARC_I("LVM", "lvm", NULL, 0xBF, k_Signature, kSectorSize, 0, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "LVM",
        ext: "lvm",
        add_ext: "",
        id: 0xBF,
        signatures: SIGNATURES,
        signature_offset: SECTOR_SIZE as u32,
        flags: 0,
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
    fn config_parse() {
        let s = b"# comment\nVolGroup00 {\n id = \"abc\"\n extent_size = 8192\n seq = [\"pv0\", 0, \"pv1\", 5]\n sub {\n x = 1\n }\n}\ncreation_time = 1234 # t\n";
        let root = parse_config(s).unwrap();
        assert_eq!(root.items.len(), 1);
        let vg = &root.items[0];
        assert_eq!(vg.get_string("id").unwrap(), b"abc");
        assert_eq!(vg.get_number("extent_size"), Some(8192));
        let v = vg.find_prop("seq").unwrap();
        assert!(v.is_vector);
        assert_eq!(v.vector.len(), 4);
        assert_eq!(root.get_number("creation_time"), Some(1234));
        assert!(parse_config(b"a = ").is_none());
        assert!(parse_config(b"a { b = 1").is_none());
    }

    #[test]
    fn crc() {
        // CrcUpdate(init, "") == init
        assert_eq!(lvm_crc(b""), LVM_CRC_INIT_VAL);
    }
}
