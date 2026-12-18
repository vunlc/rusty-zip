//! Port of 7z2606-src/CPP/7zip/Archive/VmdkHandler.cpp (VMware VMDK: monolithic sparse,
//! stream-optimized (zlib grains with markers), descriptor files with FLAT / SPARSE / ZERO
//! extents in separate files).

use crate::mbr::handler_cont::{ImgRead, ImgStream, ImgStreamFlags, get_img_ext, img_extract};
use std::io;
use std::sync::{Arc, Mutex};
use sz_core::error::error_flags;
use sz_core::util::{get_u16, get_u32, get_u64};
use sz_core::{ArcInfo, Decoder, ExtractCallback, InArchive, InStreamRef, OpenCallback, PropId, PropValue, Result, SzError};
use sz_deflate::ZlibDecoder;

const SIGNATURE: &[u8] = b"KDMV";

const FLAGS_NL: u32 = 1 << 0;
const FLAGS_ZERO_GRAIN: u32 = 1 << 2;
const FLAGS_COMPRESSED: u32 = 1 << 16;
const FLAGS_MARKER: u32 = 1 << 17;

const NUM_MID_BITS: u32 = 9;

#[derive(Clone, Copy, Default, Debug)]
struct Header {
    flags: u32,
    version: u32,
    capacity: u64,
    grain_size: u64,
    descriptor_offset: u64,
    descriptor_size: u64,
    num_gtes_per_gt: u32,
    algo: u16,
    gd_offset: u64,
    over_head: u64,
}

impl Header {
    fn is_nl(&self) -> bool {
        self.flags & FLAGS_NL != 0
    }
    fn is_zero_grain(&self) -> bool {
        self.flags & FLAGS_ZERO_GRAIN != 0
    }
    fn is_compressed(&self) -> bool {
        self.flags & FLAGS_COMPRESSED != 0
    }
    fn is_marker(&self) -> bool {
        self.flags & FLAGS_MARKER != 0
    }

    fn parse(p: &[u8]) -> Option<Header> {
        if &p[..4] != SIGNATURE {
            return None;
        }
        let h = Header {
            version: get_u32(p, 0x04),
            flags: get_u32(p, 0x08),
            capacity: get_u64(p, 0x0C),
            grain_size: get_u64(p, 0x14),
            descriptor_offset: get_u64(p, 0x1C),
            descriptor_size: get_u64(p, 0x24),
            num_gtes_per_gt: get_u32(p, 0x2C),
            gd_offset: get_u64(p, 0x38),
            over_head: get_u64(p, 0x40),
            algo: get_u16(p, 0x4D),
        };
        if h.is_nl() && get_u32(p, 0x49) != 0x0A0D_200A {
            return None;
        }
        ((h.num_gtes_per_gt == (1 << NUM_MID_BITS)) && h.version <= 3).then_some(h)
    }

    fn is_same_image_for(&self, h: &Header) -> bool {
        self.flags == h.flags
            && self.version == h.version
            && self.capacity == h.capacity
            && self.grain_size == h.grain_size
            && self.algo == h.algo
    }
}

const MARKER_END_OF_STREAM: u32 = 0;
const MARKER_GRAIN_TABLE: u32 = 1;
const MARKER_GRAIN_DIR: u32 = 2;
const MARKER_FOOTER: u32 = 3;

struct Marker {
    num_sectors: u64,
    spec_size: u32,
    ty: u32,
}

impl Marker {
    fn parse(p: &[u8]) -> Marker {
        Marker { num_sectors: get_u64(p, 0), spec_size: get_u32(p, 8), ty: get_u32(p, 12) }
    }
}

/// AString::Trim (spaces, tabs and line feeds).
fn trim(s: &[u8]) -> &[u8] {
    let is_ws = |c: &u8| *c == b' ' || *c == b'\n' || *c == b'\t';
    let start = s.iter().position(|c| !is_ws(c)).unwrap_or(s.len());
    let end = s.iter().rposition(|c| !is_ws(c)).map(|e| e + 1).unwrap_or(start);
    &s[start..end.max(start)]
}

/// Str_to_ValName.
fn str_to_val_name(s: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let qu = s.iter().position(|&c| c == b'"');
    let eq = s.iter().position(|&c| c == b'=')?;
    if let Some(q) = qu
        && eq > q
    {
        return None;
    }
    Some((trim(&s[..eq]).to_vec(), trim(&s[eq + 1..]).to_vec()))
}

fn is_space(c: u8) -> bool {
    c == b' ' || c == b'\t'
}

fn skip_spaces(s: &[u8]) -> &[u8] {
    let n = s.iter().position(|&c| !is_space(c)).unwrap_or(s.len());
    &s[n..]
}

fn get_next_word(s: &[u8]) -> (&[u8], Vec<u8>) {
    let s = skip_spaces(s);
    let n = s.iter().position(|&c| is_space(c)).unwrap_or(s.len());
    (&s[n..], s[..n].to_vec())
}

/// ConvertStringToUInt64: returns (value, rest); on overflow returns (0, input).
fn convert_string_to_u64(s: &[u8]) -> (u64, &[u8]) {
    let mut res = 0u64;
    for (i, &c) in s.iter().enumerate() {
        let v = c.wrapping_sub(b'0') as u32;
        if v > 9 {
            return (res, &s[i..]);
        }
        match res.checked_mul(10).and_then(|r| r.checked_add(v as u64)) {
            Some(r) => res = r,
            None => return (0, s),
        }
    }
    (res, &s[s.len()..])
}

/// GetNextNumber: `None` = parse error (NULL); value unchanged when at end of string.
fn get_next_number<'a>(s: &'a [u8], val: &mut u64) -> Option<&'a [u8]> {
    let s = skip_spaces(s);
    if s.is_empty() {
        return Some(s);
    }
    let (v, end) = convert_string_to_u64(s);
    *val = v;
    match end.first() {
        Some(&c) if !is_space(c) => None,
        _ => Some(end),
    }
}

#[derive(Clone, Default, Debug)]
struct ExtentInfo {
    access: Vec<u8>,
    num_sectors: u64,
    ty: Vec<u8>,
    file_name: Vec<u8>,
    start_sector: u64,
}

impl ExtentInfo {
    fn is_type_zero(&self) -> bool {
        self.ty == b"ZERO"
    }
    fn is_type_flat(&self) -> bool {
        self.ty == b"FLAT" || self.ty == b"VMFS" || self.ty == b"VMFSRAW"
    }

    fn parse(s: &[u8]) -> Option<ExtentInfo> {
        let mut e = ExtentInfo::default();
        let (s, access) = get_next_word(s);
        e.access = access;
        let s = get_next_number(s, &mut e.num_sectors)?;
        let (s, ty) = get_next_word(s);
        e.ty = ty;
        if e.ty.is_empty() {
            return None;
        }
        let s = skip_spaces(s);
        if e.is_type_zero() {
            return s.is_empty().then_some(e);
        }
        if s.first() != Some(&b'"') {
            return None;
        }
        let s = &s[1..];
        let q = s.iter().position(|&c| c == b'"')?;
        e.file_name = s[..q].to_vec();
        let s = skip_spaces(&s[q + 1..]);
        if s.is_empty() {
            return Some(e);
        }
        get_next_number(s, &mut e.start_sector)?;
        Some(e)
    }
}

#[derive(Clone, Default, Debug)]
struct Descriptor {
    cid: Vec<u8>,
    parent_cid: Vec<u8>,
    create_type: Vec<u8>,
    extents: Vec<ExtentInfo>,
}

/// CDescriptor::GetUnicodeName: ConvertUTF8ToUnicode (always succeeds: invalid bytes become
/// U+EF00 + byte).
fn unicode_name(s: &[u8]) -> String {
    crate::common::utf_convert::utf8_to_unicode(s)
}

impl Descriptor {
    fn is_there_parent(&self) -> bool {
        !self.parent_cid.is_empty() && !self.parent_cid.eq_ignore_ascii_case(b"ffffffff")
    }

    fn parse(p: &[u8]) -> Option<Descriptor> {
        let mut d = Descriptor::default();
        let mut s: Vec<u8> = Vec::new();
        let mut i = 0;
        loop {
            let c = if i < p.len() {
                i += 1;
                p[i - 1]
            } else {
                0
            };
            if c == 0 || c == 0xA || c == 0xD {
                if !s.is_empty() && s[0] != b'#' {
                    if let Some((name, val)) = str_to_val_name(&s) {
                        if name.eq_ignore_ascii_case(b"CID") {
                            d.cid = val;
                        } else if name.eq_ignore_ascii_case(b"parentCID") {
                            d.parent_cid = val;
                        } else if name.eq_ignore_ascii_case(b"createType") {
                            d.create_type = val;
                        }
                    } else {
                        d.extents.push(ExtentInfo::parse(&s)?);
                    }
                }
                s.clear();
                if c == 0 {
                    return Some(d);
                }
            } else {
                s.push(c);
            }
        }
    }
}

#[derive(Default)]
struct Extent {
    is_ok: bool,
    is_arc: bool,
    need_deflate: bool,
    unsupported: bool,
    is_zero: bool,
    is_flat: bool,
    descriptor_ok: bool,
    headers_error: bool,
    cluster_bits: u32,
    zero_sector: u32,
    /// Grain tables (512 entries each); empty = absent.
    tables: Vec<Vec<u32>>,
    stream: Option<InStreamRef>,
    phy_size: u64,
    virt_size: u64,
    start_offset: u64,
    num_bytes: u64,
    flat_offset: u64,
    descriptor_buf: Vec<u8>,
    descriptor: Descriptor,
    h: Header,
}

fn s_false() -> SzError {
    SzError::NotArchive
}

fn read_exact_false(stream: &InStreamRef, pos: u64, buf: &mut [u8]) -> Result<()> {
    stream.read_exact_at(pos, buf).map_err(|e| if e.kind() == io::ErrorKind::UnexpectedEof { s_false() } else { SzError::Io(e) })
}

fn get_log(num: u64) -> i32 {
    for i in 0..64 {
        if (1u64 << i) == num {
            return i;
        }
    }
    -1
}

impl Extent {
    fn end_offset(&self) -> u64 {
        self.start_offset + self.num_bytes
    }
    fn is_vmdk(&self) -> bool {
        !self.is_zero && !self.is_flat
    }

    fn read_for_header(&mut self, stream: &InStreamRef, sector: u64, data: &mut [u8]) -> Result<()> {
        let pos = sector << 9;
        read_exact_false(stream, pos, data)?;
        let end = pos + data.len() as u64;
        if self.phy_size < end {
            self.phy_size = end;
        }
        Ok(())
    }

    /// CExtent::Open3.
    fn open3(
        &mut self,
        stream: &InStreamRef,
        cb: &dyn OpenCallback,
        num_vols: usize,
        vol_index: usize,
        complexity: &mut u64,
    ) -> Result<()> {
        let h = self.h;
        if h.descriptor_size != 0 {
            if h.descriptor_offset == 0 || h.descriptor_size > (1 << 10) {
                return Err(s_false());
            }
            let mut buf = vec![0u8; (h.descriptor_size as usize) << 9];
            self.read_for_header(stream, h.descriptor_offset, &mut buf)?;
            if h.descriptor_offset == 1 && h.is_marker() && get_u64(&buf, 0) == 0 {
                self.descriptor_buf = buf;
                return Err(s_false());
            }
            match Descriptor::parse(&buf) {
                Some(d) => {
                    self.descriptor = d;
                    self.descriptor_ok = true;
                }
                None => {
                    self.descriptor_ok = false;
                    self.headers_error = true;
                }
            }
            if self.descriptor.is_there_parent() {
                self.unsupported = true;
            }
            self.descriptor_buf = buf;
        }

        if h.gd_offset == u64::MAX {
            // Grain Dir is at end of file
            let end_pos = stream.size()?;
            if end_pos & 511 != 0 {
                return Err(s_false());
            }
            const END_SIZE: usize = 512 * 3;
            if end_pos < END_SIZE as u64 {
                return Err(s_false());
            }
            let mut buf2 = [0u8; END_SIZE];
            read_exact_false(stream, end_pos - END_SIZE as u64, &mut buf2)?;
            let h2 = Header::parse(&buf2[512..]).ok_or_else(s_false)?;
            if !self.h.is_same_image_for(&h2) {
                return Err(s_false());
            }
            self.h = h2;
            let m = Marker::parse(&buf2);
            if m.num_sectors != 1 || m.spec_size != 0 || m.ty != MARKER_FOOTER {
                return Err(s_false());
            }
            let m = Marker::parse(&buf2[1024..]);
            if m.num_sectors != 0 || m.spec_size != 0 || m.ty != MARKER_END_OF_STREAM {
                return Err(s_false());
            }
            self.phy_size = end_pos;
        }
        let h = self.h;

        let grain_size_log = get_log(h.grain_size);
        if !(3..=30 - 9).contains(&grain_size_log) {
            return Err(s_false());
        }
        if h.capacity >= 1u64 << (63 - 9) || h.over_head >= 1u64 << (63 - 9) {
            return Err(s_false());
        }
        self.is_arc = true;
        self.cluster_bits = 9 + grain_size_log as u32;
        self.virt_size = h.capacity << 9;
        self.need_deflate = h.algo >= 1;

        if if h.is_compressed() { h.algo > 1 || !h.is_marker() } else { h.algo != 0 } {
            self.unsupported = true;
            self.phy_size = 0;
            return Err(s_false());
        }
        {
            let ov = h.over_head << 9;
            if self.phy_size < ov {
                self.phy_size = ov;
            }
        }
        self.zero_sector = if h.is_zero_grain() { 1 } else { 0 };

        let gl = grain_size_log as u32;
        let num_sectors_per_gde = 1u64 << (gl + NUM_MID_BITS);
        let num_gde_entries = (h.capacity + num_sectors_per_gde - 1) >> (gl + NUM_MID_BITS);
        let mut table = Vec::new();
        if num_gde_entries != 0 {
            if h.gd_offset == 0 {
                return Err(s_false());
            }
            let num_sectors = ((num_gde_entries + ((1 << (9 - 2)) - 1)) >> (9 - 2)) as usize;
            let t1_size = num_sectors << 9;
            if ((t1_size >> 2) as u64) < num_gde_entries {
                return Err(s_false());
            }
            table = vec![0u8; t1_size];
            if h.is_marker() {
                let mut buf2 = [0u8; 512];
                if self.read_for_header(stream, h.gd_offset.wrapping_sub(1), &mut buf2).is_err() {
                    return Err(s_false());
                }
                let m = Marker::parse(&buf2);
                if m.ty != MARKER_GRAIN_DIR || m.num_sectors != num_sectors as u64 || m.spec_size != 0 {
                    return Err(s_false());
                }
            }
            self.read_for_header(stream, h.gd_offset, &mut table)?;
        }

        let cluster_size = 1u64 << self.cluster_bits;
        let complexity_start = *complexity;
        *complexity += num_gde_entries << (NUM_MID_BITS + 2);
        let vols = |v: usize| if num_vols == 1 { None } else { Some(v as u64) };
        cb.open_set_total(vols(num_vols), Some(*complexity));
        if num_vols != 1 {
            cb.open_set_completed(vols(vol_index), Some(complexity_start))?;
        }

        let mut last_sector = 0u64;
        let mut last_virt_cluster = 0u64;
        let mut num_processed_prev = 0usize;
        const NUM_SECTORS_GT: usize = 1 << (NUM_MID_BITS - 9 + 2);
        const NUM_MID_ITEMS: usize = 1 << NUM_MID_BITS;
        let mut gt_buf = vec![0u8; NUM_MID_ITEMS * 4];
        for i in 0..num_gde_entries as usize {
            let v = get_u32(&table, i * 4);
            if v == 0 || v == self.zero_sector {
                self.tables.push(Vec::new());
                continue;
            }
            if i - num_processed_prev >= 1024 {
                cb.open_set_completed(vols(vol_index), Some(complexity_start + ((i as u64) << (NUM_MID_BITS + 2))))?;
                num_processed_prev = i;
            }
            if h.is_marker() {
                let mut buf2 = [0u8; 512];
                if self.read_for_header(stream, (v as u64).wrapping_sub(1), &mut buf2).is_err() {
                    return Err(s_false());
                }
                let m = Marker::parse(&buf2);
                if m.ty != MARKER_GRAIN_TABLE || m.num_sectors != NUM_SECTORS_GT as u64 || m.spec_size != 0 {
                    return Err(s_false());
                }
            }
            self.read_for_header(stream, v as u64, &mut gt_buf)?;
            let gt: Vec<u32> = gt_buf.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c)).collect();
            for (k, &v) in gt.iter().enumerate() {
                if v == 0 || v == self.zero_sector {
                    continue;
                }
                if (v as u64) < h.over_head {
                    return Err(s_false());
                }
                if last_sector < v as u64 {
                    last_sector = v as u64;
                    if self.need_deflate {
                        last_virt_cluster = ((i as u64) << NUM_MID_BITS) + k as u64;
                    }
                }
            }
            self.tables.push(gt);
        }

        if !self.need_deflate {
            let end = (last_sector << 9) + cluster_size;
            if self.phy_size < end {
                self.phy_size = end;
            }
        } else if last_sector != 0 {
            let mut buf = [0u8; 512];
            if self.read_for_header(stream, last_sector, &mut buf).is_ok() {
                let lba = get_u64(&buf, 0);
                if lba == (last_virt_cluster << (self.cluster_bits - 9)) {
                    let data_size = get_u32(&buf, 8) as u64;
                    let data_size2 = (data_size + 12 + 511) & !511;
                    let end = (last_sector << 9) + data_size2;
                    if self.phy_size < end {
                        self.phy_size = end;
                    }
                }
            }
        }
        Ok(())
    }
}

/// Decompressed-grain cache (`_cache*` members of CHandler).
struct GrainCache {
    cluster: u64,
    extent: usize,
    data: Vec<u8>,
    compressed: Vec<u8>,
    zlib: ZlibDecoder,
}

/// The virtual disk of an opened VMDK (shared by the handler and the streams it hands out).
///
/// Error mapping of the C++ `Read`: S_FALSE (always fatal for CCopyCoder, so the item result is
/// kDataError whatever flags are set) is `Err(SzError::Data)`; a flag set together with S_OK and
/// 0 bytes read (end of a FLAT / grain file) is `Ok(0)`, which `img_extract` turns into the
/// flag's result (kUnavailable).
struct VmdkDisk {
    extents: Vec<Extent>,
    size: u64,
    flags: Arc<ImgStreamFlags>,
    cache: Mutex<GrainCache>,
}

fn s_false_io() -> io::Error {
    SzError::Data(String::new()).into()
}

impl VmdkDisk {
    /// CHandler::Read for one call.
    fn read_virt(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        if pos >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let mut size = (buf.len() as u64).min(self.size - pos) as usize;

        let extent_index = {
            let (mut left, mut right) = (0usize, self.extents.len());
            loop {
                let mid = (left + right) / 2;
                if mid == left {
                    break;
                }
                if pos < self.extents[mid].start_offset {
                    right = mid;
                } else {
                    left = mid;
                }
            }
            left
        };
        let extent = &self.extents[extent_index];
        let vir = pos - extent.start_offset;
        if vir >= extent.num_bytes {
            return Err(io::Error::other("VMDK: position outside of extent"));
        }
        size = size.min((extent.num_bytes - vir) as usize);
        if vir >= extent.virt_size {
            self.flags.set_data_error();
            return Err(s_false_io());
        }
        size = size.min((extent.virt_size - vir) as usize);

        let stream = match &extent.stream {
            Some(s) if extent.is_ok && !extent.is_zero && !extent.unsupported => s,
            _ => {
                if extent.unsupported {
                    self.flags.set_unsupported();
                    return Err(s_false_io());
                }
                if !extent.is_ok || extent.stream.is_none() {
                    self.flags.set_unavail();
                    return Err(s_false_io());
                }
                buf[..size].fill(0);
                return Ok(size);
            }
        };

        if extent.is_flat {
            let n = stream.read_at(extent.flat_offset + vir, &mut buf[..size])?;
            if n == 0 {
                self.flags.set_unavail();
            }
            return Ok(n);
        }

        let cluster_bits = extent.cluster_bits;
        let cluster = vir >> cluster_bits;
        let cluster_size = 1usize << cluster_bits;
        let low_bits = (vir as usize) & (cluster_size - 1);
        size = size.min(cluster_size - low_bits);

        let high = (cluster >> NUM_MID_BITS) as usize;
        let v = match extent.tables.get(high) {
            Some(t) if !t.is_empty() => t[(cluster as usize) & ((1 << NUM_MID_BITS) - 1)],
            _ => 0,
        };
        if v == 0 || v == extent.zero_sector {
            buf[..size].fill(0);
            return Ok(size);
        }
        let offset = (v as u64) << 9;
        if !extent.need_deflate {
            let n = stream.read_at(offset + low_bits as u64, &mut buf[..size])?;
            if n == 0 {
                self.flags.set_unavail();
            }
            return Ok(n);
        }

        let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let c = &mut *guard;
        if !(c.extent == extent_index && c.cluster == cluster) {
            const START_SIZE: usize = 1 << 9;
            if c.compressed.len() < START_SIZE {
                return Err(s_false_io());
            }
            let got = stream.read_full_at(offset, &mut c.compressed[..START_SIZE])?;
            if got != START_SIZE {
                return Err(s_false_io());
            }
            if get_u64(&c.compressed, 0) != (cluster << (cluster_bits - 9)) {
                return Err(s_false_io());
            }
            let data_size = get_u32(&c.compressed, 8);
            if data_size > (1u32 << 31) {
                return Err(s_false_io());
            }
            let mut data_size2 = data_size as usize + 12;
            if data_size2 > START_SIZE {
                data_size2 = (data_size2 + 511) & !511;
                if data_size2 > c.compressed.len() {
                    return Err(s_false_io());
                }
                let want = data_size2 - START_SIZE;
                let got = stream.read_full_at(offset + START_SIZE as u64, &mut c.compressed[START_SIZE..data_size2])?;
                if got != want {
                    return Err(s_false_io());
                }
            }
            c.cluster = u64::MAX;
            c.extent = usize::MAX;
            if c.data.len() < cluster_size {
                return Err(io::Error::other("VMDK: cache too small"));
            }
            let mut input = &c.compressed[12..12 + data_size as usize];
            let mut out = BufPtrOut { buf: &mut c.data[..cluster_size], pos: 0 };
            let res = c.zlib.decode(&mut input, &mut out, Some(cluster_size as u64), None);
            let out_pos = out.pos;
            if out_pos != cluster_size || c.zlib.in_processed() != Some(data_size as u64) {
                self.flags.set_data_error();
                return Err(s_false_io());
            }
            if let Err(e) = res {
                return Err(e.into());
            }
            c.cluster = cluster;
            c.extent = extent_index;
        }
        buf[..size].copy_from_slice(&c.data[low_bits..low_bits + size]);
        Ok(size)
    }
}

/// CBufPtrSeqOutStream: writes into a fixed buffer, silently truncating at its end.
struct BufPtrOut<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl io::Write for BufPtrOut<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = data.len().min(self.buf.len() - self.pos);
        self.buf[self.pos..self.pos + n].copy_from_slice(&data[..n]);
        self.pos += n;
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct VmdkStream(Arc<VmdkDisk>);

impl ImgRead for VmdkStream {
    fn read_img(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read_virt(pos, buf)
    }
    fn img_size(&self) -> u64 {
        self.0.size
    }
}

const ITEM_PROPS: &[PropId] = &[PropId::Size, PropId::PackSize];
const ARC_PROPS: &[PropId] = &[
    PropId::NumVolumes,
    PropId::TotalPhySize,
    PropId::Method,
    PropId::ClusterSize,
    PropId::HeadersSize,
    PropId::Id,
    PropId::Name,
    PropId::Comment,
];

const SIGNATURE_DESCRIPTOR: &[u8] = b"# Disk DescriptorFile";

/// VMDK handler (NArchive::NVmdk::CHandler).
#[derive(Default)]
pub struct VmdkHandler {
    is_arc: bool,
    unsupported: bool,
    unsupported_some: bool,
    header_error: bool,
    missing_vol: bool,
    is_multi_vol: bool,
    need_deflate: bool,
    cluster_bits_max: u32,
    phy_size: u64,
    size: u64,
    descriptor_buf: Vec<u8>,
    descriptor: Descriptor,
    missing_vol_name: String,
    img_ext: Option<&'static str>,
    flags: Arc<ImgStreamFlags>,
    disk: Option<Arc<VmdkDisk>>,
    opened: bool,
}

impl VmdkHandler {
    pub fn new() -> Self {
        Self::default()
    }

    fn extents(&self) -> &[Extent] {
        self.disk.as_ref().map(|d| d.extents.as_slice()).unwrap_or(&[])
    }

    /// CHandler::Open2.
    fn open2(&mut self, stream: InStreamRef, cb: &dyn OpenCallback) -> Result<Vec<Extent>> {
        const SECTOR_SIZE: usize = 512;
        let mut buf = [0u8; SECTOR_SIZE];
        let mut header_size = stream.read_full_at(0, &mut buf)?;
        if header_size < SIGNATURE.len() {
            return Err(s_false());
        }
        let mut extents: Vec<Extent> = Vec::new();
        if &buf[..4] != SIGNATURE {
            if header_size < SIGNATURE_DESCRIPTOR.len() || &buf[..SIGNATURE_DESCRIPTOR.len()] != SIGNATURE_DESCRIPTOR {
                return Err(s_false());
            }
            let end_pos = stream.size()?;
            if end_pos > (1 << 20) {
                return Err(s_false());
            }
            let mut d = vec![0u8; end_pos as usize];
            read_exact_false(&stream, 0, &mut d)?;
            self.descriptor = Descriptor::parse(&d).ok_or_else(s_false)?;
            self.descriptor_buf = d;
            self.is_multi_vol = true;
            self.is_arc = true;
            self.phy_size = end_pos;
            if self.descriptor.is_there_parent() {
                self.unsupported = true;
            }
            if self.descriptor.extents.len() > 1 {
                cb.open_set_total(Some(self.descriptor.extents.len() as u64), None);
            }
        }

        let mut complexity = 0u64;
        let mut stream = stream;
        loop {
            let mut e = Extent::default();
            if self.is_multi_vol {
                let extent_index = extents.len();
                if extent_index >= self.descriptor.extents.len() {
                    break;
                }
                let ei = self.descriptor.extents[extent_index].clone();
                if ei.num_sectors >= 1u64 << (62 - 9) || ei.start_sector >= 1u64 << (62 - 9) {
                    return Err(s_false());
                }
                e.num_bytes = ei.num_sectors << 9;
                e.is_zero = ei.is_type_zero();
                if extent_index != 0 {
                    e.start_offset = extents[extent_index - 1].end_offset();
                }
                if e.end_offset() < e.start_offset {
                    return Err(s_false());
                }
                e.virt_size = e.num_bytes;
                if e.is_zero {
                    e.is_ok = true;
                    extents.push(e);
                    continue;
                }
                e.is_flat = ei.is_type_flat();
                e.flat_offset = ei.start_sector << 9;
                let u = unicode_name(&ei.file_name);
                if u.is_empty() {
                    self.missing_vol = true;
                    extents.push(e);
                    continue;
                }
                let Some(next) = cb.volume_stream(&u) else {
                    if self.missing_vol_name.is_empty() {
                        self.missing_vol_name = u;
                    }
                    self.missing_vol = true;
                    extents.push(e);
                    continue;
                };
                if e.is_flat {
                    e.is_ok = true;
                    e.stream = Some(next);
                    e.phy_size = e.num_bytes;
                    extents.push(e);
                    continue;
                }
                stream = next;
                header_size = stream.read_full_at(0, &mut buf)?;
                if header_size != SECTOR_SIZE || &buf[..4] != SIGNATURE {
                    extents.push(e);
                    continue;
                }
            } else if header_size != SECTOR_SIZE {
                return Err(s_false());
            }

            let res = match Header::parse(&buf) {
                Some(h) => {
                    e.h = h;
                    let n = if self.is_multi_vol { self.descriptor.extents.len() } else { 1 };
                    e.open3(&stream, cb, n, extents.len(), &mut complexity)
                }
                None => Err(s_false()),
            };
            if !self.is_multi_vol {
                self.is_arc = e.is_arc;
                self.phy_size = e.phy_size;
                self.unsupported = e.unsupported;
            }
            if e.unsupported {
                self.unsupported_some = true;
            }
            if e.headers_error {
                self.header_error = true;
            }
            if let Err(err) = res {
                if !matches!(err, SzError::NotArchive) {
                    return Err(err);
                }
                if !self.is_multi_vol {
                    return Err(err);
                }
                extents.push(e);
                continue;
            }
            e.stream = Some(stream.clone());
            e.is_ok = true;
            if !self.is_multi_vol {
                e.num_bytes = e.virt_size;
                extents.push(e);
                break;
            }
            if e.num_bytes != e.virt_size {
                self.header_error = true;
            }
            extents.push(e);
        }

        if let Some(last) = extents.last() {
            self.size = last.end_offset();
        }
        self.need_deflate = false;
        self.cluster_bits_max = 0;
        let mut num_unsupported = 0;
        for e in &extents {
            if e.unsupported {
                num_unsupported += 1;
            }
            if !e.is_ok {
                continue;
            }
            if e.is_vmdk() {
                if e.need_deflate {
                    self.need_deflate = true;
                }
                self.cluster_bits_max = self.cluster_bits_max.max(e.cluster_bits);
            }
        }
        if num_unsupported != 0 && num_unsupported == extents.len() {
            self.unsupported = true;
        }
        Ok(extents)
    }

    /// GetStream(0): `None` = S_FALSE (unsupported).
    fn get_stream(&self) -> Option<InStreamRef> {
        if self.unsupported {
            return None;
        }
        let disk = self.disk.as_ref()?;
        {
            let mut c = disk.cache.lock().unwrap_or_else(|e| e.into_inner());
            c.cluster = u64::MAX;
            c.extent = usize::MAX;
        }
        Some(Arc::new(ImgStream(VmdkStream(disk.clone()))))
    }

    fn single_extent(&self) -> Option<&Extent> {
        let ex = self.extents();
        (!self.is_multi_vol && ex.len() == 1).then(|| &ex[0])
    }

    fn desc(&self) -> Option<&Descriptor> {
        if self.is_multi_vol { Some(&self.descriptor) } else { self.single_extent().map(|e| &e.descriptor) }
    }
}

impl InArchive for VmdkHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        let extents = match self.open2(stream, cb) {
            Ok(e) => e,
            Err(e) => {
                // CloseAtError
                self.disk = None;
                return Err(e);
            }
        };
        let cluster_size = if self.need_deflate { 1usize << self.cluster_bits_max } else { 0 };
        self.disk = Some(Arc::new(VmdkDisk {
            extents,
            size: self.size,
            flags: self.flags.clone(),
            cache: Mutex::new(GrainCache {
                cluster: u64::MAX,
                extent: usize::MAX,
                data: vec![0u8; cluster_size],
                compressed: vec![0u8; cluster_size * 2],
                zlib: ZlibDecoder::new(),
            }),
        }));
        self.opened = true;
        if let Some(s) = self.get_stream() {
            self.img_ext = get_img_ext(s.as_ref());
        }
        Ok(())
    }

    fn close(&mut self) {
        *self = VmdkHandler { flags: self.flags.clone(), ..Default::default() };
        self.flags.clear();
    }

    fn num_items(&self) -> u32 {
        if self.opened { 1 } else { 0 }
    }

    fn item_property(&self, _index: u32, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::Size => PropValue::U64(self.size),
            PropId::PackSize => {
                let mut pack = 0u64;
                for e in self.extents() {
                    if !e.is_ok {
                        continue;
                    }
                    if e.is_vmdk() && !self.is_multi_vol {
                        let ov = e.h.over_head << 9;
                        if e.phy_size >= ov {
                            pack += e.phy_size - ov;
                        }
                    } else {
                        pack += e.phy_size;
                    }
                }
                PropValue::U64(pack)
            }
            PropId::Extension => PropValue::Str(self.img_ext.unwrap_or("img").to_string()),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        let e = self.single_extent();
        let desc = self.desc();
        Ok(match prop {
            PropId::MainSubfile => PropValue::U32(0),
            PropId::PhySize if self.phy_size != 0 => PropValue::U64(self.phy_size),
            PropId::TotalPhySize => {
                let mut sum = self.phy_size;
                if self.is_multi_vol {
                    sum += self.extents().iter().map(|e| e.phy_size).sum::<u64>();
                }
                PropValue::U64(sum)
            }
            PropId::ClusterSize => PropValue::U32(1u32 << self.cluster_bits_max),
            PropId::HeadersSize => match e {
                Some(e) => PropValue::U64(e.h.over_head << 9),
                None => PropValue::Empty,
            },
            PropId::Method => {
                let mut s = String::new();
                if let Some(d) = desc
                    && !d.create_type.is_empty()
                {
                    // AString assigned to the PROPVARIANT: bytes map 1:1 to code points
                    s = crate::common::utf_convert::ascii_to_unicode(&d.create_type);
                }
                let mut zlib = false;
                let mut marker = false;
                let mut algo: i32 = -1;
                for ex in self.extents() {
                    if !ex.is_ok || !ex.is_vmdk() {
                        continue;
                    }
                    let h = &ex.h;
                    if h.algo != 0 {
                        if h.algo == 1 {
                            zlib = true;
                        } else if algo != h.algo as i32 {
                            if !s.is_empty() {
                                s.push(' ');
                            }
                            s.push_str(&h.algo.to_string());
                            algo = h.algo as i32;
                        }
                    }
                    if h.is_marker() {
                        marker = true;
                    }
                }
                let add_opt_spaced = |s: &mut String, t: &str| {
                    if !s.is_empty() {
                        s.push(' ');
                    }
                    s.push_str(t);
                };
                if zlib {
                    add_opt_spaced(&mut s, "zlib");
                }
                if marker {
                    add_opt_spaced(&mut s, "Marker");
                }
                if s.is_empty() { PropValue::Empty } else { PropValue::Str(s) }
            }
            PropId::Comment => match e {
                Some(e) if !e.descriptor_buf.is_empty() => {
                    let n = e.descriptor_buf.iter().position(|&b| b == 0).unwrap_or(e.descriptor_buf.len());
                    if n != 0 && n <= (1 << 16) {
                        PropValue::Str(crate::common::utf_convert::ascii_to_unicode(&e.descriptor_buf[..n]))
                    } else {
                        PropValue::Empty
                    }
                }
                _ => PropValue::Empty,
            },
            PropId::Id => match desc {
                Some(d) if !d.cid.is_empty() => PropValue::Str(crate::common::utf_convert::ascii_to_unicode(&d.cid)),
                _ => PropValue::Empty,
            },
            PropId::Name => match desc {
                Some(d) if !self.is_multi_vol && d.extents.len() == 1 && !d.extents[0].file_name.is_empty() => {
                    let u = unicode_name(&d.extents[0].file_name);
                    if u.is_empty() { PropValue::Empty } else { PropValue::Str(u) }
                }
                _ => PropValue::Empty,
            },
            PropId::NumVolumes if self.is_multi_vol => PropValue::U32(self.extents().len() as u32),
            PropId::Error if self.missing_vol || !self.missing_vol_name.is_empty() => {
                PropValue::Str(format!("Missing volume : {}", self.missing_vol_name))
            }
            PropId::ErrorFlags => {
                let mut v = 0u32;
                if !self.is_arc {
                    v |= error_flags::IS_NOT_ARC;
                }
                if self.unsupported || self.unsupported_some {
                    v |= error_flags::UNSUPPORTED_METHOD;
                }
                if self.header_error {
                    v |= error_flags::HEADERS_ERROR;
                }
                if v != 0 { PropValue::U32(v) } else { PropValue::Empty }
            }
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
        let s = self.get_stream();
        img_extract(Ok(s), self.size, &self.flags, indices, test, cb)
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        if index != 0 {
            return Ok(None);
        }
        Ok(self.get_stream())
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(VmdkHandler::new())
}

/// REGISTER_ARC_I("VMDK", "vmdk", NULL, 0xC8, k_Signature, 0, 0, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "VMDK",
        ext: "vmdk",
        add_ext: "",
        id: 0xC8,
        signatures: &[SIGNATURE],
        signature_offset: 0,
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
    fn descriptor_parse() {
        let d = b"# Disk DescriptorFile\nversion=1\nCID=12345678\nparentCID=ffffffff\ncreateType=\"monolithicSparse\"\n\n# Extent description\nRW 4096 SPARSE \"a.vmdk\"\nRW 100 FLAT \"b.bin\" 7\nRDONLY 8 ZERO\n";
        let p = Descriptor::parse(d).unwrap();
        assert_eq!(p.cid, b"12345678");
        assert!(!p.is_there_parent());
        assert_eq!(p.create_type, b"\"monolithicSparse\"");
        assert_eq!(p.extents.len(), 3);
        assert_eq!(p.extents[1].start_sector, 7);
        assert_eq!(p.extents[1].file_name, b"b.bin");
        assert!(p.extents[2].is_type_zero());
        assert!(Descriptor::parse(b"RW x SPARSE \"a\"\n").is_none());
    }
}
