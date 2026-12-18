//! Port of 7z2606-src/CPP/7zip/Archive/QcowHandler.cpp (QEMU QCOW v1/v2/v3 disk images).
//!
//! VA to PA maps:
//!   high bits (L1) : index in L1 (`dir`): `dir[high]` points to a table.
//!   mid bits  (L2) : `num_mid_bits`: index in table, table[index] points to the cluster start.
//!   low bits       : `cluster_bits`: offset inside cluster.

use crate::mbr::handler_cont::{ImgRead, ImgStream, ImgStreamFlags, get_img_ext, img_extract};
use std::io;
use std::sync::{Arc, Mutex};
use sz_core::util::{get_be32, get_be64};
use sz_core::{
    ArcInfo, Decoder, ExtractCallback, InArchive, InStreamRef, OpenCallback, PropId, PropValue, Result, SzError, error::error_flags,
};
use sz_deflate::DeflateDecoder;

/// k_Signature.
pub const SIGNATURE: [u8; 7] = [b'Q', b'F', b'I', 0xFB, 0, 0, 0];

const EMPTY_DIR_ITEM: u32 = u32::MAX;

const INCOMPAT_FLAGS: [(u32, &str); 5] = [(0, "Dirty"), (1, "Corrupt"), (2, "External_Data_File"), (3, "Compression"), (4, "Extended_L2")];

/// FlagsToString(CUInt32PCharPair...).
fn flags_to_string(pairs: &[(u32, &str)], mut flags: u32) -> String {
    let mut s = String::new();
    for &(bit, name) in pairs {
        let flag = 1u32 << bit;
        if flags & flag != 0 && !name.is_empty() {
            if !s.is_empty() {
                s.push(' ');
            }
            s.push_str(name);
        }
        flags &= !flag;
    }
    if flags != 0 {
        if !s.is_empty() {
            s.push(' ');
        }
        s.push_str(&format!("0x{flags:X}"));
    }
    s
}

/// Decompression state (`_cache`, `_cacheCompressed`, `_cacheCluster`, `_comprPos`, `_comprSize`,
/// the Deflate decoder).
struct Cache {
    cluster: u64,
    data: Vec<u8>,
    compressed: Vec<u8>,
    compr_pos: u64,
    compr_size: usize,
    decoder: DeflateDecoder,
}

/// The virtual disk reader (CHandler::Read).
struct QcowImage {
    stream: InStreamRef,
    size: u64,
    version: u32,
    cluster_bits: u32,
    num_mid_bits: u32,
    compressed_flag: u64,
    dir: Vec<u32>,
    table: Vec<u8>,
    cache: Option<Mutex<Cache>>,
}

fn data_err() -> io::Error {
    SzError::Data(String::new()).into()
}

impl QcowImage {
    /// Returns the L2 entry for `cluster`, or 0 when unmapped.
    #[inline]
    fn entry(&self, cluster: u64) -> u64 {
        let high = cluster >> self.num_mid_bits;
        if let Some(&tabl) = self.dir.get(high as usize)
            && tabl != EMPTY_DIR_ITEM
        {
            let mid = (cluster as usize) & ((1usize << self.num_mid_bits) - 1);
            let off = (((tabl as usize) << self.num_mid_bits) + mid) << 3;
            return get_be64(&self.table, off);
        }
        0
    }

    /// Decodes compressed cluster `cluster` (entry `v`) into `c.data`.
    fn decode_cluster(&self, c: &mut Cache, cluster: u64, v: u64) -> io::Result<()> {
        if self.version <= 1 {
            return Err(SzError::Other("QCOW v1 compressed cluster".into()).into());
        }
        let cluster_size = 1usize << self.cluster_bits;
        let num_offset_bits = 62 - (self.cluster_bits - 8);
        let offset = v & ((1u64 << 62) - 1);
        let data_size = (((offset >> num_offset_bits) as usize) + 1) << 9;
        let mut sector_offset = offset & ((1u64 << num_offset_bits) - (1 << 9));
        let offset2_in_cache = sector_offset.wrapping_sub(c.compr_pos);

        // _comprPos is aligned for 512 bytes: reuse previously read compressed data.
        if sector_offset >= c.compr_pos && offset2_in_cache < c.compr_size as u64 {
            if offset2_in_cache != 0 {
                let d = offset2_in_cache as usize;
                c.compr_size -= d;
                c.compressed.copy_within(d..d + c.compr_size, 0);
                c.compr_pos = sector_offset;
            }
            sector_offset += c.compr_size as u64;
        } else {
            c.compr_pos = sector_offset;
            c.compr_size = 0;
        }

        if data_size > c.compr_size {
            if c.compressed.len() < data_size {
                return Err(SzError::Other("QCOW compressed size".into()).into());
            }
            let need = data_size - c.compr_size;
            let start = c.compr_size;
            let got = self.stream.read_full_at(sector_offset, &mut c.compressed[start..start + need])?;
            if got != need {
                // E_FAIL in 7-Zip.
                return Err(SzError::Other("QCOW: unexpected end of compressed cluster".into()).into());
            }
            c.compr_size += got;
        }

        let offset_in_sector = (offset as usize) & 511;
        c.cluster = u64::MAX;
        if c.data.len() < cluster_size {
            return Err(SzError::Other("QCOW cache".into()).into());
        }
        let Cache { data, compressed, decoder, .. } = c;
        let mut input: &[u8] = &compressed[offset_in_sector..data_size];
        let mut out = io::Cursor::new(&mut data[..cluster_size]);
        decoder.set_need_finish_input(true);
        let res = decoder.decode(&mut input, &mut out, Some(cluster_size as u64), None);
        match res {
            Ok(()) => {
                if !decoder.is_finished() || out.position() as usize != cluster_size {
                    return Err(data_err());
                }
            }
            Err(e) => return Err(e.into()),
        }
        c.cluster = cluster;
        Ok(())
    }
}

impl ImgRead for QcowImage {
    fn read_img(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        let cluster_size = 1usize << self.cluster_bits;
        let cluster = pos >> self.cluster_bits;
        let low_bits = (pos as usize) & (cluster_size - 1);
        let size = buf.len().min(cluster_size - low_bits);
        let buf = &mut buf[..size];

        let mut v = self.entry(cluster);
        if v != 0 {
            if v & self.compressed_flag != 0 {
                let Some(cache) = &self.cache else {
                    return Err(SzError::Other("QCOW: no decoder".into()).into());
                };
                let mut c = cache.lock().unwrap_or_else(|e| e.into_inner());
                if c.cluster != cluster {
                    self.decode_cluster(&mut c, cluster, v)?;
                }
                buf.copy_from_slice(&c.data[low_bits..low_bits + size]);
                return Ok(size);
            }
            // version 3 supports zero clusters
            if (v as u32) & 511 != 1 {
                v &= self.compressed_flag - 1;
                v += low_bits as u64;
                return self.stream.read_at(v, buf);
            }
        }
        buf.fill(0);
        Ok(size)
    }
    fn img_size(&self) -> u64 {
        self.size
    }
}

const ITEM_PROPS: &[PropId] = &[PropId::Size, PropId::PackSize];
const ARC_PROPS: &[PropId] =
    &[PropId::ClusterSize, PropId::SectorSize, PropId::HeadersSize, PropId::UnpackVer, PropId::Method, PropId::Characts];

/// NArchive::NQcow::CHandler.
#[derive(Default)]
pub struct QcowHandler {
    img: Option<Arc<ImgStream<QcowImage>>>,
    cluster_bits: u32,
    num_mid_bits: u32,
    headers_size: u64,
    need_compression: bool,
    is_arc: bool,
    unsupported: bool,
    compression_type: u8,
    phy_size: u64,
    size: u64,
    version: u32,
    crypt_method: u32,
    incompat_flags: u64,
    img_ext: Option<&'static str>,
    flags: Arc<ImgStreamFlags>,
}

impl QcowHandler {
    pub fn new() -> Self {
        Self::default()
    }

    fn open2(&mut self, stream: &InStreamRef, cb: &dyn OpenCallback) -> Result<()> {
        let mut buf = [0u8; 0x70];
        stream.read_exact_at(0, &mut buf).map_err(|_| SzError::NotArchive)?;
        if get_be32(&buf, 0) != 0x5146_49fb {
            return Err(SzError::NotArchive);
        }
        self.version = get_be32(&buf, 4);
        if self.version < 1 || self.version > 3 {
            return Err(SzError::NotArchive);
        }
        const UNCOMPRESSED_SIZE_MAX: u64 = 1 << 60;
        const COMPRESSED_SIZE_MAX: u64 = 1 << 60;

        self.size = get_be64(&buf, 0x18);
        if self.size > UNCOMPRESSED_SIZE_MAX {
            return Err(SzError::NotArchive);
        }
        let l1_size: usize;
        let mut header_size: u32;

        if self.version == 1 {
            self.cluster_bits = buf[0x20] as u32;
            self.num_mid_bits = buf[0x21] as u32;
            if !(9..=30).contains(&self.cluster_bits) {
                return Err(SzError::NotArchive);
            }
            if !(1..=28).contains(&self.num_mid_bits) {
                return Err(SzError::NotArchive);
            }
            self.crypt_method = get_be32(&buf, 0x24);
            let num_bits2 = self.cluster_bits + self.num_mid_bits;
            let l1_size64 = (self.size + ((1u64 << num_bits2) - 1)) >> num_bits2;
            if l1_size64 > (1u64 << 31) {
                return Err(SzError::NotArchive);
            }
            l1_size = l1_size64 as usize;
            header_size = 0x30;
        } else {
            self.cluster_bits = get_be32(&buf, 0x14);
            if !(9..=30).contains(&self.cluster_bits) {
                return Err(SzError::NotArchive);
            }
            self.num_mid_bits = self.cluster_bits - 3;
            self.crypt_method = get_be32(&buf, 0x20);
            l1_size = get_be32(&buf, 0x24) as usize;
            header_size = 0x48;
            if self.version >= 3 {
                self.incompat_flags = get_be64(&buf, 0x48);
                header_size = 0x68;
                let header_size2 = get_be32(&buf, 0x64);
                if header_size2 > (1 << 30) {
                    return Err(SzError::NotArchive);
                }
                if header_size < header_size2 {
                    header_size = header_size2;
                }
                if header_size2 > 0x68 {
                    self.compression_type = buf[0x68];
                }
            }
            let ref_offset = get_be64(&buf, 0x30);
            let ref_clusters = get_be32(&buf, 0x38);
            if ref_clusters != 0 {
                if ref_offset > COMPRESSED_SIZE_MAX {
                    return Err(SzError::NotArchive);
                }
                let num_bytes = (ref_clusters as u64) << self.cluster_bits;
                let end = ref_offset + num_bytes;
                if end > COMPRESSED_SIZE_MAX {
                    return Err(SzError::NotArchive);
                }
                self.phy_size = self.phy_size.max(end);
            }
        }

        let l1_offset = get_be64(&buf, 0x28);
        if l1_offset < header_size as u64 || l1_offset > COMPRESSED_SIZE_MAX {
            return Err(SzError::NotArchive);
        }
        self.phy_size = self.phy_size.max(header_size as u64);

        // 32 MiB limit for L1 size, as QEMU's QCOW_MAX_L1_SIZE.
        if l1_size > (1 << 22) {
            return Err(SzError::NotArchive);
        }

        self.is_arc = true;
        {
            let back_offset = get_be64(&buf, 8);
            if back_offset != 0 {
                self.unsupported = true;
                return Err(SzError::NotArchive);
            }
        }

        let file_size = stream.size()?;
        let cluster_size = 1usize << self.cluster_bits;
        let t1_size_bytes = l1_size << 3;
        {
            let end = l1_offset + t1_size_bytes as u64;
            if end > COMPRESSED_SIZE_MAX {
                return Err(SzError::NotArchive);
            }
            self.phy_size = self.phy_size.max(end);
            if end > file_size {
                return Err(SzError::NotArchive);
            }
            if self.phy_size < file_size {
                let end2 = (end + 511) & !511u64;
                if end2 == file_size {
                    self.phy_size = end2;
                }
            }
        }
        let mut l1 = vec![0u8; t1_size_bytes];
        stream.read_exact_at(l1_offset, &mut l1).map_err(|_| SzError::NotArchive)?;

        let compressed_flag: u64 = if self.version <= 1 { 1 << 63 } else { 1 << 62 };
        let offset_mask = compressed_flag - 1;
        let mid_size = 1usize << (self.num_mid_bits + 3);
        let mut num_tables = 0usize;

        for i in 0..l1_size {
            let v = get_be64(&l1, i * 8) & offset_mask;
            if v == 0 {
                continue;
            }
            num_tables += 1;
            let end = v + mid_size as u64;
            if end > COMPRESSED_SIZE_MAX {
                return Err(SzError::NotArchive);
            }
            self.phy_size = self.phy_size.max(end);
            if end > file_size {
                return Err(SzError::NotArchive);
            }
        }

        let mut table = Vec::new();
        if num_tables != 0 {
            let size = num_tables.checked_mul(mid_size).ok_or(SzError::OutOfMemory)?;
            table.try_reserve_exact(size).map_err(|_| SzError::OutOfMemory)?;
            table.resize(size, 0);
            cb.open_set_total(None, Some(size as u64));
        }

        let mut dir = vec![EMPTY_DIR_ITEM; l1_size];
        let mut cur_table = 0u32;
        for (i, d) in dir.iter_mut().enumerate() {
            let v = get_be64(&l1, i * 8) & offset_mask;
            if v == 0 {
                continue;
            }
            *d = cur_table;
            let table_offset = (cur_table as usize) << (self.num_mid_bits + 3);
            cur_table += 1;
            if table_offset & 0xFFFFF == 0 {
                cb.open_set_completed(None, Some(table_offset as u64))?;
            }
            let buf2 = &mut table[table_offset..table_offset + mid_size];
            stream.read_exact_at(v, buf2).map_err(|_| SzError::NotArchive)?;

            for k in (0..mid_size).step_by(8) {
                let v = get_be64(buf2, k);
                if v == 0 {
                    continue;
                }
                let mut offset = v & offset_mask;
                let mut data_size = cluster_size as u64;
                if v & compressed_flag != 0 {
                    if self.version <= 1 {
                        let num_offset_bits = 63 - self.cluster_bits;
                        offset &= (1u64 << num_offset_bits) - 1;
                        data_size = 0; // as in 7-Zip
                    } else {
                        let num_offset_bits = 62 - (self.cluster_bits - 8);
                        data_size = ((offset >> num_offset_bits) + 1) << 9;
                        offset &= (1u64 << num_offset_bits) - (1 << 9);
                    }
                    self.need_compression = true;
                } else {
                    let low = (v as u32) & 511;
                    if low != 0 && (self.version < 3 || low != 1) {
                        // version 3 supports zero clusters
                        self.unsupported = true;
                        return Err(SzError::NotArchive);
                    }
                }
                self.phy_size = self.phy_size.max(offset + data_size);
            }
        }
        if cur_table as usize != num_tables {
            return Err(SzError::Other("QCOW table count".into()));
        }

        if self.crypt_method != 0 {
            self.unsupported = true;
        }
        if self.need_compression && self.version <= 1 {
            self.unsupported = true;
        }
        if self.compression_type != 0 {
            self.unsupported = true;
        }
        self.headers_size = table.len() as u64 + dir.len() as u64 * 8;

        let cache = (self.need_compression && self.version > 1 && self.compression_type == 0).then(|| {
            Mutex::new(Cache {
                cluster: u64::MAX,
                data: vec![0u8; cluster_size],
                compressed: vec![0u8; cluster_size * 2],
                compr_pos: 0,
                compr_size: 0,
                decoder: DeflateDecoder::new(false),
            })
        });
        self.img = Some(Arc::new(ImgStream(QcowImage {
            stream: stream.clone(),
            size: self.size,
            version: self.version,
            cluster_bits: self.cluster_bits,
            num_mid_bits: self.num_mid_bits,
            compressed_flag,
            dir,
            table,
            cache,
        })));
        Ok(())
    }

    /// GetStream: `None` = S_FALSE.
    fn get_stream(&self) -> Option<InStreamRef> {
        if self.unsupported {
            return None;
        }
        if self.need_compression && (self.version <= 1 || self.compression_type != 0) {
            return None;
        }
        self.img.clone().map(|s| s as InStreamRef)
    }
}

impl InArchive for QcowHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        match self.open2(&stream, cb) {
            Ok(()) => {
                if let Some(s) = self.get_stream() {
                    self.img_ext = get_img_ext(s.as_ref());
                }
                Ok(())
            }
            Err(e) => {
                self.close();
                Err(e)
            }
        }
    }

    fn close(&mut self) {
        let flags = self.flags.clone();
        *self = Self { flags, ..Default::default() };
        self.flags.clear();
    }

    fn num_items(&self) -> u32 {
        1
    }

    fn item_property(&self, _index: u32, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::Size => PropValue::U64(self.size),
            PropId::PackSize => PropValue::U64(self.phy_size),
            PropId::Extension => PropValue::Str(self.img_ext.unwrap_or("img").to_string()),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::MainSubfile => PropValue::U32(0),
            PropId::ClusterSize => PropValue::U32(1u32 << self.cluster_bits),
            PropId::SectorSize => PropValue::U32(1u32 << (self.num_mid_bits + 3)),
            PropId::HeadersSize => PropValue::U64(self.headers_size),
            PropId::PhySize if self.phy_size != 0 => PropValue::U64(self.phy_size),
            PropId::UnpackVer => PropValue::U32(self.version),
            PropId::Characts if self.incompat_flags != 0 => {
                PropValue::Str(format!("incompatible: {}", flags_to_string(&INCOMPAT_FLAGS, self.incompat_flags as u32)))
            }
            PropId::Method => {
                let mut s = String::new();
                if self.compression_type != 0 {
                    if self.compression_type == 1 {
                        s.push_str("ZSTD");
                    } else {
                        s.push_str(&format!("Compression:{}", self.compression_type));
                    }
                } else if self.need_compression {
                    s.push_str("Deflate");
                }
                if self.crypt_method != 0 {
                    if !s.is_empty() {
                        s.push(' ');
                    }
                    if self.crypt_method == 1 {
                        s.push_str("AES");
                    }
                    // (as in 7-Zip: the `if` chain prints "AESEncryption:1" for AES)
                    if self.crypt_method == 2 {
                        s.push_str("LUKS");
                    } else {
                        s.push_str(&format!("Encryption:{}", self.crypt_method));
                    }
                }
                if s.is_empty() { PropValue::Empty } else { PropValue::Str(s) }
            }
            PropId::ErrorFlags => {
                let mut v = 0;
                if !self.is_arc {
                    v |= error_flags::IS_NOT_ARC;
                }
                if self.unsupported {
                    v |= error_flags::UNSUPPORTED_METHOD;
                }
                if self.img.is_none() && v == 0 {
                    v = error_flags::HEADERS_ERROR;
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
        img_extract(Ok(self.get_stream()), self.size, &self.flags, indices, test, cb)
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        if index != 0 {
            return Ok(None);
        }
        Ok(self.get_stream())
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(QcowHandler::new())
}

/// REGISTER_ARC_I("QCOW", "qcow qcow2 qcow2c", NULL, 0xCA, k_Signature, 0, 0, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "QCOW",
        ext: "qcow qcow2 qcow2c",
        add_ext: "",
        id: 0xCA,
        signatures: &[&SIGNATURE],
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
    fn incompat_flags() {
        assert_eq!(flags_to_string(&INCOMPAT_FLAGS, 0b11), "Dirty Corrupt");
        assert_eq!(flags_to_string(&INCOMPAT_FLAGS, 0x101), "Dirty 0x100");
    }
}
