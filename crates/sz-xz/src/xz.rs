//! Port of 7z2606-src/C/Xz.h, C/Xz.c (xz format constants, varints, checks, block headers) and
//! the method-name helpers of CPP/7zip/Archive/XzHandler.cpp (`AddMethodString`, `AddCheckString`).

use sz_hash::{crc32_update, crc64_update, Sha256};

pub const XZ_ID_SUBBLOCK: u64 = 1;
pub const XZ_ID_DELTA: u64 = 3;
pub const XZ_ID_X86: u64 = 4;
pub const XZ_ID_PPC: u64 = 5;
pub const XZ_ID_IA64: u64 = 6;
pub const XZ_ID_ARM: u64 = 7;
pub const XZ_ID_ARMT: u64 = 8;
pub const XZ_ID_SPARC: u64 = 9;
pub const XZ_ID_ARM64: u64 = 0xa;
pub const XZ_ID_RISCV: u64 = 0xb;
pub const XZ_ID_LZMA2: u64 = 0x21;

/// `XZ_IS_SUPPORTED_FILTER_ID`
#[inline]
pub fn is_supported_filter_id(id: u64) -> bool {
    (XZ_ID_DELTA..=XZ_ID_RISCV).contains(&id)
}

pub const XZ_BLOCK_HEADER_SIZE_MAX: usize = 1024;
pub const XZ_NUM_FILTERS_MAX: usize = 4;
pub const XZ_BF_NUM_FILTERS_MASK: u8 = 3;
pub const XZ_BF_PACK_SIZE: u8 = 1 << 6;
pub const XZ_BF_UNPACK_SIZE: u8 = 1 << 7;
pub const XZ_FILTER_PROPS_SIZE_MAX: usize = 20;

pub const XZ_SIG_SIZE: usize = 6;
pub const XZ_SIG: [u8; XZ_SIG_SIZE] = [0xFD, b'7', b'z', b'X', b'Z', 0];
pub const XZ_FOOTER_SIG_SIZE: usize = 2;
pub const XZ_FOOTER_SIG_0: u8 = b'Y';
pub const XZ_FOOTER_SIG_1: u8 = b'Z';
pub const XZ_STREAM_FLAGS_SIZE: usize = 2;
pub const XZ_STREAM_CRC_SIZE: usize = 4;
pub const XZ_STREAM_HEADER_SIZE: usize = XZ_SIG_SIZE + XZ_STREAM_FLAGS_SIZE + XZ_STREAM_CRC_SIZE;
pub const XZ_STREAM_FOOTER_SIZE: usize = XZ_FOOTER_SIG_SIZE + XZ_STREAM_FLAGS_SIZE + XZ_STREAM_CRC_SIZE + 4;

pub const XZ_CHECK_MASK: u16 = 0xF;
pub const XZ_CHECK_NO: u32 = 0;
pub const XZ_CHECK_CRC32: u32 = 1;
pub const XZ_CHECK_CRC64: u32 = 4;
pub const XZ_CHECK_SHA256: u32 = 10;

/// `XZ_SIZE_OVERFLOW`
pub const XZ_SIZE_OVERFLOW: u64 = u64::MAX;

/// `CXzStreamFlags`
pub type XzStreamFlags = u16;

/// `XzFlags_IsSupported`
#[inline]
pub fn xz_flags_is_supported(f: XzStreamFlags) -> bool {
    f <= XZ_CHECK_MASK
}
/// `XzFlags_GetCheckType`
#[inline]
pub fn xz_flags_check_type(f: XzStreamFlags) -> u32 {
    (f & XZ_CHECK_MASK) as u32
}
/// `XzFlags_GetCheckSize`
#[inline]
pub fn xz_flags_check_size(f: XzStreamFlags) -> usize {
    let t = xz_flags_check_type(f);
    if t == 0 { 0 } else { 4usize << ((t - 1) / 3) }
}

/// `Xz_ReadVarInt`: returns the number of bytes read, or 0 on error.
pub fn xz_read_var_int(p: &[u8], value: &mut u64) -> usize {
    *value = 0;
    let limit = p.len().min(9);
    let mut i = 0;
    while i < limit {
        let b = p[i];
        *value |= ((b & 0x7F) as u64) << (7 * i);
        i += 1;
        if b & 0x80 == 0 {
            return if b == 0 && i != 1 { 0 } else { i };
        }
    }
    0
}

/// `Xz_WriteVarInt`: returns the number of bytes written (<= 10).
pub fn xz_write_var_int(buf: &mut [u8], mut v: u64) -> usize {
    let mut i = 0;
    loop {
        buf[i] = ((v & 0x7F) | 0x80) as u8;
        i += 1;
        v >>= 7;
        if v == 0 {
            break;
        }
    }
    buf[i - 1] &= 0x7F;
    i
}

/// `CXzCheck`
#[derive(Clone)]
pub struct XzCheck {
    mode: u32,
    crc: u32,
    crc64: u64,
    sha: Option<Box<Sha256>>,
}

impl XzCheck {
    /// `XzCheck_Init`
    pub fn new(mode: u32) -> Self {
        let mut c = XzCheck { mode: 0, crc: 0, crc64: 0, sha: None };
        c.init(mode);
        c
    }
    pub fn init(&mut self, mode: u32) {
        self.mode = mode;
        match mode {
            XZ_CHECK_CRC32 => self.crc = 0,
            XZ_CHECK_CRC64 => self.crc64 = 0,
            XZ_CHECK_SHA256 => match &mut self.sha {
                Some(s) => s.reset(),
                None => self.sha = Some(Box::new(Sha256::new())),
            },
            _ => {}
        }
    }
    /// `XzCheck_Update`
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        match self.mode {
            XZ_CHECK_CRC32 => self.crc = crc32_update(self.crc, data),
            XZ_CHECK_CRC64 => self.crc64 = crc64_update(self.crc64, data),
            XZ_CHECK_SHA256 => self.sha.as_mut().unwrap().update(data),
            _ => {}
        }
    }
    /// `XzCheck_Final`: writes the digest; returns its size (0 if no check / unknown type).
    pub fn finalize(&mut self, digest: &mut [u8; 64]) -> usize {
        match self.mode {
            XZ_CHECK_CRC32 => {
                digest[..4].copy_from_slice(&self.crc.to_le_bytes());
                4
            }
            XZ_CHECK_CRC64 => {
                digest[..8].copy_from_slice(&self.crc64.to_le_bytes());
                8
            }
            XZ_CHECK_SHA256 => {
                let d = self.sha.as_mut().unwrap().finalize_reset();
                digest[..32].copy_from_slice(&d);
                32
            }
            _ => 0,
        }
    }
}

/// `CXzFilter`
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XzFilter {
    pub id: u64,
    pub props_size: u32,
    pub props: [u8; XZ_FILTER_PROPS_SIZE_MAX],
}

impl XzFilter {
    pub fn props(&self) -> &[u8] {
        &self.props[..self.props_size as usize]
    }
}

/// Errors of the C xz code (SZ_ERROR_*).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XzError {
    /// SZ_ERROR_DATA
    Data,
    /// SZ_ERROR_MEM
    Mem,
    /// SZ_ERROR_CRC
    Crc,
    /// SZ_ERROR_UNSUPPORTED
    Unsupported,
    /// SZ_ERROR_ARCHIVE (headers error)
    Archive,
    /// SZ_ERROR_NO_ARCHIVE
    NoArchive,
    /// SZ_ERROR_INPUT_EOF
    InputEof,
    /// SZ_ERROR_FAIL
    Fail,
}

pub type SRes = Result<(), XzError>;

impl From<XzError> for sz_core::SzError {
    fn from(e: XzError) -> Self {
        use sz_core::SzError;
        match e {
            XzError::Data => SzError::Data(String::new()),
            XzError::Mem => SzError::OutOfMemory,
            XzError::Crc => SzError::Crc,
            XzError::Unsupported => SzError::Unsupported("xz: unsupported method or properties".into()),
            XzError::Archive => SzError::Headers(String::new()),
            XzError::NoArchive => SzError::NotArchive,
            XzError::InputEof => SzError::UnexpectedEnd,
            XzError::Fail => SzError::Other("xz decoder internal failure".into()),
        }
    }
}

/// `CXzBlock`
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XzBlock {
    pub pack_size: u64,
    pub unpack_size: u64,
    pub flags: u8,
    pub filters: [XzFilter; XZ_NUM_FILTERS_MAX],
}

impl XzBlock {
    /// `XzBlock_GetNumFilters`
    #[inline]
    pub fn num_filters(&self) -> usize {
        (self.flags & XZ_BF_NUM_FILTERS_MASK) as usize + 1
    }
    #[inline]
    pub fn has_pack_size(&self) -> bool {
        self.flags & XZ_BF_PACK_SIZE != 0
    }
    #[inline]
    pub fn has_unpack_size(&self) -> bool {
        self.flags & XZ_BF_UNPACK_SIZE != 0
    }
    #[inline]
    pub fn has_unsupported_flags(&self) -> bool {
        self.flags & !(XZ_BF_NUM_FILTERS_MASK | XZ_BF_PACK_SIZE | XZ_BF_UNPACK_SIZE) != 0
    }

    /// `XzBlock_Parse`: `header` holds the whole block header (`(header[0] << 2) + 4` bytes).
    pub fn parse(header: &[u8]) -> Result<XzBlock, XzError> {
        let header_size = (header[0] as usize) << 2;
        if header.len() < header_size + 4 {
            return Err(XzError::Archive);
        }
        if sz_hash::crc32::crc_calc(&header[..header_size])
            != u32::from_le_bytes(header[header_size..header_size + 4].try_into().unwrap())
        {
            return Err(XzError::Archive);
        }
        let hdr = &header[..header_size];
        let mut p = XzBlock::default();
        let mut pos = 1;
        p.flags = hdr[pos];
        pos += 1;
        macro_rules! read_varint {
            ($v:expr) => {{
                let s = xz_read_var_int(&hdr[pos..], $v);
                if s == 0 {
                    return Err(XzError::Archive);
                }
                pos += s;
            }};
        }
        p.pack_size = u64::MAX;
        if p.has_pack_size() {
            read_varint!(&mut p.pack_size);
            if p.pack_size == 0 || p.pack_size + header_size as u64 >= 1u64 << 63 {
                return Err(XzError::Archive);
            }
        }
        p.unpack_size = u64::MAX;
        if p.has_unpack_size() {
            read_varint!(&mut p.unpack_size);
        }
        for i in 0..p.num_filters() {
            let mut size = 0u64;
            read_varint!(&mut p.filters[i].id);
            read_varint!(&mut size);
            if size > (header_size - pos) as u64 || size > XZ_FILTER_PROPS_SIZE_MAX as u64 {
                return Err(XzError::Archive);
            }
            let f = &mut p.filters[i];
            f.props_size = size as u32;
            f.props[..size as usize].copy_from_slice(&hdr[pos..pos + size as usize]);
            pos += size as usize;
        }
        if p.has_unsupported_flags() {
            return Err(XzError::Unsupported);
        }
        while pos < header_size {
            if hdr[pos] != 0 {
                return Err(XzError::Archive);
            }
            pos += 1;
        }
        Ok(p)
    }

    /// `XzBlock_AreSupportedFilters`
    pub fn are_supported_filters(&self) -> bool {
        let num_filters = self.num_filters() - 1;
        {
            let f = &self.filters[num_filters];
            if f.id != XZ_ID_LZMA2 || f.props_size != 1 || f.props[0] > 40 {
                return false;
            }
        }
        for f in &self.filters[..num_filters] {
            if f.id == XZ_ID_DELTA {
                if f.props_size != 1 {
                    return false;
                }
            } else if !is_supported_filter_id(f.id) || (f.props_size != 0 && f.props_size != 4) {
                return false;
            }
        }
        true
    }

    /// Method string of the block's filter chain as XzHandler shows it (e.g. `"BCJ LZMA2:26"`).
    pub fn method_string(&self) -> String {
        let mut s = String::new();
        for f in &self.filters[..self.num_filters()] {
            if !s.is_empty() {
                s.push(' ');
            }
            add_method_string(&mut s, f);
        }
        s
    }
}

/// `Xz_ParseHeader`: `buf` is the 12-byte stream header.
pub fn xz_parse_header(buf: &[u8]) -> Result<XzStreamFlags, XzError> {
    let f = u16::from_be_bytes([buf[XZ_SIG_SIZE], buf[XZ_SIG_SIZE + 1]]);
    if sz_hash::crc32::crc_calc(&buf[XZ_SIG_SIZE..XZ_SIG_SIZE + XZ_STREAM_FLAGS_SIZE])
        != u32::from_le_bytes(buf[XZ_SIG_SIZE + 2..XZ_SIG_SIZE + 6].try_into().unwrap())
    {
        return Err(XzError::NoArchive);
    }
    if xz_flags_is_supported(f) { Ok(f) } else { Err(XzError::Unsupported) }
}

/// `Xz_CheckFooter`
pub fn xz_check_footer(flags: XzStreamFlags, index_size: u64, buf: &[u8]) -> bool {
    index_size == ((u32::from_le_bytes(buf[4..8].try_into().unwrap()) as u64 + 1) << 2)
        && u32::from_le_bytes(buf[0..4].try_into().unwrap()) == sz_hash::crc32::crc_calc(&buf[4..10])
        && flags == u16::from_be_bytes([buf[8], buf[9]])
        && buf[10] == XZ_FOOTER_SIG_0
        && buf[11] == XZ_FOOTER_SIG_1
}

/// `Lzma2PropToString` (XzHandler.cpp)
pub fn lzma2_prop_to_string(s: &mut String, prop: u32) {
    let mut c = None;
    let mut size;
    if prop & 1 == 0 {
        size = prop / 2 + 12;
    } else {
        c = Some('k');
        size = (2 | (prop & 1)) << (prop / 2 + 1);
        if prop > 17 {
            size >>= 10;
            c = Some('m');
        }
    }
    s.push_str(&size.to_string());
    if let Some(c) = c {
        s.push(c);
    }
}

/// Filter names of XzHandler.cpp (`g_NamePairs`).
pub fn filter_name(id: u64) -> Option<&'static str> {
    Some(match id {
        XZ_ID_SUBBLOCK => "SB",
        XZ_ID_DELTA => "Delta",
        XZ_ID_X86 => "BCJ",
        XZ_ID_PPC => "PPC",
        XZ_ID_IA64 => "IA64",
        XZ_ID_ARM => "ARM",
        XZ_ID_ARMT => "ARMT",
        XZ_ID_SPARC => "SPARC",
        XZ_ID_ARM64 => "ARM64",
        XZ_ID_RISCV => "RISCV",
        XZ_ID_LZMA2 => "LZMA2",
        _ => return None,
    })
}

/// `AddMethodString` (XzHandler.cpp)
pub fn add_method_string(s: &mut String, f: &XzFilter) {
    match filter_name(f.id) {
        Some(n) => s.push_str(n),
        None => s.push_str(&f.id.to_string()),
    }
    if f.props_size > 0 {
        s.push(':');
        if f.id == XZ_ID_LZMA2 && f.props_size == 1 {
            lzma2_prop_to_string(s, f.props[0] as u32);
        } else if f.id == XZ_ID_DELTA && f.props_size == 1 {
            s.push_str(&(f.props[0] as u32 + 1).to_string());
        } else if f.id == XZ_ID_ARM64 && f.props_size == 1 {
            s.push_str(&(f.props[0] as u32 + 16 + 2).to_string());
        } else {
            s.push('[');
            for &v in f.props() {
                s.push_str(&format!("{v:02X}"));
            }
            s.push(']');
        }
    }
}

/// `kChecks` names (XzHandler.cpp): "NoCheck", "CRC32", "CRC64", "SHA256" or `Check-N`.
pub fn check_name(check_type: u32) -> String {
    match check_type {
        XZ_CHECK_NO => "NoCheck".into(),
        XZ_CHECK_CRC32 => "CRC32".into(),
        XZ_CHECK_CRC64 => "CRC64".into(),
        XZ_CHECK_SHA256 => "SHA256".into(),
        n => format!("Check-{n}"),
    }
}

/// `AddCheckString` over a mask of `1 << check_type` bits.
pub fn check_mask_string(mask: u32) -> String {
    let mut s = String::new();
    for i in 0..=XZ_CHECK_MASK as u32 {
        if (mask >> i) & 1 != 0 {
            if !s.is_empty() {
                s.push(' ');
            }
            s.push_str(&check_name(i));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip() {
        for v in [0u64, 1, 127, 128, 300, 1 << 35, u64::MAX >> 1] {
            let mut b = [0u8; 10];
            let n = xz_write_var_int(&mut b, v);
            let mut r = 0;
            assert_eq!(xz_read_var_int(&b[..n], &mut r), n);
            assert_eq!(r, v);
        }
        let mut r = 0;
        assert_eq!(xz_read_var_int(&[0x80, 0x00], &mut r), 0); // non-minimal
    }

    #[test]
    fn lzma2_names() {
        let mut s = String::new();
        lzma2_prop_to_string(&mut s, 28);
        assert_eq!(s, "26");
        s.clear();
        lzma2_prop_to_string(&mut s, 1);
        assert_eq!(s, "6k");
        s.clear();
        lzma2_prop_to_string(&mut s, 19);
        assert_eq!(s, "3m");
        assert_eq!(xz_flags_check_size(XZ_CHECK_SHA256 as u16), 32);
        assert_eq!(xz_flags_check_size(XZ_CHECK_CRC64 as u16), 8);
    }
}
