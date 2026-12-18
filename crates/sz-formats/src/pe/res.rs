//! Port of 7z2606-src/CPP/7zip/Archive/PeHandler.cpp (resource helpers): CTextFile, BMP / ICO
//! header synthesis (SetBitmapHeader / SetIconHeader), string table parsing (ParseStringRes)
//! and VS_VERSIONINFO decompilation (ParseVersion).

use sz_core::util::{get_u16, get_u32};

pub(crate) const BMP_HEADER_SIZE: u32 = 14;
pub(crate) const ICON_HEADER_SIZE: u32 = 22;

/// CTextFile: UTF-16LE text without BOM.
#[derive(Default, Clone)]
pub(crate) struct TextFile {
    pub buf: Vec<u8>,
}

impl TextFile {
    pub fn add_char(&mut self, c: u8) {
        self.buf.push(c);
        self.buf.push(0);
    }
    pub fn add_wchar(&mut self, c: u16) {
        self.buf.extend_from_slice(&c.to_le_bytes());
    }
    pub fn add_wchar_smart(&mut self, mut c: u16) {
        if c == b'\n' as u16 {
            self.add_char(b'\\');
            c = b'n' as u16;
        }
        self.add_wchar(c);
    }
    pub fn new_line(&mut self) {
        self.add_char(0x0D);
        self.add_char(0x0A);
    }
    pub fn add_string(&mut self, s: &str) {
        for &c in s.as_bytes() {
            self.add_char(c);
        }
    }
    pub fn add_spaces(&mut self, num: i32) {
        for _ in 0..num.max(0) {
            self.add_char(b' ');
        }
    }
    pub fn add_bytes(&mut self, p: &[u8]) {
        self.buf.extend_from_slice(p);
    }
    pub fn open_block(&mut self, num: i32) {
        self.add_spaces(num);
        self.add_char(b'{');
        self.new_line();
    }
    pub fn close_block(&mut self, num: i32) {
        self.add_spaces(num);
        self.add_char(b'}');
        self.new_line();
    }
    pub fn final_size(&self) -> usize {
        self.buf.len()
    }
}

/// CStringItem.
#[derive(Default, Clone)]
pub(crate) struct StringItem {
    pub text: TextFile,
    pub lang: u32,
}

// ---------------------------------------------------------------- BITMAPINFOHEADER

struct BitmapInfoHeader {
    x_size: u32,
    y_size: i32,
    planes: u16,
    bit_count: u16,
    compression: u32,
    size_image: u32,
}

const BITMAP_INFO_HEADER_SIZE: u32 = 0x28;

impl BitmapInfoHeader {
    fn parse(p: &[u8]) -> Option<Self> {
        if p.len() < BITMAP_INFO_HEADER_SIZE as usize || get_u32(p, 0) != BITMAP_INFO_HEADER_SIZE {
            return None;
        }
        Some(BitmapInfoHeader {
            x_size: get_u32(p, 4),
            y_size: get_u32(p, 8) as i32,
            planes: get_u16(p, 12),
            bit_count: get_u16(p, 14),
            compression: get_u32(p, 16),
            size_image: get_u32(p, 20),
        })
    }
}

fn get_image_size(x_size: u32, y_size: u32, bit_count: u32) -> u32 {
    ((x_size.wrapping_mul(bit_count).wrapping_add(7)) / 8 + 3) / 4 * 4 * y_size
}

/// SetBitmapHeader: writes a BITMAPFILEHEADER; returns its size or 0. `src` is the resource data.
pub(crate) fn set_bitmap_header(dest: &mut [u8; 22], src: &[u8]) -> u32 {
    let size = src.len() as u32;
    let Some(mut h) = BitmapInfoHeader::parse(src) else { return 0 };
    if h.y_size < 0 {
        h.y_size = h.y_size.wrapping_neg();
    }
    if h.x_size > (1 << 26) || h.y_size > (1 << 26) || h.y_size < 0 || h.planes != 1 || h.bit_count > 32 {
        return 0;
    }
    if h.size_image == 0 {
        if h.compression != 0 {
            return 0;
        }
        h.size_image = get_image_size(h.x_size, h.y_size as u32, h.bit_count as u32);
    }
    let total_size = BMP_HEADER_SIZE.wrapping_add(size);
    let off_bits = total_size.wrapping_sub(h.size_image);
    dest[0..2].copy_from_slice(&0x4D42u16.to_le_bytes());
    dest[2..6].copy_from_slice(&total_size.to_le_bytes());
    dest[6..10].copy_from_slice(&0u32.to_le_bytes());
    dest[10..14].copy_from_slice(&off_bits.to_le_bytes());
    BMP_HEADER_SIZE
}

/// SetIconHeader: writes an ICONDIR + ICONDIRENTRY; returns its size or 0.
pub(crate) fn set_icon_header(dest: &mut [u8; 22], src: &[u8]) -> u32 {
    let Some(mut h) = BitmapInfoHeader::parse(src) else { return 0 };
    if h.y_size < 0 {
        h.y_size = h.y_size.wrapping_neg();
    }
    if h.x_size > (1 << 26) || h.y_size > (1 << 26) || h.y_size < 0 || h.planes != 1 || h.compression != 0 {
        return 0;
    }
    let num_bit_count = h.bit_count as u32;
    if !matches!(num_bit_count, 1 | 4 | 8 | 24 | 32) {
        return 0;
    }
    if h.y_size & 1 != 0 {
        return 0;
    }
    h.y_size /= 2;
    if h.x_size > 0x100 || h.y_size > 0x100 {
        return 0;
    }
    let image1 = get_image_size(h.x_size, h.y_size as u32, num_bit_count);
    let image2 = get_image_size(h.x_size, h.y_size as u32, 1);
    let image_size = image1 + image2;
    let num_colors: u32 = if num_bit_count < 16 { 1 << num_bit_count } else { 0 };
    dest[0..2].copy_from_slice(&0u16.to_le_bytes());
    dest[2..4].copy_from_slice(&1u16.to_le_bytes());
    dest[4..6].copy_from_slice(&1u16.to_le_bytes());
    dest[6] = h.x_size as u8;
    dest[7] = h.y_size as u8;
    dest[8] = num_colors as u8;
    dest[9] = 0;
    dest[10..14].copy_from_slice(&0u32.to_le_bytes());
    let bytes_in_res = BITMAP_INFO_HEADER_SIZE + num_colors * 4 + image_size;
    dest[14..18].copy_from_slice(&bytes_in_res.to_le_bytes());
    dest[18..22].copy_from_slice(&ICON_HEADER_SIZE.to_le_bytes());
    ICON_HEADER_SIZE
}

// ---------------------------------------------------------------- string tables

const NUM_STRING_LANGS_MAX: usize = 256;

/// CHandler::ParseStringRes.
pub(crate) fn parse_string_res(strings: &mut Vec<StringItem>, id: u32, lang: u32, src: &[u8]) -> bool {
    let size = src.len() as u32;
    if size & 1 != 0 {
        return false;
    }
    let idx = match strings.iter().position(|s| s.lang == lang) {
        Some(i) => i,
        None => {
            if strings.len() >= NUM_STRING_LANGS_MAX {
                return false;
            }
            strings.push(StringItem { text: TextFile::default(), lang });
            strings.len() - 1
        }
    };
    let item = &mut strings[idx].text;
    let id = id.wrapping_sub(1) << 4;
    let mut pos = 0u32;
    for i in 0..16u32 {
        if size - pos < 2 {
            return false;
        }
        let len = get_u16(src, pos as usize) as u32;
        pos += 2;
        if len != 0 {
            if size - pos < len * 2 {
                return false;
            }
            item.add_string(&id.wrapping_add(i).to_string());
            item.add_char(b'\t');
            for _ in 0..len {
                item.add_wchar_smart(get_u16(src, pos as usize));
                pos += 2;
            }
            item.new_line();
        }
    }
    if size == pos {
        return true;
    }
    // Some rare case files have additional ZERO.
    size == pos + 2 && get_u16(src, pos as usize) == 0
}

// ---------------------------------------------------------------- VERSION

const MY_VS_FFI_SIGNATURE: u32 = 0xFEEF04BD;

struct FixedFileInfo {
    version_ms: u32,
    version_ls: u32,
    product_version_ms: u32,
    product_version_ls: u32,
    flags_mask: u32,
    flags: u32,
    os: u32,
    type_: u32,
    subtype: u32,
}

impl FixedFileInfo {
    fn parse(p: &[u8]) -> Option<Self> {
        if p.len() < 0x2C || get_u32(p, 0) != MY_VS_FFI_SIGNATURE {
            return None;
        }
        Some(FixedFileInfo {
            version_ms: get_u32(p, 0x08),
            version_ls: get_u32(p, 0x0C),
            product_version_ms: get_u32(p, 0x10),
            product_version_ls: get_u32(p, 0x14),
            flags_mask: get_u32(p, 0x18),
            flags: get_u32(p, 0x1C),
            os: get_u32(p, 0x20),
            type_: get_u32(p, 0x24),
            subtype: get_u32(p, 0x28),
        })
    }

    fn print_to_text_file(&self, f: &mut TextFile, keys: &mut Vec<(String, String)>) {
        f.add_string("FILEVERSION    ");
        print_version_f(f, self.version_ms, self.version_ls);
        f.new_line();
        f.add_string("PRODUCTVERSION ");
        print_version_f(f, self.product_version_ms, self.product_version_ls);
        f.new_line();
        add_to_unique_vector(keys, "FileVersion".into(), version_string(self.version_ms, self.version_ls));
        add_to_unique_vector(
            keys,
            "ProductVersion".into(),
            version_string(self.product_version_ms, self.product_version_ls),
        );

        f.add_string("FILEFLAGSMASK  ");
        print_hex(f, self.flags_mask);
        f.new_line();

        f.add_string("FILEFLAGS      ");
        {
            let mut was_printed = false;
            for (i, name) in VS_FILE_FLAGS.iter().enumerate() {
                if self.flags & (1u32 << i) != 0 {
                    if was_printed {
                        f.add_string(" | ");
                    }
                    f.add_string("VS_FF_");
                    f.add_string(name);
                    was_printed = true;
                }
            }
            let v = self.flags & !((1u32 << VS_FILE_FLAGS.len()) - 1);
            if v != 0 || !was_printed {
                if was_printed {
                    f.add_string(" | ");
                }
                print_hex(f, v);
            }
        }
        f.new_line();

        f.add_string("FILEOS         ");
        match VS_FILE_OS.iter().find(|(v, _)| *v == self.os) {
            Some((_, name)) => f.add_string(name),
            None => {
                let high = self.os >> 16;
                if (high as usize) < VS_FILE_OS_HIGH.len() {
                    f.add_string(VS_FILE_OS_HIGH[high as usize]);
                } else {
                    print_hex(f, high << 16);
                }
                let low = self.os & 0xFFFF;
                if low != 0 {
                    f.add_string(" | ");
                    if (low as usize) < VS_FILE_OS_LOW.len() {
                        f.add_string(VS_FILE_OS_LOW[low as usize]);
                    } else {
                        print_hex(f, low);
                    }
                }
            }
        }
        f.new_line();

        f.add_string("FILETYPE       ");
        if (self.type_ as usize) < VS_FILE_TYPE.len() {
            f.add_string(VS_FILE_TYPE[self.type_ as usize]);
        } else {
            print_hex(f, self.type_);
        }
        f.new_line();

        f.add_string("FILESUBTYPE    ");
        let mut need_print_sub_type = true;
        if self.type_ == MY_VFT_DRV {
            if self.subtype != 0 && (self.subtype as usize) < VS_FILE_SUBTYPE_DRV.len() {
                f.add_string("VFT2_DRV_");
                f.add_string(VS_FILE_SUBTYPE_DRV[self.subtype as usize]);
                need_print_sub_type = false;
            }
        } else if self.type_ == MY_VFT_FONT
            && self.subtype != 0
            && (self.subtype as usize) < VS_FILE_SUBTYPE_FONT.len()
        {
            f.add_string(VS_FILE_SUBTYPE_FONT[self.subtype as usize]);
            need_print_sub_type = false;
        }
        if need_print_sub_type {
            print_hex(f, self.subtype);
        }
        f.new_line();
    }
}

const VS_FILE_FLAGS: [&str; 6] = ["DEBUG", "PRERELEASE", "PATCHED", "PRIVATEBUILD", "INFOINFERRED", "SPECIALBUILD"];

const VS_FILE_OS: [(u32, &str); 5] = [
    (0x10001, "VOS_DOS_WINDOWS16"),
    (0x10004, "VOS_DOS_WINDOWS32"),
    (0x20002, "VOS_OS216_PM16"),
    (0x30003, "VOS_OS232_PM32"),
    (0x40004, "VOS_NT_WINDOWS32"),
];

const VS_FILE_OS_HIGH: [&str; 6] = ["VOS_UNKNOWN", "VOS_DOS", "VOS_OS216", "VOS_OS232", "VOS_NT", "VOS_WINCE"];

const MY_VFT_DRV: u32 = 3;
const MY_VFT_FONT: u32 = 4;

const VS_FILE_OS_LOW: [&str; 5] = ["VOS__BASE", "VOS__WINDOWS16", "VOS__PM16", "VOS__PM32", "VOS__WINDOWS32"];

const VS_FILE_TYPE: [&str; 8] =
    ["VFT_UNKNOWN", "VFT_APP", "VFT_DLL", "VFT_DRV", "VFT_FONT", "VFT_VXD", "0x6", "VFT_STATIC_LIB"];

const VS_FILE_SUBTYPE_DRV: [&str; 13] = [
    "0",
    "PRINTER",
    "KEYBOARD",
    "LANGUAGE",
    "DISPLAY",
    "MOUSE",
    "NETWORK",
    "SYSTEM",
    "INSTALLABLE",
    "SOUND",
    "COMM",
    "INPUTMETHOD",
    "VERSIONED_PRINTER",
];

const VS_FILE_SUBTYPE_FONT: [&str; 4] = ["0", "VFT2_FONT_RASTER", "VFT2_FONT_VECTOR", "VFT2_FONT_TRUETYPE"];

fn print_hex(f: &mut TextFile, v: u32) {
    f.add_string(&format!("0x{v:X}"));
}

fn print_version_f(f: &mut TextFile, ms: u32, ls: u32) {
    f.add_string(&format!("{},{},{},{}", ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF));
}

fn version_string(ms: u32, ls: u32) -> String {
    format!("{}.{}.{}.{}", ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF)
}

/// FindKey.
pub(crate) fn find_key(v: &[(String, String)], key: &str) -> Option<usize> {
    v.iter().position(|(k, _)| k == key)
}

/// AddToUniqueUStringVector.
fn add_to_unique_vector(v: &mut Vec<(String, String)>, key: String, value: String) {
    let mut need_insert = false;
    let mut i = 0;
    while i < v.len() {
        if v[i].0 == key {
            if v[i].1 == value {
                return;
            }
            need_insert = true;
        } else if need_insert {
            break;
        }
        i += 1;
    }
    v.insert(i, (key, value));
}

#[inline]
fn g16(p: &[u8], pos: usize) -> Option<u16> {
    p.get(pos..pos + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

/// CopyToUString: zero-terminated UTF-16.
fn copy_to_ustring(p: &[u8], mut pos: usize) -> String {
    let mut units = Vec::new();
    while let Some(c) = g16(p, pos) {
        if c == 0 {
            break;
        }
        units.push(c);
        pos += 2;
    }
    String::from_utf16_lossy(&units)
}

fn copy_to_ustring_by_len16(p: &[u8], pos: usize, n: usize) -> String {
    let units: Vec<u16> = (0..n).map(|i| g16(p, pos + i * 2).unwrap_or(0)).collect();
    String::from_utf16_lossy(&units)
}

/// CompareWStrStrings (out-of-range reads compare unequal).
fn compare_wstr(p: &[u8], pos: usize, s: &str) -> bool {
    let mut off = pos;
    for c in s.bytes().chain(std::iter::once(0u8)) {
        match g16(p, off) {
            Some(v) if v == c as u16 => {}
            _ => return false,
        }
        off += 2;
    }
    true
}

fn utf16_len_in_bytes(p: &[u8], start: usize, size: usize) -> Option<usize> {
    let mut pos = 0usize;
    loop {
        if pos + 1 >= size {
            return None;
        }
        if g16(p, start + pos)? == 0 {
            return Some(pos);
        }
        pos += 2;
    }
}

fn utf16_len_in_bytes_allow_non_zero_tail(p: &[u8], start: usize, size: usize) -> Option<usize> {
    let mut pos = 0usize;
    loop {
        if pos + 1 >= size {
            if pos == size {
                return Some(pos);
            }
            return None;
        }
        if g16(p, start + pos)? == 0 {
            return Some(pos);
        }
        pos += 2;
    }
}

const RESOURCE_BLOCK_HEADER_SIZE: u32 = 6;

struct VersionBlock {
    total_len: u32,
    value_len: u32,
    is_text_value: u32,
    str_size: u32,
}

impl VersionBlock {
    /// CVersionBlock::Parse at `p[pos..]` with `size` bytes available.
    fn parse(p: &[u8], pos: usize, size: u32) -> Option<Self> {
        if size < RESOURCE_BLOCK_HEADER_SIZE {
            return None;
        }
        let total_len = g16(p, pos)? as u32;
        let value_len = g16(p, pos + 2)? as u32;
        if total_len < RESOURCE_BLOCK_HEADER_SIZE || total_len > size {
            return None;
        }
        let is_text_value = g16(p, pos + 4)? as u32;
        if is_text_value > 1 {
            return None;
        }
        let t = utf16_len_in_bytes(p, pos + 6, (total_len - RESOURCE_BLOCK_HEADER_SIZE) as usize)?;
        Some(VersionBlock { total_len, value_len, is_text_value, str_size: t as u32 })
    }
}

fn add_param_string(f: &mut TextFile, p: &[u8], pos: usize, len: usize) {
    f.add_char(b' ');
    f.add_char(b'"');
    let end = (pos + len).min(p.len());
    f.add_bytes(&p[pos.min(end)..end]);
    f.add_char(b'"');
}

#[inline]
fn align4(pos: u32) -> u32 {
    pos + ((4u32.wrapping_sub(pos)) & 3)
}

/// ParseVersion. `p` is the resource data (`size` bytes are the resource; bytes after it may be
/// read like the original does, they belong to the rest of the section buffer).
pub(crate) fn parse_version(p: &[u8], mut size: u32, f: &mut TextFile, keys: &mut Vec<(String, String)>) -> bool {
    parse_version_impl(p, &mut size, f, keys).is_some()
}

fn parse_version_impl(p: &[u8], size: &mut u32, f: &mut TextFile, keys: &mut Vec<(String, String)>) -> Option<()> {
    let ok = |b: bool| if b { Some(()) } else { None };
    let mut pos: u32;
    {
        const SIZEOF_VS_FIXEDFILEINFO: u32 = 13 * 4;
        let vb = VersionBlock::parse(p, 0, *size)?;
        ok(vb.value_len == SIZEOF_VS_FIXEDFILEINFO)?;
        ok(vb.is_text_value == 0)?;
        pos = RESOURCE_BLOCK_HEADER_SIZE;
        ok(compare_wstr(p, pos as usize, "VS_VERSION_INFO"))?;
        pos += vb.str_size + 2;
        pos = align4(pos);
        ok(pos + vb.value_len <= vb.total_len)?;
        if *size > vb.total_len {
            *size = vb.total_len;
        }
        let ffi = FixedFileInfo::parse(p.get(pos as usize..)?)?;
        ffi.print_to_text_file(f, keys);
        pos += vb.value_len;
    }
    let size = *size;

    f.open_block(0);
    loop {
        pos = align4(pos);
        if pos >= size {
            break;
        }
        let vb = VersionBlock::parse(p, pos as usize, size - pos)?;
        ok(vb.value_len == 0)?;
        let end_pos = pos + vb.total_len;
        pos += RESOURCE_BLOCK_HEADER_SIZE;

        f.add_spaces(2);
        f.add_string("BLOCK");
        add_param_string(f, p, pos as usize, vb.str_size as usize);
        f.new_line();
        f.open_block(2);

        if compare_wstr(p, pos as usize, "VarFileInfo") {
            pos += vb.str_size + 2;
            loop {
                pos = align4(pos);
                if pos >= end_pos {
                    break;
                }
                let vb2 = VersionBlock::parse(p, pos as usize, end_pos - pos)?;
                let end_pos2 = pos + vb2.total_len;
                ok(vb2.is_text_value == 0)?;
                pos += RESOURCE_BLOCK_HEADER_SIZE;
                f.add_spaces(4);
                f.add_string("VALUE");
                add_param_string(f, p, pos as usize, vb2.str_size as usize);
                ok(compare_wstr(p, pos as usize, "Translation"))?;
                pos += vb2.str_size + 2;
                pos = align4(pos);
                ok(pos + vb2.value_len == end_pos2)?;
                ok(vb2.value_len & 3 == 0)?;
                let mut num = vb2.value_len >> 2;
                while num != 0 {
                    let dw = get_u32(p.get(pos as usize..pos as usize + 4)?, 0);
                    let lang = dw & 0xFFFF;
                    let code_page = dw >> 16;
                    f.add_string(", ");
                    print_hex(f, lang);
                    f.add_string(", ");
                    f.add_string(&code_page.to_string());
                    num -= 1;
                    pos += 4;
                }
                f.new_line();
            }
        } else {
            ok(compare_wstr(p, pos as usize, "StringFileInfo"))?;
            pos += vb.str_size + 2;
            loop {
                pos = align4(pos);
                if pos >= end_pos {
                    break;
                }
                let vb2 = VersionBlock::parse(p, pos as usize, end_pos - pos)?;
                let end_pos2 = pos + vb2.total_len;
                ok(vb2.value_len == 0)?;
                pos += RESOURCE_BLOCK_HEADER_SIZE;

                f.add_spaces(4);
                f.add_string("BLOCK");
                add_param_string(f, p, pos as usize, vb2.str_size as usize);
                pos += vb2.str_size + 2;
                f.new_line();
                f.open_block(4);

                loop {
                    pos = align4(pos);
                    if pos >= end_pos2 {
                        break;
                    }
                    let vb3 = VersionBlock::parse(p, pos as usize, end_pos2 - pos)?;
                    let end_pos3 = pos + vb3.total_len;
                    pos += RESOURCE_BLOCK_HEADER_SIZE;

                    if vb3.is_text_value != 0 {
                        f.add_spaces(6);
                        f.add_string("VALUE");
                        add_param_string(f, p, pos as usize, vb3.str_size as usize);
                        let key = copy_to_ustring(p, pos as usize);
                        let mut value = String::new();
                        pos += vb3.str_size + 2;
                        pos = align4(pos);
                        if vb3.value_len != 0 && pos <= end_pos3 {
                            f.add_char(b',');
                            f.add_spaces((34 - vb3.str_size as i32) / 2);
                            let s_len = utf16_len_in_bytes_allow_non_zero_tail(
                                p,
                                pos as usize,
                                (end_pos3 - pos) as usize,
                            )?;
                            add_param_string(f, p, pos as usize, s_len);
                            value = copy_to_ustring_by_len16(p, pos as usize, s_len / 2);
                        }
                        add_to_unique_vector(keys, key, value);
                    }
                    pos = end_pos3;
                    f.new_line();
                }
                pos = end_pos2;
                f.close_block(4);
            }
        }
        f.close_block(2);
        pos = end_pos;
    }
    f.close_block(0);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unique_vector() {
        let mut v = Vec::new();
        add_to_unique_vector(&mut v, "a".into(), "1".into());
        add_to_unique_vector(&mut v, "b".into(), "2".into());
        add_to_unique_vector(&mut v, "a".into(), "1".into());
        add_to_unique_vector(&mut v, "a".into(), "3".into());
        assert_eq!(v, vec![("a".into(), "1".into()), ("a".into(), "3".into()), ("b".into(), "2".into())]);
    }

    #[test]
    fn string_table() {
        let mut strings = Vec::new();
        let mut src = Vec::new();
        for i in 0..16u16 {
            if i == 1 {
                src.extend_from_slice(&2u16.to_le_bytes());
                src.extend_from_slice(&[b'h', 0, b'\n', 0]);
            } else {
                src.extend_from_slice(&0u16.to_le_bytes());
            }
        }
        assert!(parse_string_res(&mut strings, 1, 1033, &src));
        let expect: Vec<u8> = "1\th\\n\r\n".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        assert_eq!(strings[0].text.buf, expect);
    }
}
