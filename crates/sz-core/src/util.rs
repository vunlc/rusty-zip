//! Small shared helpers: little/big-endian access (CpuArch.h GetUi16/32/64), code page
//! conversion used by archive names (Common/StringConvert.cpp, UTFConvert.cpp).

#[inline]
pub fn get_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
#[inline]
pub fn get_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}
#[inline]
pub fn get_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}
#[inline]
pub fn get_be16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}
#[inline]
pub fn get_be32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(b[off..off + 4].try_into().unwrap())
}
#[inline]
pub fn get_be64(b: &[u8], off: usize) -> u64 {
    u64::from_be_bytes(b[off..off + 8].try_into().unwrap())
}
#[inline]
pub fn set_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
#[inline]
pub fn set_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
#[inline]
pub fn set_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// Strict UTF-8 check (CheckUTF8 in UTFConvert.cpp, without allowing surrogates).
pub fn is_utf8(b: &[u8]) -> bool {
    std::str::from_utf8(b).is_ok()
}

/// Decodes UTF-16LE, replacing invalid surrogates with U+FFFD.
pub fn utf16le_to_string(b: &[u8]) -> String {
    let units = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]));
    char::decode_utf16(units).map(|r| r.unwrap_or('\u{FFFD}')).collect()
}

pub fn string_to_utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

/// Code page 437 (DOS / "OEM" default for zip) upper half.
const CP437_HIGH: [char; 128] = [
    'Ç', 'ü', 'é', 'â', 'ä', 'à', 'å', 'ç', 'ê', 'ë', 'è', 'ï', 'î', 'ì', 'Ä', 'Å', 'É', 'æ', 'Æ', 'ô', 'ö', 'ò',
    'û', 'ù', 'ÿ', 'Ö', 'Ü', '¢', '£', '¥', '₧', 'ƒ', 'á', 'í', 'ó', 'ú', 'ñ', 'Ñ', 'ª', 'º', '¿', '⌐', '¬', '½',
    '¼', '¡', '«', '»', '░', '▒', '▓', '│', '┤', '╡', '╢', '╖', '╕', '╣', '║', '╗', '╝', '╜', '╛', '┐', '└', '┴',
    '┬', '├', '─', '┼', '╞', '╟', '╚', '╔', '╩', '╦', '╠', '═', '╬', '╧', '╨', '╤', '╥', '╙', '╘', '╒', '╓', '╫',
    '╪', '┘', '┌', '█', '▄', '▌', '▐', '▀', 'α', 'ß', 'Γ', 'π', 'Σ', 'σ', 'µ', 'τ', 'Φ', 'Θ', 'Ω', 'δ', '∞', 'φ',
    'ε', '∩', '≡', '±', '≥', '≤', '⌠', '⌡', '÷', '≈', '°', '∙', '·', '√', 'ⁿ', '²', '■', '\u{A0}',
];

/// Windows-1252 0x80..0x9F (rest of upper half equals Latin-1).
const CP1252_80: [char; 32] = [
    '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8D}', 'Ž', '\u{8F}', '\u{90}', '‘',
    '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9D}', 'ž', 'Ÿ',
];

/// Converts bytes in the given Windows code page to a String. Supported: 437, 850 (approximated
/// by 437), 1252, 28591 (Latin-1), 65001 (UTF-8). Unknown code pages fall back to UTF-8 if valid,
/// else CP437.
pub fn codepage_to_string(b: &[u8], cp: u32) -> String {
    match cp {
        65001 => String::from_utf8_lossy(b).into_owned(),
        1252 => b
            .iter()
            .map(|&c| match c {
                0x80..=0x9F => CP1252_80[(c - 0x80) as usize],
                _ => c as char,
            })
            .collect(),
        28591 => b.iter().map(|&c| c as char).collect(),
        437 | 850 | 1 => b.iter().map(|&c| if c < 0x80 { c as char } else { CP437_HIGH[(c - 0x80) as usize] }).collect(),
        _ => {
            if is_utf8(b) {
                String::from_utf8_lossy(b).into_owned()
            } else {
                codepage_to_string(b, 437)
            }
        }
    }
}

/// Converts a string to the code page. Returns `None` if a char can't be represented.
pub fn string_to_codepage(s: &str, cp: u32) -> Option<Vec<u8>> {
    match cp {
        65001 => Some(s.as_bytes().to_vec()),
        28591 => s.chars().map(|c| u8::try_from(c as u32).ok()).collect(),
        1252 => s
            .chars()
            .map(|c| {
                let v = c as u32;
                if v < 0x80 || (0xA0..=0xFF).contains(&v) {
                    Some(v as u8)
                } else {
                    CP1252_80.iter().position(|&x| x == c).map(|p| 0x80 + p as u8)
                }
            })
            .collect(),
        _ => s
            .chars()
            .map(|c| {
                if (c as u32) < 0x80 {
                    Some(c as u8)
                } else {
                    CP437_HIGH.iter().position(|&x| x == c).map(|p| 0x80 + p as u8)
                }
            })
            .collect(),
    }
}

/// Formats a size like 7-Zip FM (grouped digits with spaces): 1234567 -> "1 234 567".
pub fn format_grouped(v: u64) -> String {
    let s = v.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(' ');
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cp437() {
        assert_eq!(codepage_to_string(&[0x80, b'a'], 437), "Ça");
        assert_eq!(string_to_codepage("Ça", 437).unwrap(), vec![0x80, b'a']);
        assert_eq!(format_grouped(1234567), "1 234 567");
        assert_eq!(format_grouped(12), "12");
    }
}
