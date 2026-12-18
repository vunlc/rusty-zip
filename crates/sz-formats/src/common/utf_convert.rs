//! Port of 7z2606-src/CPP/Common/UTFConvert.cpp (Utf8_To_Utf16, Convert_UTF8_Buf_To_Unicode,
//! ConvertUTF8ToUnicode with the macOS g_UTF8_To_Unicode_Flags) and of the
//! AString -> PROPVARIANT assignment in CPP/Windows/PropVariant.cpp (AllocBstrFromAscii).
//!
//! On macOS/Linux, MultiByteToUnicodeString (CP_OEMCP / CP_ACP) also goes through
//! ConvertUTF8ToUnicode because g_ForceToUTF8 is true (CPP/Common/StringConvert.cpp).

/// Z7_UTF_FLAG_FROM_UTF8_SURROGATE_ERROR
pub const FROM_UTF8_SURROGATE_ERROR: u32 = 1 << 0;
/// Z7_UTF_FLAG_FROM_UTF8_USE_ESCAPE
pub const FROM_UTF8_USE_ESCAPE: u32 = 1 << 1;
/// Z7_UTF_FLAG_FROM_UTF8_BMP_ESCAPE_CONVERT
pub const FROM_UTF8_BMP_ESCAPE_CONVERT: u32 = 1 << 2;

/// g_UTF8_To_Unicode_Flags for a 32-bit wchar_t build on __APPLE__
/// (MY_UTF8_RAW_NON_UTF8_SUPPORTED is not defined there).
pub const UTF8_TO_UNICODE_FLAGS: u32 = FROM_UTF8_USE_ESCAPE | FROM_UTF8_SURROGATE_ERROR;

const UTF_ESCAPE_BASE: u32 = 0xEF00;
const UTF_REPLACEMENT_CHAR: u32 = 0xFFFD;

/// MY_UTF8_START(n)
const fn utf8_start(n: u32) -> u32 {
    0x100 - (1 << (7 - n))
}

/// IS_ESCAPE_POINT(v, 0)
#[inline]
fn is_escape_point(v: u32) -> bool {
    v & 0xFFFF_FF80 == UTF_ESCAPE_BASE + 0x80
}

/// Utf8_To_Utf16: returns the UTF-16 units and the `ok` result (always true: UTF errors are
/// ignored by the original and don't change `ok`).
pub fn utf8_to_utf16(src: &[u8], flags: u32) -> Vec<u16> {
    let mut dest: Vec<u16> = Vec::with_capacity(src.len());
    let esc = |c: u8| -> u16 {
        if flags & FROM_UTF8_USE_ESCAPE != 0 { (UTF_ESCAPE_BASE + c as u32) as u16 } else { UTF_REPLACEMENT_CHAR as u16 }
    };
    let lim = src.len();
    let mut i = 0usize;
    while i < lim {
        let c = src[i];
        i += 1;
        if c < 0x80 {
            dest.push(c as u16);
            continue;
        }
        if !(0xC0 + 2..0xF5).contains(&c) {
            dest.push(esc(c));
            continue;
        }
        // MY_UTF8_HEAD_PARSE_MAX_3_BYTES
        let mut val = c as u32;
        let mut num_bytes: u32;
        if val < utf8_start(2) {
            num_bytes = 1;
            val -= utf8_start(1);
        } else if val < utf8_start(3) {
            num_bytes = 2;
            val -= utf8_start(2);
        } else {
            num_bytes = 3;
            val -= utf8_start(3);
        }
        let mut pos = 0usize;
        loop {
            if i + pos == lim {
                break;
            }
            let c2 = (src[i + pos] as u32).wrapping_sub(0x80);
            if c2 >= 0x40 {
                break;
            }
            val = (val << 6) | c2;
            pos += 1;
            if pos == 1 {
                if val < ((1u32 << 7) >> num_bytes) {
                    break;
                }
                if num_bytes == 2 {
                    if flags & FROM_UTF8_SURROGATE_ERROR != 0 && (val & (0xF800 >> 6)) == (0xD800 >> 6) {
                        break;
                    }
                } else if num_bytes == 3 && val >= (0x11_0000 >> 12) {
                    break;
                }
            }
            num_bytes -= 1;
            if num_bytes == 0 {
                break;
            }
        }
        if num_bytes != 0 {
            if flags & FROM_UTF8_USE_ESCAPE == 0 {
                // emit one 0xfffd for the whole bad sequence, as the WIN32 function does
                i += pos;
            }
            dest.push(esc(c));
            continue;
        }
        if flags & FROM_UTF8_BMP_ESCAPE_CONVERT != 0 && is_escape_point(val) {
            dest.push(esc(c));
            continue;
        }
        if val < 0x10000 {
            dest.push(val as u16);
        } else {
            dest.push((0xD800 - (0x10000 >> 10) + (val >> 10)) as u16);
            dest.push((0xDC00 + (val & 0x3FF)) as u16);
        }
        i += pos;
    }
    dest
}

/// Converts UTF-16 units to a Rust string the way 7-Zip's Unicode -> UTF-8 output conversion
/// does on macOS (g_Unicode_To_UTF8_Flags = Z7_UTF_FLAG_TO_UTF8_SURROGATE_ERROR): unpaired
/// surrogates become U+FFFD.
pub fn utf16_to_string(units: &[u16]) -> String {
    char::decode_utf16(units.iter().copied()).map(|r| r.unwrap_or('\u{FFFD}')).collect()
}

/// Convert_UTF8_Buf_To_Unicode(src, size, dest, flags).
pub fn convert_utf8_buf_to_unicode(src: &[u8], flags: u32) -> String {
    utf16_to_string(&utf8_to_utf16(src, flags))
}

/// ConvertUTF8ToUnicode (and MultiByteToUnicodeString on macOS, where g_ForceToUTF8 is set):
/// invalid bytes become escape points U+EF80..U+EFFF (0xEF00 + byte).
pub fn utf8_to_unicode(src: &[u8]) -> String {
    convert_utf8_buf_to_unicode(src, UTF8_TO_UNICODE_FLAGS)
}

/// `prop = AString` (CPropVariant::operator=(const char *) -> AllocBstrFromAscii): every byte up
/// to the first NUL becomes the code point of the same value.
pub fn ascii_to_unicode(src: &[u8]) -> String {
    src.iter().take_while(|&&c| c != 0).map(|&c| c as char).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_utf8_is_unchanged() {
        let s = "abc \u{e9} \u{20ac} \u{1F600} \u{EF80}";
        assert_eq!(utf8_to_unicode(s.as_bytes()), s);
    }

    #[test]
    fn invalid_bytes_are_escaped() {
        // lone continuation, overlong, truncated sequence, out-of-range lead bytes
        assert_eq!(utf8_to_unicode(b"a\x80b"), "a\u{EF80}b");
        assert_eq!(utf8_to_unicode(b"\xC0\xAF"), "\u{EFC0}\u{EFAF}");
        assert_eq!(utf8_to_unicode(b"\xE2\x82"), "\u{EFE2}\u{EF82}");
        assert_eq!(utf8_to_unicode(b"\xE2\x82x"), "\u{EFE2}\u{EF82}x");
        assert_eq!(utf8_to_unicode(b"\xF5\xFF"), "\u{EFF5}\u{EFFF}");
        // encoded surrogate (SURROGATE_ERROR): each byte escaped
        assert_eq!(utf8_to_unicode(b"\xED\xA0\x80"), "\u{EFED}\u{EFA0}\u{EF80}");
        // > U+10FFFF
        assert_eq!(utf8_to_unicode(b"\xF4\x90\x80\x80"), "\u{EFF4}\u{EF90}\u{EF80}\u{EF80}");
        // E0 overlong
        assert_eq!(utf8_to_unicode(b"\xE0\x80\x80"), "\u{EFE0}\u{EF80}\u{EF80}");
    }

    #[test]
    fn replacement_mode() {
        // without USE_ESCAPE one U+FFFD per bad sequence prefix
        assert_eq!(convert_utf8_buf_to_unicode(b"\xE2\x82x", 0), "\u{FFFD}x");
        assert_eq!(convert_utf8_buf_to_unicode(b"\xFF", 0), "\u{FFFD}");
    }

    #[test]
    fn ascii_prop() {
        assert_eq!(ascii_to_unicode(b"a\xE9b\0c"), "a\u{E9}b");
    }
}
