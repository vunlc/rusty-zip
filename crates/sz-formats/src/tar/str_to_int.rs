//! Port of the parts of 7z2606-src/CPP/Common/StringToInt.cpp used by the tar / cpio / ar
//! handlers (byte-string variants). Each function returns `(value, end)` where `end` is the
//! index of the first unparsed byte; on overflow the value is 0 and `end` is 0 (like 7-Zip,
//! which leaves `*end = s`).

/// ConvertStringToUInt64 over `s` (stops at the first non-digit or end of slice).
pub fn dec_u64(s: &[u8]) -> (u64, usize) {
    let mut res: u64 = 0;
    for (i, &c) in s.iter().enumerate() {
        let v = c.wrapping_sub(b'0') as u64;
        if v > 9 {
            return (res, i);
        }
        if res > u64::MAX / 10 {
            return (0, 0);
        }
        res *= 10;
        if res > u64::MAX - v {
            return (0, 0);
        }
        res += v;
    }
    (res, s.len())
}

/// ConvertStringToUInt32.
pub fn dec_u32(s: &[u8]) -> (u32, usize) {
    let mut res: u32 = 0;
    for (i, &c) in s.iter().enumerate() {
        let v = c.wrapping_sub(b'0') as u32;
        if v > 9 {
            return (res, i);
        }
        if res > u32::MAX / 10 {
            return (0, 0);
        }
        res *= 10;
        if res > u32::MAX - v {
            return (0, 0);
        }
        res += v;
    }
    (res, s.len())
}

/// ConvertOctStringToUInt64.
pub fn oct_u64(s: &[u8]) -> (u64, usize) {
    let mut res: u64 = 0;
    for (i, &c) in s.iter().enumerate() {
        let v = c.wrapping_sub(b'0') as u64;
        if v > 7 {
            return (res, i);
        }
        if res & (7u64 << 61) != 0 {
            return (0, 0);
        }
        res = (res << 3) | v;
    }
    (res, s.len())
}

/// ConvertHexStringToUInt32 (used by cpio "newc" headers).
pub fn hex_u32(s: &[u8]) -> (u32, usize) {
    let mut res: u32 = 0;
    for (i, &c) in s.iter().enumerate() {
        let v = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => return (res, i),
        } as u32;
        if res & (0xFu32 << 28) != 0 {
            return (0, 0);
        }
        res = (res << 4) | v;
    }
    (res, s.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse() {
        assert_eq!(dec_u64(b"123 "), (123, 3));
        assert_eq!(dec_u64(b"99999999999999999999"), (0, 0));
        assert_eq!(oct_u64(b"0777\0"), (0o777, 4));
        assert_eq!(dec_u32(b"4294967296"), (0, 0));
        assert_eq!(hex_u32(b"0000001fZ"), (0x1f, 8));
    }
}
