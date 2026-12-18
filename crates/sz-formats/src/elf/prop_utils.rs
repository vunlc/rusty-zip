//! Port of 7z2606-src/CPP/Windows/PropVariantUtils.cpp (FlagsToString, TypeToString,
//! TypePairToString) and the `AString` helpers handlers use with them. Shared by the ELF,
//! Mach-O and UEFI handlers.

/// `AString::Add_OptSpaced`: adds a space if `s` is not empty, then `name` (even if empty).
pub(crate) fn add_opt_spaced(s: &mut String, name: &str) {
    if !s.is_empty() {
        s.push(' ');
    }
    s.push_str(name);
}

/// `AString::Add_Space_if_NotEmpty`.
pub(crate) fn add_space_if_not_empty(s: &mut String) {
    if !s.is_empty() {
        s.push(' ');
    }
}

/// ConvertUInt32ToHex prefixed with "0x" (AddHex).
fn add_hex(s: &mut String, v: u32) {
    s.push_str(&format!("0x{v:X}"));
}

/// TypePairToString: the last pair with `value` wins; otherwise the decimal value.
pub(crate) fn type_pair_to_string(pairs: &[(u32, &str)], value: u32) -> String {
    let mut p: Option<&str> = None;
    for &(v, n) in pairs {
        if v == value {
            p = Some(n);
        }
    }
    match p {
        Some(n) => n.to_string(),
        None => value.to_string(),
    }
}

/// TypeToString. Empty strings in `table` stand for NULL entries.
pub(crate) fn type_to_string(table: &[&str], value: u32) -> String {
    match table.get(value as usize) {
        Some(n) if !n.is_empty() => n.to_string(),
        _ => value.to_string(),
    }
}

/// FlagsToString(const char * const *names, ...). Empty names stand for NULL / "" entries:
/// their bits stay in the hex remainder.
pub(crate) fn flags_to_string(names: &[&str], mut flags: u32) -> String {
    let mut s = String::new();
    for (i, name) in names.iter().enumerate() {
        let flag = 1u32 << i;
        if flags & flag != 0 && !name.is_empty() {
            add_opt_spaced(&mut s, name);
            flags &= !flag;
        }
    }
    if flags != 0 {
        add_space_if_not_empty(&mut s);
        add_hex(&mut s, flags);
    }
    s
}

/// FlagsToString(const CUInt32PCharPair *pairs, ...): `pairs` holds (bit index, name).
pub(crate) fn flags_pairs_to_string(pairs: &[(u32, &str)], mut flags: u32) -> String {
    let mut s = String::new();
    for &(bit, name) in pairs {
        let flag = 1u32 << bit;
        if flags & flag != 0 && !name.is_empty() {
            add_opt_spaced(&mut s, name);
        }
        flags &= !flag;
    }
    if flags != 0 {
        add_space_if_not_empty(&mut s);
        add_hex(&mut s, flags);
    }
    s
}

/// `CPropVariant = (const char *)`: bytes map 1:1 to code points (SetFromAString).
pub(crate) fn astring_to_string(b: &[u8]) -> String {
    b.iter().map(|&c| c as char).collect()
}

/// RawLeGuidToString (upper-case hex).
pub(crate) fn raw_le_guid_to_string(g: &[u8]) -> String {
    const POS: [usize; 16] = [6, 4, 2, 0, 11, 9, 16, 14, 19, 21, 24, 26, 28, 30, 32, 34];
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut s = [b'-'; 36];
    for i in 0..16 {
        let v = g[i];
        s[POS[i]] = HEX[(v >> 4) as usize];
        s[POS[i] + 1] = HEX[(v & 15) as usize];
    }
    String::from_utf8(s.to_vec()).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn flags() {
        assert_eq!(flags_to_string(&["Execute", "Write", "Read"], 5), "Execute Read");
        assert_eq!(flags_to_string(&["Execute", "Write", "Read"], 0x11), "Execute 0x10");
        assert_eq!(flags_pairs_to_string(&[(0, ""), (1, "RECOVERY")], 3), "RECOVERY");
        assert_eq!(type_pair_to_string(&[(1, "a")], 7), "7");
        assert_eq!(type_to_string(&["x", ""], 1), "1");
        let g = [0x98, 0x58, 0x4E, 0xEE, 0x14, 0x39, 0x59, 0x42, 0x9D, 0x6E, 0xDC, 0x7B, 0xD7, 0x94, 0x03, 0xCF];
        assert_eq!(raw_le_guid_to_string(&g), "EE4E5898-3914-4259-9D6E-DC7BD79403CF");
    }
}
