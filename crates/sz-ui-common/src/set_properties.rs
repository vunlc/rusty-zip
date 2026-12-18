//! Port of 7z2606-src/CPP/7zip/UI/Common/SetProperties.cpp: converts `-m` switch strings
//! (`name[=value]`) into (name, PropValue) pairs for ISetProperties.

use sz_core::PropValue;

/// CProperty: one `-m` switch split at the first '='.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Property {
    pub name: String,
    pub value: String,
}

impl Property {
    /// Parses "name=value" / "name".
    pub fn parse(s: &str) -> Self {
        match s.find('=') {
            Some(i) => Property { name: s[..i].to_string(), value: s[i + 1..].to_string() },
            None => Property { name: s.to_string(), value: String::new() },
        }
    }
}

fn parse_number_string(s: &str) -> PropValue {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return PropValue::Str(s.to_string());
    }
    match s.parse::<u64>() {
        Ok(v) if v <= u32::MAX as u64 => PropValue::U32(v as u32),
        Ok(v) => PropValue::U64(v),
        // ConvertStringToUInt64 stops at overflow; treat as string
        Err(_) => PropValue::Str(s.to_string()),
    }
}

/// SetProperties: name/value conversion. A trailing '-' / '+' on a value-less name becomes
/// `Bool(false)` / `Bool(true)`; numeric values become U32/U64; others stay strings.
pub fn convert_properties(props: &[Property]) -> Vec<(String, PropValue)> {
    props
        .iter()
        .map(|p| {
            let mut name = p.name.clone();
            let v = if p.value.is_empty() {
                match name.chars().last() {
                    Some('-') => {
                        name.pop();
                        PropValue::Bool(false)
                    }
                    Some('+') => {
                        name.pop();
                        PropValue::Bool(true)
                    }
                    _ => PropValue::Empty,
                }
            } else {
                parse_number_string(&p.value)
            };
            (name, v)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn conv() {
        let p: Vec<Property> = ["x=9", "mt=4", "m=Deflate", "he+", "tm-", "0=LZMA2", "d=64m", "s"]
            .iter()
            .map(|s| Property::parse(s))
            .collect();
        let v = convert_properties(&p);
        assert_eq!(v[0], ("x".into(), PropValue::U32(9)));
        assert_eq!(v[1], ("mt".into(), PropValue::U32(4)));
        assert_eq!(v[2], ("m".into(), PropValue::Str("Deflate".into())));
        assert_eq!(v[3], ("he".into(), PropValue::Bool(true)));
        assert_eq!(v[4], ("tm".into(), PropValue::Bool(false)));
        assert_eq!(v[5], ("0".into(), PropValue::Str("LZMA2".into())));
        assert_eq!(v[6], ("d".into(), PropValue::Str("64m".into())));
        assert_eq!(v[7], ("s".into(), PropValue::Empty));
    }
}
