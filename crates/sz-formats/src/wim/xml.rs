//! Port of 7z2606-src/CPP/Common/MyXml.{h,cpp}: the tiny XML parser / writer used by the
//! WIM handler. Works on UTF-8 bytes (AString in the original); the end of the slice plays
//! the role of the terminating NUL.

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XmlProp {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XmlItem {
    pub name: String,
    pub is_tag: bool,
    pub props: Vec<XmlProp>,
    pub sub_items: Vec<XmlItem>,
}

fn is_valid_char(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'-'
}

fn is_space_char(c: u8) -> bool {
    c == b' ' || c == b'\t' || c == 0x0D || c == 0x0A
}

#[inline]
fn at(s: &[u8], i: usize) -> u8 {
    if i < s.len() { s[i] } else { 0 }
}

fn skip_spaces(s: &[u8], mut i: usize) -> usize {
    while is_space_char(at(s, i)) {
        i += 1;
    }
    i
}

fn str_from(s: &[u8], beg: usize, end: usize) -> String {
    crate::common::utf_convert::utf8_to_unicode(&s[beg..end])
}

impl XmlItem {
    pub fn find_prop(&self, prop_name: &str) -> Option<usize> {
        self.props.iter().position(|p| p.name == prop_name)
    }

    pub fn get_prop_val(&self, prop_name: &str) -> String {
        match self.find_prop(prop_name) {
            Some(i) => self.props[i].value.clone(),
            None => String::new(),
        }
    }

    pub fn is_tagged(&self, tag: &str) -> bool {
        self.is_tag && self.name == tag
    }

    pub fn find_sub_tag(&self, tag: &str) -> Option<usize> {
        self.sub_items.iter().position(|it| it.is_tagged(tag))
    }

    pub fn find_sub_tag_ptr(&self, tag: &str) -> Option<&XmlItem> {
        self.sub_items.iter().find(|it| it.is_tagged(tag))
    }

    pub fn get_sub_string(&self) -> String {
        if self.sub_items.len() == 1 {
            let item = &self.sub_items[0];
            if !item.is_tag {
                return item.name.clone();
            }
        }
        String::new()
    }

    pub fn get_sub_string_for_tag(&self, tag: &str) -> String {
        match self.find_sub_tag_ptr(tag) {
            Some(item) => item.get_sub_string(),
            None => String::new(),
        }
    }

    /// ParseItem: returns the position after the item, or `None` on error.
    fn parse_item(&mut self, s: &[u8], mut i: usize, num_allowed_levels: i32) -> Option<usize> {
        i = skip_spaces(s, i);
        let mut beg = i;
        loop {
            let c = at(s, i);
            if c == 0 || c == b'<' {
                break;
            }
            i += 1;
            let c = at(s, i);
            if c == 0 || c == b'<' {
                break;
            }
            i += 1;
        }
        if at(s, i) == 0 {
            return None;
        }
        {
            let num = i - beg;
            if num != 0 {
                self.is_tag = false;
                self.name = str_from(s, beg, i);
                return Some(i);
            }
        }
        self.is_tag = true;
        i += 1;
        i = skip_spaces(s, i);
        beg = i;
        while is_valid_char(at(s, i)) {
            i += 1;
        }
        if i == beg || at(s, i) == 0 {
            return None;
        }
        self.name = str_from(s, beg, i);
        loop {
            beg = i;
            i = skip_spaces(s, i);
            if at(s, i) == b'/' {
                i += 1;
                if at(s, i) != b'>' {
                    return None;
                }
                return Some(i + 1);
            }
            if at(s, i) == b'>' {
                i += 1;
                if num_allowed_levels == 0 {
                    return None;
                }
                self.sub_items.clear();
                loop {
                    i = skip_spaces(s, i);
                    if at(s, i) == b'<' && at(s, i + 1) == b'/' {
                        break;
                    }
                    let mut item = XmlItem::default();
                    let r = item.parse_item(s, i, num_allowed_levels - 1);
                    self.sub_items.push(item);
                    i = r?;
                }
                i += 2;
                for &b in self.name.as_bytes() {
                    if at(s, i) != b {
                        return None;
                    }
                    i += 1;
                }
                if at(s, i) != b'>' {
                    return None;
                }
                return Some(i + 1);
            }
            if beg == i {
                return None;
            }
            // ReadProperty
            beg = i;
            while is_valid_char(at(s, i)) {
                i += 1;
            }
            if i == beg {
                return None;
            }
            let mut prop = XmlProp { name: str_from(s, beg, i), value: String::new() };
            i = skip_spaces(s, i);
            if at(s, i) != b'=' {
                return None;
            }
            i += 1;
            i = skip_spaces(s, i);
            if at(s, i) != b'"' {
                return None;
            }
            i += 1;
            beg = i;
            loop {
                let c = at(s, i);
                if c == 0 {
                    return None;
                }
                if c == b'"' {
                    break;
                }
                i += 1;
            }
            prop.value = str_from(s, beg, i);
            self.props.push(prop);
            i += 1;
        }
    }

    /// AppendTo.
    pub fn append_to(&self, s: &mut String) {
        if self.is_tag {
            s.push('<');
        }
        s.push_str(&self.name);
        if self.is_tag {
            for prop in &self.props {
                s.push(' ');
                s.push_str(&prop.name);
                s.push('=');
                s.push('"');
                s.push_str(&prop.value);
                s.push('"');
            }
            s.push('>');
        }
        for (i, item) in self.sub_items.iter().enumerate() {
            if i != 0 && !self.sub_items[i - 1].is_tag {
                s.push(' ');
            }
            item.append_to(s);
        }
        if self.is_tag {
            s.push('<');
            s.push('/');
            s.push_str(&self.name);
            s.push('>');
        }
    }
}

fn skip_header(s: &[u8], i: usize, start_string: &[u8], end_string: &[u8]) -> Option<usize> {
    let i = skip_spaces(s, i);
    // the original works on NUL-terminated strings
    let rest = &s[i.min(s.len())..];
    let rest = match rest.iter().position(|&b| b == 0) {
        Some(p) => &rest[..p],
        None => rest,
    };
    if rest.starts_with(start_string) {
        let p = rest.windows(end_string.len()).position(|w| w == end_string)?;
        return Some(i + p + end_string.len());
    }
    Some(i)
}

/// CXml.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Xml {
    pub root: XmlItem,
}

impl Xml {
    pub fn parse(&mut self, s: &[u8]) -> bool {
        // AString stops at the first NUL
        let s = match s.iter().position(|&b| b == 0) {
            Some(p) => &s[..p],
            None => s,
        };
        let Some(i) = skip_header(s, 0, b"<?xml", b"?>") else { return false };
        let Some(i) = skip_header(s, i, b"<!DOCTYPE", b">") else { return false };
        let Some(i) = self.root.parse_item(s, i, 1000) else { return false };
        if !self.root.is_tag {
            return false;
        }
        let i = skip_spaces(s, i);
        i >= s.len()
    }
}

/// z7_xml_DecodeString.
pub fn xml_decode_string(temp: &str) -> String {
    let p = temp.as_bytes();
    let mut dest = Vec::with_capacity(p.len());
    let mut i = 0;
    while i < p.len() {
        let mut c = p[i];
        i += 1;
        if c == 0 {
            break;
        }
        if c == b'&' {
            let rest = &p[i..];
            if rest.first() == Some(&b'#') {
                let (num, len) = crate::common::method_props::parse_u32_prefix(std::str::from_utf8(&rest[1..]).unwrap_or(""));
                if rest.get(1 + len) == Some(&b';') && num != 0 && num <= 127 {
                    i += 1 + len + 1;
                    c = num as u8;
                }
            } else if rest.starts_with(b"amp;") {
                i += 4;
            } else if rest.starts_with(b"lt;") {
                i += 3;
                c = b'<';
            } else if rest.starts_with(b"gt;") {
                i += 3;
                c = b'>';
            } else if rest.starts_with(b"apos;") {
                i += 5;
                c = b'\'';
            } else if rest.starts_with(b"quot;") {
                i += 5;
                c = b'"';
            }
        }
        dest.push(c);
    }
    crate::common::utf_convert::utf8_to_unicode(&dest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_append_round_trip() {
        let src = "<WIM><TOTALBYTES>123</TOTALBYTES><IMAGE INDEX=\"1\"><NAME>x y</NAME></IMAGE></WIM>";
        let mut x = Xml::default();
        assert!(x.parse(src.as_bytes()));
        assert_eq!(x.root.name, "WIM");
        let img = x.root.find_sub_tag_ptr("IMAGE").unwrap();
        assert_eq!(img.get_prop_val("INDEX"), "1");
        assert_eq!(img.get_sub_string_for_tag("NAME"), "x y");
        let mut out = String::new();
        x.root.append_to(&mut out);
        assert_eq!(out, src);
        assert!(!Xml::default().parse(b"<WIM><A></B></WIM>"));
        assert!(Xml::default().parse(b"<?xml version=\"1.0\"?>\n<A/>"));
        assert_eq!(xml_decode_string("a&lt;b&amp;&#65;"), "a<b&A");
    }
}
