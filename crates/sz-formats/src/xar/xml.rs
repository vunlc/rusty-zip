//! Port of 7z2606-src/CPP/Common/MyXml.{h,cpp} (the small XML parser used by the Dmg and Xar
//! handlers). Strings are kept as raw bytes (AString), exactly as 7-Zip does.

#[derive(Debug, Clone, Default)]
pub struct XmlProp {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct XmlItem {
    pub name: Vec<u8>,
    pub is_tag: bool,
    pub props: Vec<XmlProp>,
    pub sub_items: Vec<XmlItem>,
}

#[inline]
fn is_valid_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'-'
}

#[inline]
fn is_space_char(c: u8) -> bool {
    c == b' ' || c == b'\t' || c == 0x0D || c == 0x0A
}

/// NUL-terminated cursor: reading past the end yields 0 (like the C string the parser walks).
struct Cur<'a> {
    s: &'a [u8],
    p: usize,
}

impl Cur<'_> {
    #[inline]
    fn at(&self, off: usize) -> u8 {
        self.s.get(self.p + off).copied().unwrap_or(0)
    }
    #[inline]
    fn c(&self) -> u8 {
        self.at(0)
    }
    #[inline]
    fn skip_spaces(&mut self) {
        while is_space_char(self.c()) {
            self.p += 1;
        }
    }
}

impl XmlItem {
    pub fn is_tagged(&self, tag: &str) -> bool {
        self.is_tag && self.name == tag.as_bytes()
    }

    pub fn find_prop(&self, name: &str) -> Option<usize> {
        self.props.iter().position(|p| p.name == name.as_bytes())
    }

    pub fn get_prop_val(&self, name: &str) -> Vec<u8> {
        self.find_prop(name).map(|i| self.props[i].value.clone()).unwrap_or_default()
    }

    pub fn find_sub_tag(&self, tag: &str) -> Option<usize> {
        self.sub_items.iter().position(|s| s.is_tagged(tag))
    }

    pub fn find_sub_tag_ptr(&self, tag: &str) -> Option<&XmlItem> {
        self.sub_items.iter().find(|s| s.is_tagged(tag))
    }

    /// GetSubString: the text of a single non-tag child, else empty.
    pub fn get_sub_string(&self) -> Vec<u8> {
        self.get_sub_string_ptr().map(|s| s.to_vec()).unwrap_or_default()
    }

    pub fn get_sub_string_ptr(&self) -> Option<&[u8]> {
        if self.sub_items.len() == 1 && !self.sub_items[0].is_tag { Some(&self.sub_items[0].name) } else { None }
    }

    pub fn get_sub_string_for_tag(&self, tag: &str) -> Vec<u8> {
        self.find_sub_tag_ptr(tag).map(|i| i.get_sub_string()).unwrap_or_default()
    }

    /// CXmlItem::ParseItem. Returns `false` on syntax error.
    fn parse_item(&mut self, s: &mut Cur, num_allowed_levels: i32) -> bool {
        s.skip_spaces();
        let beg = s.p;
        loop {
            let c = s.c();
            if c == 0 || c == b'<' {
                break;
            }
            s.p += 1;
        }
        if s.c() == 0 {
            return false;
        }
        if s.p != beg {
            self.is_tag = false;
            self.name = s.s[beg..s.p].to_vec();
            return true;
        }
        self.is_tag = true;
        s.p += 1;
        s.skip_spaces();
        let beg = s.p;
        while is_valid_char(s.c()) {
            s.p += 1;
        }
        if s.p == beg || s.c() == 0 {
            return false;
        }
        self.name = s.s[beg..s.p].to_vec();
        loop {
            let beg = s.p;
            s.skip_spaces();
            if s.c() == b'/' {
                s.p += 1;
                if s.c() != b'>' {
                    return false;
                }
                s.p += 1;
                return true;
            }
            if s.c() == b'>' {
                s.p += 1;
                if num_allowed_levels == 0 {
                    return false;
                }
                self.sub_items.clear();
                loop {
                    s.skip_spaces();
                    if s.c() == b'<' && s.at(1) == b'/' {
                        break;
                    }
                    let mut item = XmlItem::default();
                    if !item.parse_item(s, num_allowed_levels - 1) {
                        return false;
                    }
                    self.sub_items.push(item);
                }
                s.p += 2;
                for &ch in &self.name {
                    if s.c() != ch {
                        return false;
                    }
                    s.p += 1;
                }
                if s.c() != b'>' {
                    return false;
                }
                s.p += 1;
                return true;
            }
            if beg == s.p {
                return false;
            }
            // ReadProperty
            let beg = s.p;
            while is_valid_char(s.c()) {
                s.p += 1;
            }
            if s.p == beg {
                return false;
            }
            let name = s.s[beg..s.p].to_vec();
            s.skip_spaces();
            if s.c() != b'=' {
                return false;
            }
            s.p += 1;
            s.skip_spaces();
            if s.c() != b'"' {
                return false;
            }
            s.p += 1;
            let beg = s.p;
            loop {
                let c = s.c();
                if c == 0 {
                    return false;
                }
                if c == b'"' {
                    break;
                }
                s.p += 1;
            }
            self.props.push(XmlProp { name, value: s.s[beg..s.p].to_vec() });
            s.p += 1;
        }
    }
}

fn skip_header(s: &mut Cur, start: &[u8], end: &[u8]) -> bool {
    s.skip_spaces();
    let rest = &s.s[s.p.min(s.s.len())..];
    if rest.starts_with(start) {
        match rest.windows(end.len()).position(|w| w == end) {
            Some(i) => s.p += i + end.len(),
            None => return false,
        }
    }
    true
}

#[derive(Debug, Clone, Default)]
pub struct Xml {
    pub root: XmlItem,
}

impl Xml {
    /// CXml::Parse. `s` is treated as a C string (parsing stops at the first NUL byte).
    pub fn parse(&mut self, s: &[u8]) -> bool {
        let s = match s.iter().position(|&b| b == 0) {
            Some(n) => &s[..n],
            None => s,
        };
        let mut cur = Cur { s, p: 0 };
        if !skip_header(&mut cur, b"<?xml", b"?>") {
            return false;
        }
        if !skip_header(&mut cur, b"<!DOCTYPE", b">") {
            return false;
        }
        if !self.root.parse_item(&mut cur, 1000) || !self.root.is_tag {
            return false;
        }
        cur.skip_spaces();
        cur.c() == 0 && cur.p >= s.len()
    }
}

/// z7_xml_DecodeString: decodes `&#N;` (1..127), `&amp;`, `&lt;`, `&gt;`, `&apos;`, `&quot;`.
pub fn xml_decode_string(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut p = 0usize;
    let at = |i: usize| s.get(i).copied().unwrap_or(0);
    while p < s.len() {
        let mut c = s[p];
        p += 1;
        if c == 0 {
            break;
        }
        if c == b'&' {
            if at(p) == b'#' {
                // ConvertStringToUInt32: decimal digits
                let mut q = p + 1;
                let mut num: u64 = 0;
                let mut overflow = false;
                while at(q).is_ascii_digit() {
                    num = num * 10 + (at(q) - b'0') as u64;
                    if num > u32::MAX as u64 {
                        overflow = true;
                    }
                    q += 1;
                }
                let number = if overflow { 0 } else { num as u32 };
                if at(q) == b';' && number != 0 && number <= 127 {
                    p = q + 1;
                    c = number as u8;
                }
            } else if s[p..].starts_with(b"amp;") {
                p += 4;
            } else if s[p..].starts_with(b"lt;") {
                p += 3;
                c = b'<';
            } else if s[p..].starts_with(b"gt;") {
                p += 3;
                c = b'>';
            } else if s[p..].starts_with(b"apos;") {
                p += 5;
                c = b'\'';
            } else if s[p..].starts_with(b"quot;") {
                p += 5;
                c = b'"';
            }
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_plist() {
        let x = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>a</key>
  <string> (Apple_Free : 3)</string>
  <empty/>
</dict>
</plist>
"#;
        let mut xml = Xml::default();
        assert!(xml.parse(x));
        assert!(xml.root.is_tagged("plist"));
        assert_eq!(xml.root.get_prop_val("version"), b"1.0");
        let d = xml.root.find_sub_tag_ptr("dict").unwrap();
        assert_eq!(d.sub_items.len(), 3);
        assert_eq!(d.sub_items[1].get_sub_string(), b"(Apple_Free : 3)");
        assert!(!Xml::default().parse(b"<a><b></a>"));
        assert_eq!(xml_decode_string(b"a&amp;b&lt;&#65;&#0;"), b"a&b<A&#0;");
    }
}
