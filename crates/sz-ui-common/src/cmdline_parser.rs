//! Port of 7z2606-src/CPP/Common/CommandLineParser.cpp (switch parser used by the console UI).

/// NSwitchType.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchType {
    Simple,
    Minus,
    String,
    Char,
}

/// CSwitchForm.
#[derive(Debug, Clone, Copy)]
pub struct SwitchForm {
    pub key: &'static str,
    pub kind: SwitchType,
    pub multi: bool,
    pub min_len: usize,
    pub post_char_set: &'static str,
}

impl SwitchForm {
    pub const fn simple(key: &'static str) -> Self {
        SwitchForm { key, kind: SwitchType::Simple, multi: false, min_len: 0, post_char_set: "" }
    }
    pub const fn minus(key: &'static str) -> Self {
        SwitchForm { key, kind: SwitchType::Minus, multi: false, min_len: 0, post_char_set: "" }
    }
    pub const fn string(key: &'static str, multi: bool, min_len: usize) -> Self {
        SwitchForm { key, kind: SwitchType::String, multi, min_len, post_char_set: "" }
    }
    pub const fn chr(key: &'static str, min_len: usize, set: &'static str) -> Self {
        SwitchForm { key, kind: SwitchType::Char, multi: false, min_len, post_char_set: set }
    }
}

/// CSwitchResult.
#[derive(Debug, Clone, Default)]
pub struct SwitchResult {
    pub there_is: bool,
    pub with_minus: bool,
    pub post_char_index: Option<usize>,
    pub post_strings: Vec<String>,
}

/// CParser.
#[derive(Debug, Default)]
pub struct Parser {
    switches: Vec<SwitchResult>,
    pub non_switch_strings: Vec<String>,
    /// NonSwitchStrings[StopSwitchIndex..] are after "--".
    pub stop_switch_index: Option<usize>,
    pub error_message: String,
    pub error_line: String,
}

impl std::ops::Index<usize> for Parser {
    type Output = SwitchResult;
    fn index(&self, i: usize) -> &SwitchResult {
        &self.switches[i]
    }
}

fn prefixed_nocase_ascii(s: &[char], key: &str) -> bool {
    let k: Vec<char> = key.chars().collect();
    if s.len() < k.len() {
        return false;
    }
    s.iter().zip(k.iter()).all(|(a, b)| a.to_ascii_lowercase() == b.to_ascii_lowercase())
}

impl Parser {
    pub fn new() -> Self {
        Self::default()
    }

    fn parse_string(&mut self, s: &str, forms: &[SwitchForm]) -> bool {
        let chars: Vec<char> = s.chars().collect();
        if chars.is_empty() || chars[0] != '-' {
            return false;
        }
        let mut pos = 1usize;
        let mut switch_index = 0usize;
        let mut max_len: isize = -1;
        for (i, f) in forms.iter().enumerate() {
            let switch_len = f.key.chars().count();
            if switch_len as isize <= max_len || pos + switch_len > chars.len() {
                continue;
            }
            if prefixed_nocase_ascii(&chars[pos..], f.key) {
                switch_index = i;
                max_len = switch_len as isize;
            }
        }
        if max_len < 0 {
            self.error_message = "Unknown switch:".into();
            return false;
        }
        pos += max_len as usize;
        let form = forms[switch_index];
        let sw = &mut self.switches[switch_index];
        if !form.multi && sw.there_is {
            self.error_message = "Multiple instances for switch:".into();
            return false;
        }
        sw.there_is = true;
        let rem = chars.len() - pos;
        if rem < form.min_len {
            self.error_message = "Too short switch:".into();
            return false;
        }
        sw.with_minus = false;
        sw.post_char_index = None;
        match form.kind {
            SwitchType::Minus => {
                if rem == 1 {
                    sw.with_minus = chars[pos] == '-';
                    if sw.with_minus {
                        return true;
                    }
                    self.error_message = "Incorrect switch postfix:".into();
                    return false;
                }
            }
            SwitchType::Char => {
                if rem == 1 {
                    let c = chars[pos];
                    if c.is_ascii() {
                        if let Some(i) = form.post_char_set.find(c) {
                            sw.post_char_index = Some(i);
                            return true;
                        }
                    }
                    self.error_message = "Incorrect switch postfix:".into();
                    return false;
                }
            }
            SwitchType::String => {
                sw.post_strings.push(chars[pos..].iter().collect());
                return true;
            }
            SwitchType::Simple => {}
        }
        if pos != chars.len() {
            self.error_message = "Too long switch:".into();
            return false;
        }
        true
    }

    /// ParseStrings. Returns false on error (`error_message` / `error_line` are set).
    pub fn parse_strings(&mut self, forms: &[SwitchForm], args: &[String]) -> bool {
        self.stop_switch_index = None;
        self.error_message.clear();
        self.error_line.clear();
        self.non_switch_strings.clear();
        self.switches = vec![SwitchResult::default(); forms.len()];
        for s in args {
            if self.stop_switch_index.is_none() {
                if s == "--" {
                    self.stop_switch_index = Some(self.non_switch_strings.len());
                    continue;
                }
                if s.starts_with('-') {
                    if self.parse_string(s, forms) {
                        continue;
                    }
                    self.error_line = s.clone();
                    return false;
                }
            }
            self.non_switch_strings.push(s.clone());
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const FORMS: &[SwitchForm] = &[
        SwitchForm::simple("y"),
        SwitchForm::chr("ao", 1, "asut"),
        SwitchForm::string("m", true, 1),
        SwitchForm::string("mmt", true, 0),
        SwitchForm::minus("spe"),
        SwitchForm::chr("r", 0, "0-"),
    ];
    #[test]
    fn parse() {
        let mut p = Parser::new();
        let args: Vec<String> = ["x", "-y", "-aos", "-mx=9", "-mmt4", "-spe", "-r-", "a.zip", "--", "-b"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(p.parse_strings(FORMS, &args));
        assert!(p[0].there_is);
        assert_eq!(p[1].post_char_index, Some(1));
        assert_eq!(p[2].post_strings, vec!["x=9".to_string()]);
        assert_eq!(p[3].post_strings, vec!["4".to_string()]);
        assert!(p[4].there_is && !p[4].with_minus);
        assert_eq!(p[5].post_char_index, Some(1));
        assert_eq!(p.non_switch_strings, vec!["x", "a.zip", "-b"]);
        assert_eq!(p.stop_switch_index, Some(2));
        let mut p = Parser::new();
        assert!(!p.parse_strings(FORMS, &["-q".to_string()]));
        assert_eq!(p.error_message, "Unknown switch:");
    }
}
