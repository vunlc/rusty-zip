//! Port of 7z2606-src/CPP/7zip/Archive/Rar/RarVol.h (`CVolumeName`: names of the next volumes,
//! `name.part01.rar` style or the old `name.rar`, `name.r00`, `name.r01` style).

fn is_digit(c: char) -> bool {
    c.is_ascii_digit()
}

/// `CVolumeName`.
#[derive(Debug, Clone)]
pub struct VolumeName {
    need_change_for_next: bool,
    before: Vec<char>,
    changed: Vec<char>,
    after: Vec<char>,
}

impl Default for VolumeName {
    fn default() -> Self {
        VolumeName { need_change_for_next: true, before: Vec::new(), changed: Vec::new(), after: Vec::new() }
    }
}

impl VolumeName {
    pub fn new() -> Self {
        Self::default()
    }

    /// `InitName(name, newStyle)`.
    pub fn init_name(&mut self, name: &str, new_style: bool) -> bool {
        self.need_change_for_next = true;
        self.after.clear();
        let name: Vec<char> = name.chars().collect();
        let mut base = name.clone();
        let dot_pos = name.iter().rposition(|&c| c == '.');

        if let Some(dot_pos) = dot_pos {
            let ext: String = name[dot_pos + 1..].iter().collect();
            if ext.eq_ignore_ascii_case("rar") {
                self.after = name[dot_pos..].to_vec();
                base.truncate(dot_pos);
            } else if ext.eq_ignore_ascii_case("exe") {
                self.after = ".rar".chars().collect();
                base.truncate(dot_pos);
            } else if !new_style
                && (ext.eq_ignore_ascii_case("000")
                    || ext.eq_ignore_ascii_case("001")
                    || ext.eq_ignore_ascii_case("r00")
                    || ext.eq_ignore_ascii_case("r01"))
            {
                self.changed = ext.chars().collect();
                self.before = name[..dot_pos + 1].to_vec();
                return true;
            }
        }

        if new_style {
            let mut k = base.len();
            while k != 0 {
                if is_digit(base[k - 1]) {
                    break;
                }
                k -= 1;
            }
            let mut i = k;
            while i != 0 {
                if !is_digit(base[i - 1]) {
                    break;
                }
                i -= 1;
            }
            if i != k {
                self.before = base[..i].to_vec();
                self.changed = base[i..k].to_vec();
                let mut a = base[k..].to_vec();
                a.extend_from_slice(&self.after);
                self.after = a;
                return true;
            }
        }

        self.after.clear();
        self.before = base;
        self.before.push('.');
        self.changed = "r00".chars().collect();
        self.need_change_for_next = false;
        true
    }

    /// `GetNextName`.
    pub fn get_next_name(&mut self) -> String {
        if self.need_change_for_next {
            let mut i = self.changed.len();
            if i == 0 {
                return String::new();
            }
            loop {
                i -= 1;
                let c = self.changed[i];
                if c == '9' {
                    self.changed[i] = '0';
                    if i == 0 {
                        self.changed.insert(0, '1');
                        break;
                    }
                    continue;
                }
                // c++ on a wchar_t
                self.changed[i] = char::from_u32(c as u32 + 1).unwrap_or(c);
                break;
            }
        }
        self.need_change_for_next = true;
        self.before.iter().chain(self.changed.iter()).chain(self.after.iter()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_style() {
        let mut v = VolumeName::new();
        assert!(v.init_name("arc.part1.rar", true));
        assert_eq!(v.get_next_name(), "arc.part2.rar");
        assert_eq!(v.get_next_name(), "arc.part3.rar");
        let mut v = VolumeName::new();
        v.init_name("a.part09.rar", true);
        assert_eq!(v.get_next_name(), "a.part10.rar");
        let mut v = VolumeName::new();
        v.init_name("a.part9.rar", true);
        assert_eq!(v.get_next_name(), "a.part10.rar");
    }

    #[test]
    fn old_style() {
        let mut v = VolumeName::new();
        v.init_name("arc.rar", false);
        assert_eq!(v.get_next_name(), "arc.r00");
        assert_eq!(v.get_next_name(), "arc.r01");
        let mut v = VolumeName::new();
        v.init_name("arc.r00", false);
        assert_eq!(v.get_next_name(), "arc.r01");
        let mut v = VolumeName::new();
        v.init_name("arc.exe", false);
        assert_eq!(v.get_next_name(), "arc.r00");
    }
}
