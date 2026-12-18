//! Port of 7z2606-src/CPP/7zip/Archive/SplitHandler.cpp and CSplitVolName from
//! CPP/7zip/Archive/Common/MultiStream.h (`.001` / `.aa` split files joined into one item).

use std::sync::Arc;
use sz_core::stream::MultiInStream;
use sz_core::{ArcInfo, AskMode, ExtractCallback, InArchive, InStreamRef, OpResult, OpenCallback, PropId, PropValue, Result, SzError};

/// CSplitVolName: generates the names of the following volumes.
#[derive(Debug, Clone, Default)]
pub struct SplitVolName {
    pub changed: Vec<char>,
    /// `name[..changed_pos]` is the unchanged part.
    pub name: Vec<char>,
    pub changed_pos: usize,
    /// 0: both modes; -1: sequential mode (7-Zip style); > 0: skip mode (linux split style).
    pub spec_pos: i32,
    /// '0', 'a' or 'A'.
    pub postfix_char: char,
    pub is_complicated: bool,
}

impl SplitVolName {
    pub fn new(name: &str) -> Self {
        SplitVolName { name: name.chars().collect(), ..Default::default() }
    }

    pub fn is_latin_postfix(&self) -> bool {
        self.postfix_char != '0'
    }

    fn add_postfix_2chars(&mut self) {
        self.changed.push(self.postfix_char);
        self.changed.push(self.postfix_char);
        self.spec_pos += 1;
    }

    /// ParseName.
    pub fn parse_name(&mut self) -> bool {
        let n = &self.name;
        if n.len() < 2 {
            return false;
        }
        let mut pos = n.len() - 2;
        if n[pos].eq_ignore_ascii_case(&'a') && n[pos + 1].eq_ignore_ascii_case(&'a') {
            self.postfix_char = *n.last().unwrap();
            while pos > 0 {
                if !n[pos - 1].eq_ignore_ascii_case(&'a') {
                    break;
                }
                pos -= 1;
            }
        } else {
            self.postfix_char = '0';
            pos += 1;
            let c = n[pos];
            if c != '0' && c != '1' {
                return false;
            }
            while pos > 0 {
                if n[pos - 1] != '0' {
                    break;
                }
                pos -= 1;
            }
            if n.len() - pos < 2 || pos == 0 || n[pos - 1] != '.' {
                return false;
            }
        }
        self.changed_pos = pos;
        self.changed = n[pos..].to_vec();
        true
    }

    /// Generate_SubName.
    pub fn generate_sub_name(&self) -> String {
        let mut len = self.changed_pos;
        if len > 0 && self.name[len - 1] == '.' {
            len -= 1;
        }
        if len == 0 { "file".to_string() } else { self.name[..len].iter().collect() }
    }

    /// GetNextName. Returns false to stop volume processing.
    pub fn get_next_name(&mut self) -> bool {
        self.is_complicated = false;
        let mut i = self.changed.len();
        loop {
            i -= 1;
            let mut c = self.changed[i];
            if self.is_latin_postfix() {
                if (c as u32 | 0x20) != 'z' as u32 {
                    c = char::from_u32(c as u32 + 1).unwrap_or(c);
                    self.changed[i] = c;
                    if (c as u32 | 0x20) != 'z' as u32 {
                        return true;
                    }
                    break;
                }
                c = char::from_u32(c as u32 - ('z' as u32 - 'a' as u32)).unwrap_or(c);
                self.changed[i] = c;
                if i == 0 {
                    return false; // stop volume processing
                }
            } else {
                if c != '9' {
                    c = char::from_u32(c as u32 + 1).unwrap_or(c);
                    self.changed[i] = c;
                    if c != '9' {
                        return true;
                    }
                    break;
                }
                self.changed[i] = '0';
                if i == 0 {
                    self.spec_pos = -1;
                    self.changed.insert(0, '1');
                    return true;
                }
            }
        }
        if i as i32 != self.spec_pos {
            return true;
        }
        if i == 0 {
            self.is_complicated = true;
        } else {
            self.add_postfix_2chars();
        }
        true
    }

    /// GenerateName.
    pub fn generate_name(&mut self) {
        self.name.truncate(self.changed_pos);
        self.name.extend_from_slice(&self.changed);
    }

    pub fn name_string(&self) -> String {
        self.name.iter().collect()
    }
}

const ARC_PROPS: &[PropId] = &[PropId::NumVolumes, PropId::TotalPhySize];
const PROPS: &[PropId] = &[PropId::Path, PropId::Size];

/// Split volumes handler.
#[derive(Default)]
pub struct SplitHandler {
    vols: Vec<(InStreamRef, u64)>,
    total_size: u64,
    sub_name: String,
    joined: Option<InStreamRef>,
}

impl SplitHandler {
    pub fn new() -> Self {
        Self::default()
    }

    fn open2(&mut self, stream: InStreamRef, cb: &dyn OpenCallback) -> Result<()> {
        let name = cb.archive_name().ok_or(SzError::NotArchive)?;
        let mut seq = SplitVolName::new(&name);
        if !seq.parse_name() {
            return Err(SzError::NotArchive);
        }
        self.sub_name = seq.generate_sub_name();
        let mut stream = Some(stream);
        while let Some(s) = stream.take() {
            let size = s.size()?;
            self.vols.push((s, size));
            self.total_size = self.total_size.checked_add(size).ok_or(SzError::NotArchive)?;
            cb.open_set_completed(Some(self.vols.len() as u64), None)?;
            if !seq.get_next_name() {
                break;
            }
            seq.generate_name();
            let mut next = cb.volume_stream(&seq.name_string());
            if next.is_none() && seq.is_complicated {
                seq.add_postfix_2chars();
                seq.generate_name();
                next = cb.volume_stream(&seq.name_string());
            }
            stream = next;
        }
        // for the single volume case, only 7-Zip style files with a dot are allowed: "*.001"
        if self.vols.len() == 1 && (seq.changed_pos == 0 || seq.is_latin_postfix()) {
            return Err(SzError::NotArchive);
        }
        let joined = MultiInStream::new(self.vols.iter().map(|(s, _)| s.clone()).collect())?;
        self.joined = Some(Arc::new(joined));
        Ok(())
    }
}

impl InArchive for SplitHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        let r = self.open2(stream, cb);
        if r.is_err() {
            self.close();
        }
        r
    }

    fn close(&mut self) {
        *self = Self::default();
    }

    fn num_items(&self) -> u32 {
        if self.vols.is_empty() { 0 } else { 1 }
    }

    fn item_property(&self, _index: u32, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::Path => PropValue::Str(self.sub_name.clone()),
            PropId::Size | PropId::PackSize => PropValue::U64(self.total_size),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::MainSubfile => PropValue::U32(0),
            PropId::PhySize => match self.vols.first() {
                Some(v) => PropValue::U64(v.1),
                None => PropValue::Empty,
            },
            PropId::TotalPhySize => PropValue::U64(self.total_size),
            PropId::NumVolumes => PropValue::U32(self.vols.len() as u32),
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        ARC_PROPS
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        if let Some(ind) = indices {
            if ind.is_empty() {
                return Ok(());
            }
            if ind.len() != 1 || ind[0] != 0 {
                return Err(SzError::InvalidArg("split archives have one item".into()));
            }
        }
        cb.set_total(self.total_size);
        let mode = if test { AskMode::Test } else { AskMode::Extract };
        let mut out = cb.get_stream(0, mode)?;
        if !test && out.is_none() {
            return Ok(());
        }
        cb.prepare(0, mode)?;
        let mut op_res = OpResult::Ok;
        let mut buf = vec![0u8; 1 << 20];
        let mut in_size = 0u64;
        for (s, size) in &self.vols {
            let mut done = 0u64;
            loop {
                let n = s.read_at(done, &mut buf)?;
                if n == 0 {
                    break;
                }
                if let Some(w) = out.as_mut() {
                    w.write_all(&buf[..n])?;
                }
                done += n as u64;
                cb.set_completed(in_size + done)?;
            }
            if done != *size {
                op_res = OpResult::DataError;
            }
            in_size += done;
            cb.set_completed(in_size)?;
        }
        drop(out);
        cb.set_operation_result(0, op_res, false)
    }

    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        if index != 0 {
            return Err(SzError::InvalidArg("index".into()));
        }
        Ok(self.joined.clone())
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(SplitHandler::new())
}

/// REGISTER_ARC_I_NO_SIG("Split", "001", NULL, 0xEA, 0, 0, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "Split",
        ext: "001",
        add_ext: "",
        id: 0xEA,
        signatures: &[],
        signature_offset: 0,
        flags: 0,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seq_names(first: &str, n: usize) -> Vec<String> {
        let mut s = SplitVolName::new(first);
        assert!(s.parse_name(), "{first}");
        let mut v = vec![s.name_string()];
        for _ in 1..n {
            if !s.get_next_name() {
                break;
            }
            s.generate_name();
            v.push(s.name_string());
        }
        v
    }

    #[test]
    fn names() {
        assert_eq!(seq_names("a.zip.001", 3), ["a.zip.001", "a.zip.002", "a.zip.003"]);
        assert_eq!(seq_names("x.001", 11)[8..], ["x.009", "x.010", "x.011"]);
        assert_eq!(seq_names("x.01", 100)[98..], ["x.99", "x.100"]);
        assert!(!SplitVolName::new("x.009").parse_name());
        assert_eq!(seq_names("xaa", 3), ["xaa", "xab", "xac"]);
        assert_eq!(seq_names("xaa", 27)[24..], ["xay", "xaz", "xba"]);
        let mut s = SplitVolName::new("a.zip.001");
        s.parse_name();
        assert_eq!(s.generate_sub_name(), "a.zip");
        let mut s = SplitVolName::new(".001");
        assert!(s.parse_name());
        assert_eq!(s.generate_sub_name(), "file");
        let mut s = SplitVolName::new("abc.txt");
        assert!(!s.parse_name());
        let mut s = SplitVolName::new("xaa");
        s.parse_name();
        assert_eq!(s.generate_sub_name(), "x");
    }
}
