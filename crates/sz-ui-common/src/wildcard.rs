//! Port of 7z2606-src/CPP/Common/Wildcard.cpp (CCensor, CCensorNode, CItem, wildcard matching,
//! path splitting and file name comparison).
//!
//! Paths inside the censor use `/` as separator (the posix `WCHAR_PATH_SEPARATOR`).

use std::cmp::Ordering;
use std::sync::atomic::{AtomicBool, Ordering as AtOrd};

/// `g_CaseSensitive`. The reference 7zz built for macOS is case-sensitive (TARGET_OS_IPHONE is
/// defined by the Apple SDK headers), so we use the same default. `-ssc[-]` changes it.
static CASE_SENSITIVE: AtomicBool = AtomicBool::new(true);

pub fn case_sensitive() -> bool {
    CASE_SENSITIVE.load(AtOrd::Relaxed)
}

pub fn set_case_sensitive(v: bool) {
    CASE_SENSITIVE.store(v, AtOrd::Relaxed);
}

#[inline]
pub fn is_path_separ(c: char) -> bool {
    c == '/'
}

/// MyCharUpper.
#[inline]
pub fn char_upper(c: char) -> char {
    if c.is_ascii() {
        return c.to_ascii_uppercase();
    }
    let mut it = c.to_uppercase();
    match (it.next(), it.next()) {
        (Some(u), None) => u,
        _ => c,
    }
}

fn compare_path(s1: &str, s2: &str, nocase: bool) -> Ordering {
    let mut a = s1.chars();
    let mut b = s2.chars();
    loop {
        let c1 = a.next();
        let c2 = b.next();
        match (c1, c2) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) => {
                if x == y {
                    continue;
                }
                // 21.07: we parse PATH_SEPARATOR so: 0 < PATH_SEPARATOR < 1
                let mut x = if is_path_separ(x) { 0 } else { x as u32 };
                let mut y = if is_path_separ(y) { 0 } else { y as u32 };
                if nocase {
                    if x != 0 {
                        x = char_upper(char::from_u32(x).unwrap()) as u32;
                    }
                    if y != 0 {
                        y = char_upper(char::from_u32(y).unwrap()) as u32;
                    }
                }
                match x.cmp(&y) {
                    Ordering::Equal => continue,
                    o => return o,
                }
            }
        }
    }
}

/// CompareFileNames.
pub fn compare_file_names(s1: &str, s2: &str) -> Ordering {
    compare_path(s1, s2, !case_sensitive())
}

fn starts_with_nocase(s: &str, prefix: &str) -> bool {
    let mut a = s.chars();
    for p in prefix.chars() {
        match a.next() {
            Some(c) if c == p || char_upper(c) == char_upper(p) => {}
            _ => return false,
        }
    }
    true
}

/// IsPath1PrefixedByPath2.
pub fn is_path1_prefixed_by_path2(s1: &str, s2: &str) -> bool {
    if case_sensitive() { s1.starts_with(s2) } else { starts_with_nocase(s1, s2) }
}

/// EnhancedMaskTest: `?` - any char, `*` - any chars or empty.
fn enhanced_mask_test(mask: &[char], name: &[char], cs: bool) -> bool {
    let (mut mi, mut ni) = (0usize, 0usize);
    loop {
        let m = mask.get(mi).copied();
        let c = name.get(ni).copied();
        match m {
            None => return c.is_none(),
            Some('*') => {
                if enhanced_mask_test(&mask[mi + 1..], &name[ni..], cs) {
                    return true;
                }
                if c.is_none() {
                    return false;
                }
            }
            Some(m) => {
                match c {
                    None => return false,
                    Some(c) => {
                        if m != '?' && m != c && (cs || char_upper(m) != char_upper(c)) {
                            return false;
                        }
                    }
                }
                mi += 1;
            }
        }
        ni += 1;
    }
}

/// DoesWildcardMatchName.
pub fn does_wildcard_match_name(mask: &str, name: &str) -> bool {
    let m: Vec<char> = mask.chars().collect();
    let n: Vec<char> = name.chars().collect();
    enhanced_mask_test(&m, &n, case_sensitive())
}

/// DoesNameContainWildcard.
pub fn does_name_contain_wildcard(path: &str) -> bool {
    path.contains(['*', '?'])
}

/// SplitPathToParts.
pub fn split_path_to_parts(path: &str) -> Vec<String> {
    if path.is_empty() {
        return Vec::new();
    }
    path.split('/').map(str::to_string).collect()
}

/// SplitPathToParts_2: (dirPrefix with trailing separator, name).
pub fn split_path_to_parts_2(path: &str) -> (String, String) {
    match path.rfind('/') {
        Some(p) => (path[..=p].to_string(), path[p + 1..].to_string()),
        None => (String::new(), path.to_string()),
    }
}

/// SplitPathToParts_Smart: ignores dir delimiter at the end of path.
pub fn split_path_to_parts_smart(path: &str) -> (String, String) {
    let b = path.as_bytes();
    let mut p = b.len();
    if p != 0 {
        if b[p - 1] == b'/' {
            p -= 1;
        }
        while p != 0 && b[p - 1] != b'/' {
            p -= 1;
        }
    }
    (path[..p].to_string(), path[p..].to_string())
}

/// ExtractFileNameFromPath.
pub fn extract_file_name_from_path(path: &str) -> &str {
    match path.rfind('/') {
        Some(p) => &path[p + 1..],
        None => path,
    }
}

/// ExtractDirPrefixFromPath.
pub fn extract_dir_prefix_from_path(path: &str) -> &str {
    match path.rfind('/') {
        Some(p) => &path[..=p],
        None => "",
    }
}

/// NWildcard::kMark_*
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MarkMode {
    #[default]
    FileOrDir,
    StrictFile,
    StrictFileIfWildcard,
}

/// CCensorPathProps.
#[derive(Debug, Clone, Copy)]
pub struct CensorPathProps {
    pub recursive: bool,
    pub wildcard_matching: bool,
    pub mark_mode: MarkMode,
}

impl Default for CensorPathProps {
    fn default() -> Self {
        CensorPathProps { recursive: false, wildcard_matching: true, mark_mode: MarkMode::FileOrDir }
    }
}

/// NWildcard::CItem.
#[derive(Debug, Clone, PartialEq)]
pub struct CensorItem {
    pub path_parts: Vec<String>,
    pub recursive: bool,
    pub for_file: bool,
    pub for_dir: bool,
    pub wildcard_matching: bool,
}

impl CensorItem {
    pub fn are_all_allowed(&self) -> bool {
        self.for_file && self.for_dir && self.wildcard_matching && self.path_parts.len() == 1 && self.path_parts[0] == "*"
    }

    /// CItem::CheckPath.
    pub fn check_path(&self, path_parts: &[String], is_file: bool) -> bool {
        if !is_file && !self.for_dir {
            return false;
        }
        let delta = path_parts.len() as isize - self.path_parts.len() as isize;
        if delta < 0 {
            return false;
        }
        let mut start = 0isize;
        let mut finish = 0isize;
        if is_file {
            if !self.for_dir {
                if self.recursive {
                    start = delta;
                } else if delta != 0 {
                    return false;
                }
            }
            if !self.for_file && delta == 0 {
                return false;
            }
        }
        if self.recursive {
            finish = delta;
            if is_file && !self.for_file {
                finish = delta - 1;
            }
        }
        let mut d = start;
        while d <= finish {
            let mut ok = true;
            for (i, p) in self.path_parts.iter().enumerate() {
                let name = &path_parts[i + d as usize];
                let m = if self.wildcard_matching {
                    does_wildcard_match_name(p, name)
                } else {
                    compare_file_names(p, name) == Ordering::Equal
                };
                if !m {
                    ok = false;
                    break;
                }
            }
            if ok {
                return true;
            }
            d += 1;
        }
        false
    }
}

/// NWildcard::CCensorNode. The parent link of the C++ class is replaced by passing the chain of
/// ancestor nodes where needed ([`check_path_to_root`]).
#[derive(Debug, Clone, Default)]
pub struct CensorNode {
    pub name: String,
    pub sub_nodes: Vec<CensorNode>,
    pub include_items: Vec<CensorItem>,
    pub exclude_items: Vec<CensorItem>,
}

impl CensorNode {
    pub fn new(name: &str) -> Self {
        CensorNode { name: name.to_string(), ..Default::default() }
    }

    pub fn find_sub_node(&self, name: &str) -> Option<usize> {
        self.sub_nodes.iter().position(|n| compare_file_names(&n.name, name) == Ordering::Equal)
    }

    pub fn find_sub_node_or_add_new(&mut self, name: &str) -> &mut CensorNode {
        let i = match self.find_sub_node(name) {
            Some(i) => i,
            None => {
                self.sub_nodes.push(CensorNode::new(name));
                self.sub_nodes.len() - 1
            }
        };
        &mut self.sub_nodes[i]
    }

    pub fn are_all_allowed(&self) -> bool {
        if !self.name.is_empty()
            || !self.sub_nodes.is_empty()
            || !self.exclude_items.is_empty()
            || self.include_items.len() != 1
        {
            return false;
        }
        self.include_items[0].are_all_allowed()
    }

    fn add_item_simple(&mut self, include: bool, item: CensorItem) {
        if include {
            self.include_items.push(item);
        } else {
            self.exclude_items.push(item);
        }
    }

    /// CCensorNode::AddItem.
    pub fn add_item(&mut self, include: bool, mut item: CensorItem, ignore_wildcard_index: i32) {
        if item.path_parts.len() <= 1 {
            if !item.path_parts.is_empty() && item.wildcard_matching && !does_name_contain_wildcard(&item.path_parts[0]) {
                item.wildcard_matching = false;
            }
            self.add_item_simple(include, item);
            return;
        }
        let front = item.path_parts[0].clone();
        // WIN32 doesn't support wildcards in file names
        if item.wildcard_matching && ignore_wildcard_index != 0 && does_name_contain_wildcard(&front) {
            self.add_item_simple(include, item);
            return;
        }
        item.path_parts.remove(0);
        self.find_sub_node_or_add_new(&front).add_item(include, item, ignore_wildcard_index - 1);
    }

    /// Add_Wildcard.
    pub fn add_wildcard(&mut self) {
        let item = CensorItem {
            path_parts: vec!["*".into()],
            recursive: false,
            for_file: true,
            for_dir: true,
            wildcard_matching: true,
        };
        self.add_item(true, item, -1);
    }

    /// NeedCheckSubDirs: true if there are IncludeItems rules that affect items in subdirs.
    pub fn need_check_sub_dirs(&self) -> bool {
        self.include_items.iter().any(|i| i.recursive || i.path_parts.len() > 1)
    }

    pub fn are_there_include_items(&self) -> bool {
        !self.include_items.is_empty() || self.sub_nodes.iter().any(|n| n.are_there_include_items())
    }

    fn check_path_current(&self, include: bool, parts: &[String], is_file: bool) -> bool {
        let items = if include { &self.include_items } else { &self.exclude_items };
        items.iter().any(|i| i.check_path(parts, is_file))
    }

    /// CheckPathVect: returns `Some(include)` if the path is in the include/exclude lists,
    /// `None` if it is in neither. Doesn't check the parent nodes.
    pub fn check_path_vect(&self, parts: &[String], is_file: bool) -> Option<bool> {
        if self.check_path_current(false, parts, is_file) {
            return Some(false);
        }
        if parts.len() > 1 {
            if let Some(index) = self.find_sub_node(&parts[0]) {
                if let Some(r) = self.sub_nodes[index].check_path_vect(&parts[1..], is_file) {
                    return Some(r);
                }
            }
        }
        if self.check_path_current(true, parts, is_file) { Some(true) } else { None }
    }

    /// CensorNode_CheckPath semantic for a plain path: true when included and not excluded.
    pub fn check_path(&self, parts: &[String], is_file: bool) -> bool {
        self.check_path_vect(parts, is_file).unwrap_or(false)
    }

    /// ExtendExclude.
    pub fn extend_exclude(&mut self, from: &CensorNode) {
        self.exclude_items.extend(from.exclude_items.iter().cloned());
        for node in &from.sub_nodes {
            self.find_sub_node_or_add_new(&node.name).extend_exclude(node);
        }
    }
}

/// CCensorNode::CheckPathToRoot. `chain` is the list of nodes from the root to the current node
/// (the current node is last).
pub fn check_path_to_root(chain: &[&CensorNode], include: bool, parts: &[String], is_file: bool) -> bool {
    let mut parts: Vec<String> = parts.to_vec();
    let mut i = chain.len();
    while i > 0 {
        let node = chain[i - 1];
        if node.check_path_current(include, &parts, is_file) {
            return true;
        }
        if i == 1 {
            return false;
        }
        parts.insert(0, node.name.clone());
        i -= 1;
    }
    false
}

/// NWildcard::CPair.
#[derive(Debug, Clone, Default)]
pub struct CensorPair {
    pub prefix: String,
    pub head: CensorNode,
}

/// NWildcard::ECensorPathMode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CensorPathMode {
    /// absolute prefix as Prefix, remain path in Tree
    #[default]
    RelatPath,
    /// drive prefix as Prefix, remain path in Tree
    FullPath,
    /// full path in Tree
    AbsPath,
}

/// NWildcard::CCensorPath.
#[derive(Debug, Clone)]
pub struct CensorPath {
    pub path: String,
    pub include: bool,
    pub props: CensorPathProps,
}

/// NWildcard::CCensor.
#[derive(Debug, Clone, Default)]
pub struct Censor {
    pub pairs: Vec<CensorPair>,
    pub exclude_dir_items: bool,
    pub exclude_file_items: bool,
    pub censor_paths: Vec<CensorPath>,
}

fn get_num_prefix_parts(parts: &[String]) -> usize {
    if parts.is_empty() {
        return 0;
    }
    if parts[0].is_empty() { 1 } else { 0 }
}

impl Censor {
    pub fn all_are_relative(&self) -> bool {
        self.pairs.len() == 1 && self.pairs[0].prefix.is_empty()
    }

    fn find_pair_for_prefix(&self, prefix: &str) -> Option<usize> {
        self.pairs.iter().position(|p| compare_file_names(&p.prefix, prefix) == Ordering::Equal)
    }

    /// CCensor::AddItem.
    pub fn add_item(&mut self, path_mode: CensorPathMode, include: bool, path: &str, props: &CensorPathProps) -> Result<(), String> {
        if path.is_empty() {
            return Err("Empty file path".into());
        }
        let mut parts = split_path_to_parts(path);
        let mut props2 = *props;
        let mut for_file = true;
        let mut for_dir = true;
        let back = parts.last().unwrap().clone();
        if back.is_empty() {
            // we have tail path separator. So it's directory.
            for_file = false;
            parts.pop();
        } else if props.mark_mode == MarkMode::StrictFile
            || (props.mark_mode == MarkMode::StrictFileIfWildcard && does_name_contain_wildcard(&back))
        {
            for_dir = false;
        }

        let mut prefix = String::new();
        let mut ignore_wildcard_index = -1i32;
        if parts.len() >= 3 && parts[0].is_empty() && parts[1].is_empty() && parts[2] == "?" {
            ignore_wildcard_index = 2;
        }

        if path_mode != CensorPathMode::AbsPath {
            ignore_wildcard_index = -1;
            let num_prefix_parts = get_num_prefix_parts(&parts);
            let mut num_skip_parts = num_prefix_parts;
            if path_mode != CensorPathMode::FullPath && num_prefix_parts != 0 && parts.len() > num_prefix_parts {
                num_skip_parts = parts.len() - 1;
            }
            {
                let mut dots_index: isize = -1;
                for (i, part) in parts.iter().enumerate().skip(num_prefix_parts) {
                    if part == ".." || part == "." {
                        dots_index = i as isize;
                    }
                }
                if dots_index >= 0 {
                    if dots_index == parts.len() as isize - 1 {
                        num_skip_parts = parts.len();
                    } else {
                        num_skip_parts = parts.len() - 1;
                    }
                }
            }
            for i in 0..num_skip_parts {
                {
                    let front = &parts[0];
                    if props.wildcard_matching && i >= num_prefix_parts && does_name_contain_wildcard(front) {
                        break;
                    }
                    prefix.push_str(front);
                    prefix.push('/');
                }
                parts.remove(0);
            }
        }

        let index = match self.find_pair_for_prefix(&prefix) {
            Some(i) => i,
            None => {
                self.pairs.push(CensorPair { prefix: prefix.clone(), head: CensorNode::default() });
                self.pairs.len() - 1
            }
        };

        if path_mode != CensorPathMode::AbsPath && (parts.is_empty() || (parts.len() == 1 && parts[0].is_empty())) {
            // we create universal item, if we skip all parts as prefix (like \ or L:\ )
            parts.clear();
            parts.push("*".into());
            for_file = true;
            for_dir = true;
            props2.wildcard_matching = true;
            props2.recursive = false;
        }

        let item = CensorItem {
            path_parts: parts,
            for_dir,
            for_file,
            recursive: props2.recursive,
            wildcard_matching: props2.wildcard_matching,
        };
        self.pairs[index].head.add_item(include, item, ignore_wildcard_index);
        Ok(())
    }

    /// ExtendExclude.
    pub fn extend_exclude(&mut self) {
        let Some(index) = self.pairs.iter().position(|p| p.prefix.is_empty()) else { return };
        let from = self.pairs[index].head.clone();
        for (i, p) in self.pairs.iter_mut().enumerate() {
            if i != index {
                p.head.extend_exclude(&from);
            }
        }
    }

    /// AddPathsToCensor.
    pub fn add_paths_to_censor(&mut self, mode: CensorPathMode) -> Result<(), String> {
        let paths = std::mem::take(&mut self.censor_paths);
        for cp in &paths {
            self.add_item(mode, cp.include, &cp.path, &cp.props)?;
        }
        Ok(())
    }

    /// AddPreItem.
    pub fn add_pre_item(&mut self, include: bool, path: &str, props: CensorPathProps) {
        self.censor_paths.push(CensorPath { path: path.to_string(), include, props });
    }

    pub fn add_pre_item_no_wildcard(&mut self, path: &str) {
        let props = CensorPathProps { wildcard_matching: false, ..Default::default() };
        self.add_pre_item(true, path, props);
    }

    pub fn add_pre_item_wildcard(&mut self) {
        self.add_pre_item(true, "*", CensorPathProps::default());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(s: &str) -> Vec<String> {
        split_path_to_parts(s)
    }

    #[test]
    fn mask() {
        assert!(does_wildcard_match_name("*.txt", "a.txt"));
        assert!(does_wildcard_match_name("*", ""));
        assert!(does_wildcard_match_name("a?c", "abc"));
        assert!(!does_wildcard_match_name("a?c", "ac"));
        assert!(does_wildcard_match_name("*a*b*", "xxaxxbxx"));
        assert!(!does_wildcard_match_name("*.bin", "a.txt"));
    }

    #[test]
    fn compare() {
        assert_eq!(compare_file_names("a/b", "a-b"), Ordering::Less); // '/' sorts before everything
        assert_eq!(compare_file_names("abc", "abc"), Ordering::Equal);
        assert_eq!(compare_file_names("ab", "abc"), Ordering::Less);
    }

    #[test]
    fn censor_relative() {
        let mut c = Censor::default();
        c.add_item(CensorPathMode::RelatPath, true, "src/sub", &CensorPathProps::default()).unwrap();
        assert!(c.all_are_relative());
        let head = &c.pairs[0].head;
        assert_eq!(head.sub_nodes.len(), 1);
        assert_eq!(head.sub_nodes[0].name, "src");
        assert!(head.check_path(&parts("src/sub"), false));
        // files inside src/sub: item "sub" non-recursive ForDir -> matches dir prefix
        assert!(head.check_path(&parts("src/sub/b.bin"), true));
        assert!(!head.check_path(&parts("src/a.txt"), true));
    }

    #[test]
    fn censor_recursive_wildcard() {
        let mut c = Censor::default();
        let props = CensorPathProps { recursive: true, ..Default::default() };
        c.add_item(CensorPathMode::RelatPath, true, "*.bin", &props).unwrap();
        let head = &c.pairs[0].head;
        assert!(head.check_path(&parts("src/sub/b.bin"), true));
        assert!(!head.check_path(&parts("src/a.txt"), true));
        let mut c2 = Censor::default();
        c2.add_item(CensorPathMode::RelatPath, true, "*.bin", &CensorPathProps::default()).unwrap();
        assert!(!c2.pairs[0].head.check_path(&parts("src/sub/b.bin"), true));
        assert!(c2.pairs[0].head.check_path(&parts("b.bin"), true));
    }

    #[test]
    fn censor_absolute_prefix() {
        let mut c = Censor::default();
        c.add_item(CensorPathMode::RelatPath, true, "/tmp/x/file.txt", &CensorPathProps::default()).unwrap();
        assert_eq!(c.pairs[0].prefix, "/tmp/x/");
        assert_eq!(c.pairs[0].head.include_items[0].path_parts, vec!["file.txt".to_string()]);
        let mut c = Censor::default();
        c.add_item(CensorPathMode::RelatPath, true, "../a/b", &CensorPathProps::default()).unwrap();
        assert_eq!(c.pairs[0].prefix, "../a/");
        let mut c = Censor::default();
        c.add_item(CensorPathMode::AbsPath, true, "/tmp/x", &CensorPathProps::default()).unwrap();
        assert_eq!(c.pairs[0].prefix, "");
        assert_eq!(c.pairs[0].head.sub_nodes[0].name, "");
    }

    #[test]
    fn exclude() {
        let mut c = Censor::default();
        c.add_item(CensorPathMode::RelatPath, true, "*", &CensorPathProps::default()).unwrap();
        let props = CensorPathProps { recursive: true, ..Default::default() };
        c.add_item(CensorPathMode::RelatPath, false, "*.bin", &props).unwrap();
        let head = &c.pairs[0].head;
        assert_eq!(head.check_path_vect(&parts("src/sub/b.bin"), true), Some(false));
        assert_eq!(head.check_path_vect(&parts("src/a.txt"), true), Some(true));
        let chain = [head];
        assert!(check_path_to_root(&chain, false, &parts("x.bin"), true));
    }

    #[test]
    fn smart_split() {
        assert_eq!(split_path_to_parts_smart("a/b/"), ("a/".into(), "b/".into()));
        assert_eq!(split_path_to_parts_smart("a/b"), ("a/".into(), "b".into()));
        assert_eq!(split_path_to_parts_2("a/b"), ("a/".into(), "b".into()));
    }
}
