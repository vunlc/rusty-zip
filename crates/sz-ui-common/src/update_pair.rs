//! Port of 7z2606-src/CPP/7zip/UI/Common/UpdatePair.{h,cpp}: pairs files on disk with items
//! of the existing archive (sorted by name) and classifies them (newer / older / same...).

use crate::enum_dir_items::{sort_file_names, DirItems};
use crate::update_action::PairState;
use crate::wildcard::compare_file_names;
use std::cmp::Ordering;
use sz_core::time::prec;
use sz_core::FileTime;

const DUPLICATE_IN_ARC_MESSAGE: &str = "Duplicate filename in archive:";
const DUPLICATE_IN_DIR_MESSAGE: &str = "Duplicate filename on disk:";
const NOT_CENSORED_COLLISION_MESSAGE: &str = "Internal file name collision (file on disk, file in archive):";

/// CArcItem.
#[derive(Debug, Clone, Default)]
pub struct ArcItem {
    pub size: Option<u64>,
    pub name: String,
    /// mtime of the item (or of the archive file when the item has none).
    pub mtime: Option<FileTime>,
    pub is_dir: bool,
    pub is_alt_stream: bool,
    pub censored: bool,
    pub index_in_server: u32,
}

/// CUpdatePair.
#[derive(Debug, Clone, Copy)]
pub struct UpdatePair {
    pub state: PairState,
    pub arc_index: Option<usize>,
    pub dir_index: Option<usize>,
    pub host_index: Option<usize>,
}

fn get_dos_time(t: &FileTime) -> u32 {
    let mut t2 = *t;
    if (t.prec == prec::BASE + 8 || t.prec == prec::BASE + 9) && t.ns100 != 0 && t.ticks % 20_000_000 == 0 {
        t2.ticks += 1;
    }
    t2.to_dos()
}

fn unix_time64(t: &FileTime) -> i64 {
    t.to_unix().0
}

/// MyCompareTime: compares a disk time with an archive time in the precision of the archive.
pub fn compare_time(mut p: u32, f1: &FileTime, a2: &FileTime) -> Ordering {
    if a2.prec != 0 {
        p = a2.prec as u32;
    }
    // Set_From_FiTime: 9 digits on posix
    let a1 = FileTime { ticks: f1.ticks, prec: prec::BASE + 9, ns100: f1.ns100 };
    if p == prec::DOS as u32 {
        return get_dos_time(&a1).cmp(&get_dos_time(a2));
    }
    if p == prec::UNIX as u32 {
        let u2 = unix_time64(a2);
        if u2 == 0 || u2 == 0xFFFF_FFFF {
            let u1 = unix_time64(&a1).clamp(0, 0xFFFF_FFFF) as u32;
            return u1.cmp(&(u2 as u32));
        }
        return unix_time64(&a1).cmp(&u2);
    }
    let base = prec::BASE as u32;
    if p == 0 {
        p = base + 7;
    } else if p == prec::HIGH_PREC as u32 {
        p = base + 9;
    } else if p < base {
        p = base;
    } else if p > base + 9 {
        p = base + 7;
    }
    if p > a1.prec as u32 && a1.prec as u32 >= base {
        p = a1.prec as u32;
    }
    let num_digits = p - base;
    if num_digits >= 7 {
        let c = a1.ticks.cmp(&a2.ticks);
        if c != Ordering::Equal || num_digits == 7 {
            return c;
        }
        return a1.ns100.cmp(&a2.ns100);
    }
    let d = 10u64.pow(7 - num_digits);
    (a1.ticks / d * d).cmp(&(a2.ticks / d * d))
}

fn compare_arc_items_base(a1: &ArcItem, a2: &ArcItem) -> Ordering {
    let r = compare_file_names(&a1.name, &a2.name);
    if r != Ordering::Equal {
        return r;
    }
    if a1.is_dir != a2.is_dir {
        return if a1.is_dir { Ordering::Less } else { Ordering::Greater };
    }
    Ordering::Equal
}

/// GetUpdatePairInfoList. `Err(message)` on duplicate names (7-Zip throws).
pub fn get_update_pair_info_list(dir_items: &DirItems, arc_items: &[ArcItem], file_time_type: u32) -> Result<Vec<UpdatePair>, String> {
    let num_dir = dir_items.items.len();
    let num_arc = arc_items.len();
    let mut dup = vec![0i32; num_arc];
    let mut arc_indices: Vec<usize> = (0..num_arc).collect();
    arc_indices.sort_by(|&a, &b| compare_arc_items_base(&arc_items[a], &arc_items[b]).then(a.cmp(&b)));
    for i in 0..num_arc.saturating_sub(1) {
        if compare_arc_items_base(&arc_items[arc_indices[i]], &arc_items[arc_indices[i + 1]]) == Ordering::Equal {
            dup[i] = 1;
            dup[i + 1] = -1;
        }
    }
    let dir_names: Vec<String> = (0..num_dir).map(|i| dir_items.get_log_path(i)).collect();
    let dir_indices = sort_file_names(&dir_names);
    for i in 0..num_dir.saturating_sub(1) {
        let s1 = &dir_names[dir_indices[i]];
        let s2 = &dir_names[dir_indices[i + 1]];
        if compare_file_names(s1, s2) == Ordering::Equal {
            return Err(format!("{DUPLICATE_IN_DIR_MESSAGE}\n{s1}\n{s2}"));
        }
    }
    let (mut di_pos, mut ai_pos) = (0usize, 0usize);
    let mut prev_host: Option<(usize, String)> = None;
    let mut pairs = Vec::with_capacity(num_dir + num_arc);
    while di_pos < num_dir || ai_pos < num_arc {
        let mut cmp = Ordering::Less;
        let dir_index2 = if di_pos < num_dir { Some(dir_indices[di_pos]) } else { None };
        let arc_index2 = if ai_pos < num_arc { Some(arc_indices[ai_pos]) } else { None };
        if let Some(ai) = arc_index2 {
            let ai = &arc_items[ai];
            cmp = Ordering::Greater;
            if let Some(d) = dir_index2 {
                cmp = compare_file_names(&dir_names[d], &ai.name);
                if cmp == Ordering::Equal && dir_items.items[d].is_dir() != ai.is_dir {
                    cmp = if ai.is_dir { Ordering::Greater } else { Ordering::Less };
                }
            }
        }
        let pair;
        let name: String;
        match cmp {
            Ordering::Less => {
                let d = dir_index2.unwrap();
                name = dir_names[d].clone();
                pair = UpdatePair { state: PairState::OnlyOnDisk, arc_index: None, dir_index: Some(d), host_index: None };
                di_pos += 1;
            }
            Ordering::Greater => {
                let a = arc_index2.unwrap();
                let ai = &arc_items[a];
                name = ai.name.clone();
                pair = UpdatePair {
                    state: if ai.censored { PairState::OnlyInArchive } else { PairState::NotMasked },
                    arc_index: Some(a),
                    dir_index: None,
                    host_index: None,
                };
                ai_pos += 1;
            }
            Ordering::Equal => {
                let a = arc_index2.unwrap();
                let d = dir_index2.unwrap();
                let ai = &arc_items[a];
                let dp = dup[ai_pos];
                if dp != 0 {
                    let other = &arc_items[arc_indices[(ai_pos as i64 + dp as i64) as usize]].name;
                    return Err(format!("{DUPLICATE_IN_ARC_MESSAGE}\n{}\n{other}", ai.name));
                }
                name = dir_names[d].clone();
                if !ai.censored {
                    return Err(format!("{NOT_CENSORED_COLLISION_MESSAGE}\n{name}\n{}", ai.name));
                }
                let di = &dir_items.items[d];
                let c = match &ai.mtime {
                    Some(t) => compare_time(file_time_type, &di.mtime, t),
                    None => Ordering::Equal,
                };
                let state = match c {
                    Ordering::Less => PairState::NewInArchive,
                    Ordering::Greater => PairState::OldInArchive,
                    Ordering::Equal => {
                        if ai.size == Some(di.size) {
                            PairState::SameFiles
                        } else {
                            PairState::UnknowNewerFiles
                        }
                    }
                };
                pair = UpdatePair { state, arc_index: Some(a), dir_index: Some(d), host_index: None };
                di_pos += 1;
                ai_pos += 1;
            }
        }
        let mut pair = pair;
        let is_alt = pair.arc_index.is_some_and(|a| arc_items[a].is_alt_stream);
        if is_alt {
            if let Some((hi, hn)) = &prev_host {
                if name.len() > hn.len()
                    && name.as_bytes()[hn.len()] == b':'
                    && compare_file_names(hn, &name[..hn.len()]) == Ordering::Equal
                {
                    pair.host_index = Some(*hi);
                }
            }
        } else {
            prev_host = Some((pairs.len(), name));
        }
        pairs.push(pair);
    }
    Ok(pairs)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn time_compare_dos() {
        let a = FileTime::from_unix(1_000_000_001, 0);
        // FileTime_To_DosTime rounds odd seconds up: a file at :01 matches an archive :02
        let mut b = FileTime::from_unix(1_000_000_002, 0);
        b.prec = prec::DOS;
        assert_eq!(compare_time(0, &a, &b), Ordering::Equal);
        let mut c = FileTime::from_unix(1_000_000_000, 0);
        c.prec = prec::UNIX;
        assert_eq!(compare_time(0, &a, &c), Ordering::Greater);
    }
}
