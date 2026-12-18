//! Port of 7z2606-src/CPP/7zip/UI/Common/HashCalc.cpp (CHashBundle, HashCalc, HashHexToString).
//!
//! The "hash archive" handler of HashCalc.cpp (opening `.sha256` files as archives) is not
//! ported; see the crate report.

use crate::enum_dir_items::{DirItems, EnumOptions};
use crate::load_codecs::Codecs;
use crate::ui::HashUi;
use crate::wildcard::{Censor, CensorPathMode};
use std::io::Read;
use sz_core::{HashInfo, Hasher, Result, SzError};

pub const DIGEST_SIZE_MAX: usize = 64;
pub const EXTRA_SIZE: usize = 8;
pub const NUM_GROUPS: usize = 4;

pub const INDEX_CURRENT: usize = 0;
pub const INDEX_DATA_SUM: usize = 1;
pub const INDEX_NAMES_SUM: usize = 2;
pub const INDEX_STREAMS_SUM: usize = 3;

const DEFAULT_HASH_METHOD: &str = "CRC32";

/// CHasherState.
#[derive(Clone)]
pub struct HasherState {
    pub info: &'static HashInfo,
    pub name: String,
    pub digest_size: usize,
    pub num_sums: [u64; NUM_GROUPS],
    pub digests: [[u8; DIGEST_SIZE_MAX + EXTRA_SIZE]; NUM_GROUPS],
}

impl HasherState {
    fn init_digest_group(&mut self, g: usize) {
        self.num_sums[g] = 0;
        self.digests[g] = [0; DIGEST_SIZE_MAX + EXTRA_SIZE];
    }

    fn extra_bytes(&self, g: usize) -> usize {
        let p = &self.digests[g][DIGEST_SIZE_MAX..];
        (1..=EXTRA_SIZE).rev().find(|&i| p[i - 1] != 0).unwrap_or(0)
    }

    /// AddDigest (little-endian addition with carry into the extra bytes).
    pub fn add_digest(&mut self, g: usize, data: &[u8]) {
        self.num_sums[g] += 1;
        let size = self.digest_size;
        let dest = &mut self.digests[g];
        let mut next: u32 = 0;
        for i in 0..size {
            next += dest[i] as u32 + data[i] as u32;
            dest[i] = next as u8;
            next >>= 8;
        }
        for i in 0..EXTRA_SIZE {
            next += dest[DIGEST_SIZE_MAX + i] as u32;
            dest[DIGEST_SIZE_MAX + i] = next as u8;
            next >>= 8;
        }
    }

    /// WriteToString.
    pub fn digest_string(&self, g: usize) -> String {
        let mut s = hash_hex_to_string(Some(&self.digests[g][..self.digest_size]), self.digest_size);
        if g != 0 && self.num_sums[g] != 1 {
            let n = if self.extra_bytes(g) > 4 { 8 } else { 4 };
            s.push('-');
            s.push_str(&hash_hex_to_string(Some(&self.digests[g][DIGEST_SIZE_MAX..DIGEST_SIZE_MAX + n]), n));
        }
        s
    }
}

/// HashHexToString: <= 8 bytes: upper-case reversed (little-endian number), else lower-case.
pub fn hash_hex_to_string(data: Option<&[u8]>, size: usize) -> String {
    let Some(data) = data else { return " ".repeat(size * 2) };
    if size > 8 {
        return data.iter().map(|b| format!("{b:02x}")).collect();
    }
    data.iter().rev().map(|b| format!("{b:02X}")).collect()
}

/// Hashers of one item (the per-file part of CHashBundle; one per thread / item).
pub struct ItemHasher {
    hashers: Vec<Box<dyn Hasher>>,
    pub cur_size: u64,
}

impl ItemHasher {
    pub fn update(&mut self, data: &[u8]) {
        self.cur_size += data.len() as u64;
        for h in &mut self.hashers {
            h.update(data);
        }
    }
}

/// CHashBundle.
#[derive(Clone, Default)]
pub struct HashBundle {
    pub hashers: Vec<HasherState>,
    pub num_dirs: u64,
    pub num_files: u64,
    pub num_alt_streams: u64,
    pub files_size: u64,
    pub alt_streams_size: u64,
    pub num_errors: u64,
    pub cur_size: u64,
    pub main_name: String,
    pub first_file_name: String,
}

impl HashBundle {
    /// SetMethods: empty list = CRC32; "*" = all hashers. Hashers are sorted by method id.
    pub fn new(codecs: &Codecs, methods: &[String]) -> Result<HashBundle> {
        let mut names: Vec<String> = methods.to_vec();
        if names.is_empty() {
            names.push(DEFAULT_HASH_METHOD.into());
        }
        let mut infos: Vec<&'static HashInfo> = Vec::new();
        for n in &names {
            let n = if n.is_empty() { DEFAULT_HASH_METHOD } else { n.as_str() };
            if n == "*" {
                infos = codecs.hashers.clone();
                break;
            }
            let Some(h) = codecs.find_hasher(n) else {
                return Err(SzError::Unsupported(format!("hash method {n}")));
            };
            if !infos.iter().any(|x| x.id == h.id) {
                infos.push(h);
            }
        }
        infos.sort_by_key(|h| h.id);
        infos.dedup_by_key(|h| h.id);
        let mut hb = HashBundle::default();
        for info in infos {
            let ds = info.digest_size as usize;
            if ds > DIGEST_SIZE_MAX {
                return Err(SzError::Unsupported("digest size".into()));
            }
            let mut st = HasherState {
                info,
                name: info.name.to_string(),
                digest_size: ds,
                num_sums: [0; NUM_GROUPS],
                digests: [[0; DIGEST_SIZE_MAX + EXTRA_SIZE]; NUM_GROUPS],
            };
            for g in 0..NUM_GROUPS {
                st.init_digest_group(g);
            }
            hb.hashers.push(st);
        }
        Ok(hb)
    }

    /// InitForNewFile: creates the hashers for one item.
    pub fn new_item_hasher(&self) -> ItemHasher {
        ItemHasher { hashers: self.hashers.iter().map(|h| (h.info.create)()).collect(), cur_size: 0 }
    }

    /// Final: adds the item's digests to the sums.
    pub fn final_item(&mut self, mut ih: ItemHasher, is_dir: bool, is_alt_stream: bool, path: &str) {
        self.cur_size = ih.cur_size;
        if is_dir {
            self.num_dirs += 1;
        } else if is_alt_stream {
            self.num_alt_streams += 1;
            self.alt_streams_size += ih.cur_size;
        } else {
            self.num_files += 1;
            self.files_size += ih.cur_size;
        }
        let mut pre = [0u8; 16];
        if is_dir {
            pre[0] = 1;
        }
        let mut path_bytes = Vec::with_capacity(path.len() * 2);
        for c in path.encode_utf16() {
            path_bytes.extend_from_slice(&c.to_le_bytes());
        }
        for (i, h) in self.hashers.iter_mut().enumerate() {
            let hasher = &mut ih.hashers[i];
            if !is_dir {
                let d = hasher.finalize();
                h.digests[INDEX_CURRENT][..h.digest_size].copy_from_slice(&d[..h.digest_size]);
                if !is_alt_stream {
                    let cur = h.digests[INDEX_CURRENT];
                    h.add_digest(INDEX_DATA_SUM, &cur[..h.digest_size]);
                }
            } else {
                // 7-Zip keeps Digests[0] of the previous file for directories; it is zeroed by
                // InitForNewFile, so the dir digest is zero.
                h.init_digest_group(INDEX_CURRENT);
            }
            hasher.reset();
            hasher.update(&pre);
            hasher.update(&h.digests[INDEX_CURRENT][..h.digest_size]);
            hasher.update(&path_bytes);
            let temp = hasher.finalize();
            if !is_alt_stream {
                h.add_digest(INDEX_NAMES_SUM, &temp);
            }
            h.add_digest(INDEX_STREAMS_SUM, &temp);
        }
    }
}

/// CHashOptions.
#[derive(Debug, Clone, Default)]
pub struct HashOptions {
    pub methods: Vec<String>,
    pub std_in_mode: bool,
    pub sym_links: bool,
    pub path_mode: Option<CensorPathMode>,
}

/// HashCalc: hashes the files selected by `censor`.
pub fn hash_calc(codecs: &Codecs, censor: &Censor, options: &HashOptions, ui: &dyn HashUi) -> Result<HashBundle> {
    let mut dir_items = DirItems::new();
    if options.std_in_mode {
        dir_items.add_std_in();
    } else {
        ui.start_scanning()?;
        let eo = EnumOptions {
            sym_links: options.sym_links,
            exclude_dir_items: censor.exclude_dir_items,
            exclude_file_items: censor.exclude_file_items,
            ..Default::default()
        };
        dir_items.enumerate_items(censor, options.path_mode.unwrap_or(CensorPathMode::RelatPath), "", &eo, ui)?;
        ui.finish_scanning(&dir_items.stat)?;
    }
    let mut hb = HashBundle::new(codecs, &options.methods)?;
    hb.num_errors = dir_items.stat.num_errors;
    let mut total_size = 0;
    if options.std_in_mode {
        ui.set_num_files(1)?;
    } else {
        total_size = dir_items.stat.total_bytes();
        ui.set_total(total_size)?;
    }
    let mut buf = vec![0u8; 1 << 15];
    let mut complete: u64 = 0;
    ui.before_first_file(&hb)?;
    for i in 0..dir_items.items.len() {
        let mut path = String::new();
        let mut is_dir = false;
        let mut reader: Box<dyn Read> = if options.std_in_mode {
            Box::new(std::io::stdin())
        } else {
            path = dir_items.get_log_path(i);
            let di = &dir_items.items[i];
            if let Some(link) = &di.reparse_data {
                Box::new(std::io::Cursor::new(link.clone()))
            } else {
                is_dir = di.is_dir();
                if is_dir {
                    Box::new(std::io::empty())
                } else {
                    let phy = dir_items.get_phy_path(i);
                    match std::fs::File::open(&phy) {
                        Ok(f) => {
                            if let Ok(md) = f.metadata() {
                                if md.len() > di.size {
                                    total_size += md.len() - di.size;
                                    ui.set_total(total_size)?;
                                }
                            }
                            Box::new(f)
                        }
                        Err(e) => {
                            hb.num_errors += 1;
                            ui.open_file_error(&phy, &e)?;
                            continue;
                        }
                    }
                }
            }
        };
        ui.get_stream(&path, is_dir)?;
        let mut ih = hb.new_item_hasher();
        let mut file_size = 0u64;
        if !is_dir {
            let mut step: u32 = 0;
            loop {
                if step & 0xFF == 0 {
                    ui.set_completed(complete)?;
                }
                step = step.wrapping_add(1);
                let n = match reader.read(&mut buf) {
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(SzError::Io(e)),
                };
                if n == 0 {
                    break;
                }
                ih.update(&buf[..n]);
                file_size += n as u64;
                complete += n as u64;
            }
        }
        hb.final_item(ih, is_dir, false, &path);
        ui.set_operation_result(file_size, &hb, !is_dir)?;
        ui.set_completed(complete)?;
    }
    ui.after_last_file(&hb)?;
    Ok(hb)
}

/// GUI-friendly wrapper: hashes `paths` (files or folders, recursively) with `methods`.
pub fn hash_files(codecs: &Codecs, paths: &[std::path::PathBuf], methods: &[String], ui: &dyn HashUi) -> Result<HashBundle> {
    let mut censor = Censor::default();
    let props = crate::wildcard::CensorPathProps { recursive: true, wildcard_matching: false, ..Default::default() };
    for p in paths {
        censor
            .add_item(CensorPathMode::AbsPath, true, &p.to_string_lossy(), &props)
            .map_err(SzError::InvalidArg)?;
    }
    let opts = HashOptions { methods: methods.to_vec(), path_mode: Some(CensorPathMode::RelatPath), ..Default::default() };
    hash_calc(codecs, &censor, &opts, ui)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hex() {
        assert_eq!(hash_hex_to_string(Some(&[0x26, 0x39, 0xF4, 0xCB]), 4), "CBF43926");
        assert_eq!(hash_hex_to_string(Some(&[0xab; 9]), 9), "ababababababababab");
        assert_eq!(hash_hex_to_string(None, 2), "    ");
    }
}
