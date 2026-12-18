//! Port of the registry part of 7z2606-src/CPP/7zip/UI/Common/LoadCodecs.cpp (CCodecs:
//! format list, FindFormatForArchiveType / FindFormatForExtension, hasher list).

use sz_core::{ArcInfo, HashInfo};

/// The registered formats and hashers (CCodecs).
#[derive(Clone)]
pub struct Codecs {
    pub formats: Vec<&'static ArcInfo>,
    pub hashers: Vec<&'static HashInfo>,
}

impl std::fmt::Debug for Codecs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Codecs")
            .field("formats", &self.formats.iter().map(|a| a.name).collect::<Vec<_>>())
            .field("hashers", &self.hashers.iter().map(|h| h.name).collect::<Vec<_>>())
            .finish()
    }
}

impl Codecs {
    pub fn new(formats: Vec<&'static ArcInfo>, hashers: Vec<&'static HashInfo>) -> Self {
        Codecs { formats, hashers }
    }

    /// Formats from `sz_formats::all_formats()` and hashes from `sz_hash::all_hashes()`.
    #[cfg(feature = "registry")]
    pub fn load() -> Self {
        // Codecs_AddHashArcHandler: the Hash handler is added after all other formats.
        let mut formats: Vec<&'static ArcInfo> = sz_formats::all_formats().iter().collect();
        formats.push(&crate::hash_handler::HASH_ARC_INFO);
        Codecs { formats, hashers: sz_hash::all_hashes().iter().collect() }
    }

    pub fn format(&self, index: usize) -> &'static ArcInfo {
        self.formats[index]
    }

    pub fn format_name(&self, index: Option<usize>) -> &'static str {
        match index {
            Some(i) if i < self.formats.len() => self.formats[i].name,
            _ => "",
        }
    }

    /// FindFormatForArchiveName: by extension of an archive file name.
    pub fn find_format_for_archive_name(&self, arc_path: &str) -> Option<usize> {
        let name = crate::wildcard::extract_file_name_from_path(arc_path);
        let dot = name.rfind('.')?;
        if dot == 0 {
            return None;
        }
        let ext = &name[dot + 1..];
        self.find_format_for_extension(ext)
    }

    /// FindFormatForExtension.
    pub fn find_format_for_extension(&self, ext: &str) -> Option<usize> {
        if ext.is_empty() {
            return None;
        }
        self.formats.iter().position(|f| f.extensions().any(|e| e.eq_ignore_ascii_case(ext)))
    }

    /// FindFormatForArchiveType (`-t` name, case-insensitive).
    pub fn find_format_for_archive_type(&self, name: &str) -> Option<usize> {
        self.formats.iter().position(|f| f.name.eq_ignore_ascii_case(name))
    }

    /// FindFormatForArchiveType with a list of types (excluded format list `-stx`).
    pub fn find_formats_for_archive_types(&self, names: &[String]) -> Result<Vec<usize>, String> {
        let mut out = Vec::new();
        for n in names {
            match self.find_format_for_archive_type(n) {
                Some(i) => {
                    if !out.contains(&i) {
                        out.push(i);
                    }
                }
                None => return Err(n.clone()),
            }
        }
        out.sort_unstable();
        Ok(out)
    }

    /// Finds a hasher by name (case-insensitive; "*" handled by callers).
    pub fn find_hasher(&self, name: &str) -> Option<&'static HashInfo> {
        self.hashers.iter().copied().find(|h| h.name.eq_ignore_ascii_case(name))
    }

    pub fn is_zip(&self, index: usize) -> bool {
        self.formats[index].name.eq_ignore_ascii_case("zip")
    }
    pub fn is_rar(&self, index: usize) -> bool {
        let n = self.formats[index].name;
        n.eq_ignore_ascii_case("rar") || n.eq_ignore_ascii_case("rar5")
    }
    pub fn is_split(&self, index: usize) -> bool {
        self.formats[index].name.eq_ignore_ascii_case("split")
    }
}

/// Finds the extension index of `ext` in a format's list (CArcInfoEx::FindExtension).
pub fn find_extension(ai: &ArcInfo, ext: &str) -> Option<usize> {
    ai.extensions().position(|e| e.eq_ignore_ascii_case(ext))
}

/// (ext, add_ext) pair for extension index `i` (CArcInfoEx::Exts[i]).
pub fn ext_info(ai: &ArcInfo, i: usize) -> (&'static str, &'static str) {
    let ext = ai.extensions().nth(i).unwrap_or("");
    let add = ai.add_ext.split_whitespace().nth(i).unwrap_or("");
    let add = if add == "*" { "" } else { add };
    (ext, add)
}
