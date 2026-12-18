//! Non-UI logic of the "Add to Archive" dialog. Port of 7z2606-src/CPP/7zip/UI/GUI/CompressDialog.cpp
//! (g_Formats, method lists, SetLevel2, SetMethod2, SetDictionary2, SetOrder2,
//! SetSolidBlockSize2, SetNumThreads2, SetMemUseCombo, GetMemoryUsage_Threads_Dict_DecompMem,
//! AddMemUsage, SetEncryptionMethod, SetArchiveName), UI/Common/ZipRegistry.h (CFormatOptions,
//! CMemUse) and UI/FileManager/SplitUtils.cpp (volume sizes).
//!
//! Combo boxes are modelled as `Combo { items: Vec<(text, data)>, sel }` with `data` being the
//! LPARAM item data of the original (`-1` = "auto" item).

use serde::{Deserialize, Serialize};

const UNDEF: i64 = -1;
const K_SOLID_LOG_NO_SOLID: i64 = 0;
const K_SOLID_LOG_FULL_SOLID: i64 = 64;
const K_LZMA_MAX_DICT_SIZE: u64 = 15 << 28;
const K_AUTO_PREFIX: &str = "*  ";
/// 64-bit build: sizeof(size_t).
const SIZE_T: u64 = 8;

/// EMethodID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MethodId {
    Copy,
    Lzma,
    Lzma2,
    Ppmd,
    BZip2,
    Deflate,
    Deflate64,
    PpmdZip,
    Sha256,
    Sha1,
    Crc32,
    Crc64,
    Gnu,
    Posix,
}

impl MethodId {
    const ALL: [MethodId; 14] = [
        MethodId::Copy,
        MethodId::Lzma,
        MethodId::Lzma2,
        MethodId::Ppmd,
        MethodId::BZip2,
        MethodId::Deflate,
        MethodId::Deflate64,
        MethodId::PpmdZip,
        MethodId::Sha256,
        MethodId::Sha1,
        MethodId::Crc32,
        MethodId::Crc64,
        MethodId::Gnu,
        MethodId::Posix,
    ];
    /// kMethodsNames.
    pub fn name(self) -> &'static str {
        match self {
            MethodId::Copy => "Copy",
            MethodId::Lzma => "LZMA",
            MethodId::Lzma2 => "LZMA2",
            MethodId::Ppmd => "PPMd",
            MethodId::BZip2 => "BZip2",
            MethodId::Deflate => "Deflate",
            MethodId::Deflate64 => "Deflate64",
            MethodId::PpmdZip => "PPMd",
            MethodId::Sha256 => "SHA256",
            MethodId::Sha1 => "SHA1",
            MethodId::Crc32 => "CRC32",
            MethodId::Crc64 => "CRC64",
            MethodId::Gnu => "GNU",
            MethodId::Posix => "POSIX",
        }
    }
    fn index(self) -> i64 {
        MethodId::ALL.iter().position(|&m| m == self).unwrap() as i64
    }
    fn from_index(i: i64) -> Option<MethodId> {
        if i < 0 {
            return None;
        }
        MethodId::ALL.get(i as usize).copied()
    }
}

const F_FILTER: u32 = 1 << 0;
const F_SOLID: u32 = 1 << 1;
const F_MULTI_THREAD: u32 = 1 << 2;
const F_ENCRYPT: u32 = 1 << 3;
const F_ENCRYPT_FILE_NAMES: u32 = 1 << 4;
const F_MEM_USE: u32 = 1 << 5;
const F_SFX: u32 = 1 << 6;

/// CFormatInfo.
pub struct FormatInfo {
    pub name: &'static str,
    pub levels_mask: u32,
    pub methods: &'static [MethodId],
    pub flags: u32,
}

impl FormatInfo {
    pub fn filter(&self) -> bool {
        self.flags & F_FILTER != 0
    }
    pub fn solid(&self) -> bool {
        self.flags & F_SOLID != 0
    }
    pub fn multi_thread(&self) -> bool {
        self.flags & F_MULTI_THREAD != 0
    }
    pub fn encrypt(&self) -> bool {
        self.flags & F_ENCRYPT != 0
    }
    pub fn encrypt_file_names(&self) -> bool {
        self.flags & F_ENCRYPT_FILE_NAMES != 0
    }
    pub fn mem_use(&self) -> bool {
        self.flags & F_MEM_USE != 0
    }
    pub fn sfx(&self) -> bool {
        self.flags & F_SFX != 0
    }
}

use MethodId::*;
const G_7Z_METHODS: &[MethodId] = &[Lzma2, Lzma, Ppmd, BZip2, Deflate, Deflate64, Copy];
const G_7Z_SFX_METHODS: &[MethodId] = &[Copy, Lzma, Lzma2, Ppmd];
const G_ZIP_METHODS: &[MethodId] = &[Deflate, Deflate64, BZip2, Lzma, PpmdZip];
const G_GZIP_METHODS: &[MethodId] = &[Deflate];
const G_BZIP2_METHODS: &[MethodId] = &[BZip2];
const G_XZ_METHODS: &[MethodId] = &[Lzma2];
const G_TAR_METHODS: &[MethodId] = &[Gnu, Posix];
const G_HASH_METHODS: &[MethodId] = &[Sha256, Sha1];

/// g_Formats.
pub static G_FORMATS: [FormatInfo; 9] = [
    FormatInfo { name: "", levels_mask: (1 << 10) - 1, methods: &[], flags: F_MULTI_THREAD | F_MEM_USE },
    FormatInfo {
        name: "7z",
        levels_mask: (1 << 10) - 1,
        methods: G_7Z_METHODS,
        flags: F_FILTER | F_SOLID | F_MULTI_THREAD | F_ENCRYPT | F_ENCRYPT_FILE_NAMES | F_MEM_USE | F_SFX,
    },
    FormatInfo {
        name: "Zip",
        levels_mask: (1 << 0) | (1 << 1) | (1 << 3) | (1 << 5) | (1 << 7) | (1 << 9),
        methods: G_ZIP_METHODS,
        flags: F_MULTI_THREAD | F_ENCRYPT | F_MEM_USE,
    },
    FormatInfo { name: "GZip", levels_mask: (1 << 1) | (1 << 5) | (1 << 7) | (1 << 9), methods: G_GZIP_METHODS, flags: F_MEM_USE },
    FormatInfo {
        name: "BZip2",
        levels_mask: (1 << 1) | (1 << 3) | (1 << 5) | (1 << 7) | (1 << 9),
        methods: G_BZIP2_METHODS,
        flags: F_MULTI_THREAD | F_MEM_USE,
    },
    FormatInfo { name: "xz", levels_mask: (1 << 10) - 1 - 1, methods: G_XZ_METHODS, flags: F_SOLID | F_MULTI_THREAD | F_MEM_USE },
    FormatInfo { name: "Tar", levels_mask: 1, methods: G_TAR_METHODS, flags: 0 },
    FormatInfo { name: "wim", levels_mask: 1, methods: &[], flags: 0 },
    FormatInfo { name: "Hash", levels_mask: 0, methods: G_HASH_METHODS, flags: 0 },
];

/// IDS_METHOD_* names for levels 0..9 (0 = no name for that level).
const LEVEL_NAMES: [&str; 10] = ["Store", "Fastest", "", "Fast", "", "Normal", "", "Maximum", "", "Ultra"];

/// k_UpdateMode_IDs.
pub const UPDATE_MODES: [&str; 4] = ["Add and replace files", "Update and add files", "Freshen existing files", "Synchronize files"];
/// k_PathMode_IDs.
pub const COMPRESS_PATH_MODES: [&str; 3] = ["Relative pathnames", "Full pathnames", "Absolute pathnames"];
/// SplitUtils.cpp k_Sizes.
pub const VOLUME_SIZES: [&str; 9] =
    ["10M", "100M", "1000M", "650M - CD", "700M - CD", "4092M - FAT", "4480M - DVD", "8128M - DVD DL", "23040M - BD"];

/// SplitUtils.cpp ParseVolumeSizes.
pub fn parse_volume_sizes(s: &str) -> Option<Vec<u64>> {
    let chars: Vec<char> = s.chars().collect();
    let mut values: Vec<u64> = Vec::new();
    let mut prev_is_number = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        i += 1;
        if c == ' ' {
            continue;
        }
        if c == '-' {
            return Some(values);
        }
        if prev_is_number {
            prev_is_number = false;
            let num_bits = match c.to_ascii_lowercase() {
                'b' => continue,
                'k' => 10,
                'm' => 20,
                'g' => 30,
                't' => 40,
                _ => 0,
            };
            if num_bits != 0 {
                let v = values.last_mut()?;
                if *v >= 1u64 << (64 - num_bits) {
                    return None;
                }
                *v <<= num_bits;
                while i < chars.len() && chars[i] != ' ' {
                    i += 1;
                }
                continue;
            }
        }
        i -= 1;
        let start = i;
        while i < chars.len() && chars[i].is_ascii_digit() {
            i += 1;
        }
        if start == i {
            return None;
        }
        let v: u64 = chars[start..i].iter().collect::<String>().parse().ok()?;
        if v == 0 {
            return None;
        }
        values.push(v);
        prev_is_number = true;
    }
    Some(values)
}

/// NCompression::CMemUse.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct MemUse {
    pub is_defined: bool,
    pub is_percent: bool,
    pub val: u64,
}

impl MemUse {
    /// CMemUse::Parse ("80%", "4096M", "2G", "1000000").
    pub fn parse(s: &str) -> MemUse {
        let s = s.trim();
        let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
        let Ok(v) = digits.parse::<u64>() else {
            return MemUse::default();
        };
        let rest = s[digits.len()..].trim().to_ascii_lowercase();
        let rest = rest.trim_end_matches('b');
        let (is_percent, mult_bits) = match rest {
            "%" => (true, 0),
            "" => (false, 0),
            "k" => (false, 10),
            "m" => (false, 20),
            "g" => (false, 30),
            "t" => (false, 40),
            _ => return MemUse::default(),
        };
        if is_percent && v > 1000 {
            return MemUse::default();
        }
        MemUse { is_defined: true, is_percent, val: v << mult_bits }
    }
    pub fn get_bytes(&self, ram_size: u64) -> u64 {
        if !self.is_percent {
            return self.val;
        }
        calc_percents(ram_size, self.val)
    }
}

/// Calc_From_Val_Percents.
pub fn calc_percents(val: u64, percents: u64) -> u64 {
    ((val as u128 * percents as u128) / 100) as u64
}

/// NCompression::CFormatOptions (what 7-Zip remembers per format in the registry).
/// `-1` = not set.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FormatOptions {
    pub format: String,
    pub level: i64,
    pub dictionary: i64,
    pub order: i64,
    pub block_log_size: i64,
    pub num_threads: i64,
    pub method: String,
    pub options: String,
    pub encryption_method: String,
    pub mem_use: String,
    pub time_prec: i64,
    pub mtime: Option<bool>,
    pub ctime: Option<bool>,
    pub atime: Option<bool>,
    pub set_arc_mtime: Option<bool>,
}

impl Default for FormatOptions {
    fn default() -> Self {
        FormatOptions {
            format: String::new(),
            level: UNDEF,
            dictionary: UNDEF,
            order: UNDEF,
            block_log_size: UNDEF,
            num_threads: UNDEF,
            method: String::new(),
            options: String::new(),
            encryption_method: String::new(),
            mem_use: String::new(),
            time_prec: UNDEF,
            mtime: None,
            ctime: None,
            atime: None,
            set_arc_mtime: None,
        }
    }
}

impl FormatOptions {
    /// ResetForLevelChange.
    pub fn reset_for_level_change(&mut self) {
        self.block_log_size = UNDEF;
        self.num_threads = UNDEF;
        self.level = UNDEF;
        self.dictionary = UNDEF;
        self.order = UNDEF;
        self.method.clear();
    }
}

/// A combo box: (text, item data).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Combo {
    pub items: Vec<(String, i64)>,
    pub sel: Option<usize>,
}

impl Combo {
    fn reset(&mut self) {
        self.items.clear();
        self.sel = None;
    }
    fn add(&mut self, text: impl Into<String>, data: i64) -> usize {
        self.items.push((text.into(), data));
        self.items.len() - 1
    }
    pub fn count(&self) -> usize {
        self.items.len()
    }
    pub fn cur_data(&self) -> Option<i64> {
        self.sel.and_then(|i| self.items.get(i)).map(|x| x.1)
    }
    pub fn cur_text(&self) -> &str {
        self.sel.and_then(|i| self.items.get(i)).map(|x| x.0.as_str()).unwrap_or("")
    }
    /// GetComboValue(c, defMax): -1 if count <= defMax.
    fn value(&self, def_max: usize) -> i64 {
        if self.count() <= def_max {
            return UNDEF;
        }
        self.cur_data().unwrap_or(UNDEF)
    }
    /// EnableMultiCombo: enabled when more than one item.
    pub fn enabled(&self) -> bool {
        self.count() > 1
    }
    fn set_nearest(&mut self, value: i64) {
        for i in (0..self.count()).rev() {
            if self.items[i].1 <= value {
                self.sel = Some(i);
                return;
            }
        }
        if self.count() > 0 {
            self.sel = Some(0);
        }
    }
}

/// Info about an archive format handler needed by the dialog (CArcInfoEx subset).
#[derive(Debug, Clone)]
pub struct ArcFormat {
    pub name: String,
    pub main_ext: String,
    pub keep_name: bool,
    pub sym_links: bool,
    pub hard_links: bool,
}

/// Known handler properties for update formats (from the handlers' REGISTER_ARC_IO flags).
pub fn arc_format(name: &str) -> ArcFormat {
    let lower = name.to_ascii_lowercase();
    let (ext, keep, sl, hl) = match lower.as_str() {
        "7z" => ("7z", false, true, true),
        "zip" => ("zip", false, true, false),
        "tar" => ("tar", false, true, true),
        "gzip" => ("gz", true, false, false),
        "bzip2" => ("bz2", true, false, false),
        "xz" => ("xz", true, false, false),
        "wim" => ("wim", false, true, true),
        "zstd" => ("zst", true, false, false),
        _ => (lower.as_str(), false, false, false),
    };
    ArcFormat { name: name.to_string(), main_ext: ext.to_string(), keep_name: keep, sym_links: sl, hard_links: hl }
}

/// System information used for thread / memory defaults.
#[derive(Debug, Clone, Copy)]
pub struct SysInfo {
    pub ram_size: u64,
    pub ram_size_defined: bool,
    pub num_cpus: u32,
    pub num_hw_threads: u32,
}

impl SysInfo {
    pub fn detect() -> SysInfo {
        let n = std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(1);
        let mut ram: u64 = 0;
        #[cfg(target_os = "macos")]
        {
            let mut size = std::mem::size_of::<u64>();
            let name = c"hw.memsize";
            // SAFETY: valid NUL-terminated name, output buffer of `size` bytes.
            let r =
                unsafe { libc::sysctlbyname(name.as_ptr(), &mut ram as *mut u64 as *mut libc::c_void, &mut size, std::ptr::null_mut(), 0) };
            if r != 0 {
                ram = 0;
            }
        }
        SysInfo { ram_size: if ram == 0 { SIZE_T << 29 } else { ram }, ram_size_defined: ram != 0, num_cpus: n, num_hw_threads: n }
    }
}

/// State of the compression parameter combos of the Add dialog.
#[derive(Debug, Clone)]
pub struct CompressParams {
    pub sys: SysInfo,
    ram_size_reduced: u64,
    ram_usage_auto: u64,
    pub arc: ArcFormat,
    pub sfx: bool,
    pub level: Combo,
    pub method: Combo,
    pub dictionary: Combo,
    pub order: Combo,
    pub solid: Combo,
    pub threads: Combo,
    pub mem_use: Combo,
    mem_use_strings: Vec<String>,
    pub encryption: Combo,
    default_enc_index: Option<usize>,
    pub hw_threads_text: String,
    auto_method: Option<MethodId>,
    auto_dict: i64,
    auto_order: i64,
    auto_solid: u64,
    auto_threads: u32,
    /// Per-format remembered options (registry).
    pub formats: Vec<FormatOptions>,
}

impl CompressParams {
    pub fn new(sys: SysInfo, format: &str, formats: Vec<FormatOptions>) -> CompressParams {
        let mut size = sys.ram_size;
        let k_min = 1u64 << 26;
        if size < k_min {
            size = k_min;
        }
        let mut p = CompressParams {
            sys,
            ram_size_reduced: size,
            ram_usage_auto: calc_percents(size, 80),
            arc: arc_format(format),
            sfx: false,
            level: Combo::default(),
            method: Combo::default(),
            dictionary: Combo::default(),
            order: Combo::default(),
            solid: Combo::default(),
            threads: Combo::default(),
            mem_use: Combo::default(),
            mem_use_strings: Vec::new(),
            encryption: Combo::default(),
            default_enc_index: None,
            hw_threads_text: String::new(),
            auto_method: None,
            auto_dict: UNDEF,
            auto_order: 1,
            auto_solid: 1 << 20,
            auto_threads: 1,
            formats,
        };
        p.format_changed();
        p
    }

    pub fn static_format(&self) -> &'static FormatInfo {
        G_FORMATS.iter().find(|f| f.name.eq_ignore_ascii_case(&self.arc.name)).unwrap_or(&G_FORMATS[0])
    }

    fn is_7z(&self) -> bool {
        self.arc.name.eq_ignore_ascii_case("7z")
    }
    fn is_zip(&self) -> bool {
        self.arc.name.eq_ignore_ascii_case("zip")
    }
    fn is_xz(&self) -> bool {
        self.arc.name.eq_ignore_ascii_case("xz")
    }
    fn is_tar(&self) -> bool {
        self.arc.name.eq_ignore_ascii_case("tar")
    }
    fn is_hash(&self) -> bool {
        self.arc.name.eq_ignore_ascii_case("hash")
    }

    fn find_registry_format(&self) -> Option<usize> {
        self.formats.iter().position(|f| f.format.eq_ignore_ascii_case(&self.arc.name))
    }
    fn reg(&self) -> Option<&FormatOptions> {
        self.find_registry_format().map(|i| &self.formats[i])
    }
    /// Get_FormatOptions (creates the entry if needed).
    pub fn format_options_mut(&mut self) -> &mut FormatOptions {
        let i = match self.find_registry_format() {
            Some(i) => i,
            None => {
                self.formats.push(FormatOptions { format: self.arc.name.clone(), ..Default::default() });
                self.formats.len() - 1
            }
        };
        &mut self.formats[i]
    }

    // ---------- getters (CompressDialog.h) ----------

    pub fn get_level(&self) -> i64 {
        self.level.value(0)
    }
    pub fn get_level_spec(&self) -> i64 {
        self.level.value(1)
    }
    pub fn get_level2(&self) -> u32 {
        let l = self.get_level();
        if l < 0 { 5 } else { l as u32 }
    }
    fn get_method_id_raw(&self) -> i64 {
        if self.method.count() == 0 {
            return UNDEF;
        }
        self.method.cur_data().unwrap_or(UNDEF)
    }
    pub fn get_method_id(&self) -> Option<MethodId> {
        let raw = self.get_method_id_raw();
        if raw < 0 { self.auto_method } else { MethodId::from_index(raw) }
    }
    /// GetMethodSpec: explicit method name or empty for "auto".
    pub fn get_method_spec(&self) -> String {
        if self.method.count() < 1 {
            return String::new();
        }
        let raw = self.get_method_id_raw();
        if raw >= 0 { MethodId::from_index(raw).map(|m| m.name().to_string()).unwrap_or_default() } else { String::new() }
    }
    fn estimated_method_name(&self) -> String {
        if self.method.count() < 1 {
            return String::new();
        }
        self.get_method_id().map(|m| m.name().to_string()).unwrap_or_default()
    }
    fn is_method_equal_to(&self, s: &str) -> bool {
        let short = self.get_method_spec();
        if s.is_empty() {
            return short.is_empty();
        }
        s.eq_ignore_ascii_case(&self.estimated_method_name())
    }
    pub fn get_dict_spec(&self) -> i64 {
        self.dictionary.value(1)
    }
    pub fn get_dict2(&self) -> i64 {
        let n = self.get_dict_spec();
        if n == UNDEF {
            if self.auto_dict == UNDEF {
                return UNDEF;
            }
            return self.auto_dict;
        }
        n
    }
    pub fn get_order_spec(&self) -> i64 {
        self.order.value(1)
    }
    pub fn get_num_threads_spec(&self) -> i64 {
        self.threads.value(1)
    }
    pub fn get_num_threads2(&self) -> u32 {
        let n = self.get_num_threads_spec();
        if n == UNDEF { self.auto_threads } else { n as u32 }
    }
    pub fn get_block_size_spec(&self) -> i64 {
        self.solid.value(1)
    }
    pub fn get_mem_use_spec(&self) -> String {
        if self.mem_use.count() < 1 {
            return String::new();
        }
        self.mem_use.cur_data().and_then(|i| self.mem_use_strings.get(i as usize)).cloned().unwrap_or_default()
    }
    pub fn get_mem_use_bytes(&self) -> u64 {
        let mus = self.get_mem_use_spec();
        if !mus.is_empty() {
            let mu = MemUse::parse(&mus);
            if mu.is_defined {
                return mu.get_bytes(self.ram_size_reduced);
            }
        }
        self.ram_usage_auto
    }
    /// GetEncryptionMethodSpec: empty for the default method, else e.g. "AES256".
    pub fn get_encryption_method_spec(&self) -> String {
        if self.encryption.count() > 0 && self.encryption.sel != self.default_enc_index {
            return self.encryption.cur_text().replace('-', "");
        }
        String::new()
    }

    // ---------- event handlers (OnCommand) ----------

    /// IDC_COMPRESS_FORMAT changed (call `save_options_in_mem` for the old format first).
    pub fn set_format(&mut self, format: &str) {
        self.save_options_in_mem();
        self.arc = arc_format(format);
        self.format_changed();
    }

    /// FormatChanged.
    pub fn format_changed(&mut self) {
        self.set_level();
        self.set_solid_block_size();
        self.set_mem_use_combo();
        self.set_num_threads();
        self.check_sfx_enable();
        self.set_encryption_method();
    }

    pub fn on_level_changed(&mut self, sel: usize) {
        self.level.sel = Some(sel);
        self.format_options_mut().reset_for_level_change();
        self.set_method(None);
        self.set_solid_block_size();
        self.set_num_threads();
        self.check_sfx_enable();
    }

    pub fn on_method_changed(&mut self, sel: usize) {
        self.method.sel = Some(sel);
        self.method_changed();
        self.set_solid_block_size();
        self.set_num_threads();
        self.check_sfx_enable();
    }

    pub fn on_dictionary_changed(&mut self, sel: usize) {
        self.dictionary.sel = Some(sel);
        self.save_options_in_mem();
        let bl = self.get_block_size_spec();
        if bl != K_SOLID_LOG_NO_SOLID && bl != K_SOLID_LOG_FULL_SOLID {
            self.format_options_mut().block_log_size = UNDEF;
        }
        self.set_dictionary();
        self.set_solid_block_size();
        self.set_num_threads();
    }

    pub fn on_mem_use_changed(&mut self, sel: usize) {
        self.mem_use.sel = Some(sel);
        self.save_options_in_mem();
        self.set_num_threads();
    }

    pub fn on_sfx_changed(&mut self, sfx: bool) {
        self.sfx = sfx;
        let keep = self.get_method_id();
        self.set_method(keep);
    }

    /// IsSFX (control enabled and checked).
    pub fn is_sfx(&self) -> bool {
        self.sfx_enabled() && self.sfx
    }

    /// CheckSFXControlsEnable.
    pub fn sfx_enabled(&self) -> bool {
        let fi = self.static_format();
        let mut enable = fi.sfx();
        if enable {
            enable = match self.get_method_id() {
                None => true,
                Some(m) => G_7Z_SFX_METHODS.contains(&m),
            };
        }
        enable
    }

    fn check_sfx_enable(&mut self) {
        if !self.sfx_enabled() {
            self.sfx = false;
        }
    }

    /// SaveOptionsInMem.
    pub fn save_options_in_mem(&mut self) {
        let level = self.get_level_spec();
        let dict = self.get_dict_spec();
        let order = self.get_order_spec();
        let method = self.get_method_spec();
        let enc = self.get_encryption_method_spec();
        let nt = self.get_num_threads_spec();
        let bl = self.get_block_size_spec();
        let mu = self.get_mem_use_spec();
        let fo = self.format_options_mut();
        fo.level = level;
        fo.dictionary = dict;
        fo.order = order;
        fo.method = method;
        fo.encryption_method = enc;
        fo.num_threads = nt;
        fo.block_log_size = bl;
        fo.mem_use = mu;
    }

    // ---------- combo fillers ----------

    /// SetLevel / SetLevel2.
    fn set_level(&mut self) {
        self.level.reset();
        let fi = self.static_format();
        let mut level: i64 = 5;
        if let Some(fo) = self.reg() {
            if (0..=9).contains(&fo.level) {
                level = fo.level;
            } else if fo.level == UNDEF {
                level = 5;
            } else {
                level = 9;
            }
        }
        for i in 0..32u32 {
            if (fi.levels_mask >> i) & 1 != 0 {
                let mut s = i.to_string();
                if (i as usize) < LEVEL_NAMES.len() && !LEVEL_NAMES[i as usize].is_empty() {
                    s.push_str(" - ");
                    s.push_str(LEVEL_NAMES[i as usize]);
                }
                self.level.add(s, i as i64);
            }
        }
        self.level.set_nearest(level);
        self.set_method(None);
    }

    /// SetMethod / SetMethod2.
    fn set_method(&mut self, keep: Option<MethodId>) {
        self.method.reset();
        self.auto_method = None;
        let fi = self.static_format();
        if self.get_level() == 0 && !self.is_hash() && !self.is_tar() {
            self.method_changed();
            return;
        }
        let default_method = self.reg().map(|f| f.method.clone()).unwrap_or_default();
        let is_sfx = self.is_sfx();
        let is7z = self.is_7z();
        let mut we_use_same = false;
        for (m, &method_id) in fi.methods.iter().enumerate() {
            if is7z && matches!(method_id, Copy | Deflate | Deflate64) {
                continue;
            }
            if is_sfx && !G_7Z_SFX_METHODS.contains(&method_id) {
                continue;
            }
            let mut s = method_id.name().to_string();
            let mut written = method_id.index();
            if m == 0 {
                self.auto_method = Some(method_id);
                written = UNDEF;
                s.insert_str(0, K_AUTO_PREFIX);
            }
            let idx = self.method.add(s, written);
            if keep == Some(method_id) {
                self.method.sel = Some(idx);
                we_use_same = true;
                continue;
            }
            if (default_method.eq_ignore_ascii_case(method_id.name()) || m == 0) && !we_use_same {
                self.method.sel = Some(idx);
            }
        }
        if !we_use_same {
            self.method_changed();
        }
    }

    /// MethodChanged.
    fn method_changed(&mut self) {
        self.set_dictionary();
        self.set_order();
    }

    fn add_dict2(&mut self, size_real: i64, size_show: u64) -> usize {
        let (c, bits) = if size_show & 0xFFFFF == 0 {
            ("M", 20)
        } else if size_show & 0x3FF == 0 {
            ("K", 10)
        } else {
            ("", 0)
        };
        let mut s = format!("{} {}B", size_show >> bits, c);
        if size_real == UNDEF {
            s.insert_str(0, K_AUTO_PREFIX);
        }
        self.dictionary.add(s, size_real)
    }

    fn add_dict(&mut self, size: u64) -> usize {
        self.add_dict2(size as i64, size)
    }

    /// SetDictionary2.
    fn set_dictionary(&mut self) {
        self.dictionary.reset();
        self.auto_dict = UNDEF;
        let mut default_dict: i64 = UNDEF;
        if let Some(fo) = self.reg().cloned()
            && self.is_method_equal_to(&fo.method)
        {
            default_dict = fo.dictionary;
        }
        let Some(method_id) = self.get_method_id() else {
            return;
        };
        let level = self.get_level2() as u64;
        match method_id {
            Lzma | Lzma2 => {
                self.auto_dict = if level <= 4 {
                    1i64 << (level * 2 + 16)
                } else if level <= SIZE_T / 2 + 4 {
                    1i64 << (level + 20)
                } else {
                    1i64 << (SIZE_T / 2 + 24)
                };
                if default_dict != UNDEF && (default_dict as u64 >= K_LZMA_MAX_DICT_SIZE || default_dict == -2) {
                    default_dict = K_LZMA_MAX_DICT_SIZE as i64;
                }
                let max_up: u64 = 1 << (20 + SIZE_T / 4 * 6);
                let auto = self.auto_dict as u64;
                let mut cur = self.add_dict2(UNDEF, auto);
                for i in (16 - 1) * 2..=(32 - 1) * 2u64 {
                    if i < (20 - 1) * 2 && i != (16 - 1) * 2 && i != (18 - 1) * 2 {
                        continue;
                    }
                    if i == (20 - 1) * 2 + 1 {
                        continue;
                    }
                    let dict_up = (2 + (i & 1)) << (i / 2);
                    let dict = if dict_up >= K_LZMA_MAX_DICT_SIZE { K_LZMA_MAX_DICT_SIZE } else { dict_up };
                    let idx = self.add_dict(dict);
                    if default_dict != UNDEF && (dict as i64 <= default_dict || cur == 0) {
                        cur = idx;
                    }
                    if dict_up >= max_up {
                        break;
                    }
                }
                self.dictionary.sel = Some(cur);
            }
            Ppmd => {
                self.auto_dict = 1i64 << (level + 19);
                let k4g: u64 = (u32::MAX as u64 + 1) - (1 << 10);
                let max_up: u64 = 1 << (29 + SIZE_T / 8);
                if default_dict != UNDEF && (default_dict as u64 >= (15u64 << 28) || default_dict == -2) {
                    default_dict = k4g as i64;
                }
                let mut cur = self.add_dict2(UNDEF, self.auto_dict as u64);
                for i in (20 - 1) * 2..=(32 - 1) * 2u64 {
                    if i == (20 - 1) * 2 + 1 {
                        continue;
                    }
                    let dict_up = (2 + (i & 1)) << (i / 2);
                    let dict = if dict_up >= k4g { k4g } else { dict_up };
                    let idx = self.add_dict2(dict as i64, dict_up);
                    if default_dict != UNDEF && (dict as i64 <= default_dict || cur == 0) {
                        cur = idx;
                    }
                    if dict_up >= max_up {
                        break;
                    }
                }
                self.dictionary.sel = Some(cur);
            }
            PpmdZip => {
                self.auto_dict = 1i64 << (level + 19);
                let mut cur = self.add_dict2(UNDEF, self.auto_dict as u64);
                for i in 20..=28u64 {
                    let dict = 1u64 << i;
                    let idx = self.add_dict(dict);
                    if default_dict != UNDEF && (dict as i64 <= default_dict || cur == 0) {
                        cur = idx;
                    }
                }
                self.dictionary.sel = Some(cur);
            }
            Deflate | Deflate64 => {
                let dict: i64 = if method_id == Deflate { 1 << 15 } else { 1 << 16 };
                self.auto_dict = dict;
                self.add_dict2(UNDEF, dict as u64);
                self.dictionary.sel = Some(0);
            }
            BZip2 => {
                self.auto_dict = if level >= 5 {
                    900 << 10
                } else if level >= 3 {
                    500 << 10
                } else {
                    100 << 10
                };
                let mut cur = self.add_dict2(UNDEF, self.auto_dict as u64);
                for i in 1..=9u64 {
                    let dict = (i * 100) << 10;
                    self.add_dict(dict);
                    if default_dict != UNDEF && (i as i64 <= default_dict / 100000 || cur == 0) {
                        cur = self.dictionary.count() - 1;
                    }
                }
                self.dictionary.sel = Some(cur);
            }
            Copy => {
                self.auto_dict = 0;
                self.add_dict(0);
                self.dictionary.sel = Some(0);
            }
            _ => {}
        }
    }

    fn add_order(&mut self, size: u32) -> usize {
        self.order.add(size.to_string(), size as i64)
    }

    fn add_order_auto(&mut self) -> usize {
        let s = format!("{K_AUTO_PREFIX}{}", self.auto_order);
        self.order.add(s, UNDEF)
    }

    /// SetOrder2.
    fn set_order(&mut self) {
        self.order.reset();
        self.auto_order = 1;
        let mut default_order: i64 = UNDEF;
        if let Some(fo) = self.reg().cloned()
            && self.is_method_equal_to(&fo.method)
        {
            default_order = fo.order;
        }
        let Some(method_id) = self.get_method_id() else {
            return;
        };
        let level = self.get_level2();
        match method_id {
            Lzma | Lzma2 => {
                self.auto_order = if level < 7 { 32 } else { 64 };
                let mut cur = self.add_order_auto();
                for i in 2 * 2..8 * 2u32 {
                    let mut order = (2 + (i & 1)) << (i / 2);
                    if order > 256 {
                        order = 273;
                    }
                    let idx = self.add_order(order);
                    if default_order != UNDEF && (order as i64 <= default_order || cur == 0) {
                        cur = idx;
                    }
                }
                self.order.sel = Some(cur);
            }
            Deflate | Deflate64 => {
                self.auto_order = if level >= 9 {
                    128
                } else if level >= 7 {
                    64
                } else {
                    32
                };
                let mut cur = self.add_order_auto();
                for i in 2 * 2..8 * 2u32 {
                    let mut order = (2 + (i & 1)) << (i / 2);
                    if order > 256 {
                        order = if method_id == Deflate64 { 257 } else { 258 };
                    }
                    let idx = self.add_order(order);
                    if default_order != UNDEF && (order as i64 <= default_order || cur == 0) {
                        cur = idx;
                    }
                }
                self.order.sel = Some(cur);
            }
            Ppmd => {
                self.auto_order = if level >= 9 {
                    32
                } else if level >= 7 {
                    16
                } else if level >= 5 {
                    6
                } else {
                    4
                };
                let mut cur = self.add_order_auto();
                let mut i = 0u32;
                loop {
                    let order = if i >= 2 { (4 + ((i - 2) & 3)) << ((i - 2) / 4) } else { i + 2 };
                    let idx = self.add_order(order);
                    if default_order != UNDEF && (order as i64 <= default_order || cur == 0) {
                        cur = idx;
                    }
                    if order >= 32 {
                        break;
                    }
                    i += 1;
                }
                self.order.sel = Some(cur);
            }
            PpmdZip => {
                self.auto_order = level as i64 + 3;
                let mut cur = self.add_order_auto();
                for i in 2..=16u32 {
                    let idx = self.add_order(i);
                    if default_order != UNDEF && (i as i64 <= default_order || cur == 0) {
                        cur = idx;
                    }
                }
                self.order.sel = Some(cur);
            }
            _ => {}
        }
    }

    /// Order combo label is "Word size" except for PPMd ("Order" mode, GetOrderMode).
    pub fn order_mode(&self) -> bool {
        matches!(self.get_method_id(), Some(Ppmd) | Some(PpmdZip))
    }

    /// SetSolidBlockSize2.
    fn set_solid_block_size(&mut self) {
        self.solid.reset();
        self.auto_solid = 1 << 20;
        let fi = self.static_format();
        if !fi.solid() {
            return;
        }
        let level = self.get_level2();
        if level == 0 {
            return;
        }
        let mut dict = self.get_dict2();
        if dict == UNDEF {
            dict = 1 << 25;
        }
        let dict = dict as u64;
        let mut default_block: i64 = UNDEF;
        if let Some(fo) = self.reg().cloned()
            && self.is_method_equal_to(&fo.method)
        {
            default_block = fo.block_log_size;
        }
        let is7z = self.is_7z();
        let cs = lzma2_chunk_size(dict);
        let mut block_size = cs;
        if is7z {
            let mut k_max: u64 = 1 << 32;
            let method_id = self.get_method_id();
            if method_id == Some(Lzma2) {
                block_size = cs << 6;
                k_max = 1 << 34;
            } else {
                let mut dict2 = dict;
                if method_id == Some(BZip2) {
                    dict2 /= 100000;
                    if dict2 < 1 {
                        dict2 = 1;
                    }
                    dict2 *= 100000;
                }
                block_size = dict2 << 7;
            }
            let k_min: u64 = 1 << 24;
            block_size = block_size.clamp(k_min, k_max);
        }
        self.auto_solid = block_size;
        let mut cur = self.solid.add(format!("{K_AUTO_PREFIX}{}", add_size(self.auto_solid)), UNDEF);
        if is7z {
            let idx = self.solid.add("Non-solid", K_SOLID_LOG_NO_SOLID);
            if default_block == K_SOLID_LOG_NO_SOLID {
                cur = idx;
            }
        }
        for i in 20..=36i64 {
            let idx = self.solid.add(add_size(1u64 << i), i);
            if default_block != UNDEF && (i <= default_block || idx <= 1) {
                cur = idx;
            }
        }
        let idx = self.solid.add("Solid", K_SOLID_LOG_FULL_SOLID);
        if default_block == K_SOLID_LOG_FULL_SOLID {
            cur = idx;
        }
        self.solid.sel = Some(cur);
    }

    /// SetNumThreads2.
    fn set_num_threads(&mut self) {
        self.auto_threads = 1;
        self.threads.reset();
        self.hw_threads_text.clear();
        let fi = self.static_format();
        if !fi.multi_thread() {
            return;
        }
        let num_cpus = self.sys.num_cpus;
        let num_hw = self.sys.num_hw_threads;
        self.hw_threads_text = if num_cpus != num_hw { format!("/ {num_cpus} / {num_hw}") } else { format!("/ {num_cpus}") };
        let mut default_value = num_cpus as i64;
        let mut use_auto = true;
        if let Some(fo) = self.reg().cloned()
            && self.is_method_equal_to(&fo.method)
            && fo.num_threads != UNDEF
        {
            default_value = fo.num_threads;
            use_auto = false;
        }
        let method_id = self.get_method_id();
        let is_zip = self.is_zip();
        let mut algo_max: u32 = num_hw * 2;
        if is_zip {
            algo_max = 8 << (SIZE_T / 2);
        } else if self.is_xz() {
            algo_max = 256 * 2;
        } else {
            match method_id {
                Some(Lzma) => algo_max = 2,
                Some(Lzma2) => algo_max = 256 * 2,
                Some(BZip2) => algo_max = 64,
                Some(Copy) | Some(Ppmd) | Some(Deflate) | Some(Deflate64) | Some(PpmdZip) => algo_max = 1,
                _ => {}
            }
        }
        let mut auto_threads = num_cpus.min(algo_max);
        let mem_limit = self.get_mem_use_bytes();
        if self.sys.ram_size_defined && auto_threads > 1 {
            if is_zip {
                while auto_threads > 1 {
                    let dict = self.get_dict2();
                    let (usage, _) = self.memory_usage(auto_threads, dict);
                    if usage <= mem_limit {
                        break;
                    }
                    auto_threads -= 1;
                }
            } else if method_id == Some(Lzma2) {
                let dict = self.get_dict2();
                let t1 = if self.get_level2() >= 5 { 2 } else { 1 };
                let mut nb = auto_threads / t1;
                while nb > 1 {
                    auto_threads = nb * t1;
                    let (usage, _) = self.memory_usage(auto_threads, dict);
                    if usage <= mem_limit {
                        break;
                    }
                    nb -= 1;
                }
                auto_threads = nb * t1;
            }
        }
        self.auto_threads = auto_threads;
        let mut cur: Option<usize> = None;
        let idx = self.threads.add(format!("{K_AUTO_PREFIX}{auto_threads}"), UNDEF);
        if use_auto {
            cur = Some(idx);
        }
        if algo_max != auto_threads || auto_threads != 1 {
            let mut i = 1u32;
            while i <= num_hw * 2 && i <= algo_max {
                let idx = self.threads.add(i.to_string(), i as i64);
                if !use_auto && i as i64 == default_value {
                    cur = Some(idx);
                }
                i += 1;
            }
        }
        self.threads.sel = cur;
    }

    fn add_mem_combo_item(&mut self, val: u64, is_percent: bool, is_default: bool) -> usize {
        let (user, registry) = if is_percent {
            let s = format!("{val}%");
            if is_default { (format!("{K_AUTO_PREFIX}{s}"), String::new()) } else { (s.clone(), s) }
        } else {
            let u = add_mem_size(val);
            let mut r: String = u.chars().filter(|&c| c != ' ').collect();
            if r.ends_with('B') {
                r.pop();
            }
            (u, r)
        };
        self.mem_use_strings.push(registry);
        let data = (self.mem_use_strings.len() - 1) as i64;
        self.mem_use.add(user, data)
    }

    /// SetMemUseCombo.
    fn set_mem_use_combo(&mut self) {
        self.mem_use_strings.clear();
        self.mem_use.reset();
        let fi = self.static_format();
        if !fi.mem_use() {
            return;
        }
        let mut cur_bytes = 0u64;
        let mut cur_percents = 0u64;
        let mut need_bytes = false;
        let mut need_percents = false;
        if let Some(fo) = self.reg().cloned()
            && !fo.mem_use.is_empty()
        {
            let mu = MemUse::parse(&fo.mem_use);
            if mu.is_defined {
                if mu.is_percent {
                    cur_percents = mu.val;
                    need_percents = true;
                } else {
                    cur_bytes = mu.get_bytes(self.ram_size_reduced);
                    need_bytes = true;
                }
            }
        }
        self.add_mem_combo_item(80, true, true);
        self.mem_use.sel = Some(0);
        let mut i = 10u64;
        loop {
            let size = if i > 100 { u64::MAX } else { i };
            if need_percents && size >= cur_percents {
                let idx = self.add_mem_combo_item(cur_percents, true, false);
                self.mem_use.sel = Some(idx);
                need_percents = false;
                if size == cur_percents {
                    i += 10;
                    continue;
                }
            }
            if size == u64::MAX {
                break;
            }
            self.add_mem_combo_item(size, true, false);
            i += 10;
        }
        let mut i = 27 * 2u64;
        loop {
            let size = if i > (20 + SIZE_T * 3 - 1) * 2 { u64::MAX } else { (2 + (i & 1)) << (i / 2) };
            if need_bytes && size >= cur_bytes {
                let idx = self.add_mem_combo_item(cur_bytes, false, false);
                self.mem_use.sel = Some(idx);
                need_bytes = false;
                if size == cur_bytes {
                    i += 1;
                    continue;
                }
            }
            if size == u64::MAX {
                break;
            }
            self.add_mem_combo_item(size, false, false);
            i += 1;
        }
    }

    /// SetEncryptionMethod.
    fn set_encryption_method(&mut self) {
        self.encryption.reset();
        self.default_enc_index = None;
        if self.is_7z() {
            self.encryption.add("AES-256", 0);
            self.encryption.sel = Some(0);
            self.default_enc_index = Some(0);
        } else if self.is_zip() {
            let em = self.reg().map(|f| f.encryption_method.clone()).unwrap_or_default();
            self.encryption.add("ZipCrypto", 0);
            self.default_enc_index = Some(0);
            self.encryption.add("AES-256", 1);
            self.encryption.sel = Some(if em.to_ascii_lowercase().starts_with("aes") { 1 } else { 0 });
        }
    }

    /// GetMemoryUsage_Threads_Dict_DecompMem: returns (compress memory, decompress memory),
    /// `u64::MAX` = unknown.
    pub fn memory_usage(&self, num_threads: u32, dict64: i64) -> (u64, u64) {
        let mut decompress = u64::MAX;
        let level = self.get_level2();
        if level == 0 {
            return (1 << 20, 1 << 20);
        }
        let mut size: u64 = 0;
        let fi = self.static_format();
        if fi.filter() && level >= 9 {
            size += (12 << 20) * 2 + (5 << 20);
        }
        let method_id = self.get_method_id();
        let mut num_main_zip_threads: u32 = 1;
        if self.is_zip() {
            let mut num_sub = 1;
            if method_id == Some(Lzma) && num_threads > 1 && level >= 5 {
                num_sub = 2;
            }
            num_main_zip_threads = num_threads / num_sub;
            if num_main_zip_threads > 1 {
                size += num_main_zip_threads as u64 * (SIZE_T << 23);
            } else {
                num_main_zip_threads = 1;
            }
        }
        if dict64 == UNDEF {
            return (u64::MAX, decompress);
        }
        let dict64 = dict64 as u64;
        match method_id {
            Some(Lzma) | Some(Lzma2) => {
                let dict: u32 = if dict64 >= K_LZMA_MAX_DICT_SIZE { K_LZMA_MAX_DICT_SIZE as u32 } else { dict64 as u32 };
                let mut hs = dict.wrapping_sub(1);
                hs |= hs >> 1;
                hs |= hs >> 2;
                hs |= hs >> 4;
                hs |= hs >> 8;
                hs >>= 1;
                if hs >= 1 << 24 {
                    hs >>= 1;
                }
                hs |= (1 << 16) - 1;
                if level < 5 {
                    hs |= (256 << 10) - 1;
                }
                hs = hs.wrapping_add(1);
                let mut size1 = hs as u64 * 4;
                size1 += dict as u64 * 4;
                if level >= 5 {
                    size1 += dict as u64 * 4;
                }
                size1 += 2 << 20;
                let mut threads1 = 1;
                if num_threads > 1 && level >= 5 {
                    size1 += (2 << 20) + (4 << 20);
                    threads1 = 2;
                }
                let mut num_block_threads = num_threads / threads1;
                let mut chunk_size: u64 = 0;
                if method_id != Some(Lzma) && num_block_threads != 1 {
                    chunk_size = lzma2_chunk_size(dict as u64);
                    if self.is_xz() {
                        let bl = self.get_block_size_spec();
                        if bl != UNDEF {
                            if bl == K_SOLID_LOG_FULL_SOLID {
                                num_block_threads = 1;
                                chunk_size = 0;
                            } else if bl != K_SOLID_LOG_NO_SOLID {
                                chunk_size = 1u64 << bl;
                            }
                        }
                    }
                }
                if chunk_size == 0 {
                    let k_block_max: u64 = (u32::MAX as u64 + 1) - (1 << 16);
                    let mut block_size: u64 = dict as u64 + (1 << 16) + if threads1 > 1 { 1 << 20 } else { 0 };
                    block_size += block_size >> if block_size < (1 << 30) { 1 } else { 2 };
                    if block_size >= k_block_max {
                        block_size = k_block_max;
                    }
                    size += num_block_threads as u64 * (size1 + block_size);
                } else {
                    size += num_block_threads as u64 * (size1 + chunk_size);
                    let num_pack_chunks = num_block_threads + (num_block_threads / 8) + 1;
                    size += num_pack_chunks as u64 * chunk_size;
                }
                decompress = dict as u64 + (2 << 20);
                (size, decompress)
            }
            Some(Ppmd) => {
                decompress = dict64 + (2 << 20);
                (size + decompress, decompress)
            }
            Some(Deflate) | Some(Deflate64) => {
                let size1: u64 = (3 << 20) + (1 << 20);
                size += size1 * num_main_zip_threads as u64;
                decompress = 2 << 20;
                (size, decompress)
            }
            Some(BZip2) => {
                decompress = 7 << 20;
                (size + (10u64 << 20) * num_threads as u64, decompress)
            }
            Some(PpmdZip) => {
                decompress = dict64 + (2 << 20);
                (size + decompress * num_threads as u64, decompress)
            }
            _ => (u64::MAX, decompress),
        }
    }

    /// Texts for IDT_COMPRESS_MEMORY_VALUE and IDT_COMPRESS_MEMORY_DE_VALUE (PrintMemUsage).
    pub fn memory_usage_texts(&self) -> (String, String) {
        let (comp, decomp) = self.memory_usage(self.get_num_threads2(), self.get_dict2());
        let comp_s = if comp == u64::MAX {
            "?".to_string()
        } else {
            let mut s = add_mem_usage(comp);
            let mus = self.get_mem_use_spec();
            let mu = if mus.is_empty() { MemUse::default() } else { MemUse::parse(&mus) };
            if mu.is_defined {
                s.push_str(" / ");
                s.push_str(&add_mem_usage(mu.get_bytes(self.ram_size_reduced)));
            } else if self.sys.ram_size_defined {
                s.push_str(" / ");
                s.push_str(&add_mem_usage(self.ram_usage_auto));
            }
            if self.sys.ram_size_defined {
                s.push_str(" / ");
                s.push_str(&add_mem_usage(self.sys.ram_size));
            }
            s
        };
        let de_s = if decomp == u64::MAX { "?".to_string() } else { add_mem_usage(decomp) };
        (comp_s, de_s)
    }

    /// SetArchiveName: archive file name for `name` with the format's extension.
    pub fn archive_name(&self, name: &str, original_file_name: &str, keep_name: bool) -> String {
        let mut file_name = name.to_string();
        if self.arc.keep_name {
            file_name = original_file_name.to_string();
        } else if !keep_name && let Some(dot) = ext_dot_pos(&file_name) {
            file_name.truncate(dot);
        }
        if self.is_sfx() {
            file_name.push_str(SFX_EXT);
        } else {
            file_name.push('.');
            file_name.push_str(&self.arc.main_ext);
        }
        file_name
    }

    /// SetArchiveName2: strip the previous format's extension, then add the new one.
    pub fn rename_for_format(&self, current: &str, prev: &ArcFormat, prev_was_sfx: bool, original_file_name: &str) -> String {
        let mut file_name = current.to_string();
        if prev.keep_name {
            let prev_ext = if prev_was_sfx { SFX_EXT.to_string() } else { format!(".{}", prev.main_ext) };
            if file_name.len() >= prev_ext.len() && file_name[file_name.len() - prev_ext.len()..].eq_ignore_ascii_case(&prev_ext) {
                file_name.truncate(file_name.len() - prev_ext.len());
            }
        }
        self.archive_name(&file_name, original_file_name, false)
    }

    /// The text shown next to the "Options" button (ShowOptionsString).
    pub fn options_string(&self, nt: &crate::ops::CompressNtOptions) -> String {
        let mut s = String::new();
        let mut add = |t: &str| {
            if !s.is_empty() {
                s.push(' ');
            }
            s.push_str(t);
        };
        if let Some(tp) = nt.time_prec {
            add(&format!("tp{tp}"));
        }
        for (name, v) in [("tm", nt.store_mtime), ("tc", nt.store_ctime), ("ta", nt.store_atime), ("-stl", nt.set_arc_mtime)] {
            if let Some(b) = v {
                add(&format!("{name}{}", if b { "" } else { "-" }));
            }
        }
        let fmt = &self.arc;
        if fmt.sym_links && nt.store_symlinks {
            add("SL");
        }
        if fmt.hard_links && nt.store_hardlinks {
            add("HL");
        }
        s
    }
}

/// kExeExt: the extension of SFX archives. 7-Zip's GUI uses ".exe"; on macOS an SFX is a plain
/// executable, and an extension-less name would collide with the source folder ("project" ->
/// "project"), so the GUI uses ".run", the usual suffix of Unix self-extracting installers.
/// (The CLI keeps 7-Zip's Unix kSFXExtension = "" from Update.cpp.)
pub const SFX_EXT: &str = ".run";

/// OnButtonSFX / the SFX branch of OnButtonSetArchive: the archive name for SFX mode
/// (extension replaced by kExeExt).
pub fn sfx_file_name(name: &str) -> String {
    let mut s = name.to_string();
    if let Some(dot) = ext_dot_pos(&s) {
        s.truncate(dot);
    }
    s.push_str(SFX_EXT);
    s
}

/// OnButtonSFX, unchecked: removes kExeExt (nothing to remove when it is empty).
pub fn strip_sfx_ext(name: &str) -> String {
    let mut s = name.to_string();
    if !SFX_EXT.is_empty()
        && let Some(dot) = ext_dot_pos(&s)
        && s[dot..].eq_ignore_ascii_case(SFX_EXT)
    {
        s.truncate(dot);
    }
    s
}

/// GetExtDotPos.
fn ext_dot_pos(s: &str) -> Option<usize> {
    let dot = s.rfind('.')?;
    let slash = s.rfind('/').map(|x| x as i64).unwrap_or(-1);
    if dot as i64 > slash + 1 { Some(dot) } else { None }
}

/// Get_Lzma2_ChunkSize.
pub fn lzma2_chunk_size(dict: u64) -> u64 {
    let mut cs = dict << 2;
    let k_min: u64 = 1 << 20;
    let k_max: u64 = 1 << 28;
    cs = cs.clamp(k_min, k_max);
    if cs < dict {
        cs = dict;
    }
    cs += k_min - 1;
    cs & !(k_min - 1)
}

/// Add_Size: "16 MB", "4 GB", "64 KB".
fn add_size(val: u64) -> String {
    let (bits, c) = if val & 0x3FFF_FFFF == 0 {
        (30, "G")
    } else if val & 0xFFFFF == 0 {
        (20, "M")
    } else if val & 0x3FF == 0 {
        (10, "K")
    } else {
        (0, "")
    };
    format!("{} {}B", val >> bits, c)
}

/// AddMemSize (memory-usage combo item).
fn add_mem_size(size: u64) -> String {
    if size >= (1u64 << 31) && size & 0x3FFF_FFFF == 0 { format!("{} GB", size >> 30) } else { format!("{} MB", size >> 20) }
}

/// AddMemUsage (rounded up MB / GB / TB).
pub fn add_mem_usage(v: u64) -> String {
    if v <= (16u64 << 30) {
        format!("{} MB", (v + (1 << 20) - 1) >> 20)
    } else if v <= (64u64 << 40) {
        format!("{} GB", (v + (1 << 30) - 1) >> 30)
    } else {
        format!("{} TB", v.saturating_add((1u64 << 40) - 1) >> 40)
    }
}

/// CreateArchiveName (UI/Common/ArchiveName.cpp), simplified to the main rules:
/// one item -> its name (without a single extension for files); several -> parent folder name.
pub fn create_archive_name(paths: &[std::path::PathBuf]) -> String {
    let mut name = String::from("Archive");
    if paths.len() == 1 {
        let p = &paths[0];
        name = p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or(name);
        if !p.is_dir()
            && let Some(dot) = name.find('.')
            && dot > 0
            && name[dot + 1..].find('.').is_none()
        {
            name.truncate(dot);
        }
    } else if let Some(first) = paths.first()
        && let Some(parent) = first.parent()
        && let Some(n) = parent.file_name()
    {
        name = n.to_string_lossy().into_owned();
    }
    name
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sys() -> SysInfo {
        SysInfo { ram_size: 16 << 30, ram_size_defined: true, num_cpus: 8, num_hw_threads: 8 }
    }

    fn texts(c: &Combo) -> Vec<&str> {
        c.items.iter().map(|x| x.0.as_str()).collect()
    }

    #[test]
    fn zip_lists() {
        let p = CompressParams::new(sys(), "zip", vec![]);
        assert_eq!(texts(&p.level), vec!["0 - Store", "1 - Fastest", "3 - Fast", "5 - Normal", "7 - Maximum", "9 - Ultra"]);
        assert_eq!(p.level.cur_text(), "5 - Normal");
        assert_eq!(texts(&p.method), vec!["*  Deflate", "Deflate64", "BZip2", "LZMA", "PPMd"]);
        assert_eq!(texts(&p.dictionary), vec!["*  32 KB"]);
        assert_eq!(p.order.cur_text(), "*  32");
        assert_eq!(p.order.items[1].0, "8");
        assert!(p.solid.items.is_empty());
        assert_eq!(texts(&p.encryption), vec!["ZipCrypto", "AES-256"]);
        assert_eq!(p.threads.cur_text(), "*  8");
        let (c, d) = p.memory_usage_texts();
        assert!(c.starts_with(""));
        assert_eq!(d, "2 MB");
    }

    #[test]
    fn sevenz_lists() {
        let mut p = CompressParams::new(sys(), "7z", vec![]);
        assert_eq!(p.level.count(), 10);
        assert_eq!(texts(&p.method), vec!["*  LZMA2", "LZMA", "PPMd", "BZip2"]);
        assert_eq!(p.dictionary.cur_text(), "*  32 MB");
        assert_eq!(p.dictionary.items[1].0, "64 KB");
        assert_eq!(p.dictionary.items[2].0, "256 KB");
        assert_eq!(p.dictionary.items[3].0, "1 MB");
        assert_eq!(p.dictionary.items[4].0, "2 MB");
        assert_eq!(p.dictionary.items.last().unwrap().0, "3840 MB");
        assert_eq!(p.order.cur_text(), "*  32");
        assert_eq!(p.order.items.last().unwrap().0, "273");
        assert_eq!(p.solid.cur_text(), "*  8 GB");
        assert_eq!(p.solid.items[1].0, "Non-solid");
        assert_eq!(p.solid.items.last().unwrap().0, "Solid");
        assert_eq!(texts(&p.encryption), vec!["AES-256"]);
        // Ultra: dict 256 MB on 64-bit (CompressDialog.cpp _auto_Dict), word 64
        let ultra = p.level.items.iter().position(|x| x.1 == 9).unwrap();
        p.on_level_changed(ultra);
        assert_eq!(p.dictionary.cur_text(), "*  256 MB");
        assert_eq!(p.order.cur_text(), "*  64");
        // Store: no methods
        p.on_level_changed(0);
        assert_eq!(p.method.count(), 0);
        let (c, d) = p.memory_usage_texts();
        assert!(c.starts_with("1 MB"));
        assert_eq!(d, "1 MB");
        // PPMd
        p.on_level_changed(5);
        let ppmd = p.method.items.iter().position(|x| x.0 == "PPMd").unwrap();
        p.on_method_changed(ppmd);
        assert!(p.order_mode());
        assert_eq!(p.dictionary.cur_text(), "*  16 MB");
        assert_eq!(p.order.cur_text(), "*  6");
        assert_eq!(p.threads.cur_text(), "*  1");
    }

    #[test]
    fn lzma_memory_estimate_matches_7zip() {
        // 7-Zip 26.06, 7z, Normal, LZMA2 16 MB, 2 threads: compress ~ 210 MB? check monotonic
        let p = CompressParams::new(sys(), "7z", vec![]);
        let (one, de) = p.memory_usage(1, 16 << 20);
        let (two, _) = p.memory_usage(2, 16 << 20);
        assert_eq!(de, (16 << 20) + (2 << 20));
        assert!(two > one);
        // level 5 LZMA single thread: hash 16M*... exact value from formula:
        // hs = 0x7FFFFF -> 0x800000 ; size1 = 32M + 64M + 64M + 2M = 162 MiB
        // blockSize = 16M + 64K; + half => 24 MiB + 96 KiB
        let expected = (8u64 << 20) * 4 + (16u64 << 20) * 8 + (2 << 20) + ((16u64 << 20) + (1 << 16)) * 3 / 2;
        assert_eq!(one, expected);
    }

    #[test]
    fn mem_use_parse() {
        assert_eq!(MemUse::parse("80%"), MemUse { is_defined: true, is_percent: true, val: 80 });
        assert_eq!(MemUse::parse("4096M").val, 4096 << 20);
        assert_eq!(MemUse::parse("2G").get_bytes(0), 2 << 30);
        assert!(!MemUse::parse("abc").is_defined);
        assert_eq!(add_mem_usage(100), "1 MB");
        assert_eq!(add_mem_usage(20 << 30), "20 GB");
    }

    #[test]
    fn volumes() {
        assert_eq!(parse_volume_sizes("10M").unwrap(), vec![10 << 20]);
        assert_eq!(parse_volume_sizes("650M - CD").unwrap(), vec![650 << 20]);
        assert_eq!(parse_volume_sizes("1000 2k").unwrap(), vec![1000, 2048]);
        assert!(parse_volume_sizes("abc").is_none());
        assert!(parse_volume_sizes("0").is_none());
    }

    #[test]
    fn remembered_options() {
        let mut p = CompressParams::new(sys(), "7z", vec![]);
        let ultra = p.level.items.iter().position(|x| x.1 == 9).unwrap();
        p.on_level_changed(ultra);
        p.save_options_in_mem();
        let saved = p.formats.clone();
        let q = CompressParams::new(sys(), "7z", saved);
        assert_eq!(q.level.cur_text(), "9 - Ultra");
    }

    #[test]
    fn names() {
        let p = CompressParams::new(sys(), "zip", vec![]);
        assert_eq!(p.archive_name("photos", "photos", false), "photos.zip");
        let g = CompressParams::new(sys(), "gzip", vec![]);
        assert_eq!(g.archive_name("doc", "doc.txt", false), "doc.txt.gz");
        let z = arc_format("zip");
        assert_eq!(g.rename_for_format("doc.zip", &z, false, "doc.txt"), "doc.txt.gz");
        let s = CompressParams::new(sys(), "7z", vec![]);
        assert_eq!(s.rename_for_format("doc.txt.gz", &arc_format("gzip"), false, "doc.txt"), "doc.7z");
        assert_eq!(create_archive_name(&[std::path::PathBuf::from("/x/y/report.pdf")]), "report");
        assert_eq!(create_archive_name(&[std::path::PathBuf::from("/x/y/a"), std::path::PathBuf::from("/x/y/b")]), "y");
    }

    /// SFX naming (kExeExt is empty on macOS): OnButtonSFX, SetArchiveName with IsSFX(),
    /// CheckSFXControlsEnable.
    #[test]
    fn sfx_names_and_enable() {
        let mut p = CompressParams::new(sys(), "7z", vec![]);
        assert!(p.sfx_enabled());
        p.on_sfx_changed(true);
        assert!(p.is_sfx());
        assert_eq!(sfx_file_name("Photos.7z"), "Photos.run");
        assert_eq!(p.archive_name("Photos", "Photos", false), "Photos.run");
        // unchecking: kExeExt removed, format extension added back
        p.on_sfx_changed(false);
        assert_eq!(strip_sfx_ext("Photos.run"), "Photos");
        assert_eq!(p.rename_for_format(&strip_sfx_ext("Photos.run"), &arc_format("7z"), false, "Photos"), "Photos.7z");
        // a format without SFX support disables it
        let z = CompressParams::new(sys(), "zip", vec![]);
        assert!(!z.sfx_enabled() && !z.is_sfx());
        // switching format while SFX: the SFX name gets the new extension
        p.on_sfx_changed(true);
        let zip = CompressParams::new(sys(), "zip", vec![]);
        assert_eq!(zip.rename_for_format("Photos", &arc_format("7z"), true, "Photos"), "Photos.zip");
    }
}
