//! Port of 7z2606-src/CPP/7zip/UI/Common/Bench.cpp: `Bench()` with an IBenchPrintCallback (the
//! console `b` command and the GUI's "Benchmark 2" total mode), with MethodBench for any codec
//! (CEncoderInfo::Generate / Encode / Decode), FreqBench ("CPU" lines and "nT CPU Freq"),
//! CrcBench (hash speed), TotalBench / TotalBench_Hash (the `-mm=*` table over g_Bench and
//! g_Hash), the bandwidth table of hash / filter methods (`-mm=crc32`), and the system lines of
//! CPP/Windows/SystemInfo.cpp (GetCompiler, GetSystemInfoText, GetRamSize).
//!
//! CPU usage is measured like 7-Zip on POSIX (CUserTime): process user + system time from
//! `times()` in `sysconf(_SC_CLK_TCK)` ticks, wall time in microseconds.
//!
//! Differences from 7-Zip (documented):
//! * `-maf` (thread affinity bundles) is accepted and ignored: 7-Zip only applies affinity on
//!   Windows and Linux (sched_setaffinity); macOS has no CPU affinity API.
//! * The "Compiler:" line names rustc instead of clang.
//! * Hash / AES variants (`CRC32:12`, `SHA1:2`, `AES256CBC:3`, ...) run when the Rust
//!   implementation offers that variant; otherwise the row stays empty (E_NOTIMPL), as 7-Zip does
//!   for variants its build lacks.

use crate::bench::BenchRes;
use crate::sys;
use std::io::Write;
use std::sync::OnceLock;
use std::time::Instant;
use sz_codecs::method_props::{OneMethodInfo, parse_mt_prop2, parse_prop_to_u32};
use sz_core::{CoderPropId, Decoder, Encoder, Filter, Hasher, PropValue, Result, SzError};

/// IBenchPrintCallback.
pub trait BenchPrintCallback: Sync {
    fn print(&self, s: &str);
    fn new_line(&self) {
        self.print("\n");
    }
    /// `Err(Aborted)` stops the benchmark.
    fn check_break(&self) -> Result<()> {
        Ok(())
    }
}

/// One `-m` property of the `b` command (CProperty): `-mmt1` -> ("mt1", ""), `-mm=*` -> ("m", "*").
pub use crate::set_properties::Property as BenchProperty;

fn prop(name: &str, value: &str) -> BenchProperty {
    BenchProperty { name: name.to_string(), value: value.to_string() }
}

const K_COMPLEX_IN_COMMANDS: u64 = 1 << 34;
const K_COMPLEX_IN_MS: u32 = 4000;
const K_BENCHMARK_USAGE_MULT: u64 = 1 << 16;
const K_NUM_HASH_DICT_BITS: u32 = 17;
const K_FILTER_UNPACK_SIZE: usize = 47 << 10;
const K_OLD_LZMA_DICT_BITS: u32 = 32;
const K_ADDITIONAL_SIZE: usize = 1 << 16;
const K_COMPRESSED_ADDITIONAL_SIZE: usize = 1 << 10;
const K_BENCH_MIN_DIC_LOG_SIZE: u32 = 18;
const K_SUB_BITS: u32 = 8;
const K_NUM_THREADS_MAX: u32 = 1 << 12;
const K_LZMA_MAX_DICT_SIZE: u64 = 15 << 28;
const K_NUM_FREQ_COMMANDS: u64 = 128;
const K_HASH_COMPLEX_MULT: u64 = 256;
const K_LZMA_ID: u64 = 0x030101;

const K_FIELD_SIZE_NAME: usize = 12;
const K_FIELD_SIZE_SMALL_NAME: usize = 4;
const K_FIELD_SIZE_SPEED: usize = 9;
const K_FIELD_SIZE_USAGE: usize = 5;
const K_FIELD_SIZE_RU: usize = 6;
const K_FIELD_SIZE_RATING: usize = 6;
const K_FIELD_SIZE_EU: usize = 5;
const K_FIELD_SIZE_EFFEC: usize = 5;
const K_FIELD_SIZE_CRC_SPEED: usize = 8;
const K_FIELD_SIZE_TOTAL_SIZE: usize = 4 + K_FIELD_SIZE_SPEED + K_FIELD_SIZE_USAGE + K_FIELD_SIZE_RU + K_FIELD_SIZE_RATING;
const K_FIELD_SIZE_EU_AND_EFFEC: usize = 2 + K_FIELD_SIZE_EU + K_FIELD_SIZE_EFFEC;
const K_SEP: &str = "  | ";

/// SetComplexCommandsMs.
fn set_complex_commands_ms(complex_in_ms: u32, is_specified_freq: bool, mut cpu_freq: u64, complex_in_commands: &mut u64) {
    *complex_in_commands = K_COMPLEX_IN_COMMANDS;
    const K_MIN_FREQ: u64 = 1_000_000 * 4;
    const K_MAX_FREQ: u64 = 1_000_000 * 20000;
    if cpu_freq < K_MIN_FREQ && !is_specified_freq {
        cpu_freq = K_MIN_FREQ;
    }
    if cpu_freq < K_MAX_FREQ || is_specified_freq {
        *complex_in_commands = if complex_in_ms != 0 { complex_in_ms as u64 * cpu_freq / 1000 } else { cpu_freq >> 2 };
    }
}

/// Benchmark_GetUsage_Percents.
fn usage_percents(usage: u64) -> u64 {
    (100 * usage + K_BENCHMARK_USAGE_MULT / 2) / K_BENCHMARK_USAGE_MULT
}

// ---------------------------------------------------------------------------------------------
// time

/// GetTimeCount (gettimeofday in microseconds; a monotonic clock here).
fn get_time_count() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_micros() as u64
}

/// GetFreq.
const GLOBAL_FREQ: u64 = 1_000_000;

/// CUserTime (POSIX: times()).
#[derive(Default, Clone, Copy)]
struct UserTime {
    sum: u64,
    prev: u64,
}

impl UserTime {
    fn init(&mut self) {
        self.sum = 0;
        self.prev = 0;
        self.update();
        self.sum = 0;
    }
    fn update(&mut self) {
        let v = sys::process_user_ticks();
        self.sum = self.sum.wrapping_add(v.wrapping_sub(self.prev));
        self.prev = v;
    }
    fn get_user_time(&mut self) -> u64 {
        self.update();
        self.sum
    }
}

/// CBenchInfo.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct BenchInfo {
    global_time: u64,
    global_freq: u64,
    user_time: u64,
    user_freq: u64,
    unpack_size: u64,
    pack_size: u64,
    num_iterations: u64,
}

fn get_u64_from_double(v: f64) -> u64 {
    const MAX: u64 = 1 << 62;
    if v > MAX as f64 { MAX } else { v as u64 }
}

/// MyMultDiv64.
fn my_mult_div64(m1: u64, m2: u64, d: u64) -> u64 {
    let d = if d == 0 { 1 } else { d };
    get_u64_from_double(m1 as f64 * m2 as f64 / d as f64)
}

impl BenchInfo {
    fn get_usage(&self) -> u64 {
        let user_freq = if self.user_freq == 0 { 1 } else { self.user_freq };
        let global_time = if self.global_time == 0 { 1 } else { self.global_time };
        let v = (self.user_time as i64 as f64 / user_freq as i64 as f64)
            * (self.global_freq as i64 as f64 / global_time as i64 as f64)
            * K_BENCHMARK_USAGE_MULT as f64;
        get_u64_from_double(v)
    }
    fn get_rating_per_usage(&self, rating: u64) -> u64 {
        if self.user_time == 0 {
            return 0;
        }
        let global_freq = if self.global_freq == 0 { 1 } else { self.global_freq };
        let v = (self.global_time as i64 as f64 / global_freq as i64 as f64)
            * (self.user_freq as i64 as f64 / self.user_time as i64 as f64)
            * rating as i64 as f64;
        get_u64_from_double(v)
    }
    fn get_speed(&self, num_units: u64) -> u64 {
        my_mult_div64(num_units, self.global_freq, self.global_time)
    }
    fn get_unpack_size_speed(&self) -> u64 {
        self.get_speed(self.unpack_size * self.num_iterations)
    }
}

/// CBenchInfoCalc.
#[derive(Default)]
struct BenchInfoCalc {
    global_start: u64,
    user_time: UserTime,
}

impl BenchInfoCalc {
    fn set_start_time(&mut self) {
        self.global_start = get_time_count();
        self.user_time.init();
    }
    fn set_finish_time(&mut self) -> BenchInfo {
        BenchInfo {
            global_time: get_time_count() - self.global_start,
            global_freq: GLOBAL_FREQ,
            user_time: self.user_time.get_user_time(),
            user_freq: sys::user_freq(),
            ..Default::default()
        }
    }
}

// ---------------------------------------------------------------------------------------------
// ratings

fn get_log_size(mut size: u64) -> u32 {
    let mut i = 0;
    loop {
        i += 1;
        size >>= 1;
        if size == 0 {
            return i;
        }
    }
}

fn get_log_size_sub(size: u64) -> u32 {
    if size <= 1 {
        return 0;
    }
    let i = get_log_size(size) - 1;
    let v = if i <= K_SUB_BITS { (size as u32) << (K_SUB_BITS - i) } else { (size >> (i - K_SUB_BITS)) as u32 };
    (i << K_SUB_BITS) + (v & ((1u32 << K_SUB_BITS) - 1))
}

fn get_num_commands_from_size_and_complexity(size: u64, complexity: i32) -> u64 {
    if complexity >= 0 { size.wrapping_mul(complexity as u64) } else { size / (-(complexity as i64)) as u64 }
}

/// CBenchProps.
#[derive(Debug, Clone, Copy, Default)]
struct BenchProps {
    lzma_rating_mode: bool,
    enc_complex: i32,
    dec_complex_compr: i32,
    dec_complex_unc: i32,
    key_size: usize,
}

impl BenchProps {
    fn set_lzma_complexity(&mut self) {
        self.enc_complex = 1200;
        self.dec_complex_unc = 4;
        self.dec_complex_compr = 190;
        self.lzma_rating_mode = true;
    }
    fn get_num_commands_enc(&self, unpack_size: u64) -> u64 {
        get_num_commands_from_size_and_complexity(unpack_size.max(100), self.enc_complex)
    }
    fn get_num_commands_dec(&self, pack_size: u64, unpack_size: u64) -> u64 {
        get_num_commands_from_size_and_complexity(pack_size, self.dec_complex_compr)
            + get_num_commands_from_size_and_complexity(unpack_size, self.dec_complex_unc)
    }
    fn get_rating_enc(&self, dict_size: u64, elapsed_time: u64, freq: u64, size: u64) -> u64 {
        let dict_size = dict_size.max(1 << K_BENCH_MIN_DIC_LOG_SIZE);
        let mut enc_complex = self.enc_complex;
        if self.lzma_rating_mode {
            let t = get_log_size_sub(dict_size).wrapping_sub(K_BENCH_MIN_DIC_LOG_SIZE << K_SUB_BITS);
            enc_complex = 870 + (t.wrapping_mul(t).wrapping_mul(5) >> (2 * K_SUB_BITS)) as i32;
        }
        let num_commands = get_num_commands_from_size_and_complexity(size, enc_complex);
        my_mult_div64(num_commands, freq, elapsed_time)
    }
    fn get_rating_dec(&self, elapsed_time: u64, freq: u64, out_size: u64, in_size: u64, num_iterations: u64) -> u64 {
        let num_commands = self.get_num_commands_dec(in_size, out_size) * num_iterations;
        my_mult_div64(num_commands, freq, elapsed_time)
    }
}

// ---------------------------------------------------------------------------------------------
// tables

/// CBenchMethod.
struct BenchMethod {
    weight: u32,
    dict_bits: u32,
    enc_complex: i32,
    dec_complex_compr: i32,
    dec_complex_unc: i32,
    name: &'static str,
}

const fn bm(weight: u32, dict_bits: u32, enc: i32, dec_c: i32, dec_u: i32, name: &'static str) -> BenchMethod {
    BenchMethod { weight, dict_bits, enc_complex: enc, dec_complex_compr: dec_c, dec_complex_unc: dec_u, name }
}

/// g_Bench.
static G_BENCH: &[BenchMethod] = &[
    bm(20, 18, 360, 145, 20, "LZMA:x1"),
    bm(20, 22, 600, 145, 20, "LZMA:x3"),
    bm(80, 24, 1220, 145, 20, "LZMA:x5:mt1"),
    bm(80, 24, 1220, 145, 20, "LZMA:x5:mt2"),
    bm(10, 16, 124, 40, 14, "Deflate:x1"),
    bm(20, 16, 376, 40, 14, "Deflate:x5"),
    bm(10, 16, 1082, 40, 14, "Deflate:x7"),
    bm(10, 17, 422, 40, 14, "Deflate64:x5"),
    bm(10, 15, 590, 69, 69, "BZip2:x1"),
    bm(20, 19, 815, 122, 122, "BZip2:x5"),
    bm(10, 19, 815, 122, 122, "BZip2:x5:mt2"),
    bm(10, 19, 2530, 122, 122, "BZip2:x7"),
    bm(10, 18, 1010, 0, 1150, "PPMD:x1"),
    bm(10, 22, 1655, 0, 1830, "PPMD:x5"),
    bm(2, 0, -16, 0, -16, "Swap4"),
    bm(2, 0, 3, 0, 4, "Delta:4"),
    bm(2, 0, 2, 0, 2, "BCJ"),
    bm(2, 0, 1, 0, 1, "ARM64"),
    bm(2, 0, 1, 0, 1, "RISCV"),
    bm(10, 0, 24, 0, 24, "AES256CBC:1"),
    bm(2, 0, 8, 0, 1, "AES256CBC:2"),
    bm(1, 0, 8, 0, -2, "AES256CBC:3"),
];

/// CBenchHash.
struct BenchHash {
    weight: u32,
    complex: u32,
    check_sum: u32,
    name: &'static str,
}

const fn bh(weight: u32, complex: u32, check_sum: u32, name: &'static str) -> BenchHash {
    BenchHash { weight, complex, check_sum, name }
}

/// g_Hash.
static G_HASH: &[BenchHash] = &[
    bh(20, 256, 0x21e207bb, "CRC32:12"),
    bh(2, 128, 0x21e207bb, "CRC32:32"),
    bh(2, 64, 0x21e207bb, "CRC32:64"),
    bh(10, 256, 0x41b901d1, "CRC64"),
    bh(5, 64, 0x43eac94f, "XXH64"),
    bh(2, 2340, 0x3398a904, "MD5"),
    bh(10, 2340, 0xff769021, "SHA1:1"),
    bh(2, (20 * 6 + 1) * 4 + 4, 0xff769021, "SHA1:2"),
    bh(10, 5100, 0x7913ba03, "SHA256:1"),
    bh(2, (32 * 4 + 1) * 4 + 4, 0x7913ba03, "SHA256:2"),
    bh(5, 3200, 0xe7aeb394, "SHA512:1"),
    bh(2, (40 * 4 + 1) * 4 + 4, 0xe7aeb394, "SHA512:2"),
    bh(5, 4200, 0xcecac10d, "SHA3-256"),
    bh(2, 4096, 0x85189d02, "BLAKE2sp:1"),
    bh(2, 1024, 0x85189d02, "BLAKE2sp:2"),
    bh(2, 512, 0x85189d02, "BLAKE2sp:3"),
];

// ---------------------------------------------------------------------------------------------
// printing

/// PrintNumber: right-aligned in `size + 1` columns (at least one leading space).
fn print_number(f: &dyn BenchPrintCallback, value: u64, size: usize) {
    f.print(&format!(" {value:>size$}"));
}

fn print_rating(f: &dyn BenchPrintCallback, rating: u64, size: usize) {
    print_number(f, (rating + 500_000) / 1_000_000, size);
}

fn print_percents(f: &dyn BenchPrintCallback, val: u64, divider: u64, size: usize) {
    let v = (val * 100 + divider / 2).checked_div(divider).unwrap_or(0);
    print_number(f, v, size);
}

fn print_chars(f: &dyn BenchPrintCallback, c: char, size: usize) {
    f.print(&c.to_string().repeat(size.min(255)));
}

fn print_spaces(f: &dyn BenchPrintCallback, size: usize) {
    print_chars(f, ' ', size);
}

fn print_usage(f: &dyn BenchPrintCallback, usage: u64, size: usize) {
    print_number(f, usage_percents(usage), size);
}

fn print_results4(f: &dyn BenchPrintCallback, usage: u64, rpu: u64, rating: u64, show_freq: bool, cpu_freq: u64) {
    print_usage(f, usage, K_FIELD_SIZE_USAGE);
    print_rating(f, rpu, K_FIELD_SIZE_RU);
    print_rating(f, rating, K_FIELD_SIZE_RATING);
    if show_freq {
        if cpu_freq == 0 {
            print_spaces(f, K_FIELD_SIZE_EU_AND_EFFEC);
        } else {
            print_percents(f, rating, cpu_freq * usage / K_BENCHMARK_USAGE_MULT, K_FIELD_SIZE_EU);
            print_percents(f, rating, cpu_freq, K_FIELD_SIZE_EFFEC);
        }
    }
}

/// CTotalBenchRes::Generate_From_BenchInfo + PrintResults(info, weight, ...).
fn print_results_info(
    f: Option<&dyn BenchPrintCallback>,
    info: &BenchInfo,
    weight: u32,
    rating: u64,
    show_freq: bool,
    cpu_freq: u64,
    res: Option<&mut BenchRes>,
) {
    let mut t = BenchRes { rating, num_iterations: 1, ..Default::default() };
    t.speed = info.get_unpack_size_speed();
    t.usage = info.get_usage();
    t.rpu = info.get_rating_per_usage(rating);
    if let Some(f) = f {
        if t.speed != 0 {
            print_number(f, t.speed / 1024, K_FIELD_SIZE_SPEED);
        } else {
            print_spaces(f, 1 + K_FIELD_SIZE_SPEED);
        }
        print_results4(f, t.usage, t.rpu, rating, show_freq, cpu_freq);
    }
    if let Some(res) = res {
        // Mult_For_Weight + Update_With_Res
        let w = weight as u64;
        t.num_iterations *= w;
        t.rpu *= w;
        t.rating *= w;
        t.usage *= w;
        t.speed *= w;
        res.add(&t);
    }
}

fn print_totals(f: &dyn BenchPrintCallback, show_freq: bool, cpu_freq: u64, show_speed: bool, res: &BenchRes) {
    let n = if res.num_iterations != 0 { res.num_iterations } else { 1 };
    let speed = res.speed / n;
    if show_speed && speed != 0 {
        print_number(f, speed / 1024, K_FIELD_SIZE_SPEED);
    } else {
        print_spaces(f, 1 + K_FIELD_SIZE_SPEED);
    }
    print_results4(f, res.usage / n, res.rpu / n, res.rating / n, show_freq, cpu_freq);
}

fn print_left(f: &dyn BenchPrintCallback, s: &str, size: usize) {
    f.print(s);
    if size > s.len() {
        print_spaces(f, size - s.len());
    }
}

fn print_right(f: &dyn BenchPrintCallback, s: &str, size: usize) {
    if size > s.len() {
        print_spaces(f, size - s.len());
    }
    f.print(s);
}

/// PrintRequirements (+ the non-Windows Add_LargePages_String: " (LP)" when g_LargePageSize != 0).
fn print_requirements(f: &dyn BenchPrintCallback, size_string: &str, size: Option<u64>, threads_string: &str, num_threads: u32) {
    f.print("RAM ");
    f.print(size_string);
    match size {
        Some(s) => print_number(f, s >> 20, 6),
        None => f.print("      ?"),
    }
    f.print(" MB");
    if sys::large_page_size() != 0 {
        f.print(" (LP)");
    }
    f.print(",  # ");
    f.print(threads_string);
    print_number(f, num_threads as u64, 3);
}

fn print_usage_and_threads(f: &dyn BenchPrintCallback, usage: u64, threads: u32) {
    print_requirements(f, "usage:", Some(usage), "Benchmark threads:   ", threads);
}

fn print_delimiter(f: &dyn BenchPrintCallback) {
    f.print(" |");
}

fn print_pow(f: &dyn BenchPrintCallback, pow: u32) {
    print_left(f, &format!("{pow}:"), K_FIELD_SIZE_SMALL_NAME);
}

fn bench_bw_print_usage_speed(f: &dyn BenchPrintCallback, usage: u64, speed: u64) {
    print_usage(f, usage, K_FIELD_SIZE_USAGE);
    print_number(f, speed / 1_000_000, K_FIELD_SIZE_CRC_SPEED);
}

// ---------------------------------------------------------------------------------------------
// system information

/// GetCompiler (the Rust toolchain instead of clang; the target features like the __ARM_FEATURE_*
/// list).
pub fn get_compiler() -> String {
    let mut s = String::new();
    let ver = env!("SZ_RUSTC_VERSION");
    let num = ver.split_whitespace().nth(1).unwrap_or("");
    s.push_str(" RUSTC ");
    s.push_str(num);
    s.push_str(" ver:");
    s.push_str(ver);
    let mut s2: Vec<&str> = Vec::new();
    #[cfg(target_arch = "x86_64")]
    {
        if cfg!(target_feature = "avx512vl") {
            s2.push("AVX512VL");
        } else if cfg!(target_feature = "avx512f") {
            s2.push("AVX512F");
        } else if cfg!(target_feature = "avx2") {
            s2.push("AVX2");
        } else if cfg!(target_feature = "avx") {
            s2.push("AVX");
        } else if cfg!(target_feature = "sse2") {
            s2.push("SSE2");
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if cfg!(all(target_feature = "aes", target_feature = "sha2")) {
            s2.push("CRYPTO");
        }
        if cfg!(target_feature = "sha2") {
            s2.push("SHA2");
        }
        if cfg!(target_feature = "aes") {
            s2.push("AES");
        }
        if cfg!(target_feature = "crc") {
            s2.push("CRC32");
        }
        // __ARM_FEATURE_UNALIGNED: always on AArch64
        s2.push("UNALIGNED");
    }
    if !s2.is_empty() {
        s.push_str(" : ");
        s.push_str(&s2.join(" "));
    }
    s
}

/// PrintPage.
fn print_page(v: u64) -> String {
    if v & ((1 << 20) - 1) == 0 {
        format!("{}MB", v >> 20)
    } else if v & ((1 << 10) - 1) == 0 {
        format!("{}KB", v >> 10)
    } else {
        format!("{v}B")
    }
}

/// GetSystemInfoText: OS line (uname), page size line, CPU name line ("<brand> 18C18T").
pub fn get_system_info_text() -> String {
    let mut res = String::new();
    // GetOsInfoText
    if let Some((sysname, release, version, machine)) = sys::uname_fields() {
        res.push_str(&format!("{sysname} : {release} : {version} : {machine}"));
    }
    res.push('\n');
    // AddCpuFeatures
    #[cfg(target_os = "macos")]
    let page = sys::sysctl_u64("hw.pagesize");
    #[cfg(not(target_os = "macos"))]
    let page: Option<u64> = None;
    if let Some(p) = page {
        res.push_str("PageSize:");
        res.push_str(&print_page(p));
        res.push('\n');
    }
    // GetCpuName_MultiLine
    let mut cpu = sys::sysctl_string("machdep.cpu.brand_string").unwrap_or_default();
    let mut s2 = String::new();
    if let Some(v) = sys::sysctl_u64("machdep.cpu.core_count") {
        s2.push_str(&format!("{v}C"));
    }
    if let Some(v) = sys::sysctl_u64("machdep.cpu.thread_count") {
        s2.push_str(&format!("{v}T"));
    }
    if !s2.is_empty() {
        if !cpu.is_empty() {
            cpu.push(' ');
        }
        cpu.push_str(&s2);
    }
    if !cpu.is_empty() {
        res.push_str(&cpu);
        res.push('\n');
    }
    res
}

/// NSystem::GetRamSize (sysctl hw.memsize on macOS).
pub fn get_ram_size() -> Option<u64> {
    sys::sysctl_u64("hw.memsize")
}

fn num_cpus() -> u32 {
    std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(1)
}

// ---------------------------------------------------------------------------------------------
// random data

/// CBaseRandomGenerator.
struct BaseRandomGenerator {
    a1: u32,
    a2: u32,
    salt: u32,
}

impl BaseRandomGenerator {
    fn new(salt: u32) -> Self {
        BaseRandomGenerator { a1: 362_436_069, a2: 521_288_629, salt }
    }
    #[inline(always)]
    fn get_rnd(&mut self) -> u32 {
        self.a1 = 36969u32.wrapping_mul(self.a1 & 0xffff).wrapping_add(self.a1 >> 16);
        self.a2 = 18000u32.wrapping_mul(self.a2 & 0xffff).wrapping_add(self.a2 >> 16);
        self.salt ^ (self.a1 << 16).wrapping_add(self.a2)
    }
}

/// RandGen_BufAfterPad: little-endian 32-bit words (the buffer is padded to 4 bytes).
fn rand_gen_buf_after_pad(buf: &mut [u8]) {
    let mut rg = BaseRandomGenerator::new(0);
    let (chunks, rem) = buf.as_chunks_mut::<4>();
    for c in chunks {
        *c = rg.get_rnd().to_le_bytes();
    }
    if !rem.is_empty() {
        let v = rg.get_rnd().to_le_bytes();
        let n = rem.len();
        rem.copy_from_slice(&v[..n]);
    }
}

/// CBenchRandomGenerator::GenerateSimpleRandom.
fn generate_simple_random(buf: &mut [u8], salt: u32) {
    let mut rg = BaseRandomGenerator::new(salt);
    for b in buf.iter_mut() {
        *b = rg.get_rnd() as u8;
    }
}

/// g_CrcTable entry.
fn crc_table_entry(i: u8) -> u32 {
    let mut r = i as u32;
    for _ in 0..8 {
        r = (r >> 1) ^ (0xEDB8_8320 & 0u32.wrapping_sub(r & 1));
    }
    r
}

fn crc_calc(data: &[u8]) -> u32 {
    sz_hash::crc32::crc_calc(data)
}

/// SetPseudoRand.
fn set_pseudo_rand(data: &mut [u8], mut start: u32) {
    for b in data.iter_mut() {
        *b = start as u8;
        start = start.wrapping_add(1);
    }
}

// ---------------------------------------------------------------------------------------------
// CPU frequency

/// CountCpuFreq: a chain of 128 dependent add / xor commands per iteration.
#[inline(never)]
fn count_cpu_freq(mut sum: u32, num: u32, val: u32) -> u32 {
    for _ in 0..num {
        for _ in 0..64 {
            sum = sum.wrapping_add(val);
            sum ^= val;
        }
    }
    sum
}

/// g_BenchCpuFreqTemp (an opaque 1).
fn bench_cpu_freq_temp() -> u32 {
    std::hint::black_box(1)
}

/// CFreqBench results.
struct FreqBenchRes {
    cpu_freq_res: u64,
    usage_res: u64,
}

/// CFreqBench::FreqBench.
fn freq_bench(
    f: Option<&dyn BenchPrintCallback>,
    complex_in_commands: u64,
    num_threads: u32,
    show_freq: bool,
    specified_freq: u64,
) -> Result<FreqBenchRes> {
    let num_threads = num_threads.max(1);
    let complexity = K_NUM_FREQ_COMMANDS;
    let mut num_iterations = complex_in_commands / complexity;
    let mut num_iterations2: u64 = 1 << 30;
    if num_iterations > num_iterations2 {
        num_iterations /= num_iterations2;
    } else {
        num_iterations2 = num_iterations;
        num_iterations = 1;
    }
    let mut calc = BenchInfoCalc::default();
    if num_threads > 1 {
        calc.set_start_time();
        let results: Vec<Result<()>> = std::thread::scope(|s| {
            let hs: Vec<_> = (0..num_threads)
                .map(|_| {
                    s.spawn(move || -> Result<()> {
                        let mut sum = bench_cpu_freq_temp();
                        for _ in 0..num_iterations {
                            if let Some(f) = f {
                                f.check_break()?;
                            }
                            sum = count_cpu_freq(sum, num_iterations2 as u32, bench_cpu_freq_temp());
                        }
                        std::hint::black_box(sum);
                        Ok(())
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap_or_else(|_| Err(SzError::Other("thread panicked".into())))).collect()
        });
        for r in results {
            r?;
        }
    } else {
        calc.set_start_time();
        let mut sum = bench_cpu_freq_temp();
        for _ in 0..num_iterations {
            sum = count_cpu_freq(sum, num_iterations2 as u32, bench_cpu_freq_temp());
            if let Some(f) = f {
                f.check_break()?;
            }
        }
        std::hint::black_box(sum);
    }
    let mut info = calc.set_finish_time();
    info.unpack_size = 0;
    info.pack_size = 0;
    info.num_iterations = 1;
    let num_commands = num_iterations * num_iterations2 * num_threads as u64 * complexity;
    let rating = info.get_speed(num_commands);
    let cpu_freq_res = rating / num_threads as u64;
    let usage_res = info.get_usage();
    if let Some(f) = f {
        let cf = if show_freq { if specified_freq != 0 { specified_freq } else { cpu_freq_res } } else { 0 };
        print_results_info(Some(f), &info, 0, rating, show_freq, cf, None);
        f.check_break()?;
    }
    Ok(FreqBenchRes { cpu_freq_res, usage_res })
}

// ---------------------------------------------------------------------------------------------
// coders

fn not_impl() -> SzError {
    SzError::Unsupported("E_NOTIMPL".into())
}

fn is_not_impl(e: &SzError) -> bool {
    matches!(e, SzError::Unsupported(_))
}

fn s_false() -> SzError {
    SzError::Data("benchmark: data check failed (S_FALSE)".into())
}

enum EncCoder {
    Coder(Box<dyn Encoder>),
    Filter(Box<dyn Filter>),
}

enum DecCoder {
    Coder(Box<dyn Decoder>),
    Filter(Box<dyn Filter>),
}

/// ICryptoProperties for the AES coders: CreateCoder + SetKey + SetInitVector.
fn create_aes_cbc(encode: bool, key: &[u8], iv: &[u8; 16], props: Option<&[(CoderPropId, PropValue)]>) -> Result<Box<dyn Filter>> {
    if encode {
        let mut c = sz_crypto::AesCbcEncoder::with_key_size(32);
        if let Some(p) = props {
            c.set_props(p).map_err(|_| not_impl())?;
        }
        c.set_key(key)?;
        c.set_iv(iv);
        Ok(Box::new(c))
    } else {
        let mut c = sz_crypto::AesCbcDecoder::with_key_size(32);
        if let Some(p) = props {
            c.set_props(p).map_err(|_| not_impl())?;
        }
        c.set_key(key)?;
        c.set_iv(iv);
        Ok(Box::new(c))
    }
}

/// CCrcOutStream: counts and (optionally) CRCs what the decoder writes.
struct CrcOutStream {
    crc: u32,
    calc_crc: bool,
    pos: u64,
}

impl Write for CrcOutStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.calc_crc {
            self.crc = sz_hash::crc32::crc_update(self.crc, buf);
        }
        self.pos += buf.len() as u64;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// My_FilterBench.
fn my_filter_bench(filter: &mut dyn Filter, data: &mut [u8], mut crc: Option<&mut u32>) {
    let mut pos = 0usize;
    let size_all = data.len();
    while pos < size_all {
        let size = size_all - pos;
        let cur = if crc.is_some() { 1usize << 17 } else { 1 << 24 }.min(size);
        let mut processed = filter.filter(&mut data[pos..pos + cur]);
        if processed > size || processed == 0 {
            processed = size;
        }
        if let Some(c) = crc.as_deref_mut() {
            *c = sz_hash::crc32::crc_update(*c, &data[pos..pos + processed]);
        }
        pos += processed;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CheckCrcMode {
    Always,
    FirstPass,
}

/// CEncoderInfo.
struct EncoderInfo {
    encoder: Option<EncCoder>,
    decoders: Vec<DecCoder>,
    is_filter: bool,
    num_iterations: u64,
    salt: u32,
    check_crc_enc: bool,
    use_real_data_enc: bool,
    check_crc_mode_dec: CheckCrcMode,
    crc: u32,
    buffer_size: usize,
    compressed_size: usize,
    data: Vec<u8>,
    out: Vec<u8>,
    rg_copy: Vec<u8>,
    props: Vec<u8>,
    generate_dict_bits: u32,
    method: OneMethodInfo,
}

impl EncoderInfo {
    /// CEncoderInfo::Generate.
    fn generate(&mut self, file_data: Option<&[u8]>) -> Result<()> {
        let n = self.buffer_size;
        match file_data {
            Some(fd) => self.data = fd[..n].to_vec(),
            None => {
                self.data = vec![0u8; n];
                if self.generate_dict_bits == 0 {
                    generate_simple_random(&mut self.data, self.salt);
                } else {
                    crate::bench::generate_lz(&mut self.data, self.generate_dict_bits, self.salt);
                }
                self.crc = crc_calc(&self.data);
            }
        }
        let reduce_size = n as u64;
        let props = self.method.coder_props(Some(reduce_size));
        let is_aes = self.is_aes();
        match self.encoder.as_mut().ok_or_else(not_impl)? {
            EncCoder::Filter(f) => {
                // the data is copied to both buffers before the timed loop
                self.out = self.data.clone();
                self.rg_copy = self.data.clone();
                if !is_aes {
                    f.set_props(&props)?;
                }
                self.props = f.props();
            }
            EncCoder::Coder(e) => {
                self.out = Vec::with_capacity(K_COMPRESSED_ADDITIONAL_SIZE + n + n / 16);
                e.set_props(&props)?;
                self.props = e.props();
            }
        }
        Ok(())
    }

    fn is_aes(&self) -> bool {
        self.method.method_name.eq_ignore_ascii_case("AES256CBC")
    }

    /// The timed part of CEncoderInfo::Encode.
    fn encode_loop(&mut self, f: Option<&dyn BenchPrintCallback>) -> Result<(u64, u64)> {
        let mut unpack = 0u64;
        let mut pack = 0u64;
        let mut prev = 0u64;
        let n = self.num_iterations;
        let mask: u32 = if self.check_crc_enc { 0 } else { 0xFFFF };
        let use_crc = (mask as u64) < n;
        let mut crc_prev: Option<u32> = None;
        let use_real_data = self.use_real_data_enc;
        let mut data_was_changed = use_real_data;
        if self.is_filter {
            self.compressed_size = self.buffer_size;
        } else {
            self.compressed_size = 0;
        }
        let mut i = n;
        while i != 0 {
            i -= 1;
            if let Some(f) = f
                && unpack - prev >= (1 << 26)
            {
                prev = unpack;
                f.check_break()?;
            }
            let calc_crc = use_crc && ((i as u32) & mask) == 0;
            let mut crc_cur = sz_hash::crc32::CRC_INIT_VAL;
            match self.encoder.as_mut().ok_or_else(not_impl)? {
                EncCoder::Filter(filter) => {
                    let use_out = i == n - 1 || calc_crc || use_real_data;
                    let buf: &mut [u8] = if use_out {
                        if data_was_changed {
                            self.out.copy_from_slice(&self.data);
                        }
                        data_was_changed = true;
                        &mut self.out
                    } else {
                        &mut self.rg_copy
                    };
                    filter.init()?;
                    my_filter_bench(filter.as_mut(), buf, if calc_crc { Some(&mut crc_cur) } else { None });
                }
                EncCoder::Coder(enc) => {
                    self.out.clear();
                    let mut input: &[u8] = &self.data;
                    enc.encode(&mut input, &mut self.out, Some(self.buffer_size as u64), None)?;
                    if !input.is_empty() {
                        return Err(SzError::Other("E_FAIL: benchmark input was not finished".into()));
                    }
                    if calc_crc {
                        crc_cur = sz_hash::crc32::crc_update(crc_cur, &self.out);
                    }
                    if self.compressed_size != self.out.len() {
                        if self.compressed_size != 0 {
                            return Err(SzError::Other("E_FAIL: benchmark packed size changed".into()));
                        }
                        self.compressed_size = self.out.len();
                    }
                }
            }
            if calc_crc {
                let c = crc_cur ^ sz_hash::crc32::CRC_INIT_VAL;
                if let Some(p) = crc_prev
                    && p != c
                {
                    return Err(SzError::Other("E_FAIL: benchmark packed data changed".into()));
                }
                crc_prev = Some(c);
            }
            unpack += self.buffer_size as u64;
            pack += self.compressed_size as u64;
        }
        self.encoder = None;
        Ok((unpack, pack))
    }
}

/// CEncoderInfo::Decode for one decoder.
#[allow(clippy::too_many_arguments)]
fn decode_loop(
    dec: &mut DecCoder,
    packed: &[u8],
    compressed_size: usize,
    props: &[u8],
    out_size: usize,
    crc: u32,
    num_iterations: u64,
    check_crc_mode: CheckCrcMode,
    f: Option<&dyn BenchPrintCallback>,
) -> Result<()> {
    let DecCoder::Coder(d) = dec else { return Err(SzError::Other("E_FAIL".into())) };
    if !props.is_empty() {
        d.set_decoder_props(props)?;
    }
    let mut unpack = 0u64;
    let mut prev = 0u64;
    for _ in 0..num_iterations {
        if let Some(f) = f
            && unpack - prev >= (1 << 26)
        {
            f.check_break()?;
            prev = unpack;
        }
        let mut w = CrcOutStream { crc: sz_hash::crc32::CRC_INIT_VAL, calc_crc: true, pos: 0 };
        let mut input: &[u8] = &packed[..compressed_size];
        d.set_finish_mode(true);
        d.decode(&mut input, &mut w, Some(out_size as u64), None)?;
        if !input.is_empty() {
            return Err(s_false());
        }
        if let Some(p) = d.in_processed()
            && p != compressed_size as u64
        {
            return Err(s_false());
        }
        if w.pos != out_size as u64 {
            return Err(s_false());
        }
        let _ = check_crc_mode; // coders: CRC checked on every pass (k_CheckCrcMode_Always)
        if w.crc ^ sz_hash::crc32::CRC_INIT_VAL != crc {
            return Err(s_false());
        }
        unpack += out_size as u64;
    }
    Ok(())
}

/// CEncoderInfo::Decode for a filter (decoded in place).
#[allow(clippy::too_many_arguments)]
fn decode_filter_loop(
    dec: &mut DecCoder,
    out: &mut [u8],
    rg_copy: &mut [u8],
    compressed_size: usize,
    props: &[u8],
    crc: u32,
    num_iterations: u64,
    check_crc_mode: CheckCrcMode,
    is_aes: bool,
    f: Option<&dyn BenchPrintCallback>,
) -> Result<()> {
    let DecCoder::Filter(filt) = dec else { return Err(SzError::Other("E_FAIL".into())) };
    if !props.is_empty() && !is_aes {
        filt.set_decoder_props(props)?;
    }
    if compressed_size > rg_copy.len() {
        return Err(SzError::Other("E_FAIL".into()));
    }
    let mut unpack = 0u64;
    let mut prev = 0u64;
    for i in 0..num_iterations {
        if let Some(f) = f
            && unpack - prev >= (1 << 26)
        {
            f.check_break()?;
            prev = unpack;
        }
        let mut calc_crc = i == 0;
        let use_copy = check_crc_mode == CheckCrcMode::Always;
        if use_copy {
            calc_crc = true;
            rg_copy[..compressed_size].copy_from_slice(&out[..compressed_size]);
        }
        let data: &mut [u8] = if use_copy { &mut rg_copy[..compressed_size] } else { &mut out[..compressed_size] };
        let mut c = sz_hash::crc32::CRC_INIT_VAL;
        filt.init()?;
        my_filter_bench(filt.as_mut(), data, if calc_crc { Some(&mut c) } else { None });
        if calc_crc && c ^ sz_hash::crc32::CRC_INIT_VAL != crc {
            return Err(s_false());
        }
        unpack += out.len() as u64;
    }
    Ok(())
}

/// CBenchCallbackToPrint.
struct CallbackToPrint<'a> {
    f: &'a dyn BenchPrintCallback,
    need_print: bool,
    use_2_columns: bool,
    show_freq: bool,
    name_field_size: usize,
    encode_weight: u32,
    decode_weight: u32,
    cpu_freq: u64,
    dict_size: u64,
    bench_props: BenchProps,
    encode_res: BenchRes,
    decode_res: BenchRes,
    results: [BenchInfo; 2],
}

impl<'a> CallbackToPrint<'a> {
    fn new(f: &'a dyn BenchPrintCallback) -> Self {
        CallbackToPrint {
            f,
            need_print: true,
            use_2_columns: false,
            show_freq: false,
            name_field_size: 0,
            encode_weight: 1,
            decode_weight: 1,
            cpu_freq: 0,
            dict_size: 0,
            bench_props: BenchProps::default(),
            encode_res: BenchRes::default(),
            decode_res: BenchRes::default(),
            results: [BenchInfo::default(); 2],
        }
    }
    fn init(&mut self) {
        self.encode_res = BenchRes::default();
        self.decode_res = BenchRes::default();
    }
    fn set_encode_result(&mut self, info: &BenchInfo) -> Result<()> {
        self.f.check_break()?;
        self.results[0] = *info;
        if self.need_print {
            let rating =
                self.bench_props.get_rating_enc(self.dict_size, info.global_time, info.global_freq, info.unpack_size * info.num_iterations);
            print_results_info(Some(self.f), info, self.encode_weight, rating, self.show_freq, self.cpu_freq, Some(&mut self.encode_res));
            if !self.use_2_columns {
                self.f.new_line();
            }
        }
        Ok(())
    }
    fn set_decode_result(&mut self, info: &BenchInfo) -> Result<()> {
        self.f.check_break()?;
        self.results[1] = *info;
        if self.need_print {
            let rating =
                self.bench_props.get_rating_dec(info.global_time, info.global_freq, info.unpack_size, info.pack_size, info.num_iterations);
            if self.use_2_columns {
                self.f.print(K_SEP);
            } else {
                print_spaces(self.f, self.name_field_size);
            }
            let mut info2 = *info;
            info2.unpack_size *= info2.num_iterations;
            info2.pack_size *= info2.num_iterations;
            info2.num_iterations = 1;
            print_results_info(Some(self.f), &info2, self.decode_weight, rating, self.show_freq, self.cpu_freq, Some(&mut self.decode_res));
        }
        Ok(())
    }
}

/// GetNumIterations.
fn get_num_iterations(num_commands: u64, complex_in_commands: u64) -> u64 {
    let num_commands = num_commands.max(1 << 4);
    let res = complex_in_commands / num_commands;
    if res == 0 { 1 } else { res }
}

fn thread_result(r: std::thread::Result<Result<()>>) -> Result<()> {
    r.unwrap_or_else(|_| Err(SzError::Other("benchmark thread panicked".into())))
}

/// MethodBench.
#[allow(clippy::too_many_arguments)]
fn method_bench(
    complex_in_commands: u64,
    old_lzma_bench_mode: bool,
    num_threads: u32,
    method2: &OneMethodInfo,
    uncompressed_data_size: usize,
    file_data: Option<&[u8]>,
    generate_dict_bits: u32,
    print: Option<&dyn BenchPrintCallback>,
    callback: &mut CallbackToPrint,
) -> Result<()> {
    let mut method = method2.clone();
    let Some(codec) = sz_codecs::find_codec_by_name_dir(&method.method_name, true) else { return Err(not_impl()) };
    if codec.num_streams != 1 {
        return Err(SzError::InvalidArg("numStreams != 1".into()));
    }
    let method_id = codec.id;
    if sz_codecs::is_crypto(method_id) {
        // 7zAES needs ICryptoSetPassword + key cache; not part of g_Bench
        return Err(not_impl());
    }
    let is_aes = method_id == sz_codecs::ids::AES256CBC;
    let mut num_encoder_threads = num_threads.max(1);
    let mut num_sub_decoder_threads = 1u32;
    if old_lzma_bench_mode && method_id == K_LZMA_ID {
        if num_threads == 1 && method.get_num_threads() < 0 {
            method.add_prop_num_threads(1);
        }
        let n = method.get_lzma_num_threads();
        if num_threads > 1 && n > 1 {
            num_encoder_threads = num_threads.div_ceil(2);
            num_sub_decoder_threads = 2;
        }
    }
    let bp = callback.bench_props;
    let crc = file_data.map(|d| crc_calc(&d[..uncompressed_data_size])).unwrap_or(0);
    let mut encoders: Vec<EncoderInfo> = Vec::with_capacity(num_encoder_threads as usize);
    for i in 0..num_encoder_threads {
        let mut key = [0u8; 32];
        let mut iv = [0u8; 16];
        set_pseudo_rand(&mut iv, 17);
        set_pseudo_rand(&mut key, 51);
        let key_size = if bp.key_size == 0 { 32 } else { bp.key_size };
        let enc_props = method.coder_props(Some(uncompressed_data_size as u64));
        let encoder = if is_aes {
            EncCoder::Filter(create_aes_cbc(true, &key[..key_size], &iv, Some(&enc_props))?)
        } else {
            match sz_codecs::create_coder(method_id, true) {
                Some(sz_codecs::CreatedCoder::Encoder(e)) => EncCoder::Coder(e),
                Some(sz_codecs::CreatedCoder::Filter(f)) => EncCoder::Filter(f),
                _ => return Err(not_impl()),
            }
        };
        let is_filter = matches!(encoder, EncCoder::Filter(_));
        let num_dec_sub = {
            let n = method.get_num_threads();
            if n <= 0 { 1 } else { n as u32 }
        };
        let mut decoders = Vec::new();
        for _ in 0..num_sub_decoder_threads {
            let d = if is_aes {
                DecCoder::Filter(create_aes_cbc(false, &key[..key_size], &iv, Some(&enc_props))?)
            } else if is_filter {
                match sz_codecs::create_coder(method_id, false) {
                    Some(sz_codecs::CreatedCoder::Filter(f)) => DecCoder::Filter(f),
                    _ => return Err(not_impl()),
                }
            } else {
                match sz_codecs::create_decoder_mt(method_id, num_dec_sub, u64::MAX) {
                    Some((d, _)) => DecCoder::Coder(d),
                    None => return Err(not_impl()),
                }
            };
            decoders.push(d);
        }
        let check = bp.enc_complex > 30;
        let mut mode_dec = CheckCrcMode::Always;
        if bp.dec_complex_compr + bp.dec_complex_unc <= 30 {
            mode_dec = CheckCrcMode::FirstPass;
        }
        let mut use_real = check;
        if file_data.is_some() {
            use_real = true;
            mode_dec = CheckCrcMode::Always;
        }
        let salt = crc_table_entry(i as u8) ^ (crc_table_entry((i >> 8) as u8) << 3);
        encoders.push(EncoderInfo {
            encoder: Some(encoder),
            decoders,
            is_filter,
            num_iterations: get_num_iterations(bp.get_num_commands_enc(uncompressed_data_size as u64), complex_in_commands),
            salt,
            check_crc_enc: check,
            use_real_data_enc: use_real,
            check_crc_mode_dec: mode_dec,
            crc,
            buffer_size: uncompressed_data_size,
            compressed_size: 0,
            data: Vec::new(),
            out: Vec::new(),
            rg_copy: Vec::new(),
            props: Vec::new(),
            generate_dict_bits,
            method: method.clone(),
        });
    }
    if let Some(p) = print {
        p.check_break()?;
    }

    // ---------- Encode ----------
    let mut calc = BenchInfoCalc::default();
    if num_encoder_threads > 1 {
        let barrier = std::sync::Barrier::new(num_encoder_threads as usize + 1);
        let start_cell = std::sync::Mutex::new(BenchInfoCalc::default());
        let results: Vec<Result<()>> = std::thread::scope(|s| {
            let hs: Vec<_> = encoders
                .iter_mut()
                .map(|e| {
                    let barrier = &barrier;
                    s.spawn(move || -> Result<()> {
                        let g = e.generate(file_data);
                        barrier.wait();
                        g?;
                        e.encode_loop(print).map(|_| ())
                    })
                })
                .collect();
            barrier.wait();
            start_cell.lock().unwrap().set_start_time();
            hs.into_iter().map(|h| thread_result(h.join())).collect()
        });
        calc = start_cell.into_inner().unwrap();
        for r in results {
            r?;
        }
    } else {
        let e = &mut encoders[0];
        e.generate(file_data)?;
        calc.set_start_time();
        e.encode_loop(print)?;
    }
    let mut info = calc.set_finish_time();
    info.num_iterations = encoders[0].num_iterations;
    for e in &encoders {
        info.unpack_size += e.buffer_size as u64;
        info.pack_size += e.compressed_size as u64;
    }
    callback.set_encode_result(&info)?;

    // ---------- Decode ----------
    let num_decoder_threads = num_encoder_threads * num_sub_decoder_threads;
    let dec_iters = get_num_iterations(
        bp.get_num_commands_dec(encoders[0].compressed_size as u64, encoders[0].buffer_size as u64),
        complex_in_commands,
    );
    for e in encoders.iter_mut() {
        e.num_iterations = dec_iters;
    }
    let mut calc = BenchInfoCalc::default();
    calc.set_start_time();
    let run_one = |e: &mut EncoderInfo| -> Vec<Result<()>> {
        let EncoderInfo {
            decoders,
            out,
            rg_copy,
            compressed_size,
            props,
            buffer_size,
            crc,
            num_iterations,
            check_crc_mode_dec,
            is_filter,
            ..
        } = e;
        if *is_filter {
            vec![decode_filter_loop(
                &mut decoders[0],
                out,
                rg_copy,
                *compressed_size,
                props,
                *crc,
                *num_iterations,
                *check_crc_mode_dec,
                is_aes,
                print,
            )]
        } else {
            decoders
                .iter_mut()
                .map(|d| decode_loop(d, out, *compressed_size, props, *buffer_size, *crc, *num_iterations, *check_crc_mode_dec, print))
                .collect()
        }
    };
    let results: Vec<Result<()>> = if num_decoder_threads > 1 {
        std::thread::scope(|s| {
            let mut hs = Vec::new();
            for e in encoders.iter_mut() {
                let EncoderInfo {
                    decoders,
                    out,
                    rg_copy,
                    compressed_size,
                    props,
                    buffer_size,
                    crc,
                    num_iterations,
                    check_crc_mode_dec,
                    is_filter,
                    ..
                } = e;
                let (cs, bs, crc, ni, mode) = (*compressed_size, *buffer_size, *crc, *num_iterations, *check_crc_mode_dec);
                if *is_filter {
                    let d = &mut decoders[0];
                    let props = &*props;
                    hs.push(s.spawn(move || decode_filter_loop(d, out, rg_copy, cs, props, crc, ni, mode, is_aes, print)));
                } else {
                    let out = &*out;
                    let props = &*props;
                    for d in decoders.iter_mut() {
                        hs.push(s.spawn(move || decode_loop(d, out, cs, props, bs, crc, ni, mode, print)));
                    }
                }
            }
            hs.into_iter().map(|h| thread_result(h.join())).collect()
        })
    } else {
        run_one(&mut encoders[0])
    };
    for r in results {
        r?;
    }
    let mut info = calc.set_finish_time();
    info.num_iterations = num_sub_decoder_threads as u64 * dec_iters;
    for e in &encoders {
        info.unpack_size += e.buffer_size as u64;
        info.pack_size += e.compressed_size as u64;
    }
    callback.set_decode_result(&info)
}

// ---------------------------------------------------------------------------------------------
// hashes

/// CRC32 with a selected update function (CCrcHasher::SetFunctions).
struct CrcFnHasher {
    func: fn(u32, &[u8]) -> u32,
    v: u32,
}

impl Hasher for CrcFnHasher {
    fn update(&mut self, data: &[u8]) {
        self.v = (self.func)(self.v, data);
    }
    fn finalize(&mut self) -> Vec<u8> {
        (self.v ^ sz_hash::crc32::CRC_INIT_VAL).to_le_bytes().to_vec()
    }
    fn reset(&mut self) {
        self.v = sz_hash::crc32::CRC_INIT_VAL;
    }
    fn digest_size(&self) -> usize {
        4
    }
}

/// FindHashMethod (names are case-insensitive; "CRC" -> "crc32" is done by the caller).
fn find_hash_method(name: &str) -> Option<&'static sz_core::HashInfo> {
    sz_hash::find_hash(name)
}

/// CreateHasher + ICompressSetCoderProperties (the kDefaultProp "algo" of the hashers that have
/// several implementations). `Err(Unsupported)` = E_NOTIMPL.
fn create_hasher(method: &OneMethodInfo) -> Result<Box<dyn Hasher>> {
    let info = find_hash_method(&method.method_name).ok_or_else(not_impl)?;
    let algo = match method.get(CoderPropId::DefaultProp) {
        Some(PropValue::U32(v)) => Some(*v),
        Some(PropValue::U64(v)) => Some(*v as u32),
        Some(_) => return Err(SzError::InvalidArg("hash prop".into())),
        None => None,
    };
    let name = info.name;
    let Some(algo) = algo else { return Ok((info.create)()) };
    Ok(match name {
        "CRC32" => {
            let func = sz_hash::crc32::get_func_crc_update(algo).ok_or_else(not_impl)?;
            Box::new(CrcFnHasher { func, v: sz_hash::crc32::CRC_INIT_VAL })
        }
        "SHA1" => {
            let mut h = sz_hash::Sha1Hasher::new();
            if !h.set_algo(algo) {
                return Err(not_impl());
            }
            Box::new(h)
        }
        "SHA256" => {
            let mut h = sz_hash::Sha256Hasher::new();
            if !h.set_algo(algo) {
                return Err(not_impl());
            }
            Box::new(h)
        }
        "SHA512" => {
            let mut h = sz_hash::Sha512Hasher::new();
            if !h.set_algo(algo) {
                return Err(not_impl());
            }
            Box::new(h)
        }
        "SHA384" => {
            let mut h = sz_hash::Sha384Hasher::new();
            if !h.set_algo(algo) {
                return Err(not_impl());
            }
            Box::new(h)
        }
        "BLAKE2sp" => {
            // one (scalar) implementation: algo 0 = default, 1 = scalar
            if algo > 1 {
                return Err(not_impl());
            }
            (info.create)()
        }
        // hashers without ICompressSetCoderProperties ignore the props
        _ => (info.create)(),
    })
}

/// CCrcInfo_Base::CrcProcess. Returns the checksum of the digests.
fn crc_process(
    num_iterations: u64,
    data: &[u8],
    check_sum: Option<u32>,
    hf: &mut dyn Hasher,
    f: Option<&dyn BenchPrintCallback>,
) -> Result<u32> {
    let hash_size = hf.digest_size();
    if hash_size > 64 {
        return Err(s_false());
    }
    let mut check = check_sum;
    let mut prev = 0u64;
    let mut cur = 0u64;
    let mut sum = 0u32;
    for _ in 0..num_iterations.max(1) {
        hf.reset();
        hf.update(data);
        let mut hash = hf.finalize();
        hash.resize(64, 0);
        sum = 0;
        let mut j = 0;
        while j < hash_size {
            sum = sum.rotate_left(11);
            sum = sum.wrapping_add(u32::from_le_bytes(hash[j..j + 4].try_into().unwrap()));
            j += 4;
        }
        match check {
            Some(c) => {
                if sum != c {
                    return Err(s_false());
                }
            }
            None => check = Some(sum),
        }
        if let Some(f) = f {
            cur += data.len() as u64;
            if cur - prev >= (1 << 30) {
                prev = cur;
                f.check_break()?;
            }
        }
    }
    Ok(sum)
}

/// CrcBench: returns (speed, usage).
#[allow(clippy::too_many_arguments)]
fn crc_bench(
    complex_in_commands: u64,
    num_threads: u32,
    buffer_size: usize,
    file_data: Option<&[u8]>,
    complexity: u32,
    bench_weight: u32,
    check_sum: Option<u32>,
    method: &OneMethodInfo,
    f: Option<&dyn BenchPrintCallback>,
    show_rating: bool,
    encode_res: Option<&mut BenchRes>,
    show_freq: bool,
    cpu_freq: u64,
) -> Result<(u64, u64)> {
    let num_threads = num_threads.max(1);
    find_hash_method(&method.method_name).ok_or_else(not_impl)?;
    let bsize = if buffer_size == 0 { 1 } else { buffer_size } as u64;
    let mut num_iterations = complex_in_commands * K_HASH_COMPLEX_MULT / complexity as u64 / bsize;
    if num_iterations == 0 {
        num_iterations = 1;
    }
    let mut calc = BenchInfoCalc::default();
    let mut info;
    // CCrcInfo_Base::Generate: random data (RandGen_BufAfterPad) or a copy of the file
    let make_data = || -> Vec<u8> {
        match file_data {
            Some(d) => d[..buffer_size].to_vec(),
            None => {
                let mut b = vec![0u8; buffer_size];
                rand_gen_buf_after_pad(&mut b);
                b
            }
        }
    };
    if num_threads > 1 {
        let mut hashers = Vec::new();
        for _ in 0..num_threads {
            hashers.push(create_hasher(method)?);
        }
        let barrier = std::sync::Barrier::new(num_threads as usize + 1);
        let start_cell = std::sync::Mutex::new(BenchInfoCalc::default());
        let results: Vec<Result<u32>> = std::thread::scope(|s| {
            let hs: Vec<_> = hashers
                .iter_mut()
                .map(|h| {
                    let barrier = &barrier;
                    let make_data = &make_data;
                    s.spawn(move || -> Result<u32> {
                        // k_Crc_CreateLocalBuf_For_File: every thread uses its own buffer
                        let data = make_data();
                        barrier.wait();
                        crc_process(num_iterations, &data, check_sum, h.as_mut(), f)
                    })
                })
                .collect();
            barrier.wait();
            start_cell.lock().unwrap().set_start_time();
            hs.into_iter().map(|h| h.join().unwrap_or_else(|_| Err(SzError::Other("thread panicked".into())))).collect()
        });
        info = start_cell.into_inner().unwrap().set_finish_time();
        let mut prev: Option<u32> = None;
        for r in results {
            let v = r?;
            if let Some(p) = prev
                && p != v
            {
                return Err(s_false());
            }
            prev = Some(v);
        }
    } else {
        let mut h = create_hasher(method)?;
        // CreateLocalBuf = false: the shared data (or freshly generated random data)
        let data = make_data();
        calc.set_start_time();
        crc_process(num_iterations, &data, check_sum, h.as_mut(), f)?;
        info = calc.set_finish_time();
    }
    let unp_size = num_iterations * buffer_size as u64;
    let unp_size_threads = unp_size * num_threads as u64;
    info.unpack_size = unp_size_threads;
    info.pack_size = unp_size_threads;
    info.num_iterations = 1;
    if let Some(f) = f {
        if show_rating {
            let mut u2 = unp_size_threads;
            if u2 == 0 {
                u2 = num_iterations * num_threads as u64;
            }
            let num_commands = u2 * complexity as u64 / 256;
            let rating = info.get_speed(num_commands);
            print_results_info(Some(f), &info, bench_weight, rating, show_freq, cpu_freq, encode_res);
        }
        f.check_break()?;
    }
    Ok((info.get_speed(unp_size_threads), info.get_usage()))
}

// ---------------------------------------------------------------------------------------------
// total bench

fn does_wildcard_match_name_no_case(mask: &str, name: &str) -> bool {
    crate::wildcard::does_wildcard_match_name(&mask.to_ascii_lowercase(), &name.to_ascii_lowercase())
}

fn method_from_name(name: &str) -> Result<OneMethodInfo> {
    let mut m = OneMethodInfo::default();
    m.parse_method_from_prop("", &PropValue::Str(name.to_string()))?;
    Ok(m)
}

/// TotalBench.
#[allow(clippy::too_many_arguments)]
fn total_bench(
    method_mask: &OneMethodInfo,
    complex_in_commands: u64,
    num_threads: u32,
    force_unpack_size: bool,
    unpack_size: usize,
    file_data: Option<&[u8]>,
    print: &dyn BenchPrintCallback,
    callback: &mut CallbackToPrint,
) -> Result<()> {
    for bench in G_BENCH {
        if !does_wildcard_match_name_no_case(&method_mask.method_name, bench.name) {
            continue;
        }
        print_left(callback.f, bench.name, K_FIELD_SIZE_NAME);
        callback.bench_props.key_size = if bench.name.starts_with("AES128") {
            16
        } else if bench.name.starts_with("AES192") {
            24
        } else {
            32
        };
        callback.bench_props.dec_complex_unc = bench.dec_complex_unc;
        callback.bench_props.dec_complex_compr = bench.dec_complex_compr;
        callback.bench_props.enc_complex = bench.enc_complex;
        let method = method_from_name(bench.name)?;
        let mut unpack_size2 = unpack_size;
        if !force_unpack_size && bench.dict_bits == 0 {
            unpack_size2 = K_FILTER_UNPACK_SIZE;
        }
        callback.encode_weight = bench.weight;
        callback.decode_weight = bench.weight;
        let res =
            method_bench(complex_in_commands, false, num_threads, &method, unpack_size2, file_data, bench.dict_bits, Some(print), callback);
        match res {
            Err(e) if is_not_impl(&e) => {
                // we need an additional empty line as the line for decompression results
                if !callback.use_2_columns {
                    callback.f.new_line();
                }
            }
            r => r?,
        }
        callback.f.new_line();
    }
    Ok(())
}

/// TotalBench_Hash.
#[allow(clippy::too_many_arguments)]
fn total_bench_hash(
    method_mask: &OneMethodInfo,
    complex_in_commands: u64,
    num_threads: u32,
    buf_size: usize,
    file_data: Option<&[u8]>,
    print: &dyn BenchPrintCallback,
    callback: &mut CallbackToPrint,
    show_freq: bool,
    cpu_freq: u64,
) -> Result<()> {
    for bench in G_HASH {
        if !does_wildcard_match_name_no_case(&method_mask.method_name, bench.name) {
            continue;
        }
        print_left(callback.f, bench.name, K_FIELD_SIZE_NAME);
        let method = method_from_name(bench.name)?;
        let check = if file_data.is_none() && buf_size == 1 << K_NUM_HASH_DICT_BITS { Some(bench.check_sum) } else { None };
        let res = crc_bench(
            complex_in_commands,
            num_threads,
            buf_size,
            file_data,
            bench.complex,
            bench.weight,
            check,
            &method,
            Some(print),
            true,
            Some(&mut callback.encode_res),
            show_freq,
            cpu_freq,
        );
        match res {
            Err(e) if is_not_impl(&e) => {}
            r => {
                r?;
            }
        }
        callback.f.new_line();
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// memory usage

fn get_lzma_usage(multi_thread: bool, bt_mode: bool, dict: u64) -> u64 {
    let dict = dict.clamp(1, K_LZMA_MAX_DICT_SIZE);
    let mut hs = (dict as u32).wrapping_sub(1);
    hs |= hs >> 1;
    hs |= hs >> 2;
    hs |= hs >> 4;
    hs |= hs >> 8;
    hs >>= 1;
    hs |= 0xFFFF;
    if hs > (1 << 24) {
        hs >>= 1;
    }
    let hs = hs as u64 + 1 + (1 << 16);
    let block_size_max = (0u32.wrapping_sub(1 << 16)) as u64;
    let mut block_size = dict + (1 << 16) + if multi_thread { 1 << 20 } else { 0 };
    block_size += block_size >> if block_size < (1 << 30) { 1 } else { 2 };
    if block_size >= block_size_max {
        block_size = block_size_max;
    }
    let son = if bt_mode { dict * 2 } else { dict };
    (hs + son) * 4 + block_size + (1 << 20) + if multi_thread { 6 << 20 } else { 0 }
}

/// GetBenchMemoryUsage.
pub fn get_bench_memory_usage(num_threads: u32, level: i32, dictionary: u64, total_bench: bool) -> u64 {
    let buffer_size = dictionary + K_ADDITIONAL_SIZE as u64;
    let compressed = K_COMPRESSED_ADDITIONAL_SIZE as u64 + buffer_size + buffer_size / 16;
    let level = if level < 0 { 5 } else { level };
    let bt_mode = level >= 5;
    let mut num_big_threads = num_threads;
    let lzma_mt = total_bench || (num_threads > 1 && bt_mode);
    if bt_mode && !total_bench && lzma_mt {
        num_big_threads /= 2;
    }
    (buffer_size + compressed + get_lzma_usage(lzma_mt, bt_mode, dictionary) + (2 << 20)) * num_big_threads as u64
}

fn get_bench_memory_usage_hash(num_threads: u32, dictionary: u64) -> u64 {
    (dictionary + (1 << 15)) * num_threads as u64 + (2 << 20)
}

// ---------------------------------------------------------------------------------------------
// Bench()

/// ParseNumberString.
fn parse_number_string(s: &str) -> PropValue {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return PropValue::Str(s.to_string());
    }
    match s.parse::<u64>() {
        Ok(v) if v <= u32::MAX as u64 => PropValue::U32(v as u32),
        Ok(v) => PropValue::U64(v),
        Err(_) => PropValue::Str(s.to_string()),
    }
}

fn get_prop_u32(prop: &PropValue) -> Result<u32> {
    let mut v = 0u32;
    parse_prop_to_u32("", prop, &mut v)?;
    Ok(v)
}

/// The GUI's "Benchmark 2" (CBenchmarkDialog with TotalMode): `Bench(props, 1, multiDict=false)`
/// with `m=*` (added when `props` has no `m`). Prints the same table as `7zz b -mm=*`.
pub fn run_total_benchmark(props: &[BenchProperty], print: &dyn BenchPrintCallback) -> Result<()> {
    let mut p = props.to_vec();
    if !p.iter().any(|x| x.name.eq_ignore_ascii_case("m")) {
        p.insert(0, prop("m", "*"));
    }
    bench(&p, 1, false, print)
}

/// Bench() with an IBenchPrintCallback (BenchCon: `multi_dict = true`).
pub fn bench(props: &[BenchProperty], num_iterations: u32, multi_dict: bool, print: &dyn BenchPrintCallback) -> Result<()> {
    let f = print;
    let num_iterations = num_iterations.max(1);
    let num_cpus = num_cpus();
    let ram_size = get_ram_size();
    let ram_size_defined = ram_size.is_some();
    let ram_size_v = ram_size.unwrap_or((std::mem::size_of::<usize>() as u64) << 29);

    let mut num_threads_specified = num_cpus;
    let mut need_set_complexity = false;
    let mut test_time_ms = K_COMPLEX_IN_MS;
    let mut start_dic_log = 22u32;
    let mut start_dic_log_defined = false;
    let mut specified_freq = 0u64;
    let mut multi_thread_tests = false;
    let mut complex_in_commands = K_COMPLEX_IN_COMMANDS;
    let mut num_threads_start = 1u32;
    let mut method = OneMethodInfo::default();
    let mut file_data_buffer: Option<Vec<u8>> = None;
    let mut is_fixed_dict = false;

    for p in props {
        f.print(" ");
        f.print(&p.name);
        if !p.value.is_empty() {
            f.print("=");
            f.print(&p.value);
        }
    }
    if !props.is_empty() {
        f.new_line();
    }

    for p in props {
        let name = p.name.to_ascii_lowercase();
        if name == "file" {
            if p.value.is_empty() {
                return Err(SzError::InvalidArg("file".into()));
            }
            let data = std::fs::read(&p.value)?;
            f.print("file size =");
            print_number(f, data.len() as u64, 0);
            f.new_line();
            file_data_buffer = Some(data);
            continue;
        }
        let pv = if p.value.is_empty() { PropValue::Empty } else { parse_number_string(&p.value) };
        if name == "time" {
            test_time_ms = get_prop_u32(&pv)?;
            need_set_complexity = true;
            test_time_ms = test_time_ms.wrapping_mul(1000);
            continue;
        }
        if name == "timems" {
            test_time_ms = get_prop_u32(&pv)?;
            need_set_complexity = true;
            continue;
        }
        if name == "tic" {
            let v = get_prop_u32(&pv)?;
            if v >= 64 {
                return Err(SzError::InvalidArg("tic".into()));
            }
            complex_in_commands = 1u64 << v;
            continue;
        }
        let is_current_fixed_dict = name == "df";
        if is_current_fixed_dict {
            is_fixed_dict = true;
        }
        if is_current_fixed_dict || name == "ds" {
            start_dic_log = get_prop_u32(&pv)?;
            if start_dic_log > 32 {
                return Err(SzError::InvalidArg(name));
            }
            start_dic_log_defined = true;
            continue;
        }
        if name == "mts" {
            num_threads_start = get_prop_u32(&pv)?;
            continue;
        }
        if name == "af" {
            // CAffinityMode: thread affinity is not available on macOS
            get_prop_u32(&pv)?;
            continue;
        }
        if name == "freq" {
            let freq32 = get_prop_u32(&pv)?;
            if freq32 == 0 {
                return Err(SzError::InvalidArg("freq".into()));
            }
            specified_freq = freq32 as u64 * 1_000_000;
            f.print("freq=");
            print_number(f, freq32 as u64, 0);
            f.new_line();
            continue;
        }
        if let Some(s) = name.strip_prefix("mt") {
            if s == "*" || (s.is_empty() && matches!(&pv, PropValue::Str(v) if v == "*")) {
                multi_thread_tests = true;
                continue;
            }
            let mut n = num_cpus;
            let mut force = false;
            parse_mt_prop2(s, &pv, &mut n, &mut force)?;
            num_threads_specified = n;
            continue;
        }
        method.parse_method_from_prop(&name, &pv)?;
    }

    f.print(&format!("Compiler: {}", get_compiler()));
    f.new_line();
    f.print(&get_system_info_text());
    f.new_line();

    // 1T CPU Freq
    f.print("1T CPU Freq (MHz):");
    {
        let mut num_mil_commands: u64 = 1 << 6;
        if specified_freq != 0 {
            while num_mil_commands > 1 && specified_freq < num_mil_commands * 1_000_000 {
                num_mil_commands >>= 1;
            }
        }
        let mut jj = 0;
        loop {
            f.check_break()?;
            let start0 = get_time_count();
            let sum = start0 as u32;
            let sum = count_cpu_freq(sum, (num_mil_commands * 1_000_000 / K_NUM_FREQ_COMMANDS) as u32, bench_cpu_freq_temp());
            if sum == 0xF154_1213 {
                f.print("");
            }
            let real_delta = get_time_count() - start0;
            let mut start = real_delta;
            if start == 0 || start > 1 << 61 {
                start = 1;
            }
            let freq = GLOBAL_FREQ;
            let mips_val = num_mil_commands * freq / start;
            if real_delta == 0 {
                f.print(" -");
            } else {
                print_number(f, mips_val, 5);
            }
            if jj >= 1 {
                let mut need_stop = num_mil_commands >= 1 << 11;
                if start >= freq * 16 {
                    f.print(" (Cmplx)");
                    need_set_complexity = true;
                    need_stop = true;
                }
                if need_set_complexity {
                    set_complex_commands_ms(test_time_ms, false, mips_val * 1_000_000, &mut complex_in_commands);
                }
                if need_stop {
                    break;
                }
                num_mil_commands <<= 1;
            }
            jj += 1;
        }
    }

    for test in 0..3 {
        if num_threads_specified < 2 {
            break;
        }
        if test == 2 && num_threads_specified <= num_cpus {
            break;
        }
        f.new_line();
        let mut num_threads = num_threads_specified;
        if test < 2 {
            if num_threads >= num_cpus {
                num_threads = num_cpus;
            }
            if test == 0 {
                num_threads /= 2;
            }
        }
        let num_threads = num_threads.max(1);
        f.print(&format!("{num_threads}T CPU Freq (MHz):"));
        let mut num_mil_commands: u64 = 1 << 10;
        if specified_freq != 0 {
            while num_mil_commands > 1 && specified_freq < num_mil_commands * 1_000_000 {
                num_mil_commands >>= 1;
            }
        }
        loop {
            f.check_break()?;
            let fb = freq_bench(None, num_mil_commands * 1_000_000, num_threads, true, 1)?;
            print_usage(f, fb.usage_res, 3);
            f.print("%");
            print_number(f, fb.cpu_freq_res / 1_000_000, 0);
            f.print("  ");
            if num_mil_commands >= 1 << 11 {
                break;
            }
            num_mil_commands <<= 1;
        }
    }

    f.new_line();
    f.new_line();
    print_requirements(f, "size: ", if ram_size_defined { Some(ram_size_v) } else { None }, "CPU hardware threads:", num_cpus);
    // GetProcessThreadsInfo: empty when the process may use all CPUs
    f.new_line();

    if !(1..=K_NUM_THREADS_MAX).contains(&num_threads_specified) {
        return Err(SzError::InvalidArg("number of threads".into()));
    }

    let mut dict: u64 = 1u64 << start_dic_log;
    let dict_is_defined = if is_fixed_dict {
        true
    } else if let Some(d) = method.get_dic_size() {
        dict = d;
        true
    } else {
        false
    };
    let level = method.get_level() as i32;
    let original_method_name = method.method_name.clone();
    if method.method_name.is_empty() {
        method.method_name = "LZMA".into();
    }
    let file_data = file_data_buffer.as_deref();

    if method.method_name.eq_ignore_ascii_case("CRC") {
        method.method_name = "crc32".into();
    }
    let is_hash_method = find_hash_method(&method.method_name).is_some();
    let mut is_filter = false;
    let mut codec_found = false;
    if !is_hash_method && let Some(c) = sz_codecs::find_codec_by_name_dir(&original_method_name, true) {
        is_filter = sz_codecs::is_filter(c);
        codec_found = is_filter;
    }

    let mut callback = CallbackToPrint::new(f);

    if is_hash_method || codec_found {
        return bench_bw(
            f,
            &mut callback,
            &mut method,
            BwParams {
                is_hash_method,
                is_filter,
                dict,
                dict_is_defined,
                file_data,
                num_threads_specified,
                num_threads_start,
                start_dic_log,
                start_dic_log_defined,
                num_iterations,
                complex_in_commands,
            },
        );
    }

    let mut total_bench_mode = false;
    let mut only_hash_bench = false;
    if method.method_name.eq_ignore_ascii_case("hash") {
        only_hash_bench = true;
        method.method_name = "*".into();
        total_bench_mode = true;
    } else if method.method_name.contains('*') {
        total_bench_mode = true;
    }

    for threads_pass_index in 0..3u32 {
        callback.init();
        let mut num_threads = num_threads_specified;
        if !multi_thread_tests {
            if threads_pass_index != 0 {
                break;
            }
        } else {
            num_threads = 1;
            if threads_pass_index != 0 {
                if num_cpus < 2 {
                    break;
                }
                num_threads = num_cpus;
                if threads_pass_index == 1 {
                    if num_cpus >= 4 {
                        num_threads = num_cpus / 2;
                    }
                } else if num_cpus < 4 {
                    break;
                }
            }
        }
        if threads_pass_index > 0 {
            f.new_line();
            f.new_line();
        }
        if !dict_is_defined && !only_hash_bench {
            let dic_size_log_main = if total_bench_mode { 24 } else { 25 };
            let mut dic_size_log = dic_size_log_main;
            if ram_size_defined {
                while dic_size_log > K_BENCH_MIN_DIC_LOG_SIZE {
                    if get_bench_memory_usage(num_threads, level, 1u64 << dic_size_log, total_bench_mode) + (8 << 20) <= ram_size_v {
                        break;
                    }
                    dic_size_log -= 1;
                }
            }
            dict = 1u64 << dic_size_log;
            if total_bench_mode && dic_size_log != dic_size_log_main {
                f.print("Dictionary reduced to: ");
                print_number(f, dic_size_log as u64, 1);
                f.new_line();
            }
        }
        print_usage_and_threads(
            f,
            if only_hash_bench {
                get_bench_memory_usage_hash(num_threads, dict)
            } else {
                get_bench_memory_usage(num_threads, level, dict, total_bench_mode)
            },
            num_threads,
        );
        f.new_line();
        f.new_line();

        callback.name_field_size = if total_bench_mode { K_FIELD_SIZE_NAME } else { K_FIELD_SIZE_SMALL_NAME };
        let use_2_columns = !total_bench_mode;
        callback.use_2_columns = use_2_columns;
        let show_freq = total_bench_mode;
        let mut cpu_freq = 0u64;
        let mut fileld_size = K_FIELD_SIZE_TOTAL_SIZE;
        if show_freq {
            fileld_size += K_FIELD_SIZE_EU_AND_EFFEC;
        }
        if use_2_columns {
            print_spaces(f, callback.name_field_size);
            print_right(f, "Compressing", fileld_size);
            f.print(K_SEP);
            print_right(f, "Decompressing", fileld_size);
        }
        f.new_line();
        print_left(f, if total_bench_mode { "Method" } else { "Dict" }, callback.name_field_size);
        for j in 0..2 {
            print_right(f, "Speed", K_FIELD_SIZE_SPEED + 1);
            print_right(f, "Usage", K_FIELD_SIZE_USAGE + 1);
            print_right(f, "R/U", K_FIELD_SIZE_RU + 1);
            print_right(f, "Rating", K_FIELD_SIZE_RATING + 1);
            if show_freq {
                print_right(f, "E/U", K_FIELD_SIZE_EU + 1);
                print_right(f, "Effec", K_FIELD_SIZE_EFFEC + 1);
            }
            if !use_2_columns {
                break;
            }
            if j == 0 {
                f.print(K_SEP);
            }
        }
        f.new_line();
        print_spaces(f, callback.name_field_size);
        for j in 0..2 {
            print_right(f, "KiB/s", K_FIELD_SIZE_SPEED + 1);
            print_right(f, "%", K_FIELD_SIZE_USAGE + 1);
            print_right(f, "MIPS", K_FIELD_SIZE_RU + 1);
            print_right(f, "MIPS", K_FIELD_SIZE_RATING + 1);
            if show_freq {
                print_right(f, "%", K_FIELD_SIZE_EU + 1);
                print_right(f, "%", K_FIELD_SIZE_EFFEC + 1);
            }
            if !use_2_columns {
                break;
            }
            if j == 0 {
                f.print(K_SEP);
            }
        }
        f.new_line();
        f.new_line();
        if specified_freq != 0 {
            cpu_freq = specified_freq;
        }

        if total_bench_mode {
            for i in 0..num_iterations {
                if i != 0 {
                    f.new_line();
                }
                const K_NUM_CPU_TESTS: u32 = 3;
                for freq_test in 0..K_NUM_CPU_TESTS {
                    print_left(f, "CPU", K_FIELD_SIZE_NAME);
                    let fb = freq_bench(
                        Some(f),
                        complex_in_commands,
                        num_threads,
                        freq_test == K_NUM_CPU_TESTS - 1 || specified_freq != 0,
                        specified_freq,
                    )?;
                    cpu_freq = fb.cpu_freq_res;
                    f.new_line();
                    if specified_freq != 0 {
                        cpu_freq = specified_freq;
                    }
                }
                f.new_line();
                callback.show_freq = true;
                callback.cpu_freq = cpu_freq;
                if !only_hash_bench {
                    let mut data_size = dict as usize;
                    if let Some(fd) = file_data {
                        data_size = fd.len();
                        if dict_is_defined && data_size as u64 > dict {
                            data_size = dict as usize;
                        }
                    }
                    total_bench(
                        &method,
                        complex_in_commands,
                        num_threads,
                        dict_is_defined || file_data.is_some(),
                        data_size,
                        file_data,
                        f,
                        &mut callback,
                    )?;
                }
                {
                    let mut data_size = 1usize << K_NUM_HASH_DICT_BITS;
                    if dict_is_defined {
                        data_size = dict as usize;
                    }
                    if let Some(fd) = file_data {
                        data_size = fd.len();
                        if dict_is_defined && data_size as u64 > dict {
                            data_size = dict as usize;
                        }
                    }
                    total_bench_hash(&method, complex_in_commands, num_threads, data_size, file_data, f, &mut callback, true, cpu_freq)?;
                }
                f.new_line();
                {
                    print_left(f, "CPU", K_FIELD_SIZE_NAME);
                    freq_bench(Some(f), complex_in_commands, num_threads, specified_freq != 0, specified_freq)?;
                    f.new_line();
                }
            }
        } else {
            let mut need_set = true;
            if !method.method_name.eq_ignore_ascii_case("LZMA") {
                for h in G_BENCH {
                    let (bench_method, bench_props) = match h.name.find(':') {
                        Some(p) => (&h.name[..p], &h.name[p + 1..]),
                        None => (h.name, ""),
                    };
                    if bench_method.eq_ignore_ascii_case(&method.method_name)
                        && (bench_props.is_empty()
                            || (bench_props == "x5" && method.props_string.is_empty())
                            || method.props_string.to_ascii_lowercase().starts_with(&bench_props.to_ascii_lowercase()))
                    {
                        callback.bench_props.enc_complex = h.enc_complex;
                        callback.bench_props.dec_complex_compr = h.dec_complex_compr;
                        callback.bench_props.dec_complex_unc = h.dec_complex_unc;
                        need_set = false;
                        break;
                    }
                }
            }
            if need_set {
                callback.bench_props.set_lzma_complexity();
            }
            if start_dic_log < K_BENCH_MIN_DIC_LOG_SIZE {
                start_dic_log = K_BENCH_MIN_DIC_LOG_SIZE;
            }
            for _ in 0..num_iterations {
                let mut pow = if dict < (1u64 << start_dic_log) { K_BENCH_MIN_DIC_LOG_SIZE } else { start_dic_log };
                if !multi_dict {
                    pow = 32;
                }
                while (1u64 << pow) > dict && pow > 0 {
                    pow -= 1;
                }
                while (1u64 << pow) <= dict {
                    print_pow(f, pow);
                    callback.dict_size = 1u64 << pow;
                    let mut method2 = method.clone();
                    if method2.method_name.eq_ignore_ascii_case("LZMA") {
                        method2.parse_method_from_prop("d", &PropValue::U32(pow))?;
                    }
                    let uncompressed_data_size = match file_data {
                        Some(fd) => fd.len(),
                        None => {
                            let mut s = callback.dict_size as usize;
                            if s >= 1 << 18 {
                                s += K_ADDITIONAL_SIZE;
                            }
                            s
                        }
                    };
                    let res = method_bench(
                        complex_in_commands,
                        true,
                        num_threads,
                        &method2,
                        uncompressed_data_size,
                        file_data,
                        K_OLD_LZMA_DICT_BITS,
                        Some(f),
                        &mut callback,
                    );
                    f.new_line();
                    res?;
                    if !multi_dict {
                        break;
                    }
                    pow += 1;
                }
            }
        }

        print_chars(f, '-', callback.name_field_size + fileld_size);
        if use_2_columns {
            f.print(K_SEP);
            print_chars(f, '-', fileld_size);
        }
        f.new_line();
        if use_2_columns {
            print_left(f, "Avr:", callback.name_field_size);
            print_totals(f, show_freq, cpu_freq, !total_bench_mode, &callback.encode_res);
            f.print(K_SEP);
            print_totals(f, show_freq, cpu_freq, !total_bench_mode, &callback.decode_res);
            f.new_line();
        }
        print_left(f, "Tot:", callback.name_field_size);
        let mut mid = callback.encode_res;
        mid.add(&callback.decode_res);
        print_totals(f, show_freq, cpu_freq, false, &mid);
        f.new_line();
    }
    Ok(())
}

struct BwParams<'a> {
    is_hash_method: bool,
    is_filter: bool,
    dict: u64,
    dict_is_defined: bool,
    file_data: Option<&'a [u8]>,
    num_threads_specified: u32,
    num_threads_start: u32,
    start_dic_log: u32,
    start_dic_log_defined: bool,
    num_iterations: u32,
    complex_in_commands: u64,
}

/// The bandwidth table of Bench() for one hash or filter method (`7z b -mm=crc32`).
fn bench_bw(f: &dyn BenchPrintCallback, callback: &mut CallbackToPrint, method: &mut OneMethodInfo, p: BwParams) -> Result<()> {
    let is_hash_method = p.is_hash_method;
    let mut dict64 = p.dict;
    if !p.dict_is_defined {
        dict64 = 1 << 27;
    }
    if let Some(fd) = p.file_data
        && (!p.dict_is_defined || dict64 > fd.len() as u64)
    {
        dict64 = fd.len() as u64;
    }
    while let Some(i) = method.find_prop(CoderPropId::DictionarySize) {
        method.props.props.remove(i);
    }
    let mut complexity: u32 = 16 * K_HASH_COMPLEX_MULT as u32;
    let mut check_sum: Option<u32> = None;
    let mut bench_index: Option<usize> = None;
    let split = |n: &'static str| match n.find(':') {
        Some(p) => (&n[..p], &n[p + 1..]),
        None => (n, ""),
    };
    if is_hash_method {
        for h in G_HASH {
            let (bm, bp) = split(h.name);
            if bm.eq_ignore_ascii_case(&method.method_name) {
                complexity = h.complex;
                check_sum = Some(h.check_sum);
                if method.props_string.eq_ignore_ascii_case(bp) {
                    break;
                }
            }
        }
    } else {
        for (i, b) in G_BENCH.iter().enumerate() {
            let (bm, bp) = split(b.name);
            if bm.eq_ignore_ascii_case(&method.method_name) {
                bench_index = Some(i);
                if method.props_string.eq_ignore_ascii_case(bp) {
                    break;
                }
            }
        }
    }
    {
        let mut usage: u64 = 1 << 20;
        let mut buf_size = dict64;
        let mut num_blocks: u64 = if is_hash_method { 1 } else { 3 };
        if let Some(fd) = p.file_data {
            usage += fd.len() as u64;
            buf_size = buf_size.min(fd.len() as u64);
            if is_hash_method {
                num_blocks = if p.num_threads_specified != 1 { 1 } else { 0 };
            }
        }
        usage += p.num_threads_specified as u64 * buf_size * num_blocks;
        print_usage_and_threads(f, usage, p.num_threads_specified);
    }
    let mut threads_vec: Vec<u32> = Vec::new();
    {
        let mut nt = p.num_threads_start;
        loop {
            if nt > p.num_threads_specified {
                break;
            }
            threads_vec.push(nt);
            let next = nt * 2;
            let nt_half = p.num_threads_specified / 2;
            if nt_half > nt && nt_half < next {
                threads_vec.push(nt_half);
            }
            if p.num_threads_specified > nt && p.num_threads_specified < next {
                threads_vec.push(p.num_threads_specified);
            }
            if nt == 0 {
                break;
            }
            nt = next;
        }
    }
    let num_columns = if is_hash_method { 1 } else { 2 };
    let mut speed_totals = vec![0u64; threads_vec.len() * num_columns];
    let mut usage_totals = vec![0u64; threads_vec.len() * num_columns];
    f.new_line();
    for line in 0..3 {
        f.new_line();
        f.print(match line {
            0 => "THRD",
            1 => "    ",
            _ => "Size",
        });
        for (ti, &nt) in threads_vec.iter().enumerate() {
            if ti != 0 {
                print_delimiter(f);
            }
            if line == 0 {
                print_spaces(f, (K_FIELD_SIZE_CRC_SPEED + K_FIELD_SIZE_USAGE + 2) * (num_columns - 1));
                print_number(f, nt as u64, 1 + K_FIELD_SIZE_USAGE + K_FIELD_SIZE_CRC_SPEED);
            } else {
                for _ in 0..num_columns {
                    print_right(f, if line == 1 { "Usage" } else { "%" }, K_FIELD_SIZE_USAGE + 1);
                    print_right(f, if line == 1 { "BW" } else { "MB/s" }, K_FIELD_SIZE_CRC_SPEED + 1);
                }
            }
        }
    }
    f.new_line();
    let mut num_steps = 0u64;
    let mut pow: u32 = if p.start_dic_log_defined { p.start_dic_log } else { 10 };
    loop {
        let buf_size = 1u64 << pow;
        let mut data_size = p.file_data.map(|d| d.len() as u64).unwrap_or(0);
        if data_size > buf_size || p.file_data.is_none() {
            data_size = buf_size;
        }
        for _ in 0..p.num_iterations {
            print_pow(f, pow);
            for (ti, &nt) in threads_vec.iter().enumerate() {
                f.check_break()?;
                if is_hash_method {
                    let cs = if pow == K_NUM_HASH_DICT_BITS && p.file_data.is_none() { check_sum } else { None };
                    let (speed, usage) = crc_bench(
                        p.complex_in_commands,
                        nt,
                        data_size as usize,
                        p.file_data,
                        complexity,
                        1,
                        cs,
                        method,
                        Some(f),
                        false,
                        None,
                        false,
                        0,
                    )?;
                    if ti != 0 {
                        print_delimiter(f);
                    }
                    bench_bw_print_usage_speed(f, usage, speed);
                    speed_totals[ti] += speed;
                    usage_totals[ti] += usage;
                } else {
                    callback.bench_props.key_size = if method.method_name.starts_with("AES128") {
                        16
                    } else if method.method_name.starts_with("AES192") {
                        24
                    } else {
                        32
                    };
                    let bench_dict_bits;
                    if let Some(bi) = bench_index {
                        let b = &G_BENCH[bi];
                        callback.bench_props.enc_complex = b.enc_complex;
                        callback.bench_props.dec_complex_unc = b.dec_complex_unc;
                        callback.bench_props.dec_complex_compr = b.dec_complex_compr;
                        bench_dict_bits = b.dict_bits;
                    } else {
                        bench_dict_bits = K_OLD_LZMA_DICT_BITS;
                        if p.is_filter {
                            callback.bench_props.enc_complex = 4;
                            callback.bench_props.dec_complex_unc = 4;
                        } else {
                            callback.bench_props.enc_complex = 1 << 10;
                            callback.bench_props.dec_complex_unc = 1 << 6;
                        }
                        callback.bench_props.dec_complex_compr = 0;
                    }
                    callback.need_print = false;
                    let mut method2 = method.clone();
                    if method2.method_name.eq_ignore_ascii_case("LZMA") {
                        method2.parse_method_from_prop("d", &PropValue::U32(pow))?;
                    }
                    method_bench(
                        p.complex_in_commands,
                        false,
                        nt,
                        &method2,
                        data_size as usize,
                        p.file_data,
                        bench_dict_bits,
                        Some(f),
                        callback,
                    )?;
                    if ti != 0 {
                        print_delimiter(f);
                    }
                    for i in 0..2 {
                        let bi = callback.results[i];
                        let usage = bi.get_usage();
                        let speed = bi.get_unpack_size_speed();
                        usage_totals[ti * 2 + i] += usage;
                        speed_totals[ti * 2 + i] += speed;
                        bench_bw_print_usage_speed(f, usage, speed);
                    }
                }
            }
            f.new_line();
            num_steps += 1;
        }
        if data_size >= dict64 {
            break;
        }
        pow += 1;
    }
    if num_steps != 0 {
        f.print("Avg:");
        for ti in 0..threads_vec.len() {
            if ti != 0 {
                print_delimiter(f);
            }
            for i in 0..num_columns {
                bench_bw_print_usage_speed(
                    f,
                    usage_totals[ti * num_columns + i].checked_div(num_steps).unwrap_or(0),
                    speed_totals[ti * num_columns + i].checked_div(num_steps).unwrap_or(0),
                );
            }
        }
        f.new_line();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Collect(Mutex<String>);
    impl BenchPrintCallback for Collect {
        fn print(&self, s: &str) {
            self.0.lock().unwrap().push_str(s);
        }
    }

    #[test]
    fn hash_checksums_match_7zip_table() {
        // CrcBench with the 2^17-byte RandGen buffer must reproduce g_Hash's CheckSum values
        for h in G_HASH {
            let m = method_from_name(h.name).unwrap();
            let mut hasher = match create_hasher(&m) {
                Ok(x) => x,
                Err(e) if is_not_impl(&e) => continue,
                Err(e) => panic!("{}: {e}", h.name),
            };
            let mut data = vec![0u8; 1 << K_NUM_HASH_DICT_BITS];
            rand_gen_buf_after_pad(&mut data);
            let sum = crc_process(1, &data, None, hasher.as_mut(), None).unwrap();
            assert_eq!(sum, h.check_sum, "{}", h.name);
        }
    }

    #[test]
    fn every_bench_method_roundtrips() {
        // TotalBench: every g_Bench method encodes and decodes (CRC-checked) without E_FAIL
        let out = Collect::default();
        let mut cb = CallbackToPrint::new(&out);
        cb.show_freq = true;
        for b in G_BENCH {
            cb.bench_props = BenchProps {
                enc_complex: b.enc_complex,
                dec_complex_compr: b.dec_complex_compr,
                dec_complex_unc: b.dec_complex_unc,
                key_size: 32,
                lzma_rating_mode: false,
            };
            let m = method_from_name(b.name).unwrap();
            let size = if b.dict_bits == 0 { K_FILTER_UNPACK_SIZE } else { 1 << 16 };
            match method_bench(1 << 16, false, 1, &m, size, None, b.dict_bits, Some(&out), &mut cb) {
                Ok(()) => {}
                Err(e) if is_not_impl(&e) => {}
                Err(e) => panic!("{}: {e}", b.name),
            }
        }
    }

    #[test]
    fn total_bench_layout() {
        let out = Collect::default();
        let props = [prop("m", "*"), prop("mt1", ""), prop("d16", ""), prop("tic", "14")];
        bench(&props, 1, true, &out).unwrap();
        let s = out.0.lock().unwrap().clone();
        assert!(s.starts_with(" m=* mt1 d16 tic=14\nCompiler:  RUSTC "), "{s}");
        assert!(s.contains("\n1T CPU Freq (MHz):"), "{s}");
        assert!(s.contains("\nRAM size: "), "{s}");
        assert!(s.contains("\nRAM usage:"), "{s}");
        assert!(s.contains("\n\n\nMethod           Speed Usage    R/U Rating   E/U Effec\n                 KiB/s     %   MIPS   MIPS     %     %\n\nCPU   "), "{s}");
        for name in ["LZMA:x1     ", "BZip2:x5:mt2", "AES256CBC:1 ", "CRC32:64    ", "SHA256:1    ", "BLAKE2sp:3  "] {
            assert!(s.lines().any(|l| l.starts_with(name)), "{name}\n{s}");
        }
        let last = s.lines().last().unwrap();
        assert!(last.starts_with("Tot:                "), "{s}");
        // every method row (and its decompression row) has the column layout of 7-Zip
        for l in s.lines().skip_while(|l| !l.starts_with("CPU")).take_while(|l| !l.starts_with("---")) {
            if l.trim().is_empty() || l.trim_end().len() <= 12 {
                continue;
            }
            assert!(l.len() == 54 || l.len() == 42, "{l:?} ({})", l.len());
        }
    }

    #[test]
    fn run_total_benchmark_adds_m_star() {
        let out = Collect::default();
        run_total_benchmark(&[prop("mt1", ""), prop("d16", ""), prop("tic", "12")], &out).unwrap();
        let s = out.0.lock().unwrap().clone();
        assert!(s.starts_with(" m=* mt1 d16 tic=12\n"), "{s}");
        assert!(s.contains("\nTot:"), "{s}");
    }

    #[test]
    fn usage_is_measured() {
        // The CPU time is process-wide, so other tests running in parallel would count too:
        // re-run this test alone in a child process.
        if std::env::var_os("SZ_USAGE_TEST_CHILD").is_none() {
            let exe = std::env::current_exe().unwrap();
            let st = std::process::Command::new(exe)
                .args(["bench_print::tests::usage_is_measured", "--exact", "--test-threads=1", "--nocapture"])
                .env("SZ_USAGE_TEST_CHILD", "1")
                .status()
                .unwrap();
            assert!(st.success());
            return;
        }
        // a busy single thread is ~100% (not an estimate): the CPU time comes from times()
        let mut c = BenchInfoCalc::default();
        c.set_start_time();
        let t = Instant::now();
        let mut x = 0u64;
        while t.elapsed().as_millis() < 300 {
            x = std::hint::black_box(x.wrapping_mul(6364136223846793005).wrapping_add(1));
        }
        let info = c.set_finish_time();
        let u = usage_percents(info.get_usage());
        assert!((50..=150).contains(&u), "{u}");
        // and an idle thread is ~0%
        let mut c = BenchInfoCalc::default();
        c.set_start_time();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let info = c.set_finish_time();
        assert!(usage_percents(info.get_usage()) < 30);
    }
}
