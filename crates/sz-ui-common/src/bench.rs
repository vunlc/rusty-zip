//! Port of 7z2606-src/CPP/7zip/UI/Common/Bench.cpp: benchmark parameters (`-mm`, `-mmt`,
//! `-md`, iterations), the hash speed test (the "-mm=CRC32" mode of `7z b`), the LZMA
//! compression / decompression benchmark (default `7z b`: CBenchRandomGenerator::GenerateLz,
//! MethodBench, the LZMA rating formulas, CountCpuFreq) and the rating helpers.
//!
//! CPU usage is measured as in Bench.cpp (CUserTime: process user time from times(), see
//! [`crate::sys::process_user_ticks`]); "R/U" = rating / usage. The full `7z b` console
//! output (system lines, total bench) is [`crate::bench_print`].

use crate::load_codecs::Codecs;
use std::time::Instant;
use sz_core::{Result, SzError};

/// Benchmark options (CBenchOptions + method props).
#[derive(Debug, Clone)]
pub struct BenchOptions {
    /// `-mm=` method ("LZMA" default, or a hash name like "CRC32", "*" = all hashes).
    pub method: String,
    pub num_threads: u32,
    pub num_iterations: u32,
    /// log2 of the largest buffer for hash tests (`-md`), default 2^27 like `7z b -mm=CRC32`.
    pub dict_log: u32,
    /// LZMA benchmark: largest dictionary (`-md`); None = 2^25 (7-Zip's default).
    pub dict_size: Option<u64>,
    /// LZMA benchmark: test time per pass in ms (`-mtime` (s) / `-mtimems`); default 4000.
    pub time_ms: Option<u32>,
    /// LZMA benchmark: fixed complexity 2^N commands (`-mtic`), overrides the CPU freq test.
    pub complex_in_commands: Option<u64>,
    /// LZMA benchmark as the GUI benchmark dialog runs it (CThreadBenchmark::Process): each of
    /// the `num_iterations` passes is one MethodBench with exactly `dict_size` (data size
    /// `dict_size` + 64 KiB), the CPU frequency is measured on the first pass only and does not
    /// change the complexity (kComplexInCommands, or `complex_in_commands`).
    pub single_dict: bool,
}

impl Default for BenchOptions {
    fn default() -> Self {
        BenchOptions {
            method: "LZMA".into(),
            num_threads: 1,
            num_iterations: 1,
            dict_log: 27,
            dict_size: None,
            time_ms: None,
            complex_in_commands: None,
            single_dict: false,
        }
    }
}

/// One measured line.
#[derive(Debug, Clone)]
pub struct BenchLine {
    pub method: String,
    pub size_log: u32,
    pub usage_percent: u64,
    pub speed_mb_s: u64,
}

/// Progress / output callback (IBenchPrintCallback + IBenchCallback).
pub trait BenchUi: Sync {
    fn check_break(&self) -> Result<()> {
        Ok(())
    }
    fn method_start(&self, _method: &str, _num_threads: u32) -> Result<()> {
        Ok(())
    }
    fn line(&self, _line: &BenchLine) -> Result<()> {
        Ok(())
    }
    /// One "1T CPU Freq (MHz)" measurement of the LZMA benchmark.
    fn cpu_freq(&self, _mhz: u64) -> Result<()> {
        Ok(())
    }
    /// After the CPU frequency test: estimated RAM usage and the number of benchmark threads
    /// (the "RAM usage: ... # Benchmark threads:" line).
    fn bench_start(&self, _mem_usage: u64, _num_threads: u32) -> Result<()> {
        Ok(())
    }
    /// A dictionary row is about to be measured (`dict_log` = 22, 23, ...).
    fn lzma_line_start(&self, _dict_log: u32) -> Result<()> {
        Ok(())
    }
    /// The compression half of a row is done (the GUI shows it as "Current").
    fn lzma_encode_done(&self, _dict_log: u32, _res: &BenchRes) -> Result<()> {
        Ok(())
    }
    /// One finished dictionary row (compress + decompress).
    fn lzma_line(&self, _line: &LzmaBenchLine) -> Result<()> {
        Ok(())
    }
    /// A pass is finished (sd.NumPasses_Finished++): `summary.num_passes` passes so far, with
    /// the running sums (`enc_sum`, `dec_sum`, `total_sum`) over all of them.
    fn lzma_pass_done(&self, _summary: &LzmaBenchSummary) -> Result<()> {
        Ok(())
    }
}

/// Runs the hash benchmark for one hasher: hashes a buffer of 2^size_log bytes repeatedly
/// for ~`min_time_ms` and returns (MB/s, measured CPU usage %).
pub fn hash_speed(info: &sz_core::HashInfo, size_log: u32, num_threads: u32, min_time_ms: u64) -> (u64, u64) {
    let size = 1usize << size_log;
    let mut data = vec![0u8; size];
    // RandGen: deterministic pseudo-random data
    let mut x: u32 = 0x1234_5678;
    for b in data.iter_mut() {
        x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        *b = (x >> 16) as u8;
    }
    let threads = num_threads.max(1) as usize;
    let user0 = crate::sys::process_user_ticks();
    let start = Instant::now();
    let total: u64 = std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                let data = &data;
                s.spawn(move || {
                    let mut h = (info.create)();
                    let mut done = 0u64;
                    let t0 = Instant::now();
                    loop {
                        h.update(data);
                        done += data.len() as u64;
                        if done >= (1 << 26) && t0.elapsed().as_millis() as u64 >= min_time_ms {
                            break;
                        }
                        if t0.elapsed().as_millis() as u64 >= min_time_ms * 4 {
                            break;
                        }
                    }
                    let _ = h.finalize();
                    done
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap_or(0)).sum()
    });
    let el = start.elapsed().as_secs_f64().max(1e-9);
    let user = crate::sys::process_user_ticks().wrapping_sub(user0) as f64 / crate::sys::user_freq().max(1) as f64;
    ((total as f64 / el / 1_000_000.0) as u64, double_to_u64(100.0 * user / el + 0.5))
}

/// Benchmark entry point (`b` command / GUI benchmark dialog). Hash methods return their
/// lines; the LZMA benchmark reports through [`BenchUi::lzma_line`] and returns an empty
/// vector (use [`lzma_benchmark`] directly to get the totals).
pub fn run_benchmark(codecs: &Codecs, opts: &BenchOptions, ui: &dyn BenchUi) -> Result<Vec<BenchLine>> {
    let m = opts.method.as_str();
    let hashers: Vec<&'static sz_core::HashInfo> = if m == "*" {
        codecs.hashers.clone()
    } else if let Some(h) = codecs.find_hasher(m) {
        vec![h]
    } else if m.eq_ignore_ascii_case("LZMA") || m.is_empty() {
        lzma_benchmark(opts, ui)?;
        return Ok(Vec::new());
    } else {
        return Err(SzError::Unsupported(format!("benchmark method {m}")));
    };
    cpu_freq_test(opts.time_ms, ui)?;
    let threads = opts.num_threads.max(1) as u64;
    // hash-only benchmark: (1 << 20) + threads * bufSize * numBlocks(1)
    ui.bench_start((1 << 20) + threads * (1u64 << opts.dict_log), opts.num_threads.max(1))?;
    let mut lines = Vec::new();
    for h in hashers {
        ui.method_start(h.name, opts.num_threads)?;
        for _ in 0..opts.num_iterations.max(1) {
            for size_log in 10..=opts.dict_log.max(10) {
                ui.check_break()?;
                let (speed, usage) = hash_speed(h, size_log, opts.num_threads, 50);
                let l = BenchLine { method: h.name.to_string(), size_log, usage_percent: usage, speed_mb_s: speed };
                ui.line(&l)?;
                lines.push(l);
            }
        }
    }
    Ok(lines)
}

// ---------------------------------------------------------------------------------------
// LZMA benchmark
// ---------------------------------------------------------------------------------------

/// kBenchmarkUsageMult: usage values are fixed point with 16 fraction bits.
pub const BENCH_USAGE_MULT: u64 = 1 << 16;
/// kBenchMinDicLogSize.
pub const BENCH_MIN_DIC_LOG: u32 = 18;
const COMPLEX_IN_COMMANDS: u64 = 1 << 34;
const COMPLEX_IN_MS: u32 = 4000;
const ADDITIONAL_SIZE: usize = 1 << 16;
const COMPRESSED_ADDITIONAL_SIZE: usize = 1 << 10;
const OLD_LZMA_DICT_BITS: u32 = 32;
const SUB_BITS: u32 = 8;
const LZMA_MAX_DICT_SIZE: u64 = 15 << 28;
/// Time unit of the measurements (ns).
const FREQ: u64 = 1_000_000_000;

/// One result column group (CTotalBenchRes): speed in bytes/s, usage in
/// [`BENCH_USAGE_MULT`] units, rating and rating-per-usage in commands/s.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BenchRes {
    pub speed: u64,
    pub usage: u64,
    pub rpu: u64,
    pub rating: u64,
    /// NumIterations2 (weight for averaging).
    pub num_iterations: u64,
}

impl BenchRes {
    /// Benchmark_GetUsage_Percents.
    pub fn usage_percent(&self) -> u64 {
        usage_percents(self.usage)
    }
    /// Rating in MIPS as printed ((rating + 500000) / 1000000).
    pub fn rating_mips(&self) -> u64 {
        (self.rating + 500_000) / 1_000_000
    }
    /// R/U in MIPS.
    pub fn rpu_mips(&self) -> u64 {
        (self.rpu + 500_000) / 1_000_000
    }
    /// CTotalBenchRes::Update_With_Res.
    pub fn add(&mut self, r: &BenchRes) {
        self.rating += r.rating;
        self.usage += r.usage;
        self.rpu += r.rpu;
        self.speed += r.speed;
        self.num_iterations += r.num_iterations;
    }
    /// The averaged values (PrintTotals: each field / NumIterations2).
    pub fn average(&self) -> BenchRes {
        let n = self.num_iterations.max(1);
        BenchRes { speed: self.speed / n, usage: self.usage / n, rpu: self.rpu / n, rating: self.rating / n, num_iterations: 1 }
    }
}

/// One dictionary row of the LZMA benchmark.
#[derive(Debug, Clone, Copy, Default)]
pub struct LzmaBenchLine {
    pub dict_log: u32,
    /// Size of the test buffer (unpacked).
    pub unpack_size: u64,
    /// Compressed size of the test buffer.
    pub pack_size: u64,
    pub enc: BenchRes,
    pub dec: BenchRes,
}

/// Result of [`lzma_benchmark`]: rows plus the "Avr:" (sums, see [`BenchRes::average`]) and
/// "Tot:" lines.
#[derive(Debug, Clone, Default)]
pub struct LzmaBenchSummary {
    pub lines: Vec<LzmaBenchLine>,
    pub enc_sum: BenchRes,
    pub dec_sum: BenchRes,
    /// enc_sum + dec_sum ("Tot:").
    pub total_sum: BenchRes,
    /// Measured CPU frequency (MHz) of the last CountCpuFreq pass.
    pub cpu_mhz: u64,
    /// NumPasses_Finished.
    pub num_passes: u32,
}

/// Benchmark_GetUsage_Percents.
pub fn usage_percents(usage: u64) -> u64 {
    (100 * usage + BENCH_USAGE_MULT / 2) / BENCH_USAGE_MULT
}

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

#[inline(always)]
fn get_val(res: &mut u32, num_bits: u32) -> u32 {
    let val = *res & ((1u32 << num_bits) - 1);
    *res >>= num_bits;
    val
}

#[inline(always)]
fn get_len(r: &mut u32) -> u32 {
    let len = get_val(r, 2);
    get_val(r, 1 + len)
}

/// CBenchRandomGenerator::GenerateLz: LZ-like test data (literals + repeated matches).
pub fn generate_lz(buf: &mut [u8], dict_bits: u32, salt: u32) {
    let mut rg = BaseRandomGenerator::new(salt);
    let mut pos = 0usize;
    let mut rep0 = 1usize;
    let buf_size = buf.len();
    let mut pos_bits = 1u32;
    while pos < buf_size {
        let mut r = rg.get_rnd();
        if get_val(&mut r, 1) == 0 || pos < 1024 {
            buf[pos] = r as u8;
            pos += 1;
        } else {
            let mut len = 1 + get_len(&mut r);
            if get_val(&mut r, 3) != 0 {
                len += get_len(&mut r);
                while (1usize << pos_bits) < pos {
                    pos_bits += 1;
                }
                let num_bits_max = dict_bits.min(pos_bits);
                const ADD_BITS: u32 = 6;
                let num_log_bits = if num_bits_max <= (1 << 4) - 1 + ADD_BITS { 4 } else { 5 };
                loop {
                    let ppp = get_val(&mut r, num_log_bits) + ADD_BITS;
                    r = rg.get_rnd();
                    if ppp > num_bits_max {
                        continue;
                    }
                    rep0 = (r as usize) & ((1usize << ppp) - 1);
                    if rep0 < pos {
                        break;
                    }
                    r = rg.get_rnd();
                }
                rep0 += 1;
            }
            let len = (len as usize).min(buf_size - pos);
            // overlapping copy, byte by byte like the C++ loop
            for i in 0..len {
                buf[pos + i] = buf[pos + i - rep0];
            }
            pos += len;
        }
    }
}

fn get_log_size(mut size: u64) -> u32 {
    let mut i = 0;
    loop {
        i += 1;
        size >>= 1;
        if size == 0 {
            break;
        }
    }
    i
}

fn get_log_size_sub(size: u64) -> u32 {
    if size <= 1 {
        return 0;
    }
    let i = get_log_size(size) - 1;
    let v = if i <= SUB_BITS { (size as u32) << (SUB_BITS - i) } else { (size >> (i - SUB_BITS)) as u32 };
    (i << SUB_BITS) + (v & ((1u32 << SUB_BITS) - 1))
}

fn from_double(v: f64) -> u64 {
    const MAX: u64 = 1 << 62;
    if v > MAX as f64 { MAX } else { v as u64 }
}

/// MyMultDiv64.
fn mult_div(m1: u64, m2: u64, d: u64) -> u64 {
    from_double(m1 as f64 * m2 as f64 / d.max(1) as f64)
}

/// CBenchProps::GetRating_Enc in LZMA rating mode.
pub fn lzma_rating_enc(dict_size: u64, elapsed: u64, freq: u64, size: u64) -> u64 {
    let dict_size = dict_size.max(1 << BENCH_MIN_DIC_LOG);
    let t = (get_log_size_sub(dict_size) - (BENCH_MIN_DIC_LOG << SUB_BITS)) as u64;
    let enc_complex = 870 + ((t * t * 5) >> (2 * SUB_BITS));
    mult_div(size * enc_complex, freq, elapsed)
}

/// CBenchProps::GetRating_Dec with the LZMA complexities.
pub fn lzma_rating_dec(elapsed: u64, freq: u64, out_size: u64, in_size: u64, num_iterations: u64) -> u64 {
    let num_commands = (in_size * 190 + out_size * 4) * num_iterations;
    mult_div(num_commands, freq, elapsed)
}

/// GetNumIterations.
fn get_num_iterations(num_commands: u64, complex_in_commands: u64) -> u64 {
    (complex_in_commands / num_commands.max(1 << 4)).max(1)
}

/// GetLZMAUsage.
fn lzma_usage(multi_thread: bool, bt_mode: bool, dict: u64) -> u64 {
    let dict = dict.clamp(1, LZMA_MAX_DICT_SIZE);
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
    let block_size_max = (u32::MAX - 0xFFFF) as u64;
    let mut block_size = dict + (1 << 16) + if multi_thread { 1 << 20 } else { 0 };
    block_size += block_size >> if block_size < (1 << 30) { 1 } else { 2 };
    block_size = block_size.min(block_size_max);
    let son = if bt_mode { dict * 2 } else { dict };
    (hs + son) * 4 + block_size + (1 << 20) + if multi_thread { 6 << 20 } else { 0 }
}

/// GetBenchMemoryUsage (level 5, console mode).
pub fn lzma_bench_memory_usage(num_threads: u32, dict: u64) -> u64 {
    let buffer_size = dict + ADDITIONAL_SIZE as u64;
    let compressed = COMPRESSED_ADDITIONAL_SIZE as u64 + buffer_size + buffer_size / 16;
    let lzma_mt = num_threads > 1;
    let big_threads = if lzma_mt { num_threads / 2 } else { num_threads }.max(1);
    (buffer_size + compressed + lzma_usage(lzma_mt, true, dict) + (2 << 20)) * big_threads as u64
}

/// CountCpuFreq: a chain of dependent add/xor commands (128 per iteration).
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

/// Measures the single-thread "CPU frequency" (MIPS of the CountCpuFreq loop) with
/// `num_mil_commands` million commands.
pub fn cpu_freq_mhz(num_mil_commands: u64) -> u64 {
    let start = Instant::now();
    let sum = count_cpu_freq(start.elapsed().subsec_nanos(), (num_mil_commands * 1_000_000 / 128) as u32, std::hint::black_box(1));
    std::hint::black_box(sum);
    let ns = (start.elapsed().as_nanos() as u64).max(1);
    num_mil_commands * 1_000_000_000 / ns
}

/// g_CrcTable entry (salt of the encoder threads).
fn crc_table_entry(i: u8) -> u32 {
    let mut r = i as u32;
    for _ in 0..8 {
        r = (r >> 1) ^ (0xEDB8_8320 & 0u32.wrapping_sub(r & 1));
    }
    r
}

struct CodedBuffer {
    data: Vec<u8>,
    packed: Vec<u8>,
    props: [u8; 5],
}

fn make_encoder(dict_size: u64, lzma_threads: u32, reduce: u64) -> Result<sz_lzma::LzmaEncoder> {
    use sz_core::{CoderPropId, Encoder, PropValue};
    let mut enc = sz_lzma::LzmaEncoder::new();
    let d = if dict_size >= 1 << 32 { u32::MAX } else { dict_size as u32 };
    enc.set_props(&[
        (CoderPropId::DictionarySize, PropValue::U32(d)),
        (CoderPropId::NumThreads, PropValue::U32(lzma_threads)),
        (CoderPropId::ReduceSize, PropValue::U64(reduce)),
    ])?;
    Ok(enc)
}

/// CBenchInfo::GetUsage / GetRatingPerUsage: `user_ticks` is the process user time
/// (CUserTime, ticks of [`crate::sys::user_freq`]) spent during `elapsed` (ns).
fn bench_res(unpack_total: u64, rating: u64, elapsed: u64, user_ticks: u64) -> BenchRes {
    let user_freq = crate::sys::user_freq().max(1);
    let elapsed = elapsed.max(1);
    let usage = (user_ticks as f64 / user_freq as f64) * (FREQ as f64 / elapsed as f64) * BENCH_USAGE_MULT as f64;
    let rpu = if user_ticks == 0 { 0.0 } else { (elapsed as f64 / FREQ as f64) * (user_freq as f64 / user_ticks as f64) * rating as f64 };
    BenchRes {
        speed: mult_div(unpack_total, FREQ, elapsed),
        usage: double_to_u64(usage),
        rpu: double_to_u64(rpu),
        rating,
        num_iterations: 1,
    }
}

/// GetUInt64_from_double.
fn double_to_u64(v: f64) -> u64 {
    if v < 0.0 || v.is_nan() {
        0
    } else if v >= u64::MAX as f64 {
        u64::MAX
    } else {
        v as u64
    }
}

/// One MethodBench call for the LZMA method: compresses `num_encoders` salted buffers of
/// `buf_size` bytes, then decompresses them with `num_encoders * sub_decoders` threads.
fn lzma_method_bench(
    dict_size: u64,
    buf_size: usize,
    num_threads: u32,
    complex_in_commands: u64,
    dict_log: u32,
    ui: &dyn BenchUi,
) -> Result<LzmaBenchLine> {
    let (num_encoders, lzma_threads, sub_decoders) = if num_threads > 1 { (num_threads.div_ceil(2), 2u32, 2u32) } else { (1, 1, 1) };
    let enc_iters = get_num_iterations(buf_size as u64 * 1200, complex_in_commands);

    // generate the data (not timed)
    let mut bufs: Vec<CodedBuffer> = (0..num_encoders)
        .map(|i| {
            let salt = crc_table_entry(i as u8) ^ (crc_table_entry((i >> 8) as u8) << 3);
            let mut data = vec![0u8; buf_size];
            generate_lz(&mut data, OLD_LZMA_DICT_BITS, salt);
            CodedBuffer { data, packed: Vec::new(), props: [0; 5] }
        })
        .collect();

    // ---- compression ----
    let user0 = crate::sys::process_user_ticks();
    let start = Instant::now();
    let results: Vec<Result<()>> = std::thread::scope(|s| {
        let hs: Vec<_> = bufs
            .iter_mut()
            .map(|b| {
                s.spawn(move || -> Result<()> {
                    let mut enc = make_encoder(dict_size, lzma_threads, buf_size as u64)?;
                    b.props = enc.props_bytes();
                    let cap = COMPRESSED_ADDITIONAL_SIZE + buf_size + buf_size / 16;
                    let mut out = Vec::with_capacity(cap);
                    for _ in 0..enc_iters {
                        ui.check_break()?;
                        out.clear();
                        enc.encode_mem(&b.data, &mut out, None)?;
                    }
                    b.packed = out;
                    Ok(())
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap_or_else(|_| Err(SzError::Other("benchmark thread panicked".into())))).collect()
    });
    let enc_time = (start.elapsed().as_nanos() as u64).max(1);
    let enc_user = crate::sys::process_user_ticks().wrapping_sub(user0);
    for r in results {
        r?;
    }
    let unpack_total = buf_size as u64 * enc_iters * num_encoders as u64;
    let enc_rating = lzma_rating_enc(dict_size, enc_time, FREQ, unpack_total);
    let enc = bench_res(unpack_total, enc_rating, enc_time, enc_user);
    ui.lzma_encode_done(dict_log, &enc)?;

    // ---- decompression ----
    let pack_size = bufs[0].packed.len() as u64;
    let dec_iters = get_num_iterations(pack_size * 190 + buf_size as u64 * 4, complex_in_commands);
    let num_decoders = num_encoders * sub_decoders;
    let user0 = crate::sys::process_user_ticks();
    let start = Instant::now();
    let results: Vec<Result<()>> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..num_decoders)
            .map(|j| {
                let b = &bufs[(j / sub_decoders) as usize];
                s.spawn(move || -> Result<()> {
                    use sz_core::Decoder;
                    let mut out = vec![0u8; buf_size];
                    let mut dec = sz_lzma::LzmaDecoder::new();
                    for _ in 0..dec_iters {
                        ui.check_break()?;
                        dec.set_decoder_props(&b.props)?;
                        dec.set_finish_mode(true);
                        let mut input: &[u8] = &b.packed;
                        let mut w = std::io::Cursor::new(&mut out[..]);
                        dec.decode(&mut input, &mut w, Some(buf_size as u64), None)?;
                        if w.position() as usize != buf_size {
                            return Err(SzError::Data("benchmark: decoded size mismatch".into()));
                        }
                    }
                    if out != b.data {
                        return Err(SzError::Crc);
                    }
                    Ok(())
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap_or_else(|_| Err(SzError::Other("benchmark thread panicked".into())))).collect()
    });
    let dec_time = (start.elapsed().as_nanos() as u64).max(1);
    let dec_user = crate::sys::process_user_ticks().wrapping_sub(user0);
    for r in results {
        r?;
    }
    let dec_iters_total = dec_iters * num_decoders as u64;
    let dec_rating = lzma_rating_dec(dec_time, FREQ, buf_size as u64, pack_size, dec_iters_total);
    let dec = bench_res(buf_size as u64 * dec_iters_total, dec_rating, dec_time, dec_user);
    bufs.clear();
    Ok(LzmaBenchLine { dict_log, unpack_size: buf_size as u64, pack_size, enc, dec })
}

/// The "1T CPU Freq (MHz)" test of 7-Zip's benchmark: CountCpuFreq with 64, 64, 128, ...
/// 2048 million commands (each value is reported through [`BenchUi::cpu_freq`]). Returns the
/// last frequency (MHz) and the LZMA test complexity (SetComplexCommandsMs) for `time_ms`
/// (default 4000 ms).
pub fn cpu_freq_test(time_ms: Option<u32>, ui: &dyn BenchUi) -> Result<(u64, u64)> {
    let mut complex = COMPLEX_IN_COMMANDS;
    let test_ms = time_ms.unwrap_or(COMPLEX_IN_MS) as u64;
    let mut num_mil = 1u64 << 6;
    let mut jj = 0;
    loop {
        ui.check_break()?;
        let start = Instant::now();
        let mhz = cpu_freq_mhz(num_mil);
        let elapsed = start.elapsed();
        ui.cpu_freq(mhz)?;
        if jj >= 1 {
            // SetComplexCommandsMs
            let freq = (mhz * 1_000_000).max(4_000_000);
            if freq < 20_000 * 1_000_000 {
                complex = if test_ms != 0 { test_ms * freq / 1000 } else { freq >> 2 };
            }
            if num_mil >= 1 << 11 || elapsed.as_secs() >= 16 {
                return Ok((mhz, complex));
            }
            num_mil <<= 1;
        }
        jj += 1;
    }
}

/// The LZMA benchmark (`7z b` without `-mm`, the GUI benchmark dialog): measures the CPU
/// frequency, then for each dictionary size 2^22 .. `dict_size` compresses and decompresses
/// generated data and computes 7-Zip's speed / rating numbers.
pub fn lzma_benchmark(opts: &BenchOptions, ui: &dyn BenchUi) -> Result<LzmaBenchSummary> {
    if opts.single_dict {
        return lzma_benchmark_single_dict(opts, ui);
    }
    let num_threads = opts.num_threads.max(1);
    let mut summary = LzmaBenchSummary::default();

    let (mhz, mut complex) = cpu_freq_test(opts.time_ms, ui)?;
    summary.cpu_mhz = mhz;
    if let Some(c) = opts.complex_in_commands {
        complex = c;
    }

    let dict = opts.dict_size.unwrap_or(1 << 25).min(LZMA_MAX_DICT_SIZE);
    ui.bench_start(lzma_bench_memory_usage(num_threads, dict), num_threads)?;
    let start_dic_log = 22u32;
    for _ in 0..opts.num_iterations.max(1) {
        let mut pow = if dict < (1 << start_dic_log) { BENCH_MIN_DIC_LOG } else { start_dic_log };
        while (1u64 << pow) > dict && pow > 0 {
            pow -= 1;
        }
        while (1u64 << pow) <= dict {
            ui.check_break()?;
            ui.lzma_line_start(pow)?;
            let dict_size = 1u64 << pow;
            let mut size = dict_size as usize;
            if size >= 1 << 18 {
                size += ADDITIONAL_SIZE;
            }
            let line = lzma_method_bench(dict_size, size, num_threads, complex, pow, ui)?;
            summary.enc_sum.add(&line.enc);
            summary.dec_sum.add(&line.dec);
            ui.lzma_line(&line)?;
            summary.lines.push(line);
            pow += 1;
        }
        summary.num_passes += 1;
        summary.total_sum = summary.enc_sum;
        summary.total_sum.add(&summary.dec_sum);
        ui.lzma_pass_done(&summary)?;
    }
    Ok(summary)
}

/// The GUI benchmark dialog's loop (CThreadBenchmark::Process + Bench() with an
/// IBenchCallback): one dictionary per pass, `num_iterations` passes.
fn lzma_benchmark_single_dict(opts: &BenchOptions, ui: &dyn BenchUi) -> Result<LzmaBenchSummary> {
    let num_threads = opts.num_threads.max(1);
    let mut summary = LzmaBenchSummary::default();
    let dict = opts.dict_size.unwrap_or(1 << 25).clamp(1 << BENCH_MIN_DIC_LOG, LZMA_MAX_DICT_SIZE);
    let dict_log = 63 - dict.leading_zeros();
    // "we don't want complexity change for old gui lzma benchmark"
    let complex = opts.complex_in_commands.unwrap_or(COMPLEX_IN_COMMANDS);
    for pass in 0..opts.num_iterations.max(1) {
        ui.check_break()?;
        if pass == 0 {
            // freqCallback only for passIndex == 0
            let (mhz, _) = cpu_freq_test(opts.time_ms, ui)?;
            summary.cpu_mhz = mhz;
            ui.bench_start(lzma_bench_memory_usage(num_threads, dict), num_threads)?;
        }
        ui.lzma_line_start(dict_log)?;
        // uncompressedDataSize = kAdditionalSize + dictSize
        let line = lzma_method_bench(dict, dict as usize + ADDITIONAL_SIZE, num_threads, complex, dict_log, ui)?;
        // sd.Enc_BenchRes.Update_With_Res2(br) / sd.Dec_BenchRes...
        summary.enc_sum.add(&line.enc);
        summary.dec_sum.add(&line.dec);
        ui.lzma_line(&line)?;
        summary.lines.push(line);
        summary.num_passes += 1;
        summary.total_sum = summary.enc_sum;
        summary.total_sum.add(&summary.dec_sum);
        ui.lzma_pass_done(&summary)?;
    }
    Ok(summary)
}

#[cfg(test)]
mod lzma_tests {
    use super::*;

    #[test]
    fn rating_formulas() {
        // 7-Zip: 4 MiB dict, 1 s, 12 MB processed -> encComplex 870 + ((t*t*5) >> 16)
        let t = (get_log_size_sub(1 << 22) - (18 << 8)) as u64;
        assert_eq!(t, 4 << 8);
        assert_eq!(lzma_rating_enc(1 << 22, FREQ, FREQ, 1000), 1000 * (870 + ((t * t * 5) >> 16)));
        assert_eq!(lzma_rating_dec(FREQ, FREQ, 100, 10, 2), (10 * 190 + 100 * 4) * 2);
        assert_eq!(usage_percents(BENCH_USAGE_MULT), 100);
    }

    #[test]
    fn single_dict_passes() {
        use std::sync::Mutex;
        #[derive(Default)]
        struct Ui {
            starts: Mutex<Vec<u32>>,
            freqs: Mutex<u32>,
            passes: Mutex<Vec<(u32, u64, u64)>>,
        }
        impl BenchUi for Ui {
            fn cpu_freq(&self, _mhz: u64) -> Result<()> {
                *self.freqs.lock().unwrap() += 1;
                Ok(())
            }
            fn lzma_line_start(&self, d: u32) -> Result<()> {
                self.starts.lock().unwrap().push(d);
                Ok(())
            }
            fn lzma_pass_done(&self, s: &LzmaBenchSummary) -> Result<()> {
                self.passes.lock().unwrap().push((s.num_passes, s.enc_sum.num_iterations, s.total_sum.rating));
                Ok(())
            }
        }
        let ui = Ui::default();
        let opts = BenchOptions {
            dict_size: Some(3 << 17),
            single_dict: true,
            num_iterations: 3,
            complex_in_commands: Some(1 << 20),
            time_ms: Some(1),
            ..Default::default()
        };
        let s = lzma_benchmark(&opts, &ui).unwrap();
        // one dictionary per pass (log2 floor of 384 KiB = 18), three passes
        assert_eq!(*ui.starts.lock().unwrap(), [18, 18, 18]);
        assert_eq!(s.lines.len(), 3);
        assert!(s.lines.iter().all(|l| l.unpack_size == (3 << 17) + (1 << 16)));
        assert_eq!(s.num_passes, 3);
        let p = ui.passes.lock().unwrap().clone();
        assert_eq!(p.iter().map(|x| x.0).collect::<Vec<_>>(), [1, 2, 3]);
        // sums grow with every pass, and the averages are taken over all passes
        assert!(p[0].1 < p[1].1 && p[1].1 < p[2].1);
        assert!(p[0].2 < p[2].2);
        assert_eq!(s.enc_sum.num_iterations, s.lines.iter().map(|l| l.enc.num_iterations).sum::<u64>());
        // CPU frequency test only in the first pass
        let f = *ui.freqs.lock().unwrap();
        let ui2 = Ui::default();
        lzma_benchmark(&BenchOptions { num_iterations: 1, ..opts.clone() }, &ui2).unwrap();
        assert_eq!(f, *ui2.freqs.lock().unwrap());
    }

    #[test]
    fn small_lzma_bench_roundtrip() {
        struct Ui;
        impl BenchUi for Ui {}
        let opts = BenchOptions { dict_size: Some(1 << 18), complex_in_commands: Some(1), ..Default::default() };
        let line = lzma_method_bench(1 << 18, 1 << 18, 1, 1, 18, &Ui).unwrap();
        assert!(line.pack_size > 0 && line.pack_size < line.unpack_size);
        assert!(line.enc.rating > 0 && line.dec.rating > 0);
        let _ = opts;
    }
}
