//! Port of 7z2606-src/CPP/7zip/UI/Console/Main.cpp, MainAr.cpp and BenchCon.cpp:
//! `rzz`, the RustyZip console archiver (command line compatible with `7zz`).
//!
//! Differences from 7-Zip:
//! * header: "RustyZip (rzz) 0.1 : based on 7-Zip 26.06";
//! * `-bt` prints only the "Global" time (kernel / user times need `times()` from libc);
//! * `b` supports the hash benchmarks (`-mm=CRC32`, `-mm=*`); the LZMA benchmark needs the LZMA
//!   encoder, which is not ported;
//! * `i` lists formats and hashers (there is no codec registry to list);
//! * `-kb` (RustyZip): keep broken files after a CRC / data error (7-Zip always keeps them;
//!   RustyZip deletes them by default).

mod callbacks;
mod console;
mod list;

use callbacks::{print_hash_stat, ConsoleBase, ErrorPathCodes, ExtractCallbackConsole, ExtractScanConsole, HashCallbackConsole, UpdateCallbackConsole};
use console::{stream_for, So, G_STD_ERR, G_STD_OUT};
use std::sync::atomic::Ordering;
use sz_core::SzError;
use sz_ui_common::archive_cmdline::{ArcCmdLineError, ArcCmdLineOptions, ArcCmdLineParser, CommandType, OUT_STREAM_DISABLED};
use sz_ui_common::bench::{run_benchmark, BenchLine, BenchOptions, BenchUi};
use sz_ui_common::enum_dir_items::enumerate_dir_items_and_sort;
use sz_ui_common::error_msg::sz_error_text;
use sz_ui_common::extract::{extract_archives, take_last_hash_bundle};
use sz_ui_common::load_codecs::Codecs;
use sz_ui_common::open_archive::parse_open_types;
use sz_ui_common::update::{update_archive, UpdateErrorInfo};
use sz_ui_common::wildcard::CensorPathMode;

/// NExitCode.
mod exit_code {
    pub const SUCCESS: i32 = 0;
    pub const WARNING: i32 = 1;
    pub const FATAL_ERROR: i32 = 2;
    pub const USER_ERROR: i32 = 7;
    pub const MEMORY_ERROR: i32 = 8;
    pub const USER_BREAK: i32 = 255;
}

const COPYRIGHT_STRING: &str = "\nRustyZip (rzz) 0.1 : based on 7-Zip 26.06\n";

const HELP_STRING: &str = "Usage: rzz <command> [<switches>...] <archive_name> [<file_names>...] [@listfile]\n\
\n\
<Commands>\n\
\x20 a : Add files to archive\n\
\x20 b : Benchmark\n\
\x20 d : Delete files from archive\n\
\x20 e : Extract files from archive (without using directory names)\n\
\x20 h : Calculate hash values for files\n\
\x20 i : Show information about supported formats\n\
\x20 l : List contents of archive\n\
\x20 rn : Rename files in archive\n\
\x20 t : Test integrity of archive\n\
\x20 u : Update files to archive\n\
\x20 x : eXtract files with full paths\n\
\n\
<Switches>\n\
\x20 -- : Stop switches and @listfile parsing\n\
\x20 -ai[r[-|0]][m[-|2]][w[-]]{@listfile|!wildcard} : Include archives\n\
\x20 -ax[r[-|0]][m[-|2]][w[-]]{@listfile|!wildcard} : eXclude archives\n\
\x20 -ao{a|s|t|u} : set Overwrite mode\n\
\x20 -an : disable archive_name field\n\
\x20 -bb[0-3] : set output log level\n\
\x20 -bd : disable progress indicator\n\
\x20 -bs{o|e|p}{0|1|2} : set output stream for output/error/progress line\n\
\x20 -bt : show execution time statistics\n\
\x20 -i[r[-|0]][m[-|2]][w[-]]{@listfile|!wildcard} : Include filenames\n\
\x20 -kb : keep broken files after extraction errors\n\
\x20 -m{Parameters} : set compression Method\n\
\x20   -mmt[N] : set number of CPU threads\n\
\x20   -mx[N] : set compression level: -mx1 (fastest) ... -mx9 (ultra)\n\
\x20 -o{Directory} : set Output directory\n\
\x20 -p{Password} : set Password\n\
\x20 -r[-|0] : Recurse subdirectories for name search\n\
\x20 -sa{a|e|s} : set Archive name mode\n\
\x20 -scc{UTF-8|WIN|DOS} : set charset for console input/output\n\
\x20 -scs{UTF-8|UTF-16LE|UTF-16BE|WIN|DOS|{id}} : set charset for list files\n\
\x20 -scrc[CRC32|CRC64|SHA256|SHA1|XXH64|*] : set hash function for x, e, h commands\n\
\x20 -sdel : delete files after compression\n\
\x20 -sfx[{name}] : Create SFX archive\n\
\x20 -si[{name}] : read data from stdin\n\
\x20 -slt : show technical information for l (List) command\n\
\x20 -snh : store hard links as links\n\
\x20 -snl : store symbolic links as links\n\
\x20 -so : write data to stdout\n\
\x20 -spd : disable wildcard matching for file names\n\
\x20 -spe : eliminate duplication of root folder for extract command\n\
\x20 -spf[2] : use fully qualified file paths\n\
\x20 -ssc[-] : set sensitive case mode\n\
\x20 -sse : stop archive creating, if it can't open some input file\n\
\x20 -ssw : compress shared files\n\
\x20 -stl : set archive timestamp from the most recently modified file\n\
\x20 -stx{Type} : exclude archive type\n\
\x20 -t{Type} : Set type of archive\n\
\x20 -u[-][p#][q#][r#][x#][y#][z#][!newArchiveName] : Update options\n\
\x20 -v{Size}[b|k|m|g] : Create volumes\n\
\x20 -w[{path}] : assign Work directory. Empty path means a temporary directory\n\
\x20 -x[r[-|0]][m[-|2]][w[-]]{@listfile|!wildcard} : eXclude filenames\n\
\x20 -y : assume Yes on all queries\n";

/// Exceptions of Main2 (caught in MainAr.cpp `main`).
enum MainError {
    CmdLine(ArcCmdLineError),
    System(SzError),
    Message(String),
    ExitCode(i32, String),
}

impl From<ArcCmdLineError> for MainError {
    fn from(e: ArcCmdLineError) -> Self {
        MainError::CmdLine(e)
    }
}

impl From<SzError> for MainError {
    fn from(e: SzError) -> Self {
        MainError::System(e)
    }
}

/// ShowProgInfo (posix).
fn prog_info() -> String {
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    let mut s = format!(" {}-bit", std::mem::size_of::<usize>() * 8);
    if cfg!(target_arch = "aarch64") {
        s.push_str(" arm64");
    }
    s.push_str(&format!(" Threads:{threads}"));
    let temp = std::env::temp_dir();
    let t = temp.to_string_lossy();
    if t != "/tmp/" && t != "/tmp" {
        let mut t = t.into_owned();
        if !t.ends_with('/') {
            t.push('/');
        }
        s.push_str(&format!(" temp_path:{t}"));
    }
    s.push('\n');
    s
}

fn show_copyright_and_help(so: So, need_help: bool) {
    if let Some(so) = so {
        so.write_str(COPYRIGHT_STRING);
        so.write_str(&prog_info());
        so.write_str("\n");
        if need_help {
            so.write_str(HELP_STRING);
        }
    }
}

fn print_warnings_paths(pc: &ErrorPathCodes, se: &console::StdOutStream) -> String {
    let mut s = String::new();
    for (p, c) in pc.paths.iter().zip(pc.codes.iter()) {
        s.push_str(&se.normalize_path(p));
        s.push_str(" : ");
        s.push_str(c);
        s.push('\n');
    }
    s.push_str("----------------\n");
    s
}

/// WarningsCheck.
fn warnings_check(
    result: &Result<(), SzError>,
    scan_errors: &ErrorPathCodes,
    failed_files: &ErrorPathCodes,
    error_info: &UpdateErrorInfo,
    so: So,
    se: So,
    show_headers: bool,
) -> i32 {
    let mut exit = exit_code::SUCCESS;
    if !scan_errors.paths.is_empty() {
        if let Some(se) = se {
            let mut s = String::from("\nScan WARNINGS for files and folders:\n\n");
            s.push_str(&print_warnings_paths(scan_errors, se));
            s.push_str(&format!("Scan WARNINGS: {}\n", scan_errors.paths.len()));
            se.write_str(&s);
        }
        exit = exit_code::WARNING;
    }
    if result.is_err() || error_info.there_is_error() {
        if let Some(se) = se {
            let mut message = String::new();
            if !error_info.message.is_empty() {
                message.push_str(&error_info.message);
                message.push('\n');
            }
            for f in &error_info.file_names {
                message.push_str(f);
                message.push('\n');
            }
            if error_info.system_error.is_some() {
                message.push_str(&error_info.system_error_text);
                message.push('\n');
            }
            if !message.is_empty() {
                se.write_str(&format!("\nError:\n{message}"));
            }
        }
        return exit_code::FATAL_ERROR;
    }
    let num_errors = failed_files.paths.len();
    if num_errors == 0 {
        if show_headers && scan_errors.paths.is_empty() {
            if let Some(so) = so {
                if let Some(se) = se {
                    se.flush();
                }
                so.write_str("Everything is Ok\n");
            }
        }
    } else {
        if let Some(se) = se {
            let mut s = String::from("\nWARNINGS for files:\n\n");
            s.push_str(&print_warnings_paths(failed_files, se));
            s.push_str(&format!("WARNING: Cannot open {num_errors} file"));
            if num_errors > 1 {
                s.push('s');
            }
            s.push('\n');
            se.write_str(&s);
        }
        exit = exit_code::WARNING;
    }
    exit
}

/// BenchCon: prints the hash benchmark table.
struct BenchPrinter {
    so: &'static console::StdOutStream,
    sum: std::sync::Mutex<(u64, u64, u64)>,
}

impl BenchUi for BenchPrinter {
    fn check_break(&self) -> sz_core::Result<()> {
        console::check_break2()
    }
    fn method_start(&self, method: &str, num_threads: u32) -> sz_core::Result<()> {
        self.so.write_str(&format!(
            "\n m={} mt{num_threads}\n\nTHRD {:>12}\n     Usage       BW\nSize     %     MB/s\n",
            method.to_ascii_lowercase(),
            num_threads
        ));
        *self.sum.lock().unwrap() = (0, 0, 0);
        Ok(())
    }
    fn line(&self, l: &BenchLine) -> sz_core::Result<()> {
        self.so.write_str(&format!("{:>2}:{:>7}{:>9}\n", l.size_log, l.usage_percent, l.speed_mb_s));
        self.so.flush();
        let mut s = self.sum.lock().unwrap();
        s.0 += l.usage_percent;
        s.1 += l.speed_mb_s;
        s.2 += 1;
        Ok(())
    }
}

fn bench_con(codecs: &Codecs, options: &ArcCmdLineOptions, so: &'static console::StdOutStream) -> Result<(), SzError> {
    let mut bo = BenchOptions { num_iterations: options.num_iterations, ..Default::default() };
    for p in &options.properties {
        let name = p.name.to_ascii_lowercase();
        if let Some(v) = name.strip_prefix("mmt") {
            let v = if v.is_empty() { p.value.as_str() } else { v };
            bo.num_threads = v.parse().unwrap_or(1);
        } else if name == "mm" {
            bo.method = p.value.clone();
        } else if let Some(v) = name.strip_prefix("md") {
            let v = if v.is_empty() { p.value.as_str() } else { v };
            if let Ok(n) = v.parse::<u32>() {
                bo.dict_log = n.clamp(10, 30);
            } else if let Some(sz) = sz_ui_common::open_archive::parse_complex_size(v) {
                bo.dict_log = (63 - sz.max(1024).leading_zeros()).clamp(10, 30);
            }
        } else {
            return Err(SzError::InvalidArg(p.name.clone()));
        }
    }
    let printer = BenchPrinter { so, sum: std::sync::Mutex::new((0, 0, 0)) };
    let lines = run_benchmark(codecs, &bo, &printer)?;
    let s = printer.sum.lock().unwrap();
    if !lines.is_empty() && s.2 != 0 {
        so.write_str(&format!("Avg:{:>7}{:>9}\n", s.0 / s.2, s.1 / s.2));
    }
    Ok(())
}

/// The `i` command.
fn print_info(codecs: &Codecs, so: &console::StdOutStream) {
    let mut s = String::from("\nFormats:\n");
    const ARC_FLAGS: &[u8] = b"KSNFMGOPBELHXCc+a+m+r+";
    const ARC_TIME_FLAGS: &[u8] = b"wudn";
    for ai in &codecs.formats {
        s.push_str("   ");
        s.push(if ai.can_update { 'C' } else { ' ' });
        for (b, &c) in ARC_FLAGS.iter().enumerate() {
            s.push(if ai.flags & (1 << b) != 0 { c as char } else { '.' });
        }
        s.push(' ');
        if ai.time_flags != 0 {
            for (b, &c) in ARC_TIME_FLAGS.iter().enumerate() {
                s.push(if ai.time_flags & (1 << b) != 0 { c as char } else { '.' });
            }
            s.push(' ');
        }
        s.push(' ');
        s.push_str(&format!("{:<8}", ai.name));
        s.push(' ');
        s.push_str(&format!("{:<13}", ai.ext));
        s.push(' ');
        if ai.signature_offset != 0 {
            s.push_str(&format!("offset={} ", ai.signature_offset));
        }
        for (si, sig) in ai.signatures.iter().enumerate() {
            if si != 0 {
                s.push_str("  ||  ");
            }
            let parts: Vec<String> =
                sig.iter().map(|&b| if b > 0x20 && b < 0x80 { (b as char).to_string() } else { format!("{b:02X}") }).collect();
            s.push_str(&parts.join(" "));
        }
        s.push('\n');
    }
    s.push_str("\nCodecs:\n");
    s.push_str("\nHashers:\n");
    for h in &codecs.hashers {
        s.push_str(&format!("   {:>4} {:>8X} {}\n", h.digest_size, h.id, h.name));
    }
    so.write_str(&s);
}

fn main2(args: Vec<String>, start: std::time::Instant) -> Result<i32, MainError> {
    if args.is_empty() {
        show_copyright_and_help(Some(&G_STD_OUT), true);
        return Ok(0);
    }
    let mut options = ArcCmdLineOptions::default();
    let mut parser = ArcCmdLineParser::new();
    parser.parse1(&args, &mut options)?;
    G_STD_OUT.is_terminal_mode.store(options.is_std_out_terminal, Ordering::Relaxed);
    G_STD_ERR.is_terminal_mode.store(options.is_std_err_terminal, Ordering::Relaxed);
    if let Some(u) = options.timestamp_show_utc {
        sz_ui_common::prop_id_utils::set_timestamp_show_utc(u);
    }
    let std_stream: So = stream_for(options.number_for_out);
    let err_stream: So = stream_for(options.number_for_errors);
    let percents_stream: So =
        if options.number_for_percents != OUT_STREAM_DISABLED { stream_for(options.number_for_percents) } else { None };
    ERR_STREAM.store(options.number_for_errors, Ordering::Relaxed);
    if options.help_mode {
        show_copyright_and_help(std_stream, true);
        return Ok(0);
    }
    if options.enable_headers {
        if let Some(so) = std_stream {
            show_copyright_and_help(Some(so), false);
            if !parser.parse1_log.is_empty() {
                so.write_str(&parser.parse1_log);
            }
        }
    }
    parser.parse2(&mut options)?;
    G_STD_OUT.set_list_path_separator_slash(options.list_path_separator_slash);
    G_STD_ERR.set_list_path_separator_slash(options.list_path_separator_slash);

    let percents_name_level = if options.log_level == 0 || options.number_for_percents != options.number_for_out { 2 } else { 1 };
    let console_width: usize = std::env::var("COLUMNS").ok().and_then(|v| v.parse().ok()).unwrap_or(80);

    let codecs = Codecs::load();
    let ct = options.command.command_type;
    let is_extract_group = options.command.is_from_extract_group();
    if codecs.formats.is_empty() && (is_extract_group || ct == CommandType::List || options.command.is_from_update_group()) {
        return Err(MainError::Message("7-Zip cannot find the code that works with archives.".into()));
    }
    let types = parse_open_types(&codecs, &options.arc_type)
        .ok_or_else(|| MainError::Message("Unsupported archive type".into()))?;
    let mut excluded_formats: Vec<usize> = Vec::new();
    for t in &options.excluded_arc_types {
        match codecs.find_formats_for_archive_types(std::slice::from_ref(t)) {
            Ok(v) if v.len() == 1 => {
                if !excluded_formats.contains(&v[0]) {
                    excluded_formats.push(v[0]);
                    excluded_formats.sort_unstable();
                }
            }
            _ => return Err(MainError::Message("Unsupported archive type".into())),
        }
    }

    let mut ret_code = exit_code::SUCCESS;
    let mut hresult_main: Result<(), SzError> = Ok(());
    let password = if options.password_enabled { Some(options.password.clone()) } else { None };

    if ct == CommandType::Info {
        print_info(&codecs, std_stream.unwrap_or(&G_STD_OUT));
    } else if ct == CommandType::Benchmark {
        let so = std_stream.unwrap_or(&G_STD_OUT);
        hresult_main = bench_con(&codecs, &options, so);
    } else if is_extract_group || ct == CommandType::List {
        let mut arc_paths_sorted = Vec::new();
        let mut arc_paths_full_sorted = Vec::new();
        if options.std_in_mode {
            arc_paths_sorted.push(options.arc_name_for_std_in_mode.clone());
            arc_paths_full_sorted.push(options.arc_name_for_std_in_mode.clone());
        } else {
            let scan = ExtractScanConsole {
                base: ConsoleBase::new(
                    if options.enable_headers { std_stream } else { None },
                    err_stream,
                    percents_stream,
                    options.disable_percents,
                    Some(console_width),
                ),
            };
            if options.enable_headers {
                if let Some(so) = std_stream {
                    so.write_str("Scanning the drive for archives:\n");
                }
            }
            scan.start_scanning();
            let r = enumerate_dir_items_and_sort(&options.arc_censor, CensorPathMode::RelatPath, "", &scan);
            scan.close_scanning();
            match r {
                Ok((sp, sf, st)) => {
                    if options.enable_headers {
                        scan.print_stat(&st);
                    }
                    arc_paths_sorted = sp;
                    arc_paths_full_sorted = sf;
                }
                Err(e) => hresult_main = Err(e),
            }
        }
        if hresult_main.is_ok() {
            if is_extract_group {
                let base = ConsoleBase::new(std_stream, err_stream, percents_stream, options.disable_percents, Some(console_width));
                let mut ecs = ExtractCallbackConsole::new(&codecs, base, password.clone());
                ecs.multi_arc_mode = arc_paths_sorted.len() > 1;
                ecs.log_level = options.log_level;
                ecs.percents_name_level = percents_name_level;
                let mut eo = options.extract_options.clone();
                eo.std_in_mode = options.std_in_mode;
                eo.std_out_mode = options.std_out_mode;
                eo.yes_to_all = options.yes_to_all;
                eo.test_mode = options.command.is_test_command();
                eo.properties = options.properties.clone();
                eo.types = types.clone();
                eo.excluded_formats = excluded_formats.clone();
                eo.password = password.clone();
                eo.hash_methods = options.hash_methods.clone();
                let use_hash = options.hash_switch;
                if use_hash && eo.hash_methods.is_empty() {
                    eo.hash_methods = vec!["CRC32".into()];
                }
                let mut error_message = String::new();
                let censor_head = options.censor.pairs.first().map(|p| p.head.clone()).unwrap_or_default();
                let r = extract_archives(&codecs, &arc_paths_sorted, &arc_paths_full_sorted, &censor_head, &eo, &ecs, &mut error_message);
                ecs.close_percents();
                let stat = r.as_ref().ok().cloned().unwrap_or_default();
                hresult_main = r.map(|_| ());
                if !error_message.is_empty() {
                    G_STD_OUT.flush();
                    if let Some(se) = err_stream {
                        se.write_str(&format!("\nERROR:\n{error_message}\n"));
                    }
                    if hresult_main.is_ok() {
                        hresult_main = Err(SzError::Other("E_FAIL".into()));
                    }
                }
                let c = ecs.counters();
                let so = std_stream;
                let mut is_error = false;
                let mut s = String::new();
                if so.is_some() {
                    s.push('\n');
                    if c.num_try_arcs > 1 {
                        s.push_str(&format!("Archives: {}\nOK archives: {}\n", c.num_try_arcs, c.num_ok_arcs));
                    }
                }
                if c.num_cant_open_arcs != 0 {
                    is_error = true;
                    s.push_str(&format!("Can't open as archive: {}\n", c.num_cant_open_arcs));
                }
                if c.num_arcs_with_error != 0 {
                    is_error = true;
                    s.push_str(&format!("Archives with Errors: {}\n", c.num_arcs_with_error));
                }
                if c.num_arcs_with_warnings != 0 {
                    s.push_str(&format!("Archives with Warnings: {}\n", c.num_arcs_with_warnings));
                }
                if c.num_open_arc_warnings != 0 {
                    s.push_str(&format!("\nWarnings: {}\n", c.num_open_arc_warnings));
                }
                if c.num_open_arc_errors != 0 {
                    is_error = true;
                    s.push_str(&format!("\nOpen Errors: {}\n", c.num_open_arc_errors));
                }
                if is_error {
                    ret_code = exit_code::FATAL_ERROR;
                }
                if c.num_arcs_with_error != 0 || c.num_file_errors != 0 {
                    s.push('\n');
                    if c.num_file_errors != 0 {
                        s.push_str(&format!("Sub items Errors: {}\n", c.num_file_errors));
                    }
                } else if hresult_main.is_ok() {
                    if stat.num_folders != 0 {
                        s.push_str(&format!("Folders: {}\n", stat.num_folders));
                    }
                    if stat.num_files != 1 || stat.num_folders != 0 || stat.num_alt_streams != 0 {
                        s.push_str(&format!("Files: {}\n", stat.num_files));
                    }
                    if stat.num_alt_streams != 0 {
                        s.push_str(&format!("Alternate Streams: {}\n", stat.num_alt_streams));
                        s.push_str(&format!("Alternate Streams Size: {}\n", stat.alt_streams_unpack_size));
                    }
                    s.push_str(&format!("Size:       {}\nCompressed: {}\n", stat.unpack_size, stat.pack_size));
                    if use_hash {
                        if let Some(hb) = take_last_hash_bundle() {
                            s.push('\n');
                            print_hash_stat(&mut s, &hb);
                        }
                    }
                }
                if let Some(so) = so {
                    so.write_str(&s);
                }
            } else {
                let lo = list::ListOptions {
                    exclude_dir_items: options.censor.exclude_dir_items,
                    exclude_file_items: options.censor.exclude_file_items,
                    disable_percents: options.disable_percents,
                };
                let censor_head = options.censor.pairs.first().map(|p| p.head.clone()).unwrap_or_default();
                let lp = list::ListParams {
                    codecs: &codecs,
                    types: &types,
                    excluded_formats: &excluded_formats,
                    std_in_mode: options.std_in_mode,
                    process_alt_streams: options.extract_options.nt.alt_streams,
                    show_alt_streams: options.alt_streams.val,
                    wildcard_censor: &censor_head,
                    enable_headers: options.enable_headers,
                    tech_mode: options.tech_mode,
                    password: password.clone(),
                    props: &options.properties,
                    err: err_stream,
                };
                let open_cb = ExtractCallbackConsole::new(
                    &codecs,
                    ConsoleBase::new(Some(&G_STD_OUT), err_stream, None, options.disable_percents, None),
                    password.clone(),
                );
                match list::list_archives(&lo, &lp, &arc_paths_sorted, &arc_paths_full_sorted, &open_cb) {
                    Ok((num_errors, num_warnings)) => {
                        if options.enable_headers && num_warnings > 0 {
                            G_STD_OUT.write_str(&format!("\nWarnings: {num_warnings}\n"));
                        }
                        if num_errors > 0 {
                            if options.enable_headers {
                                G_STD_OUT.write_str(&format!("\nErrors: {num_errors}\n"));
                            }
                            ret_code = exit_code::FATAL_ERROR;
                        }
                    }
                    Err(e) => hresult_main = Err(e),
                }
            }
        }
    } else if options.command.is_from_update_group() {
        let base = ConsoleBase::new(std_stream, err_stream, percents_stream, options.disable_percents, Some(console_width));
        let mut callback = UpdateCallbackConsole::new(&codecs, base);
        callback.log_level = options.log_level;
        callback.percents_name_level = percents_name_level;
        let password_is_defined = options.password_enabled && !options.password.is_empty();
        if password_is_defined {
            *callback.password.lock().unwrap() = Some(options.password.clone());
            *callback.open_password.lock().unwrap() = Some(options.password.clone());
        }
        callback.ask_password = options.password_enabled && options.password.is_empty();
        let mut uo = options.update_options.clone();
        uo.password = if password_is_defined { Some(options.password.clone()) } else { None };
        if uo.sfx_mode && uo.sfx_module.is_empty() {
            uo.sfx_module = "7zCon.sfx".into();
        }
        callback.std_out_mode = uo.std_out_mode;
        let mut error_info = UpdateErrorInfo::default();
        let mut censor = options.censor.clone();
        let r = update_archive(&codecs, &types, &options.archive_name, &mut censor, &mut uo, &mut error_info, &callback, true);
        callback.close_percents2();
        hresult_main = r.map(|_| ());
        let se = std_stream.or(err_stream);
        let scan_errors = callback.scan_errors.lock().unwrap().clone();
        let failed = callback.failed_files.lock().unwrap().clone();
        ret_code = warnings_check(&hresult_main, &scan_errors, &failed, &error_info, std_stream, se, true);
    } else if ct == CommandType::Hash {
        let base = ConsoleBase::new(std_stream, err_stream, percents_stream, options.disable_percents, Some(console_width));
        let mut callback = HashCallbackConsole::new(base);
        callback.print_headers = options.enable_headers;
        callback.print_fields = options.list_fields.clone();
        let r = sz_ui_common::hash_calc::hash_calc(&codecs, &options.censor, &options.hash_options, &callback);
        let mut error_info = UpdateErrorInfo::default();
        if let Err(SzError::Unsupported(m)) = &r {
            error_info.message = m.clone();
        }
        hresult_main = r.map(|_| ());
        let se = std_stream.or(err_stream);
        let scan_errors = callback.scan_errors.lock().unwrap().clone();
        let failed = callback.failed_files.lock().unwrap().clone();
        ret_code = warnings_check(&hresult_main, &scan_errors, &failed, &error_info, std_stream, se, options.enable_headers);
    } else {
        return Err(MainError::ExitCode(exit_code::USER_ERROR, "Incorrect command line".into()));
    }

    if options.show_time {
        if let Some(so) = std_stream {
            let el = start.elapsed();
            let pct = 100;
            so.write_str(&format!(
                "\nGlobal  Time ={:>6}.{:03} ={:>5}%\n",
                el.as_secs(),
                el.subsec_millis(),
                pct
            ));
        }
    }
    hresult_main?;
    Ok(ret_code)
}

static ERR_STREAM: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(2);

fn err_stream() -> So {
    stream_for(ERR_STREAM.load(Ordering::Relaxed))
}

/// PrintError (MainAr.cpp).
fn print_error(message: &str) {
    G_STD_OUT.flush();
    if let Some(se) = err_stream() {
        se.write_str(&format!("\n\n{message}\n"));
    }
}

fn main() {
    let start = std::time::Instant::now();
    let args: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let code = match main2(args, start) {
        Ok(c) => c,
        Err(MainError::CmdLine(e)) => {
            print_error("Command Line Error:");
            if let Some(se) = err_stream() {
                se.write_str(&format!("{e}\n"));
            }
            exit_code::USER_ERROR
        }
        Err(MainError::System(SzError::OutOfMemory)) => {
            print_error("ERROR: Can't allocate required memory!");
            exit_code::MEMORY_ERROR
        }
        Err(MainError::System(SzError::Aborted)) => {
            print_error("Break signaled");
            exit_code::USER_BREAK
        }
        Err(MainError::System(e)) => {
            print_error("System ERROR:");
            if let Some(se) = err_stream() {
                se.write_str(&format!("{}\n", sz_error_text(&e)));
            }
            exit_code::FATAL_ERROR
        }
        Err(MainError::Message(m)) => {
            print_error("ERROR:");
            if let Some(se) = err_stream() {
                se.write_str(&format!("{m}\n"));
            }
            exit_code::FATAL_ERROR
        }
        Err(MainError::ExitCode(c, m)) => {
            if let Some(se) = err_stream() {
                se.write_str(&format!("\nERROR: {m}\n"));
            }
            c
        }
    };
    G_STD_OUT.flush();
    G_STD_ERR.flush();
    std::process::exit(code);
}
