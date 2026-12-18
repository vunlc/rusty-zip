//! Port of 7z2606-src/CPP/7zip/Bundles/SFXCon/SfxCon.cpp (Main2) and
//! 7z2606-src/CPP/7zip/UI/Console/MainAr.cpp (main, exception -> exit code): the console
//! self-extracting module `7zCon.sfx`.
//!
//! An SFX archive is this executable with a 7z archive appended (`cat 7zCon.sfx a.7z > setup`,
//! or `rzz a -sfx` / the GUI's "Create SFX archive"). At run time the module opens its own
//! executable file as an archive; the 7z handler finds the archive after the stub by signature
//! search (Z7_SFX: searchMarkerInHandler, kMaxCheckStartPosition = 8 MiB), so the stub must
//! stay smaller than 8 MiB.
//!
//! Differences from SfxCon.cpp, all on purpose:
//! - The archive path is the running executable (`std::env::current_exe`, like the Windows
//!   build's MyGetModuleFileName); the posix build used argv[0], which fails when the SFX is
//!   started through PATH.
//! - `l` lists the archive with the ListArchives call that SfxCon.cpp keeps commented out
//!   (the original throws E_NOTIMPL), and `e` extracts without paths (like 7z's `e`).
//! - `-bd` disables the percentage indicator (parsed but unused in SfxCon.cpp).

mod callbacks;
mod console;
mod list;

use callbacks::{ConsoleBase, ExtractCallbackConsole};
use console::{G_STD_ERR, G_STD_OUT};
use sz_core::{ArcInfo, SzError};
use sz_ui_common::cmdline_parser::{Parser, SwitchForm};
use sz_ui_common::error_msg::sz_error_text;
use sz_ui_common::extract::{ExtractOptions, extract_archives};
use sz_ui_common::extract_callback::{OverwriteMode, PathMode};
use sz_ui_common::load_codecs::Codecs;
use sz_ui_common::wildcard::{Censor, CensorPathMode, CensorPathProps};

/// NExitCode.
mod exit_code {
    pub const FATAL_ERROR: i32 = 2;
    pub const USER_ERROR: i32 = 7;
    pub const MEMORY_ERROR: i32 = 8;
    pub const USER_BREAK: i32 = 255;
}

const COPYRIGHT_STRING: &str = concat!("\nRustyZip SFX ", env!("CARGO_PKG_VERSION"), " : based on 7-Zip SFX 26.06\n");

/// NKey.
mod key {
    pub const HELP1: usize = 0;
    pub const HELP2: usize = 1;
    pub const DISABLE_PERCENTS: usize = 2;
    pub const YES: usize = 3;
    pub const PASSWORD: usize = 4;
    pub const OUTPUT_DIR: usize = 5;
}

const SWITCH_FORMS: [SwitchForm; 6] = [
    SwitchForm::simple("?"),
    SwitchForm::simple("H"),
    SwitchForm::simple("BD"),
    SwitchForm::simple("Y"),
    SwitchForm::string("P", false, 1),
    SwitchForm::string("O", false, 1),
];

const HELP_STRING: &str = "\nUsage: 7zSFX [<command>] [<switches>...] [<file_name>...]\n\
\n\
<Commands>\n\
\x20 e: Extract files from archive (without using directory names)\n\
\x20 l: List contents of archive\n\
\x20 t: Test integrity of archive\n\
\x20 x: eXtract files with full pathname (default)\n\
<Switches>\n\
\x20 -bd Disable percentage indicator\n\
\x20 -o{Directory}: set Output directory\n\
\x20 -p{Password}: set Password\n\
\x20 -y: assume Yes on all queries\n";

const CANT_FIND_SFX: &str = " cannot find sfx";

/// NCommandType (g_Commands = "txl", plus 'e').
#[derive(Clone, Copy, PartialEq, Eq)]
enum CommandType {
    Test,
    FullExtract,
    List,
    Extract,
}

/// ParseArchiveCommand.
fn parse_archive_command(s: &str) -> Option<CommandType> {
    let mut it = s.chars();
    let c = it.next()?;
    if it.next().is_some() || !c.is_ascii() {
        return None;
    }
    match c.to_ascii_lowercase() {
        't' => Some(CommandType::Test),
        'x' => Some(CommandType::FullExtract),
        'l' => Some(CommandType::List),
        'e' => Some(CommandType::Extract),
        _ => None,
    }
}

/// The exceptions of Main2 that MainAr.cpp turns into messages and exit codes.
enum MainError {
    /// `throw NExitCode::kUserError` after a message (ShowMessageAndThrowException).
    ExitCode(i32),
    /// `throw "text"`.
    Message(String),
    /// CSystemException.
    System(SzError),
}

/// The 7z handler only: SFXCon is built with Z7_SFX and links just 7zRegister.cpp.
fn sfx_codecs() -> Codecs {
    let info: &'static ArcInfo = Box::leak(Box::new(sz_formats::sevenz::arc_info()));
    Codecs::new(vec![info], Vec::new())
}

/// The archive is the running executable.
fn sfx_path(argv0: Option<&str>) -> Option<String> {
    if let Ok(p) = std::env::current_exe() {
        let p = std::path::absolute(&p).unwrap_or(p);
        return Some(p.to_string_lossy().into_owned());
    }
    argv0.map(str::to_string)
}

fn main2(args: Vec<String>) -> Result<i32, MainError> {
    G_STD_OUT.write_str(COPYRIGHT_STRING);
    if args.is_empty() {
        return Ok(exit_code::FATAL_ERROR);
    }
    let arc_path = sfx_path(args.first().map(String::as_str)).ok_or(MainError::Message(CANT_FIND_SFX.into()))?;
    let command_strings = &args[1..];

    let mut parser = Parser::new();
    if !parser.parse_strings(&SWITCH_FORMS, command_strings) {
        G_STD_OUT.write_str(&format!("Command line error:\n{}\n{}\n", parser.error_message, parser.error_line));
        return Ok(exit_code::USER_ERROR);
    }
    if parser[key::HELP1].there_is || parser[key::HELP2].there_is {
        G_STD_OUT.write_str(HELP_STRING);
        return Ok(0);
    }
    let non_switch = &parser.non_switch_strings;
    let mut cur = 0usize;
    let command = if non_switch.is_empty() {
        CommandType::FullExtract
    } else {
        let cmd = &non_switch[0];
        match parse_archive_command(cmd) {
            Some(c) => c,
            None => {
                G_STD_OUT.write_str(&format!("ERROR: Unknown command:\n{cmd}\n"));
                return Ok(exit_code::USER_ERROR);
            }
        }
    };
    if !non_switch.is_empty() {
        cur = 1;
    }

    // kCommandRecursedDefault: kRecursed for every command.
    let mut censor = Censor::default();
    let props = CensorPathProps { recursive: true, ..Default::default() };
    if non_switch.len() == cur {
        censor.add_pre_item(true, "*", props);
    }
    for s in &non_switch[cur..] {
        if s.is_empty() {
            return Err(MainError::Message("Empty file path".into()));
        }
        // AddNameToCensor with kRecursed (DoesNameContainWildcard only matters for kWildcardOnlyRecursed).
        censor.add_pre_item(true, s, props);
    }

    let yes_to_all = parser[key::YES].there_is;
    let password = if parser[key::PASSWORD].there_is { Some(parser[key::PASSWORD].post_strings[0].clone()) } else { None };
    if !std::fs::metadata(&arc_path).is_ok_and(|m| m.is_file()) {
        return Err(MainError::Message(CANT_FIND_SFX.into()));
    }
    let mut output_dir = String::new();
    if parser[key::OUTPUT_DIR].there_is {
        output_dir = parser[key::OUTPUT_DIR].post_strings[0].clone();
        // NName::NormalizeDirPathPrefix
        if !output_dir.is_empty() && !output_dir.ends_with('/') {
            output_dir.push('/');
        }
    }
    censor.add_paths_to_censor(CensorPathMode::RelatPath).map_err(|_| {
        G_STD_OUT.write_str("Incorrect wildcard in command line\n");
        MainError::ExitCode(exit_code::USER_ERROR)
    })?;
    let censor_head = censor.pairs.first().map(|p| p.head.clone()).unwrap_or_default();

    let codecs = sfx_codecs();
    let disable_percents = parser[key::DISABLE_PERCENTS].there_is;
    // ecs->Init(g_StdStream, &g_StdErr, g_StdStream, false)
    let base = ConsoleBase::new(Some(&G_STD_OUT), Some(&G_STD_ERR), Some(&G_STD_OUT), disable_percents);
    let ecs = ExtractCallbackConsole::new(&codecs, base, password.clone());

    if command == CommandType::List {
        let r = list::list_archive(&codecs, &arc_path, &censor_head, password, Some(&G_STD_ERR), &ecs);
        ecs.close_percents();
        let (num_errors, _num_warnings) = r.map_err(MainError::System)?;
        if num_errors > 0 {
            G_STD_OUT.write_str(&format!("\nErrors: {num_errors}"));
            return Ok(exit_code::FATAL_ERROR);
        }
        return Ok(0);
    }

    let eo = ExtractOptions {
        std_out_mode: false,
        yes_to_all,
        test_mode: command == CommandType::Test,
        path_mode: if command == CommandType::Extract { PathMode::NoPaths } else { PathMode::FullPaths },
        overwrite_mode: if yes_to_all { OverwriteMode::Overwrite } else { OverwriteMode::Ask },
        output_dir,
        password,
        ..Default::default()
    };
    let paths = vec![arc_path];
    let mut error_message = String::new();
    let mut result = extract_archives(&codecs, &paths, &paths, &censor_head, &eo, &ecs, &mut error_message).map(|_| ());
    ecs.close_percents();
    if !error_message.is_empty() {
        G_STD_OUT.write_str(&format!("\nError: {error_message}"));
        if result.is_ok() {
            result = Err(SzError::Other("E_FAIL".into()));
        }
    }
    let c = ecs.counters();
    if c.num_cant_open_arcs != 0 || c.num_arcs_with_error != 0 || c.num_file_errors != 0 || c.num_open_arc_errors != 0 {
        if c.num_cant_open_arcs != 0 {
            G_STD_OUT.write_str("\nCan't open as archive\n");
        }
        if c.num_arcs_with_error != 0 {
            G_STD_OUT.write_str("\nArchive Errors\n");
        }
        if c.num_file_errors != 0 {
            G_STD_OUT.write_str(&format!("\nSub items Errors: {}\n", c.num_file_errors));
        }
        if c.num_open_arc_errors != 0 {
            G_STD_OUT.write_str(&format!("\nOpen Errors: {}\n", c.num_open_arc_errors));
        }
        return Ok(exit_code::FATAL_ERROR);
    }
    result.map_err(MainError::System)?;
    Ok(0)
}

/// PrintError (MainAr.cpp).
fn print_error(message: &str) {
    G_STD_OUT.flush();
    G_STD_ERR.write_str(&format!("\n\n{message}\n"));
}

fn main() {
    let args: Vec<String> = std::env::args_os().map(|a| a.to_string_lossy().into_owned()).collect();
    let code = match main2(args) {
        Ok(c) => c,
        Err(MainError::ExitCode(c)) => c,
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
            G_STD_ERR.write_str(&format!("{}\n", sz_error_text(&e)));
            exit_code::FATAL_ERROR
        }
        Err(MainError::Message(m)) => {
            print_error("ERROR:");
            G_STD_ERR.write_str(&format!("{m}\n"));
            exit_code::FATAL_ERROR
        }
    };
    G_STD_OUT.flush();
    G_STD_ERR.flush();
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands() {
        assert!(parse_archive_command("X") == Some(CommandType::FullExtract));
        assert!(parse_archive_command("t") == Some(CommandType::Test));
        assert!(parse_archive_command("l") == Some(CommandType::List));
        assert!(parse_archive_command("e") == Some(CommandType::Extract));
        assert!(parse_archive_command("a").is_none());
        assert!(parse_archive_command("xx").is_none());
    }

    #[test]
    fn only_7z_registered() {
        let c = sfx_codecs();
        assert_eq!(c.formats.len(), 1);
        assert_eq!(c.formats[0].name, "7z");
    }
}
