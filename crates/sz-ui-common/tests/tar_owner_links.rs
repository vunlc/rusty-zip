//! `a -ttar` with `-snoi` / `-snon` / `-snh` / `-snl` on a tree with a hard link, a symbolic
//! link and a fifo: the archive must be byte-identical to the reference `7zz` (port of
//! UpdateCallback.cpp GetProperty / GetStream + TarHandlerOut.cpp / TarUpdate.cpp).
#![cfg(all(feature = "registry", unix))]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use sz_testutil::{reference_7zz, try_7zz};
use sz_ui_common::{Codecs, UpdateOptions, update};

/// Keeps opening `fifo` for writing (non-blocking) until stopped, so a reader blocked in
/// open() gets EOF instead of hanging.
struct FifoFeeder {
    stop: Arc<AtomicBool>,
    h: Option<std::thread::JoinHandle<()>>,
}

impl FifoFeeder {
    fn new(fifo: PathBuf) -> Self {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "macos")]
        const O_NONBLOCK: i32 = 0x0004;
        #[cfg(not(target_os = "macos"))]
        const O_NONBLOCK: i32 = 0o4000;
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        let h = std::thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                // ENXIO while nobody reads; succeeds (and closes at once) when a reader waits.
                let _ = fs::OpenOptions::new().write(true).custom_flags(O_NONBLOCK).open(&fifo);
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        });
        FifoFeeder { stop, h: Some(h) }
    }
}

impl Drop for FifoFeeder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.h.take() {
            let _ = h.join();
        }
    }
}

fn make_tree(root: &Path) -> PathBuf {
    let src = root.join("src");
    fs::create_dir_all(src.join("d")).unwrap();
    fs::write(src.join("a.txt"), b"hello world\n").unwrap();
    fs::write(src.join("b.txt"), b"x").unwrap();
    fs::hard_link(src.join("a.txt"), src.join("d/hard.txt")).unwrap();
    std::os::unix::fs::symlink("a.txt", src.join("link")).unwrap();
    let st = std::process::Command::new("mkfifo").arg(src.join("fifo")).status().unwrap();
    assert!(st.success());
    // fixed times so both archives see the same values
    for p in ["a.txt", "b.txt", "d/hard.txt", "fifo", "d", "."] {
        let _ = std::process::Command::new("touch").args(["-h", "-t", "202001020304.05"]).arg(src.join(p)).status();
    }
    let _ = std::process::Command::new("touch").args(["-h", "-t", "202001020304.05"]).arg(src.join("link")).status();
    src
}

const NAMES: &[&str] = &["a.txt", "b.txt", "d", "fifo", "link"];

#[test]
fn tar_owner_ids_names_hard_and_sym_links_match_7zz() {
    if reference_7zz().is_none() {
        eprintln!("reference 7zz not found; skipping");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let src = make_tree(tmp.path());
    let codecs = Codecs::load();
    let cases: &[&[&str]] = &[&[], &["-snoi"], &["-snon"], &["-snh"], &["-snl"], &["-snoi", "-snh"], &["-snoi", "-snon", "-snh", "-snl"]];
    for (k, sw) in cases.iter().enumerate() {
        let a7 = tmp.path().join(format!("7zz_{k}.tar"));
        let ar = tmp.path().join(format!("rzz_{k}.tar"));
        {
            let _feed = FifoFeeder::new(src.join("fifo"));
            let a7s = a7.to_string_lossy().into_owned();
            let mut args = vec!["a", "-ttar", "-bd", a7s.as_str()];
            args.extend_from_slice(sw);
            args.extend_from_slice(NAMES);
            let (ok, out) = try_7zz(&args, Some(&src));
            assert!(ok, "{sw:?}: {out}");
        }
        {
            let _feed = FifoFeeder::new(src.join("fifo"));
            let opts = UpdateOptions {
                store_owner_id: sw.contains(&"-snoi"),
                store_owner_name: sw.contains(&"-snon"),
                hard_links: sw.contains(&"-snh"),
                sym_links: sw.contains(&"-snl"),
                ..Default::default()
            };
            let files: Vec<PathBuf> = NAMES.iter().map(|n| src.join(n)).collect();
            update(&codecs, &ar.to_string_lossy(), &files, &opts, &sz_ui_common::SilentUi).unwrap();
        }
        let (b7, br) = (fs::read(&a7).unwrap(), fs::read(&ar).unwrap());
        assert!(b7 == br, "{sw:?}: tar differs from 7zz ({} vs {} bytes)", b7.len(), br.len());
        if sw.contains(&"-snh") {
            // the hard link is stored as a link ('1') to the first name
            assert!(br.windows(5).any(|w| w == b"a.txt"));
        }
    }
}
