//! Open-time progress: `item_stream_with` reports the bytes it decodes and stops on a break
//! (nested .tar.gz), and handlers pass file counts and byte counts separately to
//! `open_set_total` / `open_set_completed` as their C++ Open passes numFiles / numBytes (zip).

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use sz_core::stream::MemInStream;
use sz_core::{InArchive, InStreamRef, NoOpenCallback, OpenCallback, Progress, Result, SzError};
use sz_formats::gz::GzHandler;
use sz_formats::zip::handler::ZipHandler;

/// Records the open progress calls; returns `Aborted` from `open_set_completed` once
/// `cancel_at` progress calls were made.
#[derive(Default)]
struct RecCb {
    cancel_at: Option<u64>,
    completed_calls: AtomicU64,
    totals: Mutex<Vec<(Option<u64>, Option<u64>)>>,
    completed: Mutex<Vec<(Option<u64>, Option<u64>)>>,
}

impl Progress for RecCb {
    fn set_total(&self, _total: u64) {
        panic!("open progress must go through open_set_total");
    }
    fn set_completed(&self, _completed: u64) -> Result<()> {
        panic!("open progress must go through open_set_completed");
    }
}

impl OpenCallback for RecCb {
    fn open_set_total(&self, files: Option<u64>, bytes: Option<u64>) {
        self.totals.lock().unwrap().push((files, bytes));
    }
    fn open_set_completed(&self, files: Option<u64>, bytes: Option<u64>) -> Result<()> {
        self.completed.lock().unwrap().push((files, bytes));
        let n = self.completed_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if self.cancel_at.is_some_and(|c| n >= c) {
            return Err(SzError::Aborted);
        }
        Ok(())
    }
}

/// Temp files of `SpillBuffer` (gz::stream_common) created by this process.
fn spill_files() -> Vec<String> {
    let prefix = format!("rustyzip-{}-", std::process::id());
    std::fs::read_dir(std::env::temp_dir())
        .map(|d| {
            d.filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with(&prefix) && n.ends_with(".tmp"))
                .collect()
        })
        .unwrap_or_default()
}

const TAR_FILE_SIZE: usize = 120 << 20;

/// A .tar.gz of one 120 MiB file, deflate "stored" blocks (so the .gz itself is > 100 MB).
fn big_tar_gz() -> (Vec<u8>, u64) {
    let mut tar = vec![0u8; 512];
    tar[..7].copy_from_slice(b"big.bin");
    tar[100..107].copy_from_slice(b"0000644");
    tar[108..115].copy_from_slice(b"0000000");
    tar[116..123].copy_from_slice(b"0000000");
    tar[124..135].copy_from_slice(format!("{TAR_FILE_SIZE:011o}").as_bytes());
    tar[136..147].copy_from_slice(b"00000000000");
    tar[156] = b'0';
    tar[257..263].copy_from_slice(b"ustar\0");
    tar[263..265].copy_from_slice(b"00");
    tar[148..156].copy_from_slice(b"        ");
    let sum: u32 = tar.iter().map(|&b| b as u32).sum();
    tar[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    tar.extend((0..TAR_FILE_SIZE).map(|i| (i as u32).wrapping_mul(2_654_435_761).to_le_bytes()[3]));
    tar.resize(tar.len() + 1024, 0);

    let mut gz = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
    gz.reserve(tar.len() + tar.len() / 65535 * 5 + 64);
    let mut chunks = tar.chunks(65535).peekable();
    while let Some(c) = chunks.next() {
        gz.push(chunks.peek().is_none() as u8);
        gz.extend_from_slice(&(c.len() as u16).to_le_bytes());
        gz.extend_from_slice(&(!(c.len() as u16)).to_le_bytes());
        gz.extend_from_slice(c);
    }
    let mut crc = sz_hash::Crc32::new();
    crc.update(&tar);
    gz.extend_from_slice(&crc.digest().to_le_bytes());
    gz.extend_from_slice(&(tar.len() as u32).to_le_bytes());
    (gz, tar.len() as u64)
}

fn open_gz(data: Vec<u8>) -> Box<dyn InArchive> {
    let mut h: Box<dyn InArchive> = Box::new(GzHandler::new());
    let s: InStreamRef = Arc::new(MemInStream::new(data));
    h.open(s, None, &NoOpenCallback).unwrap();
    h
}

#[test]
fn tar_gz_item_stream_with_progress_and_cancel() {
    let (gz, tar_size) = big_tar_gz();
    assert!(gz.len() > 100 << 20);
    let before = spill_files();

    // Cancel at the first progress call: stops after the first chunk.
    let mut h = open_gz(gz.clone());
    let cb = RecCb { cancel_at: Some(1), ..Default::default() };
    let t = Instant::now();
    let r = h.item_stream_with(0, &cb);
    let elapsed = t.elapsed();
    assert!(matches!(r, Err(SzError::Aborted)), "{:?}", r.map(|s| s.is_some()));
    assert!(elapsed < Duration::from_secs(2), "cancel took {elapsed:?}");
    assert_eq!(cb.completed_calls.load(Ordering::SeqCst), 1);
    let c = cb.completed.lock().unwrap().clone();
    // the unpacked size is unknown before decoding: packed position against the packed size
    assert_eq!(*cb.totals.lock().unwrap(), vec![(None, Some(gz.len() as u64))]);
    assert!(c[0].0.is_none() && c[0].1.unwrap() < 4 << 20, "{c:?}");
    drop(h);

    // Cancel after the data moved to a temp file (> 64 MiB): no temp file is left.
    let mut h = open_gz(gz.clone());
    let cb = RecCb { cancel_at: Some(80), ..Default::default() };
    let r = h.item_stream_with(0, &cb);
    assert!(matches!(r, Err(SzError::Aborted)));
    drop(h);
    let after: Vec<String> = spill_files().into_iter().filter(|f| !before.contains(f)).collect();
    assert!(after.is_empty(), "temp files left: {after:?}");

    // Without a break: the whole tar, progress increasing up to the packed size. Afterwards
    // the unpacked size is known and is what a second call reports.
    let mut h = open_gz(gz.clone());
    let cb = RecCb::default();
    let s = h.item_stream_with(0, &cb).unwrap().unwrap();
    assert_eq!(s.size().unwrap(), tar_size);
    let c = cb.completed.lock().unwrap().clone();
    assert!(c.len() > 100, "{}", c.len());
    assert!(c.windows(2).all(|w| w[0].1 <= w[1].1));
    assert_eq!(c.last().unwrap(), &(None, Some(gz.len() as u64)));
    let mut head = [0u8; 7];
    s.read_exact_at(0, &mut head).unwrap();
    assert_eq!(&head, b"big.bin");
    drop(s);
    let cb = RecCb::default();
    let s = h.item_stream_with(0, &cb).unwrap().unwrap();
    assert_eq!(s.size().unwrap(), tar_size);
    assert_eq!(*cb.totals.lock().unwrap(), vec![(None, Some(tar_size))]);
    assert_eq!(cb.completed.lock().unwrap().last().unwrap(), &(None, Some(tar_size)));
}

/// A stored zip of `n` empty files.
fn zip_of_empty_files(n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for i in 0..n {
        let name = format!("d/f{i:05}.txt");
        let offset = out.len() as u32;
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0x21, 0]);
        out.extend_from_slice(&[0; 12]); // crc, sizes
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(name.as_bytes());

        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0x21, 0]);
        cd.extend_from_slice(&[0; 12]);
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&[0; 12]); // extra, comment, disk, attrs
        cd.extend_from_slice(&offset.to_le_bytes());
        cd.extend_from_slice(name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    out.extend_from_slice(&cd);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&(n as u16).to_le_bytes());
    out.extend_from_slice(&(n as u16).to_le_bytes());
    out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out
}

#[test]
fn zip_open_reports_files_and_bytes_separately() {
    let n = 10_000;
    let data = zip_of_empty_files(n);
    let mut h = ZipHandler::new();
    let cb = RecCb::default();
    h.open(Arc::new(MemInStream::new(data)), None, &cb).unwrap();
    assert_eq!(h.num_items(), n as u32);
    // ReadCd: SetTotal(&cdInfo.NumEntries, NULL) for a single volume
    assert_eq!(cb.totals.lock().unwrap().first(), Some(&(Some(n as u64), None)));
    // SetCompleted(&numFiles, &_cnt) every 0x1000 central directory items
    let c = cb.completed.lock().unwrap().clone();
    let files: Vec<u64> = c.iter().filter_map(|x| x.0).collect();
    assert_eq!(files, vec![0x1000, 0x2000], "{c:?}");
    for (f, b) in &c {
        let (f, b) = (f.unwrap(), b.unwrap());
        // _cnt: central directory bytes read so far (46 + 12-byte name per item)
        assert_eq!(b, f * 58, "files {f} bytes {b}");
    }
}

/// 7z: an item of a solid LZMA folder is decoded from the folder start; the progress counts
/// all decoded folder bytes (`offset + size`) and a break stops the decoder.
#[test]
fn sevenz_item_stream_with_progress_and_cancel() {
    let Some(z) = sz_testutil::reference_7zz() else { return };
    let t = tempfile::tempdir().unwrap();
    let a = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 3 << 20, 1);
    let b = sz_testutil::gen_data(sz_testutil::DataKind::Mixed, 3 << 20, 2);
    std::fs::write(t.path().join("a.bin"), &a).unwrap();
    std::fs::write(t.path().join("b.bin"), &b).unwrap();
    let st = std::process::Command::new(z)
        .current_dir(t.path())
        .args(["a", "-t7z", "-mx1", "-ms=on", "-mmt=1", "s.7z", "a.bin", "b.bin"])
        .output()
        .unwrap();
    assert!(st.status.success());
    let data = std::fs::read(t.path().join("s.7z")).unwrap();
    let open = || {
        let mut h: Box<dyn InArchive> = Box::new(sz_formats::sevenz::SevenZHandler::new());
        h.open(Arc::new(MemInStream::new(data.clone())), None, &NoOpenCallback).unwrap();
        h
    };
    let mut h = open();
    let bi = (0..h.num_items())
        .find(|&i| h.item_property(i, sz_core::PropId::Path).unwrap() == sz_core::PropValue::Str("b.bin".into()))
        .unwrap();
    let ai = 1 - bi;
    let first = if ai < bi { a.len() as u64 } else { 0 };

    let cb = RecCb::default();
    let s = h.item_stream_with(bi, &cb).unwrap().unwrap();
    let mut got = vec![0u8; b.len()];
    s.read_exact_at(0, &mut got).unwrap();
    assert!(got == b);
    let total = first + b.len() as u64;
    assert_eq!(*cb.totals.lock().unwrap(), vec![(None, Some(total))]);
    let c = cb.completed.lock().unwrap().clone();
    assert!(c.len() >= 4, "{c:?}");
    assert_eq!(c.last().unwrap(), &(None, Some(total)));

    let mut h = open();
    let cb = RecCb { cancel_at: Some(1), ..Default::default() };
    assert!(matches!(h.item_stream_with(bi, &cb), Err(SzError::Aborted)));
    assert_eq!(cb.completed_calls.load(Ordering::SeqCst), 1);
}
