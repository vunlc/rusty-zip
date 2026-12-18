//! Port of 7z2606-src/CPP/7zip/Common/InOutTempBuffer.{h,cpp} (USE_InOutTempBuffer_FILE):
//! data kept in 1 MiB memory blocks up to `K_NUM_BUFS_MAX` blocks (4 GiB on 64-bit, 16 MiB on
//! 32-bit), then appended to a temporary file ("7zt*", mode 0600) whose CRC is checked when
//! the data is copied back. Used by the 7z encoder for the extra pack streams of a folder
//! (BCJ2 CALL / JUMP / RC streams), which are written after the main pack stream.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use sz_hash::Crc32;

/// kBufSize.
const K_BUF_SIZE: usize = 1 << 20;
/// kNumBufsMax: `1 << (sizeof(size_t) * 2 - 4)`.
const K_NUM_BUFS_MAX: usize = 1 << (std::mem::size_of::<usize>() * 2 - 4);
/// kTempFilePrefixString.
const K_TEMP_FILE_PREFIX: &str = "7zt";

/// CTempFile + COutFile: a file in the temp folder, removed on drop.
struct TempFile {
    file: File,
    path: PathBuf,
}

impl TempFile {
    /// CTempFile::CreateRandomInTempFolder.
    fn create_random_in_temp_folder() -> io::Result<TempFile> {
        let dir = std::env::temp_dir();
        let mut seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0)
            ^ ((std::process::id() as u64) << 32);
        for _ in 0..100 {
            // xorshift for the random part of the name (CTempFile uses GetTickCount/random)
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let path = dir.join(format!("{K_TEMP_FILE_PREFIX}{:08X}.tmp", seed as u32));
            let mut o = OpenOptions::new();
            o.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                // _outFile.mode_for_Create = 0600: only the owner can access the file
                o.mode(0o600);
            }
            match o.open(&path) {
                Ok(file) => return Ok(TempFile { file, path }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::other("can't create temp file"))
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        // _tempFile.Remove()
        let _ = std::fs::remove_file(&self.path);
    }
}

/// CInOutTempBuffer.
pub struct InOutTempBuffer {
    size: u64,
    bufs: Vec<Option<Box<[u8]>>>,
    num_filled: usize,
    temp_file: Option<TempFile>,
    use_mem_only: bool,
    crc: Crc32,
}

impl Default for InOutTempBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl InOutTempBuffer {
    pub fn new() -> Self {
        InOutTempBuffer { size: 0, bufs: Vec::new(), num_filled: 0, temp_file: None, use_mem_only: false, crc: Crc32::new() }
    }

    /// GetDataSize.
    pub fn data_size(&self) -> u64 {
        self.size
    }

    fn get_buf(&mut self, index: usize) -> &mut [u8] {
        if index >= self.bufs.len() {
            let num = if self.bufs.is_empty() { 16 } else { self.bufs.len() * 2 };
            self.bufs.resize_with(num, || None);
        }
        self.bufs[index].get_or_insert_with(|| vec![0u8; K_BUF_SIZE].into_boxed_slice())
    }

    /// Write_HRESULT. (Allocation failure aborts in Rust, so the "try the temp file after an
    /// allocation error" path of the original reduces to the kNumBufsMax limit.)
    pub fn write_data(&mut self, mut data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if self.temp_file.is_none() {
            loop {
                let index = (self.size / K_BUF_SIZE as u64) as usize;
                if index >= K_NUM_BUFS_MAX && !self.use_mem_only {
                    break;
                }
                let offset = (self.size as usize) & (K_BUF_SIZE - 1);
                let cur = (K_BUF_SIZE - offset).min(data.len());
                self.get_buf(index)[offset..offset + cur].copy_from_slice(&data[..cur]);
                self.size += cur as u64;
                if index >= self.num_filled {
                    self.num_filled = index + 1;
                }
                data = &data[cur..];
                if data.is_empty() {
                    return Ok(());
                }
            }
            match TempFile::create_random_in_temp_folder() {
                Ok(t) => self.temp_file = Some(t),
                Err(_) => {
                    self.use_mem_only = true;
                    return self.write_data(data);
                }
            }
        }
        let t = self.temp_file.as_mut().ok_or_else(|| io::Error::other("temp file"))?;
        t.file.write_all(data)?;
        self.crc.update(data);
        self.size += data.len() as u64;
        Ok(())
    }

    /// WriteToStream: copies the data to `stream` and frees it.
    pub fn write_to_stream(&mut self, stream: &mut dyn Write) -> io::Result<()> {
        let fail = || io::Error::other("CInOutTempBuffer: E_FAIL");
        let mut rem = self.size;
        let num_filled = self.num_filled;
        self.num_filled = 0;
        let have_file = self.temp_file.is_some();
        for (i, slot) in self.bufs.iter_mut().enumerate().take(num_filled) {
            if rem == 0 {
                return Err(fail());
            }
            let cur = (K_BUF_SIZE as u64).min(rem) as usize;
            let buf = slot.as_deref().ok_or_else(fail)?;
            stream.write_all(&buf[..cur])?;
            rem -= cur as u64;
            // _bufs[0] is used later for reading the temp file
            if i != 0 || !have_file {
                *slot = None;
            }
        }
        let Some(mut t) = self.temp_file.take() else {
            return if rem == 0 { Ok(()) } else { Err(fail()) };
        };
        if rem == 0 {
            return Err(fail());
        }
        t.file.flush()?;
        t.file.seek(SeekFrom::Start(0))?;
        let mut crc = Crc32::new();
        let mut buf = self.bufs.first_mut().and_then(Option::take).unwrap_or_else(|| vec![0u8; K_BUF_SIZE].into_boxed_slice());
        let r = (|| -> io::Result<()> {
            loop {
                let mut processed = 0;
                while processed < buf.len() {
                    match t.file.read(&mut buf[processed..]) {
                        Ok(0) => break,
                        Ok(n) => processed += n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) => return Err(e),
                    }
                }
                if processed == 0 {
                    return if crc.digest() == self.crc.digest() { Ok(()) } else { Err(fail()) };
                }
                let n = (processed as u64).min(rem) as usize;
                stream.write_all(&buf[..n])?;
                crc.update(&buf[..n]);
                rem -= n as u64;
                if n != processed {
                    return Err(fail());
                }
            }
        })();
        // _tempFile.Remove()
        std::fs::remove_file(&t.path).ok();
        r?;
        if rem == 0 { Ok(()) } else { Err(fail()) }
    }
}

impl Write for InOutTempBuffer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.write_data(data)?;
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_blocks() {
        let mut t = InOutTempBuffer::new();
        let data: Vec<u8> = (0..3 * K_BUF_SIZE + 123).map(|i| (i * 7 + i / 4096) as u8).collect();
        for c in data.chunks(100_000) {
            t.write_all(c).unwrap();
        }
        assert_eq!(t.data_size(), data.len() as u64);
        assert!(t.temp_file.is_none());
        let mut out = Vec::new();
        t.write_to_stream(&mut out).unwrap();
        assert!(out == data);
    }

    #[test]
    fn temp_file_part() {
        // Force the file path after one whole memory block (as when kNumBufsMax is reached).
        let mut t = InOutTempBuffer::new();
        t.write_all(&vec![1u8; K_BUF_SIZE]).unwrap();
        t.temp_file = Some(TempFile::create_random_in_temp_folder().unwrap());
        let path = t.temp_file.as_ref().unwrap().path.clone();
        let tail: Vec<u8> = (0..2 * K_BUF_SIZE + 5).map(|i| (i % 251) as u8).collect();
        t.write_all(&tail).unwrap();
        assert!(std::fs::metadata(&path).unwrap().len() == tail.len() as u64);
        let mut out = Vec::new();
        t.write_to_stream(&mut out).unwrap();
        assert_eq!(out.len(), K_BUF_SIZE + tail.len());
        assert!(out[..K_BUF_SIZE].iter().all(|&b| b == 1) && out[K_BUF_SIZE..] == tail[..]);
        assert!(!path.exists(), "temp file removed");
    }
}
