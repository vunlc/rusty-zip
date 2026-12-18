//! Port of 7z2606-src/CPP/7zip/Compress/CopyCoder.cpp and CopyRegister.cpp.

use std::io::{BufRead, ErrorKind, Read, Write};
use sz_core::{CoderProgress, Decoder, Encoder, Result, SzError};

/// kBufSize
const BUF_SIZE: usize = 1 << 17;

/// CCopyCoder: the "Copy" method (id 0). Works as both decoder and encoder.
#[derive(Default)]
pub struct CopyCoder {
    total: u64,
}

impl CopyCoder {
    pub fn new() -> Self {
        CopyCoder { total: 0 }
    }
    /// Bytes copied by the last `decode`/`encode` (CCopyCoderBase::TotalSize).
    pub fn total_size(&self) -> u64 {
        self.total
    }
}

fn report(progress: Option<&dyn CoderProgress>, total: u64, last: &mut u64) -> Result<()> {
    if let Some(p) = progress {
        if total - *last >= 1 << 22 {
            *last = total;
            p.progress(total, total)?;
        }
    }
    Ok(())
}

impl Decoder for CopyCoder {
    fn decode(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        self.total = 0;
        let mut last = 0u64;
        loop {
            let want = match out_size {
                Some(s) => {
                    let rem = s - self.total;
                    if rem == 0 {
                        return Ok(());
                    }
                    rem.min(usize::MAX as u64) as usize
                }
                None => usize::MAX,
            };
            let buf = match input.fill_buf() {
                Ok(b) => b,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            if buf.is_empty() {
                return Ok(());
            }
            let n = buf.len().min(want);
            output.write_all(&buf[..n])?;
            input.consume(n);
            self.total += n as u64;
            report(progress, self.total, &mut last)?;
        }
    }
    fn in_processed(&self) -> Option<u64> {
        Some(self.total)
    }
}

impl Encoder for CopyCoder {
    fn encode(
        &mut self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        _in_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        self.total = 0;
        let mut last = 0u64;
        let mut buf = vec![0u8; BUF_SIZE];
        loop {
            let n = match input.read(&mut buf) {
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(SzError::from(e)),
            };
            if n == 0 {
                return Ok(());
            }
            output.write_all(&buf[..n])?;
            self.total += n as u64;
            report(progress, self.total, &mut last)?;
        }
    }
}
