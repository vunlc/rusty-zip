//! Port of 7z2606-src/CPP/7zip/Archive/Common/CoderMixer2.{h,cpp}: the bind info of a coder
//! graph (coders, bonds between coder streams, pack streams) and its validation, plus the
//! thread pipes that replace CMixerMT's CStreamBinder.
//!
//! The coders themselves are run by `decode.rs` / `encode.rs`: single-stream filters are
//! chained in-thread (FilterReader / FilterWriter, like CFilterCoder inside CMixerST), and every
//! other coder that is not driven by the calling thread runs in its own scoped thread connected
//! with bounded pipes (CMixerMT).

use crossbeam_channel::{Receiver, Sender, bounded};
use std::io::{self, Read, Write};
use sz_core::{Result, SzError};

/// NCoderMixer2::CBond. In decode orientation: `pack_index` is a coder in-stream index,
/// `unpack_index` a coder index. (Encoder: `pack_index` = out-stream, `unpack_index` = coder.)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MixerBond {
    pub pack_index: u32,
    pub unpack_index: u32,
}

/// NCoderMixer2::CBindInfo.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BindInfo {
    /// NumStreams of each coder.
    pub coders: Vec<u32>,
    pub bonds: Vec<MixerBond>,
    pub pack_streams: Vec<u32>,
    pub unpack_coder: usize,
    pub coder_to_stream: Vec<u32>,
    pub stream_to_coder: Vec<u32>,
}

impl BindInfo {
    pub fn num_bonds_and_pack_streams(&self) -> usize {
        self.bonds.len() + self.pack_streams.len()
    }
    pub fn find_bond_for_pack_stream(&self, s: u32) -> Option<usize> {
        self.bonds.iter().position(|b| b.pack_index == s)
    }
    pub fn find_bond_for_unpack_stream(&self, s: u32) -> Option<usize> {
        self.bonds.iter().position(|b| b.unpack_index == s)
    }
    pub fn find_stream_in_pack_streams(&self, s: u32) -> Option<usize> {
        self.pack_streams.iter().position(|&p| p == s)
    }
    pub fn is_stream_in_pack_streams(&self, s: u32) -> bool {
        self.find_stream_in_pack_streams(s).is_some()
    }
    pub fn stream_for_coder(&self, coder: usize) -> u32 {
        self.coders[..coder].iter().sum()
    }
    /// SetUnpackCoder.
    pub fn set_unpack_coder(&mut self) -> bool {
        let mut ok = false;
        for i in 0..self.coders.len() {
            if self.find_bond_for_unpack_stream(i as u32).is_none() {
                if ok {
                    return false;
                }
                self.unpack_coder = i;
                ok = true;
            }
        }
        ok
    }

    fn check_coder(&self, used: &mut [bool], coder: usize) -> bool {
        if coder >= used.len() || used[coder] {
            return false;
        }
        used[coder] = true;
        let start = self.coder_to_stream[coder];
        for i in 0..self.coders[coder] {
            let ind = start + i;
            if self.is_stream_in_pack_streams(ind) {
                continue;
            }
            let Some(b) = self.find_bond_for_pack_stream(ind) else { return false };
            if !self.check_coder(used, self.bonds[b].unpack_index as usize) {
                return false;
            }
        }
        true
    }

    /// CalcMapsAndCheck.
    pub fn calc_maps_and_check(&mut self) -> bool {
        self.coder_to_stream.clear();
        self.stream_to_coder.clear();
        if self.coders.is_empty() || self.coders.len() - 1 != self.bonds.len() {
            return false;
        }
        let mut num_streams = 0u32;
        for (i, &n) in self.coders.iter().enumerate() {
            self.coder_to_stream.push(num_streams);
            for _ in 0..n {
                self.stream_to_coder.push(i as u32);
            }
            num_streams += n;
        }
        if num_streams as usize != self.num_bonds_and_pack_streams() {
            return false;
        }
        let mut used = vec![false; self.coders.len()];
        if !self.check_coder(&mut used, self.unpack_coder) {
            return false;
        }
        used.iter().all(|&u| u)
    }
}

// ---------------------------------------------------------------------------------------------
// Pipes between coder threads (CStreamBinder).

const PIPE_CHUNK: usize = 1 << 18;
const PIPE_DEPTH: usize = 8;

pub type PipeItem = std::result::Result<Vec<u8>, SzError>;

/// Writing side of a pipe. Errors with `BrokenPipe` when the reader is gone
/// (k_My_HRESULT_WritingWasCut).
pub struct PipeWriter {
    tx: Option<Sender<PipeItem>>,
    buf: Vec<u8>,
    recycle: Receiver<Vec<u8>>,
    pub written: u64,
}

/// Reading side of a pipe.
pub struct PipeReader {
    rx: Receiver<PipeItem>,
    cur: Vec<u8>,
    pos: usize,
    recycle: Sender<Vec<u8>>,
    pub read: u64,
}

pub fn pipe() -> (PipeWriter, PipeReader) {
    let (tx, rx) = bounded(PIPE_DEPTH);
    let (rtx, rrx) = bounded(PIPE_DEPTH + 2);
    (
        PipeWriter { tx: Some(tx), buf: Vec::with_capacity(PIPE_CHUNK), recycle: rrx, written: 0 },
        PipeReader { rx, cur: Vec::new(), pos: 0, recycle: rtx, read: 0 },
    )
}

pub fn broken_pipe() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "pipe reader closed")
}

/// Whether an error means "the consumer stopped reading" (WritingWasCut).
pub fn is_cut(e: &SzError) -> bool {
    matches!(e, SzError::Io(io) if io.kind() == io::ErrorKind::BrokenPipe)
}

/// Recreates an equivalent error (SzError isn't Clone).
pub fn clone_err(e: &SzError) -> SzError {
    match e {
        SzError::Unsupported(s) => SzError::Unsupported(s.clone()),
        SzError::Data(s) => SzError::Data(s.clone()),
        SzError::Crc => SzError::Crc,
        SzError::WrongPassword => SzError::WrongPassword,
        SzError::UnexpectedEnd => SzError::UnexpectedEnd,
        SzError::NotArchive => SzError::NotArchive,
        SzError::Headers(s) => SzError::Headers(s.clone()),
        SzError::Aborted => SzError::Aborted,
        SzError::InvalidArg(s) => SzError::InvalidArg(s.clone()),
        SzError::OutOfMemory => SzError::OutOfMemory,
        SzError::Io(io) => SzError::Io(io::Error::new(io.kind(), io.to_string())),
        SzError::Other(s) => SzError::Other(s.clone()),
    }
}

impl PipeWriter {
    fn send_buf(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let next = self.recycle.try_recv().unwrap_or_else(|_| Vec::with_capacity(PIPE_CHUNK));
        let full = std::mem::replace(&mut self.buf, next);
        let Some(tx) = &self.tx else { return Err(broken_pipe()) };
        tx.send(Ok(full)).map_err(|_| broken_pipe())
    }

    /// Sends the buffered tail and closes the pipe.
    pub fn finish(&mut self) -> io::Result<()> {
        let r = self.send_buf();
        self.tx = None;
        r
    }

    /// Passes an error to the reader and closes the pipe.
    pub fn fail(&mut self, e: &SzError) {
        self.buf.clear();
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Err(clone_err(e)));
        }
    }
}

impl Write for PipeWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.tx.is_none() {
            return Err(broken_pipe());
        }
        let room = PIPE_CHUNK - self.buf.len();
        let n = data.len().min(room);
        self.buf.extend_from_slice(&data[..n]);
        self.written += n as u64;
        if self.buf.len() >= PIPE_CHUNK {
            self.send_buf()?;
        }
        Ok(n)
    }
    fn write_all(&mut self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let n = self.write(data)?;
            data = &data[n..];
        }
        Ok(())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for PipeReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.pos < self.cur.len() {
                let n = out.len().min(self.cur.len() - self.pos);
                out[..n].copy_from_slice(&self.cur[self.pos..self.pos + n]);
                self.pos += n;
                self.read += n as u64;
                return Ok(n);
            }
            match self.rx.recv() {
                Ok(Ok(v)) => {
                    let mut old = std::mem::replace(&mut self.cur, v);
                    self.pos = 0;
                    if old.capacity() >= PIPE_CHUNK {
                        old.clear();
                        let _ = self.recycle.try_send(old);
                    }
                }
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => return Ok(0),
            }
        }
    }
}

/// Picks the error to report from the coders' results like CMixerMT::Code:
/// E_ABORT, then E_OUTOFMEMORY, then "hard" errors, then data errors (S_FALSE). Cut writes
/// (BrokenPipe) are ignored.
pub fn combine_results(results: Vec<Result<()>>) -> Result<()> {
    let mut errs: Vec<SzError> = results.into_iter().filter_map(|r| r.err()).filter(|e| !is_cut(e)).collect();
    if errs.is_empty() {
        return Ok(());
    }
    let rank = |e: &SzError| -> u32 {
        match e {
            SzError::Aborted => 0,
            SzError::OutOfMemory => 1,
            SzError::Data(_) | SzError::Crc | SzError::UnexpectedEnd | SzError::Headers(_) => 3,
            _ => 2,
        }
    };
    let best = (0..errs.len()).min_by_key(|&i| rank(&errs[i])).unwrap();
    Err(errs.swap_remove(best))
}

/// `Box<dyn Filter>` adapter so it can be used with FilterReader / FilterWriter.
pub struct BoxFilter(pub Box<dyn sz_core::Filter>);

impl sz_core::Filter for BoxFilter {
    fn init(&mut self) -> Result<()> {
        self.0.init()
    }
    fn filter(&mut self, data: &mut [u8]) -> usize {
        self.0.filter(data)
    }
    fn set_decoder_props(&mut self, props: &[u8]) -> Result<()> {
        self.0.set_decoder_props(props)
    }
    fn set_props(&mut self, props: &sz_core::codec::CoderProps) -> Result<()> {
        self.0.set_props(props)
    }
    fn props(&self) -> Vec<u8> {
        self.0.props()
    }
    fn buffer_size(&self) -> usize {
        self.0.buffer_size()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_check() {
        // BCJ2 decode layout: coder0 = BCJ2 (4 in), coders 1..3 LZMA
        let mut bi = BindInfo {
            coders: vec![4, 1, 1, 1],
            bonds: vec![
                MixerBond { pack_index: 0, unpack_index: 1 },
                MixerBond { pack_index: 1, unpack_index: 2 },
                MixerBond { pack_index: 2, unpack_index: 3 },
            ],
            pack_streams: vec![4, 5, 6, 3],
            unpack_coder: 0,
            ..Default::default()
        };
        assert!(bi.calc_maps_and_check());
        bi.pack_streams.pop();
        assert!(!bi.calc_maps_and_check());
    }

    #[test]
    fn pipe_roundtrip() {
        let (mut w, mut r) = pipe();
        let t = std::thread::spawn(move || {
            for i in 0..1000u32 {
                w.write_all(&i.to_le_bytes().repeat(100)).unwrap();
            }
            w.finish().unwrap();
        });
        let mut v = Vec::new();
        r.read_to_end(&mut v).unwrap();
        t.join().unwrap();
        assert_eq!(v.len(), 1000 * 400);
    }
}
