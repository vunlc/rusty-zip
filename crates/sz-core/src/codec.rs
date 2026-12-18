//! Coder interfaces. Port of the ICompressCoder / ICompressFilter / ICompressSetCoderProperties
//! family from 7z2606-src/CPP/7zip/ICoder.h.

use crate::error::Result;
use crate::prop::PropValue;
use std::io::{BufRead, Read, Write};

/// Coder property ids (NCoderPropID::EEnum).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum CoderPropId {
    DefaultProp = 0,
    DictionarySize,
    UsedMemorySize,
    Order,
    BlockSize,
    PosStateBits,
    LitContextBits,
    LitPosBits,
    NumFastBytes,
    MatchFinder,
    MatchFinderCycles,
    NumPasses,
    Algorithm,
    NumThreads,
    EndMarker,
    Level,
    ReduceSize,
    ExpectedDataSize,
    BlockSize2,
    CheckSize,
    Filter,
    MemUse,
    Affinity,
    BranchOffset,
    HashBits,
    NumThreadGroups,
    ThreadGroup,
    AffinityInGroup,
}

pub type CoderProps = [(CoderPropId, PropValue)];

/// Progress sink for coders (ICompressProgressInfo). Return `Err(SzError::Aborted)` to stop.
pub trait CoderProgress: Sync {
    fn progress(&self, in_size: u64, out_size: u64) -> Result<()>;
}

/// Stream decoder (ICompressCoder used for decoding).
///
/// Input is a `BufRead` so the decoder can consume exactly the bytes that belong to the
/// compressed stream (formats like gzip read a trailer right after it).
pub trait Decoder: Send {
    /// Coder properties stored in the archive (ICompressSetDecoderProperties2).
    fn set_decoder_props(&mut self, _props: &[u8]) -> Result<()> {
        Ok(())
    }
    /// If `true`, the decoder must check that the stream ends exactly at `out_size`
    /// (ICompressSetFinishMode).
    fn set_finish_mode(&mut self, _finish: bool) {}
    /// Decodes. `out_size`, if known, is the exact unpacked size.
    fn decode(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()>;
    /// Compressed bytes consumed by the last `decode` (ICompressGetInStreamProcessedSize).
    fn in_processed(&self) -> Option<u64> {
        None
    }
}

/// Stream encoder.
pub trait Encoder: Send {
    /// ICompressSetCoderProperties.
    fn set_props(&mut self, _props: &CoderProps) -> Result<()> {
        Ok(())
    }
    /// ICompressWriteCoderProperties: properties to store in the archive header.
    fn props(&self) -> Vec<u8> {
        Vec::new()
    }
    fn encode(
        &mut self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        in_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()>;
}

/// In-place filter (ICompressFilter): BCJ, ARM64, Delta, AES, ZipCrypto...
///
/// `filter` processes a prefix of `data` and returns how many bytes are finished; the
/// caller keeps the unprocessed tail for the next call (like 7-Zip's CFilterCoder). When no more
/// input will come, the caller passes the tail one last time and treats it as finished whatever
/// is returned.
pub trait Filter: Send {
    fn init(&mut self) -> Result<()> {
        Ok(())
    }
    fn filter(&mut self, data: &mut [u8]) -> usize;
    fn set_decoder_props(&mut self, _props: &[u8]) -> Result<()> {
        Ok(())
    }
    fn set_props(&mut self, _props: &CoderProps) -> Result<()> {
        Ok(())
    }
    fn props(&self) -> Vec<u8> {
        Vec::new()
    }
    /// Suggested buffer size for CFilterCoder-style drivers.
    fn buffer_size(&self) -> usize {
        1 << 17
    }
}

/// Crypto filters additionally take a password (ICryptoSetPassword) and may read a header
/// (salt, verifier) from the stream before data.
pub trait CryptoFilter: Filter {
    fn set_password(&mut self, password: &[u8]);
}

/// Hash function (IHasher).
pub trait Hasher: Send {
    fn update(&mut self, data: &[u8]);
    fn finalize(&mut self) -> Vec<u8>;
    fn reset(&mut self);
    fn digest_size(&self) -> usize;
}

/// CFilterCoder ports (7z2606-src/CPP/7zip/Common/FilterCoder.cpp). A filter may leave an
/// unprocessed tail (AES: whole blocks only); the tail is re-filtered with following data, and at
/// the end of the stream the rest gets one more `filter` call (AES-CTR partial block; CBC encoder
/// zero-pads when `filter` returns more than the data size).
const FILTER_BUF_SIZE: usize = 1 << 17;

/// CFilterCoder in decoding mode (ISequentialInStream::Read).
pub struct FilterReader<R: Read, F: Filter> {
    inner: R,
    filter: F,
    buf: Box<[u8]>,
    buf_pos: usize,
    conv_pos: usize,
    conv_size: usize,
}

impl<R: Read, F: Filter> FilterReader<R, F> {
    pub fn new(inner: R, filter: F) -> Self {
        FilterReader { inner, filter, buf: vec![0u8; FILTER_BUF_SIZE].into_boxed_slice(), buf_pos: 0, conv_pos: 0, conv_size: 0 }
    }
    pub fn into_inner(self) -> (R, F) {
        (self.inner, self.filter)
    }
    pub fn filter_mut(&mut self) -> &mut F {
        &mut self.filter
    }
}

impl<R: Read, F: Filter> Read for FilterReader<R, F> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.conv_size != 0 {
                let size = out.len().min(self.conv_size);
                out[..size].copy_from_slice(&self.buf[self.conv_pos..self.conv_pos + size]);
                self.conv_pos += size;
                self.conv_size -= size;
                return Ok(size);
            }
            if self.conv_pos != 0 {
                self.buf.copy_within(self.conv_pos..self.buf_pos, 0);
                self.buf_pos -= self.conv_pos;
                self.conv_pos = 0;
            }
            // ReadStream: fill the buffer as far as possible
            while self.buf_pos < self.buf.len() {
                match self.inner.read(&mut self.buf[self.buf_pos..]) {
                    Ok(0) => break,
                    Ok(n) => self.buf_pos += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
            let buf_pos = self.buf_pos;
            let conv = self.filter.filter(&mut self.buf[..buf_pos]);
            self.conv_size = conv;
            if conv == 0 {
                if buf_pos == 0 {
                    return Ok(0);
                }
                // BCJ: the tail stays unconverted
                self.conv_size = buf_pos;
                continue;
            }
            if conv > buf_pos {
                // AES decoder: partial block at the end of the stream (S_FALSE)
                self.conv_size = 0;
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "filter: incomplete block"));
            }
        }
    }
}

/// CFilterCoder in encoding mode (ISequentialOutStream::Write + OutStreamFinish).
pub struct FilterWriter<W: Write, F: Filter> {
    inner: W,
    filter: F,
    buf: Box<[u8]>,
    buf_pos: usize,
    conv_pos: usize,
    conv_size: usize,
}

impl<W: Write, F: Filter> FilterWriter<W, F> {
    pub fn new(inner: W, filter: F) -> Self {
        FilterWriter { inner, filter, buf: vec![0u8; FILTER_BUF_SIZE].into_boxed_slice(), buf_pos: 0, conv_pos: 0, conv_size: 0 }
    }

    pub fn get_mut(&mut self) -> &mut W {
        &mut self.inner
    }
    pub fn filter_mut(&mut self) -> &mut F {
        &mut self.filter
    }

    fn flush2(&mut self) -> std::io::Result<()> {
        if self.conv_size != 0 {
            self.inner.write_all(&self.buf[self.conv_pos..self.conv_pos + self.conv_size])?;
            self.conv_pos += self.conv_size;
            self.conv_size = 0;
        }
        if self.conv_pos != 0 {
            self.buf.copy_within(self.conv_pos..self.buf_pos, 0);
            self.buf_pos -= self.conv_pos;
            self.conv_pos = 0;
        }
        Ok(())
    }

    /// OutStreamFinish: filters and writes the remaining bytes. Returns the inner writer.
    pub fn finish(mut self) -> std::io::Result<W> {
        loop {
            self.flush2()?;
            if self.buf_pos == 0 {
                break;
            }
            let mut buf_pos = self.buf_pos;
            let conv = self.filter.filter(&mut self.buf[..buf_pos]);
            self.conv_size = conv;
            if conv == 0 {
                self.conv_size = buf_pos;
            } else if conv > buf_pos {
                // AES (CBC) encoder: pad the last block with zeros
                if conv > self.buf.len() {
                    return Err(std::io::Error::other("filter: block too large"));
                }
                self.buf[buf_pos..conv].fill(0);
                buf_pos = conv;
                self.buf_pos = buf_pos;
                self.conv_size = self.filter.filter(&mut self.buf[..conv]);
                if self.conv_size != buf_pos {
                    return Err(std::io::Error::other("filter error"));
                }
            }
        }
        self.inner.flush()?;
        Ok(self.inner)
    }
}

impl<W: Write, F: Filter> Write for FilterWriter<W, F> {
    fn write(&mut self, mut data: &[u8]) -> std::io::Result<usize> {
        let total = data.len();
        while !data.is_empty() {
            self.flush2()?;
            if self.buf_pos != self.buf.len() {
                let num = data.len().min(self.buf.len() - self.buf_pos);
                self.buf[self.buf_pos..self.buf_pos + num].copy_from_slice(&data[..num]);
                data = &data[num..];
                self.buf_pos += num;
                if self.buf_pos != self.buf.len() {
                    continue;
                }
            }
            let bp = self.buf_pos;
            self.conv_size = self.filter.filter(&mut self.buf[..bp]);
            if self.conv_size == 0 {
                break;
            }
            if self.conv_size > bp {
                self.conv_size = 0;
                return Err(std::io::Error::other("filter error"));
            }
        }
        Ok(total - data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        // data stays buffered until finish (the filter may need whole blocks)
        self.inner.flush()
    }
}

/// Simple helper so callers can decode a whole in-memory buffer.
pub fn decode_to_vec(dec: &mut dyn Decoder, input: &[u8], out_size: Option<u64>) -> Result<Vec<u8>> {
    let mut inp = input;
    let mut out = Vec::new();
    dec.decode(&mut inp, &mut out, out_size, None)?;
    Ok(out)
}

pub fn encode_to_vec(enc: &mut dyn Encoder, input: &[u8]) -> Result<Vec<u8>> {
    let mut inp = input;
    let mut out = Vec::new();
    enc.encode(&mut inp, &mut out, Some(input.len() as u64), None)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    /// Processes whole 4-byte blocks, but everything when given < 4 bytes (like AES-CTR at the end).
    struct Blocks4(u8);
    impl Filter for Blocks4 {
        fn filter(&mut self, data: &mut [u8]) -> usize {
            let n = if data.len() < 4 { data.len() } else { data.len() & !3 };
            for b in &mut data[..n] {
                *b ^= self.0;
                self.0 = self.0.wrapping_add(1);
            }
            n
        }
    }

    #[test]
    fn tail_is_filtered() {
        let data: Vec<u8> = (0..300_007u32).map(|i| (i * 7) as u8).collect();
        let mut w = FilterWriter::new(Vec::new(), Blocks4(3));
        for c in data.chunks(1000) {
            w.write_all(c).unwrap();
        }
        let enc = w.finish().unwrap();
        let expect: Vec<u8> = data.iter().enumerate().map(|(i, &b)| b ^ (3u8.wrapping_add(i as u8))).collect();
        assert!(enc == expect);
        let mut r = FilterReader::new(&enc[..], Blocks4(3));
        let mut dec = Vec::new();
        r.read_to_end(&mut dec).unwrap();
        assert!(dec == data);
    }
}
