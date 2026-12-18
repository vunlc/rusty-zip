//! Port of 7z2606-src/CPP/7zip/Compress/ZstdDecoder.cpp, ZstdDecoder.h (`NCompress::NZstd::CDecoder`).
//!
//! Input handling: the original reads its own 512 KiB input buffer; here the `BufRead` buffer
//! returned by `fill_buf` plays that role (blocks fully contained in it are decoded in place,
//! others are gathered in the decoder's temp buffer). Bytes are `consume`d as the decoder
//! processes them. If garbage (< 4 bytes or a non-signature) follows the last frame, those bytes
//! were consumed but are excluded from [`ZstdDecoder::in_processed`] (`ResInfo.extraSize`).

use std::io::{BufRead, Write};

use sz_core::{CoderProgress, Decoder, Result, SzError};

use crate::zstd_dec::{DecState, ZstdDec, ZstdDecInfo, ZstdError, ZstdResInfo, ZstdStatus};

const ZSTD_BLOCK_SIZE_MAX: usize = 1 << 17;

/// Zstandard stream decoder (`NCompress::NZstd::CDecoder`): multi-frame, skippable frames,
/// optional XXH64 content checksum verification.
pub struct ZstdDecoder {
    out_step_mask: usize,
    dec: Option<Box<ZstdDec>>,
    in_processed: u64,
    state: DecState,
    /// `FinishMode` (ICompressSetFinishMode): stream must end exactly (frames finished, sizes match).
    pub finish_mode: bool,
    /// `DisableHash`: skip XXH64 verification (faster).
    pub disable_hash: bool,
    res_info: ZstdResInfo,
    written: u64,
}

impl Default for ZstdDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl ZstdDecoder {
    pub fn new() -> Self {
        ZstdDecoder {
            out_step_mask: ZSTD_BLOCK_SIZE_MAX - 1,
            dec: None,
            in_processed: 0,
            state: DecState::default(),
            finish_mode: false,
            disable_hash: false,
            res_info: ZstdResInfo::default(),
            written: 0,
        }
    }

    /// `SetOutBufSize`: preferred write chunk (rounded down to a power of two).
    pub fn set_out_buf_size(&mut self, size: u32) {
        let mut size = size >> 1;
        size |= size >> 1;
        size |= size >> 2;
        size |= size >> 4;
        size |= size >> 8;
        size |= size >> 16;
        self.out_step_mask = size as usize;
    }

    pub fn set_disable_hash(&mut self, disable: bool) {
        self.disable_hash = disable;
    }

    /// Statistics of the last `decode` call (`_state.info`): frames, blocks, checksum, window...
    pub fn info(&self) -> &ZstdDecInfo {
        &self.state.info
    }

    /// `ResInfo` of the last `decode` call.
    pub fn res_info(&self) -> &ZstdResInfo {
        &self.res_info
    }

    /// Compressed bytes that belong to the zstd frames (`_inProcessed`).
    pub fn in_processed_size(&self) -> u64 {
        self.in_processed
    }

    /// Decoded bytes over all frames (`_state.outProcessed`).
    pub fn out_processed(&self) -> u64 {
        self.state.out_processed
    }

    /// Bytes written to the output by the last `decode`.
    pub fn written_size(&self) -> u64 {
        self.written
    }

    /// `Prepare`
    fn prepare(&mut self, out_size: Option<u64>) {
        self.in_processed = 0;
        self.state = DecState::default();
        self.res_info = ZstdResInfo::default();
        self.state.disable_hash = self.disable_hash;
        if let Some(s) = out_size {
            self.state.out_size_defined = true;
            self.state.out_size = s;
        }
        let dec = self.dec.get_or_insert_with(|| Box::new(ZstdDec::new()));
        dec.init();
    }
}

fn map_error(e: ZstdError) -> SzError {
    match e {
        ZstdError::Data => SzError::Data(String::new()),
        ZstdError::Crc => SzError::Crc,
        ZstdError::InputEof => SzError::UnexpectedEnd,
        ZstdError::NoArchive => SzError::NotArchive,
        ZstdError::Unsupported => SzError::Unsupported("zstd: dictionary or window > 2 GiB".into()),
        ZstdError::Mem => SzError::OutOfMemory,
        ZstdError::Fail => SzError::Other("zstd decoder internal failure".into()),
    }
}

impl Decoder for ZstdDecoder {
    fn set_finish_mode(&mut self, finish: bool) {
        self.finish_mode = finish;
    }

    fn decode(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        self.prepare(out_size);
        let mut dec = self.dec.take().unwrap();
        let r = self.code(&mut dec, input, output, out_size, progress);
        self.dec = Some(dec);
        r
    }

    fn in_processed(&self) -> Option<u64> {
        Some(self.in_processed)
    }
}

impl ZstdDecoder {
    /// `CDecoder::Code`
    fn code(
        &mut self,
        dec: &mut ZstdDec,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        let mut in_prev = 0u64;
        let mut out_prev = 0u64;
        let mut written: u64 = 0;
        let mut read_finished = false;
        let mut sres: std::result::Result<(), ZstdError>;
        let state = &mut self.state;

        'outer: loop {
            let buf: &[u8] = if read_finished {
                &[]
            } else {
                let b = loop {
                    match input.fill_buf() {
                        Ok(b) => break b,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e.into()),
                    }
                };
                if b.is_empty() {
                    read_finished = true;
                }
                b
            };
            state.in_pos = 0;
            loop {
                let in_pos_start = state.in_pos;
                sres = dec.decode(state, buf);
                self.in_processed += (state.in_pos - in_pos_start) as u64;

                let status = state.status();
                let need_stop = sres.is_err()
                    || status == ZstdStatus::OutReached
                    || out_size.is_some_and(|s| s < state.out_processed)
                    || (read_finished && state.in_pos == buf.len() && status.needs_more_input_or_finished_frame());

                let mut size = state.win_pos - state.wr_pos; // full write size
                if size != 0 {
                    if !need_stop {
                        // we try to flush on aligned positions, if possible
                        size = state.need_write_size; // minimal required write size
                        let aligned_pos = state.win_pos & !self.out_step_mask;
                        if aligned_pos > state.wr_pos {
                            let size2 = aligned_pos - state.wr_pos;
                            if size < size2 {
                                size = size2;
                            }
                        }
                    }
                    if size != 0 {
                        let mut cur = size;
                        if let Some(s) = out_size {
                            let rem = s - written;
                            if cur as u64 > rem {
                                cur = rem as usize;
                            }
                        }
                        if cur != 0 {
                            output.write_all(&dec.win()[state.wr_pos..state.wr_pos + cur])?;
                            written += cur as u64;
                        }
                        state.wr_pos += size;
                    }
                }

                if need_stop {
                    input.consume(state.in_pos);
                    break 'outer;
                }
                if let Some(p) = progress {
                    if self.in_processed - in_prev >= (1 << 27) || state.out_processed - out_prev >= (1 << 28) {
                        in_prev = self.in_processed;
                        out_prev = state.out_processed;
                        p.progress(in_prev, out_prev)?;
                    }
                }
                if state.in_pos == buf.len() && !read_finished {
                    break;
                }
            }
            let n = state.in_pos;
            input.consume(n);
        }

        self.written = written;
        let res_info = dec.get_res_info(state, sres);
        self.res_info = res_info;
        let mut sres = res_info.decode_res;
        self.in_processed -= res_info.extra_size as u64;
        if sres == Err(ZstdError::InputEof) && !self.finish_mode {
            // SZ_ERROR_INPUT_EOF case is allowed case for (!FinishMode) mode.
            self.res_info.decode_res = Ok(());
            sres = Ok(());
        }
        sres.map_err(map_error)?;
        if self.finish_mode
            && (res_info.is_non_finished_frame
                || out_size.is_some_and(|s| s != written || written != state.out_processed))
        {
            return Err(SzError::Data(String::new()));
        }
        Ok(())
    }
}
