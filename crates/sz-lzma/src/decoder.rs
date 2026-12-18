//! Port of 7z2606-src/CPP/7zip/Compress/LzmaDecoder.cpp and Lzma2Decoder.cpp.

use crate::lzma2_dec::lzma2_dic_size_from_prop;
use crate::lzma2_dec_mt::{lzma2_decode, Lzma2DecMtProps, Lzma2DecodeStats};
use crate::lzma_dec::{FinishMode, LzmaDec, LzmaStatus, SRes};
use std::io::{BufRead, Write};
use sz_core::{CoderProgress, Decoder, Result, SzError};

/// LZMA decoder (NCompress::NLzma::CDecoder).
///
/// Properties: the 5-byte LZMA header (`lc/lp/pb` byte + dictionary size).
/// Without `set_finish_mode(true)` decoding stops at `out_size` without checking for an end
/// marker; with it, the stream must end exactly at `out_size` (or with the end marker), and an
/// end marker before `out_size` is an error (`FinishStream` in 7-Zip).
pub struct LzmaDecoder {
    state: LzmaDec,
    props_were_set: bool,
    /// FinishStream
    pub finish_stream: bool,
    out_step: usize,
    out_size: Option<u64>,
    out_processed: u64,
    in_processed: u64,
    lzma_status: LzmaStatus,
}

impl Default for LzmaDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl LzmaDecoder {
    pub fn new() -> LzmaDecoder {
        LzmaDecoder {
            state: LzmaDec::new(),
            props_were_set: false,
            finish_stream: false,
            out_step: 1 << 20,
            out_size: None,
            out_processed: 0,
            in_processed: 0,
            lzma_status: LzmaStatus::NotSpecified,
        }
    }

    /// ICompressSetBufSize::SetOutBufSize.
    pub fn set_out_step(&mut self, size: usize) {
        self.out_step = size.max(1);
    }

    /// Unpacked bytes produced by the last `decode`.
    pub fn out_processed(&self) -> u64 {
        self.out_processed
    }

    /// Status of the LZMA stream after the last call (LZMA_STATUS_*).
    pub fn status(&self) -> LzmaStatus {
        self.lzma_status
    }

    /// CDecoder::NeedsMoreInput.
    pub fn needs_more_input(&self) -> bool {
        self.lzma_status == LzmaStatus::NeedsMoreInput
    }

    /// CDecoder::CheckFinishStatus.
    pub fn check_finish_status(&self, with_end_mark: bool) -> bool {
        self.lzma_status
            == if with_end_mark { LzmaStatus::FinishedWithMark } else { LzmaStatus::MaybeFinishedWithoutMark }
    }

    fn set_out_stream_size_resume(&mut self, out_size: Option<u64>) {
        self.out_size = out_size;
        self.out_processed = 0;
        self.lzma_status = LzmaStatus::NotSpecified;
        self.state.init();
    }

    /// CDecoder::CodeResume: continues with a new stream of the same properties (the input
    /// position is kept; `in_processed` keeps counting). Used for concatenated .lzma streams.
    pub fn decode_resume(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        self.set_out_stream_size_resume(out_size);
        self.code_spec(input, output, progress)
    }

    /// CDecoder::CodeSpec.
    fn code_spec(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        if !self.props_were_set {
            return Err(SzError::Data("LZMA properties were not set".into()));
        }
        let start_in = self.in_processed;
        let mut wr_pos = self.state.dic_pos;
        loop {
            let data = input.fill_buf()?;
            let dic_pos = self.state.dic_pos;
            let mut size = {
                let mut next = self.state.dic_buf_size();
                if next - wr_pos > self.out_step {
                    next = wr_pos + self.out_step;
                }
                next - dic_pos
            };
            let mut finish = FinishMode::Any;
            if let Some(os) = self.out_size {
                let rem = os - self.out_processed;
                if size as u64 >= rem {
                    size = rem as usize;
                    if self.finish_stream {
                        finish = FinishMode::End;
                    }
                }
            }
            let r = self.state.decode_to_dic(dic_pos + size, data, finish);
            let status = r.status;
            self.lzma_status = status;
            let in_processed = r.consumed;
            input.consume(in_processed);
            self.in_processed += in_processed as u64;
            let out_processed = self.state.dic_pos - dic_pos;
            self.out_processed += out_processed as u64;
            let out_finished = self.out_size.is_some_and(|os| self.out_processed >= os);
            let need_stop = r.res != SRes::Ok
                || (in_processed == 0 && out_processed == 0)
                || status == LzmaStatus::FinishedWithMark
                || (out_finished && status != LzmaStatus::NeedsMoreInput);
            if need_stop || out_processed >= size {
                let res2 = output.write_all(&self.state.dic[wr_pos..self.state.dic_pos]);
                if self.state.dic_pos == self.state.dic_buf_size() {
                    self.state.dic_pos = 0;
                }
                wr_pos = self.state.dic_pos;
                res2?;
                if need_stop {
                    if r.res != SRes::Ok {
                        return Err(SzError::Data(String::new()));
                    }
                    if status == LzmaStatus::FinishedWithMark {
                        if self.finish_stream && self.out_size.is_some_and(|os| os != self.out_processed) {
                            return Err(SzError::Data(String::new()));
                        }
                        return Ok(());
                    }
                    if out_finished
                        && status != LzmaStatus::NeedsMoreInput
                        && (!self.finish_stream || status == LzmaStatus::MaybeFinishedWithoutMark)
                    {
                        return Ok(());
                    }
                    if status == LzmaStatus::NeedsMoreInput {
                        return Err(SzError::UnexpectedEnd);
                    }
                    return Err(SzError::Data(String::new()));
                }
            }
            if let Some(p) = progress {
                p.progress(self.in_processed - start_in, self.out_processed)?;
            }
        }
    }
}

impl Decoder for LzmaDecoder {
    /// SetDecoderProperties2: the 5-byte LZMA properties.
    fn set_decoder_props(&mut self, props: &[u8]) -> Result<()> {
        self.state.allocate(props)?;
        self.props_were_set = true;
        Ok(())
    }

    fn set_finish_mode(&mut self, finish: bool) {
        self.finish_stream = finish;
    }

    fn decode(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        self.in_processed = 0;
        self.set_out_stream_size_resume(out_size);
        self.code_spec(input, output, progress)
    }

    fn in_processed(&self) -> Option<u64> {
        Some(self.in_processed)
    }
}

/// Get_ExpectedBlockSize_From_Dict (Lzma2Decoder.cpp).
fn expected_block_size_from_dict(dict_size: u32) -> u64 {
    const K_MIN: u64 = 1 << 20;
    const K_MAX: u64 = 1 << 28;
    let mut b = (dict_size as u64) << 2;
    b = b.clamp(K_MIN, K_MAX);
    if b < dict_size as u64 {
        b = dict_size as u64;
    }
    (b + (K_MIN - 1)) & !(K_MIN - 1)
}

/// LZMA2 decoder (NCompress::NLzma2::CDecoder). Property: the 1-byte dictionary property.
///
/// With `set_num_threads(n > 1)` streams made of independent blocks (as written by the
/// multithreaded LZMA2 encoder) are decoded in parallel; output is identical to ST decoding.
pub struct Lzma2Decoder {
    prop: u8,
    finish_mode: bool,
    in_processed: u64,
    out_processed: u64,
    in_buf_size: usize,
    out_step: usize,
    try_mt: bool,
    num_threads: u32,
    mem_usage: u64,
}

impl Default for Lzma2Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Lzma2Decoder {
    pub fn new() -> Lzma2Decoder {
        Lzma2Decoder {
            prop: 0xFF,
            finish_mode: false,
            in_processed: 0,
            out_processed: 0,
            in_buf_size: 1 << 20,
            out_step: 1 << 20,
            try_mt: true,
            num_threads: 1,
            mem_usage: (std::mem::size_of::<usize>() as u64) << 28,
        }
    }

    /// ICompressSetCoderMt::SetNumberOfThreads.
    pub fn set_num_threads(&mut self, n: u32) {
        self.num_threads = n;
    }

    /// ICompressSetMemLimit::SetMemLimit (bounds the number of MT threads).
    pub fn set_mem_limit(&mut self, mem_usage: u64) {
        self.mem_usage = mem_usage;
    }

    /// ICompressSetBufSize::SetOutBufSize.
    pub fn set_out_step(&mut self, size: usize) {
        self.out_step = size.max(1);
    }

    /// Unpacked bytes produced by the last `decode`.
    pub fn out_processed(&self) -> u64 {
        self.out_processed
    }
}

impl Decoder for Lzma2Decoder {
    fn set_decoder_props(&mut self, props: &[u8]) -> Result<()> {
        if props.len() != 1 || props[0] > 40 {
            return Err(SzError::Unsupported("LZMA2 properties".into()));
        }
        self.prop = props[0];
        Ok(())
    }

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
        self.in_processed = 0;
        self.out_processed = 0;
        if self.prop > 40 {
            return Err(SzError::Unsupported("LZMA2 properties".into()));
        }
        let mut props = Lzma2DecMtProps { in_buf_size_st: self.in_buf_size, out_step_st: self.out_step, ..Default::default() };
        props.num_threads = 1;
        let mut num_threads = self.num_threads;
        if self.try_mt && num_threads >= 1 {
            let dict_size = lzma2_dic_size_from_prop(self.prop);
            let expected = expected_block_size_from_dict(dict_size);
            let expected_sz = expected as usize;
            let in_block_max = expected_sz + expected_sz / 16;
            if expected_sz as u64 == expected && in_block_max >= expected_sz {
                props.out_block_max = expected_sz;
                props.in_block_max = in_block_max;
                let overhead = props.in_buf_size_mt + (1 << 16);
                let ok_threads = self.mem_usage / (props.out_block_max + props.in_block_max + overhead) as u64;
                if num_threads as u64 > ok_threads {
                    num_threads = ok_threads as u32;
                }
                if num_threads == 0 {
                    num_threads = 1;
                }
                props.num_threads = num_threads;
            }
        }
        let mut stats = Lzma2DecodeStats::default();
        let res = lzma2_decode(self.prop, &props, input, output, out_size, self.finish_mode, progress, &mut stats);
        self.in_processed = stats.in_processed;
        self.out_processed = stats.out_processed;
        res?;
        if self.finish_mode && out_size.is_some_and(|os| os != stats.out_processed) {
            return Err(SzError::Data(String::new()));
        }
        Ok(())
    }

    fn in_processed(&self) -> Option<u64> {
        Some(self.in_processed)
    }
}
