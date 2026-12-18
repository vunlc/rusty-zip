//! Port of 7z2606-src/CPP/7zip/Compress/Rar3Decoder.h/.cpp (RAR 2.9 - 4.x: LZ + PPMd + VM
//! standard filters).
//!
//! This code uses the Carryless rangecoder (1999) by Dmitry Subbotin (public domain) through
//! `sz_ppmd` (Ppmd7a). According to the unRAR license, this code may not be used to develop a
//! program that creates RAR archives.

use crate::huffman::{BuildMode, Huffman};
use crate::in_buffer::{InBuffer, Rar3BitDecoder};
use crate::rar3_vm::{
    self as vm, BlockRef, MemBitDecoder, Program, ProgramInitState, Vm, K_FIXED_GLOBAL_SIZE, K_GLOBAL_OFFSET,
    K_GLOBAL_SIZE, K_NUM_GP_REGS,
};
use crate::{data_err, io_to_sz};
use std::io::{BufRead, Write};
use sz_core::{CoderProgress, Decoder, Result, SzError};
use sz_ppmd::{ByteIn, Ppmd7, RangeDec7};

const K_WINDOW_SIZE: u32 = 1 << 22;
const K_WINDOW_MASK: u32 = K_WINDOW_SIZE - 1;
const K_NUM_REPS: usize = 4;
const K_NUM_LEN2_SYMBOLS: usize = 8;
const K_LEN_TABLE_SIZE: usize = 28;
const K_MAIN_TABLE_SIZE: usize = 256 + 3 + K_NUM_REPS + K_NUM_LEN2_SYMBOLS + K_LEN_TABLE_SIZE;
const K_DIST_TABLE_SIZE: usize = 60;
const K_NUM_ALIGN_BITS: u32 = 4;
const K_ALIGN_TABLE_SIZE: usize = (1 << K_NUM_ALIGN_BITS) + 1;
const K_TABLES_SIZES_SUM: usize = K_MAIN_TABLE_SIZE + K_DIST_TABLE_SIZE + K_ALIGN_TABLE_SIZE + K_LEN_TABLE_SIZE;

const K_NUM_ALIGN_REPS: u32 = 15;
const K_SYMBOL_READ_TABLE: u32 = 256;
const K_SYMBOL_REP: u32 = 259;

static K_DIST_DIRECT_BITS: [u8; K_DIST_TABLE_SIZE] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14, 15, 15,
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18,
];
static K_LEN2_DIST_STARTS: [u8; K_NUM_LEN2_SYMBOLS] = [0, 4, 8, 16, 32, 64, 128, 192];
static K_LEN2_DIST_DIRECT_BITS: [u8; K_NUM_LEN2_SYMBOLS] = [2, 2, 3, 4, 5, 6, 6, 6];

const K_DIST_LIMIT3: u32 = 0x2000 - 2;
const K_DIST_LIMIT4: u32 = 0x40000 - 2;
const K_NORMAL_MATCH_MIN_LEN: u32 = 3;
const K_VM_DATA_SIZE_MAX: usize = 1 << 16;
const K_VM_CODE_SIZE_MAX: usize = 1 << 16;
const MAX_UNPACK_FILTERS: usize = 8192;

const fn dist_start_table() -> [u32; K_DIST_TABLE_SIZE] {
    let mut t = [0u32; K_DIST_TABLE_SIZE];
    let mut start = 0u32;
    let mut i = 0;
    while i < K_DIST_TABLE_SIZE {
        t[i] = start;
        start += 1 << K_DIST_DIRECT_BITS[i];
        i += 1;
    }
    t
}
static K_DIST_START: [u32; K_DIST_TABLE_SIZE] = dist_start_table();

/// CFilter
#[derive(Default)]
struct Filter {
    prg: Program,
    block_size: u32,
    exec_count: u32,
}

/// CTempFilter
#[derive(Default)]
struct TempFilter {
    init: ProgramInitState,
    block_start: u32,
    block_size: u32,
    next_window: bool,
    filter_index: u32,
}

struct State {
    lz_mode: bool,
    window: Vec<u8>,
    win_pos: u32,
    wr_ptr: u32,
    lz_size: u64,
    unpack_size: u64,
    written_file_size: u64,
    unsupported_filter: bool,
    main: Huffman<K_MAIN_TABLE_SIZE, 9>,
    dist: Huffman<K_DIST_TABLE_SIZE, 7>,
    align: Huffman<K_ALIGN_TABLE_SIZE, 6>,
    len: Huffman<K_LEN_TABLE_SIZE, 7>,
    reps: [u32; K_NUM_REPS],
    last_length: u32,
    last_levels: [u8; K_TABLES_SIZES_SUM],
    vm_data: Vec<u8>,
    vm_code: Vec<u8>,
    vm: Vm,
    filters: Vec<Filter>,
    temp_filters: Vec<Option<TempFilter>>,
    num_empty_temp_filters: usize,
    last_filter: u32,
    prev_align_bits: u32,
    prev_align_count: u32,
    tables_read: bool,
    tables_ok: bool,
    ppm_error: bool,
    ppm_esc_char: i32,
    ppmd: Ppmd7,
    rc: RangeDec7,
}

/// RAR 3.x / 4.x decoder (method id 0x040303).
pub struct Rar3Decoder {
    is_solid: bool,
    solid_allowed: bool,
    st: Box<State>,
    in_buf: Vec<u8>,
    in_processed: u64,
}

impl Default for Rar3Decoder {
    fn default() -> Self {
        Self::new()
    }
}

/// `Wrap_ReadByte`: PPMd reads bytes straight from the input buffer.
struct StreamIn<'x, 'a>(&'x mut InBuffer<'a>);
impl ByteIn for StreamIn<'_, '_> {
    #[inline(always)]
    fn read_byte(&mut self) -> u8 {
        self.0.read_byte()
    }
}

/// `Wrap_ReadBits8`
struct AlignedIn<'x, 'a>(&'x mut Rar3BitDecoder<'a>);
impl ByteIn for AlignedIn<'_, '_> {
    fn read_byte(&mut self) -> u8 {
        self.0.read_byte_from_aligned()
    }
}

struct Run<'a, 'b> {
    st: &'b mut State,
    bits: Rar3BitDecoder<'a>,
    out: &'a mut dyn Write,
}

impl State {
    fn init_filters(&mut self) {
        self.last_filter = 0;
        self.num_empty_temp_filters = 0;
        self.temp_filters.clear();
        self.filters.clear();
    }

    #[inline(always)]
    fn put_byte(&mut self, b: u8) {
        let wp = self.win_pos;
        self.window[wp as usize] = b;
        self.win_pos = (wp + 1) & K_WINDOW_MASK;
        self.lz_size += 1;
    }

    #[inline(always)]
    fn copy_block(&mut self, dist: u32, mut len: u32) {
        self.lz_size += len as u64;
        let mut pos = self.win_pos.wrapping_sub(dist).wrapping_sub(1) & K_WINDOW_MASK;
        let mut win_pos = self.win_pos;
        let window = &mut self.window[..K_WINDOW_SIZE as usize];
        if K_WINDOW_SIZE - win_pos > len && K_WINDOW_SIZE - pos > len {
            let (src, dst, n) = (pos as usize, win_pos as usize, len as usize);
            self.win_pos += len;
            if dst >= src + n || src >= dst + n {
                window.copy_within(src..src + n, dst);
            } else {
                for k in 0..n {
                    window[dst + k] = window[src + k];
                }
            }
            return;
        }
        loop {
            window[win_pos as usize] = window[pos as usize];
            win_pos = (win_pos + 1) & K_WINDOW_MASK;
            pos = (pos + 1) & K_WINDOW_MASK;
            len -= 1;
            if len == 0 {
                break;
            }
        }
        self.win_pos = win_pos;
    }
}

impl Run<'_, '_> {
    #[inline(always)]
    fn read_bits(&mut self, n: u32) -> u32 {
        self.bits.read_bits(n)
    }

    fn input_eof_error(&self) -> bool {
        self.bits.extra_bits_were_read()
    }

    fn input_eof_error_fast(&self) -> bool {
        self.bits.stream.num_extra > 2
    }

    #[inline(always)]
    fn decode_ppm_symbol(&mut self) -> i32 {
        let st = &mut *self.st;
        st.ppmd.decode_symbol_7a(&mut st.rc, &mut StreamIn(&mut self.bits.stream))
    }

    fn write_data_to_stream(&mut self, from: Src, size: u32) -> Result<()> {
        let data: &[u8] = match from {
            Src::Window(start) => &self.st.window[start as usize..(start + size) as usize],
            Src::Vm(off) => self.st.vm.data(off, size),
        };
        self.out.write_all(data).map_err(io_to_sz)
    }

    fn write_data(&mut self, start: u32, size: u32) -> Result<()> {
        let mut res = Ok(());
        if self.st.written_file_size < self.st.unpack_size {
            let mut cur = size;
            let remain = self.st.unpack_size - self.st.written_file_size;
            if remain < cur as u64 {
                cur = remain as u32;
            }
            res = self.write_data_to_stream(Src::Window(start), cur);
        }
        self.st.written_file_size += size as u64;
        res
    }

    fn write_area(&mut self, start_ptr: u32, end_ptr: u32) -> Result<()> {
        if start_ptr <= end_ptr {
            return self.write_data(start_ptr, end_ptr - start_ptr);
        }
        self.write_data(start_ptr, K_WINDOW_SIZE - start_ptr)?;
        self.write_data(0, end_ptr)
    }

    fn execute_filter(&mut self, temp_index: usize, out_block: &mut BlockRef) {
        let st = &mut *self.st;
        let wfs = st.written_file_size;
        let mut tf = st.temp_filters[temp_index].take().expect("temp filter");
        tf.init.init_r[6] = wfs as u32;
        vm::set_u32(&mut tf.init.global_data[0x24..], wfs as u32);
        vm::set_u32(&mut tf.init.global_data[0x28..], (wfs >> 32) as u32);
        let filter = &st.filters[tf.filter_index as usize];
        if !filter.prg.is_supported {
            st.unsupported_filter = true;
        }
        if !st.vm.execute(&filter.prg, &tf.init, out_block) {
            st.unsupported_filter = true;
        }
        st.num_empty_temp_filters += 1;
    }

    /// `WriteBuf`
    fn write_buf(&mut self) -> Result<()> {
        let mut written_border = self.st.wr_ptr;
        let mut write_size = self.st.win_pos.wrapping_sub(written_border) & K_WINDOW_MASK;
        let mut i = 0usize;
        while i < self.st.temp_filters.len() {
            let (block_start, block_size) = match &mut self.st.temp_filters[i] {
                None => {
                    i += 1;
                    continue;
                }
                Some(f) => {
                    if f.next_window {
                        f.next_window = false;
                        i += 1;
                        continue;
                    }
                    (f.block_start, f.block_size)
                }
            };
            if (block_start.wrapping_sub(written_border) & K_WINDOW_MASK) < write_size {
                if written_border != block_start {
                    self.write_area(written_border, block_start)?;
                    written_border = block_start;
                    write_size = self.st.win_pos.wrapping_sub(written_border) & K_WINDOW_MASK;
                }
                if block_size <= write_size {
                    let block_end = (block_start + block_size) & K_WINDOW_MASK;
                    {
                        let st = &mut *self.st;
                        if block_start < block_end || block_end == 0 {
                            let n = block_size as usize;
                            st.vm.set_memory(0, &st.window[block_start as usize..block_start as usize + n]);
                        } else {
                            let tail_size = K_WINDOW_SIZE - block_start;
                            st.vm.set_memory(0, &st.window[block_start as usize..]);
                            st.vm.set_memory(tail_size, &st.window[..block_end as usize]);
                        }
                    }
                    let mut out_block = BlockRef::default();
                    self.execute_filter(i, &mut out_block);
                    while i + 1 < self.st.temp_filters.len() {
                        match &self.st.temp_filters[i + 1] {
                            Some(nf)
                                if nf.block_start == block_start
                                    && nf.block_size == out_block.size
                                    && !nf.next_window => {}
                            _ => break,
                        }
                        self.st.vm.move_memory(0, out_block.offset, out_block.size);
                        i += 1;
                        self.execute_filter(i, &mut out_block);
                    }
                    self.write_data_to_stream(Src::Vm(out_block.offset), out_block.size)?;
                    self.st.written_file_size += out_block.size as u64;
                    written_border = block_end;
                    write_size = self.st.win_pos.wrapping_sub(written_border) & K_WINDOW_MASK;
                } else {
                    for f2 in self.st.temp_filters[i..].iter_mut().flatten() {
                        if f2.next_window {
                            f2.next_window = false;
                        }
                    }
                    self.st.wr_ptr = written_border;
                    return Ok(());
                }
            }
            i += 1;
        }
        self.st.wr_ptr = self.st.win_pos;
        self.write_area(written_border, self.st.win_pos)
    }

    /// `AddVmCode`
    fn add_vm_code(&mut self, first_byte: u32, code_size: u32) -> bool {
        let st = &mut *self.st;
        let vm_data = std::mem::take(&mut st.vm_data);
        let r = Self::add_vm_code_impl(st, &vm_data[..code_size as usize], first_byte);
        st.vm_data = vm_data;
        r
    }

    fn add_vm_code_impl(st: &mut State, data: &[u8], first_byte: u32) -> bool {
        let mut inp = MemBitDecoder::new(data);
        let mut filter_index: u32;
        if first_byte & 0x80 != 0 {
            filter_index = inp.read_encoded_u32();
            if filter_index == 0 {
                st.init_filters();
            } else {
                filter_index -= 1;
            }
        } else {
            filter_index = st.last_filter;
        }
        if filter_index > st.filters.len() as u32 {
            return false;
        }
        st.last_filter = filter_index;
        let new_filter = filter_index == st.filters.len() as u32;
        if new_filter {
            if filter_index as usize > MAX_UNPACK_FILTERS {
                return false;
            }
            st.filters.push(Filter::default());
        } else {
            let f = &mut st.filters[filter_index as usize];
            f.exec_count = f.exec_count.wrapping_add(1);
        }
        if st.num_empty_temp_filters != 0 {
            st.temp_filters.retain(|t| t.is_some());
            st.num_empty_temp_filters = 0;
        }
        if st.temp_filters.len() > MAX_UNPACK_FILTERS {
            return false;
        }
        let mut tf = TempFilter { filter_index, ..Default::default() };
        let mut block_start = inp.read_encoded_u32();
        if first_byte & 0x40 != 0 {
            block_start = block_start.wrapping_add(258);
        }
        tf.block_start = block_start.wrapping_add(st.win_pos) & K_WINDOW_MASK;
        let filter = &mut st.filters[filter_index as usize];
        if first_byte & 0x20 != 0 {
            filter.block_size = inp.read_encoded_u32();
        }
        tf.block_size = filter.block_size;
        tf.next_window = st.wr_ptr != st.win_pos && (st.wr_ptr.wrapping_sub(st.win_pos) & K_WINDOW_MASK) <= block_start;
        tf.init.init_r = [0; K_NUM_GP_REGS];
        tf.init.init_r[3] = K_GLOBAL_OFFSET;
        tf.init.init_r[4] = tf.block_size;
        tf.init.init_r[5] = filter.exec_count;
        if first_byte & 0x10 != 0 {
            let init_mask = inp.read_bits(K_NUM_GP_REGS as u32);
            for i in 0..K_NUM_GP_REGS {
                if init_mask & (1 << i) != 0 {
                    tf.init.init_r[i] = inp.read_encoded_u32();
                }
            }
        }
        let mut is_ok = true;
        if new_filter {
            let vm_code_size = inp.read_encoded_u32() as usize;
            if vm_code_size >= K_VM_CODE_SIZE_MAX || vm_code_size == 0 {
                st.temp_filters.push(Some(tf));
                return false;
            }
            for i in 0..vm_code_size {
                st.vm_code[i] = inp.read_bits(8) as u8;
            }
            is_ok = filter.prg.prepare(&st.vm_code[..vm_code_size]);
        }
        {
            let g = &mut tf.init.global_data;
            for i in 0..K_NUM_GP_REGS {
                vm::set_u32(&mut g[i * 4..], tf.init.init_r[i]);
            }
            vm::set_u32(&mut g[vm::global_offset::BLOCK_SIZE as usize..], tf.block_size);
            vm::set_u32(&mut g[vm::global_offset::BLOCK_POS as usize..], 0);
            vm::set_u32(&mut g[vm::global_offset::EXEC_COUNT as usize..], filter.exec_count);
        }
        if first_byte & 8 != 0 {
            let data_size = inp.read_encoded_u32();
            if data_size > K_GLOBAL_SIZE - K_FIXED_GLOBAL_SIZE {
                st.temp_filters.push(Some(tf));
                return false;
            }
            let required = (data_size + K_FIXED_GLOBAL_SIZE) as usize;
            if tf.init.global_data.len() < required {
                tf.init.global_data.resize(required, 0);
            }
            for i in 0..data_size as usize {
                tf.init.global_data[K_FIXED_GLOBAL_SIZE as usize + i] = inp.read_bits(8) as u8;
            }
        }
        st.temp_filters.push(Some(tf));
        is_ok
    }

    fn read_vm_code_lz(&mut self) -> bool {
        let first_byte = self.read_bits(8);
        let mut len = (first_byte & 7) + 1;
        if len == 7 {
            len = self.read_bits(8) + 7;
        } else if len == 8 {
            len = self.read_bits(16);
        }
        if len as usize > K_VM_DATA_SIZE_MAX {
            return false;
        }
        for i in 0..len as usize {
            self.st.vm_data[i] = self.read_bits(8) as u8;
        }
        self.add_vm_code(first_byte, len)
    }

    fn read_vm_code_ppm(&mut self) -> bool {
        let first_byte = self.decode_ppm_symbol();
        if first_byte < 0 {
            return false;
        }
        let mut len = (first_byte as u32 & 7) + 1;
        if len == 7 {
            let b1 = self.decode_ppm_symbol();
            if b1 < 0 {
                return false;
            }
            len = b1 as u32 + 7;
        } else if len == 8 {
            let b1 = self.decode_ppm_symbol();
            if b1 < 0 {
                return false;
            }
            let b2 = self.decode_ppm_symbol();
            if b2 < 0 {
                return false;
            }
            len = b1 as u32 * 256 + b2 as u32;
        }
        if len as usize > K_VM_DATA_SIZE_MAX {
            return false;
        }
        if self.input_eof_error_fast() {
            return false;
        }
        for i in 0..len as usize {
            let b = self.decode_ppm_symbol();
            if b < 0 {
                return false;
            }
            self.st.vm_data[i] = b as u8;
        }
        self.add_vm_code(first_byte as u32, len)
    }

    fn init_ppm(&mut self) -> Result<()> {
        let mut max_order = self.read_bits(7);
        let reset = (max_order & 0x20) != 0;
        let mut max_mb = 0u32;
        if reset {
            max_mb = self.bits.read_byte_from_aligned() as u32;
        } else if self.st.ppm_error || !self.st.ppmd.was_allocated() {
            return Err(data_err());
        }
        if max_order & 0x40 != 0 {
            self.st.ppm_esc_char = self.bits.read_byte_from_aligned() as i32;
        }
        self.st.rc.init_7a(&mut AlignedIn(&mut self.bits));
        if reset {
            self.st.ppm_error = true;
            max_order = (max_order & 0x1F) + 1;
            if max_order > 16 {
                max_order = 16 + (max_order - 16) * 3;
            }
            if max_order == 1 {
                self.st.ppmd.free();
                return Err(data_err());
            }
            if !self.st.ppmd.alloc((max_mb + 1) << 20) {
                return Err(SzError::OutOfMemory);
            }
            self.st.ppmd.init(max_order);
            self.st.ppm_error = false;
        }
        Ok(())
    }

    fn decode_ppm(&mut self, mut num: i32) -> Result<bool> {
        if self.st.ppm_error {
            return Err(data_err());
        }
        loop {
            if (self.st.wr_ptr.wrapping_sub(self.st.win_pos) & K_WINDOW_MASK) < 260 && self.st.wr_ptr != self.st.win_pos
            {
                self.write_buf()?;
                if self.st.written_file_size > self.st.unpack_size {
                    return Ok(false);
                }
            }
            if self.input_eof_error_fast() {
                return Err(data_err());
            }
            let c = self.decode_ppm_symbol();
            if c < 0 {
                self.st.ppm_error = true;
                return Err(data_err());
            }
            if c == self.st.ppm_esc_char {
                let next_ch = self.decode_ppm_symbol();
                if next_ch < 0 {
                    self.st.ppm_error = true;
                    return Err(data_err());
                }
                if next_ch == 0 {
                    return self.read_tables();
                }
                if next_ch == 2 || next_ch == -1 {
                    return Ok(false);
                }
                if next_ch == 3 {
                    if !self.read_vm_code_ppm() {
                        self.st.ppm_error = true;
                        return Err(data_err());
                    }
                    if num < 0 {
                        break;
                    }
                    continue;
                }
                if next_ch == 4 || next_ch == 5 {
                    let mut dist = 0u32;
                    let mut len = 4u32;
                    if next_ch == 4 {
                        for _ in 0..3 {
                            let c2 = self.decode_ppm_symbol();
                            if c2 < 0 {
                                self.st.ppm_error = true;
                                return Err(data_err());
                            }
                            dist = (dist << 8) + (c2 as u8) as u32;
                        }
                        dist += 1;
                        len += 28;
                    }
                    let c2 = self.decode_ppm_symbol();
                    if c2 < 0 {
                        self.st.ppm_error = true;
                        return Err(data_err());
                    }
                    len += c2 as u32;
                    if dist as u64 >= self.st.lz_size {
                        return Err(data_err());
                    }
                    self.st.copy_block(dist, len);
                    num -= len as i32;
                    if num < 0 {
                        break;
                    }
                    continue;
                }
            }
            self.st.put_byte(c as u8);
            num -= 1;
            if num < 0 {
                break;
            }
        }
        Ok(true)
    }

    /// `ReadTables`: returns keepDecompressing.
    fn read_tables(&mut self) -> Result<bool> {
        self.bits.align_to_byte();
        if self.read_bits(1) != 0 {
            self.st.lz_mode = false;
            self.init_ppm()?;
            return Ok(true);
        }
        let st = &mut *self.st;
        st.tables_read = false;
        st.tables_ok = false;
        st.lz_mode = true;
        st.prev_align_bits = 0;
        st.prev_align_count = 0;

        const K_LEVEL_TABLE_SIZE: usize = 20;
        let mut level_levels = [0u8; K_LEVEL_TABLE_SIZE];
        let mut lens = [0u8; K_TABLES_SIZES_SUM];
        if self.bits.read_bits(1) == 0 {
            st.last_levels.fill(0);
        }
        let mut i = 0usize;
        while i < K_LEVEL_TABLE_SIZE {
            let len = self.bits.read_bits(4);
            if len == 15 {
                let mut zero_count = self.bits.read_bits(4);
                if zero_count != 0 {
                    zero_count += 2;
                    while zero_count > 0 && i < K_LEVEL_TABLE_SIZE {
                        zero_count -= 1;
                        level_levels[i] = 0;
                        i += 1;
                    }
                    // the C++ loop does `i--; continue;` followed by the `i++` of the for loop
                    continue;
                }
            }
            level_levels[i] = len as u8;
            i += 1;
        }
        let mut level: Huffman<K_LEVEL_TABLE_SIZE, 6> = Huffman::new();
        if !level.build(&level_levels, BuildMode::Full) {
            return Err(data_err());
        }
        let mut i = 0usize;
        loop {
            let sym = level.decode_full(&mut self.bits);
            if sym < 16 {
                lens[i] = ((sym as u8).wrapping_add(st.last_levels[i])) & 15;
                i += 1;
            } else {
                let mut num = ((sym & 1) * 4) as usize;
                num += num + 3 + self.bits.read_bits(num as u32 + 3) as usize;
                num += i;
                if num > K_TABLES_SIZES_SUM {
                    num = K_TABLES_SIZES_SUM;
                }
                let mut v = 0u8;
                if sym < 16 + 2 {
                    if i == 0 {
                        return Err(data_err());
                    }
                    v = lens[i - 1];
                }
                loop {
                    lens[i] = v;
                    i += 1;
                    if i >= num {
                        break;
                    }
                }
            }
            if i >= K_TABLES_SIZES_SUM {
                break;
            }
        }
        if self.bits.extra_bits_were_read() {
            return Err(data_err());
        }
        st.tables_read = true;
        if !st.main.build(&lens[0..], BuildMode::Partial)
            || !st.dist.build(&lens[K_MAIN_TABLE_SIZE..], BuildMode::Partial)
            || !st.align.build(&lens[K_MAIN_TABLE_SIZE + K_DIST_TABLE_SIZE..], BuildMode::Partial)
            || !st.len.build(&lens[K_MAIN_TABLE_SIZE + K_DIST_TABLE_SIZE + K_ALIGN_TABLE_SIZE..], BuildMode::Partial)
        {
            return Err(data_err());
        }
        st.last_levels = lens;
        st.tables_ok = true;
        Ok(true)
    }

    fn read_end_of_block(&mut self) -> Result<bool> {
        if self.read_bits(1) == 0 {
            self.st.tables_read = self.read_bits(1) == 0;
            return Ok(false);
        }
        self.st.tables_read = false;
        self.read_tables()
    }

    /// `DecodeLZ`: returns keepDecompressing.
    fn decode_lz(&mut self) -> Result<bool> {
        let [mut rep0, mut rep1, mut rep2, mut rep3] = self.st.reps;
        let mut len = self.st.last_length;
        let keep;
        loop {
            if (self.st.wr_ptr.wrapping_sub(self.st.win_pos) & K_WINDOW_MASK) < 260 && self.st.wr_ptr != self.st.win_pos
            {
                self.write_buf()?;
                if self.st.written_file_size > self.st.unpack_size {
                    return Ok(false);
                }
            }
            if self.input_eof_error_fast() {
                return Err(data_err());
            }
            let st = &mut *self.st;
            let bits = &mut self.bits;
            let mut sym = st.main.decode(bits);
            if sym < 256 {
                st.put_byte(sym as u8);
                continue;
            } else if sym == K_SYMBOL_READ_TABLE {
                keep = self.read_end_of_block()?;
                break;
            } else if sym == 257 {
                if !self.read_vm_code_lz() {
                    return Err(data_err());
                }
                continue;
            } else if sym == 258 {
                if len == 0 {
                    return Err(data_err());
                }
            } else if sym < K_SYMBOL_REP + 4 {
                if sym != K_SYMBOL_REP {
                    let dist;
                    if sym == K_SYMBOL_REP + 1 {
                        dist = rep1;
                    } else {
                        if sym == K_SYMBOL_REP + 2 {
                            dist = rep2;
                        } else {
                            dist = rep3;
                            rep3 = rep2;
                        }
                        rep2 = rep1;
                    }
                    rep1 = rep0;
                    rep0 = dist;
                }
                let sym2 = st.len.decode(bits);
                if sym2 >= K_LEN_TABLE_SIZE as u32 {
                    return Err(data_err());
                }
                len = 2 + sym2;
                if sym2 >= 8 {
                    let num = (sym2 >> 2) - 1;
                    len = 2 + ((4 + (sym2 & 3)) << num) + bits.read_bits_upto8(num);
                }
            } else {
                rep3 = rep2;
                rep2 = rep1;
                rep1 = rep0;
                if sym < 271 {
                    sym -= 263;
                    rep0 = K_LEN2_DIST_STARTS[sym as usize] as u32
                        + bits.read_bits_upto8(K_LEN2_DIST_DIRECT_BITS[sym as usize] as u32);
                    len = 2;
                } else if sym < 299 {
                    sym -= 271;
                    len = K_NORMAL_MATCH_MIN_LEN + sym;
                    if sym >= 8 {
                        let num = (sym >> 2) - 1;
                        len = K_NORMAL_MATCH_MIN_LEN + ((4 + (sym & 3)) << num) + bits.read_bits_upto8(num);
                    }
                    let sym2 = st.dist.decode(bits);
                    if sym2 >= K_DIST_TABLE_SIZE as u32 {
                        return Err(data_err());
                    }
                    rep0 = K_DIST_START[sym2 as usize];
                    let num_bits = K_DIST_DIRECT_BITS[sym2 as usize] as u32;
                    if sym2 >= (K_NUM_ALIGN_BITS * 2) + 2 {
                        if num_bits > K_NUM_ALIGN_BITS {
                            rep0 = rep0.wrapping_add(bits.read_bits(num_bits - K_NUM_ALIGN_BITS) << K_NUM_ALIGN_BITS);
                        }
                        if st.prev_align_count > 0 {
                            st.prev_align_count -= 1;
                            rep0 = rep0.wrapping_add(st.prev_align_bits);
                        } else {
                            let sym3 = st.align.decode(bits);
                            if sym3 < (1 << K_NUM_ALIGN_BITS) {
                                rep0 = rep0.wrapping_add(sym3);
                                st.prev_align_bits = sym3;
                            } else if sym3 == (1 << K_NUM_ALIGN_BITS) {
                                st.prev_align_count = K_NUM_ALIGN_REPS;
                                rep0 = rep0.wrapping_add(st.prev_align_bits);
                            } else {
                                return Err(data_err());
                            }
                        }
                    } else {
                        rep0 = rep0.wrapping_add(bits.read_bits_upto8(num_bits));
                    }
                    len += (K_DIST_LIMIT4.wrapping_sub(rep0) >> 31) + (K_DIST_LIMIT3.wrapping_sub(rep0) >> 31);
                } else {
                    return Err(data_err());
                }
            }
            if rep0 as u64 >= st.lz_size {
                return Err(data_err());
            }
            st.copy_block(rep0, len);
        }
        self.st.reps = [rep0, rep1, rep2, rep3];
        self.st.last_length = len;
        Ok(keep)
    }

    fn code_real(&mut self, is_solid: bool, progress: Option<&dyn CoderProgress>) -> Result<bool> {
        self.st.written_file_size = 0;
        self.st.unsupported_filter = false;
        if !is_solid {
            let st = &mut *self.st;
            st.lz_size = 0;
            st.win_pos = 0;
            st.wr_ptr = 0;
            st.reps = [0; K_NUM_REPS];
            st.last_length = 0;
            st.last_levels.fill(0);
            st.tables_read = false;
            st.ppm_esc_char = 2;
            st.ppm_error = true;
            st.init_filters();
        }
        // returns: Ok(true) = finished, solid allowed
        if !is_solid || !self.st.tables_read {
            let keep = self.read_tables()?;
            if !keep {
                return Ok(true);
            }
        }
        loop {
            let keep = if self.st.lz_mode {
                if !self.st.tables_ok {
                    return Err(data_err());
                }
                self.decode_lz()?
            } else {
                self.decode_ppm(1 << 18)?
            };
            if self.input_eof_error() {
                return Err(data_err());
            }
            if let Some(p) = progress {
                p.progress(self.bits.processed_size(), self.st.written_file_size)?;
            }
            if !keep {
                break;
            }
        }
        Ok(false)
    }
}

/// Source of data for `write_data_to_stream`.
#[derive(Clone, Copy)]
enum Src {
    Window(u32),
    Vm(u32),
}

impl Rar3Decoder {
    pub fn new() -> Self {
        Rar3Decoder {
            is_solid: false,
            solid_allowed: false,
            st: Box::new(State {
                lz_mode: true,
                window: Vec::new(),
                win_pos: 0,
                wr_ptr: 0,
                lz_size: 0,
                unpack_size: 0,
                written_file_size: 0,
                unsupported_filter: false,
                main: Huffman::new(),
                dist: Huffman::new(),
                align: Huffman::new(),
                len: Huffman::new(),
                reps: [0; K_NUM_REPS],
                last_length: 0,
                last_levels: [0; K_TABLES_SIZES_SUM],
                vm_data: Vec::new(),
                vm_code: Vec::new(),
                vm: Vm::new(),
                filters: Vec::new(),
                temp_filters: Vec::new(),
                num_empty_temp_filters: 0,
                last_filter: 0,
                prev_align_bits: 0,
                prev_align_count: 0,
                tables_read: false,
                tables_ok: false,
                ppm_error: true,
                ppm_esc_char: 2,
                ppmd: Ppmd7::new(),
                rc: RangeDec7::new(),
            }),
            in_buf: Vec::new(),
            in_processed: 0,
        }
    }

    pub fn set_solid(&mut self, solid: bool) {
        self.is_solid = solid;
    }
}

impl Decoder for Rar3Decoder {
    fn set_decoder_props(&mut self, props: &[u8]) -> Result<()> {
        if props.is_empty() {
            return Err(SzError::InvalidArg("Rar3 props".into()));
        }
        self.is_solid = props[0] & 1 != 0;
        Ok(())
    }

    fn decode(
        &mut self,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        out_size: Option<u64>,
        progress: Option<&dyn CoderProgress>,
    ) -> Result<()> {
        if self.is_solid && !self.solid_allowed {
            return Err(data_err());
        }
        self.solid_allowed = false;
        {
            let st = &mut *self.st;
            if st.vm_data.is_empty() {
                st.vm_data = vec![0; K_VM_DATA_SIZE_MAX];
                st.vm_code = vec![0; K_VM_CODE_SIZE_MAX];
            }
            if st.window.is_empty() {
                st.window = vec![0; K_WINDOW_SIZE as usize];
            }
            st.unpack_size = out_size.unwrap_or(u64::MAX);
        }
        let mut input: &mut dyn std::io::Read = input;
        let buf = std::mem::take(&mut self.in_buf);
        let mut run = Run { st: &mut self.st, bits: Rar3BitDecoder::new(InBuffer::new(&mut input, buf)), out: output };
        let mut res = run.code_real(self.is_solid, progress);
        // `Ok(true)`: CodeReal returned early (no data after the first tables), without the
        // final WriteBuf and size checks.
        let early = matches!(res, Ok(true));
        if let Ok(false) = res {
            // _solidAllowed = true; WriteBuf()
            self.solid_allowed = true;
            res = run.write_buf().map(|_| true);
            if res.is_ok() {
                if let Some(p) = progress {
                    res = p.progress(run.bits.processed_size(), run.st.written_file_size).map(|_| true);
                }
            }
        } else if let Ok(true) = res {
            self.solid_allowed = true;
        }
        let in_err = run.bits.stream.take_err();
        self.in_processed = run.bits.stream.stream_size();
        self.in_buf = run.bits.stream.into_buf();
        if let Some(e) = in_err {
            return Err(io_to_sz(e));
        }
        res?;
        if early {
            return Ok(());
        }
        if self.st.written_file_size < self.st.unpack_size {
            return Err(data_err());
        }
        if self.st.unsupported_filter {
            return Err(SzError::Unsupported("RAR VM filter".into()));
        }
        Ok(())
    }

    fn in_processed(&self) -> Option<u64> {
        Some(self.in_processed)
    }
}
