//! Port of 7z2606-src/CPP/7zip/Compress/Rar3Vm.h/.cpp.
//!
//! 7-Zip builds this file without `Z7_RARVM_VM_ENABLE`, so only the standard filters (E8, E8E9,
//! ITANIUM, DELTA, RGB, AUDIO), recognised by the CRC and length of the VM code, are executed.
//! Any other VM program is reported as unsupported, exactly like 7-Zip.

/// CMemBitDecoder
pub struct MemBitDecoder<'a> {
    data: &'a [u8],
    bit_size: u32,
    bit_pos: u32,
}

impl<'a> MemBitDecoder<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        MemBitDecoder { data, bit_size: (data.len() as u32) << 3, bit_pos: 0 }
    }

    pub fn read_bits(&mut self, mut num_bits: u32) -> u32 {
        let mut res = 0u32;
        loop {
            let b = if self.bit_pos < self.bit_size { self.data[(self.bit_pos >> 3) as usize] as u32 } else { 0 };
            let avail = 8 - (self.bit_pos & 7);
            if num_bits <= avail {
                self.bit_pos += num_bits;
                return res | ((b >> (avail - num_bits)) & ((1u32 << num_bits) - 1));
            }
            num_bits -= avail;
            res |= (b & ((1u32 << avail) - 1)) << num_bits;
            self.bit_pos += avail;
        }
    }

    pub fn read_encoded_u32(&mut self) -> u32 {
        let v = self.read_bits(2);
        let mut res = self.read_bits(4 << v);
        if v == 1 && res < 16 {
            res = 0xFFFF_FF00 | (res << 4) | self.read_bits(4);
        }
        res
    }
}

pub const K_NUM_REG_BITS: u32 = 3;
pub const K_NUM_REGS: usize = 1 << K_NUM_REG_BITS;
pub const K_NUM_GP_REGS: usize = K_NUM_REGS - 1;
pub const K_SPACE_SIZE: u32 = 0x40000;
pub const K_SPACE_MASK: u32 = K_SPACE_SIZE - 1;
pub const K_GLOBAL_OFFSET: u32 = 0x3C000;
pub const K_GLOBAL_SIZE: u32 = 0x2000;
pub const K_FIXED_GLOBAL_SIZE: u32 = 64;

pub mod global_offset {
    pub const BLOCK_SIZE: u32 = 0x1C;
    pub const BLOCK_POS: u32 = 0x20;
    pub const EXEC_COUNT: u32 = 0x2C;
    pub const GLOBAL_MEM_OUT_SIZE: u32 = 0x30;
}

#[inline]
pub fn get_u32(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}
#[inline]
pub fn set_u32(p: &mut [u8], v: u32) {
    p[..4].copy_from_slice(&v.to_le_bytes());
}

/// CBlockRef
#[derive(Clone, Copy, Default, Debug)]
pub struct BlockRef {
    pub offset: u32,
    pub size: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum StdFilter {
    E8,
    E8E9,
    Itanium,
    Rgb,
    Audio,
    Delta,
}

struct StdFilterSig {
    length: u32,
    crc: u32,
    kind: StdFilter,
}

static K_STD_FILTERS: [StdFilterSig; 6] = [
    StdFilterSig { length: 53, crc: 0xad576887, kind: StdFilter::E8 },
    StdFilterSig { length: 57, crc: 0x3cd7e57e, kind: StdFilter::E8E9 },
    StdFilterSig { length: 120, crc: 0x3769893f, kind: StdFilter::Itanium },
    StdFilterSig { length: 29, crc: 0x0e06077d, kind: StdFilter::Delta },
    StdFilterSig { length: 149, crc: 0x1c2c5dc8, kind: StdFilter::Rgb },
    StdFilterSig { length: 216, crc: 0xbc85e701, kind: StdFilter::Audio },
];

fn find_standard_filter(code: &[u8]) -> i32 {
    let crc = sz_hash::crc32_update(0, code);
    for (i, sfs) in K_STD_FILTERS.iter().enumerate() {
        if sfs.crc == crc && sfs.length as usize == code.len() {
            return i as i32;
        }
    }
    -1
}

/// CProgram
#[derive(Clone, Debug)]
pub struct Program {
    pub standard_filter_index: i32,
    pub is_supported: bool,
}

impl Default for Program {
    fn default() -> Self {
        Program { standard_filter_index: -1, is_supported: false }
    }
}

impl Program {
    /// `PrepareProgram`
    pub fn prepare(&mut self, code: &[u8]) -> bool {
        self.is_supported = false;
        self.standard_filter_index = -1;
        let mut is_ok = false;
        let xor_sum = code.iter().fold(0u8, |a, &b| a ^ b);
        if xor_sum == 0 && !code.is_empty() {
            self.is_supported = true;
            is_ok = true;
            self.standard_filter_index = find_standard_filter(code);
            if self.standard_filter_index >= 0 {
                return true;
            }
            self.is_supported = false;
        }
        is_ok
    }
}

/// CProgramInitState
#[derive(Clone)]
pub struct ProgramInitState {
    pub init_r: [u32; K_NUM_GP_REGS],
    pub global_data: Vec<u8>,
}

impl Default for ProgramInitState {
    fn default() -> Self {
        // AllocateEmptyFixedGlobal
        ProgramInitState { init_r: [0; K_NUM_GP_REGS], global_data: vec![0; K_FIXED_GLOBAL_SIZE as usize] }
    }
}

/// CVm (standard filters only).
pub struct Vm {
    mem: Vec<u8>,
    r: [u32; K_NUM_REGS + 1],
}

impl Default for Vm {
    fn default() -> Self {
        Self::new()
    }
}

impl Vm {
    pub fn new() -> Self {
        Vm { mem: vec![0; K_SPACE_SIZE as usize + 4], r: [0; K_NUM_REGS + 1] }
    }

    /// `SetMemory`
    pub fn set_memory(&mut self, pos: u32, data: &[u8]) {
        if pos < K_SPACE_SIZE {
            let n = data.len().min((K_SPACE_SIZE - pos) as usize);
            self.mem[pos as usize..pos as usize + n].copy_from_slice(&data[..n]);
        }
    }

    /// `SetMemory` with a source inside VM memory (memmove).
    pub fn move_memory(&mut self, pos: u32, src: u32, size: u32) {
        if pos < K_SPACE_SIZE && pos != src {
            let n = (size.min(K_SPACE_SIZE - pos)) as usize;
            let src = src as usize;
            let n = n.min(self.mem.len() - src);
            self.mem.copy_within(src..src + n, pos as usize);
        }
    }

    pub fn data(&self, offset: u32, size: u32) -> &[u8] {
        &self.mem[offset as usize..(offset + size) as usize]
    }

    fn fixed_global(&self, off: u32) -> u32 {
        get_u32(&self.mem[(K_GLOBAL_OFFSET + off) as usize..])
    }

    fn set_block_pos(&mut self, v: u32) {
        set_u32(&mut self.mem[(K_GLOBAL_OFFSET + global_offset::BLOCK_POS) as usize..], v);
    }

    /// `Execute`. Returns `false` if the filter is not supported or its parameters are invalid.
    pub fn execute(&mut self, prg: &Program, init_state: &ProgramInitState, out_block: &mut BlockRef) -> bool {
        self.r[..K_NUM_GP_REGS].copy_from_slice(&init_state.init_r);
        self.r[K_NUM_REGS - 1] = K_SPACE_SIZE;
        self.r[K_NUM_REGS] = 0;
        let global_size = (init_state.global_data.len() as u32).min(K_GLOBAL_SIZE);
        if global_size != 0 {
            let g = K_GLOBAL_OFFSET as usize;
            self.mem[g..g + global_size as usize].copy_from_slice(&init_state.global_data[..global_size as usize]);
        }
        // StaticData is always empty without the generic VM.
        let res = if prg.standard_filter_index >= 0 {
            self.execute_standard_filter(prg.standard_filter_index as usize)
        } else {
            false
        };
        let mut new_block_pos = self.fixed_global(global_offset::BLOCK_POS) & K_SPACE_MASK;
        let mut new_block_size = self.fixed_global(global_offset::BLOCK_SIZE) & K_SPACE_MASK;
        if new_block_pos + new_block_size >= K_SPACE_SIZE {
            new_block_pos = 0;
            new_block_size = 0;
        }
        out_block.offset = new_block_pos;
        out_block.size = new_block_size;
        res
    }

    fn execute_standard_filter(&mut self, filter_index: usize) -> bool {
        let data_size = self.r[4];
        if data_size >= K_GLOBAL_OFFSET {
            return false;
        }
        match K_STD_FILTERS[filter_index].kind {
            t @ (StdFilter::E8 | StdFilter::E8E9) => {
                e8e9_decode(&mut self.mem, data_size, self.r[6], t == StdFilter::E8E9);
            }
            StdFilter::Itanium => itanium_decode(&mut self.mem, data_size, self.r[6]),
            StdFilter::Delta => {
                if data_size >= K_GLOBAL_OFFSET / 2 {
                    return false;
                }
                let num_channels = self.r[0];
                if num_channels == 0 || num_channels > 1024 {
                    return false;
                }
                self.set_block_pos(data_size);
                delta_decode(&mut self.mem, data_size, num_channels);
            }
            StdFilter::Rgb => {
                if data_size >= K_GLOBAL_OFFSET / 2 || data_size < 3 {
                    return false;
                }
                let width = self.r[0];
                let pos_r = self.r[1];
                if width < 3 || width - 3 > data_size || pos_r > 2 {
                    return false;
                }
                self.set_block_pos(data_size);
                rgb_decode(&mut self.mem, data_size, width, pos_r);
            }
            StdFilter::Audio => {
                if data_size >= K_GLOBAL_OFFSET / 2 {
                    return false;
                }
                let num_channels = self.r[0];
                if num_channels == 0 || num_channels > 128 {
                    return false;
                }
                self.set_block_pos(data_size);
                audio_decode(&mut self.mem, data_size, num_channels);
            }
        }
        true
    }
}

fn e8e9_decode(data: &mut [u8], data_size: u32, file_offset: u32, e9: bool) {
    if data_size <= 4 {
        return;
    }
    let data_size = data_size - 4;
    const K_FILE_SIZE: u32 = 0x100_0000;
    let cmp_mask: u8 = if e9 { 0xFE } else { 0xFF };
    let mut cur_pos: u32 = 0;
    let mut p = 0usize;
    while cur_pos < data_size {
        cur_pos += 1;
        let b = data[p];
        p += 1;
        if (b & cmp_mask) == 0xE8 {
            let offset = cur_pos.wrapping_add(file_offset);
            let addr = get_u32(&data[p..]);
            if addr < K_FILE_SIZE {
                set_u32(&mut data[p..], addr.wrapping_sub(offset));
            } else if (addr & 0x8000_0000) != 0 && (addr.wrapping_add(offset) & 0x8000_0000) == 0 {
                set_u32(&mut data[p..], addr.wrapping_add(K_FILE_SIZE));
            }
            p += 4;
            cur_pos += 4;
        }
    }
}

fn itanium_decode(data: &mut [u8], data_size: u32, file_offset: u32) {
    if data_size <= 21 {
        return;
    }
    let mut file_offset = file_offset >> 4;
    let mut data_size = data_size - 21;
    data_size += 15;
    data_size >>= 4;
    data_size = data_size.wrapping_add(file_offset);
    let mut d = 0usize;
    loop {
        let mut m = (0x334B_0000u32 >> (data[d] & 0x1E)) & 3;
        if m != 0 {
            m += 1;
            loop {
                let p = d + (m as usize * 5 - 8);
                if ((data[p + 3] >> m) & 15) == 5 {
                    const K_MASK: u32 = 0xFFFFF;
                    let mut raw = get_u32(&data[p..]);
                    let mut v = raw >> m;
                    v = v.wrapping_sub(file_offset);
                    v &= K_MASK;
                    raw &= !(K_MASK << m);
                    raw |= v << m;
                    set_u32(&mut data[p..], raw);
                }
                m += 1;
                if m > 4 {
                    break;
                }
            }
        }
        d += 16;
        file_offset = file_offset.wrapping_add(1);
        if file_offset == data_size {
            break;
        }
    }
}

fn delta_decode(data: &mut [u8], data_size: u32, num_channels: u32) {
    let mut src_pos = 0usize;
    let border = (data_size * 2) as usize;
    for cur_channel in 0..num_channels {
        let mut prev_byte = 0u8;
        let mut dest_pos = (data_size + cur_channel) as usize;
        while dest_pos < border {
            prev_byte = prev_byte.wrapping_sub(data[src_pos]);
            src_pos += 1;
            data[dest_pos] = prev_byte;
            dest_pos += num_channels as usize;
        }
    }
}

fn rgb_decode(mem: &mut [u8], data_size: u32, width: u32, pos_r: u32) {
    let ds = data_size as usize;
    let width = width as usize;
    let (src, dest) = mem.split_at_mut(ds);
    let mut s = 0usize;
    for cur_channel in 0..3usize {
        let mut prev_byte = 0u8;
        let mut i = cur_channel;
        while i < ds {
            let predicted: u32;
            if i < width {
                predicted = prev_byte as u32;
            } else {
                let upper_left_byte = dest[i - width] as u32;
                let upper_byte = dest[i - width + 3] as u32;
                let pred = (prev_byte as u32).wrapping_add(upper_byte).wrapping_sub(upper_left_byte);
                let pa = (pred.wrapping_sub(prev_byte as u32) as i32).unsigned_abs();
                let pb = (pred.wrapping_sub(upper_byte) as i32).unsigned_abs();
                let pc = (pred.wrapping_sub(upper_left_byte) as i32).unsigned_abs();
                predicted = if pa <= pb && pa <= pc {
                    prev_byte as u32
                } else if pb <= pc {
                    upper_byte
                } else {
                    upper_left_byte
                };
            }
            prev_byte = (predicted as u8).wrapping_sub(src[s]);
            s += 1;
            dest[i] = prev_byte;
            i += 3;
        }
    }
    if ds < 3 {
        return;
    }
    let border = ds - 2;
    let mut i = pos_r as usize;
    while i < border {
        let g = dest[i + 1];
        dest[i] = dest[i].wrapping_add(g);
        dest[i + 2] = dest[i + 2].wrapping_add(g);
        i += 3;
    }
}

fn audio_decode(mem: &mut [u8], data_size: u32, num_channels: u32) {
    let ds = data_size as usize;
    let (src, dest) = mem.split_at_mut(ds);
    let mut s = 0usize;
    for cur_channel in 0..num_channels as usize {
        let mut prev_byte: u32 = 0;
        let mut prev_delta: u32 = 0;
        let mut dif = [0u32; 7];
        let (mut d1, mut d2, mut d3): (i32, i32, i32) = (0, 0, 0);
        let (mut k1, mut k2, mut k3): (i32, i32, i32) = (0, 0, 0);
        let mut i = cur_channel;
        let mut byte_count: u32 = 0;
        while i < ds {
            d3 = d2;
            d2 = (prev_delta as i32).wrapping_sub(d1);
            d1 = prev_delta as i32;
            let mut predicted = (prev_byte.wrapping_mul(8) as i32)
                .wrapping_add(k1.wrapping_mul(d1))
                .wrapping_add(k2.wrapping_mul(d2))
                .wrapping_add(k3.wrapping_mul(d3)) as u32;
            predicted = (predicted >> 3) & 0xFF;
            let cur_byte = src[s] as u32;
            s += 1;
            predicted = predicted.wrapping_sub(cur_byte);
            dest[i] = predicted as u8;
            prev_delta = ((predicted.wrapping_sub(prev_byte) as u8) as i8) as i32 as u32;
            prev_byte = predicted;
            let d = ((cur_byte as u8 as i8) as i32) << 3;
            let a = |x: i32| x.unsigned_abs();
            dif[0] = dif[0].wrapping_add(a(d));
            dif[1] = dif[1].wrapping_add(a(d.wrapping_sub(d1)));
            dif[2] = dif[2].wrapping_add(a(d.wrapping_add(d1)));
            dif[3] = dif[3].wrapping_add(a(d.wrapping_sub(d2)));
            dif[4] = dif[4].wrapping_add(a(d.wrapping_add(d2)));
            dif[5] = dif[5].wrapping_add(a(d.wrapping_sub(d3)));
            dif[6] = dif[6].wrapping_add(a(d.wrapping_add(d3)));
            if (byte_count & 0x1F) == 0 {
                let mut min_dif = dif[0];
                let mut num_min_dif = 0;
                dif[0] = 0;
                for j in 1..7 {
                    if dif[j] < min_dif {
                        min_dif = dif[j];
                        num_min_dif = j;
                    }
                    dif[j] = 0;
                }
                match num_min_dif {
                    1 if k1 >= -16 => k1 -= 1,
                    2 if k1 < 16 => k1 += 1,
                    3 if k2 >= -16 => k2 -= 1,
                    4 if k2 < 16 => k2 += 1,
                    5 if k3 >= -16 => k3 -= 1,
                    6 if k3 < 16 => k3 += 1,
                    _ => {}
                }
            }
            i += num_channels as usize;
            byte_count += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mem_bit_decoder() {
        let data = [0b1011_0011u8, 0b0101_0101];
        let mut d = MemBitDecoder::new(&data);
        assert_eq!(d.read_bits(3), 0b101);
        assert_eq!(d.read_bits(7), 0b1_0011_01);
        assert_eq!(d.read_bits(10), 0b01_0101 << 4);
    }

    #[test]
    fn delta_filter() {
        let mut vm = Vm::new();
        let mut prg = Program::default();
        prg.standard_filter_index = 3; // DELTA
        prg.is_supported = true;
        let mut st = ProgramInitState::default();
        st.init_r[0] = 1;
        st.init_r[4] = 4;
        set_u32(&mut st.global_data[global_offset::BLOCK_SIZE as usize..], 4);
        vm.set_memory(0, &[0xFF, 0xFF, 0xFF, 0xFF]);
        let mut out = BlockRef::default();
        assert!(vm.execute(&prg, &st, &mut out));
        assert_eq!((out.offset, out.size), (4, 4));
        assert_eq!(vm.data(4, 4), &[1, 2, 3, 4]);
    }
}
