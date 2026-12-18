//! Port of 7z2606-src/CPP/7zip/Compress/DeflateConst.h

pub const K_NUM_HUFFMAN_BITS: u32 = 15;

pub const K_HISTORY_SIZE32: u32 = 1 << 15;
pub const K_HISTORY_SIZE64: u32 = 1 << 16;

pub const K_DIST_TABLE_SIZE32: usize = 30;
pub const K_DIST_TABLE_SIZE64: usize = 32;

pub const K_NUM_LEN_SYMBOLS32: u32 = 256;
pub const K_NUM_LEN_SYMBOLS64: u32 = 255; // don't change it. It must be <= 255.
pub const K_NUM_LEN_SYMBOLS_MAX: usize = K_NUM_LEN_SYMBOLS32 as usize;

pub const K_NUM_LEN_SLOTS: usize = 29;

pub const K_FIXED_DIST_TABLE_SIZE: usize = 32;
pub const K_FIXED_LEN_TABLE_SIZE: usize = 31;

pub const K_SYMBOL_END_OF_BLOCK: usize = 0x100;
pub const K_SYMBOL_MATCH: usize = K_SYMBOL_END_OF_BLOCK + 1;

pub const K_MAIN_TABLE_SIZE: usize = K_SYMBOL_MATCH + K_NUM_LEN_SLOTS;
pub const K_FIXED_MAIN_TABLE_SIZE: usize = K_SYMBOL_MATCH + K_FIXED_LEN_TABLE_SIZE;

pub const K_LEVEL_TABLE_SIZE: usize = 19;

pub const K_TABLE_DIRECT_LEVELS: usize = 16;
pub const K_TABLE_LEVEL_REP_NUMBER: usize = K_TABLE_DIRECT_LEVELS;
pub const K_TABLE_LEVEL0_NUMBER: usize = K_TABLE_LEVEL_REP_NUMBER + 1;
pub const K_TABLE_LEVEL0_NUMBER2: usize = K_TABLE_LEVEL0_NUMBER + 1;

pub const K_LEVEL_MASK: u32 = 0xF;

pub const K_LEN_START32: [u8; K_FIXED_LEN_TABLE_SIZE] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 255, 0,
    0,
];
pub const K_LEN_START64: [u8; K_FIXED_LEN_TABLE_SIZE] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 0, 0, 0,
];

pub const K_LEN_DIRECT_BITS32: [u8; K_FIXED_LEN_TABLE_SIZE] =
    [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0, 0, 0];
pub const K_LEN_DIRECT_BITS64: [u8; K_FIXED_LEN_TABLE_SIZE] =
    [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 16, 0, 0];

pub const K_DIST_START: [u32; K_DIST_TABLE_SIZE64] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144,
    8192, 12288, 16384, 24576, 32768, 49152,
];
pub const K_DIST_DIRECT_BITS: [u8; K_DIST_TABLE_SIZE64] =
    [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14];

pub const K_LEVEL_DIRECT_BITS: [u8; 3] = [2, 3, 7];

pub const K_CODE_LENGTH_ALPHABET_ORDER: [u8; K_LEVEL_TABLE_SIZE] =
    [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

pub const K_MATCH_MIN_LEN: u32 = 3;
pub const K_MATCH_MAX_LEN32: u32 = K_NUM_LEN_SYMBOLS32 + K_MATCH_MIN_LEN - 1; // 256 + 2
pub const K_MATCH_MAX_LEN64: u32 = K_NUM_LEN_SYMBOLS64 + K_MATCH_MIN_LEN - 1; // 255 + 2
pub const K_MATCH_MAX_LEN: u32 = K_MATCH_MAX_LEN32;

pub const K_FINAL_BLOCK_FIELD_SIZE: u32 = 1;
pub const K_NOT_FINAL_BLOCK: u32 = 0;
pub const K_FINAL_BLOCK: u32 = 1;

pub const K_BLOCK_TYPE_FIELD_SIZE: u32 = 2;
pub const K_BLOCK_STORED: u32 = 0;
pub const K_BLOCK_FIXED_HUFFMAN: u32 = 1;
pub const K_BLOCK_DYNAMIC_HUFFMAN: u32 = 2;

pub const K_NUM_LEN_CODES_FIELD_SIZE: u32 = 5;
pub const K_NUM_DIST_CODES_FIELD_SIZE: u32 = 5;
pub const K_NUM_LEVEL_CODES_FIELD_SIZE: u32 = 4;

pub const K_NUM_LIT_LEN_CODES_MIN: usize = 257;
pub const K_NUM_DIST_CODES_MIN: usize = 1;
pub const K_NUM_LEVEL_CODES_MIN: usize = 4;

pub const K_LEVEL_FIELD_SIZE: u32 = 3;

pub const K_STORED_BLOCK_LENGTH_FIELD_SIZE: u32 = 16;

/// CLevels.
#[derive(Clone, Copy)]
pub struct Levels {
    pub lit_len_levels: [u8; K_FIXED_MAIN_TABLE_SIZE],
    pub dist_levels: [u8; K_FIXED_DIST_TABLE_SIZE],
}

impl Default for Levels {
    fn default() -> Self {
        Levels { lit_len_levels: [0; K_FIXED_MAIN_TABLE_SIZE], dist_levels: [0; K_FIXED_DIST_TABLE_SIZE] }
    }
}

impl Levels {
    pub fn sub_clear(&mut self) {
        for v in &mut self.lit_len_levels[K_NUM_LIT_LEN_CODES_MIN..] {
            *v = 0;
        }
        self.dist_levels = [0; K_FIXED_DIST_TABLE_SIZE];
    }

    pub fn set_fixed_levels(&mut self) {
        let l = &mut self.lit_len_levels;
        l[..144].fill(8);
        l[144..256].fill(9);
        l[256..280].fill(7);
        l[280..288].fill(8);
        // test it: InfoZip only uses kDistTableSize
        self.dist_levels = [5; K_FIXED_DIST_TABLE_SIZE];
    }
}
