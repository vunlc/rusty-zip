//! Port of 7z2606-src/CPP/7zip/Archive/Cab/CabHeader.{h,cpp}.

pub const MARKER_SIZE: usize = 8;
pub const MARKER: [u8; MARKER_SIZE] = [b'M', b'S', b'C', b'F', 0, 0, 0, 0];

pub mod arc_flags {
    pub const PREV_CABINET: u32 = 1;
    pub const NEXT_CABINET: u32 = 2;
    pub const RESERVE_PRESENT: u32 = 4;
}

pub mod method {
    pub const NONE: u8 = 0;
    pub const MS_ZIP: u8 = 1;
    pub const QUANTUM: u8 = 2;
    pub const LZX: u8 = 3;
}

pub const FILE_NAME_IS_UTF8_MASK: u16 = 0x80;

pub mod folder_index {
    pub const CONTINUED_FROM_PREV: u16 = 0xFFFD;
    pub const CONTINUED_TO_NEXT: u16 = 0xFFFE;
    pub const CONTINUED_PREV_AND_NEXT: u16 = 0xFFFF;
}
