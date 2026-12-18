//! Port of CCachedInStream from 7z2606-src/CPP/7zip/Common/StreamObjects.cpp: a direct-mapped
//! cache of fixed-size blocks over a "read block N" function (used by the SquashFS and CramFS
//! item streams).

use sz_core::Result;

const EMPTY_TAG: u64 = u64::MAX;

pub struct BlockCache {
    block_size_log: u32,
    num_blocks_log: u32,
    data: Vec<u8>,
    tags: Vec<u64>,
    size: u64,
}

impl BlockCache {
    /// `Alloc(blockSizeLog, numBlocksLog)` + `Init(size)`.
    pub fn new(block_size_log: u32, num_blocks_log: u32, size: u64) -> Self {
        let n = 1usize << num_blocks_log;
        BlockCache {
            block_size_log,
            num_blocks_log,
            data: vec![0u8; n << block_size_log],
            tags: vec![EMPTY_TAG; n],
            size,
        }
    }

    /// `Read` at `pos`. `read_block(index, dest)` fills `dest` (whose length is the block size,
    /// or less for the last block).
    pub fn read(
        &mut self,
        mut pos: u64,
        buf: &mut [u8],
        read_block: &mut dyn FnMut(u64, &mut [u8]) -> Result<()>,
    ) -> Result<usize> {
        if buf.is_empty() || pos >= self.size {
            return Ok(0);
        }
        let total = (buf.len() as u64).min(self.size - pos) as usize;
        let mut done = 0usize;
        let bs = 1usize << self.block_size_log;
        while done < total {
            let tag = pos >> self.block_size_log;
            let ci = (tag as usize) & ((1usize << self.num_blocks_log) - 1);
            let start = ci << self.block_size_log;
            if self.tags[ci] != tag {
                self.tags[ci] = EMPTY_TAG;
                let rem_in_block = self.size - (tag << self.block_size_log);
                let block_size = (bs as u64).min(rem_in_block) as usize;
                read_block(tag, &mut self.data[start..start + block_size])?;
                self.tags[ci] = tag;
            }
            let offset = (pos as usize) & (bs - 1);
            let cur = (total - done).min(bs - offset);
            buf[done..done + cur].copy_from_slice(&self.data[start + offset..start + offset + cur]);
            done += cur;
            pos += cur as u64;
        }
        Ok(done)
    }
}
