//! Port of 7z2606-src/CPP/7zip/Archive/7z/7zHandlerOut.cpp.

use super::handler::SevenZHandler;
use sz_core::stream::WriteSeek;
use sz_core::{OutArchive, PropValue, Result, SzError, UpdateCallback, UpdateItem};

pub struct OutHandler {
    crc_size: u32,
}

impl OutHandler {
    pub fn new() -> Self {
        OutHandler { crc_size: 4 }
    }
    pub fn crc_size(&self) -> u32 {
        self.crc_size
    }
}

impl OutArchive for SevenZHandler {
    fn set_properties(&mut self, _props: &[(String, PropValue)]) -> Result<()> {
        Ok(())
    }
    fn update(&mut self, _out: &mut dyn WriteSeek, _items: &[UpdateItem], _cb: &dyn UpdateCallback) -> Result<()> {
        Err(SzError::Unsupported("7z update".into()))
    }
}
