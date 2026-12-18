//! RustyZip core: the 7-Zip archive/codec interfaces ported to Rust.
//!
//! Ported from 7z2606-src/CPP/7zip/{IStream.h, ICoder.h, PropID.h, Archive/IArchive.h}.

pub mod archive;
pub mod codec;
pub mod error;
pub mod prop;
pub mod registry;
pub mod stream;
pub mod time;
pub mod util;

pub use archive::{
    AskMode, ExternalFile, ExtractCallback, InArchive, NoOpenCallback, OpenCallback, OutArchive, Progress, PropSlot, UpdateCallback,
    UpdateItem,
};
pub use codec::{CoderProgress, CoderPropId, Decoder, Encoder, Filter, Hasher};
pub use error::{OpResult, Result, SzError};
pub use prop::{PropId, PropValue};
pub use registry::{ArcInfo, CodecInfo, HashInfo, IsArcResult};
pub use stream::{InStream, InStreamReader, InStreamRef, ReadSeek, WriteSeek};
pub use time::FileTime;
