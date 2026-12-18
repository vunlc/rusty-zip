//! Port of 7z2606-src/CPP/7zip/Archive/Common/* helpers shared by handlers
//! (ItemNameUtils, HandlerOut, ParseProperties, OutStreamWithCRC, InStreamWithCRC), of
//! CPP/7zip/Common/InOutTempBuffer.cpp and of
//! CPP/7zip/Common/MethodProps.cpp (method property parsing used by HandlerOut) and
//! CPP/7zip/Common/ProgressMt.cpp.

pub mod crc;
pub mod handler_out;
pub mod in_out_temp_buffer;
pub mod in_stream_with_crc;
pub mod item_name_utils;
pub mod method_props;
pub mod out_stream_with_crc;
pub mod progress_mt;
pub mod sys;
pub mod utf_convert;

pub use handler_out::{CommonMethodProps, HandlerTimeOptions, MultiMethodProps, parse_size_string};
pub use in_stream_with_crc::SequentialInStreamWithCrc;
pub use method_props::{MethodProps, OneMethodInfo, Prop};
pub use out_stream_with_crc::OutStreamWithCrc;
