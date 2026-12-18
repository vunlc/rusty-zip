//! Port of 7z2606-src/CPP/7zip/Common/MethodProps.{h,cpp}: the port lives in
//! `sz_codecs::method_props` (sz-formats depends on sz-codecs); this module re-exports it under
//! the path the handlers use.

pub use sz_codecs::method_props::*;
