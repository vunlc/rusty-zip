//! Port of 7z2606-src/CPP/7zip/Archive/MbrHandler.cpp (handler: see `handler`), plus the shared
//! container base `handler_cont` (HandlerCont.cpp) used by the other container/image handlers.

pub mod handler_cont;
pub use handler_cont::*;
