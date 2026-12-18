//! Port of 7z2606-src/CPP/7zip/Archive/7z/7zCompressionMode.h.

use crate::common::method_props::MethodProps;

/// CMethodFull.
#[derive(Debug, Clone, Default)]
pub struct MethodFull {
    pub props: MethodProps,
    pub id: u64,
    pub num_streams: u32,
    pub num_threads: u32,
    pub set_num_threads: bool,
}

impl MethodFull {
    pub fn new(id: u64, num_streams: u32) -> Self {
        MethodFull { props: MethodProps::default(), id, num_streams, num_threads: 1, set_num_threads: false }
    }
    pub fn is_simple_coder(&self) -> bool {
        self.num_streams == 1
    }
}

/// CBond2.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Bond2 {
    pub out_coder: u32,
    pub out_stream: u32,
    pub in_coder: u32,
}

/// CCompressionMethodMode.
#[derive(Debug, Clone)]
pub struct CompressionMethodMode {
    pub methods: Vec<MethodFull>,
    pub bonds: Vec<Bond2>,
    pub default_method_was_inserted: bool,
    pub filter_was_inserted: bool,
    pub password_is_defined: bool,
    pub memory_usage_limit_was_set: bool,
    pub num_threads_was_forced: bool,
    pub multi_thread_mixer: bool,
    pub num_threads: u32,
    pub password: String,
    pub memory_usage_limit: u64,
}

impl Default for CompressionMethodMode {
    fn default() -> Self {
        CompressionMethodMode {
            methods: Vec::new(),
            bonds: Vec::new(),
            default_method_was_inserted: false,
            filter_was_inserted: false,
            password_is_defined: false,
            memory_usage_limit_was_set: false,
            num_threads_was_forced: false,
            multi_thread_mixer: true,
            num_threads: 1,
            password: String::new(),
            memory_usage_limit: 1 << 30,
        }
    }
}

impl CompressionMethodMode {
    pub fn is_there_bond_to_coder(&self, coder_index: u32) -> bool {
        self.bonds.iter().any(|b| b.in_coder == coder_index)
    }
    pub fn is_empty(&self) -> bool {
        self.methods.is_empty() && !self.password_is_defined
    }
}
