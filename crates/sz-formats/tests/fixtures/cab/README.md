# CAB test fixtures

These cabinets come from libarchive's public test suite
(https://github.com/libarchive/libarchive/tree/master/libarchive/test, files
`test_read_format_cab_*.cab.uu` and `test_fuzz.cab.uu`), uudecoded unchanged.
They are libarchive test data, distributed under libarchive's BSD 2-clause license.

Methods covered: None (`_1`, `_multi.p1/p2`, `_skip_across_folders`), MSZIP (`_2`),
LZX:15/18 (`_3`, `_filename_cp932`, `_lzx_*`, `test_fuzz`). Damaged on purpose:
`_lzx_16bit`, `_lzx_invalid_history` (data errors), `_lzx_oob`, `_skip_malformed`
(not openable). No Quantum cabinet is available, so the Quantum decoder (sz-lzx `quantum.rs`)
is currently untested.

`reference/7zz l -slt`, `7zz t` and `7zz x` are the oracle (see `../../cab_read.rs`).
