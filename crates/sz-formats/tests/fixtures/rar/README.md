# RAR test fixtures

These archives come from libarchive's public test suite
(https://github.com/libarchive/libarchive/tree/master/libarchive/test, files
`test_read_format_rar*.rar.uu`), uudecoded, with the `test_read_format_` prefix removed.
They are libarchive test data, distributed under libarchive's BSD 2-clause license.

`reference/7zz l -slt`, `7zz t` and `7zz x` are the oracle for the expected listing,
per-item results and extracted bytes (see `crates/sz-formats/tests/rar_*.rs`).
Passwords used by the encrypted fixtures: `password` (rar4_*/rar5_*encrypted*),
`ppmd_lzss_conversion` etc. need none.
