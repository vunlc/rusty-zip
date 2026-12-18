# CHM test fixture

`testChm.chm` is `testChm.chm` from the Apache Tika test documents
(https://github.com/apache/tika, `tika-parsers/.../test-documents/testChm.chm`),
distributed under the Apache License 2.0. It is an LZX-compressed (LZX:16) CHM v3 file
with 90 files in 2 folders (352871 bytes unpacked).

`reference/7zz l -slt` / `7zz x` are the oracle (see `../../chm_read.rs`). No HxS (ITOL/ITLS)
sample is available; the Hxs registration shares the CHM handler code.
