# SquashFS / CramFS fixtures

Generated for this project (no third-party content; the file data is synthetic text/random bytes).

* `v4_*.squashfs`, `../cramfs/*.cramfs`: `gen.sh`, run in `alpine:latest` (squashfs-tools 4.x,
  util-linux mkfs.cramfs):
  `docker run --rm -v "$PWD":/w -v "$PWD/out":/out alpine:latest sh /w/gen.sh`
  - `v4_{gzip,lzo,xz,zstd,lz4}.squashfs`: `-b 4096`, fragments, symlinks, hard link, UTF-8 name,
    empty file/dir, 300 KB file. LZ4 is not supported by 7-Zip (open must fail).
  - `v4_gzip_128k.squashfs`: default 128 KiB blocks; `v4_gzip_nofrag`: `-no-fragments`;
    `v4_gzip_uncomp`: `-noI -noD -noF -noX` (all metadata/data stored).
  - `le.cramfs`, `be.cramfs` (`-N big`), `b8k.cramfs` (`-b 8192`: 7-Zip assumes 4 KiB pages, so
    multi-page files are "Unsupported Method" in 7-Zip too).
* `v3_{le,be,le_nofrag}.squashfs`: `gen_v3.sh` with squashfs-tools 3.3 from Debian lenny
  (`debian/eol:lenny`, packages from archive.debian.org), source tree of small synthetic files.
* LZMA variants (method 2 and "LZMA Spec") are built at test time (`tests/squashfs_lzma.rs`).

Expected results come from `reference/7zz` at test time.
