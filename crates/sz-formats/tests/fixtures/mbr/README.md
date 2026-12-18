# MBR fixtures

Files from `test_data/` of the dfVFS project (https://github.com/log2timeline/dfvfs, fetched at
commit 4699b0cb7b5804e4176530b88b66af2e12b5f07f), licensed under the Apache License 2.0, each compressed with `gzip -9 -n`.
Used by `dfvfs_images_match_7zz` in `tests/mbr_read.rs`.

| File | Last changed in dfVFS commit | SHA-256 of the uncompressed file | Contents |
|---|---|---|---|
| `mbr.raw.gz` | 10f89795bea1405546ae4794dea586e129094d84 | 94e2ddff3cae988c24ccb04f5e8302d161b4195a1e6ff60084225c44fb6076ba | 4 MiB disk, a primary and a logical (extended) Linux partition |
| `gpt_in_mbr.raw.gz` | d365f334da42169276e2083a27f75bc2afa48ea8 | d9081443b371175a419dda92860909e193c2ac69ae319e91dea47941eca17747 | 8 MiB disk, a Linux MBR partition that holds a GPT disk |
