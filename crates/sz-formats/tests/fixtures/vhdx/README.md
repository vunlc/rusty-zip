# VHDX fixtures

Files from `test_data/` of the dfVFS project (https://github.com/log2timeline/dfvfs, fetched at
commit 4699b0cb7b5804e4176530b88b66af2e12b5f07f), licensed under the Apache License 2.0, each compressed with `gzip -9 -n`.
Used by `dfvfs_images_match_7zz` in `tests/vhdx_read.rs`.

| File | Last changed in dfVFS commit | SHA-256 of the uncompressed file | Contents |
|---|---|---|---|
| `ext2.vhdx.gz` | 10f89795bea1405546ae4794dea586e129094d84 | d729323aafb2a7473e39abe9382076014d99a0c16e8333b9decbd81d355b1087 | QEMU v5.2.0 dynamic VHDX (8 MiB blocks), 4 MiB ext2 |
| `fat-parent.vhdx.gz` | d29880029316d846329150f3e8c2a2dcc35368a5 | 4b2a44f5db544a36c234c2901263107ca18618988c41f6a92b9e264ca8c955ff | Windows 10 fixed VHDX, MBR + FAT |
| `fat-differential.vhdx.gz` | d29880029316d846329150f3e8c2a2dcc35368a5 | 6e8d17db1be6c7390c2123f4c46ce57e9ad8391b2a74841973e0d07293bcb873 | Windows 10 differencing VHDX; parent `fat-parent.vhdx` |

The tests write each file back under its original name: the differencing image finds its parent
by name.
