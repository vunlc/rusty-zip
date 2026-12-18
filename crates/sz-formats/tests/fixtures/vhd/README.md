# VHD fixtures

Files from `test_data/` of the dfVFS project (https://github.com/log2timeline/dfvfs, fetched at
commit 4699b0cb7b5804e4176530b88b66af2e12b5f07f), licensed under the Apache License 2.0, each compressed with `gzip -9 -n`.
Used by `dfvfs_images_match_7zz` in `tests/vhd_read.rs`.

| File | Last changed in dfVFS commit | SHA-256 of the uncompressed file | Contents |
|---|---|---|---|
| `ext2.vhd.gz` | 10f89795bea1405546ae4794dea586e129094d84 | 225f16a8d65ba442fbd9958606b60bb6001b33be024b90661baffd67f3210230 | qemu 5.3 dynamic VHD, 4 MiB ext2 |
| `ntfs-parent.vhd.gz` | fc33aa14fec4d7b9aa18210b7bb7f29a995b2658 | d63dae47d313b4e5579f236c0c6277bff9f8b047630bd77a4842659f408d8ea8 | Windows 10 fixed VHD, MBR + NTFS |
| `ntfs-differential.vhd.gz` | fc33aa14fec4d7b9aa18210b7bb7f29a995b2658 | d7fab76041754c582111087449abcfc43c4a859d2449f1b2334b45b81d43393b | Windows 10 differencing VHD; parent `ntfs-parent.vhd` |
| `image.vhd.gz` | 7b6415f0754511d9ffb42cd3cb8774e0e4d21930 | 6438e92bda74f4f2f190cc665ffa5179174a8d614a2e6a38d5eb3a794642a8a8 | qemu dynamic VHD whose footer checksum is wrong; 7-Zip does not open it as VHD |

The tests write each file back under its original name: the differencing image finds its parent
by name.
