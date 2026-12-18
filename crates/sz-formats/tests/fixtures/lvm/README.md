# LVM fixtures

`lvm.raw.gz`: `gzip -9 -n` of `test_data/lvm.raw` from the dfVFS project
(https://github.com/log2timeline/dfvfs, fetched at commit 4699b0cb7b5804e4176530b88b66af2e12b5f07f, last changed in commit
10f89795bea1405546ae4794dea586e129094d84), licensed under the Apache License 2.0.
10 MiB LVM2 physical volume (made with LVM2 2.03.11): volume group `test_volume_group`, two
4 MiB linear logical volumes, ext2 in the first one.
SHA-256 of the uncompressed image: 565f564cd35e6ee304ea810631d52223e1ee3bb61d92ff1cd035c5a25f59e43e.

The reference 7zz build has no LVM handler, so `tests/lvm_read.rs` checks the values that
LvmHandler.cpp computes (it opens only a volume group named `VolGroup00`, so the test also
renames the group and re-signs the metadata CRCs).
