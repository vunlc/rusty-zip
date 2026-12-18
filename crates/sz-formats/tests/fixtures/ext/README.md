# ext fixtures

Generated locally with `mke2fs 1.47.2` (Android SDK platform-tools build of e2fsprogs) using
`-d <dir>` to populate; contents are synthetic test data (no third-party content).

- `ext2_1k.img` (800 KiB): `mke2fs -t ext2 -b 1024 -I 128 -L ext2vol -U 11111111-2222-3333-4444-555555555555`
  — block map with single + double indirect blocks, sparse file (holes in direct blocks), fast and
  slow symlinks, symlink to a directory, hard link, empty file/dir, UTF-8 name.
- `ext4_small.img` (960 KiB): `mke2fs -t ext4 -b 4096 -I 256 -N 256 -O ^has_journal,metadata_csum,64bit -L ext4vol`
  — extents, 64-bit group descriptors, metadata_csum, file with extent holes, 150-entry directory.

Larger ext2/ext3/ext4 images (multi-group, journal, inline_data, fully sparse files) are generated at
test time when `mke2fs` is available.
