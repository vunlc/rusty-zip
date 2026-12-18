# NTFS fixtures

`dfvfs_ntfs.raw.gz` — gzip (`gzip -9 -n`) of `test_data/ntfs.raw` from the dfVFS project
(https://github.com/log2timeline/dfvfs, last changed in commit
3db7dca0b98642b7b9a00e77fac3329c018f3727), licensed under the Apache License 2.0.
The image was produced by dfVFS's `utils/generate_test_data_linux.sh` (mkntfs + ntfs-3g):
4 MiB NTFS 3.1 volume "ntfs_test" with `a_directory/{a_file,another_file}`, `passwords.txt`
and the symbolic link `a_link`.
SHA-256 of the uncompressed image: 28a2f08b20d39c09e5f6b88f568fa863866b45b2e04b66bcbea33177cff88714.

The other NTFS images used by `tests/ntfs_read.rs` are built at test time by a test-only writer.
