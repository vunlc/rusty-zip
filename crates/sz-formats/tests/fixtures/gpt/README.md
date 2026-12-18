# GPT fixtures

Files from `test_data/` of the dfVFS project (https://github.com/log2timeline/dfvfs, fetched at
commit 4699b0cb7b5804e4176530b88b66af2e12b5f07f), licensed under the Apache License 2.0, each compressed with `gzip -9 -n`.
Used by `dfvfs_images_match_7zz` in `tests/gpt_read.rs`.

| File | Last changed in dfVFS commit | SHA-256 of the uncompressed file | Contents |
|---|---|---|---|
| `gpt.raw.gz` | 10f89795bea1405546ae4794dea586e129094d84 | d5337855c2662f54bc81a8068081e71a74b6313814f29d4c52d7b16e623d9b8c | 4 MiB disk, two Linux partitions in entries 0 and 1 |
| `gpt_non_sequential.raw.gz` | e71479a444d4a9fecfb5cd5ab32abb96af3ee76a | 5515abbd2e25c1fe8c7a31ff42bbddf379ee13456cddac8076e97fff240aacdb | 4 MiB disk, two Linux partitions in entries 0 and 2 |
