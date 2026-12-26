# RustyZip

A port of [7-Zip](https://www.7-zip.org/) 26.06 to pure Rust for macOS: the compression engine
(codecs, crypto, all 62 archive formats of `7zz i`) and a GUI that reproduces the Windows 7-Zip
File Manager. Zip, 7z, tar and the disk-image formats add multi-core compression and extraction
beyond what 7-Zip does. Single-threaded encoder output is byte-identical to 7-Zip's. Multi-core
output differs in two deliberate ways: Deflate for large zip entries is split into pigz-style
chunks (a different but standard Deflate stream), and 7z LZMA2 uses smaller blocks, never below
the dictionary size, so that every core gets one. The second gives the same bytes as 7-Zip run
with that block size set explicitly (`-m0=LZMA2:c=...`).

See `docs/superpowers/specs/2026-12-18-rusty-zip-design.md` for the design and
`docs/INTEGRATION-TODO.md` for known gaps.

## Build and run

Built and tested with Rust 1.100 (edition 2024) on macOS 27, Apple silicon.

```sh
scripts/bundle.sh                 # builds dist/RustyZip.app (ad-hoc signed)
open dist/RustyZip.app            # or: open -a dist/RustyZip.app archive.zip

cargo build --release -p rzz      # command-line tool, 7zz-compatible
target/release/rzz a -tzip out.zip folder/
target/release/rzz x archive.7z -ooutdir
target/release/rzz l -slt image.dmg
```

## Layout

- `crates/sz-core` — archive/codec interfaces (IArchive, ICoder, streams, properties)
- `crates/sz-hash`, `sz-crypto` — checksums and encryption
- `crates/sz-deflate`, `sz-lzma`, `sz-lzfind`, `sz-bzip2`, `sz-ppmd`, `sz-filters`, `sz-xz`, `sz-zstd`,
  `sz-implode`, `sz-rar`, `sz-lzx`, `sz-lzfse` — codecs
- `crates/sz-codecs` — codec registry
- `crates/sz-formats` — archive format handlers
- `crates/sz-ui-common` — extract/update/open/hash/benchmark logic shared by CLI and GUI
- `crates/rzz` — command-line tool (7zz-compatible: `a u d rn t x e l h b i`)
- `crates/rustyzip` — the GUI application

## Testing against 7-Zip

The 7-Zip 26.06 source is a git submodule in `7z2606-src/`. Fetch it with
`git submodule update --init`, then run `scripts/build_reference.sh` to build `reference/7zz`.
Differential tests compare RustyZip's output
(listings, extracted bytes, created archives, console output) with it and are skipped when it is
missing.

```sh
cargo test --workspace --release
scripts/bench.py                  # speed vs 7zz and ditto (Archive Utility)
```

## Performance

Apple M5 Pro (18 cores), default settings for each tool (zip: Deflate level 5; 7z: LZMA2 level 5),
best of 3 wall-clock runs from a single run of `scripts/bench.py`. The small-file set is 20,000
files of mixed text, binary and incompressible data (163 MiB); the large file is 1 GiB of mixed
data. Every round trip was verified identical with `diff -r`. `ditto` is the engine behind
Archive Utility and only writes zip.

| Data | Format | Tool | Compress | Extract | Archive size | Round trip |
|---|---|---|---|---|---|---|
| 20,000 small files | zip | rzz | 0.65 s | 0.92 s | 59.5 MiB | identical |
| 20,000 small files | zip | 7zz | 0.93 s | 2.16 s | 59.5 MiB | identical |
| 20,000 small files | zip | ditto | 8.45 s | 12.22 s | 66.0 MiB | identical |
| 20,000 small files | 7z | rzz | 11.42 s | 1.69 s | 49.9 MiB | identical |
| 20,000 small files | 7z | 7zz | 36.92 s | 2.28 s | 49.9 MiB | identical |
| 1024 MiB file | zip | rzz | 5.30 s | 0.23 s | 453.2 MiB | identical |
| 1024 MiB file | zip | 7zz | 77.07 s | 1.83 s | 452.6 MiB | identical |
| 1024 MiB file | zip | ditto | 31.50 s | 0.66 s | 475.3 MiB | identical |
| 1024 MiB file | 7z | rzz | 33.83 s | 0.29 s | 289.6 MiB | identical |
| 1024 MiB file | 7z | 7zz | 38.80 s | 0.41 s | 288.7 MiB | identical |

Small-file 7z is the case 7-Zip leaves on one core: its automatic LZMA2 block (4 x the 32 MiB
dictionary) splits 163 MiB into only two blocks. rzz uses dictionary-sized blocks there, for
3.2x the speed and an archive of the same size. With `-mmt1` both tools write the same bytes.

A large zip entry is one Deflate stream, which 7-Zip and Archive Utility decode on one core. rzz
decodes it on all cores (the pugz / rapidgzip technique: workers start mid-stream at block
boundaries they find, and one pass fills in the 32 KiB of history they could not see), for any
zip, whoever made it. The extracted bytes are the same as from sequential decoding.

Extracting many small files is bound by file creation in the macOS kernel, not by decoding. rzz
creates files without holding a global lock and with fewer system calls per file, and uses at
most 6 workers for archives of small items, beyond which APFS gets slower. Without `-y` (and in
the GUI, which asks before overwriting) extraction is still parallel when the output folder
starts empty, because no prompt can then occur. Items that share an output path or are hard links
to each other are always extracted in order, as 7-Zip does.

## License

7-Zip is licensed under the GNU LGPL (with unRAR restriction for RAR code); this port follows the
same terms. Test fixtures under `crates/sz-formats/tests/fixtures` carry their own notices.
