# RustyZip

A port of [7-Zip](https://www.7-zip.org/) 26.06 to pure Rust for macOS: the compression engine
(codecs, crypto, all 62 archive formats of `7zz i`) and a GUI that reproduces the Windows 7-Zip
File Manager. Zip, 7z, tar and the disk-image formats add multi-core compression and extraction
beyond what 7-Zip does. Single-threaded encoder output is byte-identical to 7-Zip's; the one
deliberate exception is multi-core Deflate for large zip entries (pigz-style chunks), which
produces a different but standard Deflate stream.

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

Place the 7-Zip 26.06 source in `7z2606-src/` (not included in this repository) and run
`scripts/build_reference.sh` to build `reference/7zz`. Differential tests compare RustyZip's output
(listings, extracted bytes, created archives, console output) with it and are skipped when it is
missing.

```sh
cargo test --workspace --release
scripts/bench.py                  # speed vs 7zz and ditto (Archive Utility)
```

## Performance

Apple M5 Pro (18 cores), zip at default settings (Deflate, level 5), best of 3 wall-clock runs, 20,000
small files (mixed text / binary / incompressible, 59 MiB zipped). Every round trip was verified
identical with `diff -r`.

| Tool | Compress | Extract |
|---|---|---|
| rzz (RustyZip) | 0.62 s | 1.37 s |
| 7zz 26.06 | 0.93 s | 1.92 s |
| ditto (Archive Utility) | 8.31 s | 13.24 s |

Run `scripts/bench.py` for the full set: one 1 GiB file and 7z (LZMA2) in addition to the above.

## License

7-Zip is licensed under the GNU LGPL (with unRAR restriction for RAR code); this port follows the
same terms. Test fixtures under `crates/sz-formats/tests/fixtures` carry their own notices.
