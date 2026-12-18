# RustyZip

A port of [7-Zip](https://www.7-zip.org/) 26.06 to pure Rust for macOS: the compression engine
(codecs, crypto, archive formats) and a GUI that reproduces the Windows 7-Zip File Manager.
Zip handling adds multi-core compression and extraction beyond what 7-Zip does.

Work in progress — see `docs/superpowers/specs/2026-12-18-rusty-zip-design.md` for the design and
`docs/superpowers/plans/` for the implementation plans.

## Layout

- `crates/sz-core` — archive/codec interfaces (IArchive, ICoder, streams, properties)
- `crates/sz-hash`, `sz-crypto` — checksums and encryption
- `crates/sz-deflate`, `sz-lzma`, `sz-lzfind`, `sz-bzip2`, `sz-ppmd`, `sz-filters`, `sz-xz`, `sz-zstd`,
  `sz-implode`, `sz-rar`, `sz-lzx`, `sz-lzfse` — codecs
- `crates/sz-codecs` — codec registry
- `crates/sz-formats` — archive format handlers
- `crates/sz-ui-common` — extract/update/open logic shared by CLI and GUI
- `crates/rzz` — command-line tool (7zz-compatible subset)
- `crates/rustyzip` — the GUI application

## Testing against 7-Zip

Place the 7-Zip 26.06 source in `7z2606-src/` (not included in this repository) and run
`scripts/build_reference.sh` to build `reference/7zz`. Differential tests compare RustyZip's output
with it and are skipped when it is missing.

## License

7-Zip is licensed under the GNU LGPL (with unRAR restriction for RAR code); this port follows the
same terms.
