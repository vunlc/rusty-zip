# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

RustyZip is a pure-Rust port of 7-Zip 26.06 for macOS. It covers the engine (all codecs, crypto and the 62 archive formats listed by `7zz i`), a 7zz-compatible CLI (`rzz`), and a GUI that clones the Windows 7-Zip File Manager. The product goal is speed beyond macOS Archive Utility (`ditto`), so zip, 7z, tar and the disk-image formats add multi-core paths that 7-Zip lacks.

The C++ original goes in `7z2606-src/`. It is a git submodule of `https://github.com/ip7z/7zip`, pinned to the 26.06 tag; fetch it with `git submodule update --init`. Move it to a newer release only together with porting that release's changes. It is the spec: every Rust file begins with `//! Port of 7z2606-src/<path>`, and behaviour, constants, defaults, error results and output text are ported faithfully rather than invented.

Where the original has an assembly or SIMD fast path, port the C fallback, then add a `std::arch::aarch64` path where it pays off. Guard it with `cfg(target_arch = "aarch64")` and `is_aarch64_feature_detected!`, and keep a portable path that compiles on x86_64. Open gaps are tracked in `docs/INTEGRATION-TODO.md`. The design spec is `docs/superpowers/specs/2026-12-18-rusty-zip-design.md`.

## Commands

```sh
scripts/build_reference.sh                   # build reference/7zz from 7z2606-src (needed by differential tests)
cargo build --release --workspace
cargo test --workspace --release             # full suite (~830 tests); 7zz-gated tests skip if reference/7zz is missing
cargo test -p sz-formats --release --test zip_read            # one test file
cargo test -p sz-formats --release --test zip_read some_name  # one test
cargo test -p rzz --release                  # CLI tests: diff rzz output vs 7zz byte-for-byte
cargo clippy --workspace --all-targets       # kept at zero warnings
cargo fmt --all                              # rustfmt.toml: max_width 140, use_small_heuristics Max
cargo build -p sz-sfx --profile sfx          # smallest 7zCon SFX stub (opt-level z, fat LTO, panic=abort), as bundle.sh does
scripts/bundle.sh                            # build dist/RustyZip.app (icns, Info.plist doc types, 7zCon.sfx, ad-hoc codesign)
scripts/bench.py                             # speed vs 7zz and ditto (zip/7z, many small files + 1 GiB file)
```

- `RUSTYZIP_REF_7ZZ=/path/to/7zz` overrides the reference binary.
- When several builds run at once, give each its own `CARGO_TARGET_DIR=target/<name>` to avoid lock contention.
- The test profile is opt-level 2, and dev builds compile dependencies at opt-level 3.

## Architecture

The crates are layered as 7-Zip's directories are:

- **`sz-core`** ports the COM interfaces. Every handler and codec builds on it.
  - `archive.rs`:
    - `InArchive`/`OutArchive` (IInArchive/IOutArchive).
    - Callbacks (`Progress`, `ExtractCallback`, `OpenCallback`, `UpdateCallback`).
    - `UpdateItem`.
  - `codec.rs`:
    - `Decoder`/`Encoder`/`Filter`.
    - `FilterReader`/`FilterWriter`, a faithful CFilterCoder.
  - `stream.rs`: the positional `InStream`.
  - `prop.rs`: `PropId`, numbered like `kpid*`, and `PropValue`.
  - `registry.rs`: `ArcInfo`/`CodecInfo`.
  - Behaviour to know:
    - All callbacks take `&self` and are `Sync`, because handlers call them from parallel workers.
    - Cancellation is `Err(SzError::Aborted)` returned from a callback.
    - `ArchiveExtractCallback::allow_parallel()` is false when two items map to one output path (so writes to a file stay in item order) and, in ask-before-overwrite mode, unless the output folder starts empty.
    - Decoders read `&mut dyn BufRead` and must consume only their own stream's bytes. Use `fill_buf`/`consume`. A bit reader may peek ahead but may `consume` only the whole bytes it used, unless it documents that it over-reads and the caller bounds the input.
    - Errors are `SzError::Data` (corrupt data), `UnexpectedEnd`, `Unsupported`, `Crc` and `Aborted` (propagated from callbacks).
  - Newer `InArchive` default methods carry 7-Zip features that don't map to plain `PropId`s. Override them rather than adding handler-specific methods:
    - `item_prop_layout`/`archive_prop_layout` return `PropSlot` order, with user-defined props interleaved as in the C++ `kProps` tables.
    - `user_item_props`/`user_archive_props` carry the `kpidUserDefined+n` props.
    - `raw_prop_ids` covers IArchiveGetRawProps; values are `PropValue::Bytes`.
    - `item_parent` gives alt streams and parent links.
    - `item_stream_with` is a nested-archive stream with progress and cancel.
    - `Progress::set_ratio_info`.
    - `OpenCallback::open_set_total/completed(files, bytes)`.
- **Codec crates**: `sz-deflate`, `sz-lzma`, `sz-lzfind`, `sz-bzip2`, `sz-ppmd`, `sz-filters` (BCJ/BCJ2/Delta), `sz-xz`, `sz-zstd`, `sz-implode`, `sz-rar`, `sz-lzx`, `sz-lzfse`, `sz-hash`, `sz-crypto`.
  - `sz-deflate::par_inflate` decodes one Deflate stream on many cores (pugz / rapidgzip technique: workers find block starts and decode with placeholder symbols for the unknown window; one driver resolves them in order). The zip handler uses it for unencrypted Deflate items of 4 MiB packed or more. Output is identical to the sequential decoder; on any failure the sequential decoder reruns and skips the bytes already written, so error results match too.
  - No third-party compression, crypto or hash crates are allowed; only `rayon` and `crossbeam-channel` are.
  - `sz-codecs` is the method registry (`all_codecs()`, `create_decoder/encoder`). It is ordered to match `7zz i`.
- **`sz-formats`**: one module per format, each exposing `arc_info()`.
  - `lib.rs::all_formats()` must keep the exact `7zz i` order, because order sets signature-detection priority. The order is listed in `docs/7zz-formats.md`.
  - `common/` holds shared CPP/7zip/Archive/Common ports: method props, `handler_out`, `in_out_temp_buffer`, `progress_mt`.
  - `mbr/handler_cont.rs` is the shared container base for the disk-image handlers.
  - `gz/stream_common.rs` holds helpers for the single-stream formats.
- **`sz-ui-common`** ports `UI/Common`.
  - `open_archive.rs`: `ArchiveLink` handles archive chains and nested opens via `open_item_as_archive`, with a temp-extract fallback.
  - `extract.rs`, `update.rs` (always writes a temp file, then renames it), `hash_calc.rs` and `bench.rs`.
  - UI traits (`OpenUi`, `ExtractUi`, `UpdateUi`, ...) live in `ui.rs`.
  - The "Hash" format handler (`.sha256` files as archives) lives here. It is appended last in `Codecs::load()`, as in 7-Zip.
  - `prop_id_utils.rs` handles property-to-text formatting, including NT security and reparse decoding.
- **`rzz`** ports `UI/Console`. Its stdout and stderr must match `7zz` byte for byte, banner line aside, and `crates/rzz/tests/cli.rs` enforces this.
- **`sz-sfx`** ports `Bundles/SFXCon`: the console self-extracting stub, binary `7zCon` (installed as `7zCon.sfx`). `rzz a -sfx` and the GUI look for it next to their own executable. It builds `sz-ui-common` without the default `registry` feature, so only the 7z handler is linked. The stub must stay under 8 MiB, because the 7z handler searches only that far for the appended archive.
- **`rustyzip`** ports `UI/FileManager` on eframe/egui, styled as the Windows classic theme.
  - `engine.rs` bridges the GUI to sz-ui-common.
  - `arc_folder.rs` ports `UI/Agent`: the archive-as-folder tree, flat view and alt streams.
  - Dialogs are real OS windows (egui viewports).
  - Screenshot mode is driven by `RUSTYZIP_SHOT=<out.png>` plus `RUSTYZIP_SHOT_*` variables; see `app.rs`. It is how the GUI is checked without a human.

## Testing conventions

- **Reference oracle:** correctness is checked against `reference/7zz`. Tests compare `l -slt` listings, extracted bytes, test-mode results and created archives, which must be byte-identical when single-threaded. Use `sz-testutil` (`reference_7zz()`, `run_7zz`, `gen_data`, `small_corpus`, `diff_trees`). Tests that need 7zz must skip cleanly when it is absent. Keep each test under about 20 s in the test profile.
- **Shared helpers:** each format family has one under `crates/sz-formats/tests/*_common/`, for example `img_common` for disk images and `apple_common` for dmg/hfs/apfs/xar. Reuse it rather than writing a new comparison.
- **Fixtures:** most are generated at test time with 7zz, hdiutil, mke2fs and similar tools. The committed ones in `crates/sz-formats/tests/fixtures/` and `crates/rzz/tests/fixtures/` (libarchive, Apache Tika, dfVFS) each need a README stating source and license.
- **Known deliberate differences** (multi-threaded only):
  - Multi-core Deflate of large zip entries (pigz-style 1 MiB chunks) is not byte-identical to 7zz. The output is valid and verified by round trip.
  - 7z LZMA2 with no explicit `c=` shrinks the automatic block size so every block thread gets a block, never going below the dictionary size (`split_lzma2_blocks_for_threads` in `sevenz/encode.rs`). The output is byte-identical to 7zz given the same `c=`.
- **Performance:** claims need numbers against 7zz, from `7zz b -mm=<method>` or from timing `a`/`x` on the same data. Hot loops avoid per-byte `dyn` calls and use local buffers. `unsafe` is allowed only in hot loops, with a `// SAFETY:` comment and a `debug_assert!`.
