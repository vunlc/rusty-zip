# Conventions for anyone porting code in this repo

Project: RustyZip — 7-Zip 26.06 (`7z2606-src/`) ported to pure Rust for macOS, plus a GUI cloning
the Windows 7-Zip File Manager. Design: `docs/superpowers/specs/2026-12-18-rusty-zip-design.md`.

## Rules

1. **Port, don't invent.** Read the original C/C++ file(s) and port their logic, constants, defaults
   and edge-case handling faithfully. Each Rust file starts with `//! Port of 7z2606-src/<path>[, ...]`.
   Where the original has an assembly or SIMD fast path, port the C fallback and add a
   `std::arch::aarch64` path where it pays off (guarded by `cfg(target_arch = "aarch64")` +
   `std::arch::is_aarch64_feature_detected!`), keeping a portable path that compiles on x86_64.
2. **No third-party compression / crypto / hash crates** in engine crates. Allowed: `rayon`,
   `crossbeam-channel`, and the workspace crates.
3. **Interfaces** live in `crates/sz-core` (read `src/codec.rs`, `src/archive.rs`, `src/stream.rs`,
   `src/registry.rs`). Decoders take `&mut dyn BufRead` input and must consume only the bytes that
   belong to their stream (use `fill_buf`/`consume`; a bit-reader may peek ahead but must only
   `consume` whole bytes it used, or document that it may over-read when the caller bounds input).
   Errors: `SzError::Data` for corrupt data, `SzError::UnexpectedEnd`, `SzError::Unsupported`,
   `SzError::Crc`, `SzError::Aborted` (propagate from progress callbacks).
4. **Only touch your own crate(s)** named in your task (plus `Cargo.toml` of that crate). If you need
   something from `sz-core`, stop and report it instead of editing `sz-core` (other agents depend on it).
   Exception: you may add `[dev-dependencies]` to your crate.
5. **Build isolation:** other agents build concurrently. Always set
   `CARGO_TARGET_DIR=/Users/cheevun/Documents/rusty-zip/target/<your-crate>` for every cargo command,
   and use `-p <your-crate>`.
6. **Performance matters** (the product exists to be faster than macOS Archive Utility). Hot loops:
   avoid per-byte `dyn` calls, use local buffers, prefer slices to iterators where it helps. `unsafe`
   (`get_unchecked`, raw pointers, intrinsics) is allowed in hot inner loops only, each block with a
   `// SAFETY:` comment, and with a `debug_assert!` of the invariant. Measure release-mode throughput
   and compare against the reference binary (`reference/7zz`, e.g. `7zz b -mm=<method>` or timing
   `7zz a/x` on the same data) and report the numbers.
7. **Tests:** unit tests in the crate plus differential tests against `reference/7zz` using
   `sz-testutil` (`reference_7zz()`, `run_7zz`, `gen_data`, `small_corpus`). Tests needing 7zz must
   skip gracefully when it's absent. Keep each test under ~20 s in `--release`/test profile.
8. **No git commits.** Don't run git commands that change state.
9. Report at the end: files created, public API (exact signatures), test results, benchmark numbers
   vs 7zz, and anything left unported (with reason).
