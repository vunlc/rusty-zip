# Stage 1 — Foundation + ZIP Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A working RustyZip.app + `rzz` CLI that browse, create, test and extract `.zip` archives using a pure-Rust port of 7-Zip's zip engine, faster than Archive Utility on many-small-files and single-large-file workloads.

**Architecture:** Cargo workspace (`crates/*`). `sz-core` defines the 7-Zip interfaces in Rust (InArchive/OutArchive/callbacks/props/streams). Codecs, hashes, crypto and format handlers are ports of the C/C++ files named in each task. The GUI (`rustyzip`, eframe) and CLI (`rzz`) sit on `sz-ui-common`, the port of `UI/Common`.

**Tech Stack:** Rust 2024 edition (rustc 1.100), eframe/egui 0.38, rayon 1.12, image 0.25 (bmp/ico), rfd 0.18, serde_json 1, dirs 7, tempfile 3 (tests), filetime 0.2.

**Spec:** `docs/superpowers/specs/2026-12-18-rusty-zip-design.md`

## Global Constraints

- Engine crates (`sz-core`, `sz-hash`, `sz-crypto`, `sz-codecs`, `sz-formats`, `sz-ui-common`) use no third-party compression/crypto/hash crates; allowed deps: `rayon`, `crossbeam-channel`. Everything else is ported from `7z2606-src`.
- Each ported file starts with `//! Port of 7z2606-src/<path>` naming its source file(s).
- Reference binary: `reference/7zz` (7-Zip 26.06 arm64). Differential tests skip (not fail) if it's missing.
- Target: macOS 11+ arm64 (x86_64 must still compile: guard intrinsics with `cfg(target_arch)` + runtime fallback).
- `unsafe` only for SIMD intrinsics and `FileExt`-style positional IO; each block has a `// SAFETY:` line.
- Product name "RustyZip"; GUI strings are the 7-Zip English strings from the `.rc` files verbatim.

## Review Focus

- Zip entries > 4 GiB and archives with > 65535 entries (Zip64) — must round-trip with 7zz.
- Non-ASCII file names (UTF-8 flag, and legacy CP437/OEM names from Windows zips) — names must display/extract correctly.
- Wrong password on ZipCrypto/AES entries — reports "Wrong password", never writes garbage silently (deletes partial file).
- Cancel mid-operation (GUI Cancel) — stops promptly, no half-written archive left at the destination path (writes to temp then renames).
- Path traversal (`../`, absolute paths) in malicious zips — sanitized exactly like 7-Zip's ExtractingFilePath.

---

### Task 1: Workspace + sz-core interfaces

**Files:** `Cargo.toml` (workspace), `crates/sz-core/src/{lib,error,prop,stream,archive,codec,registry,time}.rs`, `tests/` helper crate `crates/sz-testutil` (corpus generation + `reference_7zz()` locator).

**Produces** (all later tasks consume these; read the source for exact signatures):
- `SzError`, `Result<T>`; `OpResult` (Ok, Unsupported, DataError, CrcError, Unavailable, UnexpectedEnd, DataAfterEnd, IsNotArc, HeadersError, WrongPassword).
- `PropId` (numbering = `PropID.h` kpid*), `PropValue`, `FileTime { ticks: u64 /*100ns since 1601*/, prec: u8 }`.
- `InStream` (positional, `Send+Sync`): `read_at(pos, buf)`, `size()`; impls `FileInStream`, `MemInStream`, `SubInStream`, `LockedInStream<T: Read+Seek>`; `InStreamReader` (Read+Seek cursor over `Arc<dyn InStream>`).
- `Progress` trait (`&self`, Sync): `set_total`, `set_completed -> Result<()>` (Err(Aborted) cancels).
- `ExtractCallback: Progress` with `get_stream(index, AskMode) -> Result<Option<Box<dyn Write+Send>>>`, `set_operation_result(index, OpResult)`, `password() -> Result<String>`.
- `OpenCallback: Progress` with `password()`, `volume_stream(name)`.
- `UpdateItem`, `UpdateCallback: Progress` with `get_stream(item) -> Result<Option<Box<dyn Read+Send>>>`, `set_operation_result`, `password() -> Option<String>`.
- `InArchive` trait: `open`, `close`, `num_items`, `item_property`, `archive_property`, `item_prop_ids`, `archive_prop_ids`, `extract(indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback)`, `item_stream`, `as_out() -> Option<&mut dyn OutArchive>`.
- `OutArchive` trait: `set_properties(&[(String, PropValue)])`, `update(out: &mut dyn WriteSeek, items: &[UpdateItem], cb: &dyn UpdateCallback)`.
- `Decoder`/`Encoder` traits (stream coders, with `set_props`/`props`), `Filter` trait (in-place, ICompressFilter semantics).
- `ArcInfo` (name, exts, signatures, flags, `create: fn() -> Box<dyn InArchive>`, `is_arc`), `CodecInfo` (method id, name, constructors), `HashInfo`.

- [ ] Write `sz-core` with unit tests: `InStreamReader` seek/read over `MemInStream`; `SubInStream` bounds; `FileTime` ↔ unix conversion (`FileTime::from_unix(0, 0).ticks == 116444736000000000`).
- [ ] `cargo test -p sz-core` passes.

### Task 2: sz-hash

**Ports:** `C/7zCrc.c 7zCrcOpt.c XzCrc64*.c Xxh64.c Md5.c Sha1*.c Sha256*.c Sha512*.c Sha3.c Blake2s.c`, `CPP/Common/*Reg.cpp`, `CPP/7zip/Compress/BZip2Crc.cpp`.

**Produces:** `crc32(prev: u32, data) -> u32` (ARMv8 `crc32` intrinsics when available), `crc32_combine(a, b, len_b)`, `crc64`, struct hashers implementing `sz_core::Hasher` (`update`, `finalize -> Vec<u8>`), registry `all_hashes() -> &'static [HashInfo]` with names exactly as 7-Zip: `CRC32 CRC64 XXH64 MD5 SHA1 SHA256 SHA384 SHA512 SHA3-256 BLAKE2sp`.

- [ ] Tests: standard vectors (`crc32(0,"123456789")==0xCBF43926`, `crc64("123456789")==0x995DC9BBDF1939FA`, SHA-256("abc"), etc.); differential: `7zz h -scrc<NAME>` of corpus files equals ours for every hash.
- [ ] Bench: CRC32 ≥ 10 GB/s on Apple Silicon (intrinsics path).

### Task 3: sz-crypto (zip subset)

**Ports:** `C/Aes.c AesOpt.c`, `Crypto/{MyAes,HmacSha1,HmacSha256,Pbkdf2HmacSha1,RandGen,ZipCrypto,WzAes,ZipStrong}.cpp`.

**Produces:** `Aes` (CBC/CTR, ARMv8 AES intrinsics + table fallback), `ZipCryptoEncoder/Decoder`, `WzAesEncoder/Decoder` (AES-128/192/256, salt, password verifier, HMAC-SHA1 auth code), `pbkdf2_hmac_sha1`, `RandGen` (uses `getentropy`).

- [ ] Tests: FIPS-197 AES vectors, RFC 6070 PBKDF2 vectors, WinZip AES round-trip; differential via Task 6.

### Task 4: Deflate / Deflate64 codecs

**Ports:** `Compress/{DeflateConst.h,DeflateDecoder,DeflateEncoder,HuffmanDecoder.h,BitlDecoder,BitlEncoder.h,LzOutWindow}`, `C/{LzFind.c,HuffEnc.c,Sort.c}` (match finder used by Deflate encoder: BT3Zip/HC3Zip).

**Produces:** `DeflateDecoder::new(deflate64: bool)` implementing `Decoder` (+ `keep_history`, `finish_mode` like 7-Zip); `DeflateEncoder::new(deflate64)` with `set_props(level, passes, fast_bytes, algo, mc)` matching 7-Zip's `-mx/-mpass/-mfb/-ma/-mmc` defaults per level; `deflate_compress_chunk(dict: &[u8], data: &[u8], last: bool, props) -> Vec<u8>` (sync-flushed, byte-aligned) for the parallel path.

- [ ] Tests: round-trip on corpus; decode 7zz-made deflate/deflate64 zips; `threads=1` encoder output byte-identical to `7zz a -tzip -mm=Deflate -mx=N -mmt=1` raw stream for N in {1,5,9}; chunk concatenation decodes as one stream.

### Task 5: sz-codecs extras needed by zip read

**Ports:** `Compress/{ShrinkDecoder,ImplodeDecoder,ImplodeHuffmanDecoder,BZip2Decoder,BZip2Encoder}`, `C/{LzmaDec.c,LzmaEnc.c}` + `Compress/LzmaDecoder,LzmaEncoder` (zip LZMA method 14), `C/Ppmd8*.c` + `Compress/PpmdZip.cpp` (zip PPMd method 98), `C/Xz*` decode + `Compress/XzDecoder` (method 95), `C/ZstdDec.c` + `Compress/ZstdDecoder` (method 93).

- [ ] Tests: each decoder decodes 7zz-produced zip entries with that method; BZip2/LZMA/PPMd encoders round-trip and are byte-identical to 7zz at `-mmt=1`.

### Task 6: Zip handler

**Ports:** `Archive/Zip/*` (`ZipIn`, `ZipItem`, `ZipHandler`, `ZipOut`, `ZipUpdate`, `ZipAddCommon`, `ZipHandlerOut`), `Archive/Common/{ItemNameUtils,HandlerOut,ParseProperties,OutStreamWithCRC,InStreamWithCRC}`, `Archive/DeflateProps.cpp`.

**Produces:** `sz_formats::zip::ZipHandler` (InArchive + OutArchive), registered in `sz_formats::all_formats()` as `Zip` with 7-Zip's ext list and signatures.
Speed additions per spec: parallel per-entry compression (rayon, `-mmt` threads, memory budget then temp-file spill, ordered write), parallel chunked deflate for entries ≥ 4 MiB when threads > 1, parallel per-entry extraction.

- [ ] Tests: list/extract/test 7zz-made zips (store, deflate, deflate64, bzip2, lzma, ppmd, zipcrypto, aes256, zip64 >4GiB sparse-ish file, 70 000 entries, UTF-8 + CP437 names, comments, data descriptors, multi-volume `.zip.001`); rzz-made zips pass `7zz t` and extract identically; malicious path entries; wrong password.

### Task 7: sz-ui-common + rzz CLI

**Ports:** `UI/Common/{ArchiveCommandLine,OpenArchive,Extract,ArchiveExtractCallback,ExtractingFilePath,Update,UpdateAction,UpdatePair,UpdateProduce,UpdateCallback,EnumDirItems,DefaultName,SortUtils,PropIDUtils,HashCalc,TempFiles}`, `Common/Wildcard`, `UI/Console/{Main,List,ExtractCallbackConsole,UpdateCallbackConsole,HashCon,PercentPrinter}`.

**Produces:** `sz_ui_common::{open_archive(path, opts) -> ArchiveLink, extract(...), update(...), list_props(...), hash_files(...)}` used by both CLI and GUI; `rzz` binary supporting `a d e h l t u x` with `-t -m -mx -mmt -p -o -y -r -scs -slt -ao -x -i -bs -bb`.

- [ ] Tests: `rzz l -slt` vs `7zz l -slt` field equality on corpus; full round-trip matrix rzz↔7zz.
- [ ] Bench script `scripts/bench_zip.sh`: rzz vs 7zz vs `ditto -c -k --sequesterRsrc` on (a) 20 000 small files (b) one 2 GiB file; print times.

### Task 8: GUI — File Manager window

**Ports (layout/behaviour):** `UI/FileManager/{resource.rc,App,Panel*,MyLoadMenu,PanelItems,PanelSort,PanelSelect,PanelKey,RootFolder,FSFolder,AltStreamsFolder (no)}`, `Agent/*` (archive-as-folder: `AgentProxy` tree).

**Produces:** `rustyzip` binary: menu bar (resource.rc items), toolbar (original bmps), address bar + Up button, details list (sortable, multi-select, keyboard), status bar; navigation into folders and archives (virtual folders, nested archives via `item_stream`), Copy/Move/Delete/Rename/Create Folder on filesystem, Info (Properties).

- [ ] Manual check (screenshot) vs 7-Zip layout; unit tests for `ProxyArchive` tree building and sort order (7-Zip sorts folders first, case-insensitive natural compare like `CompareFileNames`).

### Task 9: GUI — dialogs + operations

**Ports:** `UI/GUI/{CompressDialog,ExtractDialog,UpdateGUI,ExtractGUI,UpdateCallbackGUI*}`, `UI/FileManager/{ProgressDialog2,PasswordDialog,OverwriteDialog,CopyDialog,MessagesDialog,AboutDialog,PanelCopy,PanelOperations}`.

**Produces:** Add to Archive dialog (all controls of CompressDialog.rc; zip formats/methods/levels/dict/threads/encryption), Extract dialog, Progress dialog (elapsed/remaining/speed/sizes/ratio/errors, Background/Pause/Cancel), Password, Overwrite (Yes/Yes to All/No/No to All/Auto Rename/Cancel), messages; Test archive; Add/Extract/Test/Copy-out-of-archive/Delete-in-archive wired to sz-ui-common on worker threads.

- [ ] Manual end-to-end: add folder → zip, open zip, extract, test, delete item from zip, wrong password flow, cancel.

### Task 10: App bundle

**Files:** `scripts/bundle.sh`, `packaging/Info.plist`, `packaging/RustyZip.icns` (from `FileManager/FM.ico`), archive-type icons from `Archive/Icons/*.ico`.

- [ ] `scripts/bundle.sh` produces `dist/RustyZip.app` (release build, ad-hoc signed `codesign -s -`), document types for zip (and later formats) so "Open With → RustyZip" works; `open dist/RustyZip.app --args file.zip` opens the archive.
