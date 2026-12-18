# RustyZip — 7-Zip ported to Rust for macOS (design)

Date: 2026-12-18
Source of truth: `7z2606-src/` (7-Zip 26.06). Reference binary built from it: `reference/7zz`.

## Intent

A macOS archiver, written entirely in Rust, that is a port of 7-Zip (engine + GUI).
The user's driving need: **faster `.zip` handling than macOS Archive Utility**, both for
many small files and for single large files. The user chose the full port (all formats)
over a zip-only engine, plus the GUI, which must look like the Windows 7-Zip File Manager.

## Goals

- Pure-Rust engine ported from `7z2606-src` (C/ and CPP/7zip/{Archive,Compress,Crypto,Common}).
  No C/C++ from 7-Zip is linked into the product.
- Same archive compatibility as 7-Zip: archives we create open in 7-Zip and vice versa;
  extracting any archive gives byte-identical output to `reference/7zz`.
- Speed: on `.zip`, use all cores for both many-small-files and single-large-file cases
  (beyond what 7-Zip does). Elsewhere, match 7-Zip within ~15% (it already multithreads LZMA2 etc.).
- GUI matching 7-Zip File Manager (7zFM) and 7zG dialogs: menus, toolbar (original bitmaps),
  address bar, details list, status bar; Add to Archive, Extract, Progress, Password,
  Overwrite, Properties, Benchmark, Options, Split/Combine, Checksums dialogs.
- A `rzz` command-line tool with a 7zz-compatible subset (`a x e l t d u h b`, common switches),
  used for differential testing and for power users.
- A `.app` bundle with document types so archives open from Finder.

## Non-goals

- Windows/Linux support (code should stay portable, but only macOS is built and tested).
- SFX module creation, Far plugin, Explorer shell extension (Windows-only).
- Translation files (English only; strings structured so langs could be added).

## Anti-goals (failure even if it "works")

- Writing archives other tools can't read (any non-standard zip trick is out).
- Silent data corruption: every extraction path verifies CRC/hash as 7-Zip does.
- A GUI that looks like a generic Mac app instead of 7-Zip.

## Approaches considered

1. Rust GUI + linked/driven original C++ engine — fast to build; rejected by user (wants Rust engine).
2. Zip-only Rust engine designed for speed — recommended for the speed goal; user chose broader scope.
3. **Full port of all of 7-Zip + GUI (chosen)**, built in stages, with the zip-speed ideas of (2)
   added on top of the faithful zip port.

## Architecture

Cargo workspace at `rusty-zip/`:

| crate | ports | role |
|---|---|---|
| `sz-core` | IArchive.h, ICoder.h, IStream.h, PropID.h, Common/* streams, MethodProps | traits, property ids & values, streams, callbacks, errors, codec/format registry |
| `sz-hash` | C/7zCrc, XzCrc64, Xxh64, Md5, Sha1, Sha256, Sha512, Sha3, Blake2s, CPP Common/*Reg | checksums (ARMv8 CRC/SHA intrinsics via `std::arch`) |
| `sz-crypto` | C/Aes*, CPP/7zip/Crypto/* | AES (ARMv8 AES intrinsics), ZipCrypto, WinZip AES, 7zAES, RAR crypto, HMAC, PBKDF2 |
| `sz-codecs` | C/Lz*, Lzma*, Ppmd*, Bra*, Bcj2*, Delta, BwtSort, HuffEnc, ZstdDec, Xz*, CPP/7zip/Compress/* | all coders, as `Encoder`/`Decoder` over `Read`/`Write` |
| `sz-formats` | CPP/7zip/Archive/** | format handlers implementing `InArchive` (+ `OutArchive` where 7-Zip can write) |
| `sz-ui-common` | CPP/7zip/UI/Common/* | update/extract drivers, path handling, wildcard, open-archive detection, benchmark |
| `rzz` | CPP/7zip/UI/Console | CLI binary |
| `rustyzip` | CPP/7zip/UI/FileManager, UI/GUI | eframe/egui GUI binary |

### Core interfaces (sz-core)

- `InArchive`: `open(stream: Box<dyn ReadSeek>, open_cb) -> Result`, `num_items()`,
  `item_property(index, PropId) -> PropValue`, `archive_property(PropId)`,
  `extract(indices, test_mode, extract_cb)`, `props_info()` (column list for GUI).
- `OutArchive`: `update_items(out: &mut dyn WriteSeek, updates: Vec<UpdateItem>, update_cb)` plus
  `set_properties(&[(name, value)])` mirroring 7-Zip's `-m` property parsing.
- `ExtractCallback`: get_stream(index, mode) → optional `Write`, prepare, set_operation_result,
  progress (total/completed), password (`CryptoGetTextPassword`).
- `PropValue` enum: Empty, Bool, U32, U64, I64, FileTime(u64 100ns since 1601 + precision), Str, Bytes.
- Format registry: name, extensions, signatures, flags, constructor — mirrors `CArcInfo`.
- Codec registry: method ids (e.g. 0x030101 LZMA) → constructors, mirroring `CCodecInfo`.
- Errors: `SzError` enum (Unsupported, DataError, CrcError, WrongPassword, UnexpectedEnd, Io, Aborted…),
  matching 7-Zip operation results so the GUI can show the same messages.

### Zip speed additions (stage 1)

- **Many files:** entries are compressed in parallel (rayon pool, N = threads setting) into
  per-entry buffers (memory up to a budget, else temp files), then written in order. Mirrors 7-Zip's
  MT zip update but without its per-file thread cap.
- **One large file:** Deflate input split into blocks (default 1 MiB), each compressed on its own core
  with the previous 32 KiB as preset dictionary, ended with a byte-aligned sync flush (empty stored block),
  concatenated into one valid Deflate stream (pigz technique). CRC32 computed in parallel and combined
  (crc32_combine). Output is a standard zip entry.
- **Extraction:** entries extracted in parallel (each worker uses positional reads on its own handle).
  Deflate decode itself is serial; CRC runs on a pipelined thread.
- Faithful single-thread path still exists (threads=1) and is what byte-identity tests compare against
  7-Zip's encoder.

## Verification

- Unit tests per codec: round-trip + known vectors.
- **Differential tests against `reference/7zz`** (test crate `tests/diff`):
  - archives created by 7zz (every method/level/encryption option) → extracted by rzz → identical bytes;
  - archives created by rzz → `7zz t` passes and `7zz x` gives identical bytes;
  - deterministic encoders (LZMA/LZMA2/Deflate/PPMd/BZip2 at threads=1) → compressed stream byte-identical
    to 7zz output where 7-Zip itself is deterministic;
  - `rzz l -slt` output compared field by field with `7zz l -slt` for read-only formats.
- Corpus: generated (random, text, zeros, mixed, many small files, one 1 GiB file) + any sample archives
  we produce with 7zz; read-only formats get fixtures created with macOS tools where possible
  (hdiutil for dmg/hfs/apfs, mkisofs-like via hdiutil makehybrid for iso/udf, tar/cpio/xar/gzip/bzip2 builtin).
- Benchmarks (`rzz b` + zip timing script) against `reference/7zz` and `ditto -c -k` (Archive Utility's engine).

## GUI (rustyzip)

- eframe/egui. In-window Windows-style menu bar (File, Edit, View, Favorites, Tools, Help — items exactly
  from `FileManager/resource.rc`), plus macOS app menu with Quit.
- Toolbar: Add, Extract, Test, Copy, Move, Delete, Info using the original `*.bmp` (48×36 large / 24×24 small),
  text under buttons, as in 7zFM.
- Address bar with "up" button and path combo; details list with sortable columns (Name, Size, Modified,
  Created, Accessed, Attributes, Packed Size, Comment, CRC, Method, …— per-format from `props_info`),
  multi-select, keyboard nav (Enter, Backspace, F2–F9, Del, Ctrl+A), double-click opens folders/archives
  (archives browse as virtual folders, nested archives too). Status bar: "N object(s) selected", sizes.
- Dialog layouts taken from `UI/GUI/*.rc` and `UI/FileManager/*.rc` (dialog units → px at 1 DLU ≈ 1.5–2 px).
- Visual style: Windows-classic light gray (#F0F0F0) chrome, white list, blue selection (#CCE8FF /#0078D7),
  sharp 1px borders, no rounded corners.
- Long operations run on worker threads; progress dialog (ProgressDialog2) shows elapsed/remaining/speed/
  ratio, Background/Pause/Cancel.
- Settings persisted to `~/Library/Application Support/RustyZip/settings.json` (replaces registry).

## Stages

1. Foundation + zip: sz-core, sz-hash (CRC32 first, all later in stage), sz-crypto (AES, ZipCrypto, WzAes),
   Deflate/Deflate64 enc+dec, Zip handler read+write, rzz basics, GUI main window + Add/Extract/Progress/
   Password/Overwrite dialogs, app bundle.
2. 7z: LZMA, LZMA2 (MT), PPMd7, BCJ/ARM64/etc branch filters, BCJ2, Delta, 7zAES, 7z handler read+write.
3. Writable formats: tar, gzip, bzip2, xz, wim; zstd decoder; hash handlers; lzma/lzma86 handlers.
4. Read-only formats: rar (1–5 + RAR crypto), cab (MSZIP, LZX, Quantum), chm, iso, udf, dmg (+lzfse, ADC),
   hfs, apfs, ntfs, fat, ext, squashfs, cramfs, nsis, arj, lzh, z, cpio, ar/deb, rpm, xar, wim (lzx/xpress/lzms),
   vhd/vhdx/vdi/vmdk/qcow, mbr/gpt/apm/lvm/lp, pe/elf/macho/te/uefi, swf/flv, ihex, base64, mslz, mub, sparse,
   avb, com (compound), split, ppmd handler.
5. GUI remainder: Benchmark, Options (Settings/Folders/Editor/System), Split/Combine, CRC/hash menu,
   2 panels, Favorites, folder history, Properties, Comment, Link, Diff.

## Left to the builder

Exact module boundaries inside crates, buffer sizes, the rayon vs std::thread choice per site,
egui widget composition, how dialog units map to pixels (keep it visually close).
