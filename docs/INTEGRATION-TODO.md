# Integration follow-ups (collected from porting reports)

## Codec fixes
- [x] sz-lzma: `LzmaEncoder::encode` after `encode_mem` on the same encoder reads no input (memory-input state not reset). Zip works around it (TODO(codec) in zip/add_common.rs).
- [x] sz-xz: `XzEncoder` takes expected data size only inside `set_props` (which resets props); add `set_expected_data_size` and use it from zip.
- [x] sz-deflate: `DeflateEncoder::encode` rebuilds `Coder` (match finder + tables) per call; keep buffers across calls (≈6% + allocation; single-thread zip Deflate is ~25% slower than 7zz). Also consider switching the private lz module to sz-lzfind's new safe API (`with_stream`).
- [x] sz-crypto: AES-CBC `filter` returned 0 for 1..15 bytes (now returns 16 like CAesCoder::Filter).
- [x] sz-core: FilterReader/FilterWriter now faithful CFilterCoder.
- [x] sz-hash: CRC64 PMULL folding (57.5 GB/s vs 7zz 4.0 GB/s)
- [x] sz-bzip2: uses sz_hash::BZip2Crc (zip workarounds for LZMA/XZ removed too)
- [x] sz-bzip2: speculative parallel block parsing (346 MB .bz2 test: 1.8 s vs 7zz 9.4 s at 18 threads)

## Dedup / cleanup
- [x] sz-codecs/src/method_props.rs duplicates sz-formats/src/common/method_props.rs (sz-formats re-exports sz_codecs::method_props).
- [x] zip keeps its own common/filter_coder.rs; could use sz_core::codec::FilterReader/Writer (removed; zip + lzma use sz-core's).
- [x] Root Cargo.toml: unused workspace deps warnings (all workspace deps used; unused crate deps removed from sz-codecs / sz-testutil).

## Format registration
- [x] zip, 7z, rar (Rar + Rar5)
- [x] all others in 7-Zip order (see docs/7zz-formats.md); `rzz i` Formats section matches `7zz i` except Nsis + Hash
- [x] Nsis registered; `rzz i` == `7zz i` except AVB/LVM (absent from reference build)
- [x] Hash handler (sz-ui-common/src/hash_handler.rs), appended in Codecs::load()

## 7z
- [x] item_stream not implemented (Copy folders: zero-copy window; others: decode the item into SpillBuffer; None for encrypted folders without a known password)
- [x] BCJ2 extra streams buffered in memory (now common/in_out_temp_buffer.rs = CInOutTempBuffer: 1 MiB blocks, temp file past 4 GiB like 7-Zip)

## GUI glue
- [x] ArchiveOps + ArchiveOpener (engine.rs, arc_folder.rs)
- [x] app bundle + document types (scripts/bundle.sh -> dist/RustyZip.app, ad-hoc signed)

## Final
- [x] full workspace build + all tests green
- [x] benchmarks: full scripts/bench.py table in README (zip + 7z, 20k small files + 1 GiB, vs 7zz and ditto)
- [x] 7z small-file compression on one core: LZMA2 block size split across block threads, floor = dictionary (sevenz/encode.rs); 35.1 s -> 11.0 s
- [x] commit + push
- [x] sz-codecs: register sz_rar::codec_infos() (Rar1/2/3/5 decoders 0x40301..0x40305)
- [x] registered: 7z, ar, cpio, rar/rar5, Z, bzip2, gzip, lzma/lzma86, tar, xz, zip, zstd
- [x] UpdateItem gained user_id/group_id/hard_link/dev_major/dev_minor: tar update should write them; sz-ui-common EnumDirItems should fill them (and -snh hard links) (-snoi/-snon/-snh/-snl byte-identical to 7zz)
- [x] move gz/stream_common SingleMethodProps into common::handler_out
- [x] registered: cab, chm, hxs, wim
- [x] sz-lzx XPRESS decode at or above 7zz
- [x] sz-core FileTime::from_dos timezone gap (now TIME_GetBias: current offset, like 7-Zip on Unix; CAB listing compares Modified)
- [x] sz-core: no user-defined archive props / raw props / GetParent / root props API (WIM, RAR5, NTFS use handler methods + Bytes) — GUI may need GetParent for alt streams
- [x] user-defined props (kpidUserDefined) needed for: MBR Primary/Begin CHS/End CHS, FAT "FATs", NTFS "MFT Record Size", Ext superblock extras, VHD/VHDX Parent + Saved State, APFS 7 extra columns, XAR checksum (currently plain hex). Handlers expose them via methods.
- [x] APFS item_stream returns None for compressed files (7-Zip returns a stream)
- [x] invalid UTF-8 names (ISO without Joliet, APFS) become U+FFFD instead of 7-Zip's escaping
- [x] fixtures: real-world VHD/VHDX/LVM/GPT/MBR images from dfVFS test_data (Apache-2.0) could be added
- [x] sz-ui-common gaps: hard links, symlink times, Ctrl+C, -stm/-slp
- [x] rzz `i`: Codecs section matches 7zz
- [x] sz-core: Hash handler gets on-disk paths/arc name via a thread-local in sz-ui-common (no sz-core API for it)
- [x] sz_core::Progress::set_ratio_info: all writers incl. 7z (GUI "Compressed size" during add)
- [x] (ui-common) bench single dict; update with archive path prefix; rename-by-prefix; create folder in archive
- [x] (GUI final pass done): open archive off the UI thread with progress/cancel; use path prefix/rename-prefix/create-folder APIs; alt streams via item_parent; user_item_props as columns; bench "Passes" counter
- [x] PropSlot layouts + raw_prop_ids: handlers + rzz -slt byte-identical to 7zz; converters in sz_ui_common::prop_id_utils
- [x] untested: reparse GetPath for absolute junctions / \\??\\ paths (no fixture)
- [x] OpenCallback::open_set_total/completed(files, bytes) sweep + item_stream_with (progress/cancel for gz/bz2/xz/7z nested opens) + GUI Opening shows Files; APFS BSD Flags empty row
- [x] (GUI agent) Flat View, File > Link dialog, SFX checkbox disabled, rustyzip clippy zero warnings, menu audit
- [x] engine.rs extract/test open callback ignores open totals (CExtractCallbackImp open progress)

## Final gap round (delegated)
- [x] codecs: CRC64 PMULL, bzip2 MT parse, XPRESS decode speed
- [x] formats: APFS compressed item_stream, UTF-8 escaping (iso/apfs/lvm), dfVFS fixtures, NTFS reparse absolute-path test
- [x] UTF-8 escaping in all sz-formats handlers (common::utf_convert); UTF-16 lone surrogates -> U+FFFD matches 7zz on macOS
- [x] NTFS reparse links on extract, spurious 'Cannot delete output folder', alt streams on extract, alt-stream stats, WSL name escaping
- [x] ui-common/rzz: hard links on extract, symlink times, Ctrl+C, bench (Bench() port, total bench), Hash handler API (ExtractCallback::external_file), -stm/-slp parity
- [x] SFX module (crates/sz-sfx, ~1 MB, parity speed) + GUI SFX (.run suffix), extract/test open progress, VerCtrl, Benchmark 2
- [x] rzz -sfx default module lookup (Update.cpp:1172)
- [x] 7z: update props accepted at open (7zHandlerOut SetProperties) — `a -mx9 existing.7z` works
- [x] zip: parallel inflate of large Deflate items (sz-deflate/par_inflate.rs), 1 GiB extract 0.71 s -> 0.22 s; fixed DeflateDecoder slice-index panic on truncated slice input
- [x] zip: small-file extraction: files created outside the callback's lock (O_EXCL, locked fallback), one mkdir per folder, no lstat for plain files, at most 6 workers for small items (APFS create contention), parallel in ask mode when the output folder starts empty; parallel extraction (all handlers) only when no two items map to one output path, which fixes a race on duplicate names (e.g. `e -y` of NTFS)
- [ ] DeflateDecoder on truncated input: 7-Zip's bit reader pads with 0xFF and keeps decoding, so 7zz writes a few more garbage bytes of the broken file before the same error; rzz stops at the end of input (same OpResult, partial file a few bytes shorter)
- [ ] (platform limit) SFX notarization needs an Apple Developer ID and payload inside a Mach-O segment (appended data fails strict codesign validation; runs fine locally)
