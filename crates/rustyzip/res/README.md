# GUI resources from 7-Zip

The toolbar bitmaps, the File Manager icon and the archive type icons that the GUI embeds
(`src/icons.rs`) and that `scripts/bundle.sh` turns into `AppIcon.icns`.

- Source: 7-Zip 26.06 source release, `7z2606-src.tar.xz` from
  <https://github.com/ip7z/7zip/releases/tag/26.06>
  - `FileManager/` = `CPP/7zip/UI/FileManager/` (`*.bmp`, `FM.ico`, `7zipLogo.ico`)
  - `Icons/` = `CPP/7zip/Archive/Icons/`
- Copyright (C) 1999-2026 Igor Pavlov. License: GNU LGPL 2.1 or later; see `License.txt`
  (`DOC/License.txt` of the same release).

Files are copied unchanged, so the GUI builds without the `7z2606-src/` tree.
