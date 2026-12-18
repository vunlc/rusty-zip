#!/bin/sh
# Builds the reference 7-Zip console binary (7zz) from 7z2606-src/ into reference/7zz.
# Differential tests compare RustyZip against it; they are skipped when it's missing.
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/7z2606-src/CPP/7zip/Bundles/Alone2"
case "$(uname -m)" in
  arm64) MAK=../../cmpl_mac_arm64.mak; OUT=b/m_arm64/7zz ;;
  *)     MAK=../../cmpl_mac_x64.mak;   OUT=b/m_x64/7zz ;;
esac
make -C "$SRC" -j"$(sysctl -n hw.ncpu)" -f "$MAK"
mkdir -p "$ROOT/reference"
cp "$SRC/$OUT" "$ROOT/reference/7zz"
echo "reference/7zz built"
