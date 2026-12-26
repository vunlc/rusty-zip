#!/bin/sh
# Builds the reference 7-Zip console binary (7zz) from 7z2606-src/ into reference/7zz.
# Differential tests compare RustyZip against it; they are skipped when it's missing.
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/7z2606-src/CPP/7zip/Bundles/Alone2"
case "$(uname -m)" in
  arm64) MAK=../../cmpl_mac_arm64.mak ;;
  *)     MAK=../../cmpl_mac_x64.mak ;;
esac
# Build into target/ (git-ignored): this repository's .gitignore has no effect inside the submodule.
# The path is relative to $SRC, because make can't handle spaces in an absolute one.
OUT="../../../../../target/7zz-reference/$(uname -m)"
make -C "$SRC" -j"$(sysctl -n hw.ncpu)" -f "$MAK" O="$OUT"
mkdir -p "$ROOT/reference"
cp "$SRC/$OUT/7zz" "$ROOT/reference/7zz"
echo "reference/7zz built"
