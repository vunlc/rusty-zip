#!/bin/bash
# Builds RustyZip (release) and packages it as dist/RustyZip.app:
#   - Info.plist with document types for the archive formats (Finder "Open With", Dock drop)
#   - AppIcon.icns made from the original 7-Zip File Manager icon (FM.ico) with sips/iconutil
#   - the console SFX module (crates/sz-sfx, `--profile sfx`) as Contents/MacOS/7zCon.sfx,
#     which "Create SFX archive" in the Add dialog prepends to the 7z archive
#   - ad-hoc code signature (codesign -s -)
#
# Usage: scripts/bundle.sh            (from anywhere inside the repository)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target/rustyzip}"
DIST="$ROOT/dist"
APP="$DIST/RustyZip.app"
ICO="$ROOT/7z2606-src/CPP/7zip/UI/FileManager/FM.ico"
VERSION="$(sed -n 's/^version *= *"\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)"
VERSION="${VERSION:-0.1.0}"

echo "==> Building rustyzip $VERSION (release)"
(cd "$ROOT" && CARGO_TARGET_DIR="$TARGET_DIR" cargo build -p rustyzip --release)

echo "==> Building the SFX module 7zCon.sfx (profile sfx: opt-level z, fat LTO, panic=abort)"
(cd "$ROOT" && CARGO_TARGET_DIR="$TARGET_DIR" cargo build -p sz-sfx --profile sfx)

echo "==> Creating $APP"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$TARGET_DIR/release/rustyzip" "$APP/Contents/MacOS/rustyzip"
# Cargo binary names can't contain '.', so the binary is 7zCon; 7-Zip's module name is 7zCon.sfx.
cp "$TARGET_DIR/sfx/7zCon" "$APP/Contents/MacOS/7zCon.sfx"
printf 'APPL????' > "$APP/Contents/PkgInfo"

echo "==> Making AppIcon.icns from FM.ico"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
ICONSET="$WORK/AppIcon.iconset"
mkdir -p "$ICONSET"
sips -s format png "$ICO" --out "$WORK/fm48.png" >/dev/null
for s in 16 32 64 128 256 512; do
    sips -z "$s" "$s" "$WORK/fm48.png" --out "$ICONSET/icon_${s}x${s}.png" >/dev/null
    d=$((s * 2))
    sips -z "$d" "$d" "$WORK/fm48.png" --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/AppIcon.icns"

# Archive document types: (type name, extensions). zip also gets LSItemContentTypes.
doc_type() {
    local name="$1"; shift
    echo "        <dict>"
    echo "            <key>CFBundleTypeName</key><string>$name</string>"
    echo "            <key>CFBundleTypeRole</key><string>Editor</string>"
    echo "            <key>LSHandlerRank</key><string>Alternate</string>"
    echo "            <key>CFBundleTypeIconFile</key><string>AppIcon</string>"
    echo "            <key>CFBundleTypeExtensions</key>"
    echo "            <array>"
    for e in "$@"; do echo "                <string>$e</string>"; done
    echo "            </array>"
    echo "        </dict>"
}

{
cat <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key><string>RustyZip</string>
    <key>CFBundleDisplayName</key><string>RustyZip</string>
    <key>CFBundleIdentifier</key><string>org.rustyzip.RustyZip</string>
    <key>CFBundleExecutable</key><string>rustyzip</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleSignature</key><string>????</string>
    <key>CFBundleVersion</key><string>$VERSION</string>
    <key>CFBundleShortVersionString</key><string>$VERSION</string>
    <key>CFBundleIconFile</key><string>AppIcon</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>CFBundleDevelopmentRegion</key><string>en</string>
    <key>LSMinimumSystemVersion</key><string>11.0</string>
    <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
    <key>NSHighResolutionCapable</key><true/>
    <key>NSSupportsAutomaticGraphicsSwitching</key><true/>
    <key>NSHumanReadableCopyright</key><string>RustyZip, based on 7-Zip 26.06 by Igor Pavlov. GNU LGPL.</string>
    <key>CFBundleDocumentTypes</key>
    <array>
        <dict>
            <key>CFBundleTypeName</key><string>ZIP archive</string>
            <key>CFBundleTypeRole</key><string>Editor</string>
            <key>LSHandlerRank</key><string>Alternate</string>
            <key>CFBundleTypeIconFile</key><string>AppIcon</string>
            <key>LSItemContentTypes</key>
            <array>
                <string>public.zip-archive</string>
                <string>com.pkware.zip-archive</string>
            </array>
        </dict>
EOF
doc_type "7z archive" 7z
doc_type "ZIP-based archive" zip zipx jar xpi apk ipa
doc_type "RAR archive" rar r00
doc_type "tar archive" tar
doc_type "gzip archive" gz gzip tgz tpz
doc_type "bzip2 archive" bz2 bzip2 tbz2 tbz
doc_type "xz archive" xz txz
doc_type "Zstandard archive" zst tzst
doc_type "LZMA archive" lzma lz
doc_type "Compressed archive" z taz lzh lha arj cab chm cpio rpm deb ar a xar pkg
doc_type "Disk image" iso img dmg hfs vhd vhdx vmdk vdi qcow qcow2 qcow2c squashfs cramfs udf fat ntfs ext ext2 ext3 ext4 apfs mbr gpt
doc_type "WIM image" wim swm esd
doc_type "Split archive" 001
doc_type "Other archive" nsis msi msp mslz lzx base64 uefif
cat <<EOF
    </array>
</dict>
</plist>
EOF
} > "$APP/Contents/Info.plist"
plutil -lint "$APP/Contents/Info.plist" >/dev/null

echo "==> Signing (ad-hoc)"
codesign --force --deep --sign - "$APP"
codesign --verify --verbose=1 "$APP"

# Let LaunchServices know about the new document types.
LSREG=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister
[ -x "$LSREG" ] && "$LSREG" -f "$APP" || true

echo "==> Done: $APP"
