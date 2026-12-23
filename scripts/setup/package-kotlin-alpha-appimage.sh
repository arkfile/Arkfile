#!/bin/bash
# Wrap the Compose release app image as the unsigned alpha AppImage.
# Compose packageReleaseAppImage on this host writes an app image, not an AppImage.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
APP_IMAGE="$REPO_ROOT/clients/kotlin/desktopApp/build/compose/binaries/main-release/app/Arkfile"
TOOL_DIR="${ARKFILE_KOTLIN_BUILD_DIR:-/tmp/arkfile-kotlin-build}"
TOOL="$TOOL_DIR/appimagetool-x86_64.AppImage"
TOOL_URL="https://github.com/AppImage/appimagetool/releases/download/1.9.1/appimagetool-x86_64.AppImage"
WRAPPER_SRC="$REPO_ROOT/clients/releases/alpha/Arkfile-0.1.0-alpha-linux-x86_64.AppImage"
OUT="$TOOL_DIR/Arkfile-0.1.0-alpha-linux-x86_64.AppImage"
APPDIR="$TOOL_DIR/arkfile-appdir"

if [ ! -x "$APP_IMAGE/bin/Arkfile" ]; then
    echo "[X] Missing release app image: $APP_IMAGE"
    exit 1
fi
if [ ! -f "$APP_IMAGE/lib/runtime/lib/server/libjvm.so" ]; then
    echo "[X] Missing packaged JVM runtime"
    exit 1
fi
# Distro OpenJDK on this Debian 13 host needs GLIBC_2.38. Temurin 21 stays at or below 2.34.
bash "$SCRIPT_DIR/check-glibc-floor.sh" "$APP_IMAGE/lib/runtime/lib/server/libjvm.so"
mkdir -p "$APP_IMAGE/lib/app/resources"
for library in libarkfile_native.so libarkfile_fido.so; do
    src="$TOOL_DIR/native/linux-x86_64/$library"
    if [ ! -f "$src" ]; then
        echo "[X] Missing $src"
        exit 1
    fi
    cp -a "$src" "$APP_IMAGE/lib/app/resources/$library"
done

mkdir -p "$TOOL_DIR"
if [ ! -x "$TOOL" ]; then
    echo "[INFO] Downloading appimagetool 1.9.1"
    curl -fsSL -o "$TOOL" "$TOOL_URL"
    chmod +x "$TOOL"
fi

if [ ! -f "$WRAPPER_SRC" ]; then
    echo "[X] Missing current alpha AppImage to reuse AppRun, desktop file, and icon"
    exit 1
fi

rm -rf "$APPDIR" "$TOOL_DIR/arkfile-appimage-inspect"
mkdir -p "$APPDIR/usr" "$TOOL_DIR/arkfile-appimage-inspect"
(
    cd "$TOOL_DIR/arkfile-appimage-inspect"
    "$WRAPPER_SRC" --appimage-extract >/dev/null
)
cp -a "$APP_IMAGE/." "$APPDIR/usr/"
cp "$TOOL_DIR/arkfile-appimage-inspect/squashfs-root/AppRun" "$APPDIR/AppRun"
cp "$TOOL_DIR/arkfile-appimage-inspect/squashfs-root/arkfile.desktop" "$APPDIR/arkfile.desktop"
cp "$TOOL_DIR/arkfile-appimage-inspect/squashfs-root/arkfile.png" "$APPDIR/arkfile.png"
chmod +x "$APPDIR/AppRun"

ARCH=x86_64 APPIMAGE_EXTRACT_AND_RUN=1 "$TOOL" "$APPDIR" "$OUT"
chmod +x "$OUT"
bash "$SCRIPT_DIR/check-glibc-floor.sh" \
    "$APP_IMAGE/bin/Arkfile" \
    "$APP_IMAGE/lib/runtime/lib/server/libjvm.so" \
    "$APP_IMAGE/lib/app/libskiko-linux-x64.so" \
    "$APP_IMAGE/lib/app/resources/libarkfile_native.so" \
    "$APP_IMAGE/lib/app/resources/libarkfile_fido.so"
bash "$SCRIPT_DIR/publish-kotlin-alpha.sh" "$OUT" "Arkfile-0.1.0-alpha-linux-x86_64.AppImage"
