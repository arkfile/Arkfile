#!/bin/bash
# Download Eclipse Temurin JDK 21 into the Kotlin build dir when missing.
# Packaging must use this JDK so the bundled runtime is not Debian's OpenJDK,
# which currently requires glibc 2.38.

set -euo pipefail

BUILD_ROOT="${ARKFILE_KOTLIN_BUILD_DIR:-/tmp/arkfile-kotlin-build}"
JDK_DIR="$BUILD_ROOT/jdk-21"

if [ -x "$JDK_DIR/bin/java" ] && [ -x "$JDK_DIR/bin/jpackage" ] && [ -f "$JDK_DIR/include/jni.h" ]; then
    echo "[OK] Temurin JDK 21 already present: $JDK_DIR"
    exit 0
fi

echo "[INFO] Downloading Temurin JDK 21 for desktop packaging"
mkdir -p "$BUILD_ROOT"
tarball="$BUILD_ROOT/temurin-21.tar.gz"
curl -fL --retry 3 -A "arkfile-kotlin-build" \
    -o "$tarball" \
    "https://api.adoptium.net/v3/binary/latest/21/ga/linux/x64/jdk/hotspot/normal/eclipse?project=jdk"
unpack="$BUILD_ROOT/jdk-unpack"
rm -rf "$unpack"
mkdir -p "$unpack"
tar -xzf "$tarball" -C "$unpack"
extracted="$(find "$unpack" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
if [ -z "$extracted" ] || [ ! -x "$extracted/bin/java" ] || [ ! -x "$extracted/bin/jpackage" ]; then
    echo "[X] Temurin archive did not contain a JDK with jpackage"
    exit 1
fi
rm -rf "$JDK_DIR"
mv "$extracted" "$JDK_DIR"
rm -rf "$unpack" "$tarball"
echo "[OK] Installed Temurin JDK 21 at $JDK_DIR"
"$JDK_DIR/bin/java" -version
