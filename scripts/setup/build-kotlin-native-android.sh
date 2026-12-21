#!/bin/bash
# Build libarkfile_native.so for Android arm64-v8a, out of tree.
# Does not install Android Studio, an emulator, or extra SDK packages.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/build-config.sh"

BUILD_ROOT="${ARKFILE_KOTLIN_BUILD_DIR:-/tmp/arkfile-kotlin-build}"
TARGET_DIR="$BUILD_ROOT/native/android-arm64-v8a"
STAGE="$TARGET_DIR/stage"
SO_PATH="$TARGET_DIR/libarkfile_native.so"
STAMP_PATH="$TARGET_DIR/.build-stamp"
NDK_VERSION="28.2.13676358"
ANDROID_HOME="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
NDK="$ANDROID_HOME/ndk/$NDK_VERSION"
API=28

if [ ! -d "$NDK" ]; then
    echo "[X] Android NDK $NDK_VERSION is not installed at $NDK"
    exit 1
fi

require_pin() {
    local dir="$1"
    local expected="$2"
    local label="$3"
    if [ ! -d "$dir" ]; then
        echo "[X] Missing $label source: $dir"
        exit 1
    fi
    local actual
    actual="$(git -C "$dir" rev-parse HEAD 2>/dev/null || true)"
    if [ "$actual" != "$expected" ]; then
        echo "[X] $label is $actual, expected $expected"
        exit 1
    fi
}

require_pin "$VENDOR_C_LIBOPAQUE_DIR" "$VENDOR_C_LIBOPAQUE_COMMIT" "libopaque"
require_pin "$VENDOR_C_LIBOPRF_DIR" "$VENDOR_C_LIBOPRF_COMMIT" "liboprf"
require_pin "$REPO_ROOT/vendor_c/jedisct1/libsodium" "$VENDOR_C_LIBSODIUM_COMMIT" "libsodium"
require_pin "$VENDOR_C_ARGON2_DIR" "$VENDOR_C_ARGON2_COMMIT" "phc-winner-argon2"

JNI_HASH="$(sha256sum \
    "$REPO_ROOT/clients/kotlin/native/arkfile_jni.c" \
    "$REPO_ROOT/clients/kotlin/native/CMakeLists.txt" \
    "$REPO_ROOT/clients/kotlin/native/argon2_blake2_prefix.h" \
    "$SCRIPT_DIR/build-kotlin-native-android.sh" | sha256sum | awk '{print $1}')"
STAMP="sodium=$VENDOR_C_LIBSODIUM_COMMIT opaque=$VENDOR_C_LIBOPAQUE_COMMIT oprf=$VENDOR_C_LIBOPRF_COMMIT argon2=$VENDOR_C_ARGON2_COMMIT ndk=$NDK_VERSION api=$API jni=$JNI_HASH"
if [ -f "$SO_PATH" ] && [ -f "$STAMP_PATH" ] && [ "$(cat "$STAMP_PATH")" = "$STAMP" ]; then
    echo "[OK] Android libarkfile_native is current: $SO_PATH"
    exit 0
fi

echo "[INFO] Staging vendored C sources under $STAGE"
rm -rf "$STAGE"
mkdir -p "$STAGE/liboprf" "$STAGE/libopaque" "$STAGE/argon2" "$STAGE/include/oprf" "$STAGE/libsodium"
cp -a "$LIBOPRF_SRC/oprf.c" "$LIBOPRF_SRC/toprf.c" "$LIBOPRF_SRC/utils.c" \
    "$LIBOPRF_SRC/oprf.h" "$LIBOPRF_SRC/toprf.h" "$LIBOPRF_SRC/utils.h" \
    "$STAGE/liboprf/"
cp -a "$LIBOPRF_SRC/oprf.h" "$LIBOPRF_SRC/toprf.h" "$STAGE/include/oprf/"
cp -a "$LIBOPAQUE_SRC/opaque.c" "$LIBOPAQUE_SRC/common.c" "$LIBOPAQUE_SRC/opaque.h" "$LIBOPAQUE_SRC/common.h" \
    "$STAGE/libopaque/"
cp -a "$VENDOR_C_ARGON2_DIR/." "$STAGE/argon2/"
cp -a "$REPO_ROOT/vendor_c/jedisct1/libsodium/." "$STAGE/libsodium/"

TOOLCHAIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64"
CC="$TOOLCHAIN/bin/aarch64-linux-android${API}-clang"
if [ ! -x "$CC" ]; then
    echo "[X] Missing Android compiler: $CC"
    exit 1
fi

echo "[INFO] Configuring vendored libsodium for Android arm64"
(
    cd "$STAGE/libsodium"
    if [ -f Makefile ]; then
        make distclean >/dev/null 2>&1 || true
    fi
    if [ ! -f configure ]; then
        ./autogen.sh -s
    fi
    # Full build, PIC, and no --disable-pie. The stock android-build.sh passes
    # --disable-pie and defaults to a minimal libsodium, which breaks libopaque.
    ./configure \
        --enable-static \
        --disable-shared \
        --host=aarch64-linux-android \
        --prefix="$STAGE/libsodium-prefix" \
        CC="$CC" \
        CFLAGS="-O2 -fPIC" \
        LDFLAGS="-Wl,-z,max-page-size=16384"
    make -j"$(nproc)"
)

SODIUM_A="$STAGE/libsodium/src/libsodium/.libs/libsodium.a"
SODIUM_INCLUDE="$STAGE/libsodium/src/libsodium/include"
if [ ! -f "$SODIUM_A" ]; then
    echo "[X] Android libsodium archive was not produced"
    exit 1
fi

JNI_INCLUDE="$TOOLCHAIN/sysroot/usr/include"
echo "[INFO] Compiling Android libarkfile_native"
cmake \
    -S "$REPO_ROOT/clients/kotlin/native" \
    -B "$TARGET_DIR/cmake" \
    -DCMAKE_TOOLCHAIN_FILE="$NDK/build/cmake/android.toolchain.cmake" \
    -DANDROID_ABI=arm64-v8a \
    -DANDROID_PLATFORM="android-$API" \
    -DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON \
    -DSODIUM_INCLUDE="$SODIUM_INCLUDE" \
    -DSODIUM_LIBRARY="$SODIUM_A" \
    -DARKFILE_STAGED="$STAGE" \
    -DJNI_INCLUDE="$JNI_INCLUDE" \
    -DARKFILE_ANDROID=ON \
    -DARKFILE_SANITIZE=OFF
cmake --build "$TARGET_DIR/cmake" --parallel "$(nproc)"
BUILT="$(find "$TARGET_DIR/cmake" -name 'libarkfile_native.so' -type f | head -n 1)"
if [ -z "$BUILT" ]; then
    echo "[X] Android libarkfile_native.so was not produced"
    exit 1
fi
cp -a "$BUILT" "$SO_PATH"
printf '%s\n' "$STAMP" > "$STAMP_PATH"
echo "[OK] Built $SO_PATH"
