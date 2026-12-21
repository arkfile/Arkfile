#!/bin/bash
# Build the Linux libarkfile_native shared library out of tree.
#
# Vendored sources stay read-only. Staged copies, libsodium, and the JDK used
# for jni.h live under ${ARKFILE_KOTLIN_BUILD_DIR:-/tmp/arkfile-kotlin-build}.
# Pass --sanitize to compile the ASan + UBSan library used by jvmSanitizerTest.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/build-config.sh"

SANITIZE=0
if [ "${1:-}" = "--sanitize" ]; then
    SANITIZE=1
elif [ -n "${1:-}" ]; then
    echo "[X] Unknown argument: $1"
    exit 1
fi

BUILD_ROOT="${ARKFILE_KOTLIN_BUILD_DIR:-/tmp/arkfile-kotlin-build}"
if [ "$SANITIZE" -eq 1 ]; then
    TARGET_NAME="linux-x86_64-san"
else
    TARGET_NAME="linux-x86_64"
fi
TARGET_DIR="$BUILD_ROOT/native/$TARGET_NAME"
STAGE="$TARGET_DIR/stage"
SO_PATH="$TARGET_DIR/libarkfile_native.so"
STAMP_PATH="$TARGET_DIR/.build-stamp"
JDK_DIR="$BUILD_ROOT/jdk-21"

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

ensure_jdk() {
    if [ -n "${JAVA_HOME:-}" ] && [ -f "${JAVA_HOME}/include/jni.h" ] && [ -x "${JAVA_HOME}/bin/java" ]; then
        return 0
    fi
    if [ -x "$JDK_DIR/bin/java" ] && [ -f "$JDK_DIR/include/jni.h" ]; then
        export JAVA_HOME="$JDK_DIR"
        return 0
    fi
    echo "[INFO] Downloading Temurin JDK 21 for jni.h and the desktop runtime"
    mkdir -p "$BUILD_ROOT"
    local tarball="$BUILD_ROOT/temurin-21.tar.gz"
    curl -fL --retry 3 -A "arkfile-kotlin-build" \
        -o "$tarball" \
        "https://api.adoptium.net/v3/binary/latest/21/ga/linux/x64/jdk/hotspot/normal/eclipse?project=jdk"
    local unpack="$BUILD_ROOT/jdk-unpack"
    rm -rf "$unpack"
    mkdir -p "$unpack"
    tar -xzf "$tarball" -C "$unpack"
    local extracted
    extracted="$(find "$unpack" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
    if [ -z "$extracted" ] || [ ! -x "$extracted/bin/java" ]; then
        echo "[X] Temurin archive did not contain a JDK"
        exit 1
    fi
    rm -rf "$JDK_DIR"
    mv "$extracted" "$JDK_DIR"
    rm -rf "$unpack" "$tarball"
    export JAVA_HOME="$JDK_DIR"
}

require_pin "$VENDOR_C_LIBOPAQUE_DIR" "$VENDOR_C_LIBOPAQUE_COMMIT" "libopaque"
require_pin "$VENDOR_C_LIBOPRF_DIR" "$VENDOR_C_LIBOPRF_COMMIT" "liboprf"
require_pin "$REPO_ROOT/vendor_c/jedisct1/libsodium" "$VENDOR_C_LIBSODIUM_COMMIT" "libsodium"
require_pin "$VENDOR_C_ARGON2_DIR" "$VENDOR_C_ARGON2_COMMIT" "phc-winner-argon2"
ensure_jdk

JNI_HASH="$(sha256sum \
    "$REPO_ROOT/clients/kotlin/native/arkfile_jni.c" \
    "$REPO_ROOT/clients/kotlin/native/CMakeLists.txt" \
    "$REPO_ROOT/clients/kotlin/native/argon2_blake2_prefix.h" \
    "$SCRIPT_DIR/build-kotlin-native.sh" | sha256sum | awk '{print $1}')"
STAMP="sodium=$VENDOR_C_LIBSODIUM_COMMIT opaque=$VENDOR_C_LIBOPAQUE_COMMIT oprf=$VENDOR_C_LIBOPRF_COMMIT argon2=$VENDOR_C_ARGON2_COMMIT sanitize=$SANITIZE jni=$JNI_HASH"
if [ -f "$SO_PATH" ] && [ -f "$STAMP_PATH" ] && [ "$(cat "$STAMP_PATH")" = "$STAMP" ]; then
    echo "[OK] libarkfile_native is current: $SO_PATH"
else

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

SODIUM_CFLAGS="-O2 -fPIC -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2"
SODIUM_CONFIG=(--enable-static --disable-shared)
if [ "$SANITIZE" -eq 1 ]; then
    SODIUM_CFLAGS="-O1 -g -fPIC -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all -mno-direct-extern-access"
    SODIUM_CONFIG+=(--disable-asm)
fi

echo "[INFO] Configuring vendored libsodium"
(
    cd "$STAGE/libsodium"
    if [ -f Makefile ]; then
        make distclean >/dev/null 2>&1 || true
    fi
    if [ ! -f configure ]; then
        ./autogen.sh -s
    fi
    # shellcheck disable=SC2086
    ./configure "${SODIUM_CONFIG[@]}" CFLAGS="$SODIUM_CFLAGS"
    make -j"$(nproc)"
)
SODIUM_A="$STAGE/libsodium/src/libsodium/.libs/libsodium.a"
SODIUM_INCLUDE="$STAGE/libsodium/src/libsodium/include"
if [ ! -f "$SODIUM_A" ]; then
    echo "[X] libsodium archive was not produced"
    exit 1
fi

CMAKE_ARGS=(
    -S "$REPO_ROOT/clients/kotlin/native"
    -B "$TARGET_DIR/cmake"
    -DSODIUM_INCLUDE="$SODIUM_INCLUDE"
    -DSODIUM_LIBRARY="$SODIUM_A"
    -DARKFILE_STAGED="$STAGE"
    -DJAVA_HOME="$JAVA_HOME"
)
if [ "$SANITIZE" -eq 1 ]; then
    CMAKE_ARGS+=(-DARKFILE_SANITIZE=ON)
else
    CMAKE_ARGS+=(-DARKFILE_SANITIZE=OFF)
fi

echo "[INFO] Compiling libarkfile_native ($TARGET_NAME)"
cmake "${CMAKE_ARGS[@]}"
cmake --build "$TARGET_DIR/cmake" --parallel "$(nproc)"
BUILT="$(find "$TARGET_DIR/cmake" -name 'libarkfile_native.so' -type f | head -n 1)"
if [ -z "$BUILT" ]; then
    echo "[X] libarkfile_native.so was not produced"
    exit 1
fi
cp -a "$BUILT" "$SO_PATH"
printf '%s\n' "$STAMP" > "$STAMP_PATH"
echo "[OK] Built $SO_PATH"
fi

if [ "$SANITIZE" -eq 0 ]; then
    init_fido_paths
    FIDO_SO="$TARGET_DIR/libarkfile_fido.so"
    FIDO_STAMP_PATH="$TARGET_DIR/.fido-stamp"
    if [ ! -f "$FIDO_LIB" ]; then
        echo "[!] Vendored libfido2 is missing; security keys stay unavailable until scripts/setup/build-libfido2.sh has been run"
    else
        FIDO_HASH="$(sha256sum \
            "$REPO_ROOT/clients/kotlin/native/fido/fido_jni.c" \
            "$REPO_ROOT/clients/kotlin/native/fido/CMakeLists.txt" \
            "$REPO_ROOT/clictap/fido_wrapper.c" \
            "$REPO_ROOT/clictap/fido_wrapper.h" \
            "$FIDO_LIB" | sha256sum | awk '{print $1}')"
        if [ ! -f "$FIDO_SO" ] || [ ! -f "$FIDO_STAMP_PATH" ] || [ "$(cat "$FIDO_STAMP_PATH")" != "$FIDO_HASH" ]; then
            echo "[INFO] Compiling libarkfile_fido"
            cmake \
                -S "$REPO_ROOT/clients/kotlin/native/fido" \
                -B "$TARGET_DIR/fido-cmake" \
                -DFIDO_PREFIX="$FIDO_PREFIX" \
                -DJAVA_HOME="$JAVA_HOME" \
                -DARKFILE_FIDO_WRAPPER="$REPO_ROOT/clictap/fido_wrapper.c"
            cmake --build "$TARGET_DIR/fido-cmake" --parallel "$(nproc)"
            FIDO_BUILT="$(find "$TARGET_DIR/fido-cmake" -name 'libarkfile_fido.so' -type f | head -n 1)"
            if [ -z "$FIDO_BUILT" ]; then
                echo "[X] libarkfile_fido.so was not produced"
                exit 1
            fi
            cp -a "$FIDO_BUILT" "$FIDO_SO"
            printf '%s\n' "$FIDO_HASH" > "$FIDO_STAMP_PATH"
        fi
        echo "[OK] Security key library: $FIDO_SO"
    fi
fi
