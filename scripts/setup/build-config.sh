#!/bin/bash
# Shared build configuration for Arkfile
# Source this file in all build/setup/deploy scripts
#
# Usage: source "$(dirname "$0")/build-config.sh" 2>/dev/null || source scripts/setup/build-config.sh

# =============================================================================
# BUILD ROOT CONFIGURATION
# =============================================================================
# Default to /var/tmp/arkfile-build for POSIX compliance across all target OSs
# Override with ARKFILE_BUILD_DIR environment variable if needed
export BUILD_ROOT="${ARKFILE_BUILD_DIR:-/var/tmp/arkfile-build}"

# =============================================================================
# CADDY / DNS-01 (deSEC) BUILD PINS (VPS deploy via xcaddy)
# =============================================================================
# github.com/caddy-dns/desec tags start at v1.0.0 (v0.2.x is libdns/desec, not this module).
# deSEC v1.1.0 and Caddy v2.11.4 both resolve the stable libdns v1.1.1 API.
export XCADDY_VERSION="${XCADDY_VERSION:-v0.4.6}"
export CADDY_VERSION="${CADDY_VERSION:-v2.11.9}"
export CADDY_DESEC_MODULE="${CADDY_DESEC_MODULE:-github.com/caddy-dns/desec@v1.1.0}"
export SYFT_VERSION="${SYFT_VERSION:-v1.48.0}"

# =============================================================================
# BUILD SUBDIRECTORIES
# =============================================================================
export BUILD_BIN="$BUILD_ROOT/bin"                    # Go binaries
export BUILD_CLIENT="$BUILD_ROOT/client"              # Client static files
export BUILD_CLIENT_JS="$BUILD_ROOT/client/static/js" # JavaScript/TypeScript
export BUILD_CLIENT_JS_DIST="$BUILD_ROOT/client/static/js/dist"  # TS compiled output
export BUILD_CLIBS="$BUILD_ROOT/c-libs"               # C static libraries (.a files)
export BUILD_WASM="$BUILD_ROOT/wasm"                  # WASM build output
export BUILD_EMSDK="$BUILD_ROOT/emsdk"                # Emscripten SDK
export BUILD_DATABASE="$BUILD_ROOT/database"          # Database schema copies
export BUILD_SYSTEMD="$BUILD_ROOT/systemd"            # Systemd service copies
export BUILD_WEBROOT="$BUILD_ROOT/webroot"            # Web root (error pages, etc.)

# =============================================================================
# SOURCE DIRECTORIES (in repo)
# =============================================================================
export SRC_CLIENT="client/static"
export SRC_CLIENT_JS="client/static/js"
export SRC_CLIENT_JS_SRC="client/static/js/src"
export SRC_DATABASE="database"
export SRC_SYSTEMD="systemd"
export SRC_VENDOR_STEF="vendor_c/stef"

# =============================================================================
# C VENDOR PATHS (vendor_c/ -- never modified by go mod vendor)
# =============================================================================
export VENDOR_C_ROOT="vendor_c"
export VENDOR_C_STEF="$VENDOR_C_ROOT/stef"
export VENDOR_C_LIBOPAQUE_DIR="$VENDOR_C_STEF/libopaque"
export VENDOR_C_LIBOPRF_DIR="$VENDOR_C_STEF/liboprf"
export LIBOPAQUE_SRC="$VENDOR_C_LIBOPAQUE_DIR/src"
export LIBOPRF_SRC="$VENDOR_C_LIBOPRF_DIR/src"
export OPAQUE_C_SOURCE="$LIBOPAQUE_SRC/opaque.c"
export OPRF_C_SOURCE="$LIBOPRF_SRC/oprf.c"

export VENDOR_C_LIBOPAQUE_COMMIT="${VENDOR_C_LIBOPAQUE_COMMIT:-6e9ac92f9a2289679e04b0b0c5fdc307bb3de54e}"
export VENDOR_C_LIBOPRF_COMMIT="${VENDOR_C_LIBOPRF_COMMIT:-a8c0410c1cfab9e8dddc8c5f6197d4f7226f6228}"
export VENDOR_C_LIBSODIUM_TAG="${VENDOR_C_LIBSODIUM_TAG:-1.0.22-RELEASE}"
export VENDOR_C_LIBSODIUM_COMMIT="${VENDOR_C_LIBSODIUM_COMMIT:-77e1ce5d6dee871c49ef211222ba18ef0c486bda}"
# phc-winner-argon2 release 20190702. Libsodium's public crypto_pwhash_argon2id
# hardcodes a 16-byte salt and parallelism 1, so the Kotlin native library uses this tree.
export VENDOR_C_ARGON2_DIR="${VENDOR_C_ARGON2_DIR:-$VENDOR_C_ROOT/P-H-C/phc-winner-argon2}"
export VENDOR_C_ARGON2_TAG="${VENDOR_C_ARGON2_TAG:-20190702}"
export VENDOR_C_ARGON2_COMMIT="${VENDOR_C_ARGON2_COMMIT:-62358ba2123abd17fccf2a108a301d4b52c01a7c}"

export LIBFIDO2_VERSION="${LIBFIDO2_VERSION:-1.17.0}"
export LIBFIDO2_COMMIT="${LIBFIDO2_COMMIT:-b974e7cf2ee7392134cc12c08b76a068cf250dd8}"
export LIBCBOR_VERSION="${LIBCBOR_VERSION:-0.14.1}"
export LIBCBOR_COMMIT="${LIBCBOR_COMMIT:-4218162778124ab87b108bac3456aecd6d9d1938}"
export ZLIB_VERSION="${ZLIB_VERSION:-1.3.2}"
export ZLIB_COMMIT="${ZLIB_COMMIT:-da607da739fa6047df13e66a2af6b8bec7c2a498}"
export OPENSSL_VERSION="${OPENSSL_VERSION:-3.5.10}"
export OPENSSL_COMMIT="${OPENSSL_COMMIT:-938b2b47eb2a7c2d12fd0f23aa14b560249883ca}"
export EMSCRIPTEN_VERSION="${EMSCRIPTEN_VERSION:-6.0.3}"
export LIBSODIUM_JS_VERSION="${LIBSODIUM_JS_VERSION:-0.8.4}"
export LIBSODIUM_JS_COMMIT="${LIBSODIUM_JS_COMMIT:-2830fcf2ce8cefd3fdc7e1efc9fc1cee1d2d95b7}"

# Last Zig-built Bun. 1.4+ is the Rust rewrite and is not used.
# Install: curl -fsSL https://bun.sh/install | bash -s "bun-v${BUN_ZIG_VERSION}"
export BUN_ZIG_VERSION="${BUN_ZIG_VERSION:-1.3.14}"

# =============================================================================
# C LIBRARY PATHS
# =============================================================================
export LIBOPAQUE_A="$LIBOPAQUE_SRC/libopaque.a"
export LIBOPRF_A="$LIBOPRF_SRC/liboprf.a"
export NOISE_XK_A="$LIBOPRF_SRC/noise_xk/liboprf-noiseXK.a"

# Native libsodium is vendored and built from source.
export LIBSODIUM_DIR="$VENDOR_C_ROOT/jedisct1/libsodium"
export LIBSODIUM_INCLUDE="$LIBSODIUM_DIR/src/libsodium/include"
export LIBSODIUM_A="$LIBSODIUM_DIR/src/libsodium/.libs/libsodium.a"
export NATIVE_CRYPTO_BUILD_STAMP="$BUILD_CLIBS/native-crypto-build.stamp"
export LIBOPAQUE_WASM_BUILD_STAMP="$BUILD_WASM/libopaque-wasm-build.stamp"

# CLI FIDO2 stack (libfido2 + libcbor + zlib + libcrypto); not linked by the server.
# Paths are set by init_fido_paths() after detect_build_platform() (per BUILD_PLATFORM).
export FIDO_PREFIX=""
export FIDO_LIB=""
export FIDO_BUILD_STAMP_FILE=""

init_fido_paths() {
    detect_build_platform
    export FIDO_PREFIX="${BUILD_CLIBS}/fido/${BUILD_PLATFORM}"
    export FIDO_LIB="${FIDO_PREFIX}/lib/libfido2.a"
    export FIDO_BUILD_STAMP_FILE="${FIDO_PREFIX}/.build-platform-stamp"
}

# =============================================================================
# CROSS-PLATFORM BUILD DETECTION (shared by libopaque, libfido2, build.sh)
# =============================================================================

find_make_command() {
    if command -v gmake >/dev/null 2>&1; then
        echo "gmake"
    elif command -v make >/dev/null 2>&1; then
        echo "make"
    else
        return 1
    fi
}

get_parallel_jobs() {
    local n=2

    if command -v getconf >/dev/null 2>&1; then
        n="$(getconf _NPROCESSORS_ONLN 2>/dev/null || true)"
    elif command -v nproc >/dev/null 2>&1; then
        n="$(nproc 2>/dev/null || true)"
    elif command -v sysctl >/dev/null 2>&1; then
        n="$(sysctl -n hw.ncpu 2>/dev/null || true)"
    fi

    if [ -z "$n" ] || ! [ "$n" -gt 0 ] 2>/dev/null; then
        n=2
    fi

    # Heavy vendored C builds: use half of online CPUs (minimum 1).
    if [ "$n" -gt 1 ] 2>/dev/null; then
        n=$(( n / 2 ))
    fi

    echo "$n"
}

# Normalise uname -s / -m into BUILD_OS, BUILD_ARCH, BUILD_PLATFORM.
detect_build_platform() {
    local raw_os raw_arch
    raw_os="$(uname -s)"
    raw_arch="$(uname -m)"

    case "$raw_os" in
        Linux)     BUILD_OS=linux ;;
        FreeBSD)   BUILD_OS=freebsd ;;
        OpenBSD)   BUILD_OS=openbsd ;;
        Darwin)    BUILD_OS=darwin ;;
        *)         BUILD_OS=unknown ;;
    esac

    case "$raw_arch" in
        x86_64|amd64)          BUILD_ARCH=amd64 ;;
        aarch64|arm64)         BUILD_ARCH=arm64 ;;
        armv7l|armv6l|armv7)   BUILD_ARCH=arm32 ;;
        i386|i686)             BUILD_ARCH=x86 ;;
        ppc64le)               BUILD_ARCH=ppc64le ;;
        ppc64|powerpc64)       BUILD_ARCH=ppc64 ;;
        riscv64)               BUILD_ARCH=riscv64 ;;
        s390x)                 BUILD_ARCH=s390x ;;
        *)                     BUILD_ARCH="$raw_arch" ;;
    esac

    export BUILD_OS BUILD_ARCH BUILD_PLATFORM="${BUILD_OS}-${BUILD_ARCH}"
}

# Map host triplet to an OpenSSL 3 ./Configure target for vendored libcrypto.
detect_openssl_configure_target() {
    detect_build_platform
    local target=""

    case "$BUILD_OS" in
        linux)
            case "$BUILD_ARCH" in
                amd64)    target="linux-x86_64" ;;
                arm64)    target="linux-aarch64" ;;
                arm32)    target="linux-armv4" ;;
                x86)      target="linux-x86" ;;
                ppc64le)  target="linux-ppc64le" ;;
                ppc64)    target="linux-ppc64" ;;
                riscv64)  target="linux-riscv64" ;;
                s390x)    target="linux-s390x" ;;
            esac
            ;;
        freebsd)
            case "$BUILD_ARCH" in
                amd64)  target="BSD-x86_64" ;;
                arm64)  target="BSD-aarch64" ;;
                x86)    target="BSD-x86" ;;
            esac
            ;;
        openbsd)
            case "$BUILD_ARCH" in
                amd64)  target="openbsd-amd64" ;;
                arm64)  target="openbsd-arm64" ;;
            esac
            ;;
        darwin)
            case "$BUILD_ARCH" in
                amd64)  target="darwin64-x86_64-cc" ;;
                arm64)  target="darwin64-arm64-cc" ;;
            esac
            ;;
    esac

    if [ -z "$target" ]; then
        echo "[X] No OpenSSL Configure target for ${BUILD_OS}/${BUILD_ARCH} ($(uname -s)/$(uname -m))" >&2
        return 1
    fi
    echo "$target"
}

is_linux_musl() {
    detect_build_platform
    [ "$BUILD_OS" = "linux" ] || return 1
    if [ -f /etc/alpine-release ]; then
        return 0
    fi
    if command -v ldd >/dev/null 2>&1 && ldd --version 2>&1 | grep -qi musl; then
        return 0
    fi
    return 1
}

# OS-provided libraries linked dynamically when building FIDO-enabled CLIs.
# Vendored FIDO/OPAQUE archives are linked statically via cli_fido_cgo_ldflags().
fido_cgo_os_dynamic_libs() {
    detect_build_platform
    case "$BUILD_OS" in
        linux)
            echo "-ludev -lpthread"
            ;;
        freebsd|openbsd)
            echo "-lpthread"
            ;;
        darwin)
            echo "-framework CoreFoundation -framework IOKit"
            ;;
        *)
            echo "-lpthread"
            ;;
    esac
}

# Backward-compatible alias used by build-libfido2.sh logging.
fido_cgo_extra_libs() {
    fido_cgo_os_dynamic_libs
}

# Documented Linux CLI runtime dynamic libraries (whitelist for verify + release notes).
# libcap is a transitive dependency of systemd libudev on RHEL/Alma/Fedora.
cli_linux_dynamic_runtime_libs() {
    echo "libudev libcap libc libpthread libdl libresolv libm libgcc_s"
}

# CGO CFLAGS for OPAQUE-only binaries (server).
opaque_cgo_cflags() {
    echo "-I./${LIBOPAQUE_SRC} -I./${LIBOPRF_SRC} -I./${LIBSODIUM_INCLUDE}"
}

# CGO LDFLAGS for OPAQUE-only binaries (server, fully static via server_go_ldflags).
opaque_cgo_ldflags() {
    local repo_root="${1:-.}"
    repo_root="$(cd "$repo_root" && pwd)"
    echo "-L./${LIBOPAQUE_SRC} -L./${LIBOPRF_SRC} -lopaque -loprf ${repo_root}/${LIBSODIUM_A}"
}

# Go module path used for -ldflags -X injection into config.Version / config.GitCommit.
ARKFILE_GO_MODULE="${ARKFILE_GO_MODULE:-github.com/arkfile/Arkfile}"

# Release version for binaries (override with VERSION=...).
# Prefer a v* git tag when present; otherwise the default in config/version.go.
resolve_build_version() {
    local tagged fallback repo_root
    if [ -n "${VERSION:-}" ]; then
        echo "$VERSION"
        return 0
    fi
    tagged="$(git describe --tags --match 'v*' --dirty 2>/dev/null || true)"
    if [ -n "$tagged" ]; then
        echo "$tagged"
        return 0
    fi
    repo_root="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
    fallback="$(grep -E '^\s*var Version\s*=' "${repo_root}/config/version.go" 2>/dev/null | sed -n 's/.*"\([^"]*\)".*/\1/p' | head -1)"
    if [ -n "$fallback" ]; then
        echo "$fallback"
        return 0
    fi
    echo "unknown"
}

# Short pushed git commit for binaries (override with GIT_COMMIT=...).
# Use the newest commit shared by HEAD and its upstream tracking branch. This
# identifies the clean GitHub-backed base of a dirty or locally-ahead checkout
# without claiming code that exists only locally or only on the remote branch.
resolve_git_commit() {
    local commit upstream
    if [ -n "${GIT_COMMIT:-}" ]; then
        echo "$GIT_COMMIT"
        return 0
    fi

    upstream="$(git rev-parse --abbrev-ref --symbolic-full-name '@{upstream}' 2>/dev/null || true)"
    if [ -n "$upstream" ]; then
        commit="$(git merge-base HEAD "$upstream" 2>/dev/null || true)"
        if [ -n "$commit" ]; then
            git rev-parse --short "$commit"
            return 0
        fi
    fi

    commit="$(git rev-parse --short HEAD 2>/dev/null || true)"
    if [ -z "$commit" ]; then
        echo "unknown"
        return 0
    fi
    echo "$commit"
}

# -X fragments shared by server and CLI ldflags.
version_go_ldflags_x() {
    local version commit
    version="$(resolve_build_version)"
    commit="$(resolve_git_commit)"
    echo "-X ${ARKFILE_GO_MODULE}/config.Version=${version} -X ${ARKFILE_GO_MODULE}/config.GitCommit=${commit}"
}

# Go -ldflags for the server binary (fully static).
server_go_ldflags() {
    echo "-s -w -buildid= -extldflags \"-static\" $(version_go_ldflags_x)"
}

# Go -ldflags for FIDO-enabled CLIs (vendored C static; OS libs dynamic).
cli_go_ldflags() {
    echo "-s -w -buildid= $(version_go_ldflags_x)"
}

# CGO CFLAGS for FIDO-enabled CLIs.
cli_fido_cgo_cflags() {
    echo "$(opaque_cgo_cflags) -I./clictap -I${FIDO_PREFIX}/include"
}

# CGO LDFLAGS for FIDO-enabled CLIs: static vendored bucket, dynamic OS bucket.
cli_fido_cgo_ldflags() {
    local repo_root="${1:-.}"
    repo_root="$(cd "$repo_root" && pwd)"
    local os_dynamic
    os_dynamic="$(fido_cgo_os_dynamic_libs)"
    echo "-Wl,-Bstatic -L./${LIBOPAQUE_SRC} -L./${LIBOPRF_SRC} -lopaque -loprf ${repo_root}/${LIBSODIUM_A} -L${FIDO_PREFIX}/lib -lfido2 -lcbor -lcrypto -lz -Wl,-Bdynamic ${os_dynamic}"
}

# Verify the server binary is fully static.
verify_server_binary_static() {
    local binary="$1"
    local base

    if [ ! -f "$binary" ]; then
        echo "[X] Binary not found: $binary" >&2
        return 1
    fi

    base="$(basename "$binary")"

    if [ "$(uname -s)" = "Linux" ]; then
        if file "$binary" | grep -qi 'statically linked'; then
            echo "[OK] ${base}: static binary verified"
            return 0
        fi
        if ldd "$binary" 2>&1 | grep -qi 'not a dynamic executable'; then
            echo "[OK] ${base}: static binary verified"
            return 0
        fi
        echo "[X] ${base}: dynamic linking detected (server must be fully static)" >&2
        ldd "$binary" 2>&1 || true
        return 1
    fi

    if [[ "$OSTYPE" == "freebsd"* ]] || [[ "$OSTYPE" == "openbsd"* ]]; then
        if file "$binary" | grep -q "statically linked"; then
            echo "[OK] ${base}: static binary verified"
            return 0
        fi
        echo "[X] ${base}: dynamic linking detected" >&2
        return 1
    fi

    echo "[X] ${base}: dynamic linking detected (server must be fully static)" >&2
    return 1
}

# Verify CLI binaries: vendored libs embedded, OS libs (e.g. libudev) may be dynamic.
verify_cli_binary_linking() {
    local binary="$1"
    local base ldd_out line libname

    if [ ! -f "$binary" ]; then
        echo "[X] Binary not found: $binary" >&2
        return 1
    fi

    base="$(basename "$binary")"

    if ! command -v ldd >/dev/null 2>&1; then
        if file "$binary" | grep -q "dynamically linked"; then
            echo "[OK] ${base}: CLI linking verified (dynamic OS libs expected on this platform)"
            return 0
        fi
        echo "[OK] ${base}: static CLI binary verified"
        return 0
    fi

    ldd_out="$(ldd "$binary" 2>&1)" || true

    if echo "$ldd_out" | grep -q "not a dynamic executable"; then
        echo "[OK] ${base}: fully static CLI binary verified"
        return 0
    fi

    while IFS= read -r line; do
        [ -z "$line" ] && continue
        case "$line" in
            *"not a dynamic executable"*) continue ;;
            *"statically linked"*) continue ;;
        esac
        libname="$(echo "$line" | awk '{print $1}' | tr -d '[:space:]')"
        [ -z "$libname" ] && continue
        libname="${libname##*/}"
        case "$libname" in
            linux-vdso.so.*|ld-linux*.so.*|ld-musl*.so.*|libc.so.*|libc.musl*.so.*|libudev.so.*|libcap.so.*|libpthread.so.*|libdl.so.*|libresolv.so.*|libm.so.*|libgcc_s.so.*)
                ;;
            libfido2.so*|libcbor.so*|libcrypto.so*|libssl.so*|libsodium.so*|libz.so.*|libopaque.so*)
                echo "[X] ${base}: unexpected dynamic dependency: ${libname}" >&2
                echo "    Vendored libraries must be statically linked into CLI binaries." >&2
                return 1
                ;;
            *)
                echo "[X] ${base}: unexpected dynamic dependency: ${libname}" >&2
                echo "    If this OS library is required at runtime, add it to the CLI dynamic-library whitelist (cli_linux_dynamic_runtime_libs)." >&2
                return 1
                ;;
        esac
    done <<< "$ldd_out"

    echo "[OK] ${base}: CLI linking verified (vendored libs static; OS libs dynamic)"
    return 0
}

# Debian / RHEL / SUSE / Alpine / Arch for package-manager hints.
detect_package_os_family() {
    local id id_like
    if [ -f /etc/os-release ]; then
        id="$(. /etc/os-release 2>/dev/null; printf '%s' "${ID:-}")"
        id_like="$(. /etc/os-release 2>/dev/null; printf '%s' "${ID_LIKE:-}")"
        case "${id_like} ${id}" in
            *suse*|*opensuse*|*sles*)
                echo "suse"
                return 0
                ;;
        esac
    fi
    if [ -f /etc/debian_version ]; then
        echo "debian"
    elif [ -f /etc/alpine-release ]; then
        echo "alpine"
    elif [ -f /etc/arch-release ]; then
        echo "arch"
    elif [ -f /etc/redhat-release ] || [ -f /etc/fedora-release ]; then
        echo "rhel"
    else
        echo "unknown"
    fi
}

# True when this Debian-family host looks like Devuan (for eudev notes).
is_devuan_host() {
    local id id_like
    if [ -f /etc/os-release ]; then
        id="$(. /etc/os-release 2>/dev/null; printf '%s' "${ID:-}")"
        id_like="$(. /etc/os-release 2>/dev/null; printf '%s' "${ID_LIKE:-}")"
        case "${id}" in
            devuan) return 0 ;;
        esac
        case "${id_like}" in
            *devuan*) return 0 ;;
        esac
    fi
    [ -f /etc/devuan_version ]
}

# Linux libudev development package name (libfido2 build + CLI runtime).
fido_udev_dev_package_name() {
    case "$(detect_package_os_family)" in
        debian)
            if is_devuan_host; then
                # Devuan 6 Excalibur may ship libudev-dev or eudev development packages.
                if command -v apt-cache >/dev/null 2>&1 && apt-cache show libeudev-dev >/dev/null 2>&1; then
                    echo "libeudev-dev"
                    return 0
                fi
            fi
            echo "libudev-dev"
            ;;
        rhel)   echo "systemd-devel" ;;
        suse)   echo "libudev-devel" ;;
        alpine) echo "eudev-dev" ;;
        arch)   echo "systemd" ;;
        *)      echo "libudev-dev" ;;
    esac
}

# pkg-config search path for vendored FIDO static dependencies only.
# Host PKG_CONFIG_PATH is intentionally excluded so system libcrypto/zlib are not
# selected over the vendored static archives.
# Prefer lib/ (forced install layout); include lib64/ as a fallback for partial
# caches from RHEL/Alma cmake defaults before normalize_fido_libdir runs.
fido_pkg_config_path() {
    local paths=""
    local dir

    for dir in \
        "${FIDO_PREFIX}/lib/pkgconfig" \
        "${FIDO_PREFIX}/lib64/pkgconfig" \
        "${FIDO_PREFIX}/share/pkgconfig"
    do
        if [ -d "$dir" ]; then
            if [ -n "$paths" ]; then
                paths="${paths}:${dir}"
            else
                paths="${dir}"
            fi
        fi
    done
    echo "$paths"
}

# Write libcrypto.pc so libfido2 finds the vendored archive (not system OpenSSL).
write_fido_libcrypto_pc() {
    local prefix="$1"
    local version="${2:-$OPENSSL_VERSION}"

    mkdir -p "${prefix}/lib/pkgconfig"
    cat >"${prefix}/lib/pkgconfig/libcrypto.pc" <<EOF
prefix=${prefix}
exec_prefix=\${prefix}
libdir=\${prefix}/lib
includedir=\${prefix}/include

Name: OpenSSL-libcrypto
Description: OpenSSL cryptography library (vendored static build)
Version: ${version}
Libs: -L\${libdir} -lcrypto -pthread -ldl
Cflags: -I\${includedir}
EOF
}

# emsdk (libopaque WASM) requires Python 3.10+. Alma/RHEL 9 ship python3 as 3.9.
EMSDK_MIN_PYTHON_MAJOR=3
EMSDK_MIN_PYTHON_MINOR=10

# Return 0 if $1 is an executable Python >= EMSDK_MIN_PYTHON_*.
python_meets_emsdk_min() {
    local py="$1"
    local ver major minor

    [ -n "$py" ] || return 1
    if [ ! -x "$py" ] && ! command -v "$py" >/dev/null 2>&1; then
        return 1
    fi

    ver=$("$py" -c 'import sys; print("%d %d" % (sys.version_info[0], sys.version_info[1]))' 2>/dev/null) || return 1
    # shellcheck disable=SC2086
    set -- $ver
    major="${1:-}"
    minor="${2:-}"
    [ -n "$major" ] && [ -n "$minor" ] || return 1

    if [ "$major" -gt "$EMSDK_MIN_PYTHON_MAJOR" ]; then
        return 0
    fi
    if [ "$major" -eq "$EMSDK_MIN_PYTHON_MAJOR" ] && [ "$minor" -ge "$EMSDK_MIN_PYTHON_MINOR" ]; then
        return 0
    fi
    return 1
}

# Print absolute path of a Python suitable for emsdk, or return 1.
# Honors EMSDK_PYTHON when already set and valid; otherwise prefers
# python3.13 .. python3.10, then python3 if new enough.
find_emsdk_python() {
    local candidate path

    if [ -n "${EMSDK_PYTHON:-}" ]; then
        if [ -x "$EMSDK_PYTHON" ] && python_meets_emsdk_min "$EMSDK_PYTHON"; then
            echo "$EMSDK_PYTHON"
            return 0
        fi
        if path="$(command -v "$EMSDK_PYTHON" 2>/dev/null)" && python_meets_emsdk_min "$path"; then
            echo "$path"
            return 0
        fi
    fi

    for candidate in python3.13 python3.12 python3.11 python3.10 python3; do
        if path="$(command -v "$candidate" 2>/dev/null)" && python_meets_emsdk_min "$path"; then
            echo "$path"
            return 0
        fi
    done

    for candidate in \
        /usr/bin/python3.13 \
        /usr/bin/python3.12 \
        /usr/bin/python3.11 \
        /usr/bin/python3.10 \
        /usr/local/bin/python3.13 \
        /usr/local/bin/python3.12 \
        /usr/local/bin/python3.11 \
        /usr/local/bin/python3.10
    do
        if [ -x "$candidate" ] && python_meets_emsdk_min "$candidate"; then
            echo "$candidate"
            return 0
        fi
    done

    return 1
}

# Export EMSDK_PYTHON to a suitable interpreter. Return 1 if none found.
ensure_emsdk_python() {
    local py

    if ! py="$(find_emsdk_python)"; then
        return 1
    fi
    export EMSDK_PYTHON="$py"
    return 0
}

# Package name / install token for MISSING_DEPS and hints.
emsdk_python_package_name() {
    case "$(detect_package_os_family)" in
        debian) echo "python3" ;;
        rhel)   echo "python3.11" ;;
        suse)   echo "python3" ;;
        alpine) echo "python3" ;;
        arch)   echo "python" ;;
        *)      echo "python3.11" ;;
    esac
}

# OpenSSL Configure (vendored libcrypto for the CLI FIDO stack) needs these
# Perl modules. RHEL-family "perl" is a stub and splits them into subpackages.
openssl_configure_perl_modules() {
    echo "FindBin File::Compare File::Copy IPC::Cmd Text::Template"
}

openssl_perl_module_package_name() {
    local mod="$1"
    case "$(detect_package_os_family)" in
        rhel|suse)
            case "$mod" in
                FindBin) echo "perl-FindBin" ;;
                File::Compare) echo "perl-File-Compare" ;;
                File::Copy) echo "perl-File-Copy" ;;
                IPC::Cmd) echo "perl-IPC-Cmd" ;;
                Text::Template) echo "perl-Text-Template" ;;
                *) echo "perl-core" ;;
            esac
            ;;
        debian)
            case "$mod" in
                Text::Template) echo "libtext-template-perl" ;;
                *) echo "perl" ;;
            esac
            ;;
        alpine)
            case "$mod" in
                Text::Template) echo "perl-text-template" ;;
                *) echo "perl" ;;
            esac
            ;;
        *)
            echo "perl"
            ;;
    esac
}

# Unique package names for OpenSSL Configure modules that `perl -e 'use ...'` cannot load.
# Empty when perl is missing (the perl binary check covers that) or all modules are present.
missing_openssl_configure_perl_packages() {
    local mod pkg out=""
    if ! command -v perl >/dev/null 2>&1; then
        return 0
    fi
    for mod in $(openssl_configure_perl_modules); do
        if perl -e "use ${mod};" >/dev/null 2>&1; then
            continue
        fi
        pkg="$(openssl_perl_module_package_name "$mod")"
        case " ${out} " in
            *" ${pkg} "*) ;;
            *) out="${out} ${pkg}" ;;
        esac
    done
    if [ -n "$out" ]; then
        echo "${out# }"
    fi
}

# Space-separated host tools/packages missing for a full native + WASM + TypeScript build.
# Does not check Go (callers run find_go_binary first). Side effects: prepends bun to PATH
# when found, and exports EMSDK_PYTHON when a suitable interpreter exists.
missing_native_build_host_deps() {
    local missing="" cmd bun_bin perl_pkgs

    if bun_bin="$(find_bun_binary)"; then
        export PATH="$(dirname "$bun_bin"):${PATH}"
        if ! bun_version_is_supported "$(bun_reported_version "$bun_bin")"; then
            missing="${missing} bun"
        fi
    else
        missing="${missing} bun"
    fi

    for cmd in gcc make cmake pkg-config git openssl curl perl autoconf automake; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            missing="${missing} ${cmd}"
        fi
    done

    if ! command -v g++ >/dev/null 2>&1 && ! command -v c++ >/dev/null 2>&1; then
        missing="${missing} g++"
    fi

    if ! command -v libtoolize >/dev/null 2>&1 && ! command -v glibtoolize >/dev/null 2>&1; then
        missing="${missing} libtoolize"
    fi

    perl_pkgs="$(missing_openssl_configure_perl_packages)"
    if [ -n "$perl_pkgs" ]; then
        missing="${missing} ${perl_pkgs}"
    fi

    # libsodium is vendored and built statically; do not require a host libsodium package.

    if [ "$(uname -s)" = "Linux" ] && ! pkg-config --exists libudev 2>/dev/null; then
        missing="${missing} $(fido_udev_dev_package_name)"
    fi

    if ! emsdk_libatomic_available; then
        missing="${missing} $(emsdk_libatomic_package_name)"
    fi

    if ! ensure_emsdk_python; then
        missing="${missing} $(emsdk_python_package_name)"
    fi

    echo "${missing# }"
}

# Linux package providing libatomic.so.1 for emsdk's prebuilt Binaryen tools.
emsdk_libatomic_package_name() {
    case "$(detect_package_os_family)" in
        debian) echo "libatomic1" ;;
        rhel)   echo "libatomic" ;;
        suse)   echo "libatomic1" ;;
        alpine) echo "libatomic" ;;
        arch)   echo "gcc-libs" ;;
        *)      echo "libatomic runtime" ;;
    esac
}

# Return 0 when the dynamic loader can find libatomic.so.1. Non-Linux emsdk
# distributions have different runtime dependencies and are checked by running
# the pinned wasm-opt binary in build-libopaque-wasm.sh.
emsdk_libatomic_available() {
    local compiler libatomic_path

    [ "$(uname -s)" = "Linux" ] || return 0

    for compiler in cc gcc; do
        if ! command -v "$compiler" >/dev/null 2>&1; then
            continue
        fi
        libatomic_path=$("$compiler" -print-file-name=libatomic.so.1 2>/dev/null || true)
        if [ -n "$libatomic_path" ] &&
           [ "$libatomic_path" != "libatomic.so.1" ] &&
           [ -r "$libatomic_path" ]; then
            return 0
        fi
    done

    if command -v ldconfig >/dev/null 2>&1 &&
       ldconfig -p 2>/dev/null | grep -q 'libatomic\.so\.1'; then
        return 0
    fi
    return 1
}

print_emsdk_libatomic_install_hint() {
    echo "    Emscripten's Binaryen tools require the libatomic.so.1 runtime on Linux."
    case "$(detect_package_os_family)" in
        debian)
            echo "      Debian/Ubuntu/Devuan: apt install -y libatomic1"
            ;;
        rhel)
            echo "      RHEL/Alma/Rocky/Fedora: dnf install -y libatomic"
            ;;
        suse)
            echo "      openSUSE/SLES: zypper install -y libatomic1"
            ;;
        alpine)
            echo "      Alpine: apk add --no-cache libatomic"
            ;;
        arch)
            echo "      Arch: pacman -S --needed gcc-libs"
            ;;
        *)
            echo "      Install the package that provides libatomic.so.1."
            ;;
    esac
}

print_emsdk_python_install_hint() {
    echo "    Python ${EMSDK_MIN_PYTHON_MAJOR}.${EMSDK_MIN_PYTHON_MINOR}+ is required for emsdk (libopaque WASM)."
    case "$(detect_package_os_family)" in
        debian)
            echo "      Debian/Ubuntu/Devuan: apt install -y python3  # 3.10+ on current stable releases"
            ;;
        rhel)
            echo "      RHEL/Alma/Rocky 9: dnf install -y python3.11  # system python3 is 3.9 and will not work"
            echo "      Fedora:            dnf install -y python3"
            ;;
        suse)
            echo "      openSUSE/SLES: zypper install -y python3"
            ;;
        alpine)
            echo "      Alpine: apk add --no-cache python3"
            ;;
        arch)
            echo "      Arch: pacman -S --needed python"
            ;;
        *)
            echo "      Install a Python ${EMSDK_MIN_PYTHON_MAJOR}.${EMSDK_MIN_PYTHON_MINOR}+ interpreter (e.g. python3.11)"
            ;;
    esac
}

print_native_build_deps_hint() {
    echo "    FIDO/CLI build host packages (vendored libfido2 stack):"
    echo "      Debian/Ubuntu: apt install -y build-essential cmake pkg-config perl libtext-template-perl git libudev-dev autoconf automake libtool python3 libatomic1"
    echo "      Devuan 6:      apt install -y build-essential cmake pkg-config perl libtext-template-perl git autoconf automake libtool python3 libatomic1"
    echo "                    plus libudev-dev or libeudev-dev / eudev (udev package set varies by release)"
    echo "      Alpine:        apk add --no-cache build-base cmake pkgconf-dev perl perl-text-template git linux-headers eudev-dev python3 libatomic"
    echo "      RHEL/Alma/Rocky/Fedora: dnf install -y gcc gcc-c++ make cmake pkgconf perl perl-core perl-FindBin perl-IPC-Cmd perl-File-Compare perl-File-Copy perl-Text-Template git systemd-devel autoconf automake libtool python3.11 libatomic"
    echo "      openSUSE/SLES: zypper install -y gcc gcc-c++ make cmake pkg-config perl perl-Text-Template git libudev-devel autoconf automake libtool python3 libatomic1"
    echo "      Arch:          pacman -S --needed base-devel cmake pkgconf perl git systemd python gcc-libs"
    echo "      FreeBSD:       pkg install cmake gmake perl5 git pkgconf python3"
    echo "      OpenBSD:       pkg_add cmake gmake perl git python3"
    echo "    Linux CLI runtime (USB security keys): libudev/eudev userland (usually already installed)."
    print_emsdk_python_install_hint
    print_emsdk_libatomic_install_hint
}

# Group A standalone arkfile-client build deps (no TypeScript / WASM / emsdk).
print_client_build_deps_hint() {
    echo "    Standalone arkfile-client build packages (Group A glibc Linux amd64):"
    echo "      Debian/Ubuntu: sudo apt install -y build-essential cmake pkg-config perl libtext-template-perl git autoconf automake libtool libudev-dev"
    echo "      Devuan 6 Excalibur: same as Debian-family; use libudev-dev or libeudev-dev depending on the udev stack"
    echo "      RHEL/Alma/Rocky/Fedora: sudo dnf install -y gcc gcc-c++ make cmake pkgconf perl perl-core perl-FindBin perl-IPC-Cmd perl-File-Compare perl-File-Copy perl-Text-Template git autoconf automake libtool systemd-devel"
    echo "      openSUSE/SLES: sudo zypper install -y gcc gcc-c++ make cmake pkg-config perl perl-Text-Template git autoconf automake libtool libudev-devel"
    echo "      Arch: sudo pacman -S --needed base-devel cmake pkgconf perl git systemd"
    echo "    Also required: Go matching go.mod. Runtime USB keys need libudev.so.1 (libudev1 / systemd-libs / eudev / Arch systemd); systemd libudev also needs libcap.so.2."
}

print_native_build_package_install_hint() {
    case "$(detect_package_os_family)" in
        debian)
            echo "  Install with: sudo apt install -y build-essential cmake pkg-config perl libtext-template-perl git libudev-dev autoconf automake libtool python3 libatomic1"
            if is_devuan_host; then
                echo "  Devuan note: if libudev-dev is unavailable, install libeudev-dev (or the eudev development package for your release)."
            fi
            ;;
        rhel)
            echo "  Install with: sudo dnf install -y gcc gcc-c++ make cmake pkgconf perl perl-core perl-FindBin perl-IPC-Cmd perl-File-Compare perl-File-Copy perl-Text-Template git systemd-devel autoconf automake libtool python3.11 libatomic"
            ;;
        suse)
            echo "  Install with: sudo zypper install -y gcc gcc-c++ make cmake pkg-config perl perl-Text-Template git libudev-devel autoconf automake libtool python3 libatomic1"
            ;;
        alpine)
            echo "  Install with: sudo apk add --no-cache build-base cmake pkgconf-dev perl git linux-headers eudev-dev python3 libatomic"
            ;;
        arch)
            echo "  Install with: sudo pacman -S --needed base-devel cmake pkgconf perl git systemd python gcc-libs"
            ;;
        *)
            print_native_build_deps_hint
            return
            ;;
    esac
    print_emsdk_python_install_hint
    print_emsdk_libatomic_install_hint
}

fido_platform_stamp() {
    local openssl_target compiler_target compiler_version
    detect_build_platform
    if ! openssl_target="$(detect_openssl_configure_target)"; then
        openssl_target="unsupported"
    fi
    compiler_target=$(cc -dumpmachine 2>/dev/null || echo unknown)
    compiler_version=$(cc -dumpfullversion -dumpversion 2>/dev/null || echo unknown)
    echo "fido-v4:${BUILD_PLATFORM}:${openssl_target}:${compiler_target}:${compiler_version}:static-hardened-gnu11-glibc234:openssl-${OPENSSL_COMMIT}:libfido2-${LIBFIDO2_COMMIT}:libcbor-${LIBCBOR_COMMIT}:zlib-${ZLIB_COMMIT}"
}

fido_cache_valid() {
    if [ ! -f "$FIDO_BUILD_STAMP_FILE" ]; then
        return 1
    fi
    if [ "$(cat "$FIDO_BUILD_STAMP_FILE" 2>/dev/null)" != "$(fido_platform_stamp)" ]; then
        return 1
    fi
    local archive
    for archive in \
        "$FIDO_PREFIX/lib/libfido2.a" \
        "$FIDO_PREFIX/lib/libcbor.a" \
        "$FIDO_PREFIX/lib/libz.a" \
        "$FIDO_PREFIX/lib/libcrypto.a"
    do
        [ -f "$archive" ] || return 1
        file "$archive" 2>/dev/null | grep -q "archive" || return 1
    done
    return 0
}

native_crypto_platform_stamp() {
    detect_build_platform
    local sodium_commit opaque_commit oprf_commit compiler_target compiler_version
    sodium_commit=$(git -C "$LIBSODIUM_DIR" rev-parse HEAD 2>/dev/null || echo unknown)
    opaque_commit=$(git -C "$VENDOR_C_LIBOPAQUE_DIR" rev-parse HEAD 2>/dev/null || echo unknown)
    oprf_commit=$(git -C "$VENDOR_C_LIBOPRF_DIR" rev-parse HEAD 2>/dev/null || echo unknown)
    compiler_target=$(cc -dumpmachine 2>/dev/null || echo unknown)
    compiler_version=$(cc -dumpfullversion -dumpversion 2>/dev/null || echo unknown)
    echo "native-crypto-v3:${BUILD_PLATFORM}:${compiler_target}:${compiler_version}:static-hardened-no-pie-no-pthreads:libsodium-${sodium_commit}:libopaque-${opaque_commit}:liboprf-${oprf_commit}"
}

native_crypto_cache_valid() {
    [ -f "$NATIVE_CRYPTO_BUILD_STAMP" ] || return 1
    [ "$(cat "$NATIVE_CRYPTO_BUILD_STAMP" 2>/dev/null)" = "$(native_crypto_platform_stamp)" ] || return 1
    local archive
    for archive in "$LIBOPAQUE_A" "$LIBOPRF_A" "$LIBSODIUM_A"; do
        [ -f "$archive" ] || return 1
        file "$archive" 2>/dev/null | grep -q "archive" || return 1
    done
    return 0
}

# =============================================================================
# GO TOOLCHAIN FUNCTIONS
# =============================================================================

# POSIX-compatible Go detection with fallbacks
find_go_binary() {
    # Try command -v first (respects PATH, aliases, functions)
    if command -v go >/dev/null 2>&1; then
        command -v go
        return 0
    fi
    
    # Fallback to common installation paths
    local go_candidates=(
        "/usr/bin/go"                       # Linux package managers
        "/usr/local/bin/go"                 # BSD package managers  
        "/usr/local/go/bin/go"              # Manual golang.org installs
    )
    
    for go_path in "${go_candidates[@]}"; do
        if [ -x "$go_path" ]; then
            echo "$go_path"
            return 0
        fi
    done
    
    return 1
}

# bun is often installed per-user under ~/.bun/bin and missing from sudo PATH.
find_bun_binary() {
    local bun_path home_dir
    if command -v bun >/dev/null 2>&1; then
        command -v bun
        return 0
    fi
    if [ -n "${HOME:-}" ] && [ -x "${HOME}/.bun/bin/bun" ]; then
        echo "${HOME}/.bun/bin/bun"
        return 0
    fi
    if [ -n "${SUDO_USER:-}" ]; then
        home_dir="$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6)"
        if [ -n "$home_dir" ] && [ -x "${home_dir}/.bun/bin/bun" ]; then
            echo "${home_dir}/.bun/bin/bun"
            return 0
        fi
    fi
    for bun_path in /usr/local/bin/bun /usr/bin/bun; do
        if [ -x "$bun_path" ]; then
            echo "$bun_path"
            return 0
        fi
    done
    return 1
}

# Echo the first whitespace-stripped token from `bun --version`, or empty.
bun_reported_version() {
    local bun_cmd="$1"
    local ver
    ver="$("$bun_cmd" --version 2>/dev/null | head -n1 | tr -d '[:space:]')"
    ver="${ver#v}"
    ver="${ver%%+*}"
    printf '%s' "$ver"
}

# Return 0 when the version is Bun 1.3.x (last Zig line). 1.4+ is the Rust rewrite.
bun_version_is_supported() {
    local ver="$1" major minor rest
    ver="${ver#v}"
    ver="$(printf '%s' "$ver" | grep -oE '^[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n1)"
    [ -n "$ver" ] || return 1
    major="${ver%%.*}"
    rest="${ver#*.}"
    minor="${rest%%.*}"
    [ "$major" = "1" ] && [ "$minor" = "3" ]
}

print_bun_install_hint() {
    echo "  Arkfile requires Bun ${BUN_ZIG_VERSION} (last Zig-built 1.3.x). Do not install 1.4 or later (Rust rewrite)."
    echo "  Do not run bun upgrade, bun upgrade --stable, or bun upgrade --canary."
    echo "  Install: curl -fsSL https://bun.sh/install | bash -s \"bun-v${BUN_ZIG_VERSION}\""
    echo "  Then: source ~/.bashrc && bun --version"
    echo "  sudo does not inherit a per-user ~/.bun/bin; pass PATH or install bun for the invoking user."
}

# Find or accept a bun binary and require 1.3.x. Prints an install hint on failure.
require_bun_zig_build() {
    local bun_cmd="${1:-}"
    local ver
    if [ -z "$bun_cmd" ]; then
        if ! bun_cmd="$(find_bun_binary)"; then
            echo "Bun is required for TypeScript compilation." >&2
            print_bun_install_hint >&2
            return 1
        fi
    fi
    if [ ! -x "$bun_cmd" ] && ! command -v "$bun_cmd" >/dev/null 2>&1; then
        echo "Bun is required for TypeScript compilation." >&2
        print_bun_install_hint >&2
        return 1
    fi
    ver="$(bun_reported_version "$bun_cmd")"
    if ! bun_version_is_supported "$ver"; then
        echo "Unsupported Bun version: ${ver:-unknown}. Need 1.3.x (last Zig-built line, currently ${BUN_ZIG_VERSION})." >&2
        print_bun_install_hint >&2
        return 1
    fi
    return 0
}

# Print the `go` directive from the repository go.mod (e.g. 1.27.5).
gomod_go_version() {
    grep '^go [0-9]' "$BUILD_CONFIG_DIR/../../go.mod" 2>/dev/null | awk '{print $2}' | head -1
}

# Return 0 when Go version $1 (e.g. 1.27.5 or go1.27.5) is at least $2.
go_version_at_least() {
    local have="${1#go}" want="${2#go}" have_num want_num
    [ -n "$have" ] && [ -n "$want" ] || return 1
    have_num="$(echo "$have" | awk -F. '{printf "%d%02d%02d", $1, $2, ($3 == "" ? 0 : $3)}')"
    want_num="$(echo "$want" | awk -F. '{printf "%d%02d%02d", $1, $2, ($3 == "" ? 0 : $3)}')"
    [ "$have_num" -ge "$want_num" ]
}

# Return 0 when GO_BINARY (or find_go_binary) meets the go.mod toolchain line.
host_go_meets_gomod_requirement() {
    local required_version current_version go_bin
    go_bin="${GO_BINARY:-}"
    if [ -z "$go_bin" ]; then
        if ! go_bin="$(find_go_binary)"; then
            return 1
        fi
    fi
    required_version="$(gomod_go_version)"
    if [ -z "$required_version" ]; then
        return 0
    fi
    current_version="$("$go_bin" version 2>/dev/null | grep -o 'go[0-9]\+\.[0-9]\+\(\.[0-9]\+\)\?' | head -1 | sed 's/^go//')"
    if [ -z "$current_version" ]; then
        return 1
    fi
    go_version_at_least "$current_version" "$required_version"
}

# Fix ownership of Go-related files when running as root via sudo
fix_go_ownership() {
    if [ "$EUID" -eq 0 ] && [ -n "$SUDO_USER" ]; then
        chown -R "$SUDO_USER:$SUDO_USER" go.mod go.sum 2>/dev/null || true
        [ -d "vendor" ] && chown -R "$SUDO_USER:$SUDO_USER" vendor/ 2>/dev/null || true
        [ -d "vendor_c" ] && chown -R "$SUDO_USER:$SUDO_USER" vendor_c/ 2>/dev/null || true
        [ -f ".vendor_cache" ] && chown "$SUDO_USER:$SUDO_USER" .vendor_cache 2>/dev/null || true
        [ -f "bun.lock" ] && chown "$SUDO_USER:$SUDO_USER" bun.lock 2>/dev/null || true
        [ -d "node_modules" ] && chown -R "$SUDO_USER:$SUDO_USER" node_modules/ 2>/dev/null || true
        [ -d "client/static/js/node_modules" ] && chown -R "$SUDO_USER:$SUDO_USER" client/static/js/node_modules/ 2>/dev/null || true
        [ -d "$BUILD_ROOT" ] && chown -R "$SUDO_USER:$SUDO_USER" "$BUILD_ROOT/" 2>/dev/null || true
    fi
}

# Run Go commands with proper user context (non-root when called via sudo)
run_go_as_user() {
    if [ -z "$GO_BINARY" ]; then
        echo "ERROR: GO_BINARY not set. Call find_go_binary first." >&2
        return 1
    fi
    if [ "$EUID" -eq 0 ] && [ -n "$SUDO_USER" ]; then
        sudo -u "$SUDO_USER" -H env "GOTOOLCHAIN=${GOTOOLCHAIN:-auto}" "$GO_BINARY" "$@"
    else
        "$GO_BINARY" "$@"
    fi
}

print_go_vendor_sync_hint() {
    echo "    Fix with (from the Arkfile repo root, using Go matching go.mod):"
    echo "      go mod tidy && go mod vendor && sha256sum go.sum | awk '{print \$1}' > .vendor_cache"
}

# Fail fast if go.mod disagrees with vendor/ (same rules as go build -mod=vendor).
# Call after GO_BINARY is set, before expensive WASM/FIDO/TS work.
# Returns 0 on success; prints [X] diagnostics and returns 1 on failure.
verify_go_mod_vendor_consistency() {
    local required_version list_out

    if [ -z "${GO_BINARY:-}" ]; then
        if ! GO_BINARY="$(find_go_binary)"; then
            echo "[X] Go compiler not found; cannot verify vendor consistency" >&2
            return 1
        fi
        export GO_BINARY
    fi

    if [ ! -f go.mod ]; then
        echo "[X] go.mod missing; run this check from the Arkfile repo root" >&2
        return 1
    fi
    if [ ! -d vendor ] || [ ! -f vendor/modules.txt ]; then
        echo "[X] vendor/ is missing or incomplete (need vendor/modules.txt before -mod=vendor builds)" >&2
        print_go_vendor_sync_hint
        return 1
    fi
    if [ ! -f go.sum ]; then
        echo "[X] go.sum is missing" >&2
        print_go_vendor_sync_hint
        return 1
    fi

    required_version="$(grep '^go [0-9]' go.mod | awk '{print $2}')"
    if [ -n "$required_version" ]; then
        export GOTOOLCHAIN="${GOTOOLCHAIN:-go${required_version}+auto}"
    fi

    # Cheap probe (seconds): same consistency rules as go build -mod=vendor.
    # Note: `go list -m all` is not supported with -mod=vendor; list packages instead.
    if ! list_out="$(run_go_as_user list -mod=vendor ./... 2>&1)"; then
        echo "[X] go.mod and vendor/ are out of sync (inconsistent vendoring)" >&2
        echo "$list_out" | head -n 25 >&2
        print_go_vendor_sync_hint
        return 1
    fi

    echo "[OK] go.mod and vendor/ are consistent (-mod=vendor)"
    return 0
}

# =============================================================================
# HELPER FUNCTIONS
# =============================================================================

# Ensure build directory exists with correct ownership
ensure_build_dir() {
    mkdir -p "$BUILD_ROOT" "$BUILD_BIN" "$BUILD_CLIENT" "$BUILD_CLIBS" \
             "$BUILD_WASM" "$BUILD_DATABASE" "$BUILD_SYSTEMD" "$BUILD_WEBROOT" \
             "$BUILD_CLIENT_JS_DIST"
    
    # If running as root via sudo, set ownership to the original user
    if [ "$EUID" -eq 0 ] && [ -n "$SUDO_USER" ]; then
        chown -R "$SUDO_USER:$SUDO_USER" "$BUILD_ROOT" 2>/dev/null || true
    fi
    
    echo "[OK] Build directory ready: $BUILD_ROOT"
}

# Clean build directory (preserves C libs by default for faster rebuilds)
clean_build_dir() {
    local clean_all="${1:-false}"
    
    if [ "$clean_all" = "true" ] || [ "$clean_all" = "--all" ]; then
        echo "[CLEAN] Removing entire build directory: $BUILD_ROOT"
        rm -rf "$BUILD_ROOT"
    else
        echo "[CLEAN] Cleaning build artifacts (preserving C libs for faster rebuilds)"
        rm -rf "$BUILD_BIN" "$BUILD_CLIENT" "$BUILD_WASM" \
               "$BUILD_DATABASE" "$BUILD_SYSTEMD" "$BUILD_WEBROOT"
        rm -f "$BUILD_ROOT/version.json"
    fi
}

# Check whether every native C dependency cache matches its source and platform.
c_libs_exist() {
    native_crypto_cache_valid && fido_cache_valid
}

# Inputs that determine the libopaque.js artifacts; any change forces a WASM rebuild.
# Call from the repo root.
libopaque_wasm_build_stamp() {
    local opaque_commit oprf_commit script_hash terser_version
    opaque_commit=$(git -C "$VENDOR_C_LIBOPAQUE_DIR" rev-parse HEAD 2>/dev/null || echo unknown)
    oprf_commit=$(git -C "$VENDOR_C_LIBOPRF_DIR" rev-parse HEAD 2>/dev/null || echo unknown)
    script_hash=$(sha256sum "$BUILD_CONFIG_DIR/build-libopaque-wasm.sh" 2>/dev/null | awk '{print $1}')
    terser_version=$(grep -o '"terser":[[:space:]]*"[^"]*"' "$BUILD_CONFIG_DIR/../../package.json" 2>/dev/null | sed 's/.*"terser":[[:space:]]*"\([^"]*\)".*/\1/')
    echo "libopaque-wasm-v1:emscripten-${EMSCRIPTEN_VERSION}:libopaque-${opaque_commit}:liboprf-${oprf_commit}:libsodium-js-${LIBSODIUM_JS_COMMIT}:terser-${terser_version:-unknown}:defines-${LIBOPAQUE_DEFINES:-}:script-${script_hash:-unknown}"
}

# True when the deployed libopaque.js artifacts exist and were built from the current inputs.
libopaque_wasm_cache_valid() {
    [ -f "client/static/js/libopaque.js" ] || return 1
    [ -f "client/static/js/libopaque.debug.js" ] || return 1
    [ -f "$LIBOPAQUE_WASM_BUILD_STAMP" ] || return 1
    [ "$(cat "$LIBOPAQUE_WASM_BUILD_STAMP" 2>/dev/null)" = "$(libopaque_wasm_build_stamp)" ]
}

# Print build configuration (for debugging)
print_build_config() {
    echo "=== Arkfile Build Configuration ==="
    echo "BUILD_ROOT:      $BUILD_ROOT"
    echo "BUILD_BIN:       $BUILD_BIN"
    echo "BUILD_CLIENT:    $BUILD_CLIENT"
    echo "BUILD_CLIBS:     $BUILD_CLIBS"
    echo "BUILD_WASM:      $BUILD_WASM"
    echo "BUILD_EMSDK:     $BUILD_EMSDK"
    echo "==================================="
}

init_fido_paths

# Export the script directory for relative path resolution
if [ -n "$BASH_SOURCE" ]; then
    export BUILD_CONFIG_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
else
    # POSIX fallback
    export BUILD_CONFIG_DIR="$(cd "$(dirname "$0")" && pwd)"
fi
