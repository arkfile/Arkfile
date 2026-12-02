#!/bin/bash
# Out-of-tree AddressSanitizer + UndefinedBehaviorSanitizer test runner for
# Arkfile's Go-to-C (cgo) boundary.
#
# Stages clean copies of vendored libsodium, liboprf, and libopaque under
# /tmp/arkfile-cgo-sanitizers (never mutating vendor_c/ or /var/tmp/arkfile-build),
# compiles them with -fsanitize=address,undefined, and runs Go unit tests (and
# optional fuzzing) with `go test -asan -tags arkfile_cgo_sanitizers`.
#
# Must run as your regular developer user (refuses root/sudo).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

# shellcheck source=testing-common.sh
source "$SCRIPT_DIR/testing-common.sh"
testing_refuse_root "test-cgo-sanitizers.sh"

# shellcheck source=../setup/build-config.sh
source "$REPO_ROOT/scripts/setup/build-config.sh"

SAN_ROOT="${ARKFILE_SANITIZER_BUILD_DIR:-/tmp/arkfile-cgo-sanitizers}"
testing_require_owned_dir "$SAN_ROOT" "bash scripts/testing/test-cgo-sanitizers.sh"

FORCE_REBUILD=false
RUN_FUZZ=false
FUZZ_TIME="5s"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --rebuild)
            FORCE_REBUILD=true
            shift
            ;;
        --fuzz)
            RUN_FUZZ=true
            if [[ $# -ge 2 && "$2" != --* ]]; then
                FUZZ_TIME="$2"
                shift
            fi
            shift
            ;;
        -h|--help)
            cat <<'EOF'
Usage: bash scripts/testing/test-cgo-sanitizers.sh [--rebuild] [--fuzz [duration]]

Options:
  --rebuild           Force clean rebuild of sanitized C libraries under /tmp/arkfile-cgo-sanitizers
  --fuzz [duration]   Also run Go OPAQUE fuzzers (default 5s per target) after ASan+UBSan tests
  -h, --help          Show this help
EOF
            exit 0
            ;;
        *)
            echo "[X] Unknown option: $1" >&2
            exit 1
            ;;
    esac
done

MAKE_CMD="$(find_make_command)"
JOBS="${JOBS:-$(get_parallel_jobs)}"
CC_BIN="${CC:-gcc}"

if ! command -v "$CC_BIN" >/dev/null 2>&1; then
    echo "[X] C compiler not found: $CC_BIN" >&2
    exit 1
fi

GO_BIN="$(find_go_binary)"
REQUIRED_GO="$(gomod_go_version)"
export GOTOOLCHAIN="${GOTOOLCHAIN:-go${REQUIRED_GO}+auto}"

STAGE_SODIUM="$SAN_ROOT/libsodium"
STAGE_OPRF="$SAN_ROOT/liboprf"
STAGE_OPAQUE="$SAN_ROOT/libopaque"
STAMP_FILE="$SAN_ROOT/.sanitizer-build.stamp"

SAN_CFLAGS="-O1 -g -fno-omit-frame-pointer -fPIC -fsanitize=address,undefined -fno-sanitize-recover=all"
SAN_LDFLAGS="-fsanitize=address,undefined"

expected_stamp() {
    local cc_ver
    cc_ver="$("$CC_BIN" -dumpfullversion -dumpversion 2>/dev/null || echo unknown)"
    echo "cgo-san-v1:${CC_BIN}-${cc_ver}:sodium-${VENDOR_C_LIBSODIUM_COMMIT}:oprf-${VENDOR_C_LIBOPRF_COMMIT}:opaque-${VENDOR_C_LIBOPAQUE_COMMIT}"
}

stage_git_checkout() {
    local src_repo="$1"
    local dest_dir="$2"
    local commit="$3"

    if [ ! -d "$src_repo/.git" ] && [ ! -f "$src_repo/.git" ]; then
        echo "[X] Missing vendored C repository at $src_repo (run ./scripts/setup/ensure-vendor-c.sh first)" >&2
        exit 1
    fi

    rm -rf "$dest_dir"
    mkdir -p "$(dirname "$dest_dir")"
    git -c init.defaultBranch=main clone --quiet --no-checkout --no-hardlinks "$src_repo" "$dest_dir"
    git -C "$dest_dir" checkout --quiet --detach "$commit"

    local actual
    actual="$(git -C "$dest_dir" rev-parse HEAD)"
    if [ "$actual" != "$commit" ]; then
        echo "[X] Staged checkout $dest_dir at $actual does not match pinned commit $commit" >&2
        exit 1
    fi
}

build_sanitized_c_stack() {
    local want_stamp
    want_stamp="$(expected_stamp)"

    if [ "$FORCE_REBUILD" = "false" ] &&
       [ -f "$STAMP_FILE" ] &&
       [ "$(cat "$STAMP_FILE" 2>/dev/null)" = "$want_stamp" ] &&
       [ -f "$STAGE_SODIUM/src/libsodium/.libs/libsodium.a" ] &&
       [ -f "$STAGE_OPRF/src/liboprf.a" ] &&
       [ -f "$STAGE_OPAQUE/src/libopaque.a" ]; then
        echo "[OK] Reusing cached ASan+UBSan C archives in $SAN_ROOT"
        return 0
    fi

    echo "[BUILD] Staging clean vendored C sources in $SAN_ROOT..."
    mkdir -p "$SAN_ROOT"
    stage_git_checkout "$REPO_ROOT/$LIBSODIUM_DIR" "$STAGE_SODIUM" "$VENDOR_C_LIBSODIUM_COMMIT"
    stage_git_checkout "$REPO_ROOT/$VENDOR_C_LIBOPRF_DIR" "$STAGE_OPRF" "$VENDOR_C_LIBOPRF_COMMIT"
    stage_git_checkout "$REPO_ROOT/$VENDOR_C_LIBOPAQUE_DIR" "$STAGE_OPAQUE" "$VENDOR_C_LIBOPAQUE_COMMIT"

    echo "[BUILD] Compiling libsodium with ASan+UBSan..."
    (
        cd "$STAGE_SODIUM"
        if [ ! -f configure ]; then
            ./autogen.sh -s
        fi
        CC="$CC_BIN" CFLAGS="$SAN_CFLAGS" LDFLAGS="$SAN_LDFLAGS" ./configure \
            --enable-static \
            --disable-shared \
            --disable-asm \
            --without-pthreads \
            >/dev/null
        "$MAKE_CMD" -j"$JOBS" >/dev/null
    )

    local sodium_inc="$STAGE_SODIUM/src/libsodium/include"

    echo "[BUILD] Compiling noise_xk + liboprf with ASan+UBSan..."
    (
        cd "$STAGE_OPRF/src/noise_xk"
        local noise_cflags="-std=c11 -fPIC -fwrapv -D_BSD_SOURCE -D_DEFAULT_SOURCE -DWITH_SODIUM $SAN_CFLAGS -I$sodium_inc"
        "$MAKE_CMD" CC="$CC_BIN" CFLAGS="$noise_cflags" AR=ar ARFLAGS=rcs liboprf-noiseXK.a >/dev/null

        cd "$STAGE_OPRF/src"
        local noise_inc="-Inoise_xk/include -Inoise_xk/include/karmel -Inoise_xk/include/karmel/minimal"
        "$MAKE_CMD" CC="$CC_BIN" \
            CFLAGS="$SAN_CFLAGS -DHAVE_SODIUM_HKDF=1 -I$sodium_inc $noise_inc" \
            LDFLAGS="$SAN_LDFLAGS -Lnoise_xk" \
            PKGCONF_MISSING=0 SODIUM_MISSING=0 SODIUM_NEWER_THAN_1_0_18=0 \
            AR=ar ARFLAGS=rcs liboprf.a >/dev/null
    )

    echo "[BUILD] Compiling libopaque with ASan+UBSan..."
    (
        cd "$STAGE_OPAQUE/src"
        mkdir -p oprf
        cp "$STAGE_OPRF/src/toprf.h" oprf/toprf.h
        cp "$STAGE_OPRF/src/oprf.h" oprf/oprf.h
        "$MAKE_CMD" CC="$CC_BIN" \
            CFLAGS="$SAN_CFLAGS -DHAVE_SODIUM_HKDF=1 -I$STAGE_OPRF/src -I. -I$sodium_inc" \
            SODIUM_NEWER_THAN_1_0_18=0 \
            AR=ar ARFLAGS=rcs libopaque.a >/dev/null
    )

    printf '%s\n' "$want_stamp" >"$STAMP_FILE"
    echo "[OK] Built ASan+UBSan C archives under $SAN_ROOT"
}

build_sanitized_c_stack

if ! fido_cache_valid; then
    echo "[INFO] Building host FIDO2 static archives required for clictap headers/libs..."
    ./scripts/setup/build-libfido2.sh
fi

OS_DYN_LIBS="$(fido_cgo_os_dynamic_libs)"
export CGO_ENABLED=1
export CC="$CC_BIN"
export CGO_CFLAGS="-I${STAGE_OPAQUE}/src -I${STAGE_OPRF}/src -I${STAGE_SODIUM}/src/libsodium/include -I${REPO_ROOT}/clictap -I${FIDO_PREFIX}/include -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all"
export CGO_LDFLAGS="-L${STAGE_OPAQUE}/src -L${STAGE_OPRF}/src -lopaque -loprf ${STAGE_SODIUM}/src/libsodium/.libs/libsodium.a -Wl,-Bstatic -L${FIDO_PREFIX}/lib -lfido2 -lcbor -lcrypto -lz -Wl,-Bdynamic ${OS_DYN_LIBS} -fsanitize=address,undefined"

# Go's garbage collector is incompatible with LeakSanitizer at process exit;
# keep heap/stack/global ASan and UBSan fatal on first violation.
export ASAN_OPTIONS="detect_leaks=0:abort_on_error=1:halt_on_error=1"
export UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"

echo "[TEST] Running Go -asan + C ASan/UBSan tests on ./auth, ./clictap, and ./handlers..."
"$GO_BIN" test -asan -tags arkfile_cgo_sanitizers -count=1 -timeout=180s ./auth ./clictap ./handlers
echo "[OK] Go -asan + C ASan/UBSan unit and seed-corpus tests passed"

if [ "$RUN_FUZZ" = "true" ]; then
    FUZZ_TARGETS=(
        FuzzCreateRegistrationResponse
        FuzzStoreUserRecord
        FuzzCreateCredentialResponse
        FuzzUserAuth
        FuzzClientFinalizeRegistration
        FuzzClientRecoverCredentials
    )
    mkdir -p "$SAN_ROOT/fuzz-cache"
    for target in "${FUZZ_TARGETS[@]}"; do
        echo "[FUZZ] Running ${target} (${FUZZ_TIME}) against ASan+UBSan C archives..."
        "$GO_BIN" test -tags arkfile_cgo_sanitizers -fuzzcachedir="$SAN_ROOT/fuzz-cache" -run='^$' -fuzz="^${target}$" -fuzztime="${FUZZ_TIME}" ./auth
    done
    echo "[OK] All OPAQUE fuzz targets completed cleanly"
fi
