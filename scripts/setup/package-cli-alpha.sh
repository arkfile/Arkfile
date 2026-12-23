#!/bin/bash
# Build unsigned alpha arkfile-client and arkfile-admin binaries for GitHub Releases.
# Does not install to /opt. Output goes to clients/releases/alpha/.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

export ARKFILE_BUILD_DIR="${ARKFILE_CLI_ALPHA_BUILD_DIR:-/tmp/arkfile-cli-alpha-build}"

# shellcheck source=build-config.sh
source "$SCRIPT_DIR/build-config.sh"

CLIENT_OUT="$BUILD_ROOT/arkfile-client"
ADMIN_OUT="$BUILD_ROOT/arkfile-admin"
CLIENT_NAME="arkfile-client-0.1.0-alpha-linux-x86_64"
ADMIN_NAME="arkfile-admin-0.1.0-alpha-linux-x86_64"

if [ "$(uname -s)" != "Linux" ]; then
    echo "[X] Alpha CLI packages are Linux amd64 only"
    exit 1
fi
case "$(uname -m)" in
    x86_64|amd64) ;;
    *)
        echo "[X] Alpha CLI packages are Linux amd64 only"
        exit 1
        ;;
esac

detect_build_platform
init_fido_paths

if [ ! -f go.mod ] || [ ! -d cmd/arkfile-client ] || [ ! -d cmd/arkfile-admin ]; then
    echo "[X] Run from the Arkfile repository root"
    exit 1
fi

required_version="$(grep '^go [0-9]' go.mod | awk '{print $2}')"
if ! GO_BINARY="$(find_go_binary)"; then
    echo "[X] Go compiler not found. Install Go ${required_version}+ then retry."
    exit 1
fi
export GO_BINARY
export GOTOOLCHAIN="${GOTOOLCHAIN:-go${required_version}+auto}"

if ! verify_go_mod_vendor_consistency; then
    echo "[X] go.mod / vendor/ inconsistent"
    exit 1
fi

./scripts/setup/ensure-vendor-c.sh
if ! c_libs_exist; then
    ./scripts/setup/build-libopaque.sh
fi
if ! fido_cache_valid; then
    ./scripts/setup/build-libfido2.sh
fi

ensure_build_dir
cli_ldflags="$(cli_go_ldflags)"
repro_flags='-trimpath -buildvcs=false'

export CGO_ENABLED=1
export CGO_CFLAGS="$(cli_fido_cgo_cflags)"
# shellcheck disable=SC2086
export CGO_LDFLAGS="$(cli_fido_cgo_ldflags "$REPO_ROOT")"

echo "[INFO] Building $CLIENT_NAME"
# shellcheck disable=SC2086
"$GO_BINARY" build -a -mod=vendor $repro_flags -ldflags "$cli_ldflags" -o "$CLIENT_OUT" ./cmd/arkfile-client

echo "[INFO] Building $ADMIN_NAME"
# shellcheck disable=SC2086
"$GO_BINARY" build -a -mod=vendor $repro_flags -ldflags "$cli_ldflags" -o "$ADMIN_OUT" ./cmd/arkfile-admin

export CGO_ENABLED=0
unset CGO_CFLAGS CGO_LDFLAGS

verify_cli_binary_linking "$CLIENT_OUT"
verify_cli_binary_linking "$ADMIN_OUT"
bash "$SCRIPT_DIR/check-glibc-floor.sh" "$CLIENT_OUT" "$ADMIN_OUT"

chmod +x "$CLIENT_OUT" "$ADMIN_OUT"
"$CLIENT_OUT" -V
"$ADMIN_OUT" -V || true

bash "$SCRIPT_DIR/publish-kotlin-alpha.sh" "$CLIENT_OUT" "$CLIENT_NAME"
bash "$SCRIPT_DIR/publish-kotlin-alpha.sh" "$ADMIN_OUT" "$ADMIN_NAME"
