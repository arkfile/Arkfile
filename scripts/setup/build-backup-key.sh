#!/bin/bash
# Standalone static arkfile-backup-key build and install (CGO_ENABLED=0).
#
# Builds only the offline key-ceremony and archive-recovery tool (no server,
# client, admin, C libraries, TypeScript, or WASM).
#
# Standalone mode (default):
#   Build workspace: /tmp/arkfile-backup-key-build (never /var/tmp/arkfile-build)
#   Install path:    /opt/arkfile-cli/arkfile-backup-key (never /opt/arkfile/bin)
#   Usage:           sudo bash scripts/setup/build-backup-key.sh
#
# Delegated output mode (used by scripts/setup/build.sh or non-root callers):
#   Writes the verified static binary directly to the requested path without
#   touching /opt/arkfile-cli.
#   Usage:           bash scripts/setup/build-backup-key.sh --output /path/to/arkfile-backup-key [--production]
#
# Deploy resets must not wipe /tmp/arkfile-backup-key-build or /opt/arkfile-cli.

set -euo pipefail

CALLER_PWD="$(pwd)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

OUTPUT_BIN=""
PRODUCTION_BUILD=false

usage() {
    cat <<'EOF'
Usage:
  sudo bash scripts/setup/build-backup-key.sh
  bash scripts/setup/build-backup-key.sh --output /path/to/arkfile-backup-key [--production]

Options:
  --output PATH   Write verified static binary to PATH instead of installing to /opt/arkfile-cli
  --production    Enforce production build mode (used when invoked from build.sh --production)
  -h, --help      Show this help text
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --output)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "[X] --output requires a file path" >&2
                exit 1
            fi
            OUTPUT_BIN="$2"
            shift 2
            ;;
        --output=*)
            OUTPUT_BIN="${1#--output=}"
            if [ -z "$OUTPUT_BIN" ]; then
                echo "[X] --output requires a file path" >&2
                exit 1
            fi
            shift
            ;;
        --production)
            PRODUCTION_BUILD=true
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "[X] Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

# Resolve relative --output paths against the caller's working directory before cd.
if [ -n "$OUTPUT_BIN" ] && [[ "$OUTPUT_BIN" != /* ]]; then
    OUTPUT_BIN="${CALLER_PWD}/${OUTPUT_BIN}"
fi

cd "$REPO_ROOT"

# Lock standalone build root before sourcing build-config.sh so standalone runs
# never touch /var/tmp/arkfile-build.
if [ -z "$OUTPUT_BIN" ]; then
    export ARKFILE_BUILD_DIR="/tmp/arkfile-backup-key-build"
elif [ -z "${ARKFILE_BUILD_DIR:-}" ]; then
    export ARKFILE_BUILD_DIR="/tmp/arkfile-backup-key-build"
fi

# shellcheck source=build-config.sh
source "$SCRIPT_DIR/build-config.sh"

CLI_INSTALL_DIR="/opt/arkfile-cli"
BACKUP_KEY_INSTALL_BIN="${CLI_INSTALL_DIR}/arkfile-backup-key"
if [ -n "$OUTPUT_BIN" ]; then
    BACKUP_KEY_BUILD_BIN="$OUTPUT_BIN"
else
    BACKUP_KEY_BUILD_BIN="${BUILD_ROOT}/arkfile-backup-key"
fi

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

die() {
    echo -e "${RED}[X] $*${NC}" >&2
    exit 1
}

info() {
    echo -e "${YELLOW}$*${NC}"
}

ok() {
    echo -e "${GREEN}[OK] $*${NC}"
}

require_supported_host() {
    local os
    os="$(uname -s)"
    case "$os" in
        Linux|FreeBSD|OpenBSD) ;;
        *)
            die "Static arkfile-backup-key builds require Linux, FreeBSD, or OpenBSD (found ${os})."
            ;;
    esac
}

require_root_for_install() {
    if [ "$EUID" -ne 0 ]; then
        die "Install to ${BACKUP_KEY_INSTALL_BIN} requires root. Re-run with: sudo bash scripts/setup/build-backup-key.sh"
    fi
}

check_go_version() {
    local required_version go_version
    required_version="$(grep '^go [0-9]' go.mod | awk '{print $2}')"
    if [ -z "$required_version" ]; then
        return 0
    fi
    if [ -z "${GO_BINARY:-}" ] || [ ! -x "${GO_BINARY:-}" ]; then
        if ! GO_BINARY="$(find_go_binary)"; then
            die "Go compiler not found. Install Go ${required_version}+ then retry."
        fi
    fi
    export GO_BINARY
    export GOTOOLCHAIN="${GOTOOLCHAIN:-go${required_version}+auto}"
    go_version="$("$GO_BINARY" version 2>/dev/null | awk '{print $3}' | sed 's/^go//')" || true
    ok "Using Go binary: ${GO_BINARY} (reported ${go_version:-unknown}; need ${required_version}+)"
}

fix_vendor_ownership_safe() {
    if [ "$EUID" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
        chown -R "$SUDO_USER:$SUDO_USER" go.mod go.sum 2>/dev/null || true
        [ -d vendor ] && chown -R "$SUDO_USER:$SUDO_USER" vendor/ 2>/dev/null || true
        [ -f .vendor_cache ] && chown "$SUDO_USER:$SUDO_USER" .vendor_cache 2>/dev/null || true
        if [ -z "$OUTPUT_BIN" ] && [ -d "$BUILD_ROOT" ]; then
            chown -R "$SUDO_USER:$SUDO_USER" "$BUILD_ROOT/" 2>/dev/null || true
        fi
    fi
}

build_arkfile_backup_key() {
    local cli_ldflags repro_flags out_dir

    out_dir="$(dirname "$BACKUP_KEY_BUILD_BIN")"
    mkdir -p "$out_dir"

    cli_ldflags="$(cli_go_ldflags)"
    repro_flags='-trimpath -buildvcs=false'

    export CGO_ENABLED=0
    unset CGO_CFLAGS CGO_LDFLAGS

    info "Building arkfile-backup-key (CGO_ENABLED=0 static offline tool, version $(resolve_build_version), commit $(resolve_git_commit))..."

    local rebuild_flag=""
    if [ "$PRODUCTION_BUILD" = "true" ]; then
        rebuild_flag="-a"
    fi

    # Invoke Go directly in this shell so CGO_ENABLED=0 survives sudo without env reset.
    # Always build from verified vendor/ so offline/airgapped builds never touch the network.
    # shellcheck disable=SC2086
    if ! "$GO_BINARY" build $rebuild_flag -mod=vendor $repro_flags -ldflags "$cli_ldflags" -o "$BACKUP_KEY_BUILD_BIN" ./cmd/arkfile-backup-key; then
        die "go build ./cmd/arkfile-backup-key failed"
    fi

    fix_vendor_ownership_safe
    if [ -n "$OUTPUT_BIN" ] && [ "$EUID" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
        chown "$SUDO_USER:$SUDO_USER" "$BACKUP_KEY_BUILD_BIN" 2>/dev/null || true
    fi

    if [ ! -x "$BACKUP_KEY_BUILD_BIN" ]; then
        die "Built binary missing or not executable: ${BACKUP_KEY_BUILD_BIN}"
    fi
    ok "Built ${BACKUP_KEY_BUILD_BIN}"
}

verify_static_and_version() {
    local bin="$1"
    if ! verify_server_binary_static "$bin"; then
        die "Static link verification failed for ${bin}"
    fi
    if "$bin" version >/dev/null 2>&1; then
        ok "Version: $("$bin" version)"
    else
        die "Built binary failed version check: ${bin} version"
    fi
}

install_standalone() {
    info "Installing to ${BACKUP_KEY_INSTALL_BIN}..."
    mkdir -p "$CLI_INSTALL_DIR"
    install -m 0755 "$BACKUP_KEY_BUILD_BIN" "$BACKUP_KEY_INSTALL_BIN"
    chmod 755 "$CLI_INSTALL_DIR"
    chmod 755 "$BACKUP_KEY_INSTALL_BIN"

    ok "Installed ${BACKUP_KEY_INSTALL_BIN}"
    if ! "$BACKUP_KEY_INSTALL_BIN" version >/dev/null 2>&1; then
        die "Installed binary failed: ${BACKUP_KEY_INSTALL_BIN} version"
    fi
}

main() {
    require_supported_host
    if [ -z "$OUTPUT_BIN" ]; then
        require_root_for_install
    fi

    if [ ! -f go.mod ] || [ ! -d cmd/arkfile-backup-key ]; then
        die "Run from the Arkfile repository root (go.mod / cmd/arkfile-backup-key missing)"
    fi

    detect_build_platform

    if [ -z "$OUTPUT_BIN" ]; then
        echo "Arkfile standalone arkfile-backup-key build"
        echo "  Platform:    ${BUILD_PLATFORM}"
        echo "  Build root:  ${BUILD_ROOT}"
        echo "  Install to:  ${BACKUP_KEY_INSTALL_BIN}"
    fi

    check_go_version
    fix_vendor_ownership_safe

    if [ "${ARKFILE_VENDOR_VERIFIED:-false}" != "true" ]; then
        if ! verify_go_mod_vendor_consistency; then
            die "go.mod / vendor/ inconsistent; fix before building arkfile-backup-key"
        fi
    fi

    build_arkfile_backup_key
    verify_static_and_version "$BACKUP_KEY_BUILD_BIN"

    if [ -z "$OUTPUT_BIN" ]; then
        install_standalone
        echo ""
        ok "Standalone static arkfile-backup-key ready"
        echo "  Binary:                    ${BACKUP_KEY_INSTALL_BIN}"
        echo "  Prove backup/restore flow: sudo bash scripts/testing/backup-restore-test.sh --backup-key-path ${BACKUP_KEY_INSTALL_BIN}"
    fi
}

main "$@"
