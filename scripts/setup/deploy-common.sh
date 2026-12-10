#!/bin/bash
# Shared helpers for the Arkfile deploy/update scripts.
#
# Source this from scripts/test-deploy.sh, test-update.sh, prod-deploy.sh,
# prod-update.sh, local-deploy.sh, and local-update.sh AFTER sourcing
# build-config.sh. It expects the following variables to already be set by
# the caller:
#
#   ARKFILE_DIR        install root (e.g. /opt/arkfile)
#   ARKFILE_USER       service user  (arkfile)
#   ARKFILE_GROUP      service group (arkfile)
#
# and (for scripts that render the Caddyfile) SCRIPT_DIR pointing at scripts/.
#
# Color variables (RED/GREEN/YELLOW/BLUE/CYAN/NC) must be set by the caller.
# SECRETS_ENV must be set for read_secrets_env_value and update scripts.
#
# It does NOT redefine ARKFILE_DIR / ARKFILE_USER / ARKFILE_GROUP; callers
# own those so that local vs test vs prod defaults stay where they are.
#
# Also provides shared build wipe/run/verify helpers and update backup/static
# sync used by VPS and local update/deploy paths. VPS-specific first-deploy
# and update bodies live in setup/vps-first-deploy.sh and setup/vps-update.sh.

# Colored status output. The six deploy/update scripts share this exact body.
print_status() {
    local status="$1"
    local message="$2"
    case "$status" in
        "INFO")    echo -e "  ${BLUE}INFO:${NC} ${message}" ;;
        "SUCCESS") echo -e "  ${GREEN}SUCCESS:${NC} ${message}" ;;
        "WARNING") echo -e "  ${YELLOW}WARNING:${NC} ${message}" ;;
        "ERROR")   echo -e "  ${RED}ERROR:${NC} ${message}" ;;
    esac
}

print_deploy_phase() {
    echo
    echo -e "${CYAN}${1}${NC}"
}

# Fail closed with an install hint when the host cannot complete a full app build.
# Call after find_go_binary. Must run before any interactive secret collection.
check_native_build_host_tools() {
    local missing bun_bin
    missing="$(missing_native_build_host_deps)"
    if [ -n "$missing" ]; then
        print_status "ERROR" "Missing required dependencies: ${missing}"
        print_native_build_package_install_hint
        case " ${missing} " in
            *" bun "*)
                bun_bin="$(find_bun_binary)" || true
                if [ -n "${bun_bin:-}" ]; then
                    echo "  Found Bun $(bun_reported_version "$bun_bin") at $bun_bin; 1.3.x (Zig) is required."
                fi
                print_bun_install_hint
                ;;
        esac
        return 1
    fi
    print_status "SUCCESS" "All required build dependencies found"
    if [ -n "${EMSDK_PYTHON:-}" ]; then
        print_status "INFO" "emsdk Python: $EMSDK_PYTHON ($("$EMSDK_PYTHON" --version 2>&1))"
    fi
    return 0
}

# Run a command as the original (pre-sudo) user so Go build artifacts are not
# root-owned. Falls back to running directly when not root.
# Preserve EMSDK_PYTHON so emsdk keeps the Python 3.10+ interpreter selected
# during deploy dependency checks (sudo -H otherwise drops the environment).
run_as_user() {
    if [ "$EUID" -eq 0 ] && [ -n "$SUDO_USER" ]; then
        if [ -n "${EMSDK_PYTHON:-}" ]; then
            sudo -u "$SUDO_USER" -H env "EMSDK_PYTHON=$EMSDK_PYTHON" "$@"
        else
            sudo -u "$SUDO_USER" -H "$@"
        fi
    else
        "$@"
    fi
}

# Stop a systemd service if it is running; fall back to kill on graceful failure.
# Named stop_service_if_running in the deploy scripts and stop_service_gracefully
# in the update scripts; both names are exported so either script can source this
# file without renaming their call sites.
stop_service_if_running() {
    local service_name="$1"
    if systemctl is-active --quiet "$service_name" 2>/dev/null; then
        print_status "INFO" "Stopping $service_name..."
        systemctl stop "$service_name" || {
            print_status "WARNING" "Failed to stop $service_name gracefully, trying force stop..."
            systemctl kill "$service_name" 2>/dev/null || true
            sleep 2
        }
        if systemctl is-active --quiet "$service_name" 2>/dev/null; then
            print_status "ERROR" "$service_name is still active after stop attempts"
            return 1
        fi
        print_status "SUCCESS" "$service_name stopped"
    else
        print_status "INFO" "$service_name not running"
    fi
}
stop_service_gracefully() { stop_service_if_running "$@"; }

# Fail if any file outside bin/ is root-owned (catches stray root writes), or
# if anything under bin/ is not root-owned (see apply_arkfile_bin_ownership).
verify_ownership() {
    local check_dir="$1"
    print_status "INFO" "Verifying directory ownership for $check_dir..."
    local root_owned bin_not_root
    root_owned=$(find "$check_dir" -path "$check_dir/bin" -prune -o -user root -print 2>/dev/null | grep -v "^$" || true)
    if [ -n "$root_owned" ]; then
        print_status "ERROR" "Found root-owned files/directories:"
        echo "$root_owned" | while read -r file; do
            echo "  - $file"
        done
        return 1
    fi
    if [ -d "$check_dir/bin" ]; then
        bin_not_root=$(find "$check_dir/bin" ! -user root 2>/dev/null | grep -v "^$" || true)
        if [ -n "$bin_not_root" ]; then
            print_status "ERROR" "Found binaries not owned by root:"
            echo "$bin_not_root" | while read -r file; do
                echo "  - $file"
            done
            return 1
        fi
    fi
    print_status "SUCCESS" "All files in $check_dir owned by arkfile user (bin/ owned by root)"
    return 0
}

# Installed executables stay root-owned so the arkfile service user cannot
# replace its own binaries; services only need read and execute access.
# Group 0 is named root on Linux and wheel on FreeBSD.
apply_arkfile_bin_ownership() {
    local root="${1:-$ARKFILE_DIR}"
    [ -d "$root/bin" ] || return 0
    chown -R root:0 "$root/bin"
    chmod 755 "$root/bin"
}

# c-libs/ and wasm/ under the install root are build output only; nothing
# reads them at runtime. Removes exactly those two directories.
remove_stale_build_output_from_install_root() {
    local root="${1:-$ARKFILE_DIR}"
    local root_abs build_abs name
    [ -n "$root" ] && [ -d "$root" ] || return 0
    root_abs="$(cd "$root" && pwd -P)"
    [ "$root_abs" != "/" ] || return 0
    build_abs="$(cd "$BUILD_ROOT" 2>/dev/null && pwd -P || true)"
    [ "$root_abs" != "$build_abs" ] || return 0
    for name in c-libs wasm; do
        if [ -d "$root_abs/$name" ] && [ ! -L "$root_abs/$name" ]; then
            rm -rf "${root_abs:?}/${name:?}"
            print_status "INFO" "Removed build-only directory from install root: $root_abs/$name"
        fi
    done
}

# Username rules mirror the Go validator in utils/username_validator.go.
validate_username() {
    local username="$1"
    local len=${#username}

    if [ "$len" -lt 10 ]; then
        echo "ERROR: Username must be at least 10 characters (got $len)"
        return 1
    fi
    if [ "$len" -gt 50 ]; then
        echo "ERROR: Username must be at most 50 characters (got $len)"
        return 1
    fi
    if ! echo "$username" | grep -qE '^[a-z0-9_.,-]{10,50}$'; then
        echo "ERROR: Username can only contain lowercase letters, numbers, underscores, hyphens, periods, and commas"
        return 1
    fi
    if echo "$username" | grep -qE '^[-_.,]'; then
        echo "ERROR: Username cannot start with a special character"
        return 1
    fi
    if echo "$username" | grep -qE '[-_.,]$'; then
        echo "ERROR: Username cannot end with a special character"
        return 1
    fi
    if echo "$username" | grep -qE '\.\.|--|__|,,'; then
        echo "ERROR: Username cannot contain consecutive special characters"
        return 1
    fi
    return 0
}

validate_storage_backend() {
    case "$1" in
        local-seaweedfs|wasabi|backblaze|vultr|hetzner|ionos|cloudflare-r2|aws-s3|generic-s3)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

# Read a KEY=value line out of secrets.env (returns empty if absent).
read_secrets_env_value() {
    local key="$1"
    grep "^${key}=" "$SECRETS_ENV" 2>/dev/null | head -1 | cut -d'=' -f2-
}

# Clear TypeScript / service-worker build caches so the next build regenerates bundles.
clear_frontend_build_caches() {
    rm -f client/static/js/.buildcache
    rm -rf client/static/js/dist/*
    rm -f client/static/js/sw-download.js client/static/js/sw-download.js.map
}

# Wipe binary/static/schema build outputs. When SKIP_C_LIBS=true, preserve C libs under BUILD_CLIBS.
wipe_build_artifacts_preserving_c_libs_if_skipping() {
    if [ ! -d "$BUILD_ROOT" ]; then
        return 0
    fi
    if [ "$SKIP_C_LIBS" = "true" ]; then
        rm -rf "$BUILD_BIN" "$BUILD_CLIENT" "$BUILD_DATABASE" "$BUILD_SYSTEMD" "$BUILD_WEBROOT" 2>/dev/null || true
        rm -f "$BUILD_ROOT/version.json" 2>/dev/null || true
    else
        rm -rf "$BUILD_ROOT"
    fi
}

# First-time deploy: default to rebuilding C libs unless they already exist (unless --force-rebuild-all).
decide_skip_c_libs_for_first_deploy() {
    SKIP_C_LIBS=false
    if [ "$FORCE_REBUILD_ALL" = "true" ]; then
        print_status "INFO" "--force-rebuild-all: deleting entire build directory"
        rm -rf "$BUILD_ROOT"
    elif c_libs_exist; then
        SKIP_C_LIBS=true
        print_status "INFO" "Found existing C libraries, will skip rebuild"
    fi
}

# Update path: prefer reusing existing C libs; rebuild when forced or missing.
decide_skip_c_libs_for_update() {
    SKIP_C_LIBS=true
    if [ "$FORCE_REBUILD_ALL" = "true" ]; then
        print_status "INFO" "--force-rebuild-all: will rebuild C libraries and WASM"
        SKIP_C_LIBS=false
        if [ -d "$BUILD_ROOT" ]; then
            rm -rf "$BUILD_ROOT"
        fi
    elif c_libs_exist; then
        print_status "INFO" "Existing C libraries found, skipping C rebuild (use --force-rebuild-all to override)"
    else
        print_status "WARNING" "C libraries not found, will build them"
        SKIP_C_LIBS=false
    fi
}

# Run scripts/setup/build.sh as the original user. Remaining args are forwarded after --build-only
# (pass --production for VPS builds; omit for local).
run_application_build() {
    local version="$1"
    local go_bin_dir build_user_path
    shift
    VERSION="$version"
    export VERSION
    go_bin_dir="$(dirname "$GO_BINARY")"
    build_user_path="${go_bin_dir}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    fix_go_ownership
    # sudo -u sanitizes the environment. Pass build identity and cache policy
    # explicitly so build.sh does not fall back to git describe --dirty or
    # silently rebuild C libraries that the deploy path chose to reuse.
    if ! run_as_user env \
        "VERSION=$version" \
        "GIT_COMMIT=${GIT_COMMIT:-}" \
        "SKIP_C_LIBS=$SKIP_C_LIBS" \
        "PATH=$build_user_path" \
        ./scripts/setup/build.sh --build-only "$@"; then
        print_status "ERROR" "Build failed"
        exit 1
    fi
    fix_go_ownership
}

build_caddy_binary() {
    local output_path="$1"
    local gopath xcaddy_bin go_bin_dir caddy_build_path required_go

    required_go="$(gomod_go_version)"
    if [ -z "$required_go" ]; then
        print_status "ERROR" "Cannot read the go directive from go.mod for the Caddy toolchain floor"
        return 1
    fi

    print_status "INFO" "Installing pinned xcaddy ${XCADDY_VERSION}..."
    if ! run_as_user "$GO_BINARY" install "github.com/caddyserver/xcaddy/cmd/xcaddy@${XCADDY_VERSION}"; then
        print_status "ERROR" "Failed to install pinned xcaddy"
        return 1
    fi
    gopath=$(run_as_user "$GO_BINARY" env GOPATH 2>/dev/null | tr -d '\r')
    xcaddy_bin="${gopath}/bin/xcaddy"
    if [ -z "$gopath" ] || [ ! -x "$xcaddy_bin" ]; then
        print_status "ERROR" "xcaddy binary not found after installation"
        return 1
    fi

    mkdir -p "$(dirname "$output_path")"
    rm -f "$output_path"
    # xcaddy launches `go` by name. sudo -u applies a restricted PATH, so add
    # the directory containing the Go binary found during deploy preflight.
    go_bin_dir="$(dirname "$GO_BINARY")"
    caddy_build_path="${go_bin_dir}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    # Caddy is the internet-facing HTTP server and must not be built with an
    # older Go standard library than the Arkfile binaries.
    print_status "INFO" "Building Caddy ${CADDY_VERSION} with ${CADDY_DESEC_MODULE} (Go ${required_go} or newer)..."
    if ! run_as_user env "PATH=$caddy_build_path" "GOTOOLCHAIN=go${required_go}+auto" "$xcaddy_bin" build "$CADDY_VERSION" \
        --with "$CADDY_DESEC_MODULE" \
        --output "$output_path"; then
        print_status "ERROR" "Failed to build pinned Caddy with the deSEC module"
        return 1
    fi
    chmod 755 "$output_path"
    verify_caddy_binary "$output_path"
}

add_caddy_to_sbom() {
    local app_sbom="$BUILD_ROOT/sbom.cdx.json"
    local caddy_sbom="$BUILD_ROOT/sbom.caddy.cdx.json"
    local merged_sbom="$BUILD_ROOT/sbom.merged.cdx.json"
    local gopath syft_bin

    [ -f "$app_sbom" ] || {
        print_status "ERROR" "Application SBOM missing before Caddy augmentation"
        return 1
    }
    gopath=$(run_as_user "$GO_BINARY" env GOPATH 2>/dev/null | tr -d '\r')
    syft_bin="${gopath}/bin/syft"
    if [ ! -x "$syft_bin" ]; then
        print_status "ERROR" "Pinned Syft binary missing before Caddy SBOM generation"
        return 1
    fi
    if ! run_as_user "$syft_bin" "file:$BUILD_BIN/caddy" \
        --source-name Caddy \
        --source-version "${CADDY_VERSION#v}" \
        -o "cyclonedx-json=${caddy_sbom}"; then
        print_status "ERROR" "Failed to generate Caddy binary SBOM"
        return 1
    fi
    if ! jq -s '
        .[0].components = (((.[0].components // []) + (.[1].components // [])) |
            unique_by(."bom-ref" // ((.type // "") + ":" + (.name // "") + ":" + (.version // "")))) |
        .[0].dependencies = (((.[0].dependencies // []) + (.[1].dependencies // [])) |
            unique_by(.ref)) |
        .[0]
    ' "$app_sbom" "$caddy_sbom" >"$merged_sbom"; then
        print_status "ERROR" "Failed to merge Caddy components into application SBOM"
        return 1
    fi
    mv "$merged_sbom" "$app_sbom"
    rm -f "$caddy_sbom"
    print_status "SUCCESS" "Added Caddy and transitive modules to CycloneDX SBOM"
}

verify_caddy_binary() {
    local caddy_binary="$1"
    local expected_version="${CADDY_VERSION#v}"
    local desec_package="${CADDY_DESEC_MODULE%@*}"
    local desec_version="${CADDY_DESEC_MODULE##*@}"
    local actual_version caddy_go_version required_go

    if [ ! -x "$caddy_binary" ]; then
        print_status "ERROR" "Caddy candidate is not executable: $caddy_binary"
        return 1
    fi
    actual_version=$("$caddy_binary" version 2>/dev/null | awk '{print $1}')
    if [ "$actual_version" != "v${expected_version}" ]; then
        print_status "ERROR" "Caddy candidate version is $actual_version; expected v${expected_version}"
        return 1
    fi
    if ! "$caddy_binary" list-modules 2>/dev/null | grep -qx "dns.providers.desec"; then
        print_status "ERROR" "Caddy candidate does not contain dns.providers.desec"
        return 1
    fi
    if ! "$GO_BINARY" version -m "$caddy_binary" 2>/dev/null |
        awk -v package="$desec_package" -v version="$desec_version" '
            $1 == "dep" && $2 == package && $3 == version { found = 1 }
            END { exit(found ? 0 : 1) }
        '; then
        print_status "ERROR" "Caddy candidate does not contain pinned ${CADDY_DESEC_MODULE}"
        return 1
    fi
    caddy_go_version="$("$GO_BINARY" version "$caddy_binary" 2>/dev/null | awk '{print $2}')"
    required_go="$(gomod_go_version)"
    if ! go_version_at_least "$caddy_go_version" "$required_go"; then
        print_status "ERROR" "Caddy candidate was built with ${caddy_go_version:-unknown Go}; go.mod requires go${required_go} or newer"
        return 1
    fi
    print_status "SUCCESS" "Verified Caddy $actual_version with dns.providers.desec (built with $caddy_go_version)"
}

install_caddy_binary_from_build() {
    verify_caddy_binary "$BUILD_BIN/caddy"
    install -m 755 -o root -g root "$BUILD_BIN/caddy" /usr/local/bin/caddy
    if command -v setcap >/dev/null 2>&1; then
        setcap cap_net_bind_service=+ep /usr/local/bin/caddy
    fi
    verify_caddy_binary /usr/local/bin/caddy
    print_status "SUCCESS" "Caddy deployed to /usr/local/bin/caddy"
}

# Verify critical outputs under BUILD_* after a successful build.
verify_build_tree_artifacts() {
    [ -f "$BUILD_BIN/arkfile" ] || { print_status "ERROR" "arkfile binary missing after build"; exit 1; }
    [ -f "$BUILD_BIN/arkfile-client" ] || { print_status "ERROR" "arkfile-client binary missing after build"; exit 1; }
    [ -f "$BUILD_BIN/arkfile-admin" ] || { print_status "ERROR" "arkfile-admin binary missing after build"; exit 1; }
    [ -f "$BUILD_BIN/arkfile-backup-key" ] || { print_status "ERROR" "arkfile-backup-key binary missing after build"; exit 1; }
    [ -f "$BUILD_CLIENT/static/js/dist/app.js" ] || { print_status "ERROR" "TypeScript bundle missing after build"; exit 1; }
    [ -f "$BUILD_CLIENT/static/js/libopaque.js" ] || { print_status "ERROR" "libopaque.js missing after build"; exit 1; }
}

# Verify critical files under ARKFILE_DIR after deploy.sh (or equivalent install).
verify_deployed_app_artifacts() {
    [ -x "$ARKFILE_DIR/bin/arkfile" ] || { print_status "ERROR" "arkfile binary missing"; exit 1; }
    [ -x "$ARKFILE_DIR/bin/arkfile-client" ] || { print_status "ERROR" "arkfile-client binary missing"; exit 1; }
    [ -x "$ARKFILE_DIR/bin/arkfile-admin" ] || { print_status "ERROR" "arkfile-admin binary missing"; exit 1; }
    [ -x "$ARKFILE_DIR/bin/arkfile-backup-key" ] || { print_status "ERROR" "arkfile-backup-key binary missing"; exit 1; }
    [ -f "$ARKFILE_DIR/client/static/js/dist/app.js" ] || { print_status "ERROR" "TypeScript bundle missing"; exit 1; }
    [ -f "$ARKFILE_DIR/client/static/js/libopaque.js" ] || { print_status "ERROR" "libopaque.js missing"; exit 1; }
}

# Restore every artifact overwritten by an update.
rollback_on_failure() {
    local exit_code=$?
    local rollback_failed=false service_name absent_artifact
    if [ "$exit_code" -eq 0 ]; then
        return 0
    fi
    set +e

    print_status "ERROR" "Update failed with exit code $exit_code! Triggering automatic rollback to previous version..."
    # shellcheck disable=SC2086
    systemctl stop $BACKUP_ROLLBACK_SERVICES 2>/dev/null || rollback_failed=true
    if [ "${BACKUP_COMPLETE:-false}" = "true" ] && [ -d "${BACKUP_DIR:-}" ]; then
        if [ "${BACKUP_APPLICATION_COMMITTED:-false}" != "true" ]; then
            cp "$BACKUP_DIR"/arkfile* "$ARKFILE_DIR/bin/" 2>/dev/null || rollback_failed=true
            apply_arkfile_bin_ownership "$ARKFILE_DIR" || rollback_failed=true
        fi
        if [ -f "$BACKUP_DIR/caddy" ]; then
            install -m 755 -o root -g root "$BACKUP_DIR/caddy" /usr/local/bin/caddy || rollback_failed=true
            if command -v setcap >/dev/null 2>&1; then
                setcap cap_net_bind_service=+ep /usr/local/bin/caddy 2>/dev/null || true
            fi
        fi
        if [ -f "$BACKUP_DIR/Caddyfile" ]; then
            install -m 644 -o root -g root "$BACKUP_DIR/Caddyfile" /etc/caddy/Caddyfile || rollback_failed=true
        fi
        if [ "${BACKUP_APPLICATION_COMMITTED:-false}" != "true" ] && [ -d "$BACKUP_DIR/client-static" ]; then
            rm -rf "$ARKFILE_DIR/client/static" 2>/dev/null || rollback_failed=true
            mkdir -p "$ARKFILE_DIR/client" || rollback_failed=true
            cp -a "$BACKUP_DIR/client-static" "$ARKFILE_DIR/client/static" || rollback_failed=true
            chown -R "$ARKFILE_USER:$ARKFILE_GROUP" "$ARKFILE_DIR/client" || rollback_failed=true
        fi
        if [ "${BACKUP_APPLICATION_COMMITTED:-false}" != "true" ] && [ -d "$BACKUP_DIR/database" ]; then
            rm -rf "$ARKFILE_DIR/database" 2>/dev/null || rollback_failed=true
            cp -a "$BACKUP_DIR/database" "$ARKFILE_DIR/database" || rollback_failed=true
            chown -R "$ARKFILE_USER:$ARKFILE_GROUP" "$ARKFILE_DIR/database" || rollback_failed=true
        fi
        if [ -d "$BACKUP_DIR/systemd" ]; then
            if [ "${BACKUP_APPLICATION_COMMITTED:-false}" = "true" ]; then
                if [ -f "$BACKUP_DIR/systemd/caddy.service" ]; then
                    cp "$BACKUP_DIR/systemd/caddy.service" /etc/systemd/system/ || rollback_failed=true
                fi
            else
                cp "$BACKUP_DIR/systemd/"*.service /etc/systemd/system/ 2>/dev/null || rollback_failed=true
                cp "$BACKUP_DIR/systemd/"*.timer /etc/systemd/system/ 2>/dev/null || true
            fi
        fi
        if [ "${BACKUP_APPLICATION_COMMITTED:-false}" != "true" ] && [ -f "$BACKUP_DIR/deployed-version" ]; then
            install -m 644 -o "$ARKFILE_USER" -g "$ARKFILE_GROUP" \
                "$BACKUP_DIR/deployed-version" "$ARKFILE_DIR/etc/deployed-version" || rollback_failed=true
        fi
        if [ "${BACKUP_APPLICATION_COMMITTED:-false}" != "true" ] && [ -d "$BACKUP_DIR/rqlite-database" ]; then
            systemctl stop rqlite 2>/dev/null || rollback_failed=true
            rm -rf "$ARKFILE_DIR/var/lib/database" 2>/dev/null || rollback_failed=true
            cp -a "$BACKUP_DIR/rqlite-database" "$ARKFILE_DIR/var/lib/database" || rollback_failed=true
            chown -R "$ARKFILE_USER:$ARKFILE_GROUP" "$ARKFILE_DIR/var/lib/database" || rollback_failed=true
        fi
        if [ -f "$BACKUP_DIR/absent-artifacts" ]; then
            while IFS= read -r absent_artifact; do
                case "$absent_artifact" in
                    arkfile-backup-key)
                        [ "${BACKUP_APPLICATION_COMMITTED:-false}" = "true" ] ||
                            rm -f "$ARKFILE_DIR/bin/arkfile-backup-key" || rollback_failed=true
                        ;;
                    caddy-binary) rm -f /usr/local/bin/caddy || rollback_failed=true ;;
                    Caddyfile) rm -f /etc/caddy/Caddyfile || rollback_failed=true ;;
                    client-static)
                        [ "${BACKUP_APPLICATION_COMMITTED:-false}" = "true" ] ||
                            rm -rf "$ARKFILE_DIR/client/static" || rollback_failed=true
                        ;;
                    database)
                        [ "${BACKUP_APPLICATION_COMMITTED:-false}" = "true" ] ||
                            rm -rf "$ARKFILE_DIR/database" || rollback_failed=true
                        ;;
                    deployed-version)
                        [ "${BACKUP_APPLICATION_COMMITTED:-false}" = "true" ] ||
                            rm -f "$ARKFILE_DIR/etc/deployed-version" || rollback_failed=true
                        ;;
                    systemd-caddy)
                        rm -f /etc/systemd/system/caddy.service || rollback_failed=true
                        ;;
                    systemd-timer-*)
                        [ "${BACKUP_APPLICATION_COMMITTED:-false}" = "true" ] ||
                            rm -f "/etc/systemd/system/${absent_artifact#systemd-timer-}.timer" || rollback_failed=true
                        ;;
                    systemd-*)
                        [ "${BACKUP_APPLICATION_COMMITTED:-false}" = "true" ] ||
                            rm -f "/etc/systemd/system/${absent_artifact#systemd-}.service" || rollback_failed=true
                        ;;
                esac
            done < "$BACKUP_DIR/absent-artifacts"
        fi
        systemctl daemon-reload 2>/dev/null || rollback_failed=true
    fi
    if [ "${BACKUP_RQLITE_WAS_ACTIVE:-false}" = "true" ]; then
        systemctl start rqlite 2>/dev/null || rollback_failed=true
        systemctl is-active --quiet rqlite 2>/dev/null || rollback_failed=true
    fi
    for service_name in $BACKUP_ROLLBACK_SERVICES; do
        systemctl start "$service_name" 2>/dev/null || rollback_failed=true
        systemctl is-active --quiet "$service_name" 2>/dev/null || rollback_failed=true
    done
    if [ "$rollback_failed" = "true" ]; then
        print_status "ERROR" "Rollback was incomplete; inspect service status and restore from $BACKUP_DIR manually"
    else
        print_status "SUCCESS" "Rollback complete"
    fi
    exit "$exit_code"
}

# Arm rollback before stopping any service. If a failure occurs before the
# backup is complete, the trap still restarts the services without restoring
# partial artifacts.
prepare_update_rollback() {
    BACKUP_ROLLBACK_SERVICES="${1:-arkfile}"
    BACKUP_DIR="$ARKFILE_DIR/backups/bin-$(date +%Y%m%d-%H%M%S)"
    BACKUP_RQLITE_WAS_ACTIVE=false
    BACKUP_COMPLETE=false
    BACKUP_APPLICATION_COMMITTED=false
    trap 'rollback_on_failure' EXIT
}

# Commit the application and database while retaining Caddy-only rollback.
commit_application_update() {
    BACKUP_APPLICATION_COMMITTED=true
    print_status "SUCCESS" "Updated application reached database commit point"
}

# End the automatic rollback window once the public endpoint is healthy.
commit_update_rollback() {
    trap - EXIT
    print_status "SUCCESS" "Updated application reached rollback commit point"
}

# Backup every live artifact an update overwrites and install the rollback trap.
# Arg 1: space-separated systemd units to stop/start on rollback (e.g. "arkfile" or "caddy arkfile").
backup_binaries_before_overwrite() {
    local rollback_services="${1:-arkfile}"
    local service_file

    if [ ! -x "$ARKFILE_DIR/bin/arkfile" ]; then
        print_status "ERROR" "Cannot back up existing deployment: $ARKFILE_DIR/bin/arkfile is missing"
        return 1
    fi

    if [ -z "${BACKUP_DIR:-}" ]; then
        prepare_update_rollback "$rollback_services"
    fi

    mkdir -p "$BACKUP_DIR"
    : > "$BACKUP_DIR/absent-artifacts"
    cp "$ARKFILE_DIR/bin/arkfile" "$ARKFILE_DIR/bin/arkfile-client" "$ARKFILE_DIR/bin/arkfile-admin" "$BACKUP_DIR/"
    if [ -x "$ARKFILE_DIR/bin/arkfile-backup-key" ]; then
        cp "$ARKFILE_DIR/bin/arkfile-backup-key" "$BACKUP_DIR/"
    else
        echo "arkfile-backup-key" >> "$BACKUP_DIR/absent-artifacts"
    fi
    if [ -x /usr/local/bin/caddy ]; then
        cp /usr/local/bin/caddy "$BACKUP_DIR/caddy"
    else
        echo "caddy-binary" >> "$BACKUP_DIR/absent-artifacts"
    fi
    if [ -f /etc/caddy/Caddyfile ]; then
        cp /etc/caddy/Caddyfile "$BACKUP_DIR/Caddyfile"
    else
        echo "Caddyfile" >> "$BACKUP_DIR/absent-artifacts"
    fi
    if [ -d "$ARKFILE_DIR/client/static" ]; then
        cp -a "$ARKFILE_DIR/client/static" "$BACKUP_DIR/client-static"
    else
        echo "client-static" >> "$BACKUP_DIR/absent-artifacts"
    fi
    if [ -d "$ARKFILE_DIR/database" ]; then
        cp -a "$ARKFILE_DIR/database" "$BACKUP_DIR/database"
    else
        echo "database" >> "$BACKUP_DIR/absent-artifacts"
    fi
    mkdir -p "$BACKUP_DIR/systemd"
    for service_file in arkfile caddy rqlite seaweedfs arkfile-backup; do
        if [ -f "/etc/systemd/system/${service_file}.service" ]; then
            cp "/etc/systemd/system/${service_file}.service" "$BACKUP_DIR/systemd/"
        else
            echo "systemd-${service_file}" >> "$BACKUP_DIR/absent-artifacts"
        fi
    done
    if [ -f "/etc/systemd/system/arkfile-backup.timer" ]; then
        cp "/etc/systemd/system/arkfile-backup.timer" "$BACKUP_DIR/systemd/"
    else
        echo "systemd-timer-arkfile-backup" >> "$BACKUP_DIR/absent-artifacts"
    fi
    if [ -f "$ARKFILE_DIR/etc/deployed-version" ]; then
        cp "$ARKFILE_DIR/etc/deployed-version" "$BACKUP_DIR/deployed-version"
    else
        echo "deployed-version" >> "$BACKUP_DIR/absent-artifacts"
    fi

    if systemctl is-active --quiet rqlite 2>/dev/null; then
        BACKUP_RQLITE_WAS_ACTIVE=true
        print_status "INFO" "Backing up rqlite physical database..."
        systemctl stop rqlite
        if [ -d "$ARKFILE_DIR/var/lib/database" ]; then
            cp -a "$ARKFILE_DIR/var/lib/database" "$BACKUP_DIR/rqlite-database"
        fi
        systemctl start rqlite
        print_status "SUCCESS" "rqlite physical database backed up"
    fi

    chown -R "$ARKFILE_USER:$ARKFILE_GROUP" "$ARKFILE_DIR/backups"
    BACKUP_COMPLETE=true
    print_status "SUCCESS" "Current version backed up to $BACKUP_DIR"

    local backup_count
    backup_count=$(ls -1d "$ARKFILE_DIR/backups/bin-"* 2>/dev/null | wc -l)
    if [ "$backup_count" -gt 3 ]; then
        ls -1d "$ARKFILE_DIR/backups/bin-"* 2>/dev/null | head -n -3 | xargs rm -rf
        print_status "INFO" "Pruned old backups (kept 3 most recent)"
    fi
}

install_binaries_from_build() {
    print_status "INFO" "Deploying Go binaries..."
    install -m 755 -o root -g 0 "$BUILD_BIN/arkfile"            "$ARKFILE_DIR/bin/arkfile"
    install -m 755 -o root -g 0 "$BUILD_BIN/arkfile-client"     "$ARKFILE_DIR/bin/arkfile-client"
    install -m 755 -o root -g 0 "$BUILD_BIN/arkfile-admin"      "$ARKFILE_DIR/bin/arkfile-admin"
    install -m 755 -o root -g 0 "$BUILD_BIN/arkfile-backup-key" "$ARKFILE_DIR/bin/arkfile-backup-key"
    apply_arkfile_bin_ownership "$ARKFILE_DIR"
    print_status "SUCCESS" "Binaries deployed (root-owned)"
}

sync_static_assets_from_build() {
    print_status "INFO" "Deploying static assets (with directory cleanup for stale assets)..."
    rm -rf "$ARKFILE_DIR/client/static/js/dist" 2>/dev/null || true
    cp -r "$BUILD_CLIENT/static/." "$ARKFILE_DIR/client/static/"
    chown -R "$ARKFILE_USER:$ARKFILE_GROUP" "$ARKFILE_DIR/client"
    print_status "SUCCESS" "Static assets deployed"
}

sync_database_schema_from_build() {
    print_status "INFO" "Deploying updated database schema..."
    if [ -d "$BUILD_ROOT/database" ]; then
        cp -r "$BUILD_ROOT/database/." "$ARKFILE_DIR/database/"
        chown -R "$ARKFILE_USER:$ARKFILE_GROUP" "$ARKFILE_DIR/database"
    fi
}

# Apply key-directory permissions so the caddy user can read the public
# internal CA certificate while private keys stay locked to arkfile.
#
# Caddy (User=caddy) needs world-execute on the path to
# /opt/arkfile/etc/keys/tls/ca/ca.crt and world-read on ca.crt itself.
# Private material (*.key, opaque/, backups/, totp/, per-service TLS dirs)
# remains mode 700/600 owned by arkfile.
apply_arkfile_key_permissions() {
    local root="${1:-$ARKFILE_DIR}"
    local keys_dir="$root/etc/keys"
    local tls_dir="$keys_dir/tls"

    # Path traversal for caddy -> public CA cert
    chmod 755 "$root"
    [ -d "$root/etc" ] && chmod 755 "$root/etc"
    [ -d "$keys_dir" ] && chmod 755 "$keys_dir"
    [ -d "$tls_dir" ] && chmod 755 "$tls_dir"
    [ -d "$tls_dir/ca" ] && chmod 755 "$tls_dir/ca"

    # Private key directories: arkfile only
    [ -d "$keys_dir/opaque" ] && chmod 700 "$keys_dir/opaque"
    [ -d "$keys_dir/backups" ] && chmod 700 "$keys_dir/backups"
    [ -d "$keys_dir/totp" ] && chmod 700 "$keys_dir/totp"
    [ -d "$tls_dir/arkfile" ] && chmod 700 "$tls_dir/arkfile"
    [ -d "$tls_dir/rqlite" ] && chmod 700 "$tls_dir/rqlite"
    [ -d "$tls_dir/seaweedfs" ] && chmod 700 "$tls_dir/seaweedfs"

    # Public CA cert readable; private keys locked
    if [ -f "$tls_dir/ca/ca.crt" ]; then
        chmod 644 "$tls_dir/ca/ca.crt"
    fi
    if [ -f "$tls_dir/ca/ca.key" ]; then
        chmod 600 "$tls_dir/ca/ca.key"
    fi
    if [ -d "$tls_dir" ]; then
        find "$tls_dir" -type f -name '*.key' -exec chmod 600 {} +
        find "$tls_dir" -type f \( -name '*.crt' -o -name '*.pem' \) -exec chmod 644 {} +
    fi
    if [ -f "$keys_dir/user-secret-master.bin" ]; then
        chmod 400 "$keys_dir/user-secret-master.bin"
    fi
}

# Non-destructively ensure the arkfile-backup group and external system backup
# directories exist without modifying any existing recipient.json, backup.env,
# or .arksysbackup archives.
ensure_system_backup_dirs_and_group() {
    if ! getent group arkfile-backup >/dev/null 2>&1; then
        groupadd -r arkfile-backup 2>/dev/null || true
    fi
    install -d -m 700 -o root -g 0 /etc/arkfile-backup
    install -d -m 700 -o root -g 0 /var/lib/arkfile-backup
    install -d -m 755 -o root -g 0 /var/backups
    if getent group arkfile-backup >/dev/null 2>&1; then
        install -d -m 750 -o root -g arkfile-backup /var/backups/arkfile
    else
        install -d -m 750 -o root -g 0 /var/backups/arkfile
    fi
}

# Print a decoupled pre-update reminder to capture a manual encrypted system backup.
print_pre_update_backup_reminder() {
    if [ -f /etc/arkfile-backup/recipient.json ] && [ -x "$ARKFILE_DIR/bin/arkfile-admin" ]; then
        echo -e "${YELLOW}Reminder: take an encrypted system backup before updating: sudo $ARKFILE_DIR/bin/arkfile-admin backup run${NC}"
    else
        echo -e "${YELLOW}Reminder: consider configuring encrypted system backups after this update (see docs/setup.md).${NC}"
    fi
}
