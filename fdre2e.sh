#!/bin/bash

# Arkfile Helper Script: Full Development Reset & End-to-End Test Script
#
# Usage: sudo bash fdre2e.sh   (from the repository root)
#
# Runs the full local verification sequence in order:
#   1. SubscriptionBridge Go race + vet tests (as developer)
#   2. Arkfile full Go unit tests + TypeScript checks (as developer)
#   3. Offline integrity suite (as developer)
#   4. Destructive dev-reset.sh with NUKE confirmation (as root)
#   5. Primary CLI E2E suite (as developer)
#   6. Online integrity suite, including real SubscriptionBridge mock and
#      Kotlin live interop privacy-canary scan (as root, dropping to developer)
#   7. Playwright browser E2E suite (as developer)
#   8. CGO ASan/UBSan + OPAQUE fuzzer checks (as developer)
#
# Refuses to run immediately if any real local, test, or production deployment
# is detected on the system.

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_ROOT" || exit 1

# shellcheck source=scripts/testing/testing-common.sh
source "$REPO_ROOT/scripts/testing/testing-common.sh"
DEV_USER="$(testing_sudo_developer_or_die "fdre2e.sh")"
DEV_HOME="$(getent passwd "$DEV_USER" | awk -F: '{print $6}')"
SECRETS_FILE="/opt/arkfile/etc/secrets.env"
SUBSCRIPTION_BRIDGE_REPO="${SUBSCRIPTION_BRIDGE_REPO:-$REPO_ROOT/../SubscriptionBridge}"

DIVIDER="************************************************************************"
SECTIONS_RUN=0
SECTIONS_PASSED=0

secrets_value() {
    local key="$1"
    awk -F= -v key="$key" '
        /^[[:space:]]*#/ { next }
        $1 == key {
            val = substr($0, index($0, "=") + 1)
            gsub(/\r/, "", val)
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", val)
            gsub(/^["'\'']|["'\'']$/, "", val)
            print val
            exit
        }
    ' "$SECRETS_FILE"
}

# Refuse to run if the host or /opt/arkfile/etc/secrets.env looks like any real
# deployment (production arkfile.net, test.arkfile.net, custom domain, or a
# constructive local-deploy.sh deployment on localhost/LAN).
guard_against_real_deployment() {
    local -a reasons=()

    # Host-level checks even if secrets.env is absent or relocated.
    local host_fqdn host_short
    host_fqdn="$(hostname -f 2>/dev/null || true)"
    host_short="$(hostname 2>/dev/null || true)"
    if printf '%s\n%s\n' "$host_fqdn" "$host_short" | grep -qi 'arkfile\.net'; then
        reasons+=("System hostname references arkfile.net (${host_fqdn:-$host_short})")
    fi

    if [ -f /etc/caddy/Caddyfile ] && grep -qiE '(^|[^a-zA-Z0-9-])(test\.)?arkfile\.net' /etc/caddy/Caddyfile; then
        reasons+=("/etc/caddy/Caddyfile references arkfile.net or test.arkfile.net")
    fi

    if [ -n "${SERVER_URL:-}" ] && [ "$SERVER_URL" != "https://localhost:8443" ]; then
        reasons+=("SERVER_URL is set to non-dev target: $SERVER_URL")
    fi

    if [ -e "$SECRETS_FILE" ]; then
        if [ ! -r "$SECRETS_FILE" ]; then
            reasons+=("$SECRETS_FILE exists but cannot be read to verify it is a dev-reset instance")
        else
            local env_val base_url cors_origins opaque_id dev_api force_bootstrap
            local admin_users rqlite_user storage_endpoint storage_bucket

            env_val="$(secrets_value ARKFILE_ENV)"
            base_url="$(secrets_value BASE_URL)"
            cors_origins="$(secrets_value CORS_ALLOWED_ORIGINS)"
            opaque_id="$(secrets_value OPAQUE_SERVER_ID)"
            dev_api="$(secrets_value ADMIN_DEV_TEST_API_ENABLED)"
            force_bootstrap="$(secrets_value ARKFILE_FORCE_ADMIN_BOOTSTRAP)"
            admin_users="$(secrets_value ADMIN_USERNAMES)"
            rqlite_user="$(secrets_value RQLITE_USERNAME)"
            storage_endpoint="$(secrets_value STORAGE_1_ENDPOINT)"
            storage_bucket="$(secrets_value STORAGE_1_BUCKET)"

            if [ "$env_val" != "development" ]; then
                reasons+=("ARKFILE_ENV is '${env_val:-<unset>}' (expected 'development' from dev-reset.sh)")
            fi
            if [ "$base_url" != "https://localhost:8443" ]; then
                reasons+=("BASE_URL is '${base_url:-<unset>}' (expected 'https://localhost:8443')")
            fi
            if printf '%s\n%s\n%s\n' "$base_url" "$cors_origins" "$opaque_id" | grep -qi 'arkfile\.net'; then
                reasons+=("secrets.env references arkfile.net or test.arkfile.net")
            fi
            if [ -n "$cors_origins" ] && [ "$cors_origins" != "https://localhost:8443" ]; then
                reasons+=("CORS_ALLOWED_ORIGINS is '$cors_origins' (non-dev origin detected)")
            fi
            if [ -n "$opaque_id" ] && [ "$opaque_id" != "localhost" ]; then
                reasons+=("OPAQUE_SERVER_ID is '$opaque_id' (non-dev server identity detected)")
            fi
            if [ "$dev_api" != "true" ]; then
                reasons+=("ADMIN_DEV_TEST_API_ENABLED is '${dev_api:-<unset>}' (real local/test/prod deployment)")
            fi
            if [ "$force_bootstrap" = "true" ]; then
                reasons+=("ARKFILE_FORCE_ADMIN_BOOTSTRAP=true (constructive local/VPS deployment)")
            fi
            if [ "$admin_users" != "arkfile-dev-admin" ]; then
                reasons+=("ADMIN_USERNAMES is '${admin_users:-<unset>}' (expected 'arkfile-dev-admin')")
            fi
            if [ "$rqlite_user" != "dev-user" ]; then
                reasons+=("RQLITE_USERNAME is '${rqlite_user:-<unset>}' (expected 'dev-user'; local-deploy uses 'local-user')")
            fi
            if [ -n "$storage_endpoint" ] && [ "$storage_endpoint" != "http://localhost:9332" ]; then
                reasons+=("STORAGE_1_ENDPOINT is '$storage_endpoint' (non-dev storage backend)")
            fi
            if [ -n "$storage_bucket" ] && [ "$storage_bucket" != "arkfile-dev" ]; then
                reasons+=("STORAGE_1_BUCKET is '$storage_bucket' (non-dev storage bucket)")
            fi
        fi
    fi

    if [ "${#reasons[@]}" -gt 0 ]; then
        printf '\n%s\n' "$DIVIDER" >&2
        printf '[X] REFUSING TO RUN fdre2e.sh: Non-development deployment detected!\n' >&2
        printf '%s\n' "$DIVIDER" >&2
        local reason
        for reason in "${reasons[@]}"; do
            printf '  - %s\n' "$reason" >&2
        done
        printf '\nThis script wipes /opt/arkfile data via dev-reset.sh and may ONLY run\n' >&2
        printf 'on a dedicated local development machine (or an uninitialized host).\n' >&2
        printf 'No changes were made.\n' >&2
        exit 1
    fi
}

# Run a command as the invoking developer user with Go and Bun on PATH.
run_as_developer() {
    local dev_path="/usr/local/go/bin:${PATH}"
    if [ -n "$DEV_HOME" ] && [ -d "$DEV_HOME/.bun/bin" ]; then
        dev_path="${DEV_HOME}/.bun/bin:${dev_path}"
    fi
    if [ -n "$DEV_HOME" ] && [ -d "$DEV_HOME/go/bin" ]; then
        dev_path="${DEV_HOME}/go/bin:${dev_path}"
    fi

    local -a forwarded=("PATH=${dev_path}")
    local name
    for name in SERVER_URL ADMIN_USERNAME ADMIN_PASSWORD TEST_USERNAME TEST_PASSWORD SUBSCRIPTION_BRIDGE_REPO; do
        if [ -n "${!name:-}" ]; then
            forwarded+=("${name}=${!name}")
        fi
    done
    sudo -u "$DEV_USER" -H env "${forwarded[@]}" bash -c 'cd "$1" && shift && "$@"' _ "$REPO_ROOT" "$@"
}

run_section() {
    local title="$1"
    shift

    sleep 2
    SECTIONS_RUN=$((SECTIONS_RUN + 1))

    printf '\n%s\n' "$DIVIDER"
    printf '[START] Section %d: %s\n' "$SECTIONS_RUN" "$title"
    printf '%s\n' "$DIVIDER"

    local status=0
    if "$@"; then
        SECTIONS_PASSED=$((SECTIONS_PASSED + 1))
        printf '%s\n' "$DIVIDER"
        printf '[OK] PASS -- Section %d: %s\n' "$SECTIONS_RUN" "$title"
        printf '%s\n' "$DIVIDER"
    else
        status=$?
        printf '%s\n' "$DIVIDER" >&2
        printf '[X] FAIL (exit %d) -- Section %d: %s\n' "$status" "$SECTIONS_RUN" "$title" >&2
        printf '%s\n' "$DIVIDER" >&2
        printf '\n[X] fdre2e.sh aborted after failure in: %s (%d/%d sections passed)\n' \
            "$title" "$SECTIONS_PASSED" "$SECTIONS_RUN" >&2
        exit "$status"
    fi
}

step_subscription_bridge_tests() {
    if [ ! -d "$SUBSCRIPTION_BRIDGE_REPO" ]; then
        printf '[X] SubscriptionBridge repository not found at %s\n' "$SUBSCRIPTION_BRIDGE_REPO" >&2
        return 1
    fi
    run_as_developer bash -c 'cd "$1" && go test -race -count=1 ./... && go vet ./...' _ "$SUBSCRIPTION_BRIDGE_REPO"
}

step_arkfile_go_and_ts_tests() {
    run_as_developer bash -c '
        set -euo pipefail
        source scripts/setup/build-config.sh
        export CGO_ENABLED=1
        export CGO_CFLAGS="$(cli_fido_cgo_cflags)"
        export CGO_LDFLAGS="$(cli_fido_cgo_ldflags "$PWD")"
        export GOMAXPROCS="$(get_parallel_jobs)"
        go test ./... -count=1
        bash scripts/testing/test-typescript.sh
    '
}

step_offline_integrity() {
    run_as_developer bash scripts/testing/offline-integrity-test.sh
}

step_dev_reset() {
    echo "NUKE" | bash scripts/dev-reset.sh
}

step_e2e_cli() {
    run_as_developer bash scripts/testing/e2e-test.sh
}

step_online_integrity() {
    SUDO_USER="$DEV_USER" SUBSCRIPTION_BRIDGE_REPO="$SUBSCRIPTION_BRIDGE_REPO" \
        bash scripts/testing/online-integrity-test.sh
}

step_e2e_playwright() {
    run_as_developer bash scripts/testing/e2e-playwright.sh
}

step_cgo_sanitizers() {
    run_as_developer bash scripts/testing/test-cgo-sanitizers.sh --fuzz 5s
}

# Safety guard runs first, before any countdown or test execution.
guard_against_real_deployment

echo "WARNING: This script runs the full verification suite and DELETES ALL Arkfile dev data from the local system!"
echo "Initiating FULL DEV RESET & TEST SUITE in 5 seconds..."
echo "...5"
sleep 1
echo "...4"
sleep 1
echo "...3"
sleep 1
echo "...2"
sleep 1
echo "...1"
sleep 1
echo "...Go!"

run_section "SubscriptionBridge Go race & vet tests (as $DEV_USER)" step_subscription_bridge_tests
run_section "Arkfile Go unit tests & TypeScript checks (as $DEV_USER)" step_arkfile_go_and_ts_tests
run_section "Offline integrity suite (as $DEV_USER)" step_offline_integrity
run_section "Development reset -- dev-reset.sh (as root)" step_dev_reset
run_section "Primary CLI E2E suite -- e2e-test.sh (as $DEV_USER)" step_e2e_cli
run_section "Online integrity suite + real SubscriptionBridge + Kotlin live interop (as root/$DEV_USER)" step_online_integrity
run_section "Playwright browser E2E suite -- e2e-playwright.sh (as $DEV_USER)" step_e2e_playwright
run_section "CGO ASan/UBSan + OPAQUE fuzz checks (as $DEV_USER)" step_cgo_sanitizers

printf '\n%s\n' "$DIVIDER"
printf '[OK] ALL %d/%d SECTIONS PASSED!\n' "$SECTIONS_PASSED" "$SECTIONS_RUN"
printf '%s\n' "$DIVIDER"
