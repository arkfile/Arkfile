#!/bin/bash

# kotlin-live-interop.sh - Live Kotlin client interop against a local deployment.
#
# Run after scripts/testing/e2e-test.sh as the same regular user:
#   bash scripts/testing/kotlin-live-interop.sh
#
# Creates a dedicated user, registers and logs in through the Kotlin shared
# client, then round-trips files, shares, and .arkbackup bundles with
# arkfile-client. Also checks that the live config endpoints match the repo
# crypto parameter files. Writes only under /tmp/arkfile-kotlin-interop.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
# shellcheck source=testing-common.sh
source "$SCRIPT_DIR/testing-common.sh"
testing_refuse_root "kotlin-live-interop.sh"

SERVER_URL="${SERVER_URL:-https://localhost:8443}"
ADMIN_USERNAME="${ADMIN_USERNAME:-arkfile-dev-admin}"
ADMIN_PASSWORD="${ADMIN_PASSWORD:-DevAdmin2025!SecureInitialPassword}"
ADMIN_TOTP_SECRET="${ADMIN_TOTP_SECRET:-ARKFILEPKZBXCMJLGB5HM5D2GEVVU32D}"
CLIENT="${CLIENT:-/opt/arkfile/bin/arkfile-client}"
ADMIN="${ADMIN:-/opt/arkfile/bin/arkfile-admin}"
TEST_ROOT="/tmp/arkfile-kotlin-interop"
E2E_MFA_SECRET="/tmp/arkfile-e2e-test-data/mfa-secret"

RUN_ID="$(date -u +%Y%m%d%H%M%S)-$$"
USERNAME="kotlinlive-${RUN_ID}"
ACCOUNT_PASSWORD="KotlinLive-${RUN_ID}-Password!"
CUSTOM_PASSWORD="KotlinCustom-${RUN_ID}-Password!"
SHARE_PASSWORD="KotlinShare-${RUN_ID}-Password!"
TESTS_RUN=0
TESTS_PASSED=0

log_info() { printf '[INFO] %s\n' "$1"; }
log_ok() { printf '[OK] %s\n' "$1"; }
log_error() { printf '[X] %s\n' "$1" >&2; }

record() {
    local name="$1"
    local status="$2"
    TESTS_RUN=$((TESTS_RUN + 1))
    if [ "$status" = "PASS" ]; then
        TESTS_PASSED=$((TESTS_PASSED + 1))
        log_ok "$name"
    else
        log_error "$name"
    fi
}

cleanup() {
    if [ -x "$ADMIN" ] && [ -f "$TEST_ROOT/home/.arkfile-admin-session.json" ]; then
        HOME="$TEST_ROOT/home" "$ADMIN" --server-url "$SERVER_URL" --tls-insecure \
            delete-user --username "$USERNAME" --confirm >/dev/null 2>&1 || true
    fi
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

require_file() {
    if [ ! -f "$1" ]; then
        log_error "Required file not found: $1"
        return 1
    fi
}

preflight() {
    require_file "$CLIENT" || return 1
    require_file "$ADMIN" || return 1
    require_file "$PROJECT_ROOT/clients/kotlin/gradlew" || return 1
    require_file "$E2E_MFA_SECRET" || return 1
    command -v curl >/dev/null 2>&1 || { log_error "curl is required"; return 1; }
    command -v jq >/dev/null 2>&1 || { log_error "jq is required"; return 1; }
    command -v sha256sum >/dev/null 2>&1 || { log_error "sha256sum is required"; return 1; }
    if [ -x /tmp/arkfile-kotlin-build/jdk-21/bin/java ]; then
        export JAVA_HOME="/tmp/arkfile-kotlin-build/jdk-21"
        export PATH="$JAVA_HOME/bin:${PATH}"
    elif ! java -version 2>&1 | grep -Eq 'version "21'; then
        log_error "JDK 21 is required"
        return 1
    fi
    if ! curl -skf "$SERVER_URL/readyz" | jq -e '.status == "ready"' >/dev/null 2>&1; then
        log_error "Live Arkfile development deployment is not healthy at $SERVER_URL"
        return 1
    fi
    rm -rf "$TEST_ROOT"
    install -d -m 700 "$TEST_ROOT" "$TEST_ROOT/home" "$TEST_ROOT/cli"
    export HOME="$TEST_ROOT/home"
    log_ok "Kotlin live interop preflight passed"
}

wait_for_fresh_totp_window() {
    local remaining
    remaining=$((31 - $(date +%s) % 30))
    log_info "Waiting ${remaining}s for a fresh TOTP window"
    sleep "$remaining"
}

admin_login() {
    wait_for_fresh_totp_window
    local totp_code
    totp_code="$("$CLIENT" generate-totp --secret "$ADMIN_TOTP_SECRET" 2>/dev/null)"
    printf '%s\n' "$ADMIN_PASSWORD" | "$ADMIN" \
        --server-url "$SERVER_URL" \
        --tls-insecure \
        --username "$ADMIN_USERNAME" \
        login \
        --password-stdin \
        --totp-code "$totp_code" \
        --save-session >/dev/null
}

check_config_floors() {
    local path file
    for pair in \
        "/api/config/argon2 crypto/argon2id-params.json" \
        "/api/config/password-requirements crypto/password-requirements.json" \
        "/api/config/chunking crypto/chunking-params.json" \
        "/api/config/file-tags crypto/file-tags-params.json"; do
        path="${pair%% *}"
        file="${pair##* }"
        if ! curl -skf "$SERVER_URL$path" | jq -S . >"$TEST_ROOT/live-$(basename "$file")"; then
            log_error "Could not fetch $path"
            return 1
        fi
        if ! jq -S . "$PROJECT_ROOT/$file" >"$TEST_ROOT/repo-$(basename "$file")"; then
            log_error "Could not read $file"
            return 1
        fi
        if ! cmp -s "$TEST_ROOT/live-$(basename "$file")" "$TEST_ROOT/repo-$(basename "$file")"; then
            log_error "Live $path does not match $file"
            return 1
        fi
    done
}

run_kotlin_phase() {
    local phase="$1"
    (
        cd "$PROJECT_ROOT/clients/kotlin" || exit 1
        ARKFILE_LIVE_PHASE="$phase" \
            ARKFILE_LIVE_DIR="$TEST_ROOT" \
            ARKFILE_LIVE_SERVER="$SERVER_URL" \
            ARKFILE_LIVE_USERNAME="$USERNAME" \
            ARKFILE_LIVE_PASSWORD="$ACCOUNT_PASSWORD" \
            ARKFILE_LIVE_CUSTOM_PASSWORD="$CUSTOM_PASSWORD" \
            ARKFILE_LIVE_SHARE_PASSWORD="$SHARE_PASSWORD" \
            ./gradlew :shared:jvmTest --tests net.arkfile.app.LiveInteropTest
    )
}

cli_login() {
    wait_for_fresh_totp_window
    local secret totp_code
    secret="$(tr -d '\n' <"$TEST_ROOT/totp-secret")"
    totp_code="$("$CLIENT" generate-totp --secret "$secret" 2>/dev/null)"
    printf '%s\n' "$ACCOUNT_PASSWORD" | "$CLIENT" \
        --server-url "$SERVER_URL" \
        --tls-insecure \
        --username "$USERNAME" \
        login \
        --password-stdin \
        --totp-code "$totp_code" \
        --save-session \
        --cache-key >/dev/null
}

main() {
    preflight || exit 1

    if check_config_floors; then
        record "Live crypto config endpoints match repo parameter files" "PASS"
    else
        record "Live crypto config endpoints match repo parameter files" "FAIL"
        exit 1
    fi

    if run_kotlin_phase setup; then
        record "Kotlin OPAQUE register, TOTP setup, upload, share, and export" "PASS"
    else
        record "Kotlin OPAQUE register, TOTP setup, upload, share, and export" "FAIL"
        exit 1
    fi

    local account_id custom_id share_url share_id kotlin_bundle
    account_id="$(jq -r '.account_file_id' "$TEST_ROOT/kotlin-state.json")"
    custom_id="$(jq -r '.custom_file_id' "$TEST_ROOT/kotlin-state.json")"
    share_url="$(jq -r '.share_url' "$TEST_ROOT/kotlin-state.json")"
    share_id="${share_url##*/}"
    kotlin_bundle="$(jq -r '.kotlin_bundle' "$TEST_ROOT/kotlin-state.json")"

    if cli_login &&
        "$CLIENT" --server-url "$SERVER_URL" --tls-insecure download \
            --file-id "$account_id" --output "$TEST_ROOT/cli/kotlin-account.bin" >/dev/null &&
        printf '%s\n' "$CUSTOM_PASSWORD" | "$CLIENT" --server-url "$SERVER_URL" --tls-insecure download \
            --file-id "$custom_id" --password-stdin --output "$TEST_ROOT/cli/kotlin-custom.bin" >/dev/null &&
        [ "$(sha256sum "$TEST_ROOT/cli/kotlin-account.bin" | awk '{print $1}')" = "$(jq -r '.account_sha256' "$TEST_ROOT/kotlin-state.json")" ] &&
        [ "$(sha256sum "$TEST_ROOT/cli/kotlin-custom.bin" | awk '{print $1}')" = "$(jq -r '.custom_sha256' "$TEST_ROOT/kotlin-state.json")" ]; then
        record "arkfile-client downloads Kotlin account and custom files" "PASS"
    else
        record "arkfile-client downloads Kotlin account and custom files" "FAIL"
        exit 1
    fi

    if printf '%s\n' "$SHARE_PASSWORD" | "$CLIENT" --server-url "$SERVER_URL" --tls-insecure \
        share download --password-stdin --share-id "$share_id" --output "$TEST_ROOT/cli/kotlin-share.bin" >/dev/null &&
        [ "$(sha256sum "$TEST_ROOT/cli/kotlin-share.bin" | awk '{print $1}')" = "$(jq -r '.account_sha256' "$TEST_ROOT/kotlin-state.json")" ]; then
        record "arkfile-client opens a Kotlin-created share" "PASS"
    else
        record "arkfile-client opens a Kotlin-created share" "FAIL"
        exit 1
    fi

    if printf '%s\n' "$ACCOUNT_PASSWORD" | "$CLIENT" decrypt-blob \
        --bundle "$kotlin_bundle" \
        --password-stdin \
        --output "$TEST_ROOT/cli/kotlin-bundle.bin" >/dev/null &&
        [ "$(sha256sum "$TEST_ROOT/cli/kotlin-bundle.bin" | awk '{print $1}')" = "$(jq -r '.account_sha256' "$TEST_ROOT/kotlin-state.json")" ]; then
        record "arkfile-client decrypts a Kotlin .arkbackup" "PASS"
    else
        record "arkfile-client decrypts a Kotlin .arkbackup" "FAIL"
        exit 1
    fi

    printf 'cli-account-payload-%s\n' "$USERNAME" >"$TEST_ROOT/cli/cli-account.bin"
    local cli_upload cli_file_id cli_sha cli_bundle
    if ! cli_upload="$("$CLIENT" --server-url "$SERVER_URL" --tls-insecure upload \
        --file "$TEST_ROOT/cli/cli-account.bin" --password-type account 2>&1)"; then
        log_error "CLI upload failed: $cli_upload"
        record "arkfile-client uploads a file for Kotlin download" "FAIL"
        exit 1
    fi
    cli_file_id="$(printf '%s\n' "$cli_upload" | grep -o 'file_id=[^ )]*' | head -n1 | cut -d= -f2)"
    cli_sha="$(sha256sum "$TEST_ROOT/cli/cli-account.bin" | awk '{print $1}')"
    if [ -z "$cli_file_id" ]; then
        record "arkfile-client uploads a file for Kotlin download" "FAIL"
        exit 1
    fi
    if ! "$CLIENT" --server-url "$SERVER_URL" --tls-insecure export \
        --file-id "$cli_file_id" --output "$TEST_ROOT/cli/cli-account.bin.arkbackup" >/dev/null; then
        record "arkfile-client exports a bundle for Kotlin decrypt" "FAIL"
        exit 1
    fi
    cli_bundle="$TEST_ROOT/cli/cli-account.bin.arkbackup"
    jq -n --arg id "$cli_file_id" --arg sha "$cli_sha" --arg bundle "$cli_bundle" \
        '{cli_file_id:$id, cli_sha256:$sha, cli_bundle:$bundle}' >"$TEST_ROOT/cli-state.json"
    record "arkfile-client uploads a file for Kotlin download" "PASS"

    wait_for_fresh_totp_window
    if run_kotlin_phase download-cli; then
        record "Kotlin downloads the CLI file and decrypts the CLI bundle" "PASS"
    else
        record "Kotlin downloads the CLI file and decrypts the CLI bundle" "FAIL"
        exit 1
    fi

    admin_login || true
    cleanup

    printf '\n[STATS] Kotlin live interop results\n'
    printf 'Tests run:    %d\n' "$TESTS_RUN"
    printf 'Tests passed: %d\n' "$TESTS_PASSED"
    if [ "$TESTS_RUN" -eq "$TESTS_PASSED" ]; then
        log_ok "All Kotlin live interop checks passed"
        exit 0
    fi
    exit 1
}

main "$@"
