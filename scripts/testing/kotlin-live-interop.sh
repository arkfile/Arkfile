#!/bin/bash

# kotlin-live-interop.sh - Live Kotlin client interop against a local deployment.
#
# Run after scripts/testing/e2e-test.sh as the same regular user:
#   bash scripts/testing/kotlin-live-interop.sh
#
# Creates a dedicated user, registers and logs in through the Kotlin shared
# client, then round-trips account, custom, and multi-chunk files, encrypted
# tags, shares (in both directions), and .arkbackup bundles with arkfile-client.
# Writes only under /tmp/arkfile-kotlin-interop and exports privacy canaries to
# /tmp/arkfile-kotlin-interop/canaries.tsv for online-integrity-test.sh.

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
CLI_CUSTOM_HINT="cli-custom-hint-${RUN_ID}"
TESTS_RUN=0
TESTS_PASSED=0
USER_CLEANED=false
USER_MAY_EXIST=false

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
    if [ -x "$CLIENT" ] && [ -d "$TEST_ROOT/home" ]; then
        HOME="$TEST_ROOT/home" "$CLIENT" agent stop >/dev/null 2>&1 || true
    fi
    if [ "$USER_CLEANED" = true ] || [ "$USER_MAY_EXIST" != true ]; then
        return 0
    fi
    if [ -x "$ADMIN" ] && [ ! -f "$TEST_ROOT/home/.arkfile-admin-session.json" ]; then
        admin_login >/dev/null 2>&1 || true
    fi
    if [ -x "$ADMIN" ] && [ -f "$TEST_ROOT/home/.arkfile-admin-session.json" ]; then
        HOME="$TEST_ROOT/home" "$ADMIN" --server-url "$SERVER_URL" --tls-insecure \
            delete-user --username "$USERNAME" --confirm >/dev/null 2>&1 || true
        local admin_token
        admin_token="$(jq -r '.access_token // empty' "$TEST_ROOT/home/.arkfile-admin-session.json" 2>/dev/null)"
        if [ -n "$admin_token" ]; then
            curl -skf -X POST \
                -H "Authorization: Bearer $admin_token" \
                -H "Content-Type: application/json" \
                -d "{\"username\":\"$USERNAME\",\"confirm\":true}" \
                "$SERVER_URL/api/admin/dev-test/users/cleanup" >/dev/null 2>&1 || true
        fi
        USER_CLEANED=true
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

write_canaries() {
    local totp_secret account_name custom_name custom_hint
    totp_secret="$(jq -r '.totp_secret // empty' "$TEST_ROOT/kotlin-state.json" 2>/dev/null)"
    account_name="$(jq -r '.account_filename // empty' "$TEST_ROOT/kotlin-state.json" 2>/dev/null)"
    custom_name="$(jq -r '.custom_filename // empty' "$TEST_ROOT/kotlin-state.json" 2>/dev/null)"
    custom_hint="$(jq -r '.custom_hint // empty' "$TEST_ROOT/kotlin-state.json" 2>/dev/null)"
    {
        printf 'kotlin_account_password\t%s\n' "$ACCOUNT_PASSWORD"
        printf 'kotlin_custom_password\t%s\n' "$CUSTOM_PASSWORD"
        printf 'kotlin_share_password\t%s\n' "$SHARE_PASSWORD"
        printf 'kotlin_plaintext_account\t%s\n' "kotlin-account-payload-${USERNAME}"
        printf 'kotlin_plaintext_custom\t%s\n' "kotlin-custom-payload-${USERNAME}"
        printf 'kotlin_plaintext_multi\t%s\n' "kotlin-multi-payload-${USERNAME}"
        printf 'kotlin_filename_account\t%s\n' "$account_name"
        printf 'kotlin_filename_custom\t%s\n' "$custom_name"
        printf 'kotlin_custom_hint\t%s\n' "$custom_hint"
        printf 'kotlin_cli_custom_hint\t%s\n' "$CLI_CUSTOM_HINT"
        printf 'kotlin_totp_secret\t%s\n' "$totp_secret"
    } >"$TEST_ROOT/canaries.tsv"
    chmod 600 "$TEST_ROOT/canaries.tsv"
}

main() {
    preflight || exit 1

    if check_config_floors; then
        record "Live crypto config endpoints match repo parameter files" "PASS"
    else
        record "Live crypto config endpoints match repo parameter files" "FAIL"
        exit 1
    fi

    USER_MAY_EXIST=true
    if run_kotlin_phase setup; then
        record "Kotlin OPAQUE register, TOTP, account/custom/multi-chunk upload, tags, cancel, share, export" "PASS"
    else
        record "Kotlin OPAQUE register, TOTP, account/custom/multi-chunk upload, tags, cancel, share, export" "FAIL"
        exit 1
    fi
    write_canaries

    local account_id custom_id multi_id share_url share_id kotlin_bundle
    account_id="$(jq -r '.account_file_id' "$TEST_ROOT/kotlin-state.json")"
    custom_id="$(jq -r '.custom_file_id' "$TEST_ROOT/kotlin-state.json")"
    multi_id="$(jq -r '.multi_file_id' "$TEST_ROOT/kotlin-state.json")"
    share_url="$(jq -r '.share_url' "$TEST_ROOT/kotlin-state.json")"
    share_id="${share_url##*/}"
    kotlin_bundle="$(jq -r '.kotlin_bundle' "$TEST_ROOT/kotlin-state.json")"

    if cli_login &&
        "$CLIENT" --server-url "$SERVER_URL" --tls-insecure download \
            --file-id "$account_id" --output "$TEST_ROOT/cli/kotlin-account.bin" >/dev/null &&
        printf '%s\n' "$CUSTOM_PASSWORD" | "$CLIENT" --server-url "$SERVER_URL" --tls-insecure download \
            --file-id "$custom_id" --password-stdin --output "$TEST_ROOT/cli/kotlin-custom.bin" >/dev/null &&
        "$CLIENT" --server-url "$SERVER_URL" --tls-insecure download \
            --file-id "$multi_id" --output "$TEST_ROOT/cli/kotlin-multi.bin" >/dev/null &&
        [ "$(sha256sum "$TEST_ROOT/cli/kotlin-account.bin" | awk '{print $1}')" = "$(jq -r '.account_sha256' "$TEST_ROOT/kotlin-state.json")" ] &&
        [ "$(sha256sum "$TEST_ROOT/cli/kotlin-custom.bin" | awk '{print $1}')" = "$(jq -r '.custom_sha256' "$TEST_ROOT/kotlin-state.json")" ] &&
        [ "$(sha256sum "$TEST_ROOT/cli/kotlin-multi.bin" | awk '{print $1}')" = "$(jq -r '.multi_sha256' "$TEST_ROOT/kotlin-state.json")" ]; then
        record "arkfile-client downloads Kotlin account, custom, and 18 MiB multi-chunk files" "PASS"
    else
        record "arkfile-client downloads Kotlin account, custom, and 18 MiB multi-chunk files" "FAIL"
        exit 1
    fi

    local tagged_json
    if tagged_json="$("$CLIENT" --server-url "$SERVER_URL" --tls-insecure list-files --json --tags 'kotlin,interop,updated' 2>/dev/null)" &&
        printf '%s\n' "$tagged_json" | jq -e --arg id "$account_id" 'any(.[]; .file_id == $id and (.tags | index("updated") != null))' >/dev/null 2>&1; then
        record "arkfile-client decrypts and filters Kotlin-updated encrypted tags" "PASS"
    else
        log_error "CLI tag listing output: $tagged_json"
        record "arkfile-client decrypts and filters Kotlin-updated encrypted tags" "FAIL"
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
    printf 'cli-custom-payload-%s\n' "$USERNAME" >"$TEST_ROOT/cli/cli-custom.bin"
    local cli_upload cli_file_id cli_sha cli_bundle
    local cli_custom_upload cli_custom_file_id cli_custom_sha cli_custom_bundle
    local cli_share_out cli_share_id cli_share_url

    if ! cli_upload="$("$CLIENT" --server-url "$SERVER_URL" --tls-insecure upload \
        --file "$TEST_ROOT/cli/cli-account.bin" --password-type account --tags 'cli,from-go' 2>&1)"; then
        log_error "CLI account upload failed: $cli_upload"
        record "arkfile-client uploads account/custom files, tags, share, and bundles for Kotlin" "FAIL"
        exit 1
    fi
    cli_file_id="$(printf '%s\n' "$cli_upload" | grep -o 'file_id=[^ )]*' | head -n1 | cut -d= -f2)"
    cli_sha="$(sha256sum "$TEST_ROOT/cli/cli-account.bin" | awk '{print $1}')"

    if ! cli_custom_upload="$(printf '%s\n' "$CUSTOM_PASSWORD" | "$CLIENT" --server-url "$SERVER_URL" --tls-insecure upload \
        --password-stdin --file "$TEST_ROOT/cli/cli-custom.bin" --password-type custom --hint "$CLI_CUSTOM_HINT" 2>&1)"; then
        log_error "CLI custom upload failed: $cli_custom_upload"
        record "arkfile-client uploads account/custom files, tags, share, and bundles for Kotlin" "FAIL"
        exit 1
    fi
    cli_custom_file_id="$(printf '%s\n' "$cli_custom_upload" | grep -o 'file_id=[^ )]*' | head -n1 | cut -d= -f2)"
    cli_custom_sha="$(sha256sum "$TEST_ROOT/cli/cli-custom.bin" | awk '{print $1}')"

    if ! cli_share_out="$(printf '%s\n' "$SHARE_PASSWORD" | "$CLIENT" --server-url "$SERVER_URL" --tls-insecure \
        share create --password-stdin --file-id "$cli_file_id" --expires 0 2>&1)"; then
        log_error "CLI share create failed: $cli_share_out"
        record "arkfile-client uploads account/custom files, tags, share, and bundles for Kotlin" "FAIL"
        exit 1
    fi
    cli_share_id="$(printf '%s\n' "$cli_share_out" | awk '/Share ID:/ {print $3; exit}')"
    cli_share_url="${SERVER_URL}/shared/${cli_share_id}"

    if [ -z "$cli_file_id" ] || [ -z "$cli_custom_file_id" ] || [ -z "$cli_share_id" ]; then
        record "arkfile-client uploads account/custom files, tags, share, and bundles for Kotlin" "FAIL"
        exit 1
    fi
    if ! "$CLIENT" --server-url "$SERVER_URL" --tls-insecure export \
        --file-id "$cli_file_id" --output "$TEST_ROOT/cli/cli-account.bin.arkbackup" >/dev/null ||
        ! "$CLIENT" --server-url "$SERVER_URL" --tls-insecure export \
        --file-id "$cli_custom_file_id" --output "$TEST_ROOT/cli/cli-custom.bin.arkbackup" >/dev/null; then
        record "arkfile-client uploads account/custom files, tags, share, and bundles for Kotlin" "FAIL"
        exit 1
    fi
    cli_bundle="$TEST_ROOT/cli/cli-account.bin.arkbackup"
    cli_custom_bundle="$TEST_ROOT/cli/cli-custom.bin.arkbackup"
    jq -n \
        --arg id "$cli_file_id" \
        --arg sha "$cli_sha" \
        --arg bundle "$cli_bundle" \
        --arg cid "$cli_custom_file_id" \
        --arg csha "$cli_custom_sha" \
        --arg chint "$CLI_CUSTOM_HINT" \
        --arg cbundle "$cli_custom_bundle" \
        --arg surl "$cli_share_url" \
        '{cli_file_id:$id, cli_sha256:$sha, cli_bundle:$bundle, cli_custom_file_id:$cid, cli_custom_sha256:$csha, cli_custom_hint:$chint, cli_custom_bundle:$cbundle, cli_share_url:$surl}' \
        >"$TEST_ROOT/cli-state.json"
    record "arkfile-client uploads account/custom files, tags, share, and bundles for Kotlin" "PASS"

    wait_for_fresh_totp_window
    if run_kotlin_phase download-cli; then
        record "Kotlin receives CLI share, reads CLI tags/hint, downloads account/custom files, and decrypts bundles" "PASS"
    else
        record "Kotlin receives CLI share, reads CLI tags/hint, downloads account/custom files, and decrypts bundles" "FAIL"
        exit 1
    fi

    if admin_login; then
        cleanup
    else
        log_error "Admin login failed during cleanup of $USERNAME"
    fi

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
