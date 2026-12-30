#!/bin/bash

# Run after scripts/testing/e2e-test.sh:
# sudo bash scripts/testing/online-integrity-test.sh

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
SERVER_URL="${SERVER_URL:-https://localhost:8443}"
ADMIN_USERNAME="${ADMIN_USERNAME:-arkfile-dev-admin}"
ADMIN_PASSWORD="${ADMIN_PASSWORD:-DevAdmin2025!SecureInitialPassword}"
ADMIN_TOTP_SECRET="${ADMIN_TOTP_SECRET:-ARKFILEPKZBXCMJLGB5HM5D2GEVVU32D}"
CLIENT="/opt/arkfile/bin/arkfile-client"
ADMIN="/opt/arkfile/bin/arkfile-admin"
TEST_ROOT="/tmp/arkfile-integrity-test-data"
STORAGE_ROOT="/opt/arkfile/var/lib/seaweedfs/data"
APP_LOG_ROOT="/opt/arkfile/logs"
SECRETS_FILE="/opt/arkfile/etc/secrets.env"
E2E_USERNAME="arkfile-dev-test-user"
E2E_MFA_SECRET="/tmp/arkfile-e2e-test-data/mfa-secret"
MAX_RSS_KB="${ARKFILE_CLI_MAX_RSS_KB:-262144}"
MAX_RSS_GROWTH_KB="${ARKFILE_CLI_MAX_RSS_GROWTH_KB:-98304}"
SKIP_RESOURCES="${ARKFILE_INTEGRITY_SKIP_RESOURCES:-false}"
SKIP_RACES="${ARKFILE_INTEGRITY_SKIP_RACES:-false}"
SKIP_KOTLIN="${ARKFILE_INTEGRITY_SKIP_KOTLIN:-false}"
SUBSCRIPTION_BRIDGE_REPO="${SUBSCRIPTION_BRIDGE_REPO:-$PROJECT_ROOT/../SubscriptionBridge}"

RUN_ID="$(date -u +%Y%m%d%H%M%S)-$$"
INTEGRITY_USERNAME="integrity-${RUN_ID}"
ACCOUNT_PASSWORD="IntegrityAccount-${RUN_ID}-Password!"
CUSTOM_PASSWORD="IntegrityCustom-${RUN_ID}-Password!"
SHARE_PASSWORD="IntegrityShare-${RUN_ID}-Password!"
PLAINTEXT_FRAGMENT="arkfile-plaintext-fragment-${RUN_ID}"
FILENAME_MARKER="integrity-filename-${RUN_ID}.bin"
CUSTOM_FILENAME_MARKER="integrity-custom-${RUN_ID}.bin"
PASSWORD_HINT="integrity-hint-${RUN_ID}"
ACCOUNT_FILE_ID=""
CUSTOM_FILE_ID=""
RESOURCE_FILE_ID=""
ADMIN_READY=false
USER_CREATED=false
TESTS_RUN=0
TESTS_PASSED=0
CANARY_FILE=""
TEST_ROOT_READY=false
MOCK_BRIDGE_PID=""
PROTOCOL_CHECK=""

log_info() {
    printf '[INFO] %s\n' "$1"
}

log_ok() {
    printf '[OK] %s\n' "$1"
}

log_error() {
    printf '[X] %s\n' "$1" >&2
}

stop_agent() {
    if [ "$TEST_ROOT_READY" != true ]; then
        return
    fi
    HOME="$TEST_ROOT/home" "$CLIENT" agent stop >/dev/null 2>&1 || true
}

cleanup_user() {
    if [ "$ADMIN_READY" != true ] || [ "$USER_CREATED" != true ]; then
        return 0
    fi
    local failed=0
    local delete_output
    if ! delete_output="$(HOME="$TEST_ROOT/home" "$ADMIN" \
        --server-url "$SERVER_URL" \
        --tls-insecure \
        delete-user --username "$INTEGRITY_USERNAME" --confirm 2>&1)"; then
        # After an early failure the admin login may have ended; sign in once more.
        if printf '%s\n' "$delete_output" | grep -q "admin session ended" && HOME="$TEST_ROOT/home" admin_login; then
            HOME="$TEST_ROOT/home" "$ADMIN" \
                --server-url "$SERVER_URL" \
                --tls-insecure \
                delete-user --username "$INTEGRITY_USERNAME" --confirm >/dev/null 2>&1 || failed=1
        else
            failed=1
        fi
        if [ "$failed" -ne 0 ]; then
            log_error "Could not remove dedicated integrity user $INTEGRITY_USERNAME"
        fi
    fi

    local admin_token
    admin_token="$(jq -r '.access_token // empty' "$TEST_ROOT/home/.arkfile-admin-session.json" 2>/dev/null)"
    if [ -n "$admin_token" ]; then
        curl -skf -X POST \
            -H "Authorization: Bearer $admin_token" \
            -H "Content-Type: application/json" \
            -d "{\"username\":\"$INTEGRITY_USERNAME\",\"confirm\":true}" \
            "$SERVER_URL/api/admin/dev-test/users/cleanup" >/dev/null 2>&1 || {
            log_error "Could not hard-delete dedicated integrity user through the development cleanup API"
            failed=1
        }
    else
        log_error "Admin session token unavailable for development cleanup API"
        failed=1
    fi
    if [ "$failed" -eq 0 ]; then
        USER_CREATED=false
    fi
    return "$failed"
}

stop_mock_subscription_bridge() {
    if [ -n "$MOCK_BRIDGE_PID" ] && kill -0 "$MOCK_BRIDGE_PID" 2>/dev/null; then
        kill "$MOCK_BRIDGE_PID" 2>/dev/null || true
        wait "$MOCK_BRIDGE_PID" 2>/dev/null || true
    fi
    MOCK_BRIDGE_PID=""
}

cleanup() {
    stop_agent
    stop_mock_subscription_bridge
    cleanup_user
    if [ "$TEST_ROOT_READY" = true ]; then
        rm -rf "$TEST_ROOT"
    fi
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

require_command() {
    if ! command -v "$1" >/dev/null 2>&1; then
        log_error "Required command not found: $1"
        return 1
    fi
}

require_file() {
    if [ ! -f "$1" ]; then
        log_error "Required file not found: $1"
        return 1
    fi
}

preflight() {
    require_command curl || return 1
    require_command jq || return 1
    require_command grep || return 1
    require_command flock || return 1
    require_command sha256sum || return 1
    require_command timeout || return 1
    require_command /usr/bin/time || return 1
    require_command date || return 1
    require_file "$CLIENT" || return 1
    require_file "$ADMIN" || return 1
    require_file "$PROJECT_ROOT/scripts/testing/subscription-bridge-mock.go" || return 1
    require_file "$PROJECT_ROOT/scripts/testing/subscription-protocol-check.go" || return 1

    if [ "$(id -u)" -ne 0 ]; then
        log_error "Online integrity must run as root."
        log_error "Run: sudo bash scripts/testing/online-integrity-test.sh"
        return 1
    fi
    if ! test -f "$SECRETS_FILE"; then
        log_error "Required deployment configuration not found: $SECRETS_FILE"
        return 1
    fi

    exec 9>/tmp/arkfile-integrity-test.lock
    if ! flock -n 9; then
        log_error "Another online integrity run holds /tmp/arkfile-integrity-test.lock"
        return 1
    fi

    if ! curl -skf "$SERVER_URL/readyz" | jq -e '.status == "ready"' >/dev/null 2>&1; then
        log_error "Live Arkfile development deployment is not healthy at $SERVER_URL"
        log_error "Run the appropriate development reset manually before this script."
        return 1
    fi

    local dev_api_enabled
    dev_api_enabled="$(awk -F= '$1 == "ADMIN_DEV_TEST_API_ENABLED" {print $2}' "$SECRETS_FILE" | tr -d '\r')"
    if [ "$dev_api_enabled" != "true" ]; then
        log_error "ADMIN_DEV_TEST_API_ENABLED=true is required"
        return 1
    fi

    rm -rf "$TEST_ROOT"
    install -d -m 700 "$TEST_ROOT" "$TEST_ROOT/home" "$TEST_ROOT/baseline" "$TEST_ROOT/post" "$TEST_ROOT/delta" "$TEST_ROOT/files"
    TEST_ROOT_READY=true
    export HOME="$TEST_ROOT/home"
    export XDG_RUNTIME_DIR="$TEST_ROOT/runtime"
    install -d -m 700 "$XDG_RUNTIME_DIR"

    CANARY_FILE="$TEST_ROOT/canaries.tsv"
    {
        printf 'account_password\t%s\n' "$ACCOUNT_PASSWORD"
        printf 'custom_password\t%s\n' "$CUSTOM_PASSWORD"
        printf 'share_password\t%s\n' "$SHARE_PASSWORD"
        printf 'plaintext_filename\t%s\n' "$FILENAME_MARKER"
        printf 'custom_plaintext_filename\t%s\n' "$CUSTOM_FILENAME_MARKER"
        printf 'plaintext_fragment\t%s\n' "$PLAINTEXT_FRAGMENT"
        printf 'password_hint\t%s\n' "$PASSWORD_HINT"
    } >"$CANARY_FILE"
    chmod 600 "$CANARY_FILE"

    log_ok "Online integrity preflight passed"
}

wait_for_fresh_totp_window() {
    local remaining
    remaining=$((31 - $(date +%s) % 30))
    log_info "Waiting ${remaining}s for a fresh admin TOTP window"
    sleep "$remaining"
}

admin_login() {
    wait_for_fresh_totp_window
    local totp_code output
    totp_code="$("$CLIENT" generate-totp --secret "$ADMIN_TOTP_SECRET" 2>/dev/null)"
    if [ -z "$totp_code" ]; then
        log_error "Could not generate admin TOTP code"
        return 1
    fi
    if ! output="$(printf '%s\n' "$ADMIN_PASSWORD" | "$ADMIN" \
        --server-url "$SERVER_URL" \
        --tls-insecure \
        --username "$ADMIN_USERNAME" \
        login \
        --password-stdin \
        --totp-code "$totp_code" \
        --save-session 2>&1)"; then
        log_error "Admin login failed"
        printf '%s\n' "$output" >&2
        return 1
    fi
    ADMIN_READY=true
    log_ok "Dedicated admin session established"
}

capture_preserved_e2e_state() {
    if [ ! -s "$E2E_MFA_SECRET" ]; then
        log_error "Required post-E2E MFA state is missing: $E2E_MFA_SECRET"
        return 1
    fi
    sha256sum "$E2E_MFA_SECRET" | awk '{print $1}' >"$TEST_ROOT/baseline/e2e-mfa.sha256"

    if ! "$ADMIN" --server-url "$SERVER_URL" --tls-insecure \
        user-status --username "$E2E_USERNAME" >"$TEST_ROOT/baseline/e2e-user-status.txt"; then
        log_error "Could not read the E2E user state"
        return 1
    fi
    if ! grep -Eq '^Exists:[[:space:]]+Yes$' "$TEST_ROOT/baseline/e2e-user-status.txt" ||
        ! grep -Eq '^Approved:[[:space:]]+Yes$' "$TEST_ROOT/baseline/e2e-user-status.txt"; then
        log_error "The required approved E2E user state is not present"
        return 1
    fi

    if ! "$ADMIN" --server-url "$SERVER_URL" --tls-insecure \
        get-approval-policy --json >"$TEST_ROOT/baseline/approval-policy.json"; then
        log_error "Could not read the post-E2E approval policy"
        return 1
    fi
    if ! jq -e '.require_approval == false' "$TEST_ROOT/baseline/approval-policy.json" >/dev/null; then
        log_error "Online integrity requires the post-E2E auto-approval state"
        return 1
    fi
    log_ok "Captured E2E and Playwright preservation state"
}

verify_preserved_e2e_state() {
    local current_mfa_hash
    if [ ! -s "$E2E_MFA_SECRET" ]; then
        log_error "E2E MFA state was removed during online integrity"
        return 1
    fi
    current_mfa_hash="$(sha256sum "$E2E_MFA_SECRET" | awk '{print $1}')"
    if [ "$current_mfa_hash" != "$(<"$TEST_ROOT/baseline/e2e-mfa.sha256")" ]; then
        log_error "E2E MFA state changed during online integrity"
        return 1
    fi

    if ! "$ADMIN" --server-url "$SERVER_URL" --tls-insecure \
        user-status --username "$E2E_USERNAME" >"$TEST_ROOT/post/e2e-user-status.txt"; then
        log_error "Could not re-read the E2E user state"
        return 1
    fi
    if ! grep -Eq '^Exists:[[:space:]]+Yes$' "$TEST_ROOT/post/e2e-user-status.txt" ||
        ! grep -Eq '^Approved:[[:space:]]+Yes$' "$TEST_ROOT/post/e2e-user-status.txt"; then
        log_error "E2E user approval state changed during online integrity"
        return 1
    fi

    if ! "$ADMIN" --server-url "$SERVER_URL" --tls-insecure \
        get-approval-policy --json >"$TEST_ROOT/post/approval-policy.json"; then
        log_error "Could not re-read the approval policy"
        return 1
    fi
    if ! jq -e '.require_approval == false' "$TEST_ROOT/post/approval-policy.json" >/dev/null; then
        log_error "Auto-approval state changed during online integrity"
        return 1
    fi
    log_ok "E2E and Playwright state remained intact"
}

snapshot_tree() {
    local root="$1"
    local output="$2"
    if ! test -d "$root"; then
        : >"$output"
        return
    fi
    find "$root" -type f -printf '%p\t%s\t%T@\n' 2>/dev/null | sort >"$output"
}

snapshot_arkfile_temp() {
    local output="$1"
    local root
    {
        for root in /tmp/systemd-private-*-arkfile.service-*/tmp /var/tmp/systemd-private-*-arkfile.service-*/tmp; do
            test -d "$root" || continue
            find "$root" -type f -printf '%p\t%s\t%T@\n' 2>/dev/null
        done
    } | sort >"$output"
}

capture_database() {
    local output="$1"
    local username password address
    username="$(awk -F= '$1 == "RQLITE_USERNAME" {print substr($0, index($0, "=") + 1)}' "$SECRETS_FILE")"
    password="$(awk -F= '$1 == "RQLITE_PASSWORD" {print substr($0, index($0, "=") + 1)}' "$SECRETS_FILE")"
    address="$(awk -F= '$1 == "RQLITE_ADDRESS" {print substr($0, index($0, "=") + 1)}' "$SECRETS_FILE")"
    if [ -z "$username" ] || [ -z "$password" ] || [ -z "$address" ]; then
        log_error "Could not load rqlite inspection configuration"
        return 1
    fi

    local config="$TEST_ROOT/rqlite-curl.conf"
    {
        printf 'silent\n'
        printf 'show-error\n'
        printf 'fail\n'
        printf 'user = "%s:%s"\n' "$username" "$password"
        printf 'url = "%s/db/backup?fmt=sql"\n' "$address"
    } >"$config"
    chmod 600 "$config"
    curl --config "$config" >"$output" || return 1
    if ! grep -Eq 'CREATE TABLE|BEGIN TRANSACTION|PRAGMA' "$output"; then
        log_error "rqlite backup did not return a SQL snapshot"
        return 1
    fi
}

capture_journal_cursor() {
    journalctl -u arkfile -n 1 --show-cursor --no-pager 2>/dev/null |
        awk '/^-- cursor: / {sub("^-- cursor: ", ""); print; exit}'
}

capture_baseline() {
    capture_database "$TEST_ROOT/baseline/database.sql" || return 1
    capture_journal_cursor >"$TEST_ROOT/baseline/journal.cursor"
    if [ ! -s "$TEST_ROOT/baseline/journal.cursor" ]; then
        log_error "Could not capture arkfile journal cursor"
        return 1
    fi
    snapshot_arkfile_temp "$TEST_ROOT/baseline/tmp.tsv"
    snapshot_tree "$STORAGE_ROOT" "$TEST_ROOT/baseline/storage.tsv"
    snapshot_tree "$APP_LOG_ROOT" "$TEST_ROOT/baseline/logs.tsv"
    log_ok "Captured server-side baseline"
}

create_plaintext_fixtures() {
    local account_file="$TEST_ROOT/files/$FILENAME_MARKER"
    local custom_file="$TEST_ROOT/files/$CUSTOM_FILENAME_MARKER"

    printf '%s\n' "$PLAINTEXT_FRAGMENT" >"$account_file"
    dd if=/dev/urandom bs=1M count=1 status=none >>"$account_file"
    printf '%s\n' "${PLAINTEXT_FRAGMENT}-custom" >"$custom_file"
    dd if=/dev/urandom bs=1M count=1 status=none >>"$custom_file"
    chmod 600 "$account_file" "$custom_file"

    printf 'plaintext_digest\t%s\n' "$(sha256sum "$account_file" | awk '{print $1}')" >>"$CANARY_FILE"
    printf 'custom_plaintext_digest\t%s\n' "$(sha256sum "$custom_file" | awk '{print $1}')" >>"$CANARY_FILE"
}

register_integrity_user() {
    local output
    USER_CREATED=true
    if ! output="$(printf '%s\n%s\n' "$ACCOUNT_PASSWORD" "$ACCOUNT_PASSWORD" | "$CLIENT" \
        --server-url "$SERVER_URL" \
        --tls-insecure \
        register \
        --password-stdin \
        --username "$INTEGRITY_USERNAME" 2>&1)"; then
        log_error "Dedicated integrity user registration failed"
        printf '%s\n' "$output" >&2
        return 1
    fi
    if ! output="$("$CLIENT" --server-url "$SERVER_URL" --tls-insecure setup-mfa --mfa-method totp --show-secret 2>&1)"; then
        log_error "Integrity user TOTP setup failed"
        printf '%s\n' "$output" >&2
        return 1
    fi
    local secret code
    secret="$(printf '%s\n' "$output" | awk -F: '/TOTP_SECRET:/ {gsub(/ /, "", $2); print $2; exit}')"
    if [ -z "$secret" ]; then
        log_error "Integrity user TOTP secret was not returned"
        return 1
    fi
    printf 'totp_secret\t%s\n' "$secret" >>"$CANARY_FILE"
    printf '%s\n' "$secret" >"$TEST_ROOT/user-totp-secret"
    chmod 600 "$TEST_ROOT/user-totp-secret"
    code="$("$CLIENT" generate-totp --secret "$secret" 2>/dev/null)"
    if ! "$CLIENT" --server-url "$SERVER_URL" --tls-insecure setup-mfa --mfa-method totp --verify "$code" >/dev/null; then
        log_error "Integrity user TOTP verification failed"
        return 1
    fi

    if ! "$ADMIN" --server-url "$SERVER_URL" --tls-insecure \
        set-storage --username "$INTEGRITY_USERNAME" --limit "500MB" >/dev/null; then
        log_error "Integrity user storage allocation failed"
        return 1
    fi

    wait_for_fresh_totp_window
    local login_code
    login_code="$("$CLIENT" generate-totp --secret "$secret" 2>/dev/null)"
    if [ -z "$login_code" ]; then
        log_error "Could not generate integrity user TOTP code"
        return 1
    fi
    if ! output="$(printf '%s\n' "$ACCOUNT_PASSWORD" | "$CLIENT" \
        --server-url "$SERVER_URL" \
        --tls-insecure \
        --username "$INTEGRITY_USERNAME" \
        login \
        --password-stdin \
        --totp-code "$login_code" \
        --save-session \
        --cache-key 9>&- 2>&1)"; then
        log_error "Integrity user login failed"
        printf '%s\n' "$output" >&2
        return 1
    fi
    log_ok "Dedicated integrity user created and authenticated"
}

extract_file_id() {
    printf '%s\n' "$1" | grep -Eo 'file_id=[^ )]+' | awk -F= 'NR == 1 {print $2}'
}

run_canary_flows() {
    create_plaintext_fixtures || return 1
    register_integrity_user || return 1

    local account_file="$TEST_ROOT/files/$FILENAME_MARKER"
    local custom_file="$TEST_ROOT/files/$CUSTOM_FILENAME_MARKER"
    local output

    if ! output="$("$CLIENT" --server-url "$SERVER_URL" --tls-insecure upload \
        --file "$account_file" --password-type account 2>&1)"; then
        log_error "Account-password canary upload failed"
        printf '%s\n' "$output" >&2
        return 1
    fi
    ACCOUNT_FILE_ID="$(extract_file_id "$output")"
    if [ -z "$ACCOUNT_FILE_ID" ]; then
        log_error "Account-password canary upload did not return a file ID"
        return 1
    fi

    if ! "$CLIENT" --server-url "$SERVER_URL" --tls-insecure download \
        --file-id "$ACCOUNT_FILE_ID" --output "$TEST_ROOT/account-download.bin" >/dev/null; then
        log_error "Account-password canary download failed"
        return 1
    fi
    if ! cmp -s "$account_file" "$TEST_ROOT/account-download.bin"; then
        log_error "Account-password canary round trip changed plaintext"
        return 1
    fi

    if ! "$CLIENT" --server-url "$SERVER_URL" --tls-insecure export \
        --file-id "$ACCOUNT_FILE_ID" --output "$TEST_ROOT/account.arkbackup" >/dev/null; then
        log_error "Canary backup export failed"
        return 1
    fi
    if ! printf '%s\n' "$ACCOUNT_PASSWORD" | "$CLIENT" decrypt-blob \
        --bundle "$TEST_ROOT/account.arkbackup" \
        --password-stdin \
        --output "$TEST_ROOT/account-offline.bin" >/dev/null; then
        log_error "Canary backup offline decryption failed"
        return 1
    fi
    if ! cmp -s "$account_file" "$TEST_ROOT/account-offline.bin"; then
        log_error "Canary backup round trip changed plaintext"
        return 1
    fi

    if ! output="$(printf '%s\n' "$CUSTOM_PASSWORD" | "$CLIENT" \
        --server-url "$SERVER_URL" \
        --tls-insecure \
        upload \
        --password-stdin \
        --file "$custom_file" \
        --password-type custom \
        --hint "$PASSWORD_HINT" 2>&1)"; then
        log_error "Custom-password canary upload failed"
        printf '%s\n' "$output" >&2
        return 1
    fi
    CUSTOM_FILE_ID="$(extract_file_id "$output")"
    if [ -z "$CUSTOM_FILE_ID" ]; then
        log_error "Custom-password canary upload did not return a file ID"
        return 1
    fi
    if ! printf '%s\n' "$CUSTOM_PASSWORD" | "$CLIENT" \
        --server-url "$SERVER_URL" \
        --tls-insecure \
        download \
        --password-stdin \
        --file-id "$CUSTOM_FILE_ID" \
        --output "$TEST_ROOT/custom-download.bin" >/dev/null; then
        log_error "Custom-password canary download failed"
        return 1
    fi
    if ! cmp -s "$custom_file" "$TEST_ROOT/custom-download.bin"; then
        log_error "Custom-password canary round trip changed plaintext"
        return 1
    fi

    if ! output="$(printf '%s\n' "$SHARE_PASSWORD" | "$CLIENT" \
        --server-url "$SERVER_URL" \
        --tls-insecure \
        share create \
        --password-stdin \
        --file-id "$ACCOUNT_FILE_ID" \
        --expires 0 2>&1)"; then
        log_error "Canary share creation failed"
        printf '%s\n' "$output" >&2
        return 1
    fi
    local share_id
    share_id="$(printf '%s\n' "$output" | awk '/Share ID:/ {print $3; exit}')"
    if [ -z "$share_id" ]; then
        log_error "Canary share creation did not return a share ID"
        return 1
    fi
    if ! printf '%s\n' "$SHARE_PASSWORD" | "$CLIENT" \
        --server-url "$SERVER_URL" \
        --tls-insecure \
        share download \
        --password-stdin \
        --share-id "$share_id" \
        --output "$TEST_ROOT/share-download.bin" >/dev/null; then
        log_error "Canary share download failed"
        return 1
    fi
    if ! cmp -s "$account_file" "$TEST_ROOT/share-download.bin"; then
        log_error "Canary share round trip changed plaintext"
        return 1
    fi

    log_ok "Privacy canary flows completed"
}

measure_command_rss() {
    local label="$1"
    local command_output="$2"
    shift 2
    local time_file="$TEST_ROOT/${label}.time"

    if ! /usr/bin/time -v -o "$time_file" "$@" >"$command_output" 2>&1; then
        return 1
    fi
    awk -F: '/Maximum resident set size/ {gsub(/^[ \t]+/, "", $2); print $2; exit}' "$time_file"
}

assert_memory_bounds() {
    local measurements_file="$1"
    local maximum minimum growth
    maximum="$(awk 'NR == 1 || $2 > max {max=$2} END {print max+0}' "$measurements_file")"
    minimum="$(awk 'NR == 1 || $2 < min {min=$2} END {print min+0}' "$measurements_file")"
    growth=$((maximum - minimum))

    if [ "$maximum" -gt "$MAX_RSS_KB" ]; then
        log_error "CLI maximum RSS ${maximum} KiB exceeds ${MAX_RSS_KB} KiB ceiling"
        cat "$measurements_file" >&2
        return 1
    fi
    if [ "$growth" -gt "$MAX_RSS_GROWTH_KB" ]; then
        log_error "CLI RSS growth ${growth} KiB exceeds ${MAX_RSS_GROWTH_KB} KiB ceiling (range ${minimum}-${maximum} KiB)"
        cat "$measurements_file" >&2
        return 1
    fi
    log_info "CLI RSS range: ${minimum}-${maximum} KiB; growth ${growth} KiB"
}

run_resource_measurements() {
    local measurements="$TEST_ROOT/resource-rss.tsv"
    : >"$measurements"
    local sizes=(1048576 20971520 50000000 100000000)
    local size file output file_id upload_rss download_rss

    for size in "${sizes[@]}"; do
        if [ "$size" -gt 100000000 ]; then
            log_error "Resource payload exceeds the 100 MB approval boundary: $size"
            return 1
        fi
        file="$TEST_ROOT/files/resource-${size}.bin"
        "$CLIENT" generate-test-file --filename "$file" --size "$size" --pattern random >/dev/null || return 1

        local upload_output="$TEST_ROOT/upload-${size}.out"
        upload_rss="$(measure_command_rss "upload-${size}" "$upload_output" "$CLIENT" \
            --server-url "$SERVER_URL" \
            --tls-insecure \
            upload \
            --file "$file" \
            --password-type account)" || return 1
        output="$(<"$upload_output")"
        file_id="$(extract_file_id "$output")"
        if [ -z "$file_id" ]; then
            log_error "Resource upload did not return a file ID for $size bytes"
            return 1
        fi
        RESOURCE_FILE_ID="$file_id"
        printf 'upload-%s\t%s\n' "$size" "$upload_rss" >>"$measurements"

        download_rss="$(measure_command_rss "download-${size}" "$TEST_ROOT/download-${size}.out" "$CLIENT" \
            --server-url "$SERVER_URL" \
            --tls-insecure \
            download \
            --file-id "$file_id" \
            --output "$TEST_ROOT/resource-download-${size}.bin")" || return 1
        printf 'download-%s\t%s\n' "$size" "$download_rss" >>"$measurements"
        if ! cmp -s "$file" "$TEST_ROOT/resource-download-${size}.bin"; then
            log_error "Resource round trip failed for $size bytes"
            return 1
        fi
        rm -f "$TEST_ROOT/resource-download-${size}.bin"
    done

    assert_memory_bounds "$measurements" || return 1
    log_ok "CLI streaming memory remained within the documented ceiling and growth bound"
}

run_interruption_checks() {
    if [ -z "$RESOURCE_FILE_ID" ]; then
        log_error "Interruption checks require the resource measurement file"
        return 1
    fi

    local partial="$TEST_ROOT/interrupted-download.bin"
    if timeout -s INT 0.2s "$CLIENT" \
        --server-url "$SERVER_URL" \
        --tls-insecure \
        download \
        --file-id "$RESOURCE_FILE_ID" \
        --output "$partial" >/dev/null 2>&1; then
        log_error "Download completed before interruption could be exercised"
        return 1
    fi
    if [ -s "$partial" ]; then
        log_error "Interrupted CLI download left usable partial plaintext"
        return 1
    fi

    local upload_source="$TEST_ROOT/files/interrupted-upload.bin"
    local upload_log="$TEST_ROOT/interrupted-upload.log"
    "$CLIENT" generate-test-file --filename "$upload_source" --size 100000000 --pattern random >/dev/null || return 1
    "$CLIENT" \
        --server-url "$SERVER_URL" \
        --tls-insecure \
        --verbose \
        upload \
        --file "$upload_source" \
        --password-type account >"$upload_log" 2>&1 &
    local upload_pid=$!
    local upload_started=false
    local attempt
    for ((attempt = 1; attempt <= 100; attempt++)); do
        if grep -q 'Uploading .* chunks' "$upload_log" 2>/dev/null; then
            upload_started=true
            break
        fi
        if ! kill -0 "$upload_pid" 2>/dev/null; then
            break
        fi
        sleep 0.1
    done
    if [ "$upload_started" != true ]; then
        wait "$upload_pid" 2>/dev/null || true
        log_error "Upload did not remain active long enough to exercise SIGINT handling"
        return 1
    fi
    kill -INT "$upload_pid"
    if ! wait "$upload_pid"; then
        log_error "Upload did not finish its active file cleanly after SIGINT"
        return 1
    fi
    if ! grep -q '^\[OK\].*file_id=' "$upload_log"; then
        log_error "Upload reported success without a completed file ID after SIGINT"
        return 1
    fi
    if find "$TEST_ROOT" -type f \( -name '*.part' -o -name '*.tmp' \) -print -quit | grep -q .; then
        log_error "Interrupted CLI operation left temporary files in its isolated HOME or output tree"
        return 1
    fi
    log_ok "CLI interruption cleanup checks passed"
}

run_live_download_limit_race() {
    if [ -z "$ACCOUNT_FILE_ID" ]; then
        log_error "Live race requires the account canary file"
        return 1
    fi

    local race_password="IntegrityRace-${RUN_ID}-Password!"
    printf 'race_share_password\t%s\n' "$race_password" >>"$CANARY_FILE"
    local output share_id
    if ! output="$(printf '%s\n' "$race_password" | "$CLIENT" \
        --server-url "$SERVER_URL" \
        --tls-insecure \
        share create \
        --password-stdin \
        --file-id "$ACCOUNT_FILE_ID" \
        --expires 0 \
        --max-downloads 1 2>&1)"; then
        log_error "Could not create one-download race share"
        return 1
    fi
    share_id="$(printf '%s\n' "$output" | awk '/Share ID:/ {print $3; exit}')"
    if [ -z "$share_id" ]; then
        log_error "Race share did not return a share ID"
        return 1
    fi

    (
        printf '%s\n' "$race_password" | "$CLIENT" --server-url "$SERVER_URL" --tls-insecure \
            share download --password-stdin --share-id "$share_id" --output "$TEST_ROOT/race-a.bin"
    ) >"$TEST_ROOT/race-a.log" 2>&1 &
    local first_pid=$!
    (
        printf '%s\n' "$race_password" | "$CLIENT" --server-url "$SERVER_URL" --tls-insecure \
            share download --password-stdin --share-id "$share_id" --output "$TEST_ROOT/race-b.bin"
    ) >"$TEST_ROOT/race-b.log" 2>&1 &
    local second_pid=$!

    local successes=0
    if wait "$first_pid"; then
        successes=$((successes + 1))
    fi
    if wait "$second_pid"; then
        successes=$((successes + 1))
    fi
    if [ "$successes" -ne 1 ]; then
        log_error "One-download share race produced $successes successes; expected exactly one"
        return 1
    fi
    log_ok "Live one-download authorization race allowed exactly one download"
}

record_group() {
    local name="$1"
    shift
    TESTS_RUN=$((TESTS_RUN + 1))
    printf '\n[RUN] %s\n' "$name"
    if "$@"; then
        TESTS_PASSED=$((TESTS_PASSED + 1))
        log_ok "$name"
    else
        log_error "$name"
        return 1
    fi
}

capture_file_delta() {
    local baseline="$1"
    local post="$2"
    local output="$3"
    awk -F '\t' '
        NR == FNR {before[$1] = $2 FS $3; next}
        !($1 in before) || before[$1] != $2 FS $3 {print $1}
    ' "$baseline" "$post" >"$output"
}

capture_post_test_deltas() {
    capture_database "$TEST_ROOT/post/database.sql" || return 1
    HOME="$TEST_ROOT/home" "$ADMIN" \
        --server-url "$SERVER_URL" \
        --tls-insecure \
        security-events --json --limit 500 >"$TEST_ROOT/delta/security-events.json" || return 1
    journalctl -u arkfile \
        --after-cursor "$(<"$TEST_ROOT/baseline/journal.cursor")" \
        --no-pager -o cat >"$TEST_ROOT/delta/journal.log" 2>/dev/null || return 1

    snapshot_arkfile_temp "$TEST_ROOT/post/tmp.tsv"
    snapshot_tree "$STORAGE_ROOT" "$TEST_ROOT/post/storage.tsv"
    snapshot_tree "$APP_LOG_ROOT" "$TEST_ROOT/post/logs.tsv"
    capture_file_delta "$TEST_ROOT/baseline/tmp.tsv" "$TEST_ROOT/post/tmp.tsv" "$TEST_ROOT/delta/tmp-files.txt"
    capture_file_delta "$TEST_ROOT/baseline/storage.tsv" "$TEST_ROOT/post/storage.tsv" "$TEST_ROOT/delta/storage-files.txt"
    capture_file_delta "$TEST_ROOT/baseline/logs.tsv" "$TEST_ROOT/post/logs.tsv" "$TEST_ROOT/delta/log-files.txt"
    comm -13 \
        <(sort "$TEST_ROOT/baseline/database.sql") \
        <(sort "$TEST_ROOT/post/database.sql") >"$TEST_ROOT/delta/database.sql"
}

scan_text_surface() {
    local surface="$1"
    local file="$2"
    local class value
    while IFS=$'\t' read -r class value; do
        [ -n "$value" ] || continue
        grep -aFq -- "$value" "$file"
        local status=$?
        if [ "$status" -eq 0 ]; then
            log_error "Privacy canary found on surface '$surface': class=$class"
            return 1
        fi
        if [ "$status" -gt 1 ]; then
            log_error "Could not scan privacy surface '$surface'"
            return 1
        fi
    done <"$CANARY_FILE"
}

scan_changed_files() {
    local surface="$1"
    local list="$2"
    local path class value
    while IFS= read -r path; do
        [ -n "$path" ] || continue
        case "$path" in
            "$TEST_ROOT"/*|/tmp/arkfile-e2e-test-data/*) continue ;;
        esac
        test -f "$path" || continue
        while IFS=$'\t' read -r class value; do
            [ -n "$value" ] || continue
            grep -aFq -- "$value" "$path" 2>/dev/null
            local status=$?
            if [ "$status" -eq 0 ]; then
                log_error "Privacy canary found on surface '$surface': class=$class file=$path"
                return 1
            fi
            if [ "$status" -gt 1 ]; then
                log_error "Could not scan privacy surface '$surface': file=$path"
                return 1
            fi
        done <"$CANARY_FILE"
    done <"$list"
}

secrets_value() {
    local key="$1"
    awk -F= -v key="$key" '$1 == key {print substr($0, index($0, "=") + 1); exit}' "$SECRETS_FILE" | tr -d '\r'
}

find_go_binary() {
    if command -v go >/dev/null 2>&1; then
        command -v go
        return 0
    fi
    local path
    for path in /usr/local/go/bin/go /usr/local/bin/go /usr/bin/go; do
        if [ -x "$path" ]; then
            printf '%s\n' "$path"
            return 0
        fi
    done
    return 1
}

prepare_go_build_env() {
    mkdir -p "$TEST_ROOT/gocache" || return 1
    export GOCACHE="$TEST_ROOT/gocache"
    if [ -n "${SUDO_USER:-}" ]; then
        local sudo_home
        sudo_home="$(getent passwd "$SUDO_USER" | awk -F: '{print $6}')"
        if [ -n "$sudo_home" ] && [ -d "$sudo_home/go/pkg/mod" ]; then
            export GOMODCACHE="$sudo_home/go/pkg/mod"
        fi
    fi
}

build_go_helper() {
    local output="$1"
    local source="$2"
    local go_bin
    go_bin="$(find_go_binary)" || {
        log_error "Go is required to build $source"
        return 1
    }
    prepare_go_build_env || return 1
    (
        cd "$PROJECT_ROOT" || exit 1
        "$go_bin" build -o "$output" "$source"
    )
}

start_mock_subscription_bridge() {
    local pairing_root="$1"
    local mock_bin="$TEST_ROOT/subscription-bridge-mock"
    local mock_log="$TEST_ROOT/subscription-bridge-mock.log"
    local e2e_mock="/tmp/arkfile-e2e-test-data/subscription-bridge-mock"
    local using_real_bridge=false

    if curl -s --connect-timeout 1 http://127.0.0.1:8787/health >/dev/null 2>&1; then
        log_error "Port 8787 is already in use; stop the leftover mock bridge first"
        return 1
    fi

    if [ -d "$SUBSCRIPTION_BRIDGE_REPO/cmd/mock-bridge" ]; then
        local go_bin
        go_bin="$(find_go_binary || true)"
        if [ -n "$go_bin" ] && prepare_go_build_env && (
            cd "$SUBSCRIPTION_BRIDGE_REPO" || exit 1
            "$go_bin" build -o "$mock_bin" ./cmd/mock-bridge
        ); then
            using_real_bridge=true
            log_info "Built real SubscriptionBridge cmd/mock-bridge from $SUBSCRIPTION_BRIDGE_REPO"
        else
            log_info "Could not build real SubscriptionBridge cmd/mock-bridge; falling back to local mock"
        fi
    fi

    if [ "$using_real_bridge" != true ]; then
        if ! build_go_helper "$mock_bin" "$PROJECT_ROOT/scripts/testing/subscription-bridge-mock.go"; then
            if [ -x "$e2e_mock" ]; then
                log_info "Reusing the mock Subscription Bridge binary built by e2e-test.sh"
                cp "$e2e_mock" "$mock_bin" || return 1
            else
                log_error "Could not build mock Subscription Bridge"
                return 1
            fi
        fi
    fi
    chmod 700 "$mock_bin"

    : >"$mock_log"
    if [ "$using_real_bridge" = true ]; then
        BRIDGE_CONSUMER_PAIRING_ROOT="$pairing_root" \
            CONSUMER_WEBHOOK_URL="${SERVER_URL}/api/webhooks/subscription-bridge" \
            BRIDGE_MOCK_PLANS="plan_dev_250gb,plan_500gb" \
            BRIDGE_MOCK_INSECURE_WEBHOOK_TLS="true" \
            BRIDGE_LISTEN="127.0.0.1:8787" \
            "$mock_bin" 9>&- >>"$mock_log" 2>&1 &
    else
        SUBSCRIPTION_BRIDGE_PAIRING_ROOT="$pairing_root" \
            ARKFILE_WEBHOOK_URL="${SERVER_URL}/api/webhooks/subscription-bridge" \
            "$mock_bin" 9>&- >>"$mock_log" 2>&1 &
    fi
    MOCK_BRIDGE_PID=$!

    local attempt
    for attempt in $(seq 1 60); do
        if curl -s --connect-timeout 1 http://127.0.0.1:8787/health >/dev/null 2>&1; then
            return 0
        fi
        if ! kill -0 "$MOCK_BRIDGE_PID" 2>/dev/null; then
            log_error "Mock Subscription Bridge exited early"
            cat "$mock_log" >&2
            MOCK_BRIDGE_PID=""
            return 1
        fi
        sleep 1
    done
    log_error "Mock Subscription Bridge did not become ready"
    cat "$mock_log" >&2
    stop_mock_subscription_bridge
    return 1
}

integrity_user_token() {
    jq -r '.access_token // empty' "$HOME/.arkfile-session.json" 2>/dev/null
}

admin_subscription_json() {
    local output
    if output="$("$ADMIN" --server-url "$SERVER_URL" --tls-insecure \
        subscriptions show --user "$INTEGRITY_USERNAME" --json 2>/dev/null)"; then
        printf '%s\n' "$output"
        return 0
    fi
    admin_login || return 1
    "$ADMIN" --server-url "$SERVER_URL" --tls-insecure \
        subscriptions show --user "$INTEGRITY_USERNAME" --json
}

same_unix_second() {
    local left right
    left="$(date -u -d "$1" +%s 2>/dev/null || true)"
    right="$(date -u -d "$2" +%s 2>/dev/null || true)"
    [ -n "$left" ] && [ "$left" = "$right" ]
}

post_bridge_webhook() {
    local body_file="$1"
    local signature="$2"
    curl -sk -o /dev/null -w '%{http_code}' -X POST \
        -H "Content-Type: application/json" \
        -H "Subscription-Bridge-Signature: $signature" \
        --data-binary @"$body_file" \
        "$SERVER_URL/api/webhooks/subscription-bridge"
}

run_subscription_protocol() {
    local bridge_enabled pairing_root bridge_url user_token
    local checkout_raw checkout_http checkout_body checkout_id checkout_url
    local start_token start_http activate_out subscription_ref
    local snapshot_json admin_before admin_after replay_out
    local unknown_body missing_body oversized_body bad_sig unknown_sig missing_sig
    local webhook_http credits_json expire_out

    bridge_enabled="$(secrets_value ARKFILE_SUBSCRIPTION_BRIDGE_ENABLED)"
    pairing_root="$(secrets_value ARKFILE_SUBSCRIPTION_BRIDGE_PAIRING_ROOT)"
    bridge_url="$(secrets_value ARKFILE_SUBSCRIPTION_BRIDGE_URL)"
    if [ "$bridge_enabled" != "true" ] || [ -z "$pairing_root" ] || [ -z "$bridge_url" ]; then
        log_error "Development deployment must enable the subscription bridge for protocol checks"
        return 1
    fi

    PROTOCOL_CHECK="$TEST_ROOT/subscription-protocol-check"
    if ! build_go_helper "$PROTOCOL_CHECK" "$PROJECT_ROOT/scripts/testing/subscription-protocol-check.go"; then
        log_error "Could not build subscription protocol helper"
        return 1
    fi
    chmod 700 "$PROTOCOL_CHECK"

    start_mock_subscription_bridge "$pairing_root" || return 1

    user_token="$(integrity_user_token)"
    if [ -z "$user_token" ]; then
        log_error "Integrity user session token is missing"
        return 1
    fi

    checkout_raw="$(curl -sk -w '\n%{http_code}' -X POST \
        -H "Authorization: Bearer $user_token" \
        -H "Content-Type: application/json" \
        -d '{"plan_id":"plan_dev_250gb"}' \
        "$SERVER_URL/api/subscriptions/checkout")"
    checkout_http="$(printf '%s\n' "$checkout_raw" | tail -n1)"
    checkout_body="$(printf '%s\n' "$checkout_raw" | sed '$d')"
    checkout_id="$(printf '%s\n' "$checkout_body" | jq -r '.data.checkout_id // empty')"
    checkout_url="$(printf '%s\n' "$checkout_body" | jq -r '.data.checkout_url // empty')"
    if [ "$checkout_http" != "200" ] || [ -z "$checkout_id" ] || [ -z "$checkout_url" ]; then
        log_error "Checkout did not return a signed bridge URL (http=$checkout_http): $checkout_body"
        return 1
    fi
    case "$checkout_url" in
        "${bridge_url%/}/v1/start?token="*) ;;
        *)
            log_error "checkout_url is not the configured bridge start URL: $checkout_url"
            return 1
            ;;
    esac

    if ! start_token="$("$PROTOCOL_CHECK" verify-start \
        --pairing-root "$pairing_root" \
        --checkout-url "$checkout_url" \
        --checkout-id "$checkout_id" \
        --plan-id "plan_dev_250gb" \
        --forbid-username "$INTEGRITY_USERNAME")"; then
        log_error "Checkout start token failed protocol verification"
        return 1
    fi
    printf 'bridge_pairing_root\t%s\n' "$pairing_root" >>"$CANARY_FILE"
    printf 'bridge_start_token\t%s\n' "$start_token" >>"$CANARY_FILE"

    start_http="$(curl -s -o /dev/null -w '%{http_code}' "$checkout_url")"
    if [ "$start_http" != "302" ]; then
        log_error "Mock bridge rejected the checkout start token (http=$start_http)"
        return 1
    fi

    # Retry checkout for the same plan across a wall-clock second boundary; Arkfile
    # must reuse the exact same checkout_id and signed start token so SubscriptionBridge
    # sees an identical RequestFingerprint and resumes instead of returning HTTP 409.
    sleep 1.2
    local retry_raw retry_http retry_body retry_id retry_url retry_start_http
    retry_raw="$(curl -sk -w '\n%{http_code}' -X POST \
        -H "Authorization: Bearer $user_token" \
        -H "Content-Type: application/json" \
        -d '{"plan_id":"plan_dev_250gb"}' \
        "$SERVER_URL/api/subscriptions/checkout")"
    retry_http="$(printf '%s\n' "$retry_raw" | tail -n1)"
    retry_body="$(printf '%s\n' "$retry_raw" | sed '$d')"
    retry_id="$(printf '%s\n' "$retry_body" | jq -r '.data.checkout_id // empty')"
    retry_url="$(printf '%s\n' "$retry_body" | jq -r '.data.checkout_url // empty')"
    if [ "$retry_http" != "200" ] || [ "$retry_id" != "$checkout_id" ] || [ "$retry_url" != "$checkout_url" ]; then
        log_error "Same-plan checkout retry changed checkout_id or start token fingerprint (http=$retry_http)"
        return 1
    fi
    retry_start_http="$(curl -s -o /dev/null -w '%{http_code}' "$retry_url")"
    if [ "$retry_start_http" != "302" ]; then
        log_error "Bridge rejected retried same-plan checkout start token (http=$retry_start_http)"
        return 1
    fi

    activate_out="$(curl -s -X POST "http://127.0.0.1:8787/v1/mock/activate" \
        -H "Content-Type: application/json" \
        -d "{\"checkout_id\":\"$checkout_id\"}")"
    subscription_ref="$(printf '%s\n' "$activate_out" | jq -r '.subscription_ref // empty')"
    if [ -z "$subscription_ref" ] || ! printf '%s\n' "$activate_out" | jq -e '.status == "delivered"' >/dev/null 2>&1; then
        log_error "Mock bridge activate failed: $activate_out"
        return 1
    fi

    # Verify /api/subscriptions/portal issues a valid, username-free signed portal token
    # accepted by the bridge /v1/portal endpoint.
    local portal_raw portal_http portal_body portal_url portal_token portal_start_http
    portal_raw="$(curl -sk -w '\n%{http_code}' -X POST \
        -H "Authorization: Bearer $user_token" \
        -H "Content-Type: application/json" \
        -d '{}' \
        "$SERVER_URL/api/subscriptions/portal")"
    portal_http="$(printf '%s\n' "$portal_raw" | tail -n1)"
    portal_body="$(printf '%s\n' "$portal_raw" | sed '$d')"
    portal_url="$(printf '%s\n' "$portal_body" | jq -r '.data.portal_url // empty')"
    if [ "$portal_http" != "200" ] || [ -z "$portal_url" ]; then
        log_error "Portal endpoint did not return a signed bridge URL (http=$portal_http): $portal_body"
        return 1
    fi
    if ! portal_token="$("$PROTOCOL_CHECK" verify-portal \
        --pairing-root "$pairing_root" \
        --portal-url "$portal_url" \
        --subscription-ref "$subscription_ref" \
        --forbid-username "$INTEGRITY_USERNAME")"; then
        log_error "Portal token failed protocol verification"
        return 1
    fi
    printf 'bridge_portal_token\t%s\n' "$portal_token" >>"$CANARY_FILE"
    portal_start_http="$(curl -s -o /dev/null -w '%{http_code}' "$portal_url")"
    if [ "$portal_start_http" != "302" ]; then
        log_error "Bridge rejected signed portal token (http=$portal_start_http)"
        return 1
    fi

    if ! snapshot_json="$("$PROTOCOL_CHECK" fetch-snapshot \
        --bridge-url "$bridge_url" \
        --pairing-root "$pairing_root" \
        --subscription-ref "$subscription_ref")"; then
        log_error "Reconcile snapshot fetch failed"
        return 1
    fi
    admin_before="$(admin_subscription_json)" || {
        log_error "Could not read stored subscription after activate"
        return 1
    }
    if [ "$(printf '%s\n' "$snapshot_json" | jq -r '.subscription_ref')" != "$subscription_ref" ] ||
        [ "$(printf '%s\n' "$admin_before" | jq -r '.subscription.subscription_ref')" != "$subscription_ref" ] ||
        [ "$(printf '%s\n' "$snapshot_json" | jq -r '.checkout_id')" != "$checkout_id" ] ||
        [ "$(printf '%s\n' "$admin_before" | jq -r '.subscription.checkout_id')" != "$checkout_id" ] ||
        [ "$(printf '%s\n' "$snapshot_json" | jq -r '.status')" != "$(printf '%s\n' "$admin_before" | jq -r '.subscription.status')" ] ||
        [ "$(printf '%s\n' "$snapshot_json" | jq -r '.state_version')" != "$(printf '%s\n' "$admin_before" | jq -r '.subscription.state_version')" ] ||
        ! same_unix_second \
            "$(printf '%s\n' "$snapshot_json" | jq -r '.current_period_start')" \
            "$(printf '%s\n' "$admin_before" | jq -r '.subscription.current_period_start')" ||
        ! same_unix_second \
            "$(printf '%s\n' "$snapshot_json" | jq -r '.current_period_end')" \
            "$(printf '%s\n' "$admin_before" | jq -r '.subscription.current_period_end')"; then
        log_error "Reconcile snapshot does not match Arkfile stored state"
        log_error "snapshot=$snapshot_json"
        log_error "stored=$admin_before"
        return 1
    fi

    replay_out="$(curl -s -X POST "http://127.0.0.1:8787/v1/mock/replay" \
        -H "Content-Type: application/json" \
        -d "{\"subscription_ref\":\"$subscription_ref\"}")"
    admin_after="$(admin_subscription_json)" || {
        log_error "Could not re-read stored subscription after callback replay"
        return 1
    }
    if ! printf '%s\n' "$replay_out" | jq -e '.success == true' >/dev/null 2>&1 ||
        [ "$admin_before" != "$admin_after" ]; then
        log_error "Duplicate callback changed stored subscription state"
        return 1
    fi

    unknown_body="$TEST_ROOT/webhook-unknown.json"
    missing_body="$TEST_ROOT/webhook-missing.json"
    oversized_body="$TEST_ROOT/webhook-oversized.bin"
    printf '%s\n' '{"protocol":"subscription-bridge","version":1,"event_id":"evt_unknown","event_type":"subscription.activated","checkout_id":"subchk_unknown","subscription_ref":"sub_unknown","plan_id":"plan_dev_250gb","state_version":1,"status":"active","current_period_start":"2026-01-01T00:00:00Z","current_period_end":"2026-02-01T00:00:00Z","cancel_at_period_end":false,"state_changed_at":"2026-01-01T00:00:00Z","extra":true}' >"$unknown_body"
    printf '%s\n' '{"protocol":"subscription-bridge","version":1,"event_id":"evt_missing","event_type":"subscription.activated","checkout_id":"subchk_missing","subscription_ref":"sub_missing","plan_id":"plan_dev_250gb","state_version":1,"current_period_start":"2026-01-01T00:00:00Z","current_period_end":"2026-02-01T00:00:00Z","cancel_at_period_end":false,"state_changed_at":"2026-01-01T00:00:00Z"}' >"$missing_body"
    dd if=/dev/zero bs=65537 count=1 status=none | tr '\0' 'a' >"$oversized_body"

    unknown_sig="$("$PROTOCOL_CHECK" sign-callback --pairing-root "$pairing_root" --body-file "$unknown_body")" || return 1
    missing_sig="$("$PROTOCOL_CHECK" sign-callback --pairing-root "$pairing_root" --body-file "$missing_body")" || return 1
    printf 'bridge_callback_signature\t%s\n' "$unknown_sig" >>"$CANARY_FILE"

    webhook_http="$(post_bridge_webhook "$unknown_body" "t=1,v1=deadbeef")"
    if [ "$webhook_http" != "401" ]; then
        log_error "Bad webhook signature returned HTTP $webhook_http, want 401"
        return 1
    fi
    webhook_http="$(post_bridge_webhook "$unknown_body" "$unknown_sig")"
    if [ "$webhook_http" != "400" ]; then
        log_error "Unknown webhook field returned HTTP $webhook_http, want 400"
        return 1
    fi
    webhook_http="$(post_bridge_webhook "$missing_body" "$missing_sig")"
    if [ "$webhook_http" != "400" ]; then
        log_error "Missing webhook field returned HTTP $webhook_http, want 400"
        return 1
    fi
    webhook_http="$(post_bridge_webhook "$oversized_body" "t=1,v1=deadbeef")"
    if [ "$webhook_http" != "413" ]; then
        log_error "Oversized webhook body returned HTTP $webhook_http, want 413"
        return 1
    fi

    expire_out="$(curl -s -X POST "http://127.0.0.1:8787/v1/mock/expire" \
        -H "Content-Type: application/json" \
        -d "{\"subscription_ref\":\"$subscription_ref\"}")"
    credits_json="$(curl -sk -H "Authorization: Bearer $user_token" "$SERVER_URL/api/credits")"
    if ! printf '%s\n' "$expire_out" | jq -e '.status == "expired"' >/dev/null 2>&1 ||
        [ "$(printf '%s\n' "$credits_json" | jq -r '.billing_mode // empty')" = "subscribed" ]; then
        log_error "Could not expire integrity subscription after protocol checks: expire=$expire_out credits=$credits_json"
        return 1
    fi

    stop_mock_subscription_bridge
    log_ok "Subscription Bridge protocol checks passed"
}

run_delta_inspection() {
    # The admin login from the start of the run may have ended after 15 minutes
    # without an admin request; the closing admin steps need a fresh one.
    admin_login || return 1
    capture_post_test_deltas || return 1
    scan_text_surface service-journal "$TEST_ROOT/delta/journal.log" || return 1
    scan_text_surface security-events "$TEST_ROOT/delta/security-events.json" || return 1
    scan_text_surface application-database "$TEST_ROOT/delta/database.sql" || return 1
    scan_changed_files application-logs "$TEST_ROOT/delta/log-files.txt" || return 1
    scan_changed_files temporary-files "$TEST_ROOT/delta/tmp-files.txt" || return 1
    scan_changed_files stored-objects "$TEST_ROOT/delta/storage-files.txt" || return 1
    log_ok "No protected canary appeared in post-baseline server surfaces"
}

finalize_integrity_state() {
    stop_agent
    cleanup_user || return 1
    verify_preserved_e2e_state
}

run_rqlite_batch_transactions() {
    local rqlite_nodes rqlite_user rqlite_pass
    rqlite_nodes="$(awk -F= '/^RQLITE_NODES=/ {print substr($0, index($0, "=")+1); exit}' "$SECRETS_FILE" | tr -d '\r')"
    rqlite_user="$(awk -F= '/^RQLITE_USERNAME=/ {print substr($0, index($0, "=")+1); exit}' "$SECRETS_FILE" | tr -d '\r')"
    rqlite_pass="$(awk -F= '/^RQLITE_PASSWORD=/ {print substr($0, index($0, "=")+1); exit}' "$SECRETS_FILE" | tr -d '\r')"
    if [ -z "$rqlite_user" ] || [ -z "$rqlite_pass" ]; then
        log_error "RQLITE_USERNAME or RQLITE_PASSWORD missing in $SECRETS_FILE"
        return 1
    fi
    if [ -z "$rqlite_nodes" ]; then
        rqlite_nodes="127.0.0.1:4001"
    fi

    local run_cmd='
        set -euo pipefail
        export PATH="/usr/local/go/bin:${PATH}"
        cd "$1"
        source scripts/setup/build-config.sh
        export CGO_ENABLED=1
        export CGO_CFLAGS="$(cli_fido_cgo_cflags)"
        export CGO_LDFLAGS="$(cli_fido_cgo_ldflags "$PWD")"
        go test ./database ./billing -run "^TestLiveRqlite" -count=1 -v
    '
    if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
        if ! runuser -u "$SUDO_USER" -- env \
            ARKFILE_LIVE_RQLITE_TEST=1 \
            RQLITE_NODES="$rqlite_nodes" \
            RQLITE_USERNAME="$rqlite_user" \
            RQLITE_PASSWORD="$rqlite_pass" \
            bash -c "$run_cmd" _ "$PROJECT_ROOT" 9>&-; then
            log_error "Live rqlite batch transaction regression tests failed"
            return 1
        fi
    else
        if ! env \
            ARKFILE_LIVE_RQLITE_TEST=1 \
            RQLITE_NODES="$rqlite_nodes" \
            RQLITE_USERNAME="$rqlite_user" \
            RQLITE_PASSWORD="$rqlite_pass" \
            bash -c "$run_cmd" _ "$PROJECT_ROOT" 9>&-; then
            log_error "Live rqlite batch transaction regression tests failed"
            return 1
        fi
    fi
    log_ok "Live rqlite batch transaction atomicity and concurrency checks passed"
}

run_kotlin_canary_interop() {
    if [ -z "${SUDO_USER:-}" ] || [ "${SUDO_USER}" = "root" ]; then
        log_info "Skipping Kotlin canary interop (SUDO_USER is unavailable)"
        return 0
    fi
    if [ ! -x /tmp/arkfile-kotlin-build/jdk-21/bin/java ] && ! su -s /bin/bash "$SUDO_USER" -c 'java -version 2>&1 | grep -Eq "version \"21"' >/dev/null 2>&1; then
        log_info "Skipping Kotlin canary interop (JDK 21 not installed)"
        return 0
    fi
    if ! runuser -u "$SUDO_USER" -- env SERVER_URL="$SERVER_URL" bash "$PROJECT_ROOT/scripts/testing/kotlin-live-interop.sh" 9>&-; then
        log_error "Kotlin live interop failed inside online integrity run"
        return 1
    fi
    if [ -s /tmp/arkfile-kotlin-interop/canaries.tsv ]; then
        cat /tmp/arkfile-kotlin-interop/canaries.tsv >>"$CANARY_FILE"
        log_ok "Imported Kotlin privacy canaries for server delta inspection"
    else
        log_error "Kotlin live interop did not produce /tmp/arkfile-kotlin-interop/canaries.tsv"
        return 1
    fi
}

main() {
    preflight || exit 1
    admin_login || exit 1
    capture_preserved_e2e_state || exit 1
    capture_baseline || exit 1

    record_group rqlite-batch-transactions run_rqlite_batch_transactions || exit 1
    record_group canary-flows run_canary_flows || exit 1
    if [ "$SKIP_KOTLIN" != true ]; then
        record_group kotlin-canary-interop run_kotlin_canary_interop || exit 1
    else
        log_info "Kotlin canary interop skipped by explicit environment setting"
    fi
    record_group subscription-protocol run_subscription_protocol || exit 1
    if [ "$SKIP_RESOURCES" != true ]; then
        record_group streaming-memory run_resource_measurements || exit 1
        record_group interruption-cleanup run_interruption_checks || exit 1
    else
        log_info "Streaming memory and interruption groups skipped by explicit environment setting"
    fi
    if [ "$SKIP_RACES" != true ]; then
        record_group live-authorization-race run_live_download_limit_race || exit 1
    else
        log_info "Live race group skipped by explicit environment setting"
    fi
    record_group privacy-delta-inspection run_delta_inspection || exit 1
    record_group dedicated-state-cleanup finalize_integrity_state || exit 1

    printf '\n[STATS] Online integrity results\n'
    printf 'Groups run:    %d\n' "$TESTS_RUN"
    printf 'Groups passed: %d\n' "$TESTS_PASSED"
    printf 'Groups failed: %d\n' "$((TESTS_RUN - TESTS_PASSED))"
    log_ok "All selected online integrity groups passed"
}

main "$@"
