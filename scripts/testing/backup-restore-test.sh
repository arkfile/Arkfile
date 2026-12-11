#!/bin/bash

# Full Live Encrypted System Backup & Disaster-Recovery E2E Test
#
# Usage (run after dev-reset.sh, standalone or after e2e-test.sh):
#   sudo bash scripts/testing/backup-restore-test.sh [--backup-key-path /opt/arkfile-cli/arkfile-backup-key]
#
# Requires sudo because it exercises root-owned /etc/arkfile-backup,
# /var/backups/arkfile, systemd service control, simulated loss of live rqlite
# data + secrets.env + user-secret-master.bin, and live 'arkfile-admin backup restore'.
# All client operations run as the regular developer who invoked sudo.

set -euo pipefail

BACKUP_KEY_OVERRIDE=""
while [ $# -gt 0 ]; do
    case "$1" in
        --backup-key-path)
            if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
                echo "[X] --backup-key-path requires a path" >&2
                exit 1
            fi
            BACKUP_KEY_OVERRIDE="$2"
            shift 2
            ;;
        --backup-key-path=*)
            BACKUP_KEY_OVERRIDE="${1#--backup-key-path=}"
            if [ -z "$BACKUP_KEY_OVERRIDE" ]; then
                echo "[X] --backup-key-path requires a path" >&2
                exit 1
            fi
            shift
            ;;
        -h|--help)
            echo "Usage: sudo bash scripts/testing/backup-restore-test.sh [--backup-key-path /path/to/arkfile-backup-key]"
            exit 0
            ;;
        *)
            echo "[X] Unknown option: $1" >&2
            echo "Usage: sudo bash scripts/testing/backup-restore-test.sh [--backup-key-path /path/to/arkfile-backup-key]" >&2
            exit 1
            ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/testing/testing-common.sh
source "$SCRIPT_DIR/testing-common.sh"
DEV_USER="$(testing_sudo_developer_or_die "backup-restore-test.sh")"

SERVER_URL="${SERVER_URL:-https://localhost:8443}"
ADMIN_USERNAME="${ADMIN_USERNAME:-arkfile-dev-admin}"
ADMIN_PASSWORD="${ADMIN_PASSWORD:-DevAdmin2025!SecureInitialPassword}"
ADMIN_TOTP_SECRET="${ADMIN_TOTP_SECRET:-ARKFILEPKZBXCMJLGB5HM5D2GEVVU32D}"

CLIENT="/opt/arkfile/bin/arkfile-client"
ADMIN="/opt/arkfile/bin/arkfile-admin"
BACKUP_KEY="/opt/arkfile/bin/arkfile-backup-key"

if [ -n "$BACKUP_KEY_OVERRIDE" ]; then
    if [[ "$BACKUP_KEY_OVERRIDE" != /* ]]; then
        echo "[X] --backup-key-path must be an absolute path (got: $BACKUP_KEY_OVERRIDE)" >&2
        exit 1
    fi
    case "$BACKUP_KEY_OVERRIDE" in
        /tmp|/tmp/*)
            echo "[X] --backup-key-path must not point under /tmp (got: $BACKUP_KEY_OVERRIDE)" >&2
            echo "    Install a standalone tool (for example via sudo bash scripts/setup/build-backup-key.sh)" >&2
            echo "    and pass --backup-key-path /opt/arkfile-cli/arkfile-backup-key" >&2
            exit 1
            ;;
    esac
    if [ ! -x "$BACKUP_KEY_OVERRIDE" ] || [ ! -f "$BACKUP_KEY_OVERRIDE" ]; then
        echo "[X] --backup-key-path is not an executable file: $BACKUP_KEY_OVERRIDE" >&2
        exit 1
    fi
    BACKUP_KEY="$BACKUP_KEY_OVERRIDE"
fi

RECIPIENT_FILE="/etc/arkfile-backup/recipient.json"
BACKUP_DIR="/var/backups/arkfile"
STATE_FILE="/var/lib/arkfile-backup/state.json"

TEST_ROOT="/tmp/arkfile-backup-restore-test-data"
RUN_Stage_BASE="/run/arkfile-dr-test-$$"

RUN_ID="$(date -u +%Y%m%d%H%M%S)-$$"
DR_USERNAME="drbackup-${RUN_ID}"
DR_ACCOUNT_PASSWORD="DrAccount-${RUN_ID}-StrongPass!9"
DR_CUSTOM_PASSWORD="DrCustom-${RUN_ID}-StrongPass!9"
DR_SHARE_PASSWORD="DrShare-${RUN_ID}-VeryStrongSharePass!9"
DR_CONTACT_VALUE="@dr-signal-${RUN_ID}"
DR_PLAINTEXT_MARKER="arkfile-dr-canary-payload-${RUN_ID}"

DICE_ROLLS="11111,12345,23456,34561,45612,56123,61234,11223,22334,33445,44556,66666"
BACKUP_PASSPHRASE=""

USER_CREATED=false
ADMIN_READY=false
DR_USER_TOTP_SECRET=""
ACCOUNT_FILE_ID=""
CUSTOM_FILE_ID=""
SHARE_ID=""

log_info()  { printf '[INFO] %s\n' "$1"; }
log_ok()    { printf '[OK] %s\n' "$1"; }
log_error() { printf '[X] %s\n' "$1" >&2; }

run_as_dev() {
    sudo -u "$DEV_USER" -H env "HOME=$TEST_ROOT/dev-home" "$@"
}

wait_for_fresh_totp_window() {
    local now mod remaining
    now="$(date +%s)"
    mod=$((now % 30))
    if [ "$mod" -ge 25 ] || [ "$mod" -le 1 ]; then
        remaining=$((31 - mod))
        sleep "$remaining"
    else
        # Always advance into next 30s TOTP window when reusing TOTP for the same user
        remaining=$((31 - mod))
        sleep "$remaining"
    fi
}

admin_login() {
    wait_for_fresh_totp_window
    local totp_code
    totp_code="$(run_as_dev "$CLIENT" generate-totp --secret "$ADMIN_TOTP_SECRET")"
    printf '%s\n' "$ADMIN_PASSWORD" | run_as_dev "$ADMIN" \
        --server-url "$SERVER_URL" \
        --tls-insecure \
        --username "$ADMIN_USERNAME" \
        login \
        --password-stdin \
        --totp-code "$totp_code" \
        --save-session >/dev/null
    ADMIN_READY=true
}

cleanup() {
    set +e
    run_as_dev "$CLIENT" agent stop >/dev/null 2>&1 || true
    if [ "$USER_CREATED" = true ]; then
        if admin_login >/dev/null 2>&1; then
            run_as_dev "$ADMIN" --server-url "$SERVER_URL" --tls-insecure \
                delete-user --username "$DR_USERNAME" --confirm >/dev/null 2>&1 || true
            local admin_token
            admin_token="$(jq -r '.access_token // empty' "$TEST_ROOT/dev-home/.arkfile-admin-session.json" 2>/dev/null || true)"
            if [ -n "$admin_token" ]; then
                curl -skf -X POST \
                    -H "Authorization: Bearer $admin_token" \
                    -H "Content-Type: application/json" \
                    -d "{\"username\":\"$DR_USERNAME\",\"confirm\":true}" \
                    "$SERVER_URL/api/admin/dev-test/users/cleanup" >/dev/null 2>&1 || true
            fi
        fi
    fi
    rm -f "$BACKUP_DIR"/arkfile-backup-* "$RECIPIENT_FILE" "$STATE_FILE" 2>/dev/null || true
    rm -rf "$RUN_Stage_BASE" "$TEST_ROOT" 2>/dev/null || true
    rm -rf /root/arkfile-pre-restore-* 2>/dev/null || true
}
trap cleanup EXIT

for bin in "$CLIENT" "$ADMIN" "$BACKUP_KEY" jq sha256sum; do
    if ! command -v "$bin" >/dev/null 2>&1 && [ ! -x "$bin" ]; then
        log_error "Required executable missing: $bin"
        exit 1
    fi
done

rm -rf "$TEST_ROOT" "$RUN_Stage_BASE"
install -d -m 700 -o "$DEV_USER" -g "$DEV_USER" "$TEST_ROOT" "$TEST_ROOT/dev-home" "$TEST_ROOT/files"
install -d -m 700 -o root -g 0 "$RUN_Stage_BASE" /etc/arkfile-backup /var/lib/arkfile-backup
if getent group arkfile-backup >/dev/null 2>&1; then
    install -d -m 750 -o root -g arkfile-backup "$BACKUP_DIR"
else
    install -d -m 750 -o root -g 0 "$BACKUP_DIR"
fi
rm -f "$BACKUP_DIR"/arkfile-backup-* "$RECIPIENT_FILE" "$STATE_FILE"

log_info "1. Running offline key ceremony via static arkfile-backup-key..."
run_as_dev "$BACKUP_KEY" keygen \
    --dice \
    --dice-rolls "$DICE_ROLLS" \
    --out "$TEST_ROOT/recipient.json" >/dev/null

# Resolve the canonical 12 EFF words corresponding to DICE_ROLLS from the embedded wordlist.
REPO_WORDLIST="$(cd "$SCRIPT_DIR/../.." && pwd)/sysbackup/eff_large_wordlist.txt"
BACKUP_PASSPHRASE="$(
    awk -v rolls="$DICE_ROLLS" '
        BEGIN { n = split(rolls, arr, ",") }
        { map[$1] = $2 }
        END {
            out = ""
            for (i = 1; i <= n; i++) {
                out = (i == 1 ? map[arr[i]] : out " " map[arr[i]])
            }
            print out
        }
    ' "$REPO_WORDLIST"
)"

install -m 600 -o root -g 0 "$TEST_ROOT/recipient.json" "$RECIPIENT_FILE"
SHORT_FP="$(jq -r '.short_fingerprint' "$RECIPIENT_FILE")"
STATUS_FP="$("$ADMIN" backup status --json | jq -r '.short_fingerprint')"
if [ -z "$SHORT_FP" ] || [ "$SHORT_FP" != "$STATUS_FP" ]; then
    log_error "Short fingerprint mismatch between recipient.json ($SHORT_FP) and backup status ($STATUS_FP)"
    exit 1
fi
log_ok "Recipient installed and short fingerprint verified: $SHORT_FP"

log_info "2. Populating live user, TOTP MFA, encrypted contact info, files, and share..."
admin_login

USER_CREATED=true
printf '%s\n%s\n' "$DR_ACCOUNT_PASSWORD" "$DR_ACCOUNT_PASSWORD" | run_as_dev "$CLIENT" \
    --server-url "$SERVER_URL" \
    --tls-insecure \
    register \
    --password-stdin \
    --username "$DR_USERNAME" >/dev/null

MFA_OUT="$(run_as_dev "$CLIENT" --server-url "$SERVER_URL" --tls-insecure setup-mfa --mfa-method totp --show-secret)"
DR_USER_TOTP_SECRET="$(printf '%s\n' "$MFA_OUT" | awk -F: '/TOTP_SECRET:/ {gsub(/ /, "", $2); print $2; exit}')"
MFA_CODE="$(run_as_dev "$CLIENT" generate-totp --secret "$DR_USER_TOTP_SECRET")"
run_as_dev "$CLIENT" --server-url "$SERVER_URL" --tls-insecure setup-mfa --mfa-method totp --verify "$MFA_CODE" >/dev/null

# Approve user (needed if REQUIRE_APPROVAL is still true prior to e2e-test.sh) and grant storage.
run_as_dev "$ADMIN" --server-url "$SERVER_URL" --tls-insecure approve-user --username "$DR_USERNAME" >/dev/null 2>&1 || true
run_as_dev "$ADMIN" --server-url "$SERVER_URL" --tls-insecure set-storage --username "$DR_USERNAME" --limit 200MB >/dev/null

wait_for_fresh_totp_window
LOGIN_CODE="$(run_as_dev "$CLIENT" generate-totp --secret "$DR_USER_TOTP_SECRET")"
printf '%s\n' "$DR_ACCOUNT_PASSWORD" | run_as_dev "$CLIENT" \
    --server-url "$SERVER_URL" \
    --tls-insecure \
    --username "$DR_USERNAME" \
    login \
    --password-stdin \
    --totp-code "$LOGIN_CODE" \
    --save-session \
    --cache-key >/dev/null

printf '{"display_name":"DR Canary","contacts":[{"type":"signal","value":"%s"}],"notes":"dr-note"}\n' "$DR_CONTACT_VALUE" | \
    run_as_dev "$CLIENT" --server-url "$SERVER_URL" --tls-insecure contact-info set --json - >/dev/null

ACCT_SRC="$TEST_ROOT/files/dr-account-${RUN_ID}.bin"
CUST_SRC="$TEST_ROOT/files/dr-custom-${RUN_ID}.bin"
printf '%s-account\n' "$DR_PLAINTEXT_MARKER" >"$ACCT_SRC"
dd if=/dev/urandom bs=64K count=4 status=none >>"$ACCT_SRC"
printf '%s-custom\n' "$DR_PLAINTEXT_MARKER" >"$CUST_SRC"
dd if=/dev/urandom bs=64K count=4 status=none >>"$CUST_SRC"
chown "$DEV_USER:$DEV_USER" "$ACCT_SRC" "$CUST_SRC"
chmod 600 "$ACCT_SRC" "$CUST_SRC"

UP_ACCT="$(run_as_dev "$CLIENT" --server-url "$SERVER_URL" --tls-insecure upload --file "$ACCT_SRC" --password-type account)"
ACCOUNT_FILE_ID="$(printf '%s\n' "$UP_ACCT" | grep -Eo 'file_id=[^ )]+' | awk -F= 'NR == 1 {print $2}')"

UP_CUST="$(printf '%s\n' "$DR_CUSTOM_PASSWORD" | run_as_dev "$CLIENT" --server-url "$SERVER_URL" --tls-insecure upload --password-stdin --file "$CUST_SRC" --password-type custom --hint "dr-hint-${RUN_ID}")"
CUSTOM_FILE_ID="$(printf '%s\n' "$UP_CUST" | grep -Eo 'file_id=[^ )]+' | awk -F= 'NR == 1 {print $2}')"

SHARE_OUT="$(printf '%s\n' "$DR_SHARE_PASSWORD" | run_as_dev "$CLIENT" --server-url "$SERVER_URL" --tls-insecure share create --password-stdin --file-id "$ACCOUNT_FILE_ID" --expires 0)"
SHARE_ID="$(printf '%s\n' "$SHARE_OUT" | awk '/Share ID:/ {print $3; exit}')"

if [ -z "$ACCOUNT_FILE_ID" ] || [ -z "$CUSTOM_FILE_ID" ] || [ -z "$SHARE_ID" ]; then
    log_error "Failed to populate test files/share before backup"
    exit 1
fi
log_ok "Populated live user ($DR_USERNAME), contact info, 2 encrypted files, and 1 share"

log_info "3. Running 'arkfile-admin backup run' 4 times to verify atomic writes and keep=3 pruning..."
for i in 1 2 3 4; do
    "$ADMIN" backup run >/dev/null
done

ARCHIVE_COUNT="$(find "$BACKUP_DIR" -maxdepth 1 -type f -name 'arkfile-backup-*.arksysbackup' | wc -l)"
SIDECAR_COUNT="$(find "$BACKUP_DIR" -maxdepth 1 -type f -name 'arkfile-backup-*.arksysbackup.sha256' | wc -l)"
if [ "$ARCHIVE_COUNT" -ne 3 ] || [ "$SIDECAR_COUNT" -ne 3 ]; then
    log_error "Expected exactly 3 retained archives and 3 sidecars after 4 runs, got archives=$ARCHIVE_COUNT sidecars=$SIDECAR_COUNT"
    exit 1
fi

LATEST_FILENAME="$("$ADMIN" backup list --json | jq -r '.archives[0].filename')"
LATEST_ARCHIVE="$BACKUP_DIR/$LATEST_FILENAME"
(cd "$BACKUP_DIR" && sha256sum -c "${LATEST_FILENAME}.sha256" >/dev/null)
ARCHIVE_PERM="$(stat -c '%a' "$LATEST_ARCHIVE")"
if [ "$ARCHIVE_PERM" != "640" ]; then
    log_error "Expected archive mode 640, got $ARCHIVE_PERM"
    exit 1
fi
log_ok "Count-based retention (keep=3), .sha256 sidecar, and 0640 permissions verified"

log_info "4. Scanning encrypted .arksysbackup ciphertext for plaintext leaks..."
LIVE_MASTER_HEX="$(awk -F= '$1 == "ARKFILE_MASTER_KEY" {print $2}' /opt/arkfile/etc/secrets.env)"
LIVE_RQ_PASS="$(awk -F= '$1 == "RQLITE_PASSWORD" {print $2}' /opt/arkfile/etc/secrets.env)"
for canary in "SQLite format 3" "$LIVE_MASTER_HEX" "$LIVE_RQ_PASS" "$DR_USERNAME" "$DR_CONTACT_VALUE" "$DR_PLAINTEXT_MARKER"; do
    if grep -Fq "$canary" "$LATEST_ARCHIVE"; then
        log_error "Plaintext canary leaked inside encrypted .arksysbackup file: $canary"
        exit 1
    fi
done
log_ok "Zero plaintext leakage confirmed in encrypted .arksysbackup archive"

log_info "5. Verifying offline verify, tamper rejection, and decryption into tmpfs staging..."
cp "$LATEST_ARCHIVE" "$TEST_ROOT/copied.arksysbackup"
chown "$DEV_USER:$DEV_USER" "$TEST_ROOT/copied.arksysbackup"

if printf 'wrong-passphrase-for-backup\n' | run_as_dev "$BACKUP_KEY" verify --in "$TEST_ROOT/copied.arksysbackup" --password-stdin >/dev/null 2>&1; then
    log_error "backup-key verify unexpectedly accepted a wrong passphrase"
    exit 1
fi

cp "$TEST_ROOT/copied.arksysbackup" "$TEST_ROOT/tampered.arksysbackup"
# Flip one byte near the end of the ciphertext.
TAMPER_OFFSET=$(( $(stat -c '%s' "$TEST_ROOT/tampered.arksysbackup") - 8 ))
printf '\x5a' | dd of="$TEST_ROOT/tampered.arksysbackup" bs=1 seek="$TAMPER_OFFSET" count=1 conv=notrunc status=none
chown "$DEV_USER:$DEV_USER" "$TEST_ROOT/tampered.arksysbackup"
if printf '%s\n' "$BACKUP_PASSPHRASE" | run_as_dev "$BACKUP_KEY" verify --in "$TEST_ROOT/tampered.arksysbackup" --password-stdin >/dev/null 2>&1; then
    log_error "backup-key verify failed to reject tampered ciphertext"
    exit 1
fi

printf '%s\n' "$BACKUP_PASSPHRASE" | run_as_dev "$BACKUP_KEY" verify --in "$TEST_ROOT/copied.arksysbackup" --password-stdin >/dev/null

STAGING_BUNDLE="$RUN_Stage_BASE/bundle"
printf '%s\n' "$BACKUP_PASSPHRASE" | "$BACKUP_KEY" decrypt --in "$LATEST_ARCHIVE" --out "$STAGING_BUNDLE" --password-stdin >/dev/null
"$ADMIN" backup restore --from "$STAGING_BUNDLE" --dry-run >/dev/null
log_ok "Offline verify, wrong-passphrase rejection, AEAD tamper rejection, decrypt, and restore dry-run passed"

log_info "6. Simulating total database and server-secret loss (wiping rqlite data, secrets.env, and user-secret-master.bin)..."
run_as_dev "$CLIENT" agent stop >/dev/null 2>&1 || true
rm -f "$TEST_ROOT/dev-home/.arkfile-session.json" "$TEST_ROOT/dev-home/.arkfile-admin-session.json"

systemctl stop arkfile
systemctl stop rqlite
rm -rf /opt/arkfile/var/lib/database/data
rm -f /opt/arkfile/etc/secrets.env
rm -f /opt/arkfile/etc/keys/user-secret-master.bin
log_ok "Live database and master secrets wiped"

log_info "7. Running live 'arkfile-admin backup restore'..."
"$ADMIN" backup restore \
    --from "$STAGING_BUNDLE" \
    --force-overwrite \
    --cleanup-staging \
    --confirm

if [ -d "$STAGING_BUNDLE" ]; then
    log_error "Expected --cleanup-staging to remove $STAGING_BUNDLE"
    exit 1
fi
if ! curl -skf "$SERVER_URL/readyz" | grep -q '"status":"ready"'; then
    log_error "Arkfile /readyz is not ready after restore"
    exit 1
fi
log_ok "Host restored and /readyz reports ready"

log_info "8. Verifying post-restore OPAQUE+TOTP login, decrypted contact info, file downloads, and share download..."
admin_login
CONTACT_RESTORED="$(run_as_dev "$ADMIN" --server-url "$SERVER_URL" --tls-insecure user-contact-info --username "$DR_USERNAME")"
if ! printf '%s\n' "$CONTACT_RESTORED" | grep -Fq "$DR_CONTACT_VALUE"; then
    log_error "Admin could not decrypt restored user contact info"
    exit 1
fi

wait_for_fresh_totp_window
POST_LOGIN_CODE="$(run_as_dev "$CLIENT" generate-totp --secret "$DR_USER_TOTP_SECRET")"
printf '%s\n' "$DR_ACCOUNT_PASSWORD" | run_as_dev "$CLIENT" \
    --server-url "$SERVER_URL" \
    --tls-insecure \
    --username "$DR_USERNAME" \
    login \
    --password-stdin \
    --totp-code "$POST_LOGIN_CODE" \
    --save-session \
    --cache-key >/dev/null

run_as_dev "$CLIENT" --server-url "$SERVER_URL" --tls-insecure download \
    --file-id "$ACCOUNT_FILE_ID" \
    --output "$TEST_ROOT/restored-account.bin" >/dev/null
cmp -s "$ACCT_SRC" "$TEST_ROOT/restored-account.bin"

printf '%s\n' "$DR_CUSTOM_PASSWORD" | run_as_dev "$CLIENT" \
    --server-url "$SERVER_URL" \
    --tls-insecure \
    download \
    --password-stdin \
    --file-id "$CUSTOM_FILE_ID" \
    --output "$TEST_ROOT/restored-custom.bin" >/dev/null
cmp -s "$CUST_SRC" "$TEST_ROOT/restored-custom.bin"

printf '%s\n' "$DR_SHARE_PASSWORD" | run_as_dev "$CLIENT" \
    --server-url "$SERVER_URL" \
    --tls-insecure \
    share download \
    --password-stdin \
    --share-id "$SHARE_ID" \
    --output "$TEST_ROOT/restored-share.bin" >/dev/null
cmp -s "$ACCT_SRC" "$TEST_ROOT/restored-share.bin"

log_ok "Post-restore OPAQUE+TOTP login, user-secret contact decrypt, account/custom file downloads, and anonymous share download all verified byte-for-byte"
printf '\nSUCCESS! All system backup & disaster-recovery e2e checks passed.\n'
