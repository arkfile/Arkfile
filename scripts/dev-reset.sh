#!/bin/bash

# Arkfile Development Reset Script
# Fast reset for development iteration - nukes data but preserves binaries

set -e

# Check if running as root first
if [ "$EUID" -ne 0 ]; then
    echo -e "\033[0;31mERROR: This script must be run with sudo privileges\033[0m"
    echo "Usage: sudo ./scripts/dev-reset.sh [--force-rebuild-all] [--force-rebuild-rqlite]"
    exit 1
fi

# Parse command line arguments
FORCE_REBUILD_ALL=false
FORCE_REBUILD_RQLITE=false
while [[ $# -gt 0 ]]; do
    case $1 in
        --force-rebuild-all)
            FORCE_REBUILD_ALL=true
            FORCE_REBUILD_RQLITE=true
            shift
            ;;
        --force-rebuild-rqlite)
            FORCE_REBUILD_RQLITE=true
            shift
            ;;
        -h|--help)
            echo "Usage: sudo ./scripts/dev-reset.sh [--force-rebuild-all] [--force-rebuild-rqlite]"
            echo ""
            echo "Options:"
            echo "  --force-rebuild-all     Force rebuild of ALL C libraries (libopaque, liboprf)"
            echo "                          Use this after updating libsodium or moving to a new machine"
            echo "                          Also forces rqlite rebuild"
            echo "  --force-rebuild-rqlite  Force rebuild of rqlite even if same major version exists"
            echo "                          Use this after updating the rqlite version in the build script"
            echo "  -h, --help              Show this help message"
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            echo "Usage: sudo ./scripts/dev-reset.sh [--force-rebuild-all] [--force-rebuild-rqlite]"
            exit 1
            ;;
    esac
done

# Source shared build configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/setup/build-config.sh"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

# Configuration
ARKFILE_DIR="/opt/arkfile"
ARKFILE_USER="arkfile"
ARKFILE_GROUP="arkfile"

# Preserve original user context for Go operations
# NB: $USER here is the shell login user (the sudo caller), NOT the arkfile
# service user -- deliberately matches the prod/test/local deploy pattern.
ORIGINAL_USER="${SUDO_USER:-$USER}"
ORIGINAL_UID="${SUDO_UID:-$(id -u)}"
ORIGINAL_GID="${SUDO_GID:-$(id -g)}"

echo -e "${RED}ARKFILE DEVELOPMENT RESET${NC}"
echo -e "${RED}===========================================================${NC}"
echo
echo -e "${YELLOW}WARNING: This will PERMANENTLY DELETE:${NC}"
echo -e "${RED}    - ALL USER DATA (uploaded files, shares)${NC}"
echo -e "${RED}    - ENTIRE DATABASE (users, files, shares)${NC}"
echo -e "${RED}    - ALL SECRETS (JWT keys, OPAQUE keys)${NC}"
echo -e "${RED}    - ALL CREDENTIALS (passwords, tokens)${NC}"
echo -e "${RED}    - ALL LOGS${NC}"
echo
echo -e "${BLUE}This will PRESERVE (for speed):${NC}"
echo -e "${GREEN}    - Downloaded SeaweedFS/rqlite binaries${NC}"
echo -e "${GREEN}    - Compiled libopaque libraries${NC}"
echo -e "${GREEN}    - System users and directory structure${NC}"
echo
echo -e "${RED}ARE YOU ABSOLUTELY SURE YOU WANT TO NUKE EVERYTHING?${NC}"
echo -e "${RED}THERE IS NO GOING BACK!${NC}"
echo
read -p "Type 'NUKE' to confirm (anything else cancels): " -r
if [[ $REPLY != "NUKE" ]]; then
    echo "Cancelled. Nothing was changed."
    exit 0
fi

if [ "${ARKFILE_SKIP_COUNTDOWN:-false}" != "true" ]; then
    echo
    echo -e "${YELLOW}Starting destruction in 5 seconds...${NC}"
    echo -e "${YELLOW}Press Ctrl+C now to abort!${NC}"
    for i in {5..1}; do
        echo -ne "${RED}${i}...${NC}"
        sleep 1
    done
    echo
fi
echo -e "${RED}NUKING EVERYTHING!${NC}"
echo

# find_go_binary, fix_go_ownership, run_go_as_user are provided by build-config.sh

# Shared helpers (print_status, run_as_user, stop_service_*, verify_ownership,
# validate_username, validate_storage_backend, read_secrets_env_value).
# Color vars above and ARKFILE_DIR must be set before this is sourced.
source "$SCRIPT_DIR/setup/deploy-common.sh"

# Find and verify Go binary before proceeding
echo -e "${YELLOW}Detecting Go installation...${NC}"
if ! GO_BINARY=$(find_go_binary); then
    echo -e "${RED}[X] Go compiler not found in standard locations${NC}"
    echo "   Checked: PATH, /usr/bin/go, /usr/local/bin/go, /usr/local/go/bin/go"
    echo "   Please install Go via package manager or from https://golang.org"
    exit 1
fi

echo -e "${GREEN}[OK] Found Go at: $GO_BINARY${NC}"
export GO_BINARY="$GO_BINARY"

# run_as_user is provided by deploy-common.sh.
# run_go_as_user is provided by build-config.sh

# Verbose wrapper around shared fix_go_ownership (adds print_status messages).
# Kept local because it also chowns vendor_c/, which the shared helper does not.
fix_go_ownership() {
    if [ "$EUID" -eq 0 ] && [ -n "$SUDO_USER" ]; then
        print_status "INFO" "Fixing Go file ownership for user $SUDO_USER..."
        chown -R "$SUDO_USER:$SUDO_USER" go.mod go.sum 2>/dev/null || true
        [ -d "vendor" ] && chown -R "$SUDO_USER:$SUDO_USER" vendor/ 2>/dev/null || true
        [ -d "vendor_c" ] && chown -R "$SUDO_USER:$SUDO_USER" vendor_c/ 2>/dev/null || true
        [ -f ".vendor_cache" ] && chown "$SUDO_USER:$SUDO_USER" .vendor_cache 2>/dev/null || true
        [ -d "$BUILD_ROOT" ] && chown -R "$SUDO_USER:$SUDO_USER" "$BUILD_ROOT/" 2>/dev/null || true
        print_status "SUCCESS" "Go file ownership restored"
    fi
}

# stop_service_if_running is provided by deploy-common.sh.

# Step 1: Aggressive service shutdown
echo -e "${CYAN}Step 1: Stopping all services aggressively${NC}"
echo "=================================================="

# Stop services using the proven pattern from quick-start.sh
systemctl stop arkfile-backup.timer 2>/dev/null || true
stop_service_if_running "arkfile-backup"
stop_service_if_running "arkfile"
stop_service_if_running "seaweedfs"
stop_service_if_running "rqlite"
stop_service_if_running "caddy"

# Kill any lingering processes
if pgrep -f "/opt/arkfile/bin/|weed|rqlited" > /dev/null; then
    print_status "INFO" "Killing any lingering processes..."
    pkill -f "/opt/arkfile/bin/" 2>/dev/null || true
    pkill -f "weed" 2>/dev/null || true
    pkill -f "rqlited" 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8; do
        if ! pgrep -f "/opt/arkfile/bin/|weed|rqlited" > /dev/null; then
            break
        fi
        sleep 0.25
    done
    if pgrep -f "/opt/arkfile/bin/|weed|rqlited" > /dev/null; then
        print_status "WARNING" "Force killing remaining processes..."
        pkill -9 -f "/opt/arkfile/bin/" 2>/dev/null || true
        pkill -9 -f "weed" 2>/dev/null || true
        pkill -9 -f "rqlited" 2>/dev/null || true
        sleep 0.5
    fi
fi

print_status "SUCCESS" "All services stopped"
echo

# Step 2: Selective data destruction
echo -e "${CYAN}Step 2: Nuking data and secrets${NC}"
echo "================================="

if [ -d "$ARKFILE_DIR" ]; then
    # Delete user data (S3-compatible storage - SeaweedFS backend, including dotfiles like .vid_stamp)
    print_status "INFO" "Nuking user data..."
    rm -rf "$ARKFILE_DIR/var/lib/seaweedfs" 2>/dev/null || true
    rm -rf "$ARKFILE_DIR/var/lib/"*/storage/* 2>/dev/null || true
    
    # Delete database
    print_status "INFO" "Nuking database..."
    rm -rf "$ARKFILE_DIR/var/lib/"*/rqlite/* 2>/dev/null || true
    rm -rf "$ARKFILE_DIR/var/lib/database/data"* 2>/dev/null || true
    rm -rf "$ARKFILE_DIR/var/lib/"*/database/* 2>/dev/null || true
    rm -rf "$ARKFILE_DIR/database"* 2>/dev/null || true
    
    # Delete all logs
    print_status "INFO" "Nuking logs..."
    rm -rf "$ARKFILE_DIR/var/log/"* 2>/dev/null || true
    
    # Delete all secrets and credentials
    print_status "INFO" "Nuking secrets and credentials..."
    rm -f "$ARKFILE_DIR/etc/secrets.env" 2>/dev/null || true
    rm -f "$ARKFILE_DIR/etc/"*/secrets.env 2>/dev/null || true
    rm -f "$ARKFILE_DIR/etc/rqlite-auth.json" 2>/dev/null || true
    
    # Delete all keys (they'll be regenerated)
    print_status "INFO" "Nuking cryptographic keys..."
    rm -rf "$ARKFILE_DIR/etc/keys/opaque"* 2>/dev/null || true
    rm -rf "$ARKFILE_DIR/etc/keys/tls"* 2>/dev/null || true
    rm -f "$ARKFILE_DIR/etc/keys/user-secret-master.bin" 2>/dev/null || true
    rm -f "$ARKFILE_DIR/etc/keys/bootstrap-token.bin" 2>/dev/null || true
    
    # Delete old client static files (including stale TypeScript builds)
    print_status "INFO" "Nuking old client static files..."
    rm -rf "$ARKFILE_DIR/client/static/js/dist"* 2>/dev/null || true
    
    print_status "SUCCESS" "Data and secrets destroyed"
else
    print_status "WARNING" "Arkfile directory not found, skipping data destruction"
fi

# Delete test state left by e2e-test.sh, e2e-playwright.sh,
# online-integrity-test.sh, and backup-restore-test.sh (stale MFA secrets,
# sessions, Playwright output, and dev backup test state).
# A fresh reset always means fresh test state.
# /tmp/arkfile-kotlin-build is the Kotlin native out-of-tree build and is not deleted here.
rm -rf /etc/arkfile-backup/recipient.json /etc/arkfile-backup/backup.env /var/lib/arkfile-backup/state.json /var/backups/arkfile/* 2>/dev/null || true
for test_state_dir in /tmp/arkfile-e2e-test-data /tmp/arkfile-integrity-test-data /tmp/arkfile-backup-restore-test-data; do
    if [ -d "$test_state_dir" ]; then
        print_status "INFO" "Nuking test state in $test_state_dir..."
        rm -rf "$test_state_dir" 2>/dev/null || true
        print_status "SUCCESS" "Test state destroyed: $test_state_dir"
    fi
done
echo

# Step 3: Build application in user directory
echo -e "${CYAN}Step 3: Building application${NC}"
echo "==========================="

print_status "INFO" "Building application in current directory..."

# Fix any existing ownership issues before build
fix_go_ownership

# Set a fallback version for development
FALLBACK_VERSION="dev-$(date +%Y%m%d-%H%M%S)"

# Check if C libraries already exist to skip expensive rebuild
SKIP_C_LIBS=false
if [ "$FORCE_REBUILD_ALL" = "true" ]; then
    print_status "INFO" "--force-rebuild-all specified: Deleting entire build directory"
    rm -rf "$BUILD_ROOT"
    print_status "SUCCESS" "Build directory deleted - will rebuild everything from source"
elif c_libs_exist; then
    SKIP_C_LIBS=true
    print_status "INFO" "Found existing C libraries - will skip rebuild for faster development iteration"
    print_status "INFO" "Use --force-rebuild-all if you updated libsodium or moved to a new machine"
fi

# Build using existing build script
export VERSION="$FALLBACK_VERSION"
export SKIP_C_LIBS="$SKIP_C_LIBS"

# Force fresh TypeScript rebuild by removing build cache AND dist directory
print_status "INFO" "Forcing fresh TypeScript rebuild..."
rm -f client/static/js/.buildcache
rm -rf client/static/js/dist/*
# Also remove the streaming-download SW build artifact (top-level), so it
# is regenerated fresh from src/sw-download.ts on every reset.
rm -f client/static/js/sw-download.js client/static/js/sw-download.js.map

# Clean build artifacts to prevent directory conflicts
# BUT preserve C libraries unless --force-rebuild-all was specified
print_status "INFO" "Removing build artifacts to ensure clean build..."
if [ -d "$BUILD_ROOT" ]; then
    if [ "$SKIP_C_LIBS" = "true" ]; then
        # Preserve C libraries - only clean other build artifacts
        print_status "INFO" "Preserving C libraries in $BUILD_CLIBS (use --force-rebuild-all to rebuild)"
        rm -rf "$BUILD_BIN" "$BUILD_CLIENT" "$BUILD_DATABASE" "$BUILD_SYSTEMD" "$BUILD_WEBROOT" 2>/dev/null || true
        rm -f "$BUILD_ROOT/version.json" 2>/dev/null || true
        # WASM output is preserved too; build.sh rebuilds it when its build stamp no longer matches
        print_status "SUCCESS" "Build artifacts cleaned (C libraries preserved)"
    else
        # Full clean - remove everything including C libraries
        print_status "INFO" "Removing entire build directory ($BUILD_ROOT)..."
        rm -rf "$BUILD_ROOT"
        print_status "SUCCESS" "Build artifacts cleaned (including C libraries)"
    fi
fi
echo

# Enable OPAQUE WASM trace logging for development (dumps crypto intermediates to browser console)
# This is dev-only; local-deploy.sh and test-deploy.sh leave this unset for silent WASM builds
export LIBOPAQUE_DEFINES="-DTRACE"
export ARKFILE_ALLOW_WASM_TRACE=true

# Note: libopaque.js Makefile validation is handled by build-libopaque-wasm.sh
# The build script reads LIBOPAQUE_DEFINES env var (without -DNORANDOM) at build time
# This avoids modifying the submodule and survives git submodule updates
print_status "INFO" "libopaque.js WASM build will use DEFINES='$LIBOPAQUE_DEFINES' (dev trace logging enabled)"
echo

# Ensure ownership is correct before build
fix_go_ownership

# Run build script as the original user to prevent root-owned artifacts
# Use --build-only to skip redundant sudo calls (service stopping and deployment)
# sudo -u resets the environment, so build identity, cache policy, and the dev
# WASM trace profile are passed explicitly.
DEV_BUILD_PATH="$(dirname "$GO_BINARY"):/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
if ! run_as_user env \
    "VERSION=$VERSION" \
    "SKIP_C_LIBS=$SKIP_C_LIBS" \
    "LIBOPAQUE_DEFINES=$LIBOPAQUE_DEFINES" \
    "ARKFILE_ALLOW_WASM_TRACE=$ARKFILE_ALLOW_WASM_TRACE" \
    "PATH=$DEV_BUILD_PATH" \
    ./scripts/setup/build.sh --build-only; then
    print_status "ERROR" "Build script failed - this is CRITICAL"
    exit 1
fi

# Fix ownership after build as well (just in case)
fix_go_ownership

# Ensure users and directory structure exist before deploying
print_status "INFO" "Ensuring system user and directory structure exist..."
if ! ./scripts/setup/01-setup-users.sh; then
    print_status "ERROR" "User setup failed - this is CRITICAL"
    exit 1
fi
if ! ./scripts/setup/02-setup-directories.sh; then
    print_status "ERROR" "Directory setup failed - this is CRITICAL"
    exit 1
fi
print_status "SUCCESS" "System user and directory structure ready"

# Deploy the build artifacts to /opt/arkfile
print_status "INFO" "Deploying build artifacts to $ARKFILE_DIR..."
if ! ./scripts/setup/deploy.sh; then
    print_status "ERROR" "Deployment script failed - this is CRITICAL"
    exit 1
fi

print_status "SUCCESS" "Application build and deployment complete"

# Verify critical files are in place and fix if needed
print_status "INFO" "Verifying critical files are in place..."

# Ensure libopaque.js is available (contains embedded WASM)
if [ ! -f "$ARKFILE_DIR/client/static/js/libopaque.js" ]; then
    print_status "ERROR" "libopaque.js missing from working directory."
    echo "    Expected location: $ARKFILE_DIR/client/static/js/libopaque.js"
    if [ -f "$BUILD_ROOT/client/static/js/libopaque.js" ]; then
        echo "    Found in build directory: $BUILD_ROOT/client/static/js/libopaque.js"
        echo "    The build script should have deployed this automatically."
    fi
    print_status "ERROR" "The build likely failed or deployment step was skipped."
    exit 1
else
    print_status "SUCCESS" "libopaque.js verified in working directory"
fi

# Ensure TypeScript bundle is available
if [ ! -f "$ARKFILE_DIR/client/static/js/dist/app.js" ]; then
    print_status "ERROR" "TypeScript bundle missing from working directory."
    echo "    Expected location: $ARKFILE_DIR/client/static/js/dist/app.js"
    print_status "ERROR" "The build likely failed or deployment step was skipped."
    exit 1
else
    print_status "SUCCESS" "TypeScript bundle verified in working directory"
fi

# Ensure arkfile-client binary is available
if [ ! -x "/opt/arkfile/bin/arkfile-client" ]; then
    print_status "ERROR" "arkfile-client binary missing or not executable."
    echo "    Expected location: /opt/arkfile/bin/arkfile-client"
    if [ -f "$BUILD_BIN/arkfile-client" ]; then
        echo "    Found in build directory: $BUILD_BIN/arkfile-client"
        echo "    The deploy script should have copied this automatically."
    fi
    print_status "ERROR" "The build or deployment likely failed."
    exit 1
else
    print_status "SUCCESS" "arkfile-client binary verified at /opt/arkfile/bin/arkfile-client"
fi

# Ensure static offline arkfile-backup-key binary is available
if [ ! -x "/opt/arkfile/bin/arkfile-backup-key" ]; then
    print_status "ERROR" "arkfile-backup-key binary missing or not executable."
    echo "    Expected location: /opt/arkfile/bin/arkfile-backup-key"
    exit 1
else
    print_status "SUCCESS" "arkfile-backup-key binary verified at /opt/arkfile/bin/arkfile-backup-key"
fi

print_status "SUCCESS" "Critical file verification complete"
echo

# Step 4: Ensure correct ownership of all directories
echo -e "${CYAN}Step 4: Ensuring correct ownership${NC}"
echo "===================================="

print_status "INFO" "Ensuring correct ownership of all directories..."
chown -R arkfile:arkfile "$ARKFILE_DIR"
apply_arkfile_key_permissions "$ARKFILE_DIR"
apply_arkfile_bin_ownership "$ARKFILE_DIR"

print_status "SUCCESS" "Directory ownership verified"

# Explicitly create and permission the log directory
print_status "INFO" "Ensuring log directory exists and has correct permissions..."
mkdir -p "$ARKFILE_DIR/var/log"
chown "$ARKFILE_USER:$ARKFILE_GROUP" "$ARKFILE_DIR/var/log"
chmod 775 "$ARKFILE_DIR/var/log"
print_status "SUCCESS" "Log directory configured at $ARKFILE_DIR/var/log"
echo

# Step 5: Generate fresh secrets
echo -e "${CYAN}Step 5: Generating fresh secrets${NC}"
echo "================================="

# Generate random secrets for security
RQLITE_PASSWORD="DevPassword123_$(openssl rand -hex 8)"
S3_PASSWORD="DevPassword123_$(openssl rand -hex 8)"

print_status "SUCCESS" "Generated fresh database password"
print_status "SUCCESS" "Generated fresh S3 password"

# Create fresh secrets file
print_status "INFO" "Creating fresh configuration..."
cat > "$ARKFILE_DIR/etc/secrets.env" << EOF
# DEVELOPMENT RESET CONFIGURATION
# Generated: $(date)
# This is a fast development configuration - NOT FOR PRODUCTION

# Database Configuration
DATABASE_TYPE=rqlite
RQLITE_ADDRESS=http://localhost:4001
RQLITE_USERNAME=dev-user
RQLITE_PASSWORD=${RQLITE_PASSWORD}

# Arkfile Application Configuration
ARKFILE_ENV=development
BASE_URL=https://localhost:8443
PORT=8080
CORS_ALLOWED_ORIGINS=https://localhost:8443

# TLS Configuration
TLS_ENABLED=true
TLS_PORT=8443
TLS_CERT_FILE=/opt/arkfile/etc/keys/tls/arkfile/server.crt
TLS_KEY_FILE=/opt/arkfile/etc/keys/tls/arkfile/server.key

# Storage Configuration - Generic S3 (using local SeaweedFS as S3-compatible backend)
STORAGE_PROVIDER_1=generic-s3
STORAGE_PROVIDER_1_ID=seaweedfs-primary
STORAGE_1_ENDPOINT=http://localhost:9332
STORAGE_1_ACCESS_KEY=arkfile-dev
STORAGE_1_SECRET_KEY=${S3_PASSWORD}
STORAGE_1_BUCKET=arkfile-dev
STORAGE_1_REGION=us-east-1
STORAGE_1_FORCE_PATH_STYLE=true
STORAGE_1_USE_SSL=false

# Secondary Storage - Second SeaweedFS bucket (same instance, different bucket)
# Enables multi-backend e2e testing without external cloud providers
STORAGE_PROVIDER_2=generic-s3
STORAGE_PROVIDER_2_ID=seaweedfs-secondary
STORAGE_2_ENDPOINT=http://localhost:9332
STORAGE_2_ACCESS_KEY=arkfile-dev
STORAGE_2_SECRET_KEY=${S3_PASSWORD}
STORAGE_2_BUCKET=arkfile-dev-secondary
STORAGE_2_REGION=us-east-1
STORAGE_2_FORCE_PATH_STYLE=true

# Admin Configuration - DEV ONLY
ADMIN_USERNAMES=arkfile-dev-admin
LEGAL_ENTITY_NAME=

# Force Admin Bootstrap Mode (False for dev-reset as we use dev admin)
ARKFILE_FORCE_ADMIN_BOOTSTRAP=false

# Dev/Test Admin API Configuration (CRITICAL: Must be false in production)
ADMIN_DEV_TEST_API_ENABLED=true

# Billing / storage credits
# dev-reset uses fast cadence (1m tick, 10 MiB baseline) so the e2e billing
# test can observe a full tick→sweep→negative-balance cycle in seconds.
ARKFILE_BILLING_ENABLED=true
ARKFILE_CUSTOMER_PRICE_USD_PER_TB_PER_MONTH=10.00
ARKFILE_BILLING_GIFTED_CREDITS_USD=1.00
ARKFILE_FREE_STORAGE_BYTES=10485760
ARKFILE_BILLING_TICK_INTERVAL=1m
ARKFILE_BILLING_SWEEP_AT_UTC=00:15
ARKFILE_BILLING_INCLUDE_ADMINS=false
ARKFILE_PAYG_NEGATIVE_BALANCE_LIMIT_USD=10.00

# Bitcoin/Monero invoice top-ups through Bitcart. Dev points at the Bitcart
# mock (scripts/testing/bitcart-mock.go) that e2e-test.sh starts on :8989.
# Outside e2e runs, creating an invoice returns 502 unless the mock is running.
ARKFILE_PAYMENTS_ENABLED=true
ARKFILE_MIN_TOP_UP_USD=0.50
ARKFILE_MAX_TOP_UP_USD=1000.00
ARKFILE_BITCART_API_URL=http://127.0.0.1:8989/api
ARKFILE_BITCART_CHECKOUT_URL=http://127.0.0.1:8989
ARKFILE_BITCART_API_TOKEN=dev-bitcart-token
ARKFILE_BITCART_STORE_ID=dev-store

# Subscriptions (Subscription Bridge consumer; mock bridge in e2e)
ARKFILE_SUBSCRIPTIONS_ENABLED=true
ARKFILE_SUBSCRIPTION_BRIDGE_ENABLED=true
ARKFILE_BILLING_PAYG_ENABLED=true
ARKFILE_SUBSCRIPTION_BRIDGE_URL=http://127.0.0.1:8787
ARKFILE_SUBSCRIPTION_BRIDGE_PAIRING_ROOT=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
ARKFILE_SUBSCRIPTION_RETURN_URL=https://localhost:8443/?subscription=return
ARKFILE_GIFT_SUBSCRIPTION_DEFAULT_DAYS=30
ARKFILE_GIFT_SUBSCRIPTION_MAX_DAYS=90
ARKFILE_SUBSCRIPTION_PAST_DUE_GRACE_DAYS=7
ARKFILE_SUBSCRIPTION_SEED_DEV_PLAN=true

# Development Settings
REQUIRE_APPROVAL=true
ENABLE_REGISTRATION=true
DEBUG_MODE=true
LOG_LEVEL=debug
EOF

chown "$ARKFILE_USER:$ARKFILE_GROUP" "$ARKFILE_DIR/etc/secrets.env"
chmod 640 "$ARKFILE_DIR/etc/secrets.env"
print_status "SUCCESS" "Fresh configuration created"

# Create SeaweedFS S3 auth config
print_status "INFO" "Creating SeaweedFS S3 auth configuration..."
cat > "$ARKFILE_DIR/etc/seaweedfs-s3.json" << EOF
{
  "identities": [
    {
      "name": "arkfile",
      "credentials": [
        {
          "accessKey": "arkfile-dev",
          "secretKey": "${S3_PASSWORD}"
        }
      ],
      "actions": [
        "Admin",
        "Read",
        "Write",
        "List",
        "Tagging"
      ]
    }
  ]
}
EOF

chown "$ARKFILE_USER:$ARKFILE_GROUP" "$ARKFILE_DIR/etc/seaweedfs-s3.json"
chmod 640 "$ARKFILE_DIR/etc/seaweedfs-s3.json"
print_status "SUCCESS" "SeaweedFS S3 auth configuration created"

# Create fresh rqlite auth
RQLITE_PASSWORD=$(grep RQLITE_PASSWORD "$ARKFILE_DIR/etc/secrets.env" | cut -d= -f2)
cat > "$ARKFILE_DIR/etc/rqlite-auth.json" << EOF
[
  {
    "username": "dev-user",
    "password": "${RQLITE_PASSWORD}",
    "perms": ["all"]
  }
]
EOF

chown "$ARKFILE_USER:$ARKFILE_GROUP" "$ARKFILE_DIR/etc/rqlite-auth.json"
chmod 640 "$ARKFILE_DIR/etc/rqlite-auth.json"
print_status "SUCCESS" "Fresh rqlite authentication created"

print_status "SUCCESS" "Secret generation complete"
echo

# Step 6: Generate cryptographic keys
echo -e "${CYAN}Step 6: Generate cryptographic keys${NC}"
echo "====================================="

# Generate Master Key (replaces OPAQUE, JWT, and TOTP key files)
print_status "INFO" "Generating Master Key..."
if ! ./scripts/setup/03-setup-master-key.sh; then
    print_status "ERROR" "Master Key generation failed - this is CRITICAL"
    exit 1
fi
print_status "SUCCESS" "Master Key generated"

# Generate TLS certificates
print_status "INFO" "Generating TLS certificates..."
if ! ./scripts/setup/04-setup-tls-certs.sh; then
    print_status "ERROR" "TLS certificate generation failed - this is CRITICAL"
    exit 1
fi
print_status "SUCCESS" "TLS certificates generated"

chown -R arkfile:arkfile "$ARKFILE_DIR"
apply_arkfile_key_permissions "$ARKFILE_DIR"
apply_arkfile_bin_ownership "$ARKFILE_DIR"

# Verify ownership after key generation
if ! verify_ownership "$ARKFILE_DIR"; then
    print_status "ERROR" "Ownership verification failed after key generation"
    print_status "INFO" "Attempting to fix ownership..."
    chown -R arkfile:arkfile "$ARKFILE_DIR"
    apply_arkfile_key_permissions "$ARKFILE_DIR"
    apply_arkfile_bin_ownership "$ARKFILE_DIR"

    if ! verify_ownership "$ARKFILE_DIR"; then
        print_status "ERROR" "Failed to fix ownership issues"
        exit 1
    fi
fi

print_status "SUCCESS" "Cryptographic key generation complete"
echo

# Step 7: Setup SeaweedFS and rqlite
echo -e "${CYAN}Step 7: Setting up SeaweedFS and rqlite${NC}"
echo "==================================="

# Setup SeaweedFS directories and service
print_status "INFO" "Setting up SeaweedFS..."
if ! ./scripts/setup/05-setup-seaweedfs.sh; then
    print_status "ERROR" "SeaweedFS setup failed - this is CRITICAL"
    exit 1
fi
print_status "SUCCESS" "SeaweedFS setup complete"

# Setup rqlite service (using build-from-source approach)
RQLITE_BUILD_ARGS=""
if [ "$FORCE_REBUILD_RQLITE" = "true" ]; then
    RQLITE_BUILD_ARGS="--force"
    print_status "INFO" "Setting up rqlite (build from source, forced rebuild)..."
else
    print_status "INFO" "Setting up rqlite (build from source)..."
fi
if ! ./scripts/setup/06-setup-rqlite-build.sh $RQLITE_BUILD_ARGS; then
    print_status "ERROR" "rqlite setup failed - this is CRITICAL"
    exit 1
fi
print_status "SUCCESS" "rqlite setup complete"
echo

# Step 8: Start services
echo -e "${CYAN}Step 8: Starting services${NC}"
echo "========================="

# Install/update systemd service file
systemctl daemon-reload

# Start SeaweedFS
print_status "INFO" "Starting SeaweedFS..."
systemctl start seaweedfs
systemctl enable seaweedfs

if systemctl is-active --quiet seaweedfs; then
    print_status "SUCCESS" "SeaweedFS started"
else
    print_status "ERROR" "SeaweedFS failed to start"
    exit 1
fi

# Wait for SeaweedFS S3 gateway to be ready
print_status "INFO" "Waiting for SeaweedFS S3 gateway to be ready..."
max_attempts=160
attempt=0
while [ $attempt -lt $max_attempts ]; do
    if curl -s http://localhost:9332/status >/dev/null 2>&1; then
        print_status "SUCCESS" "SeaweedFS S3 gateway is ready on port 9332"
        break
    fi
    sleep 0.25
    attempt=$((attempt + 1))
done

if [ $attempt -eq $max_attempts ]; then
    print_status "ERROR" "SeaweedFS S3 gateway failed to respond on port 9332 within timeout"
    print_status "ERROR" "Check logs: sudo journalctl -u seaweedfs -f"
    exit 1
fi

# Start rqlite
print_status "INFO" "Starting rqlite..."
systemctl start rqlite
systemctl enable rqlite

if systemctl is-active --quiet rqlite; then
    print_status "SUCCESS" "rqlite started"
else
    print_status "ERROR" "rqlite failed to start"
    exit 1
fi

# Wait for rqlite to be ready
print_status "INFO" "Waiting for rqlite to establish leadership..."
max_attempts=240
attempt=0
while [ $attempt -lt $max_attempts ]; do
    if curl -u "dev-user:${RQLITE_PASSWORD}" http://localhost:4001/status 2>/dev/null | grep -q '"ready":true'; then
        print_status "SUCCESS" "rqlite is ready and established as leader"
        break
    fi
    sleep 0.25
    attempt=$((attempt + 1))
done

if [ $attempt -eq $max_attempts ]; then
    print_status "ERROR" "rqlite failed to become ready within timeout"
    exit 1
fi

# Start Arkfile
print_status "INFO" "Starting Arkfile application..."
systemctl start arkfile
systemctl enable arkfile

if systemctl is-active --quiet arkfile; then
    print_status "SUCCESS" "Arkfile started"
else
    print_status "ERROR" "Arkfile failed to start"
    exit 1
fi
echo

# Step 9: Health verification
echo -e "${CYAN}Step 9: Health verification${NC}"
echo "============================="

# Wait for Arkfile to be ready
print_status "INFO" "Waiting for Arkfile to start and be ready..."
max_attempts=180
attempt=0
while [ $attempt -lt $max_attempts ]; do
    if curl -sk https://localhost:8443/readyz 2>/dev/null | grep -q '"status":"ready"'; then
        print_status "SUCCESS" "Arkfile is running and all dependencies ready"
        break
    fi
    sleep 0.25
    attempt=$((attempt + 1))
done

if [ $attempt -eq $max_attempts ]; then
    print_status "ERROR" "Arkfile failed to start or respond within timeout"
    exit 1
fi

# Test config API endpoints (embedded configuration)
print_status "INFO" "Testing configuration API endpoints..."

if curl -sk https://localhost:8443/api/config/argon2 2>/dev/null | grep -q '"memoryCostKiB"'; then
    print_status "SUCCESS" "Argon2 config API endpoint responding"
else
    print_status "WARNING" "Argon2 config API endpoint may not be working"
fi

if curl -sk https://localhost:8443/api/config/password-requirements 2>/dev/null | grep -q '"minAccountPasswordLength"'; then
    print_status "SUCCESS" "Password requirements API endpoint responding"
else
    print_status "WARNING" "Password requirements API endpoint may not be working"
fi

if curl -sk https://localhost:8443/api/config/chunking 2>/dev/null | grep -q '"plaintextChunkSizeBytes"'; then
    print_status "SUCCESS" "Chunking config API endpoint responding"
else
    print_status "WARNING" "Chunking config API endpoint may not be working"
fi

# Service status check
seaweedfs_status=$(systemctl is-active seaweedfs 2>/dev/null || echo "failed")
rqlite_status=$(systemctl is-active rqlite 2>/dev/null || echo "failed")
arkfile_status=$(systemctl is-active arkfile 2>/dev/null || echo "failed")

print_status "INFO" "Final service status:"
echo "    SeaweedFS: ${seaweedfs_status}"
echo "    rqlite: ${rqlite_status}"
echo "    Arkfile: ${arkfile_status}"

# Verify all services are actually active
if [ "$seaweedfs_status" != "active" ] || [ "$rqlite_status" != "active" ] || [ "$arkfile_status" != "active" ]; then
    print_status "ERROR" "One or more services failed to start properly"
    exit 1
fi

# Final ownership verification
print_status "INFO" "Performing final ownership verification..."
if ! verify_ownership "$ARKFILE_DIR"; then
    print_status "WARNING" "Some files may have incorrect ownership"
    print_status "INFO" "This may cause permission issues at runtime"
else
    print_status "SUCCESS" "All ownership checks passed"
fi

echo

# Success message
echo -e "${GREEN}DEVELOPMENT RESET COMPLETE${NC}"
echo "=========================="
echo
echo -e "${BLUE}Your fresh Arkfile system is now running:${NC}"
echo -e "${GREEN}  HTTPS Interface: https://localhost:8443${NC}"
echo -e "${BLUE}     (Accept self-signed certificate warning)${NC}"
echo -e "${BLUE}     HTTP on port 8080 redirects to HTTPS${NC}"
echo
echo -e "${BLUE}What was nuked:${NC}"
echo -e "${RED}  All user data and files${NC}"
echo -e "${RED}  All database content${NC}"
echo -e "${RED}  All secrets and credentials${NC}"
echo -e "${RED}  All cryptographic keys (JWT, OPAQUE, TOTP, TLS)${NC}"
echo -e "${RED}  All logs${NC}"
echo
echo -e "${BLUE}What was preserved:${NC}"
echo -e "${GREEN}  Downloaded binaries (SeaweedFS, rqlite)${NC}"
echo -e "${GREEN}  Compiled libraries (libopaque) - CACHED for speed${NC}"
echo -e "${GREEN}  System users and directory structure${NC}"
echo
echo -e "${BLUE}Build approach:${NC}"
echo -e "${GREEN}  Built directly in user directory${NC}"
echo -e "${GREEN}  Preserves libopaque libraries for faster rebuilds${NC}"
echo -e "${GREEN}  Uses vendor_c/ C sources and Go vendor/ directory${NC}"
echo
echo -e "${BLUE}Ready for development testing!${NC}"
echo -e "${YELLOW}Admin user: arkfile-dev-admin${NC}"
echo -e "${YELLOW}Check logs: sudo journalctl -u arkfile -f${NC}"
echo

exit 0
