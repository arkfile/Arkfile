# Arkfile Setup Guide

This guide provides comprehensive instructions for installing, configuring, and managing Arkfile. It covers everything from local development to production deployment.

## Table of Contents

1. [Local Dev Test Setup](#local-dev-test-setup)
2. [Architecture Overview](#architecture-overview)
3. [Deployment Methods](#deployment-methods)
4. [Production Deployment](#production-deployment)
5. [TLS Configuration](#tls-configuration)
6. [Administrative Validation](#administrative-validation)
7. [Maintenance and Operations](#maintenance-and-operations)
8. [Troubleshooting](#troubleshooting)

### Local Dev Test Setup

Before the first `dev-reset.sh` on a new machine, install host tools. Go and the system packages listed under Prerequisites later in this guide are required. Bun is also required: `dev-reset.sh` compiles the TypeScript frontend via `build.sh` and exits if Bun is missing or is 1.4 or later (the Rust rewrite). Install the last Zig-built release:

```bash
curl -fsSL https://bun.sh/install | bash -s "bun-v1.3.14"
source ~/.bashrc
bun --version
```

`bun --version` must print `1.3.14` (any 1.3.x is accepted by the build scripts). Do not run `bun upgrade`. `sudo` does not inherit a per-user `~/.bun/bin`; the build scripts search that path, but Bun itself must already exist.

Then run the following:

- `sudo ./scripts/dev-reset.sh` -- idempotent setup/reset of local dev testing environment (creates `arkfile-dev-admin` user)

- `./scripts/testing/e2e-test.sh` -- full, end-to-end functional test suite using Go CLI client utils (default client: `/opt/arkfile/bin/arkfile-client`)

- Optional parity check with a standalone-built client (after `sudo bash scripts/setup/build-client.sh`): `./scripts/testing/e2e-test.sh --client-path /opt/arkfile-cli/arkfile-client`

- Register a new user, e.g. `USERNAME00`, locally in the browser via: https://localhost:8443/ [Get Started]

- Approve the new user using the `arkfile-admin` Go CLI tool:

- Login as arkfile-dev-admin:

```
TOTP_CODE=$(/opt/arkfile/bin/arkfile-client generate-totp --secret "ARKFILEPKZBXCMJLGB5HM5D2GEVVU32D")
printf 'DevAdmin2025!SecureInitialPassword\n' | /opt/arkfile/bin/arkfile-admin \
  --server-url https://localhost:8443 --tls-insecure \
  login --username arkfile-dev-admin \
  --password-stdin \
  --totp-code "$TOTP_CODE" \
  --save-session
```

Example output:

```
Enter admin password for arkfile-dev-admin: Admin login successful for user: arkfile-dev-admin
Session expires: 2026-04-04 16:04:04
Administrative privileges active
```

- Approve the new user and set a storage quota:

```
/opt/arkfile/bin/arkfile-admin \
  --server-url https://localhost:8443 --tls-insecure \
  approve-user --username USERNAME00 --storage "5GB"
```

Example output:

```
User USERNAME00 approved successfully
Storage limit set to: 5.0 GB
```

- Refresh the browser tab for your user with the 'pending approval'. You should now have full access locally in the browser.

- Alternatively, try logging in using `arkfile-client`:

- Log in as USERNAME00

```
printf 'MyFancyP@ssw0rd-123\n' | /opt/arkfile/bin/arkfile-client \
  --server-url https://localhost:8443 --tls-insecure \
  login --username USERNAME00 \
  --non-interactive \
  --totp-code 012345
```

Example output:

```
Login successful for user: USERNAME00
Session expires: 2026-05-05 17:05:05
```

- List files for USERNAME00

```
/opt/arkfile/bin/arkfile-client \
  --server-url https://localhost:8443 --tls-insecure
  list-files
```

Example output:

```
No files found.
```

## Architecture Overview

### System Components

Arkfile's architecture consists of a client-side web interface, a server-side Go application, and external services for storage and security. The client-side component uses WebAssembly for in-browser encryption and decryption. The server-side application handles user authentication, manages metadata, and interfaces with storage backends.

External services include S3-compatible object storage (SeaweedFS for self-hosted, or any external S3 provider), a distributed rqlite database for metadata, and a Caddy web server for TLS and reverse proxying.

### Directory Structure and Service Users

Arkfile uses a standardized directory structure with dedicated service users. The main application directory is `/opt/arkfile/`, containing subdirectories for binaries, configuration files, application data and logs.

The system operates with the `arkfile` user for running services, and the `arkfile` group for resource access. This separation enforces the principle of least privilege and isolates application resources.

### Storage Architecture

Arkfile supports multiple storage backends through a generic S3 interface (`STORAGE_PROVIDER=generic-s3`):

- **SeaweedFS** (default) - Local S3-compatible storage (Apache 2.0 license), single-node or clustered
- **Amazon S3** - AWS native object storage
- **Backblaze B2** - S3-compatible cloud storage
- **Wasabi** - S3-compatible cloud storage
- **Vultr Object Storage** - S3-compatible cloud storage
- **Hetzner Object Storage** - S3-compatible cloud storage (EU-only)
- **IONOS Cloud Object Storage** - S3-compatible cloud storage (US/EU); strong cheap secondary when reads are rare
- **Cloudflare R2** - S3-compatible cloud storage
- **Any S3-compatible provider** - Works with any backend that implements the S3 API

Arkfile performs end-to-end encryption on the client-side before upload. The storage backend receives only opaque encrypted blobs and never sees plaintext file data. No server-side encryption is needed or used.

### Database Architecture

The system uses rqlite, a distributed SQLite database, for all metadata storage. This provides:
- Distributed consensus and replication
- SQLite compatibility with clustering
- High availability with automatic failover
- Consistent data across nodes

## Deployment Methods

Arkfile provides three deployment scripts for different use cases:

### dev-reset.sh (Development)

**Best for:** Local development and iterative testing

Requires Bun 1.3.x (last Zig-built line, currently 1.3.14) already installed on the host. See Local Dev Test Setup above.

```bash
sudo ./scripts/dev-reset.sh
```

**What you get:**
- Working HTTPS interface at https://localhost:8443
- Local SeaweedFS storage (S3 gateway on port 9332, localhost only)
- Single-node rqlite database
- All cryptographic keys generated fresh
- Dev admin user (`arkfile-dev-admin`) auto-created
- Ready for immediate testing with `e2e-test.sh`

### local-deploy.sh (Self-Hosted Single Node)

**Best for:** Personal/small-team self-hosted deployments

```bash
sudo ./scripts/local-deploy.sh
```

**What you get:**
- Production-grade single-node deployment
- SeaweedFS local storage with proper data directories
- TLS certificates (self-signed or Let's Encrypt via Caddy)
- Admin bootstrap flow for first admin account creation
- Systemd services for all components

### test-deploy.sh (Beta/Staging)

**Best for:** Beta testing, staging environments, pre-production validation

```bash
sudo ./scripts/test-deploy.sh
```

**What you get:**
- Multi-user beta deployment
- External DNS and TLS via Caddy
- Comprehensive health checks and monitoring
- Production-equivalent security configuration

### Manual Step-by-Step Setup

**Best for:** Custom configurations, learning the system

```bash
# Foundation setup (users, directories, keys)
./scripts/setup/00-setup-foundation.sh

# Add services manually
sudo ./scripts/setup/05-setup-seaweedfs.sh
sudo ./scripts/setup/06-setup-rqlite-build.sh

# Build and deploy
./scripts/setup/build.sh
./scripts/setup/deploy.sh
```

## CRITICAL PRODUCTION SECURITY NOTICE

### Dev Admin Accounts
The following accounts are **DEVELOPMENT ONLY** and are automatically blocked in production:
- `arkfile-dev-admin`
- `test-admin`
- `dev-admin`

### Production Deployment Checklist
- [ ] Set `ENVIRONMENT=production`
- [ ] Update `ADMIN_USERNAMES` with production admin accounts only. This list does not grant admin access. The account's admin flag does
- [ ] Sign in again with `arkfile-admin` on the server after deploying admin session confinement. Admin routes are not reachable through the public site
- [ ] Remove all dev admin accounts from environment variables
- [ ] Verify deployment scripts pass admin validation
- [ ] Test admin functionality with production accounts

## Production Deployment

### System Requirements

**Hardware Requirements:**
- **Minimum**: 2 vCPU, 4GB RAM, 20GB storage
- **Recommended**: 4 vCPU, 8GB RAM, 100GB SSD storage
- **High Load**: 8+ vCPU, 16GB+ RAM, 500GB+ NVMe storage

**Operating System Support:**
- **Linux**: Debian, Ubuntu, Alma/Rocky Linux, RHEL, Fedora, Alpine
- **BSD**: FreeBSD, OpenBSD
- **Architecture**: x86_64 (amd64)

**Network Requirements:**
- **Ports**: 8080 (HTTP), 8443 (HTTPS/TLS), 4001 (rqlite, localhost only), 9332 (SeaweedFS S3, localhost only)
- **Outbound**: Access to package repositories
- **DNS**: Proper FQDN resolution for TLS certificates

### Prerequisites

**Go Installation:**

Arkfile requires Go 1.27.5 or later, which is the `go` line in `go.mod`. Distro packages are often older than that. Use the manual install below when `go version` reports anything earlier.

**Option 1: Package Manager (Recommended)**
```bash
# Debian/Ubuntu
sudo apt update && sudo apt install golang-go

# Alpine Linux
sudo apk add go

# Alma/RHEL/Rocky Linux
sudo dnf install golang

# Fedora
sudo dnf install golang

# FreeBSD
sudo pkg install go

# OpenBSD
sudo pkg_add go

# Verify installation
go version
```

**Option 2: Manual Install (Latest Version)**
```bash
# Install Go 1.27.5 or later (the `go` line in go.mod)
wget https://go.dev/dl/go1.27.5.linux-amd64.tar.gz
sudo tar -C /usr/local -xzf go1.27.5.linux-amd64.tar.gz

# Add Go to PATH for manual installs
echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.bashrc
source ~/.bashrc

# Verify installation
go version
```

**Note:** Arkfile's build system automatically detects Go installations from package managers or manual installs. No PATH configuration needed for package manager installations.

**System Dependencies:**
```bash
# Debian/Ubuntu
sudo apt update && sudo apt install -y \
  curl wget git build-essential pkg-config cmake perl python3 \
  autoconf automake libtool \
  sqlite3 openssl ca-certificates \
  libudev-dev libatomic1 tar gzip

# RHEL 9 / AlmaLinux 9 / Rocky Linux 9
# Note: system python3 is 3.9; emsdk needs Python 3.10+ so install python3.11
sudo dnf install -y \
  curl wget git gcc gcc-c++ make cmake pkgconf perl python3.11 \
  autoconf automake libtool \
  sqlite openssl ca-certificates \
  systemd-devel libatomic tar gzip

# Fedora (python3 is already 3.10+)
sudo dnf install -y \
  curl wget git gcc gcc-c++ make cmake pkgconf perl python3 \
  autoconf automake libtool \
  sqlite openssl ca-certificates \
  systemd-devel libatomic tar gzip

# Alpine Linux
sudo apk add --no-cache \
  curl wget git gcc musl-dev make cmake pkgconf-dev perl python3 \
  autoconf automake libtool \
  sqlite openssl ca-certificates \
  eudev-dev libatomic linux-headers tar gzip
```

libsodium is **vendored** under `vendor_c/jedisct1/libsodium` and built statically by `scripts/setup/build-libopaque.sh`. Do not install host `libsodium-dev` / `libsodium-devel` for Arkfile builds; a system shared libsodium can incorrectly end up as a dynamic CLI dependency when pkg-config is involved. Autotools (`autoconf`, `automake`, `libtool`) are required to build the vendored libsodium archive.

**CLI MFA / FIDO build notes:**
- `arkfile-client` and `arkfile-admin` statically link vendored `libfido2`, `libcbor`, `zlib`, OpenSSL `libcrypto`, and the OPAQUE C stack (`libopaque`, `liboprf`, libsodium). The server binary does not link the FIDO stack and remains fully static.
- **CLI link model (Linux):** vendored C libraries are linked with `-Wl,-Bstatic`; OS libraries (`libudev`, `libcap` on systemd, `libc`, `libpthread`, etc.) are linked dynamically via `-Wl,-Bdynamic`. There is no `libudev.a` on glibc distros, so CLIs cannot be fully static when FIDO is enabled.
- **Build host:** `perl` (OpenSSL configure), `pkg-config`, autotools (vendored libsodium), and Linux **libudev development headers** (`libudev-dev` on Debian/Ubuntu, `libudev-dev` or `libeudev-dev` on Devuan 6 Excalibur, `systemd-devel` on RHEL/Fedora, `libudev-devel` on openSUSE/SLES, `systemd` on Arch, `eudev-dev` on Alpine) are required when compiling the CLIs.
- **CLI runtime (Linux):** USB security keys need `libudev.so.1` at runtime (and `libcap.so.2` on systemd/RHEL-family, pulled in by libudev). Install the runtime package if missing (`libudev1` / `systemd-libs` / `eudev` / Arch `systemd`).
- Vendored FIDO libraries for the full-stack deploy path install under `/var/tmp/arkfile-build/c-libs/fido/<platform>/lib/` (e.g. `linux-amd64/lib/`). CMake is forced to `CMAKE_INSTALL_LIBDIR=lib` (and OpenSSL `--libdir=lib`) so RHEL/Alma/Fedora hosts do not land archives in `lib64/`. Stale caches are rebuilt automatically when the platform stamp changes.

**Standalone `arkfile-client` build (Group A glibc Linux amd64):**

The full-stack path (`dev-reset.sh` / `build.sh`) remains the primary proven way to build and deploy Arkfile on Linux, including the client under `/opt/arkfile/bin/arkfile-client`. A separate entrypoint builds only the portable CLI without SeaweedFS, rqlite, TypeScript, WASM, or a destructive reset:

```bash
# From the Arkfile repo root on Debian, Ubuntu, Devuan 6, RHEL/Alma/Rocky/Fedora, openSUSE/SLES, or Arch (amd64):
sudo bash scripts/setup/build-client.sh
```

- Build workspace: `/tmp/arkfile-client-build` (not `/var/tmp/arkfile-build`). Opaque/libsodium `.a` files may still be written in-tree under `vendor_c/` as with the deploy build; FIDO artifacts and the finished binary use the client build root.
- Install path: `/opt/arkfile-cli/arkfile-client` (does not overwrite `/opt/arkfile/bin/arkfile-client`).
- `dev-reset.sh` must not remove `/tmp/arkfile-client-build` or `/opt/arkfile-cli`.
- Version output embeds release version and short git commit: `/opt/arkfile-cli/arkfile-client -V`
- Prove parity after a normal `dev-reset` + e2e baseline: `bash scripts/testing/e2e-test.sh --client-path /opt/arkfile-cli/arkfile-client` (`arkfile-admin` always stays `/opt/arkfile/bin/arkfile-admin`; `--client-path` rejects `/tmp`).
- Alpine, macOS, FreeBSD client, OpenBSD, and Windows client packaging are not covered by this Group A path yet. A green Devuan client build does not mean Arkfile server deploy on Devuan is supported. See `docs/wip/cli-builder.md`.

**Standalone `arkfile-backup-key` build (static `CGO_ENABLED=0` offline tool):**

To build only the static offline system-backup key ceremony and recovery tool without compiling the server, C libraries, TypeScript, or WASM:

```bash
sudo bash scripts/setup/build-backup-key.sh
```

- Build workspace: `/tmp/arkfile-backup-key-build` (not `/var/tmp/arkfile-build`).
- Install path: `/opt/arkfile-cli/arkfile-backup-key` (does not overwrite `/opt/arkfile/bin/arkfile-backup-key`; `scripts/setup/build.sh` calls the same script with `--output` for full-stack builds).
- `dev-reset.sh` must not remove `/tmp/arkfile-backup-key-build` or `/opt/arkfile-cli`.
- Prove parity against a local dev deployment: `sudo bash scripts/testing/backup-restore-test.sh --backup-key-path /opt/arkfile-cli/arkfile-backup-key` (`--backup-key-path` rejects `/tmp`).

**WASM / Emscripten (libopaque.js) Python note:**
- Building the browser OPAQUE WASM module installs Emscripten `EMSCRIPTEN_VERSION` (currently 6.0.3, set in `scripts/setup/build-config.sh`) via `vendor/emsdk`, which requires **Python 3.10 or newer**. The emsdk checkout is pinned to the emsdk tag that matches `EMSCRIPTEN_VERSION`.
- Non-production builds reuse existing `client/static/js/libopaque.js` artifacts only when the WASM build stamp (`/var/tmp/arkfile-build/wasm/libopaque-wasm-build.stamp`) matches the current Emscripten version, libopaque/liboprf/libsodium.js sources, trace defines, and WASM build script; otherwise the WASM library is rebuilt. Production builds always rebuild it.
- Deploy and build scripts call `ensure_emsdk_python` (in `scripts/setup/build-config.sh`), which prefers `python3.13` .. `python3.10`, then a new-enough `python3`, and exports `EMSDK_PYTHON` for emsdk.
- On RHEL/Alma/Rocky 9, install `python3.11` (or newer). The default `/usr/bin/python3` (3.9) is not sufficient.
- On Linux, emsdk's prebuilt Binaryen tools require `libatomic.so.1` (`libatomic1` on Debian/Ubuntu/Devuan and openSUSE/SLES, `libatomic` on RHEL/Alma/Rocky/Fedora and Alpine, or `gcc-libs` on Arch). Build scripts also execute the pinned `wasm-opt` before compiling libsodium so loader incompatibilities fail early.

**TypeScript host tool (required for full-stack builds):**

Every full-stack path (`dev-reset.sh`, `local-deploy.sh`, `prod-deploy.sh`, `test-deploy.sh`) compiles the browser frontend with Bun. Scripts do not install it. Install the last Zig-built release (1.3.14). Do not use Bun 1.4 or later (the Rust rewrite), and do not run `bun upgrade`.

```bash
# Install Bun 1.3.14 (last Zig-built release)
curl -fsSL https://bun.sh/install | bash -s "bun-v1.3.14"
source ~/.bashrc

# Verify: must print 1.3.14 (build scripts accept any 1.3.x)
bun --version
```

`sudo` does not inherit a per-user `~/.bun/bin`; the build scripts search that path, but Bun itself must already exist.

### Configuration

**Environment Configuration:**

Arkfile uses environment variables loaded from `/opt/arkfile/etc/secrets.env`. The deployment scripts (`dev-reset.sh`, `local-deploy.sh`, `test-deploy.sh`) generate this file automatically with appropriate values.

Key configuration variables:

```bash
# Storage Configuration (Generic S3 with local SeaweedFS)
STORAGE_PROVIDER=generic-s3
S3_ENDPOINT=http://localhost:9332
S3_ACCESS_KEY=arkfile-dev
S3_SECRET_KEY=<randomly-generated>
S3_BUCKET=arkfile-dev
S3_REGION=us-east-1
S3_FORCE_PATH_STYLE=true
S3_USE_SSL=false

# Database Configuration
DATABASE_TYPE=rqlite
RQLITE_ADDRESS=http://localhost:4001
RQLITE_USERNAME=<configured-user>
RQLITE_PASSWORD=<randomly-generated>

# TLS Configuration
TLS_ENABLED=true
TLS_PORT=8443
TLS_CERT_FILE=/opt/arkfile/etc/keys/tls/arkfile/server.crt
TLS_KEY_FILE=/opt/arkfile/etc/keys/tls/arkfile/server.key
```

The public Terms and Privacy pages identify the responsible party as `the operator of <ARKFILE_DOMAIN>` by default. Set `LEGAL_ENTITY_NAME` to show a specific individual or organization instead. `ARKFILE_ADMIN_CONTACT`, when non-empty, is also shown on both pages.

```bash
# Public legal identity (optional)
LEGAL_ENTITY_NAME=Example Organization LLC
ARKFILE_ADMIN_CONTACT=admin@example.com
```

First-time VPS and local deployments accept `--legal-entity-name <name>` and `--admin-contact <contact>` and write both values to `secrets.env`. Production, test, and local update scripts preserve the existing `secrets.env`; edit these values there before running the appropriate update script when changing an existing deployment. The updated service reads the values at startup.

SeaweedFS S3 credentials are also stored in `/opt/arkfile/etc/seaweedfs-s3.json`, which is generated by the deployment scripts alongside `secrets.env`.

**Bitcoin and Monero Invoice Top-Ups (Bitcart):**

Arkfile can create top-up invoices on a Bitcart instance that you run. Top-ups are off by default. See `docs/bitcart-setup.md` for the full operator guide: installing Bitcart on its own host, the store settings Arkfile depends on, verifying the token, and testing on a test network first. To enable them on an existing deployment, add these values to `secrets.env` and run the matching update script (`prod-update.sh`, `test-update.sh`, or `local-deploy.sh` for a local instance):

```bash
ARKFILE_PAYMENTS_ENABLED=true
ARKFILE_MIN_TOP_UP_USD=0.50
ARKFILE_MAX_TOP_UP_USD=1000.00
# Merchants API base URL (in Bitcart one-domain mode this ends in /api)
ARKFILE_BITCART_API_URL=https://pay.example.com/api
# Base that serves the checkout page; Arkfile links users to <base>/i/<invoice id>.
# Without Bitcart's checkout component this is usually https://pay.example.com/admin
ARKFILE_BITCART_CHECKOUT_URL=https://pay.example.com
# API token with only invoice_management, created by the store owner
ARKFILE_BITCART_API_TOKEN=<token>
ARKFILE_BITCART_STORE_ID=<store id>
```

Both URLs must use HTTPS unless they point at loopback (`127.0.0.1`, `localhost`, `::1`). Startup fails with a clear error if any value is missing or invalid. Bitcart must be able to reach `https://<your Arkfile domain>/api/webhooks/bitcart`; Arkfile passes this URL on each invoice, so nothing needs to be configured in Bitcart for it. In the Bitcart store settings, set the store currency to USD, set the transaction speed to at least 1 confirmation (the default of 0 marks invoices complete on an unconfirmed payment), set the underpaid percentage to 0, and turn off both the email requirement and anonymous invoice creation. Arkfile credits only invoices that Bitcart marks complete, and refuses invoices whose on-chain payment methods require zero confirmations. After the update, run `arkfile-admin payments check` on the Arkfile server to confirm the token and store settings. The first start after this update migrates the `payment_invoices` table in place (adding the `confirming` status and the `last_checked_at` column); existing rows are kept.

`dev-reset.sh` enables top-ups against a local Bitcart mock (`scripts/testing/bitcart-mock.go` on `127.0.0.1:8989`) that `e2e-test.sh` starts and stops. Outside an e2e run, creating an invoice on a dev instance returns 502 unless you start the mock yourself with `go run scripts/testing/bitcart-mock.go`.

**External S3 Provider Configuration:**

For external S3-compatible providers, set `STORAGE_PROVIDER` and the appropriate credentials in `secrets.env`:

```bash
# Backblaze B2
STORAGE_PROVIDER=backblaze
BACKBLAZE_ENDPOINT=s3.us-west-002.backblazeb2.com
BACKBLAZE_KEY_ID=your-access-key
BACKBLAZE_APPLICATION_KEY=your-secret-key
BACKBLAZE_BUCKET_NAME=your-bucket

# Amazon S3
STORAGE_PROVIDER=aws-s3
AWS_REGION=us-west-2
AWS_ACCESS_KEY_ID=your-access-key-id
AWS_SECRET_ACCESS_KEY=your-secret-access-key
AWS_S3_BUCKET_NAME=your-s3-bucket
```

## TLS Configuration

### Certificate Generation

**Development Certificates:**
```bash
# Generate self-signed certificates (local/LAN)
sudo ./scripts/setup/04-setup-tls-certs.sh
```

**Production Certificates:**
Production VPS deployments use Caddy with Let's Encrypt (DNS-01 via deSEC) from `scripts/prod-deploy.sh` / `scripts/prod-update.sh`. Do not use the local self-signed TLS setup scripts for public domains.
```bash
# Example first-time production deploy (see AGENTS.md)
sudo bash scripts/prod-deploy.sh --domain yourdomain.com --desec-token <token> --admin-username <name>
```

### Certificate Architecture

**Directory Structure:**
```
/opt/arkfile/etc/keys/tls/
├── ca/                     # Certificate Authority
├── arkfile/                # Main application certificates
├── rqlite/                 # Database TLS certificates
├── seaweedfs/              # Storage TLS certificates
└── backup/                 # Certificate backups
```

**Modern Cryptographic Standards:**
- **Key Algorithm**: ECDSA P-384 (secp384r1)
- **Signature Algorithm**: ECDSA-SHA384
- **Arkfile TLS**: Caddy and Arkfile's direct HTTPS listener require TLS 1.3 and accept only `X25519MLKEM768` (hybrid post-quantum) or `secp384r1` (classical P-384 fallback) for key exchange. Clients that support neither group cannot connect.
- **Cipher Suites**: TLS 1.3 defaults (AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305)

### Certificate Management

`scripts/setup/04-setup-tls-certs.sh` creates a P-384 local CA and P-384 service certificates on fresh setups. Caddy uses Let's Encrypt for public certificates. The VPS update scripts apply the TLS group policy without replacing existing certificate files, keys, or trust anchors.

To inspect a local certificate:
```bash
openssl x509 -in /opt/arkfile/etc/keys/tls/arkfile/server.crt -noout -dates -subject
```

After updating the test VPS, verify each negotiated group with OpenSSL 3.5 or later:

```bash
openssl s_client -connect test.arkfile.net:443 -servername test.arkfile.net -verify_hostname test.arkfile.net -verify_return_error -tls1_3 -groups X25519MLKEM768 -brief </dev/null
openssl s_client -connect test.arkfile.net:443 -servername test.arkfile.net -verify_hostname test.arkfile.net -verify_return_error -tls1_3 -groups P-384 -brief </dev/null
```

Both should connect. The same probe offering only `X25519` or only `P-256` should fail. For a local developer deployment, use `-connect localhost:8443 -servername localhost -verify_hostname localhost` and the local CA with `-CAfile /opt/arkfile/etc/keys/tls/ca/ca.crt`.

## Administrative Validation

### Post-Deployment Validation

**Automated Validation:**
```bash
# Quick health check
./scripts/maintenance/health-check.sh
```

**Manual Validation Steps:**

1. **System Health:**
```bash
# Check service status
sudo systemctl status arkfile
sudo systemctl status rqlite
sudo systemctl status seaweedfs

# Verify health endpoint
curl -sk https://localhost:8443/readyz | jq '.'
```

2. **Web Interface Access:**
   - Navigate to `https://localhost:8443`
   - Verify page loads with "Private File Vault" title
   - Check browser console for JavaScript errors

3. **User Registration Test:**
   - Click "Get Started" on web interface
   - Enter test credentials
   - Verify registration success and password meets requirements

4. **File Operations Test:**
   - Upload a test file
   - Verify file encryption (shows lock icon)
   - Download and verify content matches original

### Real-World User Flow Testing

**Complete User Workflow:**

1. **Create Test File:**
```bash
echo "Hello Arkfile! Test file for validation." > ~/test-file.txt
```

2. **Upload and Encrypt:**
   - Use web interface to upload file
   - Select "Use my account password"

3. **Download and Decrypt:**
   - Click download on uploaded file
   - Enter account password
   - Verify downloaded file matches original

4. **File Sharing Test:**
   - Click "Share" on uploaded file
   - Set a share password
   - Copy generated share link
   - Open incognito browser window
   - Visit share link, enter share password, verify file downloads

5. **TOTP Multi-Factor Authentication Test:**
   - Navigate to user settings or account page
   - Enable TOTP by scanning QR code with authenticator app
   - Complete TOTP setup by entering verification code
   - Log out and log back in to verify TOTP requirement
   - Test backup codes for account recovery

### Backend Verification

**Database Verification:**
```bash
# Check user count
curl -u "dev-user:$RQLITE_PASSWORD" \
  'http://localhost:4001/db/query?q=SELECT+COUNT(*)+FROM+users'
```

**Storage Verification:**
```bash
# Check SeaweedFS S3 gateway status
curl http://localhost:9332/status

# List storage objects
ls -la /opt/arkfile/var/lib/seaweedfs/data/
```

**Key Verification:**
```bash
# Verify OPAQUE server keys
ls -la /opt/arkfile/etc/keys/opaque/

# JWT signing keys are stored in system_keys via KeyManager (not on-disk files)
```

## Maintenance and Operations

### Regular Tasks

**Daily:**
```bash
# Health check
./scripts/maintenance/health-check.sh

# Check service logs
sudo journalctl -u arkfile --since "24 hours ago"
```

**Weekly:**
```bash
# Verify automated system backup status and pull latest encrypted archive off-host
sudo /opt/arkfile/bin/arkfile-admin backup status
sudo /opt/arkfile/bin/arkfile-admin backup list
```

**Monthly:**
```bash
# System updates
sudo apt update && sudo apt upgrade

# Check for dependency updates
./scripts/maintenance/check-updates.sh
```

### Encrypted System Backup and Disaster Recovery

Arkfile provides unattended server-local encrypted backups that capture a hot, consistent rqlite SQLite snapshot together with `/opt/arkfile/etc/secrets.env`, `/opt/arkfile/etc/keys/user-secret-master.bin`, `/opt/arkfile/etc/rqlite-auth.json`, `/opt/arkfile/etc/seaweedfs-s3.json` (when present), `/var/lib/caddy/caddy-env`, `/etc/caddy/Caddyfile`, and internal TLS material. Each `.arksysbackup` archive is encrypted on the server to a stored hybrid post-quantum public key (`ML-KEM-1024 + ECDH P-384` with chunked `AES-256-GCM`) so the running server never retains decryption capability.

**1. Generate the public recipient key (offline airgapped/Tails ceremony recommended for production):**
```bash
# Copy the static CGO_ENABLED=0 binary /opt/arkfile/bin/arkfile-backup-key
# (or /opt/arkfile-cli/arkfile-backup-key from sudo bash scripts/setup/build-backup-key.sh)
# to an offline/Tails machine.
# Option A -- physical five-dice rolls mapped to the embedded EFF Large Wordlist (12 words default, up to 20 via --words):
./arkfile-backup-key keygen --dice --out ./recipient.json

# Option B -- interactive terminal prompt with echo disabled (32+ char 4-class password or 12+ EFF words):
./arkfile-backup-key keygen --out ./recipient.json

# Install ONLY recipient.json on the server (0600 root:root) and confirm the short fingerprint:
sudo install -m 600 -o root -g 0 ./recipient.json /etc/arkfile-backup/recipient.json
sudo /opt/arkfile/bin/arkfile-admin backup status

# Home-lab / local VM convenience alternative (prompts with echo disabled, or add --dice):
sudo /opt/arkfile/bin/arkfile-admin backup init
```

**2. Enable weekly automated backups and off-host SCP/SFTP pull:**
```bash
# Enable the weekly timer (keeps the 3 newest archives in /var/backups/arkfile by default)
sudo systemctl enable --now arkfile-backup.timer

# Trigger an immediate encrypted backup (for example before running prod-update.sh or after key rotation)
sudo /opt/arkfile/bin/arkfile-admin backup run

# Grant your SSH login user (never the arkfile service user) read access to /var/backups/arkfile:
sudo usermod -aG arkfile-backup <your-ssh-user>

# Pull encrypted archives + SHA-256 sidecars to another machine you control and verify:
scp <your-ssh-user>@<host>:'/var/backups/arkfile/arkfile-backup-*' ./offhost-backups/
(cd ./offhost-backups && sha256sum -c *.sha256)
```

Local archives stored only on the VPS protect against database corruption, accidental deletion, or failed updates -- NOT against disk or VPS loss. Pull `.arksysbackup` archives off-host regularly via `scp`/`sftp`. Optional settings (`BACKUP_DIR`, `BACKUP_KEEP_COUNT`, `BACKUP_MIN_FREE_MB`, `BACKUP_MIN_FREE_PERCENT`, `BACKUP_INCLUDE_INTERNAL_TLS`) can be placed in `/etc/arkfile-backup/backup.env` (`0600 root:root`).

**3. Periodic verification and disaster-recovery restore:**
```bash
# Offline verification drill (validates passphrase, AEAD tags, whitelist, and manifest without writing plaintext):
./arkfile-backup-key verify --in ./arkfile-backup-example.com-20261210-033000Z.arksysbackup

# Two-stage restore (passphrase never enters the server):
./arkfile-backup-key decrypt --in ./arkfile-backup-example.com-20261210-033000Z.arksysbackup --out ./recovered-bundle
# Copy ./recovered-bundle into root-only tmpfs /run/arkfile-restore (mode 0700) on the target host, then:
sudo /opt/arkfile/bin/arkfile-admin backup restore --from /run/arkfile-restore --dry-run
sudo /opt/arkfile/bin/arkfile-admin backup restore --from /run/arkfile-restore --confirm --cleanup-staging
```

### Monitoring

**Health Monitoring:**
```bash
# Readiness endpoint
curl -sk https://localhost:8443/readyz

# Liveness endpoint
curl -sk https://localhost:8443/healthz
```

**Log Monitoring:**
```bash
# Application logs
sudo journalctl -u arkfile -f

# Database logs
sudo journalctl -u rqlite -f

# Storage logs
sudo journalctl -u seaweedfs -f
```

## Troubleshooting

### Common Issues

**Service Won't Start:**
```bash
# Check service status
sudo systemctl status arkfile
sudo journalctl -u arkfile -f

# Check port availability
sudo ss -tlnp | grep -E '8080|8443'
```

**Database Connection Issues:**
```bash
# Test rqlite connectivity
curl http://localhost:4001/status

# Check database service
sudo systemctl status rqlite

# Verify database permissions
sudo -u arkfile ls -la /opt/arkfile/var/lib/rqlite/
```

**TLS Certificate Issues:**
```bash
# Check certificate expiration
openssl x509 -in /opt/arkfile/etc/keys/tls/arkfile/server.crt -noout -dates

# Test TLS connection
openssl s_client -connect localhost:8443
```

**File Upload/Download Issues:**
```bash
# Check SeaweedFS service
sudo systemctl status seaweedfs

# Verify storage is accessible
curl http://localhost:9332/status

# Check storage data directory
sudo -u arkfile ls -la /opt/arkfile/var/lib/seaweedfs/data/
```

### Performance Issues

**Resource Usage:**
```bash
# Monitor system resources
htop
df -h

# Check memory usage
free -h
```

**Database Performance:**
```bash
# Check database size
du -sh /opt/arkfile/var/lib/rqlite/
```

### Emergency Procedures

**Service Recovery:**
```bash
# Emergency restart
sudo systemctl stop arkfile
sudo systemctl start arkfile

# Check service health
./scripts/maintenance/health-check.sh
```

**Key Compromise Response:**
```bash
# Execute emergency procedures
./scripts/maintenance/emergency-procedures.sh

# User-secret master rotation -- see docs/security.md Key Rotation Procedures
```

### Getting Help

**Debug Information:**
```bash
# Check system health
./scripts/maintenance/health-check.sh

# Validate deployment
./scripts/maintenance/validate-deployment.sh

# Review logs
sudo journalctl -u arkfile --since "1 hour ago"
```

**File Locations:**
- **Binary**: `/opt/arkfile/bin/arkfile`
- **Configuration**: `/opt/arkfile/etc/secrets.env`
- **S3 Auth**: `/opt/arkfile/etc/seaweedfs-s3.json`
- **Keys**: `/opt/arkfile/etc/keys/`
- **Data**: `/opt/arkfile/var/lib/`
- **Logs**: `/opt/arkfile/var/log/`

## Quick Reference

### Essential Commands

```bash
# Service management
sudo systemctl {start|stop|restart|status} arkfile

# Health checks
curl -sk https://localhost:8443/readyz
./scripts/maintenance/health-check.sh

# Security operations
./scripts/maintenance/security-audit.sh
sudo /opt/arkfile/bin/arkfile-admin backup status
```

### Success Criteria

**System is ready when:**
- All services show "active (running)" status
- Readiness endpoint (`/readyz`) returns `{"status":"ready"}`
- User can register with OPAQUE authentication
- File upload, encryption, and download work correctly
- File sharing links work in incognito mode
- Backend verification commands show expected data

For security details, see [Security Guide](security.md). For API integration, see [API Reference](api.md).
