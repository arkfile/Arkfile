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

- Register a new user, e.g. `username00`, locally in the browser via: https://localhost:8443/ [Register]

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
  approve-user --username username00 --storage "5GB"
```

Example output:

```
User username00 approved successfully
Storage limit set to: 5.0 GB
```

- Refresh the browser tab for your user with the 'pending approval'. You should now have full access locally in the browser.

- Alternatively, try logging in using `arkfile-client`:

- Log in as username00

```
printf 'MyFancyP@ssw0rd-123\n' | /opt/arkfile/bin/arkfile-client \
  --server-url https://localhost:8443 --tls-insecure \
  login --username username00 \
  --password-stdin \
  --non-interactive \
  --totp-code 012345
```

Example output:

```
Login successful for user: username00
Session expires: 2026-05-05 17:05:05
```

- List files for username00

```
/opt/arkfile/bin/arkfile-client \
  --server-url https://localhost:8443 --tls-insecure \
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

Arkfile provides four deployment entrypoints for initial setup and three matching update scripts for applying code changes to an existing deployment without touching data, keys, or configuration. Install the host prerequisites (Go 1.27.5+, system packages, and Bun 1.3.14) listed under **Production Deployment -> Prerequisites** below before running any full-stack deploy script.

| Workflow | First-time setup | Later updates (preserves data) | Notes |
|----------|------------------|--------------------------------|-------|
| Local dev / testing | `sudo ./scripts/dev-reset.sh` | Re-run `dev-reset.sh` (destructive) | Wipes all data and keys; seeds `arkfile-dev-admin` |
| Local / LAN self-hosted | `sudo bash scripts/local-deploy.sh --admin-username <name>` | `sudo bash scripts/local-update.sh` | Self-signed TLS on port 8443, no Caddy, admin bootstrap |
| Test / staging VPS | `sudo bash scripts/test-deploy.sh --domain <domain> --admin-username <name>` | `sudo bash scripts/test-update.sh` | Caddy + Let's Encrypt (DNS-01 via deSEC), admin bootstrap |
| Production VPS | `sudo bash scripts/prod-deploy.sh --domain <domain> --admin-username <name>` | `sudo bash scripts/prod-update.sh` | Caddy + Let's Encrypt (DNS-01 via deSEC), admin bootstrap |

Never run `local-deploy.sh`, `test-deploy.sh`, or `prod-deploy.sh` to update a populated deployment. Those scripts are for first-time provisioning (and prompt for explicit `REINSTALL` confirmation to wipe if an existing deployment is detected). Always use `local-update.sh`, `test-update.sh`, or `prod-update.sh` for upgrades.

### dev-reset.sh (Development)

**Best for:** Local development and iterative end-to-end testing.

Requires Bun 1.3.x (last Zig-built line, currently 1.3.14) already installed on the host. See Local Dev Test Setup above.

```bash
sudo ./scripts/dev-reset.sh
```

**What you get:**
- Working HTTPS interface at `https://localhost:8443`
- Local SeaweedFS storage (S3 gateway on `127.0.0.1:9332`)
- Single-node rqlite database (`127.0.0.1:4001`, user `dev-user`)
- Fresh cryptographic keys, debug mode, WASM trace logging, and `ADMIN_DEV_TEST_API_ENABLED=true`
- Dev admin user (`arkfile-dev-admin`) auto-created and ready for `e2e-test.sh`

### local-deploy.sh (Local / LAN Self-Hosted)

**Best for:** Personal or small-team self-hosted deployments on a local machine or LAN without a public domain or Caddy.

```bash
sudo bash scripts/local-deploy.sh \
  --admin-username <name> \
  --admin-contact <email> \
  --legal-entity-name "<operator name>"
```

**Key options:**
- `--admin-username <name>` (required) -- username for the initial admin bootstrap (10-50 chars, lowercase letters/digits/`_` `-` `.` `,`)
- `--admin-contact <contact>` -- contact shown to users and on Terms/Privacy pages (recommended)
- `--legal-entity-name <name>` -- legal operator name shown on Terms and Privacy pages
- `--storage-backend <type>` -- default `local-seaweedfs`; also supports `wasabi`, `backblaze`, `vultr`, `hetzner`, `ionos`, `cloudflare-r2`, `aws-s3`, and `generic-s3` (credentials are prompted interactively when an external backend is chosen)
- `--bind-address <ip>` -- bind address (default `0.0.0.0`), `--tls-port <port>` (default `8443`), `--http-port <port>` (default `8080`)
- `--add-ip <ip>` -- repeatable extra IP added to the self-signed TLS certificate SANs (for example a LAN or tailnet IP)
- `--force-rebuild-all` / `--force-rebuild-rqlite` -- force rebuilding cached C libraries or rqlite

**What you get:**
- Production-like single-node deployment (debug mode off, WASM trace logging off, dev/test API disabled)
- Direct HTTPS on port `8443` with a locally generated P-384 CA and self-signed certificate (no Caddy)
- Local SeaweedFS storage (unless an external S3 backend was chosen) and single-node rqlite (`local-user`)
- Systemd services (`arkfile`, `rqlite`, and `seaweedfs` when local) plus an admin bootstrap token at `/opt/arkfile/etc/keys/bootstrap-token.bin`

### prod-deploy.sh and test-deploy.sh (Public VPS with Caddy)

**Best for:** Internet-facing production (`prod-deploy.sh`) or staging/test (`test-deploy.sh`) VPS deployments with a real domain and automated TLS via Caddy + Let's Encrypt (DNS-01 through deSEC). Both scripts share `scripts/setup/vps-first-deploy.sh` and differ only in their profile defaults (for example rqlite user `arkfile-db` vs `test-user` and SeaweedFS bucket `arkfile` vs `arkfile-test`).

**Before running on a fresh VPS:**
- Point your domain's DNS `A` record to the VPS's public IPv4 address (the script checks public IP vs resolved `A` record and aborts on mismatch)
- Have a deSEC API token ready for DNS-01 ACME certificate issuance (do not pass `--desec-token` on the command line -- the script prompts for it securely after host checks)
- Ensure TCP ports `80` and `443` are free
- Have `ufw` (Debian/Ubuntu) or `firewalld` (RHEL/AlmaLinux/Rocky/Fedora) installed so the script can lock inbound traffic down to SSH, HTTP, and HTTPS -- or pass `--external-firewall-confirmed` if you enforce firewalling in your VPS provider's cloud firewall instead

```bash
# Production VPS first-time deployment (prompts interactively for deSEC token and any external S3 credentials):
sudo bash scripts/prod-deploy.sh \
  --domain arkfile.example.com \
  --admin-username <name> \
  --admin-contact <email> \
  --legal-entity-name "<operator name>" \
  --acme-email <email>

# Staging / test VPS first-time deployment:
sudo bash scripts/test-deploy.sh \
  --domain test.example.com \
  --admin-username <name>
```

**Additional options:**
- `--storage-backend <type>` -- default `local-seaweedfs`; also supports `wasabi`, `backblaze`, `vultr`, `hetzner`, `ionos`, `cloudflare-r2`, `aws-s3`, and `generic-s3` (the script prompts for bucket/endpoint/region/keys interactively)
- `--acme-email <email>` -- email for Let's Encrypt expiry/account notices
- `--external-firewall-confirmed` -- allow proceeding when neither `ufw` nor `firewalld` is installed locally because an external/cloud firewall is configured
- `--force-rebuild-all` / `--force-rebuild-rqlite` -- force rebuilding cached C libraries or rqlite

**What you get:**
- Hardened production build (`ARKFILE_ENV=production`, `HOST=127.0.0.1`, debug mode off, WASM trace logging off, dev/test API disabled)
- Pinned Caddy binary built with the deSEC DNS module (`xcaddy`), serving HTTPS on port `443` with Let's Encrypt DNS-01 certificates and blocking `/api/admin*` and `/api/bootstrap*` externally with 404
- Local firewall rules (SSH/HTTP/HTTPS only) and SELinux contexts on RHEL-family hosts
- Systemd services (`caddy`, `arkfile`, `rqlite`, and `seaweedfs` when using `local-seaweedfs`) and an admin bootstrap token at `/opt/arkfile/etc/keys/bootstrap-token.bin`

### Admin Bootstrap (Required After First-Time Local, Test, or Prod Deploy)

First-time `local-deploy.sh`, `test-deploy.sh`, and `prod-deploy.sh` runs do not create an admin password automatically. Run all four steps directly on the server over localhost (admin and bootstrap routes refuse proxied or non-loopback connections):

```bash
# 1. Bootstrap the admin account using the generated token (replace <admin-username> and port if changed):
sudo cat /opt/arkfile/etc/keys/bootstrap-token.bin | /opt/arkfile/bin/arkfile-admin \
  --server-url https://localhost:8443 --tls-insecure \
  bootstrap --token-stdin --username <admin-username>

# 2. Enroll MFA for the admin account (TOTP or hardware security key; VPS default is TOTP):
/opt/arkfile/bin/arkfile-admin \
  --server-url https://localhost:8443 --tls-insecure \
  setup-mfa

# 3. Confirm admin login works:
/opt/arkfile/bin/arkfile-admin \
  --server-url https://localhost:8443 --tls-insecure \
  login --username <admin-username>
```

4. Once admin login succeeds, disable bootstrap mode in `/opt/arkfile/etc/secrets.env` by setting `ARKFILE_FORCE_ADMIN_BOOTSTRAP=false`, then restart the service:

```bash
sudo systemctl restart arkfile
```

### Updating an Existing Deployment

After pulling new code in the repository checkout on the host (or after editing `/opt/arkfile/etc/secrets.env`), run the update script that matches how the host was originally deployed. Update scripts rebuild binaries and frontend assets (and pinned Caddy on VPS hosts) and redeploy them in place without wiping rqlite data, storage objects, keys, or `secrets.env`:

```bash
# Existing local-deploy.sh host:
sudo bash scripts/local-update.sh

# Existing test-deploy.sh VPS:
sudo bash scripts/test-update.sh

# Existing prod-deploy.sh VPS:
sudo bash scripts/prod-update.sh
```

Pass `--force-rebuild-all` if you want to discard cached C libraries and rebuild everything from scratch. Run `sudo /opt/arkfile/bin/arkfile-admin backup run` before a production update if encrypted system backups are enabled.

## CRITICAL PRODUCTION SECURITY NOTICE

### Dev Admin Accounts
The following accounts are **DEVELOPMENT ONLY** and are automatically blocked in production:
- `arkfile-dev-admin`
- `test-admin`
- `dev-admin`

### Production Deployment Checklist
- [ ] Confirm `ARKFILE_ENV=production` in `/opt/arkfile/etc/secrets.env`
- [ ] Complete the admin bootstrap and MFA setup, then set `ARKFILE_FORCE_ADMIN_BOOTSTRAP=false` and restart `arkfile`
- [ ] Confirm `ADMIN_USERNAMES` contains production admin accounts only (this is a deployment check that blocks dev-admin names; actual admin privilege comes from the account's `is_admin` flag)
- [ ] Run `arkfile-admin` directly on the server over localhost (admin routes are blocked by Caddy and rejected unless received over a direct loopback connection)
- [ ] Enable encrypted weekly system backups (`arkfile-backup.timer`) and pull `.arksysbackup` archives off-host regularly

## Production Deployment

### System Requirements

**Hardware Requirements:**
- **Minimum**: 2 vCPU, 4GB RAM, 20GB storage
- **Recommended**: 4 vCPU, 8GB RAM, 100GB SSD storage
- **High Load**: 8+ vCPU, 16GB+ RAM, 500GB+ NVMe storage

**Operating System Support:**
- **Supported deploy targets (Linux x86_64 with systemd)**: Debian, Ubuntu, AlmaLinux, Rocky Linux, RHEL, and Fedora
- **Not supported by the full-stack systemd deploy scripts**: Alpine, FreeBSD, OpenBSD, macOS, and Windows (FreeBSD server work is tracked separately in `docs/wip/freebsd-dev.md`)

**Network Requirements:**
- **Public VPS (`prod-deploy.sh` / `test-deploy.sh`)**: TCP `80` and `443` exposed via Caddy; Arkfile binds `127.0.0.1:8443` (and `127.0.0.1:8080`), rqlite binds `127.0.0.1:4001`/`4002`, and local SeaweedFS binds `127.0.0.1:9332`/`9333`/`9334`/`18080`
- **Local / LAN (`local-deploy.sh`)**: TCP `8443` (HTTPS, configurable via `--tls-port`) and `8080` (configurable via `--http-port`) on `--bind-address`; rqlite and SeaweedFS stay on `127.0.0.1`
- **Outbound**: Access to OS package repositories, Go/Caddy/ACME endpoints, and any external S3 backend
- **DNS (VPS)**: Domain `A` record pointing to the VPS public IPv4 address plus a deSEC token for DNS-01 TLS certificates

### Prerequisites

**Go Installation:**

Arkfile requires Go 1.27.5 or later, which is the `go` line in `go.mod`. Distro packages are often older than that. Use the manual install below when `go version` reports anything earlier.

**Option 1: Manual Install from go.dev (Recommended when distro Go is older than 1.27.5)**
```bash
# Install Go 1.27.5 or later (matches the `go` line in go.mod)
wget https://go.dev/dl/go1.27.5.linux-amd64.tar.gz
sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf go1.27.5.linux-amd64.tar.gz

# Add Go to PATH for manual installs
echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.bashrc
source ~/.bashrc

# Verify installation
go version
```

**Option 2: Distro Package Manager (only if the distro ships Go 1.27.5+)**
```bash
# Debian/Ubuntu
sudo apt update && sudo apt install golang-go

# RHEL / AlmaLinux / Rocky Linux / Fedora
sudo dnf install golang

# Verify installation
go version
```

**Note:** Arkfile's deploy scripts automatically detect Go in `PATH`, `/usr/bin/go`, `/usr/local/bin/go`, and `/usr/local/go/bin/go`, and abort early if the version is older than `go.mod`.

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

# RHEL 10 / AlmaLinux 10 / Rocky Linux 10 / Fedora (python3 is already 3.10+)
sudo dnf install -y \
  curl wget git gcc gcc-c++ make cmake pkgconf perl python3 \
  autoconf automake libtool \
  sqlite openssl ca-certificates \
  systemd-devel libatomic tar gzip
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
- Unsigned alpha `arkfile-client` and `arkfile-admin` binaries for GitHub Releases are produced by `bash scripts/setup/package-cli-alpha.sh`. That script writes `clients/releases/alpha/arkfile-client-0.1.0-alpha-linux-x86_64`, `clients/releases/alpha/arkfile-admin-0.1.0-alpha-linux-x86_64`, and updates `SHA256SUMS`. These CLI binaries need glibc 2.34 or later plus `libudev.so.1` at runtime.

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

Arkfile uses environment variables loaded from `/opt/arkfile/etc/secrets.env`. The deployment scripts (`dev-reset.sh`, `local-deploy.sh`, `test-deploy.sh`, `prod-deploy.sh`) generate this file automatically with appropriate values.

Key configuration variables (written by the deploy scripts):

```bash
# Storage Configuration (numbered provider slots; local SeaweedFS example)
STORAGE_PROVIDER_1=generic-s3
STORAGE_PROVIDER_1_ID=generic-s3:arkfile
STORAGE_1_ENDPOINT=http://localhost:9332
STORAGE_1_ACCESS_KEY=arkfile
STORAGE_1_SECRET_KEY=<randomly-generated>
STORAGE_1_BUCKET=arkfile
STORAGE_1_REGION=us-east-1
STORAGE_1_FORCE_PATH_STYLE=true
STORAGE_1_USE_SSL=false

# Database Configuration
DATABASE_TYPE=rqlite
RQLITE_ADDRESS=http://localhost:4001
RQLITE_USERNAME=<configured-user>
RQLITE_PASSWORD=<randomly-generated>

# Application Identity (VPS example)
ARKFILE_ENV=production
HOST=127.0.0.1
BASE_URL=https://arkfile.example.com
CORS_ALLOWED_ORIGINS=https://arkfile.example.com
ARKFILE_DOMAIN=arkfile.example.com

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

Arkfile can create top-up invoices on a Bitcart instance that you run. Top-ups are off by default. See `docs/bitcart-setup.md` for the full operator guide: installing Bitcart on its own host, the store settings Arkfile depends on, verifying the token, and testing on a test network first. To enable them on an existing deployment, add these values to `secrets.env` and run the matching update script (`prod-update.sh`, `test-update.sh`, or `local-update.sh` for a local instance):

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

Both URLs must use HTTPS unless they point at loopback (`127.0.0.1`, `localhost`, `::1`). Startup fails with a clear error if any value is missing or invalid. Bitcart must be able to reach `https://<your Arkfile domain>/api/webhooks/bitcart`; Arkfile passes this URL on each invoice, so nothing needs to be configured in Bitcart for it. In the Bitcart store settings, set the store currency to USD, set the transaction speed to at least 1 confirmation (the default of 0 marks invoices complete on an unconfirmed payment), set the underpaid percentage to 0, and turn off both the email requirement and anonymous invoice creation. Arkfile credits only invoices that Bitcart marks complete, and refuses invoices whose on-chain payment methods require zero confirmations. After the update, sign in with `arkfile-admin login` and run `/opt/arkfile/bin/arkfile-admin --server-url https://localhost:8443 --tls-insecure payments check` on the Arkfile server to confirm the token and store settings. The first start after this update migrates the `payment_invoices` table in place (adding the `confirming` status and the `last_checked_at` column); existing rows are kept.

`dev-reset.sh` enables top-ups against a local Bitcart mock (`scripts/testing/bitcart-mock.go` on `127.0.0.1:8989`) that `e2e-test.sh` starts and stops. Outside an e2e run, creating an invoice on a dev instance returns 502 unless you start the mock yourself with `go run scripts/testing/bitcart-mock.go`.

**Subscription plans and Subscription Bridge:**

Subscription plans are off by default on first-time local, test, and production deploys. Gift subscriptions need only `ARKFILE_SUBSCRIPTIONS_ENABLED=true` and a plan catalog created with `arkfile-admin subscriptions set-plan`. Paid card checkout also needs a separate Subscription Bridge host. Arkfile never stores processor API keys. The bridge holds Stripe or Adyen credentials and notifies Arkfile at `https://<your Arkfile domain>/api/webhooks/subscription-bridge`.

To enable paid checkout on an existing deployment, deploy the bridge first, then add these values to `secrets.env` and run the matching update script:

```bash
ARKFILE_SUBSCRIPTIONS_ENABLED=true
ARKFILE_SUBSCRIPTION_BRIDGE_ENABLED=true
ARKFILE_SUBSCRIPTION_BRIDGE_URL=https://billing.example.com
ARKFILE_SUBSCRIPTION_BRIDGE_PAIRING_ROOT=<64 lowercase hex characters>
# Optional. Defaults to BASE_URL + /?subscription=return
# ARKFILE_SUBSCRIPTION_RETURN_URL=https://app.example.com/?subscription=return
```

The pairing root must be exactly 64 lowercase hexadecimal characters and must match `BRIDGE_CONSUMER_PAIRING_ROOT` on the bridge. The bridge URL must be an HTTPS origin with no path, unless it points at loopback for development. Plan `plan_id` values on Arkfile must match the bridge `plans.yaml` catalog. After the update, create public plans with `arkfile-admin subscriptions set-plan`, then confirm a test user can list plans. Do not enable paid checkout until the bridge live-processor checklist has passed for the processors you intend to use.

`dev-reset.sh` enables subscriptions against a local mock bridge on `127.0.0.1:8787` that `e2e-test.sh` starts and stops.

**External S3 Provider Configuration:**

When you pass `--storage-backend <type>` to `local-deploy.sh`, `test-deploy.sh`, or `prod-deploy.sh`, the script prompts for credentials and writes the numbered `STORAGE_PROVIDER_1` / `STORAGE_1_*` variables into `secrets.env`. Additional backends use `STORAGE_PROVIDER_2`, `STORAGE_2_*`, and so on:

```bash
# Backblaze B2
STORAGE_PROVIDER_1=backblaze
STORAGE_PROVIDER_1_ID=backblaze:your-bucket
STORAGE_1_ENDPOINT=s3.us-west-002.backblazeb2.com
STORAGE_1_ACCESS_KEY=your-key-id
STORAGE_1_SECRET_KEY=your-application-key
STORAGE_1_BUCKET=your-bucket
STORAGE_1_REGION=us-east-1

# Amazon S3 / Wasabi / Vultr / Hetzner / IONOS
STORAGE_PROVIDER_1=aws-s3
STORAGE_PROVIDER_1_ID=aws-s3:your-s3-bucket
STORAGE_1_REGION=us-west-2
STORAGE_1_ACCESS_KEY=your-access-key-id
STORAGE_1_SECRET_KEY=your-secret-access-key
STORAGE_1_BUCKET=your-s3-bucket
```

## TLS Configuration

### Certificate Generation

**Local / LAN Certificates:**
`local-deploy.sh` and `dev-reset.sh` invoke `scripts/setup/04-setup-tls-certs.sh` automatically to create a local P-384 CA and self-signed server certificates.

**Production Certificates:**
Production and test VPS deployments use Caddy with Let's Encrypt (DNS-01 via deSEC) configured by `scripts/prod-deploy.sh` / `scripts/prod-update.sh` (or `test-deploy.sh` / `test-update.sh`). Do not use `04-setup-tls-certs.sh` for public domains.
```bash
# First-time production deploy (prompts interactively for the deSEC API token)
sudo bash scripts/prod-deploy.sh --domain yourdomain.com --admin-username <name>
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

1. **System Health:**
```bash
# Check service status (include caddy on VPS hosts; omit seaweedfs if using external S3)
sudo systemctl status arkfile rqlite
sudo systemctl status seaweedfs
sudo systemctl status caddy

# Verify readiness and liveness endpoints (use https://<your-domain>/readyz on VPS hosts)
curl -sk https://localhost:8443/readyz
curl -sk https://localhost:8443/healthz
```

2. **Web Interface Access:**
   - Navigate to `https://localhost:8443` (local/LAN) or `https://<your-domain>` (VPS)
   - Verify page loads with "Private File Vault" title
   - Check browser console for JavaScript errors

3. **User Registration Test:**
   - Click "Register" on the web interface
   - Enter test credentials and complete required MFA setup (TOTP or hardware security key)
   - Verify registration succeeds and password meets requirements

4. **File Operations Test:**
   - Upload a test file
   - Download and verify the decrypted content and SHA-256 match the original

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
# Check user count (RQLITE_USERNAME is dev-user, local-user, test-user, or arkfile-db in /opt/arkfile/etc/secrets.env)
curl -u "$RQLITE_USERNAME:$RQLITE_PASSWORD" \
  'http://localhost:4001/db/query?q=SELECT+COUNT(*)+FROM+users'
```

**Storage Verification (local SeaweedFS only):**
```bash
# Check SeaweedFS S3 gateway status
curl http://localhost:9332/status

# List storage objects
ls -la /opt/arkfile/var/lib/seaweedfs/data/
```

**Key Verification:**
```bash
# Verify filesystem-isolated user-secret master key (mode 0400, owned by arkfile)
sudo ls -la /opt/arkfile/etc/keys/user-secret-master.bin

# OPAQUE server keys, JWT signing keys, EntityID master, and share ticket master
# are stored envelope-encrypted in the system_keys rqlite table via KeyManager.
```

## Maintenance and Operations

### Regular Tasks

**Daily:**
```bash
# Readiness check
curl -sk https://localhost:8443/readyz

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
# System updates (or sudo dnf upgrade on RHEL/Alma/Rocky/Fedora)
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
# Test rqlite connectivity (use RQLITE_USERNAME and RQLITE_PASSWORD from /opt/arkfile/etc/secrets.env)
curl -u "$RQLITE_USERNAME:$RQLITE_PASSWORD" http://localhost:4001/status

# Check database service
sudo systemctl status rqlite

# Verify database permissions
sudo -u arkfile ls -la /opt/arkfile/var/lib/database/data/
```

**TLS Certificate Issues:**
```bash
# Check local certificate expiration (local/dev hosts)
openssl x509 -in /opt/arkfile/etc/keys/tls/arkfile/server.crt -noout -dates

# Check Caddy logs on VPS hosts
sudo journalctl -u caddy --since "1 hour ago"

# Test TLS connection
openssl s_client -connect localhost:8443
```

**File Upload/Download Issues:**
```bash
# Check SeaweedFS service (local storage only)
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
du -sh /opt/arkfile/var/lib/database/data/
```

### Emergency Procedures

**Service Recovery:**
```bash
# Emergency restart
sudo systemctl stop arkfile
sudo systemctl start arkfile

# Verify service readiness
curl -sk https://localhost:8443/readyz
```

**Key Rotation:**
```bash
# Envelope master, user-secret master, and OPAQUE server key rotation runbooks:
#   scripts/maintenance/rotate-envelope-master.sh
#   scripts/maintenance/rotate-user-secret-master.sh
#   scripts/maintenance/rotate-opaque-keys.sh
# See docs/security.md (Key Rotation Procedures) before running any rotation.
```

### Debug Information and File Locations

```bash
# Service status and recent logs
sudo systemctl status arkfile rqlite
sudo journalctl -u arkfile --since "1 hour ago"
```

**File Locations:**
- **Binaries**: `/opt/arkfile/bin/` (`arkfile`, `arkfile-client`, `arkfile-admin`, `arkfile-backup-key`)
- **Configuration**: `/opt/arkfile/etc/secrets.env`
- **rqlite Auth**: `/opt/arkfile/etc/rqlite-auth.json`
- **SeaweedFS S3 Auth**: `/opt/arkfile/etc/seaweedfs-s3.json` (local storage only)
- **Keys**: `/opt/arkfile/etc/keys/` (including `user-secret-master.bin` and local TLS certificates)
- **Database Data**: `/opt/arkfile/var/lib/database/data/`
- **Local SeaweedFS Data**: `/opt/arkfile/var/lib/seaweedfs/data/`
- **Logs**: `systemd` journal (`sudo journalctl -u arkfile`) and `/opt/arkfile/var/log/`

## Quick Reference

### Essential Commands

```bash
# Service management
sudo systemctl {start|stop|restart|status} arkfile

# Health checks
curl -sk https://localhost:8443/readyz
curl -sk https://localhost:8443/healthz

# System backups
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
