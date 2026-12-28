# Arkfile Scripts Guide

This guide covers all the scripts in the `scripts/` directory and explains how they work together to build, deploy, and maintain Arkfile.

## Quick Start

For new users, start with these main entry points:

- **`quick-start.sh`** - Complete setup and start in one command
- **`complete-setup-test.sh`** - Complete setup with comprehensive testing

## Directory Structure

```
scripts/
├── complete-setup-test.sh            # Complete setup with testing
├── dev-reset.sh                      # Development environment reset
├── prod-deploy.sh                    # Production VPS first-time deployment (thin wrapper)
├── prod-update.sh                    # Production VPS code update (thin wrapper; preserves data)
├── test-deploy.sh                    # Test VPS first-time deployment (thin wrapper)
├── test-update.sh                    # Test VPS code update (thin wrapper; preserves data)
├── local-deploy.sh                   # Local/LAN first-time deployment
├── local-update.sh                   # Local/LAN code update (preserves data)
├── setup/                            # Setup and deployment scripts
│   ├── 00-setup-foundation.sh        # Foundation setup (users, dirs, keys)
│   ├── 01-setup-users.sh             # Create arkfile system user
│   ├── 02-setup-directories.sh       # Create directory structure
│   ├── 03-setup-master-key.sh        # Generate master encryption key
│   ├── 04-setup-tls-certs.sh         # Generate TLS certificates
│   ├── 05-setup-seaweedfs.sh         # Configure SeaweedFS storage
│   ├── 06-setup-rqlite-build.sh      # Build and configure rqlite database
│   ├── build-config.sh               # Build configuration helper
│   ├── build-libopaque.sh            # Build libopaque static library
│   ├── build-libopaque-wasm.sh       # Build libopaque WASM module
│   ├── build.sh                      # Build application binary
│   ├── deploy.sh                     # Deploy to production
│   ├── deploy-common.sh              # Shared helpers for deploy/update scripts
│   ├── vps-first-deploy.sh           # Shared VPS first-deploy body (sourced by prod/test wrappers)
│   ├── vps-update.sh                 # Shared VPS update body (sourced by prod/test wrappers)
│   └── uninstall.sh                  # Remove system installation
├── testing/                          # Testing and validation scripts
│   ├── alpine-build-test.sh          # Alpine Linux compatibility testing
│   ├── e2e-test.sh                   # End-to-end CLI integration testing
│   ├── e2e-playwright.sh             # End-to-end browser integration testing
│   ├── security-test-suite.sh        # Consolidated security testing
│   ├── test-typescript.sh            # TypeScript unit tests (type-check, build, bun)
│   └── totp-generator.go             # Helper utility for TOTP (2FA) testing
├── maintenance/                      # Maintenance and operational scripts
│   ├── admin-validation-guide.sh     # Interactive admin validation
│   ├── backup-keys.sh                # Backup cryptographic keys
│   ├── check-updates.sh              # Check for dependency updates
│   ├── emergency-procedures.sh       # Emergency response procedures
│   ├── health-check.sh               # System health monitoring
│   ├── rotate-user-secret-master.sh  # user-secret master rotation runbook wrapper
│   ├── rotate-envelope-master.sh     # envelope master key rotation runbook wrapper
│   ├── rotate-opaque-keys.sh         # Rotate OPAQUE server keys
│   ├── security-audit.sh             # Security auditing
│   ├── security-cleanup.sh           # Security cleanup utilities
│   ├── update-dependencies.sh        # Update system dependencies
│   ├── update-go-deps.sh             # Update Go modules
│   └── validate-deployment.sh        # Validate deployment
└── wip/                              # Work-in-progress scripts
```

## Script Categories

### Main Entry Points

#### `quick-start.sh` [DEPRECATED]
**Purpose**: Get Arkfile running quickly with minimal configuration  
**Usage**: `./scripts/quick-start.sh`  
**What it does**:
- Stops any existing services
- Runs foundation setup (users, directories, keys)
- Sets up SeaweedFS and rqlite
- Starts all services
- Provides web interface URL

#### `complete-setup-test.sh`
**Purpose**: Complete setup with comprehensive testing  
**Usage**: `./scripts/complete-setup-test.sh`  
**Options**:
- `FOUNDATION` - Foundation setup only
- `COMPLETE` - Complete working system
- Press Enter - Testing only

### Setup Scripts (Numbered Order)

The setup scripts are numbered to show their logical dependency order:

#### `00-setup-foundation.sh`
**Purpose**: Foundation infrastructure setup  
**Usage**: `./scripts/setup/00-setup-foundation.sh [--skip-tests] [--skip-tls]`  
**Dependencies**: None  
**Creates**: Users, directories, keys, certificates

#### `01-setup-users.sh`
**Purpose**: Create arkfile system user and group  
**Usage**: `sudo ./scripts/setup/01-setup-users.sh`  
**Dependencies**: None  
**Creates**: `arkfile` user and group

#### `02-setup-directories.sh`
**Purpose**: Create directory structure  
**Usage**: `sudo ./scripts/setup/02-setup-directories.sh`  
**Dependencies**: arkfile user  
**Creates**: `/opt/arkfile/` tree with proper permissions

#### `03-setup-master-key.sh`
**Purpose**: Generate master encryption key  
**Usage**: `sudo ./scripts/setup/03-setup-master-key.sh`  
**Dependencies**: Directories  
**Creates**: Master encryption key used for OPAQUE, JWT, and TOTP key derivation

#### `04-setup-tls-certs.sh`
**Purpose**: Generate TLS certificates  
**Usage**: `sudo ./scripts/setup/04-setup-tls-certs.sh`  
**Dependencies**: Directories  
**Creates**: Self-signed TLS certificates for all services

#### `05-setup-seaweedfs.sh`
**Purpose**: Configure SeaweedFS object storage  
**Usage**: `sudo ./scripts/setup/05-setup-seaweedfs.sh`  
**Dependencies**: Directories  
**Creates**: SeaweedFS configuration and systemd service

#### `06-setup-rqlite-build.sh`
**Purpose**: Build and configure rqlite database from source  
**Usage**: `sudo ./scripts/setup/06-setup-rqlite-build.sh`  
**Dependencies**: Directories, Go compiler  
**Creates**: rqlite binary (built from source), configuration, and systemd service

**Note**: Database schema setup is handled automatically by the arkfile application using the unified schema approach. The application reads `database/unified_schema.sql` and creates all tables, indexes, and triggers on startup. No separate database setup script is needed.

#### Other Setup Scripts

- **`build-libopaque.sh`** - Build libopaque cryptographic library with static linking support
- **`build.sh`** - Build application binary
- **`deploy.sh`** - Deploy to production environment
- **`uninstall.sh`** - Remove system installation

### Development Scripts

#### `dev-reset.sh`
**Purpose**: Reset development environment to clean state  
**Usage**: `./scripts/dev-reset.sh`  
**What it does**:
- Stops all Arkfile services
- Resets database to clean state
- Clears temporary files and logs
- Rebuilds application if needed
- Restarts services for fresh development session

### Production Deployment Scripts

#### `prod-deploy.sh`
**Purpose**: First-time production VPS deployment for a real domain  
**Usage**: `sudo bash scripts/prod-deploy.sh --domain <domain> --desec-token <token> --admin-username <name> [OPTIONS]`  
**Required flags**: `--domain`, `--desec-token`, `--admin-username`  
**Optional flags**: `--admin-contact`, `--storage-backend`, `--acme-email`, `--force-rebuild-all`, `--force-rebuild-rqlite`  
**What it does**:
- Pre-flight checks (DNS resolution, IP matching, port availability, dependencies)
- Configures firewall (ufw or firewalld)
- Creates system user/directories, builds application
- Generates crypto material (master key, internal TLS certs)
- Writes production configuration (rqlite, SeaweedFS/external S3, secrets.env)
- Builds Caddy from source with deSEC DNS-01 module
- Starts and health-checks all services (SeaweedFS, rqlite, Arkfile, Caddy)
- Supports storage backends: local-seaweedfs, wasabi, backblaze, vultr, hetzner, ionos, cloudflare-r2, aws-s3, generic-s3
- Detects existing deployments and offers REINSTALL option

#### `prod-update.sh`
**Purpose**: Update an existing production deployment with new code  
**Usage**: `sudo bash scripts/prod-update.sh [--force-rebuild-all]`  
**What it does**:
- Reads domain and storage config from existing secrets.env (no re-entry needed)
- Rebuilds Go binaries and TypeScript frontend
- Stops only arkfile + caddy (rqlite and SeaweedFS stay running)
- Deploys new binaries, static assets, systemd services, and database schema
- Regenerates Caddyfile from Caddyfile.prod template
- Restarts services with health verification
- Preserves all data, keys, and configuration

### Testing Scripts

#### `admin-auth-test.sh`
**Purpose**: OPAQUE authentication and TOTP testing focused on admin functionality  
**Usage**: `./scripts/testing/admin-auth-test.sh`  
**Tests**: Admin registration, OPAQUE authentication, TOTP setup and validation

#### `test-app-curl.sh`
**Purpose**: Comprehensive application testing with OPAQUE authentication and TOTP  
**Location**: `./scripts/testing/test-app-curl.sh`  
**Usage**:
```bash
# Run full application test
./scripts/testing/test-app-curl.sh

# Debug mode  
./scripts/testing/test-app-curl.sh --debug
```

Tests complete user workflow: registration → TOTP setup → login → session management → cleanup.

#### `alpine-build-test.sh`
**Purpose**: Alpine Linux compatibility and static linking testing  
**Usage**: `./scripts/testing/alpine-build-test.sh [--clean] [--rebuild]`  
**Tests**: 
- Alpine Linux musl libc compatibility
- Static linking of libopaque with musl
- CGO compilation in Alpine environment
- Binary portability across distributions

**What it does**:
- Creates Alpine Linux container environment
- Builds static-linked arkfile binary
- Tests OPAQUE functionality in musl environment
- Validates cross-platform compatibility

#### `security-test-suite.sh`
**Purpose**: Consolidated security testing (replaces 4 individual security scripts)  
**Usage**: `./scripts/testing/security-test-suite.sh`  
**Tests**:
- **Security Headers**: Content Security Policy, XSS protection, frame options
- **Password Validation**: Entropy checking, pattern detection, strength requirements
- **Rate Limiting**: Progressive backoff, share isolation, brute force protection
- **Timing Protection**: Consistent response times, side-channel prevention

**Features**:
- Comprehensive security validation in single script
- Detailed test results with color-coded output
- Performance metrics and timing analysis
- Automated pass/fail criteria with exit codes

#### `totp-generator.go`
**Purpose**: Generate production-compatible TOTP codes for automated testing  
**Location**: `scripts/testing/totp-generator.go`  
**Usage**: Compiled automatically by master authentication script when needed

**Compilation & Command Line Usage**:
```bash
# Compile 
cd scripts/testing
go build -o totp-generator totp-generator.go

# Generate TOTP code for current time
./totp-generator JBSWY3DPEHPK3PXP

# Generate TOTP code for specific timestamp  
./totp-generator JBSWY3DPEHPK3PXP 1640995200

# Example with production-style secret
./totp-generator GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
```

#### `test-typescript.sh`
**Purpose**: TypeScript client unit-test suite (type-check, production/dev builds, Bun tests)  
**Usage**: `./scripts/testing/test-typescript.sh [option]`  
**Options**:
- `type-check` - Run TypeScript type checking only
- `build` - Run build tests only
- `unit` or `test` - Run Bun unit tests only (`client/static/js/src/__tests__/`)
- `help` - Show help message

With no option, runs type-check, build validation, and unit tests in sequence.

**Direct equivalent** (from `client/static/js/`):
```bash
bun run type-check
bun run test          # bun test src/__tests__/
```

**Browser/server integration** is not part of this script. Use `e2e-test.sh` and `e2e-playwright.sh` instead.

**Prerequisites**: Bun 1.3.x (last Zig-built line, currently 1.3.14) installed for client-side testing

#### `e2e-playwright.sh`
**Purpose**: Browser frontend integration tests via Playwright (runs after `e2e-test.sh`)  
**Usage**: `bash scripts/testing/e2e-playwright.sh` (as your regular user, no sudo; refuses root)  
**Prerequisites**:
- Server running (`dev-reset.sh`)
- `e2e-test.sh` completed successfully as the same user
- Test user MFA secret at `/tmp/arkfile-e2e-test-data/mfa-secret` (written by shell e2e)
- Bun 1.3.x (last Zig-built line, currently 1.3.14) installed for this user
- Root workspace dependencies installed (`dev-reset.sh` does this; otherwise `bun install --frozen-lockfile`)
- Playwright Chromium and Headless Shell for this user. If either is missing under `$HOME/.cache/ms-playwright`, the script runs `bunx playwright install chromium` (needs network). `@playwright/test` still comes from `bun install`, not from this step.

Exports `MFA_SECRET`, test file paths, and `PLAYWRIGHT_OUTPUT_DIR` to `scripts/testing/e2e-playwright.ts` and `playwright.config.ts`. All Playwright output (traces, screenshots, `.last-run.json`) is written under `/tmp/arkfile-e2e-test-data/playwright/results`, never into the repository; it is removed on success and kept on failure. Missing `@playwright/test` fails preflight with the `bun install` command. Missing Chromium or Headless Shell is installed as this user; a failed install still fails closed.

#### `testing-common.sh`
**Purpose**: Shared identity and ownership checks sourced by the test scripts  
**Rule**: scripts that change the deployment or read root-only deployment state (`dev-reset.sh`, `local-deploy.sh`, `*-update.sh`, `online-integrity-test.sh`, `cli-rss-baseline.sh`, `fdre2e.sh`) require `sudo`. Every other test script (`e2e-test.sh`, `e2e-playwright.sh`, `offline-integrity-test.sh`, `kotlin-live-interop.sh`, `test-typescript.sh`) runs as the developer, refuses root, and writes only under `/tmp/arkfile-*` directories owned by that developer. `e2e-test.sh` also points `HOME` at `/tmp/arkfile-e2e-test-data/home` so CLI session files and the agent socket never touch the developer's real home directory.

#### `fdre2e.sh` (repository root)
**Purpose**: Full local reset and test sequence  
**Usage**: `sudo bash fdre2e.sh`  
Runs `dev-reset.sh` as root, then drops to the developer who invoked `sudo` for `e2e-test.sh` and `e2e-playwright.sh`. Forwards `SERVER_URL`, `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `TEST_USERNAME`, and `TEST_PASSWORD` when set.


### Maintenance Scripts

#### `health-check.sh`
**Purpose**: System health monitoring  
**Usage**: `./scripts/maintenance/health-check.sh [--quick] [--foundation]`  
**Checks**: Services, keys, certificates, database

#### `security-audit.sh`
**Purpose**: Security auditing and validation  
**Usage**: `./scripts/maintenance/security-audit.sh`  
**Audits**: Permissions, keys, certificates, configurations

#### `backup-keys.sh`
**Purpose**: Backup cryptographic keys  
**Usage**: `./scripts/maintenance/backup-keys.sh`  
**Backs up**: OPAQUE keys, JWT keys, TLS certificates

#### `rotate-user-secret-master.sh`
**Purpose**: User-secret master rotation runbook (delegates to `arkfile-admin`)  
**Usage**: `sudo ./scripts/maintenance/rotate-user-secret-master.sh`  
**Requires**: Prior `arkfile-admin login`; brief `arkfile` service stop during apply

#### `rotate-envelope-master.sh`
**Purpose**: Envelope master key (`ARKFILE_MASTER_KEY`) rotation runbook (delegates to `arkfile-admin`); re-wraps all `system_keys` rows and regenerates the EntityID master  
**Usage**: `sudo ./scripts/maintenance/rotate-envelope-master.sh`  
**Requires**: Prior `arkfile-admin login`; brief `arkfile` service stop during apply

#### `rotate-opaque-keys.sh`
**Purpose**: OPAQUE server key rotation runbook (delegates to `arkfile-admin rotate-opaque-keys rotate`)  
**Usage**: `bash scripts/maintenance/rotate-opaque-keys.sh`  
**Requires**: Prior `arkfile-admin login`; no service restart (keys reload in-process)

**Admin MFA reset (`arkfile-admin reset-user-mfa`):**
- **Purpose**: Clear all MFA enrollment for a locked-out user (last resort after backup-code paths fail)
- **Usage**: `arkfile-admin reset-user-mfa --username USER --confirm`
- **Requires**: Prior `arkfile-admin login` (admin + MFA); localhost admin API access
- **Flags**: `--acknowledge-no-contact-info` when the user has no saved contact info on file
- **Effect**: Deletes MFA credentials, backup codes, and usage logs; force-logouts all sessions; user must complete MFA setup on next login. Contact info is preserved.

#### `check-updates.sh`
**Purpose**: Check for system updates  
**Usage**: `./scripts/maintenance/check-updates.sh`  
**Checks**: Go modules, dependencies, security updates

#### `update-dependencies.sh`
**Purpose**: Update system dependencies  
**Usage**: `./scripts/maintenance/update-dependencies.sh`  
**Updates**: System packages, security patches

#### `update-go-deps.sh`
**Purpose**: Update Go modules  
**Usage**: `./scripts/maintenance/update-go-deps.sh [--patch|--minor|--major]`  
**Updates**: Go dependencies with semantic versioning

#### `validate-deployment.sh`
**Purpose**: Validate deployment integrity  
**Usage**: `./scripts/maintenance/validate-deployment.sh [--production]`  
**Validates**: Configuration, services, security

#### `admin-validation-guide.sh`
**Purpose**: Interactive admin validation  
**Usage**: `./scripts/maintenance/admin-validation-guide.sh`  
**Guides**: Manual testing, browser validation

#### `emergency-procedures.sh`
**Purpose**: Emergency response procedures  
**Usage**: `./scripts/maintenance/emergency-procedures.sh`  
**Provides**: Service recovery, key restoration

## Usage Patterns

### New Installation
```bash
# Quick setup [DEPRECATED]
./scripts/quick-start.sh

# Or with testing
./scripts/complete-setup-test.sh
# Type "COMPLETE" when prompted
```

### Manual Setup
```bash
# Foundation first
./scripts/setup/00-setup-foundation.sh

# Then services
sudo ./scripts/setup/05-setup-seaweedfs.sh
sudo ./scripts/setup/06-setup-rqlite-build.sh

# Build and deploy
./scripts/setup/build.sh
./scripts/setup/deploy.sh prod

# Start services
sudo systemctl start arkfile
```

### Testing
```bash
# Comprehensive application testing
./scripts/testing/test-app-curl.sh

# Security testing suite
./scripts/testing/security-test-suite.sh

# Alpine Linux compatibility
./scripts/testing/alpine-build-test.sh

# TypeScript unit tests (type-check + build + bun)
./scripts/testing/test-typescript.sh

# End-to-end integration (CLI + server; run after dev-reset.sh, as your user, no sudo)
bash scripts/testing/e2e-test.sh
bash scripts/testing/e2e-playwright.sh

# Full reset + both e2e scripts (root only for dev-reset.sh)
sudo bash fdre2e.sh
```

### Maintenance
```bash
# Health check
./scripts/maintenance/health-check.sh

# Security audit
./scripts/maintenance/security-audit.sh

# Backup keys
./scripts/maintenance/backup-keys.sh

# Check for updates
./scripts/maintenance/check-updates.sh
```

## Environment Variables

Many scripts support environment variables for customization:

### Testing Scripts
- `SKIP_TESTS=1` - Skip test execution
- `SKIP_PERFORMANCE=1` - Skip performance benchmarks
- `SKIP_GOLDEN=1` - Skip golden test preservation

### Setup Scripts
- `SKIP_TLS=1` - Skip TLS certificate generation
- `SKIP_DOWNLOAD=1` - Skip SeaweedFS downloads
- `FORCE_REBUILD=1` - Force rebuild components

## Script Dependencies

### Prerequisites
- Go 1.27.5+ (for building; the `go` line in go.mod)
- Bun 1.3.14 (last Zig-built 1.3.x; for TypeScript compilation and WebAssembly tests). Do not use 1.4 or later.
- Python 3 (for some maintenance scripts)
- curl (for health checks)
- sudo access (for system setup)

### Internal Dependencies
1. **Foundation** → Users → Directories → Keys
2. **Services** → SeaweedFS, rqlite (can be parallel)
3. **Testing** → Built application
4. **Maintenance** → Running services

## Error Handling

All scripts include comprehensive error handling:

- **Exit codes**: 0 = success, 1 = failure
- **Logging**: Detailed output with timestamps
- **Validation**: Pre-flight checks before operations
- **Cleanup**: Automatic cleanup on failure

## Security Considerations

- Scripts requiring sudo clearly document why
- Cryptographic operations are logged but not key material
- Temporary files are securely cleaned up
- File permissions are strictly enforced
- Network operations are validated

## Client and admin billing commands

These commands talk to a running Arkfile server. They are not deploy scripts.

`arkfile-client billing show` prints PAYG balance, usage, and top-up options. `arkfile-client billing top-up --amount USD` creates a Bitcart invoice when payments are enabled. Top-up is refused while a subscription is active.

`arkfile-client subscription plans` lists public plans. `arkfile-client subscription status` shows the current plan. `arkfile-client subscription subscribe --plan PLAN_ID [--open-browser] [--wait]` starts paid checkout. `arkfile-client subscription portal [--open-browser]` opens paid-plan management. `--open-browser` accepts HTTPS URLs, and HTTP only on loopback.

`arkfile-admin subscriptions list-plans` and `set-plan` manage the catalog. `show --user` inspects one account. `grant-gift-subscription` and `cancel-gift-subscription` manage complimentary plans and never call the Subscription Bridge. `sync --user` and `reconcile` refresh paid bridge state. There is no admin command that cancels a paid bridge subscription without a processor cancel.

## Getting Help

- Each script supports `--help` flag
- Error messages include suggested solutions
- Documentation references are provided
- Emergency procedures are documented

## Contributing

When adding new scripts:

1. Place in appropriate directory (setup/testing/maintenance)
2. Follow naming conventions (numbered for setup scripts)
3. Include comprehensive error handling
4. Add usage documentation
5. Update this guide
